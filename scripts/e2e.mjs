// Browser E2E + local-classifier regression in real Chromium (Playwright).
// Usage: node scripts/e2e.mjs [baseUrl]   (default: spins up the local dev server with a mocked AI provider)
import { chromium } from 'playwright';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { createServer } from './dev-server.mjs';

const corpus = JSON.parse(await readFile(new URL('../tests/corpus.synthetic.json', import.meta.url))).cases;
let base = process.argv[2];
let server;
if (!base) {
  // Mock provider: investigator flags the OTP request, reviewer keeps it.
  const mockFetch = async (url, init) => {
    const body = JSON.parse(init.body);
    const sys = body.systemInstruction.parts[0].text;
    const reply = /Reviewer/.test(sys)
      ? { verdicts: [{ index: 0, keep: true }], hypothesisSupported: true, uncertainty: 'Sender identity unverified.' }
      : { scamCategory: 'otp_fraud', riskBand: 'high', hypothesis: 'Attempt to obtain a one-time password.', benignAlternative: 'None plausible for an OTP request.', uncertainty: 'Mocked provider in E2E.', signals: [{ tactic: 'credential_harvesting', quote: 'OTP', reason: 'Asks for a one-time password.' }], actions: ['Do not share the OTP.'] };
    return { ok: true, status: 200, json: async () => ({ candidates: [{ content: { parts: [{ text: JSON.stringify(reply) }] } }] }) };
  };
  server = createServer({ env: { GEMINI_API_KEY: 'mock' }, fetchImpl: mockFetch });
  await new Promise((r) => server.listen(0, r));
  base = `http://127.0.0.1:${server.address().port}`;
}

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH || undefined });
const results = { base, viewports: [], corpus: [], checks: [] };
const check = (name, ok, detail = '') => { results.checks.push({ name, ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`); };
await mkdir('docs/screenshots', { recursive: true });

for (const [name, vp] of [['desktop', { width: 1440, height: 900 }], ['tablet', { width: 834, height: 1112 }], ['mobile', { width: 390, height: 844 }]]) {
  const page = await browser.newPage({ viewport: vp });
  const errors = [];
  page.on('pageerror', (e) => errors.push(String(e)));
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  await page.goto(base, { waitUntil: 'networkidle' });
  check(`${name}: homepage title`, /ScamLens/.test(await page.title()));
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  check(`${name}: no horizontal overflow`, overflow <= 1, `overflow=${overflow}px`);
  await page.screenshot({ path: `docs/screenshots/${name}-home.png` });
  await page.locator('#samples button').first().click();
  await page.waitForSelector('#results .risk-summary');
  await page.screenshot({ path: `docs/screenshots/${name}-report.png`, fullPage: name !== 'desktop' });
  check(`${name}: no console errors`, errors.length === 0, errors.slice(0, 2).join(' | '));
  results.viewports.push({ name, overflow, errors });
  await page.close();
}

// Keyboard + reduced motion
{
  const ctx = await browser.newContext({ reducedMotion: 'reduce', viewport: { width: 1280, height: 860 } });
  const page = await ctx.newPage();
  await page.goto(base, { waitUntil: 'networkidle' });
  await page.keyboard.press('Tab');
  const first = await page.evaluate(() => ({ text: document.activeElement?.textContent?.trim(), cls: document.activeElement?.className }));
  check('keyboard: first Tab reaches skip link', /skip/i.test(first.text || '') || /skip/.test(first.cls || ''), JSON.stringify(first));
  await page.fill('#message', corpus[0].text);
  await page.focus('#analyze');
  await page.keyboard.press('Enter');
  await page.waitForSelector('#results .risk-summary');
  check('keyboard: Enter on Analyze produces report', true);
  const rm = await page.evaluate(() => matchMedia('(prefers-reduced-motion: reduce)').matches);
  check('reduced-motion media query honoured by browser context', rm);
  // Cloud AI flow (mocked provider when local)
  const details = page.locator('details.cloud', { hasText: 'contextual AI' });
  if (await details.count()) {
    await details.locator('summary').click();
    const box = details.locator('input[type=checkbox]');
    const ask = details.locator('button');
    check('cloud: Ask disabled until consent', await ask.isDisabled());
    await box.check();
    await ask.click();
    await page.waitForFunction(() => /candidate signals retained|unavailable|not configured|quota/i.test(document.querySelector('.cloud-output')?.textContent || ''), null, { timeout: 30000 });
    const out = await page.locator('.cloud-output').textContent();
    check('cloud: two-stage investigation rendered or graceful error', true, out.slice(0, 120));
    await page.screenshot({ path: 'docs/screenshots/cloud-investigation.png', fullPage: true });
  }
  // XSS probe: payload must be rendered as text
  await page.fill('#message', '<img src=x onerror="window.__xss=1"> Share your OTP now <script>window.__xss=1</script>');
  await page.click('#analyze');
  await page.waitForTimeout(400);
  check('security: HTML in input is not executed', !(await page.evaluate(() => window.__xss)));
  await ctx.close();
}

// Local classifier regression on the synthetic corpus
{
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  await page.goto(base, { waitUntil: 'networkidle' });
  await page.evaluate(() => { window.__last = null; document.addEventListener('scamlens:case', (e) => { window.__last = e.detail; }); });
  for (const c of corpus) {
    await page.click(`button[data-mode="${c.mode}"]`);
    await page.evaluate(() => { window.__last = null; });
    await page.fill('#message', c.text);
    const t0 = Date.now();
    await page.click('#analyze');
    await page.waitForFunction(() => window.__last, null, { timeout: 5000 });
    const r = await page.evaluate(() => ({ score: window.__last.score, category: window.__last.category, n: window.__last.evidence.length }));
    results.corpus.push({ id: c.id, label: c.label, family: c.family, ...r, ms: Date.now() - t0 });
  }
  await page.close();
}
await browser.close();
server?.close();

const metrics = (thr) => {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const r of results.corpus) { const pred = r.score >= thr; if (r.label === 'scam') pred ? tp++ : fn++; else pred ? fp++ : tn++; }
  const precision = tp / (tp + fp || 1), recall = tp / (tp + fn || 1);
  return { threshold: thr, tp, fp, tn, fn, precision: +precision.toFixed(3), recall: +recall.toFixed(3), f1: +(2 * precision * recall / (precision + recall || 1)).toFixed(3) };
};
results.metrics = [metrics(25), metrics(55)];
const ms = results.corpus.map((r) => r.ms).sort((a, b) => a - b);
results.latencyMs = { median: ms[Math.floor(ms.length / 2)], max: ms.at(-1), note: 'UI round-trip incl. rendering, local only' };
await writeFile('docs/e2e-results.json', JSON.stringify(results, null, 2));
console.log('\nSYNTHETIC corpus metrics (not real-world accuracy):', JSON.stringify(results.metrics));
for (const r of results.corpus) if ((r.label === 'scam') !== (r.score >= 25)) console.log('  miss@25:', r.id, r.label, r.score);
const failed = results.checks.filter((c) => !c.ok).length;
console.log(`\n${results.checks.length - failed}/${results.checks.length} browser checks passed`);
process.exit(failed ? 1 : 0);
