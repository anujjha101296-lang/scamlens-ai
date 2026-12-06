// WCAG 2 A/AA + best-practice audit with axe-core on the home view and a rendered report.
import { chromium } from 'playwright';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { createServer } from './dev-server.mjs';

const axeSrc = await readFile(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8');
const server = createServer({ env: {} });
await new Promise((r) => server.listen(0, r));
const browser = await chromium.launch();
let total = 0;
for (const vp of [{ width: 1280, height: 900 }, { width: 390, height: 844 }]) {
  const page = await (await browser.newContext({ bypassCSP: true, viewport: vp })).newPage(); // bypass only to inject axe
  await page.goto(`http://127.0.0.1:${server.address().port}`, { waitUntil: 'networkidle' });
  for (const view of ['home', 'report']) {
    if (view === 'report') { await page.locator('#samples button').first().click(); await page.waitForSelector('#results .risk-summary'); }
    await page.addScriptTag({ content: axeSrc });
    const v = await page.evaluate(async () => (await axe.run(document, { runOnly: ['wcag2a', 'wcag2aa', 'wcag21aa', 'best-practice'] })).violations.map((x) => `${x.impact} ${x.id} (${x.nodes.length})`));
    console.log(`${vp.width}px ${view}: ${v.length ? v.join(', ') : 'no violations'}`);
    total += v.length;
  }
}
await browser.close(); server.close();
process.exit(total ? 1 : 0);
