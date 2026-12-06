# Evaluation

> **Read this first:** all accuracy numbers below come from a **small synthetic corpus written by the author** (`tests/corpus.synthetic.json`: 23 scam and 10 legitimate messages across 15 families). The local rules were **adjusted after looking at the misses on this same corpus**, so these figures are optimistic regression checks, **not** independent real-world accuracy. No independent public scam dataset has been evaluated yet.

## Local classifier (browser, no network): measured 6 Dec 2026, Chromium 1243 via Playwright
Positive = scam. Score is a heuristic 0–100 (capped sum of rule weights), not a probability.

| Threshold | TP | FP | TN | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| ≥ 25 ("verify before responding") | 22 | 0 | 10 | 1 | 1.000 | 0.957 | 0.978 |
| ≥ 55 ("high") | 7 | 0 | 10 | 16 | 1.000 | 0.304 | 0.467 |

Before the rule update on 6 Dec (same corpus): ≥25 → precision 1.000, recall 0.826, F1 0.905.
Remaining miss at ≥25: `invest-1` (score 22, just below the threshold).
Interpretation: the local layer is conservative. It rarely alarms on legitimate traffic but under-rates severity, which is why the optional AI investigation exists.
Latency: local analysis plus UI round-trip measured median 81 ms, max 190 ms per case in headless Chromium (`docs/e2e-results.json`).

## Automated tests
- `npm test`: **23** API/validator unit tests (node:test). They cover hallucinated-quote rejection, closed enums, unsafe-advice filtering, reviewer keep semantics, abstention, fail-closed reviewer outage, injection neutralisation and flagging, image magic-byte checks, consent, origin, content-type, size limits, rate limiting, provider 429/timeout/malformed output, and that no content appears in errors.
- `npm run test:a11y`: axe-core WCAG 2.1 AA + best practice on home and report views at 1280px and 390px — **0 violations** (one colour-contrast issue found and fixed on 6 Dec).
- `npm run test:e2e`: **15** browser checks across desktop 1440×900, tablet 834×1112 and mobile 390×844: title, no horizontal overflow, no console errors, skip-link keyboard access, keyboard-only analysis, reduced-motion context, consent gating of cloud AI, a mocked two-stage cloud flow, and an XSS probe. It also runs the corpus regression above.

## Generative AI evaluation
The cloud pipeline is unit-tested with a scripted provider. Live Gemini behaviour is smoke-tested on the deployment (see README). It has not been benchmarked quantitatively, and no accuracy is claimed for it.

## Next steps
Evaluate on an independent, appropriately licensed dataset (for example, the UCI SMS Spam Collection, CC BY 4.0; note that spam ≠ scam), add held-out multilingual cases, and report per-family recall.
