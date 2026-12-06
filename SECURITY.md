# Security & Privacy

ScamLens processes adversarial content by design, so security is part of the product.

## Threat model and controls
| Risk (OWASP Top 10 / OWASP LLM Top 10) | Control | Where |
|---|---|---|
| LLM01 Prompt injection via scam text | Content fenced in a nonce-tagged `<untrusted_evidence>` block; closing tags inside it are neutralised; system prompts declare it as data; a deterministic detector flags injection and reports it as a manipulation signal | `lib/prompts.js`, `lib/validate.js` |
| LLM05/LLM09 Improper output handling and misinformation | JSON-schema structured output; closed enums for tactic and category; every quote must appear verbatim in the source; output length bounds; control and bidi characters stripped; unsafe advice ("click the link in this message") filtered; an independent reviewer must explicitly keep each signal; abstains when nothing survives; fails closed when the reviewer is unavailable | `lib/validate.js`, `api/explain.js` |
| LLM06 Excessive agency | The AI cannot browse, open links, pay or run commands. It only returns text that is validated before display | design |
| A03 Injection / XSS | No `innerHTML` and no inline scripts; all rendering via `textContent`; strict CSP (`script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`); an E2E XSS probe runs in CI | `public/app.mjs`, `vercel.json`, `scripts/e2e.mjs` |
| A02 Secret exposure | Gemini key is read only server-side from env and sent in the `x-goog-api-key` header (never in URLs); `GET /api/explain` reveals only a boolean; `.env*` is gitignored | `lib/gemini.js` |
| Abuse / cost | Explicit `consent:true` required; same-origin check; `application/json` only; 12,000-character message cap; images must be JPEG/PNG/WebP (checked by magic bytes) and under ~1.5 MB; per-IP sliding-window rate limits (20 investigations or 8 transcriptions per 10 minutes, per instance) | `api/explain.js`, `lib/ratelimit.js` |
| Unsafe links / QR | Links are never fetched or opened; QR codes are decoded locally and shown as text only; `upi://pay` intents are never launched | `public/app.mjs` |
| Privacy | Local analysis by default; cloud use needs an editable, auto-redacted preview and per-request consent; no server-side storage; logs contain only event type, status, latency and counts (no content, IPs or keys); responses are `Cache-Control: no-store`; `Referrer-Policy: no-referrer` | throughout |
| Provider failure | Timeouts, 429 quota, malformed JSON and schema violations all map to clean errors; local analysis keeps working | `lib/gemini.js` |

## Not claimed
ScamLens cannot determine definitively that a person or message is fraudulent. Scores are heuristic indicators, not probabilities. The rate limiter is per serverless instance.

## Reporting
Please open a GitHub issue (without sensitive data) or contact the maintainer via the LinkedIn profile on the repository.
