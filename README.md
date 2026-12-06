# ScamLens AI — Think before you trust

**PromptWars × Sphoorthy Engineering College 2026 · Challenge: AI Scam Shield — Detect, Explain & Prevent Digital Scams**

🔗 **Live app:** https://scamlens-ai-promptwars.vercel.app · No login required.

ScamLens helps people check suspicious **messages, links, multi-turn chats, UPI/QR requests and screenshots** *before* they respond. It explains **why** something looks risky, quoting the exact words that triggered each warning, and gives clear protective steps. Recovery guidance is included for users who have already paid or shared details.

## What makes it different from a chatbot

| | Generic chatbot | ScamLens |
|---|---|---|
| Works without sending your data anywhere | ✗ | ✓ Local, transparent risk triage runs in the browser |
| Every warning tied to verbatim evidence | ✗ | ✓ Quotes are matched against the source text; invented quotes are discarded |
| Independent second opinion | ✗ | ✓ An AI **Evidence Reviewer** audits the AI **Investigator**; only signals it explicitly keeps are shown |
| Abstains when unsure | rarely | ✓ "Insufficient evidence" instead of a confident guess |
| Resists prompt injection inside scam text | ✗ | ✓ Content is fenced as untrusted data, injection attempts are flagged as a manipulation signal |
| Consent and redaction before cloud use | ✗ | ✓ Editable, redacted preview plus an explicit consent checkbox for each request |

## Screenshots
| Desktop report | Mobile report | Two-stage AI panel |
|---|---|---|
| ![desktop](docs/screenshots/desktop-report.png) | ![mobile](docs/screenshots/mobile-report.png) | ![cloud](docs/screenshots/cloud-investigation.png) |

_The AI panel screenshot uses a mocked provider in CI._

## Google AI usage
- **Gemini 2.5 Flash** (Google AI Studio / Generative Language API) with JSON-schema structured output for the Investigator and Evidence Reviewer.
- **Gemini multimodal** screenshot transcription, with observations kept separate from transcribed text.
- Configured via `GEMINI_API_KEY` (server-side only) and `GEMINI_MODEL`.

## Features
- **Local intelligence (no network):** weighted, explainable rules for credential/OTP solicitation, urgency, threats/“digital arrest”, impersonation, upfront fees, remote-access apps, gift cards, UPI collect/PIN misuse, look-alike URLs, plus Hindi and Hinglish patterns. Negation-aware ("never share your OTP" is not flagged).
- **Conversation analysis:** only `Sender:` turns are scored, and a manipulation timeline shows the escalation turn by turn.
- **URL inspection without visiting:** embedded credentials, plain HTTP, raw IPs, punycode (IDN look-alikes), link shorteners and account-bait hostnames (`kyc-`, `verify-`, `login-`).
- **Screenshot flow:** local QR decoding (BarcodeDetector), or optional Gemini multimodal transcription with consent.
- **Two-stage generative AI investigation (Gemini 2.5 Flash):** Investigator → deterministic validator → Evidence Reviewer → composer.
- **Recovery plan and field guide:** what to do in the first hour after a scam, with links to official reporting portals (cybercrime.gov.in, 1930).
- **Privacy-safe report export**, session history, accessible light UI, procedural 3D signal field that respects `prefers-reduced-motion`.

## Architecture
```
Browser (public/)                                    Vercel Function (api/explain.js)
┌──────────────────────────────┐   consent +         ┌───────────────────────────────────────────┐
│ Local triage (rules, URL,    │   redacted text     │ origin / content-type / size / consent     │
│ UPI, conversation, QR)       │ ──────────────────▶ │ rate limit (per IP, best effort)           │
│ Report, recovery, export     │                     │ 1. Investigator  (Gemini, JSON schema)     │
│ Cloud panel (optional)       │ ◀────────────────── │ 2. Deterministic validator (enum, quote    │
└──────────────────────────────┘   validated JSON    │    matching, bounds, unsafe-action filter) │
                                                     │ 3. Evidence Reviewer (Gemini, JSON schema) │
                                                     │ 4. Composer: keep only reviewer-kept       │
                                                     │    signals; abstain or fail closed          │
                                                     └───────────────────────────────────────────┘
```
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/PROMPTS.md](docs/PROMPTS.md), [SECURITY.md](SECURITY.md) and [docs/EVALUATION.md](docs/EVALUATION.md).

## Run locally
```bash
node --version            # >= 20; the app itself has zero runtime dependencies
npm ci                    # dev-only: Playwright + axe-core for tests
cp .env.example .env      # optional: add GEMINI_API_KEY for cloud AI
GEMINI_API_KEY=... npm run dev    # http://localhost:4173
npm test                  # API/validator unit tests (node:test)
npm run test:e2e          # Playwright: 3 viewports, keyboard, reduced motion, XSS probe, corpus regression
npm run test:a11y         # axe-core WCAG 2.1 AA audit
```
Without `GEMINI_API_KEY` the app is fully usable in local mode, and the cloud panel says so.

## Deploy (Vercel)
Static `public/` plus `api/explain.js` (Node 20+). Set `GEMINI_API_KEY` (and optionally `GEMINI_MODEL`) as a **server-side** environment variable. Security headers (CSP, frame-ancestors, nosniff, HSTS) are set in `vercel.json`.

## Verified results (6 Dec 2026)
- 23/23 API & validator unit tests · 15/15 browser checks (3 viewports, keyboard, reduced motion, XSS probe) · **0 axe-core WCAG 2.1 AA violations** (home + report, desktop + mobile). All run in GitHub Actions CI on every push.
- Synthetic regression corpus (author-written, **not** real-world accuracy): local layer precision 1.00 / recall 0.96 at the "verify" threshold. See EVALUATION.md for caveats.

## Honest limitations
- Risk scores are **heuristic indicators, not probabilities**. ScamLens cannot verify senders, phone numbers, accounts or link ownership, and it never visits links.
- Reported metrics come from a **small, author-written synthetic corpus** (see EVALUATION.md). They are regression checks, **not** independent real-world accuracy.
- The rate limiter is per serverless instance (abuse damping, not a global quota).
- AI output can be wrong. It is labelled as unverified and constrained by deterministic checks.

## License
MIT © 2026 Anuj Kumar Jha
