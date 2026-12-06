# Architecture

## Components
- `public/index.html`, `public/style.css`, `public/app.mjs` — zero-dependency ES-module frontend. Contains the local intelligence engine (`analyze`, `analyzeConversation`), URL/UPI inspection, local QR decoding, the report UI, recovery planner, field guide and the procedural canvas "signal field" visualisation.
- `api/explain.js` — Vercel Node function. Actions: `investigate`, `transcribe`; `GET` returns capability.
- `lib/prompts.js` — versioned prompts (`sl-2.0.0`) and JSON schemas for Investigator, Evidence Reviewer and Multimodal Transcriber.
- `lib/validate.js` — deterministic validator and response composer.
- `lib/gemini.js` — minimal REST client: structured output, timeouts, error mapping.
- `lib/ratelimit.js` — sliding-window limiter.

## Investigation pipeline
1. **Local triage (always):** weighted rules → evidence list with matched quotes and advice. Score = capped sum of weights (heuristic, not probability).
2. **Investigator (optional, consented):** Gemini returns `{scamCategory, riskBand, hypothesis, likelyObjective, benignAlternative, uncertainty, signals[{tactic, quote, reason}], actions[]}` under a JSON schema.
3. **Deterministic validator:** drops signals with non-enum tactics or quotes not present verbatim (after NFKC/whitespace/quote normalisation), de-duplicates, bounds lengths, strips control/bidi characters, and removes advice that points users at in-message links, numbers or QR codes.
4. **Evidence Reviewer:** a second Gemini call sees the source plus numbered candidates and must return `keep:true` per signal. Anything not explicitly kept is discarded.
5. **Composer:** if no signals survive → abstain ("insufficient evidence", never "high"). If the reviewer fails → return only deterministic-pass signals, labelled "Partially supported" with an explicit note.

## Why this design
LLMs are good at contextual reading but can hallucinate quotes and over-claim. ScamLens uses the model for interpretation and uses code for verification, so nothing reaches the user without being traceable to the user's own text.
