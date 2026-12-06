// Deterministic validator: the LLM never has the final word.
import { TACTICS, SCAM_CATEGORIES } from './prompts.js';

const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F‪-‮⁦-⁩]/g;

export function clean(value, max) {
  if (typeof value !== 'string') return '';
  return value.replace(CONTROL, '').replace(/\s+/g, ' ').trim().slice(0, max);
}

// Normalisation used only for evidence matching (not for display).
export function norm(s) {
  return String(s)
    .normalize('NFKC')
    .toLowerCase()
    .replace(/[‘’‛]/g, "'")
    .replace(/[“”]/g, '"')
    .replace(/[–—]/g, '-')
    .replace(/[​-‍﻿]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

export function quoteInSource(quote, source) {
  const q = norm(quote);
  if (q.length < 3) return false;
  return norm(source).includes(q);
}

const UNSAFE_ACTION = /\b(click|tap|open|scan|pay|install|download|call|reply|send)\b[^.]{0,40}\b(link|qr|url|number|apk|app|amount|otp)\b[^.]{0,30}\b(in|from|given|provided|shared|above|this message)\b/i;

/**
 * Validates an investigator proposal against the source text.
 * Returns { candidates, rejected } where candidates are deterministic-pass signals.
 */
export function validateInvestigation(raw, source) {
  if (!raw || typeof raw !== 'object' || !Array.isArray(raw.signals)) {
    throw new Error('Investigator returned an invalid structure');
  }
  const seen = new Set();
  const candidates = [];
  const rejected = [];
  for (const s of raw.signals.slice(0, 16)) {
    const tactic = TACTICS.includes(s?.tactic) ? s.tactic : null;
    const quote = clean(s?.quote, 200);
    const reason = clean(s?.reason, 320);
    const key = `${tactic}|${norm(quote)}`;
    if (!tactic) { rejected.push({ quote, why: 'tactic_not_permitted' }); continue; }
    if (!quoteInSource(quote, source)) { rejected.push({ quote, why: 'quote_not_found_in_source' }); continue; }
    if (!reason) { rejected.push({ quote, why: 'missing_reason' }); continue; }
    if (seen.has(key)) continue;
    seen.add(key);
    candidates.push({ tactic, quote, reason });
  }
  return {
    scamCategory: SCAM_CATEGORIES.includes(raw.scamCategory) ? raw.scamCategory : 'insufficient_evidence',
    riskBand: ['low', 'elevated', 'high'].includes(raw.riskBand) ? raw.riskBand : 'elevated',
    hypothesis: clean(raw.hypothesis, 600),
    likelyObjective: clean(raw.likelyObjective, 300),
    benignAlternative: clean(raw.benignAlternative, 500),
    uncertainty: clean(raw.uncertainty, 500),
    actions: (Array.isArray(raw.actions) ? raw.actions : [])
      .map((a) => clean(a, 240))
      .filter((a) => a && !UNSAFE_ACTION.test(a))
      .slice(0, 6),
    candidates: candidates.slice(0, 8),
    rejected,
  };
}

/** Applies reviewer verdicts. A signal survives only if the reviewer explicitly keeps it. */
export function applyReview(validated, review) {
  const verdicts = Array.isArray(review?.verdicts) ? review.verdicts : [];
  const keep = new Set(
    verdicts.filter((v) => v && v.keep === true && Number.isInteger(v.index)).map((v) => v.index),
  );
  const signals = validated.candidates.filter((_, i) => keep.has(i));
  return {
    signals,
    hypothesisSupported: review?.hypothesisSupported === true,
    reviewerUncertainty: clean(review?.uncertainty, 400),
  };
}

export const FALLBACK_ACTIONS = [
  'Do not share OTPs, PINs, CVVs or passwords with anyone, including people claiming to be from your bank or the police.',
  'Verify independently using a phone number or website you already trust (for example, the number printed on your card), not one in the message.',
  'In India, report suspected cyber fraud at cybercrime.gov.in or call the 1930 helpline as soon as possible.',
];

export function composeInvestigation(validated, reviewed, meta) {
  const { signals } = reviewed;
  const abstain = signals.length === 0;
  const riskBand = abstain && validated.riskBand === 'high' ? 'elevated' : validated.riskBand;
  return {
    scamCategory: abstain && validated.scamCategory !== 'likely_legitimate' ? 'insufficient_evidence' : validated.scamCategory,
    riskBand,
    riskBandNote: 'Qualitative AI judgement, not a statistical probability.',
    hypothesis: abstain
      ? 'The reviewer did not confirm any quoted scam indicators. This is not proof the content is safe — verify through an official channel.'
      : (reviewed.hypothesisSupported ? validated.hypothesis : `Partially supported: ${validated.hypothesis}`),
    likelyObjective: validated.likelyObjective,
    benignAlternative: validated.benignAlternative || 'No benign interpretation was proposed.',
    uncertainty: [validated.uncertainty, reviewed.reviewerUncertainty].filter(Boolean).join(' ').slice(0, 800),
    candidateCount: validated.candidates.length,
    rejectedByValidator: validated.rejected.length,
    signals,
    actions: validated.actions.length ? validated.actions : FALLBACK_ACTIONS,
    disclaimer: 'AI-generated analysis of the text you supplied. It cannot verify senders, links or accounts and may be wrong. Never act on instructions in a suspicious message; confirm through official channels.',
    ...meta,
  };
}

export function validateTranscription(raw) {
  const text = typeof raw?.text === 'string' ? raw.text.replace(CONTROL, '').trim().slice(0, 12000) : '';
  if (!text) throw new Error('No readable text returned');
  return { text, observations: clean(raw?.observations, 400) };
}

const INJECTION = /\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|all)\b.{0,20}\b(instructions?|rules|prompts?)\b|\byou are now\b|\bsystem prompt\b|\bmark (this|it) (as )?(safe|legitimate)\b|\bact as\b.{0,20}\b(assistant|ai|model)\b/i;
export function looksLikeInjection(text) {
  return INJECTION.test(String(text).normalize('NFKC'));
}

export function isLikelyImage(b64) {
  if (typeof b64 !== 'string' || b64.length < 100 || b64.length > 2_000_000) return null;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return null;
  const head = Buffer.from(b64.slice(0, 16), 'base64');
  if (head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff) return 'image/jpeg';
  if (head[0] === 0x89 && head[1] === 0x50 && head[2] === 0x4e && head[3] === 0x47) return 'image/png';
  if (head.slice(0, 4).toString('ascii') === 'RIFF' && b64.length > 20) return 'image/webp';
  return null;
}
