// Best-effort per-instance sliding-window limiter. Serverless instances do not share
// memory, so this is abuse damping, not a hard quota (documented in SECURITY.md).
const buckets = new Map();

export function rateLimit(key, limit, windowMs, now = Date.now()) {
  const arr = (buckets.get(key) || []).filter((t) => now - t < windowMs);
  if (arr.length >= limit) {
    buckets.set(key, arr);
    return { ok: false, retryAfter: Math.ceil((windowMs - (now - arr[0])) / 1000) };
  }
  arr.push(now);
  buckets.set(key, arr);
  if (buckets.size > 5000) buckets.delete(buckets.keys().next().value);
  return { ok: true };
}

export function _resetRateLimits() { buckets.clear(); }
