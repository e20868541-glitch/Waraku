'use strict';

/**
 * Distributed fixed-window rate limiter.
 *
 * The old version kept counters in a per-process Map. On Vercel every request
 * can hit a fresh serverless instance, so those counters reset constantly and
 * the limit was never really enforced. This one keeps the window in the shared
 * database (one atomic upsert per request via the `rl_hit` statement), so a
 * limit holds across every instance.
 *
 *   rateLimit({ db, windowMs, max, name, now, by })
 *     by(req) → subject string (defaults to the client IP hash, falls back to req.ip)
 *
 * Fails open: if the limiter query throws, the request is allowed through so a
 * transient DB hiccup never takes the whole site down.
 */
function rateLimit({ db, windowMs, max, name = 'rl', now = () => Date.now(), by } = {}) {
  const subject = by || ((req) => req.ipHash || req.ip || 'unknown');
  return async function limiter(req, res, next) {
    try {
      const bucket = `${name}:${subject(req)}`;
      const [row] = await db.q('rl_hit', [bucket, now(), windowMs]);
      const n = Number(row?.n ?? 0);
      const resetAt = Number(row?.reset_at ?? now() + windowMs);
      if (n > max) {
        res.setHeader('Retry-After', Math.max(1, Math.ceil((resetAt - now()) / 1000)));
        return res.status(429).json({ ok: false, error: 'rate_limited' });
      }
    } catch {
      // Fail open — never let a limiter outage block legitimate traffic.
    }
    next();
  };
}

module.exports = { rateLimit };
