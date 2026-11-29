'use strict';

/** Small in-memory fixed-window limiter. Good enough for one process. */
function rateLimit({ windowMs, max, name = 'rl' }) {
  const hits = new Map();
  const timer = setInterval(() => {
    const t = Date.now();
    for (const [k, v] of hits) if (v.reset <= t) hits.delete(k);
  }, windowMs);
  timer.unref();

  return function limiter(req, res, next) {
    const k = `${name}:${req.ip}`;
    const t = Date.now();
    let e = hits.get(k);
    if (!e || e.reset <= t) {
      e = { n: 0, reset: t + windowMs };
      hits.set(k, e);
    }
    e.n++;
    if (e.n > max) {
      res.setHeader('Retry-After', Math.ceil((e.reset - t) / 1000));
      return res.status(429).json({ ok: false, error: 'rate_limited' });
    }
    next();
  };
}

module.exports = { rateLimit };
