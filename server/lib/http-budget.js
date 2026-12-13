'use strict';

const { hmac } = require('./security');

const WINDOW_MS = 60_000;
const LIMITS = {
  script: { ip: 15, key: 6, device: 6 },
  session: { ip: 60, key: 12, device: 12 },
};

function createHttpBudget(db, secret, now) {
  return async function checkBudget(route, identities, res) {
    const time = now();
    const windowEnd = time - time % WINDOW_MS + WINDOW_MS;
    const entries = Object.entries(identities).map(([scope, id]) => ({
      scope, limit: LIMITS[route][scope], id: hmac(secret, JSON.stringify(['http-budget', route, scope, id])),
    }));
    const rows = await db.q('http_budget', [entries.map(({ id, limit }) => ({ id, limit })), windowEnd]);
    if (rows.length !== entries.length) throw new Error('incomplete HTTP budget result');
    const blocked = entries.filter(({ id, limit }) => {
      const row = rows.find((item) => item.id === id);
      if (!row || !Number.isInteger(row.hits) || row.hits < 1) throw new Error('invalid HTTP budget result');
      return row.hits > limit;
    });
    if (!blocked.length) return true;
    const firstBlocked = blocked.filter(({ id, limit }) => rows.find((item) => item.id === id).hits === limit + 1);
    if (firstBlocked.length) {
      console.warn('waraku_http_rate_limited', { route, scopes: firstBlocked.map(({ scope }) => scope) });
    }
    res.set({ 'Retry-After': String(Math.ceil((windowEnd - time) / 1000)), 'Cache-Control': 'private, no-store' });
    if (route === 'script') res.status(429).type('text/plain').send('--WARAKU:ERR Too many requests. Try again shortly.\n');
    else res.status(429).json({ ok: false, error: 'rate_limited' });
    return false;
  };
}

module.exports = { createHttpBudget };
