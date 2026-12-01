'use strict';

const { hmac, sign, unsign, safeEqual } = require('./security');
const LEASE_MS = 40_000;

function createLeases(secret) {
  const signingKey = hmac(secret, 'waraku:runtime-lease:v1');
  const scope = (hwid) => hmac(signingKey, hwid);

  function issue({ keyId, gameId, version, place, hwid, keyExpiresAt }, now) {
    const expiresAt = Math.min(now + LEASE_MS, keyExpiresAt == null ? Infinity : Number(keyExpiresAt));
    const ttl = expiresAt - now;
    if (!Number.isSafeInteger(ttl) || ttl <= 0) return null;
    const value = Buffer.from(JSON.stringify([keyId, gameId, version, place, scope(hwid), expiresAt])).toString('base64url');
    return { token: sign(signingKey, value), ttl };
  }

  function verify(token, hwid, now) {
    if (typeof token !== 'string' || token.length > 512 || !/^[\w-]+\.[\w-]+$/.test(token)) return null;
    const value = unsign(signingKey, token);
    if (!value) return null;
    try {
      const [keyId, gameId, version, place, device, expiresAt] = JSON.parse(Buffer.from(value, 'base64url').toString('utf8'));
      if (![keyId, gameId, version, expiresAt].every((n) => Number.isSafeInteger(n) && n > 0)
          || typeof place !== 'string' || !/^\d{1,20}$/.test(place)
          || !safeEqual(device, scope(hwid)) || expiresAt <= now) return null;
      return { keyId, gameId, version, place, hwid };
    } catch {
      return null;
    }
  }

  return { issue, verify };
}

module.exports = { createLeases };
