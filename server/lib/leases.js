'use strict';

const { createCipheriv, createDecipheriv, createHmac, randomBytes } = require('node:crypto');
const { hmac, unsign, safeEqual } = require('./security');
const LEASE_MS = 40_000;
const PREFIX = 'v2.';
const CONTEXT = Buffer.from('waraku:runtime-lease:v2');

function createLeases(secret) {
  const signingKey = hmac(secret, 'waraku:runtime-lease:v1');
  const encryptionKey = createHmac('sha256', secret).update(CONTEXT).digest();
  const scope = (hwid) => hmac(signingKey, hwid);

  function issue({ keyId, gameId, version, place, hwid, keyExpiresAt }, now) {
    const expiresAt = Math.min(now + LEASE_MS, keyExpiresAt == null ? Infinity : Number(keyExpiresAt));
    const ttl = expiresAt - now;
    if (!Number.isSafeInteger(ttl) || ttl <= 0) return null;

    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', encryptionKey, nonce);
    cipher.setAAD(CONTEXT);
    const payload = JSON.stringify([keyId, gameId, version, place, scope(hwid), expiresAt]);
    const encrypted = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final()]);
    const token = PREFIX + Buffer.concat([nonce, cipher.getAuthTag(), encrypted]).toString('base64url');
    return { token, ttl };
  }

  function open(token) {
    if (!token.startsWith(PREFIX)) {
      // Active leases issued before deployment expire under the usual TTL.
      const legacy = unsign(signingKey, token);
      return legacy && Buffer.from(legacy, 'base64url').toString('utf8');
    }

    const encoded = token.slice(PREFIX.length);
    const packed = Buffer.from(encoded, 'base64url');
    if (packed.length <= 28 || packed.toString('base64url') !== encoded) return null;
    const decipher = createDecipheriv('aes-256-gcm', encryptionKey, packed.subarray(0, 12));
    decipher.setAAD(CONTEXT);
    decipher.setAuthTag(packed.subarray(12, 28));
    return Buffer.concat([decipher.update(packed.subarray(28)), decipher.final()]).toString('utf8');
  }

  function verify(token, hwid, now) {
    if (typeof token !== 'string' || token.length > 512 || !/^[\w-]+\.[\w-]+$/.test(token)) return null;
    try {
      const value = open(token);
      if (!value) return null;
      const [keyId, gameId, version, place, device, expiresAt] = JSON.parse(value);
      if (![keyId, gameId, version, expiresAt].every((n) => Number.isSafeInteger(n) && n > 0)
          || typeof place !== 'string' || !/^\d{1,20}$/.test(place)
          || !safeEqual(device, scope(hwid)) || expiresAt <= now || expiresAt - now > LEASE_MS) return null;
      return { keyId, gameId, version, place, hwid };
    } catch {
      return null;
    }
  }

  return { issue, verify };
}

module.exports = { createLeases };
