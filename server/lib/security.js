'use strict';

const crypto = require('node:crypto');

function hmac(secret, value) {
  return crypto.createHmac('sha256', secret).update(value).digest('base64url');
}

/** value.signature — tamper-proof cookie payload. */
function sign(secret, value) {
  return `${value}.${hmac(secret, value)}`;
}

function unsign(secret, signed) {
  if (typeof signed !== 'string') return null;
  const i = signed.lastIndexOf('.');
  if (i <= 0) return null;
  const value = signed.slice(0, i);
  const expected = Buffer.from(hmac(secret, value));
  const actual = Buffer.from(signed.slice(i + 1));
  if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) return null;
  return value;
}

function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

/** IPs are never stored in clear text. */
function hashIp(secret, ip) {
  return hmac(secret, `ip:${ip || 'unknown'}`).slice(0, 22);
}

function randomToken(bytes = 24) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    if (!k) continue;
    try {
      out[k] = decodeURIComponent(part.slice(i + 1).trim());
    } catch {
      out[k] = part.slice(i + 1).trim();
    }
  }
  return out;
}

function cookieHeader(name, value, { maxAgeSec, secure, path = '/' } = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, `Path=${path}`, 'HttpOnly', 'SameSite=Lax'];
  if (maxAgeSec !== undefined) parts.push(`Max-Age=${maxAgeSec}`);
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

// HWID as produced by executors: hex / uuid / base64-ish strings.
const HWID_RE = /^[A-Za-z0-9\-_.:{}]{8,128}$/;
function isValidHwid(hwid) {
  return typeof hwid === 'string' && HWID_RE.test(hwid);
}

module.exports = { hmac, sign, unsign, safeEqual, hashIp, randomToken, parseCookies, cookieHeader, isValidHwid };
