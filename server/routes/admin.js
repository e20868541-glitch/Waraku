'use strict';

const express = require('express');
const { sign, unsign, parseCookies, cookieHeader, safeEqual, isValidHwid } = require('../lib/security');
const { rateLimit } = require('../lib/rateLimit');
const { wrap } = require('../lib/wrap');

const ADMIN_COOKIE = 'wk_admin';
const ADMIN_TTL_SEC = 12 * 3600;

function adminRouter({ cfg, keys, now = () => Date.now() }) {
  const r = express.Router();
  r.use(express.json({ limit: '16kb' }));

  const secure = cfg.publicUrl.startsWith('https://');

  function isAdmin(req) {
    const v = unsign(cfg.sessionSecret, parseCookies(req.headers.cookie)[ADMIN_COOKIE]);
    if (!v || !v.startsWith('admin:')) return false;
    return Number(v.slice(6)) > now();
  }

  // Mutations must be JSON: blocks cross-site form posts (CSRF) on top of SameSite=Lax.
  function requireAdmin(req, res, next) {
    if (!isAdmin(req)) return res.status(401).json({ ok: false, error: 'unauthorized' });
    if (req.method !== 'GET' && !req.is('application/json')) {
      return res.status(415).json({ ok: false, error: 'json_required' });
    }
    next();
  }

  r.post('/login', rateLimit({ windowMs: 15 * 60_000, max: 10, name: 'login' }), (req, res) => {
    if (!cfg.adminPassword) return res.status(503).json({ ok: false, error: 'admin_disabled' });
    if (!safeEqual(String(req.body?.password || ''), cfg.adminPassword)) {
      return res.status(401).json({ ok: false, error: 'wrong_password' });
    }
    const exp = now() + ADMIN_TTL_SEC * 1000;
    res.setHeader('Set-Cookie', cookieHeader(ADMIN_COOKIE, sign(cfg.sessionSecret, `admin:${exp}`), { maxAgeSec: ADMIN_TTL_SEC, secure }));
    res.json({ ok: true });
  });

  r.post('/logout', (req, res) => {
    res.setHeader('Set-Cookie', cookieHeader(ADMIN_COOKIE, '', { maxAgeSec: 0, secure }));
    res.json({ ok: true });
  });

  r.get('/me', (req, res) => res.json({ ok: true, admin: isAdmin(req) }));

  r.use(requireAdmin);

  r.get('/stats', wrap(async (req, res) => res.json({ ok: true, ...(await keys.stats()) })));

  r.get('/config', (req, res) => {
    res.json({
      ok: true,
      publicUrl: cfg.publicUrl,
      keyPrefix: cfg.keyPrefix,
      keyDurationHours: cfg.keyDurationHours,
      maxKeysPerIpPerDay: cfg.maxKeysPerIpPerDay,
      checkpoints: cfg.checkpoints,
      turnstile: cfg.turnstileTestMode ? 'test keys' : 'configured',
      linkvertise: cfg.linkvertiseDevMode ? 'dev simulation' : cfg.linkvertiseUserId ? 'dynamic links' : 'static links',
      antiBypass: cfg.linkvertiseApiToken ? 'on' : 'off',
      linkvertiseMinSeconds: cfg.linkvertiseMinSeconds,
    });
  });

  r.get('/keys', wrap(async (req, res) => {
    const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 50));
    const offset = Math.max(0, Number(req.query.offset) || 0);
    const type = ['free', 'premium', 'lifetime'].includes(req.query.type) ? req.query.type : '';
    const status = ['active', 'expired', 'revoked'].includes(req.query.status) ? req.query.status : '';
    const search = String(req.query.search || '').slice(0, 128);
    res.json({ ok: true, ...await keys.list({ search, type, status, limit, offset }) });
  }));

  r.post('/keys', wrap(async (req, res) => {
    const type = req.body?.type === 'lifetime' ? 'lifetime' : 'premium';
    const count = Math.min(500, Math.max(1, Number(req.body?.count) || 1));
    const durationHours = type === 'lifetime' ? null : Math.min(24 * 3650, Math.max(1, Number(req.body?.durationHours) || 24 * 30));
    const note = req.body?.note ? String(req.body.note).slice(0, 200) : null;
    res.json({ ok: true, keys: await keys.createKeys({ type, durationHours, count, note }) });
  }));

  r.post('/keys/:key/revoke', wrap(async (req, res) => {
    const ok = await keys.setRevoked(req.params.key, req.body?.revoked !== false);
    res.status(ok ? 200 : 404).json({ ok });
  }));

  r.post('/keys/:key/reset-hwid', wrap(async (req, res) => {
    const ok = await keys.resetHwid(req.params.key);
    res.status(ok ? 200 : 404).json({ ok });
  }));

  r.delete('/keys/:key', wrap(async (req, res) => {
    const ok = await keys.remove(req.params.key);
    res.status(ok ? 200 : 404).json({ ok });
  }));

  r.get('/blacklist', wrap(async (req, res) => res.json({ ok: true, entries: await keys.blacklistList() })));

  r.post('/blacklist', wrap(async (req, res) => {
    const hwid = String(req.body?.hwid || '').trim();
    if (!isValidHwid(hwid)) return res.status(400).json({ ok: false, error: 'bad_hwid' });
    await keys.blacklistAdd(hwid, req.body?.reason ? String(req.body.reason).slice(0, 200) : null);
    res.json({ ok: true });
  }));

  r.delete('/blacklist/:hwid', wrap(async (req, res) => {
    const ok = await keys.blacklistRemove(req.params.hwid);
    res.status(ok ? 200 : 404).json({ ok });
  }));

  return r;
}

module.exports = { adminRouter };
