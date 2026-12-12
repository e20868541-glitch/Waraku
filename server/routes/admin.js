'use strict';

const express = require('express');
const { validateAppearance } = require('../lib/ui-appearance');
const { hmac, randomToken, parseCookies, cookieHeader, safeEqual, isValidHwid } = require('../lib/security');
const { wrap } = require('../lib/wrap');
const { ASSET_PATH, validGameId, assetUpload, sendAsset } = require('../lib/assets');

const ADMIN_COOKIE = 'wk_admin';
const ADMIN_TTL_SEC = 12 * 3600;
const LOGIN_WINDOW_MS = 15 * 60_000;

function adminRouter({ db, cfg, keys, content, now = () => Date.now() }) {
  const r = express.Router();
  const json = express.json({ limit: '8kb' });
  const scriptJson = express.json({ limit: '4mb' });
  const secure = cfg.production || cfg.publicUrl.startsWith('https://');
  r.use((req, res, next) => {
    res.set('Cache-Control', 'private, no-store');
    next();
  });

  function sessionId(token) {
    return hmac(cfg.sessionSecret, JSON.stringify(['admin', cfg.adminPassword, token]));
  }

  function requestSession(req) {
    const token = parseCookies(req.headers.cookie)[ADMIN_COOKIE];
    return typeof token === 'string' && /^[A-Za-z0-9_-]{43}$/.test(token) ? sessionId(token) : null;
  }

  async function isAdmin(req) {
    const id = requestSession(req);
    return Boolean(id && (await db.q('admin_session_get', [id, now()])).length);
  }

  function requireJson(req, res, next) {
    if (['cross-site', 'same-site'].includes(req.get('Sec-Fetch-Site'))) {
      return res.status(403).json({ ok: false, error: 'wrong_origin' });
    }
    if (!req.is('application/json')) {
      return res.status(415).json({ ok: false, error: 'json_required' });
    }
    next();
  }

  r.post('/login', requireJson, json, wrap(async (req, res) => {
    if (!cfg.adminPassword) return res.status(503).json({ ok: false, error: 'admin_disabled' });
    const time = now();
    const [window] = await db.q('admin_login_attempt', [req.ipHash, time + LOGIN_WINDOW_MS, time]);
    if (Number(window.attempts) > 10) {
      return res.set('Retry-After', String(Math.ceil((Number(window.expires_at) - time) / 1000)))
        .status(429).json({ ok: false, error: 'rate_limited' });
    }
    if (!safeEqual(String(req.body?.password || ''), cfg.adminPassword)) {
      return res.status(401).json({ ok: false, error: 'wrong_password' });
    }
    const token = randomToken(32);
    await db.q('admin_session_insert', [sessionId(token), time + ADMIN_TTL_SEC * 1000]);
    res.setHeader('Set-Cookie', cookieHeader(ADMIN_COOKIE, token, { maxAgeSec: ADMIN_TTL_SEC, secure }));
    res.json({ ok: true });
  }));

  r.post('/logout', requireJson, wrap(async (req, res) => {
    const id = requestSession(req);
    if (id) await db.q('admin_session_delete', [id]);
    res.setHeader('Set-Cookie', cookieHeader(ADMIN_COOKIE, '', { maxAgeSec: 0, secure }));
    res.json({ ok: true });
  }));

  r.get('/me', wrap(async (req, res) => res.json({ ok: true, admin: await isAdmin(req) })));

  r.use(wrap(async (req, res, next) => {
    if (!(await isAdmin(req))) return res.status(401).json({ ok: false, error: 'unauthorized' });
    if (['GET', 'HEAD'].includes(req.method)) return next();
    requireJson(req, res, next);
  }));

  r.get('/stats', wrap(async (req, res) => res.json({ ok: true, ...(await keys.stats()) })));

  r.get('/config', (req, res) => {
    res.json({
      ok: true,
      publicUrl: cfg.publicUrl,
      keyPrefix: cfg.keyPrefix,
      turnstile: cfg.turnstileTestMode ? 'test' : 'on',
      linkvertise: cfg.linkvertiseDevMode ? 'test' : cfg.linkvertiseUserId ? 'dynamic' : 'static',
      antiBypass: cfg.linkvertiseApiToken ? 'on' : 'off',
      linkvertiseMinSeconds: cfg.linkvertiseMinSeconds,
      database: cfg.supabaseUrl ? 'supabase' : 'sqlite',
    });
  });

  // ── site settings ──────────────────────────────────────────────────
  r.get('/settings', wrap(async (req, res) => {
    const s = await content.settings();
    res.json({ ok: true, settings: {
      discord_url: s.discordUrl, announcement: s.announcement, executors: s.executorsText,
      key_hours: s.keyHours, checkpoints: s.checkpoints, max_keys_per_ip: s.maxKeysPerIp, keys_enabled: s.keysEnabled ? '1' : '0',
    } });
  }));
  r.put('/settings', json, wrap(async (req, res) => {
    await content.saveSettings(req.body || {});
    res.json({ ok: true });
  }));

  r.get('/ui-appearance', wrap(async (req, res) => {
    res.json({ ok: true, appearance: (await content.settings()).uiAppearance });
  }));

  r.put('/ui-appearance', json, wrap(async (req, res) => {
    const appearance = validateAppearance(req.body);
    if (!appearance) return res.status(400).json({ ok: false, error: 'invalid_ui_appearance' });
    await content.saveAppearance(appearance);
    res.json({ ok: true, appearance });
  }));

  const assetJson = express.json({ limit: '1400kb' });
  r.get('/assets', wrap(async (req, res) => {
    res.json({ ok: true, assets: await db.q('asset_list') });
  }));

  r.put('/assets/:gameId/:slug', assetJson, wrap(async (req, res) => {
    const gameId = Number(req.params.gameId);
    const { slug } = req.params;
    if (!validGameId(gameId)) return res.status(400).json({ ok: false, error: 'invalid_asset' });
    const data = req.body?.data;
    const asset = assetUpload(slug, data);
    if (!asset) return res.status(400).json({ ok: false, error: 'invalid_asset' });
    const [saved] = await db.q('asset_put', [gameId, slug, asset.mime, data, asset.sha256, asset.size, now()]);
    if (!saved) return res.status(404).json({ ok: false, error: 'not_found' });
    res.json({ ok: true, asset: saved });
  }));

  r.patch('/assets/:gameId/:slug', json, wrap(async (req, res) => {
    const gameId = Number(req.params.gameId);
    const { slug } = req.params;
    const enabled = req.body?.enabled;
    if (!validGameId(gameId) || !ASSET_PATH.test(slug) || typeof enabled !== 'boolean') {
      return res.status(400).json({ ok: false, error: 'invalid_asset' });
    }
    const [changed] = await db.q('asset_enabled', [gameId, slug, enabled, now()]);
    if (!changed) return res.status(404).json({ ok: false, error: 'not_found' });
    res.json({ ok: true });
  }));

  r.get('/assets/:gameId/:slug', wrap(async (req, res) => {
    const gameId = Number(req.params.gameId);
    const { slug } = req.params;
    if (!validGameId(gameId) || !ASSET_PATH.test(slug)) return res.sendStatus(404);
    const [asset] = await db.q('asset_admin_read', [gameId, slug]);
    if (!asset) return res.sendStatus(404);
    sendAsset(res, asset, slug);
  }));

  // ── games & scripts ────────────────────────────────────────────────
  r.get('/games', wrap(async (req, res) => res.json({ ok: true, games: await content.adminGames() })));
  r.get('/games/:id', wrap(async (req, res) => {
    const g = await content.getGame(req.params.id);
    if (!g) return res.status(404).json({ ok: false, error: 'not_found' });
    res.setHeader('Cache-Control', 'no-store');
    res.json({ ok: true, game: g });
  }));
  r.post('/games', scriptJson, wrap(async (req, res) => res.json({ ok: true, id: await content.createGame(req.body || {}) })));
  r.put('/games/:id', scriptJson, wrap(async (req, res) => {
    const ok = await content.updateGame(req.params.id, req.body || {});
    res.status(ok ? 200 : 404).json({ ok });
  }));
  r.delete('/games/:id', wrap(async (req, res) => {
    const ok = await content.deleteGame(req.params.id);
    res.status(ok ? 200 : 404).json({ ok });
  }));

  // ── changelog ──────────────────────────────────────────────────────
  r.get('/changelog', wrap(async (req, res) => res.json({ ok: true, entries: await content.changelog() })));
  r.post('/changelog', json, wrap(async (req, res) => {
    await content.addChangelog(req.body || {});
    res.json({ ok: true });
  }));
  r.delete('/changelog/:id', wrap(async (req, res) => {
    const ok = await content.deleteChangelog(req.params.id);
    res.status(ok ? 200 : 404).json({ ok });
  }));

  // ── script load log (leak tracing) ─────────────────────────────────
  r.get('/loads', wrap(async (req, res) => {
    const search = String(req.query.search || '').trim().toLowerCase();
    if (search && !/^[0-9a-f]{1,12}$/.test(search)) return res.status(400).json({ ok: false, error: 'bad_fingerprint' });
    res.json({ ok: true, loads: await content.loads(search, 200) });
  }));

  r.post('/keys/search', json, wrap(async (req, res) => {
    const body = req.body || {};
    const limit = Math.min(200, Math.max(1, Number.parseInt(body.limit, 10) || 50));
    const offset = Math.max(0, Number.parseInt(body.offset, 10) || 0);
    const type = ['free', 'premium', 'lifetime'].includes(body.type) ? body.type : '';
    const status = ['active', 'expired', 'revoked'].includes(body.status) ? body.status : '';
    const search = String(body.search || '').slice(0, 128);
    res.json({ ok: true, ...await keys.list({ search, type, status, limit, offset }) });
  }));

  r.post('/keys', json, wrap(async (req, res) => {
    const type = req.body?.type === 'lifetime' ? 'lifetime' : 'premium';
    const count = Math.min(500, Math.max(1, Number(req.body?.count) || 1));
    const durationHours = type === 'lifetime' ? null : Math.min(24 * 3650, Math.max(1, Number(req.body?.durationHours) || 24 * 30));
    const note = req.body?.note ? String(req.body.note).slice(0, 200) : null;
    res.json({ ok: true, keys: await keys.createKeys({ type, durationHours, count, note }) });
  }));

  r.param('keyId', (req, res, next, value) => {
    const id = /^\d+$/.test(value) ? Number(value) : 0;
    if (!Number.isSafeInteger(id) || id < 1) return res.status(404).json({ ok: false, error: 'not_found' });
    req.keyId = id;
    next();
  });

  r.post('/keys/:keyId/revoke', json, wrap(async (req, res) => {
    const ok = await keys.setRevoked(req.keyId, req.body?.revoked !== false);
    res.status(ok ? 200 : 404).json({ ok });
  }));

  r.post('/keys/:keyId/reset-hwid', wrap(async (req, res) => {
    const ok = await keys.resetHwid(req.keyId);
    res.status(ok ? 200 : 404).json({ ok });
  }));

  r.delete('/keys/:keyId', wrap(async (req, res) => {
    const ok = await keys.remove(req.keyId);
    res.status(ok ? 200 : 404).json({ ok });
  }));

  r.get('/blacklist', wrap(async (req, res) => res.json({ ok: true, entries: await keys.blacklistList() })));

  r.post('/blacklist', json, wrap(async (req, res) => {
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

async function purgeAdminState(db, now) {
  await db.q('admin_session_purge', [now]);
  await db.q('admin_login_purge', [now]);
}

module.exports = { adminRouter, purgeAdminState };
