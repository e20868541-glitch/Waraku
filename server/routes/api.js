'use strict';

const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const { isValidHwid, randomToken, safeEqual } = require('../lib/security');
const { rateLimit } = require('../lib/rateLimit');
const { wrap } = require('../lib/wrap');

const MESSAGES = {
  valid: 'Key is valid',
  invalid: 'Key not found',
  expired: 'Key expired, get a new one',
  revoked: 'Key was revoked',
  hwid_mismatch: 'Key is bound to another device',
  blacklisted: 'This device is blacklisted',
};

const HOUR_MS = 3600_000;
// Reload message for a spent/expired/forged token — the loader shows it and retries.
const RELOAD = 'Session expired, reload the script';

/**
 * Strip Lua comments and dead whitespace from the loader before it is served.
 * Keeps the repository copy readable while the public copy gives nothing away:
 * no block header, no protocol notes, no "/api/v1/..." breadcrumbs in comments.
 * Only whole comment lines are removed, so string literals are never touched.
 */
function minifyLua(src) {
  const out = [];
  let inBlock = false;
  for (const raw of src.split('\n')) {
    const line = raw.trim();
    if (inBlock) {
      if (line.includes(']]')) inBlock = false;
      continue;
    }
    if (line.startsWith('--[[')) {
      if (!line.includes(']]')) inBlock = true;
      continue;
    }
    if (line === '' || line.startsWith('--')) continue;
    out.push(line);
  }
  return out.join('\n') + '\n';
}

/** Public API consumed by the Lua loader and the landing page. */
function apiRouter({ db, cfg, keys, content, rootDir, now = () => Date.now() }) {
  const r = express.Router();

  const loadstring = `loadstring(game:HttpGet("${cfg.publicUrl}/loader.lua"))()`;
  const limit = (opts) => rateLimit({ db, now, ...opts });

  const readKeyHwid = (src) => ({
    key: String(src.key || '').trim().toUpperCase().slice(0, 64),
    hwid: String(src.hwid || '').trim(),
  });

  const validate = wrap(async (req, res) => {
    const src = req.method === 'GET' ? req.query : req.body || {};
    const { key, hwid } = readKeyHwid(src);
    if (!key || !isValidHwid(hwid)) {
      return res.status(400).json({ ok: false, valid: false, status: 'bad_request', message: 'key and hwid are required' });
    }
    const { status, key: row } = await keys.validate(key, hwid);
    const out = { ok: true, valid: status === 'valid', status, message: MESSAGES[status] };
    if (row && status === 'valid') {
      out.type = row.type;
      out.expiresAt = row.expires_at == null ? null : Number(row.expires_at);
      out.remainingSeconds = row.expires_at == null ? null : Math.max(0, Math.floor((Number(row.expires_at) - now()) / 1000));
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json(out);
  });

  /**
   * Step 1 of script delivery. The loader sends key + HWID in the POST body
   * (never in a shareable URL) and gets back a short-lived, single-use token.
   * A wrong key is refused here and logged, so it never reaches the code path.
   */
  const challenge = wrap(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const { key, hwid } = readKeyHwid(req.body || {});
    const placeId = /^\d{1,20}$/.test(String((req.body || {}).place || '')) ? String(req.body.place) : '';
    if (!key || !isValidHwid(hwid)) {
      return res.status(400).json({ ok: false, status: 'bad_request', message: 'key and hwid are required' });
    }
    const v = await keys.validate(key, hwid);
    if (v.status !== 'valid') {
      await content.logLoad({ key, hwid, placeId, ok: false, reason: v.status, ipHash: req.ipHash });
      return res.status(403).json({ ok: false, status: v.status, message: MESSAGES[v.status] || 'Key is not valid' });
    }
    const token = randomToken(32);
    const ttlMs = cfg.scriptTokenTtlSeconds * 1000;
    await db.q('token_insert', [token, key, hwid, placeId || null, req.ipHash, now(), now() + ttlMs]);
    res.json({ ok: true, token, expiresIn: cfg.scriptTokenTtlSeconds });
  });

  /**
   * Step 2. The single-use token is spent for the script. The key is re-checked
   * (it may have been revoked between the two steps), per-key abuse caps apply,
   * and every served copy carries a license watermark tied to the key and is
   * logged — a leaked dump traces back to one key, which can then be revoked.
   */
  const script = wrap(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.type('text/plain');
    const token = String((req.body || {}).token || '').trim();
    if (!/^[A-Za-z0-9_-]{16,128}$/.test(token)) return res.status(400).send(`--WARAKU:ERR ${RELOAD}\n`);

    const [tok] = await db.q('token_consume', [token, now()]);
    if (!tok) return res.status(403).send(`--WARAKU:ERR ${RELOAD}\n`);

    const key = String(tok.key);
    const hwid = String(tok.hwid);
    const placeId = tok.place ? String(tok.place) : '';

    const deny = async (status, message, extra = {}) => {
      await content.logLoad({ key, hwid, placeId, ok: false, reason: message, ipHash: req.ipHash, ...extra });
      res.status(status).send(`--WARAKU:ERR ${message}\n`);
    };

    // A token is bound to the network it was issued on; a sniffed token from
    // elsewhere is refused.
    if (tok.ip_hash && !safeEqual(tok.ip_hash, req.ipHash)) return deny(403, RELOAD);

    const v = await keys.validate(key, hwid);
    if (v.status !== 'valid') return deny(403, MESSAGES[v.status] || 'Key is not valid');

    // ── per-key abuse caps (one leaked key can't drain the catalog) ──
    const since = now() - HOUR_MS;
    const [{ n: recent }] = await db.q('loads_key_recent', [key, since]);
    if (Number(recent) >= cfg.scriptMaxPerKeyPerHour) {
      return deny(429, 'Too many script loads on this key, slow down');
    }

    const game = await content.scriptForPlace(placeId);
    if (!game) return deny(404, 'This game is not supported yet');
    if (game.status === 'updating') return deny(503, `${game.name} is being updated, try again later`, { gameId: game.id });
    if (!game.script.trim()) return deny(503, `${game.name} has no script yet`, { gameId: game.id });

    // Distinct-games cap: only trips on a genuinely new game beyond the limit,
    // so re-loading an already-served game is never blocked by it.
    const [{ n: distinct }] = await db.q('loads_key_distinct', [key, since]);
    if (Number(distinct) >= cfg.scriptMaxDistinctPerKeyPerHour) {
      const [{ n: seen }] = await db.q('loads_key_has_game', [key, game.id, since]);
      if (!Number(seen)) return deny(429, 'Too many different scripts on this key, slow down', { gameId: game.id });
    }

    const fp = content.fingerprint(key);
    await content.logLoad({ key, hwid, fp, gameId: game.id, placeId, ok: true, ipHash: req.ipHash });
    res.send(
      `--WARAKU:OK\n` +
      `-- Waraku Hub | ${game.name} v${game.version} | license ${fp}\n` +
      `-- Every copy carries the license tag of the key that loaded it.\n` +
      `local __WARAKU_LICENSE = "${fp}"\n` +
      game.script,
    );
  });

  const site = async () => {
    const [s, games, changelog] = await Promise.all([content.settings(), content.publicGames(), content.changelog()]);
    return {
      name: 'Waraku Hub',
      loadstring,
      discord: s.discordUrl,
      announcement: s.announcement,
      executors: s.executors,
      keyDurationHours: s.keyHours,
      checkpoints: s.checkpoints,
      keysEnabled: s.keysEnabled,
      games,
      changelog,
    };
  };

  const v1 = express.Router();
  v1.use(express.json({ limit: '8kb' }));

  // Key validation: hit often by loaders, so a roomy per-IP window.
  v1.get('/key/validate', limit({ windowMs: 60_000, max: 60, name: 'validate' }), validate);
  v1.post('/key/validate', limit({ windowMs: 60_000, max: 60, name: 'validate' }), validate);

  // Two-step script delivery, both steps rate-limited per IP.
  v1.post('/script/challenge', limit({ windowMs: 60_000, max: 30, name: 'challenge' }), challenge);
  v1.post('/script', limit({ windowMs: 60_000, max: 30, name: 'script' }), script);
  // Old loaders (cached before this update) hit these; tell them to reload.
  const retire = (req, res) => res.type('text/plain').status(410).send('--WARAKU:ERR Loader updated, reload the script\n');
  v1.get('/script', retire);

  v1.get('/key/link', (req, res) => {
    const hwid = String(req.query.hwid || '').trim();
    if (!isValidHwid(hwid)) return res.status(400).json({ ok: false, error: 'bad_hwid' });
    res.json({ ok: true, url: `${cfg.publicUrl}/getkey?hwid=${encodeURIComponent(hwid)}` });
  });

  // Everything the landing page shows, in one request. Cached at the edge, so no
  // per-request DB limiter here.
  v1.get('/site', wrap(async (req, res) => {
    res.setHeader('Cache-Control', 'public, max-age=0, s-maxage=10');
    res.json({ ok: true, ...(await site()) });
  }));

  v1.get('/info', wrap(async (req, res) => {
    const s = await site();
    res.json({ ok: true, name: s.name, loadstring, discord: s.discord, keyDurationHours: s.keyDurationHours, checkpoints: s.checkpoints });
  }));

  v1.get('/stats', wrap(async (req, res) => {
    const s = await keys.stats();
    res.setHeader('Cache-Control', 'public, max-age=30, s-maxage=30');
    res.json({ ok: true, activeKeys: s.activeKeys, issued24h: s.issued24h, validations24h: s.validations24h });
  }));

  v1.get('/games', wrap(async (req, res) => res.json({ ok: true, games: await content.publicGames() })));
  v1.get('/changelog', wrap(async (req, res) => res.json({ ok: true, entries: await content.changelog() })));

  r.use('/api/v1', v1);

  // Loader with this site's URL baked in. Minified and stripped of comments;
  // holds no secrets — scripts come from /api/v1/script.
  const loaderSrc = minifyLua(fs.readFileSync(path.join(rootDir, 'lua', 'loader.lua'), 'utf8'));
  r.get('/loader.lua', wrap(async (req, res) => {
    const s = await content.settings();
    res.type('text/plain');
    res.setHeader('Cache-Control', 'public, max-age=0, s-maxage=60');
    res.send(loaderSrc.replaceAll('{{PUBLIC_URL}}', cfg.publicUrl).replaceAll('{{DISCORD_URL}}', s.discordUrl));
  }));

  return r;
}

module.exports = { apiRouter, minifyLua };
