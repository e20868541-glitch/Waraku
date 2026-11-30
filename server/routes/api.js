'use strict';

const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const { isValidHwid } = require('../lib/security');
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

/** Public API consumed by the Lua loader and the landing page. */
function apiRouter({ cfg, keys, content, rootDir, now = () => Date.now() }) {
  const r = express.Router();

  const loadstring = `loadstring(game:HttpGet("${cfg.publicUrl}/loader.lua"))()`;

  const readKeyHwid = (req) => {
    const src = req.body || {};
    return { key: String(src.key || '').trim().toUpperCase().slice(0, 64), hwid: String(src.hwid || '').trim(), src };
  };

  const validate = wrap(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const { key, hwid } = readKeyHwid(req);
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
    res.json(out);
  });

  /**
   * The only way a script leaves the server. Needs a valid key bound to this
   * HWID. Every copy is watermarked with a fingerprint of the key and logged,
   * so a leaked dump can be traced back to the key and revoked.
   * Response is Lua text; the first line tells the loader what happened.
   */
  const script = wrap(async (req, res) => {
    const { key, hwid, src } = readKeyHwid(req);
    const placeId = /^\d{1,20}$/.test(String(src.place || '')) ? String(src.place) : '';
    res.setHeader('Cache-Control', 'no-store');
    res.type('text/plain');
    const deny = async (status, message, extra = {}) => {
      await content.logLoad({ placeId, ok: false, reason: message, ipHash: req.ipHash, ...extra });
      res.status(status).send(`--WARAKU:ERR ${message}\n`);
    };

    if (!key || !isValidHwid(hwid)) return deny(400, 'Key and device are required');
    const v = await keys.validate(key, hwid);
    if (v.status !== 'valid') return deny(403, MESSAGES[v.status] || 'Key is not valid');

    const game = await content.scriptForPlace(placeId);
    if (!game) return deny(404, 'This game is not supported yet');
    if (game.status === 'updating') return deny(503, `${game.name} is being updated, try again later`, { gameId: game.id });
    if (!game.script.trim()) return deny(503, `${game.name} has no script yet`, { gameId: game.id });

    const fp = content.fingerprint(key);
    await content.logLoad({ fp, keyId: v.key.id, gameId: game.id, placeId, ok: true, ipHash: req.ipHash });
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
  v1.use(rateLimit({ windowMs: 60_000, max: 60, name: 'api' }));
  const postOnly = (req, res) => res.set({ 'Cache-Control': 'no-store', Allow: 'POST' })
    .status(405).json({ ok: false, error: 'post_required' });
  v1.get('/key/validate', postOnly);
  v1.post('/key/validate', validate);
  v1.get('/script', postOnly);
  v1.post('/script', rateLimit({ windowMs: 60_000, max: 15, name: 'script' }), script);

  v1.get('/key/link', postOnly);
  v1.post('/key/link', (req, res) => {
    const hwid = String(req.body?.hwid || '').trim();
    if (!isValidHwid(hwid)) return res.status(400).json({ ok: false, error: 'bad_hwid' });
    res.set('Cache-Control', 'no-store');
    res.json({ ok: true, url: `${cfg.publicUrl}/getkey#hwid=${encodeURIComponent(hwid)}` });
  });

  // Everything the landing page shows, in one request.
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

  // Loader with this site's URL baked in. Holds no secrets: scripts come from /api/v1/script.
  const loaderSrc = fs.readFileSync(path.join(rootDir, 'lua', 'loader.lua'), 'utf8');
  r.get('/loader.lua', wrap(async (req, res) => {
    res.vary('Accept');
    res.setHeader('Cache-Control', 'no-store');
    if (req.accepts(['text/plain', 'text/html']) === 'text/html') return res.redirect(302, '/');

    const s = await content.settings();
    res.type('text/plain');
    res.setHeader('Content-Disposition', 'attachment; filename="loader.lua"');
    res.send(loaderSrc.replaceAll('{{PUBLIC_URL}}', cfg.publicUrl).replaceAll('{{DISCORD_URL}}', s.discordUrl));
  }));

  return r;
}

module.exports = { apiRouter };
