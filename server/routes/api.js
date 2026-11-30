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
function apiRouter({ cfg, keys, rootDir, now = () => Date.now() }) {
  const r = express.Router();
  r.use(express.json({ limit: '8kb' }));

  const gamesPath = path.join(rootDir, 'data', 'games.json');
  const changelogPath = path.join(rootDir, 'data', 'changelog.json');
  const readJson = (p) => {
    try {
      return JSON.parse(fs.readFileSync(p, 'utf8'));
    } catch {
      return [];
    }
  };

  const validate = wrap(async (req, res) => {
    const src = req.method === 'GET' ? req.query : req.body || {};
    const key = String(src.key || '').trim();
    const hwid = String(src.hwid || '').trim();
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

  const v1 = express.Router();
  v1.use(rateLimit({ windowMs: 60_000, max: 60, name: 'api' }));
  v1.get('/key/validate', validate);
  v1.post('/key/validate', validate);

  v1.get('/key/link', (req, res) => {
    const hwid = String(req.query.hwid || '').trim();
    if (!isValidHwid(hwid)) return res.status(400).json({ ok: false, error: 'bad_hwid' });
    res.json({ ok: true, url: `${cfg.publicUrl}/getkey?hwid=${encodeURIComponent(hwid)}` });
  });

  v1.get('/info', (req, res) => {
    res.json({
      ok: true,
      name: 'Waraku Hub',
      keyDurationHours: cfg.keyDurationHours,
      checkpoints: cfg.checkpoints,
      discord: cfg.discordUrl,
      scriptUrl: cfg.scriptUrl,
      loadstring: `loadstring(game:HttpGet("${cfg.publicUrl}/loader.lua"))()`,
    });
  });

  v1.get('/stats', wrap(async (req, res) => {
    const s = await keys.stats();
    res.setHeader('Cache-Control', 'public, max-age=30, s-maxage=30');
    res.json({ ok: true, activeKeys: s.activeKeys, issued24h: s.issued24h, validations24h: s.validations24h });
  }));

  v1.get('/games', (req, res) => res.json({ ok: true, games: readJson(gamesPath) }));
  v1.get('/changelog', (req, res) => res.json({ ok: true, entries: readJson(changelogPath) }));

  r.use('/api/v1', v1);

  // Loader with this site's URL baked in.
  r.get('/loader.lua', (req, res) => {
    const src = fs.readFileSync(path.join(rootDir, 'lua', 'loader.lua'), 'utf8')
      .replaceAll('{{PUBLIC_URL}}', cfg.publicUrl)
      .replaceAll('{{SCRIPT_URL}}', cfg.scriptUrl)
      .replaceAll('{{DISCORD_URL}}', cfg.discordUrl);
    res.type('text/plain').send(src);
  });

  return r;
}

module.exports = { apiRouter };
