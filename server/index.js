'use strict';

const path = require('node:path');
const crypto = require('node:crypto');
const express = require('express');
const { loadConfig } = require('./config');
const { openDb } = require('./db');
const { createKeyStore } = require('./lib/keys');
const { hashIp } = require('./lib/security');
const { keyflowRouter } = require('./routes/keyflow');
const { apiRouter } = require('./routes/api');
const { adminRouter } = require('./routes/admin');

const ROOT = path.join(__dirname, '..');
const PUBLIC = path.join(ROOT, 'public');

function createApp({ cfg = loadConfig(), db, fetchImpl = fetch, now = () => Date.now() } = {}) {
  db = db || openDb(cfg.dbPath);
  const keys = createKeyStore(db, cfg, now);
  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', cfg.trustProxy ? 1 : false);

  app.use((req, res, next) => {
    // Cloudflare sends the real client IP in CF-Connecting-IP.
    const ip = (cfg.trustProxy && req.headers['cf-connecting-ip']) || req.ip;
    req.ipHash = hashIp(cfg.sessionSecret, ip);

    const nonce = crypto.randomBytes(16).toString('base64');
    res.locals.nonce = nonce;
    res.setHeader('Content-Security-Policy', [
      "default-src 'self'",
      `script-src 'self' 'nonce-${nonce}' https://challenges.cloudflare.com`,
      'frame-src https://challenges.cloudflare.com',
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      'font-src https://fonts.gstatic.com',
      "img-src 'self' data:",
      "connect-src 'self'",
      "base-uri 'none'",
      "form-action 'self'",
      "frame-ancestors 'none'",
    ].join('; '));
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('X-Frame-Options', 'DENY');
    next();
  });

  app.use(keyflowRouter({ db, cfg, keys, fetchImpl, now }));
  app.use(apiRouter({ cfg, keys, rootDir: ROOT, now }));
  app.use('/api/admin', adminRouter({ cfg, keys, now }));

  const page = (file) => (req, res) => res.sendFile(path.join(PUBLIC, file));
  app.get('/getkey', page('getkey.html'));
  app.get('/admin', page('admin.html'));
  app.use(express.static(PUBLIC, { extensions: ['html'], maxAge: cfg.production ? '1h' : 0 }));

  app.use('/api', (req, res) => res.status(404).json({ ok: false, error: 'not_found' }));
  app.use((req, res) => res.status(404).sendFile(path.join(PUBLIC, '404.html')));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed') return res.status(400).json({ ok: false, error: 'bad_json' });
    console.error(err);
    res.status(500).json({ ok: false, error: 'internal' });
  });

  app.locals.keys = keys;
  app.locals.db = db;
  return app;
}

if (require.main === module) {
  const cfg = loadConfig();
  const app = createApp({ cfg });
  const cleanup = setInterval(() => app.locals.keys.cleanup(), 60 * 60 * 1000);
  cleanup.unref();
  app.listen(cfg.port, () => {
    console.log(`Waraku Hub → ${cfg.publicUrl} (port ${cfg.port})`);
    if (cfg.turnstileTestMode) console.log('  ! Turnstile: Cloudflare test keys (always pass)');
    if (cfg.linkvertiseDevMode) console.log('  ! Linkvertise: not configured, using local simulated checkpoint');
    if (!cfg.adminPassword) console.log('  ! ADMIN_PASSWORD not set, admin panel disabled');
  });
}

module.exports = { createApp };
