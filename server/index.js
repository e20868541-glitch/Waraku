'use strict';

const path = require('node:path');
const crypto = require('node:crypto');
const express = require('express');
const { loadConfig } = require('./config');
const { openDb } = require('./db');
const { createKeyStore } = require('./lib/keys');
const { createContent } = require('./lib/content');
const { hashIp, safeEqual } = require('./lib/security');
const { wrap } = require('./lib/wrap');
const { keyflowRouter, purgeFlows } = require('./routes/keyflow');
const { uiFiles } = require('./lib/ui-files');
const { apiRouter } = require('./routes/api');
const { adminRouter, purgeAdminState } = require('./routes/admin');

const ROOT = path.join(__dirname, '..');
const PUBLIC = path.join(ROOT, 'public');

function createApp({ readUI, cfg = loadConfig(), db, fetchImpl = fetch, now = () => Date.now() } = {}) {
  db = db || openDb(cfg);
  const keys = createKeyStore(db, cfg, now);
  readUI = readUI || uiFiles(db);
  const content = createContent(db, cfg, now);
  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', cfg.trustProxy ? 1 : false);

  app.use((req, res, next) => {
    req.ipHash = hashIp(cfg.ipHashSecret, req.ip);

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
      "object-src 'none'",
      "base-uri 'none'",
      "form-action 'self'",
      "frame-ancestors 'none'",
    ].join('; '));
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
    if (/^\/(api|admin|getkey|loader\.lua)(?:[/.]|$)/i.test(req.path)) {
      res.setHeader('Cache-Control', 'private, no-store');
      res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
      res.setHeader('X-Robots-Tag', 'noindex, noarchive');
      if (!/^\/api\/v1\/(site|stats)$/i.test(req.path)) {
        res.setHeader('CDN-Cache-Control', 'no-store');
        res.setHeader('Vercel-CDN-Cache-Control', 'no-store');
      }
    }
    next();
  });

  // Only the approved public brand image. Never accept a client-supplied asset path.
  app.get('/waraku-logo.png', wrap(async (_req, res) => {
    const [logo] = await db.q('asset_admin_read', [10, 'waraku-logo.png']);
    if (logo?.mime !== 'image/png') return res.sendStatus(404);
    const bytes = Buffer.from(logo.data, 'base64');
    if (crypto.createHash('sha256').update(bytes).digest('hex') !==
        'c27ce55e5a82b94910ffdbdd6ea20b682c884eae4c90205e79bd4651e55b4a0c') return res.sendStatus(404);
    res.set('Cache-Control', 'public, max-age=3600, s-maxage=86400');
    res.type('image/png').send(bytes);
  }));

  app.use(keyflowRouter({ db, cfg, keys, content, fetchImpl, now }));
  app.use(apiRouter({ readUI, db, cfg, keys, content, rootDir: ROOT, now }));
  app.use('/api/admin', adminRouter({ readUI, db, cfg, keys, content, now }));

  const cleanup = async () => {
    const time = now();
    await keys.cleanup();
    await purgeFlows(db, time);
    await purgeAdminState(db, time);
  };

  // Daily housekeeping (Vercel Cron calls this with Authorization: Bearer $CRON_SECRET).
  app.get('/api/cron/cleanup', wrap(async (req, res) => {
    const auth = req.headers.authorization || '';
    if (!cfg.cronSecret || !safeEqual(auth, `Bearer ${cfg.cronSecret}`)) return res.status(401).json({ ok: false });
    await cleanup();
    res.json({ ok: true });
  }));

  const page = (file) => (req, res) => res.sendFile(path.join(PUBLIC, file));
  app.get(['/getkey', '/getkey.html'], (req, res) => {
    res.set('Referrer-Policy', 'strict-origin');
    page('getkey.html')(req, res);
  });
  app.get('/admin', page('admin.html'));
  app.use(express.static(PUBLIC, { extensions: ['html'], maxAge: cfg.production ? '1h' : 0 }));

  app.use('/api', (req, res) => res.status(404).json({ ok: false, error: 'not_found' }));
  app.use((req, res) => res.status(404).sendFile(path.join(PUBLIC, '404.html')));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed') return res.status(400).json({ ok: false, error: 'bad_json' });
    if (err.type === 'entity.too.large') return res.status(413).json({ ok: false, error: 'too_large' });
    if (err.status === 400) return res.status(400).json({ ok: false, error: err.message });
    // Do not write request bodies, database errors or URLs into persistent logs.
    console.error('Request failed', req.method, res.getHeader('x-vercel-id') || '');
    if (req.path.startsWith('/getkey/callback')) return res.redirect(302, '/getkey?error=generic');
    res.status(500).json({ ok: false, error: 'internal' });
  });

  app.locals.keys = keys;
  app.locals.content = content;
  app.locals.db = db;
  app.locals.cleanup = cleanup;
  return app;
}

if (require.main === module) {
  const cfg = loadConfig();
  const app = createApp({ cfg });
  const cleanup = setInterval(() => {
    app.locals.cleanup().catch(() => console.error('Cleanup failed'));
  }, 60 * 60 * 1000);
  cleanup.unref();
  app.listen(cfg.port, () => {
    console.log(`Waraku Hub → ${cfg.publicUrl} (port ${cfg.port}, db: ${app.locals.db.kind})`);
    if (cfg.turnstileTestMode) console.log('  ! Turnstile: Cloudflare test keys (always pass)');
    if (cfg.linkvertiseDevMode) console.log('  ! Linkvertise: not configured, using local simulated checkpoint');
    if (!cfg.adminPassword) console.log('  ! ADMIN_PASSWORD not set, admin panel disabled');
  });
}

module.exports = { createApp };
