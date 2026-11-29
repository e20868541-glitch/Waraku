'use strict';

const crypto = require('node:crypto');

// Cloudflare's official always-pass Turnstile test keys.
// https://developers.cloudflare.com/turnstile/troubleshooting/testing/
const TURNSTILE_TEST_SITE_KEY = '1x00000000000000000000AA';
const TURNSTILE_TEST_SECRET = '1x0000000000000000000000000000000AA';

function int(v, def, min, max) {
  const n = Number.parseInt(v, 10);
  if (Number.isNaN(n)) return def;
  return Math.min(max, Math.max(min, n));
}

function list(v) {
  return (v || '').split(',').map((s) => s.trim()).filter(Boolean);
}

function loadConfig(env = process.env) {
  const production = env.NODE_ENV === 'production';

  const cfg = {
    production,
    port: int(env.PORT, 3000, 1, 65535),
    publicUrl: (env.PUBLIC_URL || 'http://localhost:3000').replace(/\/+$/, ''),
    trustProxy: env.TRUST_PROXY === '1' || env.TRUST_PROXY === 'true',
    sessionSecret: env.SESSION_SECRET || '',
    adminPassword: env.ADMIN_PASSWORD || '',
    dbPath: env.DB_PATH || 'data/waraku.db',

    keyPrefix: (env.KEY_PREFIX || 'WARAKU').toUpperCase().replace(/[^A-Z0-9]/g, '') || 'WARAKU',
    keyDurationHours: int(env.KEY_DURATION_HOURS, 24, 1, 24 * 365),
    maxKeysPerIpPerDay: int(env.MAX_KEYS_PER_IP_PER_DAY, 4, 1, 1000),

    turnstileSiteKey: env.TURNSTILE_SITE_KEY || TURNSTILE_TEST_SITE_KEY,
    turnstileSecret: env.TURNSTILE_SECRET_KEY || TURNSTILE_TEST_SECRET,
    turnstileTestMode: !env.TURNSTILE_SECRET_KEY,

    checkpoints: int(env.CHECKPOINTS, 1, 1, 5),
    linkvertiseUserId: (env.LINKVERTISE_USER_ID || '').trim(),
    linkvertiseLinks: list(env.LINKVERTISE_LINKS),
    linkvertiseApiToken: (env.LINKVERTISE_API_TOKEN || '').trim(),
    linkvertiseMinSeconds: int(env.LINKVERTISE_MIN_SECONDS, 12, 0, 600),

    discordUrl: env.DISCORD_URL || 'https://discord.gg/',
    scriptUrl: env.SCRIPT_URL || '',
  };

  // No Linkvertise configured → local simulated checkpoint (dev only).
  cfg.linkvertiseDevMode = !cfg.linkvertiseUserId && cfg.linkvertiseLinks.length === 0;

  const problems = [];
  if (!cfg.sessionSecret) {
    if (production) problems.push('SESSION_SECRET is required in production');
    cfg.sessionSecret = crypto.randomBytes(32).toString('hex');
  }
  if (production) {
    if (!cfg.adminPassword) problems.push('ADMIN_PASSWORD is required in production');
    if (cfg.turnstileTestMode) problems.push('TURNSTILE_SECRET_KEY is required in production');
    if (cfg.linkvertiseDevMode) problems.push('LINKVERTISE_USER_ID or LINKVERTISE_LINKS is required in production');
  }
  if (!cfg.linkvertiseUserId && cfg.linkvertiseLinks.length > 0 && cfg.linkvertiseLinks.length < cfg.checkpoints) {
    problems.push(`CHECKPOINTS=${cfg.checkpoints} but only ${cfg.linkvertiseLinks.length} LINKVERTISE_LINKS given`);
  }
  if (problems.length) {
    throw new Error('Invalid configuration:\n  - ' + problems.join('\n  - '));
  }
  return cfg;
}

module.exports = { loadConfig, TURNSTILE_TEST_SITE_KEY, TURNSTILE_TEST_SECRET };
