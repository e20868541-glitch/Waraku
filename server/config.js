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
  const production = env.NODE_ENV === 'production' || !!env.VERCEL;
  // On Vercel, fall back to the project's production domain.
  const vercelUrl = env.VERCEL_PROJECT_PRODUCTION_URL ? `https://${env.VERCEL_PROJECT_PRODUCTION_URL}` : '';

  const cfg = {
    production,
    port: int(env.PORT, 3000, 1, 65535),
    publicUrl: (env.PUBLIC_URL || vercelUrl || 'http://localhost:3000').replace(/\/+$/, ''),
    trustProxy: env.TRUST_PROXY === '1' || env.TRUST_PROXY === 'true' || !!env.VERCEL,
    sessionSecret: env.SESSION_SECRET || '',
    adminPassword: env.ADMIN_PASSWORD || '',
    dbPath: env.DB_PATH || 'data/waraku.db',
    // Production database: Supabase (see supabase/migrations). Empty → local SQLite.
    supabaseUrl: (env.SUPABASE_URL || '').trim(),
    supabaseKey: (env.SUPABASE_PUBLISHABLE_KEY || '').trim(),
    dbSecret: env.WARAKU_DB_SECRET || '',
    // Only trust Cloudflare's client-IP header when the site really sits behind Cloudflare.
    behindCloudflare: env.BEHIND_CLOUDFLARE === '1',
    // Lets the site run before Turnstile/Linkvertise are connected (captcha always passes,
    // checkpoint is a local stand-in). Remove once real keys are set.
    allowTestMode: env.ALLOW_TEST_MODE === '1',
    cronSecret: env.CRON_SECRET || '',

    keyPrefix: (env.KEY_PREFIX || 'WARAKU').toUpperCase().replace(/[^A-Z0-9]/g, '') || 'WARAKU',
    keyDurationHours: int(env.KEY_DURATION_HOURS, 24, 1, 24 * 365),
    maxKeysPerIpPerDay: int(env.MAX_KEYS_PER_IP_PER_DAY, 4, 1, 1000),

    // Script delivery hardening.
    // A script is fetched in two steps: the loader asks for a single-use token
    // (key + HWID in a POST body, never in a shareable URL), then exchanges it
    // for the code within this window. A sniffed token is useless after it.
    scriptTokenTtlSeconds: int(env.SCRIPT_TOKEN_TTL_SECONDS, 45, 5, 300),
    // One key can pull at most this many scripts / distinct games per hour.
    // Stops a single leaked key from vacuuming the whole catalog.
    scriptMaxPerKeyPerHour: int(env.SCRIPT_MAX_PER_KEY_PER_HOUR, 40, 1, 100000),
    scriptMaxDistinctPerKeyPerHour: int(env.SCRIPT_MAX_DISTINCT_PER_KEY_PER_HOUR, 8, 1, 10000),

    turnstileSiteKey: env.TURNSTILE_SITE_KEY || TURNSTILE_TEST_SITE_KEY,
    turnstileSecret: env.TURNSTILE_SECRET_KEY || TURNSTILE_TEST_SECRET,
    turnstileTestMode: !env.TURNSTILE_SECRET_KEY,

    checkpoints: int(env.CHECKPOINTS, 1, 1, 5),
    linkvertiseUserId: (env.LINKVERTISE_USER_ID || '').trim(),
    linkvertiseLinks: list(env.LINKVERTISE_LINKS),
    linkvertiseApiToken: (env.LINKVERTISE_API_TOKEN || '').trim(),
    linkvertiseMinSeconds: int(env.LINKVERTISE_MIN_SECONDS, 12, 0, 600),

    // Defaults only; the admin panel overrides these from the database.
    discordUrl: env.DISCORD_URL || '',
  };

  // No Linkvertise configured → local simulated checkpoint (dev only).
  cfg.linkvertiseDevMode = !cfg.linkvertiseUserId && cfg.linkvertiseLinks.length === 0;

  const problems = [];
  if (!cfg.sessionSecret) {
    if (production) problems.push('SESSION_SECRET is required in production');
    cfg.sessionSecret = crypto.randomBytes(32).toString('hex');
  }
  if (cfg.supabaseUrl && (!cfg.supabaseKey || !cfg.dbSecret)) {
    problems.push('SUPABASE_URL needs SUPABASE_PUBLISHABLE_KEY and WARAKU_DB_SECRET');
  }
  if (production) {
    if (!cfg.adminPassword) problems.push('ADMIN_PASSWORD is required in production');
    if (!cfg.supabaseUrl && env.VERCEL) problems.push('SUPABASE_URL is required on Vercel (no persistent disk)');
    if (!cfg.allowTestMode) {
      if (cfg.turnstileTestMode) problems.push('TURNSTILE_SECRET_KEY is required in production (or ALLOW_TEST_MODE=1)');
      if (cfg.linkvertiseDevMode) problems.push('LINKVERTISE_USER_ID or LINKVERTISE_LINKS is required in production (or ALLOW_TEST_MODE=1)');
    }
  }
  cfg.testMode = cfg.turnstileTestMode || cfg.linkvertiseDevMode;
  if (!cfg.linkvertiseUserId && cfg.linkvertiseLinks.length > 0 && cfg.linkvertiseLinks.length < cfg.checkpoints) {
    problems.push(`CHECKPOINTS=${cfg.checkpoints} but only ${cfg.linkvertiseLinks.length} LINKVERTISE_LINKS given`);
  }
  if (problems.length) {
    throw new Error('Invalid configuration:\n  - ' + problems.join('\n  - '));
  }
  return cfg;
}

module.exports = { loadConfig, TURNSTILE_TEST_SITE_KEY, TURNSTILE_TEST_SECRET };
