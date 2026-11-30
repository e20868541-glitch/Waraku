'use strict';

/**
 * Data layer. The app only ever runs the named statements below, through
 * `db.q(name, args) → Promise<rows[]>`.
 *
 *  - sqliteAdapter: local development and tests (node:sqlite, no deps).
 *  - supabaseAdapter: production. Calls the `waraku_q` Postgres function
 *    (supabase/migrations), which runs the same whitelisted statements and
 *    only with the server secret. No service-role key needed.
 */

const fs = require('node:fs');
const path = require('node:path');

const SCHEMA = `
CREATE TABLE IF NOT EXISTS keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL UNIQUE, type TEXT NOT NULL DEFAULT 'free',
  hwid TEXT, note TEXT, created_at INTEGER NOT NULL, duration_ms INTEGER, activated_at INTEGER,
  expires_at INTEGER, revoked INTEGER NOT NULL DEFAULT 0, last_used_at INTEGER,
  uses INTEGER NOT NULL DEFAULT 0, ip_hash TEXT);
CREATE INDEX IF NOT EXISTS idx_keys_hwid ON keys(hwid);
CREATE INDEX IF NOT EXISTS idx_keys_expires ON keys(expires_at);
CREATE INDEX IF NOT EXISTS idx_keys_ip ON keys(ip_hash, created_at);
CREATE TABLE IF NOT EXISTS flows (
  id TEXT PRIMARY KEY, hwid TEXT NOT NULL, ip_hash TEXT NOT NULL, stage INTEGER NOT NULL DEFAULT 0,
  cp_token TEXT, cp_started_at INTEGER, created_at INTEGER NOT NULL, key TEXT);
CREATE INDEX IF NOT EXISTS idx_flows_created ON flows(created_at);
CREATE TABLE IF NOT EXISTS blacklist (hwid TEXT PRIMARY KEY, reason TEXT, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_events ON events(type, created_at);
CREATE TABLE IF NOT EXISTS games (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, place_ids TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'working', features TEXT NOT NULL DEFAULT '', script TEXT NOT NULL DEFAULT '',
  version INTEGER NOT NULL DEFAULT 1, sort INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS changelog (
  id INTEGER PRIMARY KEY AUTOINCREMENT, version TEXT NOT NULL, date TEXT NOT NULL, changes TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS site_settings (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS loads (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, hwid TEXT, fp TEXT, game_id INTEGER, place_id TEXT,
  ok INTEGER NOT NULL, reason TEXT, ip_hash TEXT, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_loads_created ON loads(created_at);
CREATE INDEX IF NOT EXISTS idx_loads_key ON loads(key, ok, created_at);
CREATE TABLE IF NOT EXISTS ratelimit (bucket TEXT PRIMARY KEY, n INTEGER NOT NULL, reset_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_ratelimit_reset ON ratelimit(reset_at);
CREATE TABLE IF NOT EXISTS script_tokens (
  token TEXT PRIMARY KEY, key TEXT NOT NULL, hwid TEXT NOT NULL, place TEXT,
  ip_hash TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_script_tokens_expires ON script_tokens(expires_at);
`;

const LIST_WHERE = `
  (?1 IS NULL OR key LIKE ?1 OR hwid LIKE ?1 OR note LIKE ?1)
  AND (?2 IS NULL OR type = ?2)
  AND (?3 IS NULL
       OR (?3 = 'active' AND revoked = 0 AND (expires_at IS NULL OR expires_at > ?4))
       OR (?3 = 'expired' AND expires_at IS NOT NULL AND expires_at <= ?4)
       OR (?3 = 'revoked' AND revoked = 1))`;

// Must stay in sync with public.waraku_q in supabase/migrations.
const SQLITE_STATEMENTS = {
  key_insert: `INSERT INTO keys (key, type, hwid, note, created_at, duration_ms, activated_at, expires_at, ip_hash)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  key_get: 'SELECT * FROM keys WHERE key = ?',
  key_active_free: `SELECT * FROM keys WHERE hwid = ? AND type = 'free' AND revoked = 0 AND expires_at > ?
                    ORDER BY expires_at DESC LIMIT 1`,
  key_count_ip: `SELECT COUNT(*) AS n FROM keys WHERE ip_hash = ? AND type = 'free' AND created_at > ?`,
  key_bind: 'UPDATE keys SET hwid = ?, activated_at = ?, expires_at = ? WHERE id = ?',
  key_touch: 'UPDATE keys SET last_used_at = ?, uses = uses + 1 WHERE id = ?',
  key_revoke: 'UPDATE keys SET revoked = ? WHERE key = ? RETURNING key',
  key_reset_hwid: 'UPDATE keys SET hwid = NULL WHERE key = ? RETURNING key',
  key_delete: 'DELETE FROM keys WHERE key = ? RETURNING key',
  keys_list: `SELECT * FROM keys WHERE ${LIST_WHERE} ORDER BY created_at DESC LIMIT ?5 OFFSET ?6`,
  keys_count: `SELECT COUNT(*) AS n FROM keys WHERE ${LIST_WHERE}`,
  purge_keys: `DELETE FROM keys WHERE type = 'free' AND expires_at < ?`,
  bl_get: 'SELECT * FROM blacklist WHERE hwid = ?',
  bl_add: 'INSERT OR REPLACE INTO blacklist (hwid, reason, created_at) VALUES (?, ?, ?)',
  bl_delete: 'DELETE FROM blacklist WHERE hwid = ? RETURNING hwid',
  bl_list: 'SELECT * FROM blacklist ORDER BY created_at DESC',
  event_add: 'INSERT INTO events (type, created_at) VALUES (?, ?)',
  purge_events: 'DELETE FROM events WHERE created_at < ?',
  stats: `SELECT
    (SELECT COUNT(*) FROM keys WHERE revoked = 0 AND (expires_at > ?1 OR (expires_at IS NULL AND hwid IS NOT NULL))) AS active,
    (SELECT COUNT(*) FROM keys) AS total,
    (SELECT COUNT(*) FROM keys WHERE type != 'free') AS premium,
    (SELECT COUNT(*) FROM blacklist) AS blacklisted,
    (SELECT COUNT(*) FROM events WHERE type = 'key_issued' AND created_at > ?2) AS issued,
    (SELECT COUNT(*) FROM events WHERE type = 'validate_ok' AND created_at > ?2) AS validations,
    (SELECT COUNT(*) FROM events WHERE type = 'flow_start' AND created_at > ?2) AS started,
    (SELECT COUNT(*) FROM events WHERE type = 'captcha_pass' AND created_at > ?2) AS captcha,
    (SELECT COUNT(*) FROM events WHERE type = 'checkpoint_pass' AND created_at > ?2) AS checkpoint,
    (SELECT COUNT(*) FROM loads WHERE ok = 1 AND created_at > ?2) AS loads,
    (SELECT COUNT(*) FROM games) AS games`,
  hourly: `SELECT (?1 - created_at) / 3600000 AS h, COUNT(*) AS n FROM events
           WHERE type = 'key_issued' AND created_at > ?2 GROUP BY h`,
  flow_get: 'SELECT * FROM flows WHERE id = ?',
  flow_insert: 'INSERT INTO flows (id, hwid, ip_hash, stage, created_at) VALUES (?, ?, ?, 0, ?)',
  flow_advance: 'UPDATE flows SET stage = ?, cp_token = ?, cp_started_at = NULL WHERE id = ?',
  flow_start_cp: 'UPDATE flows SET cp_started_at = ? WHERE id = ?',
  flow_finish: 'UPDATE flows SET stage = ?, key = ?, cp_token = NULL WHERE id = ?',
  flow_purge: 'DELETE FROM flows WHERE created_at < ?',
  games_public: `SELECT id, name, status, features, sort FROM games WHERE status != 'hidden' ORDER BY sort, lower(name)`,
  games_admin: `SELECT id, name, place_ids, status, features, sort, version, updated_at, length(script) AS script_size
                FROM games ORDER BY sort, lower(name)`,
  game_get: 'SELECT * FROM games WHERE id = ?',
  game_insert: `INSERT INTO games (name, place_ids, status, features, script, sort, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`,
  game_update: `UPDATE games SET name = ?2, place_ids = ?3, status = ?4, features = ?5, sort = ?6, updated_at = ?7
                WHERE id = ?1 RETURNING id`,
  game_set_script: 'UPDATE games SET script = ?2, version = version + 1, updated_at = ?3 WHERE id = ?1 RETURNING id, version',
  game_delete: 'DELETE FROM games WHERE id = ? RETURNING id',
  game_for_place: `SELECT id, name, status, version, script FROM games
                   WHERE status != 'hidden'
                     AND (place_ids = '*' OR (',' || replace(place_ids, ' ', '') || ',') LIKE ('%,' || ?1 || ',%'))
                   ORDER BY (place_ids = '*'), sort LIMIT 1`,
  changelog_list: 'SELECT id, version, date, changes FROM changelog ORDER BY date DESC, created_at DESC LIMIT 50',
  changelog_insert: 'INSERT INTO changelog (version, date, changes, created_at) VALUES (?, ?, ?, ?)',
  changelog_delete: 'DELETE FROM changelog WHERE id = ? RETURNING id',
  settings_all: 'SELECT name, value FROM site_settings',
  setting_set: 'INSERT OR REPLACE INTO site_settings (name, value, updated_at) VALUES (?, ?, ?)',
  load_add: `INSERT INTO loads (key, hwid, fp, game_id, place_id, ok, reason, ip_hash, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  loads_list: `SELECT l.id, l.key, l.hwid, l.fp, l.game_id, g.name AS game_name, l.place_id, l.ok, l.reason, l.created_at
               FROM loads l LEFT JOIN games g ON g.id = l.game_id
               WHERE (?1 IS NULL OR l.key LIKE ?1 OR l.hwid LIKE ?1 OR l.fp LIKE ?1)
               ORDER BY l.created_at DESC LIMIT ?2`,
  purge_loads: 'DELETE FROM loads WHERE created_at < ?',
  loads_key_recent: 'SELECT COUNT(*) AS n FROM loads WHERE key = ?1 AND ok = 1 AND created_at > ?2',
  loads_key_distinct: 'SELECT COUNT(DISTINCT game_id) AS n FROM loads WHERE key = ?1 AND ok = 1 AND created_at > ?2',
  loads_key_has_game: 'SELECT COUNT(*) AS n FROM loads WHERE key = ?1 AND game_id = ?2 AND ok = 1 AND created_at > ?3',
  // Distributed rate limiter: one atomic upsert per request, works across serverless instances.
  rl_hit: `INSERT INTO ratelimit (bucket, n, reset_at) VALUES (?1, 1, ?2 + ?3)
           ON CONFLICT(bucket) DO UPDATE SET
             n = CASE WHEN ratelimit.reset_at <= ?2 THEN 1 ELSE ratelimit.n + 1 END,
             reset_at = CASE WHEN ratelimit.reset_at <= ?2 THEN ?2 + ?3 ELSE ratelimit.reset_at END
           RETURNING n, reset_at`,
  rl_purge: 'DELETE FROM ratelimit WHERE reset_at < ?',
  // Single-use script tokens: issued at /script/challenge, spent at /script.
  token_insert: `INSERT INTO script_tokens (token, key, hwid, place, ip_hash, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
  token_consume: `UPDATE script_tokens SET used = 1
                  WHERE token = ?1 AND used = 0 AND expires_at > ?2
                  RETURNING key, hwid, place, ip_hash`,
  token_purge: 'DELETE FROM script_tokens WHERE expires_at < ?',
};

function sqliteAdapter(dbPath) {
  const { DatabaseSync } = require('node:sqlite');
  if (dbPath !== ':memory:') fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec(SCHEMA);
  const stmts = Object.fromEntries(Object.entries(SQLITE_STATEMENTS).map(([k, sql]) => [k, db.prepare(sql)]));
  return {
    kind: 'sqlite',
    async q(name, args = []) {
      const st = stmts[name];
      if (!st) throw new Error(`unknown query ${name}`);
      const a = args.map((x) => (typeof x === 'boolean' ? (x ? 1 : 0) : x === undefined ? null : x));
      return st.all(...a);
    },
  };
}

function supabaseAdapter({ url, apiKey, secret, fetchImpl = fetch }) {
  const endpoint = `${url.replace(/\/+$/, '')}/rest/v1/rpc/waraku_q`;
  return {
    kind: 'supabase',
    async q(name, args = []) {
      const res = await fetchImpl(endpoint, {
        method: 'POST',
        headers: { apikey: apiKey, authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
        body: JSON.stringify({ p_secret: secret, p_name: name, p_args: args.map((x) => (x === undefined ? null : x)) }),
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(`db ${name} failed: ${res.status} ${text.slice(0, 200)}`);
      }
      return res.json();
    },
  };
}

function openDb(cfg) {
  if (cfg.supabaseUrl) {
    return supabaseAdapter({ url: cfg.supabaseUrl, apiKey: cfg.supabaseKey, secret: cfg.dbSecret });
  }
  return sqliteAdapter(cfg.dbPath);
}

module.exports = { openDb, sqliteAdapter, supabaseAdapter, SQLITE_STATEMENTS };
