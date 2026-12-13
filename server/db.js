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
CREATE TABLE IF NOT EXISTS ui_files (name TEXT PRIMARY KEY, data TEXT NOT NULL);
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
CREATE TABLE IF NOT EXISTS assets (
  game_id INTEGER NOT NULL REFERENCES games(id) ON DELETE CASCADE,
  slug TEXT NOT NULL, mime TEXT NOT NULL, data TEXT NOT NULL,
  sha256 TEXT NOT NULL, size INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, updated_at INTEGER NOT NULL,
  PRIMARY KEY (game_id, slug));
CREATE TABLE IF NOT EXISTS changelog (
  id INTEGER PRIMARY KEY AUTOINCREMENT, version TEXT NOT NULL, date TEXT NOT NULL, changes TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS site_settings (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS loads (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, hwid TEXT, fp TEXT, game_id INTEGER, place_id TEXT,
  ok INTEGER NOT NULL, reason TEXT, ip_hash TEXT, created_at INTEGER NOT NULL, key_id INTEGER);
CREATE INDEX IF NOT EXISTS idx_loads_created ON loads(created_at);
CREATE TABLE IF NOT EXISTS admin_sessions (id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at);
CREATE TABLE IF NOT EXISTS http_rate_windows (id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, hits INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_http_rate_windows_expires ON http_rate_windows(expires_at);

CREATE TABLE IF NOT EXISTS admin_login_limits (ip_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_admin_login_limits_expires ON admin_login_limits(expires_at);
CREATE TABLE IF NOT EXISTS checkpoint_proofs (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_checkpoint_proofs_created ON checkpoint_proofs(created_at);
`;

const LIST_WHERE = `
  (?1 IS NULL OR key LIKE ?1 OR hwid LIKE ?1 OR note LIKE ?1 OR ('#' || id) LIKE ?1)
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
  key_use: `UPDATE keys SET hwid = coalesce(hwid, ?1), activated_at = coalesce(activated_at, ?2),
    expires_at = CASE WHEN activated_at IS NULL AND hwid IS NULL AND duration_ms IS NOT NULL THEN ?2 + duration_ms ELSE expires_at END,
    last_used_at = ?2, uses = uses + 1
    WHERE key = ?3 AND revoked = 0 AND (hwid IS NULL OR hwid = ?1)
      AND (expires_at IS NULL OR expires_at > ?2) AND NOT EXISTS (SELECT 1 FROM blacklist WHERE hwid = ?1)
    RETURNING *`,
  key_revoke: 'UPDATE keys SET revoked = ? WHERE key = ? RETURNING key',
  key_reset_hwid: 'UPDATE keys SET hwid = NULL WHERE key = ? RETURNING key',
  key_delete: 'DELETE FROM keys WHERE key = ? RETURNING key',
  key_revoke_by_id: 'UPDATE keys SET revoked = ? WHERE id = ? RETURNING id',
  key_reset_hwid_by_id: 'UPDATE keys SET hwid = NULL WHERE id = ? RETURNING id',
  key_delete_by_id: 'DELETE FROM keys WHERE id = ? RETURNING id',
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
  flow_captcha: 'UPDATE flows SET stage = 1, cp_token = ? WHERE id = ? AND stage = 0 AND key IS NULL RETURNING id',
  flow_begin_checkpoint: `UPDATE flows SET cp_started_at = coalesce(cp_started_at, ?1)
    WHERE id = ?2 AND stage = ?3 AND cp_token IS ?4 AND key IS NULL RETURNING cp_token`,
  flow_purge: `DELETE FROM flows WHERE created_at < ?1 AND (key IS NULL OR NOT EXISTS
    (SELECT 1 FROM keys WHERE keys.key = flows.key AND expires_at > ?2 AND revoked = 0))`,
  purge_proofs: 'DELETE FROM checkpoint_proofs WHERE created_at < ?',
  admin_session_insert: 'INSERT INTO admin_sessions (id, expires_at) VALUES (?, ?)',
  admin_session_get: 'SELECT id FROM admin_sessions WHERE id = ? AND expires_at > ?',
  admin_session_delete: 'DELETE FROM admin_sessions WHERE id = ?',
  admin_session_purge: 'DELETE FROM admin_sessions WHERE expires_at <= ?',
  admin_login_attempt: `INSERT INTO admin_login_limits (ip_hash, expires_at, attempts) VALUES (?1, ?2, 1)
    ON CONFLICT(ip_hash) DO UPDATE SET
      attempts = CASE WHEN admin_login_limits.expires_at <= ?3 THEN 1 ELSE min(11, admin_login_limits.attempts + 1) END,
      expires_at = CASE WHEN admin_login_limits.expires_at <= ?3 THEN excluded.expires_at ELSE admin_login_limits.expires_at END
    RETURNING attempts, expires_at`,
  admin_login_purge: 'DELETE FROM admin_login_limits WHERE expires_at <= ?',
  games_public: `SELECT id, name, status, features, sort FROM games WHERE status != 'hidden' ORDER BY sort, lower(name)`,
  games_admin: `SELECT id, name, place_ids, status, features, sort, version, updated_at, length(script) AS script_size
                FROM games ORDER BY sort, lower(name)`,
  game_get: 'SELECT * FROM games WHERE id = ?',
  game_insert: `INSERT INTO games (name, place_ids, status, features, script, sort, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`,
  game_update: `UPDATE games SET name = ?2, place_ids = ?3, status = ?4, features = ?5, sort = ?6, updated_at = ?7,
                 script = coalesce(?8, script), version = version + (?8 IS NOT NULL)
                WHERE id = ?1 RETURNING id`,
  game_set_script: 'UPDATE games SET script = ?2, version = version + 1, updated_at = ?3 WHERE id = ?1 RETURNING id, version',
  game_delete: 'DELETE FROM games WHERE id = ? RETURNING id',
  game_for_place: `SELECT id, name, status, version, script FROM games
                   WHERE status != 'hidden'
                     AND (place_ids = '*' OR (',' || replace(place_ids, ' ', '') || ',') LIKE ('%,' || ?1 || ',%'))
                   ORDER BY (place_ids = '*'), sort LIMIT 1`,
  asset_list: `SELECT g.name AS game_name, f.game_id, f.slug, f.mime, f.size, f.sha256, f.enabled, f.updated_at
               FROM assets f JOIN games g ON g.id = f.game_id ORDER BY f.game_id, f.slug`,
  asset_put: `INSERT INTO assets (game_id, slug, mime, data, sha256, size, updated_at)
              SELECT id, ?2, ?3, ?4, ?5, ?6, ?7 FROM games WHERE id = ?1
              ON CONFLICT(game_id, slug) DO UPDATE SET mime = excluded.mime, data = excluded.data,
                sha256 = excluded.sha256, size = excluded.size, updated_at = excluded.updated_at
              RETURNING game_id, slug, sha256, enabled`,
  asset_enabled: 'UPDATE assets SET enabled = ?3, updated_at = ?4 WHERE game_id = ?1 AND slug = ?2 RETURNING slug',
  asset_admin_read: 'SELECT mime, data FROM assets WHERE game_id = ? AND slug = ?',
  asset_read: `SELECT f.mime, f.data FROM assets f JOIN (
                 SELECT id, status FROM games
                 WHERE status != 'hidden' AND (place_ids = '*' OR (',' || replace(place_ids, ' ', '') || ',') LIKE ('%,' || ?1 || ',%'))
                 ORDER BY (place_ids = '*'), sort LIMIT 1
               ) g ON g.id = f.game_id AND g.status = 'working'
               WHERE f.slug = ?2 AND f.enabled = 1
                 AND EXISTS (SELECT 1 FROM keys k WHERE k.key = ?3 AND k.hwid = ?4
                   AND k.revoked = 0 AND k.activated_at IS NOT NULL AND (k.expires_at IS NULL OR k.expires_at > ?5))
                 AND NOT EXISTS (SELECT 1 FROM blacklist b WHERE b.hwid = ?4)`,
  runtime_access: `WITH selected_game AS (
      SELECT id, version, status FROM games
      WHERE status != 'hidden' AND (place_ids = '*' OR (',' || replace(place_ids, ' ', '') || ',') LIKE ('%,' || ?1 || ',%'))
      ORDER BY (place_ids = '*'), sort LIMIT 1
    )
    SELECT k.expires_at, f.mime, f.data
    FROM selected_game g CROSS JOIN keys k
    LEFT JOIN assets f ON f.game_id = g.id AND f.slug = ?7 AND f.enabled = 1
    WHERE g.id = ?2 AND g.version = ?3 AND g.status = 'working'
      AND k.id = ?4 AND k.hwid = ?5 AND k.revoked = 0 AND k.activated_at IS NOT NULL
      AND (k.expires_at IS NULL OR k.expires_at > ?6)
      AND NOT EXISTS (SELECT 1 FROM blacklist b WHERE b.hwid = ?5)
      AND (?7 IS NULL OR f.slug IS NOT NULL)`,
  changelog_list: 'SELECT id, version, date, changes FROM changelog ORDER BY date DESC, created_at DESC LIMIT 50',
  changelog_insert: 'INSERT INTO changelog (version, date, changes, created_at) VALUES (?, ?, ?, ?)',
  changelog_delete: 'DELETE FROM changelog WHERE id = ? RETURNING id',
  settings_all: 'SELECT name, value FROM site_settings',
  setting_set: 'INSERT OR REPLACE INTO site_settings (name, value, updated_at) VALUES (?, ?, ?)',
  load_add: `INSERT INTO loads (fp, game_id, place_id, ok, reason, ip_hash, created_at, key_id)
             VALUES (?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`,
  loads_list: `SELECT l.id, l.fp, l.game_id, g.name AS game_name, l.place_id, l.ok, l.reason, l.created_at,
                      coalesce(l.key_id, k.id) AS key_id
               FROM loads l LEFT JOIN games g ON g.id = l.game_id
               LEFT JOIN keys k ON k.key = l.key
               WHERE (?1 IS NULL OR l.fp LIKE ?1)
               ORDER BY l.created_at DESC LIMIT ?2`,
  purge_loads: 'DELETE FROM loads WHERE created_at < ?',
};

function sqliteAdapter(dbPath) {
  const { DatabaseSync } = require('node:sqlite');
  if (dbPath !== ':memory:') fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
  db.exec(SCHEMA);
  if (!db.prepare('PRAGMA table_info(loads)').all().some((column) => column.name === 'key_id')) {
    db.exec('ALTER TABLE loads ADD COLUMN key_id INTEGER');
  }
  const stmts = Object.fromEntries(Object.entries(SQLITE_STATEMENTS).map(([k, sql]) => [k, db.prepare(sql)]));
  const removeExpiredBudgets = db.prepare('DELETE FROM http_rate_windows WHERE expires_at < ?');
  const consumeBudget = db.prepare(`INSERT INTO http_rate_windows (id, expires_at, hits) VALUES (?1, ?2, 1)
    ON CONFLICT(id) DO UPDATE SET
      hits = CASE WHEN excluded.expires_at > http_rate_windows.expires_at THEN 1 ELSE min(?3 + 2, hits + 1) END,
      expires_at = max(expires_at, excluded.expires_at)
    RETURNING id, hits`);

  function consumeBudgets([entries, expiresAt]) {
    db.exec('BEGIN IMMEDIATE');
    try {
      removeExpiredBudgets.run(expiresAt - 60_000);
      const result = entries.map(({ id, limit }) => consumeBudget.get(id, expiresAt, limit));
      db.exec('COMMIT');
      return result;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  const finishCheckpoint = db.prepare('UPDATE flows SET stage = ?, key = ?, cp_token = ?, cp_started_at = NULL WHERE id = ?');
  const recordProof = db.prepare('INSERT INTO checkpoint_proofs (id, created_at) VALUES (?, ?) ON CONFLICT DO NOTHING RETURNING id');

  function completeCheckpoint([id, stage, token, startedAt, total, nextToken, key, time, duration, max, cutoff, proof]) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const flow = stmts.flow_get.get(id);
      let status = 'stale';
      if (flow && !flow.key && flow.stage === stage && flow.cp_token === token
          && flow.cp_started_at === startedAt && flow.created_at >= cutoff) {
        if (stage === total && stmts.bl_get.get(flow.hwid)) {
          status = 'blacklisted';
        } else if (stage === total && stmts.key_count_ip.get(flow.ip_hash, time - 86_400_000).n >= max) {
          status = 'quota';
        } else if (proof && !recordProof.get(proof, time)) {
          status = 'bypass';
        } else {
          if (stage === total) {
            stmts.key_insert.run(key, 'free', flow.hwid, null, time, duration, time, time + duration, flow.ip_hash);
            stmts.event_add.run('key_issued', time);
          }
          finishCheckpoint.run(stage + 1, stage === total ? key : null, stage === total ? null : nextToken, id);
          stmts.event_add.run('checkpoint_pass', time);
          status = 'ok';
        }
      }
      db.exec('COMMIT');
      return [{ status }];
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  return {
    kind: 'sqlite',
    async q(name, args = []) {
      if (name === 'asset_ui_files') return db.prepare('select name, data from ui_files').all();
      if (name === 'http_budget') return consumeBudgets(args);
      if (name === 'flow_complete_checkpoint') return completeCheckpoint(args);
      const st = stmts[name];
      if (!st) throw new Error(`unknown query ${name}`);
      const a = args.map((x) => (typeof x === 'boolean' ? (x ? 1 : 0) : x === undefined ? null : x));
      return st.all(...a);
    },
  };
}

function supabaseAdapter({ url, apiKey, secret, fetchImpl = fetch }) {
  const endpoint = `${url.replace(/\/+$/, '')}/rest/v1/rpc/`;
  return {
    kind: 'supabase',
    async q(name, args = []) {
      let gateway = 'waraku_q';
      if (name.startsWith('asset_')) gateway = 'waraku_asset_q';
      if (name === 'runtime_access') gateway = 'waraku_runtime_q';
      if (name === 'http_budget') gateway = 'waraku_rate_q';
      const res = await fetchImpl(endpoint + gateway, {
        method: 'POST',
        headers: { apikey: apiKey, authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
        body: JSON.stringify({ p_secret: secret, p_name: name, p_args: args.map((x) => (x === undefined ? null : x)) }),
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        throw new Error(`db ${name} failed: ${res.status}`);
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
