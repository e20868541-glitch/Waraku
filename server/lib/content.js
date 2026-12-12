'use strict';

const crypto = require('node:crypto');
const { KEY, readAppearance } = require('./ui-appearance');

const STATUSES = ['working', 'updating', 'hidden'];
const SETTINGS_TTL_MS = 15_000;

/** Settings the admin can change. Values are strings in the DB; `typed()` parses them. */
const SETTING_KEYS = ['discord_url', 'announcement', 'executors', 'key_hours', 'checkpoints', 'max_keys_per_ip', 'keys_enabled'];

const clampInt = (v, def, min, max) => {
  const n = Number.parseInt(v, 10);
  return Number.isNaN(n) ? def : Math.min(max, Math.max(min, n));
};

const lines = (s) => String(s || '').split('\n').map((x) => x.trim()).filter(Boolean);

/** "Wave | Windows | full" → { name, platform, status } */
function parseExecutors(text) {
  return lines(text).slice(0, 50).map((l) => {
    const [name, platform = '', status = 'full'] = l.split('|').map((x) => x.trim());
    return { name, platform, status: status === 'partial' ? 'partial' : 'full' };
  }).filter((e) => e.name);
}

function cleanPlaceIds(v) {
  const s = String(v || '').trim();
  if (s === '*') return '*';
  return [...new Set(s.split(/[\s,]+/).filter((x) => /^\d{1,20}$/.test(x)))].join(',');
}

/** Short tag embedded in every served script; the load log maps it back to the key. */
function fingerprint(secret, key) {
  return crypto.createHmac('sha256', secret).update(`fp:${key}`).digest('hex').slice(0, 12);
}

function createContent(db, cfg, now = () => Date.now()) {
  let cache = null;
  let cachedAt = 0;

  const defaults = () => ({
    discord_url: cfg.discordUrl,
    announcement: '',
    executors: '',
    key_hours: String(cfg.keyDurationHours),
    checkpoints: String(cfg.checkpoints),
    max_keys_per_ip: String(cfg.maxKeysPerIpPerDay),
    keys_enabled: '1',
  });

  async function rawSettings() {
    if (cache && now() - cachedAt < SETTINGS_TTL_MS) return cache;
    const rows = await db.q('settings_all', []);
    cache = { ...defaults(), ...Object.fromEntries(rows.map((r) => [r.name, r.value])) };
    cachedAt = now();
    return cache;
  }

  async function settings() {
    const s = await rawSettings();
    return {
      uiAppearance: readAppearance(s),
      discordUrl: /^https:\/\//.test(s.discord_url) ? s.discord_url : '',
      announcement: String(s.announcement || '').slice(0, 300),
      executors: parseExecutors(s.executors),
      executorsText: s.executors || '',
      keyHours: clampInt(s.key_hours, cfg.keyDurationHours, 1, 24 * 30),
      checkpoints: clampInt(s.checkpoints, cfg.checkpoints, 1, 5),
      maxKeysPerIp: clampInt(s.max_keys_per_ip, cfg.maxKeysPerIpPerDay, 1, 1000),
      keysEnabled: s.keys_enabled !== '0',
    };
  }

  async function saveSettings(input) {
    const t = now();
    for (const k of SETTING_KEYS) {
      if (input[k] === undefined) continue;
      let v = String(input[k]).slice(0, 4000);
      if (k === 'discord_url' && v && !/^https:\/\/[^\s]+$/.test(v)) throw Object.assign(new Error('bad_url'), { status: 400 });
      if (k === 'keys_enabled') v = v === '0' || v === 'false' ? '0' : '1';
      await db.q('setting_set', [k, v, t]);
    }
    cache = null;
  }

  function cleanGame(input) {
    const name = String(input.name || '').trim().slice(0, 80);
    if (!name) throw Object.assign(new Error('name_required'), { status: 400 });
    return {
      name,
      placeIds: cleanPlaceIds(input.placeIds),
      status: STATUSES.includes(input.status) ? input.status : 'working',
      features: lines(input.features).slice(0, 30).map((x) => x.slice(0, 80)).join('\n'),
      sort: clampInt(input.sort, 0, -1000, 1000),
    };
  }

  const publicGame = (g) => ({
    id: Number(g.id),
    name: g.name,
    status: g.status,
    features: lines(g.features),
  });

  return {
    async saveAppearance(appearance) {
      await db.q('setting_set', [KEY, JSON.stringify(appearance), now()]);
      cache = null;
    },
    SETTING_KEYS,
    settings,
    rawSettings,
    saveSettings,
    fingerprint: (key) => fingerprint(cfg.sessionSecret, key),

    async publicGames() {
      return (await db.q('games_public', [])).map(publicGame);
    },
    async adminGames() {
      return (await db.q('games_admin', [])).map((g) => ({
        ...publicGame(g),
        placeIds: g.place_ids,
        sort: Number(g.sort),
        version: Number(g.version),
        updatedAt: Number(g.updated_at),
        scriptSize: Number(g.script_size),
      }));
    },
    async getGame(id) {
      const g = (await db.q('game_get', [Number(id)]))[0];
      if (!g) return null;
      return { ...publicGame(g), placeIds: g.place_ids, sort: Number(g.sort), version: Number(g.version), script: g.script };
    },
    async createGame(input) {
      const g = cleanGame(input);
      const script = String(input.script || '');
      const [{ id }] = await db.q('game_insert', [g.name, g.placeIds, g.status, g.features, script, g.sort, now()]);
      return Number(id);
    },
    async updateGame(id, input) {
      const g = cleanGame(input);
      const script = typeof input.script === 'string' ? input.script : null;
      return (await db.q('game_update', [Number(id), g.name, g.placeIds, g.status, g.features, g.sort, now(), script])).length > 0;
    },
    async deleteGame(id) {
      return (await db.q('game_delete', [Number(id)])).length > 0;
    },
    async scriptForPlace(placeId) {
      return (await db.q('game_for_place', [placeId]))[0] || null;
    },

    async changelog() {
      return (await db.q('changelog_list', [])).map((c) => ({ id: Number(c.id), version: c.version, date: c.date, changes: lines(c.changes) }));
    },
    async addChangelog(input) {
      const version = String(input.version || '').trim().slice(0, 30);
      const date = /^\d{4}-\d{2}-\d{2}$/.test(input.date) ? input.date : new Date(now()).toISOString().slice(0, 10);
      const changes = lines(input.changes).slice(0, 30).map((x) => x.slice(0, 200)).join('\n');
      if (!version || !changes) throw Object.assign(new Error('version_and_changes_required'), { status: 400 });
      await db.q('changelog_insert', [version, date, changes, now()]);
    },
    async deleteChangelog(id) {
      return (await db.q('changelog_delete', [Number(id)])).length > 0;
    },

    async logLoad({ fp, keyId, gameId, placeId, ok, reason, ipHash }) {
      await db.q('load_add', [null, null, fp || null, gameId ?? null, placeId || null, !!ok, reason || null, ipHash || null, now(), keyId ?? null]);
    },
    async loads(search, limit = 100) {
      const rows = await db.q('loads_list', [search ? `%${search}%` : null, limit]);
      return rows.map((l) => ({
        id: Number(l.id), keyId: l.key_id == null ? null : Number(l.key_id), fp: l.fp, gameName: l.game_name, placeId: l.place_id,
        ok: !!l.ok, reason: l.reason, createdAt: Number(l.created_at),
      }));
    },
  };
}

module.exports = { createContent, parseExecutors, cleanPlaceIds, fingerprint, SETTING_KEYS };
