'use strict';

const crypto = require('node:crypto');

const HOUR = 3600 * 1000;
const DAY = 24 * HOUR;
// No 0/O/1/I/L — keys get read off screens and typed by hand.
const ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';

function randomGroup(len) {
  const bytes = crypto.randomBytes(len);
  let s = '';
  for (let i = 0; i < len; i++) s += ALPHABET[bytes[i] % ALPHABET.length];
  return s;
}

function generateKeyString(prefix) {
  return `${prefix}-${randomGroup(4)}-${randomGroup(4)}-${randomGroup(4)}-${randomGroup(4)}`;
}

/** All key logic lives here so routes stay thin. `db.q(name, args)` is the data layer. */
function createKeyStore(db, cfg, now = () => Date.now()) {
  const one = async (name, args) => (await db.q(name, args))[0] || null;

  async function uniqueKey() {
    for (let i = 0; i < 10; i++) {
      const k = generateKeyString(cfg.keyPrefix);
      if (!(await one('key_get', [k]))) return k;
    }
    throw new Error('could not generate unique key');
  }

  async function track(type) {
    await db.q('event_add', [type, now()]);
  }

  function publicView(row) {
    if (!row) return null;
    return {
      key: row.key,
      type: row.type,
      hwid: row.hwid,
      note: row.note,
      createdAt: row.created_at,
      activatedAt: row.activated_at,
      expiresAt: row.expires_at,
      durationMs: row.duration_ms,
      revoked: !!row.revoked,
      lastUsedAt: row.last_used_at,
      uses: row.uses,
    };
  }

  return {
    track,
    publicView,

    async isBlacklisted(hwid) {
      return !!(await one('bl_get', [hwid]));
    },

    async findActiveFreeKey(hwid) {
      return one('key_active_free', [hwid, now()]);
    },

    async ipQuotaLeft(ipHash, max = cfg.maxKeysPerIpPerDay) {
      const { n } = await one('key_count_ip', [ipHash, now() - DAY]);
      return Math.max(0, max - Number(n));
    },

    /** Free key from the Turnstile + Linkvertise flow: bound to the HWID immediately. */
    async issueFreeKey(hwid, ipHash, hours = cfg.keyDurationHours) {
      const t = now();
      const duration = hours * HOUR;
      const key = await uniqueKey();
      await db.q('key_insert', [key, 'free', hwid, null, t, duration, t, t + duration, ipHash]);
      await track('key_issued');
      return one('key_get', [key]);
    },

    /** Premium / lifetime keys made in the admin panel. HWID binds on first use. */
    async createKeys({ type = 'premium', durationHours = null, count = 1, note = null }) {
      const t = now();
      const durationMs = type === 'lifetime' || !durationHours ? null : durationHours * HOUR;
      const out = [];
      for (let i = 0; i < count; i++) {
        const key = await uniqueKey();
        await db.q('key_insert', [key, type, null, note, t, durationMs, null, null, null]);
        out.push(key);
      }
      return out;
    },

    /**
     * Called by the Lua loader. Returns { status, key? }.
     * status: valid | invalid | expired | revoked | hwid_mismatch | blacklisted
     */
    async validate(key, hwid) {
      if (typeof key !== 'string' || !hwid) return { status: 'invalid' };
      if (await one('bl_get', [hwid])) return { status: 'blacklisted' };
      const row = await one('key_get', [key.trim().toUpperCase()]);
      if (!row) return { status: 'invalid' };
      if (row.revoked) return { status: 'revoked' };

      const t = now();
      if (!row.hwid) {
        // First activation: bind to this device, start the clock.
        const expires = row.duration_ms == null ? null : t + Number(row.duration_ms);
        await db.q('key_bind', [hwid, t, expires, row.id]);
        row.hwid = hwid;
        row.activated_at = t;
        row.expires_at = expires;
      } else if (row.hwid !== hwid) {
        return { status: 'hwid_mismatch' };
      }
      if (row.expires_at != null && row.expires_at <= t) return { status: 'expired', key: row };

      await db.q('key_touch', [t, row.id]);
      await track('validate_ok');
      return { status: 'valid', key: row };
    },

    async get(key) {
      return one('key_get', [key]);
    },
    async setRevoked(key, revoked) {
      return (await db.q('key_revoke', [!!revoked, key])).length > 0;
    },
    async resetHwid(key) {
      return (await db.q('key_reset_hwid', [key])).length > 0;
    },
    async remove(key) {
      return (await db.q('key_delete', [key])).length > 0;
    },

    async blacklistAdd(hwid, reason) {
      await db.q('bl_add', [hwid, reason || null, now()]);
    },
    async blacklistRemove(hwid) {
      return (await db.q('bl_delete', [hwid])).length > 0;
    },
    async blacklistList() {
      return db.q('bl_list', []);
    },

    async list({ search = '', type = '', status = '', limit = 50, offset = 0 }) {
      const s = search ? `%${search}%` : null;
      const filter = [s, type || null, status || null, now()];
      const [{ n }] = await db.q('keys_count', filter);
      const rows = await db.q('keys_list', [...filter, limit, offset]);
      return { total: Number(n), rows: rows.map(publicView) };
    },

    async stats() {
      const t = now();
      const s = await one('stats', [t, t - DAY]);
      const buckets = new Map((await db.q('hourly', [t, t - DAY])).map((r) => [Number(r.h), Number(r.n)]));
      const hourly = [];
      for (let h = 23; h >= 0; h--) hourly.push({ t: t - h * HOUR, n: buckets.get(h) || 0 });
      const n = (k) => Number(s[k]);
      return {
        activeKeys: n('active'),
        totalKeys: n('total'),
        premiumKeys: n('premium'),
        blacklisted: n('blacklisted'),
        issued24h: n('issued'),
        validations24h: n('validations'),
        loads24h: n('loads'),
        games: n('games'),
        funnel24h: { started: n('started'), captcha: n('captcha'), checkpoint: n('checkpoint'), issued: n('issued') },
        hourly,
      };
    },

    /** Housekeeping: drop free keys expired > 7 days ago and events > 30 days old. */
    async cleanup() {
      await db.q('purge_keys', [now() - 7 * DAY]);
      await db.q('purge_events', [now() - 30 * DAY]);
      await db.q('purge_loads', [now() - 30 * DAY]);
      // Short-lived rows: clear anything already past its window / expiry.
      await db.q('rl_purge', [now()]);
      await db.q('token_purge', [now()]);
    },
  };
}

module.exports = { createKeyStore, generateKeyString, HOUR, DAY };
