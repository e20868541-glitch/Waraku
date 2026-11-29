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

/** All key logic lives here so routes stay thin and tests can hit it directly. */
function createKeyStore(db, cfg, now = () => Date.now()) {
  const q = {
    insert: db.prepare(`INSERT INTO keys (key, type, hwid, note, created_at, duration_ms, activated_at, expires_at, ip_hash)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`),
    byKey: db.prepare('SELECT * FROM keys WHERE key = ?'),
    activeFreeByHwid: db.prepare(`SELECT * FROM keys WHERE hwid = ? AND type = 'free' AND revoked = 0 AND expires_at > ?
                                  ORDER BY expires_at DESC LIMIT 1`),
    countByIpSince: db.prepare(`SELECT COUNT(*) AS n FROM keys WHERE ip_hash = ? AND type = 'free' AND created_at > ?`),
    bind: db.prepare('UPDATE keys SET hwid = ?, activated_at = ?, expires_at = ? WHERE id = ?'),
    touch: db.prepare('UPDATE keys SET last_used_at = ?, uses = uses + 1 WHERE id = ?'),
    revoke: db.prepare('UPDATE keys SET revoked = ? WHERE key = ?'),
    resetHwid: db.prepare('UPDATE keys SET hwid = NULL WHERE key = ?'),
    del: db.prepare('DELETE FROM keys WHERE key = ?'),
    blacklisted: db.prepare('SELECT 1 FROM blacklist WHERE hwid = ?'),
    blAdd: db.prepare('INSERT OR REPLACE INTO blacklist (hwid, reason, created_at) VALUES (?, ?, ?)'),
    blDel: db.prepare('DELETE FROM blacklist WHERE hwid = ?'),
    blList: db.prepare('SELECT * FROM blacklist ORDER BY created_at DESC'),
    event: db.prepare('INSERT INTO events (type, created_at) VALUES (?, ?)'),
    purgeEvents: db.prepare('DELETE FROM events WHERE created_at < ?'),
    purgeExpired: db.prepare(`DELETE FROM keys WHERE type = 'free' AND expires_at < ?`),
  };

  function uniqueKey() {
    for (let i = 0; i < 10; i++) {
      const k = generateKeyString(cfg.keyPrefix);
      if (!q.byKey.get(k)) return k;
    }
    throw new Error('could not generate unique key');
  }

  function track(type) {
    q.event.run(type, now());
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

    isBlacklisted(hwid) {
      return !!q.blacklisted.get(hwid);
    },

    findActiveFreeKey(hwid) {
      return q.activeFreeByHwid.get(hwid, now()) || null;
    },

    ipQuotaLeft(ipHash) {
      const { n } = q.countByIpSince.get(ipHash, now() - DAY);
      return Math.max(0, cfg.maxKeysPerIpPerDay - n);
    },

    /** Free key from the Turnstile + Linkvertise flow: bound to the HWID immediately. */
    issueFreeKey(hwid, ipHash) {
      const t = now();
      const duration = cfg.keyDurationHours * HOUR;
      const key = uniqueKey();
      q.insert.run(key, 'free', hwid, null, t, duration, t, t + duration, ipHash);
      track('key_issued');
      return q.byKey.get(key);
    },

    /** Premium / lifetime keys made in the admin panel. HWID binds on first use. */
    createKeys({ type = 'premium', durationHours = null, count = 1, note = null }) {
      const t = now();
      const durationMs = type === 'lifetime' || !durationHours ? null : durationHours * HOUR;
      const out = [];
      for (let i = 0; i < count; i++) {
        const key = uniqueKey();
        q.insert.run(key, type, null, note, t, durationMs, null, null, null);
        out.push(key);
      }
      return out;
    },

    /**
     * Called by the Lua loader. Returns { status, key? }.
     * status: valid | invalid | expired | revoked | hwid_mismatch | blacklisted
     */
    validate(key, hwid) {
      if (typeof key !== 'string' || !hwid) return { status: 'invalid' };
      if (q.blacklisted.get(hwid)) return { status: 'blacklisted' };
      const row = q.byKey.get(key.trim().toUpperCase());
      if (!row) return { status: 'invalid' };
      if (row.revoked) return { status: 'revoked' };

      const t = now();
      if (!row.hwid) {
        // First activation: bind to this device, start the clock.
        const expires = row.duration_ms == null ? null : t + row.duration_ms;
        q.bind.run(hwid, t, expires, row.id);
        row.hwid = hwid;
        row.activated_at = t;
        row.expires_at = expires;
      } else if (row.hwid !== hwid) {
        return { status: 'hwid_mismatch' };
      }
      if (row.expires_at != null && row.expires_at <= t) return { status: 'expired', key: row };

      q.touch.run(t, row.id);
      track('validate_ok');
      return { status: 'valid', key: row };
    },

    get(key) {
      return q.byKey.get(key) || null;
    },
    setRevoked(key, revoked) {
      return q.revoke.run(revoked ? 1 : 0, key).changes > 0;
    },
    resetHwid(key) {
      return q.resetHwid.run(key).changes > 0;
    },
    remove(key) {
      return q.del.run(key).changes > 0;
    },

    blacklistAdd(hwid, reason) {
      q.blAdd.run(hwid, reason || null, now());
    },
    blacklistRemove(hwid) {
      return q.blDel.run(hwid).changes > 0;
    },
    blacklistList() {
      return q.blList.all();
    },

    list({ search = '', type = '', status = '', limit = 50, offset = 0 }) {
      const where = [];
      const args = [];
      const t = now();
      if (search) {
        where.push('(key LIKE ? OR hwid LIKE ? OR note LIKE ?)');
        const s = `%${search}%`;
        args.push(s, s, s);
      }
      if (type) {
        where.push('type = ?');
        args.push(type);
      }
      if (status === 'active') {
        where.push('revoked = 0 AND (expires_at IS NULL OR expires_at > ?)');
        args.push(t);
      } else if (status === 'expired') {
        where.push('expires_at IS NOT NULL AND expires_at <= ?');
        args.push(t);
      } else if (status === 'revoked') {
        where.push('revoked = 1');
      }
      const w = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const total = db.prepare(`SELECT COUNT(*) AS n FROM keys ${w}`).get(...args).n;
      const rows = db.prepare(`SELECT * FROM keys ${w} ORDER BY created_at DESC LIMIT ? OFFSET ?`).all(...args, limit, offset);
      return { total, rows: rows.map(publicView) };
    },

    stats() {
      const t = now();
      const one = (sql, ...a) => db.prepare(sql).get(...a).n;
      const ev = (type, since) => one('SELECT COUNT(*) AS n FROM events WHERE type = ? AND created_at > ?', type, since);
      // Hourly key issues for the last 24h.
      const hourly = [];
      for (let h = 23; h >= 0; h--) {
        const from = t - (h + 1) * HOUR;
        const to = t - h * HOUR;
        hourly.push({
          t: to,
          n: one(`SELECT COUNT(*) AS n FROM events WHERE type = 'key_issued' AND created_at > ? AND created_at <= ?`, from, to),
        });
      }
      return {
        activeKeys: one('SELECT COUNT(*) AS n FROM keys WHERE revoked = 0 AND (expires_at > ? OR (expires_at IS NULL AND hwid IS NOT NULL))', t),
        totalKeys: one('SELECT COUNT(*) AS n FROM keys'),
        premiumKeys: one(`SELECT COUNT(*) AS n FROM keys WHERE type != 'free'`),
        blacklisted: one('SELECT COUNT(*) AS n FROM blacklist'),
        issued24h: ev('key_issued', t - DAY),
        validations24h: ev('validate_ok', t - DAY),
        funnel24h: {
          started: ev('flow_start', t - DAY),
          captcha: ev('captcha_pass', t - DAY),
          checkpoint: ev('checkpoint_pass', t - DAY),
          issued: ev('key_issued', t - DAY),
        },
        hourly,
      };
    },

    /** Housekeeping: drop free keys expired > 7 days ago and events > 30 days old. */
    cleanup() {
      q.purgeExpired.run(now() - 7 * DAY);
      q.purgeEvents.run(now() - 30 * DAY);
    },
  };
}

module.exports = { createKeyStore, generateKeyString, HOUR, DAY };
