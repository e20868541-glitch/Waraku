'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const SCHEMA = `
CREATE TABLE IF NOT EXISTS keys (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  key           TEXT    NOT NULL UNIQUE,
  type          TEXT    NOT NULL DEFAULT 'free',     -- free | premium | lifetime
  hwid          TEXT,                                 -- NULL until first activation (premium)
  note          TEXT,
  created_at    INTEGER NOT NULL,
  duration_ms   INTEGER,                              -- NULL = lifetime
  activated_at  INTEGER,
  expires_at    INTEGER,                              -- NULL = not activated yet / lifetime
  revoked       INTEGER NOT NULL DEFAULT 0,
  last_used_at  INTEGER,
  uses          INTEGER NOT NULL DEFAULT 0,
  ip_hash       TEXT
);
CREATE INDEX IF NOT EXISTS idx_keys_hwid    ON keys(hwid);
CREATE INDEX IF NOT EXISTS idx_keys_expires ON keys(expires_at);
CREATE INDEX IF NOT EXISTS idx_keys_ip      ON keys(ip_hash, created_at);

CREATE TABLE IF NOT EXISTS flows (
  id             TEXT    PRIMARY KEY,
  hwid           TEXT    NOT NULL,
  ip_hash        TEXT    NOT NULL,
  stage          INTEGER NOT NULL DEFAULT 0,          -- 0 = captcha, 1..N = checkpoints, N+1 = done
  cp_token       TEXT,
  cp_started_at  INTEGER,
  created_at     INTEGER NOT NULL,
  key            TEXT
);
CREATE INDEX IF NOT EXISTS idx_flows_created ON flows(created_at);

CREATE TABLE IF NOT EXISTS blacklist (
  hwid        TEXT PRIMARY KEY,
  reason      TEXT,
  created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  type        TEXT    NOT NULL,
  created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events ON events(type, created_at);
`;

function openDb(dbPath) {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
  db.exec(SCHEMA);
  return db;
}

module.exports = { openDb };
