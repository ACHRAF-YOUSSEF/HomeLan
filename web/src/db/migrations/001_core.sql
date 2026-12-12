-- 001_core.sql — Phase 1 foundation schema.
--
-- Identity note: device rows carry a UUID primary key, but until the Phase 2
-- identity-resolution work lands, IPv4 is the unique natural key and group
-- memberships reference IPs. Phase 2 adds device_identities and re-keys
-- memberships onto UUIDs behind a later migration.
--
-- Honest-state rules baked into the schema:
--   * first_seen_at is NULL until a scan actually observed the device —
--     overlay-only imports never fabricate "first seen" evidence.
--   * connection_status distinguishes 'never_seen' from 'offline'; absence
--     from one sweep is weak evidence, never deletion.

CREATE TABLE users (
  id            TEXT PRIMARY KEY,
  username      TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,                          -- argon2id via Bun.password
  role          TEXT NOT NULL DEFAULT 'admin' CHECK (role IN ('admin', 'operator', 'viewer')),
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

-- Bearer tokens are stored only as SHA-256 hashes: a database dump must not
-- hand an attacker working sessions.
CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,                          -- epoch ms
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_sessions_user ON sessions(user_id);

CREATE TABLE devices (
  id                TEXT PRIMARY KEY,                   -- UUID
  ip                TEXT NOT NULL UNIQUE,
  hostname          TEXT,
  mac               TEXT,
  vendor            TEXT,
  name              TEXT,                               -- admin overlay fields live on the device row
  category          TEXT NOT NULL DEFAULT 'unknown' CHECK (category IN ('computer', 'smartphone', 'tablet', 'printer', 'iot', 'router', 'unknown')),
  trusted           INTEGER NOT NULL DEFAULT 0,
  first_seen_at     TEXT,                               -- NULL until first scan evidence
  last_seen_at      TEXT,
  reachable         INTEGER NOT NULL DEFAULT 0,
  connection_status TEXT NOT NULL DEFAULT 'never_seen' CHECK (connection_status IN ('online', 'offline', 'never_seen')),
  internet_access   TEXT NOT NULL DEFAULT 'unknown' CHECK (internet_access IN ('unknown', 'online', 'blocked')),
  block_reason      TEXT,
  open_ports        TEXT,                               -- JSON array from the last explicit port scan
  last_scan_subnet  TEXT
);
CREATE INDEX idx_devices_last_seen ON devices(last_seen_at);

CREATE TABLE device_groups (
  id   TEXT PRIMARY KEY,
  name TEXT NOT NULL
);

CREATE TABLE device_group_members (
  group_id TEXT NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
  ip       TEXT NOT NULL,
  added_at TEXT NOT NULL,
  PRIMARY KEY (group_id, ip)
);

-- Scan history: replaces the dashboard's read side of history.json. The CLI's
-- own JSON history remains CLI-only (out of the backend's scope).
CREATE TABLE scans (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  subnet       TEXT NOT NULL,
  scanned_at   TEXT NOT NULL,
  device_count INTEGER NOT NULL,
  source       TEXT NOT NULL DEFAULT 'engine' CHECK (source IN ('cli', 'engine', 'scheduled'))
);
CREATE INDEX idx_scans_scanned_at ON scans(scanned_at DESC);

CREATE TABLE scan_devices (
  scan_id  INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  ip       TEXT NOT NULL,
  hostname TEXT,
  mac      TEXT,
  PRIMARY KEY (scan_id, ip)
);

CREATE TABLE audit_logs (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT NOT NULL,
  actor     TEXT NOT NULL,
  action    TEXT NOT NULL,
  target    TEXT,                                       -- JSON {ip, name?} or NULL
  detail    TEXT NOT NULL,
  result    TEXT NOT NULL CHECK (result IN ('ok', 'error')),
  error     TEXT
);

-- Import bookkeeping: makes the one-shot JSON importer idempotent.
CREATE TABLE import_ledger (
  source      TEXT PRIMARY KEY,                         -- e.g. "audit.jsonl", "inventory.json"
  detail      TEXT,                                     -- importer-specific resume state (byte offset / content hash)
  imported_at TEXT NOT NULL
);

CREATE TABLE system_settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL                                   -- JSON
);