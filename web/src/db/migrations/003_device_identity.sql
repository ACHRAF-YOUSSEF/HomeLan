-- 003_device_identity.sql — Phase 2 (commit J): permanent UUID identity.
--
-- Until now IPv4 was the natural key everywhere. From this migration the
-- UUID on devices.id is the permanent identity and IP/MAC/hostname are
-- observations recorded in device_identities. The registry can follow a
-- device when DHCP moves it, and group memberships — re-keyed onto UUIDs
-- here — survive the move untouched.
--
-- Honest-state rules:
--   * Identity timestamps are NULL until an observation actually happened;
--     the backfill inherits each device's own evidence (NULL where the row
--     was overlay-only and never scanned — no evidence is ever fabricated).
--   * (kind, value) is deliberately NOT unique: the same MAC observed on
--     two devices is legitimate data, and those conflicts are the signal
--     the resolver uses to raise the ambiguity flag.
--   * identity_ambiguous is a flag, never a verdict: it means the registry
--     cannot prove which row a contested observation belongs to, and the
--     resolver must never auto-merge on it. Nothing auto-clears; an
--     operator clears it explicitly.

CREATE TABLE device_identities (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id  TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL CHECK (kind IN ('ip', 'mac', 'hostname')),
  value      TEXT NOT NULL,
  first_seen_at TEXT,
  last_seen_at  TEXT,
  observation_source TEXT NOT NULL CHECK (observation_source IN ('scan', 'router', 'backfill', 'manual'))
);
CREATE INDEX idx_identities_device ON device_identities(device_id);
CREATE INDEX idx_identities_value ON device_identities(kind, value);

ALTER TABLE devices ADD COLUMN identity_ambiguous INTEGER NOT NULL DEFAULT 0;

-- Identity change log: every mutation the resolver makes is recorded here
-- with its evidence, so a contested merge can always be audited or reverted.
CREATE TABLE device_events (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  kind      TEXT NOT NULL,  -- ip_changed | mac_changed | hostname_changed | ambiguity_detected | ambiguity_cleared
  evidence  TEXT NOT NULL,  -- JSON payload describing the change
  at        TEXT NOT NULL
);
CREATE INDEX idx_device_events_device ON device_events(device_id);
CREATE INDEX idx_device_events_at ON device_events(at DESC);

-- Re-key group memberships from IP to device UUID. Memberships whose IP no
-- longer matches a device row would be orphans; devices are never deleted,
-- so the join covers everything (the JOIN drops nothing in practice).
CREATE TABLE device_group_members_new (
  group_id  TEXT NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  added_at  TEXT NOT NULL,
  PRIMARY KEY (group_id, device_id)
);
INSERT INTO device_group_members_new (group_id, device_id, added_at)
  SELECT m.group_id, d.id, m.added_at
  FROM device_group_members m
  JOIN devices d ON d.ip = m.ip;
DROP TABLE device_group_members;
ALTER TABLE device_group_members_new RENAME TO device_group_members;
CREATE INDEX idx_group_members_device ON device_group_members(device_id);

-- Backfill identity observations from existing device rows.
INSERT INTO device_identities (device_id, kind, value, first_seen_at, last_seen_at, observation_source)
  SELECT id, 'ip', ip, first_seen_at, last_seen_at, 'backfill' FROM devices;
INSERT INTO device_identities (device_id, kind, value, first_seen_at, last_seen_at, observation_source)
  SELECT id, 'mac', mac, first_seen_at, last_seen_at, 'backfill' FROM devices WHERE mac IS NOT NULL;
INSERT INTO device_identities (device_id, kind, value, first_seen_at, last_seen_at, observation_source)
  SELECT id, 'hostname', hostname, first_seen_at, last_seen_at, 'backfill' FROM devices WHERE hostname IS NOT NULL;