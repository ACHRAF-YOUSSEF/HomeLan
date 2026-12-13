-- 012_attendance.sql — Phase 7 (commit AE): attendance foundation.
--
-- Audit §12 specifies `attendance_devices(id, model, host, port, status)`
-- and `attendance_events(id, device_id, record_ref json, at)`, kept
-- strictly separate from network telemetry: an attendance terminal is an
-- HR data source, not a network device, and its rows never mix with the
-- devices/scans/flows tables.
--
-- Privacy invariants (audit §14.6), enforced by shape, not by hope:
--   * no biometric collection anywhere — there is no column for a
--     template, an image, or a fingerprint hash;
--   * raw payloads are never retained — record_ref is a *pointer* (a JSON
--     object naming the device-local record and its punch time), never the
--     terminal's raw attendance blob;
--   * attendance data is access-controlled (every read requires an
--     authenticated session) and audited (every write and every sync is an
--     audit entry).
--
-- Column notes:
--   * status is the terminal's lifecycle as Homelan last observed it —
--     'unknown' until a connection probe runs; nothing here assumes a
--     terminal is reachable because it was registered;
--   * events cascade on device deletion (PRAGMA foreign_keys = ON is
--     always set in db/index.ts): removing a terminal removes its history,
--     which is the privacy-correct default;
--   * port defaults to 4370, the ZKTeco comm port — a default, not a
--     verified fact about any specific model.

CREATE TABLE attendance_devices (
  id         TEXT PRIMARY KEY,
  model      TEXT NOT NULL,
  host       TEXT NOT NULL,
  port       INTEGER NOT NULL DEFAULT 4370,
  status     TEXT NOT NULL DEFAULT 'unknown',  -- unknown | online | offline | error
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE attendance_events (
  id         TEXT PRIMARY KEY,
  device_id  TEXT NOT NULL REFERENCES attendance_devices(id) ON DELETE CASCADE,
  record_ref TEXT NOT NULL,  -- JSON pointer {ref, at, ...} — never biometrics, never raw payloads
  at         TEXT NOT NULL
);

CREATE INDEX idx_attendance_events_device ON attendance_events(device_id, at DESC);