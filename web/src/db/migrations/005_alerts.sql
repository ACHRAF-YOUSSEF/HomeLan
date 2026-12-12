-- 005_alerts.sql — Phase 2 (commit M): lightweight unknown-device alerts.
--
-- A device enters the "unknown" state when discovery finds it without a
-- category or a trust assignment. This table surfaces those devices once,
-- so an operator sees them instead of having to diff sweeps by eye.
--
-- Deliberately small — this is the Phase 2 lightweight form. The full
-- evidence/confidence/ack model (audit §"security_alerts") lands in
-- Phase 5 with the security-center detectors; until then:
--
--  * one row per (kind, device) — UNIQUE enforces "raise once";
--  * alerts are keyed by device UUID, never by IP: IP, MAC, and hostname
--    are observations (commit J), and an alert must survive a DHCP move
--    without pointing at a stale address. The current IP is resolved by
--    joining devices at read time;
--  * status is open|dismissed. Dismissal is sticky: re-discovery never
--    re-opens a dismissed alert. An operator dismisses either directly
--    (POST /api/alerts/:id/dismiss) or implicitly by categorizing or
--    trusting the device;
--  * ON DELETE CASCADE: if a device row is ever removed, its alerts go
--    with it — an alert about a device that no longer exists is noise.
--
-- kind is a CHECK today ('unknown_device') so the vocabulary stays honest
-- and reviewable; Phase 5 widens it alongside the detectors.

CREATE TABLE alerts (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  kind         TEXT NOT NULL CHECK (kind IN ('unknown_device')),
  device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  message      TEXT NOT NULL,
  status       TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'dismissed')),
  created_at   TEXT NOT NULL,
  dismissed_at TEXT,
  UNIQUE (kind, device_id)
);

-- The badge and the overview card filter on status; keep that cheap.
CREATE INDEX idx_alerts_status ON alerts(status);