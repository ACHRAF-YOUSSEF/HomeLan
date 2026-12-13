-- 009_security_alerts.sql — Phase 5 (commit W): the alert model grows up.
--
-- Migration 005 shipped the deliberately-lightweight unknown-device alert.
-- Phase 5 (audit §19) replaces that minimum with the evidence/confidence/ack
-- model the security-center detectors need:
--
--   * kind widens from the single 'unknown_device' to the detector
--     vocabulary — ip_conflict, arp_anomaly, rogue_dhcp, dns_anomaly,
--     suspicious_service — so the badge vocabulary stays honest and
--     reviewable instead of free-text;
--   * device_id becomes nullable: a DNS anomaly or a suspicious service
--     can be about a client whose device row does not exist (or no longer
--     does). target_label is the always-present, human-readable subject
--     (an IP, a MAC, "client 10.0.0.7 via DNS") so an alert never renders
--     as an anonymous row; the device join only enriches it;
--   * confidence is nullable and only heuristic detectors set it:
--     'unknown_device' is a deterministic fact (unclassified), so its
--     confidence stays NULL rather than inventing a number. The audit's
--     honesty invariant (§14.8) is structural here — a heuristic finding
--     cannot be stored without a confidence label;
--   * detector names who raised the alert (discovery for the legacy path),
--     evidence_json carries the structured proof the detector saw, and
--     dedup_key collapses repeats: a partial unique index keeps at most one
--     LIVE (open|acknowledged) alert per key, so detector ticks never
--     spam. Dismissed rows are excluded from the index — a security
--     detector may re-arm after dismissal when the condition genuinely
--     recurs, while the unknown_device stickiness contract (commit M:
--     re-discovery never re-opens) is enforced in AlertRepo code, which
--     checks dismissed rows too for that kind;
--   * status gains 'acknowledged': "seen, still under investigation". It
--     keeps the alert in the list but out of the open badge, and it can
--     still be dismissed afterwards.
--
-- Rebuild procedure per the documented SQLite pattern (as in 004): fresh
-- table, explicit column lists both sides, drop, rename. Foreign keys are
-- off around the migration (runMigrations), so dropping alerts cannot
-- cascade; the ledger + foreign_key_check prove the result afterwards.

CREATE TABLE alerts_new (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  kind            TEXT NOT NULL CHECK (kind IN ('unknown_device', 'ip_conflict', 'arp_anomaly', 'rogue_dhcp', 'dns_anomaly', 'suspicious_service')),
  device_id       TEXT REFERENCES devices(id) ON DELETE CASCADE,
  target_label    TEXT NOT NULL,
  message         TEXT NOT NULL,
  confidence      TEXT CHECK (confidence IS NULL OR confidence IN ('low', 'medium', 'high')),
  detector        TEXT NOT NULL,
  evidence_json   TEXT,
  dedup_key       TEXT,
  status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'dismissed')),
  created_at      TEXT NOT NULL,
  acknowledged_at TEXT,
  dismissed_at    TEXT
);

INSERT INTO alerts_new (id, kind, device_id, target_label, message, confidence, detector, evidence_json, dedup_key, status, created_at, acknowledged_at, dismissed_at)
  SELECT a.id, a.kind, a.device_id, COALESCE(d.ip, 'device ' || a.device_id), a.message,
         NULL, 'discovery', NULL, NULL, a.status, a.created_at, NULL, a.dismissed_at
  FROM alerts a LEFT JOIN devices d ON d.id = a.device_id;

DROP TABLE alerts;
ALTER TABLE alerts_new RENAME TO alerts;

CREATE INDEX idx_alerts_status ON alerts(status);
CREATE INDEX idx_alerts_device ON alerts(device_id);

-- One live alert per dedup key. Dismissed rows are deliberately outside
-- the index: dismissal frees the key so a recurring condition can raise a
-- fresh alert (unknown_device stickiness lives in AlertRepo, not here).
CREATE UNIQUE INDEX idx_alerts_dedup ON alerts(dedup_key)
  WHERE dedup_key IS NOT NULL AND status != 'dismissed';