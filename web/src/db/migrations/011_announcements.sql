-- 011_announcements.sql — Phase 6 (commit AA): dashboard announcements.
--
-- Audit §12 specifies `announcements(id, title, body, audience json, author,
-- created_at, expires_at)`. Announcements are a broadcast medium for the
-- dashboard ("dashboard-only for now" per audit §19): a short note posted by
-- an admin — a maintenance window, a new device policy, anything worth
-- saying to whoever is looking at the dashboard. There is no delivery
-- guarantee beyond "it is in the table while it is valid"; nothing here is
-- network telemetry and nothing here claims to be.
--
-- Column notes:
--   * id is a UUID (crypto.randomUUID in the repo layer) — no AUTOINCREMENT
--     because announcements have no natural ordering beyond created_at;
--   * audience is a JSON array of role names ("all" | "viewer" |
--     "operator" | "admin"); the server filters reads by the caller's role,
--     so a targeted note is not handed to users it was not addressed to;
--   * expires_at is NULL (never expires) or an ISO-8601 timestamp; past it,
--     the record leaves every read automatically — expiry is the removal
--     mechanism, DELETE is the early one.

CREATE TABLE announcements (
  id         TEXT PRIMARY KEY,
  title      TEXT NOT NULL,
  body       TEXT NOT NULL,
  audience   TEXT NOT NULL DEFAULT '["all"]',  -- JSON array of role names
  author     TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT                               -- NULL = never expires
);

CREATE INDEX idx_announcements_created ON announcements(created_at DESC);