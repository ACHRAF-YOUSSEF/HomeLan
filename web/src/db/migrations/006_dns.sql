-- 006_dns.sql — Phase 3 (commit P): DNS query-log ingestion + provider registry.
--
-- The DNS instance's query log is a MIRROR, never the policy store (audit
-- §12): Homelan never derives policy from these rows, and the instance's
-- own log remains the complete, authoritative record. This table exists so
-- the dashboard can answer "what has this LAN been resolving, and what got
-- blocked" without re-paging the provider for every view, and so per-client
-- coverage can be reported honestly.
--
-- Ingestion contract (implemented in services/dns-query-log.ts):
--   * entries are bulk-inserted with INSERT OR IGNORE against the
--     (provider, client_ip, domain, qtype, at) uniqueness key, so a page
--     re-fetched across ticks — or after a restart — never duplicates;
--   * `blocked` is DERIVED from the entry's reason at ingest time
--     (Filtered*/Denied → blocked) and stored next to `reason`, which is
--     itself kept verbatim — nothing is normalized or rewritten;
--   * `client_device_id` is resolved from the client IP at insert time — a
--     snapshot: a later DHCP move does not rewrite history — and
--     ON DELETE SET NULL keeps the row as analytics when the device row
--     goes away;
--   * retention prunes by `at` age via the cleanup job; the DNS instance's
--     own retention setting is never touched (audit §16). Timestamps are
--     RFC3339 strings compared lexicographically (house style); a provider
--     emitting a non-UTC offset would skew ordering — AdGuard always emits
--     Z, and any deviation is the provider's, not a silent correction here.
--
-- dns_providers is the registry of instances Homelan has actually talked
-- to: one row per (kind, base_url), upserted on each successful ingestion
-- tick. status_json caches the last-known DnsStatus snapshot so the
-- dashboard can show an honest "last known state" while an instance is
-- unreachable — a cache, never a claim of current reachability. The row is
-- the anchor dns_sync_state (migration 007) will reference.

CREATE TABLE dns_providers (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  kind            TEXT NOT NULL,             -- provider registry id, e.g. "adguard"
  base_url        TEXT NOT NULL,
  status_json     TEXT,                      -- last-known DnsStatus snapshot (JSON)
  last_checked_at TEXT,                      -- when that snapshot was taken
  UNIQUE (kind, base_url)
);

CREATE TABLE dns_queries (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  provider         TEXT NOT NULL,            -- dns_providers.kind the entry came from
  client_ip        TEXT NOT NULL,            -- as seen by the DNS instance
  client_name      TEXT,                     -- instance-matched persistent-client name (nullable)
  client_device_id TEXT REFERENCES devices(id) ON DELETE SET NULL, -- snapshot link
  domain           TEXT NOT NULL,
  qtype            TEXT NOT NULL,
  qclass           TEXT NOT NULL,
  response_status  TEXT NOT NULL,            -- instance status code: OK, NOERROR, NXDOMAIN, ...
  reason           TEXT NOT NULL,            -- instance reason string, verbatim
  blocked          INTEGER NOT NULL,         -- derived from reason at ingest (Filtered*/Denied)
  answers_json     TEXT,                     -- JSON array of answer strings
  cached           INTEGER NOT NULL,
  elapsed_ms       REAL NOT NULL,
  upstream         TEXT,                     -- answering upstream; NULL for local answers
  rules_json       TEXT,                     -- JSON array of deciding rules {filterListId, text}
  answer_dnssec    TEXT,
  proto            TEXT,
  at               TEXT NOT NULL,            -- instance timestamp, verbatim (RFC3339)
  UNIQUE (provider, client_ip, domain, qtype, at)
);

CREATE INDEX idx_dns_queries_at ON dns_queries(at DESC);
CREATE INDEX idx_dns_queries_client_ip ON dns_queries(client_ip);
CREATE INDEX idx_dns_queries_client_device ON dns_queries(client_device_id);