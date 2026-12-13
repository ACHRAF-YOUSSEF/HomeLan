-- 008_traffic.sql — Phase 4 (commit U): flow mirror + capture-source registry.
--
-- Unified traffic event model (audit §12/§18). Two rules govern this schema:
--
--   1. Visibility honesty. The engine captures at the datalink layer of the
--      host only (audit §18): broadcast/multicast plus the host's own
--      unicast. Unicast between OTHER devices is NOT observed without a
--      SPAN port — and nothing here may imply otherwise. `capture_source`
--      records where each row came from so every consumer can label the
--      limits, and interface counters are never divided into per-device
--      bandwidth anywhere.
--   2. Ingestion, not the source of truth. The engine holds the live
--      aggregation in memory and never persists; this mirror is what the
--      dashboard reads. Rows are upserted wholesale from the engine's
--      current session aggregates: on conflict the engine's newest numbers
--      REPLACE the old ones (bytes/packets are session-cumulative and a
--      capture restart legitimately resets them). Device links are
--      ingest-time snapshots that are never rewritten once set — a later
--      DHCP move does not edit history, and ON DELETE SET NULL keeps rows
--      as analytics when a device row goes away (same contract as
--      dns_queries, migration 006).
--
-- NULL-port flows (ICMP, other protocols): SQLite treats NULLs as distinct
-- in a UNIQUE constraint, which would let the same portless flow
-- multiply. The generated *_key columns collapse NULL to 0 for the unique
-- index only; the stored ports stay NULL so reads never invent a port.
--
-- Timestamps are RFC3339 strings compared lexicographically (house style,
-- the engine's unix_to_rfc3339 is fixed-width and sorts chronologically).

CREATE TABLE traffic_flows (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  src_ip           TEXT NOT NULL,
  dst_ip           TEXT NOT NULL,
  src_device_id    TEXT REFERENCES devices(id) ON DELETE SET NULL, -- ingest-time snapshot
  dst_device_id    TEXT REFERENCES devices(id) ON DELETE SET NULL,
  src_port         INTEGER,               -- NULL for portless protocols (icmp, other)
  dst_port         INTEGER,
  src_port_key     INTEGER GENERATED ALWAYS AS (COALESCE(src_port, 0)) STORED,
  dst_port_key     INTEGER GENERATED ALWAYS AS (COALESCE(dst_port, 0)) STORED,
  proto            TEXT NOT NULL,         -- engine vocabulary: tcp, udp, icmp, ip/N
  service          TEXT,                  -- engine's port-based GUESS; NULL when unknown
  bytes            INTEGER NOT NULL,
  packets          INTEGER NOT NULL,
  first_at         TEXT NOT NULL,         -- engine session window, verbatim
  last_at          TEXT NOT NULL,
  capture_source   TEXT NOT NULL,         -- "datalink" today; SPAN etc. later (§18 labelling)
  direction        TEXT NOT NULL,         -- out | in | segment (relative to the capture host)
  UNIQUE (src_ip, dst_ip, src_port_key, dst_port_key, proto, capture_source)
);

CREATE INDEX idx_traffic_flows_last_at ON traffic_flows(last_at DESC);
CREATE INDEX idx_traffic_flows_src_ip ON traffic_flows(src_ip);
CREATE INDEX idx_traffic_flows_dst_ip ON traffic_flows(dst_ip);
CREATE INDEX idx_traffic_flows_src_device ON traffic_flows(src_device_id);
CREATE INDEX idx_traffic_flows_dst_device ON traffic_flows(dst_device_id);

-- Registry of capture sources Homelan has actually talked to (audit §12).
-- The engine_capture row is refreshed on every flow-ingest tick; the engine
-- captures on exactly one interface at a time, so a changed interface
-- REPLACES the row rather than accumulating history — this table is a
-- status cache, not a log. status_json caches the newest engine capture-
-- status snapshot (a cache for offline display, never a claim of current
-- capture). `active` is the last-known running flag — after a dashboard
-- restart the engine's own state is re-read on the first tick, so this is
-- never the only truth. `error` is the last polling failure, verbatim; it
-- clears on the next successful tick. kind/interface follow the audit enum;
-- future sources (dns_log, iface_counter, router_stats, span) reuse this
-- table when they land — those MAY hold multiple rows (a SPAN mirror can
-- have several), hence the (kind, interface) key rather than kind alone.
CREATE TABLE capture_sources (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  kind            TEXT NOT NULL CHECK (kind IN ('engine_capture', 'dns_log', 'iface_counter', 'router_stats', 'span')),
  interface       TEXT,                   -- engine-reported interface (NULL when stopped/unset)
  interface_key   TEXT GENERATED ALWAYS AS (COALESCE(interface, '')) STORED,
  active          INTEGER NOT NULL DEFAULT 0,
  error           TEXT,
  status_json     TEXT,                   -- last-known engine capture-status snapshot (JSON)
  last_seen_at    TEXT,                   -- when that snapshot was taken
  UNIQUE (kind, interface_key)
);