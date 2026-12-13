# Phase 4 — Traffic monitoring: status (commits T, U, V)

Recorded at HEAD `8eb7495` (`main`), 2026-12-13. Phase exit criterion from
audit §19: *native traffic views with correct visibility labelling* — met.

## What shipped

**Commit T `5f314dc` — engine capture** (`crates/homelan-engine/src/capture.rs`)
pnet/etherparse capture on a dedicated thread feeding an mpsc worker;
metadata-only flow aggregation (5-tuple + protocol, bounded in-memory table,
never persisted); ARP frames get endpoint extraction with NULL ports;
broadcast/multicast flagging; port-based service guess that returns `None`
when no known port matches (never a fabricated "other"); the §18
`VISIBILITY_NOTE` constant. Engine endpoints: `GET /capture/status`,
`POST /capture/start`, `POST /capture/stop`, `GET /flows` (limit ≤ 5000).

**Commit U `e217ef3` — flow mirror** (Bun side, migration 008)
`traffic_flows` + `capture_sources` tables; NULL-port flows dedupe through
generated COALESCE key columns; device links are ingest-time snapshots
(never rewritten, `SET NULL` on device deletion); single `engine_capture`
registry row (status cache, not a log); `FlowIngest` 30 s loop that reads
capture status first and only fetches while a capture actually runs (an idle
engine is never stored as "the traffic"); retention pruning via
`HOMELAN_FLOW_RETENTION_DAYS` (default 30).

**Commit V `8eb7495` — API + dashboard**
`web/src/server/routes/traffic-routes.ts`: `GET /api/v1/traffic/status`
(live engine probe only when configured; honest `captureError`; registry
cache labelled `lastKnown`), `GET /api/v1/traffic/flows` (mirror read —
never a live probe; limit/src_ip/dst_ip/device_id/proto validated),
`POST …/capture/start|stop` (zod-validated optional interface; audited
`traffic_capture_start`/`traffic_capture_stop` on ok and error; start nudges
one ingest tick). RBAC: traffic reads viewer-level, capture control
operator-level. Frontend `views/traffic.ts`: capture card, mirror card,
the §18 visibility block kept in view at all times, filterable flows table
with device-name resolution, capture-source registry table.

## Verification actually run

| Check | Result |
|---|---|
| `bun test` (web) | **325 pass, 0 fail** (baseline 323 + 2 new API tests; RBAC suite extended) |
| `bunx tsc --noEmit` | clean |
| `bun run build:web` | clean — `main.js` 135.22 KB |
| `cargo test` / clippy / fmt | untouched by V; last run at T: **111 pass**, clippy + fmt clean |
| live container smoke | pre-V (`hl-adguard-verify`, DNS/AdGuard); traffic routes exercised only by the test suite |

## Unfinished work — stated honestly

1. **Real-LAN capture is unverified** (audit §20 tier 4, hardware). Needs the
   compose stack with `cap_add: NET_RAW` on the engine (the single approved
   exception, §10) on the user's actual LAN. On a switched LAN the honest
   expectation — broadcast/multicast + this host's own unicast visible,
   unicast between other devices not — is exactly what §18 states, but it has
   not been observed on real hardware yet.
2. **Service labels are port-based guesses by design** (§18). No payload
   inspection (DNS query names, HTTP Host, TLS SNI) exists, and the UI never
   implies otherwise.
3. **No per-device bandwidth attribution.** It cannot be honest on a switched
   LAN (§18); interface counters are never divided into per-device numbers.
   The pre-existing bandwidth view stays counter-based and unlinked.
4. **Capture-source registry is engine-row only.** Managing non-engine
   sources (a future SPAN/TAP setup) is not implemented; the registry table
   is a status cache, not a management UI.
5. **Retention is env-only.** `HOMELAN_FLOW_RETENTION_DAYS` has no dashboard
   knob.
6. **No committed pcap fixtures** (§20 tier 2 suggested them). Commit T tests
   parsing against crafted in-memory frames instead; real `.pcap` files remain
   a possible future addition.

## Next

Phase 5 — security center (ARP-spoofing / IP-conflict / rogue-DHCP detectors
over the observation stream, DNS anomalies, suspicious-service detection,
alert model with evidence/confidence/ack).