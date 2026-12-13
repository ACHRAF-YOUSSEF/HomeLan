# Phase 5 — Security center: status (commits W, X, Y, Z)

Recorded at HEAD `41ae511` (`main`), 2026-12-13. Phase exit criterion from
audit §19: *detectors tested against crafted fixture streams* — met (every
detector has crafted-input tests; none has met real LAN traffic yet, see
Unfinished work).

## What shipped

**Commit W `9915cd9` — alert model v2** (migration 009)
`kind` widens to the detector vocabulary (`ip_conflict`, `arp_anomaly`,
`rogue_dhcp`, `dns_anomaly`, `suspicious_service` alongside
`unknown_device`); `device_id` becomes nullable with an always-present
`target_label`; `confidence` is nullable and heuristic-only —
`unknown_device` stays NULL rather than inventing a number (audit §14.8
made structural); `detector` + `evidence_json` (structured proof) +
`dedup_key` with a partial unique index keeping one LIVE alert per key
(dismissed rows sit outside the index so detectors re-arm, while
unknown-device stickiness — the commit-M contract — stays enforced in
code); status gains `acknowledged` ("seen, under investigation": stays in
the list, out of the open badge). AlertRepo v2 (`raise` with dedup/re-arm
semantics, `acknowledgeById`), `POST /api(/v1)/alerts/:id/ack` (operator,
audited `alert_ack`, idempotent).

**Commit X `879ec8a` — engine anomaly module**
(`crates/homelan-engine/src/anomaly.rs`)
The capture reader hands every frame to `extract()`, which pulls the two
L2 identity observations a switched-LAN engine can honestly make: ARP
sender bindings (MAC ↔ IPv4) and the BOOTP fixed header of DHCP messages
(fixed-header parsing only — options and payload are never touched).
`AnomalyTracker` folds those into a bounded ring of suspicions:
`ip_conflict` (two MACs claimed one IPv4 inside the 10-minute conflict
window) and `rogue_dhcp` (two servers handed out one address). Every
finding carries `confidence: medium` and suspicion wording — a NIC swap,
a VM migration, proxy ARP, or two legitimate DHCP servers sharing a pool
look exactly like this. Findings refresh, never duplicate (1-minute
raise cooldown); the engine never persists. `GET /v1/anomalies` returns
the ring with the §18 visibility note verbatim.

**Commit Y `afee5a1` — security loop**
(`web/src/services/security-loop.ts`, migrations 010)
One 60 s timer, three self-healing sections — a failure in one never
blocks the others and nothing is ever simulated:
- *engine*: `/v1/anomalies` findings become alerts keyed by the engine's
  own stable dedup key, confidence and suspicion wording carried through
  verbatim; `deviceId` stays null (attributing a conflict to either MAC
  holder would be a guess — the actors travel in the evidence); unknown
  engine kinds are skipped honestly, never relabeled; no-op while the
  engine is unconfigured.
- *dns*: volume / NXDOMAIN-rate / tunneling heuristics over the
  `dns_queries` mirror window (15 min, capped at 5 000 rows). Volume
  (≥ 600 queries) and NXDOMAIN rate (≥ 40 queries and ≥ 50 %) stay
  `low`; the tunneling composite (≥ 25 queries under one 2-label suffix,
  ≥ 80 % of leftmost labels ≥ 24 chars, mean Shannon entropy ≥ 3.5
  bits/char) earns `medium`. 3.5 sits between digit-strings (~3.32,
  tracking IDs) and random tokens (hex ≈ 4.0); thresholds are biased to
  stay quiet on a healthy home LAN.
- *services*: devices' recorded open ports (from explicit TCP scans) ×
  the curated suspicious flag (migration 010: ftp, telnet, netbios-ssn,
  pptp, docker — plaintext, legacy, or unauthenticated-by-default;
  smb/rdp/mongodb/vnc/nfs/ipmi stay unflagged, a home LAN needs them).
  Deterministic inputs → no confidence label; the message says an open
  port is an exposure finding, not evidence of compromise.

One raising gate: repo live-key dedup plus an in-memory per-key cooldown
(1 h) so a dismissed suspicion re-arms at most once per cooldown, never
every tick. New alerts broadcast `alert_updated` — open dashboards upsert
without a refetch.

**Commit Z `41ae511` — security API + dashboard**
`web/src/server/routes/security-routes.ts`: `GET /api(/v1)/security/status`
(loop health + `engineConfigured` + the §18 note), `GET
…/security/anomalies` (the engine's ring forwarded verbatim; unconfigured
is an honest empty feed, unreachable surfaces as the engine's own 503),
`POST …/security/scan` (operator, like capture control — one immediate
real tick; the report says what each section actually did, partial
failures audit as errors). Frontend `views/security.ts`: detection-loop
card (section-by-section report + Run-checks-now), engine anomaly feed
(on-demand, honest states), suspicion list (security-kind alerts with
confidence-or-deterministic badge, evidence disclosure, ack/dismiss),
and a reading-rules block. Sidebar badges split honestly by kind (unknown
devices → Devices, detector suspicions → Security); the overview card
now keeps to its label.

## Verification actually run

| Check | Result |
|---|---|
| `cargo test` (workspace) | **129 pass, 0 fail** — incl. the anomaly module against crafted ARP/DHCP frame streams (conflict window, rebind-not-conflict, DHCP double-handout, ring bounds, cooldowns) |
| `cargo clippy -- -D warnings` / `cargo fmt` / release build | clean (last run at X; Y/Z are Bun-side) |
| `bun test` (web) | **361 pass, 0 fail** (baseline 330 before W; +5 W, +30 Y, +1 Z) |
| `bunx tsc --noEmit` | clean |
| `bun run build:web` | clean — `main.js` 147.10 KB |
| server e2e (Z) | all three security endpoints exercised end-to-end on a real spawned server: honest unconfigured states, audited zeros, RBAC (viewer reads / 403 on tick, operator tick passes the gate) |
| live container smoke | pre-Phase 5 (`hl-adguard-verify`, DNS/AdGuard); Phase 5 routes exercised only by the test suite |

## Unfinished work — stated honestly

1. **No detector has met real LAN traffic.** Engine anomalies and DNS
   heuristics are tested against crafted fixtures, not a capture of the
   user's actual network; false-positive/false-negative rates on real
   traffic are unknown. The thresholds are biased quiet on purpose, but
   "quiet by tuning" is not "verified".
2. **Real-LAN capture is still unverified** (carried from Phase 4). The
   engine section needs the compose stack with `cap_add: NET_RAW` on the
   engine (the single approved exception, §10) on the user's LAN. On a
   switched LAN a rogue server that never answers *this* host is simply
   not observed — the UI states this wherever engine findings appear.
3. **`arp_anomaly` is reserved vocabulary no detector raises yet.** ARP
   spoofing is covered indirectly (ip_conflict catches two MACs claiming
   one address; rogue_dhcp catches a hostile server); a dedicated ARP
   cache-poisoning pattern detector is not implemented.
4. **The DNS heuristics group by a 2-label suffix** — a registrable-domain
   proxy with no public-suffix list. A tunnel legitimately hosted under a
   common 2-label domain could aggregate; the bias is conservative but
   unmeasured.
5. **Suspicious-service detection only fires on explicit scans.** There
   is no continuous probing; a port opened after the last scan is not
   flagged until something scans again.
6. **The engine's anomaly ring is per-session and unpersisted by design.**
   Alerts (SQLite) are the durability layer; an engine restart loses the
   ring, and the security view says so where the feed is shown.
7. **TP-Link AX1500 hardware verification** (audit §17) remains blocked
   on the user's router URL/credentials — untouched by Phase 5, still
   open before any Phase 6 write path.
8. **No committed pcap fixtures** (carried from Phase 4); crafted
   in-memory frames stand in.

## Next

Phase 6 — office LAN: printer/NAS/SMB/RDP/VNC/SSH/DB discovery via bounded
probes + service metadata, office resources view, announcements
(DB-backed, dashboard-only for now), TP-Link adapter verification on real
hardware + optional write path with the approval flow.