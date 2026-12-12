# Phase 0 — Homelan Repository Audit & Architecture Proposal

**Status:** Audit complete. No code has been modified. Awaiting approval before Phase 1.
**Date:** 2026-12-12
**Repository audited:** `portwatch` @ `1eb8f49` (single commit, clean tree)

---

## 1. Repository structure (as found)

```
portwatch/
├── Cargo.toml               # single package "portwatch" v0.1.0, edition 2024, MSRV 1.85, MIT
├── Cargo.lock
├── README.md                # thorough: features, safety model, dashboard docs, architecture notes
├── LICENSE                  # MIT
├── .gitignore               # /target, /web/node_modules, /web/public/dist, /data
├── src/                     # Rust library + CLI binary (~1,955 LOC source)
│   ├── lib.rs               # module surface: discovery, error, history, ip, netinfo, probing
│   ├── main.rs              # clap CLI: info | discover | ports | history | watch (+ --json contracts)
│   ├── error.rs             # thiserror enum; every fallible path funnels through it
│   ├── ip.rs                # Cidr: parse/contains/hosts/usable_size + 65,536-address scan guard
│   ├── probing.rs           # TCP connect probe, bounded-concurrency scan_ports, port-list parsing
│   ├── netinfo.rs           # gateway (/proc/net/route), interfaces (getifaddrs FFI), /etc/hosts,
│   │                        #   reverse DNS via getnameinfo (spawn_blocking + timeout + semaphore)
│   ├── discovery.rs         # sweep orchestration: TCP probes ⇄ ARP cache ⇄ hostname enrichment
│   └── history.rs           # ScanRecord/DeviceEntry model, JSON storage (trim 100), diff, RFC3339
├── tests/
│   └── cli.rs               # 11 end-to-end tests driving the real binary, loopback-only
├── data/                    # runtime state (gitignored): audit.jsonl present; inventory/schedules/
│                            #   router.json/history.json created on demand
├── target/                  # build artifacts (debug binary present)
└── web/                     # Bun + TypeScript dashboard package (~7,100 LOC incl. tests)
    ├── package.json         # deps: none at runtime; devDeps: @types/bun, lucide (icons only)
    ├── tsconfig.json        # strict, noEmit, bundler resolution
    ├── bun.lock
    ├── public/              # index.html (app shell) + dist/ (built, gitignored)
    ├── src/
    │   ├── shared/types.ts  # single source of truth for wire types (devices, router, auth, SSE)
    │   ├── server/          # Bun.serve HTTP server + hand-rolled routing + static serving
    │   │   ├── main.ts, config.ts, auth.ts (bearer sessions), sse.ts (EventHub)
    │   │   └── routes/      # system, scan, device, router, control routes + http error mapping
    │   ├── services/        # device-store, inventory (JSON), audit-log (JSONL), rust-cli (spawn),
    │   │   │                #   oui (11-entry OUI subset), scheduler (JSON), watch-manager,
    │   │   └── control-service, router-manager
    │   ├── router-integrations/
    │   │   ├── types.ts     # RouterProvider interface + RouterError codes
    │   │   ├── registry.ts  # provider catalogue (openwrt, tplink)
    │   │   ├── openwrt.ts   # ubus JSON-RPC provider
    │   │   ├── tplink-archer.ts        # AX1500-family provider (683 LOC)
    │   │   └── tp-link/     # crypto.ts (AES/RSA), encryptor.ts, luci-client.ts
    │   └── frontend/        # vanilla TS SPA, hash routing, SSE store, dark theme
    │       ├── main.ts, store.ts, ui.ts, styles.css, types-icons.ts, view-types.ts
    │       └── views/       # 11 views: overview, devices, scanner, ports, management,
    │                        #   bandwidth, topology, monitoring, history, router, audit
    └── tests/               # 8 Bun test files, 84 tests / 317 assertions
```

### Verified state (all commands actually run during this audit)

| Check | Result |
|---|---|
| `cargo test` | **46 passing** (35 unit + 11 integration), 0 failures |
| `cargo clippy --all-targets` | clean, zero warnings |
| `cargo fmt --check` | **3 minor formatting diffs** (`src/main.rs` ×2, `tests/cli.rs` ×1) — cosmetic only |
| `bun test` (web/) | **84 passing**, 0 failures (bun 1.4.3) |
| `bunx tsc --noEmit` | clean under `strict` |
| Toolchain | rustc/cargo 1.99.1, bun 1.4.3, Arch Linux |

---

## 2. Existing PortWatch Pro architecture

Two cooperating halves, one deliberate process boundary:

```
┌─────────────────────────────────────────────────────────────────┐
│ Bun/TS dashboard (web/)                                         │
│  • Bun.serve: REST-ish /api/* + SSE event hub + static SPA      │
│  • Services: device-store (in-memory), inventory (JSON),        │
│    audit-log (JSONL), scheduler (JSON), router-manager,         │
│    control-service (guarded block/unblock), auth (bearer)       │
│  • Router providers: OpenWrt (ubus) + TP-Link Archer (AES/RSA   │
│    encrypted management API, verified on AX12v1_1.10.2)         │
└───────────────────────────┬─────────────────────────────────────┘
                            │ Bun.spawn(argv[]) — no shell, JSON on stdout,
                            │ safety deadline, cancel() kill  (services/rust-cli.ts)
┌───────────────────────────▼─────────────────────────────────────┐
│ Rust CLI (src/) — single source of truth for scanning           │
│  • discover/ports/info — TCP-connect probes, ARP cache, DNS     │
│    enrichment; safety caps (65k addresses, semaphore, timeouts) │
│  • history/watch — JSON persistence, diffs, interval loop       │
│  • No root, no raw sockets, works from /proc + userspace only   │
└─────────────────────────────────────────────────────────────────┘
```

Design qualities worth preserving (they are the project's strongest assets):

1. **Honesty discipline.** Every uncertain thing is labelled: OUI vendor is "heuristic", router capabilities are detected not assumed, `needs_testing` diagnostic badge, unblock → `internetAccess: "unknown"` because recovery is not measurable, router-client absence never marks a device offline. This is exactly the philosophy Homelan's capability model requires — it is already embodied in the code.
2. **Safety caps.** Scan-size guard refuses >65,536 addresses before any packet; per-probe timeouts; semaphore-bounded concurrency; CLI spawn has a hard deadline + kill path.
3. **Pure core / I/O shell split.** Parsing (ARP table, route table, hosts, CIDR math, RFC3339) is unit-tested with fixtures; FFI is fenced in small unsafe blocks with safety comments.
4. **Provider abstraction with capability detection** (`RouterProvider` + registry) — the exact pattern to replicate for DNS providers and ZKTeco.
5. **Zero-dependency backend.** The Bun app has no runtime dependencies; the Rust side has 5 deps. Tests mock `fetch` for TP-Link (generated RSA keypair) — no hardware needed.

---

## 3. Existing CLI functionality (must remain)

| Command | Behaviour | Homelan relevance |
|---|---|---|
| `portwatch info [--json]` | local IP (UDP-probe trick), default gateway (`/proc/net/route`), interfaces (`getifaddrs`) | reusable by engine (interface facts) |
| `portwatch discover --subnet <cidr> [--timeout] [--history] [--json]` | TCP probes 22/80/443 + ARP-cache cross-ref + `/etc/hosts` + reverse DNS; persists scan; diffs vs previous same-subnet scan | core of discovery; engine reuses it |
| `portwatch ports --host <h> --ports <list> [--timeout] [--json]` | bounded-concurrency TCP state check | reused by port scanner |
| `portwatch history [--history]` | list last 20 scans + diff of last two | CLI-only persistence; SQLite becomes backend truth |
| `portwatch watch --subnet --interval --timeout [--history]` | interval re-scan, change-only output, graceful Ctrl-C | engine's resident monitor supersedes this for Homelan; CLI keeps working |

The `--json` stdout contract is already treated as a real interface (documented in README, asserted in `tests/cli.rs`, consumed by `services/rust-cli.ts`). It stays.

---

## 4. Reusable Rust modules (→ library crate)

| Module | Reuse verdict |
|---|---|
| `ip.rs` (Cidr + scan guard) | **Move to core unchanged.** Pure, tested, exactly what the engine needs. |
| `probing.rs` (probe/scan_ports/parse_port_list) | **Move to core unchanged.** |
| `netinfo.rs` (gateway, interfaces, hosts, reverse DNS) | **Move to core unchanged** (Linux FFI already fenced; other platforms degrade). |
| `discovery.rs` (sweep orchestration) | **Move orchestration to core; split presentation out.** `print_device_table`/`describe_device` are CLI output — they move to the CLI crate. The sweep itself (probes ⇄ ARP ⇄ enrichment) is engine + CLI shared. This is the *only* structural change to existing code, and it is behaviour-preserving. |
| `arp` parsing (`parse_arp_table`, `is_valid_mac` inside discovery.rs) | **Promote to its own core module** (`arp.rs`); the engine's ARP-spoofing detector and neighbor-table view both build on it. |
| `history.rs` | **Split:** the data model (`DeviceEntry`, `ScanRecord`, `diff`, RFC3339 helpers) → core; JSON file storage/trim path → stays with the CLI. Homelan's SQLite store gets its own repository layer; it does not reuse the JSON file. |
| `error.rs` | **Move to core unchanged** (extend variants as needed; additive). |

**New core modules the engine will need** (Phase 2/4/5, all new code):
- `capture` — AF_PACKET capture via `pnet_datalink` on a dedicated blocking thread, frames parsed with `etherparse`, metadata emitted over an mpsc channel into tokio. Isolated behind a trait so the crate choice is swappable (see §21 risks).
- `flows` — 5-tuple flow aggregation with idle timeouts.
- `services` — service/port classification tables + banner-grab (opt-in, bounded).
- `anomaly` — ARP/IP-conflict/rogue-DHCP state machines over the observation stream.
- `oui` — full offline IEEE OUI database + locally-administered/randomized-MAC detection (replaces the 11-entry TS table's role; the TS table becomes a fallback).

**CLI-specific (stays out of core):** clap definitions, table rendering, `default_history_path`, the `watch` signal loop, history-file trimming.

**No second scanner.** The engine binary links the same `portwatch-core` the CLI links. Discovery semantics (probe ports, guards, enrichment order) live in exactly one place.

---

## 5. Features that should remain unchanged

1. **The entire CLI surface and its `--json` contracts** (asserted by `tests/cli.rs`; external scripts may depend on them).
2. **Safety guards:** 65k-address cap, per-probe timeouts, semaphore concurrency caps, non-root operation, no raw sockets in the CLI.
3. **Device-store merge semantics** (`device-store.ts`): out-of-scope subnets never mark devices offline; router data enriches but never degrades reachability evidence. These rules are correct and must survive the move to SQLite.
4. **Control-service invariants** (`control-service.ts`): `confirm=true` required, protected IPs (gateway + admin list) can never be blocked, every attempt audited including rejected ones, post-unblock state stays `unknown`.
5. **TP-Link adapter** (`router-integrations/tplink-archer.ts` + `tp-link/` crypto): verified-against-real-firmware implementation; the diagnostics-first flow (fingerprint → handshake → authenticated reads → *only then* write opt-in) is the template for every future integration. Reused as-is as the `TpLinkArcherAdapter`.
6. **Router provider registry pattern** → extended to DNS providers and ZKTeco.
7. **Audit-log semantics** (JSONL, actor/action/target/detail/result, includes failures) → same fields, new SQLite home.
8. **Test philosophy:** loopback-only Rust integration tests, fully mocked providers, real-binary E2E, isolated `PORTWATCH_DATA_DIR` for live-server tests.

---

## 6. Missing Homelan functionality (gap analysis)

| Area | Present today | Missing |
|---|---|---|
| Persistence | JSON files (inventory, schedules, audit, router config) + CLI history.json | **SQLite** as authoritative DB, migrations, retention, backup/restore |
| Device identity | **IP-address key** (`DeviceRecord.ip`, overlays keyed by IP) | Stable UUID per device, `device_identities` (IP/MAC/hostname observations), IP-change/MAC-change/randomized-MAC handling, ambiguous-identity flagging, history events |
| Auth | Single generated/ env password, in-memory bearer tokens, SHA-256 compare | users table, argon2id hashing, roles (admin/operator/viewer), persistent sessions, re-auth for sensitive ops, initial-admin setup flow |
| Realtime | SSE (`EventHub`) | WebSocket (Bun.serve native) with typed event channels |
| API shape | hand-rolled routing, ad-hoc validation, unversioned `/api/*` | versioned `/api/v1`, typed schemas, pagination, RBAC per route, consistent error envelope (existing `ApiErrorCode` is a good base) |
| Scan engine integration | per-request `Bun.spawn` of the CLI | resident engine service (lifecycle, watch state, capture control, neighbor table, flows) + typed client |
| Discovery | TCP probes + ARP cache + rDNS | IPv6 (deferred, best-effort), mDNS/SSDP/NetBIOS/DNS-SD, full OUI DB, device categories beyond 6, first/last-seen history events, online/offline transition log |
| Port/service scanning | open/closed only | service identification, banner grab (opt-in), risk categorization, scan history, scheduled scans |
| DNS | none | AdGuard Home provider adapter, query log ingestion, per-device policies, blocklists/allowlists, sync state, health monitoring |
| Traffic | none | packet capture, flow aggregation, protocol metadata (DNS/HTTP/DHCP/ARP/mDNS/SSDP/NetBIOS), TLS-SNI metadata where visible, capture-source management, retention |
| Security | none | ARP-spoofing / rogue-DHCP / IP-conflict / unknown-device / DNS-anomaly detection, alert model with evidence + confidence + ack state |
| Office LAN | none | service discovery (printers/NAS/SMB/RDP/VNC/SSH/DB), office resources view, announcements |
| ZKTeco | none | provider abstraction, terminal discovery, attendance sync (Phase 7, model identification first) |
| Deployment | none (no Dockerfile/compose anywhere) | compose.yaml/dev, Dockerfiles, .env.example, .dockerignore, health checks, backup/restore scripts, Arch Linux install guide |
| Ops | none | read-only host diagnostics utility, capability-model endpoint, integration health, audit UI completeness |
| Router | TP-Link + OpenWrt (block/unblock, clients, diagnostics) | per Profile B this stays *optional*; DNS becomes the primary enforcement path. AX1500 hardware-rev/firmware verification pending on the user's actual device |

---

## 7. Recommended target architecture

Modular monolith + one isolated privileged service. No microservices.

```
                        ┌────────────────────────────────────────────┐
  browsers ──HTTPS──►   │ homelan-web (static SPA + reverse proxy)   │
                        └───────────────────┬────────────────────────┘
                                            │ /api/v1/*, /api/v1/ws  (internal net)
                        ┌───────────────────▼────────────────────────┐
                        │ homelan-api (Bun/TS, non-root, bridge net) │
                        │  REST /api/v1 · WebSocket hub · RBAC       │
                        │  SQLite (authoritative) · migrations       │
                        │  policy engine · DNS provider adapter      │
                        │  router adapters (TPLink/OpenWrt, reused)  │
                        │  ZKTeco adapter · audit · jobs · backups   │
                        └──────┬────────────────────────────┬────────┘
                               │ internal net               │ :53 published
                        ┌──────▼──────┐             ┌───────▼────────┐
                        │ homelan-engine│            │ adguardhome    │
                        │ (Rust, host   │            │ (official img) │
                        │  networking)  │            └────────────────┘
                        │ discovery ·   │
                        │ capture ·flows│
                        │ anomaly ·scan │
                        │ watch mgmt    │
                        └───────────────┘
```

### 7.1 Rust workspace (three crates)

```
crates/
├── portwatch-core/     # the reusable engine: ip, probing, netinfo, discovery (orchestration),
│                       #   arp, history-model, error  (+ future: capture, flows, services, anomaly, oui)
├── portwatch-cli/      # src/main.rs + presentation + history JSON path. Binary stays `portwatch`.
└── homelan-engine/     # NEW resident service binary `homelan-engine`:
                        #   HTTP command API + watch scheduler + capture + flow export + anomaly feed
```

Rationale: dependency isolation is the point. The CLI must never pull `pnet`/`etherparse`; the engine must never pull `clap`. `portwatch-core` keeps today's dependency set (clap-free) plus, later, capture crates **inside the engine crate only** — core stays light. The move is a `git mv` + import-path update; all 46 tests must pass unchanged (behavior-preserving refactor, reviewable as one commit).

### 7.2 Engine ↔ API communication

Today: `Bun.spawn` per request. For Homelan the engine is resident (capture can't be request-spawned), so:

- Engine exposes a small **HTTP command API** (JSON): `health`, `discover`, `scan`, `watch start/stop/status`, `interfaces`, `neighbors`, `capture start/stop`, `flows?since=`, `stats`. Token-authenticated (`HOMELAN_ENGINE_TOKEN`, constant-time compare).
- Engine **connects outbound** as a WebSocket client to the API for events (scan merges, flow batches, anomaly alerts). The API fans those out to browsers. Inbound command surface stays tiny; the engine never needs to be reachable from the LAN.
- `services/rust-cli.ts` is replaced by `services/engine-client.ts`. The CLI binary remains for standalone use and stays tested by `tests/cli.rs`.

### 7.3 Backend (evolves `web/` in place)

Keep the single Bun package (shared `types.ts` already spans server+frontend+tests; splitting packages would churn imports for no runtime gain). Internal reorganisation:

```
web/src/
├── shared/types.ts        # extended: devices(uuid), policies, dns, traffic, alerts, capabilities
├── server/                # unchanged host; routes become /api/v1/*, add ws.ts
├── db/                    # NEW: bun:sqlite pool, migration runner, repositories
│   └── migrations/        # NEW: numbered .sql files
├── services/              # device-store/inventory/audit-log/scheduler → SQLite-backed repositories
│                          #   (merge semantics preserved, storage swapped)
│                          #   control-service → policy-engine (DNS-first, router-optional)
├── integrations/
│   ├── router/            # MOVED: existing tplink/openwrt providers (unchanged logic)
│   ├── dns/               # NEW: DnsProvider interface + AdGuardHomeProvider (verification-first)
│   └── zkteco/            # NEW (Phase 7): provider interface + stubs until model identified
└── frontend/              # evolved SPA: new views gated by capability model
```

Key backend decisions:

- **SQLite via `bun:sqlite`** (built into Bun ≥1.1, synchronous, no dependency). Thin repository layer; all writes in transactions; WAL mode; `PRAGMA foreign_keys=ON`. Migrations: numbered SQL files applied in order, tracked in `schema_migrations`, run at startup inside a transaction.
- **Auth:** `users` table, argon2id via Bun's native `Bun.password` (no dependency), persistent sessions table, RBAC middleware per route, existing per-client login rate-limit preserved, re-authentication challenge for sensitive ops (policy changes, router writes). Initial admin: env-provided password hash **or** first-run setup token printed once — never a printed plaintext password in production logs (today's dev behaviour is fine for dev only; Docker requires `HOMELAN_ADMIN_PASSWORD` or a setup token).
- **WebSocket:** Bun.serve native upgrade at `/api/v1/ws`; replaces SSE. Event payload shapes carry over from `ServerEvent` (scan, watch_state, audit, router_status, control) + new (dns_query, flow, alert, device_changed). Frontend `store.ts` swaps `EventSource` for `WebSocket` — one file.
- **Typed contracts:** adopt **zod** as the single new runtime dependency for request/response schemas + pagination + error envelope. It replaces hand-rolled validators with less code and gives OpenAPI-generation potential later. (Alternative if zero-dep is mandated: keep hand-rolled validation but centralise it — flagged as a decision point.)
- **Policy engine:** policies/groups/assignments in SQLite (authoritative); AdGuard Home and router are *enforcement adapters* with a `dns_sync_state` table recording last-synced revision + status; reconciliation job converges adapters to policy; every change audited. Profile B wording rules baked in: DNS restrictions are labelled as such, never as "blocked/disconnected".
- **Capability model:** `GET /api/v1/system/capabilities` computed from config + engine health + provider detection (reuse the `verified/needs_testing/unsupported` discipline). Frontend derives every menu/button from it; unsupported features render an explanation, never a fake control.

---

## 8. Proposed repository structure (final state)

```
portwatch/                        # repo + product identity evolves to Homelan over time
├── Cargo.toml                    # [workspace] resolver = "3"
├── Cargo.lock
├── README.md                     # rewritten per-phase; CLI section preserved
├── LICENSE
├── .gitignore / .dockerignore
├── compose.yaml                  # production: web, api, engine, adguardhome
├── compose.dev.yaml              # hot reload, dev DB, dev credentials
├── .env.example
├── docs/
│   ├── phase0-audit.md           # this document
│   ├── architecture.md
│   ├── profile-b-limitations.md
│   ├── install-arch-linux.md
│   ├── dns-setup.md              # manual router DHCP-DNS guidance
│   └── integrations/{tplink-archer,adguard,zkteco}.md
├── crates/
│   ├── portwatch-core/           # §4 — moved code, tests follow
│   ├── portwatch-cli/            # binary `portwatch` — behaviour identical
│   └── homelan-engine/           # binary `homelan-engine`
├── web/                          # Bun package (server + frontend + shared types)
│   ├── migrations/               # SQL migration files
│   ├── src/ …                    # §7.3 layout
│   └── tests/ …                  # existing suites keep passing throughout
├── deploy/
│   ├── docker/{web.Dockerfile, api.Dockerfile, engine.Dockerfile}
│   └── scripts/{backup.sh, restore.sh, diagnose.sh, init-admin.sh}
└── data/                         # runtime (gitignored): homelan.db, exports, logs
```

Migration mechanics: `git mv src crates/portwatch-core/src` etc., one commit per crate move, `cargo test` + `bun test` green at every step. Git history preserved via rename detection.

---

## 9. Docker service architecture

| Service | Image base | User | Ports | Volumes | Notes |
|---|---|---|---|---|---|
| `homelan-web` | `nginx:1.27-alpine` (pinned) serving the built SPA, reverse-proxying `/api/` + `/api/v1/ws` to `homelan-api:3000` | nginx unprivileged | `8080:8080` (configurable) | none (static content baked in) | no dev server in prod; multi-stage `bun build` |
| `homelan-api` | custom: `oven/bun:1.4` (pinned digest) | non-root `homelan` (uid 10001) | none published (internal only) | `homelan-data:/data` (SQLite, config, exports, logs) | `read_only: true` + tmpfs `/tmp`; healthcheck `GET /api/v1/health`; no capabilities; no docker socket |
| `homelan-engine` | custom: rust builder → distroless-ish runtime | non-root + `cap_add: [NET_RAW]` | **`network_mode: host`** (see §10) | none (stateless; forwards to API) | healthcheck on its command API; binds only to the internal-network gateway IP (§10) |
| `adguardhome` | `adguard/adguardhome:v0.108.x` (official, unmodified, pinned) | image default | `53:53/tcp`, `53:53/udp`, `3000:3000` (setup UI, bind to `127.0.0.1:3000` after init) | `adguard-config:/opt/adguardhome/conf`, `adguard-work:/opt/adguardhome/work` | healthcheck: TCP/UDP 53 probe |

Cross-cutting: named volumes for all persistent state; `depends_on` with `condition: service_healthy`; `restart: unless-stopped`; Compose **profiles** for optional integrations (e.g. `--profile zkteco` later); health checks are real probes, not "process started"; upgrades = `docker compose pull && build && up -d` with pre-migration backup (script + SQLite `.backup`); rollback = previous image tag + restored DB.

Dev overlay (`compose.dev.yaml`): source mounts, `bun --watch` for API, cargo-watch or plain rebuild for engine, separate `homelan-data-dev` volume, dev-only credentials, AdGuard omitted or on alt ports. Production data/credentials never shared with dev.

---

## 10. Docker networking strategy

**Problem:** ARP observation and broadcast/multicast discovery require the capture interface to be in the same broadcast domain — a bridge-network container on a veth sees only its own traffic. Therefore the engine must use host networking (macvlan rejected: it adds a second LAN identity/MAC to the network, polluting discovery, and has host↔container routing quirks).

**Topology:**

```
Internet ── Archer AX1500 (gateway, DHCP, NAT, Wi-Fi — untouched)
              │
        Office LAN / switch
              │
   ┌──────────┴───────────┐
   │ Homelan host (Arch)  │
   │  ┌────────────────┐  │   host netns: eth0 (only physical NIC)
   │  │ homelan-engine │◄─┼── CAP_NET_RAW capture on eth0: ARP/broadcast/
   │  │  (host network)│  │   multicast + own traffic; /proc/net/arp,
   │  └───────┬────────┘  │   /proc/net/dev, /proc/net/route readable
   │          │ binds 172.28.0.1:8787 (internal gw, token-auth)
   │  docker bridge "homelan-internal" (static subnet 172.28.0.0/16)
   │   ├─ homelan-api ──► engine at http://172.28.0.1:8787
   │   ├─ homelan-web ──► api at http://homelan-api:3000
   │   └─ adguardhome ──► api via internal net; DNS published 53→host
   └──────────────────────────────────────────────
```

Decisions:

1. **Engine: `network_mode: host`, `cap_add: [NET_RAW]` only.** No `NET_ADMIN`, no `privileged: true`, no host PID, no host mounts beyond nothing. It reads `/proc/net/arp`, `/proc/net/dev`, `/proc/net/route` (world-readable, no caps needed) and captures via AF_PACKET (`NET_RAW`). It never configures interfaces, never adds routes, never touches the firewall.
2. **Engine command API binds to the internal bridge's gateway IP** (`172.28.0.1:8787`, static subnet pinned in compose ipam). Reachable from containers on `homelan-internal` and from the host; **not** routable from the LAN (docker does not route the bridge subnet outward by default). Token-authenticated regardless. Documented fallback: `HOMELAN_ENGINE_BIND=127.0.0.1` for setups where the API is also on host networking — never `0.0.0.0`.
3. **API/web on the internal bridge**, nothing published except web's HTTP port. Internal service names (`homelan-api`, `adguardhome`) for container-to-container calls.
4. **DNS publishing:** `53:53/udp` + `53:53/tcp` published to the host so LAN clients can be pointed at the Homelan host. Pre-deployment diagnostics must check nothing already binds `0.0.0.0:53` (systemd-resolved binds `127.0.0.53:53` and does **not** conflict; `dnsmasq`/another AdGuard would). The installer never silently disables anything — it reports the conflict and gives remediation steps. Router DHCP DNS is **not** changed automatically; `docs/dns-setup.md` gives manual instructions for the AX1500 (and honestly notes if the firmware cannot advertise a custom DNS server — per-client configuration as the alternative).
5. **Bridge vs host documented** in `docs/architecture.md`, including the honest statement that host networking ≠ full visibility on a switched LAN (§18).
6. Optional future: managed-switch SPAN input as an additional capture source (adapter seam already planned in the unified event model).

---

## 11. Container privilege model

| Component | Capabilities | Root? | Filesystem | Network |
|---|---|---|---|---|
| homelan-web | none | no (nginx unprivileged) | read-only + baked assets | bridge, 1 published port |
| homelan-api | none | no (uid 10001) | read-only rootfs, `/data` volume rw, tmpfs `/tmp` | bridge, internal only |
| homelan-engine | **`NET_RAW` only** | no (dedicated uid; AF_PACKET + /proc reads need no more) | read-only rootfs | host netns, API bound to internal gw IP |
| adguardhome | image default (unmodified official image) | image default | named volumes | bridge + published 53 |

Rules enforced in compose review: no `privileged`, no docker socket, no host PID, no `NET_ADMIN` anywhere, no capabilities on unrelated containers, all images pinned by tag+digest, non-secret config via env, secrets (engine token, admin password) via `.env` (gitignored) — never baked into images or committed. Engine binary needs no setuid: `NET_RAW` via cap_add is sufficient for AF_PACKET capture.

---

## 12. SQLite database design

`bun:sqlite`, WAL, foreign keys on, numbered SQL migrations in `web/migrations/`, `schema_migrations` ledger, all multi-step writes transactional. Entities (logical → table mapping):

| Entity | Tables (key columns) | Notes |
|---|---|---|
| users / roles | `users(id uuid pk, username unique, password_hash, role, created_at, updated_at)`, `sessions(token_hash pk, user_id, expires_at, created_at)` | argon2id hashes; token stored hashed |
| devices | `devices(id uuid pk, name, category, notes, trusted, created_at, first_seen_at, last_seen_at)`; `device_identities(id pk, device_id fk, kind enum[ip\|mac\|hostname], value, first_seen_at, last_seen_at, observation_source)`; `device_states(device_id, ip, mac, vendor, os_estimate, online, last_change_at)` | **UUID is the permanent identity**; IP/MAC/hostname are observations. Ambiguous-identity flag column. |
| groups | `device_groups(id, name)`, `device_group_members(group_id, device_id, added_at)` | replaces JSON groups; members by UUID |
| network | `network_interfaces(id, name, kind, mac, speeds, captured bool)`, `network_services(id, device_id, port, proto, service, banner_risk, first_seen_at, last_seen_at)`, `port_observations(id, device_id, port, state, observed_at, scan_id)` | service change detection via observations |
| scans | `scans(id, subnet, started_at, finished_at, device_count, source enum[cli\|engine\|scheduled])`, `scan_devices(scan_id, device_id, evidence)` | replaces history.json for the backend; CLI history.json untouched |
| policies | `policies(id, kind enum[dns_profile\|schedule\|restriction], spec json, created_by, created_at)`, `policy_assignments(policy_id, target_type enum[device\|group], target_id, priority, valid_from, valid_until)`, `policy_history(id, policy_id, action, actor, diff json, at)` | SQLite authoritative; adapters are enforcement targets |
| DNS | `dns_providers(id, kind, base_url, status_json)`, `dns_queries(id, client_ip, client_device_id nullable, domain, qtype, response_status, at, blocked bool, provider)` (bulk-inserted, retention-pruned), `dns_sync_state(provider_id, policy_revision, last_sync_at, status, error)` | query log is ingestion, not the policy store |
| traffic | `traffic_flows(id, src_ip, dst_ip, src_device_id, dst_device_id, src_port, dst_port, proto, service, bytes, packets, first_at, last_at, capture_source, direction)`, `traffic_events(id, flow_id, kind, meta json, at)`, `capture_sources(id, kind enum[engine_capture\|dns_log\|iface_counter\|router_stats\|span], interface, active, error)` | unified event model per §18 |
| network history | `network_snapshots(id, subnet, taken_at, devices_json)`, `network_events(id, device_id nullable, kind, evidence json, at)` | online/offline transitions, IP/MAC/hostname changes |
| security | `security_alerts(id, kind, severity, device_id nullable, evidence json, confidence, status enum[open\|ack\|resolved], ack_by, ack_at, created_at)`, `security_events(id, alert_id nullable, kind, detail, at)` | every alert carries evidence + recommended action |
| router | `router_integrations(id, provider, config json-no-secrets, status_json, last_check_at)` | secrets stay in `.env`/0600 file as today (router.json pattern) or encrypted at rest — decision point, default: keep 0600 file approach that already exists |
| attendance | `attendance_devices(id, model, host, port, status)`, `attendance_events(id, device_id, record_ref json, at)` | kept strictly separate from network telemetry (§17) |
| audit | `audit_logs(id, actor, action, target json, detail, result, error, at)` | same fields as today's JSONL |
| system | `system_settings(key pk, value json)`, `announcements(id, title, body, audience json, author, created_at, expires_at)` | |

Retention: configurable per table class (queries/flows/events) via cleanup job; SQLite `VACUUM` + `.backup` for backups; export = JSON/CSV per entity.

**Migration from existing JSON state:** one-shot importer (`inventory.json` overlays → devices/overlays; `schedules.json` → policy_assignments; `audit.jsonl` → audit_logs; `router.json` → router_integrations), keyed by IP until UUIDs are assigned, idempotent, run before first serving; original files left in place as backup.

---

## 13. API design

Versioned `/api/v1`, zod-typed schemas, consistent envelope `{ data } | { error: { code, message } }` (existing `ApiErrorCode` extended), cursor/offset pagination on list endpoints, RBAC per route, WebSocket for all pushes.

Surface (extends the spec list; existing routes map 1:1 where they exist):

```
GET    /api/v1/system/status | /capabilities | /diagnostics
GET    /api/v1/network/interfaces | /topology | /neighbors
GET    /api/v1/devices | POST /api/v1/devices/discover
GET    /api/v1/devices/:id | PATCH /api/v1/devices/:id
GET    /api/v1/devices/:id/history | /services | /traffic | /dns | /policies
GET/POST/PATCH/DELETE /api/v1/groups[/:id][/members]
POST   /api/v1/scans | GET /api/v1/scans[/:id]        (port/service scans, scheduled)
GET    /api/v1/traffic/flows | /events | /statistics | /sources
GET    /api/v1/dns/status | /queries | /policies …    (CRUD + sync status)
GET    /api/v1/security/alerts | /events · POST /api/v1/security/alerts/:id/acknowledge
GET    /api/v1/integrations | /router | /router/diagnostics | /router/sync-clients | /zkteco
GET    /api/v1/audit | /announcements …
WS     /api/v1/ws  (channels: scan, device, dns, traffic, alert, audit, integration)
```

Auth: bearer tokens (as today — CSRF-immune by design; cookies only if a later feature needs them, then `HttpOnly; Secure; SameSite=Strict`). Rate limiting: existing login window logic kept, extended to scan-trigger endpoints. Re-auth challenge required for: policy writes, router write-path, user management, integration credentials.

The engine's own HTTP API is **internal-only** (§7.2) — never proxied, never part of `/api/v1`.

---

## 14. Security model

1. **AuthN/AuthZ:** argon2id (`Bun.password`), persistent hashed sessions, RBAC (admin/operator/viewer), per-client login rate-limiting (existing), re-auth for sensitive operations, initial-admin setup without plaintext-in-logs in production.
2. **Privilege separation:** only the engine holds `NET_RAW`; API/web hold nothing; nothing runs as root; no Docker socket; no `NET_ADMIN` in the default profile.
3. **Secrets:** `.env` (gitignored, `.env.example` documented), router config keeps the existing 0600-file pattern, engine token random ≥32 bytes, no secrets in images/logs/audit entries (existing diagnostics rule: password used in memory only — preserved).
4. **Input handling:** zod validation at every boundary; argv-array spawns (no shell) — existing pattern preserved for any future subprocess use; static serving traversal guard already exists (kept).
5. **Audit:** every state-changing request audited (actor/action/target/detail/result), including rejected ones (existing control-service semantics generalized platform-wide).
6. **Data minimisation/privacy (spec §13):** no password/token/cookie/biometric collection anywhere; raw payloads never retained by default; DNS query logs and flow metadata only; TLS never decrypted; attendance data access-controlled and audited; SNI recorded only as visible handshake metadata, labelled as such.
7. **Scan safety:** authorized-networks-only posture preserved (subnet must be explicitly given; 65k cap; timeouts; concurrency caps; no exploitation/brute-force features — stated in docs and enforced by code shape).
8. **Honesty invariants (from existing code, extended):** capabilities detected not assumed; `unsupported` is a real API state; DNS restrictions never reported as disconnection; unobserved traffic never reported as measured; heuristic findings carry confidence, never "confirmed attack" labels without evidence.

---

## 15. Profile B capability limitations (enforced, not implied)

`GET /api/v1/system/capabilities` returns the spec's model, computed from real state:

| Capability | Profile B status | Enforcement path |
|---|---|---|
| Device discovery / inventory / history | supported | engine + SQLite |
| MAC vendor identification | supported (full OUI DB; randomized-MAC detection) | core `oui` |
| Hostname resolution | supported | rDNS + mDNS/NetBIOS where observable |
| TCP/UDP port + service scanning | supported (bounded, authorized subnets only) | engine |
| DNS filtering / query logging | **supported when clients actually use Homelan DNS** | AdGuard adapter + sync state |
| Per-device domain policies | supported **when device identity is reliable** (identity-confidence field gates policy assignment warnings) | policy engine |
| Passive traffic capture / protocol analysis | supported **for observable traffic only** (broadcast/multicast/own traffic on a switched LAN; SPAN optional future) | engine capture |
| ARP-spoofing / rogue-DHCP / IP-conflict detection | supported **where observable** | engine anomaly module |
| Full device blocking | **not natively supported** — DNS restriction only, labelled as such; router blacklist remains an explicitly opt-in, separately-verified router feature | policy engine + labels |
| Bandwidth shaping / forwarded-port enforcement / arbitrary protocol enforcement / guaranteed app restrictions | **not supported** — UI shows explanation, API returns `unsupported_operation` | capability model |

The frontend derives menus, buttons and badges from this payload. Unavailable metrics render as "unavailable", never zero (spec §22).

---

## 16. AdGuard Home integration strategy

1. **Provider abstraction first:** `DnsProvider` interface mirroring `RouterProvider` (status, query log, stats, rewrite/filter lists, per-client settings, health) with `RouterError`-style honest error codes. AdGuard is the first implementation; the interface is what the policy engine talks to.
2. **Verification-first, same discipline as the TP-Link milestone:** pin the official image version; during Phase 3 implementation, probe the pinned image's own control API (the one its UI uses) and document every endpoint/field shape actually observed — no endpoints invented from third-party docs. Anything unobservable ships as `needs_testing` and stays disabled.
3. **Per-device policies:** Homelan's policy engine computes the desired rule set per device/group; the adapter reconciles it into AdGuard Home using the mechanisms the pinned version actually supports (filter lists, rewrite entries, client settings), recording revisions in `dns_sync_state`. If per-client blocking granularity is limited by the AdGuard version, that limitation is surfaced in the UI — never papered over.
4. **Device identity for DNS:** correlate AdGuard client IPs with device UUIDs via the identity store (static leases from the router adapter + discovery observations); flag ambiguous mappings (DHCP churn) instead of guessing.
5. **Query logging:** ingest into `dns_queries` with retention pruning; feed DNS-anomaly heuristics (volume, NXDOMAIN rate, entropy/tunneling indicators) with confidence labels.
6. **Deployment honesty:** DNS publishing per §10; router DHCP-DNS changes are manual-only with documented AX1500 instructions; clients' actual use of Homelan DNS is verified (query volume per client) before policies claim effect; DoH/DoT/VPN/hardcoded-IP limitations stated verbatim in the UI.

---

## 17. TP-Link integration feasibility

**Already 80% done.** `tplink-archer.ts` + `tp-link/{crypto,encryptor,luci-client}.ts` implement the AX1500-family encrypted management interface (RSA key exchange → AES-128-CBC payloads → per-request re-signing → `{data:"<aes>"}` envelopes), extracted from the firmware's own JS and **validated live against AX12v1_1.10.2**. It ships: fingerprinting, client lists (DHCP/IMB), access-control mode reads, blacklist reads, diagnostics runner, write path gated behind `enableFirewallControl` + verified `black` mode.

What remains for Homelan:

1. **Verify on the user's actual hardware.** Archer AX1500 hardware revision and firmware are unknown; variants differ. Phase 2 task: run the existing diagnostics flow (read-only) against the real router, record fingerprint, mark each check `verified`/`needs_testing`. **No writes until reads verify on this device.**
2. **Promote to `TpLinkArcherAdapter`** under the integrations registry (rename/move only; logic untouched), read-only by default.
3. **Never auto-configure:** any future write requires admin approval + preview + validation + rollback + audit (the existing opt-in flag + audit trail is the seed of this flow; extended in Phase 6).
4. **Profile B positioning:** router-based blocking stays an *optional, separately-labelled* feature; DNS is the primary enforcement path. The router keeps operating normally if the integration fails (existing fault tolerance preserved).

---

## 18. Traffic visibility limitations (stated once, enforced everywhere)

On a switched LAN with one Ethernet interface, the Homelan host observes:

- **All broadcast/multicast** on its segment (ARP, DHCP, mDNS, SSDP, NetBIOS) → genuine device-discovery and protocol-observation value.
- **All traffic to/from the Homelan host itself** (including AdGuard DNS queries if clients use it).
- **Unicast between other devices: not visible** without SPAN/TAP. The UI states this per capture source.

Unified event model therefore carries `capture_source` + `observation_kind` on every record:

| Source | What it really is | UI treatment |
|---|---|---|
| Engine packet capture | broadcast/multicast + own-host unicast | "observed on eth0" + visibility note |
| AdGuard query log | DNS requests from clients that actually use it | "via DNS" — coverage = clients using Homelan DNS |
| Interface counters (`/proc/net/dev`) | host-aggregate bytes/packets | shown as aggregate only; **never** divided into per-device bandwidth |
| Router stats (where verified) | router-reported per-client | labelled "router-reported" |
| SPAN/mirror (optional future) | mirrored segment | separate source type, documented setup |

Encrypted content is never claimed visible; TLS SNI appears only as visible handshake metadata. HTTP metadata extraction avoids query-string secrets. Payload retention off by default; any optional payload inspection is explicitly enabled, scoped, documented, retention-controlled.

---

## 19. Development roadmap (mapped onto this codebase)

| Phase | Objective | Concrete work (existing → new) | Exit criteria |
|---|---|---|---|
| **0** | Audit & plan | **this document** | approval |
| **1** | Foundation | Cargo workspace move (`git mv`, tests green per step); engine crate skeleton (HTTP API + watch loop reusing core); SQLite + migrations + JSON importer; `bun:sqlite` repos replace device-store/inventory/audit storage (merge semantics preserved); argon2id users/roles; `/api/v1` + WS; Dockerfiles + compose.yaml/dev + .env.example; diagnostics script (read-only) | `cargo test` + `bun test` green; `docker compose up -d` healthy on Arch; CLI unchanged; existing dashboard features work on SQLite |
| **2** | Network discovery | full OUI DB + randomized-MAC detection; identity resolution (UUID, IP/MAC/hostname observations, ambiguity flags); device history events; mDNS/SSDP/NetBIOS enrichment (hand-rolled, tokio UDP); categories + manual assignment; service discovery seeds; device dashboard + live updates | Fing-like inventory with honest identity semantics; unknown-device alerts |
| **3** | DNS management | AdGuard provider (verification-first against pinned image); query-log ingestion + retention; per-device/group policies + sync state; blocklists/allowlists; DNS views | policies reconcile to AdGuard; coverage verified per client; limitations surfaced |
| **4** | Traffic monitoring | engine capture (pnet/etherparse, dedicated thread → mpsc); flow aggregation; protocol metadata (DNS/HTTP/DHCP/ARP/mDNS/SSDP/NetBIOS); capture-source management; traffic dashboards; retention jobs | native traffic views with correct visibility labelling |
| **5** | Security center | ARP-spoofing + IP-conflict + rogue-DHCP detectors over observation stream; DNS anomalies; suspicious-service detection from scan results; alert model (evidence/confidence/ack); security dashboard | detectors tested against crafted fixture streams |
| **6** | Office LAN | printer/NAS/SMB/RDP/VNC/SSH/DB discovery via bounded probes + service metadata; office resources view; announcements (DB-backed, dashboard-only for now); TP-Link adapter verification on real hardware + optional write path with approval flow | office inventory accurate on the real LAN |
| **7** | ZKTeco | model identification with the user; provider adapter (documented protocols only); attendance sync + history + export; strict ACL + audit | tested against the actual terminal or explicitly marked untested |
| **8** | Hardening | integration/E2E/container tests; backup/restore drills; retention config; container hardening review; install/upgrade/rollback docs; production packaging | production-ready per §25 checklist |

Each phase: explain objective → files touched → implement → tests → fmt/lint → build check → report actual results → document unfinished work.

---

## 20. Testing strategy

Four tiers, mirroring and extending what already works:

1. **Rust unit tests** (existing pattern: pure functions + fixture data — ARP table, route table, CIDR, RFC3339). New: flow aggregation, anomaly state machines (crafted ARP/DHCP sequences), OUI/randomized-MAC logic, service classification.
2. **Rust integration tests** (existing: real binary, loopback-only). New: engine API tests on loopback, capture parsing against committed pcap fixtures (metadata assertions only), scanner correctness on loopback listeners.
3. **Bun unit + live-server tests** (existing: 84 tests, mocked fetch for TP-Link, isolated data dir, ephemeral-port server). New: migration tests (up/down/idempotence), policy evaluation + reconciliation, DNS adapter against a mocked AdGuard API (same mock-fetch pattern as `tp-link.test.ts`), flow/DNS ingestion + retention, RBAC + audit assertions, identity-resolution edge cases (MAC randomization, IP churn, ambiguous mappings).
4. **Hardware/compose tier** (manual or CI-optional, clearly separated): compose smoke test (all healthchecks green), backup/restore drill, real-router diagnostics run, real-capture visibility check. Never a gate for unit/PR CI; documented as environment-dependent.

Coverage rule from the spec honoured: mocked external providers everywhere; no test requires the live router or a ZKTeco device.

---

## 21. Migration risks & mitigations

| # | Risk | Mitigation |
|---|---|---|
| 1 | **IP-keyed identity → UUID** breaks existing overlays/groups and can wrongly merge devices (MAC randomization, DHCP churn) | one-shot idempotent importer keyed by IP; conservative identity resolution (merge only on strong evidence; flag ambiguity); existing merge-semantics tests become the regression net |
| 2 | **JSON → SQLite** dual-truth window | importer runs before first serve; originals kept as backup; CLI history.json explicitly out of scope (stays CLI-only); migration tests cover re-runs |
| 3 | **Spawn-per-request → resident engine** changes watch lifecycle (generation counters, cancel semantics in `watch-manager.ts`) | engine re-implements the same proven state machine (phases/generation counter) and its tests port over; CLI watch path untouched |
| 4 | **Workspace restructure** churns imports | `git mv` per crate, one commit each, full test suite green at every step; rename detection preserves history |
| 5 | **SSE → WebSocket** frontend churn | event payload shapes carried over verbatim; single-file store change; existing event-type tests port |
| 6 | **pnet maintenance risk** (libpnet is lightly maintained) | capture isolated behind a core trait; pinned versions; documented fallback: raw AF_PACKET via `libc` (already a dependency) + `etherparse` for parsing; swap cost contained to one module |
| 7 | **TP-Link adapter vs unknown AX1500 hardware rev/firmware** | existing diagnostics-first flow; reads-only until verified on the actual device; `needs_testing` badges prevent silent assumptions |
| 8 | **AdGuard API drift / per-client granularity limits** | pin image version; verification-first endpoint documentation; sync-state reconciliation surfaces drift instead of failing silently |
| 9 | **Host port 53 conflicts** (resolved/dnsmasq/other) | diagnostics checks before deploy; remediation instructions; never auto-disable anything |
| 10 | **Engine API exposure** via host networking | bind to internal-bridge gateway IP only + token; documented; healthcheck includes auth-failure probe |
| 11 | **Privilege creep** (someone adds NET_ADMIN "temporarily") | compose review rule + docs; NET_RAW is the only approved capability; any addition requires a documented decision |
| 12 | **Scope creep / big-bang rewrite** (the failure mode this project must avoid) | phase gates with exit criteria; every phase keeps CLI + existing dashboard working; "no second scanner" invariant; reuse-before-replace rule from the master prompt |
| 13 | Minor: `cargo fmt` diffs (3 spots) | fixed in the Phase 1 first commit (`cargo fmt`), zero behaviour change |

---

## 22. Reuse summary — reusable modules vs CLI-specific

**→ `portwatch-core` (library, shared by CLI + engine):** Cidr + scan guard, TCP probing, netinfo (gateway/interfaces/hosts/rDNS), discovery orchestration, ARP parsing/validation, history data model + diff + RFC3339, error enum. Future additions: flows, service tables, anomaly state machines, OUI database.

**→ `portwatch-cli` (stays CLI-only):** clap surface, table rendering, history JSON path/trim, watch signal loop, `--json` presentation structs.

**→ `homelan-engine` (new):** resident HTTP command API, watch scheduler (port of watch-manager semantics), AF_PACKET capture, flow export, anomaly feed, outbound WS event client.

**→ Bun backend (evolved in place):** everything in `web/src/services` keeps its semantics with storage swapped to SQLite; router integrations move unchanged; new: db layer, WS hub, policy engine, DNS/ZKTeco adapters, capability model.

---

## 23. Decisions (approved 2026-12-12, before Phase 1)

1. **Workspace layout — APPROVED:** three-crate workspace (`portwatch-core` / `portwatch-cli` / `homelan-engine`).
2. **zod — APPROVED:** single new runtime dependency for typed API schemas in the Bun backend.
3. **Engine bind — APPROVED with modification:** the engine command API binds to the **host's explicitly specified LAN IP** (the address other desktops/devices use to reach the Homelan server), configured via `HOMELAN_ENGINE_BIND` in `.env`/compose — Docker requires the IP to be stated explicitly, no auto-discovery. Because this makes the API LAN-reachable, **token authentication (`HOMELAN_ENGINE_TOKEN`) is mandatory** (fail-closed if unset), the token is a secret, and the exposure is documented in `docs/architecture.md`. Loopback binding (`127.0.0.1`) remains available as an operator choice.
4. **Naming cadence — APPROVED:** keep `portwatch` library/binary names through Phases 1–2; rebrand product surfaces (compose project, docs, dashboard title) to Homelan incrementally.

Phase 1 implementation order (this repo):
1. Commit A — Cargo workspace restructure (pure `git mv`, tests green, `cargo fmt` applied).
2. Commit B — presentation/history split out of core (CLI-only code leaves the library).
3. Commit C — `homelan-engine` skeleton: minimal HTTP command API (token-auth), port scan/discover/interfaces/neighbors/watch endpoints, watch state machine ported from `watch-manager.ts` semantics, loopback-only integration tests.
4. Then: Bun backend (SQLite + migrations + auth + `/api/v1` + WebSocket), then Docker/compose + diagnostics script.
