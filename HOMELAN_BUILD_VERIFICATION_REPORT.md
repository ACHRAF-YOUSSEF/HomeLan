# Homelan build and deployment verification

14 December 2026 · Arch Linux · starting revision `a5786b9` · local working tree after fixes

**Deployment decision** — The two-service stack builds and runs, including real engine and external AdGuard communication. The H01 capture blocker was root-caused, fixed and re-verified on 2026-12-14 (section H): the engine now holds effective `NET_RAW`, and live capture, flow aggregation, SQLite mirroring, the WS push and the audit path passed end-to-end. Section G gives the release verdict.

## A. Environment and scope

| Item | Observed |
|---|---|
| Host | Arch Linux, Linux 7.3.8-1-cachyos, Intel Core i7-13620H, 16 logical CPUs |
| Rust / Cargo | rustc 1.99.1, cargo 1.99.1, edition 2024, resolver 3. The declared Rust 1.85 minimum was not exercised. |
| Bun / TypeScript | Bun 1.4.3, cached TypeScript 6.0.3 invoked directly with Node 24.15.0 |
| Docker | CLI 29.2.1, daemon 29.10.2, Compose 5.8.1, 31.04 GiB reported by Docker stats |
| Other tools | System Chromium via Playwright, axe-core 4.13.0, Bun SQLite, external AdGuard Home v1.0.2 |
| Git | Clean initially. No dependency, lockfile, CLI source, local data or real environment-file edits. Changes left uncommitted. |

Reviewed the tracked tree, README, deployment and phase documents, provider notes, scripts, manifests, locks, environment keys, build contexts, migrations, routes, services and tests. Local runtime data and credentials were excluded from the audit output. Host test sockets required permission outside the restricted shell. The sandbox initially prevented all 14 engine integration servers from binding. The unchanged tests passed with loopback access.

**Isolation.** Validated the actual production configuration and development merge. Existing image tags, an unrelated stopped AdGuard container and TCP/UDP listeners on port 53 were present. There was no conflicting Docker subnet, verification project, named test volume or listener on the chosen ports. Used a temporary override, project `hlverify-gevz3rps`, distinct image tags, generated credentials, new volumes and dashboard publication on `127.0.0.1:48381`. Automatic restarts were disabled for the test project. Kept the base Dockerfiles, entrypoints, service dependency, health checks, bridge and host-network engine. Tested explicit restart. Production LAN publication and automatic recovery after daemon reboot remain unverified.

An independent non-root AdGuard fixture ran on the test bridge without published ports. It used a local second resolver for reserved test names. No production provider, LAN scan range or real router was targeted. Only normal Compose network creation and teardown were used. No manual changes to host routing, forwarding, firewall, DHCP or DNS were made.

## B. Repository and architecture audit

- **Rust** — `portwatch-core` contains IPv4/CIDR, discovery, TCP probes, ARP, host resolution, IEEE OUI and service discovery. The standalone `portwatch` binary retains its commands, JSON output, file history and watch loop. `homelan-engine` shares the library and serves authenticated HTTP commands, watch state, flow aggregates and anomaly signals. Dependencies include Tokio, serde, clap, libc, etherparse and pnet_datalink. The dashboard uses HTTP and never needs the CLI binary.
- **Web** — One Bun process owns authentication, legacy `/api`, versioned `/api/v1`, WebSocket push, SQLite, scheduled work, provider adapters and the static SPA. Zod validates versioned bodies. Successes generally use `{data}`, errors use `{error}`, and file downloads retain their disposition. Lucide is bundled into the browser. The runtime image installs production dependencies and executes TypeScript directly.
- **Storage** — Twelve contiguous SQL migrations, per-migration transactions, a version ledger, integrity checks before commit, WAL, foreign keys, NORMAL synchronous mode and a 5 s busy timeout. Legacy JSON import is ledger-backed. Router and DNS credentials and schedules can also live in files. A database snapshot alone is incomplete for disaster recovery.
- **Deployment** — Compose defines `engine` and `dashboard`. There is no separate frontend/API pair or bundled AdGuard service. The engine binds the gateway of the fixed `172.28.0.0/16` bridge. The dashboard waits for the token-protected engine health probe. Base restart policy is `unless-stopped`. Image tags are versioned but mutable. The dashboard health endpoint alone does not prove engine or DNS availability.
- **Static review** — A relative-import scan over 77 TypeScript files found 163 runtime edges, no missing targets and no cycle in that graph. Cargo resolved the workspace. No obvious unused direct dependency or TODO/FIXME/unimplemented macro was found. This was not an exhaustive dead-code or secret scan. No production credential literal was identified. Development examples and test secrets are distinct from deployed values. Earlier phase documents and some README text describe older implementations.
- **Incomplete areas** — The ZKTeco protocol and attendance UI are stubs or deferred. Registration and export infrastructure exist. No user-management API, standalone roles table, full port-observation history, general network snapshot model or automatic router provisioning. The SPA signs in as admin. Named operator/viewer sessions work through the API. DNS filtering depends on actual use of that resolver.

## C. Build and regression results

All results below refer to the corrected tree. The full Rust command set was run from the root and Bun commands from `web/`. No warnings were disabled.

| Component | Check | Result | Evidence |
|---|---|---|---|
| Rust | Formatting | PASS | `cargo fmt --all -- --check` |
| Rust | Compilation | PASS | `cargo check --workspace --all-targets --locked` |
| Rust | Tests | PASS | `cargo test --workspace --locked` · 129 passed, zero failed or ignored. Engine 40 + 14, CLI 7 + 11, core 57 |
| Rust | Clippy | PASS | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| Rust | Release | PASS | `cargo build --workspace --release --locked` and `portwatch --version` returned 0.1.0 |
| Web | Frozen install | PASS | `bun install --frozen-lockfile`, unchanged lock. Clean image installs also succeeded |
| Backend and frontend | Type checking | PASS | TypeScript 6.0.3 `tsc --noEmit --pretty false` under strict project config, including tests |
| Backend | Tests | PASS | `bun test` · 425 passed across 21 files, zero failed |
| Web | Lint and format scripts | NOT IMPLEMENTED | No project lint, formatter or typecheck scripts. `git diff --check` passed separately |
| Backend | Separate compiled bundle | NOT IMPLEMENTED | Production command `bun src/server/main.ts` ran successfully inside the final image |
| Frontend | Production build | PASS | `bun run build:web`, 2,213 modules, main.js 165.74 KB and main.css 9.58 KB |
| Frontend | Browser smoke | PASS | 16 views, detail dialog, sign-in, sign-out, mobile navigation, width and automated accessibility checks |
| Database | Migrations, rollback, recovery | PASS | 12 migrations, repeat applied zero, restored snapshot and foreign-key checks clean |
| Docker | Configuration | PASS | `docker compose config --quiet` and merged dev overlay. Empty environment with missing engine token rejected |
| Docker | Image builds | PASS | `docker compose build --no-cache` on isolated tags, both images. Rebuilt affected image after later fixes |
| Docker | Core runtime | PASS | Both services healthy, explicit restart and persisted data verified |
| Integration | API and engine | PASS | Direct HTTP via dashboard, watch, single-target discovery, ports, history and events |
| Integration | External AdGuard Home | PASS | Real connection, rules, client rename, logged DNS block and allow, restart |
| Traffic | Live packet capture | FIXED 2026-12-14 | Originally HTTP 503, engine reported OS error 1 on loopback. Root cause, fix and re-verification: section H |
| Traffic | Live packet-derived alerts | PARTIAL | Capture works after the section H fix; flows reach SQLite and the API and ordinary traffic raises no false alerts. Parser, aggregate and anomaly tests passed. Positive anomaly generation (rogue DHCP / IP conflict) still lacks a hostile fixture |
| Hardware | Real router enforcement and physical multicast responders | BLOCKED | No dedicated equipment used. Adapter and controlled protocol tests only |

## D. Runtime evidence

### Application workflows and API

| Workflow | Observations |
|---|---|
| First start | New volume initialized, administrator seeded, valid login issued a bearer token, dashboard loaded. Blank seed also exercised in an isolated process with a private generated file. |
| Discovery | Six interfaces and a gateway reported. Two sweeps of the test dashboard container's single IPv4 address detected a MAC and one durable identity. No vendor or hostname was resolved for that fixture. No fabricated label was substituted. |
| Device administration | Opened identity detail, changed name and category to NAS, created a group, assigned the device and set trust. Stable UUID, name, category, trust, membership and port evidence survived restart. |
| Ports | Dashboard fixture port 3000 open and 3001 closed. Eight concurrent two-port requests all agreed. The known device retained its open-port list. Service seeds are hints. There is no full per-port timeline or protocol fingerprint guarantee. |
| DNS | Configured an isolated provider, read clients, lists, rewrites, access controls, coverage and query log. Created and updated a device assignment, synchronized two rules and verified two samples. A second rename and restart preserved the results. |
| Alerts | Two sweeps produced one open unknown-device alert and a visible badge. Trust dismissed it while retaining history. The device remained trusted on rediscovery. |
| Persistence | Restarted Homelan and the separate resolver. The test resolver's loopback upstream was relaunched independently. The provider kept its client, rules and query history. Both application services became healthy again. |

The API checks combined real server suites with a live dashboard exercise. A 24-route GET sweep covered health, auth check, info, inventory, watch, history, services, alerts, audit, schedules, router status and write gate, traffic, security, announcements, office resources, attendance registration, DNS status, preview, policies and coverage. Other tests covered writes, errors and provider-dependent routes. The actual paths include `/info`, `/discover`, `/ports` and `/history`. Groups are listed in the devices response. Router and DNS are dedicated resources. There is no generic integrations endpoint.

Observed 400 on invalid input, 401 without credentials, 403 for insufficient role, 404 for unknown resources, 409 on unconfigured providers and 501 for unavailable bandwidth. A stopped watch accepted an idempotent stop. Start, pause, resume and stop ran against loopback. History and audit limits returned one and three rows respectively. Tested an unconfirmed control request with no router, temporary schedule creation and cancellation, group member removal and invalid user-management routing. No live router mutation, physical time-clock exchange or full matrix of every endpoint and role was attempted.

### SQLite and recovery

The fresh schema had 26 application tables including the ledger and 23 explicit indexes. File mode was 0600. A forced rollback preserved a test row. A committed update survived close/reopen. A separate `VACUUM INTO` backup copied to a fresh restore path reopened with the expected value, zero new migrations, `integrity_check=ok` and zero foreign-key violations. Independent repository tests cover failed migrations, child-row preservation, CRUD, constraints, cascading deletes and idempotent imports.

| Requested coverage | Actual representation |
|---|---|
| Accounts and roles | users, sessions and role checks on user records |
| Devices and groups | devices, device_identities, device_events, device_groups and device_group_members |
| Interfaces, services and scans | live engine interfaces, service_seeds, scans, scan_devices and open ports on devices. No standalone interface, network_services or port_observations tables |
| DNS | dns_providers, dns_queries, policies, policy_assignments, policy_history and dns_sync_state |
| Traffic | traffic_flows and capture_sources. No separate traffic_events table |
| Events, security and settings | alerts, audit_logs, system_settings and device_events. No standalone network_snapshots, network_events or security_alerts tables |

A post-restart read-only inspection found 12 ledger entries, one device, two identity observations, one group and membership, one alert, three sweeps, 14 mirrored DNS rows, one sync-state row, one policy and assignment, and 58 audit rows at that sample. Integrity was OK with no orphaned rows. Subsequent tests added further observations.

A final sweep brought the total to four. The latest SQLite source was `engine`. Two pre-fix manual rows still said `cli`. The public history response omits that field. After stopping the test dashboard, `docker compose cp dashboard:/data/. -` included the database and integration configuration. Restoring the SQLite files from that archive into an empty temporary directory returned four scans, one policy, a clean integrity result and zero foreign-key errors. No live database was overwritten.

### Browser and security

Chromium exercised invalid and valid sign-in, the overview, devices and identity dialog, discovery and port scanner screens, management, bandwidth, topology, monitoring, history, router, DNS, policy editor navigation, traffic, security, office and audit. The test clicked all 16 navigation links, opened the mobile drawer, returned to overview and signed out. The only recorded HTTP error was the deliberate login 401. No uncaught page exception was recorded. The SPA used the live API. An actual discovered device and one open alert appeared, then the badge cleared on trust. No synthetic dashboard dataset was supplied. Some views show unavailable states when a provider is absent. A complete offline, every-button or assistive-technology review remains outstanding.

At 375, 768 and 1440 pixels no page-level overflow remained. Automated WCAG-tagged axe checks found zero violations in the final tested views, down from 64 contrast and four unnamed-select node findings across views. No committed screenshot baseline was available, so pixel regression is inconclusive. One local run measured 48 ms LCP and zero CLS. The maximum observed event duration was 176 ms, which is not a field INP measurement.

Account hashes use Argon2id. Sessions persist by SHA-256 digest with a 12-hour expiry. Tests covered expiry, revocation, restart, bootstrap-once, denial for unknown users, viewer mutations, operator restrictions, administrator operations, malformed bodies, role checks and audit entries. The corrected login limiter uses the TCP peer and reserves attempts before async password verification. Five failures with different forwarded headers still blocked the same peer. Revisit the key when placing the service behind a trusted proxy. WebSocket tests rejected invalid credentials and received real audit, scan, DNS and inventory events. A 32.5-second connection received updates past the heartbeat interval and closed after logout. A revoked token then received HTTP 401.

The actual container inspections showed UID 10001, read-only roots, no privilege flag, no host PID, no Docker socket, no host data mounts, no-new-privileges and all capabilities dropped apart from the engine's requested NET_RAW. No NET_ADMIN was requested. The engine used host networking. Its effective and permitted masks were both zero (pre-fix observation; section H records the root cause and the corrected masks). No privileges were added to force capture. The dashboard reported zero mirrored flows. A live start on loopback failed with `Operation not permitted (os error 1)`. The engine's authenticated health check remained successful. A 144-line log sample from `logs --tail=200` contained neither generated test secret nor a panic, fatal or unhandled-error marker. The sample does not certify every log path.

### Engine, DNS and stability

Discovery uses a 65,536-address ceiling, 256 concurrent host permits, 16 reverse-lookup permits and an enrichment window of 1.5 seconds with at most 512 per-host query targets. Unit and loopback tests cover ARP parsing, vendor lookup, hosts, mDNS, SSDP and NetBIOS wire parsing, malformed packets, precedence and merging. The controlled MAC had no known vendor. Real LAN multicast response quality, subnet selection on other adapters and physical device identity were not established. The interface endpoint reported actual network facts. No gateway, DHCP takeover, automatic router DNS change or forwarding/firewall operation was found in the reviewed application paths. Visibility is limited to observed interfaces and sources. Enrichment protocol provenance is less detailed than the scan/router identity records.

A real client-specific DNS policy produced `0.0.0.0` for `blocked.test` and `192.0.2.55` for `ok.blocked.test`. The local upstream was configured to return `192.0.2.56` for the parent if filtering were bypassed. The query log recorded `FilteredBlackList` and `NotFilteredWhiteList`. A separate local rewrite returned `192.0.2.1`. A rewrite alone did not qualify as proof of an exception. Reconciliation recovered a previously failed client rename, verified two samples after another rename and returned `no_change` after restart. The real queries were repeated after restart. DNS enforcement only covers clients using this resolver. It does not disconnect devices or stop direct IP access.

| Measurement | Observed value and limits |
|---|---|
| Startup | 21 seconds for Compose recreation through both health gates in a measured run. Successful engine and dashboard probes about 5.0 and 5.1 seconds after their respective starts in a restart sample. These include probe scheduling. |
| API | 100 sequential authenticated inventory reads after restart, one device, loopback. Median 0.492 ms, p95 0.639 ms in one run |
| SQLite | 1,000 prepared reads of an empty devices table took 1.18 ms after reopen and 0.85 ms on a restored copy. No large-database inference |
| Discovery and ports | Two one-address sweeps took 1,824 and 1,806 ms. A two-port request took 2.4 ms. Eight concurrent requests completed in 14.42 ms total |
| Docker snapshot | Dashboard 23.97 MiB and 0.22% CPU, engine 1.602 MiB and 0.05%, test DNS container including its upstream 63.95 MiB and 0.03%. Both app restart counters were zero |

No crash loop or duplicate unknown-device alert appeared. The engine bounds flow state at 4,096 entries. Dashboard DNS and flow mirrors default to 30 days. Watch state is polled every second and the engine spawns a task per accepted connection. No long soak, failure storm, retention-window run, traffic-volume benchmark or leak proof was performed. Watch polling, per-connection tasks, audit growth and log rotation deserve load testing.

## E. Issues found

| ID | Severity / component | Cause and impact | Resolution and verification |
|---|---|---|---|
| H01 | High · capture | The non-root engine received no effective NET_RAW despite the Compose request. Live capture returned 503. | Fixed 2026-12-14. Docker/runc grants `cap_add` as effective only to the root container user; the file-capability and ambient-capability routes for non-root processes are blocked by `no-new-privileges` or unsupported by compose. The engine now runs uid 0 *inside its container* with exactly `{NET_RAW}` effective; NNP, read-only rootfs, no host mounts/PID/socket and cap_drop ALL are unchanged. Capture, flows, SQLite mirror, WS and audit re-verified end-to-end. Section H. |
| H02 | High · DNS | Missing v1 policy schemas caused the dispatcher to drop create and edit bodies. | Added strict schemas. API CRUD, role checks and live sync passed. |
| H03 | High · DNS | AdGuard defaulted omitted client settings to disabled filtering. The next unchanged run could promote a failed verification to success. | Enabled inheritance on new clients, retried failed verification and required an explicit allow response. Provider queries and negative tests passed. Review old client settings separately. |
| H04 | High · DNS | Device rename attempted to add an already-owned IP under another name, breaking the scoped rule. | Update the matching managed client in place. A duplicate-IP regression, real recovery, second rename and restart passed. |
| H05 | High · auth | The blank environment value survived nullish fallback, while the actual generated-password path printed credentials. | Blank and whitespace seeds generate a private, exclusively created 0600 file. Successful login, permissions and log exclusion tested. Existing users are untouched. |
| H06 | High · sessions | Upgraded sockets remained eligible for events after logout. | Disconnect by session digest, check expiry before sending and during heartbeat. Logout closed the socket with 1008. |
| H07 | High · login | Forwarded headers supplied the limiter key and asynchronous checks could race. | Peer-based key, pre-verification reservation and stale-window eviction. Regression passed. |
| H08 | Medium · engine | The documented wildcard-bind prohibition was missing in configuration parsing. | Reject unspecified IPv4. Rust configuration test and release build passed. |
| H09 | Medium · inventory | New durable rows received UUIDs only in SQLite, hiding targets in the SPA until restart. | Return generated IDs to the registry for scan and router paths. Immediate assignment and move tests passed. |
| H10 | Medium · deployment | Dev overlay mounted a nonexistent sibling, obscured assets and used a fixed password. Retention settings were not forwarded. | Correct read-only source mount, inherited bootstrap, forwarded settings. Both configs passed. Dev hot reload was not run. |
| H11 | Medium · frontend | CSS order hid mobile navigation. Alert table overflowed at 375 px, and contrast and select names failed axe. | Corrected cascade, layout, colors, labels and misleading empty text. Three widths and 16 views rechecked. |
| H12 | Medium · API | Malformed encoded device IDs could throw or bypass validation of decoded octets. Manual engine sweeps inherited the CLI attribution. | Decode once with 400 on errors. Pass the explicit engine source. Negative HTTP tests and live SQLite evidence passed. |
| H13 | Low · build | TypeScript 6 could not resolve the CSS side-effect import. | Added a declaration for that stylesheet only. Strict checking and bundling passed. |
| H14 | Medium · operations | Old docs described an earlier feature set and a backup example used an unqualified volume name. | Updated startup, development and backup guidance. Tested stopped-container copy and separate restore. |
| H15 | High · deployment secrets | The host environment file had mode 0644. Production publishes HTTP, bearer tokens use browser local storage and the WS handshake includes a query token. Provider credentials are file-backed. | Open. Restrict file access, use TLS on exposed paths, redact query strings and protect backups. Host file left untouched. |

## F. Remaining work

1. H01 resolved 2026-12-14 — see section H. Capture-dependent monitoring may be enabled. After any runtime or Docker upgrade, recheck effective `CapEff` inside the engine container, and retest on each host's authorized interface before relying on traffic signals there.
2. Address H15 before exposing the service. For blank first-run seeds, securely retrieve and remove `/data/initial-admin-password`. Existing installations created with a blank hash may need an administrator recovery procedure. No existing account was reset.
3. Check existing AdGuard clients for disabled filtering. The fix preserves operator settings on existing clients. Confirm query coverage, rule ownership and behavior during DHCP changes. AdGuard remains a separate deployment dependency.
4. Test router operations and attendance only on approved equipment. Add repeatable browser and provider integration jobs, pinned TypeScript tooling, lint and formatting, log rotation and sustained-load tests. Consider an explicit per-port history model and richer discovery provenance separately.
5. Verify the fixed subnet on each deployment host and test the intended LAN ingress, TLS, service restart policy and full credential-bearing restore in a dedicated staging environment.

Verification containers and project bridge were removed. The two test volumes `hlverify-gevz3rps_homelan-data` and `hlverify-gevz3rps_verified-data` were retained, along with the isolated image tags. These volumes hold test state and test credentials. Existing Docker services, persistent volumes and application data were preserved.

## G. Final verdict

**VERIFIED FOR THE H01 BLOCKER; STILL PARTIAL OVERALL** — All three Rust crates and both production images built. The 129 Rust tests and 425 Bun tests passed. The dashboard, API, WebSocket, SQLite, discovery, port checks and controlled DNS enforcement worked through restart. Live capture originally failed under the supplied non-root configuration; the root cause was identified empirically, fixed and re-verified end-to-end on 2026-12-14 (section H): the engine holds effective `NET_RAW`, real frames were captured on loopback and Ethernet, parsed into flows, mirrored to SQLite and served through the API, with audit and WS coverage and no false alerts on ordinary traffic. Positive capture-driven alert generation (hostile fixture) and physical router/LAN responder checks remain outstanding. The stack is suitable for controlled evaluation of the verified functions, capture included. Full production readiness has not been established.

## H. H01 capture blocker: root cause, fix and re-verification (2026-12-14)

### H.1 Original failure

`POST /v1/capture/start` against the engine returned HTTP 500 `capture_failed` — "cannot open capture channel on `lo`: Operation not permitted (os error 1)" — proxied by the dashboard as 503. The container ran as uid 10001; `/proc/1/status` showed `CapEff`/`CapPrm` = `0x0` while `CapBnd` = `0x2000` (NET_RAW present in the bounding set but not effective). The identical failure appeared on bridge and host networking, which exonerated the host-network mode.

### H.2 Root cause (empirical matrix)

Reproduced and isolated on this host (Docker 29.10.2, kernel 7.3.8-1-cachyos) with a minimal alpine container:

| Container user | `cap_add: NET_RAW` | `CapPrm` / `CapEff` | `CapBnd` |
|---|---|---|---|
| root (uid 0) | requested | `0x2000` / `0x2000` | `0x2000` |
| non-root (uid 10001) | requested | `0x0` / `0x0` | `0x2000` |

Docker/runc grants `cap_add` capabilities as effective/permitted **only to the root container user**. For a non-root process the only two exec-time routes are file capabilities (setuid-bit `setpcap`, which `no-new-privileges: true` blocks) and ambient capabilities (not exposed by Docker or Compose). Disabling NNP to use file capabilities would mean removing a security protection, so it was rejected. Ambient-capability support would require changing the runtime, not the app.

### H.3 Fix applied

The task-sanctioned fallback: the engine container runs as **uid 0 inside its container** with the minimum capability set, and every other isolation property kept.

- `docker/engine.Dockerfile` — removed the non-root `homelan` user; `USER 0` with the full rationale inline. The dashboard is unchanged (non-root uid 10001).
- `compose.yaml` — unchanged semantics: `cap_drop: ALL` + `cap_add: NET_RAW` only, `no-new-privileges`, read-only rootfs, no host PID, no Docker socket, **no `NET_ADMIN`**; host networking (required for the 172.28.0.1 bridge-gateway bind and interface capture). Comments updated to document the uid-0-inside model.
- `docs/deployment.md` and `README.md` — updated to describe the model accurately instead of the stale "all containers non-root" claim.

Security implications, stated plainly: root-in-container is scoped — no host mounts, no host PID namespace, no socket, no host network namespace escape beyond the already-required host networking, effective set exactly `{NET_RAW}`, seccomp and NNP still active. It does **not** grant host root. `NET_RAW` is not receive-only; the sender half is dropped by the application and raw payload retention stays disabled (metadata-only parsing). Rejected alternatives: `privileged` (forbidden), `NET_ADMIN` (unnecessary — AF_PACKET capture needs only `NET_RAW`, no promiscuous mode), file capabilities (would require disabling NNP), ambient caps (unsupported).

### H.4 Capability and capture verification

- Standalone production-shaped run (host net, `cap_drop ALL`, `cap_add NET_RAW`, NNP, read-only rootfs, bind `127.0.0.1`): `/proc/1/status` → `Uid 0`, `CapPrm=CapEff=CapBnd=0x2000`, `CapAmb=0`, `NoNewPrivs=1`, `Seccomp=2` (filter active).
- `capture/start` on `lo` succeeded (previously EPERM). Three `ping 127.0.0.1` rounds: 740 frames, 0 parse errors, 17 flows with correct metadata (IP, port, proto, bytes, direction), no payload retained.
- Ethernet `enp3s0`: four controlled ICMP pings to the gateway `192.168.0.1` produced correctly parsed flows (`192.168.0.228 → 192.168.0.1`, proto icmp), plus the host's own UDP/SSDP traffic; 2,169 frames, 0 parse errors, 0 drops. `/v1/anomalies` honestly empty for ordinary traffic.
- Full Compose stack: engine healthy with `Uid 0` / `CapEff=0x2000`; dashboard login; capture start via the dashboard API (audited, forwarded verbatim); FlowIngest's 30 s poll mirrored 124 flows into SQLite (23 gateway-related); `/api/v1/traffic/status`, flows and `/api/security/*` consistent; security loop `raisedTotal=0` and zero alerts for ordinary traffic; audit trail recorded login, bootstrap and `traffic_capture_start`; WS upgrade with token plus a live `audit` broadcast on capture/stop; capture stopped cleanly.
- Visibility limits unchanged and honest: on a switched LAN, NET_RAW observes broadcast/multicast plus this host's own unicast only; unicast between other devices requires SPAN/TAP. The engine's `visibility_note` says exactly this, and no claim of full switched-LAN visibility is made. Profile B is intact: the TP-Link router stays a read-only gateway; no gateway mode, no DHCP/routing/firewall changes.

### H.5 Regression after the fix

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` · `cargo check` · `cargo test --workspace --locked` | PASS — 129 tests (engine 40+14, CLI 7+11, core 57), zero failed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` · release build | PASS — clean; `portwatch --version` → 0.1.0 |
| `bun test` | PASS — 425/425 after the harness fix below |
| `tsc --noEmit` (web project) · `bun run build:web` | PASS — main.js 165.74 KB, matching baseline |
| `docker compose config --quiet` · both image builds · health checks | PASS |

Test-harness fix required during regression: the deployment `.env` at the repo root (gitignored; Bun auto-loads it) leaked `HOMELAN_ENGINE_URL`/`HOMELAN_ENGINE_TOKEN` into test-spawned servers, breaking the 16 "honest state without an engine" assertions. `web/tests/server.test.ts` and `web/tests/v1.test.ts` now neutralise both variables for spawned servers (existing env beats `.env`; empty → unconfigured), making the suites hermetic. No product code changed.

### H.6 Remaining limitations

- Positive capture-driven alert generation (rogue DHCP, IP conflict) has no hostile-fixture test yet; only the negative case (no false positives on ordinary traffic) was verified live. Unit tests cover the detectors.
- Capability verification is host-specific (Docker 29.10.2); recheck `CapEff` inside the container after any Docker/runtime upgrade, since the failure mode is silent.
- Raw-payload interception remains disabled by design; `NET_RAW` alone does not provide receive-only semantics — the application drops the sender half.

