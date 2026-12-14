# PortWatch

A lightweight, dependency-minimal CLI for local network discovery and monitoring — written in Rust with [Tokio](https://tokio.rs).

Discover devices on your subnet, check TCP ports, inspect your own network configuration, record scan history and diff it over time.

For standalone Windows, macOS, and Linux builds, see [Homelan Desktop (Tauri v2)](desktop/README.md).
It bundles the Rust engine, Bun server, dashboard and migrations, and keeps
its database separate from the CLI and Docker Compose installations.

## Features

- **`discover`** — sweep a CIDR block (e.g. `192.168.1.0/24`) with parallel TCP-connect probes on ports 22/80/443, enriched with MAC addresses from the ARP cache and hostnames from `/etc/hosts` + reverse DNS.
- **`ports`** — check a list of TCP ports on a single host (`--host`, `--ports`).
- **`info`** — show local IP address, default gateway (parsed from `/proc/net/route` on Linux) and interfaces.
- **`history`** — list recorded scans and the device changes between the last two.
- **`watch`** — repeat discovery on an interval, printing added/removed devices per cycle; Ctrl-C exits cleanly.

Safety-first by design:

- Only ever touches networks you explicitly name — no sweeping outside what you ask for.
- Blocks larger than 65,536 usable addresses (anything bigger than a /16) are **refused before any packet is sent**.
- Every probe uses a short connect timeout; concurrent probes are capped by a semaphore (default 256 in-flight).
- Works without root: ARP reads `/proc/net/arp` (world-readable), DNS enrichment degrades gracefully to "no hostname" when unavailable.
- No stealth or exploitation features — plain TCP connects only, nothing spoofed, no raw sockets.

## Requirements

- Rust stable toolchain (edition 2024; MSRV 1.85)
- Cargo

Dependencies are intentionally small: `clap`, `serde`/`serde_json`, `thiserror`, `tokio` (+ `libc` on Linux only for interface/name resolution FFI).

## Build & run

```sh
git clone <repo-url> portwatch
cd portwatch

# debug build + binary location
cargo build
./target/debug/portwatch --help

# release build
cargo build --release
./target/release/portwatch info
```

### Usage

```sh
# Show local network configuration
portwatch info

# Discover devices on a subnet (hostnames and MACs filled in best-effort)
portwatch discover --subnet 192.168.1.0/24

# Same, with a shorter probe timeout
portwatch discover --subnet 192.168.1.0/24 --timeout 0.5

# Check specific ports on one host
portwatch ports --host 192.168.1.10 --ports 22,80,443,8080

# Show the last recorded scans and changes between them
portwatch history

# Keep scanning every 30 seconds and report device changes
portwatch watch --subnet 192.168.1.0/24 --interval 30

# Machine-readable output for scripting / the web dashboard (one compact JSON line)
portwatch discover --subnet 192.168.1.0/24 --json
portwatch info --json
portwatch ports --host 192.168.1.10 --ports 22,80 --json
```

The `--json` flag emits a single compact JSON document on stdout and leaves the
human-readable output otherwise untouched; it is the contract used by the web
dashboard to consume scan results without re-parsing tables.

History is stored at `~/.local/share/portwatch/history.json` by default; override with `--history <PATH>` on any command that writes or reads scans. Each scan is appended, trimmed to the last 100 entries, and pretty-printed JSON.

## Tests

```sh
# unit + integration tests (integration tests only probe loopback)
cargo test

# lint / format checks
cargo clippy --all-targets
cargo fmt --check
```

The integration suite (`tests/cli.rs`) drives the real binary: help/version output, invalid-subnet rejection, oversized-block refusal, closed/open port detection on `127.0.0.1`, a full discover → history roundtrip on `127.0.0.0/30`, and graceful Ctrl-C shutdown of `watch`.

## Web Dashboard (PortWatch Pro)

The `web/` directory is a full network-administration dashboard built on top of
the CLI: device inventory, scanning, bandwidth/topology views, live monitoring,
scan history, audit logging, and NetCut-style internet access control through
authorized router/AP interfaces.

### Stack

- **Rust engine** (`crates/homelan-engine`): a resident HTTP command API (discovery, port scans, watch loop) gated by a bearer token; the dashboard talks to it over HTTP and never shells out to the CLI. The standalone CLI stays fully usable on its own.
- **Bun + TypeScript backend**: HTTP server, auth (argon2id + hashed sessions + RBAC), WebSocket event hub, scan scheduling, SQLite storage, audit log, router provider abstraction. Runtime dependency kept minimal (`zod`); `lucide` is bundled into the frontend only.
- **Vanilla TypeScript frontend** (no UI framework) with 16 dashboard views including inventory, topology, DNS policies, traffic, security and office resources.

### Quick start

```sh
cd web
bun install
bun run dev        # builds the frontend, serves on http://localhost:3000
```

On first boot without a configured password the dashboard creates
`initial-admin-password` (mode 0600) in its data directory. Store the password
securely and remove the file. Existing accounts keep their stored hashes.

| Variable | Purpose |
| --- | --- |
| `PORT` | Listen port (default 3000) |
| `PORTWATCH_ADMIN_PASSWORD` | Initial admin password (generated if blank or unset) |
| `PORTWATCH_PROTECTED_IPS` | Comma-separated IPs that can never be blocked (e.g. your gateway) |
| `PORTWATCH_HISTORY` | Scan history file path (defaults to `~/.local/share/portwatch/history.json`) |
| `PORTWATCH_DATA_DIR` | Runtime state directory (inventory, audit, schedules, router config); defaults to `<repo>/data` |
| `HOMELAN_ENGINE_URL` | Engine API base URL. Scanning is unavailable without a configured engine. |
| `HOMELAN_ENGINE_TOKEN` | Bearer token required by the engine (≥16 chars) |

### Docker deployment

The recommended way to run the platform is Docker Compose — two services
(`homelan/engine` + `homelan/dashboard`), hardened, secrets via `.env`
only. The dashboard runs non-root; the engine runs as uid 0 inside its
container with exactly one capability (`NET_RAW`), because Docker grants
`cap_add` as effective only to the root container user (details:
`HOMELAN_BUILD_VERIFICATION_REPORT.md` §H):

```sh
cp .env.example .env    # then set HOMELAN_ENGINE_TOKEN (openssl rand -hex 32)
scripts/diagnostics.sh  # read-only pre-flight checks
docker compose up -d --build
# open http://<host-ip>:8080
```

See [docs/deployment.md](docs/deployment.md) for operations, backups, and
the dev overlay.

### Control safety model

Internet blocking/disconnecting is only ever performed through documented,
authorized router/AP APIs — **never** ARP spoofing or traffic disruption. If the
configured provider does not expose a capability, the UI and API report it as
explicitly *unavailable* rather than faking success; internet-blocking and
disconnect-from-LAN are treated as distinct operations; the gateway and your own
device can never be blocked; every action requires confirmation; and every
control attempt — including rejected ones — lands in the audit log.

### Router integrations

Two providers ship with real capability detection:

- **OpenWrt** (uhttpd JSON-RPC at `/ubus`): login, DHCP client listing,
  firewall-based internet control (opt-in via `enableFirewallControl`, since
  traffic shaping is not universally available), and traffic statistics.
- **TP-Link Archer** (AX1500 family, validated against an Archer AX12 on firmware
  `AX12v1_1.10.2`): the router's own encrypted management interface, ported from
  the firmware's served web UI bundle — nothing is guessed from third-party docs.
  The full login chain is implemented: `/login?form=auth` delivers an RSA public
  key + sequence; login sends an AES-128-CBC payload whose ephemeral key/iv ride
  *inside* the RSA-OAEP signature (53-char chunks, hex); post-auth requests are
  re-signed per request and responses arrive as `{data:"<aes-ciphertext>"}`
  envelopes. Every endpoint and field shape used was extracted from the actual
  firmware JS or verified by live probe; anything unobservable is reported as
  `needs_testing` rather than simulated.

Both providers report honestly: bandwidth limiting and TP-Link per-client traffic
stats stay *unsupported* (no verified source), and the dashboard never fakes a
result it cannot prove.

#### TP-Link verification-first flow (diagnostics milestone)

Before any blocking is possible, run **Router Settings → Run diagnostics**. It
executes an ordered, read-only report:

1. Firmware/UI fingerprint (`index.html` marker + `get_deviceInfo`)
2. Pre-auth key exchange and session endpoints (`login?form=keys|auth`,
   `get_deviceInfo`, vercode state via `login?form=password`)
3. *With a password supplied:* the encrypted handshake, then authenticated
   read probes (DHCP/IMB client lists, access-control mode, blacklist contents)

Each check is badged **verified / needs testing / unsupported / error** with the
evidence shown verbatim; the run never touches write paths and always tears its
session down. Only after reads are verified on your hardware should you enable
the write opt-in (`Enable firewall-rule control` in connection settings) — that
flag plus a confirmed `black` access-control mode are both required before
PortWatch will insert/remove blacklist rules, and it will never switch modes or
enable access control itself (unobservable write shapes; toggling can lock you
out). The diagnostics password is used in memory only — never stored, echoed, or
audited.

Router client data merges into the device store additively (*Sync into device
store*): router observations enrich missing MAC/hostnames but never mark devices
offline, since absence from a router list is weak evidence.

### Tests

```sh
cd web
bun test           # device-store merge semantics (incl. router-client merges),
                   # scheduler, engine-client boundary, control service safety
                   # rules, validators, TP-Link protocol round-trips (AES/RSA
                   # handshake proven decryptable server-side), router-manager
                   # persistence (0600 config, delete-on-clear), auth/RBAC,
                   # /api/v1 contract + WebSocket suites, and a live-server
                   # integration suite (isolated via PORTWATCH_DATA_DIR)
bunx tsc --noEmit  # type check frontend + backend together
```

The server suite spawns the real app on an ephemeral port and exercises only
read-only endpoints plus login/logout, so it never touches runtime state. The
TP-Link suite mocks `fetch` entirely (a generated RSA keypair stands in for the
router's) — no test ever contacts real hardware.

## Architecture

Cargo workspace with three crates:

```
crates/
├── portwatch-core/    shared discovery engine (no binary of its own)
│   ├── error.rs       Thiserror-based Error enum; every fallible path funnels through it
│   ├── ip.rs          Cidr parsing, membership tests, host enumeration, scan-size guard
│   ├── probing.rs     TCP connect probe, multi-port scan, port-list parsing
│   ├── netinfo.rs     Gateway/interface info (/proc/net/route + getifaddrs), hosts file,
│   │                  reverse DNS wrapper with timeouts and a bounded semaphore gate
│   ├── discovery.rs   Orchestration: sweep subnet → merge ARP cache → enrich hostnames
│   └── time.rs        RFC3339 timestamp helpers
├── portwatch-cli/     the original standalone CLI (discover/ports/info/history/watch)
│   ├── main.rs        clap definition + thin command handlers
│   ├── history.rs     scan records, JSON storage, change diffing
│   └── render.rs      table output
└── homelan-engine/    resident HTTP command API for the dashboard (token-gated, stateless)
    ├── config.rs      env contract (HOMELAN_ENGINE_BIND/PORT/TOKEN — fail-closed)
    ├── server.rs      tokio HTTP listener
    ├── api.rs         route table + Bearer auth (constant-time compare)
    └── watch.rs       resident watch state machine (portwatch-core discovery)
```

Design notes:

- **Async everywhere it matters.** The sweep spawns one bounded task per address; probes run concurrently under a `Semaphore`, so a `/24` completes in seconds even on a dead network.
- **Pure, testable core.** Parsing/formatting logic (`parse_arp_table`, CIDR math, timestamp conversion) is separated from I/O and unit-tested with hand-crafted fixtures (including the real `/proc/net/arp` header layout).
- **Degrade, don't die.** Missing ARP cache, unresolvable hostnames, or a failing history file never crash discovery; errors are reported once at the top level with a non-zero exit code.

## License

MIT — see `LICENSE`.

## Disclaimer

Only scan networks and hosts you own or have explicit authorization to test. PortWatch is a monitoring utility, not an attack tool.
