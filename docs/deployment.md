# Homelan deployment

Self-hosted LAN administration on Docker Compose. Profile B topology: your
existing router (e.g. TP-Link Archer AX1500) stays the gateway; Homelan adds
discovery, port visibility, scheduled control, and an audit trail — it does
**not** touch DNS, routing, or the router's own configuration automatically.

## Services

| Service   | Image                | Role                                                                 | Published |
|-----------|----------------------|----------------------------------------------------------------------|-----------|
| engine    | `homelan/engine`     | Rust command API + resident watch loop. Stateless, never persists.   | none (internal only) |
| dashboard | `homelan/dashboard`  | Bun server: SQLite, auth, SPA, `/api/v1`, WebSocket.                 | `8080/tcp` |

The engine binds `172.28.0.1:8787` — the gateway address of the internal
`homelan-internal` bridge. The dashboard reaches it there; the LAN cannot
route to `172.28.0.0/16`. The engine is never proxied and never part of the
public API surface.

## First run

```bash
cp .env.example .env
# Set HOMELAN_ENGINE_TOKEN (openssl rand -hex 32) and optionally
# PORTWATCH_ADMIN_PASSWORD. If the admin password is left empty, a
# generated password is saved in /data/initial-admin-password (0600).
# Store it securely and remove the file after retrieval.

scripts/diagnostics.sh          # read-only pre-flight; exit 0 = go
docker compose up -d --build
docker compose ps               # both services should reach "healthy"
```

Open `http://<host-ip>:8080` and log in as `admin`.

## Daily operations

```bash
docker compose logs -f dashboard    # follow logs
docker compose restart dashboard    # restart one service
docker compose down                 # stop (data survives in the volume)
docker compose up -d                # start again
```

The dashboard stores SQLite and integration credentials in the Compose
volume mounted at `/data`. Its actual name includes the project prefix.
For a full backup, stop the dashboard during a maintenance window, copy
`/data/.` from the stopped dashboard container to a new private directory
with `docker compose cp dashboard:/data/. <directory>`, then start the dashboard.
Encrypt backups and protect access to them. For database-only backups,
SQLite's `VACUUM INTO` produces a consistent snapshot in a new file.

Test restores in a fresh isolated volume with network writes disabled.
Keep the database and any WAL files together and preserve ownership for UID
10001. Check `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, migration
versions and a sample of records before considering a cutover. A database
snapshot alone omits file-backed integration settings.

## Updates

```bash
scripts/diagnostics.sh
docker compose build
docker compose up -d
```

Migrations run automatically at startup; the SQLite schema is versioned and
additive.

## Development

```bash
docker compose -f compose.yaml -f compose.dev.yaml up
```

The overlay hot-reloads the server (`bun --watch`, source mounted read-only),
uses a separate `homelan-data-dev` volume and inherits the configured admin
seed. Rebuild the dashboard image for frontend changes. The
engine still runs its production image. Rebuild it with
`docker compose -f compose.yaml -f compose.dev.yaml build engine` after Rust
changes.

Local (no Docker) development of the dashboard:

```bash
cd web && bun install
PORTWATCH_DATA_DIR=/tmp/homelan-dev \
HOMELAN_ENGINE_URL=http://127.0.0.1:8787 \
HOMELAN_ENGINE_TOKEN=dev-token-min-16-chars \
PORTWATCH_ADMIN_PASSWORD=dev-admin-not-a-secret \
bun run dev
```

(The engine can be run from source with `cargo run -p homelan-engine` given
the same `HOMELAN_ENGINE_*` variables.)

## Security notes

- Containers run with read-only root filesystems and `no-new-privileges`.
  The dashboard runs non-root (UID 10001). The engine runs as UID 0
  *inside its container* with all capabilities dropped except `NET_RAW`:
  Docker/runc grants `cap_add` capabilities as effective only to the root
  container user, and the two exec-time routes for non-root processes
  (file capabilities, ambient capabilities) are blocked by
  `no-new-privileges` or unsupported by compose. Root-in-container is
  scoped: no host mounts, no host PID, no socket, effective set exactly
  `{NET_RAW}`. Analysis in `HOMELAN_BUILD_VERIFICATION_REPORT.md` §H.
- The engine requires a bearer token (≥16 chars) on every request including
  health, and refuses to start without an explicit bind address. Never set
  `HOMELAN_ENGINE_BIND=0.0.0.0`.
- `.env` is gitignored. Never commit tokens or passwords; `.env.example`
  documents every variable.
- Login is rate-limited (5 failures / 60 s / client). RBAC gates every
  `/api/v1` route at a single chokepoint.

## Deployment limits

- AdGuard Home is external. DNS policies require explicit write control
  and only affect queries that reach that resolver. Check filtering settings
  on previously created clients before relying on policy enforcement.
- Optional capture requires the engine container to hold effective
  `NET_RAW` (verified 2026-12-14 after the root-in-container fix; check
  `CapEff` inside the container after any runtime upgrade — Docker's
  capability model for non-root users silently inert-izes `cap_add`).
  Visibility is limited to frames observed on the selected interface
  (broadcast/multicast plus this host's own unicast on a switched LAN).
- Router writes require explicit configuration and provider support.
- No user-management API yet: rotating the admin password means editing the
  SQLite users table directly.
