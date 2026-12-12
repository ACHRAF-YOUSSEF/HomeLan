# Homelan — Deployment (Phase 1)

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
# one-time generated password is printed in the dashboard container logs
# on first boot only.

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

Data lives in the named volume `homelan-data` (SQLite DB, audit log, router
config). `docker compose down -v` **destroys it** — back up first:

```bash
docker run --rm -v homelan-data:/data -v "$PWD:/backup" alpine \
  tar czf /backup/homelan-backup.tgz -C /data .
```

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

The overlay hot-reloads the dashboard (`bun --watch`, source mounted), uses
a separate `homelan-data-dev` volume, and obviously-dev credentials. The
engine still runs its production image — rebuild it with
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

- Containers run as uid 10001, all capabilities dropped, read-only root
  filesystems, `no-new-privileges`.
- The engine requires a bearer token (≥16 chars) on every request including
  health, and refuses to start without an explicit bind address. Never set
  `HOMELAN_ENGINE_BIND=0.0.0.0`.
- `.env` is gitignored. Never commit tokens or passwords; `.env.example`
  documents every variable.
- Login is rate-limited (5 failures / 60 s / client). RBAC gates every
  `/api/v1` route at a single chokepoint.

## Known Phase 1 limits (stated honestly)

- No DNS filtering yet — AdGuard Home integration arrives in a later phase;
  nothing in this stack blocks or redirects DNS traffic.
- Traffic visibility comes from scans and the watch loop, not packet
  capture; the engine has no raw-socket access and claims no more.
- Router integration is read-only; router config changes are never applied
  silently.
- No user-management API yet: rotating the admin password means editing the
  SQLite users table directly.