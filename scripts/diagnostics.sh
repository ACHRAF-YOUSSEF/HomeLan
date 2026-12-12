#!/usr/bin/env bash
# Homelan pre-flight diagnostics — strictly read-only.
#
# Checks the host is ready for `docker compose up` and reports the current
# stack state. It never changes anything: no network config, no services,
# no files. Secrets are measured (length), never printed.
#
# Usage: scripts/diagnostics.sh
# Exit code: 0 = no failures (warnings/info may exist), 1 = at least one FAIL.

set -u

ENGINE_BIND_DEFAULT="172.28.0.1"
ENGINE_PORT_DEFAULT="8787"
WEB_PORT_DEFAULT="8080"

FAILURES=0
WARNINGS=0

if [ -t 1 ]; then
    C_OK=$'\033[32m'; C_WARN=$'\033[33m'; C_FAIL=$'\033[31m'; C_INFO=$'\033[36m'; C_END=$'\033[0m'
else
    C_OK=""; C_WARN=""; C_FAIL=""; C_INFO=""; C_END=""
fi

ok()   { printf '  %s[ok]%s   %s\n' "$C_OK" "$C_END" "$1"; }
warn() { printf '  %s[warn]%s %s\n' "$C_WARN" "$C_END" "$1"; WARNINGS=$((WARNINGS + 1)); }
fail() { printf '  %s[fail]%s %s\n' "$C_FAIL" "$C_END" "$1"; FAILURES=$((FAILURES + 1)); }
info() { printf '  %s[info]%s %s\n' "$C_INFO" "$C_END" "$1"; }

header() { printf '\n%s\n' "$1"; }

# --- 1. Docker tooling -------------------------------------------------------

header "Docker tooling"
if command -v docker >/dev/null 2>&1; then
    ok "docker found ($(docker --version 2>/dev/null | head -n1))"
    if docker compose version >/dev/null 2>&1; then
        ok "docker compose v2 found ($(docker compose version --short 2>/dev/null))"
    else
        fail "docker compose v2 plugin missing"
    fi
    if docker info >/dev/null 2>&1; then
        ok "docker daemon reachable"
    else
        fail "docker daemon not reachable (permissions or not running)"
    fi
else
    fail "docker not installed"
fi

# --- 2. Repo context ---------------------------------------------------------

header "Repository"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || exit 1
ok "repo root: $REPO_ROOT"
for f in compose.yaml compose.dev.yaml docker/engine.Dockerfile docker/web.Dockerfile .env.example; do
    if [ -f "$f" ]; then ok "$f present"; else fail "$f missing"; fi
done
if [ -f .env ]; then
    ok ".env present"
else
    warn ".env missing — copy .env.example to .env before first compose up"
fi
if [ -f web/bun.lock ] && command -v bun >/dev/null 2>&1; then
    ok "bun found ($(bun --version 2>/dev/null))"
elif [ -f web/bun.lock ]; then
    warn "bun not installed locally (fine — Docker builds it); needed for local dev"
fi

# --- 3. Environment / secrets -----------------------------------------------

header "Environment"
# Values are measured, never printed.
if [ -f .env ]; then
    # shellcheck disable=SC1091
    set -a; . ./.env; set +a

    if [ -n "${HOMELAN_ENGINE_TOKEN:-}" ]; then
        tlen=${#HOMELAN_ENGINE_TOKEN}
        if [ "$tlen" -ge 16 ]; then
            ok "HOMELAN_ENGINE_TOKEN set (length $tlen)"
        else
            fail "HOMELAN_ENGINE_TOKEN too short (length $tlen, minimum 16)"
        fi
    else
        fail "HOMELAN_ENGINE_TOKEN not set in .env"
    fi

    bind="${HOMELAN_ENGINE_BIND:-$ENGINE_BIND_DEFAULT}"
    if printf '%s' "$bind" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
        ok "HOMELAN_ENGINE_BIND parses as IPv4 ($bind)"
        if [ "$bind" = "0.0.0.0" ]; then
            fail "HOMELAN_ENGINE_BIND is 0.0.0.0 — the engine must never listen on all interfaces"
        fi
    else
        fail "HOMELAN_ENGINE_BIND is not a valid IPv4 address ('$bind')"
    fi

    webport="${HOMELAN_WEB_PORT:-$WEB_PORT_DEFAULT}"
    if printf '%s' "$webport" | grep -Eq '^[0-9]+$' && [ "$webport" -ge 1 ] && [ "$webport" -le 65535 ]; then
        ok "HOMELAN_WEB_PORT valid ($webport)"
    else
        fail "HOMELAN_WEB_PORT invalid ('$webport')"
    fi

    if [ -n "${PORTWATCH_ADMIN_PASSWORD:-}" ]; then
        ok "PORTWATCH_ADMIN_PASSWORD set (length ${#PORTWATCH_ADMIN_PASSWORD}) — seeds first boot only"
    else
        info "PORTWATCH_ADMIN_PASSWORD empty — first boot generates + logs a one-time password"
    fi
else
    info "skipping env checks (.env missing)"
fi

# --- 4. Port availability (read-only probe) ---------------------------------

header "Port availability on this host"
port_busy() {
    # Returns 0 if something listens on the port (connect succeeds).
    if command -v ss >/dev/null 2>&1; then
        ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$1\$"
    else
        (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
    fi
}

eport="${HOMELAN_ENGINE_PORT:-$ENGINE_PORT_DEFAULT}"
wport="${HOMELAN_WEB_PORT:-$WEB_PORT_DEFAULT}"

# Note: the engine binds 172.28.0.1 by default (docker bridge gateway), so
# localhost probes below only catch conflicting listeners on 0.0.0.0/specific.
if port_busy "$eport"; then
    fail "port $eport is already in use on this host"
else
    ok "port $eport free"
fi
if port_busy "$wport"; then
    fail "port $wport is already in use on this host (dashboard publish port)"
else
    ok "port $wport free"
fi

# --- 5. LAN expectations ----------------------------------------------------

header "LAN context"
GW_IP=$(ip route 2>/dev/null | awk '/^default/ {print $3; exit}')
if [ -n "${GW_IP:-}" ]; then
    ok "default gateway: $GW_IP"
    if [ "${GW_IP}" = "${HOMELAN_ENGINE_BIND:-}" ]; then
        warn "engine bind equals the gateway IP — fine inside Docker (bridge gateway), double-check intent"
    fi
    case "$GW_IP" in
        192.168.*|10.*|172.16.*|172.17.*|172.18.*|172.19.*|172.2[0-9].*|172.3[01].*)
            ok "gateway is RFC1918 (expected on a home LAN)";;
        *)
            warn "gateway $GW_IP is not RFC1918 — verify topology";;
    esac
    # 53/UDP conflict check (read-only): is something local answering DNS?
    if command -v ss >/dev/null 2>&1; then
        if ss -H -lun 2>/dev/null | awk '{print $5}' | grep -Eq '[:.]53$'; then
            info "a local listener exists on UDP/53 — relevant for the later DNS phase (AdGuard Home)"
        fi
    fi
else
    warn "could not determine the default gateway (no 'ip route'?)"
fi

# --- 6. Current stack state (if running) ------------------------------------

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    header "Current stack (if any)"
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -Eq 'homelan|portwatch'; then
        docker ps --filter "name=homelan" --filter "name=portwatch" \
            --format '  {{.Names}}: {{.Status}} ({{.Ports}})' 2>/dev/null
        ok "found running Homelan/PortWatch containers"
    else
        info "no Homelan containers running"
    fi
fi

# --- Summary ----------------------------------------------------------------

printf '\n'
if [ "$FAILURES" -eq 0 ]; then
    printf '%sPASS%s — %d failure(s), %d warning(s)\n' "$C_OK" "$C_END" "$FAILURES" "$WARNINGS"
    exit 0
else
    printf '%sFAIL%s — %d failure(s), %d warning(s)\n' "$C_FAIL" "$C_END" "$FAILURES" "$WARNINGS"
    exit 1
fi