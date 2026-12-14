# syntax=docker/dockerfile:1
# Homelan engine — Rust command API + resident watch loop.
# Multi-stage: build with cargo (alpine → musl static binary), ship the
# binary alone. The engine needs exactly one capability (NET_RAW, added in
# compose.yaml per audit §10) for the Phase 4 capture module; everything else
# stays dropped. It never persists anything, so the runtime is minimal.
# Pin image digests at release time (audit §9); tags below are the floor.

FROM rust:1.99-alpine AS build
WORKDIR /src
# The workspace metadata needs every member's manifest, hence all of crates/.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p homelan-engine --locked

FROM alpine:3.22
COPY --from=build /src/target/release/homelan-engine /usr/local/bin/homelan-engine
# The engine runs as uid 0 INSIDE its container, with every capability
# dropped except NET_RAW (compose.yaml). This is deliberate, not an
# oversight: Docker/runc grants cap_add capabilities as effective/permitted
# only to the root container user — for a non-root user they stay in the
# bounding set and the kernel refuses the process (verified on this host,
# Docker 29.10.2: uid 10001 + cap_add NET_RAW → CapEff 0x0 with CapBnd
# 0x2000, AF_PACKET open → EPERM; bridge and host networking behave
# identically). The exec-time routes for a non-root process are file
# capabilities — which no-new-privileges:true deliberately blocks — and
# ambient capabilities, which Docker/compose does not expose. Root inside
# the container is therefore the minimal working model: its effective set
# is exactly {NET_RAW}, its mount namespace is read-only with no host
# mounts, no host PID view, no socket. Full security analysis:
# HOMELAN_BUILD_VERIFICATION_REPORT.md section H (audit §10 deviation).
USER 0
# Bind/port/token arrive via the environment (compose.yaml); the binary is
# fail-closed without an explicit HOMELAN_ENGINE_BIND and a ≥16-char token.
ENTRYPOINT ["homelan-engine"]