# syntax=docker/dockerfile:1
# Homelan engine — Rust command API + resident watch loop.
# Multi-stage: build with cargo (alpine → musl static binary), ship the
# binary alone. The engine needs no capabilities (plain TCP/UDP sockets,
# no raw packets) and never persists anything, so the runtime is minimal.
# Pin image digests at release time (audit §9); tags below are the floor.

FROM rust:1.99-alpine AS build
WORKDIR /src
# The workspace metadata needs every member's manifest, hence all of crates/.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p homelan-engine --locked

FROM alpine:3.22
RUN addgroup -g 10001 homelan && adduser -D -u 10001 -G homelan homelan
COPY --from=build /src/target/release/homelan-engine /usr/local/bin/homelan-engine
USER 10001
# Bind/port/token arrive via the environment (compose.yaml); the binary is
# fail-closed without an explicit HOMELAN_ENGINE_BIND and a ≥16-char token.
ENTRYPOINT ["homelan-engine"]