# syntax=docker/dockerfile:1.7
#
# Umbra server images, built from the repository root:
#
#   docker build --target relay -t umbra-relay .   the relay (HTTP/WebSocket, TURN, media forwarder)
#   docker build --target web   -t umbra-web   .   the web edition behind Caddy, which also proxies /v1 to the relay
#
# docker-compose.yml builds and runs both; docs/DEPLOY_COOLIFY.md covers
# deploying them with Coolify.

# The relay links against glibc, so it builds on the same Debian release it
# runs on. The engine is WebAssembly and needs a recent clang for SQLite's
# wasm shim (Debian 12's clang 14 is too old), so it builds on Debian 13.
ARG RUST_IMAGE=rust:1-bookworm
ARG RUST_WASM_IMAGE=rust:1-trixie

# ---------------------------------------------------------------- relay build
FROM ${RUST_IMAGE} AS relay-build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/target,id=umbra-relay-target \
    CARGO_TARGET_DIR=/target cargo build --release --locked -p umbra-relay \
 && cp /target/release/umbra-relay /usr/local/bin/umbra-relay

# ----------------------------------------------------------------- wasm build
# The engine (crates/umbra-web) as WebAssembly. SQLite is C, so clang; wasm-opt
# (binaryen) shrinks it; wasm-bindgen-cli must match the crate in Cargo.lock.
FROM ${RUST_WASM_IMAGE} AS wasm-tools
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang binaryen \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add wasm32-unknown-unknown
RUN --mount=type=bind,source=Cargo.lock,target=/tmp/Cargo.lock \
    --mount=type=cache,target=/usr/local/cargo/registry \
    v=$(tr -d '\r' < /tmp/Cargo.lock | grep -A1 '^name = "wasm-bindgen"$' | sed -n 's/^version = "\(.*\)"/\1/p') \
 && cargo install wasm-bindgen-cli --version "$v" --locked

FROM wasm-tools AS wasm-build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/target,id=umbra-wasm-target \
    CARGO_TARGET_DIR=/target cargo build --release --locked -p umbra-web --target wasm32-unknown-unknown \
 && mkdir -p /out \
 && wasm-bindgen --target web --out-dir /out --out-name umbra_web /target/wasm32-unknown-unknown/release/umbra_web.wasm \
 && wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
      --enable-mutable-globals --enable-reference-types --enable-multivalue \
      /out/umbra_web_bg.wasm -o /out/umbra_web_bg.wasm \
 && sed -i '1i // @ts-nocheck' /out/umbra_web.js

# ---------------------------------------------------------------- voice build
# Voice isolation (apps/desktop/voice) as WebAssembly, plus its model, built by
# the app's own script, which needs Node.
FROM wasm-tools AS voice-build
RUN apt-get update \
 && apt-get install -y --no-install-recommends nodejs \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src/apps/desktop
COPY apps/desktop/voice/ voice/
COPY apps/desktop/scripts/build-voice.mjs scripts/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/apps/desktop/voice/target,id=umbra-voice-target \
    node scripts/build-voice.mjs --force

# ------------------------------------------------------------------ web build
FROM node:22-bookworm-slim AS web-build
WORKDIR /src/apps/desktop
COPY apps/desktop/package.json apps/desktop/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY apps/desktop/ ./
COPY --from=wasm-build /out/ src/lib/wasm/
COPY --from=voice-build /src/apps/desktop/static/voice/ static/voice/
RUN npx vite build --mode web

# ---------------------------------------------------------------------- relay
FROM debian:bookworm-slim AS relay
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data umbra \
 && mkdir -p /data && chown umbra /data
COPY --from=relay-build /usr/local/bin/umbra-relay /usr/local/bin/umbra-relay
COPY LICENSE.md THIRD_PARTY_NOTICES.md /usr/share/doc/umbra/
USER umbra
VOLUME /data
ENV UMBRA_RELAY_LISTEN=0.0.0.0:7700 \
    UMBRA_RELAY_DB=/data/relay.db
# HTTP/WebSocket; TURN/STUN (UDP); media forwarder (UDP). TURN also relays
# from a UDP port range (UMBRA_RELAY_TURN_MIN_PORT..MAX_PORT).
EXPOSE 7700 3478/udp 7701/udp
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD curl -fsS http://127.0.0.1:7700/v1/info >/dev/null || exit 1
ENTRYPOINT ["umbra-relay"]

# ------------------------------------------------------------------------ web
FROM caddy:2-alpine AS web
COPY deploy/Caddyfile /etc/caddy/Caddyfile
COPY --from=web-build /src/apps/desktop/build-web/ /srv/
# Served next to the app, and kept where image tooling looks for them.
COPY LICENSE.md THIRD_PARTY_NOTICES.md /srv/
COPY LICENSE.md THIRD_PARTY_NOTICES.md /usr/share/doc/umbra/
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1
