FROM node:22-alpine AS web-builder
WORKDIR /web
RUN corepack enable pnpm
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm run build

FROM rust:1-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release -p hanabi-server

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home hanabi \
    && mkdir -p /app/rules

COPY --from=builder /app/target/release/hanabi-server /usr/local/bin/hanabi-server
COPY --from=web-builder /web/dist /app/web
COPY rules /app/rules

RUN chown -R hanabi:hanabi /app

USER hanabi
WORKDIR /app
ENV HANABI_WEB_DIST_DIR=/app/web

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/hanabi-server"]
