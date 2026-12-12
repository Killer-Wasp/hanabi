FROM rust:1-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release -p hanabi-agent

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home hanabi \
    && mkdir -p /var/lib/hanabi \
    && chown -R hanabi:hanabi /var/lib/hanabi

COPY --from=builder /app/target/release/hanabi-agent /usr/local/bin/hanabi-agent

USER hanabi
WORKDIR /var/lib/hanabi

ENTRYPOINT ["/usr/local/bin/hanabi-agent"]
