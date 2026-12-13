# syntax=docker/dockerfile:1.7
#
# Watchfire as one image: the server, the scheduler that syncs every
# minute, and its SQLite database on a volume. Give it a DATABASE_URL to
# keep its records in PostgreSQL or MySQL instead (see the README). Build it
# from the repository root, which holds the crates it shares with Certigniter:
#
#     docker build -f watchfire/Dockerfile -t certigniter-watchfire .
#
# Only Watchfire and the three crates it uses are copied in
# (Dockerfile.dockerignore), so Certigniter's own code never reaches the image.

ARG RUST_VERSION=1.100

FROM rust:${RUST_VERSION}-bookworm AS build
WORKDIR /src
# A workspace of just what Watchfire is built from.
COPY watchfire/release/workspace.toml Cargo.toml
COPY Cargo.lock ./
COPY crates/ledger crates/ledger
COPY crates/trust crates/trust
COPY crates/verification-export crates/verification-export
COPY watchfire watchfire
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release -p certigniter-watchfire \
    && cp target/release/certigniter-watchfire /usr/local/bin/certigniter-watchfire

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 watchfire \
    && useradd --system --uid 10001 --gid 10001 --home /app --shell /usr/sbin/nologin watchfire \
    && mkdir -p /data /app/storage \
    && chown watchfire:watchfire /data /app/storage
WORKDIR /app
LABEL org.opencontainers.image.title="Certigniter Watchfire" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
COPY watchfire/LICENSE-MIT watchfire/LICENSE-APACHE watchfire/SECURITY.md ./
COPY --from=build /usr/local/bin/certigniter-watchfire /usr/local/bin/certigniter-watchfire
COPY watchfire/public public
COPY watchfire/resources resources
COPY watchfire/docker/start.sh /usr/local/bin/start
ENV APP_ENV=production \
    APP_DEBUG=false \
    APP_BASE_PATH=/app \
    DB_CONNECTION=sqlite \
    DATABASE_URL="sqlite:///data/watchfire.sqlite?mode=rwc&journal_mode=wal&synchronous=normal" \
    SESSION_DRIVER=database \
    LOG_CHANNEL=stderr
USER watchfire
VOLUME ["/data"]
EXPOSE 8080
# The server answering on its port and the database opening. Syncs failing
# is not unhealthy: that is when the copy is needed.
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD ["certigniter-watchfire", "backup:health"]
ENTRYPOINT ["/usr/bin/tini", "--", "start"]
