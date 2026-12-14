# Hanabi MVP Backend Implementation Plan

> **For agentic workers:** Follow TDD (red -> green -> refactor) and commit frequently. Web UI (`web/`) is explicitly omitted in this phase.

**Goal:** Implement the Slice 1 backend of Hanabi: `hanabi-common`, `hanabi-server` (Axum + PostgreSQL 16 + native `rsigma`), `hanabi-agent` (Kinesis + HTTP/OTLP + File/Stdin + `rsigma`), bundled Sigma rule packs, test fixtures, and Docker packaging.

**Architecture:** Split Control Plane (`hanabi-server`) + Parallel Agent Container (`hanabi-agent`) sharing wire DTOs, Ed25519/SHA-256 auth primitives, config merge/validation, and `rsigma` decoding/routing in `hanabi-common`.

**Tech Stack:** Rust 2024, `rsigma-parser`/`rsigma-eval`/`rsigma-runtime` 0.30.0, `axum` 0.8, `sqlx` 0.8 (PostgreSQL 16), `ed25519-dalek` 2, `arc-swap` 1.9, `aws-sdk-kinesis` 1.

---

## Steps
1. Workspace scaffolding (`Cargo.toml`, `.gitignore`, `crates/hanabi-{common,server,agent}`).
2. `hanabi-common` (TDD): `config.rs`, `crypto.rs`, `dto.rs`, `decode.rs`.
3. Bundled `rules/` and `fixtures/` + parse/lint/match tests.
4. `hanabi-server` (TDD): `migrations/0001_initial_schema.sql`, `config.rs`, `error.rs`, `auth.rs`, `db/`, `sigma_service.rs`, `sinks_worker.rs`, `stale_sweep.rs`, `routes/`.
5. `hanabi-agent` (TDD): `cli.rs`, `auth.rs`, `metrics.rs`, `engine.rs`, `dispatch.rs`, `control.rs`, `sources/`.
6. E2E integration tests (`crates/hanabi-server/tests/e2e.rs`) against `postgres:16`.
7. `docker/Dockerfile.agent`, `docker/Dockerfile.server`, `docker-compose.yml`, and final `cargo clippy` + `cargo test` verification.
