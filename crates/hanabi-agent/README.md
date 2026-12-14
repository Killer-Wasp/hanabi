# hanabi-agent

Parallel streaming Sigma log detection agent (`rsigma`) that enrolls with `hanabi-server`, verifies server identity via Ed25519 handshakes, hot-reloads rule bundles atomically (`ArcSwap`), buffers and batches alerts (`AlertBuffer`), and reports heartbeats and telemetry metrics.

## Layout

```text
crates/hanabi-agent/
├── Cargo.toml
├── Dockerfile
├── README.md
├── src/
│   ├── main.rs            # CLI entrypoint and signal handling
│   ├── lib.rs             # run_agent, run_agent_with_ready, AgentExitReason, AgentError
│   ├── auth.rs            # Enrollment, Ed25519 handshake, 0600 credential persistence
│   ├── cli.rs             # AgentCli and SourceArg / IteratorTypeArg (clap + env vars)
│   ├── control.rs         # Rule sync loop (ETag) and periodic/final heartbeat loop
│   ├── dispatch.rs        # AlertBuffer and batched alert dispatcher
│   ├── engine.rs          # CompiledEngine and atomic EngineHandle (ArcSwap + dynamic pipelines + filters)
│   ├── metrics.rs         # Atomic counters, per-schema EPS/parse errors/fields, source discovery, and sample tap
│   └── sources/
│       ├── mod.rs
│       ├── envelope.rs    # NDJSON / JSON array / gzip payload unwrapping
│       ├── file.rs        # File and stdin log readers with optional tailing and rate limit
│       ├── http.rs        # Axum HTTP/OTLP ingest server
│       ├── kinesis.rs     # AWS Kinesis Data Stream consumer with shard checkpointing
│       └── otlp.rs        # OTLP JSON log record extraction
└── tests/
    ├── auth.rs
    ├── dispatch.rs
    ├── engine.rs
    ├── metrics.rs
    ├── sources_envelope.rs
    ├── sources_kinesis.rs
    └── sources_otlp.rs
```

## Input Sources

- `http`: Axum ingest server exposing:
  - `GET /healthz`: Returns `200 OK` when healthy or `503 Service Unavailable` when degraded.
  - `POST /ingest`: Accepts NDJSON or JSON arrays (with optional gzip via `Content-Encoding: gzip` or gzip magic bytes).
  - `POST /v1/logs`: Accepts OTLP JSON log payloads (with optional gzip).
- `file`: Reads a log file once or tails continuously (`--follow`), with optional `--rate` throttling.
- `stdin`: Reads log lines from standard input with optional `--rate` throttling.
- `kinesis`: Consumes records from an AWS Kinesis Data Stream with shard sequence checkpointing (`--checkpoint-file`).

## Configuration

Configured via CLI flags or environment variables in `AgentCli`:

| CLI Flag | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--server-url` | `HANABI_SERVER_URL` | Required | Base URL of `hanabi-server` |
| `--enrollment-token` | `HANABI_ENROLLMENT_TOKEN` | None | Enrollment token used when no saved credentials exist |
| `--server-pubkey` | `HANABI_SERVER_PUBKEY` | None | Optional pinned server Ed25519 public key |
| `--state-file` | `HANABI_STATE_FILE` | `/var/lib/hanabi/agent-creds.json` | Path for persisted agent credentials (written `0600` on Unix) |
| `--agent-id` | `HANABI_AGENT_ID` | `<hostname>-<source>` | Explicit agent identifier override |
| `--source` | `HANABI_SOURCE` | `http` | Input source (`http`, `file`, `stdin`, `kinesis`) |
| `--listen` | `HANABI_LISTEN` | `0.0.0.0:9090` | HTTP bind address when `--source http` |
| `--path` | `HANABI_FILE_PATH` | None | Input file path when `--source file` |
| `--follow` | `HANABI_FILE_FOLLOW` | `false` | Tail file continuously when `--source file` |
| `--rate` | `HANABI_RATE` | None | Optional line rate limit for `file`/`stdin` sources |
| `--stream` | `HANABI_KINESIS_STREAM` | None | Kinesis stream name (required when `--source kinesis`) |
| `--region` | `AWS_REGION` | None | Optional AWS region override for `kinesis` |
| `--iterator-type` | `HANABI_ITERATOR_TYPE` | `latest` | Kinesis shard iterator (`latest` or `trim-horizon`) |
| `--checkpoint-file` | `HANABI_CHECKPOINT_FILE` | None | Optional shard checkpoint JSON file for `kinesis` |

## Running & Docker

Run locally against a running `hanabi-server`:

```sh
cargo run -p hanabi-agent -- --server-url http://127.0.0.1:8080 --enrollment-token <token>
```

Build the container image from the **workspace root** (the Dockerfile copies workspace `Cargo.toml`, `Cargo.lock`, and `crates/`):

```sh
docker build -f crates/hanabi-agent/Dockerfile -t hanabi-agent .
```

The container runs as the non-root `hanabi` user with `/var/lib/hanabi` as its working/state directory. The root `docker-compose.yml` references `crates/hanabi-agent/Dockerfile` under `services.hanabi-agent`.

## Testing

All tests live under `crates/hanabi-agent/tests/`:
- `auth.rs`: Credential persistence (`0600` permissions) and tolerance of unwritable paths
- `dispatch.rs`: `AlertBuffer` capacity eviction and batch popping
- `engine.rs`: Atomic rule bundle hot-reload, invalid bundle rollback, correlation toggling, Sigma filter suppression, and custom pipeline routing
- `metrics.rs`: Per-schema parse error / field / source discovery tracking and bounded live sample tap buffer
- `sources_envelope.rs`: NDJSON, JSON array, and gzip payload unwrapping
- `sources_kinesis.rs`: Shard checkpoint load/save round-trip
- `sources_otlp.rs`: OTLP JSON log extraction and bundled Sigma rule matching

```sh
cargo test -p hanabi-agent
```
