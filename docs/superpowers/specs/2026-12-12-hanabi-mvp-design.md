# Hanabi MVP Design Specification

**Date:** 2026-12-12  
**Project:** Hanabi — Shift-Left Real-Time Threat Detection Workbench  
**Scope:** Slice 1 MVP (Parallel `rsigma` Agent + Control Plane API + PostgreSQL + Dashboard UI)

The [server](../../../crates/hanabi-server/README.md) and [agent](../../../crates/hanabi-agent/README.md) READMEs describe the current endpoints, flags, and crate-local Dockerfiles. The [roadmap](../../future-improvements-axoflow-benchmark.md#3-feature-improvements-roadmap) records backend features added after this MVP specification, and [`design/index.html`](../../../design/index.html) is the interactive dashboard prototype.

Two server-side requirements in this specification still need enforcement. Dashboard management routes lack an admin authentication layer, and agent deletion accepts existing records in any status. The specification calls for single-tenant admin access and limits deletion to offline or revoked agents.

---

## 1. Overview & Product Thesis

**Hanabi** brings real-time threat detection to the front of any organization's existing logging pipeline without replacing or disrupting it.

Instead of forcing teams to migrate off Splunk or duplicate raw telemetry into proprietary SIEM storage, Hanabi attaches a lightweight, parallel Rust agent (**`hanabi-agent`**, packaged as a minimal Docker container and static binary) directly to existing log streams (starting with AWS Kinesis for Elastic Beats/EUC telemetry, HTTP/OTLP streaming, and local file replay). `hanabi-agent` uses Timescale's open-source **`rsigma`** crates directly for auto-format detection (JSON, Syslog, CEF, logfmt, plain text), schema classification, logsource pruning, and high-speed Sigma evaluation. Matched alerts and pipeline health telemetry stream into **`hanabi-server`** (Rust `axum` + PostgreSQL), which powers the **Hanabi Dashboard** for live alert triage, deterministic noise reduction, Sigma rule management, centralized agent fleet configuration/status, and data-health-aware MITRE ATT&CK coverage.

### Slice 1 Goals
- Tap into an existing Elastic Beats → AWS Kinesis pipeline in parallel with zero blast radius on downstream S3/Splunk consumers.
- Support HTTP / OTLP streaming ingestion and local file/stdin replay so any org (or local developer) can connect in minutes via Docker.
- Run `rsigma` directly inside `hanabi-agent` with atomic zero-downtime rule hot-reloading.
- Secure agent-to-server communication with a two-tier **enrollment token → per-agent credential** flow and **Ed25519 startup cross-authentication** so unauthorized agents and rogue servers fail fast before any log ingestion begins.
- Centralize operational agent settings (`sync_interval_secs`, `heartbeat_interval_secs`, `batch_size`, `flush_interval_ms`, `buffer_cap`, `enable_correlation`) on `hanabi-server` with **global defaults** and **per-agent overrides**, fetched on startup and live-refreshed via heartbeats without restarting containers.
- Provide an immediately usable web workbench covering **Live Alerts & Triage** (clustering + analyst dispositions), **Rule Workbench** (curated starter packs, YAML editor, live `rsigma` linting & dry-run log testing), and **Pipeline Health & ATT&CK Coverage** (live agent status, enrollment, config management, sinks, and data-health-aware MITRE matrix).
- Persist all state in standard **PostgreSQL 16** (100% compatible with AWS RDS, Amazon Aurora, and local Docker Postgres).

### Explicit Non-Goals (Deferred to Later Slices)
- Multi-tenant SaaS auth/RBAC and organization isolation (Slice 1 uses single-tenant admin access for the dashboard and two-tier enrollment + per-agent credentials for agents).
- Local agent startup enrichments (such as reading local GeoIP2 `.mmdb` databases, ASN lookups, or local CIDR/IOC tables on `hanabi-agent`).
- Distributed cross-shard stateful correlation across workers (Slice 1 defaults to stateless single-event detection, with a server-managed `enable_correlation` opt-in for `rsigma-eval` per-shard in-memory correlation).
- Historical S3/Athena backtesting queries and Phase 2 ML/LLM triage models (Slice 1 captures structured analyst dispositions in PostgreSQL to build the future training dataset).

---

## 2. System Topology & Repository Layout

Hanabi uses a **Split Control Plane + Parallel Agent Container** architecture so `hanabi-agent` containers can run inside any customer VPC/ECS/Kubernetes cluster next to Kinesis/Kafka/collectors while `hanabi-server` and the dashboard run centrally or locally.

```
Existing Pipeline (untouched):
  Elastic Beats ──► Internal Endpoint ──► AWS Kinesis ──► S3 + Splunk
                                               │
                                    (parallel read-only stream)
                                               ▼
  HTTP/OTLP / Local File ───────────► [ hanabi-agent (Docker / Rust + rsigma) ]
                                         │   ▲            │
             POST /agents/enroll         │   │ GET /agents/rules (ETag)
             POST /agents/handshake      │   │ Heartbeat response (live config)
             POST /agents/alerts & hb    ▼   │            ▼
                                      [ hanabi-server (Axum) ] ──► Webhook / Splunk HEC
                                         │        │
                                         ▼        ▼
                                   PostgreSQL   web/ (React + TS + Mantine SPA)
```

### Repository Structure
```text
/
├── Cargo.toml                         # Rust workspace root
├── docker-compose.yml                 # Local PostgreSQL 16 + hanabi-server + sample hanabi-agent
├── docker/
│   ├── Dockerfile.agent               # Multi-stage minimal container image for hanabi-agent
│   └── Dockerfile.server              # Multi-stage container image for hanabi-server + built web/
├── crates/
│   ├── hanabi-common/                 # Shared wire DTOs (AlertEvent, RuleBundle, AgentConfig, Handshake, Heartbeat)
│   ├── hanabi-agent/                  # Parallel streaming detector binary (uses rsigma directly)
│   └── hanabi-server/                 # Axum REST/SSE API, sqlx PostgreSQL store, Ed25519 identity, rsigma linter/tester
├── rules/                             # Bundled starter Sigma packs (EUC/Windows/macOS Beats + CloudTrail + Linux)
├── fixtures/                          # Sample Beats/ECS, CEF, Syslog, and malformed logs for dev & tests
└── web/                               # React + TypeScript + Vite + Mantine UI dashboard
```

---

## 3. Component Design: `hanabi-agent`

`hanabi-agent` is a thin, fast static Rust binary built to run primarily inside Docker containers (minimal `distroless`/`debian-slim` image, non-root user) and remain operationally invisible to the primary logging pipeline.

### 3.1 Configuration Split: Bootstrap (Env/CLI) vs. Server-Managed

**Bootstrap & Topology Settings** (set via `HANABI_*` environment variables or CLI flags — container-friendly):
- `HANABI_SERVER_URL` / `--server-url <url>`: Base URL of `hanabi-server` (e.g., `http://hanabi-server:8080`).
- `HANABI_ENROLLMENT_TOKEN` / `--enrollment-token <secret>`: Installation/enrollment token used when no saved per-agent credential exists yet.
- `HANABI_SERVER_PUBKEY` / `--server-pubkey <base64>`: Optional pinned Ed25519 server public key to eliminate trust-on-first-use (TOFU) risk during enrollment.
- `HANABI_STATE_FILE` / `--state-file <path>`: Path to persist enrolled per-agent credentials and pinned server identity (default `/var/lib/hanabi/agent-creds.json`, permissions `0600`).
- `HANABI_AGENT_ID` / `--agent-id <string>`: Stable identifier for this agent (recommended in Docker where container hostnames rotate; defaults to `<hostname>-<source>`).
- `HANABI_SOURCE` / `--source <kinesis|http|file|stdin>`: Active ingestion mode, plus source-specific flags/env vars (`--stream`, `--region`, `--iterator-type`, `--checkpoint-file`, `--listen`, `--path`, `--follow`, `--rate`).

**Server-Managed Operational Settings (`AgentConfig`)** — fetched from `hanabi-server` on startup and live-refreshed via heartbeats (global defaults with optional per-agent overrides):
- `sync_interval_secs` (`u64`, default `15`, valid range `5–3600`): Rule poll interval.
- `heartbeat_interval_secs` (`u64`, default `15`, valid range `5–300`): Periodic health check interval.
- `batch_size` (`usize`, default `100`, valid range `1–5000`): Max alerts per HTTP ingest batch.
- `flush_interval_ms` (`u64`, default `1000`, valid range `100–60000`): Max wait before flushing a partial alert batch.
- `buffer_cap` (`usize`, default `10000`, valid range `100–500000`): Max alerts held in memory if `hanabi-server` is unreachable.
- `enable_correlation` (`bool`, default `false`): Enables `rsigma-eval` per-shard in-memory temporal correlation.

### 3.2 Enrollment & Startup Cross-Authentication

Before opening any log input source, `hanabi-agent` runs a mandatory authentication and configuration bootstrap phase:

1. **Server Identity (Ed25519):** `hanabi-server` maintains a persistent Ed25519 keypair (`server_id` + `server_pubkey`). Every enrollment and startup handshake returns a signed proof over `"{server_id}|{agent_id}|{client_nonce}|{timestamp_unix_secs}|{config_version}"` (where `timestamp_unix_secs` is an `i64` UTC Unix timestamp).
2. **First Boot / Ephemeral Container Enrollment (`POST /api/v1/agents/enroll`):**
   - Triggered when `--state-file` does not exist.
   - `hanabi-agent` generates a random 32-byte base64 `client_nonce`, authenticates with `Authorization: Bearer <enrollment_token>`, and sends `{ agent_id, source_type, binary_version, client_nonce }`.
   - `hanabi-server` validates the enrollment token (SHA-256 hash match, not expired, not revoked, `used_count < max_uses` if bounded).
   - If `agent_id` already exists and has `revoked_at IS NOT NULL`, enrollment is rejected (`403 Forbidden`) until an admin deletes the revoked record, preventing a compromised agent with a multi-use enrollment token from bypassing revocation. Otherwise, `hanabi-server` creates or re-enrolls the agent (preserving any existing `config_overrides` on container recreate), mints a fresh `hanabi_agent_<32-byte-random>` secret (stored SHA-256 hashed), signs the nonce challenge with its Ed25519 private key, and returns `{ agent_secret, server_id, server_pubkey, server_signature, timestamp_unix_secs, config_version, config }`.
   - `hanabi-agent` verifies `--server-pubkey` (if set), verifies `server_signature` and `abs(now - timestamp_unix_secs) <= 60s`, and attempts to save `{ agent_id, agent_secret, server_id, server_pubkey }` to `--state-file` (`0600`). In ephemeral or `--read-only` containers without a mounted state volume, write failure logs a clear warning and keeps credentials in memory without crashing.
3. **Subsequent Startups (`POST /api/v1/agents/handshake`):**
   - Triggered when `--state-file` already contains enrolled credentials.
   - `hanabi-agent` authenticates with `Authorization: Bearer <agent_secret>` and sends `{ agent_id, source_type, binary_version, client_nonce }`.
   - `hanabi-server` verifies `secret_hash` and `revoked_at IS NULL`, signs the challenge with Ed25519, and returns `{ server_id, timestamp_unix_secs, server_signature, config_version, config }`.
   - `hanabi-agent` verifies `server_id` and `server_signature` against its pinned `server_pubkey` and checks the `±60s` timestamp window.
4. **Fail-Fast Security Guarantee:** If enrollment fails, credentials are rejected/revoked (`401`/`403`), or the server Ed25519 signature does not verify, `hanabi-agent` logs an explicit authentication error and **exits non-zero immediately** without reading logs. Transient network errors during startup retry with bounded exponential backoff (up to 60s) before exiting non-zero so container orchestrators (Docker/ECS/K8s) can apply their restart policy.

### 3.3 Input Sources
1. **AWS Kinesis Data Streams (`--source kinesis`)**
   - Flags/Env: `--stream <name>`, `--region <aws-region>`, `--iterator-type <latest|trim-horizon>` (default `latest`), `--checkpoint-file <path>` (optional JSON shard-sequence state, mounted on a volume if checkpoint persistence is desired).
   - Discovers active shards via `aws-sdk-kinesis` and spawns one async reader task per shard (periodically refreshing shard list to detect splits/merges).
   - **Envelope Unwrapping:** Before invoking `rsigma`, inspects each Kinesis record payload: transparently gunzips if gzip magic bytes (`0x1f 0x8b`) are present, splits NDJSON into individual lines, and unpacks top-level JSON arrays (`[...]`) into individual events.
2. **HTTP / OTLP Streaming (`--source http`)**
   - Flags/Env: `--listen <addr>` (default `0.0.0.0:9090`).
   - Exposes `POST /ingest` accepting raw NDJSON, single JSON objects, CEF, or Syslog lines (with optional gzip `Content-Encoding`), `POST /v1/logs` accepting OTLP HTTP/JSON log exports, and `GET /healthz` returning `200 OK` when healthy (for container orchestrator probes).
3. **File / Stdin Replay (`--source file --path <file>` / `--source stdin`)**
   - Streams line-delimited JSON/Beats, CEF, or Syslog files with optional `--follow` (tail mode) and `--rate <eps>` throttling for demos, benchmarks, and integration tests.

### 3.4 Direct `rsigma` Evaluation, Hot-Reload & Live Config Refresh
- **Direct usage:** `hanabi-agent` uses `rsigma-runtime`'s input decoders (`EventInputDecoded` for automatic `JSON` / `Syslog` / `CEF` / `logfmt` / `Plain` detection) paired with `rsigma-eval` (`SchemaClassifier`, compiled processing pipelines including ECS/Beats field mappings, and conflict-based logsource routing).
- **Atomic Rule Hot-Reload:** The compiled engine sits behind `Arc<ArcSwap<CompiledEngine>>`. A background sync task polls `GET /api/v1/agents/rules` (authenticated with `Bearer <agent_secret>`) using `If-None-Match: "<version>"` at the active `sync_interval_secs`. On `200 OK`, it parses and compiles the new Sigma bundle on a blocking thread; on success it swaps the `ArcSwap` pointer with zero dropped events. On compile failure, it retains the last-known-good engine, records the error string, and flips its reported health to `degraded`.
- **Zero-Blast-Radius Dispatch:** Matched alerts are pushed onto a bounded channel into an async batcher that `POST`s to `/api/v1/agents/alerts` with exponential backoff (up to 30s). If the buffer reaches `buffer_cap` during a server outage, the oldest alerts are dropped and counted in `dropped_alerts` so the ingestion reader never stalls.
- **Periodic Health Check & Live Config Sync:** Lock-free atomic counters track `events_total`, `alerts_total`, `dropped_alerts`, `parse_errors`, and per-format/per-schema counts. Every `heartbeat_interval_secs`, `hanabi-agent` sends `POST /api/v1/agents/heartbeat` including `reported_status` (`healthy` or `degraded`), `uptime_secs`, `binary_version`, `config_version`, `rule_version`, metrics, and `last_error`.
  - If `hanabi-server` responds with a newer `config_version` and inline `config`, `hanabi-agent` applies updated intervals, batching/buffer parameters, and `enable_correlation` (recompiling the active rule bundle if correlation toggled) **live without restarting**.
  - If any control-plane call returns `401 Unauthorized` (agent revoked mid-flight), `hanabi-agent` stops ingestion and exits non-zero.
- **Graceful Container Shutdown (`SIGTERM` / `SIGINT`):** Stops reading new input, flushes buffered alerts within a 5-second bounded timeout (fitting comfortably inside Docker's 10-second default `docker stop` grace period), sends a final `POST /api/v1/agents/heartbeat` with `reported_status: "offline"`, and exits `0`.

---

## 4. Component Design: `hanabi-server` & PostgreSQL

`hanabi-server` is a Rust `axum` service backed by **PostgreSQL 16** via `sqlx` (migration-managed SQL) that hosts both the API and the built React SPA.

### 4.1 PostgreSQL Schema

```sql
-- 1. Singleton server identity for Ed25519 cross-authentication
CREATE TABLE server_identity (
    id                  SMALLINT PRIMARY KEY CHECK (id = 1),
    server_id           UUID NOT NULL,
    ed25519_public_key  TEXT NOT NULL,  -- base64-encoded 32-byte verifying key
    ed25519_private_key BYTEA NOT NULL, -- 32-byte signing seed (or overridden via HANABI_SERVER_SIGNING_KEY env)
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Enrollment tokens for onboarding hanabi-agent instances
CREATE TABLE enrollment_tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL,
    token_hash  TEXT NOT NULL UNIQUE, -- sha256 hex of raw hanabi_enroll_<...> token
    max_uses    INTEGER,              -- NULL = unlimited (useful for ECS/K8s/ASG container fleets)
    used_count  INTEGER NOT NULL DEFAULT 0,
    expires_at  TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 3. Singleton global default settings applied to all agents unless overridden
CREATE TABLE agent_settings_global (
    id          SMALLINT PRIMARY KEY CHECK (id = 1),
    config      JSONB NOT NULL, -- { sync_interval_secs, heartbeat_interval_secs, batch_size, flush_interval_ms, buffer_cap, enable_correlation }
    version     BIGINT NOT NULL DEFAULT 1,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 4. Enrolled agents, credentials, per-agent overrides & live health telemetry
CREATE TABLE agents (
    agent_id          TEXT PRIMARY KEY,
    secret_hash       TEXT NOT NULL, -- sha256 hex of raw hanabi_agent_<...> secret
    source_type       TEXT NOT NULL, -- kinesis | http | file | stdin
    binary_version    TEXT NOT NULL DEFAULT '',
    uptime_secs       BIGINT NOT NULL DEFAULT 0,
    reported_status   TEXT NOT NULL DEFAULT 'healthy', -- healthy | degraded | offline
    config_overrides  JSONB NOT NULL DEFAULT '{}'::jsonb, -- sparse overrides over agent_settings_global
    override_version  BIGINT NOT NULL DEFAULT 0,
    config_version    TEXT NOT NULL DEFAULT '', -- last config_version acknowledged by agent
    eps               DOUBLE PRECISION NOT NULL DEFAULT 0,
    alerts_per_min    DOUBLE PRECISION NOT NULL DEFAULT 0,
    events_total      BIGINT NOT NULL DEFAULT 0,
    alerts_total      BIGINT NOT NULL DEFAULT 0,
    dropped_alerts    BIGINT NOT NULL DEFAULT 0,
    format_counts     JSONB NOT NULL DEFAULT '{}'::jsonb,
    schema_counts     JSONB NOT NULL DEFAULT '{}'::jsonb,
    rule_version      TEXT NOT NULL DEFAULT '',
    last_error        TEXT,
    enrolled_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at        TIMESTAMPTZ,
    last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 5. Sigma rules (seeded on first boot from ./rules if table is empty)
CREATE TABLE rules (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    sigma_id           TEXT NOT NULL UNIQUE,
    title              TEXT NOT NULL,
    description        TEXT NOT NULL DEFAULT '',
    level              TEXT NOT NULL, -- informational | low | medium | high | critical
    logsource_product  TEXT,
    logsource_category TEXT,
    logsource_service  TEXT,
    mitre_tags         TEXT[] NOT NULL DEFAULT '{}',
    yaml_content       TEXT NOT NULL,
    enabled            BOOLEAN NOT NULL DEFAULT TRUE,
    pack_name          TEXT NOT NULL DEFAULT 'custom',
    version            BIGINT NOT NULL DEFAULT 1,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 6. Deterministic alert clusters (noise reduction + analyst disposition feedback loop)
CREATE TABLE alert_clusters (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cluster_key      TEXT NOT NULL UNIQUE, -- sha256(rule_id | entity_key | window_start_iso)
    rule_id          UUID NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
    rule_title       TEXT NOT NULL,
    severity         TEXT NOT NULL,
    entity_key       TEXT NOT NULL,
    window_start     TIMESTAMPTZ NOT NULL,
    hit_count        BIGINT NOT NULL DEFAULT 1,
    first_seen       TIMESTAMPTZ NOT NULL,
    last_seen        TIMESTAMPTZ NOT NULL,
    status           TEXT NOT NULL DEFAULT 'open', -- open | investigating | true_positive | false_positive | benign
    disposition_note TEXT NOT NULL DEFAULT '',
    detected_format  TEXT NOT NULL,
    detected_schema  TEXT NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_clusters_status_last_seen ON alert_clusters (status, last_seen DESC);
CREATE INDEX idx_clusters_severity_last_seen ON alert_clusters (severity, last_seen DESC);

-- 7. Individual matched alerts (time-indexed for fast range queries and future pg_partman partitioning)
CREATE TABLE alerts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cluster_id      UUID NOT NULL REFERENCES alert_clusters(id) ON DELETE CASCADE,
    agent_id        TEXT NOT NULL,
    rule_id         UUID NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
    severity        TEXT NOT NULL,
    entity_key      TEXT NOT NULL,
    detected_format TEXT NOT NULL,
    detected_schema TEXT NOT NULL,
    matched_fields  JSONB NOT NULL DEFAULT '{}'::jsonb,
    raw_event       JSONB NOT NULL, -- parsed JSON payload, or {"raw": "<line>"} for plain-text matches
    event_ts        TIMESTAMPTZ NOT NULL,
    ingested_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_alerts_cluster_ingested ON alerts (cluster_id, ingested_at DESC);
CREATE INDEX idx_alerts_ingested_at ON alerts (ingested_at DESC);

-- 8. Outbound alert forwarding sinks
CREATE TABLE sinks (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name         TEXT NOT NULL,
    sink_type    TEXT NOT NULL, -- webhook | splunk_hec
    endpoint_url TEXT NOT NULL,
    auth_header  TEXT NOT NULL DEFAULT '',
    min_severity TEXT NOT NULL DEFAULT 'medium',
    enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

### 4.2 Agent Config Resolution & Health State Machine
- **Config Resolution:** Effective `AgentConfig` merges `agent_settings_global.config` with non-null fields from `agents.config_overrides`. Setting an override key to `null` removes the override so the agent immediately inherits the global setting again. The composite `config_version` is `g{global_version}-o{override_version}` so any global or per-agent change triggers an inline config push on the agent's next heartbeat.
- **Bootstrap Dev Token:** On startup, `hanabi-server` supports an optional `HANABI_BOOTSTRAP_ENROLLMENT_TOKEN` env var (for local `docker-compose` and automated CI tests) which idempotently seeds an unlimited enrollment token if not already present.
- **Derived Agent Status:** Computed consistently in order:
  1. `revoked` — `revoked_at IS NOT NULL`
  2. `offline` — `reported_status = 'offline'` (graceful container shutdown)
  3. `stale` — `now() - last_heartbeat_at > max(60s, effective_config.heartbeat_interval_secs * 3)`
  4. `degraded` — fresh heartbeat with `reported_status = 'degraded'`
  5. `online` — fresh heartbeat with `reported_status = 'healthy'`
- **Stale Sweep Task:** A lightweight background task runs every 15s on `hanabi-server` to detect agents transitioning into `stale` and emit an SSE `agent_status` event so connected browsers reflect stale agents immediately without polling.

### 4.3 Deterministic Alert Clustering & Sink Fan-Out
On `POST /api/v1/agents/alerts`:
1. **Entity Extraction:** Extracts `entity_key` from the event payload using deterministic precedence: `host.name` → `agent.hostname` → `Computer` → `winlog.computer_name` → `user.name` → `source.ip` → `"unknown"`.
2. **15-Minute Window Bucketing:** Computes `window_start = floor(event_ts / 900s) * 900s` and `cluster_key = sha256(rule_id + "|" + entity_key + "|" + window_start)`.
3. **Upsert & Deduplication:** Runs `INSERT INTO alert_clusters ... ON CONFLICT (cluster_key) DO UPDATE SET hit_count = hit_count + 1, last_seen = GREATEST(last_seen, EXCLUDED.last_seen), updated_at = now() RETURNING id, (xmax = 0) AS is_new`, then inserts the constituent row into `alerts`.
4. **Live Broadcast & Sinks:** Broadcasts an `alert_cluster` SSE event onto an in-memory `tokio::sync::broadcast` channel for connected browsers. If `is_new = true`, enqueues an async delivery job for matching enabled `sinks` (Webhook / Splunk HEC) so external teams are notified once per cluster rather than flooded by repeated hits.

### 4.4 Native `rsigma` Rule Workbench & ATT&CK Coverage
Because `hanabi-server` is written in Rust, it imports `rsigma-parser` and `rsigma-eval` directly:
- **Linting (`POST /api/v1/rules/lint`):** Validates YAML syntax, Sigma modifiers, condition expressions, and required metadata before saving; blocks invalid YAML on `POST/PUT /api/v1/rules`.
- **Dry-Run Log Tester (`POST /api/v1/rules/test`):** Accepts `{ yaml_content?: string, rule_ids?: uuid[], sample_logs: string[] }`. Auto-detects each log's format and schema using `rsigma`, evaluates the target rule(s), and returns `{ detected_format, detected_schema, matched: bool, matched_rules: [...], matched_fields }` immediately.
- **Data-Health-Aware ATT&CK Coverage (`GET /api/v1/coverage`):** Extracts `attack.<tactic>` and `attack.t<xxxx>` tags from all `rules`, maps each rule's `logsource_product` / `logsource_category` to expected observed schemas (e.g., Windows/ECS, Linux/Syslog, CEF, CloudTrail), and cross-references against `agents.schema_counts` from active agents (derived status `online` or `degraded`). Each technique is tagged:
  - `active_healthy`: ≥1 enabled rule AND matching schema observed on a live agent.
  - `enabled_no_telemetry`: ≥1 enabled rule, but no live agent is currently reporting matching logs (surfaces silent blind spots).
  - `disabled_only`: Rules exist in the library, none enabled.

### 4.5 REST & SSE API Surface
- **Agent Control Plane:**
  - `POST /api/v1/agents/enroll` *(Enrollment Token)* — Enrolls/re-enrolls agent, issues per-agent credential, returns Ed25519 server proof + initial effective `AgentConfig`.
  - `POST /api/v1/agents/handshake` *(Per-Agent Bearer)* — Startup cross-auth challenge-response; returns Ed25519 signature + effective `AgentConfig`.
  - `GET /api/v1/agents/rules` *(Per-Agent Bearer)* — Returns active enabled Sigma rules (`[{ id, sigma_id, yaml_content, version }]`) + `ETag` (`sha256` of sorted `(id, version)`). `hanabi-agent` maps `rsigma` matches back to `rules.id` via `sigma_id` (falling back to rule title) when emitting `AlertEvent`. Returns `304 Not Modified` when unchanged.
  - `POST /api/v1/agents/alerts` *(Per-Agent Bearer)* — Batched alert ingest.
  - `POST /api/v1/agents/heartbeat` *(Per-Agent Bearer)* — Reports agent health (`healthy` / `degraded` / `offline`), version, uptime, and telemetry; returns `{ server_time, config_version, config? }` with inline `config` whenever settings changed.
- **Dashboard & Management Endpoints:**
  - `GET /api/v1/server/identity` — Returns `server_id` and `server_pubkey` for copyable container install commands.
  - `GET /api/v1/enrollment-tokens`, `POST /api/v1/enrollment-tokens`, `DELETE /api/v1/enrollment-tokens/:id` — Create (returns raw token once), list, and revoke enrollment tokens.
  - `GET /api/v1/agents/settings`, `PUT /api/v1/agents/settings` — Read/update global default `AgentConfig` applied to all agents.
  - `GET /api/v1/agents` — List agents with derived status (`online` / `degraded` / `stale` / `offline` / `revoked`), telemetry, `effective_config`, `config_overrides`, `config_version`, `binary_version`, `uptime_secs`, `enrolled_at`, and `revoked_at`.
  - `PATCH /api/v1/agents/:agent_id/config` — Set or clear (`null`) individual per-agent setting overrides (validated against allowed ranges).
  - `POST /api/v1/agents/:agent_id/revoke` — Immediately revokes an agent's credential and emits an `agent_status` SSE event.
  - `DELETE /api/v1/agents/:agent_id` — Deletes an offline/revoked agent record (also permitting future re-enrollment of that `agent_id`).
  - `GET /api/v1/clusters` — Paginated list filterable by `status`, `severity`, `rule_id`, `q` (entity/title search).
  - `GET /api/v1/clusters/:id` — Cluster metadata + recent constituent `alerts` with full `matched_fields` and `raw_event`.
  - `PATCH /api/v1/clusters/:id/disposition` — Updates `status` and `disposition_note`.
  - `GET /api/v1/stream/events` — Typed Server-Sent Events (SSE) stream pushing both `alert_cluster` upserts and `agent_status` transitions in real time to connected browsers.
  - `GET /api/v1/rules`, `POST /api/v1/rules`, `PUT /api/v1/rules/:id`, `DELETE /api/v1/rules/:id` — Rule CRUD (toggling `enabled` or editing YAML bumps `version`, triggering `hanabi-agent` hot-reload).
  - `POST /api/v1/rules/lint`, `POST /api/v1/rules/test` — Live validation and dry-run evaluation.
  - `GET /api/v1/coverage` — Data-health-aware MITRE ATT&CK matrix payload.
  - `GET /api/v1/sinks`, `POST /api/v1/sinks`, `PUT /api/v1/sinks/:id`, `DELETE /api/v1/sinks/:id`, `POST /api/v1/sinks/:id/test` — Outbound sink management and connectivity test.

---

## 5. Component Design: Dashboard UI (`web/`)

Built with **React + TypeScript + Vite + Mantine UI**, compiled into static assets served by `hanabi-server` in production (with Vite dev server proxying `/api` in development).

### Global Navigation Shell
- **Persistent Agent Health Status Pill:** Displayed in the top bar across every view (e.g., `3/3 Agents Online` green, or `2/3 Online · 1 Degraded/Stale` amber/red), updated live via the `agent_status` SSE stream. Clicking navigates directly to Pipeline Health.

### Three Focused Views
1. **Live Alerts & Triage**
   - Real-time table updated via SSE (`EventSource('/api/v1/stream/events')` listening for `alert_cluster` events) displaying severity badge, rule title, entity, hit count badge, detected format/schema pills, last seen timestamp, and triage status.
   - Filter bar (severity, status, search) + quick stat cards (Open Critical/High, Total Clusters 24h, Noise Reduction Ratio `alerts / clusters`).
   - Slide-over **Cluster Inspector Drawer**: displays matched fields highlighted against the raw JSON/CEF/Syslog event, timeline of constituent hits, and one-click disposition actions (`True Positive`, `False Positive`, `Benign`, `Investigating`) with analyst notes.
2. **Rule Workbench**
   - Searchable table of bundled & custom Sigma rules grouped by pack/logsource with inline **Enable/Disable** switches (immediately propagates to `hanabi-agent`).
   - Split-pane **YAML Editor & Live Linter** calling `/api/v1/rules/lint` on debounced edits and highlighting errors before save.
   - **Live Dry-Run Log Tester** drawer/panel: paste raw Elastic Beats JSON, CEF, or Syslog lines (or load a fixture) → displays detected format, detected schema, and exact rule match output.
3. **Pipeline Health & ATT&CK Coverage**
   - **Agent Fleet Toolbar:**
     - **Global Agent Settings Drawer:** View and update the shared `AgentConfig` defaults applied to all agents (with range validation).
     - **Enroll Agent Modal:** Create/manage/revoke enrollment tokens (expiry + max-uses) and copy a ready-to-run **`docker run`** (and `docker-compose` / CLI) snippet pre-populated with `HANABI_SERVER_URL`, `HANABI_ENROLLMENT_TOKEN`, and `HANABI_SERVER_PUBKEY`.
   - **Connected Agents Grid:** Live-updated cards per `hanabi-agent` showing derived status badge (`online` / `degraded` / `stale` / `offline` / `revoked`), source type (`kinesis` / `http` / `file`), binary version & uptime, live EPS, synced rule & config versions, an *"Overridden"* pill when per-agent overrides exist, format/schema distribution bars, dropped-alert warnings, any `last_error`, an **Override Settings** drawer (toggle each setting between *Inherit Global* and a custom value), and a **Revoke Agent** action.
   - **Outbound Sinks Panel:** Add/toggle/test Webhook (Slack/generic) and Splunk HEC destinations.
   - **Data-Health-Aware MITRE ATT&CK Matrix:** Tactic columns with technique cells color-coded as *Active & Healthy* (green), *Rule Enabled — No Telemetry* (amber warning), or *Disabled/Uncovered* (neutral), clicking any technique filters matching rules.

---

## 6. Error Handling & Operational Safeguards

| Failure Mode | System Behavior |
| :--- | :--- |
| **Invalid/expired enrollment token or rogue server on startup** | `hanabi-agent` fails Ed25519 signature check or receives `401`/`403` and exits non-zero immediately before reading any logs. |
| **Revoked agent credential (at startup or mid-flight)** | `hanabi-server` rejects all `/api/v1/agents/*` calls with `401 Unauthorized` (and blocks re-enrollment of revoked `agent_id` with `403`); running `hanabi-agent` stops ingestion and exits non-zero. |
| **Ephemeral or read-only Docker container filesystem** | `hanabi-agent` enrolls via `HANABI_ENROLLMENT_TOKEN`, logs a warning if `--state-file` is not writable, keeps credentials in memory, and preserves any server-side `config_overrides` when re-enrolling with the same `HANABI_AGENT_ID`. |
| **Invalid Sigma YAML submitted in UI** | Rejected by `rsigma-parser` in `hanabi-server` (`422 Unprocessable Entity`) with line/message diagnostics before writing to DB. |
| **Rule compile error during agent hot-reload** | `hanabi-agent` keeps its previous `ArcSwap` engine active, never interrupts log evaluation, flips `reported_status` to `degraded`, and reports `last_error` in its heartbeat so the dashboard flags it. |
| **Poison / malformed log line in Kinesis or HTTP** | Caught per-record; `rsigma` falls back to plain-text evaluation or skips unparseable binary payloads while incrementing `parse_errors` — never panics the worker. |
| **`hanabi-server` temporarily unreachable** | `hanabi-agent` buffers alerts up to `buffer_cap` and retries with exponential backoff; past capacity it drops oldest alerts, increments `dropped_alerts`, and reports `degraded` on reconnect so Kinesis/HTTP readers never stall. |
| **Slow or failing Webhook / Splunk HEC sink** | Dispatched on a separate async worker pool with bounded queue and retries; never blocks `/api/v1/agents/alerts` ingestion or SSE streaming. |
| **Dead or disconnected `hanabi-agent`** | Background sweep marks agent `stale` after `max(60s, heartbeat_interval_secs * 3)` without a heartbeat, pushes a live `agent_status` SSE update, and flips affected ATT&CK techniques from *Active & Healthy* to *Enabled — No Telemetry*. Graceful `SIGTERM` (`docker stop`) flushes within 5s and marks the agent `offline`. |

---

## 7. Testing & Verification Strategy

1. **Rust Unit Tests (`cargo test`):**
   - `hanabi-common` / auth: Ed25519 challenge-response signing & verification, tampered signature rejection, clock-skew (`>60s`) rejection, global + per-agent `AgentConfig` override merge and range validation.
   - `hanabi-agent`: gzip/NDJSON/JSON-array Kinesis envelope unwrapping, OTLP JSON log extraction, bounded alert buffer drop behavior, atomic hot-reload fallback on invalid rule bundle, live config update application, read-only state-file fallback.
   - `hanabi-server`: enrollment token expiry/max-uses/revocation enforcement, revoked `agent_id` re-enrollment block, derived status & dynamic stale threshold (`max(60s, heartbeat_interval_secs * 3)`), entity extraction precedence, 15-minute deterministic cluster key generation, `rsigma` lint error formatting, ATT&CK tag parsing and data-health coverage classification.
2. **End-to-End Integration Tests (PostgreSQL + `hanabi-server` + `hanabi-agent`):**
   - Spin up `hanabi-server` against a test Postgres database seeded with starter Sigma packs and a bootstrap enrollment token.
   - Verify agent lifecycle: (a) first-boot enrollment persists creds and verifies Ed25519 signature, (b) restart uses `POST /api/v1/agents/handshake` with saved creds, (c) updating global settings pushes new `AgentConfig` live on the next heartbeat, (d) setting a per-agent override takes precedence and clearing (`null`) reverts to global, (e) revoking an agent causes `401` and clean non-zero agent exit, and (f) graceful `SIGTERM` marks the agent `offline` and emits an `agent_status` SSE event.
   - Run `hanabi-agent --source file` and `hanabi-agent --source http` against realistic fixtures in `fixtures/` (Elastic Beats/ECS Windows process creation, CEF firewall logs, Linux Syslog auth logs, and malformed lines) and verify alert clustering, ETag rule hot-reload, disposition persistence, and `/api/v1/coverage` health status.
3. **Frontend & Container Verification (`web/` + Docker):**
   - TypeScript typecheck (`tsc --noEmit`), production Vite build (`npm run build`), Vitest unit tests for API hooks/SSE handlers/config override forms, and live end-to-end UI check (global header status pill, Enroll Agent modal, global & per-agent settings drawers, live alerts) against Docker Compose (`postgres` + `hanabi-server` + `hanabi-agent`).
