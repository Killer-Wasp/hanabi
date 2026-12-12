# Hanabi MVP Design Specification

**Date:** 2026-12-12  
**Project:** Hanabi — Shift-Left Real-Time Threat Detection Workbench  
**Scope:** Slice 1 MVP (Parallel `rsigma` Tap + Control Plane API + PostgreSQL + Dashboard UI)

---

## 1. Overview & Product Thesis

**Hanabi** brings real-time threat detection to the front of any organization's existing logging pipeline without replacing or disrupting it.

Instead of forcing teams to migrate off Splunk or duplicate raw telemetry into proprietary SIEM storage, Hanabi attaches a lightweight, parallel Rust tap (`hanabi-tap`) directly to existing log streams (starting with AWS Kinesis for Elastic Beats/EUC telemetry, HTTP/OTLP streaming, and local file replay). `hanabi-tap` uses Timescale's open-source **`rsigma`** crates directly for auto-format detection (JSON, Syslog, CEF, logfmt, plain text), schema classification, logsource pruning, and high-speed Sigma evaluation. Matched alerts and pipeline health telemetry stream into **`hanabi-server`** (Rust `axum` + PostgreSQL), which powers the **Hanabi Dashboard** for live alert triage, deterministic noise reduction, Sigma rule management, and data-health-aware MITRE ATT&CK coverage.

### Slice 1 Goals
- Tap into an existing Elastic Beats → AWS Kinesis pipeline in parallel with zero blast radius on downstream S3/Splunk consumers.
- Support HTTP / OTLP streaming ingestion and local file/stdin replay so any org (or local developer) can connect in minutes.
- Run `rsigma` directly inside `hanabi-tap` with atomic zero-downtime rule hot-reloading.
- Provide an immediately usable web workbench covering **Live Alerts & Triage** (clustering + analyst dispositions), **Rule Workbench** (curated starter packs, YAML editor, live `rsigma` linting & dry-run log testing), and **Pipeline Health & ATT&CK Coverage**.
- Persist all state in standard **PostgreSQL 16** (100% compatible with AWS RDS, Amazon Aurora, and local Docker Postgres).

### Explicit Non-Goals (Deferred to Later Slices)
- Multi-tenant SaaS auth/RBAC and organization isolation (Slice 1 uses single-tenant bearer API key for tap auth).
- Distributed cross-shard stateful correlation across workers (Slice 1 defaults to stateless single-event detection, with an optional opt-in flag for `rsigma-eval` per-shard in-memory correlation).
- Historical S3/Athena backtesting queries and Phase 2 ML/LLM triage models (Slice 1 captures structured analyst dispositions in PostgreSQL to build the future training dataset).

---

## 2. System Topology & Repository Layout

Hanabi uses a **Split Control Plane + Parallel Tap Worker** architecture so `hanabi-tap` can run inside any customer VPC next to Kinesis/Kafka/collectors while `hanabi-server` and the dashboard run centrally or locally.

```
Existing Pipeline (untouched):
  Elastic Beats ──► Internal Endpoint ──► AWS Kinesis ──► S3 + Splunk
                                               │
                                    (parallel read-only tap)
                                               ▼
  HTTP/OTLP / Local File ───────────► [ hanabi-tap (Rust + rsigma) ]
                                         │   ▲            │
                       POST /taps/alerts │   │ GET /taps/rules (ETag)
                       POST /taps/hb     ▼   │            ▼
                                      [ hanabi-server (Axum) ] ──► Webhook / Splunk HEC
                                         │        │
                                         ▼        ▼
                                   PostgreSQL   web/ (React + TS + Mantine SPA)
```

### Repository Structure
```text
/
├── Cargo.toml                         # Rust workspace root
├── docker-compose.yml                 # Local PostgreSQL 16 service for development
├── crates/
│   ├── hanabi-common/                 # Shared wire DTOs (AlertEvent, RuleBundle, TapHeartbeat)
│   ├── hanabi-tap/                    # Parallel streaming detector binary (uses rsigma directly)
│   └── hanabi-server/                 # Axum REST/SSE API, sqlx PostgreSQL store, rsigma linter/tester
├── rules/                             # Bundled starter Sigma packs (EUC/Windows/macOS Beats + CloudTrail + Linux)
├── fixtures/                          # Sample Beats/ECS, CEF, Syslog, and malformed logs for dev & tests
└── web/                               # React + TypeScript + Vite + Mantine UI dashboard
```

---

## 3. Component Design: `hanabi-tap`

`hanabi-tap` is a single static Rust binary designed to be thin (~400–600 lines), fast, and operationally invisible to the primary logging pipeline.

### 3.1 Configuration & CLI Interface
Configured via CLI flags or `HANABI_*` environment variables:
- `--server-url <url>`: Base URL of `hanabi-server` (e.g., `http://localhost:8080`).
- `--api-key <secret>`: Bearer token authenticating with `/api/v1/taps/*`.
- `--tap-id <string>`: Unique identifier for this worker (defaults to hostname + source name).
- `--source <kinesis|http|file|stdin>`: Active ingestion mode.
- `--sync-interval-secs <u64>`: Rule poll interval (default `15`).
- `--heartbeat-interval-secs <u64>`: Health telemetry interval (default `15`).
- `--batch-size <usize>`: Max alerts per HTTP ingest batch (default `100`).
- `--flush-interval-ms <u64>`: Max wait before flushing partial alert batch (default `1000`).
- `--buffer-cap <usize>`: Max alerts held in memory if `hanabi-server` is unreachable (default `10000`).
- `--enable-correlation`: Optional opt-in flag enabling `rsigma-eval` per-shard in-memory temporal correlation (default `false`, stateless single-event evaluation).

### 3.2 Input Sources
1. **AWS Kinesis Data Streams (`--source kinesis`)**
   - Flags: `--stream <name>`, `--region <aws-region>`, `--iterator-type <latest|trim-horizon>` (default `latest`), `--checkpoint-file <path>` (optional local JSON shard-sequence state).
   - Discovers active shards via `aws-sdk-kinesis` and spawns one async reader task per shard (periodically refreshing shard list to detect splits/merges).
   - **Envelope Unwrapping:** Before invoking `rsigma`, inspects each Kinesis record payload: transparently gunzips if gzip magic bytes (`0x1f 0x8b`) are present, splits NDJSON into individual lines, and unpacks top-level JSON arrays (`[...]`) into individual events.
2. **HTTP / OTLP Streaming (`--source http`)**
   - Flags: `--listen <addr>` (default `0.0.0.0:9090`).
   - Exposes `POST /ingest` accepting raw NDJSON, single JSON objects, CEF, or Syslog lines (with optional gzip `Content-Encoding`) and `POST /v1/logs` accepting OTLP HTTP/JSON log exports (matching `rsigma`'s streaming support for Fluent Bit, Vector, OTel Collector, Cribl, and Beats HTTP outputs).
3. **File / Stdin Replay (`--source file --path <file>` / `--source stdin`)**
   - Streams line-delimited JSON/Beats, CEF, or Syslog files with optional `--follow` (tail mode) and `--rate <eps>` throttling for demos, benchmarks, and integration tests.

### 3.3 Direct `rsigma` Evaluation & Hot-Reload
- **Direct usage:** `hanabi-tap` uses `rsigma-runtime`'s input decoders (`EventInputDecoded` for automatic `JSON` / `Syslog` / `CEF` / `logfmt` / `Plain` detection) paired with `rsigma-eval` (`SchemaClassifier`, compiled processing pipelines including ECS/Beats field mappings, and conflict-based logsource routing).
- **Atomic Hot-Reload:** The compiled engine sits behind `Arc<ArcSwap<CompiledEngine>>`. A background sync task polls `GET /api/v1/taps/rules` with `If-None-Match: "<version>"`. On `200 OK`, it parses and compiles the new Sigma bundle on a blocking thread; on success it swaps the `ArcSwap` pointer with zero dropped events. On compile failure, it retains the last-known-good engine and records the error string for its next heartbeat.
- **Zero-Blast-Radius Dispatch:** Matched alerts are pushed onto a bounded `tokio::sync::mpsc` channel into an async batcher that `POST`s to `/api/v1/taps/alerts` with exponential backoff (up to 30s). If the buffer reaches `--buffer-cap` during a server outage, the oldest alerts are dropped and counted in `dropped_alerts` so the ingestion reader never stalls.
- **Lock-Free Telemetry:** Atomic counters track `events_total`, `alerts_total`, `dropped_alerts`, `parse_errors`, and per-format/per-schema counts (`json`, `syslog`, `cef`, `logfmt`, `plain`; `ecs`, `sysmon`, `cloudtrail`, etc.), flushed every 15s to `POST /api/v1/taps/heartbeat`.

---

## 4. Component Design: `hanabi-server` & PostgreSQL

`hanabi-server` is a Rust `axum` service backed by **PostgreSQL 16** via `sqlx` (compile-time/migration-managed SQL) that hosts both the API and the built React SPA.

### 4.1 PostgreSQL Schema

```sql
-- 1. Sigma rules (seeded on first boot from ./rules if table is empty)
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

-- 2. Deterministic alert clusters (noise reduction + analyst disposition feedback loop)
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

-- 3. Individual matched alerts (time-indexed for fast range queries and future pg_partman partitioning)
CREATE TABLE alerts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cluster_id      UUID NOT NULL REFERENCES alert_clusters(id) ON DELETE CASCADE,
    tap_id          TEXT NOT NULL,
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

-- 4. Connected tap workers (upserted on heartbeat)
CREATE TABLE taps (
    tap_id            TEXT PRIMARY KEY,
    source_type       TEXT NOT NULL, -- kinesis | http | file | stdin
    eps               DOUBLE PRECISION NOT NULL DEFAULT 0,
    alerts_per_min    DOUBLE PRECISION NOT NULL DEFAULT 0,
    events_total      BIGINT NOT NULL DEFAULT 0,
    alerts_total      BIGINT NOT NULL DEFAULT 0,
    dropped_alerts    BIGINT NOT NULL DEFAULT 0,
    format_counts     JSONB NOT NULL DEFAULT '{}'::jsonb,
    schema_counts     JSONB NOT NULL DEFAULT '{}'::jsonb,
    rule_version      TEXT NOT NULL DEFAULT '',
    last_error        TEXT,
    last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 5. Outbound alert forwarding sinks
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

### 4.2 Deterministic Alert Clustering & Sink Fan-Out
On `POST /api/v1/taps/alerts`:
1. **Entity Extraction:** Extracts `entity_key` from the event payload using deterministic precedence: `host.name` → `agent.hostname` → `Computer` → `winlog.computer_name` → `user.name` → `source.ip` → `"unknown"`.
2. **15-Minute Window Bucketing:** Computes `window_start = floor(event_ts / 900s) * 900s` and `cluster_key = sha256(rule_id + "|" + entity_key + "|" + window_start)`.
3. **Upsert & Deduplication:** Runs `INSERT INTO alert_clusters ... ON CONFLICT (cluster_key) DO UPDATE SET hit_count = hit_count + 1, last_seen = GREATEST(last_seen, EXCLUDED.last_seen), updated_at = now() RETURNING id, (xmax = 0) AS is_new`, then inserts the constituent row into `alerts`.
4. **Live Broadcast & Sinks:** Broadcasts cluster updates onto an in-memory `tokio::sync::broadcast` channel for the dashboard SSE feed. If `is_new = true`, enqueues an async delivery job for matching enabled `sinks` (Webhook / Splunk HEC) so external teams are notified once per cluster rather than flooded by repeated hits.

### 4.3 Native `rsigma` Rule Workbench & ATT&CK Coverage
Because `hanabi-server` is written in Rust, it imports `rsigma-parser` and `rsigma-eval` directly:
- **Linting (`POST /api/v1/rules/lint`):** Validates YAML syntax, Sigma modifiers, condition expressions, and required metadata before saving; blocks invalid YAML on `POST/PUT /api/v1/rules`.
- **Dry-Run Log Tester (`POST /api/v1/rules/test`):** Accepts `{ yaml_content?: string, rule_ids?: uuid[], sample_logs: string[] }`. Auto-detects each log's format and schema using `rsigma`, evaluates the target rule(s), and returns `{ detected_format, detected_schema, matched: bool, matched_rules: [...], matched_fields }` immediately.
- **Data-Health-Aware ATT&CK Coverage (`GET /api/v1/coverage`):** Extracts `attack.<tactic>` and `attack.t<xxxx>` tags from all `rules`, maps each rule's `logsource_product` / `logsource_category` to expected observed schemas (e.g., Windows/ECS, Linux/Syslog, CEF, CloudTrail), and cross-references against `taps.schema_counts` from healthy taps (heartbeat within 60s). Each technique is tagged:
  - `active_healthy`: ≥1 enabled rule AND matching schema observed on a live tap.
  - `enabled_no_telemetry`: ≥1 enabled rule, but no healthy tap is currently reporting matching logs (surfaces silent blind spots).
  - `disabled_only`: Rules exist in the library, none enabled.

### 4.4 REST & SSE API Surface
- **Tap Sync (Bearer API Key required):**
  - `GET /api/v1/taps/rules` — Returns active enabled Sigma rules (`[{ id, sigma_id, yaml_content, version }]`) + `ETag` (`sha256` of sorted `(id, version)`). `hanabi-tap` maps `rsigma` matches back to `rules.id` via `sigma_id` (falling back to rule title) when emitting `AlertEvent`. Returns `304 Not Modified` when unchanged.
  - `POST /api/v1/taps/alerts` — Batched alert ingest.
  - `POST /api/v1/taps/heartbeat` — Upserts tap health & format/schema metrics.
- **Dashboard Endpoints:**
  - `GET /api/v1/clusters` — Paginated list filterable by `status`, `severity`, `rule_id`, `q` (entity/title search).
  - `GET /api/v1/clusters/:id` — Cluster metadata + recent constituent `alerts` with full `matched_fields` and `raw_event`.
  - `PATCH /api/v1/clusters/:id/disposition` — Updates `status` and `disposition_note`.
  - `GET /api/v1/stream/alerts` — Server-Sent Events (SSE) stream pushing real-time cluster upserts to connected browsers.
  - `GET /api/v1/rules`, `POST /api/v1/rules`, `PUT /api/v1/rules/:id`, `DELETE /api/v1/rules/:id` — Rule CRUD (toggling `enabled` or editing YAML bumps `version`, triggering `hanabi-tap` hot-reload).
  - `POST /api/v1/rules/lint`, `POST /api/v1/rules/test` — Live validation and dry-run evaluation.
  - `GET /api/v1/taps` — List taps with computed `online` / `stale` status (`last_heartbeat_at < 60s` = online).
  - `GET /api/v1/coverage` — Data-health-aware MITRE ATT&CK matrix payload.
  - `GET /api/v1/sinks`, `POST /api/v1/sinks`, `PUT /api/v1/sinks/:id`, `DELETE /api/v1/sinks/:id`, `POST /api/v1/sinks/:id/test` — Outbound sink management and connectivity test.

---

## 5. Component Design: Dashboard UI (`web/`)

Built with **React + TypeScript + Vite + Mantine UI**, compiled into static assets served by `hanabi-server` in production (with Vite dev server proxying `/api` in development).

### Three Focused Views
1. **Live Alerts & Triage**
   - Real-time table updated via SSE (`EventSource('/api/v1/stream/alerts')`) displaying severity badge, rule title, entity, hit count badge, detected format/schema pills, last seen timestamp, and triage status.
   - Filter bar (severity, status, search) + quick stat cards (Open Critical/High, Total Clusters 24h, Noise Reduction Ratio `alerts / clusters`).
   - Slide-over **Cluster Inspector Drawer**: displays matched fields highlighted against the raw JSON/CEF/Syslog event, timeline of constituent hits, and one-click disposition actions (`True Positive`, `False Positive`, `Benign`, `Investigating`) with analyst notes.
2. **Rule Workbench**
   - Searchable table of bundled & custom Sigma rules grouped by pack/logsource with inline **Enable/Disable** switches (immediately propagates to `hanabi-tap`).
   - Split-pane **YAML Editor & Live Linter** calling `/api/v1/rules/lint` on debounced edits and highlighting errors before save.
   - **Live Dry-Run Log Tester** drawer/panel: paste raw Elastic Beats JSON, CEF, or Syslog lines (or load a fixture) → displays detected format, detected schema, and exact rule match output.
3. **Pipeline Health & ATT&CK Coverage**
   - **Connected Taps Grid:** Cards per `hanabi-tap` showing `online`/`stale` badge, source type (`kinesis` / `http` / `file`), live EPS, synced rule version, format/schema distribution bars, dropped-alert warnings, and any `last_error`.
   - **Outbound Sinks Panel:** Add/toggle/test Webhook (Slack/generic) and Splunk HEC destinations.
   - **Data-Health-Aware MITRE ATT&CK Matrix:** Tactic columns with technique cells color-coded as *Active & Healthy* (green), *Rule Enabled — No Telemetry* (amber warning), or *Disabled/Uncovered* (neutral), clicking any technique filters matching rules.

---

## 6. Error Handling & Operational Safeguards

| Failure Mode | System Behavior |
| :--- | :--- |
| **Invalid Sigma YAML submitted in UI** | Rejected by `rsigma-parser` in `hanabi-server` (`422 Unprocessable Entity`) with line/message diagnostics before writing to DB. |
| **Rule compile error during tap hot-reload** | `hanabi-tap` keeps its previous `ArcSwap` engine active, never interrupts log evaluation, and reports `last_error` in its heartbeat so the dashboard flags it. |
| **Poison / malformed log line in Kinesis or HTTP** | Caught per-record; `rsigma` falls back to plain-text evaluation or skips unparseable binary payloads while incrementing `parse_errors` — never panics the worker. |
| **`hanabi-server` temporarily unreachable** | `hanabi-tap` buffers alerts up to `--buffer-cap` and retries with exponential backoff; past capacity it drops oldest alerts and increments `dropped_alerts` so Kinesis/HTTP readers never stall. |
| **Slow or failing Webhook / Splunk HEC sink** | Dispatched on a separate async worker pool with bounded queue and retries; never blocks `/api/v1/taps/alerts` ingestion or SSE streaming. |
| **Dead or disconnected `hanabi-tap`** | Marked `stale` in `/api/v1/taps` after 60s without heartbeat; affected ATT&CK techniques automatically flip from *Active & Healthy* to *Enabled — No Telemetry*. |

---

## 7. Testing & Verification Strategy

1. **Rust Unit Tests (`cargo test`):**
   - `hanabi-tap`: gzip/NDJSON/JSON-array Kinesis envelope unwrapping, OTLP JSON log extraction, bounded alert buffer drop behavior, atomic hot-reload fallback on invalid rule bundle.
   - `hanabi-server`: entity extraction precedence, 15-minute deterministic cluster key generation, `rsigma` lint error formatting, ATT&CK tag parsing and data-health coverage classification.
2. **End-to-End Integration Tests (PostgreSQL + `hanabi-server` + `hanabi-tap`):**
   - Spin up `hanabi-server` against a test Postgres database seeded with starter Sigma packs.
   - Run `hanabi-tap --source file` and `hanabi-tap --source http` against realistic fixtures in `fixtures/` (Elastic Beats/ECS Windows process creation, CEF firewall logs, Linux Syslog auth logs, and malformed lines).
   - Verify: (a) alerts ingest and cluster with accurate `hit_count`, (b) toggling a rule in the API triggers ETag hot-reload on `hanabi-tap` and changes detection output without restart, (c) disposition updates persist, and (d) `/api/v1/coverage` reflects `active_healthy` vs `enabled_no_telemetry`.
3. **Frontend Verification (`web/`):**
   - TypeScript typecheck (`tsc --noEmit`), production Vite build (`npm run build`), Vitest unit tests for API hooks/filters, and live end-to-end UI check against a running `hanabi-server` + replayed EUC fixture stream.
