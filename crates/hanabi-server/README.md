# hanabi-server

Axum HTTP control plane backed by PostgreSQL (`sqlx`) handling agent enrollment and Ed25519 handshakes, Sigma rule CRUD/linting/dry-run testing, alert ingestion and 15-minute window clustering, SSE live streaming, ATT&CK coverage computation, stale-agent sweeps, and outbound alert sinks.

## Layout

```text
crates/hanabi-server/
├── Cargo.toml
├── Dockerfile
├── README.md
├── migrations/
│   ├── 0001_initial_schema.sql
│   └── 0002_p0_features.sql
├── src/
│   ├── main.rs            # CLI/env entrypoint, DB init, HTTP server startup
│   ├── lib.rs             # AppState, build_app, build_state_and_workers
│   ├── config.rs          # ServerConfig (clap CLI + env vars)
│   ├── auth.rs            # Bearer token authentication extractors
│   ├── error.rs           # ApiError -> HTTP response mapping
│   ├── sample_store.rs    # Bounded in-memory store for agent live sample tap events
│   ├── sigma_service.rs   # Sigma linting, filter drafts, correlation dry-run, ATT&CK coverage, sources
│   ├── sinks_worker.rs    # Background outbound webhook/sink delivery worker
│   ├── stale_sweep.rs     # Periodic stale-agent sweep task
│   ├── db/
│   │   ├── mod.rs         # Embedded sqlx migrator, DB bootstrap, starter rule seeding
│   │   ├── agents.rs      # Agent registry, status derivation, settings, tokens
│   │   ├── alerts.rs      # Alert ingestion, 15-minute cluster bucketing, dispositions, 24h aggregations
│   │   ├── pipelines.rs   # Custom rsigma processing pipelines and schema routing config
│   │   ├── rules.rs       # Rule/filter CRUD and deterministic ETag bundle computation
│   │   └── sinks.rs       # Outbound sink CRUD and severity ranking
│   └── routes/
│       ├── mod.rs         # Axum router wiring and optional static SPA fallback
│       ├── agent_cp.rs    # Agent enrollment, handshake, rule bundle, alerts, heartbeat
│       ├── alerts.rs      # Cluster listing/detail/disposition, suppression draft, SSE event stream
│       ├── auth_routes.rs # Dashboard sign-in, sessions, and account profile
│       ├── management.rs  # Server identity, tokens, fleet, settings, sources, live samples, sinks
│       ├── pipelines.rs   # Processing pipeline CRUD, YAML validation, schema routing/aliases
│       └── rules.rs       # Rule & suppression policy CRUD, lint, dry-run test, ATT&CK coverage
└── tests/
    ├── db_agents.rs
    ├── db_alerts.rs
    ├── db_rules.rs
    ├── db_sinks.rs
    ├── sample_store.rs
    ├── sigma_service.rs
    └── e2e.rs
```

## Configuration

Configured via CLI flags or environment variables in `ServerConfig`:

| CLI Flag | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--database-url` | `HANABI_DATABASE_URL` | Required (or `DATABASE_URL`) | Primary PostgreSQL connection URL |
| `--fallback-database-url` | `DATABASE_URL` | None | Fallback PostgreSQL connection URL |
| `--listen` | `HANABI_LISTEN` | `0.0.0.0:8080` | HTTP bind address |
| `--rules-dir` | `HANABI_RULES_DIR` | `./rules` | Directory of starter Sigma rule packs seeded when DB is empty |
| `--server-signing-key` | `HANABI_SERVER_SIGNING_KEY` | Auto-generated | Optional base64-encoded Ed25519 signing key seed |
| `--bootstrap-enrollment-token` | `HANABI_BOOTSTRAP_ENROLLMENT_TOKEN` | None | Optional initial enrollment token seeded on startup |
| `--web-dist-dir` | `HANABI_WEB_DIST_DIR` | `/app/web` | Built SPA directory served by the server |
| `--stale-sweep-secs` | `HANABI_STALE_SWEEP_SECS` | `15` | Interval in seconds between stale-agent sweep checks |
| — | `HANABI_ADMIN_EMAIL` | None | Initial dashboard administrator email. Set together with the password |
| — | `HANABI_ADMIN_PASSWORD` | None | Initial dashboard administrator password. Minimum 15 characters, maximum 1024 bytes |
| — | `HANABI_ADMIN_DISPLAY_NAME` | `Administrator` | Display name for the initial administrator |
| — | `HANABI_DASHBOARD_SECURE_COOKIE` | `true` | Set `false` only for local HTTP development |

The initial administrator is inserted only when the dashboard user table is empty. Startup keeps the existing account unchanged. Do not pass credentials as command line flags because process listings can expose command arguments. For local Compose over HTTP, export `HANABI_ADMIN_EMAIL` and `HANABI_ADMIN_PASSWORD` in the shell or `.env` file before starting the stack. For deployments, use HTTPS and the default secure cookie setting. Passwords are hashed with Argon2id, and browser sessions use opaque host-only HttpOnly cookies. Only `/healthz` and authenticated agent bearer endpoints are available without a dashboard session. Browser mutations require the same-origin `X-Hanabi-Dashboard: 1` request header.

## HTTP API Endpoints

### Health
- `GET /healthz`

### Dashboard Authentication
- `POST /api/v1/auth/login` with `{ "email", "password" }`
- `GET /api/v1/auth/session`
- `POST /api/v1/auth/logout`
- `PATCH /api/v1/auth/profile` with `{ "display_name" }`
- `PUT /api/v1/auth/password` with `{ "current_password", "new_password" }`

### Agent Control Plane
- `POST /api/v1/agents/enroll`
- `POST /api/v1/agents/handshake`
- `GET /api/v1/agents/rules`
- `POST /api/v1/agents/alerts`
- `POST /api/v1/agents/heartbeat`

### Management & Fleet
- `GET /api/v1/server/identity`
- `GET /api/v1/enrollment-tokens`
- `POST /api/v1/enrollment-tokens`
- `DELETE /api/v1/enrollment-tokens/{id}`
- `GET /api/v1/agents/settings`
- `PUT /api/v1/agents/settings`
- `GET /api/v1/agents`
- `PATCH /api/v1/agents/{agent_id}/config`
- `POST /api/v1/agents/{agent_id}/sample-tap`
- `POST /api/v1/agents/{agent_id}/revoke`
- `DELETE /api/v1/agents/{agent_id}` (only offline or revoked agents can be removed)
- `GET /api/v1/sources`
- `GET /api/v1/samples`

### Clusters & SSE
- `GET /api/v1/clusters`
- `GET /api/v1/clusters/{id}`
- `PATCH /api/v1/clusters/{id}/disposition`
- `POST /api/v1/clusters/{id}/suppression-draft`
- `GET /api/v1/stream/events`

### Rules, Suppression Policies, Pipelines & ATT&CK Coverage
- `GET /api/v1/rules` (optional `?kind=detection|correlation|filter`)
- `POST /api/v1/rules`
- `PUT /api/v1/rules/{id}`
- `DELETE /api/v1/rules/{id}`
- `POST /api/v1/rules/lint`
- `POST /api/v1/rules/test`
- `GET /api/v1/policies`
- `POST /api/v1/policies`
- `GET /api/v1/coverage` (optional `?preset=...&format=json|csv`)
- `GET /api/v1/pipelines`
- `POST /api/v1/pipelines`
- `PUT /api/v1/pipelines/{id}`
- `DELETE /api/v1/pipelines/{id}`
- `POST /api/v1/pipelines/validate`
- `PUT /api/v1/pipelines/routing`

### Outbound Sinks
- `GET /api/v1/sinks`
- `POST /api/v1/sinks`
- `PUT /api/v1/sinks/{id}`
- `DELETE /api/v1/sinks/{id}`
- `POST /api/v1/sinks/{id}/test`

## Running & Docker

Run locally against a running PostgreSQL instance:

```sh
HANABI_DATABASE_URL=postgres://hanabi:hanabi@localhost:5432/hanabi cargo run -p hanabi-server
```

For dashboard sign-in during local development, set the deployment administrator and disable the secure cookie only on localhost:

```sh
HANABI_DATABASE_URL=postgres://hanabi:hanabi@localhost:5432/hanabi \
HANABI_ADMIN_EMAIL=admin@example.test \
HANABI_ADMIN_PASSWORD='use-a-long-development-password' \
HANABI_DASHBOARD_SECURE_COOKIE=false \
cargo run -p hanabi-server
```

The Vite app runs from `web/` and proxies API requests to `http://127.0.0.1:8080` by default. Set `HANABI_API_TARGET` to change the backend URL.

Build the container image from the **workspace root** (the Dockerfile builds the React app before compiling the server):

```sh
docker build -f crates/hanabi-server/Dockerfile -t hanabi-server .
```

The root `docker-compose.yml` references `crates/hanabi-server/Dockerfile` under `services.hanabi-server`.

## Testing

All tests live under `crates/hanabi-server/tests/`:
- `db_agents.rs`: Agent status derivation precedence and heartbeat staleness thresholds
- `db_alerts.rs`: 15-minute alert cluster bucketing
- `db_rules.rs`: Deterministic rule bundle ETag computation
- `db_sinks.rs`: Severity level ranking
- `sample_store.rs`: Bounded live sample tap buffer filtering and eviction
- `sigma_service.rs`: Sigma YAML linting, suppression drafts, correlation dry-run testing, pipeline routing, ATT&CK coverage/drift calculation, and sources inventory
- `e2e.rs`: Full end-to-end server + agent lifecycle and detection pipeline test (runs when `HANABI_TEST_DATABASE_URL` is set; skips cleanly when unset)

```sh
cargo test -p hanabi-server
```
