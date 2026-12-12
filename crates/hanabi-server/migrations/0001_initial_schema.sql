-- 1. Singleton server identity for Ed25519 cross-authentication
CREATE TABLE server_identity (
    id                  SMALLINT PRIMARY KEY CHECK (id = 1),
    server_id           UUID NOT NULL,
    ed25519_public_key  TEXT NOT NULL,
    ed25519_private_key BYTEA NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Enrollment tokens for onboarding hanabi-agent instances
CREATE TABLE enrollment_tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL,
    token_hash  TEXT NOT NULL UNIQUE,
    max_uses    INTEGER,
    used_count  INTEGER NOT NULL DEFAULT 0,
    expires_at  TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 3. Singleton global default settings applied to all agents unless overridden
CREATE TABLE agent_settings_global (
    id          SMALLINT PRIMARY KEY CHECK (id = 1),
    config      JSONB NOT NULL,
    version     BIGINT NOT NULL DEFAULT 1,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 4. Enrolled agents, credentials, per-agent overrides & live health telemetry
CREATE TABLE agents (
    agent_id          TEXT PRIMARY KEY,
    secret_hash       TEXT NOT NULL,
    source_type       TEXT NOT NULL,
    binary_version    TEXT NOT NULL DEFAULT '',
    uptime_secs       BIGINT NOT NULL DEFAULT 0,
    reported_status   TEXT NOT NULL DEFAULT 'healthy',
    config_overrides  JSONB NOT NULL DEFAULT '{}'::jsonb,
    override_version  BIGINT NOT NULL DEFAULT 0,
    config_version    TEXT NOT NULL DEFAULT '',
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
    level              TEXT NOT NULL,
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
    cluster_key      TEXT NOT NULL UNIQUE,
    rule_id          UUID NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
    rule_title       TEXT NOT NULL,
    severity         TEXT NOT NULL,
    entity_key       TEXT NOT NULL,
    window_start     TIMESTAMPTZ NOT NULL,
    hit_count        BIGINT NOT NULL DEFAULT 1,
    first_seen       TIMESTAMPTZ NOT NULL,
    last_seen        TIMESTAMPTZ NOT NULL,
    status           TEXT NOT NULL DEFAULT 'open',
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
    raw_event       JSONB NOT NULL,
    event_ts        TIMESTAMPTZ NOT NULL,
    ingested_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_alerts_cluster_ingested ON alerts (cluster_id, ingested_at DESC);
CREATE INDEX idx_alerts_ingested_at ON alerts (ingested_at DESC);

-- 8. Outbound alert forwarding sinks
CREATE TABLE sinks (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name         TEXT NOT NULL,
    sink_type    TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    auth_header  TEXT NOT NULL DEFAULT '',
    min_severity TEXT NOT NULL DEFAULT 'medium',
    enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
