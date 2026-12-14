-- 1. Support Sigma filter rules / suppression policies in rules table
ALTER TABLE rules
    ADD COLUMN IF NOT EXISTS rule_kind TEXT NOT NULL DEFAULT 'detection',
    ADD COLUMN IF NOT EXISTS filter_target_rules TEXT[] NOT NULL DEFAULT '{}';

CREATE INDEX IF NOT EXISTS idx_rules_kind_enabled ON rules (rule_kind, enabled);

-- 2. Per-schema parser health, observed fields, and discovered sources on agents
ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS parse_errors BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS schema_parse_errors JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS schema_eps JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS schema_fields JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS discovered_sources JSONB NOT NULL DEFAULT '[]'::jsonb;

-- 3. Custom rsigma processing pipelines
CREATE TABLE IF NOT EXISTS processing_pipelines (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name         TEXT NOT NULL UNIQUE,
    description  TEXT NOT NULL DEFAULT '',
    yaml_content TEXT NOT NULL,
    priority     INTEGER NOT NULL DEFAULT 20,
    enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    version      BIGINT NOT NULL DEFAULT 1,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 4. Singleton schema-to-pipeline routing and schema alias configuration
CREATE TABLE IF NOT EXISTS pipeline_routing_config (
    id                SMALLINT PRIMARY KEY CHECK (id = 1),
    bindings          JSONB NOT NULL DEFAULT '[]'::jsonb,
    default_pipelines TEXT[] NOT NULL DEFAULT '{}',
    aliases           JSONB NOT NULL DEFAULT '{}'::jsonb,
    version           BIGINT NOT NULL DEFAULT 1,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
