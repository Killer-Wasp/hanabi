# hanabi-common

Shared library crate for the Hanabi workspace providing wire DTOs, agent configuration and validation, Ed25519 and token cryptography, and multi-format log decoding with Sigma routing (`rsigma`).

## Module Layout

```text
crates/hanabi-common/
├── Cargo.toml
├── README.md
├── src/
│   ├── lib.rs       # Re-exports config, crypto, decode, and dto modules
│   ├── config.rs    # AgentConfig, validation bounds, overrides, patch merging, version formatting
│   ├── crypto.rs    # Ed25519 keypairs/handshakes, SHA-256 hex, constant-time compare, token/nonce helpers
│   ├── decode.rs    # Multi-format log decoding, schema classification, rsigma router, entity/timestamp extraction
│   └── dto.rs       # Shared wire DTOs for agent control plane, management API, alerts, coverage, sinks, and SSE
└── tests/
    ├── config.rs
    ├── crypto.rs
    ├── decode.rs
    └── rules_and_fixtures.rs
```

## Key Components

### `config`
- `AgentConfig`: Runtime agent settings with validation via `AgentConfig::validate()`:
  - `sync_interval_secs`: `5..=3600` (default `15`)
  - `heartbeat_interval_secs`: `5..=300` (default `15`)
  - `batch_size`: `1..=5000` (default `100`)
  - `flush_interval_ms`: `100..=60000` (default `1000`)
  - `buffer_cap`: `100..=500000` (default `10000`)
  - `enable_correlation`: `bool` (default `false`)
  - `sample_tap_enabled`: `bool` (default `false`)
  - `sample_tap_cap_per_schema`: `1..=100` (default `10`)
- `AgentConfigOverrides` / `AgentConfigPatch`: Per-agent config overrides and partial JSON merge-patch semantics (omitted fields keep current overrides; explicit `null` clears an override).
- `ConfigValidationError`: Structured validation error.
- `format_config_version(global_version, override_version)`: Formats config versions as `g<global>-o<override>`.

### `crypto`
- Handshake signing and verification (`HANDSHAKE_MAX_SKEW_SECS = 60`): `HandshakeClaims`, `build_handshake_payload`, `sign_handshake`, `verify_handshake`.
- Key management: `generate_ed25519_keypair`, `signing_key_from_seed_bytes`, `signing_key_from_base64`.
- Token and hash utilities: `generate_prefixed_token` (`ENROLL_TOKEN_PREFIX = "hanabi_enroll_"`, `AGENT_SECRET_PREFIX = "hanabi_agent_"`), `generate_nonce`, `sha256_hex`, `constant_time_eq`.

### `decode`
- `decode_log_line`: Auto-detects JSON/ECS, CEF, Syslog, logfmt, and plain text fallback (marking malformed JSON with `had_parse_error` while wrapping it as `{"raw": ...}`).
- `classify_schema`: Classifies decoded logs with `rsigma_eval::SchemaClassifier` (e.g., `ecs_windows`, `aws_cloudtrail`, `cef`, `syslog`).
- `build_hanabi_router` / `build_hanabi_router_with_pipelines`: Compiles a `SigmaCollection` with built-in or server-managed custom YAML pipelines and schema aliases into an `rsigma_eval::SchemaRouter`.
- `validate_pipeline_yaml`, `list_builtin_pipelines`, `default_hanabi_routing_bundle`: Validates custom `rsigma` processing pipeline YAML and lists built-in pipelines.
- `extract_entity_key`, `extract_event_timestamp`, `extract_observed_field_paths`, `extract_source_fingerprint`, `field_matches_to_json`: Extracts clustering entity keys, event timestamps, sampled field paths, source vendor/product/host metadata, and matched fields.

### `dto`
- Shared enums and payloads: `SourceType`, `ReportedStatus`, `DerivedAgentStatus`, `ClusterStatus`, `RuleKind`, expanded `CoverageStatus` (`active_healthy`, `partial`, `enabled_no_telemetry`, `data_ready_no_rule`, `disabled_only`), `CoverageWeightPreset`, `SchemaDriftKind`, `SchemaDriftWarning`, `SchemaHealthSummary`, `SourceHealthStatus`, `DiscoveredSourceSummary`, `SourcesInventoryResponse`, `LiveSampleEvent`, `LiveSamplesResponse`, `SuppressionDraftResponse`, `PipelineSummary`, `PipelineRoutingBundle`, enrollment/handshake/heartbeat/rule-bundle/alert/coverage/sink DTOs, and `SseEvent`.

## Testing

All tests for this crate live under `crates/hanabi-common/tests/` (`config.rs`, `crypto.rs`, `decode.rs`, and `rules_and_fixtures.rs`, which validates the bundled `rules/` packs against `fixtures/`).

```sh
cargo test -p hanabi-common
```
