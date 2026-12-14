use std::collections::HashMap;
use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use hanabi_common::config::{
    AgentConfig, AgentConfigOverrides, AgentConfigPatch, format_config_version,
};
use hanabi_common::crypto::{
    AGENT_SECRET_PREFIX, ENROLL_TOKEN_PREFIX, HandshakeClaims, generate_prefixed_token, sha256_hex,
    sign_handshake,
};
use hanabi_common::dto::{
    AgentDiscoveredSource, AgentSummary, CreateEnrollmentTokenRequest,
    CreateEnrollmentTokenResponse, DerivedAgentStatus, EnrollRequest, EnrollResponse,
    EnrollmentTokenSummary, GlobalSettingsResponse, HandshakeRequest, HandshakeResponse,
    HeartbeatRequest, HeartbeatResponse, ReportedStatus, SourceType,
};
use sqlx_core::query::query;
use sqlx_core::query_scalar::query_scalar;
use sqlx_core::row::Row;
use sqlx_core::types::Json;
use sqlx_postgres::{PgPool, PgRow, Postgres};
use uuid::Uuid;

use crate::db::ServerIdentity;
use crate::error::ApiError;

/// Computes the server-side derived agent lifecycle status from revocation, reported status, and heartbeat age.
pub fn compute_derived_status(
    revoked_at: Option<DateTime<Utc>>,
    reported_status: ReportedStatus,
    last_heartbeat_at: DateTime<Utc>,
    effective_config: &AgentConfig,
    now: DateTime<Utc>,
) -> DerivedAgentStatus {
    if revoked_at.is_some() {
        return DerivedAgentStatus::Revoked;
    }
    if reported_status == ReportedStatus::Offline {
        return DerivedAgentStatus::Offline;
    }
    let stale_threshold_secs = (effective_config.heartbeat_interval_secs as i64 * 3).max(60);
    if (now - last_heartbeat_at).num_seconds() > stale_threshold_secs {
        return DerivedAgentStatus::Stale;
    }
    if reported_status == ReportedStatus::Degraded {
        return DerivedAgentStatus::Degraded;
    }
    DerivedAgentStatus::Online
}

fn map_agent_row(
    row: &PgRow,
    global_cfg: &AgentConfig,
    global_version: i64,
    now: DateTime<Utc>,
) -> Result<AgentSummary, ApiError> {
    let source_str: String = row.try_get("source_type")?;
    let source_type = SourceType::from_str(&source_str)
        .map_err(|e| ApiError::Internal(format!("invalid source_type in db: {e}")))?;

    let reported_str: String = row.try_get("reported_status")?;
    let reported_status =
        ReportedStatus::from_str(&reported_str).unwrap_or(ReportedStatus::Healthy);

    let overrides_val: serde_json::Value = row.try_get("config_overrides")?;
    let config_overrides: AgentConfigOverrides =
        serde_json::from_value(overrides_val).unwrap_or_default();
    let effective_config = global_cfg.apply_overrides(&config_overrides);
    let override_version: i64 = row.try_get("override_version")?;
    let config_version = format_config_version(global_version, override_version);
    let acked_config_version: String = row.try_get("config_version")?;
    let revoked_at: Option<DateTime<Utc>> = row.try_get("revoked_at")?;
    let last_heartbeat_at: DateTime<Utc> = row.try_get("last_heartbeat_at")?;

    let status = compute_derived_status(
        revoked_at,
        reported_status,
        last_heartbeat_at,
        &effective_config,
        now,
    );

    let fmt_val: serde_json::Value = row.try_get("format_counts")?;
    let format_counts: HashMap<String, u64> = serde_json::from_value(fmt_val).unwrap_or_default();
    let schema_val: serde_json::Value = row.try_get("schema_counts")?;
    let schema_counts: HashMap<String, u64> =
        serde_json::from_value(schema_val).unwrap_or_default();
    let schema_err_val: serde_json::Value = row.try_get("schema_parse_errors")?;
    let schema_parse_errors: HashMap<String, u64> =
        serde_json::from_value(schema_err_val).unwrap_or_default();
    let schema_eps_val: serde_json::Value = row.try_get("schema_eps")?;
    let schema_eps: HashMap<String, f64> =
        serde_json::from_value(schema_eps_val).unwrap_or_default();
    let schema_fields_val: serde_json::Value = row.try_get("schema_fields")?;
    let schema_fields: HashMap<String, Vec<String>> =
        serde_json::from_value(schema_fields_val).unwrap_or_default();
    let sources_val: serde_json::Value = row.try_get("discovered_sources")?;
    let discovered_sources: Vec<AgentDiscoveredSource> =
        serde_json::from_value(sources_val).unwrap_or_default();

    let has_overrides = config_overrides.has_any();

    Ok(AgentSummary {
        agent_id: row.try_get("agent_id")?,
        source_type,
        binary_version: row.try_get("binary_version")?,
        uptime_secs: row.try_get("uptime_secs")?,
        reported_status,
        status,
        effective_config,
        config_overrides,
        has_overrides,
        config_version,
        acked_config_version,
        eps: row.try_get("eps")?,
        alerts_per_min: row.try_get("alerts_per_min")?,
        events_total: row.try_get("events_total")?,
        alerts_total: row.try_get("alerts_total")?,
        dropped_alerts: row.try_get("dropped_alerts")?,
        parse_errors: row.try_get("parse_errors")?,
        format_counts,
        schema_counts,
        schema_parse_errors,
        schema_eps,
        schema_fields,
        discovered_sources,
        rule_version: row.try_get("rule_version")?,
        last_error: row.try_get("last_error")?,
        enrolled_at: row.try_get("enrolled_at")?,
        revoked_at,
        last_heartbeat_at,
    })
}

/// Fetches the global default agent configuration and its revision version.
///
/// # Errors
///
/// Returns [`ApiError`] if the database query or stored JSON deserialization fails.
pub async fn get_global_settings(pool: &PgPool) -> Result<GlobalSettingsResponse, ApiError> {
    let row = query::<Postgres>(
        "SELECT config, version, updated_at FROM agent_settings_global WHERE id = 1",
    )
    .fetch_one(pool)
    .await?;

    let cfg_val: serde_json::Value = row.try_get("config")?;
    let config: AgentConfig = serde_json::from_value(cfg_val)
        .map_err(|e| ApiError::Internal(format!("corrupt global config: {e}")))?;
    Ok(GlobalSettingsResponse {
        config,
        version: row.try_get("version")?,
        updated_at: row.try_get("updated_at")?,
    })
}

/// Validates and persists updated global default agent configuration.
///
/// # Errors
///
/// Returns [`ApiError::Unprocessable`] if validation fails, or a database error on update failure.
pub async fn update_global_settings(
    pool: &PgPool,
    config: AgentConfig,
) -> Result<GlobalSettingsResponse, ApiError> {
    config
        .validate()
        .map_err(|e| ApiError::Unprocessable(e.to_string(), None))?;

    let row = query::<Postgres>(
        r#"
        UPDATE agent_settings_global
        SET config = $1, version = version + 1, updated_at = now()
        WHERE id = 1
        RETURNING config, version, updated_at
        "#,
    )
    .bind(Json(config))
    .fetch_one(pool)
    .await?;

    let cfg_val: serde_json::Value = row.try_get("config")?;
    let saved_cfg: AgentConfig = serde_json::from_value(cfg_val)
        .map_err(|e| ApiError::Internal(format!("corrupt global config: {e}")))?;
    Ok(GlobalSettingsResponse {
        config: saved_cfg,
        version: row.try_get("version")?,
        updated_at: row.try_get("updated_at")?,
    })
}

/// Generates and stores a new SHA-256-hashed enrollment token, returning the plaintext secret once.
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] if the token name is empty or limits are non-positive.
pub async fn create_enrollment_token(
    pool: &PgPool,
    req: CreateEnrollmentTokenRequest,
) -> Result<CreateEnrollmentTokenResponse, ApiError> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest(
            "token name cannot be empty".to_string(),
        ));
    }
    if let Some(m) = req.max_uses
        && m <= 0
    {
        return Err(ApiError::BadRequest(
            "max_uses must be positive when provided".to_string(),
        ));
    }

    let expires_at = match (req.expires_at, req.expires_in_secs) {
        (Some(dt), _) => Some(dt),
        (None, Some(secs)) => {
            if secs <= 0 {
                return Err(ApiError::BadRequest(
                    "expires_in_secs must be positive".to_string(),
                ));
            }
            Some(Utc::now() + Duration::seconds(secs))
        }
        (None, None) => None,
    };

    let raw_token = generate_prefixed_token(ENROLL_TOKEN_PREFIX);
    let token_hash = sha256_hex(&raw_token);

    let row = query::<Postgres>(
        r#"
        INSERT INTO enrollment_tokens (name, token_hash, max_uses, expires_at)
        VALUES ($1, $2, $3, $4)
        RETURNING id, name, max_uses, expires_at, created_at
        "#,
    )
    .bind(name)
    .bind(token_hash)
    .bind(req.max_uses)
    .bind(expires_at)
    .fetch_one(pool)
    .await?;

    Ok(CreateEnrollmentTokenResponse {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        token: raw_token,
        max_uses: row.try_get("max_uses")?,
        expires_at: row.try_get("expires_at")?,
        created_at: row.try_get("created_at")?,
    })
}

/// Lists all enrollment tokens (without plaintext secrets) ordered newest first.
///
/// # Errors
///
/// Returns [`ApiError`] if the database query fails.
pub async fn list_enrollment_tokens(
    pool: &PgPool,
) -> Result<Vec<EnrollmentTokenSummary>, ApiError> {
    let rows = query::<Postgres>(
        r#"
        SELECT id, name, max_uses, used_count, expires_at, revoked_at, created_at
        FROM enrollment_tokens
        ORDER BY created_at DESC
        "#,
    )
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(EnrollmentTokenSummary {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            max_uses: row.try_get("max_uses")?,
            used_count: row.try_get("used_count")?,
            expires_at: row.try_get("expires_at")?,
            revoked_at: row.try_get("revoked_at")?,
            created_at: row.try_get("created_at")?,
        });
    }
    Ok(out)
}

/// Revokes an enrollment token by UUID.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if no enrollment token exists with `id`.
pub async fn revoke_enrollment_token(pool: &PgPool, id: Uuid) -> Result<(), ApiError> {
    let res = query::<Postgres>(
        "UPDATE enrollment_tokens SET revoked_at = COALESCE(revoked_at, now()) WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await?;

    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound(format!(
            "enrollment token {id} not found"
        )));
    }
    Ok(())
}

/// Enrolls an agent using a valid enrollment token and signs the server handshake response.
///
/// # Errors
///
/// Returns [`ApiError::Unauthorized`] if the token is unknown, [`ApiError::Forbidden`] if the
/// token is revoked/expired/exhausted or the agent is revoked, or [`ApiError::BadRequest`] if
/// `agent_id` is empty.
pub async fn enroll_agent(
    pool: &PgPool,
    raw_token: &str,
    req: EnrollRequest,
    identity: &ServerIdentity,
) -> Result<(EnrollResponse, AgentSummary), ApiError> {
    if req.agent_id.trim().is_empty() {
        return Err(ApiError::BadRequest("agent_id cannot be empty".to_string()));
    }

    let token_hash = sha256_hex(raw_token);
    let mut tx = pool.begin().await?;

    let tok_row = query::<Postgres>(
        r#"
        SELECT id, max_uses, used_count, expires_at, revoked_at
        FROM enrollment_tokens
        WHERE token_hash = $1
        FOR UPDATE
        "#,
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::Unauthorized("invalid enrollment token".to_string()))?;

    let tok_id: Uuid = tok_row.try_get("id")?;
    let max_uses: Option<i32> = tok_row.try_get("max_uses")?;
    let used_count: i32 = tok_row.try_get("used_count")?;
    let expires_at: Option<DateTime<Utc>> = tok_row.try_get("expires_at")?;
    let revoked_at: Option<DateTime<Utc>> = tok_row.try_get("revoked_at")?;

    let now = Utc::now();
    if revoked_at.is_some() {
        return Err(ApiError::Forbidden(
            "enrollment token has been revoked".to_string(),
        ));
    }
    if let Some(exp) = expires_at
        && exp <= now
    {
        return Err(ApiError::Forbidden("enrollment token expired".to_string()));
    }
    if let Some(max) = max_uses
        && used_count >= max
    {
        return Err(ApiError::Forbidden(
            "enrollment token usage limit reached".to_string(),
        ));
    }

    // Spec Section 3.2: block re-enrollment of revoked agent_id until admin deletes the revoked record.
    if let Some(existing_revoked) =
        query::<Postgres>("SELECT revoked_at FROM agents WHERE agent_id = $1 FOR UPDATE")
            .bind(&req.agent_id)
            .fetch_optional(&mut *tx)
            .await?
    {
        let agent_revoked_at: Option<DateTime<Utc>> = existing_revoked.try_get("revoked_at")?;
        if agent_revoked_at.is_some() {
            return Err(ApiError::Forbidden(format!(
                "agent '{}' is revoked; delete the revoked agent record before re-enrolling",
                req.agent_id
            )));
        }
    }

    query::<Postgres>("UPDATE enrollment_tokens SET used_count = used_count + 1 WHERE id = $1")
        .bind(tok_id)
        .execute(&mut *tx)
        .await?;

    let global_row =
        query::<Postgres>("SELECT config, version FROM agent_settings_global WHERE id = 1")
            .fetch_one(&mut *tx)
            .await?;
    let global_cfg_val: serde_json::Value = global_row.try_get("config")?;
    let global_cfg: AgentConfig = serde_json::from_value(global_cfg_val)
        .map_err(|e| ApiError::Internal(format!("corrupt global config: {e}")))?;
    let global_version: i64 = global_row.try_get("version")?;

    let agent_secret = generate_prefixed_token(AGENT_SECRET_PREFIX);
    let secret_hash = sha256_hex(&agent_secret);

    // Upsert preserves config_overrides & override_version across container recreates.
    let agent_row = query::<Postgres>(
        r#"
        INSERT INTO agents (
            agent_id, secret_hash, source_type, binary_version,
            reported_status, config_version, last_heartbeat_at, last_error
        )
        VALUES ($1, $2, $3, $4, 'healthy', '', now(), NULL)
        ON CONFLICT (agent_id) DO UPDATE
        SET secret_hash = EXCLUDED.secret_hash,
            source_type = EXCLUDED.source_type,
            binary_version = EXCLUDED.binary_version,
            reported_status = 'healthy',
            last_heartbeat_at = now(),
            last_error = NULL
        RETURNING *
        "#,
    )
    .bind(&req.agent_id)
    .bind(secret_hash)
    .bind(req.source_type.as_str())
    .bind(&req.binary_version)
    .fetch_one(&mut *tx)
    .await?;

    let summary = map_agent_row(&agent_row, &global_cfg, global_version, now)?;

    // Record acknowledged config_version for this enrolled startup.
    query::<Postgres>("UPDATE agents SET config_version = $2 WHERE agent_id = $1")
        .bind(&req.agent_id)
        .bind(&summary.config_version)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    let ts = Utc::now().timestamp();
    let server_signature = sign_handshake(
        &identity.signing_key,
        &HandshakeClaims {
            server_id: identity.server_id,
            agent_id: &req.agent_id,
            client_nonce: &req.client_nonce,
            timestamp_unix_secs: ts,
            config_version: &summary.config_version,
        },
    );

    let resp = EnrollResponse {
        agent_secret,
        server_id: identity.server_id,
        server_pubkey: identity.server_pubkey.clone(),
        server_signature,
        timestamp_unix_secs: ts,
        config_version: summary.config_version.clone(),
        config: summary.effective_config.clone(),
    };

    Ok((resp, summary))
}

/// Authenticates an enrolled agent handshake and returns the latest signed server config.
///
/// # Errors
///
/// Returns [`ApiError::Unauthorized`] if `req.agent_id` mismatches or the agent is revoked.
pub async fn handshake_agent(
    pool: &PgPool,
    agent_id: &str,
    req: HandshakeRequest,
    identity: &ServerIdentity,
) -> Result<(HandshakeResponse, AgentSummary), ApiError> {
    if req.agent_id != agent_id {
        return Err(ApiError::Unauthorized(
            "agent_id does not match authenticated credential".to_string(),
        ));
    }

    let global = get_global_settings(pool).await?;
    let row = query::<Postgres>(
        r#"
        UPDATE agents
        SET source_type = $2,
            binary_version = $3,
            reported_status = 'healthy',
            last_heartbeat_at = now()
        WHERE agent_id = $1 AND revoked_at IS NULL
        RETURNING *
        "#,
    )
    .bind(agent_id)
    .bind(req.source_type.as_str())
    .bind(&req.binary_version)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| ApiError::Unauthorized("agent not found or revoked".to_string()))?;

    let now = Utc::now();
    let summary = map_agent_row(&row, &global.config, global.version, now)?;

    query::<Postgres>("UPDATE agents SET config_version = $2 WHERE agent_id = $1")
        .bind(agent_id)
        .bind(&summary.config_version)
        .execute(pool)
        .await?;

    let ts = now.timestamp();
    let server_signature = sign_handshake(
        &identity.signing_key,
        &HandshakeClaims {
            server_id: identity.server_id,
            agent_id,
            client_nonce: &req.client_nonce,
            timestamp_unix_secs: ts,
            config_version: &summary.config_version,
        },
    );

    Ok((
        HandshakeResponse {
            server_id: identity.server_id,
            timestamp_unix_secs: ts,
            server_signature,
            config_version: summary.config_version.clone(),
            config: summary.effective_config.clone(),
        },
        summary,
    ))
}

/// Records an agent heartbeat and returns updated configuration if the agent's version lags.
///
/// # Errors
///
/// Returns [`ApiError::Unauthorized`] if the agent is missing or revoked.
pub async fn record_heartbeat(
    pool: &PgPool,
    agent_id: &str,
    req: HeartbeatRequest,
) -> Result<(HeartbeatResponse, AgentSummary), ApiError> {
    let global = get_global_settings(pool).await?;

    let row = query::<Postgres>(
        r#"
        UPDATE agents
        SET reported_status = $2,
            uptime_secs = $3,
            binary_version = $4,
            config_version = $5,
            rule_version = $6,
            eps = $7,
            alerts_per_min = $8,
            events_total = $9,
            alerts_total = $10,
            dropped_alerts = $11,
            parse_errors = $12,
            format_counts = $13,
            schema_counts = $14,
            schema_parse_errors = $15,
            schema_eps = $16,
            schema_fields = $17,
            discovered_sources = $18,
            last_error = $19,
            last_heartbeat_at = now()
        WHERE agent_id = $1 AND revoked_at IS NULL
        RETURNING *
        "#,
    )
    .bind(agent_id)
    .bind(req.reported_status.as_str())
    .bind(req.uptime_secs as i64)
    .bind(&req.binary_version)
    .bind(&req.config_version)
    .bind(&req.rule_version)
    .bind(req.eps)
    .bind(req.alerts_per_min)
    .bind(req.events_total as i64)
    .bind(req.alerts_total as i64)
    .bind(req.dropped_alerts as i64)
    .bind(req.parse_errors as i64)
    .bind(Json(&req.format_counts))
    .bind(Json(&req.schema_counts))
    .bind(Json(&req.schema_parse_errors))
    .bind(Json(&req.schema_eps))
    .bind(Json(&req.schema_fields))
    .bind(Json(&req.discovered_sources))
    .bind(&req.last_error)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| ApiError::Unauthorized("agent not found or revoked".to_string()))?;

    let now = Utc::now();
    let summary = map_agent_row(&row, &global.config, global.version, now)?;

    let inline_config = if req.config_version != summary.config_version {
        Some(summary.effective_config.clone())
    } else {
        None
    };

    Ok((
        HeartbeatResponse {
            server_time: now,
            config_version: summary.config_version.clone(),
            config: inline_config,
        },
        summary,
    ))
}

/// Lists all enrolled agents along with their effective configuration and derived status.
///
/// # Errors
///
/// Returns [`ApiError`] if querying settings or agents fails.
pub async fn list_agents(pool: &PgPool) -> Result<Vec<AgentSummary>, ApiError> {
    let global = get_global_settings(pool).await?;
    let rows = query::<Postgres>("SELECT * FROM agents ORDER BY enrolled_at DESC")
        .fetch_all(pool)
        .await?;

    let now = Utc::now();
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(map_agent_row(&row, &global.config, global.version, now)?);
    }
    Ok(out)
}

/// Applies a JSON merge-patch to an agent's per-agent configuration overrides.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if the agent does not exist or [`ApiError::Unprocessable`] if
/// the resulting overrides or merged config fail validation.
pub async fn patch_agent_config(
    pool: &PgPool,
    agent_id: &str,
    patch: AgentConfigPatch,
) -> Result<AgentSummary, ApiError> {
    let global = get_global_settings(pool).await?;
    let mut tx = pool.begin().await?;

    let existing_row = query::<Postgres>("SELECT * FROM agents WHERE agent_id = $1 FOR UPDATE")
        .bind(agent_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("agent '{agent_id}' not found")))?;

    let existing_val: serde_json::Value = existing_row.try_get("config_overrides")?;
    let mut overrides: AgentConfigOverrides =
        serde_json::from_value(existing_val).unwrap_or_default();
    overrides.apply_patch(patch);
    overrides
        .validate()
        .map_err(|e| ApiError::Unprocessable(e.to_string(), None))?;

    let merged = global.config.apply_overrides(&overrides);
    merged
        .validate()
        .map_err(|e| ApiError::Unprocessable(e.to_string(), None))?;

    let updated_row = query::<Postgres>(
        r#"
        UPDATE agents
        SET config_overrides = $2,
            override_version = override_version + 1
        WHERE agent_id = $1
        RETURNING *
        "#,
    )
    .bind(agent_id)
    .bind(Json(overrides))
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    map_agent_row(&updated_row, &global.config, global.version, Utc::now())
}

/// Marks an agent as revoked so future control-plane requests are rejected with HTTP 401.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if no agent exists with `agent_id`.
pub async fn revoke_agent(pool: &PgPool, agent_id: &str) -> Result<AgentSummary, ApiError> {
    let global = get_global_settings(pool).await?;
    let row = query::<Postgres>(
        r#"
        UPDATE agents
        SET revoked_at = COALESCE(revoked_at, now())
        WHERE agent_id = $1
        RETURNING *
        "#,
    )
    .bind(agent_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| ApiError::NotFound(format!("agent '{agent_id}' not found")))?;

    map_agent_row(&row, &global.config, global.version, Utc::now())
}

/// Permanently deletes an agent record by `agent_id`.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if no agent exists with `agent_id`.
pub async fn delete_agent(pool: &PgPool, agent_id: &str) -> Result<(), ApiError> {
    let res = query::<Postgres>(
        "DELETE FROM agents WHERE agent_id = $1 AND (revoked_at IS NOT NULL OR reported_status = 'offline')",
    )
        .bind(agent_id)
        .execute(pool)
        .await?;
    if res.rows_affected() > 0 {
        return Ok(());
    }
    let exists: bool =
        query_scalar::<Postgres, bool>("SELECT EXISTS (SELECT 1 FROM agents WHERE agent_id = $1)")
            .bind(agent_id)
            .fetch_one(pool)
            .await?;
    if exists {
        return Err(ApiError::Conflict(format!(
            "agent '{agent_id}' must be offline or revoked before deletion"
        )));
    }
    Err(ApiError::NotFound(format!("agent '{agent_id}' not found")))
}
