use std::str::FromStr;

use hanabi_common::dto::{CreateSinkRequest, SinkSummary, SinkType, UpdateSinkRequest};
use sqlx_core::query::query;
use sqlx_core::row::Row;
use sqlx_postgres::{PgPool, PgRow, Postgres};
use uuid::Uuid;

use crate::error::ApiError;

/// Database sink record including the stored authorization header for server-side delivery.
#[derive(Debug, Clone)]
pub struct SinkRecord {
    /// Non-secret sink metadata exposed in API responses.
    pub summary: SinkSummary,
    /// Optional `Authorization` header value used when delivering alerts.
    pub auth_header: String,
}

/// Maps a severity label to a monotonic numeric rank (`0` = informational .. `4` = critical).
pub fn severity_rank(level: &str) -> u8 {
    match level.trim().to_ascii_lowercase().as_str() {
        "informational" | "info" => 0,
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 2,
    }
}

fn validate_severity(level: &str) -> Result<String, ApiError> {
    let lower = level.trim().to_ascii_lowercase();
    match lower.as_str() {
        "informational" | "low" | "medium" | "high" | "critical" => Ok(lower),
        _ => Err(ApiError::BadRequest(format!(
            "invalid min_severity '{level}' (expected informational|low|medium|high|critical)"
        ))),
    }
}

fn map_sink_row(row: &PgRow) -> Result<SinkRecord, ApiError> {
    let type_str: String = row.try_get("sink_type")?;
    let sink_type = SinkType::from_str(&type_str)
        .map_err(|e| ApiError::Internal(format!("invalid sink_type in db: {e}")))?;
    let auth_header: String = row.try_get("auth_header")?;

    Ok(SinkRecord {
        summary: SinkSummary {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            sink_type,
            endpoint_url: row.try_get("endpoint_url")?,
            has_auth_header: !auth_header.is_empty(),
            min_severity: row.try_get("min_severity")?,
            enabled: row.try_get("enabled")?,
            created_at: row.try_get("created_at")?,
        },
        auth_header,
    })
}

/// Lists all configured outbound sinks ordered newest first.
///
/// # Errors
///
/// Returns [`ApiError`] if the database query fails.
pub async fn list_sinks(pool: &PgPool) -> Result<Vec<SinkSummary>, ApiError> {
    let rows = query::<Postgres>("SELECT * FROM sinks ORDER BY created_at DESC")
        .fetch_all(pool)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(map_sink_row(&row)?.summary);
    }
    Ok(out)
}

/// Fetches a full [`SinkRecord`] (including `auth_header`) by UUID.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if no sink exists with `id`.
pub async fn get_sink_record(pool: &PgPool, id: Uuid) -> Result<SinkRecord, ApiError> {
    let row = query::<Postgres>("SELECT * FROM sinks WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("sink {id} not found")))?;
    map_sink_row(&row)
}

/// Lists enabled sinks whose minimum severity threshold is met by `alert_severity`.
///
/// # Errors
///
/// Returns [`ApiError`] if the database query fails.
pub async fn list_matching_enabled_sinks(
    pool: &PgPool,
    alert_severity: &str,
) -> Result<Vec<SinkRecord>, ApiError> {
    let rows = query::<Postgres>("SELECT * FROM sinks WHERE enabled = TRUE")
        .fetch_all(pool)
        .await?;
    let alert_rank = severity_rank(alert_severity);
    let mut out = Vec::new();
    for row in rows {
        let rec = map_sink_row(&row)?;
        if alert_rank >= severity_rank(&rec.summary.min_severity) {
            out.push(rec);
        }
    }
    Ok(out)
}

/// Validates and inserts a new outbound alert sink.
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] if required fields are empty or `min_severity` is invalid.
pub async fn create_sink(pool: &PgPool, req: CreateSinkRequest) -> Result<SinkSummary, ApiError> {
    if req.name.trim().is_empty() || req.endpoint_url.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "name and endpoint_url cannot be empty".to_string(),
        ));
    }
    let min_sev = validate_severity(&req.min_severity)?;

    let row = query::<Postgres>(
        r#"
        INSERT INTO sinks (name, sink_type, endpoint_url, auth_header, min_severity, enabled)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING *
        "#,
    )
    .bind(req.name.trim())
    .bind(req.sink_type.as_str())
    .bind(req.endpoint_url.trim())
    .bind(&req.auth_header)
    .bind(min_sev)
    .bind(req.enabled)
    .fetch_one(pool)
    .await?;

    Ok(map_sink_row(&row)?.summary)
}

/// Updates an existing outbound alert sink.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if `id` does not exist or [`ApiError::BadRequest`] if `min_severity` is invalid.
pub async fn update_sink(
    pool: &PgPool,
    id: Uuid,
    req: UpdateSinkRequest,
) -> Result<SinkSummary, ApiError> {
    let existing = get_sink_record(pool, id).await?;
    let name = req.name.unwrap_or(existing.summary.name);
    let sink_type = req.sink_type.unwrap_or(existing.summary.sink_type);
    let endpoint_url = req.endpoint_url.unwrap_or(existing.summary.endpoint_url);
    let auth_header = req.auth_header.unwrap_or(existing.auth_header);
    let min_severity = match req.min_severity {
        Some(s) => validate_severity(&s)?,
        None => existing.summary.min_severity,
    };
    let enabled = req.enabled.unwrap_or(existing.summary.enabled);

    let row = query::<Postgres>(
        r#"
        UPDATE sinks
        SET name = $2,
            sink_type = $3,
            endpoint_url = $4,
            auth_header = $5,
            min_severity = $6,
            enabled = $7
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(id)
    .bind(name.trim())
    .bind(sink_type.as_str())
    .bind(endpoint_url.trim())
    .bind(auth_header)
    .bind(min_severity)
    .bind(enabled)
    .fetch_one(pool)
    .await?;

    Ok(map_sink_row(&row)?.summary)
}

/// Deletes an outbound alert sink by UUID.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if no sink exists with `id`.
pub async fn delete_sink(pool: &PgPool, id: Uuid) -> Result<(), ApiError> {
    let res = query::<Postgres>("DELETE FROM sinks WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound(format!("sink {id} not found")));
    }
    Ok(())
}
