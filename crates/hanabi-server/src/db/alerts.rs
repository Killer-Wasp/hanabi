use std::collections::HashMap;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use hanabi_common::crypto::sha256_hex;
use hanabi_common::decode::extract_entity_key;
use hanabi_common::dto::{
    AlertEvent, AlertRecord, ClusterDetailResponse, ClusterStatus, ClusterSummary,
    PaginatedClustersResponse, UpdateDispositionRequest,
};
use sqlx_core::query::query;
use sqlx_core::query_builder::QueryBuilder;
use sqlx_core::row::Row;
use sqlx_core::types::Json;
use sqlx_postgres::{PgPool, PgRow, Postgres};
use uuid::Uuid;

use crate::error::ApiError;

/// Computes the cluster window start (15-minute UTC floor) and deterministic SHA-256 cluster key.
pub fn compute_cluster_bucket(
    rule_id: Uuid,
    entity_key: &str,
    event_ts: DateTime<Utc>,
) -> (DateTime<Utc>, String) {
    let ts_secs = event_ts.timestamp();
    let window_secs = ts_secs.div_euclid(900) * 900;
    let window_start = DateTime::from_timestamp(window_secs, 0).unwrap_or(event_ts);
    let key_input = format!("{rule_id}|{entity_key}|{}", window_start.to_rfc3339());
    let cluster_key = sha256_hex(&key_input);
    (window_start, cluster_key)
}

fn map_cluster_row(row: &PgRow) -> Result<ClusterSummary, ApiError> {
    let status_str: String = row.try_get("status")?;
    let status = ClusterStatus::from_str(&status_str).unwrap_or(ClusterStatus::Open);

    Ok(ClusterSummary {
        id: row.try_get("id")?,
        cluster_key: row.try_get("cluster_key")?,
        rule_id: row.try_get("rule_id")?,
        rule_title: row.try_get("rule_title")?,
        severity: row.try_get("severity")?,
        entity_key: row.try_get("entity_key")?,
        window_start: row.try_get("window_start")?,
        hit_count: row.try_get("hit_count")?,
        first_seen: row.try_get("first_seen")?,
        last_seen: row.try_get("last_seen")?,
        status,
        disposition_note: row.try_get("disposition_note")?,
        detected_format: row.try_get("detected_format")?,
        detected_schema: row.try_get("detected_schema")?,
        updated_at: row.try_get("updated_at")?,
    })
}

fn map_alert_row(row: &PgRow) -> Result<AlertRecord, ApiError> {
    Ok(AlertRecord {
        id: row.try_get("id")?,
        cluster_id: row.try_get("cluster_id")?,
        agent_id: row.try_get("agent_id")?,
        rule_id: row.try_get("rule_id")?,
        severity: row.try_get("severity")?,
        entity_key: row.try_get("entity_key")?,
        detected_format: row.try_get("detected_format")?,
        detected_schema: row.try_get("detected_schema")?,
        matched_fields: row.try_get("matched_fields")?,
        raw_event: row.try_get("raw_event")?,
        event_ts: row.try_get("event_ts")?,
        ingested_at: row.try_get("ingested_at")?,
    })
}

/// Persists a batch of alerts and upserts their corresponding 15-minute alert clusters.
///
/// # Errors
///
/// Returns [`ApiError`] if any database transaction or insert fails.
pub async fn ingest_alert_batch(
    pool: &PgPool,
    agent_id: &str,
    alerts: Vec<AlertEvent>,
) -> Result<Vec<(ClusterSummary, bool, AlertRecord)>, ApiError> {
    if alerts.is_empty() {
        return Ok(Vec::new());
    }

    let mut tx = pool.begin().await?;
    let mut results = Vec::with_capacity(alerts.len());

    for alert in alerts {
        let entity_key = extract_entity_key(&alert.raw_event);
        let (window_start, cluster_key) =
            compute_cluster_bucket(alert.rule_id, &entity_key, alert.event_ts);

        let cluster_row = query::<Postgres>(
            r#"
            INSERT INTO alert_clusters (
                cluster_key, rule_id, rule_title, severity, entity_key,
                window_start, hit_count, first_seen, last_seen,
                detected_format, detected_schema
            )
            VALUES ($1, $2, $3, $4, $5, $6, 1, $7, $7, $8, $9)
            ON CONFLICT (cluster_key) DO UPDATE
            SET hit_count = alert_clusters.hit_count + 1,
                first_seen = LEAST(alert_clusters.first_seen, EXCLUDED.first_seen),
                last_seen = GREATEST(alert_clusters.last_seen, EXCLUDED.last_seen),
                updated_at = now()
            RETURNING *, (xmax = 0) AS is_new
            "#,
        )
        .bind(&cluster_key)
        .bind(alert.rule_id)
        .bind(&alert.rule_title)
        .bind(&alert.severity)
        .bind(&entity_key)
        .bind(window_start)
        .bind(alert.event_ts)
        .bind(&alert.detected_format)
        .bind(&alert.detected_schema)
        .fetch_one(&mut *tx)
        .await?;

        let is_new: bool = cluster_row.try_get("is_new")?;
        let cluster = map_cluster_row(&cluster_row)?;

        let alert_row = query::<Postgres>(
            r#"
            INSERT INTO alerts (
                cluster_id, agent_id, rule_id, severity, entity_key,
                detected_format, detected_schema, matched_fields, raw_event, event_ts
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            RETURNING *
            "#,
        )
        .bind(cluster.id)
        .bind(agent_id)
        .bind(alert.rule_id)
        .bind(&alert.severity)
        .bind(&entity_key)
        .bind(&alert.detected_format)
        .bind(&alert.detected_schema)
        .bind(Json(&alert.matched_fields))
        .bind(Json(&alert.raw_event))
        .bind(alert.event_ts)
        .fetch_one(&mut *tx)
        .await?;

        let alert_rec = map_alert_row(&alert_row)?;
        results.push((cluster, is_new, alert_rec));
    }

    tx.commit().await?;
    Ok(results)
}

/// Filter and pagination parameters for listing alert clusters.
#[derive(Debug, Default)]
pub struct ClusterListFilter {
    /// Optional cluster status filter (`open`, `investigating`, `true_positive`, etc.).
    pub status: Option<String>,
    /// Optional exact severity filter.
    pub severity: Option<String>,
    /// Optional rule UUID filter.
    pub rule_id: Option<Uuid>,
    /// Optional case-insensitive substring filter over entity key and rule title.
    pub q: Option<String>,
    /// Maximum rows to return (clamped to `1..=200`).
    pub limit: i64,
    /// Pagination offset (clamped to `>= 0`).
    pub offset: i64,
}

fn push_cluster_filters<'a>(qb: &mut QueryBuilder<'a, Postgres>, filter: &'a ClusterListFilter) {
    let mut has_where = false;
    let mut sep = |qb: &mut QueryBuilder<'a, Postgres>| {
        if has_where {
            qb.push(" AND ");
        } else {
            qb.push(" WHERE ");
            has_where = true;
        }
    };

    if let Some(ref status) = filter.status {
        sep(qb);
        qb.push("status = ");
        qb.push_bind(status.as_str());
    }
    if let Some(ref severity) = filter.severity {
        sep(qb);
        qb.push("severity = ");
        qb.push_bind(severity.as_str());
    }
    if let Some(rule_id) = filter.rule_id {
        sep(qb);
        qb.push("rule_id = ");
        qb.push_bind(rule_id);
    }
    if let Some(ref q) = filter.q {
        let trimmed = q.trim();
        if !trimmed.is_empty() {
            sep(qb);
            let pattern = format!("%{trimmed}%");
            qb.push("(entity_key ILIKE ");
            qb.push_bind(pattern.clone());
            qb.push(" OR rule_title ILIKE ");
            qb.push_bind(pattern);
            qb.push(")");
        }
    }
}

/// Lists alert clusters matching `filter` ordered by most recently seen.
///
/// # Errors
///
/// Returns [`ApiError`] if the database query or row mapping fails.
pub async fn list_clusters(
    pool: &PgPool,
    filter: ClusterListFilter,
) -> Result<PaginatedClustersResponse, ApiError> {
    let limit = filter.limit.clamp(1, 200);
    let offset = filter.offset.max(0);

    let mut count_qb = QueryBuilder::<Postgres>::new("SELECT COUNT(*) FROM alert_clusters");
    push_cluster_filters(&mut count_qb, &filter);
    let total: i64 = count_qb.build_query_scalar().fetch_one(pool).await?;

    let mut data_qb = QueryBuilder::<Postgres>::new("SELECT * FROM alert_clusters");
    push_cluster_filters(&mut data_qb, &filter);
    data_qb.push(" ORDER BY last_seen DESC LIMIT ");
    data_qb.push_bind(limit);
    data_qb.push(" OFFSET ");
    data_qb.push_bind(offset);

    let rows = data_qb.build().fetch_all(pool).await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(map_cluster_row(&row)?);
    }

    Ok(PaginatedClustersResponse {
        items,
        total,
        limit,
        offset,
    })
}

/// Fetches a single alert cluster and up to 100 of its most recent alert events.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if no cluster exists with `id`.
pub async fn get_cluster_detail(
    pool: &PgPool,
    id: Uuid,
) -> Result<ClusterDetailResponse, ApiError> {
    let cluster_row = query::<Postgres>("SELECT * FROM alert_clusters WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("cluster {id} not found")))?;
    let cluster = map_cluster_row(&cluster_row)?;

    let alert_rows = query::<Postgres>(
        "SELECT * FROM alerts WHERE cluster_id = $1 ORDER BY ingested_at DESC LIMIT 100",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;

    let mut alerts = Vec::with_capacity(alert_rows.len());
    for row in alert_rows {
        alerts.push(map_alert_row(&row)?);
    }

    Ok(ClusterDetailResponse { cluster, alerts })
}

/// Updates the triage disposition status and optional note for a cluster.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if no cluster exists with `id`.
pub async fn update_cluster_disposition(
    pool: &PgPool,
    id: Uuid,
    req: UpdateDispositionRequest,
) -> Result<ClusterSummary, ApiError> {
    let row = query::<Postgres>(
        r#"
        UPDATE alert_clusters
        SET status = $2,
            disposition_note = COALESCE($3, disposition_note),
            updated_at = now()
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(id)
    .bind(req.status.as_str())
    .bind(req.disposition_note)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| ApiError::NotFound(format!("cluster {id} not found")))?;

    map_cluster_row(&row)
}

/// 24-hour alert and cluster volume metrics aggregated per classified schema.
#[derive(Debug, Clone, Default)]
pub struct SchemaAlertVolume24h {
    /// Dominant detected log format for alerts in this schema.
    pub detected_format: String,
    /// Total alert hits in the last 24 hours.
    pub alert_count_24h: i64,
    /// Distinct alert clusters touched in the last 24 hours.
    pub cluster_count_24h: i64,
    /// Critical severity alert count in the last 24 hours.
    pub critical_count: i64,
    /// High severity alert count in the last 24 hours.
    pub high_count: i64,
    /// Medium severity alert count in the last 24 hours.
    pub medium_count: i64,
}

/// Queries 24-hour alert volume and severity breakdown grouped by `detected_schema`.
///
/// # Errors
///
/// Returns [`ApiError`] if querying PostgreSQL fails.
pub async fn query_alert_volume_by_schema_24h(
    pool: &PgPool,
) -> Result<HashMap<String, SchemaAlertVolume24h>, ApiError> {
    let rows = query::<Postgres>(
        r#"
        SELECT
            detected_schema,
            MIN(detected_format) AS detected_format,
            COUNT(*)::bigint AS alert_count,
            COUNT(DISTINCT cluster_id)::bigint AS cluster_count,
            COUNT(*) FILTER (WHERE severity = 'critical')::bigint AS critical_count,
            COUNT(*) FILTER (WHERE severity = 'high')::bigint AS high_count,
            COUNT(*) FILTER (WHERE severity = 'medium')::bigint AS medium_count
        FROM alerts
        WHERE ingested_at >= now() - interval '24 hours'
        GROUP BY detected_schema
        "#,
    )
    .fetch_all(pool)
    .await?;

    let mut out = HashMap::with_capacity(rows.len());
    for row in rows {
        let schema: String = row.try_get("detected_schema")?;
        out.insert(
            schema,
            SchemaAlertVolume24h {
                detected_format: row.try_get("detected_format")?,
                alert_count_24h: row.try_get("alert_count")?,
                cluster_count_24h: row.try_get("cluster_count")?,
                critical_count: row.try_get("critical_count")?,
                high_count: row.try_get("high_count")?,
                medium_count: row.try_get("medium_count")?,
            },
        );
    }
    Ok(out)
}

/// Queries 24-hour alert hit counts grouped by `rule_id`.
///
/// # Errors
///
/// Returns [`ApiError`] if querying PostgreSQL fails.
pub async fn query_alert_counts_by_rule_24h(pool: &PgPool) -> Result<HashMap<Uuid, i64>, ApiError> {
    let rows = query::<Postgres>(
        r#"
        SELECT rule_id, COUNT(*)::bigint AS alert_count
        FROM alerts
        WHERE ingested_at >= now() - interval '24 hours'
        GROUP BY rule_id
        "#,
    )
    .fetch_all(pool)
    .await?;

    let mut out = HashMap::with_capacity(rows.len());
    for row in rows {
        let rule_id: Uuid = row.try_get("rule_id")?;
        let count: i64 = row.try_get("alert_count")?;
        out.insert(rule_id, count);
    }
    Ok(out)
}
