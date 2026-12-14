use std::convert::Infallible;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::stream::Stream;
use hanabi_common::dto::{SseEvent, SuppressionDraftResponse, UpdateDispositionRequest};
use serde::Deserialize;
use serde_json::json;
use sqlx_core::query_scalar::query_scalar;
use uuid::Uuid;

use crate::AppState;
use crate::db::alerts::{
    ClusterListFilter, get_cluster_detail, list_clusters, update_cluster_disposition,
};
use crate::db::rules::get_rule;
use crate::error::ApiError;
use crate::sigma_service::generate_suppression_filter_yaml;

/// Query parameters accepted by `GET /api/v1/clusters`.
#[derive(Debug, Default, Deserialize)]
pub struct ClusterQueryParams {
    /// Optional cluster status filter.
    pub status: Option<String>,
    /// Optional severity filter.
    pub severity: Option<String>,
    /// Optional rule UUID filter.
    pub rule_id: Option<Uuid>,
    /// Optional case-insensitive search query.
    pub q: Option<String>,
    /// Maximum items per page.
    pub limit: Option<i64>,
    /// Pagination offset.
    pub offset: Option<i64>,
}

/// `GET /api/v1/clusters` handler returning filtered, paginated alert clusters.
///
/// # Errors
///
/// Returns [`ApiError`] if querying PostgreSQL fails.
pub async fn get_clusters(
    State(state): State<AppState>,
    Query(params): Query<ClusterQueryParams>,
) -> Result<impl IntoResponse, ApiError> {
    let filter = ClusterListFilter {
        status: params.status,
        severity: params.severity,
        rule_id: params.rule_id,
        q: params.q,
        limit: params.limit.unwrap_or(50),
        offset: params.offset.unwrap_or(0),
    };
    let page = list_clusters(&state.pool, filter).await?;
    Ok(Json(page))
}

/// `GET /api/v1/clusters/{id}` handler returning a cluster and its recent alerts.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if the cluster does not exist.
pub async fn get_cluster(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    let detail = get_cluster_detail(&state.pool, id).await?;
    Ok(Json(detail))
}

/// `PATCH /api/v1/clusters/{id}/disposition` handler updating cluster triage status.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if the cluster does not exist.
pub async fn patch_disposition(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateDispositionRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let updated = update_cluster_disposition(&state.pool, id, req).await?;
    let _ = state
        .sse_tx
        .send(SseEvent::AlertCluster(Box::new(updated.clone())));
    Ok(Json(updated))
}

/// `POST /api/v1/clusters/{id}/suppression-draft` handler generating a scoped Sigma `filter` YAML
/// snippet from the cluster's rule, `entity_key`, and latest alert `matched_fields`.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if the cluster or its rule does not exist.
pub async fn post_suppression_draft(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    let detail = get_cluster_detail(&state.pool, id).await?;
    let rule = get_rule(&state.pool, detail.cluster.rule_id).await?;
    let matched_fields = detail
        .alerts
        .first()
        .map(|a| a.matched_fields.clone())
        .unwrap_or_else(|| json!({}));
    let note = if detail.cluster.disposition_note.trim().is_empty() {
        None
    } else {
        Some(detail.cluster.disposition_note.as_str())
    };
    let yaml_content =
        generate_suppression_filter_yaml(&rule, &detail.cluster.entity_key, &matched_fields, note);

    Ok(Json(SuppressionDraftResponse {
        yaml_content,
        target_rule_id: rule.id,
        target_sigma_id: rule.sigma_id,
        target_rule_title: rule.title,
        entity_key: detail.cluster.entity_key,
    }))
}

/// `GET /api/v1/stream/events` handler streaming real-time SSE alert cluster and agent updates.
pub async fn stream_events(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let token = headers
        .get(axum::http::header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|cookies| {
            cookies.split(';').find_map(|cookie| {
                let (name, value) = cookie.trim().split_once('=')?;
                (name == "hanabi_session").then(|| value.to_owned())
            })
        });
    let rx = state.sse_tx.subscribe();
    let pool = state.pool.clone();
    let expiry_check = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(30),
        Duration::from_secs(30),
    );
    let stream = futures_util::stream::unfold(
        (rx, expiry_check, token, pool),
        |(mut rx, mut check, token, pool)| async move {
            loop {
                tokio::select! {
                    _ = check.tick() => {
                        let valid = if let Some(token) = token.as_deref() {
                            query_scalar::<sqlx_postgres::Postgres, bool>(
                                "SELECT EXISTS (SELECT 1 FROM dashboard_sessions WHERE token_hash=$1 AND expires_at>now())"
                            ).bind(hanabi_common::crypto::sha256_hex(token)).fetch_one(&pool).await.unwrap_or(false)
                        } else { false };
                        if !valid { return None; }
                    }
                    message = rx.recv() => {
                        let event = match message {
                            Ok(SseEvent::AlertCluster(cluster)) => serde_json::to_string(&cluster)
                                .ok().map(|data| Event::default().event("alert_cluster").data(data)),
                            Ok(SseEvent::AgentStatus(agent)) => serde_json::to_string(&agent)
                                .ok().map(|data| Event::default().event("agent_status").data(data)),
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                        };
                        if let Some(event) = event { return Some((Ok(event), (rx, check, token, pool))); }
                    }
                }
            }
        },
    );

    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}
