use std::convert::Infallible;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::stream::Stream;
use hanabi_common::dto::{SseEvent, UpdateDispositionRequest};
use serde::Deserialize;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use uuid::Uuid;

use crate::AppState;
use crate::db::alerts::{
    ClusterListFilter, get_cluster_detail, list_clusters, update_cluster_disposition,
};
use crate::error::ApiError;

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
    let _ = state.sse_tx.send(SseEvent::AlertCluster(updated.clone()));
    Ok(Json(updated))
}

/// `GET /api/v1/stream/events` handler streaming real-time SSE alert cluster and agent updates.
pub async fn stream_events(
    State(state): State<AppState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.sse_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(SseEvent::AlertCluster(cluster)) => {
            let data = serde_json::to_string(&cluster).ok()?;
            Some(Ok(Event::default().event("alert_cluster").data(data)))
        }
        Ok(SseEvent::AgentStatus(agent)) => {
            let data = serde_json::to_string(&agent).ok()?;
            Some(Ok(Event::default().event("agent_status").data(data)))
        }
        Err(_) => None,
    });

    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}
