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

#[derive(Debug, Default, Deserialize)]
pub struct ClusterQueryParams {
    pub status: Option<String>,
    pub severity: Option<String>,
    pub rule_id: Option<Uuid>,
    pub q: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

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

pub async fn get_cluster(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    let detail = get_cluster_detail(&state.pool, id).await?;
    Ok(Json(detail))
}

pub async fn patch_disposition(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateDispositionRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let updated = update_cluster_disposition(&state.pool, id, req).await?;
    let _ = state.sse_tx.send(SseEvent::AlertCluster(updated.clone()));
    Ok(Json(updated))
}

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
