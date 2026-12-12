use axum::Json;
use axum::extract::State;
use axum::http::header::{ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use hanabi_common::dto::{
    AlertBatchRequest, AlertBatchResponse, EnrollRequest, HandshakeRequest, HeartbeatRequest,
    ReportedStatus, SseEvent,
};

use crate::AppState;
use crate::auth::{AuthenticatedAgent, extract_bearer_token};
use crate::db::agents::{enroll_agent, handshake_agent, record_heartbeat};
use crate::db::alerts::ingest_alert_batch;
use crate::db::rules::list_enabled_rules_bundle;
use crate::error::ApiError;
use crate::sinks_worker::SinkDeliveryJob;

/// `POST /api/v1/agents/enroll` handler authenticating with an enrollment token.
///
/// # Errors
///
/// Returns [`ApiError`] if the bearer header is invalid or enrollment fails.
pub async fn enroll(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EnrollRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let raw_token = extract_bearer_token(&headers)?;
    let (resp, summary) = enroll_agent(&state.pool, &raw_token, req, &state.identity).await?;
    let _ = state.sse_tx.send(SseEvent::AgentStatus(Box::new(summary)));
    Ok((StatusCode::OK, Json(resp)))
}

/// `POST /api/v1/agents/handshake` handler verifying agent credentials and signing server state.
///
/// # Errors
///
/// Returns [`ApiError`] if the handshake fails validation or database update.
pub async fn handshake(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
    Json(req): Json<HandshakeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let (resp, summary) =
        handshake_agent(&state.pool, &agent.agent_id, req, &state.identity).await?;
    let _ = state.sse_tx.send(SseEvent::AgentStatus(Box::new(summary)));
    Ok((StatusCode::OK, Json(resp)))
}

/// `GET /api/v1/agents/rules` handler returning enabled rules with `ETag` / `304 Not Modified`.
///
/// # Errors
///
/// Returns [`ApiError`] if loading enabled rules from PostgreSQL fails.
pub async fn get_rules(
    State(state): State<AppState>,
    _agent: AuthenticatedAgent,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let bundle = list_enabled_rules_bundle(&state.pool).await?;

    if let Some(if_none_match) = headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) {
        let client_etag = if_none_match.trim().trim_matches('"');
        if client_etag == bundle.etag {
            return Ok(StatusCode::NOT_MODIFIED.into_response());
        }
    }

    let quoted_etag = format!("\"{}\"", bundle.etag);
    let mut resp = (StatusCode::OK, Json(bundle)).into_response();
    if let Ok(val) = HeaderValue::from_str(&quoted_etag) {
        resp.headers_mut().insert(ETAG, val);
    }
    Ok(resp)
}

/// `POST /api/v1/agents/alerts` handler ingesting alert batches, clustering, and notifying sinks.
///
/// # Errors
///
/// Returns [`ApiError`] if database ingestion fails.
pub async fn post_alerts(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
    Json(req): Json<AlertBatchRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let accepted = req.alerts.len();
    let ingested = ingest_alert_batch(&state.pool, &agent.agent_id, req.alerts).await?;

    let mut new_clusters = 0usize;
    for (cluster, is_new, alert_rec) in ingested {
        if is_new {
            new_clusters += 1;
            let _ = state.sink_tx.try_send(SinkDeliveryJob {
                cluster: cluster.clone(),
                alert: alert_rec,
            });
        }
        let _ = state.sse_tx.send(SseEvent::AlertCluster(Box::new(cluster)));
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(AlertBatchResponse {
            accepted,
            new_clusters,
        }),
    ))
}

/// `POST /api/v1/agents/heartbeat` handler recording telemetry and returning config updates.
///
/// # Errors
///
/// Returns [`ApiError`] if recording the heartbeat fails.
pub async fn heartbeat(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
    Json(mut req): Json<HeartbeatRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let sample_taps = std::mem::take(&mut req.sample_taps);
    if !sample_taps.is_empty()
        && let Ok(mut store) = state.sample_store.write()
    {
        store.push_batch(&agent.agent_id, sample_taps);
    }

    let is_offline = req.reported_status == ReportedStatus::Offline;
    let (resp, summary) = record_heartbeat(&state.pool, &agent.agent_id, req).await?;
    if is_offline {
        let _ = state.sse_tx.send(SseEvent::AgentStatus(Box::new(summary)));
    }
    Ok((StatusCode::OK, Json(resp)))
}
