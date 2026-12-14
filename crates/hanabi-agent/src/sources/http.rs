use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::CONTENT_ENCODING;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json};
use axum::routing::{get, post};
use flate2::read::GzDecoder;
use hanabi_common::dto::AlertEvent;
use serde_json::json;
use tokio::sync::{mpsc, oneshot};

use crate::engine::EngineHandle;
use crate::metrics::AgentMetrics;
use crate::sources::SourceRuntime;
use crate::sources::envelope::unwrap_payload;
use crate::sources::otlp::extract_otlp_json_logs;

#[derive(Clone)]
struct HttpSourceState {
    engine: EngineHandle,
    metrics: Arc<AgentMetrics>,
    alert_tx: mpsc::Sender<AlertEvent>,
}

/// Runs the HTTP and OTLP ingest source server until shutdown or revocation.
///
/// # Errors
///
/// Returns an error if binding `listen_addr` or serving HTTP requests fails.
pub async fn run_http_source(
    listen_addr: &str,
    runtime: SourceRuntime,
    ready_tx: Option<oneshot::Sender<SocketAddr>>,
) -> anyhow::Result<()> {
    let state = HttpSourceState {
        engine: runtime.engine,
        metrics: runtime.metrics,
        alert_tx: runtime.alert_tx,
    };

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/ingest", post(ingest))
        .route("/v1/logs", post(otlp_logs))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!("hanabi-agent HTTP source listening on {local_addr}");
    if let Some(tx) = ready_tx {
        let _ = tx.send(local_addr);
    }

    let graceful = async move {
        tokio::select! {
            _ = runtime.shutdown.cancelled() => {},
            _ = runtime.revoked.cancelled() => {},
        }
    };

    axum::serve(listener, app)
        .with_graceful_shutdown(graceful)
        .await?;

    Ok(())
}

async fn healthz(State(state): State<HttpSourceState>) -> impl IntoResponse {
    if state.metrics.is_healthy() {
        (StatusCode::OK, Json(json!({ "status": "healthy" })))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "degraded" })),
        )
    }
}

fn maybe_gunzip_by_header_or_magic(headers: &HeaderMap, body: &[u8]) -> Result<Vec<u8>, String> {
    let has_gzip_header = headers
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("gzip"));
    let has_gzip_magic = body.len() >= 2 && body[0] == 0x1f && body[1] == 0x8b;

    if has_gzip_header || has_gzip_magic {
        let mut dec = GzDecoder::new(body);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).map_err(|e| e.to_string())?;
        Ok(out)
    } else {
        Ok(body.to_vec())
    }
}

async fn ingest(
    State(state): State<HttpSourceState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let raw = match maybe_gunzip_by_header_or_magic(&headers, &body) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid gzip payload: {e}") })),
            );
        }
    };

    let lines = match unwrap_payload(&raw) {
        Ok(l) => l,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            );
        }
    };

    let processed = lines.len();
    let mut alert_count = 0usize;
    for line in lines {
        let alerts = state.engine.evaluate_line(&line, &state.metrics);
        alert_count += alerts.len();
        for alert in alerts {
            if state.alert_tx.send(alert).await.is_err() {
                break;
            }
        }
    }

    (
        StatusCode::ACCEPTED,
        Json(json!({ "processed": processed, "alerts": alert_count })),
    )
}

async fn otlp_logs(
    State(state): State<HttpSourceState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let raw = match maybe_gunzip_by_header_or_magic(&headers, &body) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid gzip payload: {e}") })),
            );
        }
    };

    let lines = match extract_otlp_json_logs(&raw) {
        Ok(l) => l,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            );
        }
    };

    let processed = lines.len();
    let mut alert_count = 0usize;
    for line in lines {
        let alerts = state.engine.evaluate_line(&line, &state.metrics);
        alert_count += alerts.len();
        for alert in alerts {
            if state.alert_tx.send(alert).await.is_err() {
                break;
            }
        }
    }

    (
        StatusCode::OK,
        Json(json!({ "processed": processed, "alerts": alert_count })),
    )
}
