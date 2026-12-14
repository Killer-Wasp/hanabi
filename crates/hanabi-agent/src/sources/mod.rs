//! Log ingestion sources supported by `hanabi-agent`.

/// NDJSON, JSON array, and gzip payload unwrapping helpers.
pub mod envelope;
/// File and standard input log readers.
pub mod file;
/// Axum HTTP and OTLP JSON ingest source.
pub mod http;
/// AWS Kinesis Data Stream consumer and checkpoint store.
pub mod kinesis;
/// OTLP JSON log extraction helpers.
pub mod otlp;

use std::sync::Arc;

use hanabi_common::dto::AlertEvent;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::engine::EngineHandle;
use crate::metrics::AgentMetrics;

/// Shared runtime handles passed into every input source implementation.
#[derive(Clone)]
pub struct SourceRuntime {
    /// Atomic compiled Sigma rule engine.
    pub engine: EngineHandle,
    /// Shared telemetry and health metrics.
    pub metrics: Arc<AgentMetrics>,
    /// Outbound channel for matched alerts.
    pub alert_tx: mpsc::Sender<AlertEvent>,
    /// Token cancelled when the agent is shutting down gracefully.
    pub shutdown: CancellationToken,
    /// Token cancelled when the server revokes the agent with HTTP 401.
    pub revoked: CancellationToken,
}
