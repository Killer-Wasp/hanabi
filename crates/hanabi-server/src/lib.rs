//! Axum control-plane server and PostgreSQL persistence layer for Hanabi.

/// Bearer token extraction and agent authentication extractors.
pub mod auth;
/// CLI flags and environment variable configuration for `hanabi-server`.
pub mod config;
/// Cookie-backed dashboard administrator sessions.
pub mod dashboard_auth;
/// PostgreSQL schema migrations, bootstrapping, and query modules.
pub mod db;
/// Unified HTTP API error type and SQLx conversion.
pub mod error;
/// Axum HTTP route handlers and router wiring.
pub mod routes;
/// Bounded in-memory store for live agent sample tap events.
pub mod sample_store;
/// Sigma YAML linting, dry-run rule testing, and ATT&CK coverage services.
pub mod sigma_service;
/// Asynchronous outbound webhook and Splunk HEC delivery worker.
pub mod sinks_worker;
/// Periodic background sweep emitting SSE events for stale agents.
pub mod stale_sweep;

use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::Router;
use hanabi_common::dto::SseEvent;
use sqlx_postgres::PgPool;
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;

use crate::config::ServerConfig;
use crate::db::{ServerIdentity, bootstrap_server_state};
use crate::sample_store::SampleTapStore;
use crate::sinks_worker::{SinkDeliveryJob, spawn_sinks_worker};
use crate::stale_sweep::spawn_stale_sweep;

/// Shared application state injected into Axum request handlers.
#[derive(Clone)]
pub struct AppState {
    /// PostgreSQL connection pool.
    pub pool: PgPool,
    /// Server UUID and Ed25519 signing identity.
    pub identity: ServerIdentity,
    /// Broadcast channel for real-time SSE alert cluster and agent status events.
    pub sse_tx: broadcast::Sender<SseEvent>,
    /// Queue sender for background outbound sink deliveries.
    pub sink_tx: mpsc::Sender<SinkDeliveryJob>,
    /// Shared HTTP client for outbound sink test and delivery requests.
    pub http_client: reqwest::Client,
    /// In-memory bounded ring buffer storing live sample tap events from agents.
    pub sample_store: Arc<RwLock<SampleTapStore>>,
    /// Dashboard administrator session configuration.
    pub dashboard_auth: dashboard_auth::DashboardAuth,
}

/// Builds the full Axum [`Router`] with all API routes and optional static SPA fallback.
pub fn build_app(state: AppState, web_dist_dir: Option<&PathBuf>) -> Router {
    routes::build_router(state, web_dist_dir)
}

/// Bootstraps database identity/rules, spawns background workers, and constructs [`AppState`].
///
/// # Errors
///
/// Returns an error if server state bootstrapping or HTTP client initialization fails.
pub async fn build_state_and_workers(
    pool: PgPool,
    cfg: &ServerConfig,
    shutdown: CancellationToken,
) -> anyhow::Result<AppState> {
    let dashboard_auth =
        dashboard_auth::DashboardAuth::new(pool.clone(), cfg.dashboard_secure_cookie);
    dashboard_auth::provision_admin(
        &pool,
        cfg.admin_email.as_deref().filter(|value| !value.is_empty()),
        cfg.admin_password
            .as_deref()
            .filter(|value| !value.is_empty()),
        &cfg.admin_display_name,
        &dashboard_auth,
    )
    .await?;
    let identity = bootstrap_server_state(&pool, cfg).await?;
    let (sse_tx, _) = broadcast::channel::<SseEvent>(1024);
    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    let sink_tx = spawn_sinks_worker(pool.clone(), http_client.clone());
    spawn_stale_sweep(pool.clone(), sse_tx.clone(), cfg.stale_sweep_secs, shutdown);

    Ok(AppState {
        pool,
        identity,
        sse_tx,
        sink_tx,
        http_client,
        sample_store: Arc::new(RwLock::new(SampleTapStore::new())),
        dashboard_auth,
    })
}
