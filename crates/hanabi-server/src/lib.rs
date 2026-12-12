pub mod auth;
pub mod config;
pub mod db;
pub mod error;
pub mod routes;
pub mod sigma_service;
pub mod sinks_worker;
pub mod stale_sweep;

use std::path::PathBuf;
use std::time::Duration;

use axum::Router;
use hanabi_common::dto::SseEvent;
use sqlx_postgres::PgPool;
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;

use crate::config::ServerConfig;
use crate::db::{ServerIdentity, bootstrap_server_state};
use crate::sinks_worker::{SinkDeliveryJob, spawn_sinks_worker};
use crate::stale_sweep::spawn_stale_sweep;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub identity: ServerIdentity,
    pub sse_tx: broadcast::Sender<SseEvent>,
    pub sink_tx: mpsc::Sender<SinkDeliveryJob>,
    pub http_client: reqwest::Client,
}

pub fn build_app(state: AppState, web_dist_dir: Option<&PathBuf>) -> Router {
    routes::build_router(state, web_dist_dir)
}

pub async fn build_state_and_workers(
    pool: PgPool,
    cfg: &ServerConfig,
    shutdown: CancellationToken,
) -> anyhow::Result<AppState> {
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
    })
}
