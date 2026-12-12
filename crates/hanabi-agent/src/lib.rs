pub mod auth;
pub mod cli;
pub mod control;
pub mod dispatch;
pub mod engine;
pub mod metrics;
pub mod sources;

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::auth::{AuthBootstrapError, bootstrap_auth};
use crate::cli::{AgentCli, SourceArg};
use crate::control::{
    run_heartbeat_loop, run_rule_sync_loop, send_heartbeat_once, sync_rules_once,
};
use crate::dispatch::run_dispatcher;
use crate::engine::EngineHandle;
use crate::metrics::AgentMetrics;
use crate::sources::file::run_file_source;
use crate::sources::http::run_http_source;
use crate::sources::kinesis::run_kinesis_source;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentExitReason {
    GracefulShutdown,
    Revoked,
}

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("{0}")]
    Auth(#[from] AuthBootstrapError),
    #[error("agent source error: {0}")]
    Source(#[from] anyhow::Error),
}

pub async fn run_agent(
    cli: AgentCli,
    shutdown: CancellationToken,
) -> Result<AgentExitReason, AgentError> {
    run_agent_with_ready(cli, shutdown, None).await
}

pub async fn run_agent_with_ready(
    cli: AgentCli,
    shutdown: CancellationToken,
    http_ready_tx: Option<oneshot::Sender<SocketAddr>>,
) -> Result<AgentExitReason, AgentError> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| AgentError::Source(e.into()))?;

    let (creds, initial_cfg_ver, initial_cfg) = bootstrap_auth(&client, &cli, 60).await?;

    let engine = EngineHandle::new(initial_cfg.enable_correlation);
    let metrics = Arc::new(AgentMetrics::new());
    let (config_tx, config_rx) = watch::channel(initial_cfg);
    let active_config_version = Arc::new(RwLock::new(initial_cfg_ver));
    let revoked = CancellationToken::new();

    // Initial rule pull before opening any input source.
    sync_rules_once(
        &client,
        &cli.server_url,
        &creds.agent_secret,
        &engine,
        &config_rx,
        &metrics,
        &revoked,
    )
    .await;

    if revoked.is_cancelled() {
        return Ok(AgentExitReason::Revoked);
    }

    let (alert_tx, alert_rx) = mpsc::channel(4096);

    let dispatch_handle = tokio::spawn(run_dispatcher(
        client.clone(),
        cli.server_url.clone(),
        creds.agent_secret.clone(),
        alert_rx,
        config_rx.clone(),
        metrics.clone(),
        shutdown.clone(),
        revoked.clone(),
    ));

    let rule_sync_handle = tokio::spawn(run_rule_sync_loop(
        client.clone(),
        cli.server_url.clone(),
        creds.agent_secret.clone(),
        engine.clone(),
        config_rx.clone(),
        metrics.clone(),
        shutdown.clone(),
        revoked.clone(),
    ));

    let hb_handle = tokio::spawn(run_heartbeat_loop(
        client.clone(),
        cli.server_url.clone(),
        creds.agent_secret.clone(),
        engine.clone(),
        config_tx.clone(),
        config_rx.clone(),
        active_config_version.clone(),
        metrics.clone(),
        shutdown.clone(),
        revoked.clone(),
    ));

    let source_res = match cli.source {
        SourceArg::Http => {
            run_http_source(
                &cli.listen,
                engine.clone(),
                metrics.clone(),
                alert_tx.clone(),
                shutdown.clone(),
                revoked.clone(),
                http_ready_tx,
            )
            .await
        }
        SourceArg::File => {
            let res = run_file_source(
                cli.path.as_deref(),
                false,
                cli.follow,
                cli.rate,
                engine.clone(),
                metrics.clone(),
                alert_tx.clone(),
                shutdown.clone(),
                revoked.clone(),
            )
            .await;
            if res.is_ok() && !cli.follow && !revoked.is_cancelled() {
                shutdown.cancel();
            }
            res
        }
        SourceArg::Stdin => {
            let res = run_file_source(
                None,
                true,
                false,
                cli.rate,
                engine.clone(),
                metrics.clone(),
                alert_tx.clone(),
                shutdown.clone(),
                revoked.clone(),
            )
            .await;
            if res.is_ok() && !revoked.is_cancelled() {
                shutdown.cancel();
            }
            res
        }
        SourceArg::Kinesis => {
            let stream = cli
                .stream
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("--stream is required for --source kinesis"))?;
            run_kinesis_source(
                stream,
                cli.region.as_deref(),
                cli.iterator_type,
                cli.checkpoint_file.as_deref(),
                engine.clone(),
                metrics.clone(),
                alert_tx.clone(),
                shutdown.clone(),
                revoked.clone(),
            )
            .await
        }
    };

    drop(alert_tx);
    let _ = dispatch_handle.await;
    let _ = rule_sync_handle.await;
    let _ = hb_handle.await;

    if revoked.is_cancelled() {
        return Ok(AgentExitReason::Revoked);
    }

    // Best-effort final offline heartbeat on graceful shutdown.
    send_heartbeat_once(
        &client,
        &cli.server_url,
        &creds.agent_secret,
        &engine,
        &config_tx,
        &active_config_version,
        &metrics,
        &revoked,
        true,
    )
    .await;

    source_res?;
    Ok(AgentExitReason::GracefulShutdown)
}
