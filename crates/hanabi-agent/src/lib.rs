//! Parallel streaming Sigma log detection agent (`hanabi-agent`).

/// Agent enrollment, Ed25519 server identity verification, and credential persistence.
pub mod auth;
/// CLI flags and environment variable configuration for `hanabi-agent`.
pub mod cli;
/// Rule-bundle synchronization and periodic heartbeat loops.
pub mod control;
/// Alert buffering and batched dispatch to `hanabi-server`.
pub mod dispatch;
/// Atomic Sigma rule compilation and thread-safe evaluation engine.
pub mod engine;
/// Lock-free operational metrics and health tracking.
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
    ControlContext, HeartbeatState, run_heartbeat_loop, run_rule_sync_loop, send_heartbeat_once,
    sync_rules_once,
};
use crate::dispatch::{DispatcherConfig, run_dispatcher};
use crate::engine::EngineHandle;
use crate::metrics::AgentMetrics;
use crate::sources::SourceRuntime;
use crate::sources::file::{FileSourceOptions, run_file_source};
use crate::sources::http::run_http_source;
use crate::sources::kinesis::{KinesisSourceOptions, run_kinesis_source};

/// Outcome returned when [`run_agent`] or [`run_agent_with_ready`] exits cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentExitReason {
    /// Shutdown signal cancelled the agent or a finite input stream reached EOF.
    GracefulShutdown,
    /// Control plane returned HTTP 401 indicating the agent was revoked.
    Revoked,
}

/// Top-level error returned by [`run_agent`] and [`run_agent_with_ready`].
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    /// Enrollment or startup handshake failed fatally or timed out.
    #[error("{0}")]
    Auth(#[from] AuthBootstrapError),
    /// Configured input source or HTTP client initialization failed.
    #[error("agent source error: {0}")]
    Source(#[from] anyhow::Error),
}

/// Runs the agent lifecycle until `shutdown` is cancelled, the agent is revoked, or EOF/error occurs.
///
/// # Errors
///
/// Returns [`AgentError`] if authentication bootstrap or the configured input source fails.
pub async fn run_agent(
    cli: AgentCli,
    shutdown: CancellationToken,
) -> Result<AgentExitReason, AgentError> {
    run_agent_with_ready(cli, shutdown, None).await
}

/// Runs the agent lifecycle and optionally signals `http_ready_tx` once the HTTP source binds.
///
/// # Errors
///
/// Returns [`AgentError`] if authentication bootstrap or the configured input source fails.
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
    metrics.set_sample_tap(
        initial_cfg.sample_tap_enabled,
        initial_cfg.sample_tap_cap_per_schema,
    );
    let (config_tx, config_rx) = watch::channel(initial_cfg);
    let active_config_version = Arc::new(RwLock::new(initial_cfg_ver));
    let revoked = CancellationToken::new();

    let control_ctx = ControlContext {
        client: client.clone(),
        server_url: cli.server_url.clone(),
        agent_secret: creds.agent_secret.clone(),
        engine: engine.clone(),
        metrics: metrics.clone(),
        shutdown: shutdown.clone(),
        revoked: revoked.clone(),
    };
    let hb_state = HeartbeatState {
        config_tx: config_tx.clone(),
        active_config_version: active_config_version.clone(),
    };

    // Initial rule pull before opening any input source.
    sync_rules_once(&control_ctx, &config_rx).await;

    if revoked.is_cancelled() {
        return Ok(AgentExitReason::Revoked);
    }

    let (alert_tx, alert_rx) = mpsc::channel(4096);

    let dispatch_cfg = DispatcherConfig {
        client: client.clone(),
        server_url: cli.server_url.clone(),
        agent_secret: creds.agent_secret.clone(),
        config_rx: config_rx.clone(),
        metrics: metrics.clone(),
        shutdown: shutdown.clone(),
        revoked: revoked.clone(),
    };
    let dispatch_handle = tokio::spawn(run_dispatcher(dispatch_cfg, alert_rx));

    let rule_sync_handle = tokio::spawn(run_rule_sync_loop(control_ctx.clone(), config_rx.clone()));

    let hb_handle = tokio::spawn(run_heartbeat_loop(
        control_ctx.clone(),
        hb_state.clone(),
        config_rx.clone(),
    ));

    let source_runtime = SourceRuntime {
        engine: engine.clone(),
        metrics: metrics.clone(),
        alert_tx: alert_tx.clone(),
        shutdown: shutdown.clone(),
        revoked: revoked.clone(),
    };

    let source_res = match cli.source {
        SourceArg::Http => run_http_source(&cli.listen, source_runtime, http_ready_tx).await,
        SourceArg::File => {
            let res = run_file_source(
                FileSourceOptions {
                    path: cli.path.as_deref(),
                    is_stdin: false,
                    follow: cli.follow,
                    rate: cli.rate,
                },
                source_runtime,
            )
            .await;
            if res.is_ok() && !cli.follow && !revoked.is_cancelled() {
                shutdown.cancel();
            }
            res
        }
        SourceArg::Stdin => {
            let res = run_file_source(
                FileSourceOptions {
                    path: None,
                    is_stdin: true,
                    follow: false,
                    rate: cli.rate,
                },
                source_runtime,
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
                KinesisSourceOptions {
                    stream_name: stream,
                    region: cli.region.as_deref(),
                    iterator_type: cli.iterator_type,
                    checkpoint_file: cli.checkpoint_file.as_deref(),
                },
                source_runtime,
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
    send_heartbeat_once(&control_ctx, &hb_state, true).await;

    source_res?;
    Ok(AgentExitReason::GracefulShutdown)
}
