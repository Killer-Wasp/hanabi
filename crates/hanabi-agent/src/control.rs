use std::sync::{Arc, RwLock};
use std::time::Duration;

use hanabi_common::config::AgentConfig;
use hanabi_common::dto::{HeartbeatRequest, HeartbeatResponse, RuleBundleResponse};
use reqwest::StatusCode;
use reqwest::header::IF_NONE_MATCH;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::engine::EngineHandle;
use crate::metrics::AgentMetrics;

/// Shared runtime context for control-plane rule sync and heartbeat loops.
#[derive(Clone)]
pub struct ControlContext {
    /// HTTP client used to talk to `hanabi-server`.
    pub client: reqwest::Client,
    /// Base URL of `hanabi-server`.
    pub server_url: String,
    /// Agent bearer secret issued during enrollment.
    pub agent_secret: String,
    /// Atomic detection engine handle.
    pub engine: EngineHandle,
    /// Shared telemetry and health metrics.
    pub metrics: Arc<AgentMetrics>,
    /// Token cancelled when the agent is shutting down gracefully.
    pub shutdown: CancellationToken,
    /// Token cancelled when the server revokes the agent with HTTP 401.
    pub revoked: CancellationToken,
}

/// Shared state tracking agent configuration updates across heartbeats.
#[derive(Clone)]
pub struct HeartbeatState {
    /// Watch sender broadcasting updated `AgentConfig` values.
    pub config_tx: watch::Sender<AgentConfig>,
    /// Current effective configuration version string.
    pub active_config_version: Arc<RwLock<String>>,
}

/// Performs a single conditional rule-bundle pull (`If-None-Match`) and hot-reloads the engine.
pub async fn sync_rules_once(ctx: &ControlContext, config_rx: &watch::Receiver<AgentConfig>) {
    let endpoint = format!(
        "{}/api/v1/agents/rules",
        ctx.server_url.trim_end_matches('/')
    );
    let current_etag = ctx.engine.current_rule_version();

    let mut req = ctx.client.get(&endpoint).bearer_auth(&ctx.agent_secret);
    if !current_etag.is_empty() {
        req = req.header(IF_NONE_MATCH, format!("\"{current_etag}\""));
    }

    match req.send().await {
        Ok(resp) if resp.status() == StatusCode::NOT_MODIFIED => {}
        Ok(resp) if resp.status() == StatusCode::UNAUTHORIZED => {
            tracing::error!("rule sync received 401 Unauthorized; agent revoked");
            ctx.revoked.cancel();
        }
        Ok(resp) if resp.status().is_success() => {
            let bundle: RuleBundleResponse = match resp.json().await {
                Ok(b) => b,
                Err(err) => {
                    ctx.metrics
                        .set_degraded(format!("invalid rule bundle JSON: {err}"));
                    return;
                }
            };

            let enable_correlation = config_rx.borrow().enable_correlation;
            let engine_clone = ctx.engine.clone();
            let compile_res = tokio::task::spawn_blocking(move || {
                engine_clone.reload_bundle_with_routing(
                    bundle.etag,
                    bundle.rules,
                    enable_correlation,
                    bundle.pipeline_routing,
                )
            })
            .await;

            match compile_res {
                Ok(Ok(())) => {
                    ctx.metrics.clear_degraded();
                }
                Ok(Err(err)) => {
                    tracing::error!("rule hot-reload failed (retaining previous engine): {err}");
                    ctx.metrics
                        .set_degraded(format!("rule compile error: {err}"));
                }
                Err(err) => {
                    ctx.metrics
                        .set_degraded(format!("rule compile task panicked: {err}"));
                }
            }
        }
        Ok(resp) => {
            ctx.metrics
                .set_degraded(format!("rule sync HTTP {}", resp.status()));
        }
        Err(err) => {
            ctx.metrics.set_degraded(format!("rule sync error: {err}"));
        }
    }
}

/// Runs the periodic rule-bundle synchronization loop until shutdown or revocation.
pub async fn run_rule_sync_loop(ctx: ControlContext, mut config_rx: watch::Receiver<AgentConfig>) {
    loop {
        let sync_secs = config_rx.borrow().sync_interval_secs;
        let sleep_dur = Duration::from_secs(sync_secs);

        tokio::select! {
            _ = ctx.shutdown.cancelled() => return,
            _ = ctx.revoked.cancelled() => return,
            res = config_rx.changed() => {
                if res.is_err() {
                    return;
                }
            }
            _ = tokio::time::sleep(sleep_dur) => {
                sync_rules_once(&ctx, &config_rx).await;
            }
        }
    }
}

/// Sends a single heartbeat to `hanabi-server` and applies any returned configuration updates.
pub async fn send_heartbeat_once(ctx: &ControlContext, hb: &HeartbeatState, force_offline: bool) {
    let endpoint = format!(
        "{}/api/v1/agents/heartbeat",
        ctx.server_url.trim_end_matches('/')
    );
    let snap = ctx.metrics.snapshot(force_offline);
    let current_cfg_ver = hb
        .active_config_version
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();

    let sample_taps = if force_offline {
        Vec::new()
    } else {
        ctx.metrics.drain_sample_taps(20)
    };

    let req = HeartbeatRequest {
        reported_status: snap.reported_status,
        uptime_secs: snap.uptime_secs,
        binary_version: env!("CARGO_PKG_VERSION").to_string(),
        config_version: current_cfg_ver,
        rule_version: ctx.engine.current_rule_version(),
        eps: snap.eps,
        alerts_per_min: snap.alerts_per_min,
        events_total: snap.events_total,
        alerts_total: snap.alerts_total,
        dropped_alerts: snap.dropped_alerts,
        parse_errors: snap.parse_errors,
        format_counts: snap.format_counts,
        schema_counts: snap.schema_counts,
        schema_parse_errors: snap.schema_parse_errors,
        schema_eps: snap.schema_eps,
        schema_fields: snap.schema_fields,
        discovered_sources: snap.discovered_sources,
        sample_taps,
        last_error: snap.last_error,
    };

    match ctx
        .client
        .post(&endpoint)
        .bearer_auth(&ctx.agent_secret)
        .json(&req)
        .send()
        .await
    {
        Ok(resp) if resp.status() == StatusCode::UNAUTHORIZED => {
            if !force_offline {
                tracing::error!("heartbeat received 401 Unauthorized; agent revoked");
                ctx.revoked.cancel();
            }
        }
        Ok(resp) if resp.status().is_success() => {
            if force_offline {
                return;
            }
            if let Ok(hb_resp) = resp.json::<HeartbeatResponse>().await
                && let Some(new_cfg) = hb_resp.config
            {
                let old_corr = hb.config_tx.borrow().enable_correlation;
                let new_corr = new_cfg.enable_correlation;
                ctx.metrics.set_sample_tap(
                    new_cfg.sample_tap_enabled,
                    new_cfg.sample_tap_cap_per_schema,
                );
                let _ = hb.config_tx.send(new_cfg);
                if let Ok(mut guard) = hb.active_config_version.write() {
                    *guard = hb_resp.config_version;
                }
                if old_corr != new_corr {
                    let eng = ctx.engine.clone();
                    match tokio::task::spawn_blocking(move || {
                        eng.recompile_for_correlation(new_corr)
                    })
                    .await
                    {
                        Ok(Ok(())) => ctx.metrics.clear_degraded(),
                        Ok(Err(e)) => {
                            ctx.metrics
                                .set_degraded(format!("correlation recompile error: {e}"));
                        }
                        Err(e) => {
                            ctx.metrics
                                .set_degraded(format!("correlation recompile panic: {e}"));
                        }
                    }
                }
            }
        }
        Ok(resp) => {
            tracing::warn!("heartbeat HTTP {}", resp.status());
        }
        Err(err) => {
            tracing::warn!("heartbeat error: {err}");
        }
    }
}

/// Runs the periodic heartbeat loop until shutdown or revocation.
pub async fn run_heartbeat_loop(
    ctx: ControlContext,
    hb: HeartbeatState,
    mut config_rx: watch::Receiver<AgentConfig>,
) {
    loop {
        let hb_secs = config_rx.borrow().heartbeat_interval_secs;
        let sleep_dur = Duration::from_secs(hb_secs);

        tokio::select! {
            _ = ctx.shutdown.cancelled() => return,
            _ = ctx.revoked.cancelled() => return,
            res = config_rx.changed() => {
                if res.is_err() {
                    return;
                }
            }
            _ = tokio::time::sleep(sleep_dur) => {
                send_heartbeat_once(&ctx, &hb, false).await;
            }
        }
    }
}
