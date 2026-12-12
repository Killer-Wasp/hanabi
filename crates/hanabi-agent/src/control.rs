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

pub async fn sync_rules_once(
    client: &reqwest::Client,
    server_url: &str,
    agent_secret: &str,
    engine: &EngineHandle,
    config_rx: &watch::Receiver<AgentConfig>,
    metrics: &AgentMetrics,
    revoked: &CancellationToken,
) {
    let endpoint = format!("{}/api/v1/agents/rules", server_url.trim_end_matches('/'));
    let current_etag = engine.current_rule_version();

    let mut req = client.get(&endpoint).bearer_auth(agent_secret);
    if !current_etag.is_empty() {
        req = req.header(IF_NONE_MATCH, format!("\"{current_etag}\""));
    }

    match req.send().await {
        Ok(resp) if resp.status() == StatusCode::NOT_MODIFIED => {}
        Ok(resp) if resp.status() == StatusCode::UNAUTHORIZED => {
            tracing::error!("rule sync received 401 Unauthorized; agent revoked");
            revoked.cancel();
        }
        Ok(resp) if resp.status().is_success() => {
            let bundle: RuleBundleResponse = match resp.json().await {
                Ok(b) => b,
                Err(err) => {
                    metrics.set_degraded(format!("invalid rule bundle JSON: {err}"));
                    return;
                }
            };

            let enable_correlation = config_rx.borrow().enable_correlation;
            let engine_clone = engine.clone();
            let compile_res = tokio::task::spawn_blocking(move || {
                engine_clone.reload_bundle(bundle.etag, bundle.rules, enable_correlation)
            })
            .await;

            match compile_res {
                Ok(Ok(())) => {
                    metrics.clear_degraded();
                }
                Ok(Err(err)) => {
                    tracing::error!("rule hot-reload failed (retaining previous engine): {err}");
                    metrics.set_degraded(format!("rule compile error: {err}"));
                }
                Err(err) => {
                    metrics.set_degraded(format!("rule compile task panicked: {err}"));
                }
            }
        }
        Ok(resp) => {
            metrics.set_degraded(format!("rule sync HTTP {}", resp.status()));
        }
        Err(err) => {
            metrics.set_degraded(format!("rule sync error: {err}"));
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_rule_sync_loop(
    client: reqwest::Client,
    server_url: String,
    agent_secret: String,
    engine: EngineHandle,
    mut config_rx: watch::Receiver<AgentConfig>,
    metrics: Arc<AgentMetrics>,
    shutdown: CancellationToken,
    revoked: CancellationToken,
) {
    loop {
        let sync_secs = config_rx.borrow().sync_interval_secs;
        let sleep_dur = Duration::from_secs(sync_secs);

        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = revoked.cancelled() => return,
            res = config_rx.changed() => {
                if res.is_err() {
                    return;
                }
            }
            _ = tokio::time::sleep(sleep_dur) => {
                sync_rules_once(
                    &client,
                    &server_url,
                    &agent_secret,
                    &engine,
                    &config_rx,
                    &metrics,
                    &revoked,
                ).await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn send_heartbeat_once(
    client: &reqwest::Client,
    server_url: &str,
    agent_secret: &str,
    engine: &EngineHandle,
    config_tx: &watch::Sender<AgentConfig>,
    active_config_version: &RwLock<String>,
    metrics: &AgentMetrics,
    revoked: &CancellationToken,
    force_offline: bool,
) {
    let endpoint = format!("{}/api/v1/agents/heartbeat", server_url.trim_end_matches('/'));
    let snap = metrics.snapshot(force_offline);
    let current_cfg_ver = active_config_version
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();

    let req = HeartbeatRequest {
        reported_status: snap.reported_status,
        uptime_secs: snap.uptime_secs,
        binary_version: env!("CARGO_PKG_VERSION").to_string(),
        config_version: current_cfg_ver,
        rule_version: engine.current_rule_version(),
        eps: snap.eps,
        alerts_per_min: snap.alerts_per_min,
        events_total: snap.events_total,
        alerts_total: snap.alerts_total,
        dropped_alerts: snap.dropped_alerts,
        parse_errors: snap.parse_errors,
        format_counts: snap.format_counts,
        schema_counts: snap.schema_counts,
        last_error: snap.last_error,
    };

    match client
        .post(&endpoint)
        .bearer_auth(agent_secret)
        .json(&req)
        .send()
        .await
    {
        Ok(resp) if resp.status() == StatusCode::UNAUTHORIZED => {
            if !force_offline {
                tracing::error!("heartbeat received 401 Unauthorized; agent revoked");
                revoked.cancel();
            }
        }
        Ok(resp) if resp.status().is_success() => {
            if force_offline {
                return;
            }
            if let Ok(hb) = resp.json::<HeartbeatResponse>().await
                && let Some(new_cfg) = hb.config
            {
                let old_corr = config_tx.borrow().enable_correlation;
                let new_corr = new_cfg.enable_correlation;
                let _ = config_tx.send(new_cfg);
                if let Ok(mut guard) = active_config_version.write() {
                    *guard = hb.config_version;
                }
                if old_corr != new_corr {
                    let eng = engine.clone();
                    match tokio::task::spawn_blocking(move || {
                        eng.recompile_for_correlation(new_corr)
                    })
                    .await
                    {
                        Ok(Ok(())) => metrics.clear_degraded(),
                        Ok(Err(e)) => {
                            metrics.set_degraded(format!("correlation recompile error: {e}"));
                        }
                        Err(e) => {
                            metrics.set_degraded(format!("correlation recompile panic: {e}"));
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

#[allow(clippy::too_many_arguments)]
pub async fn run_heartbeat_loop(
    client: reqwest::Client,
    server_url: String,
    agent_secret: String,
    engine: EngineHandle,
    config_tx: watch::Sender<AgentConfig>,
    mut config_rx: watch::Receiver<AgentConfig>,
    active_config_version: Arc<RwLock<String>>,
    metrics: Arc<AgentMetrics>,
    shutdown: CancellationToken,
    revoked: CancellationToken,
) {
    loop {
        let hb_secs = config_rx.borrow().heartbeat_interval_secs;
        let sleep_dur = Duration::from_secs(hb_secs);

        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = revoked.cancelled() => return,
            res = config_rx.changed() => {
                if res.is_err() {
                    return;
                }
            }
            _ = tokio::time::sleep(sleep_dur) => {
                send_heartbeat_once(
                    &client,
                    &server_url,
                    &agent_secret,
                    &engine,
                    &config_tx,
                    &active_config_version,
                    &metrics,
                    &revoked,
                    false,
                ).await;
            }
        }
    }
}
