use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use hanabi_common::config::AgentConfig;
use hanabi_common::dto::{AlertBatchRequest, AlertEvent};
use reqwest::StatusCode;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::metrics::AgentMetrics;

/// Bounded FIFO alert buffer that evicts the oldest entries when capacity is exceeded.
#[derive(Default)]
pub struct AlertBuffer {
    queue: VecDeque<AlertEvent>,
}

impl AlertBuffer {
    /// Pushes `alert` onto the back of the buffer, evicting oldest entries to stay within `cap`.
    ///
    /// Returns `true` if at least one older alert was dropped.
    pub fn push(&mut self, alert: AlertEvent, cap: usize) -> bool {
        let cap = cap.max(1);
        let mut dropped = false;
        while self.queue.len() >= cap {
            self.queue.pop_front();
            dropped = true;
        }
        self.queue.push_back(alert);
        dropped
    }

    /// Removes and returns up to `max_batch` alerts from the front of the buffer.
    pub fn pop_batch(&mut self, max_batch: usize) -> Vec<AlertEvent> {
        let count = max_batch.max(1).min(self.queue.len());
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            if let Some(item) = self.queue.pop_front() {
                out.push(item);
            }
        }
        out
    }

    /// Re-queues a failed `batch` at the front of the buffer while enforcing `cap`.
    ///
    /// Returns the number of alerts dropped to satisfy `cap`.
    pub fn push_front_batch(&mut self, batch: Vec<AlertEvent>, cap: usize) -> usize {
        let cap = cap.max(1);
        let mut dropped = 0usize;
        for item in batch.into_iter().rev() {
            if self.queue.len() >= cap {
                // Keep newer items; drop oldest from the tail/front as needed.
                self.queue.pop_front();
                dropped += 1;
            }
            self.queue.push_front(item);
        }
        dropped
    }

    /// Returns the number of alerts currently buffered.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Returns `true` when no alerts are buffered.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

/// Configuration and shared handles for the alert batch dispatcher task.
pub struct DispatcherConfig {
    /// HTTP client used to post alert batches to `hanabi-server`.
    pub client: reqwest::Client,
    /// Base URL of `hanabi-server`.
    pub server_url: String,
    /// Agent bearer secret issued during enrollment.
    pub agent_secret: String,
    /// Watch receiver supplying current batch size, buffer cap, and flush interval.
    pub config_rx: watch::Receiver<AgentConfig>,
    /// Shared telemetry and health metrics.
    pub metrics: Arc<AgentMetrics>,
    /// Token cancelled when the agent is shutting down gracefully.
    pub shutdown: CancellationToken,
    /// Token cancelled when the server revokes the agent with HTTP 401.
    pub revoked: CancellationToken,
}

/// Runs the alert batching and dispatch loop until shutdown or revocation.
pub async fn run_dispatcher(cfg: DispatcherConfig, mut alert_rx: mpsc::Receiver<AlertEvent>) {
    let mut buffer = AlertBuffer::default();
    let mut backoff = Duration::from_millis(500);
    let endpoint = format!(
        "{}/api/v1/agents/alerts",
        cfg.server_url.trim_end_matches('/')
    );

    loop {
        let agent_cfg = cfg.config_rx.borrow().clone();
        let flush_wait = Duration::from_millis(agent_cfg.flush_interval_ms);

        tokio::select! {
            _ = cfg.revoked.cancelled() => {
                return;
            }
            _ = cfg.shutdown.cancelled() => {
                // Drain any buffered alerts still queued in channel, then flush within 5s.
                while let Ok(a) = alert_rx.try_recv() {
                    if buffer.push(a, agent_cfg.buffer_cap) {
                        cfg.metrics.record_dropped_alert();
                    }
                }
                flush_on_shutdown(&cfg, &endpoint, &mut buffer, agent_cfg.batch_size).await;
                return;
            }
            maybe_alert = alert_rx.recv() => {
                match maybe_alert {
                    Some(alert) => {
                        if buffer.push(alert, agent_cfg.buffer_cap) {
                            cfg.metrics.record_dropped_alert();
                        }
                        while buffer.len() < agent_cfg.batch_size {
                            match alert_rx.try_recv() {
                                Ok(next) => {
                                    if buffer.push(next, agent_cfg.buffer_cap) {
                                        cfg.metrics.record_dropped_alert();
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        if buffer.len() >= agent_cfg.batch_size
                            && !flush_once(&cfg, &endpoint, &mut buffer, &agent_cfg, &mut backoff).await
                        {
                            tokio::time::sleep(backoff).await;
                            backoff = (backoff * 2).min(Duration::from_secs(30));
                        }
                    }
                    None => {
                        flush_on_shutdown(&cfg, &endpoint, &mut buffer, agent_cfg.batch_size).await;
                        return;
                    }
                }
            }
            _ = tokio::time::sleep(flush_wait), if !buffer.is_empty() => {
                if !flush_once(&cfg, &endpoint, &mut buffer, &agent_cfg, &mut backoff).await {
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
    }
}

async fn flush_once(
    cfg: &DispatcherConfig,
    endpoint: &str,
    buffer: &mut AlertBuffer,
    agent_cfg: &AgentConfig,
    backoff: &mut Duration,
) -> bool {
    while !buffer.is_empty() {
        let batch = buffer.pop_batch(agent_cfg.batch_size);
        let req = AlertBatchRequest {
            alerts: batch.clone(),
        };
        match cfg
            .client
            .post(endpoint)
            .bearer_auth(&cfg.agent_secret)
            .json(&req)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                *backoff = Duration::from_millis(500);
            }
            Ok(resp) if resp.status() == StatusCode::UNAUTHORIZED => {
                tracing::error!("received 401 Unauthorized from alert ingest; agent revoked");
                cfg.revoked.cancel();
                return false;
            }
            Ok(resp) => {
                let status = resp.status();
                let dropped = buffer.push_front_batch(batch, agent_cfg.buffer_cap);
                for _ in 0..dropped {
                    cfg.metrics.record_dropped_alert();
                }
                cfg.metrics
                    .set_degraded(format!("alert ingest HTTP {status}"));
                return false;
            }
            Err(err) => {
                let dropped = buffer.push_front_batch(batch, agent_cfg.buffer_cap);
                for _ in 0..dropped {
                    cfg.metrics.record_dropped_alert();
                }
                cfg.metrics
                    .set_degraded(format!("alert ingest unreachable: {err}"));
                return false;
            }
        }
    }
    true
}

async fn flush_on_shutdown(
    cfg: &DispatcherConfig,
    endpoint: &str,
    buffer: &mut AlertBuffer,
    batch_size: usize,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !buffer.is_empty() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            tracing::warn!(
                remaining_alerts = buffer.len(),
                "shutdown flush reached 5s timeout"
            );
            break;
        }
        let batch = buffer.pop_batch(batch_size);
        let req = AlertBatchRequest { alerts: batch };
        let fut = cfg
            .client
            .post(endpoint)
            .bearer_auth(&cfg.agent_secret)
            .json(&req)
            .send();
        match tokio::time::timeout(remaining, fut).await {
            Ok(Ok(resp)) if resp.status().is_success() => {}
            Ok(Ok(resp)) if resp.status() == StatusCode::UNAUTHORIZED => {
                cfg.revoked.cancel();
                break;
            }
            _ => break,
        }
    }
}
