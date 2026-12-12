use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use hanabi_common::config::AgentConfig;
use hanabi_common::dto::{AlertBatchRequest, AlertEvent};
use reqwest::StatusCode;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::metrics::AgentMetrics;

#[derive(Default)]
pub struct AlertBuffer {
    queue: VecDeque<AlertEvent>,
}

impl AlertBuffer {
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

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_dispatcher(
    client: reqwest::Client,
    server_url: String,
    agent_secret: String,
    mut alert_rx: mpsc::Receiver<AlertEvent>,
    config_rx: watch::Receiver<AgentConfig>,
    metrics: Arc<AgentMetrics>,
    shutdown: CancellationToken,
    revoked: CancellationToken,
) {
    let mut buffer = AlertBuffer::default();
    let mut backoff = Duration::from_millis(500);
    let endpoint = format!("{}/api/v1/agents/alerts", server_url.trim_end_matches('/'));

    loop {
        let cfg = config_rx.borrow().clone();
        let flush_wait = Duration::from_millis(cfg.flush_interval_ms);

        tokio::select! {
            _ = revoked.cancelled() => {
                return;
            }
            _ = shutdown.cancelled() => {
                // Drain any buffered alerts still queued in channel, then flush within 5s.
                while let Ok(a) = alert_rx.try_recv() {
                    if buffer.push(a, cfg.buffer_cap) {
                        metrics.record_dropped_alert();
                    }
                }
                flush_on_shutdown(&client, &endpoint, &agent_secret, &mut buffer, cfg.batch_size, &revoked).await;
                return;
            }
            maybe_alert = alert_rx.recv() => {
                match maybe_alert {
                    Some(alert) => {
                        if buffer.push(alert, cfg.buffer_cap) {
                            metrics.record_dropped_alert();
                        }
                        while buffer.len() < cfg.batch_size {
                            match alert_rx.try_recv() {
                                Ok(next) => {
                                    if buffer.push(next, cfg.buffer_cap) {
                                        metrics.record_dropped_alert();
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        if buffer.len() >= cfg.batch_size
                            && !flush_once(&client, &endpoint, &agent_secret, &mut buffer, &cfg, &metrics, &revoked, &mut backoff).await
                        {
                            tokio::time::sleep(backoff).await;
                            backoff = (backoff * 2).min(Duration::from_secs(30));
                        }
                    }
                    None => {
                        flush_on_shutdown(&client, &endpoint, &agent_secret, &mut buffer, cfg.batch_size, &revoked).await;
                        return;
                    }
                }
            }
            _ = tokio::time::sleep(flush_wait), if !buffer.is_empty() => {
                if !flush_once(&client, &endpoint, &agent_secret, &mut buffer, &cfg, &metrics, &revoked, &mut backoff).await {
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn flush_once(
    client: &reqwest::Client,
    endpoint: &str,
    agent_secret: &str,
    buffer: &mut AlertBuffer,
    cfg: &AgentConfig,
    metrics: &AgentMetrics,
    revoked: &CancellationToken,
    backoff: &mut Duration,
) -> bool {
    while !buffer.is_empty() {
        let batch = buffer.pop_batch(cfg.batch_size);
        let req = AlertBatchRequest {
            alerts: batch.clone(),
        };
        match client
            .post(endpoint)
            .bearer_auth(agent_secret)
            .json(&req)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                *backoff = Duration::from_millis(500);
            }
            Ok(resp) if resp.status() == StatusCode::UNAUTHORIZED => {
                tracing::error!("received 401 Unauthorized from alert ingest; agent revoked");
                revoked.cancel();
                return false;
            }
            Ok(resp) => {
                let status = resp.status();
                let dropped = buffer.push_front_batch(batch, cfg.buffer_cap);
                for _ in 0..dropped {
                    metrics.record_dropped_alert();
                }
                metrics.set_degraded(format!("alert ingest HTTP {status}"));
                return false;
            }
            Err(err) => {
                let dropped = buffer.push_front_batch(batch, cfg.buffer_cap);
                for _ in 0..dropped {
                    metrics.record_dropped_alert();
                }
                metrics.set_degraded(format!("alert ingest unreachable: {err}"));
                return false;
            }
        }
    }
    true
}

async fn flush_on_shutdown(
    client: &reqwest::Client,
    endpoint: &str,
    agent_secret: &str,
    buffer: &mut AlertBuffer,
    batch_size: usize,
    revoked: &CancellationToken,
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
        let fut = client
            .post(endpoint)
            .bearer_auth(agent_secret)
            .json(&req)
            .send();
        match tokio::time::timeout(remaining, fut).await {
            Ok(Ok(resp)) if resp.status().is_success() => {}
            Ok(Ok(resp)) if resp.status() == StatusCode::UNAUTHORIZED => {
                revoked.cancel();
                break;
            }
            _ => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use serde_json::json;
    use uuid::Uuid;

    fn dummy_alert(title: &str) -> AlertEvent {
        AlertEvent {
            rule_id: Uuid::new_v4(),
            rule_title: title.to_string(),
            severity: "high".to_string(),
            detected_format: "json".to_string(),
            detected_schema: "ecs_windows".to_string(),
            matched_fields: json!({}),
            raw_event: json!({"title": title}),
            event_ts: Utc::now(),
        }
    }

    #[test]
    fn buffer_drops_oldest_when_full_and_pops_in_batches() {
        let mut buf = AlertBuffer::default();
        assert!(!buf.push(dummy_alert("a1"), 3));
        assert!(!buf.push(dummy_alert("a2"), 3));
        assert!(!buf.push(dummy_alert("a3"), 3));
        // 4th insert drops oldest ("a1")
        assert!(buf.push(dummy_alert("a4"), 3));
        assert_eq!(buf.len(), 3);

        let batch = buf.pop_batch(2);
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].rule_title, "a2");
        assert_eq!(batch[1].rule_title, "a3");
        assert_eq!(buf.len(), 1);
    }
}
