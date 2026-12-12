use std::time::Duration;

use chrono::Utc;
use hanabi_common::dto::{AlertRecord, ClusterSummary, SinkTestResponse, SinkType};
use reqwest::header::AUTHORIZATION;
use serde_json::json;
use sqlx_postgres::PgPool;
use tokio::sync::mpsc;

use crate::db::sinks::{SinkRecord, list_matching_enabled_sinks};

/// Payload enqueued for asynchronous outbound sink delivery on newly opened alert clusters.
#[derive(Debug, Clone)]
pub struct SinkDeliveryJob {
    /// Newly created alert cluster summary.
    pub cluster: ClusterSummary,
    /// Triggering alert record.
    pub alert: AlertRecord,
}

/// Spawns the background sink delivery worker and returns its job channel sender.
pub fn spawn_sinks_worker(pool: PgPool, client: reqwest::Client) -> mpsc::Sender<SinkDeliveryJob> {
    let (tx, mut rx) = mpsc::channel::<SinkDeliveryJob>(1024);

    tokio::spawn(async move {
        while let Some(job) = rx.recv().await {
            let pool_clone = pool.clone();
            let client_clone = client.clone();
            tokio::spawn(async move {
                deliver_job(&pool_clone, &client_clone, &job).await;
            });
        }
    });

    tx
}

async fn deliver_job(pool: &PgPool, client: &reqwest::Client, job: &SinkDeliveryJob) {
    let sinks = match list_matching_enabled_sinks(pool, &job.cluster.severity).await {
        Ok(s) => s,
        Err(err) => {
            tracing::error!("failed to load sinks for alert delivery: {err:?}");
            return;
        }
    };

    for sink in sinks {
        let payload = build_sink_payload(&sink, job);
        let mut backoff = Duration::from_millis(250);
        for attempt in 1..=3 {
            let mut req = client.post(&sink.summary.endpoint_url).json(&payload);
            if !sink.auth_header.trim().is_empty() {
                req = req.header(AUTHORIZATION, sink.auth_header.trim());
            }
            match req.send().await {
                Ok(resp) if resp.status().is_success() => break,
                Ok(resp) => {
                    tracing::warn!(
                        sink = %sink.summary.name,
                        status = %resp.status(),
                        attempt,
                        "sink delivery returned non-success status"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        sink = %sink.summary.name,
                        attempt,
                        "sink delivery error: {err}"
                    );
                }
            }
            if attempt < 3 {
                tokio::time::sleep(backoff).await;
                backoff *= 2;
            }
        }
    }
}

fn build_sink_payload(sink: &SinkRecord, job: &SinkDeliveryJob) -> serde_json::Value {
    match sink.summary.sink_type {
        SinkType::Webhook => json!({
            "text": format!(
                "[Hanabi][{}] {} on {} ({}/{})",
                job.cluster.severity.to_uppercase(),
                job.cluster.rule_title,
                job.cluster.entity_key,
                job.cluster.detected_format,
                job.cluster.detected_schema
            ),
            "cluster": job.cluster,
            "matched_fields": job.alert.matched_fields,
            "raw_event": job.alert.raw_event,
        }),
        SinkType::SplunkHec => json!({
            "time": job.alert.event_ts.timestamp(),
            "host": job.cluster.entity_key,
            "source": "hanabi",
            "sourcetype": "hanabi:alert",
            "event": {
                "cluster": job.cluster,
                "agent_id": job.alert.agent_id,
                "matched_fields": job.alert.matched_fields,
                "raw_event": job.alert.raw_event,
            }
        }),
    }
}

/// Dispatches a synthetic connectivity test payload to `sink` and reports the HTTP outcome.
pub async fn send_test_sink(client: &reqwest::Client, sink: &SinkRecord) -> SinkTestResponse {
    let payload = match sink.summary.sink_type {
        SinkType::Webhook => json!({
            "text": format!("[Hanabi] Test alert for sink '{}'", sink.summary.name),
            "test": true,
            "timestamp": Utc::now().to_rfc3339(),
        }),
        SinkType::SplunkHec => json!({
            "time": Utc::now().timestamp(),
            "source": "hanabi",
            "sourcetype": "hanabi:test",
            "event": {
                "message": format!("Hanabi connectivity test for sink '{}'", sink.summary.name),
                "test": true,
            }
        }),
    };

    let mut req = client.post(&sink.summary.endpoint_url).json(&payload);
    if !sink.auth_header.trim().is_empty() {
        req = req.header(AUTHORIZATION, sink.auth_header.trim());
    }

    match req.send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let ok = resp.status().is_success();
            let err = if ok {
                None
            } else {
                Some(format!("HTTP {code}"))
            };
            SinkTestResponse {
                success: ok,
                status_code: Some(code),
                error: err,
            }
        }
        Err(err) => SinkTestResponse {
            success: false,
            status_code: None,
            error: Some(err.to_string()),
        },
    }
}
