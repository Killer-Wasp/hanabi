use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_config::BehaviorVersion;
use aws_sdk_kinesis::Client as KinesisClient;
use aws_sdk_kinesis::types::ShardIteratorType;
use hanabi_common::dto::AlertEvent;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::cli::IteratorTypeArg;
use crate::engine::EngineHandle;
use crate::metrics::AgentMetrics;
use crate::sources::envelope::unwrap_payload;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckpointState {
    pub shards: HashMap<String, String>,
}

pub fn load_checkpoint(path: &Path) -> CheckpointState {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_checkpoint(path: &Path, state: &CheckpointState) {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(state)
        && let Err(err) = fs::write(path, json)
    {
        tracing::warn!(path = %path.display(), "failed to write Kinesis checkpoint: {err}");
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_kinesis_source(
    stream_name: &str,
    region: Option<&str>,
    iterator_type: IteratorTypeArg,
    checkpoint_file: Option<&Path>,
    engine: EngineHandle,
    metrics: Arc<AgentMetrics>,
    alert_tx: mpsc::Sender<AlertEvent>,
    shutdown: CancellationToken,
    revoked: CancellationToken,
) -> anyhow::Result<()> {
    let mut loader = aws_config::defaults(BehaviorVersion::latest());
    if let Some(reg) = region {
        loader = loader.region(aws_config::Region::new(reg.to_string()));
    }
    let sdk_cfg = loader.load().await;
    let client = KinesisClient::new(&sdk_cfg);

    let initial_ckpt = checkpoint_file.map(load_checkpoint).unwrap_or_default();
    let checkpoint = Arc::new(Mutex::new(initial_ckpt));
    let mut active_shards: HashSet<String> = HashSet::new();

    let mut refresh_ticker = tokio::time::interval(Duration::from_secs(30));

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = revoked.cancelled() => break,
            _ = refresh_ticker.tick() => {
                match list_all_shards(&client, stream_name).await {
                    Ok(shard_ids) => {
                        for shard_id in shard_ids {
                            if active_shards.insert(shard_id.clone()) {
                                let c = client.clone();
                                let stream = stream_name.to_string();
                                let eng = engine.clone();
                                let met = metrics.clone();
                                let tx = alert_tx.clone();
                                let ckpt = checkpoint.clone();
                                let ckpt_path = checkpoint_file.map(Path::to_path_buf);
                                let sd = shutdown.clone();
                                let rv = revoked.clone();
                                tokio::spawn(async move {
                                    read_shard_loop(
                                        c,
                                        stream,
                                        shard_id,
                                        iterator_type,
                                        ckpt,
                                        ckpt_path,
                                        eng,
                                        met,
                                        tx,
                                        sd,
                                        rv,
                                    )
                                    .await;
                                });
                            }
                        }
                    }
                    Err(err) => {
                        tracing::error!(stream = %stream_name, "failed to list Kinesis shards: {err}");
                        metrics.set_degraded(format!("kinesis list_shards error: {err}"));
                    }
                }
            }
        }
    }

    if let Some(path) = checkpoint_file
        && let Ok(guard) = checkpoint.lock()
    {
        save_checkpoint(path, &guard);
    }

    Ok(())
}

async fn list_all_shards(client: &KinesisClient, stream_name: &str) -> anyhow::Result<Vec<String>> {
    let mut shards = Vec::new();
    let mut next_token: Option<String> = None;

    loop {
        let mut req = client.list_shards().stream_name(stream_name);
        if let Some(ref tok) = next_token {
            req = req.next_token(tok);
        }
        let resp = req.send().await?;
        for s in resp.shards() {
            shards.push(s.shard_id().to_string());
        }
        next_token = resp.next_token().map(str::to_string);
        if next_token.is_none() {
            break;
        }
    }

    Ok(shards)
}

#[allow(clippy::too_many_arguments)]
async fn read_shard_loop(
    client: KinesisClient,
    stream_name: String,
    shard_id: String,
    iterator_type: IteratorTypeArg,
    checkpoint: Arc<Mutex<CheckpointState>>,
    checkpoint_path: Option<std::path::PathBuf>,
    engine: EngineHandle,
    metrics: Arc<AgentMetrics>,
    alert_tx: mpsc::Sender<AlertEvent>,
    shutdown: CancellationToken,
    revoked: CancellationToken,
) {
    let saved_seq = checkpoint
        .lock()
        .ok()
        .and_then(|g| g.shards.get(&shard_id).cloned());

    let mut iter_req = client
        .get_shard_iterator()
        .stream_name(&stream_name)
        .shard_id(&shard_id);

    if let Some(seq) = saved_seq {
        iter_req = iter_req
            .shard_iterator_type(ShardIteratorType::AfterSequenceNumber)
            .starting_sequence_number(seq);
    } else {
        let kind = match iterator_type {
            IteratorTypeArg::Latest => ShardIteratorType::Latest,
            IteratorTypeArg::TrimHorizon => ShardIteratorType::TrimHorizon,
        };
        iter_req = iter_req.shard_iterator_type(kind);
    }

    let mut shard_iterator = match iter_req.send().await {
        Ok(resp) => resp.shard_iterator().map(str::to_string),
        Err(err) => {
            tracing::error!(shard = %shard_id, "get_shard_iterator failed: {err}");
            metrics.set_degraded(format!("kinesis shard {shard_id}: {err}"));
            return;
        }
    };

    while let Some(iter) = shard_iterator.clone() {
        if shutdown.is_cancelled() || revoked.is_cancelled() {
            break;
        }

        let resp = match client.get_records().shard_iterator(&iter).limit(1000).send().await {
            Ok(r) => r,
            Err(err) => {
                tracing::warn!(shard = %shard_id, "get_records error: {err}");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };

        let mut last_seq: Option<String> = None;
        for record in resp.records() {
            last_seq = Some(record.sequence_number().to_string());
            let bytes = record.data().as_ref();
            match unwrap_payload(bytes) {
                Ok(lines) => {
                    for line in lines {
                        let alerts = engine.evaluate_line(&line, &metrics);
                        for alert in alerts {
                            if alert_tx.send(alert).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(shard = %shard_id, "failed to unwrap record payload: {err}");
                    metrics.record_event("binary", "unknown", true);
                }
            }
        }

        if let Some(seq) = last_seq
            && let Ok(mut guard) = checkpoint.lock()
        {
            guard.shards.insert(shard_id.clone(), seq);
            if let Some(ref path) = checkpoint_path {
                save_checkpoint(path, &guard);
            }
        }

        shard_iterator = resp.next_shard_iterator().map(str::to_string);
        if resp.records().is_empty() {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = revoked.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn checkpoint_round_trip() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("ckpt.json");

        assert!(load_checkpoint(&path).shards.is_empty());

        let mut state = CheckpointState::default();
        state
            .shards
            .insert("shardId-000000000000".into(), "496420001".into());
        save_checkpoint(&path, &state);

        let loaded = load_checkpoint(&path);
        assert_eq!(loaded, state);
    }
}
