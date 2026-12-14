use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_config::BehaviorVersion;
use aws_sdk_kinesis::Client as KinesisClient;
use aws_sdk_kinesis::types::ShardIteratorType;
use serde::{Deserialize, Serialize};

use crate::cli::IteratorTypeArg;
use crate::sources::SourceRuntime;
use crate::sources::envelope::unwrap_payload;

/// Persisted Kinesis shard sequence number checkpoints.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckpointState {
    /// Map of Kinesis shard ID to the last processed record sequence number.
    pub shards: HashMap<String, String>,
}

/// Loads Kinesis shard checkpoints from `path`, returning an empty state if missing or invalid.
pub fn load_checkpoint(path: &Path) -> CheckpointState {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Saves Kinesis shard checkpoints to `path`, logging a warning if writing fails.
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

/// Options configuring the AWS Kinesis Data Stream consumer.
#[derive(Debug, Clone, Copy)]
pub struct KinesisSourceOptions<'a> {
    /// Kinesis stream name to consume.
    pub stream_name: &'a str,
    /// Optional AWS region override.
    pub region: Option<&'a str>,
    /// Starting shard iterator position when no checkpoint exists.
    pub iterator_type: IteratorTypeArg,
    /// Optional path to persist per-shard sequence number checkpoints.
    pub checkpoint_file: Option<&'a Path>,
}

struct ShardReadContext {
    stream_name: String,
    shard_id: String,
    iterator_type: IteratorTypeArg,
    checkpoint: Arc<Mutex<CheckpointState>>,
    checkpoint_path: Option<std::path::PathBuf>,
}

/// Consumes records across all shards of a Kinesis stream until shutdown or revocation.
///
/// # Errors
///
/// Returns an error if initial AWS SDK setup or final checkpoint handling fails.
pub async fn run_kinesis_source(
    opts: KinesisSourceOptions<'_>,
    runtime: SourceRuntime,
) -> anyhow::Result<()> {
    let mut loader = aws_config::defaults(BehaviorVersion::latest());
    if let Some(reg) = opts.region {
        loader = loader.region(aws_config::Region::new(reg.to_string()));
    }
    let sdk_cfg = loader.load().await;
    let client = KinesisClient::new(&sdk_cfg);

    let initial_ckpt = opts
        .checkpoint_file
        .map(load_checkpoint)
        .unwrap_or_default();
    let checkpoint = Arc::new(Mutex::new(initial_ckpt));
    let mut active_shards: HashSet<String> = HashSet::new();

    let mut refresh_ticker = tokio::time::interval(Duration::from_secs(30));

    loop {
        tokio::select! {
            _ = runtime.shutdown.cancelled() => break,
            _ = runtime.revoked.cancelled() => break,
            _ = refresh_ticker.tick() => {
                match list_all_shards(&client, opts.stream_name).await {
                    Ok(shard_ids) => {
                        for shard_id in shard_ids {
                            if active_shards.insert(shard_id.clone()) {
                                let c = client.clone();
                                let ctx = ShardReadContext {
                                    stream_name: opts.stream_name.to_string(),
                                    shard_id,
                                    iterator_type: opts.iterator_type,
                                    checkpoint: checkpoint.clone(),
                                    checkpoint_path: opts.checkpoint_file.map(Path::to_path_buf),
                                };
                                let rt = runtime.clone();
                                tokio::spawn(async move {
                                    read_shard_loop(c, ctx, rt).await;
                                });
                            }
                        }
                    }
                    Err(err) => {
                        tracing::error!(stream = %opts.stream_name, "failed to list Kinesis shards: {err}");
                        runtime.metrics.set_degraded(format!("kinesis list_shards error: {err}"));
                    }
                }
            }
        }
    }

    if let Some(path) = opts.checkpoint_file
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

async fn read_shard_loop(client: KinesisClient, ctx: ShardReadContext, runtime: SourceRuntime) {
    let saved_seq = ctx
        .checkpoint
        .lock()
        .ok()
        .and_then(|g| g.shards.get(&ctx.shard_id).cloned());

    let mut iter_req = client
        .get_shard_iterator()
        .stream_name(&ctx.stream_name)
        .shard_id(&ctx.shard_id);

    if let Some(seq) = saved_seq {
        iter_req = iter_req
            .shard_iterator_type(ShardIteratorType::AfterSequenceNumber)
            .starting_sequence_number(seq);
    } else {
        let kind = match ctx.iterator_type {
            IteratorTypeArg::Latest => ShardIteratorType::Latest,
            IteratorTypeArg::TrimHorizon => ShardIteratorType::TrimHorizon,
        };
        iter_req = iter_req.shard_iterator_type(kind);
    }

    let mut shard_iterator = match iter_req.send().await {
        Ok(resp) => resp.shard_iterator().map(str::to_string),
        Err(err) => {
            tracing::error!(shard = %ctx.shard_id, "get_shard_iterator failed: {err}");
            runtime
                .metrics
                .set_degraded(format!("kinesis shard {}: {err}", ctx.shard_id));
            return;
        }
    };

    while let Some(iter) = shard_iterator.clone() {
        if runtime.shutdown.is_cancelled() || runtime.revoked.is_cancelled() {
            break;
        }

        let resp = match client
            .get_records()
            .shard_iterator(&iter)
            .limit(1000)
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                tracing::warn!(shard = %ctx.shard_id, "get_records error: {err}");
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
                        let alerts = runtime.engine.evaluate_line(&line, &runtime.metrics);
                        for alert in alerts {
                            if runtime.alert_tx.send(alert).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(shard = %ctx.shard_id, "failed to unwrap record payload: {err}");
                    runtime.metrics.record_event("binary", "unknown", true);
                }
            }
        }

        if let Some(seq) = last_seq
            && let Ok(mut guard) = ctx.checkpoint.lock()
        {
            guard.shards.insert(ctx.shard_id.clone(), seq);
            if let Some(ref path) = ctx.checkpoint_path {
                save_checkpoint(path, &guard);
            }
        }

        shard_iterator = resp.next_shard_iterator().map(str::to_string);
        if resp.records().is_empty() {
            tokio::select! {
                _ = runtime.shutdown.cancelled() => break,
                _ = runtime.revoked.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            }
        }
    }
}
