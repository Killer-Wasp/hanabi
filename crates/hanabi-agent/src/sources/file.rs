use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hanabi_common::dto::AlertEvent;
use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::engine::EngineHandle;
use crate::metrics::AgentMetrics;

pub async fn run_file_source(
    path: Option<&Path>,
    is_stdin: bool,
    follow: bool,
    rate: Option<u64>,
    engine: EngineHandle,
    metrics: Arc<AgentMetrics>,
    alert_tx: mpsc::Sender<AlertEvent>,
    shutdown: CancellationToken,
    revoked: CancellationToken,
) -> anyhow::Result<()> {
    let interval = rate.and_then(|r| {
        if r > 0 {
            Some(Duration::from_nanos(1_000_000_000 / r))
        } else {
            None
        }
    });

    if is_stdin {
        let mut reader = BufReader::new(tokio::io::stdin());
        let mut line = String::new();
        loop {
            line.clear();
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = revoked.cancelled() => break,
                res = reader.read_line(&mut line) => {
                    let n = res?;
                    if n == 0 {
                        break;
                    }
                    process_one_line(&line, &engine, &metrics, &alert_tx, &shutdown, &revoked).await;
                    if let Some(d) = interval {
                        tokio::time::sleep(d).await;
                    }
                }
            }
        }
        return Ok(());
    }

    let file_path = path.ok_or_else(|| anyhow::anyhow!("--path is required for --source file"))?;
    let file = File::open(file_path).await?;
    let mut reader = BufReader::new(file);
    let mut line = String::new();

    loop {
        line.clear();
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = revoked.cancelled() => break,
            res = reader.read_line(&mut line) => {
                let n = res?;
                if n == 0 {
                    if follow {
                        tokio::select! {
                            _ = shutdown.cancelled() => break,
                            _ = revoked.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_millis(200)) => continue,
                        }
                    } else {
                        break;
                    }
                }
                process_one_line(&line, &engine, &metrics, &alert_tx, &shutdown, &revoked).await;
                if let Some(d) = interval {
                    tokio::time::sleep(d).await;
                }
            }
        }
    }

    Ok(())
}

async fn process_one_line(
    line: &str,
    engine: &EngineHandle,
    metrics: &AgentMetrics,
    alert_tx: &mpsc::Sender<AlertEvent>,
    shutdown: &CancellationToken,
    revoked: &CancellationToken,
) {
    let alerts = engine.evaluate_line(line, metrics);
    for alert in alerts {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = revoked.cancelled() => return,
            res = alert_tx.send(alert) => {
                if res.is_err() {
                    return;
                }
            }
        }
    }
}
