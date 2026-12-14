use std::path::Path;
use std::time::Duration;

use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, BufReader};

use crate::sources::SourceRuntime;

/// Options controlling file or stdin log ingestion.
#[derive(Debug, Clone, Copy)]
pub struct FileSourceOptions<'a> {
    /// Path to the log file (required when `is_stdin` is `false`).
    pub path: Option<&'a Path>,
    /// Whether to read lines from standard input instead of a file.
    pub is_stdin: bool,
    /// Whether to keep tailing the file after reaching EOF.
    pub follow: bool,
    /// Optional line-per-second rate cap.
    pub rate: Option<u64>,
}

/// Reads log lines from a file or stdin, evaluates them, and forwards matched alerts.
///
/// # Errors
///
/// Returns an error if `--path` is missing for file mode, opening the file fails,
/// or reading from the input stream fails.
pub async fn run_file_source(
    opts: FileSourceOptions<'_>,
    runtime: SourceRuntime,
) -> anyhow::Result<()> {
    let interval = opts
        .rate
        .and_then(|r| 1_000_000_000_u64.checked_div(r).map(Duration::from_nanos));

    if opts.is_stdin {
        let mut reader = BufReader::new(tokio::io::stdin());
        let mut line = String::new();
        loop {
            line.clear();
            tokio::select! {
                _ = runtime.shutdown.cancelled() => break,
                _ = runtime.revoked.cancelled() => break,
                res = reader.read_line(&mut line) => {
                    let n = res?;
                    if n == 0 {
                        break;
                    }
                    process_one_line(&line, &runtime).await;
                    if let Some(d) = interval {
                        tokio::time::sleep(d).await;
                    }
                }
            }
        }
        return Ok(());
    }

    let file_path = opts
        .path
        .ok_or_else(|| anyhow::anyhow!("--path is required for --source file"))?;
    let file = File::open(file_path).await?;
    let mut reader = BufReader::new(file);
    let mut line = String::new();

    loop {
        line.clear();
        tokio::select! {
            _ = runtime.shutdown.cancelled() => break,
            _ = runtime.revoked.cancelled() => break,
            res = reader.read_line(&mut line) => {
                let n = res?;
                if n == 0 {
                    if opts.follow {
                        tokio::select! {
                            _ = runtime.shutdown.cancelled() => break,
                            _ = runtime.revoked.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_millis(200)) => continue,
                        }
                    } else {
                        break;
                    }
                }
                process_one_line(&line, &runtime).await;
                if let Some(d) = interval {
                    tokio::time::sleep(d).await;
                }
            }
        }
    }

    Ok(())
}

async fn process_one_line(line: &str, runtime: &SourceRuntime) {
    let alerts = runtime.engine.evaluate_line(line, &runtime.metrics);
    for alert in alerts {
        tokio::select! {
            _ = runtime.shutdown.cancelled() => return,
            _ = runtime.revoked.cancelled() => return,
            res = runtime.alert_tx.send(alert) => {
                if res.is_err() {
                    return;
                }
            }
        }
    }
}
