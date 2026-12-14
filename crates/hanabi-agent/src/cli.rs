use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use hanabi_common::dto::SourceType;

/// Initial AWS Kinesis shard iterator strategy when no saved checkpoint exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum IteratorTypeArg {
    /// Start reading new records arriving after the iterator is created.
    Latest,
    /// Start reading from the oldest available record in each shard.
    #[value(name = "trim-horizon")]
    TrimHorizon,
}

/// Command-line and environment configuration for `hanabi-agent`.
#[derive(Debug, Clone, Parser)]
#[command(name = "hanabi-agent", about = "Hanabi parallel Sigma log detector")]
pub struct AgentCli {
    /// Base URL of `hanabi-server`.
    #[arg(long, env = "HANABI_SERVER_URL")]
    pub server_url: String,

    /// Enrollment token used when no saved state file exists.
    #[arg(long, env = "HANABI_ENROLLMENT_TOKEN")]
    pub enrollment_token: Option<String>,

    /// Optional pinned server Ed25519 verifying key (base64).
    #[arg(long, env = "HANABI_SERVER_PUBKEY")]
    pub server_pubkey: Option<String>,

    /// Path to persisted agent credentials JSON file.
    #[arg(
        long,
        env = "HANABI_STATE_FILE",
        default_value = "/var/lib/hanabi/agent-creds.json"
    )]
    pub state_file: PathBuf,

    /// Explicit agent identifier override (defaults to `<hostname>-<source>`).
    #[arg(long, env = "HANABI_AGENT_ID")]
    pub agent_id: Option<String>,

    /// Log ingestion source backend.
    #[arg(long, env = "HANABI_SOURCE", default_value = "http")]
    pub source: SourceArg,

    // Kinesis options
    /// Kinesis stream name (required when `--source kinesis`).
    #[arg(long, env = "HANABI_KINESIS_STREAM")]
    pub stream: Option<String>,

    /// Optional AWS region override for Kinesis.
    #[arg(long, env = "AWS_REGION")]
    pub region: Option<String>,

    /// Initial Kinesis shard iterator position.
    #[arg(long, env = "HANABI_ITERATOR_TYPE", default_value = "latest")]
    pub iterator_type: IteratorTypeArg,

    /// Optional path to persist Kinesis shard sequence checkpoints.
    #[arg(long, env = "HANABI_CHECKPOINT_FILE")]
    pub checkpoint_file: Option<PathBuf>,

    // HTTP options
    /// HTTP bind address when `--source http`.
    #[arg(long, env = "HANABI_LISTEN", default_value = "0.0.0.0:9090")]
    pub listen: String,

    // File options
    /// Input file path when `--source file`.
    #[arg(long, env = "HANABI_FILE_PATH")]
    pub path: Option<PathBuf>,

    /// Keep tailing the input file after reaching EOF.
    #[arg(long, env = "HANABI_FILE_FOLLOW", default_value_t = false)]
    pub follow: bool,

    /// Optional maximum lines per second for `file` or `stdin` sources.
    #[arg(long, env = "HANABI_RATE")]
    pub rate: Option<u64>,
}

/// Supported CLI values for `--source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SourceArg {
    /// AWS Kinesis Data Stream consumer.
    Kinesis,
    /// HTTP and OTLP JSON ingest server.
    Http,
    /// Local log file reader/tailer.
    File,
    /// Standard input line stream.
    Stdin,
}

impl From<SourceArg> for SourceType {
    fn from(value: SourceArg) -> Self {
        match value {
            SourceArg::Kinesis => SourceType::Kinesis,
            SourceArg::Http => SourceType::Http,
            SourceArg::File => SourceType::File,
            SourceArg::Stdin => SourceType::Stdin,
        }
    }
}

impl AgentCli {
    /// Resolves the effective agent ID from `--agent-id` or `<hostname>-<source>`.
    pub fn resolved_agent_id(&self) -> String {
        if let Some(ref id) = self.agent_id {
            let trimmed = id.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        let host = hostname::get()
            .ok()
            .and_then(|s| s.into_string().ok())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown-host".to_string());
        let src = SourceType::from(self.source);
        format!("{host}-{src}")
    }
}
