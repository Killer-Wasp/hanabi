use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use hanabi_common::dto::SourceType;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum IteratorTypeArg {
    Latest,
    #[value(name = "trim-horizon")]
    TrimHorizon,
}

#[derive(Debug, Clone, Parser)]
#[command(name = "hanabi-agent", about = "Hanabi parallel Sigma log detector")]
pub struct AgentCli {
    #[arg(long, env = "HANABI_SERVER_URL")]
    pub server_url: String,

    #[arg(long, env = "HANABI_ENROLLMENT_TOKEN")]
    pub enrollment_token: Option<String>,

    #[arg(long, env = "HANABI_SERVER_PUBKEY")]
    pub server_pubkey: Option<String>,

    #[arg(
        long,
        env = "HANABI_STATE_FILE",
        default_value = "/var/lib/hanabi/agent-creds.json"
    )]
    pub state_file: PathBuf,

    #[arg(long, env = "HANABI_AGENT_ID")]
    pub agent_id: Option<String>,

    #[arg(long, env = "HANABI_SOURCE", default_value = "http")]
    pub source: SourceArg,

    // Kinesis options
    #[arg(long, env = "HANABI_KINESIS_STREAM")]
    pub stream: Option<String>,

    #[arg(long, env = "AWS_REGION")]
    pub region: Option<String>,

    #[arg(long, env = "HANABI_ITERATOR_TYPE", default_value = "latest")]
    pub iterator_type: IteratorTypeArg,

    #[arg(long, env = "HANABI_CHECKPOINT_FILE")]
    pub checkpoint_file: Option<PathBuf>,

    // HTTP options
    #[arg(long, env = "HANABI_LISTEN", default_value = "0.0.0.0:9090")]
    pub listen: String,

    // File options
    #[arg(long, env = "HANABI_FILE_PATH")]
    pub path: Option<PathBuf>,

    #[arg(long, env = "HANABI_FILE_FOLLOW", default_value_t = false)]
    pub follow: bool,

    #[arg(long, env = "HANABI_RATE")]
    pub rate: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SourceArg {
    Kinesis,
    Http,
    File,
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
