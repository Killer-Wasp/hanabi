use std::path::PathBuf;

use clap::Parser;

#[derive(Debug, Clone, Parser)]
#[command(name = "hanabi-server", about = "Hanabi threat detection control plane")]
pub struct ServerConfig {
    #[arg(long, env = "HANABI_DATABASE_URL")]
    pub database_url: Option<String>,

    #[arg(long, env = "DATABASE_URL")]
    pub fallback_database_url: Option<String>,

    #[arg(long, env = "HANABI_LISTEN", default_value = "0.0.0.0:8080")]
    pub listen: String,

    #[arg(long, env = "HANABI_RULES_DIR", default_value = "./rules")]
    pub rules_dir: PathBuf,

    #[arg(long, env = "HANABI_SERVER_SIGNING_KEY")]
    pub server_signing_key: Option<String>,

    #[arg(long, env = "HANABI_BOOTSTRAP_ENROLLMENT_TOKEN")]
    pub bootstrap_enrollment_token: Option<String>,

    #[arg(long, env = "HANABI_WEB_DIST_DIR")]
    pub web_dist_dir: Option<PathBuf>,

    #[arg(long, env = "HANABI_STALE_SWEEP_SECS", default_value_t = 15)]
    pub stale_sweep_secs: u64,
}

impl ServerConfig {
    pub fn resolve_database_url(&self) -> anyhow::Result<String> {
        self.database_url
            .clone()
            .or_else(|| self.fallback_database_url.clone())
            .ok_or_else(|| anyhow::anyhow!("HANABI_DATABASE_URL or DATABASE_URL must be set"))
    }
}
