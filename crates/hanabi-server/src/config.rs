use std::path::PathBuf;

use clap::Parser;

/// Command-line and environment variable configuration for `hanabi-server`.
#[derive(Clone, Parser)]
#[command(
    name = "hanabi-server",
    about = "Hanabi threat detection control plane"
)]
pub struct ServerConfig {
    /// Primary PostgreSQL connection URL.
    #[arg(long, env = "HANABI_DATABASE_URL")]
    pub database_url: Option<String>,

    /// Fallback PostgreSQL connection URL (`DATABASE_URL`).
    #[arg(long, env = "DATABASE_URL")]
    pub fallback_database_url: Option<String>,

    /// HTTP listen address.
    #[arg(long, env = "HANABI_LISTEN", default_value = "0.0.0.0:8080")]
    pub listen: String,

    /// Directory containing starter Sigma rule packs seeded when the rules table is empty.
    #[arg(long, env = "HANABI_RULES_DIR", default_value = "./rules")]
    pub rules_dir: PathBuf,

    /// Optional base64-encoded 32-byte Ed25519 signing seed override.
    #[arg(long, env = "HANABI_SERVER_SIGNING_KEY")]
    pub server_signing_key: Option<String>,

    /// Optional initial enrollment token seeded on startup.
    #[arg(long, env = "HANABI_BOOTSTRAP_ENROLLMENT_TOKEN")]
    pub bootstrap_enrollment_token: Option<String>,

    /// Optional directory serving the built web SPA as a fallback route.
    #[arg(long, env = "HANABI_WEB_DIST_DIR", default_value = "/app/web")]
    pub web_dist_dir: Option<PathBuf>,

    /// Interval in seconds between background stale-agent sweep checks.
    #[arg(long, env = "HANABI_STALE_SWEEP_SECS", default_value_t = 15)]
    pub stale_sweep_secs: u64,

    /// Deployment administrator email, required together with `HANABI_ADMIN_PASSWORD`.
    #[arg(long, env = "HANABI_ADMIN_EMAIL")]
    pub admin_email: Option<String>,

    /// Deployment administrator password. Kept out of `Debug` output.
    #[arg(long, env = "HANABI_ADMIN_PASSWORD", hide_env_values = true)]
    pub admin_password: Option<String>,

    /// Optional administrator display name.
    #[arg(
        long,
        env = "HANABI_ADMIN_DISPLAY_NAME",
        default_value = "Administrator"
    )]
    pub admin_display_name: String,

    /// Set false only when serving local development over HTTP.
    #[arg(long, env = "HANABI_DASHBOARD_SECURE_COOKIE", default_value_t = true, action = clap::ArgAction::Set)]
    pub dashboard_secure_cookie: bool,
}

impl ServerConfig {
    /// Resolves the database URL from `HANABI_DATABASE_URL` or fallback `DATABASE_URL`.
    ///
    /// # Errors
    ///
    /// Returns an error if neither database URL variable is configured.
    pub fn resolve_database_url(&self) -> anyhow::Result<String> {
        self.database_url
            .clone()
            .or_else(|| self.fallback_database_url.clone())
            .ok_or_else(|| anyhow::anyhow!("HANABI_DATABASE_URL or DATABASE_URL must be set"))
    }
}
