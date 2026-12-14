use std::process::ExitCode;

use clap::Parser;
use hanabi_agent::cli::AgentCli;
use hanabi_agent::{AgentExitReason, run_agent};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("hanabi_agent=info")),
        )
        .init();

    let cli = AgentCli::parse();
    let shutdown = CancellationToken::new();
    let shutdown_signal = shutdown.clone();

    tokio::spawn(async move {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        #[cfg(unix)]
        let terminate = async {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                sig.recv().await;
            }
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            _ = ctrl_c => {},
            _ = terminate => {},
        }
        shutdown_signal.cancel();
    });

    match run_agent(cli, shutdown).await {
        Ok(AgentExitReason::GracefulShutdown) => ExitCode::SUCCESS,
        Ok(AgentExitReason::Revoked) => {
            tracing::error!("agent credential revoked; exiting non-zero");
            ExitCode::FAILURE
        }
        Err(err) => {
            tracing::error!("hanabi-agent fatal error: {err}");
            ExitCode::FAILURE
        }
    }
}
