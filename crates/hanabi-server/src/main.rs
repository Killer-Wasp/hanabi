use clap::Parser;
use hanabi_server::build_app;
use hanabi_server::build_state_and_workers;
use hanabi_server::config::ServerConfig;
use hanabi_server::db::init_db;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("hanabi_server=info,tower_http=info")),
        )
        .init();

    let cfg = ServerConfig::parse();
    let db_url = cfg.resolve_database_url()?;
    let pool = init_db(&db_url).await?;

    let shutdown = CancellationToken::new();
    let state = build_state_and_workers(pool, &cfg, shutdown.clone()).await?;
    let app = build_app(state, cfg.web_dist_dir.as_ref());

    let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    tracing::info!("hanabi-server listening on {}", cfg.listen);

    let shutdown_signal = async move {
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
        shutdown.cancel();
    };

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal)
    .await?;

    Ok(())
}
