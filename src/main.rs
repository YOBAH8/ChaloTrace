use std::path::Path;
use std::{env, error::Error, net::SocketAddr};

use chalotrace::{app, connect_database};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    if Path::new(".env").is_file() {
        dotenvy::dotenv()?;
    }

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let admin_token = env::var("CHALOTRACE_ADMIN_TOKEN").map_err(|_| {
        "CHALOTRACE_ADMIN_TOKEN must be set to a random secret of at least 32 bytes"
    })?;
    if admin_token.len() < 32 {
        return Err("CHALOTRACE_ADMIN_TOKEN must be at least 32 bytes".into());
    }

    let database_url =
        env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://chalo_trace.db?mode=rwc".to_owned());
    let database = connect_database(&database_url).await?;

    let address: SocketAddr = env::var("BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_owned())
        .parse()?;
    let listener = TcpListener::bind(&address).await?;
    tracing::info!(%address, "ChaloTrace listening");

    axum::serve(listener, app(database, admin_token))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install terminate handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
