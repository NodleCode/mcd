//! `mcd-directory`: the L1 VOPRF service. Logic lives in the library, so this stays thin.

use std::process::ExitCode;
use std::sync::Arc;

use mcd_directory::config::Config;
use mcd_directory::store::PostgresStore;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        // Colour codes only for a terminal: Cloud Logging would store them verbatim.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();
    let config = match Config::from_env(|k| std::env::var(k).ok()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("mcd-directory: {e}");
            return ExitCode::FAILURE;
        }
    };
    let store =
        match PostgresStore::connect(&config.database_url, config.database_max_connections).await {
            Ok(s) => s,
            Err(e) => {
                eprintln!("mcd-directory: {e}");
                return ExitCode::FAILURE;
            }
        };
    let state = match config.state(Arc::new(store)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("mcd-directory: {e}");
            return ExitCode::FAILURE;
        }
    };
    let listener = match tokio::net::TcpListener::bind(&config.listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("mcd-directory: bind {}: {e}", config.listen);
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(
        version = mcd_core::version(),
        key_epoch = config.key_epoch,
        public_keys = %mcd_directory::public_keys_hex(&state),
        "listening"
    );
    // Cloud Run stops an instance with SIGTERM, a terminal with Ctrl-C.
    let shutdown = async {
        #[cfg(unix)]
        let term = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut s) => {
                    s.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        };
        #[cfg(not(unix))]
        let term = std::future::pending::<()>();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term => {}
        }
    };
    match axum::serve(listener, mcd_directory::router(state))
        .with_graceful_shutdown(shutdown)
        .await
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mcd-directory: {e}");
            ExitCode::FAILURE
        }
    }
}
