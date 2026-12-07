use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use tokio::net::TcpListener;

use crate::state::StateStore;
use crate::ui_assets;

#[derive(Clone)]
struct ServerState {
    store: Arc<StateStore>,
}

/// Builds the Axum router for the loopback admin listener.
pub fn build_router(store: Arc<StateStore>) -> Router {
    Router::new()
        .route("/neosco-launcher/healthz", get(healthz))
        .route("/neosco-launcher/readyz", get(readyz))
        .route("/neosco-launcher", get(ui_assets::serve_index))
        .route("/neosco-launcher/", get(ui_assets::serve_index))
        .route("/neosco-launcher/{*path}", get(ui_assets::serve_asset))
        .with_state(ServerState { store })
}

async fn healthz() -> StatusCode {
    StatusCode::OK
}

async fn readyz(State(state): State<ServerState>) -> StatusCode {
    match state.store.check_ready().await {
        Ok(()) => StatusCode::OK,
        Err(err) => {
            tracing::warn!(error = %err, "readiness probe failed");
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

/// Binds a TCP listener on `addr` and returns both the resolved address and listener.
pub async fn bind_listener(addr: SocketAddr) -> io::Result<(SocketAddr, TcpListener)> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    Ok((local_addr, listener))
}

/// Serves the launcher router until a shutdown signal is received.
pub async fn serve(listener: TcpListener, store: Arc<StateStore>) -> io::Result<()> {
    axum::serve(listener, build_router(store))
        .with_graceful_shutdown(shutdown_signal())
        .await
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
