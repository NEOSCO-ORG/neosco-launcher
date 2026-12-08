pub mod engine;
pub mod rollback;

use axum::http::StatusCode;
use thiserror::Error;

use crate::observability::live::DiskSpaceError;
use crate::releases::ReleaseError;
use crate::state::StateError;
use crate::supervisor::SupervisorError;

pub use engine::{
    ActiveRouteTarget, DeployManager, DeployMode, DeployOutcome, DeployRequest, ReloadRequest,
};
pub use rollback::{RollbackRequest, SchemaCompatibility, check_rollback_schema_compatibility};

/// Unified error type returned by deployment, reload, and rollback operations.
#[derive(Debug, Error)]
pub enum DeployError {
    #[error("deploy target not found: {0}")]
    NotFound(String),

    #[error("deploy conflict: {0}")]
    Conflict(String),

    #[error("invalid deploy target: {0}")]
    InvalidTarget(String),

    #[error("disk preflight failed: {0}")]
    DiskSpace(#[from] DiskSpaceError),

    #[error("release error: {0}")]
    Release(#[from] ReleaseError),

    #[error("supervisor error: {0}")]
    Supervisor(#[from] SupervisorError),

    #[error("state store error: {0}")]
    State(#[from] StateError),

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("candidate failed health check: {0}")]
    HealthCheckFailed(String),

    #[error(
        "candidate failed health check ({reason}); auto-recovered previous version: {}",
        recovered_version.as_deref().unwrap_or("none")
    )]
    HealthCheckFailedWithRecovery {
        reason: String,
        recovered_version: Option<String>,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl DeployError {
    /// Maps this error to an HTTP status code for API endpoints.
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::InvalidTarget(_) => StatusCode::BAD_REQUEST,
            Self::DiskSpace(_) => StatusCode::INSUFFICIENT_STORAGE,
            Self::Release(err) => err.status_code(),
            Self::Supervisor(err) => match err {
                SupervisorError::NotFound(_) => StatusCode::NOT_FOUND,
                SupervisorError::AlreadyRunning { .. }
                | SupervisorError::NoFreePortInBlock { .. } => StatusCode::CONFLICT,
                SupervisorError::InvalidAppKind { .. }
                | SupervisorError::InvalidSettings(_)
                | SupervisorError::InvalidManifest(_)
                | SupervisorError::MissingExecutable { .. }
                | SupervisorError::MissingSecret { .. } => StatusCode::BAD_REQUEST,
                SupervisorError::HealthCheckFailed(_) => StatusCode::BAD_GATEWAY,
                SupervisorError::State(se) => match se {
                    StateError::NotFound { .. } => StatusCode::NOT_FOUND,
                    StateError::Conflict(_) => StatusCode::CONFLICT,
                    _ => StatusCode::INTERNAL_SERVER_ERROR,
                },
                SupervisorError::Database(_)
                | SupervisorError::Io(_)
                | SupervisorError::ProcessControl(_) => StatusCode::INTERNAL_SERVER_ERROR,
            },
            Self::State(err) => match err {
                StateError::NotFound { .. } => StatusCode::NOT_FOUND,
                StateError::Conflict(_) | StateError::PortExhausted { .. } => StatusCode::CONFLICT,
                StateError::InvalidArgument(_) | StateError::Validation(_) => {
                    StatusCode::BAD_REQUEST
                }
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            },
            Self::HealthCheckFailed(_) | Self::HealthCheckFailedWithRecovery { .. } => {
                StatusCode::BAD_GATEWAY
            }
            Self::Database(_) | Self::Io(_) | Self::Json(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    #[cfg(unix)]
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    #[cfg(unix)]
    use axum::Router;
    #[cfg(unix)]
    use axum::extract::{Request, State};
    use axum::http::StatusCode;
    #[cfg(unix)]
    use axum::response::IntoResponse;
    #[cfg(unix)]
    use axum::routing::get;
    #[cfg(unix)]
    use futures_util::StreamExt;
    use serde_json::json;
    #[cfg(unix)]
    use tokio::net::TcpListener;
    #[cfg(unix)]
    use tokio_tungstenite::connect_async;
    #[cfg(unix)]
    use tokio_tungstenite::tungstenite::Message as TungsteniteMessage;

    use crate::config::{LauncherConfig, PortRange};
    use crate::contracts::app::{App, AppKind};
    use crate::contracts::environment::{DesiredState, Environment};
    use crate::observability::ObservabilityState;
    use crate::observability::live::DiskPreflightConfig;
    use crate::observability::logging::LogController;
    use crate::proxy::ws::StreamingConnectionRegistry;
    #[cfg(unix)]
    use crate::proxy::ws::proxy_websocket_upgrade;
    #[cfg(unix)]
    use crate::releases::archive::{get_active_artifact, record_installed_artifact};
    use crate::state::StateStore;
    use crate::supervisor::SupervisorManager;
    #[cfg(unix)]
    use crate::supervisor::adoption::is_process_alive;

    use super::*;

    async fn setup_test_stack(
        dir: &Path,
        port_range: &str,
    ) -> (
        Arc<StateStore>,
        Arc<SupervisorManager>,
        Arc<ObservabilityState>,
        Arc<StreamingConnectionRegistry>,
        DeployManager,
    ) {
        let cfg = LauncherConfig {
            data_dir: dir.to_path_buf(),
            port_range: PortRange::parse(port_range).unwrap(),
            port_block_size: 16,
            admin_port_override: None,
        };
        let store = Arc::new(StateStore::open(&cfg).await.unwrap());
        let supervisor = Arc::new(SupervisorManager::new(Arc::clone(&store)));
        let (log_ctrl, _) = LogController::build_filter_layer("info").unwrap();
        let key = crate::crypto::load_or_create_master_key(dir).unwrap();
        let obs = ObservabilityState::new(log_ctrl, key);
        let streams = Arc::new(StreamingConnectionRegistry::new());
        let deploy = DeployManager::new(
            Arc::clone(&store),
            Arc::clone(&supervisor),
            Arc::clone(&obs),
            Arc::clone(&streams),
        )
        .with_disk_preflight(DiskPreflightConfig {
            min_free_bytes: 1,
            min_free_percent: 0.0,
        })
        .with_ws_close_jitter(Duration::ZERO)
        .with_drain_override(Duration::from_millis(50));
        (store, supervisor, obs, streams, deploy)
    }

    fn make_env(slug: &str, desired: DesiredState) -> Environment {
        Environment {
            schema_version: "1".to_owned(),
            slug: slug.to_owned(),
            alias: None,
            display_name: None,
            group: None,
            domains: vec![],
            default_app: None,
            channel: "stable".to_owned(),
            canonical_domain_only: false,
            public_status_visible: true,
            desired_state: desired,
        }
    }

    fn make_app(
        id: &str,
        env: &str,
        name: &str,
        kind: AppKind,
        settings: serde_json::Value,
    ) -> App {
        App {
            id: id.to_owned(),
            environment: env.to_owned(),
            name: name.to_owned(),
            alias: None,
            display_name: None,
            domains: vec![],
            kind,
            provider: None,
            settings,
            desired_state: DesiredState::Running,
            public_status_visible: true,
            canonical_domain_only: false,
            created_at: "2026-12-01T00:00:00Z".to_owned(),
            updated_at: "2026-12-01T00:00:00Z".to_owned(),
        }
    }

    #[cfg(unix)]
    fn build_tar_gz_archive(dest: &Path, files: &[(&str, &[u8], u32)]) {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let f = std::fs::File::create(dest).unwrap();
        let enc = GzEncoder::new(f, Compression::default());
        let mut builder = tar::Builder::new(enc);
        for (path, data, mode) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(*mode);
            header.set_cksum();
            builder.append_data(&mut header, path, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
    }

    #[cfg(unix)]
    fn mock_http_server_script(version: &str, healthy: bool) -> Vec<u8> {
        let status = if healthy { 200 } else { 500 };
        format!(
            r#"#!/usr/bin/env python3
import http.server, json, os, signal, socket, sys
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
PORT = int(os.environ['PORT'])
class FastHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    def server_bind(self):
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind(self.server_address)
        self.server_address = self.socket.getsockname()
        self.server_name = '127.0.0.1'
        self.server_port = self.server_address[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/health':
            self.send_response({status})
            self.end_headers()
            self.wfile.write(b'ok')
        else:
            self.send_response(200)
            self.end_headers()
            body = json.dumps({{'version': '{version}', 'secret': os.environ.get('API_KEY', '')}}).encode()
            self.wfile.write(body)
    def log_message(self, *args):
        pass
FastHTTPServer(('127.0.0.1', PORT), H).serve_forever()
"#,
            status = status,
            version = version,
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn disk_preflight_guard_blocks_deploy_when_thresholds_unmet() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, supervisor, obs, streams, deploy) =
            setup_test_stack(tmp.path(), "45000-45999").await;
        let deploy = deploy.with_disk_preflight(DiskPreflightConfig {
            min_free_bytes: u64::MAX,
            min_free_percent: 0.0,
        });

        store
            .create_environment(&make_env("prod", DesiredState::Running))
            .await
            .unwrap();
        store
            .create_app(&make_app(
                "app-static",
                "prod",
                "web",
                AppKind::Static,
                json!({ "releaseSource": "none" }),
            ))
            .await
            .unwrap();

        let err = deploy
            .deploy_app("prod", "web", DeployRequest::default())
            .await
            .expect_err("expected disk preflight failure");
        assert!(matches!(err, DeployError::DiskSpace(_)));
        assert_eq!(err.status_code(), StatusCode::INSUFFICIENT_STORAGE);

        drop((supervisor, obs, streams));
        store.close().await;
    }

    #[tokio::test]
    async fn atomic_static_deploy_and_rollback_schema_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, _sup, obs, _streams, deploy) =
            setup_test_stack(tmp.path(), "45100-45999").await;

        store
            .create_environment(&make_env("prod", DesiredState::Running))
            .await
            .unwrap();
        store
            .create_app(&make_app(
                "app-web",
                "prod",
                "web",
                AppKind::Static,
                json!({ "releaseSource": "default", "retainArtifacts": 3 }),
            ))
            .await
            .unwrap();

        // Build v1.0.0 static tar.gz (dataSchemaVersion: 1) and v2.0.0 static tar.gz (minRollbackDataSchema: 2).
        let v1_arc = tmp.path().join("web-1.0.0.tar.gz");
        let v2_arc = tmp.path().join("web-2.0.0.tar.gz");
        {
            use flate2::Compression;
            use flate2::write::GzEncoder;

            for (path, manifest, html) in [
                (
                    &v1_arc,
                    br#"{"schemaVersion":1,"kind":"static","root":"dist","dataSchemaVersion":1,"minRollbackDataSchema":1}"#.as_slice(),
                    b"<html><head></head><body>v1</body></html>".as_slice(),
                ),
                (
                    &v2_arc,
                    br#"{"schemaVersion":1,"kind":"static","root":"dist","dataSchemaVersion":2,"minRollbackDataSchema":2}"#.as_slice(),
                    b"<html><head></head><body>v2</body></html>".as_slice(),
                ),
            ] {
                let f = std::fs::File::create(path).unwrap();
                let enc = GzEncoder::new(f, Compression::default());
                let mut builder = tar::Builder::new(enc);
                for (entry_name, data) in [("neosco-app.json", manifest), ("dist/index.html", html)] {
                    let mut h = tar::Header::new_gnu();
                    h.set_size(data.len() as u64);
                    h.set_mode(0o644);
                    h.set_cksum();
                    builder.append_data(&mut h, entry_name, data).unwrap();
                }
                builder.into_inner().unwrap().finish().unwrap();
            }
        }

        let res1 = deploy
            .deploy_app(
                "prod",
                "web",
                DeployRequest {
                    version: Some("1.0.0".to_owned()),
                    local_archive_path: Some(v1_arc),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(res1.mode, DeployMode::AtomicStatic);
        assert_eq!(res1.version.as_deref(), Some("1.0.0"));

        let res2 = deploy
            .deploy_app(
                "prod",
                "web",
                DeployRequest {
                    version: Some("2.0.0".to_owned()),
                    local_archive_path: Some(v2_arc),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(res2.mode, DeployMode::AtomicStatic);
        assert_eq!(res2.previous_version.as_deref(), Some("1.0.0"));
        assert!(
            std::fs::read_to_string(tmp.path().join("apps/prod/web/current/dist/index.html"))
                .unwrap()
                .contains("v2")
        );

        // Rollback 2.0.0 -> 1.0.0 without force fails 409 Conflict because 1 < minRollbackDataSchema(2).
        let rb_err = deploy
            .rollback_app(
                "prod",
                "web",
                RollbackRequest {
                    target_version: Some("1.0.0".to_owned()),
                    confirm_downtime: false,
                    force: false,
                },
            )
            .await
            .expect_err("expected incompatible schema rollback conflict");
        assert!(matches!(rb_err, DeployError::Conflict(_)));
        assert_eq!(rb_err.status_code(), StatusCode::CONFLICT);

        // With force: true, rollback succeeds and swaps current/ back to v1!
        let rb_ok = deploy
            .rollback_app(
                "prod",
                "web",
                RollbackRequest {
                    target_version: None, // auto-selects previous version 1.0.0
                    confirm_downtime: false,
                    force: true,
                },
            )
            .await
            .unwrap();
        assert_eq!(rb_ok.version.as_deref(), Some("1.0.0"));
        assert!(rb_ok.warning.is_some());
        assert!(
            std::fs::read_to_string(tmp.path().join("apps/prod/web/current/dist/index.html"))
                .unwrap()
                .contains("v1")
        );

        // Missing index.html in static docroot is rejected before swap.
        let bad_static = tmp.path().join("bad-static.tar.gz");
        {
            use flate2::Compression;
            use flate2::write::GzEncoder;
            let f = std::fs::File::create(&bad_static).unwrap();
            let enc = GzEncoder::new(f, Compression::default());
            let mut builder = tar::Builder::new(enc);
            let mut h = tar::Header::new_gnu();
            let data = b"no index here";
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            builder
                .append_data(&mut h, "dist/app.js", data.as_slice())
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let bad_err = deploy
            .deploy_app(
                "prod",
                "web",
                DeployRequest {
                    version: Some("3.0.0".to_owned()),
                    local_archive_path: Some(bad_static),
                    ..Default::default()
                },
            )
            .await
            .expect_err("missing index.html must fail");
        assert!(matches!(bad_err, DeployError::InvalidTarget(_)));

        let prom = obs.prometheus_text();
        assert!(prom.contains("neosco_operations_total"));

        store.close().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn blue_green_process_deploy_ws_1001_close_reload_and_concurrent_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, supervisor, obs, streams, deploy) =
            setup_test_stack(tmp.path(), "45200-45999").await;
        let deploy = Arc::new(deploy);

        store
            .create_environment(&make_env("prod", DesiredState::Running))
            .await
            .unwrap();
        store
            .set_secret("prod", "API_KEY", "secret-v1")
            .await
            .unwrap();
        store
            .create_app(&make_app(
                "app-api",
                "prod",
                "api",
                AppKind::Process,
                json!({
                    "releaseSource": "default",
                    "secrets": ["API_KEY"],
                    "healthTimeoutSeconds": 10,
                    "drainSeconds": 0,
                    "stopTimeoutSeconds": 2
                }),
            ))
            .await
            .unwrap();

        let v1_arc = tmp.path().join("api-1.0.0.tar.gz");
        build_tar_gz_archive(
            &v1_arc,
            &[
                ("bin/app", &mock_http_server_script("1.0.0", true), 0o755),
                (
                    "neosco-app.json",
                    br#"{"schemaVersion":1,"kind":"process","executable":"bin/app","portEnv":"PORT","health":{"type":"http","path":"/health","timeoutSeconds":10},"supportsParallelInstances":true,"dataSchemaVersion":1}"#,
                    0o644,
                ),
            ],
        );

        let v2_arc = tmp.path().join("api-2.0.0.tar.gz");
        build_tar_gz_archive(
            &v2_arc,
            &[
                ("bin/app", &mock_http_server_script("2.0.0", true), 0o755),
                (
                    "neosco-app.json",
                    br#"{"schemaVersion":1,"kind":"process","executable":"bin/app","portEnv":"PORT","health":{"type":"http","path":"/health","timeoutSeconds":10},"supportsParallelInstances":true,"dataSchemaVersion":2}"#,
                    0o644,
                ),
            ],
        );

        // 1. Initial cold-start deploy of v1.0.0.
        let d1 = deploy
            .deploy_app(
                "prod",
                "api",
                DeployRequest {
                    version: Some("1.0.0".to_owned()),
                    local_archive_path: Some(v1_arc.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(d1.mode, DeployMode::ColdStart);
        let port1 = d1.port.unwrap();
        let pid1 = d1.pid.unwrap();
        assert!(is_process_alive(pid1));

        // 2. Establish a live WebSocket connection bridged via StreamingConnectionRegistry on port1.
        let upstream_ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_ws_port = upstream_ws_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = upstream_ws_listener.accept().await {
                tokio::spawn(async move {
                    if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                        while let Some(Ok(msg)) = ws.next().await {
                            if msg.is_close() {
                                break;
                            }
                        }
                    }
                });
            }
        });

        #[derive(Clone)]
        struct WsBridgeState {
            streams: Arc<StreamingConnectionRegistry>,
            port_to_register: u16,
            upstream_ws_port: u16,
        }
        let ws_router = Router::new()
            .route(
                "/ws",
                get(
                    |ws: axum::extract::ws::WebSocketUpgrade,
                     State(st): State<WsBridgeState>,
                     req: Request| async move {
                        let headers = req.headers().clone();
                        let injected = axum::http::HeaderMap::new();
                        // Register under `port_to_register` (port1) by proxying to upstream_ws_port:
                        let mut reg = st.streams.register("prod", "api", st.port_to_register);
                        let _ = proxy_websocket_upgrade;
                        let upstream_url = format!("ws://127.0.0.1:{}/", st.upstream_ws_port);
                        let (upstream_ws, _) = connect_async(upstream_url).await.unwrap();
                        ws.on_upgrade(move |client_ws| async move {
                            let (mut c_tx, mut c_rx) = client_ws.split();
                            let (mut u_tx, _) = upstream_ws.split();
                            tokio::select! {
                                () = reg.wait_for_close() => {
                                    use futures_util::SinkExt;
                                    let _ = c_tx.send(axum::extract::ws::Message::Close(Some(
                                        axum::extract::ws::CloseFrame { code: 1001, reason: "Going Away".into() }
                                    ))).await;
                                    let _ = c_tx.close().await;
                                    let _ = u_tx.close().await;
                                }
                                _ = c_rx.next() => {}
                            }
                            let _ = (headers, injected);
                        })
                        .into_response()
                    },
                ),
            )
            .with_state(WsBridgeState {
                streams: Arc::clone(&streams),
                port_to_register: port1,
                upstream_ws_port,
            });
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxy_task = tokio::spawn(async move {
            axum::serve(proxy_listener, ws_router).await.unwrap();
        });

        let (mut client_ws, _) = connect_async(format!("ws://127.0.0.1:{proxy_port}/ws"))
            .await
            .unwrap();

        // 3. Blue/green deploy to v2.0.0 while v1.0.0 is serving.
        let d2 = deploy
            .deploy_app(
                "prod",
                "api",
                DeployRequest {
                    version: Some("2.0.0".to_owned()),
                    local_archive_path: Some(v2_arc),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(d2.mode, DeployMode::BlueGreen);
        assert_eq!(d2.version.as_deref(), Some("2.0.0"));
        assert_eq!(d2.previous_version.as_deref(), Some("1.0.0"));
        assert_eq!(d2.previous_port, Some(port1));
        assert_eq!(d2.ws_sse_closed, 1);
        let port2 = d2.port.unwrap();
        let pid2 = d2.pid.unwrap();
        assert_ne!(port1, port2);
        assert_ne!(pid1, pid2);
        assert!(is_process_alive(pid2));

        // Verify WS client received 1001 Going Away close frame.
        let close_msg = tokio::time::timeout(Duration::from_secs(3), client_ws.next())
            .await
            .expect("expected WS close")
            .expect("stream item")
            .expect("ws frame");
        match close_msg {
            TungsteniteMessage::Close(Some(frame)) => {
                assert_eq!(u16::from(frame.code), 1001);
            }
            other => panic!("expected Close(1001), got {other:?}"),
        }
        proxy_task.abort();

        // Old process was stopped after drain, supervisor now reports new port2/pid2.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!is_process_alive(pid1));
        let sup_snap = supervisor.get_app_runtime("app-api").unwrap();
        assert_eq!(sup_snap.port, Some(port2));
        assert_eq!(sup_snap.pid, pid2);

        // 4. Rotate secret -> pending_reload becomes true -> zero-downtime reload clears drift!
        store
            .set_secret("prod", "API_KEY", "secret-v2")
            .await
            .unwrap();
        let active_dir = PathBuf::from(
            get_active_artifact(store.pool(), "app-api")
                .await
                .unwrap()
                .unwrap()
                .extracted_path,
        );
        let app_row = store.get_app("prod", "api").await.unwrap().unwrap();
        let env_row = store.get_environment("prod").await.unwrap().unwrap();
        assert!(
            supervisor
                .is_pending_reload(&env_row, &app_row, Some(&active_dir))
                .await
                .unwrap()
        );

        let reloaded = deploy
            .reload_app(
                "prod",
                "api",
                ReloadRequest {
                    confirm_downtime: false,
                },
            )
            .await
            .unwrap();
        assert_eq!(reloaded.mode, DeployMode::BlueGreen);
        let port3 = reloaded.port.unwrap();
        let pid3 = reloaded.pid.unwrap();
        assert_ne!(port3, port2);
        assert_ne!(pid3, pid2);
        assert!(
            !supervisor
                .is_pending_reload(&env_row, &app_row, Some(&active_dir))
                .await
                .unwrap()
        );

        // Verify the reloaded process actually received the new secret via HTTP!
        let http_client = reqwest::Client::builder().no_proxy().build().unwrap();
        let info_body: serde_json::Value = http_client
            .get(format!("http://127.0.0.1:{port3}/info"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(info_body["version"], "2.0.0");
        assert_eq!(info_body["secret"], "secret-v2");

        // 5. Concurrent reload serialization on the same app_id runs cleanly back-to-back.
        let (r_a, r_b) = tokio::join!(
            deploy.reload_app(
                "prod",
                "api",
                ReloadRequest {
                    confirm_downtime: false
                }
            ),
            deploy.reload_app(
                "prod",
                "api",
                ReloadRequest {
                    confirm_downtime: false
                }
            ),
        );
        assert!(r_a.is_ok());
        assert!(r_b.is_ok());

        // 6. Unhealthy candidate in blue/green leaves existing process alive and active!
        let v3_bad = tmp.path().join("api-3.0.0-bad.tar.gz");
        build_tar_gz_archive(
            &v3_bad,
            &[
                ("bin/app", &mock_http_server_script("3.0.0", false), 0o755),
                (
                    "neosco-app.json",
                    br#"{"schemaVersion":1,"kind":"process","executable":"bin/app","portEnv":"PORT","health":{"type":"http","path":"/health","timeoutSeconds":1},"supportsParallelInstances":true}"#,
                    0o644,
                ),
            ],
        );
        let before_bad = supervisor.get_app_runtime("app-api").unwrap();
        let bad_res = deploy
            .deploy_app(
                "prod",
                "api",
                DeployRequest {
                    version: Some("3.0.0".to_owned()),
                    local_archive_path: Some(v3_bad),
                    ..Default::default()
                },
            )
            .await;
        assert!(matches!(bad_res, Err(DeployError::HealthCheckFailed(_))));
        let after_bad = supervisor.get_app_runtime("app-api").unwrap();
        assert_eq!(after_bad.pid, before_bad.pid);
        assert_eq!(after_bad.port, before_bad.port);
        assert!(is_process_alive(after_bad.pid));

        supervisor.stop_all_apps().await.unwrap();
        drop(obs);
        store.close().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn confirm_downtime_guard_maintenance_swap_and_auto_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, supervisor, _obs, _streams, deploy) =
            setup_test_stack(tmp.path(), "45400-45999").await;

        store
            .create_environment(&make_env("prod", DesiredState::Running))
            .await
            .unwrap();
        store
            .create_app(&make_app(
                "app-solo",
                "prod",
                "solo",
                AppKind::Process,
                json!({
                    "releaseSource": "default",
                    "stopTimeoutSeconds": 2
                }),
            ))
            .await
            .unwrap();

        let v1_arc = tmp.path().join("solo-1.0.0.tar.gz");
        build_tar_gz_archive(
            &v1_arc,
            &[
                ("bin/app", &mock_http_server_script("1.0.0", true), 0o755),
                (
                    "neosco-app.json",
                    br#"{"schemaVersion":1,"kind":"process","executable":"bin/app","portEnv":"PORT","health":{"type":"http","path":"/health","timeoutSeconds":10},"supportsParallelInstances":false}"#,
                    0o644,
                ),
            ],
        );

        // 1. Without confirmDowntime: true, deploy & reload MUST fail with 409 Conflict.
        let rejected = deploy
            .deploy_app(
                "prod",
                "solo",
                DeployRequest {
                    version: Some("1.0.0".to_owned()),
                    local_archive_path: Some(v1_arc.clone()),
                    confirm_downtime: false,
                    ..Default::default()
                },
            )
            .await
            .expect_err("expected 409 Conflict when confirmDowntime is false");
        assert!(matches!(rejected, DeployError::Conflict(_)));
        assert_eq!(rejected.status_code(), StatusCode::CONFLICT);

        // 2. With confirmDowntime: true, deploy succeeds and clears temporary maintenance.
        let ok1 = deploy
            .deploy_app(
                "prod",
                "solo",
                DeployRequest {
                    version: Some("1.0.0".to_owned()),
                    local_archive_path: Some(v1_arc),
                    confirm_downtime: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(ok1.mode, DeployMode::ConfirmedDowntime);
        assert_eq!(ok1.version.as_deref(), Some("1.0.0"));
        assert!(is_process_alive(ok1.pid.unwrap()));
        let maint_after_ok = store
            .get_app_maintenance("prod", "solo")
            .await
            .unwrap()
            .unwrap();
        assert!(!maint_after_ok.enabled);

        // Reload without confirmDowntime: true also fails 409 Conflict.
        let reload_rejected = deploy
            .reload_app(
                "prod",
                "solo",
                ReloadRequest {
                    confirm_downtime: false,
                },
            )
            .await
            .expect_err("reload without confirmDowntime must fail 409");
        assert!(matches!(reload_rejected, DeployError::Conflict(_)));

        // 3. Unhealthy candidate with confirmDowntime: true auto-recovers v1.0.0 and clears maintenance!
        let v2_bad_arc = tmp.path().join("solo-2.0.0-bad.tar.gz");
        build_tar_gz_archive(
            &v2_bad_arc,
            &[
                ("bin/app", &mock_http_server_script("2.0.0", false), 0o755),
                (
                    "neosco-app.json",
                    br#"{"schemaVersion":1,"kind":"process","executable":"bin/app","portEnv":"PORT","health":{"type":"http","path":"/health","timeoutSeconds":1},"supportsParallelInstances":false}"#,
                    0o644,
                ),
            ],
        );

        let rec_err = deploy
            .deploy_app(
                "prod",
                "solo",
                DeployRequest {
                    version: Some("2.0.0".to_owned()),
                    local_archive_path: Some(v2_bad_arc),
                    confirm_downtime: true,
                    ..Default::default()
                },
            )
            .await
            .expect_err("expected HealthCheckFailedWithRecovery");
        match rec_err {
            DeployError::HealthCheckFailedWithRecovery {
                recovered_version, ..
            } => {
                assert_eq!(recovered_version.as_deref(), Some("1.0.0"));
            }
            other => panic!("expected HealthCheckFailedWithRecovery, got {other:?}"),
        }

        // Maintenance was cleared in failure/recovery path, and v1.0.0 is running again!
        let maint_after_fail = store
            .get_app_maintenance("prod", "solo")
            .await
            .unwrap()
            .unwrap();
        assert!(!maint_after_fail.enabled);
        let active = get_active_artifact(store.pool(), "app-solo")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(active.version, "1.0.0");
        let rec_snap = supervisor.get_app_runtime("app-solo").unwrap();
        assert!(is_process_alive(rec_snap.pid));

        // Verify record_installed_artifact import usage is clean (no unused warning).
        let _ = record_installed_artifact;

        supervisor.stop_all_apps().await.unwrap();
        store.close().await;
    }
}
