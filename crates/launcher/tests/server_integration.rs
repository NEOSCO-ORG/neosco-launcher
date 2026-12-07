use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(unix)]
use axum::Router;
#[cfg(unix)]
use axum::body::Body;
#[cfg(unix)]
use axum::extract::ws::{Message as AxumWsMessage, WebSocketUpgrade};
#[cfg(unix)]
use axum::http::{HeaderMap, StatusCode, header};
#[cfg(unix)]
use axum::routing::get;
#[cfg(unix)]
use bytes::Bytes;
#[cfg(unix)]
use futures_util::{SinkExt, StreamExt};
use neosco_launcher::config::{LauncherConfig, PortRange};
#[cfg(unix)]
use neosco_launcher::contracts::app::{App, AppKind};
use neosco_launcher::contracts::environment::{DesiredState, Environment};
use neosco_launcher::crypto::{MASTER_KEY_FILE_NAME, MasterKey, load_or_create_master_key};
use neosco_launcher::observability::ObservabilityState;
use neosco_launcher::observability::logging::LogController;
use neosco_launcher::server::{self, ADMIN_TOKEN_FILE_NAME, AppServerState};
use neosco_launcher::state::{
    RuntimeInfo, STATE_DB_FILE_NAME, StateStore, read_runtime_json, write_runtime_json,
};
use neosco_launcher::supervisor::SupervisorManager;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::sync::mpsc;
#[cfg(unix)]
use tokio_stream::wrappers::ReceiverStream;
#[cfg(unix)]
use tokio_tungstenite::connect_async;
#[cfg(unix)]
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
#[cfg(unix)]
use tokio_tungstenite::tungstenite::protocol::{
    Message as TungsteniteMessage, frame::coding::CloseCode,
};

async fn http_get(addr: SocketAddr, path: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to test server");
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write req");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");
    let text = String::from_utf8(raw).expect("valid utf8 response");
    let (head, body) = text.split_once("\r\n\r\n").expect("HTTP header separator");
    let status_line = head.lines().next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    (status, head.to_owned(), body.to_owned())
}

fn test_config(data_dir: &std::path::Path) -> LauncherConfig {
    LauncherConfig {
        data_dir: data_dir.to_path_buf(),
        port_range: PortRange::parse("41000-41999").expect("valid range"),
        port_block_size: 16,
        admin_port_override: None,
    }
}

#[tokio::test]
async fn admin_server_serves_probes_and_embedded_ui() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(
        StateStore::open(&test_config(tmp.path()))
            .await
            .expect("open state store"),
    );

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let (bound_addr, listener) = server::bind_listener(addr)
        .await
        .expect("bind ephemeral port");

    let router = server::build_router(Arc::clone(&store));
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let (status, _, _) = http_get(bound_addr, "/neosco-launcher/healthz").await;
    assert_eq!(status, 200);

    let (status, _, _) = http_get(bound_addr, "/neosco-launcher/readyz").await;
    assert_eq!(status, 200);

    let (status, head, body) = http_get(bound_addr, "/neosco-launcher/").await;
    assert_eq!(status, 200);
    assert!(
        head.to_ascii_lowercase().contains("text/html"),
        "expected text/html content-type, got headers:\n{head}"
    );
    assert!(body.contains("<html") || body.contains("<!doctype html"));

    let (status, head, body) = http_get(bound_addr, "/neosco-launcher/tools").await;
    assert_eq!(status, 200);
    assert!(head.to_ascii_lowercase().contains("text/html"));
    assert!(body.contains("<html") || body.contains("<!doctype html"));

    let (status, _, _) = http_get(bound_addr, "/neosco-launcher/nonexistent.js").await;
    assert_eq!(status, 404);

    let (status, _, _) = http_get(bound_addr, "/neosco-launcher/api/v1/environments").await;
    assert_eq!(status, 404);

    // Closing the SQLite pool causes /readyz to report 503 while /healthz stays 200.
    store.close().await;
    let (status, _, _) = http_get(bound_addr, "/neosco-launcher/healthz").await;
    assert_eq!(status, 200);
    let (status, _, _) = http_get(bound_addr, "/neosco-launcher/readyz").await;
    assert_eq!(status, 503);

    handle.abort();
}

#[test]
fn cli_self_check_and_stub_commands() {
    let bin = env!("CARGO_BIN_EXE_neosco-launcher");
    let tmp = tempfile::tempdir().expect("tempdir");

    let self_check = Command::new(bin)
        .arg("--self-check")
        .env("NEOSCO_DATA_DIR", tmp.path())
        .output()
        .expect("run --self-check");
    assert!(
        self_check.status.success(),
        "expected --self-check to succeed, stderr: {}",
        String::from_utf8_lossy(&self_check.stderr)
    );

    let serve_self_check = Command::new(bin)
        .args(["serve", "--self-check"])
        .env("NEOSCO_DATA_DIR", tmp.path())
        .output()
        .expect("run serve --self-check");
    assert!(serve_self_check.status.success());

    for args in [
        vec!["stop-all"],
        vec!["service", "install"],
        vec!["service", "uninstall"],
    ] {
        let out = Command::new(bin).args(&args).output().expect("run stub");
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("not implemented yet"),
            "expected 'not implemented yet' for {args:?}, got: {stderr}"
        );
    }

    let reset_2fa = Command::new(bin)
        .args(["auth", "reset-2fa"])
        .env("NEOSCO_DATA_DIR", tmp.path())
        .output()
        .expect("run auth reset-2fa");
    assert!(
        reset_2fa.status.success(),
        "expected auth reset-2fa to succeed, stderr: {}",
        String::from_utf8_lossy(&reset_2fa.stderr)
    );
}

#[tokio::test]
async fn serve_initializes_state_db_master_key_runtime_json_and_readyz() {
    let bin = env!("CARGO_BIN_EXE_neosco-launcher");
    let tmp = tempfile::tempdir().expect("tempdir");

    let mut child = Command::new(bin)
        .args(["serve", "--port", "0", "--public-addr", "127.0.0.1:0"])
        .env("NEOSCO_DATA_DIR", tmp.path())
        .env_remove("NEOSCO_LAUNCHER_MASTER_KEY")
        .spawn()
        .expect("spawn serve");

    let deadline = Instant::now() + Duration::from_secs(10);
    let runtime = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!("serve exited unexpectedly with status {status}");
        }
        if let Ok(Some(info)) = read_runtime_json(tmp.path()) {
            break info;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("timed out waiting for runtime.json");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    assert_eq!(runtime.pid, child.id());
    assert!(runtime.admin_port > 0);
    assert_eq!(
        runtime.admin_url,
        format!("http://127.0.0.1:{}/neosco-launcher/", runtime.admin_port)
    );

    assert!(tmp.path().join(STATE_DB_FILE_NAME).exists());
    let key_path = tmp.path().join(MASTER_KEY_FILE_NAME);
    assert!(key_path.exists());

    #[cfg(unix)]
    {
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, runtime.admin_port));
    let (status, _, _) = http_get(addr, "/neosco-launcher/readyz").await;
    assert_eq!(status, 200);

    let _ = child.kill();
    let _ = child.wait();
}

#[tokio::test]
async fn cli_config_reset_key_rotate_and_system_backup_restore_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_neosco-launcher");
    let data_dir = tempfile::tempdir().expect("data_dir");

    // Seed state store with settings, environment, and secret.
    {
        let store = StateStore::open(&test_config(data_dir.path()))
            .await
            .expect("open store");
        store
            .seed_setting_from_env("publicAdminUi", json!(true))
            .await
            .unwrap();
        store
            .set_user_setting("publicAdminUi", json!(false))
            .await
            .unwrap();
        store
            .set_user_setting("statusTitle", json!("Custom"))
            .await
            .unwrap();

        store
            .create_environment(&Environment {
                schema_version: "1".to_owned(),
                slug: "site-prod".to_owned(),
                alias: Some("production".to_owned()),
                display_name: Some("Production".to_owned()),
                group: Some("prod".to_owned()),
                domains: vec![],
                default_app: None,
                channel: "stable".to_owned(),
                canonical_domain_only: false,
                public_status_visible: true,
                desired_state: DesiredState::Stopped,
            })
            .await
            .unwrap();
        store
            .set_secret("site-prod", "DB_PASSWORD", "s3cr3t-pass")
            .await
            .unwrap();
        store.close().await;
    }

    // 1. config reset <key>
    let reset_one = Command::new(bin)
        .args(["config", "reset", "publicAdminUi"])
        .env("NEOSCO_DATA_DIR", data_dir.path())
        .output()
        .expect("config reset key");
    assert!(
        reset_one.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&reset_one.stderr)
    );

    {
        let store = StateStore::open(&test_config(data_dir.path()))
            .await
            .unwrap();
        assert!(store.get_setting("publicAdminUi").await.unwrap().is_none());
        assert!(store.get_setting("statusTitle").await.unwrap().is_some());
        store.close().await;
    }

    // 2. config reset --all
    let reset_all = Command::new(bin)
        .args(["config", "reset", "--all"])
        .env("NEOSCO_DATA_DIR", data_dir.path())
        .output()
        .expect("config reset --all");
    assert!(reset_all.status.success());

    {
        let store = StateStore::open(&test_config(data_dir.path()))
            .await
            .unwrap();
        assert!(store.get_setting("statusTitle").await.unwrap().is_none());
        store.close().await;
    }

    // 3. key rotate refuses when NEOSCO_LAUNCHER_MASTER_KEY is set.
    let env_key = MasterKey::generate().to_base64();
    let rotate_blocked = Command::new(bin)
        .args(["key", "rotate"])
        .env("NEOSCO_DATA_DIR", data_dir.path())
        .env("NEOSCO_LAUNCHER_MASTER_KEY", &env_key)
        .output()
        .expect("key rotate blocked");
    assert!(!rotate_blocked.status.success());
    assert!(String::from_utf8_lossy(&rotate_blocked.stderr).contains("NEOSCO_LAUNCHER_MASTER_KEY"));

    // 4. key rotate succeeds when env override is unset and re-encrypts secrets.
    let old_key = load_or_create_master_key(data_dir.path()).unwrap();
    let rotate_ok = Command::new(bin)
        .args(["key", "rotate"])
        .env("NEOSCO_DATA_DIR", data_dir.path())
        .env_remove("NEOSCO_LAUNCHER_MASTER_KEY")
        .output()
        .expect("key rotate ok");
    assert!(
        rotate_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&rotate_ok.stderr)
    );
    let new_key = load_or_create_master_key(data_dir.path()).unwrap();
    assert_ne!(old_key.as_bytes(), new_key.as_bytes());

    // 5. system backup (raw + encrypted recovery bundle) and system restore into fresh dir.
    let backup_dir = tempfile::tempdir().expect("backup_dir");
    let raw_out = backup_dir.path().join("raw-state.db");
    let raw_backup = Command::new(bin)
        .args(["system", "backup", raw_out.to_str().unwrap()])
        .env("NEOSCO_DATA_DIR", data_dir.path())
        .env_remove("NEOSCO_LAUNCHER_MASTER_KEY")
        .output()
        .expect("raw backup");
    assert!(raw_backup.status.success());
    assert!(raw_out.exists());

    let bundle_out = backup_dir.path().join("full.neosco-bundle");
    let bundle_backup = Command::new(bin)
        .args([
            "system",
            "backup",
            bundle_out.to_str().unwrap(),
            "--bundle",
            "--passphrase",
            "bundle-pass-123",
        ])
        .env("NEOSCO_DATA_DIR", data_dir.path())
        .env_remove("NEOSCO_LAUNCHER_MASTER_KEY")
        .output()
        .expect("bundle backup");
    assert!(
        bundle_backup.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&bundle_backup.stderr)
    );
    assert!(bundle_out.exists());

    let restore_dir = tempfile::tempdir().expect("restore_dir");
    // Wrong passphrase fails.
    let bad_restore = Command::new(bin)
        .args([
            "system",
            "restore",
            bundle_out.to_str().unwrap(),
            "--passphrase",
            "wrong-pass",
        ])
        .env("NEOSCO_DATA_DIR", restore_dir.path())
        .output()
        .expect("bad restore");
    assert!(!bad_restore.status.success());

    // Live runtime.json PID blocks restore.
    write_runtime_json(
        restore_dir.path(),
        &RuntimeInfo {
            admin_url: "http://127.0.0.1:41000/neosco-launcher/".to_owned(),
            admin_port: 41000,
            pid: std::process::id(),
        },
    )
    .unwrap();
    let blocked_restore = Command::new(bin)
        .args([
            "system",
            "restore",
            bundle_out.to_str().unwrap(),
            "--passphrase",
            "bundle-pass-123",
        ])
        .env("NEOSCO_DATA_DIR", restore_dir.path())
        .output()
        .expect("blocked restore");
    assert!(!blocked_restore.status.success());

    fs::remove_file(restore_dir.path().join("runtime.json")).unwrap();
    let ok_restore = Command::new(bin)
        .args([
            "system",
            "restore",
            bundle_out.to_str().unwrap(),
            "--passphrase",
            "bundle-pass-123",
        ])
        .env("NEOSCO_DATA_DIR", restore_dir.path())
        .output()
        .expect("ok restore");
    assert!(
        ok_restore.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_restore.stderr)
    );

    let restored_store = StateStore::open(&test_config(restore_dir.path()))
        .await
        .expect("open restored store");
    assert!(
        restored_store
            .get_environment("site-prod")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        restored_store
            .resolve_secret_for_runtime("site-prod", "DB_PASSWORD")
            .await
            .unwrap()
            .as_deref(),
        Some("s3cr3t-pass")
    );
    restored_store.close().await;
}

async fn setup_dual_test_server(
    data_dir: &std::path::Path,
    port_range: &str,
) -> (
    AppServerState,
    SocketAddr,
    SocketAddr,
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    let cfg = LauncherConfig {
        data_dir: data_dir.to_path_buf(),
        port_range: PortRange::parse(port_range).expect("valid range"),
        port_block_size: 16,
        admin_port_override: None,
    };
    let store = Arc::new(StateStore::open(&cfg).await.expect("open state store"));
    let (log_ctrl, _) = LogController::build_filter_layer("info").expect("log layer");
    let master_key = load_or_create_master_key(data_dir).expect("master key");
    let obs = ObservabilityState::new(log_ctrl, master_key);
    let supervisor = Arc::new(SupervisorManager::new(Arc::clone(&store)));

    let state = AppServerState::initialize(store, supervisor, obs, true, false, None)
        .await
        .expect("init server state");

    let ephemeral = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let (admin_addr, admin_listener) = server::bind_listener(ephemeral).await.expect("bind admin");
    let (public_addr, public_listener) =
        server::bind_listener(ephemeral).await.expect("bind public");

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let admin_router = server::build_admin_router(state.clone());
    let mut admin_rx = shutdown_rx.clone();
    let admin_handle = tokio::spawn(async move {
        let _ = server::serve_plain_with_connect_info(admin_listener, admin_router, async move {
            while !*admin_rx.borrow() {
                if admin_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
    });

    let public_router = server::build_public_router(state.clone());
    let mut pub_rx = shutdown_rx;
    let public_handle = tokio::spawn(async move {
        let _ = server::serve_plain_with_connect_info(public_listener, public_router, async move {
            while !*pub_rx.borrow() {
                if pub_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
    });

    (
        state,
        admin_addr,
        public_addr,
        shutdown_tx,
        admin_handle,
        public_handle,
    )
}

#[tokio::test]
async fn dual_listeners_serve_probes_status_and_token_protected_metrics() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (state, admin_addr, public_addr, shutdown_tx, admin_h, public_h) =
        setup_dual_test_server(tmp.path(), "45000-45099").await;

    // Verify admin.token file exists with mode 0600 on Unix.
    let token_path = tmp.path().join(ADMIN_TOKEN_FILE_NAME);
    assert!(token_path.exists());
    #[cfg(unix)]
    {
        let mode = fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Both listeners serve /healthz, /readyz, and /status.
    for addr in [admin_addr, public_addr] {
        let hz = client
            .get(format!("http://{addr}/neosco-launcher/healthz"))
            .send()
            .await
            .unwrap();
        assert_eq!(hz.status(), 200);

        let rz = client
            .get(format!("http://{addr}/neosco-launcher/readyz"))
            .send()
            .await
            .unwrap();
        assert_eq!(rz.status(), 200);

        let st_html = client
            .get(format!("http://{addr}/neosco-launcher/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(st_html.status(), 200);
        assert!(
            st_html
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("text/html")
        );

        let st_json = client
            .get(format!("http://{addr}/neosco-launcher/status?format=json"))
            .send()
            .await
            .unwrap();
        assert_eq!(st_json.status(), 200);
        let body: Value = st_json.json().await.unwrap();
        assert_eq!(body["status"], "operational");
    }

    // /metrics on admin listener requires admin token by default.
    let metrics_unauth = client
        .get(format!("http://{admin_addr}/neosco-launcher/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_unauth.status(), 401);

    let metrics_bad_tok = client
        .get(format!("http://{admin_addr}/neosco-launcher/metrics"))
        .bearer_auth("wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_bad_tok.status(), 401);

    let metrics_ok = client
        .get(format!("http://{admin_addr}/neosco-launcher/metrics"))
        .bearer_auth(&state.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_ok.status(), 200);
    let prom_text = metrics_ok.text().await.unwrap();
    assert!(prom_text.contains("neosco_http_requests_total"));

    // Public listener never exposes /metrics.
    let metrics_public = client
        .get(format!("http://{public_addr}/neosco-launcher/metrics"))
        .bearer_auth(&state.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_public.status(), 404);

    // Turning publicAdminUi off hides UI on public listener while keeping /status and probes up.
    state
        .store
        .set_user_setting("publicAdminUi", json!(false))
        .await
        .unwrap();
    let ui_hidden = client
        .get(format!("http://{public_addr}/neosco-launcher/"))
        .send()
        .await
        .unwrap();
    assert_eq!(ui_hidden.status(), 404);

    let st_still_up = client
        .get(format!("http://{public_addr}/neosco-launcher/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(st_still_up.status(), 200);

    let _ = shutdown_tx.send(true);
    let _ = admin_h.await;
    let _ = public_h.await;
    state.store.close().await;
}

#[cfg(unix)]
#[tokio::test]
async fn live_http_proxy_headers_stripping_trusted_proxy_and_static_spa() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (state, _admin_addr, public_addr, shutdown_tx, admin_h, public_h) =
        setup_dual_test_server(tmp.path(), "45100-45199").await;

    // Create environment and both a process app (`api`) and a static SPA app (`web`).
    let env = Environment {
        schema_version: "1".to_owned(),
        slug: "site-prod".to_owned(),
        alias: Some("prod".to_owned()),
        display_name: Some("Production".to_owned()),
        group: None,
        domains: vec![],
        default_app: Some("web".to_owned()),
        channel: "stable".to_owned(),
        canonical_domain_only: false,
        public_status_visible: true,
        desired_state: DesiredState::Running,
    };
    state.store.create_environment(&env).await.unwrap();

    let api_app = state
        .store
        .create_app(&App {
            id: "app-api".to_owned(),
            environment: "site-prod".to_owned(),
            name: "api".to_owned(),
            alias: None,
            display_name: Some("API".to_owned()),
            domains: vec![],
            kind: AppKind::Process,
            provider: None,
            settings: json!({
                "releaseSource": "none",
                "executable": "sleep",
                "args": ["30"],
                "health": { "type": "process" },
                "healthTimeoutSeconds": 5,
                "stopTimeoutSeconds": 2
            }),
            desired_state: DesiredState::Running,
            public_status_visible: true,
            canonical_domain_only: false,
            created_at: "2026-12-01T00:00:00Z".to_owned(),
            updated_at: "2026-12-01T00:00:00Z".to_owned(),
        })
        .await
        .unwrap();

    // Prepare local static SPA directory.
    let static_dir = tmp.path().join("static-web");
    fs::create_dir_all(static_dir.join("assets")).unwrap();
    fs::write(
        static_dir.join("index.html"),
        "<!doctype html><html><head><title>Portal</title></head><body>SPA</body></html>",
    )
    .unwrap();
    fs::write(static_dir.join("assets/app.js"), "console.log('spa-ok');").unwrap();

    state
        .store
        .create_app(&App {
            id: "app-web".to_owned(),
            environment: "site-prod".to_owned(),
            name: "web".to_owned(),
            alias: None,
            display_name: Some("Portal".to_owned()),
            domains: vec![],
            kind: AppKind::Static,
            provider: None,
            settings: json!({
                "releaseSource": "none",
                "localPath": static_dir.to_string_lossy(),
                "spa": true
            }),
            desired_state: DesiredState::Running,
            public_status_visible: true,
            canonical_domain_only: false,
            created_at: "2026-12-01T00:00:00Z".to_owned(),
            updated_at: "2026-12-01T00:00:00Z".to_owned(),
        })
        .await
        .unwrap();

    let snap = state
        .supervisor
        .start_app(&env, &api_app, None)
        .await
        .expect("start dummy process");
    let upstream_port = snap.port.expect("allocated port");

    // Bind in-process HTTP echo upstream on the allocated loopback port.
    let upstream_router = Router::new().route(
        "/echo",
        get(|headers: HeaderMap| async move {
            let hdr = |k: &str| {
                headers
                    .get(k)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            };
            let body = json!({
                "clientIp": hdr("x-neosco-client-ip"),
                "xff": hdr("x-forwarded-for"),
                "proto": hdr("x-forwarded-proto"),
                "host": hdr("x-forwarded-host"),
                "prefix": hdr("x-forwarded-prefix"),
                "realIp": hdr("x-real-ip"),
                "traceparent": hdr("traceparent"),
            });
            (
                StatusCode::OK,
                [
                    (header::SERVER, "UpstreamLeak/1.0"),
                    (
                        axum::http::header::HeaderName::from_static("x-powered-by"),
                        "SecretFramework",
                    ),
                ],
                axum::Json(body),
            )
        }),
    );
    let upstream_listener = tokio::net::TcpListener::bind(("127.0.0.1", upstream_port))
        .await
        .expect("bind upstream");
    let upstream_task = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_router).await;
    });

    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Untrusted peer: spoofed forwarding headers & traceparent are stripped and replaced.
    let spoofed_tp = "00-11111111111111111111111111111111-2222222222222222-01";
    let resp = client
        .get(format!("http://{public_addr}/prod/api/echo"))
        .header("X-Forwarded-For", "198.51.100.77")
        .header("X-Real-IP", "198.51.100.77")
        .header("X-Forwarded-Prefix", "/spoofed/")
        .header("traceparent", spoofed_tp)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    // Upstream Server and X-Powered-By headers stripped by default security header policy.
    assert!(resp.headers().get(header::SERVER).is_none());
    assert!(resp.headers().get("x-powered-by").is_none());

    let echo: Value = resp.json().await.unwrap();
    assert_eq!(echo["clientIp"], "127.0.0.1");
    assert_eq!(echo["xff"], "127.0.0.1");
    assert_eq!(echo["proto"], "http");
    assert_eq!(echo["prefix"], "/prod/api/");
    assert!(echo["realIp"].is_null());
    let tp = echo["traceparent"].as_str().expect("traceparent injected");
    assert!(tp.starts_with("00-"));
    assert_ne!(tp, spoofed_tp);

    // 2. Static SPA serving via public proxy (`/prod/web/...` -> `<base href="/prod/web/">`,
    //    `runtime-config.json`, assets, missing `.js` 404).
    let spa_resp = client
        .get(format!("http://{public_addr}/prod/web/users/42"))
        .send()
        .await
        .unwrap();
    assert_eq!(spa_resp.status(), 200);
    let spa_html = spa_resp.text().await.unwrap();
    assert!(spa_html.contains("<base href=\"/prod/web/\">"));

    let rc_resp = client
        .get(format!("http://{public_addr}/prod/web/runtime-config.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(rc_resp.status(), 200);
    let rc_json: Value = rc_resp.json().await.unwrap();
    assert_eq!(rc_json["basePath"], "/prod/web/");
    assert_eq!(rc_json["environment"], "site-prod");
    assert_eq!(rc_json["app"], "web");

    let js_resp = client
        .get(format!("http://{public_addr}/prod/web/assets/app.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(js_resp.status(), 200);
    assert_eq!(js_resp.text().await.unwrap(), "console.log('spa-ok');");

    let missing_js = client
        .get(format!("http://{public_addr}/prod/web/assets/missing.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_js.status(), 404);

    // 3. Enable `requireTrustedProxy = true` without 127.0.0.1 in `trustedProxies`:
    //    App routes return 403, while /healthz and /readyz bypass and return 200.
    let mut sec_cfg = state.security.global_config().await;
    sec_cfg.require_trusted_proxy = true;
    sec_cfg.trusted_proxies = vec![];
    state.security.update_global_config(sec_cfg).await.unwrap();

    let blocked = client
        .get(format!("http://{public_addr}/prod/api/echo"))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), 403);

    let healthz_bypass = client
        .get(format!("http://{public_addr}/neosco-launcher/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(healthz_bypass.status(), 200);

    let readyz_bypass = client
        .get(format!("http://{public_addr}/neosco-launcher/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(readyz_bypass.status(), 200);

    // 4. Add 127.0.0.1/32 as trusted proxy -> X-Forwarded-For client IP and traceparent continue.
    let mut sec_cfg = state.security.global_config().await;
    sec_cfg.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    state.security.update_global_config(sec_cfg).await.unwrap();

    let trusted_resp = client
        .get(format!("http://{public_addr}/prod/api/echo"))
        .header("X-Forwarded-For", "203.0.113.50, 127.0.0.1")
        .header("traceparent", spoofed_tp)
        .send()
        .await
        .unwrap();
    assert_eq!(trusted_resp.status(), 200);
    let trusted_echo: Value = trusted_resp.json().await.unwrap();
    assert_eq!(trusted_echo["clientIp"], "203.0.113.50");
    let continued_tp = trusted_echo["traceparent"].as_str().unwrap();
    assert!(continued_tp.starts_with("00-11111111111111111111111111111111-"));

    upstream_task.abort();
    state.supervisor.stop_all_apps().await.unwrap();
    let _ = shutdown_tx.send(true);
    let _ = admin_h.await;
    let _ = public_h.await;
    state.store.close().await;
}

#[cfg(unix)]
#[tokio::test]
async fn live_sse_and_websocket_proxy_with_clean_blue_green_close() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (state, _admin_addr, public_addr, shutdown_tx, admin_h, public_h) =
        setup_dual_test_server(tmp.path(), "45200-45299").await;

    let env = Environment {
        schema_version: "1".to_owned(),
        slug: "site-prod".to_owned(),
        alias: Some("prod".to_owned()),
        display_name: None,
        group: None,
        domains: vec![],
        default_app: None,
        channel: "stable".to_owned(),
        canonical_domain_only: false,
        public_status_visible: true,
        desired_state: DesiredState::Running,
    };
    state.store.create_environment(&env).await.unwrap();

    let app = state
        .store
        .create_app(&App {
            id: "app-stream".to_owned(),
            environment: "site-prod".to_owned(),
            name: "stream".to_owned(),
            alias: None,
            display_name: None,
            domains: vec![],
            kind: AppKind::Process,
            provider: None,
            settings: json!({
                "releaseSource": "none",
                "executable": "sleep",
                "args": ["30"],
                "health": { "type": "process" },
                "healthTimeoutSeconds": 5,
                "stopTimeoutSeconds": 2
            }),
            desired_state: DesiredState::Running,
            public_status_visible: true,
            canonical_domain_only: false,
            created_at: "2026-12-01T00:00:00Z".to_owned(),
            updated_at: "2026-12-01T00:00:00Z".to_owned(),
        })
        .await
        .unwrap();

    let snap = state
        .supervisor
        .start_app(&env, &app, None)
        .await
        .expect("start stream app");
    let port = snap.port.expect("port");

    let (sse_gate_tx, sse_gate_rx) = mpsc::channel::<Bytes>(4);
    let sse_gate_tx = Arc::new(sse_gate_tx);
    let sse_gate_rx = Arc::new(tokio::sync::Mutex::new(Some(sse_gate_rx)));

    // Pre-send first SSE chunk immediately; second chunk is triggered by test after verifying zero-buffering.
    sse_gate_tx
        .send(Bytes::from_static(b"data: chunk-1\n\n"))
        .await
        .unwrap();

    let upstream_router = Router::new()
        .route(
            "/sse",
            get({
                let sse_gate_rx = Arc::clone(&sse_gate_rx);
                move || async move {
                    let rx = sse_gate_rx
                        .lock()
                        .await
                        .take()
                        .expect("single SSE test stream");
                    let stream = ReceiverStream::new(rx).map(Ok::<Bytes, std::convert::Infallible>);
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        Body::from_stream(stream),
                    )
                }
            }),
        )
        .route(
            "/ws",
            get(|ws: WebSocketUpgrade, headers: HeaderMap| async move {
                assert!(headers.get("x-neosco-client-ip").is_some());
                assert_eq!(
                    headers
                        .get("x-forwarded-prefix")
                        .and_then(|v| v.to_str().ok()),
                    Some("/prod/stream/")
                );
                ws.protocols(["chat.v1"])
                    .on_upgrade(|mut socket| async move {
                        while let Some(Ok(msg)) = socket.recv().await {
                            match msg {
                                AxumWsMessage::Text(t) => {
                                    let _ = socket.send(AxumWsMessage::Text(t)).await;
                                }
                                AxumWsMessage::Binary(b) => {
                                    let _ = socket.send(AxumWsMessage::Binary(b)).await;
                                }
                                AxumWsMessage::Close(_) => break,
                                _ => {}
                            }
                        }
                    })
            }),
        );

    let upstream_listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind upstream");
    let upstream_task = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_router).await;
    });

    // 1. Live SSE zero-buffering streaming test + clean close on port switch.
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let sse_resp = client
        .get(format!("http://{public_addr}/prod/stream/sse"))
        .send()
        .await
        .expect("SSE connect");
    assert_eq!(sse_resp.status(), 200);
    let mut sse_stream = sse_resp.bytes_stream();

    // First chunk must arrive immediately BEFORE second chunk is sent or stream closes!
    let first_chunk = tokio::time::timeout(Duration::from_secs(2), sse_stream.next())
        .await
        .expect("first SSE chunk timeout")
        .expect("stream open")
        .expect("chunk ok");
    assert_eq!(first_chunk.as_ref(), b"data: chunk-1\n\n");

    // Now emit second chunk and verify immediate receipt.
    sse_gate_tx
        .send(Bytes::from_static(b"data: chunk-2\n\n"))
        .await
        .unwrap();
    let second_chunk = tokio::time::timeout(Duration::from_secs(2), sse_stream.next())
        .await
        .expect("second SSE chunk timeout")
        .expect("stream open")
        .expect("chunk ok");
    assert_eq!(second_chunk.as_ref(), b"data: chunk-2\n\n");

    // 2. Live WebSocket echo test with subprotocol preservation.
    let mut ws_req = format!("ws://{public_addr}/prod/stream/ws")
        .into_client_request()
        .unwrap();
    ws_req
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", "chat.v1".parse().unwrap());
    let (mut ws_client, ws_resp) = connect_async(ws_req).await.expect("WS connect");
    assert_eq!(
        ws_resp
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok()),
        Some("chat.v1")
    );

    ws_client
        .send(TungsteniteMessage::Text("hello-ws".into()))
        .await
        .unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(2), ws_client.next())
        .await
        .expect("ws echo timeout")
        .expect("ws frame")
        .expect("ws ok");
    assert_eq!(echoed, TungsteniteMessage::Text("hello-ws".into()));

    // 3. Simulate blue/green port switch: close all streaming connections on `port`.
    let closed_count = state
        .streams
        .close_connections_for_port("site-prod", "stream", port, Duration::ZERO)
        .await;
    assert_eq!(closed_count, 2);

    // WebSocket client must receive 1001 Going Away close frame.
    let close_msg = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(frame)) = ws_client.next().await {
            if let TungsteniteMessage::Close(cf) = frame {
                return cf;
            }
        }
        None
    })
    .await
    .expect("ws close timeout")
    .expect("expected CloseFrame");
    assert_eq!(close_msg.code, CloseCode::Away);
    assert_eq!(close_msg.reason.as_str(), "Going Away");

    // SSE stream must also terminate cleanly without waiting for upstream EOF.
    let sse_end = tokio::time::timeout(Duration::from_secs(2), sse_stream.next())
        .await
        .expect("SSE close timeout");
    assert!(sse_end.is_none());

    upstream_task.abort();
    state.supervisor.stop_all_apps().await.unwrap();
    let _ = shutdown_tx.send(true);
    let _ = admin_h.await;
    let _ = public_h.await;
    state.store.close().await;
}
