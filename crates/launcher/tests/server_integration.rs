use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use neosco_launcher::config::{LauncherConfig, PortRange};
use neosco_launcher::contracts::environment::{DesiredState, Environment};
use neosco_launcher::crypto::{MASTER_KEY_FILE_NAME, MasterKey, load_or_create_master_key};
use neosco_launcher::server;
use neosco_launcher::state::{
    RuntimeInfo, STATE_DB_FILE_NAME, StateStore, read_runtime_json, write_runtime_json,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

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
        vec!["auth", "reset-2fa"],
    ] {
        let out = Command::new(bin).args(&args).output().expect("run stub");
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("not implemented yet"),
            "expected 'not implemented yet' for {args:?}, got: {stderr}"
        );
    }
}

#[tokio::test]
async fn serve_initializes_state_db_master_key_runtime_json_and_readyz() {
    let bin = env!("CARGO_BIN_EXE_neosco-launcher");
    let tmp = tempfile::tempdir().expect("tempdir");

    let mut child = Command::new(bin)
        .args(["serve", "--port", "0"])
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
