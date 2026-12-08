use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use neosco_launcher::api::AuthMode;
use neosco_launcher::config::{LauncherConfig, PortRange};
use neosco_launcher::crypto::load_or_create_master_key;
use neosco_launcher::observability::ObservabilityState;
use neosco_launcher::observability::logging::LogController;
use neosco_launcher::security::totp::totp_code_at;
use neosco_launcher::server::{self, AppServerState};
use neosco_launcher::state::StateStore;
use neosco_launcher::supervisor::SupervisorManager;
use serde_json::{Value, json};
use sqlx::{Connection as _, SqliteConnection};
use tempfile::TempDir;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;

struct TestServer {
    state: AppServerState,
    admin_addr: SocketAddr,
    public_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    admin_handle: JoinHandle<()>,
    public_handle: JoinHandle<()>,
}

impl TestServer {
    fn admin_api(&self, path: &str) -> String {
        format!("http://{}/neosco-launcher/api/v1{path}", self.admin_addr)
    }

    fn public_api(&self, path: &str) -> String {
        format!("http://{}/neosco-launcher/api/v1{path}", self.public_addr)
    }

    fn public_root(&self, path: &str) -> String {
        format!("http://{}{path}", self.public_addr)
    }

    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.admin_handle.await;
        let _ = self.public_handle.await;
        let _ = self.state.supervisor.stop_all_apps().await;
        self.state.store.close().await;
    }
}

async fn start_test_server(
    data_dir: &Path,
    port_range: &str,
    auth_mode: AuthMode,
    public_admin_ui: bool,
) -> TestServer {
    let cfg = LauncherConfig {
        data_dir: data_dir.to_path_buf(),
        port_range: PortRange::parse(port_range).expect("valid port range"),
        port_block_size: 16,
        admin_port_override: None,
    };
    let store = Arc::new(StateStore::open(&cfg).await.expect("open state store"));
    let (log_ctrl, _) = LogController::build_filter_layer("info").expect("log layer");
    let master_key = load_or_create_master_key(data_dir).expect("master key");
    let obs = ObservabilityState::new(log_ctrl, master_key);
    let supervisor = Arc::new(SupervisorManager::new(Arc::clone(&store)));

    let state = AppServerState::initialize(store, supervisor, obs, public_admin_ui, false, None)
        .await
        .expect("init server state")
        .with_auth_mode(auth_mode)
        .with_fleet_no_proxy(true);

    let ephemeral = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let (admin_addr, admin_listener) = server::bind_listener(ephemeral).await.expect("bind admin");
    let (public_addr, public_listener) =
        server::bind_listener(ephemeral).await.expect("bind public");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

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

    TestServer {
        state,
        admin_addr,
        public_addr,
        shutdown_tx,
        admin_handle,
        public_handle,
    }
}

fn no_proxy_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("build reqwest client")
}

fn extract_session_cookie_value(resp: &reqwest::Response) -> Option<String> {
    for val in resp.headers().get_all(reqwest::header::SET_COOKIE) {
        if let Ok(s) = val.to_str() {
            for part in s.split(';') {
                if let Some((k, v)) = part.trim().split_once('=')
                    && k.trim() == "neosco_session"
                {
                    let tok = v.trim().to_owned();
                    if !tok.is_empty() {
                        return Some(tok);
                    }
                }
            }
        }
    }
    None
}

async fn read_sse_until(
    resp: reqwest::Response,
    needle: &str,
    max_wait: Duration,
) -> Option<String> {
    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    let deadline = tokio::time::Instant::now() + max_wait;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let rem = deadline - now;
        match timeout(rem, stream.next()).await {
            Ok(Some(Ok(chunk))) => {
                buf.push_str(&String::from_utf8_lossy(&chunk));
                if buf.contains(needle) {
                    return Some(buf);
                }
            }
            _ => return None,
        }
    }
}

#[tokio::test]
async fn auth_lifecycle_password_2fa_csrf_one_time_and_cli_reset() {
    let dir = TempDir::new().unwrap();
    let srv = start_test_server(dir.path(), "44100-44299", AuthMode::Password, true).await;
    let client = no_proxy_client();

    // 1. Unauthenticated session info shows setupRequired=true.
    let session_res = client
        .get(srv.admin_api("/auth/session"))
        .send()
        .await
        .unwrap();
    assert_eq!(session_res.status(), 200);
    let session_json: Value = session_res.json().await.unwrap();
    assert_eq!(session_json["authMode"], "password");
    assert_eq!(session_json["setupRequired"], true);
    assert_eq!(session_json["authenticated"], false);

    // Protected route rejects unauthenticated access in password mode.
    let unauth_envs = client
        .get(srv.admin_api("/environments"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_envs.status(), 401);

    // 2. First-run setup succeeds, second returns 409 Conflict.
    let setup_res = client
        .post(srv.admin_api("/auth/setup"))
        .json(&json!({ "password": "test-admin-password-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(setup_res.status(), 200);

    let dup_setup = client
        .post(srv.admin_api("/auth/setup"))
        .json(&json!({ "password": "another-password" }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_setup.status(), 409);

    // Configure trusted proxy + stricter alwaysAllow so spoofed X-Forwarded-For IP gets auto-banned on 5 failures.
    let mut sec_cfg = srv.state.security.global_config().await;
    sec_cfg.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    sec_cfg.require_trusted_proxy = false;
    sec_cfg.client_ip_header = "X-Forwarded-For".to_owned();
    sec_cfg.always_allow_cidrs = vec!["127.0.0.1/32".parse().unwrap(), "::1/128".parse().unwrap()];
    sec_cfg.auto_ban.auth_failures_threshold = 3;
    srv.state
        .security
        .update_global_config(sec_cfg)
        .await
        .expect("save sec cfg");

    // 3. Wrong-password brute-force lockout from external client IP (via trusted proxy).
    for _ in 0..3 {
        let fail_res = client
            .post(srv.public_api("/auth/login"))
            .header("X-Forwarded-For", "198.51.100.77")
            .json(&json!({ "password": "wrong-password" }))
            .send()
            .await
            .unwrap();
        assert_eq!(fail_res.status(), 401);
    }
    let locked_res = client
        .post(srv.public_api("/auth/login"))
        .header("X-Forwarded-For", "198.51.100.77")
        .json(&json!({ "password": "test-admin-password-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(locked_res.status(), 403);
    let locked_body: Value = locked_res.json().await.unwrap();
    assert!(
        locked_body["code"] == "forbidden" || locked_body["code"] == "AUTH_LOCKED_OUT",
        "unexpected lock response: {locked_body}"
    );

    // 4. Valid login sets HttpOnly SameSite=Strict cookie.
    let login_res = client
        .post(srv.admin_api("/auth/login"))
        .json(&json!({ "password": "test-admin-password-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_res.status(), 200);
    let set_cookie_raw = login_res
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie_raw.contains("HttpOnly"));
    assert!(set_cookie_raw.contains("SameSite=Strict"));
    assert!(set_cookie_raw.contains("Max-Age=43200"));
    let cookie = extract_session_cookie_value(&login_res).expect("neosco_session cookie");

    // 5. Cookie-authenticated mutating requests enforce Origin/Sec-Fetch-Site CSRF protection.
    let csrf_fail = client
        .post(srv.admin_api("/environments"))
        .header("Cookie", format!("neosco_session={cookie}"))
        .header("Origin", "https://cross-site.example")
        .json(&json!({ "slug": "blocked-csrf" }))
        .send()
        .await
        .unwrap();
    assert_eq!(csrf_fail.status(), 403);
    let csrf_body: Value = csrf_fail.json().await.unwrap();
    assert_eq!(csrf_body["code"], "CSRF_CHECK_FAILED");

    let csrf_ok = client
        .post(srv.admin_api("/environments"))
        .header("Cookie", format!("neosco_session={cookie}"))
        .header("Sec-Fetch-Site", "same-origin")
        .json(&json!({ "slug": "auth-test-env" }))
        .send()
        .await
        .unwrap();
    assert_eq!(csrf_ok.status(), 201);

    // 6. TOTP enrollment, status check, logout, TOTP login, and single-use recovery code.
    let enroll_res = client
        .post(srv.admin_api("/auth/2fa"))
        .header("Cookie", format!("neosco_session={cookie}"))
        .header("Sec-Fetch-Site", "same-origin")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll_res.status(), 200);
    let enroll_json: Value = enroll_res.json().await.unwrap();
    let secret_base32 = enroll_json["secretBase32"].as_str().unwrap().to_owned();
    let recovery_codes: Vec<String> = enroll_json["recoveryCodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert!(!secret_base32.is_empty());
    assert_eq!(recovery_codes.len(), 8);
    assert!(
        enroll_json["qrSvg"]
            .as_str()
            .is_some_and(|svg| svg.contains("<svg"))
    );

    // Enrollment alone must not enable 2FA.
    let pending_status: Value = client
        .get(srv.admin_api("/auth/2fa"))
        .header("Cookie", format!("neosco_session={cookie}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pending_status["enabled"], false);
    assert_eq!(pending_status["pendingEnrollment"], true);

    // A wrong confirmation code is rejected and leaves 2FA disabled.
    let confirm_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let good_code = totp_code_at(&secret_base32, confirm_secs).unwrap();
    let bad_code = if good_code == "123456" {
        "654321"
    } else {
        "123456"
    };
    let bad_confirm = client
        .post(srv.admin_api("/auth/2fa"))
        .header("Cookie", format!("neosco_session={cookie}"))
        .header("Sec-Fetch-Site", "same-origin")
        .json(&json!({ "code": bad_code }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_confirm.status(), 400);

    let confirm = client
        .post(srv.admin_api("/auth/2fa"))
        .header("Cookie", format!("neosco_session={cookie}"))
        .header("Sec-Fetch-Site", "same-origin")
        .json(&json!({ "code": good_code }))
        .send()
        .await
        .unwrap();
    assert_eq!(confirm.status(), 200);

    // Disabling active 2FA without a code is refused.
    let disable_without_code = client
        .delete(srv.admin_api("/auth/2fa"))
        .header("Cookie", format!("neosco_session={cookie}"))
        .header("Sec-Fetch-Site", "same-origin")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(disable_without_code.status(), 400);

    let twofa_status: Value = client
        .get(srv.admin_api("/auth/2fa"))
        .header("Cookie", format!("neosco_session={cookie}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(twofa_status["enabled"], true);
    assert_eq!(twofa_status["remainingRecoveryCodes"], 8);

    // Logout deletes session.
    let logout_res = client
        .post(srv.admin_api("/auth/logout"))
        .header("Cookie", format!("neosco_session={cookie}"))
        .header("Sec-Fetch-Site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(logout_res.status(), 200);
    let after_logout = client
        .get(srv.admin_api("/environments"))
        .header("Cookie", format!("neosco_session={cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(after_logout.status(), 401);

    // Login without TOTP fails with TOTP_REQUIRED.
    let missing_totp = client
        .post(srv.admin_api("/auth/login"))
        .json(&json!({ "password": "test-admin-password-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_totp.status(), 401);
    let missing_body: Value = missing_totp.json().await.unwrap();
    assert_eq!(missing_body["code"], "TOTP_REQUIRED");

    // Login with live generated TOTP code succeeds.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let live_code = totp_code_at(&secret_base32, now_secs).unwrap();
    let totp_login = client
        .post(srv.admin_api("/auth/login"))
        .json(&json!({ "password": "test-admin-password-1", "totpCode": live_code }))
        .send()
        .await
        .unwrap();
    assert_eq!(totp_login.status(), 200);

    // Login with recovery code succeeds once and fails if reused.
    let rec_code = &recovery_codes[0];
    let rec_login = client
        .post(srv.admin_api("/auth/login"))
        .json(&json!({ "password": "test-admin-password-1", "totpCode": rec_code }))
        .send()
        .await
        .unwrap();
    assert_eq!(rec_login.status(), 200);

    let rec_reuse = client
        .post(srv.admin_api("/auth/login"))
        .json(&json!({ "password": "test-admin-password-1", "totpCode": rec_code }))
        .send()
        .await
        .unwrap();
    assert_eq!(rec_reuse.status(), 401);

    // 7. One-time token issuance & single-use exchange into session cookie.
    let ott_res = client
        .post(srv.admin_api("/auth/one-time-token"))
        .header("X-Neosco-Admin-Token", &srv.state.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(ott_res.status(), 200);
    let ott_json: Value = ott_res.json().await.unwrap();
    let ott = ott_json["token"].as_str().unwrap().to_owned();

    let exch_res = client
        .post(srv.admin_api("/auth/one-time-exchange"))
        .json(&json!({ "token": ott }))
        .send()
        .await
        .unwrap();
    assert_eq!(exch_res.status(), 200);
    let exch_cookie = extract_session_cookie_value(&exch_res).expect("exchanged cookie");
    let check_sess = client
        .get(srv.admin_api("/auth/session"))
        .header("Cookie", format!("neosco_session={exch_cookie}"))
        .send()
        .await
        .unwrap();
    let check_json: Value = check_sess.json().await.unwrap();
    assert_eq!(check_json["authenticated"], true);
    assert_eq!(check_json["authMethod"], "cookie");

    let reuse_ott = client
        .post(srv.admin_api("/auth/one-time-exchange"))
        .json(&json!({ "token": ott }))
        .send()
        .await
        .unwrap();
    assert_eq!(reuse_ott.status(), 401);

    srv.shutdown().await;

    // 8. CLI `neosco-launcher auth reset-2fa` clears TOTP in SQLite cleanly.
    let cli_out = Command::new(env!("CARGO_BIN_EXE_neosco-launcher"))
        .env("NEOSCO_DATA_DIR", dir.path())
        .args(["auth", "reset-2fa"])
        .output()
        .expect("run reset-2fa CLI");
    assert!(
        cli_out.status.success(),
        "reset-2fa failed: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );

    // Reopen server and confirm TOTP is disabled.
    let srv2 = start_test_server(dir.path(), "44100-44299", AuthMode::Password, false).await;
    let status_after: Value = client
        .get(srv2.admin_api("/auth/2fa"))
        .header("X-Neosco-Admin-Token", &srv2.state.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status_after["enabled"], false);
    srv2.shutdown().await;
}

#[tokio::test]
async fn env_app_lifecycle_clone_export_import_stop_guard_and_utility() {
    let dir = TempDir::new().unwrap();
    let site_dir = dir.path().join("static-site");
    fs::create_dir_all(&site_dir).unwrap();
    fs::write(site_dir.join("index.html"), "<h1>Static App OK</h1>").unwrap();

    let srv = start_test_server(dir.path(), "44300-44499", AuthMode::None, false).await;
    let client = no_proxy_client();

    // 1. Create environment + write-only secret + static app.
    let create_env = client
        .post(srv.admin_api("/environments"))
        .json(&json!({
            "slug": "prod",
            "displayName": "Production",
            "desiredState": "RUNNING"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_env.status(), 201);

    let put_secret = client
        .put(srv.admin_api("/environments/prod/secrets"))
        .json(&json!({
            "name": "API_SECRET",
            "value": "super-secret-value-never-exposed"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_secret.status(), 200);

    let list_secrets = client
        .get(srv.admin_api("/environments/prod/secrets"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(list_secrets.contains("API_SECRET"));
    assert!(!list_secrets.contains("super-secret-value-never-exposed"));

    let create_static = client
        .post(srv.admin_api("/environments/prod/apps"))
        .json(&json!({
            "name": "web",
            "kind": "static",
            "desiredState": "RUNNING",
            "settings": { "releaseSource": "none", "localPath": site_dir.display().to_string() }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_static.status(), 201);

    // 2. Clone prod -> staging (allocates new port block, desiredState=STOPPED, placeholders only).
    let clone_res = client
        .post(srv.admin_api("/environments/prod/clone"))
        .json(&json!({ "targetSlug": "staging" }))
        .send()
        .await
        .unwrap();
    assert_eq!(clone_res.status(), 201);
    let clone_text = clone_res.text().await.unwrap();
    assert!(!clone_text.contains("super-secret-value-never-exposed"));
    let clone_json: Value = serde_json::from_str(&clone_text).unwrap();
    assert_eq!(clone_json["environment"]["slug"], "staging");
    assert_eq!(clone_json["secretPlaceholders"][0]["name"], "API_SECRET");
    assert_ne!(clone_json["portBlock"]["blockIndex"], 0);

    // 3. Export & import omits secret values.
    let export_text = client
        .get(srv.admin_api("/environments/prod/export"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(export_text.contains("${API_SECRET}"));
    assert!(!export_text.contains("super-secret-value-never-exposed"));

    let mut import_payload: Value = serde_json::from_str(&export_text).unwrap();
    import_payload["environment"]["slug"] = json!("imported-env");
    let import_res = client
        .post(srv.admin_api("/environments/import"))
        .json(&import_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(import_res.status(), 201);

    // 4. Starting an app inside a STOPPED environment fails with 409 Conflict.
    let stopped_start = client
        .post(srv.admin_api("/environments/staging/apps/web/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(stopped_start.status(), 409);
    let stopped_body: Value = stopped_start.json().await.unwrap();
    assert!(
        stopped_body["code"] == "CONFLICT" || stopped_body["code"] == "ENVIRONMENT_STOPPED",
        "unexpected stopped-env error: {stopped_body}"
    );

    // 5. Process app reload confirmDowntime guard + SSE log follow (Unix).
    #[cfg(unix)]
    {
        let proc_create = client
            .post(srv.admin_api("/environments/prod/apps"))
            .json(&json!({
                "name": "worker",
                "kind": "process",
                "desiredState": "RUNNING",
                "settings": {
                    "releaseSource": "none",
                    "executable": "sh",
                    "args": ["-c", "echo boot-log-line; exec sleep 30"],
                    "supportsParallelInstances": false,
                    "health": { "type": "process" },
                    "healthTimeoutSeconds": 3,
                    "stopTimeoutSeconds": 2
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(proc_create.status(), 201);

        let start_worker = client
            .post(srv.admin_api("/environments/prod/apps/worker/start"))
            .send()
            .await
            .unwrap();
        assert_eq!(start_worker.status(), 200);

        // Non-parallel reload without confirmDowntime returns 409 Conflict.
        let reload_blocked = client
            .post(srv.admin_api("/environments/prod/apps/worker/reload"))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(reload_blocked.status(), 409);

        let reload_ok = client
            .post(srv.admin_api("/environments/prod/apps/worker/reload"))
            .json(&json!({ "confirmDowntime": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(reload_ok.status(), 200);

        // Stream SSE logs via `?follow=true`.
        let sse_resp = client
            .get(srv.admin_api("/environments/prod/apps/worker/logs?follow=true&lines=50"))
            .send()
            .await
            .unwrap();
        assert_eq!(sse_resp.status(), 200);
        let sse_text = read_sse_until(sse_resp, "boot-log-line", Duration::from_secs(5))
            .await
            .expect("expected boot-log-line in SSE logs stream");
        assert!(sse_text.contains("event: log"));

        let stop_prod = client
            .post(srv.admin_api("/environments/prod/stop"))
            .send()
            .await
            .unwrap();
        assert_eq!(stop_prod.status(), 200);
    }

    // 6. Utility, activity, doctor, ports, and system backup endpoints.
    let ports: Value = client
        .get(srv.admin_api("/ports"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!ports["blocks"].as_array().unwrap().is_empty());

    let port_check: Value = client
        .get(srv.admin_api("/ports/check?port=44355"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(port_check["port"], 44355);

    let doctor: Value = client
        .get(srv.admin_api("/doctor"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(doctor["ok"], true);

    let activity: Value = client
        .get(srv.admin_api("/activity?limit=10"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!activity["entries"].as_array().unwrap().is_empty());

    let raw_db = client
        .get(srv.admin_api("/system/backup"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert!(raw_db.starts_with(b"SQLite format 3\0"));

    let bundle_bytes = client
        .post(srv.admin_api("/system/backup"))
        .json(&json!({ "bundle": true, "passphrase": "recovery-pass-123" }))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert!(!bundle_bytes.is_empty());

    srv.shutdown().await;
}

#[tokio::test]
async fn db_app_schema_query_csv_backup_unlock_and_restore() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("app-data.sqlite");

    // Prepare a real SQLite database file with test rows.
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());
    let mut conn = SqliteConnection::connect(&db_url).await.unwrap();
    sqlx::query("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL)")
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::query("INSERT INTO items (id, label) VALUES (1, 'alpha'), (2, 'beta')")
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();

    let srv = start_test_server(dir.path(), "44500-44699", AuthMode::None, false).await;
    let client = no_proxy_client();

    client
        .post(srv.admin_api("/environments"))
        .json(&json!({ "slug": "dbenv", "desiredState": "RUNNING" }))
        .send()
        .await
        .unwrap();
    let create_db = client
        .post(srv.admin_api("/environments/dbenv/apps"))
        .json(&json!({
            "name": "appdb",
            "kind": "database",
            "provider": "sqlite",
            "settings": { "path": db_path.display().to_string() }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_db.status(), 201);

    // 1. Inspect schema.
    let schema: Value = client
        .get(srv.admin_api("/environments/dbenv/apps/appdb/schema"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let schema_str = serde_json::to_string(&schema).unwrap();
    assert!(schema_str.contains("items"));

    // 2. Write query blocked when allowWrite=false.
    let read_only_err = client
        .post(srv.admin_api("/environments/dbenv/apps/appdb/query"))
        .json(&json!({ "sql": "INSERT INTO items (id, label) VALUES (3, 'gamma')" }))
        .send()
        .await
        .unwrap();
    assert!(read_only_err.status().is_client_error());

    // 3. Write query succeeds when allowWrite=true.
    let write_ok: Value = client
        .post(srv.admin_api("/environments/dbenv/apps/appdb/query"))
        .json(&json!({
            "sql": "INSERT INTO items (id, label) VALUES (3, 'gamma')",
            "allowWrite": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(write_ok["rowsAffected"], 1);

    // 4. CSV query export.
    let csv_resp = client
        .post(srv.admin_api("/environments/dbenv/apps/appdb/query?format=csv"))
        .json(&json!({ "sql": "SELECT id, label FROM items ORDER BY id" }))
        .send()
        .await
        .unwrap();
    assert_eq!(csv_resp.status(), 200);
    let csv_body = csv_resp.text().await.unwrap();
    assert!(csv_body.contains("1,alpha"));
    assert!(csv_body.contains("3,gamma"));

    // 5. Encrypted backup + key unlock + destructive mutation + restore.
    let backup_res = client
        .post(srv.admin_api("/environments/dbenv/apps/appdb/backup"))
        .json(&json!({ "encrypt": true, "password": "db-backup-password-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(backup_res.status(), 201);
    let backup_rec: Value = backup_res.json().await.unwrap();
    assert_eq!(backup_rec["encrypted"], true);
    let backup_id = backup_rec["id"].as_str().unwrap().to_owned();

    let unlock_res: Value = client
        .post(srv.admin_api("/environments/dbenv/apps/appdb/backup/unlock"))
        .json(&json!({ "password": "db-backup-password-1" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unlock_res["unlocked"], true);

    let delete_all = client
        .post(srv.admin_api("/environments/dbenv/apps/appdb/query"))
        .json(&json!({ "sql": "DELETE FROM items", "allowWrite": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(delete_all.status(), 200);

    let restore_res = client
        .post(srv.admin_api("/environments/dbenv/apps/appdb/restore"))
        .json(&json!({ "backupId": backup_id, "password": "db-backup-password-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(restore_res.status(), 200);

    let after_restore: Value = client
        .post(srv.admin_api("/environments/dbenv/apps/appdb/query"))
        .json(&json!({ "sql": "SELECT COUNT(*) AS cnt FROM items" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after_restore["rows"][0][0], 3);

    srv.shutdown().await;
}

#[tokio::test]
async fn secops_events_sse_maintenance_503_and_fleet_relay() {
    let hub_dir = TempDir::new().unwrap();
    let spoke_dir = TempDir::new().unwrap();

    let site_dir = hub_dir.path().join("site");
    fs::create_dir_all(&site_dir).unwrap();
    fs::write(site_dir.join("index.html"), "<h1>Live Site</h1>").unwrap();

    let hub = start_test_server(hub_dir.path(), "44700-44899", AuthMode::None, false).await;
    let spoke = start_test_server(spoke_dir.path(), "44900-45099", AuthMode::None, false).await;
    let client = no_proxy_client();

    // -------------------------------------------------------------------------
    // Part A: SecOps rules, bans, events SSE, and Maintenance 503 + allowedIps
    // -------------------------------------------------------------------------
    client
        .post(hub.admin_api("/environments"))
        .json(&json!({
            "slug": "prod",
            "domains": ["site.example.test"],
            "defaultApp": "site",
            "desiredState": "RUNNING"
        }))
        .send()
        .await
        .unwrap();
    client
        .post(hub.admin_api("/environments/prod/apps"))
        .json(&json!({
            "name": "site",
            "kind": "static",
            "desiredState": "RUNNING",
            "settings": { "releaseSource": "none", "localPath": site_dir.display().to_string() }
        }))
        .send()
        .await
        .unwrap();

    // Configure trusted proxy so X-Forwarded-For exercises IP rules & maintenance allowedIps cleanly.
    let mut sec_cfg = hub.state.security.global_config().await;
    sec_cfg.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    sec_cfg.require_trusted_proxy = false;
    sec_cfg.client_ip_header = "X-Forwarded-For".to_owned();
    sec_cfg.always_allow_cidrs = vec!["127.0.0.1/32".parse().unwrap(), "::1/128".parse().unwrap()];
    hub.state
        .security
        .update_global_config(sec_cfg)
        .await
        .unwrap();

    // Add SecOps rule & manual ban via API.
    let rule_res = client
        .post(hub.admin_api("/security/rules"))
        .json(&json!({
            "kind": "ip_rules",
            "target": { "scope": "global" },
            "config": { "allowCidrs": [], "denyCidrs": ["198.51.100.88/32"] },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rule_res.status(), 201);

    let ban_res = client
        .post(hub.admin_api("/security/bans"))
        .json(&json!({ "cidr": "198.51.100.99", "reason": "test ban", "ttlSeconds": 120 }))
        .send()
        .await
        .unwrap();
    assert_eq!(ban_res.status(), 201);
    let bans: Value = client
        .get(hub.admin_api("/security/bans"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        bans.as_array()
            .unwrap()
            .iter()
            .any(|b| b["cidr"] == "198.51.100.99/32")
    );

    // Subscribe to SecOps SSE stream, trigger a banned public request, verify SSE event arrives.
    let sse_events = client
        .get(hub.admin_api("/security/events?stream=true&tail=5"))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_events.status(), 200);

    let blocked_hit = client
        .get(hub.public_root("/"))
        .header("Host", "site.example.test")
        .header("X-Forwarded-For", "198.51.100.99")
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_hit.status(), 403);

    let sec_sse = read_sse_until(sse_events, "198.51.100.99", Duration::from_secs(5))
        .await
        .expect("expected banned IP event on SecOps SSE stream");
    assert!(sec_sse.contains("event: security_event"));

    // Create active maintenance window for prod with allowedIps=[198.51.100.50].
    let now = chrono::Utc::now();
    let maint_res = client
        .post(hub.admin_api("/environments/prod/maintenance"))
        .json(&json!({
            "startsAt": (now - chrono::Duration::seconds(60)).to_rfc3339(),
            "endsAt": (now + chrono::Duration::seconds(300)).to_rfc3339(),
            "message": "Scheduled DB upgrade",
            "allowedIps": ["198.51.100.50"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(maint_res.status(), 201);

    let maint_get = client
        .get(hub.public_root("/"))
        .header("Host", "site.example.test")
        .header("X-Forwarded-For", "198.51.100.60")
        .send()
        .await
        .unwrap();
    assert_eq!(maint_get.status(), 503);
    assert!(
        maint_get
            .headers()
            .contains_key(reqwest::header::RETRY_AFTER)
    );
    assert!(
        maint_get
            .text()
            .await
            .unwrap()
            .contains("Scheduled DB upgrade")
    );

    let maint_head = client
        .head(hub.public_root("/"))
        .header("Host", "site.example.test")
        .header("X-Forwarded-For", "198.51.100.60")
        .send()
        .await
        .unwrap();
    assert_eq!(maint_head.status(), 503);
    assert!(maint_head.bytes().await.unwrap().is_empty());

    let maint_bypass = client
        .get(hub.public_root("/"))
        .header("Host", "site.example.test")
        .header("X-Forwarded-For", "198.51.100.50")
        .send()
        .await
        .unwrap();
    assert_eq!(maint_bypass.status(), 200);
    assert!(maint_bypass.text().await.unwrap().contains("Live Site"));

    // -------------------------------------------------------------------------
    // Part B: Hub <-> Spoke Fleet Relay with publicAdminUi=false
    // -------------------------------------------------------------------------
    client
        .post(spoke.admin_api("/environments"))
        .json(&json!({ "slug": "spoke-env", "desiredState": "RUNNING" }))
        .send()
        .await
        .unwrap();

    // Enable relay on spoke and issue a relay bearer token.
    let relay_cfg = client
        .put(spoke.admin_api("/relay/config"))
        .json(&json!({ "relayEnabled": true, "relayIpAllowlist": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(relay_cfg.status(), 200);

    let tok_json: Value = client
        .post(spoke.admin_api("/relay/token"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let relay_token = tok_json["token"].as_str().unwrap().to_owned();

    // Register spoke on hub.
    let spoke_url = format!("http://{}", spoke.public_addr);
    let add_node = client
        .post(hub.admin_api("/fleet/nodes"))
        .json(&json!({
            "id": "spoke-1",
            "displayName": "Spoke One",
            "url": spoke_url,
            "allowInsecureHttp": true,
            "relayToken": relay_token,
            "tags": ["region-a"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_node.status(), 201);
    let add_node_text = add_node.text().await.unwrap();
    assert!(!add_node_text.contains(&relay_token));

    // Updating node with blank relayToken preserves the existing encrypted token.
    let upd_node = client
        .put(hub.admin_api("/fleet/nodes/spoke-1"))
        .json(&json!({
            "displayName": "Spoke One Updated",
            "url": spoke_url,
            "allowInsecureHttp": true,
            "relayToken": "",
            "tags": ["region-a", "primary"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(upd_node.status(), 200);

    // Hub tests connectivity to spoke through spoke's public listener (even with publicAdminUi=false).
    let test_res: Value = client
        .post(hub.admin_api("/fleet/nodes/spoke-1/test"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(test_res["ok"], true);

    // Hub proxies `/environments` to spoke and gets `spoke-env`.
    let proxied_envs = client
        .get(hub.admin_api("/fleet/nodes/spoke-1/proxy/environments"))
        .send()
        .await
        .unwrap();
    assert_eq!(proxied_envs.status(), 200);
    let proxied_list: Value = proxied_envs.json().await.unwrap();
    assert!(
        proxied_list
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["slug"] == "spoke-env")
    );

    // Hub fleet overview aggregates spoke health/env counts.
    let overview: Value = client
        .get(hub.admin_api("/fleet/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(overview["onlineNodes"], 1);
    assert_eq!(overview["nodes"][0]["nodeId"], "spoke-1");
    assert_eq!(overview["nodes"][0]["online"], true);

    // Depth-1 relay guard rejects hub->spoke->spoke chaining on `/fleet/*`.
    let chain_res = client
        .get(hub.admin_api("/fleet/nodes/spoke-1/proxy/fleet/nodes"))
        .send()
        .await
        .unwrap();
    assert_eq!(chain_res.status(), 403);

    hub.shutdown().await;
    spoke.shutdown().await;
}
