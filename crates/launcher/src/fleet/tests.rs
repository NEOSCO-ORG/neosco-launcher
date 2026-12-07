use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, Path as AxumPath, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use bytes::Bytes;
use futures_util::StreamExt;
use ipnet::IpNet;
use rcgen::generate_simple_self_signed;
use serde_json::{Value, json};
use sqlx::Row;
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio_stream::wrappers::ReceiverStream;

use crate::config::{LauncherConfig, PortRange};
use crate::crypto::MasterKey;
use crate::observability::ObservabilityState;
use crate::observability::logging::LogController;
use crate::proxy::tls::{TlsMode, build_tls_acceptor};
use crate::security::config::{
    AppTarget, AutoBanPolicy, PipelineStage, RuleTarget, SecurityRuleRecord, WafMode,
};
use crate::security::pipeline::{RULE_KIND_RATE_LIMIT, RULE_KIND_WAF};
use crate::security::rate_limit::RateLimitRuleConfig;
use crate::security::waf::WafRuleConfig;
use crate::security::{RequestTargetContext, SecurityService};
use crate::server::serve_tls_with_connect_info;
use crate::state::StateStore;

use super::hub::{
    CreateFleetNodeRequest, UpdateFleetNodeRequest, create_fleet_node, delete_fleet_node,
    get_fleet_node, list_fleet_nodes, test_fleet_node, update_fleet_node, validate_spoke_url,
};
use super::overview::{FleetOverviewCollector, apply_bulk_launcher_updates};
use super::proxy::{
    RELAY_CHAINING_FORBIDDEN_CODE, RELAY_HUB_HEADER, enforce_relay_depth_one,
    enforce_relay_depth_one_for_path, proxy_to_spoke_node,
};
use super::relay::{
    RelayAuthError, RelayConfig, authenticate_relay_request, generate_or_rotate_relay_token,
    get_relay_config, get_relay_token_meta, load_relay_settings, revoke_relay_token,
    set_relay_config,
};
use super::{FleetError, load_decrypted_fleet_node};

async fn setup_launcher(
    seed_byte: u8,
) -> (
    tempfile::TempDir,
    Arc<StateStore>,
    Arc<ObservabilityState>,
    SecurityService,
    MasterKey,
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = LauncherConfig {
        data_dir: tmp.path().to_path_buf(),
        port_range: PortRange::parse("41000-41999").expect("port range"),
        port_block_size: 16,
        admin_port_override: None,
    };
    let store = Arc::new(StateStore::open(&cfg).await.expect("open state store"));
    let (log_ctrl, _layer) = LogController::build_filter_layer("info").expect("log layer");
    let master_key = MasterKey::from_bytes([seed_byte; 32]);
    let obs = ObservabilityState::new(log_ctrl, master_key.clone());
    let sec = SecurityService::load(Arc::clone(&store), Arc::clone(&obs))
        .await
        .expect("load security service");
    (tmp, store, obs, sec, master_key)
}

async fn spawn_http_server(router: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let svc = router.into_make_service_with_connect_info::<SocketAddr>();
    let handle = tokio::spawn(async move {
        axum::serve(listener, svc).await.expect("serve");
    });
    (addr, handle)
}

#[derive(Clone)]
struct SpokeHarnessState {
    store: Arc<StateStore>,
    security: SecurityService,
}

async fn spoke_api_handler(
    State(state): State<SpokeHarnessState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request<Body>,
) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_owned();
    let query = uri.query().map(str::to_owned);
    let headers = req.headers().clone();

    let auth_header_present = headers.contains_key(header::AUTHORIZATION);
    let public_admin_ui = state
        .store
        .get_setting("publicAdminUi")
        .await
        .ok()
        .flatten()
        .and_then(|r| r.value.as_bool())
        .unwrap_or(false);

    let resolved = match state
        .security
        .evaluate_entry_guards(peer.ip(), &headers, &path, false, false, false)
        .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };

    let relay_principal = if auth_header_present {
        match authenticate_relay_request(
            &state.store,
            &state.security,
            &headers,
            peer.ip(),
            &method,
            &path,
        )
        .await
        {
            Ok(p) => Some(p),
            Err(RelayAuthError::Disabled) if !public_admin_ui => {
                return (StatusCode::NOT_FOUND, "public admin UI disabled").into_response();
            }
            Err(err) => return err.into_response(),
        }
    } else {
        if !public_admin_ui {
            return (StatusCode::NOT_FOUND, "public admin UI disabled").into_response();
        }
        None
    };

    if let Err(resp) = enforce_relay_depth_one_for_path(relay_principal.is_some(), &path) {
        return resp;
    }

    let target = RequestTargetContext {
        env_slug: Some("prod"),
        app_name: Some("web"),
        is_admin_listener: false,
        is_admin_authenticated: false,
        is_valid_relay: relay_principal.is_some(),
        is_bypassed_probe_or_acme: false,
        maintenance_active: false,
        maintenance_scope: None,
        maintenance_message: None,
        maintenance_retry_after: None,
        maintenance_allowed_ips: &[],
        tls_active: false,
    };

    if let Err(resp) = state
        .security
        .evaluate_stages(
            &resolved,
            &target,
            &method,
            &path,
            query.as_deref(),
            &headers,
            None,
        )
        .await
    {
        return resp;
    }

    let actor = relay_principal
        .as_ref()
        .map(|p| p.actor.clone())
        .unwrap_or_else(|| "public".to_owned());

    Json(json!({
        "ok": true,
        "actor": actor,
        "path": path,
        "query": query,
        "launcherVersion": "0.9.4",
    }))
    .into_response()
}

#[tokio::test]
async fn relay_token_lifecycle_metadata_allowlist_and_audit_actor() {
    let (_tmp, store, _obs, security, _key) = setup_launcher(0x11).await;

    // Initial state: relay disabled, no token set.
    let cfg = get_relay_config(&store).await.expect("get relay config");
    assert!(!cfg.relay_enabled);
    assert!(cfg.relay_ip_allowlist.is_empty());

    let meta = get_relay_token_meta(&store).await.expect("meta");
    assert!(!meta.token_set);
    assert!(meta.created_at.is_none());

    // Generate token: returned once, never exposed by metadata or Debug.
    let generated = generate_or_rotate_relay_token(&store)
        .await
        .expect("generate token");
    assert!(generated.token.starts_with("neosco_relay_"));
    assert!(!format!("{generated:?}").contains(&generated.token));

    let meta_after = get_relay_token_meta(&store).await.expect("meta after");
    assert!(meta_after.token_set);
    assert_eq!(
        meta_after.created_at.as_deref(),
        Some(generated.created_at.as_str())
    );
    let meta_json = serde_json::to_string(&meta_after).expect("serialize meta");
    assert!(!meta_json.contains(&generated.token));
    assert!(!meta_json.contains("$argon2id$"));

    let settings_dbg = format!("{:?}", load_relay_settings(&store).await.expect("settings"));
    assert!(!settings_dbg.contains("$argon2id$"));

    // Disabled relay rejects even a valid token.
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", generated.token)).expect("hdr"),
    );
    let peer: IpAddr = "198.51.100.20".parse().unwrap();
    let err = authenticate_relay_request(
        &store,
        &security,
        &headers,
        peer,
        &Method::GET,
        "/neosco-launcher/api/v1/environments",
    )
    .await
    .expect_err("disabled relay must reject");
    assert_eq!(err, RelayAuthError::Disabled);

    // Enable relay with IP allowlist containing 198.51.100.0/24.
    let allow_net: IpNet = "198.51.100.0/24".parse().unwrap();
    set_relay_config(
        &store,
        &RelayConfig {
            relay_enabled: true,
            relay_ip_allowlist: vec![allow_net],
        },
    )
    .await
    .expect("set relay config");

    // Non-allowlisted IP rejected with IpNotAllowed.
    let blocked_ip: IpAddr = "203.0.113.99".parse().unwrap();
    let err = authenticate_relay_request(
        &store,
        &security,
        &headers,
        blocked_ip,
        &Method::GET,
        "/neosco-launcher/api/v1/environments",
    )
    .await
    .expect_err("non-allowlisted IP rejected");
    assert_eq!(err, RelayAuthError::IpNotAllowed { ip: blocked_ip });

    // Valid token + no X-Neosco-Relay-Hub defaults to "hub" -> actor "relay:hub".
    let principal = authenticate_relay_request(
        &store,
        &security,
        &headers,
        peer,
        &Method::GET,
        "/neosco-launcher/api/v1/environments",
    )
    .await
    .expect("valid relay auth");
    assert_eq!(principal.hub_label, "hub");
    assert_eq!(principal.hub_ip, peer);
    assert_eq!(principal.actor, "relay:hub");

    // Custom X-Neosco-Relay-Hub header recorded in audit log.
    headers.insert(RELAY_HUB_HEADER, HeaderValue::from_static("eu-ops-hub"));
    let principal_custom = authenticate_relay_request(
        &store,
        &security,
        &headers,
        peer,
        &Method::POST,
        "/neosco-launcher/api/v1/environments/prod/restart",
    )
    .await
    .expect("valid relay auth with hub label");
    assert_eq!(principal_custom.hub_label, "eu-ops-hub");
    assert_eq!(principal_custom.actor, "relay:eu-ops-hub");

    let audits = store.list_audit(10, 0).await.expect("list audit");
    assert_eq!(audits.len(), 2);
    assert_eq!(audits[0].actor, "relay:eu-ops-hub");
    assert_eq!(audits[0].details["hubIp"], "198.51.100.20");
    assert_eq!(audits[1].actor, "relay:hub");

    // Rotate token: old token stops working, new token works.
    let rotated = generate_or_rotate_relay_token(&store)
        .await
        .expect("rotate token");
    assert_ne!(rotated.token, generated.token);
    assert!(
        authenticate_relay_request(
            &store,
            &security,
            &headers,
            peer,
            &Method::GET,
            "/neosco-launcher/api/v1/environments",
        )
        .await
        .is_err()
    );

    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", rotated.token)).expect("hdr"),
    );
    assert!(
        authenticate_relay_request(
            &store,
            &security,
            &headers,
            peer,
            &Method::GET,
            "/neosco-launcher/api/v1/environments",
        )
        .await
        .is_ok()
    );

    // Revoke token clears hash and metadata.
    assert!(revoke_relay_token(&store).await.expect("revoke"));
    assert!(!revoke_relay_token(&store).await.expect("second revoke"));
    let meta_revoked = get_relay_token_meta(&store).await.expect("meta revoked");
    assert!(!meta_revoked.token_set);
    assert!(meta_revoked.created_at.is_none());
}

#[tokio::test]
async fn invalid_relay_token_triggers_autoban_and_valid_relay_bypasses_waf_rate_limit_and_public_admin_false()
 {
    let (_tmp, store, _obs, security, _key) = setup_launcher(0x22).await;

    // Set publicAdminUi = false, strict WAF (Block), strict RateLimit (1 req/60s), and auto-ban threshold 3.
    store
        .set_user_setting("publicAdminUi", json!(false))
        .await
        .expect("set publicAdminUi");

    let mut sec_cfg = security.global_config().await;
    sec_cfg.waf_mode = WafMode::Block;
    sec_cfg.stage_order = vec![PipelineStage::RateLimit, PipelineStage::HardeningWaf];
    sec_cfg.auto_ban = AutoBanPolicy {
        enabled: true,
        window_seconds: 300,
        auth_failures_threshold: 3,
        waf_triggers_threshold: 10,
        burst_4xx_threshold: 30,
        rate_limit_429_threshold: 20,
        escalation_ttls_seconds: vec![300, 1800],
    };
    security
        .update_global_config(sec_cfg)
        .await
        .expect("update sec cfg");

    security
        .upsert_rule(&SecurityRuleRecord {
            id: "global-waf".to_owned(),
            kind: RULE_KIND_WAF.to_owned(),
            target: RuleTarget::Global,
            override_inherited: false,
            config: serde_json::to_value(WafRuleConfig::default()).expect("waf cfg"),
            enabled: true,
            created_at: String::new(),
            updated_at: String::new(),
        })
        .await
        .expect("upsert waf rule");

    security
        .upsert_rule(&SecurityRuleRecord {
            id: "app-rate-limit".to_owned(),
            kind: RULE_KIND_RATE_LIMIT.to_owned(),
            target: RuleTarget::Apps(vec![AppTarget {
                env_slug: "prod".to_owned(),
                app_name: "web".to_owned(),
            }]),
            override_inherited: true,
            config: serde_json::to_value(RateLimitRuleConfig {
                requests_per_window: 1,
                window_seconds: 60,
                burst: Some(1),
                ..RateLimitRuleConfig::default()
            })
            .expect("rl cfg"),
            enabled: true,
            created_at: String::new(),
            updated_at: String::new(),
        })
        .await
        .expect("upsert rate limit rule");

    set_relay_config(
        &store,
        &RelayConfig {
            relay_enabled: true,
            relay_ip_allowlist: Vec::new(),
        },
    )
    .await
    .expect("enable relay");
    let valid_token = generate_or_rotate_relay_token(&store)
        .await
        .expect("gen token")
        .token;

    let app = Router::new()
        .route("/neosco-launcher/api/v1/{*rest}", any(spoke_api_handler))
        .with_state(SpokeHarnessState {
            store: Arc::clone(&store),
            security: security.clone(),
        });
    let (addr, server_task) = spawn_http_server(app).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");

    // 1. Unauthenticated request sees 404 because publicAdminUi == false.
    let unauth_resp = client
        .get(format!(
            "http://{addr}/neosco-launcher/api/v1/environments?q=%3Cscript%3Ealert(1)%3C/script%3E"
        ))
        .send()
        .await
        .expect("unauth req");
    assert_eq!(unauth_resp.status(), StatusCode::NOT_FOUND);

    // 2. Valid relay request works even with publicAdminUi == false AND bypasses WAF + rate limit (3 calls > 1 req/min!).
    for idx in 0..3 {
        let resp = client
            .get(format!(
                "http://{addr}/neosco-launcher/api/v1/environments?q=%3Cscript%3Ealert({idx})%3C/script%3E"
            ))
            .bearer_auth(&valid_token)
            .header(RELAY_HUB_HEADER, "primary-hub")
            .send()
            .await
            .expect("valid relay req");
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.expect("json");
        assert_eq!(body["actor"], "relay:primary-hub");
    }

    // 3. Repeated invalid relay tokens trigger auth failure tracking -> behavioral auto-ban on 3rd failure.
    for attempt in 1..=3 {
        let bad_resp = client
            .get(format!("http://{addr}/neosco-launcher/api/v1/environments"))
            .bearer_auth("neosco_relay_invalid_guess")
            .send()
            .await
            .expect("bad relay req");
        assert_eq!(
            bad_resp.status(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt} should return 401 before blocklist kicks in on subsequent call"
        );
    }

    assert!(
        !security.blocklist().list_active().is_empty(),
        "auto-ban must populate UnifiedBlocklist after threshold"
    );

    // 4. Subsequent request from the banned IP (even with valid token!) is locked out with 403.
    let locked_resp = client
        .get(format!("http://{addr}/neosco-launcher/api/v1/environments"))
        .bearer_auth(&valid_token)
        .send()
        .await
        .expect("locked req");
    assert_eq!(locked_resp.status(), StatusCode::FORBIDDEN);

    server_task.abort();
}

#[tokio::test]
async fn hub_node_crud_https_enforcement_custom_ca_and_blank_token_preservation() {
    let (tmp, store, _obs, _security, master_key) = setup_launcher(0x33).await;

    // 1. Plain http:// rejected unless allowInsecureHttp == true.
    assert!(matches!(
        validate_spoke_url("http://spoke.example.com", false),
        Err(FleetError::Validation(_))
    ));
    assert_eq!(
        validate_spoke_url("http://spoke.example.com/", true).expect("allow http"),
        "http://spoke.example.com"
    );
    assert_eq!(
        validate_spoke_url("https://spoke.example.com:8443/", false).expect("https"),
        "https://spoke.example.com:8443"
    );

    let err = create_fleet_node(
        &store,
        &master_key,
        CreateFleetNodeRequest {
            id: Some("node-http".to_owned()),
            display_name: "Plain HTTP Node".to_owned(),
            group_name: Some("dev".to_owned()),
            tags: vec!["local".to_owned()],
            url: "http://127.0.0.1:8080".to_owned(),
            ca_pem: None,
            allow_insecure_http: false,
            relay_token: "tok-1".to_owned(),
        },
    )
    .await
    .expect_err("must reject plain http when allowInsecureHttp is false");
    assert!(matches!(err, FleetError::Validation(_)));

    // Invalid CA PEM rejected.
    let bad_ca_err = create_fleet_node(
        &store,
        &master_key,
        CreateFleetNodeRequest {
            id: Some("node-bad-ca".to_owned()),
            display_name: "Bad CA Node".to_owned(),
            group_name: None,
            tags: vec![],
            url: "https://127.0.0.1:8443".to_owned(),
            ca_pem: Some("not-a-pem-cert".to_owned()),
            allow_insecure_http: false,
            relay_token: "tok-1".to_owned(),
        },
    )
    .await
    .expect_err("invalid CA PEM must be rejected");
    assert!(matches!(bad_ca_err, FleetError::Validation(_)));

    // 2. Spin up a real TLS spoke server with a self-signed custom CA PEM.
    let cert = generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
        .expect("rcgen");
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let cert_path = tmp.path().join("spoke.crt");
    let key_path = tmp.path().join("spoke.key");
    std::fs::write(&cert_path, &cert_pem).expect("write cert");
    std::fs::write(&key_path, &key_pem).expect("write key");

    let built_tls = build_tls_acceptor(TlsMode::ManualPem {
        cert_path,
        key_path,
    })
    .expect("build tls")
    .expect("tls enabled");

    let expected_token = "neosco_relay_spoke_tls_secret";
    let spoke_router = Router::new().route(
        "/neosco-launcher/api/v1/auth/session",
        get(move |headers: HeaderMap| async move {
            let auth = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth != format!("Bearer {expected_token}") {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "message": "bad token" })),
                )
                    .into_response();
            }
            (
                StatusCode::OK,
                Json(json!({ "authenticated": true, "launcherVersion": "1.2.3" })),
            )
                .into_response()
        }),
    );

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tls");
    let tls_addr = tls_listener.local_addr().expect("tls addr");
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let tls_task = tokio::spawn(async move {
        let _ = serve_tls_with_connect_info(
            tls_listener,
            spoke_router,
            built_tls.acceptor,
            shutdown_rx,
        )
        .await;
    });

    // Create node with custom CA PEM + encrypted token.
    let created = create_fleet_node(
        &store,
        &master_key,
        CreateFleetNodeRequest {
            id: Some("tls-spoke-1".to_owned()),
            display_name: "TLS Spoke 1".to_owned(),
            group_name: Some("prod".to_owned()),
            tags: vec!["eu".to_owned(), "tls".to_owned(), "eu".to_owned()],
            url: format!("https://127.0.0.1:{}/", tls_addr.port()),
            ca_pem: Some(cert_pem.clone()),
            allow_insecure_http: false,
            relay_token: expected_token.to_owned(),
        },
    )
    .await
    .expect("create tls node");

    assert_eq!(created.id, "tls-spoke-1");
    assert_eq!(
        created.url,
        format!("https://127.0.0.1:{}", tls_addr.port())
    );
    assert_eq!(created.tags, vec!["eu".to_owned(), "tls".to_owned()]);
    assert!(created.has_custom_ca);
    assert!(created.token_set);

    // DTO serialization NEVER contains plaintext or encrypted token.
    let summary_json = serde_json::to_string(&created).expect("serialize summary");
    assert!(!summary_json.contains(expected_token));
    assert!(!summary_json.contains("encryptedRelayToken"));

    // Verify encrypted value stored in SQLite is not plaintext.
    let stored_enc: String =
        sqlx::query_scalar("SELECT encrypted_relay_token FROM fleet_nodes WHERE id = ?")
            .bind("tls-spoke-1")
            .fetch_one(store.pool())
            .await
            .expect("query enc");
    assert!(stored_enc.starts_with("v1:"));
    assert!(!stored_enc.contains(expected_token));

    // test_fleet_node succeeds over HTTPS using custom CA PEM.
    let test_res = test_fleet_node(&store, &master_key, "tls-spoke-1", Some("ops-hub"), true)
        .await
        .expect("test node");
    assert!(test_res.ok, "unexpected failure: {}", test_res.message);
    assert_eq!(test_res.status_code, Some(200));
    assert_eq!(test_res.remote_version.as_deref(), Some("1.2.3"));

    // 3. PUT with blank/None relay_token preserves stored encrypted token!
    let updated = update_fleet_node(
        &store,
        &master_key,
        "tls-spoke-1",
        UpdateFleetNodeRequest {
            display_name: "TLS Spoke 1 Renamed".to_owned(),
            group_name: Some("core".to_owned()),
            tags: vec!["primary".to_owned()],
            url: format!("https://127.0.0.1:{}", tls_addr.port()),
            ca_pem: Some(cert_pem),
            allow_insecure_http: false,
            relay_token: Some("   ".to_owned()),
        },
    )
    .await
    .expect("update with blank token");
    assert_eq!(updated.display_name, "TLS Spoke 1 Renamed");
    assert!(updated.token_set);

    let decrypted_after_blank = load_decrypted_fleet_node(&store, &master_key, "tls-spoke-1")
        .await
        .expect("decrypt");
    assert_eq!(decrypted_after_blank.relay_token, expected_token);

    // PUT with a non-empty token rotates the stored encrypted token.
    update_fleet_node(
        &store,
        &master_key,
        "tls-spoke-1",
        UpdateFleetNodeRequest {
            display_name: "TLS Spoke 1 Renamed".to_owned(),
            group_name: Some("core".to_owned()),
            tags: vec!["primary".to_owned()],
            url: format!("https://127.0.0.1:{}", tls_addr.port()),
            ca_pem: None,
            allow_insecure_http: false,
            relay_token: Some("new-rotated-spoke-token".to_owned()),
        },
    )
    .await
    .expect("update with new token");
    let decrypted_after_rotate = load_decrypted_fleet_node(&store, &master_key, "tls-spoke-1")
        .await
        .expect("decrypt rotated");
    assert_eq!(
        decrypted_after_rotate.relay_token,
        "new-rotated-spoke-token"
    );
    assert!(!decrypted_after_rotate.ca_pem.is_some());

    assert_eq!(list_fleet_nodes(&store).await.expect("list").len(), 1);
    assert!(
        delete_fleet_node(&store, "tls-spoke-1")
            .await
            .expect("delete")
    );
    assert!(
        get_fleet_node(&store, "tls-spoke-1")
            .await
            .expect("get")
            .is_none()
    );

    tls_task.abort();
}

#[tokio::test]
async fn proxy_http_sse_streaming_and_depth_one_anti_chaining() {
    let (_tmp_hub, hub_store, _obs_hub, _sec_hub, hub_key) = setup_launcher(0x44).await;
    let (_tmp_spoke, spoke_store, _obs_spoke, spoke_security, _spoke_key) =
        setup_launcher(0x45).await;

    set_relay_config(
        &spoke_store,
        &RelayConfig {
            relay_enabled: true,
            relay_ip_allowlist: Vec::new(),
        },
    )
    .await
    .expect("enable spoke relay");
    let spoke_token = generate_or_rotate_relay_token(&spoke_store)
        .await
        .expect("gen spoke token")
        .token;

    // Channel to verify incremental SSE streaming (chunk 1 arrives before chunk 2 is sent).
    let (sse_tx, sse_rx) = mpsc::channel::<Result<Bytes, Infallible>>(4);
    let sse_rx_slot = Arc::new(AsyncMutex::new(Some(sse_rx)));

    type SseReceiverSlot = Arc<AsyncMutex<Option<mpsc::Receiver<Result<Bytes, Infallible>>>>>;

    #[derive(Clone)]
    struct MockSpokeState {
        store: Arc<StateStore>,
        security: SecurityService,
        sse_rx_slot: SseReceiverSlot,
    }

    let spoke_state = MockSpokeState {
        store: Arc::clone(&spoke_store),
        security: spoke_security,
        sse_rx_slot: Arc::clone(&sse_rx_slot),
    };

    let spoke_router = Router::new()
        .route(
            "/neosco-launcher/api/v1/{*rest}",
            any(
                |State(st): State<MockSpokeState>,
                 ConnectInfo(peer): ConnectInfo<SocketAddr>,
                 req: Request<Body>| async move {
                    let method = req.method().clone();
                    let uri = req.uri().clone();
                    let path = uri.path().to_owned();
                    let query = uri.query().map(str::to_owned);
                    let headers = req.headers().clone();

                    let principal = match authenticate_relay_request(
                        &st.store,
                        &st.security,
                        &headers,
                        peer.ip(),
                        &method,
                        &path,
                    )
                    .await
                    {
                        Ok(p) => p,
                        Err(err) => return err.into_response(),
                    };

                    // Spoke enforces depth-1 anti-chaining on any /fleet/* route!
                    if let Err(resp) = enforce_relay_depth_one_for_path(true, &path) {
                        return resp;
                    }

                    if path == "/neosco-launcher/api/v1/events" {
                        let rx = st
                            .sse_rx_slot
                            .lock()
                            .await
                            .take()
                            .expect("sse receiver available");
                        let stream = ReceiverStream::new(rx);
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "text/event-stream")
                            .body(Body::from_stream(stream))
                            .expect("sse resp");
                    }

                    let hub_hdr = headers
                        .get(RELAY_HUB_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let leaked_cookie = headers
                        .get(header::COOKIE)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let req_body = to_bytes(req.into_body(), 1024 * 64)
                        .await
                        .unwrap_or_default();

                    Json(json!({
                        "actor": principal.actor,
                        "hubHeader": hub_hdr,
                        "cookieSeen": leaked_cookie,
                        "method": method.as_str(),
                        "path": path,
                        "query": query,
                        "body": String::from_utf8_lossy(&req_body),
                    }))
                    .into_response()
                },
            ),
        )
        .with_state(spoke_state);

    let (spoke_addr, spoke_task) = spawn_http_server(spoke_router).await;

    create_fleet_node(
        &hub_store,
        &hub_key,
        CreateFleetNodeRequest {
            id: Some("spoke-a".to_owned()),
            display_name: "Spoke A".to_owned(),
            group_name: None,
            tags: vec![],
            url: format!("http://127.0.0.1:{}", spoke_addr.port()),
            ca_pem: None,
            allow_insecure_http: true,
            relay_token: spoke_token,
        },
    )
    .await
    .expect("create spoke-a");

    // 1. Direct anti-chaining unit check.
    assert!(enforce_relay_depth_one(false).is_ok());
    let chain_err = enforce_relay_depth_one(true).expect_err("must forbid depth > 1");
    assert_eq!(chain_err.status, StatusCode::FORBIDDEN);
    assert_eq!(chain_err.body.code, RELAY_CHAINING_FORBIDDEN_CODE);

    // 2. Hub-side anti-chaining check inside proxy_to_spoke_node.
    let blocked_hub_resp = proxy_to_spoke_node(
        &hub_store,
        &hub_key,
        "spoke-a",
        "environments",
        Method::GET,
        None,
        &HeaderMap::new(),
        Body::empty(),
        true,
        Some("nested-hub"),
        true,
    )
    .await;
    assert_eq!(blocked_hub_resp.status(), StatusCode::FORBIDDEN);

    // 3. End-to-end Hub -> Spoke A /fleet/* chaining attempt rejected by Spoke A with 403 RELAY_CHAINING_FORBIDDEN.
    let spoke_chain_resp = proxy_to_spoke_node(
        &hub_store,
        &hub_key,
        "spoke-a",
        "fleet/nodes",
        Method::GET,
        None,
        &HeaderMap::new(),
        Body::empty(),
        false,
        Some("central-hub"),
        true,
    )
    .await;
    assert_eq!(spoke_chain_resp.status(), StatusCode::FORBIDDEN);
    let chain_bytes = to_bytes(spoke_chain_resp.into_body(), 4096)
        .await
        .expect("read body");
    let chain_json: Value = serde_json::from_slice(&chain_bytes).expect("json");
    assert_eq!(chain_json["code"], RELAY_CHAINING_FORBIDDEN_CODE);

    // 4. Normal HTTP POST proxy injects Authorization + X-Neosco-Relay-Hub and strips Cookie/hub auth.
    let mut incoming_headers = HeaderMap::new();
    incoming_headers.insert(
        header::COOKIE,
        HeaderValue::from_static("hub_session=secret"),
    );
    incoming_headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer hub-only-admin-token"),
    );
    incoming_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );

    let json_resp = proxy_to_spoke_node(
        &hub_store,
        &hub_key,
        "spoke-a",
        "environments/prod/apps",
        Method::POST,
        Some("includeStopped=true"),
        &incoming_headers,
        Body::from(r#"{"name":"api"}"#),
        false,
        Some("central-hub"),
        true,
    )
    .await;
    assert_eq!(json_resp.status(), StatusCode::OK);
    let json_bytes = to_bytes(json_resp.into_body(), 16 * 1024)
        .await
        .expect("json bytes");
    let echoed: Value = serde_json::from_slice(&json_bytes).expect("parse echoed");
    assert_eq!(echoed["actor"], "relay:central-hub");
    assert_eq!(echoed["hubHeader"], "central-hub");
    assert!(echoed["cookieSeen"].is_null());
    assert_eq!(echoed["method"], "POST");
    assert_eq!(
        echoed["path"],
        "/neosco-launcher/api/v1/environments/prod/apps"
    );
    assert_eq!(echoed["query"], "includeStopped=true");
    assert_eq!(echoed["body"], r#"{"name":"api"}"#);

    // 5. Incremental SSE proxy streaming without full-response buffering.
    let sse_resp = proxy_to_spoke_node(
        &hub_store,
        &hub_key,
        "spoke-a",
        "events",
        Method::GET,
        None,
        &HeaderMap::new(),
        Body::empty(),
        false,
        Some("central-hub"),
        true,
    )
    .await;
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert_eq!(
        sse_resp
            .headers()
            .get("x-accel-buffering")
            .and_then(|v| v.to_str().ok()),
        Some("no")
    );
    let mut sse_stream = sse_resp.into_body().into_data_stream();

    sse_tx
        .send(Ok(Bytes::from_static(b"event: status\ndata: chunk-1\n\n")))
        .await
        .expect("send chunk 1");
    let first = tokio::time::timeout(Duration::from_secs(2), sse_stream.next())
        .await
        .expect("first SSE chunk must arrive immediately without buffering")
        .expect("stream item")
        .expect("bytes");
    assert_eq!(&first[..], b"event: status\ndata: chunk-1\n\n");

    sse_tx
        .send(Ok(Bytes::from_static(b"event: status\ndata: chunk-2\n\n")))
        .await
        .expect("send chunk 2");
    let second = tokio::time::timeout(Duration::from_secs(2), sse_stream.next())
        .await
        .expect("second SSE chunk")
        .expect("stream item")
        .expect("bytes");
    assert_eq!(&second[..], b"event: status\ndata: chunk-2\n\n");
    drop(sse_tx);

    spoke_task.abort();
}

#[tokio::test]
async fn fleet_overview_live_polling_and_explicit_bulk_launcher_update() {
    let (_tmp, hub_store, _obs, _sec, hub_key) = setup_launcher(0x66).await;

    #[derive(Clone)]
    struct SpokeCounters {
        expected_token: String,
        version: String,
        available_update: Option<String>,
        running_apps: u64,
        unhealthy_apps: u64,
        crash_loop_apps: u64,
        disk_free_percent: f64,
        bans_count: u64,
        maint_count: u64,
        launcher_update_calls: Arc<AtomicUsize>,
        app_update_calls: Arc<AtomicUsize>,
    }

    fn build_mock_spoke(state: SpokeCounters) -> Router {
        Router::new()
            .route(
                "/neosco-launcher/api/v1/observability/live",
                get(|State(st): State<SpokeCounters>, headers: HeaderMap| async move {
                    if headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
                        != Some(&format!("Bearer {}", st.expected_token))
                    {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let mut per_app = Vec::new();
                    for i in 0..st.running_apps {
                        per_app.push(json!({ "env": "prod", "app": format!("run-{i}"), "state": "RUNNING" }));
                    }
                    for i in 0..st.unhealthy_apps {
                        per_app.push(json!({ "env": "prod", "app": format!("bad-{i}"), "state": "UNHEALTHY" }));
                    }
                    for i in 0..st.crash_loop_apps {
                        per_app.push(json!({ "env": "prod", "app": format!("crash-{i}"), "state": "CRASH_LOOP" }));
                    }
                    Json(json!({
                        "diskFreePercent": st.disk_free_percent,
                        "perAppLive": per_app,
                    }))
                    .into_response()
                }),
            )
            .route(
                "/neosco-launcher/api/v1/release/update/check",
                get(|State(st): State<SpokeCounters>| async move {
                    Json(json!({
                        "currentVersion": st.version,
                        "updateAvailable": st.available_update.is_some(),
                        "availableVersion": st.available_update,
                    }))
                }),
            )
            .route(
                "/neosco-launcher/api/v1/security/bans",
                get(|State(st): State<SpokeCounters>| async move {
                    let list: Vec<Value> = (0..st.bans_count).map(|i| json!({ "id": i })).collect();
                    Json(Value::Array(list))
                }),
            )
            .route(
                "/neosco-launcher/status",
                get(|State(st): State<SpokeCounters>| async move {
                    let list: Vec<Value> = (0..st.maint_count).map(|i| json!({ "id": i })).collect();
                    Json(json!({ "maintenance": list }))
                }),
            )
            .route(
                "/neosco-launcher/api/v1/release/update/apply",
                post(|State(st): State<SpokeCounters>, headers: HeaderMap| async move {
                    if headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
                        != Some(&format!("Bearer {}", st.expected_token))
                    {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "unauthorized" })))
                            .into_response();
                    }
                    assert_eq!(
                        headers.get(RELAY_HUB_HEADER).and_then(|v| v.to_str().ok()),
                        Some("fleet-hub")
                    );
                    st.launcher_update_calls.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::OK,
                        Json(json!({ "status": "scheduled", "message": "self-update started" })),
                    )
                        .into_response()
                }),
            )
            .route(
                "/neosco-launcher/api/v1/environments/{slug}/apps/{name}/update",
                post(|State(st): State<SpokeCounters>, AxumPath((_s, _n)): AxumPath<(String, String)>| async move {
                    st.app_update_calls.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }),
            )
            .with_state(state)
    }

    let s1_launcher_calls = Arc::new(AtomicUsize::new(0));
    let s1_app_calls = Arc::new(AtomicUsize::new(0));
    let (addr1, t1) = spawn_http_server(build_mock_spoke(SpokeCounters {
        expected_token: "tok-node-1".to_owned(),
        version: "0.8.0".to_owned(),
        available_update: Some("0.9.0".to_owned()),
        running_apps: 3,
        unhealthy_apps: 1,
        crash_loop_apps: 0,
        disk_free_percent: 42.5,
        bans_count: 2,
        maint_count: 1,
        launcher_update_calls: Arc::clone(&s1_launcher_calls),
        app_update_calls: Arc::clone(&s1_app_calls),
    }))
    .await;

    let s2_launcher_calls = Arc::new(AtomicUsize::new(0));
    let s2_app_calls = Arc::new(AtomicUsize::new(0));
    let (addr2, t2) = spawn_http_server(build_mock_spoke(SpokeCounters {
        expected_token: "tok-node-2".to_owned(),
        version: "0.9.0".to_owned(),
        available_update: None,
        running_apps: 5,
        unhealthy_apps: 0,
        crash_loop_apps: 2,
        disk_free_percent: 81.0,
        bans_count: 0,
        maint_count: 0,
        launcher_update_calls: Arc::clone(&s2_launcher_calls),
        app_update_calls: Arc::clone(&s2_app_calls),
    }))
    .await;

    // Bind and immediately drop a listener to guarantee an unreachable port for node-offline.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind dead");
    let dead_port = dead_listener.local_addr().expect("dead addr").port();
    drop(dead_listener);

    create_fleet_node(
        &hub_store,
        &hub_key,
        CreateFleetNodeRequest {
            id: Some("node-1".to_owned()),
            display_name: "Alpha Spoke".to_owned(),
            group_name: Some("prod".to_owned()),
            tags: vec!["a".to_owned()],
            url: format!("http://127.0.0.1:{}", addr1.port()),
            ca_pem: None,
            allow_insecure_http: true,
            relay_token: "tok-node-1".to_owned(),
        },
    )
    .await
    .expect("create node-1");

    create_fleet_node(
        &hub_store,
        &hub_key,
        CreateFleetNodeRequest {
            id: Some("node-2".to_owned()),
            display_name: "Beta Spoke".to_owned(),
            group_name: Some("prod".to_owned()),
            tags: vec!["b".to_owned()],
            url: format!("http://127.0.0.1:{}", addr2.port()),
            ca_pem: None,
            allow_insecure_http: true,
            relay_token: "tok-node-2".to_owned(),
        },
    )
    .await
    .expect("create node-2");

    create_fleet_node(
        &hub_store,
        &hub_key,
        CreateFleetNodeRequest {
            id: Some("node-3".to_owned()),
            display_name: "Gamma Offline".to_owned(),
            group_name: None,
            tags: vec![],
            url: format!("http://127.0.0.1:{dead_port}"),
            ca_pem: None,
            allow_insecure_http: true,
            relay_token: "tok-node-3".to_owned(),
        },
    )
    .await
    .expect("create node-3");

    let collector = FleetOverviewCollector::with_max_concurrency(2);
    let snapshot = collector
        .poll_all(&hub_store, &hub_key, Some("fleet-hub"), true)
        .await
        .expect("poll all");

    assert_eq!(snapshot.total_nodes, 3);
    assert_eq!(snapshot.online_nodes, 2);
    assert_eq!(snapshot.offline_nodes, 1);

    let alpha = &snapshot.nodes[0];
    assert_eq!(alpha.node_id, "node-1");
    assert!(alpha.online);
    assert_eq!(alpha.launcher_version.as_deref(), Some("0.8.0"));
    assert_eq!(alpha.available_update.as_deref(), Some("0.9.0"));
    assert_eq!(alpha.running_apps, 3);
    assert_eq!(alpha.unhealthy_apps, 1);
    assert_eq!(alpha.crash_loop_apps, 0);
    assert_eq!(alpha.disk_free_percent, Some(42.5));
    assert_eq!(alpha.active_bans_count, 2);
    assert_eq!(alpha.active_maintenance_count, 1);

    let beta = &snapshot.nodes[1];
    assert_eq!(beta.node_id, "node-2");
    assert!(beta.online);
    assert_eq!(beta.launcher_version.as_deref(), Some("0.9.0"));
    assert!(beta.available_update.is_none());
    assert_eq!(beta.running_apps, 5);
    assert_eq!(beta.crash_loop_apps, 2);

    let gamma = &snapshot.nodes[2];
    assert_eq!(gamma.node_id, "node-3");
    assert!(!gamma.online);
    assert!(gamma.error.is_some());

    // Cached snapshot matches without duplicating remote SQLite rows onto hub DB.
    assert_eq!(collector.cached_snapshot().nodes.len(), 3);
    let env_count: i64 = sqlx::query("SELECT COUNT(*) as c FROM environments")
        .fetch_one(hub_store.pool())
        .await
        .expect("count envs")
        .try_get("c")
        .expect("c");
    let app_count: i64 = sqlx::query("SELECT COUNT(*) as c FROM apps")
        .fetch_one(hub_store.pool())
        .await
        .expect("count apps")
        .try_get("c")
        .expect("c");
    assert_eq!(env_count, 0);
    assert_eq!(app_count, 0);

    // Explicit bulk launcher self-update ONLY touches selected node IDs (node-1 + missing-node),
    // leaving node-2 untouched and never auto-deploying any managed client apps.
    let bulk = apply_bulk_launcher_updates(
        &hub_store,
        &hub_key,
        &[
            "node-1".to_owned(),
            "missing-node".to_owned(),
            "node-1".to_owned(),
        ],
        Some("fleet-hub"),
        true,
    )
    .await
    .expect("bulk update");

    assert_eq!(bulk.results.len(), 2);
    assert_eq!(bulk.succeeded, 1);
    assert_eq!(bulk.failed, 1);
    assert!(bulk.results[0].ok);
    assert_eq!(bulk.results[0].node_id, "node-1");
    assert_eq!(bulk.results[0].display_name, "Alpha Spoke");
    assert_eq!(bulk.results[0].message, "self-update started");
    assert!(!bulk.results[1].ok);
    assert_eq!(bulk.results[1].node_id, "missing-node");

    assert_eq!(s1_launcher_calls.load(Ordering::SeqCst), 1);
    assert_eq!(s2_launcher_calls.load(Ordering::SeqCst), 0);
    assert_eq!(s1_app_calls.load(Ordering::SeqCst), 0);
    assert_eq!(s2_app_calls.load(Ordering::SeqCst), 0);

    // Deleting node-3 and invalidating cache removes it cleanly.
    assert!(delete_fleet_node(&hub_store, "node-3").await.expect("del"));
    collector.invalidate_node("node-3");
    assert_eq!(collector.cached_snapshot().total_nodes, 2);

    t1.abort();
    t2.abort();
}
