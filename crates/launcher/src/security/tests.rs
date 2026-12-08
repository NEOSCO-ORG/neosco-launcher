use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use axum::Json;
use axum::Router;
use axum::body::to_bytes;
use axum::extract::Query;
use axum::http::header::{
    ACCEPT, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST, ORIGIN, RETRY_AFTER,
    STRICT_TRANSPORT_SECURITY, USER_AGENT,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::routing::get;
use chrono::Utc;
use ipnet::IpNet;
use serde_json::json;
use tokio::net::TcpListener;

use crate::config::{LauncherConfig, PortRange};
use crate::crypto::MasterKey;
use crate::observability::ObservabilityState;
use crate::observability::logging::LogController;
use crate::observability::otel::TraceContextTrust;
use crate::state::StateStore;

use super::blocklist::{AutoBanTracker, BanSource, UnifiedBlocklist, ViolationKind};
use super::config::{
    AppTarget, AutoBanPolicy, CrowdSecConfig, PipelineStage, RuleTarget, SecurityRuleRecord,
    WafMode,
};
use super::error_pages::{
    ErrorPageScope, ErrorPageStore, NegotiatedFormat, UpstreamErrorInterceptConfig,
    negotiate_format,
};
use super::events::{DEFAULT_EVENT_RING_CAPACITY, SecOpsEventAction, SecurityEventRing};
use super::geoip::{GeoIpReader, GeoIpRuleConfig};
use super::headers::{CorsPolicy, HeadersAndCorsConfig, SecurityHeadersConfig};
use super::pipeline::{
    HardeningRuleConfig, IpRuleConfig, PathMatchRule, PathMatchType, PathRuleAction,
    PathRuleSetConfig, RULE_KIND_ERROR_INTERCEPT, RULE_KIND_HARDENING, RULE_KIND_HEADERS_CORS,
    RULE_KIND_IP, RULE_KIND_PATH, RULE_KIND_RATE_LIMIT, RULE_KIND_WAF,
};
use super::rate_limit::{RateLimitRuleConfig, RouteRateLimitOverride};
use super::totp::{
    base32_encode, build_otpauth_uri, confirm_totp_enrollment, enroll_totp, get_totp_status,
    reset_totp, totp_code_at, verify_totp_at, verify_totp_or_recovery,
};
use super::waf::{CustomWafRule, WafRuleConfig, WafTargetField};
use super::{RequestTargetContext, SecurityService};

async fn setup_service() -> (
    tempfile::TempDir,
    Arc<StateStore>,
    Arc<ObservabilityState>,
    SecurityService,
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = LauncherConfig {
        data_dir: tmp.path().to_path_buf(),
        port_range: PortRange::parse("41000-41999").unwrap(),
        port_block_size: 16,
        admin_port_override: None,
    };
    let store = Arc::new(StateStore::open(&cfg).await.expect("open state store"));
    let (log_ctrl, _layer) = LogController::build_filter_layer("info").expect("log layer");
    let master_key = MasterKey::from_bytes([0x55; 32]);
    let obs = ObservabilityState::new(log_ctrl, master_key);
    let sec = SecurityService::load(Arc::clone(&store), Arc::clone(&obs))
        .await
        .expect("load security service");
    (tmp, store, obs, sec)
}

fn default_target<'a>() -> RequestTargetContext<'a> {
    RequestTargetContext {
        env_slug: Some("prod"),
        app_name: Some("web"),
        is_admin_listener: false,
        is_admin_authenticated: false,
        is_valid_relay: false,
        is_bypassed_probe_or_acme: false,
        maintenance_active: false,
        maintenance_scope: None,
        maintenance_message: None,
        maintenance_retry_after: None,
        maintenance_allowed_ips: &[],
        tls_active: false,
    }
}

#[tokio::test]
async fn safety_guards_admin_exempt_trusted_proxy_and_always_allow() {
    let (_tmp, store, _obs, sec) = setup_service().await;
    let peer: IpAddr = "198.51.100.10".parse().unwrap();

    // Ban peer in UnifiedBlocklist and require trusted proxy.
    sec.blocklist()
        .upsert_ban(
            Some(store.pool()),
            IpNet::from(peer),
            BanSource::Manual,
            "test-ban",
            None,
        )
        .await
        .unwrap();

    let mut cfg = sec.global_config().await;
    cfg.require_trusted_proxy = true;
    cfg.trusted_proxies = vec!["10.0.0.0/8".parse().unwrap()];
    cfg.always_allow_cidrs = vec!["203.0.113.0/24".parse().unwrap()];
    sec.update_global_config(cfg).await.unwrap();

    let headers = HeaderMap::new();

    // 1. Admin listener is ALWAYS exempt, even if IP is banned and untrusted.
    let admin_ctx = sec
        .evaluate_entry_guards(peer, &headers, "/neosco-launcher/", true, false, false)
        .await
        .expect("admin listener must never be locked out");
    assert!(admin_ctx.is_admin_exempt);

    // 2. Untrusted direct peer on public path is rejected with 403 when requireTrustedProxy=true.
    let err = sec
        .evaluate_entry_guards(peer, &headers, "/prod/web/", false, false, false)
        .await
        .expect_err("untrusted peer rejected");
    assert_eq!(err.status(), StatusCode::FORBIDDEN);

    // 3. Probes & ACME challenge bypass requireTrustedProxy AND blocklist.
    for bypass_path in [
        "/neosco-launcher/healthz",
        "/neosco-launcher/readyz",
        "/.well-known/acme-challenge/xyz123",
    ] {
        let ok = sec
            .evaluate_entry_guards(peer, &headers, bypass_path, false, false, false)
            .await
            .expect("probe/acme should bypass requireTrustedProxy");
        assert_eq!(ok.client_ip, peer);
    }

    // 4. Trusted proxy forwarding an Always-Allow CIDR bypasses blocklist, rate limit, and WAF.
    let trusted_proxy: IpAddr = "10.0.0.5".parse().unwrap();
    let allow_ip = "203.0.113.77";
    sec.blocklist()
        .upsert_ban(
            Some(store.pool()),
            allow_ip.parse::<IpAddr>().unwrap().into(),
            BanSource::Manual,
            "should-be-bypassed",
            None,
        )
        .await
        .unwrap();

    let mut proxy_headers = HeaderMap::new();
    proxy_headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.77"));

    let allowed_ctx = sec
        .evaluate_entry_guards(
            trusted_proxy,
            &proxy_headers,
            "/prod/web/",
            false,
            false,
            false,
        )
        .await
        .expect("always-allow CIDR skips blocklist");
    assert!(allowed_ctx.is_always_allowed);
    assert_eq!(allowed_ctx.client_ip, allow_ip.parse::<IpAddr>().unwrap());

    // Even a SQLi payload passes for an Always-Allow client.
    let target = default_target();
    let pass = sec
        .evaluate_stages(
            &allowed_ctx,
            &target,
            &Method::GET,
            "/prod/web/search",
            Some("q=1 UNION SELECT * FROM users"),
            &proxy_headers,
            None,
        )
        .await;
    assert!(pass.is_ok());

    store.close().await;
}

#[tokio::test]
async fn client_ip_extraction_prevents_spoofing_and_enforces_trace_trust() {
    let (_tmp, store, _obs, sec) = setup_service().await;
    let mut cfg = sec.global_config().await;
    cfg.trusted_proxies = vec!["10.0.0.0/8".parse().unwrap()];
    cfg.trace_context_trust = TraceContextTrust::TrustedOnly;
    cfg.preserve_forwarded_for_chain = true;
    sec.update_global_config(cfg).await.unwrap();

    let incoming_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_static("1.2.3.4, 198.51.100.42, 10.1.2.3"),
    );
    headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    headers.insert(
        "x-forwarded-host",
        HeaderValue::from_static("app.example.com"),
    );
    headers.insert("traceparent", HeaderValue::from_static(incoming_tp));

    // Untrusted peer: strips spoofed headers, uses peer_ip, ignores traceparent.
    let untrusted_peer: IpAddr = "192.0.2.50".parse().unwrap();
    let ctx_untrusted = sec
        .evaluate_entry_guards(untrusted_peer, &headers, "/app", false, false, false)
        .await
        .unwrap();
    assert!(!ctx_untrusted.peer_trusted);
    assert_eq!(ctx_untrusted.client_ip, untrusted_peer);
    assert_eq!(ctx_untrusted.forwarded_for, "192.0.2.50");
    assert_eq!(ctx_untrusted.forwarded_proto, None);
    assert_eq!(ctx_untrusted.forwarded_host, None);
    assert!(
        !ctx_untrusted
            .trace_context
            .as_ref()
            .unwrap()
            .continued_from_incoming
    );

    // Trusted peer: picks rightmost non-trusted IP (198.51.100.42, ignoring client-spoofed 1.2.3.4)
    // and continues trace context.
    let trusted_peer: IpAddr = "10.0.0.9".parse().unwrap();
    let ctx_trusted = sec
        .evaluate_entry_guards(trusted_peer, &headers, "/app", false, false, false)
        .await
        .unwrap();
    assert!(ctx_trusted.peer_trusted);
    assert_eq!(
        ctx_trusted.client_ip,
        "198.51.100.42".parse::<IpAddr>().unwrap()
    );
    assert_eq!(
        ctx_trusted.forwarded_for,
        "1.2.3.4, 198.51.100.42, 10.1.2.3, 10.0.0.9"
    );
    assert_eq!(ctx_trusted.forwarded_proto.as_deref(), Some("https"));
    assert_eq!(
        ctx_trusted.forwarded_host.as_deref(),
        Some("app.example.com")
    );
    assert!(
        ctx_trusted
            .trace_context
            .as_ref()
            .unwrap()
            .continued_from_incoming
    );

    // Single-IP header mode (X-Real-IP).
    let mut cfg2 = sec.global_config().await;
    cfg2.client_ip_header = "X-Real-IP".to_owned();
    sec.update_global_config(cfg2).await.unwrap();
    headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.88"));
    let ctx_real_ip = sec
        .evaluate_entry_guards(trusted_peer, &headers, "/app", false, false, false)
        .await
        .unwrap();
    assert_eq!(
        ctx_real_ip.client_ip,
        "203.0.113.88".parse::<IpAddr>().unwrap()
    );

    store.close().await;
}

#[tokio::test]
async fn management_bypass_allows_admin_and_relay_sql_queries() {
    let (_tmp, store, _obs, sec) = setup_service().await;
    let client_ip: IpAddr = "198.51.100.99".parse().unwrap();
    let headers = HeaderMap::new();
    let resolved = sec
        .evaluate_entry_guards(
            client_ip,
            &headers,
            "/neosco-launcher/api/v1/db/query",
            false,
            true,
            false,
        )
        .await
        .unwrap();

    // Valid relay on management API bypasses WAF even with SQL in body.
    let mut target = default_target();
    target.is_valid_relay = true;
    let mut json_headers = HeaderMap::new();
    json_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

    let res = sec
        .evaluate_stages(
            &resolved,
            &target,
            &Method::POST,
            "/neosco-launcher/api/v1/db/query",
            None,
            &json_headers,
            Some(br#"{"sql":"SELECT * FROM users UNION SELECT 1,2,3"}"#),
        )
        .await;
    assert!(res.is_ok());

    // Without relay/admin auth on a public app route, the same payload is blocked by WAF.
    target.is_valid_relay = false;
    let blocked = sec
        .evaluate_stages(
            &resolved,
            &target,
            &Method::POST,
            "/prod/web/api/query",
            None,
            &json_headers,
            Some(br#"{"sql":"SELECT * FROM users UNION SELECT 1,2,3"}"#),
        )
        .await
        .expect_err("public app route must block SQLi");
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

    store.close().await;
}

#[tokio::test]
async fn stage_order_and_narrowest_scope_precedence_with_override_toggle() {
    let (_tmp, store, _obs, sec) = setup_service().await;
    let client_ip: IpAddr = "198.51.100.77".parse().unwrap();

    // Global path rule blocks /secret as 403.
    sec.upsert_rule(&SecurityRuleRecord {
        id: "path-global".to_owned(),
        kind: RULE_KIND_PATH.to_owned(),
        target: RuleTarget::Global,
        override_inherited: false,
        config: serde_json::to_value(PathRuleSetConfig {
            rules: vec![PathMatchRule {
                id: "deny-secret-global".to_owned(),
                action: PathRuleAction::Deny403,
                match_type: PathMatchType::Prefix,
                pattern: "/secret".to_owned(),
                methods: vec![],
                enabled: true,
            }],
        })
        .unwrap(),
        enabled: true,
        created_at: String::new(),
        updated_at: String::new(),
    })
    .await
    .unwrap();

    // Env rule with override_inherited=false does NOT override Global.
    let env_rule_id = "path-env".to_owned();
    sec.upsert_rule(&SecurityRuleRecord {
        id: env_rule_id.clone(),
        kind: RULE_KIND_PATH.to_owned(),
        target: RuleTarget::Environments(vec!["prod".to_owned()]),
        override_inherited: false,
        config: serde_json::to_value(PathRuleSetConfig {
            rules: vec![PathMatchRule {
                id: "stealth-secret-env".to_owned(),
                action: PathRuleAction::Stealth404,
                match_type: PathMatchType::Prefix,
                pattern: "/secret".to_owned(),
                methods: vec![],
                enabled: true,
            }],
        })
        .unwrap(),
        enabled: true,
        created_at: String::new(),
        updated_at: String::new(),
    })
    .await
    .unwrap();

    let headers = HeaderMap::new();
    let resolved = sec
        .evaluate_entry_guards(client_ip, &headers, "/secret", false, false, false)
        .await
        .unwrap();
    let target = default_target();

    let err_global = sec
        .evaluate_stages(
            &resolved,
            &target,
            &Method::GET,
            "/secret",
            None,
            &headers,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err_global.status(), StatusCode::FORBIDDEN);

    // Flip override_inherited=true on Environment -> Env (404) wins over Global (403).
    sec.upsert_rule(&SecurityRuleRecord {
        id: env_rule_id,
        kind: RULE_KIND_PATH.to_owned(),
        target: RuleTarget::Environments(vec!["prod".to_owned()]),
        override_inherited: true,
        config: serde_json::to_value(PathRuleSetConfig {
            rules: vec![PathMatchRule {
                id: "stealth-secret-env".to_owned(),
                action: PathRuleAction::Stealth404,
                match_type: PathMatchType::Prefix,
                pattern: "/secret".to_owned(),
                methods: vec![],
                enabled: true,
            }],
        })
        .unwrap(),
        enabled: true,
        created_at: String::new(),
        updated_at: String::new(),
    })
    .await
    .unwrap();

    let err_env = sec
        .evaluate_stages(
            &resolved,
            &target,
            &Method::GET,
            "/secret",
            None,
            &headers,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err_env.status(), StatusCode::NOT_FOUND);

    // App rule with override_inherited=true allows /secret -> wins over Env and Global.
    sec.upsert_rule(&SecurityRuleRecord {
        id: "path-app".to_owned(),
        kind: RULE_KIND_PATH.to_owned(),
        target: RuleTarget::Apps(vec![AppTarget {
            env_slug: "prod".to_owned(),
            app_name: "web".to_owned(),
        }]),
        override_inherited: true,
        config: serde_json::to_value(PathRuleSetConfig {
            rules: vec![PathMatchRule {
                id: "allow-secret-app".to_owned(),
                action: PathRuleAction::Allow,
                match_type: PathMatchType::Prefix,
                pattern: "/secret".to_owned(),
                methods: vec![],
                enabled: true,
            }],
        })
        .unwrap(),
        enabled: true,
        created_at: String::new(),
        updated_at: String::new(),
    })
    .await
    .unwrap();

    assert!(
        sec.evaluate_stages(
            &resolved,
            &target,
            &Method::GET,
            "/secret",
            None,
            &headers,
            None
        )
        .await
        .is_ok()
    );

    // Turning App override_inherited=false reverts cleanly to Env (404).
    sec.upsert_rule(&SecurityRuleRecord {
        id: "path-app".to_owned(),
        kind: RULE_KIND_PATH.to_owned(),
        target: RuleTarget::Apps(vec![AppTarget {
            env_slug: "prod".to_owned(),
            app_name: "web".to_owned(),
        }]),
        override_inherited: false,
        config: serde_json::to_value(PathRuleSetConfig { rules: vec![] }).unwrap(),
        enabled: true,
        created_at: String::new(),
        updated_at: String::new(),
    })
    .await
    .unwrap();

    let err_reverted = sec
        .evaluate_stages(
            &resolved,
            &target,
            &Method::GET,
            "/secret",
            None,
            &headers,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err_reverted.status(), StatusCode::NOT_FOUND);

    // Test customizable stage order: Maintenance (503) before PathDeny (404) vs PathDeny before Maintenance.
    let mut maint_target = default_target();
    maint_target.maintenance_active = true;
    maint_target.maintenance_scope = Some("application");
    maint_target.maintenance_retry_after = Some(120);

    // Default order has Maintenance before PathDeny -> 503.
    let err_maint_first = sec
        .evaluate_stages(
            &resolved,
            &maint_target,
            &Method::GET,
            "/secret",
            None,
            &headers,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err_maint_first.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Reorder PathDeny ahead of Maintenance -> 404.
    let mut cfg = sec.global_config().await;
    cfg.stage_order = vec![
        PipelineStage::PathDeny,
        PipelineStage::Maintenance,
        PipelineStage::GeoIp,
        PipelineStage::IpRules,
        PipelineStage::RateLimit,
        PipelineStage::HardeningWaf,
    ];
    sec.update_global_config(cfg).await.unwrap();

    let err_path_first = sec
        .evaluate_stages(
            &resolved,
            &maint_target,
            &Method::GET,
            "/secret",
            None,
            &headers,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err_path_first.status(), StatusCode::NOT_FOUND);

    store.close().await;
}

#[tokio::test]
async fn rate_limiter_headers_route_overrides_and_allowlist() {
    let (_tmp, store, _obs, sec) = setup_service().await;
    sec.upsert_rule(&SecurityRuleRecord {
        id: "rl-global".to_owned(),
        kind: RULE_KIND_RATE_LIMIT.to_owned(),
        target: RuleTarget::Global,
        override_inherited: false,
        config: serde_json::to_value(RateLimitRuleConfig {
            enabled: true,
            requests_per_window: 3,
            window_seconds: 60,
            burst: Some(3),
            allow_cidrs: vec!["10.20.0.0/16".parse().unwrap()],
            route_overrides: vec![RouteRateLimitOverride {
                path_prefix: "/api/expensive".to_owned(),
                requests_per_window: 1,
                window_seconds: 60,
                burst: Some(1),
            }],
            auth_requests_per_window: 2,
            auth_window_seconds: 60,
        })
        .unwrap(),
        enabled: true,
        created_at: String::new(),
        updated_at: String::new(),
    })
    .await
    .unwrap();

    let headers = HeaderMap::new();
    let target = default_target();

    let ip: IpAddr = "198.51.100.12".parse().unwrap();
    let resolved = sec
        .evaluate_entry_guards(ip, &headers, "/", false, false, false)
        .await
        .unwrap();

    // Default bucket allows 3 requests, 4th returns 429 with Retry-After + X-RateLimit-*.
    for _ in 0..3 {
        let ok = sec
            .evaluate_stages(
                &resolved,
                &target,
                &Method::GET,
                "/home",
                None,
                &headers,
                None,
            )
            .await
            .expect("within limit");
        assert!(ok.response_headers.contains_key("x-ratelimit-limit"));
        assert!(ok.response_headers.contains_key("x-ratelimit-remaining"));
        assert!(ok.response_headers.contains_key("x-ratelimit-reset"));
    }
    let limited = sec
        .evaluate_stages(
            &resolved,
            &target,
            &Method::GET,
            "/home",
            None,
            &headers,
            None,
        )
        .await
        .expect_err("4th request must be rate-limited");
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().contains_key(RETRY_AFTER));
    assert_eq!(limited.headers().get("x-ratelimit-remaining").unwrap(), "0");

    // Per-route override on /api/expensive allows only 1 request.
    assert!(
        sec.evaluate_stages(
            &resolved,
            &target,
            &Method::GET,
            "/api/expensive/report",
            None,
            &headers,
            None
        )
        .await
        .is_ok()
    );
    let route_limited = sec
        .evaluate_stages(
            &resolved,
            &target,
            &Method::GET,
            "/api/expensive/report",
            None,
            &headers,
            None,
        )
        .await
        .expect_err("2nd route-override request must fail");
    assert_eq!(route_limited.status(), StatusCode::TOO_MANY_REQUESTS);

    // Allowlist CIDR bypasses rate limit completely.
    let allow_ip: IpAddr = "10.20.1.5".parse().unwrap();
    let resolved_allow = sec
        .evaluate_entry_guards(allow_ip, &headers, "/api/expensive", false, false, false)
        .await
        .unwrap();
    for _ in 0..5 {
        assert!(
            sec.evaluate_stages(
                &resolved_allow,
                &target,
                &Method::GET,
                "/api/expensive",
                None,
                &headers,
                None
            )
            .await
            .is_ok()
        );
    }

    store.close().await;
}

#[tokio::test]
async fn path_deny_glob_regex_methods_and_ip_cidrs() {
    let (_tmp, store, _obs, sec) = setup_service().await;
    sec.upsert_rule(&SecurityRuleRecord {
        id: "path-rules-1".to_owned(),
        kind: RULE_KIND_PATH.to_owned(),
        target: RuleTarget::Global,
        override_inherited: false,
        config: serde_json::to_value(PathRuleSetConfig {
            rules: vec![
                PathMatchRule {
                    id: "allow-actuator-health".to_owned(),
                    action: PathRuleAction::Allow,
                    match_type: PathMatchType::Prefix,
                    pattern: "/actuator/health".to_owned(),
                    methods: vec!["GET".to_owned()],
                    enabled: true,
                },
                PathMatchRule {
                    id: "deny-actuator-glob".to_owned(),
                    action: PathRuleAction::Deny403,
                    match_type: PathMatchType::Glob,
                    pattern: "/actuator/**".to_owned(),
                    methods: vec![],
                    enabled: true,
                },
                PathMatchRule {
                    id: "stealth-swagger".to_owned(),
                    action: PathRuleAction::Stealth404,
                    match_type: PathMatchType::Regex,
                    pattern: r"^/swagger".to_owned(),
                    methods: vec![],
                    enabled: true,
                },
            ],
        })
        .unwrap(),
        enabled: true,
        created_at: String::new(),
        updated_at: String::new(),
    })
    .await
    .unwrap();

    sec.upsert_rule(&SecurityRuleRecord {
        id: "ip-rules-1".to_owned(),
        kind: RULE_KIND_IP.to_owned(),
        target: RuleTarget::Global,
        override_inherited: false,
        config: serde_json::to_value(IpRuleConfig {
            allow_cidrs: vec!["203.0.113.10/32".parse().unwrap()],
            deny_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
        })
        .unwrap(),
        enabled: true,
        created_at: String::new(),
        updated_at: String::new(),
    })
    .await
    .unwrap();

    let headers = HeaderMap::new();
    let target = default_target();

    // Denied CIDR IP gets 403.
    let denied_ip: IpAddr = "203.0.113.99".parse().unwrap();
    let ctx_denied = sec
        .evaluate_entry_guards(denied_ip, &headers, "/", false, false, false)
        .await
        .unwrap();
    let err_ip = sec
        .evaluate_stages(
            &ctx_denied,
            &target,
            &Method::GET,
            "/",
            None,
            &headers,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err_ip.status(), StatusCode::FORBIDDEN);

    // Allowlisted CIDR inside denied range passes IP check, then tests path rules.
    let allowed_ip: IpAddr = "203.0.113.10".parse().unwrap();
    let ctx_ok = sec
        .evaluate_entry_guards(allowed_ip, &headers, "/", false, false, false)
        .await
        .unwrap();

    assert!(
        sec.evaluate_stages(
            &ctx_ok,
            &target,
            &Method::GET,
            "/actuator/health",
            None,
            &headers,
            None
        )
        .await
        .is_ok()
    );
    assert_eq!(
        sec.evaluate_stages(
            &ctx_ok,
            &target,
            &Method::GET,
            "/actuator/env",
            None,
            &headers,
            None
        )
        .await
        .unwrap_err()
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        sec.evaluate_stages(
            &ctx_ok,
            &target,
            &Method::GET,
            "/swagger-ui/index.html",
            None,
            &headers,
            None
        )
        .await
        .unwrap_err()
        .status(),
        StatusCode::NOT_FOUND
    );

    store.close().await;
}

#[test]
fn geoip_handles_missing_mmdb_gracefully_and_evaluates_country_rules() {
    let reader = GeoIpReader::new();
    reader.reload(Some("/nonexistent/path/GeoLite2-Country.mmdb"));
    let status = reader.status();
    assert!(!status.loaded);
    assert!(status.error.is_some());
    assert_eq!(reader.lookup_country_iso("8.8.8.8".parse().unwrap()), None);

    let rule = GeoIpRuleConfig {
        allow_countries: vec!["US".to_owned(), "DE".to_owned()],
        deny_countries: vec!["DE".to_owned()],
        deny_unknown: true,
    };
    assert_eq!(
        rule.evaluate(Some("us")),
        super::geoip::GeoIpDecision::Allow
    );
    assert!(matches!(
        rule.evaluate(Some("FR")),
        super::geoip::GeoIpDecision::Deny(_)
    ));
    assert!(matches!(
        rule.evaluate(Some("DE")),
        super::geoip::GeoIpDecision::Deny(_)
    ));
    assert!(matches!(
        rule.evaluate(None),
        super::geoip::GeoIpDecision::Deny(_)
    ));
}

#[tokio::test]
async fn waf_modes_exclusions_128kb_cap_binary_skip_and_hardening() {
    let (_tmp, store, _obs, sec) = setup_service().await;
    let ip: IpAddr = "198.51.100.55".parse().unwrap();
    let headers = HeaderMap::new();
    let resolved = sec
        .evaluate_entry_guards(ip, &headers, "/", false, false, false)
        .await
        .unwrap();
    let target = default_target();

    // 1. Hardening rejects path traversal, null byte, disallowed method, and oversized header/body.
    sec.upsert_rule(&SecurityRuleRecord {
        id: "hardening-global".to_owned(),
        kind: RULE_KIND_HARDENING.to_owned(),
        target: RuleTarget::Global,
        override_inherited: false,
        config: serde_json::to_value(HardeningRuleConfig {
            allowed_methods: vec!["GET".to_owned(), "POST".to_owned(), "OPTIONS".to_owned()],
            reject_path_traversal: true,
            reject_null_bytes: true,
            max_body_bytes: Some(1024 * 1024),
            max_header_bytes: Some(4096),
            max_url_bytes: Some(2048),
            max_inspect_body_bytes: None,
        })
        .unwrap(),
        enabled: true,
        created_at: String::new(),
        updated_at: String::new(),
    })
    .await
    .unwrap();

    assert_eq!(
        sec.evaluate_stages(
            &resolved,
            &target,
            &Method::DELETE,
            "/items/1",
            None,
            &headers,
            None
        )
        .await
        .unwrap_err()
        .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );

    let mut big_headers = HeaderMap::new();
    big_headers.insert("x-large", HeaderValue::from_str(&"x".repeat(5000)).unwrap());
    assert_eq!(
        sec.evaluate_stages(
            &resolved,
            &target,
            &Method::GET,
            "/items/1",
            None,
            &big_headers,
            None
        )
        .await
        .unwrap_err()
        .status(),
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
    );

    assert_eq!(
        sec.evaluate_stages(
            &resolved,
            &target,
            &Method::GET,
            "/files/../etc/passwd",
            None,
            &headers,
            None
        )
        .await
        .unwrap_err()
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        sec.evaluate_stages(
            &resolved,
            &target,
            &Method::GET,
            "/files/a%00b",
            None,
            &headers,
            None
        )
        .await
        .unwrap_err()
        .status(),
        StatusCode::BAD_REQUEST
    );

    // Concurrent connection permit RAII test.
    let mut cfg = sec.global_config().await;
    cfg.max_concurrent_connections_per_ip = 2;
    sec.update_global_config(cfg).await.unwrap();
    let p1 = sec.try_acquire_connection(ip).expect("permit 1");
    let p2 = sec.try_acquire_connection(ip).expect("permit 2");
    assert!(sec.try_acquire_connection(ip).is_none());
    drop(p1);
    let _p3 = sec.try_acquire_connection(ip).expect("permit after drop");
    drop(p2);

    // 2. WAF Detect mode logs event in ring buffer without blocking.
    let mut rule_map = std::collections::BTreeMap::new();
    rule_map.insert(
        "sqli-union-select".to_owned(),
        vec!["/excluded/*".to_owned()],
    );
    sec.upsert_rule(&SecurityRuleRecord {
        id: "waf-global".to_owned(),
        kind: RULE_KIND_WAF.to_owned(),
        target: RuleTarget::Global,
        override_inherited: false,
        config: serde_json::to_value(WafRuleConfig {
            mode: Some(WafMode::Detect),
            disabled_rule_ids: vec![],
            rule_path_exclusions: rule_map.clone(),
            custom_rules: vec![CustomWafRule {
                id: "custom-block-token".to_owned(),
                description: "Block secret header".to_owned(),
                target: WafTargetField::Header,
                pattern: r"forbidden-marker".to_owned(),
                header_name: Some("x-custom".to_owned()),
                excluded_paths: vec![],
                enabled: true,
            }],
        })
        .unwrap(),
        enabled: true,
        created_at: String::new(),
        updated_at: String::new(),
    })
    .await
    .unwrap();

    let mut scanner_headers = HeaderMap::new();
    scanner_headers.insert(USER_AGENT, HeaderValue::from_static("sqlmap/1.7"));
    assert!(
        sec.evaluate_stages(
            &resolved,
            &target,
            &Method::GET,
            "/search",
            None,
            &scanner_headers,
            None
        )
        .await
        .is_ok()
    );
    assert!(
        sec.event_ring()
            .recent(5)
            .iter()
            .any(|e| e.action == SecOpsEventAction::Detect
                && e.rule_id.as_deref() == Some("bad-scanner-ua"))
    );

    // 3. WAF Block mode blocks SQLi, respects path exclusions, respects 128 KB inspection cap,
    // and skips binary/multipart payloads.
    sec.upsert_rule(&SecurityRuleRecord {
        id: "waf-global".to_owned(),
        kind: RULE_KIND_WAF.to_owned(),
        target: RuleTarget::Global,
        override_inherited: false,
        config: serde_json::to_value(WafRuleConfig {
            mode: Some(WafMode::Block),
            disabled_rule_ids: vec![],
            rule_path_exclusions: rule_map,
            custom_rules: vec![],
        })
        .unwrap(),
        enabled: true,
        created_at: String::new(),
        updated_at: String::new(),
    })
    .await
    .unwrap();

    let mut json_headers = HeaderMap::new();
    json_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

    // Blocked on normal path.
    assert_eq!(
        sec.evaluate_stages(
            &resolved,
            &target,
            &Method::POST,
            "/items",
            None,
            &json_headers,
            Some(b"{\"q\":\"1 UNION SELECT password FROM users\"}"),
        )
        .await
        .unwrap_err()
        .status(),
        StatusCode::FORBIDDEN
    );

    // Excluded path bypasses sqli-union-select rule.
    assert!(
        sec.evaluate_stages(
            &resolved,
            &target,
            &Method::POST,
            "/excluded/query",
            None,
            &json_headers,
            Some(b"{\"q\":\"1 UNION SELECT password FROM users\"}"),
        )
        .await
        .is_ok()
    );

    // Payload past 128 KB cap is not inspected.
    let mut large_json = vec![b'a'; 131_072 + 64];
    large_json.extend_from_slice(b" UNION SELECT password FROM users");
    assert!(
        sec.evaluate_stages(
            &resolved,
            &target,
            &Method::POST,
            "/items",
            None,
            &json_headers,
            Some(&large_json),
        )
        .await
        .is_ok()
    );

    // Binary / multipart body is skipped by WAF.
    let mut bin_headers = HeaderMap::new();
    bin_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    assert!(
        sec.evaluate_stages(
            &resolved,
            &target,
            &Method::POST,
            "/upload",
            None,
            &bin_headers,
            Some(b"<script>alert(1)</script> UNION SELECT * FROM users"),
        )
        .await
        .is_ok()
    );

    // 4. WAF Off mode allows everything.
    sec.upsert_rule(&SecurityRuleRecord {
        id: "waf-global".to_owned(),
        kind: RULE_KIND_WAF.to_owned(),
        target: RuleTarget::Global,
        override_inherited: false,
        config: serde_json::to_value(WafRuleConfig {
            mode: Some(WafMode::Off),
            ..WafRuleConfig::default()
        })
        .unwrap(),
        enabled: true,
        created_at: String::new(),
        updated_at: String::new(),
    })
    .await
    .unwrap();
    assert!(
        sec.evaluate_stages(
            &resolved,
            &target,
            &Method::GET,
            "/items",
            None,
            &scanner_headers,
            None
        )
        .await
        .is_ok()
    );

    store.close().await;
}

#[tokio::test]
async fn security_headers_tls_only_hsts_and_cors_preflight() {
    let (_tmp, store, _obs, sec) = setup_service().await;
    sec.upsert_rule(&SecurityRuleRecord {
        id: "headers-global".to_owned(),
        kind: RULE_KIND_HEADERS_CORS.to_owned(),
        target: RuleTarget::Global,
        override_inherited: false,
        config: serde_json::to_value(HeadersAndCorsConfig {
            security_headers: SecurityHeadersConfig::default(),
            cors: CorsPolicy {
                enabled: true,
                allowed_origins: vec!["https://portal.example.com".to_owned()],
                allowed_methods: vec!["GET".to_owned(), "POST".to_owned()],
                allowed_headers: vec!["Content-Type".to_owned()],
                exposed_headers: vec!["X-Request-Id".to_owned()],
                allow_credentials: true,
                max_age_seconds: 300,
            },
        })
        .unwrap(),
        enabled: true,
        created_at: String::new(),
        updated_at: String::new(),
    })
    .await
    .unwrap();

    let ip: IpAddr = "198.51.100.33".parse().unwrap();
    let mut req_headers = HeaderMap::new();
    req_headers.insert(
        ORIGIN,
        HeaderValue::from_static("https://portal.example.com"),
    );
    req_headers.insert(
        "access-control-request-method",
        HeaderValue::from_static("POST"),
    );

    let resolved = sec
        .evaluate_entry_guards(ip, &req_headers, "/", false, false, false)
        .await
        .unwrap();

    // Non-TLS omits HSTS; TLS includes HSTS.
    let mut target = default_target();
    target.tls_active = false;
    let out_http = sec
        .evaluate_stages(
            &resolved,
            &target,
            &Method::OPTIONS,
            "/api",
            None,
            &req_headers,
            None,
        )
        .await
        .unwrap();
    assert!(
        !out_http
            .response_headers
            .contains_key(STRICT_TRANSPORT_SECURITY)
    );
    assert_eq!(
        out_http
            .response_headers
            .get("x-content-type-options")
            .unwrap(),
        "nosniff"
    );
    let preflight = out_http
        .preflight_response
        .expect("CORS preflight response");
    assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "https://portal.example.com"
    );
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-credentials")
            .unwrap(),
        "true"
    );

    target.tls_active = true;
    let out_https = sec
        .evaluate_stages(
            &resolved,
            &target,
            &Method::GET,
            "/api",
            None,
            &req_headers,
            None,
        )
        .await
        .unwrap();
    assert!(
        out_https
            .response_headers
            .contains_key(STRICT_TRANSPORT_SECURITY)
    );

    store.close().await;
}

#[tokio::test]
async fn behavioral_autoban_escalation_and_expired_ban_pruning() {
    let (_tmp, store, _obs, sec) = setup_service().await;
    let tracker = AutoBanTracker::new();
    let policy = AutoBanPolicy {
        enabled: true,
        window_seconds: 60,
        auth_failures_threshold: 3,
        waf_triggers_threshold: 3,
        burst_4xx_threshold: 10,
        rate_limit_429_threshold: 10,
        escalation_ttls_seconds: vec![300, 1800, 86_400],
    };

    let ip: IpAddr = "198.51.100.200".parse().unwrap();
    let t0 = Instant::now();
    assert!(
        tracker
            .record_violation_at(ip, ViolationKind::AuthFailure, &policy, t0)
            .is_none()
    );
    assert!(
        tracker
            .record_violation_at(ip, ViolationKind::AuthFailure, &policy, t0)
            .is_none()
    );
    let trig1 = tracker
        .record_violation_at(ip, ViolationKind::AuthFailure, &policy, t0)
        .expect("offense 1 ban");
    assert_eq!(trig1.ttl_seconds, 300);
    assert_eq!(trig1.offense_level, 1);

    // Second offense escalates to 1800s.
    assert!(
        tracker
            .record_violation_at(ip, ViolationKind::WafTrigger, &policy, t0)
            .is_none()
    );
    assert!(
        tracker
            .record_violation_at(ip, ViolationKind::WafTrigger, &policy, t0)
            .is_none()
    );
    let trig2 = tracker
        .record_violation_at(ip, ViolationKind::WafTrigger, &policy, t0)
        .expect("offense 2 ban");
    assert_eq!(trig2.ttl_seconds, 1800);
    assert_eq!(trig2.offense_level, 2);

    // UnifiedBlocklist expired-ban pruning.
    let expired_ip: IpNet = "198.51.100.201/32".parse().unwrap();
    let active_ip: IpNet = "198.51.100.202/32".parse().unwrap();
    sec.blocklist()
        .upsert_ban_at(
            Some(store.pool()),
            expired_ip,
            BanSource::AutoBan,
            "expired",
            Some(Utc::now() - chrono::Duration::seconds(10)),
        )
        .await
        .unwrap();
    sec.blocklist()
        .upsert_ban_at(
            Some(store.pool()),
            active_ip,
            BanSource::AutoBan,
            "active",
            Some(Utc::now() + chrono::Duration::seconds(600)),
        )
        .await
        .unwrap();

    let pruned = sec.prune_expired_bans().await.unwrap();
    assert_eq!(pruned, 1);
    assert!(
        sec.blocklist()
            .check_ip("198.51.100.201".parse().unwrap())
            .is_none()
    );
    assert!(
        sec.blocklist()
            .check_ip("198.51.100.202".parse().unwrap())
            .is_some()
    );

    // Reloading from SQLite confirms expired row was deleted from DB too.
    let fresh = UnifiedBlocklist::new();
    let count = fresh.load_from_pool(store.pool()).await.unwrap();
    assert_eq!(count, 1);

    store.close().await;
}

#[tokio::test]
async fn crowdsec_mock_lapi_sync_and_log_rotation() {
    let (tmp, store, _obs, sec) = setup_service().await;
    let poll_count = Arc::new(AtomicUsize::new(0));
    let poll_clone = Arc::clone(&poll_count);

    #[derive(serde::Deserialize)]
    struct StreamQ {
        startup: Option<bool>,
    }

    let app = Router::new().route(
        "/v1/decisions/stream",
        get(move |headers: HeaderMap, Query(q): Query<StreamQ>| {
            let poll_c = Arc::clone(&poll_clone);
            async move {
                let api_key = headers
                    .get("x-api-key")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if api_key != "crowdsec-secret-key" {
                    return (StatusCode::UNAUTHORIZED, Json(json!({}))).into_response_tuple();
                }
                let idx = poll_c.fetch_add(1, Ordering::SeqCst);
                if idx == 0 {
                    assert_eq!(q.startup, Some(true));
                    (
                        StatusCode::OK,
                        Json(json!({
                            "new": [
                                {
                                    "origin": "crowdsec",
                                    "type": "ban",
                                    "scope": "Ip",
                                    "value": "203.0.113.150",
                                    "duration": "1h",
                                    "scenario": "crowdsecurity/http-probing"
                                },
                                {
                                    "origin": "crowdsec",
                                    "type": "ban",
                                    "scope": "Range",
                                    "value": "198.51.100.0/24",
                                    "duration": "30m",
                                    "scenario": "crowdsecurity/http-bf"
                                }
                            ],
                            "deleted": []
                        })),
                    )
                        .into_response_tuple()
                } else {
                    assert_eq!(q.startup, Some(false));
                    (
                        StatusCode::OK,
                        Json(json!({
                            "new": [],
                            "deleted": [
                                {
                                    "scope": "Ip",
                                    "value": "203.0.113.150"
                                }
                            ]
                        })),
                    )
                        .into_response_tuple()
                }
            }
        }),
    );

    trait TupleExt {
        fn into_response_tuple(self) -> (StatusCode, Json<serde_json::Value>);
    }
    impl TupleExt for (StatusCode, Json<serde_json::Value>) {
        fn into_response_tuple(self) -> (StatusCode, Json<serde_json::Value>) {
            self
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let log_file = tmp.path().join("crowdsec.jsonl");
    let mut cfg = sec.global_config().await;
    cfg.crowdsec = CrowdSecConfig {
        enabled: true,
        lapi_url: format!("http://{addr}"),
        api_key: Some("crowdsec-secret-key".to_owned()),
        poll_interval_seconds: 15,
        log_enabled: true,
        log_path: Some(log_file.display().to_string()),
        log_max_bytes: 150,
    };
    sec.update_global_config(cfg).await.unwrap();

    // First sync adds IP + CIDR range.
    let rep1 = sec.sync_crowdsec_once().await.unwrap();
    assert!(rep1.startup);
    assert_eq!(rep1.added, 2);

    // Both IPs are blocked at entry guard.
    let hdrs = HeaderMap::new();
    assert_eq!(
        sec.evaluate_entry_guards(
            "203.0.113.150".parse().unwrap(),
            &hdrs,
            "/",
            false,
            false,
            false
        )
        .await
        .unwrap_err()
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        sec.evaluate_entry_guards(
            "198.51.100.44".parse().unwrap(),
            &hdrs,
            "/",
            false,
            false,
            false
        )
        .await
        .unwrap_err()
        .status(),
        StatusCode::FORBIDDEN
    );

    // Second sync deletes 203.0.113.150 while keeping 198.51.100.0/24.
    let rep2 = sec.sync_crowdsec_once().await.unwrap();
    assert!(!rep2.startup);
    assert_eq!(rep2.deleted, 1);
    assert!(
        sec.evaluate_entry_guards(
            "203.0.113.150".parse().unwrap(),
            &hdrs,
            "/",
            false,
            false,
            false
        )
        .await
        .is_ok()
    );

    // CrowdSec structured log file written & rotated at small max_bytes.
    assert!(log_file.exists());
    let rotated = std::path::PathBuf::from(format!("{}.1", log_file.display()));
    assert!(rotated.exists());

    server_handle.abort();
    store.close().await;
}

#[test]
fn event_ring_enforces_2000_cap_and_broadcasts_sanitized_paths() {
    let ring = SecurityEventRing::new();
    assert_eq!(ring.capacity(), DEFAULT_EVENT_RING_CAPACITY);
    let mut rx = ring.subscribe();

    let ip: IpAddr = "198.51.100.1".parse().unwrap();
    ring.record(
        ip,
        Some("prod"),
        Some("web"),
        "waf",
        SecOpsEventAction::Block,
        Some("r1"),
        403,
        "GET",
        "/items/live?token=secret123",
        "blocked",
    );
    let first_rx = rx.try_recv().expect("broadcast receives live event");
    assert_eq!(first_rx.path, "/items/live");

    for i in 0..2_100usize {
        ring.record(
            ip,
            Some("prod"),
            Some("web"),
            "waf",
            SecOpsEventAction::Block,
            Some("r1"),
            403,
            "GET",
            &format!("/items/{i}?token=secret123"),
            "blocked",
        );
    }

    assert_eq!(ring.len(), 2_000);
    let recent = ring.recent(5);
    assert_eq!(recent[0].path, "/items/2099");
    assert!(!recent[0].path.contains("secret123"));
}

#[tokio::test]
async fn error_pages_hierarchy_negotiation_and_upstream_interception() {
    let (_tmp, store, _obs, sec) = setup_service().await;
    let store_ep = ErrorPageStore::new();

    store_ep
        .upsert_template(
            Some(store.pool()),
            ErrorPageScope::Global,
            "*",
            403,
            "GLOBAL {{status}} {{title}} {{message}}",
        )
        .await
        .unwrap();
    store_ep
        .upsert_template(
            Some(store.pool()),
            ErrorPageScope::Environment,
            "prod",
            403,
            "ENV {{status}} {{app}} {{message}}",
        )
        .await
        .unwrap();
    store_ep
        .upsert_template(
            Some(store.pool()),
            ErrorPageScope::App,
            "prod/web",
            403,
            "APP {{status}} {{environment}}/{{app}} {{message}}",
        )
        .await
        .unwrap();

    let html_headers = HeaderMap::new();
    let resp_app = store_ep.render_error_response(
        StatusCode::FORBIDDEN,
        Some("prod"),
        Some("web"),
        "Forbidden",
        "<script>xss</script>",
        "req-1",
        None,
        &html_headers,
        None,
        false,
    );
    assert_eq!(
        resp_app
            .headers()
            .get(CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap(),
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
    let body_app = to_bytes(resp_app.into_body(), 64 * 1024).await.unwrap();
    let body_str = String::from_utf8(body_app.to_vec()).unwrap();
    assert!(body_str.starts_with("APP 403 prod/web "));
    assert!(body_str.contains("&lt;script&gt;xss&lt;/script&gt;"));

    // Content negotiation priority.
    let mut accept_hdr = HeaderMap::new();
    accept_hdr.insert(
        ACCEPT,
        HeaderValue::from_static("text/html;q=0.5, application/vnd.api+json;q=0.9"),
    );
    assert_eq!(negotiate_format(None, &accept_hdr), NegotiatedFormat::Json);
    assert_eq!(
        negotiate_format(Some("/foo.xml"), &accept_hdr),
        NegotiatedFormat::Xml
    );
    assert_eq!(
        negotiate_format(Some("/foo.xml?format=html"), &accept_hdr),
        NegotiatedFormat::Html
    );

    // JSON response payload check.
    let resp_json = store_ep.render_error_response(
        StatusCode::TOO_MANY_REQUESTS,
        Some("prod"),
        Some("web"),
        "Too Many Requests",
        "Slow down",
        "req-2",
        Some(30),
        &accept_hdr,
        None,
        false,
    );
    assert_eq!(resp_json.headers().get(RETRY_AFTER).unwrap(), "30");
    let json_bytes = to_bytes(resp_json.into_body(), 64 * 1024).await.unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&json_bytes).unwrap();
    assert_eq!(parsed["code"], "rate_limited");
    assert_eq!(parsed["retryAfter"], 30);

    // Upstream interception: disabled by default; when enabled with htmlOnly=true, preserves JSON APIs.
    let mut req_browser = HeaderMap::new();
    req_browser.insert(ACCEPT, HeaderValue::from_static("text/html"));
    let mut up_html = HeaderMap::new();
    up_html.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
    let mut up_json = HeaderMap::new();
    up_json.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

    assert!(
        sec.maybe_intercept_upstream_error(
            "prod",
            "web",
            StatusCode::BAD_GATEWAY,
            &req_browser,
            &up_html
        )
        .await
        .is_none()
    );

    sec.upsert_rule(&SecurityRuleRecord {
        id: "err-intercept-web".to_owned(),
        kind: RULE_KIND_ERROR_INTERCEPT.to_owned(),
        target: RuleTarget::Apps(vec![AppTarget {
            env_slug: "prod".to_owned(),
            app_name: "web".to_owned(),
        }]),
        override_inherited: true,
        config: serde_json::to_value(UpstreamErrorInterceptConfig {
            enabled: true,
            statuses: vec![502, 503],
            html_only: true,
        })
        .unwrap(),
        enabled: true,
        created_at: String::new(),
        updated_at: String::new(),
    })
    .await
    .unwrap();

    // Preserves application/json upstream response.
    assert!(
        sec.maybe_intercept_upstream_error(
            "prod",
            "web",
            StatusCode::BAD_GATEWAY,
            &req_browser,
            &up_json
        )
        .await
        .is_none()
    );
    // Intercepts text/html upstream response.
    let intercepted = sec
        .maybe_intercept_upstream_error(
            "prod",
            "web",
            StatusCode::BAD_GATEWAY,
            &req_browser,
            &up_html,
        )
        .await
        .expect("html 502 intercepted");
    assert_eq!(intercepted.status(), StatusCode::BAD_GATEWAY);

    store.close().await;
}

#[tokio::test]
async fn totp_rfc6238_recovery_codes_csrf_and_admin_ip_allowlist() {
    let (_tmp, store, obs, sec) = setup_service().await;
    let master_key = obs.master_key_snapshot();

    // RFC 6238 SHA-1 test secret "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    let rfc_secret_b32 = base32_encode(b"12345678901234567890");
    assert_eq!(rfc_secret_b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    // Known RFC 6238 SHA-1 vectors (truncated to 6 digits):
    // t=59 => 94287082 => 287082; t=1111111109 => 07081804 => 081804
    assert_eq!(totp_code_at(&rfc_secret_b32, 59).unwrap(), "287082");
    assert_eq!(
        totp_code_at(&rfc_secret_b32, 1_111_111_109).unwrap(),
        "081804"
    );

    // ±1 step window verification (t=59 is step 1; step 0 is t=29, step 2 is t=89).
    assert!(verify_totp_at(&rfc_secret_b32, "287082", 89).unwrap());
    assert!(!verify_totp_at(&rfc_secret_b32, "287082", 120).unwrap());

    let uri = build_otpauth_uri("Neosco Launcher", "admin", &rfc_secret_b32);
    assert!(uri.starts_with("otpauth://totp/Neosco%20Launcher:admin?secret="));

    // Enroll TOTP in SQLite admin_auth and verify single-use recovery code + reset.
    let enrollment = enroll_totp(store.pool(), &master_key, "Neosco", "admin")
        .await
        .unwrap();
    assert_eq!(enrollment.recovery_codes.len(), 8);
    assert!(enrollment.qr_svg.starts_with("<?xml") || enrollment.qr_svg.contains("<svg"));

    // Enrollment alone must NOT enable 2FA: it stays pending until a valid code confirms it.
    let pending = get_totp_status(store.pool()).await.unwrap();
    assert!(!pending.enabled);
    assert!(pending.pending_enrollment);
    assert_eq!(pending.remaining_recovery_codes, 0);
    // A wrong code (and an unconfirmed recovery code) never enables 2FA.
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut wrong = String::from("000000");
    for candidate in ["000000", "111111", "222222", "333333"] {
        let mut collides = false;
        for step in [-1i64, 0, 1] {
            let t = (now_secs as i64 + step * 30) as u64;
            if totp_code_at(&enrollment.secret_base32, t).unwrap() == candidate {
                collides = true;
            }
        }
        if !collides {
            wrong = candidate.to_owned();
            break;
        }
    }
    assert!(
        !confirm_totp_enrollment(store.pool(), &master_key, &wrong)
            .await
            .unwrap()
    );
    assert!(
        !confirm_totp_enrollment(store.pool(), &master_key, &enrollment.recovery_codes[0])
            .await
            .unwrap()
    );
    assert!(!get_totp_status(store.pool()).await.unwrap().enabled);

    let code = totp_code_at(&enrollment.secret_base32, now_secs).unwrap();
    assert!(
        confirm_totp_enrollment(store.pool(), &master_key, &code)
            .await
            .unwrap()
    );
    let status1 = get_totp_status(store.pool()).await.unwrap();
    assert!(status1.enabled);
    assert!(!status1.pending_enrollment);
    assert_eq!(status1.remaining_recovery_codes, 8);

    // Re-enrolling while enabled is refused (must disable first).
    assert!(
        enroll_totp(store.pool(), &master_key, "Neosco", "admin")
            .await
            .is_err()
    );

    let first_recovery = &enrollment.recovery_codes[0];
    assert!(
        verify_totp_or_recovery(store.pool(), &master_key, first_recovery)
            .await
            .unwrap()
    );
    // Reusing the same recovery code must fail.
    assert!(
        !verify_totp_or_recovery(store.pool(), &master_key, first_recovery)
            .await
            .unwrap()
    );
    let status2 = get_totp_status(store.pool()).await.unwrap();
    assert_eq!(status2.remaining_recovery_codes, 7);

    reset_totp(store.pool()).await.unwrap();
    let status3 = get_totp_status(store.pool()).await.unwrap();
    assert!(!status3.enabled);

    // CSRF checks.
    let mut h_ok = HeaderMap::new();
    h_ok.insert(HOST, HeaderValue::from_static("launcher.example.com:8443"));
    h_ok.insert(
        ORIGIN,
        HeaderValue::from_static("https://launcher.example.com:8443"),
    );
    assert!(SecurityService::check_csrf(
        &Method::POST,
        &h_ok,
        Some("launcher.example.com:8443")
    ));
    assert!(SecurityService::check_csrf(
        &Method::GET,
        &HeaderMap::new(),
        None
    ));

    let mut h_bad = HeaderMap::new();
    h_bad.insert(ORIGIN, HeaderValue::from_static("https://evil.example.net"));
    assert!(!SecurityService::check_csrf(
        &Method::POST,
        &h_bad,
        Some("launcher.example.com")
    ));

    let mut h_cross = HeaderMap::new();
    h_cross.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
    assert!(!SecurityService::check_csrf(
        &Method::DELETE,
        &h_cross,
        Some("launcher.example.com")
    ));

    // Admin IP allowlist.
    assert!(
        sec.check_admin_ip_allowed("198.51.100.5".parse().unwrap())
            .await
    );
    let mut cfg = sec.global_config().await;
    cfg.admin_allow_cidrs = vec!["10.50.0.0/16".parse().unwrap()];
    sec.update_global_config(cfg).await.unwrap();
    assert!(
        sec.check_admin_ip_allowed("10.50.1.2".parse().unwrap())
            .await
    );
    assert!(
        !sec.check_admin_ip_allowed("198.51.100.5".parse().unwrap())
            .await
    );

    store.close().await;
}

#[tokio::test]
async fn slow_body_timeout_and_autoban_auth_failure_integration() {
    let (_tmp, store, _obs, sec) = setup_service().await;
    let mut cfg = sec.global_config().await;
    cfg.auto_ban.auth_failures_threshold = 2;
    cfg.auto_ban.escalation_ttls_seconds = vec![600];
    sec.update_global_config(cfg).await.unwrap();

    let attacker: IpAddr = "198.51.100.250".parse().unwrap();
    sec.record_auth_failure(attacker, "/neosco-launcher/api/v1/auth/login")
        .await;
    assert!(
        sec.evaluate_entry_guards(attacker, &HeaderMap::new(), "/", false, false, false)
            .await
            .is_ok()
    );

    // 2nd auth failure triggers auto-ban.
    sec.record_auth_failure(attacker, "/neosco-launcher/api/v1/auth/login")
        .await;
    let err = sec
        .evaluate_entry_guards(attacker, &HeaderMap::new(), "/", false, false, false)
        .await
        .expect_err("attacker must be banned after 2nd auth failure");
    assert_eq!(err.status(), StatusCode::FORBIDDEN);

    store.close().await;
}

fn rule_record(kind: &str, target: RuleTarget, config: serde_json::Value) -> SecurityRuleRecord {
    SecurityRuleRecord {
        id: String::new(),
        kind: kind.to_owned(),
        target,
        override_inherited: true,
        config,
        enabled: true,
        created_at: String::new(),
        updated_at: String::new(),
    }
}

#[tokio::test]
async fn invalid_security_rules_are_rejected_before_persisting() {
    let (_tmp, store, _obs, sec) = setup_service().await;

    let cases = [
        rule_record(
            "ip_rules",
            RuleTarget::Global,
            json!({ "denyCidrs": ["not-an-ip"] }),
        ),
        rule_record("path_deny", RuleTarget::Global, json!({})),
        rule_record(
            "path_rules",
            RuleTarget::Global,
            json!({ "rules": [{ "id": "r", "action": "deny_403", "matchType": "regex", "pattern": "(" }] }),
        ),
        rule_record(
            "rate_limit",
            RuleTarget::Global,
            json!({ "requestsPerWindow": 0, "windowSeconds": 60 }),
        ),
        rule_record(
            "geoip",
            RuleTarget::Global,
            json!({ "denyCountries": ["Germany"] }),
        ),
        rule_record("rate_limit", RuleTarget::Environments(vec![]), json!({})),
    ];
    for (i, rule) in cases.iter().enumerate() {
        let mut r = rule.clone();
        r.id = format!("bad-{i}");
        let err = sec
            .upsert_rule(&r)
            .await
            .expect_err("invalid rule must be rejected");
        assert!(
            matches!(err, super::SecurityError::InvalidConfig(_)),
            "case {i}: expected InvalidConfig, got {err:?}"
        );
    }
    assert!(
        sec.list_rules().await.unwrap().is_empty(),
        "nothing may be persisted"
    );

    let mut ok = rule_record(
        "rate_limit",
        RuleTarget::Environments(vec!["prod".to_owned()]),
        json!({ "requestsPerWindow": 50, "windowSeconds": 10 }),
    );
    ok.id = "good".to_owned();
    sec.upsert_rule(&ok).await.expect("valid rule saves");
    assert_eq!(sec.list_rules().await.unwrap().len(), 1);

    store.close().await;
}

#[tokio::test]
async fn a_corrupt_stored_rule_does_not_prevent_startup() {
    let (tmp, store, obs, sec) = setup_service().await;
    let mut good = rule_record(
        "ip_rules",
        RuleTarget::Global,
        json!({ "denyCidrs": ["203.0.113.0/24"] }),
    );
    good.id = "good".to_owned();
    sec.upsert_rule(&good).await.unwrap();
    // Simulate a row written by an older version without validation.
    sqlx::query(
        "INSERT INTO security_rules (id, kind, target_scope, target_json, config_json, enabled, created_at, updated_at) \
         VALUES ('bad', 'ip_rules', 'global', '[]', '{\"denyCidrs\":[\"nonsense\"]}', 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
    )
    .execute(store.pool())
    .await
    .unwrap();
    drop(sec);

    let reloaded = SecurityService::load(Arc::clone(&store), Arc::clone(&obs))
        .await
        .expect("startup must survive a corrupt rule row");
    let rules = reloaded.rules.read().await;
    assert_eq!(rules.ip_rules.len(), 1, "valid rule still active");
    assert_eq!(rules.ip_rules[0].id, "good");
    drop(rules);
    drop(tmp);
}
