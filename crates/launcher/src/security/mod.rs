pub mod blocklist;
pub mod config;
pub mod crowdsec;
pub mod error_pages;
pub mod events;
pub mod geoip;
pub mod headers;
pub mod pipeline;
pub mod rate_limit;
pub mod totp;
pub mod waf;

#[cfg(test)]
mod tests;

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use dashmap::DashMap;
use ipnet::IpNet;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::observability::ObservabilityState;
use crate::observability::otel::{ActiveTraceContext, resolve_incoming_trace};
use crate::state::StateStore;

pub use blocklist::{
    AutoBanTracker, BanEntry, BanMatch, BanSource, UnifiedBlocklist, ViolationKind,
};
pub use config::{
    AppTarget, AutoBanPolicy, CrowdSecConfig, CrowdSecPublicConfig, GlobalSecOpsConfig,
    PipelineStage, RuleTarget, SecurityRuleRecord, WafMode,
};
pub use crowdsec::{CrowdSecBouncer, CrowdSecSyncReport};
pub use error_pages::{
    ErrorPageScope, ErrorPageStore, ErrorPageTemplate, NegotiatedFormat,
    UpstreamErrorInterceptConfig,
};
pub use events::{
    DEFAULT_EVENT_RING_CAPACITY, SecOpsEventAction, SecurityEvent, SecurityEventRing,
};
pub use geoip::{GeoIpDecision, GeoIpReader, GeoIpRuleConfig, GeoIpStatus};
pub use headers::{CorsPolicy, HeadersAndCorsConfig, SecurityHeadersConfig};
pub use pipeline::{
    HardeningRuleConfig, IpRuleConfig, PathMatchRule, PathMatchType, PathRuleAction,
    PathRuleSetConfig, SecurityRuleStore,
};
pub use rate_limit::{
    RateLimitDecision, RateLimitRuleConfig, RateLimiterEngine, RouteRateLimitOverride,
};
pub use totp::{TotpEnrollment, TotpStatus};
pub use waf::{CustomWafRule, WafDecision, WafRuleConfig, WafTargetField};

/// Errors produced by the Security & SecOps subsystem.
#[derive(Debug, thiserror::Error)]
pub enum SecurityError {
    #[error("invalid SecOps configuration: {0}")]
    InvalidConfig(String),

    #[error("state store error: {0}")]
    State(#[from] crate::state::StateError),

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("cryptographic error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),

    #[error("CrowdSec bouncer error: {0}")]
    CrowdSec(String),
}

/// Client identity & forwarding metadata produced by fixed entry safety guards.
#[derive(Debug, Clone)]
pub struct ResolvedClientContext {
    pub client_ip: IpAddr,
    pub peer_trusted: bool,
    pub is_always_allowed: bool,
    pub is_admin_exempt: bool,
    pub forwarded_for: String,
    pub forwarded_proto: Option<String>,
    pub forwarded_host: Option<String>,
    pub trace_context: Option<ActiveTraceContext>,
}

/// Target routing & request attributes supplied to [`SecurityService::evaluate_stages`].
#[derive(Debug, Clone)]
pub struct RequestTargetContext<'a> {
    pub env_slug: Option<&'a str>,
    pub app_name: Option<&'a str>,
    pub is_admin_listener: bool,
    pub is_admin_authenticated: bool,
    pub is_valid_relay: bool,
    pub is_bypassed_probe_or_acme: bool,
    pub maintenance_active: bool,
    pub maintenance_scope: Option<&'static str>,
    pub maintenance_message: Option<&'a str>,
    pub maintenance_retry_after: Option<u64>,
    pub maintenance_allowed_ips: &'a [String],
    pub tls_active: bool,
}

/// Directives returned when a request passes all SecOps stages.
#[derive(Debug)]
pub struct SecurityPassOutcome {
    pub response_headers: HeaderMap,
    pub strip_upstream_headers: Vec<String>,
    pub waf_inspect_body_limit: usize,
    pub preflight_response: Option<Response>,
}

/// RAII permit tracking per-IP concurrent connections / in-flight requests.
#[derive(Debug)]
pub struct ConnectionPermit {
    ip: IpAddr,
    counters: Arc<DashMap<IpAddr, AtomicUsize>>,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        if let Some(entry) = self.counters.get(&self.ip) {
            let prev = entry.value().fetch_sub(1, Ordering::AcqRel);
            if prev <= 1 {
                drop(entry);
                self.counters
                    .remove_if(&self.ip, |_, v| v.load(Ordering::Acquire) == 0);
            }
        }
    }
}

/// Pure-Rust Security & SecOps service coordinating fixed safety guards, customizable stages,
/// rate limiting, GeoIP, WAF, behavioral auto-ban, CrowdSec LAPI, custom error pages, and TOTP.
#[derive(Clone)]
pub struct SecurityService {
    store: Arc<StateStore>,
    obs: Arc<ObservabilityState>,
    global: Arc<RwLock<GlobalSecOpsConfig>>,
    max_concurrent_connections_cached: Arc<AtomicUsize>,
    max_in_flight_cached: Arc<AtomicUsize>,
    rules: Arc<RwLock<SecurityRuleStore>>,
    blocklist: Arc<UnifiedBlocklist>,
    autoban: Arc<AutoBanTracker>,
    rate_limiter: Arc<RateLimiterEngine>,
    geoip: Arc<GeoIpReader>,
    error_pages: Arc<ErrorPageStore>,
    event_ring: Arc<SecurityEventRing>,
    crowdsec: Arc<CrowdSecBouncer>,
    conn_counters: Arc<DashMap<IpAddr, AtomicUsize>>,
    inflight_counters: Arc<DashMap<IpAddr, AtomicUsize>>,
}

impl SecurityService {
    /// Loads SecOps configuration, multi-target rules, active bans, error pages, and GeoIP DB
    /// from SQLite + `NEOSCO_*` env seeds.
    pub async fn load(
        store: Arc<StateStore>,
        obs: Arc<ObservabilityState>,
    ) -> Result<Self, SecurityError> {
        let master_key = obs.master_key_snapshot();
        let cfg = config::seed_and_load_global_config(&store, &master_key).await?;
        let records = config::load_security_rules(&store).await?;
        let rule_store = SecurityRuleStore::from_records(&records)?;

        let blocklist = Arc::new(UnifiedBlocklist::new());
        blocklist.load_from_pool(store.pool()).await?;

        let error_pages = Arc::new(ErrorPageStore::new());
        error_pages.load_from_pool(store.pool()).await?;

        let geoip = Arc::new(GeoIpReader::new());
        geoip.reload(cfg.geoip_mmdb_path.as_deref());

        let max_conn = AtomicUsize::new(cfg.max_concurrent_connections_per_ip);
        let max_inflight = AtomicUsize::new(cfg.max_in_flight_per_ip);
        let crowdsec = Arc::new(CrowdSecBouncer::new(store.data_dir()));

        Ok(Self {
            store,
            obs,
            global: Arc::new(RwLock::new(cfg)),
            max_concurrent_connections_cached: Arc::new(max_conn),
            max_in_flight_cached: Arc::new(max_inflight),
            rules: Arc::new(RwLock::new(rule_store)),
            blocklist,
            autoban: Arc::new(AutoBanTracker::new()),
            rate_limiter: Arc::new(RateLimiterEngine::new()),
            geoip,
            error_pages,
            event_ring: Arc::new(SecurityEventRing::new()),
            crowdsec,
            conn_counters: Arc::new(DashMap::new()),
            inflight_counters: Arc::new(DashMap::new()),
        })
    }

    /// Acquires a per-IP concurrent connection permit (`None` if limit exceeded; `0` = unlimited).
    pub fn try_acquire_connection(&self, ip: IpAddr) -> Option<ConnectionPermit> {
        let limit = self
            .max_concurrent_connections_cached
            .load(Ordering::Relaxed);
        try_acquire_counter(&self.conn_counters, ip, limit)
    }

    /// Acquires a per-IP in-flight request permit (`None` if limit exceeded; `0` = unlimited).
    pub fn try_acquire_in_flight(&self, ip: IpAddr) -> Option<ConnectionPermit> {
        let limit = self.max_in_flight_cached.load(Ordering::Relaxed);
        try_acquire_counter(&self.inflight_counters, ip, limit)
    }

    /// Fixed non-overridable entry guards:
    /// 1. Loopback admin listener -> always exempt
    /// 2. `requireTrustedProxy` (bypassing `/healthz`, `/readyz`, `/.well-known/acme-challenge/`)
    /// 3. Trusted proxy client IP extraction (rightmost untrusted IP for `X-Forwarded-For`)
    /// 4. Global Always-Allow (Bypass) CIDRs
    /// 5. Active-only Unified Blocklist DB lookup
    pub async fn evaluate_entry_guards(
        &self,
        peer_ip: IpAddr,
        headers: &HeaderMap,
        path: &str,
        is_admin_listener: bool,
        _is_valid_relay: bool,
        _is_admin_session: bool,
    ) -> Result<ResolvedClientContext, Response> {
        let cfg = self.global.read().await.clone();

        // 1. Loopback admin listener is ALWAYS exempt.
        if is_admin_listener {
            let trace_ctx = resolve_incoming_trace(headers, true, cfg.trace_context_trust);
            return Ok(ResolvedClientContext {
                client_ip: peer_ip,
                peer_trusted: true,
                is_always_allowed: false,
                is_admin_exempt: true,
                forwarded_for: peer_ip.to_string(),
                forwarded_proto: header_str(headers, "x-forwarded-proto"),
                forwarded_host: header_str(headers, "x-forwarded-host")
                    .or_else(|| header_str(headers, "host")),
                trace_context: Some(trace_ctx),
            });
        }

        let peer_trusted = cfg.trusted_proxies.iter().any(|net| net.contains(&peer_ip));
        let bypassed_probe = is_probe_or_acme_path(path);

        // 2. Enforce requireTrustedProxy (bypassing probes and ACME challenges).
        if cfg.require_trusted_proxy && !peer_trusted && !bypassed_probe {
            let req_id = Uuid::new_v4().to_string();
            let ev = events::emit_secops_telemetry(
                &self.event_ring,
                &self.obs,
                peer_ip,
                None,
                None,
                "trusted_proxy",
                SecOpsEventAction::Block,
                Some("require-trusted-proxy"),
                403,
                "REQUEST",
                path,
                "direct connection rejected: trusted proxy required",
            );
            self.crowdsec.write_security_log(&cfg.crowdsec, &ev);
            return Err(self
                .render_error_response(
                    StatusCode::FORBIDDEN,
                    None,
                    None,
                    "Forbidden",
                    "Direct access is not permitted; connection must arrive via a trusted proxy.",
                    &req_id,
                    None,
                    headers,
                )
                .await);
        }

        // 3. Client IP extraction & forwarding metadata.
        let (client_ip, forwarded_for, forwarded_proto, forwarded_host) = if peer_trusted {
            let (extracted, chain) = extract_client_ip_from_headers(
                peer_ip,
                headers,
                &cfg.client_ip_header,
                &cfg.trusted_proxies,
                cfg.preserve_forwarded_for_chain,
            );
            let f_proto = header_str(headers, "x-forwarded-proto");
            let f_host =
                header_str(headers, "x-forwarded-host").or_else(|| header_str(headers, "host"));
            (extracted, chain, f_proto, f_host)
        } else {
            (peer_ip, peer_ip.to_string(), None, None)
        };

        let trace_ctx = resolve_incoming_trace(headers, peer_trusted, cfg.trace_context_trust);

        // 4. Global Always-Allow (Bypass) CIDRs.
        let is_always_allowed = cfg
            .always_allow_cidrs
            .iter()
            .any(|net| net.contains(&client_ip));
        if is_always_allowed {
            return Ok(ResolvedClientContext {
                client_ip,
                peer_trusted,
                is_always_allowed: true,
                is_admin_exempt: false,
                forwarded_for,
                forwarded_proto,
                forwarded_host,
                trace_context: Some(trace_ctx),
            });
        }

        // 5. Active-only Unified Blocklist DB (probes/ACME remain reachable).
        if !bypassed_probe && let Some(ban) = self.blocklist.check_ip(client_ip) {
            let req_id = Uuid::new_v4().to_string();
            let ev = events::emit_secops_telemetry(
                &self.event_ring,
                &self.obs,
                client_ip,
                None,
                None,
                "blocklist",
                SecOpsEventAction::Block,
                Some(&ban.id),
                403,
                "REQUEST",
                path,
                &format!("blocked by {} ({})", ban.source.as_str(), ban.reason),
            );
            self.crowdsec.write_security_log(&cfg.crowdsec, &ev);
            return Err(self
                .render_error_response(
                    StatusCode::FORBIDDEN,
                    None,
                    None,
                    "Access Denied",
                    "Your IP address has been temporarily blocked due to security policy.",
                    &req_id,
                    ban.retry_after_secs,
                    headers,
                )
                .await);
        }

        Ok(ResolvedClientContext {
            client_ip,
            peer_trusted,
            is_always_allowed: false,
            is_admin_exempt: false,
            forwarded_for,
            forwarded_proto,
            forwarded_host,
            trace_context: Some(trace_ctx),
        })
    }

    /// Evaluates operator-ordered SecOps pipeline stages and computes response security headers /
    /// CORS directives.
    #[allow(clippy::too_many_arguments)]
    pub async fn evaluate_stages(
        &self,
        resolved: &ResolvedClientContext,
        target: &RequestTargetContext<'_>,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        body_sample: Option<&[u8]>,
    ) -> Result<SecurityPassOutcome, Response> {
        let cfg = self.global.read().await.clone();

        if target.is_admin_listener || resolved.is_admin_exempt || target.is_bypassed_probe_or_acme
        {
            return Ok(SecurityPassOutcome {
                response_headers: HeaderMap::new(),
                strip_upstream_headers: Vec::new(),
                waf_inspect_body_limit: 0,
                preflight_response: None,
            });
        }

        let management_bypass = (target.is_admin_authenticated || target.is_valid_relay)
            && path.starts_with("/neosco-launcher/api/v1/");

        let rules = self.rules.read().await;
        let headers_policy = rules
            .effective_headers_cors(target.env_slug, target.app_name)
            .cloned()
            .unwrap_or_default();
        let headers_outcome =
            headers::evaluate_headers_and_cors(&headers_policy, method, headers, target.tls_active);

        let hardening_cfg = rules
            .effective_hardening(target.env_slug, target.app_name)
            .cloned();
        let inspect_limit = hardening_cfg
            .as_ref()
            .and_then(|c| c.max_inspect_body_bytes)
            .unwrap_or(cfg.max_inspect_body_bytes);

        if management_bypass {
            return Ok(SecurityPassOutcome {
                response_headers: headers_outcome.response_headers,
                strip_upstream_headers: headers_outcome.strip_upstream_headers,
                waf_inspect_body_limit: 0,
                preflight_response: headers_outcome.preflight_response,
            });
        }

        let path_and_query = match query {
            Some(q) if !q.is_empty() => format!("{path}?{q}"),
            _ => path.to_owned(),
        };
        let is_head = *method == Method::HEAD;

        let mut ip_allowlisted = false;
        let mut rate_limit_headers = HeaderMap::new();

        for stage in &cfg.stage_order {
            match stage {
                PipelineStage::GeoIp => {
                    if resolved.is_always_allowed {
                        continue;
                    }
                    if let Some(geo_rule) =
                        rules.effective_geoip_rule(target.env_slug, target.app_name)
                        && !geo_rule.is_empty()
                    {
                        let country = self.geoip.lookup_country_iso(resolved.client_ip);
                        if let GeoIpDecision::Deny(reason) = geo_rule.evaluate(country.as_deref()) {
                            let req_id = Uuid::new_v4().to_string();
                            let ev = events::emit_secops_telemetry(
                                &self.event_ring,
                                &self.obs,
                                resolved.client_ip,
                                target.env_slug,
                                target.app_name,
                                "geoip",
                                SecOpsEventAction::Block,
                                None,
                                403,
                                method.as_str(),
                                path,
                                &reason,
                            );
                            self.crowdsec.write_security_log(&cfg.crowdsec, &ev);
                            return Err(self.error_pages.render_error_response(
                                StatusCode::FORBIDDEN,
                                target.env_slug,
                                target.app_name,
                                "Forbidden",
                                "Access from your region is not permitted.",
                                &req_id,
                                None,
                                headers,
                                Some(&path_and_query),
                                is_head,
                            ));
                        }
                    }
                }
                PipelineStage::IpRules => {
                    if resolved.is_always_allowed {
                        continue;
                    }
                    if let Some(ip_rule) = rules.effective_ip_rule(target.env_slug, target.app_name)
                    {
                        match pipeline::evaluate_ip_rules(ip_rule, resolved.client_ip) {
                            pipeline::IpRuleDecision::Allow { allowlisted } => {
                                if allowlisted {
                                    ip_allowlisted = true;
                                }
                            }
                            pipeline::IpRuleDecision::Deny(reason) => {
                                let req_id = Uuid::new_v4().to_string();
                                let ev = events::emit_secops_telemetry(
                                    &self.event_ring,
                                    &self.obs,
                                    resolved.client_ip,
                                    target.env_slug,
                                    target.app_name,
                                    "ip_rules",
                                    SecOpsEventAction::Block,
                                    None,
                                    403,
                                    method.as_str(),
                                    path,
                                    &reason,
                                );
                                self.crowdsec.write_security_log(&cfg.crowdsec, &ev);
                                return Err(self.error_pages.render_error_response(
                                    StatusCode::FORBIDDEN,
                                    target.env_slug,
                                    target.app_name,
                                    "Forbidden",
                                    "Access denied by IP access policy.",
                                    &req_id,
                                    None,
                                    headers,
                                    Some(&path_and_query),
                                    is_head,
                                ));
                            }
                        }
                    }
                }
                PipelineStage::RateLimit => {
                    if resolved.is_always_allowed || ip_allowlisted {
                        continue;
                    }
                    if let Some(rl_rule) =
                        rules.effective_rate_limit(target.env_slug, target.app_name)
                    {
                        let scope_key = format!(
                            "{}:{}",
                            target.env_slug.unwrap_or("_global"),
                            target.app_name.unwrap_or("_all")
                        );
                        match self
                            .rate_limiter
                            .check(&scope_key, resolved.client_ip, path, rl_rule)
                        {
                            RateLimitDecision::Bypassed => {}
                            RateLimitDecision::Allowed {
                                limit,
                                remaining,
                                reset_seconds,
                            } => {
                                set_ratelimit_headers(
                                    &mut rate_limit_headers,
                                    limit,
                                    remaining,
                                    reset_seconds,
                                );
                            }
                            RateLimitDecision::Limited {
                                limit,
                                reset_seconds,
                                retry_after_seconds,
                                bucket,
                            } => {
                                let req_id = Uuid::new_v4().to_string();
                                let ev = events::emit_secops_telemetry(
                                    &self.event_ring,
                                    &self.obs,
                                    resolved.client_ip,
                                    target.env_slug,
                                    target.app_name,
                                    "rate_limit",
                                    SecOpsEventAction::Block,
                                    Some(&bucket),
                                    429,
                                    method.as_str(),
                                    path,
                                    "rate limit exceeded",
                                );
                                self.crowdsec.write_security_log(&cfg.crowdsec, &ev);
                                self.maybe_trigger_autoban(
                                    &cfg,
                                    resolved.client_ip,
                                    ViolationKind::RateLimit429,
                                    target.env_slug,
                                    target.app_name,
                                    method.as_str(),
                                    path,
                                )
                                .await;

                                let mut resp = self.error_pages.render_error_response(
                                    StatusCode::TOO_MANY_REQUESTS,
                                    target.env_slug,
                                    target.app_name,
                                    "Too Many Requests",
                                    "Rate limit exceeded. Please retry later.",
                                    &req_id,
                                    Some(retry_after_seconds),
                                    headers,
                                    Some(&path_and_query),
                                    is_head,
                                );
                                set_ratelimit_headers(resp.headers_mut(), limit, 0, reset_seconds);
                                return Err(resp);
                            }
                        }
                    }
                }
                PipelineStage::Maintenance => {
                    if target.maintenance_active
                        && !ip_in_string_cidrs(resolved.client_ip, target.maintenance_allowed_ips)
                    {
                        let req_id = Uuid::new_v4().to_string();
                        events::emit_secops_telemetry(
                            &self.event_ring,
                            &self.obs,
                            resolved.client_ip,
                            target.env_slug,
                            target.app_name,
                            "maintenance",
                            SecOpsEventAction::Block,
                            None,
                            503,
                            method.as_str(),
                            path,
                            "service in maintenance mode",
                        );
                        return Err(self.error_pages.render_maintenance_response(
                            target.maintenance_scope,
                            target.env_slug,
                            target.app_name,
                            target.maintenance_message,
                            target.maintenance_retry_after,
                            &req_id,
                            headers,
                            Some(&path_and_query),
                            is_head,
                        ));
                    }
                }
                PipelineStage::PathDeny => {
                    if resolved.is_always_allowed {
                        continue;
                    }
                    if let Some(path_rule_set) =
                        rules.effective_path_rules(target.env_slug, target.app_name)
                        && let pipeline::PathRuleDecision::Deny {
                            rule_id,
                            status,
                            reason,
                        } = pipeline::evaluate_path_rules(path_rule_set, method, path)
                    {
                        let req_id = Uuid::new_v4().to_string();
                        let http_status =
                            StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
                        let (title, msg) = if status == 404 {
                            ("Not Found", "The requested resource was not found.")
                        } else {
                            ("Forbidden", "Access to this path is denied.")
                        };
                        let ev = events::emit_secops_telemetry(
                            &self.event_ring,
                            &self.obs,
                            resolved.client_ip,
                            target.env_slug,
                            target.app_name,
                            "path_deny",
                            SecOpsEventAction::Block,
                            Some(&rule_id),
                            status,
                            method.as_str(),
                            path,
                            &reason,
                        );
                        self.crowdsec.write_security_log(&cfg.crowdsec, &ev);
                        self.maybe_trigger_autoban(
                            &cfg,
                            resolved.client_ip,
                            ViolationKind::Burst4xx,
                            target.env_slug,
                            target.app_name,
                            method.as_str(),
                            path,
                        )
                        .await;
                        return Err(self.error_pages.render_error_response(
                            http_status,
                            target.env_slug,
                            target.app_name,
                            title,
                            msg,
                            &req_id,
                            None,
                            headers,
                            Some(&path_and_query),
                            is_head,
                        ));
                    }
                }
                PipelineStage::HardeningWaf => {
                    if resolved.is_always_allowed {
                        continue;
                    }
                    if let Err(violation) = pipeline::evaluate_request_hardening(
                        &cfg,
                        hardening_cfg.as_ref(),
                        method,
                        path,
                        query,
                        headers,
                        body_sample,
                    ) {
                        let req_id = Uuid::new_v4().to_string();
                        let status = StatusCode::from_u16(violation.status)
                            .unwrap_or(StatusCode::BAD_REQUEST);
                        let ev = events::emit_secops_telemetry(
                            &self.event_ring,
                            &self.obs,
                            resolved.client_ip,
                            target.env_slug,
                            target.app_name,
                            "hardening",
                            SecOpsEventAction::Block,
                            None,
                            violation.status,
                            method.as_str(),
                            path,
                            &violation.reason,
                        );
                        self.crowdsec.write_security_log(&cfg.crowdsec, &ev);
                        return Err(self.error_pages.render_error_response(
                            status,
                            target.env_slug,
                            target.app_name,
                            violation.title,
                            &violation.reason,
                            &req_id,
                            None,
                            headers,
                            Some(&path_and_query),
                            is_head,
                        ));
                    }

                    let waf_policy = rules.effective_waf(target.env_slug, target.app_name);
                    let waf_mode = pipeline::effective_waf_mode(&cfg, waf_policy);
                    match waf::evaluate_waf(
                        waf_mode,
                        waf_policy,
                        path,
                        query,
                        headers,
                        body_sample,
                        inspect_limit,
                    ) {
                        WafDecision::Allow => {}
                        WafDecision::Detect(hit) => {
                            let ev = events::emit_secops_telemetry(
                                &self.event_ring,
                                &self.obs,
                                resolved.client_ip,
                                target.env_slug,
                                target.app_name,
                                "waf",
                                SecOpsEventAction::Detect,
                                Some(&hit.rule_id),
                                200,
                                method.as_str(),
                                path,
                                &hit.reason,
                            );
                            self.crowdsec.write_security_log(&cfg.crowdsec, &ev);
                        }
                        WafDecision::Block(hit) => {
                            let req_id = Uuid::new_v4().to_string();
                            let ev = events::emit_secops_telemetry(
                                &self.event_ring,
                                &self.obs,
                                resolved.client_ip,
                                target.env_slug,
                                target.app_name,
                                "waf",
                                SecOpsEventAction::Block,
                                Some(&hit.rule_id),
                                403,
                                method.as_str(),
                                path,
                                &hit.reason,
                            );
                            self.crowdsec.write_security_log(&cfg.crowdsec, &ev);
                            self.maybe_trigger_autoban(
                                &cfg,
                                resolved.client_ip,
                                ViolationKind::WafTrigger,
                                target.env_slug,
                                target.app_name,
                                method.as_str(),
                                path,
                            )
                            .await;
                            return Err(self.error_pages.render_error_response(
                                StatusCode::FORBIDDEN,
                                target.env_slug,
                                target.app_name,
                                "Forbidden",
                                "Request blocked by security policy.",
                                &req_id,
                                None,
                                headers,
                                Some(&path_and_query),
                                is_head,
                            ));
                        }
                    }
                }
            }
        }

        let mut combined_headers = headers_outcome.response_headers;
        for (k, v) in rate_limit_headers {
            if let Some(name) = k {
                combined_headers.insert(name, v);
            }
        }

        Ok(SecurityPassOutcome {
            response_headers: combined_headers,
            strip_upstream_headers: headers_outcome.strip_upstream_headers,
            waf_inspect_body_limit: inspect_limit,
            preflight_response: headers_outcome.preflight_response,
        })
    }

    /// Renders a launcher error response using hierarchical templates (`global -> env -> app`)
    /// and §4 content negotiation.
    #[allow(clippy::too_many_arguments)]
    pub async fn render_error_response(
        &self,
        status: StatusCode,
        env_slug: Option<&str>,
        app_name: Option<&str>,
        title: &str,
        message: &str,
        request_id: &str,
        retry_after: Option<u64>,
        headers: &HeaderMap,
    ) -> Response {
        self.error_pages.render_error_response(
            status,
            env_slug,
            app_name,
            title,
            message,
            request_id,
            retry_after,
            headers,
            None,
            false,
        )
    }

    /// Opt-in per-app upstream error page interception (`false` by default, HTML/browser-only by
    /// default so JSON/XML API bodies are preserved).
    pub async fn maybe_intercept_upstream_error(
        &self,
        env_slug: &str,
        app_name: &str,
        status: StatusCode,
        req_headers: &HeaderMap,
        resp_headers: &HeaderMap,
    ) -> Option<Response> {
        let rules = self.rules.read().await;
        let policy = rules.effective_error_intercept(Some(env_slug), Some(app_name))?;
        self.error_pages.maybe_intercept_upstream_error(
            policy,
            env_slug,
            app_name,
            status,
            req_headers,
            resp_headers,
        )
    }

    /// Checks whether `client_ip` is allowed by the optional Admin IP allowlist on the public
    /// listener.
    pub async fn check_admin_ip_allowed(&self, client_ip: IpAddr) -> bool {
        let cfg = self.global.read().await;
        totp::check_admin_ip_allowed(&cfg.admin_allow_cidrs, client_ip)
    }

    /// Validates `Origin` / `Sec-Fetch-Site` CSRF checks on cookie-authenticated mutating requests.
    pub fn check_csrf(method: &Method, headers: &HeaderMap, expected_host: Option<&str>) -> bool {
        totp::check_csrf(method, headers, expected_host)
    }

    /// Records an authentication / invalid relay token failure and triggers behavioral auto-ban if
    /// threshold is reached (unless IP is in Global Always-Allow bypass CIDRs).
    pub async fn record_auth_failure(&self, client_ip: IpAddr, path: &str) {
        let cfg = self.global.read().await.clone();
        if cfg
            .always_allow_cidrs
            .iter()
            .any(|net| net.contains(&client_ip))
        {
            return;
        }
        let ev = events::emit_secops_telemetry(
            &self.event_ring,
            &self.obs,
            client_ip,
            None,
            None,
            "admin_auth",
            SecOpsEventAction::Block,
            None,
            401,
            "POST",
            path,
            "authentication failure",
        );
        self.crowdsec.write_security_log(&cfg.crowdsec, &ev);
        self.maybe_trigger_autoban(
            &cfg,
            client_ip,
            ViolationKind::AuthFailure,
            None,
            None,
            "POST",
            path,
        )
        .await;
    }

    /// Returns a cloned snapshot of [`GlobalSecOpsConfig`].
    pub async fn global_config(&self) -> GlobalSecOpsConfig {
        self.global.read().await.clone()
    }

    /// Live-updates [`GlobalSecOpsConfig`] without restart and persists it to SQLite.
    pub async fn update_global_config(
        &self,
        mut cfg: GlobalSecOpsConfig,
    ) -> Result<(), SecurityError> {
        // Preserve previously persisted CrowdSec API key if caller omitted it during non-secret edits.
        if cfg.crowdsec.api_key.is_none() {
            let current = self.global.read().await;
            cfg.crowdsec.api_key = current.crowdsec.api_key.clone();
        }
        cfg.validate()?;

        let master_key = self.obs.master_key_snapshot();
        config::save_global_config(&self.store, &master_key, &cfg).await?;

        self.max_concurrent_connections_cached
            .store(cfg.max_concurrent_connections_per_ip, Ordering::Relaxed);
        self.max_in_flight_cached
            .store(cfg.max_in_flight_per_ip, Ordering::Relaxed);
        self.geoip.reload(cfg.geoip_mmdb_path.as_deref());

        let mut guard = self.global.write().await;
        if guard.crowdsec.lapi_url != cfg.crowdsec.lapi_url {
            self.crowdsec.reset_stream_cursor();
        }
        *guard = cfg;
        Ok(())
    }

    pub fn event_ring(&self) -> &Arc<SecurityEventRing> {
        &self.event_ring
    }

    pub fn blocklist(&self) -> &Arc<UnifiedBlocklist> {
        &self.blocklist
    }

    pub fn error_pages(&self) -> &Arc<ErrorPageStore> {
        &self.error_pages
    }

    pub fn geoip_status(&self) -> GeoIpStatus {
        self.geoip.status()
    }

    pub fn crowdsec_bouncer(&self) -> &Arc<CrowdSecBouncer> {
        &self.crowdsec
    }

    /// Polls CrowdSec LAPI `/v1/decisions/stream` once using active config.
    pub async fn sync_crowdsec_once(&self) -> Result<CrowdSecSyncReport, SecurityError> {
        let cfg = self.global.read().await.crowdsec.clone();
        self.crowdsec
            .poll_once(&cfg, &self.blocklist, Some(self.store.pool()))
            .await
    }

    /// Prunes expired bans from the Unified Blocklist DB.
    pub async fn prune_expired_bans(&self) -> Result<usize, SecurityError> {
        self.blocklist.prune_expired(Some(self.store.pool())).await
    }

    /// Upserts a multi-target security rule in SQLite and live-reloads the rule store.
    pub async fn upsert_rule(
        &self,
        rule: &SecurityRuleRecord,
    ) -> Result<SecurityRuleRecord, SecurityError> {
        pipeline::validate_rule(rule)?;
        let saved = config::upsert_security_rule(&self.store, rule).await?;
        self.reload_rules().await?;
        Ok(saved)
    }

    /// Deletes a multi-target security rule in SQLite and live-reloads the rule store.
    pub async fn delete_rule(&self, id: &str) -> Result<bool, SecurityError> {
        let deleted = config::delete_security_rule(&self.store, id).await?;
        if deleted {
            self.reload_rules().await?;
        }
        Ok(deleted)
    }

    /// Reloads all rules from `security_rules` and resets rate-limit buckets.
    pub async fn reload_rules(&self) -> Result<(), SecurityError> {
        let records = config::load_security_rules(&self.store).await?;
        let new_store = SecurityRuleStore::from_records(&records)?;
        let mut guard = self.rules.write().await;
        *guard = new_store;
        self.rate_limiter.clear();
        Ok(())
    }

    pub async fn list_rules(&self) -> Result<Vec<SecurityRuleRecord>, SecurityError> {
        config::load_security_rules(&self.store).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn maybe_trigger_autoban(
        &self,
        cfg: &GlobalSecOpsConfig,
        ip: IpAddr,
        kind: ViolationKind,
        env_slug: Option<&str>,
        app_name: Option<&str>,
        method: &str,
        path: &str,
    ) {
        if cfg.always_allow_cidrs.iter().any(|net| net.contains(&ip)) {
            return;
        }
        if let Some(trigger) = self.autoban.record_violation(ip, kind, &cfg.auto_ban) {
            let cidr = IpNet::from(trigger.ip);
            if self
                .blocklist
                .upsert_ban(
                    Some(self.store.pool()),
                    cidr,
                    BanSource::AutoBan,
                    &trigger.reason,
                    Some(trigger.ttl_seconds),
                )
                .await
                .is_ok()
            {
                let ev = events::emit_secops_telemetry(
                    &self.event_ring,
                    &self.obs,
                    ip,
                    env_slug,
                    app_name,
                    "auto_ban",
                    SecOpsEventAction::Ban,
                    None,
                    403,
                    method,
                    path,
                    &format!("{} (ttl={}s)", trigger.reason, trigger.ttl_seconds),
                );
                self.crowdsec.write_security_log(&cfg.crowdsec, &ev);
            }
        }
    }
}

fn try_acquire_counter(
    map: &Arc<DashMap<IpAddr, AtomicUsize>>,
    ip: IpAddr,
    limit: usize,
) -> Option<ConnectionPermit> {
    let entry = map.entry(ip).or_insert_with(|| AtomicUsize::new(0));
    loop {
        let current = entry.value().load(Ordering::Acquire);
        if limit > 0 && current >= limit {
            return None;
        }
        if entry
            .value()
            .compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Some(ConnectionPermit {
                ip,
                counters: Arc::clone(map),
            });
        }
    }
}

fn is_probe_or_acme_path(path: &str) -> bool {
    path == "/neosco-launcher/healthz"
        || path == "/neosco-launcher/readyz"
        || path.starts_with("/.well-known/acme-challenge/")
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn extract_client_ip_from_headers(
    peer_ip: IpAddr,
    headers: &HeaderMap,
    client_ip_header: &str,
    trusted_proxies: &[IpNet],
    preserve_chain: bool,
) -> (IpAddr, String) {
    let header_lower = client_ip_header.trim().to_ascii_lowercase();
    if header_lower == "x-forwarded-for" {
        let mut chain: Vec<IpAddr> = Vec::new();
        for val in headers.get_all("x-forwarded-for") {
            if let Ok(s) = val.to_str() {
                for part in s.split(',') {
                    if let Ok(ip) = IpAddr::from_str(part.trim()) {
                        chain.push(ip);
                    }
                }
            }
        }

        // Rightmost IP NOT in trusted_proxies prevents client-side XFF spoofing.
        let resolved = chain
            .iter()
            .rev()
            .find(|ip| !trusted_proxies.iter().any(|net| net.contains(*ip)))
            .copied()
            .unwrap_or(peer_ip);

        let forwarded_for = if preserve_chain && !chain.is_empty() {
            let mut parts: Vec<String> = chain.iter().map(ToString::to_string).collect();
            if chain.last() != Some(&peer_ip) {
                parts.push(peer_ip.to_string());
            }
            parts.join(", ")
        } else {
            resolved.to_string()
        };

        return (resolved, forwarded_for);
    }

    let resolved = headers
        .get(header_lower.as_str())
        .and_then(|v| v.to_str().ok())
        .and_then(|s| IpAddr::from_str(s.trim()).ok())
        .unwrap_or(peer_ip);

    (resolved, resolved.to_string())
}

fn ip_in_string_cidrs(ip: IpAddr, cidrs: &[String]) -> bool {
    for raw in cidrs {
        if let Ok(net) = config::parse_ip_or_cidr(raw)
            && net.contains(&ip)
        {
            return true;
        }
    }
    false
}

fn set_ratelimit_headers(headers: &mut HeaderMap, limit: u32, remaining: u32, reset_secs: u64) {
    if let Ok(name) = HeaderName::from_bytes(b"x-ratelimit-limit")
        && let Ok(val) = HeaderValue::from_str(&limit.to_string())
    {
        headers.insert(name, val);
    }
    if let Ok(name) = HeaderName::from_bytes(b"x-ratelimit-remaining")
        && let Ok(val) = HeaderValue::from_str(&remaining.to_string())
    {
        headers.insert(name, val);
    }
    if let Ok(name) = HeaderName::from_bytes(b"x-ratelimit-reset")
        && let Ok(val) = HeaderValue::from_str(&reset_secs.to_string())
    {
        headers.insert(name, val);
    }
}
