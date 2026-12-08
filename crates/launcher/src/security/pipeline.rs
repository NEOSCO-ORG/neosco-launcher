use std::net::IpAddr;

use axum::http::{HeaderMap, Method};
use globset::Glob;
use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};

use super::SecurityError;
use super::config::{
    GlobalSecOpsConfig, RuleTarget, SecurityRuleRecord, WafMode, resolve_narrowest_rule,
};
use super::error_pages::UpstreamErrorInterceptConfig;
use super::geoip::GeoIpRuleConfig;
use super::headers::HeadersAndCorsConfig;
use super::rate_limit::RateLimitRuleConfig;
use super::waf::WafRuleConfig;

pub const RULE_KIND_IP: &str = "ip_rules";
pub const RULE_KIND_GEOIP: &str = "geoip";
pub const RULE_KIND_RATE_LIMIT: &str = "rate_limit";
pub const RULE_KIND_PATH: &str = "path_rules";
pub const RULE_KIND_HARDENING: &str = "hardening";
pub const RULE_KIND_WAF: &str = "waf";
pub const RULE_KIND_HEADERS_CORS: &str = "headers_cors";
pub const RULE_KIND_ERROR_INTERCEPT: &str = "error_interception";

/// IP allow/deny rule list. Allowlist CIDRs override denylist CIDRs and bypass rate limits.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpRuleConfig {
    #[serde(default)]
    pub allow_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub deny_cidrs: Vec<IpNet>,
}

/// Action taken when a path rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathRuleAction {
    Allow,
    Deny403,
    Stealth404,
}

/// Pattern syntax for a public path rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PathMatchType {
    Prefix,
    Glob,
    Regex,
}

/// Public path allow/deny rule (for example blocking `/actuator/**`, `/.env`, `/.git/**`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathMatchRule {
    pub id: String,
    pub action: PathRuleAction,
    pub match_type: PathMatchType,
    pub pattern: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Ordered path rule collection for a target scope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathRuleSetConfig {
    #[serde(default)]
    pub rules: Vec<PathMatchRule>,
}

/// Per-scope request hardening overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardeningRuleConfig {
    #[serde(default = "default_allowed_methods")]
    pub allowed_methods: Vec<String>,
    #[serde(default = "default_true")]
    pub reject_path_traversal: bool,
    #[serde(default = "default_true")]
    pub reject_null_bytes: bool,
    #[serde(default)]
    pub max_body_bytes: Option<usize>,
    #[serde(default)]
    pub max_header_bytes: Option<usize>,
    #[serde(default)]
    pub max_url_bytes: Option<usize>,
    #[serde(default)]
    pub max_inspect_body_bytes: Option<usize>,
}

impl Default for HardeningRuleConfig {
    fn default() -> Self {
        Self {
            allowed_methods: default_allowed_methods(),
            reject_path_traversal: true,
            reject_null_bytes: true,
            max_body_bytes: None,
            max_header_bytes: None,
            max_url_bytes: None,
            max_inspect_body_bytes: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScopedEntry<T> {
    pub id: String,
    pub target: RuleTarget,
    pub override_inherited: bool,
    pub enabled: bool,
    pub config: T,
}

/// In-memory compiled snapshot of all multi-target SecOps rules.
#[derive(Debug, Default)]
pub struct SecurityRuleStore {
    pub ip_rules: Vec<ScopedEntry<IpRuleConfig>>,
    pub geoip_rules: Vec<ScopedEntry<GeoIpRuleConfig>>,
    pub rate_limits: Vec<ScopedEntry<RateLimitRuleConfig>>,
    pub path_rules: Vec<ScopedEntry<PathRuleSetConfig>>,
    pub hardening_rules: Vec<ScopedEntry<HardeningRuleConfig>>,
    pub waf_rules: Vec<ScopedEntry<WafRuleConfig>>,
    pub headers_cors: Vec<ScopedEntry<HeadersAndCorsConfig>>,
    pub error_interceptions: Vec<ScopedEntry<UpstreamErrorInterceptConfig>>,
}

/// Every rule kind understood by the SecOps pipeline.
pub const KNOWN_RULE_KINDS: &[&str] = &[
    RULE_KIND_IP,
    RULE_KIND_GEOIP,
    RULE_KIND_RATE_LIMIT,
    RULE_KIND_PATH,
    RULE_KIND_HARDENING,
    RULE_KIND_WAF,
    RULE_KIND_HEADERS_CORS,
    RULE_KIND_ERROR_INTERCEPT,
];

fn parse_rule_config<T: serde::de::DeserializeOwned>(
    kind: &str,
    config: &serde_json::Value,
) -> Result<T, SecurityError> {
    serde_json::from_value(config.clone()).map_err(|err| {
        SecurityError::InvalidConfig(format!("invalid '{kind}' rule configuration: {err}"))
    })
}

/// Validates a rule kind, its typed configuration, and its target before it is persisted.
///
/// Unknown kinds, malformed CIDRs, invalid regex/glob patterns, and empty targets are rejected
/// so a single bad rule can never be stored (and later break rule loading).
pub fn validate_rule(rule: &SecurityRuleRecord) -> Result<(), SecurityError> {
    match &rule.target {
        RuleTarget::Global => {}
        RuleTarget::Environments(envs) => {
            if envs.iter().all(|e| e.trim().is_empty()) {
                return Err(SecurityError::InvalidConfig(
                    "environment-scoped rules need at least one environment".to_owned(),
                ));
            }
        }
        RuleTarget::Apps(apps) => {
            if apps.is_empty()
                || apps
                    .iter()
                    .any(|a| a.env_slug.trim().is_empty() || a.app_name.trim().is_empty())
            {
                return Err(SecurityError::InvalidConfig(
                    "app-scoped rules need at least one 'environment/app' target".to_owned(),
                ));
            }
        }
    }
    let kind = rule.kind.as_str();
    let cfg = &rule.config;
    match kind {
        RULE_KIND_IP => {
            parse_rule_config::<IpRuleConfig>(kind, cfg)?;
        }
        RULE_KIND_GEOIP => {
            let g: GeoIpRuleConfig = parse_rule_config(kind, cfg)?;
            for code in g.allow_countries.iter().chain(g.deny_countries.iter()) {
                let c = code.trim();
                if c.len() != 2 || !c.chars().all(|ch| ch.is_ascii_alphabetic()) {
                    return Err(SecurityError::InvalidConfig(format!(
                        "invalid country code '{code}' (use ISO 3166-1 alpha-2, e.g. DE)"
                    )));
                }
            }
        }
        RULE_KIND_RATE_LIMIT => {
            let r: super::rate_limit::RateLimitRuleConfig = parse_rule_config(kind, cfg)?;
            if r.requests_per_window == 0 || r.window_seconds == 0 {
                return Err(SecurityError::InvalidConfig(
                    "rate limit needs requestsPerWindow > 0 and windowSeconds > 0".to_owned(),
                ));
            }
        }
        RULE_KIND_PATH => {
            let p: PathRuleSetConfig = parse_rule_config(kind, cfg)?;
            for r in &p.rules {
                let pattern = r.pattern.trim();
                if pattern.is_empty() {
                    return Err(SecurityError::InvalidConfig(format!(
                        "path rule '{}' has an empty pattern",
                        r.id
                    )));
                }
                match r.match_type {
                    PathMatchType::Prefix => {}
                    PathMatchType::Glob => {
                        Glob::new(pattern).map_err(|e| {
                            SecurityError::InvalidConfig(format!(
                                "path rule '{}' has an invalid glob: {e}",
                                r.id
                            ))
                        })?;
                    }
                    PathMatchType::Regex => {
                        Regex::new(pattern).map_err(|e| {
                            SecurityError::InvalidConfig(format!(
                                "path rule '{}' has an invalid regex: {e}",
                                r.id
                            ))
                        })?;
                    }
                }
            }
        }
        RULE_KIND_HARDENING => {
            parse_rule_config::<HardeningRuleConfig>(kind, cfg)?;
        }
        RULE_KIND_WAF => {
            let w: WafRuleConfig = parse_rule_config(kind, cfg)?;
            for c in &w.custom_rules {
                Regex::new(&c.pattern).map_err(|e| {
                    SecurityError::InvalidConfig(format!(
                        "custom WAF rule '{}' has an invalid regex: {e}",
                        c.id
                    ))
                })?;
            }
        }
        RULE_KIND_HEADERS_CORS => {
            parse_rule_config::<HeadersAndCorsConfig>(kind, cfg)?;
        }
        RULE_KIND_ERROR_INTERCEPT => {
            parse_rule_config::<UpstreamErrorInterceptConfig>(kind, cfg)?;
        }
        other => {
            return Err(SecurityError::InvalidConfig(format!(
                "unknown rule kind '{other}' (expected one of: {})",
                KNOWN_RULE_KINDS.join(", ")
            )));
        }
    }
    Ok(())
}

fn push_entry<T: serde::de::DeserializeOwned>(
    list: &mut Vec<ScopedEntry<T>>,
    rec: &SecurityRuleRecord,
) -> Result<(), SecurityError> {
    let config: T = parse_rule_config(&rec.kind, &rec.config)?;
    list.push(ScopedEntry {
        id: rec.id.clone(),
        target: rec.target.clone(),
        override_inherited: rec.override_inherited,
        enabled: rec.enabled,
        config,
    });
    Ok(())
}

impl SecurityRuleStore {
    /// Compiles persisted rule records into the in-memory rule store.
    ///
    /// Invalid or unknown records are skipped (and logged) instead of failing the whole load, so a
    /// single bad row can never prevent the launcher from starting.
    pub fn from_records(records: &[SecurityRuleRecord]) -> Result<Self, SecurityError> {
        let mut store = Self::default();
        for rec in records {
            let res = match rec.kind.as_str() {
                RULE_KIND_IP => push_entry(&mut store.ip_rules, rec),
                RULE_KIND_GEOIP => push_entry(&mut store.geoip_rules, rec),
                RULE_KIND_RATE_LIMIT => push_entry(&mut store.rate_limits, rec),
                RULE_KIND_PATH => push_entry(&mut store.path_rules, rec),
                RULE_KIND_HARDENING => push_entry(&mut store.hardening_rules, rec),
                RULE_KIND_WAF => push_entry(&mut store.waf_rules, rec),
                RULE_KIND_HEADERS_CORS => push_entry(&mut store.headers_cors, rec),
                RULE_KIND_ERROR_INTERCEPT => push_entry(&mut store.error_interceptions, rec),
                other => Err(SecurityError::InvalidConfig(format!(
                    "unknown rule kind '{other}'"
                ))),
            };
            if let Err(err) = res {
                tracing::warn!(
                    rule_id = %rec.id,
                    kind = %rec.kind,
                    error = %err,
                    "skipping invalid security rule"
                );
            }
        }
        Ok(store)
    }

    pub fn effective_ip_rule(
        &self,
        env_slug: Option<&str>,
        app_name: Option<&str>,
    ) -> Option<&IpRuleConfig> {
        resolve_scoped(&self.ip_rules, env_slug, app_name)
    }

    pub fn effective_geoip_rule(
        &self,
        env_slug: Option<&str>,
        app_name: Option<&str>,
    ) -> Option<&GeoIpRuleConfig> {
        resolve_scoped(&self.geoip_rules, env_slug, app_name)
    }

    pub fn effective_rate_limit(
        &self,
        env_slug: Option<&str>,
        app_name: Option<&str>,
    ) -> Option<&RateLimitRuleConfig> {
        resolve_scoped(&self.rate_limits, env_slug, app_name)
    }

    pub fn effective_path_rules(
        &self,
        env_slug: Option<&str>,
        app_name: Option<&str>,
    ) -> Option<&PathRuleSetConfig> {
        resolve_scoped(&self.path_rules, env_slug, app_name)
    }

    pub fn effective_hardening(
        &self,
        env_slug: Option<&str>,
        app_name: Option<&str>,
    ) -> Option<&HardeningRuleConfig> {
        resolve_scoped(&self.hardening_rules, env_slug, app_name)
    }

    pub fn effective_waf(
        &self,
        env_slug: Option<&str>,
        app_name: Option<&str>,
    ) -> Option<&WafRuleConfig> {
        resolve_scoped(&self.waf_rules, env_slug, app_name)
    }

    pub fn effective_headers_cors(
        &self,
        env_slug: Option<&str>,
        app_name: Option<&str>,
    ) -> Option<&HeadersAndCorsConfig> {
        resolve_scoped(&self.headers_cors, env_slug, app_name)
    }

    pub fn effective_error_intercept(
        &self,
        env_slug: Option<&str>,
        app_name: Option<&str>,
    ) -> Option<&UpstreamErrorInterceptConfig> {
        resolve_scoped(&self.error_interceptions, env_slug, app_name)
    }
}

fn resolve_scoped<'a, T>(
    entries: &'a [ScopedEntry<T>],
    env_slug: Option<&str>,
    app_name: Option<&str>,
) -> Option<&'a T> {
    resolve_narrowest_rule(
        entries
            .iter()
            .map(|e| (&e.target, e.override_inherited, e.enabled, &e.config)),
        env_slug,
        app_name,
    )
}

pub enum IpRuleDecision {
    Allow { allowlisted: bool },
    Deny(String),
}

pub fn evaluate_ip_rules(rule: &IpRuleConfig, client_ip: IpAddr) -> IpRuleDecision {
    if rule.allow_cidrs.iter().any(|net| net.contains(&client_ip)) {
        return IpRuleDecision::Allow { allowlisted: true };
    }
    if rule.deny_cidrs.iter().any(|net| net.contains(&client_ip)) {
        return IpRuleDecision::Deny(format!("client IP {client_ip} matched denylist CIDR"));
    }
    IpRuleDecision::Allow { allowlisted: false }
}

pub enum PathRuleDecision {
    Allow,
    Deny {
        rule_id: String,
        status: u16,
        reason: String,
    },
}

pub fn evaluate_path_rules(
    rule_set: &PathRuleSetConfig,
    method: &Method,
    path: &str,
) -> PathRuleDecision {
    for rule in &rule_set.rules {
        if !rule.enabled {
            continue;
        }
        if !rule.methods.is_empty()
            && !rule
                .methods
                .iter()
                .any(|m| m.trim().eq_ignore_ascii_case(method.as_str()))
        {
            continue;
        }
        if !path_matches_rule(rule, path) {
            continue;
        }
        return match rule.action {
            PathRuleAction::Allow => PathRuleDecision::Allow,
            PathRuleAction::Deny403 => PathRuleDecision::Deny {
                rule_id: rule.id.clone(),
                status: 403,
                reason: format!("path denied by rule '{}'", rule.id),
            },
            PathRuleAction::Stealth404 => PathRuleDecision::Deny {
                rule_id: rule.id.clone(),
                status: 404,
                reason: format!("path stealth-denied by rule '{}'", rule.id),
            },
        };
    }
    PathRuleDecision::Allow
}

fn path_matches_rule(rule: &PathMatchRule, path: &str) -> bool {
    let pattern = rule.pattern.trim();
    if pattern.is_empty() {
        return false;
    }
    match rule.match_type {
        PathMatchType::Prefix => path.starts_with(pattern),
        PathMatchType::Glob => Glob::new(pattern)
            .map(|g| g.compile_matcher().is_match(path))
            .unwrap_or(false),
        PathMatchType::Regex => Regex::new(pattern)
            .map(|re| re.is_match(path))
            .unwrap_or(false),
    }
}

pub struct HardeningViolation {
    pub status: u16,
    pub title: &'static str,
    pub reason: String,
}

/// Runs L7 request hardening checks (sizes, HTTP method allowlist, null bytes, malformed UTF-8,
/// and path traversal).
pub fn evaluate_request_hardening(
    global: &GlobalSecOpsConfig,
    override_cfg: Option<&HardeningRuleConfig>,
    method: &Method,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
    body_sample: Option<&[u8]>,
) -> Result<(), HardeningViolation> {
    let max_url_bytes = override_cfg
        .and_then(|c| c.max_url_bytes)
        .unwrap_or(global.max_url_bytes);
    let max_header_bytes = override_cfg
        .and_then(|c| c.max_header_bytes)
        .unwrap_or(global.max_header_bytes);
    let max_body_bytes = override_cfg
        .and_then(|c| c.max_body_bytes)
        .unwrap_or(global.max_body_bytes);

    let url_len = path.len() + query.map(|q| q.len() + 1).unwrap_or(0);
    if max_url_bytes > 0 && url_len > max_url_bytes {
        return Err(HardeningViolation {
            status: 414,
            title: "URI Too Long",
            reason: format!("request URL length {url_len} exceeds limit {max_url_bytes}"),
        });
    }

    let mut total_header_bytes = 0usize;
    for (name, val) in headers {
        total_header_bytes = total_header_bytes
            .saturating_add(name.as_str().len())
            .saturating_add(val.as_bytes().len());
        let Ok(val_str) = val.to_str() else {
            return Err(HardeningViolation {
                status: 400,
                title: "Bad Request",
                reason: format!("malformed non-UTF-8 value in header '{}'", name.as_str()),
            });
        };
        if val_str.contains('\0') {
            return Err(HardeningViolation {
                status: 400,
                title: "Bad Request",
                reason: format!("null byte in header '{}'", name.as_str()),
            });
        }
    }
    if max_header_bytes > 0 && total_header_bytes > max_header_bytes {
        return Err(HardeningViolation {
            status: 431,
            title: "Request Header Fields Too Large",
            reason: format!(
                "total header size {total_header_bytes} exceeds limit {max_header_bytes}"
            ),
        });
    }

    if max_body_bytes > 0 {
        if let Some(cl) = headers
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
            && cl > max_body_bytes
        {
            return Err(HardeningViolation {
                status: 413,
                title: "Payload Too Large",
                reason: format!("Content-Length {cl} exceeds limit {max_body_bytes}"),
            });
        }
        if let Some(sample) = body_sample
            && sample.len() > max_body_bytes
        {
            return Err(HardeningViolation {
                status: 413,
                title: "Payload Too Large",
                reason: format!(
                    "request body {} exceeds limit {max_body_bytes}",
                    sample.len()
                ),
            });
        }
    }

    let allowed_methods = override_cfg
        .map(|c| c.allowed_methods.as_slice())
        .unwrap_or(&[]);
    if !allowed_methods.is_empty()
        && !allowed_methods
            .iter()
            .any(|m| m.trim().eq_ignore_ascii_case(method.as_str()))
    {
        return Err(HardeningViolation {
            status: 405,
            title: "Method Not Allowed",
            reason: format!("HTTP method {} is not allowed", method.as_str()),
        });
    }

    let reject_nulls = override_cfg.is_none_or(|c| c.reject_null_bytes);
    if reject_nulls
        && (path.contains('\0')
            || path.to_ascii_lowercase().contains("%00")
            || query.is_some_and(|q| q.contains('\0') || q.to_ascii_lowercase().contains("%00")))
    {
        return Err(HardeningViolation {
            status: 400,
            title: "Bad Request",
            reason: "null byte rejected in request target".to_owned(),
        });
    }

    let reject_traversal = override_cfg.is_none_or(|c| c.reject_path_traversal);
    if reject_traversal && contains_path_traversal(path) {
        return Err(HardeningViolation {
            status: 400,
            title: "Bad Request",
            reason: "path traversal sequence rejected".to_owned(),
        });
    }

    Ok(())
}

fn contains_path_traversal(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e%2e") || lower.contains("..\\") {
        return true;
    }
    path.split('/').any(|seg| seg == "..")
}

pub fn effective_waf_mode(global: &GlobalSecOpsConfig, policy: Option<&WafRuleConfig>) -> WafMode {
    policy.and_then(|p| p.mode).unwrap_or(global.waf_mode)
}

fn default_true() -> bool {
    true
}

fn default_allowed_methods() -> Vec<String> {
    vec![
        "GET".to_owned(),
        "HEAD".to_owned(),
        "POST".to_owned(),
        "PUT".to_owned(),
        "PATCH".to_owned(),
        "DELETE".to_owned(),
        "OPTIONS".to_owned(),
    ]
}
