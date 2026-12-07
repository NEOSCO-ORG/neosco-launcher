use std::collections::HashSet;
use std::env;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;

use crate::crypto::{MasterKey, open_str, seal_str};
use crate::observability::otel::TraceContextTrust;
use crate::state::{StateStore, now_utc_rfc3339};

use super::SecurityError;

pub const SECOPS_GLOBAL_CONFIG_KEY: &str = "secopsGlobalConfig";
pub const CROWDSEC_API_KEY_ENCRYPTED_SETTING: &str = "secopsCrowdsecApiKeyEncrypted";

pub const DEFAULT_CLIENT_IP_HEADER: &str = "X-Forwarded-For";
pub const DEFAULT_MAX_INSPECT_BODY_BYTES: usize = 128 * 1024;
pub const DEFAULT_MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
pub const DEFAULT_MAX_HEADER_BYTES: usize = 32 * 1024;
pub const DEFAULT_MAX_URL_BYTES: usize = 8 * 1024;
pub const DEFAULT_SLOW_HEADER_TIMEOUT_SECS: u64 = 15;
pub const DEFAULT_SLOW_BODY_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS_PER_IP: usize = 256;
pub const DEFAULT_MAX_IN_FLIGHT_PER_IP: usize = 128;

/// Ordered pipeline stage identifiers executed after fixed safety guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineStage {
    GeoIp,
    IpRules,
    RateLimit,
    Maintenance,
    PathDeny,
    HardeningWaf,
}

impl PipelineStage {
    pub fn default_order() -> Vec<Self> {
        vec![
            Self::GeoIp,
            Self::IpRules,
            Self::RateLimit,
            Self::Maintenance,
            Self::PathDeny,
            Self::HardeningWaf,
        ]
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::GeoIp => "geoip",
            Self::IpRules => "ip_rules",
            Self::RateLimit => "rate_limit",
            Self::Maintenance => "maintenance",
            Self::PathDeny => "path_deny",
            Self::HardeningWaf => "hardening_waf",
        }
    }
}

/// Operating mode of the built-in pure-Rust WAF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum WafMode {
    Off,
    Detect,
    #[default]
    Block,
}

/// Behavioral auto-ban sliding-window thresholds and escalating ban TTLs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoBanPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_autoban_window_secs")]
    pub window_seconds: u64,
    #[serde(default = "default_auth_failure_threshold")]
    pub auth_failures_threshold: u32,
    #[serde(default = "default_waf_trigger_threshold")]
    pub waf_triggers_threshold: u32,
    #[serde(default = "default_burst_4xx_threshold")]
    pub burst_4xx_threshold: u32,
    #[serde(default = "default_rate_limit_429_threshold")]
    pub rate_limit_429_threshold: u32,
    #[serde(default = "default_escalation_ttls")]
    pub escalation_ttls_seconds: Vec<u64>,
}

impl Default for AutoBanPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            window_seconds: default_autoban_window_secs(),
            auth_failures_threshold: default_auth_failure_threshold(),
            waf_triggers_threshold: default_waf_trigger_threshold(),
            burst_4xx_threshold: default_burst_4xx_threshold(),
            rate_limit_429_threshold: default_rate_limit_429_threshold(),
            escalation_ttls_seconds: default_escalation_ttls(),
        }
    }
}

/// CrowdSec LAPI bouncer and structured JSON security log configuration.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrowdSecConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub lapi_url: String,
    /// Write-only LAPI key; encrypted at rest and never serialized in public responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    #[serde(default = "default_crowdsec_poll_secs")]
    pub poll_interval_seconds: u64,
    #[serde(default)]
    pub log_enabled: bool,
    #[serde(default)]
    pub log_path: Option<String>,
    #[serde(default = "default_crowdsec_log_max_bytes")]
    pub log_max_bytes: u64,
}

impl Default for CrowdSecConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            lapi_url: String::new(),
            api_key: None,
            poll_interval_seconds: default_crowdsec_poll_secs(),
            log_enabled: false,
            log_path: None,
            log_max_bytes: default_crowdsec_log_max_bytes(),
        }
    }
}

impl fmt::Debug for CrowdSecConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrowdSecConfig")
            .field("enabled", &self.enabled)
            .field("lapi_url", &self.lapi_url)
            .field(
                "api_key_set",
                &self.api_key.as_ref().is_some_and(|k| !k.is_empty()),
            )
            .field("poll_interval_seconds", &self.poll_interval_seconds)
            .field("log_enabled", &self.log_enabled)
            .field("log_path", &self.log_path)
            .field("log_max_bytes", &self.log_max_bytes)
            .finish()
    }
}

/// API-safe view of [`CrowdSecConfig`] omitting the secret LAPI key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrowdSecPublicConfig {
    pub enabled: bool,
    pub lapi_url: String,
    pub api_key_set: bool,
    pub poll_interval_seconds: u64,
    pub log_enabled: bool,
    pub log_path: Option<String>,
    pub log_max_bytes: u64,
}

impl CrowdSecConfig {
    pub fn to_public(&self) -> CrowdSecPublicConfig {
        CrowdSecPublicConfig {
            enabled: self.enabled,
            lapi_url: self.lapi_url.clone(),
            api_key_set: self
                .api_key
                .as_ref()
                .is_some_and(|key| !key.trim().is_empty()),
            poll_interval_seconds: self.poll_interval_seconds,
            log_enabled: self.log_enabled,
            log_path: self.log_path.clone(),
            log_max_bytes: self.log_max_bytes,
        }
    }
}

/// Global SecOps configuration persisted in SQLite `settings` and live-reloadable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalSecOpsConfig {
    #[serde(default)]
    pub trusted_proxies: Vec<IpNet>,
    #[serde(default)]
    pub require_trusted_proxy: bool,
    #[serde(default = "default_client_ip_header")]
    pub client_ip_header: String,
    #[serde(default)]
    pub preserve_forwarded_for_chain: bool,
    #[serde(default)]
    pub trace_context_trust: TraceContextTrust,
    #[serde(default)]
    pub always_allow_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub admin_allow_cidrs: Vec<IpNet>,
    #[serde(default = "PipelineStage::default_order")]
    pub stage_order: Vec<PipelineStage>,
    #[serde(default = "default_max_concurrent_connections_per_ip")]
    pub max_concurrent_connections_per_ip: usize,
    #[serde(default = "default_max_in_flight_per_ip")]
    pub max_in_flight_per_ip: usize,
    #[serde(default = "default_slow_header_timeout_secs")]
    pub slow_header_timeout_secs: u64,
    #[serde(default = "default_slow_body_timeout_secs")]
    pub slow_body_timeout_secs: u64,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default = "default_max_header_bytes")]
    pub max_header_bytes: usize,
    #[serde(default = "default_max_url_bytes")]
    pub max_url_bytes: usize,
    #[serde(default = "default_max_inspect_body_bytes")]
    pub max_inspect_body_bytes: usize,
    #[serde(default)]
    pub waf_mode: WafMode,
    #[serde(default)]
    pub auto_ban: AutoBanPolicy,
    #[serde(default)]
    pub crowdsec: CrowdSecConfig,
    #[serde(default)]
    pub geoip_mmdb_path: Option<String>,
}

impl Default for GlobalSecOpsConfig {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            require_trusted_proxy: false,
            client_ip_header: default_client_ip_header(),
            preserve_forwarded_for_chain: false,
            trace_context_trust: TraceContextTrust::TrustedOnly,
            always_allow_cidrs: Vec::new(),
            admin_allow_cidrs: Vec::new(),
            stage_order: PipelineStage::default_order(),
            max_concurrent_connections_per_ip: default_max_concurrent_connections_per_ip(),
            max_in_flight_per_ip: default_max_in_flight_per_ip(),
            slow_header_timeout_secs: default_slow_header_timeout_secs(),
            slow_body_timeout_secs: default_slow_body_timeout_secs(),
            max_body_bytes: default_max_body_bytes(),
            max_header_bytes: default_max_header_bytes(),
            max_url_bytes: default_max_url_bytes(),
            max_inspect_body_bytes: default_max_inspect_body_bytes(),
            waf_mode: WafMode::Block,
            auto_ban: AutoBanPolicy::default(),
            crowdsec: CrowdSecConfig::default(),
            geoip_mmdb_path: None,
        }
    }
}

impl GlobalSecOpsConfig {
    /// Validates invariants on stage ordering, timeouts, sizes, and CrowdSec URL.
    pub fn validate(&self) -> Result<(), SecurityError> {
        if self.client_ip_header.trim().is_empty() {
            return Err(SecurityError::InvalidConfig(
                "clientIpHeader must not be empty".to_owned(),
            ));
        }

        // Stage order must contain unique valid stages (every stage at most once).
        let mut seen = HashSet::new();
        for stage in &self.stage_order {
            if !seen.insert(*stage) {
                return Err(SecurityError::InvalidConfig(format!(
                    "duplicate pipeline stage '{}'",
                    stage.as_str()
                )));
            }
        }

        if self.max_url_bytes == 0 || self.max_header_bytes == 0 {
            return Err(SecurityError::InvalidConfig(
                "maxUrlBytes and maxHeaderBytes must be greater than zero".to_owned(),
            ));
        }

        if self.crowdsec.enabled {
            let trimmed = self.crowdsec.lapi_url.trim();
            if trimmed.is_empty() {
                return Err(SecurityError::InvalidConfig(
                    "crowdsec.lapiUrl must be set when CrowdSec bouncer is enabled".to_owned(),
                ));
            }
            let parsed = url::Url::parse(trimmed).map_err(|err| {
                SecurityError::InvalidConfig(format!("invalid CrowdSec LAPI URL: {err}"))
            })?;
            if parsed.scheme() != "http" && parsed.scheme() != "https" {
                return Err(SecurityError::InvalidConfig(
                    "crowdsec.lapiUrl must use http or https".to_owned(),
                ));
            }
            if self.crowdsec.poll_interval_seconds == 0 {
                return Err(SecurityError::InvalidConfig(
                    "crowdsec.pollIntervalSeconds must be >= 1".to_owned(),
                ));
            }
        }

        if self.auto_ban.enabled && self.auto_ban.window_seconds == 0 {
            return Err(SecurityError::InvalidConfig(
                "autoBan.windowSeconds must be >= 1".to_owned(),
            ));
        }

        Ok(())
    }

    /// Returns a copy with secret fields stripped for persistence in plain JSON settings.
    fn without_secrets(&self) -> Self {
        let mut copy = self.clone();
        copy.crowdsec.api_key = None;
        copy
    }
}

/// Target scope for reusable SecOps rules.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppTarget {
    pub env_slug: String,
    pub app_name: String,
}

/// Target scope of a reusable SecOps rule (`Global`, `Environments`, or `Apps`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", content = "targets", rename_all = "lowercase")]
pub enum RuleTarget {
    Global,
    Environments(Vec<String>),
    Apps(Vec<AppTarget>),
}

impl RuleTarget {
    pub fn db_scope_str(&self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Environments(_) => "environments",
            Self::Apps(_) => "apps",
        }
    }

    pub fn target_json_value(&self) -> Value {
        match self {
            Self::Global => Value::Array(Vec::new()),
            Self::Environments(envs) => serde_json::to_value(envs).unwrap_or(Value::Array(vec![])),
            Self::Apps(apps) => serde_json::to_value(apps).unwrap_or(Value::Array(vec![])),
        }
    }

    pub fn from_db(scope: &str, target_json: &str) -> Result<Self, SecurityError> {
        match scope {
            "global" => Ok(Self::Global),
            "environments" => {
                let envs: Vec<String> = serde_json::from_str(target_json)?;
                Ok(Self::Environments(envs))
            }
            "apps" => {
                let apps: Vec<AppTarget> = serde_json::from_str(target_json)?;
                Ok(Self::Apps(apps))
            }
            other => Err(SecurityError::InvalidConfig(format!(
                "unsupported security_rules target_scope '{other}'"
            ))),
        }
    }

    pub fn matches_app(&self, env_slug: Option<&str>, app_name: Option<&str>) -> bool {
        match self {
            Self::Global => true,
            Self::Environments(envs) => env_slug.is_some_and(|e| envs.iter().any(|x| x == e)),
            Self::Apps(apps) => {
                if let (Some(e), Some(a)) = (env_slug, app_name) {
                    apps.iter().any(|t| t.env_slug == e && t.app_name == a)
                } else {
                    false
                }
            }
        }
    }
}

/// Persisted security rule record backed by the `security_rules` SQLite table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityRuleRecord {
    pub id: String,
    pub kind: String,
    pub target: RuleTarget,
    #[serde(default)]
    pub override_inherited: bool,
    pub config: Value,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

/// Resolves narrowest-scope-wins (`App > Environment > Global`) behind explicit
/// `override_inherited` toggles on Environment and App targets.
pub fn resolve_narrowest_rule<'a, T>(
    rules: impl IntoIterator<Item = (&'a RuleTarget, bool, bool, &'a T)>,
    env_slug: Option<&str>,
    app_name: Option<&str>,
) -> Option<&'a T> {
    let mut global_match: Option<&'a T> = None;
    let mut env_match: Option<&'a T> = None;
    let mut app_match: Option<&'a T> = None;

    for (target, override_inherited, enabled, payload) in rules {
        if !enabled {
            continue;
        }
        match target {
            RuleTarget::Apps(_) => {
                if override_inherited && target.matches_app(env_slug, app_name) {
                    app_match = Some(payload);
                }
            }
            RuleTarget::Environments(_) => {
                if override_inherited && target.matches_app(env_slug, app_name) {
                    env_match = Some(payload);
                }
            }
            RuleTarget::Global => {
                global_match = Some(payload);
            }
        }
    }

    app_match.or(env_match).or(global_match)
}

/// Parses comma-separated CIDRs or single IP addresses into `Vec<IpNet>`.
pub fn parse_cidr_list(raw: &str) -> Result<Vec<IpNet>, SecurityError> {
    let mut out = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(parse_ip_or_cidr(trimmed)?);
    }
    Ok(out)
}

/// Parses either a CIDR (`10.0.0.0/8`) or a single IP (`10.0.0.1` -> `/32` or `/128`).
pub fn parse_ip_or_cidr(raw: &str) -> Result<IpNet, SecurityError> {
    let trimmed = raw.trim();
    if let Ok(net) = IpNet::from_str(trimmed) {
        return Ok(net);
    }
    if let Ok(ip) = IpAddr::from_str(trimmed) {
        return Ok(IpNet::from(ip));
    }
    Err(SecurityError::InvalidConfig(format!(
        "invalid IP or CIDR '{trimmed}'"
    )))
}

/// Seeds SecOps defaults from `NEOSCO_*` env vars once (never overwriting `source = 'user'`),
/// then loads the authoritative [`GlobalSecOpsConfig`] from SQLite.
pub async fn seed_and_load_global_config(
    store: &StateStore,
    master_key: &MasterKey,
) -> Result<GlobalSecOpsConfig, SecurityError> {
    let mut seeded = GlobalSecOpsConfig::default();
    let mut has_env_override = false;

    if let Ok(raw) = env::var("NEOSCO_TRUSTED_PROXIES") {
        seeded.trusted_proxies = parse_cidr_list(&raw)?;
        has_env_override = true;
    }
    if let Ok(raw) = env::var("NEOSCO_REQUIRE_TRUSTED_PROXY")
        && let Ok(v) = raw.trim().parse::<bool>()
    {
        seeded.require_trusted_proxy = v;
        has_env_override = true;
    }
    if let Ok(raw) = env::var("NEOSCO_CLIENT_IP_HEADER")
        && !raw.trim().is_empty()
    {
        seeded.client_ip_header = raw.trim().to_owned();
        has_env_override = true;
    }
    if let Ok(raw) = env::var("NEOSCO_TRACE_CONTEXT_TRUST")
        && let Ok(trust) = TraceContextTrust::parse(&raw)
    {
        seeded.trace_context_trust = trust;
        has_env_override = true;
    }
    if let Ok(raw) = env::var("NEOSCO_ALWAYS_ALLOW_CIDRS") {
        seeded.always_allow_cidrs = parse_cidr_list(&raw)?;
        has_env_override = true;
    }
    if let Ok(raw) = env::var("NEOSCO_ADMIN_ALLOW_CIDRS") {
        seeded.admin_allow_cidrs = parse_cidr_list(&raw)?;
        has_env_override = true;
    }
    if let Ok(raw) = env::var("NEOSCO_GEOIP_MMDB_PATH")
        && !raw.trim().is_empty()
    {
        seeded.geoip_mmdb_path = Some(raw.trim().to_owned());
        has_env_override = true;
    }
    if let Ok(raw) = env::var("NEOSCO_WAF_MODE") {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => {
                seeded.waf_mode = WafMode::Off;
                has_env_override = true;
            }
            "detect" => {
                seeded.waf_mode = WafMode::Detect;
                has_env_override = true;
            }
            "block" => {
                seeded.waf_mode = WafMode::Block;
                has_env_override = true;
            }
            _ => {}
        }
    }

    if has_env_override {
        let json_val = serde_json::to_value(seeded.without_secrets())?;
        store
            .seed_setting_from_env(SECOPS_GLOBAL_CONFIG_KEY, json_val)
            .await?;
    }

    let mut cfg = match store.get_setting(SECOPS_GLOBAL_CONFIG_KEY).await? {
        Some(record) => serde_json::from_value::<GlobalSecOpsConfig>(record.value)?,
        None => seeded,
    };

    // Hydrate standalone legacy settings if set and global config has them empty.
    if cfg.trusted_proxies.is_empty()
        && let Some(rec) = store.get_setting("trustedProxies").await?
        && let Some(arr) = rec.value.as_array()
    {
        let mut parsed = Vec::new();
        for item in arr {
            if let Some(s) = item.as_str()
                && let Ok(net) = parse_ip_or_cidr(s)
            {
                parsed.push(net);
            }
        }
        cfg.trusted_proxies = parsed;
    }
    if !cfg.require_trusted_proxy
        && let Some(rec) = store.get_setting("requireTrustedProxy").await?
        && let Some(v) = rec.value.as_bool()
    {
        cfg.require_trusted_proxy = v;
    }

    // Decrypt CrowdSec API key if persisted.
    if let Some(rec) = store
        .get_setting(CROWDSEC_API_KEY_ENCRYPTED_SETTING)
        .await?
        && let Some(sealed) = rec.value.as_str()
        && !sealed.is_empty()
    {
        cfg.crowdsec.api_key = Some(open_str(master_key, sealed)?);
    }

    Ok(cfg)
}

/// Persists [`GlobalSecOpsConfig`] as an authoritative `source = 'user'` setting and seals any
/// CrowdSec LAPI key with AES-256-GCM at rest.
pub async fn save_global_config(
    store: &StateStore,
    master_key: &MasterKey,
    cfg: &GlobalSecOpsConfig,
) -> Result<(), SecurityError> {
    cfg.validate()?;
    let json_val = serde_json::to_value(cfg.without_secrets())?;
    store
        .set_user_setting(SECOPS_GLOBAL_CONFIG_KEY, json_val)
        .await?;

    if let Some(api_key) = cfg
        .crowdsec
        .api_key
        .as_ref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let sealed = seal_str(master_key, api_key)?;
        store
            .set_user_setting(CROWDSEC_API_KEY_ENCRYPTED_SETTING, Value::String(sealed))
            .await?;
    }

    Ok(())
}

/// Loads all rows from `security_rules` ordered deterministically by `created_at, id`.
pub async fn load_security_rules(
    store: &StateStore,
) -> Result<Vec<SecurityRuleRecord>, SecurityError> {
    let rows = sqlx::query(
        "SELECT id, kind, target_scope, target_json, config_json, enabled, created_at, updated_at \
         FROM security_rules ORDER BY created_at ASC, id ASC",
    )
    .fetch_all(store.pool())
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let scope: String = row.try_get("target_scope")?;
        let target_json: String = row.try_get("target_json")?;
        let config_json: String = row.try_get("config_json")?;
        let enabled: i64 = row.try_get("enabled")?;
        let mut config: Value = serde_json::from_str(&config_json)?;
        let override_inherited = config
            .get("overrideInherited")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if let Some(obj) = config.as_object_mut() {
            obj.remove("overrideInherited");
        }

        out.push(SecurityRuleRecord {
            id: row.try_get("id")?,
            kind: row.try_get("kind")?,
            target: RuleTarget::from_db(&scope, &target_json)?,
            override_inherited,
            config,
            enabled: enabled != 0,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        });
    }
    Ok(out)
}

/// Inserts or updates a row in `security_rules`.
pub async fn upsert_security_rule(
    store: &StateStore,
    rule: &SecurityRuleRecord,
) -> Result<SecurityRuleRecord, SecurityError> {
    let now = now_utc_rfc3339();
    let created_at = if rule.created_at.trim().is_empty() {
        now.clone()
    } else {
        rule.created_at.clone()
    };
    let mut stored_cfg = rule.config.clone();
    if let Some(obj) = stored_cfg.as_object_mut() {
        obj.insert(
            "overrideInherited".to_owned(),
            Value::Bool(rule.override_inherited),
        );
    }

    let target_json = serde_json::to_string(&rule.target.target_json_value())?;
    let config_json = serde_json::to_string(&stored_cfg)?;

    sqlx::query(
        "INSERT INTO security_rules \
           (id, kind, target_scope, target_json, config_json, enabled, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT(id) DO UPDATE SET \
           kind = excluded.kind, \
           target_scope = excluded.target_scope, \
           target_json = excluded.target_json, \
           config_json = excluded.config_json, \
           enabled = excluded.enabled, \
           updated_at = excluded.updated_at",
    )
    .bind(&rule.id)
    .bind(&rule.kind)
    .bind(rule.target.db_scope_str())
    .bind(&target_json)
    .bind(&config_json)
    .bind(i64::from(rule.enabled))
    .bind(&created_at)
    .bind(&now)
    .execute(store.pool())
    .await?;

    let mut saved = rule.clone();
    saved.created_at = created_at;
    saved.updated_at = now;
    Ok(saved)
}

/// Deletes a row from `security_rules` by ID.
pub async fn delete_security_rule(store: &StateStore, id: &str) -> Result<bool, SecurityError> {
    let res = sqlx::query("DELETE FROM security_rules WHERE id = ?")
        .bind(id)
        .execute(store.pool())
        .await?;
    Ok(res.rows_affected() > 0)
}

fn default_true() -> bool {
    true
}

fn default_client_ip_header() -> String {
    DEFAULT_CLIENT_IP_HEADER.to_owned()
}

fn default_max_concurrent_connections_per_ip() -> usize {
    DEFAULT_MAX_CONCURRENT_CONNECTIONS_PER_IP
}

fn default_max_in_flight_per_ip() -> usize {
    DEFAULT_MAX_IN_FLIGHT_PER_IP
}

fn default_slow_header_timeout_secs() -> u64 {
    DEFAULT_SLOW_HEADER_TIMEOUT_SECS
}

fn default_slow_body_timeout_secs() -> u64 {
    DEFAULT_SLOW_BODY_TIMEOUT_SECS
}

fn default_max_body_bytes() -> usize {
    DEFAULT_MAX_BODY_BYTES
}

fn default_max_header_bytes() -> usize {
    DEFAULT_MAX_HEADER_BYTES
}

fn default_max_url_bytes() -> usize {
    DEFAULT_MAX_URL_BYTES
}

fn default_max_inspect_body_bytes() -> usize {
    DEFAULT_MAX_INSPECT_BODY_BYTES
}

fn default_autoban_window_secs() -> u64 {
    300
}

fn default_auth_failure_threshold() -> u32 {
    5
}

fn default_waf_trigger_threshold() -> u32 {
    5
}

fn default_burst_4xx_threshold() -> u32 {
    30
}

fn default_rate_limit_429_threshold() -> u32 {
    20
}

fn default_escalation_ttls() -> Vec<u64> {
    vec![300, 1800, 86_400]
}

fn default_crowdsec_poll_secs() -> u64 {
    15
}

fn default_crowdsec_log_max_bytes() -> u64 {
    50 * 1024 * 1024
}
