use std::env;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ipnet::IpNet;
use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::contracts::api_error::ApiError;
use crate::crypto::{hash_token, verify_token};
use crate::security::SecurityService;
use crate::security::config::parse_ip_or_cidr;
use crate::state::{StateStore, now_utc_rfc3339};

use super::FleetError;

pub const RELAY_ENABLED_SETTING_KEY: &str = "relayEnabled";
pub const RELAY_IP_ALLOWLIST_SETTING_KEY: &str = "relayIpAllowlist";
pub const RELAY_TOKEN_HASH_SETTING_KEY: &str = "relayTokenHash";
pub const RELAY_TOKEN_CREATED_AT_SETTING_KEY: &str = "relayTokenCreatedAt";

const RELAY_ENABLED_ENV: &str = "NEOSCO_RELAY_ENABLED";
const RELAY_IP_ALLOWLIST_ENV: &str = "NEOSCO_RELAY_IP_ALLOWLIST";
const RELAY_HUB_HEADER_NAME: &str = "x-neosco-relay-hub";
const DEFAULT_HUB_LABEL: &str = "hub";
const MAX_HUB_LABEL_LEN: usize = 64;

/// Spoke remote relay configuration exposed via `/neosco-launcher/api/v1/relay/config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RelayConfig {
    #[serde(default)]
    pub relay_enabled: bool,
    #[serde(default, deserialize_with = "deserialize_ipnet_list")]
    pub relay_ip_allowlist: Vec<IpNet>,
}

/// Full persisted spoke relay settings (token hash is redacted in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct RelaySettings {
    pub relay_enabled: bool,
    pub relay_ip_allowlist: Vec<IpNet>,
    pub relay_token_hash: Option<String>,
    pub relay_token_created_at: Option<String>,
}

impl fmt::Debug for RelaySettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySettings")
            .field("relay_enabled", &self.relay_enabled)
            .field("relay_ip_allowlist", &self.relay_ip_allowlist)
            .field("relay_token_set", &self.relay_token_hash.is_some())
            .field("relay_token_created_at", &self.relay_token_created_at)
            .finish()
    }
}

/// Newly generated or rotated relay token returned ONCE to the operator.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayTokenGenerated {
    pub token: String,
    pub created_at: String,
}

impl fmt::Debug for RelayTokenGenerated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayTokenGenerated")
            .field("token", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Non-sensitive relay token metadata (never contains the raw token or Argon2id hash).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayTokenMeta {
    pub token_set: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

/// Authenticated hub identity extracted from a valid spoke relay request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayPrincipal {
    pub hub_label: String,
    pub hub_ip: IpAddr,
    pub actor: String,
}

/// Failures returned when authenticating an incoming spoke relay request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RelayAuthError {
    #[error("remote relay is disabled")]
    Disabled,

    #[error("caller IP {ip} is temporarily banned")]
    LockedOut { ip: IpAddr },

    #[error("caller IP {ip} is not permitted by the relay IP allowlist")]
    IpNotAllowed { ip: IpAddr },

    #[error("missing relay bearer token")]
    MissingToken,

    #[error("invalid relay bearer token")]
    InvalidToken,

    #[error("internal relay authentication error: {0}")]
    Internal(String),
}

impl RelayAuthError {
    pub fn to_api_error(&self) -> ApiError {
        match self {
            Self::Disabled => ApiError::new(
                StatusCode::FORBIDDEN,
                "RELAY_DISABLED",
                "Remote relay is disabled on this launcher.",
            ),
            Self::LockedOut { .. } => ApiError::new(
                StatusCode::FORBIDDEN,
                "RELAY_IP_BANNED",
                "Relay access is temporarily blocked due to repeated authentication failures.",
            ),
            Self::IpNotAllowed { .. } => ApiError::new(
                StatusCode::FORBIDDEN,
                "RELAY_IP_NOT_ALLOWED",
                "Source IP address is not in the configured relay allowlist.",
            ),
            Self::MissingToken => ApiError::new(
                StatusCode::UNAUTHORIZED,
                "RELAY_TOKEN_REQUIRED",
                "Relay bearer token is required.",
            ),
            Self::InvalidToken => ApiError::new(
                StatusCode::UNAUTHORIZED,
                "INVALID_RELAY_TOKEN",
                "Relay bearer token is invalid.",
            ),
            Self::Internal(_) => ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "RELAY_INTERNAL_ERROR",
                "Failed to verify relay authentication.",
            ),
        }
    }
}

impl IntoResponse for RelayAuthError {
    fn into_response(self) -> Response {
        self.to_api_error().into_response()
    }
}

/// Seeds relay configuration defaults from `NEOSCO_RELAY_*` environment variables once
/// (never overwriting `source = 'user'` overrides).
pub async fn seed_relay_defaults_from_env(store: &StateStore) -> Result<(), FleetError> {
    if let Ok(raw) = env::var(RELAY_ENABLED_ENV)
        && let Ok(enabled) = raw.trim().parse::<bool>()
    {
        store
            .seed_setting_from_env(RELAY_ENABLED_SETTING_KEY, Value::Bool(enabled))
            .await?;
    }

    if let Ok(raw) = env::var(RELAY_IP_ALLOWLIST_ENV) {
        let mut parsed = Vec::new();
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let net = parse_ip_or_cidr(trimmed).map_err(|e| {
                FleetError::Validation(format!(
                    "invalid {RELAY_IP_ALLOWLIST_ENV} entry '{trimmed}': {e}"
                ))
            })?;
            parsed.push(Value::String(net.to_string()));
        }
        store
            .seed_setting_from_env(RELAY_IP_ALLOWLIST_SETTING_KEY, Value::Array(parsed))
            .await?;
    }

    Ok(())
}

/// Loads all persisted spoke relay settings from `StateStore`.
pub async fn load_relay_settings(store: &StateStore) -> Result<RelaySettings, FleetError> {
    let relay_enabled = store
        .get_setting(RELAY_ENABLED_SETTING_KEY)
        .await?
        .and_then(|rec| rec.value.as_bool())
        .unwrap_or(false);

    let relay_ip_allowlist = match store.get_setting(RELAY_IP_ALLOWLIST_SETTING_KEY).await? {
        Some(rec) => parse_allowlist_value(&rec.value)?,
        None => Vec::new(),
    };

    let relay_token_hash = store
        .get_setting(RELAY_TOKEN_HASH_SETTING_KEY)
        .await?
        .and_then(|rec| rec.value.as_str().map(str::trim).map(str::to_owned))
        .filter(|s| !s.is_empty());

    let relay_token_created_at = store
        .get_setting(RELAY_TOKEN_CREATED_AT_SETTING_KEY)
        .await?
        .and_then(|rec| rec.value.as_str().map(str::trim).map(str::to_owned))
        .filter(|s| !s.is_empty());

    Ok(RelaySettings {
        relay_enabled,
        relay_ip_allowlist,
        relay_token_hash,
        relay_token_created_at,
    })
}

/// Returns the non-secret spoke relay configuration (`relayEnabled` and `relayIpAllowlist`).
pub async fn get_relay_config(store: &StateStore) -> Result<RelayConfig, FleetError> {
    let settings = load_relay_settings(store).await?;
    Ok(RelayConfig {
        relay_enabled: settings.relay_enabled,
        relay_ip_allowlist: settings.relay_ip_allowlist,
    })
}

/// Persists authoritative `source = 'user'` spoke relay configuration (`relayEnabled` and
/// `relayIpAllowlist`).
pub async fn set_relay_config(
    store: &StateStore,
    config: &RelayConfig,
) -> Result<RelayConfig, FleetError> {
    store
        .set_user_setting(RELAY_ENABLED_SETTING_KEY, Value::Bool(config.relay_enabled))
        .await?;

    let cidrs: Vec<Value> = config
        .relay_ip_allowlist
        .iter()
        .map(|net| Value::String(net.to_string()))
        .collect();
    store
        .set_user_setting(RELAY_IP_ALLOWLIST_SETTING_KEY, Value::Array(cidrs))
        .await?;

    Ok(config.clone())
}

/// Generates or rotates the spoke's Relay Token, stores its Argon2id hash in SQLite settings,
/// and returns the raw token ONCE.
pub async fn generate_or_rotate_relay_token(
    store: &StateStore,
) -> Result<RelayTokenGenerated, FleetError> {
    let mut raw_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut raw_bytes);
    let token = format!("neosco_relay_{}", hex::encode(raw_bytes));

    let token_for_hash = token.clone();
    let hash = tokio::task::spawn_blocking(move || hash_token(&token_for_hash))
        .await
        .map_err(|err| FleetError::Validation(format!("token hash task failed: {err}")))??;

    let created_at = now_utc_rfc3339();
    store
        .set_user_setting(RELAY_TOKEN_HASH_SETTING_KEY, Value::String(hash))
        .await?;
    store
        .set_user_setting(
            RELAY_TOKEN_CREATED_AT_SETTING_KEY,
            Value::String(created_at.clone()),
        )
        .await?;

    Ok(RelayTokenGenerated { token, created_at })
}

/// Revokes the active spoke Relay Token by removing its stored hash and timestamp.
/// Returns `true` if a token had been configured.
pub async fn revoke_relay_token(store: &StateStore) -> Result<bool, FleetError> {
    let was_set = load_relay_settings(store).await?.relay_token_hash.is_some();
    sqlx::query("DELETE FROM settings WHERE key IN (?, ?)")
        .bind(RELAY_TOKEN_HASH_SETTING_KEY)
        .bind(RELAY_TOKEN_CREATED_AT_SETTING_KEY)
        .execute(store.pool())
        .await?;
    Ok(was_set)
}

/// Returns non-secret Relay Token metadata (`tokenSet` and optional `createdAt`).
pub async fn get_relay_token_meta(store: &StateStore) -> Result<RelayTokenMeta, FleetError> {
    let settings = load_relay_settings(store).await?;
    let token_set = settings.relay_token_hash.is_some();
    Ok(RelayTokenMeta {
        token_set,
        created_at: if token_set {
            settings.relay_token_created_at
        } else {
            None
        },
    })
}

/// Authenticates an incoming spoke relay request.
///
/// Enforces:
/// 1. `relayEnabled == true`.
/// 2. Client IP resolution (honoring `trusted_proxies` / `client_ip_header` from `SecurityService`).
/// 3. Active Unified Blocklist lockout check (unless in `always_allow_cidrs`).
/// 4. `relay_ip_allowlist` validation when non-empty.
/// 5. `Authorization: Bearer <token>` verification against the stored Argon2id hash.
///    Invalid tokens call `security.record_auth_failure(hub_ip, path)` to trigger brute-force
///    lockout / behavioral auto-ban.
/// 6. Extracts `X-Neosco-Relay-Hub` (default `"hub"`), records an audit entry with
///    `actor = "relay:<hub-label>"` and hub IP, and returns [`RelayPrincipal`].
pub async fn authenticate_relay_request(
    store: &StateStore,
    security: &SecurityService,
    headers: &HeaderMap,
    peer_ip: IpAddr,
    method: &Method,
    path: &str,
) -> Result<RelayPrincipal, RelayAuthError> {
    let settings = load_relay_settings(store)
        .await
        .map_err(|e| RelayAuthError::Internal(e.to_string()))?;

    if !settings.relay_enabled {
        return Err(RelayAuthError::Disabled);
    }

    let global_cfg = security.global_config().await;
    let hub_ip = resolve_relay_client_ip(
        peer_ip,
        headers,
        &global_cfg.client_ip_header,
        &global_cfg.trusted_proxies,
    );

    let is_always_allowed = global_cfg
        .always_allow_cidrs
        .iter()
        .any(|net| net.contains(&hub_ip));
    if !is_always_allowed && security.blocklist().check_ip(hub_ip).is_some() {
        return Err(RelayAuthError::LockedOut { ip: hub_ip });
    }

    if !settings.relay_ip_allowlist.is_empty()
        && !settings
            .relay_ip_allowlist
            .iter()
            .any(|net| net.contains(&hub_ip))
    {
        return Err(RelayAuthError::IpNotAllowed { ip: hub_ip });
    }

    let Some(candidate_token) = extract_bearer_token(headers) else {
        return Err(RelayAuthError::MissingToken);
    };

    let Some(stored_hash) = settings.relay_token_hash else {
        security.record_auth_failure(hub_ip, path).await;
        return Err(RelayAuthError::InvalidToken);
    };

    let candidate_owned = candidate_token.to_owned();
    let valid = tokio::task::spawn_blocking(move || verify_token(&candidate_owned, &stored_hash))
        .await
        .map_err(|e| RelayAuthError::Internal(format!("verification task failed: {e}")))?;

    if !valid {
        security.record_auth_failure(hub_ip, path).await;
        return Err(RelayAuthError::InvalidToken);
    }

    let hub_label = extract_hub_label(headers);
    let actor = format!("relay:{hub_label}");

    store
        .append_audit(
            &actor,
            "relay.request",
            path,
            serde_json::json!({
                "method": method.as_str(),
                "path": path,
                "hubLabel": hub_label,
                "hubIp": hub_ip.to_string(),
            }),
        )
        .await
        .map_err(|e| RelayAuthError::Internal(e.to_string()))?;

    Ok(RelayPrincipal {
        hub_label,
        hub_ip,
        actor,
    })
}

/// Extracts `Authorization: Bearer <token>` (case-insensitive `Bearer` scheme).
pub fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, rest) = raw.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() { None } else { Some(token) }
}

/// Extracts and sanitizes `X-Neosco-Relay-Hub`, defaulting to `"hub"`.
pub fn extract_hub_label(headers: &HeaderMap) -> String {
    headers
        .get(RELAY_HUB_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .map(sanitize_hub_label)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_HUB_LABEL.to_owned())
}

pub(crate) fn sanitize_hub_label(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(MAX_HUB_LABEL_LEN)
        .collect();
    if cleaned.is_empty() {
        DEFAULT_HUB_LABEL.to_owned()
    } else {
        cleaned
    }
}

fn resolve_relay_client_ip(
    peer_ip: IpAddr,
    headers: &HeaderMap,
    client_ip_header: &str,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    let peer_trusted = trusted_proxies.iter().any(|net| net.contains(&peer_ip));
    if !peer_trusted {
        return peer_ip;
    }

    let header_lower = client_ip_header.trim().to_ascii_lowercase();
    if header_lower == "x-forwarded-for" {
        let mut chain = Vec::new();
        for val in headers.get_all("x-forwarded-for") {
            if let Ok(s) = val.to_str() {
                for part in s.split(',') {
                    if let Ok(ip) = IpAddr::from_str(part.trim()) {
                        chain.push(ip);
                    }
                }
            }
        }
        return chain
            .iter()
            .rev()
            .find(|ip| !trusted_proxies.iter().any(|net| net.contains(*ip)))
            .copied()
            .unwrap_or(peer_ip);
    }

    headers
        .get(header_lower.as_str())
        .and_then(|v| v.to_str().ok())
        .and_then(|s| IpAddr::from_str(s.trim()).ok())
        .unwrap_or(peer_ip)
}

fn parse_allowlist_value(value: &Value) -> Result<Vec<IpNet>, FleetError> {
    let Some(arr) = value.as_array() else {
        return Err(FleetError::Validation(
            "relayIpAllowlist setting must be an array".to_owned(),
        ));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let raw = item.as_str().ok_or_else(|| {
            FleetError::Validation("relayIpAllowlist entries must be strings".to_owned())
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let net = parse_ip_or_cidr(trimmed).map_err(|e| {
            FleetError::Validation(format!("invalid CIDR '{trimmed}' in relayIpAllowlist: {e}"))
        })?;
        out.push(net);
    }
    Ok(out)
}

fn deserialize_ipnet_list<'de, D>(deserializer: D) -> Result<Vec<IpNet>, D::Error>
where
    D: Deserializer<'de>,
{
    let items: Vec<String> = Vec::deserialize(deserializer)?;
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let net = parse_ip_or_cidr(trimmed).map_err(serde::de::Error::custom)?;
        out.push(net);
    }
    Ok(out)
}
