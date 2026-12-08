use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::Json;
use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, Request, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::{Duration, SecondsFormat, Utc};
use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::contracts::api_error::{ApiError, ApiErrorBody};
use crate::crypto::{hash_token, verify_token};
use crate::fleet::{
    RelayAuthError, RelayPrincipal, authenticate_relay_request, enforce_relay_depth_one_for_path,
};
use crate::security::totp::{
    TotpStatus, confirm_totp_enrollment, enroll_totp, get_totp_status, reset_totp,
    verify_totp_or_recovery,
};
use crate::security::{ResolvedClientContext, SecurityService};
use crate::server::{AppServerState, verify_admin_token};
use crate::state::now_utc_rfc3339;

use super::{ApiResult, map_security_err, map_state_err, record_audit};

pub const AUTH_ENV_VAR: &str = "NEOSCO_LAUNCHER_AUTH";
pub const SESSION_COOKIE_NAME: &str = "neosco_session";
pub const SESSION_TTL_SECS: i64 = 12 * 60 * 60; // 43,200s (12h)
pub const ONE_TIME_TOKEN_TTL_SECS: i64 = 120;

/// Configured authentication mode for the loopback admin listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    None,
    Password,
}

impl AuthMode {
    pub fn from_env() -> Self {
        match std::env::var(AUTH_ENV_VAR) {
            Ok(raw) if raw.trim().eq_ignore_ascii_case("password") => Self::Password,
            _ => Self::None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Password => "password",
        }
    }
}

/// How the incoming API caller authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Token,
    Cookie,
    Relay,
    LoopbackNone,
}

impl AuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Cookie => "cookie",
            Self::Relay => "relay",
            Self::LoopbackNone => "loopback_none",
        }
    }
}

/// Authenticated principal attached to request extensions for every `/api/v1` handler.
#[derive(Debug, Clone)]
pub struct RequestAuthContext {
    pub authenticated: bool,
    pub auth_method: Option<AuthMethod>,
    pub actor: String,
    pub client_ip: IpAddr,
    pub is_admin_listener: bool,
    pub relay_principal: Option<RelayPrincipal>,
}

impl RequestAuthContext {
    pub fn is_relay(&self) -> bool {
        self.auth_method == Some(AuthMethod::Relay)
    }
}

/// Middleware for `/auth/setup`, `/auth/login`, `/auth/session`, `/auth/one-time-exchange`, and
/// `/public/status`: attaches [`RequestAuthContext`] if valid credentials exist, without failing
/// when unauthenticated.
pub async fn optional_auth_middleware(
    State((state, is_admin_listener)): State<(AppServerState, bool)>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let (mut parts, body) = req.into_parts();
    match resolve_request_auth(&state, is_admin_listener, &parts, false).await {
        Ok(ctx) => {
            parts.extensions.insert(ctx);
            next.run(Request::from_parts(parts, body)).await
        }
        Err(resp) => resp,
    }
}

/// Middleware for all protected `/neosco-launcher/api/v1/*` routes.
pub async fn require_admin_auth_middleware(
    State((state, is_admin_listener)): State<(AppServerState, bool)>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path().to_owned();
    let (mut parts, body) = req.into_parts();
    let ctx = match resolve_request_auth(&state, is_admin_listener, &parts, true).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };

    if !ctx.authenticated {
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "Admin authentication is required.",
        )
        .into_response();
    }

    if let Err(resp) = enforce_relay_depth_one_for_path(ctx.is_relay(), &path) {
        return resp;
    }

    parts.extensions.insert(ctx);
    next.run(Request::from_parts(parts, body)).await
}

async fn resolve_request_auth(
    state: &AppServerState,
    is_admin_listener: bool,
    parts: &Parts,
    enforce_explicit_errors: bool,
) -> Result<RequestAuthContext, Response> {
    let client_ip = extract_client_ip(parts);
    let headers = &parts.headers;
    let method = &parts.method;
    let path = parts.uri.path();

    // 1. Pre-authenticated RelayPrincipal from public_dispatch.
    if let Some(relay) = parts.extensions.get::<RelayPrincipal>().cloned() {
        return Ok(RequestAuthContext {
            authenticated: true,
            auth_method: Some(AuthMethod::Relay),
            actor: relay.actor.clone(),
            client_ip,
            is_admin_listener,
            relay_principal: Some(relay),
        });
    }

    // 2. Local admin.token / NEOSCO_LAUNCHER_ADMIN_TOKEN.
    if verify_admin_token(headers, &state.admin_token) {
        return Ok(RequestAuthContext {
            authenticated: true,
            auth_method: Some(AuthMethod::Token),
            actor: "admin".to_owned(),
            client_ip,
            is_admin_listener,
            relay_principal: None,
        });
    }

    // 3. Explicit Bearer / X-Neosco-Admin-Token header that did not match admin_token:
    //    on public listener, check spoke Relay Token if relay is enabled.
    let explicit_token_present = headers.contains_key("x-neosco-admin-token")
        || headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.trim().to_ascii_lowercase().starts_with("bearer "));

    if explicit_token_present {
        if !is_admin_listener {
            match authenticate_relay_request(
                &state.store,
                &state.security,
                headers,
                client_ip,
                method,
                path,
            )
            .await
            {
                Ok(relay) => {
                    return Ok(RequestAuthContext {
                        authenticated: true,
                        auth_method: Some(AuthMethod::Relay),
                        actor: relay.actor.clone(),
                        client_ip,
                        is_admin_listener,
                        relay_principal: Some(relay),
                    });
                }
                Err(RelayAuthError::Disabled) => {}
                Err(err) if enforce_explicit_errors => return Err(err.into_response()),
                Err(_) => {}
            }
        }
        if enforce_explicit_errors {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "INVALID_TOKEN",
                "Invalid bearer or admin token.",
            )
            .into_response());
        }
    }

    // 4. Session cookie (`neosco_session`).
    if let Some(cookie_token) = extract_session_cookie(headers)
        && verify_and_touch_session(state, &cookie_token).await
    {
        if !SecurityService::check_csrf(method, headers, None) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "CSRF_CHECK_FAILED",
                "Cross-site mutating request blocked by Origin/Sec-Fetch-Site CSRF check.",
            )
            .into_response());
        }
        return Ok(RequestAuthContext {
            authenticated: true,
            auth_method: Some(AuthMethod::Cookie),
            actor: "admin".to_owned(),
            client_ip,
            is_admin_listener,
            relay_principal: None,
        });
    }

    // 5. Loopback `none` development mode (never permitted on public listener).
    if is_admin_listener && state.auth_mode == AuthMode::None {
        return Ok(RequestAuthContext {
            authenticated: true,
            auth_method: Some(AuthMethod::LoopbackNone),
            actor: "admin".to_owned(),
            client_ip,
            is_admin_listener,
            relay_principal: None,
        });
    }

    Ok(RequestAuthContext {
        authenticated: false,
        auth_method: None,
        actor: "anonymous".to_owned(),
        client_ip,
        is_admin_listener,
        relay_principal: None,
    })
}

fn extract_client_ip(parts: &Parts) -> IpAddr {
    if let Some(resolved) = parts.extensions.get::<ResolvedClientContext>() {
        return resolved.client_ip;
    }
    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some((name, value)) = trimmed.split_once('=')
                && name.trim() == SESSION_COOKIE_NAME
            {
                let tok = value.trim();
                if !tok.is_empty() {
                    return Some(tok.to_owned());
                }
            }
        }
    }
    None
}

fn sha256_hex(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// Checks whether `headers` carry a valid non-expired `neosco_session` cookie without mutating
/// `last_seen_at`.
pub async fn is_cookie_session_valid(state: &AppServerState, headers: &HeaderMap) -> bool {
    let Some(token) = extract_session_cookie(headers) else {
        return false;
    };
    let token_hash = sha256_hex(&token);
    let now = now_utc_rfc3339();
    let row = sqlx::query("SELECT 1 FROM auth_sessions WHERE token_hash = ? AND expires_at > ?")
        .bind(&token_hash)
        .bind(&now)
        .fetch_optional(state.store.pool())
        .await;
    matches!(row, Ok(Some(_)))
}

fn generate_random_token_hex() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

async fn verify_and_touch_session(state: &AppServerState, token: &str) -> bool {
    let token_hash = sha256_hex(token);
    let now = now_utc_rfc3339();
    let res = sqlx::query(
        "UPDATE auth_sessions SET last_seen_at = ? WHERE token_hash = ? AND expires_at > ?",
    )
    .bind(&now)
    .bind(&token_hash)
    .bind(&now)
    .execute(state.store.pool())
    .await;

    matches!(res, Ok(r) if r.rows_affected() == 1)
}

async fn create_session_cookie_header(
    state: &AppServerState,
) -> Result<(HeaderValue, String), ApiError> {
    let raw_token = generate_random_token_hex();
    let token_hash = sha256_hex(&raw_token);
    let now_dt = Utc::now();
    let now = now_dt.to_rfc3339_opts(SecondsFormat::Millis, true);
    let expires_at =
        (now_dt + Duration::seconds(SESSION_TTL_SECS)).to_rfc3339_opts(SecondsFormat::Millis, true);

    sqlx::query(
        "INSERT INTO auth_sessions (token_hash, created_at, expires_at, last_seen_at) \
         VALUES (?, ?, ?, ?)",
    )
    .bind(&token_hash)
    .bind(&now)
    .bind(&expires_at)
    .bind(&now)
    .execute(state.store.pool())
    .await
    .map_err(|e| map_state_err(e.into()))?;

    let secure_attr = if state.tls_active { "; Secure" } else { "" };
    let cookie_str = format!(
        "{SESSION_COOKIE_NAME}={raw_token}; Path=/neosco-launcher/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_SECS}{secure_attr}"
    );
    let header_val = HeaderValue::from_str(&cookie_str).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "COOKIE_HEADER_ERROR",
            e.to_string(),
        )
    })?;
    Ok((header_val, expires_at))
}

fn clear_session_cookie_header(tls_active: bool) -> HeaderValue {
    let secure_attr = if tls_active { "; Secure" } else { "" };
    let cookie_str = format!(
        "{SESSION_COOKIE_NAME}=; Path=/neosco-launcher/; HttpOnly; SameSite=Strict; Max-Age=0{secure_attr}"
    );
    HeaderValue::from_str(&cookie_str)
        .unwrap_or_else(|_| HeaderValue::from_static("neosco_session=; Max-Age=0"))
}

// -----------------------------------------------------------------------------
// HTTP Handlers
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupRequest {
    pub password: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfoResponse {
    pub auth_mode: String,
    pub setup_required: bool,
    pub authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<AuthMethod>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    pub totp_enabled: bool,
    pub launcher_version: String,
    pub tls_active: bool,
    pub public_admin_ui: bool,
}

pub async fn session(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
) -> ApiResult<Json<SessionInfoResponse>> {
    let row = sqlx::query("SELECT password_hash, totp_enabled FROM admin_auth WHERE id = 1")
        .fetch_optional(state.store.pool())
        .await
        .map_err(|e| map_state_err(e.into()))?;

    let (has_password, totp_enabled) = match row {
        Some(r) => {
            let hash: Option<String> = r
                .try_get("password_hash")
                .map_err(|e| map_state_err(e.into()))?;
            let totp: i64 = r
                .try_get("totp_enabled")
                .map_err(|e| map_state_err(e.into()))?;
            (hash.is_some_and(|h| !h.trim().is_empty()), totp != 0)
        }
        None => (false, false),
    };

    let public_admin_ui = state
        .store
        .get_setting("publicAdminUi")
        .await
        .ok()
        .flatten()
        .and_then(|r| r.value.as_bool())
        .unwrap_or(state.public_admin_ui);

    Ok(Json(SessionInfoResponse {
        auth_mode: state.auth_mode.as_str().to_owned(),
        setup_required: state.auth_mode == AuthMode::Password && !has_password,
        authenticated: ctx.authenticated,
        auth_method: ctx.auth_method,
        actor: if ctx.authenticated {
            Some(ctx.actor)
        } else {
            None
        },
        totp_enabled,
        launcher_version: env!("CARGO_PKG_VERSION").to_owned(),
        tls_active: state.tls_active,
        public_admin_ui,
    }))
}

pub async fn setup(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(req): Json<SetupRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    if req.password.trim().is_empty() || req.password.contains('\0') {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "INVALID_PASSWORD",
            "Password must not be empty.",
        ));
    }

    let existing = sqlx::query("SELECT password_hash FROM admin_auth WHERE id = 1")
        .fetch_optional(state.store.pool())
        .await
        .map_err(|e| map_state_err(e.into()))?;
    if let Some(row) = existing {
        let existing_hash: Option<String> = row
            .try_get("password_hash")
            .map_err(|e| map_state_err(e.into()))?;
        if existing_hash.is_some_and(|h| !h.trim().is_empty()) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "ALREADY_CONFIGURED",
                "Admin password has already been configured.",
            ));
        }
    }

    let pw = req.password;
    let hash = tokio::task::spawn_blocking(move || hash_token(&pw))
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "HASH_TASK_ERROR",
                e.to_string(),
            )
        })?
        .map_err(|e| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "HASH_ERROR",
                e.to_string(),
            )
        })?;

    let now = now_utc_rfc3339();
    sqlx::query(
        "INSERT INTO admin_auth (id, password_hash, totp_enabled, recovery_codes_json, updated_at) \
         VALUES (1, ?, 0, '[]', ?) \
         ON CONFLICT(id) DO UPDATE SET \
           password_hash = excluded.password_hash, \
           updated_at = excluded.updated_at",
    )
    .bind(&hash)
    .bind(&now)
    .execute(state.store.pool())
    .await
    .map_err(|e| map_state_err(e.into()))?;

    record_audit(
        &state,
        &ctx.actor,
        "auth.setup",
        "admin_auth",
        serde_json::json!({ "clientIp": ctx.client_ip.to_string() }),
    )
    .await;

    Ok(Json(serde_json::json!({
        "configured": true,
        "authMode": state.auth_mode.as_str(),
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginRequest {
    pub password: String,
    #[serde(default, alias = "code", alias = "recoveryCode")]
    pub totp_code: Option<String>,
}

pub async fn login(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Response> {
    let global_cfg = state.security.global_config().await;
    let is_always_allowed = global_cfg
        .always_allow_cidrs
        .iter()
        .any(|net| net.contains(&ctx.client_ip));
    if !is_always_allowed && let Some(ban) = state.security.blocklist().check_ip(ctx.client_ip) {
        return Err(ApiError {
            status: StatusCode::FORBIDDEN,
            body: ApiErrorBody::with_details(
                "AUTH_LOCKED_OUT",
                "Too many failed login attempts; IP address is temporarily blocked.",
                serde_json::json!({ "retryAfterSeconds": ban.retry_after_secs }),
            ),
        });
    }

    let row = sqlx::query("SELECT password_hash, totp_enabled FROM admin_auth WHERE id = 1")
        .fetch_optional(state.store.pool())
        .await
        .map_err(|e| map_state_err(e.into()))?;

    let Some(row) = row else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "SETUP_REQUIRED",
            "Admin password is not configured yet.",
        ));
    };

    let stored_hash: Option<String> = row
        .try_get("password_hash")
        .map_err(|e| map_state_err(e.into()))?;
    let Some(stored_hash) = stored_hash.filter(|h| !h.trim().is_empty()) else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "SETUP_REQUIRED",
            "Admin password is not configured yet.",
        ));
    };

    let totp_enabled = row
        .try_get::<i64, _>("totp_enabled")
        .map_err(|e| map_state_err(e.into()))?
        != 0;

    let candidate_pw = req.password;
    let pw_ok = tokio::task::spawn_blocking(move || verify_token(&candidate_pw, &stored_hash))
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "VERIFY_TASK_ERROR",
                e.to_string(),
            )
        })?;

    if !pw_ok {
        state
            .security
            .record_auth_failure(ctx.client_ip, "/neosco-launcher/api/v1/auth/login")
            .await;
        record_audit(
            &state,
            "anonymous",
            "auth.login_failed",
            "admin_auth",
            serde_json::json!({ "reason": "invalid_password", "clientIp": ctx.client_ip.to_string() }),
        )
        .await;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "INVALID_CREDENTIALS",
            "Invalid password.",
        ));
    }

    if totp_enabled {
        let Some(code) = req
            .totp_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(ApiError {
                status: StatusCode::UNAUTHORIZED,
                body: ApiErrorBody::with_details(
                    "TOTP_REQUIRED",
                    "Two-factor authentication code is required.",
                    serde_json::json!({ "totpRequired": true }),
                ),
            });
        };

        let master_key = state.observability.master_key_snapshot();
        let totp_ok = verify_totp_or_recovery(state.store.pool(), &master_key, code)
            .await
            .map_err(map_security_err)?;
        if !totp_ok {
            state
                .security
                .record_auth_failure(ctx.client_ip, "/neosco-launcher/api/v1/auth/login")
                .await;
            record_audit(
                &state,
                "anonymous",
                "auth.login_failed",
                "admin_auth",
                serde_json::json!({ "reason": "invalid_totp", "clientIp": ctx.client_ip.to_string() }),
            )
            .await;
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "INVALID_TOTP_CODE",
                "Invalid two-factor authentication or recovery code.",
            ));
        }
    }

    let (cookie_hdr, expires_at) = create_session_cookie_header(&state).await?;
    record_audit(
        &state,
        "admin",
        "auth.login",
        "admin_auth",
        serde_json::json!({ "clientIp": ctx.client_ip.to_string(), "totpUsed": totp_enabled }),
    )
    .await;

    let mut resp = Json(serde_json::json!({
        "authenticated": true,
        "authMethod": "cookie",
        "expiresAt": expires_at,
    }))
    .into_response();
    resp.headers_mut().insert(SET_COOKIE, cookie_hdr);
    Ok(resp)
}

pub async fn logout(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    if let Some(cookie_token) = extract_session_cookie(&headers) {
        let token_hash = sha256_hex(&cookie_token);
        let _ = sqlx::query("DELETE FROM auth_sessions WHERE token_hash = ?")
            .bind(&token_hash)
            .execute(state.store.pool())
            .await;
    }

    record_audit(
        &state,
        &ctx.actor,
        "auth.logout",
        "admin_auth",
        serde_json::json!({}),
    )
    .await;

    let mut resp = Json(serde_json::json!({ "authenticated": false })).into_response();
    resp.headers_mut()
        .insert(SET_COOKIE, clear_session_cookie_header(state.tls_active));
    Ok(resp)
}

pub async fn issue_one_time_token(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
) -> ApiResult<Json<serde_json::Value>> {
    let raw_token = generate_random_token_hex();
    let token_hash = sha256_hex(&raw_token);
    let expires_at = (Utc::now() + Duration::seconds(ONE_TIME_TOKEN_TTL_SECS))
        .to_rfc3339_opts(SecondsFormat::Millis, true);

    sqlx::query("INSERT INTO auth_one_time_tokens (token_hash, expires_at, used) VALUES (?, ?, 0)")
        .bind(&token_hash)
        .bind(&expires_at)
        .execute(state.store.pool())
        .await
        .map_err(|e| map_state_err(e.into()))?;

    record_audit(
        &state,
        &ctx.actor,
        "auth.one_time_token_issued",
        "auth_one_time_tokens",
        serde_json::json!({ "expiresAt": expires_at }),
    )
    .await;

    Ok(Json(serde_json::json!({
        "token": raw_token,
        "expiresAt": expires_at,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OneTimeExchangeRequest {
    pub token: String,
}

pub async fn one_time_exchange(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(req): Json<OneTimeExchangeRequest>,
) -> ApiResult<Response> {
    let trimmed = req.token.trim();
    if trimmed.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "INVALID_ONE_TIME_TOKEN",
            "One-time token must not be empty.",
        ));
    }

    let token_hash = sha256_hex(trimmed);
    let now = now_utc_rfc3339();
    let res = sqlx::query(
        "UPDATE auth_one_time_tokens SET used = 1 \
         WHERE token_hash = ? AND used = 0 AND expires_at > ?",
    )
    .bind(&token_hash)
    .bind(&now)
    .execute(state.store.pool())
    .await
    .map_err(|e| map_state_err(e.into()))?;

    if res.rows_affected() != 1 {
        state
            .security
            .record_auth_failure(
                ctx.client_ip,
                "/neosco-launcher/api/v1/auth/one-time-exchange",
            )
            .await;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "INVALID_ONE_TIME_TOKEN",
            "One-time login token is invalid, expired, or already used.",
        ));
    }

    let (cookie_hdr, expires_at) = create_session_cookie_header(&state).await?;
    record_audit(
        &state,
        "admin",
        "auth.one_time_exchange",
        "auth_sessions",
        serde_json::json!({ "clientIp": ctx.client_ip.to_string() }),
    )
    .await;

    let mut resp = Json(serde_json::json!({
        "authenticated": true,
        "authMethod": "cookie",
        "expiresAt": expires_at,
    }))
    .into_response();
    resp.headers_mut().insert(SET_COOKIE, cookie_hdr);
    Ok(resp)
}

pub async fn get_2fa(State(state): State<AppServerState>) -> ApiResult<Json<TotpStatus>> {
    let status = get_totp_status(state.store.pool())
        .await
        .map_err(map_security_err)?;
    Ok(Json(status))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Post2faRequest {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
}

pub async fn post_2fa(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    body: Option<Json<Post2faRequest>>,
) -> ApiResult<Json<serde_json::Value>> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let master_key = state.observability.master_key_snapshot();

    if let Some(code) = req.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let before = get_totp_status(state.store.pool())
            .await
            .map_err(map_security_err)?;
        let (valid, action) = if before.pending_enrollment && !before.enabled {
            (
                confirm_totp_enrollment(state.store.pool(), &master_key, code)
                    .await
                    .map_err(map_security_err)?,
                "auth.2fa_enabled",
            )
        } else if before.enabled {
            (
                verify_totp_or_recovery(state.store.pool(), &master_key, code)
                    .await
                    .map_err(map_security_err)?,
                "auth.2fa_verified",
            )
        } else {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "TOTP_NOT_ENROLLED",
                "Two-factor authentication is not enrolled. Start enrollment first.",
            ));
        };
        if !valid {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "INVALID_TOTP_CODE",
                "Invalid code. Check the time on your device and enter the current 6-digit code.",
            ));
        }
        let status = get_totp_status(state.store.pool())
            .await
            .map_err(map_security_err)?;
        record_audit(
            &state,
            &ctx.actor,
            action,
            "admin_auth",
            serde_json::json!({}),
        )
        .await;
        return Ok(Json(serde_json::json!({
            "verified": true,
            "enabled": status.enabled,
            "pendingEnrollment": status.pending_enrollment,
            "remainingRecoveryCodes": status.remaining_recovery_codes,
            "updatedAt": status.updated_at,
        })));
    }

    let issuer = req
        .issuer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("neosco-launcher");
    let account = req
        .account
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("admin");

    let enrollment = enroll_totp(state.store.pool(), &master_key, issuer, account)
        .await
        .map_err(map_security_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "auth.2fa_enrollment_started",
        "admin_auth",
        serde_json::json!({ "recoveryCodeCount": enrollment.recovery_codes.len() }),
    )
    .await;

    Ok(Json(serde_json::to_value(enrollment).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JSON_ERROR",
            e.to_string(),
        )
    })?))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Delete2faRequest {
    #[serde(default)]
    pub code: Option<String>,
}

/// Disables 2FA (or cancels a pending enrollment). Disabling an *active* 2FA requires a current
/// TOTP code or an unused recovery code; operators who lost both use `auth reset-2fa` locally.
pub async fn delete_2fa(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    body: Option<Json<Delete2faRequest>>,
) -> ApiResult<Json<TotpStatus>> {
    let current = get_totp_status(state.store.pool())
        .await
        .map_err(map_security_err)?;
    if current.enabled {
        let code = body
            .and_then(|b| b.0.code)
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty())
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "TOTP_CODE_REQUIRED",
                    "Enter a current 6-digit code or a recovery code to disable 2FA.",
                )
            })?;
        let master_key = state.observability.master_key_snapshot();
        let valid = verify_totp_or_recovery(state.store.pool(), &master_key, &code)
            .await
            .map_err(map_security_err)?;
        if !valid {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "INVALID_TOTP_CODE",
                "Invalid code; 2FA was not disabled.",
            ));
        }
    }
    reset_totp(state.store.pool())
        .await
        .map_err(map_security_err)?;
    record_audit(
        &state,
        &ctx.actor,
        "auth.2fa_disabled",
        "admin_auth",
        serde_json::json!({}),
    )
    .await;
    let status = get_totp_status(state.store.pool())
        .await
        .map_err(map_security_err)?;
    Ok(Json(status))
}
