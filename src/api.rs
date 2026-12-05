use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{ConnectInfo, Form, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

use crate::domain::{
    AppMaintenance, ArtifactManifest, ComponentState, DesiredState, EnvironmentDocument,
    RuntimeSpec,
};
use crate::domain::{Channel, MaintenanceWindow};
use crate::negotiation::{preferred_response_format, ResponseFormat};
use crate::proxy::{proxy_request, ProxyContext};
use crate::static_files::serve_static;
use crate::store::{AppRecord, AuditEvent, BackupPolicy, EnvironmentRecord, StoredEvent};
use crate::supervisor::{BackupInfo, ComponentStatus, RollbackBlocked, Supervisor};
use crate::ui::INDEX_HTML;

#[derive(Clone)]
pub struct AppState {
    pub supervisor: Arc<Supervisor>,
    pub admin_token: Option<String>,
    pub auth_required: bool,
    pub cookie_secure: bool,
    pub trusted_proxies: Vec<IpNet>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EnvironmentView {
    slug: String,
    desired_state: DesiredState,
    port_base: Option<u16>,
    port_end: Option<u16>,
    created_at: String,
    updated_at: String,
    document: EnvironmentDocument,
    components: Vec<ComponentStatus>,
}

impl EnvironmentView {
    fn from_record(supervisor: &Supervisor, record: EnvironmentRecord) -> Self {
        let components = supervisor
            .status(&record.slug)
            .map(|status| status.components)
            .unwrap_or_default();
        Self {
            slug: record.slug,
            desired_state: record.desired_state,
            port_base: record.port_base,
            port_end: record
                .port_base
                .map(|base| base + supervisor.port_range.block_size - 1),
            created_at: record.created_at,
            updated_at: record.updated_at,
            document: record.document,
            components,
        }
    }
}

pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "not_found",
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "bad_request",
            message: message.into(),
        }
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "conflict",
            message: message.into(),
        }
    }

    fn rollback_blocked(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "rollback_blocked",
            message: message.into(),
        }
    }

    fn internal(error: anyhow::Error) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "internal",
            message: error.to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({ "code": self.code, "message": self.message })),
        )
            .into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        Self::internal(error)
    }
}

pub fn build_app(supervisor: Arc<Supervisor>) -> Router {
    build_app_full(supervisor, None, Vec::new())
}

pub fn build_app_with_admin(supervisor: Arc<Supervisor>, admin_token: Option<String>) -> Router {
    build_app_full(supervisor, admin_token, Vec::new())
}

pub fn build_app_full(
    supervisor: Arc<Supervisor>,
    admin_token: Option<String>,
    trusted_proxies: Vec<IpNet>,
) -> Router {
    let auth_required = admin_token.is_some();
    build_app_full_with_auth(
        supervisor,
        admin_token,
        auth_required,
        false,
        trusted_proxies,
    )
}

pub fn build_app_full_with_auth(
    supervisor: Arc<Supervisor>,
    admin_token: Option<String>,
    auth_required: bool,
    cookie_secure: bool,
    trusted_proxies: Vec<IpNet>,
) -> Router {
    let state = AppState {
        supervisor,
        admin_token,
        auth_required,
        cookie_secure,
        trusted_proxies,
    };
    let api = Router::new()
        .route("/status", get(global_status))
        .route(
            "/environments",
            get(list_environments).post(create_environment),
        )
        .route(
            "/environments/{slug}",
            get(get_environment)
                .put(replace_environment)
                .delete(delete_environment),
        )
        .route(
            "/environments/{slug}/ports",
            get(get_environment_ports).put(set_environment_ports),
        )
        .route("/environments/{slug}/apps", get(list_apps).post(create_app))
        .route(
            "/environments/{slug}/apps/{name}",
            get(get_app).put(update_app).delete(delete_app),
        )
        .route(
            "/environments/{slug}/apps/{name}/backups",
            get(list_app_backups),
        )
        .route(
            "/environments/{slug}/apps/{name}/backup",
            post(create_app_backup),
        )
        .route(
            "/environments/{slug}/apps/{name}/restore",
            post(restore_app_backup),
        )
        .route(
            "/environments/{slug}/apps/{name}/query",
            post(run_app_query),
        )
        .route(
            "/environments/{slug}/apps/{name}/maintenance",
            get(get_app_maintenance).put(put_app_maintenance),
        )
        .route("/ports", get(port_report))
        .route("/ports/check", post(check_ports))
        .route("/doctor", get(doctor))
        .route(
            "/environments/{slug}/backup-policy",
            get(get_backup_policy).put(put_backup_policy),
        )
        .route("/environments/{slug}/backups", get(list_backups))
        .route("/environments/{slug}/backup", post(create_backup))
        .route(
            "/environments/{slug}/backup/unlock",
            post(unlock_backup).delete(lock_backup),
        )
        .route("/environments/{slug}/restore", post(restore_backup))
        .route("/environments/{slug}/update", post(update_environment))
        .route("/environments/{slug}/rollback", post(rollback_environment))
        .route("/environments/{slug}/start", post(start_environment))
        .route("/environments/{slug}/stop", post(stop_environment))
        .route("/environments/{slug}/restart", post(restart_environment))
        .route("/environments/{slug}/status", get(environment_status))
        .route(
            "/environments/{slug}/components/{component}/logs",
            get(component_logs),
        )
        .route("/environments/{slug}/secrets", get(list_secrets))
        .route(
            "/environments/{slug}/secrets/{name}",
            axum::routing::put(set_secret).delete(delete_secret),
        )
        .route(
            "/environments/{slug}/components/{component}/config",
            get(get_component_config).put(put_component_config),
        )
        .route("/events", get(events))
        .route("/activity", get(activity))
        .route("/release", get(release_status))
        .route(
            "/release/config",
            put(put_release_config).delete(delete_release_config),
        )
        .route("/release/sources", get(list_release_sources))
        .route(
            "/release/sources/{name}",
            put(put_named_release_source).delete(delete_named_release_source),
        )
        .route("/release/artifacts", get(release_artifacts))
        .route("/public/status", get(public_status))
        .route(
            "/environments/{slug}/maintenance",
            get(get_maintenance).put(put_maintenance),
        )
        .layer(middleware::from_fn_with_state(state.clone(), audit_actions))
        .layer(middleware::from_fn_with_state(state.clone(), admin_guard));

    Router::new()
        .route(
            "/neosco-launcher",
            get(|| async { Redirect::permanent("/neosco-launcher/") }),
        )
        .route("/neosco-launcher/", get(index_page))
        .route("/neosco-launcher/classic", get(classic_page))
        .route("/neosco-launcher/icon.png", get(brand_icon))
        .route("/neosco-launcher/favicon.ico", get(brand_favicon))
        .route("/neosco-launcher/fonts/inter-var.woff2", get(inter_font))
        .route("/favicon.ico", get(brand_favicon))
        .route("/neosco-launcher/status", get(public_status_page))
        .route("/neosco-launcher/login", get(login_page).post(login))
        .route("/neosco-launcher/setup", post(setup))
        .route("/neosco-launcher/logout", post(logout))
        .nest("/neosco-launcher/api/v1", api)
        .fallback(handle_public)
        .with_state(state)
}

fn cookie_token(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_string())
}

fn authorized(state: &AppState, headers: &axum::http::HeaderMap) -> bool {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim);
    if let Some(expected) = state.admin_token.as_deref() {
        if bearer == Some(expected)
            || cookie_token(headers, "neosco_launcher").as_deref() == Some(expected)
        {
            return true;
        }
    }
    if !state.auth_required {
        return true;
    }
    let Some(token) = cookie_token(headers, "neosco_launcher") else {
        return false;
    };
    state
        .supervisor
        .store
        .validate_admin_session(&token)
        .unwrap_or(false)
}

fn actor_label(state: &AppState, headers: &HeaderMap) -> String {
    if let Some(client) = headers
        .get("x-neosco-client")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return format!("desktop:{client}");
    }
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim);
    if let Some(expected) = state.admin_token.as_deref() {
        if bearer == Some(expected) {
            return "admin-token".into();
        }
        if cookie_token(headers, "neosco_launcher").as_deref() == Some(expected) {
            return "admin-session".into();
        }
    }
    if !state.auth_required {
        return "local".into();
    }
    "admin-session".into()
}

fn category_for_path(path: &str) -> &'static str {
    if path.contains("/release") {
        "registry"
    } else if path.contains("/secrets") {
        "secrets"
    } else if path.contains("/ports") {
        "ports"
    } else if path.contains("/backup") || path.contains("/restore") {
        "backup"
    } else if path.contains("/maintenance") {
        "maintenance"
    } else if path.contains("/environments") {
        "lifecycle"
    } else {
        "api"
    }
}

fn severity_for_status(status: StatusCode) -> &'static str {
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        "security"
    } else if status.is_server_error() {
        "error"
    } else if status.is_client_error() {
        "warn"
    } else {
        "info"
    }
}

async fn audit_actions(
    State(state): State<AppState>,
    ConnectInfo(address): ConnectInfo<SocketAddr>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let actor = actor_label(&state, request.headers());
    let source_ip = Some(address.ip().to_string());
    let user_agent = request
        .headers()
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let started = std::time::Instant::now();
    let response = next.run(request).await;
    let status = response.status();
    if matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        let category = category_for_path(&path);
        let severity = severity_for_status(status);
        let mut event = AuditEvent::new(
            actor,
            category,
            severity,
            "api.request",
            format!("{method} {path} -> {status}"),
        );
        event.method = Some(method.to_string());
        event.path = Some(path.clone());
        event.status = Some(status.as_u16());
        event.source_ip = source_ip;
        event.user_agent = user_agent;
        event.details = Some(json!({
            "durationMs": started.elapsed().as_millis() as u64,
        }));
        state.supervisor.audit(event);
    }
    response
}

const SESSION_SECONDS: i64 = 12 * 60 * 60;

fn session_cookie(state: &AppState, token: &str, max_age: i64) -> String {
    format!(
        "neosco_launcher={token}; Path=/neosco-launcher; HttpOnly; SameSite=Strict; Max-Age={max_age}{}",
        if state.cookie_secure { "; Secure" } else { "" }
    )
}

fn auth_page(state: &AppState) -> Response {
    if state.auth_required
        && state.admin_token.is_none()
        && state
            .supervisor
            .store
            .admin_password_hash()
            .ok()
            .flatten()
            .is_none()
    {
        return Html(crate::ui::setup_html(None)).into_response();
    }
    Html(crate::ui::login_html(None)).into_response()
}

async fn admin_guard(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if matches!(
        request.uri().path(),
        "/neosco-launcher/api/v1/public/status" | "/public/status"
    ) {
        return next.run(request).await;
    }
    if authorized(&state, request.headers()) {
        next.run(request).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "code": "unauthorized",
                "message": "launcher admin token required"
            })),
        )
            .into_response()
    }
}

const BRAND_ICON: &[u8] = include_bytes!("../assets/icon.png");
const BRAND_FAVICON: &[u8] = include_bytes!("../assets/favicon.png");
const INTER_FONT: &[u8] = include_bytes!("../assets/fonts/inter-var.woff2");

async fn brand_icon() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/png")], BRAND_ICON)
}

async fn brand_favicon() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/png")], BRAND_FAVICON)
}

async fn inter_font() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "font/woff2")], INTER_FONT)
}

async fn index_page(State(state): State<AppState>, headers: axum::http::HeaderMap) -> Response {
    if authorized(&state, &headers) {
        Html(INDEX_HTML).into_response()
    } else {
        auth_page(&state)
    }
}

async fn classic_page(State(state): State<AppState>, headers: axum::http::HeaderMap) -> Response {
    if authorized(&state, &headers) {
        Html(crate::ui::CLASSIC_HTML).into_response()
    } else {
        auth_page(&state)
    }
}

async fn login_page(State(state): State<AppState>, headers: axum::http::HeaderMap) -> Response {
    if authorized(&state, &headers) {
        return Redirect::to("/neosco-launcher/").into_response();
    }
    auth_page(&state)
}

#[derive(Deserialize)]
struct LoginForm {
    #[serde(default)]
    password: String,
    #[serde(default)]
    token: String,
}

async fn login(
    State(state): State<AppState>,
    ConnectInfo(address): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let supplied = if form.password.is_empty() {
        form.token
    } else {
        form.password
    };
    if let Some(expected) = state.admin_token.as_deref() {
        if supplied == expected {
            let mut event = AuditEvent::new(
                "admin-token",
                "security",
                "info",
                "auth.login_succeeded",
                "admin signed in with the configured token",
            );
            event.source_ip = Some(address.ip().to_string());
            event.user_agent = headers
                .get(header::USER_AGENT)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string);
            state.supervisor.audit(event);
            return (
                StatusCode::SEE_OTHER,
                [
                    (
                        header::SET_COOKIE,
                        session_cookie(&state, expected, SESSION_SECONDS),
                    ),
                    (header::LOCATION, "/neosco-launcher/".to_string()),
                ],
            )
                .into_response();
        }
    }
    let password_hash = state.supervisor.store.admin_password_hash().ok().flatten();
    if let Some(hash) = password_hash {
        if crate::auth::verify_password(&supplied, &hash) {
            let mut event = AuditEvent::new(
                "admin-password",
                "security",
                "info",
                "auth.login_succeeded",
                "admin signed in with the launcher password",
            );
            event.source_ip = Some(address.ip().to_string());
            event.user_agent = headers
                .get(header::USER_AGENT)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string);
            state.supervisor.audit(event);
            match state.supervisor.store.create_admin_session(SESSION_SECONDS) {
                Ok(token) => {
                    return (
                        StatusCode::SEE_OTHER,
                        [
                            (
                                header::SET_COOKIE,
                                session_cookie(&state, &token, SESSION_SECONDS),
                            ),
                            (header::LOCATION, "/neosco-launcher/".to_string()),
                        ],
                    )
                        .into_response();
                }
                Err(error) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Html(crate::ui::login_html(Some(&error.to_string()))),
                    )
                        .into_response();
                }
            }
        }
    }
    let mut event = AuditEvent::new(
        "anonymous",
        "security",
        "warn",
        "auth.login_failed",
        "admin sign-in failed",
    );
    event.source_ip = Some(address.ip().to_string());
    event.user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    state.supervisor.audit(event);
    (
        StatusCode::UNAUTHORIZED,
        Html(crate::ui::login_html(Some(
            "Invalid password or admin token",
        ))),
    )
        .into_response()
}

#[derive(Deserialize)]
struct SetupForm {
    password: String,
    confirm: String,
}

async fn setup(
    State(state): State<AppState>,
    ConnectInfo(address): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<SetupForm>,
) -> Response {
    if state.admin_token.is_some()
        || state
            .supervisor
            .store
            .admin_password_hash()
            .ok()
            .flatten()
            .is_some()
    {
        return Redirect::to("/neosco-launcher/").into_response();
    }
    if form.password != form.confirm {
        let mut event = AuditEvent::new(
            "setup",
            "security",
            "warn",
            "auth.setup_rejected",
            "launcher admin password setup rejected: passwords do not match",
        );
        event.source_ip = Some(address.ip().to_string());
        event.user_agent = headers
            .get(header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        state.supervisor.audit(event);
        return (
            StatusCode::BAD_REQUEST,
            Html(crate::ui::setup_html(Some("Passwords do not match"))),
        )
            .into_response();
    }
    let hash = match crate::auth::hash_password(&form.password) {
        Ok(hash) => hash,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                Html(crate::ui::setup_html(Some(&error.to_string()))),
            )
                .into_response();
        }
    };
    if let Err(error) = state.supervisor.store.set_admin_password(&hash) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Html(crate::ui::setup_html(Some(&error.to_string()))),
        )
            .into_response();
    }
    let mut created = AuditEvent::new(
        "setup",
        "security",
        "info",
        "auth.setup_succeeded",
        "launcher admin password created",
    );
    created.source_ip = Some(address.ip().to_string());
    created.user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    state.supervisor.audit(created);
    match state.supervisor.store.create_admin_session(SESSION_SECONDS) {
        Ok(token) => (
            StatusCode::SEE_OTHER,
            [
                (
                    header::SET_COOKIE,
                    session_cookie(&state, &token, SESSION_SECONDS),
                ),
                (header::LOCATION, "/neosco-launcher/".to_string()),
            ],
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Html(crate::ui::setup_html(Some(&error.to_string()))),
        )
            .into_response(),
    }
}

async fn logout(
    State(state): State<AppState>,
    ConnectInfo(address): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Some(token) = cookie_token(&headers, "neosco_launcher") {
        if state.admin_token.is_none() {
            let _ = state.supervisor.store.delete_admin_session(&token);
        }
    }
    let mut event = AuditEvent::new(
        "admin-session",
        "security",
        "info",
        "auth.logout",
        "admin signed out",
    );
    event.source_ip = Some(address.ip().to_string());
    event.user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    state.supervisor.audit(event);
    (
        StatusCode::SEE_OTHER,
        [
            (
                header::SET_COOKIE,
                "neosco_launcher=; Path=/neosco-launcher; HttpOnly; SameSite=Strict; Max-Age=0"
                    .to_string(),
            ),
            (header::LOCATION, "/neosco-launcher/".to_string()),
        ],
    )
        .into_response()
}

fn release_status_json(state: &AppState) -> serde_json::Value {
    let release = state.supervisor.release_client();
    let url = state.supervisor.release_url();
    let repo = release
        .as_ref()
        .map(|client| client.repo.clone())
        .or_else(|| {
            state
                .supervisor
                .store
                .get_setting("release.repo")
                .ok()
                .flatten()
        });
    let sources = state.supervisor.list_release_sources().unwrap_or_default();
    json!({
        "configured": release.is_some(),
        "url": url
            .as_deref()
            .or_else(|| release.as_ref().map(|client| client.base_url.as_str())),
        "repo": repo,
        "sources": sources,
    })
}

async fn release_status(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(release_status_json(&state))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReleaseConfigBody {
    url: String,
    repo: Option<String>,
    token: Option<String>,
}

async fn put_release_config(
    State(state): State<AppState>,
    ConnectInfo(address): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<ReleaseConfigBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let url = body.url.trim();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(ApiError::bad_request(
            "release URL must start with http:// or https://",
        ));
    }
    let repo = body.repo.clone();
    let token_changed = body
        .token
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty());
    state
        .supervisor
        .configure_release(crate::release::ReleaseConfig {
            url: Some(url.to_string()),
            repo: body.repo,
            token: body.token,
        })
        .map_err(ApiError::from)?;
    let mut event = AuditEvent::new(
        actor_label(&state, &headers),
        "registry",
        "info",
        "release.configured",
        "artifact source updated",
    );
    event.details = Some(json!({
        "url": url,
        "repo": repo,
        "tokenChanged": token_changed,
    }));
    event.source_ip = Some(address.ip().to_string());
    event.user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    state.supervisor.audit(event);
    Ok(Json(release_status_json(&state)))
}

async fn delete_release_config(
    State(state): State<AppState>,
    ConnectInfo(address): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    state.supervisor.clear_release_config()?;
    let mut event = AuditEvent::new(
        actor_label(&state, &headers),
        "registry",
        "info",
        "release.disconnected",
        "artifact source removed",
    );
    event.source_ip = Some(address.ip().to_string());
    event.user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    state.supervisor.audit(event);
    Ok(StatusCode::NO_CONTENT)
}

async fn list_release_sources(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let sources = state
        .supervisor
        .list_release_sources()
        .map_err(ApiError::from)?;
    Ok(Json(json!({ "sources": sources })))
}

async fn put_named_release_source(
    State(state): State<AppState>,
    ConnectInfo(address): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(body): Json<ReleaseConfigBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let url = body.url.trim();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(ApiError::bad_request(
            "release URL must start with http:// or https://",
        ));
    }
    let repo = body.repo.clone();
    let token_changed = body
        .token
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty());
    state
        .supervisor
        .configure_named_release(
            &name,
            crate::release::ReleaseConfig {
                url: Some(url.to_string()),
                repo: body.repo,
                token: body.token,
            },
        )
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    let mut event = AuditEvent::new(
        actor_label(&state, &headers),
        "registry",
        "info",
        "release.source.configured",
        "named artifact source updated",
    );
    event.details = Some(json!({
        "name": name,
        "url": url,
        "repo": repo,
        "tokenChanged": token_changed,
    }));
    event.source_ip = Some(address.ip().to_string());
    event.user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    state.supervisor.audit(event);
    Ok(Json(release_status_json(&state)))
}

async fn delete_named_release_source(
    State(state): State<AppState>,
    ConnectInfo(address): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let usage = state
        .supervisor
        .release_source_usage(&name)
        .map_err(ApiError::from)?;
    if !usage.is_empty() {
        return Err(ApiError::conflict(format!(
            "release source {name} is used by {}",
            usage.join(", ")
        )));
    }
    if !state
        .supervisor
        .delete_named_release(&name)
        .map_err(|error| ApiError::bad_request(error.to_string()))?
    {
        return Err(ApiError::not_found(format!(
            "unknown release source {name}"
        )));
    }
    let mut event = AuditEvent::new(
        actor_label(&state, &headers),
        "registry",
        "info",
        "release.source.removed",
        "named artifact source removed",
    );
    event.details = Some(json!({ "name": name }));
    event.source_ip = Some(address.ip().to_string());
    event.user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    state.supervisor.audit(event);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ReleaseArtifactQuery {
    component: Option<String>,
    channel: Option<String>,
    environment: Option<String>,
    source: Option<String>,
}

async fn release_artifacts(
    State(state): State<AppState>,
    Query(query): Query<ReleaseArtifactQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let release = if let Some(source) = query.source.as_deref() {
        state
            .supervisor
            .release_client_named(source)
            .map_err(|error| ApiError::bad_request(error.to_string()))?
            .ok_or_else(|| {
                ApiError::conflict(format!("release source {source} is not configured"))
            })?
    } else if let (Some(environment), Some(component)) =
        (query.environment.as_deref(), query.component.as_deref())
    {
        state
            .supervisor
            .release_client_for(environment, component)
            .map_err(|error| ApiError::conflict(error.to_string()))?
            .0
    } else {
        state
            .supervisor
            .release_client()
            .ok_or_else(|| ApiError::conflict("release source is not configured"))?
    };
    let component = query.component.as_deref();
    let channel = query.channel.as_deref().unwrap_or("stable");
    let index = release
        .fetch_index(channel)
        .await
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    let artifacts: Vec<_> = index
        .artifacts
        .into_iter()
        .filter(|artifact| component.is_none_or(|wanted| artifact.component == wanted))
        .collect();
    Ok(Json(json!({
        "channel": index.channel,
        "sequence": index.sequence,
        "artifacts": artifacts,
    })))
}

async fn public_status(
    State(state): State<AppState>,
) -> Result<Json<crate::supervisor::PublicStatus>, ApiError> {
    Ok(Json(state.supervisor.public_status()?))
}

async fn public_status_page(State(state): State<AppState>) -> Result<Html<String>, ApiError> {
    let status = state.supervisor.public_status()?;
    Ok(Html(crate::ui::public_status_html(&status)))
}

async fn get_maintenance(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let windows = state.supervisor.list_maintenance(&slug)?;
    Ok(Json(json!({ "windows": windows })))
}

#[derive(Deserialize)]
struct MaintenanceBody {
    windows: Vec<MaintenanceWindow>,
}

async fn put_maintenance(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
    Json(body): Json<MaintenanceBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state
        .supervisor
        .set_maintenance(&slug, &body.windows)
        .map_err(|error| {
            let text = error.to_string();
            if text.starts_with("unknown environment") {
                ApiError::not_found(text)
            } else {
                ApiError::bad_request(text)
            }
        })?;
    Ok(Json(json!({ "windows": body.windows })))
}

fn client_ip(address: SocketAddr, headers: &HeaderMap, trusted_proxies: &[IpNet]) -> IpAddr {
    let remote = address.ip();
    if !trusted_proxies
        .iter()
        .any(|network| network.contains(&remote))
    {
        return remote;
    }
    let Some(forwarded) = headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
    else {
        return remote;
    };
    let chain: Vec<IpAddr> = forwarded
        .split(',')
        .filter_map(|value| value.trim().parse().ok())
        .collect();
    for ip in chain.iter().rev() {
        if !trusted_proxies.iter().any(|network| network.contains(ip)) {
            return *ip;
        }
    }
    chain.first().copied().unwrap_or(remote)
}

fn maintenance_message(window: &MaintenanceWindow) -> String {
    window
        .message
        .clone()
        .unwrap_or_else(|| "Scheduled maintenance is in progress.".to_string())
}

struct MaintenanceReply<'a> {
    environment: &'a str,
    app: Option<&'a str>,
    message: &'a str,
    starts_at: Option<&'a str>,
    ends_at: Option<&'a str>,
    retry_after: u64,
    format: ResponseFormat,
    head: bool,
}

fn maintenance_response(reply: MaintenanceReply<'_>) -> Response {
    let body = match reply.format {
        ResponseFormat::Json => {
            let mut payload = serde_json::Map::new();
            payload.insert("code".into(), json!("maintenance"));
            payload.insert("message".into(), json!(reply.message));
            payload.insert("environment".into(), json!(reply.environment));
            if let Some(app) = reply.app {
                payload.insert("app".into(), json!(app));
            }
            if let Some(starts_at) = reply.starts_at {
                payload.insert("startsAt".into(), json!(starts_at));
            }
            if let Some(ends_at) = reply.ends_at {
                payload.insert("endsAt".into(), json!(ends_at));
            }
            payload.insert("retryAfter".into(), json!(reply.retry_after));
            payload.insert("statusUrl".into(), json!("/neosco-launcher/status"));
            serde_json::Value::Object(payload).to_string()
        }
        ResponseFormat::Xml => {
            let mut body =
                String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<maintenance>\n");
            body.push_str("  <code>maintenance</code>\n");
            body.push_str(&format!(
                "  <message>{}</message>\n",
                escape_xml(reply.message)
            ));
            body.push_str(&format!(
                "  <environment>{}</environment>\n",
                escape_xml(reply.environment)
            ));
            if let Some(app) = reply.app {
                body.push_str(&format!("  <app>{}</app>\n", escape_xml(app)));
            }
            if let Some(starts_at) = reply.starts_at {
                body.push_str(&format!(
                    "  <startsAt>{}</startsAt>\n",
                    escape_xml(starts_at)
                ));
            }
            if let Some(ends_at) = reply.ends_at {
                body.push_str(&format!("  <endsAt>{}</endsAt>\n", escape_xml(ends_at)));
            }
            body.push_str(&format!(
                "  <retryAfter>{}</retryAfter>\n",
                reply.retry_after
            ));
            body.push_str("  <statusUrl>/neosco-launcher/status</statusUrl>\n</maintenance>\n");
            body
        }
        ResponseFormat::Html => {
            crate::ui::maintenance_html(reply.message, reply.starts_at, reply.ends_at, reply.app)
        }
    };
    let mut response =
        ([(header::CONTENT_TYPE, reply.format.content_type())], body).into_response();
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    let headers = response.headers_mut();
    if let Ok(value) = axum::http::HeaderValue::from_str(&reply.retry_after.to_string()) {
        headers.insert(header::RETRY_AFTER, value);
    }
    headers.insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        header::HeaderName::from_static("x-neosco-maintenance"),
        axum::http::HeaderValue::from_static("1"),
    );
    headers.insert(
        header::HeaderName::from_static("x-neosco-maintenance-scope"),
        axum::http::HeaderValue::from_static(if reply.app.is_some() {
            "application"
        } else {
            "environment"
        }),
    );
    headers.insert(
        header::VARY,
        axum::http::HeaderValue::from_static("Accept, Content-Type"),
    );
    if reply.head {
        *response.body_mut() = Body::empty();
    }
    response
}

fn escape_xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

async fn global_status(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    let environments = state.supervisor.store.list_environments()?;
    Ok(Json(json!({
        "ok": true,
        "environments": environments.len(),
    })))
}

async fn list_environments(
    State(state): State<AppState>,
) -> Result<Json<Vec<EnvironmentView>>, ApiError> {
    let environments = state.supervisor.store.list_environments()?;
    Ok(Json(
        environments
            .into_iter()
            .map(|record| EnvironmentView::from_record(&state.supervisor, record))
            .collect(),
    ))
}

#[derive(Deserialize)]
struct CreateEnvironmentRequest {
    #[serde(flatten)]
    document: EnvironmentDocument,
    #[serde(default, rename = "portBase")]
    port_base: Option<u16>,
}

async fn create_environment(
    State(state): State<AppState>,
    Json(body): Json<CreateEnvironmentRequest>,
) -> Result<(StatusCode, Json<EnvironmentView>), ApiError> {
    let document = body.document;
    document.validate().map_err(ApiError::bad_request)?;
    if state
        .supervisor
        .store
        .get_environment(&document.slug)?
        .is_some()
    {
        return Err(ApiError::conflict(format!(
            "environment {} already exists",
            document.slug
        )));
    }
    let port_base = state
        .supervisor
        .allocate_environment_ports(&document.slug, body.port_base)
        .map_err(|error| ApiError::conflict(error.to_string()))?;
    state.supervisor.store.insert_environment_at(
        &document,
        DesiredState::Stopped,
        Some(port_base),
    )?;
    state.supervisor.store.add_event(
        Some(&document.slug),
        "environment.created",
        &format!(
            "environment created; ports {port_base}-{}",
            port_base + state.supervisor.port_range.block_size - 1
        ),
    )?;
    let record = state
        .supervisor
        .store
        .get_environment(&document.slug)?
        .ok_or_else(|| ApiError::not_found("environment disappeared"))?;
    Ok((
        StatusCode::CREATED,
        Json(EnvironmentView::from_record(&state.supervisor, record)),
    ))
}

async fn port_report(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(state.supervisor.port_report()?))
}

async fn get_environment_ports(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if state.supervisor.store.get_environment(&slug)?.is_none() {
        return Err(ApiError::not_found(format!("unknown environment {slug}")));
    }
    let report = state.supervisor.port_report()?;
    let entry = report
        .get("environments")
        .and_then(|value| value.as_array())
        .and_then(|items| {
            items.iter().find(|item| {
                item.get("slug").and_then(|value| value.as_str()) == Some(slug.as_str())
            })
        })
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("unknown environment {slug}")))?;
    Ok(Json(serde_json::json!({
        "range": report.get("range"),
        "environment": entry,
    })))
}

#[derive(Deserialize)]
struct PortBlockBody {
    #[serde(default)]
    base: Option<u16>,
}

async fn set_environment_ports(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
    Json(body): Json<PortBlockBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state
        .supervisor
        .set_port_block(&slug, body.base)
        .map_err(|error| {
            let text = error.to_string();
            if text.starts_with("unknown environment") {
                ApiError::not_found(text)
            } else if text.contains("stop environment") {
                ApiError::conflict(text)
            } else {
                ApiError::conflict(text)
            }
        })?;
    get_environment_ports(State(state), AxumPath(slug)).await
}

async fn check_ports(
    State(state): State<AppState>,
    Json(body): Json<PortBlockBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(state.supervisor.check_port_block(body.base).map_err(
        |error| ApiError::bad_request(error.to_string()),
    )?))
}

async fn doctor(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(state.supervisor.doctor())
}

async fn get_environment(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
) -> Result<Json<EnvironmentView>, ApiError> {
    let record = state
        .supervisor
        .store
        .get_environment(&slug)?
        .ok_or_else(|| ApiError::not_found(format!("unknown environment {slug}")))?;
    Ok(Json(EnvironmentView::from_record(
        &state.supervisor,
        record,
    )))
}

async fn replace_environment(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
    Json(document): Json<EnvironmentDocument>,
) -> Result<Json<EnvironmentView>, ApiError> {
    if document.slug != slug {
        return Err(ApiError::bad_request("slug in body must match path"));
    }
    document.validate().map_err(ApiError::bad_request)?;
    if state.supervisor.store.get_environment(&slug)?.is_none() {
        return Err(ApiError::not_found(format!("unknown environment {slug}")));
    }
    state.supervisor.store.replace_environment(&document)?;
    let record = state
        .supervisor
        .store
        .get_environment(&slug)?
        .ok_or_else(|| ApiError::not_found("environment disappeared"))?;
    Ok(Json(EnvironmentView::from_record(
        &state.supervisor,
        record,
    )))
}

async fn delete_environment(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    if state.supervisor.store.get_environment(&slug)?.is_none() {
        return Err(ApiError::not_found(format!("unknown environment {slug}")));
    }
    state.supervisor.stop_environment(&slug).await?;
    state.supervisor.store.delete_environment(&slug)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn start_environment(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
) -> Result<Json<EnvironmentView>, ApiError> {
    state.supervisor.start_environment(&slug).await?;
    view(&state, &slug)
}

async fn stop_environment(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
) -> Result<Json<EnvironmentView>, ApiError> {
    state.supervisor.stop_environment(&slug).await?;
    view(&state, &slug)
}

#[derive(Deserialize)]
struct UpdateRequest {
    component: String,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Deserialize)]
struct AppBody {
    name: Option<String>,
    kind: String,
    provider: Option<String>,
    #[serde(default)]
    settings: serde_json::Value,
}

fn validate_app_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 32 {
        return Err("app name must be 1-32 characters".into());
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err("app name must start with a lowercase letter or digit".into());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err("app name may contain only lowercase letters, digits, and hyphens".into());
    }
    Ok(())
}

fn validate_app_maintenance(settings: &serde_json::Value) -> Result<(), String> {
    let Some(value) = settings.get("maintenance").filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let maintenance: AppMaintenance = serde_json::from_value(value.clone())
        .map_err(|error| format!("invalid maintenance settings: {error}"))?;
    maintenance.validate()
}

fn validate_app_release_source(
    state: &AppState,
    kind: &str,
    settings: &serde_json::Value,
) -> Result<(), String> {
    if kind == "database" {
        return Ok(());
    }
    let Some(name) = settings
        .get("releaseSource")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok(());
    };
    if name == "default" {
        return Ok(());
    }
    if !state
        .supervisor
        .release_source_exists(name)
        .map_err(|error| error.to_string())?
    {
        return Err(format!("release source {name} is not configured"));
    }
    Ok(())
}

fn validate_app_kind(kind: &str) -> Result<(), String> {
    match kind {
        "database" | "process" | "static" => Ok(()),
        other => Err(format!("unsupported app kind {other}")),
    }
}

fn app_view(state: &AppState, app: &AppRecord) -> serde_json::Value {
    let runtime = state
        .supervisor
        .status(&app.environment_slug)
        .ok()
        .and_then(|status| {
            status
                .components
                .into_iter()
                .find(|component| component.component == app.name)
        });
    json!({
        "id": app.id,
        "environment": app.environment_slug,
        "name": app.name,
        "kind": app.kind,
        "provider": app.provider,
        "settings": app.settings,
        "createdAt": app.created_at,
        "updatedAt": app.updated_at,
        "runtime": runtime,
    })
}

async fn list_apps(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let apps = state.supervisor.store.list_apps(&slug)?;
    Ok(Json(json!({
        "apps": apps.iter().map(|app| app_view(&state, app)).collect::<Vec<_>>()
    })))
}

async fn get_app(
    State(state): State<AppState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let app = state
        .supervisor
        .store
        .get_app(&slug, &name)?
        .ok_or_else(|| ApiError::not_found(format!("unknown app {name}")))?;
    Ok(Json(app_view(&state, &app)))
}

fn apply_app_settings(
    document: &mut EnvironmentDocument,
    name: &str,
    settings: &serde_json::Value,
) {
    let Some(component) = document.components.get_mut(name) else {
        return;
    };
    if let Some(enabled) = settings.get("enabled").and_then(|value| value.as_bool()) {
        component.enabled = enabled;
    }
    match settings.get("channel").and_then(|value| value.as_str()) {
        Some("preview") => component.channel = Some(Channel::Preview),
        Some("stable") => component.channel = Some(Channel::Stable),
        _ => {}
    }
    component.version = settings
        .get("version")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    if let Some(env) = settings.get("env").and_then(|value| value.as_object()) {
        component.config = env
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
    }
    if let Some(health_path) = settings.get("healthPath").and_then(|value| value.as_str()) {
        component.config.insert(
            "healthPath".into(),
            serde_json::Value::String(health_path.to_string()),
        );
    }
}

async fn create_app(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
    Json(body): Json<AppBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    validate_app_kind(&body.kind).map_err(ApiError::bad_request)?;
    validate_app_release_source(&state, &body.kind, &body.settings)
        .map_err(ApiError::bad_request)?;
    validate_app_maintenance(&body.settings).map_err(ApiError::bad_request)?;
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ApiError::bad_request("app name is required"))?;
    validate_app_name(name).map_err(ApiError::bad_request)?;
    let mut record = state
        .supervisor
        .store
        .get_environment(&slug)?
        .ok_or_else(|| ApiError::not_found(format!("unknown environment {slug}")))?;
    if state.supervisor.store.get_app(&slug, name)?.is_some() {
        return Err(ApiError::conflict(format!("app {name} already exists")));
    }
    if (body.kind == "process" || body.kind == "static")
        && !record.document.components.contains_key(name)
    {
        record.document.components.insert(
            name.to_string(),
            crate::domain::ComponentConfig {
                enabled: true,
                version: None,
                channel: None,
                config: BTreeMap::new(),
            },
        );
        apply_app_settings(&mut record.document, name, &body.settings);
        state
            .supervisor
            .store
            .replace_environment(&record.document)?;
    }
    let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let app = AppRecord {
        id: uuid::Uuid::new_v4().to_string(),
        environment_slug: slug,
        name: name.to_string(),
        kind: body.kind,
        provider: body.provider,
        settings: body.settings,
        created_at: now.clone(),
        updated_at: now,
    };
    state.supervisor.store.insert_app(&app)?;
    Ok((StatusCode::CREATED, Json(app_view(&state, &app))))
}

async fn update_app(
    State(state): State<AppState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Json(body): Json<AppBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    validate_app_kind(&body.kind).map_err(ApiError::bad_request)?;
    validate_app_release_source(&state, &body.kind, &body.settings)
        .map_err(ApiError::bad_request)?;
    validate_app_maintenance(&body.settings).map_err(ApiError::bad_request)?;
    let existing = state
        .supervisor
        .store
        .get_app(&slug, &name)?
        .ok_or_else(|| ApiError::not_found(format!("unknown app {name}")))?;
    let mut record = state
        .supervisor
        .store
        .get_environment(&slug)?
        .ok_or_else(|| ApiError::not_found(format!("unknown environment {slug}")))?;
    let was_component = existing.kind == "process" || existing.kind == "static";
    let is_component = body.kind == "process" || body.kind == "static";
    if was_component && !is_component {
        state.supervisor.remove_component(&slug, &name).await?;
        record = state
            .supervisor
            .store
            .get_environment(&slug)?
            .ok_or_else(|| ApiError::not_found(format!("unknown environment {slug}")))?;
    }
    if !was_component && is_component && !record.document.components.contains_key(&name) {
        record.document.components.insert(
            name.clone(),
            crate::domain::ComponentConfig {
                enabled: true,
                version: None,
                channel: None,
                config: BTreeMap::new(),
            },
        );
    }
    if is_component {
        apply_app_settings(&mut record.document, &name, &body.settings);
    }
    state
        .supervisor
        .store
        .replace_environment(&record.document)?;
    let app = AppRecord {
        id: existing.id,
        environment_slug: slug,
        name,
        kind: body.kind,
        provider: body.provider,
        settings: body.settings,
        created_at: existing.created_at,
        updated_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    };
    state.supervisor.store.update_app(&app)?;
    Ok(Json(app_view(&state, &app)))
}

async fn get_app_maintenance(
    State(state): State<AppState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if state.supervisor.store.get_app(&slug, &name)?.is_none() {
        return Err(ApiError::not_found(format!("unknown app {name}")));
    }
    let maintenance = state
        .supervisor
        .app_maintenance(&slug, &name)
        .map_err(ApiError::from)?;
    Ok(Json(maintenance_view(&maintenance)))
}

async fn put_app_maintenance(
    State(state): State<AppState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Json(body): Json<AppMaintenance>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let maintenance = state
        .supervisor
        .set_app_maintenance(&slug, &name, body)
        .map_err(|error| {
            let text = error.to_string();
            if text.starts_with("unknown app") {
                ApiError::not_found(text)
            } else {
                ApiError::bad_request(text)
            }
        })?
        .settings
        .get("maintenance")
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_default();
    Ok(Json(maintenance_view(&maintenance)))
}

fn maintenance_view(maintenance: &AppMaintenance) -> serde_json::Value {
    let now = Utc::now();
    json!({
        "maintenance": maintenance,
        "active": maintenance.is_active(now),
        "retryAfterSeconds": maintenance.retry_after_seconds(now),
    })
}

async fn delete_app(
    State(state): State<AppState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let app = state
        .supervisor
        .store
        .get_app(&slug, &name)?
        .ok_or_else(|| ApiError::not_found(format!("unknown app {name}")))?;
    if app.kind == "process" || app.kind == "static" {
        state
            .supervisor
            .remove_component(&slug, &name)
            .await
            .map_err(ApiError::from)?;
    }
    state.supervisor.store.delete_app(&slug, &name)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
struct AppBackupRequest {
    #[serde(default)]
    password: Option<String>,
}

#[derive(Deserialize)]
struct AppRestoreRequest {
    name: String,
    #[serde(default)]
    confirm: bool,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Deserialize)]
struct AppQueryRequest {
    sql: String,
    #[serde(default)]
    read_only: bool,
}

async fn list_app_backups(
    State(state): State<AppState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(json!({
        "backups": state.supervisor.list_app_backups(&slug, &name)?
    })))
}

async fn create_app_backup(
    State(state): State<AppState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Json(body): Json<AppBackupRequest>,
) -> Result<(StatusCode, Json<BackupInfo>), ApiError> {
    let info = state
        .supervisor
        .backup_app(&slug, &name, body.password.as_deref())
        .await
        .map_err(|error| ApiError::conflict(error.to_string()))?;
    Ok((StatusCode::CREATED, Json(info)))
}

async fn restore_app_backup(
    State(state): State<AppState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Json(body): Json<AppRestoreRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !body.confirm {
        return Err(ApiError::bad_request(
            "database restore is destructive; set confirm=true",
        ));
    }
    state
        .supervisor
        .restore_app(&slug, &name, &body.name, body.password.as_deref())
        .await
        .map_err(|error| ApiError::conflict(error.to_string()))?;
    Ok(Json(json!({ "ok": true, "restored": body.name })))
}

async fn run_app_query(
    State(state): State<AppState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Json(body): Json<AppQueryRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let app = state
        .supervisor
        .store
        .get_app(&slug, &name)?
        .ok_or_else(|| ApiError::not_found(format!("unknown app {name}")))?;
    if app.kind != "database" {
        return Err(ApiError::bad_request(format!(
            "app {name} is not a database app"
        )));
    }
    let password = state.supervisor.app_password(&app);
    let output = crate::db_apps::query(
        &app,
        password.as_deref(),
        &body.sql,
        body.read_only,
        &state.supervisor.artifacts_dir,
    )
    .map_err(|error| ApiError::bad_request(error.to_string()))?;
    Ok(Json(json!({
        "provider": app.provider,
        "readOnly": body.read_only,
        "output": output,
    })))
}

async fn get_backup_policy(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
) -> Result<Json<crate::store::BackupPolicyRecord>, ApiError> {
    Ok(Json(state.supervisor.backup_policy(&slug)?))
}

async fn put_backup_policy(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
    Json(policy): Json<BackupPolicy>,
) -> Result<Json<BackupPolicy>, ApiError> {
    state
        .supervisor
        .set_backup_policy(&slug, &policy)
        .map_err(|error| {
            let text = error.to_string();
            if text.starts_with("unknown environment") {
                ApiError::not_found(text)
            } else {
                ApiError::bad_request(text)
            }
        })?;
    Ok(Json(policy))
}

async fn list_backups(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
) -> Result<Json<Vec<BackupInfo>>, ApiError> {
    Ok(Json(state.supervisor.list_backups(&slug)?))
}

async fn create_backup(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
) -> Result<(StatusCode, Json<BackupInfo>), ApiError> {
    let info = state
        .supervisor
        .backup_environment(&slug)
        .await
        .map_err(|error| {
            let text = error.to_string();
            if text.contains("backup encryption is locked") {
                ApiError::conflict(text)
            } else {
                ApiError::from(error)
            }
        })?;
    Ok((StatusCode::CREATED, Json(info)))
}

#[derive(Deserialize)]
struct UnlockBackupRequest {
    password: String,
}

async fn unlock_backup(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
    Json(body): Json<UnlockBackupRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state
        .supervisor
        .unlock_backup(&slug, &body.password)
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    Ok(Json(json!({ "unlocked": true })))
}

async fn lock_backup(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    state.supervisor.lock_backup(&slug);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct RestoreRequest {
    name: String,
    #[serde(default)]
    confirm: bool,
    #[serde(default)]
    password: Option<String>,
}

async fn restore_backup(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
    Json(body): Json<RestoreRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !body.confirm {
        return Err(ApiError::bad_request(
            "database restore is destructive; set confirm=true",
        ));
    }
    if body.name.is_empty()
        || body.name.contains('/')
        || body.name.contains('\\')
        || body.name.contains("..")
    {
        return Err(ApiError::bad_request("invalid backup name"));
    }
    state
        .supervisor
        .restore_environment(&slug, &body.name, body.password.as_deref())
        .await
        .map_err(|error| ApiError::conflict(error.to_string()))?;
    Ok(Json(json!({
        "ok": true,
        "restored": body.name,
        "warning": "The database was restored while the environment was stopped. The application was restarted if it was running."
    })))
}

async fn update_environment(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
    Json(body): Json<UpdateRequest>,
) -> Result<Json<EnvironmentView>, ApiError> {
    let record = state
        .supervisor
        .store
        .get_environment(&slug)?
        .ok_or_else(|| ApiError::not_found(format!("unknown environment {slug}")))?;
    let names: Vec<String> = if body.component == "all" {
        record
            .document
            .components
            .iter()
            .filter(|(_, component)| component.enabled)
            .map(|(name, _)| name.clone())
            .collect()
    } else {
        vec![body.component.clone()]
    };
    for name in names {
        state
            .supervisor
            .update_component(&slug, &name, body.version.clone())
            .await?;
    }
    view(&state, &slug)
}

#[derive(Deserialize)]
struct RollbackRequest {
    component: String,
}

async fn rollback_environment(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
    Json(body): Json<RollbackRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state
        .supervisor
        .rollback_component(&slug, &body.component)
        .await
        .map_err(|error| {
            if let Some(blocked) = error.downcast_ref::<RollbackBlocked>() {
                ApiError::rollback_blocked(blocked.0.clone())
            } else {
                ApiError::from(error)
            }
        })?;
    let environment = view(&state, &slug)?.0;
    Ok(Json(json!({
        "environment": environment,
        "warning": "Application rollback only. The database schema was not reverted; restoring a database backup is a separate destructive action."
    })))
}

#[derive(Deserialize)]
struct SecretBody {
    value: String,
}

async fn list_secrets(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if state.supervisor.store.get_environment(&slug)?.is_none() {
        return Err(ApiError::not_found(format!("unknown environment {slug}")));
    }
    let names = state.supervisor.list_secrets(&slug)?;
    Ok(Json(json!({ "secrets": names })))
}

async fn set_secret(
    State(state): State<AppState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Json(body): Json<SecretBody>,
) -> Result<StatusCode, ApiError> {
    if state.supervisor.store.get_environment(&slug)?.is_none() {
        return Err(ApiError::not_found(format!("unknown environment {slug}")));
    }
    if name.is_empty()
        || name.len() > 64
        || !name.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
        })
    {
        return Err(ApiError::bad_request(
            "secret name must be lower-case kebab-case",
        ));
    }
    state.supervisor.set_secret(&slug, &name, &body.value)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_secret(
    State(state): State<AppState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    if state.supervisor.store.get_environment(&slug)?.is_none() {
        return Err(ApiError::not_found(format!("unknown environment {slug}")));
    }
    if !state.supervisor.delete_secret(&slug, &name)? {
        return Err(ApiError::not_found("unknown secret"));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn get_component_config(
    State(state): State<AppState>,
    AxumPath((slug, component)): AxumPath<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let record = state
        .supervisor
        .store
        .get_environment(&slug)?
        .ok_or_else(|| ApiError::not_found(format!("unknown environment {slug}")))?;
    let config = record
        .document
        .component(&component)
        .map(|component| component.config.clone())
        .ok_or_else(|| ApiError::not_found(format!("unknown component {component}")))?;
    Ok(Json(
        serde_json::to_value(config).map_err(|error| ApiError::internal(error.into()))?,
    ))
}

async fn put_component_config(
    State(state): State<AppState>,
    AxumPath((slug, component)): AxumPath<(String, String)>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut record = state
        .supervisor
        .store
        .get_environment(&slug)?
        .ok_or_else(|| ApiError::not_found(format!("unknown environment {slug}")))?;
    let object = body
        .as_object()
        .ok_or_else(|| ApiError::bad_request("config must be a JSON object"))?;
    let Some(component_config) = record.document.components.get_mut(&component) else {
        return Err(ApiError::not_found(format!(
            "unknown component {component}"
        )));
    };
    component_config.config = object
        .iter()
        .filter(|(_, value)| {
            matches!(
                value,
                serde_json::Value::String(_)
                    | serde_json::Value::Number(_)
                    | serde_json::Value::Bool(_)
                    | serde_json::Value::Null
            )
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    state
        .supervisor
        .store
        .replace_environment(&record.document)?;
    Ok(Json(body))
}

async fn restart_environment(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
) -> Result<Json<EnvironmentView>, ApiError> {
    state.supervisor.stop_environment(&slug).await?;
    state.supervisor.start_environment(&slug).await?;
    view(&state, &slug)
}

async fn environment_status(
    State(state): State<AppState>,
    AxumPath(slug): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let status = state.supervisor.status(&slug)?;
    Ok(Json(
        serde_json::to_value(status).map_err(|error| ApiError::internal(error.into()))?,
    ))
}

#[derive(Deserialize)]
struct LogQuery {
    #[serde(default = "default_lines")]
    lines: usize,
}

fn default_lines() -> usize {
    200
}

async fn component_logs(
    State(state): State<AppState>,
    AxumPath((slug, component)): AxumPath<(String, String)>,
    Query(query): Query<LogQuery>,
) -> Result<Response, ApiError> {
    if state.supervisor.store.get_environment(&slug)?.is_none() {
        return Err(ApiError::not_found(format!("unknown environment {slug}")));
    }
    let lines = query.lines.clamp(1, 5000);
    let text = state.supervisor.tail_logs(&slug, &component, lines)?;
    Ok((
        StatusCode::OK,
        [("content-type", "text/plain; charset=utf-8")],
        text,
    )
        .into_response())
}

#[derive(Deserialize)]
struct ActivityQuery {
    #[serde(default = "default_activity_limit")]
    limit: usize,
    before: Option<i64>,
    category: Option<String>,
    severity: Option<String>,
}

fn default_activity_limit() -> usize {
    100
}

async fn activity(
    State(state): State<AppState>,
    Query(query): Query<ActivityQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let limit = query.limit.clamp(1, 500);
    let events: Vec<StoredEvent> = state.supervisor.store.list_event_history(
        limit,
        query.before,
        query.category.as_deref(),
        query.severity.as_deref(),
    )?;
    let total = state.supervisor.store.event_count()?;
    Ok(Json(json!({
        "events": events,
        "count": events.len(),
        "total": total,
    })))
}

async fn events(
    State(state): State<AppState>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let receiver = state.supervisor.subscribe();
    let stream = BroadcastStream::new(receiver).map(|item| {
        let event = match item {
            Ok(event) => Event::default()
                .event("launcher")
                .json_data(event)
                .unwrap_or_else(|_| Event::default().comment("encode error")),
            Err(_) => Event::default().comment("lagged"),
        };
        Ok::<_, Infallible>(event)
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

fn view(state: &AppState, slug: &str) -> Result<Json<EnvironmentView>, ApiError> {
    let record = state
        .supervisor
        .store
        .get_environment(slug)?
        .ok_or_else(|| ApiError::not_found(format!("unknown environment {slug}")))?;
    Ok(Json(EnvironmentView::from_record(
        &state.supervisor,
        record,
    )))
}

async fn handle_public(
    State(state): State<AppState>,
    ConnectInfo(address): ConnectInfo<SocketAddr>,
    request: axum::http::Request<Body>,
) -> Response {
    let path = request.uri().path().trim_start_matches('/').to_string();
    if path.is_empty() {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    let mut parts = path.splitn(3, '/');
    let slug = parts.next().unwrap_or_default();
    let component = parts.next().unwrap_or_default();
    let rest = parts.next().unwrap_or_default();

    if slug == "neosco-launcher" || slug.is_empty() || component.is_empty() {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    if crate::domain::validate_slug(slug).is_err() {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    let Some(record) = state.supervisor.store.get_environment(slug).ok().flatten() else {
        return (StatusCode::NOT_FOUND, "unknown environment").into_response();
    };

    let client_address = client_ip(address, request.headers(), &state.trusted_proxies);
    let now = Utc::now();
    let response_format = preferred_response_format(request.headers(), request.uri());
    let head = request.method() == Method::HEAD;
    if let Ok(Some(window)) = state
        .supervisor
        .maintenance_blocks(slug, now, client_address)
    {
        let message = maintenance_message(&window);
        return maintenance_response(MaintenanceReply {
            environment: slug,
            app: None,
            message: &message,
            starts_at: Some(&window.starts_at),
            ends_at: Some(&window.ends_at),
            retry_after: window.retry_after_seconds(now),
            format: response_format,
            head,
        });
    }

    let runtime_name = if state
        .supervisor
        .store
        .get_component(slug, component)
        .ok()
        .flatten()
        .is_some()
    {
        component.to_string()
    } else {
        match alias_component(&state, slug, component) {
            Some(name) => name,
            None => return (StatusCode::NOT_FOUND, "unknown component").into_response(),
        }
    };
    if let Ok(maintenance) = state.supervisor.app_maintenance(slug, &runtime_name) {
        if maintenance.is_active(now) && !maintenance.allows(client_address) {
            let message = maintenance
                .message
                .clone()
                .unwrap_or_else(|| "Application maintenance is in progress.".to_string());
            return maintenance_response(MaintenanceReply {
                environment: slug,
                app: Some(runtime_name.as_str()),
                message: &message,
                starts_at: maintenance.starts_at.as_deref(),
                ends_at: maintenance.ends_at.as_deref(),
                retry_after: maintenance.retry_after_seconds(now),
                format: response_format,
                head,
            });
        }
    }

    let Some(runtime) = state
        .supervisor
        .runtime_for(slug, &runtime_name)
        .ok()
        .flatten()
    else {
        return (StatusCode::NOT_FOUND, "unknown component").into_response();
    };

    if let Some(port) = runtime.port {
        let upstream_path = if rest.is_empty() {
            "/".to_string()
        } else {
            format!("/{rest}")
        };
        let public_prefix = format!("/{slug}/{component}");
        let client_ip = client_address.to_string();
        return proxy_request(
            ProxyContext {
                client: state.supervisor.client(),
                port,
                public_prefix: &public_prefix,
                upstream_path: &upstream_path,
                proxy_key: &state.supervisor.proxy_key,
                public_scheme: &state.supervisor.public_scheme,
                client_ip: &client_ip,
            },
            request,
        )
        .await;
    }

    if runtime.state != ComponentState::Serving {
        return (StatusCode::SERVICE_UNAVAILABLE, "component is not serving").into_response();
    }

    if rest == "runtime-config.json" {
        return Json(json!({
            "environment": slug,
            "component": component,
            "basePath": format!("/{slug}/{component}/"),
            "branding": record.document.client,
        }))
        .into_response();
    }

    let Some(artifact_dir) = runtime.artifact_dir else {
        return (StatusCode::NOT_FOUND, "component has no artifact").into_response();
    };
    let request_path = if rest.is_empty() {
        "/".to_string()
    } else {
        format!("/{rest}")
    };
    match static_runtime(Path::new(&artifact_dir)) {
        Ok((root, spa)) => {
            let base_path = format!("/{slug}/{component}/");
            serve_static(&root, &request_path, spa, Some(&base_path)).await
        }
        Err(error) => {
            tracing::warn!(%error, component, "static runtime lookup failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "invalid artifact").into_response()
        }
    }
}

fn static_runtime(artifact_dir: &Path) -> anyhow::Result<(PathBuf, bool)> {
    let manifest_path = artifact_dir.join("manifest.json");
    let text = std::fs::read_to_string(&manifest_path)?;
    let manifest: ArtifactManifest = serde_json::from_str(&text)?;
    match manifest.artifact.runtime {
        RuntimeSpec::Static { root, spa } => Ok((artifact_dir.join(root), spa)),
        RuntimeSpec::Process { .. } => anyhow::bail!("component is not static"),
    }
}

fn alias_component(state: &AppState, slug: &str, alias: &str) -> Option<String> {
    let wanted = format!("/{slug}/{alias}/");
    state
        .supervisor
        .store
        .list_apps(slug)
        .ok()?
        .into_iter()
        .find(|app| {
            app.settings
                .get("contextPath")
                .and_then(|value| value.as_str())
                == Some(wanted.as_str())
        })
        .map(|app| app.name)
}
