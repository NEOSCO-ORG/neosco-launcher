use std::env;
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{
    ConnectInfo, Extension, FromRequestParts, Path as AxumPath, Request, State,
    ws::WebSocketUpgrade,
};
use axum::http::header::{self, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperConnBuilder;
use hyper_util::service::TowerToHyperService;
use rand::RngCore as _;
use rand::rngs::OsRng;
use rustls_acme::ResolvesServerCertAcme;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{Notify, broadcast, watch};
use uuid::Uuid;

use crate::api::auth::{AuthMode, is_cookie_session_valid};
use crate::api::{ActivityStreamEvent, build_api_v1_router};
use crate::backups::BackupScheduler;
use crate::contracts::app::AppKind;
use crate::contracts::environment::DesiredState;
use crate::contracts::manifest::AppManifest;
use crate::db_tools::QueryCancellationRegistry;
use crate::deploy::DeployManager;
use crate::fleet::{
    FleetOverviewCollector, RelayAuthError, authenticate_relay_request,
    enforce_relay_depth_one_for_path, seed_relay_defaults_from_env,
};
use crate::maintenance::{MaintenanceScope, evaluate_maintenance_for_app};
use crate::observability::ObservabilityState;
use crate::observability::metrics::RouteKind;
use crate::observability::otel::load_otel_settings;
use crate::proxy::forward::{
    apply_security_response_headers, build_injected_proxy_headers, build_proxy_http_client,
    proxy_http_request, record_non_proxy_metrics, sample_request_body,
};
use crate::proxy::public_status::{collect_public_status, render_public_status_response};
use crate::proxy::router::{CanonicalRedirectMode, ResolvedRoute, RouteResolution, resolve_route};
use crate::proxy::tls::{
    TlsAcceptorHandle, http_to_https_redirect_response, maybe_serve_acme_http01,
};
use crate::proxy::ws::{
    StreamingConnectionRegistry, invalid_websocket_response, is_websocket_upgrade,
    proxy_websocket_upgrade,
};
use crate::security::{RequestTargetContext, SecurityError, SecurityService};
use crate::state::{StateStore, now_utc_rfc3339};
use crate::supervisor::adoption::ProcessRuntimeState;
use crate::supervisor::static_files::{StaticServeConfig, serve_static_request};
use crate::supervisor::{StaticAppSettings, SupervisorManager, load_app_manifest};
use crate::ui_assets;

pub const ADMIN_TOKEN_FILE_NAME: &str = "admin.token";
const ADMIN_TOKEN_ENV: &str = "NEOSCO_LAUNCHER_ADMIN_TOKEN";
const METRICS_PUBLIC_ENV: &str = "NEOSCO_METRICS_PUBLIC";

/// Errors returned while initializing the dual-listener HTTP/HTTPS server state.
#[derive(Debug, Error)]
pub enum ServerInitError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("state store error: {0}")]
    State(#[from] crate::state::StateError),

    #[error("security initialization error: {0}")]
    Security(#[from] SecurityError),
}

/// Shared runtime state for both the loopback admin listener and the public reverse-proxy listener.
#[derive(Clone)]
pub struct AppServerState {
    pub store: Arc<StateStore>,
    pub supervisor: Arc<SupervisorManager>,
    pub observability: Arc<ObservabilityState>,
    pub security: SecurityService,
    pub streams: Arc<StreamingConnectionRegistry>,
    pub deploy: Arc<DeployManager>,
    pub queries: Arc<QueryCancellationRegistry>,
    pub fleet_overview: Arc<FleetOverviewCollector>,
    pub activity_tx: broadcast::Sender<ActivityStreamEvent>,
    pub auth_mode: AuthMode,
    pub fleet_no_proxy: bool,
    pub http_client: reqwest::Client,
    pub admin_token_file: String,
    pub admin_token: String,
    pub public_admin_ui: bool,
    pub metrics_public: bool,
    pub tls_active: bool,
    pub acme_resolver: Option<Arc<ResolvesServerCertAcme>>,
    pub canonical_redirect_mode: CanonicalRedirectMode,
    pub shutdown_notify: Arc<Notify>,
    pub stop_apps_on_shutdown: Arc<AtomicBool>,
}

impl AppServerState {
    /// Initializes [`AppServerState`], creating/loading `<data>/admin.token` (mode `0600`) and
    /// loading `SecurityService`.
    pub async fn initialize(
        store: Arc<StateStore>,
        supervisor: Arc<SupervisorManager>,
        observability: Arc<ObservabilityState>,
        public_admin_ui_default: bool,
        tls_active: bool,
        acme_resolver: Option<Arc<ResolvesServerCertAcme>>,
    ) -> Result<Self, ServerInitError> {
        let (admin_token_file, admin_token) = ensure_admin_token_file(store.data_dir())?;
        let _ = seed_relay_defaults_from_env(&store).await;
        let security =
            SecurityService::load(Arc::clone(&store), Arc::clone(&observability)).await?;

        let master_key = observability.master_key_snapshot();
        if let Ok(otel_cfg) = load_otel_settings(store.pool(), &master_key).await
            && otel_cfg.enabled
            && let Err(err) = observability.apply_otel_settings(otel_cfg)
        {
            tracing::warn!(error = %err, "failed to apply persisted OpenTelemetry settings");
        }
        if let Ok(Some(rec)) = store.get_setting("logLevel").await
            && let Some(level) = rec.value.as_str()
        {
            let _ = observability.set_log_level(level);
        }

        let public_admin_ui = store
            .get_setting("publicAdminUi")
            .await?
            .and_then(|rec| rec.value.as_bool())
            .unwrap_or(public_admin_ui_default);

        let metrics_public = env::var(METRICS_PUBLIC_ENV)
            .ok()
            .and_then(|v| v.trim().parse::<bool>().ok())
            .unwrap_or(false);

        let canonical_redirect_mode = if let Some(rec) =
            store.get_setting("canonicalRedirectMode").await?
            && let Some(raw) = rec.value.as_str()
        {
            CanonicalRedirectMode::parse(raw)
        } else if let Ok(raw) = env::var("NEOSCO_CANONICAL_REDIRECT_MODE") {
            CanonicalRedirectMode::parse(&raw)
        } else {
            CanonicalRedirectMode::NotFound
        };

        let streams = Arc::new(StreamingConnectionRegistry::new());
        let deploy = Arc::new(DeployManager::new(
            Arc::clone(&store),
            Arc::clone(&supervisor),
            Arc::clone(&observability),
            Arc::clone(&streams),
        ));
        let (activity_tx, _) = broadcast::channel(512);

        Ok(Self {
            store,
            supervisor,
            observability,
            security,
            streams,
            deploy,
            queries: Arc::new(QueryCancellationRegistry::new()),
            fleet_overview: Arc::new(FleetOverviewCollector::new()),
            activity_tx,
            auth_mode: AuthMode::from_env(),
            fleet_no_proxy: false,
            http_client: build_proxy_http_client(),
            admin_token_file,
            admin_token,
            public_admin_ui,
            metrics_public,
            tls_active,
            acme_resolver,
            canonical_redirect_mode,
            shutdown_notify: Arc::new(Notify::new()),
            stop_apps_on_shutdown: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn with_auth_mode(mut self, mode: AuthMode) -> Self {
        self.auth_mode = mode;
        self
    }

    pub fn with_deploy(mut self, deploy: Arc<DeployManager>) -> Self {
        self.deploy = deploy;
        self
    }

    pub fn with_fleet_no_proxy(mut self, no_proxy: bool) -> Self {
        self.fleet_no_proxy = no_proxy;
        self
    }
}

/// Ensures `<data_dir>/admin.token` exists with restrictive mode `0600` on Unix and returns
/// `(path_string, token_value)`.
pub fn ensure_admin_token_file(data_dir: &Path) -> io::Result<(String, String)> {
    fs::create_dir_all(data_dir)?;
    let token_path = data_dir.join(ADMIN_TOKEN_FILE_NAME);

    if token_path.exists() {
        let raw = fs::read_to_string(&token_path)?;
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            enforce_owner_only_permissions(&token_path)?;
            return Ok((token_path.display().to_string(), trimmed.to_owned()));
        }
    }

    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let token = hex::encode(bytes);
    write_restricted_token_file(&token_path, token.as_bytes())?;
    Ok((token_path.display().to_string(), token))
}

fn write_restricted_token_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        enforce_owner_only_permissions(path)?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let mut f = fs::File::create(path)?;
        f.write_all(bytes)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        Ok(())
    }
}

fn enforce_owner_only_permissions(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o600);
        fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Verifies an incoming admin token (`Authorization: Bearer <token>` or `X-Neosco-Admin-Token`)
/// against the local token file value and optional `NEOSCO_LAUNCHER_ADMIN_TOKEN`.
pub fn verify_admin_token(headers: &HeaderMap, file_token: &str) -> bool {
    let presented = extract_presented_token(headers);
    let Some(candidate) = presented else {
        return false;
    };

    if constant_time_str_eq(candidate, file_token) {
        return true;
    }

    if let Ok(env_token) = env::var(ADMIN_TOKEN_ENV) {
        let trimmed = env_token.trim();
        if !trimmed.is_empty() && constant_time_str_eq(candidate, trimmed) {
            return true;
        }
    }

    false
}

fn extract_presented_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = auth.trim();
        if let Some(rest) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            let tok = rest.trim();
            if !tok.is_empty() {
                return Some(tok);
            }
        }
    }

    if let Some(tok) = headers
        .get("x-neosco-admin-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(tok);
    }

    None
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    if a_bytes.len() != b_bytes.len() {
        return false;
    }
    bool::from(a_bytes.ct_eq(b_bytes))
}

#[derive(Clone)]
struct SimpleServerState {
    store: Arc<StateStore>,
}

/// Lightweight synchronous router for simple probe/UI unit tests (backwards-compatible with Step 1).
pub fn build_router(store: Arc<StateStore>) -> Router {
    Router::new()
        .route("/neosco-launcher/healthz", get(simple_healthz))
        .route("/neosco-launcher/readyz", get(simple_readyz))
        .route("/neosco-launcher", get(ui_assets::serve_index))
        .route("/neosco-launcher/", get(ui_assets::serve_index))
        .route("/neosco-launcher/{*path}", get(ui_assets::serve_asset))
        .with_state(SimpleServerState { store })
}

async fn simple_healthz() -> StatusCode {
    StatusCode::OK
}

async fn simple_readyz(State(state): State<SimpleServerState>) -> StatusCode {
    match state.store.check_ready().await {
        Ok(()) => StatusCode::OK,
        Err(err) => {
            tracing::warn!(error = %err, "readiness probe failed");
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

/// Builds the full Axum router for the loopback admin listener (`127.0.0.1:<admin-port>`).
pub fn build_admin_router(state: AppServerState) -> Router {
    let api_router = build_api_v1_router(state.clone(), true);
    Router::new()
        .route("/neosco-launcher/healthz", get(admin_healthz))
        .route("/neosco-launcher/readyz", get(admin_readyz))
        .route("/neosco-launcher/status", get(admin_status))
        .route("/neosco-launcher/metrics", get(admin_metrics))
        .nest("/neosco-launcher/api/v1", api_router)
        .route("/neosco-launcher/tools", get(ui_assets::serve_index))
        .route("/neosco-launcher", get(ui_assets::serve_index))
        .route("/neosco-launcher/", get(ui_assets::serve_index))
        .route("/neosco-launcher/{*path}", get(admin_ui_asset))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            admin_entry_guard_middleware,
        ))
        .with_state(state)
}

async fn admin_entry_guard_middleware(
    State(state): State<AppServerState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let start = Instant::now();
    let peer_ip = extract_peer_ip(&req);
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let headers = req.headers().clone();

    if let Err(resp) = state
        .security
        .evaluate_entry_guards(peer_ip, &headers, &path, true, false, true)
        .await
    {
        return resp;
    }

    let route_kind = if path == "/neosco-launcher/status" {
        RouteKind::status
    } else {
        RouteKind::admin
    };

    let resp = next.run(req).await;
    record_non_proxy_metrics(
        &state.observability,
        "_launcher",
        "_admin",
        route_kind,
        &method,
        resp.status(),
        start.elapsed(),
    );
    resp
}

async fn admin_healthz() -> StatusCode {
    StatusCode::OK
}

async fn admin_readyz(State(state): State<AppServerState>) -> StatusCode {
    match state.store.check_ready().await {
        Ok(()) => StatusCode::OK,
        Err(err) => {
            tracing::warn!(error = %err, "readiness probe failed");
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

async fn admin_status(State(state): State<AppServerState>, req: Request<Body>) -> Response {
    let query = req.uri().query().map(str::to_owned);
    let headers = req.headers().clone();
    match collect_public_status(&state.store, &state.supervisor).await {
        Ok(payload) => render_public_status_response(&payload, query.as_deref(), &headers),
        Err(err) => {
            tracing::error!(error = %err, "failed to collect public status");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn admin_metrics(State(state): State<AppServerState>, headers: HeaderMap) -> Response {
    let is_public = state.metrics_public
        || state
            .store
            .get_setting("metricsPublic")
            .await
            .ok()
            .flatten()
            .and_then(|r| r.value.as_bool())
            .unwrap_or(false);

    if !is_public && !verify_admin_token(&headers, &state.admin_token) {
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(header::WWW_AUTHENTICATE, "Bearer realm=\"neosco-launcher\"")
            .body(Body::from("admin token required"))
            .unwrap_or_else(|_| StatusCode::UNAUTHORIZED.into_response());
    }

    let body = state.observability.prometheus_text();
    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn admin_ui_asset(AxumPath(path): AxumPath<String>) -> Response {
    ui_assets::serve_asset(AxumPath(path)).await
}

#[derive(Clone)]
struct PublicRouterState {
    server: AppServerState,
    api_router: Router,
}

/// Builds the Axum router for the public listener (`:80`/`:443`/`:8080`), enforcing full SecOps
/// guards, §6 domain/alias/fallback routing, static SPA serving, HTTP/SSE proxy, and WebSockets.
pub fn build_public_router(state: AppServerState) -> Router {
    let api_router = Router::new()
        .nest(
            "/neosco-launcher/api/v1",
            build_api_v1_router(state.clone(), false),
        )
        .with_state(state.clone());
    let pub_state = PublicRouterState {
        server: state,
        api_router,
    };
    Router::new()
        .route("/", any(public_dispatch))
        .route("/{*path}", any(public_dispatch))
        .with_state(pub_state)
}

/// Builds an HTTP-to-HTTPS redirect router for port 80 when TLS is active, keeping
/// `/.well-known/acme-challenge/`, `/neosco-launcher/healthz`, and `/neosco-launcher/readyz` open.
pub fn build_http_redirect_router(state: AppServerState, https_port: Option<u16>) -> Router {
    Router::new().fallback(move |req: Request<Body>| {
        let state = state.clone();
        async move {
            let path = req.uri().path().to_owned();
            if path.starts_with("/.well-known/acme-challenge/")
                && let Some(resp) = maybe_serve_acme_http01(state.acme_resolver.as_ref(), &path)
            {
                return resp;
            }
            if path == "/neosco-launcher/healthz" {
                return StatusCode::OK.into_response();
            }
            if path == "/neosco-launcher/readyz" {
                return match state.store.check_ready().await {
                    Ok(()) => StatusCode::OK.into_response(),
                    Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                };
            }
            if let Some(redirect) =
                http_to_https_redirect_response(req.headers(), req.uri(), https_port)
            {
                return redirect;
            }
            StatusCode::NOT_FOUND.into_response()
        }
    })
}

async fn public_dispatch(
    State(pub_state): State<PublicRouterState>,
    req: Request<Body>,
) -> Response {
    let state = &pub_state.server;
    let start = Instant::now();
    let peer_ip = extract_peer_ip(&req);

    let Some(_conn_permit) = state.security.try_acquire_connection(peer_ip) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "too many concurrent connections",
        )
            .into_response();
    };

    let (mut parts, body) = req.into_parts();
    let method = parts.method.clone();
    let uri = parts.uri.clone();
    let path = uri.path().to_owned();
    let query = uri.query().map(str::to_owned);
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());
    let headers = parts.headers.clone();

    let is_valid_relay = false;
    let is_admin_session = false;

    let resolved = match state
        .security
        .evaluate_entry_guards(
            peer_ip,
            &headers,
            &path,
            false,
            is_valid_relay,
            is_admin_session,
        )
        .await
    {
        Ok(ctx) => ctx,
        Err(resp) => {
            record_non_proxy_metrics(
                &state.observability,
                "_launcher",
                "_guard",
                RouteKind::admin,
                &method,
                resp.status(),
                start.elapsed(),
            );
            return resp;
        }
    };

    let Some(_inflight_permit) = state.security.try_acquire_in_flight(resolved.client_ip) else {
        let req_id = Uuid::new_v4().to_string();
        let resp = state
            .security
            .render_error_response(
                StatusCode::TOO_MANY_REQUESTS,
                None,
                None,
                "Too Many Requests",
                "Concurrent in-flight request limit exceeded.",
                &req_id,
                Some(1),
                &headers,
            )
            .await;
        record_non_proxy_metrics(
            &state.observability,
            "_launcher",
            "_guard",
            RouteKind::admin,
            &method,
            resp.status(),
            start.elapsed(),
        );
        return resp;
    };

    if path.starts_with("/.well-known/acme-challenge/") {
        let resp = maybe_serve_acme_http01(state.acme_resolver.as_ref(), &path)
            .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
        record_non_proxy_metrics(
            &state.observability,
            "_launcher",
            "_acme",
            RouteKind::admin,
            &method,
            resp.status(),
            start.elapsed(),
        );
        return resp;
    }

    let envs = match state.store.list_environments().await {
        Ok(v) => v,
        Err(err) => {
            tracing::error!(error = %err, "failed to load environments for routing");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    let mut all_apps = Vec::new();
    for env in &envs {
        match state.store.list_apps(&env.slug).await {
            Ok(mut apps) => all_apps.append(&mut apps),
            Err(err) => {
                tracing::error!(error = %err, env = %env.slug, "failed to load apps for routing");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        }
    }

    let default_env = state
        .store
        .get_setting("defaultEnvironment")
        .await
        .ok()
        .flatten()
        .and_then(|rec| rec.value.as_str().map(str::to_owned));

    let canonical_mode = state
        .store
        .get_setting("canonicalRedirectMode")
        .await
        .ok()
        .flatten()
        .and_then(|rec| rec.value.as_str().map(CanonicalRedirectMode::parse))
        .unwrap_or(state.canonical_redirect_mode);

    let host_header = headers.get(header::HOST).and_then(|v| v.to_str().ok());

    match resolve_route(
        host_header,
        &path_and_query,
        &envs,
        &all_apps,
        default_env.as_deref(),
        canonical_mode,
    ) {
        RouteResolution::Reserved => {
            handle_reserved_public_route(
                &pub_state,
                &resolved,
                peer_ip,
                parts,
                body,
                &method,
                &path,
                query.as_deref(),
                &headers,
                start,
            )
            .await
        }
        RouteResolution::CanonicalRedirect { location } => {
            let resp = Response::builder()
                .status(StatusCode::MOVED_PERMANENTLY)
                .header(header::LOCATION, location)
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::MOVED_PERMANENTLY.into_response());
            record_non_proxy_metrics(
                &state.observability,
                "_launcher",
                "_redirect",
                RouteKind::admin,
                &method,
                resp.status(),
                start.elapsed(),
            );
            resp
        }
        RouteResolution::NotFound => {
            let req_id = Uuid::new_v4().to_string();
            let resp = state
                .security
                .render_error_response(
                    StatusCode::NOT_FOUND,
                    None,
                    None,
                    "Not Found",
                    "The requested route was not found.",
                    &req_id,
                    None,
                    &headers,
                )
                .await;
            record_non_proxy_metrics(
                &state.observability,
                "_launcher",
                "_not_found",
                RouteKind::fallback,
                &method,
                resp.status(),
                start.elapsed(),
            );
            resp
        }
        RouteResolution::Matched(route) => {
            handle_matched_app_route(
                state,
                &resolved,
                &route,
                &mut parts,
                body,
                method,
                &path,
                query.as_deref(),
                &headers,
                start,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_reserved_public_route(
    pub_state: &PublicRouterState,
    resolved: &crate::security::ResolvedClientContext,
    peer_ip: IpAddr,
    mut parts: axum::http::request::Parts,
    body: Body,
    method: &Method,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
    start: Instant,
) -> Response {
    let state = &pub_state.server;
    if path == "/neosco-launcher/healthz" {
        record_non_proxy_metrics(
            &state.observability,
            "_launcher",
            "_healthz",
            RouteKind::admin,
            method,
            StatusCode::OK,
            start.elapsed(),
        );
        return StatusCode::OK.into_response();
    }

    if path == "/neosco-launcher/readyz" {
        let status = match state.store.check_ready().await {
            Ok(()) => StatusCode::OK,
            Err(_) => StatusCode::SERVICE_UNAVAILABLE,
        };
        record_non_proxy_metrics(
            &state.observability,
            "_launcher",
            "_readyz",
            RouteKind::admin,
            method,
            status,
            start.elapsed(),
        );
        return status.into_response();
    }

    if path == "/neosco-launcher/status" {
        let resp = match collect_public_status(&state.store, &state.supervisor).await {
            Ok(payload) => render_public_status_response(&payload, query, headers),
            Err(err) => {
                tracing::error!(error = %err, "failed to collect public status");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        };
        record_non_proxy_metrics(
            &state.observability,
            "_launcher",
            "_status",
            RouteKind::status,
            method,
            resp.status(),
            start.elapsed(),
        );
        return resp;
    }

    if path == "/neosco-launcher/metrics" {
        let req_id = Uuid::new_v4().to_string();
        let resp = state
            .security
            .render_error_response(
                StatusCode::NOT_FOUND,
                None,
                None,
                "Not Found",
                "Metrics are only exposed on the loopback admin listener.",
                &req_id,
                None,
                headers,
            )
            .await;
        record_non_proxy_metrics(
            &state.observability,
            "_launcher",
            "_metrics",
            RouteKind::admin,
            method,
            resp.status(),
            start.elapsed(),
        );
        return resp;
    }

    if path == "/neosco-launcher/api/v1/public/status" {
        let target = RequestTargetContext {
            env_slug: None,
            app_name: None,
            is_admin_listener: false,
            is_admin_authenticated: false,
            is_valid_relay: false,
            is_bypassed_probe_or_acme: false,
            maintenance_active: false,
            maintenance_scope: None,
            maintenance_message: None,
            maintenance_retry_after: None,
            maintenance_allowed_ips: &[],
            tls_active: state.tls_active,
        };
        let outcome = match state
            .security
            .evaluate_stages(resolved, &target, method, path, query, headers, None)
            .await
        {
            Ok(o) => o,
            Err(resp) => return resp,
        };
        parts.extensions.insert(resolved.clone());
        let mut resp =
            dispatch_into_router(&pub_state.api_router, Request::from_parts(parts, body)).await;
        apply_security_response_headers(resp.headers_mut(), &outcome);
        record_non_proxy_metrics(
            &state.observability,
            "_launcher",
            "_status",
            RouteKind::status,
            method,
            resp.status(),
            start.elapsed(),
        );
        return resp;
    }

    let public_admin_ui = state
        .store
        .get_setting("publicAdminUi")
        .await
        .ok()
        .flatten()
        .and_then(|r| r.value.as_bool())
        .unwrap_or(state.public_admin_ui);

    let is_api_v1 =
        path == "/neosco-launcher/api/v1" || path.starts_with("/neosco-launcher/api/v1/");

    if is_api_v1 {
        let has_bearer = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.trim().to_ascii_lowercase().starts_with("bearer "));

        // Check spoke remote relay auth even when `publicAdminUi == false`.
        if has_bearer && !verify_admin_token(headers, &state.admin_token) {
            match authenticate_relay_request(
                &state.store,
                &state.security,
                headers,
                peer_ip,
                method,
                path,
            )
            .await
            {
                Ok(relay_principal) => {
                    if let Err(resp) = enforce_relay_depth_one_for_path(true, path) {
                        record_non_proxy_metrics(
                            &state.observability,
                            "_launcher",
                            "_relay",
                            RouteKind::admin,
                            method,
                            resp.status(),
                            start.elapsed(),
                        );
                        return resp;
                    }
                    let target = RequestTargetContext {
                        env_slug: None,
                        app_name: None,
                        is_admin_listener: false,
                        is_admin_authenticated: false,
                        is_valid_relay: true,
                        is_bypassed_probe_or_acme: false,
                        maintenance_active: false,
                        maintenance_scope: None,
                        maintenance_message: None,
                        maintenance_retry_after: None,
                        maintenance_allowed_ips: &[],
                        tls_active: state.tls_active,
                    };
                    let outcome = match state
                        .security
                        .evaluate_stages(resolved, &target, method, path, query, headers, None)
                        .await
                    {
                        Ok(o) => o,
                        Err(resp) => return resp,
                    };
                    parts.extensions.insert(resolved.clone());
                    parts.extensions.insert(relay_principal);
                    let mut resp = dispatch_into_router(
                        &pub_state.api_router,
                        Request::from_parts(parts, body),
                    )
                    .await;
                    apply_security_response_headers(resp.headers_mut(), &outcome);
                    record_non_proxy_metrics(
                        &state.observability,
                        "_launcher",
                        "_relay",
                        RouteKind::admin,
                        method,
                        resp.status(),
                        start.elapsed(),
                    );
                    return resp;
                }
                Err(RelayAuthError::Disabled) if !public_admin_ui => {
                    let req_id = Uuid::new_v4().to_string();
                    let resp = state
                        .security
                        .render_error_response(
                            StatusCode::NOT_FOUND,
                            None,
                            None,
                            "Not Found",
                            "Public admin UI and remote relay are disabled.",
                            &req_id,
                            None,
                            headers,
                        )
                        .await;
                    record_non_proxy_metrics(
                        &state.observability,
                        "_launcher",
                        "_admin",
                        RouteKind::admin,
                        method,
                        resp.status(),
                        start.elapsed(),
                    );
                    return resp;
                }
                Err(RelayAuthError::Disabled) => {}
                Err(err) => {
                    let resp = err.into_response();
                    record_non_proxy_metrics(
                        &state.observability,
                        "_launcher",
                        "_relay",
                        RouteKind::admin,
                        method,
                        resp.status(),
                        start.elapsed(),
                    );
                    return resp;
                }
            }
        }
    }

    if !public_admin_ui {
        let req_id = Uuid::new_v4().to_string();
        let resp = state
            .security
            .render_error_response(
                StatusCode::NOT_FOUND,
                None,
                None,
                "Not Found",
                "Public admin UI is disabled.",
                &req_id,
                None,
                headers,
            )
            .await;
        record_non_proxy_metrics(
            &state.observability,
            "_launcher",
            "_admin",
            RouteKind::admin,
            method,
            resp.status(),
            start.elapsed(),
        );
        return resp;
    }

    if !state
        .security
        .check_admin_ip_allowed(resolved.client_ip)
        .await
    {
        let req_id = Uuid::new_v4().to_string();
        let resp = state
            .security
            .render_error_response(
                StatusCode::FORBIDDEN,
                None,
                None,
                "Forbidden",
                "Admin access is not allowed from your IP address.",
                &req_id,
                None,
                headers,
            )
            .await;
        record_non_proxy_metrics(
            &state.observability,
            "_launcher",
            "_admin",
            RouteKind::admin,
            method,
            resp.status(),
            start.elapsed(),
        );
        return resp;
    }

    let is_admin_authenticated = if is_api_v1 {
        verify_admin_token(headers, &state.admin_token)
            || is_cookie_session_valid(state, headers).await
    } else {
        false
    };

    let target = RequestTargetContext {
        env_slug: None,
        app_name: None,
        is_admin_listener: false,
        is_admin_authenticated,
        is_valid_relay: false,
        is_bypassed_probe_or_acme: false,
        maintenance_active: false,
        maintenance_scope: None,
        maintenance_message: None,
        maintenance_retry_after: None,
        maintenance_allowed_ips: &[],
        tls_active: state.tls_active,
    };

    let outcome = match state
        .security
        .evaluate_stages(resolved, &target, method, path, query, headers, None)
        .await
    {
        Ok(o) => o,
        Err(resp) => {
            record_non_proxy_metrics(
                &state.observability,
                "_launcher",
                "_admin",
                RouteKind::admin,
                method,
                resp.status(),
                start.elapsed(),
            );
            return resp;
        }
    };

    let mut resp = if is_api_v1 {
        parts.extensions.insert(resolved.clone());
        dispatch_into_router(&pub_state.api_router, Request::from_parts(parts, body)).await
    } else if path == "/neosco-launcher"
        || path == "/neosco-launcher/"
        || path == "/neosco-launcher/tools"
    {
        ui_assets::serve_index().await
    } else if let Some(rest) = path.strip_prefix("/neosco-launcher/") {
        if rest == "api" || rest.starts_with("api/") {
            StatusCode::NOT_FOUND.into_response()
        } else {
            ui_assets::serve_asset(AxumPath(rest.to_owned())).await
        }
    } else {
        StatusCode::NOT_FOUND.into_response()
    };

    apply_security_response_headers(resp.headers_mut(), &outcome);
    record_non_proxy_metrics(
        &state.observability,
        "_launcher",
        "_admin",
        RouteKind::admin,
        method,
        resp.status(),
        start.elapsed(),
    );
    resp
}

async fn dispatch_into_router(router: &Router, req: Request<Body>) -> Response {
    let mut svc = router.clone();
    let _ = std::future::poll_fn(|cx| {
        <Router as tower::Service<Request<Body>>>::poll_ready(&mut svc, cx)
    })
    .await;
    <Router as tower::Service<Request<Body>>>::call(&mut svc, req)
        .await
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[allow(clippy::too_many_arguments)]
async fn handle_matched_app_route(
    state: &AppServerState,
    resolved: &crate::security::ResolvedClientContext,
    route: &ResolvedRoute,
    parts: &mut axum::http::request::Parts,
    body: Body,
    method: Method,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
    start: Instant,
) -> Response {
    let env_slug = route.environment.slug.as_str();
    let app_name = route.app.name.as_str();

    let maint = match evaluate_maintenance_for_app(
        &state.store,
        env_slug,
        app_name,
        Some(resolved.client_ip),
    )
    .await
    {
        Ok(m) => m,
        Err(err) => {
            tracing::warn!(env = %env_slug, app = %app_name, error = %err, "failed to evaluate maintenance");
            crate::maintenance::MaintenanceDecision::inactive()
        }
    };
    let target = RequestTargetContext {
        env_slug: Some(env_slug),
        app_name: Some(app_name),
        is_admin_listener: false,
        is_admin_authenticated: false,
        is_valid_relay: false,
        is_bypassed_probe_or_acme: false,
        maintenance_active: maint.active,
        maintenance_scope: maint.scope.map(MaintenanceScope::as_str),
        maintenance_message: maint.message.as_deref(),
        maintenance_retry_after: maint.retry_after_seconds,
        maintenance_allowed_ips: &maint.allowed_ips,
        tls_active: state.tls_active,
    };

    let is_ws = method == Method::GET && is_websocket_upgrade(headers);
    let global_cfg = state.security.global_config().await;

    let sampled = if is_ws || matches!(method, Method::GET | Method::HEAD) {
        None
    } else {
        match sample_request_body(
            headers,
            body,
            global_cfg.max_inspect_body_bytes,
            Duration::from_secs(global_cfg.slow_body_timeout_secs),
        )
        .await
        {
            Ok(s) => Some(s),
            Err(status) => {
                let req_id = Uuid::new_v4().to_string();
                let resp = state
                    .security
                    .render_error_response(
                        status,
                        Some(env_slug),
                        Some(app_name),
                        "Request Error",
                        "Failed to read request body.",
                        &req_id,
                        None,
                        headers,
                    )
                    .await;
                record_non_proxy_metrics(
                    &state.observability,
                    env_slug,
                    app_name,
                    route.route_kind,
                    &method,
                    resp.status(),
                    start.elapsed(),
                );
                return resp;
            }
        }
    };

    let body_sample_slice = sampled
        .as_ref()
        .filter(|s| !s.sample.is_empty())
        .map(|s| s.sample.as_ref());

    let mut outcome = match state
        .security
        .evaluate_stages(
            resolved,
            &target,
            &method,
            path,
            query,
            headers,
            body_sample_slice,
        )
        .await
    {
        Ok(o) => o,
        Err(resp) => {
            record_non_proxy_metrics(
                &state.observability,
                env_slug,
                app_name,
                route.route_kind,
                &method,
                resp.status(),
                start.elapsed(),
            );
            return resp;
        }
    };

    if let Some(preflight) = outcome.preflight_response.take() {
        record_non_proxy_metrics(
            &state.observability,
            env_slug,
            app_name,
            route.route_kind,
            &method,
            preflight.status(),
            start.elapsed(),
        );
        return preflight;
    }

    match route.app.kind {
        AppKind::Database => {
            let req_id = Uuid::new_v4().to_string();
            let resp = state
                .security
                .render_error_response(
                    StatusCode::NOT_FOUND,
                    Some(env_slug),
                    Some(app_name),
                    "Not Found",
                    "Database apps do not accept public traffic.",
                    &req_id,
                    None,
                    headers,
                )
                .await;
            record_non_proxy_metrics(
                &state.observability,
                env_slug,
                app_name,
                route.route_kind,
                &method,
                resp.status(),
                start.elapsed(),
            );
            resp
        }
        AppKind::Static => {
            if route.environment.desired_state != DesiredState::Running
                || route.app.desired_state != DesiredState::Running
            {
                let req_id = Uuid::new_v4().to_string();
                let mut resp = state
                    .security
                    .render_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        Some(env_slug),
                        Some(app_name),
                        "Service Unavailable",
                        "Application is currently stopped.",
                        &req_id,
                        None,
                        headers,
                    )
                    .await;
                apply_security_response_headers(resp.headers_mut(), &outcome);
                record_non_proxy_metrics(
                    &state.observability,
                    env_slug,
                    app_name,
                    route.route_kind,
                    &method,
                    resp.status(),
                    start.elapsed(),
                );
                return resp;
            }

            let static_settings = StaticAppSettings::from_app(&route.app).unwrap_or_default();
            let root_dir = resolve_static_root_dir(
                state.store.data_dir(),
                env_slug,
                app_name,
                &static_settings,
            );
            let cfg = StaticServeConfig {
                root_dir,
                spa: static_settings.spa,
                env_slug: env_slug.to_owned(),
                app_name: app_name.to_owned(),
            };

            let mut resp =
                serve_static_request(&cfg, &route.matched_prefix, &route.upstream_path).await;
            if (resp.status().is_client_error() || resp.status().is_server_error())
                && let Some(intercepted) = state
                    .security
                    .maybe_intercept_upstream_error(
                        env_slug,
                        app_name,
                        resp.status(),
                        headers,
                        resp.headers(),
                    )
                    .await
            {
                resp = intercepted;
            }
            apply_security_response_headers(resp.headers_mut(), &outcome);
            record_non_proxy_metrics(
                &state.observability,
                env_slug,
                app_name,
                route.route_kind,
                &method,
                resp.status(),
                start.elapsed(),
            );
            resp
        }
        AppKind::Process => {
            let Some(snap) = state.supervisor.get_app_runtime(&route.app.id) else {
                let req_id = Uuid::new_v4().to_string();
                let mut resp = state
                    .security
                    .render_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        Some(env_slug),
                        Some(app_name),
                        "Service Unavailable",
                        "Application is not running.",
                        &req_id,
                        None,
                        headers,
                    )
                    .await;
                apply_security_response_headers(resp.headers_mut(), &outcome);
                record_non_proxy_metrics(
                    &state.observability,
                    env_slug,
                    app_name,
                    route.route_kind,
                    &method,
                    resp.status(),
                    start.elapsed(),
                );
                return resp;
            };

            let Some(port) = snap.port.filter(|_| {
                matches!(
                    snap.state,
                    ProcessRuntimeState::Running | ProcessRuntimeState::Unhealthy
                )
            }) else {
                let req_id = Uuid::new_v4().to_string();
                let mut resp = state
                    .security
                    .render_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        Some(env_slug),
                        Some(app_name),
                        "Service Unavailable",
                        "Application upstream port is unavailable.",
                        &req_id,
                        None,
                        headers,
                    )
                    .await;
                apply_security_response_headers(resp.headers_mut(), &outcome);
                record_non_proxy_metrics(
                    &state.observability,
                    env_slug,
                    app_name,
                    route.route_kind,
                    &method,
                    resp.status(),
                    start.elapsed(),
                );
                return resp;
            };

            if is_ws {
                let ws_upgrade = match WebSocketUpgrade::from_request_parts(parts, &()).await {
                    Ok(ws) => ws,
                    Err(_) => return invalid_websocket_response(),
                };
                let injected = build_injected_proxy_headers(
                    resolved,
                    headers,
                    state.tls_active,
                    &route.forwarded_prefix,
                );
                match proxy_websocket_upgrade(
                    ws_upgrade,
                    env_slug,
                    app_name,
                    port,
                    &route.upstream_path_and_query,
                    headers,
                    &injected,
                    Arc::clone(&state.streams),
                )
                .await
                {
                    Ok(mut resp) => {
                        apply_security_response_headers(resp.headers_mut(), &outcome);
                        record_non_proxy_metrics(
                            &state.observability,
                            env_slug,
                            app_name,
                            route.route_kind,
                            &method,
                            resp.status(),
                            start.elapsed(),
                        );
                        resp
                    }
                    Err(err) => {
                        tracing::warn!(env = %env_slug, app = %app_name, error = %err, "WebSocket proxy failed");
                        let req_id = Uuid::new_v4().to_string();
                        let mut resp = state
                            .security
                            .render_error_response(
                                StatusCode::BAD_GATEWAY,
                                Some(env_slug),
                                Some(app_name),
                                "Bad Gateway",
                                "Failed to connect WebSocket upstream.",
                                &req_id,
                                None,
                                headers,
                            )
                            .await;
                        apply_security_response_headers(resp.headers_mut(), &outcome);
                        record_non_proxy_metrics(
                            &state.observability,
                            env_slug,
                            app_name,
                            route.route_kind,
                            &method,
                            resp.status(),
                            start.elapsed(),
                        );
                        resp
                    }
                }
            } else {
                let body_for_proxy = sampled.unwrap_or(crate::proxy::forward::SampledBody {
                    sample: bytes::Bytes::new(),
                    remaining: None,
                    total_exact_len: Some(0),
                });
                proxy_http_request(
                    &state.http_client,
                    &state.security,
                    &state.observability,
                    &state.streams,
                    resolved,
                    route,
                    outcome,
                    method,
                    headers,
                    body_for_proxy,
                    port,
                    state.tls_active,
                )
                .await
            }
        }
    }
}

fn resolve_static_root_dir(
    data_dir: &Path,
    env_slug: &str,
    app_name: &str,
    settings: &StaticAppSettings,
) -> PathBuf {
    let app_base = data_dir.join("apps").join(env_slug).join(app_name);
    if settings.is_unmanaged()
        && let Some(ref local) = settings.local_path
    {
        let p = PathBuf::from(local);
        return if p.is_absolute() { p } else { app_base.join(p) };
    }

    let current_dir = app_base.join("current");
    if let Ok(Some(AppManifest::Static(manifest))) = load_app_manifest(&current_dir) {
        return current_dir.join(manifest.root);
    }
    current_dir
}

fn extract_peer_ip(req: &Request<Body>) -> IpAddr {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

/// Binds a TCP listener on `addr` and returns both the resolved address and listener.
pub async fn bind_listener(addr: SocketAddr) -> io::Result<(SocketAddr, TcpListener)> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    Ok((local_addr, listener))
}

/// Serves the legacy lightweight router until a shutdown signal is received.
pub async fn serve(listener: TcpListener, store: Arc<StateStore>) -> io::Result<()> {
    axum::serve(listener, build_router(store))
        .with_graceful_shutdown(shutdown_signal())
        .await
}

/// Serves an Axum [`Router`] with `ConnectInfo<SocketAddr>` over plain TCP until `shutdown` resolves.
pub async fn serve_plain_with_connect_info(
    listener: TcpListener,
    router: Router,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}

/// Serves an Axum [`Router`] over TLS (`TlsAcceptorHandle`, supporting both Manual PEM hot-reload
/// and `rustls-acme` TLS-ALPN-01) with `ConnectInfo<SocketAddr>` injected for every peer.
pub async fn serve_tls_with_connect_info(
    listener: TcpListener,
    router: Router,
    acceptor: TlsAcceptorHandle,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    let builder = Arc::new(HyperConnBuilder::new(TokioExecutor::new()));

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (tcp_stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "TLS TCP accept error");
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let router = router.clone();
                let builder = Arc::clone(&builder);

                tokio::spawn(async move {
                    let tls_stream = match acceptor.accept(tcp_stream).await {
                        Ok(s) => s,
                        Err(err) => {
                            tracing::debug!(peer = %peer_addr, error = %err, "TLS handshake failed");
                            return;
                        }
                    };
                    let io = TokioIo::new(tls_stream);
                    let svc = router.layer(Extension(ConnectInfo(peer_addr))).into_service();
                    let hyper_svc = TowerToHyperService::new(svc);
                    if let Err(err) = builder.serve_connection_with_upgrades(io, hyper_svc).await {
                        tracing::debug!(peer = %peer_addr, error = %err, "TLS HTTP connection closed");
                    }
                });
            }
        }
    }

    Ok(())
}

/// Serves both the loopback admin listener and optional public listener (plain HTTP or TLS) until
/// `SIGTERM`/`SIGINT`.
pub async fn serve_dual(
    admin_listener: TcpListener,
    public_listener: Option<TcpListener>,
    http_redirect_listener: Option<(TcpListener, Option<u16>)>,
    tls_acceptor: Option<TlsAcceptorHandle>,
    state: AppServerState,
) -> io::Result<()> {
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let admin_router = build_admin_router(state.clone());
    let mut admin_rx = shutdown_rx.clone();
    let admin_fut = serve_plain_with_connect_info(admin_listener, admin_router, async move {
        while !*admin_rx.borrow() {
            if admin_rx.changed().await.is_err() {
                break;
            }
        }
    });

    let public_handle = public_listener.map(|listener| {
        let public_router = build_public_router(state.clone());
        let pub_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            if let Some(acceptor) = tls_acceptor {
                serve_tls_with_connect_info(listener, public_router, acceptor, pub_rx).await
            } else {
                let mut rx = pub_rx;
                serve_plain_with_connect_info(listener, public_router, async move {
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await
            }
        })
    });

    let redirect_handle = http_redirect_listener.map(|(listener, https_port)| {
        let redirect_router = build_http_redirect_router(state.clone(), https_port);
        let mut redir_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            serve_plain_with_connect_info(listener, redirect_router, async move {
                while !*redir_rx.borrow() {
                    if redir_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
        })
    });

    tokio::select! {
        res = admin_fut => {
            let _ = shutdown_tx.send(true);
            if let Some(h) = public_handle {
                let _ = h.await;
            }
            if let Some(h) = redirect_handle {
                let _ = h.await;
            }
            return res;
        }
        () = shutdown_signal() => {
            let _ = shutdown_tx.send(true);
        }
        () = state.shutdown_notify.notified() => {
            let _ = shutdown_tx.send(true);
        }
    }

    if let Some(h) = public_handle {
        let _ = h.await;
    }
    if let Some(h) = redirect_handle {
        let _ = h.await;
    }

    Ok(())
}

/// Spawns background maintenance tasks alongside `serve_dual`:
/// - `BackupScheduler` (every 15s)
/// - periodic expired-ban pruning, CrowdSec bouncer sync, and expired auth session cleanup
/// - periodic SQLite audit log retention pruning (`90d` default) + incremental vacuum
pub fn spawn_background_tasks(
    state: &AppServerState,
) -> (watch::Sender<bool>, Vec<tokio::task::JoinHandle<()>>) {
    let mut handles = Vec::new();

    let scheduler = Arc::new(BackupScheduler::new(Arc::clone(&state.store)));
    let (backup_tx, backup_handle) = scheduler.spawn();
    handles.push(backup_handle);

    let (bg_tx, bg_rx) = watch::channel(false);

    // Periodic security maintenance: expired bans, CrowdSec sync, expired auth sessions.
    {
        let sec_state = state.clone();
        let mut rx = bg_rx.clone();
        handles.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(15));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_crowdsec_poll = Instant::now() - Duration::from_secs(3600);
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let _ = sec_state.security.prune_expired_bans().await;
                        let now = now_utc_rfc3339();
                        let _ = sqlx::query("DELETE FROM auth_sessions WHERE expires_at <= ?")
                            .bind(&now)
                            .execute(sec_state.store.pool())
                            .await;
                        let _ = sqlx::query("DELETE FROM auth_one_time_tokens WHERE expires_at <= ?")
                            .bind(&now)
                            .execute(sec_state.store.pool())
                            .await;

                        let cfg = sec_state.security.global_config().await;
                        if cfg.crowdsec.enabled {
                            let poll_every = Duration::from_secs(cfg.crowdsec.poll_interval_seconds.max(1));
                            if last_crowdsec_poll.elapsed() >= poll_every {
                                last_crowdsec_poll = Instant::now();
                                if let Err(err) = sec_state.security.sync_crowdsec_once().await {
                                    tracing::warn!(error = %err, "CrowdSec bouncer sync error");
                                }
                            }
                        }
                    }
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                }
            }
        }));
    }

    // Periodic audit log retention pruning + SQLite incremental vacuum.
    {
        let audit_state = state.clone();
        let mut rx = bg_rx;
        handles.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(3600));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let retain_days = audit_state
                            .store
                            .get_setting("auditRetentionDays")
                            .await
                            .ok()
                            .flatten()
                            .and_then(|r| r.value.as_u64())
                            .and_then(|d| u32::try_from(d).ok())
                            .unwrap_or(90);
                        let export_path = audit_state
                            .store
                            .get_setting("auditExportJsonlPath")
                            .await
                            .ok()
                            .flatten()
                            .and_then(|r| r.value.as_str().map(std::path::PathBuf::from));
                        if let Err(err) = audit_state
                            .store
                            .prune_audit(retain_days, export_path.as_deref())
                            .await
                        {
                            tracing::warn!(error = %err, "audit log retention pruning failed");
                        }
                        if let Err(err) = audit_state.store.incremental_vacuum().await {
                            tracing::warn!(error = %err, "SQLite incremental vacuum failed");
                        }
                    }
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                }
            }
        }));
    }

    // Bridge bg_tx cancellation to backup_tx when bg_tx is dropped or signalled via helper.
    let (master_tx, mut master_rx) = watch::channel(false);
    tokio::spawn(async move {
        while !*master_rx.borrow() {
            if master_rx.changed().await.is_err() {
                break;
            }
        }
        let _ = backup_tx.send(true);
        let _ = bg_tx.send(true);
    });

    (master_tx, handles)
}

pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

/// Unused helper import guard if needed cleanly.
#[allow(dead_code)]
fn _header_val_check() -> HeaderValue {
    HeaderValue::from_static("ok")
}
