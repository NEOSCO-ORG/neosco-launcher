use std::convert::Infallible;
use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::header::ACCEPT;
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::observability::alerts::{
    AlertTargetPublic, AlertWebhookUpsert, WebhookKind, delete_alert_webhook, get_alert_webhook,
    list_alert_webhooks, load_alert_target, upsert_alert_webhook,
};
use crate::observability::live::{AppLiveInput, LiveSnapshot};
use crate::observability::otel::{
    OtelSettings, TraceContextTrust, load_otel_settings, save_otel_settings,
};
use crate::security::blocklist::{BanEntry, BanSource};
use crate::security::config::{
    AutoBanPolicy, CrowdSecPublicConfig, GlobalSecOpsConfig, PipelineStage, RuleTarget,
    SecurityRuleRecord, WafMode, parse_ip_or_cidr,
};
use crate::security::error_pages::{ErrorPageScope, ErrorPageTemplate};
use crate::security::geoip::GeoIpStatus;
use crate::server::AppServerState;

use super::auth::RequestAuthContext;
use super::environments::{ErrorPageStatusQuery, UpsertErrorPageRequest};
use super::{
    ApiError, ApiResult, map_alert_err, map_logging_err, map_otel_err, map_security_err,
    map_state_err, record_audit,
};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalSecOpsPublicView {
    pub trusted_proxies: Vec<IpNet>,
    pub require_trusted_proxy: bool,
    pub client_ip_header: String,
    pub preserve_forwarded_for_chain: bool,
    pub trace_context_trust: TraceContextTrust,
    pub always_allow_cidrs: Vec<IpNet>,
    pub admin_allow_cidrs: Vec<IpNet>,
    pub stage_order: Vec<PipelineStage>,
    pub max_concurrent_connections_per_ip: usize,
    pub max_in_flight_per_ip: usize,
    pub slow_header_timeout_secs: u64,
    pub slow_body_timeout_secs: u64,
    pub max_body_bytes: usize,
    pub max_header_bytes: usize,
    pub max_url_bytes: usize,
    pub max_inspect_body_bytes: usize,
    pub waf_mode: WafMode,
    pub auto_ban: AutoBanPolicy,
    pub crowdsec: CrowdSecPublicConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geoip_mmdb_path: Option<String>,
    pub geoip_status: GeoIpStatus,
}

fn to_public_secops_view(
    cfg: &GlobalSecOpsConfig,
    geoip_status: GeoIpStatus,
) -> GlobalSecOpsPublicView {
    GlobalSecOpsPublicView {
        trusted_proxies: cfg.trusted_proxies.clone(),
        require_trusted_proxy: cfg.require_trusted_proxy,
        client_ip_header: cfg.client_ip_header.clone(),
        preserve_forwarded_for_chain: cfg.preserve_forwarded_for_chain,
        trace_context_trust: cfg.trace_context_trust,
        always_allow_cidrs: cfg.always_allow_cidrs.clone(),
        admin_allow_cidrs: cfg.admin_allow_cidrs.clone(),
        stage_order: cfg.stage_order.clone(),
        max_concurrent_connections_per_ip: cfg.max_concurrent_connections_per_ip,
        max_in_flight_per_ip: cfg.max_in_flight_per_ip,
        slow_header_timeout_secs: cfg.slow_header_timeout_secs,
        slow_body_timeout_secs: cfg.slow_body_timeout_secs,
        max_body_bytes: cfg.max_body_bytes,
        max_header_bytes: cfg.max_header_bytes,
        max_url_bytes: cfg.max_url_bytes,
        max_inspect_body_bytes: cfg.max_inspect_body_bytes,
        waf_mode: cfg.waf_mode,
        auto_ban: cfg.auto_ban.clone(),
        crowdsec: cfg.crowdsec.to_public(),
        geoip_mmdb_path: cfg.geoip_mmdb_path.clone(),
        geoip_status,
    }
}

pub async fn get_security_config(
    State(state): State<AppServerState>,
) -> ApiResult<Json<GlobalSecOpsPublicView>> {
    let cfg = state.security.global_config().await;
    let geoip_status = state.security.geoip_status();
    Ok(Json(to_public_secops_view(&cfg, geoip_status)))
}

pub async fn put_security_config(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(cfg): Json<GlobalSecOpsConfig>,
) -> ApiResult<Json<GlobalSecOpsPublicView>> {
    state
        .security
        .update_global_config(cfg)
        .await
        .map_err(map_security_err)?;

    let updated = state.security.global_config().await;
    let geoip_status = state.security.geoip_status();

    record_audit(
        &state,
        &ctx.actor,
        "security.config_update",
        "secopsGlobalConfig",
        json!({
            "wafMode": updated.waf_mode,
            "requireTrustedProxy": updated.require_trusted_proxy,
            "crowdsecEnabled": updated.crowdsec.enabled,
        }),
    )
    .await;

    Ok(Json(to_public_secops_view(&updated, geoip_status)))
}

pub async fn list_security_rules(
    State(state): State<AppServerState>,
) -> ApiResult<Json<Vec<SecurityRuleRecord>>> {
    let rules = state
        .security
        .list_rules()
        .await
        .map_err(map_security_err)?;
    Ok(Json(rules))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertSecurityRuleRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub kind: String,
    pub target: RuleTarget,
    #[serde(default)]
    pub override_inherited: bool,
    pub config: Value,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

pub async fn upsert_security_rule(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(req): Json<UpsertSecurityRuleRequest>,
) -> ApiResult<(StatusCode, Json<SecurityRuleRecord>)> {
    let rule = SecurityRuleRecord {
        id: req
            .id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string()),
        kind: req.kind,
        target: req.target,
        override_inherited: req.override_inherited,
        config: req.config,
        enabled: req.enabled,
        created_at: String::new(),
        updated_at: String::new(),
    };
    let saved = state
        .security
        .upsert_rule(&rule)
        .await
        .map_err(map_security_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "security.rule_upsert",
        &saved.id,
        json!({ "kind": saved.kind, "enabled": saved.enabled }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(saved)))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleIdQuery {
    pub id: Option<String>,
}

pub async fn delete_security_rule(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Query(q): Query<RuleIdQuery>,
    body: Option<Json<RuleIdQuery>>,
) -> ApiResult<Json<Value>> {
    let id = q.id.or_else(|| body.and_then(|b| b.0.id)).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "MISSING_RULE_ID",
            "security rule 'id' is required",
        )
    })?;
    let deleted = state
        .security
        .delete_rule(&id)
        .await
        .map_err(map_security_err)?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("security rule '{id}' not found"),
        ));
    }

    record_audit(
        &state,
        &ctx.actor,
        "security.rule_delete",
        &id,
        json!({ "deleted": true }),
    )
    .await;

    Ok(Json(json!({ "deleted": true, "id": id })))
}

pub async fn list_bans(State(state): State<AppServerState>) -> ApiResult<Json<Vec<BanEntry>>> {
    let bans = state.security.blocklist().list_active();
    Ok(Json(bans))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateBanRequest {
    pub cidr: String,
    #[serde(default = "default_ban_reason")]
    pub reason: String,
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
}

fn default_ban_reason() -> String {
    "manual operator ban".to_owned()
}

pub async fn create_ban(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(req): Json<CreateBanRequest>,
) -> ApiResult<(StatusCode, Json<BanEntry>)> {
    let cidr = parse_ip_or_cidr(&req.cidr).map_err(map_security_err)?;
    let entry = state
        .security
        .blocklist()
        .upsert_ban(
            Some(state.store.pool()),
            cidr,
            BanSource::Manual,
            req.reason,
            req.ttl_seconds,
        )
        .await
        .map_err(map_security_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "security.ban_create",
        &entry.cidr.to_string(),
        json!({ "banId": entry.id, "reason": entry.reason, "expiresAt": entry.expires_at }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(entry)))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteBanQuery {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub cidr: Option<String>,
}

pub async fn delete_ban(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Query(q): Query<DeleteBanQuery>,
    body: Option<Json<DeleteBanQuery>>,
) -> ApiResult<Json<Value>> {
    let body_val = body.map(|b| b.0);
    let id =
        q.id.or_else(|| body_val.as_ref().and_then(|b| b.id.clone()));
    let cidr_raw = q
        .cidr
        .or_else(|| body_val.as_ref().and_then(|b| b.cidr.clone()));

    let removed = if let Some(ref ban_id) = id {
        state
            .security
            .blocklist()
            .remove_by_id(Some(state.store.pool()), ban_id)
            .await
            .map_err(map_security_err)?
    } else if let Some(ref raw) = cidr_raw {
        let net = parse_ip_or_cidr(raw).map_err(map_security_err)?;
        state
            .security
            .blocklist()
            .remove_by_cidr(Some(state.store.pool()), net, None)
            .await
            .map_err(map_security_err)?
    } else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "MISSING_BAN_TARGET",
            "ban 'id' or 'cidr' is required",
        ));
    };

    if !removed {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "matching active ban not found",
        ));
    }

    record_audit(
        &state,
        &ctx.actor,
        "security.ban_delete",
        id.as_deref().or(cidr_raw.as_deref()).unwrap_or("-"),
        json!({ "removed": true }),
    )
    .await;

    Ok(Json(json!({ "deleted": true })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityEventsQuery {
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub stream: Option<bool>,
    #[serde(default)]
    pub tail: Option<usize>,
}

pub async fn security_events(
    State(state): State<AppServerState>,
    Query(q): Query<SecurityEventsQuery>,
    headers: HeaderMap,
) -> Response {
    let wants_sse = q.stream.unwrap_or(false)
        || headers
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.to_ascii_lowercase().contains("text/event-stream"));

    if wants_sse {
        let tail_count = q.tail.unwrap_or(20).min(2000);
        let mut initial = state.security.event_ring().recent(tail_count);
        initial.reverse(); // chronological order for replay
        let last_replayed_id = initial.last().map(|e| e.id).unwrap_or(0);
        let rx = state.security.event_ring().subscribe();

        let initial_stream = stream::iter(initial.into_iter().map(|ev| {
            let payload = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
            Ok::<Event, Infallible>(Event::default().event("security_event").data(payload))
        }));

        let live_stream = stream::unfold((rx, last_replayed_id), |(mut rx, last_id)| async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if ev.id <= last_id {
                            continue;
                        }
                        let next_id = ev.id;
                        let payload =
                            serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
                        let sse_ev = Event::default().event("security_event").data(payload);
                        return Some((Ok::<Event, Infallible>(sse_ev), (rx, next_id)));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        });

        let combined = futures_util::StreamExt::chain(initial_stream, live_stream);
        return Sse::new(combined)
            .keep_alive(KeepAlive::default())
            .into_response();
    }

    let limit = q.limit.unwrap_or(200).clamp(1, 2000);
    let events = state.security.event_ring().recent(limit);
    Json(json!({ "events": events })).into_response()
}

/// Returns the built-in HTML template, supported placeholders and status codes so the UI can
/// offer a starting point, a live preview and accurate guidance.
pub async fn error_page_defaults() -> Json<Value> {
    use crate::security::error_pages::{
        DEFAULT_ERROR_HTML_TEMPLATE, ERROR_TEMPLATE_PLACEHOLDERS, TEMPLATABLE_STATUS_CODES,
    };
    Json(json!({
        "templateHtml": DEFAULT_ERROR_HTML_TEMPLATE,
        "placeholders": ERROR_TEMPLATE_PLACEHOLDERS,
        "statusCodes": TEMPLATABLE_STATUS_CODES,
        "formats": {
            "html": "custom template (this page)",
            "json": "fixed schema: code, status, title, message, requestId, environment, app, retryAfter",
            "xml": "fixed schema with the same fields as JSON"
        }
    }))
}

pub async fn list_global_error_pages(
    State(state): State<AppServerState>,
) -> ApiResult<Json<Vec<ErrorPageTemplate>>> {
    let templates: Vec<ErrorPageTemplate> = state
        .security
        .error_pages()
        .list_templates()
        .into_iter()
        .filter(|t| t.scope == ErrorPageScope::Global)
        .collect();
    Ok(Json(templates))
}

pub async fn put_global_error_page(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(req): Json<UpsertErrorPageRequest>,
) -> ApiResult<Json<ErrorPageTemplate>> {
    let tpl = state
        .security
        .error_pages()
        .upsert_template(
            Some(state.store.pool()),
            ErrorPageScope::Global,
            "*",
            req.status_code,
            &req.template_html,
        )
        .await
        .map_err(map_security_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "error_pages.global_set",
        "*",
        json!({ "statusCode": req.status_code }),
    )
    .await;

    Ok(Json(tpl))
}

pub async fn delete_global_error_page(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Query(q): Query<ErrorPageStatusQuery>,
    body: Option<Json<ErrorPageStatusQuery>>,
) -> ApiResult<Json<Value>> {
    let status_code = q
        .status_code
        .or_else(|| body.and_then(|b| b.0.status_code))
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "MISSING_STATUS_CODE",
                "statusCode is required",
            )
        })?;
    let deleted = state
        .security
        .error_pages()
        .delete_template(
            Some(state.store.pool()),
            ErrorPageScope::Global,
            "*",
            status_code,
        )
        .await
        .map_err(map_security_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "error_pages.global_delete",
        "*",
        json!({ "statusCode": status_code, "deleted": deleted }),
    )
    .await;

    Ok(Json(
        json!({ "deleted": deleted, "statusCode": status_code }),
    ))
}

// -----------------------------------------------------------------------------
// Observability & Logging & Alert Webhooks
// -----------------------------------------------------------------------------

pub async fn get_observability(State(state): State<AppServerState>) -> ApiResult<Json<Value>> {
    let otel = state.observability.otel.public_settings();
    let exporter_status = state.observability.otel.exporter_status();
    let log_level = state.observability.get_log_level();

    Ok(Json(json!({
        "otel": otel,
        "exporterStatus": exporter_status,
        "logLevel": log_level,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutObservabilityRequest {
    #[serde(flatten)]
    pub settings: OtelSettings,
    #[serde(default)]
    pub clear_headers: bool,
}

pub async fn put_observability(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(req): Json<PutObservabilityRequest>,
) -> ApiResult<Json<Value>> {
    let mut settings = req.settings;
    let master_key = state.observability.master_key_snapshot();

    // Write-only fields (headers, TLS CA) are never sent back to the UI, so an omitted value means
    // "keep what is stored", not "clear it".
    if (settings.headers.is_empty() && !req.clear_headers) || settings.tls_ca_pem.is_none() {
        let existing = load_otel_settings(state.store.pool(), &master_key)
            .await
            .unwrap_or_else(|_| state.observability.otel.current_settings());
        if settings.headers.is_empty() && !req.clear_headers {
            settings.headers = existing.headers;
        }
        if settings.tls_ca_pem.is_none() {
            settings.tls_ca_pem = existing.tls_ca_pem;
        }
    }

    let public = save_otel_settings(state.store.pool(), &master_key, &settings)
        .await
        .map_err(map_otel_err)?;
    let exporter_status = state
        .observability
        .apply_otel_settings(settings)
        .map_err(map_otel_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "observability.update",
        "otelSettings",
        json!({ "enabled": public.enabled, "endpoint": public.endpoint, "protocol": public.protocol }),
    )
    .await;

    Ok(Json(json!({
        "otel": public,
        "exporterStatus": exporter_status,
        "logLevel": state.observability.get_log_level(),
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveStreamQuery {
    #[serde(default)]
    pub stream: Option<bool>,
}

fn collect_synced_live_snapshot(state: &AppServerState) -> LiveSnapshot {
    for snap in state.supervisor.list_app_runtimes() {
        state.observability.live.update_app_supervision(
            &snap.env_slug,
            &snap.app_name,
            AppLiveInput {
                state: snap.state.as_str().to_owned(),
                cpu_percent: snap.cpu_percent,
                rss_bytes: snap.rss_bytes,
                restarts: u64::from(snap.restarts),
                uptime_seconds: snap.uptime_secs,
                health_latency_ms: snap.last_health_latency_ms.unwrap_or(0) as f64,
            },
        );
    }
    state.observability.live_snapshot(state.store.data_dir())
}

pub async fn get_observability_live(
    State(state): State<AppServerState>,
    Query(q): Query<LiveStreamQuery>,
    headers: HeaderMap,
) -> Response {
    let wants_sse = q.stream.unwrap_or(false)
        || headers
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.to_ascii_lowercase().contains("text/event-stream"));

    if wants_sse {
        let interval = tokio::time::interval(Duration::from_secs(1));
        let sse_stream = stream::unfold((state, interval), |(state, mut interval)| async move {
            interval.tick().await;
            let snap = collect_synced_live_snapshot(&state);
            let payload = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_owned());
            let ev = Event::default().event("live").data(payload);
            Some((Ok::<Event, Infallible>(ev), (state, interval)))
        });
        return Sse::new(sse_stream)
            .keep_alive(KeepAlive::default())
            .into_response();
    }

    Json(collect_synced_live_snapshot(&state)).into_response()
}

pub async fn get_logging_level(State(state): State<AppServerState>) -> ApiResult<Json<Value>> {
    Ok(Json(json!({
        "level": state.observability.get_log_level(),
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetLogLevelRequest {
    pub level: String,
}

pub async fn put_logging_level(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(req): Json<SetLogLevelRequest>,
) -> ApiResult<Json<Value>> {
    let updated = state
        .observability
        .set_log_level(&req.level)
        .map_err(map_logging_err)?;
    state
        .store
        .set_user_setting("logLevel", Value::String(updated.clone()))
        .await
        .map_err(map_state_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "logging.level_update",
        "logLevel",
        json!({ "level": updated }),
    )
    .await;

    Ok(Json(json!({ "level": updated })))
}

pub async fn list_webhooks(
    State(state): State<AppServerState>,
) -> ApiResult<Json<Vec<AlertTargetPublic>>> {
    let items = list_alert_webhooks(state.store.pool())
        .await
        .map_err(map_alert_err)?;
    Ok(Json(items))
}

pub async fn create_webhook(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(input): Json<AlertWebhookUpsert>,
) -> ApiResult<(StatusCode, Json<AlertTargetPublic>)> {
    let master_key = state.observability.master_key_snapshot();
    let saved = upsert_alert_webhook(state.store.pool(), &master_key, &input)
        .await
        .map_err(map_alert_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "alerts.webhook_upsert",
        &saved.name,
        json!({ "kind": saved.kind, "enabled": saved.enabled }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(saved)))
}

pub async fn get_webhook(
    State(state): State<AppServerState>,
    AxumPath(name): AxumPath<String>,
) -> ApiResult<Json<AlertTargetPublic>> {
    let hook = get_alert_webhook(state.store.pool(), &name)
        .await
        .map_err(map_alert_err)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("alert webhook '{name}' not found"),
            )
        })?;
    Ok(Json(hook))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutWebhookBody {
    pub kind: WebhookKind,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub signing_secret: Option<String>,
    #[serde(default)]
    pub events: Vec<crate::observability::alerts::AlertEventKind>,
    #[serde(default = "default_cooldown")]
    pub cooldown_seconds: u64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_cooldown() -> u64 {
    300
}

pub async fn put_webhook(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(name): AxumPath<String>,
    Json(body): Json<PutWebhookBody>,
) -> ApiResult<Json<AlertTargetPublic>> {
    let master_key = state.observability.master_key_snapshot();
    let existing = load_alert_target(state.store.pool(), &master_key, &name)
        .await
        .map_err(map_alert_err)?;

    let url = match body.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) => u.to_owned(),
        None => existing.as_ref().map(|e| e.url.clone()).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "MISSING_WEBHOOK_URL",
                "webhook url is required",
            )
        })?,
    };
    let signing_secret = match body
        .signing_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => Some(s.to_owned()),
        None => existing.and_then(|e| e.signing_secret),
    };

    let input = AlertWebhookUpsert {
        name: name.clone(),
        kind: body.kind,
        url,
        signing_secret,
        events: body.events,
        cooldown_seconds: body.cooldown_seconds,
        enabled: body.enabled,
    };

    let saved = upsert_alert_webhook(state.store.pool(), &master_key, &input)
        .await
        .map_err(map_alert_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "alerts.webhook_upsert",
        &saved.name,
        json!({ "kind": saved.kind, "enabled": saved.enabled }),
    )
    .await;

    Ok(Json(saved))
}

pub async fn delete_webhook(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(name): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let deleted = delete_alert_webhook(state.store.pool(), &name)
        .await
        .map_err(map_alert_err)?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("alert webhook '{name}' not found"),
        ));
    }

    record_audit(
        &state,
        &ctx.actor,
        "alerts.webhook_delete",
        &name,
        json!({ "deleted": true }),
    )
    .await;

    Ok(Json(json!({ "deleted": true, "name": name })))
}

pub async fn test_webhook(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(name): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let master_key = state.observability.master_key_snapshot();
    let target = load_alert_target(state.store.pool(), &master_key, &name)
        .await
        .map_err(map_alert_err)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("alert webhook '{name}' not found"),
            )
        })?;

    state
        .observability
        .alerts
        .send_test_alert(&target)
        .await
        .map_err(map_alert_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "alerts.webhook_test",
        &name,
        json!({ "ok": true }),
    )
    .await;

    Ok(Json(json!({ "ok": true, "name": name })))
}
