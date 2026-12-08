use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::extract::{Extension, Path as AxumPath, Query, Request, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::backups::detect_db_backup_tools;
use crate::db_tools::driver_status;
use crate::fleet::{
    BulkUpdateResponse, CreateFleetNodeRequest, FleetNodeSummary, FleetNodeTestResult,
    FleetOverviewSnapshot, RelayConfig, RelayTokenGenerated, RelayTokenMeta,
    UpdateFleetNodeRequest, apply_bulk_launcher_updates, create_fleet_node as hub_create_node,
    delete_fleet_node as hub_delete_node, get_fleet_node as hub_get_node,
    get_relay_config as relay_get_config, get_relay_token_meta as relay_get_token_meta,
    list_fleet_nodes as hub_list_nodes, proxy_to_spoke_node,
    revoke_relay_token as relay_revoke_token, set_relay_config as relay_set_config,
    test_fleet_node as hub_test_node, update_fleet_node as hub_update_node,
};
use crate::observability::alerts::list_alert_webhooks;
use crate::proxy::public_status::collect_public_status;
use crate::releases::sources::list_release_sources;
use crate::security::config::GlobalSecOpsConfig;
use crate::security::totp::get_totp_status;
use crate::server::AppServerState;
use crate::state::models::{AuditEntry, now_utc_rfc3339};
use crate::supervisor::adoption::ProcessRuntimeState;

use super::auth::RequestAuthContext;
use super::environments::{
    EnvironmentSnapshot, ImportEnvironmentPayload, build_environment_snapshot, import_environment,
};
use super::{ApiError, ApiResult, map_fleet_err, map_security_err, map_state_err, record_audit};

// -----------------------------------------------------------------------------
// Relay & Fleet
// -----------------------------------------------------------------------------

pub async fn get_relay_config(State(state): State<AppServerState>) -> ApiResult<Json<RelayConfig>> {
    let cfg = relay_get_config(&state.store)
        .await
        .map_err(map_fleet_err)?;
    Ok(Json(cfg))
}

pub async fn put_relay_config(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(cfg): Json<RelayConfig>,
) -> ApiResult<Json<RelayConfig>> {
    let saved = relay_set_config(&state.store, &cfg)
        .await
        .map_err(map_fleet_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "relay.config_update",
        "relay",
        json!({
            "relayEnabled": saved.relay_enabled,
            "allowlistCount": saved.relay_ip_allowlist.len(),
        }),
    )
    .await;

    Ok(Json(saved))
}

pub async fn get_relay_token_meta(
    State(state): State<AppServerState>,
) -> ApiResult<Json<RelayTokenMeta>> {
    let meta = relay_get_token_meta(&state.store)
        .await
        .map_err(map_fleet_err)?;
    Ok(Json(meta))
}

pub async fn generate_relay_token(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
) -> ApiResult<Json<RelayTokenGenerated>> {
    let generated = crate::fleet::generate_or_rotate_relay_token(&state.store)
        .await
        .map_err(map_fleet_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "relay.token_rotated",
        "relay",
        json!({ "createdAt": generated.created_at }),
    )
    .await;

    Ok(Json(generated))
}

pub async fn revoke_relay_token(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
) -> ApiResult<Json<Value>> {
    let revoked = relay_revoke_token(&state.store)
        .await
        .map_err(map_fleet_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "relay.token_revoked",
        "relay",
        json!({ "revoked": revoked }),
    )
    .await;

    Ok(Json(json!({ "revoked": revoked, "tokenSet": false })))
}

pub async fn list_fleet_nodes(
    State(state): State<AppServerState>,
) -> ApiResult<Json<Vec<FleetNodeSummary>>> {
    let nodes = hub_list_nodes(&state.store).await.map_err(map_fleet_err)?;
    Ok(Json(nodes))
}

pub async fn create_fleet_node(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(req): Json<CreateFleetNodeRequest>,
) -> ApiResult<(StatusCode, Json<FleetNodeSummary>)> {
    let master_key = state.observability.master_key_snapshot();
    let created = hub_create_node(&state.store, &master_key, req)
        .await
        .map_err(map_fleet_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "fleet.node_create",
        &created.id,
        json!({ "displayName": created.display_name, "url": created.url }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn get_fleet_node(
    State(state): State<AppServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<FleetNodeSummary>> {
    let node = hub_get_node(&state.store, &id)
        .await
        .map_err(map_fleet_err)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("fleet node '{id}' not found"),
            )
        })?;
    Ok(Json(node))
}

pub async fn update_fleet_node(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<UpdateFleetNodeRequest>,
) -> ApiResult<Json<FleetNodeSummary>> {
    let master_key = state.observability.master_key_snapshot();
    let updated = hub_update_node(&state.store, &master_key, &id, req)
        .await
        .map_err(map_fleet_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "fleet.node_update",
        &updated.id,
        json!({ "displayName": updated.display_name, "url": updated.url }),
    )
    .await;

    Ok(Json(updated))
}

pub async fn delete_fleet_node(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let deleted = hub_delete_node(&state.store, &id)
        .await
        .map_err(map_fleet_err)?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("fleet node '{id}' not found"),
        ));
    }
    state.fleet_overview.invalidate_node(&id);

    record_audit(
        &state,
        &ctx.actor,
        "fleet.node_delete",
        &id,
        json!({ "deleted": true }),
    )
    .await;

    Ok(Json(json!({ "deleted": true, "id": id })))
}

fn should_use_no_proxy(state: &AppServerState, url: Option<&str>) -> bool {
    if state.fleet_no_proxy {
        return true;
    }
    url.and_then(|raw| url::Url::parse(raw).ok())
        .and_then(|u| u.host_str().map(str::to_owned))
        .is_some_and(|h| h == "127.0.0.1" || h.eq_ignore_ascii_case("localhost") || h == "::1")
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestFleetNodeRequest {
    #[serde(default)]
    pub hub_label: Option<String>,
}

pub async fn test_fleet_node(
    State(state): State<AppServerState>,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<TestFleetNodeRequest>>,
) -> ApiResult<Json<FleetNodeTestResult>> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let master_key = state.observability.master_key_snapshot();
    let node_summary = hub_get_node(&state.store, &id)
        .await
        .map_err(map_fleet_err)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("fleet node '{id}' not found"),
            )
        })?;
    let no_proxy = should_use_no_proxy(&state, Some(&node_summary.url));
    let res = hub_test_node(
        &state.store,
        &master_key,
        &id,
        req.hub_label.as_deref(),
        no_proxy,
    )
    .await
    .map_err(map_fleet_err)?;
    Ok(Json(res))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FleetOverviewQuery {
    #[serde(default)]
    pub refresh: Option<bool>,
    #[serde(default)]
    pub hub_label: Option<String>,
}

pub async fn get_fleet_overview(
    State(state): State<AppServerState>,
    Query(q): Query<FleetOverviewQuery>,
) -> ApiResult<Json<FleetOverviewSnapshot>> {
    if !q.refresh.unwrap_or(true) {
        return Ok(Json(state.fleet_overview.cached_snapshot()));
    }
    let master_key = state.observability.master_key_snapshot();
    let snap = state
        .fleet_overview
        .poll_all(&state.store, &master_key, q.hub_label.as_deref(), true)
        .await
        .map_err(map_fleet_err)?;
    Ok(Json(snap))
}

pub async fn proxy_fleet_node_root(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(id): AxumPath<String>,
    req: Request<Body>,
) -> Response {
    proxy_fleet_node_inner(state, ctx, id, String::new(), req).await
}

pub async fn proxy_fleet_node(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((id, path)): AxumPath<(String, String)>,
    req: Request<Body>,
) -> Response {
    proxy_fleet_node_inner(state, ctx, id, path, req).await
}

async fn proxy_fleet_node_inner(
    state: AppServerState,
    ctx: RequestAuthContext,
    id: String,
    subpath: String,
    req: Request<Body>,
) -> Response {
    let master_key = state.observability.master_key_snapshot();
    let (parts, body) = req.into_parts();
    let query = parts.uri.query().map(str::to_owned);
    let node_url = hub_get_node(&state.store, &id)
        .await
        .ok()
        .flatten()
        .map(|n| n.url);
    let no_proxy = should_use_no_proxy(&state, node_url.as_deref());

    proxy_to_spoke_node(
        &state.store,
        &master_key,
        &id,
        &subpath,
        parts.method,
        query.as_deref(),
        &parts.headers,
        body,
        ctx.is_relay(),
        Some(&ctx.actor),
        no_proxy,
    )
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkFleetUpdateRequest {
    pub node_ids: Vec<String>,
    #[serde(default)]
    pub hub_label: Option<String>,
}

pub async fn apply_fleet_updates(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(req): Json<BulkFleetUpdateRequest>,
) -> ApiResult<Json<BulkUpdateResponse>> {
    let master_key = state.observability.master_key_snapshot();
    let res = apply_bulk_launcher_updates(
        &state.store,
        &master_key,
        &req.node_ids,
        req.hub_label.as_deref(),
        true,
    )
    .await
    .map_err(map_fleet_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "fleet.bulk_update",
        "fleet",
        json!({
            "requestedCount": req.node_ids.len(),
            "succeeded": res.succeeded,
            "failed": res.failed,
        }),
    )
    .await;

    Ok(Json(res))
}

// -----------------------------------------------------------------------------
// System Backup, Config Export/Import, Shutdown
// -----------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemBackupParams {
    #[serde(default)]
    pub bundle: bool,
    #[serde(default)]
    pub passphrase: Option<String>,
}

pub async fn system_backup_get(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Query(q): Query<SystemBackupParams>,
) -> ApiResult<Response> {
    execute_system_backup(&state, &ctx, q).await
}

pub async fn system_backup_post(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Query(q): Query<SystemBackupParams>,
    body: Option<Json<SystemBackupParams>>,
) -> ApiResult<Response> {
    let mut params = q;
    if let Some(Json(b)) = body {
        if b.bundle {
            params.bundle = true;
        }
        if b.passphrase.is_some() {
            params.passphrase = b.passphrase;
        }
    }
    execute_system_backup(&state, &ctx, params).await
}

async fn execute_system_backup(
    state: &AppServerState,
    ctx: &RequestAuthContext,
    params: SystemBackupParams,
) -> ApiResult<Response> {
    if params.bundle {
        let pass = params
            .passphrase
            .as_deref()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "MISSING_PASSPHRASE",
                    "passphrase is required when bundle=true",
                )
            })?;
        let bundle_bytes = state
            .store
            .export_recovery_bundle(pass)
            .await
            .map_err(map_state_err)?;

        record_audit(
            state,
            &ctx.actor,
            "system.backup_bundle",
            "state.db",
            json!({ "bundleBytes": bundle_bytes.len() }),
        )
        .await;

        let mut resp = Response::new(Body::from(bundle_bytes));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        resp.headers_mut().insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"neosco-recovery.bundle\""),
        );
        return Ok(resp);
    }

    let tmp_path = std::env::temp_dir().join(format!(
        ".neosco-system-backup-{}-{}.db",
        std::process::id(),
        Uuid::new_v4()
    ));
    state
        .store
        .export_raw_state_db(&tmp_path)
        .await
        .map_err(map_state_err)?;
    let bytes = tokio::fs::read(&tmp_path).await;
    let _ = tokio::fs::remove_file(&tmp_path).await;
    let db_bytes = bytes.map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "BACKUP_READ_ERROR",
            e.to_string(),
        )
    })?;

    record_audit(
        state,
        &ctx.actor,
        "system.backup_raw",
        "state.db",
        json!({ "sizeBytes": db_bytes.len() }),
    )
    .await;

    let mut resp = Response::new(Body::from(db_bytes));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp.headers_mut().insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"state.db\""),
    );
    resp.headers_mut().insert(
        axum::http::header::HeaderName::from_static("x-neosco-backup-warning"),
        HeaderValue::from_static("master.key is stored separately and required to decrypt secrets"),
    );
    Ok(resp)
}

pub async fn export_system_config(State(state): State<AppServerState>) -> ApiResult<Json<Value>> {
    let envs = state
        .store
        .list_environments()
        .await
        .map_err(map_state_err)?;
    let mut env_snapshots = Vec::with_capacity(envs.len());
    for env in &envs {
        env_snapshots.push(build_environment_snapshot(&state, &env.slug).await?);
    }

    let raw_settings = state.store.list_settings().await.map_err(map_state_err)?;
    let mut safe_settings = serde_json::Map::new();
    for rec in raw_settings {
        if matches!(
            rec.key.as_str(),
            "otelExporterHeadersEncrypted"
                | "secopsCrowdsecApiKeyEncrypted"
                | "relayTokenHash"
                | "relayTokenCreatedAt"
                | "secopsGlobalConfig"
        ) {
            continue;
        }
        safe_settings.insert(rec.key, rec.value);
    }

    let sec_cfg = state.security.global_config().await;
    let release_sources = list_release_sources(state.store.pool())
        .await
        .unwrap_or_default();
    let webhooks = list_alert_webhooks(state.store.pool())
        .await
        .unwrap_or_default();
    let fleet_nodes = hub_list_nodes(&state.store).await.unwrap_or_default();

    Ok(Json(json!({
        "schemaVersion": "1",
        "exportedAt": now_utc_rfc3339(),
        "settings": safe_settings,
        "security": {
            "trustedProxies": sec_cfg.trusted_proxies,
            "requireTrustedProxy": sec_cfg.require_trusted_proxy,
            "clientIpHeader": sec_cfg.client_ip_header,
            "preserveForwardedForChain": sec_cfg.preserve_forwarded_for_chain,
            "traceContextTrust": sec_cfg.trace_context_trust,
            "alwaysAllowCidrs": sec_cfg.always_allow_cidrs,
            "adminAllowCidrs": sec_cfg.admin_allow_cidrs,
            "stageOrder": sec_cfg.stage_order,
            "wafMode": sec_cfg.waf_mode,
            "autoBan": sec_cfg.auto_ban,
            "crowdsec": sec_cfg.crowdsec.to_public(),
            "geoipMmdbPath": sec_cfg.geoip_mmdb_path,
        },
        "observability": state.observability.otel.public_settings(),
        "releaseSources": release_sources,
        "alertWebhooks": webhooks,
        "fleetNodes": fleet_nodes,
        "environments": env_snapshots,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemConfigImportRequest {
    #[serde(default)]
    pub settings: Option<serde_json::Map<String, Value>>,
    #[serde(default)]
    pub security: Option<GlobalSecOpsConfig>,
    #[serde(default)]
    pub environments: Vec<EnvironmentSnapshot>,
    /// Exported release sources (tokens are never exported; stored tokens are kept).
    #[serde(default)]
    pub release_sources: Vec<crate::releases::sources::ReleaseSourceSummary>,
    #[serde(default)]
    pub overwrite: bool,
}

pub async fn import_system_config(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(req): Json<SystemConfigImportRequest>,
) -> ApiResult<Json<Value>> {
    if let Some(settings_map) = req.settings {
        for (k, v) in settings_map {
            if matches!(
                k.as_str(),
                "otelExporterHeadersEncrypted"
                    | "secopsCrowdsecApiKeyEncrypted"
                    | "relayTokenHash"
                    | "relayTokenCreatedAt"
            ) {
                continue;
            }
            state
                .store
                .set_user_setting(&k, v)
                .await
                .map_err(map_state_err)?;
        }
    }

    if let Some(sec_cfg) = req.security {
        state
            .security
            .update_global_config(sec_cfg)
            .await
            .map_err(map_security_err)?;
    }

    let master_key = state.observability.master_key_snapshot();
    let mut imported_sources = Vec::new();
    let mut sources_needing_token = Vec::new();
    for src in &req.release_sources {
        let saved = crate::releases::sources::upsert_release_source(
            state.store.pool(),
            &master_key,
            &crate::releases::sources::UpsertReleaseSource {
                name: src.name.clone(),
                url: src.url.clone(),
                repository: src.repository.clone(),
                read_token: None,
                clear_token: false,
                is_default: src.is_default,
            },
        )
        .await
        .map_err(super::map_release_err)?;
        if src.has_token && !saved.has_token {
            sources_needing_token.push(saved.name.clone());
        }
        imported_sources.push(saved.name);
    }

    let mut imported_envs = Vec::new();
    let mut missing_secrets = Vec::new();
    for env_snap in req.environments {
        let slug = env_snap.environment.slug.clone();
        for sp in &env_snap.secret_placeholders {
            missing_secrets.push(json!({ "environment": slug, "name": sp.name }));
        }
        let payload =
            ImportEnvironmentPayload::Wrapped(super::environments::ImportEnvironmentRequest {
                snapshot: env_snap,
                target_slug: None,
                target_alias: None,
                overwrite: req.overwrite,
            });
        let _ =
            import_environment(State(state.clone()), Extension(ctx.clone()), Json(payload)).await?;
        imported_envs.push(slug);
    }

    record_audit(
        &state,
        &ctx.actor,
        "system.config_import",
        "system",
        json!({ "environments": imported_envs, "releaseSources": imported_sources }),
    )
    .await;

    Ok(Json(json!({
        "importedEnvironments": imported_envs,
        "importedReleaseSources": imported_sources,
        "releaseSourcesNeedingToken": sources_needing_token,
        "missingSecrets": missing_secrets,
    })))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShutdownParams {
    #[serde(default)]
    pub stop_apps: bool,
}

pub async fn system_shutdown(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Query(q): Query<ShutdownParams>,
    body: Option<Json<ShutdownParams>>,
) -> ApiResult<Json<Value>> {
    let stop_apps = q.stop_apps || body.is_some_and(|b| b.0.stop_apps);

    record_audit(
        &state,
        &ctx.actor,
        "system.shutdown",
        "neosco-launcher",
        json!({ "stopApps": stop_apps }),
    )
    .await;

    state
        .stop_apps_on_shutdown
        .store(stop_apps, Ordering::Release);

    let supervisor = std::sync::Arc::clone(&state.supervisor);
    let notify = std::sync::Arc::clone(&state.shutdown_notify);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        if stop_apps {
            let _ = supervisor.stop_all_apps().await;
        }
        notify.notify_waiters();
    });

    Ok(Json(json!({
        "shuttingDown": true,
        "stopApps": stop_apps,
    })))
}

// -----------------------------------------------------------------------------
// Utility: Ports, Doctor, Activity, Events SSE, Public Status
// -----------------------------------------------------------------------------

pub async fn list_ports(State(state): State<AppServerState>) -> ApiResult<Json<Value>> {
    let range = state.store.port_range();
    let block_size = state.store.port_block_size();
    let blocks = state
        .store
        .list_port_blocks()
        .await
        .map_err(map_state_err)?;
    let runtimes = state.supervisor.list_app_runtimes();
    let active_ports: Vec<Value> = runtimes
        .into_iter()
        .filter_map(|r| {
            r.port.map(|p| {
                json!({
                    "port": p,
                    "environment": r.env_slug,
                    "app": r.app_name,
                    "pid": r.pid,
                    "state": r.state,
                })
            })
        })
        .collect();

    Ok(Json(json!({
        "portRange": format!("{}-{}", range.start, range.end),
        "blockSize": block_size,
        "block0": {
            "basePort": range.start,
            "endPort": range.start.saturating_add(block_size - 1),
            "reservedFor": "launcher",
        },
        "blocks": blocks,
        "activeProcessPorts": active_ports,
    })))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortCheckParams {
    #[serde(default)]
    pub port: Option<u16>,
}

pub async fn check_port(
    State(state): State<AppServerState>,
    Query(q): Query<PortCheckParams>,
    body: Option<Json<PortCheckParams>>,
) -> ApiResult<Json<Value>> {
    let port = q
        .port
        .or_else(|| body.and_then(|b| b.0.port))
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "MISSING_PORT",
                "port parameter is required",
            )
        })?;

    let range = state.store.port_range();
    let block_size = state.store.port_block_size();
    let in_range = port >= range.start && port <= range.end;
    let block0_end = range.start.saturating_add(block_size - 1);
    let in_block_zero = port >= range.start && port <= block0_end;

    let assigned_to = state
        .supervisor
        .list_app_runtimes()
        .into_iter()
        .find(|r| r.port == Some(port))
        .map(|r| format!("{}/{}", r.env_slug, r.app_name));

    let bindable = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).is_ok();
    let available = bindable && assigned_to.is_none() && !in_block_zero;

    let reason = if in_block_zero {
        format!(
            "port is in block 0 ({}-{}), which is reserved for the launcher itself (admin listener and internal use); apps are never assigned these ports",
            range.start, block0_end
        )
    } else if !bindable {
        "port is currently in use on 127.0.0.1".to_owned()
    } else if let Some(ref owner) = assigned_to {
        format!("port is assigned to running app '{owner}'")
    } else {
        "port is free on 127.0.0.1".to_owned()
    };

    Ok(Json(json!({
        "port": port,
        "available": available,
        "bindable": bindable,
        "inRange": in_range,
        "inBlockZero": in_block_zero,
        "assignedTo": assigned_to,
        "reason": reason,
    })))
}

pub async fn doctor(State(state): State<AppServerState>) -> ApiResult<Json<Value>> {
    let db_ready = state.store.check_ready().await.is_ok();
    let live = state.observability.live_snapshot(state.store.data_dir());
    let oracle = driver_status(state.store.data_dir());
    let backup_tools = detect_db_backup_tools();
    let totp = get_totp_status(state.store.pool()).await.ok();
    let geoip = state.security.geoip_status();
    let runtimes = state.supervisor.list_app_runtimes();
    let unhealthy_apps = runtimes
        .iter()
        .filter(|r| {
            matches!(
                r.state,
                ProcessRuntimeState::Unhealthy | ProcessRuntimeState::CrashLoop
            )
        })
        .count();

    let checks = vec![
        json!({
            "name": "sqlite_state_db",
            "ok": db_ready,
            "message": if db_ready { "SQLite WAL store ready" } else { "SQLite store check failed" },
        }),
        json!({
            "name": "disk_space",
            "ok": live.disk_free_percent > 5.0,
            "freeBytes": live.disk_free_bytes,
            "totalBytes": live.disk_total_bytes,
            "freePercent": live.disk_free_percent,
        }),
        json!({
            "name": "managed_apps",
            "ok": unhealthy_apps == 0,
            "activeCount": runtimes.len(),
            "unhealthyCount": unhealthy_apps,
        }),
        json!({
            "name": "oracle_driver",
            "ok": true,
            "installed": oracle.installed,
            "compiledWithOdpi": oracle.compiled_with_odpi,
            "installDir": oracle.install_dir,
        }),
        json!({
            "name": "geoip_mmdb",
            "ok": true,
            "loaded": geoip.loaded,
            "path": geoip.configured_path,
        }),
    ];

    Ok(Json(json!({
        "ok": db_ready,
        "version": env!("CARGO_PKG_VERSION"),
        "dataDir": state.store.data_dir().display().to_string(),
        "authMode": state.auth_mode.as_str(),
        "tlsActive": state.tls_active,
        "totp": totp,
        "backupTools": backup_tools,
        "checks": checks,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityQuery {
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
}

pub async fn list_activity(
    State(state): State<AppServerState>,
    Query(q): Query<ActivityQuery>,
) -> ApiResult<Json<Value>> {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let offset = q.offset.unwrap_or(0);

    let entries = if q.actor.is_none() && q.action.is_none() && q.target.is_none() {
        state
            .store
            .list_audit(limit, offset)
            .await
            .map_err(map_state_err)?
    } else {
        let mut clauses = Vec::new();
        if q.actor.is_some() {
            clauses.push("actor = ?");
        }
        if q.action.is_some() {
            clauses.push("action = ?");
        }
        if q.target.is_some() {
            clauses.push("target = ?");
        }
        let sql = format!(
            "SELECT id, ts, actor, action, target, details_json \
             FROM audit_log WHERE {} ORDER BY id DESC LIMIT ? OFFSET ?",
            clauses.join(" AND ")
        );
        let mut query_builder = sqlx::query(&sql);
        if let Some(ref actor) = q.actor {
            query_builder = query_builder.bind(actor);
        }
        if let Some(ref action) = q.action {
            query_builder = query_builder.bind(action);
        }
        if let Some(ref target) = q.target {
            query_builder = query_builder.bind(target);
        }
        query_builder = query_builder.bind(i64::from(limit)).bind(i64::from(offset));

        let rows = query_builder
            .fetch_all(state.store.pool())
            .await
            .map_err(|e| map_state_err(e.into()))?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let details_raw: String = row
                .try_get("details_json")
                .map_err(|e| map_state_err(e.into()))?;
            let details: Value =
                serde_json::from_str(&details_raw).map_err(|e| map_state_err(e.into()))?;
            out.push(AuditEntry {
                id: row.try_get("id").map_err(|e| map_state_err(e.into()))?,
                ts: row.try_get("ts").map_err(|e| map_state_err(e.into()))?,
                actor: row.try_get("actor").map_err(|e| map_state_err(e.into()))?,
                action: row.try_get("action").map_err(|e| map_state_err(e.into()))?,
                target: row.try_get("target").map_err(|e| map_state_err(e.into()))?,
                details,
            });
        }
        out
    };

    Ok(Json(json!({ "entries": entries })))
}

pub async fn stream_events(State(state): State<AppServerState>) -> Response {
    let sup_rx = state.supervisor.subscribe_events();
    let act_rx = state.activity_tx.subscribe();

    let sse_stream = stream::unfold((sup_rx, act_rx), |(mut sup_rx, mut act_rx)| async move {
        loop {
            tokio::select! {
                res = sup_rx.recv() => {
                    match res {
                        Ok(ev) => {
                            let payload = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
                            let sse = Event::default().event("supervisor").data(payload);
                            return Some((Ok::<Event, Infallible>(sse), (sup_rx, act_rx)));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                    }
                }
                res = act_rx.recv() => {
                    match res {
                        Ok(ev) => {
                            let payload = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
                            let sse = Event::default().event("activity").data(payload);
                            return Some((Ok::<Event, Infallible>(sse), (sup_rx, act_rx)));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                    }
                }
            }
        }
    });

    Sse::new(sse_stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

pub async fn public_status(State(state): State<AppServerState>) -> ApiResult<Json<Value>> {
    let payload = collect_public_status(&state.store, &state.supervisor)
        .await
        .map_err(map_state_err)?;
    Ok(Json(serde_json::to_value(payload).unwrap_or(Value::Null)))
}
