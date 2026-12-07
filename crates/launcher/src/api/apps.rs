use std::convert::Infallible;
use std::path::PathBuf;

use axum::Json;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::header::{ACCEPT, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::contracts::app::{App, AppKind};
use crate::contracts::environment::DesiredState;
use crate::contracts::maintenance::AppMaintenance;
use crate::deploy::{DeployRequest, ReloadRequest, RollbackRequest};
use crate::releases::archive::get_active_artifact;
use crate::security::config::{AppTarget, RuleTarget, SecurityRuleRecord};
use crate::security::error_pages::{ErrorPageScope, ErrorPageTemplate};
use crate::server::AppServerState;
use crate::state::models::now_utc_rfc3339;
use crate::supervisor::logs::{app_log_path, follow_log_file, tail_log_lines};

use super::auth::RequestAuthContext;
use super::environments::{ErrorPageStatusQuery, PutScopedSecurityRequest, UpsertErrorPageRequest};
use super::{
    ApiError, ApiResult, map_deploy_err, map_release_err, map_security_err, map_state_err,
    map_supervisor_err, map_validation_err, record_audit,
};

fn default_true() -> bool {
    true
}

fn default_settings() -> Value {
    Value::Object(serde_json::Map::new())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateAppRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    pub kind: AppKind,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default = "default_settings")]
    pub settings: Value,
    #[serde(default)]
    pub desired_state: DesiredState,
    #[serde(default = "default_true")]
    pub public_status_visible: bool,
    #[serde(default)]
    pub canonical_domain_only: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAppRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub kind: Option<AppKind>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default = "default_settings")]
    pub settings: Value,
    #[serde(default = "default_true")]
    pub public_status_visible: bool,
    #[serde(default)]
    pub canonical_domain_only: bool,
}

async fn require_env_and_app(
    state: &AppServerState,
    slug: &str,
    name: &str,
) -> Result<(crate::contracts::environment::Environment, App), ApiError> {
    let env = state
        .store
        .get_environment(slug)
        .await
        .map_err(map_state_err)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("environment '{slug}' not found"),
            )
        })?;
    let app = state
        .store
        .get_app(slug, name)
        .await
        .map_err(map_state_err)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("app '{slug}/{name}' not found"),
            )
        })?;
    Ok((env, app))
}

pub async fn list_apps(
    State(state): State<AppServerState>,
    AxumPath(slug): AxumPath<String>,
) -> ApiResult<Json<Vec<App>>> {
    if state
        .store
        .get_environment(&slug)
        .await
        .map_err(map_state_err)?
        .is_none()
    {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("environment '{slug}' not found"),
        ));
    }
    let apps = state.store.list_apps(&slug).await.map_err(map_state_err)?;
    Ok(Json(apps))
}

pub async fn create_app(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<CreateAppRequest>,
) -> ApiResult<(StatusCode, Json<App>)> {
    let now = now_utc_rfc3339();
    let app = App {
        id: req
            .id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string()),
        environment: slug.clone(),
        name: req.name,
        alias: req.alias,
        display_name: req.display_name,
        domains: req.domains,
        kind: req.kind,
        provider: req.provider,
        settings: req.settings,
        desired_state: req.desired_state,
        public_status_visible: req.public_status_visible,
        canonical_domain_only: req.canonical_domain_only,
        created_at: now.clone(),
        updated_at: now,
    };

    let created = state.store.create_app(&app).await.map_err(map_state_err)?;
    record_audit(
        &state,
        &ctx.actor,
        "app.create",
        &format!("{slug}/{}", created.name),
        json!({ "appId": created.id, "kind": created.kind }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn get_app(
    State(state): State<AppServerState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> ApiResult<Json<App>> {
    let (_, app) = require_env_and_app(&state, &slug, &name).await?;
    Ok(Json(app))
}

pub async fn update_app(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Json(req): Json<UpdateAppRequest>,
) -> ApiResult<Json<App>> {
    let (_, mut existing) = require_env_and_app(&state, &slug, &name).await?;

    if let Some(new_name) = req.name {
        existing.name = new_name;
    }
    existing.alias = req.alias;
    existing.display_name = req.display_name;
    existing.domains = req.domains;
    if let Some(kind) = req.kind {
        existing.kind = kind;
    }
    existing.provider = req.provider;
    existing.settings = req.settings;
    existing.public_status_visible = req.public_status_visible;
    existing.canonical_domain_only = req.canonical_domain_only;

    let updated = state
        .store
        .update_app(&existing)
        .await
        .map_err(map_state_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "app.update",
        &format!("{slug}/{}", updated.name),
        json!({ "appId": updated.id }),
    )
    .await;

    Ok(Json(updated))
}

pub async fn delete_app(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (_, app) = require_env_and_app(&state, &slug, &name).await?;
    if app.kind == AppKind::Process {
        let _ = state.supervisor.stop_app_by_id(&app.id).await;
    }
    state
        .observability
        .live
        .remove_app_supervision(&slug, &name);
    let deleted = state
        .store
        .delete_app(&slug, &name)
        .await
        .map_err(map_state_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "app.delete",
        &format!("{slug}/{name}"),
        json!({ "appId": app.id, "deleted": deleted }),
    )
    .await;

    Ok(Json(
        json!({ "deleted": deleted, "environment": slug, "name": name }),
    ))
}

async fn resolve_active_artifact_dir(state: &AppServerState, app_id: &str) -> Option<PathBuf> {
    get_active_artifact(state.store.pool(), app_id)
        .await
        .ok()
        .flatten()
        .map(|a| PathBuf::from(a.extracted_path))
}

pub async fn start_app(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (env, _) = require_env_and_app(&state, &slug, &name).await?;
    let updated_app = state
        .store
        .set_app_desired_state(&slug, &name, DesiredState::Running)
        .await
        .map_err(map_state_err)?;

    let runtime = if updated_app.kind == AppKind::Process {
        if let Some(existing) = state.supervisor.get_app_runtime(&updated_app.id) {
            Some(existing)
        } else {
            let artifact_dir = resolve_active_artifact_dir(&state, &updated_app.id).await;
            let snap = state
                .supervisor
                .start_app(&env, &updated_app, artifact_dir.as_deref())
                .await
                .map_err(map_supervisor_err)?;
            Some(snap)
        }
    } else {
        None
    };

    record_audit(
        &state,
        &ctx.actor,
        "app.start",
        &format!("{slug}/{name}"),
        json!({ "kind": updated_app.kind, "pid": runtime.as_ref().map(|r| r.pid) }),
    )
    .await;

    Ok(Json(json!({
        "app": updated_app,
        "runtime": runtime,
    })))
}

pub async fn stop_app(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (_, _) = require_env_and_app(&state, &slug, &name).await?;
    let updated_app = state
        .store
        .set_app_desired_state(&slug, &name, DesiredState::Stopped)
        .await
        .map_err(map_state_err)?;

    if updated_app.kind == AppKind::Process {
        state
            .supervisor
            .stop_app_by_id(&updated_app.id)
            .await
            .map_err(map_supervisor_err)?;
    }

    record_audit(
        &state,
        &ctx.actor,
        "app.stop",
        &format!("{slug}/{name}"),
        json!({ "kind": updated_app.kind }),
    )
    .await;

    Ok(Json(json!({
        "app": updated_app,
        "stopped": true,
    })))
}

pub async fn restart_app(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (env, _) = require_env_and_app(&state, &slug, &name).await?;
    let updated_app = state
        .store
        .set_app_desired_state(&slug, &name, DesiredState::Running)
        .await
        .map_err(map_state_err)?;

    let runtime = if updated_app.kind == AppKind::Process {
        let artifact_dir = resolve_active_artifact_dir(&state, &updated_app.id).await;
        let snap = state
            .supervisor
            .restart_app(&env, &updated_app, artifact_dir.as_deref())
            .await
            .map_err(map_supervisor_err)?;
        Some(snap)
    } else {
        None
    };

    record_audit(
        &state,
        &ctx.actor,
        "app.restart",
        &format!("{slug}/{name}"),
        json!({ "pid": runtime.as_ref().map(|r| r.pid) }),
    )
    .await;

    Ok(Json(json!({
        "app": updated_app,
        "runtime": runtime,
    })))
}

pub async fn app_status(
    State(state): State<AppServerState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (env, app) = require_env_and_app(&state, &slug, &name).await?;
    let active_artifact = get_active_artifact(state.store.pool(), &app.id)
        .await
        .map_err(map_release_err)?;
    let artifact_dir = active_artifact
        .as_ref()
        .map(|a| PathBuf::from(&a.extracted_path));
    let pending_reload = if app.kind == AppKind::Process {
        state
            .supervisor
            .is_pending_reload(&env, &app, artifact_dir.as_deref())
            .await
            .unwrap_or(false)
    } else {
        false
    };
    let runtime = state.supervisor.get_app_runtime(&app.id);

    Ok(Json(json!({
        "app": app,
        "runtime": runtime,
        "activeArtifact": active_artifact,
        "pendingReload": pending_reload,
    })))
}

pub async fn reload_app(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    body: Option<Json<ReloadRequest>>,
) -> ApiResult<Json<Value>> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let outcome = state
        .deploy
        .reload_app(&slug, &name, req)
        .await
        .map_err(map_deploy_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "app.reload",
        &format!("{slug}/{name}"),
        json!({ "mode": outcome.mode, "port": outcome.port, "pid": outcome.pid }),
    )
    .await;

    Ok(Json(serde_json::to_value(outcome).unwrap_or(Value::Null)))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppLogsQuery {
    #[serde(default)]
    pub lines: Option<usize>,
    #[serde(default)]
    pub follow: Option<bool>,
    #[serde(default)]
    pub format: Option<String>,
}

pub async fn app_logs(
    State(state): State<AppServerState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Query(q): Query<AppLogsQuery>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let (_, _) = require_env_and_app(&state, &slug, &name).await?;
    let log_path = app_log_path(state.store.data_dir(), &slug, &name);
    let tail_limit = q.lines.unwrap_or(200).clamp(1, 5000);

    let wants_sse = q.follow.unwrap_or(false)
        || headers
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.to_ascii_lowercase().contains("text/event-stream"));

    if wants_sse {
        let (rx, handle) = follow_log_file(log_path, tail_limit);
        let sse_stream = stream::unfold((rx, handle), |(mut rx, handle)| async move {
            let line = rx.recv().await?;
            let ev = Event::default().event("log").data(line);
            Some((Ok::<Event, Infallible>(ev), (rx, handle)))
        });
        return Ok(Sse::new(sse_stream)
            .keep_alive(KeepAlive::default())
            .into_response());
    }

    let lines = tail_log_lines(&log_path, tail_limit).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "LOG_READ_ERROR",
            format!("failed to read log file: {e}"),
        )
    })?;

    let wants_text = q
        .format
        .as_deref()
        .is_some_and(|f| f.eq_ignore_ascii_case("text") || f.eq_ignore_ascii_case("txt"))
        || (q.format.is_none()
            && headers
                .get(ACCEPT)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|a| {
                    a.to_ascii_lowercase().contains("text/plain")
                        && !a.to_ascii_lowercase().contains("application/json")
                }));

    if wants_text {
        let body = lines.join("\n");
        return Ok((
            StatusCode::OK,
            [(CONTENT_TYPE, "text/plain; charset=utf-8")],
            body,
        )
            .into_response());
    }

    Ok(Json(json!({
        "environment": slug,
        "app": name,
        "lines": lines,
    }))
    .into_response())
}

pub async fn get_app_config(
    State(state): State<AppServerState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (env, app) = require_env_and_app(&state, &slug, &name).await?;
    let artifact_dir = resolve_active_artifact_dir(&state, &app.id).await;
    let pending_reload = if app.kind == AppKind::Process {
        state
            .supervisor
            .is_pending_reload(&env, &app, artifact_dir.as_deref())
            .await
            .unwrap_or(false)
    } else {
        false
    };
    Ok(Json(json!({
        "environment": slug,
        "name": name,
        "kind": app.kind,
        "provider": app.provider,
        "settings": app.settings,
        "pendingReload": pending_reload,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutAppConfigRequest {
    pub settings: Value,
    #[serde(default)]
    pub provider: Option<String>,
}

pub async fn put_app_config(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Json(req): Json<PutAppConfigRequest>,
) -> ApiResult<Json<Value>> {
    let (env, mut app) = require_env_and_app(&state, &slug, &name).await?;
    app.settings = req.settings;
    if req.provider.is_some() {
        app.provider = req.provider;
    }

    let updated = state.store.update_app(&app).await.map_err(map_state_err)?;
    let artifact_dir = resolve_active_artifact_dir(&state, &updated.id).await;
    let pending_reload = if updated.kind == AppKind::Process {
        state
            .supervisor
            .is_pending_reload(&env, &updated, artifact_dir.as_deref())
            .await
            .unwrap_or(false)
    } else {
        false
    };

    record_audit(
        &state,
        &ctx.actor,
        "app.config_update",
        &format!("{slug}/{name}"),
        json!({ "pendingReload": pending_reload }),
    )
    .await;

    Ok(Json(json!({
        "environment": slug,
        "name": name,
        "settings": updated.settings,
        "pendingReload": pending_reload,
    })))
}

pub async fn update_app_release(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    body: Option<Json<DeployRequest>>,
) -> ApiResult<Json<Value>> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let outcome = state
        .deploy
        .deploy_app(&slug, &name, req)
        .await
        .map_err(map_deploy_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "app.update_release",
        &format!("{slug}/{name}"),
        json!({
            "mode": outcome.mode,
            "version": outcome.version,
            "previousVersion": outcome.previous_version,
        }),
    )
    .await;

    Ok(Json(serde_json::to_value(outcome).unwrap_or(Value::Null)))
}

pub async fn rollback_app(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    body: Option<Json<RollbackRequest>>,
) -> ApiResult<Json<Value>> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let outcome = state
        .deploy
        .rollback_app(&slug, &name, req)
        .await
        .map_err(map_deploy_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "app.rollback",
        &format!("{slug}/{name}"),
        json!({
            "mode": outcome.mode,
            "version": outcome.version,
            "previousVersion": outcome.previous_version,
        }),
    )
    .await;

    Ok(Json(serde_json::to_value(outcome).unwrap_or(Value::Null)))
}

pub async fn get_app_maintenance(
    State(state): State<AppServerState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> ApiResult<Json<AppMaintenance>> {
    let maint = state
        .store
        .get_app_maintenance(&slug, &name)
        .await
        .map_err(map_state_err)?
        .unwrap_or_default();
    Ok(Json(maint))
}

pub async fn put_app_maintenance(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Json(maint): Json<AppMaintenance>,
) -> ApiResult<Json<AppMaintenance>> {
    maint.validate().map_err(map_validation_err)?;
    let saved = state
        .store
        .set_app_maintenance(&slug, &name, &maint)
        .await
        .map_err(map_state_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "maintenance.app_set",
        &format!("{slug}/{name}"),
        json!({ "enabled": saved.enabled }),
    )
    .await;

    Ok(Json(saved))
}

pub async fn get_app_security(
    State(state): State<AppServerState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (_, _) = require_env_and_app(&state, &slug, &name).await?;
    let all = state
        .security
        .list_rules()
        .await
        .map_err(map_security_err)?;

    let app_rules: Vec<SecurityRuleRecord> = all
        .iter()
        .filter(|r| {
            matches!(&r.target, RuleTarget::Apps(apps) if apps.iter().any(|t| t.env_slug == slug && t.app_name == name))
        })
        .cloned()
        .collect();
    let inherited_env_rules: Vec<SecurityRuleRecord> = all
        .iter()
        .filter(|r| matches!(&r.target, RuleTarget::Environments(envs) if envs.iter().any(|e| e == &slug)))
        .cloned()
        .collect();
    let inherited_global_rules: Vec<SecurityRuleRecord> = all
        .into_iter()
        .filter(|r| matches!(&r.target, RuleTarget::Global))
        .collect();

    Ok(Json(json!({
        "scope": "app",
        "environment": slug,
        "app": name,
        "rules": app_rules,
        "inheritedEnvironmentRules": inherited_env_rules,
        "inheritedGlobalRules": inherited_global_rules,
    })))
}

pub async fn put_app_security(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Json(req): Json<PutScopedSecurityRequest>,
) -> ApiResult<Json<Value>> {
    let (_, _) = require_env_and_app(&state, &slug, &name).await?;
    let inputs = match req {
        PutScopedSecurityRequest::Many { rules } => rules,
        PutScopedSecurityRequest::One(one) => vec![one],
    };

    let mut saved = Vec::with_capacity(inputs.len());
    for item in inputs {
        let id = item
            .id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("app-{slug}-{name}-{}", item.kind));
        let rec = SecurityRuleRecord {
            id,
            kind: item.kind,
            target: RuleTarget::Apps(vec![AppTarget {
                env_slug: slug.clone(),
                app_name: name.clone(),
            }]),
            override_inherited: item.override_inherited,
            config: item.config,
            enabled: item.enabled,
            created_at: String::new(),
            updated_at: String::new(),
        };
        let stored = state
            .security
            .upsert_rule(&rec)
            .await
            .map_err(map_security_err)?;
        saved.push(stored);
    }

    record_audit(
        &state,
        &ctx.actor,
        "security.app_update",
        &format!("{slug}/{name}"),
        json!({ "ruleCount": saved.len() }),
    )
    .await;

    Ok(Json(json!({
        "scope": "app",
        "environment": slug,
        "app": name,
        "rules": saved,
    })))
}

pub async fn list_app_error_pages(
    State(state): State<AppServerState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> ApiResult<Json<Vec<ErrorPageTemplate>>> {
    let (_, _) = require_env_and_app(&state, &slug, &name).await?;
    let target = format!("{slug}/{name}");
    let templates: Vec<ErrorPageTemplate> = state
        .security
        .error_pages()
        .list_templates()
        .into_iter()
        .filter(|t| t.scope == ErrorPageScope::App && t.target == target)
        .collect();
    Ok(Json(templates))
}

pub async fn put_app_error_page(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Json(req): Json<UpsertErrorPageRequest>,
) -> ApiResult<Json<ErrorPageTemplate>> {
    let (_, _) = require_env_and_app(&state, &slug, &name).await?;
    let target = format!("{slug}/{name}");
    let tpl = state
        .security
        .error_pages()
        .upsert_template(
            Some(state.store.pool()),
            ErrorPageScope::App,
            &target,
            req.status_code,
            &req.template_html,
        )
        .await
        .map_err(map_security_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "error_pages.app_set",
        &target,
        json!({ "statusCode": req.status_code }),
    )
    .await;

    Ok(Json(tpl))
}

pub async fn delete_app_error_page(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Query(q): Query<ErrorPageStatusQuery>,
    body: Option<Json<ErrorPageStatusQuery>>,
) -> ApiResult<Json<Value>> {
    let (_, _) = require_env_and_app(&state, &slug, &name).await?;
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
    let target = format!("{slug}/{name}");
    let deleted = state
        .security
        .error_pages()
        .delete_template(
            Some(state.store.pool()),
            ErrorPageScope::App,
            &target,
            status_code,
        )
        .await
        .map_err(map_security_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "error_pages.app_delete",
        &target,
        json!({ "statusCode": status_code, "deleted": deleted }),
    )
    .await;

    Ok(Json(
        json!({ "deleted": deleted, "statusCode": status_code }),
    ))
}
