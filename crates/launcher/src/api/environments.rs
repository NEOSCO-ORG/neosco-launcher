use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::contracts::app::{App, AppKind};
use crate::contracts::environment::{DesiredState, Environment, EnvironmentDoc};
use crate::contracts::maintenance::MaintenanceWindow;
use crate::releases::archive::get_active_artifact;
use crate::security::config::{RuleTarget, SecurityRuleRecord};
use crate::security::error_pages::{ErrorPageScope, ErrorPageTemplate};
use crate::server::AppServerState;
use crate::state::PortBlock;
use crate::state::models::{SecretMeta, now_utc_rfc3339};

use super::auth::RequestAuthContext;
use super::{
    ApiError, ApiResult, map_security_err, map_state_err, map_supervisor_err, map_validation_err,
    record_audit,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateEnvironmentRequest {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub slug: String,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub default_app: Option<String>,
    #[serde(default = "default_channel")]
    pub channel: String,
    #[serde(default)]
    pub canonical_domain_only: bool,
    #[serde(default = "default_true")]
    pub public_status_visible: bool,
    #[serde(default)]
    pub desired_state: DesiredState,
}

fn default_schema_version() -> String {
    "1".to_owned()
}
fn default_channel() -> String {
    "stable".to_owned()
}
fn default_true() -> bool {
    true
}

pub async fn list_environments(
    State(state): State<AppServerState>,
) -> ApiResult<Json<Vec<Environment>>> {
    let envs = state
        .store
        .list_environments()
        .await
        .map_err(map_state_err)?;
    Ok(Json(envs))
}

pub async fn create_environment(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(req): Json<CreateEnvironmentRequest>,
) -> ApiResult<(StatusCode, Json<Environment>)> {
    let env = Environment {
        schema_version: req.schema_version,
        slug: req.slug,
        alias: req.alias,
        display_name: req.display_name,
        group: req.group,
        domains: req.domains,
        default_app: req.default_app,
        channel: req.channel,
        canonical_domain_only: req.canonical_domain_only,
        public_status_visible: req.public_status_visible,
        desired_state: req.desired_state,
    };
    let created = state
        .store
        .create_environment(&env)
        .await
        .map_err(map_state_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "environment.create",
        &created.slug,
        json!({ "alias": created.effective_alias(), "desiredState": created.desired_state }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn get_environment(
    State(state): State<AppServerState>,
    AxumPath(slug): AxumPath<String>,
) -> ApiResult<Json<Environment>> {
    let env = state
        .store
        .get_environment(&slug)
        .await
        .map_err(map_state_err)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("environment '{slug}' not found"),
            )
        })?;
    Ok(Json(env))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateEnvironmentRequest {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub default_app: Option<String>,
    #[serde(default = "default_channel")]
    pub channel: String,
    #[serde(default)]
    pub canonical_domain_only: bool,
    #[serde(default = "default_true")]
    pub public_status_visible: bool,
}

pub async fn update_environment(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<UpdateEnvironmentRequest>,
) -> ApiResult<Json<Environment>> {
    if let Some(ref body_slug) = req.slug
        && body_slug != &slug
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "SLUG_MISMATCH",
            "environment slug in body does not match URL path",
        ));
    }

    let doc = EnvironmentDoc {
        schema_version: req.schema_version,
        slug: slug.clone(),
        alias: req.alias,
        display_name: req.display_name,
        group: req.group,
        domains: req.domains,
        default_app: req.default_app,
        channel: req.channel,
        canonical_domain_only: req.canonical_domain_only,
        public_status_visible: req.public_status_visible,
    };
    let updated = state
        .store
        .update_environment(&doc)
        .await
        .map_err(map_state_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "environment.update",
        &slug,
        json!({ "alias": updated.effective_alias() }),
    )
    .await;

    Ok(Json(updated))
}

pub async fn delete_environment(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let apps = state.store.list_apps(&slug).await.map_err(map_state_err)?;
    for app in &apps {
        if app.kind == AppKind::Process {
            let _ = state.supervisor.stop_app_by_id(&app.id).await;
        }
    }

    let deleted = state
        .store
        .delete_environment(&slug)
        .await
        .map_err(map_state_err)?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("environment '{slug}' not found"),
        ));
    }

    record_audit(
        &state,
        &ctx.actor,
        "environment.delete",
        &slug,
        json!({ "appsRemoved": apps.len() }),
    )
    .await;

    Ok(Json(json!({ "deleted": true, "slug": slug })))
}

async fn start_env_desired_apps(
    state: &AppServerState,
    env: &Environment,
) -> Result<(Vec<String>, Vec<Value>), ApiError> {
    let apps = state
        .store
        .list_apps(&env.slug)
        .await
        .map_err(map_state_err)?;
    let mut started = Vec::new();
    let mut errors = Vec::new();

    for app in apps {
        if app.kind != AppKind::Process || app.desired_state != DesiredState::Running {
            continue;
        }
        if state.supervisor.get_app_runtime(&app.id).is_some() {
            continue;
        }
        let artifact_dir = get_active_artifact(state.store.pool(), &app.id)
            .await
            .ok()
            .flatten()
            .map(|a| std::path::PathBuf::from(a.extracted_path));
        match state
            .supervisor
            .start_app(env, &app, artifact_dir.as_deref())
            .await
        {
            Ok(_) => started.push(app.name),
            Err(err) => errors.push(json!({ "app": app.name, "error": err.to_string() })),
        }
    }

    Ok((started, errors))
}

pub async fn start_environment(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let env = state
        .store
        .set_environment_desired_state(&slug, DesiredState::Running)
        .await
        .map_err(map_state_err)?;

    let (started, errors) = start_env_desired_apps(&state, &env).await?;

    record_audit(
        &state,
        &ctx.actor,
        "environment.start",
        &slug,
        json!({ "startedApps": started, "errors": errors }),
    )
    .await;

    Ok(Json(json!({
        "environment": env,
        "startedApps": started,
        "errors": errors,
    })))
}

pub async fn stop_environment(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let env = state
        .store
        .set_environment_desired_state(&slug, DesiredState::Stopped)
        .await
        .map_err(map_state_err)?;

    let apps = state.store.list_apps(&slug).await.map_err(map_state_err)?;
    let mut stopped = Vec::new();
    for app in apps {
        if app.kind == AppKind::Process {
            state
                .supervisor
                .stop_app_by_id(&app.id)
                .await
                .map_err(map_supervisor_err)?;
            stopped.push(app.name);
        }
    }

    record_audit(
        &state,
        &ctx.actor,
        "environment.stop",
        &slug,
        json!({ "stoppedApps": stopped }),
    )
    .await;

    Ok(Json(json!({
        "environment": env,
        "stoppedApps": stopped,
    })))
}

pub async fn restart_environment(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let env = state
        .store
        .set_environment_desired_state(&slug, DesiredState::Running)
        .await
        .map_err(map_state_err)?;

    let apps = state.store.list_apps(&slug).await.map_err(map_state_err)?;
    for app in &apps {
        if app.kind == AppKind::Process {
            state
                .supervisor
                .stop_app_by_id(&app.id)
                .await
                .map_err(map_supervisor_err)?;
        }
    }

    let (started, errors) = start_env_desired_apps(&state, &env).await?;

    record_audit(
        &state,
        &ctx.actor,
        "environment.restart",
        &slug,
        json!({ "startedApps": started, "errors": errors }),
    )
    .await;

    Ok(Json(json!({
        "environment": env,
        "startedApps": started,
        "errors": errors,
    })))
}

pub async fn environment_status(
    State(state): State<AppServerState>,
    AxumPath(slug): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let env = state
        .store
        .get_environment(&slug)
        .await
        .map_err(map_state_err)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("environment '{slug}' not found"),
            )
        })?;
    let port_block = state
        .store
        .get_port_block(&slug)
        .await
        .map_err(map_state_err)?;
    let apps = state.store.list_apps(&slug).await.map_err(map_state_err)?;
    let windows = state
        .store
        .list_maintenance_windows(&slug)
        .await
        .map_err(map_state_err)?;

    let app_statuses: Vec<Value> = apps
        .into_iter()
        .map(|app| {
            let runtime = state.supervisor.get_app_runtime(&app.id);
            json!({
                "app": app,
                "runtime": runtime,
            })
        })
        .collect();

    Ok(Json(json!({
        "environment": env,
        "portBlock": port_block,
        "maintenanceWindows": windows,
        "apps": app_statuses,
    })))
}

// -----------------------------------------------------------------------------
// Clone, Export, Import (strictly secret-safe)
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloneEnvironmentRequest {
    pub target_slug: String,
    #[serde(default)]
    pub target_alias: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
}

pub async fn clone_environment(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<CloneEnvironmentRequest>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let src_env = state
        .store
        .get_environment(&slug)
        .await
        .map_err(map_state_err)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("environment '{slug}' not found"),
            )
        })?;

    if req.target_slug == slug {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "INVALID_CLONE_TARGET",
            "targetSlug must differ from source environment slug",
        ));
    }

    let src_apps = state.store.list_apps(&slug).await.map_err(map_state_err)?;
    let src_secrets = state
        .store
        .list_secret_names(&slug)
        .await
        .map_err(map_state_err)?;

    let cloned_env_req = Environment {
        schema_version: src_env.schema_version.clone(),
        slug: req.target_slug.clone(),
        alias: req.target_alias,
        display_name: req
            .display_name
            .or_else(|| src_env.display_name.map(|d| format!("{d} (Clone)"))),
        group: src_env.group.clone(),
        domains: req.domains,
        default_app: src_env.default_app.clone(),
        channel: src_env.channel.clone(),
        canonical_domain_only: false,
        public_status_visible: src_env.public_status_visible,
        desired_state: DesiredState::Stopped,
    };

    let created_env = state
        .store
        .create_environment(&cloned_env_req)
        .await
        .map_err(map_state_err)?;
    let port_block = state
        .store
        .get_port_block(&created_env.slug)
        .await
        .map_err(map_state_err)?;

    let now = now_utc_rfc3339();
    let mut created_apps = Vec::with_capacity(src_apps.len());
    for app in src_apps {
        let cloned_app = App {
            id: Uuid::new_v4().to_string(),
            environment: created_env.slug.clone(),
            name: app.name,
            alias: app.alias,
            display_name: app.display_name,
            domains: Vec::new(),
            kind: app.kind,
            provider: app.provider,
            settings: app.settings,
            desired_state: DesiredState::Stopped,
            public_status_visible: app.public_status_visible,
            canonical_domain_only: false,
            created_at: now.clone(),
            updated_at: now.clone(),
        };
        let saved = state
            .store
            .create_app(&cloned_app)
            .await
            .map_err(map_state_err)?;
        created_apps.push(saved);
    }

    let secret_placeholders: Vec<SecretPlaceholder> = src_secrets
        .into_iter()
        .map(|s| SecretPlaceholder {
            name: s.name.clone(),
            placeholder: format!("${{{}}}", s.name),
        })
        .collect();

    record_audit(
        &state,
        &ctx.actor,
        "environment.clone",
        &created_env.slug,
        json!({
            "sourceSlug": slug,
            "appsCloned": created_apps.len(),
            "secretPlaceholderCount": secret_placeholders.len(),
        }),
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "environment": created_env,
            "portBlock": port_block,
            "apps": created_apps,
            "secretPlaceholders": secret_placeholders,
        })),
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretPlaceholder {
    pub name: String,
    pub placeholder: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedAppConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    pub kind: AppKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default)]
    pub settings: Value,
    #[serde(default)]
    pub desired_state: DesiredState,
    #[serde(default = "default_true")]
    pub public_status_visible: bool,
    #[serde(default)]
    pub canonical_domain_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentSnapshot {
    pub schema_version: String,
    pub exported_at: String,
    pub environment: EnvironmentDoc,
    #[serde(default)]
    pub desired_state: DesiredState,
    #[serde(default)]
    pub apps: Vec<ExportedAppConfig>,
    #[serde(default)]
    pub secret_placeholders: Vec<SecretPlaceholder>,
    #[serde(default)]
    pub maintenance_windows: Vec<MaintenanceWindow>,
    #[serde(default)]
    pub security_rules: Vec<SecurityRuleRecord>,
}

pub async fn build_environment_snapshot(
    state: &AppServerState,
    slug: &str,
) -> Result<EnvironmentSnapshot, ApiError> {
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
    let desired_state = env.desired_state;
    let apps = state.store.list_apps(slug).await.map_err(map_state_err)?;
    let secrets = state
        .store
        .list_secret_names(slug)
        .await
        .map_err(map_state_err)?;
    let maintenance_windows = state
        .store
        .list_maintenance_windows(slug)
        .await
        .map_err(map_state_err)?;
    let all_rules = state
        .security
        .list_rules()
        .await
        .map_err(map_security_err)?;
    let env_rules: Vec<SecurityRuleRecord> = all_rules
        .into_iter()
        .filter(|r| match &r.target {
            RuleTarget::Environments(envs) => envs.iter().any(|e| e == slug),
            RuleTarget::Apps(targets) => targets.iter().any(|t| t.env_slug == slug),
            RuleTarget::Global => false,
        })
        .collect();

    Ok(EnvironmentSnapshot {
        schema_version: "1".to_owned(),
        exported_at: now_utc_rfc3339(),
        environment: EnvironmentDoc::from(env),
        desired_state,
        apps: apps
            .into_iter()
            .map(|a| ExportedAppConfig {
                name: a.name,
                alias: a.alias,
                display_name: a.display_name,
                domains: a.domains,
                kind: a.kind,
                provider: a.provider,
                settings: sanitize_exported_app_settings(a.settings),
                desired_state: a.desired_state,
                public_status_visible: a.public_status_visible,
                canonical_domain_only: a.canonical_domain_only,
            })
            .collect(),
        secret_placeholders: secrets
            .into_iter()
            .map(|s| SecretPlaceholder {
                name: s.name.clone(),
                placeholder: format!("${{{}}}", s.name),
            })
            .collect(),
        maintenance_windows,
        security_rules: env_rules,
    })
}

fn sanitize_exported_app_settings(mut settings: Value) -> Value {
    if let Some(obj) = settings.as_object_mut()
        && obj.contains_key("password")
    {
        obj.insert(
            "password".to_owned(),
            Value::String("${DB_PASSWORD}".to_owned()),
        );
    }
    settings
}

pub async fn export_environment(
    State(state): State<AppServerState>,
    AxumPath(slug): AxumPath<String>,
) -> ApiResult<Json<EnvironmentSnapshot>> {
    let snap = build_environment_snapshot(&state, &slug).await?;
    Ok(Json(snap))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportEnvironmentRequest {
    pub snapshot: EnvironmentSnapshot,
    #[serde(default)]
    pub target_slug: Option<String>,
    #[serde(default)]
    pub target_alias: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum ImportEnvironmentPayload {
    Wrapped(ImportEnvironmentRequest),
    Direct(EnvironmentSnapshot),
}

pub async fn import_environment(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(payload): Json<ImportEnvironmentPayload>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (mut snapshot, target_slug, target_alias, overwrite) = match payload {
        ImportEnvironmentPayload::Wrapped(w) => {
            (w.snapshot, w.target_slug, w.target_alias, w.overwrite)
        }
        ImportEnvironmentPayload::Direct(s) => (s, None, None, false),
    };

    if let Some(s) = target_slug {
        snapshot.environment.slug = s;
    }
    if let Some(a) = target_alias {
        snapshot.environment.alias = Some(a);
    }

    let slug = snapshot.environment.slug.clone();
    let existing = state
        .store
        .get_environment(&slug)
        .await
        .map_err(map_state_err)?;

    let env = if existing.is_some() {
        if !overwrite {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "CONFLICT",
                format!("environment '{slug}' already exists; pass overwrite=true to update"),
            ));
        }
        state
            .store
            .update_environment(&snapshot.environment)
            .await
            .map_err(map_state_err)?
    } else {
        let new_env = Environment::from_doc(snapshot.environment.clone(), DesiredState::Stopped);
        state
            .store
            .create_environment(&new_env)
            .await
            .map_err(map_state_err)?
    };

    let now = now_utc_rfc3339();
    let mut imported_apps = Vec::new();
    for app_cfg in snapshot.apps {
        if let Some(mut existing_app) = state
            .store
            .get_app(&slug, &app_cfg.name)
            .await
            .map_err(map_state_err)?
        {
            existing_app.alias = app_cfg.alias;
            existing_app.display_name = app_cfg.display_name;
            existing_app.domains = app_cfg.domains;
            existing_app.kind = app_cfg.kind;
            existing_app.provider = app_cfg.provider;
            existing_app.settings = app_cfg.settings;
            existing_app.public_status_visible = app_cfg.public_status_visible;
            existing_app.canonical_domain_only = app_cfg.canonical_domain_only;
            let updated = state
                .store
                .update_app(&existing_app)
                .await
                .map_err(map_state_err)?;
            imported_apps.push(updated);
        } else {
            let new_app = App {
                id: Uuid::new_v4().to_string(),
                environment: slug.clone(),
                name: app_cfg.name,
                alias: app_cfg.alias,
                display_name: app_cfg.display_name,
                domains: app_cfg.domains,
                kind: app_cfg.kind,
                provider: app_cfg.provider,
                settings: app_cfg.settings,
                desired_state: DesiredState::Stopped,
                public_status_visible: app_cfg.public_status_visible,
                canonical_domain_only: app_cfg.canonical_domain_only,
                created_at: now.clone(),
                updated_at: now.clone(),
            };
            let created = state
                .store
                .create_app(&new_app)
                .await
                .map_err(map_state_err)?;
            imported_apps.push(created);
        }
    }

    for mut rule in snapshot.security_rules {
        rule.target = match rule.target {
            RuleTarget::Environments(_) => RuleTarget::Environments(vec![slug.clone()]),
            RuleTarget::Apps(apps) => RuleTarget::Apps(
                apps.into_iter()
                    .map(|mut t| {
                        t.env_slug = slug.clone();
                        t
                    })
                    .collect(),
            ),
            RuleTarget::Global => continue,
        };
        let _ = state.security.upsert_rule(&rule).await;
    }

    let missing_secrets: Vec<String> = snapshot
        .secret_placeholders
        .iter()
        .map(|s| s.name.clone())
        .collect();

    record_audit(
        &state,
        &ctx.actor,
        "environment.import",
        &slug,
        json!({ "appsImported": imported_apps.len(), "missingSecrets": missing_secrets }),
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "environment": env,
            "apps": imported_apps,
            "missingSecrets": missing_secrets,
        })),
    ))
}

// -----------------------------------------------------------------------------
// Ports, Secrets, Maintenance, Security, Error Pages
// -----------------------------------------------------------------------------

pub async fn get_environment_ports(
    State(state): State<AppServerState>,
    AxumPath(slug): AxumPath<String>,
) -> ApiResult<Json<Option<PortBlock>>> {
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
    let block = state
        .store
        .get_port_block(&slug)
        .await
        .map_err(map_state_err)?;
    Ok(Json(block))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetPortBlockRequest {
    pub block_index: u16,
}

pub async fn set_environment_ports(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<SetPortBlockRequest>,
) -> ApiResult<Json<PortBlock>> {
    let block = state
        .store
        .set_port_block_manual(&slug, req.block_index)
        .await
        .map_err(map_state_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "environment.ports.set",
        &slug,
        json!({ "blockIndex": block.block_index, "basePort": block.base_port }),
    )
    .await;

    Ok(Json(block))
}

pub async fn allocate_environment_ports(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
) -> ApiResult<Json<PortBlock>> {
    let block = state
        .store
        .allocate_port_block(&slug)
        .await
        .map_err(map_state_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "environment.ports.allocate",
        &slug,
        json!({ "blockIndex": block.block_index, "basePort": block.base_port }),
    )
    .await;

    Ok(Json(block))
}

pub async fn release_environment_ports(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let released = state
        .store
        .release_port_block(&slug)
        .await
        .map_err(map_state_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "environment.ports.release",
        &slug,
        json!({ "released": released }),
    )
    .await;

    Ok(Json(json!({ "released": released, "environment": slug })))
}

pub async fn list_secrets(
    State(state): State<AppServerState>,
    AxumPath(slug): AxumPath<String>,
) -> ApiResult<Json<Vec<SecretMeta>>> {
    let names = state
        .store
        .list_secret_names(&slug)
        .await
        .map_err(map_state_err)?;
    Ok(Json(names))
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum PutSecretRequest {
    Single { name: String, value: String },
    Batch { secrets: BTreeMap<String, String> },
}

pub async fn put_secret(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<PutSecretRequest>,
) -> ApiResult<Json<Value>> {
    match req {
        PutSecretRequest::Single { name, value } => {
            let meta = state
                .store
                .set_secret(&slug, &name, &value)
                .await
                .map_err(map_state_err)?;
            record_audit(
                &state,
                &ctx.actor,
                "secret.set",
                &slug,
                json!({ "secretName": meta.name }),
            )
            .await;
            Ok(Json(serde_json::to_value(meta).unwrap_or(Value::Null)))
        }
        PutSecretRequest::Batch { secrets } => {
            let mut saved = Vec::with_capacity(secrets.len());
            let mut names = Vec::with_capacity(secrets.len());
            for (name, value) in secrets {
                let meta = state
                    .store
                    .set_secret(&slug, &name, &value)
                    .await
                    .map_err(map_state_err)?;
                names.push(meta.name.clone());
                saved.push(meta);
            }
            record_audit(
                &state,
                &ctx.actor,
                "secret.set_batch",
                &slug,
                json!({ "secretNames": names }),
            )
            .await;
            Ok(Json(json!({ "secrets": saved })))
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretNameQuery {
    pub name: Option<String>,
}

pub async fn delete_secret(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
    Query(q): Query<SecretNameQuery>,
    body: Option<Json<SecretNameQuery>>,
) -> ApiResult<Json<Value>> {
    let name = q
        .name
        .or_else(|| body.and_then(|b| b.0.name))
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "MISSING_SECRET_NAME",
                "secret 'name' is required",
            )
        })?;
    let deleted = state
        .store
        .delete_secret(&slug, &name)
        .await
        .map_err(map_state_err)?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("secret '{name}' not found in environment '{slug}'"),
        ));
    }
    record_audit(
        &state,
        &ctx.actor,
        "secret.delete",
        &slug,
        json!({ "secretName": name }),
    )
    .await;
    Ok(Json(json!({ "deleted": true, "name": name })))
}

pub async fn list_maintenance(
    State(state): State<AppServerState>,
    AxumPath(slug): AxumPath<String>,
) -> ApiResult<Json<Vec<MaintenanceWindow>>> {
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
    let windows = state
        .store
        .list_maintenance_windows(&slug)
        .await
        .map_err(map_state_err)?;
    Ok(Json(windows))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateMaintenanceWindowRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub starts_at: String,
    pub ends_at: String,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
}

pub async fn create_maintenance(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<CreateMaintenanceWindowRequest>,
) -> ApiResult<(StatusCode, Json<MaintenanceWindow>)> {
    let window = MaintenanceWindow {
        id: req
            .id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string()),
        starts_at: req.starts_at,
        ends_at: req.ends_at,
        message: req.message,
        allowed_ips: req.allowed_ips,
    };
    window.validate().map_err(map_validation_err)?;
    let created = state
        .store
        .create_maintenance_window(&slug, &window)
        .await
        .map_err(map_state_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "maintenance.window_create",
        &slug,
        json!({ "windowId": created.id, "startsAt": created.starts_at, "endsAt": created.ends_at }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(created)))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MaintenanceIdQuery {
    pub id: Option<String>,
}

pub async fn delete_maintenance(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
    Query(q): Query<MaintenanceIdQuery>,
    body: Option<Json<MaintenanceIdQuery>>,
) -> ApiResult<Json<Value>> {
    let id = q.id.or_else(|| body.and_then(|b| b.0.id)).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "MISSING_WINDOW_ID",
            "maintenance window 'id' is required",
        )
    })?;
    let deleted = state
        .store
        .delete_maintenance_window(&slug, &id)
        .await
        .map_err(map_state_err)?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("maintenance window '{id}' not found in environment '{slug}'"),
        ));
    }

    record_audit(
        &state,
        &ctx.actor,
        "maintenance.window_delete",
        &slug,
        json!({ "windowId": id }),
    )
    .await;

    Ok(Json(json!({ "deleted": true, "id": id })))
}

pub async fn get_environment_security(
    State(state): State<AppServerState>,
    AxumPath(slug): AxumPath<String>,
) -> ApiResult<Json<Value>> {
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
    let all = state
        .security
        .list_rules()
        .await
        .map_err(map_security_err)?;
    let env_rules: Vec<SecurityRuleRecord> = all
        .iter()
        .filter(|r| matches!(&r.target, RuleTarget::Environments(envs) if envs.iter().any(|e| e == &slug)))
        .cloned()
        .collect();
    let global_rules: Vec<SecurityRuleRecord> = all
        .into_iter()
        .filter(|r| matches!(&r.target, RuleTarget::Global))
        .collect();

    Ok(Json(json!({
        "scope": "environment",
        "environment": slug,
        "rules": env_rules,
        "inheritedGlobalRules": global_rules,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedRuleInput {
    #[serde(default)]
    pub id: Option<String>,
    pub kind: String,
    #[serde(default)]
    pub override_inherited: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub config: Value,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum PutScopedSecurityRequest {
    Many { rules: Vec<ScopedRuleInput> },
    One(ScopedRuleInput),
}

pub async fn put_environment_security(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<PutScopedSecurityRequest>,
) -> ApiResult<Json<Value>> {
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

    let inputs = match req {
        PutScopedSecurityRequest::Many { rules } => rules,
        PutScopedSecurityRequest::One(one) => vec![one],
    };

    let mut saved = Vec::with_capacity(inputs.len());
    for item in inputs {
        let id = item
            .id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("env-{slug}-{}", item.kind));
        let rec = SecurityRuleRecord {
            id,
            kind: item.kind,
            target: RuleTarget::Environments(vec![slug.clone()]),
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
        "security.environment_update",
        &slug,
        json!({ "ruleCount": saved.len() }),
    )
    .await;

    Ok(Json(json!({
        "scope": "environment",
        "environment": slug,
        "rules": saved,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertErrorPageRequest {
    pub status_code: u16,
    pub template_html: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorPageStatusQuery {
    pub status_code: Option<u16>,
}

pub async fn list_environment_error_pages(
    State(state): State<AppServerState>,
    AxumPath(slug): AxumPath<String>,
) -> ApiResult<Json<Vec<ErrorPageTemplate>>> {
    let templates: Vec<ErrorPageTemplate> = state
        .security
        .error_pages()
        .list_templates()
        .into_iter()
        .filter(|t| t.scope == ErrorPageScope::Environment && t.target == slug)
        .collect();
    Ok(Json(templates))
}

pub async fn put_environment_error_page(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<UpsertErrorPageRequest>,
) -> ApiResult<Json<ErrorPageTemplate>> {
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

    let tpl = state
        .security
        .error_pages()
        .upsert_template(
            Some(state.store.pool()),
            ErrorPageScope::Environment,
            &slug,
            req.status_code,
            &req.template_html,
        )
        .await
        .map_err(map_security_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "error_pages.environment_set",
        &slug,
        json!({ "statusCode": req.status_code }),
    )
    .await;

    Ok(Json(tpl))
}

pub async fn delete_environment_error_page(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(slug): AxumPath<String>,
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
            ErrorPageScope::Environment,
            &slug,
            status_code,
        )
        .await
        .map_err(map_security_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "error_pages.environment_delete",
        &slug,
        json!({ "statusCode": status_code, "deleted": deleted }),
    )
    .await;

    Ok(Json(
        json!({ "deleted": deleted, "statusCode": status_code }),
    ))
}
