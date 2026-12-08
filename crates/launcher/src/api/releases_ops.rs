use std::path::PathBuf;

use axum::Json;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::releases::archive::{InstalledArtifact, list_installed_artifacts};
use crate::releases::sources::{
    ReleaseSourceSummary, ReleaseSourceTestResult, UpsertReleaseSource, delete_release_source,
    get_release_source, list_release_sources, test_release_source, upsert_release_source,
};
use crate::self_update::{
    SelfUpdateError, check_for_launcher_update, download_verify_and_install_update,
};
use crate::server::AppServerState;
use crate::state::now_utc_rfc3339;

use super::auth::RequestAuthContext;
use super::{ApiError, ApiResult, map_release_err, map_state_err, record_audit};

const RELEASE_CONFIG_SETTING_KEY: &str = "releaseConfig";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseConfig {
    #[serde(default = "default_channel")]
    pub update_channel: String,
    #[serde(default)]
    pub update_url: Option<String>,
    #[serde(default = "default_true")]
    pub auto_check: bool,
    #[serde(default)]
    pub signing_public_key: Option<String>,
}

fn default_channel() -> String {
    "stable".to_owned()
}

fn default_true() -> bool {
    true
}

impl Default for ReleaseConfig {
    fn default() -> Self {
        Self {
            update_channel: default_channel(),
            update_url: None,
            auto_check: true,
            signing_public_key: None,
        }
    }
}

async fn load_release_config(state: &AppServerState) -> Result<ReleaseConfig, ApiError> {
    let rec = state
        .store
        .get_setting(RELEASE_CONFIG_SETTING_KEY)
        .await
        .map_err(map_state_err)?;
    match rec {
        Some(r) => serde_json::from_value::<ReleaseConfig>(r.value).map_err(|e| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INVALID_RELEASE_CONFIG",
                e.to_string(),
            )
        }),
        None => Ok(ReleaseConfig::default()),
    }
}

pub async fn get_release_overview(State(state): State<AppServerState>) -> ApiResult<Json<Value>> {
    let config = load_release_config(&state).await?;
    let sources = list_release_sources(state.store.pool())
        .await
        .map_err(map_release_err)?;
    Ok(Json(json!({
        "currentVersion": env!("CARGO_PKG_VERSION"),
        "config": config,
        "sources": sources,
    })))
}

pub async fn get_release_config(
    State(state): State<AppServerState>,
) -> ApiResult<Json<ReleaseConfig>> {
    Ok(Json(load_release_config(&state).await?))
}

pub async fn put_release_config(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(cfg): Json<ReleaseConfig>,
) -> ApiResult<Json<ReleaseConfig>> {
    let val = serde_json::to_value(&cfg)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "JSON_ERROR", e.to_string()))?;
    state
        .store
        .set_user_setting(RELEASE_CONFIG_SETTING_KEY, val)
        .await
        .map_err(map_state_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "release.config_update",
        "releaseConfig",
        json!({ "updateChannel": cfg.update_channel, "autoCheck": cfg.auto_check }),
    )
    .await;

    Ok(Json(cfg))
}

pub async fn list_sources(
    State(state): State<AppServerState>,
) -> ApiResult<Json<Vec<ReleaseSourceSummary>>> {
    let sources = list_release_sources(state.store.pool())
        .await
        .map_err(map_release_err)?;
    Ok(Json(sources))
}

pub async fn create_or_update_source(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Json(input): Json<UpsertReleaseSource>,
) -> ApiResult<(StatusCode, Json<ReleaseSourceSummary>)> {
    let master_key = state.observability.master_key_snapshot();
    let saved = upsert_release_source(state.store.pool(), &master_key, &input)
        .await
        .map_err(map_release_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "release.source_upsert",
        &saved.name,
        json!({ "url": saved.url, "hasToken": saved.has_token, "isDefault": saved.is_default }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(saved)))
}

pub async fn get_source(
    State(state): State<AppServerState>,
    AxumPath(name): AxumPath<String>,
) -> ApiResult<Json<ReleaseSourceSummary>> {
    let src = get_release_source(state.store.pool(), &name)
        .await
        .map_err(map_release_err)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("release source '{name}' not found"),
            )
        })?;
    Ok(Json(src))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutReleaseSourceBody {
    pub url: String,
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub read_token: Option<String>,
    #[serde(default)]
    pub clear_token: bool,
    #[serde(default)]
    pub is_default: bool,
}

pub async fn put_source(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(name): AxumPath<String>,
    Json(body): Json<PutReleaseSourceBody>,
) -> ApiResult<Json<ReleaseSourceSummary>> {
    let input = UpsertReleaseSource {
        name: name.clone(),
        url: body.url,
        repository: body.repository,
        read_token: body.read_token,
        clear_token: body.clear_token,
        is_default: body.is_default,
    };
    let master_key = state.observability.master_key_snapshot();
    let saved = upsert_release_source(state.store.pool(), &master_key, &input)
        .await
        .map_err(map_release_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "release.source_upsert",
        &saved.name,
        json!({ "url": saved.url, "hasToken": saved.has_token, "isDefault": saved.is_default }),
    )
    .await;

    Ok(Json(saved))
}

pub async fn delete_source(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath(name): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let deleted = delete_release_source(state.store.pool(), &name)
        .await
        .map_err(map_release_err)?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("release source '{name}' not found"),
        ));
    }

    record_audit(
        &state,
        &ctx.actor,
        "release.source_delete",
        &name,
        json!({ "deleted": true }),
    )
    .await;

    Ok(Json(json!({ "deleted": true, "name": name })))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestSourceRequest {
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub repository: Option<String>,
}

pub async fn test_source(
    State(state): State<AppServerState>,
    AxumPath(name): AxumPath<String>,
    body: Option<Json<TestSourceRequest>>,
) -> ApiResult<Json<ReleaseSourceTestResult>> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let master_key = state.observability.master_key_snapshot();
    let res = test_release_source(
        state.store.pool(),
        &master_key,
        &name,
        req.channel.as_deref(),
        req.repository.as_deref(),
    )
    .await
    .map_err(map_release_err)?;
    Ok(Json(res))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactsQuery {
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub app: Option<String>,
}

pub async fn list_artifacts(
    State(state): State<AppServerState>,
    Query(q): Query<ArtifactsQuery>,
) -> ApiResult<Json<Vec<InstalledArtifact>>> {
    if let Some(app_id) = q.app_id.as_deref().filter(|s| !s.trim().is_empty()) {
        let items = list_installed_artifacts(state.store.pool(), app_id)
            .await
            .map_err(map_release_err)?;
        return Ok(Json(items));
    }

    if let (Some(env), Some(app_name)) = (
        q.environment.as_deref().filter(|s| !s.trim().is_empty()),
        q.app.as_deref().filter(|s| !s.trim().is_empty()),
    ) {
        let app = state
            .store
            .get_app(env, app_name)
            .await
            .map_err(map_state_err)?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    format!("app '{env}/{app_name}' not found"),
                )
            })?;
        let items = list_installed_artifacts(state.store.pool(), &app.id)
            .await
            .map_err(map_release_err)?;
        return Ok(Json(items));
    }

    let envs = state
        .store
        .list_environments()
        .await
        .map_err(map_state_err)?;
    let mut all = Vec::new();
    for env in envs {
        if let Some(filter_env) = q.environment.as_deref()
            && env.slug != filter_env
        {
            continue;
        }
        let apps = state
            .store
            .list_apps(&env.slug)
            .await
            .map_err(map_state_err)?;
        for app in apps {
            let mut items = list_installed_artifacts(state.store.pool(), &app.id)
                .await
                .map_err(map_release_err)?;
            all.append(&mut items);
        }
    }
    Ok(Json(all))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LauncherUpdateCheckResponse {
    pub current_version: String,
    pub update_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available_version: Option<String>,
    pub channel: String,
    pub checked_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub message: String,
}

fn map_self_update_err(err: SelfUpdateError) -> ApiError {
    match &err {
        SelfUpdateError::InvalidManifest(_) => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "INVALID_UPDATE_MANIFEST",
            err.to_string(),
        ),
        SelfUpdateError::Http(_) => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "UPDATE_FEED_ERROR",
            err.to_string(),
        ),
        SelfUpdateError::Sha256Mismatch(_) => ApiError::new(
            StatusCode::BAD_REQUEST,
            "UPDATE_SHA256_MISMATCH",
            err.to_string(),
        ),
        SelfUpdateError::SignatureVerificationFailed(_) => ApiError::new(
            StatusCode::BAD_REQUEST,
            "UPDATE_SIGNATURE_FAILED",
            err.to_string(),
        ),
        SelfUpdateError::SelfCheckFailed(_) => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "UPDATE_SELF_CHECK_FAILED",
            err.to_string(),
        ),
        _ => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SELF_UPDATE_ERROR",
            err.to_string(),
        ),
    }
}

pub async fn check_launcher_update(
    State(state): State<AppServerState>,
) -> ApiResult<Json<LauncherUpdateCheckResponse>> {
    let cfg = load_release_config(&state).await?;
    let current = env!("CARGO_PKG_VERSION").to_owned();
    let checked_at = now_utc_rfc3339();

    let env_url = std::env::var("NEOSCO_UPDATE_URL").ok();
    let update_url = cfg
        .update_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| env_url.as_deref().map(str::trim).filter(|s| !s.is_empty()));

    let Some(feed_url) = update_url else {
        return Ok(Json(LauncherUpdateCheckResponse {
            current_version: current,
            update_available: false,
            available_version: None,
            channel: cfg.update_channel,
            checked_at,
            download_url: None,
            sha256: None,
            signature_url: None,
            notes: None,
            message: "No launcher self-update feed URL configured.".to_owned(),
        }));
    };

    let (outcome, _manifest) = check_for_launcher_update(feed_url, &current, true)
        .await
        .map_err(map_self_update_err)?;

    Ok(Json(LauncherUpdateCheckResponse {
        current_version: outcome.current_version,
        update_available: outcome.update_available,
        available_version: outcome.available_version,
        channel: cfg.update_channel,
        checked_at,
        download_url: outcome.download_url,
        sha256: outcome.sha256,
        signature_url: outcome.signature_url,
        notes: outcome.notes,
        message: outcome.message,
    }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyLauncherUpdateRequest {
    #[serde(default)]
    pub manifest_url: Option<String>,
    #[serde(default)]
    pub stage_only: bool,
    #[serde(default)]
    pub target_binary_path: Option<PathBuf>,
}

pub async fn apply_launcher_update(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    body: Option<Json<ApplyLauncherUpdateRequest>>,
) -> ApiResult<Json<Value>> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let cfg = load_release_config(&state).await?;
    let current = env!("CARGO_PKG_VERSION").to_owned();

    let env_url = std::env::var("NEOSCO_UPDATE_URL").ok();
    let feed_url = req
        .manifest_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            cfg.update_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| env_url.as_deref().map(str::trim).filter(|s| !s.is_empty()));

    let Some(url) = feed_url else {
        return Ok(Json(json!({
            "status": "up_to_date",
            "currentVersion": current,
            "updateApplied": false,
            "message": "No launcher self-update feed URL configured.",
        })));
    };

    let (check, _) = check_for_launcher_update(url, &current, true)
        .await
        .map_err(map_self_update_err)?;
    if !check.update_available {
        return Ok(Json(json!({
            "status": "up_to_date",
            "currentVersion": current,
            "updateApplied": false,
            "message": "Launcher is already at the latest version.",
        })));
    }

    let current_exe_target = if req.stage_only {
        None
    } else if let Some(custom) = req.target_binary_path.as_ref() {
        Some(custom.clone())
    } else {
        std::env::current_exe().ok()
    };

    let applied = download_verify_and_install_update(
        url,
        state.store.data_dir(),
        &current,
        cfg.signing_public_key.as_deref(),
        current_exe_target.as_deref(),
        true,
    )
    .await
    .map_err(map_self_update_err)?;

    record_audit(
        &state,
        &ctx.actor,
        if applied.installed {
            "launcher.update_applied"
        } else {
            "launcher.update_staged"
        },
        "neosco-launcher",
        json!({
            "fromVersion": applied.from_version,
            "toVersion": applied.to_version,
            "sha256": applied.sha256,
            "signatureVerified": applied.signature_verified,
            "selfCheckPassed": applied.self_check_passed,
            "installed": applied.installed,
        }),
    )
    .await;

    Ok(Json(json!({
        "status": if applied.installed { "applied" } else { "staged" },
        "currentVersion": current,
        "targetVersion": applied.to_version,
        "stagedPath": applied.staged_path.display().to_string(),
        "prevBinaryPath": applied.prev_binary_path.map(|p| p.display().to_string()),
        "sha256": applied.sha256,
        "signatureVerified": applied.signature_verified,
        "selfCheckPassed": applied.self_check_passed,
        "installed": applied.installed,
        "restartScheduled": applied.restart_scheduled,
        "updateApplied": true,
        "message": if applied.installed {
            format!("Launcher update {} verified, self-checked, and installed (.prev backup created).", applied.to_version)
        } else {
            format!("Launcher update {} verified and staged.", applied.to_version)
        },
    })))
}
