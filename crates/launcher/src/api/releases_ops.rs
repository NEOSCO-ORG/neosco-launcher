use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::releases::archive::{InstalledArtifact, list_installed_artifacts};
use crate::releases::sources::{
    ReleaseSourceSummary, ReleaseSourceTestResult, UpsertReleaseSource, delete_release_source,
    get_release_source, list_release_sources, test_release_source, upsert_release_source,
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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LatestManifest {
    version: String,
    #[serde(default)]
    download_url: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    signature_url: Option<String>,
    #[serde(default)]
    notes: Option<String>,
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
    pub message: String,
}

pub async fn check_launcher_update(
    State(state): State<AppServerState>,
) -> ApiResult<Json<LauncherUpdateCheckResponse>> {
    let cfg = load_release_config(&state).await?;
    let current = env!("CARGO_PKG_VERSION").to_owned();
    let checked_at = now_utc_rfc3339();

    let Some(update_url) = cfg
        .update_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(Json(LauncherUpdateCheckResponse {
            current_version: current,
            update_available: false,
            available_version: None,
            channel: cfg.update_channel,
            checked_at,
            download_url: None,
            sha256: None,
            message: "No launcher self-update feed URL configured.".to_owned(),
        }));
    };

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "HTTP_CLIENT_ERROR",
                e.to_string(),
            )
        })?;

    let resp = client.get(update_url).send().await.map_err(|e| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "UPDATE_FEED_UNREACHABLE",
            format!("failed to fetch update manifest: {}", e.without_url()),
        )
    })?;
    if !resp.status().is_success() {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "UPDATE_FEED_ERROR",
            format!("update feed returned HTTP {}", resp.status().as_u16()),
        ));
    }

    let manifest: LatestManifest = resp.json().await.map_err(|e| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "INVALID_UPDATE_MANIFEST",
            format!("invalid latest.json manifest: {e}"),
        )
    })?;

    let update_available = is_newer_semver(&manifest.version, &current);
    let message = if update_available {
        format!("Launcher update {} is available.", manifest.version)
    } else {
        "Launcher is up to date.".to_owned()
    };

    Ok(Json(LauncherUpdateCheckResponse {
        current_version: current,
        update_available,
        available_version: if update_available {
            Some(manifest.version)
        } else {
            None
        },
        channel: cfg.update_channel,
        checked_at,
        download_url: manifest.download_url,
        sha256: manifest.sha256,
        message,
    }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyLauncherUpdateRequest {
    #[serde(default)]
    pub manifest_url: Option<String>,
}

pub async fn apply_launcher_update(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    body: Option<Json<ApplyLauncherUpdateRequest>>,
) -> ApiResult<Json<Value>> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let cfg = load_release_config(&state).await?;
    let current = env!("CARGO_PKG_VERSION").to_owned();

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
        });

    let Some(url) = feed_url else {
        return Ok(Json(json!({
            "status": "up_to_date",
            "currentVersion": current,
            "updateApplied": false,
            "message": "No launcher self-update feed URL is configured.",
        })));
    };

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "HTTP_CLIENT_ERROR",
                e.to_string(),
            )
        })?;

    let manifest: LatestManifest = client
        .get(url)
        .send()
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "UPDATE_FEED_UNREACHABLE",
                e.without_url().to_string(),
            )
        })?
        .error_for_status()
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "UPDATE_FEED_ERROR",
                e.without_url().to_string(),
            )
        })?
        .json()
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "INVALID_UPDATE_MANIFEST",
                e.to_string(),
            )
        })?;

    if !is_newer_semver(&manifest.version, &current) {
        return Ok(Json(json!({
            "status": "up_to_date",
            "currentVersion": current,
            "updateApplied": false,
            "message": "Launcher is already at the latest version.",
        })));
    }

    let Some(dl_url) = manifest
        .download_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    else {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "INVALID_UPDATE_MANIFEST",
            "latest.json is missing downloadUrl",
        ));
    };
    let expected_sha = manifest
        .sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "INVALID_UPDATE_MANIFEST",
                "latest.json is missing sha256",
            )
        })?;

    if let Some(ref sig_url) = manifest.signature_url {
        let sig_resp = client.get(sig_url).send().await.map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "SIGNATURE_FETCH_FAILED",
                e.without_url().to_string(),
            )
        })?;
        if !sig_resp.status().is_success() {
            return Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                "SIGNATURE_FETCH_FAILED",
                format!(
                    "signature fetch returned HTTP {}",
                    sig_resp.status().as_u16()
                ),
            ));
        }
    }

    let payload = client
        .get(dl_url)
        .send()
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "UPDATE_DOWNLOAD_FAILED",
                e.without_url().to_string(),
            )
        })?
        .error_for_status()
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "UPDATE_DOWNLOAD_FAILED",
                e.without_url().to_string(),
            )
        })?
        .bytes()
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "UPDATE_DOWNLOAD_FAILED",
                e.to_string(),
            )
        })?;

    let actual_sha = hex::encode(Sha256::digest(&payload));
    if !actual_sha.eq_ignore_ascii_case(expected_sha) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "UPDATE_SHA256_MISMATCH",
            format!(
                "downloaded launcher binary SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
            ),
        ));
    }

    let updates_dir = state.store.data_dir().join("updates");
    tokio::fs::create_dir_all(&updates_dir)
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "IO_ERROR", e.to_string()))?;
    let staged_path = updates_dir.join(format!("neosco-launcher-{}", manifest.version));
    tokio::fs::write(&staged_path, &payload)
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "IO_ERROR", e.to_string()))?;

    record_audit(
        &state,
        &ctx.actor,
        "launcher.update_staged",
        "neosco-launcher",
        json!({
            "fromVersion": current,
            "toVersion": manifest.version,
            "sha256": actual_sha,
            "notes": manifest.notes,
        }),
    )
    .await;

    Ok(Json(json!({
        "status": "staged",
        "currentVersion": current,
        "targetVersion": manifest.version,
        "stagedPath": staged_path.display().to_string(),
        "sha256": actual_sha,
        "updateApplied": true,
        "message": format!("Launcher update {} verified and staged.", manifest.version),
    })))
}

fn is_newer_semver(candidate: &str, current: &str) -> bool {
    let parse = |raw: &str| semver::Version::parse(raw.trim().trim_start_matches('v')).ok();
    match (parse(candidate), parse(current)) {
        (Some(c), Some(cur)) => c > cur,
        _ => candidate.trim() != current.trim(),
    }
}
