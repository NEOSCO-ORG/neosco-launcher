use axum::Json;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::backups::{
    self, BackupPolicy, BackupPolicyUpdate, BackupRecord, CreateBackupRequest,
    RestoreBackupRequest, detect_db_backup_tools,
};
use crate::contracts::app::App;
use crate::db_tools::{
    QueryRequest, ResolvedDbConnection, SchemaTree,
    download_oracle_driver as install_oracle_driver, driver_status, execute_query_with_registry,
    export_csv, inspect_schema,
};
use crate::server::AppServerState;

use super::auth::RequestAuthContext;
use super::{ApiError, ApiResult, map_backup_err, map_db_err, map_state_err, record_audit};

async fn require_app(state: &AppServerState, slug: &str, name: &str) -> Result<App, ApiError> {
    if state
        .store
        .get_environment(slug)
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
    state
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
        })
}

pub async fn get_schema(
    State(state): State<AppServerState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> ApiResult<Json<SchemaTree>> {
    let app = require_app(&state, &slug, &name).await?;
    let conn = ResolvedDbConnection::from_app(&app, &state.store)
        .await
        .map_err(map_db_err)?;
    let tree = inspect_schema(&conn).await.map_err(map_db_err)?;
    Ok(Json(tree))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryFormatParams {
    #[serde(default)]
    pub format: Option<String>,
}

pub async fn run_query(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Query(q): Query<QueryFormatParams>,
    Json(req): Json<QueryRequest>,
) -> ApiResult<Response> {
    let app = require_app(&state, &slug, &name).await?;
    let conn = ResolvedDbConnection::from_app(&app, &state.store)
        .await
        .map_err(map_db_err)?;

    let result = execute_query_with_registry(&conn, &req, &state.queries)
        .await
        .map_err(map_db_err)?;

    // Metadata-only audit entry (never log SQL text or parameters).
    record_audit(
        &state,
        &ctx.actor,
        "db.query",
        &format!("{slug}/{name}"),
        json!({
            "queryId": result.query_id,
            "provider": result.provider,
            "rowCount": result.row_count,
            "readOnly": result.read_only,
            "durationMs": result.duration_ms,
        }),
    )
    .await;

    if q.format
        .as_deref()
        .is_some_and(|f| f.eq_ignore_ascii_case("csv"))
    {
        let csv_text = export_csv(&result).map_err(map_db_err)?;
        return Ok((
            StatusCode::OK,
            [(CONTENT_TYPE, "text/csv; charset=utf-8")],
            csv_text,
        )
            .into_response());
    }

    Ok(Json(result).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelQueryRequest {
    pub query_id: String,
}

pub async fn cancel_query(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Json(req): Json<CancelQueryRequest>,
) -> ApiResult<Json<Value>> {
    let _ = require_app(&state, &slug, &name).await?;
    let cancelled = state.queries.cancel_query(&req.query_id);

    record_audit(
        &state,
        &ctx.actor,
        "db.query_cancel",
        &format!("{slug}/{name}"),
        json!({ "queryId": req.query_id, "cancelled": cancelled }),
    )
    .await;

    Ok(Json(json!({
        "queryId": req.query_id,
        "cancelled": cancelled,
    })))
}

pub async fn list_backups(
    State(state): State<AppServerState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let app = require_app(&state, &slug, &name).await?;
    let records = backups::list_backup_records(&state.store, &app.id)
        .await
        .map_err(map_backup_err)?;
    let policy = backups::get_backup_policy(&state.store, &app.id)
        .await
        .map_err(map_backup_err)?;
    let key_status = backups::get_backup_key_status(&state.store, &app.id)
        .await
        .map_err(map_backup_err)?;

    Ok(Json(json!({
        "backups": records,
        "policy": policy,
        "keyStatus": key_status,
    })))
}

pub async fn create_backup(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    body: Option<Json<CreateBackupRequest>>,
) -> ApiResult<(StatusCode, Json<BackupRecord>)> {
    let app = require_app(&state, &slug, &name).await?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let rec = backups::create_backup(&state.store, &app, &req, None)
        .await
        .map_err(map_backup_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "db.backup_create",
        &format!("{slug}/{name}"),
        json!({
            "backupId": rec.id,
            "encrypted": rec.encrypted,
            "sizeBytes": rec.size_bytes,
            "status": rec.status,
        }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(rec)))
}

pub async fn restore_backup(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Json(req): Json<RestoreBackupRequest>,
) -> ApiResult<Json<BackupRecord>> {
    let app = require_app(&state, &slug, &name).await?;
    let rec = backups::restore_backup(&state.store, &app, &req)
        .await
        .map_err(map_backup_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "db.backup_restore",
        &format!("{slug}/{name}"),
        json!({ "backupId": rec.id, "status": rec.status }),
    )
    .await;

    Ok(Json(rec))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockBackupKeyRequest {
    pub password: String,
}

pub async fn unlock_backup_key(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Json(req): Json<UnlockBackupKeyRequest>,
) -> ApiResult<Json<backups::BackupKeyStatus>> {
    let app = require_app(&state, &slug, &name).await?;
    let master_key = state.observability.master_key_snapshot();
    let status =
        backups::unlock_backup_key(&state.store, &app.id, &req.password, Some(&master_key))
            .await
            .map_err(map_backup_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "db.backup_unlock",
        &format!("{slug}/{name}"),
        json!({ "unlocked": status.unlocked }),
    )
    .await;

    Ok(Json(status))
}

pub async fn get_backup_policy(
    State(state): State<AppServerState>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
) -> ApiResult<Json<BackupPolicy>> {
    let app = require_app(&state, &slug, &name).await?;
    let policy = backups::get_backup_policy(&state.store, &app.id)
        .await
        .map_err(map_backup_err)?;
    Ok(Json(policy))
}

pub async fn put_backup_policy(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Json(update): Json<BackupPolicyUpdate>,
) -> ApiResult<Json<BackupPolicy>> {
    let app = require_app(&state, &slug, &name).await?;
    let saved = backups::upsert_backup_policy(&state.store, &app.id, &update)
        .await
        .map_err(map_backup_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "db.backup_policy_update",
        &format!("{slug}/{name}"),
        json!({
            "enabled": saved.enabled,
            "cronExpr": saved.cron_expr,
            "retentionCount": saved.retention_count,
            "encrypt": saved.encrypt,
        }),
    )
    .await;

    Ok(Json(saved))
}

pub async fn get_drivers(State(state): State<AppServerState>) -> ApiResult<Json<Value>> {
    let oracle = driver_status(state.store.data_dir());
    let backup_tools = detect_db_backup_tools();
    Ok(Json(json!({
        "oracle": oracle,
        "backupTools": backup_tools,
    })))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadDriverRequest {
    #[serde(default)]
    pub driver: Option<String>,
    #[serde(default)]
    pub base_url_override: Option<String>,
}

pub async fn download_oracle_driver(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<RequestAuthContext>,
    body: Option<Json<DownloadDriverRequest>>,
) -> ApiResult<Json<Value>> {
    let req = body.map(|b| b.0).unwrap_or_default();
    if let Some(ref driver) = req.driver
        && !driver.trim().is_empty()
        && !driver.trim().eq_ignore_ascii_case("oracle")
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "UNSUPPORTED_DRIVER",
            format!("unsupported driver '{driver}'; only 'oracle' can be downloaded"),
        ));
    }

    let status = install_oracle_driver(state.store.data_dir(), req.base_url_override.as_deref())
        .await
        .map_err(map_db_err)?;

    record_audit(
        &state,
        &ctx.actor,
        "drivers.install",
        "oracle",
        json!({ "installed": status.installed, "version": status.version }),
    )
    .await;

    Ok(Json(json!({ "oracle": status })))
}
