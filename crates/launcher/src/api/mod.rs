pub mod apps;
pub mod auth;
pub mod db_backup;
pub mod environments;
pub mod fleet_system;
pub mod releases_ops;
pub mod security_obs;

use axum::Router;
use axum::http::StatusCode;
use axum::middleware;
use axum::routing::{any, get, post};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::backups::BackupError;
use crate::contracts::ValidationError;
use crate::contracts::api_error::ApiError;
use crate::db_tools::DbError;
use crate::deploy::DeployError;
use crate::fleet::FleetError;
use crate::observability::alerts::AlertError;
use crate::observability::logging::LoggingError;
use crate::observability::otel::OtelError;
use crate::releases::ReleaseError;
use crate::security::SecurityError;
use crate::server::AppServerState;
use crate::state::{StateError, now_utc_rfc3339};
use crate::supervisor::SupervisorError;

pub use auth::{AuthMethod, AuthMode, RequestAuthContext};

/// Broadcast event emitted whenever an activity/audit record is appended.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityStreamEvent {
    pub id: i64,
    pub ts: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub details: Value,
}

/// Builds the complete `/neosco-launcher/api/v1` router mounted on both the loopback admin
/// listener and (subject to relay/publicAdminUi guards) the public listener.
pub fn build_api_v1_router(
    state: AppServerState,
    is_admin_listener: bool,
) -> Router<AppServerState> {
    let protected = Router::new()
        // Auth management (authenticated)
        .route("/auth/logout", post(auth::logout))
        .route("/auth/one-time-token", post(auth::issue_one_time_token))
        .route(
            "/auth/2fa",
            get(auth::get_2fa)
                .post(auth::post_2fa)
                .delete(auth::delete_2fa),
        )
        // Environments
        .route(
            "/environments",
            get(environments::list_environments).post(environments::create_environment),
        )
        .route(
            "/environments/import",
            post(environments::import_environment),
        )
        .route(
            "/environments/{slug}",
            get(environments::get_environment)
                .put(environments::update_environment)
                .delete(environments::delete_environment),
        )
        .route(
            "/environments/{slug}/start",
            post(environments::start_environment),
        )
        .route(
            "/environments/{slug}/stop",
            post(environments::stop_environment),
        )
        .route(
            "/environments/{slug}/restart",
            post(environments::restart_environment),
        )
        .route(
            "/environments/{slug}/status",
            get(environments::environment_status),
        )
        .route(
            "/environments/{slug}/clone",
            post(environments::clone_environment),
        )
        .route(
            "/environments/{slug}/export",
            get(environments::export_environment),
        )
        .route(
            "/environments/{slug}/ports",
            get(environments::get_environment_ports)
                .put(environments::set_environment_ports)
                .post(environments::allocate_environment_ports)
                .delete(environments::release_environment_ports),
        )
        .route(
            "/environments/{slug}/secrets",
            get(environments::list_secrets)
                .put(environments::put_secret)
                .delete(environments::delete_secret),
        )
        .route(
            "/environments/{slug}/maintenance",
            get(environments::list_maintenance)
                .post(environments::create_maintenance)
                .delete(environments::delete_maintenance),
        )
        .route(
            "/environments/{slug}/security",
            get(environments::get_environment_security).put(environments::put_environment_security),
        )
        .route(
            "/environments/{slug}/error-pages",
            get(environments::list_environment_error_pages)
                .put(environments::put_environment_error_page)
                .delete(environments::delete_environment_error_page),
        )
        // Apps
        .route(
            "/environments/{slug}/apps",
            get(apps::list_apps).post(apps::create_app),
        )
        .route(
            "/environments/{slug}/apps/{name}",
            get(apps::get_app)
                .put(apps::update_app)
                .delete(apps::delete_app),
        )
        .route(
            "/environments/{slug}/apps/{name}/start",
            post(apps::start_app),
        )
        .route(
            "/environments/{slug}/apps/{name}/stop",
            post(apps::stop_app),
        )
        .route(
            "/environments/{slug}/apps/{name}/restart",
            post(apps::restart_app),
        )
        .route(
            "/environments/{slug}/apps/{name}/status",
            get(apps::app_status),
        )
        .route(
            "/environments/{slug}/apps/{name}/reload",
            post(apps::reload_app),
        )
        .route("/environments/{slug}/apps/{name}/logs", get(apps::app_logs))
        .route(
            "/environments/{slug}/apps/{name}/config",
            get(apps::get_app_config).put(apps::put_app_config),
        )
        .route(
            "/environments/{slug}/apps/{name}/update",
            post(apps::update_app_release),
        )
        .route(
            "/environments/{slug}/apps/{name}/rollback",
            post(apps::rollback_app),
        )
        .route(
            "/environments/{slug}/apps/{name}/maintenance",
            get(apps::get_app_maintenance).put(apps::put_app_maintenance),
        )
        .route(
            "/environments/{slug}/apps/{name}/security",
            get(apps::get_app_security).put(apps::put_app_security),
        )
        .route(
            "/environments/{slug}/apps/{name}/error-pages",
            get(apps::list_app_error_pages)
                .put(apps::put_app_error_page)
                .delete(apps::delete_app_error_page),
        )
        // Database tools & backups
        .route(
            "/environments/{slug}/apps/{name}/schema",
            get(db_backup::get_schema),
        )
        .route(
            "/environments/{slug}/apps/{name}/query",
            post(db_backup::run_query),
        )
        .route(
            "/environments/{slug}/apps/{name}/query/cancel",
            post(db_backup::cancel_query),
        )
        .route(
            "/environments/{slug}/apps/{name}/backups",
            get(db_backup::list_backups),
        )
        .route(
            "/environments/{slug}/apps/{name}/backup",
            post(db_backup::create_backup),
        )
        .route(
            "/environments/{slug}/apps/{name}/restore",
            post(db_backup::restore_backup),
        )
        .route(
            "/environments/{slug}/apps/{name}/backup/unlock",
            post(db_backup::unlock_backup_key),
        )
        .route(
            "/environments/{slug}/apps/{name}/backup-policy",
            get(db_backup::get_backup_policy).put(db_backup::put_backup_policy),
        )
        .route(
            "/drivers",
            get(db_backup::get_drivers).post(db_backup::download_oracle_driver),
        )
        // Releases & launcher updates
        .route("/release", get(releases_ops::get_release_overview))
        .route(
            "/release/config",
            get(releases_ops::get_release_config).put(releases_ops::put_release_config),
        )
        .route(
            "/release/sources",
            get(releases_ops::list_sources).post(releases_ops::create_or_update_source),
        )
        .route(
            "/release/sources/{name}",
            get(releases_ops::get_source)
                .put(releases_ops::put_source)
                .delete(releases_ops::delete_source),
        )
        .route(
            "/release/sources/{name}/test",
            post(releases_ops::test_source),
        )
        .route("/release/artifacts", get(releases_ops::list_artifacts))
        .route(
            "/release/update/check",
            get(releases_ops::check_launcher_update).post(releases_ops::check_launcher_update),
        )
        .route(
            "/release/update/apply",
            post(releases_ops::apply_launcher_update),
        )
        // SecOps & Observability & Alerts
        .route(
            "/security",
            get(security_obs::get_security_config).put(security_obs::put_security_config),
        )
        .route(
            "/security/rules",
            get(security_obs::list_security_rules)
                .post(security_obs::upsert_security_rule)
                .put(security_obs::upsert_security_rule)
                .delete(security_obs::delete_security_rule),
        )
        .route(
            "/security/bans",
            get(security_obs::list_bans)
                .post(security_obs::create_ban)
                .delete(security_obs::delete_ban),
        )
        .route("/security/events", get(security_obs::security_events))
        .route(
            "/security/error-pages/defaults",
            get(security_obs::error_page_defaults),
        )
        .route(
            "/security/error-pages",
            get(security_obs::list_global_error_pages)
                .put(security_obs::put_global_error_page)
                .delete(security_obs::delete_global_error_page),
        )
        .route(
            "/observability",
            get(security_obs::get_observability).put(security_obs::put_observability),
        )
        .route(
            "/observability/live",
            get(security_obs::get_observability_live),
        )
        .route(
            "/logging/level",
            get(security_obs::get_logging_level).put(security_obs::put_logging_level),
        )
        .route(
            "/alerts/webhooks",
            get(security_obs::list_webhooks).post(security_obs::create_webhook),
        )
        .route(
            "/alerts/webhooks/{name}",
            get(security_obs::get_webhook)
                .put(security_obs::put_webhook)
                .delete(security_obs::delete_webhook),
        )
        .route(
            "/alerts/webhooks/{name}/test",
            post(security_obs::test_webhook),
        )
        // Relay, Fleet, System, Utility
        .route(
            "/relay/config",
            get(fleet_system::get_relay_config).put(fleet_system::put_relay_config),
        )
        .route(
            "/relay/token",
            get(fleet_system::get_relay_token_meta)
                .post(fleet_system::generate_relay_token)
                .delete(fleet_system::revoke_relay_token),
        )
        .route(
            "/fleet/nodes",
            get(fleet_system::list_fleet_nodes).post(fleet_system::create_fleet_node),
        )
        .route(
            "/fleet/nodes/{id}",
            get(fleet_system::get_fleet_node)
                .put(fleet_system::update_fleet_node)
                .delete(fleet_system::delete_fleet_node),
        )
        .route(
            "/fleet/nodes/{id}/test",
            post(fleet_system::test_fleet_node),
        )
        .route("/fleet/overview", get(fleet_system::get_fleet_overview))
        .route(
            "/fleet/nodes/{id}/proxy/{*path}",
            any(fleet_system::proxy_fleet_node),
        )
        .route(
            "/fleet/nodes/{id}/proxy",
            any(fleet_system::proxy_fleet_node_root),
        )
        .route(
            "/fleet/updates/apply",
            post(fleet_system::apply_fleet_updates),
        )
        .route(
            "/system/backup",
            get(fleet_system::system_backup_get).post(fleet_system::system_backup_post),
        )
        .route(
            "/system/config/export",
            get(fleet_system::export_system_config),
        )
        .route(
            "/system/config/import",
            post(fleet_system::import_system_config),
        )
        .route("/system/shutdown", post(fleet_system::system_shutdown))
        .route("/ports", get(fleet_system::list_ports))
        .route(
            "/ports/check",
            get(fleet_system::check_port).post(fleet_system::check_port),
        )
        .route("/doctor", get(fleet_system::doctor))
        .route("/activity", get(fleet_system::list_activity))
        .route("/events", get(fleet_system::stream_events))
        .layer(middleware::from_fn_with_state(
            (state.clone(), is_admin_listener),
            auth::require_admin_auth_middleware,
        ));

    // Routes reachable without admin session/token (public status & initial auth endpoints)
    let public_or_auth_entry = Router::new()
        .route("/auth/setup", post(auth::setup))
        .route("/auth/login", post(auth::login))
        .route("/auth/session", get(auth::session))
        .route("/auth/one-time-exchange", post(auth::one_time_exchange))
        .route("/public/status", get(fleet_system::public_status))
        .layer(middleware::from_fn_with_state(
            (state, is_admin_listener),
            auth::optional_auth_middleware,
        ));

    Router::new()
        .merge(protected)
        .merge(public_or_auth_entry)
        .fallback(api_not_found)
}

async fn api_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
        "API endpoint was not found.",
    )
}

/// Appends an audit log entry and broadcasts it to `/events` SSE subscribers.
pub async fn record_audit(
    state: &AppServerState,
    actor: &str,
    action: &str,
    target: &str,
    details: Value,
) {
    match state
        .store
        .append_audit(actor, action, target, details.clone())
        .await
    {
        Ok(id) => {
            let _ = state.activity_tx.send(ActivityStreamEvent {
                id,
                ts: now_utc_rfc3339(),
                actor: actor.to_owned(),
                action: action.to_owned(),
                target: target.to_owned(),
                details,
            });
        }
        Err(err) => {
            tracing::warn!(error = %err, action = %action, target = %target, "failed to append audit log");
        }
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

pub fn map_state_err(err: StateError) -> ApiError {
    match err {
        StateError::NotFound { entity, id } => ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("{entity} '{id}' not found"),
        ),
        StateError::Conflict(msg) => ApiError::new(StatusCode::CONFLICT, "CONFLICT", msg),
        StateError::PortExhausted { range, block_size } => ApiError::new(
            StatusCode::CONFLICT,
            "PORT_EXHAUSTED",
            format!("port block exhausted in range {range} (block size {block_size})"),
        ),
        StateError::Validation(ve) => ApiError {
            status: StatusCode::BAD_REQUEST,
            body: crate::contracts::api_error::ApiErrorBody::with_details(
                "VALIDATION_ERROR",
                ve.message,
                serde_json::json!({ "field": ve.field }),
            ),
        },
        StateError::InvalidArgument(msg) | StateError::InvalidBundle(msg) => {
            ApiError::new(StatusCode::BAD_REQUEST, "BAD_REQUEST", msg)
        }
        StateError::MasterKeyEnvOverride => ApiError::new(
            StatusCode::CONFLICT,
            "MASTER_KEY_ENV_OVERRIDE",
            err.to_string(),
        ),
        StateError::EngineRunning { .. } => {
            ApiError::new(StatusCode::CONFLICT, "ENGINE_RUNNING", err.to_string())
        }
        other => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            other.to_string(),
        ),
    }
}

pub fn map_validation_err(err: ValidationError) -> ApiError {
    ApiError {
        status: StatusCode::BAD_REQUEST,
        body: crate::contracts::api_error::ApiErrorBody::with_details(
            "VALIDATION_ERROR",
            err.message,
            serde_json::json!({ "field": err.field }),
        ),
    }
}

pub fn map_supervisor_err(err: SupervisorError) -> ApiError {
    match err {
        SupervisorError::NotFound(msg) => ApiError::new(StatusCode::NOT_FOUND, "NOT_FOUND", msg),
        SupervisorError::AlreadyRunning { app, pid } => ApiError::new(
            StatusCode::CONFLICT,
            "ALREADY_RUNNING",
            format!("process app '{app}' is already running (pid {pid})"),
        ),
        SupervisorError::NoFreePortInBlock { .. } => {
            ApiError::new(StatusCode::CONFLICT, "PORT_EXHAUSTED", err.to_string())
        }
        SupervisorError::InvalidAppKind { .. }
        | SupervisorError::InvalidSettings(_)
        | SupervisorError::InvalidManifest(_)
        | SupervisorError::MissingExecutable { .. }
        | SupervisorError::MissingSecret { .. } => {
            ApiError::new(StatusCode::BAD_REQUEST, "BAD_REQUEST", err.to_string())
        }
        SupervisorError::HealthCheckFailed(msg) => {
            ApiError::new(StatusCode::BAD_GATEWAY, "HEALTH_CHECK_FAILED", msg)
        }
        SupervisorError::State(se) => map_state_err(se),
        other => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SUPERVISOR_ERROR",
            other.to_string(),
        ),
    }
}

pub fn map_deploy_err(err: DeployError) -> ApiError {
    let status = err.status_code();
    let code = match &err {
        DeployError::NotFound(_) => "NOT_FOUND",
        DeployError::Conflict(_) => "CONFLICT",
        DeployError::InvalidTarget(_) => "BAD_REQUEST",
        DeployError::DiskSpace(_) => "DISK_SPACE_LOW",
        DeployError::HealthCheckFailed(_) | DeployError::HealthCheckFailedWithRecovery { .. } => {
            "HEALTH_CHECK_FAILED"
        }
        DeployError::Release(re) => return map_release_err_ref(re),
        DeployError::State(se) => return map_state_err_msg(status, se.to_string()),
        _ => "DEPLOY_ERROR",
    };
    ApiError::new(status, code, err.to_string())
}

fn map_state_err_msg(status: StatusCode, msg: String) -> ApiError {
    let code = match status {
        StatusCode::NOT_FOUND => "NOT_FOUND",
        StatusCode::CONFLICT => "CONFLICT",
        StatusCode::BAD_REQUEST => "BAD_REQUEST",
        _ => "INTERNAL_ERROR",
    };
    ApiError::new(status, code, msg)
}

fn map_release_err_ref(err: &ReleaseError) -> ApiError {
    let status = err.status_code();
    let code = match err {
        ReleaseError::NotFound(_) | ReleaseError::NoMatchingArtifact { .. } => "NOT_FOUND",
        ReleaseError::Conflict(_) => "CONFLICT",
        ReleaseError::StoredObjectIntegrity { .. } => "STORED_OBJECT_INTEGRITY",
        ReleaseError::UpstreamHttp { .. } | ReleaseError::Http(_) => "UPSTREAM_ERROR",
        ReleaseError::DiskSpace(_) => "DISK_SPACE_LOW",
        ReleaseError::Validation(_)
        | ReleaseError::ArchiveSecurity(_)
        | ReleaseError::InvalidArchive(_)
        | ReleaseError::SequenceRegression { .. }
        | ReleaseError::SequenceHashMismatch { .. }
        | ReleaseError::Sha256Mismatch { .. } => "BAD_REQUEST",
        _ => "RELEASE_ERROR",
    };
    ApiError::new(status, code, err.to_string())
}

pub fn map_release_err(err: ReleaseError) -> ApiError {
    map_release_err_ref(&err)
}

pub fn map_db_err(err: DbError) -> ApiError {
    match err {
        DbError::NotDatabaseApp(_)
        | DbError::UnsupportedProvider(_)
        | DbError::InvalidConfig(_) => {
            ApiError::new(StatusCode::BAD_REQUEST, "BAD_REQUEST", err.to_string())
        }
        DbError::MissingSecret(_) => {
            ApiError::new(StatusCode::BAD_REQUEST, "MISSING_SECRET", err.to_string())
        }
        DbError::ReadOnlyViolation(_) => ApiError::new(
            StatusCode::FORBIDDEN,
            "READ_ONLY_VIOLATION",
            err.to_string(),
        ),
        DbError::Timeout { .. } => ApiError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "QUERY_TIMEOUT",
            err.to_string(),
        ),
        DbError::Cancelled { .. } => {
            ApiError::new(StatusCode::CONFLICT, "QUERY_CANCELLED", err.to_string())
        }
        DbError::DriverNotInstalled {
            driver,
            install_dir,
            message,
        } => ApiError {
            status: StatusCode::PRECONDITION_FAILED,
            body: crate::contracts::api_error::ApiErrorBody::with_details(
                "DRIVER_NOT_INSTALLED",
                message,
                serde_json::json!({ "driver": driver, "installDir": install_dir }),
            ),
        },
        DbError::DriverChecksumMismatch { .. } => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "DRIVER_CHECKSUM_MISMATCH",
            err.to_string(),
        ),
        DbError::ConnectionFailed(_) | DbError::Http(_) => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "DB_CONNECTION_FAILED",
            err.to_string(),
        ),
        DbError::QueryFailed(_) => {
            ApiError::new(StatusCode::BAD_REQUEST, "QUERY_FAILED", err.to_string())
        }
        DbError::State(se) => map_state_err(se),
        other => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            other.to_string(),
        ),
    }
}

pub fn map_backup_err(err: BackupError) -> ApiError {
    match err {
        BackupError::NotDatabaseApp(_)
        | BackupError::InvalidConfig(_)
        | BackupError::InvalidCron(_)
        | BackupError::PasswordRequired
        | BackupError::InvalidBackupPayload(_) => {
            ApiError::new(StatusCode::BAD_REQUEST, "BAD_REQUEST", err.to_string())
        }
        BackupError::NotFound(_) => {
            ApiError::new(StatusCode::NOT_FOUND, "NOT_FOUND", err.to_string())
        }
        BackupError::KeyNotUnlocked => ApiError::new(
            StatusCode::CONFLICT,
            "BACKUP_KEY_NOT_UNLOCKED",
            err.to_string(),
        ),
        BackupError::SidecarMissing(_)
        | BackupError::InvalidSidecar(_)
        | BackupError::ChecksumMismatch { .. } => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "BACKUP_INTEGRITY_ERROR",
            err.to_string(),
        ),
        BackupError::DiskSpace(_) => ApiError::new(
            StatusCode::INSUFFICIENT_STORAGE,
            "DISK_SPACE_LOW",
            err.to_string(),
        ),
        BackupError::Db(de) => map_db_err(de),
        BackupError::State(se) => map_state_err(se),
        BackupError::Crypto(_) => ApiError::new(
            StatusCode::BAD_REQUEST,
            "DECRYPTION_FAILED",
            err.to_string(),
        ),
        other => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "BACKUP_ERROR",
            other.to_string(),
        ),
    }
}

pub fn map_security_err(err: SecurityError) -> ApiError {
    match err {
        SecurityError::InvalidConfig(msg) => {
            ApiError::new(StatusCode::BAD_REQUEST, "BAD_REQUEST", msg)
        }
        SecurityError::State(se) => map_state_err(se),
        other => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SECURITY_ERROR",
            other.to_string(),
        ),
    }
}

pub fn map_fleet_err(err: FleetError) -> ApiError {
    match err {
        FleetError::Validation(msg) => {
            ApiError::new(StatusCode::BAD_REQUEST, "VALIDATION_ERROR", msg)
        }
        FleetError::NotFound(msg) => ApiError::new(StatusCode::NOT_FOUND, "NOT_FOUND", msg),
        FleetError::Conflict(msg) => ApiError::new(StatusCode::CONFLICT, "CONFLICT", msg),
        FleetError::State(se) => map_state_err(se),
        FleetError::Http(msg) => ApiError::new(StatusCode::BAD_GATEWAY, "FLEET_HTTP_ERROR", msg),
        other => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "FLEET_ERROR",
            other.to_string(),
        ),
    }
}

pub fn map_alert_err(err: AlertError) -> ApiError {
    match err {
        AlertError::InvalidInput(msg) => {
            ApiError::new(StatusCode::BAD_REQUEST, "VALIDATION_ERROR", msg)
        }
        AlertError::NotFound(msg) => ApiError::new(StatusCode::NOT_FOUND, "NOT_FOUND", msg),
        AlertError::RemoteStatus { status, body } => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "WEBHOOK_DELIVERY_FAILED",
            format!("webhook returned HTTP {status}: {body}"),
        ),
        AlertError::Http(e) => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "WEBHOOK_DELIVERY_FAILED",
            e.without_url().to_string(),
        ),
        other => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "ALERT_ERROR",
            other.to_string(),
        ),
    }
}

pub fn map_otel_err(err: OtelError) -> ApiError {
    match err {
        OtelError::InvalidConfig(msg) => {
            ApiError::new(StatusCode::BAD_REQUEST, "VALIDATION_ERROR", msg)
        }
        OtelError::ExporterBuild(msg) => {
            ApiError::new(StatusCode::BAD_GATEWAY, "OTEL_EXPORTER_ERROR", msg)
        }
        other => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "OTEL_ERROR",
            other.to_string(),
        ),
    }
}

pub fn map_logging_err(err: LoggingError) -> ApiError {
    match err {
        LoggingError::InvalidLevel(_) | LoggingError::FilterParse(_) => ApiError::new(
            StatusCode::BAD_REQUEST,
            "INVALID_LOG_LEVEL",
            err.to_string(),
        ),
        other => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "LOGGING_ERROR",
            other.to_string(),
        ),
    }
}
