use std::path::Path;
use std::time::Instant;

use serde::Deserialize;
use tracing::{Instrument, info_span, warn};

use crate::contracts::app::AppKind;
use crate::contracts::manifest::AppManifest;
use crate::observability::metrics::{OperationKind, OperationStatus};
use crate::releases::archive::{
    get_active_artifact, get_installed_artifact_by_version, get_previous_artifact,
};
use crate::supervisor::process::{ProcessAppSettings, StaticAppSettings, load_app_manifest};

use super::DeployError;
use super::engine::{DeployManager, DeployOutcome};

/// Request payload for rolling back an application to a retained artifact version.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackRequest {
    /// Target version to roll back to; if `None`, selects the immediate previous installed version.
    #[serde(default)]
    pub target_version: Option<String>,
    #[serde(default)]
    pub confirm_downtime: bool,
    /// Override `dataSchemaVersion < minRollbackDataSchema` safety check when `true`.
    #[serde(default)]
    pub force: bool,
}

/// Outcome of checking `P.dataSchemaVersion >= C.minRollbackDataSchema`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaCompatibility {
    Compatible,
    CompatibleWithWarning(String),
    Incompatible {
        target_schema: u64,
        min_rollback_schema: u64,
    },
}

/// Evaluates rollback data-schema compatibility following `docs/SPEC.md` §5:
/// - allowed from current `C` to target `P` iff `P.dataSchemaVersion >= C.minRollbackDataSchema`;
/// - missing schema fields are treated as compatible with a warning.
pub fn check_rollback_schema_compatibility(
    current_dir: Option<&Path>,
    target_dir: &Path,
    target_db_schema_version: Option<&str>,
) -> Result<SchemaCompatibility, DeployError> {
    let current_min_rollback = if let Some(dir) = current_dir {
        extract_min_rollback_schema(dir)?
    } else {
        None
    };

    let target_schema = extract_data_schema_version(target_dir)?
        .or_else(|| target_db_schema_version.and_then(|s| s.trim().parse::<u64>().ok()));

    match (target_schema, current_min_rollback) {
        (Some(p_schema), Some(c_min)) => {
            if p_schema >= c_min {
                Ok(SchemaCompatibility::Compatible)
            } else {
                Ok(SchemaCompatibility::Incompatible {
                    target_schema: p_schema,
                    min_rollback_schema: c_min,
                })
            }
        }
        (None, Some(c_min)) => Ok(SchemaCompatibility::CompatibleWithWarning(format!(
            "target artifact is missing dataSchemaVersion (current minRollbackDataSchema={c_min}); treating rollback as compatible"
        ))),
        (Some(p_schema), None) => Ok(SchemaCompatibility::CompatibleWithWarning(format!(
            "current artifact is missing minRollbackDataSchema (target dataSchemaVersion={p_schema}); treating rollback as compatible"
        ))),
        (None, None) => Ok(SchemaCompatibility::CompatibleWithWarning(
            "dataSchemaVersion and minRollbackDataSchema are missing; treating rollback as compatible"
                .to_owned(),
        )),
    }
}

fn extract_min_rollback_schema(dir: &Path) -> Result<Option<u64>, DeployError> {
    let manifest = load_app_manifest(dir)
        .map_err(|e| DeployError::InvalidTarget(format!("invalid current neosco-app.json: {e}")))?;
    Ok(manifest.and_then(|m| match m {
        AppManifest::Process(p) => p.min_rollback_data_schema,
        AppManifest::Static(s) => s.min_rollback_data_schema,
    }))
}

fn extract_data_schema_version(dir: &Path) -> Result<Option<u64>, DeployError> {
    let manifest = load_app_manifest(dir)
        .map_err(|e| DeployError::InvalidTarget(format!("invalid target neosco-app.json: {e}")))?;
    Ok(manifest.and_then(|m| match m {
        AppManifest::Process(p) => p.data_schema_version,
        AppManifest::Static(s) => s.data_schema_version,
    }))
}

impl DeployManager {
    /// Rolls back an application to a retained version (or the immediate previous version when
    /// `req.target_version` is `None`), enforcing `dataSchemaVersion` compatibility unless
    /// `req.force == true`.
    pub async fn rollback_app(
        &self,
        env_slug: &str,
        app_name: &str,
        req: RollbackRequest,
    ) -> Result<DeployOutcome, DeployError> {
        let env = self
            .store
            .get_environment(env_slug)
            .await?
            .ok_or_else(|| DeployError::NotFound(format!("environment '{env_slug}'")))?;
        let app = self
            .store
            .get_app(env_slug, app_name)
            .await?
            .ok_or_else(|| DeployError::NotFound(format!("app '{env_slug}/{app_name}'")))?;

        if app.kind == AppKind::Database {
            return Err(DeployError::Conflict(format!(
                "database app '{env_slug}/{app_name}' cannot be rolled back via app deploy"
            )));
        }

        let app_mutex = self.app_lock(&app.id);
        let _app_guard = app_mutex.lock().await;
        let env_mutex = self.env_lock(&env.slug);
        let _env_guard = env_mutex.lock().await;

        let _in_flight = self.observability.live.begin_operation();
        let started = Instant::now();
        let span = info_span!(
            "deploy.rollback",
            env = %env.slug,
            app = %app.name,
            app_id = %app.id
        );

        let res = async {
            let current_active = get_active_artifact(self.store.pool(), &app.id).await?;
            let target_artifact = match req
                .target_version
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(ver) => get_installed_artifact_by_version(self.store.pool(), &app.id, ver)
                    .await?
                    .ok_or_else(|| {
                        DeployError::NotFound(format!(
                            "retained artifact version '{ver}' for '{env_slug}/{app_name}'"
                        ))
                    })?,
                None => get_previous_artifact(self.store.pool(), &app.id)
                    .await?
                    .ok_or_else(|| {
                        DeployError::NotFound(format!(
                            "no previous retained artifact available for '{env_slug}/{app_name}'"
                        ))
                    })?,
            };

            let target_path = Path::new(&target_artifact.extracted_path);
            if !target_path.exists() {
                return Err(DeployError::NotFound(format!(
                    "retained artifact directory '{}' is missing from disk",
                    target_path.display()
                )));
            }

            let current_path = current_active
                .as_ref()
                .map(|c| std::path::PathBuf::from(&c.extracted_path));

            let compat = check_rollback_schema_compatibility(
                current_path.as_deref(),
                target_path,
                target_artifact.data_schema_version.as_deref(),
            )?;

            let mut warning = None;
            match compat {
                SchemaCompatibility::Compatible => {}
                SchemaCompatibility::CompatibleWithWarning(msg) => {
                    warn!(env = %env.slug, app = %app.name, target = %target_artifact.version, "{msg}");
                    warning = Some(msg);
                }
                SchemaCompatibility::Incompatible {
                    target_schema,
                    min_rollback_schema,
                } => {
                    if !req.force {
                        return Err(DeployError::Conflict(format!(
                            "rollback to version '{}' (dataSchemaVersion={target_schema}) is incompatible with current minRollbackDataSchema={min_rollback_schema}; database restore is required (or pass force=true)",
                            target_artifact.version
                        )));
                    }
                    let msg = format!(
                        "forced incompatible rollback: target dataSchemaVersion={target_schema} < minRollbackDataSchema={min_rollback_schema}"
                    );
                    warn!(env = %env.slug, app = %app.name, target = %target_artifact.version, "{msg}");
                    warning = Some(msg);
                }
            }

            let retain_count = match app.kind {
                AppKind::Process => ProcessAppSettings::from_app(&app)?.retain_artifacts,
                AppKind::Static => StaticAppSettings::from_app(&app)?.retain_artifacts,
                AppKind::Database => 3,
            };

            self.deploy_staged_artifact(
                &env,
                &app,
                &target_artifact,
                retain_count,
                req.confirm_downtime,
                warning,
            )
            .await
        }
        .instrument(span)
        .await;

        let status = if res.is_ok() {
            OperationStatus::ok
        } else {
            OperationStatus::error
        };
        self.observability.metrics.record_operation(
            OperationKind::rollback,
            status,
            started.elapsed().as_secs_f64(),
        );
        res
    }
}
