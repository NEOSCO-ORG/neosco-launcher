use std::collections::HashSet;
use std::fs;
use std::path::Path;

use sqlx::SqlitePool;
use tracing::warn;

use super::ReleaseError;
use super::archive::{delete_installed_artifact, list_installed_artifacts};

/// Summary of retained and pruned artifact versions for an application.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PruneReport {
    pub kept_versions: Vec<String>,
    pub deleted_versions: Vec<String>,
}

/// Prunes retained artifacts for `app_id`, keeping the latest `retain_count` installed versions
/// while NEVER deleting:
/// 1. the currently active version (`active == true`), OR
/// 2. the immediate rollback candidate (most recently installed non-active version).
pub async fn prune_retained_artifacts(
    pool: &SqlitePool,
    app_id: &str,
    retain_count: u32,
) -> Result<PruneReport, ReleaseError> {
    let artifacts = list_installed_artifacts(pool, app_id).await?;
    if artifacts.is_empty() {
        return Ok(PruneReport::default());
    }

    let mut protected_ids: HashSet<String> = HashSet::new();

    // Always protect the active artifact.
    if let Some(active) = artifacts.iter().find(|a| a.active) {
        protected_ids.insert(active.id.clone());
    }

    // Always protect the immediate rollback candidate (newest inactive artifact).
    if let Some(previous) = artifacts.iter().find(|a| !a.active) {
        protected_ids.insert(previous.id.clone());
    }

    // Protect the newest `retain_count` artifacts in installation order.
    let keep_n = usize::try_from(retain_count).unwrap_or(usize::MAX);
    for art in artifacts.iter().take(keep_n) {
        protected_ids.insert(art.id.clone());
    }

    let mut report = PruneReport::default();
    for art in artifacts {
        if protected_ids.contains(&art.id) {
            report.kept_versions.push(art.version);
            continue;
        }

        let extracted = Path::new(&art.extracted_path);
        if extracted.exists()
            && let Err(err) = fs::remove_dir_all(extracted)
        {
            warn!(
                app_id = %app_id,
                version = %art.version,
                path = %extracted.display(),
                error = %err,
                "failed to remove pruned artifact directory"
            );
        }

        delete_installed_artifact(pool, &art.id).await?;
        report.deleted_versions.push(art.version);
    }

    Ok(report)
}
