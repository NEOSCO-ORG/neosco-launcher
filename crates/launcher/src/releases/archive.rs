use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqlitePool};
use tar::{Archive, EntryType};
use uuid::Uuid;
use zip::ZipArchive;

use crate::contracts::manifest::AppManifest;
use crate::state::now_utc_rfc3339;
use crate::supervisor::load_app_manifest;

use super::ReleaseError;

pub const DEFAULT_MAX_ARCHIVE_FILES: usize = 10_000;
pub const DEFAULT_MAX_ARCHIVE_TOTAL_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
pub const DEFAULT_MAX_ARCHIVE_SINGLE_FILE_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB

/// Hardened archive extraction limits protecting against zip bombs and inode exhaustion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractionLimits {
    pub max_files: usize,
    pub max_total_bytes: u64,
    pub max_single_file_bytes: u64,
}

impl Default for ExtractionLimits {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_ARCHIVE_FILES,
            max_total_bytes: DEFAULT_MAX_ARCHIVE_TOTAL_BYTES,
            max_single_file_bytes: DEFAULT_MAX_ARCHIVE_SINGLE_FILE_BYTES,
        }
    }
}

/// Supported artifact archive container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    TarGz,
    Zip,
}

impl ArchiveFormat {
    /// Detects archive format from file extension or magic bytes.
    pub fn detect(archive_path: &Path) -> Result<Self, ReleaseError> {
        let lower = archive_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();

        if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            return Ok(Self::TarGz);
        }
        if lower.ends_with(".zip") {
            return Ok(Self::Zip);
        }

        let mut f = File::open(archive_path)?;
        let mut magic = [0u8; 4];
        let n = f.read(&mut magic)?;
        if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
            return Ok(Self::TarGz);
        }
        if n >= 4 && magic[0] == b'P' && magic[1] == b'K' && magic[2] == 0x03 && magic[3] == 0x04 {
            return Ok(Self::Zip);
        }

        Err(ReleaseError::InvalidArchive(format!(
            "unsupported archive format for '{}': expected .tar.gz or .zip",
            archive_path.display()
        )))
    }
}

/// Outcome of staging and atomically installing an artifact archive into `<data_dir>/artifacts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledArchiveLayout {
    pub install_dir: PathBuf,
    pub manifest: Option<AppManifest>,
    pub data_schema_version: Option<String>,
    pub files_extracted: usize,
    pub bytes_extracted: u64,
}

/// Persisted `installed_artifacts` row in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledArtifact {
    pub id: String,
    pub app_id: String,
    pub version: String,
    pub artifact_component: String,
    pub sha256: String,
    pub extracted_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_schema_version: Option<String>,
    pub active: bool,
    pub installed_at: String,
}

struct StagingCleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingCleanupGuard {
    fn drop(&mut self) {
        if self.armed && self.path.exists() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Extracts `archive_path` (`.tar.gz` or `.zip`) into an isolated staging directory under
/// `<data_dir>/artifacts/.staging/`, enforces strict path-traversal / symlink / zip-bomb guards,
/// validates optional `neosco-app.json`, and atomically installs into
/// `<data_dir>/artifacts/<app_id>/<version>/`.
pub fn extract_and_install_artifact(
    data_dir: &Path,
    app_id: &str,
    version: &str,
    archive_path: &Path,
    limits: ExtractionLimits,
) -> Result<InstalledArchiveLayout, ReleaseError> {
    validate_safe_segment(app_id, "app_id")?;
    validate_safe_segment(version, "version")?;

    let format = ArchiveFormat::detect(archive_path)?;
    let artifacts_root = data_dir.join("artifacts");
    let staging_parent = artifacts_root.join(".staging");
    fs::create_dir_all(&staging_parent)?;

    let staging_dir = staging_parent.join(format!("{app_id}-{version}-{}", Uuid::new_v4()));
    fs::create_dir_all(&staging_dir)?;
    let mut cleanup_guard = StagingCleanupGuard::new(staging_dir.clone());

    let (files_extracted, bytes_extracted) = match format {
        ArchiveFormat::TarGz => extract_tar_gz(archive_path, &staging_dir, limits)?,
        ArchiveFormat::Zip => extract_zip(archive_path, &staging_dir, limits)?,
    };

    let manifest = load_app_manifest(&staging_dir)
        .map_err(|e| ReleaseError::InvalidArchive(format!("invalid neosco-app.json: {e}")))?;

    let data_schema_version = manifest.as_ref().and_then(|m| match m {
        AppManifest::Process(p) => p.data_schema_version.map(|v| v.to_string()),
        AppManifest::Static(s) => s.data_schema_version.map(|v| v.to_string()),
    });

    let app_artifacts_dir = artifacts_root.join(app_id);
    fs::create_dir_all(&app_artifacts_dir)?;
    let target_dir = app_artifacts_dir.join(version);

    atomic_replace_dir(&staging_dir, &target_dir)?;
    cleanup_guard.disarm();

    Ok(InstalledArchiveLayout {
        install_dir: target_dir,
        manifest,
        data_schema_version,
        files_extracted,
        bytes_extracted,
    })
}

fn atomic_replace_dir(staging_dir: &Path, target_dir: &Path) -> Result<(), ReleaseError> {
    if target_dir.exists() {
        let parent = target_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let backup_old = parent.join(format!(".old-{}", Uuid::new_v4()));
        fs::rename(target_dir, &backup_old)?;
        if let Err(err) = fs::rename(staging_dir, target_dir) {
            let _ = fs::rename(&backup_old, target_dir);
            return Err(err.into());
        }
        let _ = fs::remove_dir_all(&backup_old);
    } else {
        fs::rename(staging_dir, target_dir)?;
    }
    Ok(())
}

fn validate_safe_segment(seg: &str, field: &str) -> Result<(), ReleaseError> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('\0')
        || has_windows_drive_prefix(seg)
    {
        return Err(ReleaseError::ArchiveSecurity(format!(
            "unsafe {field} segment '{seg}'"
        )));
    }
    Ok(())
}

fn has_windows_drive_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Validates and normalizes an archive member path, rejecting:
/// - NUL bytes;
/// - absolute Unix paths (`/foo`) or UNC/backslash roots (`\foo`, `\\server\share`);
/// - Windows drive prefixes (`C:\foo`, `D:bar`);
/// - parent directory traversal (`..`) across `/` or `\` separators.
pub(crate) fn sanitize_archive_entry_path(raw: &str) -> Result<Option<PathBuf>, ReleaseError> {
    if raw.contains('\0') {
        return Err(ReleaseError::ArchiveSecurity(
            "archive entry path contains NUL byte".to_owned(),
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(ReleaseError::ArchiveSecurity(format!(
            "archive entry uses absolute path '{raw}'"
        )));
    }
    if has_windows_drive_prefix(raw) {
        return Err(ReleaseError::ArchiveSecurity(format!(
            "archive entry uses Windows drive prefix '{raw}'"
        )));
    }

    let trimmed = raw.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() || trimmed == "." {
        return Ok(None);
    }

    let mut clean = PathBuf::new();
    for segment in trimmed.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(ReleaseError::ArchiveSecurity(format!(
                "archive entry attempts path traversal: '{raw}'"
            )));
        }
        if has_windows_drive_prefix(segment) {
            return Err(ReleaseError::ArchiveSecurity(format!(
                "archive entry contains drive prefix segment: '{raw}'"
            )));
        }
        let mut comps = Path::new(segment).components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(_)), None) => clean.push(segment),
            _ => {
                return Err(ReleaseError::ArchiveSecurity(format!(
                    "archive entry contains invalid path component: '{raw}'"
                )));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean))
    }
}

fn ensure_contained_parent(canonical_root: &Path, target: &Path) -> Result<(), ReleaseError> {
    let parent = target.parent().ok_or_else(|| {
        ReleaseError::ArchiveSecurity("archive entry has no parent directory".to_owned())
    })?;
    fs::create_dir_all(parent)?;
    let canonical_parent = fs::canonicalize(parent)?;
    if !canonical_parent.starts_with(canonical_root) {
        return Err(ReleaseError::ArchiveSecurity(format!(
            "resolved parent '{}' escapes extraction root",
            canonical_parent.display()
        )));
    }
    if let Ok(meta) = fs::symlink_metadata(target)
        && meta.file_type().is_symlink()
    {
        return Err(ReleaseError::ArchiveSecurity(format!(
            "refusing to write through existing symlink '{}'",
            target.display()
        )));
    }
    Ok(())
}

struct ExtractionBudget {
    limits: ExtractionLimits,
    files: usize,
    total_bytes: u64,
}

impl ExtractionBudget {
    fn new(limits: ExtractionLimits) -> Self {
        Self {
            limits,
            files: 0,
            total_bytes: 0,
        }
    }

    fn count_entry(&mut self) -> Result<(), ReleaseError> {
        self.files = self.files.saturating_add(1);
        if self.files > self.limits.max_files {
            return Err(ReleaseError::ArchiveSecurity(format!(
                "archive exceeds max file limit ({})",
                self.limits.max_files
            )));
        }
        Ok(())
    }

    fn copy_bounded<R: Read, W: io::Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<u64, ReleaseError> {
        let mut buf = [0u8; 32 * 1024];
        let mut file_bytes = 0u64;

        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let chunk_len = n as u64;
            file_bytes = file_bytes.saturating_add(chunk_len);
            if file_bytes > self.limits.max_single_file_bytes {
                return Err(ReleaseError::ArchiveSecurity(format!(
                    "archive entry exceeds max single file size ({} bytes)",
                    self.limits.max_single_file_bytes
                )));
            }
            self.total_bytes = self.total_bytes.saturating_add(chunk_len);
            if self.total_bytes > self.limits.max_total_bytes {
                return Err(ReleaseError::ArchiveSecurity(format!(
                    "archive exceeds max total uncompressed size ({} bytes)",
                    self.limits.max_total_bytes
                )));
            }
            writer.write_all(&buf[..n])?;
        }
        Ok(file_bytes)
    }
}

fn extract_tar_gz(
    archive_path: &Path,
    staging_dir: &Path,
    limits: ExtractionLimits,
) -> Result<(usize, u64), ReleaseError> {
    let canonical_root = fs::canonicalize(staging_dir)?;
    let file = File::open(archive_path)?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);
    let mut budget = ExtractionBudget::new(limits);

    let entries = archive
        .entries()
        .map_err(|e| ReleaseError::InvalidArchive(format!("failed to read tar.gz: {e}")))?;

    for entry_res in entries {
        let mut entry = entry_res
            .map_err(|e| ReleaseError::InvalidArchive(format!("corrupt tar entry: {e}")))?;
        let entry_type = entry.header().entry_type();

        if entry_type.is_symlink() || entry_type.is_hard_link() {
            let raw_path = entry
                .path()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "<unknown>".to_owned());
            return Err(ReleaseError::ArchiveSecurity(format!(
                "symlinks and hardlinks are forbidden in release archives (entry '{raw_path}')"
            )));
        }

        if matches!(
            entry_type,
            EntryType::Char | EntryType::Block | EntryType::Fifo
        ) {
            return Err(ReleaseError::ArchiveSecurity(
                "special device or FIFO entries are forbidden in release archives".to_owned(),
            ));
        }

        let raw_path = entry
            .path()
            .map_err(|e| ReleaseError::InvalidArchive(format!("invalid tar entry path: {e}")))?
            .to_string_lossy()
            .into_owned();

        let Some(rel_path) = sanitize_archive_entry_path(&raw_path)? else {
            continue;
        };

        budget.count_entry()?;
        let dest = staging_dir.join(&rel_path);

        if entry_type.is_dir() {
            fs::create_dir_all(&dest)?;
            let canonical_dir = fs::canonicalize(&dest)?;
            if !canonical_dir.starts_with(&canonical_root) {
                return Err(ReleaseError::ArchiveSecurity(
                    "directory entry escapes extraction root".to_owned(),
                ));
            }
            continue;
        }

        if !(entry_type.is_file() || entry_type == EntryType::Continuous) {
            return Err(ReleaseError::ArchiveSecurity(format!(
                "unsupported tar entry type for '{raw_path}'"
            )));
        }

        ensure_contained_parent(&canonical_root, &dest)?;
        let declared_size = entry.header().size().unwrap_or(0);
        if declared_size > limits.max_single_file_bytes
            || budget.total_bytes.saturating_add(declared_size) > limits.max_total_bytes
        {
            return Err(ReleaseError::ArchiveSecurity(
                "archive entry declared size exceeds extraction limit".to_owned(),
            ));
        }

        let mode = entry.header().mode().unwrap_or(0o644);
        let mut out = File::create(&dest)?;
        budget.copy_bounded(&mut entry, &mut out)?;
        out.sync_all()?;
        apply_sanitized_unix_mode(&dest, mode)?;
    }

    Ok((budget.files, budget.total_bytes))
}

fn extract_zip(
    archive_path: &Path,
    staging_dir: &Path,
    limits: ExtractionLimits,
) -> Result<(usize, u64), ReleaseError> {
    let canonical_root = fs::canonicalize(staging_dir)?;
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| ReleaseError::InvalidArchive(format!("failed to read zip: {e}")))?;

    if archive.len() > limits.max_files {
        return Err(ReleaseError::ArchiveSecurity(format!(
            "zip archive contains {} entries, exceeding max file limit ({})",
            archive.len(),
            limits.max_files
        )));
    }

    let mut budget = ExtractionBudget::new(limits);

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| ReleaseError::InvalidArchive(format!("corrupt zip entry: {e}")))?;
        let raw_name = entry.name().to_owned();

        let is_unix_symlink = entry
            .unix_mode()
            .is_some_and(|m| (m & 0o170000) == 0o120000);
        if entry.is_symlink() || is_unix_symlink {
            return Err(ReleaseError::ArchiveSecurity(format!(
                "symlinks are forbidden in release archives (entry '{raw_name}')"
            )));
        }

        let Some(rel_path) = sanitize_archive_entry_path(&raw_name)? else {
            continue;
        };

        budget.count_entry()?;
        let dest = staging_dir.join(&rel_path);

        if entry.is_dir() {
            fs::create_dir_all(&dest)?;
            let canonical_dir = fs::canonicalize(&dest)?;
            if !canonical_dir.starts_with(&canonical_root) {
                return Err(ReleaseError::ArchiveSecurity(
                    "zip directory entry escapes extraction root".to_owned(),
                ));
            }
            continue;
        }

        ensure_contained_parent(&canonical_root, &dest)?;
        let declared_size = entry.size();
        if declared_size > limits.max_single_file_bytes
            || budget.total_bytes.saturating_add(declared_size) > limits.max_total_bytes
        {
            return Err(ReleaseError::ArchiveSecurity(
                "zip entry declared size exceeds extraction limit".to_owned(),
            ));
        }

        let mode = entry.unix_mode().unwrap_or(0o644);
        let mut out = File::create(&dest)?;
        budget.copy_bounded(&mut entry, &mut out)?;
        out.sync_all()?;
        apply_sanitized_unix_mode(&dest, mode)?;
    }

    Ok((budget.files, budget.total_bytes))
}

fn apply_sanitized_unix_mode(path: &Path, raw_mode: u32) -> Result<(), ReleaseError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Strip setuid/setgid/sticky bits; preserve standard execute bit when set.
        let safe_mode = if (raw_mode & 0o111) != 0 {
            0o755
        } else {
            0o644
        };
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(safe_mode);
        fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, raw_mode);
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// SQLite `installed_artifacts` CRUD helpers
// -----------------------------------------------------------------------------

fn decode_installed_artifact_row(row: &SqliteRow) -> Result<InstalledArtifact, ReleaseError> {
    let active_raw: i64 = row.try_get("active")?;
    Ok(InstalledArtifact {
        id: row.try_get("id")?,
        app_id: row.try_get("app_id")?,
        version: row.try_get("version")?,
        artifact_component: row.try_get("artifact_component")?,
        sha256: row.try_get("sha256")?,
        extracted_path: row.try_get("extracted_path")?,
        data_schema_version: row.try_get("data_schema_version")?,
        active: active_raw != 0,
        installed_at: row.try_get("installed_at")?,
    })
}

/// Inserts (or updates on matching `(app_id, version)`) a record in `installed_artifacts`.
#[allow(clippy::too_many_arguments)]
pub async fn record_installed_artifact(
    pool: &SqlitePool,
    app_id: &str,
    version: &str,
    artifact_component: &str,
    sha256: &str,
    extracted_path: &Path,
    data_schema_version: Option<&str>,
    active: bool,
) -> Result<InstalledArtifact, ReleaseError> {
    let mut tx = pool.begin().await?;
    let now = now_utc_rfc3339();
    let path_str = extracted_path.to_string_lossy().into_owned();

    if active {
        sqlx::query("UPDATE installed_artifacts SET active = 0 WHERE app_id = ?")
            .bind(app_id)
            .execute(&mut *tx)
            .await?;
    }

    let existing =
        sqlx::query("SELECT id FROM installed_artifacts WHERE app_id = ? AND version = ? LIMIT 1")
            .bind(app_id)
            .bind(version)
            .fetch_optional(&mut *tx)
            .await?;

    let id = if let Some(row) = existing {
        let existing_id: String = row.try_get("id")?;
        sqlx::query(
            "UPDATE installed_artifacts SET \
               artifact_component = ?, sha256 = ?, extracted_path = ?, \
               data_schema_version = ?, active = ?, installed_at = ? \
             WHERE id = ?",
        )
        .bind(artifact_component)
        .bind(sha256)
        .bind(&path_str)
        .bind(data_schema_version)
        .bind(i64::from(active))
        .bind(&now)
        .bind(&existing_id)
        .execute(&mut *tx)
        .await?;
        existing_id
    } else {
        let new_id = Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO installed_artifacts \
               (id, app_id, version, artifact_component, sha256, extracted_path, data_schema_version, active, installed_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&new_id)
        .bind(app_id)
        .bind(version)
        .bind(artifact_component)
        .bind(sha256)
        .bind(&path_str)
        .bind(data_schema_version)
        .bind(i64::from(active))
        .bind(&now)
        .execute(&mut *tx)
        .await?;
        new_id
    };

    let stored = sqlx::query(
        "SELECT id, app_id, version, artifact_component, sha256, extracted_path, \
         data_schema_version, active, installed_at \
         FROM installed_artifacts WHERE id = ?",
    )
    .bind(&id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    decode_installed_artifact_row(&stored)
}

/// Lists all installed artifacts for `app_id`, newest `installed_at` first.
pub async fn list_installed_artifacts(
    pool: &SqlitePool,
    app_id: &str,
) -> Result<Vec<InstalledArtifact>, ReleaseError> {
    let rows = sqlx::query(
        "SELECT id, app_id, version, artifact_component, sha256, extracted_path, \
         data_schema_version, active, installed_at \
         FROM installed_artifacts \
         WHERE app_id = ? \
         ORDER BY installed_at DESC, rowid DESC",
    )
    .bind(app_id)
    .fetch_all(pool)
    .await?;
    rows.iter().map(decode_installed_artifact_row).collect()
}

/// Fetches a specific installed artifact by `(app_id, version)`.
pub async fn get_installed_artifact_by_version(
    pool: &SqlitePool,
    app_id: &str,
    version: &str,
) -> Result<Option<InstalledArtifact>, ReleaseError> {
    let row = sqlx::query(
        "SELECT id, app_id, version, artifact_component, sha256, extracted_path, \
         data_schema_version, active, installed_at \
         FROM installed_artifacts \
         WHERE app_id = ? AND version = ? \
         LIMIT 1",
    )
    .bind(app_id)
    .bind(version)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(decode_installed_artifact_row).transpose()
}

/// Returns the currently active installed artifact (`active = 1`) for `app_id`.
pub async fn get_active_artifact(
    pool: &SqlitePool,
    app_id: &str,
) -> Result<Option<InstalledArtifact>, ReleaseError> {
    let row = sqlx::query(
        "SELECT id, app_id, version, artifact_component, sha256, extracted_path, \
         data_schema_version, active, installed_at \
         FROM installed_artifacts \
         WHERE app_id = ? AND active = 1 \
         LIMIT 1",
    )
    .bind(app_id)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(decode_installed_artifact_row).transpose()
}

/// Returns the immediate rollback candidate (most recently installed non-active artifact) for `app_id`.
pub async fn get_previous_artifact(
    pool: &SqlitePool,
    app_id: &str,
) -> Result<Option<InstalledArtifact>, ReleaseError> {
    let row = sqlx::query(
        "SELECT id, app_id, version, artifact_component, sha256, extracted_path, \
         data_schema_version, active, installed_at \
         FROM installed_artifacts \
         WHERE app_id = ? AND active = 0 \
         ORDER BY installed_at DESC, rowid DESC \
         LIMIT 1",
    )
    .bind(app_id)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(decode_installed_artifact_row).transpose()
}

/// Atomically marks the specified artifact version active (`active = 1`) and clears `active = 0`
/// on all other artifacts belonging to `app_id`.
pub async fn mark_artifact_active(
    pool: &SqlitePool,
    app_id: &str,
    version: &str,
) -> Result<InstalledArtifact, ReleaseError> {
    let mut tx = pool.begin().await?;
    let target =
        sqlx::query("SELECT id FROM installed_artifacts WHERE app_id = ? AND version = ? LIMIT 1")
            .bind(app_id)
            .bind(version)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| {
                ReleaseError::NotFound(format!(
                    "installed artifact version '{version}' for app '{app_id}' not found"
                ))
            })?;
    let target_id: String = target.try_get("id")?;

    sqlx::query("UPDATE installed_artifacts SET active = 0 WHERE app_id = ?")
        .bind(app_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE installed_artifacts SET active = 1 WHERE id = ?")
        .bind(&target_id)
        .execute(&mut *tx)
        .await?;

    let row = sqlx::query(
        "SELECT id, app_id, version, artifact_component, sha256, extracted_path, \
         data_schema_version, active, installed_at \
         FROM installed_artifacts WHERE id = ?",
    )
    .bind(&target_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    decode_installed_artifact_row(&row)
}

/// Deletes an `installed_artifacts` row by ID.
pub async fn delete_installed_artifact(
    pool: &SqlitePool,
    artifact_id: &str,
) -> Result<bool, ReleaseError> {
    let res = sqlx::query("DELETE FROM installed_artifacts WHERE id = ?")
        .bind(artifact_id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}
