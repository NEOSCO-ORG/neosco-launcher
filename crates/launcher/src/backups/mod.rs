pub mod crypto;
pub mod runners;
pub mod scheduler;

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;
use thiserror::Error;
use uuid::Uuid;

use crate::contracts::app::{App, AppKind};
use crate::crypto::{MasterKey, load_or_create_master_key};
use crate::db_tools::{DbError, ResolvedDbConnection};
use crate::observability::live::{DiskPreflightConfig, DiskSpaceError, check_disk_space};
use crate::state::{StateError, StateStore, now_utc_rfc3339};

pub use crypto::{
    SealedBackupKey, decrypt_with_password, derive_and_seal_scheduled_key, encrypt_with_password,
    seal_with_derived_key, sha256_bytes, sha256_file, sidecar_path, unseal_scheduled_key,
    verify_sha256_sidecar, write_sha256_sidecar,
};
pub use runners::{
    BackupToolStatus, backup_database_payload, detect_db_backup_tools, resolve_tool_command,
    restore_database_payload,
};
pub use scheduler::{BackupScheduler, parse_cron_schedule, validate_cron_expr};

const DEFAULT_CRON_EXPR: &str = "0 2 * * *";
const DEFAULT_RETENTION_COUNT: u32 = 7;

/// Errors returned by database backup, key-unlock, retention, scheduler, and restore operations.
#[derive(Debug, Error)]
pub enum BackupError {
    #[error("application '{0}' is not a database app")]
    NotDatabaseApp(String),

    #[error("backup '{0}' not found")]
    NotFound(String),

    #[error("invalid backup configuration: {0}")]
    InvalidConfig(String),

    #[error("invalid cron expression: {0}")]
    InvalidCron(String),

    #[error("backup password is required")]
    PasswordRequired,

    #[error("encrypted scheduled backup key is not unlocked; unlock via /backup/unlock first")]
    KeyNotUnlocked,

    #[error("SHA-256 sidecar file '{0}' is missing")]
    SidecarMissing(String),

    #[error("invalid SHA-256 sidecar: {0}")]
    InvalidSidecar(String),

    #[error("backup SHA-256 checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },

    #[error("invalid backup payload: {0}")]
    InvalidBackupPayload(String),

    #[error("backup tool not available: {0}")]
    ToolNotAvailable(String),

    #[error("backup tool '{tool}' failed: {stderr}")]
    ToolExecutionFailed { tool: String, stderr: String },

    #[error("disk space preflight failed: {0}")]
    DiskSpace(#[from] DiskSpaceError),

    #[error("database tools error: {0}")]
    Db(#[from] DbError),

    #[error("state store error: {0}")]
    State(#[from] StateError),

    #[error("SQLite state error: {0}")]
    Sqlx(#[from] sqlx::Error),

    #[error("cryptographic error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Lifecycle status persisted in `backup_records.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackupStatus {
    Completed,
    Failed,
    Restoring,
}

impl BackupStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Restoring => "restoring",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BackupError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            "restoring" => Ok(Self::Restoring),
            other => Err(BackupError::InvalidConfig(format!(
                "unknown backup status '{other}'"
            ))),
        }
    }
}

/// Persisted per-DB-app backup schedule & retention policy (`backup_policies`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupPolicy {
    pub app_id: String,
    pub enabled: bool,
    pub cron_expr: String,
    pub retention_count: u32,
    pub encrypt: bool,
    pub updated_at: String,
}

/// Input payload for creating or updating a DB app's backup policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupPolicyUpdate {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_cron")]
    pub cron_expr: String,
    #[serde(default = "default_retention")]
    pub retention_count: u32,
    #[serde(default)]
    pub encrypt: bool,
}

fn default_cron() -> String {
    DEFAULT_CRON_EXPR.to_owned()
}

fn default_retention() -> u32 {
    DEFAULT_RETENTION_COUNT
}

impl Default for BackupPolicyUpdate {
    fn default() -> Self {
        Self {
            enabled: false,
            cron_expr: DEFAULT_CRON_EXPR.to_owned(),
            retention_count: DEFAULT_RETENTION_COUNT,
            encrypt: false,
        }
    }
}

/// Public status for `backup_keys` (never returns the encrypted key or salt).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupKeyStatus {
    pub app_id: String,
    pub unlocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

/// Persisted backup execution metadata (`backup_records`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupRecord {
    pub id: String,
    pub app_id: String,
    pub provider: String,
    pub file_path: String,
    pub sha256: String,
    pub encrypted: bool,
    pub size_bytes: u64,
    pub status: BackupStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub created_at: String,
}

/// Manual backup request payload (password never logged or persisted).
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateBackupRequest {
    #[serde(default)]
    pub encrypt: bool,
    #[serde(default)]
    pub password: Option<String>,
}

impl fmt::Debug for CreateBackupRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateBackupRequest")
            .field("encrypt", &self.encrypt)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Explicit restore request payload (password always supplied by operator, never from `backup_keys`).
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreBackupRequest {
    pub backup_id: String,
    #[serde(default)]
    pub password: Option<String>,
}

impl fmt::Debug for RestoreBackupRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RestoreBackupRequest")
            .field("backup_id", &self.backup_id)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Directory storing independent backups for `<env_slug>/<app_name>`.
pub fn app_backups_dir(data_dir: &Path, env_slug: &str, app_name: &str) -> PathBuf {
    data_dir.join("backups").join(env_slug).join(app_name)
}

pub(crate) struct ScopedTempDir {
    path: PathBuf,
}

impl ScopedTempDir {
    pub(crate) fn new_in(base: &Path, prefix: &str) -> Result<Self, BackupError> {
        fs::create_dir_all(base)?;
        let path = base.join(format!(
            ".{prefix}-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    pub(crate) fn new(prefix: &str) -> Result<Self, BackupError> {
        Self::new_in(&std::env::temp_dir(), prefix)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// -----------------------------------------------------------------------------
// Policy, key-unlock, and record CRUD
// -----------------------------------------------------------------------------

pub async fn get_backup_policy(
    store: &StateStore,
    app_id: &str,
) -> Result<BackupPolicy, BackupError> {
    let row = sqlx::query(
        "SELECT app_id, enabled, cron_expr, retention_count, encrypt, updated_at \
         FROM backup_policies WHERE app_id = ?",
    )
    .bind(app_id)
    .fetch_optional(store.pool())
    .await?;

    if let Some(row) = row {
        let enabled: i64 = row.try_get("enabled")?;
        let retention_raw: i64 = row.try_get("retention_count")?;
        let encrypt: i64 = row.try_get("encrypt")?;
        Ok(BackupPolicy {
            app_id: row.try_get("app_id")?,
            enabled: enabled != 0,
            cron_expr: row.try_get("cron_expr")?,
            retention_count: u32::try_from(retention_raw).unwrap_or(DEFAULT_RETENTION_COUNT),
            encrypt: encrypt != 0,
            updated_at: row.try_get("updated_at")?,
        })
    } else {
        Ok(BackupPolicy {
            app_id: app_id.to_owned(),
            enabled: false,
            cron_expr: DEFAULT_CRON_EXPR.to_owned(),
            retention_count: DEFAULT_RETENTION_COUNT,
            encrypt: false,
            updated_at: String::new(),
        })
    }
}

pub async fn upsert_backup_policy(
    store: &StateStore,
    app_id: &str,
    update: &BackupPolicyUpdate,
) -> Result<BackupPolicy, BackupError> {
    let app = store
        .get_app_by_id(app_id)
        .await?
        .ok_or_else(|| StateError::NotFound {
            entity: "app",
            id: app_id.to_owned(),
        })?;
    if app.kind != AppKind::Database {
        return Err(BackupError::NotDatabaseApp(format!(
            "{}/{}",
            app.environment, app.name
        )));
    }
    validate_cron_expr(&update.cron_expr)?;
    if update.retention_count == 0 {
        return Err(BackupError::InvalidConfig(
            "retentionCount must be at least 1".to_owned(),
        ));
    }

    let now = now_utc_rfc3339();
    let trimmed_cron = update.cron_expr.trim();
    sqlx::query(
        "INSERT INTO backup_policies (app_id, enabled, cron_expr, retention_count, encrypt, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?) \
         ON CONFLICT(app_id) DO UPDATE SET \
           enabled = excluded.enabled, \
           cron_expr = excluded.cron_expr, \
           retention_count = excluded.retention_count, \
           encrypt = excluded.encrypt, \
           updated_at = excluded.updated_at",
    )
    .bind(app_id)
    .bind(i64::from(update.enabled))
    .bind(trimmed_cron)
    .bind(i64::from(update.retention_count))
    .bind(i64::from(update.encrypt))
    .bind(&now)
    .execute(store.pool())
    .await?;

    get_backup_policy(store, app_id).await
}

/// `/backup/unlock` equivalent: derives an encryption-only key from `password` + a fresh random
/// salt, seals it with the launcher's [`MasterKey`], and persists it in `backup_keys` solely for
/// unattended scheduled backups. Rotating the password affects future scheduled backups only.
pub async fn unlock_backup_key(
    store: &StateStore,
    app_id: &str,
    password: &str,
    master_key_override: Option<&MasterKey>,
) -> Result<BackupKeyStatus, BackupError> {
    let app = store
        .get_app_by_id(app_id)
        .await?
        .ok_or_else(|| StateError::NotFound {
            entity: "app",
            id: app_id.to_owned(),
        })?;
    if app.kind != AppKind::Database {
        return Err(BackupError::NotDatabaseApp(format!(
            "{}/{}",
            app.environment, app.name
        )));
    }
    if password.is_empty() {
        return Err(BackupError::PasswordRequired);
    }

    let owned_key;
    let master_key = match master_key_override {
        Some(k) => k,
        None => {
            owned_key = load_or_create_master_key(store.data_dir())?;
            &owned_key
        }
    };

    let sealed = derive_and_seal_scheduled_key(password, master_key)?;
    let now = now_utc_rfc3339();

    sqlx::query(
        "INSERT INTO backup_keys (app_id, encrypted_key, salt_b64, updated_at) \
         VALUES (?, ?, ?, ?) \
         ON CONFLICT(app_id) DO UPDATE SET \
           encrypted_key = excluded.encrypted_key, \
           salt_b64 = excluded.salt_b64, \
           updated_at = excluded.updated_at",
    )
    .bind(app_id)
    .bind(&sealed.encrypted_key)
    .bind(&sealed.salt_b64)
    .bind(&now)
    .execute(store.pool())
    .await?;

    Ok(BackupKeyStatus {
        app_id: app_id.to_owned(),
        unlocked: true,
        updated_at: Some(now),
    })
}

pub async fn get_backup_key_status(
    store: &StateStore,
    app_id: &str,
) -> Result<BackupKeyStatus, BackupError> {
    let row = sqlx::query("SELECT updated_at FROM backup_keys WHERE app_id = ?")
        .bind(app_id)
        .fetch_optional(store.pool())
        .await?;
    Ok(match row {
        Some(r) => BackupKeyStatus {
            app_id: app_id.to_owned(),
            unlocked: true,
            updated_at: Some(r.try_get("updated_at")?),
        },
        None => BackupKeyStatus {
            app_id: app_id.to_owned(),
            unlocked: false,
            updated_at: None,
        },
    })
}

pub async fn delete_backup_key(store: &StateStore, app_id: &str) -> Result<bool, BackupError> {
    let res = sqlx::query("DELETE FROM backup_keys WHERE app_id = ?")
        .bind(app_id)
        .execute(store.pool())
        .await?;
    Ok(res.rows_affected() > 0)
}

pub async fn list_backup_records(
    store: &StateStore,
    app_id: &str,
) -> Result<Vec<BackupRecord>, BackupError> {
    let rows = sqlx::query(
        "SELECT id, app_id, provider, file_path, sha256, encrypted, size_bytes, status, error_message, created_at \
         FROM backup_records WHERE app_id = ? ORDER BY created_at DESC",
    )
    .bind(app_id)
    .fetch_all(store.pool())
    .await?;
    rows.iter().map(decode_backup_record_row).collect()
}

pub async fn get_backup_record(
    store: &StateStore,
    app_id: &str,
    backup_id: &str,
) -> Result<BackupRecord, BackupError> {
    let row = sqlx::query(
        "SELECT id, app_id, provider, file_path, sha256, encrypted, size_bytes, status, error_message, created_at \
         FROM backup_records WHERE app_id = ? AND id = ?",
    )
    .bind(app_id)
    .bind(backup_id)
    .fetch_optional(store.pool())
    .await?;
    let row = row.ok_or_else(|| BackupError::NotFound(backup_id.to_owned()))?;
    decode_backup_record_row(&row)
}

fn decode_backup_record_row(row: &SqliteRow) -> Result<BackupRecord, BackupError> {
    let encrypted: i64 = row.try_get("encrypted")?;
    let size_raw: i64 = row.try_get("size_bytes")?;
    let status_raw: String = row.try_get("status")?;
    Ok(BackupRecord {
        id: row.try_get("id")?,
        app_id: row.try_get("app_id")?,
        provider: row.try_get("provider")?,
        file_path: row.try_get("file_path")?,
        sha256: row.try_get("sha256")?,
        encrypted: encrypted != 0,
        size_bytes: u64::try_from(size_raw).unwrap_or(0),
        status: BackupStatus::parse(&status_raw)?,
        error_message: row.try_get("error_message")?,
        created_at: row.try_get("created_at")?,
    })
}

async fn insert_backup_record(store: &StateStore, rec: &BackupRecord) -> Result<(), BackupError> {
    sqlx::query(
        "INSERT INTO backup_records \
         (id, app_id, provider, file_path, sha256, encrypted, size_bytes, status, error_message, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&rec.id)
    .bind(&rec.app_id)
    .bind(&rec.provider)
    .bind(&rec.file_path)
    .bind(&rec.sha256)
    .bind(i64::from(rec.encrypted))
    .bind(i64::try_from(rec.size_bytes).unwrap_or(i64::MAX))
    .bind(rec.status.as_str())
    .bind(&rec.error_message)
    .bind(&rec.created_at)
    .execute(store.pool())
    .await?;
    Ok(())
}

// -----------------------------------------------------------------------------
// Backup execution, retention pruning, and explicit restore
// -----------------------------------------------------------------------------

enum EncryptionMode<'a> {
    Plain,
    Password(&'a str),
    DerivedKey {
        derived_key: MasterKey,
        salt: [u8; 16],
    },
}

/// Runs a manual backup for `app` (optionally password-encrypted), writes the `.sha256` sidecar,
/// persists the [`BackupRecord`], and enforces retention pruning.
pub async fn create_backup(
    store: &StateStore,
    app: &App,
    req: &CreateBackupRequest,
    preflight: Option<&DiskPreflightConfig>,
) -> Result<BackupRecord, BackupError> {
    let mode = if req.encrypt {
        let pass = req
            .password
            .as_deref()
            .filter(|p| !p.is_empty())
            .ok_or(BackupError::PasswordRequired)?;
        EncryptionMode::Password(pass)
    } else {
        EncryptionMode::Plain
    };
    execute_backup_pipeline(store, app, mode, preflight).await
}

/// Runs an unattended scheduled backup according to `app`'s [`BackupPolicy`]. When `policy.encrypt`
/// is `true`, uses the persisted encryption-only key from `backup_keys` (failing clearly if not
/// unlocked).
pub async fn create_scheduled_backup(
    store: &StateStore,
    app: &App,
    master_key_override: Option<&MasterKey>,
    preflight: Option<&DiskPreflightConfig>,
) -> Result<BackupRecord, BackupError> {
    let policy = get_backup_policy(store, &app.id).await?;
    let mode = if policy.encrypt {
        let row = sqlx::query("SELECT encrypted_key, salt_b64 FROM backup_keys WHERE app_id = ?")
            .bind(&app.id)
            .fetch_optional(store.pool())
            .await?;
        let Some(row) = row else {
            let err_rec = BackupRecord {
                id: Uuid::new_v4().to_string(),
                app_id: app.id.clone(),
                provider: app.provider.clone().unwrap_or_default(),
                file_path: String::new(),
                sha256: String::new(),
                encrypted: true,
                size_bytes: 0,
                status: BackupStatus::Failed,
                error_message: Some(BackupError::KeyNotUnlocked.to_string()),
                created_at: now_utc_rfc3339(),
            };
            let _ = insert_backup_record(store, &err_rec).await;
            return Err(BackupError::KeyNotUnlocked);
        };

        let encrypted_key: String = row.try_get("encrypted_key")?;
        let salt_b64: String = row.try_get("salt_b64")?;
        let owned_key;
        let master_key = match master_key_override {
            Some(k) => k,
            None => {
                owned_key = load_or_create_master_key(store.data_dir())?;
                &owned_key
            }
        };
        let (derived_key, salt) = unseal_scheduled_key(&encrypted_key, &salt_b64, master_key)?;
        EncryptionMode::DerivedKey { derived_key, salt }
    } else {
        EncryptionMode::Plain
    };

    execute_backup_pipeline(store, app, mode, preflight).await
}

async fn execute_backup_pipeline(
    store: &StateStore,
    app: &App,
    mode: EncryptionMode<'_>,
    preflight: Option<&DiskPreflightConfig>,
) -> Result<BackupRecord, BackupError> {
    if app.kind != AppKind::Database {
        return Err(BackupError::NotDatabaseApp(format!(
            "{}/{}",
            app.environment, app.name
        )));
    }

    let conn = ResolvedDbConnection::from_app(app, store).await?;
    let backup_dir = app_backups_dir(store.data_dir(), &app.environment, &app.name);
    fs::create_dir_all(&backup_dir)?;

    let preflight_cfg = preflight.copied().unwrap_or_default();
    check_disk_space(&backup_dir, &preflight_cfg)?;

    let id = Uuid::new_v4().to_string();
    let created_at = now_utc_rfc3339();
    let stamp = created_at.replace([':', '.'], "-");
    let encrypted = !matches!(mode, EncryptionMode::Plain);
    let ext = if encrypted { "bak.enc" } else { "bak" };
    let final_path = backup_dir.join(format!("{stamp}-{id}.{ext}"));

    let staging = ScopedTempDir::new_in(&backup_dir, "backup-stage")?;
    let plain_tmp = staging.path().join("payload.bak");

    if let Err(err) = backup_database_payload(&conn, &plain_tmp).await {
        let failed = BackupRecord {
            id,
            app_id: app.id.clone(),
            provider: conn.provider.as_str().to_owned(),
            file_path: final_path.display().to_string(),
            sha256: String::new(),
            encrypted,
            size_bytes: 0,
            status: BackupStatus::Failed,
            error_message: Some(err.to_string()),
            created_at,
        };
        let _ = insert_backup_record(store, &failed).await;
        return Err(err);
    }

    match mode {
        EncryptionMode::Plain => {
            fs::rename(&plain_tmp, &final_path)?;
        }
        EncryptionMode::Password(pass) => {
            let plaintext = fs::read(&plain_tmp)?;
            let ciphertext = encrypt_with_password(pass, &plaintext)?;
            fs::write(&final_path, &ciphertext)?;
        }
        EncryptionMode::DerivedKey { derived_key, salt } => {
            let plaintext = fs::read(&plain_tmp)?;
            let ciphertext = seal_with_derived_key(&derived_key, &salt, &plaintext)?;
            fs::write(&final_path, &ciphertext)?;
        }
    }

    let sha256 = write_sha256_sidecar(&final_path)?;
    let size_bytes = fs::metadata(&final_path)?.len();

    let record = BackupRecord {
        id,
        app_id: app.id.clone(),
        provider: conn.provider.as_str().to_owned(),
        file_path: final_path.display().to_string(),
        sha256,
        encrypted,
        size_bytes,
        status: BackupStatus::Completed,
        error_message: None,
        created_at,
    };
    insert_backup_record(store, &record).await?;

    let policy = get_backup_policy(store, &app.id).await?;
    let _ = prune_backups(store, &app.id, policy.retention_count).await?;

    Ok(record)
}

/// Restores `backup_id` into `app`.
///
/// Always verifies the `.sha256` sidecar BEFORE decrypting or invoking provider restore, and for
/// encrypted backups ALWAYS requires the operator-entered password directly (never reads
/// `backup_keys`).
pub async fn restore_backup(
    store: &StateStore,
    app: &App,
    req: &RestoreBackupRequest,
) -> Result<BackupRecord, BackupError> {
    if app.kind != AppKind::Database {
        return Err(BackupError::NotDatabaseApp(format!(
            "{}/{}",
            app.environment, app.name
        )));
    }
    let record = get_backup_record(store, &app.id, &req.backup_id).await?;
    let backup_path = PathBuf::from(&record.file_path);

    // Step 1: Verify SHA-256 sidecar & persisted digest BEFORE decryption or provider restore.
    verify_sha256_sidecar(&backup_path, Some(&record.sha256))?;

    // Step 2: Decrypt if encrypted using ONLY the operator-entered password (never backup_keys).
    let staging = ScopedTempDir::new("backup-restore")?;
    let plain_path = if record.encrypted {
        let pass = req
            .password
            .as_deref()
            .filter(|p| !p.is_empty())
            .ok_or(BackupError::PasswordRequired)?;
        let ciphertext = fs::read(&backup_path)?;
        let plaintext = decrypt_with_password(pass, &ciphertext)?;
        let out_path = staging.path().join("decrypted.bak");
        fs::write(&out_path, &plaintext)?;
        out_path
    } else {
        backup_path.clone()
    };

    // Step 3: Invoke provider restore.
    let conn = ResolvedDbConnection::from_app(app, store).await?;
    sqlx::query("UPDATE backup_records SET status = 'restoring' WHERE id = ?")
        .bind(&record.id)
        .execute(store.pool())
        .await?;

    let restore_res = restore_database_payload(&conn, &plain_path).await;
    sqlx::query("UPDATE backup_records SET status = 'completed' WHERE id = ?")
        .bind(&record.id)
        .execute(store.pool())
        .await?;

    restore_res?;
    get_backup_record(store, &app.id, &record.id).await
}

/// Keeps the newest `retention_count` completed backups for `app_id` and removes older backup
/// files, `.sha256` sidecars, and database records.
pub async fn prune_backups(
    store: &StateStore,
    app_id: &str,
    retention_count: u32,
) -> Result<Vec<String>, BackupError> {
    let records = list_backup_records(store, app_id).await?;
    let completed: Vec<BackupRecord> = records
        .into_iter()
        .filter(|r| r.status == BackupStatus::Completed)
        .collect();

    let keep = retention_count as usize;
    if completed.len() <= keep {
        return Ok(Vec::new());
    }

    let mut pruned = Vec::new();
    for old in completed.into_iter().skip(keep) {
        if !old.file_path.is_empty() {
            let p = PathBuf::from(&old.file_path);
            let sc = sidecar_path(&p);
            let _ = fs::remove_file(&p);
            let _ = fs::remove_file(&sc);
        }
        sqlx::query("DELETE FROM backup_records WHERE id = ?")
            .bind(&old.id)
            .execute(store.pool())
            .await?;
        pruned.push(old.id);
    }

    Ok(pruned)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::sync::{Arc, Mutex};

    use chrono::{TimeZone, Utc};
    use serde_json::json;
    use sqlx::sqlite::SqliteConnectOptions;
    use sqlx::{Connection, SqliteConnection};

    use crate::config::{LauncherConfig, PortRange};
    use crate::contracts::environment::{DesiredState, Environment};
    use crate::db_tools::{QueryRequest, execute_query};

    use super::*;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, val: &str) -> Self {
            let prev = std::env::var_os(key);
            unsafe { std::env::set_var(key, val) };
            Self { key, prev }
        }

        fn remove(key: &'static str) -> Self {
            let prev = std::env::var_os(key);
            unsafe { std::env::remove_var(key) };
            Self { key, prev }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => unsafe { std::env::set_var(self.key, v) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }

    async fn setup_sqlite_db_app(
        data_dir: &Path,
        db_path: &Path,
        app_id: &str,
        app_name: &str,
    ) -> (StateStore, App) {
        let cfg = LauncherConfig {
            data_dir: data_dir.to_path_buf(),
            port_range: PortRange::parse("41000-41999").unwrap(),
            port_block_size: 16,
            admin_port_override: None,
        };
        let store = StateStore::open(&cfg).await.unwrap();
        if store.get_environment("prod").await.unwrap().is_none() {
            store
                .create_environment(&Environment {
                    schema_version: "1".to_owned(),
                    slug: "prod".to_owned(),
                    alias: None,
                    display_name: Some("Prod".to_owned()),
                    group: None,
                    domains: vec![],
                    default_app: None,
                    channel: "stable".to_owned(),
                    canonical_domain_only: false,
                    public_status_visible: true,
                    desired_state: DesiredState::Stopped,
                })
                .await
                .unwrap();
        }

        let app = App {
            id: app_id.to_owned(),
            environment: "prod".to_owned(),
            name: app_name.to_owned(),
            alias: None,
            display_name: Some(format!("DB {app_name}")),
            domains: vec![],
            kind: AppKind::Database,
            provider: Some("sqlite".to_owned()),
            settings: json!({
                "provider": "sqlite",
                "url": format!("sqlite://{}", db_path.display()),
                "readOnly": false,
            }),
            desired_state: DesiredState::Stopped,
            public_status_visible: false,
            canonical_domain_only: false,
            created_at: "2026-12-01T00:00:00Z".to_owned(),
            updated_at: "2026-12-01T00:00:00Z".to_owned(),
        };
        store.create_app(&app).await.unwrap();

        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", db_path.display()))
            .unwrap()
            .create_if_missing(true);
        let mut db = SqliteConnection::connect_with(&opts).await.unwrap();
        sqlx::query("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL)")
            .execute(&mut db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO notes (id, body) VALUES (1, 'initial-row')")
            .execute(&mut db)
            .await
            .unwrap();
        db.close().await.unwrap();

        (store, app)
    }

    async fn read_note_bodies(app: &App, store: &StateStore) -> Vec<String> {
        let conn = ResolvedDbConnection::from_app(app, store).await.unwrap();
        let res = execute_query(
            &conn,
            &QueryRequest {
                sql: "SELECT body FROM notes ORDER BY id ASC".to_owned(),
                allow_write: false,
                timeout_seconds: None,
                max_rows: None,
                query_id: None,
            },
        )
        .await
        .unwrap();
        res.rows
            .into_iter()
            .filter_map(|r| r.first().and_then(|v| v.as_str()).map(str::to_owned))
            .collect()
    }

    #[tokio::test]
    async fn plain_and_encrypted_backup_sidecar_tamper_and_restore_flow() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("notes.db");
        let (store, app) = setup_sqlite_db_app(tmp.path(), &db_path, "db-1", "notes-db").await;

        // Plain backup + sidecar creation
        let plain_rec = create_backup(&store, &app, &CreateBackupRequest::default(), None)
            .await
            .expect("plain backup");
        assert!(!plain_rec.encrypted);
        assert_eq!(plain_rec.status, BackupStatus::Completed);
        assert!(Path::new(&plain_rec.file_path).is_file());
        assert!(sidecar_path(Path::new(&plain_rec.file_path)).is_file());

        // Encrypted manual backup
        let enc_rec = create_backup(
            &store,
            &app,
            &CreateBackupRequest {
                encrypt: true,
                password: Some("operator-secret-1".to_owned()),
            },
            None,
        )
        .await
        .expect("encrypted backup");
        assert!(enc_rec.encrypted);
        assert!(Path::new(&enc_rec.file_path).is_file());
        assert!(sidecar_path(Path::new(&enc_rec.file_path)).is_file());

        // Mutate live database after backups
        let conn = ResolvedDbConnection::from_app(&app, &store).await.unwrap();
        execute_query(
            &conn,
            &QueryRequest {
                sql: "UPDATE notes SET body = 'mutated-after-backup' WHERE id = 1".to_owned(),
                allow_write: true,
                timeout_seconds: None,
                max_rows: None,
                query_id: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            read_note_bodies(&app, &store).await,
            vec!["mutated-after-backup"]
        );

        // Wrong password restore rejected
        let wrong_pw = restore_backup(
            &store,
            &app,
            &RestoreBackupRequest {
                backup_id: enc_rec.id.clone(),
                password: Some("wrong-password".to_owned()),
            },
        )
        .await
        .expect_err("wrong password must fail");
        assert!(matches!(wrong_pw, BackupError::Crypto(_)));

        // Sidecar tamper detection rejects BEFORE decrypting
        let sc = sidecar_path(Path::new(&enc_rec.file_path));
        let original_sc = fs::read_to_string(&sc).unwrap();
        fs::write(&sc, format!("{}  tampered\n", "f".repeat(64))).unwrap();
        let tamper_err = restore_backup(
            &store,
            &app,
            &RestoreBackupRequest {
                backup_id: enc_rec.id.clone(),
                password: Some("operator-secret-1".to_owned()),
            },
        )
        .await
        .expect_err("tampered sidecar must fail");
        assert!(matches!(tamper_err, BackupError::ChecksumMismatch { .. }));

        // Restore original sidecar -> valid password restore succeeds
        fs::write(&sc, original_sc).unwrap();
        restore_backup(
            &store,
            &app,
            &RestoreBackupRequest {
                backup_id: enc_rec.id.clone(),
                password: Some("operator-secret-1".to_owned()),
            },
        )
        .await
        .expect("restore with valid password");
        assert_eq!(read_note_bodies(&app, &store).await, vec!["initial-row"]);
    }

    #[tokio::test]
    async fn scheduled_unlock_and_password_rotation_preserve_old_backup_decryption() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("sched.db");
        let (store, app) = setup_sqlite_db_app(tmp.path(), &db_path, "db-sched", "sched-db").await;
        let store = Arc::new(store);

        // Policy with encrypt=true, before /backup/unlock -> fails clearly with KeyNotUnlocked
        upsert_backup_policy(
            &store,
            &app.id,
            &BackupPolicyUpdate {
                enabled: true,
                cron_expr: "* * * * *".to_owned(),
                retention_count: 5,
                encrypt: true,
            },
        )
        .await
        .unwrap();

        let err = create_scheduled_backup(&store, &app, None, None)
            .await
            .expect_err("locked scheduled backup must fail clearly");
        assert!(matches!(err, BackupError::KeyNotUnlocked));

        // Unlock with password v1 and run scheduled backup #1 via BackupScheduler
        let status = unlock_backup_key(&store, &app.id, "pw-version-1", None)
            .await
            .unwrap();
        assert!(status.unlocked);

        let scheduler = BackupScheduler::new(Arc::clone(&store));
        let tick1 = scheduler
            .tick(
                Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 5)
                    .single()
                    .unwrap(),
            )
            .await;
        assert_eq!(tick1.len(), 1);
        let rec1 = tick1[0].1.as_ref().expect("scheduled backup 1").clone();
        assert!(rec1.encrypted);

        // Mutate DB and rotate password to v2 via /backup/unlock
        let conn = ResolvedDbConnection::from_app(&app, &store).await.unwrap();
        execute_query(
            &conn,
            &QueryRequest {
                sql: "INSERT INTO notes (id, body) VALUES (2, 'second-row')".to_owned(),
                allow_write: true,
                timeout_seconds: None,
                max_rows: None,
                query_id: None,
            },
        )
        .await
        .unwrap();

        unlock_backup_key(&store, &app.id, "pw-version-2", None)
            .await
            .unwrap();

        let tick2 = scheduler
            .tick(
                Utc.with_ymd_and_hms(2026, 12, 1, 10, 1, 5)
                    .single()
                    .unwrap(),
            )
            .await;
        assert_eq!(tick2.len(), 1);
        let rec2 = tick2[0].1.as_ref().expect("scheduled backup 2").clone();
        assert!(rec2.encrypted);

        // New backup decrypts with v2, NOT v1
        assert!(
            restore_backup(
                &store,
                &app,
                &RestoreBackupRequest {
                    backup_id: rec2.id.clone(),
                    password: Some("pw-version-1".to_owned()),
                },
            )
            .await
            .is_err()
        );

        // Old backup STILL decrypts with v1 even after password was rotated to v2!
        restore_backup(
            &store,
            &app,
            &RestoreBackupRequest {
                backup_id: rec1.id.clone(),
                password: Some("pw-version-1".to_owned()),
            },
        )
        .await
        .expect("old backup must still decrypt with original password");
        assert_eq!(read_note_bodies(&app, &store).await, vec!["initial-row"]);

        // And new backup restores cleanly with v2!
        restore_backup(
            &store,
            &app,
            &RestoreBackupRequest {
                backup_id: rec2.id,
                password: Some("pw-version-2".to_owned()),
            },
        )
        .await
        .expect("new backup restores with rotated password");
        assert_eq!(
            read_note_bodies(&app, &store).await,
            vec!["initial-row", "second-row"]
        );
    }

    #[tokio::test]
    async fn retention_pruning_deletes_oldest_files_sidecars_and_records() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("ret.db");
        let (store, app) = setup_sqlite_db_app(tmp.path(), &db_path, "db-ret", "ret-db").await;

        upsert_backup_policy(
            &store,
            &app.id,
            &BackupPolicyUpdate {
                enabled: false,
                cron_expr: "0 2 * * *".to_owned(),
                retention_count: 2,
                encrypt: false,
            },
        )
        .await
        .unwrap();

        let mut ids = Vec::new();
        let mut paths = Vec::new();
        for _ in 0..4 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            let rec = create_backup(&store, &app, &CreateBackupRequest::default(), None)
                .await
                .unwrap();
            ids.push(rec.id);
            paths.push(PathBuf::from(rec.file_path));
        }

        let remaining = list_backup_records(&store, &app.id).await.unwrap();
        assert_eq!(remaining.len(), 2);
        assert_eq!(remaining[0].id, ids[3]);
        assert_eq!(remaining[1].id, ids[2]);

        // Oldest two files + .sha256 sidecars must be deleted from disk
        assert!(!paths[0].exists());
        assert!(!sidecar_path(&paths[0]).exists());
        assert!(!paths[1].exists());
        assert!(!sidecar_path(&paths[1]).exists());

        // Newest two remain intact
        assert!(paths[2].exists());
        assert!(sidecar_path(&paths[2]).exists());
        assert!(paths[3].exists());
        assert!(sidecar_path(&paths[3]).exists());
    }

    #[test]
    fn doctor_detects_backup_tools_with_neosco_env_overrides() {
        let _lock = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();

        let fake_pg_dump = tmp.path().join("fake-pg_dump");
        fs::write(&fake_pg_dump, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_pg_dump, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let _g1 = EnvGuard::set("NEOSCO_PG_DUMP", fake_pg_dump.to_str().unwrap());
        let _g2 = EnvGuard::set("NEOSCO_EXP", "/nonexistent/path/to/oracle-exp");
        let _g3 = EnvGuard::remove("NEOSCO_PG_RESTORE");

        let tools = detect_db_backup_tools();
        assert_eq!(tools.len(), 8);

        let pg_dump = tools.iter().find(|t| t.tool == "pg_dump").unwrap();
        assert!(pg_dump.available);
        assert!(pg_dump.overridden);
        assert_eq!(
            pg_dump.resolved_path.as_deref(),
            Some(fake_pg_dump.to_str().unwrap())
        );

        let exp = tools.iter().find(|t| t.tool == "exp").unwrap();
        assert!(!exp.available);
        assert!(exp.overridden);
    }

    #[test]
    fn disk_preflight_blocks_backup_when_threshold_exceeded() {
        let tmp = tempfile::tempdir().unwrap();
        let impossible = DiskPreflightConfig {
            min_free_bytes: u64::MAX,
            min_free_percent: 0.0,
        };
        let err = check_disk_space(tmp.path(), &impossible).expect_err("must block");
        assert!(matches!(err, DiskSpaceError::InsufficientBytes { .. }));
    }
}
