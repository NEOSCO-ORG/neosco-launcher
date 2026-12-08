use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sqlx::{Row, SqlitePool};

use crate::crypto::{
    MasterKey, create_recovery_bundle, env_master_key_is_set, load_or_create_master_key,
    open_recovery_bundle, open_str, seal_str, write_master_key_file,
};

use super::db::{open_sqlite_pool, validate_state_db_file};
use super::error::StateError;
use super::models::{RuntimeInfo, now_utc_rfc3339};

pub const STATE_DB_FILE_NAME: &str = "state.db";
pub const RUNTIME_JSON_FILE_NAME: &str = "runtime.json";

pub fn state_db_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STATE_DB_FILE_NAME)
}

pub fn runtime_json_path(data_dir: &Path) -> PathBuf {
    data_dir.join(RUNTIME_JSON_FILE_NAME)
}

/// Atomically writes `<data_dir>/runtime.json`.
pub fn write_runtime_json(data_dir: &Path, info: &RuntimeInfo) -> Result<(), StateError> {
    fs::create_dir_all(data_dir)?;
    let target = runtime_json_path(data_dir);
    let tmp = data_dir.join(format!(".runtime.json.tmp.{}", std::process::id()));
    let payload = serde_json::to_vec_pretty(info)?;
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&payload)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &target)?;
    Ok(())
}

/// Reads `<data_dir>/runtime.json` if it exists.
pub fn read_runtime_json(data_dir: &Path) -> Result<Option<RuntimeInfo>, StateError> {
    let path = runtime_json_path(data_dir);
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read(&path)?;
    let info: RuntimeInfo = serde_json::from_slice(&raw)?;
    Ok(Some(info))
}

/// Removes `<data_dir>/runtime.json` on clean shutdown (best-effort).
pub fn remove_runtime_json(data_dir: &Path) {
    let _ = fs::remove_file(runtime_json_path(data_dir));
}

/// Returns `true` if `pid` appears to correspond to a running OS process.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }

    #[cfg(target_os = "linux")]
    {
        let stat_path = PathBuf::from(format!("/proc/{pid}/stat"));
        let Ok(stat) = fs::read_to_string(stat_path) else {
            return false;
        };
        if let Some(rparen) = stat.rfind(')') {
            let state = stat[rparen + 1..].trim_start().chars().next();
            return !matches!(state, Some('Z' | 'X'));
        }
        true
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    #[cfg(windows)]
    {
        let filter = format!("PID eq {pid}");
        std::process::Command::new("tasklist")
            .args(["/FI", &filter, "/NH"])
            .output()
            .is_ok_and(|out| {
                out.status.success()
                    && String::from_utf8_lossy(&out.stdout).contains(&pid.to_string())
            })
    }
}

/// Refuses restore operations when `<data_dir>/runtime.json` points to a live engine process.
pub fn ensure_engine_not_running(data_dir: &Path) -> Result<(), StateError> {
    if let Some(info) = read_runtime_json(data_dir)?
        && is_pid_alive(info.pid)
    {
        return Err(StateError::EngineRunning { pid: info.pid });
    }
    Ok(())
}

/// Exports a consistent snapshot of `state.db` to `dest_path` using SQLite `VACUUM INTO`.
pub(crate) async fn export_raw_state_db(
    pool: &SqlitePool,
    dest_path: &Path,
) -> Result<(), StateError> {
    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".state-backup-{}-{}.db",
        std::process::id(),
        now_utc_rfc3339().replace([':', '.'], "-")
    );
    let tmp_path = parent.join(tmp_name);
    if tmp_path.exists() {
        let _ = fs::remove_file(&tmp_path);
    }

    let tmp_str = tmp_path.to_str().ok_or_else(|| {
        StateError::InvalidArgument("backup destination path must be valid UTF-8".to_owned())
    })?;

    let vacuum_res = sqlx::query("VACUUM INTO ?")
        .bind(tmp_str)
        .execute(pool)
        .await;
    if let Err(err) = vacuum_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    if let Err(err) = fs::rename(&tmp_path, dest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    Ok(())
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct ScopedTempDir {
    path: PathBuf,
}

impl ScopedTempDir {
    fn new(prefix: &str) -> Result<Self, StateError> {
        let base = std::env::temp_dir();
        for _ in 0..16 {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("{prefix}-{}-{seq}", std::process::id()));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(StateError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "unable to allocate unique temporary directory",
        )))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Creates a passphrase-encrypted full recovery bundle containing a consistent `state.db` snapshot
/// and the active master key.
pub(crate) async fn export_recovery_bundle(
    pool: &SqlitePool,
    master_key: &MasterKey,
    passphrase: &str,
) -> Result<Vec<u8>, StateError> {
    if passphrase.is_empty() {
        return Err(StateError::InvalidArgument(
            "recovery bundle passphrase must not be empty".to_owned(),
        ));
    }

    let tmp_dir = ScopedTempDir::new("neosco-bundle-export")?;
    let snapshot_path = tmp_dir.path().join("state.db");
    export_raw_state_db(pool, &snapshot_path).await?;
    let db_bytes = tokio::fs::read(&snapshot_path).await?;
    let bundle = create_recovery_bundle(passphrase, &db_bytes, master_key)?;
    Ok(bundle)
}

/// Restores `state.db` and `master.key` from a passphrase-encrypted full recovery bundle.
///
/// Refuses if `<data_dir>/runtime.json` indicates a live engine PID, validates the decrypted SQLite
/// database before replacing files, removes stale WAL/SHM sidecars, and writes `master.key` with
/// restrictive permissions.
pub async fn restore_recovery_bundle(
    data_dir: &Path,
    bundle_path: &Path,
    passphrase: &str,
) -> Result<(), StateError> {
    ensure_engine_not_running(data_dir)?;

    let bundle_bytes = tokio::fs::read(bundle_path).await?;
    let contents = open_recovery_bundle(passphrase, &bundle_bytes)?;

    // Validate restored state.db in a temporary file before touching the target data_dir.
    let validate_dir = ScopedTempDir::new("neosco-bundle-validate")?;
    let staged_validate_db = validate_dir.path().join("state.db");
    tokio::fs::write(&staged_validate_db, &contents.state_db).await?;
    validate_state_db_file(&staged_validate_db).await?;

    fs::create_dir_all(data_dir)?;
    let target_db = state_db_path(data_dir);
    let tmp_db = data_dir.join(format!(".state.db.restore.{}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp_db)?;
        f.write_all(&contents.state_db)?;
        f.sync_all()?;
    }

    for suffix in ["-wal", "-shm"] {
        let sidecar = data_dir.join(format!("{STATE_DB_FILE_NAME}{suffix}"));
        if sidecar.exists() {
            fs::remove_file(&sidecar)?;
        }
    }

    fs::rename(&tmp_db, &target_db)?;
    write_master_key_file(data_dir, &contents.master_key)?;
    Ok(())
}

fn reencrypt_str(
    old_key: &MasterKey,
    new_key: &MasterKey,
    ciphertext: &str,
) -> Result<String, StateError> {
    let plaintext = open_str(old_key, ciphertext)?;
    Ok(seal_str(new_key, &plaintext)?)
}

/// Rotates the file-backed master encryption key and atomically re-encrypts all encrypted rows in
/// `state.db` within a single SQLite transaction.
///
/// Refuses if `NEOSCO_LAUNCHER_MASTER_KEY` is currently set so the database remains decryptable on
/// restart.
pub async fn rotate_master_key(data_dir: &Path) -> Result<(), StateError> {
    if env_master_key_is_set() {
        return Err(StateError::MasterKeyEnvOverride);
    }

    fs::create_dir_all(data_dir)?;
    let old_key = load_or_create_master_key(data_dir)?;
    let new_key = MasterKey::generate();
    let db_path = state_db_path(data_dir);
    let pool = open_sqlite_pool(&db_path, true).await?;

    let result: Result<(), StateError> = async {
        let mut tx = pool.begin().await?;
        let now = now_utc_rfc3339();

        // 1. secrets.encrypted_value
        let secret_rows = sqlx::query("SELECT environment, name, encrypted_value FROM secrets")
            .fetch_all(&mut *tx)
            .await?;
        for row in secret_rows {
            let environment: String = row.try_get("environment")?;
            let name: String = row.try_get("name")?;
            let encrypted_value: String = row.try_get("encrypted_value")?;
            let re_encrypted = reencrypt_str(&old_key, &new_key, &encrypted_value)?;

            sqlx::query(
                "UPDATE secrets SET encrypted_value = ?, updated_at = ? \
                 WHERE environment = ? AND name = ?",
            )
            .bind(&re_encrypted)
            .bind(&now)
            .bind(&environment)
            .bind(&name)
            .execute(&mut *tx)
            .await?;
        }

        // 2. alert_webhooks.encrypted_url & alert_webhooks.encrypted_secret
        let webhook_rows =
            sqlx::query("SELECT name, encrypted_url, encrypted_secret FROM alert_webhooks")
                .fetch_all(&mut *tx)
                .await?;
        for row in webhook_rows {
            let name: String = row.try_get("name")?;
            let encrypted_url: String = row.try_get("encrypted_url")?;
            let encrypted_secret: Option<String> = row.try_get("encrypted_secret")?;

            let new_url = reencrypt_str(&old_key, &new_key, &encrypted_url)?;
            let new_secret = match encrypted_secret {
                Some(ref s) if !s.is_empty() => Some(reencrypt_str(&old_key, &new_key, s)?),
                other => other,
            };

            sqlx::query(
                "UPDATE alert_webhooks SET encrypted_url = ?, encrypted_secret = ?, updated_at = ? \
                 WHERE name = ?",
            )
            .bind(&new_url)
            .bind(&new_secret)
            .bind(&now)
            .bind(&name)
            .execute(&mut *tx)
            .await?;
        }

        // 3. admin_auth.totp_secret_encrypted
        let auth_rows = sqlx::query(
            "SELECT id, totp_secret_encrypted FROM admin_auth WHERE totp_secret_encrypted IS NOT NULL",
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in auth_rows {
            let id: i64 = row.try_get("id")?;
            let encrypted_totp: String = row.try_get("totp_secret_encrypted")?;
            if encrypted_totp.is_empty() {
                continue;
            }
            let re_encrypted = reencrypt_str(&old_key, &new_key, &encrypted_totp)?;
            sqlx::query("UPDATE admin_auth SET totp_secret_encrypted = ?, updated_at = ? WHERE id = ?")
                .bind(&re_encrypted)
                .bind(&now)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }

        // 3b. admin_auth.totp_pending_secret_encrypted (unconfirmed enrollment)
        let pending_rows = sqlx::query(
            "SELECT id, totp_pending_secret_encrypted FROM admin_auth \
             WHERE totp_pending_secret_encrypted IS NOT NULL",
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in pending_rows {
            let id: i64 = row.try_get("id")?;
            let encrypted_pending: String = row.try_get("totp_pending_secret_encrypted")?;
            if encrypted_pending.is_empty() {
                continue;
            }
            let re_encrypted = reencrypt_str(&old_key, &new_key, &encrypted_pending)?;
            sqlx::query(
                "UPDATE admin_auth SET totp_pending_secret_encrypted = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&re_encrypted)
            .bind(&now)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        }

        // 4. release_sources.encrypted_token
        let source_rows = sqlx::query(
            "SELECT name, encrypted_token FROM release_sources WHERE encrypted_token IS NOT NULL",
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in source_rows {
            let name: String = row.try_get("name")?;
            let encrypted_token: String = row.try_get("encrypted_token")?;
            if encrypted_token.is_empty() {
                continue;
            }
            let re_encrypted = reencrypt_str(&old_key, &new_key, &encrypted_token)?;
            sqlx::query(
                "UPDATE release_sources SET encrypted_token = ?, updated_at = ? WHERE name = ?",
            )
            .bind(&re_encrypted)
            .bind(&now)
            .bind(&name)
            .execute(&mut *tx)
            .await?;
        }

        // 5. backup_keys.encrypted_key
        let backup_key_rows = sqlx::query("SELECT app_id, encrypted_key FROM backup_keys")
            .fetch_all(&mut *tx)
            .await?;
        for row in backup_key_rows {
            let app_id: String = row.try_get("app_id")?;
            let encrypted_key: String = row.try_get("encrypted_key")?;
            let re_encrypted = reencrypt_str(&old_key, &new_key, &encrypted_key)?;
            sqlx::query("UPDATE backup_keys SET encrypted_key = ?, updated_at = ? WHERE app_id = ?")
                .bind(&re_encrypted)
                .bind(&now)
                .bind(&app_id)
                .execute(&mut *tx)
                .await?;
        }

        // 6. fleet_nodes.encrypted_relay_token
        let fleet_rows = sqlx::query("SELECT id, encrypted_relay_token FROM fleet_nodes")
            .fetch_all(&mut *tx)
            .await?;
        for row in fleet_rows {
            let id: String = row.try_get("id")?;
            let encrypted_relay_token: String = row.try_get("encrypted_relay_token")?;
            let re_encrypted = reencrypt_str(&old_key, &new_key, &encrypted_relay_token)?;
            sqlx::query(
                "UPDATE fleet_nodes SET encrypted_relay_token = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&re_encrypted)
            .bind(&now)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        }

        // 7. Encrypted JSON string values in settings (OTEL exporter headers, CrowdSec LAPI key)
        let encrypted_setting_rows = sqlx::query(
            "SELECT key, value FROM settings \
             WHERE key IN ('otelExporterHeadersEncrypted', 'secopsCrowdsecApiKeyEncrypted')",
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in encrypted_setting_rows {
            let key: String = row.try_get("key")?;
            let raw_val: String = row.try_get("value")?;
            let json_val: serde_json::Value = serde_json::from_str(&raw_val)?;
            if let Some(sealed) = json_val.as_str().filter(|s| !s.is_empty()) {
                let re_encrypted = reencrypt_str(&old_key, &new_key, sealed)?;
                let new_json = serde_json::to_string(&re_encrypted)?;
                sqlx::query("UPDATE settings SET value = ?, updated_at = ? WHERE key = ?")
                    .bind(&new_json)
                    .bind(&now)
                    .bind(&key)
                    .execute(&mut *tx)
                    .await?;
            }
        }

        tx.commit().await?;
        write_master_key_file(data_dir, &new_key)?;
        Ok(())
    }
    .await;

    pool.close().await;
    result
}
