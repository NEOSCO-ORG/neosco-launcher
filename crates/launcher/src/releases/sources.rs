use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqlitePool};
use url::Url;

use crate::contracts::naming::validate_name;
use crate::crypto::{MasterKey, open_str, seal_str};
use crate::state::now_utc_rfc3339;

use super::ReleaseError;

const SOURCE_REPO_SETTING_PREFIX: &str = "releaseSourceRepo:";

/// Write-only public projection of a configured Artifact Keeper release source.
///
/// Never exposes plaintext or encrypted read tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseSourceSummary {
    pub name: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    pub has_token: bool,
    pub is_default: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// Input payload to create or update a named Artifact Keeper release source.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertReleaseSource {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub repository: Option<String>,
    /// Blank/whitespace or `None` preserves an existing token on update.
    #[serde(default)]
    pub read_token: Option<String>,
    #[serde(default)]
    pub clear_token: bool,
    #[serde(default)]
    pub is_default: bool,
}

impl std::fmt::Debug for UpsertReleaseSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpsertReleaseSource")
            .field("name", &self.name)
            .field("url", &self.url)
            .field("repository", &self.repository)
            .field(
                "read_token",
                &self
                    .read_token
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(|_| "[REDACTED]"),
            )
            .field("clear_token", &self.clear_token)
            .field("is_default", &self.is_default)
            .finish()
    }
}

/// Result of running a live connectivity & auth check against a configured release source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseSourceTestResult {
    pub name: String,
    pub reachable: bool,
    pub authenticated: bool,
    pub status_code: u16,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    pub message: String,
}

fn repo_setting_key(source_name: &str) -> String {
    format!("{SOURCE_REPO_SETTING_PREFIX}{source_name}")
}

fn validate_source_name(name: &str) -> Result<(), ReleaseError> {
    if name == "none" {
        return Err(ReleaseError::Validation(
            "release source name 'none' is reserved for unmanaged local applications".to_owned(),
        ));
    }
    validate_name(name).map_err(|e| ReleaseError::Validation(format!("name: {}", e.message)))?;
    Ok(())
}

fn normalize_source_url(raw: &str) -> Result<String, ReleaseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ReleaseError::Validation(
            "release source url must not be empty".to_owned(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| ReleaseError::Validation(format!("invalid release source url: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ReleaseError::Validation(
            "release source url must use http or https".to_owned(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(ReleaseError::Validation(
            "release source url must include a host".to_owned(),
        ));
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

fn normalize_repository(repo: Option<&str>) -> Result<Option<String>, ReleaseError> {
    let Some(raw) = repo.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.contains("..") || raw.contains('/') || raw.contains('\\') || raw.contains('\0') {
        return Err(ReleaseError::Validation(
            "repository must be a single valid identifier without path separators".to_owned(),
        ));
    }
    Ok(Some(raw.to_owned()))
}

/// Extracts `<repo>` if `url` ends with `/api/v1/repositories/<repo>`.
pub(crate) fn infer_repository_from_url(url: &str) -> Option<String> {
    let trimmed = url.trim_end_matches('/');
    let (_, tail) = trimmed.rsplit_once("/api/v1/repositories/")?;
    let repo = tail.trim();
    if !repo.is_empty() && !repo.contains('/') {
        Some(repo.to_owned())
    } else {
        None
    }
}

async fn load_repo_setting(
    pool: &SqlitePool,
    source_name: &str,
) -> Result<Option<String>, ReleaseError> {
    let key = repo_setting_key(source_name);
    let row = sqlx::query("SELECT value FROM settings WHERE key = ?")
        .bind(&key)
        .fetch_optional(pool)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let raw: String = row.try_get("value")?;
    let parsed: serde_json::Value = serde_json::from_str(&raw)?;
    Ok(parsed
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned))
}

fn decode_summary(
    row: &SqliteRow,
    stored_repo: Option<String>,
) -> Result<ReleaseSourceSummary, ReleaseError> {
    let url: String = row.try_get("url")?;
    let enc_token: Option<String> = row.try_get("encrypted_token")?;
    let is_default_raw: i64 = row.try_get("is_default")?;
    let repository = stored_repo.or_else(|| infer_repository_from_url(&url));

    Ok(ReleaseSourceSummary {
        name: row.try_get("name")?,
        url,
        repository,
        has_token: enc_token.as_deref().is_some_and(|s| !s.is_empty()),
        is_default: is_default_raw != 0,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

/// Creates or updates a release source, encrypting any non-blank `read_token` with AES-256-GCM
/// (`seal_str`) and managing `is_default` atomically inside a transaction.
pub async fn upsert_release_source(
    pool: &SqlitePool,
    master_key: &MasterKey,
    input: &UpsertReleaseSource,
) -> Result<ReleaseSourceSummary, ReleaseError> {
    validate_source_name(&input.name)?;
    let url = normalize_source_url(&input.url)?;
    let repo = normalize_repository(input.repository.as_deref())?;

    let mut tx = pool.begin().await?;

    let existing = sqlx::query(
        "SELECT encrypted_token, is_default, created_at FROM release_sources WHERE name = ?",
    )
    .bind(&input.name)
    .fetch_optional(&mut *tx)
    .await?;

    let (existing_token, existing_is_default, existing_created_at): (
        Option<String>,
        bool,
        Option<String>,
    ) = match existing {
        Some(row) => {
            let enc: Option<String> = row.try_get("encrypted_token")?;
            let is_def: i64 = row.try_get("is_default")?;
            let created: String = row.try_get("created_at")?;
            (enc, is_def != 0, Some(created))
        }
        None => (None, false, None),
    };

    let new_encrypted_token = if input.clear_token {
        None
    } else if let Some(tok) = input
        .read_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(seal_str(master_key, tok)?)
    } else {
        // Blank token on update preserves the stored encrypted token.
        existing_token
    };

    let has_any_default: bool =
        sqlx::query("SELECT 1 FROM release_sources WHERE is_default = 1 LIMIT 1")
            .fetch_optional(&mut *tx)
            .await?
            .is_some();

    let effective_default =
        input.is_default || existing_is_default || (!has_any_default && input.name == "default");

    if effective_default {
        sqlx::query("UPDATE release_sources SET is_default = 0 WHERE name != ?")
            .bind(&input.name)
            .execute(&mut *tx)
            .await?;
    }

    let now = now_utc_rfc3339();
    let created_at = existing_created_at.unwrap_or_else(|| now.clone());

    sqlx::query(
        "INSERT INTO release_sources (name, url, encrypted_token, is_default, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?) \
         ON CONFLICT(name) DO UPDATE SET \
           url = excluded.url, \
           encrypted_token = excluded.encrypted_token, \
           is_default = excluded.is_default, \
           updated_at = excluded.updated_at",
    )
    .bind(&input.name)
    .bind(&url)
    .bind(&new_encrypted_token)
    .bind(i64::from(effective_default))
    .bind(&created_at)
    .bind(&now)
    .execute(&mut *tx)
    .await?;

    let setting_key = repo_setting_key(&input.name);
    if let Some(ref repo_name) = repo {
        let val_json = serde_json::to_string(repo_name)?;
        sqlx::query(
            "INSERT INTO settings (key, value, source, updated_at) \
             VALUES (?, ?, 'env_seed', ?) \
             ON CONFLICT(key) DO UPDATE SET \
               value = excluded.value, \
               updated_at = excluded.updated_at",
        )
        .bind(&setting_key)
        .bind(&val_json)
        .bind(&now)
        .execute(&mut *tx)
        .await?;
    } else if input.repository.is_some() {
        // Explicit empty/blank repository clears any previously stored repository metadata.
        sqlx::query("DELETE FROM settings WHERE key = ?")
            .bind(&setting_key)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;

    get_release_source(pool, &input.name)
        .await?
        .ok_or_else(|| ReleaseError::NotFound(format!("release source '{}'", input.name)))
}

/// Atomically marks an existing release source as the launcher default (`is_default = 1`).
pub async fn set_default_release_source(
    pool: &SqlitePool,
    name: &str,
) -> Result<ReleaseSourceSummary, ReleaseError> {
    let mut tx = pool.begin().await?;
    let exists = sqlx::query("SELECT 1 FROM release_sources WHERE name = ?")
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?
        .is_some();
    if !exists {
        return Err(ReleaseError::NotFound(format!(
            "release source '{name}' not found"
        )));
    }

    let now = now_utc_rfc3339();
    sqlx::query("UPDATE release_sources SET is_default = 0, updated_at = ? WHERE name != ?")
        .bind(&now)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE release_sources SET is_default = 1, updated_at = ? WHERE name = ?")
        .bind(&now)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    get_release_source(pool, name)
        .await?
        .ok_or_else(|| ReleaseError::NotFound(format!("release source '{name}'")))
}

/// Returns write-only summary metadata for a named release source.
pub async fn get_release_source(
    pool: &SqlitePool,
    name: &str,
) -> Result<Option<ReleaseSourceSummary>, ReleaseError> {
    let row = sqlx::query(
        "SELECT name, url, encrypted_token, is_default, created_at, updated_at \
         FROM release_sources WHERE name = ?",
    )
    .bind(name)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };
    let repo = load_repo_setting(pool, name).await?;
    Ok(Some(decode_summary(&row, repo)?))
}

/// Returns the default release source (`is_default = 1`, or `"default"` if present).
pub async fn get_default_release_source(
    pool: &SqlitePool,
) -> Result<Option<ReleaseSourceSummary>, ReleaseError> {
    let row = sqlx::query(
        "SELECT name, url, encrypted_token, is_default, created_at, updated_at \
         FROM release_sources \
         ORDER BY is_default DESC, CASE WHEN name = 'default' THEN 0 ELSE 1 END, name ASC \
         LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };
    let is_default: i64 = row.try_get("is_default")?;
    let name: String = row.try_get("name")?;
    if is_default == 0 && name != "default" {
        return Ok(None);
    }
    let repo = load_repo_setting(pool, &name).await?;
    Ok(Some(decode_summary(&row, repo)?))
}

/// Resolves the release source configured for an app (`None` / `"default"` -> default source;
/// `"none"` -> `Ok(None)`).
pub async fn resolve_release_source_for_app(
    pool: &SqlitePool,
    configured_source: Option<&str>,
) -> Result<Option<ReleaseSourceSummary>, ReleaseError> {
    let source_name = configured_source
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");

    if source_name == "none" {
        return Ok(None);
    }

    if source_name == "default" {
        if let Some(explicit) = get_release_source(pool, "default").await? {
            return Ok(Some(explicit));
        }
        return get_default_release_source(pool)
            .await?
            .map(Some)
            .ok_or_else(|| {
                ReleaseError::NotFound("no default release source is configured".to_owned())
            });
    }

    get_release_source(pool, source_name)
        .await?
        .map(Some)
        .ok_or_else(|| ReleaseError::NotFound(format!("release source '{source_name}' not found")))
}

/// Lists all release sources with write-only metadata (`has_token` only, never token values).
pub async fn list_release_sources(
    pool: &SqlitePool,
) -> Result<Vec<ReleaseSourceSummary>, ReleaseError> {
    let rows = sqlx::query(
        "SELECT name, url, encrypted_token, is_default, created_at, updated_at \
         FROM release_sources ORDER BY is_default DESC, name ASC",
    )
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let name: String = row.try_get("name")?;
        let repo = load_repo_setting(pool, &name).await?;
        out.push(decode_summary(&row, repo)?);
    }
    Ok(out)
}

/// Deletes a release source, returning `ReleaseError::Conflict` (`409`) if any process or static
/// app currently references it.
pub async fn delete_release_source(pool: &SqlitePool, name: &str) -> Result<bool, ReleaseError> {
    let mut tx = pool.begin().await?;

    let source_row = sqlx::query("SELECT is_default FROM release_sources WHERE name = ?")
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(source_row) = source_row else {
        return Ok(false);
    };
    let is_default = source_row.try_get::<i64, _>("is_default")? != 0;

    let app_rows = sqlx::query(
        "SELECT environment, name, settings_json FROM apps WHERE kind IN ('process', 'static')",
    )
    .fetch_all(&mut *tx)
    .await?;

    for row in app_rows {
        let env_slug: String = row.try_get("environment")?;
        let app_name: String = row.try_get("name")?;
        let settings_raw: String = row.try_get("settings_json")?;
        let settings: serde_json::Value = serde_json::from_str(&settings_raw)?;
        let app_source = settings
            .get("releaseSource")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default");

        if app_source == "none" {
            continue;
        }
        if app_source == name || (is_default && app_source == "default") {
            return Err(ReleaseError::Conflict(format!(
                "release source '{name}' is still referenced by app '{env_slug}/{app_name}'"
            )));
        }
    }

    let res = sqlx::query("DELETE FROM release_sources WHERE name = ?")
        .bind(name)
        .execute(&mut *tx)
        .await?;

    sqlx::query("DELETE FROM settings WHERE key = ?")
        .bind(repo_setting_key(name))
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    Ok(res.rows_affected() > 0)
}

/// Internal-only decryption of the read token for Artifact Keeper HTTP requests.
///
/// Never expose the returned string in API responses, logs, or audit details.
pub(crate) async fn resolve_source_token(
    pool: &SqlitePool,
    master_key: &MasterKey,
    name: &str,
) -> Result<Option<String>, ReleaseError> {
    let row = sqlx::query("SELECT encrypted_token FROM release_sources WHERE name = ?")
        .bind(name)
        .fetch_optional(pool)
        .await?;
    let Some(row) = row else {
        return Err(ReleaseError::NotFound(format!(
            "release source '{name}' not found"
        )));
    };
    let enc: Option<String> = row.try_get("encrypted_token")?;
    let Some(enc_str) = enc.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let plaintext = open_str(master_key, &enc_str)?;
    Ok(Some(plaintext))
}

/// Tests connectivity and token authentication against a configured Artifact Keeper source.
pub async fn test_release_source(
    pool: &SqlitePool,
    master_key: &MasterKey,
    name: &str,
    channel: Option<&str>,
    repository_override: Option<&str>,
) -> Result<ReleaseSourceTestResult, ReleaseError> {
    let source = get_release_source(pool, name)
        .await?
        .ok_or_else(|| ReleaseError::NotFound(format!("release source '{name}' not found")))?;
    let token = resolve_source_token(pool, master_key, name).await?;

    let effective_repo = normalize_repository(repository_override)?.or(source.repository.clone());
    let effective_channel = channel
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("stable");

    let target_url = if let Some(repo) = effective_repo.as_deref() {
        super::client::build_index_url(&source.url, Some(repo), effective_channel)?
    } else if infer_repository_from_url(&source.url).is_some() {
        super::client::build_index_url(&source.url, None, effective_channel)?
    } else {
        source.url.clone()
    };

    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()?;

    let started = Instant::now();
    let mut req = client.get(&target_url);
    if let Some(ref tok) = token {
        req = req.bearer_auth(tok);
    }

    match req.send().await {
        Ok(resp) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            let status = resp.status();
            let status_code = status.as_u16();
            let body = resp.bytes().await.unwrap_or_default();

            if status.is_success() {
                let parsed_seq =
                    serde_json::from_slice::<crate::contracts::release_index::ReleaseIndex>(&body)
                        .ok()
                        .map(|idx| idx.sequence);
                return Ok(ReleaseSourceTestResult {
                    name: source.name,
                    reachable: true,
                    authenticated: true,
                    status_code,
                    latency_ms,
                    sequence: parsed_seq,
                    message: if effective_repo.is_some() {
                        format!(
                            "Connected to Artifact Keeper ({effective_channel} index reachable)"
                        )
                    } else {
                        "Artifact Keeper endpoint reachable".to_owned()
                    },
                });
            }

            if let Some(integrity_msg) =
                super::client::parse_stored_object_integrity(status_code, &body)
            {
                return Ok(ReleaseSourceTestResult {
                    name: source.name,
                    reachable: true,
                    authenticated: true,
                    status_code,
                    latency_ms,
                    sequence: None,
                    message: format!("STORED_OBJECT_INTEGRITY: {integrity_msg}"),
                });
            }

            let authenticated = !matches!(status_code, 401 | 403);
            let message = if !authenticated {
                "Artifact Keeper reachable, but authentication failed (HTTP 401/403)".to_owned()
            } else {
                format!("Artifact Keeper responded with HTTP {status_code}")
            };

            Ok(ReleaseSourceTestResult {
                name: source.name,
                reachable: true,
                authenticated,
                status_code,
                latency_ms,
                sequence: None,
                message,
            })
        }
        Err(err) => Ok(ReleaseSourceTestResult {
            name: source.name,
            reachable: false,
            authenticated: false,
            status_code: 0,
            latency_ms: started.elapsed().as_millis() as u64,
            sequence: None,
            message: format!("connection failed: {err}"),
        }),
    }
}
