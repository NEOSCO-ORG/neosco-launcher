use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use tokio::io::AsyncWriteExt;
use tracing::{Instrument, info_span};
use uuid::Uuid;

use crate::contracts::release_index::{
    ArtifactEntry, IndexCursor, ReleaseIndex, check_sequence_guard, index_content_sha256,
    select_artifact,
};
use crate::state::now_utc_rfc3339;

use super::ReleaseError;
use super::sources::infer_repository_from_url;

const SEQUENCE_HASH_SETTING_PREFIX: &str = "releaseSequenceHash:";

/// Release index payload fetched from Artifact Keeper together with its raw SHA-256 content hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedReleaseIndex {
    pub index: ReleaseIndex,
    pub content_sha256: String,
    pub raw_bytes_len: usize,
}

/// Metadata returned after streaming an artifact download and verifying its SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedArtifact {
    pub path: PathBuf,
    pub sha256: String,
    pub bytes_written: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSequenceHash {
    sequence: u64,
    sha256: String,
}

/// HTTP client for Artifact Keeper v1.12.4+ release indexes and artifact downloads.
#[derive(Clone, Debug)]
pub struct ArtifactKeeperClient {
    http: Client,
}

impl Default for ArtifactKeeperClient {
    fn default() -> Self {
        Self::new().expect("failed to construct default ArtifactKeeperClient")
    }
}

impl ArtifactKeeperClient {
    /// Builds a new client with `.no_proxy()` so loopback tests and local registries are never
    /// routed through `HTTP_PROXY`.
    pub fn new() -> Result<Self, ReleaseError> {
        let http = Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(300))
            .build()?;
        Ok(Self { http })
    }

    pub fn with_http_client(http: Client) -> Self {
        Self { http }
    }

    /// Fetches and validates `<channel>/index.json` from Artifact Keeper.
    pub async fn fetch_release_index(
        &self,
        source_url: &str,
        repository: Option<&str>,
        token: Option<&str>,
        channel: &str,
    ) -> Result<FetchedReleaseIndex, ReleaseError> {
        let url = build_index_url(source_url, repository, channel)?;
        let span = info_span!("releases.fetch_release_index", channel = %channel);

        async move {
            let mut req = self.http.get(&url);
            if let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) {
                req = req.bearer_auth(tok);
            }

            let resp = req.send().await?;
            let status = resp.status();
            let status_code = status.as_u16();
            let raw_bytes = resp.bytes().await?;

            if !status.is_success() {
                if let Some(integrity_msg) = parse_stored_object_integrity(status_code, &raw_bytes)
                {
                    return Err(ReleaseError::StoredObjectIntegrity {
                        status: status_code,
                        message: integrity_msg,
                    });
                }
                return Err(ReleaseError::UpstreamHttp {
                    status: status_code,
                    message: sanitize_error_snippet(&raw_bytes),
                });
            }

            let index: ReleaseIndex = serde_json::from_slice(&raw_bytes)?;
            index.validate()?;
            let content_sha256 = index_content_sha256(&raw_bytes);

            Ok(FetchedReleaseIndex {
                index,
                content_sha256,
                raw_bytes_len: raw_bytes.len(),
            })
        }
        .instrument(span)
        .await
    }

    /// Streams an artifact from Artifact Keeper to disk while computing and verifying SHA-256.
    pub async fn download_and_verify_artifact(
        &self,
        source_url: &str,
        repository: Option<&str>,
        token: Option<&str>,
        entry: &ArtifactEntry,
        dest_path: &Path,
    ) -> Result<DownloadedArtifact, ReleaseError> {
        entry.validate()?;
        let url = build_artifact_download_url(source_url, repository, &entry.path)?;
        let span = info_span!(
            "releases.download_artifact",
            component = %entry.component,
            version = %entry.version
        );

        async move {
            if let Some(parent) = dest_path.parent()
                && !parent.as_os_str().is_empty()
            {
                tokio::fs::create_dir_all(parent).await?;
            }

            let mut req = self.http.get(&url);
            if let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) {
                req = req.bearer_auth(tok);
            }

            let resp = req.send().await?;
            let status = resp.status();
            let status_code = status.as_u16();

            if !status.is_success() {
                let err_bytes = resp.bytes().await.unwrap_or_default();
                if let Some(integrity_msg) = parse_stored_object_integrity(status_code, &err_bytes)
                {
                    return Err(ReleaseError::StoredObjectIntegrity {
                        status: status_code,
                        message: integrity_msg,
                    });
                }
                return Err(ReleaseError::UpstreamHttp {
                    status: status_code,
                    message: sanitize_error_snippet(&err_bytes),
                });
            }

            let parent = dest_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let tmp_path = parent.join(format!(".download-{}.tmp", Uuid::new_v4()));

            let mut file = tokio::fs::File::create(&tmp_path).await?;
            let mut hasher = Sha256::new();
            let mut bytes_written = 0u64;
            let mut stream = resp.bytes_stream();

            let stream_res: Result<(), ReleaseError> = async {
                while let Some(chunk_res) = stream.next().await {
                    let chunk = chunk_res?;
                    hasher.update(&chunk);
                    file.write_all(&chunk).await?;
                    bytes_written = bytes_written.saturating_add(chunk.len() as u64);
                }
                file.flush().await?;
                file.sync_all().await?;
                Ok(())
            }
            .await;

            if let Err(err) = stream_res {
                drop(file);
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Err(err);
            }
            drop(file);

            let actual_sha256 = hex::encode(hasher.finalize());
            if !actual_sha256.eq_ignore_ascii_case(&entry.sha256) {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Err(ReleaseError::Sha256Mismatch {
                    expected: entry.sha256.to_ascii_lowercase(),
                    actual: actual_sha256,
                });
            }

            if let Err(err) = tokio::fs::rename(&tmp_path, dest_path).await {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Err(err.into());
            }

            Ok(DownloadedArtifact {
                path: dest_path.to_path_buf(),
                sha256: actual_sha256,
                bytes_written,
            })
        }
        .instrument(span)
        .await
    }
}

/// Builds the Artifact Keeper v1.12.4+ index URL:
/// `GET /api/v1/repositories/{repository}/download/{channel}/index.json`.
pub(crate) fn build_index_url(
    source_url: &str,
    repository: Option<&str>,
    channel: &str,
) -> Result<String, ReleaseError> {
    let channel = channel.trim();
    if channel.is_empty() || channel.contains('/') || channel.contains("..") {
        return Err(ReleaseError::Validation(format!(
            "invalid release channel '{channel}'"
        )));
    }
    let repo_base = resolve_repository_base_url(source_url, repository)?;
    Ok(format!("{repo_base}/download/{channel}/index.json"))
}

/// Builds the Artifact Keeper v1.12.4+ artifact download URL:
/// `GET /api/v1/repositories/{repository}/download/{artifact-path}`.
pub(crate) fn build_artifact_download_url(
    source_url: &str,
    repository: Option<&str>,
    artifact_path: &str,
) -> Result<String, ReleaseError> {
    let clean_path = artifact_path.trim().trim_start_matches('/');
    if clean_path.is_empty() || clean_path.contains("..") || clean_path.contains('\\') {
        return Err(ReleaseError::Validation(format!(
            "invalid artifact path '{artifact_path}'"
        )));
    }
    let repo_base = resolve_repository_base_url(source_url, repository)?;
    Ok(format!("{repo_base}/download/{clean_path}"))
}

fn resolve_repository_base_url(
    source_url: &str,
    repository: Option<&str>,
) -> Result<String, ReleaseError> {
    let trimmed = source_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(ReleaseError::Validation(
            "release source url must not be empty".to_owned(),
        ));
    }

    if let Some(repo) = repository.map(str::trim).filter(|s| !s.is_empty()) {
        if repo.contains('/') || repo.contains('\\') || repo.contains("..") {
            return Err(ReleaseError::Validation(format!(
                "invalid repository name '{repo}'"
            )));
        }
        if let Some(existing_repo) = infer_repository_from_url(trimmed) {
            if existing_repo == repo {
                return Ok(trimmed.to_owned());
            }
            let prefix = trimmed
                .rsplit_once("/api/v1/repositories/")
                .map(|(p, _)| p)
                .unwrap_or(trimmed);
            return Ok(format!("{prefix}/api/v1/repositories/{repo}"));
        }
        return Ok(format!("{trimmed}/api/v1/repositories/{repo}"));
    }

    if infer_repository_from_url(trimmed).is_some() {
        return Ok(trimmed.to_owned());
    }

    Err(ReleaseError::Validation(
        "release source repository must be configured or included in the source URL".to_owned(),
    ))
}

/// Detects Artifact Keeper `502 STORED_OBJECT_INTEGRITY` responses from HTTP status and payload.
pub(crate) fn parse_stored_object_integrity(status_code: u16, body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let contains_code = text.contains("STORED_OBJECT_INTEGRITY");
    if status_code == 502 && contains_code {
        if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
            let msg = json
                .get("message")
                .or_else(|| json.get("error"))
                .or_else(|| json.get("detail"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Artifact Keeper reported STORED_OBJECT_INTEGRITY");
            return Some(msg.to_owned());
        }
        return Some(sanitize_error_snippet(body));
    }
    if contains_code {
        return Some(sanitize_error_snippet(body));
    }
    None
}

fn sanitize_error_snippet(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return "empty error response".to_owned();
    }
    let truncated: String = trimmed.chars().take(256).collect();
    truncated
}

/// Selects the matching artifact entry from `index` for the current host OS and CPU architecture,
/// preferring `artifact_component` over `app_name`, exact `(os, arch)` over `any`, and either
/// `pinned_version` or the highest SemVer (pre-releases allowed only on `"preview"`).
pub fn select_release_entry<'a>(
    index: &'a ReleaseIndex,
    app_name: &str,
    artifact_component: Option<&str>,
    pinned_version: Option<&str>,
    effective_channel: &str,
) -> Result<&'a ArtifactEntry, ReleaseError> {
    select_release_entry_for_platform(
        index,
        app_name,
        artifact_component,
        std::env::consts::OS,
        std::env::consts::ARCH,
        pinned_version,
        effective_channel,
    )
}

/// Platform-parameterized variant of [`select_release_entry`] for cross-platform testing.
pub fn select_release_entry_for_platform<'a>(
    index: &'a ReleaseIndex,
    app_name: &str,
    artifact_component: Option<&str>,
    target_os: &str,
    target_arch: &str,
    pinned_version: Option<&str>,
    effective_channel: &str,
) -> Result<&'a ArtifactEntry, ReleaseError> {
    let picked = select_artifact(
        index,
        app_name,
        artifact_component,
        target_os,
        target_arch,
        pinned_version,
        effective_channel,
    )?;

    picked.ok_or_else(|| ReleaseError::NoMatchingArtifact {
        component: artifact_component.unwrap_or(app_name).to_owned(),
        channel: effective_channel.to_owned(),
        os: target_os.to_owned(),
        arch: target_arch.to_owned(),
    })
}

/// Builds the canonical sequence-guard key in `release_sequence_state` for a
/// `(repository, channel)` cursor.
pub fn sequence_cursor_key(repository: Option<&str>, channel: &str) -> String {
    match repository.map(str::trim).filter(|s| !s.is_empty()) {
        Some(repo) => format!("{repo}:{channel}"),
        None => channel.to_owned(),
    }
}

/// Enforces monotonic `release_sequence_state` checks against SQLite:
/// - rejects `new_sequence < last_sequence`;
/// - allows `new_sequence == last_sequence` ONLY if `new_content_sha256` matches the last accepted
///   index content hash;
/// - advances and persists `(source_name, cursor_key, new_sequence)` and the content hash
///   atomically on acceptance.
pub async fn validate_and_advance_sequence(
    pool: &SqlitePool,
    source_name: &str,
    cursor_key: &str,
    new_sequence: u64,
    new_content_sha256: &str,
) -> Result<(), ReleaseError> {
    let mut tx = pool.begin().await?;

    let seq_row = sqlx::query(
        "SELECT last_sequence FROM release_sequence_state WHERE source_name = ? AND component = ?",
    )
    .bind(source_name)
    .bind(cursor_key)
    .fetch_optional(&mut *tx)
    .await?;

    let hash_key = format!("{SEQUENCE_HASH_SETTING_PREFIX}{source_name}:{cursor_key}");
    let hash_row = sqlx::query("SELECT value FROM settings WHERE key = ?")
        .bind(&hash_key)
        .fetch_optional(&mut *tx)
        .await?;

    let stored_hash: Option<StoredSequenceHash> = match hash_row {
        Some(r) => {
            let raw: String = r.try_get("value")?;
            serde_json::from_str(&raw).ok()
        }
        None => None,
    };

    if let Some(row) = seq_row {
        let last_seq_i64: i64 = row.try_get("last_sequence")?;
        let last_seq = u64::try_from(last_seq_i64).unwrap_or(0);
        let expected_hash = stored_hash
            .as_ref()
            .filter(|h| h.sequence == last_seq)
            .map(|h| h.sha256.as_str())
            .unwrap_or("");
        let cursor = IndexCursor {
            sequence: last_seq,
            content_sha256: expected_hash,
        };
        check_sequence_guard(Some(cursor), new_sequence, new_content_sha256)?;
    } else {
        check_sequence_guard(None, new_sequence, new_content_sha256)?;
    }

    let now = now_utc_rfc3339();
    let seq_i64 = i64::try_from(new_sequence)
        .map_err(|_| ReleaseError::Validation("release index sequence exceeds i64::MAX".into()))?;

    sqlx::query(
        "INSERT INTO release_sequence_state (source_name, component, last_sequence, updated_at) \
         VALUES (?, ?, ?, ?) \
         ON CONFLICT(source_name, component) DO UPDATE SET \
           last_sequence = excluded.last_sequence, \
           updated_at = excluded.updated_at",
    )
    .bind(source_name)
    .bind(cursor_key)
    .bind(seq_i64)
    .bind(&now)
    .execute(&mut *tx)
    .await?;

    let hash_json = serde_json::to_string(&StoredSequenceHash {
        sequence: new_sequence,
        sha256: new_content_sha256.to_ascii_lowercase(),
    })?;

    sqlx::query(
        "INSERT INTO settings (key, value, source, updated_at) \
         VALUES (?, ?, 'env_seed', ?) \
         ON CONFLICT(key) DO UPDATE SET \
           value = excluded.value, \
           updated_at = excluded.updated_at",
    )
    .bind(&hash_key)
    .bind(&hash_json)
    .bind(&now)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}
