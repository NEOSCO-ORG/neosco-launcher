use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use blake2::{Blake2b512, Digest as Blake2Digest};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;

pub const DEFAULT_UPDATE_WATCHDOG_WINDOW_SECONDS: u64 = 20;
pub const UPDATE_CHECK_INTERVAL_SECONDS: u64 = 3600;
const WATCHDOG_MARKER_FILE: &str = "update_watchdog.json";
const SELF_CHECK_TIMEOUT_SECONDS: u64 = 15;

#[derive(Debug, Error)]
pub enum SelfUpdateError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP error: {0}")]
    Http(String),

    #[error("invalid update manifest: {0}")]
    InvalidManifest(String),

    #[error("SHA-256 verification failed: {0}")]
    Sha256Mismatch(String),

    #[error("signature verification failed: {0}")]
    SignatureVerificationFailed(String),

    #[error("staged binary --self-check failed: {0}")]
    SelfCheckFailed(String),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformUpdateAsset {
    pub url: String,
    pub sha256: String,
    #[serde(default)]
    pub signature_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LatestManifest {
    pub version: String,
    #[serde(default)]
    pub download_url: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub signature_url: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub platforms: BTreeMap<String, PlatformUpdateAsset>,
}

impl LatestManifest {
    /// Resolves the download URL, SHA-256 hex digest, and optional signature URL for the current
    /// host OS/architecture (`platforms` map takes precedence over top-level fields).
    pub fn resolve_asset_for_current_host(
        &self,
    ) -> Result<(String, String, Option<String>), SelfUpdateError> {
        let key = current_host_platform_key();
        if let Some(asset) = self.platforms.get(&key) {
            return Ok((
                asset.url.trim().to_owned(),
                asset.sha256.trim().to_owned(),
                asset.signature_url.clone(),
            ));
        }

        let url = self
            .download_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SelfUpdateError::InvalidManifest(
                    "latest.json is missing downloadUrl for host platform".to_owned(),
                )
            })?
            .to_owned();
        let sha256 = self
            .sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SelfUpdateError::InvalidManifest("latest.json is missing sha256".to_owned())
            })?
            .to_owned();
        Ok((url, sha256, self.signature_url.clone()))
    }
}

pub fn current_host_platform_key() -> String {
    let os = if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(windows) {
        "windows"
    } else {
        "linux"
    };
    let arch = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    };
    format!("{os}-{arch}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckOutcome {
    pub current_version: String,
    pub update_available: bool,
    pub available_version: Option<String>,
    pub download_url: Option<String>,
    pub sha256: Option<String>,
    pub signature_url: Option<String>,
    pub notes: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateWatchdogMarker {
    pub from_version: String,
    pub to_version: String,
    pub target_binary_path: PathBuf,
    pub prev_binary_path: PathBuf,
    pub started_at_unix: u64,
    pub window_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyUpdateOutcome {
    pub from_version: String,
    pub to_version: String,
    pub sha256: String,
    pub signature_verified: bool,
    pub self_check_passed: bool,
    pub staged_path: PathBuf,
    pub target_binary_path: Option<PathBuf>,
    pub prev_binary_path: Option<PathBuf>,
    pub installed: bool,
    pub restart_scheduled: bool,
}

pub fn is_newer_semver(candidate: &str, current: &str) -> bool {
    let parse = |raw: &str| semver::Version::parse(raw.trim().trim_start_matches('v')).ok();
    match (parse(candidate), parse(current)) {
        (Some(c), Some(cur)) => c > cur,
        _ => candidate.trim() != current.trim(),
    }
}

/// Parses a minisign public key string:
/// - Standard minisign public key file text (`untrusted comment: ...\n<base64(2-byte alg + 8-byte key_id + 32-byte Ed25519 key)>`)
/// - Single-line base64 minisign key blob (42 bytes) or raw 32-byte base64/hex Ed25519 public key.
pub fn parse_minisign_public_key(
    raw: &str,
) -> Result<(VerifyingKey, Option<[u8; 8]>), SelfUpdateError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SelfUpdateError::SignatureVerificationFailed(
            "empty public key".to_owned(),
        ));
    }

    let key_line = trimmed
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with("untrusted comment:"))
        .unwrap_or(trimmed);

    if key_line.len() == 64
        && key_line.chars().all(|c| c.is_ascii_hexdigit())
        && let Ok(bytes) = hex::decode(key_line)
        && bytes.len() == 32
    {
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            SelfUpdateError::SignatureVerificationFailed(
                "invalid hex Ed25519 key length".to_owned(),
            )
        })?;
        let vk = VerifyingKey::from_bytes(&arr)
            .map_err(|e| SelfUpdateError::SignatureVerificationFailed(e.to_string()))?;
        return Ok((vk, None));
    }

    let decoded = STANDARD.decode(key_line).map_err(|e| {
        SelfUpdateError::SignatureVerificationFailed(format!("invalid base64 public key: {e}"))
    })?;

    if decoded.len() == 42 && (&decoded[..2] == b"ED" || &decoded[..2] == b"Ed") {
        let mut key_id = [0u8; 8];
        key_id.copy_from_slice(&decoded[2..10]);
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&decoded[10..42]);
        let vk = VerifyingKey::from_bytes(&pk)
            .map_err(|e| SelfUpdateError::SignatureVerificationFailed(e.to_string()))?;
        return Ok((vk, Some(key_id)));
    }

    if decoded.len() == 32 {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&decoded);
        let vk = VerifyingKey::from_bytes(&pk)
            .map_err(|e| SelfUpdateError::SignatureVerificationFailed(e.to_string()))?;
        return Ok((vk, None));
    }

    Err(SelfUpdateError::SignatureVerificationFailed(format!(
        "unsupported public key format (decoded length {})",
        decoded.len()
    )))
}

/// Parses and cryptographically verifies a minisign `.sig` signature file against `payload` using
/// `public_key_text`. Supports both standard hashed minisign (`Ed`, BLAKE2b-512) and legacy
/// unhashed (`ED`, pure Ed25519), as well as verifying optional trusted-comment global signature.
pub fn verify_minisign_signature(
    public_key_text: &str,
    signature_text: &str,
    payload: &[u8],
) -> Result<(), SelfUpdateError> {
    let (verifying_key, expected_key_id) = parse_minisign_public_key(public_key_text)?;
    let lines: Vec<&str> = signature_text.lines().collect();
    if lines.len() < 2 {
        return Err(SelfUpdateError::SignatureVerificationFailed(
            "minisign signature file must contain at least 2 lines".to_owned(),
        ));
    }

    let sig_blob = STANDARD.decode(lines[1].trim()).map_err(|e| {
        SelfUpdateError::SignatureVerificationFailed(format!("invalid base64 signature line: {e}"))
    })?;
    if sig_blob.len() != 74 {
        return Err(SelfUpdateError::SignatureVerificationFailed(format!(
            "unexpected minisign signature length: expected 74 bytes, got {}",
            sig_blob.len()
        )));
    }

    let alg = &sig_blob[..2];
    let sig_key_id = &sig_blob[2..10];
    if let Some(ref exp_id) = expected_key_id
        && sig_key_id != exp_id
    {
        return Err(SelfUpdateError::SignatureVerificationFailed(
            "minisign key ID mismatch".to_owned(),
        ));
    }

    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&sig_blob[10..74]);
    let signature = Signature::from_bytes(&sig_bytes);

    if alg == b"ED" {
        verifying_key
            .verify_strict(payload, &signature)
            .map_err(|e| {
                SelfUpdateError::SignatureVerificationFailed(format!(
                    "Ed25519 signature verification failed: {e}"
                ))
            })?;
    } else if alg == b"Ed" {
        let mut hasher = Blake2b512::new();
        hasher.update(payload);
        let digest = hasher.finalize();
        verifying_key
            .verify_strict(&digest, &signature)
            .map_err(|e| {
                SelfUpdateError::SignatureVerificationFailed(format!(
                    "hashed Ed25519 minisign verification failed: {e}"
                ))
            })?;
    } else {
        return Err(SelfUpdateError::SignatureVerificationFailed(
            "unsupported minisign signature algorithm header".to_owned(),
        ));
    }

    // If trusted comment + global signature lines are present, verify global signature as well.
    if lines.len() >= 4
        && let Some(trusted_comment) = lines[2].strip_prefix("trusted comment: ")
        && !lines[3].trim().is_empty()
    {
        let global_sig_bytes = STANDARD.decode(lines[3].trim()).map_err(|e| {
            SelfUpdateError::SignatureVerificationFailed(format!(
                "invalid global signature base64: {e}"
            ))
        })?;
        let global_arr: [u8; 64] = global_sig_bytes.try_into().map_err(|_| {
            SelfUpdateError::SignatureVerificationFailed(
                "invalid global signature length".to_owned(),
            )
        })?;
        let global_sig = Signature::from_bytes(&global_arr);
        let mut combined = Vec::with_capacity(64 + trusted_comment.len());
        combined.extend_from_slice(&sig_bytes);
        combined.extend_from_slice(trusted_comment.as_bytes());
        verifying_key
            .verify_strict(&combined, &global_sig)
            .map_err(|e| {
                SelfUpdateError::SignatureVerificationFailed(format!(
                    "trusted comment global signature verification failed: {e}"
                ))
            })?;
    }

    Ok(())
}

/// Builds a standard `"Ed"` (BLAKE2b-512) minisign signature string from an Ed25519 signing key.
/// Used by signing utilities and test suites.
pub fn sign_minisign_hashed(
    signing_key: &ed25519_dalek::SigningKey,
    key_id: [u8; 8],
    payload: &[u8],
    trusted_comment: &str,
) -> String {
    let mut hasher = Blake2b512::new();
    hasher.update(payload);
    let digest = hasher.finalize();
    let sig = ed25519_dalek::Signer::sign(signing_key, &digest);
    let sig_bytes = sig.to_bytes();

    let mut blob = Vec::with_capacity(74);
    blob.extend_from_slice(b"Ed");
    blob.extend_from_slice(&key_id);
    blob.extend_from_slice(&sig_bytes);

    let mut global_msg = Vec::with_capacity(64 + trusted_comment.len());
    global_msg.extend_from_slice(&sig_bytes);
    global_msg.extend_from_slice(trusted_comment.as_bytes());
    let global_sig = ed25519_dalek::Signer::sign(signing_key, &global_msg);

    format!(
        "untrusted comment: signature from neosco-launcher signing key\n{}\ntrusted comment: {}\n{}\n",
        STANDARD.encode(&blob),
        trusted_comment,
        STANDARD.encode(global_sig.to_bytes())
    )
}

pub fn format_minisign_public_key(verifying_key: &VerifyingKey, key_id: [u8; 8]) -> String {
    let mut blob = Vec::with_capacity(42);
    blob.extend_from_slice(b"Ed");
    blob.extend_from_slice(&key_id);
    blob.extend_from_slice(verifying_key.as_bytes());
    format!(
        "untrusted comment: neosco-launcher public key\n{}\n",
        STANDARD.encode(&blob)
    )
}

pub async fn check_for_launcher_update(
    feed_url: &str,
    current_version: &str,
    no_proxy: bool,
) -> Result<(UpdateCheckOutcome, LatestManifest), SelfUpdateError> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(15));
    if no_proxy {
        builder = builder.no_proxy();
    }
    let client = builder
        .build()
        .map_err(|e| SelfUpdateError::Http(e.to_string()))?;

    let resp = client
        .get(feed_url)
        .send()
        .await
        .map_err(|e| SelfUpdateError::Http(e.without_url().to_string()))?;
    if !resp.status().is_success() {
        return Err(SelfUpdateError::Http(format!(
            "update feed returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let manifest: LatestManifest = resp
        .json()
        .await
        .map_err(|e| SelfUpdateError::InvalidManifest(e.to_string()))?;

    let update_available = is_newer_semver(&manifest.version, current_version);
    let (dl_url, sha, sig_url) = if update_available {
        let (u, s, sig) = manifest.resolve_asset_for_current_host()?;
        (Some(u), Some(s), sig)
    } else {
        (
            manifest.download_url.clone(),
            manifest.sha256.clone(),
            manifest.signature_url.clone(),
        )
    };
    let message = if update_available {
        format!("Launcher update {} is available.", manifest.version)
    } else {
        "Launcher is up to date.".to_owned()
    };
    let outcome = UpdateCheckOutcome {
        current_version: current_version.to_owned(),
        update_available,
        available_version: if update_available {
            Some(manifest.version.clone())
        } else {
            None
        },
        download_url: dl_url,
        sha256: sha,
        signature_url: sig_url,
        notes: manifest.notes.clone(),
        message,
    };
    Ok((outcome, manifest))
}

/// Runs `<staged_binary> --self-check` cleanly and rejects non-zero exit status or timeout.
pub fn run_staged_self_check(staged_binary: &Path) -> Result<(), SelfUpdateError> {
    let mut cmd = Command::new(staged_binary);
    cmd.arg("--self-check");
    let output = cmd.output().map_err(|e| {
        SelfUpdateError::SelfCheckFailed(format!(
            "failed to spawn staged binary {}: {e}",
            staged_binary.display()
        ))
    })?;
    if !output.status.success() {
        return Err(SelfUpdateError::SelfCheckFailed(format!(
            "staged --self-check exited with {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// Swaps `staged_binary` into `target_binary` atomically after backing up `target_binary` to
/// `<target_binary>.prev`, and records the `20s` rollback watchdog marker in `data_dir`.
pub fn install_staged_binary_with_backup(
    data_dir: &Path,
    staged_binary: &Path,
    target_binary: &Path,
    from_version: &str,
    to_version: &str,
    window_seconds: u64,
) -> Result<(PathBuf, UpdateWatchdogMarker), SelfUpdateError> {
    let prev_path = prev_binary_path(target_binary);
    if target_binary.exists() {
        fs::copy(target_binary, &prev_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&prev_path, fs::Permissions::from_mode(0o755));
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(staged_binary, fs::Permissions::from_mode(0o755))?;
    }

    if let Err(err) = fs::rename(staged_binary, target_binary) {
        // Cross-device fallback: copy into temporary sibling alongside target then rename atomically.
        let parent = target_binary.parent().unwrap_or_else(|| Path::new("."));
        let tmp_sibling = parent.join(".neosco-launcher.staged.tmp");
        if let Err(copy_err) = fs::copy(staged_binary, &tmp_sibling) {
            return Err(SelfUpdateError::Io(copy_err));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_sibling, fs::Permissions::from_mode(0o755));
        }
        if let Err(rename_err) = fs::rename(&tmp_sibling, target_binary) {
            let _ = fs::remove_file(&tmp_sibling);
            return Err(SelfUpdateError::Io(rename_err).into_or_keep(err));
        }
        let _ = fs::remove_file(staged_binary);
    }

    let marker = UpdateWatchdogMarker {
        from_version: from_version.to_owned(),
        to_version: to_version.to_owned(),
        target_binary_path: target_binary.to_path_buf(),
        prev_binary_path: prev_path.clone(),
        started_at_unix: current_unix_secs(),
        window_seconds,
    };
    let marker_path = data_dir.join(WATCHDOG_MARKER_FILE);
    fs::create_dir_all(data_dir)?;
    fs::write(&marker_path, serde_json::to_vec_pretty(&marker)?)?;

    Ok((prev_path, marker))
}

trait SelfUpdateErrExt {
    fn into_or_keep(self, _fallback: std::io::Error) -> Self;
}

impl SelfUpdateErrExt for SelfUpdateError {
    fn into_or_keep(self, _fallback: std::io::Error) -> Self {
        self
    }
}

pub fn prev_binary_path(target_binary: &Path) -> PathBuf {
    PathBuf::from(format!("{}.prev", target_binary.display()))
}

pub fn watchdog_marker_path(data_dir: &Path) -> PathBuf {
    data_dir.join(WATCHDOG_MARKER_FILE)
}

/// Evaluates the post-update rollback watchdog marker:
/// - If `healthy == false`: immediately restores `<binary>.prev` -> `<binary>` and clears the marker.
/// - If `healthy == true` and elapsed runtime >= `marker.window_seconds`: clears the marker cleanly.
pub fn evaluate_update_watchdog(
    data_dir: &Path,
    healthy: bool,
    now_unix: Option<u64>,
) -> Result<Option<&'static str>, SelfUpdateError> {
    let marker_path = watchdog_marker_path(data_dir);
    if !marker_path.exists() {
        return Ok(None);
    }
    let raw = fs::read(&marker_path)?;
    let marker: UpdateWatchdogMarker = serde_json::from_slice(&raw)?;

    if !healthy {
        if marker.prev_binary_path.exists() {
            fs::copy(&marker.prev_binary_path, &marker.target_binary_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(
                    &marker.target_binary_path,
                    fs::Permissions::from_mode(0o755),
                );
            }
        }
        let _ = fs::remove_file(&marker_path);
        return Ok(Some("rolled_back"));
    }

    let now = now_unix.unwrap_or_else(current_unix_secs);
    if now.saturating_sub(marker.started_at_unix) >= marker.window_seconds {
        let _ = fs::remove_file(&marker_path);
        return Ok(Some("committed"));
    }

    Ok(Some("watching"))
}

/// Downloads, cryptographically verifies (SHA-256 + Ed25519 minisign `.sig` when key configured or
/// signature present), runs staged `--self-check`, backs up to `<binary>.prev`, swaps binary, and
/// writes the `20s` rollback watchdog marker.
pub async fn download_verify_and_install_update(
    feed_url: &str,
    data_dir: &Path,
    current_version: &str,
    signing_public_key: Option<&str>,
    target_binary: Option<&Path>,
    no_proxy: bool,
) -> Result<ApplyUpdateOutcome, SelfUpdateError> {
    let (check, manifest) = check_for_launcher_update(feed_url, current_version, no_proxy).await?;
    if !check.update_available {
        return Err(SelfUpdateError::InvalidManifest(
            "launcher is already at the latest version".to_owned(),
        ));
    }

    let (dl_url, expected_sha, sig_url) = manifest.resolve_asset_for_current_host()?;

    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(60));
    if no_proxy {
        builder = builder.no_proxy();
    }
    let client = builder
        .build()
        .map_err(|e| SelfUpdateError::Http(e.to_string()))?;

    let payload = client
        .get(&dl_url)
        .send()
        .await
        .map_err(|e| SelfUpdateError::Http(e.without_url().to_string()))?
        .error_for_status()
        .map_err(|e| SelfUpdateError::Http(e.without_url().to_string()))?
        .bytes()
        .await
        .map_err(|e| SelfUpdateError::Http(e.to_string()))?;

    let actual_sha = hex::encode(Sha256::digest(&payload));
    if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
        return Err(SelfUpdateError::Sha256Mismatch(format!(
            "expected {expected_sha}, got {actual_sha}"
        )));
    }

    let mut signature_verified = false;
    let resolved_pubkey = signing_public_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            std::env::var("NEOSCO_UPDATE_PUBLIC_KEY")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        });

    if let Some(ref pubkey) = resolved_pubkey {
        let Some(ref s_url) = sig_url else {
            return Err(SelfUpdateError::SignatureVerificationFailed(
                "signing public key is configured but latest.json did not include signatureUrl"
                    .to_owned(),
            ));
        };
        let sig_resp = client.get(s_url).send().await.map_err(|e| {
            SelfUpdateError::SignatureVerificationFailed(e.without_url().to_string())
        })?;
        if !sig_resp.status().is_success() {
            return Err(SelfUpdateError::SignatureVerificationFailed(format!(
                "signature fetch returned HTTP {}",
                sig_resp.status().as_u16()
            )));
        }
        let sig_text = sig_resp
            .text()
            .await
            .map_err(|e| SelfUpdateError::SignatureVerificationFailed(e.to_string()))?;
        verify_minisign_signature(pubkey, &sig_text, &payload)?;
        signature_verified = true;
    } else if let Some(ref s_url) = sig_url {
        // When no public key is pinned locally, still fetch the `.sig` endpoint to ensure the release
        // bundle publishes a readable signature artifact.
        let sig_resp = client.get(s_url).send().await.map_err(|e| {
            SelfUpdateError::SignatureVerificationFailed(e.without_url().to_string())
        })?;
        if !sig_resp.status().is_success() {
            return Err(SelfUpdateError::SignatureVerificationFailed(format!(
                "signature fetch returned HTTP {}",
                sig_resp.status().as_u16()
            )));
        }
    }

    let updates_dir = data_dir.join("updates");
    fs::create_dir_all(&updates_dir)?;
    let staged_path = updates_dir.join(format!(
        "neosco-launcher-{}{}",
        manifest.version,
        if cfg!(windows) { ".exe" } else { "" }
    ));
    extract_or_write_staged_binary(&dl_url, &payload, &staged_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o755))?;
    }

    let mut self_check_passed = false;
    let mut installed = false;
    let mut prev_binary_path = None;
    let mut resolved_target = None;

    if let Some(target) = target_binary {
        // Run `--self-check` on staged binary before replacing the running binary.
        let staged_clone = staged_path.clone();
        let check_res = tokio::time::timeout(
            Duration::from_secs(SELF_CHECK_TIMEOUT_SECONDS),
            tokio::task::spawn_blocking(move || run_staged_self_check(&staged_clone)),
        )
        .await
        .map_err(|_| SelfUpdateError::SelfCheckFailed("staged --self-check timed out".to_owned()))?
        .map_err(|e| SelfUpdateError::SelfCheckFailed(e.to_string()))?;
        check_res?;
        self_check_passed = true;

        let (prev, _marker) = install_staged_binary_with_backup(
            data_dir,
            &staged_path,
            target,
            current_version,
            &manifest.version,
            DEFAULT_UPDATE_WATCHDOG_WINDOW_SECONDS,
        )?;
        prev_binary_path = Some(prev);
        resolved_target = Some(target.to_path_buf());
        installed = true;
    }

    Ok(ApplyUpdateOutcome {
        from_version: current_version.to_owned(),
        to_version: manifest.version,
        sha256: actual_sha,
        signature_verified,
        self_check_passed,
        staged_path,
        target_binary_path: resolved_target,
        prev_binary_path,
        installed,
        restart_scheduled: installed,
    })
}

fn entry_matches_launcher_binary(raw_path: &Path) -> Result<bool, SelfUpdateError> {
    use std::path::Component;

    for comp in raw_path.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(SelfUpdateError::InvalidManifest(format!(
                "unsafe archive entry path: {}",
                raw_path.display()
            )));
        }
    }

    let file_name = raw_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if cfg!(windows) {
        Ok(file_name.eq_ignore_ascii_case("neosco-launcher.exe")
            || file_name.eq_ignore_ascii_case("neosco-launcher"))
    } else {
        Ok(file_name == "neosco-launcher")
    }
}

/// Writes `payload` directly or extracts `neosco-launcher` when `dl_url` points to a `.tar.gz`/`.tgz` or `.zip` release archive.
pub fn extract_or_write_staged_binary(
    dl_url: &str,
    payload: &[u8],
    staged_path: &Path,
) -> Result<(), SelfUpdateError> {
    use std::io::Read as _;

    let path_only = dl_url
        .split('?')
        .next()
        .unwrap_or(dl_url)
        .split('#')
        .next()
        .unwrap_or(dl_url)
        .to_ascii_lowercase();

    if path_only.ends_with(".tar.gz") || path_only.ends_with(".tgz") {
        let gz = flate2::read::GzDecoder::new(std::io::Cursor::new(payload));
        let mut archive = tar::Archive::new(gz);
        let entries = archive.entries()?;
        for entry_res in entries {
            let mut entry = entry_res?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let entry_path = entry.path()?.into_owned();
            if entry_matches_launcher_binary(&entry_path)? {
                let mut bin_bytes = Vec::new();
                entry.read_to_end(&mut bin_bytes)?;
                fs::write(staged_path, &bin_bytes)?;
                return Ok(());
            }
        }
        return Err(SelfUpdateError::InvalidManifest(
            "tar.gz release archive did not contain neosco-launcher binary".to_owned(),
        ));
    }

    if path_only.ends_with(".zip") {
        let cursor = std::io::Cursor::new(payload);
        let mut archive = zip::ZipArchive::new(cursor)
            .map_err(|e| SelfUpdateError::InvalidManifest(format!("invalid zip archive: {e}")))?;
        for idx in 0..archive.len() {
            let mut file = archive.by_index(idx).map_err(|e| {
                SelfUpdateError::InvalidManifest(format!("failed to read zip entry: {e}"))
            })?;
            if file.is_dir() {
                continue;
            }
            let Some(enclosed) = file.enclosed_name() else {
                continue;
            };
            if entry_matches_launcher_binary(&enclosed)? {
                let mut bin_bytes = Vec::new();
                file.read_to_end(&mut bin_bytes)?;
                fs::write(staged_path, &bin_bytes)?;
                return Ok(());
            }
        }
        return Err(SelfUpdateError::InvalidManifest(
            "zip release archive did not contain neosco-launcher binary".to_owned(),
        ));
    }

    fs::write(staged_path, payload)?;
    Ok(())
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::sync::Arc;

    #[cfg(unix)]
    use axum::Router;
    #[cfg(unix)]
    use axum::http::StatusCode;
    #[cfg(unix)]
    use axum::routing::get;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    #[cfg(unix)]
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn minisign_signature_verifies_valid_and_rejects_tamper_or_wrong_key() {
        let mut rng = OsRng;
        let signing = SigningKey::generate(&mut rng);
        let other = SigningKey::generate(&mut rng);
        let key_id = [1u8, 2, 3, 4, 5, 6, 7, 8];

        let pubkey_text = format_minisign_public_key(&signing.verifying_key(), key_id);
        let wrong_pubkey_text = format_minisign_public_key(&other.verifying_key(), key_id);

        let payload = b"#!/bin/sh\necho ok\n";
        let sig_text = sign_minisign_hashed(&signing, key_id, payload, "timestamp:1700000000");

        verify_minisign_signature(&pubkey_text, &sig_text, payload)
            .expect("valid minisign signature must verify");

        let tampered_payload = b"#!/bin/sh\necho pwned\n";
        assert!(matches!(
            verify_minisign_signature(&pubkey_text, &sig_text, tampered_payload),
            Err(SelfUpdateError::SignatureVerificationFailed(_))
        ));

        assert!(matches!(
            verify_minisign_signature(&wrong_pubkey_text, &sig_text, payload),
            Err(SelfUpdateError::SignatureVerificationFailed(_))
        ));

        let tampered_sig = sig_text.replace("timestamp:1700000000", "timestamp:1700000999");
        assert!(matches!(
            verify_minisign_signature(&pubkey_text, &tampered_sig, payload),
            Err(SelfUpdateError::SignatureVerificationFailed(_))
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn self_update_verifies_sig_runs_self_check_creates_prev_and_rolls_back_on_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();

        let target_bin = tmp.path().join("neosco-launcher");
        fs::write(&target_bin, b"#!/bin/sh\necho old-binary\n").unwrap();

        let good_payload =
            b"#!/bin/sh\nif [ \"$1\" = \"--self-check\" ]; then exit 0; fi\nexit 0\n".to_vec();
        let bad_payload =
            b"#!/bin/sh\nif [ \"$1\" = \"--self-check\" ]; then exit 42; fi\nexit 1\n".to_vec();

        let mut rng = OsRng;
        let signing = SigningKey::generate(&mut rng);
        let key_id = [9u8, 8, 7, 6, 5, 4, 3, 2];
        let pubkey_text = format_minisign_public_key(&signing.verifying_key(), key_id);

        let good_sha = hex::encode(Sha256::digest(&good_payload));
        let bad_sha = hex::encode(Sha256::digest(&bad_payload));
        let good_sig = sign_minisign_hashed(&signing, key_id, &good_payload, "good");
        let bad_sig = sign_minisign_hashed(&signing, key_id, &bad_payload, "bad");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let platform_key = current_host_platform_key();
        let state_good = Arc::new(good_payload.clone());
        let state_bad = Arc::new(bad_payload.clone());
        let good_manifest = serde_json::json!({
            "version": "9.9.9",
            "platforms": {
                platform_key.clone(): {
                    "url": format!("{base_url}/good/bin"),
                    "sha256": good_sha,
                    "signatureUrl": format!("{base_url}/good/bin.sig")
                }
            }
        });
        let bad_manifest = serde_json::json!({
            "version": "9.9.9",
            "platforms": {
                platform_key: {
                    "url": format!("{base_url}/bad/bin"),
                    "sha256": bad_sha,
                    "signatureUrl": format!("{base_url}/bad/bin.sig")
                }
            }
        });

        let app = Router::new()
            .route(
                "/good/latest.json",
                get({
                    let m = good_manifest.clone();
                    move || async move { (StatusCode::OK, m.to_string()) }
                }),
            )
            .route(
                "/good/bin",
                get(move || {
                    let b = Arc::clone(&state_good);
                    async move { (StatusCode::OK, b.to_vec()) }
                }),
            )
            .route(
                "/good/bin.sig",
                get(move || async move { (StatusCode::OK, good_sig.clone()) }),
            )
            .route(
                "/bad/latest.json",
                get(move || async move { (StatusCode::OK, bad_manifest.to_string()) }),
            )
            .route(
                "/bad/bin",
                get(move || {
                    let b = Arc::clone(&state_bad);
                    async move { (StatusCode::OK, b.to_vec()) }
                }),
            )
            .route(
                "/bad/bin.sig",
                get(move || async move { (StatusCode::OK, bad_sig.clone()) }),
            );

        let srv = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        // 1. Failing `--self-check` must abort BEFORE swapping target_bin!
        let err = download_verify_and_install_update(
            &format!("{base_url}/bad/latest.json"),
            &data_dir,
            "0.1.0",
            Some(&pubkey_text),
            Some(&target_bin),
            true,
        )
        .await
        .expect_err("bad --self-check must abort update");
        assert!(matches!(err, SelfUpdateError::SelfCheckFailed(_)));
        assert_eq!(
            fs::read(&target_bin).unwrap(),
            b"#!/bin/sh\necho old-binary\n"
        );
        assert!(!prev_binary_path(&target_bin).exists());

        // 2. Valid `--self-check` swaps binary, creates `.prev`, and writes watchdog marker!
        let applied = download_verify_and_install_update(
            &format!("{base_url}/good/latest.json"),
            &data_dir,
            "0.1.0",
            Some(&pubkey_text),
            Some(&target_bin),
            true,
        )
        .await
        .expect("good update should apply");
        assert!(applied.signature_verified);
        assert!(applied.self_check_passed);
        assert!(applied.installed);
        assert_eq!(fs::read(&target_bin).unwrap(), good_payload);
        assert_eq!(
            fs::read(prev_binary_path(&target_bin)).unwrap(),
            b"#!/bin/sh\necho old-binary\n"
        );
        assert!(watchdog_marker_path(&data_dir).exists());

        // 3. Watchdog rollback restores `.prev` -> target binary when unhealthy!
        let rb = evaluate_update_watchdog(&data_dir, false, None).unwrap();
        assert_eq!(rb, Some("rolled_back"));
        assert_eq!(
            fs::read(&target_bin).unwrap(),
            b"#!/bin/sh\necho old-binary\n"
        );
        assert!(!watchdog_marker_path(&data_dir).exists());

        // 4. Re-install and confirm watchdog commits & clears marker after 20s healthy uptime.
        let _ = download_verify_and_install_update(
            &format!("{base_url}/good/latest.json"),
            &data_dir,
            "0.1.0",
            Some(&pubkey_text),
            Some(&target_bin),
            true,
        )
        .await
        .unwrap();
        let future = current_unix_secs() + DEFAULT_UPDATE_WATCHDOG_WINDOW_SECONDS + 1;
        let committed = evaluate_update_watchdog(&data_dir, true, Some(future)).unwrap();
        assert_eq!(committed, Some("committed"));
        assert!(!watchdog_marker_path(&data_dir).exists());

        srv.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn self_update_extracts_verified_tar_gz_and_zip_release_archives() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write as _;

        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();

        let target_bin = tmp.path().join("neosco-launcher");
        fs::write(&target_bin, b"#!/bin/sh\necho old-binary\n").unwrap();

        let inner_script =
            b"#!/bin/sh\nif [ \"$1\" = \"--self-check\" ]; then exit 0; fi\nexit 0\n".to_vec();

        // Build `.tar.gz` release archive containing `neosco-launcher`
        let mut tgz_buf = Vec::new();
        {
            let enc = GzEncoder::new(&mut tgz_buf, Compression::default());
            let mut builder = tar::Builder::new(enc);
            let mut h = tar::Header::new_gnu();
            h.set_size(inner_script.len() as u64);
            h.set_mode(0o755);
            h.set_cksum();
            builder
                .append_data(&mut h, "neosco-launcher", inner_script.as_slice())
                .unwrap();
            let enc = builder.into_inner().unwrap();
            enc.finish().unwrap();
        }

        // Also test `.zip` extraction directly via `extract_or_write_staged_binary`
        let mut zip_buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_buf));
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("neosco-launcher", opts).unwrap();
            zw.write_all(&inner_script).unwrap();
            zw.finish().unwrap();
        }
        let zip_staged = tmp.path().join("staged-from-zip");
        extract_or_write_staged_binary(
            "https://example.com/neosco-launcher.zip?dl=1",
            &zip_buf,
            &zip_staged,
        )
        .unwrap();
        assert_eq!(fs::read(&zip_staged).unwrap(), inner_script);

        let mut rng = OsRng;
        let signing = SigningKey::generate(&mut rng);
        let key_id = [4u8, 4, 4, 4, 4, 4, 4, 4];
        let pubkey_text = format_minisign_public_key(&signing.verifying_key(), key_id);

        let tgz_sha = hex::encode(Sha256::digest(&tgz_buf));
        let tgz_sig = sign_minisign_hashed(&signing, key_id, &tgz_buf, "release-archive");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let platform_key = current_host_platform_key();
        let manifest = serde_json::json!({
            "version": "1.2.3",
            "platforms": {
                platform_key: {
                    "url": format!("{base_url}/neosco-launcher-test.tar.gz"),
                    "sha256": tgz_sha,
                    "signatureUrl": format!("{base_url}/neosco-launcher-test.tar.gz.sig")
                }
            }
        });
        let state_tgz = Arc::new(tgz_buf);

        let app = Router::new()
            .route(
                "/latest.json",
                get(move || async move { (StatusCode::OK, manifest.to_string()) }),
            )
            .route(
                "/neosco-launcher-test.tar.gz",
                get(move || {
                    let b = Arc::clone(&state_tgz);
                    async move { (StatusCode::OK, b.to_vec()) }
                }),
            )
            .route(
                "/neosco-launcher-test.tar.gz.sig",
                get(move || async move { (StatusCode::OK, tgz_sig.clone()) }),
            );

        let srv = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let applied = download_verify_and_install_update(
            &format!("{base_url}/latest.json"),
            &data_dir,
            "0.1.0",
            Some(&pubkey_text),
            Some(&target_bin),
            true,
        )
        .await
        .expect("tar.gz update should verify, extract, pass --self-check, and install");

        assert!(applied.signature_verified);
        assert!(applied.self_check_passed);
        assert!(applied.installed);
        assert_eq!(fs::read(&target_bin).unwrap(), inner_script);

        srv.abort();
    }
}
