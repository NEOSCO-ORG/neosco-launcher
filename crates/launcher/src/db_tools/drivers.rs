use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::state::now_utc_rfc3339;

use super::DbError;

const MAX_DRIVER_ZIP_BYTES: usize = 128 * 1024 * 1024;
const MAX_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_EXTRACTED_FILES: usize = 512;
const MANIFEST_FILE_NAME: &str = ".driver-manifest.json";

/// Supported host OS/architecture tuples for the Oracle Instant Client Basic Light driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostPlatform {
    #[serde(rename = "linux-x86_64")]
    LinuxX86_64,
    #[serde(rename = "linux-aarch64")]
    LinuxAarch64,
    #[serde(rename = "macos-x86_64")]
    MacosX86_64,
    #[serde(rename = "macos-aarch64")]
    MacosAarch64,
    #[serde(rename = "windows-x86_64")]
    WindowsX86_64,
}

impl HostPlatform {
    pub fn current() -> Option<Self> {
        match (std::env::consts::OS, std::env::consts::ARCH) {
            ("linux", "x86_64") => Some(Self::LinuxX86_64),
            ("linux", "aarch64") => Some(Self::LinuxAarch64),
            ("macos", "x86_64") => Some(Self::MacosX86_64),
            ("macos", "aarch64") => Some(Self::MacosAarch64),
            ("windows", "x86_64") => Some(Self::WindowsX86_64),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::LinuxX86_64 => "linux-x86_64",
            Self::LinuxAarch64 => "linux-aarch64",
            Self::MacosX86_64 => "macos-x86_64",
            Self::MacosAarch64 => "macos-aarch64",
            Self::WindowsX86_64 => "windows-x86_64",
        }
    }

    pub fn runtime_library_prefixes(self) -> &'static [&'static str] {
        match self {
            Self::LinuxX86_64 | Self::LinuxAarch64 => &["libclntsh.so"],
            Self::MacosX86_64 | Self::MacosAarch64 => &["libclntsh.dylib"],
            Self::WindowsX86_64 => &["oci.dll"],
        }
    }
}

/// Pinned Oracle Instant Client Basic Light catalog entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleDriverCatalogEntry {
    pub platform: HostPlatform,
    pub version: String,
    pub filename: String,
    pub download_url: String,
    pub sha256: String,
}

/// Metadata persisted in `<data_dir>/drivers/oracle/.driver-manifest.json` after verified install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstalledDriverManifest {
    pub platform: String,
    pub version: String,
    pub filename: String,
    pub sha256: String,
    pub installed_at: String,
}

/// Driver manager & Doctor status report for the Oracle Instant Client runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleDriverStatus {
    pub driver: String,
    pub platform: String,
    pub install_dir: String,
    pub installed: bool,
    pub compiled_with_odpi: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_library_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_entry: Option<OracleDriverCatalogEntry>,
}

/// Returns the canonical Oracle Instant Client directory `<data_dir>/drivers/oracle`.
pub fn oracle_driver_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("drivers").join("oracle")
}

/// Returns the pinned official Oracle Instant Client Basic Light catalog per OS/architecture.
///
/// SHA-256 values were computed from the files downloaded from the listed URLs on 2026-12-08.
pub fn oracle_driver_catalog() -> Vec<OracleDriverCatalogEntry> {
    vec![
        OracleDriverCatalogEntry {
            platform: HostPlatform::LinuxX86_64,
            version: "23.6.0.24.10".to_owned(),
            filename: "instantclient-basiclite-linux.x64-23.6.0.24.10.zip".to_owned(),
            download_url: "https://download.oracle.com/otn_software/linux/instantclient/2360000/instantclient-basiclite-linux.x64-23.6.0.24.10.zip".to_owned(),
            sha256: "e45d1d5bce76262ec3220c45ab465c16757ec508d7f9c9a6da94ba329c1d4d68".to_owned(),
        },
        OracleDriverCatalogEntry {
            platform: HostPlatform::LinuxAarch64,
            version: "23.6.0.24.10".to_owned(),
            filename: "instantclient-basiclite-linux.arm64-23.6.0.24.10.zip".to_owned(),
            download_url: "https://download.oracle.com/otn_software/linux/instantclient/2360000/instantclient-basiclite-linux.arm64-23.6.0.24.10.zip".to_owned(),
            sha256: "d68d9c604c44489fcb38622ae9a190e25850e4659b23aeabaecdecce7cfb4104".to_owned(),
        },
        // No macOS entries: Oracle publishes macOS Instant Client only as .dmg images (the former
        // .zip URLs return 404), which this zip installer cannot unpack. Install it manually.
        OracleDriverCatalogEntry {
            platform: HostPlatform::WindowsX86_64,
            version: "23.6.0.24.10".to_owned(),
            filename: "instantclient-basiclite-windows.x64-23.6.0.24.10.zip".to_owned(),
            download_url: "https://download.oracle.com/otn_software/nt/instantclient/2360000/instantclient-basiclite-windows.x64-23.6.0.24.10.zip".to_owned(),
            sha256: "25f224c327f921cc027b99706a5bb5bc06304b29518f3fa4d45474244400e69d".to_owned(),
        },
    ]
}

/// Looks up the pinned catalog entry for `platform`.
pub fn catalog_entry_for_platform(platform: HostPlatform) -> Option<OracleDriverCatalogEntry> {
    oracle_driver_catalog()
        .into_iter()
        .find(|entry| entry.platform == platform)
}

/// Inspects `<data_dir>/drivers/oracle` and returns the current Oracle driver status for Tools
/// and Doctor.
pub fn driver_status(data_dir: &Path) -> OracleDriverStatus {
    let install_dir = oracle_driver_dir(data_dir);
    let platform_opt = HostPlatform::current();
    let platform_str = platform_opt
        .map(HostPlatform::as_str)
        .unwrap_or("unsupported")
        .to_owned();
    let catalog_entry = platform_opt.and_then(catalog_entry_for_platform);

    let detected_library_path = detect_installed_library(&install_dir, platform_opt);
    let manifest = read_driver_manifest(&install_dir);

    OracleDriverStatus {
        driver: "oracle".to_owned(),
        platform: platform_str,
        install_dir: install_dir.display().to_string(),
        installed: detected_library_path.is_some(),
        compiled_with_odpi: cfg!(feature = "oracle-odpi"),
        detected_library_path: detected_library_path.map(|p| p.display().to_string()),
        version: manifest.as_ref().map(|m| m.version.clone()),
        sha256: manifest.as_ref().map(|m| m.sha256.clone()),
        catalog_entry,
    }
}

/// Downloads the official Oracle Instant Client zip for the current host OS/arch, verifies its
/// pinned SHA-256 digest, and extracts it safely into `<data_dir>/drivers/oracle`.
pub async fn download_oracle_driver(
    data_dir: &Path,
    base_url_override: Option<&str>,
) -> Result<OracleDriverStatus, DbError> {
    let platform = HostPlatform::current().ok_or_else(|| {
        DbError::InvalidConfig(format!(
            "unsupported host platform {}-{} for Oracle Instant Client",
            std::env::consts::OS,
            std::env::consts::ARCH
        ))
    })?;
    let entry = catalog_entry_for_platform(platform).ok_or_else(|| {
        DbError::InvalidConfig(format!(
            "no pinned Oracle Instant Client catalog entry for {}",
            platform.as_str()
        ))
    })?;
    download_oracle_driver_with_entry(data_dir, &entry, base_url_override).await
}

/// Downloads, SHA-256-verifies, and safely extracts an Oracle Instant Client archive described by
/// `entry` into `<data_dir>/drivers/oracle`.
pub async fn download_oracle_driver_with_entry(
    data_dir: &Path,
    entry: &OracleDriverCatalogEntry,
    base_url_override: Option<&str>,
) -> Result<OracleDriverStatus, DbError> {
    let expected_sha = entry.sha256.trim().to_ascii_lowercase();
    if expected_sha.len() != 64 || !expected_sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(DbError::InvalidConfig(
            "driver catalog entry sha256 must be 64 hex characters".to_owned(),
        ));
    }

    let download_url = match base_url_override {
        Some(base) => format!(
            "{}/{}",
            base.trim_end_matches('/'),
            entry.filename.trim_start_matches('/')
        ),
        None => entry.download_url.clone(),
    };

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(120))
        .build()?;

    let resp = client.get(&download_url).send().await?.error_for_status()?;
    if let Some(len) = resp.content_length()
        && len as usize > MAX_DRIVER_ZIP_BYTES
    {
        return Err(DbError::InvalidConfig(format!(
            "Oracle driver archive exceeds max allowed size ({len} > {MAX_DRIVER_ZIP_BYTES} bytes)"
        )));
    }

    let bytes = resp.bytes().await?;
    if bytes.len() > MAX_DRIVER_ZIP_BYTES {
        return Err(DbError::InvalidConfig(format!(
            "Oracle driver archive exceeds max allowed size ({} > {MAX_DRIVER_ZIP_BYTES} bytes)",
            bytes.len()
        )));
    }

    let actual_sha = hex::encode(Sha256::digest(&bytes));
    if actual_sha != expected_sha {
        return Err(DbError::DriverChecksumMismatch {
            expected: expected_sha,
            actual: actual_sha,
        });
    }

    let install_dir = oracle_driver_dir(data_dir);
    let parent_dir = install_dir
        .parent()
        .ok_or_else(|| DbError::InvalidConfig("invalid driver install directory".to_owned()))?;
    fs::create_dir_all(parent_dir)?;

    let staging_dir = parent_dir.join(format!(
        "oracle.staging.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&staging_dir)?;

    let extract_res = (|| -> Result<(), DbError> {
        extract_zip_hardened(&bytes, &staging_dir)?;
        let manifest = InstalledDriverManifest {
            platform: entry.platform.as_str().to_owned(),
            version: entry.version.clone(),
            filename: entry.filename.clone(),
            sha256: actual_sha.clone(),
            installed_at: now_utc_rfc3339(),
        };
        let manifest_json = serde_json::to_vec_pretty(&manifest)
            .map_err(|err| DbError::Serialization(err.to_string()))?;
        fs::write(staging_dir.join(MANIFEST_FILE_NAME), manifest_json)?;
        Ok(())
    })();

    if let Err(err) = extract_res {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    let backup_dir = parent_dir.join(format!("oracle.prev.{}", std::process::id()));
    if backup_dir.exists() {
        let _ = fs::remove_dir_all(&backup_dir);
    }
    if install_dir.exists() {
        fs::rename(&install_dir, &backup_dir)?;
    }

    if let Err(err) = fs::rename(&staging_dir, &install_dir) {
        if backup_dir.exists() {
            let _ = fs::rename(&backup_dir, &install_dir);
        }
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err.into());
    }

    if backup_dir.exists() {
        let _ = fs::remove_dir_all(&backup_dir);
    }

    Ok(driver_status(data_dir))
}

fn extract_zip_hardened(zip_bytes: &[u8], dest_dir: &Path) -> Result<(), DbError> {
    let cursor = std::io::Cursor::new(zip_bytes);
    let mut archive = ZipArchive::new(cursor)?;

    if archive.len() > MAX_EXTRACTED_FILES {
        return Err(DbError::InvalidConfig(format!(
            "driver zip contains too many entries ({} > {MAX_EXTRACTED_FILES})",
            archive.len()
        )));
    }

    let mut total_bytes: u64 = 0;
    // Instant Client archives ship version aliases as symlinks (`libclntsh.so -> libclntsh.so.23.1`).
    // Only same-directory links to a plain file name are accepted; they are created after all
    // regular files exist.
    let mut links: Vec<(PathBuf, String)> = Vec::new();

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let raw_name = entry.name().to_owned();

        if raw_name.contains('\0') {
            return Err(DbError::InvalidConfig(
                "zip entry name contains NUL byte".to_owned(),
            ));
        }
        let is_link = is_zip_symlink(&entry);

        let enclosed = entry.enclosed_name().ok_or_else(|| {
            DbError::InvalidConfig(format!(
                "refusing unsafe zip path '{raw_name}' (path traversal or absolute path)"
            ))
        })?;
        for comp in enclosed.components() {
            match comp {
                Component::Normal(_) | Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(DbError::InvalidConfig(format!(
                        "refusing unsafe path component in '{raw_name}'"
                    )));
                }
            }
        }

        let target_path = dest_dir.join(enclosed);
        if is_link {
            let mut link_target = String::new();
            entry
                .by_ref()
                .take(256)
                .read_to_string(&mut link_target)
                .map_err(|_| {
                    DbError::InvalidConfig(format!("unreadable symlink entry '{raw_name}'"))
                })?;
            if !is_safe_sibling_name(&link_target) {
                return Err(DbError::InvalidConfig(format!(
                    "refusing symlink entry '{raw_name}' pointing outside its directory"
                )));
            }
            links.push((target_path, link_target));
            continue;
        }
        if entry.is_dir() {
            fs::create_dir_all(&target_path)?;
            continue;
        }

        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut out_file = File::create(&target_path)?;
        let mut buf = [0u8; 32 * 1024];
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total_bytes = total_bytes.saturating_add(n as u64);
            if total_bytes > MAX_EXTRACTED_BYTES {
                return Err(DbError::InvalidConfig(format!(
                    "driver archive exceeds maximum extracted size ({MAX_EXTRACTED_BYTES} bytes)"
                )));
            }
            out_file.write_all(&buf[..n])?;
        }
        out_file.sync_all()?;

        #[cfg(unix)]
        if let Some(mode) = entry.unix_mode() {
            use std::os::unix::fs::PermissionsExt;
            // Strip setuid/setgid/sticky bits and keep standard rwx/r-x bits.
            let sanitized = mode & 0o755;
            if sanitized != 0 {
                let _ = fs::set_permissions(&target_path, fs::Permissions::from_mode(sanitized));
            }
        }
    }

    // Links may point at other links, so resolve in passes until nothing more can be created.
    // Dangling aliases are skipped rather than created.
    let mut pending = links;
    loop {
        let before = pending.len();
        let mut still_pending = Vec::new();
        for (link_path, target_name) in pending {
            let parent = link_path.parent().unwrap_or(dest_dir);
            if !parent.join(&target_name).is_file() {
                still_pending.push((link_path, target_name));
                continue;
            }
            let _ = fs::remove_file(&link_path);
            #[cfg(unix)]
            std::os::unix::fs::symlink(&target_name, &link_path)?;
            #[cfg(not(unix))]
            fs::copy(parent.join(&target_name), &link_path).map(|_| ())?;
        }
        if still_pending.is_empty() || still_pending.len() == before {
            break;
        }
        pending = still_pending;
    }

    Ok(())
}

/// A symlink target is safe when it names a sibling file: no separators, no `..`, not empty.
fn is_safe_sibling_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 256
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', '\0'])
}

fn is_zip_symlink<R: Read>(entry: &zip::read::ZipFile<'_, R>) -> bool {
    if entry.is_symlink() {
        return true;
    }
    if let Some(mode) = entry.unix_mode() {
        // S_IFMT = 0o170000, S_IFLNK = 0o120000
        return (mode & 0o170_000) == 0o120_000;
    }
    false
}

fn detect_installed_library(install_dir: &Path, platform: Option<HostPlatform>) -> Option<PathBuf> {
    if !install_dir.is_dir() {
        return None;
    }
    let prefixes = match platform {
        Some(p) => p.runtime_library_prefixes(),
        None => &["libclntsh.so", "libclntsh.dylib", "oci.dll"][..],
    };
    find_matching_library_in_dir(install_dir, prefixes, 0)
}

fn find_matching_library_in_dir(dir: &Path, prefixes: &[&str], depth: usize) -> Option<PathBuf> {
    if depth > 2 {
        return None;
    }
    let entries = fs::read_dir(dir).ok()?;
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let lower = name.to_ascii_lowercase();
                if prefixes.iter().any(|pref| lower.starts_with(pref)) {
                    return Some(path);
                }
            }
        } else if path.is_dir() {
            subdirs.push(path);
        }
    }
    subdirs.sort();
    for sub in subdirs {
        if let Some(found) = find_matching_library_in_dir(&sub, prefixes, depth + 1) {
            return Some(found);
        }
    }
    None
}

fn read_driver_manifest(install_dir: &Path) -> Option<InstalledDriverManifest> {
    let raw = fs::read(install_dir.join(MANIFEST_FILE_NAME)).ok()?;
    serde_json::from_slice(&raw).ok()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use axum::Router;
    use axum::body::Body;
    use axum::http::{StatusCode, header::CONTENT_TYPE};
    use axum::response::Response;
    use axum::routing::get;
    use tokio::net::TcpListener;
    use zip::write::SimpleFileOptions;

    use super::*;

    fn build_test_driver_zip(lib_name: &str, contents: &[u8]) -> (Vec<u8>, String) {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().unix_permissions(0o755);
            writer
                .start_file(format!("instantclient_23_6/{lib_name}"), opts)
                .unwrap();
            writer.write_all(contents).unwrap();
            writer.finish().unwrap();
        }
        let bytes = cursor.into_inner();
        let sha = hex::encode(Sha256::digest(&bytes));
        (bytes, sha)
    }

    fn expected_test_lib_name() -> &'static str {
        match HostPlatform::current() {
            Some(HostPlatform::MacosX86_64 | HostPlatform::MacosAarch64) => "libclntsh.dylib.23.1",
            Some(HostPlatform::WindowsX86_64) => "oci.dll",
            _ => "libclntsh.so.23.1",
        }
    }

    async fn spawn_mock_driver_server(
        filename: String,
        payload: Vec<u8>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let route = format!("/{filename}");
        let app = Router::new().route(
            &route,
            get(move || {
                let bytes = payload.clone();
                async move {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/zip")
                        .body(Body::from(bytes))
                        .unwrap()
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), handle)
    }

    #[tokio::test]
    async fn downloads_verifies_sha256_and_extracts_oracle_driver() {
        let tmp = tempfile::tempdir().unwrap();
        let lib_name = expected_test_lib_name();
        let (zip_bytes, sha256) = build_test_driver_zip(lib_name, b"fake-instant-client-so");

        let platform = HostPlatform::current().unwrap_or(HostPlatform::LinuxX86_64);
        let entry = OracleDriverCatalogEntry {
            platform,
            version: "23.6.0.24.10".to_owned(),
            filename: "instantclient-test.zip".to_owned(),
            download_url: "https://download.oracle.com/invalid-not-used.zip".to_owned(),
            sha256: sha256.clone(),
        };

        let before = driver_status(tmp.path());
        assert!(!before.installed);

        let (base_url, server_handle) =
            spawn_mock_driver_server(entry.filename.clone(), zip_bytes).await;

        let status = download_oracle_driver_with_entry(tmp.path(), &entry, Some(&base_url))
            .await
            .expect("driver download should succeed");

        server_handle.abort();

        assert!(status.installed);
        assert_eq!(status.version.as_deref(), Some("23.6.0.24.10"));
        assert_eq!(status.sha256.as_deref(), Some(sha256.as_str()));
        let detected = status
            .detected_library_path
            .as_deref()
            .expect("library path detected");
        assert!(detected.ends_with(lib_name));
        assert!(Path::new(detected).exists());
    }

    fn zip_with_link(link_target: &str) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().unix_permissions(0o755);
            writer
                .start_file("instantclient_23_6/libclntsh.so.23.1", opts)
                .unwrap();
            writer.write_all(b"real-lib").unwrap();
            writer
                .add_symlink("instantclient_23_6/libclntsh.so", link_target, opts)
                .unwrap();
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn extracts_same_directory_library_aliases() {
        let tmp = tempfile::tempdir().unwrap();
        extract_zip_hardened(&zip_with_link("libclntsh.so.23.1"), tmp.path()).unwrap();
        let alias = tmp.path().join("instantclient_23_6/libclntsh.so");
        assert_eq!(fs::read(&alias).unwrap(), b"real-lib");
    }

    #[test]
    fn refuses_symlinks_that_leave_their_directory() {
        for bad in ["../../etc/passwd", "/etc/passwd", "sub/x", ".."] {
            let tmp = tempfile::tempdir().unwrap();
            let err = extract_zip_hardened(&zip_with_link(bad), tmp.path()).unwrap_err();
            assert!(
                err.to_string().contains("outside its directory"),
                "{bad}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_corrupt_sha256_without_installing() {
        let tmp = tempfile::tempdir().unwrap();
        let lib_name = expected_test_lib_name();
        let (zip_bytes, _real_sha) = build_test_driver_zip(lib_name, b"corrupt-or-tampered");

        let platform = HostPlatform::current().unwrap_or(HostPlatform::LinuxX86_64);
        let entry = OracleDriverCatalogEntry {
            platform,
            version: "23.6.0.24.10".to_owned(),
            filename: "instantclient-tampered.zip".to_owned(),
            download_url: "https://download.oracle.com/invalid-not-used.zip".to_owned(),
            sha256: "0".repeat(64),
        };

        let (base_url, server_handle) =
            spawn_mock_driver_server(entry.filename.clone(), zip_bytes).await;

        let err = download_oracle_driver_with_entry(tmp.path(), &entry, Some(&base_url))
            .await
            .expect_err("checksum mismatch must be rejected");
        server_handle.abort();

        assert!(matches!(err, DbError::DriverChecksumMismatch { .. }));
        let after = driver_status(tmp.path());
        assert!(!after.installed);
        assert!(!oracle_driver_dir(tmp.path()).exists());
    }

    #[test]
    fn rejects_zip_path_traversal_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            writer.start_file("../escape.txt", opts).unwrap();
            writer.write_all(b"evil").unwrap();
            writer.finish().unwrap();
        }
        let bytes = cursor.into_inner();
        let err = extract_zip_hardened(&bytes, tmp.path()).expect_err("must reject .. traversal");
        assert!(matches!(err, DbError::InvalidConfig(_)));
    }
}
