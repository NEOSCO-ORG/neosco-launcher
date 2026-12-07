pub mod archive;
pub mod client;
pub mod retention;
pub mod sources;

use axum::http::StatusCode;
use thiserror::Error;

use crate::contracts::ValidationError;
use crate::contracts::release_index::SequenceGuardError;
use crate::crypto::CryptoError;
use crate::observability::live::DiskSpaceError;
use crate::state::StateError;

/// Unified error type returned by release source management, Artifact Keeper client operations,
/// archive verification/extraction, and retention pruning.
#[derive(Debug, Error)]
pub enum ReleaseError {
    #[error("release resource not found: {0}")]
    NotFound(String),

    #[error("release conflict: {0}")]
    Conflict(String),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("state store error: {0}")]
    State(#[from] StateError),

    #[error("HTTP client error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("Artifact Keeper returned HTTP {status}: {message}")]
    UpstreamHttp { status: u16, message: String },

    #[error("Artifact Keeper stored object integrity error (HTTP {status}): {message}")]
    StoredObjectIntegrity { status: u16, message: String },

    #[error("release index sequence regression: last={last}, new={new}")]
    SequenceRegression { last: u64, new: u64 },

    #[error("release index content hash mismatch at sequence {sequence}")]
    SequenceHashMismatch { sequence: u64 },

    #[error("artifact SHA-256 mismatch: expected {expected}, actual {actual}")]
    Sha256Mismatch { expected: String, actual: String },

    #[error(
        "no matching artifact found for component '{component}' on channel '{channel}' ({os}/{arch})"
    )]
    NoMatchingArtifact {
        component: String,
        channel: String,
        os: String,
        arch: String,
    },

    #[error("archive security violation: {0}")]
    ArchiveSecurity(String),

    #[error("invalid archive: {0}")]
    InvalidArchive(String),

    #[error("disk preflight failed: {0}")]
    DiskSpace(#[from] DiskSpaceError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl From<ValidationError> for ReleaseError {
    fn from(err: ValidationError) -> Self {
        Self::Validation(err.to_string())
    }
}

impl From<SequenceGuardError> for ReleaseError {
    fn from(err: SequenceGuardError) -> Self {
        match err {
            SequenceGuardError::Regression { last, new } => Self::SequenceRegression { last, new },
            SequenceGuardError::HashMismatch { sequence } => {
                Self::SequenceHashMismatch { sequence }
            }
        }
    }
}

impl ReleaseError {
    /// Maps this error to an appropriate HTTP status code for API handlers.
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::NotFound(_) | Self::NoMatchingArtifact { .. } => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Validation(_)
            | Self::ArchiveSecurity(_)
            | Self::InvalidArchive(_)
            | Self::SequenceRegression { .. }
            | Self::SequenceHashMismatch { .. }
            | Self::Sha256Mismatch { .. } => StatusCode::BAD_REQUEST,
            Self::StoredObjectIntegrity { .. } | Self::UpstreamHttp { .. } | Self::Http(_) => {
                StatusCode::BAD_GATEWAY
            }
            Self::DiskSpace(_) => StatusCode::INSUFFICIENT_STORAGE,
            Self::Crypto(_) | Self::Database(_) | Self::State(_) | Self::Io(_) | Self::Json(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use sqlx::Row;
    use tokio::net::TcpListener;
    use zip::write::SimpleFileOptions;

    use crate::config::{LauncherConfig, PortRange};
    use crate::contracts::app::{App, AppKind};
    use crate::contracts::environment::{DesiredState, Environment};
    use crate::contracts::release_index::{ArtifactEntry, ReleaseIndex};
    use crate::crypto::{MasterKey, load_or_create_master_key};
    use crate::state::StateStore;

    use super::ReleaseError;
    use super::archive::{
        ExtractionLimits, extract_and_install_artifact, get_active_artifact,
        get_installed_artifact_by_version, get_previous_artifact, list_installed_artifacts,
        mark_artifact_active, record_installed_artifact,
    };
    use super::client::{
        ArtifactKeeperClient, select_release_entry_for_platform, sequence_cursor_key,
        validate_and_advance_sequence,
    };
    use super::retention::prune_retained_artifacts;
    use super::sources::{
        UpsertReleaseSource, delete_release_source, get_default_release_source, get_release_source,
        list_release_sources, test_release_source, upsert_release_source,
    };

    async fn open_test_store(dir: &Path) -> (StateStore, MasterKey) {
        let cfg = LauncherConfig {
            data_dir: dir.to_path_buf(),
            port_range: PortRange::parse("41000-41999").unwrap(),
            port_block_size: 16,
            admin_port_override: None,
        };
        let store = StateStore::open(&cfg).await.expect("open store");
        let key = load_or_create_master_key(dir).expect("master key");
        (store, key)
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn build_valid_tar_gz(dest: &Path, files: &[(&str, &[u8])]) {
        let f = std::fs::File::create(dest).unwrap();
        let enc = GzEncoder::new(f, Compression::default());
        let mut builder = tar::Builder::new(enc);
        for (path, data) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, path, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
    }

    fn build_valid_zip(dest: &Path, files: &[(&str, &[u8])]) {
        let f = std::fs::File::create(dest).unwrap();
        let mut zip = zip::ZipWriter::new(f);
        let opts = SimpleFileOptions::default().unix_permissions(0o755);
        for (path, data) in files {
            zip.start_file(*path, opts).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
    }

    #[tokio::test]
    async fn release_sources_encrypt_token_manage_default_and_block_in_use_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, key) = open_test_store(tmp.path()).await;

        let created = upsert_release_source(
            store.pool(),
            &key,
            &UpsertReleaseSource {
                name: "default".to_owned(),
                url: "https://registry.example.com/".to_owned(),
                repository: Some("client-a".to_owned()),
                read_token: Some("ak-read-secret-123".to_owned()),
                clear_token: false,
                is_default: true,
            },
        )
        .await
        .unwrap();

        assert_eq!(created.name, "default");
        assert_eq!(created.url, "https://registry.example.com");
        assert_eq!(created.repository.as_deref(), Some("client-a"));
        assert!(created.has_token);
        assert!(created.is_default);

        // Summary JSON never contains plaintext or ciphertext token.
        let summary_json = serde_json::to_string(&created).unwrap();
        assert!(!summary_json.contains("ak-read-secret-123"));
        assert!(!summary_json.contains("v1:"));

        // DB row actually stores encrypted v1: ciphertext.
        let raw_enc: String =
            sqlx::query("SELECT encrypted_token FROM release_sources WHERE name = 'default'")
                .fetch_one(store.pool())
                .await
                .unwrap()
                .try_get("encrypted_token")
                .unwrap();
        assert!(raw_enc.starts_with("v1:"));
        assert!(!raw_enc.contains("ak-read-secret-123"));

        // Updating with blank token preserves existing stored token.
        let updated = upsert_release_source(
            store.pool(),
            &key,
            &UpsertReleaseSource {
                name: "default".to_owned(),
                url: "https://registry2.example.com".to_owned(),
                repository: Some("client-a".to_owned()),
                read_token: Some("   ".to_owned()),
                clear_token: false,
                is_default: true,
            },
        )
        .await
        .unwrap();
        assert!(updated.has_token);
        assert_eq!(updated.url, "https://registry2.example.com");

        // Adding a second source as default clears is_default on the first atomically.
        let secondary = upsert_release_source(
            store.pool(),
            &key,
            &UpsertReleaseSource {
                name: "mirror".to_owned(),
                url: "https://mirror.example.com".to_owned(),
                repository: Some("client-b".to_owned()),
                read_token: None,
                clear_token: false,
                is_default: true,
            },
        )
        .await
        .unwrap();
        assert!(secondary.is_default);
        assert!(!secondary.has_token);

        let default_after = get_default_release_source(store.pool())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(default_after.name, "mirror");
        assert!(
            !get_release_source(store.pool(), "default")
                .await
                .unwrap()
                .unwrap()
                .is_default
        );
        assert_eq!(list_release_sources(store.pool()).await.unwrap().len(), 2);

        // App referencing "mirror" blocks deletion with 409 Conflict.
        store
            .create_environment(&Environment {
                schema_version: "1".to_owned(),
                slug: "prod".to_owned(),
                alias: None,
                display_name: None,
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
        store
            .create_app(&App {
                id: "app-api".to_owned(),
                environment: "prod".to_owned(),
                name: "api".to_owned(),
                alias: None,
                display_name: None,
                domains: vec![],
                kind: AppKind::Process,
                provider: None,
                settings: json!({ "releaseSource": "mirror" }),
                desired_state: DesiredState::Stopped,
                public_status_visible: true,
                canonical_domain_only: false,
                created_at: "2026-12-01T00:00:00Z".to_owned(),
                updated_at: "2026-12-01T00:00:00Z".to_owned(),
            })
            .await
            .unwrap();

        let del_err = delete_release_source(store.pool(), "mirror")
            .await
            .expect_err("in-use source must fail");
        assert!(matches!(del_err, ReleaseError::Conflict(_)));
        assert_eq!(del_err.status_code(), StatusCode::CONFLICT);

        // Unused source can be deleted cleanly.
        assert!(
            delete_release_source(store.pool(), "default")
                .await
                .unwrap()
        );
        assert!(
            get_release_source(store.pool(), "default")
                .await
                .unwrap()
                .is_none()
        );

        store.close().await;
    }

    #[derive(Clone)]
    struct MockRegistryState {
        expected_token: String,
        index_bytes: Arc<tokio::sync::RwLock<Vec<u8>>>,
        artifact_bytes: Arc<tokio::sync::RwLock<Vec<u8>>>,
        integrity_error_mode: Arc<AtomicUsize>,
    }

    async fn mock_index_handler(
        State(st): State<MockRegistryState>,
        headers: HeaderMap,
    ) -> impl IntoResponse {
        let auth = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        if auth != Some(&format!("Bearer {}", st.expected_token)) {
            return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
        }
        if st.integrity_error_mode.load(Ordering::Acquire) == 1 {
            return (
                StatusCode::BAD_GATEWAY,
                r#"{"code":"STORED_OBJECT_INTEGRITY","message":"object digest mismatch in storage"}"#,
            )
                .into_response();
        }
        let body = st.index_bytes.read().await.clone();
        (StatusCode::OK, body).into_response()
    }

    async fn mock_download_handler(
        State(st): State<MockRegistryState>,
        headers: HeaderMap,
    ) -> impl IntoResponse {
        let auth = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        if auth != Some(&format!("Bearer {}", st.expected_token)) {
            return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
        }
        if st.integrity_error_mode.load(Ordering::Acquire) == 2 {
            return (
                StatusCode::BAD_GATEWAY,
                r#"{"code":"STORED_OBJECT_INTEGRITY","message":"corrupt blob chunk"}"#,
            )
                .into_response();
        }
        let body = st.artifact_bytes.read().await.clone();
        (StatusCode::OK, body).into_response()
    }

    #[tokio::test]
    async fn client_fetches_selects_enforces_sequence_handles_502_and_verifies_sha256() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, key) = open_test_store(tmp.path()).await;

        let archive_path = tmp.path().join("sample.tar.gz");
        build_valid_tar_gz(
            &archive_path,
            &[
                ("bin/app", b"#!/bin/sh\necho hi\n"),
                (
                    "neosco-app.json",
                    br#"{"schemaVersion":1,"kind":"process","executable":"bin/app"}"#,
                ),
            ],
        );
        let archive_bytes = std::fs::read(&archive_path).unwrap();
        let archive_sha = sha256_hex(&archive_bytes);

        let index_v1 = ReleaseIndex {
            schema_version: 1,
            channel: "stable".to_owned(),
            sequence: 10,
            generated_at: "2026-12-01T00:00:00Z".to_owned(),
            artifacts: vec![
                ArtifactEntry {
                    component: "backend-api".to_owned(),
                    version: "1.2.0".to_owned(),
                    os: "any".to_owned(),
                    arch: "any".to_owned(),
                    path: "backend-api/1.2.0/app-any.tar.gz".to_owned(),
                    sha256: archive_sha.clone(),
                    size: archive_bytes.len() as u64,
                },
                ArtifactEntry {
                    component: "backend-api".to_owned(),
                    version: "1.2.0".to_owned(),
                    os: "linux".to_owned(),
                    arch: "x86_64".to_owned(),
                    path: "backend-api/1.2.0/app-linux-x86_64.tar.gz".to_owned(),
                    sha256: archive_sha.clone(),
                    size: archive_bytes.len() as u64,
                },
                ArtifactEntry {
                    component: "backend-api".to_owned(),
                    version: "1.3.0-rc.1".to_owned(),
                    os: "linux".to_owned(),
                    arch: "x86_64".to_owned(),
                    path: "backend-api/1.3.0-rc.1/app.tar.gz".to_owned(),
                    sha256: archive_sha.clone(),
                    size: archive_bytes.len() as u64,
                },
            ],
        };
        let index_v1_bytes = serde_json::to_vec(&index_v1).unwrap();

        let state = MockRegistryState {
            expected_token: "test-read-token".to_owned(),
            index_bytes: Arc::new(tokio::sync::RwLock::new(index_v1_bytes.clone())),
            artifact_bytes: Arc::new(tokio::sync::RwLock::new(archive_bytes.clone())),
            integrity_error_mode: Arc::new(AtomicUsize::new(0)),
        };

        let app = Router::new()
            .route(
                "/api/v1/repositories/client-a/download/stable/index.json",
                get(mock_index_handler),
            )
            .route(
                "/api/v1/repositories/client-a/download/backend-api/1.2.0/app-linux-x86_64.tar.gz",
                get(mock_download_handler),
            )
            .with_state(state.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let base_url = format!("http://127.0.0.1:{}", addr.port());
        upsert_release_source(
            store.pool(),
            &key,
            &UpsertReleaseSource {
                name: "default".to_owned(),
                url: base_url.clone(),
                repository: Some("client-a".to_owned()),
                read_token: Some("test-read-token".to_owned()),
                clear_token: false,
                is_default: true,
            },
        )
        .await
        .unwrap();

        // test_release_source succeeds and detects sequence 10.
        let test_res = test_release_source(store.pool(), &key, "default", Some("stable"), None)
            .await
            .unwrap();
        assert!(test_res.reachable);
        assert!(test_res.authenticated);
        assert_eq!(test_res.status_code, 200);
        assert_eq!(test_res.sequence, Some(10));

        let client = ArtifactKeeperClient::new().unwrap();
        let fetched = client
            .fetch_release_index(
                &base_url,
                Some("client-a"),
                Some("test-read-token"),
                "stable",
            )
            .await
            .unwrap();

        // Selection ignores 1.3.0-rc.1 on stable and prefers exact linux/x86_64 over any/any.
        let chosen = select_release_entry_for_platform(
            &fetched.index,
            "my-api",
            Some("backend-api"),
            "linux",
            "x86_64",
            None,
            "stable",
        )
        .unwrap();
        assert_eq!(chosen.version, "1.2.0");
        assert_eq!(chosen.os, "linux");

        // Sequence guard accepts initial seq 10, accepts equal seq 10 with same hash.
        let cursor = sequence_cursor_key(Some("client-a"), "stable");
        validate_and_advance_sequence(
            store.pool(),
            "default",
            &cursor,
            fetched.index.sequence,
            &fetched.content_sha256,
        )
        .await
        .unwrap();
        validate_and_advance_sequence(
            store.pool(),
            "default",
            &cursor,
            10,
            &fetched.content_sha256,
        )
        .await
        .unwrap();

        // Sequence guard rejects equal seq 10 with tampered hash, and rejects lower seq 9.
        assert!(matches!(
            validate_and_advance_sequence(
                store.pool(),
                "default",
                &cursor,
                10,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            )
            .await,
            Err(ReleaseError::SequenceHashMismatch { sequence: 10 })
        ));
        assert!(matches!(
            validate_and_advance_sequence(
                store.pool(),
                "default",
                &cursor,
                9,
                &fetched.content_sha256
            )
            .await,
            Err(ReleaseError::SequenceRegression { last: 10, new: 9 })
        ));

        // 502 STORED_OBJECT_INTEGRITY on index fetch.
        state.integrity_error_mode.store(1, Ordering::Release);
        let integrity_err = client
            .fetch_release_index(
                &base_url,
                Some("client-a"),
                Some("test-read-token"),
                "stable",
            )
            .await
            .expect_err("expected integrity error");
        assert!(matches!(
            integrity_err,
            ReleaseError::StoredObjectIntegrity { status: 502, .. }
        ));
        state.integrity_error_mode.store(0, Ordering::Release);

        // Streaming SHA-256 verification succeeds for valid bytes.
        let dl_path = tmp.path().join("downloads/app.tar.gz");
        let downloaded = client
            .download_and_verify_artifact(
                &base_url,
                Some("client-a"),
                Some("test-read-token"),
                chosen,
                &dl_path,
            )
            .await
            .unwrap();
        assert_eq!(downloaded.sha256, archive_sha);
        assert!(dl_path.exists());

        // 502 STORED_OBJECT_INTEGRITY on download.
        state.integrity_error_mode.store(2, Ordering::Release);
        let dl_integrity_err = client
            .download_and_verify_artifact(
                &base_url,
                Some("client-a"),
                Some("test-read-token"),
                chosen,
                &tmp.path().join("downloads/fail-502.tar.gz"),
            )
            .await
            .expect_err("expected 502 integrity");
        assert!(matches!(
            dl_integrity_err,
            ReleaseError::StoredObjectIntegrity { status: 502, .. }
        ));
        state.integrity_error_mode.store(0, Ordering::Release);

        // Corrupt artifact payload triggers SHA-256 mismatch and leaves no target file.
        *state.artifact_bytes.write().await = b"corrupted-archive-payload".to_vec();
        let bad_dl_path = tmp.path().join("downloads/corrupt.tar.gz");
        let sha_err = client
            .download_and_verify_artifact(
                &base_url,
                Some("client-a"),
                Some("test-read-token"),
                chosen,
                &bad_dl_path,
            )
            .await
            .expect_err("expected sha mismatch");
        assert!(matches!(sha_err, ReleaseError::Sha256Mismatch { .. }));
        assert!(!bad_dl_path.exists());

        server_task.abort();
        store.close().await;
    }

    #[test]
    fn archive_extracts_tar_gz_and_zip_and_rejects_traversal_symlinks_and_zip_bombs() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Valid tar.gz installs into <data>/artifacts/<app>/<version>.
        let good_tar = tmp.path().join("good.tar.gz");
        build_valid_tar_gz(
            &good_tar,
            &[
                ("bin/server", b"binary-content"),
                (
                    "neosco-app.json",
                    br#"{"schemaVersion":1,"kind":"process","executable":"bin/server","dataSchemaVersion":2}"#,
                ),
            ],
        );
        let installed = extract_and_install_artifact(
            tmp.path(),
            "app-1",
            "1.0.0",
            &good_tar,
            ExtractionLimits::default(),
        )
        .unwrap();
        assert_eq!(
            installed.install_dir,
            tmp.path().join("artifacts/app-1/1.0.0")
        );
        assert_eq!(installed.data_schema_version.as_deref(), Some("2"));
        assert!(installed.install_dir.join("bin/server").exists());

        // 2. Valid zip installs cleanly.
        let good_zip = tmp.path().join("good.zip");
        build_valid_zip(
            &good_zip,
            &[
                ("dist/index.html", b"<html><body>Hello</body></html>"),
                (
                    "neosco-app.json",
                    br#"{"schemaVersion":1,"kind":"static","root":"dist"}"#,
                ),
            ],
        );
        let zip_installed = extract_and_install_artifact(
            tmp.path(),
            "app-2",
            "2.0.0",
            &good_zip,
            ExtractionLimits::default(),
        )
        .unwrap();
        assert!(zip_installed.install_dir.join("dist/index.html").exists());

        // 3. Reject tar.gz symlink escape.
        let symlink_tar = tmp.path().join("symlink.tar.gz");
        {
            let f = std::fs::File::create(&symlink_tar).unwrap();
            let enc = GzEncoder::new(f, Compression::default());
            let mut builder = tar::Builder::new(enc);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_cksum();
            builder
                .append_link(&mut header, "escape", "../../etc/passwd")
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        assert!(matches!(
            extract_and_install_artifact(
                tmp.path(),
                "app-bad",
                "1.0.0",
                &symlink_tar,
                ExtractionLimits::default()
            ),
            Err(ReleaseError::ArchiveSecurity(_))
        ));

        // 4. Reject tar.gz hardlink.
        let hardlink_tar = tmp.path().join("hardlink.tar.gz");
        {
            let f = std::fs::File::create(&hardlink_tar).unwrap();
            let enc = GzEncoder::new(f, Compression::default());
            let mut builder = tar::Builder::new(enc);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Link);
            header.set_size(0);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_link(&mut header, "hl", "/etc/hosts")
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        assert!(matches!(
            extract_and_install_artifact(
                tmp.path(),
                "app-bad",
                "1.0.1",
                &hardlink_tar,
                ExtractionLimits::default()
            ),
            Err(ReleaseError::ArchiveSecurity(_))
        ));

        // 5. Reject zip path traversal, absolute path, and Windows drive prefix.
        for evil_name in ["../escape.txt", "/abs/path.txt", "C:\\Windows\\evil.dll"] {
            let evil_zip = tmp.path().join("evil.zip");
            build_valid_zip(&evil_zip, &[(evil_name, b"nope")]);
            assert!(
                matches!(
                    extract_and_install_artifact(
                        tmp.path(),
                        "app-bad",
                        "1.0.2",
                        &evil_zip,
                        ExtractionLimits::default()
                    ),
                    Err(ReleaseError::ArchiveSecurity(_))
                ),
                "expected ArchiveSecurity for '{evil_name}'"
            );
        }

        // 6. Reject zip symlink created with add_symlink.
        let zip_symlink = tmp.path().join("zip-symlink.zip");
        {
            let f = std::fs::File::create(&zip_symlink).unwrap();
            let mut zip = zip::ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            zip.add_symlink("link", "/etc/passwd", opts).unwrap();
            zip.finish().unwrap();
        }
        assert!(matches!(
            extract_and_install_artifact(
                tmp.path(),
                "app-bad",
                "1.0.3",
                &zip_symlink,
                ExtractionLimits::default()
            ),
            Err(ReleaseError::ArchiveSecurity(_))
        ));

        // 7. Zip-bomb limits: max_files and max_total_bytes.
        let bomb_zip = tmp.path().join("bomb.zip");
        build_valid_zip(
            &bomb_zip,
            &[
                ("a.txt", &[b'A'; 512]),
                ("b.txt", &[b'B'; 512]),
                ("c.txt", &[b'C'; 512]),
            ],
        );
        assert!(matches!(
            extract_and_install_artifact(
                tmp.path(),
                "app-bad",
                "1.0.4",
                &bomb_zip,
                ExtractionLimits {
                    max_files: 2,
                    max_total_bytes: 100_000,
                    max_single_file_bytes: 100_000,
                }
            ),
            Err(ReleaseError::ArchiveSecurity(_))
        ));
        assert!(matches!(
            extract_and_install_artifact(
                tmp.path(),
                "app-bad",
                "1.0.5",
                &bomb_zip,
                ExtractionLimits {
                    max_files: 100,
                    max_total_bytes: 1024,
                    max_single_file_bytes: 1024,
                }
            ),
            Err(ReleaseError::ArchiveSecurity(_))
        ));
    }

    #[tokio::test]
    async fn installed_artifacts_crud_and_retention_never_deletes_active_or_previous() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, _key) = open_test_store(tmp.path()).await;

        store
            .create_environment(&Environment {
                schema_version: "1".to_owned(),
                slug: "prod".to_owned(),
                alias: None,
                display_name: None,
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
        store
            .create_app(&App {
                id: "app-web".to_owned(),
                environment: "prod".to_owned(),
                name: "web".to_owned(),
                alias: None,
                display_name: None,
                domains: vec![],
                kind: AppKind::Static,
                provider: None,
                settings: json!({}),
                desired_state: DesiredState::Stopped,
                public_status_visible: true,
                canonical_domain_only: false,
                created_at: "2026-12-01T00:00:00Z".to_owned(),
                updated_at: "2026-12-01T00:00:00Z".to_owned(),
            })
            .await
            .unwrap();

        let versions = ["1.0.0", "1.1.0", "1.2.0", "1.3.0"];
        for v in versions {
            let dir = tmp.path().join("artifacts/app-web").join(v);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("marker.txt"), v.as_bytes()).unwrap();
            record_installed_artifact(
                store.pool(),
                "app-web",
                v,
                "web",
                &sha256_hex(v.as_bytes()),
                &dir,
                Some("1"),
                false,
            )
            .await
            .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        // Mark 1.3.0 active; 1.2.0 is the immediate rollback candidate.
        mark_artifact_active(store.pool(), "app-web", "1.3.0")
            .await
            .unwrap();

        let active = get_active_artifact(store.pool(), "app-web")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(active.version, "1.3.0");
        let prev = get_previous_artifact(store.pool(), "app-web")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(prev.version, "1.2.0");

        // Prune with retain_count = 1: must STILL keep both active (1.3.0) and previous (1.2.0)!
        let report = prune_retained_artifacts(store.pool(), "app-web", 1)
            .await
            .unwrap();
        assert!(report.kept_versions.contains(&"1.3.0".to_owned()));
        assert!(report.kept_versions.contains(&"1.2.0".to_owned()));
        assert_eq!(report.deleted_versions.len(), 2);
        assert!(tmp.path().join("artifacts/app-web/1.3.0").exists());
        assert!(tmp.path().join("artifacts/app-web/1.2.0").exists());
        assert!(!tmp.path().join("artifacts/app-web/1.0.0").exists());
        assert!(!tmp.path().join("artifacts/app-web/1.1.0").exists());

        assert!(
            get_installed_artifact_by_version(store.pool(), "app-web", "1.0.0")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            list_installed_artifacts(store.pool(), "app-web")
                .await
                .unwrap()
                .len(),
            2
        );

        store.close().await;
    }
}
