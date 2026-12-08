pub mod audit;
pub mod backup;
mod db;
pub mod error;
pub mod models;
pub mod store;

pub use backup::{
    RUNTIME_JSON_FILE_NAME, STATE_DB_FILE_NAME, ensure_engine_not_running, is_pid_alive,
    read_runtime_json, remove_runtime_json, restore_recovery_bundle, rotate_master_key,
    runtime_json_path, state_db_path, write_runtime_json,
};
pub use error::StateError;
pub use models::{
    AuditEntry, PortBlock, RuntimeInfo, SecretMeta, SettingRecord, SettingSource, now_utc_rfc3339,
};
pub use store::{StateStore, reset_all_settings_in_pool, reset_setting_in_pool};

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use serde_json::json;
    use sqlx::Row;

    use crate::config::{LauncherConfig, PortRange};
    use crate::contracts::app::{App, AppKind};
    use crate::contracts::environment::{DesiredState, Environment, EnvironmentDoc};
    use crate::contracts::maintenance::{AppMaintenance, MaintenanceWindow};
    #[cfg(unix)]
    use crate::crypto::MASTER_KEY_FILE_NAME;
    use crate::crypto::{load_or_create_master_key, open_str};

    use super::*;

    fn test_config(data_dir: &Path, range: &str, block_size: u16) -> LauncherConfig {
        LauncherConfig {
            data_dir: data_dir.to_path_buf(),
            port_range: PortRange::parse(range).expect("valid range"),
            port_block_size: block_size,
            admin_port_override: None,
        }
    }

    fn sample_env(slug: &str, alias: Option<&str>, domains: Vec<&str>) -> Environment {
        Environment {
            schema_version: "1".to_owned(),
            slug: slug.to_owned(),
            alias: alias.map(str::to_owned),
            display_name: Some(format!("Env {slug}")),
            group: Some("production".to_owned()),
            domains: domains.into_iter().map(str::to_owned).collect(),
            default_app: None,
            channel: "stable".to_owned(),
            canonical_domain_only: false,
            public_status_visible: true,
            desired_state: DesiredState::Stopped,
        }
    }

    fn sample_app(
        id: &str,
        env_slug: &str,
        name: &str,
        alias: Option<&str>,
        kind: AppKind,
        domains: Vec<&str>,
    ) -> App {
        App {
            id: id.to_owned(),
            environment: env_slug.to_owned(),
            name: name.to_owned(),
            alias: alias.map(str::to_owned),
            display_name: Some(format!("App {name}")),
            domains: domains.into_iter().map(str::to_owned).collect(),
            kind,
            provider: if kind == AppKind::Database {
                Some("postgresql".to_owned())
            } else {
                None
            },
            settings: json!({}),
            desired_state: DesiredState::Stopped,
            public_status_visible: true,
            canonical_domain_only: false,
            created_at: "2026-12-01T00:00:00Z".to_owned(),
            updated_at: "2026-12-01T00:00:00Z".to_owned(),
        }
    }

    #[tokio::test]
    async fn opens_wal_mode_foreign_keys_and_migrates() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(&test_config(tmp.path(), "41000-41999", 16))
            .await
            .expect("open state store");

        let mode: String = sqlx::query_scalar("PRAGMA journal_mode;")
            .fetch_one(store.pool())
            .await
            .expect("journal_mode");
        assert_eq!(mode.to_ascii_lowercase(), "wal");

        let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys;")
            .fetch_one(store.pool())
            .await
            .expect("foreign_keys");
        assert_eq!(fk, 1);

        let auto_vacuum: i64 = sqlx::query_scalar("PRAGMA auto_vacuum;")
            .fetch_one(store.pool())
            .await
            .expect("auto_vacuum");
        assert_eq!(auto_vacuum, 2);

        store.check_ready().await.expect("ready");
        store.close().await;
    }

    #[tokio::test]
    async fn settings_precedence_and_reset() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(&test_config(tmp.path(), "41000-41999", 16))
            .await
            .expect("open");

        store
            .seed_setting_from_env("publicAdminUi", json!(true))
            .await
            .expect("seed 1");
        let rec = store
            .get_setting("publicAdminUi")
            .await
            .expect("get")
            .expect("exists");
        assert_eq!(rec.source, SettingSource::EnvSeed);
        assert_eq!(rec.value, json!(true));

        // Env seed updates an existing env_seed row.
        store
            .seed_setting_from_env("publicAdminUi", json!(false))
            .await
            .expect("re-seed");
        assert_eq!(
            store
                .get_setting("publicAdminUi")
                .await
                .unwrap()
                .unwrap()
                .value,
            json!(false)
        );

        // User override wins over subsequent env seeding.
        store
            .set_user_setting("publicAdminUi", json!(true))
            .await
            .expect("set user");
        store
            .seed_setting_from_env("publicAdminUi", json!(false))
            .await
            .expect("seed blocked by user");
        let after = store.get_setting("publicAdminUi").await.unwrap().unwrap();
        assert_eq!(after.source, SettingSource::User);
        assert_eq!(after.value, json!(true));

        // Additional env_seed and user settings.
        store
            .seed_setting_from_env("auditRetentionDays", json!(90))
            .await
            .unwrap();
        store
            .set_user_setting("statusTitle", json!("Custom"))
            .await
            .unwrap();

        // Resetting a single user setting deletes only that user override.
        assert!(store.reset_setting("publicAdminUi").await.unwrap());
        assert!(store.get_setting("publicAdminUi").await.unwrap().is_none());
        assert!(!store.reset_setting("auditRetentionDays").await.unwrap());
        assert!(
            store
                .get_setting("auditRetentionDays")
                .await
                .unwrap()
                .is_some()
        );

        // Resetting all deletes remaining user overrides while preserving env_seed rows.
        assert_eq!(store.reset_all_settings().await.unwrap(), 1);
        assert!(store.get_setting("statusTitle").await.unwrap().is_none());
        assert!(
            store
                .get_setting("auditRetentionDays")
                .await
                .unwrap()
                .is_some()
        );

        store.close().await;
    }

    #[tokio::test]
    async fn env_and_app_crud_uniqueness_and_database_constraints() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(&test_config(tmp.path(), "41000-41999", 16))
            .await
            .expect("open");

        let env1 = store
            .create_environment(&sample_env(
                "site-prod",
                Some("prod"),
                vec!["prod.example.com"],
            ))
            .await
            .expect("create env1");
        assert_eq!(env1.alias.as_deref(), Some("prod"));

        // Duplicate alias across environments rejected.
        let dup_alias = sample_env("site-stage", Some("prod"), vec![]);
        assert!(matches!(
            store.create_environment(&dup_alias).await,
            Err(StateError::Conflict(_))
        ));

        // Duplicate domain across environments rejected.
        let dup_domain_env = sample_env("site-stage", Some("stage"), vec!["prod.example.com"]);
        assert!(matches!(
            store.create_environment(&dup_domain_env).await,
            Err(StateError::Conflict(_))
        ));

        let _env2 = store
            .create_environment(&sample_env("site-stage", None, vec!["stage.example.com"]))
            .await
            .expect("create env2");

        // App cannot reuse domain already bound to env1.
        let app_dup_domain = sample_app(
            "app-1",
            "site-stage",
            "web",
            None,
            AppKind::Process,
            vec!["prod.example.com"],
        );
        assert!(matches!(
            store.create_app(&app_dup_domain).await,
            Err(StateError::Conflict(_))
        ));

        // Create valid process and database apps.
        let web = store
            .create_app(&sample_app(
                "app-web",
                "site-prod",
                "web",
                Some("portal"),
                AppKind::Process,
                vec!["app.example.com"],
            ))
            .await
            .expect("create web");
        assert_eq!(web.alias.as_deref(), Some("portal"));

        let db = store
            .create_app(&sample_app(
                "app-db",
                "site-prod",
                "primary-db",
                None,
                AppKind::Database,
                vec![],
            ))
            .await
            .expect("create db");
        assert_eq!(db.kind, AppKind::Database);

        // App alias collision within same environment rejected.
        let dup_app_alias = sample_app(
            "app-2",
            "site-prod",
            "other",
            Some("portal"),
            AppKind::Static,
            vec![],
        );
        assert!(matches!(
            store.create_app(&dup_app_alias).await,
            Err(StateError::Conflict(_))
        ));

        // Another app cannot claim web's domain even in another environment.
        let cross_env_dup_domain = sample_app(
            "app-3",
            "site-stage",
            "web",
            None,
            AppKind::Process,
            vec!["app.example.com"],
        );
        assert!(matches!(
            store.create_app(&cross_env_dup_domain).await,
            Err(StateError::Conflict(_))
        ));

        // Database app cannot bind domains.
        let db_with_domain = sample_app(
            "app-db2",
            "site-prod",
            "db2",
            None,
            AppKind::Database,
            vec!["db.example.com"],
        );
        assert!(matches!(
            store.create_app(&db_with_domain).await,
            Err(StateError::Validation(_))
        ));

        // Database app cannot be environment defaultApp.
        let mut bad_doc = EnvironmentDoc::from(env1.clone());
        bad_doc.default_app = Some("primary-db".to_owned());
        assert!(matches!(
            store.update_environment(&bad_doc).await,
            Err(StateError::Validation(_))
        ));

        // Valid defaultApp update succeeds and preserves desired_state.
        store
            .set_environment_desired_state("site-prod", DesiredState::Running)
            .await
            .unwrap();
        let mut good_doc = EnvironmentDoc::from(env1);
        good_doc.default_app = Some("web".to_owned());
        let updated_env = store.update_environment(&good_doc).await.unwrap();
        assert_eq!(updated_env.default_app.as_deref(), Some("web"));
        assert_eq!(updated_env.desired_state, DesiredState::Running);

        // Maintenance windows and app maintenance (rejected for DB apps).
        let mw = MaintenanceWindow {
            id: "mw-1".to_owned(),
            starts_at: "2026-12-07T01:00:00Z".to_owned(),
            ends_at: "2026-12-07T02:00:00Z".to_owned(),
            message: Some("Upgrade".to_owned()),
            allowed_ips: vec!["10.0.0.0/8".to_owned()],
        };
        store
            .create_maintenance_window("site-prod", &mw)
            .await
            .unwrap();
        assert_eq!(
            store.list_maintenance_windows("site-prod").await.unwrap(),
            vec![mw]
        );

        let app_maint = AppMaintenance {
            enabled: true,
            message: Some("Back soon".to_owned()),
            retry_after_seconds: 120,
            starts_at: None,
            ends_at: None,
            allowed_ips: vec![],
        };
        assert!(
            store
                .set_app_maintenance("site-prod", "primary-db", &app_maint)
                .await
                .is_err()
        );
        store
            .set_app_maintenance("site-prod", "web", &app_maint)
            .await
            .unwrap();
        assert_eq!(
            store.get_app_maintenance("site-prod", "web").await.unwrap(),
            Some(app_maint)
        );

        store.close().await;
    }

    #[tokio::test]
    async fn two_level_desired_state_preserves_app_states() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(&test_config(tmp.path(), "41000-41999", 16))
            .await
            .expect("open");

        store
            .create_environment(&sample_env("prod", None, vec![]))
            .await
            .unwrap();
        store
            .create_app(&sample_app(
                "a1",
                "prod",
                "api",
                None,
                AppKind::Process,
                vec![],
            ))
            .await
            .unwrap();
        store
            .create_app(&sample_app(
                "a2",
                "prod",
                "worker",
                None,
                AppKind::Process,
                vec![],
            ))
            .await
            .unwrap();

        // Starting an app while env is STOPPED returns Conflict.
        let err = store
            .set_app_desired_state("prod", "api", DesiredState::Running)
            .await
            .expect_err("must conflict while env stopped");
        assert!(matches!(err, StateError::Conflict(_)));

        // Start environment, then start api while leaving worker stopped.
        store
            .set_environment_desired_state("prod", DesiredState::Running)
            .await
            .unwrap();
        store
            .set_app_desired_state("prod", "api", DesiredState::Running)
            .await
            .unwrap();

        assert!(store.effective_app_should_run("prod", "api").await.unwrap());
        assert!(
            !store
                .effective_app_should_run("prod", "worker")
                .await
                .unwrap()
        );

        // Stopping environment turns effective state false while preserving api's RUNNING state.
        store
            .set_environment_desired_state("prod", DesiredState::Stopped)
            .await
            .unwrap();
        assert!(!store.effective_app_should_run("prod", "api").await.unwrap());
        assert_eq!(
            store
                .get_app("prod", "api")
                .await
                .unwrap()
                .unwrap()
                .desired_state,
            DesiredState::Running
        );
        assert_eq!(
            store
                .get_app("prod", "worker")
                .await
                .unwrap()
                .unwrap()
                .desired_state,
            DesiredState::Stopped
        );

        // Starting environment restores api without starting worker.
        store
            .set_environment_desired_state("prod", DesiredState::Running)
            .await
            .unwrap();
        assert!(store.effective_app_should_run("prod", "api").await.unwrap());
        assert!(
            !store
                .effective_app_should_run("prod", "worker")
                .await
                .unwrap()
        );

        store.close().await;
    }

    #[tokio::test]
    async fn port_block_allocation_manual_set_release_and_exhaustion() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // Range 41000-41047 with block size 16 -> 3 blocks:
        // block 0 (41000..=41015, reserved), block 1 (41016..=41031), block 2 (41032..=41047)
        let store = StateStore::open(&test_config(tmp.path(), "41000-41047", 16))
            .await
            .expect("open");

        store
            .create_environment(&sample_env("env1", None, vec![]))
            .await
            .unwrap();
        let b1 = store.get_port_block("env1").await.unwrap().unwrap();
        assert_eq!(b1.block_index, 1);
        assert_eq!(b1.base_port, 41016);
        assert_eq!(b1.end_port(), 41031);

        store
            .create_environment(&sample_env("env2", None, vec![]))
            .await
            .unwrap();
        let b2 = store.get_port_block("env2").await.unwrap().unwrap();
        assert_eq!(b2.block_index, 2);
        assert_eq!(b2.base_port, 41032);

        // Range is now exhausted; third environment fails with PortExhausted.
        let err = store
            .create_environment(&sample_env("env3", None, vec![]))
            .await
            .expect_err("exhausted");
        assert!(matches!(err, StateError::PortExhausted { .. }));

        // Deleting env1 releases block 1 so env3 picks lowest free block (1).
        assert!(store.delete_environment("env1").await.unwrap());
        store
            .create_environment(&sample_env("env3", None, vec![]))
            .await
            .unwrap();
        let b3 = store.get_port_block("env3").await.unwrap().unwrap();
        assert_eq!(b3.block_index, 1);
        assert_eq!(b3.base_port, 41016);

        // Manual block 0 is rejected.
        assert!(matches!(
            store.set_port_block_manual("env3", 0).await,
            Err(StateError::Conflict(_))
        ));

        // Manual block set rejected while RUNNING.
        store
            .set_environment_desired_state("env3", DesiredState::Running)
            .await
            .unwrap();
        assert!(matches!(
            store.set_port_block_manual("env3", 2).await,
            Err(StateError::Conflict(_))
        ));

        // Stop env3, delete env2 to free block 2, then manually assign block 2 to env3.
        store
            .set_environment_desired_state("env3", DesiredState::Stopped)
            .await
            .unwrap();
        store.delete_environment("env2").await.unwrap();
        let manual = store.set_port_block_manual("env3", 2).await.unwrap();
        assert_eq!(manual.block_index, 2);
        assert_eq!(manual.base_port, 41032);

        store.close().await;
    }

    #[tokio::test]
    async fn write_only_secrets_encrypt_at_rest() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(&test_config(tmp.path(), "41000-41999", 16))
            .await
            .expect("open");

        store
            .create_environment(&sample_env("prod", None, vec![]))
            .await
            .unwrap();
        let meta = store
            .set_secret("prod", "DB_PASS", "super-secret-value")
            .await
            .unwrap();
        assert_eq!(meta.name, "DB_PASS");

        let listed = store.list_secret_names("prod").await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "DB_PASS");

        // Verify stored DB column is encrypted and not plaintext.
        let stored_ciphertext: String = sqlx::query_scalar(
            "SELECT encrypted_value FROM secrets WHERE environment = ? AND name = ?",
        )
        .bind("prod")
        .bind("DB_PASS")
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_ne!(stored_ciphertext, "super-secret-value");
        assert!(!stored_ciphertext.contains("super-secret-value"));

        assert_eq!(
            store
                .resolve_secret_for_runtime("prod", "DB_PASS")
                .await
                .unwrap()
                .as_deref(),
            Some("super-secret-value")
        );

        assert!(store.delete_secret("prod", "DB_PASS").await.unwrap());
        assert!(store.list_secret_names("prod").await.unwrap().is_empty());

        store.close().await;
    }

    #[tokio::test]
    async fn audit_redacts_secrets_and_prunes_with_jsonl_export() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(&test_config(tmp.path(), "41000-41999", 16))
            .await
            .expect("open");

        let id = store
            .append_audit(
                "admin",
                "secret.set",
                "prod/DB_PASS",
                json!({
                    "secretName": "DB_PASS",
                    "secretValue": "should-never-appear",
                    "nested": { "token": "abc-123" }
                }),
            )
            .await
            .unwrap();

        let entries = store.list_audit(10, 0).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, id);
        assert_eq!(entries[0].details["secretName"], "DB_PASS");
        assert_eq!(entries[0].details["secretValue"], "[REDACTED]");
        assert_eq!(entries[0].details["nested"]["token"], "[REDACTED]");

        // Insert an older timestamp directly to test retention export + pruning.
        sqlx::query("UPDATE audit_log SET ts = '2020-01-01T00:00:00.000Z' WHERE id = ?")
            .bind(id)
            .execute(store.pool())
            .await
            .unwrap();
        store
            .append_audit("admin", "env.start", "prod", json!({ "ok": true }))
            .await
            .unwrap();

        let export_path = tmp.path().join("pruned.jsonl");
        let pruned = store.prune_audit(90, Some(&export_path)).await.unwrap();
        assert_eq!(pruned, 1);

        let exported = fs::read_to_string(&export_path).unwrap();
        assert!(exported.contains("secret.set"));
        assert!(!exported.contains("should-never-appear"));

        let remaining = store.list_audit(10, 0).await.unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].action, "env.start");

        store.incremental_vacuum().await.unwrap();
        store.close().await;
    }

    #[tokio::test]
    async fn raw_export_recovery_bundle_restore_and_key_rotate() {
        let src_dir = tempfile::tempdir().expect("src");
        let store = StateStore::open(&test_config(src_dir.path(), "41000-41999", 16))
            .await
            .expect("open");

        store
            .create_environment(&sample_env("prod", Some("production"), vec![]))
            .await
            .unwrap();
        store
            .set_secret("prod", "API_KEY", "secret-token-xyz")
            .await
            .unwrap();

        // Raw DB export via VACUUM INTO.
        let raw_backup = src_dir.path().join("raw-backup.db");
        store.export_raw_state_db(&raw_backup).await.unwrap();
        assert!(raw_backup.exists());

        // Recovery bundle export.
        let bundle_bytes = store
            .export_recovery_bundle("correct horse battery staple")
            .await
            .unwrap();
        let bundle_path = src_dir.path().join("recovery.neosco-bundle");
        fs::write(&bundle_path, &bundle_bytes).unwrap();
        store.close().await;

        // Restore into a fresh host data_dir, first verifying live PID guard refuses.
        let dst_dir = tempfile::tempdir().expect("dst");
        write_runtime_json(
            dst_dir.path(),
            &RuntimeInfo {
                admin_url: "http://127.0.0.1:41000/neosco-launcher/".to_owned(),
                admin_port: 41000,
                pid: std::process::id(),
            },
        )
        .unwrap();
        let blocked =
            restore_recovery_bundle(dst_dir.path(), &bundle_path, "correct horse battery staple")
                .await
                .expect_err("must refuse when engine pid alive");
        assert!(matches!(blocked, StateError::EngineRunning { .. }));

        remove_runtime_json(dst_dir.path());
        // Create stale -wal / -shm files to confirm restore cleans them up.
        fs::write(dst_dir.path().join("state.db-wal"), b"stale").unwrap();
        fs::write(dst_dir.path().join("state.db-shm"), b"stale").unwrap();

        restore_recovery_bundle(dst_dir.path(), &bundle_path, "correct horse battery staple")
            .await
            .expect("restore succeeds");

        assert!(!dst_dir.path().join("state.db-wal").exists());
        assert!(!dst_dir.path().join("state.db-shm").exists());

        #[cfg(unix)]
        {
            let mode = fs::metadata(dst_dir.path().join(MASTER_KEY_FILE_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Open restored store and confirm secret decrypts.
        let restored = StateStore::open(&test_config(dst_dir.path(), "41000-41999", 16))
            .await
            .unwrap();
        assert_eq!(
            restored
                .resolve_secret_for_runtime("prod", "API_KEY")
                .await
                .unwrap()
                .as_deref(),
            Some("secret-token-xyz")
        );
        restored.close().await;

        // Rotate master key and verify old key fails while rotated store decrypts cleanly.
        let old_key = load_or_create_master_key(dst_dir.path()).unwrap();
        rotate_master_key(dst_dir.path()).await.expect("rotate key");
        let new_key = load_or_create_master_key(dst_dir.path()).unwrap();
        assert_ne!(old_key.as_bytes(), new_key.as_bytes());

        let rotated_store = StateStore::open(&test_config(dst_dir.path(), "41000-41999", 16))
            .await
            .unwrap();
        let row = sqlx::query(
            "SELECT encrypted_value FROM secrets WHERE environment = 'prod' AND name = 'API_KEY'",
        )
        .fetch_one(rotated_store.pool())
        .await
        .unwrap();
        let enc: String = row.try_get("encrypted_value").unwrap();
        assert!(open_str(&old_key, &enc).is_err());
        assert_eq!(
            rotated_store
                .resolve_secret_for_runtime("prod", "API_KEY")
                .await
                .unwrap()
                .as_deref(),
            Some("secret-token-xyz")
        );
        rotated_store.close().await;
    }

    #[tokio::test]
    async fn rotate_master_key_reencrypts_all_encrypted_tables_atomically() {
        use std::collections::BTreeMap;

        use crate::backups::{unlock_backup_key, unseal_scheduled_key};
        use crate::fleet::{CreateFleetNodeRequest, create_fleet_node, load_decrypted_fleet_node};
        use crate::observability::alerts::{
            AlertWebhookUpsert, WebhookKind, load_alert_target, upsert_alert_webhook,
        };
        use crate::observability::otel::{OtelSettings, load_otel_settings, save_otel_settings};
        use crate::releases::sources::{UpsertReleaseSource, upsert_release_source};
        use crate::security::config::{
            GlobalSecOpsConfig, save_global_config, seed_and_load_global_config,
        };
        use crate::security::totp::enroll_totp;

        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(&test_config(tmp.path(), "41000-41999", 16))
            .await
            .expect("open store");
        let old_key = load_or_create_master_key(tmp.path()).expect("old key");

        // Env + DB app + secret
        store
            .create_environment(&sample_env("prod", None, vec![]))
            .await
            .unwrap();
        let db_app = sample_app(
            "db-1",
            "prod",
            "primary-db",
            None,
            AppKind::Database,
            vec![],
        );
        store.create_app(&db_app).await.unwrap();
        store
            .set_secret("prod", "DB_PASS", "db-secret-val")
            .await
            .unwrap();

        // Release source token
        upsert_release_source(
            store.pool(),
            &old_key,
            &UpsertReleaseSource {
                name: "default".to_owned(),
                url: "https://registry.example.com".to_owned(),
                repository: Some("apps".to_owned()),
                read_token: Some("ak-read-token-123".to_owned()),
                clear_token: false,
                is_default: true,
            },
        )
        .await
        .unwrap();

        // Backup key
        unlock_backup_key(&store, &db_app.id, "backup-unlock-pw", Some(&old_key))
            .await
            .unwrap();

        // Fleet node relay token
        let node = create_fleet_node(
            &store,
            &old_key,
            CreateFleetNodeRequest {
                id: Some("spoke-1".to_owned()),
                display_name: "Spoke 1".to_owned(),
                group_name: None,
                tags: vec![],
                url: "https://spoke1.example.com".to_owned(),
                ca_pem: None,
                allow_insecure_http: false,
                relay_token: "relay-secret-xyz".to_owned(),
            },
        )
        .await
        .unwrap();

        // Alert webhook URL + signing secret
        upsert_alert_webhook(
            store.pool(),
            &old_key,
            &AlertWebhookUpsert {
                name: "ops-hook".to_owned(),
                kind: WebhookKind::GenericJson,
                url: "https://hooks.example.com/notify".to_owned(),
                signing_secret: Some("hook-signing-secret".to_owned()),
                events: vec![],
                cooldown_seconds: 60,
                enabled: true,
            },
        )
        .await
        .unwrap();

        // Admin TOTP secret
        let enrollment = enroll_totp(store.pool(), &old_key, "neosco-launcher", "admin")
            .await
            .unwrap();
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let code =
            crate::security::totp::totp_code_at(&enrollment.secret_base32, now_secs).unwrap();
        assert!(
            crate::security::totp::confirm_totp_enrollment(store.pool(), &old_key, &code)
                .await
                .unwrap()
        );

        // Encrypted settings (OTEL headers & CrowdSec API key)
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_owned(), "Bearer otel-secret".to_owned());
        save_otel_settings(
            store.pool(),
            &old_key,
            &OtelSettings {
                enabled: true,
                endpoint: "https://otel.example.com".to_owned(),
                headers,
                ..OtelSettings::default()
            },
        )
        .await
        .unwrap();

        let mut sec_cfg = GlobalSecOpsConfig::default();
        sec_cfg.crowdsec.api_key = Some("crowdsec-lapi-secret".to_owned());
        save_global_config(&store, &old_key, &sec_cfg)
            .await
            .unwrap();

        store.close().await;

        // Rotate master key
        rotate_master_key(tmp.path())
            .await
            .expect("multi-table rotate_master_key");
        let new_key = load_or_create_master_key(tmp.path()).expect("new key");
        assert_ne!(old_key.as_bytes(), new_key.as_bytes());

        let rotated = StateStore::open(&test_config(tmp.path(), "41000-41999", 16))
            .await
            .unwrap();

        // Verify all tables fail with old_key and decrypt cleanly with new_key
        assert_eq!(
            rotated
                .resolve_secret_for_runtime("prod", "DB_PASS")
                .await
                .unwrap()
                .as_deref(),
            Some("db-secret-val")
        );

        let rs_enc: String = sqlx::query_scalar(
            "SELECT encrypted_token FROM release_sources WHERE name = 'default'",
        )
        .fetch_one(rotated.pool())
        .await
        .unwrap();
        assert!(open_str(&old_key, &rs_enc).is_err());
        assert_eq!(open_str(&new_key, &rs_enc).unwrap(), "ak-read-token-123");

        let bk_row =
            sqlx::query("SELECT encrypted_key, salt_b64 FROM backup_keys WHERE app_id = ?")
                .bind(&db_app.id)
                .fetch_one(rotated.pool())
                .await
                .unwrap();
        let bk_enc: String = bk_row.try_get("encrypted_key").unwrap();
        let bk_salt: String = bk_row.try_get("salt_b64").unwrap();
        assert!(open_str(&old_key, &bk_enc).is_err());
        assert!(unseal_scheduled_key(&bk_enc, &bk_salt, &new_key).is_ok());

        let fn_enc: String =
            sqlx::query_scalar("SELECT encrypted_relay_token FROM fleet_nodes WHERE id = ?")
                .bind(&node.id)
                .fetch_one(rotated.pool())
                .await
                .unwrap();
        assert!(open_str(&old_key, &fn_enc).is_err());
        let decrypted_node = load_decrypted_fleet_node(&rotated, &new_key, &node.id)
            .await
            .unwrap();
        assert_eq!(decrypted_node.relay_token, "relay-secret-xyz");

        let hook_target = load_alert_target(rotated.pool(), &new_key, "ops-hook")
            .await
            .unwrap()
            .expect("hook exists");
        assert_eq!(hook_target.url, "https://hooks.example.com/notify");
        assert_eq!(
            hook_target.signing_secret.as_deref(),
            Some("hook-signing-secret")
        );

        let totp_enc: String =
            sqlx::query_scalar("SELECT totp_secret_encrypted FROM admin_auth WHERE id = 1")
                .fetch_one(rotated.pool())
                .await
                .unwrap();
        assert!(open_str(&old_key, &totp_enc).is_err());
        assert_eq!(
            open_str(&new_key, &totp_enc).unwrap(),
            enrollment.secret_base32
        );

        let otel_loaded = load_otel_settings(rotated.pool(), &new_key).await.unwrap();
        assert_eq!(
            otel_loaded.headers.get("Authorization").map(String::as_str),
            Some("Bearer otel-secret")
        );

        let loaded_sec = seed_and_load_global_config(&rotated, &new_key)
            .await
            .unwrap();
        assert_eq!(
            loaded_sec.crowdsec.api_key.as_deref(),
            Some("crowdsec-lapi-secret")
        );

        rotated.close().await;
    }
}
