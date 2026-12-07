use std::collections::HashSet;
use std::env;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use serde_json::Value;
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, Sqlite, SqlitePool, Transaction};

use crate::config::{LauncherConfig, PortRange};
use crate::contracts::ValidationError;
use crate::contracts::app::{App, AppKind, validate_environment_default_app};
use crate::contracts::environment::{DesiredState, Environment, EnvironmentDoc};
use crate::contracts::maintenance::{AppMaintenance, MaintenanceWindow};
use crate::crypto::{MasterKey, load_or_create_master_key, open_str, seal_str};

use super::audit;
use super::backup::{self, state_db_path};
use super::db::open_sqlite_pool;
use super::error::StateError;
use super::models::{
    AuditEntry, PortBlock, SecretMeta, SettingRecord, SettingSource, now_utc_rfc3339,
};

/// Persistent domain and state store backed by SQLite (WAL mode) and the master encryption key.
#[derive(Clone)]
pub struct StateStore {
    pool: SqlitePool,
    data_dir: PathBuf,
    port_range: PortRange,
    port_block_size: u16,
    master_key: Arc<RwLock<MasterKey>>,
}

impl StateStore {
    /// Opens (or creates) `<data_dir>/state.db` in WAL mode, runs migrations, and loads/creates the
    /// master encryption key.
    pub async fn open(config: &LauncherConfig) -> Result<Self, StateError> {
        config.validate()?;
        std::fs::create_dir_all(&config.data_dir)?;
        let master_key = load_or_create_master_key(&config.data_dir)?;
        let pool = open_sqlite_pool(&state_db_path(&config.data_dir), true).await?;
        Ok(Self {
            pool,
            data_dir: config.data_dir.clone(),
            port_range: config.port_range,
            port_block_size: config.port_block_size,
            master_key: Arc::new(RwLock::new(master_key)),
        })
    }

    /// Opens an existing `state.db` without creating or loading `master.key` (for CLI maintenance
    /// commands such as `config reset`).
    pub async fn open_existing_db_only(data_dir: &Path) -> Result<Option<SqlitePool>, StateError> {
        let db_path = state_db_path(data_dir);
        if !db_path.exists() {
            return Ok(None);
        }
        let pool = open_sqlite_pool(&db_path, false).await?;
        Ok(Some(pool))
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn port_range(&self) -> PortRange {
        self.port_range
    }

    pub fn port_block_size(&self) -> u16 {
        self.port_block_size
    }

    /// Executes `SELECT 1` against the SQLite pool to verify readiness.
    pub async fn check_ready(&self) -> Result<(), StateError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    /// Closes all SQLite connections cleanly.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    // -------------------------------------------------------------------------
    // Settings precedence (env_seed vs user)
    // -------------------------------------------------------------------------

    /// Seeds a setting from `NEOSCO_*` environment configuration.
    ///
    /// Inserts when unset or updates if `source = 'env_seed'`. Never overwrites a row whose
    /// `source = 'user'`.
    pub async fn seed_setting_from_env(&self, key: &str, value: Value) -> Result<(), StateError> {
        if key.trim().is_empty() {
            return Err(StateError::InvalidArgument(
                "setting key must not be empty".to_owned(),
            ));
        }
        let value_json = serde_json::to_string(&value)?;
        let now = now_utc_rfc3339();
        sqlx::query(
            "INSERT INTO settings (key, value, source, updated_at) \
             VALUES (?, ?, 'env_seed', ?) \
             ON CONFLICT(key) DO UPDATE SET \
               value = excluded.value, \
               updated_at = excluded.updated_at \
             WHERE settings.source = 'env_seed'",
        )
        .bind(key)
        .bind(&value_json)
        .bind(&now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Seeds initial launcher settings from `NEOSCO_*` environment variables when unset or still
    /// `env_seed`.
    pub async fn seed_defaults_from_env(&self) -> Result<(), StateError> {
        self.seed_setting_from_env(
            "portRange",
            Value::String(format!("{}-{}", self.port_range.start, self.port_range.end)),
        )
        .await?;
        self.seed_setting_from_env(
            "portBlockSize",
            Value::Number(serde_json::Number::from(self.port_block_size)),
        )
        .await?;

        if let Ok(raw) = env::var("NEOSCO_PUBLIC_ADMIN_UI")
            && let Ok(parsed) = raw.trim().parse::<bool>()
        {
            self.seed_setting_from_env("publicAdminUi", Value::Bool(parsed))
                .await?;
        }
        if let Ok(raw) = env::var("NEOSCO_REQUIRE_TRUSTED_PROXY")
            && let Ok(parsed) = raw.trim().parse::<bool>()
        {
            self.seed_setting_from_env("requireTrustedProxy", Value::Bool(parsed))
                .await?;
        }
        if let Ok(raw) = env::var("NEOSCO_TRUSTED_PROXIES") {
            let cidrs: Vec<Value> = raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| Value::String(s.to_owned()))
                .collect();
            self.seed_setting_from_env("trustedProxies", Value::Array(cidrs))
                .await?;
        }
        if let Ok(raw) = env::var("NEOSCO_AUDIT_RETENTION_DAYS")
            && let Ok(days) = raw.trim().parse::<u64>()
        {
            self.seed_setting_from_env(
                "auditRetentionDays",
                Value::Number(serde_json::Number::from(days)),
            )
            .await?;
        }
        Ok(())
    }

    /// Persists an authoritative user/UI setting override (`source = 'user'`).
    pub async fn set_user_setting(
        &self,
        key: &str,
        value: Value,
    ) -> Result<SettingRecord, StateError> {
        if key.trim().is_empty() {
            return Err(StateError::InvalidArgument(
                "setting key must not be empty".to_owned(),
            ));
        }
        let value_json = serde_json::to_string(&value)?;
        let now = now_utc_rfc3339();
        sqlx::query(
            "INSERT INTO settings (key, value, source, updated_at) \
             VALUES (?, ?, 'user', ?) \
             ON CONFLICT(key) DO UPDATE SET \
               value = excluded.value, \
               source = 'user', \
               updated_at = excluded.updated_at",
        )
        .bind(key)
        .bind(&value_json)
        .bind(&now)
        .execute(&self.pool)
        .await?;

        Ok(SettingRecord {
            key: key.to_owned(),
            value,
            source: SettingSource::User,
            updated_at: now,
        })
    }

    pub async fn get_setting(&self, key: &str) -> Result<Option<SettingRecord>, StateError> {
        let row = sqlx::query("SELECT key, value, source, updated_at FROM settings WHERE key = ?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(decode_setting_row).transpose()
    }

    pub async fn list_settings(&self) -> Result<Vec<SettingRecord>, StateError> {
        let rows =
            sqlx::query("SELECT key, value, source, updated_at FROM settings ORDER BY key ASC")
                .fetch_all(&self.pool)
                .await?;
        rows.iter().map(decode_setting_row).collect()
    }

    /// Removes a `source = 'user'` override for `key`, returning `true` if one was deleted.
    pub async fn reset_setting(&self, key: &str) -> Result<bool, StateError> {
        reset_setting_in_pool(&self.pool, key).await
    }

    /// Removes all `source = 'user'` overrides, returning the number of deleted rows.
    pub async fn reset_all_settings(&self) -> Result<u64, StateError> {
        reset_all_settings_in_pool(&self.pool).await
    }

    // -------------------------------------------------------------------------
    // Environments CRUD
    // -------------------------------------------------------------------------

    /// Creates a new environment and allocates its lowest free port block (`>= 1`).
    pub async fn create_environment(&self, env: &Environment) -> Result<Environment, StateError> {
        env.validate()?;
        let mut tx = self.pool.begin().await?;

        let slug_exists = sqlx::query("SELECT 1 FROM environments WHERE slug = ?")
            .bind(&env.slug)
            .fetch_optional(&mut *tx)
            .await?
            .is_some();
        if slug_exists {
            return Err(StateError::Conflict(format!(
                "environment '{}' already exists",
                env.slug
            )));
        }

        ensure_env_alias_unique(&mut tx, env.effective_alias(), &env.slug).await?;
        ensure_domains_unique(&mut tx, &env.domains, None, None).await?;

        let now = now_utc_rfc3339();
        let display_name = env.display_name.as_deref().unwrap_or(&env.slug);
        let domains_json = serde_json::to_string(&env.domains)?;

        sqlx::query(
            "INSERT INTO environments (\
               slug, alias, display_name, group_name, domains_json, default_app, \
               channel, canonical_domain_only, public_status_visible, desired_state, \
               created_at, updated_at\
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&env.slug)
        .bind(env.effective_alias())
        .bind(display_name)
        .bind(&env.group)
        .bind(&domains_json)
        .bind(&env.default_app)
        .bind(&env.channel)
        .bind(i64::from(env.canonical_domain_only))
        .bind(i64::from(env.public_status_visible))
        .bind(desired_state_to_str(env.desired_state))
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await?;

        allocate_port_block_tx(
            &mut tx,
            &env.slug,
            self.port_range,
            self.port_block_size,
            &now,
        )
        .await?;

        let created = fetch_environment_tx(&mut tx, &env.slug)
            .await?
            .ok_or_else(|| StateError::NotFound {
                entity: "environment",
                id: env.slug.clone(),
            })?;
        tx.commit().await?;
        Ok(created)
    }

    pub async fn get_environment(&self, slug: &str) -> Result<Option<Environment>, StateError> {
        let row = sqlx::query(
            "SELECT slug, alias, display_name, group_name, domains_json, default_app, \
             channel, canonical_domain_only, public_status_visible, desired_state \
             FROM environments WHERE slug = ?",
        )
        .bind(slug)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_environment_row).transpose()
    }

    pub async fn list_environments(&self) -> Result<Vec<Environment>, StateError> {
        let rows = sqlx::query(
            "SELECT slug, alias, display_name, group_name, domains_json, default_app, \
             channel, canonical_domain_only, public_status_visible, desired_state \
             FROM environments ORDER BY slug ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_environment_row).collect()
    }

    /// Updates environment configuration fields while preserving its persisted `desired_state`.
    pub async fn update_environment(
        &self,
        doc: &EnvironmentDoc,
    ) -> Result<Environment, StateError> {
        doc.validate()?;
        let mut tx = self.pool.begin().await?;

        let existing = fetch_environment_tx(&mut tx, &doc.slug)
            .await?
            .ok_or_else(|| StateError::NotFound {
                entity: "environment",
                id: doc.slug.clone(),
            })?;

        ensure_env_alias_unique(&mut tx, doc.effective_alias(), &doc.slug).await?;
        ensure_domains_unique(&mut tx, &doc.domains, Some(&doc.slug), None).await?;

        let env_apps = list_apps_tx(&mut tx, &doc.slug).await?;
        let updated_env = Environment::from_doc(doc.clone(), existing.desired_state);
        validate_environment_default_app(&updated_env, &env_apps)?;

        let now = now_utc_rfc3339();
        let display_name = doc.display_name.as_deref().unwrap_or(&doc.slug);
        let domains_json = serde_json::to_string(&doc.domains)?;

        sqlx::query(
            "UPDATE environments SET \
               alias = ?, display_name = ?, group_name = ?, domains_json = ?, \
               default_app = ?, channel = ?, canonical_domain_only = ?, \
               public_status_visible = ?, updated_at = ? \
             WHERE slug = ?",
        )
        .bind(doc.effective_alias())
        .bind(display_name)
        .bind(&doc.group)
        .bind(&domains_json)
        .bind(&doc.default_app)
        .bind(&doc.channel)
        .bind(i64::from(doc.canonical_domain_only))
        .bind(i64::from(doc.public_status_visible))
        .bind(&now)
        .bind(&doc.slug)
        .execute(&mut *tx)
        .await?;

        let stored = fetch_environment_tx(&mut tx, &doc.slug)
            .await?
            .ok_or_else(|| StateError::NotFound {
                entity: "environment",
                id: doc.slug.clone(),
            })?;
        tx.commit().await?;
        Ok(stored)
    }

    /// Deletes an environment and cascades to its apps, port block, secrets, and maintenance rows.
    pub async fn delete_environment(&self, slug: &str) -> Result<bool, StateError> {
        let res = sqlx::query("DELETE FROM environments WHERE slug = ?")
            .bind(slug)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // -------------------------------------------------------------------------
    // Apps CRUD
    // -------------------------------------------------------------------------

    pub async fn create_app(&self, app: &App) -> Result<App, StateError> {
        app.validate()?;
        let mut tx = self.pool.begin().await?;

        let env = fetch_environment_tx(&mut tx, &app.environment)
            .await?
            .ok_or_else(|| StateError::NotFound {
                entity: "environment",
                id: app.environment.clone(),
            })?;

        if app.kind == AppKind::Database && env.default_app.as_deref() == Some(app.name.as_str()) {
            return Err(ValidationError::new(
                "defaultApp",
                "database apps cannot be the environment defaultApp",
            )
            .into());
        }

        let id_exists = sqlx::query("SELECT 1 FROM apps WHERE id = ?")
            .bind(&app.id)
            .fetch_optional(&mut *tx)
            .await?
            .is_some();
        if id_exists {
            return Err(StateError::Conflict(format!(
                "app id '{}' already exists",
                app.id
            )));
        }

        ensure_app_name_and_alias_unique(
            &mut tx,
            &app.environment,
            &app.name,
            app.effective_alias(),
            None,
        )
        .await?;
        ensure_domains_unique(&mut tx, &app.domains, None, None).await?;

        let now = now_utc_rfc3339();
        let created_at = if app.created_at.trim().is_empty() {
            now.clone()
        } else {
            app.created_at.clone()
        };
        let updated_at = if app.updated_at.trim().is_empty() {
            now
        } else {
            app.updated_at.clone()
        };
        let domains_json = serde_json::to_string(&app.domains)?;
        let settings_json = serde_json::to_string(&app.settings)?;

        sqlx::query(
            "INSERT INTO apps (\
               id, environment, name, alias, display_name, domains_json, kind, provider, \
               settings_json, desired_state, public_status_visible, canonical_domain_only, \
               created_at, updated_at\
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&app.id)
        .bind(&app.environment)
        .bind(&app.name)
        .bind(app.effective_alias())
        .bind(&app.display_name)
        .bind(&domains_json)
        .bind(app_kind_to_str(app.kind))
        .bind(&app.provider)
        .bind(&settings_json)
        .bind(desired_state_to_str(app.desired_state))
        .bind(i64::from(app.public_status_visible))
        .bind(i64::from(app.canonical_domain_only))
        .bind(&created_at)
        .bind(&updated_at)
        .execute(&mut *tx)
        .await?;

        let stored = fetch_app_by_env_name_tx(&mut tx, &app.environment, &app.name)
            .await?
            .ok_or_else(|| StateError::NotFound {
                entity: "app",
                id: app.id.clone(),
            })?;
        tx.commit().await?;
        Ok(stored)
    }

    pub async fn get_app(&self, env_slug: &str, name: &str) -> Result<Option<App>, StateError> {
        let row = sqlx::query(
            "SELECT id, environment, name, alias, display_name, domains_json, kind, provider, \
             settings_json, desired_state, public_status_visible, canonical_domain_only, \
             created_at, updated_at \
             FROM apps WHERE environment = ? AND name = ?",
        )
        .bind(env_slug)
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_app_row).transpose()
    }

    pub async fn get_app_by_id(&self, id: &str) -> Result<Option<App>, StateError> {
        let row = sqlx::query(
            "SELECT id, environment, name, alias, display_name, domains_json, kind, provider, \
             settings_json, desired_state, public_status_visible, canonical_domain_only, \
             created_at, updated_at \
             FROM apps WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_app_row).transpose()
    }

    pub async fn list_apps(&self, env_slug: &str) -> Result<Vec<App>, StateError> {
        let rows = sqlx::query(
            "SELECT id, environment, name, alias, display_name, domains_json, kind, provider, \
             settings_json, desired_state, public_status_visible, canonical_domain_only, \
             created_at, updated_at \
             FROM apps WHERE environment = ? ORDER BY name ASC",
        )
        .bind(env_slug)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_app_row).collect()
    }

    pub async fn update_app(&self, app: &App) -> Result<App, StateError> {
        app.validate()?;
        let mut tx = self.pool.begin().await?;

        let existing =
            fetch_app_by_id_tx(&mut tx, &app.id)
                .await?
                .ok_or_else(|| StateError::NotFound {
                    entity: "app",
                    id: app.id.clone(),
                })?;

        if existing.environment != app.environment {
            return Err(StateError::InvalidArgument(
                "cannot move an app across environments".to_owned(),
            ));
        }

        let env = fetch_environment_tx(&mut tx, &app.environment)
            .await?
            .ok_or_else(|| StateError::NotFound {
                entity: "environment",
                id: app.environment.clone(),
            })?;

        if app.kind == AppKind::Database && env.default_app.as_deref() == Some(app.name.as_str()) {
            return Err(ValidationError::new(
                "defaultApp",
                "database apps cannot be the environment defaultApp",
            )
            .into());
        }

        ensure_app_name_and_alias_unique(
            &mut tx,
            &app.environment,
            &app.name,
            app.effective_alias(),
            Some(&app.id),
        )
        .await?;
        ensure_domains_unique(&mut tx, &app.domains, None, Some(&app.id)).await?;

        let now = now_utc_rfc3339();
        let domains_json = serde_json::to_string(&app.domains)?;
        let settings_json = serde_json::to_string(&app.settings)?;

        sqlx::query(
            "UPDATE apps SET \
               name = ?, alias = ?, display_name = ?, domains_json = ?, kind = ?, provider = ?, \
               settings_json = ?, public_status_visible = ?, canonical_domain_only = ?, \
               updated_at = ? \
             WHERE id = ?",
        )
        .bind(&app.name)
        .bind(app.effective_alias())
        .bind(&app.display_name)
        .bind(&domains_json)
        .bind(app_kind_to_str(app.kind))
        .bind(&app.provider)
        .bind(&settings_json)
        .bind(i64::from(app.public_status_visible))
        .bind(i64::from(app.canonical_domain_only))
        .bind(&now)
        .bind(&app.id)
        .execute(&mut *tx)
        .await?;

        let stored =
            fetch_app_by_id_tx(&mut tx, &app.id)
                .await?
                .ok_or_else(|| StateError::NotFound {
                    entity: "app",
                    id: app.id.clone(),
                })?;
        tx.commit().await?;
        Ok(stored)
    }

    pub async fn delete_app(&self, env_slug: &str, name: &str) -> Result<bool, StateError> {
        let res = sqlx::query("DELETE FROM apps WHERE environment = ? AND name = ?")
            .bind(env_slug)
            .bind(name)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // -------------------------------------------------------------------------
    // Two-level desired state
    // -------------------------------------------------------------------------

    /// Returns `true` iff `env.desired_state == RUNNING && app.desired_state == RUNNING`.
    pub async fn effective_app_should_run(
        &self,
        env_slug: &str,
        app_name: &str,
    ) -> Result<bool, StateError> {
        let env = self
            .get_environment(env_slug)
            .await?
            .ok_or_else(|| StateError::NotFound {
                entity: "environment",
                id: env_slug.to_owned(),
            })?;
        let app = self
            .get_app(env_slug, app_name)
            .await?
            .ok_or_else(|| StateError::NotFound {
                entity: "app",
                id: format!("{env_slug}/{app_name}"),
            })?;
        Ok(
            env.desired_state == DesiredState::Running
                && app.desired_state == DesiredState::Running,
        )
    }

    /// Updates ONLY `environments.desired_state`, preserving every app's own `desired_state`.
    pub async fn set_environment_desired_state(
        &self,
        slug: &str,
        desired_state: DesiredState,
    ) -> Result<Environment, StateError> {
        let now = now_utc_rfc3339();
        let res =
            sqlx::query("UPDATE environments SET desired_state = ?, updated_at = ? WHERE slug = ?")
                .bind(desired_state_to_str(desired_state))
                .bind(&now)
                .bind(slug)
                .execute(&self.pool)
                .await?;
        if res.rows_affected() == 0 {
            return Err(StateError::NotFound {
                entity: "environment",
                id: slug.to_owned(),
            });
        }
        self.get_environment(slug)
            .await?
            .ok_or_else(|| StateError::NotFound {
                entity: "environment",
                id: slug.to_owned(),
            })
    }

    /// Updates an app's `desired_state`. Starting an app while its environment is `STOPPED` returns
    /// `StateError::Conflict`.
    pub async fn set_app_desired_state(
        &self,
        env_slug: &str,
        app_name: &str,
        desired_state: DesiredState,
    ) -> Result<App, StateError> {
        let mut tx = self.pool.begin().await?;
        let env = fetch_environment_tx(&mut tx, env_slug)
            .await?
            .ok_or_else(|| StateError::NotFound {
                entity: "environment",
                id: env_slug.to_owned(),
            })?;
        let app = fetch_app_by_env_name_tx(&mut tx, env_slug, app_name)
            .await?
            .ok_or_else(|| StateError::NotFound {
                entity: "app",
                id: format!("{env_slug}/{app_name}"),
            })?;

        if desired_state == DesiredState::Running && env.desired_state == DesiredState::Stopped {
            return Err(StateError::Conflict(format!(
                "cannot start app '{app_name}' while environment '{env_slug}' is STOPPED"
            )));
        }

        let now = now_utc_rfc3339();
        sqlx::query("UPDATE apps SET desired_state = ?, updated_at = ? WHERE id = ?")
            .bind(desired_state_to_str(desired_state))
            .bind(&now)
            .bind(&app.id)
            .execute(&mut *tx)
            .await?;

        let updated =
            fetch_app_by_id_tx(&mut tx, &app.id)
                .await?
                .ok_or_else(|| StateError::NotFound {
                    entity: "app",
                    id: app.id,
                })?;
        tx.commit().await?;
        Ok(updated)
    }

    // -------------------------------------------------------------------------
    // Maintenance windows & per-app maintenance
    // -------------------------------------------------------------------------

    pub async fn create_maintenance_window(
        &self,
        env_slug: &str,
        window: &MaintenanceWindow,
    ) -> Result<MaintenanceWindow, StateError> {
        window.validate()?;
        if self.get_environment(env_slug).await?.is_none() {
            return Err(StateError::NotFound {
                entity: "environment",
                id: env_slug.to_owned(),
            });
        }
        let now = now_utc_rfc3339();
        let allowed_ips_json = serde_json::to_string(&window.allowed_ips)?;
        let message = window.message.as_deref().unwrap_or("");
        sqlx::query(
            "INSERT INTO maintenance_windows \
             (id, environment, starts_at, ends_at, message, allowed_ips_json, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&window.id)
        .bind(env_slug)
        .bind(&window.starts_at)
        .bind(&window.ends_at)
        .bind(message)
        .bind(&allowed_ips_json)
        .bind(&now)
        .execute(&self.pool)
        .await?;

        Ok(window.clone())
    }

    pub async fn list_maintenance_windows(
        &self,
        env_slug: &str,
    ) -> Result<Vec<MaintenanceWindow>, StateError> {
        let rows = sqlx::query(
            "SELECT id, starts_at, ends_at, message, allowed_ips_json \
             FROM maintenance_windows WHERE environment = ? ORDER BY starts_at ASC",
        )
        .bind(env_slug)
        .fetch_all(&self.pool)
        .await?;

        let mut windows = Vec::with_capacity(rows.len());
        for row in rows {
            let msg: String = row.try_get("message")?;
            let allowed_raw: String = row.try_get("allowed_ips_json")?;
            windows.push(MaintenanceWindow {
                id: row.try_get("id")?,
                starts_at: row.try_get("starts_at")?,
                ends_at: row.try_get("ends_at")?,
                message: if msg.is_empty() { None } else { Some(msg) },
                allowed_ips: serde_json::from_str(&allowed_raw)?,
            });
        }
        Ok(windows)
    }

    pub async fn delete_maintenance_window(
        &self,
        env_slug: &str,
        id: &str,
    ) -> Result<bool, StateError> {
        let res = sqlx::query("DELETE FROM maintenance_windows WHERE environment = ? AND id = ?")
            .bind(env_slug)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn set_app_maintenance(
        &self,
        env_slug: &str,
        app_name: &str,
        maint: &AppMaintenance,
    ) -> Result<AppMaintenance, StateError> {
        maint.validate()?;
        let app = self
            .get_app(env_slug, app_name)
            .await?
            .ok_or_else(|| StateError::NotFound {
                entity: "app",
                id: format!("{env_slug}/{app_name}"),
            })?;
        if app.kind == AppKind::Database {
            return Err(StateError::InvalidArgument(
                "database apps do not support maintenance mode".to_owned(),
            ));
        }
        let now = now_utc_rfc3339();
        let allowed_ips_json = serde_json::to_string(&maint.allowed_ips)?;
        let message = maint.message.as_deref().unwrap_or("");

        sqlx::query(
            "INSERT INTO app_maintenance \
               (app_id, enabled, message, retry_after_seconds, starts_at, ends_at, allowed_ips_json, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(app_id) DO UPDATE SET \
               enabled = excluded.enabled, \
               message = excluded.message, \
               retry_after_seconds = excluded.retry_after_seconds, \
               starts_at = excluded.starts_at, \
               ends_at = excluded.ends_at, \
               allowed_ips_json = excluded.allowed_ips_json, \
               updated_at = excluded.updated_at",
        )
        .bind(&app.id)
        .bind(i64::from(maint.enabled))
        .bind(message)
        .bind(maint.retry_after_seconds as i64)
        .bind(&maint.starts_at)
        .bind(&maint.ends_at)
        .bind(&allowed_ips_json)
        .bind(&now)
        .execute(&self.pool)
        .await?;

        Ok(maint.clone())
    }

    pub async fn get_app_maintenance(
        &self,
        env_slug: &str,
        app_name: &str,
    ) -> Result<Option<AppMaintenance>, StateError> {
        let app = self
            .get_app(env_slug, app_name)
            .await?
            .ok_or_else(|| StateError::NotFound {
                entity: "app",
                id: format!("{env_slug}/{app_name}"),
            })?;

        let row = sqlx::query(
            "SELECT enabled, message, retry_after_seconds, starts_at, ends_at, allowed_ips_json \
             FROM app_maintenance WHERE app_id = ?",
        )
        .bind(&app.id)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        let enabled: i64 = row.try_get("enabled")?;
        let msg: String = row.try_get("message")?;
        let retry_after: i64 = row.try_get("retry_after_seconds")?;
        let allowed_raw: String = row.try_get("allowed_ips_json")?;
        Ok(Some(AppMaintenance {
            enabled: enabled != 0,
            message: if msg.is_empty() { None } else { Some(msg) },
            retry_after_seconds: u64::try_from(retry_after).unwrap_or(300),
            starts_at: row.try_get("starts_at")?,
            ends_at: row.try_get("ends_at")?,
            allowed_ips: serde_json::from_str(&allowed_raw)?,
        }))
    }

    // -------------------------------------------------------------------------
    // Port blocks
    // -------------------------------------------------------------------------

    /// Allocates the lowest free port block (`block_index >= 1`) for `env_slug` or returns the
    /// already assigned block. Block `0` is reserved for the launcher.
    pub async fn allocate_port_block(&self, env_slug: &str) -> Result<PortBlock, StateError> {
        let mut tx = self.pool.begin().await?;
        if fetch_environment_tx(&mut tx, env_slug).await?.is_none() {
            return Err(StateError::NotFound {
                entity: "environment",
                id: env_slug.to_owned(),
            });
        }
        let now = now_utc_rfc3339();
        let block = allocate_port_block_tx(
            &mut tx,
            env_slug,
            self.port_range,
            self.port_block_size,
            &now,
        )
        .await?;
        tx.commit().await?;
        Ok(block)
    }

    pub async fn get_port_block(&self, env_slug: &str) -> Result<Option<PortBlock>, StateError> {
        let row = sqlx::query(
            "SELECT environment, block_index, base_port, block_size, updated_at \
             FROM port_blocks WHERE environment = ?",
        )
        .bind(env_slug)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_port_block_row).transpose()
    }

    pub async fn list_port_blocks(&self) -> Result<Vec<PortBlock>, StateError> {
        let rows = sqlx::query(
            "SELECT environment, block_index, base_port, block_size, updated_at \
             FROM port_blocks ORDER BY block_index ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_port_block_row).collect()
    }

    /// Releases the port block assigned to a stopped environment.
    pub async fn release_port_block(&self, env_slug: &str) -> Result<bool, StateError> {
        let mut tx = self.pool.begin().await?;
        let env = fetch_environment_tx(&mut tx, env_slug)
            .await?
            .ok_or_else(|| StateError::NotFound {
                entity: "environment",
                id: env_slug.to_owned(),
            })?;
        if env.desired_state == DesiredState::Running {
            return Err(StateError::Conflict(format!(
                "environment '{env_slug}' must be STOPPED before releasing its port block"
            )));
        }
        let res = sqlx::query("DELETE FROM port_blocks WHERE environment = ?")
            .bind(env_slug)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    /// Manually assigns `block_index` (`>= 1`) to a stopped environment.
    pub async fn set_port_block_manual(
        &self,
        env_slug: &str,
        block_index: u16,
    ) -> Result<PortBlock, StateError> {
        if block_index == 0 {
            return Err(StateError::Conflict(
                "block 0 is reserved for the launcher".to_owned(),
            ));
        }

        let max_blocks = self.port_range.len() / u32::from(self.port_block_size);
        if u32::from(block_index) >= max_blocks {
            return Err(StateError::InvalidArgument(format!(
                "block_index {block_index} does not fit in port range {}-{} (block size {})",
                self.port_range.start, self.port_range.end, self.port_block_size
            )));
        }

        let mut tx = self.pool.begin().await?;
        let env = fetch_environment_tx(&mut tx, env_slug)
            .await?
            .ok_or_else(|| StateError::NotFound {
                entity: "environment",
                id: env_slug.to_owned(),
            })?;

        if env.desired_state == DesiredState::Running {
            return Err(StateError::Conflict(format!(
                "environment '{env_slug}' must be STOPPED before changing its port block"
            )));
        }

        let base_port = compute_base_port(self.port_range, self.port_block_size, block_index)?;
        let conflict = sqlx::query(
            "SELECT environment FROM port_blocks \
             WHERE (block_index = ? OR base_port = ?) AND environment != ?",
        )
        .bind(i64::from(block_index))
        .bind(i64::from(base_port))
        .bind(env_slug)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(row) = conflict {
            let owner: String = row.try_get("environment")?;
            return Err(StateError::Conflict(format!(
                "port block {block_index} is already assigned to environment '{owner}'"
            )));
        }

        let now = now_utc_rfc3339();
        sqlx::query(
            "INSERT INTO port_blocks (environment, block_index, base_port, block_size, updated_at) \
             VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT(environment) DO UPDATE SET \
               block_index = excluded.block_index, \
               base_port = excluded.base_port, \
               block_size = excluded.block_size, \
               updated_at = excluded.updated_at",
        )
        .bind(env_slug)
        .bind(i64::from(block_index))
        .bind(i64::from(base_port))
        .bind(i64::from(self.port_block_size))
        .bind(&now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(PortBlock {
            environment: env_slug.to_owned(),
            block_index,
            base_port,
            block_size: self.port_block_size,
            updated_at: now,
        })
    }

    // -------------------------------------------------------------------------
    // Secrets (write-only at rest)
    // -------------------------------------------------------------------------

    /// Encrypts and persists an environment-scoped secret using the master key.
    pub async fn set_secret(
        &self,
        env_slug: &str,
        name: &str,
        plaintext_value: &str,
    ) -> Result<SecretMeta, StateError> {
        validate_secret_name(name)?;
        if self.get_environment(env_slug).await?.is_none() {
            return Err(StateError::NotFound {
                entity: "environment",
                id: env_slug.to_owned(),
            });
        }

        let key = self.master_key_snapshot()?;
        let encrypted_value = seal_str(&key, plaintext_value)?;
        let now = now_utc_rfc3339();

        sqlx::query(
            "INSERT INTO secrets (environment, name, encrypted_value, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT(environment, name) DO UPDATE SET \
               encrypted_value = excluded.encrypted_value, \
               updated_at = excluded.updated_at",
        )
        .bind(env_slug)
        .bind(name)
        .bind(&encrypted_value)
        .bind(&now)
        .bind(&now)
        .execute(&self.pool)
        .await?;

        let row = sqlx::query(
            "SELECT name, created_at, updated_at FROM secrets WHERE environment = ? AND name = ?",
        )
        .bind(env_slug)
        .bind(name)
        .fetch_one(&self.pool)
        .await?;

        Ok(SecretMeta {
            name: row.try_get("name")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }

    pub async fn delete_secret(&self, env_slug: &str, name: &str) -> Result<bool, StateError> {
        let res = sqlx::query("DELETE FROM secrets WHERE environment = ? AND name = ?")
            .bind(env_slug)
            .bind(name)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Lists write-only secret metadata (names and timestamps only; never values).
    pub async fn list_secret_names(&self, env_slug: &str) -> Result<Vec<SecretMeta>, StateError> {
        if self.get_environment(env_slug).await?.is_none() {
            return Err(StateError::NotFound {
                entity: "environment",
                id: env_slug.to_owned(),
            });
        }
        let rows = sqlx::query(
            "SELECT name, created_at, updated_at FROM secrets WHERE environment = ? ORDER BY name ASC",
        )
        .bind(env_slug)
        .fetch_all(&self.pool)
        .await?;

        let mut list = Vec::with_capacity(rows.len());
        for row in rows {
            list.push(SecretMeta {
                name: row.try_get("name")?,
                created_at: row.try_get("created_at")?,
                updated_at: row.try_get("updated_at")?,
            });
        }
        Ok(list)
    }

    /// Internal runtime-only secret decryption for Supervisor env injection.
    ///
    /// Never expose returned plaintext via any admin API or audit log.
    pub async fn resolve_secret_for_runtime(
        &self,
        env_slug: &str,
        name: &str,
    ) -> Result<Option<String>, StateError> {
        let row =
            sqlx::query("SELECT encrypted_value FROM secrets WHERE environment = ? AND name = ?")
                .bind(env_slug)
                .bind(name)
                .fetch_optional(&self.pool)
                .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let encrypted_value: String = row.try_get("encrypted_value")?;
        let key = self.master_key_snapshot()?;
        let plaintext = open_str(&key, &encrypted_value)?;
        Ok(Some(plaintext))
    }

    fn master_key_snapshot(&self) -> Result<MasterKey, StateError> {
        let guard = self
            .master_key
            .read()
            .map_err(|_| StateError::InvalidArgument("master key lock poisoned".to_owned()))?;
        Ok(guard.clone())
    }

    // -------------------------------------------------------------------------
    // Audit log & retention
    // -------------------------------------------------------------------------

    pub async fn append_audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        details: Value,
    ) -> Result<i64, StateError> {
        audit::append_audit(&self.pool, actor, action, target, details).await
    }

    pub async fn list_audit(&self, limit: u32, offset: u32) -> Result<Vec<AuditEntry>, StateError> {
        audit::list_audit(&self.pool, limit, offset).await
    }

    pub async fn prune_audit(
        &self,
        retain_days: u32,
        export_jsonl_path: Option<&Path>,
    ) -> Result<u64, StateError> {
        audit::prune_audit(&self.pool, retain_days, export_jsonl_path).await
    }

    pub async fn prune_audit_before(
        &self,
        cutoff_rfc3339: &str,
        export_jsonl_path: Option<&Path>,
    ) -> Result<u64, StateError> {
        audit::prune_audit_before(&self.pool, cutoff_rfc3339, export_jsonl_path).await
    }

    pub async fn incremental_vacuum(&self) -> Result<(), StateError> {
        audit::incremental_vacuum(&self.pool).await
    }

    // -------------------------------------------------------------------------
    // Backup & Recovery Bundle
    // -------------------------------------------------------------------------

    pub async fn export_raw_state_db(&self, dest_path: &Path) -> Result<(), StateError> {
        backup::export_raw_state_db(&self.pool, dest_path).await
    }

    pub async fn export_recovery_bundle(&self, passphrase: &str) -> Result<Vec<u8>, StateError> {
        let key = self.master_key_snapshot()?;
        backup::export_recovery_bundle(&self.pool, &key, passphrase).await
    }
}

pub async fn reset_setting_in_pool(pool: &SqlitePool, key: &str) -> Result<bool, StateError> {
    let res = sqlx::query("DELETE FROM settings WHERE key = ? AND source = 'user'")
        .bind(key)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}

pub async fn reset_all_settings_in_pool(pool: &SqlitePool) -> Result<u64, StateError> {
    let res = sqlx::query("DELETE FROM settings WHERE source = 'user'")
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

fn validate_secret_name(name: &str) -> Result<(), StateError> {
    if name.is_empty() || name.trim() != name || name.contains('\0') {
        return Err(StateError::Validation(ValidationError::new(
            "name",
            "secret name must be non-empty without leading/trailing whitespace or NUL bytes",
        )));
    }
    Ok(())
}

fn desired_state_to_str(state: DesiredState) -> &'static str {
    match state {
        DesiredState::Running => "RUNNING",
        DesiredState::Stopped => "STOPPED",
    }
}

fn parse_desired_state(raw: &str) -> Result<DesiredState, StateError> {
    match raw {
        "RUNNING" => Ok(DesiredState::Running),
        "STOPPED" => Ok(DesiredState::Stopped),
        other => Err(StateError::InvalidArgument(format!(
            "unknown desired_state '{other}'"
        ))),
    }
}

fn app_kind_to_str(kind: AppKind) -> &'static str {
    match kind {
        AppKind::Database => "database",
        AppKind::Process => "process",
        AppKind::Static => "static",
    }
}

fn parse_app_kind(raw: &str) -> Result<AppKind, StateError> {
    match raw {
        "database" => Ok(AppKind::Database),
        "process" => Ok(AppKind::Process),
        "static" => Ok(AppKind::Static),
        other => Err(StateError::InvalidArgument(format!(
            "unknown app kind '{other}'"
        ))),
    }
}

fn decode_setting_row(row: &SqliteRow) -> Result<SettingRecord, StateError> {
    let value_raw: String = row.try_get("value")?;
    let source_raw: String = row.try_get("source")?;
    let source = SettingSource::parse(&source_raw).ok_or_else(|| {
        StateError::InvalidArgument(format!("unknown setting source '{source_raw}'"))
    })?;
    Ok(SettingRecord {
        key: row.try_get("key")?,
        value: serde_json::from_str(&value_raw)?,
        source,
        updated_at: row.try_get("updated_at")?,
    })
}

fn decode_environment_row(row: &SqliteRow) -> Result<Environment, StateError> {
    let slug: String = row.try_get("slug")?;
    let db_alias: String = row.try_get("alias")?;
    let alias = if db_alias == slug {
        None
    } else {
        Some(db_alias)
    };
    let display_name_raw: String = row.try_get("display_name")?;
    let display_name = Some(display_name_raw);
    let domains_raw: String = row.try_get("domains_json")?;
    let domains: Vec<String> = serde_json::from_str(&domains_raw)?;
    let canonical_raw: i64 = row.try_get("canonical_domain_only")?;
    let visible_raw: i64 = row.try_get("public_status_visible")?;
    let desired_raw: String = row.try_get("desired_state")?;

    Ok(Environment {
        schema_version: "1".to_owned(),
        slug,
        alias,
        display_name,
        group: row.try_get("group_name")?,
        domains,
        default_app: row.try_get("default_app")?,
        channel: row.try_get("channel")?,
        canonical_domain_only: canonical_raw != 0,
        public_status_visible: visible_raw != 0,
        desired_state: parse_desired_state(&desired_raw)?,
    })
}

fn decode_app_row(row: &SqliteRow) -> Result<App, StateError> {
    let name: String = row.try_get("name")?;
    let db_alias: String = row.try_get("alias")?;
    let alias = if db_alias == name {
        None
    } else {
        Some(db_alias)
    };
    let domains_raw: String = row.try_get("domains_json")?;
    let kind_raw: String = row.try_get("kind")?;
    let settings_raw: String = row.try_get("settings_json")?;
    let desired_raw: String = row.try_get("desired_state")?;
    let visible_raw: i64 = row.try_get("public_status_visible")?;
    let canonical_raw: i64 = row.try_get("canonical_domain_only")?;

    Ok(App {
        id: row.try_get("id")?,
        environment: row.try_get("environment")?,
        name,
        alias,
        display_name: row.try_get("display_name")?,
        domains: serde_json::from_str(&domains_raw)?,
        kind: parse_app_kind(&kind_raw)?,
        provider: row.try_get("provider")?,
        settings: serde_json::from_str(&settings_raw)?,
        desired_state: parse_desired_state(&desired_raw)?,
        public_status_visible: visible_raw != 0,
        canonical_domain_only: canonical_raw != 0,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

fn decode_port_block_row(row: &SqliteRow) -> Result<PortBlock, StateError> {
    let block_index_raw: i64 = row.try_get("block_index")?;
    let base_port_raw: i64 = row.try_get("base_port")?;
    let block_size_raw: i64 = row.try_get("block_size")?;
    Ok(PortBlock {
        environment: row.try_get("environment")?,
        block_index: u16::try_from(block_index_raw)
            .map_err(|_| StateError::InvalidArgument("block_index out of range".to_owned()))?,
        base_port: u16::try_from(base_port_raw)
            .map_err(|_| StateError::InvalidArgument("base_port out of range".to_owned()))?,
        block_size: u16::try_from(block_size_raw)
            .map_err(|_| StateError::InvalidArgument("block_size out of range".to_owned()))?,
        updated_at: row.try_get("updated_at")?,
    })
}

async fn fetch_environment_tx(
    tx: &mut Transaction<'_, Sqlite>,
    slug: &str,
) -> Result<Option<Environment>, StateError> {
    let row = sqlx::query(
        "SELECT slug, alias, display_name, group_name, domains_json, default_app, \
         channel, canonical_domain_only, public_status_visible, desired_state \
         FROM environments WHERE slug = ?",
    )
    .bind(slug)
    .fetch_optional(&mut **tx)
    .await?;
    row.as_ref().map(decode_environment_row).transpose()
}

async fn fetch_app_by_id_tx(
    tx: &mut Transaction<'_, Sqlite>,
    id: &str,
) -> Result<Option<App>, StateError> {
    let row = sqlx::query(
        "SELECT id, environment, name, alias, display_name, domains_json, kind, provider, \
         settings_json, desired_state, public_status_visible, canonical_domain_only, \
         created_at, updated_at \
         FROM apps WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    row.as_ref().map(decode_app_row).transpose()
}

async fn fetch_app_by_env_name_tx(
    tx: &mut Transaction<'_, Sqlite>,
    env_slug: &str,
    name: &str,
) -> Result<Option<App>, StateError> {
    let row = sqlx::query(
        "SELECT id, environment, name, alias, display_name, domains_json, kind, provider, \
         settings_json, desired_state, public_status_visible, canonical_domain_only, \
         created_at, updated_at \
         FROM apps WHERE environment = ? AND name = ?",
    )
    .bind(env_slug)
    .bind(name)
    .fetch_optional(&mut **tx)
    .await?;
    row.as_ref().map(decode_app_row).transpose()
}

async fn list_apps_tx(
    tx: &mut Transaction<'_, Sqlite>,
    env_slug: &str,
) -> Result<Vec<App>, StateError> {
    let rows = sqlx::query(
        "SELECT id, environment, name, alias, display_name, domains_json, kind, provider, \
         settings_json, desired_state, public_status_visible, canonical_domain_only, \
         created_at, updated_at \
         FROM apps WHERE environment = ? ORDER BY name ASC",
    )
    .bind(env_slug)
    .fetch_all(&mut **tx)
    .await?;
    rows.iter().map(decode_app_row).collect()
}

async fn ensure_env_alias_unique(
    tx: &mut Transaction<'_, Sqlite>,
    effective_alias: &str,
    exclude_slug: &str,
) -> Result<(), StateError> {
    let row =
        sqlx::query("SELECT slug FROM environments WHERE (alias = ? OR slug = ?) AND slug != ?")
            .bind(effective_alias)
            .bind(effective_alias)
            .bind(exclude_slug)
            .fetch_optional(&mut **tx)
            .await?;
    if let Some(row) = row {
        let other: String = row.try_get("slug")?;
        return Err(StateError::Conflict(format!(
            "environment alias '{effective_alias}' is already in use by environment '{other}'"
        )));
    }
    Ok(())
}

async fn ensure_app_name_and_alias_unique(
    tx: &mut Transaction<'_, Sqlite>,
    env_slug: &str,
    name: &str,
    effective_alias: &str,
    exclude_app_id: Option<&str>,
) -> Result<(), StateError> {
    let exclude = exclude_app_id.unwrap_or("");
    let row = sqlx::query(
        "SELECT name, alias FROM apps \
         WHERE environment = ? AND id != ? AND (name = ? OR alias = ? OR name = ? OR alias = ?)",
    )
    .bind(env_slug)
    .bind(exclude)
    .bind(name)
    .bind(effective_alias)
    .bind(effective_alias)
    .bind(name)
    .fetch_optional(&mut **tx)
    .await?;

    if let Some(row) = row {
        let existing_name: String = row.try_get("name")?;
        let existing_alias: String = row.try_get("alias")?;
        return Err(StateError::Conflict(format!(
            "app name '{name}' or alias '{effective_alias}' conflicts with existing app '{existing_name}' (alias '{existing_alias}') in environment '{env_slug}'"
        )));
    }
    Ok(())
}

async fn ensure_domains_unique(
    tx: &mut Transaction<'_, Sqlite>,
    domains: &[String],
    exclude_env_slug: Option<&str>,
    exclude_app_id: Option<&str>,
) -> Result<(), StateError> {
    if domains.is_empty() {
        return Ok(());
    }
    let candidate_set: HashSet<&str> = domains.iter().map(String::as_str).collect();

    let env_rows = sqlx::query("SELECT slug, domains_json FROM environments")
        .fetch_all(&mut **tx)
        .await?;
    for row in env_rows {
        let slug: String = row.try_get("slug")?;
        if exclude_env_slug == Some(slug.as_str()) {
            continue;
        }
        let raw: String = row.try_get("domains_json")?;
        let existing: Vec<String> = serde_json::from_str(&raw)?;
        for d in existing {
            if candidate_set.contains(d.as_str()) {
                return Err(StateError::Conflict(format!(
                    "domain '{d}' is already bound to environment '{slug}'"
                )));
            }
        }
    }

    let app_rows = sqlx::query("SELECT id, environment, name, domains_json FROM apps")
        .fetch_all(&mut **tx)
        .await?;
    for row in app_rows {
        let id: String = row.try_get("id")?;
        if exclude_app_id == Some(id.as_str()) {
            continue;
        }
        let env: String = row.try_get("environment")?;
        let name: String = row.try_get("name")?;
        let raw: String = row.try_get("domains_json")?;
        let existing: Vec<String> = serde_json::from_str(&raw)?;
        for d in existing {
            if candidate_set.contains(d.as_str()) {
                return Err(StateError::Conflict(format!(
                    "domain '{d}' is already bound to app '{env}/{name}'"
                )));
            }
        }
    }

    Ok(())
}

fn compute_base_port(
    range: PortRange,
    block_size: u16,
    block_index: u16,
) -> Result<u16, StateError> {
    let base = u32::from(range.start) + u32::from(block_index) * u32::from(block_size);
    let end = base + u32::from(block_size) - 1;
    if end > u32::from(range.end) {
        return Err(StateError::PortExhausted {
            range: format!("{}-{}", range.start, range.end),
            block_size,
        });
    }
    u16::try_from(base).map_err(|_| StateError::PortExhausted {
        range: format!("{}-{}", range.start, range.end),
        block_size,
    })
}

async fn allocate_port_block_tx(
    tx: &mut Transaction<'_, Sqlite>,
    env_slug: &str,
    range: PortRange,
    block_size: u16,
    now: &str,
) -> Result<PortBlock, StateError> {
    if let Some(row) = sqlx::query(
        "SELECT environment, block_index, base_port, block_size, updated_at \
         FROM port_blocks WHERE environment = ?",
    )
    .bind(env_slug)
    .fetch_optional(&mut **tx)
    .await?
    {
        return decode_port_block_row(&row);
    }

    let max_blocks = range.len() / u32::from(block_size);
    let used_rows = sqlx::query("SELECT block_index FROM port_blocks")
        .fetch_all(&mut **tx)
        .await?;
    let mut used = HashSet::with_capacity(used_rows.len());
    for row in used_rows {
        let idx: i64 = row.try_get("block_index")?;
        if let Ok(idx_u16) = u16::try_from(idx) {
            used.insert(idx_u16);
        }
    }

    let mut chosen: Option<u16> = None;
    for candidate in 1..max_blocks {
        let idx = u16::try_from(candidate).map_err(|_| StateError::PortExhausted {
            range: format!("{}-{}", range.start, range.end),
            block_size,
        })?;
        if !used.contains(&idx) {
            chosen = Some(idx);
            break;
        }
    }

    let block_index = chosen.ok_or_else(|| StateError::PortExhausted {
        range: format!("{}-{}", range.start, range.end),
        block_size,
    })?;
    let base_port = compute_base_port(range, block_size, block_index)?;

    sqlx::query(
        "INSERT INTO port_blocks (environment, block_index, base_port, block_size, updated_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(env_slug)
    .bind(i64::from(block_index))
    .bind(i64::from(base_port))
    .bind(i64::from(block_size))
    .bind(now)
    .execute(&mut **tx)
    .await?;

    Ok(PortBlock {
        environment: env_slug.to_owned(),
        block_index,
        base_port,
        block_size,
        updated_at: now.to_owned(),
    })
}
