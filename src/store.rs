use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, SecondsFormat, Utc};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::domain::{ComponentState, DesiredState, EnvironmentDocument, MaintenanceWindow};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentRecord {
    pub slug: String,
    pub document: EnvironmentDocument,
    pub desired_state: DesiredState,
    /// Base of the environment's internal port block. Managed by the launcher,
    /// not by the environment document.
    pub port_base: Option<u16>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentRuntime {
    pub slug: String,
    pub component: String,
    pub enabled: bool,
    pub version: Option<String>,
    pub artifact_dir: Option<String>,
    pub port: Option<u16>,
    pub pid: Option<u32>,
    pub state: ComponentState,
    pub health: Option<String>,
    pub started_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupPolicy {
    pub enabled: bool,
    pub interval_hours: u64,
    pub retention: usize,
    pub before_deploy: bool,
}

impl Default for BackupPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_hours: 24,
            retention: 7,
            before_deploy: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupPolicyRecord {
    pub policy: BackupPolicy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_backup_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentCompat {
    pub schema_version: u32,
    pub min_schema_version: u32,
    pub max_schema_version: u32,
    pub rollback_safe: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredEvent {
    pub id: i64,
    pub slug: Option<String>,
    pub kind: String,
    pub message: String,
    pub created_at: String,
}

pub struct Store {
    conn: Mutex<Connection>,
}

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn parse_desired(value: &str) -> DesiredState {
    match value {
        "RUNNING" => DesiredState::Running,
        _ => DesiredState::Stopped,
    }
}

fn parse_state(value: &str) -> ComponentState {
    match value {
        "STOPPED" => ComponentState::Stopped,
        "STARTING" => ComponentState::Starting,
        "RUNNING" => ComponentState::Running,
        "DEGRADED" => ComponentState::Degraded,
        "FAILED" => ComponentState::Failed,
        "SERVING" => ComponentState::Serving,
        "UPDATING" => ComponentState::Updating,
        "ROLLING_BACK" => ComponentState::RollingBack,
        _ => ComponentState::Failed,
    }
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create state directory {}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("open state database {}", path.display()))?;
        Self::from_connection(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS environments (
                slug TEXT PRIMARY KEY,
                document TEXT NOT NULL,
                desired_state TEXT NOT NULL,
                port_base INTEGER,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS environments_port_base
                ON environments(port_base) WHERE port_base IS NOT NULL;
            CREATE TABLE IF NOT EXISTS components (
                slug TEXT NOT NULL,
                component TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                version TEXT,
                artifact_dir TEXT,
                port INTEGER,
                pid INTEGER,
                state TEXT NOT NULL,
                health TEXT,
                started_at TEXT,
                PRIMARY KEY (slug, component),
                FOREIGN KEY (slug) REFERENCES environments(slug) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS secrets (
                slug TEXT NOT NULL,
                name TEXT NOT NULL,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (slug, name)
            );
            CREATE TABLE IF NOT EXISTS backup_policy (
                slug TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL,
                interval_hours INTEGER NOT NULL,
                retention INTEGER NOT NULL,
                before_deploy INTEGER NOT NULL,
                upload INTEGER NOT NULL,
                last_backup_at TEXT,
                FOREIGN KEY (slug) REFERENCES environments(slug) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS maintenance (
                slug TEXT NOT NULL,
                id TEXT NOT NULL,
                starts_at TEXT NOT NULL,
                ends_at TEXT NOT NULL,
                message TEXT,
                allowed_ips TEXT NOT NULL,
                PRIMARY KEY (slug, id),
                FOREIGN KEY (slug) REFERENCES environments(slug) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS component_compat (
                slug TEXT NOT NULL,
                component TEXT NOT NULL,
                schema_version INTEGER NOT NULL,
                min_schema_version INTEGER NOT NULL,
                max_schema_version INTEGER NOT NULL,
                rollback_safe INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (slug, component),
                FOREIGN KEY (slug) REFERENCES environments(slug) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS component_previous (
                slug TEXT NOT NULL,
                component TEXT NOT NULL,
                artifact_dir TEXT NOT NULL,
                PRIMARY KEY (slug, component)
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                slug TEXT,
                kind TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS launcher_admin (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS launcher_sessions (
                token_hash TEXT PRIMARY KEY,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            "#,
        )?;
        let environment_columns: Vec<String> = conn
            .prepare("PRAGMA table_info(environments)")?
            .query_map([], |row| row.get::<_, String>(1))?
            .filter_map(Result::ok)
            .collect();
        if !environment_columns
            .iter()
            .any(|column| column == "port_base")
        {
            conn.execute("ALTER TABLE environments ADD COLUMN port_base INTEGER", [])?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn admin_password_hash(&self) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT password_hash FROM launcher_admin WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn set_admin_password(&self, hash: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO launcher_admin (id, password_hash, created_at) VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET password_hash = excluded.password_hash",
            params![hash, now()],
        )?;
        Ok(())
    }

    pub fn create_admin_session(&self, ttl_seconds: i64) -> Result<String> {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let token = URL_SAFE_NO_PAD.encode(bytes);
        let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
        let created_at = now();
        let expires_at = (Utc::now() + chrono::Duration::seconds(ttl_seconds))
            .to_rfc3339_opts(SecondsFormat::Millis, true);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO launcher_sessions (token_hash, expires_at, created_at) VALUES (?1, ?2, ?3)",
            params![token_hash, expires_at, created_at],
        )?;
        Ok(token)
    }

    pub fn validate_admin_session(&self, token: &str) -> Result<bool> {
        let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
        let conn = self.conn.lock().unwrap();
        let expires_at: Option<String> = conn
            .query_row(
                "SELECT expires_at FROM launcher_sessions WHERE token_hash = ?1",
                params![token_hash],
                |row| row.get(0),
            )
            .optional()?;
        let Some(expires_at) = expires_at else {
            return Ok(false);
        };
        let Ok(expires) = DateTime::parse_from_rfc3339(&expires_at) else {
            conn.execute(
                "DELETE FROM launcher_sessions WHERE token_hash = ?1",
                params![token_hash],
            )?;
            return Ok(false);
        };
        if expires.with_timezone(&Utc) <= Utc::now() {
            conn.execute(
                "DELETE FROM launcher_sessions WHERE token_hash = ?1",
                params![token_hash],
            )?;
            return Ok(false);
        }
        Ok(true)
    }

    pub fn delete_admin_session(&self, token: &str) -> Result<()> {
        let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM launcher_sessions WHERE token_hash = ?1",
            params![token_hash],
        )?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn delete_setting(&self, key: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM settings WHERE key = ?1", params![key])?;
        Ok(())
    }

    pub fn delete_settings_prefix(&self, prefix: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM settings WHERE key LIKE ?1",
            params![format!("{prefix}%")],
        )?;
        Ok(())
    }

    pub fn insert_environment(
        &self,
        document: &EnvironmentDocument,
        desired_state: DesiredState,
    ) -> Result<()> {
        self.insert_environment_at(document, desired_state, None)
    }

    pub fn insert_environment_at(
        &self,
        document: &EnvironmentDocument,
        desired_state: DesiredState,
        port_base: Option<u16>,
    ) -> Result<()> {
        let json = serde_json::to_string(document)?;
        let timestamp = now();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"INSERT INTO environments (slug, document, desired_state, port_base, created_at, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?5)
               ON CONFLICT(slug) DO UPDATE SET
                 document = excluded.document,
                 updated_at = excluded.updated_at"#,
            params![
                document.slug,
                json,
                desired_state.as_str(),
                port_base,
                timestamp
            ],
        )?;
        Ok(())
    }

    pub fn set_port_base(&self, slug: &str, port_base: Option<u16>) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE environments SET port_base = ?2, updated_at = ?3 WHERE slug = ?1",
            params![slug, port_base, now()],
        )?;
        Ok(())
    }

    pub fn replace_environment(&self, document: &EnvironmentDocument) -> Result<()> {
        let json = serde_json::to_string(document)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE environments SET document = ?2, updated_at = ?3 WHERE slug = ?1",
            params![document.slug, json, now()],
        )?;
        Ok(())
    }

    pub fn list_environments(&self) -> Result<Vec<EnvironmentRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut statement = conn.prepare(
            "SELECT slug, document, desired_state, port_base, created_at, updated_at FROM environments ORDER BY slug",
        )?;
        let rows = statement.query_map([], |row| {
            let slug: String = row.get(0)?;
            let document_json: String = row.get(1)?;
            let desired: String = row.get(2)?;
            let port_base: Option<u16> = row.get(3)?;
            let created_at: String = row.get(4)?;
            let updated_at: String = row.get(5)?;
            Ok((
                slug,
                document_json,
                desired,
                port_base,
                created_at,
                updated_at,
            ))
        })?;

        let mut result = Vec::new();
        for row in rows {
            let (slug, document_json, desired, port_base, created_at, updated_at) = row?;
            let document: EnvironmentDocument = serde_json::from_str(&document_json)?;
            result.push(EnvironmentRecord {
                slug,
                document,
                desired_state: parse_desired(&desired),
                port_base,
                created_at,
                updated_at,
            });
        }
        Ok(result)
    }

    pub fn get_environment(&self, slug: &str) -> Result<Option<EnvironmentRecord>> {
        Ok(self
            .list_environments()?
            .into_iter()
            .find(|record| record.slug == slug))
    }

    pub fn set_desired_state(&self, slug: &str, state: DesiredState) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE environments SET desired_state = ?2, updated_at = ?3 WHERE slug = ?1",
            params![slug, state.as_str(), now()],
        )?;
        Ok(())
    }

    pub fn delete_environment(&self, slug: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM environments WHERE slug = ?1", params![slug])?;
        Ok(())
    }

    pub fn upsert_component(&self, runtime: &ComponentRuntime) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"INSERT INTO components
                 (slug, component, enabled, version, artifact_dir, port, pid, state, health, started_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
               ON CONFLICT(slug, component) DO UPDATE SET
                 enabled = excluded.enabled,
                 version = excluded.version,
                 artifact_dir = excluded.artifact_dir,
                 port = excluded.port,
                 pid = excluded.pid,
                 state = excluded.state,
                 health = excluded.health,
                 started_at = excluded.started_at"#,
            params![
                runtime.slug,
                runtime.component,
                runtime.enabled as i64,
                runtime.version,
                runtime.artifact_dir,
                runtime.port,
                runtime.pid,
                runtime.state.as_str(),
                runtime.health,
                runtime.started_at
            ],
        )?;
        Ok(())
    }

    pub fn list_components(&self, slug: &str) -> Result<Vec<ComponentRuntime>> {
        let conn = self.conn.lock().unwrap();
        let mut statement = conn.prepare(
            r#"SELECT slug, component, enabled, version, artifact_dir, port, pid, state, health, started_at
               FROM components WHERE slug = ?1 ORDER BY component"#,
        )?;
        let rows = statement.query_map(params![slug], |row| {
            Ok(ComponentRuntime {
                slug: row.get(0)?,
                component: row.get(1)?,
                enabled: row.get::<_, i64>(2)? != 0,
                version: row.get(3)?,
                artifact_dir: row.get(4)?,
                port: row.get::<_, Option<i64>>(5)?.map(|value| value as u16),
                pid: row.get::<_, Option<i64>>(6)?.map(|value| value as u32),
                state: parse_state(&row.get::<_, String>(7)?),
                health: row.get(8)?,
                started_at: row.get(9)?,
            })
        })?;
        let mut result = Vec::new();
        for row in rows {
            result.push(row?);
        }
        Ok(result)
    }

    pub fn get_component(&self, slug: &str, component: &str) -> Result<Option<ComponentRuntime>> {
        Ok(self
            .list_components(slug)?
            .into_iter()
            .find(|runtime| runtime.component == component))
    }

    pub fn set_secret(&self, slug: &str, name: &str, encrypted: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"INSERT INTO secrets (slug, name, value, updated_at)
               VALUES (?1, ?2, ?3, ?4)
               ON CONFLICT(slug, name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at"#,
            params![slug, name, encrypted, now()],
        )?;
        Ok(())
    }

    pub fn get_secret(&self, slug: &str, name: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        let value = conn
            .query_row(
                "SELECT value FROM secrets WHERE slug = ?1 AND name = ?2",
                params![slug, name],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value)
    }

    pub fn list_secret_names(&self, slug: &str) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut statement =
            conn.prepare("SELECT name FROM secrets WHERE slug = ?1 ORDER BY name")?;
        let rows = statement.query_map(params![slug], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<String>>>()?)
    }

    pub fn delete_secret(&self, slug: &str, name: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let changed = conn.execute(
            "DELETE FROM secrets WHERE slug = ?1 AND name = ?2",
            params![slug, name],
        )?;
        Ok(changed > 0)
    }

    pub fn get_backup_policy(&self, slug: &str) -> Result<Option<BackupPolicyRecord>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT enabled, interval_hours, retention, before_deploy, upload, last_backup_at FROM backup_policy WHERE slug = ?1",
                params![slug],
                |row| {
                    Ok(BackupPolicyRecord {
                        policy: BackupPolicy {
                            enabled: row.get::<_, i64>(0)? != 0,
                            interval_hours: row.get::<_, i64>(1)? as u64,
                            retention: row.get::<_, i64>(2)? as usize,
                            before_deploy: row.get::<_, i64>(3)? != 0,
                        },
                        last_backup_at: row.get(5)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn set_backup_policy(&self, slug: &str, policy: &BackupPolicy) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"INSERT INTO backup_policy
                 (slug, enabled, interval_hours, retention, before_deploy, upload, last_backup_at)
               VALUES (?1, ?2, ?3, ?4, ?5, 0, NULL)
               ON CONFLICT(slug) DO UPDATE SET
                 enabled = excluded.enabled,
                 interval_hours = excluded.interval_hours,
                 retention = excluded.retention,
                 before_deploy = excluded.before_deploy,
                 upload = 0"#,
            params![
                slug,
                policy.enabled as i64,
                policy.interval_hours as i64,
                policy.retention as i64,
                policy.before_deploy as i64
            ],
        )?;
        Ok(())
    }

    pub fn set_last_backup(&self, slug: &str, at: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE backup_policy SET last_backup_at = ?2 WHERE slug = ?1",
            params![slug, at],
        )?;
        Ok(())
    }

    pub fn replace_maintenance(&self, slug: &str, windows: &[MaintenanceWindow]) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let transaction = conn.transaction()?;
        transaction.execute("DELETE FROM maintenance WHERE slug = ?1", params![slug])?;
        for window in windows {
            transaction.execute(
                "INSERT INTO maintenance (slug, id, starts_at, ends_at, message, allowed_ips) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    slug,
                    window.id,
                    window.starts_at,
                    window.ends_at,
                    window.message,
                    serde_json::to_string(&window.allowed_ips)?
                ],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn list_maintenance(&self, slug: &str) -> Result<Vec<MaintenanceWindow>> {
        let conn = self.conn.lock().unwrap();
        let mut statement = conn.prepare(
            "SELECT id, starts_at, ends_at, message, allowed_ips FROM maintenance WHERE slug = ?1 ORDER BY starts_at",
        )?;
        let rows = statement.query_map(params![slug], |row| {
            let allowed: String = row.get(4)?;
            Ok(MaintenanceWindow {
                id: row.get(0)?,
                starts_at: row.get(1)?,
                ends_at: row.get(2)?,
                message: row.get(3)?,
                allowed_ips: serde_json::from_str(&allowed).unwrap_or_default(),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn set_compat(
        &self,
        slug: &str,
        component: &str,
        schema_version: u32,
        min_schema_version: u32,
        max_schema_version: u32,
        rollback_safe: bool,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"INSERT INTO component_compat
                 (slug, component, schema_version, min_schema_version, max_schema_version, rollback_safe, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
               ON CONFLICT(slug, component) DO UPDATE SET
                 schema_version = excluded.schema_version,
                 min_schema_version = excluded.min_schema_version,
                 max_schema_version = excluded.max_schema_version,
                 rollback_safe = excluded.rollback_safe,
                 updated_at = excluded.updated_at"#,
            params![
                slug,
                component,
                schema_version,
                min_schema_version,
                max_schema_version,
                rollback_safe as i64,
                now()
            ],
        )?;
        Ok(())
    }

    pub fn get_compat(&self, slug: &str, component: &str) -> Result<Option<ComponentCompat>> {
        let conn = self.conn.lock().unwrap();
        let compat = conn
            .query_row(
                "SELECT schema_version, min_schema_version, max_schema_version, rollback_safe FROM component_compat WHERE slug = ?1 AND component = ?2",
                params![slug, component],
                |row| {
                    Ok(ComponentCompat {
                        schema_version: row.get(0)?,
                        min_schema_version: row.get(1)?,
                        max_schema_version: row.get(2)?,
                        rollback_safe: row.get::<_, i64>(3)? != 0,
                    })
                },
            )
            .optional()?;
        Ok(compat)
    }

    pub fn clear_compat(&self, slug: &str, component: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM component_compat WHERE slug = ?1 AND component = ?2",
            params![slug, component],
        )?;
        Ok(())
    }

    pub fn set_previous(&self, slug: &str, component: &str, artifact_dir: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"INSERT INTO component_previous (slug, component, artifact_dir)
               VALUES (?1, ?2, ?3)
               ON CONFLICT(slug, component) DO UPDATE SET artifact_dir = excluded.artifact_dir"#,
            params![slug, component, artifact_dir],
        )?;
        Ok(())
    }

    pub fn get_previous(&self, slug: &str, component: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        let value = conn
            .query_row(
                "SELECT artifact_dir FROM component_previous WHERE slug = ?1 AND component = ?2",
                params![slug, component],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value)
    }

    pub fn clear_previous(&self, slug: &str, component: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM component_previous WHERE slug = ?1 AND component = ?2",
            params![slug, component],
        )?;
        Ok(())
    }

    pub fn update_component_state(
        &self,
        slug: &str,
        component: &str,
        state: ComponentState,
        health: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE components SET state = ?3, health = ?4 WHERE slug = ?1 AND component = ?2",
            params![slug, component, state.as_str(), health],
        )?;
        Ok(())
    }

    pub fn add_event(&self, slug: Option<&str>, kind: &str, message: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO events (slug, kind, message, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![slug, kind, message, now()],
        )?;
        Ok(())
    }

    pub fn list_events(&self, limit: usize) -> Result<Vec<StoredEvent>> {
        let conn = self.conn.lock().unwrap();
        let mut statement = conn.prepare(
            "SELECT id, slug, kind, message, created_at FROM events ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit as i64], |row| {
            Ok(StoredEvent {
                id: row.get(0)?,
                slug: row.get(1)?,
                kind: row.get(2)?,
                message: row.get(3)?,
                created_at: row.get(4)?,
            })
        })?;
        let mut result = Vec::new();
        for row in rows {
            result.push(row?);
        }
        Ok(result)
    }

    pub fn event_count(&self) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let count = conn
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
            .optional()?
            .unwrap_or(0);
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Channel, Database, DatabaseMode};
    use std::collections::BTreeMap;

    fn document(slug: &str) -> EnvironmentDocument {
        EnvironmentDocument {
            schema_version: "1".into(),
            slug: slug.into(),
            display_name: None,
            client: "cnu".into(),
            channel: Channel::Stable,
            require_tags: vec![],
            database: Database {
                mode: DatabaseMode::External,
                url: "jdbc:postgresql://db:5432/cnu".into(),
                username: "cnu".into(),
                password_ref: "cnu-db".into(),
            },
            components: BTreeMap::new(),
        }
    }

    #[test]
    fn persists_environments_across_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("launcher.db");
        {
            let store = Store::open(&path).unwrap();
            store
                .insert_environment(&document("cnu-prod"), DesiredState::Running)
                .unwrap();
            store
                .add_event(Some("cnu-prod"), "created", "environment created")
                .unwrap();
        }
        let store = Store::open(&path).unwrap();
        let environments = store.list_environments().unwrap();
        assert_eq!(environments.len(), 1);
        assert_eq!(environments[0].slug, "cnu-prod");
        assert_eq!(environments[0].desired_state, DesiredState::Running);
        assert_eq!(store.event_count().unwrap(), 1);
    }

    #[test]
    fn cascade_deletes_components() {
        let store = Store::open_in_memory().unwrap();
        store
            .insert_environment(&document("cnu-prod"), DesiredState::Stopped)
            .unwrap();
        store
            .upsert_component(&ComponentRuntime {
                slug: "cnu-prod".into(),
                component: "backend".into(),
                enabled: true,
                version: Some("3.4.0".into()),
                artifact_dir: None,
                port: None,
                pid: None,
                state: ComponentState::Stopped,
                health: None,
                started_at: None,
            })
            .unwrap();
        assert_eq!(store.list_components("cnu-prod").unwrap().len(), 1);
        store.delete_environment("cnu-prod").unwrap();
        assert_eq!(store.list_components("cnu-prod").unwrap().len(), 0);
    }
}
