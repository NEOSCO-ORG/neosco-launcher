pub mod drivers;
pub mod export;
pub mod query;
pub mod schema;

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use crate::contracts::app::{App, AppKind};
use crate::state::{StateError, StateStore};

pub use drivers::{
    HostPlatform, OracleDriverCatalogEntry, OracleDriverStatus, catalog_entry_for_platform,
    download_oracle_driver, download_oracle_driver_with_entry, driver_status,
    oracle_driver_catalog, oracle_driver_dir,
};
pub use export::{export_csv, export_json, export_json_result};
pub use query::{
    DEFAULT_QUERY_TIMEOUT_SECS, MAX_QUERY_ROWS, QueryCancellationRegistry, QueryRequest,
    QueryResult, execute_query, execute_query_with_registry, is_read_only_sql, validate_sql_mode,
};
pub use schema::{ColumnInfo, SchemaInfo, SchemaTree, TableInfo, inspect_schema};

/// Supported database providers for database applications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DbProvider {
    Sqlite,
    Postgres,
    Mysql,
    SqlServer,
    Oracle,
}

impl DbProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::SqlServer => "sqlserver",
            Self::Oracle => "oracle",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DbError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sqlite" | "sqlite3" => Ok(Self::Sqlite),
            "postgres" | "postgresql" | "pg" => Ok(Self::Postgres),
            "mysql" | "mariadb" => Ok(Self::Mysql),
            "sqlserver" | "mssql" | "sql_server" | "sql-server" => Ok(Self::SqlServer),
            "oracle" | "oracledb" => Ok(Self::Oracle),
            other => Err(DbError::UnsupportedProvider(other.to_owned())),
        }
    }

    pub fn default_port(self) -> Option<u16> {
        match self {
            Self::Sqlite => None,
            Self::Postgres => Some(5432),
            Self::Mysql => Some(3306),
            Self::SqlServer => Some(1433),
            Self::Oracle => Some(1521),
        }
    }
}

impl fmt::Display for DbProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors returned by database query, schema inspection, export, and driver management operations.
#[derive(Debug, Error)]
pub enum DbError {
    #[error("application '{0}' is not a database app")]
    NotDatabaseApp(String),

    #[error("unsupported database provider '{0}'")]
    UnsupportedProvider(String),

    #[error("invalid database configuration: {0}")]
    InvalidConfig(String),

    #[error("referenced password secret '{0}' was not found")]
    MissingSecret(String),

    #[error("read-only mode violation: {0}")]
    ReadOnlyViolation(String),

    #[error("query timed out after {timeout_secs}s")]
    Timeout { timeout_secs: u64 },

    #[error("query '{query_id}' was cancelled")]
    Cancelled { query_id: String },

    #[error("{message}")]
    DriverNotInstalled {
        driver: String,
        install_dir: String,
        message: String,
    },

    #[error("driver SHA-256 mismatch: expected {expected}, got {actual}")]
    DriverChecksumMismatch { expected: String, actual: String },

    #[error("database connection failed: {0}")]
    ConnectionFailed(String),

    #[error("query execution failed: {0}")]
    QueryFailed(String),

    #[error("export serialization error: {0}")]
    Serialization(String),

    #[error("state store error: {0}")]
    State(#[from] StateError),

    #[error("HTTP transfer failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("zip archive error: {0}")]
    Zip(#[from] zip::result::ZipError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// JSON settings structure accepted inside `App.settings` for `AppKind::Database`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseAppSettings {
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default, alias = "password_ref")]
    pub password_ref: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default, alias = "read_only")]
    pub read_only: Option<bool>,
    #[serde(default, alias = "trust_server_certificate")]
    pub trust_server_certificate: Option<bool>,
}

/// Fully resolved database connection parameters (never logs passwords or credentials).
#[derive(Clone)]
pub struct ResolvedDbConnection {
    pub app_id: String,
    pub environment: String,
    pub app_name: String,
    pub provider: DbProvider,
    pub url: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub read_only: bool,
    pub trust_server_certificate: bool,
    pub data_dir: PathBuf,
}

impl fmt::Debug for ResolvedDbConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedDbConnection")
            .field("app_id", &self.app_id)
            .field("environment", &self.environment)
            .field("app_name", &self.app_name)
            .field("provider", &self.provider)
            .field("url", &self.url.as_ref().map(|_| "[REDACTED]"))
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("read_only", &self.read_only)
            .finish()
    }
}

/// Extracted connection coordinates and credentials for host-based providers and backup tools.
#[derive(Clone)]
pub struct HostPortDbCreds {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl fmt::Debug for HostPortDbCreds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostPortDbCreds")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl ResolvedDbConnection {
    /// Resolves a [`ResolvedDbConnection`] from an [`App`] record and [`StateStore`] secrets.
    pub async fn from_app(app: &App, store: &StateStore) -> Result<Self, DbError> {
        if app.kind != AppKind::Database {
            return Err(DbError::NotDatabaseApp(format!(
                "{}/{}",
                app.environment, app.name
            )));
        }

        let settings: DatabaseAppSettings = serde_json::from_value(app.settings.clone())
            .map_err(|err| DbError::InvalidConfig(format!("invalid database settings: {err}")))?;

        let raw_provider = app
            .provider
            .as_deref()
            .or(settings.provider.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DbError::InvalidConfig("missing database provider".to_owned()))?;
        let provider = DbProvider::parse(raw_provider)?;

        let password = if let Some(ref secret_name) = settings.password_ref
            && !secret_name.trim().is_empty()
        {
            let resolved = store
                .resolve_secret_for_runtime(&app.environment, secret_name.trim())
                .await?
                .ok_or_else(|| DbError::MissingSecret(secret_name.trim().to_owned()))?;
            Some(resolved)
        } else {
            settings.password.filter(|p| !p.is_empty())
        };

        let database = settings
            .database
            .filter(|s| !s.trim().is_empty())
            .or_else(|| settings.path.filter(|s| !s.trim().is_empty()));

        Ok(Self {
            app_id: app.id.clone(),
            environment: app.environment.clone(),
            app_name: app.name.clone(),
            provider,
            url: settings.url.filter(|s| !s.trim().is_empty()),
            host: settings.host.filter(|s| !s.trim().is_empty()),
            port: settings.port.or_else(|| provider.default_port()),
            database,
            username: settings.username.filter(|s| !s.trim().is_empty()),
            password,
            read_only: settings.read_only.unwrap_or(false),
            trust_server_certificate: settings.trust_server_certificate.unwrap_or(true),
            data_dir: store.data_dir().to_path_buf(),
        })
    }

    /// Returns the filesystem path for a file-backed SQLite database app.
    pub fn sqlite_file_path(&self) -> Result<PathBuf, DbError> {
        if self.provider != DbProvider::Sqlite {
            return Err(DbError::InvalidConfig(
                "sqlite_file_path called for non-SQLite provider".to_owned(),
            ));
        }

        if let Some(ref raw_url) = self.url {
            let trimmed = raw_url.trim();
            if trimmed == "sqlite::memory:" || trimmed == ":memory:" {
                return Err(DbError::InvalidConfig(
                    "in-memory SQLite databases do not have a filesystem path".to_owned(),
                ));
            }
            if let Some(rest) = trimmed.strip_prefix("sqlite://") {
                let path_part = rest.split('?').next().unwrap_or(rest);
                if path_part.is_empty() || path_part == ":memory:" {
                    return Err(DbError::InvalidConfig(
                        "SQLite URL does not specify a file path".to_owned(),
                    ));
                }
                return Ok(PathBuf::from(path_part));
            }
            if let Some(rest) = trimmed.strip_prefix("sqlite:") {
                let path_part = rest.split('?').next().unwrap_or(rest);
                if path_part.is_empty() || path_part == ":memory:" {
                    return Err(DbError::InvalidConfig(
                        "SQLite URL does not specify a file path".to_owned(),
                    ));
                }
                return Ok(PathBuf::from(path_part));
            }
            return Ok(PathBuf::from(trimmed));
        }

        if let Some(ref db_path) = self.database {
            let trimmed = db_path.trim();
            if trimmed == ":memory:" {
                return Err(DbError::InvalidConfig(
                    "in-memory SQLite databases do not have a filesystem path".to_owned(),
                ));
            }
            return Ok(PathBuf::from(trimmed));
        }

        Err(DbError::InvalidConfig(
            "SQLite database requires 'url' or 'database' path".to_owned(),
        ))
    }

    /// Builds a connection URI for SQLx-backed providers (`sqlite`, `postgres`, `mysql`).
    pub fn sqlx_connection_url(&self) -> Result<String, DbError> {
        if let Some(ref raw_url) = self.url {
            let trimmed = raw_url.trim();
            if self.provider == DbProvider::Sqlite {
                if trimmed.starts_with("sqlite:") {
                    return Ok(trimmed.to_owned());
                }
                return Ok(format!("sqlite://{trimmed}"));
            }
            if let Ok(mut parsed) = Url::parse(trimmed) {
                if parsed.username().is_empty()
                    && let Some(ref user) = self.username
                {
                    let _ = parsed.set_username(user);
                }
                if parsed.password().is_none()
                    && let Some(ref pass) = self.password
                {
                    let _ = parsed.set_password(Some(pass));
                }
                return Ok(parsed.to_string());
            }
            return Ok(trimmed.to_owned());
        }

        match self.provider {
            DbProvider::Sqlite => {
                let path = self.database.as_deref().ok_or_else(|| {
                    DbError::InvalidConfig("SQLite requires 'url' or 'database' path".to_owned())
                })?;
                if path == ":memory:" {
                    Ok("sqlite::memory:".to_owned())
                } else {
                    Ok(format!("sqlite://{path}"))
                }
            }
            DbProvider::Postgres | DbProvider::Mysql => {
                let scheme = match self.provider {
                    DbProvider::Postgres => "postgres",
                    DbProvider::Mysql => "mysql",
                    _ => unreachable!(),
                };
                let host = self.host.as_deref().unwrap_or("127.0.0.1");
                let port = self
                    .port
                    .or_else(|| self.provider.default_port())
                    .unwrap_or(5432);
                let db = self.database.as_deref().ok_or_else(|| {
                    DbError::InvalidConfig(format!("{scheme} requires 'url' or 'database'"))
                })?;
                let mut url = Url::parse(&format!("{scheme}://{host}:{port}/"))
                    .map_err(|err| DbError::InvalidConfig(format!("invalid host/port: {err}")))?;
                if let Some(ref user) = self.username {
                    let _ = url.set_username(user);
                }
                if let Some(ref pass) = self.password {
                    let _ = url.set_password(Some(pass));
                }
                url.set_path(&format!("/{}", db.trim_start_matches('/')));
                Ok(url.to_string())
            }
            DbProvider::SqlServer | DbProvider::Oracle => Err(DbError::InvalidConfig(format!(
                "{} does not use an SQLx URL",
                self.provider
            ))),
        }
    }

    /// Resolves `(host, port, database, username, password)` for host-based providers and CLI tools.
    pub fn host_port_db_creds(&self) -> Result<HostPortDbCreds, DbError> {
        if let Some(ref raw_url) = self.url
            && let Ok(parsed) = Url::parse(raw_url.trim())
        {
            let host = parsed
                .host_str()
                .map(str::to_owned)
                .or_else(|| self.host.clone())
                .unwrap_or_else(|| "127.0.0.1".to_owned());
            let port = parsed
                .port()
                .or(self.port)
                .or_else(|| self.provider.default_port())
                .ok_or_else(|| DbError::InvalidConfig("missing database port".to_owned()))?;
            let db_from_url = parsed.path().trim_start_matches('/').to_owned();
            let database = if !db_from_url.is_empty() {
                db_from_url
            } else {
                self.database
                    .clone()
                    .ok_or_else(|| DbError::InvalidConfig("missing database name".to_owned()))?
            };
            let username = if !parsed.username().is_empty() {
                Some(parsed.username().to_owned())
            } else {
                self.username.clone()
            };
            let password = parsed
                .password()
                .map(str::to_owned)
                .or_else(|| self.password.clone());
            return Ok(HostPortDbCreds {
                host,
                port,
                database,
                username,
                password,
            });
        }

        let host = self.host.clone().unwrap_or_else(|| "127.0.0.1".to_owned());
        let port = self
            .port
            .or_else(|| self.provider.default_port())
            .ok_or_else(|| DbError::InvalidConfig("missing database port".to_owned()))?;
        let database = self
            .database
            .clone()
            .ok_or_else(|| DbError::InvalidConfig("missing database name".to_owned()))?;
        Ok(HostPortDbCreds {
            host,
            port,
            database,
            username: self.username.clone(),
            password: self.password.clone(),
        })
    }
}
