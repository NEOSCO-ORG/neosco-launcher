use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};
use sqlx::mysql::MySqlConnectOptions;
use sqlx::postgres::PgConnectOptions;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{
    Column, Connection, Either, Executor, MySqlConnection, PgConnection, Row, SqliteConnection,
    TypeInfo, ValueRef,
};
use tiberius::ColumnData;
use tokio::sync::watch;
use tokio_util::compat::TokioAsyncWriteCompatExt;
use uuid::Uuid;

use super::drivers::oracle_driver_dir;
use super::schema::build_tiberius_config;
use super::{DbError, DbProvider, ResolvedDbConnection};

/// Maximum number of rows returned by any query console request.
pub const MAX_QUERY_ROWS: usize = 500;

/// Default query execution timeout in seconds (`30s`).
pub const DEFAULT_QUERY_TIMEOUT_SECS: u64 = 30;

/// Query execution request payload.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryRequest {
    pub sql: String,
    #[serde(default)]
    pub allow_write: bool,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    #[serde(default)]
    pub max_rows: Option<usize>,
    #[serde(default)]
    pub query_id: Option<String>,
}

/// Query execution response payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryResult {
    pub query_id: String,
    pub provider: DbProvider,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    pub row_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows_affected: Option<u64>,
    pub truncated: bool,
    pub duration_ms: u64,
    pub read_only: bool,
}

/// Thread-safe registry tracking active queries for explicit `cancel_query` support.
#[derive(Debug, Default, Clone)]
pub struct QueryCancellationRegistry {
    active: Arc<DashMap<String, watch::Sender<bool>>>,
}

/// RAII guard removing a `query_id` from [`QueryCancellationRegistry`] once execution finishes.
pub struct ActiveQueryGuard {
    registry: QueryCancellationRegistry,
    query_id: String,
}

impl Drop for ActiveQueryGuard {
    fn drop(&mut self) {
        self.registry.active.remove(&self.query_id);
    }
}

impl QueryCancellationRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a running query and returns `(query_id, cancel_receiver, cleanup_guard)`.
    pub fn register(
        &self,
        requested_id: Option<String>,
    ) -> Result<(String, watch::Receiver<bool>, ActiveQueryGuard), DbError> {
        let query_id = requested_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let (tx, rx) = watch::channel(false);
        if self.active.contains_key(&query_id) {
            return Err(DbError::InvalidConfig(format!(
                "query_id '{query_id}' is already active"
            )));
        }
        self.active.insert(query_id.clone(), tx);
        let guard = ActiveQueryGuard {
            registry: self.clone(),
            query_id: query_id.clone(),
        };
        Ok((query_id, rx, guard))
    }

    /// Signals cancellation for `query_id`. Returns `true` if the query was active.
    pub fn cancel_query(&self, query_id: &str) -> bool {
        if let Some(entry) = self.active.get(query_id) {
            let _ = entry.value().send(true);
            true
        } else {
            false
        }
    }

    /// Returns the number of currently active queries.
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// Returns the IDs of currently active queries.
    pub fn active_query_ids(&self) -> Vec<String> {
        self.active.iter().map(|e| e.key().clone()).collect()
    }
}

const ALLOWED_READ_VERBS: &[&str] = &[
    "SELECT", "WITH", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "VALUES", "PRAGMA",
];

const WRITE_OR_MUTATING_VERBS: &[&str] = &[
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "TRUNCATE",
    "REPLACE",
    "MERGE",
    "UPSERT",
    "GRANT",
    "REVOKE",
    "ATTACH",
    "DETACH",
    "VACUUM",
    "REINDEX",
    "CALL",
    "EXEC",
    "EXECUTE",
    "COPY",
    "LOCK",
    "RENAME",
    "COMMENT",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "SET",
];

/// Returns `true` if `sql` contains only read-only statements (ignoring comments and string literals).
pub fn is_read_only_sql(sql: &str) -> bool {
    check_read_only_sql(sql).is_ok()
}

/// Validates SQL against the request `allow_write` flag and the DB app's `readOnly` setting.
pub fn validate_sql_mode(
    sql: &str,
    allow_write: bool,
    app_read_only: bool,
) -> Result<bool, DbError> {
    if sql.trim().is_empty() {
        return Err(DbError::InvalidConfig(
            "SQL query must not be empty".to_owned(),
        ));
    }

    let is_ro = check_read_only_sql(sql);
    if is_ro.is_ok() {
        return Ok(true);
    }

    if app_read_only {
        return Err(DbError::ReadOnlyViolation(
            "database app is configured with readOnly=true; write queries are disabled".to_owned(),
        ));
    }
    if !allow_write {
        return Err(DbError::ReadOnlyViolation(
            is_ro.expect_err("checked is_err above"),
        ));
    }
    Ok(false)
}

fn check_read_only_sql(sql: &str) -> Result<(), String> {
    let statements = split_sql_statements_stripped(sql);
    if statements.is_empty() {
        return Err("SQL query contains no executable statements".to_owned());
    }

    for stmt in statements {
        let tokens: Vec<String> = stmt
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '=')
            .filter(|t| !t.is_empty())
            .map(|t| t.to_ascii_uppercase())
            .collect();

        if tokens.is_empty() {
            continue;
        }

        let first = tokens[0].as_str();
        if WRITE_OR_MUTATING_VERBS.contains(&first) {
            return Err(format!(
                "statement '{first}' is blocked in read-only mode; enable allowWrite to permit mutations"
            ));
        }
        if !ALLOWED_READ_VERBS.contains(&first) {
            return Err(format!(
                "statement '{first}' is not permitted in read-only mode"
            ));
        }
        if first == "PRAGMA" && stmt.contains('=') {
            return Err("mutating PRAGMA assignment is blocked in read-only mode".to_owned());
        }
        if first == "WITH" {
            for tok in &tokens[1..] {
                if WRITE_OR_MUTATING_VERBS.contains(&tok.as_str()) {
                    return Err(format!(
                        "write CTE keyword '{tok}' is blocked in read-only mode"
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Strips SQL comments (`-- ...`, `/* ... */`) and quoted literals/identifiers, returning
/// semicolon-separated statement skeletons for safe keyword analysis.
fn split_sql_statements_stripped(sql: &str) -> Vec<String> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut current = String::new();
    let mut statements = Vec::new();

    while i < len {
        let b = bytes[i];
        // Line comment: -- ...
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            current.push(' ');
            continue;
        }
        // Block comment: /* ... */
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            current.push(' ');
            continue;
        }
        // Single-quoted string literal '...'
        if b == b'\'' {
            i += 1;
            while i < len {
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            current.push(' ');
            continue;
        }
        // Double-quoted or backtick identifier
        if b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            while i < len {
                if bytes[i] == quote {
                    if i + 1 < len && bytes[i + 1] == quote {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            current.push(' ');
            continue;
        }
        // Statement separator
        if b == b';' {
            let trimmed = current.trim().to_owned();
            if !trimmed.is_empty() {
                statements.push(trimmed);
            }
            current.clear();
            i += 1;
            continue;
        }

        current.push(b as char);
        i += 1;
    }

    let trimmed = current.trim().to_owned();
    if !trimmed.is_empty() {
        statements.push(trimmed);
    }

    statements
}

/// Executes a query against `conn` using a fresh one-off cancellation registry.
pub async fn execute_query(
    conn: &ResolvedDbConnection,
    req: &QueryRequest,
) -> Result<QueryResult, DbError> {
    let registry = QueryCancellationRegistry::new();
    execute_query_with_registry(conn, req, &registry).await
}

/// Executes a query against `conn` with read-only enforcement, 500-row cap, configurable timeout,
/// and live cancellation via `registry`.
pub async fn execute_query_with_registry(
    conn: &ResolvedDbConnection,
    req: &QueryRequest,
    registry: &QueryCancellationRegistry,
) -> Result<QueryResult, DbError> {
    let read_only = validate_sql_mode(&req.sql, req.allow_write, conn.read_only)?;
    let row_limit = req
        .max_rows
        .unwrap_or(MAX_QUERY_ROWS)
        .clamp(1, MAX_QUERY_ROWS);
    let timeout_secs = req
        .timeout_seconds
        .unwrap_or(DEFAULT_QUERY_TIMEOUT_SECS)
        .max(1);

    let (query_id, mut cancel_rx, _guard) = registry.register(req.query_id.clone())?;
    let start = Instant::now();

    let exec_fut = dispatch_provider_query(conn, &req.sql, row_limit, read_only, &query_id);
    let timeout_fut = tokio::time::sleep(Duration::from_secs(timeout_secs));
    let cancel_fut = async {
        loop {
            if *cancel_rx.borrow() {
                return;
            }
            if cancel_rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    };

    tokio::select! {
        res = exec_fut => {
            let mut result = res?;
            result.duration_ms = start.elapsed().as_millis() as u64;
            Ok(result)
        }
        _ = timeout_fut => {
            Err(DbError::Timeout { timeout_secs })
        }
        _ = cancel_fut => {
            Err(DbError::Cancelled { query_id })
        }
    }
}

async fn dispatch_provider_query(
    conn: &ResolvedDbConnection,
    sql: &str,
    row_limit: usize,
    read_only: bool,
    query_id: &str,
) -> Result<QueryResult, DbError> {
    match conn.provider {
        DbProvider::Sqlite => execute_sqlite(conn, sql, row_limit, read_only, query_id).await,
        DbProvider::Postgres => execute_postgres(conn, sql, row_limit, read_only, query_id).await,
        DbProvider::Mysql => execute_mysql(conn, sql, row_limit, read_only, query_id).await,
        DbProvider::SqlServer => execute_sqlserver(conn, sql, row_limit, read_only, query_id).await,
        DbProvider::Oracle => execute_oracle(conn, sql, row_limit, read_only, query_id).await,
    }
}

async fn execute_sqlite(
    conn: &ResolvedDbConnection,
    sql: &str,
    row_limit: usize,
    read_only: bool,
    query_id: &str,
) -> Result<QueryResult, DbError> {
    let url = conn.sqlx_connection_url()?;
    let opts = SqliteConnectOptions::from_str(&url)
        .map_err(|err| DbError::InvalidConfig(format!("invalid SQLite URL: {err}")))?
        .read_only(read_only);
    let mut db = SqliteConnection::connect_with(&opts)
        .await
        .map_err(|err| DbError::ConnectionFailed(err.to_string()))?;

    let mut columns: Vec<String> = Vec::new();
    let mut rows: Vec<Vec<Value>> = Vec::new();
    let mut rows_affected: Option<u64> = None;
    let mut truncated = false;

    {
        let mut stream = db.fetch_many(sql);
        while let Some(item) = stream
            .try_next()
            .await
            .map_err(|err| DbError::QueryFailed(err.to_string()))?
        {
            match item {
                Either::Right(row) => {
                    if columns.is_empty() {
                        columns = row.columns().iter().map(|c| c.name().to_owned()).collect();
                    }
                    if rows.len() < row_limit {
                        rows.push(decode_sqlite_row(&row));
                    } else {
                        truncated = true;
                        break;
                    }
                }
                Either::Left(done) => {
                    let prev = rows_affected.unwrap_or(0);
                    rows_affected = Some(prev.saturating_add(done.rows_affected()));
                }
            }
        }
    }

    if columns.is_empty()
        && read_only
        && is_read_only_sql(sql)
        && let Ok(desc) = db.describe(sql).await
    {
        columns = desc.columns().iter().map(|c| c.name().to_owned()).collect();
    }

    let row_count = rows.len();
    Ok(QueryResult {
        query_id: query_id.to_owned(),
        provider: DbProvider::Sqlite,
        columns,
        rows,
        row_count,
        rows_affected: if row_count > 0 { None } else { rows_affected },
        truncated,
        duration_ms: 0,
        read_only,
    })
}

fn decode_sqlite_row(row: &sqlx::sqlite::SqliteRow) -> Vec<Value> {
    let mut out = Vec::with_capacity(row.columns().len());
    for idx in 0..row.columns().len() {
        let Ok(raw) = row.try_get_raw(idx) else {
            out.push(Value::Null);
            continue;
        };
        if raw.is_null() {
            out.push(Value::Null);
            continue;
        }
        let type_name = raw.type_info().name().to_ascii_uppercase();
        let val = match type_name.as_str() {
            "BOOLEAN" | "BOOL" => row
                .try_get::<bool, _>(idx)
                .map(Value::Bool)
                .unwrap_or(Value::Null),
            "INTEGER" | "INT" | "BIGINT" | "SMALLINT" | "TINYINT" => row
                .try_get::<i64, _>(idx)
                .map(|n| Value::Number(Number::from(n)))
                .unwrap_or(Value::Null),
            "REAL" | "FLOAT" | "DOUBLE" | "NUMERIC" | "DECIMAL" => {
                if let Ok(f) = row.try_get::<f64, _>(idx) {
                    Number::from_f64(f)
                        .map(Value::Number)
                        .unwrap_or_else(|| Value::String(f.to_string()))
                } else {
                    Value::Null
                }
            }
            "BLOB" | "BYTEA" => row
                .try_get::<Vec<u8>, _>(idx)
                .map(|b| Value::String(format!("0x{}", hex::encode(b))))
                .unwrap_or(Value::Null),
            _ => {
                if let Ok(s) = row.try_get::<String, _>(idx) {
                    Value::String(s)
                } else if let Ok(n) = row.try_get::<i64, _>(idx) {
                    Value::Number(Number::from(n))
                } else if let Ok(f) = row.try_get::<f64, _>(idx) {
                    Number::from_f64(f)
                        .map(Value::Number)
                        .unwrap_or_else(|| Value::String(f.to_string()))
                } else if let Ok(b) = row.try_get::<Vec<u8>, _>(idx) {
                    Value::String(format!("0x{}", hex::encode(b)))
                } else {
                    Value::Null
                }
            }
        };
        out.push(val);
    }
    out
}

async fn execute_postgres(
    conn: &ResolvedDbConnection,
    sql: &str,
    row_limit: usize,
    read_only: bool,
    query_id: &str,
) -> Result<QueryResult, DbError> {
    let url = conn.sqlx_connection_url()?;
    let opts = PgConnectOptions::from_str(&url)
        .map_err(|err| DbError::InvalidConfig(format!("invalid PostgreSQL URL: {err}")))?;
    let mut db = PgConnection::connect_with(&opts)
        .await
        .map_err(|err| DbError::ConnectionFailed(err.to_string()))?;

    if read_only {
        sqlx::query("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
            .execute(&mut db)
            .await
            .map_err(|err| DbError::QueryFailed(err.to_string()))?;
    }

    let mut columns: Vec<String> = Vec::new();
    let mut rows: Vec<Vec<Value>> = Vec::new();
    let mut rows_affected: Option<u64> = None;
    let mut truncated = false;

    {
        let mut stream = db.fetch_many(sql);
        while let Some(item) = stream
            .try_next()
            .await
            .map_err(|err| DbError::QueryFailed(err.to_string()))?
        {
            match item {
                Either::Right(row) => {
                    if columns.is_empty() {
                        columns = row.columns().iter().map(|c| c.name().to_owned()).collect();
                    }
                    if rows.len() < row_limit {
                        rows.push(decode_postgres_row(&row));
                    } else {
                        truncated = true;
                        break;
                    }
                }
                Either::Left(done) => {
                    let prev = rows_affected.unwrap_or(0);
                    rows_affected = Some(prev.saturating_add(done.rows_affected()));
                }
            }
        }
    }

    let row_count = rows.len();
    Ok(QueryResult {
        query_id: query_id.to_owned(),
        provider: DbProvider::Postgres,
        columns,
        rows,
        row_count,
        rows_affected: if row_count > 0 { None } else { rows_affected },
        truncated,
        duration_ms: 0,
        read_only,
    })
}

fn decode_postgres_row(row: &sqlx::postgres::PgRow) -> Vec<Value> {
    let mut out = Vec::with_capacity(row.columns().len());
    for (idx, col) in row.columns().iter().enumerate() {
        let Ok(raw) = row.try_get_raw(idx) else {
            out.push(Value::Null);
            continue;
        };
        if raw.is_null() {
            out.push(Value::Null);
            continue;
        }
        let type_name = col.type_info().name().to_ascii_uppercase();
        let val = match type_name.as_str() {
            "BOOL" => row
                .try_get::<bool, _>(idx)
                .map(Value::Bool)
                .unwrap_or(Value::Null),
            "INT2" => row
                .try_get::<i16, _>(idx)
                .map(|n| Value::Number(Number::from(n)))
                .unwrap_or(Value::Null),
            "INT4" => row
                .try_get::<i32, _>(idx)
                .map(|n| Value::Number(Number::from(n)))
                .unwrap_or(Value::Null),
            "INT8" => row
                .try_get::<i64, _>(idx)
                .map(|n| Value::Number(Number::from(n)))
                .unwrap_or(Value::Null),
            "FLOAT4" => row
                .try_get::<f32, _>(idx)
                .ok()
                .and_then(|f| Number::from_f64(f64::from(f)))
                .map(Value::Number)
                .unwrap_or(Value::Null),
            "FLOAT8" => row
                .try_get::<f64, _>(idx)
                .ok()
                .and_then(Number::from_f64)
                .map(Value::Number)
                .unwrap_or(Value::Null),
            "JSON" | "JSONB" => row.try_get::<Value, _>(idx).unwrap_or(Value::Null),
            "TIMESTAMPTZ" => row
                .try_get::<chrono::DateTime<chrono::Utc>, _>(idx)
                .map(|dt| Value::String(dt.to_rfc3339()))
                .unwrap_or(Value::Null),
            "TIMESTAMP" => row
                .try_get::<chrono::NaiveDateTime, _>(idx)
                .map(|dt| Value::String(dt.to_string()))
                .unwrap_or(Value::Null),
            "DATE" => row
                .try_get::<chrono::NaiveDate, _>(idx)
                .map(|d| Value::String(d.to_string()))
                .unwrap_or(Value::Null),
            "TIME" => row
                .try_get::<chrono::NaiveTime, _>(idx)
                .map(|t| Value::String(t.to_string()))
                .unwrap_or(Value::Null),
            "UUID" => row
                .try_get::<&[u8], _>(idx)
                .ok()
                .and_then(|bytes| Uuid::from_slice(bytes).ok())
                .map(|u| Value::String(u.to_string()))
                .or_else(|| row.try_get::<String, _>(idx).ok().map(Value::String))
                .unwrap_or(Value::Null),
            "BYTEA" => row
                .try_get::<Vec<u8>, _>(idx)
                .map(|b| Value::String(format!("0x{}", hex::encode(b))))
                .unwrap_or(Value::Null),
            _ => row
                .try_get::<String, _>(idx)
                .map(Value::String)
                .unwrap_or_else(|_| {
                    row.try_get::<Vec<u8>, _>(idx)
                        .map(|b| Value::String(format!("0x{}", hex::encode(b))))
                        .unwrap_or(Value::Null)
                }),
        };
        out.push(val);
    }
    out
}

async fn execute_mysql(
    conn: &ResolvedDbConnection,
    sql: &str,
    row_limit: usize,
    read_only: bool,
    query_id: &str,
) -> Result<QueryResult, DbError> {
    let url = conn.sqlx_connection_url()?;
    let opts = MySqlConnectOptions::from_str(&url)
        .map_err(|err| DbError::InvalidConfig(format!("invalid MySQL URL: {err}")))?;
    let mut db = MySqlConnection::connect_with(&opts)
        .await
        .map_err(|err| DbError::ConnectionFailed(err.to_string()))?;

    if read_only {
        sqlx::query("SET SESSION TRANSACTION READ ONLY")
            .execute(&mut db)
            .await
            .map_err(|err| DbError::QueryFailed(err.to_string()))?;
    }

    let mut columns: Vec<String> = Vec::new();
    let mut rows: Vec<Vec<Value>> = Vec::new();
    let mut rows_affected: Option<u64> = None;
    let mut truncated = false;

    {
        let mut stream = db.fetch_many(sql);
        while let Some(item) = stream
            .try_next()
            .await
            .map_err(|err| DbError::QueryFailed(err.to_string()))?
        {
            match item {
                Either::Right(row) => {
                    if columns.is_empty() {
                        columns = row.columns().iter().map(|c| c.name().to_owned()).collect();
                    }
                    if rows.len() < row_limit {
                        rows.push(decode_mysql_row(&row));
                    } else {
                        truncated = true;
                        break;
                    }
                }
                Either::Left(done) => {
                    let prev = rows_affected.unwrap_or(0);
                    rows_affected = Some(prev.saturating_add(done.rows_affected()));
                }
            }
        }
    }

    let row_count = rows.len();
    Ok(QueryResult {
        query_id: query_id.to_owned(),
        provider: DbProvider::Mysql,
        columns,
        rows,
        row_count,
        rows_affected: if row_count > 0 { None } else { rows_affected },
        truncated,
        duration_ms: 0,
        read_only,
    })
}

fn decode_mysql_row(row: &sqlx::mysql::MySqlRow) -> Vec<Value> {
    let mut out = Vec::with_capacity(row.columns().len());
    for (idx, col) in row.columns().iter().enumerate() {
        let Ok(raw) = row.try_get_raw(idx) else {
            out.push(Value::Null);
            continue;
        };
        if raw.is_null() {
            out.push(Value::Null);
            continue;
        }
        let type_name = col.type_info().name().to_ascii_uppercase();
        let val = match type_name.as_str() {
            "BOOLEAN" | "BOOL" => row
                .try_get::<bool, _>(idx)
                .map(Value::Bool)
                .unwrap_or(Value::Null),
            "TINYINT" | "SMALLINT" | "MEDIUMINT" | "INT" | "BIGINT" => row
                .try_get::<i64, _>(idx)
                .map(|n| Value::Number(Number::from(n)))
                .unwrap_or(Value::Null),
            "TINYINT UNSIGNED" | "SMALLINT UNSIGNED" | "MEDIUMINT UNSIGNED" | "INT UNSIGNED"
            | "BIGINT UNSIGNED" => row
                .try_get::<u64, _>(idx)
                .map(|n| Value::Number(Number::from(n)))
                .unwrap_or(Value::Null),
            "FLOAT" | "DOUBLE" => row
                .try_get::<f64, _>(idx)
                .ok()
                .and_then(Number::from_f64)
                .map(Value::Number)
                .unwrap_or(Value::Null),
            "JSON" => row.try_get::<Value, _>(idx).unwrap_or(Value::Null),
            "TIMESTAMP" => row
                .try_get::<chrono::DateTime<chrono::Utc>, _>(idx)
                .map(|dt| Value::String(dt.to_rfc3339()))
                .unwrap_or(Value::Null),
            "DATETIME" => row
                .try_get::<chrono::NaiveDateTime, _>(idx)
                .map(|dt| Value::String(dt.to_string()))
                .unwrap_or(Value::Null),
            "DATE" => row
                .try_get::<chrono::NaiveDate, _>(idx)
                .map(|d| Value::String(d.to_string()))
                .unwrap_or(Value::Null),
            "TIME" => row
                .try_get::<chrono::NaiveTime, _>(idx)
                .map(|t| Value::String(t.to_string()))
                .unwrap_or(Value::Null),
            "BLOB" | "TINYBLOB" | "MEDIUMBLOB" | "LONGBLOB" | "BINARY" | "VARBINARY" => row
                .try_get::<Vec<u8>, _>(idx)
                .map(|b| Value::String(format!("0x{}", hex::encode(b))))
                .unwrap_or(Value::Null),
            _ => row
                .try_get::<String, _>(idx)
                .map(Value::String)
                .unwrap_or_else(|_| {
                    row.try_get::<Vec<u8>, _>(idx)
                        .map(|b| Value::String(format!("0x{}", hex::encode(b))))
                        .unwrap_or(Value::Null)
                }),
        };
        out.push(val);
    }
    out
}

async fn execute_sqlserver(
    conn: &ResolvedDbConnection,
    sql: &str,
    row_limit: usize,
    read_only: bool,
    query_id: &str,
) -> Result<QueryResult, DbError> {
    let cfg = build_tiberius_config(conn)?;
    let tcp = tokio::net::TcpStream::connect(cfg.get_addr())
        .await
        .map_err(|err| DbError::ConnectionFailed(err.to_string()))?;
    tcp.set_nodelay(true)?;
    let mut client = tiberius::Client::connect(cfg, tcp.compat_write())
        .await
        .map_err(|err| DbError::ConnectionFailed(err.to_string()))?;

    let mut columns: Vec<String> = Vec::new();
    let mut rows: Vec<Vec<Value>> = Vec::new();
    let mut truncated = false;

    let mut stream = client
        .simple_query(sql)
        .await
        .map_err(|err| DbError::QueryFailed(err.to_string()))?;

    while let Some(item) = stream
        .try_next()
        .await
        .map_err(|err| DbError::QueryFailed(err.to_string()))?
    {
        match item {
            tiberius::QueryItem::Metadata(meta) => {
                if columns.is_empty() {
                    columns = meta.columns().iter().map(|c| c.name().to_owned()).collect();
                }
            }
            tiberius::QueryItem::Row(row) => {
                if columns.is_empty() {
                    columns = row.columns().iter().map(|c| c.name().to_owned()).collect();
                }
                if rows.len() < row_limit {
                    rows.push(decode_tiberius_row(row));
                } else {
                    truncated = true;
                    break;
                }
            }
        }
    }

    let row_count = rows.len();
    Ok(QueryResult {
        query_id: query_id.to_owned(),
        provider: DbProvider::SqlServer,
        columns,
        rows,
        row_count,
        rows_affected: None,
        truncated,
        duration_ms: 0,
        read_only,
    })
}

fn decode_tiberius_row(row: tiberius::Row) -> Vec<Value> {
    row.into_iter().map(decode_tiberius_column_data).collect()
}

fn decode_tiberius_column_data(data: ColumnData<'_>) -> Value {
    match data {
        ColumnData::U8(v) => v
            .map(|n| Value::Number(Number::from(n)))
            .unwrap_or(Value::Null),
        ColumnData::I16(v) => v
            .map(|n| Value::Number(Number::from(n)))
            .unwrap_or(Value::Null),
        ColumnData::I32(v) => v
            .map(|n| Value::Number(Number::from(n)))
            .unwrap_or(Value::Null),
        ColumnData::I64(v) => v
            .map(|n| Value::Number(Number::from(n)))
            .unwrap_or(Value::Null),
        ColumnData::F32(v) => v
            .and_then(|f| Number::from_f64(f64::from(f)))
            .map(Value::Number)
            .unwrap_or(Value::Null),
        ColumnData::F64(v) => v
            .and_then(Number::from_f64)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        ColumnData::Bit(v) => v.map(Value::Bool).unwrap_or(Value::Null),
        ColumnData::String(v) => v
            .map(|s| Value::String(s.into_owned()))
            .unwrap_or(Value::Null),
        ColumnData::Guid(v) => v
            .map(|g| Value::String(g.to_string()))
            .unwrap_or(Value::Null),
        ColumnData::Binary(v) => v
            .map(|b| Value::String(format!("0x{}", hex::encode(b.as_ref()))))
            .unwrap_or(Value::Null),
        ColumnData::Numeric(v) => v
            .map(|n| Value::String(n.to_string()))
            .unwrap_or(Value::Null),
        ColumnData::Xml(v) => v
            .map(|x| Value::String(x.to_string()))
            .unwrap_or(Value::Null),
        ColumnData::DateTime(v) => v
            .map(|dt| Value::String(format!("{dt:?}")))
            .unwrap_or(Value::Null),
        ColumnData::SmallDateTime(v) => v
            .map(|dt| Value::String(format!("{dt:?}")))
            .unwrap_or(Value::Null),
        ColumnData::Time(v) => v
            .map(|t| Value::String(format!("{t:?}")))
            .unwrap_or(Value::Null),
        ColumnData::Date(v) => v
            .map(|d| Value::String(format!("{d:?}")))
            .unwrap_or(Value::Null),
        ColumnData::DateTime2(v) => v
            .map(|dt| Value::String(format!("{dt:?}")))
            .unwrap_or(Value::Null),
        ColumnData::DateTimeOffset(v) => v
            .map(|dto| Value::String(format!("{dto:?}")))
            .unwrap_or(Value::Null),
    }
}

#[cfg(feature = "oracle-odpi")]
async fn execute_oracle(
    conn: &ResolvedDbConnection,
    sql: &str,
    row_limit: usize,
    read_only: bool,
    query_id: &str,
) -> Result<QueryResult, DbError> {
    let creds = conn.host_port_db_creds()?;
    let connect_str = conn
        .url
        .clone()
        .unwrap_or_else(|| format!("//{}:{}/{}", creds.host, creds.port, creds.database));
    let user = creds.username.unwrap_or_default();
    let pass = creds.password.unwrap_or_default();
    let sql_owned = sql.to_owned();
    let qid = query_id.to_owned();

    tokio::task::spawn_blocking(move || {
        let db = oracle::Connection::connect(&user, &pass, &connect_str)
            .map_err(|err| DbError::ConnectionFailed(err.to_string()))?;

        if is_read_only_sql(&sql_owned) {
            let result_set = db
                .query(&sql_owned, &[])
                .map_err(|err| DbError::QueryFailed(err.to_string()))?;
            let columns: Vec<String> = result_set
                .column_info()
                .iter()
                .map(|c| c.name().to_owned())
                .collect();
            let mut rows = Vec::new();
            let mut truncated = false;
            for row_res in result_set {
                let row = row_res.map_err(|err| DbError::QueryFailed(err.to_string()))?;
                if rows.len() < row_limit {
                    let mut cells = Vec::with_capacity(columns.len());
                    for idx in 0..columns.len() {
                        let s: Option<String> = row.get(idx).ok();
                        cells.push(s.map(Value::String).unwrap_or(Value::Null));
                    }
                    rows.push(cells);
                } else {
                    truncated = true;
                    break;
                }
            }
            let row_count = rows.len();
            Ok(QueryResult {
                query_id: qid,
                provider: DbProvider::Oracle,
                columns,
                rows,
                row_count,
                rows_affected: None,
                truncated,
                duration_ms: 0,
                read_only,
            })
        } else {
            let stmt = db
                .execute(&sql_owned, &[])
                .map_err(|err| DbError::QueryFailed(err.to_string()))?;
            let affected = stmt.row_count().ok();
            db.commit()
                .map_err(|err| DbError::QueryFailed(err.to_string()))?;
            Ok(QueryResult {
                query_id: qid,
                provider: DbProvider::Oracle,
                columns: Vec::new(),
                rows: Vec::new(),
                row_count: 0,
                rows_affected: affected,
                truncated: false,
                duration_ms: 0,
                read_only,
            })
        }
    })
    .await
    .map_err(|err| DbError::QueryFailed(format!("oracle query task failed: {err}")))?
}

#[cfg(not(feature = "oracle-odpi"))]
async fn execute_oracle(
    conn: &ResolvedDbConnection,
    _sql: &str,
    _row_limit: usize,
    _read_only: bool,
    _query_id: &str,
) -> Result<QueryResult, DbError> {
    let install_dir = oracle_driver_dir(&conn.data_dir);
    Err(DbError::DriverNotInstalled {
        driver: "oracle".to_owned(),
        install_dir: install_dir.display().to_string(),
        message: format!(
            "Oracle ODPI-C driver is not enabled in this build; install Instant Client into '{}' via Tools -> Drivers and enable the 'oracle-odpi' feature",
            install_dir.display()
        ),
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::json;

    use crate::config::{LauncherConfig, PortRange};
    use crate::contracts::app::{App, AppKind};
    use crate::contracts::environment::{DesiredState, Environment};
    use crate::db_tools::export::{export_csv, export_json};
    use crate::db_tools::schema::inspect_schema;
    use crate::state::StateStore;

    use super::*;

    async fn setup_sqlite_app(
        data_dir: &Path,
        db_path: &Path,
        read_only_setting: bool,
    ) -> (StateStore, App, ResolvedDbConnection) {
        let cfg = LauncherConfig {
            data_dir: data_dir.to_path_buf(),
            port_range: PortRange::parse("41000-41999").unwrap(),
            port_block_size: 16,
            admin_port_override: None,
        };
        let store = StateStore::open(&cfg).await.unwrap();
        let env = Environment {
            schema_version: "1".to_owned(),
            slug: "dev".to_owned(),
            alias: None,
            display_name: Some("Dev".to_owned()),
            group: None,
            domains: vec![],
            default_app: None,
            channel: "stable".to_owned(),
            canonical_domain_only: false,
            public_status_visible: true,
            desired_state: DesiredState::Stopped,
        };
        store.create_environment(&env).await.unwrap();

        store
            .set_secret("dev", "db-pass", "unused-sqlite-secret")
            .await
            .unwrap();

        let app = App {
            id: "db-1".to_owned(),
            environment: "dev".to_owned(),
            name: "local-sqlite".to_owned(),
            alias: None,
            display_name: Some("Local SQLite".to_owned()),
            domains: vec![],
            kind: AppKind::Database,
            provider: Some("sqlite".to_owned()),
            settings: json!({
                "provider": "sqlite",
                "url": format!("sqlite://{}", db_path.display()),
                "passwordRef": "db-pass",
                "readOnly": read_only_setting,
            }),
            desired_state: DesiredState::Stopped,
            public_status_visible: false,
            canonical_domain_only: false,
            created_at: "2026-12-01T00:00:00Z".to_owned(),
            updated_at: "2026-12-01T00:00:00Z".to_owned(),
        };
        store.create_app(&app).await.unwrap();

        // Seed test SQLite database file.
        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", db_path.display()))
            .unwrap()
            .create_if_missing(true);
        let mut raw = SqliteConnection::connect_with(&opts).await.unwrap();
        sqlx::query("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, score REAL)")
            .execute(&mut raw)
            .await
            .unwrap();
        for i in 1..=510 {
            sqlx::query("INSERT INTO items (id, name, score) VALUES (?, ?, ?)")
                .bind(i)
                .bind(format!("item-{i}"))
                .bind(f64::from(i) * 1.5)
                .execute(&mut raw)
                .await
                .unwrap();
        }
        drop(raw);

        let conn = ResolvedDbConnection::from_app(&app, &store).await.unwrap();
        assert_eq!(conn.password.as_deref(), Some("unused-sqlite-secret"));
        (store, app, conn)
    }

    #[tokio::test]
    async fn sqlite_read_only_enforcement_and_explicit_write_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("app.db");
        let (_store, _app, mut conn) = setup_sqlite_app(tmp.path(), &db_path, false).await;

        // Read-only default blocks DML & DDL (including sneaky multi-statement or CTE writes).
        for bad_sql in [
            "INSERT INTO items (id, name) VALUES (999, 'x')",
            "UPDATE items SET name = 'y' WHERE id = 1",
            "DELETE FROM items WHERE id = 1",
            "DROP TABLE items",
            "ALTER TABLE items ADD COLUMN extra TEXT",
            "CREATE TABLE t2 (a INT)",
            "REPLACE INTO items (id, name) VALUES (1, 'z')",
            "SELECT 1; DELETE FROM items",
            "WITH d AS (DELETE FROM items RETURNING id) SELECT * FROM d",
        ] {
            let err = execute_query(
                &conn,
                &QueryRequest {
                    sql: bad_sql.to_owned(),
                    allow_write: false,
                    timeout_seconds: None,
                    max_rows: None,
                    query_id: None,
                },
            )
            .await
            .expect_err("read-only mode must block write SQL");
            assert!(matches!(err, DbError::ReadOnlyViolation(_)), "got {err:?}");
        }

        // Comment & string literal containing write keywords in a SELECT are still allowed.
        let ok = execute_query(
            &conn,
            &QueryRequest {
                sql:
                    "-- DELETE everything\nSELECT id, 'DROP TABLE' AS note FROM items WHERE id = 1"
                        .to_owned(),
                allow_write: false,
                timeout_seconds: None,
                max_rows: None,
                query_id: None,
            },
        )
        .await
        .expect("read-only SELECT should succeed");
        assert!(ok.read_only);
        assert_eq!(ok.row_count, 1);

        // Explicit write succeeds when app readOnly=false and allow_write=true.
        let write_res = execute_query(
            &conn,
            &QueryRequest {
                sql: "INSERT INTO items (id, name, score) VALUES (1000, 'added', 42.5)".to_owned(),
                allow_write: true,
                timeout_seconds: None,
                max_rows: None,
                query_id: None,
            },
        )
        .await
        .expect("explicit write should succeed");
        assert!(!write_res.read_only);
        assert_eq!(write_res.rows_affected, Some(1));

        // App-level readOnly=true blocks writes even if allow_write=true.
        conn.read_only = true;
        let blocked = execute_query(
            &conn,
            &QueryRequest {
                sql: "DELETE FROM items WHERE id = 1000".to_owned(),
                allow_write: true,
                timeout_seconds: None,
                max_rows: None,
                query_id: None,
            },
        )
        .await
        .expect_err("app readOnly=true must block even with allow_write=true");
        assert!(matches!(blocked, DbError::ReadOnlyViolation(_)));
    }

    #[tokio::test]
    async fn sqlite_500_row_cap_schema_browser_and_csv_json_export() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("app.db");
        let (_store, _app, conn) = setup_sqlite_app(tmp.path(), &db_path, false).await;

        // 510 rows exist -> capped at 500 with truncated=true.
        let res = execute_query(
            &conn,
            &QueryRequest {
                sql: "SELECT id, name, score FROM items ORDER BY id ASC".to_owned(),
                allow_write: false,
                timeout_seconds: None,
                max_rows: None,
                query_id: None,
            },
        )
        .await
        .expect("query should succeed");
        assert_eq!(res.columns, vec!["id", "name", "score"]);
        assert_eq!(res.row_count, MAX_QUERY_ROWS);
        assert_eq!(res.rows.len(), MAX_QUERY_ROWS);
        assert!(res.truncated);

        // Smaller non-truncated query + CSV/JSON export.
        let small = execute_query(
            &conn,
            &QueryRequest {
                sql: "SELECT id, name FROM items WHERE id <= 2 ORDER BY id ASC".to_owned(),
                allow_write: false,
                timeout_seconds: None,
                max_rows: None,
                query_id: None,
            },
        )
        .await
        .unwrap();
        assert!(!small.truncated);
        assert_eq!(small.row_count, 2);

        let csv_text = export_csv(&small).unwrap();
        assert_eq!(csv_text, "id,name\n1,item-1\n2,item-2\n");

        let json_text = export_json(&small, false).unwrap();
        let parsed: Vec<Value> = serde_json::from_str(&json_text).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0]["id"], 1);
        assert_eq!(parsed[0]["name"], "item-1");

        // Read-only schema tree inspection.
        let tree = inspect_schema(&conn).await.unwrap();
        assert_eq!(tree.provider, DbProvider::Sqlite);
        assert_eq!(tree.schemas.len(), 1);
        assert_eq!(tree.schemas[0].name, "main");
        let items_table = tree.schemas[0]
            .tables
            .iter()
            .find(|t| t.name == "items")
            .expect("items table");
        assert_eq!(items_table.table_type, "table");
        assert_eq!(items_table.columns.len(), 3);
        assert!(items_table.columns[0].primary_key);
        assert_eq!(items_table.columns[1].name, "name");
        assert!(!items_table.columns[1].nullable);
    }

    #[tokio::test]
    async fn query_timeout_and_explicit_cancel_work() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("app.db");
        let (_store, _app, conn) = setup_sqlite_app(tmp.path(), &db_path, false).await;

        // Heavy recursive CTE to exercise timeout and cancellation.
        let slow_sql = "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 100000000) SELECT count(*) FROM cnt";

        let registry = QueryCancellationRegistry::new();
        let conn_cancel = conn.clone();
        let reg_clone = registry.clone();
        let handle = tokio::spawn(async move {
            execute_query_with_registry(
                &conn_cancel,
                &QueryRequest {
                    sql: slow_sql.to_owned(),
                    allow_write: false,
                    timeout_seconds: Some(15),
                    max_rows: None,
                    query_id: Some("q-cancel-1".to_owned()),
                },
                &reg_clone,
            )
            .await
        });

        // Wait until active in registry, then cancel.
        for _ in 0..50 {
            if registry.active_count() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(registry.cancel_query("q-cancel-1"));
        let cancelled = handle.await.unwrap().expect_err("query must be cancelled");
        assert!(
            matches!(cancelled, DbError::Cancelled { ref query_id } if query_id == "q-cancel-1"),
            "got {cancelled:?}"
        );

        // Timeout test (1s timeout on heavy CTE).
        let timed_out = execute_query(
            &conn,
            &QueryRequest {
                sql: slow_sql.to_owned(),
                allow_write: false,
                timeout_seconds: Some(1),
                max_rows: None,
                query_id: None,
            },
        )
        .await
        .expect_err("query should time out");
        assert!(matches!(timed_out, DbError::Timeout { timeout_secs: 1 }));
    }

    #[tokio::test]
    async fn oracle_query_without_odpi_returns_clear_driver_not_installed_error() {
        let tmp = tempfile::tempdir().unwrap();
        let conn = ResolvedDbConnection {
            app_id: "ora-1".to_owned(),
            environment: "dev".to_owned(),
            app_name: "ora-db".to_owned(),
            provider: DbProvider::Oracle,
            url: None,
            host: Some("127.0.0.1".to_owned()),
            port: Some(1521),
            database: Some("ORCL".to_owned()),
            username: Some("scott".to_owned()),
            password: None,
            read_only: true,
            trust_server_certificate: true,
            data_dir: tmp.path().to_path_buf(),
        };

        if cfg!(not(feature = "oracle-odpi")) {
            let err = execute_query(
                &conn,
                &QueryRequest {
                    sql: "SELECT 1 FROM DUAL".to_owned(),
                    allow_write: false,
                    timeout_seconds: None,
                    max_rows: None,
                    query_id: None,
                },
            )
            .await
            .expect_err("must return DriverNotInstalled");
            assert!(matches!(err, DbError::DriverNotInstalled { .. }));
        }
    }
}
