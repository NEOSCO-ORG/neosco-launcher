use std::path::Path;
use std::time::Duration;

use sqlx::Row;
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};

use super::error::StateError;

pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Opens a SQLite connection pool with WAL mode, foreign keys, busy timeout, and incremental auto-vacuum,
/// then runs embedded migrations.
pub(crate) async fn open_sqlite_pool(
    db_path: &Path,
    create_if_missing: bool,
) -> Result<SqlitePool, StateError> {
    let options = SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(create_if_missing)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_millis(5000))
        .pragma("auto_vacuum", "INCREMENTAL");

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await?;

    // Explicitly apply PRAGMAs in case of existing connections/settings.
    sqlx::query("PRAGMA journal_mode = WAL;")
        .execute(&pool)
        .await?;
    sqlx::query("PRAGMA foreign_keys = ON;")
        .execute(&pool)
        .await?;
    sqlx::query("PRAGMA busy_timeout = 5000;")
        .execute(&pool)
        .await?;
    sqlx::query("PRAGMA auto_vacuum = INCREMENTAL;")
        .execute(&pool)
        .await?;

    MIGRATOR.run(&pool).await?;
    Ok(pool)
}

/// Validates an extracted SQLite state database file via `PRAGMA quick_check` and embedded migrations.
pub(crate) async fn validate_state_db_file(db_path: &Path) -> Result<(), StateError> {
    let options = SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(false)
        .foreign_keys(true)
        .busy_timeout(Duration::from_millis(5000));

    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .map_err(|e| StateError::InvalidBundle(format!("unable to open restored state.db: {e}")))?;

    let row = sqlx::query("PRAGMA quick_check;")
        .fetch_one(&pool)
        .await
        .map_err(|e| StateError::InvalidBundle(format!("SQLite quick_check failed: {e}")))?;
    let status: String = row.try_get(0).unwrap_or_default();
    if status != "ok" {
        pool.close().await;
        return Err(StateError::InvalidBundle(format!(
            "SQLite quick_check returned '{status}'"
        )));
    }

    // Verify expected schema is compatible with embedded migrations.
    MIGRATOR.run(&pool).await.map_err(|e| {
        StateError::InvalidBundle(format!("restored state.db failed migration check: {e}"))
    })?;

    pool.close().await;
    Ok(())
}
