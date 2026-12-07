use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::str::FromStr;

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{Connection, SqliteConnection};
use tar::{Archive, Builder};
use tokio::process::Command;

use crate::db_tools::{DbProvider, ResolvedDbConnection};

use super::{BackupError, ScopedTempDir};

/// Doctor status report for an operator-installed database backup/restore CLI tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupToolStatus {
    pub provider: DbProvider,
    pub tool: String,
    pub env_var: String,
    pub configured_command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_path: Option<String>,
    pub available: bool,
    pub overridden: bool,
}

struct ToolSpec {
    provider: DbProvider,
    tool: &'static str,
    env_var: &'static str,
}

const BACKUP_TOOL_SPECS: &[ToolSpec] = &[
    ToolSpec {
        provider: DbProvider::Postgres,
        tool: "pg_dump",
        env_var: "NEOSCO_PG_DUMP",
    },
    ToolSpec {
        provider: DbProvider::Postgres,
        tool: "pg_restore",
        env_var: "NEOSCO_PG_RESTORE",
    },
    ToolSpec {
        provider: DbProvider::Mysql,
        tool: "mysqldump",
        env_var: "NEOSCO_MYSQLDUMP",
    },
    ToolSpec {
        provider: DbProvider::Mysql,
        tool: "mysql",
        env_var: "NEOSCO_MYSQL",
    },
    ToolSpec {
        provider: DbProvider::SqlServer,
        tool: "sqlcmd",
        env_var: "NEOSCO_SQLCMD",
    },
    ToolSpec {
        provider: DbProvider::SqlServer,
        tool: "bcp",
        env_var: "NEOSCO_BCP",
    },
    ToolSpec {
        provider: DbProvider::Oracle,
        tool: "exp",
        env_var: "NEOSCO_EXP",
    },
    ToolSpec {
        provider: DbProvider::Oracle,
        tool: "imp",
        env_var: "NEOSCO_IMP",
    },
];

/// Resolves an external CLI command respecting `NEOSCO_*` env overrides and `PATH`.
pub fn resolve_tool_command(default_tool: &str, env_var: &str) -> (String, Option<PathBuf>, bool) {
    let env_val = env::var(env_var)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let overridden = env_val.is_some();
    let configured = env_val.unwrap_or_else(|| default_tool.to_owned());
    let resolved = find_executable(&configured);
    (configured, resolved, overridden)
}

/// Detects all operator-installed backup/restore CLI tools for Doctor reporting, honoring
/// `NEOSCO_PG_DUMP`, `NEOSCO_PG_RESTORE`, `NEOSCO_MYSQLDUMP`, `NEOSCO_MYSQL`, `NEOSCO_SQLCMD`,
/// `NEOSCO_BCP`, `NEOSCO_EXP`, and `NEOSCO_IMP`.
pub fn detect_db_backup_tools() -> Vec<BackupToolStatus> {
    BACKUP_TOOL_SPECS
        .iter()
        .map(|spec| {
            let (configured_command, resolved_path, overridden) =
                resolve_tool_command(spec.tool, spec.env_var);
            BackupToolStatus {
                provider: spec.provider,
                tool: spec.tool.to_owned(),
                env_var: spec.env_var.to_owned(),
                configured_command,
                available: resolved_path.is_some(),
                resolved_path: resolved_path.map(|p| p.display().to_string()),
                overridden,
            }
        })
        .collect()
}

fn find_executable(cmd: &str) -> Option<PathBuf> {
    let candidate = Path::new(cmd);
    if cmd.contains('/') || cmd.contains('\\') {
        return is_executable_file(candidate).then(|| candidate.to_path_buf());
    }

    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let direct = dir.join(cmd);
        if is_executable_file(&direct) {
            return Some(direct);
        }
        #[cfg(windows)]
        {
            if candidate.extension().is_none() {
                for ext in ["exe", "cmd", "bat"] {
                    let with_ext = dir.join(format!("{cmd}.{ext}"));
                    if is_executable_file(&with_ext) {
                        return Some(with_ext);
                    }
                }
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

fn require_tool(default_tool: &str, env_var: &str) -> Result<PathBuf, BackupError> {
    let (configured, resolved, _) = resolve_tool_command(default_tool, env_var);
    resolved.ok_or_else(|| {
        BackupError::ToolNotAvailable(format!(
            "required backup tool '{configured}' (override via {env_var}) was not found"
        ))
    })
}

/// Runs a consistent backup for `conn`, writing the unencrypted backup payload to `dest_path`.
pub async fn backup_database_payload(
    conn: &ResolvedDbConnection,
    dest_path: &Path,
) -> Result<(), BackupError> {
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }
    match conn.provider {
        DbProvider::Sqlite => backup_sqlite(conn, dest_path).await,
        DbProvider::Postgres => backup_postgres(conn, dest_path).await,
        DbProvider::Mysql => backup_mysql(conn, dest_path).await,
        DbProvider::SqlServer => backup_sqlserver(conn, dest_path).await,
        DbProvider::Oracle => backup_oracle(conn, dest_path).await,
    }
}

/// Restores a verified, decrypted backup payload from `plain_path` into `conn`.
pub async fn restore_database_payload(
    conn: &ResolvedDbConnection,
    plain_path: &Path,
) -> Result<(), BackupError> {
    match conn.provider {
        DbProvider::Sqlite => restore_sqlite(conn, plain_path).await,
        DbProvider::Postgres => restore_postgres(conn, plain_path).await,
        DbProvider::Mysql => restore_mysql(conn, plain_path).await,
        DbProvider::SqlServer => restore_sqlserver(conn, plain_path).await,
        DbProvider::Oracle => restore_oracle(conn, plain_path).await,
    }
}

async fn backup_sqlite(conn: &ResolvedDbConnection, dest_path: &Path) -> Result<(), BackupError> {
    let src_path = conn.sqlite_file_path()?;
    if !src_path.is_file() {
        return Err(BackupError::InvalidConfig(format!(
            "SQLite database file '{}' does not exist",
            src_path.display()
        )));
    }

    let parent = dest_path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_snap = parent.join(format!(".sqlite-snap-{}.db", uuid::Uuid::new_v4()));
    let tmp_str = tmp_snap.to_str().ok_or_else(|| {
        BackupError::InvalidConfig("backup destination path must be valid UTF-8".to_owned())
    })?;

    let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", src_path.display()))
        .map_err(|err| BackupError::InvalidConfig(err.to_string()))?;
    let mut db = SqliteConnection::connect_with(&opts).await?;
    let vacuum_res = sqlx::query("VACUUM INTO ?")
        .bind(tmp_str)
        .execute(&mut db)
        .await;
    let _ = db.close().await;

    if let Err(err) = vacuum_res {
        let _ = fs::remove_file(&tmp_snap);
        return Err(err.into());
    }

    fs::rename(&tmp_snap, dest_path)?;
    Ok(())
}

async fn restore_sqlite(conn: &ResolvedDbConnection, plain_path: &Path) -> Result<(), BackupError> {
    let mut head = [0u8; 16];
    {
        let mut f = File::open(plain_path)?;
        let n = f.read(&mut head)?;
        if n < 16 || &head != b"SQLite format 3\0" {
            return Err(BackupError::InvalidBackupPayload(
                "backup payload is not a valid SQLite 3 database file".to_owned(),
            ));
        }
    }

    let target_path = conn.sqlite_file_path()?;
    let target_parent = target_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(target_parent)?;

    // Validate integrity on a temporary copy in target_parent before replacing target_path.
    let staged_path = target_parent.join(format!(".sqlite-restore-{}.db", uuid::Uuid::new_v4()));
    fs::copy(plain_path, &staged_path)?;

    let check_res = async {
        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", staged_path.display()))
            .map_err(|err| BackupError::InvalidConfig(err.to_string()))?
            .read_only(true);
        let mut db = SqliteConnection::connect_with(&opts).await?;
        let row: (String,) = sqlx::query_as("PRAGMA quick_check(1)")
            .fetch_one(&mut db)
            .await?;
        let _ = db.close().await;
        if !row.0.eq_ignore_ascii_case("ok") {
            return Err(BackupError::InvalidBackupPayload(format!(
                "SQLite integrity check failed: {}",
                row.0
            )));
        }
        Ok(())
    }
    .await;

    if let Err(err) = check_res {
        let _ = fs::remove_file(&staged_path);
        return Err(err);
    }

    for suffix in ["-wal", "-shm"] {
        let mut sidecar = target_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = PathBuf::from(sidecar);
        if sidecar_path.exists() {
            let _ = fs::remove_file(&sidecar_path);
        }
    }

    fs::rename(&staged_path, &target_path)?;
    Ok(())
}

async fn backup_postgres(conn: &ResolvedDbConnection, dest_path: &Path) -> Result<(), BackupError> {
    let tool = require_tool("pg_dump", "NEOSCO_PG_DUMP")?;
    let creds = conn.host_port_db_creds()?;

    let mut cmd = Command::new(tool);
    cmd.arg("--format=custom")
        .arg("--no-owner")
        .arg("--file")
        .arg(dest_path)
        .arg("-h")
        .arg(&creds.host)
        .arg("-p")
        .arg(creds.port.to_string())
        .arg("-d")
        .arg(&creds.database);
    if let Some(ref user) = creds.username {
        cmd.arg("-U").arg(user);
    }
    if let Some(ref pass) = creds.password {
        cmd.env("PGPASSWORD", pass);
    }
    run_checked_command(cmd, "pg_dump").await
}

async fn restore_postgres(
    conn: &ResolvedDbConnection,
    plain_path: &Path,
) -> Result<(), BackupError> {
    let tool = require_tool("pg_restore", "NEOSCO_PG_RESTORE")?;
    let creds = conn.host_port_db_creds()?;

    let mut cmd = Command::new(tool);
    cmd.arg("--clean")
        .arg("--if-exists")
        .arg("--no-owner")
        .arg("-h")
        .arg(&creds.host)
        .arg("-p")
        .arg(creds.port.to_string())
        .arg("-d")
        .arg(&creds.database);
    if let Some(ref user) = creds.username {
        cmd.arg("-U").arg(user);
    }
    cmd.arg(plain_path);
    if let Some(ref pass) = creds.password {
        cmd.env("PGPASSWORD", pass);
    }
    run_checked_command(cmd, "pg_restore").await
}

async fn backup_mysql(conn: &ResolvedDbConnection, dest_path: &Path) -> Result<(), BackupError> {
    let tool = require_tool("mysqldump", "NEOSCO_MYSQLDUMP")?;
    let creds = conn.host_port_db_creds()?;

    let out_file = File::create(dest_path)?;
    let mut cmd = Command::new(tool);
    cmd.arg("--single-transaction")
        .arg("--routines")
        .arg("--triggers")
        .arg("-h")
        .arg(&creds.host)
        .arg("-P")
        .arg(creds.port.to_string());
    if let Some(ref user) = creds.username {
        cmd.arg("-u").arg(user);
    }
    cmd.arg(&creds.database).stdout(Stdio::from(out_file));
    if let Some(ref pass) = creds.password {
        cmd.env("MYSQL_PWD", pass);
    }
    run_checked_command(cmd, "mysqldump").await
}

async fn restore_mysql(conn: &ResolvedDbConnection, plain_path: &Path) -> Result<(), BackupError> {
    let tool = require_tool("mysql", "NEOSCO_MYSQL")?;
    let creds = conn.host_port_db_creds()?;

    let in_file = File::open(plain_path)?;
    let mut cmd = Command::new(tool);
    cmd.arg("-h")
        .arg(&creds.host)
        .arg("-P")
        .arg(creds.port.to_string());
    if let Some(ref user) = creds.username {
        cmd.arg("-u").arg(user);
    }
    cmd.arg(&creds.database).stdin(Stdio::from(in_file));
    if let Some(ref pass) = creds.password {
        cmd.env("MYSQL_PWD", pass);
    }
    run_checked_command(cmd, "mysql").await
}

#[derive(Debug, Serialize, Deserialize)]
struct SqlServerBackupManifest {
    tables: Vec<SqlServerTableEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SqlServerTableEntry {
    qualified_name: String,
    file_name: String,
}

async fn backup_sqlserver(
    conn: &ResolvedDbConnection,
    dest_path: &Path,
) -> Result<(), BackupError> {
    let sqlcmd = require_tool("sqlcmd", "NEOSCO_SQLCMD")?;
    let bcp = require_tool("bcp", "NEOSCO_BCP")?;
    let creds = conn.host_port_db_creds()?;
    let server = format!("{},{}", creds.host, creds.port);

    let staging = ScopedTempDir::new("sqlserver-backup")?;
    let discover_sql = "SET NOCOUNT ON; SELECT QUOTENAME(s.name) + '.' + QUOTENAME(t.name) \
                        FROM sys.tables t JOIN sys.schemas s ON t.schema_id = s.schema_id \
                        WHERE t.is_ms_shipped = 0 ORDER BY s.name, t.name";

    let mut cmd = Command::new(&sqlcmd);
    cmd.arg("-S")
        .arg(&server)
        .arg("-d")
        .arg(&creds.database)
        .arg("-h")
        .arg("-1")
        .arg("-W")
        .arg("-Q")
        .arg(discover_sql);
    apply_sqlserver_auth(
        &mut cmd,
        creds.username.as_deref(),
        creds.password.as_deref(),
    );
    let output = cmd.output().await?;
    if !output.status.success() {
        return Err(BackupError::ToolExecutionFailed {
            tool: "sqlcmd".to_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut entries = Vec::new();
    for (idx, line) in stdout.lines().enumerate() {
        let qualified = line.trim();
        if qualified.is_empty() || qualified.starts_with('(') {
            continue;
        }
        let file_name = format!("table_{idx}.bcp");
        let bcp_path = staging.path().join(&file_name);
        let bcp_target = format!("{}.{qualified}", creds.database);
        let mut bcp_cmd = Command::new(&bcp);
        bcp_cmd
            .arg(&bcp_target)
            .arg("out")
            .arg(&bcp_path)
            .arg("-n")
            .arg("-S")
            .arg(&server);
        apply_sqlserver_auth(
            &mut bcp_cmd,
            creds.username.as_deref(),
            creds.password.as_deref(),
        );
        run_checked_command(bcp_cmd, "bcp").await?;

        entries.push(SqlServerTableEntry {
            qualified_name: qualified.to_owned(),
            file_name,
        });
    }

    let manifest = SqlServerBackupManifest { tables: entries };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| BackupError::InvalidBackupPayload(err.to_string()))?;
    fs::write(staging.path().join("manifest.json"), manifest_bytes)?;

    let dest_file = File::create(dest_path)?;
    let encoder = GzEncoder::new(dest_file, Compression::default());
    let mut tar_builder = Builder::new(encoder);
    tar_builder.append_dir_all(".", staging.path())?;
    let encoder = tar_builder.into_inner()?;
    encoder.finish()?;
    Ok(())
}

async fn restore_sqlserver(
    conn: &ResolvedDbConnection,
    plain_path: &Path,
) -> Result<(), BackupError> {
    let sqlcmd = require_tool("sqlcmd", "NEOSCO_SQLCMD")?;
    let bcp = require_tool("bcp", "NEOSCO_BCP")?;
    let creds = conn.host_port_db_creds()?;
    let server = format!("{},{}", creds.host, creds.port);

    let staging = ScopedTempDir::new("sqlserver-restore")?;
    extract_tar_gz_safe(plain_path, staging.path())?;

    let manifest_raw = fs::read(staging.path().join("manifest.json"))?;
    let manifest: SqlServerBackupManifest = serde_json::from_slice(&manifest_raw)
        .map_err(|err| BackupError::InvalidBackupPayload(err.to_string()))?;

    // Data-only restore: truncate target tables first, then bcp in native data.
    for entry in &manifest.tables {
        let truncate_sql = format!("TRUNCATE TABLE {};", entry.qualified_name);
        let mut cmd = Command::new(&sqlcmd);
        cmd.arg("-S")
            .arg(&server)
            .arg("-d")
            .arg(&creds.database)
            .arg("-b")
            .arg("-Q")
            .arg(&truncate_sql);
        apply_sqlserver_auth(
            &mut cmd,
            creds.username.as_deref(),
            creds.password.as_deref(),
        );
        run_checked_command(cmd, "sqlcmd").await?;
    }

    for entry in &manifest.tables {
        let bcp_path = staging.path().join(&entry.file_name);
        let bcp_target = format!("{}.{}", creds.database, entry.qualified_name);
        let mut bcp_cmd = Command::new(&bcp);
        bcp_cmd
            .arg(&bcp_target)
            .arg("in")
            .arg(&bcp_path)
            .arg("-n")
            .arg("-S")
            .arg(&server);
        apply_sqlserver_auth(
            &mut bcp_cmd,
            creds.username.as_deref(),
            creds.password.as_deref(),
        );
        run_checked_command(bcp_cmd, "bcp").await?;
    }

    Ok(())
}

fn apply_sqlserver_auth(cmd: &mut Command, username: Option<&str>, password: Option<&str>) {
    if let Some(user) = username {
        cmd.arg("-U")
            .arg(user)
            .arg("-P")
            .arg(password.unwrap_or(""));
    } else {
        cmd.arg("-E");
    }
}

async fn backup_oracle(conn: &ResolvedDbConnection, dest_path: &Path) -> Result<(), BackupError> {
    let tool = require_tool("exp", "NEOSCO_EXP")?;
    let par_dir = ScopedTempDir::new("oracle-exp")?;
    let par_path = par_dir.path().join("export.par");
    let userid = oracle_userid(conn)?;
    let par_content = format!("userid={userid}\nfile={}\n", dest_path.display());
    write_restricted_parfile(&par_path, &par_content)?;

    let mut cmd = Command::new(tool);
    cmd.arg(format!("parfile={}", par_path.display()));
    run_checked_command(cmd, "exp").await
}

async fn restore_oracle(conn: &ResolvedDbConnection, plain_path: &Path) -> Result<(), BackupError> {
    let tool = require_tool("imp", "NEOSCO_IMP")?;
    let par_dir = ScopedTempDir::new("oracle-imp")?;
    let par_path = par_dir.path().join("import.par");
    let userid = oracle_userid(conn)?;
    let par_content = format!("userid={userid}\nfile={}\nignore=y\n", plain_path.display());
    write_restricted_parfile(&par_path, &par_content)?;

    let mut cmd = Command::new(tool);
    cmd.arg(format!("parfile={}", par_path.display()));
    run_checked_command(cmd, "imp").await
}

fn oracle_userid(conn: &ResolvedDbConnection) -> Result<String, BackupError> {
    let creds = conn.host_port_db_creds()?;
    let user = creds.username.ok_or_else(|| {
        BackupError::InvalidConfig("Oracle backup/restore requires username".to_owned())
    })?;
    let pass = creds.password.unwrap_or_default();
    Ok(format!(
        "{user}/{pass}@//{}:{}/{}",
        creds.host, creds.port, creds.database
    ))
}

fn write_restricted_parfile(path: &Path, contents: &str) -> Result<(), BackupError> {
    fs::write(path, contents.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn extract_tar_gz_safe(archive_path: &Path, dest: &Path) -> Result<(), BackupError> {
    let file = File::open(archive_path)?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        if entry.header().entry_type().is_symlink() || entry.header().entry_type().is_hard_link() {
            return Err(BackupError::InvalidBackupPayload(
                "refusing link entry in backup archive".to_owned(),
            ));
        }
        let rel = entry.path()?.into_owned();
        for comp in rel.components() {
            match comp {
                Component::Normal(_) | Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(BackupError::InvalidBackupPayload(format!(
                        "unsafe archive path '{}'",
                        rel.display()
                    )));
                }
            }
        }
        let target = dest.join(rel);
        if entry.header().entry_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            entry.unpack(&target)?;
        }
    }
    Ok(())
}

async fn run_checked_command(mut cmd: Command, tool_name: &str) -> Result<(), BackupError> {
    let output = cmd.output().await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let msg = if stderr.is_empty() { stdout } else { stderr };
        return Err(BackupError::ToolExecutionFailed {
            tool: tool_name.to_owned(),
            stderr: msg,
        });
    }
    Ok(())
}
