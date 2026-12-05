use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::domain::Database;

pub fn sha256_file(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    std::io::copy(&mut file, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

pub fn sqlite_file(url: &str) -> Option<PathBuf> {
    url.strip_prefix("jdbc:sqlite:")
        .or_else(|| url.strip_prefix("sqlite:"))
        .map(PathBuf::from)
}

pub fn h2_file(url: &str) -> Option<PathBuf> {
    let rest = url.strip_prefix("jdbc:h2:file:")?;
    let path = rest.split(';').next()?.trim();
    if path.is_empty() {
        return None;
    }
    Some(PathBuf::from(path))
}

pub fn backup_file_name(url: &str, slug: &str, stamp: &str) -> String {
    if h2_file(url).is_some() {
        format!("{stamp}-{slug}.mv.db.gz")
    } else if sqlite_file(url).is_some() {
        format!("{stamp}-{slug}.sqlite.gz")
    } else if url.starts_with("jdbc:mysql:") {
        format!("{stamp}-{slug}.mysql.sql.gz")
    } else if url.starts_with("jdbc:sqlserver:") {
        format!("{stamp}-{slug}.mssql.tar.gz")
    } else if url.starts_with("jdbc:oracle:") {
        format!("{stamp}-{slug}.oracle.dmp")
    } else {
        format!("{stamp}-{slug}.dump")
    }
}

pub fn backup(
    database: &Database,
    password: Option<&str>,
    destination: &Path,
    base_dir: &Path,
) -> Result<()> {
    if let Some(path) = h2_file(&database.url) {
        let path = resolve(path, base_dir);
        let source = h2_database_file(&path);
        if !source.is_file() {
            bail!("H2 database file {} is missing", source.display());
        }
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut input =
            File::open(&source).with_context(|| format!("open {}", source.display()))?;
        let output = File::create(destination)
            .with_context(|| format!("create {}", destination.display()))?;
        let mut encoder = GzEncoder::new(output, Compression::default());
        std::io::copy(&mut input, &mut encoder).with_context(|| {
            format!("compress {} to {}", source.display(), destination.display())
        })?;
        encoder.finish()?;
        return Ok(());
    }

    if let Some(path) = sqlite_file(&database.url) {
        let source = resolve(path, base_dir);
        if !source.is_file() {
            bail!("SQLite database file {} is missing", source.display());
        }
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut input = File::open(&source)?;
        let output = File::create(destination)?;
        let mut encoder = GzEncoder::new(output, Compression::default());
        std::io::copy(&mut input, &mut encoder)?;
        encoder.finish()?;
        return Ok(());
    }

    if database.url.starts_with("jdbc:mysql:") {
        let (host, port, name) = mysql_target(&database.url)?;
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let program = std::env::var("NEOSCO_MYSQLDUMP").unwrap_or_else(|_| "mysqldump".to_string());
        let output = File::create(destination)?;
        let mut encoder = GzEncoder::new(output, Compression::default());
        let mut command = Command::new(program);
        command
            .args([
                "--single-transaction",
                "--skip-lock-tables",
                "--host",
                &host,
                "--port",
                &port,
                "--user",
                &database.username,
                "--databases",
                &name,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(password) = password {
            command.arg(format!("--password={password}"));
        }
        let mut child = command
            .spawn()
            .context("run mysqldump (is the MySQL client installed?)")?;
        std::io::copy(
            child.stdout.as_mut().context("mysqldump stdout")?,
            &mut encoder,
        )?;
        encoder.finish()?;
        let output = child.wait_with_output()?;
        if !output.status.success() {
            bail!(
                "mysqldump failed with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        }
        return Ok(());
    }

    if database.url.starts_with("jdbc:postgresql://") {
        let (host, port, name) = postgres_target(&database.url)?;
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let program = std::env::var("NEOSCO_PG_DUMP").unwrap_or_else(|_| "pg_dump".to_string());
        let mut command = Command::new(program);
        command
            .args([
                "--format=custom",
                "--no-owner",
                "--no-acl",
                "--host",
                &host,
                "--port",
                &port,
                "--username",
                &database.username,
                "--dbname",
                &name,
                "--file",
            ])
            .arg(destination);
        if let Some(password) = password {
            command.env("PGPASSWORD", password);
        }
        let status = command
            .status()
            .context("run pg_dump (is the PostgreSQL client installed?)")?;
        if !status.success() {
            bail!("pg_dump failed with {status}");
        }
        return Ok(());
    }

    if database.url.starts_with("jdbc:sqlserver:") {
        return mssql_backup(database, password, destination);
    }

    if database.url.starts_with("jdbc:oracle:") {
        return oracle_backup(database, password, destination);
    }

    bail!("database backup is not supported for {}", database.url)
}

pub fn restore(
    database: &Database,
    password: Option<&str>,
    source: &Path,
    base_dir: &Path,
) -> Result<()> {
    if let Some(path) = h2_file(&database.url) {
        let path = resolve(path, base_dir);
        let target = h2_database_file(&path);
        if !source.is_file() {
            bail!("backup file {} is missing", source.display());
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let lock = path.with_extension("lock.db");
        let _ = std::fs::remove_file(lock);
        use std::io::Read;
        let mut probe = File::open(source).with_context(|| format!("open {}", source.display()))?;
        let mut magic = [0u8; 2];
        let gzip = probe.read_exact(&mut magic).is_ok() && magic == [0x1f, 0x8b];
        drop(probe);
        if gzip {
            let input = File::open(source).with_context(|| format!("open {}", source.display()))?;
            let mut decoder = GzDecoder::new(input);
            let mut output =
                File::create(&target).with_context(|| format!("create {}", target.display()))?;
            std::io::copy(&mut decoder, &mut output)
                .with_context(|| format!("restore {} to {}", source.display(), target.display()))?;
        } else {
            std::fs::copy(source, &target)
                .with_context(|| format!("restore {} to {}", source.display(), target.display()))?;
        }
        return Ok(());
    }

    if let Some(path) = sqlite_file(&database.url) {
        let target = resolve(path, base_dir);
        if !source.is_file() {
            bail!("backup file {} is missing", source.display());
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        use std::io::Read;
        let mut probe = File::open(source).with_context(|| format!("open {}", source.display()))?;
        let mut magic = [0u8; 2];
        let gzip = probe.read_exact(&mut magic).is_ok() && magic == [0x1f, 0x8b];
        drop(probe);
        if gzip {
            let input = File::open(source)?;
            let mut decoder = GzDecoder::new(input);
            let mut output = File::create(&target)?;
            std::io::copy(&mut decoder, &mut output)?;
        } else {
            std::fs::copy(source, &target)?;
        }
        return Ok(());
    }

    if database.url.starts_with("jdbc:mysql:") {
        let (host, port, name) = mysql_target(&database.url)?;
        let program = std::env::var("NEOSCO_MYSQL").unwrap_or_else(|_| "mysql".to_string());
        let mut command = Command::new(program);
        command.args([
            "--host",
            &host,
            "--port",
            &port,
            "--user",
            &database.username,
            &name,
        ]);
        if let Some(password) = password {
            command.arg(format!("--password={password}"));
        }
        command.stdin(Stdio::piped());
        let mut child = command
            .spawn()
            .context("run mysql (is the MySQL client installed?)")?;
        let mut stdin = child.stdin.take().context("mysql stdin")?;
        let input = File::open(source)?;
        let mut decoder = GzDecoder::new(input);
        std::io::copy(&mut decoder, &mut stdin)?;
        drop(stdin);
        let status = child.wait()?;
        if !status.success() {
            bail!("mysql restore failed with {status}");
        }
        return Ok(());
    }

    if database.url.starts_with("jdbc:postgresql://") {
        let (host, port, name) = postgres_target(&database.url)?;
        let program =
            std::env::var("NEOSCO_PG_RESTORE").unwrap_or_else(|_| "pg_restore".to_string());
        let mut command = Command::new(program);
        command.args([
            "--clean",
            "--if-exists",
            "--no-owner",
            "--no-acl",
            "--host",
            &host,
            "--port",
            &port,
            "--username",
            &database.username,
            "--dbname",
            &name,
        ]);
        command.arg(source);
        if let Some(password) = password {
            command.env("PGPASSWORD", password);
        }
        let status = command
            .status()
            .context("run pg_restore (is the PostgreSQL client installed?)")?;
        if !status.success() {
            bail!("pg_restore failed with {status}");
        }
        return Ok(());
    }

    if database.url.starts_with("jdbc:sqlserver:") {
        return mssql_restore(database, password, source);
    }

    if database.url.starts_with("jdbc:oracle:") {
        return oracle_restore(database, password, source);
    }

    bail!("database restore is not supported for {}", database.url)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MssqlManifest {
    provider: String,
    database: String,
    tables: Vec<MssqlTableFile>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MssqlTableFile {
    table: String,
    file: String,
}

fn mssql_backup(database: &Database, password: Option<&str>, destination: &Path) -> Result<()> {
    let (host, port, name) = mssql_target(&database.url)?;
    let parent = destination
        .parent()
        .ok_or_else(|| anyhow::anyhow!("backup destination has no parent"))?;
    std::fs::create_dir_all(parent)?;
    let work = parent.join(format!(".mssql-backup-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work)?;
    let result = (|| -> Result<()> {
        let tables = mssql_tables(&host, &port, &name, database, password)?;
        if tables.is_empty() {
            bail!("SQL Server database {name} has no user tables to back up");
        }
        let bcp = std::env::var("NEOSCO_BCP").unwrap_or_else(|_| "bcp".to_string());
        let mut files = Vec::new();
        for (index, table) in tables.iter().enumerate() {
            let file = format!("table-{index}.bcp");
            mssql_bcp(
                &bcp,
                &host,
                &port,
                &name,
                database,
                password,
                table,
                "out",
                &work.join(&file),
            )?;
            files.push(MssqlTableFile {
                table: table.clone(),
                file,
            });
        }
        let manifest = MssqlManifest {
            provider: "mssql".into(),
            database: name.clone(),
            tables: files,
        };
        let manifest_path = work.join("manifest.json");
        std::fs::write(&manifest_path, serde_json::to_vec_pretty(&manifest)?)?;
        let archive = File::create(destination)
            .with_context(|| format!("create {}", destination.display()))?;
        let encoder = GzEncoder::new(archive, Compression::default());
        let mut builder = tar::Builder::new(encoder);
        for table in &manifest.tables {
            builder
                .append_path_with_name(work.join(&table.file), &table.file)
                .with_context(|| format!("archive table {}", table.table))?;
        }
        builder.append_path_with_name(&manifest_path, "manifest.json")?;
        let encoder = builder.into_inner().context("finish SQL Server archive")?;
        encoder.finish()?;
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}

fn mssql_restore(database: &Database, password: Option<&str>, source: &Path) -> Result<()> {
    let (host, port, name) = mssql_target(&database.url)?;
    let parent = source
        .parent()
        .ok_or_else(|| anyhow::anyhow!("backup source has no parent"))?;
    let work = parent.join(format!(".mssql-restore-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work)?;
    let result = (|| -> Result<()> {
        crate::archive::extract_tar_gz(source, &work)?;
        let manifest: MssqlManifest = serde_json::from_slice(
            &std::fs::read(work.join("manifest.json")).context("read SQL Server manifest")?,
        )
        .context("parse SQL Server manifest")?;
        if manifest.provider != "mssql" {
            bail!("backup is not a SQL Server data archive");
        }
        let sqlcmd = std::env::var("NEOSCO_SQLCMD").unwrap_or_else(|_| "sqlcmd".to_string());
        let bcp = std::env::var("NEOSCO_BCP").unwrap_or_else(|_| "bcp".to_string());
        for table in &manifest.tables {
            if table.file.contains('/')
                || table.file.contains('\\')
                || table.file.contains("..")
                || table.table.trim().is_empty()
            {
                bail!("invalid SQL Server backup manifest entry");
            }
            let qualified = mssql_quote_table(&table.table);
            mssql_sqlcmd(
                &sqlcmd,
                &host,
                &port,
                &name,
                database,
                password,
                &format!("SET NOCOUNT ON; TRUNCATE TABLE {qualified};"),
            )?;
            mssql_bcp(
                &bcp,
                &host,
                &port,
                &name,
                database,
                password,
                &qualified,
                "in",
                &work.join(&table.file),
            )?;
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}

fn mssql_tables(
    host: &str,
    port: &str,
    name: &str,
    database: &Database,
    password: Option<&str>,
) -> Result<Vec<String>> {
    let sqlcmd = std::env::var("NEOSCO_SQLCMD").unwrap_or_else(|_| "sqlcmd".to_string());
    let output = mssql_sqlcmd(
        &sqlcmd,
        host,
        port,
        name,
        database,
        password,
        "SET NOCOUNT ON; SELECT s.name + '.' + t.name FROM sys.tables t JOIN sys.schemas s ON t.schema_id = s.schema_id WHERE t.is_ms_shipped = 0 ORDER BY 1;",
    )?;
    let mut tables = Vec::new();
    for line in output.lines() {
        let table = line.trim();
        if table.is_empty() || table.starts_with('(') {
            continue;
        }
        if !tables.iter().any(|existing| existing == table) {
            tables.push(table.to_string());
        }
    }
    Ok(tables)
}

fn mssql_sqlcmd(
    program: &str,
    host: &str,
    port: &str,
    name: &str,
    database: &Database,
    password: Option<&str>,
    sql: &str,
) -> Result<String> {
    let mut command = Command::new(program);
    command.args([
        "-S",
        &format!("{host},{port}"),
        "-U",
        &database.username,
        "-d",
        name,
        "-h",
        "-1",
        "-W",
        "-Q",
        sql,
    ]);
    if let Some(password) = password {
        command.arg("-P").arg(password);
    }
    let output = command
        .output()
        .with_context(|| format!("run {program} (is the SQL Server client installed?)"))?;
    if !output.status.success() {
        bail!(
            "sqlcmd failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[allow(clippy::too_many_arguments)]
fn mssql_bcp(
    program: &str,
    host: &str,
    port: &str,
    name: &str,
    database: &Database,
    password: Option<&str>,
    table: &str,
    direction: &str,
    file: &Path,
) -> Result<()> {
    let mut command = Command::new(program);
    command.args([
        table,
        direction,
        &file.to_string_lossy(),
        "-S",
        &format!("{host},{port}"),
        "-U",
        &database.username,
        "-d",
        name,
        "-n",
        "-b",
        "10000",
    ]);
    if let Some(password) = password {
        command.arg("-P").arg(password);
    }
    let output = command
        .output()
        .with_context(|| format!("run {program} (is the SQL Server bcp client installed?)"))?;
    if !output.status.success() {
        bail!(
            "bcp {direction} {table} failed with {}: {}{}",
            output.status,
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );
    }
    Ok(())
}

fn mssql_quote_table(table: &str) -> String {
    let (schema, name) = table.split_once('.').unwrap_or(("dbo", table));
    format!(
        "[{}].[{}]",
        schema.replace(']', "]]"),
        name.replace(']', "]]")
    )
}

fn oracle_backup(database: &Database, password: Option<&str>, destination: &Path) -> Result<()> {
    let (host, port, service) = oracle_target(&database.url)?;
    let password = password
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("Oracle password is required for exp"))?;
    let program = std::env::var("NEOSCO_EXP").unwrap_or_else(|_| "exp".to_string());
    let log = destination.with_extension("exp.log");
    let status = Command::new(&program)
        .arg(format!(
            "{}/{}@//{host}:{port}/{service}",
            database.username, password
        ))
        .arg(format!("file={}", destination.display()))
        .arg(format!("log={}", log.display()))
        .args(["consistent=y", "statistics=none", "compress=n"])
        .status()
        .with_context(|| format!("run {program} (is the Oracle export client installed?)"))?;
    let _ = std::fs::remove_file(&log);
    if !oracle_status_ok(status) {
        bail!("{program} failed with {status}");
    }
    Ok(())
}

fn oracle_restore(database: &Database, password: Option<&str>, source: &Path) -> Result<()> {
    let (host, port, service) = oracle_target(&database.url)?;
    let password = password
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("Oracle password is required for imp"))?;
    let program = std::env::var("NEOSCO_IMP").unwrap_or_else(|_| "imp".to_string());
    let log = source.with_extension("imp.log");
    let status = Command::new(&program)
        .arg(format!(
            "{}/{}@//{host}:{port}/{service}",
            database.username, password
        ))
        .arg(format!("file={}", source.display()))
        .arg(format!("log={}", log.display()))
        .args(["ignore=y", "commit=y"])
        .status()
        .with_context(|| format!("run {program} (is the Oracle import client installed?)"))?;
    let _ = std::fs::remove_file(&log);
    if !oracle_status_ok(status) {
        bail!("{program} failed with {status}");
    }
    Ok(())
}

/// Oracle export/import exit code 5 means completed with warnings.
fn oracle_status_ok(status: std::process::ExitStatus) -> bool {
    status.success() || status.code() == Some(5)
}

fn mssql_target(url: &str) -> Result<(String, String, String)> {
    let rest = url
        .strip_prefix("jdbc:sqlserver://")
        .ok_or_else(|| anyhow::anyhow!("invalid SQL Server URL"))?;
    let authority = rest.split(';').next().unwrap_or(rest);
    let database = rest
        .split("databaseName=")
        .nth(1)
        .and_then(|value| value.split(';').next())
        .unwrap_or("");
    let (host, port) = split_host_port(authority, "1433");
    if host.is_empty() || database.is_empty() {
        bail!("invalid SQL Server URL");
    }
    Ok((host, port, database.to_string()))
}

fn oracle_target(url: &str) -> Result<(String, String, String)> {
    let rest = url
        .strip_prefix("jdbc:oracle:thin:@//")
        .or_else(|| url.strip_prefix("jdbc:oracle:thin:@"))
        .ok_or_else(|| anyhow::anyhow!("invalid Oracle URL"))?;
    let (authority, service) = rest
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("Oracle URL must include a service name"))?;
    let (host, port) = split_host_port(authority, "1521");
    if host.is_empty() || service.is_empty() {
        bail!("invalid Oracle URL");
    }
    Ok((host, port, service.to_string()))
}

fn split_host_port(authority: &str, default_port: &str) -> (String, String) {
    match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|character| character.is_ascii_digit()) => {
            (host.to_string(), port.to_string())
        }
        _ => (authority.to_string(), default_port.to_string()),
    }
}

fn resolve(path: PathBuf, base_dir: &Path) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        base_dir.join(path)
    }
}

fn h2_database_file(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if text.ends_with(".mv.db") {
        path.to_path_buf()
    } else {
        PathBuf::from(format!("{text}.mv.db"))
    }
}

fn postgres_target(url: &str) -> Result<(String, String, String)> {
    let rest = url
        .strip_prefix("jdbc:postgresql://")
        .ok_or_else(|| anyhow::anyhow!("invalid PostgreSQL URL"))?;
    let rest = rest.split('?').next().unwrap_or(rest);
    let (authority, database) = rest
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("PostgreSQL URL must include a database name"))?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|character| character.is_ascii_digit()) => {
            (host.to_string(), port.to_string())
        }
        _ => (authority.to_string(), "5432".to_string()),
    };
    if host.is_empty() || database.is_empty() {
        bail!("invalid PostgreSQL URL");
    }
    Ok((host, port, database.to_string()))
}

fn mysql_target(url: &str) -> Result<(String, String, String)> {
    let rest = url
        .strip_prefix("jdbc:mysql://")
        .ok_or_else(|| anyhow::anyhow!("invalid MySQL URL"))?;
    let rest = rest.split('?').next().unwrap_or(rest);
    let (authority, database) = rest
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("MySQL URL must include a database name"))?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|character| character.is_ascii_digit()) => {
            (host.to_string(), port.to_string())
        }
        _ => (authority.to_string(), "3306".to_string()),
    };
    if host.is_empty() || database.is_empty() {
        bail!("invalid MySQL URL");
    }
    Ok((host, port, database.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::DatabaseMode;

    fn h2_database(path: &Path) -> Database {
        Database {
            mode: DatabaseMode::External,
            url: format!("jdbc:h2:file:{};MODE=PostgreSQL", path.display()),
            username: "sa".into(),
            password_ref: "db".into(),
        }
    }

    #[test]
    fn parses_h2_and_postgres_targets() {
        assert_eq!(
            h2_file("jdbc:h2:file:/tmp/neosco;MODE=PostgreSQL"),
            Some(PathBuf::from("/tmp/neosco"))
        );
        assert_eq!(
            postgres_target("jdbc:postgresql://db.internal:5433/site_prod?sslmode=require")
                .unwrap(),
            ("db.internal".into(), "5433".into(), "site_prod".into())
        );
        assert_eq!(
            postgres_target("jdbc:postgresql://db/site").unwrap(),
            ("db".into(), "5432".into(), "site".into())
        );
        assert_eq!(
            sqlite_file("jdbc:sqlite:/tmp/site.db"),
            Some(PathBuf::from("/tmp/site.db"))
        );
        assert_eq!(
            mysql_target("jdbc:mysql://db:3307/site").unwrap(),
            ("db".into(), "3307".into(), "site".into())
        );
    }

    #[cfg(unix)]
    fn executable(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, body).unwrap();
        let mut permissions = std::fs::metadata(path).unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(path, permissions).unwrap();
    }

    #[test]
    fn names_sqlserver_and_oracle_backups() {
        assert_eq!(
            backup_file_name(
                "jdbc:sqlserver://db;databaseName=site",
                "site",
                "20260101T000000Z"
            ),
            "20260101T000000Z-site.mssql.tar.gz"
        );
        assert_eq!(
            backup_file_name(
                "jdbc:oracle:thin:@//db:1521/site",
                "site",
                "20260101T000000Z"
            ),
            "20260101T000000Z-site.oracle.dmp"
        );
        assert_eq!(
            mssql_quote_table("sales.orders"),
            "[sales].[orders]".to_string()
        );
        assert_eq!(
            mssql_target("jdbc:sqlserver://db.internal:1444;databaseName=site;encrypt=false")
                .unwrap(),
            ("db.internal".into(), "1444".into(), "site".into())
        );
        assert_eq!(
            oracle_target("jdbc:oracle:thin:@//db.internal:1522/site").unwrap(),
            ("db.internal".into(), "1522".into(), "site".into())
        );
    }

    #[cfg(unix)]
    #[test]
    fn backs_up_and_restores_sqlserver_tables_with_bcp() {
        let directory = tempfile::tempdir().unwrap();
        let sqlcmd = directory.path().join("fake-sqlcmd.sh");
        executable(
            &sqlcmd,
            "#!/bin/sh\ncase \" $* \" in\n  *sys.tables*) printf 'dbo.users\\ndbo.orders\\n' ;;\nesac\nexit 0\n",
        );
        let in_log = directory.path().join("bcp-in.log");
        let bcp = directory.path().join("fake-bcp.sh");
        executable(
            &bcp,
            &format!(
                "#!/bin/sh\nif [ \"$2\" = out ]; then printf 'data-for-%s' \"$1\" > \"$3\"; else printf '%s ' \"$1\" >> '{}'; cat \"$3\" >> '{}'; printf '\\n' >> '{}'; fi\nexit 0\n",
                in_log.display(),
                in_log.display(),
                in_log.display()
            ),
        );
        std::env::set_var("NEOSCO_SQLCMD", &sqlcmd);
        std::env::set_var("NEOSCO_BCP", &bcp);
        let db = Database {
            mode: DatabaseMode::External,
            url: "jdbc:sqlserver://db.internal:1433;databaseName=site".into(),
            username: "sa".into(),
            password_ref: "site-db".into(),
        };
        let backup_file = directory.path().join("site.mssql.tar.gz");
        backup(&db, Some("secret"), &backup_file, directory.path()).unwrap();
        assert!(backup_file.is_file());
        let inspect = directory.path().join("inspect");
        std::fs::create_dir_all(&inspect).unwrap();
        crate::archive::extract_tar_gz(&backup_file, &inspect).unwrap();
        let manifest: MssqlManifest =
            serde_json::from_slice(&std::fs::read(inspect.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest.provider, "mssql");
        assert_eq!(manifest.tables.len(), 2);
        assert_eq!(
            std::fs::read_to_string(inspect.join("table-0.bcp")).unwrap(),
            "data-for-dbo.users"
        );

        std::fs::write(&in_log, "").unwrap();
        restore(&db, Some("secret"), &backup_file, directory.path()).unwrap();
        let log = std::fs::read_to_string(&in_log).unwrap();
        assert!(log.contains("[dbo].[users] data-for-dbo.users"), "{log}");
        assert!(log.contains("[dbo].[orders] data-for-dbo.orders"), "{log}");
        std::env::remove_var("NEOSCO_SQLCMD");
        std::env::remove_var("NEOSCO_BCP");
    }

    #[cfg(unix)]
    #[test]
    fn backs_up_and_restores_oracle_with_exp_and_imp() {
        let directory = tempfile::tempdir().unwrap();
        let exp = directory.path().join("fake-exp.sh");
        executable(
            &exp,
            "#!/bin/sh\nfile=\"\"\nfor arg in \"$@\"; do case \"$arg\" in file=*) file=\"${arg#file=}\" ;; esac; done\nprintf 'oracle-data' > \"$file\"\nexit 0\n",
        );
        let imp_log = directory.path().join("imp.log");
        let imp = directory.path().join("fake-imp.sh");
        executable(
            &imp,
            &format!(
                "#!/bin/sh\nfile=\"\"\nfor arg in \"$@\"; do case \"$arg\" in file=*) file=\"${{arg#file=}}\" ;; esac; done\nprintf '%s' \"$file\" > '{}'\nexit 0\n",
                imp_log.display()
            ),
        );
        std::env::set_var("NEOSCO_EXP", &exp);
        std::env::set_var("NEOSCO_IMP", &imp);
        let db = Database {
            mode: DatabaseMode::External,
            url: "jdbc:oracle:thin:@//db.internal:1521/site".into(),
            username: "site".into(),
            password_ref: "site-db".into(),
        };
        let backup_file = directory.path().join("site.oracle.dmp");
        backup(&db, Some("secret"), &backup_file, directory.path()).unwrap();
        assert_eq!(
            std::fs::read_to_string(&backup_file).unwrap(),
            "oracle-data"
        );
        restore(&db, Some("secret"), &backup_file, directory.path()).unwrap();
        assert_eq!(
            std::fs::read_to_string(&imp_log).unwrap(),
            backup_file.display().to_string()
        );
        std::env::remove_var("NEOSCO_EXP");
        std::env::remove_var("NEOSCO_IMP");
    }
    #[test]
    fn backs_up_and_restores_h2_file() {
        let directory = tempfile::tempdir().unwrap();
        let db = h2_database(&directory.path().join("data"));
        let file = directory.path().join("data.mv.db");
        std::fs::write(&file, b"original").unwrap();
        let backup_file = directory.path().join("backup.mv.db.gz");
        backup(&db, None, &backup_file, directory.path()).unwrap();
        std::fs::write(&file, b"changed").unwrap();
        restore(&db, None, &backup_file, directory.path()).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"original");
    }
}
