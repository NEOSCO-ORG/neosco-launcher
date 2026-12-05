use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;

use anyhow::{bail, Context, Result};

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

    bail!("database restore is not supported for {}", database.url)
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
