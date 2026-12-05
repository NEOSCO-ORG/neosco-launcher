use std::io::Write;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

use crate::domain::{Database, DatabaseMode};
use crate::store::AppRecord;

pub fn database(app: &AppRecord) -> Result<Database> {
    let settings = &app.settings;
    let url = settings
        .get("url")
        .and_then(|value| value.as_str())
        .map(str::to_string)
        .or_else(|| build_url(app));
    let Some(mut url) = url else {
        bail!("database app {} has no url", app.name);
    };
    let provider = app
        .provider
        .as_deref()
        .or_else(|| settings.get("provider").and_then(|value| value.as_str()))
        .unwrap_or("");
    if provider == "sqlite" && !url.starts_with("jdbc:sqlite:") {
        url = format!("jdbc:sqlite:{url}");
    }
    let username = settings
        .get("username")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string();
    let password_ref = settings
        .get("passwordRef")
        .and_then(|value| value.as_str())
        .unwrap_or(&app.name)
        .to_string();
    Ok(Database {
        mode: DatabaseMode::External,
        url,
        username,
        password_ref,
    })
}

fn build_url(app: &AppRecord) -> Option<String> {
    let settings = &app.settings;
    let provider = app
        .provider
        .as_deref()
        .or_else(|| settings.get("provider").and_then(|value| value.as_str()))
        .unwrap_or("postgresql");
    let host = settings.get("host")?.as_str()?;
    let database = settings.get("database")?.as_str()?;
    let port = settings
        .get("port")
        .and_then(|value| value.as_u64())
        .unwrap_or(match provider {
            "postgresql" => 5432,
            "mysql" => 3306,
            "mssql" => 1433,
            "oracle" => 1521,
            _ => 0,
        });
    match provider {
        "postgresql" => Some(format!("jdbc:postgresql://{host}:{port}/{database}")),
        "mysql" => Some(format!("jdbc:mysql://{host}:{port}/{database}")),
        "mssql" => Some(format!(
            "jdbc:sqlserver://{host}:{port};databaseName={database}"
        )),
        "oracle" => Some(format!("jdbc:oracle:thin:@//{host}:{port}/{database}")),
        "sqlite" => Some(format!("jdbc:sqlite:{database}")),
        _ => None,
    }
}

pub fn query(
    app: &AppRecord,
    password: Option<&str>,
    sql: &str,
    read_only: bool,
    base_dir: &std::path::Path,
) -> Result<String> {
    let sql = sql.trim();
    if sql.is_empty() {
        bail!("query is empty");
    }
    if read_only && !read_only_statement(sql) {
        bail!("read-only mode only allows SELECT, WITH, SHOW, DESCRIBE, and EXPLAIN");
    }
    let database = database(app)?;
    let provider = provider(app);
    if let Some(path) = crate::backup::sqlite_file(&database.url) {
        let path = if path.is_absolute() {
            path
        } else {
            base_dir.join(path)
        };
        return sqlite_query(&path, sql, read_only);
    }
    match provider.as_str() {
        "postgresql" => postgres_query(&database, password, sql, read_only),
        "mysql" => mysql_query(&database, password, sql, read_only),
        "mssql" => mssql_query(&database, password, sql, read_only),
        "oracle" => oracle_query(&database, password, sql, read_only),
        other => bail!("query is not supported for provider {other}"),
    }
}

fn provider(app: &AppRecord) -> String {
    app.provider
        .clone()
        .or_else(|| {
            app.settings
                .get("provider")
                .and_then(|value| value.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(
            || match app.settings.get("url").and_then(|value| value.as_str()) {
                Some(url) if url.starts_with("jdbc:postgresql:") => "postgresql".into(),
                Some(url) if url.starts_with("jdbc:mysql:") => "mysql".into(),
                Some(url) if url.starts_with("jdbc:sqlserver:") => "mssql".into(),
                Some(url) if url.starts_with("jdbc:oracle:") => "oracle".into(),
                Some(url) if url.starts_with("jdbc:sqlite:") => "sqlite".into(),
                _ => "unknown".into(),
            },
        )
}

fn read_only_statement(sql: &str) -> bool {
    let first = sql
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    matches!(
        first.as_str(),
        "select" | "with" | "show" | "describe" | "desc" | "explain"
    )
}

fn sqlite_query(path: &std::path::Path, sql: &str, read_only: bool) -> Result<String> {
    let flags = if read_only {
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
    };
    let connection = rusqlite::Connection::open_with_flags(path, flags)?;
    let mut statement = connection.prepare(sql)?;
    let columns: Vec<String> = statement
        .column_names()
        .iter()
        .map(|value| value.to_string())
        .collect();
    let mut rows = statement.query([])?;
    let mut output = String::new();
    output.push_str(&columns.join("\t"));
    output.push('\n');
    let mut count = 0usize;
    while let Some(row) = rows.next()? {
        let mut values = Vec::new();
        for index in 0..columns.len() {
            let value = row.get_ref(index)?;
            values.push(match value {
                rusqlite::types::ValueRef::Null => "NULL".to_string(),
                rusqlite::types::ValueRef::Integer(value) => value.to_string(),
                rusqlite::types::ValueRef::Real(value) => value.to_string(),
                rusqlite::types::ValueRef::Text(value) => {
                    String::from_utf8_lossy(value).into_owned()
                }
                rusqlite::types::ValueRef::Blob(value) => format!("<{} bytes>", value.len()),
            });
        }
        output.push_str(&values.join("\t"));
        output.push('\n');
        count += 1;
        if count >= 500 {
            output.push_str("... truncated at 500 rows\n");
            break;
        }
    }
    Ok(output)
}

fn postgres_query(
    database: &Database,
    password: Option<&str>,
    sql: &str,
    read_only: bool,
) -> Result<String> {
    let (host, port, name) = postgres_target(&database.url)?;
    let program = std::env::var("NEOSCO_PSQL").unwrap_or_else(|_| "psql".to_string());
    let mut command = Command::new(program);
    command.args([
        "-X",
        "-A",
        "-F",
        "\t",
        "-P",
        "footer=off",
        "-h",
        &host,
        "-p",
        &port,
        "-U",
        &database.username,
        "-d",
        &name,
        "-v",
        "ON_ERROR_STOP=1",
    ]);
    if read_only {
        command
            .arg("-c")
            .arg(format!("SET default_transaction_read_only = on; {sql}"));
    } else {
        command.arg("-c").arg(sql);
    }
    if let Some(password) = password {
        command.env("PGPASSWORD", password);
    }
    run_output(command)
}

fn mysql_query(
    database: &Database,
    password: Option<&str>,
    sql: &str,
    _read_only: bool,
) -> Result<String> {
    let (host, port, name) = mysql_target(&database.url)?;
    let program = std::env::var("NEOSCO_MYSQL").unwrap_or_else(|_| "mysql".to_string());
    let mut command = Command::new(program);
    command.args([
        "--batch",
        "--raw",
        "--host",
        &host,
        "--port",
        &port,
        "--user",
        &database.username,
        "--database",
        &name,
        "--execute",
        sql,
    ]);
    if let Some(password) = password {
        command.env("MYSQL_PWD", password);
    }
    run_output(command)
}

fn mssql_query(
    database: &Database,
    password: Option<&str>,
    sql: &str,
    _read_only: bool,
) -> Result<String> {
    let (host, port, name) = mssql_target(&database.url)?;
    let program = std::env::var("NEOSCO_SQLCMD").unwrap_or_else(|_| "sqlcmd".to_string());
    let mut command = Command::new(program);
    command.args([
        "-S",
        &format!("{host},{port}"),
        "-U",
        &database.username,
        "-d",
        &name,
        "-Q",
        sql,
        "-h",
        "-1",
        "-W",
        "-s",
        "\t",
    ]);
    if let Some(password) = password {
        command.arg("-P").arg(password);
    }
    run_output(command)
}

fn oracle_query(
    database: &Database,
    password: Option<&str>,
    sql: &str,
    _read_only: bool,
) -> Result<String> {
    let (host, port, name) = oracle_target(&database.url)?;
    let program = std::env::var("NEOSCO_SQLPLUS").unwrap_or_else(|_| "sqlplus".to_string());
    let mut command = Command::new(program);
    command.arg("-S").arg("-L");
    command.arg(format!(
        "{}/{}@//{host}:{port}/{name}",
        database.username,
        password.unwrap_or("")
    ));
    command.stdin(Stdio::piped());
    let mut child = command.spawn().context("run sqlplus")?;
    if let Some(stdin) = child.stdin.as_mut() {
        writeln!(
            stdin,
            "SET PAGESIZE 50000\nSET FEEDBACK OFF\nSET HEADING ON\nSET LINESIZE 32767\n{sql}\nEXIT"
        )?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!(
            "sqlplus failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_output(mut command: Command) -> Result<String> {
    let output = command.output()?;
    if !output.status.success() {
        bail!(
            "database client failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn postgres_target(url: &str) -> Result<(String, String, String)> {
    target(url, "jdbc:postgresql://", "5432", true)
}
fn mysql_target(url: &str) -> Result<(String, String, String)> {
    target(url, "jdbc:mysql://", "3306", true)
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
    let (authority, database) = rest
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("Oracle URL must include a service name"))?;
    let (host, port) = split_host_port(authority, "1521");
    if host.is_empty() || database.is_empty() {
        bail!("invalid Oracle URL");
    }
    Ok((host, port, database.to_string()))
}

fn target(
    url: &str,
    prefix: &str,
    default_port: &str,
    _database_required: bool,
) -> Result<(String, String, String)> {
    let rest = url
        .strip_prefix(prefix)
        .ok_or_else(|| anyhow::anyhow!("invalid database URL"))?
        .split('?')
        .next()
        .unwrap_or_default();
    let (authority, database) = rest
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("database URL must include a database name"))?;
    let (host, port) = split_host_port(authority, default_port);
    if host.is_empty() || database.is_empty() {
        bail!("invalid database URL");
    }
    Ok((host, port, database.to_string()))
}

fn split_host_port(authority: &str, default_port: &str) -> (String, String) {
    match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|character| character.is_ascii_digit()) => {
            (host.to_string(), port.to_string())
        }
        _ => (authority.to_string(), default_port.to_string()),
    }
}
