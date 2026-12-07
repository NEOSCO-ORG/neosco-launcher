use std::collections::{BTreeMap, HashSet};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sqlx::mysql::MySqlConnectOptions;
use sqlx::postgres::PgConnectOptions;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{Connection, MySqlConnection, PgConnection, Row, SqliteConnection};
use tokio_util::compat::TokioAsyncWriteCompatExt;

use super::drivers::oracle_driver_dir;
use super::{DbError, DbProvider, ResolvedDbConnection};

/// Column metadata returned by the read-only schema browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ColumnInfo {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    pub primary_key: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<String>,
}

/// Table or view metadata returned by the read-only schema browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableInfo {
    pub schema: String,
    pub name: String,
    pub table_type: String,
    pub columns: Vec<ColumnInfo>,
}

/// Logical schema grouping tables and views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaInfo {
    pub name: String,
    pub tables: Vec<TableInfo>,
}

/// Full read-only schema/table/column tree for a database app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaTree {
    pub provider: DbProvider,
    pub schemas: Vec<SchemaInfo>,
}

/// Inspects the database catalog in read-only mode and returns schemas, tables/views, and columns.
pub async fn inspect_schema(conn: &ResolvedDbConnection) -> Result<SchemaTree, DbError> {
    match conn.provider {
        DbProvider::Sqlite => inspect_sqlite(conn).await,
        DbProvider::Postgres => inspect_postgres(conn).await,
        DbProvider::Mysql => inspect_mysql(conn).await,
        DbProvider::SqlServer => inspect_sqlserver(conn).await,
        DbProvider::Oracle => inspect_oracle(conn).await,
    }
}

async fn inspect_sqlite(conn: &ResolvedDbConnection) -> Result<SchemaTree, DbError> {
    let url = conn.sqlx_connection_url()?;
    let opts = SqliteConnectOptions::from_str(&url)
        .map_err(|err| DbError::InvalidConfig(format!("invalid SQLite URL: {err}")))?
        .read_only(true);
    let mut db = SqliteConnection::connect_with(&opts)
        .await
        .map_err(|err| DbError::ConnectionFailed(err.to_string()))?;

    let table_rows = sqlx::query(
        "SELECT name, type FROM sqlite_master \
         WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' \
         ORDER BY name ASC",
    )
    .fetch_all(&mut db)
    .await
    .map_err(|err| DbError::QueryFailed(err.to_string()))?;

    let mut tables = Vec::with_capacity(table_rows.len());
    for row in table_rows {
        let table_name: String = row
            .try_get("name")
            .map_err(|err| DbError::QueryFailed(err.to_string()))?;
        let table_type: String = row
            .try_get("type")
            .map_err(|err| DbError::QueryFailed(err.to_string()))?;

        let escaped = table_name.replace('"', "\"\"");
        let pragma_sql = format!("PRAGMA table_info(\"{escaped}\")");
        let col_rows = sqlx::query(&pragma_sql)
            .fetch_all(&mut db)
            .await
            .map_err(|err| DbError::QueryFailed(err.to_string()))?;

        let mut columns = Vec::with_capacity(col_rows.len());
        for c in col_rows {
            let name: String = c
                .try_get("name")
                .map_err(|err| DbError::QueryFailed(err.to_string()))?;
            let data_type: String = c.try_get::<String, _>("type").unwrap_or_default();
            let notnull: i64 = c.try_get::<i64, _>("notnull").unwrap_or(0);
            let pk: i64 = c.try_get::<i64, _>("pk").unwrap_or(0);
            let default_value: Option<String> = c.try_get("dflt_value").ok().flatten();

            columns.push(ColumnInfo {
                name,
                data_type,
                nullable: notnull == 0,
                primary_key: pk > 0,
                default_value,
            });
        }

        tables.push(TableInfo {
            schema: "main".to_owned(),
            name: table_name,
            table_type,
            columns,
        });
    }

    Ok(SchemaTree {
        provider: DbProvider::Sqlite,
        schemas: vec![SchemaInfo {
            name: "main".to_owned(),
            tables,
        }],
    })
}

async fn inspect_postgres(conn: &ResolvedDbConnection) -> Result<SchemaTree, DbError> {
    let url = conn.sqlx_connection_url()?;
    let opts = PgConnectOptions::from_str(&url)
        .map_err(|err| DbError::InvalidConfig(format!("invalid PostgreSQL URL: {err}")))?;
    let mut db = PgConnection::connect_with(&opts)
        .await
        .map_err(|err| DbError::ConnectionFailed(err.to_string()))?;

    let table_rows = sqlx::query(
        "SELECT table_schema, table_name, table_type \
         FROM information_schema.tables \
         WHERE table_schema NOT IN ('pg_catalog', 'information_schema') \
         ORDER BY table_schema ASC, table_name ASC",
    )
    .fetch_all(&mut db)
    .await
    .map_err(|err| DbError::QueryFailed(err.to_string()))?;

    let pk_rows = sqlx::query(
        "SELECT kcu.table_schema, kcu.table_name, kcu.column_name \
         FROM information_schema.table_constraints tc \
         JOIN information_schema.key_column_usage kcu \
           ON tc.constraint_name = kcu.constraint_name \
          AND tc.table_schema = kcu.table_schema \
         WHERE tc.constraint_type = 'PRIMARY KEY'",
    )
    .fetch_all(&mut db)
    .await
    .map_err(|err| DbError::QueryFailed(err.to_string()))?;

    let mut pk_set: HashSet<(String, String, String)> = HashSet::new();
    for r in pk_rows {
        let s: String = r.try_get("table_schema").unwrap_or_default();
        let t: String = r.try_get("table_name").unwrap_or_default();
        let c: String = r.try_get("column_name").unwrap_or_default();
        pk_set.insert((s, t, c));
    }

    let col_rows = sqlx::query(
        "SELECT table_schema, table_name, column_name, data_type, is_nullable, column_default \
         FROM information_schema.columns \
         WHERE table_schema NOT IN ('pg_catalog', 'information_schema') \
         ORDER BY table_schema ASC, table_name ASC, ordinal_position ASC",
    )
    .fetch_all(&mut db)
    .await
    .map_err(|err| DbError::QueryFailed(err.to_string()))?;

    let mut cols_by_table: BTreeMap<(String, String), Vec<ColumnInfo>> = BTreeMap::new();
    for c in col_rows {
        let schema: String = c.try_get("table_schema").unwrap_or_default();
        let table: String = c.try_get("table_name").unwrap_or_default();
        let name: String = c.try_get("column_name").unwrap_or_default();
        let data_type: String = c.try_get("data_type").unwrap_or_default();
        let is_nullable: String = c.try_get("is_nullable").unwrap_or_default();
        let default_value: Option<String> = c.try_get("column_default").ok().flatten();
        let primary_key = pk_set.contains(&(schema.clone(), table.clone(), name.clone()));
        cols_by_table
            .entry((schema, table))
            .or_default()
            .push(ColumnInfo {
                name,
                data_type,
                nullable: is_nullable.eq_ignore_ascii_case("YES"),
                primary_key,
                default_value,
            });
    }

    let mut schemas_map: BTreeMap<String, Vec<TableInfo>> = BTreeMap::new();
    for t in table_rows {
        let schema: String = t.try_get("table_schema").unwrap_or_default();
        let name: String = t.try_get("table_name").unwrap_or_default();
        let raw_type: String = t.try_get("table_type").unwrap_or_default();
        let table_type = if raw_type.to_ascii_uppercase().contains("VIEW") {
            "view".to_owned()
        } else {
            "table".to_owned()
        };
        let columns = cols_by_table
            .remove(&(schema.clone(), name.clone()))
            .unwrap_or_default();
        schemas_map
            .entry(schema.clone())
            .or_default()
            .push(TableInfo {
                schema,
                name,
                table_type,
                columns,
            });
    }

    Ok(SchemaTree {
        provider: DbProvider::Postgres,
        schemas: schemas_map
            .into_iter()
            .map(|(name, tables)| SchemaInfo { name, tables })
            .collect(),
    })
}

async fn inspect_mysql(conn: &ResolvedDbConnection) -> Result<SchemaTree, DbError> {
    let url = conn.sqlx_connection_url()?;
    let opts = MySqlConnectOptions::from_str(&url)
        .map_err(|err| DbError::InvalidConfig(format!("invalid MySQL URL: {err}")))?;
    let mut db = MySqlConnection::connect_with(&opts)
        .await
        .map_err(|err| DbError::ConnectionFailed(err.to_string()))?;

    let table_rows = sqlx::query(
        "SELECT table_schema, table_name, table_type \
         FROM information_schema.tables \
         WHERE table_schema = DATABASE() \
         ORDER BY table_name ASC",
    )
    .fetch_all(&mut db)
    .await
    .map_err(|err| DbError::QueryFailed(err.to_string()))?;

    let col_rows = sqlx::query(
        "SELECT table_schema, table_name, column_name, data_type, is_nullable, column_key, column_default \
         FROM information_schema.columns \
         WHERE table_schema = DATABASE() \
         ORDER BY table_name ASC, ordinal_position ASC",
    )
    .fetch_all(&mut db)
    .await
    .map_err(|err| DbError::QueryFailed(err.to_string()))?;

    let mut cols_by_table: BTreeMap<(String, String), Vec<ColumnInfo>> = BTreeMap::new();
    for c in col_rows {
        let schema: String = c.try_get("table_schema").unwrap_or_default();
        let table: String = c.try_get("table_name").unwrap_or_default();
        let name: String = c.try_get("column_name").unwrap_or_default();
        let data_type: String = c.try_get("data_type").unwrap_or_default();
        let is_nullable: String = c.try_get("is_nullable").unwrap_or_default();
        let col_key: String = c.try_get("column_key").unwrap_or_default();
        let default_value: Option<String> = c.try_get("column_default").ok().flatten();
        cols_by_table
            .entry((schema, table))
            .or_default()
            .push(ColumnInfo {
                name,
                data_type,
                nullable: is_nullable.eq_ignore_ascii_case("YES"),
                primary_key: col_key.eq_ignore_ascii_case("PRI"),
                default_value,
            });
    }

    let mut schemas_map: BTreeMap<String, Vec<TableInfo>> = BTreeMap::new();
    for t in table_rows {
        let schema: String = t.try_get("table_schema").unwrap_or_default();
        let name: String = t.try_get("table_name").unwrap_or_default();
        let raw_type: String = t.try_get("table_type").unwrap_or_default();
        let table_type = if raw_type.to_ascii_uppercase().contains("VIEW") {
            "view".to_owned()
        } else {
            "table".to_owned()
        };
        let columns = cols_by_table
            .remove(&(schema.clone(), name.clone()))
            .unwrap_or_default();
        schemas_map
            .entry(schema.clone())
            .or_default()
            .push(TableInfo {
                schema,
                name,
                table_type,
                columns,
            });
    }

    Ok(SchemaTree {
        provider: DbProvider::Mysql,
        schemas: schemas_map
            .into_iter()
            .map(|(name, tables)| SchemaInfo { name, tables })
            .collect(),
    })
}

async fn inspect_sqlserver(conn: &ResolvedDbConnection) -> Result<SchemaTree, DbError> {
    let cfg = build_tiberius_config(conn)?;
    let tcp = tokio::net::TcpStream::connect(cfg.get_addr())
        .await
        .map_err(|err| DbError::ConnectionFailed(err.to_string()))?;
    tcp.set_nodelay(true)?;
    let mut client = tiberius::Client::connect(cfg, tcp.compat_write())
        .await
        .map_err(|err| DbError::ConnectionFailed(err.to_string()))?;

    let table_rows = client
        .simple_query(
            "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE \
             FROM INFORMATION_SCHEMA.TABLES \
             ORDER BY TABLE_SCHEMA, TABLE_NAME",
        )
        .await
        .map_err(|err| DbError::QueryFailed(err.to_string()))?
        .into_first_result()
        .await
        .map_err(|err| DbError::QueryFailed(err.to_string()))?;

    let pk_rows = client
        .simple_query(
            "SELECT kcu.TABLE_SCHEMA, kcu.TABLE_NAME, kcu.COLUMN_NAME \
             FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS tc \
             JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE kcu \
               ON tc.CONSTRAINT_NAME = kcu.CONSTRAINT_NAME \
              AND tc.TABLE_SCHEMA = kcu.TABLE_SCHEMA \
             WHERE tc.CONSTRAINT_TYPE = 'PRIMARY KEY'",
        )
        .await
        .map_err(|err| DbError::QueryFailed(err.to_string()))?
        .into_first_result()
        .await
        .map_err(|err| DbError::QueryFailed(err.to_string()))?;

    let mut pk_set: HashSet<(String, String, String)> = HashSet::new();
    for r in pk_rows {
        let s = r.get::<&str, _>(0).unwrap_or("").to_owned();
        let t = r.get::<&str, _>(1).unwrap_or("").to_owned();
        let c = r.get::<&str, _>(2).unwrap_or("").to_owned();
        pk_set.insert((s, t, c));
    }

    let col_rows = client
        .simple_query(
            "SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, DATA_TYPE, IS_NULLABLE, COLUMN_DEFAULT \
             FROM INFORMATION_SCHEMA.COLUMNS \
             ORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION",
        )
        .await
        .map_err(|err| DbError::QueryFailed(err.to_string()))?
        .into_first_result()
        .await
        .map_err(|err| DbError::QueryFailed(err.to_string()))?;

    let mut cols_by_table: BTreeMap<(String, String), Vec<ColumnInfo>> = BTreeMap::new();
    for c in col_rows {
        let schema = c.get::<&str, _>(0).unwrap_or("").to_owned();
        let table = c.get::<&str, _>(1).unwrap_or("").to_owned();
        let name = c.get::<&str, _>(2).unwrap_or("").to_owned();
        let data_type = c.get::<&str, _>(3).unwrap_or("").to_owned();
        let is_nullable = c.get::<&str, _>(4).unwrap_or("YES");
        let default_value = c.get::<&str, _>(5).map(str::to_owned);
        let primary_key = pk_set.contains(&(schema.clone(), table.clone(), name.clone()));
        cols_by_table
            .entry((schema, table))
            .or_default()
            .push(ColumnInfo {
                name,
                data_type,
                nullable: is_nullable.eq_ignore_ascii_case("YES"),
                primary_key,
                default_value,
            });
    }

    let mut schemas_map: BTreeMap<String, Vec<TableInfo>> = BTreeMap::new();
    for t in table_rows {
        let schema = t.get::<&str, _>(0).unwrap_or("").to_owned();
        let name = t.get::<&str, _>(1).unwrap_or("").to_owned();
        let raw_type = t.get::<&str, _>(2).unwrap_or("BASE TABLE");
        let table_type = if raw_type.to_ascii_uppercase().contains("VIEW") {
            "view".to_owned()
        } else {
            "table".to_owned()
        };
        let columns = cols_by_table
            .remove(&(schema.clone(), name.clone()))
            .unwrap_or_default();
        schemas_map
            .entry(schema.clone())
            .or_default()
            .push(TableInfo {
                schema,
                name,
                table_type,
                columns,
            });
    }

    Ok(SchemaTree {
        provider: DbProvider::SqlServer,
        schemas: schemas_map
            .into_iter()
            .map(|(name, tables)| SchemaInfo { name, tables })
            .collect(),
    })
}

pub(crate) fn build_tiberius_config(
    conn: &ResolvedDbConnection,
) -> Result<tiberius::Config, DbError> {
    let creds = conn.host_port_db_creds()?;
    let mut cfg = tiberius::Config::new();
    cfg.host(creds.host);
    cfg.port(creds.port);
    cfg.database(creds.database);
    if let Some(user) = creds.username {
        cfg.authentication(tiberius::AuthMethod::sql_server(
            user,
            creds.password.unwrap_or_default(),
        ));
    }
    if conn.trust_server_certificate {
        cfg.trust_cert();
    }
    Ok(cfg)
}

#[cfg(feature = "oracle-odpi")]
async fn inspect_oracle(conn: &ResolvedDbConnection) -> Result<SchemaTree, DbError> {
    let creds = conn.host_port_db_creds()?;
    let connect_str = conn
        .url
        .clone()
        .unwrap_or_else(|| format!("//{}:{}/{}", creds.host, creds.port, creds.database));
    let user = creds.username.unwrap_or_default();
    let pass = creds.password.unwrap_or_default();

    tokio::task::spawn_blocking(move || {
        let db = oracle::Connection::connect(&user, &pass, &connect_str)
            .map_err(|err| DbError::ConnectionFailed(err.to_string()))?;

        let mut cols_by_table: BTreeMap<String, Vec<ColumnInfo>> = BTreeMap::new();
        let col_rows = db
            .query(
                "SELECT table_name, column_name, data_type, nullable, data_default \
                 FROM user_tab_columns ORDER BY table_name, column_id",
                &[],
            )
            .map_err(|err| DbError::QueryFailed(err.to_string()))?;
        for row_res in col_rows {
            let row = row_res.map_err(|err| DbError::QueryFailed(err.to_string()))?;
            let table: String = row.get(0).unwrap_or_default();
            let name: String = row.get(1).unwrap_or_default();
            let data_type: String = row.get(2).unwrap_or_default();
            let nullable: String = row.get(3).unwrap_or_else(|_| "Y".to_owned());
            let default_value: Option<String> = row.get(4).ok();
            cols_by_table.entry(table).or_default().push(ColumnInfo {
                name,
                data_type,
                nullable: nullable.eq_ignore_ascii_case("Y"),
                primary_key: false,
                default_value,
            });
        }

        let mut tables = Vec::new();
        let tbl_rows = db
            .query(
                "SELECT table_name, 'table' AS ttype FROM user_tables \
                 UNION ALL \
                 SELECT view_name, 'view' AS ttype FROM user_views \
                 ORDER BY 1",
                &[],
            )
            .map_err(|err| DbError::QueryFailed(err.to_string()))?;
        for row_res in tbl_rows {
            let row = row_res.map_err(|err| DbError::QueryFailed(err.to_string()))?;
            let name: String = row.get(0).unwrap_or_default();
            let table_type: String = row.get(1).unwrap_or_else(|_| "table".to_owned());
            let columns = cols_by_table.remove(&name).unwrap_or_default();
            tables.push(TableInfo {
                schema: "USER".to_owned(),
                name,
                table_type,
                columns,
            });
        }

        Ok(SchemaTree {
            provider: DbProvider::Oracle,
            schemas: vec![SchemaInfo {
                name: "USER".to_owned(),
                tables,
            }],
        })
    })
    .await
    .map_err(|err| DbError::QueryFailed(format!("oracle schema task failed: {err}")))?
}

#[cfg(not(feature = "oracle-odpi"))]
async fn inspect_oracle(conn: &ResolvedDbConnection) -> Result<SchemaTree, DbError> {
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
