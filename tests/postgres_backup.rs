use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;

use neosco_launcher::api::build_app;
use neosco_launcher::domain::{
    Channel, ComponentConfig, Database, DatabaseMode, DesiredState, EnvironmentDocument,
};
use neosco_launcher::store::Store;
use neosco_launcher::supervisor::Supervisor;
use serde_json::json;

fn psql(sql: &str) -> String {
    let host = std::env::var("NEOSCO_TEST_PG_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port = std::env::var("NEOSCO_TEST_PG_PORT").unwrap_or_else(|_| "15432".into());
    let user = std::env::var("NEOSCO_TEST_PG_USER").unwrap_or_else(|_| "postgres".into());
    let database = std::env::var("NEOSCO_TEST_PG_DB").unwrap_or_else(|_| "site".into());
    let password = std::env::var("NEOSCO_TEST_PG_PASSWORD").unwrap_or_else(|_| "postgres".into());
    let output = Command::new("psql")
        .args([
            "-h", &host, "-p", &port, "-U", &user, "-d", &database, "-tAc", sql,
        ])
        .env("PGPASSWORD", password)
        .output()
        .expect("run psql");
    assert!(
        output.status.success(),
        "psql failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_backup_and_restore_round_trip() {
    if std::env::var("NEOSCO_TEST_PG").as_deref() != Ok("1") {
        eprintln!("skipping PostgreSQL backup test; set NEOSCO_TEST_PG=1 with a test server");
        return;
    }

    psql("DROP TABLE IF EXISTS sma_backup_test");
    psql("CREATE TABLE sma_backup_test(value text)");
    psql("INSERT INTO sma_backup_test VALUES ('original')");

    let directory = tempfile::tempdir().unwrap();
    let artifacts = directory.path().join("artifacts");
    let logs = directory.path().join("logs");
    let console = artifacts.join("pg/console/current");
    std::fs::create_dir_all(console.join("dist")).unwrap();
    std::fs::write(
        console.join("manifest.json"),
        serde_json::to_string_pretty(&json!({
            "manifestVersion": "1",
            "release": {
                "version": "1.0.0",
                "commit": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0",
                "createdAt": "2026-11-30T09:00:00Z"
            },
            "artifact": {
                "id": "pg-console",
                "component": "console",
                "tags": ["component:console", "channel:stable"],
                "platform": { "os": "any", "arch": "any" },
                "payload": {
                    "filename": "pg.tar.gz",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "size": 1
                },
                "runtime": { "type": "static", "root": "dist", "spa": true }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(console.join("dist/index.html"), "pg console").unwrap();

    let host = std::env::var("NEOSCO_TEST_PG_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port = std::env::var("NEOSCO_TEST_PG_PORT").unwrap_or_else(|_| "15432".into());
    let database = std::env::var("NEOSCO_TEST_PG_DB").unwrap_or_else(|_| "site".into());
    let user = std::env::var("NEOSCO_TEST_PG_USER").unwrap_or_else(|_| "postgres".into());
    let password = std::env::var("NEOSCO_TEST_PG_PASSWORD").unwrap_or_else(|_| "postgres".into());

    let store = Arc::new(Store::open(&directory.path().join("launcher.db")).unwrap());
    let mut components = BTreeMap::new();
    components.insert(
        "console".to_string(),
        ComponentConfig {
            enabled: true,
            version: None,
            channel: None,
            config: BTreeMap::new(),
        },
    );
    store
        .insert_environment(
            &EnvironmentDocument {
                schema_version: "1".into(),
                slug: "pg".into(),
                display_name: None,
                client: "site".into(),
                channel: Channel::Stable,
                require_tags: vec![],
                database: Database {
                    mode: DatabaseMode::External,
                    url: format!("jdbc:postgresql://{host}:{port}/{database}"),
                    username: user,
                    password_ref: "pg-db".into(),
                },
                components,
            },
            DesiredState::Stopped,
        )
        .unwrap();

    let supervisor = Arc::new(
        Supervisor::new(store, artifacts, logs, "key".into(), "http".into())
            .unwrap()
            .with_secret_key([4u8; 32]),
    );
    supervisor.start_environment("pg").await.unwrap();

    let app = build_app(supervisor.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let base = format!("http://{address}/neosco-launcher/api/v1/environments/pg");
    let client = reqwest::Client::new();

    let response = client
        .put(format!("{base}/secrets/pg-db"))
        .json(&json!({ "value": password }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);

    let response = client.post(format!("{base}/backup")).send().await.unwrap();
    assert_eq!(response.status(), 201, "{}", response.text().await.unwrap());
    let backup: serde_json::Value = response.json().await.unwrap();
    let name = backup["name"].as_str().unwrap();
    assert!(name.ends_with(".dump"), "name: {name}");

    psql("UPDATE sma_backup_test SET value = 'changed'");
    assert_eq!(psql("SELECT value FROM sma_backup_test"), "changed");

    let response = client
        .post(format!("{base}/restore"))
        .json(&json!({ "name": name, "confirm": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
    assert_eq!(psql("SELECT value FROM sma_backup_test"), "original");

    psql("DROP TABLE sma_backup_test");
    supervisor.stop_environment("pg").await.unwrap();
    server.abort();
}
