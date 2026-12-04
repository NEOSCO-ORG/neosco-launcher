use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use neosco_launcher::api::build_app;
use neosco_launcher::domain::{
    Channel, ComponentConfig, Database, DatabaseMode, DesiredState, EnvironmentDocument,
};
use neosco_launcher::store::Store;
use neosco_launcher::supervisor::Supervisor;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backup_policy_compresses_and_retains() {
    let directory = tempfile::tempdir().unwrap();
    let artifacts = directory.path().join("artifacts");
    let logs = directory.path().join("logs");
    let console = artifacts.join("policy/console/current");
    std::fs::create_dir_all(console.join("dist")).unwrap();
    std::fs::write(
        console.join("manifest.json"),
        serde_json::to_string_pretty(&json!({
            "manifestVersion": "1",
            "release": {
                "version": "1.0.0",
                "commit": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0",
                "createdAt": "2026-12-01T00:00:00Z"
            },
            "artifact": {
                "id": "policy-console",
                "component": "console",
                "tags": ["component:console", "channel:stable"],
                "platform": { "os": "any", "arch": "any" },
                "payload": {
                    "filename": "policy.tar.gz",
                    "sha256": "a".repeat(64),
                    "size": 1
                },
                "runtime": { "type": "static", "root": "dist", "spa": true }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(console.join("dist/index.html"), "policy").unwrap();

    let db_path = directory.path().join("data");
    std::fs::write(db_path.with_extension("mv.db"), b"database snapshot").unwrap();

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
                slug: "policy".into(),
                display_name: None,
                client: "site".into(),
                channel: Channel::Stable,
                require_tags: vec![],
                database: Database {
                    mode: DatabaseMode::External,
                    url: format!("jdbc:h2:file:{};MODE=PostgreSQL", db_path.display()),
                    username: "sa".into(),
                    password_ref: "policy-db".into(),
                },
                components,
            },
            DesiredState::Stopped,
        )
        .unwrap();

    let supervisor = Arc::new(
        Supervisor::new(store, artifacts.clone(), logs, "key".into(), "http".into()).unwrap(),
    );
    supervisor.start_environment("policy").await.unwrap();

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
    let base = format!("http://{address}/neosco-launcher/api/v1/environments/policy");
    let client = reqwest::Client::new();

    let response = client
        .put(format!("{base}/backup-policy"))
        .json(&json!({
            "enabled": true,
            "intervalHours": 1,
            "retention": 1,
            "beforeDeploy": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());

    let response = client.post(format!("{base}/backup")).send().await.unwrap();
    assert_eq!(response.status(), 201, "{}", response.text().await.unwrap());
    let name = std::fs::read_dir(artifacts.join(".backups/policy"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .file_name()
        .to_string_lossy()
        .into_owned();
    assert!(name.ends_with(".mv.db.gz"), "filename: {name}");

    let list: serde_json::Value = client
        .get(format!("{base}/backups"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let response = client.post(format!("{base}/backup")).send().await.unwrap();
    assert_eq!(response.status(), 201);
    let list: serde_json::Value = client
        .get(format!("{base}/backups"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        list.as_array().unwrap().len(),
        1,
        "retention must keep one file"
    );

    assert_eq!(
        supervisor
            .run_due_backups(chrono::Utc::now())
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        supervisor
            .run_due_backups(chrono::Utc::now() + chrono::Duration::hours(2))
            .await
            .unwrap(),
        1
    );

    supervisor.stop_environment("policy").await.unwrap();
    server.abort();
}
