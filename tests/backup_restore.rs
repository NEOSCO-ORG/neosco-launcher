#![cfg(unix)]
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

fn process_alive(pid: u32) -> bool {
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

use serde_json::json;
use sma_launcher::api::build_app;
use sma_launcher::domain::{
    Channel, ComponentConfig, Database, DatabaseMode, DesiredState, EnvironmentDocument,
};
use sma_launcher::store::Store;
use sma_launcher::supervisor::Supervisor;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn database_backup_and_restore_are_explicit_and_verified() {
    let directory = tempfile::tempdir().unwrap();
    let artifacts = directory.path().join("artifacts");
    let logs = directory.path().join("logs");
    let manager = artifacts.join("backup/manager/current");
    std::fs::create_dir_all(manager.join("dist")).unwrap();
    std::fs::write(
        manager.join("manifest.json"),
        serde_json::to_string_pretty(&json!({
            "manifestVersion": "1",
            "release": {
                "version": "1.0.0",
                "commit": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0",
                "createdAt": "2026-11-30T09:00:00Z"
            },
            "artifact": {
                "id": "backup-manager",
                "component": "manager",
                "tags": ["component:manager", "channel:stable"],
                "platform": { "os": "any", "arch": "any" },
                "payload": {
                    "filename": "backup.tar.gz",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "size": 1
                },
                "runtime": { "type": "static", "root": "dist", "spa": true }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(manager.join("dist/index.html"), "backup manager").unwrap();

    let backend = artifacts.join("backup/backend/current");
    std::fs::create_dir_all(backend.join("bin")).unwrap();
    std::fs::write(
        backend.join("manifest.json"),
        serde_json::to_string_pretty(&json!({
            "manifestVersion": "1",
            "release": {
                "version": "1.0.0",
                "commit": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0",
                "createdAt": "2026-11-30T09:00:00Z"
            },
            "artifact": {
                "id": "backup-backend",
                "component": "backend",
                "tags": ["component:backend", "channel:stable"],
                "platform": { "os": "any", "arch": "any" },
                "payload": {
                    "filename": "backup-backend.tar.gz",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "size": 1
                },
                "runtime": {
                    "type": "process",
                    "executable": "bin/server.sh",
                    "healthPath": "/",
                    "stopTimeoutSeconds": 5
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let script = backend.join("bin/server.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\nexec python3 -m http.server \"${SMA_PORT}\" --bind 127.0.0.1\n",
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&script).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&script, permissions).unwrap();

    let database_path = directory.path().join("data");
    std::fs::write(
        database_path.with_extension("mv.db"),
        b"original database content",
    )
    .unwrap();

    let store = Arc::new(Store::open(&directory.path().join("launcher.db")).unwrap());
    let mut components = BTreeMap::new();
    for name in ["backend", "manager"] {
        components.insert(
            name.to_string(),
            ComponentConfig {
                enabled: true,
                version: None,
                channel: None,
                config: BTreeMap::new(),
            },
        );
    }
    store
        .insert_environment(
            &EnvironmentDocument {
                schema_version: "1".into(),
                slug: "backup".into(),
                display_name: None,
                client: "cnu".into(),
                channel: Channel::Stable,
                require_tags: vec![],
                database: Database {
                    mode: DatabaseMode::External,
                    url: format!(
                        "jdbc:h2:file:{};MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE",
                        database_path.display()
                    ),
                    username: "sa".into(),
                    password_ref: "backup-db".into(),
                },
                components,
            },
            DesiredState::Stopped,
        )
        .unwrap();

    let supervisor =
        Arc::new(Supervisor::new(store, artifacts, logs, "key".into(), "http".into()).unwrap());
    supervisor.start_environment("backup").await.unwrap();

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
    let base = format!("http://{address}/neosco-launcher/api/v1/environments/backup");
    let client = reqwest::Client::new();

    let response = client.post(format!("{base}/backup")).send().await.unwrap();
    assert_eq!(response.status(), 201, "{}", response.text().await.unwrap());
    let backup: serde_json::Value = response.json().await.unwrap();
    let after = supervisor
        .store
        .get_component("backup", "backend")
        .unwrap()
        .unwrap();
    assert!(after.pid.is_some(), "backend is running after backup");
    assert!(process_alive(after.pid.unwrap()));
    let name = backup["name"].as_str().unwrap().to_string();
    assert!(name.ends_with(".mv.db.gz"), "name: {name}");
    assert!(backup["size"].as_u64().unwrap() > 0);

    let list: serde_json::Value = client
        .get(format!("{base}/backups"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list[0]["name"], name);

    let database_file = database_path.with_extension("mv.db");
    std::fs::write(&database_file, b"changed database content").unwrap();

    let response = client
        .post(format!("{base}/restore"))
        .json(&json!({ "name": name, "confirm": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    assert_eq!(
        std::fs::read(&database_file).unwrap(),
        b"changed database content"
    );

    let response = client
        .post(format!("{base}/restore"))
        .json(&json!({ "name": name, "confirm": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
    assert_eq!(
        std::fs::read(&database_file).unwrap(),
        b"original database content"
    );
    assert_eq!(
        supervisor
            .store
            .get_component("backup", "backend")
            .unwrap()
            .unwrap()
            .state,
        sma_launcher::domain::ComponentState::Running
    );

    let response = client
        .post(format!("{base}/restore"))
        .json(&json!({ "name": "../escape", "confirm": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);

    supervisor.stop_environment("backup").await.unwrap();
    server.abort();
}
