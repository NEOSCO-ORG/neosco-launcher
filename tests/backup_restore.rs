#![cfg(unix)]
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

fn process_alive(pid: u32) -> bool {
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

use neosco_launcher::api::build_app;
use neosco_launcher::domain::{
    Channel, ComponentConfig, Database, DatabaseMode, DesiredState, EnvironmentDocument,
};
use neosco_launcher::store::Store;
use neosco_launcher::supervisor::Supervisor;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn database_backup_and_restore_are_explicit_and_verified() {
    let directory = tempfile::tempdir().unwrap();
    let artifacts = directory.path().join("artifacts");
    let logs = directory.path().join("logs");
    let console = artifacts.join("backup/console/current");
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
                "id": "backup-console",
                "component": "console",
                "tags": ["component:console", "channel:stable"],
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
    std::fs::write(console.join("dist/index.html"), "backup console").unwrap();

    let app = artifacts.join("backup/app/current");
    std::fs::create_dir_all(app.join("bin")).unwrap();
    std::fs::write(
        app.join("manifest.json"),
        serde_json::to_string_pretty(&json!({
            "manifestVersion": "1",
            "release": {
                "version": "1.0.0",
                "commit": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0",
                "createdAt": "2026-11-30T09:00:00Z"
            },
            "artifact": {
                "id": "backup-app",
                "component": "app",
                "tags": ["component:app", "channel:stable"],
                "platform": { "os": "any", "arch": "any" },
                "payload": {
                    "filename": "backup-app.tar.gz",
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
    let script = app.join("bin/server.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\nexec python3 -m http.server \"${NEOSCO_PORT}\" --bind 127.0.0.1\n",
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
    for name in ["app", "console"] {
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
                client: "site".into(),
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
        .get_component("backup", "app")
        .unwrap()
        .unwrap();
    assert!(after.pid.is_some(), "app is running after backup");
    assert!(process_alive(after.pid.unwrap()));
    let name = backup["name"].as_str().unwrap().to_string();
    assert!(name.ends_with(".mv.db.gz"), "name: {name}");
    assert!(backup["size"].as_u64().unwrap() > 0);
    let backup_path = supervisor.backups_dir("backup").join(&name);
    assert!(backup_path
        .with_file_name(format!("{name}.sha256"))
        .is_file());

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

    let original_backup = std::fs::read(&backup_path).unwrap();
    let mut tampered = original_backup.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    std::fs::write(&backup_path, &tampered).unwrap();
    let response = client
        .post(format!("{base}/restore"))
        .json(&json!({ "name": name, "confirm": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 409, "{}", response.text().await.unwrap());
    assert_eq!(
        std::fs::read(&database_file).unwrap(),
        b"changed database content"
    );
    std::fs::write(&backup_path, &original_backup).unwrap();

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
            .get_component("backup", "app")
            .unwrap()
            .unwrap()
            .state,
        neosco_launcher::domain::ComponentState::Running
    );

    let response = client
        .post(format!("{base}/restore"))
        .json(&json!({ "name": "../escape", "confirm": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);

    supervisor.unlock_backup("backup", "backup-secret").unwrap();
    let mut policy = supervisor.backup_policy("backup").unwrap().policy;
    policy.encrypt = true;
    supervisor.set_backup_policy("backup", &policy).unwrap();
    let encrypted = supervisor.backup_environment("backup").await.unwrap();
    assert!(encrypted.name.ends_with(".enc"), "{}", encrypted.name);
    assert!(supervisor
        .backups_dir("backup")
        .join(format!("{}.sha256", encrypted.name))
        .is_file());
    std::fs::write(&database_file, b"changed again").unwrap();
    assert!(supervisor
        .restore_environment("backup", &encrypted.name, Some("wrong"))
        .await
        .is_err());
    assert_eq!(std::fs::read(&database_file).unwrap(), b"changed again");
    assert!(supervisor
        .restore_environment("backup", &encrypted.name, None)
        .await
        .is_err());
    supervisor
        .restore_environment("backup", &encrypted.name, Some("backup-secret"))
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(&database_file).unwrap(),
        b"original database content"
    );

    let response = client
        .post(format!("{base}/backup/unlock"))
        .json(&json!({ "password": "backup-secret" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let response = client.post(format!("{base}/backup")).send().await.unwrap();
    assert_eq!(response.status(), 201, "{}", response.text().await.unwrap());
    let http_backup: serde_json::Value = response.json().await.unwrap();
    let http_name = http_backup["name"].as_str().unwrap();
    assert!(http_name.ends_with(".enc"), "{http_name}");
    std::fs::write(&database_file, b"changed over http").unwrap();
    let response = client
        .post(format!("{base}/restore"))
        .json(&json!({ "name": http_name, "confirm": true, "password": "wrong" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 409, "{}", response.text().await.unwrap());
    assert_eq!(std::fs::read(&database_file).unwrap(), b"changed over http");
    let response = client
        .post(format!("{base}/restore"))
        .json(&json!({ "name": http_name, "confirm": true, "password": "backup-secret" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
    assert_eq!(
        std::fs::read(&database_file).unwrap(),
        b"original database content"
    );

    supervisor.stop_environment("backup").await.unwrap();
    server.abort();
}
