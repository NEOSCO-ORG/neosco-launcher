#![cfg(windows)]
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::json;
use sma_launcher::api::build_app;
use sma_launcher::domain::{
    Channel, ComponentConfig, Database, DatabaseMode, DesiredState, EnvironmentDocument,
};
use sma_launcher::store::Store;
use sma_launcher::supervisor::Supervisor;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn windows_process_starts_proxies_adopts_and_stops() {
    let directory = tempfile::tempdir().unwrap();
    let artifacts = directory.path().join("artifacts");
    let logs = directory.path().join("logs");
    let current = artifacts.join("win/backend/current");
    std::fs::create_dir_all(&current).unwrap();
    std::fs::write(
        current.join("manifest.json"),
        serde_json::to_string_pretty(&json!({
            "manifestVersion": "1",
            "release": {
                "version": "1.0.0",
                "commit": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0",
                "createdAt": "2026-11-30T09:00:00Z"
            },
            "artifact": {
                "id": "win-backend",
                "component": "backend",
                "tags": ["component:backend", "channel:stable"],
                "platform": { "os": "windows", "arch": "amd64" },
                "payload": {
                    "filename": "win.tar.gz",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "size": 1
                },
                "runtime": {
                    "type": "process",
                    "executable": "C:\\\\Windows\\\\System32\\\\cmd.exe",
                    "arguments": ["/C", "python", "-m", "http.server", "${PORT}", "--bind", "127.0.0.1"],
                    "healthPath": "/",
                    "stopTimeoutSeconds": 10
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let store = Arc::new(Store::open(&directory.path().join("launcher.db")).unwrap());
    let mut components = BTreeMap::new();
    components.insert(
        "backend".to_string(),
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
                slug: "win".into(),
                display_name: None,
                client: "cnu".into(),
                channel: Channel::Stable,
                require_tags: vec![],
                database: Database {
                    mode: DatabaseMode::External,
                    url: "jdbc:postgresql://db:5432/win".into(),
                    username: "win".into(),
                    password_ref: "win-db".into(),
                },
                components,
            },
            DesiredState::Stopped,
        )
        .unwrap();

    let supervisor = Arc::new(
        Supervisor::new(
            store.clone(),
            artifacts.clone(),
            logs.clone(),
            "win-key".into(),
            "http".into(),
        )
        .unwrap(),
    );
    supervisor.start_environment("win").await.unwrap();
    let pid = supervisor
        .store
        .get_component("win", "backend")
        .unwrap()
        .unwrap()
        .pid
        .unwrap();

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
    let response = reqwest::get(format!("http://{address}/win/sma-backend/"))
        .await
        .unwrap();
    assert_eq!(response.status(), 200);

    let second =
        Arc::new(Supervisor::new(store, artifacts, logs, "win-key".into(), "http".into()).unwrap());
    second.reconcile().await.unwrap();
    assert_eq!(
        second
            .store
            .get_component("win", "backend")
            .unwrap()
            .unwrap()
            .pid,
        Some(pid),
        "Windows process was adopted, not duplicated"
    );

    second.stop_environment("win").await.unwrap();
    let output = std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        !text.contains(&pid.to_string()),
        "process still running: {text}"
    );
    server.abort();
}
