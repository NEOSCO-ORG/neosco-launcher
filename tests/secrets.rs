#![cfg(unix)]
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use serde_json::json;
use sma_launcher::api::build_app;
use sma_launcher::domain::{
    Channel, ComponentConfig, Database, DatabaseMode, DesiredState, EnvironmentDocument,
};
use sma_launcher::store::Store;
use sma_launcher::supervisor::Supervisor;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_is_encrypted_injected_and_never_returned() {
    let directory = tempfile::tempdir().unwrap();
    let artifacts = directory.path().join("artifacts");
    let logs = directory.path().join("logs");
    let current = artifacts.join("sec/backend/current");
    std::fs::create_dir_all(current.join("bin")).unwrap();

    let script = current.join("bin/echo.py");
    std::fs::write(
        &script,
        r#"#!/usr/bin/env python3
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"db_password": os.environ.get("SMA_DB_PASSWORD")}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

HTTPServer(("127.0.0.1", int(os.environ["SMA_PORT"])), Handler).serve_forever()
"#,
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&script).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&script, permissions).unwrap();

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
                "id": "sec-backend",
                "component": "backend",
                "tags": ["component:backend", "channel:stable"],
                "platform": { "os": "any", "arch": "any" },
                "payload": {
                    "filename": "sec.tar.gz",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "size": 1
                },
                "runtime": {
                    "type": "process",
                    "executable": "bin/echo.py",
                    "healthPath": "/",
                    "stopTimeoutSeconds": 5
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let database_path = directory.path().join("launcher.db");
    let store = Arc::new(Store::open(&database_path).unwrap());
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
                slug: "sec".into(),
                display_name: None,
                client: "cnu".into(),
                channel: Channel::Stable,
                require_tags: vec![],
                database: Database {
                    mode: DatabaseMode::External,
                    url: "jdbc:postgresql://db:5432/sec".into(),
                    username: "sec".into(),
                    password_ref: "sec-db".into(),
                },
                components,
            },
            DesiredState::Stopped,
        )
        .unwrap();

    let supervisor = Arc::new(
        Supervisor::new(store, artifacts, logs, "key".into(), "http".into())
            .unwrap()
            .with_secret_key([9u8; 32]),
    );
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
    let base = format!("http://{address}");
    let client = reqwest::Client::new();

    let response = client
        .put(format!(
            "{base}/neosco-launcher/api/v1/environments/sec/secrets/sec-db"
        ))
        .json(&json!({ "value": "s3cret-value" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);

    let list: serde_json::Value = client
        .get(format!(
            "{base}/neosco-launcher/api/v1/environments/sec/secrets"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["secrets"][0], "sec-db");
    assert!(!list.to_string().contains("s3cret-value"));

    let response = client
        .post(format!(
            "{base}/neosco-launcher/api/v1/environments/sec/start"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);

    let body: serde_json::Value = client
        .get(format!("{base}/sec/sma-backend/"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["db_password"], "s3cret-value");

    let raw = std::fs::read(&database_path).unwrap();
    assert!(
        !raw.windows(b"s3cret-value".len())
            .any(|window| window == b"s3cret-value"),
        "plaintext secret must not be stored in SQLite"
    );

    let response = client
        .delete(format!(
            "{base}/neosco-launcher/api/v1/environments/sec/secrets/sec-db"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);

    supervisor.stop_environment("sec").await.unwrap();
    server.abort();
}
