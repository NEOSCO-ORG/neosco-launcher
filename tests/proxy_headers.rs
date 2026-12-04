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
async fn proxy_strips_spoofed_headers_and_injects_trusted_ones() {
    let directory = tempfile::tempdir().unwrap();
    let artifacts = directory.path().join("artifacts");
    let logs = directory.path().join("logs");
    let current = artifacts.join("echo/backend/current");
    std::fs::create_dir_all(current.join("bin")).unwrap();

    let script = current.join("bin/echo.py");
    std::fs::write(
        &script,
        r#"#!/usr/bin/env python3
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
        }).encode()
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
                "id": "echo-backend",
                "component": "backend",
                "tags": ["component:backend", "channel:stable"],
                "platform": { "os": "any", "arch": "any" },
                "payload": {
                    "filename": "echo.tar.gz",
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
                slug: "echo".into(),
                display_name: None,
                client: "cnu".into(),
                channel: Channel::Stable,
                require_tags: vec![],
                database: Database {
                    mode: DatabaseMode::External,
                    url: "jdbc:postgresql://db:5432/echo".into(),
                    username: "echo".into(),
                    password_ref: "echo-db".into(),
                },
                components,
            },
            DesiredState::Stopped,
        )
        .unwrap();

    let supervisor = Arc::new(
        Supervisor::new(store, artifacts, logs, "trusted-key".into(), "https".into()).unwrap(),
    );
    supervisor.start_environment("echo").await.unwrap();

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

    let response = reqwest::Client::new()
        .get(format!("http://{address}/echo/sma-backend/probe?x=1"))
        .header("X-Forwarded-For", "1.2.3.4")
        .header("X-Forwarded-Prefix", "/spoofed")
        .header("X-SMA-Client-IP", "5.6.7.8")
        .header("X-SMA-Proxy-Key", "spoofed")
        .header("X-Real-IP", "9.9.9.9")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = response.json().await.unwrap();
    let headers = body["headers"].as_object().unwrap();

    assert_eq!(body["path"], "/probe?x=1");
    assert_eq!(headers["x-sma-client-ip"], "127.0.0.1");
    assert_eq!(headers["x-sma-proxy-key"], "trusted-key");
    assert_eq!(headers["x-forwarded-prefix"], "/echo/sma-backend");
    assert_eq!(headers["x-forwarded-proto"], "https");
    assert!(!headers.contains_key("x-forwarded-for"));
    assert!(!headers.contains_key("x-real-ip"));
    assert_ne!(headers["x-sma-client-ip"], "5.6.7.8");

    supervisor.stop_environment("echo").await.unwrap();
    server.abort();
}
