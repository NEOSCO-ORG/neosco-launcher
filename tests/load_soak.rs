#![cfg(unix)]
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use sma_launcher::api::build_app;
use sma_launcher::domain::{
    Channel, ComponentConfig, Database, DatabaseMode, DesiredState, EnvironmentDocument,
};
use sma_launcher::store::Store;
use sma_launcher::supervisor::Supervisor;

fn artifact(root: &std::path::Path, component: &str, runtime: serde_json::Value) {
    let current = root.join(format!("load/{component}/current"));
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
                "id": format!("load-{component}"),
                "component": component,
                "tags": [format!("component:{component}"), "channel:stable"],
                "platform": { "os": "any", "arch": "any" },
                "payload": {
                    "filename": "load.tar.gz",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "size": 1
                },
                "runtime": runtime
            }
        }))
        .unwrap(),
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_sustains_parallel_load_and_a_soak_window() {
    let directory = tempfile::tempdir().unwrap();
    let artifacts = directory.path().join("artifacts");
    let logs = directory.path().join("logs");

    artifact(
        &artifacts,
        "manager",
        json!({ "type": "static", "root": "dist", "spa": true }),
    );
    std::fs::create_dir_all(artifacts.join("load/manager/current/dist")).unwrap();
    std::fs::write(
        artifacts.join("load/manager/current/dist/index.html"),
        "<!doctype html><html><head><title>load</title></head><body>load</body></html>",
    )
    .unwrap();

    artifact(
        &artifacts,
        "backend",
        json!({
            "type": "process",
            "executable": "bin/server.py",
            "healthPath": "/",
            "stopTimeoutSeconds": 5
        }),
    );
    let script = artifacts.join("load/backend/current/bin/server.py");
    std::fs::create_dir_all(script.parent().unwrap()).unwrap();
    std::fs::write(
        &script,
        r#"#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

ThreadingHTTPServer(("127.0.0.1", int(os.environ["SMA_PORT"])), Handler).serve_forever()
"#,
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&script).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&script, permissions).unwrap();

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
                slug: "load".into(),
                display_name: None,
                client: "cnu".into(),
                channel: Channel::Stable,
                require_tags: vec![],
                database: Database {
                    mode: DatabaseMode::External,
                    url: "jdbc:postgresql://db:5432/load".into(),
                    username: "load".into(),
                    password_ref: "load-db".into(),
                },
                components,
            },
            DesiredState::Stopped,
        )
        .unwrap();

    let supervisor = Arc::new(
        Supervisor::new(store, artifacts, logs, "load-key".into(), "http".into()).unwrap(),
    );
    supervisor.start_environment("load").await.unwrap();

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

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let urls = [
        format!("http://{address}/load/sma-backend/"),
        format!("http://{address}/load/manager/"),
    ];

    // Warm the proxy and the Python backend.
    for url in &urls {
        assert_eq!(client.get(url).send().await.unwrap().status(), 200);
    }

    let started = Instant::now();
    let mut tasks = Vec::new();
    for worker in 0..8 {
        let client = client.clone();
        let url = urls[worker % urls.len()].clone();
        tasks.push(tokio::spawn(async move {
            let mut failures = 0;
            let mut latencies = Vec::with_capacity(120);
            for _ in 0..120 {
                let request_started = Instant::now();
                match client.get(&url).send().await {
                    Ok(response) if response.status() == 200 => {
                        latencies.push(request_started.elapsed());
                    }
                    _ => failures += 1,
                }
            }
            (failures, latencies)
        }));
    }

    let mut failures = 0;
    let mut latencies = Vec::new();
    for task in tasks {
        let (task_failures, task_latencies) = task.await.unwrap();
        failures += task_failures;
        latencies.extend(task_latencies);
    }
    let elapsed = started.elapsed();
    latencies.sort();
    let p99 = latencies[(latencies.len() * 99 / 100).min(latencies.len() - 1)];
    assert_eq!(failures, 0, "parallel load produced failures");
    assert_eq!(latencies.len(), 960);
    assert!(p99 < Duration::from_secs(2), "p99 latency {p99:?}");
    assert!(elapsed < Duration::from_secs(30), "load took {elapsed:?}");

    // Five seconds of continuous mixed traffic.
    let soak_started = Instant::now();
    let mut soak_tasks = Vec::new();
    for worker in 0..8 {
        let client = client.clone();
        let url = urls[worker % urls.len()].clone();
        soak_tasks.push(tokio::spawn(async move {
            let mut requests = 0u64;
            let mut failures = 0u64;
            while soak_started.elapsed() < Duration::from_secs(5) {
                match client.get(&url).send().await {
                    Ok(response) if response.status() == 200 => requests += 1,
                    _ => failures += 1,
                }
            }
            (requests, failures)
        }));
    }

    let mut soak_requests = 0;
    let mut soak_failures = 0;
    for task in soak_tasks {
        let (requests, failures) = task.await.unwrap();
        soak_requests += requests;
        soak_failures += failures;
    }
    assert_eq!(soak_failures, 0, "soak produced failures");
    assert!(
        soak_requests > 100,
        "soak throughput too low: {soak_requests}"
    );

    let status = supervisor.status("load").unwrap();
    assert_eq!(status.desired_state, DesiredState::Running);
    assert!(status.components.iter().all(|component| matches!(
        component.state,
        sma_launcher::domain::ComponentState::Running
            | sma_launcher::domain::ComponentState::Serving
    )));
    assert_eq!(
        client
            .get(format!("http://{address}/neosco-launcher/api/v1/status"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    println!(
        "load: {} requests in {:?}, p99 {:?}; soak: {} requests in 5s",
        latencies.len(),
        elapsed,
        p99,
        soak_requests
    );

    supervisor.stop_environment("load").await.unwrap();
    server.abort();
}
