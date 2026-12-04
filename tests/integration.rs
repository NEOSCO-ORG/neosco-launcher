#![cfg(unix)]
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use neosco_launcher::api::build_app;
use neosco_launcher::domain::{
    Channel, ComponentConfig, Database, DatabaseMode, DesiredState, EnvironmentDocument,
};
use neosco_launcher::store::Store;
use neosco_launcher::supervisor::Supervisor;
use serde_json::json;
use tempfile::TempDir;

fn process_alive(pid: u32) -> bool {
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

struct Fixture {
    _directory: TempDir,
    artifacts: std::path::PathBuf,
    logs: std::path::PathBuf,
    store: Arc<Store>,
}

fn write_artifact(dir: &Path, manifest: serde_json::Value) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

fn payload() -> serde_json::Value {
    json!({
        "filename": "artifact.tar.gz",
        "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "size": 1
    })
}

fn base_manifest(
    component: &str,
    runtime: serde_json::Value,
    tags: Vec<&str>,
) -> serde_json::Value {
    json!({
        "manifestVersion": "1",
        "release": {
            "version": "3.4.0",
            "commit": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0",
            "createdAt": "2026-11-30T09:00:00Z",
            "pipeline": "test"
        },
        "artifact": {
            "id": format!("{component}-3.4.0"),
            "component": component,
            "tags": tags,
            "platform": { "os": "any", "arch": "any" },
            "payload": payload(),
            "runtime": runtime,
            "config": { "fields": [] }
        }
    })
}

fn fixture() -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let artifacts = directory.path().join("artifacts");
    let logs = directory.path().join("logs");

    let app_dir = artifacts.join("site-prod/app/current");
    write_artifact(
        &app_dir,
        base_manifest(
            "app",
            json!({
                "type": "process",
                "executable": "bin/app.sh",
                "arguments": [],
                "healthPath": "/",
                "stopTimeoutSeconds": 5
            }),
            vec!["component:app", "channel:stable"],
        ),
    );
    let script = app_dir.join("bin/app.sh");
    std::fs::create_dir_all(script.parent().unwrap()).unwrap();
    std::fs::write(
        &script,
        "#!/bin/sh\nexec python3 -m http.server \"${NEOSCO_PORT}\" --bind 127.0.0.1\n",
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&script).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&script, permissions).unwrap();

    let console_dir = artifacts.join("site-prod/console/current");
    write_artifact(
        &console_dir,
        base_manifest(
            "console",
            json!({ "type": "static", "root": "dist", "spa": true }),
            vec!["component:console", "channel:stable"],
        ),
    );
    let dist = console_dir.join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    std::fs::write(
        dist.join("index.html"),
        "<!doctype html><html><head><title>console index</title></head><body><div>console index</div></body></html>",
    )
    .unwrap();
    std::fs::create_dir_all(dist.join("assets")).unwrap();
    std::fs::write(dist.join("assets/app.js"), "console.log('app')").unwrap();

    let store = Arc::new(Store::open(&directory.path().join("launcher.db")).unwrap());
    let mut components = BTreeMap::new();
    components.insert(
        "app".to_string(),
        ComponentConfig {
            enabled: true,
            version: None,
            channel: None,
            config: BTreeMap::new(),
        },
    );
    components.insert(
        "console".to_string(),
        ComponentConfig {
            enabled: true,
            version: None,
            channel: None,
            config: BTreeMap::new(),
        },
    );
    let document = EnvironmentDocument {
        schema_version: "1".into(),
        slug: "site-prod".into(),
        display_name: Some("Site production".into()),
        client: "site".into(),
        channel: Channel::Stable,
        require_tags: vec![],
        database: Database {
            mode: DatabaseMode::External,
            url: "jdbc:postgresql://db:5432/site".into(),
            username: "site".into(),
            password_ref: "site-db".into(),
        },
        components,
    };
    store
        .insert_environment(&document, DesiredState::Stopped)
        .unwrap();

    Fixture {
        _directory: directory,
        artifacts,
        logs,
        store,
    }
}

async fn spawn_launcher(supervisor: Arc<Supervisor>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let app = build_app(supervisor);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (address, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn launcher_serves_proxy_static_api_and_restores_state() {
    let fixture = fixture();
    let supervisor = Arc::new(
        Supervisor::new(
            fixture.store.clone(),
            fixture.artifacts.clone(),
            fixture.logs.clone(),
            "test-key".into(),
            "http".into(),
        )
        .unwrap(),
    );

    supervisor.start_environment("site-prod").await.unwrap();
    let status = supervisor.status("site-prod").unwrap();
    assert_eq!(status.desired_state, DesiredState::Running);
    let app = status
        .components
        .iter()
        .find(|component| component.component == "app")
        .unwrap();
    assert_eq!(app.health.as_deref(), Some("UP"));
    let console = status
        .components
        .iter()
        .find(|component| component.component == "console")
        .unwrap();
    assert_eq!(
        console.state,
        neosco_launcher::domain::ComponentState::Serving
    );

    let (address, server) = spawn_launcher(supervisor.clone()).await;
    let client = reqwest::Client::new();
    let base = format!("http://{address}");

    let response = client
        .get(format!("{base}/site-prod/console/"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body = response.text().await.unwrap();
    assert!(body.contains("console index"));
    assert!(
        body.contains("<base href=\"/site-prod/console/\">"),
        "body: {body}"
    );
    assert!(body.contains("name=\"neosco-base\""));

    let response = client
        .get(format!("{base}/site-prod/console/deep/route"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.text().await.unwrap().contains("console index"));

    let response = client
        .get(format!("{base}/site-prod/console/missing.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);

    let response = client
        .get(format!("{base}/site-prod/console/assets/app.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("public, max-age=31536000, immutable")
    );

    let response = client
        .get(format!("{base}/site-prod/console/runtime-config.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let config: serde_json::Value = response.json().await.unwrap();

    let response = client
        .get(format!("{base}/site-prod/app/"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body = response.text().await.unwrap();
    assert!(body.contains("Directory listing"), "body: {body}");

    let response = client
        .get(format!("{base}/neosco-launcher/api/v1/environments"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let environments: serde_json::Value = response.json().await.unwrap();
    assert_eq!(environments[0]["slug"], "site-prod");

    let response = client
        .get(format!("{base}/neosco-launcher/"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.text().await.unwrap().contains("Neosco Launcher"));

    let response = client
        .post(format!(
            "{base}/neosco-launcher/api/v1/environments/site-prod/stop"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let stopped = supervisor.status("site-prod").unwrap();
    assert_eq!(stopped.desired_state, DesiredState::Stopped);
    assert!(stopped
        .components
        .iter()
        .all(|component| component.state == neosco_launcher::domain::ComponentState::Stopped));

    let response = client
        .get(format!("{base}/site-prod/console/"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);

    let response = client
        .post(format!(
            "{base}/neosco-launcher/api/v1/environments/site-prod/start"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let back: serde_json::Value = response.json().await.unwrap();
    let port = back["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|component| component["component"] == "app")
        .and_then(|component| component["port"].as_u64())
        .unwrap();
    assert!(port > 0, "app restarted with a port");
    assert_eq!(
        supervisor.status("site-prod").unwrap().desired_state,
        DesiredState::Running
    );

    // A new supervisor over the same state must adopt the live app instead of
    // spawning a duplicate.
    let current_pid = supervisor
        .store
        .get_component("site-prod", "app")
        .unwrap()
        .unwrap()
        .pid
        .unwrap();
    let second = Arc::new(
        Supervisor::new(
            fixture.store.clone(),
            fixture.artifacts.clone(),
            fixture.logs.clone(),
            "test-key".into(),
            "http".into(),
        )
        .unwrap(),
    );
    second.reconcile().await.unwrap();
    let adopted_pid = second
        .store
        .get_component("site-prod", "app")
        .unwrap()
        .unwrap()
        .pid
        .unwrap();
    assert_eq!(adopted_pid, current_pid, "app was adopted, not duplicated");

    // Kill the app without stopping the environment. The health pass must
    // detect it and start a new process.
    let status = std::process::Command::new("kill")
        .args(["-9", &current_pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    tokio::time::sleep(Duration::from_millis(300)).await;
    second.check_once().await.unwrap();
    let restarted_pid = second
        .store
        .get_component("site-prod", "app")
        .unwrap()
        .unwrap()
        .pid
        .unwrap();
    assert_ne!(restarted_pid, current_pid, "crashed app was restarted");
    assert!(process_alive(restarted_pid));
    assert_eq!(
        second
            .store
            .get_component("site-prod", "app")
            .unwrap()
            .unwrap()
            .health
            .as_deref(),
        Some("UP")
    );

    second.stop_environment("site-prod").await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !process_alive(restarted_pid),
        "app process must be gone after stop"
    );
    assert_eq!(
        second
            .store
            .get_environment("site-prod")
            .unwrap()
            .unwrap()
            .desired_state,
        DesiredState::Stopped
    );

    server.abort();
}
