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

fn write_manager(root: &std::path::Path, slug: &str, text: &str) {
    let current = root.join(format!("{slug}/manager/current"));
    std::fs::create_dir_all(current.join("dist")).unwrap();
    std::fs::write(
        current.join("dist/index.html"),
        format!(
            "<!doctype html><html><head><title>{text}</title></head><body>{text}</body></html>"
        ),
    )
    .unwrap();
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
                "id": format!("{slug}-manager"),
                "component": "manager",
                "tags": ["component:manager", "channel:stable"],
                "platform": { "os": "any", "arch": "any" },
                "payload": {
                    "filename": "manager.tar.gz",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "size": 1
                },
                "runtime": { "type": "static", "root": "dist", "spa": true }
            }
        }))
        .unwrap(),
    )
    .unwrap();
}

fn document(slug: &str) -> EnvironmentDocument {
    let mut components = BTreeMap::new();
    components.insert(
        "manager".to_string(),
        ComponentConfig {
            enabled: true,
            version: None,
            channel: None,
            config: BTreeMap::new(),
        },
    );
    EnvironmentDocument {
        schema_version: "1".into(),
        slug: slug.into(),
        display_name: None,
        client: "cnu".into(),
        channel: Channel::Stable,
        require_tags: vec![],
        database: Database {
            mode: DatabaseMode::External,
            url: format!("jdbc:postgresql://db:5432/{slug}"),
            username: slug.into(),
            password_ref: format!("{slug}-db"),
        },
        components,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn environments_are_isolated_on_one_listener() {
    let directory = tempfile::tempdir().unwrap();
    let artifacts = directory.path().join("artifacts");
    let logs = directory.path().join("logs");
    write_manager(&artifacts, "alpha", "alpha manager");
    write_manager(&artifacts, "beta", "beta manager");

    let store = Arc::new(Store::open(&directory.path().join("launcher.db")).unwrap());
    store
        .insert_environment(&document("alpha"), DesiredState::Stopped)
        .unwrap();
    store
        .insert_environment(&document("beta"), DesiredState::Stopped)
        .unwrap();

    let supervisor = Arc::new(
        Supervisor::new(store.clone(), artifacts, logs, "key".into(), "http".into()).unwrap(),
    );
    supervisor.start_environment("alpha").await.unwrap();
    supervisor.start_environment("beta").await.unwrap();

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

    let client = reqwest::Client::new();
    let base = format!("http://{address}");
    let alpha = client
        .get(format!("{base}/alpha/manager/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let beta = client
        .get(format!("{base}/beta/manager/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(alpha.contains("alpha manager"));
    assert!(beta.contains("beta manager"));
    assert!(alpha.contains("/alpha/manager/"));
    assert!(beta.contains("/beta/manager/"));

    let alpha_config: serde_json::Value = client
        .get(format!("{base}/alpha/manager/runtime-config.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let beta_config: serde_json::Value = client
        .get(format!("{base}/beta/manager/runtime-config.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alpha_config["apiBase"], "/alpha/sma-backend/api/v1");
    assert_eq!(beta_config["apiBase"], "/beta/sma-backend/api/v1");

    supervisor.stop_environment("alpha").await.unwrap();
    assert_eq!(
        client
            .get(format!("{base}/alpha/manager/"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_eq!(
        client
            .get(format!("{base}/beta/manager/"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // A fresh supervisor must honor persisted desired state: alpha stopped,
    // beta running.
    let restarted = Arc::new(
        Supervisor::new(
            store.clone(),
            directory.path().join("artifacts"),
            directory.path().join("logs"),
            "key".into(),
            "http".into(),
        )
        .unwrap(),
    );
    restarted.reconcile().await.unwrap();
    assert_eq!(
        restarted
            .store
            .get_environment("alpha")
            .unwrap()
            .unwrap()
            .desired_state,
        DesiredState::Stopped
    );
    assert_eq!(
        restarted
            .store
            .get_environment("beta")
            .unwrap()
            .unwrap()
            .desired_state,
        DesiredState::Running
    );
    assert_eq!(
        client
            .get(format!("{base}/beta/manager/"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    server.abort();
}
