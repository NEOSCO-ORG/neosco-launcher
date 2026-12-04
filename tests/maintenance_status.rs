use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use chrono::{Duration, SecondsFormat, Utc};
use neosco_launcher::api::build_app_full;
use neosco_launcher::domain::{
    parse_network, Channel, ComponentConfig, Database, DatabaseMode, DesiredState,
    EnvironmentDocument,
};
use neosco_launcher::store::Store;
use neosco_launcher::supervisor::Supervisor;
use serde_json::json;

fn stamp(offset: Duration) -> String {
    (Utc::now() + offset).to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn window(id: &str, start: Duration, end: Duration, allowed: &[&str]) -> serde_json::Value {
    json!({
        "id": id,
        "startsAt": stamp(start),
        "endsAt": stamp(end),
        "message": "Planned maintenance",
        "allowedIps": allowed
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maintenance_blocks_non_whitelisted_ips_and_public_status_is_minimal() {
    let directory = tempfile::tempdir().unwrap();
    let artifacts = directory.path().join("artifacts");
    let logs = directory.path().join("logs");
    let console = artifacts.join("maint/console/current");
    std::fs::create_dir_all(console.join("dist")).unwrap();
    std::fs::write(
        console.join("manifest.json"),
        serde_json::to_string_pretty(&json!({
            "manifestVersion": "1",
            "release": {
                "version": "3.5.0",
                "commit": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0",
                "createdAt": "2026-11-30T09:00:00Z"
            },
            "artifact": {
                "id": "maint-console",
                "component": "console",
                "tags": ["component:console", "channel:stable"],
                "platform": { "os": "any", "arch": "any" },
                "payload": {
                    "filename": "maint.tar.gz",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "size": 1
                },
                "runtime": { "type": "static", "root": "dist", "spa": true }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(console.join("dist/index.html"), "maintenance target").unwrap();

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
                slug: "maint".into(),
                display_name: Some("Maintenance test".into()),
                client: "site".into(),
                channel: Channel::Stable,
                require_tags: vec![],
                database: Database {
                    mode: DatabaseMode::External,
                    url: "jdbc:postgresql://secret-host:5432/secret-db".into(),
                    username: "secret-user".into(),
                    password_ref: "secret-ref".into(),
                },
                components,
            },
            DesiredState::Stopped,
        )
        .unwrap();

    let supervisor =
        Arc::new(Supervisor::new(store, artifacts, logs, "key".into(), "http".into()).unwrap());
    supervisor.start_environment("maint").await.unwrap();

    let trusted = vec![parse_network("127.0.0.1/32").unwrap()];
    let app = build_app_full(supervisor.clone(), Some("admin".into()), trusted);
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
            "{base}/neosco-launcher/api/v1/environments/maint/maintenance"
        ))
        .bearer_auth("admin")
        .json(&json!({
            "windows": [window("m1", Duration::hours(-1), Duration::hours(1), &["203.0.113.1"])]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());

    let response = client
        .get(format!("{base}/maint/console/"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(
        response
            .headers()
            .get("x-neosco-maintenance")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    assert!(response.headers().contains_key("retry-after"));
    let body = response.text().await.unwrap();
    assert!(body.contains("Maintenance in progress"));
    assert!(body.contains("/neosco-launcher/status"));

    let response = client
        .get(format!("{base}/maint/app/api/v1/health"))
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["code"], "maintenance");
    assert_eq!(body["statusUrl"], "/neosco-launcher/status");

    let status: serde_json::Value = client
        .get(format!("{base}/neosco-launcher/api/v1/public/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["clients"][0]["client"], "site");
    assert_eq!(status["clients"][0]["environment"], "maint");
    assert_eq!(status["clients"][0]["status"], "maintenance");
    assert_eq!(status["clients"][0]["components"][0]["version"], "3.5.0");
    assert_eq!(status["clients"][0]["components"][0]["health"], "SERVING");
    assert_eq!(status["clients"][0]["maintenance"][0]["active"], true);
    let public = status.to_string();
    for forbidden in [
        "secret-host",
        "secret-db",
        "secret-user",
        "secret-ref",
        "jdbc:",
        "port",
    ] {
        assert!(
            !public.contains(forbidden),
            "public status leaked {forbidden}: {public}"
        );
    }

    let response = client
        .get(format!("{base}/neosco-launcher/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let html = response.text().await.unwrap();
    assert!(html.contains("Neosco service status"));
    assert!(html.contains("3.5.0"));
    assert!(html.contains("maintenance"));

    let response = client
        .get(format!("{base}/neosco-launcher/api/v1/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401);

    // Allow the real socket IP, still using a URL that carries a trusted proxy
    // header chain.
    let response = client
        .put(format!(
            "{base}/neosco-launcher/api/v1/environments/maint/maintenance"
        ))
        .bearer_auth("admin")
        .json(&json!({
            "windows": [window("m1", Duration::hours(-1), Duration::hours(1), &["127.0.0.1"])]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        client
            .get(format!("{base}/maint/console/"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // A trusted edge may report the real client through X-Forwarded-For.
    let response = client
        .put(format!(
            "{base}/neosco-launcher/api/v1/environments/maint/maintenance"
        ))
        .bearer_auth("admin")
        .json(&json!({
            "windows": [
                window("m1", Duration::hours(-1), Duration::hours(1), &["203.0.113.9"]),
                window("future", Duration::hours(2), Duration::hours(3), &[])
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);

    assert_eq!(
        client
            .get(format!("{base}/maint/console/"))
            .header("x-forwarded-for", "198.51.100.7")
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_eq!(
        client
            .get(format!("{base}/maint/console/"))
            .header("x-forwarded-for", "203.0.113.9")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let status: serde_json::Value = client
        .get(format!("{base}/neosco-launcher/api/v1/public/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        status["clients"][0]["maintenance"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    supervisor.stop_environment("maint").await.unwrap();
    server.abort();
}
