use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use neosco_launcher::api::build_app;
use neosco_launcher::domain::{Channel, Database, DatabaseMode, DesiredState, EnvironmentDocument};
use neosco_launcher::store::Store;
use neosco_launcher::supervisor::Supervisor;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apps_are_environment_scoped_and_database_queries_work() {
    let directory = tempfile::tempdir().unwrap();
    let sqlite_path = directory.path().join("analytics.sqlite");
    let connection = rusqlite::Connection::open(&sqlite_path).unwrap();
    connection
        .execute_batch("CREATE TABLE sample(value TEXT); INSERT INTO sample VALUES ('ok');")
        .unwrap();
    drop(connection);

    let store = Arc::new(Store::open(&directory.path().join("launcher.db")).unwrap());
    store
        .insert_environment(
            &EnvironmentDocument {
                schema_version: "1".into(),
                slug: "site".into(),
                display_name: Some("Site".into()),
                client: "site".into(),
                channel: Channel::Stable,
                require_tags: vec![],
                database: Database {
                    mode: DatabaseMode::External,
                    url: "jdbc:sqlite:./data/site.sqlite".into(),
                    username: "".into(),
                    password_ref: "site-db".into(),
                },
                components: BTreeMap::new(),
            },
            DesiredState::Stopped,
        )
        .unwrap();
    let supervisor = Arc::new(
        Supervisor::new(
            store,
            directory.path().join("artifacts"),
            directory.path().join("logs"),
            "key".into(),
            "http".into(),
        )
        .unwrap(),
    );
    let supervisor_for_test = supervisor.clone();
    let app = build_app(supervisor);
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
    let base = format!("http://{address}/neosco-launcher/api/v1/environments/site");
    let api_root = format!("http://{address}/neosco-launcher/api/v1");

    let initial: serde_json::Value = reqwest::get(format!("{base}/apps"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(initial["apps"][0]["kind"], "database");
    assert_eq!(initial["apps"][0]["name"], "main");

    let client = reqwest::Client::new();
    let response = client
        .post(format!("{base}/apps"))
        .json(&json!({
            "name": "analytics",
            "kind": "database",
            "provider": "sqlite",
            "settings": {
                "provider": "sqlite",
                "url": format!("jdbc:sqlite:{}", sqlite_path.display()),
                "username": "",
                "passwordRef": "analytics-db",
                "readOnly": true,
                "backup": { "enabled": false, "intervalHours": 24, "retention": 7, "beforeDeploy": false, "encrypt": false }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201, "{}", response.text().await.unwrap());

    let response = client
        .post(format!("{base}/apps/analytics/query"))
        .json(&json!({ "sql": "SELECT value FROM sample", "readOnly": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
    let output: serde_json::Value = response.json().await.unwrap();
    assert!(output["output"].as_str().unwrap().contains("ok"));

    let response = client
        .post(format!("{base}/apps/analytics/backup"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201, "{}", response.text().await.unwrap());
    let backup: serde_json::Value = response.json().await.unwrap();
    assert!(backup["name"].as_str().unwrap().ends_with(".sqlite.gz"));
    let backups: serde_json::Value = client
        .get(format!("{base}/apps/analytics/backups"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(backups["backups"].as_array().unwrap().len(), 1);

    let analytics: serde_json::Value = client
        .get(format!("{base}/apps/analytics"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut settings = analytics["settings"].clone();
    settings["backup"]["encrypt"] = json!(true);
    let response = client
        .put(format!("{base}/apps/analytics"))
        .json(&json!({ "kind": "database", "provider": "sqlite", "settings": settings }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
    let response = client
        .post(format!("{base}/apps/analytics/backup"))
        .json(&json!({ "password": "app-secret" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201, "{}", response.text().await.unwrap());
    let encrypted_backup: serde_json::Value = response.json().await.unwrap();
    let encrypted_name = encrypted_backup["name"].as_str().unwrap();
    assert!(encrypted_name.ends_with(".enc"), "{encrypted_name}");
    let response = client
        .post(format!("{base}/apps/analytics/restore"))
        .json(&json!({ "name": encrypted_name, "confirm": true, "password": "wrong" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 409, "{}", response.text().await.unwrap());
    let response = client
        .post(format!("{base}/apps/analytics/restore"))
        .json(&json!({ "name": encrypted_name, "confirm": true, "password": "app-secret" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());

    let response = client
        .put(format!("{api_root}/release/sources/team-store"))
        .json(&json!({
            "url": "https://artifacts.example",
            "repo": "site-repo",
            "token": "read-token"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
    let sources: serde_json::Value = client
        .get(format!("{api_root}/release/sources"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let source = sources["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|source| source["name"] == "team-store")
        .unwrap();
    assert_eq!(source["tokenSet"], true);
    assert_eq!(source["default"], false);
    assert!(source.get("token").is_none());

    let response = client
        .post(format!("{base}/apps"))
        .json(&json!({
            "name": "missing-source",
            "kind": "process",
            "settings": { "releaseSource": "does-not-exist", "channel": "stable" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400, "{}", response.text().await.unwrap());

    let response = client
        .post(format!("{base}/apps"))
        .json(&json!({
            "name": "api",
            "kind": "process",
            "settings": { "releaseSource": "team-store", "channel": "stable", "contextPath": "/site/api/", "deployment": "blue-green", "env": { "FEATURE": "on" } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201, "{}", response.text().await.unwrap());
    let api_app: serde_json::Value = response.json().await.unwrap();
    assert_eq!(api_app["settings"]["releaseSource"], "team-store");
    let (selected, selected_name) = supervisor_for_test
        .release_client_for("site", "api")
        .unwrap();
    assert_eq!(selected_name, "team-store");
    assert_eq!(selected.base_url, "https://artifacts.example");
    assert_eq!(selected.repo, "site-repo");
    assert!(supervisor_for_test
        .release_client_for("site", "analytics")
        .is_err());

    let apps: serde_json::Value = client
        .get(format!("{base}/apps"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(apps["apps"].as_array().unwrap().len(), 3);

    let response = client
        .put(format!("{base}/apps/api"))
        .json(&json!({
            "kind": "static",
            "settings": { "releaseSource": "team-store", "channel": "preview", "contextPath": "/site/api/", "deployment": "atomic", "spa": true }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());

    let environment: serde_json::Value = client
        .get(format!(
            "http://{address}/neosco-launcher/api/v1/environments/site"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let component = environment["document"]["components"]["api"].clone();
    assert_eq!(component["enabled"], true);
    assert_eq!(component["channel"], "preview");

    let response = client
        .delete(format!("{api_root}/release/sources/team-store"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 409, "{}", response.text().await.unwrap());

    let response = client
        .delete(format!("{base}/apps/api"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);

    let response = client
        .delete(format!("{api_root}/release/sources/team-store"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);

    server.abort();
}
