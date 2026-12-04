use std::net::SocketAddr;
use std::sync::Arc;

use neosco_launcher::api::build_app_with_admin;
use neosco_launcher::store::Store;
use neosco_launcher::supervisor::Supervisor;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_config_accepts_url_repo_and_token_only() {
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&directory.path().join("launcher.db")).unwrap());
    let supervisor = Arc::new(
        Supervisor::new(
            store,
            directory.path().join("artifacts"),
            directory.path().join("logs"),
            "proxy".into(),
            "http".into(),
        )
        .unwrap(),
    );
    let app = build_app_with_admin(supervisor, Some("admin-secret".into()));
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
    let base = format!("http://{address}/neosco-launcher/api/v1");

    let response = client
        .put(format!("{base}/release/config"))
        .bearer_auth("admin-secret")
        .json(&json!({
            "url": "https://artifacts.example.invalid",
            "repo": "client-repo",
            "token": "read-token"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let status: serde_json::Value = response.json().await.unwrap();
    assert_eq!(status["configured"], true);
    assert_eq!(status["url"], "https://artifacts.example.invalid");
    assert_eq!(status["repo"], "client-repo");
    assert!(status.get("publicKey").is_none());

    let response = client
        .get(format!("{base}/release"))
        .bearer_auth("admin-secret")
        .send()
        .await
        .unwrap();
    let status: serde_json::Value = response.json().await.unwrap();
    assert_eq!(status["configured"], true);
    assert!(status.get("publicKey").is_none());

    let response = client
        .delete(format!("{base}/release/config"))
        .bearer_auth("admin-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);

    server.abort();
}
