use std::net::SocketAddr;
use std::sync::Arc;

use neosco_launcher::api::build_app_with_admin;
use neosco_launcher::store::{AuditEvent, Store};
use neosco_launcher::supervisor::Supervisor;
use serde_json::json;

#[test]
fn audit_history_survives_reopen_and_keeps_details() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("launcher.db");
    {
        let store = Store::open(&path).unwrap();
        let mut event = AuditEvent::new(
            "admin-session",
            "registry",
            "info",
            "release.configured",
            "artifact source updated",
        );
        event.details = Some(json!({"repo": "client-repo"}));
        event.method = Some("PUT".into());
        event.path = Some("/api/v1/release/config".into());
        event.status = Some(200);
        store.append_event(&event).unwrap();
        assert_eq!(store.event_count().unwrap(), 1);
        let events = store
            .list_event_history(10, None, Some("registry"), None)
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].actor, "admin-session");
        assert!(events[0]
            .details
            .as_deref()
            .unwrap()
            .contains("client-repo"));
    }

    let reopened = Store::open(&path).unwrap();
    assert_eq!(reopened.event_count().unwrap(), 1);
    let events = reopened.list_event_history(10, None, None, None).unwrap();
    assert_eq!(events[0].kind, "release.configured");
    assert_eq!(events[0].status, Some(200));
}

#[test]
fn runtime_state_records_clean_and_unclean_shutdowns() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::open(&directory.path().join("launcher.db")).unwrap();
    assert!(store.begin_runtime(1234).unwrap().is_none());
    let running = store.runtime_state().unwrap().unwrap();
    assert_eq!(running.pid, Some(1234));
    assert!(!running.clean_shutdown);

    store.finish_runtime().unwrap();
    let stopped = store.runtime_state().unwrap().unwrap();
    assert!(stopped.clean_shutdown);

    let previous = store.begin_runtime(5678).unwrap().unwrap();
    assert!(previous.clean_shutdown);
    let running = store.runtime_state().unwrap().unwrap();
    assert_eq!(running.pid, Some(5678));
    assert!(!running.clean_shutdown);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mutating_api_calls_are_written_to_activity() {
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
    let app = build_app_with_admin(supervisor.clone(), Some("admin-secret".into()));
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

    let activity: serde_json::Value = client
        .get(format!("{base}/activity?limit=10"))
        .bearer_auth("admin-secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let events = activity["events"].as_array().unwrap();
    assert!(events.iter().any(|event| {
        event["method"] == "PUT"
            && event["path"] == "/release/config"
            && event["status"] == 200
            && event["category"] == "registry"
    }));
    assert!(!activity.to_string().contains("read-token"));

    server.abort();
}
