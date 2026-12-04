use std::process::{Command, Stdio};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn launcher_serves_https_when_tls_is_configured() {
    let directory = tempfile::tempdir().unwrap();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = directory.path().join("cert.pem");
    let key = directory.path().join("key.pem");
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    std::fs::write(&key, certified.key_pair.serialize_pem()).unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);

    let mut child = Command::new(env!("CARGO_BIN_EXE_neosco-launcher"))
        .args([
            "--listen",
            &address.to_string(),
            "--state",
            directory.path().join("launcher.db").to_str().unwrap(),
            "--artifacts",
            directory.path().join("artifacts").to_str().unwrap(),
            "--logs",
            directory.path().join("logs").to_str().unwrap(),
            "--proxy-key",
            "tls-test",
            "--tls-cert",
            cert.to_str().unwrap(),
            "--tls-key",
            key.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let url = format!("https://{address}/neosco-launcher/api/v1/status");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut status = None;
    while tokio::time::Instant::now() < deadline {
        if let Ok(response) = client.get(&url).send().await {
            if response.status() == 200 {
                status = Some(response.json::<serde_json::Value>().await.unwrap());
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let _ = child.kill();
    let _ = child.wait();
    let body = status.expect("TLS listener did not become ready");
    assert_eq!(body["ok"], true);
}
