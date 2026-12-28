use neosco_launcher_desktop::discovery::Discovery;
use neosco_launcher_desktop::lifecycle::{Host, LaunchSpec, Timeouts};
use neosco_launcher_desktop::system_host::SystemHost;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

fn discovery(address: std::net::SocketAddr) -> Discovery {
    Discovery {
        url: format!("http://{address}/neosco-launcher/"),
        setup_code: Some("SETUP".into()),
        local_token: Some("local-secret".into()),
        version: Some("0.5.0+abc".into()),
        service_manager: None,
        owner: None,
        pid: Some(1),
        public_address: None,
    }
}

fn serve_once(response: &'static str) -> (std::net::SocketAddr, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut raw = Vec::new();
        let mut buffer = [0u8; 4096];
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        while !raw.windows(4).any(|window| window == b"\r\n\r\n") {
            let n = stream.read(&mut buffer).unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buffer[..n]);
        }
        let header_end = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|index| index + 4)
            .unwrap_or(raw.len());
        let header_text = String::from_utf8_lossy(&raw[..header_end]).to_string();
        let length = header_text
            .lines()
            .find_map(|line| {
                line.strip_prefix("Content-Length: ")
                    .or_else(|| line.strip_prefix("content-length: "))
            })
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        while raw.len() < header_end + length {
            let n = stream.read(&mut buffer).unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buffer[..n]);
        }
        let _ = sender.send(String::from_utf8_lossy(&raw).to_string());
        stream.write_all(response.as_bytes()).unwrap();
    });
    (address, receiver)
}

fn host() -> SystemHost {
    SystemHost {
        timeouts: Timeouts {
            startup: Duration::from_millis(100),
            shutdown: Duration::from_millis(100),
            poll: Duration::from_millis(5),
            http: Duration::from_millis(500),
        },
    }
}

#[test]
fn readyz_login_and_control_endpoints() {
    let (address, received) = serve_once(
        "HTTP/1.1 200 OK\r\nContent-Length: 37\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ready\",\"version\":\"0.5.0+abc\"}",
    );
    let mut client = host();
    let ready = client.readyz(&discovery(address)).unwrap();
    assert_eq!(ready.version, "0.5.0+abc");
    let request = received.recv().unwrap();
    assert!(request.starts_with("GET /neosco-launcher/readyz HTTP/1.1\r\n"));

    let (address, received) = serve_once(
        "HTTP/1.1 200 OK\r\nContent-Length: 82\r\nContent-Type: application/json\r\n\r\n{\"url\":\"http://127.0.0.1:20001/neosco-launcher/login?token=abc\",\"expires\":123}",
    );
    let d = discovery(address);
    let link = client.create_login_link(&d).unwrap();
    assert!(link.url.ends_with("token=abc"));
    let request = received.recv().unwrap();
    assert!(request.starts_with("POST /neosco-launcher/api/v1/login-link HTTP/1.1\r\n"));
    assert!(request.contains("X-Neosco-Local-Token: local-secret\r\n"));
    assert!(request.contains(&format!("Origin: http://{address}")));
    assert!(request.ends_with("{}"));

    let (address, received) = serve_once(
        "HTTP/1.1 200 OK\r\nContent-Length: 112\r\nContent-Type: application/json\r\n\r\n{\"current\":[\"192.0.2.1/32\"],\"proposed\":[\"192.0.2.1/32\",\"127.0.0.1/32\"],\"reset\":[\"127.0.0.1/32\"]}",
    );
    let preview = client.preview_admin_recovery(&discovery(address)).unwrap();
    assert_eq!(
        preview.proposed,
        vec!["192.0.2.1/32".to_string(), "127.0.0.1/32".to_string()]
    );
    let request = received.recv().unwrap();
    assert!(
        request.starts_with("GET /neosco-launcher/api/v1/access/allowlist/recovery HTTP/1.1\r\n")
    );
    assert!(request.contains("X-Neosco-Local-Token: local-secret\r\n"));

    let (address, received) = serve_once(
        "HTTP/1.1 200 OK\r\nContent-Length: 101\r\nContent-Type: application/json\r\n\r\n{\"mode\":\"preserve\",\"previous\":[\"192.0.2.1/32\"],\"addresses\":[\"192.0.2.1/32\",\"127.0.0.1/32\"]}",
    );
    let recovered = client
        .recover_admin_access(&discovery(address), false)
        .unwrap();
    assert_eq!(recovered.mode, "preserve");
    let request = received.recv().unwrap();
    assert!(
        request.starts_with("POST /neosco-launcher/api/v1/access/allowlist/recovery HTTP/1.1\r\n")
    );
    assert!(request.contains("X-Neosco-Local-Token: local-secret\r\n"));
    assert!(request.ends_with("{\"reset\":false}"));

    let (address, received) = serve_once(
        "HTTP/1.1 200 OK\r\nContent-Length: 25\r\nContent-Type: application/json\r\n\r\n{\"stopped\":2,\"failed\":0}",
    );
    let summary = client.stop_apps(&discovery(address)).unwrap();
    assert_eq!(summary.stopped, 2);
    let request = received.recv().unwrap();
    assert!(request.starts_with("POST /neosco-launcher/api/v1/service/stop-all HTTP/1.1\r\n"));
    assert!(request.ends_with("{\"confirm\":true}"));

    let (address, received) = serve_once("HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n");
    client.stop_engine(&discovery(address)).unwrap();
    let request = received.recv().unwrap();
    assert!(request.starts_with("POST /neosco-launcher/api/v1/update-shutdown HTTP/1.1\r\n"));
}

#[test]
fn setup_required_login_failure_is_classified() {
    let (address, _received) = serve_once(
        "HTTP/1.1 409 Conflict\r\nContent-Length: 54\r\nContent-Type: application/json\r\n\r\n{\"code\":\"setup\",\"message\":\"Complete launcher setup first.\"}",
    );
    let mut client = host();
    let failure = client.create_login_link(&discovery(address)).unwrap_err();
    assert!(failure.setup_required);
    assert_eq!(failure.status, Some(409));
}

#[test]
fn inspect_probe_runs_readyz_and_admin_blocked_in_parallel() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let delay = Duration::from_millis(180);
    let (sender, receiver) = mpsc::channel();

    let server = thread::spawn(move || {
        let mut workers = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let sender = sender.clone();
            workers.push(thread::spawn(move || {
                let mut raw = Vec::new();
                let mut buffer = [0u8; 4096];
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                while !raw.windows(4).any(|window| window == b"\r\n\r\n") {
                    let n = stream.read(&mut buffer).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buffer[..n]);
                }
                let request = String::from_utf8_lossy(&raw).to_string();
                let _ = sender.send(request.clone());
                thread::sleep(delay);
                let response = if request.starts_with("GET /neosco-launcher/readyz ") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 37\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ready\",\"version\":\"0.5.0+abc\"}"
                } else if request.starts_with("GET /neosco-launcher/api/v1/session ") {
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: 18\r\nContent-Type: application/json\r\n\r\n{\"code\":\"address\"}"
                } else {
                    panic!("unexpected request: {request}");
                };
                stream.write_all(response.as_bytes()).unwrap();
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
    });

    let mut client = SystemHost {
        timeouts: Timeouts {
            startup: Duration::from_millis(100),
            shutdown: Duration::from_millis(100),
            poll: Duration::from_millis(5),
            http: Duration::from_secs(2),
        },
    };
    let started = std::time::Instant::now();
    let (ready, blocked) = client.inspect_probe(&discovery(address));
    let elapsed = started.elapsed();

    server.join().unwrap();
    let ready = ready.unwrap();
    assert_eq!(ready.status, "ready");
    assert_eq!(ready.version, "0.5.0+abc");
    assert!(blocked.unwrap());

    let mut requests = [receiver.recv().unwrap(), receiver.recv().unwrap()];
    requests.sort();
    assert!(requests[0].starts_with("GET /neosco-launcher/api/v1/session HTTP/1.1\r\n"));
    assert!(requests[1].starts_with("GET /neosco-launcher/readyz HTTP/1.1\r\n"));

    // Two sequential 180ms requests would take >= 360ms; parallel execution should complete near one delay.
    assert!(
        elapsed < Duration::from_millis(320),
        "expected parallel inspect_probe to finish in roughly one request delay, took {elapsed:?}"
    );
}

#[cfg(unix)]
#[test]
fn expected_version_and_desktop_launch_environment() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("neosco-desktop-host-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("env.txt");
    let script = dir.join("fake-engine");
    let body = format!(
        "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo 'neosco-launcher 0.5.0+abc'; exit 0; fi\nenv > '{}'\nsleep 5\n",
        marker.display()
    );
    fs::write(&script, body).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    let mut client = host();
    let version = client.expected_version(&script).unwrap();
    assert_eq!(version, "0.5.0+abc");
    let spec = LaunchSpec {
        engine: script.clone(),
        data_dir: dir.join("data"),
        log_path: dir.join("logs/desktop-engine.log"),
        preferred_public_port: "8080".into(),
    };
    let mut process = client.launch(&spec).unwrap();
    assert!(process.pid().unwrap() > 0);
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut env = String::new();
    while std::time::Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(&marker) {
            if text.contains("NEOSCO_DESKTOP_MANAGED=") {
                env = text;
                break;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(!env.is_empty(), "fake engine did not capture environment");
    assert!(env.contains("NEOSCO_DESKTOP_MANAGED=1"));
    assert!(env.contains("NEOSCO_PUBLIC_PORT=8080"));
    assert!(env
        .lines()
        .all(|line| !line.starts_with("NEOSCO_SERVICE_MANAGER=")));
    process.kill().unwrap();
    assert!(process.exited());
    let _ = fs::remove_dir_all(&dir);
}
