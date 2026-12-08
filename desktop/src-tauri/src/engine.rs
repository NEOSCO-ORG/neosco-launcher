use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use directories::ProjectDirs;
use serde::Deserialize;
use tauri::Url;

pub const DEFAULT_ADMIN_PORT: u16 = 41000;
pub const DEFAULT_ADMIN_URL: &str = "http://127.0.0.1:41000/neosco-launcher/";
pub const PUBLIC_PREFIX: &str = "/neosco-launcher/";

#[derive(Debug, Default, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeInfo {
    #[serde(alias = "admin_url")]
    pub admin_url: Option<String>,
    #[serde(alias = "admin_bind", alias = "adminAddr", alias = "admin_addr")]
    pub admin_bind: Option<String>,
    #[serde(alias = "admin_port")]
    pub admin_port: Option<u16>,
}

/// Resolves the launcher data directory using `NEOSCO_DATA_DIR` when set, or
/// the platform app-data directory via `directories::ProjectDirs`.
pub fn resolve_data_dir() -> Option<PathBuf> {
    if let Some(env_dir) = std::env::var_os("NEOSCO_DATA_DIR") {
        let trimmed = env_dir.to_string_lossy().trim().to_owned();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }

    ProjectDirs::from("", "", "neosco-launcher").map(|dirs| dirs.data_local_dir().to_path_buf())
}

/// Ensures a URL string or bind address targets the launcher UI path and parses
/// cleanly as a `Url`.
pub fn parse_admin_url(raw: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let candidate = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };

    let mut parsed = Url::parse(&candidate).ok()?;
    if parsed.path().is_empty() || parsed.path() == "/" {
        parsed.set_path(PUBLIC_PREFIX);
    }
    Some(parsed)
}

pub fn resolve_admin_url_from_json(contents: &str) -> Option<Url> {
    let runtime: RuntimeInfo = serde_json::from_str(contents).ok()?;
    if let Some(url) = runtime.admin_url.as_deref().and_then(parse_admin_url) {
        return Some(url);
    }
    if let Some(bind) = runtime.admin_bind.as_deref().and_then(parse_admin_url) {
        return Some(bind);
    }
    if let Some(port) = runtime.admin_port {
        return parse_admin_url(&format!("127.0.0.1:{port}"));
    }
    None
}

pub fn read_runtime_port_and_url(data_dir: Option<&Path>) -> (Option<u16>, Url) {
    if let Some(dir) = data_dir {
        let runtime_path = dir.join("runtime.json");
        if let Ok(contents) = fs::read_to_string(runtime_path)
            && let Some(url) = resolve_admin_url_from_json(&contents)
        {
            let parsed_port = serde_json::from_str::<RuntimeInfo>(&contents)
                .ok()
                .and_then(|r| r.admin_port)
                .or_else(|| url.port_or_known_default());
            return (parsed_port, url);
        }
    }

    (
        None,
        Url::parse(DEFAULT_ADMIN_URL).expect("default admin URL must be valid"),
    )
}

pub fn read_admin_token(data_dir: Option<&Path>) -> Option<String> {
    let dir = data_dir?;
    let raw = fs::read_to_string(dir.join("admin.token")).ok()?;
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// Sends a synchronous HTTP/1.1 request over loopback TCP (`127.0.0.1:<port>`).
/// Returns `(status_code, body_string)` on success.
pub fn loopback_http_request(
    port: u16,
    method: &str,
    path_and_query: &str,
    bearer_token: Option<&str>,
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<(u16, String), String> {
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let mut stream =
        TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("connect error: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let payload = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if !payload.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    if let Some(tok) = bearer_token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");

    let mut wire = Vec::with_capacity(req.len() + payload.len());
    wire.extend_from_slice(req.as_bytes());
    wire.extend_from_slice(payload);

    stream
        .write_all(&wire)
        .map_err(|e| format!("write request error: {e}"))?;
    let _ = stream.flush();

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read response error: {e}"))?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "malformed HTTP status line".to_owned())?;

    Ok((status, resp_body.to_owned()))
}

pub fn probe_readyz(port: u16) -> bool {
    matches!(
        loopback_http_request(
            port,
            "GET",
            "/neosco-launcher/readyz",
            None,
            None,
            Duration::from_millis(600),
        ),
        Ok((200, _))
    )
}

/// Locates the `neosco-launcher` engine executable beside the desktop binary or on `PATH`.
pub fn locate_engine_binary() -> Option<PathBuf> {
    let exe_name = if cfg!(windows) {
        "neosco-launcher.exe"
    } else {
        "neosco-launcher"
    };

    if let Ok(cur) = std::env::current_exe()
        && let Some(dir) = cur.parent()
    {
        let sibling = dir.join(exe_name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(exe_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

/// Connects to an already-running host service / engine via `runtime.json` + `/readyz`. If none is
/// running, spawns the local `neosco-launcher` binary in user mode (`--public-addr 0.0.0.0:8080`)
/// and waits briefly for `/readyz` before returning the resolved admin URL.
pub fn ensure_engine_running(data_dir: Option<&Path>) -> Url {
    let (discovered_port, discovered_url) = read_runtime_port_and_url(data_dir);
    let check_port = discovered_port.unwrap_or(DEFAULT_ADMIN_PORT);
    if probe_readyz(check_port) {
        return discovered_url;
    }

    let Some(engine_bin) = locate_engine_binary() else {
        return discovered_url;
    };

    let mut cmd = Command::new(&engine_bin);
    cmd.args(["serve", "--public-addr", "0.0.0.0:8080"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(dir) = data_dir {
        cmd.env("NEOSCO_DATA_DIR", dir);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    }

    if cmd.spawn().is_err() {
        return discovered_url;
    }

    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let (port_opt, url) = read_runtime_port_and_url(data_dir);
        if let Some(port) = port_opt
            && probe_readyz(port)
        {
            return url;
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    read_runtime_port_and_url(data_dir).1
}

/// Exchanges the local mode-0600 `admin.token` for a single-use browser login URL
/// (`http://127.0.0.1:<port>/neosco-launcher/?oneTimeToken=<token>`), falling back cleanly to the
/// plain admin URL if token exchange is unavailable.
pub fn request_one_time_login_url(data_dir: Option<&Path>) -> Url {
    let (port_opt, base_url) = read_runtime_port_and_url(data_dir);
    let port = port_opt.unwrap_or(DEFAULT_ADMIN_PORT);
    let Some(token) = read_admin_token(data_dir) else {
        return base_url;
    };

    if let Ok((status, body)) = loopback_http_request(
        port,
        "POST",
        "/neosco-launcher/api/v1/auth/one-time-token",
        Some(&token),
        Some(b"{}"),
        Duration::from_secs(2),
    ) && (200..300).contains(&status)
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&body)
        && let Some(one_time) = parsed.get("token").and_then(|v| v.as_str())
    {
        let mut with_query = base_url.clone();
        with_query
            .query_pairs_mut()
            .append_pair("oneTimeToken", one_time);
        return with_query;
    }

    base_url
}

/// Triggers explicit `POST /neosco-launcher/api/v1/system/shutdown?stopApps=true` over loopback.
pub fn shutdown_stop_all(data_dir: Option<&Path>) -> Result<(), String> {
    let (port_opt, _) = read_runtime_port_and_url(data_dir);
    let port = port_opt.unwrap_or(DEFAULT_ADMIN_PORT);
    let token = read_admin_token(data_dir);
    let (status, _) = loopback_http_request(
        port,
        "POST",
        "/neosco-launcher/api/v1/system/shutdown?stopApps=true",
        token.as_deref(),
        Some(b"{}"),
        Duration::from_secs(5),
    )?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("shutdown endpoint returned HTTP {status}"))
    }
}

/// Runs `neosco-launcher service install` as a host action.
pub fn install_host_service(data_dir: Option<&Path>) -> Result<(), String> {
    let engine_bin = locate_engine_binary().ok_or_else(|| {
        "neosco-launcher executable not found beside desktop app or in PATH".to_owned()
    })?;
    let mut cmd = Command::new(engine_bin);
    cmd.args(["service", "install"]);
    if let Some(dir) = data_dir {
        cmd.env("NEOSCO_DATA_DIR", dir);
    }
    let output = cmd
        .output()
        .map_err(|e| format!("failed to run service install: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

/// Opens a URL in the OS default web browser (explicitly triggered from tray only).
pub fn open_url_in_browser(url: &Url) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("open");
        c.arg(url.as_str());
        c
    };
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.args(["/C", "start", "", url.as_str()]);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = Command::new("xdg-open");
        c.arg(url.as_str());
        c
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("failed to open browser: {e}"))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn resolves_admin_url_from_camel_or_snake_case_runtime_json() {
        let camel = r#"{"adminBind":"127.0.0.1:41010"}"#;
        assert_eq!(
            resolve_admin_url_from_json(camel).unwrap().as_str(),
            "http://127.0.0.1:41010/neosco-launcher/"
        );

        let snake = r#"{"admin_url":"http://127.0.0.1:41002/neosco-launcher/"}"#;
        assert_eq!(
            resolve_admin_url_from_json(snake).unwrap().as_str(),
            "http://127.0.0.1:41002/neosco-launcher/"
        );

        let port_only = r#"{"adminPort":41005}"#;
        assert_eq!(
            resolve_admin_url_from_json(port_only).unwrap().as_str(),
            "http://127.0.0.1:41005/neosco-launcher/"
        );
    }

    #[test]
    fn readyz_probe_one_time_exchange_and_stop_all_work_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let tmp_dir = std::env::temp_dir().join(format!(
            "neosco-desktop-test-{}-{}",
            std::process::id(),
            port
        ));
        let _ = fs::create_dir_all(&tmp_dir);
        struct TempCleanup(PathBuf);
        impl Drop for TempCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = TempCleanup(tmp_dir.clone());
        fs::write(
            tmp_dir.join("runtime.json"),
            format!(
                r#"{{"adminPort":{port},"adminUrl":"http://127.0.0.1:{port}/neosco-launcher/"}}"#
            ),
        )
        .unwrap();
        fs::write(tmp_dir.join("admin.token"), "local-secret-token\n").unwrap();

        let srv = std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept() else {
                    break;
                };
                let mut req_bytes = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let n = sock.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req_bytes.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&req_bytes[..pos]);
                        let content_len: usize = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if req_bytes.len() >= pos + 4 + content_len {
                            break;
                        }
                    }
                }
                let req = String::from_utf8_lossy(&req_bytes);
                if req.starts_with("GET /neosco-launcher/readyz") {
                    let _ = sock.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                } else if req.starts_with("POST /neosco-launcher/api/v1/auth/one-time-token")
                    && req.contains("Bearer local-secret-token")
                {
                    let body = r#"{"token":"one-time-abc"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes());
                } else if req
                    .starts_with("POST /neosco-launcher/api/v1/system/shutdown?stopApps=true")
                    && req.contains("Bearer local-secret-token")
                {
                    let body = r#"{"shuttingDown":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes());
                } else {
                    let _ = sock.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        });

        // 1. Existing running engine detected without spawning duplicate
        assert!(probe_readyz(port));
        let url = ensure_engine_running(Some(&tmp_dir));
        assert_eq!(
            url.as_str(),
            format!("http://127.0.0.1:{port}/neosco-launcher/")
        );

        // 2. One-time login token exchange returns parameterized URL
        let login_url = request_one_time_login_url(Some(&tmp_dir));
        assert_eq!(
            login_url.as_str(),
            format!("http://127.0.0.1:{port}/neosco-launcher/?oneTimeToken=one-time-abc")
        );

        // 3. Explicit stop-all shutdown call succeeds cleanly
        shutdown_stop_all(Some(&tmp_dir)).expect("shutdown_stop_all should succeed");

        let _ = srv.join();
    }
}
