use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;
use url::Url;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

/// Request a loopback HTTP resource. Redirects are never followed and
/// responses are bounded so discovery and control calls stay local and small.
pub fn request(
    url: &str,
    method: &str,
    headers: &[(&str, String)],
    body: Option<&str>,
    timeout: Duration,
) -> Result<HttpResponse, String> {
    if timeout.is_zero() {
        return Err("local launcher request timeout must be positive".into());
    }
    if method.is_empty()
        || method
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'\r' | b'\n'))
    {
        return Err("invalid local request method".into());
    }
    let parsed = Url::parse(url).map_err(|_| "local launcher URL is invalid".to_string())?;
    if parsed.scheme() != "http"
        || parsed.username() != ""
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err("local launcher requests require loopback HTTP".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "local launcher URL has no host".to_string())?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "local launcher URL has no port".to_string())?;
    let addresses: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|_| "cannot resolve local launcher address".to_string())?
        .filter(|addr| addr.ip().is_loopback())
        .collect();
    if addresses.is_empty() {
        return Err("local launcher requests must target loopback".into());
    }
    let deadline = std::time::Instant::now() + timeout;
    let mut last_err = String::new();
    let mut connected = None;
    for address in &addresses {
        let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
            return Err("local launcher request timed out".into());
        };
        match TcpStream::connect_timeout(address, remaining) {
            Ok(stream) => {
                connected = Some(stream);
                break;
            }
            Err(err) => {
                last_err = format!("Cannot reach the local launcher at {address} ({err}).");
            }
        }
    }
    let mut stream = connected.ok_or(last_err)?;
    let remaining = deadline
        .checked_duration_since(std::time::Instant::now())
        .ok_or_else(|| "local launcher request timed out".to_string())?;
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|_| "cannot configure local launcher read timeout".to_string())?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|_| "cannot configure local launcher write timeout".to_string())?;
    let mut path = parsed.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = parsed.query() {
        path.push('?');
        path.push_str(query);
    }
    let host_header = if parsed.port().is_some() {
        format!("{host}:{port}")
    } else {
        host.to_string()
    };
    let mut payload = format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept: application/json\r\n");
    for (name, value) in headers {
        if name.is_empty()
            || name
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || b == b':' || b == b'\r' || b == b'\n')
            || value.contains('\r')
            || value.contains('\n')
        {
            return Err("invalid local request header".into());
        }
        payload.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        payload.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
        payload.push_str("\r\n");
        payload.push_str(body);
    } else {
        payload.push_str("\r\n");
    }
    stream
        .write_all(payload.as_bytes())
        .map_err(|_| "cannot send local launcher request".to_string())?;
    let _ = stream.flush();
    let mut raw = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
            return Err("local launcher request timed out".into());
        };
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > 2 * 1024 * 1024 {
                    return Err("local launcher response is too large".into());
                }
                raw.extend_from_slice(&buffer[..n]);
                if response_complete(&raw, method) {
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err("local launcher request timed out".into());
            }
            Err(_) => return Err("cannot read local launcher response".into()),
        }
    }
    parse_response(&raw)
}

fn response_complete(raw: &[u8], method: &str) -> bool {
    let Some(split) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let Ok(head) = std::str::from_utf8(&raw[..split]) else {
        return false;
    };
    let mut lines = head.split("\r\n");
    let Some(status_line) = lines.next() else {
        return false;
    };
    let Some(status) = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
    else {
        return false;
    };
    if status == 100 {
        return false;
    }
    if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        return true;
    }
    let body = &raw[split + 4..];
    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = value.parse::<usize>() {
                    content_length = Some(len);
                }
            }
        }
    }
    if chunked {
        chunked_complete(body)
    } else if let Some(len) = content_length {
        body.len() >= len
    } else {
        false
    }
}

fn chunked_complete(mut data: &[u8]) -> bool {
    loop {
        let Some(line_end) = data.windows(2).position(|window| window == b"\r\n") else {
            return false;
        };
        let Ok(line) = std::str::from_utf8(&data[..line_end]) else {
            return false;
        };
        let size_text = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            return false;
        };
        data = &data[line_end + 2..];
        if size == 0 {
            return data.starts_with(b"\r\n")
                || data.windows(4).any(|window| window == b"\r\n\r\n");
        }
        let Some(step) = size.checked_add(2) else {
            return false;
        };
        if data.len() < step || &data[size..step] != b"\r\n" {
            return false;
        }
        data = &data[step..];
    }
}

fn parse_response(mut raw: &[u8]) -> Result<HttpResponse, String> {
    let split = loop {
        let pos = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or_else(|| "invalid local launcher response".to_string())?;
        let head = std::str::from_utf8(&raw[..pos])
            .map_err(|_| "invalid local launcher response".to_string())?;
        let status_line = head
            .split("\r\n")
            .next()
            .ok_or_else(|| "invalid local launcher response".to_string())?;
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok())
            .ok_or_else(|| "invalid local launcher response status".to_string())?;
        if status == 100 {
            raw = &raw[pos + 4..];
            continue;
        }
        break pos;
    };
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| "invalid local launcher response".to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "invalid local launcher response".to_string())?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| "invalid local launcher response status".to_string())?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let mut body = raw[split + 4..].to_vec();
    let chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
    });
    if chunked {
        body = decode_chunked(&body)?;
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| "invalid chunked local launcher response".to_string())?;
        let line = std::str::from_utf8(&data[..line_end])
            .map_err(|_| "invalid chunked local launcher response".to_string())?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| "invalid chunked local launcher response".to_string())?;
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        let step = size
            .checked_add(2)
            .ok_or_else(|| "invalid chunked local launcher response".to_string())?;
        if data.len() < step || &data[size..step] != b"\r\n" {
            return Err("truncated chunked local launcher response".into());
        }
        output.extend_from_slice(&data[..size]);
        data = &data[step..];
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn request_sends_headers_and_decodes_chunked_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let n = stream.read(&mut request).unwrap();
            let text = String::from_utf8_lossy(&request[..n]).to_string();
            assert!(text.starts_with("POST /neosco-launcher/api/v1/login-link HTTP/1.1\r\n"));
            assert!(text.contains("X-Neosco-Local-Token: local-secret\r\n"));
            assert!(text.contains("Origin: http://127.0.0.1:"));
            assert!(text.ends_with("{}"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n7\r\n{\"url\":\r\n7\r\n\"test\"}\r\n0\r\n\r\n")
                .unwrap();
        });
        let url = format!("http://{address}/neosco-launcher/api/v1/login-link");
        let response = request(
            &url,
            "POST",
            &[
                ("X-Neosco-Local-Token", "local-secret".into()),
                ("Origin", format!("http://{address}")),
            ],
            Some("{}"),
            Duration::from_secs(2),
        )
        .unwrap();
        handle.join().unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.text(), "{\"url\":\"test\"}");
        assert_eq!(response.header("content-type"), Some("application/json"));
    }

    #[test]
    fn rejects_non_loopback_targets() {
        let err = request(
            "http://example.com/neosco-launcher/readyz",
            "GET",
            &[],
            None,
            Duration::from_millis(50),
        )
        .unwrap_err();
        assert!(err.contains("loopback"), "{err}");
    }

    #[test]
    fn rejects_zero_timeout() {
        let err = request(
            "http://127.0.0.1:8080/neosco-launcher/readyz",
            "GET",
            &[],
            None,
            Duration::ZERO,
        )
        .unwrap_err();
        assert!(err.contains("positive"), "{err}");
    }

    #[test]
    fn content_length_completes_without_waiting_for_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
            let _ = stream.flush();
            // Keep socket open until the client has already returned.
            let _ = rx.recv_timeout(Duration::from_secs(5));
        });
        let url = format!("http://{address}/neosco-launcher/readyz");
        let response = request(&url, "GET", &[], None, Duration::from_secs(5)).unwrap();
        let _ = tx.send(());
        handle.join().unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.text(), "ok");
    }

    #[test]
    fn rejects_chunked_size_overflow() {
        let huge = format!("{:x}\r\n", usize::MAX);
        assert!(decode_chunked(huge.as_bytes()).is_err());
    }
}
