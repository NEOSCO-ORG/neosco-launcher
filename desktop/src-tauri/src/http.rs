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
    let address = *addresses
        .first()
        .ok_or_else(|| "local launcher requests must target loopback".to_string())?;
    let mut stream = TcpStream::connect_timeout(&address, timeout)
        .map_err(|err| format!("Cannot reach the local launcher at {address} ({err})."))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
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
        if value.contains('\r') || value.contains('\n') {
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
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > 2 * 1024 * 1024 {
                    return Err("local launcher response is too large".into());
                }
                raw.extend_from_slice(&buffer[..n]);
            }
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

fn parse_response(raw: &[u8]) -> Result<HttpResponse, String> {
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "invalid local launcher response".to_string())?;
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
        if data.len() < size + 2 || &data[size..size + 2] != b"\r\n" {
            return Err("truncated chunked local launcher response".into());
        }
        output.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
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
}
