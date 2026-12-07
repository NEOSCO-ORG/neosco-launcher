use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::ws::{
    CloseFrame as AxumCloseFrame, Message as AxumMessage, WebSocket, WebSocketUpgrade,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use rand::Rng as _;
use tokio::sync::watch;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::{
    CloseFrame as TungsteniteCloseFrame, Message as TungsteniteMessage, frame::coding::CloseCode,
};

/// Composite key identifying all active streaming connections (WebSocket & SSE) bound to an app's
/// upstream loopback port.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StreamPortKey {
    pub env_slug: String,
    pub app_name: String,
    pub port: u16,
}

impl StreamPortKey {
    pub fn new(env_slug: impl Into<String>, app_name: impl Into<String>, port: u16) -> Self {
        Self {
            env_slug: env_slug.into(),
            app_name: app_name.into(),
            port,
        }
    }
}

/// Active WebSocket and SSE connection registry used during blue/green switches to cleanly close
/// long-lived connections on the old port (`1001 Going Away` for WebSockets, stream drop for SSE)
/// so clients immediately reconnect to the healthy new candidate.
#[derive(Debug, Default)]
pub struct StreamingConnectionRegistry {
    next_id: AtomicU64,
    connections: DashMap<StreamPortKey, HashMap<u64, watch::Sender<bool>>>,
}

impl StreamingConnectionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new streaming connection for `(env_slug, app_name, port)`.
    /// Dropping the returned [`StreamRegistration`] unregisters the connection automatically.
    pub fn register(
        self: &Arc<Self>,
        env_slug: impl Into<String>,
        app_name: impl Into<String>,
        port: u16,
    ) -> StreamRegistration {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let key = StreamPortKey::new(env_slug, app_name, port);
        let (tx, rx) = watch::channel(false);

        self.connections
            .entry(key.clone())
            .or_default()
            .insert(id, tx);

        StreamRegistration {
            id,
            key,
            rx,
            registry: Arc::clone(self),
        }
    }

    /// Returns the number of currently tracked streaming connections on `(env_slug, app_name, port)`.
    pub fn active_count(&self, env_slug: &str, app_name: &str, port: u16) -> usize {
        let key = StreamPortKey::new(env_slug, app_name, port);
        self.connections.get(&key).map(|m| m.len()).unwrap_or(0)
    }

    /// Signals all active WebSocket and SSE connections on `(env_slug, app_name, old_port)` to
    /// close cleanly after an optional random jitter up to `max_jitter`.
    pub async fn close_connections_for_port(
        &self,
        env_slug: &str,
        app_name: &str,
        old_port: u16,
        max_jitter: Duration,
    ) -> usize {
        if !max_jitter.is_zero() {
            let max_ms = max_jitter.as_millis().min(u64::MAX as u128) as u64;
            let delay_ms = if max_ms > 0 {
                rand::thread_rng().gen_range(0..=max_ms)
            } else {
                0
            };
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
        }

        let key = StreamPortKey::new(env_slug, app_name, old_port);
        let Some((_, entries)) = self.connections.remove(&key) else {
            return 0;
        };
        let count = entries.len();
        for (_id, tx) in entries {
            let _ = tx.send(true);
        }
        count
    }

    fn unregister(&self, key: &StreamPortKey, id: u64) {
        let mut remove_bucket = false;
        if let Some(mut bucket) = self.connections.get_mut(key) {
            bucket.remove(&id);
            remove_bucket = bucket.is_empty();
        }
        if remove_bucket {
            self.connections.remove_if(key, |_, m| m.is_empty());
        }
    }
}

/// RAII handle representing a registered streaming connection.
pub struct StreamRegistration {
    id: u64,
    key: StreamPortKey,
    rx: watch::Receiver<bool>,
    registry: Arc<StreamingConnectionRegistry>,
}

impl StreamRegistration {
    /// Returns a cloned watch receiver for cancellation checks inside custom stream wrappers.
    pub fn subscribe_close(&self) -> watch::Receiver<bool> {
        self.rx.clone()
    }

    /// Resolves once `close_connections_for_port` has signaled this connection to terminate.
    pub async fn wait_for_close(&mut self) {
        while !*self.rx.borrow() {
            if self.rx.changed().await.is_err() {
                // Sender dropped: treat as closed signal.
                return;
            }
        }
    }
}

impl Drop for StreamRegistration {
    fn drop(&mut self) {
        self.registry.unregister(&self.key, self.id);
    }
}

/// Returns `true` if the incoming HTTP request is a `Upgrade: websocket` handshake.
pub fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    let has_upgrade_ws = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));

    let has_connection_upgrade = headers
        .get(header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });

    has_upgrade_ws && has_connection_upgrade
}

/// Proxies an incoming WebSocket upgrade to `ws://127.0.0.1:<port><upstream_path_and_query>`,
/// preserving `Sec-WebSocket-Protocol` subprotocols, forwarding proxy headers, and cleanly closing
/// with `1001 Going Away` when signaled by [`StreamingConnectionRegistry`].
#[allow(clippy::too_many_arguments)]
pub async fn proxy_websocket_upgrade(
    ws: WebSocketUpgrade,
    env_slug: &str,
    app_name: &str,
    port: u16,
    upstream_path_and_query: &str,
    incoming_headers: &HeaderMap,
    injected_headers: &HeaderMap,
    streams: Arc<StreamingConnectionRegistry>,
) -> Result<Response, String> {
    let upstream_uri = format!("ws://127.0.0.1:{port}{upstream_path_and_query}");
    let mut req = upstream_uri
        .as_str()
        .into_client_request()
        .map_err(|e| format!("invalid upstream WebSocket URI: {e}"))?;

    copy_safe_ws_request_headers(incoming_headers, req.headers_mut());
    for (name, value) in injected_headers {
        req.headers_mut().insert(name.clone(), value.clone());
    }

    let (upstream_ws, upstream_resp) = connect_async(req)
        .await
        .map_err(|e| format!("upstream WebSocket connect failed: {e}"))?;

    let mut ws = ws;
    if let Some(proto) = upstream_resp
        .headers()
        .get(header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ws = ws.protocols([proto.to_owned()]);
    }

    let reg = streams.register(env_slug, app_name, port);
    Ok(ws.on_upgrade(move |client_ws| bridge_websockets(client_ws, upstream_ws, reg)))
}

fn copy_safe_ws_request_headers(src: &HeaderMap, dst: &mut HeaderMap) {
    for (name, value) in src {
        if is_ws_hop_or_forwarded_header(name) {
            continue;
        }
        // Preserve `Sec-WebSocket-Protocol` and application headers like `Cookie`/`Authorization`.
        dst.append(name.clone(), value.clone());
    }
}

fn is_ws_hop_or_forwarded_header(name: &HeaderName) -> bool {
    let s = name.as_str();
    s.eq_ignore_ascii_case("host")
        || s.eq_ignore_ascii_case("connection")
        || s.eq_ignore_ascii_case("upgrade")
        || s.eq_ignore_ascii_case("sec-websocket-key")
        || s.eq_ignore_ascii_case("sec-websocket-version")
        || s.eq_ignore_ascii_case("sec-websocket-extensions")
        || s.eq_ignore_ascii_case("sec-websocket-accept")
        || s.eq_ignore_ascii_case("forwarded")
        || s.eq_ignore_ascii_case("x-forwarded-for")
        || s.eq_ignore_ascii_case("x-forwarded-host")
        || s.eq_ignore_ascii_case("x-forwarded-proto")
        || s.eq_ignore_ascii_case("x-forwarded-prefix")
        || s.eq_ignore_ascii_case("x-real-ip")
        || s.eq_ignore_ascii_case("x-neosco-client-ip")
        || s.eq_ignore_ascii_case("traceparent")
        || s.eq_ignore_ascii_case("tracestate")
}

async fn bridge_websockets(
    client_ws: WebSocket,
    upstream_ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    mut reg: StreamRegistration,
) {
    let (mut client_tx, mut client_rx) = client_ws.split();
    let (mut upstream_tx, mut upstream_rx) = upstream_ws.split();

    loop {
        tokio::select! {
            biased;
            () = reg.wait_for_close() => {
                let client_close = AxumMessage::Close(Some(AxumCloseFrame {
                    code: 1001,
                    reason: "Going Away".into(),
                }));
                let _ = client_tx.send(client_close).await;
                let _ = client_tx.close().await;

                let upstream_close = TungsteniteMessage::Close(Some(TungsteniteCloseFrame {
                    code: CloseCode::Away,
                    reason: "Going Away".into(),
                }));
                let _ = upstream_tx.send(upstream_close).await;
                let _ = upstream_tx.close().await;
                break;
            }
            maybe_client = client_rx.next() => {
                match maybe_client {
                    Some(Ok(msg)) => {
                        let is_close = matches!(msg, AxumMessage::Close(_));
                        if let Some(t_msg) = axum_to_tungstenite(msg)
                            && upstream_tx.send(t_msg).await.is_err()
                        {
                            break;
                        }
                        if is_close {
                            let _ = upstream_tx.close().await;
                            break;
                        }
                    }
                    Some(Err(_)) | None => {
                        let _ = upstream_tx.close().await;
                        break;
                    }
                }
            }
            maybe_upstream = upstream_rx.next() => {
                match maybe_upstream {
                    Some(Ok(msg)) => {
                        let is_close = matches!(msg, TungsteniteMessage::Close(_));
                        if let Some(a_msg) = tungstenite_to_axum(msg)
                            && client_tx.send(a_msg).await.is_err()
                        {
                            break;
                        }
                        if is_close {
                            let _ = client_tx.close().await;
                            break;
                        }
                    }
                    Some(Err(_)) | None => {
                        let _ = client_tx.close().await;
                        break;
                    }
                }
            }
        }
    }
}

fn axum_to_tungstenite(msg: AxumMessage) -> Option<TungsteniteMessage> {
    match msg {
        AxumMessage::Text(txt) => Some(TungsteniteMessage::Text(txt.as_str().to_owned().into())),
        AxumMessage::Binary(bin) => Some(TungsteniteMessage::Binary(bin)),
        AxumMessage::Ping(p) => Some(TungsteniteMessage::Ping(p)),
        AxumMessage::Pong(p) => Some(TungsteniteMessage::Pong(p)),
        AxumMessage::Close(frame) => {
            let mapped = frame.map(|f| TungsteniteCloseFrame {
                code: CloseCode::from(f.code),
                reason: f.reason.as_str().to_owned().into(),
            });
            Some(TungsteniteMessage::Close(mapped))
        }
    }
}

fn tungstenite_to_axum(msg: TungsteniteMessage) -> Option<AxumMessage> {
    match msg {
        TungsteniteMessage::Text(txt) => Some(AxumMessage::Text(txt.as_str().to_owned().into())),
        TungsteniteMessage::Binary(bin) => Some(AxumMessage::Binary(bin)),
        TungsteniteMessage::Ping(p) => Some(AxumMessage::Ping(p)),
        TungsteniteMessage::Pong(p) => Some(AxumMessage::Pong(p)),
        TungsteniteMessage::Close(frame) => {
            let mapped = frame.map(|f| AxumCloseFrame {
                code: u16::from(f.code),
                reason: f.reason.as_str().to_owned().into(),
            });
            Some(AxumMessage::Close(mapped))
        }
        TungsteniteMessage::Frame(_) => None,
    }
}

/// Helper response when a non-GET request sends `Upgrade: websocket` or invalid upgrade extraction.
pub fn invalid_websocket_response() -> Response {
    (StatusCode::BAD_REQUEST, "invalid WebSocket upgrade request").into_response()
}

/// Builds an HTTP request header map helper (unused directly here; keeps imports clean).
#[allow(dead_code)]
fn _unused_req_type_check(_req: Request<()>, _val: HeaderValue) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_websocket_upgrade_headers() {
        let mut headers = HeaderMap::new();
        assert!(!is_websocket_upgrade(&headers));

        headers.insert(header::UPGRADE, "websocket".parse().unwrap());
        assert!(!is_websocket_upgrade(&headers));

        headers.insert(header::CONNECTION, "keep-alive, Upgrade".parse().unwrap());
        assert!(is_websocket_upgrade(&headers));
    }

    #[tokio::test]
    async fn streaming_registry_tracks_and_signals_close() {
        let reg = Arc::new(StreamingConnectionRegistry::new());
        let mut r1 = reg.register("prod", "api", 41016);
        let mut r2 = reg.register("prod", "api", 41016);
        let r_other = reg.register("prod", "api", 41017);

        assert_eq!(reg.active_count("prod", "api", 41016), 2);
        assert_eq!(reg.active_count("prod", "api", 41017), 1);

        let closed = reg
            .close_connections_for_port("prod", "api", 41016, Duration::ZERO)
            .await;
        assert_eq!(closed, 2);
        assert_eq!(reg.active_count("prod", "api", 41016), 0);
        assert_eq!(reg.active_count("prod", "api", 41017), 1);

        tokio::time::timeout(Duration::from_secs(1), r1.wait_for_close())
            .await
            .expect("r1 closed");
        tokio::time::timeout(Duration::from_secs(1), r2.wait_for_close())
            .await
            .expect("r2 closed");

        drop(r_other);
        assert_eq!(reg.active_count("prod", "api", 41017), 0);
    }
}
