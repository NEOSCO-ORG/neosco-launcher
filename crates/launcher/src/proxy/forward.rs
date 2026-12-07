use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::{Bytes, BytesMut};
use futures_util::stream::{self, Stream, StreamExt};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::observability::ObservabilityState;
use crate::observability::metrics::{ProxyPhase, RouteKind};
use crate::observability::otel::format_traceparent;
use crate::proxy::router::ResolvedRoute;
use crate::proxy::ws::{StreamRegistration, StreamingConnectionRegistry};
use crate::security::{ResolvedClientContext, SecurityPassOutcome, SecurityService};

/// Builds the reverse-proxy `reqwest::Client` with `.no_proxy()` (so `127.0.0.1:<port>` never
/// routes through `HTTP_PROXY`) and `Policy::none()` (so upstream redirects pass straight through).
pub fn build_proxy_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("failed to build proxy HTTP client")
}

/// Builds the canonical proxy forwarding headers injected into upstream process & WebSocket
/// requests (`X-Neosco-Client-IP`, `X-Forwarded-*`, and W3C `traceparent`/`tracestate`).
pub fn build_injected_proxy_headers(
    resolved: &ResolvedClientContext,
    incoming_headers: &HeaderMap,
    tls_active: bool,
    forwarded_prefix: &str,
) -> HeaderMap {
    let mut out = HeaderMap::new();

    insert_str(
        &mut out,
        "x-neosco-client-ip",
        &resolved.client_ip.to_string(),
    );
    insert_str(&mut out, "x-forwarded-for", &resolved.forwarded_for);

    let proto = resolved
        .forwarded_proto
        .as_deref()
        .unwrap_or(if tls_active { "https" } else { "http" });
    insert_str(&mut out, "x-forwarded-proto", proto);

    if let Some(host) = resolved
        .forwarded_host
        .as_deref()
        .or_else(|| {
            incoming_headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        insert_str(&mut out, "x-forwarded-host", host);
    }

    insert_str(&mut out, "x-forwarded-prefix", forwarded_prefix);

    if let Some(ref trace_ctx) = resolved.trace_context {
        let tp = format_traceparent(trace_ctx);
        insert_str(&mut out, "traceparent", &tp);
        if let Some(ref ts) = trace_ctx.tracestate
            && !ts.trim().is_empty()
        {
            insert_str(&mut out, "tracestate", ts.trim());
        }
    }

    out
}

/// Sampled request body prefix alongside the remaining stream so large bodies are neither buffered
/// in full nor truncated when forwarded upstream.
pub struct SampledBody {
    pub sample: Bytes,
    pub remaining: Option<axum::body::BodyDataStream>,
    pub total_exact_len: Option<usize>,
}

/// Reads up to `inspect_limit` bytes from `body` for bounded WAF inspection (skipping binary/multipart
/// payloads), respecting `slow_body_timeout`.
pub async fn sample_request_body(
    headers: &HeaderMap,
    body: Body,
    inspect_limit: usize,
    slow_body_timeout: Duration,
) -> Result<SampledBody, StatusCode> {
    if inspect_limit == 0 || !should_sample_body(headers) {
        return Ok(SampledBody {
            sample: Bytes::new(),
            remaining: Some(body.into_data_stream()),
            total_exact_len: None,
        });
    }

    let mut stream = body.into_data_stream();
    let mut buf = BytesMut::new();
    let mut eof = false;

    while buf.len() < inspect_limit {
        let next = if slow_body_timeout.is_zero() {
            stream.next().await
        } else {
            match tokio::time::timeout(slow_body_timeout, stream.next()).await {
                Ok(item) => item,
                Err(_) => return Err(StatusCode::REQUEST_TIMEOUT),
            }
        };

        match next {
            Some(Ok(chunk)) => {
                buf.extend_from_slice(&chunk);
            }
            Some(Err(_)) => return Err(StatusCode::BAD_REQUEST),
            None => {
                eof = true;
                break;
            }
        }
    }

    let sample = buf.freeze();
    if eof {
        let len = sample.len();
        Ok(SampledBody {
            sample,
            remaining: None,
            total_exact_len: Some(len),
        })
    } else {
        Ok(SampledBody {
            sample,
            remaining: Some(stream),
            total_exact_len: None,
        })
    }
}

fn should_sample_body(headers: &HeaderMap) -> bool {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let media_type = ct.split(';').next().unwrap_or("").trim();

    !(media_type.starts_with("multipart/")
        || media_type == "application/octet-stream"
        || media_type.starts_with("image/")
        || media_type.starts_with("video/")
        || media_type.starts_with("audio/")
        || media_type == "application/pdf"
        || media_type == "application/zip"
        || media_type == "application/gzip")
}

/// Forwards an HTTP or Server-Sent Events (`text/event-stream`) request to a managed process app
/// listening on `127.0.0.1:<port>`, streaming the response body with zero buffering.
#[allow(clippy::too_many_arguments)]
pub async fn proxy_http_request(
    client: &reqwest::Client,
    security: &SecurityService,
    observability: &Arc<ObservabilityState>,
    streams: &Arc<StreamingConnectionRegistry>,
    resolved: &ResolvedClientContext,
    route: &ResolvedRoute,
    outcome: SecurityPassOutcome,
    method: Method,
    req_headers: &HeaderMap,
    sampled_body: SampledBody,
    port: u16,
    tls_active: bool,
) -> Response {
    let start = Instant::now();
    let env_slug = route.environment.slug.as_str();
    let app_name = route.app.name.as_str();
    let upstream_url = format!("http://127.0.0.1:{port}{}", route.upstream_path_and_query);

    let reqwest_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, "unsupported HTTP method").into_response();
        }
    };

    let mut builder = client.request(reqwest_method, &upstream_url);

    // Copy safe incoming headers (stripping hop-by-hop and all untrusted forwarding headers).
    for (name, value) in req_headers {
        if is_stripped_request_header(name) {
            continue;
        }
        if let (Ok(r_name), Ok(r_val)) = (
            reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes()),
            reqwest::header::HeaderValue::from_bytes(value.as_bytes()),
        ) {
            builder = builder.header(r_name, r_val);
        }
    }

    // Inject canonical proxy headers + traceparent/tracestate.
    let injected =
        build_injected_proxy_headers(resolved, req_headers, tls_active, &route.forwarded_prefix);
    for (name, value) in &injected {
        if let (Ok(r_name), Ok(r_val)) = (
            reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes()),
            reqwest::header::HeaderValue::from_bytes(value.as_bytes()),
        ) {
            builder = builder.header(r_name, r_val);
        }
    }

    let request_bytes_approx = sampled_body.sample.len() as u64;
    if let Some(exact_len) = sampled_body.total_exact_len {
        if exact_len > 0 || !matches!(method, Method::GET | Method::HEAD) {
            builder = builder.body(sampled_body.sample);
        }
    } else if let Some(remaining) = sampled_body.remaining {
        let prefix = sampled_body.sample;
        let combined = if prefix.is_empty() {
            Box::pin(remaining.map(|r| r.map_err(|e| std::io::Error::other(e.to_string()))))
                as Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>
        } else {
            Box::pin(
                stream::once(async move { Ok::<Bytes, std::io::Error>(prefix) })
                    .chain(remaining.map(|r| r.map_err(|e| std::io::Error::other(e.to_string())))),
            )
        };
        builder = builder.body(reqwest::Body::wrap_stream(combined));
    }

    let upstream_resp = match builder.send().await {
        Ok(resp) => resp,
        Err(err) => {
            let elapsed = start.elapsed().as_secs_f64();
            let status = if err.is_timeout() {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            };
            observability.metrics.record_http_request(
                env_slug,
                app_name,
                route.route_kind,
                method.as_str(),
                status.as_u16(),
                elapsed,
                request_bytes_approx,
                0,
            );
            let req_id = Uuid::new_v4().to_string();
            let title = if status == StatusCode::GATEWAY_TIMEOUT {
                "Gateway Timeout"
            } else {
                "Bad Gateway"
            };
            let mut resp = security
                .render_error_response(
                    status,
                    Some(env_slug),
                    Some(app_name),
                    title,
                    "Upstream application is unavailable.",
                    &req_id,
                    None,
                    req_headers,
                )
                .await;
            apply_security_response_headers(resp.headers_mut(), &outcome);
            return resp;
        }
    };

    let ttfb_secs = start.elapsed().as_secs_f64();
    observability
        .metrics
        .record_proxy_upstream(env_slug, app_name, ProxyPhase::ttfb, ttfb_secs);

    let upstream_status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);

    let mut resp_headers = HeaderMap::new();
    for (name, value) in upstream_resp.headers() {
        if is_hop_by_hop_response_header(name.as_str()) {
            continue;
        }
        if outcome
            .strip_upstream_headers
            .iter()
            .any(|s| s.trim().eq_ignore_ascii_case(name.as_str()))
        {
            continue;
        }
        if let (Ok(a_name), Ok(a_val)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            resp_headers.append(a_name, a_val);
        }
    }

    if let Some(mut intercepted) = security
        .maybe_intercept_upstream_error(
            env_slug,
            app_name,
            upstream_status,
            req_headers,
            &resp_headers,
        )
        .await
    {
        apply_security_response_headers(intercepted.headers_mut(), &outcome);
        observability.metrics.record_http_request(
            env_slug,
            app_name,
            route.route_kind,
            method.as_str(),
            intercepted.status().as_u16(),
            start.elapsed().as_secs_f64(),
            request_bytes_approx,
            0,
        );
        return intercepted;
    }

    apply_security_response_headers(&mut resp_headers, &outcome);

    let is_sse = resp_headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

    if is_sse {
        // Ensure intermediate proxies/browsers never buffer or transform SSE frames.
        resp_headers
            .entry(header::CACHE_CONTROL)
            .or_insert_with(|| HeaderValue::from_static("no-cache"));
        resp_headers.insert(
            HeaderName::from_static("x-accel-buffering"),
            HeaderValue::from_static("no"),
        );
    }

    let reg = if is_sse {
        Some(streams.register(env_slug, app_name, port))
    } else {
        None
    };

    let raw_stream = upstream_resp.bytes_stream();
    let (done_tx, done_rx) = oneshot::channel::<u64>();

    // Spawn lightweight completion listener to record `total` proxy & HTTP metrics once the body finishes.
    let obs_clone = Arc::clone(observability);
    let env_owned = env_slug.to_owned();
    let app_owned = app_name.to_owned();
    let method_owned = method.as_str().to_owned();
    let route_kind = route.route_kind;
    let status_u16 = upstream_status.as_u16();
    tokio::spawn(async move {
        let resp_bytes = done_rx.await.unwrap_or(0);
        let total_secs = start.elapsed().as_secs_f64();
        obs_clone.metrics.record_proxy_upstream(
            &env_owned,
            &app_owned,
            ProxyPhase::total,
            total_secs,
        );
        obs_clone.metrics.record_http_request(
            &env_owned,
            &app_owned,
            route_kind,
            &method_owned,
            status_u16,
            total_secs,
            request_bytes_approx,
            resp_bytes,
        );
    });

    let body = if let Some(reg) = reg {
        let cancel_stream = CancellableByteStream::new(raw_stream, reg, done_tx);
        Body::from_stream(cancel_stream)
    } else {
        let counting_stream = CountingByteStream::new(raw_stream, done_tx);
        Body::from_stream(counting_stream)
    };

    let mut response = Response::new(body);
    *response.status_mut() = upstream_status;
    *response.headers_mut() = resp_headers;
    response
}

/// Applies `SecurityPassOutcome` response headers (security headers, CORS, rate limit headers)
/// and strips configured upstream headers from `headers`.
pub fn apply_security_response_headers(headers: &mut HeaderMap, outcome: &SecurityPassOutcome) {
    for strip_name in &outcome.strip_upstream_headers {
        let trimmed = strip_name.trim();
        if let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes()) {
            headers.remove(&name);
        }
    }
    for (name, value) in &outcome.response_headers {
        headers.insert(name.clone(), value.clone());
    }
}

/// Records HTTP request metrics for non-proxy routes (probes, status, static, admin, rejections).
pub fn record_non_proxy_metrics(
    observability: &ObservabilityState,
    env_slug: &str,
    app_name: &str,
    route_kind: RouteKind,
    method: &Method,
    status: StatusCode,
    elapsed: Duration,
) {
    observability.metrics.record_http_request(
        env_slug,
        app_name,
        route_kind,
        method.as_str(),
        status.as_u16(),
        elapsed.as_secs_f64(),
        0,
        0,
    );
}

fn is_stripped_request_header(name: &HeaderName) -> bool {
    let s = name.as_str();
    s.eq_ignore_ascii_case("host")
        || s.eq_ignore_ascii_case("connection")
        || s.eq_ignore_ascii_case("keep-alive")
        || s.eq_ignore_ascii_case("proxy-authenticate")
        || s.eq_ignore_ascii_case("proxy-authorization")
        || s.eq_ignore_ascii_case("te")
        || s.eq_ignore_ascii_case("trailers")
        || s.eq_ignore_ascii_case("transfer-encoding")
        || s.eq_ignore_ascii_case("upgrade")
        || s.eq_ignore_ascii_case("content-length")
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

fn is_hop_by_hop_response_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-authenticate")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailers")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("upgrade")
}

fn insert_str(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let (Ok(n), Ok(v)) = (
        HeaderName::from_bytes(name.as_bytes()),
        HeaderValue::from_str(value),
    ) {
        headers.insert(n, v);
    }
}

struct CountingByteStream<S> {
    inner: Pin<Box<S>>,
    bytes_sent: u64,
    done_tx: Option<oneshot::Sender<u64>>,
}

impl<S> CountingByteStream<S> {
    fn new(inner: S, done_tx: oneshot::Sender<u64>) -> Self {
        Self {
            inner: Box::pin(inner),
            bytes_sent: 0,
            done_tx: Some(done_tx),
        }
    }
}

impl<S> Drop for CountingByteStream<S> {
    fn drop(&mut self) {
        if let Some(tx) = self.done_tx.take() {
            let _ = tx.send(self.bytes_sent);
        }
    }
}

impl<S> Stream for CountingByteStream<S>
where
    S: Stream<Item = Result<Bytes, reqwest::Error>>,
{
    type Item = Result<Bytes, reqwest::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                self.bytes_sent = self.bytes_sent.saturating_add(chunk.len() as u64);
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(err))) => {
                if let Some(tx) = self.done_tx.take() {
                    let _ = tx.send(self.bytes_sent);
                }
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                if let Some(tx) = self.done_tx.take() {
                    let _ = tx.send(self.bytes_sent);
                }
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

struct CancellableByteStream<S> {
    inner: Pin<Box<S>>,
    close_fut: Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
    _reg: StreamRegistration,
    bytes_sent: u64,
    done_tx: Option<oneshot::Sender<u64>>,
}

impl<S> CancellableByteStream<S> {
    fn new(inner: S, reg: StreamRegistration, done_tx: oneshot::Sender<u64>) -> Self {
        // Move `reg`'s wait future by keeping a channel? Actually `StreamRegistration` owns `rx`
        // AND unregisters on drop! So let's keep `_reg` in a separate Arc or split? Wait:
        // `reg.wait_for_close()` borrows `&mut reg`. Instead of moving `reg` into the future, let's
        // spawn a small helper or expose a `clone_rx()` on `StreamRegistration`!
        let rx = reg.subscribe_close();
        let close_fut = Box::pin(async move {
            let mut rx = rx;
            while !*rx.borrow() {
                if rx.changed().await.is_err() {
                    return;
                }
            }
        });
        Self {
            inner: Box::pin(inner),
            close_fut,
            _reg: reg,
            bytes_sent: 0,
            done_tx: Some(done_tx),
        }
    }
}

impl<S> Drop for CancellableByteStream<S> {
    fn drop(&mut self) {
        if let Some(tx) = self.done_tx.take() {
            let _ = tx.send(self.bytes_sent);
        }
    }
}

impl<S> Stream for CancellableByteStream<S>
where
    S: Stream<Item = Result<Bytes, reqwest::Error>>,
{
    type Item = Result<Bytes, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.close_fut.as_mut().poll(cx).is_ready() {
            if let Some(tx) = self.done_tx.take() {
                let _ = tx.send(self.bytes_sent);
            }
            return Poll::Ready(None);
        }

        match self.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                self.bytes_sent = self.bytes_sent.saturating_add(chunk.len() as u64);
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(_))) | Poll::Ready(None) => {
                if let Some(tx) = self.done_tx.take() {
                    let _ = tx.send(self.bytes_sent);
                }
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
