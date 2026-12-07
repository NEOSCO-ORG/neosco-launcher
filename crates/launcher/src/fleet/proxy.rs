use axum::body::Body;
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;

use crate::contracts::api_error::ApiError;
use crate::crypto::MasterKey;
use crate::state::StateStore;

use super::FleetError;
use super::hub::{
    DecryptedFleetNode, build_node_http_client, load_decrypted_fleet_node, validate_spoke_url,
};
use super::relay::sanitize_hub_label;

pub const RELAY_CHAINING_FORBIDDEN_CODE: &str = "RELAY_CHAINING_FORBIDDEN";
pub const RELAY_HUB_HEADER: &str = "X-Neosco-Relay-Hub";

/// Returns `true` when `path` targets any `/fleet` or `/fleet/*` management endpoint.
pub fn is_fleet_route_path(path: &str) -> bool {
    let trimmed = path.trim();
    if let Some(rest) = trimmed.strip_prefix("/neosco-launcher/api/v1") {
        return rest == "/fleet" || rest.starts_with("/fleet/");
    }
    trimmed == "/fleet" || trimmed.starts_with("/fleet/")
}

/// Depth-1 anti-chaining guard: rejects any `/fleet/*` call made by an already
/// relay-authenticated caller (`403 FORBIDDEN`, code `RELAY_CHAINING_FORBIDDEN`).
pub fn enforce_relay_depth_one(is_relay_authenticated: bool) -> Result<(), ApiError> {
    if is_relay_authenticated {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            RELAY_CHAINING_FORBIDDEN_CODE,
            "Relay chaining is forbidden: relay-authenticated callers cannot invoke /fleet/* routes.",
        ));
    }
    Ok(())
}

/// Path-aware wrapper around [`enforce_relay_depth_one`] for Axum route guards / middleware.
pub fn enforce_relay_depth_one_for_path(
    is_relay_authenticated: bool,
    path: &str,
) -> Result<(), Response> {
    if is_relay_authenticated && is_fleet_route_path(path) {
        return Err(enforce_relay_depth_one(true)
            .expect_err("relay chaining error")
            .into_response());
    }
    Ok(())
}

/// Server-side hub -> spoke forwarder supporting regular JSON/binary responses and unbuffered SSE
/// (`text/event-stream`) streams.
#[allow(clippy::too_many_arguments)]
pub async fn proxy_to_spoke_node(
    store: &StateStore,
    master_key: &MasterKey,
    node_id: &str,
    subpath: &str,
    method: Method,
    query: Option<&str>,
    req_headers: &HeaderMap,
    body: Body,
    caller_is_relay: bool,
    hub_label: Option<&str>,
    no_proxy: bool,
) -> Response {
    if let Err(api_err) = enforce_relay_depth_one(caller_is_relay) {
        return api_err.into_response();
    }

    let node = match load_decrypted_fleet_node(store, master_key, node_id).await {
        Ok(n) => n,
        Err(FleetError::NotFound(missing)) => {
            return ApiError::new(
                StatusCode::NOT_FOUND,
                "FLEET_NODE_NOT_FOUND",
                format!("fleet node '{missing}' not found"),
            )
            .into_response();
        }
        Err(err) => {
            return ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "FLEET_NODE_LOAD_FAILED",
                format!("failed to load fleet node: {err}"),
            )
            .into_response();
        }
    };

    // No total request timeout so long-lived SSE streams remain open cleanly.
    let client = match build_node_http_client(node.ca_pem.as_deref(), no_proxy, None) {
        Ok(c) => c,
        Err(err) => {
            return ApiError::new(
                StatusCode::BAD_REQUEST,
                "FLEET_CLIENT_CONFIG_ERROR",
                err.to_string(),
            )
            .into_response();
        }
    };

    proxy_with_client(
        &client,
        &node,
        subpath,
        method,
        query,
        req_headers,
        body,
        caller_is_relay,
        hub_label,
    )
    .await
}

/// Proxies an HTTP or SSE request to `node` using an already-built `reqwest::Client`.
#[allow(clippy::too_many_arguments)]
pub async fn proxy_with_client(
    client: &reqwest::Client,
    node: &DecryptedFleetNode,
    subpath: &str,
    method: Method,
    query: Option<&str>,
    req_headers: &HeaderMap,
    body: Body,
    caller_is_relay: bool,
    hub_label: Option<&str>,
) -> Response {
    if let Err(api_err) = enforce_relay_depth_one(caller_is_relay) {
        return api_err.into_response();
    }

    let base_url = match validate_spoke_url(&node.url, node.allow_insecure_http) {
        Ok(u) => u,
        Err(err) => {
            return ApiError::new(
                StatusCode::BAD_REQUEST,
                "INVALID_SPOKE_URL",
                err.to_string(),
            )
            .into_response();
        }
    };

    let target_url = build_spoke_api_url(&base_url, subpath, query);
    let reqwest_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            return ApiError::new(
                StatusCode::BAD_REQUEST,
                "UNSUPPORTED_HTTP_METHOD",
                "unsupported HTTP method",
            )
            .into_response();
        }
    };

    let mut builder = client.request(reqwest_method, &target_url);

    for (name, value) in req_headers {
        if is_stripped_request_header(name.as_str()) {
            continue;
        }
        if let (Ok(r_name), Ok(r_val)) = (
            reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes()),
            reqwest::header::HeaderValue::from_bytes(value.as_bytes()),
        ) {
            builder = builder.header(r_name, r_val);
        }
    }

    let effective_hub_label = sanitize_hub_label(hub_label.unwrap_or("hub"));
    builder = builder
        .bearer_auth(&node.relay_token)
        .header(RELAY_HUB_HEADER, &effective_hub_label);

    if !matches!(method, Method::GET | Method::HEAD) {
        let stream = body
            .into_data_stream()
            .map(|res| res.map_err(|e| std::io::Error::other(e.to_string())));
        builder = builder.body(reqwest::Body::wrap_stream(stream));
    }

    let upstream_resp = match builder.send().await {
        Ok(resp) => resp,
        Err(err) => {
            let (status, code, msg) = if err.is_timeout() {
                (
                    StatusCode::GATEWAY_TIMEOUT,
                    "RELAY_UPSTREAM_TIMEOUT",
                    format!("timed out waiting for remote node '{}'", node.display_name),
                )
            } else {
                (
                    StatusCode::BAD_GATEWAY,
                    "RELAY_UPSTREAM_UNREACHABLE",
                    format!("failed to reach remote node '{}'", node.display_name),
                )
            };
            return ApiError::new(status, code, msg).into_response();
        }
    };

    let upstream_status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);

    let mut resp_headers = HeaderMap::new();
    for (name, value) in upstream_resp.headers() {
        if is_hop_by_hop_header(name.as_str()) {
            continue;
        }
        if let (Ok(a_name), Ok(a_val)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            resp_headers.append(a_name, a_val);
        }
    }

    let is_sse = resp_headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

    if is_sse {
        resp_headers
            .entry(header::CACHE_CONTROL)
            .or_insert_with(|| HeaderValue::from_static("no-cache"));
        resp_headers.insert(
            HeaderName::from_static("x-accel-buffering"),
            HeaderValue::from_static("no"),
        );
    }

    let body_stream = upstream_resp.bytes_stream();
    let mut response = Response::new(Body::from_stream(body_stream));
    *response.status_mut() = upstream_status;
    *response.headers_mut() = resp_headers;
    response
}

pub(crate) fn build_spoke_api_url(base_url: &str, subpath: &str, query: Option<&str>) -> String {
    let base = base_url.trim_end_matches('/');
    let trimmed_sub = subpath.trim_start_matches('/');
    let mut url = if trimmed_sub.is_empty() {
        format!("{base}/neosco-launcher/api/v1/")
    } else {
        format!("{base}/neosco-launcher/api/v1/{trimmed_sub}")
    };
    if let Some(q) = query.filter(|s| !s.is_empty()) {
        url.push('?');
        url.push_str(q);
    }
    url
}

fn is_hop_by_hop_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-authenticate")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailers")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("upgrade")
}

fn is_stripped_request_header(name: &str) -> bool {
    is_hop_by_hop_header(name)
        || name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("x-neosco-admin-token")
        || name.eq_ignore_ascii_case("x-neosco-relay-hub")
}
