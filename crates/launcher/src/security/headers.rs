use axum::body::Body;
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use serde::{Deserialize, Serialize};

/// Configurable security response headers applied to proxied responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityHeadersConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// `Strict-Transport-Security` value; emitted ONLY when `tls_active == true`.
    #[serde(default = "default_hsts")]
    pub strict_transport_security: Option<String>,
    #[serde(default = "default_nosniff")]
    pub x_content_type_options: Option<String>,
    #[serde(default = "default_x_frame_options")]
    pub x_frame_options: Option<String>,
    #[serde(default)]
    pub content_security_policy: Option<String>,
    #[serde(default = "default_referrer_policy")]
    pub referrer_policy: Option<String>,
    #[serde(default)]
    pub permissions_policy: Option<String>,
    #[serde(default = "default_strip_upstream_headers")]
    pub strip_upstream_headers: Vec<String>,
}

impl Default for SecurityHeadersConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            strict_transport_security: default_hsts(),
            x_content_type_options: default_nosniff(),
            x_frame_options: default_x_frame_options(),
            content_security_policy: None,
            referrer_policy: default_referrer_policy(),
            permissions_policy: None,
            strip_upstream_headers: default_strip_upstream_headers(),
        }
    }
}

/// Per-app / per-env CORS policy configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorsPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default = "default_cors_methods")]
    pub allowed_methods: Vec<String>,
    #[serde(default = "default_cors_headers")]
    pub allowed_headers: Vec<String>,
    #[serde(default)]
    pub exposed_headers: Vec<String>,
    #[serde(default)]
    pub allow_credentials: bool,
    #[serde(default = "default_cors_max_age")]
    pub max_age_seconds: u64,
}

/// Combined headers + CORS policy rule payload.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeadersAndCorsConfig {
    #[serde(default)]
    pub security_headers: SecurityHeadersConfig,
    #[serde(default)]
    pub cors: CorsPolicy,
}

pub struct ComputedHeadersOutcome {
    pub response_headers: HeaderMap,
    pub strip_upstream_headers: Vec<String>,
    pub preflight_response: Option<Response>,
}

/// Builds response security headers + CORS headers and handles `OPTIONS` preflight requests.
pub fn evaluate_headers_and_cors(
    policy: &HeadersAndCorsConfig,
    method: &Method,
    req_headers: &HeaderMap,
    tls_active: bool,
) -> ComputedHeadersOutcome {
    let mut out_headers = HeaderMap::new();

    if policy.security_headers.enabled {
        let sh = &policy.security_headers;
        if tls_active
            && let Some(hsts) = sh.strict_transport_security.as_deref()
            && !hsts.trim().is_empty()
        {
            insert_header(
                &mut out_headers,
                header::STRICT_TRANSPORT_SECURITY,
                hsts.trim(),
            );
        }
        if let Some(nosniff) = sh.x_content_type_options.as_deref()
            && !nosniff.trim().is_empty()
        {
            insert_header(
                &mut out_headers,
                header::X_CONTENT_TYPE_OPTIONS,
                nosniff.trim(),
            );
        }
        if let Some(xfo) = sh.x_frame_options.as_deref()
            && !xfo.trim().is_empty()
        {
            insert_header(&mut out_headers, header::X_FRAME_OPTIONS, xfo.trim());
        }
        if let Some(csp) = sh.content_security_policy.as_deref()
            && !csp.trim().is_empty()
        {
            insert_header(
                &mut out_headers,
                header::CONTENT_SECURITY_POLICY,
                csp.trim(),
            );
        }
        if let Some(rp) = sh.referrer_policy.as_deref()
            && !rp.trim().is_empty()
        {
            insert_header(&mut out_headers, header::REFERRER_POLICY, rp.trim());
        }
        if let Some(pp) = sh.permissions_policy.as_deref()
            && !pp.trim().is_empty()
            && let Ok(name) = HeaderName::from_bytes(b"permissions-policy")
        {
            insert_header(&mut out_headers, name, pp.trim());
        }
    }

    let mut preflight_response = None;
    if policy.cors.enabled
        && let Some(origin) = req_headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && let Some(allow_origin) = match_cors_origin(&policy.cors, origin)
    {
        insert_header(
            &mut out_headers,
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            &allow_origin,
        );
        if allow_origin != "*" {
            insert_header(&mut out_headers, header::VARY, "Origin");
        }
        if policy.cors.allow_credentials && allow_origin != "*" {
            insert_header(
                &mut out_headers,
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                "true",
            );
        }
        if !policy.cors.exposed_headers.is_empty() {
            let exposed = policy.cors.exposed_headers.join(", ");
            insert_header(
                &mut out_headers,
                header::ACCESS_CONTROL_EXPOSE_HEADERS,
                &exposed,
            );
        }

        if method == Method::OPTIONS
            && req_headers.contains_key(header::ACCESS_CONTROL_REQUEST_METHOD)
        {
            let mut preflight_headers = out_headers.clone();
            if !policy.cors.allowed_methods.is_empty() {
                insert_header(
                    &mut preflight_headers,
                    header::ACCESS_CONTROL_ALLOW_METHODS,
                    &policy.cors.allowed_methods.join(", "),
                );
            }
            if !policy.cors.allowed_headers.is_empty() {
                insert_header(
                    &mut preflight_headers,
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    &policy.cors.allowed_headers.join(", "),
                );
            }
            insert_header(
                &mut preflight_headers,
                header::ACCESS_CONTROL_MAX_AGE,
                &policy.cors.max_age_seconds.to_string(),
            );
            let mut resp = Response::new(Body::empty());
            *resp.status_mut() = StatusCode::NO_CONTENT;
            *resp.headers_mut() = preflight_headers;
            preflight_response = Some(resp);
        }
    }

    ComputedHeadersOutcome {
        response_headers: out_headers,
        strip_upstream_headers: policy.security_headers.strip_upstream_headers.clone(),
        preflight_response,
    }
}

fn match_cors_origin(cors: &CorsPolicy, origin: &str) -> Option<String> {
    let origin_lower = origin.to_ascii_lowercase();
    for allowed in &cors.allowed_origins {
        let trimmed = allowed.trim();
        if trimmed == "*" {
            if cors.allow_credentials {
                return Some(origin.to_owned());
            }
            return Some("*".to_owned());
        }
        if trimmed.eq_ignore_ascii_case(&origin_lower) {
            return Some(origin.to_owned());
        }
    }
    None
}

fn insert_header(headers: &mut HeaderMap, name: HeaderName, value: &str) {
    if let Ok(val) = HeaderValue::from_str(value) {
        headers.insert(name, val);
    }
}

fn default_true() -> bool {
    true
}

fn default_hsts() -> Option<String> {
    Some("max-age=31536000; includeSubDomains".to_owned())
}

fn default_nosniff() -> Option<String> {
    Some("nosniff".to_owned())
}

fn default_x_frame_options() -> Option<String> {
    Some("SAMEORIGIN".to_owned())
}

fn default_referrer_policy() -> Option<String> {
    Some("strict-origin-when-cross-origin".to_owned())
}

fn default_strip_upstream_headers() -> Vec<String> {
    vec!["server".to_owned(), "x-powered-by".to_owned()]
}

fn default_cors_methods() -> Vec<String> {
    vec![
        "GET".to_owned(),
        "HEAD".to_owned(),
        "POST".to_owned(),
        "PUT".to_owned(),
        "PATCH".to_owned(),
        "DELETE".to_owned(),
        "OPTIONS".to_owned(),
    ]
}

fn default_cors_headers() -> Vec<String> {
    vec![
        "Authorization".to_owned(),
        "Content-Type".to_owned(),
        "X-Requested-With".to_owned(),
    ]
}

fn default_cors_max_age() -> u64 {
    600
}
