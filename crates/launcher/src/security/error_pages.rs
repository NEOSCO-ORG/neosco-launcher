use std::collections::HashMap;
use std::sync::RwLock;

use axum::body::Body;
use axum::http::header::{
    ACCEPT, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, RETRY_AFTER, VARY,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::state::now_utc_rfc3339;

use super::SecurityError;

const ERROR_PAGE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Negotiated response content format following §4 Maintenance priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegotiatedFormat {
    Html,
    Json,
    Xml,
}

/// Scope level for a hierarchical custom error page template.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ErrorPageScope {
    Global,
    Environment,
    App,
}

impl ErrorPageScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Environment => "environment",
            Self::App => "app",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, SecurityError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "global" => Ok(Self::Global),
            "environment" => Ok(Self::Environment),
            "app" => Ok(Self::App),
            other => Err(SecurityError::InvalidConfig(format!(
                "invalid error page scope '{other}'"
            ))),
        }
    }
}

/// Persisted custom error page template record (`security_error_pages` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorPageTemplate {
    pub id: String,
    pub scope: ErrorPageScope,
    /// `"*"` for global, `<env_slug>` for environment, `"<env_slug>/<app_name>"` for app.
    pub target: String,
    pub status_code: u16,
    pub template_html: String,
    pub updated_at: String,
}

/// Opt-in per-app upstream error page interception settings (`enabled: false` by default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamErrorInterceptConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_intercept_statuses")]
    pub statuses: Vec<u16>,
    #[serde(default = "default_true")]
    pub html_only: bool,
}

impl Default for UpstreamErrorInterceptConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            statuses: default_intercept_statuses(),
            html_only: true,
        }
    }
}

/// In-memory cache of hierarchical error page templates backed by `security_error_pages`.
#[derive(Debug, Default)]
pub struct ErrorPageStore {
    templates: RwLock<HashMap<(ErrorPageScope, String, u16), ErrorPageTemplate>>,
}

impl ErrorPageStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn load_from_pool(&self, pool: &SqlitePool) -> Result<usize, SecurityError> {
        let rows = sqlx::query(
            "SELECT id, scope, target, status_code, template_html, updated_at FROM security_error_pages",
        )
        .fetch_all(pool)
        .await?;

        let mut map = HashMap::new();
        for row in rows {
            let scope_str: String = row.try_get("scope")?;
            let Ok(scope) = ErrorPageScope::parse(&scope_str) else {
                continue;
            };
            let target: String = row.try_get("target")?;
            let status_raw: i64 = row.try_get("status_code")?;
            let Ok(status_code) = u16::try_from(status_raw) else {
                continue;
            };
            let tpl = ErrorPageTemplate {
                id: row.try_get("id")?,
                scope,
                target: target.clone(),
                status_code,
                template_html: row.try_get("template_html")?,
                updated_at: row.try_get("updated_at")?,
            };
            map.insert((scope, target, status_code), tpl);
        }

        let count = map.len();
        if let Ok(mut guard) = self.templates.write() {
            *guard = map;
        }
        Ok(count)
    }

    pub async fn upsert_template(
        &self,
        pool: Option<&SqlitePool>,
        scope: ErrorPageScope,
        target: &str,
        status_code: u16,
        template_html: &str,
    ) -> Result<ErrorPageTemplate, SecurityError> {
        let normalized_target = match scope {
            ErrorPageScope::Global => "*".to_owned(),
            _ => target.trim().to_owned(),
        };
        let now = now_utc_rfc3339();
        let id = Uuid::new_v4().to_string();

        if let Some(pool) = pool {
            sqlx::query(
                "INSERT INTO security_error_pages (id, scope, target, status_code, template_html, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(scope, target, status_code) DO UPDATE SET \
                   template_html = excluded.template_html, \
                   updated_at = excluded.updated_at",
            )
            .bind(&id)
            .bind(scope.as_str())
            .bind(&normalized_target)
            .bind(i64::from(status_code))
            .bind(template_html)
            .bind(&now)
            .execute(pool)
            .await?;
        }

        let tpl = ErrorPageTemplate {
            id,
            scope,
            target: normalized_target.clone(),
            status_code,
            template_html: template_html.to_owned(),
            updated_at: now,
        };
        if let Ok(mut guard) = self.templates.write() {
            guard.insert((scope, normalized_target, status_code), tpl.clone());
        }
        Ok(tpl)
    }

    pub async fn delete_template(
        &self,
        pool: Option<&SqlitePool>,
        scope: ErrorPageScope,
        target: &str,
        status_code: u16,
    ) -> Result<bool, SecurityError> {
        let normalized_target = match scope {
            ErrorPageScope::Global => "*".to_owned(),
            _ => target.trim().to_owned(),
        };
        if let Some(pool) = pool {
            sqlx::query(
                "DELETE FROM security_error_pages WHERE scope = ? AND target = ? AND status_code = ?",
            )
            .bind(scope.as_str())
            .bind(&normalized_target)
            .bind(i64::from(status_code))
            .execute(pool)
            .await?;
        }
        let mut removed = false;
        if let Ok(mut guard) = self.templates.write() {
            removed = guard
                .remove(&(scope, normalized_target, status_code))
                .is_some();
        }
        Ok(removed)
    }

    pub fn list_templates(&self) -> Vec<ErrorPageTemplate> {
        let Ok(guard) = self.templates.read() else {
            return Vec::new();
        };
        guard.values().cloned().collect()
    }

    /// Resolves template using hierarchical precedence: `app` -> `environment` -> `global`.
    pub fn resolve_template(
        &self,
        status_code: u16,
        env_slug: Option<&str>,
        app_name: Option<&str>,
    ) -> Option<String> {
        let guard = self.templates.read().ok()?;
        if let (Some(env), Some(app)) = (env_slug, app_name)
            && let Some(tpl) =
                guard.get(&(ErrorPageScope::App, format!("{env}/{app}"), status_code))
        {
            return Some(tpl.template_html.clone());
        }
        if let Some(env) = env_slug
            && let Some(tpl) =
                guard.get(&(ErrorPageScope::Environment, env.to_owned(), status_code))
        {
            return Some(tpl.template_html.clone());
        }
        if let Some(tpl) = guard.get(&(ErrorPageScope::Global, "*".to_owned(), status_code)) {
            return Some(tpl.template_html.clone());
        }
        None
    }

    /// Renders an error response using content negotiation (`HTML | JSON | XML`) and safe static
    /// placeholder replacement with strict CSP.
    #[allow(clippy::too_many_arguments)]
    pub fn render_error_response(
        &self,
        status: StatusCode,
        env_slug: Option<&str>,
        app_name: Option<&str>,
        title: &str,
        message: &str,
        request_id: &str,
        retry_after: Option<u64>,
        req_headers: &HeaderMap,
        path_and_query: Option<&str>,
        is_head: bool,
    ) -> Response {
        let format = negotiate_format(path_and_query, req_headers);
        let status_u16 = status.as_u16();
        let env_str = env_slug.unwrap_or("");
        let app_str = app_name.unwrap_or("");
        let retry_str = retry_after.map(|s| s.to_string()).unwrap_or_default();

        let mut headers = HeaderMap::new();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(VARY, HeaderValue::from_static("Accept, Content-Type"));
        if let Some(secs) = retry_after
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            headers.insert(RETRY_AFTER, val);
        }

        let body_bytes: Vec<u8> = match format {
            NegotiatedFormat::Json => {
                headers.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/json; charset=utf-8"),
                );
                let payload = serde_json::json!({
                    "code": status_code_slug(status_u16),
                    "status": status_u16,
                    "title": title,
                    "message": message,
                    "requestId": request_id,
                    "environment": env_slug,
                    "app": app_name,
                    "retryAfter": retry_after,
                });
                serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec())
            }
            NegotiatedFormat::Xml => {
                headers.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/xml; charset=utf-8"),
                );
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                    <error>\
                      <status>{status_u16}</status>\
                      <title>{}</title>\
                      <message>{}</message>\
                      <requestId>{}</requestId>\
                      <environment>{}</environment>\
                      <app>{}</app>\
                      <retryAfter>{}</retryAfter>\
                    </error>",
                    escape_xml_html(title),
                    escape_xml_html(message),
                    escape_xml_html(request_id),
                    escape_xml_html(env_str),
                    escape_xml_html(app_str),
                    escape_xml_html(&retry_str),
                )
                .into_bytes()
            }
            NegotiatedFormat::Html => {
                headers.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                headers.insert(
                    CONTENT_SECURITY_POLICY,
                    HeaderValue::from_static(ERROR_PAGE_CSP),
                );
                let template = self
                    .resolve_template(status_u16, env_slug, app_name)
                    .unwrap_or_else(|| DEFAULT_ERROR_HTML_TEMPLATE.to_owned());
                render_static_placeholders(
                    &template, status_u16, title, message, request_id, env_str, app_str, &retry_str,
                )
                .into_bytes()
            }
        };

        let body = if is_head {
            Body::empty()
        } else {
            Body::from(body_bytes)
        };
        let mut resp = Response::new(body);
        *resp.status_mut() = status;
        *resp.headers_mut() = headers;
        resp
    }

    /// Renders a §4 Maintenance `503 Service Unavailable` response with full content negotiation.
    #[allow(clippy::too_many_arguments)]
    pub fn render_maintenance_response(
        &self,
        scope: Option<&str>,
        env_slug: Option<&str>,
        app_name: Option<&str>,
        message: Option<&str>,
        retry_after: Option<u64>,
        request_id: &str,
        req_headers: &HeaderMap,
        path_and_query: Option<&str>,
        is_head: bool,
    ) -> Response {
        let format = negotiate_format(path_and_query, req_headers);
        let retry_secs = retry_after.unwrap_or(300);
        let scope_val = scope.unwrap_or("application");
        let msg = message.unwrap_or("Service is temporarily under maintenance.");

        let mut headers = HeaderMap::new();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(VARY, HeaderValue::from_static("Accept, Content-Type"));
        if let Ok(val) = HeaderValue::from_str(&retry_secs.to_string()) {
            headers.insert(RETRY_AFTER, val);
        }
        if let Ok(name) = HeaderName::from_bytes(b"x-neosco-maintenance") {
            headers.insert(name, HeaderValue::from_static("1"));
        }
        if let Ok(name) = HeaderName::from_bytes(b"x-neosco-maintenance-scope")
            && let Ok(val) = HeaderValue::from_str(scope_val)
        {
            headers.insert(name, val);
        }

        let body_bytes: Vec<u8> = match format {
            NegotiatedFormat::Json => {
                headers.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/json; charset=utf-8"),
                );
                let payload = serde_json::json!({
                    "code": "maintenance",
                    "message": msg,
                    "environment": env_slug,
                    "app": app_name,
                    "retryAfter": retry_secs,
                    "statusUrl": "/neosco-launcher/status",
                    "requestId": request_id,
                });
                serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec())
            }
            NegotiatedFormat::Xml => {
                headers.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/xml; charset=utf-8"),
                );
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                    <maintenance>\
                      <code>maintenance</code>\
                      <message>{}</message>\
                      <environment>{}</environment>\
                      <app>{}</app>\
                      <retryAfter>{retry_secs}</retryAfter>\
                      <statusUrl>/neosco-launcher/status</statusUrl>\
                      <requestId>{}</requestId>\
                    </maintenance>",
                    escape_xml_html(msg),
                    escape_xml_html(env_slug.unwrap_or("")),
                    escape_xml_html(app_name.unwrap_or("")),
                    escape_xml_html(request_id),
                )
                .into_bytes()
            }
            NegotiatedFormat::Html => {
                headers.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                headers.insert(
                    CONTENT_SECURITY_POLICY,
                    HeaderValue::from_static(ERROR_PAGE_CSP),
                );
                let template = self
                    .resolve_template(503, env_slug, app_name)
                    .unwrap_or_else(|| DEFAULT_ERROR_HTML_TEMPLATE.to_owned());
                render_static_placeholders(
                    &template,
                    503,
                    "Scheduled Maintenance",
                    msg,
                    request_id,
                    env_slug.unwrap_or(""),
                    app_name.unwrap_or(""),
                    &retry_secs.to_string(),
                )
                .into_bytes()
            }
        };

        let body = if is_head {
            Body::empty()
        } else {
            Body::from(body_bytes)
        };
        let mut resp = Response::new(body);
        *resp.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
        *resp.headers_mut() = headers;
        resp
    }

    /// Evaluates opt-in upstream error interception. Never intercepts JSON/API payloads when
    /// `html_only` is enabled (the default).
    pub fn maybe_intercept_upstream_error(
        &self,
        policy: &UpstreamErrorInterceptConfig,
        env_slug: &str,
        app_name: &str,
        status: StatusCode,
        req_headers: &HeaderMap,
        resp_headers: &HeaderMap,
    ) -> Option<Response> {
        if !policy.enabled {
            return None;
        }
        let code = status.as_u16();
        if !policy.statuses.contains(&code) {
            return None;
        }

        if policy.html_only {
            let resp_ct = resp_headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            let resp_media = resp_ct.split(';').next().unwrap_or("").trim();
            if !resp_media.is_empty()
                && resp_media != "text/html"
                && resp_media != "application/xhtml+xml"
            {
                return None;
            }
            if negotiate_format(None, req_headers) != NegotiatedFormat::Html {
                return None;
            }
        }

        let title = status.canonical_reason().unwrap_or("Upstream Error");
        let message = format!("The upstream application returned HTTP {code}.");
        let request_id = Uuid::new_v4().to_string();
        Some(self.render_error_response(
            status,
            Some(env_slug),
            Some(app_name),
            title,
            &message,
            &request_id,
            None,
            req_headers,
            None,
            false,
        ))
    }
}

/// Content negotiation matching §4 Maintenance priority:
/// 1. `?format=json|xml|html`
/// 2. `.json` / `.xml` path suffix
/// 3. `Accept` quality values, including `+json` / `+xml`
/// 4. request `Content-Type`
/// 5. `X-Requested-With: XMLHttpRequest`
/// 6. HTML
pub fn negotiate_format(path_and_query: Option<&str>, headers: &HeaderMap) -> NegotiatedFormat {
    if let Some(pq) = path_and_query {
        let (path, query) = pq.split_once('?').unwrap_or((pq, ""));
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k.eq_ignore_ascii_case("format")
            {
                match v.trim().to_ascii_lowercase().as_str() {
                    "json" => return NegotiatedFormat::Json,
                    "xml" => return NegotiatedFormat::Xml,
                    "html" => return NegotiatedFormat::Html,
                    _ => {}
                }
            }
        }
        let path_lower = path.to_ascii_lowercase();
        if path_lower.ends_with(".json") {
            return NegotiatedFormat::Json;
        }
        if path_lower.ends_with(".xml") {
            return NegotiatedFormat::Xml;
        }
    }

    if let Some(accept) = headers.get(ACCEPT).and_then(|v| v.to_str().ok())
        && let Some(fmt) = parse_accept_header(accept)
    {
        return fmt;
    }

    if let Some(ct) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
        let media = ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if media == "application/json" || media.ends_with("+json") {
            return NegotiatedFormat::Json;
        }
        if media == "application/xml" || media == "text/xml" || media.ends_with("+xml") {
            return NegotiatedFormat::Xml;
        }
    }

    if headers
        .get("x-requested-with")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("XMLHttpRequest"))
    {
        return NegotiatedFormat::Json;
    }

    NegotiatedFormat::Html
}

fn parse_accept_header(accept: &str) -> Option<NegotiatedFormat> {
    let mut best: Option<(f32, usize, NegotiatedFormat)> = None;

    for (idx, item) in accept.split(',').enumerate() {
        let mut parts = item.split(';');
        let media = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        if media.is_empty() {
            continue;
        }
        let mut q = 1.0_f32;
        for param in parts {
            let p = param.trim();
            if let Some(qval) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q="))
                && let Ok(parsed) = qval.trim().parse::<f32>()
            {
                q = parsed;
            }
        }
        if q <= 0.0 {
            continue;
        }

        let candidate = if media == "application/json" || media.ends_with("+json") {
            Some(NegotiatedFormat::Json)
        } else if media == "application/xml" || media == "text/xml" || media.ends_with("+xml") {
            Some(NegotiatedFormat::Xml)
        } else if media == "text/html" || media == "application/xhtml+xml" {
            Some(NegotiatedFormat::Html)
        } else {
            None
        };

        if let Some(fmt) = candidate {
            let replace = match best {
                None => true,
                Some((best_q, best_idx, _)) => q > best_q || (q == best_q && idx < best_idx),
            };
            if replace {
                best = Some((q, idx, fmt));
            }
        }
    }

    best.map(|(_, _, fmt)| fmt)
}

#[allow(clippy::too_many_arguments)]
fn render_static_placeholders(
    template: &str,
    status: u16,
    title: &str,
    message: &str,
    request_id: &str,
    environment: &str,
    app: &str,
    retry_after: &str,
) -> String {
    template
        .replace("{{status}}", &status.to_string())
        .replace("{{title}}", &escape_xml_html(title))
        .replace("{{message}}", &escape_xml_html(message))
        .replace("{{requestId}}", &escape_xml_html(request_id))
        .replace("{{environment}}", &escape_xml_html(environment))
        .replace("{{app}}", &escape_xml_html(app))
        .replace("{{retryAfter}}", &escape_xml_html(retry_after))
}

fn escape_xml_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Placeholders substituted (HTML-escaped) into custom error page templates.
pub const ERROR_TEMPLATE_PLACEHOLDERS: &[&str] = &[
    "{{status}}",
    "{{title}}",
    "{{message}}",
    "{{requestId}}",
    "{{environment}}",
    "{{app}}",
    "{{retryAfter}}",
];

/// Status codes the launcher itself can generate (and therefore render with a template).
pub const TEMPLATABLE_STATUS_CODES: &[u16] =
    &[400, 403, 404, 405, 413, 414, 429, 431, 500, 502, 503, 504];

fn status_code_slug(status: u16) -> &'static str {
    match status {
        400 => "bad_request",
        403 => "forbidden",
        404 => "not_found",
        405 => "method_not_allowed",
        413 => "payload_too_large",
        414 => "uri_too_long",
        429 => "rate_limited",
        431 => "headers_too_large",
        502 => "bad_gateway",
        503 => "service_unavailable",
        504 => "gateway_timeout",
        _ => "http_error",
    }
}

fn default_intercept_statuses() -> Vec<u16> {
    vec![502, 503, 504]
}

fn default_true() -> bool {
    true
}

pub const DEFAULT_ERROR_HTML_TEMPLATE: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{status}} — {{title}}</title>
  <style>
    body{margin:0;background:#0b1320;color:#e6edf7;font-family:system-ui,-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px;}
    .card{max-width:560px;width:100%;background:#111c2e;border:1px solid #223452;border-radius:12px;padding:28px;}
    .code{font-family:ui-monospace,monospace;font-size:13px;color:#38bdf8;margin-bottom:8px;}
    h1{margin:0 0 12px;font-size:22px;}
    p{margin:0 0 16px;color:#a8b8d0;line-height:1.5;}
    .meta{font-family:ui-monospace,monospace;font-size:12px;color:#788ca8;border-top:1px solid #1e2e47;padding-top:12px;}
  </style>
</head>
<body>
  <main class="card">
    <div class="code">HTTP {{status}}</div>
    <h1>{{title}}</h1>
    <p>{{message}}</p>
    <div class="meta">Request ID: {{requestId}} | Environment: {{environment}} | App: {{app}}</div>
  </main>
</body>
</html>
"#;
