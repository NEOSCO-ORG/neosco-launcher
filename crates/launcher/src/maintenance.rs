use std::net::IpAddr;

use axum::body::Body;
use axum::http::header::{
    ACCEPT, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, RETRY_AFTER, VARY,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::contracts::maintenance::{AppMaintenance, MaintenanceWindow};
use crate::state::{StateError, StateStore};

const DEFAULT_MAINTENANCE_MESSAGE: &str = "Service is temporarily under maintenance.";
const DEFAULT_STATUS_URL: &str = "/neosco-launcher/status";
const MAINTENANCE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Scope that triggered maintenance mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MaintenanceScope {
    Application,
    Environment,
}

impl MaintenanceScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Application => "application",
            Self::Environment => "environment",
        }
    }
}

/// Negotiated maintenance response representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceFormat {
    Html,
    Json,
    Xml,
    Text,
}

/// Result of evaluating per-app maintenance and environment windows at a given timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MaintenanceDecision {
    pub active: bool,
    pub bypassed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<MaintenanceScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
}

impl MaintenanceDecision {
    pub fn inactive() -> Self {
        Self {
            active: false,
            bypassed: false,
            scope: None,
            window_id: None,
            message: None,
            retry_after_seconds: None,
            starts_at: None,
            ends_at: None,
            allowed_ips: Vec::new(),
        }
    }

    /// Converts an active decision into [`MaintenanceRenderOptions`].
    pub fn to_render_options(
        &self,
        environment: Option<&str>,
        app: Option<&str>,
    ) -> MaintenanceRenderOptions {
        MaintenanceRenderOptions {
            environment: environment.map(str::to_owned),
            app: app.map(str::to_owned),
            scope: self.scope.unwrap_or(MaintenanceScope::Application),
            message: self.message.clone(),
            custom_html_template: None,
            retry_after_seconds: self.retry_after_seconds.unwrap_or(300).max(1),
            starts_at: self.starts_at.clone(),
            ends_at: self.ends_at.clone(),
            status_url: DEFAULT_STATUS_URL.to_owned(),
        }
    }
}

/// Input options for rendering a `503 Service Unavailable` maintenance response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintenanceRenderOptions {
    pub environment: Option<String>,
    pub app: Option<String>,
    pub scope: MaintenanceScope,
    pub message: Option<String>,
    pub custom_html_template: Option<String>,
    pub retry_after_seconds: u64,
    pub starts_at: Option<String>,
    pub ends_at: Option<String>,
    pub status_url: String,
}

impl Default for MaintenanceRenderOptions {
    fn default() -> Self {
        Self {
            environment: None,
            app: None,
            scope: MaintenanceScope::Application,
            message: None,
            custom_html_template: None,
            retry_after_seconds: 300,
            starts_at: None,
            ends_at: None,
            status_url: DEFAULT_STATUS_URL.to_owned(),
        }
    }
}

/// Evaluates whether `client_ip` matches any IP address or CIDR entry in `allowed_ips`.
pub fn is_ip_allowed(client_ip: Option<IpAddr>, allowed_ips: &[String]) -> bool {
    let Some(ip) = client_ip else {
        return false;
    };
    allowed_ips.iter().any(|raw| {
        let trimmed = raw.trim();
        if let Ok(net) = trimmed.parse::<IpNet>() {
            net.contains(&ip)
        } else if let Ok(single) = trimmed.parse::<IpAddr>() {
            single == ip
        } else {
            false
        }
    })
}

/// Evaluates per-app maintenance (taking precedence when enabled and active) and environment
/// maintenance windows at `now`.
pub fn evaluate_maintenance_at(
    app_maint: Option<&AppMaintenance>,
    env_windows: &[MaintenanceWindow],
    now: DateTime<Utc>,
    client_ip: Option<IpAddr>,
) -> MaintenanceDecision {
    if let Some(am) = app_maint
        && am.enabled
    {
        let after_start = match am.starts_at.as_deref() {
            Some(s) => DateTime::parse_from_rfc3339(s)
                .map(|dt| now >= dt.with_timezone(&Utc))
                .unwrap_or(false),
            None => true,
        };
        let before_end = match am.ends_at.as_deref() {
            Some(e) => DateTime::parse_from_rfc3339(e)
                .map(|dt| now < dt.with_timezone(&Utc))
                .unwrap_or(false),
            None => true,
        };

        if after_start && before_end {
            let bypassed = is_ip_allowed(client_ip, &am.allowed_ips);
            let retry_after = compute_app_retry_after(am, now);
            return MaintenanceDecision {
                active: !bypassed,
                bypassed,
                scope: Some(MaintenanceScope::Application),
                window_id: None,
                message: am.message.clone(),
                retry_after_seconds: Some(retry_after),
                starts_at: am.starts_at.clone(),
                ends_at: am.ends_at.clone(),
                allowed_ips: am.allowed_ips.clone(),
            };
        }
    }

    let mut matched_active: Option<(&MaintenanceWindow, DateTime<Utc>)> = None;
    let mut any_bypassed: Option<&MaintenanceWindow> = None;

    for win in env_windows {
        let Ok(start) = DateTime::parse_from_rfc3339(&win.starts_at) else {
            continue;
        };
        let Ok(end) = DateTime::parse_from_rfc3339(&win.ends_at) else {
            continue;
        };
        let start_utc = start.with_timezone(&Utc);
        let end_utc = end.with_timezone(&Utc);

        if now >= start_utc && now < end_utc {
            if is_ip_allowed(client_ip, &win.allowed_ips) {
                any_bypassed.get_or_insert(win);
                continue;
            }
            match matched_active {
                None => matched_active = Some((win, end_utc)),
                Some((_, current_end)) if end_utc > current_end => {
                    matched_active = Some((win, end_utc));
                }
                _ => {}
            }
        }
    }

    if let Some((win, end_utc)) = matched_active {
        let retry_after = compute_retry_after_until(end_utc, now);
        return MaintenanceDecision {
            active: true,
            bypassed: false,
            scope: Some(MaintenanceScope::Environment),
            window_id: Some(win.id.clone()),
            message: win.message.clone(),
            retry_after_seconds: Some(retry_after),
            starts_at: Some(win.starts_at.clone()),
            ends_at: Some(win.ends_at.clone()),
            allowed_ips: win.allowed_ips.clone(),
        };
    }

    if let Some(win) = any_bypassed {
        return MaintenanceDecision {
            active: false,
            bypassed: true,
            scope: Some(MaintenanceScope::Environment),
            window_id: Some(win.id.clone()),
            message: win.message.clone(),
            retry_after_seconds: None,
            starts_at: Some(win.starts_at.clone()),
            ends_at: Some(win.ends_at.clone()),
            allowed_ips: win.allowed_ips.clone(),
        };
    }

    MaintenanceDecision::inactive()
}

/// Loads per-app maintenance and environment windows from [`StateStore`] and evaluates them at
/// the current UTC timestamp.
pub async fn evaluate_maintenance_for_app(
    store: &StateStore,
    env_slug: &str,
    app_name: &str,
    client_ip: Option<IpAddr>,
) -> Result<MaintenanceDecision, StateError> {
    let app_maint = match store.get_app_maintenance(env_slug, app_name).await {
        Ok(m) => m,
        Err(StateError::NotFound { .. }) => None,
        Err(err) => return Err(err),
    };
    let windows = store.list_maintenance_windows(env_slug).await?;
    Ok(evaluate_maintenance_at(
        app_maint.as_ref(),
        &windows,
        Utc::now(),
        client_ip,
    ))
}

fn compute_retry_after_until(ends_at: DateTime<Utc>, now: DateTime<Utc>) -> u64 {
    let secs = (ends_at - now).num_seconds();
    if secs <= 0 { 1 } else { secs as u64 }
}

fn compute_app_retry_after(app_maint: &AppMaintenance, now: DateTime<Utc>) -> u64 {
    if app_maint.retry_after_seconds > 0 {
        return app_maint.retry_after_seconds;
    }
    if let Some(ref end_raw) = app_maint.ends_at
        && let Ok(end_dt) = DateTime::parse_from_rfc3339(end_raw)
    {
        return compute_retry_after_until(end_dt.with_timezone(&Utc), now);
    }
    300
}

/// Content negotiation matching §4 Maintenance priority:
/// 1. `?format=json|xml|html|text`
/// 2. `.json` / `.xml` / `.txt` path suffix
/// 3. `Accept` quality values (`+json`, `+xml`, `text/plain`, `text/html`, `*/*`)
/// 4. request `Content-Type`
/// 5. `X-Requested-With: XMLHttpRequest`
/// 6. HTML
pub fn negotiate_maintenance_format(
    path_and_query: Option<&str>,
    headers: &HeaderMap,
) -> MaintenanceFormat {
    if let Some(pq) = path_and_query {
        let (path, query) = pq.split_once('?').unwrap_or((pq, ""));
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k.eq_ignore_ascii_case("format")
            {
                match v.trim().to_ascii_lowercase().as_str() {
                    "json" => return MaintenanceFormat::Json,
                    "xml" => return MaintenanceFormat::Xml,
                    "text" | "txt" | "plain" => return MaintenanceFormat::Text,
                    "html" => return MaintenanceFormat::Html,
                    _ => {}
                }
            }
        }
        let path_lower = path.to_ascii_lowercase();
        if path_lower.ends_with(".json") {
            return MaintenanceFormat::Json;
        }
        if path_lower.ends_with(".xml") {
            return MaintenanceFormat::Xml;
        }
        if path_lower.ends_with(".txt") {
            return MaintenanceFormat::Text;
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
            return MaintenanceFormat::Json;
        }
        if media == "application/xml" || media == "text/xml" || media.ends_with("+xml") {
            return MaintenanceFormat::Xml;
        }
        if media == "text/plain" {
            return MaintenanceFormat::Text;
        }
    }

    if headers
        .get("x-requested-with")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("XMLHttpRequest"))
    {
        return MaintenanceFormat::Json;
    }

    MaintenanceFormat::Html
}

fn parse_accept_header(accept: &str) -> Option<MaintenanceFormat> {
    // Score tuple: (q_millis, specificity, neg_index, format)
    let mut best: Option<(u16, u8, usize, MaintenanceFormat)> = None;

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
                q = parsed.clamp(0.0, 1.0);
            }
        }
        if q <= 0.0 {
            continue;
        }

        let (fmt, specificity) = if media == "application/json" || media.ends_with("+json") {
            (MaintenanceFormat::Json, 2u8)
        } else if media == "application/xml" || media == "text/xml" || media.ends_with("+xml") {
            (MaintenanceFormat::Xml, 2u8)
        } else if media == "text/plain" {
            (MaintenanceFormat::Text, 2u8)
        } else if media == "text/html" || media == "application/xhtml+xml" {
            (MaintenanceFormat::Html, 2u8)
        } else if media == "text/*" {
            (MaintenanceFormat::Html, 1u8)
        } else if media == "*/*" {
            (MaintenanceFormat::Html, 0u8)
        } else {
            continue;
        };

        let q_millis = (q * 1000.0).round() as u16;
        let replace = match best {
            None => true,
            Some((best_q, best_spec, best_idx, _)) => {
                q_millis > best_q
                    || (q_millis == best_q && specificity > best_spec)
                    || (q_millis == best_q && specificity == best_spec && idx < best_idx)
            }
        };
        if replace {
            best = Some((q_millis, specificity, idx, fmt));
        }
    }

    best.map(|(_, _, _, fmt)| fmt)
}

/// Renders a §4 Maintenance `503 Service Unavailable` response with `Retry-After`, content
/// negotiation (`HTML | JSON | XML | text`), custom template support, and `HEAD` empty-body
/// handling.
pub fn render_maintenance_response(
    opts: &MaintenanceRenderOptions,
    method: &Method,
    req_headers: &HeaderMap,
    path_and_query: Option<&str>,
) -> Response {
    let format = negotiate_maintenance_format(path_and_query, req_headers);
    let retry_secs = opts.retry_after_seconds.max(1);
    let msg = opts
        .message
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_MAINTENANCE_MESSAGE);
    let status_url = if opts.status_url.trim().is_empty() {
        DEFAULT_STATUS_URL
    } else {
        opts.status_url.as_str()
    };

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
        && let Ok(val) = HeaderValue::from_str(opts.scope.as_str())
    {
        headers.insert(name, val);
    }

    let body_bytes: Vec<u8> = match format {
        MaintenanceFormat::Json => {
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            );
            let mut obj = serde_json::Map::new();
            obj.insert("code".to_owned(), serde_json::json!("maintenance"));
            obj.insert("message".to_owned(), serde_json::json!(msg));
            obj.insert(
                "environment".to_owned(),
                serde_json::json!(opts.environment),
            );
            obj.insert("app".to_owned(), serde_json::json!(opts.app));
            obj.insert("retryAfter".to_owned(), serde_json::json!(retry_secs));
            obj.insert("statusUrl".to_owned(), serde_json::json!(status_url));
            if let Some(ref starts_at) = opts.starts_at {
                obj.insert("startsAt".to_owned(), serde_json::json!(starts_at));
            }
            if let Some(ref ends_at) = opts.ends_at {
                obj.insert("endsAt".to_owned(), serde_json::json!(ends_at));
            }
            serde_json::to_vec(&serde_json::Value::Object(obj)).unwrap_or_else(|_| b"{}".to_vec())
        }
        MaintenanceFormat::Xml => {
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/xml; charset=utf-8"),
            );
            let starts_xml = opts
                .starts_at
                .as_deref()
                .map(|s| format!("<startsAt>{}</startsAt>", escape_xml_html(s)))
                .unwrap_or_default();
            let ends_xml = opts
                .ends_at
                .as_deref()
                .map(|e| format!("<endsAt>{}</endsAt>", escape_xml_html(e)))
                .unwrap_or_default();
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                <maintenance>\
                  <code>maintenance</code>\
                  <message>{}</message>\
                  <environment>{}</environment>\
                  <app>{}</app>\
                  <retryAfter>{retry_secs}</retryAfter>\
                  <statusUrl>{}</statusUrl>\
                  {starts_xml}{ends_xml}\
                </maintenance>",
                escape_xml_html(msg),
                escape_xml_html(opts.environment.as_deref().unwrap_or("")),
                escape_xml_html(opts.app.as_deref().unwrap_or("")),
                escape_xml_html(status_url),
            )
            .into_bytes()
        }
        MaintenanceFormat::Text => {
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            let mut text = format!(
                "503 Service Unavailable (maintenance, scope={})\n{}\nRetry-After: {}s\nStatus: {}\n",
                opts.scope.as_str(),
                msg,
                retry_secs,
                status_url
            );
            if let Some(ref env) = opts.environment {
                text.push_str(&format!("Environment: {env}\n"));
            }
            if let Some(ref app) = opts.app {
                text.push_str(&format!("App: {app}\n"));
            }
            if let Some(ref s) = opts.starts_at {
                text.push_str(&format!("Starts-At: {s}\n"));
            }
            if let Some(ref e) = opts.ends_at {
                text.push_str(&format!("Ends-At: {e}\n"));
            }
            text.into_bytes()
        }
        MaintenanceFormat::Html => {
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            headers.insert(
                CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(MAINTENANCE_CSP),
            );
            let tpl = opts
                .custom_html_template
                .as_deref()
                .unwrap_or(DEFAULT_MAINTENANCE_HTML_TEMPLATE);
            render_html_placeholders(tpl, opts, msg, retry_secs, status_url).into_bytes()
        }
    };

    let body = if *method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(body_bytes)
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    *resp.headers_mut() = headers;
    resp
}

fn render_html_placeholders(
    template: &str,
    opts: &MaintenanceRenderOptions,
    msg: &str,
    retry_secs: u64,
    status_url: &str,
) -> String {
    template
        .replace("{{status}}", "503")
        .replace("{{title}}", "Scheduled Maintenance")
        .replace("{{message}}", &escape_xml_html(msg))
        .replace("{{scope}}", &escape_xml_html(opts.scope.as_str()))
        .replace(
            "{{environment}}",
            &escape_xml_html(opts.environment.as_deref().unwrap_or("")),
        )
        .replace(
            "{{app}}",
            &escape_xml_html(opts.app.as_deref().unwrap_or("")),
        )
        .replace("{{retryAfter}}", &retry_secs.to_string())
        .replace("{{statusUrl}}", &escape_xml_html(status_url))
        .replace(
            "{{startsAt}}",
            &escape_xml_html(opts.starts_at.as_deref().unwrap_or("")),
        )
        .replace(
            "{{endsAt}}",
            &escape_xml_html(opts.ends_at.as_deref().unwrap_or("")),
        )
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

const DEFAULT_MAINTENANCE_HTML_TEMPLATE: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>503 — Scheduled Maintenance</title>
  <style>
    body{margin:0;background:#09131d;color:#e6f4fe;font-family:system-ui,-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px;}
    .card{max-width:560px;width:100%;background:#0f1e2e;border:1px solid #1c354f;border-radius:12px;padding:28px;}
    .code{font-family:ui-monospace,monospace;font-size:13px;color:#38bdf8;margin-bottom:8px;}
    h1{margin:0 0 12px;font-size:22px;}
    p{margin:0 0 16px;color:#89a8c4;line-height:1.5;}
    .meta{font-family:ui-monospace,monospace;font-size:12px;color:#89a8c4;border-top:1px solid #1c354f;padding-top:12px;}
    a{color:#38bdf8;}
  </style>
</head>
<body>
  <main class="card">
    <div class="code">HTTP {{status}} — {{scope}} maintenance</div>
    <h1>{{title}}</h1>
    <p>{{message}}</p>
    <div class="meta">Environment: {{environment}} | App: {{app}} | Retry after: {{retryAfter}}s | <a href="{{statusUrl}}">System Status</a></div>
  </main>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use axum::body::to_bytes;
    use chrono::TimeZone;

    use super::*;

    fn ts(year: i32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, hour, min, sec)
            .single()
            .expect("valid UTC timestamp")
    }

    #[test]
    fn window_time_bounds_and_retry_after_calculation() {
        let win = MaintenanceWindow {
            id: "mw-1".to_owned(),
            starts_at: "2026-12-01T10:00:00Z".to_owned(),
            ends_at: "2026-12-01T11:00:00Z".to_owned(),
            message: Some("Database upgrade".to_owned()),
            allowed_ips: vec![],
        };

        // Before window starts -> inactive
        let before = evaluate_maintenance_at(
            None,
            std::slice::from_ref(&win),
            ts(2026, 12, 1, 9, 59, 59),
            None,
        );
        assert!(!before.active);

        // Exact start boundary -> active, Retry-After = 3600s
        let at_start = evaluate_maintenance_at(
            None,
            std::slice::from_ref(&win),
            ts(2026, 12, 1, 10, 0, 0),
            None,
        );
        assert!(at_start.active);
        assert_eq!(at_start.scope, Some(MaintenanceScope::Environment));
        assert_eq!(at_start.retry_after_seconds, Some(3600));
        assert_eq!(at_start.message.as_deref(), Some("Database upgrade"));

        // Mid-window -> active, Retry-After = 1800s
        let mid = evaluate_maintenance_at(
            None,
            std::slice::from_ref(&win),
            ts(2026, 12, 1, 10, 30, 0),
            None,
        );
        assert!(mid.active);
        assert_eq!(mid.retry_after_seconds, Some(1800));

        // Exact end boundary -> inactive (half-open [starts_at, ends_at))
        let at_end = evaluate_maintenance_at(None, &[win], ts(2026, 12, 1, 11, 0, 0), None);
        assert!(!at_end.active);
    }

    #[test]
    fn per_app_override_takes_precedence_over_env_window() {
        let env_win = MaintenanceWindow {
            id: "mw-env".to_owned(),
            starts_at: "2026-12-01T10:00:00Z".to_owned(),
            ends_at: "2026-12-01T12:00:00Z".to_owned(),
            message: Some("Env window".to_owned()),
            allowed_ips: vec![],
        };
        let app_maint = AppMaintenance {
            enabled: true,
            message: Some("App rolling swap".to_owned()),
            retry_after_seconds: 45,
            starts_at: None,
            ends_at: None,
            allowed_ips: vec!["192.168.10.0/24".to_owned()],
        };

        let now = ts(2026, 12, 1, 10, 30, 0);

        // External IP sees app maintenance override (not env window)
        let decision = evaluate_maintenance_at(
            Some(&app_maint),
            std::slice::from_ref(&env_win),
            now,
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
        );
        assert!(decision.active);
        assert_eq!(decision.scope, Some(MaintenanceScope::Application));
        assert_eq!(decision.message.as_deref(), Some("App rolling swap"));
        assert_eq!(decision.retry_after_seconds, Some(45));

        // Allowed IP on per-app override bypasses maintenance
        let bypassed = evaluate_maintenance_at(
            Some(&app_maint),
            std::slice::from_ref(&env_win),
            now,
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 42))),
        );
        assert!(!bypassed.active);
        assert!(bypassed.bypassed);
        assert_eq!(bypassed.scope, Some(MaintenanceScope::Application));

        // Disabled per-app maintenance falls back to active environment window
        let mut disabled_app = app_maint;
        disabled_app.enabled = false;
        let fallback_env = evaluate_maintenance_at(
            Some(&disabled_app),
            &[env_win],
            now,
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 42))),
        );
        assert!(fallback_env.active);
        assert_eq!(fallback_env.scope, Some(MaintenanceScope::Environment));
        assert_eq!(fallback_env.retry_after_seconds, Some(5400));
    }

    #[test]
    fn allowed_ip_cidr_bypass_supports_ipv4_and_ipv6() {
        let win = MaintenanceWindow {
            id: "mw-cidr".to_owned(),
            starts_at: "2026-12-01T10:00:00Z".to_owned(),
            ends_at: "2026-12-01T11:00:00Z".to_owned(),
            message: Some("Planned maintenance".to_owned()),
            allowed_ips: vec!["10.20.0.0/16".to_owned(), "2001:db8:abcd::/48".to_owned()],
        };
        let now = ts(2026, 12, 1, 10, 15, 0);

        let v4_ok = evaluate_maintenance_at(
            None,
            std::slice::from_ref(&win),
            now,
            Some(IpAddr::V4(Ipv4Addr::new(10, 20, 4, 99))),
        );
        assert!(!v4_ok.active);
        assert!(v4_ok.bypassed);

        let v6_ok = evaluate_maintenance_at(
            None,
            std::slice::from_ref(&win),
            now,
            Some(IpAddr::V6("2001:db8:abcd::42".parse::<Ipv6Addr>().unwrap())),
        );
        assert!(!v6_ok.active);
        assert!(v6_ok.bypassed);

        let v4_blocked = evaluate_maintenance_at(
            None,
            &[win],
            now,
            Some(IpAddr::V4(Ipv4Addr::new(10, 21, 0, 1))),
        );
        assert!(v4_blocked.active);
        assert!(!v4_blocked.bypassed);
    }

    #[tokio::test]
    async fn accept_negotiation_json_html_text_and_custom_message() {
        let opts = MaintenanceRenderOptions {
            environment: Some("site-prod".to_owned()),
            app: Some("api".to_owned()),
            scope: MaintenanceScope::Environment,
            message: Some("Back soon <script>alert(1)</script>".to_owned()),
            custom_html_template: None,
            retry_after_seconds: 120,
            starts_at: Some("2026-12-01T10:00:00Z".to_owned()),
            ends_at: Some("2026-12-01T10:02:00Z".to_owned()),
            status_url: "/neosco-launcher/status".to_owned(),
        };

        // JSON via Accept
        let mut json_headers = HeaderMap::new();
        json_headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let json_resp = render_maintenance_response(&opts, &Method::GET, &json_headers, None);
        assert_eq!(json_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json_resp.headers().get(RETRY_AFTER).unwrap(), "120");
        assert_eq!(
            json_resp.headers().get("x-neosco-maintenance").unwrap(),
            "1"
        );
        assert_eq!(
            json_resp
                .headers()
                .get("x-neosco-maintenance-scope")
                .unwrap(),
            "environment"
        );
        assert!(
            json_resp
                .headers()
                .get(CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("application/json")
        );
        let json_body = to_bytes(json_resp.into_body(), usize::MAX).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&json_body).unwrap();
        assert_eq!(parsed["code"], "maintenance");
        assert_eq!(parsed["retryAfter"], 120);
        assert_eq!(parsed["startsAt"], "2026-12-01T10:00:00Z");
        assert_eq!(parsed["endsAt"], "2026-12-01T10:02:00Z");

        // Plain text via Accept with quality weights
        let mut text_headers = HeaderMap::new();
        text_headers.insert(
            ACCEPT,
            HeaderValue::from_static("text/html;q=0.5, text/plain;q=0.9"),
        );
        let text_resp = render_maintenance_response(&opts, &Method::GET, &text_headers, None);
        assert_eq!(text_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            text_resp
                .headers()
                .get(CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("text/plain")
        );
        let text_body = String::from_utf8(
            to_bytes(text_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(text_body.contains("Retry-After: 120s"));
        assert!(text_body.contains("Back soon"));

        // HTML default & XSS escaping
        let mut html_headers = HeaderMap::new();
        html_headers.insert(ACCEPT, HeaderValue::from_static("text/html"));
        let html_resp = render_maintenance_response(&opts, &Method::GET, &html_headers, None);
        assert_eq!(html_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            html_resp
                .headers()
                .get(CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        let html_body = String::from_utf8(
            to_bytes(html_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html_body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html_body.contains("<script>alert(1)</script>"));
    }

    #[tokio::test]
    async fn head_request_returns_503_headers_with_empty_body() {
        let opts = MaintenanceRenderOptions {
            environment: Some("site-prod".to_owned()),
            app: Some("web".to_owned()),
            scope: MaintenanceScope::Application,
            message: Some("App maintenance".to_owned()),
            custom_html_template: None,
            retry_after_seconds: 90,
            starts_at: None,
            ends_at: None,
            status_url: "/neosco-launcher/status".to_owned(),
        };
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));

        let resp = render_maintenance_response(&opts, &Method::HEAD, &headers, None);
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp.headers().get(RETRY_AFTER).unwrap(), "90");
        assert_eq!(resp.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            resp.headers().get("x-neosco-maintenance-scope").unwrap(),
            "application"
        );
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert!(body.is_empty());
    }
}
