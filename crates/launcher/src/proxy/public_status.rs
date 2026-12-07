use axum::Json;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::contracts::app::AppKind;
use crate::contracts::environment::DesiredState;
use crate::contracts::maintenance::{AppMaintenance, MaintenanceWindow};
use crate::state::StateStore;
use crate::supervisor::SupervisorManager;
use crate::supervisor::adoption::ProcessRuntimeState;

const DEFAULT_STATUS_TITLE: &str = "Neosco Launcher Status";

/// Overall health summary exposed on `/neosco-launcher/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OverallStatus {
    Operational,
    Maintenance,
    Degraded,
    Down,
}

impl OverallStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Operational => "All Systems Operational",
            Self::Maintenance => "Scheduled Maintenance",
            Self::Degraded => "Degraded Performance",
            Self::Down => "Service Unavailable",
        }
    }
}

/// Active public maintenance notice (without internal IPs or secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicMaintenanceNotice {
    pub scope: &'static str,
    pub environment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<String>,
}

/// Publicly visible application summary on `/neosco-launcher/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicAppStatus {
    pub name: String,
    pub alias: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub kind: AppKind,
    pub state: String,
    pub maintenance_active: bool,
}

/// Publicly visible environment summary on `/neosco-launcher/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicEnvironmentStatus {
    pub slug: String,
    pub alias: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub state: DesiredState,
    pub maintenance_active: bool,
    pub apps: Vec<PublicAppStatus>,
}

/// Complete unauthenticated status document for `/neosco-launcher/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicStatusPayload {
    pub title: String,
    pub status: OverallStatus,
    pub generated_at: String,
    pub environments: Vec<PublicEnvironmentStatus>,
    pub maintenance: Vec<PublicMaintenanceNotice>,
}

/// Builds the unauthenticated public status document, filtering out hidden environments/apps
/// (`publicStatusVisible == false`) and excluding all `database` applications.
pub async fn collect_public_status(
    store: &StateStore,
    supervisor: &SupervisorManager,
) -> Result<PublicStatusPayload, crate::state::StateError> {
    let title = store
        .get_setting("statusTitle")
        .await?
        .and_then(|rec| rec.value.as_str().map(str::trim).map(str::to_owned))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_STATUS_TITLE.to_owned());

    let now = Utc::now();
    let envs = store.list_environments().await?;
    let mut visible_envs = Vec::new();
    let mut notices = Vec::new();

    let mut any_running = false;
    let mut any_degraded = false;
    let mut any_down = false;
    let mut any_maintenance = false;

    for env in envs {
        if !env.public_status_visible {
            continue;
        }

        let env_windows = store.list_maintenance_windows(&env.slug).await?;
        let active_env_windows: Vec<&MaintenanceWindow> = env_windows
            .iter()
            .filter(|w| is_window_active(&w.starts_at, &w.ends_at, now))
            .collect();
        let env_maint_active = !active_env_windows.is_empty();
        for w in &active_env_windows {
            any_maintenance = true;
            notices.push(PublicMaintenanceNotice {
                scope: "environment",
                environment: env.effective_alias().to_owned(),
                app: None,
                message: w.message.clone(),
                starts_at: Some(w.starts_at.clone()),
                ends_at: Some(w.ends_at.clone()),
            });
        }

        let apps = store.list_apps(&env.slug).await?;
        let mut visible_apps = Vec::new();
        for app in apps {
            // Database apps never appear on public status.
            if app.kind == AppKind::Database || !app.public_status_visible {
                continue;
            }

            let app_maint = store.get_app_maintenance(&env.slug, &app.name).await?;
            let app_maint_active = app_maint
                .as_ref()
                .is_some_and(|m| is_app_maintenance_active(m, now));
            if let Some(ref m) = app_maint
                && app_maint_active
            {
                any_maintenance = true;
                notices.push(PublicMaintenanceNotice {
                    scope: "application",
                    environment: env.effective_alias().to_owned(),
                    app: Some(app.effective_alias().to_owned()),
                    message: m.message.clone(),
                    starts_at: m.starts_at.clone(),
                    ends_at: m.ends_at.clone(),
                });
            }

            let effective_maint = env_maint_active || app_maint_active;
            let state_str = match app.kind {
                AppKind::Static => {
                    if env.desired_state == DesiredState::Running
                        && app.desired_state == DesiredState::Running
                    {
                        any_running = true;
                        "RUNNING".to_owned()
                    } else {
                        "STOPPED".to_owned()
                    }
                }
                AppKind::Process => {
                    if let Some(snap) = supervisor.get_app_runtime(&app.id) {
                        match snap.state {
                            ProcessRuntimeState::Running => any_running = true,
                            ProcessRuntimeState::Unhealthy | ProcessRuntimeState::Starting => {
                                any_degraded = true;
                            }
                            ProcessRuntimeState::CrashLoop => any_down = true,
                            ProcessRuntimeState::Stopped | ProcessRuntimeState::Stopping => {}
                        }
                        snap.state.as_str().to_owned()
                    } else if env.desired_state == DesiredState::Running
                        && app.desired_state == DesiredState::Running
                    {
                        any_down = true;
                        "STOPPED".to_owned()
                    } else {
                        "STOPPED".to_owned()
                    }
                }
                AppKind::Database => continue,
            };

            visible_apps.push(PublicAppStatus {
                name: app.name.clone(),
                alias: app.effective_alias().to_owned(),
                display_name: app.display_name.clone(),
                kind: app.kind,
                state: state_str,
                maintenance_active: effective_maint,
            });
        }

        visible_envs.push(PublicEnvironmentStatus {
            slug: env.slug.clone(),
            alias: env.effective_alias().to_owned(),
            display_name: env.display_name.clone(),
            state: env.desired_state,
            maintenance_active: env_maint_active,
            apps: visible_apps,
        });
    }

    let overall = if any_down && !any_running {
        OverallStatus::Down
    } else if any_degraded || any_down {
        OverallStatus::Degraded
    } else if any_maintenance {
        OverallStatus::Maintenance
    } else {
        OverallStatus::Operational
    };

    Ok(PublicStatusPayload {
        title,
        status: overall,
        generated_at: crate::state::now_utc_rfc3339(),
        environments: visible_envs,
        maintenance: notices,
    })
}

/// Renders `/neosco-launcher/status` as JSON or Ocean-styled HTML depending on `?format=` and `Accept`.
pub fn render_public_status_response(
    payload: &PublicStatusPayload,
    query: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    if prefers_json(query, headers) {
        return (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(payload),
        )
            .into_response();
    }

    let html = render_status_html(payload);
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Html(html),
    )
        .into_response()
}

fn prefers_json(query: Option<&str>, headers: &HeaderMap) -> bool {
    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k == "format"
            {
                if v.eq_ignore_ascii_case("json") {
                    return true;
                }
                if v.eq_ignore_ascii_case("html") {
                    return false;
                }
            }
        }
    }

    if let Some(accept) = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()) {
        let lower = accept.to_ascii_lowercase();
        let json_idx = lower
            .find("application/json")
            .or_else(|| lower.find("+json"));
        let html_idx = lower.find("text/html");
        match (json_idx, html_idx) {
            (Some(_), None) => return true,
            (Some(j), Some(h)) => return j < h,
            _ => {}
        }
    }

    false
}

fn is_window_active(starts_at: &str, ends_at: &str, now: DateTime<Utc>) -> bool {
    let Ok(start) = DateTime::parse_from_rfc3339(starts_at) else {
        return false;
    };
    let Ok(end) = DateTime::parse_from_rfc3339(ends_at) else {
        return false;
    };
    let now_utc = now;
    now_utc >= start.with_timezone(&Utc) && now_utc < end.with_timezone(&Utc)
}

fn is_app_maintenance_active(maint: &AppMaintenance, now: DateTime<Utc>) -> bool {
    if !maint.enabled {
        return false;
    }
    if let Some(ref s) = maint.starts_at
        && let Ok(start) = DateTime::parse_from_rfc3339(s)
        && now < start.with_timezone(&Utc)
    {
        return false;
    }
    if let Some(ref e) = maint.ends_at
        && let Ok(end) = DateTime::parse_from_rfc3339(e)
        && now >= end.with_timezone(&Utc)
    {
        return false;
    }
    true
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn render_status_html(payload: &PublicStatusPayload) -> String {
    let title = escape_html(&payload.title);
    let (badge_class, status_text) = match payload.status {
        OverallStatus::Operational => ("ok", payload.status.label()),
        OverallStatus::Maintenance => ("maint", payload.status.label()),
        OverallStatus::Degraded => ("warn", payload.status.label()),
        OverallStatus::Down => ("down", payload.status.label()),
    };

    let mut maintenance_section = String::new();
    if !payload.maintenance.is_empty() {
        maintenance_section.push_str("<section class=\"card\"><h2>Active Maintenance</h2><ul>");
        for m in &payload.maintenance {
            let target = match &m.app {
                Some(app) => format!("{}/{}", escape_html(&m.environment), escape_html(app)),
                None => escape_html(&m.environment),
            };
            let msg = m
                .message
                .as_deref()
                .map(escape_html)
                .unwrap_or_else(|| "Scheduled maintenance in progress".to_owned());
            maintenance_section.push_str(&format!(
                "<li><strong>{target}</strong> ({}) — {msg}</li>",
                escape_html(m.scope)
            ));
        }
        maintenance_section.push_str("</ul></section>");
    }

    let mut envs_section = String::new();
    if payload.environments.is_empty() {
        envs_section.push_str(
            "<section class=\"card\"><p class=\"muted\">No public services configured.</p></section>",
        );
    } else {
        for env in &payload.environments {
            let primary = env.display_name.as_deref().unwrap_or(&env.slug);
            envs_section.push_str("<section class=\"card\">");
            envs_section.push_str(&format!(
                "<div class=\"env-head\"><div><h2>{}</h2><span class=\"mono muted\">/{}/</span></div><span class=\"pill {}\">{:?}</span></div>",
                escape_html(primary),
                escape_html(&env.alias),
                if env.maintenance_active { "maint" } else { "neutral" },
                env.state
            ));
            if env.apps.is_empty() {
                envs_section.push_str("<p class=\"muted\">No public applications.</p>");
            } else {
                envs_section.push_str("<div class=\"apps\">");
                for app in &env.apps {
                    let app_label = app.display_name.as_deref().unwrap_or(&app.name);
                    let pill_cls = if app.maintenance_active {
                        "maint"
                    } else if app.state == "RUNNING" {
                        "ok"
                    } else if app.state == "UNHEALTHY" || app.state == "CRASH_LOOP" {
                        "down"
                    } else {
                        "neutral"
                    };
                    let state_display = if app.maintenance_active {
                        "MAINTENANCE"
                    } else {
                        app.state.as_str()
                    };
                    envs_section.push_str(&format!(
                        "<div class=\"app-row\"><div><strong>{}</strong> <span class=\"mono muted\">/{}</span></div><span class=\"pill {pill_cls}\">{}</span></div>",
                        escape_html(app_label),
                        escape_html(&app.alias),
                        escape_html(state_display),
                    ));
                }
                envs_section.push_str("</div>");
            }
            envs_section.push_str("</section>");
        }
    }

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
:root {{ color-scheme: dark light; --bg: #07131d; --card: #0c1d2c; --border: #17344d; --text: #e6f2fa; --muted: #8cb0c9; --accent: #38bdf8; --ok: #10b981; --warn: #f59e0b; --down: #ef4444; --maint: #6366f1; }}
@media (prefers-color-scheme: light) {{ :root {{ --bg: #f1f7fb; --card: #ffffff; --border: #d4e4f0; --text: #0f2537; --muted: #527087; }} }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 2rem 1rem; }}
.wrap {{ max-width: 820px; margin: 0 auto; display: grid; gap: 1rem; }}
.hero {{ display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }}
h1 {{ margin: 0; font-size: 1.5rem; }}
h2 {{ margin: 0 0 0.25rem; font-size: 1.1rem; }}
.card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.25rem; }}
.env-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.75rem; }}
.apps {{ display: grid; gap: 0.5rem; }}
.app-row {{ display: flex; justify-content: space-between; align-items: center; padding: 0.5rem 0.75rem; border: 1px solid var(--border); border-radius: 8px; }}
.pill {{ font-size: 0.75rem; font-weight: 600; padding: 0.2rem 0.6rem; border-radius: 999px; border: 1px solid currentColor; }}
.ok {{ color: var(--ok); }}
.warn {{ color: var(--warn); }}
.down {{ color: var(--down); }}
.maint {{ color: var(--maint); }}
.neutral {{ color: var(--muted); }}
.mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85em; }}
.muted {{ color: var(--muted); }}
</style>
</head>
<body>
<main class="wrap">
  <header class="card hero">
    <div>
      <h1>{title}</h1>
      <div class="muted mono">Updated {}</div>
    </div>
    <span class="pill {badge_class}">{}</span>
  </header>
  {maintenance_section}
  {envs_section}
</main>
</body>
</html>"#,
        escape_html(&payload.generated_at),
        escape_html(status_text),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use crate::config::{LauncherConfig, PortRange};
    use crate::contracts::app::App;
    use crate::contracts::environment::Environment;

    use super::*;

    fn test_config(data_dir: &std::path::Path) -> LauncherConfig {
        LauncherConfig {
            data_dir: data_dir.to_path_buf(),
            port_range: PortRange::parse("41000-41999").unwrap(),
            port_block_size: 16,
            admin_port_override: None,
        }
    }

    #[tokio::test]
    async fn public_status_respects_visibility_excludes_db_and_renders_json_and_html() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(StateStore::open(&test_config(tmp.path())).await.unwrap());
        let supervisor = SupervisorManager::new(Arc::clone(&store));

        store
            .set_user_setting("statusTitle", json!("Acme Edge Status"))
            .await
            .unwrap();

        store
            .create_environment(&Environment {
                schema_version: "1".to_owned(),
                slug: "site-prod".to_owned(),
                alias: Some("prod".to_owned()),
                display_name: Some("Production".to_owned()),
                group: None,
                domains: vec![],
                default_app: None,
                channel: "stable".to_owned(),
                canonical_domain_only: false,
                public_status_visible: true,
                desired_state: DesiredState::Running,
            })
            .await
            .unwrap();

        store
            .create_environment(&Environment {
                schema_version: "1".to_owned(),
                slug: "site-hidden".to_owned(),
                alias: Some("hidden".to_owned()),
                display_name: Some("Hidden Env".to_owned()),
                group: None,
                domains: vec![],
                default_app: None,
                channel: "stable".to_owned(),
                canonical_domain_only: false,
                public_status_visible: false,
                desired_state: DesiredState::Running,
            })
            .await
            .unwrap();

        for (id, env, name, kind, visible) in [
            ("a1", "site-prod", "web", AppKind::Static, true),
            ("a2", "site-prod", "secret-admin", AppKind::Static, false),
            ("a3", "site-prod", "primary-db", AppKind::Database, true),
            ("a4", "site-hidden", "internal-web", AppKind::Static, true),
        ] {
            store
                .create_app(&App {
                    id: id.to_owned(),
                    environment: env.to_owned(),
                    name: name.to_owned(),
                    alias: None,
                    display_name: Some(format!("App {name}")),
                    domains: vec![],
                    kind,
                    provider: if kind == AppKind::Database {
                        Some("postgresql".to_owned())
                    } else {
                        None
                    },
                    settings: json!({}),
                    desired_state: DesiredState::Running,
                    public_status_visible: visible,
                    canonical_domain_only: false,
                    created_at: "2026-12-01T00:00:00Z".to_owned(),
                    updated_at: "2026-12-01T00:00:00Z".to_owned(),
                })
                .await
                .unwrap();
        }

        store
            .set_app_maintenance(
                "site-prod",
                "web",
                &AppMaintenance {
                    enabled: true,
                    message: Some("Deploying release".to_owned()),
                    retry_after_seconds: 120,
                    starts_at: None,
                    ends_at: None,
                    allowed_ips: vec![],
                },
            )
            .await
            .unwrap();

        let payload = collect_public_status(&store, &supervisor).await.unwrap();
        assert_eq!(payload.title, "Acme Edge Status");
        assert_eq!(payload.status, OverallStatus::Maintenance);
        assert_eq!(payload.environments.len(), 1);
        assert_eq!(payload.environments[0].slug, "site-prod");
        assert_eq!(payload.environments[0].apps.len(), 1);
        assert_eq!(payload.environments[0].apps[0].name, "web");
        assert!(payload.environments[0].apps[0].maintenance_active);
        assert_eq!(payload.maintenance.len(), 1);

        // JSON response via Accept header.
        let mut json_headers = HeaderMap::new();
        json_headers.insert(header::ACCEPT, "application/json".parse().unwrap());
        let json_resp = render_public_status_response(&payload, None, &json_headers);
        assert_eq!(json_resp.status(), StatusCode::OK);
        assert!(
            json_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("application/json")
        );

        // HTML response by default.
        let html_resp = render_public_status_response(&payload, None, &HeaderMap::new());
        assert_eq!(html_resp.status(), StatusCode::OK);
        assert!(
            html_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("text/html")
        );
        let bytes = http_body_util::BodyExt::collect(html_resp.into_body())
            .await
            .unwrap()
            .to_bytes();
        let html = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(html.contains("Acme Edge Status"));
        assert!(html.contains("Deploying release"));
        assert!(!html.contains("primary-db"));
        assert!(!html.contains("secret-admin"));
        assert!(!html.contains("Hidden Env"));

        store.close().await;
    }
}
