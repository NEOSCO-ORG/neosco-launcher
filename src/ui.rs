pub const INDEX_HTML: &str = include_str!("ui/index.html");
pub const CLASSIC_HTML: &str = include_str!("ui/classic.html");

const LOGIN_PAGE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<link rel="icon" type="image/png" href="/neosco-launcher/favicon.ico">
<link rel="apple-touch-icon" href="/neosco-launcher/icon.png">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Neosco Launcher · Sign in</title>
<style>
  :root { color-scheme: dark; --bg:#111315; --panel:#181b1e; --line:#2a2f34; --text:#e7e9ea; --muted:#9aa3ab; --accent:#6ee7b7; --danger:#f87171; }
  * { box-sizing:border-box; }
  body { margin:0; min-height:100vh; display:grid; place-items:center; background:var(--bg); color:var(--text); font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif; }
  form { width:min(380px, calc(100vw - 32px)); background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:24px; display:grid; gap:12px; }
  h1 { font-size:16px; margin:0 0 4px; }
  p { color:var(--muted); margin:0 0 8px; font-size:12px; }
  input { width:100%; background:#0f1113; border:1px solid var(--line); color:var(--text); border-radius:8px; padding:10px 12px; }
  button { background:#255c47; border:1px solid #2f7a5e; color:var(--accent); border-radius:8px; padding:10px 12px; cursor:pointer; font-weight:600; }
  .error { color:var(--danger); font-size:12px; }
</style>
</head>
<body>
<form method="post" action="/neosco-launcher/login">
  <h1><img src="/neosco-launcher/icon.png" alt="" style="width:28px;height:28px;border-radius:6px;vertical-align:middle;margin-right:8px">Neosco Launcher</h1>
  <p>Enter the admin password, or the admin token when this installation uses one.</p>
  <!--error-->
  <input type="password" name="password" autocomplete="current-password" autofocus required>
  <button type="submit">Sign in</button>
</form>
</body>
</html>
"#;

const SETUP_PAGE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<link rel="icon" type="image/png" href="/neosco-launcher/favicon.ico">
<link rel="apple-touch-icon" href="/neosco-launcher/icon.png">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Neosco Launcher · First run</title>
<style>
  :root { color-scheme: dark; --bg:#111315; --panel:#181b1e; --line:#2a2f34; --text:#e7e9ea; --muted:#9aa3ab; --accent:#6ee7b7; --danger:#f87171; }
  * { box-sizing:border-box; }
  body { margin:0; min-height:100vh; display:grid; place-items:center; background:var(--bg); color:var(--text); font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif; }
  form { width:min(400px, calc(100vw - 32px)); background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:24px; display:grid; gap:12px; }
  h1 { font-size:16px; margin:0 0 4px; }
  p { color:var(--muted); margin:0 0 8px; font-size:12px; }
  input { width:100%; background:#0f1113; border:1px solid var(--line); color:var(--text); border-radius:8px; padding:10px 12px; }
  button { background:#255c47; border:1px solid #2f7a5e; color:var(--accent); border-radius:8px; padding:10px 12px; cursor:pointer; font-weight:600; }
  .error { color:var(--danger); font-size:12px; }
</style>
</head>
<body>
<form method="post" action="/neosco-launcher/setup">
  <h1><img src="/neosco-launcher/icon.png" alt="" style="width:28px;height:28px;border-radius:6px;vertical-align:middle;margin-right:8px">Create the admin password</h1>
  <p>First run. This password protects the launcher UI and control API on this machine.</p>
  <!--error-->
  <input type="password" name="password" minlength="8" autocomplete="new-password" placeholder="password (8+ characters)" autofocus required>
  <input type="password" name="confirm" minlength="8" autocomplete="new-password" placeholder="confirm password" required>
  <button type="submit">Create password</button>
</form>
</body>
</html>
"#;

fn error_block(error: Option<&str>) -> String {
    error
        .map(|text| format!("<div class=\"error\">{}</div>", escape_html(text)))
        .unwrap_or_default()
}

pub fn login_html(error: Option<&str>) -> String {
    LOGIN_PAGE.replace("<!--error-->", &error_block(error))
}

pub fn setup_html(error: Option<&str>) -> String {
    SETUP_PAGE.replace("<!--error-->", &error_block(error))
}

use crate::supervisor::PublicStatus;

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn maintenance_html(
    message: &str,
    starts_at: Option<&str>,
    ends_at: Option<&str>,
    app: Option<&str>,
) -> String {
    let app_row = app
        .map(|app| format!("<dt>Application</dt><dd>{}</dd>\n    ", escape_html(app)))
        .unwrap_or_default();
    let starts = starts_at
        .map(escape_html)
        .unwrap_or_else(|| "Immediate".into());
    let ends = ends_at
        .map(escape_html)
        .unwrap_or_else(|| "Until disabled".into());
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<link rel="icon" type="image/png" href="/neosco-launcher/favicon.ico">
<link rel="apple-touch-icon" href="/neosco-launcher/icon.png">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Maintenance in progress</title>
<style>
  :root {{ color-scheme: dark; --bg:#111315; --panel:#181b1e; --line:#2a2f34; --text:#e7e9ea; --muted:#9aa3ab; --accent:#fbbf24; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; min-height:100vh; display:grid; place-items:center; background:var(--bg); color:var(--text); font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }}
  main {{ width:min(520px, calc(100vw - 32px)); background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:28px; }}
  h1 {{ margin:0 0 8px; font-size:20px; color:var(--accent); }}
  p {{ margin:0 0 12px; color:var(--muted); }}
  dl {{ display:grid; grid-template-columns:110px 1fr; gap:6px 12px; margin:18px 0; font-size:13px; }}
  dt {{ color:var(--muted); }}
  a {{ color:var(--accent); }}
</style>
</head>
<body>
<main>
  <h1><img src="/neosco-launcher/icon.png" alt="" style="width:28px;height:28px;border-radius:6px;vertical-align:middle;margin-right:8px">Maintenance in progress</h1>
  <p>{message}</p>
  <dl>
    {app_row}<dt>Starts</dt><dd>{starts}</dd>
    <dt>Ends</dt><dd>{ends}</dd>
  </dl>
  <p>Status and schedule: <a href="/neosco-launcher/status">/neosco-launcher/status</a></p>
</main>
</body>
</html>"#,
        message = escape_html(message),
        app_row = app_row,
        starts = starts,
        ends = ends,
    )
}

pub fn public_status_html(status: &PublicStatus) -> String {
    let mut cards = String::new();
    for client in &status.clients {
        let mut components = String::new();
        for component in &client.components {
            components.push_str(&format!(
                "<div class=\"component\"><span>{}</span><span>{}</span><span class=\"health {}\">{}</span></div>",
                escape_html(&component.component),
                escape_html(component.version.as_deref().unwrap_or("-")),
                escape_html(&component.health.to_ascii_lowercase()),
                escape_html(&component.health),
            ));
        }
        let mut maintenance = String::new();
        for window in &client.maintenance {
            maintenance.push_str(&format!(
                "<div class=\"window\"><span>{}</span><span>{}</span>{}</div>",
                escape_html(&window.starts_at),
                escape_html(&window.ends_at),
                window
                    .message
                    .as_deref()
                    .map(|message| format!("<span>{}</span>", escape_html(message)))
                    .unwrap_or_default(),
            ));
        }
        cards.push_str(&format!(
            r#"<article class="client">
  <header>
    <div><strong>{client}</strong><div class="env">{environment}</div></div>
    <span class="status {status_class}">{status}</span>
  </header>
  <div class="components">{components}</div>
  {maintenance}
</article>"#,
            client = escape_html(&client.client),
            environment = escape_html(client.display_name.as_deref().unwrap_or(&client.environment)),
            status = escape_html(&client.status),
            status_class = escape_html(&client.status),
            components = components,
            maintenance = if maintenance.is_empty() {
                String::new()
            } else {
                format!("<div class=\"maintenance\"><div class=\"label\">Maintenance</div>{maintenance}</div>")
            },
        ));
    }
    if cards.is_empty() {
        cards.push_str("<p class=\"empty\">No environments are configured.</p>");
    }
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<link rel="icon" type="image/png" href="/neosco-launcher/favicon.ico">
<link rel="apple-touch-icon" href="/neosco-launcher/icon.png">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Neosco service status</title>
<style>
  :root {{ color-scheme: dark; --bg:#111315; --panel:#181b1e; --line:#2a2f34; --text:#e7e9ea; --muted:#9aa3ab; --accent:#6ee7b7; --warn:#fbbf24; --bad:#f87171; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--text); font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }}
  header.page {{ padding:28px 24px 12px; max-width:980px; margin:0 auto; }}
  h1 {{ margin:0; font-size:20px; }}
  .meta {{ color:var(--muted); font-size:12px; margin-top:4px; }}
  main {{ max-width:980px; margin:0 auto; padding:12px 24px 40px; display:grid; gap:14px; }}
  .client {{ background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:16px; }}
  .client > header {{ display:flex; justify-content:space-between; gap:12px; align-items:flex-start; }}
  .env {{ color:var(--muted); font-size:12px; }}
  .status {{ font-size:11px; padding:3px 9px; border-radius:999px; border:1px solid var(--line); text-transform:uppercase; letter-spacing:.04em; }}
  .status.operational {{ color:var(--accent); border-color:#255c47; }}
  .status.maintenance {{ color:var(--warn); border-color:#6b5320; }}
  .status.degraded, .status.stopped {{ color:var(--bad); border-color:#6b2b2b; }}
  .components {{ margin-top:14px; display:grid; gap:6px; }}
  .component {{ display:grid; grid-template-columns:120px 1fr 90px; gap:8px; font-size:12px; padding:6px 0; border-top:1px solid var(--line); }}
  .health {{ text-align:right; color:var(--muted); }}
  .health.up, .health.serving {{ color:var(--accent); }}
  .health.down {{ color:var(--bad); }}
  .maintenance {{ margin-top:14px; border-top:1px solid var(--line); padding-top:10px; font-size:12px; }}
  .label {{ color:var(--warn); margin-bottom:6px; }}
  .window {{ display:grid; grid-template-columns:1fr 1fr; gap:4px 12px; color:var(--muted); }}
  .empty {{ color:var(--muted); }}
  a {{ color:var(--accent); }}
</style>
</head>
<body>
<header class="page">
  <h1><img src="/neosco-launcher/icon.png" alt="" style="width:28px;height:28px;border-radius:6px;vertical-align:middle;margin-right:8px">Neosco service status</h1>
  <div class="meta">Generated {generated}. Public summary only.</div>
</header>
<main>{cards}</main>
</body>
</html>"#,
        generated = escape_html(&status.generated_at),
        cards = cards,
    )
}
