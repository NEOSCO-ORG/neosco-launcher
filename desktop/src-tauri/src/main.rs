#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::Deserialize;
use tauri::{Manager, Url};

const DEFAULT_ADMIN_URL: &str = "http://127.0.0.1:41000/neosco-launcher/";
const PUBLIC_PREFIX: &str = "/neosco-launcher/";

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeInfo {
    #[serde(alias = "admin_url")]
    admin_url: Option<String>,
    #[serde(alias = "admin_bind", alias = "adminAddr", alias = "admin_addr")]
    admin_bind: Option<String>,
    #[serde(alias = "admin_port")]
    admin_port: Option<u16>,
}

/// Resolves the launcher data directory using `NEOSCO_DATA_DIR` when set, or
/// the platform app-data directory via `directories::ProjectDirs`.
fn resolve_data_dir() -> Option<PathBuf> {
    if let Some(env_dir) = std::env::var_os("NEOSCO_DATA_DIR") {
        let trimmed = env_dir.to_string_lossy().trim().to_owned();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }

    ProjectDirs::from("", "", "neosco-launcher").map(|dirs| dirs.data_local_dir().to_path_buf())
}

/// Ensures a URL string or bind address targets the launcher UI path and parses
/// cleanly as a `Url`.
fn parse_admin_url(raw: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let candidate = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };

    let mut parsed = Url::parse(&candidate).ok()?;
    if parsed.path().is_empty() || parsed.path() == "/" {
        parsed.set_path(PUBLIC_PREFIX);
    }
    Some(parsed)
}

fn resolve_admin_url_from_json(contents: &str) -> Option<Url> {
    let runtime: RuntimeInfo = serde_json::from_str(contents).ok()?;
    if let Some(url) = runtime.admin_url.as_deref().and_then(parse_admin_url) {
        return Some(url);
    }
    if let Some(bind) = runtime.admin_bind.as_deref().and_then(parse_admin_url) {
        return Some(bind);
    }
    if let Some(port) = runtime.admin_port {
        return parse_admin_url(&format!("127.0.0.1:{port}"));
    }
    None
}

fn resolve_admin_url_from_dir(data_dir: Option<&Path>) -> Url {
    if let Some(dir) = data_dir {
        let runtime_path = dir.join("runtime.json");
        if let Ok(contents) = std::fs::read_to_string(runtime_path)
            && let Some(url) = resolve_admin_url_from_json(&contents)
        {
            return url;
        }
    }

    Url::parse(DEFAULT_ADMIN_URL).expect("default admin URL must be valid")
}

fn main() {
    let data_dir = resolve_data_dir();
    let target_url = resolve_admin_url_from_dir(data_dir.as_deref());

    tauri::Builder::default()
        .setup(move |app| {
            if let Some(window) = app.get_webview_window("main") {
                window.navigate(target_url.clone())?;
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running Neosco Launcher desktop shell");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_admin_url_from_camel_or_snake_case_runtime_json() {
        let camel = r#"{"adminBind":"127.0.0.1:41010"}"#;
        assert_eq!(
            resolve_admin_url_from_json(camel).unwrap().as_str(),
            "http://127.0.0.1:41010/neosco-launcher/"
        );

        let snake = r#"{"admin_url":"http://127.0.0.1:41002/neosco-launcher/"}"#;
        assert_eq!(
            resolve_admin_url_from_json(snake).unwrap().as_str(),
            "http://127.0.0.1:41002/neosco-launcher/"
        );

        let port_only = r#"{"adminPort":41005}"#;
        assert_eq!(
            resolve_admin_url_from_json(port_only).unwrap().as_str(),
            "http://127.0.0.1:41005/neosco-launcher/"
        );
    }

    #[test]
    fn falls_back_to_default_admin_url_when_missing() {
        let resolved = resolve_admin_url_from_dir(None);
        assert_eq!(resolved.as_str(), DEFAULT_ADMIN_URL);
    }
}
