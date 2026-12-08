#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod engine;
mod tray;

use std::path::{Path, PathBuf};

use tauri::webview::{DownloadEvent, NewWindowResponse};
use tauri::{Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent};

use crate::engine::{
    ensure_engine_running, open_url_in_browser, request_one_time_login_url, resolve_data_dir,
};

/// Returns a non-existing path in `dir` for `name`, appending ` (n)` before the extension.
fn unique_download_path(dir: &Path, name: &str) -> PathBuf {
    let sanitized: String = name
        .chars()
        .map(|c| {
            if matches!(c, '/' | '\\' | ':' | '\0') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let sanitized = if sanitized.trim().is_empty() {
        "download".to_owned()
    } else {
        sanitized
    };
    let candidate = dir.join(&sanitized);
    if !candidate.exists() {
        return candidate;
    }
    let (stem, ext) = match sanitized.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_owned(), format!(".{e}")),
        _ => (sanitized.clone(), String::new()),
    };
    (1..10_000)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|p| !p.exists())
        .unwrap_or(candidate)
}

/// Keeps the app alive when its window closes (close-to-tray) and restores the
/// hidden window when the user clicks the Dock icon on macOS.
fn on_run_event(app_handle: &tauri::AppHandle, event: tauri::RunEvent) {
    #[cfg(target_os = "macos")]
    if let tauri::RunEvent::Reopen { .. } = event {
        tray::show_main_window(app_handle);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (app_handle, event);
    }
}

fn main() {
    let data_dir = resolve_data_dir();
    let _engine_url = ensure_engine_running(data_dir.as_deref());
    let target_url = request_one_time_login_url(data_dir.as_deref());

    tauri::Builder::default()
        .setup(move |app| {
            if let Err(err) = tray::setup_tray(app) {
                eprintln!("warning: system tray unavailable: {err}");
            }
            let download_dir = app
                .path()
                .download_dir()
                .ok()
                .or_else(|| std::env::current_dir().ok());
            // The main window is built here (not in tauri.conf.json) so the webview can save
            // downloads (backups, exports) and open external links in the system browser.
            WebviewWindowBuilder::new(app, "main", WebviewUrl::External(target_url.clone()))
                .title("Neosco Launcher")
                .inner_size(1280.0, 820.0)
                .min_inner_size(360.0, 540.0)
                .resizable(true)
                .on_download(move |_webview, event| {
                    match event {
                        DownloadEvent::Requested { url, destination } => {
                            if let Some(dir) = download_dir.as_deref() {
                                let name = destination
                                    .file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .or_else(|| {
                                        url.path_segments()
                                            .and_then(|mut s| s.next_back().map(str::to_owned))
                                    })
                                    .unwrap_or_else(|| "download".to_owned());
                                *destination = unique_download_path(dir, &name);
                            }
                        }
                        DownloadEvent::Finished { url, path, success } => {
                            eprintln!(
                                "download finished: url={url} path={path:?} success={success}"
                            );
                        }
                        _ => {}
                    }
                    true
                })
                .on_new_window(|url, _features| {
                    if matches!(url.scheme(), "http" | "https") {
                        let _ = open_url_in_browser(&url);
                    }
                    NewWindowResponse::Deny
                })
                .build()?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                // Hide instead of quitting so the engine and apps keep running.
                // macOS can always restore the window from the Dock; elsewhere
                // this only makes sense when the tray icon exists.
                #[cfg(target_os = "macos")]
                {
                    api.prevent_close();
                    let _ = window.hide();
                }
                #[cfg(not(target_os = "macos"))]
                if tray::tray_available() {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building Neosco Launcher desktop shell")
        .run(on_run_event);
}
