#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod engine;
mod tray;

use tauri::{Manager, WindowEvent};

use crate::engine::{ensure_engine_running, request_one_time_login_url, resolve_data_dir};

fn main() {
    let data_dir = resolve_data_dir();
    let _engine_url = ensure_engine_running(data_dir.as_deref());
    let target_url = request_one_time_login_url(data_dir.as_deref());

    tauri::Builder::default()
        .setup(move |app| {
            if let Err(err) = tray::setup_tray(app) {
                eprintln!("warning: system tray unavailable: {err}");
            }
            if let Some(window) = app.get_webview_window("main") {
                window.navigate(target_url.clone())?;
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running Neosco Launcher desktop shell");
}
