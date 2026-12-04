#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use tauri::menu::{CheckMenuItem, Menu};
use tauri::{Manager, RunEvent, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_shell::process::CommandChild;
use tauri_plugin_shell::ShellExt;

struct Engine {
    child: Mutex<Option<CommandChild>>,
    url: String,
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .setup(|app| {
            let data = app.path().app_data_dir()?;
            eprintln!("desktop data: {}", data.display());
            std::fs::create_dir_all(&data)?;
            let address_file = data.join("engine.addr");
            let _ = std::fs::remove_file(&address_file);
            let args = vec![
                "--listen".to_string(),
                "127.0.0.1:0".to_string(),
                "--address-file".to_string(),
                address_file.to_string_lossy().to_string(),
                "--state".to_string(),
                data.join("launcher.db").to_string_lossy().to_string(),
                "--artifacts".to_string(),
                data.join("artifacts").to_string_lossy().to_string(),
                "--logs".to_string(),
                data.join("logs").to_string_lossy().to_string(),
                "--proxy-key".to_string(),
                uuid::Uuid::new_v4().to_string(),
                "--auth".to_string(),
                "password".to_string(),
            ];
            let sidecar = app.shell().sidecar("sma-launcher")?;
            eprintln!("spawning launcher sidecar");
            let (mut rx, child) = sidecar.args(args).spawn()?;
            eprintln!("launcher sidecar spawned");
            tauri::async_runtime::spawn(async move {
                while let Some(event) = rx.recv().await {
                    if let tauri_plugin_shell::process::CommandEvent::Stderr(line) = event {
                        eprintln!("launcher: {}", String::from_utf8_lossy(&line));
                    }
                }
            });
            let address = wait_for_address(&address_file)?;
            eprintln!("launcher address: {address}");
            let url = format!("http://{address}/neosco-launcher/");
            app.manage(Engine {
                child: Mutex::new(Some(child)),
                url: url.clone(),
            });
            let web_ui = CheckMenuItem::with_id(
                app,
                "web-ui",
                "Open Web UI in browser",
                true,
                false,
                None::<&str>,
            )?;
            let menu = Menu::with_items(app, &[&web_ui])?;
            app.set_menu(menu)?;
            WebviewWindowBuilder::new(app, "main", WebviewUrl::External(url.parse()?))
                .title("Neosco Launcher")
                .inner_size(1280.0, 860.0)
                .build()?;
            Ok(())
        })
        .on_menu_event(|app, event| {
            if event.id == "web-ui" {
                let checked = app
                    .menu()
                    .and_then(|menu| menu.get("web-ui"))
                    .and_then(|item| item.as_check_menuitem().cloned())
                    .and_then(|item| item.is_checked().ok())
                    .unwrap_or(false);
                if checked {
                    if let Some(engine) = app.try_state::<Engine>() {
                        let _ = open::that(&engine.url);
                    }
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building Neosco Launcher")
        .run(|app, event| {
            if let RunEvent::Exit = event {
                if let Some(engine) = app.try_state::<Engine>() {
                    if let Some(child) = engine.child.lock().unwrap().take() {
                        let _ = child.kill();
                    }
                }
            }
        });
}

fn wait_for_address(path: &Path) -> Result<String, String> {
    for _ in 0..150 {
        if let Ok(value) = std::fs::read_to_string(path) {
            let value = value.trim();
            if !value.is_empty() {
                return Ok(value.to_string());
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(format!(
        "launcher did not publish its address at {}",
        path.display()
    ))
}
