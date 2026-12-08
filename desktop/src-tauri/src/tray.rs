use std::sync::atomic::{AtomicBool, Ordering};

use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};

use crate::engine::{
    install_host_service, open_url_in_browser, request_one_time_login_url, resolve_data_dir,
    shutdown_stop_all,
};

static TRAY_AVAILABLE: AtomicBool = AtomicBool::new(false);

/// Whether the tray icon was created successfully. Used to decide if closing
/// the main window can hide it (there must still be a way to bring it back).
pub fn tray_available() -> bool {
    TRAY_AVAILABLE.load(Ordering::Relaxed)
}

pub const MENU_SHOW: &str = "show";
pub const MENU_OPEN_BROWSER: &str = "open_browser";
pub const MENU_INSTALL_SERVICE: &str = "install_service";
pub const MENU_QUIT_DETACH: &str = "quit_detach";
pub const MENU_STOP_AND_QUIT: &str = "stop_and_quit";

pub fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let show = MenuItemBuilder::with_id(MENU_SHOW, "Show Window").build(app)?;
    let open_browser =
        MenuItemBuilder::with_id(MENU_OPEN_BROWSER, "Open Web UI in Browser").build(app)?;
    let install_service =
        MenuItemBuilder::with_id(MENU_INSTALL_SERVICE, "Install as Service").build(app)?;
    let quit_detach =
        MenuItemBuilder::with_id(MENU_QUIT_DETACH, "Quit (Leave Engine Running)").build(app)?;
    let stop_and_quit =
        MenuItemBuilder::with_id(MENU_STOP_AND_QUIT, "Stop All Apps & Quit").build(app)?;

    let menu = MenuBuilder::new(app)
        .items(&[
            &show,
            &open_browser,
            &install_service,
            &quit_detach,
            &stop_and_quit,
        ])
        .build()?;

    let mut builder = TrayIconBuilder::new()
        .menu(&menu)
        .tooltip("Neosco Launcher")
        // Left click restores the window; the menu stays on right click (macOS/Windows).
        .show_menu_on_left_click(false)
        .on_menu_event(|app_handle: &AppHandle, event| {
            handle_tray_action(app_handle, event.id().as_ref());
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;
    TRAY_AVAILABLE.store(true, Ordering::Relaxed);
    Ok(())
}

/// Restores the hidden/minimized main window and brings it to the front.
pub fn show_main_window(app_handle: &AppHandle) {
    // Unhide the whole app first: on macOS the user may have used Cmd+H,
    // which hides every window without firing a window event.
    #[cfg(target_os = "macos")]
    let _ = app_handle.show();
    if let Some(window) = app_handle.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

pub fn handle_tray_action(app_handle: &AppHandle, action_id: &str) {
    let data_dir = resolve_data_dir();
    match action_id {
        MENU_SHOW => {
            show_main_window(app_handle);
        }
        MENU_OPEN_BROWSER => {
            let url = request_one_time_login_url(data_dir.as_deref());
            let _ = open_url_in_browser(&url);
        }
        MENU_INSTALL_SERVICE => {
            let _ = install_host_service(data_dir.as_deref());
        }
        MENU_QUIT_DETACH => {
            app_handle.exit(0);
        }
        MENU_STOP_AND_QUIT => {
            let _ = shutdown_stop_all(data_dir.as_deref());
            app_handle.exit(0);
        }
        _ => {}
    }
}
