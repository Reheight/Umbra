//! Tray icon: relay status, start/stop, open and quit. With a relay running
//! and "keep running" on, closing the window hides it to the tray instead.

use std::sync::atomic::{AtomicBool, Ordering};

use tauri::{
    AppHandle, Manager,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

use crate::relay_host::HostState;

/// Closing the window hides it instead (a relay is running and should keep running).
pub static HIDE_ON_CLOSE: AtomicBool = AtomicBool::new(false);

const ID: &str = "umbra";

fn menu(app: &AppHandle, running: bool, url: Option<&str>) -> tauri::Result<Menu<tauri::Wry>> {
    let status = match (running, url) {
        (true, Some(u)) => format!("Relay running at {u}"),
        (true, None) => "Relay running".to_owned(),
        _ => "Relay stopped".to_owned(),
    };
    Menu::with_items(
        app,
        &[
            &MenuItem::with_id(app, "status", status, false, None::<&str>)?,
            &MenuItem::with_id(app, "toggle", if running { "Stop relay" } else { "Start relay" }, true, None::<&str>)?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(app, "open", "Open Umbra", true, None::<&str>)?,
            &MenuItem::with_id(app, "quit", "Quit Umbra", true, None::<&str>)?,
        ],
    )
}

pub fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

pub fn setup(app: &AppHandle) -> tauri::Result<()> {
    let mut b = TrayIconBuilder::with_id(ID)
        .tooltip("Umbra")
        .menu(&menu(app, false, None)?)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, ev| match ev.id().as_ref() {
            "open" => show(app),
            "toggle" => {
                let app = app.clone();
                tauri::async_runtime::spawn(async move {
                    let h = app.state::<HostState>();
                    if h.0.is_running().await {
                        h.0.stop().await;
                        h.0.remember_running(false).await;
                    } else if h.0.start().await.is_ok() {
                        h.0.remember_running(true).await;
                    }
                    crate::relay_host::notify_changed(&app);
                });
            }
            "quit" => {
                let app = app.clone();
                tauri::async_runtime::spawn(async move {
                    app.state::<HostState>().0.stop().await;
                    app.exit(0);
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, ev| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                show(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        b = b.icon(icon.clone());
    }
    b.build(app)?;
    Ok(())
}

/// Bring the tray menu and the close behaviour in line with the relay.
pub fn refresh(app: &AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let s = app.state::<HostState>().0.status().await;
        HIDE_ON_CLOSE.store(s.running && s.config.keep_running, Ordering::Relaxed);
        if let Some(tray) = app.tray_by_id(ID) {
            if let Ok(m) = menu(&app, s.running, s.url.as_deref()) {
                let _ = tray.set_menu(Some(m));
            }
            let _ = tray.set_tooltip(Some(if s.running { "Umbra · relay running" } else { "Umbra" }));
        }
    });
}
