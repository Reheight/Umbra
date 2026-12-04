//! Things the shell does around the core: locking when idle or when the OS
//! session locks, desktop notifications and the taskbar badge, the protected
//! clipboard for the recovery phrase, and backup files.

use std::{
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use base64::Engine as _;
use serde::Deserialize;
use tauri::{
    AppHandle, Emitter, Manager, State, WebviewWindow,
    ipc::{InvokeBody, Request, Response},
};
use tauri_plugin_notification::NotificationExt;
use umbra_core::{Core, NotifyMode, Prefs};
use umbra_crypto::kdf::PassphraseParams;
use zeroize::Zeroizing;

use crate::{AppState, R, core, e};

/// How long the recovery phrase may stay on the clipboard.
const CLIPBOARD_SECS: u64 = 60;
/// A gap this long between watchdog ticks means the machine was asleep.
const SLEEP_GAP_MS: u64 = 60_000;

#[derive(Default)]
pub(crate) struct Activity {
    /// Last user input reported by the UI (ms since the epoch).
    last: AtomicU64,
    /// In a call: don't lock on idle or session lock (the mic is in use).
    busy: AtomicBool,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Why the watchdog should lock now, if it should.
fn lock_reason(prefs: &Prefs, idle_ms: u64, slept: bool, session_locked: bool, busy: bool) -> Option<&'static str> {
    if busy {
        return None;
    }
    if prefs.lock_with_system && (slept || session_locked) {
        return Some("system");
    }
    if prefs.auto_lock_minutes > 0 && idle_ms >= u64::from(prefs.auto_lock_minutes) * 60_000 {
        return Some("idle");
    }
    None
}

/// Lock the profile when it has been idle too long, or when the OS session
/// locks or the machine sleeps. Runs in Rust so that a throttled or hidden
/// webview can't delay it.
pub(crate) fn spawn_watchdog(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let mut last_tick = now_ms();
        let mut was_open = false;
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let now = now_ms();
            let slept = now.saturating_sub(last_tick) > SLEEP_GAP_MS;
            last_tick = now;
            let state = app.state::<AppState>();
            let Some(prefs) = state.core.read().await.as_ref().map(Core::prefs) else {
                was_open = false;
                continue;
            };
            if !was_open {
                // Just unlocked: the idle clock starts now.
                was_open = true;
                state.activity.last.store(now, Ordering::Relaxed);
                continue;
            }
            let session_locked = prefs.lock_with_system
                && tokio::task::spawn_blocking(umbra_auth::session::locked).await.unwrap_or(false);
            let idle = now.saturating_sub(state.activity.last.load(Ordering::Relaxed));
            let busy = state.activity.busy.load(Ordering::Relaxed);
            let Some(reason) = lock_reason(&prefs, idle, slept, session_locked, busy) else { continue };
            if let Some(c) = state.core.write().await.take() {
                c.shutdown();
                was_open = false;
                tracing::info!(reason, "locked automatically");
                let _ = app.emit("umbra-locked", reason);
            }
        }
    });
}

/// The UI saw user input.
#[tauri::command]
pub async fn touch(s: State<'_, AppState>) -> R<()> {
    s.activity.last.store(now_ms(), Ordering::Relaxed);
    Ok(())
}

/// The UI entered or left a call.
#[tauri::command]
pub async fn set_busy(s: State<'_, AppState>, busy: bool) -> R<()> {
    s.activity.busy.store(busy, Ordering::Relaxed);
    s.activity.last.store(now_ms(), Ordering::Relaxed);
    Ok(())
}

#[tauri::command]
pub async fn update_prefs(s: State<'_, AppState>, prefs: Prefs) -> R<()> {
    core(&s).await?.update_prefs(prefs).await.map_err(e)
}

#[tauri::command]
pub async fn set_muted(s: State<'_, AppState>, conv: String, muted: bool) -> R<()> {
    core(&s).await?.set_muted(&conv, muted).map_err(e)
}

// ---------------------------------------------------------------- backup

#[tauri::command]
/// `current` is this profile's passphrase: the file carries the root secret,
/// so an unlocked session alone cannot export one.
pub async fn export_backup(
    s: State<'_, AppState>,
    window: tauri::WebviewWindow,
    current: String,
    passphrase: String,
    history: bool,
) -> R<Response> {
    let current = Zeroizing::new(current);
    let passphrase = Zeroizing::new(passphrase);
    let c = core(&s).await?;
    let second = crate::auth::required_secret(&window, &c).await?;
    let bytes = c
        .export_backup(&current, second.as_deref(), &passphrase, history, PassphraseParams::INTERACTIVE)
        .await
        .map_err(e)?;
    Ok(Response::new(bytes))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportMeta {
    backup_passphrase: String,
    passphrase: String,
}

/// Raw-body upload of a backup file; the two passphrases travel as base64url
/// JSON in `x-meta` (the IPC channel is in-process, never the network).
#[tauri::command]
pub async fn import_backup(s: State<'_, AppState>, request: Request<'_>) -> R<()> {
    let InvokeBody::Raw(data) = request.body() else { return Err("expected raw body".into()) };
    let meta = request.headers().get("x-meta").and_then(|v| v.to_str().ok()).ok_or("missing x-meta")?;
    let raw = Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(meta).map_err(e)?);
    let meta: ImportMeta = serde_json::from_slice(&raw).map_err(e)?;
    let (backup_pass, pass) = (Zeroizing::new(meta.backup_passphrase), Zeroizing::new(meta.passphrase));
    if pass.chars().count() < 8 {
        return Err("passphrase must be at least 8 characters".into());
    }
    let c = Core::import_backup(&s.data_dir, data, &backup_pass, &pass, PassphraseParams::INTERACTIVE).await.map_err(e)?;
    *s.core.write().await = Some(c);
    Ok(())
}

// ---------------------------------------------------------------- clipboard

/// Copy a secret so that it stays out of clipboard history and cloud sync,
/// and clear it again after a minute unless something else was copied.
/// Returns the number of seconds until it is cleared.
#[tauri::command]
pub async fn copy_secret(text: String) -> R<u64> {
    let text = Zeroizing::new(text);
    let token = tokio::task::spawn_blocking(move || umbra_auth::clipboard::copy_secret(&text))
        .await
        .map_err(e)?
        .map_err(e)?;
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(CLIPBOARD_SECS)).await;
        let _ = tokio::task::spawn_blocking(move || umbra_auth::clipboard::clear_if_unchanged(token)).await;
    });
    Ok(CLIPBOARD_SECS)
}

// ---------------------------------------------------------------- notifications

/// The one body text Private mode may use besides "New message".
const DIRECT_TEXT: &str = "You have a new mention or direct message";

/// What a notification may show under `mode` (`None`: locked). The webview
/// composes the text, but the notification preference is enforced here:
/// in Private mode no name or message text gets through whatever it sends.
fn notification(mode: Option<NotifyMode>, title: String, body: String) -> Option<(String, String)> {
    match mode? {
        NotifyMode::Off => None,
        NotifyMode::Private => {
            let body = if body == DIRECT_TEXT { DIRECT_TEXT } else { "New message" };
            Some(("Umbra".into(), body.into()))
        }
        NotifyMode::Full => Some((title.chars().take(80).collect(), body.chars().take(200).collect())),
    }
}

/// Show a desktop notification. The UI decides when to notify, but what the
/// notification may say follows the profile's preference (see
/// [`notification`]); `attention` also flashes the taskbar button.
#[tauri::command]
pub async fn notify(
    app: AppHandle,
    window: WebviewWindow,
    s: State<'_, AppState>,
    title: String,
    body: String,
    attention: bool,
) -> R<()> {
    let mode = s.core.read().await.as_ref().map(|c| c.prefs().notifications);
    let Some((title, body)) = notification(mode, title, body) else { return Ok(()) };
    app.notification().builder().title(title).body(body).show().map_err(e)?;
    if attention && !window.is_focused().unwrap_or(true) {
        let _ = window.request_user_attention(Some(tauri::UserAttentionType::Informational));
    }
    Ok(())
}

/// A small red dot, drawn here so no image decoder is needed.
#[cfg(windows)]
fn badge_icon() -> tauri::image::Image<'static> {
    const N: u32 = 32;
    let mut rgba = vec![0u8; (N * N * 4) as usize];
    let c = (N as f32 - 1.0) / 2.0;
    for y in 0..N {
        for x in 0..N {
            let d = ((x as f32 - c).powi(2) + (y as f32 - c).powi(2)).sqrt();
            // One pixel of soft edge.
            let a = (c - d + 0.5).clamp(0.0, 1.0);
            let i = ((y * N + x) * 4) as usize;
            rgba[i..i + 4].copy_from_slice(&[0xf0, 0x3e, 0x4f, (a * 255.0) as u8]);
        }
    }
    tauri::image::Image::new_owned(rgba, N, N)
}

/// Show how many mentions and direct messages are waiting: a dot on the
/// taskbar button and a count in the window title. Never any content.
#[tauri::command]
pub async fn set_badge(window: WebviewWindow, count: u32) -> R<()> {
    let title = if count == 0 { "Umbra".to_owned() } else { format!("({count}) Umbra") };
    window.set_title(&title).map_err(e)?;
    #[cfg(windows)]
    window.set_overlay_icon(if count == 0 { None } else { Some(badge_icon()) }).map_err(e)?;
    Ok(())
}

/// Open a web link in the system browser. Only plain http(s) URLs, passed
/// as one argument (never through a shell).
#[tauri::command]
pub async fn open_url(url: String) -> R<()> {
    if !valid_web_url(&url) {
        return Err("Only http and https links can be opened".into());
    }
    #[cfg(windows)]
    let mut cmd = {
        let mut c = std::process::Command::new("rundll32.exe");
        c.args(["url.dll,FileProtocolHandler", &url]);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(&url);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(&url);
        c
    };
    cmd.spawn().map_err(e)?;
    Ok(())
}

fn valid_web_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    (lower.starts_with("https://") || lower.starts_with("http://"))
        && url.len() <= 2048
        && url.len() > 8
        && !url.chars().any(|c| c.is_control() || c.is_whitespace() || c == '"')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefs(minutes: u32, with_system: bool) -> Prefs {
        Prefs { auto_lock_minutes: minutes, lock_with_system: with_system, ..Default::default() }
    }

    #[test]
    fn only_plain_web_urls_open() {
        assert!(valid_web_url("https://example.org/a?b=c"));
        assert!(!valid_web_url("file:///C:/Windows"));
        assert!(!valid_web_url("https://x.org/ --flag"));
        assert!(!valid_web_url("javascript:alert(1)"));
        assert!(!valid_web_url("https://"));
    }

    #[test]
    fn locks_when_idle_long_enough() {
        let p = prefs(5, false);
        assert_eq!(lock_reason(&p, 5 * 60_000 - 1, false, false, false), None);
        assert_eq!(lock_reason(&p, 5 * 60_000, false, false, false), Some("idle"));
        // 0 = never.
        assert_eq!(lock_reason(&prefs(0, false), u64::MAX, false, false, false), None);
    }

    #[test]
    fn locks_with_the_system_only_when_asked() {
        assert_eq!(lock_reason(&prefs(0, true), 0, false, true, false), Some("system"));
        assert_eq!(lock_reason(&prefs(0, true), 0, true, false, false), Some("system"));
        assert_eq!(lock_reason(&prefs(0, false), 0, true, true, false), None);
    }

    /// Manual check: in Private mode nothing the webview passes (names,
    /// message text) reaches the notification; Off and locked show nothing.
    #[test]
    fn private_notifications_never_carry_content() {
        let leak = ("Mallory in Secret Club".to_string(), "the launch code is 1234".to_string());
        let (t, b) = notification(Some(NotifyMode::Private), leak.0.clone(), leak.1.clone()).unwrap();
        assert_eq!(t, "Umbra");
        assert_eq!(b, "New message");
        let (_, b) = notification(Some(NotifyMode::Private), "x".into(), DIRECT_TEXT.into()).unwrap();
        assert_eq!(b, DIRECT_TEXT);
        assert!(notification(Some(NotifyMode::Off), leak.0.clone(), leak.1.clone()).is_none());
        assert!(notification(None, leak.0.clone(), leak.1.clone()).is_none(), "locked");
        assert_eq!(notification(Some(NotifyMode::Full), leak.0.clone(), leak.1.clone()), Some(leak));
    }

    #[test]
    fn never_locks_during_a_call() {
        assert_eq!(lock_reason(&prefs(1, true), u64::MAX, true, true, true), None);
    }
}
