//! Linked devices: listing, linking a new one, and unlinking.

use tauri::{State, ipc::Channel};
use umbra_core::{Core, DeviceDto};
use umbra_crypto::kdf::PassphraseParams;
use zeroize::Zeroizing;

use crate::{AppState, R, core, e};

#[tauri::command]
pub async fn devices(s: State<'_, AppState>) -> R<Vec<DeviceDto>> {
    Ok(core(&s).await?.devices())
}

#[tauri::command]
pub async fn rename_device(s: State<'_, AppState>, name: String) -> R<()> {
    core(&s).await?.rename_device(&name).await.map_err(e)
}

#[tauri::command]
pub async fn revoke_device(s: State<'_, AppState>, device: String) -> R<()> {
    core(&s).await?.revoke_device(&device).await.map_err(e)
}

/// Show a one-time code for a new device. Returns the code.
#[tauri::command]
pub async fn link_start(s: State<'_, AppState>) -> R<String> {
    core(&s).await?.link_start().await.map_err(e)
}

#[tauri::command]
pub async fn link_cancel(s: State<'_, AppState>) -> R<()> {
    core(&s).await?.link_cancel().await;
    Ok(())
}

/// The user compared the check digits and approved the new device.
#[tauri::command]
pub async fn link_confirm(s: State<'_, AppState>, history: bool) -> R<()> {
    core(&s).await?.link_confirm(history).await.map_err(e)
}

#[tauri::command]
pub async fn mark_read(s: State<'_, AppState>, conv: String, channel: String) -> R<()> {
    core(&s).await?.mark_read(&conv, &channel).await.map_err(e)
}

/// Set this device up from an existing one. `on_digits` receives the check
/// digits to show while the other device's approval is pending; the command
/// returns once the profile exists and is unlocked.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn link_device(
    s: State<'_, AppState>,
    passphrase: String,
    code: String,
    name: String,
    socks5: Option<String>,
    route: Option<umbra_core::NetRoute>,
    prefs: Option<umbra_core::Prefs>,
    on_digits: Channel<String>,
) -> R<()> {
    let (passphrase, code) = (Zeroizing::new(passphrase), Zeroizing::new(code));
    if passphrase.chars().count() < 8 {
        return Err("passphrase must be at least 8 characters".into());
    }
    let c = Core::link(
        &s.data_dir,
        &passphrase,
        &code,
        &name,
        socks5.as_deref(),
        route.unwrap_or_default(),
        prefs.unwrap_or_default(),
        PassphraseParams::INTERACTIVE,
        move |d| {
            let _ = on_digits.send(d);
        },
    )
    .await
    .map_err(e)?;
    *s.core.write().await = Some(c);
    Ok(())
}
