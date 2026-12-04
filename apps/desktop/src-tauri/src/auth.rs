//! Unlock methods: passphrase, "stay signed in" (OS credential store),
//! Windows Hello and FIDO2 hardware keys. The store holds one wrapped copy of
//! the data key per method; this module asks the platform provider for the
//! method's secret and hands it to the core.

use serde::Serialize;
use tauri::{State, WebviewWindow};
use umbra_auth::{AuthError, Secret, device, fido2, hello};
use umbra_core::{Core, SlotInfo, SlotKind, SlotParams, Unlock};
use umbra_crypto::kdf::PassphraseParams;
use zeroize::Zeroizing;

use crate::{AppState, R, core, e};

const PARAMS: PassphraseParams = PassphraseParams::INTERACTIVE;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MethodDto {
    id: i64,
    kind: SlotKind,
    label: String,
    created: u64,
    /// False for a hardware key that only works together with the passphrase.
    standalone: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockInfo {
    methods: Vec<MethodDto>,
    /// The hardware key that must accompany the passphrase, if any.
    required_key: Option<i64>,
    /// Seconds until another attempt is allowed after repeated failures.
    retry_after: u64,
    hello_available: bool,
    fido2_available: bool,
}

fn dto(s: &SlotInfo) -> MethodDto {
    MethodDto { id: s.id, kind: s.params.kind(), label: s.label.clone(), created: s.created, standalone: s.standalone }
}

fn required(slots: &[SlotInfo]) -> Option<i64> {
    slots.iter().find_map(|s| match &s.params {
        SlotParams::Passphrase { second_factor, .. } => *second_factor,
        _ => None,
    })
}

fn auth_err(err: AuthError) -> String {
    match err {
        AuthError::Cancelled => "cancelled".into(),
        other => other.to_string(),
    }
}

fn hwnd(window: &WebviewWindow) -> isize {
    #[cfg(windows)]
    {
        window.hwnd().map(|h| h.0 as isize).unwrap_or(0)
    }
    #[cfg(not(windows))]
    {
        let _ = window;
        0
    }
}

/// Run a provider call (which may show an OS prompt) off the async runtime.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> umbra_auth::Result<T> + Send + 'static) -> R<T> {
    tokio::task::spawn_blocking(f).await.map_err(e)?.map_err(auth_err)
}

/// Ask the provider behind `slot` for its secret.
async fn slot_secret(window: &WebviewWindow, slot: &SlotInfo) -> R<Secret> {
    match slot.params.clone() {
        SlotParams::Device { account } => blocking(move || device::unlock(&account)).await,
        SlotParams::Hello { key_name, challenge } => blocking(move || hello::unlock(&key_name, &challenge)).await,
        SlotParams::Fido2 { credential_id, salt, .. } => {
            let h = hwnd(window);
            blocking(move || fido2::unlock(h, &credential_id, &salt)).await
        }
        SlotParams::Passphrase { .. } => Err("the passphrase is not a saved key".into()),
    }
}

fn find(slots: &[SlotInfo], id: i64) -> R<&SlotInfo> {
    slots.iter().find(|s| s.id == id).ok_or_else(|| "that unlock method no longer exists".to_string())
}

async fn open(s: &State<'_, AppState>, unlock: Unlock<'_>) -> R<()> {
    let c = Core::unlock_with(&s.data_dir, unlock, PARAMS).await.map_err(e)?;
    *s.core.write().await = Some(c);
    Ok(())
}

#[tauri::command]
pub async fn unlock_info(s: State<'_, AppState>) -> R<UnlockInfo> {
    let slots = match s.core.read().await.as_ref() {
        Some(c) => c.slots().map_err(e)?,
        None => Core::unlock_methods(&s.data_dir, PARAMS).map_err(e)?,
    };
    Ok(UnlockInfo {
        methods: slots.iter().map(dto).collect(),
        required_key: required(&slots),
        retry_after: Core::retry_after(&s.data_dir),
        hello_available: tokio::task::spawn_blocking(hello::available).await.unwrap_or(false),
        fido2_available: fido2::available(),
    })
}

/// Unlock with the passphrase. When the profile requires its hardware key,
/// this also prompts for the key.
#[tauri::command]
pub async fn unlock(s: State<'_, AppState>, window: WebviewWindow, passphrase: String) -> R<()> {
    let passphrase = Zeroizing::new(passphrase);
    if s.core.read().await.is_some() {
        return Ok(());
    }
    let slots = Core::unlock_methods(&s.data_dir, PARAMS).map_err(e)?;
    let second = match required(&slots) {
        Some(id) => Some(slot_secret(&window, find(&slots, id)?).await?),
        None => None,
    };
    open(&s, Unlock::Passphrase { passphrase: &passphrase, second: second.as_deref() }).await
}

/// Unlock with a saved method: this device, Windows Hello or a hardware key.
#[tauri::command]
pub async fn unlock_slot(s: State<'_, AppState>, window: WebviewWindow, id: i64) -> R<()> {
    if s.core.read().await.is_some() {
        return Ok(());
    }
    let slots = Core::unlock_methods(&s.data_dir, PARAMS).map_err(e)?;
    let slot = find(&slots, id)?;
    if !slot.standalone {
        return Err("this key only works together with the passphrase".into());
    }
    let secret = slot_secret(&window, slot).await?;
    open(&s, Unlock::Secret { slot: id, secret: &secret }).await
}

fn random_name(prefix: &str) -> String {
    let r: [u8; 12] = umbra_crypto::random_bytes();
    format!("{prefix}-{}", r.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// Enroll another way to unlock this profile on this machine. `passphrase`
/// is the current passphrase: an unlocked session alone cannot add one.
#[tauri::command]
pub async fn enroll_method(
    s: State<'_, AppState>,
    window: WebviewWindow,
    kind: SlotKind,
    label: String,
    passphrase: String,
) -> R<MethodDto> {
    let passphrase = Zeroizing::new(passphrase);
    let c = core(&s).await?;
    if c.required_key().map_err(e)?.is_some() {
        return Err("a hardware key is required for every unlock, so other methods are disabled".into());
    }
    let existing = c.slots().map_err(e)?;
    let one_only = |k: SlotKind| existing.iter().any(|x| x.params.kind() == k);
    let (params, secret, label) = match kind {
        SlotKind::Device => {
            if one_only(SlotKind::Device) {
                return Err("this device is already remembered".into());
            }
            let account = random_name("profile");
            let a = account.clone();
            let secret = blocking(move || device::enroll(&a)).await?;
            (SlotParams::Device { account }, secret, "This device".to_string())
        }
        SlotKind::Hello => {
            if one_only(SlotKind::Hello) {
                return Err("Windows Hello is already set up".into());
            }
            let key_name = random_name("umbra");
            let challenge: [u8; 32] = umbra_crypto::random_bytes();
            let k = key_name.clone();
            let secret = blocking(move || hello::enroll(&k, &challenge)).await?;
            (SlotParams::Hello { key_name, challenge }, secret, "Windows Hello".to_string())
        }
        SlotKind::Fido2 => {
            let h = hwnd(&window);
            let label = if label.trim().is_empty() { "Security key".to_string() } else { label };
            let l = label.clone();
            let got = blocking(move || fido2::enroll(h, &l)).await?;
            let p = SlotParams::Fido2 { credential_id: got.credential_id, salt: got.salt, rp_id: fido2::RP_ID.into() };
            (p, got.secret, label)
        }
        SlotKind::Passphrase => return Err("the passphrase is always enrolled".into()),
    };
    let cleanup = params.clone();
    match c.add_slot(&passphrase, &label, params, &secret) {
        Ok(id) => {
            let slots = c.slots().map_err(e)?;
            Ok(dto(find(&slots, id)?))
        }
        Err(err) => {
            forget(&cleanup).await;
            Err(e(err))
        }
    }
}

/// Remove what a provider saved outside the database.
async fn forget(params: &SlotParams) {
    match params.clone() {
        SlotParams::Device { account } => {
            let _ = blocking(move || device::forget(&account)).await;
        }
        SlotParams::Hello { key_name, .. } => {
            let _ = blocking(move || hello::forget(&key_name)).await;
        }
        _ => {}
    }
}

#[tauri::command]
pub async fn remove_method(s: State<'_, AppState>, id: i64) -> R<()> {
    let c = core(&s).await?;
    let slots = c.slots().map_err(e)?;
    let slot = find(&slots, id)?.clone();
    c.remove_slot(id).map_err(e)?;
    forget(&slot.params).await;
    Ok(())
}

/// Switch between "any method unlocks" and "passphrase and hardware key
/// together". Requiring the key removes every other saved method.
#[tauri::command]
pub async fn set_key_required(
    s: State<'_, AppState>,
    window: WebviewWindow,
    passphrase: String,
    id: i64,
    required: bool,
) -> R<()> {
    let passphrase = Zeroizing::new(passphrase);
    let c = core(&s).await?;
    let slots = c.slots().map_err(e)?;
    let slot = find(&slots, id)?;
    if slot.params.kind() != SlotKind::Fido2 {
        return Err("only a hardware key can be required".into());
    }
    let secret = slot_secret(&window, slot).await?;
    if required {
        c.require_key(&passphrase, id, &secret).map_err(e)?;
        // Their wrapped keys are gone from the database; drop the OS-side halves too.
        for other in slots.iter().filter(|x| x.id != id) {
            forget(&other.params).await;
        }
    } else {
        c.relax_key(&passphrase, &secret).map_err(e)?;
    }
    Ok(())
}

/// `current` is the current passphrase, `passphrase` the new one.
#[tauri::command]
pub async fn change_passphrase(
    s: State<'_, AppState>,
    window: WebviewWindow,
    current: String,
    passphrase: String,
) -> R<()> {
    let current = Zeroizing::new(current);
    let passphrase = Zeroizing::new(passphrase);
    let c = core(&s).await?;
    let second = required_secret(&window, &c).await?;
    c.change_passphrase(&current, &passphrase, second.as_deref()).await.map_err(e)
}

/// The required hardware key's secret, when one is required: asked for
/// (touch the key) so that a check of the current passphrase covers both.
pub(crate) async fn required_secret(window: &WebviewWindow, c: &Core) -> R<Option<Secret>> {
    let slots = c.slots().map_err(e)?;
    match required(&slots) {
        Some(id) => Ok(Some(slot_secret(window, find(&slots, id)?).await?)),
        None => Ok(None),
    }
}
