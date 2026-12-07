//! # umbra-web
//!
//! The web edition's engine: the same `umbra-core` the desktop app runs,
//! compiled to WebAssembly and run inside a dedicated Web Worker
//! (`apps/desktop/src/lib/web/engine.worker.ts`). It stands in for the
//! Tauri shell: [`WebEngine::call`] takes the same command names and
//! arguments as the desktop app's IPC commands, so the Svelte UI talks to
//! either through one `Backend` interface.
//!
//! What a browser cannot do is refused here with an `unsupported:` error
//! and hidden in the UI: the hop network, SOCKS5 proxies, hosting a relay,
//! Windows Hello and hardware keys, the tray and the updater.

#![cfg(target_arch = "wasm32")]

/// Every block of memory is zeroed as it is freed, so decrypted messages and
/// group state do not linger in the engine's memory after a lock.
#[global_allocator]
static ALLOC: umbra_crypto::wipe::WipeOnFree = umbra_crypto::wipe::WipeOnFree::SYSTEM;

use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    rc::Rc,
    time::Duration,
};

use js_sys::{Function, Promise, Uint8Array};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::sync::broadcast::error::RecvError;
use umbra_core::{
    ActionInput, CallSignalDto, Core, CoreEvent, NotifyMode, Prefs, Settings, SlotInfo, SlotParams, Unlock,
};
use umbra_crypto::kdf::PassphraseParams;
use umbra_net::rt;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;
use zeroize::Zeroizing;

const PARAMS: PassphraseParams = PassphraseParams::INTERACTIVE;
/// Where the profile lives in the browser's storage (a name in the VFS).
const DATA_DIR: &str = "/umbra/profile";
/// A gap this long between watchdog ticks means the computer slept (or the
/// browser froze the worker), which counts as the system locking.
const SLEEP_GAP_MS: u64 = 180_000;

type R<T> = Result<T, String>;

fn e(err: impl std::fmt::Display) -> String {
    err.to_string()
}

/// Turned away because the browser can't do it.
fn unsupported(what: &str) -> String {
    format!("unsupported: {what} is not available in the web edition. Use the desktop app for it.")
}

#[wasm_bindgen(start)]
fn start() {
    console_error_panic_hook::set_once();
    tracing_wasm::set_as_global_default_with_config(
        tracing_wasm::WASMLayerConfigBuilder::new().set_max_level(tracing::Level::INFO).build(),
    );
}

struct State {
    core: RefCell<Option<Core>>,
    data_dir: PathBuf,
    /// Last user input the page reported (ms since the epoch).
    last_input: Cell<u64>,
    /// In a call: don't lock when idle.
    busy: Cell<bool>,
    on_locked: RefCell<Option<Function>>,
    /// The watchdog for the current unlock; replaced at each unlock.
    watchdog: RefCell<Option<rt::JoinHandle<()>>>,
}

impl State {
    fn core(&self) -> R<Core> {
        self.core.borrow().clone().ok_or_else(|| "locked".to_string())
    }

    fn set_core(self: &Rc<Self>, c: Core) {
        if let Some(old) = self.core.borrow_mut().replace(c) {
            old.shutdown();
        }
        self.last_input.set(umbra_proto::now_ms());
        if let Some(w) = self.watchdog.borrow_mut().replace(rt::spawn(watchdog(Rc::downgrade(self)))) {
            w.abort();
        }
    }

    fn lock(&self, reason: Option<&str>) {
        let Some(c) = self.core.borrow_mut().take() else { return };
        c.shutdown();
        if let Some(w) = self.watchdog.borrow_mut().take() {
            w.abort();
        }
        if let (Some(reason), Some(cb)) = (reason, self.on_locked.borrow().as_ref()) {
            let _ = cb.call1(&JsValue::NULL, &JsValue::from_str(reason));
        }
    }
}

/// Lock when idle too long, or after the computer slept. Same rules as the
/// desktop app's watchdog, without the OS session lock (a page can't see it).
async fn watchdog(state: std::rc::Weak<State>) {
    let mut last_tick = umbra_proto::now_ms();
    loop {
        rt::sleep(Duration::from_secs(2)).await;
        let Some(st) = state.upgrade() else { return };
        let now = umbra_proto::now_ms();
        let slept = now.saturating_sub(last_tick) > SLEEP_GAP_MS;
        last_tick = now;
        let Some(prefs) = st.core.borrow().as_ref().map(Core::prefs) else { return };
        if st.busy.get() {
            continue;
        }
        let idle = now.saturating_sub(st.last_input.get());
        let reason = if prefs.lock_with_system && slept {
            Some("system")
        } else if prefs.auto_lock_minutes > 0 && idle >= u64::from(prefs.auto_lock_minutes) * 60_000 {
            Some("idle")
        } else {
            None
        };
        if let Some(reason) = reason {
            tracing::info!(reason, "locked automatically");
            st.lock(Some(reason));
            return;
        }
    }
}

// Arguments and results cross as JSON, as they do over Tauri's IPC, so the
// UI sees exactly what the desktop app gives it. (Some values, such as
// permission bitmasks, are u64s past 2^53: JSON carries them the way the
// desktop app always has, where a direct JS conversion would refuse them.)

fn from_js<T: DeserializeOwned>(v: JsValue) -> R<T> {
    if v.is_undefined() || v.is_null() {
        return serde_json::from_str("{}").map_err(|err| format!("bad arguments: {err}"));
    }
    let json: String = js_sys::JSON::stringify(&v).map_err(|_| "bad arguments: not JSON".to_string())?.into();
    serde_json::from_str(&json).map_err(|err| format!("bad arguments: {err}"))
}

fn to_js<T: Serialize>(v: &T) -> R<JsValue> {
    let json = serde_json::to_string(v).map_err(e)?;
    js_sys::JSON::parse(&json).map_err(|_| "the engine produced invalid JSON".to_string())
}

/// Settle a JS promise from a Rust future, with errors as plain strings,
/// the way Tauri's IPC rejects.
fn promise(fut: impl std::future::Future<Output = R<JsValue>> + 'static) -> Promise {
    future_to_promise(async move { fut.await.map_err(|err| JsValue::from_str(&err)) })
}

/// Declare a command's arguments (camelCase in JS, like Tauri's) and bind
/// them as locals.
macro_rules! args {
    ($v:expr; $($f:ident : $t:ty),* $(,)?) => {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct A { $($f: $t),* }
        let A { $($f),* } = from_js::<A>($v)?;
    };
}

fn check_passphrase(p: &str) -> R<()> {
    if p.chars().count() < 8 {
        return Err("passphrase must be at least 8 characters".into());
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MethodDto {
    id: i64,
    kind: umbra_core::SlotKind,
    label: String,
    created: u64,
    standalone: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnlockInfo {
    methods: Vec<MethodDto>,
    required_key: Option<i64>,
    retry_after: u64,
    hello_available: bool,
    fido2_available: bool,
}

fn required(slots: &[SlotInfo]) -> Option<i64> {
    slots.iter().find_map(|s| match &s.params {
        SlotParams::Passphrase { second_factor, .. } => *second_factor,
        _ => None,
    })
}

/// A profile that needs a hardware key with its passphrase can't be opened
/// here: a page can't reach the key the way the desktop app does.
fn refuse_required_key(slots: &[SlotInfo]) -> R<()> {
    match required(slots) {
        Some(_) => Err(unsupported("a profile that requires a hardware key")),
        None => Ok(()),
    }
}

#[derive(Serialize)]
struct SfuLabels {
    mine: String,
    labels: Vec<(String, String)>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConvList {
    convs: Vec<umbra_core::ConvSummary>,
    pending: Vec<umbra_core::PendingJoinDto>,
    dm_requests: Vec<umbra_core::DmRequestDto>,
}

/// What a notification may show, by the profile's preference (`None`:
/// locked or off). Same rule as the desktop app: in Private mode no name or
/// message text gets through, whatever the page asks to show.
#[derive(Serialize)]
struct Notice {
    title: String,
    body: String,
}

const DIRECT_TEXT: &str = "You have a new mention or direct message";

fn notification(mode: Option<NotifyMode>, title: String, body: String) -> Option<Notice> {
    match mode? {
        NotifyMode::Off => None,
        NotifyMode::Private => {
            let body = if body == DIRECT_TEXT { DIRECT_TEXT } else { "New message" };
            Some(Notice { title: "Umbra".into(), body: body.into() })
        }
        NotifyMode::Full => Some(Notice { title: title.chars().take(80).collect(), body: body.chars().take(200).collect() }),
    }
}

#[wasm_bindgen]
pub struct WebEngine {
    state: Rc<State>,
}

impl Default for WebEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl WebEngine {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            state: Rc::new(State {
                core: RefCell::new(None),
                data_dir: PathBuf::from(DATA_DIR),
                last_input: Cell::new(0),
                busy: Cell::new(false),
                on_locked: RefCell::new(None),
                watchdog: RefCell::new(None),
            }),
        }
    }

    /// Open the browser storage. Resolves to `"opfs"` or `"indexed_db"`.
    pub fn init(&self) -> Promise {
        promise(async move {
            let b = umbra_store::web::install().await?;
            to_js(&b)
        })
    }

    /// Called when the engine locks the profile on its own (`"idle"` or
    /// `"system"`).
    #[wasm_bindgen(js_name = onLocked)]
    pub fn on_locked(&self, cb: Function) {
        *self.state.on_locked.borrow_mut() = Some(cb);
    }

    /// Stream core events to `cb`, batched over ~16 ms (as the desktop app
    /// does) to keep message passing cheap during bursts such as a first sync.
    pub fn subscribe(&self, cb: Function) -> Promise {
        let st = self.state.clone();
        promise(async move {
            let mut rx = st.core()?.subscribe();
            rt::spawn(async move {
                loop {
                    let first = match rx.recv().await {
                        Ok(ev) => ev,
                        Err(RecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    };
                    let mut batch: Vec<CoreEvent> = vec![first];
                    let deadline = rt::sleep(Duration::from_millis(16));
                    tokio::pin!(deadline);
                    loop {
                        tokio::select! {
                            _ = &mut deadline => break,
                            ev = rx.recv() => match ev {
                                Ok(ev) => { batch.push(ev); if batch.len() >= 512 { break; } }
                                Err(RecvError::Lagged(_)) => {}
                                Err(_) => break,
                            }
                        }
                    }
                    let Ok(v) = to_js(&batch) else { continue };
                    if cb.call1(&JsValue::NULL, &v).is_err() {
                        break;
                    }
                }
            });
            Ok(JsValue::UNDEFINED)
        })
    }

    #[wasm_bindgen(js_name = sendFile)]
    pub fn send_file(&self, meta: JsValue, bytes: Uint8Array) -> Promise {
        let st = self.state.clone();
        promise(async move {
            args!(meta; conv: String, channel: String, name: String, mime: String, caption: String);
            let m = st.core()?.send_file(&conv, &channel, &name, &mime, bytes.to_vec(), &caption).await.map_err(e)?;
            to_js(&m)
        })
    }

    /// Resolves to a `Uint8Array`.
    pub fn attachment(&self, conv: String, message: String, index: u32) -> Promise {
        let st = self.state.clone();
        promise(async move {
            let (_, _, bytes) = st.core()?.attachment(&conv, &message, index).await.map_err(e)?;
            Ok(Uint8Array::from(bytes.as_slice()).into())
        })
    }

    /// The profile sealed under `passphrase`, as a backup file's bytes.
    #[wasm_bindgen(js_name = exportBackup)]
    pub fn export_backup(&self, current: String, passphrase: String, history: bool) -> Promise {
        let st = self.state.clone();
        promise(async move {
            let (current, passphrase) = (Zeroizing::new(current), Zeroizing::new(passphrase));
            let c = st.core()?;
            refuse_required_key(&c.slots().map_err(e)?)?;
            let bytes = c.export_backup(&current, None, &passphrase, history, PARAMS).await.map_err(e)?;
            Ok(Uint8Array::from(bytes.as_slice()).into())
        })
    }

    #[wasm_bindgen(js_name = importBackup)]
    pub fn import_backup(&self, bytes: Uint8Array, backup_passphrase: String, passphrase: String) -> Promise {
        let st = self.state.clone();
        promise(async move {
            let (backup_pass, pass) = (Zeroizing::new(backup_passphrase), Zeroizing::new(passphrase));
            check_passphrase(&pass)?;
            let c = Core::import_backup(&st.data_dir, &bytes.to_vec(), &backup_pass, &pass, PARAMS).await.map_err(e)?;
            st.set_core(c);
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Set this browser up from another device. `on_digits` gets the check
    /// digits to show while the other device's approval is pending.
    #[wasm_bindgen(js_name = linkDevice)]
    pub fn link_device(&self, args: JsValue, on_digits: Function) -> Promise {
        let st = self.state.clone();
        promise(async move {
            args!(args; passphrase: String, code: String, name: String, socks5: Option<String>, route: Option<umbra_core::NetRoute>, prefs: Option<Prefs>);
            let (passphrase, code) = (Zeroizing::new(passphrase), Zeroizing::new(code));
            check_passphrase(&passphrase)?;
            if socks5.as_deref().is_some_and(|p| !p.trim().is_empty()) {
                return Err(unsupported("a SOCKS5 proxy"));
            }
            let c = Core::link(&st.data_dir, &passphrase, &code, &name, None, route.unwrap_or_default(), prefs.unwrap_or_default(), PARAMS, move |d| {
                let _ = on_digits.call1(&JsValue::NULL, &JsValue::from_str(&d));
            })
            .await
            .map_err(e)?;
            st.set_core(c);
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Every other command, by its desktop name and arguments.
    pub fn call(&self, cmd: String, args: JsValue) -> Promise {
        let st = self.state.clone();
        promise(async move { dispatch(&st, &cmd, args).await })
    }
}

async fn dispatch(st: &Rc<State>, cmd: &str, a: JsValue) -> R<JsValue> {
    let none = || Ok(JsValue::UNDEFINED);
    match cmd {
        // ------------------------------------------------------------ lifecycle
        "profile_exists" => to_js(&Core::profile_exists(&st.data_dir)),
        "create_profile" => {
            args!(a; passphrase: String, display_name: String, settings: Settings, prefs: Option<Prefs>);
            let passphrase = Zeroizing::new(passphrase);
            check_passphrase(&passphrase)?;
            let (c, mnemonic) =
                Core::create_with(&st.data_dir, &passphrase, &display_name, settings, prefs.unwrap_or_default(), PARAMS).await.map_err(e)?;
            st.set_core(c);
            to_js(&mnemonic)
        }
        "restore_profile" => {
            args!(a; passphrase: String, mnemonic: String, display_name: String, settings: Settings, prefs: Option<Prefs>);
            let (passphrase, mnemonic) = (Zeroizing::new(passphrase), Zeroizing::new(mnemonic));
            check_passphrase(&passphrase)?;
            let c = Core::restore(&st.data_dir, &passphrase, &mnemonic, &display_name, settings, prefs.unwrap_or_default(), PARAMS)
                .await
                .map_err(e)?;
            st.set_core(c);
            none()
        }
        "lock" => {
            st.lock(None);
            none()
        }

        // ------------------------------------------------------------ unlock methods
        "unlock_info" => {
            let slots = match st.core.borrow().clone() {
                Some(c) => c.slots().map_err(e)?,
                None => Core::unlock_methods(&st.data_dir, PARAMS).map_err(e)?,
            };
            to_js(&UnlockInfo {
                methods: slots
                    .iter()
                    .map(|s| MethodDto { id: s.id, kind: s.params.kind(), label: s.label.clone(), created: s.created, standalone: s.standalone })
                    .collect(),
                required_key: required(&slots),
                retry_after: Core::retry_after(&st.data_dir),
                hello_available: false,
                fido2_available: false,
            })
        }
        "unlock" => {
            args!(a; passphrase: String);
            let passphrase = Zeroizing::new(passphrase);
            if st.core.borrow().is_some() {
                return none();
            }
            refuse_required_key(&Core::unlock_methods(&st.data_dir, PARAMS).map_err(e)?)?;
            let c = Core::unlock_with(&st.data_dir, Unlock::Passphrase { passphrase: &passphrase, second: None }, PARAMS).await.map_err(e)?;
            st.set_core(c);
            none()
        }
        "unlock_slot" => Err(unsupported("unlocking with this device, Windows Hello or a hardware key")),
        "enroll_method" => Err(unsupported("saving an unlock method (this device, Windows Hello or a hardware key)")),
        "set_key_required" => Err(unsupported("requiring a hardware key")),
        "remove_method" => {
            // Removing a method the desktop app saved is fine from here; its
            // OS-side secret stays on that computer until it is cleaned up there.
            args!(a; id: i64);
            st.core()?.remove_slot(id).map_err(e)?;
            none()
        }
        "change_passphrase" => {
            args!(a; current: String, passphrase: String);
            let (current, passphrase) = (Zeroizing::new(current), Zeroizing::new(passphrase));
            let c = st.core()?;
            refuse_required_key(&c.slots().map_err(e)?)?;
            c.change_passphrase(&current, &passphrase, None).await.map_err(e)?;
            none()
        }

        // ------------------------------------------------------------ profile
        "profile" => to_js(&st.core()?.profile().await),
        "set_display_name" => {
            args!(a; name: String);
            st.core()?.set_display_name(&name).await.map_err(e)?;
            none()
        }
        "update_settings" => {
            args!(a; settings: Settings);
            if settings.socks5.as_deref().is_some_and(|p| !p.trim().is_empty()) {
                return Err(unsupported("a SOCKS5 proxy"));
            }
            st.core()?.update_settings(settings).await.map_err(e)?;
            none()
        }
        "status" => to_js(&st.core()?.status().await),
        "storage" => to_js(&st.core()?.storage().await.map_err(e)?),
        "clear_file_cache" => to_js(&st.core()?.clear_file_cache().await.map_err(e)?),
        "footprint" => {
            args!(a; conv: String);
            to_js(&st.core()?.footprint(&conv).await.map_err(e)?)
        }

        // ------------------------------------------------------------ system
        "touch" => {
            st.last_input.set(umbra_proto::now_ms());
            none()
        }
        "set_busy" => {
            args!(a; busy: bool);
            st.busy.set(busy);
            st.last_input.set(umbra_proto::now_ms());
            none()
        }
        "update_prefs" => {
            args!(a; prefs: Prefs);
            st.core()?.update_prefs(prefs).await.map_err(e)?;
            none()
        }
        "set_muted" => {
            args!(a; conv: String, muted: bool);
            st.core()?.set_muted(&conv, muted).map_err(e)?;
            none()
        }
        // The page shows the notification; what it may say is decided here.
        "notify" => {
            args!(a; title: String, body: String);
            let mode = st.core.borrow().as_ref().map(|c| c.prefs().notifications);
            to_js(&notification(mode, title, body))
        }

        // ------------------------------------------------------------ conversations
        "conversations" => {
            let (convs, pending, dm_requests) = st.core()?.conversations().await;
            to_js(&ConvList { convs, pending, dm_requests })
        }
        "community" => {
            args!(a; conv: String);
            to_js(&st.core()?.community(&conv).await.map_err(e)?)
        }
        "create_community" => {
            args!(a; name: String, members_can_invite: Option<bool>);
            to_js(&st.core()?.create_community_with(&name, members_can_invite.unwrap_or(false)).await.map_err(e)?)
        }
        "create_invite" => {
            args!(a; conv: String, max_uses: u32, expires_hours: u64);
            to_js(&st.core()?.create_invite(&conv, max_uses, expires_hours).await.map_err(e)?)
        }
        "upgrade_community" => {
            args!(a; conv: String);
            st.core()?.upgrade_community(&conv).await.map_err(e)?;
            none()
        }
        "answer_cosign" => {
            args!(a; conv: String, req: String, approve: bool);
            st.core()?.answer_cosign(&conv, &req, approve).await.map_err(e)?;
            none()
        }
        "set_council" => {
            args!(a; conv: String, members: Vec<String>, k: u8);
            st.core()?.set_council(&conv, members, k).await.map_err(e)?;
            none()
        }
        "council_transfer" => {
            args!(a; conv: String, to: String);
            st.core()?.council_transfer(&conv, &to).await.map_err(e)?;
            none()
        }
        "refound_community" => {
            args!(a; conv: String, name: String, members: Vec<String>);
            to_js(&st.core()?.refound_community(&conv, &name, members).await.map_err(e)?)
        }
        "request_history" => {
            args!(a; conv: String, channel: String);
            to_js(&st.core()?.request_history(&conv, &channel).await.map_err(e)?)
        }
        "preview_invite" => {
            args!(a; link: String);
            to_js(&st.core()?.preview_invite(&link).await.map_err(e)?)
        }
        "revoke_invite" => {
            args!(a; conv: String, invite: String);
            st.core()?.revoke_invite(&conv, &invite).await.map_err(e)?;
            none()
        }
        "join" => {
            args!(a; link: String);
            to_js(&st.core()?.join(&link).await.map_err(e)?)
        }
        "cancel_join" => {
            args!(a; pending: String);
            st.core()?.cancel_join(&pending).await.map_err(e)?;
            none()
        }
        "leave" => {
            args!(a; conv: String);
            st.core()?.leave(&conv).await.map_err(e)?;
            none()
        }
        "close_dm" => {
            args!(a; conv: String);
            st.core()?.close_dm(&conv).await.map_err(e)?;
            none()
        }

        // ------------------------------------------------------------ messages
        "messages" => {
            args!(a; conv: String, channel: String, before: Option<String>, limit: usize);
            to_js(&st.core()?.messages(&conv, &channel, before.as_deref(), limit).await.map_err(e)?)
        }
        "send_message" => {
            args!(a; conv: String, channel: String, text: String, reply_to: Option<String>);
            to_js(&st.core()?.send_message(&conv, &channel, &text, reply_to.as_deref()).await.map_err(e)?)
        }
        "edit_message" => {
            args!(a; conv: String, message: String, text: String);
            st.core()?.edit_message(&conv, &message, &text).await.map_err(e)?;
            none()
        }
        "retract_message" => {
            args!(a; conv: String, message: String);
            st.core()?.retract_message(&conv, &message).await.map_err(e)?;
            none()
        }
        "react" => {
            args!(a; conv: String, message: String, emoji: String, add: bool);
            st.core()?.react(&conv, &message, &emoji, add).await.map_err(e)?;
            none()
        }
        "typing" => {
            args!(a; conv: String, channel: String);
            st.core()?.typing(&conv, &channel).await.map_err(e)?;
            none()
        }
        "pinned" => {
            args!(a; conv: String, channel: String);
            to_js(&st.core()?.pinned(&conv, &channel).await.map_err(e)?)
        }
        "search" => {
            args!(a; conv: String, query: String);
            to_js(&st.core()?.search(&conv, &query, 100).await.map_err(e)?)
        }
        "mark_read" => {
            args!(a; conv: String, channel: String);
            st.core()?.mark_read(&conv, &channel).await.map_err(e)?;
            none()
        }

        // ------------------------------------------------------------ governance
        "act" => {
            args!(a; conv: String, action: ActionInput);
            st.core()?.act(&conv, action).await.map_err(e)?;
            none()
        }
        "set_nickname" => {
            args!(a; conv: String, name: String);
            st.core()?.set_nickname(&conv, &name).await.map_err(e)?;
            none()
        }

        // ------------------------------------------------------------ DMs and friends
        "start_dm" => {
            args!(a; card: String, greeting: String);
            to_js(&st.core()?.start_dm(&card, &greeting).await.map_err(e)?)
        }
        "message_member" => {
            args!(a; conv: String, member: String, friend: bool, greeting: String);
            to_js(&st.core()?.message_member(&conv, &member, friend, &greeting).await.map_err(e)?)
        }
        "set_friend" => {
            args!(a; conv: String, on: bool);
            st.core()?.set_friend(&conv, on).await.map_err(e)?;
            none()
        }
        "add_friend" => {
            args!(a; card: String);
            to_js(&st.core()?.add_friend(&card).await.map_err(e)?)
        }
        "accept_dm" => {
            args!(a; request: String);
            to_js(&st.core()?.accept_dm(&request).await.map_err(e)?)
        }
        "decline_dm" => {
            args!(a; request: String);
            st.core()?.decline_dm(&request).await.map_err(e)?;
            none()
        }

        // ------------------------------------------------------------ calls
        "call_key" => {
            args!(a; conv: String, channel: String);
            to_js(&st.core()?.call_key(&conv, &channel).await.map_err(e)?)
        }
        "call_servers" => {
            args!(a; conv: String);
            to_js(&st.core()?.call_servers(&conv).await.map_err(e)?)
        }
        "sfu_join" => {
            args!(a; conv: String, relay: String, secret: String, offer: String);
            to_js(&st.core()?.sfu_join(&conv, &relay, &secret, &offer).await.map_err(e)?)
        }
        "sfu_labels" => {
            args!(a; conv: String, secret: String);
            let (mine, labels) = st.core()?.sfu_labels(&conv, &secret).await.map_err(e)?;
            to_js(&SfuLabels { mine, labels })
        }
        "call_signal" => {
            args!(a; conv: String, channel: String, call_id: String, to: Option<String>, signal: CallSignalDto);
            st.core()?.call_signal(&conv, &channel, &call_id, to.as_deref(), signal).await.map_err(e)?;
            none()
        }
        "move_member" => {
            args!(a; conv: String, member: String, from: String, to: Option<String>);
            st.core()?.move_member(&conv, &member, &from, to.as_deref()).await.map_err(e)?;
            none()
        }
        "emoji_catalog" => to_js(&st.core()?.emoji_catalog().await),
        "emoji_images" => {
            args!(a; ids: Vec<String>);
            to_js(&st.core()?.emoji_images(&ids).await)
        }

        // ------------------------------------------------------------ linked devices
        "devices" => to_js(&st.core()?.devices()),
        "rename_device" => {
            args!(a; name: String);
            st.core()?.rename_device(&name).await.map_err(e)?;
            none()
        }
        "revoke_device" => {
            args!(a; device: String);
            st.core()?.revoke_device(&device).await.map_err(e)?;
            none()
        }
        "link_start" => to_js(&st.core()?.link_start().await.map_err(e)?),
        "link_cancel" => {
            st.core()?.link_cancel().await;
            none()
        }
        "link_confirm" => {
            args!(a; history: bool);
            st.core()?.link_confirm(history).await.map_err(e)?;
            none()
        }

        // ------------------------------------------------------------ desktop only
        c if c.starts_with("relay_") => Err(unsupported("hosting a relay")),
        c if c.starts_with("tor_") => Err(unsupported("Tor")),
        c if c.starts_with("update_") => Err(unsupported("the built-in updater (the web edition updates itself on reload)")),
        other => Err(format!("unknown command: {other}")),
    }
}
