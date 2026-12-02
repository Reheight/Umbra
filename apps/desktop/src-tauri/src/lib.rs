//! Tauri shell: thin command layer over `umbra-core`. All cryptography,
//! storage and networking run in Rust. The webview only renders.

mod auth;
mod devices;
mod system;

use std::{path::PathBuf, time::Duration};

use base64::Engine as _;
use serde::Deserialize;
use tauri::{
    Manager, State,
    ipc::{Channel, InvokeBody, Request, Response},
};
use tokio::sync::RwLock;
use umbra_core::{
    ActionInput, CallKeyDto, CallSignalDto, CommunityDto, ConvSummary, Core, CoreEvent, DmRequestDto, GovModelInput,
    MessageDto, PendingJoinDto, ProfileDto, Settings, StatusDto,
};
use umbra_crypto::kdf::PassphraseParams;
use umbra_ledger::VoteChoice;
use zeroize::Zeroizing;

pub(crate) struct AppState {
    pub(crate) core: RwLock<Option<Core>>,
    pub(crate) data_dir: PathBuf,
    pub(crate) activity: system::Activity,
}

pub(crate) type R<T> = Result<T, String>;

pub(crate) fn e(err: impl std::fmt::Display) -> String {
    err.to_string()
}

pub(crate) async fn core(s: &State<'_, AppState>) -> R<Core> {
    s.core.read().await.clone().ok_or_else(|| "locked".to_string())
}

// ---------------------------------------------------------------- lifecycle

#[tauri::command]
async fn profile_exists(s: State<'_, AppState>) -> R<bool> {
    Ok(Core::profile_exists(&s.data_dir))
}

#[tauri::command]
async fn create_profile(s: State<'_, AppState>, passphrase: String, display_name: String, settings: Settings) -> R<String> {
    let passphrase = Zeroizing::new(passphrase);
    if passphrase.chars().count() < 8 {
        return Err("passphrase must be at least 8 characters".into());
    }
    let (c, mnemonic) =
        Core::create(&s.data_dir, &passphrase, &display_name, settings, PassphraseParams::INTERACTIVE).await.map_err(e)?;
    *s.core.write().await = Some(c);
    Ok(mnemonic)
}

#[tauri::command]
async fn restore_profile(
    s: State<'_, AppState>,
    passphrase: String,
    mnemonic: String,
    display_name: String,
    settings: Settings,
) -> R<()> {
    let (passphrase, mnemonic) = (Zeroizing::new(passphrase), Zeroizing::new(mnemonic));
    if passphrase.chars().count() < 8 {
        return Err("passphrase must be at least 8 characters".into());
    }
    let c = Core::restore(&s.data_dir, &passphrase, &mnemonic, &display_name, settings, PassphraseParams::INTERACTIVE)
        .await
        .map_err(e)?;
    *s.core.write().await = Some(c);
    Ok(())
}

#[tauri::command]
async fn lock(s: State<'_, AppState>) -> R<()> {
    if let Some(c) = s.core.write().await.take() {
        c.shutdown();
    }
    Ok(())
}

/// Stream core events to the UI, batched per animation frame (~16 ms) to keep
/// IPC overhead low during bursts such as initial sync.
#[tauri::command]
async fn subscribe(s: State<'_, AppState>, on_event: Channel<Vec<CoreEvent>>) -> R<()> {
    let c = core(&s).await?;
    let mut rx = c.subscribe();
    tokio::spawn(async move {
        loop {
            let first = match rx.recv().await {
                Ok(ev) => ev,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            };
            let mut batch = vec![first];
            let deadline = tokio::time::sleep(Duration::from_millis(16));
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    ev = rx.recv() => match ev {
                        Ok(ev) => { batch.push(ev); if batch.len() >= 512 { break; } }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(_) => break,
                    }
                }
            }
            if on_event.send(batch).is_err() {
                break;
            }
        }
    });
    Ok(())
}

// ---------------------------------------------------------------- profile

#[tauri::command]
async fn profile(s: State<'_, AppState>) -> R<ProfileDto> {
    Ok(core(&s).await?.profile().await)
}

#[tauri::command]
async fn set_display_name(s: State<'_, AppState>, name: String) -> R<()> {
    core(&s).await?.set_display_name(&name).await.map_err(e)
}

#[tauri::command]
async fn update_settings(s: State<'_, AppState>, settings: Settings) -> R<()> {
    core(&s).await?.update_settings(settings).await.map_err(e)
}

#[tauri::command]
async fn status(s: State<'_, AppState>) -> R<StatusDto> {
    Ok(core(&s).await?.status().await)
}

// ---------------------------------------------------------------- conversations

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ConvList {
    convs: Vec<ConvSummary>,
    pending: Vec<PendingJoinDto>,
    dm_requests: Vec<DmRequestDto>,
}

#[tauri::command]
async fn conversations(s: State<'_, AppState>) -> R<ConvList> {
    let (convs, pending, dm_requests) = core(&s).await?.conversations().await;
    Ok(ConvList { convs, pending, dm_requests })
}

#[tauri::command]
async fn community(s: State<'_, AppState>, conv: String) -> R<CommunityDto> {
    core(&s).await?.community(&conv).await.map_err(e)
}

#[tauri::command]
async fn create_community(s: State<'_, AppState>, name: String, model: GovModelInput) -> R<String> {
    core(&s).await?.create_community(&name, model).await.map_err(e)
}

#[tauri::command]
async fn create_invite(s: State<'_, AppState>, conv: String, max_uses: u32, expires_hours: u64) -> R<String> {
    core(&s).await?.create_invite(&conv, max_uses, expires_hours).await.map_err(e)
}

#[tauri::command]
async fn revoke_invite(s: State<'_, AppState>, conv: String, invite: String) -> R<()> {
    core(&s).await?.revoke_invite(&conv, &invite).await.map_err(e)
}

#[tauri::command]
async fn join(s: State<'_, AppState>, link: String) -> R<String> {
    core(&s).await?.join(&link).await.map_err(e)
}

#[tauri::command]
async fn cancel_join(s: State<'_, AppState>, pending: String) -> R<()> {
    core(&s).await?.cancel_join(&pending).await.map_err(e)
}

#[tauri::command]
async fn leave(s: State<'_, AppState>, conv: String) -> R<()> {
    core(&s).await?.leave(&conv).await.map_err(e)
}

// ---------------------------------------------------------------- messages

#[tauri::command]
async fn messages(s: State<'_, AppState>, conv: String, channel: String, before: Option<String>, limit: usize) -> R<Vec<MessageDto>> {
    core(&s).await?.messages(&conv, &channel, before.as_deref(), limit).await.map_err(e)
}

#[tauri::command]
async fn send_message(s: State<'_, AppState>, conv: String, channel: String, text: String, reply_to: Option<String>) -> R<MessageDto> {
    core(&s).await?.send_message(&conv, &channel, &text, reply_to.as_deref()).await.map_err(e)
}

#[tauri::command]
async fn edit_message(s: State<'_, AppState>, conv: String, message: String, text: String) -> R<()> {
    core(&s).await?.edit_message(&conv, &message, &text).await.map_err(e)
}

#[tauri::command]
async fn retract_message(s: State<'_, AppState>, conv: String, message: String) -> R<()> {
    core(&s).await?.retract_message(&conv, &message).await.map_err(e)
}

#[tauri::command]
async fn react(s: State<'_, AppState>, conv: String, message: String, emoji: String, add: bool) -> R<()> {
    core(&s).await?.react(&conv, &message, &emoji, add).await.map_err(e)
}

#[tauri::command]
async fn typing(s: State<'_, AppState>, conv: String, channel: String) -> R<()> {
    core(&s).await?.typing(&conv, &channel).await.map_err(e)
}

#[tauri::command]
async fn search(s: State<'_, AppState>, conv: String, query: String) -> R<Vec<MessageDto>> {
    core(&s).await?.search(&conv, &query, 100).await.map_err(e)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileMeta {
    conv: String,
    channel: String,
    name: String,
    mime: String,
    caption: String,
}

/// Raw-body upload: bytes in the body, metadata as base64url JSON in `x-meta`.
#[tauri::command]
async fn send_file(s: State<'_, AppState>, request: Request<'_>) -> R<MessageDto> {
    let InvokeBody::Raw(data) = request.body() else { return Err("expected raw body".into()) };
    let meta = request.headers().get("x-meta").and_then(|v| v.to_str().ok()).ok_or("missing x-meta")?;
    let meta: FileMeta = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(meta).map_err(e)?,
    )
    .map_err(e)?;
    core(&s)
        .await?
        .send_file(&meta.conv, &meta.channel, &meta.name, &meta.mime, data.clone(), &meta.caption)
        .await
        .map_err(e)
}

#[tauri::command]
async fn attachment(s: State<'_, AppState>, conv: String, message: String, index: u32) -> R<Response> {
    let (_, _, bytes) = core(&s).await?.attachment(&conv, &message, index).await.map_err(e)?;
    Ok(Response::new(bytes))
}

// ---------------------------------------------------------------- governance

#[tauri::command]
async fn act(s: State<'_, AppState>, conv: String, action: ActionInput) -> R<()> {
    core(&s).await?.act(&conv, action).await.map_err(e)
}

#[tauri::command]
async fn propose(s: State<'_, AppState>, conv: String, action: ActionInput, rationale: String, expires_hours: u64) -> R<String> {
    core(&s).await?.propose(&conv, action, &rationale, expires_hours).await.map_err(e)
}

#[tauri::command]
async fn vote(s: State<'_, AppState>, conv: String, proposal: String, choice: VoteChoice) -> R<()> {
    core(&s).await?.vote(&conv, &proposal, choice).await.map_err(e)
}

#[tauri::command]
async fn enact(s: State<'_, AppState>, conv: String, proposal: String) -> R<()> {
    core(&s).await?.enact(&conv, &proposal).await.map_err(e)
}

#[tauri::command]
async fn delegate(s: State<'_, AppState>, conv: String, to: Option<String>) -> R<()> {
    core(&s).await?.delegate(&conv, to.as_deref()).await.map_err(e)
}

#[tauri::command]
async fn set_nickname(s: State<'_, AppState>, conv: String, name: String) -> R<()> {
    core(&s).await?.set_nickname(&conv, &name).await.map_err(e)
}

// ---------------------------------------------------------------- DMs

#[tauri::command]
async fn start_dm(s: State<'_, AppState>, card: String, greeting: String) -> R<String> {
    core(&s).await?.start_dm(&card, &greeting).await.map_err(e)
}

#[tauri::command]
async fn accept_dm(s: State<'_, AppState>, request: String) -> R<String> {
    core(&s).await?.accept_dm(&request).await.map_err(e)
}

#[tauri::command]
async fn decline_dm(s: State<'_, AppState>, request: String) -> R<()> {
    core(&s).await?.decline_dm(&request).await.map_err(e)
}

// ---------------------------------------------------------------- calls

#[tauri::command]
async fn call_key(s: State<'_, AppState>, conv: String, channel: String) -> R<CallKeyDto> {
    core(&s).await?.call_key(&conv, &channel).await.map_err(e)
}

#[tauri::command]
async fn call_servers(s: State<'_, AppState>, conv: String) -> R<umbra_core::CallServersDto> {
    core(&s).await?.call_servers(&conv).await.map_err(e)
}

#[tauri::command]
async fn sfu_join(s: State<'_, AppState>, conv: String, relay: String, secret: String, offer: String) -> R<String> {
    core(&s).await?.sfu_join(&conv, &relay, &secret, &offer).await.map_err(e)
}

#[derive(serde::Serialize)]
struct SfuLabels {
    mine: String,
    labels: Vec<(String, String)>,
}

#[tauri::command]
async fn sfu_labels(s: State<'_, AppState>, conv: String, secret: String) -> R<SfuLabels> {
    let (mine, labels) = core(&s).await?.sfu_labels(&conv, &secret).await.map_err(e)?;
    Ok(SfuLabels { mine, labels })
}

#[tauri::command]
async fn call_signal(
    s: State<'_, AppState>,
    conv: String,
    channel: String,
    call_id: String,
    to: Option<String>,
    signal: CallSignalDto,
) -> R<()> {
    core(&s).await?.call_signal(&conv, &channel, &call_id, to.as_deref(), signal).await.map_err(e)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,umbra_core=info".into()),
        )
        .init();
    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            // UMBRA_DATA_DIR lets you run several profiles side by side.
            let data_dir = match std::env::var_os("UMBRA_DATA_DIR") {
                Some(d) => PathBuf::from(d),
                None => app.path().app_data_dir()?.join("profile"),
            };
            app.manage(AppState { core: RwLock::new(None), data_dir, activity: Default::default() });
            system::spawn_watchdog(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            profile_exists,
            create_profile,
            restore_profile,
            auth::unlock,
            auth::unlock_slot,
            auth::unlock_info,
            auth::enroll_method,
            auth::remove_method,
            auth::set_key_required,
            lock,
            subscribe,
            profile,
            set_display_name,
            update_settings,
            auth::change_passphrase,
            status,
            conversations,
            community,
            create_community,
            create_invite,
            revoke_invite,
            join,
            cancel_join,
            leave,
            messages,
            send_message,
            edit_message,
            retract_message,
            react,
            typing,
            search,
            send_file,
            attachment,
            act,
            propose,
            vote,
            enact,
            delegate,
            set_nickname,
            start_dm,
            accept_dm,
            decline_dm,
            call_key,
            call_signal,
            system::touch,
            system::set_busy,
            system::update_prefs,
            system::set_muted,
            system::export_backup,
            system::import_backup,
            system::copy_secret,
            system::notify,
            system::set_badge,
            call_servers,
            sfu_join,
            sfu_labels,
            devices::devices,
            devices::rename_device,
            devices::revoke_device,
            devices::link_start,
            devices::link_cancel,
            devices::link_confirm,
            devices::link_device,
            devices::mark_read,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Umbra")
        .run(|app, ev| {
            if let tauri::RunEvent::Exit = ev
                && let Some(state) = app.try_state::<AppState>()
                    && let Ok(guard) = state.core.try_read()
                        && let Some(c) = guard.as_ref() {
                            c.shutdown();
                        }
        });
}
