//! Updates from the repository's GitHub releases, driven from here and not
//! from the page.
//!
//! Umbra asks for a new version only when the user does: "Check for
//! updates" in Settings asks once, and automatic checks (every few hours)
//! run only once the user turns them on (`Prefs::auto_update_checks`, off
//! by default). With them off, nothing here ever contacts GitHub.
//!
//! Checks run only while a profile is unlocked, because only then are the
//! user's privacy settings known: with the network cut nothing is asked,
//! and with a SOCKS5 proxy (Tor) set every request goes through it, as the
//! community blocklists do. A new version downloads in the background and
//! installs when the user restarts from Settings, or when Umbra quits.
//!
//! The address asked is `latest.json` of the latest GitHub release
//! (`plugins.updater.endpoints` in `tauri.conf.json`), which the release
//! workflow writes. Every package must carry a signature by the release key
//! whose public half is `plugins.updater.pubkey`, and the signature must
//! name the version the manifest announces (`requireSignedVersion`), so an
//! older signed release cannot be passed off as a newer one; the private
//! half of the key never enters this repository. Until both are set,
//! nothing is ever checked.

use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Runtime, State, Url};
use tauri_plugin_updater::{Update, UpdaterExt};

use crate::{AppState, R};

const TICK: Duration = Duration::from_secs(60);
const CHECK_EVERY_MS: u64 = 6 * 3_600_000;
/// After a failed check, try again sooner.
const RETRY_MS: u64 = 30 * 60_000;

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateStatus {
    /// "unconfigured", "locked", "idle", "checking", "downloading",
    /// "ready", "current" or "error". "idle" with automatic checks off
    /// means nothing is asked until the user checks.
    pub state: &'static str,
    pub current: String,
    pub available: Option<String>,
    pub notes: Option<String>,
    /// 0 to 1 while downloading, when the size is known.
    pub progress: Option<f32>,
    /// When the last check finished (ms).
    pub checked_at: Option<u64>,
    pub error: Option<String>,
    /// How checks travel: "proxy" or "direct".
    pub route: Option<&'static str>,
}

#[derive(Default)]
pub struct Updates {
    status: Mutex<UpdateStatus>,
    ready: Mutex<Option<(Update, Vec<u8>)>>,
    busy: AtomicBool,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Whether this build knows where to look and whose signature to accept.
fn configured<R: Runtime>(app: &AppHandle<R>) -> bool {
    let Some(cfg) = app.config().plugins.0.get("updater") else { return false };
    let endpoints = cfg.get("endpoints").and_then(|e| e.as_array()).is_some_and(|e| !e.is_empty());
    let pubkey = cfg.get("pubkey").and_then(|k| k.as_str()).is_some_and(|k| !k.trim().is_empty());
    endpoints && pubkey
}

fn shutdown_core<R: Runtime>(app: &AppHandle<R>) {
    if let Some(state) = app.try_state::<AppState>()
        && let Ok(guard) = state.core.try_read()
        && let Some(c) = guard.as_ref()
    {
        c.shutdown();
    }
}

impl Updates {
    fn set<R: Runtime>(&self, app: &AppHandle<R>, f: impl FnOnce(&mut UpdateStatus)) {
        let s = {
            let mut s = self.status.lock().expect("update status");
            f(&mut s);
            s.clone()
        };
        let _ = app.emit("umbra-update", s);
    }

    pub fn status<R: Runtime>(&self, app: &AppHandle<R>) -> UpdateStatus {
        let mut s = self.status.lock().expect("update status").clone();
        s.current = app.package_info().version.to_string();
        if !configured(app) {
            s.state = "unconfigured";
        } else if s.state.is_empty() {
            s.state = "idle";
        }
        s
    }

    /// Install the downloaded version, if there is one. On Windows the
    /// installer takes over and Umbra exits; elsewhere the caller restarts.
    fn install_ready<R: Runtime>(&self, app: &AppHandle<R>) -> Result<bool, String> {
        let Some((update, bytes)) = self.ready.lock().expect("update").take() else { return Ok(false) };
        shutdown_core(app);
        update.install(&bytes).map_err(|e| e.to_string())?;
        Ok(true)
    }
}

/// Look for a new version and download it. `asked`: the user pressed
/// "Check for updates", which also works with automatic checks off.
async fn check<R: Runtime>(app: &AppHandle<R>, asked: bool) -> Result<(), String> {
    let updates = app.state::<Updates>();
    if !configured(app) || updates.ready.lock().expect("update").is_some() {
        return Ok(());
    }
    let Some(core) = app.state::<AppState>().core.read().await.clone() else {
        updates.set(app, |s| s.state = "locked");
        return Err("unlock Umbra to check for updates".into());
    };
    if !asked && !core.prefs().auto_update_checks {
        return Ok(());
    }
    if updates.busy.swap(true, Ordering::SeqCst) {
        return Ok(());
    }
    let result = check_with(app, &core).await;
    updates.busy.store(false, Ordering::SeqCst);
    if let Err(e) = &result {
        tracing::warn!(error = %e, "update check");
        updates.set(app, |s| {
            s.state = "error";
            s.error = Some(e.clone());
            s.progress = None;
            s.checked_at = Some(now_ms());
        });
    }
    result
}

async fn check_with<R: Runtime>(app: &AppHandle<R>, core: &umbra_core::Core) -> Result<(), String> {
    let updates = app.state::<Updates>();
    // The same way out as everything else outside the communities.
    let proxy = core.web_route().await.map_err(|e| e.to_string())?;
    updates.set(app, |s| {
        s.state = "checking";
        s.error = None;
        s.route = Some(if proxy.is_some() { "proxy" } else { "direct" });
    });
    let mut builder = app.updater_builder().timeout(Duration::from_secs(120));
    if let Some(p) = proxy {
        builder = builder.proxy(Url::parse(&p).map_err(|e| e.to_string())?);
    }
    let handle = app.clone();
    let updater = builder.on_before_exit(move || shutdown_core(&handle)).build().map_err(|e| e.to_string())?;
    let Some(update) = updater.check().await.map_err(|e| e.to_string())? else {
        updates.set(app, |s| {
            s.state = "current";
            s.available = None;
            s.checked_at = Some(now_ms());
        });
        return Ok(());
    };
    let version = update.version.clone();
    let notes = update.body.clone().map(|b| b.chars().take(4000).collect::<String>());
    updates.set(app, |s| {
        s.state = "downloading";
        s.available = Some(version.clone());
        s.notes = notes;
        s.progress = Some(0.0);
    });
    let mut got = 0u64;
    let mut last = 0f32;
    let bytes = update
        .download(
            |chunk, total| {
                got += chunk as u64;
                if let Some(t) = total.filter(|t| *t > 0) {
                    let p = (got as f32 / t as f32).min(1.0);
                    if p - last >= 0.02 {
                        last = p;
                        updates.set(app, |s| s.progress = Some(p));
                    }
                }
            },
            || {},
        )
        .await
        .map_err(|e| e.to_string())?;
    tracing::info!(%version, "update downloaded; installs at the next restart");
    *updates.ready.lock().expect("update") = Some((update, bytes));
    updates.set(app, |s| {
        s.state = "ready";
        s.progress = None;
        s.checked_at = Some(now_ms());
    });
    Ok(())
}

/// Check now and then for as long as the app runs, while the user has
/// automatic checks on. Turning them on checks within a minute; turning
/// them off stops the next check.
pub fn spawn<R: Runtime>(app: AppHandle<R>) {
    tauri::async_runtime::spawn(async move {
        let mut next = 0u64;
        loop {
            tokio::time::sleep(TICK).await;
            if !configured(&app) {
                continue;
            }
            let Some(core) = app.state::<AppState>().core.read().await.clone() else { continue };
            if !core.prefs().auto_update_checks {
                // The first check after they are turned on runs at once.
                next = 0;
                continue;
            }
            if now_ms() < next {
                continue;
            }
            next = now_ms() + if check(&app, false).await.is_ok() { CHECK_EVERY_MS } else { RETRY_MS };
        }
    });
}

/// When Umbra quits with a downloaded update, it installs then.
pub fn on_exit<R: Runtime>(app: &AppHandle<R>) {
    if let Some(u) = app.try_state::<Updates>()
        && let Err(e) = u.install_ready(app)
    {
        tracing::warn!(error = %e, "update install at exit");
    }
}

#[tauri::command]
pub fn update_status(app: AppHandle, u: State<'_, Updates>) -> UpdateStatus {
    u.status(&app)
}

#[tauri::command]
pub async fn update_check(app: AppHandle) -> R<UpdateStatus> {
    if !configured(&app) {
        return Err("this build has no update signing key yet".into());
    }
    check(&app, true).await?;
    Ok(app.state::<Updates>().status(&app))
}

#[tauri::command]
pub fn update_install(app: AppHandle, u: State<'_, Updates>) -> R<()> {
    if !u.install_ready(&app)? {
        return Err("no update is ready to install".into());
    }
    // Windows does not get here: the installer has taken over.
    app.restart();
}
