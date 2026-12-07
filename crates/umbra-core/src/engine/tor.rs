//! The built-in Tor, as the engine uses it.
//!
//! One Tor serves the whole app (and the relay this computer hosts): its
//! state lives in `tor/` next to the profile. It is started (without
//! contacting the network) the first time a profile needs it: to route
//! through Tor, or to reach a relay at an `.onion` address. It contacts the
//! Tor network only when something goes through it.
//!
//! The browser edition has no Tor: a page cannot open raw connections.

use super::*;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) type Builtin = umbra_tor::Tor;

#[cfg(target_arch = "wasm32")]
#[derive(Clone)]
pub(crate) struct Builtin;

/// Which Tor this profile uses right now.
#[derive(Clone)]
pub(crate) struct TorUse {
    /// The built-in Tor, when it is running for this profile.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub builtin: Option<Builtin>,
    /// Relay traffic goes through the user's own proxy instead.
    pub custom: bool,
}

/// The built-in Tor for the profile in `data_dir`, started if need be.
pub(super) fn builtin_at(data_dir: &Path) -> std::result::Result<Builtin, String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        umbra_tor::Tor::shared(&data_dir.join("tor")).map_err(|e| e.to_string())
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = data_dir;
        Err("a browser cannot run Tor: use the desktop app".into())
    }
}

impl Core {
    /// The built-in Tor, started if need be, or why there is none.
    pub(super) fn builtin_tor(&self) -> std::result::Result<Builtin, String> {
        builtin_at(&self.inner.data_dir)
    }

    pub(super) fn tor_status(&self) -> Option<TorStatusDto> {
        let used = self.inner.tor.lock().clone()?;
        #[cfg(not(target_arch = "wasm32"))]
        let s = used.builtin.as_ref().map(|t| t.status()).unwrap_or_default();
        #[cfg(not(target_arch = "wasm32"))]
        return Some(TorStatusDto { started: s.started, progress: s.progress, ready: s.ready, problem: s.problem, custom_proxy: used.custom });
        #[cfg(target_arch = "wasm32")]
        Some(TorStatusDto { custom_proxy: used.custom, ..Default::default() })
    }

    /// Use fresh Tor circuits for new connections (the built-in Tor only).
    pub fn tor_new_identity(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(TorUse { builtin: Some(t), .. }) = self.inner.tor.lock().clone() {
            t.new_identity();
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn proxy_url(t: &Builtin) -> String {
    t.proxy_url()
}

#[cfg(target_arch = "wasm32")]
pub(super) fn proxy_url(_: &Builtin) -> String {
    String::new()
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn warm_up(t: &Builtin) {
    t.warm_up();
}

#[cfg(target_arch = "wasm32")]
pub(super) fn warm_up(_: &Builtin) {}
