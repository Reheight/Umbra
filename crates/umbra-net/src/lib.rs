//! # umbra-net
//!
//! Hybrid transport:
//!
//! * **Relays** ([`relay::RelayClient`]): HTTP for writes (with proof of work)
//!   and catch-up fetches, plus a WebSocket for live push. All of it can be
//!   routed through a SOCKS5 proxy, such as a local Tor daemon or Arti
//!   (`socks5h://127.0.0.1:9050`), so relays never learn the client's IP.
//! * **Peer-to-peer** (`p2p`, libp2p): gossipsub on per-mailbox topics,
//!   with mDNS and Kademlia discovery. It is fast and serverless when peers are
//!   online, but it exposes your IP to peers, so high-anonymity mode turns it off.
//!
//! [`hub::NetHub`] fans writes out to every configured relay (and gossip), and
//! merges everything incoming into one event stream for `umbra-core`, which
//! deduplicates by envelope ID.

#[cfg(not(target_arch = "wasm32"))]
pub mod hop;
#[cfg(target_arch = "wasm32")]
#[path = "hop_web.rs"]
pub mod hop;
pub mod hub;
#[cfg(all(feature = "p2p", not(target_arch = "wasm32")))]
pub mod p2p;
pub mod relay;
pub mod rt;
#[cfg(all(feature = "upnp", not(target_arch = "wasm32")))]
pub mod upnp;

pub use hub::{NetConfig, NetEvent, NetHub, Source};

/// Whether `host` is an onion service (`….onion`): only Tor reaches it.
pub fn is_onion_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h.ends_with(".onion") && h.len() > ".onion".len()
}

/// Whether the URL's host is an onion service.
pub fn is_onion_url(url: &str) -> bool {
    url::Url::parse(url.trim()).ok().and_then(|u| u.host_str().map(is_onion_host)).unwrap_or(false)
}

/// Install the ring-based rustls provider exactly once (idempotent).
pub fn init_tls() {
    // The browser does TLS for the web edition.
    #[cfg(not(target_arch = "wasm32"))]
    let _ = rustls::crypto::ring::default_provider().install_default();
}
