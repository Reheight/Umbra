//! The hop network as the web edition sees it: not there.
//!
//! A browser page cannot open raw TCP connections or listen for them, so it
//! can neither build circuits through other members' devices nor carry
//! theirs. This module has the same types and methods as the desktop `hop`
//! module so `umbra-core` builds unchanged, but [`HopNet::start`] always
//! fails, and the web edition keeps the hop settings at zero, so it is never
//! asked to.

use std::net::SocketAddr;

use tokio::sync::watch;

pub const MIN_HOPS: usize = 1;
pub const MAX_HOPS: usize = 10;

/// Why the web edition has no hop network.
pub const UNAVAILABLE: &str = "a browser cannot open the direct connections the hop network needs; use the desktop app";

#[derive(Debug, thiserror::Error)]
pub enum HopError {
    #[error("{UNAVAILABLE}")]
    Unavailable,
}

#[derive(Clone)]
pub struct HopConfig {
    pub hops: usize,
    pub call_hops: usize,
    pub relay_for_others: bool,
    pub listen: SocketAddr,
    pub public_addr: Option<String>,
    pub max_circuits: usize,
    pub allow_internal: bool,
    pub upnp: bool,
    pub tor: Option<String>,
    pub over_tor: bool,
}

impl Default for HopConfig {
    fn default() -> Self {
        Self {
            hops: 0,
            call_hops: 0,
            relay_for_others: false,
            listen: SocketAddr::from(([0, 0, 0, 0], 7711)),
            public_addr: None,
            max_circuits: 0,
            allow_internal: false,
            upnp: false,
            tor: None,
            over_tor: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeStats {
    pub circuits: u64,
    pub extended: u64,
    pub exits: u64,
    pub cells: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HopStatus {
    pub hops: usize,
    pub nodes: usize,
    pub circuits: usize,
    pub relaying: bool,
    pub listed_as: Option<String>,
    pub listing_problem: Option<String>,
    pub upnp: Option<String>,
    pub carried: NodeStats,
    pub problem: Option<String>,
}

/// Never constructed: [`HopNet::start`] always fails.
#[derive(Clone)]
pub struct HopNet(std::convert::Infallible);

impl HopNet {
    pub fn start(_cfg: HopConfig) -> Result<Self, HopError> {
        Err(HopError::Unavailable)
    }

    pub fn proxy_url(&self) -> String {
        match self.0 {}
    }

    pub fn set_relays(&self, _urls: &[String]) {
        match self.0 {}
    }

    pub async fn learn_relays(&self, _relays: &[String]) -> usize {
        match self.0 {}
    }

    pub fn set_local_hosts(&self, _hosts: Vec<String>) {
        match self.0 {}
    }

    pub fn status(&self) -> HopStatus {
        match self.0 {}
    }

    pub async fn media_tunnel(&self, _relay: &str, _udp_port: u16, _hops: usize) -> Result<SocketAddr, HopError> {
        match self.0 {}
    }

    pub fn lost(&self) -> watch::Receiver<u64> {
        match self.0 {}
    }

    pub async fn drop_circuits(&self) {
        match self.0 {}
    }

    pub fn shutdown(&self) {
        match self.0 {}
    }
}

/// Re-exported under the same paths as the desktop module.
pub mod net {
    pub use super::{HopConfig, HopNet, HopStatus};
}
