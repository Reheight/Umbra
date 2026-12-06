//! The hop network: Tor-style circuits whose hops are other Umbra users.
//!
//! A client that wants to reach a relay without showing it an IP address
//! builds a *circuit* through 1 to 10 other members' nodes and connects to
//! the relay from the last one. Each hop knows only its neighbours:
//!
//! * the first hop sees the client's address, but not what it says or which
//!   relay it is talking to (unless it is also the last hop);
//! * the last hop sees the relay's address, and TLS ciphertext to it, but not
//!   whose traffic it is;
//! * the relay sees the last hop's address.
//!
//! Cells are fixed-size and re-encrypted at every hop ([`umbra_crypto::onion`]).
//! Each circuit segment is its own stream between two nodes, so a slow
//! circuit holds back nobody else.
//!
//! This is new anonymity code. It has had no outside review, and it does not
//! defend against an observer who can watch both ends of a circuit and match
//! timing, or against someone running a large share of the nodes.

pub mod cell;
pub mod circuit;
pub mod link;
pub mod net;
pub mod node;
pub mod path;

use serde::{Deserialize, Serialize};
use umbra_crypto::kem::XWingPublicKey;

pub use circuit::Circuit;
pub use link::{BoxIo, Dialer, SocksDialer, TcpDialer};
pub use net::{HopConfig, HopNet, HopStatus, test_on_loopback};
pub use node::{ExitPolicy, Node, NodeConfig};
pub use path::select_path;

/// Fewest and most hops a circuit may have.
pub const MIN_HOPS: usize = 1;
pub const MAX_HOPS: usize = 10;

/// What one node tells the directory about itself. It names no persona: the
/// key is made fresh every launch and is tied to nothing else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDescriptor {
    /// Where the node accepts circuits, such as `tcp://203.0.113.9:7711`.
    pub addr: String,
    /// The key circuits to this node are built with.
    pub onion: XWingPublicKey,
    /// Relays this node will connect out to, as [`exit_key`]s. A circuit to a
    /// relay must end at a node that lists it.
    pub exits: Vec<[u8; 32]>,
}

impl NodeDescriptor {
    pub fn id(&self) -> [u8; 32] {
        umbra_crypto::hash(&[b"umbra-hop-node", &self.onion.0])
    }

    pub fn exits_to(&self, host: &str, port: u16) -> bool {
        self.exits.contains(&exit_key(host, port))
    }
}

impl From<NodeDescriptor> for umbra_proto::relay_api::NodeEntry {
    fn from(d: NodeDescriptor) -> Self {
        Self { addr: d.addr, onion: d.onion.0, exits: d.exits }
    }
}

impl From<umbra_proto::relay_api::NodeEntry> for NodeDescriptor {
    fn from(e: umbra_proto::relay_api::NodeEntry) -> Self {
        Self { addr: e.addr, onion: XWingPublicKey(e.onion), exits: e.exits }
    }
}

/// How a relay is named in exit lists: a hash, so a descriptor does not
/// spell out which relays (and so which communities) its owner uses.
pub fn exit_key(host: &str, port: u16) -> [u8; 32] {
    umbra_crypto::hash(&[b"umbra-hop-exit", host.trim().to_ascii_lowercase().as_bytes(), &port.to_be_bytes()])
}

#[derive(Debug, thiserror::Error)]
pub enum HopError {
    #[error("link: {0}")]
    Io(#[from] std::io::Error),
    #[error("the hop sent something that makes no sense here")]
    Protocol,
    #[error("the hop could not prove it holds its key")]
    Handshake,
    #[error("the circuit is closed")]
    Closed,
    #[error("the hop refused: {0}")]
    Refused(&'static str),
    #[error("timed out")]
    Timeout,
    #[error("only {available} usable nodes for a path of {wanted} hops")]
    NotEnoughNodes { wanted: usize, available: usize },
    #[error("no node on the network will connect to that relay")]
    NoExit,
    #[error("a circuit has {MIN_HOPS} to {MAX_HOPS} hops")]
    BadHopCount,
    /// Building a circuit failed at the node with this place on the path.
    #[error("hop {} failed: {source}", index + 1)]
    HopFailed { index: usize, source: Box<HopError> },
    /// A build for the same relay, which this request waited on, failed.
    #[error("{0}")]
    BuildFailed(String),
}
