//! # umbra-core
//!
//! The client engine. One [`Core`] per unlocked profile. It owns:
//!
//! * the encrypted store ([`umbra_store::Store`]),
//! * the user's root secret and per-community personas,
//! * all MLS group state (PQ-hybrid X-Wing ciphersuite),
//! * each community's governance ledger,
//! * the network hub (relays + p2p),
//!
//! and exposes an async API plus a broadcast stream of [`api::CoreEvent`]s
//! for the UI.
//!
//! ## Message flow
//!
//! *Send*: AppMessage → MLS encrypt → `Wire::MlsApp` → sealed into an
//! [`Envelope`] with today's routing key → published to every community relay
//! (and gossip).
//!
//! *Receive*: Envelope → route lookup by mailbox → open → MLS decrypt →
//! authorize against the ledger state → store → emit event.
//!
//! *Membership changes* are MLS commits sent only to the community's
//! **sequencer relay** (first in its relay list). Every client applies commits
//! in that relay's order, so concurrent commits are resolved without a
//! central server: the losing client re-queues its intent.

pub mod api;
mod backup;
mod conv;
mod engine;
mod markdown;

pub use api::*;
pub use engine::{Core, DebugGroup, parse_blocklist};
pub use umbra_store::{SlotInfo, SlotKind, SlotParams, Unlock};

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("store: {0}")]
    Store(#[from] umbra_store::StoreError),
    #[error("crypto: {0}")]
    Crypto(#[from] umbra_crypto::CryptoError),
    #[error("protocol: {0}")]
    Proto(#[from] umbra_proto::ProtoError),
    #[error("network: {0}")]
    Net(String),
    #[error("not found: {0}")]
    NotFound(&'static str),
    #[error("not allowed: {0}")]
    Denied(String),
    #[error("invalid input: {0}")]
    BadInput(String),
    #[error("no profile here; create one first")]
    NoProfile,
    #[error("a profile already exists")]
    ProfileExists,
}

impl serde::Serialize for CoreError {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

pub type Result<T> = std::result::Result<T, CoreError>;
