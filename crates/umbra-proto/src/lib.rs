//! # umbra-proto
//!
//! Wire formats. Layering, from outside in:
//!
//! 1. **[`Envelope`]**: what relays and gossip peers see: a rotating
//!    `mailbox` ID plus an opaque, size-bucketed blob. The blob is
//!    XChaCha20-Poly1305 under a day key derived from the group's *routing
//!    secret*, so even MLS framing metadata (group ID, epoch) is hidden.
//! 2. **[`Wire`]**: the decrypted blob: an MLS message, a Welcome bundle,
//!    a join request or a sealed-box DM invite.
//! 3. **[`AppMessage`]**: MLS application plaintext: chat, edits,
//!    reactions, ledger ops, call signalling.
//!
//! Everything is serialized with `postcard`, a compact deterministic
//! serde format.

pub mod app;
pub mod envelope;
pub mod invite;
pub mod padding;
pub mod pow;
pub mod relay_api;

pub use app::*;
pub use envelope::*;
pub use invite::*;

#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("decode: {0}")]
    Decode(String),
    #[error("crypto: {0}")]
    Crypto(#[from] umbra_crypto::CryptoError),
    #[error("bad padding")]
    Padding,
}

impl From<postcard::Error> for ProtoError {
    fn from(e: postcard::Error) -> Self {
        ProtoError::Decode(e.to_string())
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Mailboxes rotate daily (UTC).
pub const MAILBOX_PERIOD_MS: u64 = 86_400_000;

pub fn period_of(ts_ms: u64) -> u64 {
    ts_ms / MAILBOX_PERIOD_MS
}
