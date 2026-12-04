//! Relay HTTP/WebSocket API types (bodies are `postcard` unless noted).
//!
//! | Method | Path                    | Body / response                              |
//! |--------|-------------------------|----------------------------------------------|
//! | GET    | `/v1/info`              | JSON [`RelayInfo`]                           |
//! | POST   | `/v1/mbox/{hex}`        | raw blob, header `x-umbra-pow` → [`PostResponse`] |
//! | POST   | `/v1/nodes`             | [`NodeAnnounce`], header `x-umbra-pow`       |
//! | POST   | `/v1/fetch`             | [`FetchRequest`] → [`FetchResponse`]         |
//! | GET    | `/v1/ws`                | WebSocket: [`WsClientMsg`] / [`WsServerMsg`] |
//! | POST   | `/v1/turn`              | [`media_stamp`] body, header `x-umbra-pow` → JSON [`TurnCreds`] |
//! | POST   | `/v1/sfu/{hex}`         | JSON [`SfuJoin`], header `x-umbra-pow` → JSON [`SfuAnswer`] |
//! | DELETE | `/v1/admin/blob/{hex}`  | operator takedown by envelope ID (bearer token) |

use serde::{Deserialize, Serialize};

use crate::MailboxId;

/// Carries a [`crate::pow::Stamp`] as `<minute>:<nonce>`.
pub const POW_HEADER: &str = "x-umbra-pow";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RelayInfo {
    pub name: String,
    pub version: String,
    /// Base proof-of-work difficulty; a body needs
    /// [`crate::pow::required_bits`]`(pow_bits, len)`.
    pub pow_bits: u32,
    /// Proof-of-work version ([`crate::pow::VERSION`]). Missing (0) on
    /// relays from before stamps were bound to a relay and a time.
    #[serde(default)]
    pub pow_version: u32,
    /// This relay's id (hex, 32 bytes): stamps made for it are refused
    /// everywhere else.
    #[serde(default)]
    pub pow_id: String,
    /// The relay's clock (Unix seconds), so a client whose clock is off
    /// still makes stamps in the relay's window.
    #[serde(default)]
    pub time: u64,
    pub max_blob: usize,
    pub ttl_secs: u64,
    /// Operator's content policy / contact, shown to communities choosing relays.
    pub policy_url: String,
    /// The relay runs a TURN/STUN server and hands out credentials.
    #[serde(default)]
    pub turn: bool,
    /// The relay forwards call media for large calls.
    #[serde(default)]
    pub sfu: bool,
    /// The relay keeps a directory of hop-network nodes.
    #[serde(default)]
    pub nodes: bool,
    /// The relay carries attachment chunks. When false it refuses blobs
    /// over [`SMALL_BLOB`], which still leaves room for every message.
    #[serde(default = "yes")]
    pub files: bool,
    /// Most blobs kept per mailbox before the oldest are dropped. 0 = not stated.
    #[serde(default)]
    pub max_per_mailbox: u64,
    /// Total storage before the oldest blobs are dropped. 0 = no cap, or not stated.
    #[serde(default)]
    pub max_total_bytes: u64,
}

fn yes() -> bool {
    true
}

/// The largest blob a relay that carries no files still accepts.
pub const SMALL_BLOB: usize = 256 * 1024 + 4096;

/// Mailbox value that proof of work for the node directory is bound to.
pub const NODES_POW_TAG: MailboxId = *b"umbra-relay-node-directory-pow\0\0";
/// How long a node stays listed after it last announced itself.
pub const NODE_TTL_SECS: u64 = 600;
/// Most relays one node may say it connects out to.
pub const NODE_MAX_EXITS: usize = 16;

/// One hop-network node as the directory lists it. Nothing here names a
/// person: the key is made fresh each time the node starts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeEntry {
    /// Where the node accepts circuits: `tcp://<ip>:<port>`.
    pub addr: String,
    /// Its X-Wing public key.
    #[serde(with = "serde_bytes")]
    pub onion: Vec<u8>,
    /// Hashes of the relays it connects out to.
    pub exits: Vec<[u8; 32]>,
}

/// Body for `POST /v1/nodes`. `ts` (seconds) keeps a solved proof of work
/// from being reused later. `leave` takes the node off the list.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeAnnounce {
    pub ts: u64,
    pub node: NodeEntry,
    pub leave: bool,
}

/// Mailbox value that proof of work for the media endpoints is bound to.
pub const MEDIA_POW_TAG: MailboxId = *b"umbra-relay-media-endpoints-pow\0";
/// How far a media request's timestamp may be from the relay's clock.
pub const MEDIA_STAMP_WINDOW_SECS: u64 = 300;

/// Body for `POST /v1/turn`: the time in seconds and a random value, so a
/// solved proof of work cannot be kept for later.
pub fn media_stamp(now_secs: u64, nonce: [u8; 8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&now_secs.to_be_bytes());
    out[8..].copy_from_slice(&nonce);
    out
}

/// Time-limited TURN credentials. The host is the relay's own.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TurnCreds {
    pub username: String,
    pub credential: String,
    pub ttl_secs: u64,
    pub port: u16,
}

/// Join a forwarding room. `sid` labels this client's streams for the others
/// in the room; it means nothing to the relay.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SfuJoin {
    pub sid: String,
    pub offer: String,
    pub ts: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SfuAnswer {
    pub answer: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PostResponse {
    pub seq: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FetchRequest {
    /// (mailbox, return blobs with seq > after)
    pub wants: Vec<(MailboxId, u64)>,
    pub limit: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredBlob {
    pub mailbox: MailboxId,
    pub seq: u64,
    #[serde(with = "serde_bytes")]
    pub blob: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FetchResponse {
    pub blobs: Vec<StoredBlob>,
    /// True if `limit` was hit and the client should fetch again.
    pub more: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WsClientMsg {
    Subscribe(Vec<MailboxId>),
    Unsubscribe(Vec<MailboxId>),
    Ping(u64),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WsServerMsg {
    Blob(StoredBlob),
    Pong(u64),
}
