//! Relay HTTP/WebSocket API types (bodies are `postcard` unless noted).
//!
//! | Method | Path                    | Body / response                              |
//! |--------|-------------------------|----------------------------------------------|
//! | GET    | `/v1/info`              | JSON [`RelayInfo`]                           |
//! | POST   | `/v1/mbox/{hex}`        | raw blob, header `x-umbra-pow` → [`PostResponse`] |
//! | POST   | `/v1/fetch`             | [`FetchRequest`] → [`FetchResponse`]         |
//! | GET    | `/v1/ws`                | WebSocket: [`WsClientMsg`] / [`WsServerMsg`] |
//! | DELETE | `/v1/admin/blob/{hex}`  | operator takedown by envelope ID (bearer token) |

use serde::{Deserialize, Serialize};

use crate::MailboxId;

pub const POW_HEADER: &str = "x-umbra-pow";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RelayInfo {
    pub name: String,
    pub version: String,
    pub pow_bits: u32,
    pub max_blob: usize,
    pub ttl_secs: u64,
    /// Operator's content policy / contact, shown to communities choosing relays.
    pub policy_url: String,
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
