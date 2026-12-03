use serde::{Deserialize, Serialize};
use umbra_crypto::{identity::ContactCard, kem::SealedBox};
use umbra_ledger::{ChannelId, MemberId, MessageId, OpHash, SignedOp};

use crate::ProtoError;

/// MLS application-message plaintext. The sender is authenticated by MLS
/// (and through the leaf binding, by their hybrid PQ identity), so it is not
/// repeated here.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppMessage {
    pub id: MessageId,
    /// Per-conversation Lamport clock, used for stable ordering across devices.
    pub lamport: u64,
    pub ts: u64,
    pub body: AppBody,
}

impl AppMessage {
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("serializable")
    }
    pub fn decode(b: &[u8]) -> Result<Self, ProtoError> {
        Ok(postcard::from_bytes(b)?)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AppBody {
    Chat { channel: ChannelId, text: String, reply_to: Option<MessageId>, attachments: Vec<Attachment> },
    Edit { channel: ChannelId, target: MessageId, text: String },
    /// Author deletes their own message.
    Retract { channel: ChannelId, target: MessageId },
    React { channel: ChannelId, target: MessageId, emoji: String, add: bool },
    Typing { channel: ChannelId },
    /// Governance ops replicated inside the encrypted group.
    Ledger(Vec<SignedOp>),
    /// "I'm missing ops: these are my heads." Peers answer with ops.
    LedgerSync { heads: Vec<OpHash> },
    /// New routing secret after a removal, effective from `from_period`.
    RotateRouting { secret: [u8; 32], from_period: u64 },
    Call(CallSignal),
    /// "Add this device to the private channel's group": a fresh KeyPackage
    /// from a member who may view the channel.
    ChannelKeyPackage {
        channel: ChannelId,
        #[serde(with = "serde_bytes")]
        key_package: Vec<u8>,
    },
    /// The sender's contact card for this community's persona. Members keep
    /// it so they can send the sender something only they can read
    /// ([`AppBody::Direct`]). Posted once after joining and when asked.
    Card(Box<ContactCard>),
    /// "Post your card again": someone wants to reach `to` privately.
    CardRequest { to: MemberId },
    /// Sealed (X-Wing) to `to`'s card: a [`crate::DirectBody`] only they can
    /// open. Other members see that a sealed message went to `to`.
    Direct { to: MemberId, sealed: SealedBox },
    /// In a DM: whether the sender wants to be friends with the other person.
    Friend { on: bool },
    /// Images of custom emojis from other communities, sent before a message
    /// or reaction in `channel` that uses them (in that channel's group).
    /// Receivers check each image against its id (`umbra_ledger::emoji_id`).
    Emojis { channel: ChannelId, emojis: Vec<EmojiBlob> },
    // ---- v4. Append only. ----
    /// "This is where my ledger stands." Sent now and then and when ops are
    /// missing. A member who has more answers with just the missing ops; one
    /// who has less asks in turn.
    LedgerPull { heads: Vec<OpHash>, tip: Option<OpHash>, tip_lamport: u64 },
    /// For a member too far behind for single ops (their history was
    /// dropped after checkpoints): a [`crate::JoinBundle`] without the tree,
    /// in chunks under `key`.
    LedgerBundle { key: [u8; 32], chunks: u32, sha3: [u8; 32] },
}

/// One custom emoji's image, for [`AppBody::Emojis`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EmojiBlob {
    pub name: String,
    #[serde(with = "serde_bytes")]
    pub image: Vec<u8>,
    pub animated: bool,
}

impl AppBody {
    /// The channel this message belongs to, if any. Messages for a private
    /// channel travel in that channel's own group.
    pub fn channel(&self) -> Option<ChannelId> {
        match self {
            AppBody::Chat { channel, .. }
            | AppBody::Edit { channel, .. }
            | AppBody::Retract { channel, .. }
            | AppBody::React { channel, .. }
            | AppBody::Typing { channel }
            | AppBody::Emojis { channel, .. } => Some(*channel),
            AppBody::Call(sig) => Some(sig.channel),
            AppBody::Ledger(_)
            | AppBody::LedgerSync { .. }
            | AppBody::RotateRouting { .. }
            | AppBody::ChannelKeyPackage { .. }
            | AppBody::Card(_)
            | AppBody::CardRequest { .. }
            | AppBody::Direct { .. }
            | AppBody::LedgerPull { .. }
            | AppBody::LedgerBundle { .. }
            | AppBody::Friend { .. } => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Attachment {
    pub name: String,
    pub mime: String,
    pub size: u64,
    /// Per-file random key. Chunks are sealed with it and stored as relay
    /// blobs under mailbox `H(key || index)`.
    pub key: [u8; 32],
    pub chunks: u32,
    pub sha3: [u8; 32],
}

/// WebRTC signalling, carried end-to-end encrypted in the group. Relays never
/// learn that a call is happening.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallSignal {
    pub channel: ChannelId,
    pub call_id: [u8; 16],
    /// `None` = broadcast to everyone in the channel.
    pub to: Option<MemberId>,
    pub kind: CallKind,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum CallKind {
    Join { video: bool },
    Leave,
    Offer { sdp: String },
    Answer { sdp: String },
    Ice { candidate: String },
    State { muted: bool, video: bool, screen: bool },
    Heartbeat,
    /// The sender is on a relay's media forwarder. `relay` is one of the
    /// community's relays and `secret` (hex) names the room and labels each
    /// member's streams there.
    Sfu { relay: String, secret: String },
    /// Joining a call. `kem` is a public key made for this call only; signals
    /// meant for the sender alone are sealed to it.
    Hello { video: bool, kem: umbra_crypto::kem::XWingPublicKey },
    /// The sender's key for this call, for someone who does not have it yet.
    /// `reply` asks for theirs in return.
    Key { kem: umbra_crypto::kem::XWingPublicKey, reply: bool },
    /// A signal for one member (an offer, answer or ICE candidate), sealed to
    /// their call key so the rest of the group cannot read it.
    Sealed(umbra_crypto::kem::SealedBox),
    /// For one member in `CallSignal::channel`: someone with MOVE_MEMBERS
    /// moves them to voice channel `to`, or disconnects them (`None`).
    Move { to: Option<umbra_ledger::ChannelId> },
}
