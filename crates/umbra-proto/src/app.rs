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
    /// A Chat, Edit or Retract with the sending device's own signature, so
    /// that members can hand the message on later and the receiver can still
    /// tell who wrote it.
    Proved { proof: Proof, body: Box<AppBody> },
    /// "`to`, send me what I lack of `channel`": messages dated after
    /// `after` and before `before`. The answer's key is sealed to `kem`.
    HistoryPull { channel: ChannelId, to: MemberId, after: u64, before: u64, kem: umbra_crypto::kem::XWingPublicKey },
    /// The answer: a [`HistoryData`] in chunks, under a key only `to` can open.
    HistoryBundle { channel: ChannelId, to: MemberId, key: SealedBox, chunks: u32, sha3: [u8; 32] },
    // ---- v5. Append only. ----
    /// "Please co-sign this": sent to the members named in `to`, who see
    /// what is asked and by whom and may approve or decline.
    CosignRequest { req: [u8; 16], what: CosignWhat, to: Vec<MemberId> },
    /// The answer to a [`AppBody::CosignRequest`]: a co-signature, or
    /// `None` for a refusal.
    CosignReply { req: [u8; 16], to: MemberId, sig: Option<umbra_ledger::Cosig> },
}

/// What a co-sign request asks others to sign (protocol 5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CosignWhat {
    /// An invite or role grant.
    Grant(umbra_ledger::Grant),
    /// An action the requester takes, judged at `anchor`.
    Act { action: umbra_ledger::Action, anchor: OpHash },
    /// The recovery council is still here on `day`.
    CouncilAnchor { day: u64 },
    /// The recovery council hands the community from `owner` to `to`.
    CouncilTransfer { owner: MemberId, to: MemberId },
}

impl CosignWhat {
    /// The bytes a co-signer signs, for `community`, asked by `requester`.
    pub fn payload(&self, community: &[u8; 32], requester: &MemberId) -> Vec<u8> {
        match self {
            CosignWhat::Grant(g) => g.cosign_payload(),
            CosignWhat::Act { action, anchor } => umbra_ledger::cosign_payload(community, anchor, requester, action),
            CosignWhat::CouncilAnchor { day } => umbra_ledger::council_anchor_payload(community, *day),
            CosignWhat::CouncilTransfer { owner, to } => umbra_ledger::council_transfer_payload(community, owner, to),
        }
    }
}

/// A device's signature on one of its messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proof {
    /// The device's leaf key in the community's group.
    pub leaf: [u8; 32],
    /// Counts this device's messages in the channel, from 1. A missing
    /// number is a message someone left out.
    pub seq: u64,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
}

/// A [`Proof`] with what it was made over.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    pub ts: u64,
    pub lamport: u64,
    pub digest: [u8; 32],
    pub proof: Proof,
}

impl Signed {
    /// The bytes the device signed for message `id` in `community`.
    pub fn statement(community: &[u8; 32], id: &MessageId, ts: u64, lamport: u64, seq: u64, leaf: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
        umbra_crypto::hash(&[b"umbra-msg-v1", community, id, &ts.to_le_bytes(), &lamport.to_le_bytes(), &seq.to_le_bytes(), leaf, digest])
    }

    pub fn verify(&self, community: &[u8; 32], id: &MessageId) -> bool {
        let st = Self::statement(community, id, self.ts, self.lamport, self.proof.seq, &self.proof.leaf, &self.digest);
        umbra_crypto::mls::verify_leaf_sig(&self.proof.leaf, &st, &self.proof.sig)
    }
}

pub fn text_digest(text: &str) -> [u8; 32] {
    umbra_crypto::hash(&[b"umbra-text", text.as_bytes()])
}

/// What a chat message's proof covers. The text goes in by its hash, so a
/// message that was edited since can still be shown to be the one sent.
pub fn chat_digest(text: &[u8; 32], channel: &ChannelId, reply_to: &Option<MessageId>, attachments: &[Attachment]) -> [u8; 32] {
    let rest = postcard::to_stdvec(&(channel, reply_to, attachments)).expect("serializable");
    umbra_crypto::hash(&[b"umbra-chat", text, &rest])
}

/// What a proof covers, for the bodies that can carry one.
pub fn body_digest(body: &AppBody) -> Option<[u8; 32]> {
    match body {
        AppBody::Chat { channel, text, reply_to, attachments } => Some(chat_digest(&text_digest(text), channel, reply_to, attachments)),
        AppBody::Edit { .. } | AppBody::Retract { .. } => Some(umbra_crypto::hash(&[b"umbra-body", &postcard::to_stdvec(body).expect("serializable")])),
        _ => None,
    }
}

/// One message handed on by another member, with its author's proofs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HistoryItem {
    pub id: MessageId,
    pub author: MemberId,
    pub chat: Signed,
    /// The text as it stands (after the last edit; empty when retracted).
    pub text: String,
    pub reply_to: Option<MessageId>,
    pub attachments: Vec<Attachment>,
    /// Hash of the text as first sent, when it was edited or retracted since.
    pub sent_text: Option<[u8; 32]>,
    /// The last edit: its message id and proof.
    pub edit: Option<(MessageId, Signed)>,
    pub retract: Option<(MessageId, Signed)>,
}

/// What a [`AppBody::HistoryBundle`] carries.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HistoryData {
    pub items: Vec<HistoryItem>,
    /// For every device that signed one of the items: its identity's
    /// signature on its leaf key.
    pub bindings: Vec<umbra_crypto::mls::LeafBinding>,
    /// There is more in the range than fitted.
    pub more: bool,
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
            | AppBody::HistoryPull { channel, .. }
            | AppBody::HistoryBundle { channel, .. }
            | AppBody::Emojis { channel, .. } => Some(*channel),
            AppBody::Proved { body, .. } => body.channel(),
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
            | AppBody::CosignRequest { .. }
            | AppBody::CosignReply { .. }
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
