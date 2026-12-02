use serde::{Deserialize, Serialize};
use umbra_crypto::sig::{HybridSignature, HybridSigningKey, HybridVerifyingKey};

use crate::{ChannelId, MemberId, MessageId, OpHash, RoleId};

const OP_CTX: &[u8] = b"ledger-op";

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
    pub struct Perms: u64 {
        const SEND_MESSAGES    = 1 << 0;
        const INVITE           = 1 << 1;
        const MANAGE_CHANNELS  = 1 << 2;
        const MANAGE_ROLES     = 1 << 3;
        const KICK             = 1 << 4;
        const BAN              = 1 << 5;
        const TIMEOUT          = 1 << 6;
        const DELETE_MESSAGES  = 1 << 7;
        const PROPOSE          = 1 << 8;
        const VOTE             = 1 << 9;
        const MANAGE_COMMUNITY = 1 << 10;
        const CONNECT_VOICE    = 1 << 11;
        const ATTACH_FILES     = 1 << 12;
        /// Member of the moderation council (used by [`GovModel::Council`]).
        const COUNCIL          = 1 << 20;
        /// Holds every permission. Under democratic models high-impact actions
        /// still need a passed proposal.
        const ADMIN            = 1 << 62;
    }
}

impl Perms {
    pub fn default_everyone() -> Self {
        Self::SEND_MESSAGES | Self::INVITE | Self::PROPOSE | Self::VOTE | Self::CONNECT_VOICE | Self::ATTACH_FILES
    }
    pub fn allows(self, needed: Perms) -> bool {
        self.contains(Perms::ADMIN) || self.contains(needed)
    }
}

/// How the community makes high-impact decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GovModel {
    /// Members holding the needed permission act directly. Simple and familiar.
    FounderLed,
    /// High-impact actions need `threshold` yes-votes from COUNCIL holders.
    Council { threshold: u8 },
    /// High-impact actions need a member vote: turnout >= quorum_pct and
    /// yes/(yes+no) >= pass_pct.
    Democracy { quorum_pct: u8, pass_pct: u8 },
    /// Like Democracy, but members may delegate their vote (transitively).
    Liquid { quorum_pct: u8, pass_pct: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChannelKind {
    Text,
    Voice,
    Announcement,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    CreateChannel { id: ChannelId, name: String, kind: ChannelKind, topic: String, category: String },
    EditChannel { id: ChannelId, name: String, topic: String, category: String },
    DeleteChannel { id: ChannelId },
    CreateRole { id: RoleId, name: String, color: u32, perms: Perms },
    EditRole { id: RoleId, name: String, color: u32, perms: Perms },
    DeleteRole { id: RoleId },
    AssignRole { member: MemberId, role: RoleId },
    UnassignRole { member: MemberId, role: RoleId },
    Kick { member: MemberId, reason: String },
    Ban { member: MemberId, reason: String },
    Unban { member: MemberId },
    Timeout { member: MemberId, until_ts: u64, reason: String },
    DeleteMessage { channel: ChannelId, message: MessageId, reason: String },
    RestoreMessage { channel: ChannelId, message: MessageId },
    SetGovernance { model: GovModel },
    SetRelays { relays: Vec<String> },
    SetBlocklists { lists: Vec<String> },
    SetRules { rules: String },
    Rename { name: String },
}

/// Impact class: decides whether an action can be taken directly or needs a
/// passed proposal under democratic models.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Impact {
    Low,
    High,
}

impl Action {
    pub fn required_perm(&self) -> Perms {
        use Action::*;
        match self {
            CreateChannel { .. } | EditChannel { .. } | DeleteChannel { .. } => Perms::MANAGE_CHANNELS,
            CreateRole { .. } | EditRole { .. } | DeleteRole { .. } | AssignRole { .. } | UnassignRole { .. } => {
                Perms::MANAGE_ROLES
            }
            Kick { .. } => Perms::KICK,
            Ban { .. } | Unban { .. } => Perms::BAN,
            Timeout { .. } => Perms::TIMEOUT,
            DeleteMessage { .. } | RestoreMessage { .. } => Perms::DELETE_MESSAGES,
            SetGovernance { .. } | SetRelays { .. } | SetBlocklists { .. } | SetRules { .. } | Rename { .. } => {
                Perms::MANAGE_COMMUNITY
            }
        }
    }

    pub fn impact(&self) -> Impact {
        use Action::*;
        match self {
            CreateChannel { .. }
            | EditChannel { .. }
            | Kick { .. }
            | Timeout { .. }
            | DeleteMessage { .. }
            | RestoreMessage { .. } => Impact::Low,
            _ => Impact::High,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VoteChoice {
    Yes,
    No,
    Abstain,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpKind {
    Genesis { name: String, model: GovModel, founder_name: String, relays: Vec<String>, is_dm: bool },
    /// Records that `member` was admitted (the author is the admitting member).
    Join { member: HybridVerifyingKey, display_name: String, invite: [u8; 16] },
    Leave,
    SetProfile { display_name: String },
    CreateInvite { id: [u8; 16], secret: [u8; 32], max_uses: u32, expires_ts: u64 },
    RevokeInvite { id: [u8; 16] },
    /// Take an action directly (allowed if the author has permission and the
    /// governance model allows direct action for its impact class).
    Act(Action),
    Propose { action: Action, expires_ts: u64, rationale: String },
    Vote { proposal: OpHash, choice: VoteChoice },
    /// Execute a proposal that has passed. Anyone may submit this.
    Enact { proposal: OpHash },
    Delegate { to: Option<MemberId> },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Op {
    pub community: [u8; 32],
    pub parents: Vec<OpHash>,
    pub lamport: u64,
    /// Author-claimed time in ms. Must be >= every parent's ts.
    pub ts: u64,
    pub author: HybridVerifyingKey,
    pub kind: OpKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOp {
    pub op: Op,
    pub sig: HybridSignature,
}

impl Op {
    pub fn sign(self, key: &HybridSigningKey) -> SignedOp {
        let bytes = postcard::to_stdvec(&self).expect("serializable");
        let sig = key.sign(OP_CTX, &bytes);
        SignedOp { op: self, sig }
    }
}

impl SignedOp {
    pub fn hash(&self) -> OpHash {
        let bytes = postcard::to_stdvec(&self.op).expect("serializable");
        umbra_crypto::hash(&[b"umbra-op", &bytes])
    }

    pub fn verify(&self) -> Result<(), umbra_crypto::CryptoError> {
        let bytes = postcard::to_stdvec(&self.op)?;
        self.op.author.verify(OP_CTX, &bytes, &self.sig)
    }

    pub fn author_id(&self) -> MemberId {
        self.op.author.id()
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("serializable")
    }

    pub fn decode(b: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(b)
    }
}
