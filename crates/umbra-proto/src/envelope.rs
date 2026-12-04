use serde::{Deserialize, Serialize};
use umbra_crypto::{aead::SymKey, kdf, kem::SealedBox};
use umbra_ledger::{ChannelId, OpHash, SignedOp};

use crate::{ProtoError, padding};

pub type MailboxId = [u8; 32];

/// What relays store and gossip carries. Relays see only a mailbox ID that
/// rotates every period, plus a padded ciphertext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub mailbox: MailboxId,
    #[serde(with = "serde_bytes")]
    pub blob: Vec<u8>,
}

impl Envelope {
    /// Content-derived ID used for deduplication across relays and gossip.
    pub fn id(&self) -> [u8; 32] {
        umbra_crypto::hash(&[&self.mailbox, &self.blob])
    }
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("serializable")
    }
    pub fn decode(b: &[u8]) -> Result<Self, ProtoError> {
        Ok(postcard::from_bytes(b)?)
    }
}

/// Shared secret from which a conversation's mailbox IDs and transport keys
/// are derived. Rotated after a member is removed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingSecret(pub [u8; 32]);

impl std::fmt::Debug for RoutingSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RoutingSecret(<redacted>)")
    }
}

impl RoutingSecret {
    pub fn random() -> Self {
        Self(umbra_crypto::random_bytes())
    }

    pub fn derive(ikm: &[u8], label: &str) -> Self {
        Self(*kdf::derive::<32>(ikm, b"umbra-route", label.as_bytes()))
    }

    pub fn mailbox(&self, period: u64) -> MailboxId {
        let mut info = b"mailbox/".to_vec();
        info.extend_from_slice(&period.to_le_bytes());
        *kdf::derive::<32>(&self.0, b"umbra-route", &info)
    }

    fn key(&self, period: u64) -> SymKey {
        let mut info = b"key/".to_vec();
        info.extend_from_slice(&period.to_le_bytes());
        SymKey::from_bytes(*kdf::derive::<32>(&self.0, b"umbra-route", &info))
    }

    pub fn seal(&self, period: u64, wire: &Wire) -> Envelope {
        let mailbox = self.mailbox(period);
        let plain = padding::pad(&postcard::to_stdvec(wire).expect("serializable"));
        Envelope { mailbox, blob: self.key(period).seal(&mailbox, &plain) }
    }

    pub fn open(&self, period: u64, env: &Envelope) -> Result<Wire, ProtoError> {
        let plain = self.key(period).open(&env.mailbox, &env.blob)?;
        Ok(postcard::from_bytes(padding::unpad(&plain)?)?)
    }
}

/// Decrypted envelope contents.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Wire {
    /// MLS application message for the group.
    MlsApp(#[serde(with = "serde_bytes")] Vec<u8>),
    /// MLS commit. Only commits from the community's *sequencer* relay
    /// (the first relay in its list) are applied, which orders concurrent
    /// commits without any central server.
    MlsCommit(#[serde(with = "serde_bytes")] Vec<u8>),
    /// Sent to an invite mailbox by someone who wants to join.
    JoinRequest(JoinRequest),
    /// Sent to the joiner's reply mailbox once they've been added.
    JoinAccept(Box<JoinAccept>),
    /// Sealed (X-Wing) to a contact's inbox: "here's an invite to a DM".
    DmInvite(SealedBox),
    /// Encrypted attachment chunk.
    Chunk(#[serde(with = "serde_bytes")] Vec<u8>),
    /// Between one person's own devices, on a mailbox derived from their root
    /// secret: device list, new conversations, read state.
    SelfSync(#[serde(with = "serde_bytes")] Vec<u8>),
    /// Device linking, on a mailbox derived from the one-time link code.
    Pair(#[serde(with = "serde_bytes")] Vec<u8>),
    /// A commit to a private channel's own MLS group, with the Welcome for
    /// anyone it adds. Like [`Wire::MlsCommit`], only the sequencer's copy
    /// counts, so every member sees the same order. `create` marks the commit
    /// that founded the group.
    ChanCommit {
        channel: ChannelId,
        #[serde(with = "serde_bytes")]
        commit: Vec<u8>,
        #[serde(with = "serde_bytes")]
        welcome: Vec<u8>,
        create: bool,
    },
    /// An MLS application message in a private channel's group. Members of
    /// the community who cannot see the channel cannot decrypt it.
    ChanApp {
        channel: ChannelId,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// Sealed (X-Wing) to a contact's inbox: a [`crate::DirectBody`], sent
    /// from someone's contact card.
    FriendInvite(SealedBox),
    // ---- v4. Append only. ----
    /// Like [`Wire::JoinAccept`] for an upgraded community: the ledger and
    /// the group's tree of members come separately, in chunks, so a join
    /// does not have to fit one envelope.
    JoinAcceptV4(Box<JoinAcceptV4>),
    /// "At `epoch` my group looks like this." `tag` is a hash of the epoch's
    /// authenticator and `salt`, so only members at that same state can
    /// check it. A mismatch means members were shown different commits.
    Beacon { epoch: u64, salt: [u8; 16], tag: [u8; 32] },
    /// To a joiner's reply mailbox: "the ledger still counts you as a
    /// member" (a leave that never arrived). The clock is where a leave op
    /// would go now, so the joiner can sign one.
    StillMember { parents: Vec<OpHash>, lamport: u64, ts: u64 },
    /// To an invite mailbox, from a joiner told [`Wire::StillMember`]: their
    /// own signed leave, so the join that follows can be admitted.
    JoinLeave(Box<SignedOp>),
    /// To a joiner's reply mailbox: "the ledger still counts you in, and
    /// your seat has been in use lately". Ask again after `until` (ms).
    StillActive { until: u64 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinRequest {
    /// Serialized MLS KeyPackage. Its leaf credential carries the joiner's
    /// hybrid-signed identity binding.
    #[serde(with = "serde_bytes")]
    pub key_package: Vec<u8>,
    pub display_name: String,
    pub invite_id: [u8; 16],
    /// The joiner listens for the accept on mailboxes derived from this.
    pub reply_secret: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinAccept {
    #[serde(with = "serde_bytes")]
    pub welcome: Vec<u8>,
    pub community: [u8; 32],
    pub genesis: OpHash,
    pub routing: RoutingSecret,
    pub relays: Vec<String>,
    pub ledger: Vec<SignedOp>,
    pub is_dm: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinAcceptV4 {
    /// A Welcome without the tree of members.
    #[serde(with = "serde_bytes")]
    pub welcome: Vec<u8>,
    pub community: [u8; 32],
    pub genesis: OpHash,
    pub routing: RoutingSecret,
    pub relays: Vec<String>,
    pub is_dm: bool,
    /// A [`JoinBundle`], sealed in chunks like an attachment under this key.
    pub bundle_key: [u8; 32],
    pub chunks: u32,
    pub sha3: [u8; 32],
}

/// The bulky part of a v4 join.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinBundle {
    /// Where the ledger starts, if old ops were dropped.
    pub snapshot: Option<umbra_ledger::Snapshot>,
    pub ops: Vec<SignedOp>,
    /// The MLS tree of members the Welcome refers to.
    #[serde(with = "serde_bytes")]
    pub tree: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_and_rotation() {
        let r = RoutingSecret::random();
        let w = Wire::MlsApp(vec![1, 2, 3]);
        let e = r.seal(100, &w);
        assert_eq!(e.mailbox, r.mailbox(100));
        assert_ne!(r.mailbox(100), r.mailbox(101));
        assert_eq!(e.blob.len(), 256 + 24 + 16);
        assert!(matches!(r.open(100, &e).unwrap(), Wire::MlsApp(v) if v == vec![1, 2, 3]));
        assert!(r.open(101, &e).is_err());
        assert!(RoutingSecret::random().open(100, &e).is_err());
    }
}
