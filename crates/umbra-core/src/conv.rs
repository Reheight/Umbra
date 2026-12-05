//! Per-conversation state (community or DM) and its persisted record.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use umbra_crypto::{
    identity::Persona,
    mls::{MlsGroup, MlsIdentity},
};
use umbra_ledger::{ChannelId, Ledger, MemberId, MessageId};
use umbra_proto::{Attachment, RoutingSecret, period_of};

pub type ConvId = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConvStatus {
    Active,
    /// We were removed (kicked or banned), or left.
    Removed,
}

/// A queued MLS membership change. Commits are created one at a time and only
/// take effect once the sequencer relay echoes them back.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Intent {
    Add { key_package: Vec<u8>, display_name: String, invite_id: [u8; 16], reply_secret: [u8; 32] },
    Remove { members: Vec<MemberId> },
    SelfUpdate,
    /// Add another of our own devices. No ledger op: the member already exists.
    AddDevice { key_package: Vec<u8>, reply_secret: [u8; 32], history: bool },
    /// Remove one leaf (a revoked device of ours), by MLS signature key.
    RemoveLeaf { leaf: Vec<u8> },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConvRecord {
    pub id: ConvId,
    pub genesis: [u8; 32],
    pub is_dm: bool,
    pub linked: bool,
    /// (effective-from period, routing secret), oldest first.
    pub routing: Vec<(u64, [u8; 32])>,
    /// Relays from the invite, used until the ledger names its own.
    pub fallback_relays: Vec<String>,
    pub lamport: u64,
    pub joined_period: u64,
    pub status: ConvStatus,
    pub intents: Vec<Intent>,
    pub last_self_update: u64,
}

/// Routing secrets kept per conversation, at most.
pub const MAX_ROUTING: usize = 32;

impl ConvRecord {
    /// The secret to send under now: the latest one already in effect. A
    /// secret announced for a later period does not count until then.
    pub fn current_routing(&self) -> RoutingSecret {
        let today = period_of(umbra_proto::now_ms());
        let at = self.routing.iter().rposition(|(from, _)| *from <= today).unwrap_or(0);
        RoutingSecret(self.routing.get(at).or(self.routing.last()).expect("at least one routing secret").1)
    }

    /// Take in a routing secret effective from `from`. `after_removal`: it
    /// comes from whoever just removed someone, so any secret announced for
    /// a later period was announced before the removal, possibly by the
    /// removed member, and is dropped. At most [`MAX_ROUTING`] are kept,
    /// the oldest going first.
    pub fn add_routing(&mut self, from: u64, secret: [u8; 32], after_removal: bool) {
        if after_removal {
            self.routing.retain(|(f, _)| *f <= from);
        }
        if !self.routing.iter().any(|(_, s)| *s == secret) {
            self.routing.push((from, secret));
        }
        // Stable: of two secrets for the same period, the later one counts.
        self.routing.sort_by_key(|(f, _)| *f);
        let extra = self.routing.len().saturating_sub(MAX_ROUTING);
        self.routing.drain(..extra);
    }
}

pub struct PendingCommit {
    pub intent: Intent,
    /// Hash of the exact commit bytes we sent to the sequencer.
    pub commit_hash: [u8; 32],
    pub welcome: Option<Vec<u8>>,
    pub created: u64,
}

pub struct RetryItem {
    pub mls: Vec<u8>,
    pub env_id: [u8; 32],
    pub first_seen: u64,
    pub attempts: u32,
}

/// A request for earlier messages that is waiting for its answer.
#[derive(Clone)]
pub struct Pull {
    pub channel: ChannelId,
    pub after: u64,
    pub before: u64,
    /// Who was asked, last one last.
    pub tried: Vec<MemberId>,
    pub at: u64,
    pub rounds: u8,
}

pub struct Conv {
    pub rec: ConvRecord,
    pub persona: Persona,
    pub mid: MlsIdentity,
    pub group: Option<MlsGroup>,
    pub ledger: Ledger,
    pub pending: Option<PendingCommit>,
    pub retry: Vec<RetryItem>,
    /// Private channels' own groups, by channel.
    pub chans: HashMap<ChannelId, Chan>,
    // ---- v4, in memory only ----
    /// A commit that would remove the owner, kept unmerged.
    pub held: Option<umbra_crypto::mls::HeldCommit>,
    /// People in the encrypted group who are not members in the ledger,
    /// and when that was first seen.
    pub strangers: HashMap<MemberId, u64>,
    /// Removals to check against the ledger: (by, whom, when).
    pub suspects: Vec<(MemberId, MemberId, u64)>,
    /// Who made the last commit that removed someone: only they may rotate
    /// the routing secret. Unknown after a restart.
    pub last_remover: Option<MemberId>,
    pub last_pull: u64,
    pub last_asked: u64,
    pub last_bundle: u64,
    pub last_beacon: u64,
    pub last_alarm: u64,
    pub last_sweep: u64,
    /// Device leaf keys and whose they are, as far as looked up.
    pub leaves: HashMap<[u8; 32], MemberId>,
    /// Answers to our requests for earlier messages are sealed to this.
    pub history_kem: Option<umbra_crypto::kem::XWingKeypair>,
    pub pulls: Vec<Pull>,
    /// When each member was last sent earlier messages.
    pub served: HashMap<MemberId, u64>,
    /// When each member's LedgerSync was last answered.
    pub synced: HashMap<MemberId, u64>,
    /// Ask for everything after this time, at the next tick.
    pub backfill_from: Option<u64>,
    pub seen_checked: bool,
    pub seen_at: u64,
    pub tamper: bool,
    /// A test playing a client that adds people with no ledger decision.
    pub rogue_add: bool,
    // ---- v5, in memory only ----
    /// Co-sign requests sent to us, waiting for an answer.
    pub cosign_in: Vec<CosignAsk>,
    /// Members whose claims to be further on proved false, and until when
    /// their claims are ignored.
    pub ignore_claims: HashMap<MemberId, u64>,
    /// The last lead each member claimed, until their bundle shows whether
    /// it was real.
    pub lead_claims: HashMap<MemberId, u64>,
    /// For tests: use only these of the community's relays, as a device cut
    /// off from the others would.
    pub only_relays: Option<Vec<String>>,
}

/// A co-sign request someone sent us.
#[derive(Clone, Debug)]
pub struct CosignAsk {
    pub req: [u8; 16],
    pub from: MemberId,
    pub what: umbra_proto::CosignWhat,
    pub at: u64,
}

/// A queued change to a private channel's group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChanIntent {
    /// Found the group (no one else seems to have).
    Create,
    /// Add one device, from the KeyPackage it published.
    Add { key_package: Vec<u8> },
    /// Remove leaves (devices) that may no longer view the channel.
    Remove { leaves: Vec<Vec<u8>> },
    SelfUpdate,
}

/// What we keep about a private channel's group (the MLS state itself lives
/// in the MLS store under the channel's group id).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ChanRecord {
    /// We are a member of the group (our founding commit, or a Welcome, was
    /// confirmed).
    pub established: bool,
    /// Some group for this channel has been seen on the sequencer, so nobody
    /// should found another.
    pub exists: bool,
    pub intents: Vec<ChanIntent>,
    /// When we last published a KeyPackage asking to be added, and when we
    /// first did.
    pub asked: u64,
    pub first_asked: u64,
    pub last_update: u64,
}

pub struct ChanPending {
    pub intent: ChanIntent,
    pub commit_hash: [u8; 32],
    pub created: u64,
}

#[derive(Default)]
pub struct Chan {
    pub rec: ChanRecord,
    pub group: Option<MlsGroup>,
    pub pending: Option<ChanPending>,
    pub retry: Vec<RetryItem>,
    /// KeyPackages published by viewers who want in, by leaf key. Kept in
    /// memory only; devices ask again until they are added.
    pub kps: HashMap<Vec<u8>, Vec<u8>>,
}

impl Conv {
    pub fn new(rec: ConvRecord, persona: Persona, mid: MlsIdentity, group: Option<MlsGroup>, ledger: Ledger) -> Self {
        Self {
            rec,
            persona,
            mid,
            group,
            ledger,
            pending: None,
            retry: Vec::new(),
            chans: HashMap::new(),
            held: None,
            strangers: HashMap::new(),
            suspects: Vec::new(),
            last_remover: None,
            last_pull: 0,
            last_asked: 0,
            last_bundle: 0,
            last_beacon: 0,
            last_alarm: 0,
            last_sweep: 0,
            leaves: HashMap::new(),
            history_kem: None,
            pulls: Vec::new(),
            served: HashMap::new(),
            synced: HashMap::new(),
            backfill_from: None,
            seen_checked: false,
            seen_at: 0,
            tamper: false,
            rogue_add: false,
            cosign_in: Vec::new(),
            ignore_claims: HashMap::new(),
            lead_claims: HashMap::new(),
            only_relays: None,
        }
    }

    pub fn relays(&self) -> Vec<String> {
        // Whatever a ledger or an invite names, only http(s) relays are used.
        let named = self.ledger.state().map(|s| crate::engine::clean_relays(&s.relays)).unwrap_or_default();
        let all = if named.is_empty() { crate::engine::clean_relays(&self.rec.fallback_relays) } else { named };
        match &self.only_relays {
            Some(only) => all.into_iter().filter(|r| only.contains(r)).collect(),
            None => all,
        }
    }

    /// The relay that orders commits: the first in the community's list.
    pub fn sequencer(&self) -> Option<String> {
        self.relays().into_iter().next().map(|r| r.trim_end_matches('/').to_owned())
    }

    pub fn my_id(&self) -> MemberId {
        self.persona.id()
    }

    pub fn name(&self) -> String {
        let Some(s) = self.ledger.state() else { return "…".into() };
        if s.is_dm {
            let me = self.my_id();
            let others: Vec<_> =
                s.members.values().filter(|m| m.id != me).map(|m| m.display_name.clone()).collect();
            if others.is_empty() { "Direct message".into() } else { others.join(", ") }
        } else {
            s.name.clone()
        }
    }

    /// Mailboxes to watch: each routing secret over the retention window.
    pub fn mailbox_periods(&self, now_ms: u64) -> Vec<(usize, u64)> {
        let today = period_of(now_ms);
        let floor = today.saturating_sub(14).max(self.rec.joined_period.saturating_sub(1));
        let mut out = Vec::new();
        for (i, (from, _)) in self.rec.routing.iter().enumerate() {
            let until = self.rec.routing.get(i + 1).map(|(f, _)| *f + 1).unwrap_or(today + 1);
            let start = (*from).max(floor);
            for p in start..=until.min(today + 1) {
                out.push((i, p));
            }
        }
        out
    }
}

/// A message as kept in the local (encrypted) store.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredMessage {
    pub id: MessageId,
    pub channel: ChannelId,
    pub author: MemberId,
    pub author_name: String,
    pub lamport: u64,
    pub ts: u64,
    pub text: String,
    pub reply_to: Option<MessageId>,
    pub attachments: Vec<Attachment>,
    pub edited: Option<u64>,
    pub reactions: BTreeMap<String, Vec<MemberId>>,
    pub retracted: bool,
}
