use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use umbra_crypto::sig::HybridSigningKey;

use crate::{Action, Effect, GovModel, Op, OpHash, OpKind, PROTO_MAX, PROTO_V4, SignedOp, State, state::Reject};

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("op belongs to another community")]
    WrongCommunity,
    #[error("bad signature")]
    BadSignature,
    #[error("genesis does not match the pinned hash")]
    BadGenesis,
    #[error("lamport/timestamp inconsistent with parents")]
    BadClock,
    #[error("too many pending ops")]
    PendingOverflow,
    #[error("snapshot does not check out: {0}")]
    BadSnapshot(&'static str),
}

#[derive(Debug, Default)]
pub struct InsertOutcome {
    /// Ops newly added to the DAG (including any unblocked pending ops).
    pub added: Vec<OpHash>,
    /// Ops that were applied but rejected by the state machine.
    pub rejected: Vec<(OpHash, Reject)>,
    pub effects: Vec<Effect>,
    /// True if the state was folded again from the last snapshot. Callers
    /// should then re-sync derived state (such as MLS membership) from scratch.
    pub replayed: bool,
    pub duplicate: bool,
    pub pending: bool,
    /// Ops that stopped counting because a spine op was accepted beside
    /// them. Whoever wrote one should write it again on the new heads.
    pub voided: Vec<OpHash>,
    /// Ops this ledger no longer holds: delete them from disk.
    pub pruned: Vec<OpHash>,
    /// True if [`Ledger::snapshot`] changed and should be stored again.
    pub rebased: bool,
}

/// Ops waiting for a parent, over all deliverers and for one.
const MAX_PENDING: usize = 4096;
const MAX_PENDING_EACH: usize = 512;

type Key = (u64, OpHash);

/// Parameters for [`Ledger::found`].
pub struct Founding {
    pub name: String,
    pub model: GovModel,
    pub founder_name: String,
    pub relays: Vec<String>,
    pub is_dm: bool,
}

/// Where a ledger starts once old ops have been dropped: the genesis, every
/// change of owner, the upgrade and the latest checkpoint the holder builds
/// on, with the state that checkpoint signed. Earlier checkpoints are not
/// kept, so this stays small however old the community is.
///
/// Encoded as the spine, the state, and then, only for a protocol 5
/// community, the state's protocol 5 part ([`crate::Ext`]): a protocol 4
/// snapshot encodes exactly as it always did.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub spine: Vec<SignedOp>,
    pub state: State,
}

impl Serialize for Snapshot {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let v5 = self.state.is_v5();
        let mut t = s.serialize_tuple(if v5 { 3 } else { 2 })?;
        t.serialize_element(&self.spine)?;
        t.serialize_element(&self.state)?;
        if v5 {
            t.serialize_element(&self.state.v5)?;
        }
        t.end()
    }
}

impl<'de> Deserialize<'de> for Snapshot {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Snapshot;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a ledger snapshot")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Snapshot, A::Error> {
                use serde::de::Error;
                let spine = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(0, &self))?;
                let mut state: State = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(1, &self))?;
                if state.is_v5() {
                    state.v5 = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(2, &self))?;
                }
                Ok(Snapshot { spine, state })
            }
        }
        // Postcard does not encode a tuple's length: ask for the longest.
        d.deserialize_tuple(3, V)
    }
}

/// A spine op accepted after the base.
struct Link {
    hash: OpHash,
    op: SignedOp,
    /// For a checkpoint, the state it signed.
    state: Option<State>,
}

/// The replicated governance log of a single community.
///
/// Before the community is upgraded, ops fold in `(lamport, hash)` order.
/// After it, the ledger is cut into intervals by its spine (see
/// [`OpKind::Upgrade`]). Within an interval, ops fold in an order that puts
/// a restriction before anything its target did concurrently.
pub struct Ledger {
    community: [u8; 32],
    genesis_hash: OpHash,
    /// The spine up to and including the base. Empty while every op since
    /// the genesis is still held.
    spine: Vec<SignedOp>,
    spine_hashes: HashSet<OpHash>,
    /// The checkpoint that folding starts from, and its state.
    base: Option<(OpHash, State)>,
    /// Every op held: all of them, or the ones that build on the base.
    ops: BTreeMap<Key, SignedOp>,
    clocks: HashMap<OpHash, (u64, u64)>,
    pending: HashMap<OpHash, (SignedOp, [u8; 32], u64)>,
    pending_seq: u64,
    // Everything below is derived from the fields above.
    chain: Vec<Link>,
    tip: Option<OpHash>,
    heads: BTreeSet<OpHash>,
    state: Option<State>,
    last_key: Option<Key>,
    rejected: HashMap<OpHash, Reject>,
    void: HashSet<OpHash>,
}

impl Ledger {
    /// An empty ledger that will accept only the genesis with `genesis_hash`.
    pub fn new(community: [u8; 32], genesis_hash: OpHash) -> Self {
        Self {
            community,
            genesis_hash,
            spine: Vec::new(),
            spine_hashes: HashSet::new(),
            base: None,
            ops: BTreeMap::new(),
            clocks: HashMap::new(),
            pending: HashMap::new(),
            pending_seq: 0,
            chain: Vec::new(),
            tip: None,
            heads: BTreeSet::new(),
            state: None,
            last_key: None,
            rejected: HashMap::new(),
            void: HashSet::new(),
        }
    }

    /// Start from a snapshot instead of the genesis. With `verify`, check
    /// what can be checked without the dropped ops: the spine starts at the
    /// pinned genesis, each op on it is signed by whoever owned the
    /// community at that point, and it ends in a checkpoint that signed
    /// exactly this state.
    ///
    /// Use `verify = false` only for a snapshot this device stored itself.
    pub fn from_snapshot(community: [u8; 32], genesis_hash: OpHash, snap: Snapshot, verify: bool) -> Result<Self, LedgerError> {
        use LedgerError::BadSnapshot as Bad;
        let first = snap.spine.first().ok_or(Bad("empty"))?;
        if first.hash() != genesis_hash || !matches!(first.op.kind, OpKind::Genesis { .. }) {
            return Err(LedgerError::BadGenesis);
        }
        let mut owner = first.author_id();
        let mut lamport = first.op.lamport;
        let mut proto = 0u16;
        let mut council: Option<(std::collections::BTreeSet<crate::MemberId>, u8)> = None;
        let mut last = None;
        if verify {
            first.verify().map_err(|_| LedgerError::BadSignature)?;
        }
        for sop in &snap.spine[1..] {
            if sop.op.community != community {
                return Err(LedgerError::WrongCommunity);
            }
            if verify {
                sop.verify().map_err(|_| LedgerError::BadSignature)?;
            }
            let by_council = matches!(sop.op.kind, OpKind::CouncilTransfer { .. });
            if sop.author_id() != owner && !by_council {
                return Err(Bad("not signed by the owner"));
            }
            if sop.op.lamport <= lamport {
                return Err(Bad("out of order"));
            }
            // Nothing could be built on it: the next lamport would overflow.
            if sop.op.lamport == u64::MAX {
                return Err(Bad("clock at its limit"));
            }
            lamport = sop.op.lamport;
            if last.is_some() {
                return Err(Bad("a checkpoint that is not the last op"));
            }
            match &sop.op.kind {
                OpKind::Act(Action::TransferOwnership { to }) => owner = *to,
                OpKind::Upgrade { proto: p } if *p > proto && (PROTO_V4..=PROTO_MAX).contains(p) => proto = *p,
                OpKind::Checkpoint { state_hash, .. } if proto >= PROTO_V4 => last = Some(*state_hash),
                OpKind::SetCouncil { members, k } if proto >= crate::PROTO_V5 => {
                    council = (!members.is_empty()).then(|| (members.iter().copied().collect(), *k));
                }
                OpKind::CouncilTransfer { to, sigs } if proto >= crate::PROTO_V5 => {
                    // The silence rule needs the dropped ops; the signatures do not.
                    let (members, k) = council.as_ref().ok_or(Bad("a council transfer without a council"))?;
                    let payload = crate::council_transfer_payload(&community, &owner, to);
                    let mut votes: std::collections::BTreeSet<crate::MemberId> = std::collections::BTreeSet::new();
                    if members.contains(&sop.author_id()) {
                        votes.insert(sop.author_id());
                    }
                    for c in sigs {
                        if members.contains(&c.by.id()) && c.verify(&payload) {
                            votes.insert(c.by.id());
                        }
                    }
                    if !members.contains(&sop.author_id()) || votes.len() < *k as usize {
                        return Err(Bad("a council transfer without enough of the council"));
                    }
                    owner = *to;
                }
                _ => return Err(Bad("unexpected op on the spine")),
            }
        }
        let prev = snap.spine.last().expect("not empty").hash();
        let st = &snap.state;
        if last != Some(st.digest()) {
            return Err(Bad("state does not match the last checkpoint"));
        }
        if st.id != community || st.owner != owner || !(PROTO_V4..=PROTO_MAX).contains(&st.proto) {
            return Err(Bad("state does not match the spine"));
        }
        let base = snap.spine.last().expect("not empty");
        let mut l = Self::new(community, genesis_hash);
        l.clocks.insert(prev, (base.op.lamport, base.op.ts));
        l.spine_hashes = snap.spine.iter().map(|o| o.hash()).collect();
        l.spine = snap.spine;
        l.state = Some(snap.state.clone());
        l.base = Some((prev, snap.state));
        l.tip = Some(prev);
        l.heads.insert(prev);
        Ok(l)
    }

    /// What a new member, or this device after a restart, needs besides
    /// [`Self::ops`]. `None` while every op since the genesis is still held.
    pub fn snapshot(&self) -> Option<Snapshot> {
        let (_, state) = self.base.as_ref()?;
        Some(Snapshot { spine: self.spine.clone(), state: state.clone() })
    }

    /// Found a new community.
    pub fn found(key: &HybridSigningKey, community: [u8; 32], g: Founding, now_ms: u64) -> (Self, SignedOp) {
        let genesis = Op {
            community,
            parents: vec![],
            lamport: 0,
            ts: now_ms,
            author: key.verifying_key().clone(),
            kind: OpKind::Genesis {
                name: g.name,
                model: g.model,
                founder_name: g.founder_name,
                relays: g.relays,
                is_dm: g.is_dm,
            },
        }
        .sign(key);
        let mut l = Self::new(community, genesis.hash());
        l.insert(genesis.clone()).expect("own genesis is valid");
        (l, genesis)
    }

    pub fn community(&self) -> [u8; 32] {
        self.community
    }
    pub fn genesis_hash(&self) -> OpHash {
        self.genesis_hash
    }
    pub fn state(&self) -> Option<&State> {
        self.state.as_ref()
    }
    /// The ops a new op should build on. After the upgrade these are only
    /// the ones that count.
    pub fn heads(&self) -> impl Iterator<Item = &OpHash> {
        self.heads.iter()
    }
    /// Ops held, not counting the spine below the snapshot.
    pub fn len(&self) -> usize {
        self.ops.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty() && self.base.is_none()
    }
    pub fn contains(&self, h: &OpHash) -> bool {
        self.clocks.contains_key(h) || self.pending.contains_key(h) || self.spine_hashes.contains(h)
    }
    pub fn rejection(&self, h: &OpHash) -> Option<&Reject> {
        self.rejected.get(h)
    }
    /// The latest op on the spine, once the community is upgraded.
    pub fn tip(&self) -> Option<OpHash> {
        self.tip
    }
    /// The checkpoint the held ops build on, if older ones were dropped.
    pub fn base(&self) -> Option<OpHash> {
        self.base.as_ref().map(|b| b.0)
    }
    /// Spine ops from the genesis to the tip.
    pub fn spine_len(&self) -> usize {
        self.spine.len() + self.chain.len()
    }
    /// Ops that count and came after the latest spine op.
    pub fn since_tip(&self) -> usize {
        match self.tip {
            None => self.ops.len(),
            Some(t) => {
                let after = self.clocks.get(&t).map_or(0, |c| c.0);
                self.ops.range((after + 1, [0; 32])..).filter(|(k, _)| !self.void.contains(&k.1)).count()
            }
        }
    }
    /// `(lamport, hash)` of the latest spine op. Lamports only go up along
    /// the spine, so of two ledgers the one with the higher tip is further on.
    pub fn tip_key(&self) -> Option<(u64, OpHash)> {
        let t = self.tip?;
        Some((self.clocks.get(&t)?.0, t))
    }
    /// An op this ledger holds.
    pub fn get(&self, h: &OpHash) -> Option<&SignedOp> {
        self.ops.get(&(self.clocks.get(h)?.0, *h))
    }
    /// Ops that count and came after the latest spine op.
    pub fn interval(&self) -> impl Iterator<Item = &SignedOp> {
        let after = self.tip.and_then(|t| self.clocks.get(&t)).map_or(0, |c| c.0 + 1);
        self.ops.range((after, [0; 32])..).filter(|(k, _)| !self.void.contains(&k.1)).map(|(_, op)| op)
    }
    /// The held ops that someone whose heads are `heads` does not have:
    /// everything except those heads and what they build on.
    pub fn missing_for(&self, heads: &[OpHash]) -> Vec<&SignedOp> {
        let mut has: HashSet<OpHash> = HashSet::new();
        let mut todo: Vec<OpHash> = heads.to_vec();
        while let Some(h) = todo.pop() {
            if let Some(op) = self.get(&h)
                && has.insert(h)
            {
                todo.extend(op.op.parents.iter().copied());
            }
        }
        self.ops.iter().filter(|(k, _)| !has.contains(&k.1)).map(|(_, op)| op).collect()
    }
    /// True if `h` was set aside by a spine op accepted beside it.
    pub fn is_void(&self, h: &OpHash) -> bool {
        self.void.contains(h)
    }

    /// Every op held, in `(lamport, hash)` order (for syncing to others,
    /// together with [`Self::snapshot`]).
    pub fn ops(&self) -> impl Iterator<Item = &SignedOp> {
        self.ops.values()
    }

    /// Author an op only if the current state would accept it. A rejected op
    /// is never inserted, so the local DAG never holds ops that peers won't
    /// see (which would fork our heads from theirs).
    pub fn author_checked(
        &mut self,
        key: &HybridSigningKey,
        kind: OpKind,
        now_ms: u64,
    ) -> Result<(SignedOp, InsertOutcome), Reject> {
        let op = self.build(key, kind, now_ms);
        let state = self.state.as_ref().ok_or(Reject::Genesis)?;
        // The new op builds on every head, so it folds last: applying it to
        // a clone of the current state is exact.
        apply_last(&mut state.clone(), &op, op.hash(), self.tip_at())?;
        let out = self.insert(op.clone()).expect("locally authored op is structurally valid");
        Ok((op, out))
    }

    /// Author a checkpoint of the current state. Owner only, and only in an
    /// upgraded community.
    pub fn checkpoint(&mut self, key: &HybridSigningKey, now_ms: u64) -> Result<(SignedOp, InsertOutcome), Reject> {
        let state = self.state.as_ref().ok_or(Reject::Genesis)?;
        let (prev, prev_ts) = self.tip_at().ok_or(Reject::Invalid("checkpoints need an upgraded community"))?;
        let (_, _, ts) = self.next_clock(now_ms);
        let mut s = state.clone();
        s.seal(prev, prev_ts, ts);
        self.author_checked(key, OpKind::Checkpoint { prev, state_hash: s.digest() }, now_ms)
    }

    /// When the latest spine op was signed.
    pub fn tip_time(&self) -> Option<u64> {
        self.tip_at().map(|t| t.1)
    }

    /// The latest spine op and its time.
    fn tip_at(&self) -> Option<(OpHash, u64)> {
        let t = self.tip?;
        Some((t, self.clocks.get(&t).map_or(0, |c| c.1)))
    }

    /// Where an op authored now would go: (parents, lamport, ts). For a
    /// member without the ledger (see a returning member's leave), to
    /// sign an op someone who has it can insert.
    pub fn clock(&self, now_ms: u64) -> (Vec<OpHash>, u64, u64) {
        self.next_clock(now_ms)
    }

    fn next_clock(&self, now_ms: u64) -> (Vec<OpHash>, u64, u64) {
        let parents: Vec<OpHash> = self.heads.iter().copied().collect();
        let (lamport, ts) = parents
            .iter()
            .filter_map(|p| self.clocks.get(p))
            .fold((0u64, 0u64), |(l, t), (pl, pt)| (l.max(*pl), t.max(*pt)));
        // No held op has lamport u64::MAX (see `add_ready`), so this never saturates.
        (parents, lamport.saturating_add(1), ts.max(now_ms))
    }

    fn build(&self, key: &HybridSigningKey, kind: OpKind, now_ms: u64) -> SignedOp {
        let (parents, lamport, ts) = self.next_clock(now_ms);
        Op { community: self.community, parents, lamport, ts, author: key.verifying_key().clone(), kind }.sign(key)
    }

    /// Create and locally insert a new op authored by `key`, even if the
    /// state machine rejects it (test helper; apps use [`Self::author_checked`]).
    pub fn author(&mut self, key: &HybridSigningKey, kind: OpKind, now_ms: u64) -> (SignedOp, InsertOutcome) {
        let op = self.build(key, kind, now_ms);
        let out = self.insert(op.clone()).expect("locally authored op is structurally valid");
        (op, out)
    }

    pub fn insert(&mut self, sop: SignedOp) -> Result<InsertOutcome, LedgerError> {
        self.insert_from(sop, [0; 32])
    }

    /// Like [`Self::insert`], naming who delivered the op. An op whose
    /// parents are missing waits in memory; each deliverer can only fill
    /// their own share of that space.
    pub fn insert_from(&mut self, sop: SignedOp, from: [u8; 32]) -> Result<InsertOutcome, LedgerError> {
        let mut out = InsertOutcome::default();
        if !self.admit(sop, true, from, &mut out)? {
            return Ok(out);
        }
        self.settle(&mut out);
        Ok(out)
    }

    /// Rebuild a ledger from ops that this device already verified and kept
    /// in its own authenticated store. Signatures are not checked again (that
    /// is most of the cost of a replay); every other rule still applies.
    /// Never use this for ops that came from the network.
    pub fn load_trusted(&mut self, ops: Vec<SignedOp>) {
        let mut keyed: Vec<(Key, SignedOp)> = ops.into_iter().map(|o| ((o.op.lamport, o.hash()), o)).collect();
        keyed.sort_by_key(|(k, _)| *k);
        let mut out = InsertOutcome::default();
        for (_, op) in keyed {
            let _ = self.admit(op, false, [0; 32], &mut out);
        }
        // Whatever still waits for a parent builds on ops this ledger no
        // longer holds.
        self.pending.clear();
        if !out.added.is_empty() {
            self.resolve(&mut out);
            self.rebase(&mut out);
        }
    }

    /// Check an op and add it to the DAG, or park it. Returns whether
    /// anything was added.
    fn admit(&mut self, sop: SignedOp, verify: bool, from: [u8; 32], out: &mut InsertOutcome) -> Result<bool, LedgerError> {
        if sop.op.community != self.community {
            return Err(LedgerError::WrongCommunity);
        }
        let h = sop.hash();
        if self.contains(&h) {
            out.duplicate = true;
            return Ok(false);
        }
        if matches!(sop.op.kind, OpKind::Genesis { .. }) && h != self.genesis_hash {
            return Err(LedgerError::BadGenesis);
        }
        if verify {
            sop.verify().map_err(|_| LedgerError::BadSignature)?;
        }

        if sop.op.parents.iter().any(|p| !self.clocks.contains_key(p)) {
            let mine = self.pending.values().filter(|p| p.1 == from).count();
            if mine >= MAX_PENDING_EACH {
                let oldest = self.pending.iter().filter(|(_, p)| p.1 == from).min_by_key(|(_, p)| p.2).map(|(h, _)| *h);
                self.pending.remove(&oldest.expect("counted"));
            } else if self.pending.len() >= MAX_PENDING {
                return Err(LedgerError::PendingOverflow);
            }
            self.pending_seq += 1;
            self.pending.insert(h, (sop, from, self.pending_seq));
            out.pending = true;
            return Ok(false);
        }
        self.add_ready(h, sop)?;
        out.added.push(h);

        // Unblock pending ops whose parents have now arrived.
        loop {
            let ready: Vec<OpHash> = self
                .pending
                .iter()
                .filter(|(_, p)| p.0.op.parents.iter().all(|p| self.clocks.contains_key(p)))
                .map(|(h, _)| *h)
                .collect();
            if ready.is_empty() {
                break;
            }
            for rh in ready {
                let (op, ..) = self.pending.remove(&rh).expect("present");
                if self.add_ready(rh, op).is_ok() {
                    out.added.push(rh);
                }
            }
        }
        Ok(true)
    }

    fn add_ready(&mut self, h: OpHash, sop: SignedOp) -> Result<(), LedgerError> {
        let is_root = sop.op.parents.is_empty();
        let (max_l, max_t) =
            sop.op.parents.iter().map(|p| self.clocks[p]).fold((0, 0), |(l, t), (pl, pt)| (l.max(pl), t.max(pt)));
        let expected_l = if is_root { Some(0) } else { max_l.checked_add(1) };
        // An op at u64::MAX could never have a child: refuse it, so that
        // authoring on top of what is held never overflows.
        if Some(sop.op.lamport) != expected_l || sop.op.lamport == u64::MAX || sop.op.ts < max_t {
            return Err(LedgerError::BadClock);
        }
        if is_root && (!matches!(sop.op.kind, OpKind::Genesis { .. }) || self.base.is_some()) {
            return Err(LedgerError::BadClock);
        }
        self.clocks.insert(h, (sop.op.lamport, sop.op.ts));
        self.ops.insert((sop.op.lamport, h), sop);
        Ok(())
    }

    /// Bring the derived state up to date with the ops just added.
    fn settle(&mut self, out: &mut InsertOutcome) {
        let fast = match out.added[..] {
            [h] => self.folds_last(h),
            _ => false,
        };
        if fast {
            self.fold_last(out.added[0], out);
        } else {
            self.resolve(out);
        }
        self.rebase(out);
    }

    /// Whether the op just added comes after every other op that counts, in
    /// which case the state before it stands and it alone is applied.
    fn folds_last(&self, h: OpHash) -> bool {
        let Some(state) = &self.state else { return false };
        let key = (self.clocks[&h].0, h);
        let sop = &self.ops[&key];
        let on_all_heads = sop.op.parents.len() == self.heads.len() && sop.op.parents.iter().all(|p| self.heads.contains(p));
        if state.proto >= PROTO_V4 || sop.op.kind.is_spine(false) {
            on_all_heads
        } else {
            on_all_heads || self.last_key.is_some_and(|k| key > k)
        }
    }

    fn fold_last(&mut self, h: OpHash, out: &mut InsertOutcome) {
        let key = (self.clocks[&h].0, h);
        let tip = self.tip_at();
        let sop = &self.ops[&key];
        let state = self.state.as_mut().expect("checked");
        let v4 = state.proto >= PROTO_V4;
        let spine = sop.op.kind.is_spine(v4);
        let mut next = state.clone();
        match apply_last(&mut next, sop, h, tip) {
            Ok(fx) => {
                *state = next;
                out.effects.extend(fx);
                if spine {
                    self.tip = Some(h);
                }
                if spine || matches!(sop.op.kind, OpKind::Act(Action::TransferOwnership { .. })) {
                    let signed = matches!(sop.op.kind, OpKind::Checkpoint { .. }).then(|| state.clone());
                    self.chain.push(Link { hash: h, op: sop.clone(), state: signed });
                }
            }
            Err(e) => {
                self.rejected.insert(h, e.clone());
                out.rejected.push((h, e));
            }
        }
        for p in &sop.op.parents {
            self.heads.remove(p);
        }
        self.heads.insert(h);
        self.last_key = self.last_key.max(Some(key));
    }

    /// Work out the spine, the state and which ops count, from the base and
    /// the ops held. A pure function of those, so every member who holds the
    /// same ops gets the same answer whatever order they arrived in.
    fn resolve(&mut self, out: &mut InsertOutcome) {
        let old_void = std::mem::take(&mut self.void);
        self.rejected.clear();
        self.chain.clear();
        out.replayed = true;
        let ops = &self.ops;
        let mut state = self.base.as_ref().map(|b| b.1.clone());
        let mut tip = self.base.as_ref().map(|b| (b.0, self.clocks.get(&b.0).map_or(0, |c| c.1)));
        // The ops that build on the tip and nothing beside it.
        let mut cur: BTreeSet<Key> = ops.keys().copied().collect();
        let mut effects: Vec<(OpHash, Vec<Effect>)> = Vec::new();
        loop {
            let v4 = state.as_ref().is_some_and(|s| s.proto >= PROTO_V4);
            // Candidates for the next place on the spine, lowest first. Each
            // is judged on the fold of its own ancestors only, so the verdict
            // does not depend on what else has arrived.
            let candidates: Vec<Key> = cur.iter().filter(|k| is_candidate(&ops[k].op.kind, v4)).copied().collect();
            let mut accepted = None;
            for (i, c) in candidates.iter().enumerate() {
                if let Some(a) = try_candidate(ops, &cur, &state, tip, *c) {
                    accepted = Some((i, a));
                    break;
                }
            }
            let Some((i, lowest)) = accepted else { break };
            // The lowest valid candidate takes the place, unless it is not
            // final and a rival beside it is (see `is_final`).
            let mut accepted = lowest;
            let rivals: Vec<Key> = {
                let after = descendants(ops, &cur, accepted.0);
                candidates[i + 1..].iter().filter(|k| !after.contains(k)).copied().collect()
            };
            if !rivals.is_empty() && !is_final(ops, &cur, &accepted) {
                for r in rivals {
                    if let Some(a) = try_candidate(ops, &cur, &state, tip, r)
                        && is_final(ops, &cur, &a)
                    {
                        accepted = a;
                        break;
                    }
                }
            }
            let (c, before, s, fold) = accepted;
            self.rejected.extend(fold.rejected);
            effects.extend(fold.effects);
            self.chain.extend(fold.links);
            let signed = matches!(ops[&c].op.kind, OpKind::Checkpoint { .. }).then(|| s.clone());
            self.chain.push(Link { hash: c.1, op: ops[&c].clone(), state: signed });
            state = Some(s);
            tip = Some((c.1, ops[&c].op.ts));
            let (next, beside) = split_after(ops, &cur, c, &before);
            for h in beside {
                self.void.insert(h);
                self.rejected.insert(h, Reject::Void);
            }
            cur = next;
        }
        let mut fold = Fold::default();
        fold.run(ops, &mut state, &cur);
        self.rejected.extend(fold.rejected);
        effects.extend(fold.effects);
        self.chain.extend(fold.links);

        self.heads = cur.iter().map(|k| k.1).chain(tip.map(|t| t.0)).collect();
        for k in &cur {
            for p in &ops[k].op.parents {
                self.heads.remove(p);
            }
        }
        self.state = state;
        self.tip = tip.map(|t| t.0);
        self.last_key = ops.keys().next_back().copied();
        for (h, fx) in effects {
            if out.added.contains(&h) {
                out.effects.extend(fx);
            }
        }
        for h in &out.added {
            if let Some(e) = self.rejected.get(h) {
                out.rejected.push((*h, e.clone()));
            }
        }
        out.voided.extend(self.void.iter().filter(|h| !old_void.contains(*h)).copied());
        out.voided.sort_unstable();
    }

    /// Once a second checkpoint stands on the spine, start from the one
    /// before it and drop everything older. One whole interval is kept so
    /// that a rival for the latest place on the spine can still be judged.
    /// A rival for the base's place or an earlier one cannot win anywhere:
    /// `resolve` counts those places as settled (see `is_final`).
    fn rebase(&mut self, out: &mut InsertOutcome) {
        let mut signed = self.chain.iter().enumerate().filter(|(_, l)| l.state.is_some()).map(|(i, _)| i).rev();
        let (Some(_), Some(at)) = (signed.next(), signed.next()) else { return };
        for link in self.chain.drain(..=at) {
            self.spine_hashes.insert(link.hash);
            self.spine.push(link.op);
            if let Some(state) = link.state {
                self.base = Some((link.hash, state));
            }
        }
        let base = self.base.as_ref().expect("just set").0;
        // Of the checkpoints only the base is kept: a new member needs the
        // chain of owners and the one checkpoint that signs the state.
        self.spine.retain(|op| !matches!(op.op.kind, OpKind::Checkpoint { .. }) || op.hash() == base);
        self.spine_hashes = self.spine.iter().map(|op| op.hash()).collect();
        let mut keep = HashSet::new();
        self.ops.retain(|k, op| {
            let on_base = !op.op.parents.is_empty() && op.op.parents.iter().all(|p| *p == base || keep.contains(p));
            if on_base {
                keep.insert(k.1);
            } else {
                out.pruned.push(k.1);
            }
            on_base
        });
        for h in &out.pruned {
            if *h != base {
                self.clocks.remove(h);
            }
            self.void.remove(h);
            self.rejected.remove(h);
        }
        out.rebased = true;
    }
}

fn is_candidate(kind: &OpKind, v4: bool) -> bool {
    if v4 { kind.is_spine(true) } else { matches!(kind, OpKind::Upgrade { .. }) }
}

/// A candidate accepted for the next place on the spine: its key, the ops it
/// builds on, the state after it and the fold that got there.
type Tried = (Key, BTreeSet<Key>, State, Fold);

/// Judge candidate `c` for the place after `tip`, on the fold of its own
/// ancestors in `cur` only.
/// The latest spine op and its time.
type Tip = Option<(OpHash, u64)>;

fn try_candidate(ops: &BTreeMap<Key, SignedOp>, cur: &BTreeSet<Key>, state: &Option<State>, tip: Tip, c: Key) -> Option<Tried> {
    let before = ancestors(ops, cur, c);
    let mut s = state.clone();
    let mut fold = Fold::default();
    fold.run(ops, &mut s, &before);
    let mut s = s?;
    let fx = apply_last(&mut s, &ops[&c], c.1, tip).ok()?;
    fold.effects.push((c.1, fx));
    Some((c, before, s, fold))
}

/// Once `c` is on the spine: the ops in `cur` that build on it and carry on,
/// and the ones that stood beside it, which are void (as is anything built on
/// them).
fn split_after(ops: &BTreeMap<Key, SignedOp>, cur: &BTreeSet<Key>, c: Key, before: &BTreeSet<Key>) -> (BTreeSet<Key>, Vec<OpHash>) {
    let mut next = BTreeSet::new();
    let mut beside = Vec::new();
    let mut on_tip = HashSet::new();
    for k in cur.iter().filter(|k| **k != c && !before.contains(k)) {
        if ops[k].op.parents.iter().all(|p| *p == c.1 || on_tip.contains(p)) {
            next.insert(*k);
            on_tip.insert(k.1);
        } else {
            beside.push(k.1);
        }
    }
    (next, beside)
}

/// The ops in `cur` that build on `of`, directly or not.
fn descendants(ops: &BTreeMap<Key, SignedOp>, cur: &BTreeSet<Key>, of: Key) -> BTreeSet<Key> {
    let mut seen = HashSet::from([of.1]);
    let mut out = BTreeSet::new();
    // Parents have lower lamports, so one pass in key order finds them all.
    for k in cur.range((of.0 + 1, [0; 32])..) {
        if ops[k].op.parents.iter().any(|p| seen.contains(p)) {
            seen.insert(k.1);
            out.insert(*k);
        }
    }
    out
}

fn is_checkpoint(ops: &BTreeMap<Key, SignedOp>, k: &Key) -> bool {
    matches!(ops[k].op.kind, OpKind::Checkpoint { .. })
}

/// Whether the spine can run on from the accepted candidate through at least
/// two checkpoints, the candidate itself counting. A ledger whose spine does
/// that drops everything from before the first of those checkpoints (see
/// [`Ledger::rebase`]), so it can never again judge a rival for that place
/// or an earlier one: such a place is settled. A final candidate therefore
/// beats a rival that is not, so that a ledger that has already let go of
/// the rival's history and one that holds everything agree.
fn is_final(ops: &BTreeMap<Key, SignedOp>, cur: &BTreeSet<Key>, t: &Tried) -> bool {
    let (c, before, s, _) = t;
    let (next, _) = split_after(ops, cur, *c, before);
    reaches(ops, &next, s, (c.1, ops[c].op.ts), 2 - usize::from(is_checkpoint(ops, c)))
}

/// Whether some run of valid spine ops in `cur`, starting after `tip`, holds
/// at least `need` checkpoints.
fn reaches(ops: &BTreeMap<Key, SignedOp>, cur: &BTreeSet<Key>, state: &State, tip: (OpHash, u64), need: usize) -> bool {
    if need == 0 {
        return true;
    }
    let v4 = state.proto >= PROTO_V4;
    let st = Some(state.clone());
    cur.iter().filter(|k| is_candidate(&ops[k].op.kind, v4)).any(|k| {
        try_candidate(ops, cur, &st, Some(tip), *k).is_some_and(|(c, before, s, _)| {
            let (next, _) = split_after(ops, cur, c, &before);
            reaches(ops, &next, &s, (c.1, ops[&c].op.ts), need - usize::from(is_checkpoint(ops, &c)))
        })
    })
}

/// Apply an op that folds after everything it builds on: an ordinary op, or
/// one asking for the next place on the spine after `tip`.
fn apply_last(state: &mut State, sop: &SignedOp, h: OpHash, tip: Tip) -> Result<Vec<Effect>, Reject> {
    match &sop.op.kind {
        OpKind::Checkpoint { prev, state_hash } => {
            let Some((t, t_ts)) = tip.filter(|t| t.0 == *prev) else {
                return Err(Reject::Invalid("checkpoint is not next on the spine"));
            };
            state.apply_spine(sop, h)?;
            state.seal(t, t_ts, sop.op.ts);
            if state.digest() != *state_hash {
                return Err(Reject::Invalid("checkpoint does not match the ledger"));
            }
            Ok(vec![])
        }
        OpKind::Upgrade { .. } | OpKind::SetCouncil { .. } | OpKind::CouncilTransfer { .. } => state.apply_spine(sop, h),
        _ => state.apply(sop, h),
    }
}

/// The ops in `set` that `of` builds on, directly or not.
fn ancestors(ops: &BTreeMap<Key, SignedOp>, set: &BTreeSet<Key>, of: Key) -> BTreeSet<Key> {
    let lamports: HashMap<OpHash, u64> = set.range(..of).map(|k| (k.1, k.0)).collect();
    let mut seen = BTreeSet::new();
    let mut todo = vec![of];
    while let Some(k) = todo.pop() {
        for p in &ops[&k].op.parents {
            if let Some(l) = lamports.get(p)
                && seen.insert((*l, *p))
            {
                todo.push((*l, *p));
            }
        }
    }
    seen
}

#[derive(Default)]
struct Fold {
    rejected: HashMap<OpHash, Reject>,
    effects: Vec<(OpHash, Vec<Effect>)>,
    /// The genesis and the handovers of ownership from before the upgrade:
    /// the start of the spine.
    links: Vec<Link>,
}

impl Fold {
    fn run(&mut self, ops: &BTreeMap<Key, SignedOp>, state: &mut Option<State>, set: &BTreeSet<Key>) {
        let v4 = state.as_ref().is_some_and(|s| s.proto >= PROTO_V4);
        let order = if v4 { restriction_first(ops, set) } else { set.iter().copied().collect() };
        for k in order {
            let sop = &ops[&k];
            let Some(st) = state else {
                match State::genesis(sop) {
                    Ok(s) => {
                        *state = Some(s);
                        self.links.push(Link { hash: k.1, op: sop.clone(), state: None });
                    }
                    Err(e) => {
                        self.rejected.insert(k.1, e);
                    }
                }
                continue;
            };
            if v4 && sop.op.kind.is_spine(true) {
                self.rejected.insert(k.1, Reject::Invalid("not accepted onto the spine"));
                continue;
            }
            let applied = match st.apply(sop, k.1) {
                Err(_) if v4 && grandfathered(ops, set, st, sop, k) => match &sop.op.kind {
                    OpKind::Admit { member, display_name, grant } => {
                        st.apply_admit(sop.author_id(), member, display_name, grant, sop.op.ts, true)
                    }
                    _ => unreachable!("checked"),
                },
                r => r,
            };
            match applied {
                Ok(fx) => {
                    self.effects.push((k.1, fx));
                    if !v4 && matches!(sop.op.kind, OpKind::Act(Action::TransferOwnership { .. })) {
                        self.links.push(Link { hash: k.1, op: sop.clone(), state: None });
                    }
                }
                Err(e) => {
                    self.rejected.insert(k.1, e);
                }
            }
        }
    }
}

/// Whether an admission whose grantor is no longer a member may still
/// stand: the removal was written beside it, not before it (the two sides of
/// a split each did their own thing), so the grant was valid where it was
/// used. A removal that was dropped with old history counts as before it.
fn grandfathered(ops: &BTreeMap<Key, SignedOp>, set: &BTreeSet<Key>, st: &State, sop: &SignedOp, k: Key) -> bool {
    if !matches!(sop.op.kind, OpKind::Admit { .. }) || st.members.contains_key(&sop.author_id()) {
        return false;
    }
    let Some(removal) = st.removal_of(&sop.author_id()) else { return false };
    let Some(r) = set.iter().find(|x| x.1 == removal) else { return false };
    !ancestors(ops, set, k).contains(r)
}

/// The v4 fold order of one interval: a topological order of the DAG in
/// which, as well, an op that takes authority away comes before every op it
/// restricts that was not already behind it. Ties go to the lower
/// `(lamport, hash)`.
///
/// The extra edges can form cycles (two people restricting each other at the
/// same moment). Then the edges from sweeping changes (roles, role
/// overwrites) give way first, and only then the ones aimed at one member,
/// so somebody who is being removed cannot use a role edit to get in ahead.
fn restriction_first(ops: &BTreeMap<Key, SignedOp>, set: &BTreeSet<Key>) -> Vec<Key> {
    let keys: Vec<Key> = set.iter().copied().collect();
    if !keys.iter().any(|k| ops[k].op.kind.is_restriction()) {
        return keys;
    }
    let n = keys.len();
    let index: HashMap<OpHash, usize> = keys.iter().enumerate().map(|(i, k)| (k.1, i)).collect();
    let parents: Vec<Vec<usize>> =
        keys.iter().map(|k| ops[k].op.parents.iter().filter_map(|p| index.get(p).copied()).collect()).collect();
    // Unmet edges into each op: [from parents, from aimed restrictions, from sweeping ones].
    let mut waits = vec![[0u32; 3]; n];
    let mut after: Vec<Vec<(usize, usize)>> = vec![Vec::new(); n];
    for (i, ps) in parents.iter().enumerate() {
        for &p in ps {
            after[p].push((i, 0));
            waits[i][0] += 1;
        }
    }
    for b in 0..n {
        let kind = &ops[&keys[b]].op.kind;
        if !kind.is_restriction() {
            continue;
        }
        let mut behind = vec![false; n];
        let mut todo = vec![b];
        while let Some(x) = todo.pop() {
            for &p in &parents[x] {
                if !std::mem::replace(&mut behind[p], true) {
                    todo.push(p);
                }
            }
        }
        for x in (0..n).filter(|x| *x != b && !behind[*x]) {
            if let Some(aimed) = kind.restricts(&ops[&keys[x]]) {
                let class = if aimed { 1 } else { 2 };
                after[b].push((x, class));
                waits[x][class] += 1;
            }
        }
    }
    // `keys` is sorted, so the lowest index is the lowest key.
    let mut ready: BinaryHeap<Reverse<usize>> = (0..n).filter(|i| waits[*i] == [0; 3]).map(Reverse).collect();
    let mut done = vec![false; n];
    let mut order = Vec::with_capacity(n);
    while order.len() < n {
        let i = match ready.pop() {
            Some(Reverse(i)) => i,
            None => {
                let stuck = |pass: fn(&[u32; 3]) -> bool| (0..n).find(|i| !done[*i] && pass(&waits[*i]));
                stuck(|w| w[0] == 0 && w[1] == 0).or_else(|| stuck(|w| w[0] == 0)).expect("the DAG itself has no cycle")
            }
        };
        if std::mem::replace(&mut done[i], true) {
            continue;
        }
        order.push(keys[i]);
        for &(x, class) in &after[i] {
            if done[x] {
                continue;
            }
            waits[x][class] -= 1;
            if waits[x] == [0; 3] {
                ready.push(Reverse(x));
            }
        }
    }
    order
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::*;
    use umbra_crypto::sig::HybridSigningKey;

    const T0: u64 = 1_700_000_000_000;
    const DAY: u64 = 86_400_000;

    struct Setup {
        ledger: Ledger,
        founder: HybridSigningKey,
        others: Vec<HybridSigningKey>,
        all_ops: Vec<SignedOp>,
    }

    fn setup(model: GovModel, n_others: usize) -> Setup {
        let founder = HybridSigningKey::from_seed(&[1; 32]);
        let (mut ledger, g) = Ledger::found(
            &founder,
            [42; 32],
            Founding { name: "Test".into(), model, founder_name: "founder".into(), relays: vec![], is_dm: false },
            T0,
        );
        let mut all_ops = vec![g];
        let (op, _) = ledger.author(
            &founder,
            OpKind::CreateInvite { id: [9; 16], secret: [0; 32], max_uses: 100, expires_ts: T0 + 30 * DAY },
            T0 + 1,
        );
        all_ops.push(op);
        let mut others = vec![];
        for i in 0..n_others {
            let k = HybridSigningKey::from_seed(&[10 + i as u8; 32]);
            let (op, out) = ledger.author(
                &founder,
                OpKind::Join { member: k.verifying_key().clone(), display_name: format!("m{i}"), invite: [9; 16] },
                T0 + 2 + i as u64,
            );
            assert!(out.rejected.is_empty(), "{:?}", out.rejected);
            all_ops.push(op);
            others.push(k);
        }
        Setup { ledger, founder, others, all_ops }
    }

    #[test]
    fn founder_led_direct_ban_and_hierarchy() {
        let mut s = setup(GovModel::FounderLed, 2);
        let m0 = s.others[0].verifying_key().id();
        let m1 = s.others[1].verifying_key().id();
        // regular member can't ban
        let (_, out) = s.ledger.author(&s.others[0], OpKind::Act(Action::Ban { member: m1, reason: "x".into() }), T0 + 100);
        assert!(matches!(out.rejected[0].1, Reject::MissingPerm(_)));
        // founder can
        let (_, out) = s.ledger.author(&s.founder, OpKind::Act(Action::Ban { member: m0, reason: "spam".into() }), T0 + 101);
        assert_eq!(out.effects, vec![Effect::MemberRemoved(m0), Effect::AccessChanged]);
        let st = s.ledger.state().unwrap();
        assert!(st.banned.contains_key(&m0));
        assert!(!st.members.contains_key(&m0));
        // banned member's ops are rejected
        let (_, out) = s.ledger.author(&s.others[0], OpKind::SetProfile { display_name: "evil".into() }, T0 + 102);
        assert_eq!(out.rejected[0].1, Reject::Banned);
    }

    #[test]
    fn voting_ops_are_rejected() {
        let mut s = setup(GovModel::Democracy { quorum_pct: 50, pass_pct: 60 }, 2);
        let target = s.others[1].verifying_key().id();
        // An old democratic genesis now works as owner plus roles.
        let (_, out) = s.ledger.author(&s.founder, OpKind::Act(Action::Ban { member: target, reason: "x".into() }), T0 + 100);
        assert!(out.rejected.is_empty(), "{:?}", out.rejected);
        let (prop, out) = s.ledger.author(
            &s.others[0],
            OpKind::Propose { action: Action::Rename { name: "New".into() }, expires_ts: T0 + DAY, rationale: String::new() },
            T0 + 200,
        );
        assert_eq!(out.rejected[0].1, Reject::VotingRemoved);
        let (_, out) = s.ledger.author(&s.others[0], OpKind::Vote { proposal: prop.hash(), choice: VoteChoice::Yes }, T0 + 201);
        assert_eq!(out.rejected[0].1, Reject::VotingRemoved);
        let (_, out) = s.ledger.author(&s.founder, OpKind::Act(Action::SetGovernance { model: GovModel::FounderLed }), T0 + 202);
        assert_eq!(out.rejected[0].1, Reject::VotingRemoved);
    }

    #[test]
    fn rejects_forgery_and_wrong_genesis() {
        let s = setup(GovModel::FounderLed, 1);
        let mut op = s.all_ops[2].clone();
        op.op.ts += 1;
        let mut l2 = Ledger::new(s.ledger.community(), s.ledger.genesis_hash());
        assert!(matches!(l2.insert(op), Err(LedgerError::BadSignature)));
        // a different genesis for the same community ID is refused
        let evil = HybridSigningKey::from_seed(&[66; 32]);
        let fake = Op {
            community: s.ledger.community(),
            parents: vec![],
            lamport: 0,
            ts: T0,
            author: evil.verifying_key().clone(),
            kind: OpKind::Genesis {
                name: "Evil".into(),
                model: GovModel::FounderLed,
                founder_name: "e".into(),
                relays: vec![],
                is_dm: false,
            },
        }
        .sign(&evil);
        assert!(matches!(l2.insert(fake), Err(LedgerError::BadGenesis)));
    }

    #[test]
    fn trusted_load_matches_verified_replay() {
        let mut s = setup(GovModel::FounderLed, 3);
        let m0 = s.others[0].verifying_key().id();
        let (op, _) = s.ledger.author(&s.founder, OpKind::Act(Action::Ban { member: m0, reason: "x".into() }), T0 + 50);
        s.all_ops.push(op);
        // A rejected op stays rejected when loaded without signature checks.
        let (op, out) = s.ledger.author(&s.others[0], OpKind::SetProfile { display_name: "evil".into() }, T0 + 51);
        assert_eq!(out.rejected.len(), 1);
        s.all_ops.push(op);

        let mut shuffled = s.all_ops.clone();
        shuffled.reverse();
        let mut t = Ledger::new(s.ledger.community(), s.ledger.genesis_hash());
        t.load_trusted(shuffled);
        assert_eq!(t.len(), s.ledger.len());
        assert_eq!(
            postcard::to_stdvec(t.state().unwrap()).unwrap(),
            postcard::to_stdvec(s.ledger.state().unwrap()).unwrap()
        );
        assert_eq!(t.heads().collect::<Vec<_>>(), s.ledger.heads().collect::<Vec<_>>());

        // Ops from another community or with a wrong genesis are still refused.
        let other = HybridSigningKey::from_seed(&[77; 32]);
        let (_, g2) = Ledger::found(
            &other,
            [43; 32],
            Founding { name: "X".into(), model: GovModel::FounderLed, founder_name: "x".into(), relays: vec![], is_dm: false },
            T0,
        );
        let mut u = Ledger::new(s.ledger.community(), s.ledger.genesis_hash());
        u.load_trusted(vec![g2]);
        assert!(u.is_empty());
    }

    #[test]
    fn concurrent_branches_converge() {
        // Two members act concurrently on the same parents; the result must not
        // depend on which branch a replica sees first.
        let s = setup(GovModel::FounderLed, 2);
        let mut a = Ledger::new(s.ledger.community(), s.ledger.genesis_hash());
        let mut b = Ledger::new(s.ledger.community(), s.ledger.genesis_hash());
        for op in &s.all_ops {
            a.insert(op.clone()).unwrap();
            b.insert(op.clone()).unwrap();
        }
        let m1 = s.others[1].verifying_key().id();
        let (x, _) = a.author(&s.founder, OpKind::Act(Action::Ban { member: m1, reason: String::new() }), T0 + 10_000);
        let (y, _) = b.author(&s.others[1], OpKind::SetProfile { display_name: "renamed".into() }, T0 + 10_000);
        a.insert(y).unwrap();
        b.insert(x).unwrap();
        let (sa, sb) = (a.state().unwrap(), b.state().unwrap());
        assert_eq!(postcard::to_stdvec(sa).unwrap(), postcard::to_stdvec(sb).unwrap());
        assert_eq!(a.heads().collect::<Vec<_>>(), b.heads().collect::<Vec<_>>());
    }

    mod prop {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(24))]
            /// Any delivery order of the same op set yields an identical state.
            #[test]
            fn order_independence(seed in any::<u64>()) {
                let s = setup(GovModel::FounderLed, 3);
                let mut l = s.ledger;
                let mut ops = s.all_ops.clone();
                let target = s.others[2].verifying_key().id();
                let mod_role = [7; 16];
                ops.push(l.author(&s.founder, OpKind::Act(Action::CreateRole {
                    id: mod_role, name: "Mod".into(), color: 1, perms: Perms::KICK | Perms::MANAGE_CHANNELS }), T0 + 100).0);
                ops.push(l.author(&s.founder, OpKind::Act(Action::AssignRole {
                    member: s.others[0].verifying_key().id(), role: mod_role }), T0 + 105).0);
                ops.push(l.author(&s.founder, OpKind::Act(Action::CreateChannel {
                    id: [5; 16], name: "memes".into(), kind: ChannelKind::Text, topic: String::new(), category: "Text".into() }), T0 + 111).0);
                ops.push(l.author(&s.others[0], OpKind::Act(Action::SetOverwrite {
                    scope: Scope::Channel([5; 16]), target: Target::Role(EVERYONE_ROLE),
                    allow: Perms::empty(), deny: Perms::VIEW_CHANNEL }), T0 + 112).0);
                ops.push(l.author(&s.others[0], OpKind::Act(Action::MoveChannel {
                    id: [5; 16], category: None, position: 0, sync: false }), T0 + 113).0);
                ops.push(l.author(&s.others[2], OpKind::SetProfile { display_name: "z".into() }, T0 + 114).0);
                ops.push(l.author(&s.founder, OpKind::Act(Action::Ban { member: target, reason: String::new() }), T0 + 120).0);
                ops.push(l.author(&s.others[2], OpKind::SetProfile { display_name: "after-ban".into() }, T0 + 130).0);
                let reference = postcard::to_stdvec(l.state().unwrap()).unwrap();

                // deterministic shuffle from seed
                let mut rng = seed;
                for i in (1..ops.len()).rev() {
                    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
                    ops.swap(i, (rng % (i as u64 + 1)) as usize);
                }
                let mut r = Ledger::new(l.community(), l.genesis_hash());
                for op in ops { r.insert(op).unwrap(); }
                prop_assert_eq!(postcard::to_stdvec(r.state().unwrap()).unwrap(), reference);
                prop_assert!(r.state().unwrap().banned.contains_key(&target));
                prop_assert!(r.state().unwrap().is_private(&[5; 16]));
            }
        }
    }

    // ---- v4: spine, checkpoints, restriction-first order ----

    fn bytes(l: &Ledger) -> Vec<u8> {
        postcard::to_stdvec(l.state().unwrap()).unwrap()
    }

    fn replica(l: &Ledger, ops: &[SignedOp]) -> Ledger {
        let mut r = Ledger::new(l.community(), l.genesis_hash());
        for op in ops {
            r.insert(op.clone()).unwrap();
        }
        r
    }

    fn same(a: &Ledger, b: &Ledger) {
        assert_eq!(bytes(a), bytes(b));
        assert_eq!(a.tip(), b.tip());
        assert_eq!(a.heads().collect::<Vec<_>>(), b.heads().collect::<Vec<_>>());
    }

    const MOD: RoleId = [7; 16];
    const CHAN: ChannelId = [5; 16];

    /// A community with a moderator (`others[0]`) and a channel, upgraded or not.
    fn with_mod(upgrade: bool) -> Setup {
        let mut s = setup(GovModel::FounderLed, 3);
        let m0 = s.others[0].verifying_key().id();
        let mut kinds = vec![
            OpKind::Act(Action::CreateRole { id: MOD, name: "Mod".into(), color: 1, perms: Perms::KICK | Perms::MANAGE_CHANNELS }),
            OpKind::Act(Action::AssignRole { member: m0, role: MOD }),
            OpKind::Act(Action::CreateChannel {
                id: CHAN,
                name: "memes".into(),
                kind: ChannelKind::Text,
                topic: String::new(),
                category: "Text".into(),
            }),
        ];
        if upgrade {
            kinds.push(OpKind::Upgrade { proto: PROTO_V4 });
        }
        for (i, kind) in kinds.into_iter().enumerate() {
            let (op, out) = s.ledger.author_checked(&s.founder, kind, T0 + 50 + i as u64).unwrap();
            assert!(out.rejected.is_empty());
            s.all_ops.push(op);
        }
        s
    }

    /// The moderator is demoted while, on older history, they kick someone
    /// and hide a channel. Returns the owner's ledger after both sides met.
    fn demoted_mod_acts_on_old_history(upgrade: bool) -> (Ledger, [SignedOp; 2], MemberId) {
        let s = with_mod(upgrade);
        let mut owner = s.ledger;
        let mut theirs = replica(&owner, &s.all_ops);
        let (m0, m1) = (s.others[0].verifying_key().id(), s.others[1].verifying_key().id());
        let mut mine = vec![];
        for i in 0..3 {
            mine.push(owner.author(&s.founder, OpKind::Act(Action::SetRules { rules: format!("v{i}") }), T0 + 200 + i).0);
        }
        mine.push(owner.author(&s.founder, OpKind::Act(Action::UnassignRole { member: m0, role: MOD }), T0 + 210).0);
        let kick = theirs.author(&s.others[0], OpKind::Act(Action::Kick { member: m1, reason: String::new() }), T0 + 220).0;
        let hide = theirs
            .author(
                &s.others[0],
                OpKind::Act(Action::SetOverwrite {
                    scope: Scope::Channel(CHAN),
                    target: Target::Role(EVERYONE_ROLE),
                    allow: Perms::empty(),
                    deny: Perms::VIEW_CHANNEL,
                }),
                T0 + 221,
            )
            .0;
        for op in [&kick, &hide] {
            owner.insert(op.clone()).unwrap();
        }
        for op in mine {
            theirs.insert(op).unwrap();
        }
        same(&owner, &theirs);
        (owner, [kick, hide], m1)
    }

    #[test]
    fn backdating_beats_a_demotion_only_before_the_upgrade() {
        // v3 order: the lower lamport goes first, so the old-history ops win.
        let (l, _, victim) = demoted_mod_acts_on_old_history(false);
        assert!(!l.state().unwrap().members.contains_key(&victim));
        assert!(l.state().unwrap().is_private(&CHAN));
        // v4 order: the demotion is judged first, and both ops fail.
        let (l, [kick, hide], victim) = demoted_mod_acts_on_old_history(true);
        assert!(l.state().unwrap().members.contains_key(&victim));
        assert!(!l.state().unwrap().is_private(&CHAN));
        assert!(matches!(l.rejection(&kick.hash()), Some(Reject::MissingPerm(_))));
        assert!(matches!(l.rejection(&hide.hash()), Some(Reject::MissingPerm(_))));
    }

    #[test]
    fn only_the_owner_upgrades_and_checkpoints() {
        let mut s = with_mod(false);
        assert_eq!(s.ledger.author_checked(&s.others[0], OpKind::Upgrade { proto: PROTO_V4 }, T0 + 300).unwrap_err(), Reject::NotOwner);
        assert!(s.ledger.checkpoint(&s.founder, T0 + 300).is_err(), "no checkpoints before the upgrade");
        assert!(s.ledger.author_checked(&s.founder, OpKind::Upgrade { proto: PROTO_MAX + 1 }, T0 + 300).is_err());
        s.ledger.author_checked(&s.founder, OpKind::Upgrade { proto: PROTO_V4 }, T0 + 300).unwrap();
        assert_eq!(s.ledger.state().unwrap().proto, PROTO_V4);
        assert_eq!(s.ledger.author_checked(&s.founder, OpKind::Upgrade { proto: PROTO_V4 }, T0 + 301).unwrap_err(), Reject::Duplicate);
        assert_eq!(s.ledger.checkpoint(&s.others[0], T0 + 302).unwrap_err(), Reject::NotOwner);
        // A checkpoint that signs something other than the state is refused.
        let prev = s.ledger.tip().unwrap();
        let (op, out) = s.ledger.author(&s.founder, OpKind::Checkpoint { prev, state_hash: [1; 32] }, T0 + 303);
        assert!(matches!(out.rejected[0].1, Reject::Invalid(_)));
        assert_eq!(s.ledger.tip(), Some(prev));
        let (cp, _) = s.ledger.checkpoint(&s.founder, T0 + 304).unwrap();
        assert_eq!(s.ledger.tip(), Some(cp.hash()));
        assert!(s.ledger.rejection(&op.hash()).is_some());
    }

    #[test]
    fn the_second_checkpoint_drops_what_came_before_the_first() {
        let mut s = with_mod(true);
        let m2 = s.others[2].verifying_key().id();
        let before = s.ledger.len();
        let (_, out) = s.ledger.checkpoint(&s.founder, T0 + 300).unwrap();
        assert!(!out.rebased && s.ledger.snapshot().is_none());
        s.ledger.author_checked(&s.founder, OpKind::Act(Action::Ban { member: m2, reason: "x".into() }), T0 + 301).unwrap();
        s.ledger.author_checked(&s.others[1], OpKind::SetProfile { display_name: "one".into() }, T0 + 302).unwrap();
        let (_, out) = s.ledger.checkpoint(&s.founder, T0 + 303).unwrap();
        assert!(out.rebased);
        assert_eq!(out.pruned.len(), before + 1, "everything up to and including the first checkpoint");
        assert_eq!(s.ledger.len(), 3);
        s.ledger.author_checked(&s.others[1], OpKind::SetProfile { display_name: "two".into() }, T0 + 304).unwrap();

        // A new member starts from the snapshot and checks it.
        let snap = s.ledger.snapshot().unwrap();
        let ops: Vec<SignedOp> = s.ledger.ops().cloned().collect();
        let (c, g) = (s.ledger.community(), s.ledger.genesis_hash());
        let mut joiner = Ledger::from_snapshot(c, g, snap.clone(), true).unwrap();
        for op in ops.iter().rev() {
            joiner.insert(op.clone()).unwrap();
        }
        same(&joiner, &s.ledger);
        assert!(joiner.state().unwrap().banned.contains_key(&m2));
        // This device after a restart does not check signatures again.
        let mut again = Ledger::from_snapshot(c, g, snap.clone(), false).unwrap();
        again.load_trusted(ops);
        same(&again, &s.ledger);
        assert_eq!(again.len(), s.ledger.len());
        // An old op that was dropped does not come back.
        let out = again.insert(s.all_ops[3].clone()).unwrap();
        assert!(out.pending && out.added.is_empty());

        // A snapshot whose state was touched, or whose spine someone else signed, is refused.
        let mut bad = snap.clone();
        bad.state.owner = m2;
        assert!(Ledger::from_snapshot(c, g, bad, true).is_err());
        let mut bad = snap.clone();
        bad.state.name = "Other".into();
        assert!(Ledger::from_snapshot(c, g, bad, true).is_err());
        let mut bad = snap.clone();
        bad.spine.pop();
        assert!(Ledger::from_snapshot(c, g, bad, true).is_err());
        let mut bad = snap;
        bad.spine.remove(1);
        assert!(Ledger::from_snapshot(c, g, bad, true).is_err());
    }

    #[test]
    fn an_op_beside_a_checkpoint_is_void_and_can_be_written_again() {
        let s = with_mod(true);
        let mut owner = s.ledger;
        let mut theirs = replica(&owner, &s.all_ops);
        let (cp, _) = owner.checkpoint(&s.founder, T0 + 300).unwrap();
        let (x, _) = theirs.author_checked(&s.others[1], OpKind::SetProfile { display_name: "late".into() }, T0 + 301).unwrap();
        let (y, _) = theirs.author_checked(&s.others[1], OpKind::SetProfile { display_name: "later".into() }, T0 + 302).unwrap();
        let out = theirs.insert(cp.clone()).unwrap();
        assert_eq!(out.voided.len(), 2);
        assert!(theirs.is_void(&x.hash()) && theirs.is_void(&y.hash()));
        owner.insert(y.clone()).unwrap();
        let out = owner.insert(x.clone()).unwrap();
        assert_eq!(out.rejected.iter().filter(|r| r.1 == Reject::Void).count(), 2);
        same(&owner, &theirs);
        assert_eq!(owner.state().unwrap().members[&s.others[1].verifying_key().id()].display_name, "m1");
        assert_eq!(theirs.heads().collect::<Vec<_>>(), vec![&cp.hash()]);
        let (z, _) = theirs.author_checked(&s.others[1], OpKind::SetProfile { display_name: "late".into() }, T0 + 303).unwrap();
        owner.insert(z).unwrap();
        same(&owner, &theirs);
        assert_eq!(owner.state().unwrap().members[&s.others[1].verifying_key().id()].display_name, "late");
    }

    #[test]
    fn two_checkpoints_for_one_place_settle_on_the_same_one() {
        let s = with_mod(true);
        let mut a = s.ledger;
        let mut b = replica(&a, &s.all_ops);
        let (ca, _) = a.checkpoint(&s.founder, T0 + 300).unwrap();
        let (cb, _) = b.checkpoint(&s.founder, T0 + 301).unwrap();
        a.insert(cb.clone()).unwrap();
        b.insert(ca.clone()).unwrap();
        same(&a, &b);
        assert_eq!(a.tip(), Some(ca.hash().min(cb.hash())));
        assert!(a.is_void(&ca.hash().max(cb.hash())));
        // The next checkpoint makes that final and drops the loser.
        let (next, out) = a.checkpoint(&s.founder, T0 + 302).unwrap();
        assert!(out.rebased && out.pruned.contains(&ca.hash().max(cb.hash())));
        b.insert(next).unwrap();
        same(&a, &b);
        assert_eq!(a.len(), 1);
    }

    #[test]
    fn handing_over_ownership_sits_on_the_spine() {
        let s = with_mod(true);
        let mut a = s.ledger;
        let mut b = replica(&a, &s.all_ops);
        let m1 = s.others[1].verifying_key().id();
        let (t, _) = a.author_checked(&s.founder, OpKind::Act(Action::TransferOwnership { to: m1 }), T0 + 300).unwrap();
        // The old owner's other device, not having seen it, checkpoints.
        let (cp, _) = b.checkpoint(&s.founder, T0 + 301).unwrap();
        a.insert(cp).unwrap();
        b.insert(t.clone()).unwrap();
        same(&a, &b);
        assert_eq!(a.tip(), Some(t.hash()));
        assert!(a.state().unwrap().is_owner(&m1));
        assert_eq!(a.checkpoint(&s.founder, T0 + 302).unwrap_err(), Reject::NotOwner);
        a.checkpoint(&s.others[1], T0 + 303).unwrap();
        let (_, out) = a.checkpoint(&s.others[1], T0 + 304).unwrap();
        assert!(out.rebased);
        let snap = a.snapshot().unwrap();
        assert_eq!(snap.spine.len(), 4, "genesis, upgrade, handover, checkpoint");
        Ledger::from_snapshot(a.community(), a.genesis_hash(), snap, true).unwrap();
    }

    #[test]
    fn the_state_a_checkpoint_signs_has_a_fixed_encoding() {
        // If this fails, the encoding of `State` changed. Members on the old
        // and new code would then disagree about every checkpoint: give the
        // change a new protocol version instead of updating the constant.
        let s = with_mod(true);
        let hex: String = s.ledger.state().unwrap().digest().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "a666e119900ffec01052101fc7925610f3c280e46c307df27750ed1eb67ad001");
    }

    mod prop_v4 {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(24))]
            /// Any delivery order of an upgraded history, with concurrent
            /// branches, rival checkpoints and pruning, ends in one state.
            #[test]
            fn order_independence(seed in any::<u64>()) {
                let s = with_mod(true);
                let mut owner = s.ledger;
                let mut ops = s.all_ops.clone();
                let mut other = replica(&owner, &ops);
                let (m0, m2) = (s.others[0].verifying_key().id(), s.others[2].verifying_key().id());
                let mut mine = vec![];
                let mut theirs = vec![];
                // Two sides that do not hear each other for a while.
                mine.push(owner.author(&s.founder, OpKind::Act(Action::UnassignRole { member: m0, role: MOD }), T0 + 300).0);
                mine.push(owner.author(&s.founder, OpKind::Act(Action::Ban { member: m2, reason: String::new() }), T0 + 301).0);
                theirs.push(other.author(&s.others[0], OpKind::Act(Action::Kick { member: m2, reason: String::new() }), T0 + 300).0);
                theirs.push(other.author(&s.others[2], OpKind::SetProfile { display_name: "z".into() }, T0 + 301).0);
                theirs.push(other.author(&s.others[0], OpKind::Act(Action::MoveChannel {
                    id: CHAN, category: None, position: 0, sync: false }), T0 + 302).0);
                for op in &theirs { owner.insert(op.clone()).unwrap(); }
                for op in &mine { other.insert(op.clone()).unwrap(); }
                // Both of the owner's devices checkpoint, then one side carries on.
                mine.push(owner.checkpoint(&s.founder, T0 + 310).unwrap().0);
                theirs.push(other.checkpoint(&s.founder, T0 + 311).unwrap().0);
                theirs.push(other.author(&s.others[1], OpKind::SetProfile { display_name: "beside".into() }, T0 + 312).0);
                for op in &theirs[3..] { owner.insert(op.clone()).unwrap(); }
                other.insert(mine[2].clone()).unwrap();
                mine.push(owner.author(&s.others[1], OpKind::SetProfile { display_name: "after".into() }, T0 + 320).0);
                mine.push(owner.checkpoint(&s.founder, T0 + 321).unwrap().0);
                mine.push(owner.author(&s.founder, OpKind::Act(Action::Rename { name: "Later".into() }), T0 + 322).0);
                for op in &mine[3..] { other.insert(op.clone()).unwrap(); }
                prop_assert_eq!(bytes(&owner), bytes(&other));
                prop_assert_eq!(owner.tip(), other.tip());
                prop_assert!(owner.snapshot().is_some());
                ops.extend(mine);
                ops.extend(theirs);

                let mut rng = seed | 1;
                for i in (1..ops.len()).rev() {
                    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
                    ops.swap(i, (rng % (i as u64 + 1)) as usize);
                }
                let mut r = Ledger::new(owner.community(), owner.genesis_hash());
                for op in ops { r.insert(op).unwrap(); }
                prop_assert_eq!(bytes(&r), bytes(&owner));
                prop_assert_eq!(r.tip(), owner.tip());
                prop_assert_eq!(r.heads().collect::<Vec<_>>(), owner.heads().collect::<Vec<_>>());
                prop_assert_eq!(r.len(), owner.len());
                let st = r.state().unwrap();
                prop_assert!(st.banned.contains_key(&m2));
                prop_assert_eq!(&st.name, "Later");
            }
        }
    }
}
