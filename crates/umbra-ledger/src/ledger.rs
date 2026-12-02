use std::collections::{BTreeMap, BTreeSet, HashMap};

use thiserror::Error;
use umbra_crypto::sig::HybridSigningKey;

use crate::{Effect, GovModel, Op, OpHash, OpKind, SignedOp, State, state::Reject};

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
}

#[derive(Debug, Default)]
pub struct InsertOutcome {
    /// Ops newly added to the DAG (including any unblocked pending ops).
    pub added: Vec<OpHash>,
    /// Ops that were applied but rejected by the state machine.
    pub rejected: Vec<(OpHash, Reject)>,
    pub effects: Vec<Effect>,
    /// True if a late op forced a full replay. Callers should then re-sync
    /// derived state (such as MLS membership) from scratch.
    pub replayed: bool,
    pub duplicate: bool,
    pub pending: bool,
}

const MAX_PENDING: usize = 10_000;

/// Parameters for [`Ledger::found`].
pub struct Founding {
    pub name: String,
    pub model: GovModel,
    pub founder_name: String,
    pub relays: Vec<String>,
    pub is_dm: bool,
}

/// The replicated governance log of a single community.
pub struct Ledger {
    community: [u8; 32],
    genesis_hash: OpHash,
    ops: BTreeMap<(u64, OpHash), SignedOp>,
    clocks: HashMap<OpHash, (u64, u64)>,
    pending: HashMap<OpHash, SignedOp>,
    heads: BTreeSet<OpHash>,
    state: Option<State>,
    applied_upto: Option<(u64, OpHash)>,
    rejected: HashMap<OpHash, Reject>,
}

impl Ledger {
    /// An empty ledger that will accept only the genesis with `genesis_hash`.
    pub fn new(community: [u8; 32], genesis_hash: OpHash) -> Self {
        Self {
            community,
            genesis_hash,
            ops: BTreeMap::new(),
            clocks: HashMap::new(),
            pending: HashMap::new(),
            heads: BTreeSet::new(),
            state: None,
            applied_upto: None,
            rejected: HashMap::new(),
        }
    }

    /// Found a new community.
    pub fn found(
        key: &HybridSigningKey,
        community: [u8; 32],
        g: Founding,
        now_ms: u64,
    ) -> (Self, SignedOp) {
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
    pub fn heads(&self) -> impl Iterator<Item = &OpHash> {
        self.heads.iter()
    }
    pub fn len(&self) -> usize {
        self.ops.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
    pub fn contains(&self, h: &OpHash) -> bool {
        self.clocks.contains_key(h) || self.pending.contains_key(h)
    }
    pub fn rejection(&self, h: &OpHash) -> Option<&Reject> {
        self.rejected.get(h)
    }

    /// All ops in canonical order (for syncing to new members).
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
        // The new op's lamport exceeds every existing op's, so it sorts last:
        // applying it to a clone of the current state is exact.
        state.clone().apply(&op, op.hash())?;
        let out = self.insert(op.clone()).expect("locally authored op is structurally valid");
        Ok((op, out))
    }

    fn build(&self, key: &HybridSigningKey, kind: OpKind, now_ms: u64) -> SignedOp {
        let parents: Vec<OpHash> = self.heads.iter().copied().collect();
        let (lamport, ts) = parents
            .iter()
            .filter_map(|p| self.clocks.get(p))
            .fold((0u64, 0u64), |(l, t), (pl, pt)| (l.max(*pl), t.max(*pt)));
        Op {
            community: self.community,
            parents,
            lamport: lamport + 1,
            ts: ts.max(now_ms),
            author: key.verifying_key().clone(),
            kind,
        }
        .sign(key)
    }

    /// Create and locally insert a new op authored by `key`, even if the
    /// state machine rejects it (test helper; apps use [`Self::author_checked`]).
    pub fn author(&mut self, key: &HybridSigningKey, kind: OpKind, now_ms: u64) -> (SignedOp, InsertOutcome) {
        let parents: Vec<OpHash> = self.heads.iter().copied().collect();
        let (lamport, ts) = parents
            .iter()
            .filter_map(|p| self.clocks.get(p))
            .fold((0u64, 0u64), |(l, t), (pl, pt)| (l.max(*pl), t.max(*pt)));
        let op = Op {
            community: self.community,
            parents,
            lamport: lamport + 1,
            ts: ts.max(now_ms),
            author: key.verifying_key().clone(),
            kind,
        }
        .sign(key);
        let out = self.insert(op.clone()).expect("locally authored op is structurally valid");
        (op, out)
    }

    pub fn insert(&mut self, sop: SignedOp) -> Result<InsertOutcome, LedgerError> {
        self.insert_inner(sop, true)
    }

    /// Rebuild a ledger from ops that this device already verified and kept
    /// in its own authenticated store. Signatures are not checked again (that
    /// is most of the cost of a replay); every other rule still applies.
    /// Never use this for ops that came from the network.
    pub fn load_trusted(&mut self, ops: Vec<SignedOp>) {
        let mut keyed: Vec<((u64, OpHash), SignedOp)> = ops.into_iter().map(|o| ((o.op.lamport, o.hash()), o)).collect();
        // Canonical order, so the state is folded once with no replays.
        keyed.sort_by_key(|(k, _)| *k);
        for (_, op) in keyed {
            let _ = self.insert_inner(op, false);
        }
    }

    fn insert_inner(&mut self, sop: SignedOp, verify: bool) -> Result<InsertOutcome, LedgerError> {
        let mut out = InsertOutcome::default();
        if sop.op.community != self.community {
            return Err(LedgerError::WrongCommunity);
        }
        let h = sop.hash();
        if self.contains(&h) {
            out.duplicate = true;
            return Ok(out);
        }
        if matches!(sop.op.kind, OpKind::Genesis { .. }) && h != self.genesis_hash {
            return Err(LedgerError::BadGenesis);
        }
        if verify {
            sop.verify().map_err(|_| LedgerError::BadSignature)?;
        }

        if sop.op.parents.iter().any(|p| !self.clocks.contains_key(p)) {
            if self.pending.len() >= MAX_PENDING {
                return Err(LedgerError::PendingOverflow);
            }
            self.pending.insert(h, sop);
            out.pending = true;
            return Ok(out);
        }
        self.add_ready(h, sop)?;
        out.added.push(h);

        // Unblock pending ops whose parents have now arrived.
        loop {
            let ready: Vec<OpHash> = self
                .pending
                .iter()
                .filter(|(_, op)| op.op.parents.iter().all(|p| self.clocks.contains_key(p)))
                .map(|(h, _)| *h)
                .collect();
            if ready.is_empty() {
                break;
            }
            for rh in ready {
                let op = self.pending.remove(&rh).expect("present");
                if self.add_ready(rh, op).is_ok() {
                    out.added.push(rh);
                }
            }
        }
        self.recompute(&mut out);
        Ok(out)
    }

    fn add_ready(&mut self, h: OpHash, sop: SignedOp) -> Result<(), LedgerError> {
        let (max_l, max_t, is_root) = if sop.op.parents.is_empty() {
            (0, 0, true)
        } else {
            let (l, t) = sop
                .op
                .parents
                .iter()
                .map(|p| self.clocks[p])
                .fold((0, 0), |(l, t), (pl, pt)| (l.max(pl), t.max(pt)));
            (l, t, false)
        };
        let expected_l = if is_root { 0 } else { max_l + 1 };
        if sop.op.lamport != expected_l || sop.op.ts < max_t {
            return Err(LedgerError::BadClock);
        }
        if is_root && !matches!(sop.op.kind, OpKind::Genesis { .. }) {
            return Err(LedgerError::BadClock);
        }
        for p in &sop.op.parents {
            self.heads.remove(p);
        }
        self.heads.insert(h);
        self.clocks.insert(h, (sop.op.lamport, sop.op.ts));
        self.ops.insert((sop.op.lamport, h), sop);
        Ok(())
    }

    fn recompute(&mut self, out: &mut InsertOutcome) {
        let min_new = out.added.iter().map(|h| (self.clocks[h].0, *h)).min();
        let Some(min_new) = min_new else { return };
        let incremental = self.applied_upto.is_some_and(|a| min_new > a) && self.state.is_some();
        if !incremental {
            self.state = None;
            self.applied_upto = None;
            self.rejected.clear();
            out.replayed = true;
        }
        let start = self.applied_upto;
        let keys: Vec<(u64, OpHash)> = match start {
            Some(s) => self.ops.range((std::ops::Bound::Excluded(s), std::ops::Bound::Unbounded)).map(|(k, _)| *k).collect(),
            None => self.ops.keys().copied().collect(),
        };
        for k in keys {
            let sop = &self.ops[&k];
            match &mut self.state {
                None => match State::genesis(sop) {
                    Ok(s) => self.state = Some(s),
                    Err(e) => {
                        self.rejected.insert(k.1, e.clone());
                        out.rejected.push((k.1, e));
                    }
                },
                Some(state) => match state.apply(sop, k.1) {
                    Ok(fx) => {
                        if !out.replayed || out.added.contains(&k.1) {
                            out.effects.extend(fx);
                        }
                    }
                    Err(e) => {
                        self.rejected.insert(k.1, e.clone());
                        if out.added.contains(&k.1) {
                            out.rejected.push((k.1, e));
                        }
                    }
                },
            }
            self.applied_upto = Some(k);
        }
    }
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
}
