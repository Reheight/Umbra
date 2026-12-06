//! Ledger poisoning, splits and rival spines (docs/PLAN_LEDGER_HARDENING.md,
//! tests L1 to L9 and P1). DAGs are built directly, with no network: each
//! side of a split is its own [`Ledger`], and ops can be signed on any
//! parents with any time, the way a modified client could.
//!
//! A test that shows one of the plan's findings says so with a
//! `// FINDING Fx` comment next to the assertion that pins it.

use std::sync::OnceLock;

use proptest::prelude::*;
use umbra_crypto::sig::HybridSigningKey;
use umbra_ledger::*;

const T0: u64 = 1_700_000_000_000;
const DAY: u64 = 86_400_000;
const COMM: [u8; 32] = [42; 32];
const INV: [u8; 16] = [9; 16];
const ADMIN_ROLE: RoleId = [1; 16];
const MOD_ROLE: RoleId = [2; 16];

/// Who is who: the owner, two moderators, the rogue admin Mallory and
/// four ordinary members, then spare keys for newcomers.
const OWNER: usize = 0;
const MOD1: usize = 1;
const MOD2: usize = 2;
const MALLORY: usize = 3;
const MEMBERS: std::ops::Range<usize> = 4..8;
const NEWCOMERS: usize = 8;

fn keys() -> &'static Vec<HybridSigningKey> {
    static K: OnceLock<Vec<HybridSigningKey>> = OnceLock::new();
    K.get_or_init(|| (0..40u8).map(|i| HybridSigningKey::from_seed(&[i + 1; 32])).collect())
}

fn key(i: usize) -> &'static HybridSigningKey {
    &keys()[i]
}

fn id(i: usize) -> MemberId {
    key(i).verifying_key().id()
}

/// A community and the ops it was built from. Every side of a split is a
/// [`Net::replica`] that then goes its own way.
struct Net {
    ops: Vec<SignedOp>,
    genesis: OpHash,
    t: u64,
}

impl Net {
    /// The owner, Mallory with an admin role at the bottom of the staff,
    /// two moderators above her who can ban, and four members. With
    /// `upgrade`, the community is on protocol 4.
    fn new(upgrade: bool) -> Self {
        let (mut l, g) = Ledger::found(
            key(OWNER),
            COMM,
            Founding { name: "Net".into(), model: GovModel::FounderLed, founder_name: "owner".into(), relays: vec![], is_dm: false },
            T0,
        );
        let genesis = g.hash();
        let mut ops = vec![g];
        let mut t = T0;
        let mut add = |l: &mut Ledger, who: usize, kind: OpKind| {
            t += 1;
            let (op, out) = l.author(key(who), kind, t);
            assert!(out.rejected.is_empty(), "setup op rejected: {:?}", out.rejected);
            ops.push(op);
        };
        add(&mut l, OWNER, OpKind::CreateInvite { id: INV, secret: [0; 32], max_uses: 1000, expires_ts: T0 + 30 * DAY });
        for i in MOD1..MEMBERS.end {
            add(&mut l, OWNER, OpKind::Join { member: key(i).verifying_key().clone(), display_name: format!("m{i}"), invite: INV });
        }
        add(&mut l, OWNER, OpKind::Act(Action::CreateRole { id: ADMIN_ROLE, name: "Admin".into(), color: 0, perms: Perms::ADMIN }));
        add(&mut l, OWNER, OpKind::Act(Action::CreateRole { id: MOD_ROLE, name: "Mod".into(), color: 0, perms: Perms::BAN | Perms::KICK }));
        add(&mut l, OWNER, OpKind::Act(Action::AssignRole { member: id(MALLORY), role: ADMIN_ROLE }));
        add(&mut l, OWNER, OpKind::Act(Action::AssignRole { member: id(MOD1), role: MOD_ROLE }));
        add(&mut l, OWNER, OpKind::Act(Action::AssignRole { member: id(MOD2), role: MOD_ROLE }));
        if upgrade {
            add(&mut l, OWNER, OpKind::Upgrade { proto: PROTO_V4 });
        }
        Self { ops, genesis, t: t + 1000 }
    }

    fn replica(&self) -> Ledger {
        let mut l = Ledger::new(COMM, self.genesis);
        for op in &self.ops {
            l.insert(op.clone()).unwrap();
        }
        l
    }

    fn tick(&mut self) -> u64 {
        self.t += 1;
        self.t
    }
}

/// Author `kind` on `l`'s heads and return it with its rejection, if any.
fn act(l: &mut Ledger, who: usize, kind: OpKind, ts: u64) -> (SignedOp, Option<Reject>) {
    let (op, _) = l.author(key(who), kind, ts);
    let r = verdict(l, &op);
    (op, r)
}

/// What `l` made of an op it holds: `None` if it counts.
fn verdict(l: &Ledger, op: &SignedOp) -> Option<Reject> {
    let h = op.hash();
    if l.is_void(&h) { Some(Reject::Void) } else { l.rejection(&h).cloned() }
}

/// Sign an op on chosen parents at a chosen time, as a modified client can
/// (`debug_author_on` in the engine). The lamport is the one `l` expects.
fn on(l: &Ledger, parents: &[OpHash], ts: u64, who: usize, kind: OpKind) -> SignedOp {
    let lamport = parents.iter().map(|p| l.get(p).map_or(0, |o| o.op.lamport)).max().unwrap_or(0) + 1;
    Op { community: COMM, parents: parents.to_vec(), lamport, ts, author: key(who).verifying_key().clone(), kind }.sign(key(who))
}

fn give(l: &mut Ledger, ops: Vec<SignedOp>) {
    for op in ops {
        l.insert(op).unwrap();
    }
}

fn bytes(l: &Ledger) -> Vec<u8> {
    postcard::to_stdvec(l.state().unwrap()).unwrap()
}

/// Both replicas hold the same ops and reached the same state.
fn converged(a: &Ledger, b: &Ledger) {
    assert_eq!(bytes(a), bytes(b), "states differ");
    assert_eq!(a.tip(), b.tip(), "spines differ");
    assert_eq!(a.heads().collect::<Vec<_>>(), b.heads().collect::<Vec<_>>(), "heads differ");
}

fn ban(who: usize) -> OpKind {
    OpKind::Act(Action::Ban { member: id(who), reason: "rogue".into() })
}

fn rules(n: usize) -> OpKind {
    OpKind::Act(Action::SetRules { rules: format!("rule {n}") })
}

// ---------------------------------------------------------------- L1

#[test]
fn l1_forged_and_malformed_ops_are_refused_and_change_nothing() {
    let net = Net::new(true);
    let base = net.replica();
    let before = base.state().unwrap().digest();
    let heads: Vec<OpHash> = base.heads().copied().collect();
    let t = net.t;
    let good = on(&base, &heads, t, MEMBERS.start, OpKind::SetProfile { display_name: "x".into() });

    let mut bad_sig = good.clone();
    bad_sig.op.ts += 1;
    let mut wrong_community = on(&base, &heads, t, MEMBERS.start, OpKind::SetProfile { display_name: "x".into() });
    wrong_community.op.community = [7; 32];
    let wrong_community = wrong_community.op.sign(key(MEMBERS.start));
    let wrong_genesis = Op {
        community: COMM,
        parents: vec![],
        lamport: 0,
        ts: T0,
        author: key(MALLORY).verifying_key().clone(),
        kind: OpKind::Genesis { name: "Fake".into(), model: GovModel::FounderLed, founder_name: "m".into(), relays: vec![], is_dm: false },
    }
    .sign(key(MALLORY));
    let mut wrong_lamport = good.op.clone();
    wrong_lamport.lamport += 3;
    let wrong_lamport = wrong_lamport.sign(key(MEMBERS.start));
    let parent_ts = heads.iter().map(|h| base.get(h).unwrap().op.ts).max().unwrap();
    let mut early = good.op.clone();
    early.ts = parent_ts - 1;
    let early = early.sign(key(MEMBERS.start));
    let mut at_limit = good.op.clone();
    at_limit.lamport = u64::MAX;
    let at_limit = at_limit.sign(key(MEMBERS.start));
    let second_root =
        Op { community: COMM, parents: vec![], lamport: 0, ts: t, author: key(MALLORY).verifying_key().clone(), kind: rules(0) }.sign(key(MALLORY));

    type Case<'a> = (&'a str, SignedOp, fn(&LedgerError) -> bool);
    let cases: Vec<Case> = vec![
        ("bad signature", bad_sig, |e| matches!(e, LedgerError::BadSignature)),
        ("wrong community", wrong_community, |e| matches!(e, LedgerError::WrongCommunity)),
        ("wrong genesis", wrong_genesis, |e| matches!(e, LedgerError::BadGenesis)),
        ("wrong lamport", wrong_lamport, |e| matches!(e, LedgerError::BadClock)),
        ("timestamp below a parent's", early, |e| matches!(e, LedgerError::BadClock)),
        ("lamport u64::MAX", at_limit, |e| matches!(e, LedgerError::BadClock)),
        ("a second root", second_root, |e| matches!(e, LedgerError::BadClock)),
    ];
    for (name, op, expected) in cases {
        let mut l = net.replica();
        let h = op.hash();
        match l.insert(op) {
            Err(e) => assert!(expected(&e), "{name}: refused with the wrong error: {e}"),
            Ok(_) => panic!("{name}: accepted"),
        }
        assert!(!l.contains(&h), "{name}: held");
        assert_eq!(l.state().unwrap().digest(), before, "{name}: the state changed");
    }
}

// ---------------------------------------------------------------- L2

#[test]
fn l2_one_deliverer_cannot_crowd_out_another() {
    let net = Net::new(true);
    let mut l = net.replica();
    let heads: Vec<OpHash> = l.heads().copied().collect();
    let flooder = [1; 32];
    let honest = [2; 32];
    // Mallory delivers far more orphans than one deliverer may park.
    for i in 0..700u64 {
        let orphan = on(&l, &[[0xee; 32]], net.t + i, MALLORY, rules(i as usize));
        let out = l.insert_from(orphan, flooder).unwrap();
        assert!(out.pending, "an orphan waits");
    }
    // An honest member's op arrives before its parent, then the parent.
    let parent = on(&l, &heads, net.t + 1000, MEMBERS.start, OpKind::SetProfile { display_name: "p".into() });
    let child = {
        let mut probe = net.replica();
        probe.insert(parent.clone()).unwrap();
        on(&probe, &[parent.hash()], net.t + 1001, MEMBERS.start, OpKind::SetProfile { display_name: "c".into() })
    };
    assert!(l.insert_from(child.clone(), honest).unwrap().pending);
    let out = l.insert_from(parent.clone(), honest).unwrap();
    assert!(out.added.contains(&parent.hash()) && out.added.contains(&child.hash()), "the honest pair got through");
    assert_eq!(l.state().unwrap().members[&id(MEMBERS.start)].display_name, "c");
}

// ---------------------------------------------------------------- L3, L4

/// Mallory makes `n` ops on her side of a split while a moderator, on the
/// other side, bans her. Returns both sides, merged, and Mallory's ops.
fn split_with_ban(n: usize, ban_first: bool) -> (Ledger, Ledger, Vec<SignedOp>, SignedOp) {
    let mut net = Net::new(true);
    let mut hers = net.replica();
    let mut mods = net.replica();
    let mut rogue = Vec::with_capacity(n);
    for i in 0..n {
        let t = net.tick();
        rogue.push(act(&mut hers, MALLORY, rules(i), t).0);
    }
    let t = net.tick();
    let (b, r) = act(&mut mods, MOD1, ban(MALLORY), t);
    assert_eq!(r, None, "the moderator may ban Mallory");
    if ban_first {
        give(&mut hers, vec![b.clone()]);
        give(&mut mods, rogue.clone());
    } else {
        give(&mut mods, rogue.clone());
        give(&mut hers, vec![b.clone()]);
    }
    (hers, mods, rogue, b)
}

fn l3(n: usize) {
    let (a, b, rogue, _) = split_with_ban(n, false);
    let (c, d, _, _) = split_with_ban(n, true);
    converged(&a, &b);
    converged(&a, &c);
    converged(&c, &d);
    let st = a.state().unwrap();
    assert!(st.banned.contains_key(&id(MALLORY)));
    // The ban is judged before everything she did beside it, whatever N is.
    for op in &rogue {
        assert!(matches!(verdict(&a, op), Some(Reject::Banned | Reject::NotMember)), "a rogue op counted");
    }
    assert_eq!(st.rules, "", "none of her rule changes stand");
}

#[test]
fn l3_split_without_the_owner_merges_the_same_whatever_n() {
    l3(10);
    l3(100);
}

#[test]
#[ignore = "slow: run with UMBRA_SLOW=1 cargo test -- --ignored"]
fn l3_split_without_the_owner_thousands_of_ops() {
    if std::env::var("UMBRA_SLOW").is_ok() {
        l3(1000);
        l3(10_000);
    }
}

#[test]
fn l4_a_ban_written_after_seeing_the_fork_leaves_its_history_standing() {
    let mut net = Net::new(true);
    let mut hers = net.replica();
    let mut rogue = vec![];
    for i in 0..5 {
        let t = net.tick();
        rogue.push(act(&mut hers, MALLORY, rules(i), t).0);
    }
    // The moderators come back, see what happened, and only then ban.
    let mut mods = net.replica();
    give(&mut mods, rogue.clone());
    let t = net.tick();
    let (b, r) = act(&mut mods, MOD1, ban(MALLORY), t);
    assert_eq!(r, None);
    give(&mut hers, vec![b]);
    converged(&hers, &mods);
    for op in &rogue {
        assert_eq!(verdict(&mods, op), None, "an op from before the ban was undone");
    }
    assert_eq!(mods.state().unwrap().rules, "rule 4");
}

// ---------------------------------------------------------------- L5

#[test]
fn l5_admissions_on_the_fork_are_unwound_by_a_concurrent_ban() {
    let mut net = Net::new(true);
    let mut hers = net.replica();
    let mut mods = net.replica();
    let fork_invite = [5; 16];
    let t = net.tick();
    let (inv, r) = act(&mut hers, MALLORY, OpKind::CreateInvite { id: fork_invite, secret: [1; 32], max_uses: 50, expires_ts: t + DAY }, t);
    assert_eq!(r, None);
    let mut joins = vec![];
    let mut chatter = vec![];
    for n in NEWCOMERS..NEWCOMERS + 3 {
        let t = net.tick();
        let (j, r) = act(&mut hers, MALLORY, OpKind::Join { member: key(n).verifying_key().clone(), display_name: format!("new{n}"), invite: fork_invite }, t);
        assert_eq!(r, None);
        joins.push(j);
        let t = net.tick();
        let (p, r) = act(&mut hers, n, OpKind::SetProfile { display_name: format!("hello{n}") }, t);
        assert_eq!(r, None);
        chatter.push(p);
    }
    let t = net.tick();
    let (b, _) = act(&mut mods, MOD1, ban(MALLORY), t);
    give(&mut mods, std::iter::once(inv.clone()).chain(joins.iter().cloned()).chain(chatter.iter().cloned()).collect());
    give(&mut hers, vec![b]);
    converged(&hers, &mods);
    // FINDING F10: the ban is judged first, so every admission Mallory
    // made beside it fails, and with them everything the newcomers did.
    assert!(matches!(verdict(&mods, &inv), Some(Reject::Banned)));
    for j in &joins {
        assert!(matches!(verdict(&mods, j), Some(Reject::Banned)), "a newcomer's admission stood");
    }
    for p in &chatter {
        assert_eq!(verdict(&mods, p), Some(Reject::NotMember), "a newcomer's op counted");
    }
    let st = mods.state().unwrap();
    assert!((NEWCOMERS..NEWCOMERS + 3).all(|n| !st.members.contains_key(&id(n))));
}

// ---------------------------------------------------------------- L6, L7

#[test]
fn l6_rival_owner_spines_settle_the_same_everywhere() {
    // (a) Neither side final: the lower of the two checkpoints wins.
    let mut net = Net::new(true);
    let mut a = net.replica();
    let mut b = net.replica();
    let t = net.tick();
    let (pa, _) = act(&mut a, MEMBERS.start, OpKind::SetProfile { display_name: "a".into() }, t);
    let ca = a.checkpoint(key(OWNER), net.tick()).unwrap().0;
    let mut b_ops = vec![];
    for i in 0..20 {
        let t = net.tick();
        b_ops.push(act(&mut b, MEMBERS.start + 1, rules(i), t).0);
    }
    let cb = b.checkpoint(key(OWNER), net.tick()).unwrap().0;
    b_ops.push(cb.clone());
    give(&mut a, b_ops.clone());
    give(&mut b, vec![pa.clone(), ca.clone()]);
    converged(&a, &b);
    let winner = if (ca.op.lamport, ca.hash()) < (cb.op.lamport, cb.hash()) { &ca } else { &cb };
    // FINDING F2: within one ledger the lower checkpoint wins; the busier
    // side's work is voided if it lost. Only the engine prefers "further on".
    assert_eq!(a.tip(), Some(winner.hash()));

    // (b) One side reaches two checkpoints: it wins outright.
    let mut net = Net::new(true);
    let mut a = net.replica();
    let mut b = net.replica();
    let t = net.tick();
    let (pa, _) = act(&mut a, MEMBERS.start, OpKind::SetProfile { display_name: "a".into() }, t);
    let ca = a.checkpoint(key(OWNER), net.tick()).unwrap().0;
    let t = net.tick();
    let (pb, _) = act(&mut b, MEMBERS.start + 1, OpKind::SetProfile { display_name: "b".into() }, t);
    let cb1 = b.checkpoint(key(OWNER), net.tick()).unwrap().0;
    let cb2 = b.checkpoint(key(OWNER), net.tick()).unwrap().0;
    let mut full = net.replica();
    give(&mut full, vec![pa.clone(), ca.clone(), pb.clone(), cb1.clone(), cb2.clone()]);
    give(&mut a, vec![pb.clone(), cb1.clone(), cb2.clone()]);
    assert_eq!(a.tip(), Some(cb2.hash()), "the final spine wins");
    assert!(a.is_void(&ca.hash()) || a.get(&ca.hash()).is_none(), "the other checkpoint does not count");
    assert!(a.is_void(&pa.hash()) || a.get(&pa.hash()).is_none(), "the op beside it does not count");
    assert_eq!(full.tip(), Some(cb2.hash()));
    assert_eq!(bytes(&full), bytes(&a));
    assert_eq!(bytes(&full), bytes(&b));
}

#[test]
fn l7_a_former_owners_spine_that_skips_the_handover() {
    let mut net = Net::new(true);
    let mut new_side = net.replica();
    let mut old_side = net.replica();
    let t = net.tick();
    let (handover, r) = act(&mut new_side, OWNER, OpKind::Act(Action::TransferOwnership { to: id(MOD1) }), t);
    assert_eq!(r, None);
    // The former owner's other device never saw it and checkpoints twice.
    let c1 = old_side.checkpoint(key(OWNER), net.tick()).unwrap().0;
    let c2 = old_side.checkpoint(key(OWNER), net.tick()).unwrap().0;
    give(&mut new_side, vec![c1.clone(), c2.clone()]);
    give(&mut old_side, vec![handover.clone()]);
    converged(&new_side, &old_side);
    // FINDING F2: a spine that is final beats a handover that is not, even
    // though the handover came first. The engine's `extends` check only
    // guards whole ledgers handed over as bundles.
    assert_eq!(new_side.tip(), Some(c2.hash()));
    assert!(new_side.state().unwrap().is_owner(&id(OWNER)));
    // When the new owner has also checkpointed twice after the handover,
    // each side has already dropped the history the other builds on.
    let mut net = Net::new(true);
    let mut new_side = net.replica();
    let mut old_side = net.replica();
    let t = net.tick();
    let (handover, _) = act(&mut new_side, OWNER, OpKind::Act(Action::TransferOwnership { to: id(MOD1) }), t);
    let n1 = new_side.checkpoint(key(MOD1), net.tick()).unwrap().0;
    let n2 = new_side.checkpoint(key(MOD1), net.tick()).unwrap().0;
    let c1 = old_side.checkpoint(key(OWNER), net.tick()).unwrap().0;
    let c2 = old_side.checkpoint(key(OWNER), net.tick()).unwrap().0;
    give(&mut new_side, vec![c1, c2]);
    give(&mut old_side, vec![handover, n1, n2]);
    // FINDING F2: both spines are final, so neither ledger can take the
    // other in: the ops wait for parents that were dropped. Only the
    // engine's whole-ledger takeover (`adopt_bundle`, which refuses a spine
    // that skips a handover) brings the old side over.
    assert_ne!(new_side.tip(), old_side.tip());
    assert!(new_side.state().unwrap().is_owner(&id(MOD1)));
    assert!(old_side.state().unwrap().is_owner(&id(OWNER)));
}

// ---------------------------------------------------------------- L8

#[test]
fn l8_a_pruned_replica_and_a_full_one_agree() {
    let mut net = Net::new(true);
    let mut owner = net.replica();
    let mut full = net.replica();
    let mut all = vec![];
    for round in 0..3 {
        for i in 0..4 {
            let t = net.tick();
            all.push(act(&mut owner, MEMBERS.start + i, OpKind::SetProfile { display_name: format!("r{round}-{i}") }, t).0);
        }
        all.push(owner.checkpoint(key(OWNER), net.tick()).unwrap().0);
    }
    let snap = owner.snapshot().expect("two checkpoints prune");
    let mut pruned = Ledger::from_snapshot(COMM, net.genesis, snap, true).unwrap();
    give(&mut pruned, owner.ops().cloned().collect());
    give(&mut full, all.clone());
    converged(&owner, &pruned);
    converged(&owner, &full);
    // Both carry on together.
    let t = net.tick();
    let x = act(&mut owner, MOD2, OpKind::SetProfile { display_name: "later".into() }, t).0;
    give(&mut pruned, vec![x.clone()]);
    give(&mut full, vec![x]);
    converged(&pruned, &full);
}

// ---------------------------------------------------------------- L9

#[test]
fn l9_a_backdated_join_uses_an_expired_invite() {
    let mut net = Net::new(true);
    let mut l = net.replica();
    // A short invite Mallory made, long since expired.
    let short = [6; 16];
    let t = net.tick();
    let expires = t + DAY;
    let (inv, r) = act(&mut l, MALLORY, OpKind::CreateInvite { id: short, secret: [2; 32], max_uses: 100, expires_ts: expires }, t);
    assert_eq!(r, None);
    // Ten days of ordinary activity later...
    for i in 0..5 {
        act(&mut l, MEMBERS.start, OpKind::SetProfile { display_name: format!("d{i}") }, t + (i + 2) * DAY);
    }
    // ...a join built on the invite's own op, stamped before it expired.
    let late = on(&l, &[inv.hash()], expires - 1, MALLORY, OpKind::Join {
        member: key(NEWCOMERS).verifying_key().clone(),
        display_name: "backdated".into(),
        invite: short,
    });
    l.insert(late.clone()).unwrap();
    // FINDING F4: nothing but an owner checkpoint after the expiry stops it.
    assert_eq!(verdict(&l, &late), None);
    assert!(l.state().unwrap().members.contains_key(&id(NEWCOMERS)));

    // With a checkpoint in between, the same op stands beside the spine.
    let mut l = net.replica();
    let (inv, _) = act(&mut l, MALLORY, OpKind::CreateInvite { id: short, secret: [2; 32], max_uses: 100, expires_ts: expires }, t);
    act(&mut l, MEMBERS.start, OpKind::SetProfile { display_name: "d".into() }, t + 2 * DAY);
    l.checkpoint(key(OWNER), t + 3 * DAY).unwrap();
    let late = on(&l, &[inv.hash()], expires - 1, MALLORY, OpKind::Join {
        member: key(NEWCOMERS).verifying_key().clone(),
        display_name: "backdated".into(),
        invite: short,
    });
    l.insert(late.clone()).unwrap();
    assert_eq!(verdict(&l, &late), Some(Reject::Void));
}

// ---------------------------------------------------------------- P1

/// Both sides hear every op written so far, in the order written (as
/// they would have live), twice so that late parents connect.
fn heal(sides: &mut [Ledger; 2], all: &[SignedOp]) {
    for side in sides.iter_mut() {
        for _ in 0..2 {
            for op in all {
                side.insert(op.clone()).ok();
            }
        }
    }
}

/// The checkpoints from `tip` back along the spine, through each one's `prev`.
fn spine_back(all: &[SignedOp], tip: OpHash) -> std::collections::HashSet<OpHash> {
    let by_hash: std::collections::HashMap<OpHash, &SignedOp> = all.iter().map(|o| (o.hash(), o)).collect();
    let mut seen = std::collections::HashSet::new();
    let mut cur = tip;
    while seen.insert(cur) {
        match by_hash.get(&cur).map(|o| &o.op.kind) {
            Some(OpKind::Checkpoint { prev, .. }) => cur = *prev,
            _ => break,
        }
    }
    seen
}

/// One random step on one side of a split.
#[derive(Clone, Debug)]
enum Step {
    Profile(usize, u8),
    Rules(usize, u8),
    Ban(usize, usize),
    Kick(usize, usize),
    Demote(usize),
    Checkpoint,
    Heal,
}

fn step() -> impl Strategy<Value = Step> {
    let who = 0usize..MEMBERS.end;
    prop_oneof![
        4 => (who.clone(), any::<u8>()).prop_map(|(w, n)| Step::Profile(w, n)),
        2 => (who.clone(), any::<u8>()).prop_map(|(w, n)| Step::Rules(w, n)),
        1 => (who.clone(), who.clone()).prop_map(|(a, b)| Step::Ban(a, b)),
        1 => (who.clone(), who.clone()).prop_map(|(a, b)| Step::Kick(a, b)),
        1 => (MOD1..MALLORY + 1).prop_map(Step::Demote),
        1 => Just(Step::Checkpoint),
        1 => Just(Step::Heal),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]
    /// Two sides take random steps, healing now and then; then every op is
    /// delivered to a fresh replica in a random order. Everyone ends in the
    /// same state, whatever order the ops arrive in.
    #[test]
    fn p1_random_splits_converge(steps in prop::collection::vec((any::<bool>(), step()), 1..40), seed in any::<u64>()) {
        let mut net = Net::new(true);
        let mut sides = [net.replica(), net.replica()];
        let mut all = net.ops.clone();
        for (left, s) in steps {
            let i = usize::from(!left);
            let t = net.tick();
            let l = &mut sides[i];
            let op = match s {
                Step::Profile(w, n) => Some(l.author(key(w), OpKind::SetProfile { display_name: format!("p{n}") }, t).0),
                Step::Rules(w, n) => Some(l.author(key(w), rules(n as usize), t).0),
                Step::Ban(a, b) => Some(l.author(key(a), ban(b), t).0),
                Step::Kick(a, b) => Some(l.author(key(a), OpKind::Act(Action::Kick { member: id(b), reason: String::new() }), t).0),
                Step::Demote(m) => {
                    let role = if m == MALLORY { ADMIN_ROLE } else { MOD_ROLE };
                    Some(l.author(key(OWNER), OpKind::Act(Action::UnassignRole { member: id(m), role }), t).0)
                }
                Step::Checkpoint => l.checkpoint(key(OWNER), t).ok().map(|x| x.0),
                Step::Heal => {
                    heal(&mut sides, &all);
                    None
                }
            };
            all.extend(op);
        }
        heal(&mut sides, &all);
        if sides[0].tip() != sides[1].tip() {
            // FINDING F2: the owner's two devices each put two checkpoints
            // on their own branch while cut off. Both spines are final, each
            // side dropped the other's history, and they stay split in the
            // ledger (the engine settles it by taking the one further on).
            // Any other way of ending apart is a failure.
            let (a, b) = (sides[0].tip().unwrap(), sides[1].tip().unwrap());
            prop_assert!(sides[0].base().is_some() && sides[1].base().is_some(), "split without both sides final");
            prop_assert!(!spine_back(&all, a).contains(&b) && !spine_back(&all, b).contains(&a), "one spine carries on from the other");
            return Ok(());
        }
        prop_assert_eq!(bytes(&sides[0]), bytes(&sides[1]));
        prop_assert_eq!(sides[0].tip(), sides[1].tip());

        // A fresh replica that hears everything in a random order. Ops that
        // were pruned away before reaching it are simply refused.
        let mut rng = seed | 1;
        for i in (1..all.len()).rev() {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            all.swap(i, (rng % (i as u64 + 1)) as usize);
        }
        let mut fresh = Ledger::new(COMM, net.genesis);
        for _ in 0..2 {
            for op in &all { fresh.insert(op.clone()).ok(); }
        }
        if sides[0].snapshot().is_none() {
            prop_assert_eq!(bytes(&fresh), bytes(&sides[0]));
        }
    }
}
