//! Reproductions of confirmed audit findings, each fixed in the ledger.

use std::sync::OnceLock;

use umbra_crypto::sig::HybridSigningKey;
use umbra_ledger::*;

const T0: u64 = 1_700_000_000_000;
const DAY: u64 = 86_400_000;
const COMM: [u8; 32] = [43; 32];
const INV: [u8; 16] = [9; 16];

fn keys() -> &'static Vec<HybridSigningKey> {
    static K: OnceLock<Vec<HybridSigningKey>> = OnceLock::new();
    K.get_or_init(|| (0..8u8).map(|i| HybridSigningKey::from_seed(&[100 + i; 32])).collect())
}

/// A community owned by `keys()[0]` with `n` more members `keys()[1..=n]`.
struct C {
    l: Ledger,
    t: u64,
}

impl C {
    fn make(n: usize, is_dm: bool) -> Self {
        let owner = &keys()[0];
        let (mut l, _) = Ledger::found(
            owner,
            COMM,
            Founding { name: "T".into(), model: GovModel::FounderLed, founder_name: "owner".into(), relays: vec![], is_dm },
            T0,
        );
        l.author(owner, OpKind::CreateInvite { id: INV, secret: [0; 32], max_uses: 100, expires_ts: T0 + 30 * DAY }, T0 + 1);
        for i in 0..n {
            let k = &keys()[1 + i];
            let (_, out) = l.author(owner, OpKind::Join { member: k.verifying_key().clone(), display_name: format!("m{i}"), invite: INV }, T0 + 2 + i as u64);
            assert!(out.rejected.is_empty(), "setup join rejected: {:?}", out.rejected);
        }
        Self { l, t: T0 + 100 }
    }
    fn new(n: usize) -> Self {
        Self::make(n, false)
    }
    /// `None` is the owner, `Some(i)` member `i`.
    fn key(who: Option<usize>) -> &'static HybridSigningKey {
        &keys()[who.map_or(0, |i| i + 1)]
    }
    fn id(who: Option<usize>) -> MemberId {
        Self::key(who).verifying_key().id()
    }
    fn op(&mut self, who: Option<usize>, kind: OpKind) -> Option<Reject> {
        self.t += 1;
        let (sop, out) = self.l.author(Self::key(who), kind, self.t);
        let h = sop.hash();
        out.rejected.into_iter().find(|x| x.0 == h).map(|x| x.1).or_else(|| self.l.rejection(&h).cloned())
    }
    fn act(&mut self, who: Option<usize>, a: Action) -> Option<Reject> {
        self.op(who, OpKind::Act(a))
    }
    fn st(&self) -> &State {
        self.l.state().unwrap()
    }
    fn role(&mut self, id: u8, perms: Perms) -> RoleId {
        let r = [id; 16];
        assert_eq!(self.act(None, Action::CreateRole { id: r, name: format!("r{id}"), color: 0, perms }), None, "setup role");
        r
    }
    fn give(&mut self, who: usize, role: RoleId) {
        assert_eq!(self.act(None, Action::AssignRole { member: Self::id(Some(who)), role }), None, "setup assign");
    }
    fn general(&self) -> ChannelId {
        derived_id(&COMM, "general")
    }
    fn text_category(&self) -> CategoryId {
        derived_id(&COMM, "category:text")
    }
}

// ================================================================ B-03

/// A moderator with server-wide MANAGE_CHANNELS, denied a private channel.
fn staff_channel() -> (C, ChannelId, MemberId) {
    let mut c = C::new(2);
    let r = c.role(20, Perms::MANAGE_CHANNELS | Perms::MANAGE_ROLES);
    c.give(0, r);
    let staff = [77; 16];
    let cat = c.text_category();
    assert_eq!(
        c.act(None, Action::CreateChannelIn { id: staff, name: "staff".into(), kind: ChannelKind::Text, topic: String::new(), category: Some(cat) }),
        None
    );
    let m = C::id(Some(0));
    assert_eq!(
        c.act(None, Action::SetOverwrite { scope: Scope::Channel(staff), target: Target::Member(m), allow: Perms::empty(), deny: Perms::VIEW_CHANNEL }),
        None
    );
    assert!(!c.st().can_view(&m, &staff));
    (c, staff, m)
}

#[test]
fn b03_moderator_cannot_grant_themselves_a_private_channel() {
    let (mut c, staff, m) = staff_channel();
    let r = c.act(
        Some(0),
        Action::SetOverwrite { scope: Scope::Channel(staff), target: Target::Member(m), allow: Perms::VIEW_CHANNEL, deny: Perms::empty() },
    );
    assert!(r.is_some(), "moderator granted themselves VIEW_CHANNEL");
    assert!(!c.st().can_view(&m, &staff));
}

#[test]
fn b03_moderator_cannot_reach_a_hidden_channel_other_ways() {
    let (mut c, staff, m) = staff_channel();
    let cat = c.text_category();
    let attempts = [
        ("clear own overwrite", Action::ClearOverwrite { scope: Scope::Channel(staff), target: Target::Member(m) }),
        (
            "open to @everyone",
            Action::SetOverwrite { scope: Scope::Channel(staff), target: Target::Role(EVERYONE_ROLE), allow: Perms::VIEW_CHANNEL, deny: Perms::empty() },
        ),
        ("move and sync", Action::MoveChannel { id: staff, category: Some(cat), position: 0, sync: true }),
        ("delete", Action::DeleteChannel { id: staff }),
        (
            "category overwrite over a hidden channel",
            Action::SetOverwrite { scope: Scope::Category(cat), target: Target::Role(EVERYONE_ROLE), allow: Perms::empty(), deny: Perms::SEND_MESSAGES },
        ),
    ];
    for (n, a) in attempts {
        let before = c.st().digest();
        let r = c.act(Some(0), a);
        assert!(r.is_some() && c.st().digest() == before, "{n}: accepted");
    }
    assert!(!c.st().can_view(&m, &staff));
    assert!(c.st().channels.contains_key(&staff));
}

#[test]
fn b03_moderator_still_manages_channels_they_can_see() {
    let (mut c, _, m) = staff_channel();
    let g = c.general();
    let other = C::id(Some(1));
    // Overwrites for others, within what the moderator holds there.
    assert_eq!(
        c.act(Some(0), Action::SetOverwrite { scope: Scope::Channel(g), target: Target::Member(other), allow: Perms::empty(), deny: Perms::SEND_MESSAGES }),
        None
    );
    assert_eq!(c.act(Some(0), Action::ClearOverwrite { scope: Scope::Channel(g), target: Target::Member(other) }), None);
    // But not a bit they lack in that channel, nor anything on their own overwrite.
    assert!(c
        .act(Some(0), Action::SetOverwrite { scope: Scope::Channel(g), target: Target::Member(other), allow: Perms::MANAGE_MESSAGES, deny: Perms::empty() })
        .is_some());
    assert!(c
        .act(Some(0), Action::SetOverwrite { scope: Scope::Channel(g), target: Target::Member(m), allow: Perms::empty(), deny: Perms::empty() })
        .is_some());
    assert_eq!(c.act(Some(0), Action::MoveChannel { id: g, category: None, position: 0, sync: false }), None);
    assert_eq!(c.act(Some(0), Action::DeleteChannel { id: g }), None);
}

// ================================================================ C-LEDGER-15 (timeout cap, icon format)

#[test]
fn timeout_cap_and_icon_format_are_enforced_by_the_ledger() {
    let mut c = C::new(1);
    let m = C::id(Some(0));
    // Exactly 28 days from the op's own time is fine; a millisecond more is not.
    let ts = c.t + 1;
    assert_eq!(c.act(None, Action::Timeout { member: m, until_ts: ts + MAX_TIMEOUT_MS, reason: String::new() }), None);
    let ts = c.t + 1;
    assert!(c.act(None, Action::Timeout { member: m, until_ts: ts + MAX_TIMEOUT_MS + 1, reason: String::new() }).is_some());
    assert!(c.act(None, Action::Timeout { member: m, until_ts: u64::MAX, reason: String::new() }).is_some());
    assert_eq!(c.act(None, Action::Timeout { member: m, until_ts: 0, reason: String::new() }), None, "lifting a timeout");
    // Raster images only.
    for bad in [&b"<svg onload=alert(1)></svg>"[..], b"<html></html>", b"plain text"] {
        assert!(c.act(None, Action::SetIcon { icon: bad.to_vec() }).is_some(), "accepted {bad:?}");
    }
    for good in [&b"\x89PNG\r\n\x1a\nxx"[..], &[0xff, 0xd8, 0xff, 0xe0], b"GIF89a..", b"RIFF\0\0\0\0WEBPVP8 ", b""] {
        assert_eq!(c.act(None, Action::SetIcon { icon: good.to_vec() }), None, "rejected {good:?}");
    }
}

// ================================================================ C-LEDGER-15 (free text, relays, blocklists)

#[test]
fn free_text_relays_and_blocklists_are_capped_by_the_ledger() {
    let mut c = C::new(1);
    let m = C::id(Some(0));
    let g = c.general();
    let long = |n: usize| "é".repeat(n);
    let too_long = [
        Action::Rename { name: long(101) },
        Action::SetRules { rules: "x".repeat(8001) },
        Action::CreateRole { id: [3; 16], name: long(101), color: 0, perms: Perms::empty() },
        Action::SetNickname { member: m, nick: long(101) },
        Action::CreateCategory { id: [4; 16], name: long(101) },
        Action::EditChannelInfo { id: g, name: "ok".into(), topic: long(1025) },
        Action::CreateChannelIn { id: [5; 16], name: long(101), kind: ChannelKind::Text, topic: String::new(), category: None },
        Action::CreateChannel { id: [6; 16], name: "ok".into(), kind: ChannelKind::Text, topic: String::new(), category: long(101) },
        Action::Timeout { member: m, until_ts: c.t + DAY, reason: long(1025) },
        Action::DeleteMessage { channel: g, message: [1; 16], reason: long(1025) },
        Action::SetRelays { relays: vec!["file:///etc/passwd".into()] },
        Action::SetRelays { relays: vec!["javascript:alert(1)".into()] },
        Action::SetRelays { relays: vec![format!("https://{}", "a".repeat(600))] },
        Action::SetRelays { relays: (0..17).map(|i| format!("https://r{i}.example")).collect() },
        Action::SetBlocklists { lists: vec!["ftp://lists.example/x".into()] },
        Action::SetBlocklists { lists: vec!["https://".into()] },
        Action::Ban { member: m, reason: long(1025) },
    ];
    for a in too_long {
        let before = c.st().digest();
        let n = format!("{a:?}").chars().take(80).collect::<String>();
        assert!(c.act(None, a).is_some() && c.st().digest() == before, "accepted: {n}");
    }
    let r = c.op(Some(0), OpKind::SetProfile { display_name: long(101) });
    assert!(r.is_some(), "SetProfile with a 101-character name accepted");
    // At the limits, all fine.
    let ok = [
        Action::Rename { name: long(100) },
        Action::SetRules { rules: "é".repeat(8000) },
        Action::SetNickname { member: m, nick: long(100) },
        Action::EditChannelInfo { id: g, name: "ok".into(), topic: long(1024) },
        Action::SetRelays { relays: (0..16).map(|i| format!("https://r{i}.example:7700/")).collect() },
        Action::SetRelays { relays: vec!["http://127.0.0.1:7700".into()] },
        Action::SetBlocklists { lists: vec!["https://lists.example/block.txt".into()] },
        Action::SetBlocklists { lists: vec![] },
        Action::Kick { member: m, reason: long(1024) },
    ];
    for a in ok {
        let n = format!("{a:?}").chars().take(80).collect::<String>();
        assert_eq!(c.act(None, a), None, "rejected: {n}");
    }
}

// ================================================================ C-DM-03, B-04, B-12

#[test]
fn a_dm_keeps_its_two_people_and_the_ops_dm_flows_use() {
    let mut c = C::make(1, true);
    let peer = C::id(Some(0));
    // What the DM flows author still works: profile, invites, closing and
    // coming back, from either side.
    assert_eq!(c.op(Some(0), OpKind::SetProfile { display_name: "bob".into() }), None);
    assert_eq!(c.op(Some(0), OpKind::CreateInvite { id: [50; 16], secret: [1; 32], max_uses: 1, expires_ts: T0 + DAY }), None);
    assert_eq!(c.op(Some(0), OpKind::RevokeInvite { id: [50; 16] }), None);
    assert_eq!(c.op(Some(0), OpKind::Leave), None);
    assert!(!c.st().members.contains_key(&peer));
    assert_eq!(
        c.op(None, OpKind::Join { member: C::key(Some(0)).verifying_key().clone(), display_name: "bob".into(), invite: INV }),
        None,
        "the peer who closed the DM could not come back"
    );
    assert_eq!(c.op(None, OpKind::Leave), None, "the opener closes it");
    assert_eq!(
        c.op(Some(0), OpKind::CreateInvite { id: [51; 16], secret: [1; 32], max_uses: 1, expires_ts: T0 + DAY }),
        None
    );
    assert_eq!(
        c.op(Some(0), OpKind::Join { member: C::key(None).verifying_key().clone(), display_name: "owner".into(), invite: [51; 16] }),
        None,
        "the opener who closed the DM could not come back"
    );
    assert_eq!(c.st().members.len(), 2);
    // Nobody else, even with both seats momentarily empty.
    assert_eq!(c.op(Some(0), OpKind::Leave), None);
    let stranger = C::key(Some(3)).verifying_key().clone();
    assert!(c.op(None, OpKind::Join { member: stranger, display_name: "x".into(), invite: INV }).is_some());
    // No actions at all, from either side.
    let g = c.general();
    for (who, a) in [
        (None, Action::DeleteChannel { id: g }),
        (None, Action::SetRelays { relays: vec!["https://relay.example".into()] }),
        (None, Action::SetIcon { icon: vec![] }),
        (None, Action::Pin { channel: g, message: [1; 16] }),
    ] {
        assert!(c.act(who, a).is_some());
    }
}

// ================================================================ B-09

#[test]
fn b09_a_low_moderator_cannot_ban_a_departed_higher_member() {
    let mut c = C::new(3);
    let admin = c.role(30, Perms::ADMIN);
    let mods = c.role(31, Perms::BAN | Perms::KICK);
    c.give(0, admin);
    c.give(1, mods);
    let boss = C::id(Some(0));
    assert_eq!(c.op(Some(0), OpKind::Leave), None);
    // Banning them while away would keep the admin out for good.
    assert_eq!(c.act(Some(1), Action::Ban { member: boss, reason: String::new() }), Some(Reject::Outranked));
    assert!(c.st().banned.is_empty());
    // A peer at their own level kicked out is equally out of reach.
    let peer = C::id(Some(2));
    assert_eq!(c.act(None, Action::Kick { member: peer, reason: String::new() }), None);
    assert_eq!(c.act(Some(1), Action::Ban { member: peer, reason: String::new() }), Some(Reject::Outranked));
    // The moderator can still ban members (which removes them), and
    // people who were never here; the owner can ban anyone who left.
    let stranger = C::id(Some(4));
    assert_eq!(c.act(Some(1), Action::Ban { member: stranger, reason: String::new() }), None);
    assert_eq!(c.act(None, Action::Ban { member: boss, reason: String::new() }), None);
    assert_eq!(c.act(None, Action::Ban { member: peer, reason: String::new() }), None);
}

// ================================================================ B-10

#[test]
fn b10_editing_everyone_cannot_grant_bits_added_after_the_check() {
    let mut c = C::new(1);
    // The owner takes VIDEO and SPEAK away from everyone.
    let base = Perms::default_everyone() - Perms::VIDEO - Perms::SPEAK;
    assert_eq!(c.act(None, Action::EditRole { id: EVERYONE_ROLE, name: String::new(), color: 0, perms: base }), None);
    let r = c.role(40, Perms::MANAGE_ROLES);
    c.give(0, r);
    // A role manager writes @everyone without any v3 bit: stored, it
    // would be upgraded to include VIDEO and SPEAK, which they lack.
    let legacy = Perms::SEND_MESSAGES | Perms::INVITE;
    let res = c.act(Some(0), Action::EditRole { id: EVERYONE_ROLE, name: String::new(), color: 0, perms: legacy });
    assert!(matches!(res, Some(Reject::MissingPerm(_))), "{res:?}");
    assert!(!c.st().roles[&EVERYONE_ROLE].perms.intersects(Perms::VIDEO | Perms::SPEAK));
    // Within what they hold, still fine.
    assert_eq!(c.act(Some(0), Action::EditRole { id: EVERYONE_ROLE, name: String::new(), color: 0, perms: base - Perms::INVITE }), None);
}

// ================================================================ B-11

#[test]
fn b11_a_timed_out_member_cannot_admit_anyone() {
    let mut c = C::new(2);
    let m = C::id(Some(0));
    assert_eq!(c.act(None, Action::Timeout { member: m, until_ts: c.t + DAY, reason: String::new() }), None);
    let newcomer = C::key(Some(4)).verifying_key().clone();
    // INVITE comes with @everyone, and the invite is valid.
    let r = c.op(Some(0), OpKind::Join { member: newcomer.clone(), display_name: "n".into(), invite: INV });
    assert_eq!(r, Some(Reject::TimedOut));
    assert!(!c.st().members.contains_key(&newcomer.id()));
    // Someone not timed out still can.
    assert_eq!(c.op(Some(1), OpKind::Join { member: newcomer, display_name: "n".into(), invite: INV }), None);
}

// ================================================================ B-01 (ledger part)

#[test]
fn b01_a_snapshot_at_the_lamport_limit_is_refused() {
    let owner = &keys()[0];
    let (l, genesis) = Ledger::found(
        owner,
        COMM,
        Founding { name: "T".into(), model: GovModel::FounderLed, founder_name: "owner".into(), relays: vec![], is_dm: false },
        T0,
    );
    // An owner-signed spine whose checkpoint sits at u64::MAX, signing a
    // state that matches it.
    let mut state = State::genesis(&genesis).unwrap();
    state.proto = PROTO_V4;
    let op = |parents: Vec<OpHash>, lamport: u64, kind: OpKind| {
        Op { community: COMM, parents, lamport, ts: T0 + 1, author: owner.verifying_key().clone(), kind }.sign(owner)
    };
    let up = op(vec![genesis.hash()], u64::MAX - 1, OpKind::Upgrade { proto: PROTO_V4 });
    let cp = op(vec![up.hash()], u64::MAX, OpKind::Checkpoint { prev: up.hash(), state_hash: state.digest() });
    let snap = Snapshot { spine: vec![genesis, up, cp], state };
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Ok(mut p) = Ledger::from_snapshot(COMM, l.genesis_hash(), snap, true) else { return true };
        // Accepted: authoring on it must at least not overflow.
        let _ = p.author_checked(owner, OpKind::SetProfile { display_name: "x".into() }, T0 + 10);
        false
    }));
    assert_eq!(r.ok(), Some(true), "a snapshot at lamport u64::MAX was taken (and authoring on it panicked or was refused)");
}

#[test]
fn b01_an_op_at_the_lamport_limit_is_refused() {
    let mut c = C::new(0);
    let owner = &keys()[0];
    let (parents, _, ts) = c.l.clock(c.t);
    let sop = Op { community: COMM, parents, lamport: u64::MAX, ts, author: owner.verifying_key().clone(), kind: OpKind::Leave }.sign(owner);
    assert!(matches!(c.l.insert(sop), Err(LedgerError::BadClock)));
    // The ledger is still usable.
    assert_eq!(c.act(None, Action::SetRules { rules: "ok".into() }), None);
}

// ================================================================ C-LEDGER-06 (stale-view checkpoint)

/// A fresh ledger that receives `ops` in the given order.
fn fresh(genesis: OpHash, ops: &[SignedOp]) -> Ledger {
    let mut l = Ledger::new(COMM, genesis);
    for op in ops {
        let _ = l.insert(op.clone());
    }
    l
}

#[test]
fn c06_a_device_that_checkpointed_on_a_stale_view_does_not_fork() {
    // Which of the two rivals for the place after the upgrade sorts first
    // depends on their hashes, so try a few clocks to cover both cases.
    for skew in 0..8u64 {
        let mut c = C::new(2);
        assert_eq!(c.op(None, OpKind::Upgrade { proto: PROTO_V4 }), None, "upgrade");
        let base: Vec<SignedOp> = c.l.ops().cloned().collect();
        let g = c.l.genesis_hash();
        let mut a = c.l;
        let mut b = fresh(g, &base);
        let owner = &keys()[0];
        let t = c.t + 10 + skew;
        // One of the owner's devices hands the community over...
        let (transfer, _) = a.author(owner, OpKind::Act(Action::TransferOwnership { to: C::id(Some(0)) }), t);
        let (kick, _) = a.author(owner, OpKind::Act(Action::Kick { member: C::id(None), reason: String::new() }), t + 1);
        // ...while the other, not having seen that, checkpoints twice and
        // so drops what came before its first checkpoint.
        let (cp1, _) = b.checkpoint(owner, t + 2).unwrap();
        let (cp2, out) = b.checkpoint(owner, t + 3).unwrap();
        assert!(out.rebased, "second checkpoint rebases");
        for op in [&cp1, &cp2] {
            let _ = a.insert(op.clone());
        }
        for op in base.iter().chain([&transfer, &kick]) {
            let _ = b.insert(op.clone());
        }
        let mut all = base.clone();
        all.extend([transfer.clone(), kick.clone(), cp1.clone(), cp2.clone()]);
        let f1 = fresh(g, &all);
        let mut late = base.clone();
        late.extend([cp1.clone(), cp2.clone(), transfer.clone(), kick.clone()]);
        let f2 = fresh(g, &late);
        let d = |l: &Ledger| l.state().unwrap().digest();
        assert_eq!(d(&f1), d(&f2), "fresh replays in two orders diverged (skew {skew})");
        assert_eq!(f1.tip(), f2.tip(), "fresh replays' tips diverged (skew {skew})");
        assert_eq!(d(&a), d(&f1), "the transferring device diverged (skew {skew})");
        assert_eq!(d(&b), d(&f1), "the checkpointing device diverged (skew {skew})");
        assert_eq!(a.tip(), f1.tip(), "tips diverged (skew {skew})");
        assert_eq!(b.tip(), f1.tip(), "tips diverged (skew {skew})");
    }
}
