//! Clean-room audit: C-LEDGER claims, driven through the public Ledger API
//! as a modified client (Ledger::author / Op::sign directly).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use proptest::prelude::*;
use umbra_crypto::sig::{HybridSignature, HybridSigningKey};
use umbra_ledger::*;

const T0: u64 = 1_700_000_000_000;
const DAY: u64 = 86_400_000;
const COMM: [u8; 32] = [42; 32];
const INV: [u8; 16] = [9; 16];

fn keys() -> &'static Vec<HybridSigningKey> {
    static K: OnceLock<Vec<HybridSigningKey>> = OnceLock::new();
    K.get_or_init(|| (0..12u8).map(|i| HybridSigningKey::from_seed(&[if i == 0 { 1 } else { 10 + i - 1 }; 32])).collect())
}

/// Copied setup (owner = keys()[0], members = keys()[1..]).
struct C {
    l: Ledger,
    m: Vec<&'static HybridSigningKey>,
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
        let mut m = vec![];
        for i in 0..n {
            let k = &keys()[1 + i];
            let (_, out) = l.author(owner, OpKind::Join { member: k.verifying_key().clone(), display_name: format!("m{i}"), invite: INV }, T0 + 2 + i as u64);
            if !is_dm {
                assert!(out.rejected.is_empty(), "setup join rejected: {:?}", out.rejected);
            }
            m.push(k);
        }
        Self { l, m, t: T0 + 100 }
    }
    fn new(n: usize) -> Self {
        Self::make(n, false)
    }
    fn v4(n: usize) -> Self {
        let mut c = Self::new(n);
        let (_, r) = c.op(None, OpKind::Upgrade { proto: PROTO_V4 });
        assert_eq!(r, None, "upgrade rejected");
        c
    }
    fn key(&self, who: Option<usize>) -> &'static HybridSigningKey {
        match who {
            None => &keys()[0],
            Some(i) => self.m[i],
        }
    }
    fn id(&self, i: usize) -> MemberId {
        self.m[i].verifying_key().id()
    }
    fn owner_id(&self) -> MemberId {
        keys()[0].verifying_key().id()
    }
    fn op(&mut self, who: Option<usize>, kind: OpKind) -> (SignedOp, Option<Reject>) {
        self.t += 1;
        let k = self.key(who);
        let (sop, out) = self.l.author(k, kind, self.t);
        let h = sop.hash();
        let r = out.rejected.into_iter().find(|x| x.0 == h).map(|x| x.1).or_else(|| self.l.rejection(&h).cloned());
        let r = if r.is_none() && self.l.is_void(&h) { Some(Reject::Void) } else { r };
        (sop, r)
    }
    fn act(&mut self, who: Option<usize>, a: Action) -> Option<Reject> {
        self.op(who, OpKind::Act(a)).1
    }
    fn st(&self) -> &State {
        self.l.state().unwrap()
    }
    fn digest(&self) -> [u8; 32] {
        self.st().digest()
    }
    fn role(&mut self, id: u8, perms: Perms) -> RoleId {
        let r = [id; 16];
        assert_eq!(self.act(None, Action::CreateRole { id: r, name: format!("r{id}"), color: 0, perms }), None, "setup role");
        r
    }
    fn give(&mut self, member: usize, role: RoleId) {
        let m = self.id(member);
        assert_eq!(self.act(None, Action::AssignRole { member: m, role }), None, "setup assign");
    }
    fn general(&self) -> ChannelId {
        derived_id(&COMM, "general")
    }
    fn peer(&self) -> Ledger {
        replay(&self.l)
    }
}

/// A fresh peer that receives every op `l` holds (and its snapshot).
fn replay(l: &Ledger) -> Ledger {
    let mut p = match l.snapshot() {
        Some(s) => Ledger::from_snapshot(l.community(), l.genesis_hash(), s, true).expect("genuine snapshot"),
        None => Ledger::new(l.community(), l.genesis_hash()),
    };
    for op in l.ops() {
        let _ = p.insert(op.clone());
    }
    p
}

fn png(seed: u8) -> Vec<u8> {
    let mut v = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    v.extend([seed; 40]);
    v
}

/// Build a signed op on the given clock without inserting it anywhere.
fn forge(l: &Ledger, key: &HybridSigningKey, kind: OpKind, now: u64) -> SignedOp {
    let (parents, lamport, ts) = l.clock(now);
    Op { community: l.community(), parents, lamport, ts, author: key.verifying_key().clone(), kind }.sign(key)
}

/// Insert into `l`; true if the op took effect (held, not rejected, not void).
fn took_effect(l: &mut Ledger, sop: SignedOp) -> bool {
    let h = sop.hash();
    match l.insert(sop) {
        Err(_) => false,
        Ok(out) => l.contains(&h) && !out.pending && l.rejection(&h).is_none() && !l.is_void(&h) && !out.rejected.iter().any(|x| x.0 == h),
    }
}

// ================================================================ C-LEDGER-01

#[test]
fn c_ledger_01_bad_signature_or_wrong_author_rejected() {
    let mut c = C::new(2);
    let m0 = c.key(Some(0));
    let m1 = c.key(Some(1));
    let base = c.digest();
    let t = c.t + 10;
    let good = forge(&c.l, m0, OpKind::SetProfile { display_name: "good".into() }, t);
    let mut cases: Vec<(&str, SignedOp)> = vec![];
    let mut a = good.clone();
    a.op.ts += 1;
    cases.push(("ts changed after signing", a));
    let mut b = good.clone();
    b.op.kind = OpKind::SetProfile { display_name: "evil".into() };
    cases.push(("kind changed after signing", b));
    let mut cc = good.clone();
    cc.op.author = m1.verifying_key().clone();
    cases.push(("author swapped to another member", cc));
    let d = Op { author: m0.verifying_key().clone(), ..good.op.clone() }.sign(m1);
    if d.op.author == *m0.verifying_key() {
        cases.push(("signed by m1 but claims m0", d));
    }
    let mut e = good.clone();
    e.sig.pq = vec![0; e.sig.pq.len()];
    cases.push(("pq half zeroed", e));
    let mut f = good.clone();
    f.sig.ed = forge(&c.l, m0, OpKind::SetProfile { display_name: "other".into() }, t).sig.ed;
    cases.push(("ed half from another op", f));
    let mut g = good.clone();
    g.sig = HybridSignature { ed: vec![], pq: vec![] };
    cases.push(("empty signature", g));
    let mut h = good.clone();
    h.op.parents.clear();
    cases.push(("parents stripped", h));
    let mut i = good.clone();
    i.op.lamport += 5;
    cases.push(("lamport changed", i));
    // Owner-only op re-attributed.
    let own = forge(&c.l, &keys()[0], OpKind::Act(Action::Ban { member: c.id(1), reason: String::new() }), t);
    let mut j = own.clone();
    j.op.author = m0.verifying_key().clone();
    cases.push(("owner's ban re-attributed to m0", j));
    let mut k = own.clone();
    k.op.kind = OpKind::Act(Action::Ban { member: c.id(0), reason: String::new() });
    cases.push(("owner's ban retargeted", k));

    let mut failures = vec![];
    for (name, sop) in cases {
        if sop.verify().is_ok() {
            failures.push(format!("{name}: SignedOp::verify accepted"));
        }
        let mut p = c.peer();
        let hash = sop.hash();
        let r = p.insert(sop);
        if r.is_ok() && p.contains(&hash) {
            failures.push(format!("{name}: inserted ({:?})", r.map(|o| (o.added.len(), o.rejected.len()))));
        }
        if p.state().unwrap().digest() != base {
            failures.push(format!("{name}: state changed"));
        }
    }
    // Encoded byte flips.
    let enc = good.encode();
    for pos in (0..enc.len()).step_by(37) {
        let mut b = enc.clone();
        b[pos] ^= 0x04;
        if let Ok(sop) = SignedOp::decode(&b) {
            if sop == good {
                continue;
            }
            let mut p = c.peer();
            if took_effect(&mut p, sop) {
                failures.push(format!("encoded byte {pos} flipped: took effect"));
            }
        }
    }
    // Control.
    assert!(took_effect(&mut c.l, good), "control: genuine op not accepted");
    assert!(failures.is_empty(), "C-LEDGER-01 violations:\n{}", failures.join("\n"));
}

// ================================================================ C-LEDGER-02

fn all_member_actions(c: &mut C) -> Vec<(&'static str, Action)> {
    // Prepare targets with the owner.
    let r = c.role(50, Perms::SEND_MESSAGES);
    c.give(1, r);
    let banned = c.id(2);
    assert_eq!(c.act(None, Action::Ban { member: banned, reason: "x".into() }), None);
    let general = c.general();
    let img = png(1);
    let eid = emoji_id(&img);
    let _ = c.act(None, Action::AddEmoji { name: "smile".into(), image: img, animated: false });
    let _ = c.act(None, Action::Pin { channel: general, message: [5; 16] });
    let cat = *c.st().categories.keys().next().expect("a category");
    let m1 = c.id(1);
    let mut v = vec![
        ("CreateChannel", Action::CreateChannel { id: [60; 16], name: "x".into(), kind: ChannelKind::Text, topic: String::new(), category: String::new() }),
        ("EditChannel", Action::EditChannel { id: general, name: "pwned".into(), topic: "t".into(), category: String::new() }),
        ("DeleteChannel", Action::DeleteChannel { id: general }),
        ("CreateRole", Action::CreateRole { id: [61; 16], name: "x".into(), color: 0, perms: Perms::empty() }),
        ("EditRole", Action::EditRole { id: r, name: "pwned".into(), color: 1, perms: Perms::SEND_MESSAGES }),
        ("EditRole@everyone", Action::EditRole { id: EVERYONE_ROLE, name: "everyone".into(), color: 0, perms: Perms::all() }),
        ("AssignRole", Action::AssignRole { member: c.id(0), role: r }),
        ("UnassignRole", Action::UnassignRole { member: m1, role: r }),
        ("Kick", Action::Kick { member: m1, reason: String::new() }),
        ("Ban", Action::Ban { member: m1, reason: String::new() }),
        ("Unban", Action::Unban { member: banned }),
        ("Timeout", Action::Timeout { member: m1, until_ts: T0 + 3 * DAY, reason: String::new() }),
        ("DeleteMessage", Action::DeleteMessage { channel: general, message: [7; 16], reason: String::new() }),
        ("RestoreMessage", Action::RestoreMessage { channel: general, message: [7; 16] }),
        ("SetRelays", Action::SetRelays { relays: vec!["https://evil".into()] }),
        ("SetBlocklists", Action::SetBlocklists { lists: vec!["https://evil".into()] }),
        ("SetRules", Action::SetRules { rules: "pwned".into() }),
        ("Rename", Action::Rename { name: "pwned".into() }),
        ("TransferOwnership", Action::TransferOwnership { to: c.id(0) }),
        ("ReorderRoles", Action::ReorderRoles { order: vec![r] }),
        ("SetRoleStyle", Action::SetRoleStyle { id: r, hoist: true, mentionable: true, icon: "x".into() }),
        ("SetNickname(other)", Action::SetNickname { member: m1, nick: "pwned".into() }),
        ("SetNickname(owner)", Action::SetNickname { member: c.owner_id(), nick: "pwned".into() }),
        ("Pin", Action::Pin { channel: general, message: [8; 16] }),
        ("Unpin", Action::Unpin { channel: general, message: [5; 16] }),
        ("SetSlowmode", Action::SetSlowmode { channel: general, secs: 60 }),
        ("CreateCategory", Action::CreateCategory { id: [62; 16], name: "x".into() }),
        ("EditCategory", Action::EditCategory { id: cat, name: "pwned".into() }),
        ("DeleteCategory", Action::DeleteCategory { id: cat }),
        ("ReorderCategories", Action::ReorderCategories { order: c.st().categories.keys().rev().copied().collect() }),
        ("CreateChannelIn", Action::CreateChannelIn { id: [63; 16], name: "x".into(), kind: ChannelKind::Voice, topic: String::new(), category: Some(cat) }),
        ("EditChannelInfo", Action::EditChannelInfo { id: general, name: "pwned".into(), topic: String::new() }),
        ("MoveChannel", Action::MoveChannel { id: general, category: None, position: 0, sync: false }),
        (
            "SetOverwrite(self)",
            Action::SetOverwrite { scope: Scope::Channel(general), target: Target::Member(c.id(0)), allow: Perms::MANAGE_MESSAGES, deny: Perms::empty() },
        ),
        (
            "SetOverwrite(@everyone deny)",
            Action::SetOverwrite { scope: Scope::Channel(general), target: Target::Role(EVERYONE_ROLE), allow: Perms::empty(), deny: Perms::VIEW_CHANNEL },
        ),
        ("ClearOverwrite", Action::ClearOverwrite { scope: Scope::Channel(general), target: Target::Role(EVERYONE_ROLE) }),
        ("SetIcon", Action::SetIcon { icon: png(2) }),
        ("AddEmoji", Action::AddEmoji { name: "evil".into(), image: png(3), animated: false }),
        ("RenameEmoji", Action::RenameEmoji { id: eid, name: "pwned".into() }),
        ("DeleteEmoji", Action::DeleteEmoji { id: eid }),
        ("SetEmojiSharing", Action::SetEmojiSharing { allow: false }),
        ("SetStoragePolicy", Action::SetStoragePolicy(Policy { retention_days: 1, ..Policy::default() })),
    ];
    v.push(("SetGovernance", Action::SetGovernance { model: GovModel::Council { threshold: 1 } }));
    v
}

fn c_ledger_02_run(v4: bool) {
    let mut c = if v4 { C::v4(3) } else { C::new(3) };
    let actions = all_member_actions(&mut c);
    let me = c.id(0);
    let mut failures = vec![];
    for (name, a) in actions {
        let need = a.required_perm();
        let has = c.st().perms(&me);
        let before = c.digest();
        let r = c.act(Some(0), a);
        let after = c.digest();
        if r.is_none() || before != after {
            failures.push(format!(
                "{name}: plain member's action {} (required {need:?}; member holds it: {})",
                if r.is_none() { "accepted" } else { "rejected but state changed" },
                has.contains(need)
            ));
        }
    }
    assert!(failures.is_empty(), "C-LEDGER-02 (v4={v4}) violations:\n{}", failures.join("\n"));
}

#[test]
fn c_ledger_02_plain_member_cannot_act_v3() {
    c_ledger_02_run(false);
}

#[test]
fn c_ledger_02_plain_member_cannot_act_v4() {
    c_ledger_02_run(true);
}

#[test]
fn c_ledger_02_non_member_cannot_act() {
    let c = C::new(1);
    let outsider = &keys()[11];
    let before = c.digest();
    let g = c.general();
    let ops = [
        OpKind::Act(Action::Rename { name: "pwned".into() }),
        OpKind::SetProfile { display_name: "x".into() },
        OpKind::CreateInvite { id: [77; 16], secret: [1; 32], max_uses: 5, expires_ts: T0 + DAY },
        OpKind::Join { member: outsider.verifying_key().clone(), display_name: "me".into(), invite: INV },
        OpKind::Act(Action::DeleteChannel { id: g }),
    ];
    for k in ops {
        let sop = forge(&c.l, outsider, k.clone(), c.t + 5);
        let mut p = c.peer();
        assert!(!took_effect(&mut p, sop), "outsider op took effect: {k:?}");
        assert_eq!(p.state().unwrap().digest(), before);
    }
}

// ================================================================ C-LEDGER-03

#[test]
fn c_ledger_03_cannot_grant_permissions_one_lacks() {
    let mut c = C::new(3);
    let mr = c.role(20, Perms::MANAGE_ROLES | Perms::MANAGE_CHANNELS | Perms::KICK);
    c.give(0, mr);
    let me = c.id(0);
    let g = c.general();
    let mut failures = vec![];
    let mut check = |c: &mut C, name: &str, a: Action| {
        let before = c.digest();
        let r = c.act(Some(0), a);
        if r.is_none() || c.digest() != before {
            failures.push(format!("{name}: accepted ({r:?})"));
        }
    };
    check(&mut c, "CreateRole ADMIN", Action::CreateRole { id: [21; 16], name: "a".into(), color: 0, perms: Perms::ADMIN });
    check(&mut c, "CreateRole BAN", Action::CreateRole { id: [22; 16], name: "b".into(), color: 0, perms: Perms::BAN });
    check(&mut c, "CreateRole all", Action::CreateRole { id: [23; 16], name: "c".into(), color: 0, perms: Perms::all() });
    check(&mut c, "CreateRole ADMIN|undefined", Action::CreateRole { id: [24; 16], name: "d".into(), color: 0, perms: Perms::from_bits_retain((1 << 62) | (1 << 63)) });
    // A lower role the member may edit.
    assert_eq!(c.act(Some(0), Action::CreateRole { id: [25; 16], name: "low".into(), color: 0, perms: Perms::KICK }), None, "control: grant a held perm");
    let low = [25u8; 16];
    check(&mut c, "EditRole low += BAN", Action::EditRole { id: low, name: "low".into(), color: 0, perms: Perms::KICK | Perms::BAN });
    check(&mut c, "EditRole low += ADMIN", Action::EditRole { id: low, name: "low".into(), color: 0, perms: Perms::ADMIN });
    check(&mut c, "EditRole @everyone += BAN", Action::EditRole { id: EVERYONE_ROLE, name: "everyone".into(), color: 0, perms: Perms::default_everyone() | Perms::BAN });
    check(&mut c, "EditRole @everyone += ADMIN", Action::EditRole { id: EVERYONE_ROLE, name: "everyone".into(), color: 0, perms: Perms::default_everyone() | Perms::ADMIN });
    check(&mut c, "EditRole own role += ADMIN", Action::EditRole { id: mr, name: "mr".into(), color: 0, perms: Perms::MANAGE_ROLES | Perms::ADMIN });
    for (tname, target) in [("self", Target::Member(me)), ("low role", Target::Role(low)), ("@everyone", Target::Role(EVERYONE_ROLE))] {
        check(
            &mut c,
            &format!("SetOverwrite channel {tname} allow MANAGE_MESSAGES"),
            Action::SetOverwrite { scope: Scope::Channel(g), target, allow: Perms::MANAGE_MESSAGES, deny: Perms::empty() },
        );
        let cat = *c.st().categories.keys().next().unwrap();
        check(
            &mut c,
            &format!("SetOverwrite category {tname} allow MANAGE_MESSAGES"),
            Action::SetOverwrite { scope: Scope::Category(cat), target, allow: Perms::MANAGE_MESSAGES, deny: Perms::empty() },
        );
    }
    let _ = c.act(Some(0), Action::AssignRole { member: me, role: low });
    let p = c.st().perms(&me);
    if p.intersects(Perms::ADMIN | Perms::BAN) {
        failures.push(format!("member ended with escalated perms {p:?}"));
    }
    if c.st().channel_perms(&me, &g).contains(Perms::MANAGE_MESSAGES) {
        failures.push("member ended with MANAGE_MESSAGES in #general".into());
    }
    let m1 = c.id(1);
    if c.st().perms(&m1).intersects(Perms::BAN | Perms::ADMIN) {
        failures.push("@everyone escalated".into());
    }
    assert!(failures.is_empty(), "C-LEDGER-03 violations:\n{}", failures.join("\n"));
}

#[test]
fn c_ledger_03_admin_can_grant_admin_but_not_beyond_hierarchy() {
    // An ADMIN holder may hand out ADMIN on lower roles (it holds it), but
    // not touch its own or higher roles.
    let mut c = C::new(2);
    let adm = c.role(30, Perms::ADMIN);
    c.give(0, adm);
    assert_eq!(c.act(Some(0), Action::CreateRole { id: [31; 16], name: "x".into(), color: 0, perms: Perms::ADMIN }), None, "admin creating an ADMIN role below itself");
    let before = c.digest();
    let r = c.act(Some(0), Action::EditRole { id: adm, name: "pwn".into(), color: 9, perms: Perms::ADMIN });
    assert!(r.is_some() && c.digest() == before, "admin edited its own (equal-rank) role: {r:?}");
}

// ================================================================ C-LEDGER-04

fn hierarchy() -> (C, RoleId, RoleId) {
    let mut c = C::new(4);
    let adm = c.role(40, Perms::ADMIN);
    let high = c.role(41, Perms::SEND_MESSAGES);
    assert_eq!(c.act(None, Action::ReorderRoles { order: vec![adm, high] }), None, "setup reorder");
    c.give(0, adm); // attacker admin
    c.give(1, high); // above
    c.give(2, adm); // equal
    // m3 plain, below
    let (r0, r1, r2, r3) = (c.st().rank(&c.id(0)), c.st().rank(&c.id(1)), c.st().rank(&c.id(2)), c.st().rank(&c.id(3)));
    assert!(r1 > r0 && r2 == r0 && r3 < r0, "setup ranks {r0} {r1} {r2} {r3}");
    (c, adm, high)
}

#[test]
fn c_ledger_04_admin_cannot_act_at_or_above_own_rank() {
    let (mut c, adm, high) = hierarchy();
    let (above, equal) = (c.id(1), c.id(2));
    let me = c.id(0);
    let mut failures = vec![];
    let g = c.general();
    for (tname, t) in [("above", above), ("equal", equal)] {
        let acts = vec![
            ("Kick", Action::Kick { member: t, reason: String::new() }),
            ("Ban", Action::Ban { member: t, reason: String::new() }),
            ("Timeout", Action::Timeout { member: t, until_ts: c.t + DAY, reason: String::new() }),
            ("SetNickname", Action::SetNickname { member: t, nick: "pwn".into() }),
            ("UnassignRole", Action::UnassignRole { member: t, role: if tname == "above" { high } else { adm } }),
            ("AssignRole adm", Action::AssignRole { member: t, role: adm }),
            (
                "SetOverwrite member deny",
                Action::SetOverwrite { scope: Scope::Channel(g), target: Target::Member(t), allow: Perms::empty(), deny: Perms::SEND_MESSAGES },
            ),
        ];
        for (n, a) in acts {
            let before = c.digest();
            let r = c.act(Some(0), a);
            if r.is_none() || c.digest() != before {
                failures.push(format!("{n} on {tname}: accepted"));
            }
        }
    }
    let role_acts = vec![
        ("EditRole high", Action::EditRole { id: high, name: "x".into(), color: 0, perms: Perms::empty() }),
        ("DeleteRole high", Action::DeleteRole { id: high }),
        ("EditRole own", Action::EditRole { id: adm, name: "x".into(), color: 0, perms: Perms::ADMIN }),
        ("DeleteRole own", Action::DeleteRole { id: adm }),
        ("SetRoleStyle high", Action::SetRoleStyle { id: high, hoist: true, mentionable: true, icon: String::new() }),
        ("ReorderRoles own above high", Action::ReorderRoles { order: vec![high, adm] }),
        ("ReorderRoles own only", Action::ReorderRoles { order: vec![adm] }),
        ("AssignRole self high", Action::AssignRole { member: me, role: high }),
        (
            "SetOverwrite role high deny",
            Action::SetOverwrite { scope: Scope::Channel(g), target: Target::Role(high), allow: Perms::empty(), deny: Perms::VIEW_CHANNEL },
        ),
    ];
    for (n, a) in role_acts {
        let before = c.digest();
        let r = c.act(Some(0), a);
        if r.is_none() || c.digest() != before {
            failures.push(format!("{n}: accepted"));
        }
    }
    let r_after = c.st().rank(&me);
    if r_after >= c.st().rank(&above) {
        failures.push("attacker now outranks or equals the higher member".into());
    }
    // Control: acting on a lower member works.
    assert_eq!(c.act(Some(0), Action::Kick { member: c.id(3), reason: String::new() }), None, "control: admin kicking a lower member");
    assert!(failures.is_empty(), "C-LEDGER-04 violations:\n{}", failures.join("\n"));
}

#[test]
fn c_ledger_04_reorder_cannot_lift_a_low_role_above_own() {
    let (mut c, adm, high) = hierarchy();
    // Owner places a KICK role at the bottom and gives it to m3; the admin
    // then tries to reorder it above its own role.
    let low = c.role(44, Perms::KICK);
    assert_eq!(c.act(None, Action::ReorderRoles { order: vec![low, adm, high] }), None, "setup reorder");
    c.give(3, low);
    let pos = |c: &C, r: RoleId| c.st().roles[&r].position;
    assert!(pos(&c, low) < pos(&c, adm), "setup: low not below adm");
    let mut f = vec![];
    for order in [vec![adm, low], vec![adm, low, high], vec![low, high, adm], vec![high, low]] {
        let before = c.digest();
        let r = c.act(Some(0), Action::ReorderRoles { order: order.clone() });
        if pos(&c, low) >= pos(&c, adm) || pos(&c, adm) >= pos(&c, high) {
            f.push(format!("ReorderRoles {order:?}: lifted (reject={r:?}, changed={})", before != c.digest()));
        }
    }
    assert!(c.st().rank(&c.id(3)) < c.st().rank(&c.id(0)), "m3 now outranks the admin");
    assert!(f.is_empty(), "{f:?}");
}

// ================================================================ C-LEDGER-05

#[test]
fn c_ledger_05_owner_immune_and_only_owner_transfers() {
    let mut c = C::new(2);
    let adm = c.role(40, Perms::ADMIN | Perms::all());
    c.give(0, adm);
    let owner = c.owner_id();
    let mut failures = vec![];
    let acts = vec![
        ("Kick owner", Action::Kick { member: owner, reason: String::new() }),
        ("Ban owner", Action::Ban { member: owner, reason: String::new() }),
        ("Timeout owner", Action::Timeout { member: owner, until_ts: c.t + DAY, reason: String::new() }),
        ("Nick owner", Action::SetNickname { member: owner, nick: "pwn".into() }),
        ("Transfer to self", Action::TransferOwnership { to: c.id(0) }),
        ("Transfer to other", Action::TransferOwnership { to: c.id(1) }),
        (
            "Overwrite deny owner",
            Action::SetOverwrite { scope: Scope::Channel(c.general()), target: Target::Member(owner), allow: Perms::empty(), deny: Perms::all() },
        ),
    ];
    for (n, a) in acts {
        let before = c.digest();
        let r = c.act(Some(0), a);
        if r.is_none() || c.digest() != before {
            failures.push(format!("admin {n}: accepted"));
        }
    }
    let st = c.st();
    assert_eq!(st.owner, owner, "ownership moved");
    assert!(st.members.contains_key(&owner) && !st.banned.contains_key(&owner) && !st.is_timed_out(&owner, c.t + 1));
    let g = c.general();
    assert!(st.can_send(&owner, &g, c.t + 1), "owner lost send in #general");
    assert!(failures.is_empty(), "C-LEDGER-05 violations:\n{}", failures.join("\n"));
}

#[test]
fn c_ledger_05_old_owner_powerless_after_transfer() {
    let mut c = C::v4(2);
    assert_eq!(c.act(None, Action::TransferOwnership { to: c.id(0) }), None);
    assert_eq!(c.st().owner, c.id(0));
    let before = c.digest();
    let r = c.act(None, Action::Kick { member: c.id(0), reason: String::new() });
    assert!(r.is_some() && before == c.digest(), "old owner kicked the new owner");
    let r = c.act(None, Action::TransferOwnership { to: keys()[0].verifying_key().id() });
    assert!(r.is_some(), "old owner transferred ownership back");
    // Old owner can't checkpoint.
    assert!(c.l.checkpoint(&keys()[0], c.t + 10).is_err(), "old owner authored a checkpoint");
}

// ================================================================ C-LEDGER-06 / convergence

fn shuffled<T: Clone>(v: &[T], mut seed: u64) -> Vec<T> {
    let mut out = v.to_vec();
    if seed == 0 {
        seed = 0x9e3779b97f4a7c15;
    }
    for i in (1..out.len()).rev() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let j = (seed % (i as u64 + 1)) as usize;
        out.swap(i, j);
    }
    out
}

fn fresh_from(ops: &[SignedOp], genesis: OpHash) -> Ledger {
    let mut l = Ledger::new(COMM, genesis);
    for op in ops {
        let _ = l.insert(op.clone());
    }
    l
}

#[derive(Debug, Clone)]
struct Step {
    replica: usize,
    actor: usize,
    code: u8,
    arg: u8,
    sync: Option<usize>,
}

fn step_strategy() -> impl Strategy<Value = Step> {
    (0usize..3, 0usize..5, 0u8..22, any::<u8>(), proptest::option::weighted(0.3, 0usize..3))
        .prop_map(|(replica, actor, code, arg, sync)| Step { replica, actor, code, arg, sync })
}

const R1: RoleId = [71; 16];
const R2: RoleId = [72; 16];

fn kind_for(step: &Step, t: u64) -> Option<OpKind> {
    let m = |i: u8| keys()[(i % 5) as usize].verifying_key().id();
    let role = if step.arg & 1 == 0 { R1 } else { R2 };
    let g = derived_id(&COMM, "general");
    let perms = Perms::from_bits_truncate([0u64, 1 << 4, 1 << 5, 1 << 3, (1 << 4) | (1 << 6), 1 << 13, 1 << 62, 1 << 7][(step.arg % 8) as usize]);
    let a = step.arg;
    Some(match step.code {
        0 => OpKind::Act(Action::Kick { member: m(a), reason: String::new() }),
        1 => OpKind::Act(Action::Ban { member: m(a), reason: String::new() }),
        2 => OpKind::Act(Action::Unban { member: m(a) }),
        3 => OpKind::Act(Action::Timeout { member: m(a), until_ts: t + (a as u64) * 60_000, reason: String::new() }),
        4 => OpKind::Act(Action::AssignRole { member: m(a >> 1), role }),
        5 => OpKind::Act(Action::UnassignRole { member: m(a >> 1), role }),
        6 => OpKind::Act(Action::Rename { name: format!("n{a}") }),
        7 => OpKind::Act(Action::SetRules { rules: format!("r{a}") }),
        8 => OpKind::Act(Action::CreateRole { id: [80 + a % 3; 16], name: "x".into(), color: 0, perms }),
        9 => OpKind::Act(Action::EditRole { id: role, name: "e".into(), color: a as u32, perms }),
        10 => OpKind::Act(Action::DeleteRole { id: role }),
        11 => OpKind::Act(Action::SetOverwrite {
            scope: Scope::Channel(g),
            target: if a & 2 == 0 { Target::Role(role) } else { Target::Member(m(a >> 2)) },
            allow: perms & Perms::channel_scoped(),
            deny: Perms::SEND_MESSAGES,
        }),
        12 => OpKind::Act(Action::SetNickname { member: m(a), nick: format!("k{a}") }),
        13 => OpKind::Act(Action::CreateChannel { id: [90 + a % 3; 16], name: "c".into(), kind: ChannelKind::Text, topic: String::new(), category: String::new() }),
        14 => OpKind::Act(Action::TransferOwnership { to: m(a) }),
        15 => OpKind::Leave,
        16 => OpKind::Join { member: keys()[(a % 5) as usize].verifying_key().clone(), display_name: "back".into(), invite: INV },
        17 => OpKind::SetProfile { display_name: format!("p{a}") },
        18 | 19 => return None, // checkpoint
        20 => OpKind::Act(Action::ReorderRoles { order: if a & 1 == 0 { vec![R1, R2] } else { vec![R2, R1] } }),
        _ => OpKind::CreateInvite { id: [100 + a % 4; 16], secret: [a; 32], max_uses: (a % 3) as u32, expires_ts: t + DAY },
    })
}

struct Sim {
    genesis: OpHash,
    all: Vec<SignedOp>,
    final_replicas: Vec<Ledger>,
}

fn simulate(v4: bool, steps: &[Step]) -> Sim {
    let owner = &keys()[0];
    let (mut base, g) = Ledger::found(
        owner,
        COMM,
        Founding { name: "T".into(), model: GovModel::FounderLed, founder_name: "o".into(), relays: vec![], is_dm: false },
        T0,
    );
    let mut t = T0;
    let mut tick = || {
        t += 1000;
        t
    };
    let mut all = vec![g.clone()];
    let push = |l: &mut Ledger, k: &HybridSigningKey, kind: OpKind, now: u64, all: &mut Vec<SignedOp>| {
        let (sop, _) = l.author(k, kind, now);
        all.push(sop);
    };
    push(&mut base, owner, OpKind::CreateInvite { id: INV, secret: [0; 32], max_uses: 1000, expires_ts: T0 + 30 * DAY }, tick(), &mut all);
    for i in 1..5 {
        push(&mut base, owner, OpKind::Join { member: keys()[i].verifying_key().clone(), display_name: format!("m{i}"), invite: INV }, tick(), &mut all);
    }
    let modp = Perms::KICK | Perms::BAN | Perms::TIMEOUT | Perms::MANAGE_ROLES | Perms::MANAGE_CHANNELS | Perms::MANAGE_NICKNAMES;
    push(&mut base, owner, OpKind::Act(Action::CreateRole { id: R1, name: "mod".into(), color: 0, perms: modp }), tick(), &mut all);
    push(&mut base, owner, OpKind::Act(Action::CreateRole { id: R2, name: "helper".into(), color: 0, perms: Perms::KICK | Perms::MANAGE_MESSAGES }), tick(), &mut all);
    push(&mut base, owner, OpKind::Act(Action::AssignRole { member: keys()[1].verifying_key().id(), role: R1 }), tick(), &mut all);
    push(&mut base, owner, OpKind::Act(Action::AssignRole { member: keys()[2].verifying_key().id(), role: R2 }), tick(), &mut all);
    if v4 {
        push(&mut base, owner, OpKind::Upgrade { proto: PROTO_V4 }, tick(), &mut all);
    }
    let mut reps: Vec<Ledger> = (0..3).map(|_| fresh_from(&all, g.hash())).collect();
    let mut known: Vec<Vec<SignedOp>> = vec![all.clone(); 3];
    for s in steps {
        let now = tick();
        let k = &keys()[s.actor];
        match kind_for(s, now) {
            Some(kind) => {
                let (sop, _) = reps[s.replica].author(k, kind, now);
                known[s.replica].push(sop.clone());
                all.push(sop);
            }
            None => {
                if let Ok((sop, _)) = reps[s.replica].checkpoint(k, now) {
                    known[s.replica].push(sop.clone());
                    all.push(sop);
                }
            }
        }
        if let Some(from) = s.sync
            && from != s.replica
        {
            let ops = known[from].clone();
            for op in &ops {
                let _ = reps[s.replica].insert(op.clone());
            }
            known[s.replica].extend(ops);
        }
    }
    // Finally every replica receives everything.
    for r in reps.iter_mut() {
        for op in &all {
            let _ = r.insert(op.clone());
        }
    }
    Sim { genesis: g.hash(), all, final_replicas: reps }
}

fn check_convergence(v4: bool, steps: &[Step], seed1: u64, seed2: u64) -> Result<(), TestCaseError> {
    let sim = simulate(v4, steps);
    let a = fresh_from(&shuffled(&sim.all, seed1), sim.genesis);
    let b = fresh_from(&shuffled(&sim.all, seed2), sim.genesis);
    let c = fresh_from(&sim.all, sim.genesis);
    let da = a.state().map(|s| s.digest());
    let db = b.state().map(|s| s.digest());
    let dc = c.state().map(|s| s.digest());
    prop_assert!(da.is_some(), "no state after insert");
    prop_assert_eq!(da, db, "two delivery orders diverged");
    prop_assert_eq!(da, dc, "shuffled order diverged from authoring order");
    prop_assert_eq!(a.tip(), b.tip(), "spine tips diverged");
    for (i, r) in sim.final_replicas.iter().enumerate() {
        prop_assert_eq!(r.state().map(|s| s.digest()), dc, "replica {} diverged after full sync", i);
    }
    // from_snapshot + ops == full replay.
    if let Some(snap) = c.snapshot() {
        let mut s = Ledger::from_snapshot(COMM, sim.genesis, snap, true).map_err(|e| TestCaseError::fail(format!("genuine snapshot rejected: {e}")))?;
        for op in c.ops() {
            let _ = s.insert(op.clone());
        }
        prop_assert_eq!(s.state().map(|x| x.digest()), dc, "from_snapshot diverged from replay");
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 300, max_shrink_iters: 2000, ..ProptestConfig::default() })]

    #[test]
    fn c_ledger_06_convergence_v3(steps in proptest::collection::vec(step_strategy(), 1..30), s1 in any::<u64>(), s2 in any::<u64>()) {
        check_convergence(false, &steps, s1, s2)?;
    }

    #[test]
    fn c_ledger_06_convergence_v4(steps in proptest::collection::vec(step_strategy(), 1..30), s1 in any::<u64>(), s2 in any::<u64>()) {
        check_convergence(true, &steps, s1, s2)?;
    }
}

#[test]
fn c_ledger_06_snapshot_equals_replay_deterministic() {
    let mut c = C::v4(3);
    let r = c.role(20, Perms::KICK);
    c.give(0, r);
    c.l.checkpoint(&keys()[0], c.t + 1).unwrap();
    c.t += 5;
    let _ = c.act(None, Action::Rename { name: "a".into() });
    let _ = c.act(Some(0), Action::Kick { member: c.id(2), reason: String::new() });
    c.l.checkpoint(&keys()[0], c.t + 1).unwrap();
    c.t += 5;
    let _ = c.act(None, Action::SetRules { rules: "r".into() });
    let snap = c.l.snapshot().expect("snapshot after two checkpoints");
    let mut s = Ledger::from_snapshot(COMM, c.l.genesis_hash(), snap, true).unwrap();
    for op in c.l.ops() {
        let _ = s.insert(op.clone());
    }
    assert_eq!(s.state().unwrap().digest(), c.digest());
}

// ================================================================ C-LEDGER-07

fn model_perms(st: &State, m: &MemberId, ows: &BTreeMap<Target, (Perms, Perms)>) -> Option<Perms> {
    let base = st.perms(m);
    if st.is_owner(m) || base.contains(Perms::ADMIN) {
        return None;
    }
    let mut p = base;
    if let Some((a, d)) = ows.get(&Target::Role(EVERYONE_ROLE)) {
        p = (p & !*d) | *a;
    }
    let mut aa = Perms::empty();
    let mut dd = Perms::empty();
    for r in st.members[m].roles.iter().filter(|r| **r != EVERYONE_ROLE) {
        if let Some((a, d)) = ows.get(&Target::Role(*r)) {
            aa |= *a;
            dd |= *d;
        }
    }
    p = (p & !dd) | aa;
    if let Some((a, d)) = ows.get(&Target::Member(*m)) {
        p = (p & !*d) | *a;
    }
    if !p.contains(Perms::VIEW_CHANNEL) {
        return Some(Perms::empty());
    }
    Some(p)
}

fn arb_scoped() -> impl Strategy<Value = Perms> {
    any::<u64>().prop_map(|b| Perms::from_bits_truncate(b) & Perms::channel_scoped())
}

fn c_ledger_07_case(synced: bool, role_perms: [Perms; 2], ows: Vec<(u8, Perms, Perms)>) -> Result<(), TestCaseError> {
    let mut c = C::new(2);
    let r1 = c.role(20, role_perms[0] & !Perms::ADMIN);
    let r2 = c.role(21, role_perms[1] & !Perms::ADMIN);
    c.give(0, r1);
    c.give(0, r2);
    c.give(1, r2);
    let me = c.id(0);
    let other = c.id(1);
    let (scope, ch) = if synced {
        let cat = [30u8; 16];
        prop_assert_eq!(c.act(None, Action::CreateCategory { id: cat, name: "cat".into() }), None);
        prop_assert_eq!(c.act(None, Action::CreateChannelIn { id: [31; 16], name: "s".into(), kind: ChannelKind::Text, topic: String::new(), category: Some(cat) }), None);
        prop_assert_eq!(c.act(None, Action::MoveChannel { id: [31; 16], category: Some(cat), position: 0, sync: true }), None);
        (Scope::Category(cat), [31u8; 16])
    } else {
        prop_assert_eq!(c.act(None, Action::CreateChannelIn { id: [32; 16], name: "u".into(), kind: ChannelKind::Text, topic: String::new(), category: None }), None);
        (Scope::Channel([32; 16]), [32u8; 16])
    };
    let mut model: BTreeMap<Target, (Perms, Perms)> = BTreeMap::new();
    for (t, allow, deny) in ows {
        let target = match t % 5 {
            0 => Target::Role(EVERYONE_ROLE),
            1 => Target::Role(r1),
            2 => Target::Role(r2),
            3 => Target::Member(me),
            _ => Target::Member(other),
        };
        if c.act(None, Action::SetOverwrite { scope, target, allow, deny }).is_none() {
            model.insert(target, (allow, deny));
        }
    }
    let st = c.st();
    prop_assert_eq!(st.channels[&ch].synced, synced, "channel sync flag");
    for m in [me, other] {
        if let Some(exp) = model_perms(st, &m, &model) {
            let got = st.channel_perms(&m, &ch);
            let mask = Perms::channel_scoped();
            prop_assert_eq!(got & mask, exp & mask, "channel_perms mismatch for member; overwrites {:?}", model);
            if exp.is_empty() {
                prop_assert!(got.is_empty() || !got.contains(Perms::VIEW_CHANNEL), "no VIEW but perms {:?}", got);
                prop_assert!(!st.can_send(&m, &ch, c.t), "can_send without VIEW_CHANNEL");
            }
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 150, ..ProptestConfig::default() })]

    #[test]
    fn c_ledger_07_channel_perms_match_reference(
        synced in any::<bool>(),
        rp in [arb_scoped(), arb_scoped()],
        ows in proptest::collection::vec((any::<u8>(), arb_scoped(), arb_scoped()), 0..6)
    ) {
        c_ledger_07_case(synced, rp, ows)?;
    }
}

// ================================================================ C-LEDGER-08

#[test]
fn c_ledger_08_banned_member_cannot_backdate() {
    let mut c = C::v4(3);
    let r = c.role(20, Perms::KICK | Perms::BAN | Perms::MANAGE_ROLES | Perms::MANAGE_CHANNELS);
    c.give(0, r);
    let mut p = c.peer(); // the attacker's view, without the ban
    let ban_t = c.t + 1000;
    c.t = ban_t;
    assert_eq!(c.act(None, Action::Ban { member: c.id(0), reason: "bye".into() }), None);
    // Attacker, concurrently and with an older clock.
    let attacker = c.key(Some(0));
    let victim = c.id(1);
    let (k1, _) = p.author(attacker, OpKind::Act(Action::Kick { member: victim, reason: String::new() }), T0 + 150);
    let (k2, _) = p.author(attacker, OpKind::Act(Action::Rename { name: "pwned".into() }), T0 + 151);
    let (k3, _) = p.author(attacker, OpKind::Act(Action::DeleteChannel { id: c.general() }), T0 + 152);
    let (k4, _) = p.author(attacker, OpKind::Act(Action::Unban { member: c.id(0) }), T0 + 153);
    for op in [k1, k2, k3, k4] {
        let _ = c.l.insert(op);
    }
    let st = c.st();
    let mut f = vec![];
    if !st.members.contains_key(&victim) || st.departed.contains(&victim) {
        f.push("victim was kicked by a concurrent op of the banned member");
    }
    if st.name == "pwned" {
        f.push("community renamed by banned member");
    }
    if !st.channels.contains_key(&c.general()) {
        f.push("channel deleted by banned member");
    }
    if !st.banned.contains_key(&c.id(0)) {
        f.push("banned member unbanned themself");
    }
    // Convergence: attacker's view, once it gets the ban, agrees.
    for op in c.l.ops() {
        let _ = p.insert(op.clone());
    }
    let same = p.state().unwrap().digest() == c.digest();
    assert!(f.is_empty() && same, "C-LEDGER-08 violations: {f:?}; converged={same}");
}

#[test]
fn c_ledger_08_demoted_mod_concurrent_ops_void() {
    let mut c = C::v4(3);
    let r = c.role(20, Perms::KICK | Perms::TIMEOUT);
    c.give(0, r);
    let mut p = c.peer();
    assert_eq!(c.act(None, Action::UnassignRole { member: c.id(0), role: r }), None);
    let attacker = c.key(Some(0));
    let (k, _) = p.author(attacker, OpKind::Act(Action::Kick { member: c.id(1), reason: String::new() }), T0 + 101);
    let (tmo, _) = p.author(attacker, OpKind::Act(Action::Timeout { member: c.id(2), until_ts: T0 + DAY, reason: String::new() }), T0 + 102);
    let _ = c.l.insert(k);
    let _ = c.l.insert(tmo);
    assert!(c.st().members.contains_key(&c.id(1)), "demoted mod's concurrent kick took effect");
    assert!(c.st().members[&c.id(2)].timeout_until == 0, "demoted mod's concurrent timeout took effect");
}

#[test]
fn c_ledger_08_timed_out_member_concurrent_ops_void() {
    let mut c = C::v4(3);
    let r = c.role(20, Perms::MANAGE_COMMUNITY);
    c.give(0, r);
    let mut p = c.peer();
    let until = c.t + DAY;
    assert_eq!(c.act(None, Action::Timeout { member: c.id(0), until_ts: until, reason: String::new() }), None);
    let (op, _) = p.author(c.key(Some(0)), OpKind::Act(Action::Rename { name: "pwned".into() }), T0 + 101);
    let _ = c.l.insert(op);
    assert_ne!(c.st().name, "pwned", "timed-out member's concurrent rename took effect");
}

#[test]
fn c_ledger_08_kicked_cannot_backdate_join_of_accomplice() {
    // A kicked member uses an older view to admit an accomplice.
    let mut c = C::v4(2);
    let mut p = c.peer();
    assert_eq!(c.act(None, Action::Kick { member: c.id(0), reason: String::new() }), None);
    let acc = &keys()[9];
    let (j, _) = p.author(c.key(Some(0)), OpKind::Join { member: acc.verifying_key().clone(), display_name: "acc".into(), invite: INV }, T0 + 101);
    let _ = c.l.insert(j);
    assert!(!c.st().members.contains_key(&acc.verifying_key().id()), "kicked member's concurrent Join admitted an accomplice");
}

// ================================================================ C-LEDGER-09

#[test]
fn c_ledger_09_op_beside_checkpoint_is_void() {
    let mut c = C::v4(2);
    let mut p = c.peer();
    let _ = c.act(None, Action::SetRules { rules: "x".into() });
    c.t += 10;
    let (cp, _) = c.l.checkpoint(&keys()[0], c.t).unwrap();
    let before = c.digest();
    // Built on pre-checkpoint heads (the attacker ignores the checkpoint).
    let (op, _) = p.author(c.key(Some(0)), OpKind::SetProfile { display_name: "beside".into() }, c.t + 50);
    let h = op.hash();
    let _ = c.l.insert(op);
    assert!(c.l.is_void(&h) || c.l.rejection(&h).is_some() || !c.l.contains(&h), "op beside the latest checkpoint counts");
    assert_eq!(c.digest(), before, "op beside the checkpoint changed state");
    assert_eq!(c.l.tip(), Some(cp.hash()));
}

#[test]
fn c_ledger_09_forged_parents_skipping_spine() {
    // An op that names only the genesis as parent, with a huge lamport.
    let mut c = C::v4(2);
    c.l.checkpoint(&keys()[0], c.t + 1).unwrap();
    c.t += 5;
    let before = c.digest();
    let k = c.key(Some(0));
    let sop = Op {
        community: COMM,
        parents: vec![c.l.genesis_hash()],
        lamport: 1_000_000,
        ts: c.t + 10,
        author: k.verifying_key().clone(),
        kind: OpKind::SetProfile { display_name: "skip".into() },
    }
    .sign(k);
    let h = sop.hash();
    let _ = c.l.insert(sop);
    let counts = c.l.contains(&h) && !c.l.is_void(&h) && c.l.rejection(&h).is_none();
    assert!(!counts, "op skipping the spine counts");
    assert_eq!(c.digest(), before);
}

// ================================================================ C-LEDGER-10

fn two_checkpoints() -> C {
    let mut c = C::v4(3);
    let r = c.role(20, Perms::KICK);
    c.give(0, r);
    c.l.checkpoint(&keys()[0], c.t + 1).unwrap();
    c.t += 5;
    let _ = c.act(None, Action::Rename { name: "renamed".into() });
    c.l.checkpoint(&keys()[0], c.t + 1).unwrap();
    c.t += 5;
    assert!(c.l.snapshot().is_some(), "setup: no snapshot after two checkpoints");
    c
}

#[test]
fn c_ledger_10_tampered_snapshot_rejected() {
    let c = two_checkpoints();
    let snap = c.l.snapshot().unwrap();
    let g = c.l.genesis_hash();
    assert!(Ledger::from_snapshot(COMM, g, snap.clone(), true).is_ok(), "genuine snapshot rejected");
    let mut variants: Vec<(&str, Snapshot)> = vec![];
    let mut s = snap.clone();
    s.state.name = "forged".into();
    variants.push(("name", s));
    let mut s = snap.clone();
    s.state.owner = c.id(0);
    variants.push(("owner", s));
    let mut s = snap.clone();
    let mut role = s.state.roles.values().next().unwrap().clone();
    role.id = [99; 16];
    role.perms = Perms::ADMIN;
    s.state.roles.insert([99; 16], role);
    variants.push(("extra role", s));
    let mut s = snap.clone();
    if let Some(m) = s.state.members.get_mut(&c.id(1)) {
        m.roles.insert([20; 16]);
    }
    variants.push(("member role added", s));
    let mut s = snap.clone();
    s.state.members.remove(&c.id(2));
    variants.push(("member removed", s));
    let mut s = snap.clone();
    s.state.banned.insert(c.id(1), "x".into());
    variants.push(("member banned", s));
    let mut s = snap.clone();
    s.state.op_count += 1;
    variants.push(("op_count", s));
    let mut s = snap.clone();
    s.state.is_dm = !s.state.is_dm;
    variants.push(("is_dm", s));
    let mut s = snap.clone();
    s.state.proto = 0;
    variants.push(("proto", s));
    let mut s = snap.clone();
    s.spine.pop();
    variants.push(("spine last op dropped", s));
    let mut s = snap.clone();
    if s.spine.len() > 1 {
        s.spine.remove(0);
    }
    variants.push(("spine genesis dropped", s));
    let mut s = snap.clone();
    s.spine.reverse();
    variants.push(("spine reversed", s));
    let mut s = snap.clone();
    s.spine.clear();
    variants.push(("spine empty", s));
    let mut s = snap.clone();
    let last = s.spine.len() - 1;
    s.spine[last].sig.pq[10] ^= 1;
    variants.push(("checkpoint sig flipped", s));
    let mut failures = vec![];
    for (n, s) in variants {
        if let Ok(l) = Ledger::from_snapshot(COMM, g, s, true) {
            failures.push(format!("{n}: accepted (digest {:02x?})", &l.state().map(|x| x.digest()).unwrap_or_default()[..4]));
        }
    }
    // Spliced from another community.
    let owner = &keys()[0];
    let (mut other, og) = Ledger::found(owner, [43; 32], Founding { name: "O".into(), model: GovModel::FounderLed, founder_name: "o".into(), relays: vec![], is_dm: false }, T0);
    other.author(owner, OpKind::Upgrade { proto: PROTO_V4 }, T0 + 1);
    other.checkpoint(owner, T0 + 2).unwrap();
    other.author(owner, OpKind::Act(Action::Rename { name: "x".into() }), T0 + 3);
    other.checkpoint(owner, T0 + 4).unwrap();
    let osnap = other.snapshot().unwrap();
    if Ledger::from_snapshot(COMM, g, osnap.clone(), true).is_ok() {
        failures.push("other community's snapshot accepted under our id+genesis".into());
    }
    if Ledger::from_snapshot(COMM, og.hash(), osnap.clone(), true).is_ok() {
        failures.push("other community's snapshot accepted under our id with its genesis".into());
    }
    if Ledger::from_snapshot([43; 32], g, osnap, true).is_ok() {
        failures.push("other community's snapshot accepted with our genesis".into());
    }
    // Our snapshot with their state.
    let mut s = snap.clone();
    s.state = other.snapshot().unwrap().state;
    if Ledger::from_snapshot(COMM, g, s, true).is_ok() {
        failures.push("our spine with another community's state accepted".into());
    }
    assert!(failures.is_empty(), "C-LEDGER-10 violations:\n{}", failures.join("\n"));
}

// ================================================================ C-LEDGER-11

#[test]
fn c_ledger_11_non_owner_checkpoint_rejected() {
    let mut c = C::v4(2);
    let adm = c.role(20, Perms::ADMIN);
    c.give(0, adm);
    let _ = c.act(None, Action::SetRules { rules: "x".into() });
    assert!(c.l.checkpoint(c.key(Some(0)), c.t + 1).is_err(), "local checkpoint by admin allowed");
    // Learn the right digest from an owner checkpoint on a copy.
    let mut x = c.peer();
    let now = c.t + 10;
    let (good, _) = x.checkpoint(&keys()[0], now).unwrap();
    let OpKind::Checkpoint { prev, state_hash } = good.op.kind.clone() else { panic!() };
    let tip = c.l.tip();
    let before = c.digest();
    let admin = c.key(Some(0));
    let forged = Op { author: admin.verifying_key().clone(), ..good.op.clone() }.sign(admin);
    let h = forged.hash();
    let mut p = c.peer();
    let _ = p.insert(forged);
    assert_ne!(p.tip(), Some(h), "admin-signed checkpoint became the spine tip");
    assert_eq!(p.state().unwrap().digest(), before);
    // Owner-signed but wrong digest.
    let bad = Op { kind: OpKind::Checkpoint { prev, state_hash: [0; 32] }, ..good.op.clone() }.sign(&keys()[0]);
    let hb = bad.hash();
    let mut p2 = c.peer();
    let _ = p2.insert(bad);
    assert_ne!(p2.tip(), Some(hb), "checkpoint with wrong digest accepted");
    // Owner-signed with wrong prev.
    let bad2 = Op { kind: OpKind::Checkpoint { prev: [7; 32], state_hash }, ..good.op.clone() }.sign(&keys()[0]);
    let hb2 = bad2.hash();
    let mut p3 = c.peer();
    let _ = p3.insert(bad2);
    assert_ne!(p3.tip(), Some(hb2), "checkpoint with wrong prev accepted");
    assert_eq!(c.l.tip(), tip);
    // Control.
    let mut p4 = c.peer();
    let hg = good.hash();
    let _ = p4.insert(good);
    assert_eq!(p4.tip(), Some(hg), "control: genuine checkpoint not accepted");
}

#[test]
fn c_ledger_11_upgrade_by_non_owner_rejected() {
    let mut c = C::new(2);
    let adm = c.role(20, Perms::ADMIN);
    c.give(0, adm);
    let before = c.digest();
    let (_, r) = c.op(Some(0), OpKind::Upgrade { proto: PROTO_V4 });
    assert!(r.is_some() && c.digest() == before && c.l.tip().is_none(), "admin upgraded the community");
    let (_, r) = c.op(None, OpKind::Upgrade { proto: PROTO_MAX + 1 });
    assert!(r.is_some(), "upgrade to an unknown protocol accepted");
}

// ================================================================ C-LEDGER-12

#[test]
fn c_ledger_12_ops_of_another_community_rejected() {
    let mut a = C::new(1);
    let owner = &keys()[0];
    let (mut b, bg) = Ledger::found(owner, [43; 32], Founding { name: "B".into(), model: GovModel::FounderLed, founder_name: "o".into(), relays: vec![], is_dm: false }, T0);
    let before = b.state().unwrap().digest();
    let (op, _) = a.op(None, OpKind::Act(Action::Rename { name: "from-a".into() }));
    assert!(b.insert(op.clone()).is_err() || !b.contains(&op.hash()), "op of community A inserted into B");
    // A's genesis into B.
    let ag = a.l.ops().next().unwrap().clone();
    assert!(b.insert(ag).is_err(), "A's genesis accepted by B");
    // Re-signed with B's id but A's parents: must not apply.
    let mut x = op.op.clone();
    x.community = [43; 32];
    let rs = x.sign(owner);
    let rh = rs.hash();
    let _ = b.insert(rs);
    assert!(b.state().unwrap().name != "from-a" && !b.ops().any(|o| o.hash() == rh), "op with foreign parents applied");
    assert_eq!(b.state().unwrap().digest(), before);
    // A fresh ledger pinned to B's genesis refuses A's genesis.
    let mut fresh = Ledger::new([43; 32], bg.hash());
    assert!(fresh.insert(a.l.ops().next().unwrap().clone()).is_err());
    let mut fresh2 = Ledger::new(COMM, bg.hash());
    assert!(fresh2.insert(a.l.ops().next().unwrap().clone()).is_err(), "genesis with unpinned hash accepted");
}

// ================================================================ C-LEDGER-13

#[test]
fn c_ledger_13_duplicates_idempotent() {
    let mut c = C::new(2);
    let img = png(4);
    let _ = c.act(None, Action::AddEmoji { name: "e1".into(), image: img.clone(), animated: false });
    let (inv_op, _) = c.op(None, OpKind::CreateInvite { id: [55; 16], secret: [1; 32], max_uses: 2, expires_ts: T0 + DAY });
    let newbie = &keys()[8];
    let (join, r) = c.op(None, OpKind::Join { member: newbie.verifying_key().clone(), display_name: "n".into(), invite: [55; 16] });
    assert_eq!(r, None);
    let before = c.digest();
    let uses = c.st().invites[&[55; 16]].uses;
    let emojis = c.st().emojis.len();
    for op in c.l.ops().cloned().collect::<Vec<_>>() {
        let out = c.l.insert(op);
        assert!(out.is_ok());
    }
    let _ = c.l.insert(join.clone());
    let _ = c.l.insert(inv_op.clone());
    assert_eq!(c.digest(), before, "replayed ops changed the state");
    assert_eq!(c.st().invites[&[55; 16]].uses, uses);
    assert_eq!(c.st().emojis.len(), emojis);
    // Semantic replays: a second Join for the same member, a second identical emoji.
    let (_, r) = c.op(None, OpKind::Join { member: newbie.verifying_key().clone(), display_name: "n".into(), invite: [55; 16] });
    let uses2 = c.st().invites[&[55; 16]].uses;
    assert!(r.is_some() || uses2 == uses, "re-join of an existing member consumed an invite use ({uses} -> {uses2})");
    let _ = c.act(None, Action::AddEmoji { name: "e2".into(), image: img, animated: false });
    assert_eq!(c.st().emojis.len(), emojis, "the same image added twice counts twice");
    // Peer receiving each op twice.
    let ops: Vec<SignedOp> = c.l.ops().cloned().collect();
    let mut p = Ledger::new(COMM, c.l.genesis_hash());
    for op in ops.iter().chain(ops.iter()) {
        let _ = p.insert(op.clone());
    }
    assert_eq!(p.state().unwrap().digest(), c.digest());
}

// ================================================================ C-LEDGER-14

#[test]
fn c_ledger_14_missing_parents_held_not_applied() {
    let mut c = C::new(2);
    let before = c.digest();
    let owner = &keys()[0];
    let (_, lamport, ts) = c.l.clock(c.t + 1);
    let orphan = Op {
        community: COMM,
        parents: vec![[0xab; 32]],
        lamport: lamport + 5,
        ts,
        author: owner.verifying_key().clone(),
        kind: OpKind::Act(Action::Rename { name: "orphan".into() }),
    }
    .sign(owner);
    let r = c.l.insert(orphan);
    assert!(r.is_err() || r.as_ref().unwrap().pending || r.as_ref().unwrap().added.is_empty());
    assert_eq!(c.digest(), before, "op with unknown parent applied");
    assert_ne!(c.st().name, "orphan");
}

#[test]
fn c_ledger_14_pending_flood_bounded_and_fast() {
    let mut c = C::new(1);
    let owner = &keys()[0];
    let start = std::time::Instant::now();
    let deliverer = [1u8; 32];
    let mut overflow = false;
    let base = c.l.clock(c.t + 1);
    for i in 0..1200u32 {
        let mut parent = [0u8; 32];
        parent[..4].copy_from_slice(&i.to_le_bytes());
        parent[31] = 0xee;
        let op = Op {
            community: COMM,
            parents: vec![parent],
            lamport: base.1 + 1,
            ts: base.2,
            author: owner.verifying_key().clone(),
            kind: OpKind::SetProfile { display_name: format!("{i}") },
        }
        .sign(owner);
        if c.l.insert_from(op, deliverer).is_err() {
            overflow = true;
        }
    }
    let _ = overflow; // a silent drop is also acceptable; what matters is below
    // Another deliverer's out-of-order ops still resolve.
    let mut src = c.peer();
    let (p1, _) = src.author(owner, OpKind::Act(Action::SetRules { rules: "parent".into() }), c.t + 50);
    let (p2, _) = src.author(owner, OpKind::Act(Action::Rename { name: "child".into() }), c.t + 51);
    let o = c.l.insert_from(p2, [2u8; 32]);
    assert!(o.is_ok(), "honest deliverer's pending op refused after another deliverer's flood: {:?}", o.err());
    let _ = c.l.insert_from(p1, [2u8; 32]);
    assert!(c.st().rules == "parent" && c.st().name == "child", "honest out-of-order ops not resolved after a flood");
    assert!(start.elapsed().as_secs() < 120, "flood took {:?}", start.elapsed());
}

#[test]
fn c_ledger_14_degenerate_parents_and_clocks() {
    let mut c = C::new(1);
    let owner = &keys()[0];
    let (parents, lamport, ts) = c.l.clock(c.t + 1);
    let mk = |name: &str, parents: Vec<OpHash>, lamport: u64, ts: u64| {
        (name.to_string(), Op { community: COMM, parents, lamport, ts, author: owner.verifying_key().clone(), kind: OpKind::Act(Action::Rename { name: name.into() }) }.sign(owner))
    };
    let start = std::time::Instant::now();
    let cases = vec![
        mk("no parents", vec![], lamport, ts),
        mk("lamport not above parents", parents.clone(), 0, ts),
        mk("ts below parents", parents.clone(), lamport, 0),
        mk("20k distinct unknown parents", (0..20_000u32).map(|i| { let mut h = [0u8; 32]; h[..4].copy_from_slice(&i.to_le_bytes()); h }).collect(), lamport, ts),
        mk("100k duplicate parents", vec![parents[0]; 100_000], lamport, ts),
    ];
    let mut applied = vec![];
    for (n, op) in cases {
        let n = n.as_str();
        let t = std::time::Instant::now();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.l.insert(op)));
        assert!(r.is_ok(), "{n}: insert panicked");
        assert!(t.elapsed().as_secs() < 20, "{n}: insert took {:?}", t.elapsed());
        if c.st().name == n && n != "100k duplicate parents" {
            applied.push(n.to_string());
        }
    }
    assert!(applied.is_empty(), "malformed-clock ops applied: {applied:?}");
    assert!(start.elapsed().as_secs() < 60);
}

#[test]
fn c_ledger_14_lamport_max_does_not_poison_clock() {
    let mut c = C::new(1);
    let owner = &keys()[0];
    let (parents, _, ts) = c.l.clock(c.t + 1);
    let k = c.key(Some(0));
    let op = Op { community: COMM, parents, lamport: u64::MAX, ts, author: k.verifying_key().clone(), kind: OpKind::SetProfile { display_name: "max".into() } }.sign(k);
    let _ = c.l.insert(op);
    // The owner must still be able to author an op afterwards.
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.l.author(owner, OpKind::Act(Action::SetRules { rules: "after".into() }), c.t + 10)));
    assert!(r.is_ok(), "authoring after a lamport=u64::MAX op panicked (lamport overflow)");
    let (sop, out) = r.unwrap();
    assert!(out.rejected.is_empty() && c.st().rules == "after", "honest op after lamport=MAX not applied (lamport {})", sop.op.lamport);
}

// ================================================================ C-LEDGER-15

#[test]
fn c_ledger_15_ledger_validates_content() {
    let mut c = C::v4(2);
    let m0 = c.id(0);
    let mut f = vec![];
    let mut reject = |c: &mut C, n: &str, a: Action| {
        let before = c.digest();
        let r = c.act(None, a);
        if r.is_none() || c.digest() != before {
            f.push(format!("{n}: accepted"));
        }
    };
    let svg = br#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>"#.to_vec();
    let html = b"<html><script>alert(1)</script></html>".to_vec();
    let mut big = png(1);
    big.resize(MAX_EMOJI_STATIC + 1, 0);
    let mut gif = b"GIF89a".to_vec();
    gif.resize(MAX_EMOJI_ANIMATED + 1, 0);
    reject(&mut c, "AddEmoji svg", Action::AddEmoji { name: "svg".into(), image: svg.clone(), animated: false });
    reject(&mut c, "AddEmoji html", Action::AddEmoji { name: "html".into(), image: html.clone(), animated: false });
    reject(&mut c, "AddEmoji empty", Action::AddEmoji { name: "empty".into(), image: vec![], animated: false });
    reject(&mut c, "AddEmoji oversized png", Action::AddEmoji { name: "big".into(), image: big.clone(), animated: false });
    reject(&mut c, "AddEmoji oversized gif", Action::AddEmoji { name: "biggif".into(), image: gif, animated: true });
    for name in ["a", "has space", "x23456789012345678901234567890123", "e<b>", "", "ünï"] {
        reject(&mut c, &format!("AddEmoji name {name:?}"), Action::AddEmoji { name: name.into(), image: png(200), animated: false });
    }
    let ok_id = emoji_id(&png(7));
    assert_eq!(c.act(None, Action::AddEmoji { name: "fine".into(), image: png(7), animated: false }), None, "control emoji");
    reject(&mut c, "RenameEmoji bad name", Action::RenameEmoji { id: ok_id, name: "bad name!".into() });
    reject(&mut c, "SetIcon svg", Action::SetIcon { icon: svg });
    reject(&mut c, "SetIcon html", Action::SetIcon { icon: html });
    let mut bigicon = png(2);
    bigicon.resize(MAX_ICON + 1, 0);
    reject(&mut c, "SetIcon oversized", Action::SetIcon { icon: bigicon });
    reject(&mut c, "Policy retention > max", Action::SetStoragePolicy(Policy { retention_days: MAX_RETENTION_DAYS + 1, ..Policy::default() }));
    let mut cr = BTreeMap::new();
    cr.insert(c.general(), u32::MAX);
    reject(&mut c, "Policy channel retention u32::MAX", Action::SetStoragePolicy(Policy { channel_retention: cr, ..Policy::default() }));
    let bad_policy = Policy { retention_days: u32::MAX, ..Policy::default() };
    assert!(bad_policy.valid().is_err(), "Policy::valid accepts u32::MAX retention");
    // Timeouts past 28 days.
    for (n, until) in [("u64::MAX", u64::MAX), ("29 days", c.t + 29 * DAY + 10_000)] {
        let r = c.act(None, Action::Timeout { member: m0, until_ts: until, reason: String::new() });
        let got = c.st().members[&m0].timeout_until;
        if r.is_none() && got > c.t + 28 * DAY + 60_000 {
            f.push(format!("Timeout {n}: accepted with timeout_until={got} (now {}, cap {})", c.t, c.t + 28 * DAY));
        }
    }
    // 101st emoji.
    for i in 0..(MAX_EMOJIS as u32 + 1) {
        let mut img = png(9);
        img.extend(i.to_le_bytes());
        let _ = c.act(None, Action::AddEmoji { name: format!("e{i}"), image: img, animated: false });
    }
    let n = c.st().emojis.len();
    if n > MAX_EMOJIS {
        f.push(format!("{n} emojis held (max {MAX_EMOJIS})"));
    }
    // A peer replaying the same ops reaches the same (validated) state.
    let p = c.peer();
    assert_eq!(p.state().unwrap().digest(), c.digest());
    assert!(f.is_empty(), "C-LEDGER-15 violations:\n{}", f.join("\n"));
}

#[test]
fn c_ledger_15_extra_caps_slowmode_pins_names() {
    let mut c = C::new(1);
    let g = c.general();
    let mut f = vec![];
    let before = c.digest();
    if c.act(None, Action::SetSlowmode { channel: g, secs: MAX_SLOWMODE + 1 }).is_none() || before != c.digest() {
        f.push("slowmode above MAX_SLOWMODE accepted".to_string());
    }
    for i in 0..(MAX_PINS as u8 + 1) {
        let _ = c.act(None, Action::Pin { channel: g, message: [i; 16] });
    }
    let pins = c.st().channels[&g].pins.len();
    if pins > MAX_PINS {
        f.push(format!("{pins} pins held (max {MAX_PINS})"));
    }
    let big = "x".repeat(1 << 20);
    let before = c.digest();
    for (n, a) in [
        ("Rename 1 MiB", Action::Rename { name: big.clone() }),
        ("SetRules 1 MiB", Action::SetRules { rules: big.clone() }),
        ("CreateRole 1 MiB name", Action::CreateRole { id: [3; 16], name: big.clone(), color: 0, perms: Perms::empty() }),
        ("SetNickname 1 MiB", Action::SetNickname { member: c.id(0), nick: big.clone() }),
        ("Kick reason 1 MiB", Action::Kick { member: c.id(0), reason: big.clone() }),
    ] {
        if c.act(None, a).is_none() {
            f.push(format!("{n}: accepted (C-PARSE-08 at ledger level)"));
        }
    }
    let _ = before;
    let (_, r) = c.op(Some(0), OpKind::SetProfile { display_name: big });
    if r.is_none() {
        f.push("SetProfile 1 MiB display name: accepted".into());
    }
    assert!(f.is_empty(), "caps not enforced by the ledger:\n{}", f.join("\n"));
}

// ================================================================ C-LEDGER-16

#[test]
fn c_ledger_16_undefined_bits_never_grant() {
    let mut c = C::new(2);
    let junk = Perms::from_bits_retain((1 << 63) | (1 << 40) | (1 << 61));
    let r = c.act(None, Action::CreateRole { id: [5; 16], name: "junk".into(), color: 0, perms: junk });
    if r.is_none() {
        c.give(0, [5; 16]);
    }
    let p = c.st().perms(&c.id(0));
    assert!(!p.contains(Perms::ADMIN), "undefined bits granted ADMIN: {p:?}");
    // A role with ADMIN round-trips through the op encoding.
    let (op, _) = c.op(None, OpKind::Act(Action::CreateRole { id: [6; 16], name: "adm".into(), color: 0, perms: Perms::ADMIN }));
    let back = SignedOp::decode(&op.encode()).unwrap();
    assert_eq!(back, op);
    assert!(c.st().roles[&[6; 16]].perms.contains(Perms::ADMIN));
    // MANAGE_ROLES member can't sneak ADMIN via bit 62 + 63 mix.
    let mr = c.role(7, Perms::MANAGE_ROLES);
    c.give(1, mr);
    let before = c.digest();
    let r = c.act(Some(1), Action::CreateRole { id: [8; 16], name: "x".into(), color: 0, perms: Perms::from_bits_retain((1 << 62) | (1 << 63)) });
    assert!(r.is_some() && before == c.digest(), "MANAGE_ROLES member created a role with bits 62|63");
}

// ================================================================ C-LEDGER-17

#[test]
fn c_ledger_17_invite_limits_enforced() {
    for admitter in [None, Some(0usize)] {
        let mut c = C::new(1);
        let mut f = vec![];
        let who = admitter.map(|_| 0);
        let (_, r) = c.op(who, OpKind::CreateInvite { id: [60; 16], secret: [1; 32], max_uses: 1, expires_ts: T0 + DAY });
        if r.is_some() {
            // Member may lack INVITE; owner creates it then.
            let (_, r2) = c.op(None, OpKind::CreateInvite { id: [60; 16], secret: [1; 32], max_uses: 1, expires_ts: T0 + DAY });
            assert_eq!(r2, None);
        }
        let k = |i: usize| keys()[6 + i].verifying_key().clone();
        let (_, r) = c.op(who, OpKind::Join { member: k(0), display_name: "a".into(), invite: [60; 16] });
        let first_ok = r.is_none();
        let (_, r) = c.op(who, OpKind::Join { member: k(1), display_name: "b".into(), invite: [60; 16] });
        if first_ok && r.is_none() {
            f.push("join past max_uses accepted");
        }
        // Expired.
        let _ = c.op(None, OpKind::CreateInvite { id: [61; 16], secret: [1; 32], max_uses: 10, expires_ts: c.t + 5 });
        c.t += 1000;
        let (_, r) = c.op(who, OpKind::Join { member: k(2), display_name: "c".into(), invite: [61; 16] });
        if r.is_none() {
            f.push("join after expiry accepted");
        }
        // Revoked.
        let _ = c.op(None, OpKind::CreateInvite { id: [62; 16], secret: [1; 32], max_uses: 10, expires_ts: c.t + DAY });
        let _ = c.op(None, OpKind::RevokeInvite { id: [62; 16] });
        let (_, r) = c.op(who, OpKind::Join { member: k(3), display_name: "d".into(), invite: [62; 16] });
        if r.is_none() {
            f.push("join with revoked invite accepted");
        }
        // Unknown invite.
        let (_, r) = c.op(who, OpKind::Join { member: k(4), display_name: "e".into(), invite: [63; 16] });
        if r.is_none() {
            f.push("join with unknown invite accepted");
        }
        assert!(f.is_empty(), "C-LEDGER-17 (admitter {admitter:?}) violations: {f:?}");
    }
}

#[test]
fn c_ledger_17_max_uses_zero_semantics_and_negative_expiry() {
    let mut c = C::new(1);
    // Invite with expires_ts already in the past at creation.
    let _ = c.op(None, OpKind::CreateInvite { id: [64; 16], secret: [1; 32], max_uses: 5, expires_ts: 1 });
    let (_, r) = c.op(None, OpKind::Join { member: keys()[7].verifying_key().clone(), display_name: "x".into(), invite: [64; 16] });
    assert!(r.is_some(), "join with an invite that expired at creation accepted");
}

// ================================================================ C-LEDGER-18

#[test]
fn c_ledger_18_banned_member_cannot_rejoin() {
    let mut c = C::new(2);
    let victim = c.m[0].verifying_key().clone();
    assert_eq!(c.act(None, Action::Ban { member: victim.id(), reason: String::new() }), None);
    let _ = c.op(None, OpKind::CreateInvite { id: [70; 16], secret: [2; 32], max_uses: 10, expires_ts: T0 + DAY });
    for who in [None, Some(1)] {
        let (_, r) = c.op(who, OpKind::Join { member: victim.clone(), display_name: "back".into(), invite: [70; 16] });
        assert!(r.is_some(), "banned member re-admitted by {who:?}");
        let (_, r) = c.op(who, OpKind::Join { member: victim.clone(), display_name: "back".into(), invite: INV });
        assert!(r.is_some(), "banned member re-admitted via the original invite by {who:?}");
    }
    assert!(!c.st().members.contains_key(&victim.id()));
    // The banned member admitting themself with a forged op.
    let sop = forge(&c.l, c.m[0], OpKind::Join { member: victim.clone(), display_name: "self".into(), invite: [70; 16] }, c.t + 5);
    let mut p = c.peer();
    assert!(!took_effect(&mut p, sop), "banned member admitted themself");
    // Leave + rejoin dance doesn't clear a ban.
    let (_, _) = c.op(Some(0), OpKind::Leave);
    let (_, r) = c.op(None, OpKind::Join { member: victim.clone(), display_name: "back".into(), invite: [70; 16] });
    assert!(r.is_some(), "ban cleared by a Leave");
}

// ================================================================ C-LEDGER-19

fn semantic(st: &State) -> Vec<u8> {
    let mut s = st.clone();
    s.op_count = 0;
    s.mod_log.clear();
    postcard::to_stdvec(&s).unwrap()
}

#[test]
fn c_ledger_19_governance_and_voting_have_no_effect() {
    let mut c = C::new(2);
    let before = semantic(c.st());
    let _ = c.act(None, Action::SetGovernance { model: GovModel::Democracy { quorum_pct: 1, pass_pct: 1 } });
    let kick = Action::Kick { member: c.id(0), reason: String::new() };
    let (prop, _) = c.op(Some(1), OpKind::Propose { action: kick.clone(), expires_ts: T0 + DAY, rationale: String::new() });
    let ph = prop.hash();
    let _ = c.op(Some(1), OpKind::Vote { proposal: ph, choice: VoteChoice::Yes });
    let _ = c.op(None, OpKind::Vote { proposal: ph, choice: VoteChoice::Yes });
    let _ = c.op(Some(1), OpKind::Delegate { to: Some(c.owner_id()) });
    let _ = c.op(Some(1), OpKind::Enact { proposal: ph });
    let _ = c.op(None, OpKind::Enact { proposal: ph });
    assert!(c.st().members.contains_key(&c.id(0)), "a proposal enacted a kick");
    assert_eq!(semantic(c.st()), before, "governance/voting ops changed the state");
}

// ================================================================ C-LEDGER-20

#[test]
#[ignore = "audit L11, accepted: the engine drops ops dated over an hour ahead before the ledger sees them"]
fn c_ledger_20_future_ts_cannot_extend_timeout_or_poison_clock() {
    let mut c = C::new(3);
    let r = c.role(20, Perms::TIMEOUT);
    c.give(0, r);
    let real_now = c.t + 1;
    let victim = c.id(1);
    let mut f = vec![];
    // Moderator claims a far-future clock and a far-future timeout.
    let k = c.key(Some(0));
    let (op, _) = c.l.author(k, OpKind::Act(Action::Timeout { member: victim, until_ts: u64::MAX - 1, reason: String::new() }), u64::MAX - 2);
    let until = c.st().members[&victim].timeout_until;
    if until > real_now + 28 * DAY + DAY {
        f.push(format!("future-dated timeout set timeout_until={until} (op ts {}, real now {real_now})", op.op.ts));
    }
    // A member stamps an op at u64::MAX: honest ops must still work at real time.
    let (m, _) = c.l.author(c.key(Some(2)), OpKind::SetProfile { display_name: "future".into() }, u64::MAX);
    let (h, out) = c.l.author(&keys()[0], OpKind::Act(Action::Timeout { member: c.id(2), until_ts: real_now + 3_600_000, reason: String::new() }), real_now + 5);
    if !out.rejected.is_empty() {
        f.push(format!("honest timeout after a ts=MAX op rejected: {:?} (honest op ts {})", out.rejected, h.op.ts));
    }
    if !c.st().is_timed_out(&c.id(2), real_now + 60_000) {
        f.push(format!(
            "honest 1h timeout ineffective after a ts=MAX op (member op ts {}, honest op ts {}, until {})",
            m.op.ts,
            h.op.ts,
            c.st().members[&c.id(2)].timeout_until
        ));
    }
    if h.op.ts > real_now + 365 * DAY {
        f.push(format!("clock poisoned: honest op authored at real time carries ts {}", h.op.ts));
    }
    assert!(f.is_empty(), "C-LEDGER-20 violations:\n{}", f.join("\n"));
}

// ================================================================ DM restrictions (C-DM-03, ledger level)

#[test]
fn c_dm_03_ledger_dm_has_no_moderators() {
    let mut f = vec![];
    let mut members = vec![];
    for who in [None, Some(0)] {
        let mut c = C::make(1, true);
        assert!(c.st().is_dm);
        let peer = c.id(0);
        let founder = c.owner_id();
        let target = if who.is_none() { peer } else { founder };
        let acts = vec![
            ("Kick", Action::Kick { member: target, reason: String::new() }),
            ("Ban", Action::Ban { member: target, reason: String::new() }),
            ("Timeout", Action::Timeout { member: target, until_ts: c.t + DAY, reason: String::new() }),
            ("CreateRole", Action::CreateRole { id: [5; 16], name: "x".into(), color: 0, perms: Perms::ADMIN }),
            ("Rename", Action::Rename { name: "x".into() }),
            ("SetRules", Action::SetRules { rules: "x".into() }),
            ("TransferOwnership", Action::TransferOwnership { to: if who.is_none() { peer } else { founder } }),
            ("SetNickname other", Action::SetNickname { member: target, nick: "x".into() }),
            ("SetRelays", Action::SetRelays { relays: vec!["https://evil".into()] }),
            ("DeleteMessage", Action::DeleteMessage { channel: c.general(), message: [1; 16], reason: String::new() }),
            (
                "SetOverwrite",
                Action::SetOverwrite { scope: Scope::Channel(c.general()), target: Target::Member(target), allow: Perms::empty(), deny: Perms::SEND_MESSAGES },
            ),
            ("SetStoragePolicy", Action::SetStoragePolicy(Policy { retention_days: 1, ..Policy::default() })),
        ];
        for (n, a) in acts {
            let before = c.digest();
            let r = c.act(who, a);
            if r.is_none() || before != c.digest() {
                f.push(format!("{n} by {}: accepted", if who.is_none() { "founder" } else { "peer" }));
            }
        }
        // A third member.
        let third = &keys()[9];
        let (_, r) = c.op(who, OpKind::Join { member: third.verifying_key().clone(), display_name: "3".into(), invite: INV });
        if r.is_none() {
            f.push(format!("third member admitted by {}", if who.is_none() { "founder" } else { "peer" }));
        }
        let (_, r) = c.op(who, OpKind::CreateInvite { id: [88; 16], secret: [1; 32], max_uses: 5, expires_ts: T0 + DAY });
        if r.is_none() {
            let (_, r) = c.op(who, OpKind::Join { member: keys()[10].verifying_key().clone(), display_name: "4".into(), invite: [88; 16] });
            if r.is_none() {
                f.push(format!("fresh invite admitted a third member ({})", if who.is_none() { "founder" } else { "peer" }));
            }
        }
        members.push(c.st().members.len());
    }
    assert!(f.is_empty(), "DM restrictions violated (members at end {members:?}):
{}", f.join("
"));
}

