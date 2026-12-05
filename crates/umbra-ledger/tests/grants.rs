//! Protocol 5 (docs/PLAN_LEDGER_HARDENING.md, WS3 to WS5): grants that
//! expire with their anchor, probation, removing a whole lineage,
//! co-signing, and the recovery council. Tests L9 (flipped) and L10 to L16.

use std::sync::OnceLock;

use umbra_crypto::sig::HybridSigningKey;
use umbra_ledger::*;

const T0: u64 = 1_700_000_000_000;
const DAY: u64 = 86_400_000;
const COMM: [u8; 32] = [42; 32];
const INV: [u8; 16] = [9; 16];
const ADMIN_ROLE: RoleId = [1; 16];
const MOD_ROLE: RoleId = [2; 16];
const MANAGER_ROLE: RoleId = [3; 16];

const OWNER: usize = 0;
const MOD1: usize = 1;
const MOD2: usize = 2;
const MALLORY: usize = 3;
/// Ordinary members from before the upgrade.
const OLD: [usize; 4] = [4, 5, 6, 7];
/// Keys for people let in later.
const NEW: usize = 10;

fn keys() -> &'static Vec<HybridSigningKey> {
    static K: OnceLock<Vec<HybridSigningKey>> = OnceLock::new();
    K.get_or_init(|| (0..40u8).map(|i| HybridSigningKey::from_seed(&[i + 101; 32])).collect())
}

fn key(i: usize) -> &'static HybridSigningKey {
    &keys()[i]
}

fn id(i: usize) -> MemberId {
    key(i).verifying_key().id()
}

/// A protocol 5 community: the owner, two moderators who can ban, Mallory
/// (an ordinary member who may invite, as @everyone can), and four more.
struct C {
    l: Ledger,
    ops: Vec<SignedOp>,
    t: u64,
    nonce: u8,
}

impl C {
    fn new() -> Self {
        let (l, g) = Ledger::found(
            key(OWNER),
            COMM,
            Founding { name: "Five".into(), model: GovModel::FounderLed, founder_name: "owner".into(), relays: vec![], is_dm: false },
            T0,
        );
        let mut c = Self { l, ops: vec![g], t: T0, nonce: 0 };
        c.ok(OWNER, OpKind::CreateInvite { id: INV, secret: [0; 32], max_uses: 1000, expires_ts: T0 + 30 * DAY });
        for i in [MOD1, MOD2, MALLORY].into_iter().chain(OLD) {
            c.ok(OWNER, OpKind::Join { member: key(i).verifying_key().clone(), display_name: format!("m{i}"), invite: INV });
        }
        c.ok(OWNER, OpKind::Act(Action::CreateRole { id: ADMIN_ROLE, name: "Admin".into(), color: 0, perms: Perms::ADMIN }));
        c.ok(OWNER, OpKind::Act(Action::CreateRole { id: MOD_ROLE, name: "Mod".into(), color: 0, perms: Perms::BAN | Perms::KICK }));
        c.ok(OWNER, OpKind::Act(Action::AssignRole { member: id(MOD1), role: MOD_ROLE }));
        c.ok(OWNER, OpKind::Act(Action::AssignRole { member: id(MOD2), role: MOD_ROLE }));
        c.ok(OWNER, OpKind::Upgrade { proto: PROTO_V5 });
        assert_eq!(c.st().proto, PROTO_V5);
        c
    }

    fn st(&self) -> &State {
        self.l.state().unwrap()
    }

    /// Author `kind` at the next tick; its rejection, if any.
    fn op(&mut self, who: usize, kind: OpKind) -> Option<Reject> {
        self.t += 1;
        self.op_at(who, kind, self.t)
    }

    fn op_at(&mut self, who: usize, kind: OpKind, ts: u64) -> Option<Reject> {
        let (op, _) = self.l.author(key(who), kind, ts);
        self.t = self.t.max(op.op.ts);
        let h = op.hash();
        self.ops.push(op);
        if self.l.is_void(&h) { Some(Reject::Void) } else { self.l.rejection(&h).cloned() }
    }

    fn ok(&mut self, who: usize, kind: OpKind) {
        assert_eq!(self.op(who, kind.clone()), None, "{kind:?}");
    }

    fn grant(&mut self, by: usize, what: GrantWhat, grantee: Grantee) -> SignedGrant {
        self.nonce += 1;
        let (anchor, _) = self.st().latest_anchor().expect("an anchor");
        Grant { community: COMM, anchor, grantee, what, valid_days: DEFAULT_GRANT_DAYS, nonce: [self.nonce; 16] }.sign(key(by))
    }

    fn invite(&mut self, by: usize, uses: u32) -> SignedGrant {
        self.grant(by, GrantWhat::Invite { uses }, Grantee::Anyone)
    }

    fn admit(who: usize, grant: &SignedGrant) -> OpKind {
        OpKind::Admit { member: key(who).verifying_key().clone(), display_name: format!("n{who}"), grant: grant.clone() }
    }

    fn security(&mut self, f: impl FnOnce(&mut Security)) {
        let mut s = self.st().v5.security.clone();
        f(&mut s);
        self.ok(OWNER, OpKind::Act(Action::SetSecurity(s)));
    }

    fn general(&self) -> ChannelId {
        derived_id(&COMM, "general")
    }
}

fn cosig(by: usize, payload: &[u8]) -> Cosig {
    Cosig::sign(key(by), payload)
}

// ---------------------------------------------------------------- grants

#[test]
fn l9_flipped_a_join_after_its_grants_window_fails() {
    let mut c = C::new();
    let g = c.invite(MALLORY, 100);
    let (_, anchor_ts) = c.st().latest_anchor().unwrap();
    assert_eq!(c.op(MALLORY, C::admit(NEW, &g)), None, "within the window");
    // Fifteen days on, with the owner silent, the same grant is spent.
    let late = anchor_ts + 15 * DAY;
    assert_eq!(c.op_at(MALLORY, C::admit(NEW + 1, &g), late), Some(Reject::BadGrant));
    assert!(!c.st().members.contains_key(&id(NEW + 1)));
    // Built on old history with a time inside the window, it is still
    // bounded by the anchor: the owner's next checkpoints move the window
    // on only for new grants.
    let heads: Vec<OpHash> = c.l.heads().copied().collect();
    let lamport = heads.iter().map(|h| c.l.get(h).unwrap().op.lamport).max().unwrap() + 1;
    let old = Op {
        community: COMM,
        parents: heads,
        lamport,
        ts: late,
        author: key(MALLORY).verifying_key().clone(),
        kind: C::admit(NEW + 2, &g),
    }
    .sign(key(MALLORY));
    c.l.insert(old.clone()).unwrap();
    assert_eq!(c.l.rejection(&old.hash()), Some(&Reject::BadGrant));
}

#[test]
fn l12_bad_grants_are_refused() {
    let mut c = C::new();
    // Wrong signer: Mallory's grant used by someone else.
    let g = c.invite(MALLORY, 2);
    assert_eq!(c.op(OLD[0], C::admit(NEW, &g)), Some(Reject::BadGrant));
    // Over its use limit.
    assert_eq!(c.op(MALLORY, C::admit(NEW, &g)), None);
    assert_eq!(c.op(MALLORY, C::admit(NEW + 1, &g)), None);
    assert_eq!(c.op(MALLORY, C::admit(NEW + 2, &g)), Some(Reject::BadGrant));
    // An anchor this ledger does not hold (a rival spine's checkpoint).
    let mut fork = c.grant(MALLORY, GrantWhat::Invite { uses: 5 }, Grantee::Anyone).grant;
    fork.anchor = [0xab; 32];
    assert_eq!(c.op(MALLORY, C::admit(NEW + 3, &fork.sign(key(MALLORY)))), Some(Reject::BadGrant));
    // Another community's grant.
    let mut other = c.invite(MALLORY, 5).grant;
    other.community = [1; 32];
    assert_eq!(c.op(MALLORY, C::admit(NEW + 3, &other.sign(key(MALLORY)))), Some(Reject::BadGrant));
    // Tampered after signing.
    let mut tampered = c.invite(MALLORY, 1);
    tampered.grant.what = GrantWhat::Invite { uses: 1000 };
    assert_eq!(c.op(MALLORY, C::admit(NEW + 3, &tampered)), Some(Reject::BadGrant));
    // Revoked.
    let r = c.invite(MALLORY, 5);
    c.ok(MALLORY, OpKind::RevokeInvite { id: r.grant.invite_id() });
    assert_eq!(c.op(MALLORY, C::admit(NEW + 3, &r)), Some(Reject::BadGrant));
    // Named for someone else.
    let named = c.grant(MALLORY, GrantWhat::Invite { uses: 1 }, Grantee::Member(id(NEW + 4)));
    assert_eq!(c.op(MALLORY, C::admit(NEW + 3, &named)), Some(Reject::BadGrant));
    assert_eq!(c.op(MALLORY, C::admit(NEW + 4, &named)), None);
    // Old-style invites can no longer be made, and the secret is gone.
    assert!(matches!(
        c.op(OWNER, OpKind::CreateInvite { id: [3; 16], secret: [1; 32], max_uses: 5, expires_ts: c.t + DAY }),
        Some(Reject::Invalid(_))
    ));
}

#[test]
fn a_role_grant_is_claimed_by_its_grantee() {
    let mut c = C::new();
    let g = c.grant(OWNER, GrantWhat::Role(MOD_ROLE), Grantee::Member(id(OLD[0])));
    assert_eq!(c.op(OLD[1], OpKind::Claim { grant: g.clone() }), Some(Reject::BadGrant), "only the grantee claims");
    assert_eq!(c.op(OLD[0], OpKind::Claim { grant: g.clone() }), None);
    assert!(c.st().members[&id(OLD[0])].roles.contains(&MOD_ROLE));
    assert_eq!(c.op(OLD[0], OpKind::Claim { grant: g }), Some(Reject::BadGrant), "once");
    // Mallory cannot hand out a role she could not assign herself.
    let g = c.grant(MALLORY, GrantWhat::Role(ADMIN_ROLE), Grantee::Member(id(OLD[1])));
    assert!(matches!(c.op(OLD[1], OpKind::Claim { grant: g }), Some(Reject::MissingPerm(_))));
}

// ---------------------------------------------------------------- probation

#[test]
fn l10_probation_ends_only_with_vouches_or_a_moderator() {
    let mut c = C::new();
    let g = c.invite(MALLORY, 10);
    c.ok(MALLORY, C::admit(NEW, &g));
    let n = id(NEW);
    let st = c.st();
    assert!(st.on_probation(&n), "let in by a non-moderator");
    let welcome = st.welcome_channel().unwrap();
    assert_eq!(welcome, c.general());
    assert!(st.can_send(&n, &welcome, c.t));
    assert!(!st.can_attach(&n, &welcome, c.t));
    assert!(!st.channel_perms(&n, &welcome).contains(Perms::READ_HISTORY));
    let voice = st.channels.values().find(|ch| ch.kind == ChannelKind::Voice).unwrap().id;
    assert!(!st.can_view(&n, &voice), "no other channels");
    // On probation they cannot let anyone in.
    let theirs = c.invite(NEW, 5);
    assert!(matches!(c.op(NEW, C::admit(NEW + 1, &theirs)), Some(Reject::MissingPerm(_))));
    // Mallory's friend, admitted by her and ended by a moderator, still
    // cannot vouch for someone else she let in: same chain.
    c.ok(MALLORY, C::admit(NEW + 1, &g));
    c.ok(MOD1, OpKind::Act(Action::EndProbation { member: id(NEW + 1) }));
    assert!(!c.st().on_probation(&id(NEW + 1)));
    assert!(matches!(c.op(NEW + 1, OpKind::Act(Action::Vouch { member: n })), Some(Reject::Invalid(_))));
    assert!(matches!(c.op(MALLORY, OpKind::Act(Action::Vouch { member: n })), Some(Reject::Invalid(_))));
    // Someone on probation cannot vouch either.
    c.ok(MALLORY, C::admit(NEW + 2, &g));
    assert!(matches!(c.op(NEW + 2, OpKind::Act(Action::Vouch { member: n })), Some(Reject::Invalid(_))));
    // Two independent members do it.
    c.ok(OLD[0], OpKind::Act(Action::Vouch { member: n }));
    assert!(c.st().on_probation(&n));
    assert_eq!(c.op(OLD[0], OpKind::Act(Action::Vouch { member: n })), Some(Reject::Duplicate));
    c.ok(OLD[1], OpKind::Act(Action::Vouch { member: n }));
    assert!(!c.st().on_probation(&n));
    assert!(c.st().can_view(&n, &voice));
    // A moderator's own admissions skip probation; ordinary members cannot end it.
    let mg = c.invite(MOD1, 1);
    c.ok(MOD1, C::admit(NEW + 3, &mg));
    assert!(!c.st().on_probation(&id(NEW + 3)));
    assert!(matches!(c.op(OLD[2], OpKind::Act(Action::EndProbation { member: id(NEW + 2) })), Some(Reject::MissingPerm(_))));
}

#[test]
fn l11_remove_lineage_takes_exactly_the_admission_tree() {
    let mut c = C::new();
    let g = c.invite(MALLORY, 10);
    c.ok(MALLORY, C::admit(NEW, &g));
    c.ok(MOD1, OpKind::Act(Action::EndProbation { member: id(NEW) }));
    let g2 = c.invite(NEW, 10);
    c.ok(NEW, C::admit(NEW + 1, &g2));
    let other = c.invite(OLD[0], 10);
    c.ok(OLD[0], C::admit(NEW + 2, &other));
    // Someone Mallory let in before the cut-off time, and someone after.
    c.ok(MALLORY, C::admit(NEW + 3, &g));
    let early = id(NEW + 3);
    let cut = c.t + 1;
    c.t += 10;
    c.ok(MALLORY, C::admit(NEW + 4, &g));
    c.ok(MOD1, OpKind::Act(Action::RemoveLineage { root: id(MALLORY), since: cut }));
    let st = c.st();
    assert!(st.members.contains_key(&id(MALLORY)), "the root stays");
    assert!(!st.members.contains_key(&id(NEW + 4)), "joined after the cut-off");
    assert!(st.members.contains_key(&early), "joined before the cut-off");
    assert!(st.members.contains_key(&id(NEW + 2)), "someone else's newcomer stays");
    // A wider cut takes the whole tree.
    c.ok(MOD1, OpKind::Act(Action::RemoveLineage { root: id(MALLORY), since: 0 }));
    let st = c.st();
    for n in [NEW, NEW + 1, NEW + 3] {
        assert!(!st.members.contains_key(&id(n)), "{n} is in Mallory's tree");
    }
    assert!(st.members.contains_key(&id(NEW + 2)));
    assert!(st.members.contains_key(&id(MALLORY)));
    // And Mallory's grants admit nobody from the cut-off on.
    assert_eq!(c.op(MALLORY, C::admit(NEW + 5, &g)), Some(Reject::Banned));
    // Ordinary members may not do it.
    assert!(matches!(c.op(OLD[1], OpKind::Act(Action::RemoveLineage { root: id(OLD[0]), since: 0 })), Some(Reject::MissingPerm(_))));
}

// ---------------------------------------------------------------- co-signing

#[test]
fn l13_cosigning_tier_one_and_the_fallback_rules() {
    let mut c = C::new();
    c.security(|s| {
        s.cosign = 1;
        s.fallback = Fallback::WhenNoneRespond;
    });
    // Mallory brings in a friend while she can still do it alone... she cannot.
    let g = c.invite(MALLORY, 10);
    assert_eq!(c.op(MALLORY, C::admit(NEW, &g)), Some(Reject::NeedsCosign));
    // A moderator co-signs: tier one.
    let mut g1 = c.invite(MALLORY, 10);
    g1.cosigs.push(cosig(MOD1, &g1.grant.cosign_payload()));
    assert_eq!(c.op(MALLORY, C::admit(NEW, &g1)), None);
    // Her own co-signature does not count.
    let mut g2 = c.invite(MALLORY, 10);
    g2.cosigs.push(cosig(MALLORY, &g2.grant.cosign_payload()));
    assert_eq!(c.op(MALLORY, C::admit(NEW + 1, &g2)), Some(Reject::NeedsCosign));
    // A fallback co-signer from her own lineage is refused.
    c.ok(MOD1, OpKind::Act(Action::EndProbation { member: id(NEW) }));
    let mut g3 = c.invite(MALLORY, 10);
    g3.cosigs.push(cosig(NEW, &g3.grant.cosign_payload()));
    assert_eq!(c.op(MALLORY, C::admit(NEW + 1, &g3)), Some(Reject::NeedsCosign));
    // One who joined after the grant's anchor is refused.
    let mg = {
        let mut x = c.invite(MOD1, 1);
        x.cosigs.push(cosig(MOD2, &x.grant.cosign_payload()));
        x
    };
    c.ok(MOD1, C::admit(NEW + 2, &mg));
    let mut g4 = c.invite(MALLORY, 10);
    g4.cosigs.push(cosig(NEW + 2, &g4.grant.cosign_payload()));
    assert_eq!(c.op(MALLORY, C::admit(NEW + 1, &g4)), Some(Reject::NeedsCosign));
    // An independent member from before the anchor: accepted (WhenNoneRespond).
    let mut g5 = c.invite(MALLORY, 10);
    g5.cosigs.push(cosig(OLD[0], &g5.grant.cosign_payload()));
    assert_eq!(c.op(MALLORY, C::admit(NEW + 1, &g5)), None);
    // A ban in scope needs a co-signature too; the owner never does.
    let ban = Action::Ban { member: id(OLD[3]), reason: String::new() };
    assert_eq!(c.op(MOD1, OpKind::Act(ban.clone())), Some(Reject::NeedsCosign));
    let (anchor, _) = c.st().latest_anchor().unwrap();
    let payload = cosign_payload(&COMM, &anchor, &id(MOD1), &ban);
    assert_eq!(c.op(MOD1, OpKind::Cosigned { action: ban.clone(), anchor, sigs: vec![cosig(MOD2, &payload)] }), None);
    c.ok(OWNER, OpKind::Act(Action::Ban { member: id(OLD[2]), reason: String::new() }));
}

#[test]
fn l14_when_too_few_exist_is_strict_and_when_none_respond_is_not() {
    let mut c = C::new();
    c.security(|s| {
        s.cosign = 2;
        s.fallback = Fallback::WhenTooFewExist;
    });
    let both = |c: &mut C, a: usize, b: usize| {
        let mut g = c.invite(MALLORY, 10);
        let p = g.grant.cosign_payload();
        g.cosigs = vec![cosig(a, &p), cosig(b, &p)];
        g
    };
    // Three signers exist (the owner and two moderators): no fallback.
    let g = both(&mut c, MOD1, OLD[0]);
    assert_eq!(c.op(MALLORY, C::admit(NEW, &g)), Some(Reject::NeedsCosign));
    let g = both(&mut c, MOD1, MOD2);
    assert_eq!(c.op(MALLORY, C::admit(NEW, &g)), None);
    // Both moderators lose their role: only the owner is left.
    c.ok(OWNER, OpKind::Act(Action::UnassignRole { member: id(MOD1), role: MOD_ROLE }));
    c.ok(OWNER, OpKind::Act(Action::UnassignRole { member: id(MOD2), role: MOD_ROLE }));
    let g = both(&mut c, OWNER, OLD[0]);
    assert_eq!(c.op(MALLORY, C::admit(NEW + 1, &g)), None, "too few signers: one may come from the fallback tier");
    let g = both(&mut c, OLD[0], OLD[1]);
    assert_eq!(c.op(MALLORY, C::admit(NEW + 2, &g)), None, "both may");
    // WhenNoneRespond accepts the fallback tier however many signers exist.
    c.ok(OWNER, OpKind::Act(Action::AssignRole { member: id(MOD1), role: MOD_ROLE }));
    c.ok(OWNER, OpKind::Act(Action::AssignRole { member: id(MOD2), role: MOD_ROLE }));
    let g = both(&mut c, OLD[0], OLD[1]);
    assert_eq!(c.op(MALLORY, C::admit(NEW + 3, &g)), Some(Reject::NeedsCosign));
    c.security(|s| s.fallback = Fallback::WhenNoneRespond);
    let g = both(&mut c, OLD[0], OLD[1]);
    assert_eq!(c.op(MALLORY, C::admit(NEW + 3, &g)), None);
    // With no fallback at all, only signers count.
    c.security(|s| s.fallback = Fallback::None);
    let g = both(&mut c, OLD[0], OLD[1]);
    assert_eq!(c.op(MALLORY, C::admit(NEW + 4, &g)), Some(Reject::NeedsCosign));
}

#[test]
fn l15_a_single_admin_cannot_weaken_the_policy() {
    let mut c = C::new();
    c.ok(OWNER, OpKind::Act(Action::CreateRole { id: MANAGER_ROLE, name: "Manager".into(), color: 0, perms: Perms::MANAGE_COMMUNITY | Perms::BAN }));
    c.ok(OWNER, OpKind::Act(Action::AssignRole { member: id(MOD1), role: MANAGER_ROLE }));
    let mut weaker = c.st().v5.security.clone();
    weaker.vouches = 1;
    weaker.grant_days = 90;
    // Co-signing is off, and still one admin alone cannot change it.
    assert_eq!(c.op(MOD1, OpKind::Act(Action::SetSecurity(weaker.clone()))), Some(Reject::NeedsCosign));
    let (anchor, _) = c.st().latest_anchor().unwrap();
    let act = Action::SetSecurity(weaker.clone());
    let p = cosign_payload(&COMM, &anchor, &id(MOD1), &act);
    assert_eq!(c.op(MOD1, OpKind::Cosigned { action: act.clone(), anchor, sigs: vec![cosig(MOD2, &p)] }), None);
    assert_eq!(c.st().v5.security.vouches, 1);
    // Under k = 2, one co-signature is not enough.
    c.security(|s| s.cosign = 2);
    let mut off = c.st().v5.security.clone();
    off.cosign = 0;
    let act = Action::SetSecurity(off);
    let p = cosign_payload(&COMM, &anchor, &id(MOD1), &act);
    assert_eq!(c.op(MOD1, OpKind::Cosigned { action: act.clone(), anchor, sigs: vec![cosig(MOD2, &p)] }), Some(Reject::NeedsCosign));
    // Signatures for another action do not carry over.
    let other = cosign_payload(&COMM, &anchor, &id(MOD1), &Action::SetRules { rules: "x".into() });
    assert_eq!(c.op(MOD1, OpKind::Cosigned { action: act.clone(), anchor, sigs: vec![cosig(MOD2, &other), cosig(OWNER, &other)] }), Some(Reject::NeedsCosign));
    assert_eq!(c.op(MOD1, OpKind::Cosigned { action: act, anchor, sigs: vec![cosig(MOD2, &p), cosig(OWNER, &p)] }), None);
    assert_eq!(c.st().v5.security.cosign, 0);
}

// ---------------------------------------------------------------- council

#[test]
fn l16_the_council_takes_over_only_after_the_owner_is_silent() {
    let mut c = C::new();
    let council = vec![id(MOD1), id(MOD2), id(OLD[0])];
    c.ok(OWNER, OpKind::SetCouncil { members: council.clone(), k: 2 });
    assert_eq!(c.st().v5.council.as_ref().unwrap().members.len(), 3);
    let owner_seen = c.st().v5.owner_seen;
    let quiet = DEFAULT_COUNCIL_DAYS as u64 * DAY;

    let anchor_at = |c: &mut C, ts: u64| {
        let day = ts / DAY;
        let p = council_anchor_payload(&COMM, day);
        c.op_at(MOD1, OpKind::CouncilAnchor { day, sigs: vec![cosig(MOD2, &p)] }, ts)
    };
    let transfer = |c: &mut C, to: usize, signer: usize, ts: u64| {
        let p = council_transfer_payload(&COMM, &id(OWNER), &id(to));
        c.op_at(MOD1, OpKind::CouncilTransfer { to: id(to), sigs: vec![cosig(signer, &p)] }, ts)
    };
    // One council member alone cannot anchor.
    let day = (owner_seen + DAY) / DAY;
    assert!(c.op_at(MOD1, OpKind::CouncilAnchor { day, sigs: vec![] }, owner_seen + DAY).is_some());
    // Anchors keep grants working while the owner is away.
    assert_eq!(anchor_at(&mut c, owner_seen + 10 * DAY), None);
    assert_eq!(c.st().latest_anchor().unwrap().1, owner_seen + 10 * DAY);
    // Too early.
    assert!(matches!(transfer(&mut c, MOD2, MOD2, owner_seen + 11 * DAY), Some(Reject::Invalid(_))));
    // After D days of silence, with a council anchor to show for it.
    assert_eq!(anchor_at(&mut c, owner_seen + quiet + DAY), None);
    // Not enough of the council: a non-member's signature.
    assert!(matches!(transfer(&mut c, MOD2, OLD[1], owner_seen + quiet + DAY + 1), Some(Reject::Invalid(_))));
    assert_eq!(transfer(&mut c, MOD2, MOD2, owner_seen + quiet + DAY + 2), None);
    assert!(c.st().is_owner(&id(MOD2)));

    // The owner comes back on a ledger that never saw any of it and
    // checkpoints twice: that spine is final and wins.
    let mut owners = Ledger::new(COMM, c.l.genesis_hash());
    for op in &c.ops {
        if !matches!(op.op.kind, OpKind::CouncilAnchor { .. } | OpKind::CouncilTransfer { .. }) {
            owners.insert(op.clone()).ok();
        }
    }
    let c1 = owners.checkpoint(key(OWNER), owner_seen + quiet + 2 * DAY).unwrap().0;
    let c2 = owners.checkpoint(key(OWNER), owner_seen + quiet + 2 * DAY + 1).unwrap().0;
    for op in [c1, c2] {
        c.l.insert(op).unwrap();
    }
    assert!(c.st().is_owner(&id(OWNER)), "the returning owner's final spine wins");
}

// ---------------------------------------------------------------- splits

#[test]
fn e6b_ledger_admissions_under_a_valid_grant_stand_beside_a_concurrent_ban() {
    let c = C::new();
    let replica = |c: &C| {
        let mut l = Ledger::new(COMM, c.l.genesis_hash());
        for op in &c.ops {
            l.insert(op.clone()).unwrap();
        }
        l
    };
    let mut hers = replica(&c);
    let mut mods = replica(&c);
    let (anchor, _) = c.st().latest_anchor().unwrap();
    let g = Grant { community: COMM, anchor, grantee: Grantee::Anyone, what: GrantWhat::Invite { uses: 10 }, valid_days: 14, nonce: [7; 16] }
        .sign(key(MALLORY));
    let t = c.t + 100;
    let a1 = hers.author(key(MALLORY), C::admit(NEW, &g), t).0;
    let chat = hers.author(key(NEW), OpKind::SetProfile { display_name: "hi".into() }, t + 1).0;
    let ban = mods.author(key(MOD1), OpKind::Act(Action::Ban { member: id(MALLORY), reason: String::new() }), t + 5).0;
    // Mallory, banned, keeps going on old history with a later time: refused.
    let late = hers.author(key(MALLORY), C::admit(NEW + 1, &g), t + 10).0;
    for op in [a1.clone(), chat.clone(), late.clone()] {
        mods.insert(op).unwrap();
    }
    hers.insert(ban.clone()).unwrap();
    assert_eq!(hers.state().unwrap().encode(), mods.state().unwrap().encode());
    let st = mods.state().unwrap();
    assert!(st.banned.contains_key(&id(MALLORY)));
    assert!(st.members.contains_key(&id(NEW)), "the admission made before the ban was known stands");
    assert!(st.on_probation(&id(NEW)), "on probation");
    assert_eq!(mods.rejection(&chat.hash()), None);
    assert!(!st.members.contains_key(&id(NEW + 1)), "one stamped after the ban does not");
    // Built on the ban, nothing of hers counts.
    let after = mods.author(key(MALLORY), C::admit(NEW + 2, &g), t + 20).0;
    assert!(mods.rejection(&after.hash()).is_some());
}

#[test]
fn a_protocol_5_snapshot_round_trips_and_is_checked() {
    let mut c = C::new();
    let g = c.invite(MALLORY, 10);
    c.ok(MALLORY, C::admit(NEW, &g));
    c.security(|s| s.vouches = 3);
    c.t += 7 * 3_600_000;
    let t = c.t;
    c.l.checkpoint(key(OWNER), t).unwrap();
    c.ok(OLD[0], OpKind::SetProfile { display_name: "between".into() });
    c.t += 7 * 3_600_000;
    let t = c.t;
    let (_, out) = c.l.checkpoint(key(OWNER), t).unwrap();
    assert!(out.rebased);
    let snap = c.l.snapshot().unwrap();
    assert_eq!(c.st().v5.anchors.len(), 2, "the first checkpoint became an anchor");
    let bytes = postcard::to_stdvec(&snap).unwrap();
    let back: Snapshot = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(back.state.encode(), snap.state.encode());
    let mut joiner = Ledger::from_snapshot(COMM, c.l.genesis_hash(), back, true).unwrap();
    for op in c.l.ops() {
        joiner.insert(op.clone()).unwrap();
    }
    assert_eq!(joiner.state().unwrap().encode(), c.st().encode());
    assert!(joiner.state().unwrap().on_probation(&id(NEW)));
    // Tampering with the protocol 5 part is caught.
    let mut bad = c.l.snapshot().unwrap();
    bad.state.v5.probation.clear();
    assert!(Ledger::from_snapshot(COMM, c.l.genesis_hash(), bad, true).is_err());
}
