//! v3: owner, Discord-style hierarchy, channel overwrites, categories, pins,
//! nicknames, slowmode and role order.

use umbra_crypto::sig::HybridSigningKey;
use umbra_ledger::*;

const T0: u64 = 1_700_000_000_000;
const DAY: u64 = 86_400_000;

struct C {
    l: Ledger,
    owner: HybridSigningKey,
    m: Vec<HybridSigningKey>,
    t: u64,
}

impl C {
    fn new(n: usize) -> Self {
        Self::make(n, false)
    }
    fn dm() -> Self {
        Self::make(1, true)
    }
    fn make(n: usize, is_dm: bool) -> Self {
        let owner = HybridSigningKey::from_seed(&[1; 32]);
        let (mut l, _) = Ledger::found(
            &owner,
            [42; 32],
            Founding { name: "T".into(), model: GovModel::FounderLed, founder_name: "owner".into(), relays: vec![], is_dm },
            T0,
        );
        l.author(&owner, OpKind::CreateInvite { id: [9; 16], secret: [0; 32], max_uses: 100, expires_ts: T0 + 30 * DAY }, T0 + 1);
        let mut m = vec![];
        for i in 0..n {
            let k = HybridSigningKey::from_seed(&[10 + i as u8; 32]);
            let (_, out) = l.author(
                &owner,
                OpKind::Join { member: k.verifying_key().clone(), display_name: format!("m{i}"), invite: [9; 16] },
                T0 + 2 + i as u64,
            );
            assert!(out.rejected.is_empty());
            m.push(k);
        }
        Self { l, owner, m, t: T0 + 100 }
    }
    fn id(&self, i: usize) -> MemberId {
        self.m[i].verifying_key().id()
    }
    fn owner_id(&self) -> MemberId {
        self.owner.verifying_key().id()
    }
    /// Act as `who` (None = owner); returns the rejection, if any.
    fn act(&mut self, who: Option<usize>, a: Action) -> Option<Reject> {
        self.t += 1;
        let k = match who {
            None => &self.owner,
            Some(i) => &self.m[i],
        };
        let (_, out) = self.l.author(k, OpKind::Act(a), self.t);
        out.rejected.into_iter().next().map(|r| r.1)
    }
    fn op(&mut self, who: Option<usize>, kind: OpKind) -> Option<Reject> {
        self.t += 1;
        let k = match who {
            None => &self.owner,
            Some(i) => &self.m[i],
        };
        let (_, out) = self.l.author(k, kind, self.t);
        out.rejected.into_iter().next().map(|r| r.1)
    }
    fn st(&self) -> &State {
        self.l.state().unwrap()
    }
    fn role(&mut self, id: u8, perms: Perms) -> RoleId {
        let r = [id; 16];
        assert_eq!(self.act(None, Action::CreateRole { id: r, name: format!("r{id}"), color: 0, perms }), None);
        r
    }
    fn give(&mut self, member: usize, role: RoleId) {
        let m = self.id(member);
        assert_eq!(self.act(None, Action::AssignRole { member: m, role }), None);
    }
    fn general(&self) -> ChannelId {
        derived_id(&[42; 32], "general")
    }
}

#[test]
fn genesis_is_owner_with_two_categories() {
    let c = C::new(0);
    let s = c.st();
    assert_eq!(s.owner, c.owner_id());
    assert_eq!(s.roles.len(), 1, "only @everyone");
    assert_eq!(s.categories.len(), 2);
    assert_eq!(s.channels.len(), 2, "general and Lounge, no #governance");
    assert!(s.channels.values().all(|ch| ch.synced && ch.category.is_some()));
    assert!(s.perms(&c.owner_id()).contains(Perms::ADMIN));
}

#[test]
fn owner_is_immune_and_can_transfer() {
    let mut c = C::new(2);
    let admin = c.role(1, Perms::ADMIN);
    c.give(0, admin);
    let owner = c.owner_id();
    // An administrator cannot touch the owner.
    assert_eq!(c.act(Some(0), Action::Kick { member: owner, reason: String::new() }), Some(Reject::Outranked));
    assert_eq!(c.act(Some(0), Action::Ban { member: owner, reason: String::new() }), Some(Reject::Outranked));
    assert_eq!(c.act(Some(0), Action::Timeout { member: owner, until_ts: c.t + DAY, reason: String::new() }), Some(Reject::Outranked));
    // Only the owner transfers ownership, even an admin cannot.
    let m1 = c.id(1);
    assert_eq!(c.act(Some(0), Action::TransferOwnership { to: m1 }), Some(Reject::NotOwner));
    // The owner cannot leave while others remain.
    assert!(matches!(c.op(None, OpKind::Leave), Some(Reject::Invalid(_))));
    assert_eq!(c.act(None, Action::TransferOwnership { to: m1 }), None);
    assert_eq!(c.st().owner, m1);
    // The old owner is now an ordinary member and the new one is immune.
    assert_eq!(c.act(Some(1), Action::Kick { member: owner, reason: String::new() }), None);
    assert!(!c.st().members.contains_key(&owner));
}

#[test]
fn admin_obeys_the_hierarchy() {
    let mut c = C::new(3);
    let high = c.role(1, Perms::ADMIN);
    let low = c.role(2, Perms::ADMIN);
    // Positions: low (2) above high (1) because it was created later.
    c.give(0, high);
    c.give(1, low);
    let (m0, m1, m2) = (c.id(0), c.id(1), c.id(2));
    // m0's highest role is below m1's: m0 cannot kick m1, m1 can kick m0.
    assert_eq!(c.act(Some(0), Action::Kick { member: m1, reason: String::new() }), Some(Reject::Outranked));
    // Nor edit or assign a role at or above its own.
    assert_eq!(c.act(Some(0), Action::AssignRole { member: m2, role: low }), Some(Reject::Outranked));
    assert_eq!(c.act(Some(0), Action::EditRole { id: high, name: "x".into(), color: 0, perms: Perms::KICK }), Some(Reject::Outranked));
    // Plain members are fair game.
    assert_eq!(c.act(Some(0), Action::Timeout { member: m2, until_ts: c.t + DAY, reason: String::new() }), None);
    assert_eq!(c.act(Some(1), Action::Kick { member: m0, reason: String::new() }), None);
}

#[test]
fn nobody_grants_permissions_they_lack() {
    let mut c = C::new(1);
    let mgr = c.role(1, Perms::MANAGE_ROLES | Perms::KICK);
    c.give(0, mgr);
    assert!(matches!(c.act(Some(0), Action::CreateRole { id: [3; 16], name: "x".into(), color: 0, perms: Perms::BAN }), Some(Reject::MissingPerm(_))));
    assert_eq!(c.act(Some(0), Action::CreateRole { id: [3; 16], name: "x".into(), color: 0, perms: Perms::KICK }), None);
    let chan = c.general();
    assert!(matches!(
        c.act(Some(0), Action::SetOverwrite { scope: Scope::Channel(chan), target: Target::Role(EVERYONE_ROLE), allow: Perms::empty(), deny: Perms::SEND_MESSAGES }),
        Some(Reject::MissingPerm(_))
    ));
}

/// Discord's overwrite order: @everyone, then roles (deny then allow), then member.
#[test]
fn channel_overwrites_follow_discords_order() {
    let mut c = C::new(3);
    let a = c.role(1, Perms::empty());
    let b = c.role(2, Perms::empty());
    c.give(0, a);
    c.give(1, a);
    c.give(1, b);
    let chan = c.general();
    let ch = Scope::Channel(chan);
    let set = |c: &mut C, target, allow, deny| {
        assert_eq!(c.act(None, Action::SetOverwrite { scope: ch, target, allow, deny }), None);
    };
    // @everyone cannot send; role a may; role b denies again; m1 has both roles.
    set(&mut c, Target::Role(EVERYONE_ROLE), Perms::empty(), Perms::SEND_MESSAGES);
    set(&mut c, Target::Role(a), Perms::SEND_MESSAGES, Perms::empty());
    set(&mut c, Target::Role(b), Perms::empty(), Perms::SEND_MESSAGES);
    let (m0, m1, m2) = (c.id(0), c.id(1), c.id(2));
    let s = c.st();
    assert!(!s.can_send(&m2, &chan, c.t), "@everyone denied");
    assert!(s.can_send(&m0, &chan, c.t), "role allow beats @everyone deny");
    assert!(s.can_send(&m1, &chan, c.t), "among roles, allow wins over deny");
    // A member overwrite beats roles.
    set(&mut c, Target::Member(m1), Perms::empty(), Perms::SEND_MESSAGES);
    assert!(!c.st().can_send(&m1, &chan, c.t));
    // Admins and the owner ignore overwrites.
    assert!(c.st().can_send(&c.owner_id(), &chan, c.t));
    // Hiding the channel from @everyone makes it private; no VIEW means no permissions at all.
    set(&mut c, Target::Role(EVERYONE_ROLE), Perms::empty(), Perms::VIEW_CHANNEL);
    let s = c.st();
    assert!(s.is_private(&chan));
    assert!(s.channel_perms(&m2, &chan).is_empty());
    assert_eq!(s.viewers(&chan), {
        let mut v = vec![c.owner_id()];
        v.sort();
        v
    });
    // Overwrites can only touch channel permissions.
    assert!(matches!(
        c.act(None, Action::SetOverwrite { scope: ch, target: Target::Role(a), allow: Perms::BAN, deny: Perms::empty() }),
        Some(Reject::Invalid(_))
    ));
}

#[test]
fn channels_sync_with_their_category_until_edited() {
    let mut c = C::new(1);
    let chan = c.general();
    let cat = c.st().channels[&chan].category.unwrap();
    let m0 = c.id(0);
    let deny_send = |scope| Action::SetOverwrite { scope, target: Target::Role(EVERYONE_ROLE), allow: Perms::empty(), deny: Perms::SEND_MESSAGES };
    // A category overwrite reaches its synced channels.
    assert_eq!(c.act(None, deny_send(Scope::Category(cat))), None);
    assert!(!c.st().can_send(&m0, &chan, c.t));
    // Editing the channel breaks the sync and starts from the category's overwrites.
    assert_eq!(c.act(None, Action::SetOverwrite { scope: Scope::Channel(chan), target: Target::Member(m0), allow: Perms::SEND_MESSAGES, deny: Perms::empty() }), None);
    let s = c.st();
    assert!(!s.channels[&chan].synced);
    assert!(s.channels[&chan].overwrites.contains_key(&Target::Role(EVERYONE_ROLE)), "copied from the category");
    assert!(s.can_send(&m0, &chan, c.t));
    // Clearing the category overwrite no longer affects the unsynced channel.
    assert_eq!(c.act(None, Action::ClearOverwrite { scope: Scope::Category(cat), target: Target::Role(EVERYONE_ROLE) }), None);
    assert!(c.st().channels[&chan].overwrites.contains_key(&Target::Role(EVERYONE_ROLE)));
    // Moving back with sync restores the category's (now empty) overwrites.
    assert_eq!(c.act(None, Action::MoveChannel { id: chan, category: Some(cat), position: 0, sync: true }), None);
    assert!(c.st().channels[&chan].synced && c.st().overwrites(&c.st().channels[&chan]).is_empty());
}

#[test]
fn categories_and_channel_order() {
    let mut c = C::new(0);
    let cat = [8; 16];
    assert_eq!(c.act(None, Action::CreateCategory { id: cat, name: "Games".into() }), None);
    for (i, n) in ["a", "b", "c"].iter().enumerate() {
        assert_eq!(c.act(None, Action::CreateChannelIn { id: [20 + i as u8; 16], name: (*n).into(), kind: ChannelKind::Text, topic: String::new(), category: Some(cat) }), None);
    }
    assert_eq!(c.st().siblings(Some(cat)), vec![[20; 16], [21; 16], [22; 16]]);
    assert_eq!(c.act(None, Action::MoveChannel { id: [22; 16], category: Some(cat), position: 0, sync: true }), None);
    assert_eq!(c.st().siblings(Some(cat)), vec![[22; 16], [20; 16], [21; 16]]);
    // Deleting the category keeps its channels, uncategorized.
    assert_eq!(c.act(None, Action::DeleteCategory { id: cat }), None);
    assert_eq!(c.st().siblings(None), vec![[22; 16], [20; 16], [21; 16]]);
    // Legacy string categories map onto category entities.
    assert_eq!(c.act(None, Action::CreateChannel { id: [30; 16], name: "x".into(), kind: ChannelKind::Text, topic: String::new(), category: "text channels".into() }), None);
    let chan = c.general();
    assert_eq!(c.st().channels[&[30; 16]].category, c.st().channels[&chan].category);
    // Category order must list each category once.
    let cats: Vec<CategoryId> = c.st().categories.keys().copied().rev().collect();
    assert_eq!(c.act(None, Action::ReorderCategories { order: cats[..1].to_vec() }).map(|_| ()), Some(()));
    assert_eq!(c.act(None, Action::ReorderCategories { order: cats.clone() }), None);
    assert_eq!(c.st().categories[&cats[0]].position, 0);
}

#[test]
fn pins_nicknames_slowmode_and_role_order() {
    let mut c = C::new(2);
    let chan = c.general();
    let (m0, m1) = (c.id(0), c.id(1));
    // Pins need MANAGE_MESSAGES in the channel.
    assert!(matches!(c.act(Some(0), Action::Pin { channel: chan, message: [1; 16] }), Some(Reject::MissingPerm(_))));
    assert_eq!(c.act(None, Action::Pin { channel: chan, message: [1; 16] }), None);
    assert_eq!(c.act(None, Action::Pin { channel: chan, message: [1; 16] }), Some(Reject::Duplicate));
    assert_eq!(c.act(None, Action::DeleteMessage { channel: chan, message: [1; 16], reason: String::new() }), None);
    assert!(c.st().channels[&chan].pins.is_empty(), "deleting a message unpins it");
    // Nicknames: yourself with CHANGE_NICKNAME (default), others with MANAGE_NICKNAMES.
    assert_eq!(c.act(Some(0), Action::SetNickname { member: m0, nick: "Zero".into() }), None);
    assert_eq!(c.st().members[&m0].shown_name(), "Zero");
    assert!(matches!(c.act(Some(0), Action::SetNickname { member: m1, nick: "x".into() }), Some(Reject::MissingPerm(_))));
    assert_eq!(c.act(None, Action::SetNickname { member: m0, nick: String::new() }), None);
    assert_eq!(c.st().members[&m0].shown_name(), "m0");
    // Slowmode is capped and moderators skip it.
    assert!(matches!(c.act(None, Action::SetSlowmode { channel: chan, secs: MAX_SLOWMODE + 1 }), Some(Reject::Invalid(_))));
    assert_eq!(c.act(None, Action::SetSlowmode { channel: chan, secs: 30 }), None);
    assert!(!c.st().slowmode_exempt(&m0, &chan));
    assert!(c.st().slowmode_exempt(&c.owner_id(), &chan));
    // Role order: a manager reorders only roles below its own.
    let r1 = c.role(1, Perms::empty());
    let r2 = c.role(2, Perms::empty());
    let mgr = c.role(3, Perms::MANAGE_ROLES);
    c.give(0, mgr);
    assert_eq!(c.act(Some(0), Action::ReorderRoles { order: vec![r2, r1] }), None);
    assert!(c.st().roles[&r2].position < c.st().roles[&r1].position);
    assert_eq!(c.act(Some(0), Action::ReorderRoles { order: vec![mgr, r1] }), Some(Reject::Outranked));
}

#[test]
fn legacy_everyone_role_keeps_working() {
    let mut c = C::new(1);
    // An older client edits @everyone with only pre-v3 bits.
    assert_eq!(c.act(None, Action::EditRole { id: EVERYONE_ROLE, name: "everyone".into(), color: 0, perms: Perms::SEND_MESSAGES | Perms::INVITE }), None);
    let chan = c.general();
    let m0 = c.id(0);
    assert!(c.st().can_view(&m0, &chan) && c.st().can_send(&m0, &chan, c.t));
}

fn png(seed: u8) -> Vec<u8> {
    let mut v = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    v.extend([seed; 40]);
    v
}

#[test]
fn custom_emojis_need_the_permission_and_valid_images() {
    let mut c = C::new(2);
    let add = |name: &str, image: Vec<u8>| Action::AddEmoji { name: name.into(), image, animated: false };

    // Members without Manage emoji can't add one.
    assert!(matches!(c.act(Some(0), add("party", png(1))), Some(Reject::MissingPerm(_))));
    let r = c.role(1, Perms::MANAGE_EMOJIS);
    c.give(0, r);
    assert_eq!(c.act(Some(0), add("party", png(1))), None);
    let id = emoji_id(&png(1));
    let e = &c.st().emojis[&id];
    assert_eq!((e.name.as_str(), e.by, e.animated), ("party", c.id(0), false));
    // The log keeps the action, not a second copy of the image.
    assert!(matches!(&c.st().mod_log.last().unwrap().action, Action::AddEmoji { image, .. } if image.is_empty()));

    // Bad names, duplicates, non-images and oversized images are refused.
    for bad in ["x", "has space", "émoji", &"a".repeat(33)] {
        assert!(matches!(c.act(None, add(bad, png(2))), Some(Reject::Invalid(_))), "{bad}");
    }
    assert!(matches!(c.act(None, add("PARTY", png(2))), Some(Reject::Invalid(_))), "names are unique, ignoring case");
    assert!(matches!(c.act(None, add("again", png(1))), Some(Reject::Invalid(_))), "the same image twice");
    assert!(matches!(c.act(None, add("text", b"not an image at all".to_vec())), Some(Reject::Invalid(_))));
    let mut big = png(3);
    big.resize(MAX_EMOJI_STATIC + 1, 0);
    assert!(matches!(c.act(None, add("big", big.clone())), Some(Reject::Invalid(_))));
    // Animated ones may be larger, up to their own limit.
    let mut gif = b"GIF89a".to_vec();
    gif.resize(MAX_EMOJI_STATIC + 1, 7);
    assert_eq!(c.act(None, Action::AddEmoji { name: "dance".into(), image: gif, animated: true }), None);

    // Rename and delete.
    assert!(matches!(c.act(None, Action::RenameEmoji { id, name: "dance".into() }), Some(Reject::Invalid(_))));
    assert_eq!(c.act(None, Action::RenameEmoji { id, name: "celebrate".into() }), None);
    assert_eq!(c.st().emojis[&id].name, "celebrate");
    assert!(matches!(c.act(Some(1), Action::DeleteEmoji { id }), Some(Reject::MissingPerm(_))));
    assert_eq!(c.act(Some(0), Action::DeleteEmoji { id }), None);
    assert!(!c.st().emojis.contains_key(&id));
    assert_eq!(c.act(None, Action::DeleteEmoji { id }), Some(Reject::NotFound));

    // At most MAX_EMOJIS.
    let have = c.st().emojis.len();
    for i in 0..(MAX_EMOJIS - have) {
        assert_eq!(c.act(None, add(&format!("e{i}"), png(100 + i as u8))), None);
    }
    assert!(matches!(c.act(None, add("onemore", png(250))), Some(Reject::Invalid(_))));
}

#[test]
fn a_storage_policy_switches_features_off_and_clears_what_they_stored() {
    let mut c = C::new(2);
    let chan = c.general();
    let m0 = c.id(0);
    let all = Policy::default();
    assert_eq!(c.act(None, Action::SetNickname { member: m0, nick: "Zero".into() }), None);
    assert_eq!(c.act(None, Action::Pin { channel: chan, message: [1; 16] }), None);
    assert_eq!(c.act(None, Action::AddEmoji { name: "party".into(), image: png(1), animated: false }), None);

    // Not before the upgrade, not by a member, not with nonsense in it.
    assert!(matches!(c.act(None, Action::SetStoragePolicy(all.clone())), Some(Reject::Invalid(_))));
    assert_eq!(c.op(None, OpKind::Upgrade { proto: PROTO_V4 }), None);
    assert!(matches!(c.act(Some(0), Action::SetStoragePolicy(all.clone())), Some(Reject::MissingPerm(_))));
    let too_long = Policy { retention_days: MAX_RETENTION_DAYS + 1, ..all.clone() };
    assert!(matches!(c.act(None, Action::SetStoragePolicy(too_long)), Some(Reject::Invalid(_))));

    let lean = Policy {
        retention_days: 30,
        channel_retention: [(chan, 7), ([77; 16], 1)].into_iter().collect(),
        attachments: false,
        reactions: false,
        pins: false,
        nicknames: false,
        emojis: false,
        private_channels: false,
        ..all.clone()
    };
    assert_eq!(c.act(None, Action::SetStoragePolicy(lean)), None);
    let st = c.st();
    assert_eq!(st.policy.retention_ms(&chan), Some(7 * DAY));
    assert_eq!(st.policy.retention_ms(&[5; 16]), Some(30 * DAY));
    assert_eq!(st.policy.channel_retention.len(), 1, "a channel that does not exist is not kept");
    assert!(st.emojis.is_empty() && st.channels[&chan].pins.is_empty());
    assert_eq!(st.members[&m0].shown_name(), "m0");
    assert!(!st.can_attach(&m0, &chan, c.t) && !st.can_react(&m0, &chan, c.t));
    assert!(st.can_send(&m0, &chan, c.t));

    // What is switched off is refused from then on, for the owner too.
    assert!(matches!(c.act(None, Action::Pin { channel: chan, message: [2; 16] }), Some(Reject::Invalid(_))));
    assert!(matches!(c.act(None, Action::SetNickname { member: m0, nick: "Z".into() }), Some(Reject::Invalid(_))));
    assert!(matches!(c.act(None, Action::AddEmoji { name: "two".into(), image: png(2), animated: false }), Some(Reject::Invalid(_))));
    assert!(matches!(
        c.act(None, Action::SetOverwrite { scope: Scope::Channel(chan), target: Target::Role(EVERYONE_ROLE), allow: Perms::empty(), deny: Perms::VIEW_CHANNEL }),
        Some(Reject::Invalid(_))
    ));
    // And comes back when switched on again.
    assert_eq!(c.act(None, Action::SetStoragePolicy(all)), None);
    assert_eq!(c.act(None, Action::Pin { channel: chan, message: [2; 16] }), None);
    assert_eq!(c.st().policy.retention_ms(&chan), None);
}

#[test]
fn nobody_moderates_a_dm() {
    let mut c = C::dm();
    let chan = c.general();
    let other = c.id(0);
    let no = Some(Reject::Invalid("a direct message has no settings or moderation"));
    assert_eq!(c.act(None, Action::DeleteMessage { channel: chan, message: [1; 16], reason: String::new() }), no);
    assert_eq!(c.act(None, Action::RestoreMessage { channel: chan, message: [1; 16] }), no);
    assert_eq!(c.act(None, Action::Kick { member: other, reason: String::new() }), no);
    assert_eq!(c.act(None, Action::Timeout { member: other, until_ts: T0 + DAY, reason: String::new() }), no);
    assert!(c.st().members.contains_key(&other));
}
