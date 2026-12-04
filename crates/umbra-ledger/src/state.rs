use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use umbra_crypto::sig::HybridVerifyingKey;

use crate::{
    Action, CategoryId, ChannelId, ChannelKind, EVERYONE_ROLE, EmojiId, MAX_EMOJIS, MemberId, MessageId, OpHash, OpKind, PROTO_MAX, PROTO_V4, Perms,
    RoleId, Scope, SignedOp, Target,
};

/// Most pinned messages per channel.
pub const MAX_PINS: usize = 50;
/// Longest slowmode, in seconds (6 hours).
pub const MAX_SLOWMODE: u32 = 21_600;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Member {
    pub id: MemberId,
    pub vk: HybridVerifyingKey,
    pub display_name: String,
    /// Community-specific name set by the member or a moderator.
    pub nick: Option<String>,
    pub roles: BTreeSet<RoleId>,
    pub joined_ts: u64,
    pub timeout_until: u64,
}

impl Member {
    /// The name shown in this community.
    pub fn shown_name(&self) -> &str {
        self.nick.as_deref().unwrap_or(&self.display_name)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Role {
    pub id: RoleId,
    pub name: String,
    pub color: u32,
    pub perms: Perms,
    /// 0 is @everyone; higher outranks lower.
    pub position: u32,
    /// Shown as its own group in the member list.
    pub hoist: bool,
    pub mentionable: bool,
    /// An emoji shown next to members' names.
    pub icon: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overwrite {
    pub allow: Perms,
    pub deny: Perms,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Category {
    pub id: CategoryId,
    pub name: String,
    pub position: u32,
    pub overwrites: BTreeMap<Target, Overwrite>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Channel {
    pub id: ChannelId,
    pub name: String,
    pub kind: ChannelKind,
    pub topic: String,
    pub category: Option<CategoryId>,
    /// Position among the channels of the same category.
    pub position: u32,
    /// Uses its category's overwrites instead of its own.
    pub synced: bool,
    pub overwrites: BTreeMap<Target, Overwrite>,
    pub slowmode_secs: u32,
    pub pins: Vec<MessageId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Invite {
    pub id: [u8; 16],
    pub secret: [u8; 32],
    pub creator: MemberId,
    pub max_uses: u32,
    pub uses: u32,
    pub expires_ts: u64,
}

/// A community's custom emoji.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Emoji {
    pub name: String,
    pub image: Vec<u8>,
    pub animated: bool,
    /// Who added it.
    pub by: MemberId,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ModLogEntry {
    pub op: OpHash,
    pub ts: u64,
    pub actor: MemberId,
    pub action: Action,
}

/// Side effects the application layer must carry out (such as MLS membership changes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    MemberJoined(MemberId),
    /// Member left, was kicked or banned. Their MLS leaf must be removed and
    /// the routing secret rotated.
    MemberRemoved(MemberId),
    MessageDeleted(ChannelId, MessageId),
    MessageRestored(ChannelId, MessageId),
    /// Who may view some channel may have changed (roles, overwrites,
    /// channels or categories). Private channel groups must be reconciled.
    AccessChanged,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Reject {
    #[error("author is not a member")]
    NotMember,
    #[error("missing permission {0:?}")]
    MissingPerm(Perms),
    #[error("community voting was removed")]
    VotingRemoved,
    #[error("author is timed out")]
    TimedOut,
    #[error("target not found")]
    NotFound,
    #[error("target outranks author")]
    Outranked,
    #[error("member is banned")]
    Banned,
    #[error("invite invalid, expired or exhausted")]
    BadInvite,
    #[error("only the owner can do that")]
    NotOwner,
    #[error("already done")]
    Duplicate,
    #[error("unexpected genesis")]
    Genesis,
    #[error("invalid: {0}")]
    Invalid(&'static str),
    /// Set aside because a checkpoint, an upgrade or a change of owner was
    /// accepted beside it. Its author should write it again.
    #[error("overtaken by a checkpoint")]
    Void,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct State {
    pub id: [u8; 32],
    pub name: String,
    pub rules: String,
    /// Holds every permission, outranks everyone and cannot be removed.
    pub owner: MemberId,
    pub members: BTreeMap<MemberId, Member>,
    pub banned: BTreeMap<MemberId, String>,
    /// Members who left or were kicked (they may rejoin with a new invite).
    pub departed: BTreeSet<MemberId>,
    pub roles: BTreeMap<RoleId, Role>,
    pub categories: BTreeMap<CategoryId, Category>,
    pub channels: BTreeMap<ChannelId, Channel>,
    pub invites: BTreeMap<[u8; 16], Invite>,
    pub deleted_messages: BTreeSet<(ChannelId, MessageId)>,
    pub relays: Vec<String>,
    pub is_dm: bool,
    pub blocklists: Vec<String>,
    pub icon: Vec<u8>,
    pub emojis: BTreeMap<EmojiId, Emoji>,
    /// Members may not use this community's emojis anywhere else.
    pub emojis_private: bool,
    pub mod_log: Vec<ModLogEntry>,
    pub op_count: u64,
    // Checkpoints sign a hash of this struct's encoding ([`State::digest`]).
    // Any change to it, or to a type inside it, changes that hash for
    // everyone: it needs a new protocol version, and the golden test in
    // `ledger.rs` will say so.
    /// 0 until the owner upgrades the community; then [`PROTO_V4`] or later.
    pub proto: u16,
    pub policy: crate::Policy,
}

/// Entries of the moderation log a checkpoint keeps.
pub const MOD_LOG_KEEP: usize = 200;

/// Deterministic ID derivation for default channels created at genesis.
pub fn derived_id(community: &[u8; 32], label: &str) -> [u8; 16] {
    let h = umbra_crypto::hash(&[community, label.as_bytes()]);
    h[..16].try_into().expect("16 bytes")
}

fn apply_ow(p: &mut Perms, o: Overwrite) {
    *p = p.difference(o.deny).union(o.allow);
}

impl State {
    pub fn genesis(op: &SignedOp) -> Result<Self, Reject> {
        let OpKind::Genesis { name, founder_name, relays, is_dm, .. } = &op.op.kind else {
            return Err(Reject::Genesis);
        };
        if !op.op.parents.is_empty() || op.op.lamport != 0 {
            return Err(Reject::Genesis);
        }
        let id = op.op.community;
        let owner = op.author_id();
        let mut roles = BTreeMap::new();
        roles.insert(
            EVERYONE_ROLE,
            Role {
                id: EVERYONE_ROLE,
                name: "everyone".into(),
                color: 0x99aab5,
                perms: Perms::default_everyone(),
                position: 0,
                hoist: false,
                mentionable: false,
                icon: String::new(),
            },
        );
        let mut categories = BTreeMap::new();
        let mut channels = BTreeMap::new();
        for (pos, (cat_label, cat_name, ch_label, kind)) in [
            ("category:text", "Text Channels", "general", ChannelKind::Text),
            ("category:voice", "Voice Channels", "Lounge", ChannelKind::Voice),
        ]
        .into_iter()
        .enumerate()
        {
            let cat = derived_id(&id, cat_label);
            categories.insert(
                cat,
                Category { id: cat, name: cat_name.into(), position: pos as u32, overwrites: BTreeMap::new() },
            );
            let cid = derived_id(&id, ch_label);
            channels.insert(
                cid,
                Channel {
                    id: cid,
                    name: ch_label.into(),
                    kind,
                    topic: String::new(),
                    category: Some(cat),
                    position: 0,
                    synced: true,
                    overwrites: BTreeMap::new(),
                    slowmode_secs: 0,
                    pins: Vec::new(),
                },
            );
        }
        let mut members = BTreeMap::new();
        members.insert(
            owner,
            Member {
                id: owner,
                vk: op.op.author.clone(),
                display_name: sanitize_name(founder_name),
                nick: None,
                roles: BTreeSet::new(),
                joined_ts: op.op.ts,
                timeout_until: 0,
            },
        );
        Ok(Self {
            id,
            name: sanitize_name(name),
            rules: String::new(),
            owner,
            members,
            banned: BTreeMap::new(),
            departed: BTreeSet::new(),
            roles,
            categories,
            channels,
            invites: BTreeMap::new(),
            deleted_messages: BTreeSet::new(),
            relays: relays.iter().take(16).cloned().collect(),
            is_dm: *is_dm,
            blocklists: Vec::new(),
            icon: Vec::new(),
            emojis: BTreeMap::new(),
            emojis_private: false,
            mod_log: Vec::new(),
            op_count: 1,
            proto: 0,
            policy: crate::Policy::default(),
        })
    }

    /// The hash a checkpoint signs.
    pub fn digest(&self) -> [u8; 32] {
        umbra_crypto::hash(&[b"umbra-state", &postcard::to_stdvec(self).expect("serializable")])
    }

    /// Drop what no longer matters at a checkpoint taken at `ts`: old
    /// moderation log entries, invites that are spent or expired, and
    /// overwrites for people who are gone. Every member compacts the same
    /// way at the same point, so the result is still one shared state.
    pub fn compact(&mut self, ts: u64) {
        if self.mod_log.len() > MOD_LOG_KEEP {
            let extra = self.mod_log.len() - MOD_LOG_KEEP;
            self.mod_log.drain(..extra);
        }
        self.invites.retain(|_, i| i.uses < i.max_uses && i.expires_ts > ts);
        let members = &self.members;
        let live = |t: &Target, _: &mut Overwrite| match t {
            Target::Member(m) => members.contains_key(m),
            Target::Role(_) => true,
        };
        for c in self.channels.values_mut() {
            c.overwrites.retain(live);
        }
        for c in self.categories.values_mut() {
            c.overwrites.retain(live);
        }
        let channels = &self.channels;
        self.policy.channel_retention.retain(|c, _| channels.contains_key(c));
    }

    /// Apply an op that the ledger has accepted onto the spine.
    pub fn apply_spine(&mut self, sop: &SignedOp, hash: OpHash) -> Result<Vec<Effect>, Reject> {
        let author = sop.author_id();
        match &sop.op.kind {
            OpKind::Upgrade { proto } => {
                if !self.is_owner(&author) {
                    return Err(Reject::NotOwner);
                }
                if *proto <= self.proto || *proto < PROTO_V4 {
                    return Err(Reject::Duplicate);
                }
                if *proto > PROTO_MAX {
                    return Err(Reject::Invalid("this community needs a newer version of the app"));
                }
                self.proto = *proto;
                self.op_count += 1;
                Ok(vec![Effect::AccessChanged])
            }
            OpKind::Checkpoint { .. } => {
                if !self.is_owner(&author) {
                    return Err(Reject::NotOwner);
                }
                if self.proto < PROTO_V4 {
                    return Err(Reject::Invalid("checkpoints need an upgraded community"));
                }
                // Changes nothing: the state a checkpoint signs is the
                // state that follows it.
                Ok(vec![])
            }
            _ => self.apply(sop, hash),
        }
    }

    /// Members whose MLS leaves must be removed: banned or departed, and not
    /// re-admitted since.
    pub fn should_be_removed(&self, member: &MemberId) -> bool {
        !self.members.contains_key(member) && (self.banned.contains_key(member) || self.departed.contains(member))
    }

    pub fn is_owner(&self, member: &MemberId) -> bool {
        self.owner == *member
    }

    /// Community-wide permissions: @everyone plus the member's roles.
    pub fn perms(&self, member: &MemberId) -> Perms {
        let Some(m) = self.members.get(member) else { return Perms::empty() };
        if self.is_owner(member) {
            return Perms::all();
        }
        let mut p = self.roles.get(&EVERYONE_ROLE).map(|r| r.perms).unwrap_or_default();
        for r in &m.roles {
            if let Some(role) = self.roles.get(r) {
                p |= role.perms;
            }
        }
        if self.is_dm {
            // Either side of a DM may ask the other back in after they closed it.
            p |= Perms::INVITE;
        }
        if p.contains(Perms::ADMIN) { Perms::all() } else { p }
    }

    /// The overwrites that apply to a channel: its category's while synced.
    pub fn overwrites<'a>(&'a self, ch: &'a Channel) -> &'a BTreeMap<Target, Overwrite> {
        match (ch.synced, ch.category.and_then(|c| self.categories.get(&c))) {
            (true, Some(cat)) => &cat.overwrites,
            _ => &ch.overwrites,
        }
    }

    /// Permissions in one channel, the way Discord computes them: base
    /// permissions, then the @everyone overwrite, then all role overwrites
    /// (denies, then allows), then the member's own. Owners and ADMIN skip
    /// overwrites. Without VIEW_CHANNEL a member has nothing in the channel.
    pub fn channel_perms(&self, member: &MemberId, channel: &ChannelId) -> Perms {
        let Some(ch) = self.channels.get(channel) else { return Perms::empty() };
        self.perms_with(member, self.overwrites(ch))
    }

    /// Permissions under one set of overwrites (a channel's or a category's).
    fn perms_with(&self, member: &MemberId, ows: &BTreeMap<Target, Overwrite>) -> Perms {
        let base = self.perms(member);
        if base.contains(Perms::ADMIN) {
            return base;
        }
        let Some(m) = self.members.get(member) else { return Perms::empty() };
        let mut p = base;
        if let Some(o) = ows.get(&Target::Role(EVERYONE_ROLE)) {
            apply_ow(&mut p, *o);
        }
        let mut agg = Overwrite::default();
        for r in &m.roles {
            if let Some(o) = ows.get(&Target::Role(*r)) {
                agg.allow |= o.allow;
                agg.deny |= o.deny;
            }
        }
        apply_ow(&mut p, agg);
        if let Some(o) = ows.get(&Target::Member(*member)) {
            apply_ow(&mut p, *o);
        }
        if !p.contains(Perms::VIEW_CHANNEL) { Perms::empty() } else { p }
    }

    /// Permissions over everything a scope covers: a channel's own, or for
    /// a category what its overwrites give and what the member has in every
    /// channel inside it.
    pub fn scope_perms(&self, member: &MemberId, scope: &Scope) -> Perms {
        match scope {
            Scope::Channel(id) => self.channel_perms(member, id),
            Scope::Category(id) => {
                let Some(cat) = self.categories.get(id) else { return Perms::empty() };
                let own = self.perms_with(member, &cat.overwrites);
                self.channels.values().filter(|c| c.category == Some(*id)).fold(own, |p, c| p & self.channel_perms(member, &c.id))
            }
        }
    }

    /// The scopes whose permissions an action needs, besides the community's.
    fn action_scopes(action: &Action) -> Vec<Scope> {
        match action {
            Action::SetOverwrite { scope, .. } | Action::ClearOverwrite { scope, .. } => vec![*scope],
            Action::DeleteChannel { id } => vec![Scope::Channel(*id)],
            Action::MoveChannel { id, category, sync, .. } => {
                let mut v = vec![Scope::Channel(*id)];
                if let (true, Some(c)) = (sync, category) {
                    v.push(Scope::Category(*c));
                }
                v
            }
            _ => Vec::new(),
        }
    }

    /// The overwrite bits an action changes: whatever would differ in some
    /// target's allow or deny once it is applied.
    fn overwrite_change(&self, action: &Action) -> Perms {
        let diff = |a: Overwrite, b: Overwrite| (a.allow ^ b.allow) | (a.deny ^ b.deny);
        let map = |scope: &Scope| match scope {
            Scope::Channel(id) => self.channels.get(id).map(|c| self.overwrites(c)),
            Scope::Category(id) => self.categories.get(id).map(|c| &c.overwrites),
        };
        let old = |scope: &Scope, target: &Target| map(scope).and_then(|m| m.get(target)).copied().unwrap_or_default();
        match action {
            Action::SetOverwrite { scope, target, allow, deny } => diff(old(scope, target), Overwrite { allow: *allow, deny: *deny }),
            Action::ClearOverwrite { scope, target } => diff(old(scope, target), Overwrite::default()),
            Action::MoveChannel { id, category: Some(cat), sync: true, .. } => {
                let (Some(from), Some(to)) = (map(&Scope::Channel(*id)), map(&Scope::Category(*cat))) else { return Perms::empty() };
                from.keys()
                    .chain(to.keys())
                    .map(|t| diff(from.get(t).copied().unwrap_or_default(), to.get(t).copied().unwrap_or_default()))
                    .fold(Perms::empty(), |a, b| a | b)
            }
            _ => Perms::empty(),
        }
    }

    /// Whether a member without any roles could see the channel. A channel
    /// that @everyone cannot see is private and gets its own key group.
    pub fn is_private(&self, channel: &ChannelId) -> bool {
        let Some(ch) = self.channels.get(channel) else { return false };
        let mut p = self.roles.get(&EVERYONE_ROLE).map(|r| r.perms).unwrap_or_default();
        if let Some(o) = self.overwrites(ch).get(&Target::Role(EVERYONE_ROLE)) {
            apply_ow(&mut p, *o);
        }
        !p.contains(Perms::VIEW_CHANNEL)
    }

    /// Members who can see a channel, sorted.
    pub fn viewers(&self, channel: &ChannelId) -> Vec<MemberId> {
        self.members.keys().filter(|m| self.can_view(m, channel)).copied().collect()
    }

    pub fn can_view(&self, member: &MemberId, channel: &ChannelId) -> bool {
        self.channel_perms(member, channel).contains(Perms::VIEW_CHANNEL)
    }

    /// Highest role position, used for hierarchy checks. The owner outranks all.
    pub fn rank(&self, member: &MemberId) -> u32 {
        if self.is_owner(member) {
            return u32::MAX;
        }
        self.members
            .get(member)
            .map(|m| m.roles.iter().filter_map(|r| self.roles.get(r)).map(|r| r.position).max().unwrap_or(0))
            .unwrap_or(0)
    }

    pub fn is_timed_out(&self, member: &MemberId, ts: u64) -> bool {
        self.members.get(member).is_some_and(|m| m.timeout_until > ts)
    }

    /// Whether `member` may post in `channel` at time `ts`. Clients use this to
    /// drop messages from banned, timed-out or unauthorized senders.
    pub fn can_send(&self, member: &MemberId, channel: &ChannelId, ts: u64) -> bool {
        let Some(ch) = self.channels.get(channel) else { return false };
        let p = self.channel_perms(member, channel);
        if !p.contains(Perms::SEND_MESSAGES) || self.is_timed_out(member, ts) {
            return false;
        }
        ch.kind != ChannelKind::Announcement || p.contains(Perms::MANAGE_CHANNELS)
    }

    pub fn can_react(&self, member: &MemberId, channel: &ChannelId, ts: u64) -> bool {
        self.policy.reactions && self.channel_perms(member, channel).contains(Perms::ADD_REACTIONS) && !self.is_timed_out(member, ts)
    }

    pub fn can_attach(&self, member: &MemberId, channel: &ChannelId, ts: u64) -> bool {
        self.policy.attachments && self.can_send(member, channel, ts) && self.channel_perms(member, channel).contains(Perms::ATTACH_FILES)
    }

    /// Joining a voice channel's call.
    pub fn can_connect(&self, member: &MemberId, channel: &ChannelId, ts: u64) -> bool {
        self.channel_perms(member, channel).contains(Perms::CONNECT_VOICE) && !self.is_timed_out(member, ts)
    }

    /// Members who skip a channel's slowmode.
    pub fn slowmode_exempt(&self, member: &MemberId, channel: &ChannelId) -> bool {
        self.channel_perms(member, channel).intersects(Perms::MANAGE_MESSAGES | Perms::MANAGE_CHANNELS)
    }

    /// Channel ids of one category (or uncategorized), in display order.
    pub fn siblings(&self, category: Option<CategoryId>) -> Vec<ChannelId> {
        let mut v: Vec<&Channel> = self.channels.values().filter(|c| c.category == category).collect();
        v.sort_by_key(|c| (c.position, c.id));
        v.into_iter().map(|c| c.id).collect()
    }

    fn may_act_directly(&self, author: &MemberId, action: &Action) -> Result<(), Reject> {
        // A DM has no moderators and nothing to configure: whoever opened it
        // is its owner only so the ledger has one, not so they can police
        // or reshape the other side's conversation. The app never authors
        // an action in a DM.
        if self.is_dm {
            return Err(Reject::Invalid("a direct message has no settings or moderation"));
        }
        match action {
            Action::SetGovernance { .. } => return Err(Reject::VotingRemoved),
            Action::TransferOwnership { .. } => {
                return if self.is_owner(author) { Ok(()) } else { Err(Reject::NotOwner) };
            }
            Action::SetNickname { member, .. } if member == author => {
                let p = self.perms(author);
                return if p.intersects(Perms::CHANGE_NICKNAME | Perms::MANAGE_NICKNAMES) {
                    Ok(())
                } else {
                    Err(Reject::MissingPerm(Perms::CHANGE_NICKNAME))
                };
            }
            _ => {}
        }
        let p = match action.channel() {
            Some(ch) => self.channel_perms(author, &ch),
            None => self.perms(author),
        };
        let needed = action.required_perm();
        if !p.contains(needed) {
            return Err(Reject::MissingPerm(needed));
        }
        // Changing a channel's permissions, moving or deleting it needs the
        // permission in that channel (in every channel of a category), and
        // seeing it: server-wide MANAGE_CHANNELS does not reach a channel
        // the member is kept out of.
        for scope in Self::action_scopes(action) {
            let exists = match scope {
                Scope::Channel(id) => self.channels.contains_key(&id),
                Scope::Category(id) => self.categories.contains_key(&id),
            };
            if !exists {
                return Err(Reject::NotFound);
            }
            let need = needed | Perms::VIEW_CHANNEL;
            if !self.scope_perms(author, &scope).allows(need) {
                return Err(Reject::MissingPerm(need));
            }
        }
        Ok(())
    }

    /// Discord's hierarchy: nobody but the owner may act on a member whose
    /// highest role is at or above their own, touch a role at or above it,
    /// or hand out permissions they do not hold. ADMIN does not bypass this.
    fn check_hierarchy(&self, author: &MemberId, action: &Action) -> Result<(), Reject> {
        if self.is_owner(author) {
            return Ok(());
        }
        let my_rank = self.rank(author);
        let my_perms = self.perms(author);
        let target_member = match action {
            Action::Kick { member, .. }
            | Action::Ban { member, .. }
            | Action::Timeout { member, .. }
            | Action::AssignRole { member, .. }
            | Action::UnassignRole { member, .. }
            | Action::SetNickname { member, .. } => Some(member),
            Action::SetOverwrite { target: Target::Member(member), .. }
            | Action::ClearOverwrite { target: Target::Member(member), .. } => Some(member),
            _ => None,
        };
        if let Some(t) = target_member
            && t != author
            && (self.is_owner(t) || (self.members.contains_key(t) && self.rank(t) >= my_rank))
        {
            return Err(Reject::Outranked);
        }
        // Someone who left or was kicked has no roles any more, so their
        // rank cannot be checked; they may have outranked the author. Only
        // the owner acts on them (a ban, in practice). A moderator bans
        // while the person is still a member, which also removes them.
        if let Some(t) = target_member
            && t != author
            && !self.members.contains_key(t)
            && self.departed.contains(t)
        {
            return Err(Reject::Outranked);
        }
        let role = match action {
            Action::AssignRole { role, .. }
            | Action::UnassignRole { role, .. }
            | Action::EditRole { id: role, .. }
            | Action::DeleteRole { id: role }
            | Action::SetRoleStyle { id: role, .. } => Some(role),
            Action::SetOverwrite { target: Target::Role(role), .. }
            | Action::ClearOverwrite { target: Target::Role(role), .. }
                if *role != EVERYONE_ROLE =>
            {
                Some(role)
            }
            _ => None,
        };
        if let Some(r) = role
            && self.roles.get(r).is_some_and(|r| r.position >= my_rank)
        {
            return Err(Reject::Outranked);
        }
        if let Action::ReorderRoles { order } = action
            && order.iter().any(|r| self.roles.get(r).is_some_and(|r| r.position >= my_rank))
        {
            return Err(Reject::Outranked);
        }
        let granted = match action {
            // @everyone stores what an older client's role becomes, so judge that.
            Action::EditRole { id, perms, .. } if *id == EVERYONE_ROLE => perms.upgrade_legacy(),
            Action::CreateRole { perms, .. } | Action::EditRole { perms, .. } => *perms,
            _ => Perms::empty(),
        };
        if !my_perms.contains(granted) {
            return Err(Reject::MissingPerm(granted.difference(my_perms)));
        }
        // Nobody but the owner edits their own overwrite: clearing a deny
        // aimed at them lets them back in as surely as an allow does.
        if let Action::SetOverwrite { target: Target::Member(t), .. } | Action::ClearOverwrite { target: Target::Member(t), .. } = action
            && t == author
        {
            return Err(Reject::Invalid("you cannot change your own permission overwrite"));
        }
        // Overwrite bits changed must be ones the author holds where they apply.
        let changed = self.overwrite_change(action);
        if !changed.is_empty() {
            for scope in Self::action_scopes(action) {
                let here = self.scope_perms(author, &scope);
                if !here.contains(changed) {
                    return Err(Reject::MissingPerm(changed.difference(here)));
                }
            }
        }
        Ok(())
    }

    /// Apply one op that has already been checked structurally (signature,
    /// parents, clocks). Returns effects, or a rejection that leaves the state
    /// unchanged.
    pub fn apply(&mut self, sop: &SignedOp, hash: OpHash) -> Result<Vec<Effect>, Reject> {
        let author = sop.author_id();
        let ts = sop.op.ts;
        if matches!(sop.op.kind, OpKind::Genesis { .. }) {
            return Err(Reject::Genesis);
        }
        if !self.members.contains_key(&author) {
            return Err(if self.banned.contains_key(&author) { Reject::Banned } else { Reject::NotMember });
        }
        let mut effects = Vec::new();
        match &sop.op.kind {
            OpKind::Genesis { .. } => unreachable!(),
            OpKind::Join { member, display_name, invite } => {
                if !crate::fits(display_name, crate::MAX_NAME_CHARS) {
                    return Err(Reject::Invalid("that name is too long"));
                }
                if !self.perms(&author).contains(Perms::INVITE) {
                    return Err(Reject::MissingPerm(Perms::INVITE));
                }
                // As for creating an invite: a timed-out member admits nobody.
                if self.is_timed_out(&author, ts) {
                    return Err(Reject::TimedOut);
                }
                let mid = member.id();
                if self.banned.contains_key(&mid) {
                    return Err(Reject::Banned);
                }
                if self.members.contains_key(&mid) {
                    return Err(Reject::Duplicate);
                }
                // A DM is for two people, ever: either may come back after
                // closing it, nobody else may come in.
                if self.is_dm && !self.departed.contains(&mid) && self.members.len() + self.departed.len() >= 2 {
                    return Err(Reject::Invalid("a direct message has two people"));
                }
                let inv = self.invites.get_mut(invite).ok_or(Reject::BadInvite)?;
                if inv.uses >= inv.max_uses || ts > inv.expires_ts {
                    return Err(Reject::BadInvite);
                }
                inv.uses += 1;
                self.departed.remove(&mid);
                self.members.insert(
                    mid,
                    Member {
                        id: mid,
                        vk: member.clone(),
                        display_name: sanitize_name(display_name),
                        nick: None,
                        roles: BTreeSet::new(),
                        joined_ts: ts,
                        timeout_until: 0,
                    },
                );
                effects.push(Effect::MemberJoined(mid));
                effects.push(Effect::AccessChanged);
            }
            OpKind::Leave => {
                // A DM has nothing to hand over: either side may close it.
                if self.is_owner(&author) && self.members.len() > 1 && !self.is_dm {
                    return Err(Reject::Invalid("the owner must transfer ownership before leaving"));
                }
                self.members.remove(&author);
                self.departed.insert(author);
                effects.push(Effect::MemberRemoved(author));
                effects.push(Effect::AccessChanged);
            }
            OpKind::SetProfile { display_name } => {
                if !crate::fits(display_name, crate::MAX_NAME_CHARS) {
                    return Err(Reject::Invalid("that name is too long"));
                }
                self.members.get_mut(&author).ok_or(Reject::NotMember)?.display_name = sanitize_name(display_name);
            }
            OpKind::CreateInvite { id, secret, max_uses, expires_ts } => {
                if !self.perms(&author).contains(Perms::INVITE) {
                    return Err(Reject::MissingPerm(Perms::INVITE));
                }
                if self.is_timed_out(&author, ts) {
                    return Err(Reject::TimedOut);
                }
                if self.invites.contains_key(id) {
                    return Err(Reject::Duplicate);
                }
                self.invites.insert(
                    *id,
                    Invite { id: *id, secret: *secret, creator: author, max_uses: *max_uses, uses: 0, expires_ts: *expires_ts },
                );
            }
            OpKind::RevokeInvite { id } => {
                let inv = self.invites.get(id).ok_or(Reject::NotFound)?;
                if inv.creator != author && !self.perms(&author).contains(Perms::MANAGE_COMMUNITY) {
                    return Err(Reject::MissingPerm(Perms::MANAGE_COMMUNITY));
                }
                self.invites.remove(id);
            }
            OpKind::Act(action) => {
                action.check_limits().map_err(Reject::Invalid)?;
                if self.is_timed_out(&author, ts) {
                    return Err(Reject::TimedOut);
                }
                self.may_act_directly(&author, action)?;
                self.check_hierarchy(&author, action)?;
                effects.extend(self.exec(action, author, ts, hash)?);
            }
            OpKind::Propose { .. } | OpKind::Vote { .. } | OpKind::Enact { .. } | OpKind::Delegate { .. } => {
                return Err(Reject::VotingRemoved);
            }
            // These only ever take effect through `apply_spine`.
            OpKind::Upgrade { .. } | OpKind::Checkpoint { .. } => {
                return Err(Reject::Invalid("not accepted onto the spine"));
            }
        }
        self.op_count += 1;
        Ok(effects)
    }

    /// A category for a v1/v2 string category name, created on first use.
    fn legacy_category(&mut self, name: &str) -> Option<CategoryId> {
        let name = sanitize_name(name);
        if name.is_empty() {
            return None;
        }
        if let Some(c) = self.categories.values().find(|c| c.name.eq_ignore_ascii_case(&name)) {
            return Some(c.id);
        }
        let id = derived_id(&self.id, &format!("category:{}", name.to_lowercase()));
        let position = self.categories.values().map(|c| c.position + 1).max().unwrap_or(0);
        self.categories.insert(id, Category { id, name, position, overwrites: BTreeMap::new() });
        Some(id)
    }

    fn renumber(&mut self, category: Option<CategoryId>, order: Vec<ChannelId>) {
        for (i, id) in order.into_iter().enumerate() {
            if let Some(c) = self.channels.get_mut(&id) {
                c.category = category;
                c.position = i as u32;
            }
        }
    }

    fn insert_channel(&mut self, id: ChannelId, name: &str, kind: ChannelKind, topic: &str, category: Option<CategoryId>) -> Result<(), Reject> {
        if self.channels.contains_key(&id) {
            return Err(Reject::Duplicate);
        }
        if category.is_some_and(|c| !self.categories.contains_key(&c)) {
            return Err(Reject::NotFound);
        }
        let position = self.siblings(category).len() as u32;
        self.channels.insert(
            id,
            Channel {
                id,
                name: sanitize_channel(name),
                kind,
                topic: topic.chars().take(1024).collect(),
                category,
                position,
                synced: category.is_some(),
                overwrites: BTreeMap::new(),
                slowmode_secs: 0,
                pins: Vec::new(),
            },
        );
        Ok(())
    }

    fn move_channel(&mut self, id: ChannelId, category: Option<CategoryId>, position: u32, sync: bool) -> Result<(), Reject> {
        let ch = self.channels.get(&id).ok_or(Reject::NotFound)?;
        if category.is_some_and(|c| !self.categories.contains_key(&c)) {
            return Err(Reject::NotFound);
        }
        let old = ch.category;
        // Leaving a synced category without syncing keeps its permissions.
        if !(sync && category.is_some()) {
            self.unsync(&id);
        }
        let mut from: Vec<ChannelId> = self.siblings(old).into_iter().filter(|c| *c != id).collect();
        if old == category {
            from.insert((position as usize).min(from.len()), id);
            self.renumber(category, from);
        } else {
            self.renumber(old, from);
            let mut to = self.siblings(category);
            to.insert((position as usize).min(to.len()), id);
            self.renumber(category, to);
        }
        if sync && category.is_some() {
            let c = self.channels.get_mut(&id).expect("exists");
            c.synced = true;
            c.overwrites.clear();
        }
        Ok(())
    }

    /// Give a synced channel its own copy of the category's overwrites.
    fn unsync(&mut self, id: &ChannelId) {
        let Some(ch) = self.channels.get(id) else { return };
        if !ch.synced {
            return;
        }
        let ows = self.overwrites(ch).clone();
        let c = self.channels.get_mut(id).expect("exists");
        c.overwrites = ows;
        c.synced = false;
    }

    fn overwrite_map(&mut self, scope: &Scope) -> Result<&mut BTreeMap<Target, Overwrite>, Reject> {
        match scope {
            Scope::Channel(id) => {
                self.unsync(id);
                Ok(&mut self.channels.get_mut(id).ok_or(Reject::NotFound)?.overwrites)
            }
            Scope::Category(id) => Ok(&mut self.categories.get_mut(id).ok_or(Reject::NotFound)?.overwrites),
        }
    }

    fn exec(&mut self, action: &Action, actor: MemberId, ts: u64, op: OpHash) -> Result<Vec<Effect>, Reject> {
        let mut fx = Vec::new();
        match action {
            Action::CreateChannel { id, name, kind, topic, category } => {
                let cat = self.legacy_category(category);
                self.insert_channel(*id, name, *kind, topic, cat)?;
                fx.push(Effect::AccessChanged);
            }
            Action::CreateChannelIn { id, name, kind, topic, category } => {
                self.insert_channel(*id, name, *kind, topic, *category)?;
                fx.push(Effect::AccessChanged);
            }
            Action::EditChannel { id, name, topic, category } => {
                let c = self.channels.get_mut(id).ok_or(Reject::NotFound)?;
                c.name = sanitize_channel(name);
                c.topic = topic.chars().take(1024).collect();
                let old = c.category;
                let cat = self.legacy_category(category);
                if cat != old {
                    let end = self.siblings(cat).len() as u32;
                    self.move_channel(*id, cat, end, cat.is_some())?;
                    fx.push(Effect::AccessChanged);
                }
            }
            Action::EditChannelInfo { id, name, topic } => {
                let c = self.channels.get_mut(id).ok_or(Reject::NotFound)?;
                c.name = sanitize_channel(name);
                c.topic = topic.chars().take(1024).collect();
            }
            Action::MoveChannel { id, category, position, sync } => {
                self.move_channel(*id, *category, *position, *sync)?;
                fx.push(Effect::AccessChanged);
            }
            Action::DeleteChannel { id } => {
                let c = self.channels.remove(id).ok_or(Reject::NotFound)?;
                let rest = self.siblings(c.category);
                self.renumber(c.category, rest);
                fx.push(Effect::AccessChanged);
            }
            Action::SetSlowmode { channel, secs } => {
                if *secs > MAX_SLOWMODE {
                    return Err(Reject::Invalid("slowmode is at most 6 hours"));
                }
                self.channels.get_mut(channel).ok_or(Reject::NotFound)?.slowmode_secs = *secs;
            }
            Action::CreateCategory { id, name } => {
                if self.categories.contains_key(id) {
                    return Err(Reject::Duplicate);
                }
                let position = self.categories.values().map(|c| c.position + 1).max().unwrap_or(0);
                self.categories.insert(*id, Category { id: *id, name: sanitize_name(name), position, overwrites: BTreeMap::new() });
            }
            Action::EditCategory { id, name } => {
                self.categories.get_mut(id).ok_or(Reject::NotFound)?.name = sanitize_name(name);
            }
            Action::DeleteCategory { id } => {
                if !self.categories.contains_key(id) {
                    return Err(Reject::NotFound);
                }
                let inside = self.siblings(Some(*id));
                for c in &inside {
                    self.unsync(c);
                }
                self.categories.remove(id);
                let mut loose = self.siblings(None);
                loose.extend(inside);
                self.renumber(None, loose);
                let mut cats: Vec<&Category> = self.categories.values().collect();
                cats.sort_by_key(|c| (c.position, c.id));
                let order: Vec<CategoryId> = cats.into_iter().map(|c| c.id).collect();
                for (i, c) in order.iter().enumerate() {
                    self.categories.get_mut(c).expect("exists").position = i as u32;
                }
                fx.push(Effect::AccessChanged);
            }
            Action::ReorderCategories { order } => {
                let given: BTreeSet<&CategoryId> = order.iter().collect();
                if given.len() != order.len() || given.len() != self.categories.len() || order.iter().any(|c| !self.categories.contains_key(c)) {
                    return Err(Reject::Invalid("the order must list every category once"));
                }
                for (i, c) in order.iter().enumerate() {
                    self.categories.get_mut(c).expect("exists").position = i as u32;
                }
            }
            Action::SetOverwrite { scope, target, allow, deny } => {
                if !self.policy.private_channels && *target == Target::Role(EVERYONE_ROLE) && deny.contains(Perms::VIEW_CHANNEL) {
                    return Err(Reject::Invalid("private channels are switched off in this community"));
                }
                if !Perms::channel_scoped().contains(*allow | *deny) {
                    return Err(Reject::Invalid("that permission cannot be set per channel"));
                }
                if allow.intersects(*deny) {
                    return Err(Reject::Invalid("a permission cannot be both allowed and denied"));
                }
                match target {
                    Target::Role(r) if !self.roles.contains_key(r) => return Err(Reject::NotFound),
                    Target::Member(m) if !self.members.contains_key(m) => return Err(Reject::NotFound),
                    _ => {}
                }
                let map = self.overwrite_map(scope)?;
                if allow.is_empty() && deny.is_empty() {
                    map.remove(target);
                } else {
                    map.insert(*target, Overwrite { allow: *allow, deny: *deny });
                }
                fx.push(Effect::AccessChanged);
            }
            Action::ClearOverwrite { scope, target } => {
                self.overwrite_map(scope)?.remove(target).ok_or(Reject::NotFound)?;
                fx.push(Effect::AccessChanged);
            }
            Action::CreateRole { id, name, color, perms } => {
                if self.roles.contains_key(id) {
                    return Err(Reject::Duplicate);
                }
                let position = self.roles.values().map(|r| r.position).filter(|p| *p != u32::MAX).max().unwrap_or(0) + 1;
                self.roles.insert(
                    *id,
                    Role {
                        id: *id,
                        name: sanitize_name(name),
                        color: *color,
                        perms: *perms,
                        position,
                        hoist: false,
                        mentionable: false,
                        icon: String::new(),
                    },
                );
            }
            Action::EditRole { id, name, color, perms } => {
                let r = self.roles.get_mut(id).ok_or(Reject::NotFound)?;
                r.name = if *id == EVERYONE_ROLE { "everyone".into() } else { sanitize_name(name) };
                r.color = *color;
                r.perms = if *id == EVERYONE_ROLE { perms.upgrade_legacy() } else { *perms };
                fx.push(Effect::AccessChanged);
            }
            Action::SetRoleStyle { id, hoist, mentionable, icon } => {
                if *id == EVERYONE_ROLE {
                    return Err(Reject::Invalid("@everyone has no display settings"));
                }
                let r = self.roles.get_mut(id).ok_or(Reject::NotFound)?;
                r.hoist = *hoist;
                r.mentionable = *mentionable;
                r.icon = icon.chars().filter(|c| !c.is_control()).take(8).collect();
            }
            Action::ReorderRoles { order } => {
                let given: BTreeSet<&RoleId> = order.iter().collect();
                if given.len() != order.len() || order.iter().any(|r| *r == EVERYONE_ROLE || !self.roles.contains_key(r)) {
                    return Err(Reject::Invalid("the order must list existing roles once"));
                }
                let mut slots: Vec<u32> = order.iter().map(|r| self.roles[r].position).collect();
                slots.sort_unstable();
                for (r, pos) in order.iter().zip(slots) {
                    self.roles.get_mut(r).expect("exists").position = pos;
                }
            }
            Action::DeleteRole { id } => {
                if *id == EVERYONE_ROLE {
                    return Err(Reject::Invalid("cannot delete @everyone"));
                }
                self.roles.remove(id).ok_or(Reject::NotFound)?;
                for m in self.members.values_mut() {
                    m.roles.remove(id);
                }
                for c in self.channels.values_mut() {
                    c.overwrites.remove(&Target::Role(*id));
                }
                for c in self.categories.values_mut() {
                    c.overwrites.remove(&Target::Role(*id));
                }
                fx.push(Effect::AccessChanged);
            }
            Action::AssignRole { member, role } => {
                if !self.roles.contains_key(role) || *role == EVERYONE_ROLE {
                    return Err(Reject::NotFound);
                }
                self.members.get_mut(member).ok_or(Reject::NotFound)?.roles.insert(*role);
                fx.push(Effect::AccessChanged);
            }
            Action::UnassignRole { member, role } => {
                self.members.get_mut(member).ok_or(Reject::NotFound)?.roles.remove(role);
                fx.push(Effect::AccessChanged);
            }
            Action::SetNickname { member, nick } => {
                let n = sanitize_name(nick);
                if !n.is_empty() && !self.policy.nicknames {
                    return Err(Reject::Invalid("nicknames are switched off in this community"));
                }
                self.members.get_mut(member).ok_or(Reject::NotFound)?.nick = if n.is_empty() { None } else { Some(n) };
            }
            Action::TransferOwnership { to } => {
                if !self.members.contains_key(to) {
                    return Err(Reject::NotFound);
                }
                if *to == self.owner {
                    return Err(Reject::Duplicate);
                }
                self.owner = *to;
                fx.push(Effect::AccessChanged);
            }
            Action::Kick { member, .. } => {
                self.members.remove(member).ok_or(Reject::NotFound)?;
                self.departed.insert(*member);
                fx.push(Effect::MemberRemoved(*member));
                fx.push(Effect::AccessChanged);
            }
            Action::Ban { member, reason } => {
                if self.banned.contains_key(member) {
                    return Err(Reject::Duplicate);
                }
                if self.members.remove(member).is_some() {
                    fx.push(Effect::MemberRemoved(*member));
                    fx.push(Effect::AccessChanged);
                }
                self.banned.insert(*member, reason.chars().take(512).collect());
            }
            Action::Unban { member } => {
                self.banned.remove(member).ok_or(Reject::NotFound)?;
            }
            Action::Timeout { member, until_ts, .. } => {
                // Judged against the op's own time, so every member agrees.
                if *until_ts > ts.saturating_add(crate::MAX_TIMEOUT_MS) {
                    return Err(Reject::Invalid("a timeout lasts at most 28 days"));
                }
                self.members.get_mut(member).ok_or(Reject::NotFound)?.timeout_until = *until_ts;
            }
            Action::DeleteMessage { channel, message, .. } => {
                if !self.deleted_messages.insert((*channel, *message)) {
                    return Err(Reject::Duplicate);
                }
                if let Some(c) = self.channels.get_mut(channel) {
                    c.pins.retain(|m| m != message);
                }
                fx.push(Effect::MessageDeleted(*channel, *message));
            }
            Action::RestoreMessage { channel, message } => {
                if !self.deleted_messages.remove(&(*channel, *message)) {
                    return Err(Reject::NotFound);
                }
                fx.push(Effect::MessageRestored(*channel, *message));
            }
            Action::Pin { channel, message } => {
                if !self.policy.pins {
                    return Err(Reject::Invalid("pins are switched off in this community"));
                }
                if self.deleted_messages.contains(&(*channel, *message)) {
                    return Err(Reject::NotFound);
                }
                let c = self.channels.get_mut(channel).ok_or(Reject::NotFound)?;
                if c.pins.contains(message) {
                    return Err(Reject::Duplicate);
                }
                if c.pins.len() >= MAX_PINS {
                    return Err(Reject::Invalid("a channel holds at most 50 pins"));
                }
                c.pins.push(*message);
            }
            Action::Unpin { channel, message } => {
                let c = self.channels.get_mut(channel).ok_or(Reject::NotFound)?;
                let before = c.pins.len();
                c.pins.retain(|m| m != message);
                if c.pins.len() == before {
                    return Err(Reject::NotFound);
                }
            }
            Action::SetGovernance { .. } => return Err(Reject::VotingRemoved),
            Action::SetRelays { relays } => self.relays = relays.iter().take(16).cloned().collect(),
            Action::SetBlocklists { lists } => self.blocklists = lists.iter().take(32).cloned().collect(),
            Action::SetRules { rules } => self.rules = rules.chars().take(8000).collect(),
            Action::Rename { name } => self.name = sanitize_name(name),
            Action::SetIcon { icon } => {
                if !icon.is_empty() && !self.policy.icon {
                    return Err(Reject::Invalid("the community icon is switched off"));
                }
                crate::valid_icon(icon).map_err(Reject::Invalid)?;
                self.icon = icon.clone();
            }
            Action::AddEmoji { name, image, animated } => {
                if !self.policy.emojis {
                    return Err(Reject::Invalid("custom emojis are switched off in this community"));
                }
                crate::valid_emoji_image(image, *animated).map_err(Reject::Invalid)?;
                if !crate::valid_emoji_name(name) {
                    return Err(Reject::Invalid("an emoji name is 2 to 32 letters, digits or underscores"));
                }
                let id = crate::emoji_id(image);
                if self.emojis.contains_key(&id) {
                    return Err(Reject::Invalid("that emoji is already here"));
                }
                if self.emojis.values().any(|e| e.name.eq_ignore_ascii_case(name)) {
                    return Err(Reject::Invalid("another emoji has that name"));
                }
                if self.emojis.len() >= MAX_EMOJIS {
                    return Err(Reject::Invalid("this community has the most emojis it can hold"));
                }
                self.emojis.insert(id, Emoji { name: name.clone(), image: image.clone(), animated: *animated, by: actor });
            }
            Action::RenameEmoji { id, name } => {
                if !crate::valid_emoji_name(name) {
                    return Err(Reject::Invalid("an emoji name is 2 to 32 letters, digits or underscores"));
                }
                if self.emojis.iter().any(|(k, e)| k != id && e.name.eq_ignore_ascii_case(name)) {
                    return Err(Reject::Invalid("another emoji has that name"));
                }
                self.emojis.get_mut(id).ok_or(Reject::NotFound)?.name = name.clone();
            }
            Action::DeleteEmoji { id } => {
                self.emojis.remove(id).ok_or(Reject::NotFound)?;
            }
            Action::SetEmojiSharing { allow } => self.emojis_private = !allow,
            Action::SetStoragePolicy(policy) => {
                if self.proto < PROTO_V4 {
                    return Err(Reject::Invalid("upgrade the community first"));
                }
                policy.valid().map_err(Reject::Invalid)?;
                let mut policy = policy.clone();
                policy.channel_retention.retain(|c, _| self.channels.contains_key(c));
                // Switching a feature off also drops what it stored.
                if !policy.emojis {
                    self.emojis.clear();
                }
                if !policy.icon {
                    self.icon.clear();
                }
                if !policy.pins {
                    for c in self.channels.values_mut() {
                        c.pins.clear();
                    }
                }
                if !policy.nicknames {
                    for m in self.members.values_mut() {
                        m.nick = None;
                    }
                }
                self.policy = policy;
                fx.push(Effect::AccessChanged);
            }
        }
        // The log keeps what happened, not a second copy of every image.
        let logged = match action {
            Action::AddEmoji { name, animated, .. } => Action::AddEmoji { name: name.clone(), image: Vec::new(), animated: *animated },
            a => a.clone(),
        };
        self.mod_log.push(ModLogEntry { op, ts, actor, action: logged });
        Ok(fx)
    }
}

fn sanitize_name(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(64).collect::<String>().trim().to_owned()
}

fn sanitize_channel(s: &str) -> String {
    let n: String = s
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| if c.is_whitespace() { '-' } else { c })
        .take(48)
        .collect();
    if n.is_empty() { "channel".into() } else { n }
}
