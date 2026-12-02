use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use umbra_crypto::sig::HybridVerifyingKey;

use crate::{
    Action, ChannelId, ChannelKind, EVERYONE_ROLE, FOUNDER_ROLE, GovModel, Impact, MemberId, MessageId, OpHash,
    OpKind, Perms, RoleId, SignedOp, VoteChoice,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Member {
    pub id: MemberId,
    pub vk: HybridVerifyingKey,
    pub display_name: String,
    pub roles: BTreeSet<RoleId>,
    pub joined_ts: u64,
    pub timeout_until: u64,
    pub delegate: Option<MemberId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Role {
    pub id: RoleId,
    pub name: String,
    pub color: u32,
    pub perms: Perms,
    pub position: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Channel {
    pub id: ChannelId,
    pub name: String,
    pub kind: ChannelKind,
    pub topic: String,
    pub category: String,
    pub position: u32,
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proposal {
    pub hash: OpHash,
    pub author: MemberId,
    pub action: Action,
    pub rationale: String,
    pub created_ts: u64,
    pub expires_ts: u64,
    pub votes: BTreeMap<MemberId, VoteChoice>,
    pub enacted: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ModLogEntry {
    pub op: OpHash,
    pub ts: u64,
    pub actor: MemberId,
    pub action: Action,
    pub via_proposal: Option<OpHash>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Tally {
    pub yes: u64,
    pub no: u64,
    pub abstain: u64,
    pub eligible: u64,
    pub passes: bool,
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
    ProposalEnacted(OpHash),
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Reject {
    #[error("author is not a member")]
    NotMember,
    #[error("missing permission {0:?}")]
    MissingPerm(Perms),
    #[error("governance model requires a passed proposal for this action")]
    NeedsProposal,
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
    #[error("proposal expired")]
    Expired,
    #[error("proposal has not passed")]
    NotPassed,
    #[error("already done")]
    Duplicate,
    #[error("unexpected genesis")]
    Genesis,
    #[error("invalid: {0}")]
    Invalid(&'static str),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct State {
    pub id: [u8; 32],
    pub name: String,
    pub model: GovModel,
    pub rules: String,
    pub founder: MemberId,
    pub members: BTreeMap<MemberId, Member>,
    pub banned: BTreeMap<MemberId, String>,
    /// Members who left or were kicked (they may rejoin with a new invite).
    pub departed: BTreeSet<MemberId>,
    pub roles: BTreeMap<RoleId, Role>,
    pub channels: BTreeMap<ChannelId, Channel>,
    pub invites: BTreeMap<[u8; 16], Invite>,
    pub proposals: BTreeMap<OpHash, Proposal>,
    pub deleted_messages: BTreeSet<(ChannelId, MessageId)>,
    pub relays: Vec<String>,
    pub is_dm: bool,
    pub blocklists: Vec<String>,
    pub mod_log: Vec<ModLogEntry>,
    pub op_count: u64,
}

/// Deterministic ID derivation for default channels created at genesis.
pub fn derived_id(community: &[u8; 32], label: &str) -> [u8; 16] {
    let h = umbra_crypto::hash(&[community, label.as_bytes()]);
    h[..16].try_into().expect("16 bytes")
}

impl State {
    pub fn genesis(op: &SignedOp) -> Result<Self, Reject> {
        let OpKind::Genesis { name, model, founder_name, relays, is_dm } = &op.op.kind else {
            return Err(Reject::Genesis);
        };
        if !op.op.parents.is_empty() || op.op.lamport != 0 {
            return Err(Reject::Genesis);
        }
        let id = op.op.community;
        let founder = op.author_id();
        let mut roles = BTreeMap::new();
        roles.insert(
            EVERYONE_ROLE,
            Role { id: EVERYONE_ROLE, name: "everyone".into(), color: 0x99aab5, perms: Perms::default_everyone(), position: 0 },
        );
        roles.insert(
            FOUNDER_ROLE,
            Role {
                id: FOUNDER_ROLE,
                name: "Founder".into(),
                color: 0xf0b232,
                perms: Perms::ADMIN | Perms::COUNCIL,
                position: u32::MAX,
            },
        );
        let mut channels = BTreeMap::new();
        for (i, (label, kind)) in
            [("general", ChannelKind::Text), ("governance", ChannelKind::Text), ("Lounge", ChannelKind::Voice)]
                .into_iter()
                .enumerate()
        {
            let cid = derived_id(&id, label);
            channels.insert(
                cid,
                Channel {
                    id: cid,
                    name: label.into(),
                    kind,
                    topic: String::new(),
                    category: if kind == ChannelKind::Voice { "Voice".into() } else { "Text".into() },
                    position: i as u32,
                },
            );
        }
        let mut members = BTreeMap::new();
        members.insert(
            founder,
            Member {
                id: founder,
                vk: op.op.author.clone(),
                display_name: founder_name.clone(),
                roles: [FOUNDER_ROLE].into(),
                joined_ts: op.op.ts,
                timeout_until: 0,
                delegate: None,
            },
        );
        Ok(Self {
            id,
            name: name.clone(),
            model: *model,
            rules: String::new(),
            founder,
            members,
            banned: BTreeMap::new(),
            departed: BTreeSet::new(),
            roles,
            channels,
            invites: BTreeMap::new(),
            proposals: BTreeMap::new(),
            deleted_messages: BTreeSet::new(),
            relays: relays.iter().take(16).cloned().collect(),
            is_dm: *is_dm,
            blocklists: Vec::new(),
            mod_log: Vec::new(),
            op_count: 1,
        })
    }

    /// Members whose MLS leaves must be removed: banned or departed, and not
    /// re-admitted since.
    pub fn should_be_removed(&self, member: &MemberId) -> bool {
        !self.members.contains_key(member) && (self.banned.contains_key(member) || self.departed.contains(member))
    }

    pub fn perms(&self, member: &MemberId) -> Perms {
        let Some(m) = self.members.get(member) else { return Perms::empty() };
        let mut p = self.roles.get(&EVERYONE_ROLE).map(|r| r.perms).unwrap_or_default();
        for r in &m.roles {
            if let Some(role) = self.roles.get(r) {
                p |= role.perms;
            }
        }
        p
    }

    /// Highest role position, used for hierarchy checks on direct actions.
    pub fn rank(&self, member: &MemberId) -> u32 {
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
        let p = self.perms(member);
        if !p.allows(Perms::SEND_MESSAGES) || self.is_timed_out(member, ts) {
            return false;
        }
        ch.kind != ChannelKind::Announcement || p.allows(Perms::MANAGE_CHANNELS)
    }

    pub fn may_act_directly(&self, author: &MemberId, action: &Action) -> Result<(), Reject> {
        let p = self.perms(author);
        if !p.allows(action.required_perm()) {
            return Err(Reject::MissingPerm(action.required_perm()));
        }
        match (self.model, action.impact()) {
            (GovModel::FounderLed, _) | (_, Impact::Low) => Ok(()),
            (GovModel::Council { threshold }, Impact::High) if threshold <= 1 && p.contains(Perms::COUNCIL) => Ok(()),
            _ => Err(Reject::NeedsProposal),
        }
    }

    pub fn tally(&self, p: &Proposal) -> Tally {
        let mut t = Tally::default();
        match self.model {
            GovModel::FounderLed => {
                let needed = p.action.required_perm();
                let holders: Vec<_> = self.members.keys().filter(|m| self.perms(m).allows(needed)).collect();
                t.eligible = holders.len() as u64;
                for h in holders {
                    match p.votes.get(h) {
                        Some(VoteChoice::Yes) => t.yes += 1,
                        Some(VoteChoice::No) => t.no += 1,
                        Some(VoteChoice::Abstain) => t.abstain += 1,
                        None => {}
                    }
                }
                t.passes = t.yes > 0 && t.no == 0;
            }
            GovModel::Council { threshold } => {
                for m in self.members.keys().filter(|m| self.perms(m).contains(Perms::COUNCIL)) {
                    t.eligible += 1;
                    match p.votes.get(m) {
                        Some(VoteChoice::Yes) => t.yes += 1,
                        Some(VoteChoice::No) => t.no += 1,
                        Some(VoteChoice::Abstain) => t.abstain += 1,
                        None => {}
                    }
                }
                t.passes = t.yes >= threshold.max(1) as u64 && t.yes > t.no;
            }
            GovModel::Democracy { quorum_pct, pass_pct } | GovModel::Liquid { quorum_pct, pass_pct } => {
                let liquid = matches!(self.model, GovModel::Liquid { .. });
                let eligible: Vec<&MemberId> =
                    self.members.keys().filter(|m| self.perms(m).allows(Perms::VOTE)).collect();
                t.eligible = eligible.len() as u64;
                for m in &eligible {
                    let choice = if liquid { self.resolve_delegated_vote(m, p) } else { p.votes.get(*m).copied() };
                    match choice {
                        Some(VoteChoice::Yes) => t.yes += 1,
                        Some(VoteChoice::No) => t.no += 1,
                        Some(VoteChoice::Abstain) => t.abstain += 1,
                        None => {}
                    }
                }
                let turnout = t.yes + t.no + t.abstain;
                let quorum_ok = t.eligible > 0 && turnout * 100 >= quorum_pct as u64 * t.eligible;
                let pass_ok = t.yes > 0 && t.yes * 100 >= pass_pct as u64 * (t.yes + t.no);
                t.passes = quorum_ok && pass_ok;
            }
        }
        t
    }

    /// Follow a member's delegation chain to the first member who voted.
    /// Cycles and chains longer than 32 hops count as no vote.
    fn resolve_delegated_vote(&self, m: &MemberId, p: &Proposal) -> Option<VoteChoice> {
        let mut cur = *m;
        let mut seen = BTreeSet::new();
        for _ in 0..32 {
            if let Some(c) = p.votes.get(&cur) {
                return Some(*c);
            }
            if !seen.insert(cur) {
                return None;
            }
            cur = self.members.get(&cur)?.delegate?;
        }
        None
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
                let p = self.perms(&author);
                if !p.allows(Perms::INVITE) {
                    return Err(Reject::MissingPerm(Perms::INVITE));
                }
                let mid = member.id();
                if self.banned.contains_key(&mid) {
                    return Err(Reject::Banned);
                }
                if self.members.contains_key(&mid) {
                    return Err(Reject::Duplicate);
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
                        roles: BTreeSet::new(),
                        joined_ts: ts,
                        timeout_until: 0,
                        delegate: None,
                    },
                );
                effects.push(Effect::MemberJoined(mid));
            }
            OpKind::Leave => {
                self.members.remove(&author);
                self.departed.insert(author);
                effects.push(Effect::MemberRemoved(author));
            }
            OpKind::SetProfile { display_name } => {
                self.members.get_mut(&author).ok_or(Reject::NotMember)?.display_name = sanitize_name(display_name);
            }
            OpKind::CreateInvite { id, secret, max_uses, expires_ts } => {
                if !self.perms(&author).allows(Perms::INVITE) {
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
                if inv.creator != author && !self.perms(&author).allows(Perms::MANAGE_COMMUNITY) {
                    return Err(Reject::MissingPerm(Perms::MANAGE_COMMUNITY));
                }
                self.invites.remove(id);
            }
            OpKind::Act(action) => {
                if self.is_timed_out(&author, ts) {
                    return Err(Reject::TimedOut);
                }
                self.may_act_directly(&author, action)?;
                self.check_hierarchy(&author, action)?;
                effects.extend(self.exec(action, author, ts, hash, None)?);
            }
            OpKind::Propose { action, expires_ts, rationale } => {
                if !self.perms(&author).allows(Perms::PROPOSE) {
                    return Err(Reject::MissingPerm(Perms::PROPOSE));
                }
                if self.is_timed_out(&author, ts) {
                    return Err(Reject::TimedOut);
                }
                if *expires_ts <= ts {
                    return Err(Reject::Invalid("expiry in the past"));
                }
                let mut votes = BTreeMap::new();
                votes.insert(author, VoteChoice::Yes);
                self.proposals.insert(
                    hash,
                    Proposal {
                        hash,
                        author,
                        action: action.clone(),
                        rationale: rationale.chars().take(4000).collect(),
                        created_ts: ts,
                        expires_ts: *expires_ts,
                        votes,
                        enacted: false,
                    },
                );
            }
            OpKind::Vote { proposal, choice } => {
                if !self.perms(&author).allows(Perms::VOTE) {
                    return Err(Reject::MissingPerm(Perms::VOTE));
                }
                let p = self.proposals.get_mut(proposal).ok_or(Reject::NotFound)?;
                if p.enacted {
                    return Err(Reject::Duplicate);
                }
                if ts > p.expires_ts {
                    return Err(Reject::Expired);
                }
                p.votes.insert(author, *choice);
            }
            OpKind::Enact { proposal } => {
                let p = self.proposals.get(proposal).ok_or(Reject::NotFound)?.clone();
                if p.enacted {
                    return Err(Reject::Duplicate);
                }
                if ts > p.expires_ts {
                    return Err(Reject::Expired);
                }
                if !self.tally(&p).passes {
                    return Err(Reject::NotPassed);
                }
                effects.extend(self.exec(&p.action, p.author, ts, hash, Some(*proposal))?);
                self.proposals.get_mut(proposal).expect("exists").enacted = true;
                effects.push(Effect::ProposalEnacted(*proposal));
            }
            OpKind::Delegate { to } => {
                if !matches!(self.model, GovModel::Liquid { .. }) {
                    return Err(Reject::Invalid("delegation requires liquid governance"));
                }
                if let Some(t) = to
                    && (!self.members.contains_key(t) || *t == author) {
                        return Err(Reject::NotFound);
                    }
                self.members.get_mut(&author).expect("member").delegate = *to;
            }
        }
        self.op_count += 1;
        Ok(effects)
    }

    /// For direct actions: a member can't act against someone whose highest
    /// role is equal or higher (unless the actor is ADMIN), and can't grant
    /// or edit roles at or above their own rank.
    fn check_hierarchy(&self, author: &MemberId, action: &Action) -> Result<(), Reject> {
        if self.perms(author).contains(Perms::ADMIN) {
            return Ok(());
        }
        let my_rank = self.rank(author);
        let target_member = match action {
            Action::Kick { member, .. }
            | Action::Ban { member, .. }
            | Action::Timeout { member, .. }
            | Action::AssignRole { member, .. }
            | Action::UnassignRole { member, .. } => Some(member),
            _ => None,
        };
        if let Some(t) = target_member
            && self.members.contains_key(t) && self.rank(t) >= my_rank && t != author {
                return Err(Reject::Outranked);
            }
        let role = match action {
            Action::AssignRole { role, .. }
            | Action::UnassignRole { role, .. }
            | Action::EditRole { id: role, .. }
            | Action::DeleteRole { id: role } => self.roles.get(role).map(|r| r.position),
            Action::CreateRole { perms, .. } if perms.contains(Perms::ADMIN) => Some(u32::MAX),
            _ => None,
        };
        if role.is_some_and(|pos| pos >= my_rank) {
            return Err(Reject::Outranked);
        }
        Ok(())
    }

    fn exec(
        &mut self,
        action: &Action,
        actor: MemberId,
        ts: u64,
        op: OpHash,
        via: Option<OpHash>,
    ) -> Result<Vec<Effect>, Reject> {
        let mut fx = Vec::new();
        match action {
            Action::CreateChannel { id, name, kind, topic, category } => {
                if self.channels.contains_key(id) {
                    return Err(Reject::Duplicate);
                }
                let position = self.channels.len() as u32;
                self.channels.insert(
                    *id,
                    Channel {
                        id: *id,
                        name: sanitize_channel(name),
                        kind: *kind,
                        topic: topic.chars().take(1024).collect(),
                        category: sanitize_name(category),
                        position,
                    },
                );
            }
            Action::EditChannel { id, name, topic, category } => {
                let c = self.channels.get_mut(id).ok_or(Reject::NotFound)?;
                c.name = sanitize_channel(name);
                c.topic = topic.chars().take(1024).collect();
                c.category = sanitize_name(category);
            }
            Action::DeleteChannel { id } => {
                self.channels.remove(id).ok_or(Reject::NotFound)?;
            }
            Action::CreateRole { id, name, color, perms } => {
                if self.roles.contains_key(id) {
                    return Err(Reject::Duplicate);
                }
                let position = self.roles.values().filter(|r| r.position != u32::MAX).map(|r| r.position).max().unwrap_or(0) + 1;
                self.roles.insert(*id, Role { id: *id, name: sanitize_name(name), color: *color, perms: *perms, position });
            }
            Action::EditRole { id, name, color, perms } => {
                let r = self.roles.get_mut(id).ok_or(Reject::NotFound)?;
                r.name = sanitize_name(name);
                r.color = *color;
                r.perms = *perms;
            }
            Action::DeleteRole { id } => {
                if *id == EVERYONE_ROLE {
                    return Err(Reject::Invalid("cannot delete @everyone"));
                }
                self.roles.remove(id).ok_or(Reject::NotFound)?;
                for m in self.members.values_mut() {
                    m.roles.remove(id);
                }
            }
            Action::AssignRole { member, role } => {
                if !self.roles.contains_key(role) || *role == EVERYONE_ROLE {
                    return Err(Reject::NotFound);
                }
                self.members.get_mut(member).ok_or(Reject::NotFound)?.roles.insert(*role);
            }
            Action::UnassignRole { member, role } => {
                self.members.get_mut(member).ok_or(Reject::NotFound)?.roles.remove(role);
            }
            Action::Kick { member, .. } => {
                self.members.remove(member).ok_or(Reject::NotFound)?;
                self.departed.insert(*member);
                fx.push(Effect::MemberRemoved(*member));
            }
            Action::Ban { member, reason } => {
                if self.banned.contains_key(member) {
                    return Err(Reject::Duplicate);
                }
                if self.members.remove(member).is_some() {
                    fx.push(Effect::MemberRemoved(*member));
                }
                self.banned.insert(*member, reason.chars().take(512).collect());
            }
            Action::Unban { member } => {
                self.banned.remove(member).ok_or(Reject::NotFound)?;
            }
            Action::Timeout { member, until_ts, .. } => {
                self.members.get_mut(member).ok_or(Reject::NotFound)?.timeout_until = *until_ts;
            }
            Action::DeleteMessage { channel, message, .. } => {
                if !self.deleted_messages.insert((*channel, *message)) {
                    return Err(Reject::Duplicate);
                }
                fx.push(Effect::MessageDeleted(*channel, *message));
            }
            Action::RestoreMessage { channel, message } => {
                if !self.deleted_messages.remove(&(*channel, *message)) {
                    return Err(Reject::NotFound);
                }
                fx.push(Effect::MessageRestored(*channel, *message));
            }
            Action::SetGovernance { model } => {
                if let GovModel::Democracy { quorum_pct, pass_pct } | GovModel::Liquid { quorum_pct, pass_pct } = model
                    && (*quorum_pct > 100 || *pass_pct > 100 || *pass_pct < 50) {
                        return Err(Reject::Invalid("thresholds out of range"));
                    }
                self.model = *model;
            }
            Action::SetRelays { relays } => self.relays = relays.iter().take(16).cloned().collect(),
            Action::SetBlocklists { lists } => self.blocklists = lists.iter().take(32).cloned().collect(),
            Action::SetRules { rules } => self.rules = rules.chars().take(8000).collect(),
            Action::Rename { name } => self.name = sanitize_name(name),
        }
        self.mod_log.push(ModLogEntry { op, ts, actor, action: action.clone(), via_proposal: via });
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
