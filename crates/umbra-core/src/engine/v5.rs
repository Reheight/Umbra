//! What the engine does in protocol 5 communities: invites are signed grants
//! kept on the inviter's devices instead of secrets in the ledger, actions
//! the community's security settings name are co-signed, the recovery
//! council keeps grants alive and can hand the community on, and a member
//! can start a new community from an old one (docs/PLAN_LEDGER_HARDENING.md,
//! WS3 to WS6).

use std::sync::atomic::{AtomicU64, Ordering};

use umbra_ledger::{
    Action, CosignScope, Cosig, Fallback, Grant, GrantWhat, Grantee, PROTO_V5, Security, SignedGrant, State,
};
use umbra_proto::CosignWhat;

use super::*;

const DAY_MS: u64 = 86_400_000;
/// A co-sign request nobody answered is dropped after this long.
const ASK_FOR_MS: u64 = 7 * DAY_MS;

static FALLBACK_AFTER: AtomicU64 = AtomicU64::new(24 * 3_600_000);

/// How long signers get to answer before the fallback tier is asked too
/// (when the community allows it).
fn fallback_after() -> u64 {
    FALLBACK_AFTER.load(Ordering::Relaxed)
}

/// An invite grant this device made, with the secret of the mailbox the
/// people it lets in write to.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct LocalGrant {
    pub grant: SignedGrant,
    pub secret: [u8; 32],
    /// When the link stops working, as chosen when it was made.
    pub expires: u64,
    /// Co-signed as the community asks (or no co-signing needed).
    pub ready: bool,
}

/// A co-sign request this device sent and the answers so far.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Asking {
    pub req: [u8; 16],
    pub what: CosignWhat,
    pub sigs: Vec<Cosig>,
    pub declined: Vec<MemberId>,
    pub asked: Vec<MemberId>,
    pub created: u64,
    /// The fallback tier was asked too.
    pub fallback: bool,
}

fn grants_key(id: &ConvId) -> String {
    format!("grants/{}", hx(id))
}

fn asking_key(id: &ConvId) -> String {
    format!("cosign/{}", hx(id))
}

/// In words, for a notice or the settings page.
pub(super) fn describe(s: &State, what: &CosignWhat) -> String {
    let name = |m: &MemberId| s.members.get(m).map(|x| x.shown_name().to_owned()).unwrap_or_else(|| hx(&m[..4]));
    match what {
        CosignWhat::Grant(g) => match &g.what {
            GrantWhat::Invite { uses } => format!("an invite for up to {uses} people"),
            GrantWhat::Role(r) => format!("giving the role {}", s.roles.get(r).map_or("?", |r| r.name.as_str())),
        },
        CosignWhat::Act { action, .. } => match action {
            Action::Ban { member, .. } => format!("banning {}", name(member)),
            Action::RemoveLineage { root, .. } => format!("removing everyone {} let in", name(root)),
            Action::SetRelays { relays } => format!("moving the community to {}", relays.join(", ")),
            Action::SetSecurity(_) => "changing the security settings".into(),
            Action::AssignRole { member, role } => {
                format!("giving {} the role {}", name(member), s.roles.get(role).map_or("?", |r| r.name.as_str()))
            }
            Action::CreateRole { name: n, .. } => format!("creating the role {n}"),
            Action::EditRole { id, .. } => format!("changing the role {}", s.roles.get(id).map_or("?", |r| r.name.as_str())),
            other => format!("{other:?}").split([' ', '{']).next().unwrap_or("an action").to_owned(),
        },
        CosignWhat::CouncilAnchor { .. } => "the council's daily check-in".into(),
        CosignWhat::CouncilTransfer { to, .. } => format!("handing the community to {}", name(to)),
    }
}

impl Core {
    /// For tests: how long signers get before the fallback tier is asked,
    /// in this process.
    #[doc(hidden)]
    pub fn debug_set_cosign_fallback(ms: u64) {
        FALLBACK_AFTER.store(ms, Ordering::Relaxed);
    }

    pub(super) fn local_grants(&self, id: &ConvId) -> Vec<LocalGrant> {
        self.inner.store.get(&grants_key(id)).ok().flatten().unwrap_or_default()
    }

    fn put_grants(&self, id: &ConvId, v: &[LocalGrant]) {
        let _ = self.inner.store.put(&grants_key(id), &v.to_vec());
    }

    fn asking(&self, id: &ConvId) -> Vec<Asking> {
        self.inner.store.get(&asking_key(id)).ok().flatten().unwrap_or_default()
    }

    fn put_asking(&self, id: &ConvId, v: &[Asking]) {
        let _ = self.inner.store.put(&asking_key(id), &v.to_vec());
    }

    /// The grant behind invite `invite` of ours, if any.
    pub(super) fn local_grant(&self, id: &ConvId, invite: &[u8; 16]) -> Option<LocalGrant> {
        self.local_grants(id).into_iter().find(|g| g.grant.grant.invite_id() == *invite)
    }

    /// Whether a local grant can still let someone in, as far as this
    /// device can tell.
    pub(super) fn grant_usable(s: &State, g: &LocalGrant, now: u64) -> bool {
        let GrantWhat::Invite { uses } = g.grant.grant.what else { return false };
        let id = g.grant.grant.id();
        let anchor_ok = s
            .v5
            .anchors
            .get(&g.grant.grant.anchor)
            .is_some_and(|t| now <= t.saturating_add(g.grant.grant.valid_days.min(s.v5.security.grant_days) as u64 * DAY_MS));
        g.ready
            && g.expires > now
            && anchor_ok
            && !s.v5.revoked.contains_key(&g.grant.grant.invite_id())
            && s.v5.grant_uses.get(&id).is_none_or(|(n, _)| *n < uses)
    }

    /// Make an invite in a protocol 5 community: a grant, kept on this
    /// device, co-signed first if the community asks for it.
    pub(super) fn create_grant_invite(&self, st: &mut St, id: &ConvId, max_uses: u32, expires_hours: u64) -> Result<(String, Vec<Out>)> {
        let conv = st.convs.get(id).ok_or(CoreError::NotFound("conversation"))?;
        let s = conv.ledger.state().ok_or(CoreError::NotFound("ledger"))?;
        let me = conv.my_id();
        if !s.perms(&me).contains(Perms::INVITE) {
            return Err(CoreError::Denied("you may not invite people here".into()));
        }
        if s.is_timed_out(&me, now_ms()) {
            return Err(CoreError::Denied("you are timed out".into()));
        }
        let (anchor, anchor_ts) = s.latest_anchor().ok_or(CoreError::NotFound("anchor"))?;
        let now = now_ms();
        let expires = now + expires_hours.clamp(1, 24 * 30) * 3_600_000;
        let window = s.v5.security.grant_days as u64;
        if anchor_ts.saturating_add(window * DAY_MS) <= now {
            return Err(CoreError::Denied(
                "the owner has not been online for too long: new invites work again once they, or the recovery council, are back".into(),
            ));
        }
        let days = expires.saturating_sub(anchor_ts).div_ceil(DAY_MS).clamp(1, window);
        let grant = Grant {
            community: *id,
            anchor,
            grantee: Grantee::Anyone,
            // 0 is "no limit" in the app; a grant always has one.
            what: GrantWhat::Invite { uses: if max_uses == 0 { 1000 } else { max_uses.min(1000) } },
            valid_days: days as u16,
            nonce: umbra_crypto::random_bytes(),
        }
        .sign(&conv.persona.sig);
        let needs = !s.is_owner(&me) && s.v5.security.cosign > 0 && s.v5.security.scope().contains(CosignScope::INVITES);
        let secret: [u8; 32] = umbra_crypto::random_bytes();
        let invite_id = grant.grant.invite_id();
        let link = self.invite_link(st, conv, invite_id, secret);
        let mut all = self.local_grants(id);
        all.retain(|g| g.expires > now);
        all.push(LocalGrant { grant: grant.clone(), secret, expires, ready: !needs });
        self.put_grants(id, &all);
        let mut outs = Vec::new();
        if needs {
            outs.extend(self.ask_cosign(st, id, CosignWhat::Grant(grant.grant))?);
            self.emit(CoreEvent::Notice {
                level: "info",
                text: "This community asks for invites to be co-signed. The link works once enough members approve it.".into(),
            });
        }
        self.refresh_subscriptions(st);
        Ok((link, outs))
    }

    /// Who to ask to co-sign `what`: the community's signers, or for the
    /// council's business the other council members. With `fallback`, the
    /// members the fallback tier allows instead.
    fn cosigners_for(s: &State, me: &MemberId, what: &CosignWhat, fallback: bool, now: u64) -> Vec<MemberId> {
        if matches!(what, CosignWhat::CouncilAnchor { .. } | CosignWhat::CouncilTransfer { .. }) {
            return s.v5.council.as_ref().map(|c| c.members.iter().filter(|m| *m != me).copied().collect()).unwrap_or_default();
        }
        let anchor = match what {
            CosignWhat::Grant(g) => g.anchor,
            CosignWhat::Act { anchor, .. } => *anchor,
            _ => unreachable!(),
        };
        let anchor_ts = s.v5.anchors.get(&anchor).copied().unwrap_or(0);
        let lineage = s.lineage(me);
        s.members
            .values()
            .filter(|m| m.id != *me && !s.on_probation(&m.id) && !s.is_timed_out(&m.id, now))
            .filter(|m| {
                if fallback {
                    !s.is_signer(&m.id, now) && m.joined_ts <= anchor_ts && !lineage.contains(&m.id)
                } else {
                    s.is_signer(&m.id, now)
                }
            })
            .map(|m| m.id)
            .collect()
    }

    /// Ask others to co-sign `what`.
    pub(super) fn ask_cosign(&self, st: &mut St, id: &ConvId, what: CosignWhat) -> Result<Vec<Out>> {
        let conv = st.convs.get(id).ok_or(CoreError::NotFound("conversation"))?;
        let s = conv.ledger.state().ok_or(CoreError::NotFound("ledger"))?;
        let me = conv.my_id();
        let now = now_ms();
        let mut to = Self::cosigners_for(s, &me, &what, false, now);
        let need = match &what {
            CosignWhat::Act { action, .. } => s.cosigners_needed(Some(action)),
            CosignWhat::Grant(_) => s.cosigners_needed(None),
            _ => s.v5.council.as_ref().map_or(1, |c| c.k as usize).saturating_sub(1),
        };
        let mut fallback = false;
        let council = matches!(what, CosignWhat::CouncilAnchor { .. } | CosignWhat::CouncilTransfer { .. });
        if !council && to.len() < need && s.v5.security.fallback != Fallback::None {
            to.extend(Self::cosigners_for(s, &me, &what, true, now));
            fallback = true;
        }
        if to.len() < need {
            return Err(CoreError::Denied("there are not enough members who could co-sign this".into()));
        }
        let req: [u8; 16] = umbra_crypto::random_bytes();
        let mut all = self.asking(id);
        all.push(Asking { req, what: what.clone(), sigs: Vec::new(), declined: Vec::new(), asked: to.clone(), created: now, fallback });
        self.put_asking(id, &all);
        Ok(vec![self.send_app(st, id, AppBody::CosignRequest { req, what, to })?])
    }

    /// Someone asks members to co-sign something.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_cosign_request(&self, st: &mut St, id: &ConvId, sender: MemberId, req: [u8; 16], what: CosignWhat, to: Vec<MemberId>, outs: &mut Vec<Out>) {
        let Some(conv) = st.convs.get_mut(id) else { return };
        let me = conv.my_id();
        let Some(s) = conv.ledger.state() else { return };
        if sender == me || !to.contains(&me) || !s.members.contains_key(&sender) || conv.cosign_in.iter().any(|a| a.req == req) {
            return;
        }
        if matches!(&what, CosignWhat::Grant(g) if g.community != *id) {
            return;
        }
        // The council's check-in only says this device is here: answered at once.
        if let CosignWhat::CouncilAnchor { day } = what {
            let in_council = s.v5.council.as_ref().is_some_and(|c| c.members.contains(&me) && c.members.contains(&sender));
            if in_council && day.abs_diff(now_ms() / DAY_MS) <= 1 {
                let sig = Cosig::sign(&conv.persona.sig, &what.payload(id, &sender));
                if let Ok(o) = self.send_app(st, id, AppBody::CosignReply { req, to: sender, sig: Some(sig) }) {
                    outs.push(o);
                }
            }
            return;
        }
        let text = format!(
            "{} asks you to co-sign {} in {}. Answer in the community's settings, under Security.",
            s.members[&sender].shown_name(),
            describe(s, &what),
            conv.name()
        );
        conv.cosign_in.truncate(64);
        conv.cosign_in.push(crate::conv::CosignAsk { req, from: sender, what, at: now_ms() });
        self.emit(CoreEvent::Notice { level: "info", text });
        self.emit(CoreEvent::ConvUpdated { conv: hx(id) });
    }

    /// Approve or decline a co-sign request sent to us.
    pub async fn answer_cosign(&self, conv: &str, req: &str, approve: bool) -> Result<()> {
        let req: [u8; 16] = unhex(req)?;
        self.with_conv_out(conv, |core, st, id| {
            let c = st.convs.get_mut(id).expect("checked");
            let i = c.cosign_in.iter().position(|a| a.req == req).ok_or(CoreError::NotFound("request"))?;
            let ask = c.cosign_in.remove(i);
            let sig = approve.then(|| Cosig::sign(&c.persona.sig, &ask.what.payload(id, &ask.from)));
            let out = core.send_app(st, id, AppBody::CosignReply { req, to: ask.from, sig })?;
            core.emit(CoreEvent::ConvUpdated { conv: hx(id) });
            Ok(((), vec![out]))
        })
        .await
    }

    /// An answer to one of our co-sign requests.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_cosign_reply(&self, st: &mut St, id: &ConvId, sender: MemberId, req: [u8; 16], to: MemberId, sig: Option<Cosig>, outs: &mut Vec<Out>) {
        let Some(conv) = st.convs.get(id) else { return };
        let me = conv.my_id();
        if to != me {
            return;
        }
        let Some(s) = conv.ledger.state() else { return };
        let mut all = self.asking(id);
        let Some(i) = all.iter().position(|a| a.req == req) else { return };
        let a = &mut all[i];
        if !a.asked.contains(&sender) {
            return;
        }
        match sig {
            None => {
                if !a.declined.contains(&sender) {
                    a.declined.push(sender);
                    let text = format!("{} declined to co-sign {}.", s.members.get(&sender).map_or("A member", |m| m.shown_name()), describe(s, &a.what));
                    self.emit(CoreEvent::Notice { level: "info", text });
                }
            }
            Some(sig) => {
                let ok = sig.by.id() == sender
                    && s.members.get(&sender).is_some_and(|m| m.vk == sig.by)
                    && sig.verify(&a.what.payload(id, &me))
                    && !a.sigs.iter().any(|x| x.by.id() == sender);
                if ok {
                    a.sigs.push(sig);
                }
            }
        }
        self.put_asking(id, &all);
        self.try_complete(st, id, req, outs);
    }

    /// If a request has the co-signatures it needs, do what it was for.
    fn try_complete(&self, st: &mut St, id: &ConvId, req: [u8; 16], outs: &mut Vec<Out>) {
        let Some(conv) = st.convs.get(id) else { return };
        let Some(s) = conv.ledger.state() else { return };
        let me = conv.my_id();
        let now = now_ms();
        let mut all = self.asking(id);
        let Some(i) = all.iter().position(|a| a.req == req) else { return };
        let a = all[i].clone();
        let council_votes = || {
            let Some(c) = &s.v5.council else { return false };
            let n = 1 + a.sigs.iter().filter(|x| c.members.contains(&x.by.id())).count();
            n >= c.k as usize
        };
        let kind = match &a.what {
            CosignWhat::Grant(g) => {
                let payload = g.cosign_payload();
                if s.check_cosigs(&me, &g.anchor, &payload, &a.sigs, s.cosigners_needed(None), now).is_err() {
                    return;
                }
                let mut grants = self.local_grants(id);
                for lg in grants.iter_mut().filter(|lg| lg.grant.grant == *g) {
                    lg.grant.cosigs = a.sigs.clone();
                    lg.ready = true;
                }
                self.put_grants(id, &grants);
                self.emit(CoreEvent::Notice { level: "info", text: format!("Your invite to {} was co-signed and works now.", conv.name()) });
                None
            }
            CosignWhat::Act { action, anchor } => {
                let payload = a.what.payload(id, &me);
                if s.check_cosigs(&me, anchor, &payload, &a.sigs, s.cosigners_needed(Some(action)), now).is_err() {
                    return;
                }
                Some(OpKind::Cosigned { action: action.clone(), anchor: *anchor, sigs: a.sigs.clone() })
            }
            CosignWhat::CouncilAnchor { day } => {
                if !council_votes() {
                    return;
                }
                Some(OpKind::CouncilAnchor { day: *day, sigs: a.sigs.clone() })
            }
            CosignWhat::CouncilTransfer { to, owner } => {
                if !council_votes() || s.owner != *owner {
                    return;
                }
                Some(OpKind::CouncilTransfer { to: *to, sigs: a.sigs.clone() })
            }
        };
        all.remove(i);
        self.put_asking(id, &all);
        if let Some(kind) = kind {
            match self.author_op(st, id, kind) {
                Ok((_, o)) => outs.extend(o),
                Err(e) => self.emit(CoreEvent::Notice { level: "warn", text: format!("The co-signed change could not be made: {e}") }),
            }
        } else {
            self.emit(CoreEvent::ConvUpdated { conv: hx(id) });
        }
        self.refresh_subscriptions(st);
    }

    /// If the community asks for `action` to be co-signed and we are not
    /// the owner, ask for co-signatures instead of taking it.
    pub(super) fn cosign_instead(&self, st: &mut St, id: &ConvId, action: &Action) -> Result<Option<Vec<Out>>> {
        let conv = st.convs.get(id).ok_or(CoreError::NotFound("conversation"))?;
        let s = conv.ledger.state().ok_or(CoreError::NotFound("ledger"))?;
        let me = conv.my_id();
        if s.is_owner(&me) || !s.needs_cosign(action) || s.cosigners_needed(Some(action)) == 0 {
            return Ok(None);
        }
        if let Err(e) = action.check_limits() {
            return Err(CoreError::Denied(e.into()));
        }
        let (anchor, _) = s.latest_anchor().ok_or(CoreError::NotFound("anchor"))?;
        let outs = self.ask_cosign(st, id, CosignWhat::Act { action: action.clone(), anchor })?;
        self.emit(CoreEvent::Notice {
            level: "info",
            text: "This needs co-signing here. It was sent to the members who can co-sign and takes effect once enough approve.".into(),
        });
        Ok(Some(outs))
    }

    /// Periodic work for a protocol 5 community.
    pub(super) fn v5_tick(&self, st: &mut St, id: &ConvId, now: u64) -> Vec<Out> {
        let mut outs = Vec::new();
        let Some(conv) = st.convs.get(id) else { return outs };
        let Some(s) = conv.ledger.state() else { return outs };
        if s.proto < PROTO_V5 || conv.rec.status != ConvStatus::Active {
            return outs;
        }
        let me = conv.my_id();
        // Requests signers did not answer go to the fallback tier as well.
        let mut all = self.asking(id);
        let before = all.len();
        all.retain(|a| now.saturating_sub(a.created) < ASK_FOR_MS);
        let mut resend = Vec::new();
        if s.v5.security.fallback == Fallback::WhenNoneRespond {
            for a in all.iter_mut().filter(|a| !a.fallback && now.saturating_sub(a.created) > fallback_after()) {
                if matches!(a.what, CosignWhat::CouncilAnchor { .. } | CosignWhat::CouncilTransfer { .. }) {
                    continue;
                }
                a.fallback = true;
                let more: Vec<MemberId> = Self::cosigners_for(s, &me, &a.what, true, now).into_iter().filter(|m| !a.asked.contains(m)).collect();
                if !more.is_empty() {
                    a.asked.extend(more.iter().copied());
                    resend.push(AppBody::CosignRequest { req: a.req, what: a.what.clone(), to: more });
                }
            }
        }
        if before != all.len() || !resend.is_empty() {
            self.put_asking(id, &all);
        }
        // The council says it is still here once a day while the owner is quiet.
        let today = now / DAY_MS;
        let council_due = s.v5.council.as_ref().is_some_and(|c| {
            c.members.contains(&me) && now.saturating_sub(s.v5.owner_seen) > DAY_MS && c.last_anchor / DAY_MS < today
        }) && !all.iter().any(|a| matches!(a.what, CosignWhat::CouncilAnchor { day } if day == today));
        let k = s.v5.council.as_ref().map_or(0, |c| c.k);
        for body in resend {
            if let Ok(o) = self.send_app(st, id, body) {
                outs.push(o);
            }
        }
        if council_due {
            if k <= 1 {
                if let Ok((_, o)) = self.author_op(st, id, OpKind::CouncilAnchor { day: today, sigs: Vec::new() }) {
                    outs.extend(o);
                }
            } else if let Ok(o) = self.ask_cosign(st, id, CosignWhat::CouncilAnchor { day: today }) {
                outs.extend(o);
            }
        }
        outs
    }

    // ---- public API ---------------------------------------------------------

    /// Name the recovery council (owner only): `k` of `members` may hand
    /// the community on once the owner has been silent long enough. An
    /// empty list removes it.
    pub async fn set_council(&self, conv: &str, members: Vec<String>, k: u8) -> Result<()> {
        let members = members.iter().map(|m| unhex(m)).collect::<Result<Vec<MemberId>>>()?;
        self.with_conv_out(conv, |core, st, id| Ok(((), core.author_op(st, id, OpKind::SetCouncil { members, k })?.1))).await
    }

    /// As a council member, start handing the community to `to`. Takes
    /// effect once enough of the council agree and the owner has been
    /// silent for the community's council period.
    pub async fn council_transfer(&self, conv: &str, to: &str) -> Result<()> {
        let to: MemberId = unhex(to)?;
        self.with_conv_out(conv, |core, st, id| {
            let c = &st.convs[id];
            let s = c.ledger.state().ok_or(CoreError::NotFound("ledger"))?;
            let council = s.v5.council.as_ref().ok_or(CoreError::Denied("this community has no council".into()))?;
            if !council.members.contains(&c.my_id()) {
                return Err(CoreError::Denied("only a council member can do that".into()));
            }
            let owner = s.owner;
            if council.k <= 1 {
                return Ok(((), core.author_op(st, id, OpKind::CouncilTransfer { to, sigs: Vec::new() })?.1));
            }
            Ok(((), core.ask_cosign(st, id, CosignWhat::CouncilTransfer { owner, to })?))
        })
        .await
    }

    /// Start a new community from this one: the same categories, channels
    /// and roles, and an invite sent to each of `members` in a direct
    /// message. History is not copied. This device then shows the old
    /// community as replaced.
    pub async fn refound_community(&self, conv: &str, name: &str, members: Vec<String>) -> Result<String> {
        let old: ConvId = unhex(conv)?;
        let (state, me) = {
            let st = self.inner.st.lock().await;
            let c = st.convs.get(&old).ok_or(CoreError::NotFound("community"))?;
            let s = c.ledger.state().ok_or(CoreError::NotFound("ledger"))?;
            if s.is_dm {
                return Err(CoreError::BadInput("not a community".into()));
            }
            (s.clone(), c.my_id())
        };
        let picked = members.iter().map(|m| unhex(m)).collect::<Result<Vec<MemberId>>>()?;
        let everyone_invites = state.roles.get(&umbra_ledger::EVERYONE_ROLE).is_some_and(|r| r.perms.contains(Perms::INVITE));
        let new = self.create_community_with(name, everyone_invites).await?;
        let new_id: ConvId = unhex(&new)?;
        self.with_conv_out(&new, |core, st, id| {
            let mut outs = Vec::new();
            let mut act = |core: &Core, st: &mut St, a: Action| {
                if let Ok((_, o)) = core.author_op(st, id, OpKind::Act(a)) {
                    outs.extend(o);
                }
            };
            let fresh = st.convs[id].ledger.state().cloned().expect("founded");
            // Categories and channels, matched to the new defaults by name.
            let mut cats: HashMap<[u8; 16], [u8; 16]> = HashMap::new();
            let mut old_cats: Vec<&umbra_ledger::Category> = state.categories.values().collect();
            old_cats.sort_by_key(|c| (c.position, c.id));
            for c in old_cats {
                let existing = fresh.categories.values().find(|x| x.name == c.name).map(|x| x.id);
                let nid = existing.unwrap_or_else(umbra_crypto::random_bytes);
                if existing.is_none() {
                    act(core, st, Action::CreateCategory { id: nid, name: c.name.clone() });
                }
                cats.insert(c.id, nid);
            }
            let mut old_chans: Vec<&umbra_ledger::Channel> = state.channels.values().collect();
            old_chans.sort_by_key(|c| (c.category.and_then(|k| state.categories.get(&k)).map(|k| k.position), c.position, c.id));
            let mut chans: HashMap<[u8; 16], [u8; 16]> = HashMap::new();
            for c in old_chans {
                let category = c.category.and_then(|k| cats.get(&k).copied());
                let existing = fresh.channels.values().find(|x| x.name == c.name && x.category == category).map(|x| x.id);
                let nid = existing.unwrap_or_else(umbra_crypto::random_bytes);
                if existing.is_none() {
                    act(core, st, Action::CreateChannelIn { id: nid, name: c.name.clone(), kind: c.kind, topic: c.topic.clone(), category });
                }
                chans.insert(c.id, nid);
            }
            // Roles, bottom to top, and @everyone's permissions.
            let mut roles: HashMap<[u8; 16], [u8; 16]> = HashMap::from([(umbra_ledger::EVERYONE_ROLE, umbra_ledger::EVERYONE_ROLE)]);
            let mut old_roles: Vec<&umbra_ledger::Role> = state.roles.values().filter(|r| r.id != umbra_ledger::EVERYONE_ROLE).collect();
            old_roles.sort_by_key(|r| r.position);
            for r in old_roles {
                let nid: [u8; 16] = umbra_crypto::random_bytes();
                act(core, st, Action::CreateRole { id: nid, name: r.name.clone(), color: r.color, perms: r.perms });
                act(core, st, Action::SetRoleStyle { id: nid, hoist: r.hoist, mentionable: r.mentionable, icon: r.icon.clone() });
                roles.insert(r.id, nid);
            }
            if let Some(e) = state.roles.get(&umbra_ledger::EVERYONE_ROLE) {
                act(core, st, Action::EditRole { id: umbra_ledger::EVERYONE_ROLE, name: e.name.clone(), color: e.color, perms: e.perms });
            }
            // Role overwrites (member overwrites name people who are not here yet).
            let mut ows = Vec::new();
            for c in state.categories.values() {
                for (t, o) in &c.overwrites {
                    if let (umbra_ledger::Target::Role(r), Some(nc)) = (t, cats.get(&c.id)) {
                        ows.push((umbra_ledger::Scope::Category(*nc), *r, *o));
                    }
                }
            }
            for c in state.channels.values().filter(|c| !c.synced || c.category.is_none()) {
                for (t, o) in &c.overwrites {
                    if let (umbra_ledger::Target::Role(r), Some(nc)) = (t, chans.get(&c.id)) {
                        ows.push((umbra_ledger::Scope::Channel(*nc), *r, *o));
                    }
                }
            }
            for (scope, r, o) in ows {
                if let Some(nr) = roles.get(&r) {
                    act(core, st, Action::SetOverwrite { scope, target: umbra_ledger::Target::Role(*nr), allow: o.allow, deny: o.deny });
                }
            }
            if !state.rules.is_empty() {
                act(core, st, Action::SetRules { rules: state.rules.clone() });
            }
            Ok(((), outs))
        })
        .await?;
        let link = if picked.is_empty() { None } else { Some(self.create_invite(&new, picked.len() as u32, 24 * 14).await?) };
        let mut failed = 0;
        if let Some(link) = link {
            let greeting = format!("{} is starting a new community, {}, to replace {}. Join here: {link}", self.profile().await.display_name, clean_name(name), state.name);
            for m in picked.iter().filter(|m| **m != me) {
                if self.message_member(conv, &hx(m), false, &greeting).await.is_err() {
                    failed += 1;
                }
            }
        }
        let _ = self.inner.store.put(&format!("replaced/{}", hx(&old)), &new_id);
        if failed > 0 {
            self.emit(CoreEvent::Notice { level: "warn", text: format!("{failed} of the invitations could not be sent. Copy an invite link from the new community instead.") });
        }
        self.emit(CoreEvent::ConvListChanged);
        Ok(new)
    }

    /// The community that replaced this one on this device, if any.
    pub(super) fn replaced_by(&self, id: &ConvId) -> Option<String> {
        self.inner.store.get::<ConvId>(&format!("replaced/{}", hx(id))).ok().flatten().map(|n| hx(&n))
    }

    /// For the settings page: what this device has asked others to co-sign.
    pub(super) fn asking_dto(&self, id: &ConvId, s: &State) -> Vec<CosignDto> {
        self.asking(id)
            .into_iter()
            .map(|a| CosignDto {
                req: hx(&a.req),
                from: String::new(),
                what: describe(s, &a.what),
                signed: a.sigs.len() as u32,
                declined: a.declined.len() as u32,
                asked: a.asked.len() as u32,
                at: a.created,
            })
            .collect()
    }

    pub(super) fn security_dto(s: &State) -> Option<SecurityDto> {
        s.is_v5().then(|| SecurityDto::from(&s.v5.security))
    }
}

impl From<&Security> for SecurityDto {
    fn from(s: &Security) -> Self {
        Self {
            cosign: s.cosign,
            scope: s.scope,
            signers: s.signers.bits(),
            fallback: match s.fallback {
                Fallback::None => "none",
                Fallback::WhenTooFewExist => "too_few",
                Fallback::WhenNoneRespond => "no_answer",
            }
            .into(),
            vouches: s.vouches,
            grant_days: s.grant_days,
            council_days: s.council_days,
            welcome: s.welcome.map(|w| hx(&w)),
        }
    }
}

impl SecurityDto {
    pub fn into_security(self) -> Result<Security> {
        Ok(Security {
            cosign: self.cosign,
            scope: self.scope,
            signers: Perms::from_bits_truncate(self.signers),
            fallback: match self.fallback.as_str() {
                "none" => Fallback::None,
                "too_few" => Fallback::WhenTooFewExist,
                "no_answer" => Fallback::WhenNoneRespond,
                _ => return Err(CoreError::BadInput("unknown fallback".into())),
            },
            vouches: self.vouches,
            grant_days: self.grant_days,
            council_days: self.council_days,
            welcome: self.welcome.map(|w| unhex(&w)).transpose()?,
        })
    }
}
