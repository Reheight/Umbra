//! Friends, and messaging someone you share a community with.
//!
//! **Reaching a community member.** Every member posts the contact card of
//! their persona in that community ([`AppBody::Card`]) once after joining,
//! and again when someone asks ([`AppBody::CardRequest`]). To message or
//! befriend a member, a client founds a new DM and sends its invite through
//! the community group sealed to that member's card ([`AppBody::Direct`]).
//! Other members see who sent a sealed message to whom, not what it says. The invite carries the sender's home card,
//! as a DM started from a pasted card does, so the recipient learns which
//! home identity is behind the community member. That is what accepting
//! means; the UI says so.
//!
//! **Friendship lives in the DM.** Each side says whether it wants to be
//! friends with an [`AppBody::Friend`] message in their 1:1 DM; both saying
//! yes makes them friends. A friend request is a DM invite marked as one,
//! and accepting it says yes. The state is kept per DM and re-sent once the
//! other person is in the group, since MLS gives newcomers no history.

use super::*;

/// How often to ask for a card that has not arrived.
const CARD_ASK_EVERY_MS: u64 = 5 * 60_000;
/// Answer card requests at most this often.
const CARD_REPOST_MIN_MS: u64 = 60_000;
/// Give up on delivering a request whose recipient never posts a card.
const DIRECT_GIVE_UP_MS: u64 = 7 * 86_400_000;
/// Reuse the invite that asks someone back into a DM for this long.
const REINVITE_KEEP_MS: u64 = 7 * 86_400_000;

const DIRECT_AAD: &[u8] = b"umbra-direct";
const FRIEND_INVITE_AAD: &[u8] = b"umbra-friend-invite";

/// A friend notice for one DM: whether we want to be friends, ready to send.
pub(super) type FriendNote = (ConvId, bool, Out);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct FriendRec {
    /// This side wants to be friends.
    pub me: bool,
    /// The other side said it wants to be friends.
    pub them: bool,
    /// `me` has reached the other person.
    pub sent: bool,
    /// Who the request went to, shown until they join the DM.
    pub name: String,
}

/// Extra facts about a DM request, kept beside it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct ReqExtra {
    pub friend: bool,
    /// The community it came through, if any.
    pub via: String,
}

/// A DM or friend request waiting for the recipient's card.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct PendingDirect {
    pub dm: ConvId,
    pub community: ConvId,
    pub to: MemberId,
    pub friend: bool,
    pub payload: DmInvitePayload,
    pub created: u64,
    pub asked: u64,
}

#[derive(Default)]
pub(super) struct Friends {
    pub recs: HashMap<ConvId, FriendRec>,
    pub extra: HashMap<[u8; 16], ReqExtra>,
    pub waiting: HashMap<ConvId, PendingDirect>,
    /// When this device last posted its card in each community.
    pub posted: HashMap<ConvId, u64>,
    /// The invite asking the other person back into a DM they closed.
    pub reinvites: HashMap<ConvId, (Invite, u64)>,
}

impl Friends {
    pub fn load(store: &Store) -> Result<Self> {
        let mut f = Friends::default();
        for k in store.keys_with_prefix("friend/")? {
            if let (Some(rec), Ok(id)) = (store.get::<FriendRec>(&k)?, unhex::<32>(&k["friend/".len()..])) {
                f.recs.insert(id, rec);
            }
        }
        for k in store.keys_with_prefix("dmreqx/")? {
            if let (Some(x), Ok(id)) = (store.get::<ReqExtra>(&k)?, unhex::<16>(&k["dmreqx/".len()..])) {
                f.extra.insert(id, x);
            }
        }
        for k in store.keys_with_prefix("direct/")? {
            // Saved before requests were signed: it can't be sent any more.
            match store.get::<PendingDirect>(&k) {
                Ok(Some(p)) => {
                    f.waiting.insert(p.dm, p);
                }
                Ok(None) => {}
                Err(_) => store.delete(&k)?,
            }
        }
        for k in store.keys_with_prefix("cardsent/")? {
            if let (Some(t), Ok(id)) = (store.get::<u64>(&k)?, unhex::<32>(&k["cardsent/".len()..])) {
                f.posted.insert(id, t);
            }
        }
        Ok(f)
    }
}

fn card_key(conv: &ConvId, member: &MemberId) -> String {
    format!("card/{}/{}", hx(conv), hx(member))
}

impl Core {
    fn save_friend(&self, id: &ConvId, rec: &FriendRec) {
        let _ = self.inner.store.put(&format!("friend/{}", hx(id)), rec);
    }

    /// "friends", "outgoing" or "incoming" for a DM, if any of that applies.
    pub(super) fn friend_status(&self, conv: &ConvId) -> Option<&'static str> {
        let f = self.inner.friends.lock();
        let r = f.recs.get(conv)?;
        match (r.me, r.them) {
            (true, true) => Some("friends"),
            (true, false) => Some("outgoing"),
            (false, true) => Some("incoming"),
            _ => None,
        }
    }

    /// Name to show for a DM nobody else has joined yet.
    pub(super) fn friend_name(&self, conv: &ConvId) -> Option<String> {
        self.inner.friends.lock().recs.get(conv).map(|r| r.name.clone()).filter(|n| !n.is_empty())
    }

    pub(super) fn request_extra(&self, id: &[u8; 16]) -> Option<ReqExtra> {
        self.inner.friends.lock().extra.get(id).cloned()
    }

    /// Whether this device blocked a member. Block entries are
    /// `conversation:member`; the member part alone decides, because an
    /// identity is the same person wherever it shows up.
    pub(super) fn blocked(&self, member: &MemberId) -> bool {
        let m = hx(member);
        self.inner.prefs.lock().blocked.iter().any(|b| b.rsplit(':').next() == Some(m.as_str()))
    }

    /// Requests from people blocked since they arrived go away.
    pub(super) async fn drop_blocked_requests(&self) {
        let mut st = self.inner.st.lock().await;
        let gone: Vec<[u8; 16]> =
            st.dm_requests.values().filter(|r| self.blocked(&r.payload.from.body.vk.id())).map(|r| r.id).collect();
        if gone.is_empty() {
            return;
        }
        for id in gone {
            st.dm_requests.remove(&id);
            let _ = self.inner.store.delete(&format!("dmreq/{}", hx(&id)));
            self.forget_request(&id);
        }
        drop(st);
        self.emit(CoreEvent::ConvListChanged);
    }

    /// Keep someone's card beside the DM with them, to reach them again if
    /// they close it.
    pub(super) fn remember_card(&self, dm: &ConvId, card: &ContactCard) {
        let _ = self.inner.store.put(&card_key(dm, &card.body.vk.id()), card);
    }

    /// Whether we hold `member`'s contact card for this conversation.
    pub(super) fn has_card(&self, conv: &ConvId, member: &MemberId) -> bool {
        self.inner.store.get::<ContactCard>(&card_key(conv, member)).ok().flatten().is_some()
    }

    /// The card of the other person in a DM, if we have it.
    pub(super) fn dm_card(&self, dm: &ConvId, me: &MemberId) -> Option<ContactCard> {
        let mine = card_key(dm, me);
        let keys = self.inner.store.keys_with_prefix(&format!("card/{}/", hx(dm))).ok()?;
        keys.into_iter().filter(|k| *k != mine).find_map(|k| self.inner.store.get::<ContactCard>(&k).ok().flatten())
    }

    /// We share a DM with `them` already, or are joining one they invited us
    /// to: a request from them now is an old copy that arrived late.
    pub(super) fn talking_with(&self, st: &St, them: &MemberId) -> bool {
        st.convs.values().any(|d| {
            d.rec.is_dm
                && d.rec.status == ConvStatus::Active
                && d.ledger.state().is_some_and(|s| s.members.contains_key(them) && s.members.contains_key(&d.my_id()))
                && self.has_card(&d.rec.id, them)
        }) || st.pending_joins.values().any(|p| p.is_dm && self.has_card(&p.invite.community, them))
    }

    /// The DM we started with `them` that they have not joined yet: asking
    /// again goes there, so they get one request however often it is sent.
    pub(super) fn waiting_dm_to(&self, st: &St, them: &MemberId) -> Option<ConvId> {
        st.convs
            .values()
            .find(|d| {
                d.rec.is_dm
                    && d.rec.status == ConvStatus::Active
                    && d.ledger.state().is_some_and(|s| s.members.len() == 1 && s.members.contains_key(&d.my_id()) && !s.departed.contains(them))
                    && self.has_card(&d.rec.id, them)
            })
            .map(|d| d.rec.id)
    }

    /// Drop requests from `them`, except `keep`. Returns how many went.
    pub(super) fn drop_requests_from(&self, st: &mut St, them: &MemberId, keep: Option<&[u8; 16]>) -> usize {
        let ids: Vec<[u8; 16]> = st
            .dm_requests
            .values()
            .filter(|r| r.payload.from.body.vk.id() == *them && Some(&r.id) != keep)
            .map(|r| r.id)
            .collect();
        for id in &ids {
            st.dm_requests.remove(id);
            let _ = self.inner.store.delete(&format!("dmreq/{}", hx(id)));
            self.forget_request(id);
        }
        ids.len()
    }

    /// Requests from people we have since started talking to go away.
    pub(super) fn drop_stale_requests(&self, st: &mut St) {
        let senders: HashSet<MemberId> = st.dm_requests.values().map(|r| r.payload.from.body.vk.id()).collect();
        let mut gone = 0;
        for them in senders {
            if self.talking_with(st, &them) {
                gone += self.drop_requests_from(st, &them, None);
            }
        }
        if gone > 0 {
            self.emit(CoreEvent::ConvListChanged);
        }
    }

    /// Record a DM request (from a pasted card or a community) and tell the UI.
    pub(super) fn add_dm_request(&self, st: &mut St, payload: DmInvitePayload, friend: bool, via: String) -> Result<()> {
        if payload.from.body.vk.id() == self.inner.home.id() || st.convs.contains_key(&payload.invite.community) {
            return Ok(());
        }
        if self.blocked(&payload.from.body.vk.id()) || self.talking_with(st, &payload.from.body.vk.id()) {
            return Ok(());
        }
        // The same conversation again (two of our devices, a resend, another
        // message from someone whose conversation we closed) is one request,
        // showing the latest message.
        if let Some(r) = st.dm_requests.values_mut().find(|r| r.payload.invite.community == payload.invite.community) {
            if r.payload.from.body.vk.id() != payload.from.body.vk.id() {
                return Ok(());
            }
            let mut changed = false;
            // A message request they have since made a friend request.
            if friend {
                let mut f = self.inner.friends.lock();
                if let Some(x) = f.extra.get_mut(&r.id)
                    && !x.friend
                {
                    x.friend = true;
                    let _ = self.inner.store.put(&format!("dmreqx/{}", hx(&r.id)), &*x);
                    changed = true;
                }
            }
            if !payload.greeting.is_empty() && r.payload.greeting != payload.greeting {
                r.payload = payload;
                r.received = now_ms();
                self.inner.store.put(&format!("dmreq/{}", hx(&r.id)), &*r)?;
                changed = true;
            }
            if changed {
                self.emit(CoreEvent::DmRequest(self.dm_dto(r)));
            }
            return Ok(());
        }
        let id: [u8; 16] = umbra_crypto::random_bytes();
        let req = DmRequest { id, payload, received: now_ms() };
        let extra = ReqExtra { friend, via };
        self.inner.store.put(&format!("dmreqx/{}", hx(&id)), &extra)?;
        self.inner.store.put(&format!("dmreq/{}", hx(&id)), &req)?;
        self.inner.friends.lock().extra.insert(id, extra);
        self.emit(CoreEvent::DmRequest(self.dm_dto(&req)));
        st.dm_requests.insert(id, req);
        Ok(())
    }

    pub(super) fn dm_dto(&self, r: &DmRequest) -> DmRequestDto {
        let x = self.request_extra(&r.id);
        DmRequestDto {
            id: hx(&r.id),
            from_id: hx(&r.payload.from.body.vk.id()),
            from_name: r.payload.from.body.display_name.clone(),
            fingerprint: r.payload.from.body.vk.fingerprint(),
            greeting: r.payload.greeting.clone(),
            received: r.received,
            friend: x.as_ref().is_some_and(|x| x.friend),
            via: x.map(|x| x.via).filter(|v| !v.is_empty()),
        }
    }

    /// A [`Wire::FriendInvite`] in our inbox.
    pub(super) fn on_friend_invite(&self, st: &mut St, sealed: &umbra_crypto::kem::SealedBox) -> Result<()> {
        let plain = self.inner.home.kem.open(FRIEND_INVITE_AAD, sealed)?;
        let body: DirectBody = postcard::from_bytes(&plain).map_err(|e| CoreError::BadInput(e.to_string()))?;
        let (payload, friend) = match body {
            DirectBody::Dm(p) => (p, false),
            DirectBody::Friend(p) => (p, true),
        };
        payload.verify(friend, &self.inner.home.id())?;
        self.add_dm_request(st, payload, friend, String::new())
    }

    // ---- inside a community -------------------------------------------------

    pub(super) fn on_card(&self, id: &ConvId, sender: MemberId, card: ContactCard, is_dm: bool) {
        if card.body.vk.id() != sender || card.verify().is_err() {
            return;
        }
        let _ = self.inner.store.put(&card_key(id, &sender), &card);
        // In a DM the other person may have just come back with nothing
        // saved: give them our card again.
        if is_dm {
            self.on_card_request(id);
        }
    }

    pub(super) fn on_card_request(&self, id: &ConvId) {
        let mut f = self.inner.friends.lock();
        let last = f.posted.get(id).copied().unwrap_or(0);
        if now_ms().saturating_sub(last) >= CARD_REPOST_MIN_MS {
            // The next tick posts it.
            f.posted.remove(id);
            let _ = self.inner.store.delete(&format!("cardsent/{}", hx(id)));
        }
    }

    /// An [`AppBody::Direct`] addressed to us.
    pub(super) fn on_direct(&self, st: &mut St, id: &ConvId, sender: MemberId, sealed: &umbra_crypto::kem::SealedBox) -> Result<()> {
        if self.blocked(&sender) {
            return Ok(());
        }
        let conv = st.convs.get(id).ok_or(CoreError::NotFound("conversation"))?;
        let persona = self.inner.root.community_persona(id, conv.rec.linked);
        let via = conv.name();
        let mut aad = DIRECT_AAD.to_vec();
        aad.extend_from_slice(id);
        let plain = persona.kem.open(&aad, sealed)?;
        let body: DirectBody = postcard::from_bytes(&plain).map_err(|e| CoreError::BadInput(e.to_string()))?;
        let (payload, friend) = match body {
            DirectBody::Dm(p) => (p, false),
            DirectBody::Friend(p) => (p, true),
        };
        payload.verify(friend, &persona.id())?;
        self.add_dm_request(st, payload, friend, via)
    }

    /// In a DM: someone (possibly our own other device) said whether they want
    /// to be friends.
    pub(super) fn on_friend(&self, id: &ConvId, from_me: bool, on: bool) {
        let mut f = self.inner.friends.lock();
        let rec = f.recs.entry(*id).or_default();
        if from_me {
            // A "no" from our other device may be declining their request,
            // which this device still shows.
            if rec.me == on && rec.sent && (on || !rec.them) {
                return;
            }
            rec.me = on;
            rec.sent = true;
            // Removing a friend ends it for both sides.
            if !on {
                rec.them = false;
            }
        } else if !on && rec.me {
            // They removed us or turned our request down: that ends ours
            // too, or it would stand as a request they never asked for.
            // Nothing to tell them, so it counts as sent.
            rec.me = false;
            rec.them = false;
            rec.sent = true;
        } else {
            if rec.them == on {
                return;
            }
            rec.them = on;
        }
        let rec = rec.clone();
        drop(f);
        // A request from them shows in the DM, so a closed one comes back.
        if !from_me && on {
            self.reopen(id, None);
        }
        self.save_friend(id, &rec);
        self.emit(CoreEvent::ConvListChanged);
    }

    /// Send "friends or not" notices, and count one as sent only once a relay
    /// took it. A failure stays quiet: the tick resends it while it is unsent,
    /// so a relay that is down for a while just delays it.
    pub(super) async fn deliver_friend_notes(&self, notes: Vec<FriendNote>) {
        let Some(net) = self.net() else { return };
        for (id, on, o) in notes {
            if net.publish(&o.relays, o.env.mailbox, o.env.blob, o.gossip).await == 0 {
                tracing::info!(conv = %hx(&id), "friend notice not delivered; will retry");
                continue;
            }
            let mut f = self.inner.friends.lock();
            // Only if nothing changed while it was in flight.
            if let Some(r) = f.recs.get_mut(&id)
                && r.me == on
                && !r.sent
            {
                r.sent = true;
                let r = r.clone();
                drop(f);
                self.save_friend(&id, &r);
            }
        }
    }

    /// Post our card where it is missing, deliver requests whose card has
    /// arrived, and tell DM partners whether we want to be friends.
    pub(super) fn friends_tick(&self, st: &mut St, now: u64) -> (Vec<Out>, Vec<FriendNote>) {
        self.drop_stale_requests(st);
        let mut outs = Vec::new();
        let mut notes = Vec::new();
        let ids: Vec<ConvId> = st.convs.keys().copied().collect();
        let mut post = Vec::new();
        let mut tell = Vec::new();
        {
            let f = self.inner.friends.lock();
            for id in &ids {
                let c = &st.convs[id];
                let Some(s) = c.ledger.state() else { continue };
                if c.rec.status != ConvStatus::Active || c.group.is_none() || !s.members.contains_key(&c.my_id()) {
                    continue;
                }
                // In a DM the card is for the other person, once they are there.
                if !f.posted.contains_key(id) && (!s.is_dm || s.members.len() > 1) {
                    post.push((*id, s.is_dm));
                }
                if s.is_dm
                    && let Some(r) = f.recs.get(id)
                    && !r.sent
                    && s.members.len() > 1
                {
                    tell.push((*id, r.me));
                }
            }
        }
        for (id, is_dm) in post {
            let (linked, name) = (st.convs[&id].rec.linked, st.profile.display_name.clone());
            // A DM partner gets our relays too, to find us if we close it.
            let relays = if is_dm { self.shared_relays(&st.profile.settings.relays) } else { Vec::new() };
            let card = self.inner.root.community_persona(&id, linked).card(&name, relays);
            match self.send_app(st, &id, AppBody::Card(Box::new(card))) {
                Ok(o) => {
                    outs.push(o);
                    self.inner.friends.lock().posted.insert(id, now);
                    let _ = self.inner.store.put(&format!("cardsent/{}", hx(&id)), &now);
                }
                Err(e) => tracing::debug!(error = %e, "post card"),
            }
        }
        for (id, on) in tell {
            if let Ok(o) = self.send_app(st, &id, AppBody::Friend { on }) {
                notes.push((id, on, o));
            }
        }
        let waiting: Vec<PendingDirect> = self.inner.friends.lock().waiting.values().cloned().collect();
        for mut p in waiting {
            let community_gone = st.convs.get(&p.community).is_none_or(|c| c.rec.status != ConvStatus::Active);
            if community_gone || !st.convs.contains_key(&p.dm) || now.saturating_sub(p.created) > DIRECT_GIVE_UP_MS {
                self.drop_waiting(&p.dm);
                continue;
            }
            if let Ok(Some(card)) = self.inner.store.get::<ContactCard>(&card_key(&p.community, &p.to)) {
                match self.send_direct(st, &p, &card) {
                    Ok(o) => {
                        outs.push(o);
                        self.drop_waiting(&p.dm);
                    }
                    Err(e) => tracing::debug!(error = %e, "deliver direct"),
                }
            } else if now.saturating_sub(p.asked) > CARD_ASK_EVERY_MS
                && let Ok(o) = self.send_app(st, &p.community, AppBody::CardRequest { to: p.to })
            {
                outs.push(o);
                p.asked = now;
                let _ = self.inner.store.put(&format!("direct/{}", hx(&p.dm)), &p);
                self.inner.friends.lock().waiting.insert(p.dm, p);
            }
        }
        (outs, notes)
    }

    fn drop_waiting(&self, dm: &ConvId) {
        self.inner.friends.lock().waiting.remove(dm);
        let _ = self.inner.store.delete(&format!("direct/{}", hx(dm)));
    }

    fn send_direct(&self, st: &mut St, p: &PendingDirect, card: &ContactCard) -> Result<Out> {
        let body = if p.friend { DirectBody::Friend(p.payload.clone()) } else { DirectBody::Dm(p.payload.clone()) };
        let mut aad = DIRECT_AAD.to_vec();
        aad.extend_from_slice(&p.community);
        let sealed = card.body.kem.seal(&aad, &postcard::to_stdvec(&body).expect("ser"))?;
        self.send_app(st, &p.community, AppBody::Direct { to: p.to, sealed })
    }

    /// Forget friend state and undelivered requests for a conversation we left.
    pub(super) fn forget_friend(&self, id: &ConvId) {
        let mut f = self.inner.friends.lock();
        f.recs.remove(id);
        f.posted.remove(id);
        f.reinvites.remove(id);
        drop(f);
        self.drop_waiting(id);
        let _ = self.inner.store.delete(&format!("friend/{}", hx(id)));
        let _ = self.inner.store.delete(&format!("cardsent/{}", hx(id)));
        if let Ok(keys) = self.inner.store.keys_with_prefix(&format!("card/{}/", hx(id))) {
            for k in keys {
                let _ = self.inner.store.delete(&k);
            }
        }
    }

    pub(super) fn forget_request(&self, id: &[u8; 16]) {
        self.inner.friends.lock().extra.remove(id);
        let _ = self.inner.store.delete(&format!("dmreqx/{}", hx(id)));
    }

    /// Accepting a friend request says yes on our side.
    pub(super) fn accepted_request(&self, id: &[u8; 16], dm: &ConvId, name: &str) {
        let friend = self.request_extra(id).is_some_and(|x| x.friend);
        self.forget_request(id);
        if friend {
            let rec = FriendRec { me: true, them: false, sent: false, name: name.to_owned() };
            self.save_friend(dm, &rec);
            self.inner.friends.lock().recs.insert(*dm, rec);
        }
    }

    /// After sending in a DM the other person closed: send them a fresh
    /// invite carrying this message, which they see as a message request.
    /// Does nothing while they are still in the conversation.
    pub(super) async fn reinvite(&self, conv: &str, text: &str) {
        if let Err(e) = self.reinvite_inner(conv, text).await {
            tracing::debug!(error = %e, "re-invite to a closed DM");
        }
    }

    async fn reinvite_inner(&self, conv: &str, text: &str) -> Result<()> {
        let id: ConvId = unhex(conv)?;
        let card = {
            let st = self.inner.st.lock().await;
            let Some(c) = st.convs.get(&id) else { return Ok(()) };
            let Some(s) = c.ledger.state() else { return Ok(()) };
            if !s.is_dm || c.rec.status != ConvStatus::Active {
                return Ok(());
            }
            if s.members.len() > 1 {
                self.inner.friends.lock().reinvites.remove(&id);
                return Ok(());
            }
            // Only someone who was here and left; a first invite still
            // waiting for an answer is not sent twice.
            match self.dm_card(&id, &c.my_id()) {
                Some(k) if s.departed.contains(&k.body.vk.id()) && !self.blocked(&k.body.vk.id()) => k,
                _ => return Ok(()),
            }
        };
        let kept = self.inner.friends.lock().reinvites.get(&id).cloned();
        let (invite, first) = match kept {
            Some((inv, at)) if now_ms().saturating_sub(at) < REINVITE_KEEP_MS => (inv, false),
            _ => {
                let inv = Invite::decode(&self.create_invite(conv, 1, 24 * 30).await?)?;
                self.inner.friends.lock().reinvites.insert(id, (inv.clone(), now_ms()));
                (inv, true)
            }
        };
        let (env, ours) = {
            let st = self.inner.st.lock().await;
            let me = self.inner.home.card(&st.profile.display_name, self.shared_relays(&st.profile.settings.relays));
            let greeting = text.trim().chars().take(500).collect();
            let payload = DmInvitePayload::signed(&self.inner.home.sig, me, invite, greeting, false, &card.body.vk.id());
            let sealed = card.body.kem.seal(b"umbra-dm-invite", &postcard::to_stdvec(&payload).expect("ser"))?;
            let inbox = RoutingSecret::derive(&card.body.inbox_secret, "inbox");
            (inbox.seal(period_of(now_ms()), &Wire::DmInvite(sealed)), self.shared_relays(&st.profile.settings.relays))
        };
        self.deliver_to_card(&clean_relays(&card.body.relays), ours, env.mailbox, env.blob, "invite").await?;
        if first {
            self.emit(CoreEvent::Notice {
                level: "info",
                text: format!(
                    "{} closed this conversation. They get your message as a new request and see what you write once they accept.",
                    card.body.display_name
                ),
            });
        }
        Ok(())
    }

    // ---- public API ---------------------------------------------------------

    /// Message or befriend a member of a community. Returns the DM, which the
    /// member joins when they accept. If you already have a DM with them
    /// (which happens when your personas are linked), that one is used.
    pub async fn message_member(&self, conv: &str, member: &str, friend: bool, greeting: &str) -> Result<String> {
        let cid: ConvId = unhex(conv)?;
        let to: MemberId = unhex(member)?;
        let name = {
            let st = self.inner.st.lock().await;
            let c = st.convs.get(&cid).ok_or(CoreError::NotFound("community"))?;
            let s = c.ledger.state().ok_or(CoreError::NotFound("ledger"))?;
            if s.is_dm || c.rec.status != ConvStatus::Active {
                return Err(CoreError::BadInput("not a community".into()));
            }
            if to == c.my_id() {
                return Err(CoreError::BadInput("that's you".into()));
            }
            let m = s.members.get(&to).ok_or(CoreError::NotFound("member"))?;
            // Only a DM in which they proved who they are with their card:
            // anyone can write someone else's key into a DM's ledger.
            let existing = st.convs.values().find(|d| {
                d.rec.is_dm
                    && d.rec.status == ConvStatus::Active
                    && d.ledger.state().is_some_and(|ds| ds.members.contains_key(&to))
                    && self.has_card(&d.rec.id, &to)
            });
            if let Some(d) = existing {
                let dm = d.rec.id;
                drop(st);
                self.reopen(&dm, None);
                if friend {
                    self.set_friend(&hx(&dm), true).await?;
                }
                return Ok(hx(&dm));
            }
            m.display_name.clone()
        };
        let dm = self.found("Direct message", GovModel::FounderLed, true).await?;
        let link = self.create_invite(&hx(&dm), 1, 24 * 30).await?;
        let invite = Invite::decode(&link)?;
        let mut st = self.inner.st.lock().await;
        let me = self.inner.home.card(&st.profile.display_name, self.shared_relays(&st.profile.settings.relays));
        let greeting = greeting.trim().chars().take(500).collect();
        let payload = DmInvitePayload::signed(&self.inner.home.sig, me, invite, greeting, friend, &to);
        let rec = FriendRec { me: friend, them: false, sent: !friend, name: name.clone() };
        self.save_friend(&dm, &rec);
        self.inner.friends.lock().recs.insert(dm, rec);
        let p = PendingDirect { dm, community: cid, to, friend, payload, created: now_ms(), asked: 0 };
        let mut outs = Vec::new();
        match self.inner.store.get::<ContactCard>(&card_key(&cid, &to))? {
            Some(card) => outs.push(self.send_direct(&mut st, &p, &card)?),
            None => {
                // Ask for their card; the tick delivers once it arrives.
                outs.push(self.send_app(&mut st, &cid, AppBody::CardRequest { to })?);
                let p = PendingDirect { asked: now_ms(), ..p };
                self.inner.store.put(&format!("direct/{}", hx(&dm)), &p)?;
                self.inner.friends.lock().waiting.insert(dm, p);
            }
        }
        drop(st);
        self.flush(outs).await;
        self.emit(CoreEvent::ConvListChanged);
        Ok(hx(&dm))
    }

    /// Say whether you want to be friends with the other person in a DM.
    /// Saying no to a friend removes them on both sides; saying no before
    /// they joined withdraws the request. Returns once the change is made
    /// here: telling them happens in the background, and the tick retries
    /// while no relay takes it.
    pub async fn set_friend(&self, conv: &str, on: bool) -> Result<()> {
        let id: ConvId = unhex(conv)?;
        let (notes, outs) = {
            let mut st = self.inner.st.lock().await;
            let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
            if !c.rec.is_dm {
                return Err(CoreError::BadInput("friends are made in direct messages".into()));
            }
            let present = c.ledger.state().is_some_and(|s| s.members.len() > 1);
            let name = self.friend_name(&id).unwrap_or_else(|| c.name());
            // Our invites still open in this DM: what lets them accept.
            let me = c.my_id();
            let now = now_ms();
            let open: Vec<[u8; 16]> = c
                .ledger
                .state()
                .map(|s| {
                    s.invites
                        .values()
                        .filter(|i| i.creator == me && i.uses < i.max_uses && i.expires_ts > now)
                        .map(|i| i.id)
                        .collect()
                })
                .unwrap_or_default();
            let withdraw = !on && !present;
            let rec = {
                let mut f = self.inner.friends.lock();
                if withdraw {
                    f.reinvites.remove(&id);
                }
                let r = f.recs.entry(id).or_default();
                r.me = on;
                if !on {
                    r.them = false;
                }
                // Withdrawn before they came: there is nobody to tell.
                r.sent = withdraw;
                if r.name.is_empty() {
                    r.name = name;
                }
                r.clone()
            };
            self.save_friend(&id, &rec);
            let mut notes = Vec::new();
            let mut outs = Vec::new();
            if present {
                if let Ok(o) = self.send_app(&mut st, &id, AppBody::Friend { on }) {
                    notes.push((id, on, o));
                }
            } else if withdraw {
                // The request may still sit in their inbox: revoke its
                // invite, so accepting it later lets nobody in.
                self.drop_waiting(&id);
                for inv in open {
                    match self.author_op(&mut st, &id, OpKind::RevokeInvite { id: inv }) {
                        Ok((_, o)) => outs.extend(o),
                        Err(e) => tracing::debug!(error = %e, "revoke a withdrawn request's invite"),
                    }
                }
            }
            (notes, outs)
        };
        self.emit(CoreEvent::ConvListChanged);
        let core = self.clone();
        self.spawn_owned(async move {
            core.flush_quiet(outs).await;
            core.deliver_friend_notes(notes).await;
        });
        Ok(())
    }

    /// Send a friend request to someone's contact card.
    pub async fn add_friend(&self, card: &str) -> Result<String> {
        let card = ContactCard::decode(card)?;
        card.verify()?;
        if card.body.vk.id() == self.inner.home.id() {
            return Err(CoreError::BadInput("that's your own card".into()));
        }
        let card_relays = card_relays(&card)?;
        // Already talking to them: say yes in that DM.
        let (existing, waiting) = {
            let st = self.inner.st.lock().await;
            let existing = st
                .convs
                .values()
                .find(|d| {
                    d.rec.is_dm
                        && d.rec.status == ConvStatus::Active
                        && d.ledger.state().is_some_and(|s| s.members.contains_key(&card.body.vk.id()))
                        && self.has_card(&d.rec.id, &card.body.vk.id())
                })
                .map(|d| d.rec.id);
            (existing, self.waiting_dm_to(&st, &card.body.vk.id()))
        };
        if let Some(dm) = existing {
            self.set_friend(&hx(&dm), true).await?;
            return Ok(hx(&dm));
        }
        // Asked before and not answered (or not delivered): the same DM, so
        // however often it is sent they see one request.
        let dm = match waiting {
            Some(dm) => dm,
            None => self.found("Direct message", GovModel::FounderLed, true).await?,
        };
        let link = self.create_invite(&hx(&dm), 1, 24 * 30).await?;
        let invite = Invite::decode(&link)?;
        let (env, ours) = {
            let st = self.inner.st.lock().await;
            let me = self.inner.home.card(&st.profile.display_name, self.shared_relays(&st.profile.settings.relays));
            let payload = DmInvitePayload::signed(&self.inner.home.sig, me, invite, String::new(), true, &card.body.vk.id());
            let body = DirectBody::Friend(payload);
            let sealed = card.body.kem.seal(FRIEND_INVITE_AAD, &postcard::to_stdvec(&body).expect("ser"))?;
            let inbox = RoutingSecret::derive(&card.body.inbox_secret, "inbox");
            (inbox.seal(period_of(now_ms()), &Wire::FriendInvite(sealed)), self.shared_relays(&st.profile.settings.relays))
        };
        self.remember_card(&dm, &card);
        let rec = FriendRec { me: true, them: false, sent: false, name: card.body.display_name.clone() };
        self.save_friend(&dm, &rec);
        self.inner.friends.lock().recs.insert(dm, rec);
        let sent = self.deliver_to_card(&card_relays, ours, env.mailbox, env.blob, "friend request").await;
        // The request is listed as pending either way, so say so.
        self.emit(CoreEvent::ConvListChanged);
        sent?;
        Ok(hx(&dm))
    }
}
