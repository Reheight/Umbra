//! Messages that can be handed on.
//!
//! In an upgraded community every chat message, edit and retraction carries
//! a signature by the sending device's leaf key. A member who missed
//! messages (away longer than relays hold them, or new and allowed to read
//! back) asks one other member for them, and keeps only what the authors'
//! signatures cover: the member who answers can leave messages out, but
//! cannot invent one, change one, or put one under another name.

use umbra_crypto::{
    kem::{SealedBox, XWingKeypair, XWingPublicKey},
    mls::LeafBinding,
};
use umbra_proto::{HistoryData, HistoryItem, Proof, Signed, body_digest, chat_digest, text_digest};

use super::*;
use crate::conv::Pull;

/// Most messages in one answer, and its size.
const MAX_ITEMS: usize = 300;
const MAX_BYTES: usize = 1024 * 1024;
/// One member is answered this often at most.
const SERVE_GAP_MS: u64 = 10_000;
/// How long an answer is waited for before someone else is asked.
const PULL_WAIT_MS: u64 = 30_000;
const MAX_PEERS: usize = 3;
/// How many answers in a row are followed up when each says there is more.
const MAX_ROUNDS: u8 = 10;
/// Away longer than this, a device asks for what relays no longer hold.
const AWAY_MS: u64 = 7 * 86_400_000;
const SEEN_EVERY_MS: u64 = 10 * 60_000;

/// The proofs kept for one stored message.
#[derive(Default, Serialize, Deserialize)]
struct ProofRec {
    chat: Option<Signed>,
    /// Hash of the text as first sent, once it was edited or retracted.
    sent_text: Option<[u8; 32]>,
    edit: Option<(MessageId, Signed)>,
    retract: Option<(MessageId, Signed)>,
}

/// Which part of a message a proof belongs to.
pub(super) enum Slot {
    Chat,
    /// `was` is the hash of the text the edit or retraction replaced.
    Edit { target: MessageId, was: [u8; 32] },
    Retract { target: MessageId, was: [u8; 32] },
}

pub(super) fn proof_key(conv: &ConvId, message: &MessageId) -> String {
    format!("proof/{}/{}", hx(conv), hx(message))
}

fn leaf_key(conv: &ConvId, leaf: &[u8; 32]) -> String {
    format!("leaf/{}/{}", hx(conv), hx(leaf))
}

fn aad(conv: &ConvId, channel: &ChannelId) -> Vec<u8> {
    [b"umbra-history".as_slice(), conv, channel].concat()
}

/// Whether everything in `it` is covered by signatures of its author's
/// devices. `owner` says whose device a leaf key is.
fn verify_item(community: &ConvId, channel: &ChannelId, it: &HistoryItem, owner: impl Fn(&[u8; 32]) -> Option<MemberId>) -> bool {
    let by_author = |s: &Signed| owner(&s.proof.leaf) == Some(it.author);
    if !by_author(&it.chat) || !it.chat.verify(community, &it.id) {
        return false;
    }
    if let Some((rid, r)) = &it.retract {
        return by_author(r)
            && r.verify(community, rid)
            && Some(r.digest) == body_digest(&AppBody::Retract { channel: *channel, target: it.id })
            && it.text.is_empty()
            && it.attachments.is_empty();
    }
    let sent = match &it.edit {
        Some((eid, e)) => {
            let body = AppBody::Edit { channel: *channel, target: it.id, text: it.text.clone() };
            if !by_author(e) || !e.verify(community, eid) || Some(e.digest) != body_digest(&body) || e.ts < it.chat.ts {
                return false;
            }
            let Some(t) = it.sent_text else { return false };
            t
        }
        None => text_digest(&it.text),
    };
    it.chat.digest == chat_digest(&sent, channel, &it.reply_to, &it.attachments)
}

impl Core {
    /// Sign an outgoing chat message, edit or retraction in an upgraded
    /// community, and wrap it with the proof.
    pub(super) fn prove(&self, id: &ConvId, conv: &Conv, msg: &mut AppMessage) -> Option<Signed> {
        if !conv.ledger.state().is_some_and(|s| s.proto >= PROTO_V4) {
            return None;
        }
        let digest = body_digest(&msg.body)?;
        let channel = msg.body.channel()?;
        let leaf: [u8; 32] = conv.mid.leaf_key().try_into().ok()?;
        let key = format!("seq/{}/{}", hx(id), hx(&channel));
        let seq = self.inner.store.get::<u64>(&key).ok().flatten().unwrap_or(0) + 1;
        let _ = self.inner.store.put(&key, &seq);
        let statement = Signed::statement(id, &msg.id, msg.ts, msg.lamport, seq, &leaf, &digest);
        let proof = Proof { leaf, seq, sig: conv.mid.sign_leaf(&statement) };
        let body = std::mem::replace(&mut msg.body, AppBody::Typing { channel });
        // Our own copy of the message gets its proof too.
        let slot = match &body {
            AppBody::Edit { target, .. } => Slot::Edit { target: *target, was: self.text_now(id, target) },
            AppBody::Retract { target, .. } => Slot::Retract { target: *target, was: self.text_now(id, target) },
            _ => Slot::Chat,
        };
        msg.body = AppBody::Proved { proof: proof.clone(), body: Box::new(body) };
        let signed = Signed { ts: msg.ts, lamport: msg.lamport, digest, proof };
        self.note_proof(id, &msg.id, slot, signed.clone());
        Some(signed)
    }

    pub(super) fn text_now(&self, id: &ConvId, message: &MessageId) -> [u8; 32] {
        text_digest(&self.get_message(id, message).map(|m| m.text).unwrap_or_default())
    }

    /// Keep a proof with the message it belongs to.
    pub(super) fn note_proof(&self, id: &ConvId, message: &MessageId, slot: Slot, signed: Signed) {
        let target = match &slot {
            Slot::Chat => *message,
            Slot::Edit { target, .. } | Slot::Retract { target, .. } => *target,
        };
        let key = proof_key(id, &target);
        let mut rec: ProofRec = self.inner.store.get(&key).ok().flatten().unwrap_or_default();
        match slot {
            Slot::Chat => rec.chat = Some(signed),
            Slot::Edit { was, .. } => {
                rec.sent_text.get_or_insert(was);
                rec.edit = Some((*message, signed));
            }
            Slot::Retract { was, .. } => {
                rec.sent_text.get_or_insert(was);
                rec.retract = Some((*message, signed));
            }
        }
        let _ = self.inner.store.put(&key, &rec);
    }

    /// Whose device a leaf key is: from memory, the group's tree, or the
    /// bindings kept from before.
    fn leaf_owner(&self, mls: &Mls, conv: &mut Conv, id: &ConvId, leaf: &[u8; 32]) -> Option<MemberId> {
        if let Some(m) = conv.leaves.get(leaf) {
            return Some(*m);
        }
        let key = leaf_key(id, leaf);
        let kept: Option<LeafBinding> = self.inner.store.get(&key).ok().flatten();
        let binding = match kept {
            Some(b) => b,
            None => {
                let b = conv.group.as_ref().and_then(|g| mls.leaf_binding(g, leaf))?;
                let _ = self.inner.store.put(&key, &b);
                b
            }
        };
        let m = binding.member_id();
        conv.leaves.insert(*leaf, m);
        Some(m)
    }

    /// Unwrap a proved message. `None`: the proof is wrong, drop the message.
    /// The proof itself is `None` when it cannot be tied to the sender
    /// anymore (their device already left the tree): the message still
    /// counts, it just cannot be handed on.
    pub(super) fn open_proved(&self, st: &mut St, id: &ConvId, sender: &MemberId, msg: AppMessage) -> Option<(AppMessage, Option<Signed>)> {
        let AppMessage { id: mid, lamport, ts, body } = msg;
        let AppBody::Proved { proof, body } = body else { return None };
        let digest = body_digest(&body)?;
        let signed = Signed { ts, lamport, digest, proof };
        if !signed.verify(id, &mid) {
            tracing::warn!("a message's proof does not verify; dropped");
            return None;
        }
        let St { mls, convs, .. } = &mut *st;
        let conv = convs.get_mut(id)?;
        let msg = AppMessage { id: mid, lamport, ts, body: *body };
        match self.leaf_owner(mls, conv, id, &signed.proof.leaf) {
            Some(m) if m == *sender => Some((msg, Some(signed))),
            Some(_) => {
                tracing::warn!("a message was signed with another member's device key; dropped");
                None
            }
            None => Some((msg, None)),
        }
    }

    /// Ask another member for messages of `channel` dated after `after` and
    /// before `before`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn pull_history(
        &self,
        st: &mut St,
        id: &ConvId,
        channel: ChannelId,
        after: u64,
        before: u64,
        mut tried: Vec<MemberId>,
        prefer: Option<MemberId>,
        rounds: u8,
    ) -> Option<Out> {
        let (peer, kem) = {
            let St { mls, convs, .. } = &mut *st;
            let conv = convs.get_mut(id)?;
            conv.pulls.retain(|p| p.channel != channel);
            let state = conv.ledger.state()?;
            let me = conv.my_id();
            if state.proto < PROTO_V4 || !state.policy.backfill || !state.can_view(&me, &channel) || conv.rec.status != ConvStatus::Active {
                return None;
            }
            let mut peers = mls.member_ids(conv.group.as_ref()?);
            peers.sort();
            peers.dedup();
            peers.retain(|p| *p != me && !tried.contains(p) && state.members.contains_key(p) && state.can_view(p, &channel));
            let peer = match prefer.filter(|p| peers.contains(p)) {
                Some(p) => p,
                None => {
                    if peers.is_empty() {
                        return None;
                    }
                    peers[u64::from_le_bytes(umbra_crypto::random_bytes()) as usize % peers.len()]
                }
            };
            tried.push(peer);
            conv.pulls.push(Pull { channel, after, before, tried, at: now_ms(), rounds });
            (peer, conv.history_kem.get_or_insert_with(XWingKeypair::generate).public().clone())
        };
        self.send_app(st, id, AppBody::HistoryPull { channel, to: peer, after, before, kem }).ok()
    }

    /// Ask other members for the messages of a channel from before the
    /// oldest one this device has. `false`: there is nobody to ask, or the
    /// community does not do this.
    pub async fn request_history(&self, conv: &str, channel: &str) -> Result<bool> {
        let channel: ChannelId = unhex(channel)?;
        self.with_conv_out(conv, |core, st, id| {
            let before = core.inner.store.messages_before(id, Some(&channel), i64::MAX as u64, 1)?.first().map(|r| r.ts).unwrap_or(u64::MAX);
            let out = core.pull_history(st, id, channel, 0, before, vec![], None, 0);
            Ok((out.is_some(), out.into_iter().collect()))
        })
        .await
    }

    /// For tests: answer history requests with altered text.
    #[doc(hidden)]
    pub async fn debug_tamper_history(&self, conv: &str, on: bool) -> Result<()> {
        let id: ConvId = unhex(conv)?;
        let mut st = self.inner.st.lock().await;
        st.convs.get_mut(&id).ok_or(CoreError::NotFound("conversation"))?.tamper = on;
        Ok(())
    }

    /// Now and then: note that this device was here, ask for what it missed
    /// while away, and ask someone else when an answer did not come.
    pub(super) fn history_tick(&self, st: &mut St, id: &ConvId, now: u64) -> Vec<Out> {
        let mut outs = Vec::new();
        let Some(conv) = st.convs.get_mut(id) else { return outs };
        if conv.rec.status != ConvStatus::Active || conv.group.is_none() {
            return outs;
        }
        let Some(state) = conv.ledger.state() else { return outs };
        if state.proto < PROTO_V4 {
            return outs;
        }
        let key = format!("seenat/{}", hx(id));
        if !conv.seen_checked {
            conv.seen_checked = true;
            match self.inner.store.get::<u64>(&key).ok().flatten() {
                Some(t) if now.saturating_sub(t) > AWAY_MS => conv.backfill_from = Some(t.saturating_sub(3_600_000)),
                None if state.policy.history_for_new_members => conv.backfill_from = Some(0),
                _ => {}
            }
            conv.seen_at = 0;
        }
        if now.saturating_sub(conv.seen_at) > SEEN_EVERY_MS {
            conv.seen_at = now;
            let _ = self.inner.store.put(&key, &now);
        }
        let me = conv.my_id();
        if let Some(after) = conv.backfill_from.take()
            && state.policy.backfill
        {
            let channels: Vec<ChannelId> = state.channels.keys().filter(|c| state.can_view(&me, c)).take(40).copied().collect();
            for c in channels {
                outs.extend(self.pull_history(st, id, c, after, u64::MAX, vec![], None, 0));
            }
            return outs;
        }
        let late: Vec<Pull> = conv.pulls.iter().filter(|p| now.saturating_sub(p.at) > PULL_WAIT_MS).cloned().collect();
        for p in late {
            if p.tried.len() >= MAX_PEERS {
                if let Some(conv) = st.convs.get_mut(id) {
                    conv.pulls.retain(|q| q.channel != p.channel);
                }
            } else {
                outs.extend(self.pull_history(st, id, p.channel, p.after, p.before, p.tried, None, p.rounds));
            }
        }
        outs
    }

    /// The item for one stored message, if its proofs still cover it.
    fn history_item(&self, id: &ConvId, sm: &StoredMessage) -> Option<HistoryItem> {
        let rec: ProofRec = self.inner.store.get(&proof_key(id, &sm.id)).ok().flatten()?;
        let chat = rec.chat?;
        let it = if sm.retracted {
            HistoryItem {
                id: sm.id,
                author: sm.author,
                chat,
                text: String::new(),
                reply_to: sm.reply_to,
                attachments: Vec::new(),
                sent_text: rec.sent_text,
                edit: None,
                retract: Some(rec.retract?),
            }
        } else {
            let edited = sm.edited.is_some();
            HistoryItem {
                id: sm.id,
                author: sm.author,
                chat,
                text: sm.text.clone(),
                reply_to: sm.reply_to,
                attachments: sm.attachments.clone(),
                sent_text: if edited { Some(rec.sent_text?) } else { None },
                edit: if edited { Some(rec.edit?) } else { None },
                retract: None,
            }
        };
        // What was stored may differ from what was signed (cut text, a
        // dropped attachment, an edit without a proof): then it stays here.
        verify_item(id, &sm.channel, &it, |_| Some(sm.author)).then_some(it)
    }

    /// `sender` asked us for messages of `channel`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_history_pull(
        &self,
        st: &mut St,
        id: &ConvId,
        sender: MemberId,
        channel: ChannelId,
        to: MemberId,
        after: u64,
        before: u64,
        kem: XWingPublicKey,
        outs: &mut Vec<Out>,
    ) {
        let now = now_ms();
        let (data, relays) = {
            let St { mls, convs, .. } = &mut *st;
            let Some(conv) = convs.get_mut(id) else { return };
            let me = conv.my_id();
            if to != me || sender == me {
                return;
            }
            let Some(state) = conv.ledger.state() else { return };
            let Some(asker) = state.members.get(&sender) else { return };
            if state.proto < PROTO_V4
                || !state.policy.backfill
                || !state.can_view(&me, &channel)
                || !state.can_view(&sender, &channel)
                || !state.channel_perms(&sender, &channel).contains(Perms::READ_HISTORY)
            {
                return;
            }
            if conv.served.get(&sender).is_some_and(|t| now.saturating_sub(*t) < SERVE_GAP_MS) {
                return;
            }
            conv.served.retain(|_, t| now.saturating_sub(*t) < SERVE_GAP_MS);
            conv.served.insert(sender, now);
            // Nothing from before they joined, unless the community allows
            // it, and nothing the community no longer keeps.
            let mut after = after;
            if !state.policy.history_for_new_members {
                after = after.max(asker.joined_ts.saturating_sub(1));
            }
            if let Some(keep) = state.policy.retention_ms(&channel) {
                after = after.max(now.saturating_sub(keep));
            }
            let Ok(rows) = self.inner.store.messages_between(id, &channel, after, before, MAX_ITEMS + 1) else { return };
            let mut more = rows.len() > MAX_ITEMS;
            let mut items = Vec::new();
            let mut size = 0usize;
            for row in rows.into_iter().take(MAX_ITEMS) {
                let Ok(sm) = postcard::from_bytes::<StoredMessage>(&row.value) else { continue };
                if state.deleted_messages.contains(&(channel, sm.id)) {
                    continue;
                }
                let Some(mut it) = self.history_item(id, &sm) else { continue };
                size += row.value.len() + 400;
                if size > MAX_BYTES {
                    more = true;
                    break;
                }
                if conv.tamper {
                    it.text.push_str(" (altered)");
                }
                items.push(it);
            }
            let mut leaves: Vec<[u8; 32]> = items
                .iter()
                .flat_map(|it| [Some(&it.chat), it.edit.as_ref().map(|e| &e.1), it.retract.as_ref().map(|r| &r.1)])
                .flatten()
                .map(|s| s.proof.leaf)
                .collect();
            leaves.sort();
            leaves.dedup();
            let bindings: Vec<LeafBinding> = leaves
                .iter()
                .filter_map(|l| {
                    self.inner.store.get(&leaf_key(id, l)).ok().flatten().or_else(|| conv.group.as_ref().and_then(|g| mls.leaf_binding(g, l)))
                })
                .collect();
            (HistoryData { items, bindings, more }, conv.relays())
        };
        let bundle = postcard::to_stdvec(&data).expect("serializable");
        let key: [u8; 32] = umbra_crypto::random_bytes();
        let Ok(sealed) = kem.seal(&aad(id, &channel), &key) else { return };
        let chunks = seal_chunks(&key, &bundle, SMALL_CHUNK);
        let body = AppBody::HistoryBundle { channel, to: sender, key: sealed, chunks: chunks.len() as u32, sha3: umbra_crypto::hash(&[&bundle]) };
        outs.extend(chunks.into_iter().map(|env| Out { relays: relays.clone(), env, gossip: false }));
        if let Ok(o) = self.send_app(st, id, body) {
            outs.push(o);
        }
    }

    /// The member we asked answered.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_history_bundle(&self, st: &mut St, id: &ConvId, sender: MemberId, channel: ChannelId, to: MemberId, sealed: &SealedBox, chunks: u32, sha3: [u8; 32]) {
        let Some(conv) = st.convs.get(id) else { return };
        if to != conv.my_id() || chunks > MAX_BUNDLE_CHUNKS || !conv.pulls.iter().any(|p| p.channel == channel && p.tried.last() == Some(&sender)) {
            return;
        }
        let Some(key) = conv.history_kem.as_ref().and_then(|k| k.open(&aad(id, &channel), sealed).ok()) else { return };
        let Ok(key) = <[u8; 32]>::try_from(key.as_slice()) else { return };
        let (core, id, relays) = (self.clone(), *id, conv.relays());
        self.spawn_owned(async move {
            let data = match core.fetch_chunks(&key, chunks, &relays, &sha3).await {
                Ok(b) => b,
                Err(e) => {
                    tracing::debug!(error = %e, "history bundle");
                    return;
                }
            };
            let Ok(data) = postcard::from_bytes::<HistoryData>(&data) else { return };
            let outs = {
                let mut st = core.inner.st.lock().await;
                core.import_backfill(&mut st, &id, channel, sender, data)
            };
            core.flush(outs).await;
        });
    }

    /// Keep what the authors' signatures cover and nothing else.
    fn import_backfill(&self, st: &mut St, id: &ConvId, channel: ChannelId, sender: MemberId, data: HistoryData) -> Vec<Out> {
        let now = now_ms();
        let (pull, oldest, more) = {
            let St { mls, convs, .. } = &mut *st;
            let Some(conv) = convs.get_mut(id) else { return vec![] };
            let Some(at) = conv.pulls.iter().position(|p| p.channel == channel && p.tried.last() == Some(&sender)) else { return vec![] };
            let pull = conv.pulls.remove(at);
            // Whose devices signed: ones we know, or ones whose identity
            // signature on the device key checks out.
            let mut owners: HashMap<[u8; 32], MemberId> = HashMap::new();
            for b in data.bindings.into_iter().take(2 * MAX_ITEMS) {
                let Ok(leaf) = <[u8; 32]>::try_from(b.mls_sig_pk.as_slice()) else { continue };
                if let Some(m) = self.leaf_owner(mls, conv, id, &leaf) {
                    owners.insert(leaf, m);
                } else if b.check().is_ok() {
                    let _ = self.inner.store.put(&leaf_key(id, &leaf), &b);
                    conv.leaves.insert(leaf, b.member_id());
                    owners.insert(leaf, b.member_id());
                }
            }
            let Some(state) = conv.ledger.state() else { return vec![] };
            let me = conv.my_id();
            if state.proto < PROTO_V4 || !state.policy.backfill || !state.can_view(&me, &channel) {
                return vec![];
            }
            let floor = match state.members.get(&me) {
                Some(m) if !state.policy.history_for_new_members => m.joined_ts.saturating_sub(1),
                _ => 0,
            };
            let keep = state.policy.retention_ms(&channel);
            let max_file = match state.policy.max_attachment_mb {
                0 => MAX_FILE as u64,
                mb => (mb as u64 * 1024 * 1024).min(MAX_FILE as u64),
            };
            let (mut added, mut bad, mut oldest, mut top) = (0usize, 0usize, u64::MAX, 0u64);
            for it in data.items.into_iter().take(MAX_ITEMS) {
                oldest = oldest.min(it.chat.ts);
                let ts = it.chat.ts;
                if ts <= pull.after.max(floor) || ts >= pull.before || ts > now + MAX_CLOCK_AHEAD_MS || keep.is_some_and(|k| ts.saturating_add(k) < now) {
                    continue;
                }
                if self.inner.store.get_message(id, &it.id).ok().flatten().is_some() || state.deleted_messages.contains(&(channel, it.id)) {
                    continue;
                }
                let was_member = state.members.contains_key(&it.author) || state.departed.contains(&it.author) || state.banned.contains_key(&it.author);
                let fits = it.text.chars().count() <= 8000
                    && it.attachments.len() <= 10
                    && it.attachments.iter().all(|a| attachment_ok(a) && a.size <= max_file)
                    && (it.attachments.is_empty() || state.policy.attachments)
                    && (it.edit.is_none() || state.policy.edits);
                if !was_member || !fits || !verify_item(id, &channel, &it, |l| owners.get(l).copied()) {
                    bad += 1;
                    continue;
                }
                let sm = StoredMessage {
                    id: it.id,
                    channel,
                    author: it.author,
                    author_name: state.members.get(&it.author).map(|m| m.shown_name().to_owned()).unwrap_or_else(|| "Former member".into()),
                    lamport: it.chat.lamport.min(LAMPORT_CAP),
                    ts,
                    text: it.text,
                    reply_to: it.reply_to,
                    attachments: it.attachments,
                    edited: it.edit.as_ref().map(|e| e.1.ts.min(now)),
                    reactions: BTreeMap::new(),
                    retracted: it.retract.is_some(),
                };
                top = top.max(sm.lamport);
                self.put_message(id, &sm);
                let rec = ProofRec { chat: Some(it.chat), sent_text: it.sent_text, edit: it.edit, retract: it.retract };
                let _ = self.inner.store.put(&proof_key(id, &sm.id), &rec);
                added += 1;
            }
            tracing::info!(conv = %hx(&id[..4]), added, bad, "earlier messages from another member");
            if bad > 0 {
                self.alarm(conv, "A member sent earlier messages that did not check out. They were not kept.".into());
            }
            // Our own next message sorts after what came in.
            if conv.rec.lamport < top {
                conv.rec.lamport = top;
                self.save_conv(conv);
            }
            if added > 0 {
                self.emit(CoreEvent::HistorySynced { conv: hx(id) });
            }
            (pull, oldest, data.more)
        };
        if more && pull.rounds < MAX_ROUNDS && oldest > pull.after && oldest < pull.before {
            return self.pull_history(st, id, channel, pull.after, oldest, vec![], Some(sender), pull.rounds + 1).into_iter().collect();
        }
        vec![]
    }
}

#[cfg(test)]
mod tests {
    use umbra_crypto::{identity::RootSecret, mls::MlsIdentity};

    use super::*;

    fn signed(mid: &MlsIdentity, conv: &ConvId, id: &MessageId, ts: u64, seq: u64, body: &AppBody) -> Signed {
        let leaf: [u8; 32] = mid.leaf_key().try_into().unwrap();
        let digest = body_digest(body).unwrap();
        let sig = mid.sign_leaf(&Signed::statement(conv, id, ts, 7, seq, &leaf, &digest));
        Signed { ts, lamport: 7, digest, proof: Proof { leaf, seq, sig } }
    }

    #[test]
    fn only_what_the_author_signed_passes() {
        let conv = [3u8; 32];
        let channel = [4u8; 16];
        let ann = MlsIdentity::for_persona(&RootSecret::generate().community_persona(&conv, false));
        let eve = MlsIdentity::for_persona(&RootSecret::generate().community_persona(&conv, false));
        let leaf = |m: &MlsIdentity| <[u8; 32]>::try_from(m.leaf_key()).unwrap();
        let owner = |l: &[u8; 32]| {
            if *l == leaf(&ann) {
                Some(ann.member_id)
            } else if *l == leaf(&eve) {
                Some(eve.member_id)
            } else {
                None
            }
        };
        let chat = AppBody::Chat { channel, text: "hello".into(), reply_to: None, attachments: vec![] };
        let item = HistoryItem {
            id: [1; 16],
            author: ann.member_id,
            chat: signed(&ann, &conv, &[1; 16], 1000, 1, &chat),
            text: "hello".into(),
            reply_to: None,
            attachments: vec![],
            sent_text: None,
            edit: None,
            retract: None,
        };
        assert!(verify_item(&conv, &channel, &item, owner));

        // Changed text, another channel, another community, another id.
        let mut bad = item.clone();
        bad.text = "hello!".into();
        assert!(!verify_item(&conv, &channel, &bad, owner));
        assert!(!verify_item(&conv, &[5; 16], &item, owner));
        assert!(!verify_item(&[9; 32], &channel, &item, owner));
        let mut bad = item.clone();
        bad.id = [2; 16];
        assert!(!verify_item(&conv, &channel, &bad, owner));
        // A reply or a file added afterwards, or the time moved.
        let mut bad = item.clone();
        bad.reply_to = Some([8; 16]);
        assert!(!verify_item(&conv, &channel, &bad, owner));
        let mut bad = item.clone();
        bad.chat.ts += 1;
        assert!(!verify_item(&conv, &channel, &bad, owner));
        // Eve's message under Ann's name, and Eve signing as Ann's device.
        let mut bad = item.clone();
        bad.chat = signed(&eve, &conv, &[1; 16], 1000, 1, &chat);
        assert!(!verify_item(&conv, &channel, &bad, owner));
        assert!(!verify_item(&conv, &channel, &item, |_| Some(eve.member_id)));
        assert!(!verify_item(&conv, &channel, &item, |_| None));

        // An edit: the new text is covered by the edit's proof, the rest by
        // the first one.
        let edit = AppBody::Edit { channel, target: [1; 16], text: "hello there".into() };
        let mut edited = item.clone();
        edited.text = "hello there".into();
        edited.sent_text = Some(text_digest("hello"));
        edited.edit = Some(([6; 16], signed(&ann, &conv, &[6; 16], 2000, 2, &edit)));
        assert!(verify_item(&conv, &channel, &edited, owner));
        let mut bad = edited.clone();
        bad.text = "goodbye".into();
        assert!(!verify_item(&conv, &channel, &bad, owner));
        let mut bad = edited.clone();
        bad.edit = Some(([6; 16], signed(&eve, &conv, &[6; 16], 2000, 2, &edit)));
        assert!(!verify_item(&conv, &channel, &bad, owner), "nobody edits another member's message");
        let mut bad = edited.clone();
        bad.sent_text = None;
        assert!(!verify_item(&conv, &channel, &bad, owner));

        // A retraction leaves a stub, and only the author can make one.
        let retract = AppBody::Retract { channel, target: [1; 16] };
        let mut gone = item.clone();
        gone.text.clear();
        gone.retract = Some(([7; 16], signed(&ann, &conv, &[7; 16], 3000, 3, &retract)));
        assert!(verify_item(&conv, &channel, &gone, owner));
        let mut bad = gone.clone();
        bad.retract = Some(([7; 16], signed(&eve, &conv, &[7; 16], 3000, 3, &retract)));
        assert!(!verify_item(&conv, &channel, &bad, owner));
        let mut bad = gone.clone();
        bad.text = "still here".into();
        assert!(!verify_item(&conv, &channel, &bad, owner));
    }
}
