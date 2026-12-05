//! What the engine does only in upgraded (protocol 4) communities: writing
//! checkpoints, keeping the stored ledger in step with what the ledger
//! dropped, catching members up, and noticing when the encrypted group and
//! the ledger disagree.

use umbra_crypto::mls::HeldCommit;
use umbra_ledger::{Action, InsertOutcome};

use super::*;

/// The owner checkpoints after this many ops...
const CHECKPOINT_EVERY_OPS: usize = 64;
/// ...or once the ledger has been quiet this long...
const CHECKPOINT_QUIET_MS: u64 = 5 * 60_000;
/// ...or this long, if someone's authority was just taken away.
const CHECKPOINT_URGENT_MS: u64 = 20_000;
const PULL_EVERY_MS: u64 = 6 * 3_600_000;
const BEACON_EVERY_MS: u64 = 6 * 3_600_000;
const PULL_GAP_MS: u64 = 30_000;
const BUNDLE_GAP_MS: u64 = 60_000;
const ALARM_GAP_MS: u64 = 3_600_000;
/// How often messages past their retention are looked for.
const SWEEP_EVERY_MS: u64 = 10 * 60_000;
/// How long someone may sit in the encrypted group without being a member
/// in the ledger before they are removed from it.
pub(super) const STRANGER_GRACE_MS: u64 = 120_000;
/// How long a removal may go without a ledger decision before it is reported.
const SUSPECT_AFTER_MS: u64 = 60_000;
/// Ops stamped further ahead than this are not taken in: every later op
/// would inherit the time, and invites and timeouts are judged by it.
pub(super) const MAX_OP_AHEAD_MS: u64 = 3_600_000;

const UPGRADE_NOTICE: &str = "This community is being upgraded to the new storage and security format. \
Older versions of Umbra will stop working here: please update the app.";

/// What inserting ops changed that the store and the network must hear about.
#[derive(Default)]
pub(super) struct Settled {
    pruned: Vec<OpHash>,
    voided: Vec<OpHash>,
    rebased: bool,
}

/// The spine of a ledger from its genesis to its tip, as far as this ledger
/// holds it: each op with whether it is a checkpoint.
fn spine_of(l: &Ledger) -> Vec<(OpHash, bool)> {
    let on_spine = |o: &SignedOp| matches!(o.op.kind, OpKind::Genesis { .. }) || o.op.kind.is_spine(true);
    let checkpoint = |o: &SignedOp| matches!(o.op.kind, OpKind::Checkpoint { .. });
    let mut out: Vec<(OpHash, bool)> =
        l.snapshot().map(|s| s.spine.iter().map(|o| (o.hash(), checkpoint(o))).collect()).unwrap_or_default();
    for o in l.ops().filter(|o| on_spine(o)) {
        let h = o.hash();
        if l.rejection(&h).is_none() && !l.is_void(&h) {
            out.push((h, checkpoint(o)));
        }
    }
    out
}

/// Whether `theirs` carries on from `ours`: every change of owner and the
/// upgrade we hold are on their spine too, in the same order and before
/// anything else of that kind. Checkpoints are left out of the comparison,
/// because a ledger further on drops all but its latest one; what they sign
/// is only trusted because of who signed them, and that follows from the
/// owners. A spine that leaves out a handover we know of was signed by
/// someone who no longer owns the community.
pub(super) fn extends(ours: &Ledger, theirs: &Ledger) -> bool {
    let strip = |v: Vec<(OpHash, bool)>| v.into_iter().filter(|(_, c)| !c).map(|(h, _)| h).collect::<Vec<_>>();
    strip(spine_of(theirs)).starts_with(&strip(spine_of(ours)))
}

impl Settled {
    pub(super) fn note(&mut self, out: &InsertOutcome) {
        self.pruned.extend(&out.pruned);
        self.voided.extend(&out.voided);
        self.rebased |= out.rebased;
    }

    pub(super) fn of(out: &InsertOutcome) -> Self {
        let mut s = Self::default();
        s.note(out);
        s
    }
}

impl Core {
    /// After the ledger took ops in: store its new snapshot, delete what it
    /// dropped, and write again whatever of ours a checkpoint overtook.
    pub(super) fn ledger_settled(&self, st: &mut St, id: &ConvId, s: Settled, outs: &mut Vec<Out>) {
        let Some(conv) = st.convs.get_mut(id) else { return };
        if s.rebased
            && let Some(snap) = conv.ledger.snapshot()
            && let Err(e) = self.inner.store.put(&format!("snap/{}", hx(id)), &snap)
        {
            // Without the snapshot the ops below it must stay.
            tracing::error!(error = %e, "could not store the ledger snapshot");
            return;
        }
        if !s.pruned.is_empty() {
            let _ = self.inner.store.delete_ops(id, &s.pruned);
        }
        let me = conv.my_id();
        let mine: Vec<&SignedOp> = s.voided.iter().filter_map(|h| conv.ledger.get(h)).filter(|op| op.author_id() == me).collect();
        // Spine ops of ours that lost: another device holding the owner key
        // signed a rival history, and this one gave way to it.
        let spine_lost = mine.iter().filter(|op| op.op.kind.is_spine(true)).count();
        let again: Vec<OpKind> = mine.iter().filter(|op| !op.op.kind.is_spine(true)).map(|op| op.op.kind.clone()).collect();
        let name = conv.ledger.state().map(|s| s.name.clone()).unwrap_or_default();
        let lost = again.len();
        let failed = self.write_again(st, id, again, outs);
        if lost > 0 || spine_lost > 0 {
            self.emit(CoreEvent::Notice { level: "warn", text: voided_text(&name, spine_lost > 0, lost, failed) });
        }
    }

    /// Sign ops again that a rival history voided. Returns how many could
    /// not be: the new history no longer allows them.
    fn write_again(&self, st: &mut St, id: &ConvId, kinds: Vec<OpKind>, outs: &mut Vec<Out>) -> usize {
        let mut failed = 0;
        for kind in kinds {
            let conv = st.convs.get_mut(id).expect("exists");
            match conv.ledger.author_checked(&conv.persona.sig, kind, now_ms()) {
                Ok((op, _)) => {
                    self.save_op(id, &op);
                    if let Ok(o) = self.send_app(st, id, AppBody::Ledger(vec![op])) {
                        outs.push(o);
                    }
                }
                Err(_) => failed += 1,
            }
        }
        failed
    }

    /// Sign the ledger's current state as the owner.
    pub(super) fn checkpoint_now(&self, st: &mut St, id: &ConvId, outs: &mut Vec<Out>) -> Result<()> {
        let conv = st.convs.get_mut(id).ok_or(CoreError::NotFound("conversation"))?;
        let (op, out) =
            conv.ledger.checkpoint(&conv.persona.sig, now_ms()).map_err(|r| CoreError::Denied(r.to_string()))?;
        self.save_op(id, &op);
        outs.push(self.send_app(st, id, AppBody::Ledger(vec![op]))?);
        self.ledger_settled(st, id, Settled::of(&out), outs);
        Ok(())
    }

    /// Move a community to the newest protocol. Owner only. Coming from
    /// before protocol 4, posts a notice first: members on older versions of
    /// the app cannot follow.
    pub async fn upgrade_community(&self, conv: &str) -> Result<()> {
        let id: ConvId = unhex(conv)?;
        let channel = {
            let st = self.inner.st.lock().await;
            let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
            let s = c.ledger.state().ok_or(CoreError::NotFound("ledger"))?;
            let me = c.my_id();
            if !s.is_owner(&me) {
                return Err(CoreError::Denied("only the owner can upgrade a community".into()));
            }
            if s.proto >= umbra_ledger::PROTO_MAX {
                return Ok(());
            }
            // From protocol 4 on, older apps already stopped working here:
            // the next step needs no notice in the channel.
            if s.proto >= PROTO_V4 {
                drop(st);
                return self
                    .with_conv_out(conv, |core, st, id| {
                        let (_, mut outs) = core.author_op(st, id, OpKind::Upgrade { proto: umbra_ledger::PROTO_MAX })?;
                        core.checkpoint_now(st, id, &mut outs)?;
                        Ok(((), outs))
                    })
                    .await;
            }
            let now = now_ms();
            let mut open: Vec<_> = s
                .channels
                .values()
                .filter(|ch| matches!(ch.kind, umbra_ledger::ChannelKind::Text) && !s.is_private(&ch.id) && s.can_send(&me, &ch.id, now))
                .collect();
            open.sort_by_key(|ch| (ch.category, ch.position));
            open.first().map(|ch| ch.id)
        };
        if let Some(channel) = channel {
            let _ = self.post_chat(conv, channel, UPGRADE_NOTICE.into(), None, vec![]).await;
        }
        self.with_conv_out(conv, |core, st, id| {
            let (_, mut outs) = core.author_op(st, id, OpKind::Upgrade { proto: umbra_ledger::PROTO_MAX })?;
            core.checkpoint_now(st, id, &mut outs)?;
            Ok(((), outs))
        })
        .await
    }

    /// For tests: a community on the older format, as made by earlier
    /// versions of the app.
    #[doc(hidden)]
    pub async fn debug_create_old_community(&self, name: &str) -> Result<String> {
        self.found(name, umbra_ledger::GovModel::FounderLed, false).await.map(|id| hx(&id))
    }

    /// For tests: checkpoint now instead of waiting for a quiet moment.
    #[doc(hidden)]
    pub async fn debug_checkpoint(&self, conv: &str) -> Result<()> {
        self.with_conv_out(conv, |core, st, id| {
            let mut outs = Vec::new();
            core.checkpoint_now(st, id, &mut outs)?;
            Ok(((), outs))
        })
        .await
    }

    /// For tests: act as a member who removes someone from the encrypted
    /// group with no ledger decision behind it.
    #[doc(hidden)]
    pub async fn debug_force_remove(&self, conv: &str, member: &str) -> Result<()> {
        let member: MemberId = unhex(member)?;
        self.with_conv_out(conv, |core, st, id| {
            let c = st.convs.get_mut(id).expect("checked");
            c.rec.intents.push(Intent::Remove { members: vec![member] });
            Ok(((), core.drive(st, id)))
        })
        .await
    }

    /// Periodic work for one upgraded community.
    pub(super) fn v4_tick(&self, st: &mut St, id: &ConvId, now: u64) -> Vec<Out> {
        let mut outs = Vec::new();
        let St { mls, convs, .. } = &mut *st;
        let Some(conv) = convs.get_mut(id) else { return outs };
        let Some(state) = conv.ledger.state() else { return outs };
        if state.proto < PROTO_V4 {
            return outs;
        }
        let me = conv.my_id();

        // Removals that still have no ledger decision behind them.
        let in_group = conv.group.as_ref().map(|g| mls.member_ids(g)).unwrap_or_default();
        let mut reports = Vec::new();
        conv.suspects.retain(|(by, who, at)| {
            if now.saturating_sub(*at) < SUSPECT_AFTER_MS {
                return true;
            }
            let unjustified = state.members.contains_key(who) && !state.should_be_removed(who) && (*who == me || !in_group.contains(who));
            if unjustified {
                reports.push((*by, *who));
            }
            false
        });
        let name = |m: &MemberId| state.members.get(m).map(|x| x.shown_name().to_owned()).unwrap_or_else(|| hx(&m[..4]));
        for (by, who) in reports {
            let text = if who == me {
                format!(
                    "{} removed you from {}'s encrypted group without any moderation decision. Ask a member for an invite to get back in.",
                    name(&by),
                    conv.name()
                )
            } else {
                format!(
                    "{} removed {} from {}'s encrypted group without any moderation decision. They can rejoin with an invite.",
                    name(&by),
                    name(&who),
                    conv.name()
                )
            };
            self.emit(CoreEvent::Notice { level: "warn", text });
        }
        if conv.rec.status != ConvStatus::Active || conv.group.is_none() {
            return outs;
        }

        let owner = state.is_owner(&me);
        let (mut n, mut newest, mut urgent) = (0usize, 0u64, false);
        if owner {
            for op in conv.ledger.interval() {
                n += 1;
                newest = newest.max(op.op.ts);
                urgent |= op.op.kind.is_restriction();
            }
        }
        // The owner's devices would all checkpoint at the same moment:
        // spread them out. If two still do, the ledger settles on one.
        let spread = (conv.mid.leaf_key().first().copied().unwrap_or(0) as u64 % 16) * 1000;
        let quiet = if urgent { CHECKPOINT_URGENT_MS } else { CHECKPOINT_QUIET_MS } + spread;
        let pull = now.saturating_sub(conv.last_pull) > PULL_EVERY_MS;
        let beacon = now.saturating_sub(conv.last_beacon) > BEACON_EVERY_MS;
        if pull {
            conv.last_pull = now;
        }
        if beacon {
            conv.last_beacon = now;
        }
        // On protocol 5, grants run out a set time after the owner's latest
        // check-in: an owner who is online keeps them working, ops or not.
        let refresh = owner && state.is_v5() && conv.ledger.tip_time().is_some_and(|t| now.saturating_sub(t) >= CHECK_IN_EVERY_MS + spread);
        if n >= CHECKPOINT_EVERY_OPS || (n > 0 && now.saturating_sub(newest) >= quiet) || refresh {
            let _ = self.checkpoint_now(st, id, &mut outs);
        }
        self.reconcile(st, id);
        self.sweep_retention(st, id, now, false);
        outs.extend(self.history_tick(st, id, now));
        if pull {
            outs.extend(self.pull_out(st, id));
        }
        if beacon {
            outs.extend(self.beacon_out(st, id));
        }
        outs
    }

    /// Delete messages older than the community keeps, with the files
    /// cached for them. Returns how many went.
    pub(super) fn sweep_retention(&self, st: &mut St, id: &ConvId, now: u64, force: bool) -> usize {
        let Some(conv) = st.convs.get_mut(id) else { return 0 };
        if !force && now.saturating_sub(conv.last_sweep) < SWEEP_EVERY_MS {
            return 0;
        }
        conv.last_sweep = now;
        let Some(state) = conv.ledger.state() else { return 0 };
        let store = &self.inner.store;
        let mut gone = 0;
        for channel in state.channels.keys() {
            let Some(keep) = state.policy.retention_ms(channel) else { continue };
            loop {
                let Ok(rows) = store.messages_before(id, Some(channel), now.saturating_sub(keep), 500) else { break };
                if rows.is_empty() {
                    break;
                }
                let mut ids = Vec::with_capacity(rows.len());
                for row in &rows {
                    ids.push(row.id);
                    let _ = store.delete(&backfill::proof_key(id, &row.id));
                    if let Ok(m) = postcard::from_bytes::<StoredMessage>(&row.value) {
                        for a in &m.attachments {
                            let _ = store.file_forget(&a.sha3, id);
                        }
                    }
                }
                if store.delete_messages(id, &ids).is_err() {
                    break;
                }
                gone += ids.len();
            }
        }
        if gone > 0 {
            tracing::info!(conv = %hx(&id[..4]), gone, "messages past retention deleted");
            let _ = store.reclaim(u32::MAX);
            self.emit(CoreEvent::HistorySynced { conv: hx(id) });
        }
        gone
    }

    /// For tests: run the retention sweep now.
    #[doc(hidden)]
    pub async fn debug_sweep(&self, conv: &str, ahead_ms: u64) -> Result<usize> {
        let id: ConvId = unhex(conv)?;
        let mut st = self.inner.st.lock().await;
        Ok(self.sweep_retention(&mut st, &id, now_ms() + ahead_ms, true))
    }

    /// "This is where my ledger stands."
    pub(super) fn pull_out(&self, st: &mut St, id: &ConvId) -> Option<Out> {
        let conv = st.convs.get(id)?;
        let heads = conv.ledger.heads().copied().collect();
        let tip = conv.ledger.tip_key();
        let body = AppBody::LedgerPull { heads, tip: tip.map(|t| t.1), tip_lamport: tip.map_or(0, |t| t.0) };
        self.send_app(st, id, body).ok()
    }

    fn beacon_out(&self, st: &mut St, id: &ConvId) -> Option<Out> {
        let conv = st.convs.get(id)?;
        let group = conv.group.as_ref()?;
        let salt: [u8; 16] = umbra_crypto::random_bytes();
        let tag = umbra_crypto::hash(&[b"umbra-beacon", &st.mls.epoch_authenticator(group), &salt]);
        let wire = Wire::Beacon { epoch: st.mls.epoch(group), salt, tag };
        Some(Out { relays: conv.relays(), env: conv.rec.current_routing().seal(period_of(now_ms()), &wire), gossip: false })
    }

    /// Another member says what their group looks like at some epoch.
    pub(super) fn on_beacon(&self, st: &mut St, id: &ConvId, epoch: u64, salt: [u8; 16], tag: [u8; 32], outs: &mut Vec<Out>) {
        let Some(conv) = st.convs.get_mut(id) else { return };
        let Some(group) = conv.group.as_ref() else { return };
        if conv.rec.status != ConvStatus::Active || st.mls.epoch(group) != epoch {
            return;
        }
        if umbra_crypto::hash(&[b"umbra-beacon", &st.mls.epoch_authenticator(group), &salt]) == tag {
            return;
        }
        let text = format!(
            "Members of {} are seeing different versions of its encrypted group. The first relay in its list orders group changes and may be tampering with them.",
            conv.name()
        );
        self.alarm(conv, text);
        outs.extend(self.pull_out(st, id));
    }

    /// Another member changed the relay list: say who, and from what to
    /// what. A member with that permission can move the whole community to
    /// relays they run, so it is never silent.
    pub(super) fn notice_relays_changed(&self, st: &St, id: &ConvId, before: Option<Vec<String>>, added: &[OpHash]) {
        let Some(conv) = st.convs.get(id) else { return };
        let Some(state) = conv.ledger.state() else { return };
        let Some(before) = before else { return };
        if before == state.relays {
            return;
        }
        let me = conv.my_id();
        let by = added
            .iter()
            .filter(|h| conv.ledger.rejection(h).is_none())
            .filter_map(|h| conv.ledger.get(h))
            .filter(|op| matches!(op.op.kind.action(), Some(Action::SetRelays { .. })))
            .max_by_key(|op| op.op.lamport)
            .map(|op| op.author_id());
        let Some(by) = by.filter(|b| *b != me) else { return };
        let who = state.members.get(&by).map(|m| m.shown_name().to_owned()).unwrap_or_else(|| "A former member".into());
        let list = |v: &[String]| if v.is_empty() { "none".to_owned() } else { v.join(", ") };
        self.emit(CoreEvent::Notice {
            level: "warn",
            text: format!("{}: {who} changed the community's relays from {} to {}.", state.name, list(&before), list(&state.relays)),
        });
    }

    /// This device was a member and no longer is, without anyone removing
    /// it: the op that let it in was undone when two histories merged.
    pub(super) fn notice_seat_unwound(&self, st: &St, id: &ConvId) {
        let Some(conv) = st.convs.get(id) else { return };
        let Some(state) = conv.ledger.state() else { return };
        let me = conv.my_id();
        if state.members.contains_key(&me) || state.banned.contains_key(&me) {
            return;
        }
        let unwound = conv.ledger.ops().any(|op| {
            let member = match &op.op.kind {
                OpKind::Join { member, .. } | OpKind::Admit { member, .. } => member.id(),
                _ => return false,
            };
            member == me && conv.ledger.rejection(&op.hash()).is_some()
        });
        if unwound {
            self.emit(CoreEvent::Notice {
                level: "warn",
                text: format!(
                    "{}: your place in the community was undone. The invite you joined with was cancelled while part of the                      community was cut off from the rest. Ask a moderator for a new invite.",
                    state.name
                ),
            });
        }
    }

    /// Show a warning, at most once an hour per community.
    pub(super) fn alarm(&self, conv: &mut Conv, text: String) {
        let now = now_ms();
        if now.saturating_sub(conv.last_alarm) > ALARM_GAP_MS {
            conv.last_alarm = now;
            self.emit(CoreEvent::Notice { level: "warn", text });
        }
    }

    /// Someone told the group where their ledger stands. If we have more,
    /// send what they lack; if they have more, ask.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_ledger_pull(
        &self,
        st: &mut St,
        id: &ConvId,
        sender: MemberId,
        msg: MessageId,
        heads: Vec<OpHash>,
        tip: Option<OpHash>,
        tip_lamport: u64,
        outs: &mut Vec<Out>,
    ) {
        let Some(conv) = st.convs.get_mut(id) else { return };
        let me = conv.my_id();
        let Some(state) = conv.ledger.state() else { return };
        if sender == me || !state.members.contains_key(&sender) || heads.len() > 64 {
            return;
        }
        let now = now_ms();
        // In a large community a few members answer, not all of them.
        let answerers = state.members.len().div_ceil(3).max(1);
        let chosen = (umbra_crypto::hash(&[&me, &msg])[0] as usize).is_multiple_of(answerers);
        let mine = conv.ledger.tip_key();
        let same_spine = match tip {
            Some(t) => conv.ledger.contains(&t),
            None => mine.is_none(),
        };
        let ahead = heads.iter().any(|h| !conv.ledger.contains(h));
        let (my_l, my_h) = mine.unwrap_or((0, [0xff; 32]));
        // Whose spine is further on, when they are not the same.
        let mut they_lead = !same_spine && (tip_lamport > my_l || (tip_lamport == my_l && tip.is_some_and(|t| t < my_h)));
        // A claim far beyond anything we hold, or one this member made
        // before and could not back with a ledger, is not worth a bundle.
        if they_lead
            && (tip_lamport > my_l.saturating_add(MAX_LEAD)
                || conv.ignore_claims.get(&sender).is_some_and(|&false_lead| tip_lamport >= false_lead))
        {
            they_lead = false;
        }
        if they_lead {
            conv.lead_claims.insert(sender, tip_lamport);
        }
        if (same_spine && ahead) || they_lead {
            if now.saturating_sub(conv.last_asked) > PULL_GAP_MS {
                conv.last_asked = now;
                outs.extend(self.pull_out(st, id));
            }
            return;
        }
        if !chosen {
            return;
        }
        if same_spine {
            let ops: Vec<SignedOp> = conv.ledger.missing_for(&heads).into_iter().cloned().collect();
            self.send_ops(st, id, ops, outs);
        } else if now.saturating_sub(conv.last_bundle) > BUNDLE_GAP_MS {
            conv.last_bundle = now;
            // Their spine ends before ours starts, or beside it: single ops
            // would not connect. Send the whole ledger from its snapshot.
            let ops: Vec<SignedOp> = conv.ledger.ops().cloned().collect();
            let Some(snapshot) = conv.ledger.snapshot() else {
                self.send_ops(st, id, ops, outs);
                return;
            };
            let relays = conv.relays();
            let bundle = postcard::to_stdvec(&JoinBundle { snapshot: Some(snapshot), ops, tree: Vec::new() }).expect("serializable");
            let key: [u8; 32] = umbra_crypto::random_bytes();
            let chunks = seal_chunks(&key, &bundle, SMALL_CHUNK);
            let body = AppBody::LedgerBundle { key, chunks: chunks.len() as u32, sha3: umbra_crypto::hash(&[&bundle]) };
            outs.extend(chunks.into_iter().map(|env| Out { relays: relays.clone(), env, gossip: false }));
            if let Ok(o) = self.send_app(st, id, body) {
                outs.push(o);
            }
        }
    }

    /// Send ops to the group, a few hundred KB at a time.
    pub(super) fn send_ops(&self, st: &mut St, id: &ConvId, ops: Vec<SignedOp>, outs: &mut Vec<Out>) {
        let mut chunk = Vec::new();
        let mut size = 0;
        let last = ops.len().saturating_sub(1);
        for (i, op) in ops.into_iter().enumerate() {
            size += op.encode().len();
            chunk.push(op);
            if chunk.len() >= 200 || size >= 512 * 1024 || i == last {
                if let Ok(o) = self.send_app(st, id, AppBody::Ledger(std::mem::take(&mut chunk))) {
                    outs.push(o);
                }
                size = 0;
            }
        }
    }

    /// A member points at a whole ledger in chunks: fetch it, and take it
    /// over if it is further on than ours.
    pub(super) fn on_ledger_bundle(&self, st: &mut St, id: &ConvId, sender: MemberId, key: [u8; 32], chunks: u32, sha3: [u8; 32]) {
        let Some(conv) = st.convs.get(id) else { return };
        if chunks > MAX_BUNDLE_CHUNKS || sender == conv.my_id() || !conv.ledger.state().is_some_and(|s| s.members.contains_key(&sender)) {
            return;
        }
        let (core, id, relays) = (self.clone(), *id, conv.relays());
        self.spawn_owned(async move {
            let bundle = match core.fetch_chunks(&key, chunks, &relays, &sha3).await {
                Ok(b) => b,
                Err(e) => {
                    tracing::debug!(error = %e, "ledger bundle");
                    return;
                }
            };
            let Ok(bundle) = postcard::from_bytes::<JoinBundle>(&bundle) else { return };
            let outs = {
                let mut st = core.inner.st.lock().await;
                core.adopt_bundle(&mut st, &id, sender, bundle)
            };
            core.flush(outs).await;
        });
    }

    fn adopt_bundle(&self, st: &mut St, id: &ConvId, sender: MemberId, bundle: JoinBundle) -> Vec<Out> {
        let mut outs = Vec::new();
        if !st.convs.contains_key(id) {
            return outs;
        }
        // Usually the ops alone connect.
        self.ingest_ops(st, id, bundle.ops.clone(), sender, &mut outs);
        let conv = st.convs.get_mut(id).expect("exists");
        let Some(snap) = bundle.snapshot else { return outs };
        if snap.spine.last().is_none_or(|base| conv.ledger.contains(&base.hash())) {
            return outs;
        }
        // They do not: our spine ends before theirs starts, or beside it.
        // Every op on theirs is signed by the owner of the time, so the one
        // that is further on is the community's.
        let Ok(mut theirs) = Ledger::from_snapshot(*id, conv.rec.genesis, snap, true) else { return outs };
        let now = now_ms();
        let mut ops = bundle.ops;
        ops.sort_by_key(|o| o.op.lamport);
        for op in ops.into_iter().filter(|o| o.op.ts <= now + MAX_OP_AHEAD_MS) {
            let _ = theirs.insert(op);
        }
        let further = match (theirs.tip_key(), conv.ledger.tip_key()) {
            (Some(t), Some(m)) => t.0 > m.0 || (t.0 == m.0 && t.1 < m.1),
            (Some(_), None) => true,
            _ => false,
        };
        if !further {
            // They said they were further on and the ledger they sent is
            // not: stop believing that claim of theirs.
            if let Some(claimed) = conv.lead_claims.remove(&sender) {
                conv.ignore_claims.insert(sender, claimed);
            }
            return outs;
        }
        conv.lead_claims.remove(&sender);
        conv.ignore_claims.remove(&sender);
        // Further on is not enough: it must be further along our own spine.
        // A former owner can sign a spine that skips their handover.
        if !extends(&conv.ledger, &theirs) {
            tracing::warn!(conv = %hx(&id[..4]), "ignored a ledger whose spine does not carry on from ours");
            return outs;
        }
        let me = conv.my_id();
        let old: Vec<SignedOp> = conv.ledger.ops().cloned().collect();
        let old_hashes: Vec<OpHash> = old.iter().map(|o| o.hash()).collect();
        let mut lost = Vec::new();
        for op in old {
            let (h, mine) = (op.hash(), op.author_id() == me && !op.op.kind.is_spine(true));
            let kind = op.op.kind.clone();
            let _ = theirs.insert(op);
            if mine && theirs.get(&h).is_none() {
                lost.push(kind);
            }
        }
        conv.ledger = theirs;
        let _ = self.inner.store.delete_ops(id, &old_hashes);
        if let Err(e) = self.save_ledger(id, &conv.ledger) {
            tracing::error!(error = %e, "could not store the adopted ledger");
        }
        tracing::info!(conv = %hx(&id[..4]), "took over a ledger that was further on");
        let name = conv.ledger.state().map(|s| s.name.clone()).unwrap_or_default();
        let n = lost.len();
        let failed = self.write_again(st, id, lost, &mut outs);
        self.emit(CoreEvent::Notice {
            level: "warn",
            text: if n == 0 {
                format!("{name}: took over the owner's history from another member. None of your changes were lost.")
            } else {
                voided_text(&name, false, n, failed)
            },
        });
        self.reconcile(st, id);
        outs.extend(self.drive(st, id));
        self.refresh_subscriptions(st);
        outs.extend(self.sync_chans(st, id));
        self.emit(CoreEvent::ConvUpdated { conv: hx(id) });
        self.retry_held(st, id, &mut outs);
        self.drain_retry(st, id, &mut outs);
        outs
    }

    /// A commit by someone else would remove the owner. Keep it unmerged:
    /// nobody but the owner takes the owner's devices out of the group.
    pub(super) fn hold_commit(&self, st: &mut St, id: &ConvId, held: HeldCommit, outs: &mut Vec<Out>) {
        let Some(conv) = st.convs.get_mut(id) else { return };
        let by = held.by;
        conv.held = Some(held);
        let who = conv.ledger.state().and_then(|s| s.members.get(&by)).map(|m| m.shown_name().to_owned()).unwrap_or_else(|| hx(&by[..4]));
        let text = format!("{who} tried to remove the owner of {} from its encrypted group. This device refused.", conv.name());
        self.alarm(conv, text);
        // Unless the ledger says ownership moved and we have not heard yet.
        if conv.ledger.state().is_some_and(|s| s.proto >= PROTO_V4) {
            outs.extend(self.pull_out(st, id));
        }
    }

    /// The ledger changed: a held commit may be acceptable now.
    pub(super) fn retry_held(&self, st: &mut St, id: &ConvId, outs: &mut Vec<Out>) {
        let St { mls, convs, .. } = &mut *st;
        let Some(conv) = convs.get_mut(id) else { return };
        let Some(held) = conv.held.take() else { return };
        let owner = conv.ledger.state().map(|s| s.owner);
        if owner.is_some_and(|o| held.by != o && held.removes.contains(&o)) {
            conv.held = Some(held);
            return;
        }
        let Some(group) = conv.group.as_mut() else { return };
        if let Ok(Incoming::Commit { added, removed, epoch, we_were_removed, own, by }) = mls.merge_held(group, held) {
            self.save_mls(st);
            self.on_commit(st, id, added, removed, epoch, we_were_removed, own, by, outs);
        }
    }

    /// Remember who removed whom, to check against the ledger a little later
    /// (the decision usually arrives just before the commit, sometimes after).
    pub(super) fn note_commit(&self, st: &mut St, id: &ConvId, removed: &[MemberId], by: MemberId, we_were_removed: bool) {
        let Some(conv) = st.convs.get_mut(id) else { return };
        conv.held = None;
        let now = now_ms();
        let me = conv.my_id();
        if !removed.is_empty() || we_were_removed {
            conv.last_remover = Some(by);
        }
        for m in removed.iter().filter(|m| **m != by) {
            conv.suspects.push((by, *m, now));
        }
        if we_were_removed && by != me {
            conv.suspects.push((by, me, now));
        }
        conv.suspects.truncate(256);
    }
}

/// How often an online owner checks in on protocol 5, with no ops to
/// checkpoint. Each check-in anchors the one before it, so grants count
/// from at most twice this long ago.
pub(super) const CHECK_IN_EVERY_MS: u64 = 12 * 3_600_000;

/// How far past our own ledger a member may claim theirs runs before the
/// claim is dropped as false. A real lead this large needs a bundle anyway,
/// and a claimant who has one sends it on the next pull.
pub(super) const MAX_LEAD: u64 = 1_000_000;

/// The notice for changes of ours that a rival history voided.
pub(super) fn voided_text(name: &str, spine: bool, lost: usize, failed: usize) -> String {
    let mut t = format!("{name}: ");
    if spine {
        t.push_str("another device holding the owner key signed a different history, and this device gave way to it. ");
    } else {
        t.push_str("another history of the community won over the one this device had. ");
    }
    if lost > 0 {
        t.push_str(&format!("{lost} of your changes were undone"));
        if failed == 0 {
            t.push_str(" and have been made again.");
        } else if failed == lost {
            t.push_str(" and could not be made again: you no longer have the permission.");
        } else {
            t.push_str(&format!("; {} could not be made again.", failed));
        }
    }
    t.trim_end().to_owned()
}
