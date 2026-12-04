//! A member coming back whom the community still counts in: their leave
//! never arrived (a lost device, a profile restored from its recovery
//! phrase, an older client). See "Returning members" in the threat model.
//!
//! 1. The joiner's request reaches a member who admits joiners. If the seat
//!    has been heard from within [`REJOIN_QUIET_MS`], the answer is
//!    [`Wire::StillActive`] and the joiner asks again later: whoever holds
//!    the identity cannot push out devices that are in use.
//! 2. Otherwise the answer is [`Wire::StillMember`]: where a leave op goes.
//!    The joiner signs its own leave and sends it ([`Wire::JoinLeave`]) with
//!    the request again; the member records it and admits the request.
//! 3. The pushed-out devices are told plainly, and every member sees on the
//!    member card that this person left and joined again.

use super::*;

/// How long a member's seat must have been silent before a device holding
/// the same identity may take it over.
pub(super) const REJOIN_QUIET_MS: u64 = 24 * 3_600_000;
/// A join this soon after the member's own leave reads as "rejoined".
const REJOIN_WINDOW_MS: u64 = 3_600_000;
/// Activity goes to disk at most this often per member.
const ACTIVE_WRITE_MS: u64 = 10 * 60_000;
/// However long a member says to wait, the joiner asks again by then.
const MAX_WAIT_MS: u64 = REJOIN_QUIET_MS + 3_600_000;

fn active_key(conv: &ConvId, m: &MemberId) -> String {
    format!("active/{}/{}", hx(conv), hx(m))
}

/// Whether the community's ledger counts `m` as a member.
pub(super) fn counts(st: &St, conv: &ConvId, m: &MemberId) -> bool {
    st.convs.get(conv).and_then(|c| c.ledger.state()).is_some_and(|s| s.members.contains_key(m))
}

/// The time of each member's latest own leave in the community's ledger.
pub(super) fn last_leaves(c: &Conv) -> HashMap<MemberId, u64> {
    let mut out: HashMap<MemberId, u64> = HashMap::new();
    for op in c.ledger.ops().filter(|o| matches!(o.op.kind, OpKind::Leave)) {
        let e = out.entry(op.op.author.id()).or_default();
        *e = (*e).max(op.op.ts);
    }
    out
}

/// Whether this device is out of the community because of a leave signed
/// with our own identity elsewhere (this device's own leave deletes the
/// community at once, so it never gets here).
pub(super) fn left_by_own_leave(c: &Conv) -> bool {
    let me = c.my_id();
    let Some(s) = c.ledger.state() else { return false };
    !s.members.contains_key(&me) && !s.banned.contains_key(&me) && s.departed.contains(&me) && last_leaves(c).contains_key(&me)
}

/// `joined` if it came right after a leave at `left`.
pub(super) fn rejoined(joined: u64, left: Option<u64>) -> Option<u64> {
    left.filter(|l| joined >= *l && joined - l <= REJOIN_WINDOW_MS).map(|_| joined)
}

/// When `m` rejoined the community, if their membership began right
/// after a leave of their own.
pub(super) fn rejoined_at(c: &Conv, m: &MemberId) -> Option<u64> {
    let joined = c.ledger.state()?.members.get(m)?.joined_ts;
    rejoined(joined, last_leaves(c).get(m).copied())
}

impl Core {
    /// `m` was heard from in `conv` at `ts`.
    pub(super) fn note_active(&self, conv: &ConvId, m: MemberId, ts: u64) {
        let key = active_key(conv, &m);
        let mut a = self.inner.active.lock();
        let e = a.entry((*conv, m)).or_insert_with(|| {
            let s = self.inner.store.get::<u64>(&key).ok().flatten().unwrap_or(0);
            (s, s)
        });
        e.0 = e.0.max(ts);
        if e.0 >= e.1 + ACTIVE_WRITE_MS {
            let _ = self.inner.store.put(&key, &e.0);
            e.1 = e.0;
        }
    }

    /// When `m` was last heard from in `conv` (0: never, as far as this
    /// device knows).
    pub(super) fn last_active(&self, conv: &ConvId, m: &MemberId) -> u64 {
        if let Some((t, _)) = self.inner.active.lock().get(&(*conv, *m)) {
            return *t;
        }
        self.inner.store.get::<u64>(&active_key(conv, m)).ok().flatten().unwrap_or(0)
    }

    /// Until when a returning `m` must wait, if their seat is in use.
    pub(super) fn rejoin_wait(&self, conv: &ConvId, m: &MemberId) -> Option<u64> {
        let until = self.last_active(conv, m).saturating_add(debug::rejoin_quiet());
        (until > now_ms()).then_some(until)
    }

    /// Our seat in the community we are joining is still in use: ask again
    /// at `until`, and say why the join waits.
    pub(super) fn wait_to_rejoin(&self, st: &mut St, mut pj: PendingJoin, until: u64) -> Result<()> {
        let now = now_ms();
        // A member cannot park the join for longer than the rule says.
        let until = until.min(now + MAX_WAIT_MS);
        if until <= now || until <= pj.wait_until {
            return Ok(());
        }
        let first = pj.wait_until == 0;
        pj.wait_until = until;
        self.inner.store.put(&format!("join/{}", hx(&pj.id)), &pj)?;
        let name = pj.invite.name_hint.clone();
        st.pending_joins.insert(pj.id, pj);
        if first {
            let hours = (until - now).div_ceil(3_600_000);
            self.emit(CoreEvent::Notice {
                level: "warn",
                text: format!(
                    "{name} still counts you in, and your seat there was in use lately, from another device or by someone else with your recovery phrase. To keep anyone from pushing out a device that is in use, you get back in once it has been quiet for a day: in about {hours} h. Keep Umbra running; the join is asked again then. You can cancel it from the server list."
                ),
            });
        }
        self.emit(CoreEvent::ConvListChanged);
        Ok(())
    }

    /// Joins told to wait whose time has come: ask again.
    pub(super) fn rejoin_tick(&self, st: &mut St, now: u64) -> Vec<Out> {
        let due: Vec<PendingJoin> = st.pending_joins.values().filter(|p| p.wait_until != 0 && p.wait_until <= now).cloned().collect();
        let mut outs = Vec::new();
        for mut pj in due {
            pj.wait_until = 0;
            pj.left_stale = false;
            let persona = self.inner.root.community_persona(&pj.invite.community, pj.linked);
            let mid = MlsIdentity::for_device(&persona, self.inner.device.leaf());
            let Ok(kp) = st.mls.key_package(&mid) else { continue };
            self.save_mls(st);
            let req = JoinRequest { key_package: kp, display_name: pj.display_name.clone(), invite_id: pj.invite.invite_id, reply_secret: pj.reply_secret };
            let _ = self.inner.store.put(&format!("join/{}", hx(&pj.id)), &pj);
            outs.push(Out { relays: pj.invite.relays.clone(), env: pj.invite.routing().seal(period_of(now), &Wire::JoinRequest(req)), gossip: false });
            st.pending_joins.insert(pj.id, pj);
        }
        outs
    }

    /// Our own leave from this community arrived, signed elsewhere.
    pub(super) fn warn_left_elsewhere(&self, st: &St, id: &ConvId) {
        let name = st.convs.get(id).map(|c| c.name()).unwrap_or_default();
        self.emit(CoreEvent::Notice {
            level: "error",
            text: format!(
                "Your account left {name} from another device: one restored from your recovery phrase, or one of your linked devices. This device is no longer in it. If that was not you, someone has your recovery phrase and can act as you."
            ),
        });
    }

    /// Someone the ledger still counts in asked to join: they left (or
    /// lost the device) and their leave never reached us. Hold the request
    /// and tell them where a leave op goes now; only the person who asked
    /// listens on the reply mailbox, so a request replayed by a relay gets
    /// no answer. Their signed leave comes back as [`Wire::JoinLeave`].
    pub(super) fn ask_for_leave(&self, st: &mut St, conv_id: &ConvId, mid: MemberId, req: JoinRequest) -> Vec<Out> {
        let Some(c) = st.convs.get(conv_id) else { return vec![] };
        let relays = self.reach_relays(st, &c.relays());
        // In use lately: maybe by its owner, and the one asking holds a
        // stolen recovery phrase. Not now.
        if let Some(until) = self.rejoin_wait(conv_id, &mid) {
            let env = reply_routing(&req.reply_secret).seal(period_of(now_ms()), &Wire::StillActive { until });
            return vec![Out { relays, env, gossip: false }];
        }
        let (parents, lamport, ts) = c.ledger.clock(now_ms());
        let env = reply_routing(&req.reply_secret).seal(period_of(now_ms()), &Wire::StillMember { parents, lamport, ts });
        if st.stale_joins.len() >= 64 {
            st.stale_joins.clear();
        }
        st.stale_joins.insert((*conv_id, mid), req);
        vec![Out { relays, env, gossip: false }]
    }

    /// A returning member's own leave: record it, pass it on to the
    /// others, then admit the join request held for it.
    pub(super) fn on_join_leave(&self, st: &mut St, conv_id: &ConvId, op: SignedOp, outs: &mut Vec<Out>) {
        let Some(c) = st.convs.get(conv_id) else { return };
        let mid = op.op.author.id();
        let counted = c.ledger.state().is_some_and(|s| s.members.contains_key(&mid));
        if op.op.community != *conv_id || !matches!(op.op.kind, OpKind::Leave) || !counted {
            return;
        }
        // Signed without asking, or the seat came back to life since.
        if self.rejoin_wait(conv_id, &mid).is_some() {
            tracing::debug!(conv = %hx(conv_id), "a returning member's leave refused: their seat is in use");
            return;
        }
        // The op goes to the group ahead of the commit that takes the old
        // devices out, so they learn why before they are gone.
        let mut after = Vec::new();
        self.ingest_ops(st, conv_id, vec![op.clone()], mid, &mut after);
        if st.convs[conv_id].ledger.state().is_some_and(|s| s.members.contains_key(&mid)) {
            tracing::debug!(conv = %hx(conv_id), "a returning member's leave was not accepted");
            outs.extend(after);
            return;
        }
        if let Ok(o) = self.send_app(st, conv_id, AppBody::Ledger(vec![op])) {
            outs.push(o);
        }
        outs.extend(after);
        if let Some(req) = st.stale_joins.remove(&(*conv_id, mid)) {
            if let Err(e) = self.on_join_request(st, conv_id, req) {
                tracing::debug!(error = %e, "held join request refused");
            }
        }
        outs.extend(self.drive(st, conv_id));
    }

    /// The community still counts us in from before (our leave never got
    /// there). Sign that leave now, where the admitting member says it
    /// goes, and send it with the join request again.
    pub(super) fn leave_stale(&self, st: &mut St, mut pj: PendingJoin, parents: Vec<OpHash>, lamport: u64, ts: u64) -> Result<Vec<Out>> {
        if pj.left_stale {
            return Ok(vec![]);
        }
        let community = pj.invite.community;
        let persona = self.inner.root.community_persona(&community, pj.linked);
        let op = umbra_ledger::Op {
            community,
            parents,
            lamport,
            ts: ts.max(now_ms()),
            author: persona.sig.verifying_key().clone(),
            kind: OpKind::Leave,
        }
        .sign(&persona.sig);
        let mid = MlsIdentity::for_device(&persona, self.inner.device.leaf());
        let kp = st.mls.key_package(&mid)?;
        self.save_mls(st);
        let req = JoinRequest {
            key_package: kp,
            display_name: pj.display_name.clone(),
            invite_id: pj.invite.invite_id,
            reply_secret: pj.reply_secret,
        };
        pj.left_stale = true;
        self.inner.store.put(&format!("join/{}", hx(&pj.id)), &pj)?;
        let routing = pj.invite.routing();
        let period = period_of(now_ms());
        let relays = pj.invite.relays.clone();
        st.pending_joins.insert(pj.id, pj);
        tracing::info!(conv = %hx(&community), "this community still counted us in; sending our leave before joining again");
        Ok(vec![
            Out { relays: relays.clone(), env: routing.seal(period, &Wire::JoinLeave(Box::new(op))), gossip: false },
            Out { relays, env: routing.seal(period, &Wire::JoinRequest(req)), gossip: false },
        ])
    }
}
