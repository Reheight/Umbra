//! Private channels.
//!
//! A channel that `@everyone` cannot view (directly or through its category)
//! gets its own MLS group, separate from the community's. Everything posted
//! in it (messages, edits, reactions, typing, call signals) is encrypted to
//! that group, so community members who may not view it cannot read it, even
//! with a modified client.
//!
//! **Membership follows the ledger.** Every device that may view the channel
//! and is not in its group publishes a fresh KeyPackage to the community
//! (`AppBody::ChannelKeyPackage`). Any device already in the group checks the
//! ledger and adds it. Devices of members who lose access (a role change, an
//! overwrite, a kick) are removed by whoever notices first. Commits go through
//! the community's sequencer relay like the community's own, so every member
//! applies them in the same order; the Welcome for added devices travels in
//! the same sequenced message.
//!
//! **Founding.** The owner founds a missing group at once; any other viewer
//! does so after waiting [`CREATE_AFTER_MS`] without being let in. If two
//! founders race, the sequencer decides: whoever sees another commit for the
//! channel before their own founding commit drops theirs and asks to be added.
//! Members rotate their keys weekly, which also keeps evidence that the group
//! exists inside the relays' retention window.
//!
//! **Limits.** A device added later cannot read what was posted before it
//! joined (MLS forward secrecy). Channel names, topics and permissions live in
//! the community ledger, which every member holds.

use super::*;
use crate::conv::{Chan, ChanIntent, ChanPending, ChanRecord};

/// How often a device that wants in publishes a new KeyPackage.
const KP_RETRY_MS: u64 = 60_000;
/// How long a viewer other than the owner waits before founding the group.
const CREATE_AFTER_MS: u64 = 90_000;
/// Deferred channel messages kept per channel.
const MAX_CHAN_RETRY: usize = 500;

pub(super) fn chan_group_id(conv: &ConvId, channel: &ChannelId) -> Vec<u8> {
    umbra_crypto::hash(&[b"umbra-channel-group", conv, channel]).to_vec()
}

fn chan_key(conv: &ConvId, channel: &ChannelId) -> String {
    format!("chan/{}/{}", hx(conv), hx(channel))
}

impl Core {
    /// Load the private-channel groups of a conversation at unlock.
    pub(super) fn load_chans(store: &Store, mls: &Mls, conv: &mut Conv) -> Result<()> {
        let prefix = format!("chan/{}/", hx(&conv.rec.id));
        for key in store.keys_with_prefix(&prefix)? {
            let Ok(channel) = unhex::<16>(&key[prefix.len()..]) else { continue };
            let Some(mut rec) = store.get::<ChanRecord>(&key)? else { continue };
            let gid = chan_group_id(&conv.rec.id, &channel);
            let mut group = mls.load_group(&gid)?;
            if !rec.established {
                // A founding commit that never came back: start over.
                mls.delete_group(&gid)?;
                group = None;
            } else if let Some(g) = group.as_mut()
                && mls.has_pending_commit(g)
            {
                let _ = mls.clear_pending(g);
            }
            if group.is_none() {
                rec.established = false;
            }
            conv.chans.insert(channel, Chan { rec, group, ..Default::default() });
        }
        Ok(())
    }

    fn save_chan(&self, conv: &ConvId, channel: &ChannelId, c: &Chan) {
        if let Err(e) = self.inner.store.put(&chan_key(conv, channel), &c.rec) {
            tracing::error!(error = %e, "failed to persist channel group");
        }
    }

    /// Forget our copy of a channel's group (we lost access, or our founding
    /// commit lost the race).
    fn drop_chan_group(&self, st: &mut St, id: &ConvId, channel: &ChannelId) {
        let St { mls, convs, .. } = st;
        let Some(conv) = convs.get_mut(id) else { return };
        let Some(c) = conv.chans.get_mut(channel) else { return };
        let _ = mls.delete_group(&chan_group_id(id, channel));
        c.group = None;
        c.pending = None;
        c.rec.established = false;
        c.rec.intents.clear();
        c.rec.asked = 0;
        c.rec.first_asked = 0;
        let rec = c.rec.clone();
        self.save_mls(st);
        let _ = self.inner.store.put(&chan_key(id, channel), &rec);
    }

    /// Bring every private channel's group in line with the ledger: ask to be
    /// let in, found missing groups, queue adds and removals, and start the
    /// next commit.
    pub(super) fn sync_chans(&self, st: &mut St, id: &ConvId) -> Vec<Out> {
        let mut outs = Vec::new();
        let now = now_ms();
        let Some(conv) = st.convs.get(id) else { return outs };
        if conv.rec.status != ConvStatus::Active || conv.group.is_none() {
            return outs;
        }
        let Some(state) = conv.ledger.state() else { return outs };
        let me = conv.my_id();
        let mut private: Vec<ChannelId> = state.channels.keys().filter(|c| state.is_private(c)).copied().collect();
        // Groups we hold for channels that are no longer private still need
        // removals kept up to date, in case they become private again.
        let held: Vec<ChannelId> =
            conv.chans.iter().filter(|(c, ch)| ch.group.is_some() && !private.contains(c)).map(|(c, _)| *c).collect();
        private.extend(held);
        let owner = state.is_owner(&me);

        for channel in private {
            let conv = st.convs.get_mut(id).expect("exists");
            let state = conv.ledger.state().expect("checked");
            let may_view = state.channels.contains_key(&channel) && state.can_view(&me, &channel);
            let chan = conv.chans.entry(channel).or_default();

            if !may_view {
                if chan.group.is_some() {
                    tracing::debug!(channel = %hx(&channel[..4]), "lost access to private channel; dropping its keys");
                    self.drop_chan_group(st, id, &channel);
                }
                continue;
            }

            if !chan.rec.established {
                if chan.pending.is_some() || chan.rec.intents.contains(&ChanIntent::Create) {
                    outs.extend(self.drive_chan(st, id, &channel));
                    continue;
                }
                // Ask to be let in.
                if now.saturating_sub(chan.rec.asked) > KP_RETRY_MS {
                    let purpose = format!("chan/{}/{}", hx(id), hx(&channel));
                    match renew_key_package(&st.mls, &self.inner.store, &conv.mid, &purpose) {
                        Ok(kp) => {
                            chan.rec.asked = now;
                            if chan.rec.first_asked == 0 {
                                chan.rec.first_asked = now;
                            }
                            let rec_snapshot = chan.rec.clone();
                            self.save_mls(st);
                            let _ = self.inner.store.put(&chan_key(id, &channel), &rec_snapshot);
                            match self.send_app(st, id, AppBody::ChannelKeyPackage { channel, key_package: kp }) {
                                Ok(o) => outs.push(o),
                                Err(e) => tracing::debug!(error = %e, "could not ask into private channel"),
                            }
                        }
                        Err(e) => tracing::warn!(error = %e, "could not make a key package"),
                    }
                }
                let conv = st.convs.get_mut(id).expect("exists");
                let chan = conv.chans.get_mut(&channel).expect("exists");
                let waited = chan.rec.first_asked != 0 && now.saturating_sub(chan.rec.first_asked) > CREATE_AFTER_MS;
                if !chan.rec.exists && (owner || waited) {
                    chan.rec.intents.push(ChanIntent::Create);
                    self.save_chan(id, &channel, chan);
                    outs.extend(self.drive_chan(st, id, &channel));
                }
                continue;
            }

            // We are in the group: keep its membership in line with the ledger.
            let Some(group) = chan.group.as_ref() else { continue };
            let in_group = st.mls.member_bindings(group);
            let community_leaves: HashSet<Vec<u8>> =
                conv.group.as_ref().map(|g| st.mls.leaf_keys(g).into_iter().collect()).unwrap_or_default();
            let mine = conv.mid.leaf_key().to_vec();
            let queued_rm: HashSet<Vec<u8>> = chan
                .rec
                .intents
                .iter()
                .chain(chan.pending.iter().map(|p| &p.intent))
                .filter_map(|i| if let ChanIntent::Remove { leaves } = i { Some(leaves.clone()) } else { None })
                .flatten()
                .collect();
            let gone: Vec<Vec<u8>> = in_group
                .iter()
                .filter(|b| b.mls_sig_pk != mine)
                .filter(|b| !state.can_view(&b.member_id(), &channel) || !community_leaves.contains(&b.mls_sig_pk))
                .map(|b| b.mls_sig_pk.clone())
                .filter(|l| !queued_rm.contains(l))
                .collect();
            if !gone.is_empty() {
                chan.rec.intents.push(ChanIntent::Remove { leaves: gone });
            }
            // Devices that asked in and may view.
            let leaves: HashSet<&Vec<u8>> = in_group.iter().map(|b| &b.mls_sig_pk).collect();
            chan.kps.retain(|leaf, _| !leaves.contains(leaf));
            let queued_add: HashSet<Vec<u8>> = chan
                .rec
                .intents
                .iter()
                .chain(chan.pending.iter().map(|p| &p.intent))
                .filter_map(|i| if let ChanIntent::Add { key_package } = i { Some(key_package.clone()) } else { None })
                .collect();
            for (leaf, kp) in &chan.kps {
                let Ok((_, b)) = st.mls.parse_key_package(kp) else { continue };
                if b.mls_sig_pk == *leaf
                    && community_leaves.contains(leaf)
                    && state.can_view(&b.member_id(), &channel)
                    && !queued_add.contains(kp)
                {
                    chan.rec.intents.push(ChanIntent::Add { key_package: kp.clone() });
                }
            }
            if now.saturating_sub(chan.rec.last_update) > SELF_UPDATE_EVERY_MS
                && !chan.rec.intents.contains(&ChanIntent::SelfUpdate)
            {
                chan.rec.intents.push(ChanIntent::SelfUpdate);
                chan.rec.last_update = now;
            }
            self.save_chan(id, &channel, chan);
            outs.extend(self.drive_chan(st, id, &channel));
        }
        outs
    }

    /// Start the next queued change to a channel's group, if none is in flight.
    fn drive_chan(&self, st: &mut St, id: &ConvId, channel: &ChannelId) -> Vec<Out> {
        let mut outs = Vec::new();
        let gid = chan_group_id(id, channel);
        loop {
            let St { mls, convs, .. } = &mut *st;
            let conv = convs.get_mut(id).expect("exists");
            let Some(seqr) = conv.sequencer() else { break };
            let routing = conv.rec.current_routing();
            let mid = &conv.mid;
            let community_leaves: HashSet<Vec<u8>> =
                conv.group.as_ref().map(|g| mls.leaf_keys(g).into_iter().collect()).unwrap_or_default();
            let Some(chan) = conv.chans.get_mut(channel) else { break };
            if chan.pending.is_some() || chan.rec.intents.is_empty() {
                break;
            }
            let intent = chan.rec.intents.remove(0);
            let result = match &intent {
                ChanIntent::Create => {
                    if chan.rec.established || chan.rec.exists {
                        continue;
                    }
                    let _ = mls.delete_group(&gid);
                    match mls.create_group(mid, &gid) {
                        Ok(mut g) => {
                            // Add every device that has asked in so far.
                            let kps: Vec<_> = chan
                                .kps
                                .values()
                                .filter_map(|kp| mls.parse_key_package(kp).ok())
                                .filter(|(_, b)| community_leaves.contains(&b.mls_sig_pk) && b.mls_sig_pk != mid.leaf_key())
                                .map(|(kp, _)| kp)
                                .collect();
                            let r = if kps.is_empty() { mls.self_update(&mut g, mid) } else { mls.add_members(&mut g, mid, &kps) };
                            chan.group = Some(g);
                            r
                        }
                        Err(e) => Err(e),
                    }
                }
                ChanIntent::Add { key_package } => {
                    let Some(group) = chan.group.as_mut() else { continue };
                    match mls.parse_key_package(key_package) {
                        Ok((kp, b)) if !mls.leaf_keys(group).contains(&b.mls_sig_pk) => mls.add_members(group, mid, &[kp]),
                        _ => continue,
                    }
                }
                ChanIntent::Remove { leaves } => {
                    let Some(group) = chan.group.as_mut() else { continue };
                    let present: Vec<Vec<u8>> =
                        mls.leaf_keys(group).into_iter().filter(|l| leaves.contains(l) && l.as_slice() != mid.leaf_key()).collect();
                    if present.is_empty() {
                        continue;
                    }
                    mls.remove_leaves(group, mid, &present)
                }
                ChanIntent::SelfUpdate => {
                    let Some(group) = chan.group.as_mut() else { continue };
                    mls.self_update(group, mid)
                }
            };
            match result {
                Ok(c) => {
                    let commit_hash = umbra_crypto::hash(&[&c.commit]);
                    let wire = Wire::ChanCommit {
                        channel: *channel,
                        commit: c.commit,
                        welcome: c.welcome.unwrap_or_default(),
                        create: intent == ChanIntent::Create,
                    };
                    let env = routing.seal(period_of(now_ms()), &wire);
                    chan.pending = Some(ChanPending { intent: intent.clone(), commit_hash, created: now_ms() });
                    chan.rec.intents.insert(0, intent);
                    let rec = chan.rec.clone();
                    chan.rec.intents.remove(0);
                    let _ = self.inner.store.put(&chan_key(id, channel), &rec);
                    self.save_mls(st);
                    outs.push(Out { relays: vec![seqr], env, gossip: false });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to create channel commit; dropping intent");
                    let rec = chan.rec.clone();
                    let _ = self.inner.store.put(&chan_key(id, channel), &rec);
                }
            }
            break;
        }
        outs
    }

    /// Commits to a channel group that were never confirmed are retried.
    pub(super) fn chan_tick(&self, st: &mut St, id: &ConvId, now: u64) -> Vec<Out> {
        let St { mls, convs, .. } = &mut *st;
        let Some(conv) = convs.get_mut(id) else { return vec![] };
        let mut stale = Vec::new();
        for (ch, c) in conv.chans.iter_mut() {
            if c.pending.as_ref().is_some_and(|p| now.saturating_sub(p.created) > COMMIT_TIMEOUT_MS) {
                let p = c.pending.take().expect("some");
                if p.intent == ChanIntent::Create {
                    // Start the founding over from a clean slate.
                    c.group = None;
                    let _ = mls.delete_group(&chan_group_id(id, ch));
                } else if let Some(g) = c.group.as_mut() {
                    let _ = mls.clear_pending(g);
                }
                c.rec.intents.insert(0, p.intent);
                stale.push(*ch);
            }
        }
        for ch in stale {
            if let Some(c) = st.convs.get(id).and_then(|c| c.chans.get(&ch)) {
                self.save_chan(id, &ch, c);
            }
        }
        self.sync_chans(st, id)
    }

    /// A sequenced commit to a channel group.
    pub(super) fn on_chan_commit(
        &self,
        st: &mut St,
        id: &ConvId,
        channel: ChannelId,
        commit: Vec<u8>,
        welcome: Vec<u8>,
        outs: &mut Vec<Out>,
    ) {
        let gid = chan_group_id(id, &channel);
        let hash = umbra_crypto::hash(&[&commit]);
        {
            let St { mls, convs, .. } = &mut *st;
            let Some(conv) = convs.get_mut(id) else { return };
            let chan = conv.chans.entry(channel).or_default();
            let first_seen = !chan.rec.exists;
            chan.rec.exists = true;
            let own = chan.pending.as_ref().is_some_and(|p| p.commit_hash == hash);

            if own {
                let p = chan.pending.take().expect("some");
                if let Some(g) = chan.group.as_mut() {
                    if let Err(e) = mls.merge_pending(g) {
                        tracing::warn!(error = %e, "could not merge our channel commit");
                    } else if p.intent == ChanIntent::Create {
                        chan.rec.established = true;
                        chan.rec.last_update = now_ms();
                        tracing::debug!(channel = %hx(&channel[..4]), "founded private channel group");
                    }
                }
            } else if !chan.rec.established {
                if chan.group.is_some() {
                    // Someone else's group came first: ours loses.
                    tracing::debug!(channel = %hx(&channel[..4]), "another founding won; dropping ours");
                    chan.group = None;
                    chan.pending = None;
                    chan.rec.intents.retain(|i| *i != ChanIntent::Create);
                    let _ = mls.delete_group(&gid);
                }
                if !welcome.is_empty() {
                    let community_leaves: HashSet<Vec<u8>> =
                        conv.group.as_ref().map(|g| mls.leaf_keys(g).into_iter().collect()).unwrap_or_default();
                    match mls.join_expecting(&welcome, &gid) {
                        // Everyone in it, the device that let us in among
                        // them, must be a device of the community that may
                        // view the channel. A group founded by anyone else
                        // would show them what is posted in it.
                        Ok(g)
                            if !mls.member_bindings(&g).iter().all(|b| {
                                community_leaves.contains(&b.mls_sig_pk)
                                    && conv.ledger.state().is_some_and(|s| s.can_view(&b.member_id(), &channel))
                            }) =>
                        {
                            tracing::warn!(channel = %hx(&channel[..4]), "refused a private channel group with someone in it who may not view the channel");
                            let _ = mls.delete_group(&gid);
                            // Not a group that counts: whoever may found one still does.
                            chan.rec.exists = false;
                        }
                        Ok(g) => {
                            tracing::debug!(channel = %hx(&channel[..4]), "joined private channel group");
                            chan.group = Some(g);
                            chan.rec.established = true;
                            chan.rec.intents.clear();
                            chan.rec.last_update = now_ms();
                            chan.kps.clear();
                        }
                        Err(e) => tracing::trace!(error = %e, "welcome not for us"),
                    }
                }
                if first_seen && !chan.rec.established {
                    // Ask again soon, now that a group exists.
                    chan.rec.asked = 0;
                }
            } else if let Some(g) = chan.group.as_mut() {
                match mls.process(g, &commit) {
                    Ok(Incoming::Commit { we_were_removed, epoch, .. }) => {
                        tracing::debug!(channel = %hx(&channel[..4]), epoch, "channel commit merged");
                        if let Some(p) = chan.pending.take() {
                            // Someone else's commit won this epoch; retry ours.
                            let _ = mls.clear_pending(g);
                            chan.rec.intents.insert(0, p.intent);
                        }
                        if we_were_removed {
                            chan.group = None;
                            chan.rec.established = false;
                            chan.rec.intents.clear();
                            chan.rec.asked = 0;
                            chan.rec.first_asked = 0;
                            let _ = mls.delete_group(&gid);
                        }
                    }
                    Ok(_) => {}
                    // A losing founding commit, or one from an older epoch.
                    Err(e) => tracing::trace!(error = %e, "ignoring channel commit"),
                }
            }
        }
        self.save_mls(st);
        if let Some(c) = st.convs.get(id).and_then(|c| c.chans.get(&channel)) {
            self.save_chan(id, &channel, c);
        }
        self.drain_chan_retry(st, id, &channel, outs);
        outs.extend(self.sync_chans(st, id));
    }

    /// An application message in a channel group.
    pub(super) fn on_chan_app(&self, st: &mut St, id: &ConvId, channel: ChannelId, data: Vec<u8>, env_id: [u8; 32], outs: &mut Vec<Out>) {
        match self.try_chan(st, id, &channel, &data, outs) {
            Handled::Done => {
                let _ = self.inner.store.mark_seen(&env_id, now_ms());
                self.drain_chan_retry(st, id, &channel, outs);
            }
            Handled::Defer => {
                let Some(c) = st.convs.get_mut(id).and_then(|c| c.chans.get_mut(&channel)) else { return };
                if c.retry.len() < MAX_CHAN_RETRY && !c.retry.iter().any(|r| r.env_id == env_id) {
                    c.retry.push(RetryItem { mls: data, env_id, first_seen: now_ms(), attempts: 0 });
                }
            }
        }
    }

    fn try_chan(&self, st: &mut St, id: &ConvId, channel: &ChannelId, data: &[u8], outs: &mut Vec<Out>) -> Handled {
        let St { mls, convs, .. } = &mut *st;
        let Some(conv) = convs.get_mut(id) else { return Handled::Done };
        if conv.rec.status != ConvStatus::Active {
            return Handled::Done;
        }
        let me = conv.my_id();
        let may_view = conv.ledger.state().is_some_and(|s| s.can_view(&me, channel));
        let chan = conv.chans.entry(*channel).or_default();
        let Some(group) = chan.group.as_mut().filter(|_| chan.rec.established) else {
            // Not ours to read, or our Welcome has not arrived yet.
            return if may_view { Handled::Defer } else { Handled::Done };
        };
        let res = mls.process(group, data);
        if !matches!(res, Err(_) | Ok(Incoming::Own)) {
            self.save_mls(st);
        }
        match res {
            Ok(Incoming::Application { sender, data }) => match AppMessage::decode(&data) {
                Ok(msg) => self.on_app(st, id, sender, msg, Some(*channel), outs),
                Err(_) => Handled::Done,
            },
            Ok(_) => Handled::Done,
            Err(e) => {
                tracing::trace!(error = %e, "channel message deferred");
                Handled::Defer
            }
        }
    }

    fn drain_chan_retry(&self, st: &mut St, id: &ConvId, channel: &ChannelId, outs: &mut Vec<Out>) {
        loop {
            let Some(c) = st.convs.get_mut(id).and_then(|c| c.chans.get_mut(channel)) else { return };
            let items = std::mem::take(&mut c.retry);
            if items.is_empty() {
                return;
            }
            let mut progressed = false;
            let mut keep = Vec::new();
            for mut it in items {
                match self.try_chan(st, id, channel, &it.mls, outs) {
                    Handled::Done => {
                        progressed = true;
                        let _ = self.inner.store.mark_seen(&it.env_id, now_ms());
                    }
                    Handled::Defer => {
                        it.attempts += 1;
                        if it.attempts < 50 && now_ms().saturating_sub(it.first_seen) < 3_600_000 {
                            keep.push(it);
                        }
                    }
                }
            }
            if let Some(c) = st.convs.get_mut(id).and_then(|c| c.chans.get_mut(channel)) {
                c.retry.extend(keep);
            }
            if !progressed {
                return;
            }
        }
    }

    /// A viewer's device asks to be added to a channel group.
    pub(super) fn on_chan_key_package(&self, st: &mut St, id: &ConvId, sender: MemberId, channel: ChannelId, kp: Vec<u8>) {
        let St { mls, convs, .. } = &mut *st;
        let Some(conv) = convs.get_mut(id) else { return };
        let Some(state) = conv.ledger.state() else { return };
        let Ok((_, b)) = mls.parse_key_package(&kp) else { return };
        if b.member_id() != sender || !state.can_view(&sender, &channel) || b.mls_sig_pk == conv.mid.leaf_key() {
            return;
        }
        // Only devices that are really in the community.
        if !conv.group.as_ref().is_some_and(|g| mls.leaf_keys(g).contains(&b.mls_sig_pk)) {
            return;
        }
        let chan = conv.chans.entry(channel).or_default();
        if chan.kps.len() < 1000 {
            chan.kps.insert(b.mls_sig_pk, kp);
        }
    }

    /// Encrypt for a private channel's group instead of the community's.
    pub(super) fn send_chan_app(&self, st: &mut St, id: &ConvId, channel: ChannelId, msg: &AppMessage) -> Result<Out> {
        let St { mls, convs, .. } = &mut *st;
        let conv = convs.get_mut(id).ok_or(CoreError::NotFound("conversation"))?;
        let chan = conv.chans.get_mut(&channel).filter(|c| c.rec.established);
        let group = chan.and_then(|c| c.group.as_mut()).ok_or_else(|| {
            CoreError::Denied("The keys for this private channel have not arrived yet. Try again in a moment.".into())
        })?;
        let ct = mls.encrypt(group, &conv.mid, &msg.encode())?;
        let env = conv.rec.current_routing().seal(period_of(now_ms()), &Wire::ChanApp { channel, data: ct });
        let relays = conv.relays();
        self.save_mls(st);
        Ok(Out { relays, env, gossip: false })
    }

    /// Flag private channels whose keys this device does not hold yet.
    pub(super) fn mark_keys(conv: &Conv, channels: &mut [ChannelDto]) {
        for ch in channels.iter_mut().filter(|c| c.private) {
            let id = unhex::<16>(&ch.id).unwrap_or_default();
            ch.keys = conv.chans.get(&id).is_some_and(|c| c.rec.established && c.group.is_some());
        }
    }

    /// The SFrame key for a call: from the channel's own group if private.
    pub(super) fn call_group<'a>(&self, st: &'a St, id: &ConvId, channel: &ChannelId) -> Result<&'a umbra_crypto::mls::MlsGroup> {
        let c = st.convs.get(id).ok_or(CoreError::NotFound("conversation"))?;
        let private = c.ledger.state().is_some_and(|s| s.is_private(channel));
        if private {
            return c
                .chans
                .get(channel)
                .filter(|ch| ch.rec.established)
                .and_then(|ch| ch.group.as_ref())
                .ok_or(CoreError::Denied("The keys for this private channel have not arrived yet.".into()));
        }
        c.group.as_ref().ok_or(CoreError::NotFound("group"))
    }
}
