//! Several devices for one identity.
//!
//! Every device holds the same root secret, so every device can derive the
//! same personas. What differs per device is its **MLS leaf**: each device has
//! its own leaf key (derived from the persona and a random device ID) and its
//! own MLS secrets, and every leaf carries the persona's hybrid signature over
//! its key. A member of a community can therefore have several leaves; the
//! ledger still knows one member.
//!
//! Devices talk to each other on a **self mailbox** derived from the root
//! secret: who the devices are, which conversations exist, read state. A
//! device that learns of a conversation it is not in sends a key package
//! there, and any sibling already in the group adds it.
//!
//! A new device gets the root secret through **linking**: the existing device
//! shows a one-time code; the new device posts an ephemeral X-Wing key to a
//! mailbox derived from the code; both show six check digits; after the user
//! confirms, the existing device seals the root secret to that key.
//!
//! Limits worth knowing (also in docs/THREAT_MODEL.md): revoking a device
//! removes it from every group, so it reads nothing new, but it cannot make
//! the device forget the root secret it already held.

use umbra_crypto::kem::{SealedBox, XWingKeypair, XWingPublicKey};
use umbra_net::relay::{RelayClient, http_client};

use super::*;

const SELF_ANNOUNCE_EVERY_MS: u64 = 6 * 3_600_000;
const DEVICE_JOIN_RETRY_MS: u64 = 90_000;
const LINK_TTL_MS: u64 = 10 * 60_000;
const HISTORY_MAX_MESSAGES: usize = 5000;
const HISTORY_MAX_BYTES: usize = 8 * 1024 * 1024;
const LINK_PREFIX: &str = "umbra-link:";
const LINK_AAD: &[u8] = b"umbra-link";

pub(super) type DeviceId = [u8; 16];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct DeviceEntry {
    pub id: DeviceId,
    pub name: String,
    pub created: u64,
    /// The profile's original device keeps the leaf key it always had, derived
    /// from the persona alone.
    pub legacy_leaf: bool,
    pub revoked: bool,
    pub updated: u64,
}

impl DeviceEntry {
    pub fn leaf(&self) -> Option<&DeviceId> {
        if self.legacy_leaf { None } else { Some(&self.id) }
    }
}

/// Enough for another of our devices to ask to be added to a conversation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct ConvSeed {
    pub id: ConvId,
    pub genesis: [u8; 32],
    pub linked: bool,
    pub is_dm: bool,
    pub relays: Vec<String>,
    pub name: String,
}

/// A conversation this device knows about but is not in yet.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct PendingDevice {
    pub seed: ConvSeed,
    pub reply_secret: [u8; 32],
    pub created: u64,
    pub last_sent: u64,
    pub history: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum SelfMsg {
    Device(DeviceEntry),
    Conv(ConvSeed),
    JoinDevice {
        conv: ConvId,
        key_package: Vec<u8>,
        reply_secret: [u8; 32],
        history: bool,
    },
    Read { conv: ConvId, channel: ChannelId },
    Profile { display_name: String, relays: Vec<String>, linked_personas: bool },
    Mute { conv: ConvId, muted: bool },
    /// Message history for a conversation, uploaded like an attachment.
    History { conv: ConvId, key: [u8; 32], chunks: u32, sha3: [u8; 32], relays: Vec<String> },
    /// A DM closed at `at`, or opened again with `None`.
    Closed { conv: ConvId, at: Option<u64> },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SelfEnvelope {
    from: DeviceId,
    /// Also makes otherwise identical messages distinct for de-duplication.
    ts: u64,
    msg: SelfMsg,
}

#[derive(Serialize, Deserialize)]
struct LinkCode {
    secret: [u8; 32],
    relays: Vec<String>,
}

impl LinkCode {
    fn encode(&self) -> String {
        let b = postcard::to_stdvec(self).expect("serializable");
        format!("{LINK_PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
    }

    fn decode(s: &str) -> Result<Self> {
        let bad = || CoreError::BadInput("that is not a device link code".into());
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s.trim().strip_prefix(LINK_PREFIX).ok_or_else(bad)?)
            .map_err(|_| bad())?;
        let c: Self = postcard::from_bytes(&b).map_err(|_| bad())?;
        if c.relays.is_empty() || c.relays.len() > 16 {
            return Err(bad());
        }
        Ok(c)
    }

    fn offer(&self) -> RoutingSecret {
        RoutingSecret::derive(&self.secret, "pair/offer")
    }

    fn grant(&self) -> RoutingSecret {
        RoutingSecret::derive(&self.secret, "pair/grant")
    }
}

#[derive(Serialize, Deserialize)]
enum PairMsg {
    Offer { kem: XWingPublicKey, device: DeviceId, name: String },
    Grant(SealedBox),
}

/// What the existing device hands to the new one.
#[derive(Serialize, Deserialize)]
struct LinkBundle {
    root: [u8; 32],
    display_name: String,
    settings: Settings,
    devices: Vec<DeviceEntry>,
    convs: Vec<ConvSeed>,
    history: bool,
}

struct Offer {
    kem: XWingPublicKey,
    device: DeviceId,
    name: String,
}

/// A link code we are showing, waiting for the new device.
pub(super) struct Pairing {
    code: LinkCode,
    created: u64,
    offer: Option<Offer>,
}

/// Six digits both screens show. They differ if anyone swapped the key in
/// transit, which only someone who also saw the link code could try.
fn check_digits(kem: &XWingPublicKey, device: &DeviceId) -> String {
    let h = umbra_crypto::hash(&[b"umbra-link-check", &kem.0, device]);
    let n = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) % 1_000_000;
    format!("{:03} {:03}", n / 1000, n % 1000)
}

fn device_name(s: &str) -> String {
    let n = clean_name(s);
    if n.is_empty() { "Unnamed device".into() } else { n }
}

/// This device's own entry, created on first use. A profile that already has
/// conversations predates multi-device and keeps its original leaf key.
pub(super) fn load_device(store: &Store, has_convs: bool) -> Result<DeviceEntry> {
    if let Some(d) = store.get_raw("device")?.and_then(|b| serde_json::from_slice::<DeviceEntry>(&b).ok()) {
        return Ok(d);
    }
    let now = now_ms();
    let d = DeviceEntry {
        id: umbra_crypto::random_bytes(),
        name: "First device".into(),
        created: now,
        legacy_leaf: has_convs,
        revoked: false,
        updated: now,
    };
    store.put_raw("device", &serde_json::to_vec(&d).expect("serializable"))?;
    Ok(d)
}

pub(super) fn load_registry(store: &Store, me: &DeviceEntry) -> Result<Vec<DeviceEntry>> {
    let mut list: Vec<DeviceEntry> =
        store.get_raw("devices")?.and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    if !list.iter().any(|d| d.id == me.id) {
        list.push(me.clone());
    }
    Ok(list)
}

pub(super) fn load_pending(store: &Store) -> Result<HashMap<ConvId, PendingDevice>> {
    let mut out = HashMap::new();
    for key in store.keys_with_prefix("djoin/")? {
        if let Some(p) = store.get_raw(&key)?.and_then(|b| serde_json::from_slice::<PendingDevice>(&b).ok()) {
            out.insert(p.seed.id, p);
        }
    }
    Ok(out)
}

fn save_pending(store: &Store, p: &PendingDevice) {
    let _ = store.put_raw(&format!("djoin/{}", hx(&p.seed.id)), &serde_json::to_vec(p).expect("serializable"));
}

fn seed_of(c: &Conv) -> Option<ConvSeed> {
    if c.rec.status != ConvStatus::Active || c.group.is_none() {
        return None;
    }
    Some(ConvSeed {
        id: c.rec.id,
        genesis: c.rec.genesis,
        linked: c.rec.linked,
        is_dm: c.rec.is_dm,
        relays: c.relays(),
        name: c.name(),
    })
}

impl Core {
    // ------------------------------------------------------------------
    // registry

    fn me(&self) -> DeviceEntry {
        let id = self.inner.device.id;
        self.inner.devices.lock().iter().find(|d| d.id == id).cloned().unwrap_or_else(|| self.inner.device.clone())
    }

    fn device(&self, id: &DeviceId) -> Option<DeviceEntry> {
        self.inner.devices.lock().iter().find(|d| d.id == *id).cloned()
    }

    fn has_siblings(&self) -> bool {
        let me = self.inner.device.id;
        self.inner.devices.lock().iter().any(|d| d.id != me && !d.revoked)
    }

    fn save_registry(&self) {
        let list = self.inner.devices.lock().clone();
        let _ = self.inner.store.put_raw("devices", &serde_json::to_vec(&list).expect("serializable"));
        if let Some(me) = list.iter().find(|d| d.id == self.inner.device.id) {
            let _ = self.inner.store.put_raw("device", &serde_json::to_vec(me).expect("serializable"));
        }
    }

    /// Merge an entry heard from another device. Revocation is permanent.
    /// Returns (changed, newly seen).
    fn merge_device(&self, e: DeviceEntry) -> (bool, bool) {
        let mut list = self.inner.devices.lock();
        let res = match list.iter_mut().find(|d| d.id == e.id) {
            None => {
                list.push(e);
                (true, true)
            }
            Some(cur) => {
                let revoked = cur.revoked || e.revoked;
                let newer = e.updated > cur.updated;
                if newer || revoked != cur.revoked {
                    if newer {
                        // The leaf kind never changes after a device exists.
                        let legacy = cur.legacy_leaf;
                        *cur = e;
                        cur.legacy_leaf = legacy;
                    }
                    cur.revoked = revoked;
                    (true, false)
                } else {
                    (false, false)
                }
            }
        };
        drop(list);
        if res.0 {
            self.save_registry();
        }
        res
    }

    // ------------------------------------------------------------------
    // the self mailbox

    fn self_routing(&self) -> RoutingSecret {
        RoutingSecret::derive(self.inner.root.as_bytes(), "self-sync")
    }

    fn self_out(&self, st: &St, msg: SelfMsg) -> Out {
        let now = now_ms();
        let env = SelfEnvelope { from: self.inner.device.id, ts: now, msg };
        Out {
            relays: st.profile.settings.relays.clone(),
            env: self
                .self_routing()
                .seal(period_of(now), &Wire::SelfSync(postcard::to_stdvec(&env).expect("serializable"))),
            gossip: false,
        }
    }

    /// Tell our other devices something, if there are any. Safe to call while
    /// the state lock is held: the send happens on its own task.
    fn sync_soon(&self, msg: SelfMsg) {
        if !self.has_siblings() {
            return;
        }
        let core = self.clone();
        self.spawn_owned(async move {
            let out = {
                let st = core.inner.st.lock().await;
                core.self_out(&st, msg)
            };
            core.flush(vec![out]).await;
        });
    }

    pub(super) fn sync_conv(&self, c: &Conv) {
        if let Some(seed) = seed_of(c) {
            self.sync_soon(SelfMsg::Conv(seed));
        }
    }

    pub(super) fn sync_profile(&self, p: &Profile) {
        self.sync_soon(SelfMsg::Profile {
            display_name: p.display_name.clone(),
            relays: p.settings.relays.clone(),
            linked_personas: p.settings.linked_personas,
        });
    }

    pub(super) fn sync_mute(&self, conv: ConvId, muted: bool) {
        self.sync_soon(SelfMsg::Mute { conv, muted });
    }

    pub(super) fn sync_closed(&self, conv: ConvId, at: Option<u64>) {
        self.sync_soon(SelfMsg::Closed { conv, at });
    }

    pub(super) fn device_routes(
        &self,
        st: &St,
        routes: &mut HashMap<MailboxId, (Route, u64)>,
        relays: &mut HashSet<String>,
        today: u64,
    ) {
        let rs = self.self_routing();
        for p in today.saturating_sub(14)..=today + 1 {
            routes.insert(rs.mailbox(p), (Route::SelfSync, p));
        }
        for (id, pd) in &st.pending_devices {
            relays.extend(pd.seed.relays.iter().cloned());
            let rs = reply_routing(&pd.reply_secret);
            for p in period_of(pd.created).saturating_sub(1)..=today + 1 {
                routes.insert(rs.mailbox(p), (Route::DeviceReply { conv: *id }, p));
            }
        }
        if let Some(p) = self.inner.pairing.lock().as_ref() {
            relays.extend(p.code.relays.iter().cloned());
            routes.insert(p.code.offer().mailbox(0), (Route::Pair, 0));
        }
    }

    pub(super) fn on_self(&self, st: &mut St, period: u64, env: &Envelope) -> Result<Vec<Out>> {
        let mut outs = Vec::new();
        let Wire::SelfSync(bytes) = self.self_routing().open(period, env)? else { return Ok(outs) };
        let m: SelfEnvelope = postcard::from_bytes(&bytes).map_err(|e| CoreError::BadInput(e.to_string()))?;
        let me = self.inner.device.id;
        if m.from == me {
            return Ok(outs);
        }
        if let SelfMsg::Device(e) = m.msg {
            let (id, name, revoked) = (e.id, e.name.clone(), e.revoked);
            let was_revoked = self.device(&id).is_some_and(|d| d.revoked);
            let (changed, new) = self.merge_device(e);
            if new && id != me && !revoked {
                self.emit(CoreEvent::Notice { level: "info", text: format!("A new device was linked to your identity: {name}") });
            }
            if revoked && !was_revoked {
                if id == me {
                    self.emit(CoreEvent::Notice {
                        level: "warn",
                        text: "This device was unlinked from another of your devices. It is being removed from your communities."
                            .into(),
                    });
                } else {
                    outs.extend(self.queue_leaf_removal(st, &id));
                }
            }
            if changed {
                self.emit(CoreEvent::DevicesChanged);
            }
            return Ok(outs);
        }
        // Everything else only counts from a device we know and have not revoked.
        let Some(from) = self.device(&m.from).filter(|d| !d.revoked) else { return Ok(outs) };
        match m.msg {
            SelfMsg::Device(_) => {}
            SelfMsg::Conv(seed) => {
                let have = st.convs.get(&seed.id).is_some_and(|c| c.rec.status == ConvStatus::Active);
                if !have && !st.pending_devices.contains_key(&seed.id) && !self.me().revoked {
                    let now = now_ms();
                    let id = seed.id;
                    st.pending_devices.insert(
                        id,
                        PendingDevice { seed, reply_secret: umbra_crypto::random_bytes(), created: now, last_sent: 0, history: true },
                    );
                    self.refresh_subscriptions(st);
                    outs.extend(self.request_device_join(st, &id));
                    self.emit(CoreEvent::ConvListChanged);
                }
            }
            SelfMsg::JoinDevice { conv, key_package, reply_secret, history } => {
                self.on_join_device(st, &from, &conv, key_package, reply_secret, history);
                if st.convs.contains_key(&conv) {
                    outs.extend(self.drive(st, &conv));
                }
            }
            SelfMsg::Read { conv, channel } => {
                self.emit(CoreEvent::ReadElsewhere { conv: hx(&conv), channel: hx(&channel) });
            }
            SelfMsg::Profile { display_name, relays, linked_personas } => {
                let relays: Vec<String> = relays.into_iter().take(16).collect();
                let relays_changed = relays != st.profile.settings.relays;
                st.profile.display_name = clean_name(&display_name);
                st.profile.settings.relays = relays;
                st.profile.settings.linked_personas = linked_personas;
                super::save_profile(&self.inner.store, &st.profile)?;
                self.emit(CoreEvent::ProfileChanged);
                if relays_changed {
                    let core = self.clone();
                    self.spawn_owned(async move {
                        let _ = core.restart_net().await;
                    });
                }
            }
            SelfMsg::Mute { conv, muted } => {
                let key = format!("mute/{}", hx(&conv));
                if muted {
                    self.inner.store.put_raw(&key, &[1])?;
                    self.inner.muted.lock().insert(conv);
                } else {
                    self.inner.store.delete(&key)?;
                    self.inner.muted.lock().remove(&conv);
                }
                self.emit(CoreEvent::ConvListChanged);
            }
            SelfMsg::Closed { conv, at } => {
                if st.convs.get(&conv).is_some_and(|c| c.rec.is_dm) {
                    self.mark_closed(conv, at)?;
                }
            }
            SelfMsg::History { conv, key, chunks, sha3, relays } => {
                if chunks as usize <= HISTORY_MAX_BYTES / CHUNK + 1 {
                    let core = self.clone();
                    self.spawn_owned(async move {
                        if let Err(e) = core.import_history(conv, key, chunks, sha3, relays).await {
                            tracing::warn!(error = %e, "could not import history from another device");
                        }
                    });
                }
            }
        }
        Ok(outs)
    }

    // ------------------------------------------------------------------
    // adding a device to a conversation

    /// Send (or resend) this device's key package for a conversation it is
    /// waiting to be added to.
    fn request_device_join(&self, st: &mut St, conv: &ConvId) -> Option<Out> {
        let pd = st.pending_devices.get(conv)?.clone();
        let persona = self.inner.root.community_persona(&pd.seed.id, pd.seed.linked);
        let mid = MlsIdentity::for_device(&persona, self.inner.device.leaf());
        let key_package = renew_key_package(&st.mls, &self.inner.store, &mid, &format!("dev/{}", hx(conv))).ok()?;
        self.save_mls(st);
        let now = now_ms();
        if let Some(p) = st.pending_devices.get_mut(conv) {
            p.last_sent = now;
            save_pending(&self.inner.store, p);
        }
        Some(self.self_out(
            st,
            SelfMsg::JoinDevice { conv: *conv, key_package, reply_secret: pd.reply_secret, history: pd.history },
        ))
    }

    /// A sibling asks to be added. Only its own, expected leaf is accepted:
    /// the key package must be for our persona in this conversation and carry
    /// exactly the leaf key that device derives.
    fn on_join_device(
        &self,
        st: &mut St,
        from: &DeviceEntry,
        conv_id: &ConvId,
        key_package: Vec<u8>,
        reply_secret: [u8; 32],
        history: bool,
    ) {
        let St { mls, convs, .. } = st;
        let Some(conv) = convs.get_mut(conv_id) else { return };
        let Some(group) = conv.group.as_ref() else { return };
        if conv.rec.status != ConvStatus::Active {
            return;
        }
        let Ok((_, binding)) = mls.parse_key_package(&key_package) else { return };
        let expected = MlsIdentity::for_device(&conv.persona, from.leaf());
        if binding.member_id() != conv.my_id() || binding.mls_sig_pk != expected.leaf_key() {
            tracing::warn!("ignoring a device key package that does not match the device it claims to be from");
            return;
        }
        // Already in, or already on its way in: adding the leaf again would
        // strand the copy of the group that device has (or is about to get).
        if mls.leaf_keys(group).iter().any(|k| k == &binding.mls_sig_pk) {
            return;
        }
        let queued = conv.rec.intents.iter().chain(conv.pending.iter().map(|p| &p.intent)).any(|i| {
            matches!(i, Intent::AddDevice { key_package: k, .. }
                if mls.parse_key_package(k).is_ok_and(|(_, b)| b.mls_sig_pk == binding.mls_sig_pk))
        });
        if queued {
            return;
        }
        conv.rec.intents.push(Intent::AddDevice { key_package, reply_secret, history });
        self.save_conv(conv);
    }

    /// Our commit adding a sibling was accepted: send it the welcome, and the
    /// conversation's history if it asked.
    pub(super) fn finalize_add_device(
        &self,
        st: &mut St,
        id: &ConvId,
        welcome: Option<Vec<u8>>,
        reply_secret: [u8; 32],
        history: bool,
        outs: &mut Vec<Out>,
    ) {
        let Some(conv) = st.convs.get(id) else { return };
        let relays = conv.relays();
        outs.extend(self.join_accept_outs(st, id, welcome.unwrap_or_default(), &reply_secret));
        if history {
            outs.extend(self.history_outs(st, id, relays));
        }
        self.emit(CoreEvent::ConvUpdated { conv: hx(id) });
    }

    /// The newest messages of a conversation, uploaded as encrypted chunks
    /// under a fresh key, plus the note that tells our devices where they are.
    fn history_outs(&self, st: &St, id: &ConvId, relays: Vec<String>) -> Vec<Out> {
        let mut rows: Vec<Vec<u8>> = Vec::new();
        let mut size = 0usize;
        let _ = self.inner.store.scan_messages(id, |r| {
            size += r.value.len() + 8;
            if size > HISTORY_MAX_BYTES || rows.len() >= HISTORY_MAX_MESSAGES {
                return false;
            }
            rows.push(r.value);
            true
        });
        if rows.is_empty() {
            return vec![];
        }
        let blob = postcard::to_stdvec(&rows).expect("serializable");
        let key: [u8; 32] = umbra_crypto::random_bytes();
        let rs = file_routing(&key);
        let chunks: Vec<&[u8]> = blob.chunks(CHUNK).collect();
        let mut outs: Vec<Out> = chunks
            .iter()
            .enumerate()
            .map(|(i, c)| Out { relays: relays.clone(), env: rs.seal(i as u64, &Wire::Chunk(c.to_vec())), gossip: false })
            .collect();
        outs.push(self.self_out(
            st,
            SelfMsg::History { conv: *id, key, chunks: chunks.len() as u32, sha3: umbra_crypto::hash(&[&blob]), relays },
        ));
        outs
    }

    async fn import_history(&self, conv: ConvId, key: [u8; 32], chunks: u32, sha3: [u8; 32], relays: Vec<String>) -> Result<()> {
        let data = self.fetch_chunks(&key, chunks, &relays, &sha3).await?;
        let rows: Vec<Vec<u8>> = postcard::from_bytes(&data).map_err(|e| CoreError::BadInput(e.to_string()))?;
        let mut st = self.inner.st.lock().await;
        let mut added = 0usize;
        for raw in rows {
            let Ok(m) = postcard::from_bytes::<StoredMessage>(&raw) else { continue };
            if self.inner.store.get_message(&conv, &m.id).ok().flatten().is_none() {
                self.put_message(&conv, &m);
                added += 1;
            }
        }
        // Our own next message must sort after everything we just imported.
        let top = self.inner.store.max_lamport(&conv).unwrap_or(0);
        if let Some(c) = st.convs.get_mut(&conv)
            && c.rec.lamport < top
        {
            c.rec.lamport = top;
            self.save_conv(c);
        }
        drop(st);
        if added > 0 {
            self.emit(CoreEvent::HistorySynced { conv: hx(&conv) });
        }
        Ok(())
    }

    /// A sibling added this device to a conversation.
    pub(super) fn on_device_reply(&self, st: &mut St, conv: ConvId, period: u64, env: &Envelope) -> Result<()> {
        let Some(pd) = st.pending_devices.get(&conv).cloned() else { return Ok(()) };
        match reply_routing(&pd.reply_secret).open(period, env)? {
            Wire::JoinAccept(acc) => self.finish_device_join(st, conv, (*acc).into()),
            Wire::JoinAcceptV4(head) => {
                self.spawn_admission(*head, move |core, st, adm| core.finish_device_join(st, conv, adm));
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn finish_device_join(&self, st: &mut St, conv: ConvId, mut acc: Admission) -> Result<()> {
        let Some(pd) = st.pending_devices.get(&conv).cloned() else { return Ok(()) };
        if acc.community != pd.seed.id || acc.genesis != pd.seed.genesis {
            return Err(CoreError::Denied("device welcome for a different conversation".into()));
        }
        if !st.convs.get(&conv).is_some_and(|c| c.rec.status == ConvStatus::Active) {
            let persona = self.inner.root.community_persona(&conv, pd.seed.linked);
            let mid = MlsIdentity::for_device(&persona, self.inner.device.leaf());
            // The ledger first: a join that fails uses up the key package.
            let ledger = acc.ledger()?;
            if !ledger.state().is_some_and(|s| s.members.contains_key(&persona.id())) {
                return Err(CoreError::Denied("device welcome for a conversation we are not a member of".into()));
            }
            if st.convs.get(&conv).is_some_and(|old| !v4::extends(&old.ledger, &ledger)) {
                return Err(CoreError::Denied("device welcome: its ledger does not carry on from the one we hold".into()));
            }
            st.convs.remove(&conv);
            st.mls.delete_group(&conv)?;
            let group = acc.join(&st.mls)?;
            self.save_mls(st);
            self.save_ledger(&conv, &ledger)?;
            let now = now_ms();
            let rec = ConvRecord {
                id: conv,
                genesis: acc.genesis,
                is_dm: acc.is_dm,
                linked: pd.seed.linked,
                routing: vec![(period_of(now).saturating_sub(1), acc.routing.0)],
                fallback_relays: acc.relays,
                lamport: self.inner.store.max_lamport(&conv).unwrap_or(0),
                joined_period: period_of(now),
                status: ConvStatus::Active,
                intents: vec![],
                last_self_update: now,
            };
            let c = Conv::new(rec, persona, mid, Some(group), ledger);
            self.save_conv(&c);
            st.convs.insert(conv, c);
        }
        st.pending_devices.remove(&conv);
        self.inner.store.delete(&format!("djoin/{}", hx(&conv)))?;
        self.refresh_subscriptions(st);
        self.emit(CoreEvent::ConvListChanged);
        Ok(())
    }

    pub(super) fn pending_device_dtos(&self, st: &St) -> Vec<PendingJoinDto> {
        st.pending_devices
            .values()
            .map(|p| PendingJoinDto { id: hx(&p.seed.id), name_hint: p.seed.name.clone(), since: p.created, wait_until: 0 })
            .collect()
    }

    /// Stop waiting to be added to a conversation. Returns false if `id` is
    /// not one of ours.
    pub(super) fn cancel_pending_device(&self, st: &mut St, id: &str) -> bool {
        let Ok(conv) = unhex::<32>(id) else { return false };
        if st.pending_devices.remove(&conv).is_none() {
            return false;
        }
        let _ = self.inner.store.delete(&format!("djoin/{}", hx(&conv)));
        true
    }

    // ------------------------------------------------------------------
    // periodic work

    pub(super) fn device_tick(&self, st: &mut St, now: u64) -> Vec<Out> {
        let mut outs = Vec::new();
        let expired = self.inner.pairing.lock().as_ref().is_some_and(|p| now.saturating_sub(p.created) > LINK_TTL_MS);
        if expired {
            *self.inner.pairing.lock() = None;
            self.refresh_subscriptions(st);
            self.emit(CoreEvent::LinkEnded { reason: "expired" });
        }
        let me = self.me();
        if me.revoked {
            return outs;
        }
        if self.has_siblings() {
            // Re-announce now and then, so a device that was offline for a
            // long time still learns who its siblings are and what exists.
            let due = {
                let mut last = self.inner.last_announce.lock();
                let due = now.saturating_sub(*last) > SELF_ANNOUNCE_EVERY_MS;
                if due {
                    *last = now;
                }
                due
            };
            if due {
                outs.push(self.self_out(st, SelfMsg::Device(me)));
                let seeds: Vec<ConvSeed> = st.convs.values().filter_map(seed_of).collect();
                for seed in seeds {
                    outs.push(self.self_out(st, SelfMsg::Conv(seed)));
                }
            }
        }
        let stale: Vec<ConvId> = st
            .pending_devices
            .iter()
            .filter(|(_, p)| now.saturating_sub(p.last_sent) > DEVICE_JOIN_RETRY_MS)
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            outs.extend(self.request_device_join(st, &id));
        }
        outs
    }

    // ------------------------------------------------------------------
    // revoking

    /// Queue the removal of one device's leaf from every conversation.
    fn queue_leaf_removal(&self, st: &mut St, device: &DeviceId) -> Vec<Out> {
        let Some(dev) = self.device(device) else { return vec![] };
        let ids: Vec<ConvId> = st.convs.keys().copied().collect();
        let mut outs = Vec::new();
        for id in ids {
            let conv = st.convs.get_mut(&id).expect("exists");
            if conv.rec.status != ConvStatus::Active || conv.group.is_none() {
                continue;
            }
            let leaf = MlsIdentity::for_device(&conv.persona, dev.leaf()).leaf_key().to_vec();
            if leaf == conv.mid.leaf_key() {
                continue;
            }
            if !conv.rec.intents.iter().any(|i| matches!(i, Intent::RemoveLeaf { leaf: l } if *l == leaf)) {
                conv.rec.intents.push(Intent::RemoveLeaf { leaf });
                self.save_conv(conv);
            }
            outs.extend(self.drive(st, &id));
        }
        outs
    }

    // ==================================================================
    // Public API
    // ==================================================================

    /// Every device linked to this identity, this one first.
    pub fn devices(&self) -> Vec<DeviceDto> {
        let me = self.inner.device.id;
        let mut v: Vec<DeviceDto> = self
            .inner
            .devices
            .lock()
            .iter()
            .map(|d| DeviceDto { id: hx(&d.id), name: d.name.clone(), created: d.created, current: d.id == me, revoked: d.revoked })
            .collect();
        v.sort_by_key(|d| (!d.current, d.revoked, d.created));
        v
    }

    pub async fn rename_device(&self, name: &str) -> Result<()> {
        let name = device_name(name);
        let me = {
            let mut list = self.inner.devices.lock();
            let me = list.iter_mut().find(|d| d.id == self.inner.device.id).ok_or(CoreError::NotFound("device"))?;
            me.name = name;
            me.updated = now_ms();
            me.clone()
        };
        self.save_registry();
        self.sync_soon(SelfMsg::Device(me));
        self.emit(CoreEvent::DevicesChanged);
        Ok(())
    }

    /// Unlink another device: it is removed from every community and direct
    /// conversation, and our other devices are told to refuse it.
    pub async fn revoke_device(&self, id: &str) -> Result<()> {
        let id: DeviceId = unhex(id)?;
        if id == self.inner.device.id {
            return Err(CoreError::BadInput("unlink this device from one of your other devices".into()));
        }
        let entry = {
            let mut list = self.inner.devices.lock();
            let d = list.iter_mut().find(|d| d.id == id).ok_or(CoreError::NotFound("device"))?;
            d.revoked = true;
            d.updated = now_ms();
            d.clone()
        };
        self.save_registry();
        let outs = {
            let mut st = self.inner.st.lock().await;
            // Sent directly rather than through `sync_soon`: the device being
            // revoked may be the only sibling, and it should hear this too.
            let mut outs = vec![self.self_out(&st, SelfMsg::Device(entry))];
            outs.extend(self.queue_leaf_removal(&mut st, &id));
            outs
        };
        self.flush(outs).await;
        self.emit(CoreEvent::DevicesChanged);
        Ok(())
    }

    /// Tell our other devices a channel was read here.
    pub async fn mark_read(&self, conv: &str, channel: &str) -> Result<()> {
        let conv: ConvId = unhex(conv)?;
        let channel: ChannelId = unhex(channel)?;
        self.sync_soon(SelfMsg::Read { conv, channel });
        Ok(())
    }

    // ---- linking: the existing device --------------------------------------

    /// Start linking a new device. Returns a one-time code to type or paste
    /// into it, valid for ten minutes.
    pub async fn link_start(&self) -> Result<String> {
        let mut st = self.inner.st.lock().await;
        let relays = self.shared_relays(&st.profile.settings.relays);
        if relays.is_empty() {
            return Err(CoreError::BadInput("add at least one relay in Settings first".into()));
        }
        let code = LinkCode { secret: umbra_crypto::random_bytes(), relays };
        let text = code.encode();
        *self.inner.pairing.lock() = Some(Pairing { code, created: now_ms(), offer: None });
        self.refresh_subscriptions(&mut st);
        Ok(text)
    }

    pub async fn link_cancel(&self) {
        let had = self.inner.pairing.lock().take().is_some();
        if had {
            let mut st = self.inner.st.lock().await;
            self.refresh_subscriptions(&mut st);
        }
    }

    /// The new device answered the code.
    pub(super) fn on_pair(&self, env: &Envelope) -> Result<()> {
        let mut guard = self.inner.pairing.lock();
        let Some(p) = guard.as_mut() else { return Ok(()) };
        if p.offer.is_some() {
            // First answer wins; a second one could only come from someone
            // else who saw the code.
            return Ok(());
        }
        let Wire::Pair(bytes) = p.code.offer().open(0, env)? else { return Ok(()) };
        let PairMsg::Offer { kem, device, name } =
            postcard::from_bytes(&bytes).map_err(|e| CoreError::BadInput(e.to_string()))?
        else {
            return Ok(());
        };
        let name = device_name(&name);
        let digits = check_digits(&kem, &device);
        p.offer = Some(Offer { kem, device, name: name.clone() });
        drop(guard);
        self.emit(CoreEvent::LinkRequest { name, digits });
        Ok(())
    }

    /// The user compared the check digits and approved: hand the new device
    /// the identity and the list of conversations to ask for.
    pub async fn link_confirm(&self, history: bool) -> Result<()> {
        let (code, offer) = {
            let mut guard = self.inner.pairing.lock();
            let p = guard.take().ok_or(CoreError::NotFound("device link"))?;
            match p.offer {
                Some(o) => (p.code, o),
                None => {
                    *guard = Some(p);
                    return Err(CoreError::BadInput("the new device has not answered yet".into()));
                }
            }
        };
        let now = now_ms();
        let entry =
            DeviceEntry { id: offer.device, name: offer.name, created: now, legacy_leaf: false, revoked: false, updated: now };
        if self.device(&entry.id).is_some() {
            return Err(CoreError::BadInput("that device is already linked".into()));
        }
        let had_siblings = self.has_siblings();
        self.inner.devices.lock().push(entry.clone());
        self.save_registry();

        let (grant, outs) = {
            let mut st = self.inner.st.lock().await;
            let bundle = LinkBundle {
                root: *self.inner.root.as_bytes(),
                display_name: st.profile.display_name.clone(),
                settings: st.profile.settings.clone(),
                devices: self.inner.devices.lock().clone(),
                convs: st.convs.values().filter_map(seed_of).collect(),
                history,
            };
            let plain = Zeroizing::new(postcard::to_stdvec(&bundle).expect("serializable"));
            let sealed = offer.kem.seal(LINK_AAD, &plain)?;
            let grant = code
                .grant()
                .seal(0, &Wire::Pair(postcard::to_stdvec(&PairMsg::Grant(sealed)).expect("serializable")));
            // Devices that were already linked need to hear about the new one.
            let mut outs = Vec::new();
            if had_siblings {
                outs.push(self.self_out(&st, SelfMsg::Device(entry)));
            }
            *self.inner.last_announce.lock() = now;
            self.refresh_subscriptions(&mut st);
            (grant, outs)
        };
        let net = self.net().ok_or(CoreError::Net("offline".into()))?;
        if net.publish(&code.relays, grant.mailbox, grant.blob, false).await == 0 {
            // Nothing left the device: take the registration back.
            self.inner.devices.lock().retain(|d| d.id != offer.device);
            self.save_registry();
            return Err(CoreError::Net("couldn't reach a relay to finish linking".into()));
        }
        self.flush(outs).await;
        self.emit(CoreEvent::DevicesChanged);
        self.emit(CoreEvent::LinkEnded { reason: "linked" });
        Ok(())
    }

    // ---- linking: the new device --------------------------------------------

    /// Set this (empty) device up from an existing one, using the code that
    /// device shows. `on_digits` gets the six check digits to display while
    /// waiting for the other device's approval.
    #[allow(clippy::too_many_arguments)]
    pub async fn link(
        data_dir: &Path,
        passphrase: &str,
        code: &str,
        name: &str,
        socks5: Option<&str>,
        route: NetRoute,
        prefs: Prefs,
        params: PassphraseParams,
        on_digits: impl FnOnce(String),
    ) -> Result<Self> {
        if Self::profile_exists(data_dir) {
            return Err(CoreError::ProfileExists);
        }
        let code = LinkCode::decode(code)?;
        let prefs = super::clean_prefs(prefs);
        let socks5 = socks5.map(str::trim).filter(|s| !s.is_empty());
        // A proxy set before routes existed meant "everything through it".
        let route = if socks5.is_some() && route == NetRoute::Hops { NetRoute::Tor } else { route };
        // The same routes the profile may use on this kind of device.
        let wasm = cfg!(target_arch = "wasm32");
        if !wasm && route == NetRoute::Gateway {
            return Err(CoreError::BadInput("that route is the web edition's".into()));
        }
        if wasm && (route == NetRoute::Both || socks5.is_some()) {
            return Err(CoreError::BadInput("a browser cannot use a proxy or hops: choose another route".into()));
        }
        // Web edition: relays through the site's gateway, if that is the
        // route (set before any relay client is made).
        umbra_net::relay::set_gateway_all(route == NetRoute::Gateway);
        // Linking talks to the relays before there is a profile. It takes the
        // same path the profile will: Tor, hops, both, or (only if asked
        // for) a direct connection.
        let tor = match (socks5, route.uses_tor() || code.relays.iter().any(|r| umbra_net::is_onion_url(r))) {
            // In a browser, Tor is Tor Browser itself.
            _ if wasm => None,
            (Some(p), _) => Some(p.to_owned()),
            (None, true) => match super::tor::builtin_at(data_dir) {
                Ok(t) => {
                    super::tor::warm_up(&t);
                    Some(super::tor::proxy_url(&t))
                }
                Err(e) if route.uses_tor() => return Err(CoreError::Net(format!("Tor could not start ({e})"))),
                Err(_) => None,
            },
            (None, false) => None,
        };
        let hop = match route {
            NetRoute::Hops | NetRoute::Both if prefs.hops > 0 => {
                let h = HopNet::start(HopConfig {
                    hops: prefs.hops as usize,
                    relay_for_others: false,
                    tor: tor.clone(),
                    over_tor: route == NetRoute::Both,
                    ..Default::default()
                })
                .map_err(|e| CoreError::Net(e.to_string()))?;
                h.set_relays(&code.relays);
                let enough = |h: &HopNet| h.status().nodes >= prefs.hops as usize;
                for _ in 0..100 {
                    if enough(&h) {
                        break;
                    }
                    umbra_net::rt::sleep(Duration::from_millis(200)).await;
                }
                if !enough(&h) {
                    let n = h.status().nodes;
                    h.shutdown();
                    return Err(CoreError::Net(format!(
                        "{} hops were asked for and {n} members are relaying right now. Choose fewer hops, or try again later.",
                        prefs.hops
                    )));
                }
                Some(h)
            }
            _ => None,
        };
        struct StopOnDrop(Option<HopNet>);
        impl Drop for StopOnDrop {
            fn drop(&mut self) {
                if let Some(h) = &self.0 {
                    h.shutdown();
                }
            }
        }
        let hop = StopOnDrop(hop);
        let hop_proxy = hop.0.as_ref().map(HopNet::proxy_url);
        let via = match route {
            NetRoute::Hops | NetRoute::Gateway => hop_proxy.as_deref(),
            NetRoute::Tor => tor.as_deref(),
            NetRoute::Both => hop_proxy.as_deref().or(tor.as_deref()),
        };
        let http = http_client(via).map_err(|e| CoreError::Net(e.to_string()))?;
        let onion_http = tor.as_deref().map(|t| http_client(Some(t))).transpose().map_err(|e| CoreError::Net(e.to_string()))?;
        let clients: Vec<RelayClient> = code
            .relays
            .iter()
            // Onion relays only through Tor; without it, not at all.
            .filter_map(|r| match (umbra_net::is_onion_url(r), &onion_http) {
                (true, Some(h)) => Some(RelayClient::new(r, h.clone(), tor.clone())),
                // Tor Browser reaches onion services itself.
                (true, None) if wasm && route == NetRoute::Tor => Some(RelayClient::new(r, http.clone(), None)),
                (true, None) => None,
                (false, _) => Some(RelayClient::new(r, http.clone(), via.map(str::to_owned))),
            })
            .collect();

        let kem = XWingKeypair::generate();
        let device: DeviceId = umbra_crypto::random_bytes();
        let name = device_name(name);
        let offer = PairMsg::Offer { kem: kem.public().clone(), device, name: name.clone() };
        let env = code.offer().seal(0, &Wire::Pair(postcard::to_stdvec(&offer).expect("serializable")));
        let mut posted = 0;
        let mut why = Vec::new();
        for c in &clients {
            let sent = async {
                let pow = c.pow_params().await?;
                c.post(env.mailbox, env.blob.clone(), &pow).await
            };
            match sent.await {
                Ok(_) => posted += 1,
                Err(e) => why.push(format!("{} ({e})", c.base)),
            }
        }
        if posted == 0 {
            // 127.0.0.1 in a code means the other device's relays are all on
            // that device itself: from here the address names this device.
            if code.relays.iter().all(|r| super::hosting::is_loopback(r)) {
                return Err(CoreError::Net(format!(
                    "the link code only names {}, which is on the other device itself and can't be reached from here. \
                     On that device, start hosting its relay for the internet or your network (Settings, Hosting), \
                     or add a relay other devices can reach, then show a new code.",
                    code.relays.join(", ")
                )));
            }
            return Err(CoreError::Net(format!("couldn't reach any relay named in the link code: {}", why.join("; "))));
        }
        on_digits(check_digits(kem.public(), &device));

        let grant = code.grant();
        let mailbox = grant.mailbox(0);
        let deadline = now_ms() + LINK_TTL_MS;
        let bundle: LinkBundle = 'wait: loop {
            for c in &clients {
                let Ok(resp) = c.fetch(&FetchRequest { wants: vec![(mailbox, 0)], limit: 8 }).await else { continue };
                for b in resp.blobs {
                    let Ok(Wire::Pair(bytes)) = grant.open(0, &Envelope { mailbox, blob: b.blob }) else { continue };
                    let Ok(PairMsg::Grant(sealed)) = postcard::from_bytes::<PairMsg>(&bytes) else { continue };
                    let Ok(plain) = kem.open(LINK_AAD, &sealed) else { continue };
                    let plain = Zeroizing::new(plain);
                    if let Ok(bundle) = postcard::from_bytes::<LinkBundle>(&plain) {
                        break 'wait bundle;
                    }
                }
            }
            if now_ms() > deadline {
                return Err(CoreError::Net("the other device did not approve in time; start again with a new code".into()));
            }
            umbra_net::rt::sleep(Duration::from_millis(1500)).await;
        };

        Store::prepare_dir(data_dir).map_err(|e| CoreError::BadInput(e.to_string()))?;
        let path = db_path(data_dir);
        let filled = (|| -> Result<()> {
            let store = Store::open(&path, passphrase, params)?;
            store.put_raw("root", &bundle.root)?;
            let mut settings = bundle.settings.clone();
            // How this device connects is its own choice, not the other's.
            settings.socks5 = socks5.map(str::to_owned);
            settings.route = Some(route);
            super::save_profile(&store, &Profile { display_name: clean_name(&bundle.display_name), settings })?;
            store.put_raw("prefs", &serde_json::to_vec(&prefs).expect("serializable"))?;
            let now = now_ms();
            let me = DeviceEntry { id: device, name, created: now, legacy_leaf: false, revoked: false, updated: now };
            store.put_raw("device", &serde_json::to_vec(&me).expect("serializable"))?;
            let mut devices: Vec<DeviceEntry> = bundle.devices.iter().filter(|d| d.id != device).cloned().collect();
            devices.push(me);
            store.put_raw("devices", &serde_json::to_vec(&devices).expect("serializable"))?;
            for seed in &bundle.convs {
                save_pending(
                    &store,
                    &PendingDevice {
                        seed: seed.clone(),
                        reply_secret: umbra_crypto::random_bytes(),
                        created: now,
                        last_sent: 0,
                        history: bundle.history,
                    },
                );
            }
            Ok(())
        })();
        if let Err(e) = filled {
            Store::destroy(&path);
            return Err(e);
        }
        drop(hop);
        Self::unlock(data_dir, passphrase, params).await
    }
}
