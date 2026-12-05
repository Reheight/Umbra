//! Hooks that make this client behave like a modified one, for tests that
//! check what the honest members do about it. Nothing in the app calls
//! them; each one only changes what this device itself sends.

use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

static STRANGER_GRACE: AtomicU64 = AtomicU64::new(v4::STRANGER_GRACE_MS);
static REJOIN_QUIET: AtomicU64 = AtomicU64::new(rejoin::REJOIN_QUIET_MS);
static LOCAL_BLOCKLISTS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether blocklists may come from this machine (tests serve them locally).
pub(super) fn local_blocklists() -> bool {
    LOCAL_BLOCKLISTS.load(Ordering::Relaxed)
}

/// How long a seat must be silent before a returning device may take it.
pub(super) fn rejoin_quiet() -> u64 {
    REJOIN_QUIET.load(Ordering::Relaxed)
}

/// How long a stranger may sit in the encrypted group.
pub(super) fn stranger_grace() -> u64 {
    STRANGER_GRACE.load(Ordering::Relaxed)
}

/// What a test can see of a community's encrypted group on one device.
#[doc(hidden)]
#[derive(Debug)]
pub struct DebugGroup {
    /// Distinct members with a leaf in the group.
    pub members: usize,
    pub epoch: u64,
    /// Periods from which each known routing secret applies.
    pub routing_from: Vec<u64>,
    pub lamport: u64,
}

impl Core {
    /// For tests: shorten the grace period for strangers in every Core of
    /// this process.
    #[doc(hidden)]
    pub fn debug_set_stranger_grace(ms: u64) {
        STRANGER_GRACE.store(ms, Ordering::Relaxed);
    }

    /// For tests: let blocklists be fetched from this machine, in every Core
    /// of this process (a test serves its list on loopback).
    #[doc(hidden)]
    pub fn debug_allow_local_blocklists() {
        LOCAL_BLOCKLISTS.store(true, Ordering::Relaxed);
    }

    /// For tests: how long a seat must be silent before a returning device
    /// may take it over, in this process.
    #[doc(hidden)]
    pub fn debug_set_rejoin_quiet(ms: u64) {
        REJOIN_QUIET.store(ms, Ordering::Relaxed);
    }


    /// For tests: send `to` a friend request carrying someone else's contact
    /// card (`posing_as`), signed with this client's own key, the way an
    /// impersonator would. Returns the DM it invites to.
    #[doc(hidden)]
    pub async fn debug_forged_friend_request(&self, to: &str, posing_as: &str) -> Result<String> {
        let card = ContactCard::decode(to)?;
        let fake = ContactCard::decode(posing_as)?;
        let dm = self.found("Direct message", GovModel::FounderLed, true).await?;
        let invite = Invite::decode(&self.create_invite(&hx(&dm), 1, 24).await?)?;
        let (env, relays) = {
            let payload = DmInvitePayload::signed(&self.inner.home.sig, fake, invite, String::new(), true, &card.body.vk.id());
            let body = DirectBody::Friend(payload);
            let sealed = card.body.kem.seal(b"umbra-friend-invite", &postcard::to_stdvec(&body).expect("ser"))?;
            let inbox = RoutingSecret::derive(&card.body.inbox_secret, "inbox");
            (inbox.seal(period_of(now_ms()), &Wire::FriendInvite(sealed)), card.body.relays.clone())
        };
        let ok = match self.net() {
            Some(n) => n.publish(&relays, env.mailbox, env.blob, false).await,
            None => 0,
        };
        if ok == 0 {
            return Err(CoreError::Net("no relay took the forged request".into()));
        }
        Ok(hx(&dm))
    }

    /// For tests: send any message body to the group as it is, with the
    /// clocks given, skipping every check and local effect.
    #[doc(hidden)]
    pub async fn debug_send_app(&self, conv: &str, body: AppBody, ts: Option<u64>, lamport: Option<u64>) -> Result<String> {
        self.with_conv_out(conv, |core, st, id| {
            let St { mls, convs, .. } = &mut *st;
            let conv = convs.get_mut(id).expect("checked");
            let msg = AppMessage {
                id: umbra_crypto::random_bytes(),
                lamport: lamport.unwrap_or(conv.rec.lamport + 1),
                ts: ts.unwrap_or_else(now_ms),
                body,
            };
            let group = conv.group.as_mut().ok_or(CoreError::NotFound("group"))?;
            let ct = mls.encrypt(group, &conv.mid, &msg.encode())?;
            let env = conv.rec.current_routing().seal(period_of(now_ms()), &Wire::MlsApp(ct));
            let out = Out { relays: conv.relays(), env, gossip: false };
            core.save_mls(st);
            Ok((hx(&msg.id), vec![out]))
        })
        .await
    }

    /// For tests: announce the group's state at this epoch, truthfully or
    /// not (as a member on a forked group would see it).
    #[doc(hidden)]
    pub async fn debug_send_beacon(&self, conv: &str, honest: bool) -> Result<()> {
        self.with_conv_out(conv, |_, st, id| {
            let conv = &st.convs[id];
            let group = conv.group.as_ref().ok_or(CoreError::NotFound("group"))?;
            let salt: [u8; 16] = umbra_crypto::random_bytes();
            let auth = if honest { st.mls.epoch_authenticator(group) } else { umbra_crypto::random_bytes::<32>().to_vec() };
            let tag = umbra_crypto::hash(&[b"umbra-beacon", &auth, &salt]);
            let wire = Wire::Beacon { epoch: st.mls.epoch(group), salt, tag };
            let env = conv.rec.current_routing().seal(period_of(now_ms()), &wire);
            Ok(((), vec![Out { relays: conv.relays(), env, gossip: false }]))
        })
        .await
    }

    /// For tests: a key package for the persona this device would join
    /// community `conv` with.
    #[doc(hidden)]
    pub async fn debug_key_package(&self, conv: &str) -> Result<Vec<u8>> {
        let id: ConvId = unhex(conv)?;
        let st = self.inner.st.lock().await;
        let persona = self.inner.root.community_persona(&id, st.profile.settings.linked_personas);
        let mid = MlsIdentity::for_device(&persona, self.inner.device.leaf());
        let kp = st.mls.key_package(&mid)?;
        self.save_mls(&st);
        Ok(kp)
    }

    /// For tests: put someone in the encrypted group with no ledger
    /// decision, as a modified client could.
    #[doc(hidden)]
    pub async fn debug_force_add(&self, conv: &str, key_package: Vec<u8>) -> Result<()> {
        self.with_conv_out(conv, |core, st, id| {
            let c = st.convs.get_mut(id).expect("checked");
            c.rogue_add = true;
            c.rec.intents.push(Intent::Add { key_package, display_name: "stranger".into(), invite_id: [0; 16], reply_secret: [0; 32] });
            Ok(((), core.drive(st, id)))
        })
        .await
    }

    /// For tests: this device's copy of a community's ledger (its snapshot
    /// and every op it holds), as a modified client could read it.
    #[doc(hidden)]
    pub async fn debug_ledger(&self, conv: &str) -> Result<(Option<Snapshot>, Vec<SignedOp>)> {
        let id: ConvId = unhex(conv)?;
        let st = self.inner.st.lock().await;
        let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
        Ok((c.ledger.snapshot(), c.ledger.ops().cloned().collect()))
    }

    /// For tests: the encrypted group as this device sees it.
    #[doc(hidden)]
    pub async fn debug_group(&self, conv: &str) -> Result<DebugGroup> {
        let id: ConvId = unhex(conv)?;
        let st = self.inner.st.lock().await;
        let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
        let group = c.group.as_ref().ok_or(CoreError::NotFound("group"))?;
        let mut members = st.mls.member_ids(group);
        members.sort();
        members.dedup();
        Ok(DebugGroup {
            members: members.len(),
            epoch: st.mls.epoch(group),
            routing_from: c.rec.routing.iter().map(|(p, _)| *p).collect(),
            lamport: c.rec.lamport,
        })
    }

    /// For tests: send signed ops to the group as they are, skipping the
    /// checks this client makes before it signs.
    #[doc(hidden)]
    pub async fn debug_inject_ops(&self, conv: &str, ops: Vec<SignedOp>) -> Result<()> {
        self.debug_send_app(conv, AppBody::Ledger(ops), None, None).await.map(|_| ())
    }

    /// For tests: tell the group where this ledger stands, truthfully or not.
    #[doc(hidden)]
    pub async fn debug_ledger_pull(&self, conv: &str, heads: Vec<OpHash>, tip: Option<OpHash>, tip_lamport: u64) -> Result<()> {
        self.debug_send_app(conv, AppBody::LedgerPull { heads, tip, tip_lamport }, None, None).await.map(|_| ())
    }

    /// For tests: hand the group a whole ledger built by the test.
    #[doc(hidden)]
    pub async fn debug_send_bundle(&self, conv: &str, bundle: JoinBundle) -> Result<()> {
        let id: ConvId = unhex(conv)?;
        let relays = {
            let st = self.inner.st.lock().await;
            st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?.relays()
        };
        let bytes = postcard::to_stdvec(&bundle).expect("serializable");
        let key: [u8; 32] = umbra_crypto::random_bytes();
        let chunks = seal_chunks(&key, &bytes, SMALL_CHUNK);
        let body = AppBody::LedgerBundle { key, chunks: chunks.len() as u32, sha3: umbra_crypto::hash(&[&bytes]) };
        self.flush(chunks.into_iter().map(|env| Out { relays: relays.clone(), env, gossip: false }).collect()).await;
        self.debug_send_app(conv, body, None, None).await.map(|_| ())
    }

    /// For tests: use only these of a community's relays (`None`: all of
    /// them again), as a device on one side of a split would.
    #[doc(hidden)]
    pub async fn debug_partition(&self, conv: &str, only: Option<Vec<String>>) -> Result<()> {
        let id: ConvId = unhex(conv)?;
        let mut st = self.inner.st.lock().await;
        let c = st.convs.get_mut(&id).ok_or(CoreError::NotFound("conversation"))?;
        c.only_relays = only.map(|v| clean_relays(&v));
        self.refresh_subscriptions(&mut st);
        Ok(())
    }

    /// For tests: sign an op on chosen parents at a chosen time, as a
    /// modified client can (to backdate it, or to build on an old state).
    /// The op is returned, not sent.
    #[doc(hidden)]
    pub async fn debug_author_on(&self, conv: &str, parents: Vec<OpHash>, ts: u64, kind: OpKind) -> Result<SignedOp> {
        let id: ConvId = unhex(conv)?;
        let st = self.inner.st.lock().await;
        let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
        let lamport = parents.iter().map(|p| c.ledger.get(p).map_or(0, |o| o.op.lamport)).max().unwrap_or(0) + 1;
        let author = c.persona.sig.verifying_key().clone();
        Ok(umbra_ledger::Op { community: id, parents, lamport, ts, author, kind }.sign(&c.persona.sig))
    }
}
