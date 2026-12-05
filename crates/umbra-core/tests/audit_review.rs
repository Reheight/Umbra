//! Findings of the code review that no clean-room test covers: each test
//! plays a modified client (the hidden `debug_*` hooks, and ops signed by
//! hand from a known recovery phrase) against honest members.
//!
//! A panic starting with "INCONCLUSIVE" means the attack could not be set up
//! (the harness, not the claim, failed).

use std::{
    future::Future,
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant},
};

use umbra_core::{ActionInput, Anonymity, Core, Prefs, Settings};
use umbra_crypto::{
    identity::{ContactCard, Persona, RootSecret},
    kdf::PassphraseParams,
};
use umbra_ledger::{Ledger, Op, OpKind, SignedOp, Snapshot};
use umbra_proto::{AppBody, JoinBundle, RoutingSecret, Wire, period_of};
use umbra_relay::{Relay, RelayConfig, router};

const P: PassphraseParams = PassphraseParams::TEST;

// ---------------------------------------------------------------- harness

/// An in-process relay that also records when anything was posted to it.
struct TestRelay {
    url: String,
    relay: umbra_relay::Shared,
    posts: Arc<StdMutex<Vec<Instant>>>,
}

impl TestRelay {
    fn posts_between(&self, from: Instant, to: Instant) -> usize {
        self.posts.lock().unwrap().iter().filter(|t| **t >= from && **t <= to).count()
    }
}

async fn spawn_relay() -> TestRelay {
    let relay = Relay::new(RelayConfig { pow_bits: 6, ..Default::default() }).unwrap();
    let posts: Arc<StdMutex<Vec<Instant>>> = Arc::new(StdMutex::new(Vec::new()));
    let p2 = posts.clone();
    let app = router(relay.clone()).layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let p = p2.clone();
            async move {
                if req.method() == axum::http::Method::POST && req.uri().path().starts_with("/v1/mbox/") {
                    p.lock().unwrap().push(Instant::now());
                }
                next.run(req).await
            }
        },
    ));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    TestRelay { url: format!("http://{addr}"), relay, posts }
}

fn settings(relay: &str) -> Settings {
    Settings { relays: vec![relay.to_owned()], anonymity: Anonymity::Standard, ..Default::default() }
}

async fn client(dir: &tempfile::TempDir, name: &str, relay: &str) -> Core {
    Core::create_with(&dir.path().join(name), "test-pass", name, settings(relay), Prefs::direct(), P).await.unwrap().0
}

/// A client whose recovery phrase the test knows, so it can sign ops itself.
async fn client_with_root(dir: &tempfile::TempDir, name: &str, relay: &str) -> (Core, RootSecret) {
    let root = RootSecret::generate();
    let c = Core::restore(&dir.path().join(name), "test-pass", &root.mnemonic(), name, settings(relay), Prefs::direct(), P)
        .await
        .unwrap();
    (c, root)
}

async fn eventually<F, Fut>(what: &str, f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    assert!(within(Duration::from_secs(45), f).await, "timed out waiting for: {what}");
}

/// Whether `f` becomes true within `limit`.
async fn within<F, Fut>(limit: Duration, mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if f().await {
            return true;
        }
        if tokio::time::Instant::now() > deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn has(c: &Core, conv: &str, channel: &str, text: &str) -> bool {
    c.messages(conv, channel, None, 200).await.is_ok_and(|m| m.iter().any(|m| m.text == text))
}

async fn active(c: &Core, conv: &str) -> bool {
    c.conversations().await.0.iter().any(|x| x.id == conv && x.status == "active")
}

async fn my_id(c: &Core, conv: &str) -> String {
    c.community(conv).await.unwrap().my_id
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

fn h32(s: &str) -> [u8; 32] {
    umbra_core::unhex::<32>(s).unwrap()
}

/// An upgraded (v4) community: `owner` founds it and `others` join.
/// Returns (conv, general).
async fn found(owner: &Core, others: &[&Core]) -> (String, String) {
    let conv = owner.create_community("Night Owls").await.unwrap();
    let general = owner.community(&conv).await.unwrap().channels.iter().find(|c| c.name == "general").unwrap().id.clone();
    let link = owner.create_invite(&conv, 50, 24).await.unwrap();
    for c in others {
        c.join(&link).await.unwrap();
        eventually("joined", || async { active(c, &conv).await }).await;
    }
    let n = others.len() + 1;
    for c in std::iter::once(owner).chain(others.iter().copied()) {
        eventually("everyone sees everyone", || async { c.community(&conv).await.is_ok_and(|x| x.members.len() == n) }).await;
    }
    owner.upgrade_community(&conv).await.unwrap();
    for c in others {
        eventually("upgraded", || async { c.community(&conv).await.unwrap().proto == umbra_ledger::PROTO_MAX }).await;
    }
    (conv, general)
}

/// `from` sends `text` and waits until every one of `to` has it.
async fn says(from: &Core, to: &[&Core], conv: &str, channel: &str, text: &str) {
    from.send_message(conv, channel, text, None).await.unwrap();
    for c in to {
        eventually(text, || async { has(c, conv, channel, text).await }).await;
    }
}

/// Everything `from` sent before has been processed by `to` once this returns.
async fn flush(from: &Core, to: &[&Core], conv: &str, channel: &str) {
    let probe = format!("probe-{}", hex::encode(umbra_crypto::random_bytes::<8>()));
    says(from, to, conv, channel, &probe).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
}

/// The persona `c` (whose root is `root`) uses in `conv`.
async fn persona_in(c: &Core, root: &RootSecret, conv: &str) -> Persona {
    let id = my_id(c, conv).await;
    let conv_b = h32(conv);
    [root.community_persona(&conv_b, false), root.community_persona(&conv_b, true), root.home_persona()]
        .into_iter()
        .find(|p| hex::encode(p.sig.verifying_key().id()) == id)
        .expect("INCONCLUSIVE: cannot work out which persona this client uses here")
}

/// `c`'s copy of a ledger, rebuilt from what it holds.
async fn ledger_of(c: &Core, conv: &str) -> (Ledger, Vec<SignedOp>) {
    let conv_b = h32(conv);
    let (snap, mut ops) = c.debug_ledger(conv).await.unwrap();
    ops.sort_by_key(|o| o.op.lamport);
    let mut l = match snap {
        Some(s) => Ledger::from_snapshot(conv_b, s.spine[0].hash(), s, true).expect("INCONCLUSIVE: own snapshot"),
        None => {
            let g = ops.iter().find(|o| matches!(o.op.kind, OpKind::Genesis { .. })).expect("INCONCLUSIVE: no genesis");
            Ledger::new(conv_b, g.hash())
        }
    };
    for op in &ops {
        let _ = l.insert(op.clone());
    }
    (l, ops)
}

// ================================================================= B-01

/// A former owner signs a spine that leaves out their handover of ownership,
/// ending in a checkpoint of a made-up state far in the future, and points
/// the group at it. Every member must keep the real owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b01_former_owner_cannot_roll_back_with_forged_snapshot() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, root) = client_with_root(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let carol = client(&dir, "carol", &r.url).await;
    let (conv, general) = found(&alice, &[&bob, &carol]).await;
    let alice_id = my_id(&alice, &conv).await;
    let bob_id = my_id(&bob, &conv).await;
    alice.act(&conv, ActionInput::TransferOwnership { to: bob_id.clone() }).await.unwrap();
    for c in [&alice, &bob, &carol] {
        eventually("bob owns the community", || async { c.community(&conv).await.unwrap().owner == bob_id }).await;
    }

    // Alice's forged snapshot: genesis, upgrade, then her own checkpoint of
    // a state in which she still owns the community.
    let persona = persona_in(&alice, &root, &conv).await;
    let conv_b = h32(&conv);
    let (ledger, ops) = ledger_of(&alice, &conv).await;
    let spine: Vec<SignedOp> = match ledger.snapshot() {
        Some(s) => s.spine,
        None => ops.iter().filter(|o| matches!(o.op.kind, OpKind::Genesis { .. } | OpKind::Upgrade { .. })).cloned().collect(),
    };
    let mut spine: Vec<SignedOp> =
        spine.into_iter().filter(|o| matches!(o.op.kind, OpKind::Genesis { .. } | OpKind::Upgrade { .. })).collect();
    assert_eq!(spine.len(), 2, "INCONCLUSIVE: expected the genesis and the upgrade on the spine");
    let mut state = ledger.state().expect("INCONCLUSIVE: no state").clone();
    state.owner = h32(&alice_id);
    let upgrade = spine[1].hash();
    let checkpoint = Op {
        community: conv_b,
        parents: vec![upgrade],
        lamport: 1_000_000,
        ts: now(),
        author: persona.sig.verifying_key().clone(),
        kind: OpKind::Checkpoint { prev: upgrade, state_hash: state.digest() },
    }
    .sign(&persona.sig);
    spine.push(checkpoint);
    let snap = Snapshot { spine: spine.clone(), state };
    assert!(
        Ledger::from_snapshot(conv_b, spine[0].hash(), snap.clone(), true).is_ok_and(|l| l.state().unwrap().owner == h32(&alice_id)),
        "INCONCLUSIVE: the forged snapshot does not verify on its own"
    );

    // Put it on the relay in chunks and point the group at it.
    let bundle = postcard::to_stdvec(&JoinBundle { snapshot: Some(snap), ops: vec![], tree: vec![] }).unwrap();
    let key: [u8; 32] = umbra_crypto::random_bytes();
    let rs = RoutingSecret::derive(&key, "file");
    let pieces: Vec<&[u8]> = bundle.chunks(256 * 1024 - 64).collect();
    for (i, c) in pieces.iter().enumerate() {
        let env = rs.seal(i as u64, &Wire::Chunk(c.to_vec()));
        r.relay.store(env.mailbox, env.blob).unwrap();
    }
    let body = AppBody::LedgerBundle { key, chunks: pieces.len() as u32, sha3: umbra_crypto::hash(&[&bundle]) };
    alice.debug_send_app(&conv, body, None, None).await.unwrap();
    flush(&alice, &[&bob, &carol], &conv, &general).await;
    let taken = within(Duration::from_secs(10), || async {
        carol.community(&conv).await.unwrap().owner != bob_id || bob.community(&conv).await.unwrap().owner != bob_id
    })
    .await;
    for (name, c) in [("bob", &bob), ("carol", &carol)] {
        let owner = c.community(&conv).await.unwrap().owner;
        assert_eq!(owner, bob_id, "{name} took over a former owner's forged snapshot (owner is now {owner}; seen: {taken})");
    }
}

// ================================================================= B-05

/// A DM's other party writes a third person into the DM's ledger. Messaging
/// or befriending that person must not land in this DM.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b05_dm_with_someone_written_in_is_not_reused_for_them() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (mallory, root) = client_with_root(&dir, "mallory", &r.url).await;
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, _general) = found(&alice, &[&bob, &mallory]).await;
    let bob_id = my_id(&bob, &conv).await;

    // Mallory and Alice talk in a DM.
    let dm = mallory.start_dm(&alice.profile().await.card, "hi").await.unwrap();
    eventually("request arrives", || async { !alice.conversations().await.2.is_empty() }).await;
    let req = alice.conversations().await.2.remove(0);
    alice.accept_dm(&req.id).await.unwrap();
    for c in [&alice, &mallory] {
        eventually("both in the DM", || async { c.conversations().await.0.iter().any(|s| s.id == dm && s.status == "active" && s.peer.is_some()) }).await;
    }
    let mallory_dm_id = my_id(&mallory, &dm).await;

    // Bob's keys: his community persona from the community's ledger, his
    // home persona from his card.
    let (_, community_ops) = ledger_of(&mallory, &conv).await;
    let bob_vk = community_ops
        .iter()
        .find(|o| hex::encode(o.author_id()) == bob_id)
        .map(|o| o.op.author.clone())
        .or_else(|| {
            community_ops.iter().find_map(|o| match &o.op.kind {
                OpKind::Join { member, .. } | OpKind::Admit { member, .. } if hex::encode(member.id()) == bob_id => Some(member.clone()),
                _ => None,
            })
        })
        .expect("INCONCLUSIVE: bob's key is not in the community ledger");
    let bob_card = bob.profile().await.card;
    let bob_home = ContactCard::decode(&bob_card).unwrap().body.vk;

    // Mallory writes both into the DM's ledger.
    let persona = persona_in(&mallory, &root, &dm).await;
    let (mut l, _) = ledger_of(&mallory, &dm).await;
    let invite: [u8; 16] = umbra_crypto::random_bytes();
    let (a, _) = l.author(&persona.sig, OpKind::CreateInvite { id: invite, secret: [7; 32], max_uses: 5, expires_ts: now() + 3_600_000 }, now());
    let (b, _) = l.author(&persona.sig, OpKind::Join { member: bob_vk, display_name: "bob".into(), invite }, now());
    let (c, _) = l.author(&persona.sig, OpKind::Join { member: bob_home, display_name: "bob".into(), invite }, now());
    mallory.debug_send_app(&dm, AppBody::Ledger(vec![a, b, c]), None, None).await.unwrap();
    let written = within(Duration::from_secs(20), || async { alice.community(&dm).await.is_ok_and(|c| c.members.len() > 2) }).await;
    eprintln!("b05: third party written into alice's copy of the DM: {written}");

    // Alice messages Bob from the community, and befriends him by card.
    let to_bob = alice.message_member(&conv, &bob_id, false, "hello bob").await.unwrap();
    assert_ne!(to_bob, dm, "a message to bob went into mallory's DM, because mallory wrote bob into it");
    let friend = alice.add_friend(&bob_card).await.unwrap();
    assert_ne!(friend, dm, "a friend request to bob went into mallory's DM, because mallory wrote bob into it");
    let peer = alice.conversations().await.0.into_iter().find(|s| s.id == dm).and_then(|s| s.peer);
    assert_eq!(peer.as_deref(), Some(mallory_dm_id.as_str()), "the DM shows someone other than the person it was opened with");
}

// ================================================================= B-06

/// One member asking for "everything" over and over must not make every
/// other member send its whole ledger each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b06_ledger_sync_does_not_make_everyone_resend_the_ledger() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let carol = client(&dir, "carol", &r.url).await;
    let mallory = client(&dir, "mallory", &r.url).await;
    let (conv, general) = found(&alice, &[&bob, &carol, &mallory]).await;
    flush(&alice, &[&bob, &carol, &mallory], &conv, &general).await;
    tokio::time::sleep(Duration::from_secs(3)).await;

    const ASKS: usize = 10;
    let from = Instant::now();
    for _ in 0..ASKS {
        mallory.debug_send_app(&conv, AppBody::LedgerSync { heads: vec![] }, None, None).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(8)).await;
    let posts = r.posts_between(from, Instant::now());
    let answers = posts.saturating_sub(ASKS);
    eprintln!("b06: {posts} posts after {ASKS} asks");
    assert!(answers < ASKS, "{ASKS} empty LedgerSync messages from one member drew {answers} posts from the others");
}

// ================================================================= B-07

/// A member plants a routing secret for next period before being kicked.
/// After the kick, everyone must use the remover's new secret, not theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b07_planted_future_routing_secret_dropped_after_removal() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let mallory = client(&dir, "mallory", &r.url).await;
    let (conv, general) = found(&alice, &[&bob, &mallory]).await;
    let mallory_id = my_id(&mallory, &conv).await;
    let next = period_of(now()) + 1;
    let planted = AppBody::RotateRouting { secret: umbra_crypto::random_bytes(), from_period: next };
    mallory.debug_send_app(&conv, planted, None, None).await.unwrap();
    flush(&mallory, &[&alice, &bob], &conv, &general).await;
    assert!(
        bob.debug_group(&conv).await.unwrap().routing_from.contains(&next),
        "INCONCLUSIVE: the planted secret was not taken in before the removal"
    );

    alice.act(&conv, ActionInput::Kick { member: mallory_id.clone(), reason: String::new() }).await.unwrap();
    for c in [&alice, &bob] {
        eventually("mallory is gone", || async { !c.community(&conv).await.unwrap().members.iter().any(|m| m.id == mallory_id) }).await;
    }
    eventually("mallory is out of the group", || async { bob.debug_group(&conv).await.is_ok_and(|g| g.members == 2) }).await;
    // The remover's new secret went out before this.
    flush(&alice, &[&bob], &conv, &general).await;
    for (name, c) in [("alice", &alice), ("bob", &bob)] {
        let from = c.debug_group(&conv).await.unwrap().routing_from;
        assert!(!from.contains(&next), "{name} still holds the secret mallory planted for period {next}: {from:?}");
    }
    says(&alice, &[&bob], &conv, &general, "after the kick").await;
}

// ================================================================= C-DM-03 (encrypted group)

/// One party of a DM forces a third person's device into the DM's encrypted
/// group with no ledger decision. The other party takes it out again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dm_03_forced_third_leaf_removed_from_dm_group() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let carol = client(&dir, "carol", &r.url).await;
    let dm = alice.start_dm(&bob.profile().await.card, "hi").await.unwrap();
    eventually("request arrives", || async { !bob.conversations().await.2.is_empty() }).await;
    let req = bob.conversations().await.2.remove(0);
    bob.accept_dm(&req.id).await.unwrap();
    for c in [&alice, &bob] {
        eventually("both in the DM", || async {
            c.conversations().await.0.iter().any(|s| s.id == dm && s.status == "active" && s.peer.is_some())
        })
        .await;
    }
    eventually("two in the group", || async { bob.debug_group(&dm).await.is_ok_and(|g| g.members == 2) }).await;
    let epoch = bob.debug_group(&dm).await.unwrap().epoch;
    let kp = carol.debug_key_package(&dm).await.unwrap();
    alice.debug_force_add(&dm, kp).await.unwrap();
    let changed = within(Duration::from_secs(30), || async { bob.debug_group(&dm).await.is_ok_and(|g| g.epoch > epoch) }).await;
    assert!(changed, "INCONCLUSIVE: the forced add never reached bob's copy of the group");
    let removed = within(Duration::from_secs(60), || async { bob.debug_group(&dm).await.is_ok_and(|g| g.members == 2) }).await;
    assert!(removed, "a third member's leaf forced into a DM's encrypted group is still there after 60 s");
    assert!(active(&bob, &dm).await, "bob lost the DM");
}

/// A-06: a backup carries the root secret, so an unlocked session alone
/// (a walk-up attacker, or script in the webview) must not be able to take
/// one away under a passphrase of its own choosing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a06_backup_export_needs_the_current_passphrase() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let refused = alice.export_backup("not-the-passphrase", None, "attacker-pass", true, P).await;
    assert!(refused.is_err(), "a backup was exported without the current passphrase");
    let ok = alice.export_backup("test-pass", None, "my-backup-pass", true, P).await;
    assert!(ok.is_ok(), "the right passphrase must still export: {:?}", ok.err());
    alice.shutdown();
}
