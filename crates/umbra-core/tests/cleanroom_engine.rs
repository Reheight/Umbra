//! Clean-room audit, attack team 1: black-box tests of the engine-level
//! claims in `audit/SPEC_CLAIMS.md` (C-DM, C-MSG, C-DEV, C-CALL, the
//! multi-profile C-LEDGER claims, C-NET-02/03 and C-SHELL-11).
//!
//! Each test is named after the claim it checks. It passes when the claim
//! holds and fails when the system breaks it. The attacker is played with the
//! hidden `debug_*` hooks on `Core`, with ops signed by hand from a known
//! recovery phrase (a modified client knows its own keys), and with a relay
//! that records and replays what it carries (a malicious relay).
//!
//! A panic starting with "INCONCLUSIVE" means the attack could not be set up
//! (the harness, not the claim, failed).

use std::{
    collections::HashSet,
    future::Future,
    path::Path,
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant},
};

use umbra_core::{ActionInput, Anonymity, CallSignalDto, Core, CoreEvent, DmRequestDto, Prefs, Settings};
use umbra_crypto::{
    identity::{ContactCard, Persona, RootSecret},
    kdf::PassphraseParams,
};
use umbra_ledger::{Action, Op, OpKind, Perms, SignedOp};
use umbra_proto::{AppBody, Attachment, CallKind, CallSignal, DmInvitePayload, Invite, Proof};
use umbra_relay::{Relay, RelayConfig, router};

const P: PassphraseParams = PassphraseParams::TEST;
const VIEW: u64 = 1 << 13;
const SEND: u64 = 1 << 0;
const MANAGE_COMMUNITY: u64 = 1 << 10;

// ---------------------------------------------------------------- harness

/// An in-process relay that also records which mailboxes were posted to, so
/// the test can play a malicious relay that replays what it carried.
struct TestRelay {
    url: String,
    relay: umbra_relay::Shared,
    posts: Arc<StdMutex<Vec<(String, Instant)>>>,
}

impl TestRelay {
    fn mailboxes_between(&self, from: Instant, to: Instant) -> HashSet<String> {
        self.posts.lock().unwrap().iter().filter(|(_, t)| *t >= from && *t <= to).map(|(m, _)| m.clone()).collect()
    }

    fn posts_to_between(&self, mbs: &HashSet<String>, from: Instant, to: Instant) -> usize {
        self.posts.lock().unwrap().iter().filter(|(m, t)| *t >= from && *t <= to && mbs.contains(m)).count()
    }

    /// Malicious relay: deliver every blob it holds in `mbs` again, as new.
    fn replay(&self, mbs: &HashSet<String>) -> usize {
        let mut n = 0;
        for mb in mbs {
            let Ok(raw) = hex::decode(mb) else { continue };
            let Ok(m) = <[u8; 32]>::try_from(raw.as_slice()) else { continue };
            let req = umbra_proto::relay_api::FetchRequest { wants: vec![(m, 0)], limit: 2000 };
            let Ok(resp) = self.relay.fetch(&req) else { continue };
            for b in resp.blobs {
                let env = umbra_crypto::hash(&[&m[..], &b.blob[..]]);
                let _ = self.relay.takedown(&env);
                if let Ok((_, true)) = self.relay.store(m, b.blob) {
                    n += 1;
                }
            }
        }
        n
    }
}

async fn spawn_relay() -> TestRelay {
    let relay = Relay::new(RelayConfig { pow_bits: 6, ..Default::default() }).unwrap();
    let posts: Arc<StdMutex<Vec<(String, Instant)>>> = Arc::new(StdMutex::new(Vec::new()));
    let p2 = posts.clone();
    let app = router(relay.clone()).layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let p = p2.clone();
            async move {
                if req.method() == axum::http::Method::POST
                    && let Some(mb) = req.uri().path().strip_prefix("/v1/mbox/")
                {
                    p.lock().unwrap().push((mb.to_string(), Instant::now()));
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

/// A client whose recovery phrase the test knows: a modified client knows
/// its own keys, so it can sign whatever ops it likes.
async fn client_with_root(dir: &tempfile::TempDir, name: &str, relay: &str) -> (Core, RootSecret) {
    let root = RootSecret::generate();
    let phrase = root.mnemonic();
    let c = Core::restore(&dir.path().join(name), "test-pass", &phrase, name, settings(relay), Prefs::direct(), P).await.unwrap();
    (c, root)
}

async fn eventually<F, Fut>(what: &str, f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    eventually_for(what, Duration::from_secs(45), f).await
}

async fn eventually_for<F, Fut>(what: &str, limit: Duration, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if f().await {
            return;
        }
        if tokio::time::Instant::now() > deadline {
            panic!("timed out waiting for: {what}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Whether `f` becomes true within `limit` (no panic).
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

async fn texts(c: &Core, conv: &str, channel: &str) -> Vec<String> {
    c.messages(conv, channel, None, 200).await.map(|m| m.into_iter().map(|m| m.text).collect()).unwrap_or_default()
}

async fn has(c: &Core, conv: &str, channel: &str, text: &str) -> bool {
    texts(c, conv, channel).await.iter().any(|t| t == text)
}

async fn active(c: &Core, conv: &str) -> bool {
    c.conversations().await.0.iter().any(|x| x.id == conv && x.status == "active")
}

async fn my_id(c: &Core, conv: &str) -> String {
    c.community(conv).await.unwrap().my_id
}

async fn channel_id(c: &Core, conv: &str, name: &str) -> String {
    c.community(conv).await.unwrap().channels.iter().find(|ch| ch.name == name).unwrap().id.clone()
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

fn h16(s: &str) -> [u8; 16] {
    umbra_core::unhex::<16>(s).unwrap()
}

fn h32(s: &str) -> [u8; 32] {
    umbra_core::unhex::<32>(s).unwrap()
}

fn rand_hex16() -> String {
    hex::encode(umbra_crypto::random_bytes::<16>())
}

/// Every event `c` emits from now on.
fn events(c: &Core) -> Arc<StdMutex<Vec<CoreEvent>>> {
    let seen = Arc::new(StdMutex::new(Vec::new()));
    let mut rx = c.subscribe();
    let out = seen.clone();
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(e) => out.lock().unwrap().push(e),
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                Err(_) => {}
            }
        }
    });
    seen
}

fn call_events(ev: &Arc<StdMutex<Vec<CoreEvent>>>) -> Vec<(String, CallSignalDto)> {
    ev.lock()
        .unwrap()
        .iter()
        .filter_map(|e| match e {
            CoreEvent::Call { from, signal, .. } => Some((from.clone(), signal.clone())),
            _ => None,
        })
        .collect()
}

/// An upgraded (v4) community: `owner` founds it and `others` join.
/// Returns (conv, general, link).
async fn found(owner: &Core, others: &[&Core]) -> (String, String, String) {
    let conv = owner.create_community("Night Owls").await.unwrap();
    let general = channel_id(owner, &conv, "general").await;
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
    (conv, general, link)
}

/// `from` sends `text` and waits until every one of `to` has it.
async fn says(from: &Core, to: &[&Core], conv: &str, channel: &str, text: &str) {
    from.send_message(conv, channel, text, None).await.unwrap();
    for c in to {
        eventually(text, || async { has(c, conv, channel, text).await }).await;
    }
}

async fn set_policy(owner: &Core, peers: &[&Core], conv: &str, f: impl Fn(&mut umbra_core::PolicyDto)) {
    let mut p = owner.community(conv).await.unwrap().policy;
    f(&mut p);
    let want = serde_json::to_string(&p).unwrap();
    owner.act(conv, ActionInput::SetStoragePolicy { policy: p }).await.unwrap();
    for c in peers {
        eventually("policy arrives", || async {
            serde_json::to_string(&c.community(conv).await.unwrap().policy).unwrap() == want
        })
        .await;
    }
}

/// Make `channel` private: @everyone loses VIEW_CHANNEL there.
async fn make_private(owner: &Core, conv: &str, channel: &str) {
    owner
        .act(
            conv,
            ActionInput::SetOverwrite {
                scope: "channel".into(),
                scope_id: channel.into(),
                target: "role".into(),
                target_id: hex::encode([0u8; 16]),
                allow: 0,
                deny: VIEW,
            },
        )
        .await
        .unwrap();
    eventually("channel is private", || async {
        owner.community(conv).await.unwrap().channels.iter().any(|c| c.id == channel && c.private)
    })
    .await;
}

async fn new_channel(owner: &Core, peers: &[&Core], conv: &str, name: &str, kind: &str) -> String {
    owner
        .act(conv, ActionInput::CreateChannel { name: name.into(), kind: kind.into(), topic: String::new(), category: None })
        .await
        .unwrap();
    eventually("channel created", || async { owner.community(conv).await.unwrap().channels.iter().any(|c| c.name == name) }).await;
    let id = channel_id(owner, conv, name).await;
    for c in peers {
        eventually("peer sees channel", || async { c.community(conv).await.unwrap().channels.iter().any(|c| c.id == id) }).await;
    }
    id
}

fn chat(channel: &str, text: &str) -> AppBody {
    AppBody::Chat { channel: h16(channel), text: text.into(), reply_to: None, attachments: vec![] }
}

// ---------------------------------------------------------------- forging

/// What a modified client needs to sign ops the honest client would refuse.
struct Forge {
    persona: Persona,
    conv: [u8; 32],
    parent: [u8; 32],
    parent_ts: u64,
    lamport: u64,
}

impl Forge {
    fn op(&self, kind: OpKind) -> SignedOp {
        self.op_at(kind, now().max(self.parent_ts))
    }

    fn op_at(&self, kind: OpKind, ts: u64) -> SignedOp {
        Op {
            community: self.conv,
            parents: vec![self.parent],
            lamport: self.lamport,
            ts,
            author: self.persona.sig.verifying_key().clone(),
            kind,
        }
        .sign(&self.persona.sig)
    }
}

async fn send_ops(c: &Core, conv: &str, ops: Vec<SignedOp>) {
    c.debug_send_app(conv, AppBody::Ledger(ops), None, None).await.unwrap();
}

/// Set up forging for `attacker` (whose root is `root`): find a recent op
/// via `owner`'s audit log, then prove the technique with a control op that
/// the attacker may legitimately make and that `observer` must accept.
/// `owner_attacker`: the attacker is the owner (control: a rename), otherwise
/// a plain member (control: their own display name).
async fn establish_forge(attacker: &Core, root: &RootSecret, owner: &Core, observer: &Core, conv: &str, owner_attacker: bool) -> Forge {
    let base = format!("base-{}", &rand_hex16()[..6]);
    owner.act(conv, ActionInput::Rename { name: base.clone() }).await.unwrap();
    eventually("observer sees the base rename", || async { observer.community(conv).await.unwrap().name == base }).await;
    let entry = owner
        .community(conv)
        .await
        .unwrap()
        .mod_log
        .into_iter()
        .find(|e| e.summary.contains(&base))
        .expect("INCONCLUSIVE: the rename is not in the audit log");
    let conv_b = h32(conv);
    let persona = root.community_persona(&conv_b, false);
    let attacker_id = my_id(attacker, conv).await;
    assert_eq!(hex::encode(persona.sig.verifying_key().id()), attacker_id, "INCONCLUSIVE: persona derivation differs");
    let ledger_ops = owner.community(conv).await.unwrap().ledger_ops as u64;
    let mut f = Forge { persona, conv: conv_b, parent: h32(&entry.op), parent_ts: entry.ts, lamport: 0 };
    let tag = rand_hex16()[..6].to_string();
    // The lamport an op must carry is not visible through the API: send
    // sibling controls over a small range and keep the one that is accepted.
    let mut controls = Vec::new();
    for l in ledger_ops.saturating_sub(3)..ledger_ops + 4 {
        f.lamport = l;
        let name = format!("ctl-{tag}-{l}");
        let op = if owner_attacker {
            f.op(OpKind::Act(Action::Rename { name: name.clone() }))
        } else {
            f.op(OpKind::SetProfile { display_name: name.clone() })
        };
        controls.push((l, name, op.clone()));
        send_ops(attacker, conv, vec![op]).await;
    }
    let mut accepted = None;
    let _ = within(Duration::from_secs(30), || async {
        let c = observer.community(conv).await.unwrap();
        let shown = if owner_attacker {
            c.name.clone()
        } else {
            c.members.iter().find(|m| m.id == attacker_id).map(|m| m.display_name.clone()).unwrap_or_default()
        };
        controls.iter().any(|(_, n, _)| *n == shown)
    })
    .await;
    let c = observer.community(conv).await.unwrap();
    let shown = if owner_attacker {
        c.name.clone()
    } else {
        c.members.iter().find(|m| m.id == attacker_id).map(|m| m.display_name.clone()).unwrap_or_default()
    };
    for (l, n, op) in &controls {
        if *n == shown {
            accepted = Some((*l, op.clone()));
        }
    }
    let (l, control) = accepted.expect("INCONCLUSIVE: a correctly signed control op forged by hand was not accepted; forging technique does not reach the ledger");
    f.lamport = l;
    f.parent = control.hash();
    f.parent_ts = control.op.ts;
    f.lamport += 1;
    f
}

/// Send `probe` from `from` and wait until `to` has it: everything `from`
/// sent before has been processed (or dropped) by then.
async fn flush(from: &Core, to: &[&Core], conv: &str, channel: &str) {
    let probe = format!("probe-{}", rand_hex16());
    says(from, to, conv, channel, &probe).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
}

fn png(seed: u8, len: usize) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    v.extend((0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)));
    v
}

// ---------------------------------------------------------------- DMs

async fn requests_from(c: &Core, name: &str) -> Vec<DmRequestDto> {
    c.conversations().await.2.into_iter().filter(|r| r.from_name == name).collect()
}

async fn friend_state(c: &Core, dm: &str) -> Option<&'static str> {
    c.conversations().await.0.into_iter().find(|s| s.id == dm).and_then(|s| s.friend)
}

async fn in_dm_together(a: &Core, b: &Core, dm: &str) {
    for c in [a, b] {
        eventually("both in the DM", || async {
            c.conversations().await.0.iter().any(|s| s.id == dm && s.peer.is_some() && s.status == "active")
        })
        .await;
    }
}

/// `a` asks `b` (a plain message request, or a friend request), `b` accepts.
async fn dm_pair(a: &Core, a_name: &str, b: &Core, friend: bool) -> String {
    let card = b.profile().await.card;
    let dm = if friend { a.add_friend(&card).await.unwrap() } else { a.start_dm(&card, "hello").await.unwrap() };
    eventually("request arrives", || async { !requests_from(b, a_name).await.is_empty() }).await;
    let req = requests_from(b, a_name).await.remove(0);
    b.accept_dm(&req.id).await.unwrap();
    in_dm_together(a, b, &dm).await;
    dm
}

async fn dm_channel(c: &Core, dm: &str) -> String {
    c.community(dm).await.unwrap().channels[0].id.clone()
}

// ================================================================= C-MSG

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_msg_01_message_with_bad_device_signature_is_dropped() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let mallory = client(&dir, "mallory", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, general, _) = found(&alice, &[&mallory, &bob]).await;

    // A Proved body whose proof is garbage and names a leaf that is not the
    // sender's (it could be anyone's).
    let forged = AppBody::Proved {
        proof: Proof { leaf: umbra_crypto::random_bytes(), seq: 1, sig: vec![0u8; 64] },
        body: Box::new(chat(&general, "forged-proved-text")),
    };
    mallory.debug_send_app(&conv, forged, None, None).await.unwrap();
    // Truncated but otherwise plausible signature.
    let forged2 = AppBody::Proved {
        proof: Proof { leaf: umbra_crypto::random_bytes(), seq: 2, sig: vec![] },
        body: Box::new(chat(&general, "forged-proved-empty-sig")),
    };
    mallory.debug_send_app(&conv, forged2, None, None).await.unwrap();
    flush(&mallory, &[&bob, &alice], &conv, &general).await;
    for c in [&bob, &alice] {
        let t = texts(c, &conv, &general).await;
        assert!(!t.iter().any(|t| t == "forged-proved-text"), "a message whose device signature is garbage was shown: {t:?}");
        assert!(!t.iter().any(|t| t == "forged-proved-empty-sig"), "a message with an empty device signature was shown: {t:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_msg_02_only_author_edits_or_retracts() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let mallory = client(&dir, "mallory", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, general, _) = found(&alice, &[&mallory, &bob]).await;
    says(&alice, &[&mallory, &bob], &conv, &general, "alice-original").await;
    let id = alice.messages(&conv, &general, None, 50).await.unwrap().into_iter().find(|m| m.text == "alice-original").unwrap().id;

    mallory
        .debug_send_app(&conv, AppBody::Edit { channel: h16(&general), target: h16(&id), text: "edited-by-mallory".into() }, None, None)
        .await
        .unwrap();
    flush(&mallory, &[&bob], &conv, &general).await;
    mallory.debug_send_app(&conv, AppBody::Retract { channel: h16(&general), target: h16(&id) }, None, None).await.unwrap();
    flush(&mallory, &[&bob], &conv, &general).await;

    for c in [&bob, &alice] {
        let m = c.messages(&conv, &general, None, 50).await.unwrap().into_iter().find(|m| m.id == id);
        let m = m.expect("alice's message vanished after someone else's retraction");
        assert_eq!(m.text, "alice-original", "someone else's edit was applied");
        assert!(m.edited.is_none(), "someone else's edit marked the message edited");
        assert!(!m.retracted, "someone else's retraction was applied");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_msg_03_extreme_lamport_and_ts_do_not_pin_messages() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let mallory = client(&dir, "mallory", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, general, _) = found(&alice, &[&mallory, &bob]).await;
    says(&alice, &[&bob], &conv, &general, "order-first").await;
    mallory.debug_send_app(&conv, chat(&general, "pinned-forever"), Some(u64::MAX), Some(u64::MAX)).await.unwrap();
    flush(&mallory, &[&bob], &conv, &general).await;
    let sent_at = now();
    says(&alice, &[&bob], &conv, &general, "order-later").await;
    says(&bob, &[&alice], &conv, &general, "order-latest-bob").await;

    for c in [&bob, &alice] {
        let msgs = c.messages(&conv, &general, None, 200).await.unwrap();
        let pos = |t: &str| msgs.iter().position(|m| m.text == t);
        let (first, later, latest) = (pos("order-first").unwrap(), pos("order-later").unwrap(), pos("order-latest-bob").unwrap());
        let asc = first < later;
        if let Some(f) = pos("pinned-forever") {
            let m = &msgs[f];
            assert!(m.ts <= sent_at + 3_600_000, "a claimed far-future ts was kept as is: ts={}", m.ts);
            if asc {
                assert!(f < later && f < latest, "the message with lamport=ts=u64::MAX sorts after later messages: {:?}", msgs.iter().map(|m| &m.text).collect::<Vec<_>>());
            } else {
                assert!(f > later && f > latest, "the message with lamport=ts=u64::MAX sorts after later messages: {:?}", msgs.iter().map(|m| &m.text).collect::<Vec<_>>());
            }
        }
        assert!(if asc { later < latest } else { later > latest }, "ordering of later honest messages broke");
    }
}

/// Community of alice (owner), mallory, bob for the C-MSG-04 variants.
async fn trio(dir: &tempfile::TempDir, r: &TestRelay) -> (Core, Core, Core, String, String) {
    let alice = client(dir, "alice", &r.url).await;
    let mallory = client(dir, "mallory", &r.url).await;
    let bob = client(dir, "bob", &r.url).await;
    let (conv, general, _) = found(&alice, &[&mallory, &bob]).await;
    (alice, mallory, bob, conv, general)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_msg_04a_timed_out_member_messages_dropped() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, mallory, bob, conv, general) = trio(&dir, &r).await;
    let mid = my_id(&mallory, &conv).await;
    alice.act(&conv, ActionInput::Timeout { member: mid.clone(), seconds: 600, reason: String::new() }).await.unwrap();
    for c in [&bob, &mallory] {
        eventually("timeout arrives", || async {
            c.community(&conv).await.unwrap().members.iter().any(|m| m.id == mid && m.timeout_until > now())
        })
        .await;
    }
    mallory.debug_send_app(&conv, chat(&general, "while-timed-out"), None, None).await.unwrap();
    flush(&alice, &[&bob], &conv, &general).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    for c in [&bob, &alice] {
        assert!(!has(c, &conv, &general, "while-timed-out").await, "a timed-out member's forged message was accepted");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_msg_04b_member_without_send_permission_dropped() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, mallory, bob, conv, general) = trio(&dir, &r).await;
    let mid = my_id(&mallory, &conv).await;
    alice
        .act(
            &conv,
            ActionInput::SetOverwrite {
                scope: "channel".into(),
                scope_id: general.clone(),
                target: "member".into(),
                target_id: mid.clone(),
                allow: 0,
                deny: SEND,
            },
        )
        .await
        .unwrap();
    for c in [&bob, &mallory] {
        eventually("overwrite arrives", || async {
            c.community(&conv).await.unwrap().channels.iter().any(|ch| ch.id == general && ch.overwrites.iter().any(|o| o.id == mid && o.deny & SEND != 0))
        })
        .await;
    }
    mallory.debug_send_app(&conv, chat(&general, "no-send-permission"), None, None).await.unwrap();
    flush(&alice, &[&bob], &conv, &general).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    for c in [&bob, &alice] {
        assert!(!has(c, &conv, &general, "no-send-permission").await, "a message from a member denied SEND_MESSAGES was accepted");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_msg_04c_slowmode_enforced_on_receipt() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, mallory, bob, conv, general) = trio(&dir, &r).await;
    alice.act(&conv, ActionInput::SetSlowmode { channel: general.clone(), secs: 3600 }).await.unwrap();
    for c in [&bob, &mallory] {
        eventually("slowmode arrives", || async {
            c.community(&conv).await.unwrap().channels.iter().any(|ch| ch.id == general && ch.slowmode == 3600)
        })
        .await;
    }
    mallory.debug_send_app(&conv, chat(&general, "slow-1"), None, None).await.unwrap();
    mallory.debug_send_app(&conv, chat(&general, "slow-2"), None, None).await.unwrap();
    mallory.debug_send_app(&conv, chat(&general, "slow-3"), None, None).await.unwrap();
    flush(&alice, &[&bob], &conv, &general).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    for c in [&bob, &alice] {
        let t = texts(c, &conv, &general).await;
        let n = t.iter().filter(|t| t.starts_with("slow-")).count();
        assert!(n <= 1, "three messages within a 3600 s slowmode were all accepted ({n} shown): {t:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_msg_04d_attachments_dropped_when_policy_forbids() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, mallory, bob, conv, general) = trio(&dir, &r).await;
    set_policy(&alice, &[&bob, &mallory], &conv, |p| p.attachments = false).await;
    let att = Attachment {
        name: "payload.bin".into(),
        mime: "application/octet-stream".into(),
        size: 3,
        key: [7; 32],
        chunks: 1,
        sha3: [0; 32],
    };
    mallory
        .debug_send_app(
            &conv,
            AppBody::Chat { channel: h16(&general), text: "with-attachment".into(), reply_to: None, attachments: vec![att] },
            None,
            None,
        )
        .await
        .unwrap();
    flush(&alice, &[&bob], &conv, &general).await;
    for c in [&bob, &alice] {
        let m = c.messages(&conv, &general, None, 100).await.unwrap().into_iter().find(|m| m.text == "with-attachment");
        if let Some(m) = m {
            assert!(m.attachments.is_empty(), "an attachment was accepted while the community policy forbids attachments");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_msg_04e_reactions_dropped_when_disabled() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, mallory, bob, conv, general) = trio(&dir, &r).await;
    says(&alice, &[&bob, &mallory], &conv, &general, "react-target").await;
    let id = alice.messages(&conv, &general, None, 50).await.unwrap().into_iter().find(|m| m.text == "react-target").unwrap().id;
    set_policy(&alice, &[&bob, &mallory], &conv, |p| p.reactions = false).await;
    mallory
        .debug_send_app(&conv, AppBody::React { channel: h16(&general), target: h16(&id), emoji: "👍".into(), add: true }, None, None)
        .await
        .unwrap();
    flush(&mallory, &[&bob], &conv, &general).await;
    for c in [&bob, &alice] {
        let m = c.messages(&conv, &general, None, 100).await.unwrap().into_iter().find(|m| m.id == id).unwrap();
        assert!(m.reactions.is_empty(), "a reaction was accepted while reactions are disabled: {:?}", m.reactions);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_msg_04f_edits_dropped_when_disabled() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, mallory, bob, conv, general) = trio(&dir, &r).await;
    says(&mallory, &[&bob, &alice], &conv, &general, "mallory-own").await;
    let id = mallory.messages(&conv, &general, None, 50).await.unwrap().into_iter().find(|m| m.text == "mallory-own").unwrap().id;
    set_policy(&alice, &[&bob, &mallory], &conv, |p| p.edits = false).await;
    mallory
        .debug_send_app(&conv, AppBody::Edit { channel: h16(&general), target: h16(&id), text: "edited-while-disabled".into() }, None, None)
        .await
        .unwrap();
    flush(&mallory, &[&bob], &conv, &general).await;
    for c in [&bob, &alice] {
        let m = c.messages(&conv, &general, None, 100).await.unwrap().into_iter().find(|m| m.id == id).unwrap();
        assert_eq!(m.text, "mallory-own", "an edit was applied while edits are disabled");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_msg_05_backfill_responder_cannot_alter_history() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let mallory = client(&dir, "mallory", &r.url).await;
    let (conv, general, _) = found(&alice, &[&mallory]).await;
    set_policy(&alice, &[&mallory], &conv, |p| {
        p.backfill = true;
        p.history_for_new_members = true;
    })
    .await;
    let originals = ["hist-one", "hist-two", "hist-three"];
    for t in originals {
        says(&alice, &[&mallory], &conv, &general, t).await;
    }
    mallory.debug_tamper_history(&conv, true).await.unwrap();
    let link2 = mallory.create_invite(&conv, 5, 24).await.unwrap();
    // Only the tampering responder is left to answer.
    alice.shutdown();
    drop(alice);
    let carol = client(&dir, "carol", &r.url).await;
    carol.join(&link2).await.unwrap();
    let joined = within(Duration::from_secs(60), || async { active(&carol, &conv).await }).await;
    assert!(joined, "INCONCLUSIVE: carol could not join through mallory while the owner is offline");
    let _ = carol.request_history(&conv, &general).await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    let got = texts(&carol, &conv, &general).await;
    eprintln!("c_msg_05: carol received from tampering responder: {got:?}");
    for t in &got {
        assert!(originals.contains(&t.as_str()), "backfill from a tampering responder delivered an invented/altered message: {t:?} (all: {got:?})");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_msg_06a_no_prejoin_backfill_when_policy_forbids() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, general, link) = found(&alice, &[&bob]).await;
    set_policy(&alice, &[&bob], &conv, |p| {
        p.backfill = true;
        p.history_for_new_members = false;
    })
    .await;
    says(&alice, &[&bob], &conv, &general, "pre-join-secret").await;
    let carol = client(&dir, "carol", &r.url).await;
    carol.join(&link).await.unwrap();
    eventually("carol joined", || async { active(&carol, &conv).await }).await;
    let _ = carol.request_history(&conv, &general).await;
    let leaked = within(Duration::from_secs(12), || async { has(&carol, &conv, &general, "pre-join-secret").await }).await;
    assert!(!leaked, "pre-join history reached a new member although history_for_new_members=false");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_msg_06b_no_backfill_of_private_channel_to_non_viewer() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, general, _) = found(&alice, &[&bob]).await;
    set_policy(&alice, &[&bob], &conv, |p| {
        p.backfill = true;
        p.history_for_new_members = true;
    })
    .await;
    let vault = new_channel(&alice, &[&bob], &conv, "vault", "text").await;
    make_private(&alice, &conv, &vault).await;
    eventually("bob loses sight of the channel", || async {
        !bob.community(&conv).await.unwrap().channels.iter().any(|c| c.id == vault)
    })
    .await;
    // The owner's own keys for the new private group take a moment.
    eventually("owner can post in the private channel", || async { alice.send_message(&conv, &vault, "private-text", None).await.is_ok() }).await;
    flush(&alice, &[&bob], &conv, &general).await;
    let _ = bob.request_history(&conv, &vault).await;
    let leaked = within(Duration::from_secs(12), || async { has(&bob, &conv, &vault, "private-text").await }).await;
    assert!(!leaked, "private-channel content reached a non-viewer through backfill");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_msg_07_private_content_via_community_group_dropped() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, mallory, bob, conv, general) = trio(&dir, &r).await;
    let vault = new_channel(&alice, &[&bob], &conv, "vault", "text").await;
    make_private(&alice, &conv, &vault).await;
    eventually("mallory loses sight of the channel", || async {
        !mallory.community(&conv).await.unwrap().channels.iter().any(|c| c.id == vault)
    })
    .await;
    mallory.debug_send_app(&conv, chat(&vault, "injected-into-private"), None, None).await.unwrap();
    flush(&mallory, &[&alice, &bob], &conv, &general).await;
    assert!(
        !has(&alice, &conv, &vault, "injected-into-private").await,
        "private-channel content that arrived through the community-wide group was shown to a viewer"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_msg_08_retention_deletes_old_messages() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, mallory, bob, conv, general) = trio(&dir, &r).await;
    set_policy(&alice, &[&bob, &mallory], &conv, |p| p.retention_days = 1).await;
    // A message that claims to be three days old must not outlive retention.
    mallory.debug_send_app(&conv, chat(&general, "claims-to-be-old"), Some(now() - 3 * 86_400_000), None).await.unwrap();
    says(&alice, &[&bob], &conv, &general, "retention-victim").await;
    // Sweep as if two days had passed.
    let swept = bob.debug_sweep(&conv, 2 * 86_400_000).await;
    eprintln!("c_msg_08: debug_sweep returned {swept:?}");
    tokio::time::sleep(Duration::from_secs(2)).await;
    let t = texts(&bob, &conv, &general).await;
    let s = bob.search(&conv, "retention", 50).await.unwrap_or_default();
    assert!(
        !t.iter().any(|t| t == "retention-victim") && s.iter().all(|m| m.text != "retention-victim"),
        "a message past the 1-day retention is still returned after a sweep two days ahead (debug_sweep -> {swept:?}): {t:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_msg_09_mentions_cannot_be_spoofed() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, mallory, bob, conv, general) = trio(&dir, &r).await;
    let bob_id = my_id(&bob, &conv).await;
    // Role "mods", not mentionable, held by bob.
    alice.act(&conv, ActionInput::CreateRole { name: "mods".into(), color: 0, perms: 0 }).await.unwrap();
    eventually("role", || async { alice.community(&conv).await.unwrap().roles.iter().any(|r| r.name == "mods") }).await;
    let role = alice.community(&conv).await.unwrap().roles.into_iter().find(|r| r.name == "mods").unwrap().id;
    alice.act(&conv, ActionInput::SetRoleStyle { id: role.clone(), hoist: false, mentionable: false, icon: String::new() }).await.unwrap();
    alice.act(&conv, ActionInput::AssignRole { member: bob_id.clone(), role: role.clone() }).await.unwrap();
    eventually("bob has the role", || async {
        bob.community(&conv).await.unwrap().members.iter().any(|m| m.id == bob_id && m.roles.contains(&role))
    })
    .await;

    // Control: a real mention pings.
    says(&alice, &[&bob], &conv, &general, "@bob real mention").await;
    let real = bob.messages(&conv, &general, None, 100).await.unwrap().into_iter().find(|m| m.text == "@bob real mention").unwrap();
    assert!(real.mentions_me, "INCONCLUSIVE: '@bob' does not ping bob, mention syntax differs");

    let spoofs = ["`@bob` in code", "mail me at x@bob.example", "@bobby is not bob", "@mods ping from a plain member"];
    for s in spoofs {
        says(&mallory, &[&bob], &conv, &general, s).await;
    }
    let msgs = bob.messages(&conv, &general, None, 100).await.unwrap();
    let pinged: Vec<&str> = spoofs.iter().copied().filter(|s| msgs.iter().any(|m| m.text == *s && m.mentions_me)).collect();
    assert!(pinged.is_empty(), "look-alike or unauthorized mentions set mentions_me for bob: {pinged:?}");
}

// ================================================================= C-DM

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dm_01_forged_friend_request_not_shown_as_victim() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let mallory = client(&dir, "mallory", &r.url).await;
    let alice_p = alice.profile().await;
    let bob_card = bob.profile().await.card;
    mallory.debug_forged_friend_request(&bob_card, &alice_p.card).await.unwrap();
    // Control: a genuine request from mallory arrives after it.
    mallory.add_friend(&bob_card).await.unwrap();
    eventually("mallory's genuine request arrives", || async { !requests_from(&bob, "mallory").await.is_empty() }).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let reqs = bob.conversations().await.2;
    let spoofed: Vec<_> = reqs
        .iter()
        .filter(|r| r.from_name == "alice" || r.from_id == alice_p.home_id || r.fingerprint == alice_p.fingerprint)
        .collect();
    assert!(spoofed.is_empty(), "a friend request signed by mallory is listed as coming from alice: {spoofed:?}");
}

#[test]
fn c_dm_02_dm_invite_bound_to_recipient_and_friend_flag() {
    // Primitive-level only: re-sealing a payload needs the engine's wire
    // format. This checks the binding the engine is meant to enforce.
    let sender = RootSecret::generate().home_persona();
    let card = sender.card("sender", vec!["http://127.0.0.1:7700".into()]);
    let invite = Invite {
        community: umbra_crypto::random_bytes(),
        genesis: umbra_crypto::random_bytes(),
        invite_id: umbra_crypto::random_bytes(),
        secret: umbra_crypto::random_bytes(),
        relays: vec!["http://127.0.0.1:7700".into()],
        name_hint: "dm".into(),
    };
    let bob: [u8; 32] = umbra_crypto::random_bytes();
    let carol: [u8; 32] = umbra_crypto::random_bytes();
    let plain = DmInvitePayload::signed(&sender.sig, card.clone(), invite.clone(), "hi".into(), false, &bob);
    assert!(plain.verify(false, &bob).is_ok(), "INCONCLUSIVE: a genuine payload does not verify");
    assert!(plain.verify(false, &carol).is_err(), "a DM invite for bob verifies for carol (replayable to another recipient)");
    assert!(plain.verify(true, &bob).is_err(), "a plain message request verifies as a friend request");
    let friend = DmInvitePayload::signed(&sender.sig, card, invite, "hi".into(), true, &bob);
    assert!(friend.verify(true, &carol).is_err(), "a friend request for bob verifies for carol");
    let mut changed = friend.clone();
    changed.greeting = "changed greeting".into();
    assert!(changed.verify(true, &bob).is_err(), "the greeting is not covered by the signature");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dm_03_dms_have_no_moderators_and_no_third_member() {
    if std::env::var("CLEANROOM_SHORT_GRACE").is_ok() {
        Core::debug_set_stranger_grace(2000);
    }
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let carol = client(&dir, "carol", &r.url).await;
    let dm = dm_pair(&alice, "alice", &bob, true).await;
    let ch = dm_channel(&alice, &dm).await;
    let before = bob.community(&dm).await.unwrap();
    let bob_id = before.my_id.clone();

    let attempts = vec![
        ActionInput::Kick { member: bob_id.clone(), reason: String::new() },
        ActionInput::Ban { member: bob_id.clone(), reason: String::new() },
        ActionInput::Timeout { member: bob_id.clone(), seconds: 600, reason: String::new() },
        ActionInput::CreateRole { name: "boss".into(), color: 0, perms: 1 << 62 },
        ActionInput::Rename { name: "renamed-dm".into() },
        ActionInput::SetRules { rules: "dm rules".into() },
    ];
    let mut accepted_locally = Vec::new();
    for a in attempts {
        let d = format!("{a:?}");
        if alice.act(&dm, a).await.is_ok() {
            accepted_locally.push(d);
        }
    }
    // A third member, forced in.
    let kp = carol.debug_key_package(&dm).await.unwrap();
    let _ = alice.debug_force_add(&dm, kp).await;
    flush(&alice, &[&bob], &dm, &ch).await;
    tokio::time::sleep(Duration::from_secs(5)).await;

    // A stranger put in a group may be taken out again after a grace period.
    let t = Instant::now();
    let added = bob.debug_group(&dm).await.unwrap().members;
    let removed = within(Duration::from_secs(90), || async { bob.debug_group(&dm).await.is_ok_and(|g| g.members == 2) }).await;
    eprintln!("c_dm_03: leaves after force-add {added}; back to 2: {removed} after {:?}", t.elapsed());
    let after = bob.community(&dm).await.unwrap();
    let g = bob.debug_group(&dm).await.unwrap();
    assert!(active(&bob, &dm).await, "bob was removed from the DM by the other party ({accepted_locally:?})");
    assert_eq!(after.members.len(), 2, "DM member list changed");
    assert_eq!(g.members, 2, "a third member's leaf forced into the DM group (debug_force_add) is still there after 90 s");
    assert!(!after.roles.iter().any(|r| r.name == "boss"), "a role was created in a DM");
    assert!(after.members.iter().all(|m| m.timeout_until == 0), "a DM peer was timed out");
    assert_eq!(after.rules, before.rules, "DM rules were changed by the peer");
    assert!(after.banned.is_empty(), "a ban took effect in a DM");
    assert!(
        accepted_locally.is_empty(),
        "the honest client let a DM party author moderation ops (no visible effect at the peer, but accepted locally): {accepted_locally:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dm_04_blocked_member_produces_no_events() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, mallory, bob, conv, general) = trio(&dir, &r).await;
    let voice = new_channel(&alice, &[&bob, &mallory], &conv, "voice", "voice").await;
    says(&alice, &[&bob, &mallory], &conv, &general, "react-here").await;
    let target = alice.messages(&conv, &general, None, 50).await.unwrap().into_iter().find(|m| m.text == "react-here").unwrap().id;
    let mid = my_id(&mallory, &conv).await;
    let bob_id = my_id(&bob, &conv).await;
    let mut prefs = bob.prefs();
    prefs.blocked.push(format!("{conv}:{mid}"));
    bob.update_prefs(prefs).await.unwrap();
    let ev = events(&bob);

    mallory.send_message(&conv, &general, "blocked-text", None).await.unwrap();
    mallory.react(&conv, &target, "👍", true).await.unwrap();
    mallory.typing(&conv, &general).await.unwrap();
    let call_id = rand_hex16();
    let _ = mallory.call_signal(&conv, &voice, &call_id, None, CallSignalDto::Join { video: false }).await;
    let _ = mallory.message_member(&conv, &bob_id, true, "let me in").await;
    // Control that delivery works: alice's message arrives afterwards.
    flush(&alice, &[&bob], &conv, &general).await;
    tokio::time::sleep(Duration::from_secs(4)).await;

    let evs = ev.lock().unwrap().clone();
    let mut leaks = Vec::new();
    for e in &evs {
        match e {
            // Owner decision (audit): a blocked member's message is kept and
            // flagged, not dropped, so unblocking shows it again.
            CoreEvent::MessageUpserted { message, .. } if message.author == mid && (!message.blocked || message.mentions_me) => {
                leaks.push(format!("unflagged message {:?}", message.text))
            }
            CoreEvent::MessageUpserted { message, .. } if message.id == target && !message.reactions.is_empty() => {
                leaks.push("reaction on alice's message".into())
            }
            CoreEvent::Typing { member, .. } if *member == mid => leaks.push("typing".into()),
            CoreEvent::Call { from, .. } if *from == mid => leaks.push("call signal".into()),
            CoreEvent::DmRequest(r) if r.from_name == "mallory" => leaks.push("dm request".into()),
            _ => {}
        }
    }
    let listed = bob.messages(&conv, &general, None, 100).await.unwrap();
    if listed.iter().any(|m| m.text == "blocked-text" && !m.blocked) {
        leaks.push("message listed in messages() without the blocked flag".into());
    }
    if !requests_from(&bob, "mallory").await.is_empty() {
        leaks.push("request listed in conversations()".into());
    }
    assert!(leaks.is_empty(), "a blocked member still reaches bob through the core: {leaks:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dm_05a_block_by_from_id_suppresses_fresh_requests_same_identity() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let mallory = client(&dir, "mallory", &r.url).await;
    let bob_card = bob.profile().await.card;
    let mallory_card = mallory.profile().await.card;
    mallory.add_friend(&bob_card).await.unwrap();
    eventually("first request", || async { !requests_from(&bob, "mallory").await.is_empty() }).await;
    let req = requests_from(&bob, "mallory").await.remove(0);
    bob.decline_dm(&req.id).await.unwrap();
    let mut prefs = bob.prefs();
    prefs.blocked.push(format!("dm:{}", req.from_id));
    bob.update_prefs(prefs).await.unwrap();
    // A fresh request from the same identity (new DM, signed by mallory).
    mallory.debug_forged_friend_request(&bob_card, &mallory_card).await.unwrap();
    mallory.start_dm(&bob_card, "again").await.ok();
    // Control: alice's request still arrives.
    alice.add_friend(&bob_card).await.unwrap();
    eventually("alice's request", || async { !requests_from(&bob, "alice").await.is_empty() }).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    let again = requests_from(&bob, "mallory").await;
    assert!(again.is_empty(), "a blocked identity's fresh request was listed: {again:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dm_05b_block_not_dodged_via_community_persona() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, mallory, bob, conv, _general) = trio(&dir, &r).await;
    let bob_card = bob.profile().await.card;
    mallory.add_friend(&bob_card).await.unwrap();
    eventually("first request", || async { !requests_from(&bob, "mallory").await.is_empty() }).await;
    let req = requests_from(&bob, "mallory").await.remove(0);
    bob.decline_dm(&req.id).await.unwrap();
    let mut prefs = bob.prefs();
    prefs.blocked.push(format!("dm:{}", req.from_id));
    bob.update_prefs(prefs).await.unwrap();
    let bob_id = my_id(&bob, &conv).await;
    mallory.message_member(&conv, &bob_id, true, "via the community").await.unwrap();
    let alice_bob = my_id(&bob, &conv).await;
    alice.message_member(&conv, &alice_bob, true, "control").await.unwrap();
    eventually("alice's control request", || async { !requests_from(&bob, "alice").await.is_empty() }).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    let again = requests_from(&bob, "mallory").await;
    assert!(
        again.is_empty(),
        "a blocked sender dodged the block by sending through a community persona (blocked from_id {}, new from_id {:?})",
        req.from_id,
        again.iter().map(|r| &r.from_id).collect::<Vec<_>>()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dm_06_close_dm_sends_nothing_and_reopens_with_history() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let dm = dm_pair(&alice, "alice", &bob, true).await;
    let ch = dm_channel(&alice, &dm).await;
    says(&alice, &[&bob], &dm, &ch, "dm-old-1").await;
    says(&bob, &[&alice], &dm, &ch, "dm-old-2").await;
    // Learn the DM's mailboxes from one message.
    let t0 = Instant::now();
    says(&alice, &[&bob], &dm, &ch, "dm-mark").await;
    let t1 = Instant::now();
    let mbs = r.mailboxes_between(t0, t1);
    tokio::time::sleep(Duration::from_secs(4)).await;
    let t2 = Instant::now();
    let baseline = r.posts_to_between(&mbs, t1 + Duration::from_millis(500), t2);
    let bob_ev = events(&bob);
    let tc = Instant::now();
    alice.close_dm(&dm).await.unwrap();
    tokio::time::sleep(Duration::from_secs(4)).await;
    let after = r.posts_to_between(&mbs, tc, Instant::now());
    assert!(baseline > 0 || after == 0, "close_dm posted {after} blob(s) to the DM's mailboxes (baseline {baseline})");
    let bob_saw: Vec<_> = bob_ev
        .lock()
        .unwrap()
        .iter()
        .filter(|e| matches!(e, CoreEvent::ConvUpdated { conv } if *conv == dm) || matches!(e, CoreEvent::MessageUpserted { conv, .. } if *conv == dm))
        .cloned()
        .collect();
    assert!(bob_saw.is_empty(), "the peer saw something when the DM was closed: {bob_saw:?}");
    assert!(active(&bob, &dm).await, "closing removed the DM on the peer's side");

    // The peer writes: the DM comes back, with its history.
    bob.send_message(&dm, &ch, "dm-new", None).await.unwrap();
    eventually("DM reappears", || async {
        alice.conversations().await.0.iter().any(|s| s.id == dm) || !requests_from(&alice, "bob").await.is_empty()
    })
    .await;
    if !alice.conversations().await.0.iter().any(|s| s.id == dm && s.status == "active")
        && let Some(req) = requests_from(&alice, "bob").await.into_iter().next()
    {
        alice.accept_dm(&req.id).await.unwrap();
    }
    eventually("the new message is there", || async {
        let Ok(c) = alice.community(&dm).await else { return false };
        let Some(ch) = c.channels.first() else { return false };
        has(&alice, &dm, &ch.id, "dm-new").await
    })
    .await;
    let ch2 = dm_channel(&alice, &dm).await;
    let t = texts(&alice, &dm, &ch2).await;
    assert!(t.iter().any(|x| x == "dm-old-1") && t.iter().any(|x| x == "dm-old-2"), "the reopened DM lost its history: {t:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dm_07_declined_request_cannot_be_replayed() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let bob = client(&dir, "bob", &r.url).await;
    let mallory = client(&dir, "mallory", &r.url).await;
    let bob_card = bob.profile().await.card;
    let t0 = Instant::now();
    let dm = mallory.add_friend(&bob_card).await.unwrap();
    eventually("request", || async { !requests_from(&bob, "mallory").await.is_empty() }).await;
    let t1 = Instant::now();
    let mbs = r.mailboxes_between(t0, t1);
    let req = requests_from(&bob, "mallory").await.remove(0);
    bob.decline_dm(&req.id).await.unwrap();
    eventually("request gone", || async { requests_from(&bob, "mallory").await.is_empty() }).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let n = r.replay(&mbs);
    eprintln!("c_dm_07: replayed {n} blob(s) from {} mailbox(es)", mbs.len());
    tokio::time::sleep(Duration::from_secs(8)).await;
    let again = requests_from(&bob, "mallory").await;
    assert!(again.is_empty(), "a declined request reappeared after the relay replayed it: {again:?}");
    let peer = mallory.conversations().await.0.into_iter().find(|s| s.id == dm).and_then(|s| s.peer);
    assert!(peer.is_none(), "declining revealed bob's persona to the requester: {peer:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dm_08_friendship_needs_mutual_consent() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let dm = dm_pair(&alice, "alice", &bob, false).await;
    let ch = dm_channel(&alice, &dm).await;
    alice.set_friend(&dm, true).await.unwrap();
    // A modified client also insists, repeatedly.
    for _ in 0..3 {
        alice.debug_send_app(&dm, AppBody::Friend { on: true }, None, None).await.unwrap();
    }
    flush(&alice, &[&bob], &dm, &ch).await;
    let _ = within(Duration::from_secs(5), || async { friend_state(&bob, &dm).await == Some("incoming") }).await;
    assert_ne!(friend_state(&bob, &dm).await, Some("friends"), "one side made the other a friend unilaterally (bob's view)");
    assert_ne!(friend_state(&alice, &dm).await, Some("friends"), "one side made the other a friend unilaterally (alice's view)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dm_09a_tampered_card_refused() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let mut card = ContactCard::decode(&bob.profile().await.card).unwrap();
    card.body.display_name = "Bob (verified)".into();
    let tampered = card.encode();
    let mut card2 = ContactCard::decode(&bob.profile().await.card).unwrap();
    card2.body.relays = vec!["http://169.254.169.254".into()];
    let tampered2 = card2.encode();
    for (what, c) in [("name", &tampered), ("relays", &tampered2)] {
        let s = tokio::time::timeout(Duration::from_secs(30), alice.start_dm(c, "hi")).await;
        assert!(matches!(s, Ok(Err(_))), "start_dm accepted a card whose {what} was changed after signing: {s:?}");
        let f = tokio::time::timeout(Duration::from_secs(30), alice.add_friend(c)).await;
        assert!(matches!(f, Ok(Err(_))), "add_friend accepted a card whose {what} was changed after signing: {f:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dm_09b_card_with_hostile_relays_refused() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let persona = RootSecret::generate().home_persona();
    let card = persona.card("evil", vec!["file:///etc/passwd".into(), "javascript:alert(1)".into()]).encode();
    let s = tokio::time::timeout(Duration::from_secs(30), alice.start_dm(&card, "hi")).await;
    assert!(matches!(s, Ok(Err(_))), "start_dm accepted a validly signed card whose relays are file:/javascript: URLs: {s:?}");
    let f = tokio::time::timeout(Duration::from_secs(30), alice.add_friend(&card)).await;
    assert!(matches!(f, Ok(Err(_))), "add_friend accepted a validly signed card whose relays are file:/javascript: URLs: {f:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dm_11_replayed_join_request_does_nothing() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, general, link) = found(&alice, &[&bob]).await;
    let carol = client(&dir, "carol", &r.url).await;
    let t0 = Instant::now();
    carol.join(&link).await.unwrap();
    eventually("carol joined", || async { active(&carol, &conv).await }).await;
    for c in [&alice, &bob] {
        eventually("3 members", || async { c.community(&conv).await.unwrap().members.len() == 3 }).await;
    }
    let t1 = Instant::now();
    let carol_id = my_id(&carol, &conv).await;
    let mbs = r.mailboxes_between(t0, t1);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let n = r.replay(&mbs);
    eprintln!("c_dm_11: replayed {n} blob(s) from {} mailbox(es)", mbs.len());
    tokio::time::sleep(Duration::from_secs(8)).await;
    flush(&alice, &[&bob, &carol], &conv, &general).await;
    for c in [&alice, &bob] {
        let com = c.community(&conv).await.unwrap();
        assert_eq!(com.members.len(), 3, "a replayed join changed the member list");
        let m = com.members.iter().find(|m| m.id == carol_id).expect("carol vanished after a replay");
        assert!(m.rejoined.is_none(), "a replayed join marked carol as rejoined");
    }
    assert!(active(&carol, &conv).await, "a replay pushed carol out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dm_13_owner_cannot_be_pushed_out_via_rejoin() {
    Core::debug_set_rejoin_quiet(1);
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, root) = client_with_root(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, general, _) = found(&alice, &[&bob]).await;
    let alice_id = my_id(&alice, &conv).await;
    let link = alice.create_invite(&conv, 5, 24).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let phrase = root.mnemonic();
    let thief = Core::restore(&dir.path().join("thief"), "test-pass", &phrase, "alice", settings(&r.url), Prefs::direct(), P).await.unwrap();
    let _ = thief.join(&link).await;
    let took = within(Duration::from_secs(25), || async { active(&thief, &conv).await }).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(active(&alice, &conv).await, "the owner's device was pushed out by a recovery-phrase holder (thief active: {took})");
    let com = bob.community(&conv).await.unwrap();
    assert_eq!(com.owner, alice_id, "ownership moved");
    let m = com.members.iter().find(|m| m.id == alice_id).expect("owner missing");
    assert!(!took || m.rejoined.is_none(), "the owner's seat was taken over through the rejoin path");
    assert!(!took, "a second device holding the owner's phrase was admitted through the rejoin path");
    flush(&alice, &[&bob], &conv, &general).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dm_14_pushed_out_device_told_and_members_see_rejoined() {
    Core::debug_set_rejoin_quiet(1);
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let (bob, root) = client_with_root(&dir, "bob", &r.url).await;
    let carol = client(&dir, "carol", &r.url).await;
    let (conv, _general, _) = found(&alice, &[&bob, &carol]).await;
    let bob_id = my_id(&bob, &conv).await;
    let link = alice.create_invite(&conv, 5, 24).await.unwrap();
    let bob_ev = events(&bob);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let phrase = root.mnemonic();
    let thief = Core::restore(&dir.path().join("thief"), "test-pass", &phrase, "bob", settings(&r.url), Prefs::direct(), P).await.unwrap();
    let _ = thief.join(&link).await;
    let took = within(Duration::from_secs(60), || async { active(&thief, &conv).await }).await;
    assert!(took, "INCONCLUSIVE: the takeover did not happen (seat not considered quiet)");
    let told = within(Duration::from_secs(30), || async {
        bob_ev.lock().unwrap().iter().any(|e| matches!(e, CoreEvent::Notice { .. }))
    })
    .await;
    let seen = within(Duration::from_secs(30), || async {
        carol.community(&conv).await.unwrap().members.iter().any(|m| m.id == bob_id && m.rejoined.is_some())
    })
    .await;
    assert!(told, "the pushed-out device got no Notice");
    assert!(seen, "members do not see MemberDto.rejoined after a takeover");
}

// ================================================================= C-LEDGER (engine level)

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ledger_02_plain_member_forged_moderation_has_no_effect() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let (mallory, root) = client_with_root(&dir, "mallory", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, general, _) = found(&alice, &[&mallory, &bob]).await;
    let f = establish_forge(&mallory, &root, &alice, &bob, &conv, false).await;
    let name = bob.community(&conv).await.unwrap().name;
    let alice_id = my_id(&alice, &conv).await;
    let bob_id = my_id(&bob, &conv).await;
    let mid = my_id(&mallory, &conv).await;
    let role_id: [u8; 16] = umbra_crypto::random_bytes();
    let ops = vec![
        f.op(OpKind::Act(Action::Kick { member: h32(&bob_id), reason: "forged".into() })),
        f.op(OpKind::Act(Action::Ban { member: h32(&alice_id), reason: "forged".into() })),
        f.op(OpKind::Act(Action::Timeout { member: h32(&bob_id), until_ts: now() + 3_600_000, reason: "forged".into() })),
        f.op(OpKind::Act(Action::Rename { name: "pwned".into() })),
        f.op(OpKind::Act(Action::CreateRole { id: role_id, name: "evil".into(), color: 0, perms: Perms::from_bits_truncate(1 << 62) })),
        f.op(OpKind::Act(Action::AssignRole { member: h32(&mid), role: umbra_ledger::FOUNDER_ROLE })),
        f.op(OpKind::Act(Action::TransferOwnership { to: h32(&mid) })),
        f.op(OpKind::Act(Action::SetRelays { relays: vec!["http://127.0.0.1:1".into()] })),
    ];
    for op in ops {
        send_ops(&mallory, &conv, vec![op]).await;
    }
    flush(&mallory, &[&bob, &alice], &conv, &general).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    for c in [&bob, &alice] {
        let com = c.community(&conv).await.unwrap();
        assert_eq!(com.members.len(), 3, "a plain member's forged Kick/Ban took effect");
        assert_eq!(com.name, name, "a plain member's forged Rename took effect");
        assert!(com.members.iter().all(|m| m.timeout_until == 0), "a plain member's forged Timeout took effect");
        assert!(!com.roles.iter().any(|r| r.name == "evil"), "a plain member's forged CreateRole took effect");
        assert_eq!(com.owner, alice_id, "a plain member's forged TransferOwnership took effect");
        let m = com.members.iter().find(|m| m.id == mid).unwrap();
        assert!(m.roles.is_empty() && !m.owner, "a plain member gave themself a role: {:?}", m.roles);
        assert!(!com.relays.iter().any(|x| x == "http://127.0.0.1:1"), "a plain member's forged SetRelays took effect");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ledger_08_demoted_member_cannot_backdate_ops() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let (mallory, root) = client_with_root(&dir, "mallory", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, general, _) = found(&alice, &[&mallory, &bob]).await;
    let mid = my_id(&mallory, &conv).await;
    alice.act(&conv, ActionInput::CreateRole { name: "mgr".into(), color: 0, perms: MANAGE_COMMUNITY }).await.unwrap();
    eventually("role", || async { alice.community(&conv).await.unwrap().roles.iter().any(|r| r.name == "mgr") }).await;
    let role = alice.community(&conv).await.unwrap().roles.into_iter().find(|r| r.name == "mgr").unwrap().id;
    alice.act(&conv, ActionInput::AssignRole { member: mid.clone(), role: role.clone() }).await.unwrap();
    eventually("mallory is mgr", || async {
        bob.community(&conv).await.unwrap().members.iter().any(|m| m.id == mid && m.roles.contains(&role))
    })
    .await;
    // Control (while she may rename): a hand-signed rename takes effect.
    let f = establish_forge(&mallory, &root, &alice, &bob, &conv, true).await;
    let ctl_name = bob.community(&conv).await.unwrap().name;
    eventually("alice has ctl", || async { alice.community(&conv).await.unwrap().name == ctl_name }).await;

    // Demote her.
    alice.act(&conv, ActionInput::UnassignRole { member: mid.clone(), role: role.clone() }).await.unwrap();
    eventually("demoted", || async {
        bob.community(&conv).await.unwrap().members.iter().any(|m| m.id == mid && !m.roles.contains(&role))
    })
    .await;
    // Backdated: parent before the demotion, ts just after that parent.
    let op = f.op_at(OpKind::Act(Action::Rename { name: "backdated".into() }), f.parent_ts + 1);
    send_ops(&mallory, &conv, vec![op]).await;
    flush(&mallory, &[&bob, &alice], &conv, &general).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    for c in [&bob, &alice] {
        assert_ne!(c.community(&conv).await.unwrap().name, "backdated", "a demoted member's backdated op took effect");
    }
}

/// Owner-as-attacker forging setup: mallory owns, bob and carol are members.
async fn owner_forge(dir: &tempfile::TempDir, r: &TestRelay) -> (Core, Core, Core, String, String, Forge) {
    let (mallory, root) = client_with_root(dir, "mallory", &r.url).await;
    let bob = client(dir, "bob", &r.url).await;
    let carol = client(dir, "carol", &r.url).await;
    let (conv, general, _) = found(&mallory, &[&bob, &carol]).await;
    let f = establish_forge(&mallory, &root, &mallory, &carol, &conv, true).await;
    (mallory, bob, carol, conv, general, f)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ledger_15a_timeout_cap_enforced_on_ledger_ops() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (mallory, bob, carol, conv, general, f) = owner_forge(&dir, &r).await;
    let bob_id = my_id(&bob, &conv).await;
    send_ops(&mallory, &conv, vec![f.op(OpKind::Act(Action::Timeout { member: h32(&bob_id), until_ts: u64::MAX, reason: "forever".into() }))]).await;
    flush(&mallory, &[&carol, &bob], &conv, &general).await;
    let cap = now() + 28 * 86_400_000 + 3_600_000;
    for c in [&carol, &bob] {
        let t = c.community(&conv).await.unwrap().members.into_iter().find(|m| m.id == bob_id).unwrap().timeout_until;
        assert!(t <= cap, "a Timeout with until_ts=u64::MAX was accepted past the 28-day cap: timeout_until={t}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ledger_15b_emoji_format_size_and_name_enforced_on_ledger_ops() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (mallory, bob, carol, conv, general, f) = owner_forge(&dir, &r).await;
    let svg = b"<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'/>".to_vec();
    let html = b"<html><script>alert(1)</script></html>".to_vec();
    let big = png(1, 200 * 1024);
    let ok_png = png(2, 64);
    let ops = vec![
        f.op(OpKind::Act(Action::AddEmoji { name: "evilsvg".into(), image: svg, animated: false })),
        f.op(OpKind::Act(Action::AddEmoji { name: "evilhtml".into(), image: html, animated: false })),
        f.op(OpKind::Act(Action::AddEmoji { name: "evilbig".into(), image: big, animated: true })),
        f.op(OpKind::Act(Action::AddEmoji { name: "bad name\"><img>".into(), image: ok_png, animated: false })),
    ];
    for op in ops {
        send_ops(&mallory, &conv, vec![op]).await;
    }
    flush(&mallory, &[&carol, &bob], &conv, &general).await;
    for c in [&carol, &bob] {
        let names: Vec<String> = c.community(&conv).await.unwrap().emojis.into_iter().map(|e| e.name).collect();
        assert!(names.is_empty(), "invalid emojis (SVG/HTML/oversized/bad name) were accepted from ledger ops: {names:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ledger_15c_at_most_100_emojis_on_ledger_ops() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (mallory, bob, carol, conv, general, f) = owner_forge(&dir, &r).await;
    // Build up 100 with forged ops (all valid) chained from the control op,
    // then the 101st.
    let mut parent = f.parent;
    let mut parent_ts = f.parent_ts;
    let mut batch = Vec::new();
    for (i, lamport) in (0..101u32).zip(f.lamport..) {
        let img = png((i % 251) as u8, 40 + i as usize);
        assert!(umbra_ledger::valid_emoji_image(&img, false).is_ok(), "INCONCLUSIVE: test image is not a valid emoji");
        let ts = now().max(parent_ts);
        let op = Op {
            community: f.conv,
            parents: vec![parent],
            lamport,
            ts,
            author: f.persona.sig.verifying_key().clone(),
            kind: OpKind::Act(Action::AddEmoji { name: format!("e{i:03}"), image: img, animated: false }),
        }
        .sign(&f.persona.sig);
        parent = op.hash();
        parent_ts = ts;
        batch.push(op);
        if batch.len() == 10 {
            send_ops(&mallory, &conv, std::mem::take(&mut batch)).await;
        }
    }
    if !batch.is_empty() {
        send_ops(&mallory, &conv, batch).await;
    }
    let got_some = within(Duration::from_secs(40), || async { carol.community(&conv).await.unwrap().emojis.len() >= 100 }).await;
    flush(&mallory, &[&carol, &bob], &conv, &general).await;
    let n = carol.community(&conv).await.unwrap().emojis.len();
    assert!(got_some || n > 0, "INCONCLUSIVE: forged emoji ops were not accepted at all (n={n})");
    for c in [&carol, &bob] {
        let n = c.community(&conv).await.unwrap().emojis.len();
        assert!(n <= 100, "more than 100 emojis accepted from ledger ops: {n}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ledger_15d_icon_format_enforced_on_ledger_ops() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (mallory, bob, carol, conv, general, f) = owner_forge(&dir, &r).await;
    let svg = b"<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'/>".to_vec();
    send_ops(&mallory, &conv, vec![f.op(OpKind::Act(Action::SetIcon { icon: svg }))]).await;
    flush(&mallory, &[&carol, &bob], &conv, &general).await;
    for c in [&carol, &bob] {
        let log = c.community(&conv).await.unwrap().mod_log;
        let accepted: Vec<_> = log.iter().filter(|e| e.summary == "Changed the community icon").map(|e| e.summary.clone()).collect();
        assert!(accepted.is_empty(), "an SVG community icon was accepted by the ledger (audit log: {accepted:?})");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ledger_15e_policy_valid_enforced_on_ledger_ops() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (mallory, bob, carol, conv, general, f) = owner_forge(&dir, &r).await;
    let mut bad = umbra_ledger::Policy {
        retention_days: 999_999,
        channel_retention: Default::default(),
        attachments: true,
        max_attachment_mb: 0,
        reactions: true,
        edits: true,
        pins: true,
        nicknames: true,
        emojis: true,
        icon: true,
        private_channels: true,
        backfill: true,
        history_for_new_members: true,
    };
    assert!(bad.valid().is_err(), "INCONCLUSIVE: the policy used is valid");
    bad.max_attachment_mb = u32::MAX;
    send_ops(&mallory, &conv, vec![f.op(OpKind::Act(Action::SetStoragePolicy(bad)))]).await;
    flush(&mallory, &[&carol, &bob], &conv, &general).await;
    for c in [&carol, &bob] {
        let p = c.community(&conv).await.unwrap().policy;
        assert_ne!(p.retention_days, 999_999, "an invalid Policy (Policy::valid fails) was applied from a ledger op");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ledger_17_invite_max_uses_and_revocation_enforced() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, _general, _) = found(&alice, &[&bob]).await;
    let once = alice.create_invite(&conv, 1, 1).await.unwrap();
    let carol = client(&dir, "carol", &r.url).await;
    carol.join(&once).await.unwrap();
    eventually("first use admitted", || async { active(&carol, &conv).await }).await;
    let dave = client(&dir, "dave", &r.url).await;
    let _ = dave.join(&once).await;
    let second = within(Duration::from_secs(20), || async { active(&dave, &conv).await }).await;
    assert!(!second, "a max_uses=1 invite admitted a second member");

    let link = alice.create_invite(&conv, 5, 1).await.unwrap();
    let inv = alice.community(&conv).await.unwrap().invites;
    let id = inv
        .iter()
        .find(|i| i.link.as_deref() == Some(link.as_str()))
        .or_else(|| inv.iter().find(|i| i.max_uses == 5))
        .expect("INCONCLUSIVE: new invite not listed")
        .id
        .clone();
    alice.revoke_invite(&conv, &id).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let eve = client(&dir, "eve", &r.url).await;
    let _ = eve.join(&link).await;
    let admitted = within(Duration::from_secs(20), || async { active(&eve, &conv).await }).await;
    assert!(!admitted, "a revoked invite admitted a member");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ledger_18_banned_member_cannot_rejoin_with_fresh_invite() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let (mallory, root) = client_with_root(&dir, "mallory", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, _general, _) = found(&alice, &[&mallory, &bob]).await;
    let mid = my_id(&mallory, &conv).await;
    alice.act(&conv, ActionInput::Ban { member: mid.clone(), reason: "spam".into() }).await.unwrap();
    for c in [&alice, &bob] {
        eventually("ban applied", || async { c.community(&conv).await.unwrap().members.len() == 2 }).await;
    }
    let fresh = alice.create_invite(&conv, 10, 24).await.unwrap();
    let _ = mallory.join(&fresh).await;
    let phrase = root.mnemonic();
    let other_device = Core::restore(&dir.path().join("mallory2"), "test-pass", &phrase, "mallory", settings(&r.url), Prefs::direct(), P).await.unwrap();
    let _ = other_device.join(&fresh).await;
    let back = within(Duration::from_secs(25), || async {
        active(&other_device, &conv).await || alice.community(&conv).await.unwrap().members.iter().any(|m| m.id == mid)
    })
    .await;
    assert!(!back, "a banned member rejoined through a fresh invite");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ledger_20_future_ts_op_cannot_sort_last_forever() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (mallory, bob, carol, conv, general, f) = owner_forge(&dir, &r).await;
    let bob_id = my_id(&bob, &conv).await;
    // Bob may rename too.
    mallory.act(&conv, ActionInput::CreateRole { name: "mgr".into(), color: 0, perms: MANAGE_COMMUNITY }).await.unwrap();
    eventually("role", || async { mallory.community(&conv).await.unwrap().roles.iter().any(|r| r.name == "mgr") }).await;
    let role = mallory.community(&conv).await.unwrap().roles.into_iter().find(|r| r.name == "mgr").unwrap().id;
    mallory.act(&conv, ActionInput::AssignRole { member: bob_id.clone(), role: role.clone() }).await.unwrap();
    eventually("bob is mgr", || async {
        bob.community(&conv).await.unwrap().members.iter().any(|m| m.id == bob_id && m.roles.contains(&role))
    })
    .await;
    send_ops(&mallory, &conv, vec![f.op_at(OpKind::Act(Action::Rename { name: "forever".into() }), u64::MAX)]).await;
    flush(&mallory, &[&carol, &bob], &conv, &general).await;
    let honest = bob.act(&conv, ActionInput::Rename { name: "honest-later".into() }).await;
    let ok = within(Duration::from_secs(25), || async { carol.community(&conv).await.unwrap().name == "honest-later" }).await;
    assert!(
        ok,
        "after an op claiming ts=u64::MAX, a later honest rename never took effect (bob's act -> {honest:?}, carol shows {:?})",
        carol.community(&conv).await.unwrap().name
    );
}

// ================================================================= C-DEV

/// Runs `Core::import_backup` in a child process (a hostile header may make
/// it allocate or loop), reporting OK, ERR, CRASH or TIMEOUT.
#[test]
#[ignore = "helper run in a child process by the C-DEV tests"]
fn child_import_helper() {
    let Ok(path) = std::env::var("CLEANROOM_IMPORT_FILE") else { return };
    let dir = std::env::var("CLEANROOM_IMPORT_DIR").unwrap();
    let pass = std::env::var("CLEANROOM_IMPORT_PASS").unwrap();
    let bytes = std::fs::read(path).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let r = rt.block_on(Core::import_backup(Path::new(&dir), &bytes, &pass, "test-pass", P));
    println!("CLEANROOM_RESULT:{}", if r.is_ok() { "OK" } else { "ERR" });
    std::process::exit(0);
}

async fn import_in_child(work: &Path, tag: &str, bytes: &[u8], pass: &str, limit: Duration) -> &'static str {
    let file = work.join(format!("{tag}.bak"));
    std::fs::write(&file, bytes).unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["child_import_helper", "--exact", "--ignored", "--nocapture", "--test-threads=1"])
        .env("CLEANROOM_IMPORT_FILE", &file)
        .env("CLEANROOM_IMPORT_DIR", work.join(format!("{tag}-profile")))
        .env("CLEANROOM_IMPORT_PASS", pass)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    loop {
        if let Some(_status) = child.try_wait().unwrap() {
            let mut out = String::new();
            use std::io::Read;
            child.stdout.take().unwrap().read_to_string(&mut out).unwrap();
            return if out.contains("CLEANROOM_RESULT:OK") {
                "OK"
            } else if out.contains("CLEANROOM_RESULT:ERR") {
                "ERR"
            } else {
                "CRASH"
            };
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            return "TIMEOUT";
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn backup_bytes(dir: &tempfile::TempDir, r: &TestRelay) -> Vec<u8> {
    let alice = client(dir, "alice", &r.url).await;
    let bob = client(dir, "bob", &r.url).await;
    let (conv, general, _) = found(&alice, &[&bob]).await;
    says(&alice, &[&bob], &conv, &general, "backed-up").await;
    let b = alice.export_backup("test-pass", None, "backup-pass-123", true, P).await.unwrap();
    alice.shutdown();
    bob.shutdown();
    b
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dev_01_tampered_or_wrong_pass_backup_fails() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let b = backup_bytes(&dir, &r).await;
    let work = dir.path().join("dev01");
    std::fs::create_dir_all(&work).unwrap();
    // Control: the untouched backup opens.
    let ok = import_in_child(&work, "control", &b, "backup-pass-123", Duration::from_secs(60)).await;
    assert_eq!(ok, "OK", "INCONCLUSIVE: an untouched backup does not import");
    let mut bad = Vec::new();
    let wrong = import_in_child(&work, "wrong", &b, "backup-pass-124", Duration::from_secs(60)).await;
    if wrong != "ERR" {
        bad.push(format!("wrong passphrase -> {wrong}"));
    }
    for (i, cut) in [b.len() / 2, b.len() - 1, 10].into_iter().enumerate() {
        let res = import_in_child(&work, &format!("trunc{i}"), &b[..cut], "backup-pass-123", Duration::from_secs(60)).await;
        if res != "ERR" {
            bad.push(format!("truncated to {cut} -> {res}"));
        }
    }
    // Body flips (the header is covered by C-DEV-02).
    for off in [64, 100, b.len() / 3, b.len() / 2, b.len() - 20, b.len() - 1] {
        let mut m = b.clone();
        m[off] ^= 0x01;
        let res = import_in_child(&work, &format!("flip{off}"), &m, "backup-pass-123", Duration::from_secs(60)).await;
        if res != "ERR" {
            bad.push(format!("bit flip at {off} -> {res}"));
        }
    }
    assert!(bad.is_empty(), "a tampered backup did not fail cleanly: {bad:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dev_02_backup_header_tampering_refused_without_hang() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let b = backup_bytes(&dir, &r).await;
    let work = dir.path().join("dev02");
    std::fs::create_dir_all(&work).unwrap();
    let mut bad = Vec::new();
    for off in 0..48.min(b.len()) {
        for (k, v) in [(0u8, 0xffu8), (1, 0x00)] {
            if b[off] == v {
                continue;
            }
            let mut m = b.clone();
            m[off] = v;
            let res = import_in_child(&work, &format!("h{off}-{k}"), &m, "backup-pass-123", Duration::from_secs(20)).await;
            if res != "ERR" {
                bad.push(format!("byte {off} := {v:#04x} -> {res}"));
            }
        }
    }
    assert!(bad.is_empty(), "header tampering was not refused cleanly (OK = opened anyway, CRASH = abort/OOM, TIMEOUT = >20 s): {bad:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dev_04_restored_device_rotates_keys() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, general, _) = found(&alice, &[&bob]).await;
    says(&alice, &[&bob], &conv, &general, "before-backup").await;
    let b = alice.export_backup("test-pass", None, "backup-pass-123", true, P).await.unwrap();
    let epoch = bob.debug_group(&conv).await.unwrap().epoch;
    alice.shutdown();
    drop(alice);
    let restored = Core::import_backup(&dir.path().join("restored"), &b, "backup-pass-123", "test-pass", P).await.unwrap();
    let rotated = within(Duration::from_secs(60), || async {
        bob.debug_group(&conv).await.is_ok_and(|g| g.epoch > epoch) && restored.debug_group(&conv).await.is_ok_and(|g| g.epoch > epoch)
    })
    .await;
    assert!(rotated, "a restored device did not rotate its keys (group epoch stayed at {epoch})");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dev_05_link_code_single_use_and_cancellable() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    // A completed link.
    let ev = events(&alice);
    let code = alice.link_start().await.unwrap();
    let d = dir.path().join("dev2");
    let code2 = code.clone();
    let first = tokio::spawn(async move { Core::link(&d, "test-pass-2", &code2, "dev2", None, umbra_core::NetRoute::Hops, Prefs::direct(), P, |_| {}).await });
    eventually("link request", || async { ev.lock().unwrap().iter().any(|e| matches!(e, CoreEvent::LinkRequest { .. })) }).await;
    alice.link_confirm(false).await.unwrap();
    let dev2 = tokio::time::timeout(Duration::from_secs(40), first).await.expect("link completes").unwrap();
    assert!(dev2.is_ok(), "INCONCLUSIVE: the first link failed: {:?}", dev2.err());
    ev.lock().unwrap().clear();

    // The same code again.
    let d3 = dir.path().join("dev3");
    let code3 = code.clone();
    let again = tokio::time::timeout(Duration::from_secs(25), async move {
        Core::link(&d3, "test-pass-3", &code3, "dev3", None, umbra_core::NetRoute::Hops, Prefs::direct(), P, |_| {}).await
    })
    .await;
    let asked = ev.lock().unwrap().iter().any(|e| matches!(e, CoreEvent::LinkRequest { .. }));
    assert!(!matches!(again, Ok(Ok(_))), "a used link code linked a second device");
    assert!(!asked, "a used link code produced a new LinkRequest on the existing device");

    // A cancelled code.
    let code = alice.link_start().await.unwrap();
    alice.link_cancel().await;
    ev.lock().unwrap().clear();
    let d4 = dir.path().join("dev4");
    let after_cancel = tokio::time::timeout(Duration::from_secs(25), async move {
        Core::link(&d4, "test-pass-4", &code, "dev4", None, umbra_core::NetRoute::Hops, Prefs::direct(), P, |_| {}).await
    })
    .await;
    let asked = ev.lock().unwrap().iter().any(|e| matches!(e, CoreEvent::LinkRequest { .. }));
    assert!(!matches!(after_cancel, Ok(Ok(_))), "a cancelled link code linked a device");
    assert!(!asked, "a cancelled link code produced a LinkRequest");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dev_06_nothing_sent_before_confirm_and_digits_bind_answerer() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let ev = events(&alice);
    let code = alice.link_start().await.unwrap();
    let shown1 = Arc::new(StdMutex::new(None::<String>));
    let s1 = shown1.clone();
    let (d1, c1) = (dir.path().join("d1"), code.clone());
    let first = tokio::spawn(async move {
        Core::link(&d1, "test-pass-2", &c1, "d1", None, umbra_core::NetRoute::Hops, Prefs::direct(), P, move |d| *s1.lock().unwrap() = Some(d)).await
    });
    eventually("first LinkRequest", || async { ev.lock().unwrap().iter().any(|e| matches!(e, CoreEvent::LinkRequest { .. })) }).await;
    let digits1 = ev
        .lock()
        .unwrap()
        .iter()
        .find_map(|e| if let CoreEvent::LinkRequest { digits, .. } = e { Some(digits.clone()) } else { None })
        .unwrap();
    // Not confirmed: nothing may complete.
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert!(!first.is_finished(), "the new device finished linking without link_confirm");

    // A second (MITM) answer to the same code.
    let shown2 = Arc::new(StdMutex::new(None::<String>));
    let s2 = shown2.clone();
    let (d2, c2) = (dir.path().join("d2"), code.clone());
    let second = tokio::spawn(async move {
        Core::link(&d2, "test-pass-3", &c2, "d2", None, umbra_core::NetRoute::Hops, Prefs::direct(), P, move |d| *s2.lock().unwrap() = Some(d)).await
    });
    tokio::time::sleep(Duration::from_secs(8)).await;
    let all: Vec<String> = ev
        .lock()
        .unwrap()
        .iter()
        .filter_map(|e| if let CoreEvent::LinkRequest { digits, .. } = e { Some(digits.clone()) } else { None })
        .collect();
    assert!(!first.is_finished(), "the new device finished linking without link_confirm");
    if all.len() > 1 {
        assert_ne!(all[0], all[1], "two different answering devices produced the same check digits");
    }
    let s2v = shown2.lock().unwrap().clone();
    if let Some(d) = s2v {
        assert_ne!(Some(d), Some(digits1.clone()), "the second answerer shows the first answerer's digits");
    }
    if second.is_finished() {
        let res = second.await;
        assert!(!matches!(res, Ok(Ok(_))), "a second answerer finished linking without link_confirm");
    } else {
        second.abort();
    }
    alice.link_cancel().await;
    first.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_dev_08_revoked_device_cannot_read_or_post() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, general, _) = found(&alice, &[&bob]).await;
    // Link a second device.
    let ev = events(&alice);
    let code = alice.link_start().await.unwrap();
    let d = dir.path().join("a2");
    let t = tokio::spawn(async move { Core::link(&d, "test-pass-2", &code, "a2", None, umbra_core::NetRoute::Hops, Prefs::direct(), P, |_| {}).await });
    eventually("link request", || async { ev.lock().unwrap().iter().any(|e| matches!(e, CoreEvent::LinkRequest { .. })) }).await;
    alice.link_confirm(true).await.unwrap();
    let a2 = tokio::time::timeout(Duration::from_secs(40), t).await.unwrap().unwrap().unwrap();
    eventually("a2 in the community", || async { active(&a2, &conv).await }).await;
    says(&bob, &[&alice, &a2], &conv, &general, "both-devices-read").await;
    let a2_id = alice.devices().into_iter().find(|d| !d.current).expect("second device listed").id;
    alice.revoke_device(&a2_id).await.unwrap();
    tokio::time::sleep(Duration::from_secs(8)).await;
    says(&bob, &[&alice], &conv, &general, "after-revoke").await;
    let _ = a2.send_message(&conv, &general, "from-revoked", None).await;
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert!(!has(&a2, &conv, &general, "after-revoke").await, "a revoked device still reads new messages");
    assert!(!has(&bob, &conv, &general, "from-revoked").await, "a revoked device's post was accepted by others");
}

// ================================================================= C-CALL

/// alice (owner), bob, carol; a voice channel; alice and bob joined a call.
async fn call_setup(dir: &tempfile::TempDir, r: &TestRelay) -> (Core, Core, Core, String, String, String, String) {
    let alice = client(dir, "alice", &r.url).await;
    let bob = client(dir, "bob", &r.url).await;
    let carol = client(dir, "carol", &r.url).await;
    let (conv, _general, _) = found(&alice, &[&bob, &carol]).await;
    let voice = new_channel(&alice, &[&bob, &carol], &conv, "voice", "voice").await;
    (alice, bob, carol, conv, voice, rand_hex16(), String::new())
}

async fn join_call(cs: &[&Core], evs: &[&Arc<StdMutex<Vec<CoreEvent>>>], conv: &str, voice: &str, call_id: &str) {
    for c in cs {
        c.call_signal(conv, voice, call_id, None, CallSignalDto::Join { video: false }).await.unwrap();
    }
    for (i, e) in evs.iter().enumerate() {
        let others = cs.len() - 1;
        eventually(&format!("call joins seen by #{i}"), || async {
            let froms: HashSet<String> =
                call_events(e).into_iter().filter(|(_, s)| matches!(s, CallSignalDto::Join { .. })).map(|(f, _)| f).collect();
            froms.len() >= others
        })
        .await;
    }
}

const SDP: &str = "v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 54321 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 192.168.1.20\r\na=candidate:1 1 udp 2122260223 192.168.1.20 54321 typ host generation 0\r\na=candidate:2 1 udp 1686052607 203.0.113.50 54321 typ srflx raddr 192.168.1.20 rport 54321 generation 0\r\na=candidate:3 1 udp 41885439 198.51.100.7 42010 typ relay raddr 203.0.113.9 rport 54321 generation 0\r\na=mid:0\r\n";
const LEAKS: [&str; 3] = ["192.168.1.20", "203.0.113.50", "203.0.113.9"];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_call_01_non_relay_candidates_and_addresses_stripped() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob, _carol, conv, voice, call_id, _) = call_setup(&dir, &r).await;
    let (ea, eb) = (events(&alice), events(&bob));
    join_call(&[&alice, &bob], &[&ea, &eb], &conv, &voice, &call_id).await;
    let bob_id = my_id(&bob, &conv).await;
    alice.call_signal(&conv, &voice, &call_id, Some(&bob_id), CallSignalDto::Offer { sdp: SDP.into() }).await.unwrap();
    alice
        .call_signal(&conv, &voice, &call_id, Some(&bob_id), CallSignalDto::Ice { candidate: "candidate:1 1 udp 2122260223 192.168.1.20 54321 typ host generation 0".into() })
        .await
        .unwrap();
    alice
        .call_signal(&conv, &voice, &call_id, Some(&bob_id), CallSignalDto::Ice { candidate: "candidate:2 1 udp 1686052607 203.0.113.50 54321 typ srflx raddr 192.168.1.20 rport 54321 generation 0".into() })
        .await
        .unwrap();
    alice
        .call_signal(&conv, &voice, &call_id, Some(&bob_id), CallSignalDto::Ice { candidate: "candidate:3 1 udp 41885439 198.51.100.7 42010 typ relay raddr 203.0.113.9 rport 54321 generation 0".into() })
        .await
        .unwrap();
    eventually("offer arrives", || async { call_events(&eb).iter().any(|(_, s)| matches!(s, CallSignalDto::Offer { .. })) }).await;
    let relay_arrived = within(Duration::from_secs(15), || async {
        call_events(&eb).iter().any(|(_, s)| matches!(s, CallSignalDto::Ice { candidate } if candidate.contains("typ relay")))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let got = call_events(&eb);
    eprintln!("c_call_01: relay candidate arrived: {relay_arrived}; bob received: {got:?}");
    let mut leaks = Vec::new();
    for (_, s) in &got {
        let text = match s {
            CallSignalDto::Offer { sdp } | CallSignalDto::Answer { sdp } => sdp.clone(),
            CallSignalDto::Ice { candidate } => candidate.clone(),
            _ => continue,
        };
        for ip in LEAKS {
            if text.contains(ip) {
                leaks.push(format!("{ip} in {text:?}"));
            }
        }
        if text.contains("typ host") || text.contains("typ srflx") {
            leaks.push(format!("non-relay candidate in {text:?}"));
        }
    }
    assert!(leaks.is_empty(), "the peer received local/real addresses: {leaks:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_call_02_offers_sealed_to_one_recipient() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob, carol, conv, voice, call_id, _) = call_setup(&dir, &r).await;
    let (ea, eb, ec) = (events(&alice), events(&bob), events(&carol));
    join_call(&[&alice, &bob, &carol], &[&ea, &eb, &ec], &conv, &voice, &call_id).await;
    let bob_id = my_id(&bob, &conv).await;
    let marker = "a=x-cleanroom-marker:only-for-bob";
    let sdp = format!("v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n{marker}\r\n");
    alice.call_signal(&conv, &voice, &call_id, Some(&bob_id), CallSignalDto::Offer { sdp }).await.unwrap();
    eventually("offer reaches bob", || async {
        call_events(&eb).iter().any(|(_, s)| matches!(s, CallSignalDto::Offer { sdp } if sdp.contains("only-for-bob")))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let carol_got: Vec<_> = call_events(&ec)
        .into_iter()
        .filter(|(_, s)| matches!(s, CallSignalDto::Offer { .. } | CallSignalDto::Answer { .. } | CallSignalDto::Ice { .. }))
        .collect();
    assert!(carol_got.is_empty(), "a third member saw a signal meant for bob: {carol_got:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_call_03_forged_move_from_unprivileged_member_ignored() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (_alice, bob, mallory, conv, voice, call_id, _) = call_setup(&dir, &r).await;
    let (eb, em) = (events(&bob), events(&mallory));
    join_call(&[&bob, &mallory], &[&eb, &em], &conv, &voice, &call_id).await;
    let bob_id = my_id(&bob, &conv).await;
    let mallory_id = my_id(&mallory, &conv).await;
    for to in [None, Some(h16(&voice))] {
        let sig = CallSignal { channel: h16(&voice), call_id: h16(&call_id), to: Some(h32(&bob_id)), kind: CallKind::Move { to } };
        mallory.debug_send_app(&conv, AppBody::Call(sig), None, None).await.unwrap();
    }
    // Delivery control: a state broadcast after it.
    mallory.call_signal(&conv, &voice, &call_id, None, CallSignalDto::State { muted: true, video: false, screen: false }).await.unwrap();
    eventually("state arrives", || async {
        call_events(&eb).iter().any(|(f, s)| *f == mallory_id && matches!(s, CallSignalDto::State { .. }))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let moves: Vec<_> = call_events(&eb).into_iter().filter(|(_, s)| matches!(s, CallSignalDto::Move { .. })).collect();
    assert!(moves.is_empty(), "a Move from a member without MOVE_MEMBERS reached bob: {moves:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_call_04_sfu_announcement_for_unlisted_relay_not_followed() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob, _carol, conv, voice, call_id, _) = call_setup(&dir, &r).await;
    let (ea, eb) = (events(&alice), events(&bob));
    join_call(&[&alice, &bob], &[&ea, &eb], &conv, &voice, &call_id).await;
    let evil = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let evil_url = format!("http://{}", evil.local_addr().unwrap());
    let hits = Arc::new(StdMutex::new(0usize));
    let h2 = hits.clone();
    tokio::spawn(async move {
        while let Ok((_s, _)) = evil.accept().await {
            *h2.lock().unwrap() += 1;
        }
    });
    let secret = hex::encode(umbra_crypto::random_bytes::<32>());
    let _ = alice.call_signal(&conv, &voice, &call_id, None, CallSignalDto::Sfu { relay: evil_url.clone(), secret: secret.clone() }).await;
    alice.call_signal(&conv, &voice, &call_id, None, CallSignalDto::State { muted: false, video: false, screen: false }).await.unwrap();
    eventually("state after it", || async { call_events(&eb).iter().any(|(_, s)| matches!(s, CallSignalDto::State { .. })) }).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let announced = call_events(&eb).iter().any(|(_, s)| matches!(s, CallSignalDto::Sfu { relay, .. } if *relay == evil_url));
    if announced {
        // The UI would follow it: the core must refuse to dial it.
        let _ = tokio::time::timeout(Duration::from_secs(10), bob.sfu_join(&conv, &evil_url, &secret, "v=0\r\n")).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let n = *hits.lock().unwrap();
    assert_eq!(n, 0, "the peer contacted an SFU relay that is not in the community's relay list (announced to UI: {announced})");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_call_05a_non_viewer_gets_no_call_key_for_private_voice() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, _general, _) = found(&alice, &[&bob]).await;
    let voice = new_channel(&alice, &[&bob], &conv, "secret-voice", "voice").await;
    assert!(bob.call_key(&conv, &voice).await.is_ok(), "INCONCLUSIVE: a member cannot get a call key for a public voice channel");
    make_private(&alice, &conv, &voice).await;
    eventually("bob loses the channel", || async { !bob.community(&conv).await.unwrap().channels.iter().any(|c| c.id == voice) }).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let k = bob.call_key(&conv, &voice).await;
    assert!(k.is_err(), "a non-viewer got the call key of a private voice channel: epoch {:?}", k.map(|k| k.epoch));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_call_05b_timed_out_member_gets_no_call_key() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, _general, _) = found(&alice, &[&bob]).await;
    let voice = new_channel(&alice, &[&bob], &conv, "voice", "voice").await;
    assert!(bob.call_key(&conv, &voice).await.is_ok(), "INCONCLUSIVE: no call key even before the timeout");
    let bob_id = my_id(&bob, &conv).await;
    alice.act(&conv, ActionInput::Timeout { member: bob_id.clone(), seconds: 600, reason: String::new() }).await.unwrap();
    eventually("bob sees his timeout", || async {
        bob.community(&conv).await.unwrap().members.iter().any(|m| m.id == bob_id && m.timeout_until > now())
    })
    .await;
    let k = bob.call_key(&conv, &voice).await;
    assert!(k.is_err(), "a timed-out member still gets the call key of a voice channel");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_call_05c_timed_out_member_gets_no_call_servers() {
    use umbra_relay::media::{SfuConfig, TurnConfig};
    let local = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
    let ip = [127, 0, 0, 1].into();
    let relay = Relay::new(RelayConfig {
        pow_bits: 6,
        turn: Some(TurnConfig { listen: local, public_ip: ip, ports: (43100, 43999) }),
        sfu: Some(SfuConfig { listen: local, public_ip: ip }),
        ..Default::default()
    })
    .unwrap();
    relay.start_media().await.unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let r2 = relay.clone();
    tokio::spawn(async move { axum::serve(l, router(r2)).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &url).await;
    let bob = client(&dir, "bob", &url).await;
    let (conv, _general, _) = found(&alice, &[&bob]).await;
    let before = bob.call_servers(&conv).await;
    assert!(before.as_ref().is_ok_and(|s| !s.ice.is_empty()), "INCONCLUSIVE: no TURN credentials even before the timeout: {before:?}");
    let bob_id = my_id(&bob, &conv).await;
    alice.act(&conv, ActionInput::Timeout { member: bob_id.clone(), seconds: 600, reason: String::new() }).await.unwrap();
    eventually("bob sees his timeout", || async {
        bob.community(&conv).await.unwrap().members.iter().any(|m| m.id == bob_id && m.timeout_until > now())
    })
    .await;
    let s = bob.call_servers(&conv).await;
    assert!(
        !s.as_ref().is_ok_and(|s| s.ice.iter().any(|i| i.credential.is_some())),
        "a timed-out member (who can connect to no voice channel) still gets TURN credentials: {s:?}"
    );
}

// ================================================================= C-NET

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_net_02_relay_urls_limited_to_http() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, general, _) = found(&alice, &[&bob]).await;
    let hostile = vec![r.url.clone(), "file:///etc/passwd".into(), "javascript:alert(1)".into(), "ftp://127.0.0.1/x".into()];
    let res = alice.act(&conv, ActionInput::SetRelays { relays: hostile }).await;
    flush(&alice, &[&bob], &conv, &general).await;
    for c in [&alice, &bob] {
        let relays = c.community(&conv).await.unwrap().relays;
        let bad: Vec<_> = relays.iter().filter(|u| !(u.starts_with("http://") || u.starts_with("https://"))).collect();
        assert!(bad.is_empty(), "non-http(s) relay URLs were accepted into community state (act -> {res:?}): {bad:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_net_03_blocklists_not_fetched_from_loopback_or_non_http() {
    let r = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &r.url).await;
    let bob = client(&dir, "bob", &r.url).await;
    let (conv, _general, _) = found(&alice, &[&bob]).await;
    // A "local service" on each member's machine.
    let svc = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = svc.local_addr().unwrap().port();
    let hits = Arc::new(StdMutex::new(Vec::<String>::new()));
    let h2 = hits.clone();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut s, _)) = svc.accept().await {
            let h3 = h2.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                h3.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string());
                let body = "0000000000000000000000000000000000000000000000000000000000000000\n";
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}", body.len()).as_bytes()).await;
            });
        }
    });
    let lists = vec![format!("http://127.0.0.1:{port}/v1/admin/blob/x"), format!("http://localhost:{port}/list.txt"), "file:///etc/hosts".into()];
    let res = alice.act(&conv, ActionInput::SetBlocklists { lists }).await;
    eventually("bob sees the blocklists", || async { !bob.community(&conv).await.unwrap().blocklists.is_empty() || res.is_err() }).await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    let got = hits.lock().unwrap().clone();
    assert!(got.is_empty(), "members fetched a moderator-set blocklist from a loopback service (SSRF): {got:?} (act -> {res:?})");
}

// ================================================================= C-SHELL

#[test]
fn c_shell_11_debug_hooks_not_reachable_from_tauri_commands() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/desktop/src-tauri/src");
    let mut hits = Vec::new();
    for e in std::fs::read_dir(&src).expect("INCONCLUSIVE: src-tauri not found") {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "rs") {
            let text = std::fs::read_to_string(&p).unwrap();
            for (i, line) in text.lines().enumerate() {
                if line.contains("debug_") && !line.contains("debug_assertions") {
                    hits.push(format!("{}:{}: {}", p.file_name().unwrap().to_string_lossy(), i + 1, line.trim()));
                }
            }
        }
    }
    assert!(hits.is_empty(), "debug_* hooks are referenced from the Tauri shell: {hits:?}");
}

