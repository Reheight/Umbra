//! A member running a modified client, alone with the others: what it
//! sends is refused, or noticed and repaired, by every honest member.
//!
//! The modified client is an ordinary `Core` using the hidden `debug_*`
//! hooks, which send what an honest client never would.

use std::{future::Future, time::Duration};

use umbra_core::{ActionInput, Anonymity, Core, CoreEvent, Settings};
use umbra_crypto::kdf::PassphraseParams;
use umbra_proto::{AppBody, Proof, period_of};
use umbra_relay::{Relay, RelayConfig, router};

const P: PassphraseParams = PassphraseParams::TEST;

async fn spawn_relay() -> String {
    let relay = Relay::new(RelayConfig { pow_bits: 6, ..Default::default() }).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router(relay)).await.unwrap() });
    format!("http://{addr}")
}

async fn client(dir: &tempfile::TempDir, name: &str, relay: &str) -> Core {
    let settings = Settings { relays: vec![relay.to_owned()], anonymity: Anonymity::Standard, ..Default::default() };
    Core::create_with(&dir.path().join(name), "test-pass", name, settings, umbra_core::Prefs::direct(), P).await.unwrap().0
}

async fn eventually<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(40);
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

async fn texts(c: &Core, conv: &str, channel: &str) -> Vec<String> {
    c.messages(conv, channel, None, 100).await.map(|m| m.into_iter().map(|m| m.text).collect()).unwrap_or_default()
}

async fn active(c: &Core, conv: &str) -> bool {
    c.conversations().await.0.iter().any(|x| x.id == conv && x.status == "active")
}

async fn says(from: &Core, to: &Core, conv: &str, channel: &str, text: &str) {
    from.send_message(conv, channel, text, None).await.unwrap();
    eventually(text, || async { texts(to, conv, channel).await.contains(&text.to_string()) }).await;
}

/// Every notice `c` shows from now on.
fn notices(c: &Core) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut events = c.subscribe();
    let out = seen.clone();
    tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(CoreEvent::Notice { text, .. }) => out.lock().unwrap().push(text),
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                _ => {}
            }
        }
    });
    seen
}

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

struct Community {
    owner: Core,
    /// The member with the modified client.
    mallory: Core,
    others: Vec<Core>,
    conv: String,
    general: String,
    link: String,
}

/// An upgraded community: Alice owns it, Mallory and `others` more members.
async fn community(dir: &tempfile::TempDir, relay: &str, others: usize) -> Community {
    let owner = client(dir, "alice", relay).await;
    let conv = owner.create_community("Night Owls").await.unwrap();
    let general = owner.community(&conv).await.unwrap().channels.iter().find(|c| c.name == "general").unwrap().id.clone();
    let link = owner.create_invite(&conv, 20, 24).await.unwrap();
    let mut joined = Vec::new();
    for name in std::iter::once("mallory".to_string()).chain((0..others).map(|i| format!("member{i}"))) {
        let c = client(dir, &name, relay).await;
        c.join(&link).await.unwrap();
        eventually("joined", || async { active(&c, &conv).await }).await;
        joined.push(c);
    }
    let n = joined.len() + 1;
    for c in std::iter::once(&owner).chain(&joined) {
        eventually("everyone sees everyone", || async { c.community(&conv).await.unwrap().members.len() == n }).await;
    }
    owner.upgrade_community(&conv).await.unwrap();
    for c in &joined {
        eventually("upgraded", || async { c.community(&conv).await.unwrap().proto == umbra_ledger::PROTO_MAX }).await;
    }
    let mallory = joined.remove(0);
    Community { owner, mallory, others: joined, conv, general, link }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clocks_cannot_be_pushed_around() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let Community { owner: alice, mallory, others, conv, general, .. } = community(&dir, &relay, 1).await;
    let carol = &others[0];
    says(&alice, carol, &conv, &general, "before").await;
    let before = carol.debug_group(&conv).await.unwrap().lamport;

    // A message from the far future, with the largest clock there is, and
    // one from the distant past.
    let chat = |text: &str| AppBody::Chat { channel: unhex(&general), text: text.into(), reply_to: None, attachments: vec![] };
    mallory.debug_send_app(&conv, chat("from the future"), Some(now() + 10 * 365 * 86_400_000), Some(u64::MAX)).await.unwrap();
    mallory.debug_send_app(&conv, chat("from the past"), Some(0), Some(0)).await.unwrap();
    eventually("carol has both", || async {
        let t = texts(carol, &conv, &general).await;
        t.contains(&"from the future".to_string()) && t.contains(&"from the past".to_string())
    })
    .await;
    let msgs = carol.messages(&conv, &general, None, 100).await.unwrap();
    let future = msgs.iter().find(|m| m.text == "from the future").unwrap();
    let past = msgs.iter().find(|m| m.text == "from the past").unwrap();
    assert!(future.ts <= now() + 61_000, "a message is dated at most a minute ahead");
    assert!(past.ts + 16 * 86_400_000 > now(), "and at most about two weeks back");
    let after = carol.debug_group(&conv).await.unwrap().lamport;
    assert!(after - before <= 1 << 21, "one message moves the clock a bounded step: {before} -> {after}");

    // What honest members write next still comes after it.
    says(&alice, carol, &conv, &general, "the last word").await;
    for c in [&alice, carol] {
        assert_eq!(texts(c, &conv, &general).await.last().map(String::as_str), Some("the last word"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_edits_deletes_or_forges_someone_elses_message() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let Community { owner: alice, mallory, others, conv, general, .. } = community(&dir, &relay, 1).await;
    let carol = &others[0];
    says(&alice, carol, &conv, &general, "what alice wrote").await;
    let mine = alice.messages(&conv, &general, None, 100).await.unwrap().into_iter().find(|m| m.text == "what alice wrote").unwrap().id;
    let (channel, target) = (unhex::<16>(&general), unhex::<16>(&mine));

    mallory.debug_send_app(&conv, AppBody::Edit { channel, target, text: "what mallory says alice wrote".into() }, None, None).await.unwrap();
    mallory.debug_send_app(&conv, AppBody::Retract { channel, target }, None, None).await.unwrap();
    // A message with a signature that is not the sender's to give.
    let chat = AppBody::Chat { channel, text: "signed by nobody".into(), reply_to: None, attachments: vec![] };
    let proof = Proof { leaf: [7; 32], seq: 1, sig: vec![1; 64] };
    mallory.debug_send_app(&conv, AppBody::Proved { proof, body: Box::new(chat) }, None, None).await.unwrap();
    says(&mallory, carol, &conv, &general, "marker").await;
    eventually("alice has the marker", || async { texts(&alice, &conv, &general).await.contains(&"marker".to_string()) }).await;

    for c in [&alice, carol] {
        let t = texts(c, &conv, &general).await;
        assert!(t.contains(&"what alice wrote".to_string()), "{t:?}");
        assert!(!t.iter().any(|x| x.contains("mallory says") || x.contains("signed by nobody")), "{t:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routing_changes_only_from_whoever_removed_someone() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let Community { owner: alice, mallory, mut others, conv, general, .. } = community(&dir, &relay, 2).await;
    let dave = others.pop().unwrap();
    let carol = &others[0];
    let dave_id = dave.community(&conv).await.unwrap().my_id;

    // Mallory is offline while Alice removes Dave, so she cannot be the one
    // who carries out the removal.
    mallory.shutdown();
    drop(mallory);
    let n = carol.debug_group(&conv).await.unwrap().routing_from.len();
    alice.act(&conv, ActionInput::Kick { member: dave_id, reason: String::new() }).await.unwrap();
    eventually("carol takes the new routing", || async { carol.debug_group(&conv).await.unwrap().routing_from.len() == n + 1 }).await;
    let mallory = Core::unlock(&dir.path().join("mallory"), "test-pass", P).await.unwrap();
    eventually("mallory catches up", || async { mallory.debug_group(&conv).await.map(|g| g.routing_from.len() == n + 1).unwrap_or(false) }).await;
    says(&mallory, carol, &conv, &general, "back").await;

    // Mallory announces a routing secret of her own, from the next period.
    let next = period_of(now()) + 1;
    mallory.debug_send_app(&conv, AppBody::RotateRouting { secret: [9; 32], from_period: next }, None, None).await.unwrap();
    // The owner, by mistake or not, one for a period far ahead.
    alice.debug_send_app(&conv, AppBody::RotateRouting { secret: [8; 32], from_period: next + 1000 }, None, None).await.unwrap();
    says(&mallory, carol, &conv, &general, "marker").await;
    says(&alice, carol, &conv, &general, "marker 2").await;
    assert_eq!(carol.debug_group(&conv).await.unwrap().routing_from.len(), n + 1, "neither was taken");
    says(carol, &alice, &conv, &general, "still talking").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_put_in_the_group_is_taken_out_again() {
    Core::debug_set_stranger_grace(3_000);
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let Community { owner: alice, mallory, others, conv, general, .. } = community(&dir, &relay, 1).await;
    let carol = &others[0];

    // Mallory lets Eve into the encrypted group, with no invite and nothing
    // in the ledger, then goes offline.
    let eve = client(&dir, "eve", &relay).await;
    mallory.debug_force_add(&conv, eve.debug_key_package(&conv).await.unwrap()).await.unwrap();
    eventually("eve is in the group", || async { carol.debug_group(&conv).await.unwrap().members == 4 }).await;
    mallory.shutdown();
    drop(mallory);

    for c in [&alice, carol] {
        eventually("eve is out again", || async { c.debug_group(&conv).await.unwrap().members == 3 }).await;
        assert_eq!(c.community(&conv).await.unwrap().members.len(), 3, "and never was a member");
    }
    says(&alice, carol, &conv, &general, "just us").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forked_group_is_noticed() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let Community { owner: alice, mallory, conv, .. } = community(&dir, &relay, 0).await;
    eventually("same epoch", || async {
        alice.debug_group(&conv).await.unwrap().epoch == mallory.debug_group(&conv).await.unwrap().epoch
    })
    .await;
    let mut events = alice.subscribe();
    let mut warned = || {
        let mut seen = false;
        while let Ok(e) = events.try_recv() {
            seen |= matches!(e, CoreEvent::Notice { level: "warn", ref text } if text.contains("different versions"));
        }
        seen
    };

    mallory.debug_send_beacon(&conv, true).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!warned(), "a matching group raises nothing");

    // What a member split off onto another version of the group reports.
    mallory.debug_send_beacon(&conv, false).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !warned() {
        assert!(tokio::time::Instant::now() < deadline, "the split was not noticed");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_member_cannot_come_back_by_themself() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let Community { owner: alice, mallory, others, conv, general, link } = community(&dir, &relay, 1).await;
    let carol = &others[0];
    let mid = mallory.community(&conv).await.unwrap().my_id;
    alice.act(&conv, ActionInput::Ban { member: mid, reason: "spam".into() }).await.unwrap();
    eventually("mallory is out", || async { !active(&mallory, &conv).await }).await;

    // The old invite does not let her back, and nothing she sends counts.
    let _ = mallory.join(&link).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!active(&mallory, &conv).await);
    let _ = mallory
        .debug_send_app(&conv, AppBody::Chat { channel: unhex(&general), text: "still here".into(), reply_to: None, attachments: vec![] }, None, None)
        .await;
    says(&alice, carol, &conv, &general, "marker").await;
    assert!(!texts(carol, &conv, &general).await.contains(&"still here".to_string()));
    assert_eq!(carol.community(&conv).await.unwrap().members.len(), 2);
}

/// Someone with your recovery phrase cannot take over a seat that is in use:
/// the community makes them wait until it has been quiet. When they do get
/// in, your device is told plainly, and the member card says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_seat_in_use_is_not_taken_over_with_the_recovery_phrase() {
    Core::debug_set_rejoin_quiet(6_000);
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let settings = Settings { relays: vec![relay.clone()], anonymity: Anonymity::Standard, ..Default::default() };
    let (bob, phrase) =
        Core::create_with(&dir.path().join("bob"), "test-pass", "bob", settings.clone(), umbra_core::Prefs::direct(), P).await.unwrap();
    let conv = alice.create_community("Hold the Door").await.unwrap();
    let general = alice.community(&conv).await.unwrap().channels.iter().find(|c| c.name == "general").unwrap().id.clone();
    bob.join(&alice.create_invite(&conv, 1, 24).await.unwrap()).await.unwrap();
    eventually("bob is in", || async { active(&bob, &conv).await }).await;
    says(&bob, &alice, &conv, &general, "still here").await;
    let bob_notices = notices(&bob);

    // The phrase, restored elsewhere, asks to join while bob is in use.
    let thief = Core::restore(&dir.path().join("thief"), "test-pass", &phrase, "bob", settings, umbra_core::Prefs::direct(), P).await.unwrap();
    let thief_notices = notices(&thief);
    thief.join(&alice.create_invite(&conv, 1, 24).await.unwrap()).await.unwrap();
    eventually("the join is told to wait", || async { thief.conversations().await.1.iter().any(|p| p.wait_until > 0) }).await;
    assert!(active(&bob, &conv).await, "bob is not pushed out");
    assert!(!active(&thief, &conv).await);
    eventually("the joiner is told why it waits", || async { thief_notices.lock().unwrap().iter().any(|t| t.contains("quiet for a day")) }).await;

    // Once the seat has been quiet long enough, the join goes through, and
    // bob's device hears of it.
    eventually("the join goes through after the quiet period", || async { active(&thief, &conv).await }).await;
    eventually("bob is out", || async { !active(&bob, &conv).await }).await;
    eventually("the pushed-out device is told someone else may hold the phrase", || async {
        bob_notices.lock().unwrap().iter().any(|t| t.contains("recovery phrase"))
    })
    .await;
    let card = alice.community(&conv).await.unwrap().members.into_iter().find(|m| m.name == "bob").unwrap();
    assert!(card.rejoined.is_some(), "the member card says bob left and joined again");
}
