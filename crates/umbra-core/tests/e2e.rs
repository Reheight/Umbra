//! End-to-end: three clients + one real relay over localhost.

use std::{future::Future, time::Duration};

use umbra_core::{ActionInput, Anonymity, Core, Settings};
use umbra_crypto::kdf::PassphraseParams;
use umbra_relay::{Relay, RelayConfig, router};

async fn spawn_relay() -> String {
    let relay = Relay::new(RelayConfig { pow_bits: 6, ..Default::default() }).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router(relay)).await.unwrap() });
    format!("http://{addr}")
}

async fn client(dir: &tempfile::TempDir, name: &str, relay: &str) -> Core {
    let settings = Settings {
        relays: vec![relay.to_owned()],
        // Relays only: direct peer-to-peer never starts on its own.
        anonymity: Anonymity::Standard,
        ..Default::default()
    };
    let (core, mnemonic) =
        Core::create_with(&dir.path().join(name), "test-pass", name, settings, umbra_core::Prefs::direct(), PassphraseParams::TEST).await.unwrap();
    assert_eq!(mnemonic.split_whitespace().count(), 24);
    core
}

async fn eventually<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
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

async fn conv_ids(c: &Core) -> Vec<String> {
    c.conversations().await.0.into_iter().filter(|c| c.status == "active").map(|c| c.id).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn community_lifecycle() {
    let _ = tracing_subscriber::fmt().with_env_filter("umbra_core=debug,warn").with_test_writer().try_init();
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let carol = client(&dir, "carol", &relay).await;

    // --- Alice founds a community -------------------------------------------
    let conv = alice.create_community("Night Owls").await.unwrap();
    let com = alice.community(&conv).await.unwrap();
    let general = com.channels.iter().find(|c| c.name == "general").unwrap().id.clone();
    let link = alice.create_invite(&conv, 10, 24).await.unwrap();
    assert!(link.starts_with("umbra://join/"));

    // --- Bob and Carol join via the invite ------------------------------------
    bob.join(&link).await.unwrap();
    eventually("bob joined", || async { conv_ids(&bob).await.contains(&conv) }).await;
    carol.join(&link).await.unwrap();
    eventually("carol joined", || async { conv_ids(&carol).await.contains(&conv) }).await;
    eventually("alice sees 3 members", || async { alice.community(&conv).await.unwrap().members.len() == 3 }).await;
    eventually("bob sees 3 members", || async { bob.community(&conv).await.unwrap().members.len() == 3 }).await;

    // --- Chat in both directions --------------------------------------------------
    alice.send_message(&conv, &general, "hello **owls**", None).await.unwrap();
    eventually("bob got alice's msg", || async { texts(&bob, &conv, &general).await.contains(&"hello **owls**".to_string()) }).await;
    let m = bob.messages(&conv, &general, None, 10).await.unwrap();
    assert!(m.iter().any(|m| m.html.contains("<strong>owls</strong>") && m.author_name == "alice"));
    bob.send_message(&conv, &general, "hi alice", None).await.unwrap();
    eventually("alice got bob's msg", || async { texts(&alice, &conv, &general).await.contains(&"hi alice".to_string()) }).await;
    eventually("carol got both", || async { texts(&carol, &conv, &general).await.len() == 2 }).await;

    // reactions and edits propagate
    let bob_msg = bob.messages(&conv, &general, None, 10).await.unwrap().into_iter().find(|m| m.mine).unwrap();
    alice.react(&conv, &bob_msg.id, "🦉", true).await.unwrap();
    bob.edit_message(&conv, &bob_msg.id, "hi alice (edited)").await.unwrap();
    eventually("reaction + edit at carol", || async {
        carol.messages(&conv, &general, None, 10).await.unwrap().iter().any(|m| {
            m.text == "hi alice (edited)" && m.edited.is_some() && m.reactions.iter().any(|r| r.emoji == "🦉")
        })
    })
    .await;

    // --- Moderation: Alice bans Carol ----------------------------------------------
    let carol_id = carol.community(&conv).await.unwrap().my_id;
    alice.act(&conv, ActionInput::Ban { member: carol_id.clone(), reason: "test".into() }).await.unwrap();
    eventually("carol removed from MLS group", || async {
        carol.conversations().await.0.iter().any(|c| c.id == conv && c.status == "removed")
    })
    .await;
    eventually("bob sees ban", || async { bob.community(&conv).await.unwrap().banned.iter().any(|(m, _)| *m == carol_id) }).await;

    // after the ban, new messages reach Bob but not Carol
    tokio::time::sleep(Duration::from_millis(500)).await;
    alice.send_message(&conv, &general, "post-ban secret", None).await.unwrap();
    eventually("bob got post-ban msg", || async { texts(&bob, &conv, &general).await.contains(&"post-ban secret".to_string()) }).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!texts(&carol, &conv, &general).await.contains(&"post-ban secret".to_string()));
    // Carol's posting is refused locally
    assert!(carol.send_message(&conv, &general, "let me back", None).await.is_err());

    // --- Roles: the owner gives Bob a role that may manage the community -----------
    assert!(bob.act(&conv, ActionInput::Rename { name: "Owl Parliament".into() }).await.is_err(), "no permission yet");
    let bob_id = bob.community(&conv).await.unwrap().my_id;
    alice.act(&conv, ActionInput::CreateRole { name: "Steward".into(), color: 0x3366ff, perms: (1 << 10) | (1 << 2) }).await.unwrap();
    let role = alice.community(&conv).await.unwrap().roles.iter().find(|r| r.name == "Steward").unwrap().id.clone();
    alice.act(&conv, ActionInput::AssignRole { member: bob_id.clone(), role: role.clone() }).await.unwrap();
    eventually("bob holds the role", || async {
        bob.community(&conv).await.unwrap().members.iter().any(|m| m.id == bob_id && m.roles.contains(&role))
    })
    .await;
    bob.act(&conv, ActionInput::Rename { name: "Owl Parliament".into() }).await.unwrap();
    eventually("rename everywhere", || async { alice.community(&conv).await.unwrap().name == "Owl Parliament" }).await;
    // Bob cannot act against the owner, even holding a role.
    let alice_id = alice.community(&conv).await.unwrap().my_id;
    assert!(bob.act(&conv, ActionInput::Kick { member: alice_id, reason: String::new() }).await.is_err());

    // --- Channel overwrites: Bob may no longer post in #general --------------------
    alice
        .act(&conv, ActionInput::SetOverwrite {
            scope: "channel".into(),
            scope_id: general.clone(),
            target: "member".into(),
            target_id: bob_id.clone(),
            allow: 0,
            deny: 1,
        })
        .await
        .unwrap();
    // Whether Bob's client has heard yet or not, the message never reaches Alice.
    let _ = bob.send_message(&conv, &general, "should be dropped", None).await;
    eventually("bob sees the overwrite", || async {
        bob.community(&conv).await.unwrap().channels.iter().any(|c| c.id == general && c.my_perms & 1 == 0)
    })
    .await;
    assert!(bob.send_message(&conv, &general, "refused locally", None).await.is_err());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!texts(&alice, &conv, &general).await.contains(&"should be dropped".to_string()));
    alice
        .act(&conv, ActionInput::ClearOverwrite {
            scope: "channel".into(),
            scope_id: general.clone(),
            target: "member".into(),
            target_id: bob_id.clone(),
        })
        .await
        .unwrap();
    eventually("bob may post again", || async {
        bob.community(&conv).await.unwrap().channels.iter().any(|c| c.id == general && c.my_perms & 1 == 1)
    })
    .await;

    // --- Voice key agreement: both derive the same SFrame key -------------------------
    let voice = alice.community(&conv).await.unwrap().channels.iter().find(|c| c.kind == "voice").unwrap().id.clone();
    eventually("same call key", || async {
        let a = alice.call_key(&conv, &voice).await.unwrap();
        let b = bob.call_key(&conv, &voice).await.unwrap();
        a.epoch == b.epoch && a.key == b.key
    })
    .await;

    // --- Attachments ----------------------------------------------------------------
    let data: Vec<u8> = (0..1_500_000u32).map(|i| (i % 251) as u8).collect();
    let msg = alice.send_file(&conv, &general, "big.bin", "application/octet-stream", data.clone(), "a file").await.unwrap();
    eventually("bob sees file msg", || async {
        bob.messages(&conv, &general, None, 20).await.unwrap().iter().any(|m| m.id == msg.id && m.attachments.len() == 1)
    })
    .await;
    let (name, _, got) = bob.attachment(&conv, &msg.id, 0).await.unwrap();
    assert_eq!(name, "big.bin");
    assert_eq!(got, data);

    // --- Persistence: Bob restarts and still has everything --------------------------
    bob.shutdown();
    drop(bob);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let bob = Core::unlock(&dir.path().join("bob"), "test-pass", PassphraseParams::TEST).await.unwrap();
    assert!(texts(&bob, &conv, &general).await.contains(&"post-ban secret".to_string()));
    alice.send_message(&conv, &general, "after restart", None).await.unwrap();
    eventually("bob (restarted) receives", || async { texts(&bob, &conv, &general).await.contains(&"after restart".to_string()) }).await;
    bob.send_message(&conv, &general, "still here", None).await.unwrap();
    eventually("alice gets restarted bob's msg", || async { texts(&alice, &conv, &general).await.contains(&"still here".to_string()) }).await;

    // wrong passphrase is refused
    bob.shutdown();
    assert!(Core::unlock(&dir.path().join("bob"), "nope", PassphraseParams::TEST).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_messages_via_contact_card() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let mut bob_events = bob.subscribe();

    let bob_card = bob.profile().await.card;
    let dm = alice.start_dm(&bob_card, "hey, it's alice").await.unwrap();

    // Bob receives a sealed (X-Wing) DM request in his inbox
    let req = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(umbra_core::CoreEvent::DmRequest(r)) = bob_events.recv().await {
                return r;
            }
        }
    })
    .await
    .expect("dm request");
    assert_eq!(req.from_name, "alice");
    assert_eq!(req.greeting, "hey, it's alice");
    bob.accept_dm(&req.id).await.unwrap();
    eventually("bob in dm", || async { conv_ids(&bob).await.contains(&dm) }).await;

    let ch = alice.community(&dm).await.unwrap().channels[0].id.clone();
    bob.send_message(&dm, &ch, "hi alice!", None).await.unwrap();
    eventually("alice got dm", || async { texts(&alice, &dm, &ch).await.contains(&"hi alice!".to_string()) }).await;
    let list = alice.conversations().await.0;
    let entry = list.iter().find(|c| c.id == dm).unwrap();
    assert!(entry.is_dm);
    assert_eq!(entry.name, "bob");
}

/// A kicked member can come back with a new invite: the stale MLS group and
/// conversation record must not block the Welcome, and old history survives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kicked_member_can_rejoin() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;

    let conv = alice.create_community("Rejoin Test").await.unwrap();
    let general = alice.community(&conv).await.unwrap().channels.iter().find(|c| c.name == "general").unwrap().id.clone();
    bob.join(&alice.create_invite(&conv, 1, 24).await.unwrap()).await.unwrap();
    eventually("bob joined", || async { conv_ids(&bob).await.contains(&conv) }).await;
    eventually("alice sees bob", || async { alice.community(&conv).await.unwrap().members.len() == 2 }).await;
    alice.send_message(&conv, &general, "before kick", None).await.unwrap();
    eventually("bob got message", || async { texts(&bob, &conv, &general).await.contains(&"before kick".to_owned()) }).await;

    let bob_id = bob.community(&conv).await.unwrap().my_id;
    alice.act(&conv, ActionInput::Kick { member: bob_id, reason: "test".into() }).await.unwrap();
    eventually("bob removed", || async { !conv_ids(&bob).await.contains(&conv) }).await;
    eventually("alice alone", || async { alice.community(&conv).await.unwrap().members.len() == 1 }).await;
    alice.send_message(&conv, &general, "while away", None).await.unwrap();

    // Rejoin with a fresh invite.
    bob.join(&alice.create_invite(&conv, 1, 24).await.unwrap()).await.unwrap();
    eventually("bob rejoined", || async { conv_ids(&bob).await.contains(&conv) }).await;
    eventually("alice sees bob again", || async { alice.community(&conv).await.unwrap().members.len() == 2 }).await;
    alice.send_message(&conv, &general, "after rejoin", None).await.unwrap();
    eventually("bob got new message", || async { texts(&bob, &conv, &general).await.contains(&"after rejoin".to_owned()) }).await;
    let t = texts(&bob, &conv, &general).await;
    assert!(t.contains(&"before kick".to_owned()), "old history kept: {t:?}");
    assert!(!t.contains(&"while away".to_owned()), "no access to messages sent while removed: {t:?}");
}

/// The relay a member hosts is at 127.0.0.1 for them and at a public address
/// for everyone else: what they share must name the public one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hosted_relay_is_shared_at_its_public_address() {
    let relay = spawn_relay().await;
    let public = relay.replace("127.0.0.1", "203.0.113.5");
    let dir = tempfile::tempdir().unwrap();
    let host = client(&dir, "host", &relay).await;
    let old = host.create_community("Den").await.unwrap();
    assert_eq!(host.community(&old).await.unwrap().relays, vec![relay.clone()]);

    // The relay opens to the internet: the community moves to its public
    // address, and invites and new communities name it from then on.
    assert_eq!(host.set_public_relay(&relay, Some(public.clone())).await.unwrap(), 1);
    assert_eq!(host.community(&old).await.unwrap().relays, vec![public.clone()]);
    let invite = umbra_proto::Invite::decode(&host.create_invite(&old, 1, 24).await.unwrap()).unwrap();
    assert_eq!(invite.relays, vec![public.clone()]);
    // The public address does not answer here (it is a documentation
    // address), yet the host stays online: it dials its own relay here.
    eventually("the host reaches its relay under its public name", || async {
        host.status().await.relays.iter().any(|(r, up)| *r == public && *up)
    })
    .await;
    let new = host.create_community("Annex").await.unwrap();
    assert_eq!(host.community(&new).await.unwrap().relays, vec![public.clone()]);

    // The provider hands out a new IP: communities follow it.
    let moved = relay.replace("127.0.0.1", "198.51.100.7");
    assert_eq!(host.set_public_relay(&relay, Some(moved.clone())).await.unwrap(), 2);
    assert_eq!(host.community(&old).await.unwrap().relays, vec![moved.clone()]);

    // Back to this computer only: nothing changes back, and a loopback
    // address is never taken as one others can use.
    assert_eq!(host.set_public_relay(&relay, None).await.unwrap(), 0);
    assert_eq!(host.set_public_relay(&relay, Some("http://127.0.0.1:1".into())).await.unwrap(), 0);
}

/// Members still on the old relay hear that the community moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_to_another_relay_reaches_members_on_the_old_one() {
    let (old, new) = (spawn_relay().await, spawn_relay().await);
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &old).await;
    let bob = client(&dir, "bob", &old).await;
    let conv = alice.create_community("Movers").await.unwrap();
    bob.join(&alice.create_invite(&conv, 1, 24).await.unwrap()).await.unwrap();
    eventually("bob joined", || async { conv_ids(&bob).await.contains(&conv) }).await;
    alice.act(&conv, ActionInput::SetRelays { relays: vec![new.clone()] }).await.unwrap();
    eventually("bob moved too", || async { bob.community(&conv).await.is_ok_and(|c| c.relays == vec![new.clone()]) }).await;
}

/// A community has one join waiting at most, and it can be called off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_pending_join_per_community_and_it_can_be_cancelled() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let conv = alice.create_community("Quiet").await.unwrap();
    let (first, second) = (alice.create_invite(&conv, 1, 24).await.unwrap(), alice.create_invite(&conv, 1, 24).await.unwrap());
    // Nobody is around to admit him.
    alice.shutdown();
    bob.join(&first).await.unwrap();
    let again = bob.join(&second).await.unwrap();
    let pending = bob.conversations().await.1;
    assert_eq!(pending.iter().map(|p| p.id.clone()).collect::<Vec<_>>(), vec![again.clone()], "the newer attempt replaces the older");
    bob.cancel_join(&again).await.unwrap();
    assert!(bob.conversations().await.1.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_who_left_can_join_again() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let conv = alice.create_community("Revolving Door").await.unwrap();
    let general = alice.community(&conv).await.unwrap().channels.iter().find(|c| c.name == "general").unwrap().id.clone();
    for round in 0..2 {
        bob.join(&alice.create_invite(&conv, 1, 24).await.unwrap()).await.unwrap();
        eventually("bob is in", || async { conv_ids(&bob).await.contains(&conv) }).await;
        eventually("alice sees bob", || async { alice.community(&conv).await.unwrap().members.len() == 2 }).await;
        let text = format!("round {round}");
        alice.send_message(&conv, &general, &text, None).await.unwrap();
        eventually("bob reads", || async { texts(&bob, &conv, &general).await.contains(&text) }).await;
        bob.leave(&conv).await.unwrap();
        eventually("alice sees bob go", || async { alice.community(&conv).await.unwrap().members.len() == 1 }).await;
    }
}

/// A member whose leave never reached the others (here: their device is
/// gone, restored from the recovery phrase) comes back with an invite: the
/// community still counts them in, so they sign their leave first and are
/// admitted after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_the_community_still_counts_can_join_again() {
    // The seat need not be quiet first here: `attacks` tests that rule.
    Core::debug_set_rejoin_quiet(0);
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let settings = Settings { relays: vec![relay.clone()], anonymity: Anonymity::Standard, ..Default::default() };
    let (bob, phrase) =
        Core::create_with(&dir.path().join("bob"), "test-pass", "bob", settings.clone(), umbra_core::Prefs::direct(), PassphraseParams::TEST).await.unwrap();
    let conv = alice.create_community("Lost and Found").await.unwrap();
    let general = alice.community(&conv).await.unwrap().channels.iter().find(|c| c.name == "general").unwrap().id.clone();
    bob.join(&alice.create_invite(&conv, 1, 24).await.unwrap()).await.unwrap();
    eventually("bob is in", || async { conv_ids(&bob).await.contains(&conv) }).await;
    eventually("alice sees bob", || async { alice.community(&conv).await.unwrap().members.len() == 2 }).await;
    // The device is lost without a word to anyone.
    bob.shutdown();
    drop(bob);
    let bob = Core::restore(&dir.path().join("bob-again"), "test-pass", &phrase, "bob", settings, umbra_core::Prefs::direct(), PassphraseParams::TEST)
        .await
        .unwrap();
    bob.join(&alice.create_invite(&conv, 1, 24).await.unwrap()).await.unwrap();
    eventually("bob is back in", || async { conv_ids(&bob).await.contains(&conv) }).await;
    eventually("alice counts bob once", || async { alice.community(&conv).await.unwrap().members.len() == 2 }).await;
    alice.send_message(&conv, &general, "welcome back", None).await.unwrap();
    eventually("bob reads", || async { texts(&bob, &conv, &general).await.contains(&"welcome back".to_string()) }).await;
}

/// Leaving needs a relay to tell the others: without one they would count
/// the member in for good and refuse them when they come back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leaving_while_no_relay_answers_is_refused() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let conv = alice.create_community("Stay Put").await.unwrap();
    bob.join(&alice.create_invite(&conv, 1, 24).await.unwrap()).await.unwrap();
    eventually("bob is in", || async { conv_ids(&bob).await.contains(&conv) }).await;
    bob.shutdown();
    assert!(bob.leave(&conv).await.is_err(), "offline, the leave is refused");
    assert!(conv_ids(&bob).await.contains(&conv), "and nothing was deleted");
}
