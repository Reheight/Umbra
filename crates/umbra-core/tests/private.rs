//! Private channels: their own MLS group, with membership that follows the
//! ledger (roles and overwrites), over a real relay.

use std::{future::Future, time::Duration};

use umbra_core::{ActionInput, Anonymity, Core, Settings};
use umbra_crypto::kdf::PassphraseParams;
use umbra_relay::{Relay, RelayConfig, router};

const VIEW: u64 = 1 << 13;

async fn spawn_relay() -> String {
    let relay = Relay::new(RelayConfig { pow_bits: 6, ..Default::default() }).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router(relay)).await.unwrap() });
    format!("http://{addr}")
}

async fn client(dir: &tempfile::TempDir, name: &str, relay: &str) -> Core {
    let settings = Settings { relays: vec![relay.to_owned()], anonymity: Anonymity::Standard, ..Default::default() };
    Core::create_with(&dir.path().join(name), "test-pass", name, settings, umbra_core::Prefs::direct(), PassphraseParams::TEST).await.unwrap().0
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

/// Whether `c` sees `channel` and holds its keys.
async fn has_keys(c: &Core, conv: &str, channel: &str) -> bool {
    c.community(conv).await.unwrap().channels.iter().any(|ch| ch.id == channel && ch.keys)
}

async fn sees(c: &Core, conv: &str, channel: &str) -> bool {
    c.community(conv).await.unwrap().channels.iter().any(|ch| ch.id == channel)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_channel_membership_follows_the_ledger() {
    let _ = tracing_subscriber::fmt().with_env_filter("umbra_core=debug,warn").with_test_writer().try_init();
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let carol = client(&dir, "carol", &relay).await;

    let conv = alice.create_community("Back Room").await.unwrap();
    let link = alice.create_invite(&conv, 10, 24).await.unwrap();
    bob.join(&link).await.unwrap();
    eventually("bob joined", || async { bob.community(&conv).await.is_ok() }).await;
    carol.join(&link).await.unwrap();
    eventually("carol joined", || async { carol.community(&conv).await.is_ok() }).await;
    for c in [&alice, &bob, &carol] {
        eventually("3 members", || async { c.community(&conv).await.unwrap().members.len() == 3 }).await;
    }
    let bob_id = bob.community(&conv).await.unwrap().my_id;
    let carol_id = carol.community(&conv).await.unwrap().my_id;

    // --- A private channel for the "Inner" role ---------------------------------
    alice.act(&conv, ActionInput::CreateRole { name: "Inner".into(), color: 0, perms: 0 }).await.unwrap();
    let inner = alice.community(&conv).await.unwrap().roles.iter().find(|r| r.name == "Inner").unwrap().id.clone();
    alice.act(&conv, ActionInput::AssignRole { member: bob_id.clone(), role: inner.clone() }).await.unwrap();
    alice
        .act(&conv, ActionInput::CreateChannel { name: "secret".into(), kind: "text".into(), topic: String::new(), category: None })
        .await
        .unwrap();
    let secret = alice.community(&conv).await.unwrap().channels.iter().find(|c| c.name == "secret").unwrap().id.clone();
    let ow = |target: &str, id: &str, allow: u64, deny: u64| ActionInput::SetOverwrite {
        scope: "channel".into(),
        scope_id: secret.clone(),
        target: target.into(),
        target_id: id.into(),
        allow,
        deny,
    };
    alice.act(&conv, ow("role", &inner, VIEW, 0)).await.unwrap();
    alice.act(&conv, ow("role", &"00".repeat(16), 0, VIEW)).await.unwrap();

    eventually("alice founds the channel group", || async { has_keys(&alice, &conv, &secret).await }).await;
    eventually("bob is let in", || async { has_keys(&bob, &conv, &secret).await }).await;
    eventually("carol no longer sees it", || async { !sees(&carol, &conv, &secret).await }).await;

    alice.send_message(&conv, &secret, "for insiders", None).await.unwrap();
    eventually("bob reads it", || async { texts(&bob, &conv, &secret).await.contains(&"for insiders".to_string()) }).await;
    bob.send_message(&conv, &secret, "got it", None).await.unwrap();
    eventually("alice reads bob", || async { texts(&alice, &conv, &secret).await.contains(&"got it".to_string()) }).await;
    // Carol is in the community but not the channel: she cannot post there.
    assert!(carol.send_message(&conv, &secret, "let me in", None).await.is_err());

    // --- Carol gets the role: she can read what is posted from now on -------------
    alice.act(&conv, ActionInput::AssignRole { member: carol_id.clone(), role: inner.clone() }).await.unwrap();
    eventually("carol is let in", || async { has_keys(&carol, &conv, &secret).await }).await;
    // Carol can join from the Welcome before Alice has seen her own commit come
    // back; until then Alice still writes at the old epoch, which Carol was
    // never part of. A post from Carol that Alice reads shows Alice has moved on.
    carol.send_message(&conv, &secret, "hi all", None).await.unwrap();
    eventually("alice reads carol", || async { texts(&alice, &conv, &secret).await.contains(&"hi all".to_string()) }).await;
    alice.send_message(&conv, &secret, "welcome carol", None).await.unwrap();
    eventually("carol reads new posts", || async { texts(&carol, &conv, &secret).await.contains(&"welcome carol".to_string()) })
        .await;
    let seen = texts(&carol, &conv, &secret).await;
    assert!(!seen.contains(&"for insiders".to_string()), "no history from before carol was added: {seen:?}");

    // --- Bob loses the role: removed from the group -------------------------------
    alice.act(&conv, ActionInput::UnassignRole { member: bob_id.clone(), role: inner.clone() }).await.unwrap();
    eventually("bob no longer sees it", || async { !sees(&bob, &conv, &secret).await }).await;
    eventually("bob's device is removed from the group", || async {
        // Alice and Carol process the removal commit; posting works throughout.
        alice.send_message(&conv, &secret, "probe", None).await.is_ok()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    alice.send_message(&conv, &secret, "after bob", None).await.unwrap();
    eventually("carol reads it", || async { texts(&carol, &conv, &secret).await.contains(&"after bob".to_string()) }).await;

    // Bob is let back in later: he gets new posts, never the one in between.
    alice.act(&conv, ActionInput::AssignRole { member: bob_id.clone(), role: inner.clone() }).await.unwrap();
    eventually("bob is let back in", || async { has_keys(&bob, &conv, &secret).await }).await;
    bob.send_message(&conv, &secret, "back again", None).await.unwrap();
    eventually("alice reads bob again", || async { texts(&alice, &conv, &secret).await.contains(&"back again".to_string()) }).await;
    alice.send_message(&conv, &secret, "bob is back", None).await.unwrap();
    eventually("bob reads it", || async { texts(&bob, &conv, &secret).await.contains(&"bob is back".to_string()) }).await;
    let seen = texts(&bob, &conv, &secret).await;
    assert!(!seen.contains(&"after bob".to_string()), "bob could not decrypt while out: {seen:?}");

    // --- Kicking a member removes them from the channel group too ----------------
    alice.act(&conv, ActionInput::Kick { member: carol_id.clone(), reason: String::new() }).await.unwrap();
    eventually("carol removed", || async {
        carol.conversations().await.0.iter().any(|c| c.id == conv && c.status == "removed")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    alice.send_message(&conv, &secret, "after the kick", None).await.unwrap();
    eventually("bob reads it", || async { texts(&bob, &conv, &secret).await.contains(&"after the kick".to_string()) }).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!texts(&carol, &conv, &secret).await.contains(&"after the kick".to_string()));

    // --- Making the channel public again puts it back in the community group -------
    alice
        .act(
            &conv,
            ActionInput::ClearOverwrite {
                scope: "channel".into(),
                scope_id: secret.clone(),
                target: "role".into(),
                target_id: "00".repeat(16),
            },
        )
        .await
        .unwrap();
    eventually("public again", || async {
        !alice.community(&conv).await.unwrap().channels.iter().any(|c| c.id == secret && c.private)
    })
    .await;
    eventually("bob sees it as public", || async {
        bob.community(&conv).await.unwrap().channels.iter().any(|c| c.id == secret && !c.private)
    })
    .await;
    alice.send_message(&conv, &secret, "open to all", None).await.unwrap();
    eventually("bob reads it", || async { texts(&bob, &conv, &secret).await.contains(&"open to all".to_string()) }).await;
}
