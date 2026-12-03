//! Friends and messaging community members, over a real relay.

use std::{future::Future, time::Duration};

use umbra_core::{Anonymity, Core, Settings};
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
    let settings = Settings { relays: vec![relay.to_owned()], anonymity: Anonymity::Standard, ..Default::default() };
    // Relays only, like the other end-to-end tests: no hop routing.
    Core::create_with(&dir.path().join(name), "test-pass", name, settings, umbra_core::Prefs::direct(), PassphraseParams::TEST)
        .await
        .unwrap()
        .0
}

async fn eventually<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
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

async fn friend_state(c: &Core, dm: &str) -> Option<&'static str> {
    c.conversations().await.0.into_iter().find(|s| s.id == dm).and_then(|s| s.friend)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn befriend_and_message_community_members() {
    let _ = tracing_subscriber::fmt().with_env_filter("umbra_core=debug,warn").with_test_writer().try_init();
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let carol = client(&dir, "carol", &relay).await;

    let conv = alice.create_community("Hangout").await.unwrap();
    let link = alice.create_invite(&conv, 10, 24).await.unwrap();
    for c in [&bob, &carol] {
        c.join(&link).await.unwrap();
        eventually("joined", || async { c.community(&conv).await.is_ok() }).await;
    }
    for c in [&alice, &bob, &carol] {
        eventually("3 members", || async { c.community(&conv).await.unwrap().members.len() == 3 }).await;
    }
    let alice_id = alice.community(&conv).await.unwrap().my_id;
    let bob_id = bob.community(&conv).await.unwrap().my_id;

    // --- Alice sends Bob a friend request from the member list ------------------
    let dm = alice.message_member(&conv, &bob_id, true, "").await.unwrap();
    assert_eq!(friend_state(&alice, &dm).await, Some("outgoing"));
    let dm_name = alice.conversations().await.0.into_iter().find(|s| s.id == dm).unwrap().name;
    assert_eq!(dm_name, "bob", "a pending DM shows who it went to");
    eventually("bob gets the friend request", || async { !bob.conversations().await.2.is_empty() }).await;
    let req = bob.conversations().await.2.remove(0);
    assert!(req.friend);
    assert_eq!(req.from_name, "alice");
    assert_eq!(req.via.as_deref(), Some("Hangout"));
    // Only Bob could open it.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(carol.conversations().await.2.is_empty(), "carol must not see a request meant for bob");

    bob.accept_dm(&req.id).await.unwrap();
    eventually("bob is in the DM", || async { bob.conversations().await.0.iter().any(|s| s.id == dm) }).await;
    eventually("alice sees friends", || async { friend_state(&alice, &dm).await == Some("friends") }).await;
    eventually("bob sees friends", || async { friend_state(&bob, &dm).await == Some("friends") }).await;
    let summary = alice.conversations().await.0.into_iter().find(|s| s.id == dm).unwrap();
    assert!(summary.peer.is_some());

    // --- Bob removes the friend: the DM stays, Alice's side is just a request ----
    bob.set_friend(&dm, false).await.unwrap();
    assert_eq!(friend_state(&bob, &dm).await, Some("incoming"));
    eventually("alice sees outgoing", || async { friend_state(&alice, &dm).await == Some("outgoing") }).await;

    // --- Carol sends Alice a plain message request --------------------------------
    let dm2 = carol.message_member(&conv, &alice_id, false, "hi alice").await.unwrap();
    eventually("alice gets carol's request", || async {
        alice.conversations().await.2.iter().any(|r| r.from_name == "carol")
    })
    .await;
    let req = alice.conversations().await.2.into_iter().find(|r| r.from_name == "carol").unwrap();
    assert!(!req.friend);
    assert_eq!(req.greeting, "hi alice");
    alice.accept_dm(&req.id).await.unwrap();
    eventually("alice in carol's DM", || async { alice.conversations().await.0.iter().any(|s| s.id == dm2) }).await;
    assert_eq!(friend_state(&alice, &dm2).await, None);
    assert_eq!(friend_state(&carol, &dm2).await, None);

    // --- A friend request from a pasted contact card -------------------------------
    let card = carol.profile().await.card;
    let dm3 = bob.add_friend(&card).await.unwrap();
    eventually("carol gets bob's card request", || async {
        carol.conversations().await.2.iter().any(|r| r.from_name == "bob" && r.friend && r.via.is_none())
    })
    .await;
    let req = carol.conversations().await.2.into_iter().find(|r| r.from_name == "bob").unwrap();
    carol.accept_dm(&req.id).await.unwrap();
    eventually("bob and carol are friends", || async {
        friend_state(&bob, &dm3).await == Some("friends") && friend_state(&carol, &dm3).await == Some("friends")
    })
    .await;
}
