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

    // --- Bob removes the friend: the DM stays, and neither side is left with a
    // request (Alice's yes ends with the friendship, Bob's is not a pending one).
    bob.set_friend(&dm, false).await.unwrap();
    assert_eq!(friend_state(&bob, &dm).await, None);
    eventually("alice sees no friendship", || async { friend_state(&alice, &dm).await.is_none() }).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(friend_state(&bob, &dm).await, None, "the request must not come back");
    assert_eq!(friend_state(&alice, &dm).await, None);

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

    // --- Carol asks Alice to be friends in their DM, and Alice declines --------------
    carol.set_friend(&dm2, true).await.unwrap();
    eventually("alice sees carol's request", || async { friend_state(&alice, &dm2).await == Some("incoming") }).await;
    alice.set_friend(&dm2, false).await.unwrap();
    assert_eq!(friend_state(&alice, &dm2).await, None);
    eventually("carol's request ends", || async { friend_state(&carol, &dm2).await.is_none() }).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(friend_state(&alice, &dm2).await, None, "a declined request must not come back");
    assert_eq!(friend_state(&carol, &dm2).await, None);
    assert!(alice.conversations().await.0.iter().any(|s| s.id == dm2), "declining keeps the DM");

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

async fn texts(c: &Core, conv: &str) -> Vec<String> {
    let Ok(com) = c.community(conv).await else { return vec![] };
    let Some(ch) = com.channels.first() else { return vec![] };
    c.messages(conv, &ch.id, None, 100).await.map(|m| m.into_iter().map(|m| m.text).collect()).unwrap_or_default()
}

async fn say(c: &Core, conv: &str, text: &str) {
    let ch = c.community(conv).await.unwrap().channels[0].id.clone();
    c.send_message(conv, &ch, text, None).await.unwrap();
}

async fn requests_from(c: &Core, name: &str) -> Vec<umbra_core::DmRequestDto> {
    c.conversations().await.2.into_iter().filter(|r| r.from_name == name).collect()
}

async fn in_dm_together(a: &Core, b: &Core, dm: &str) {
    for c in [a, b] {
        eventually("both in the DM", || async {
            c.conversations().await.0.iter().any(|s| s.id == dm && s.peer.is_some() && s.status == "active")
        })
        .await;
    }
}

/// Closing a DM deletes it on your side. When the other person writes again,
/// that arrives as a new message request, whoever started the conversation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_dm_comes_back_as_a_request() {
    let _ = tracing_subscriber::fmt().with_env_filter("umbra_core=debug,warn").with_test_writer().try_init();
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;

    let dm = alice.start_dm(&bob.profile().await.card, "hello bob").await.unwrap();
    eventually("bob gets the request", || async { !requests_from(&bob, "alice").await.is_empty() }).await;
    let req = requests_from(&bob, "alice").await.remove(0);
    assert_eq!(req.greeting, "hello bob");
    bob.accept_dm(&req.id).await.unwrap();
    in_dm_together(&alice, &bob, &dm).await;
    say(&alice, &dm, "one").await;
    eventually("bob reads one", || async { texts(&bob, &dm).await.contains(&"one".to_owned()) }).await;
    // Each side learns the other's card inside the DM.
    tokio::time::sleep(Duration::from_secs(3)).await;

    // --- The person who started it closes it ------------------------------------
    alice.leave(&dm).await.unwrap();
    assert!(!alice.conversations().await.0.iter().any(|s| s.id == dm));
    eventually("bob sees alice gone", || async {
        bob.conversations().await.0.iter().any(|s| s.id == dm && s.peer.is_none())
    })
    .await;
    let name = bob.conversations().await.0.into_iter().find(|s| s.id == dm).unwrap().name;
    assert_eq!(name, "alice", "a DM the other person closed still shows who it was with");
    say(&bob, &dm, "are you there?").await;
    eventually("alice gets a new request", || async { !requests_from(&alice, "bob").await.is_empty() }).await;
    assert_eq!(requests_from(&alice, "bob").await[0].greeting, "are you there?");
    // More messages stay one request, showing the latest.
    say(&bob, &dm, "hello??").await;
    eventually("the request shows the latest message", || async {
        requests_from(&alice, "bob").await.iter().any(|r| r.greeting == "hello??")
    })
    .await;
    assert_eq!(requests_from(&alice, "bob").await.len(), 1);

    let req = requests_from(&alice, "bob").await.remove(0);
    alice.accept_dm(&req.id).await.unwrap();
    in_dm_together(&alice, &bob, &dm).await;
    say(&bob, &dm, "welcome back").await;
    eventually("alice reads it", || async { texts(&alice, &dm).await.contains(&"welcome back".to_owned()) }).await;
    say(&alice, &dm, "thanks").await;
    eventually("bob reads the reply", || async { texts(&bob, &dm).await.contains(&"thanks".to_owned()) }).await;
    assert!(!texts(&alice, &dm).await.contains(&"one".to_owned()), "deleted messages stay deleted");
    tokio::time::sleep(Duration::from_secs(3)).await;

    // --- Now the other one closes it --------------------------------------------
    bob.leave(&dm).await.unwrap();
    eventually("alice sees bob gone", || async {
        alice.conversations().await.0.iter().any(|s| s.id == dm && s.peer.is_none())
    })
    .await;
    say(&alice, &dm, "come back").await;
    eventually("bob gets a new request", || async {
        requests_from(&bob, "alice").await.iter().any(|r| r.greeting == "come back")
    })
    .await;
    let req = requests_from(&bob, "alice").await.remove(0);
    bob.accept_dm(&req.id).await.unwrap();
    in_dm_together(&alice, &bob, &dm).await;
    say(&alice, &dm, "good").await;
    eventually("bob reads it", || async { texts(&bob, &dm).await.contains(&"good".to_owned()) }).await;
}

/// Blocking is enforced by the core, not just hidden in the UI.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_people_cannot_reach_you() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let carol = client(&dir, "carol", &relay).await;

    let dm = alice.start_dm(&bob.profile().await.card, "hi").await.unwrap();
    eventually("bob gets the request", || async { !requests_from(&bob, "alice").await.is_empty() }).await;
    let req = requests_from(&bob, "alice").await.remove(0);
    bob.accept_dm(&req.id).await.unwrap();
    in_dm_together(&alice, &bob, &dm).await;
    let bob_id = alice.conversations().await.0.into_iter().find(|s| s.id == dm).unwrap().peer.unwrap();
    assert_eq!(req.from_id, bob.conversations().await.0.into_iter().find(|s| s.id == dm).unwrap().peer.unwrap());
    tokio::time::sleep(Duration::from_secs(3)).await;

    // --- In the DM: no typing indicator from someone blocked --------------------
    let block = |on: bool| {
        let mut p = alice.prefs();
        p.blocked = if on { vec![format!("{dm}:{bob_id}")] } else { vec![] };
        p
    };
    alice.update_prefs(block(true)).await.unwrap();
    let mut events = alice.subscribe();
    let ch = bob.community(&dm).await.unwrap().channels[0].id.clone();
    bob.typing(&dm, &ch).await.unwrap();
    say(&bob, &dm, "still here").await;
    // The message is kept (the UI collapses it); the typing signal before it is not shown.
    eventually("alice has the message", || async { texts(&alice, &dm).await.contains(&"still here".to_owned()) }).await;
    while let Ok(e) = events.try_recv() {
        assert!(!matches!(e, umbra_core::CoreEvent::Typing { .. }), "typing from a blocked person got through");
    }

    // --- After closing the DM: no request from someone blocked ------------------
    alice.update_prefs(block(false)).await.unwrap();
    alice.leave(&dm).await.unwrap();
    eventually("bob sees alice gone", || async {
        bob.conversations().await.0.iter().any(|s| s.id == dm && s.peer.is_none())
    })
    .await;
    say(&bob, &dm, "one").await;
    eventually("alice gets a request", || async { !requests_from(&alice, "bob").await.is_empty() }).await;
    // Blocking removes the request that is already there, and stops new ones.
    alice.update_prefs(block(true)).await.unwrap();
    assert!(requests_from(&alice, "bob").await.is_empty());
    say(&bob, &dm, "two").await;
    let card = alice.profile().await.card;
    let _ = bob.start_dm(&card, "let me in").await.unwrap();
    let _ = bob.add_friend(&card).await;
    // Someone else still gets through.
    carol.start_dm(&card, "hi from carol").await.unwrap();
    eventually("carol's request arrives", || async { !requests_from(&alice, "carol").await.is_empty() }).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(requests_from(&alice, "bob").await.is_empty(), "a blocked person's request got through");

    // --- Unblocking lets them ask again -----------------------------------------
    alice.update_prefs(block(false)).await.unwrap();
    say(&bob, &dm, "three").await;
    eventually("alice gets bob's request again", || async {
        requests_from(&alice, "bob").await.iter().any(|r| r.greeting == "three")
    })
    .await;
}

/// "It says people are typing when they're not": a typing signal is shown
/// only while it is live. One fetched late from the relay (after being
/// offline or locked) is not replayed as typing now, and your own never shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_typing_is_not_replayed() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;

    let dm = alice.start_dm(&bob.profile().await.card, "hi").await.unwrap();
    eventually("bob gets the request", || async { !requests_from(&bob, "alice").await.is_empty() }).await;
    let req = requests_from(&bob, "alice").await.remove(0);
    bob.accept_dm(&req.id).await.unwrap();
    in_dm_together(&alice, &bob, &dm).await;
    let ch = bob.community(&dm).await.unwrap().channels[0].id.clone();
    let typing = |rx: &mut tokio::sync::broadcast::Receiver<umbra_core::CoreEvent>| {
        let mut n = 0;
        while let Ok(e) = rx.try_recv() {
            if matches!(e, umbra_core::CoreEvent::Typing { .. }) {
                n += 1;
            }
        }
        n
    };

    // --- Live: alice sees bob typing; bob does not see himself ------------------
    let mut seen = alice.subscribe();
    let mut own = bob.subscribe();
    bob.typing(&dm, &ch).await.unwrap();
    let mut got = 0;
    eventually("alice sees bob typing", || {
        got += typing(&mut seen);
        let done = got > 0;
        async move { done }
    })
    .await;
    say(&bob, &dm, "live").await;
    eventually("alice has the message", || async { texts(&alice, &dm).await.contains(&"live".to_owned()) }).await;
    assert_eq!(typing(&mut own), 0, "your own typing was shown back to you");

    // --- Stale: bob typed while alice was away -----------------------------------
    alice.shutdown();
    drop(seen);
    drop(alice);
    bob.typing(&dm, &ch).await.unwrap();
    tokio::time::sleep(Duration::from_secs(17)).await;
    say(&bob, &dm, "while you were away").await;
    let alice = Core::unlock(&dir.path().join("alice"), "test-pass", PassphraseParams::TEST).await.unwrap();
    let mut seen = alice.subscribe();
    eventually("alice catches up", || async { texts(&alice, &dm).await.contains(&"while you were away".to_owned()) }).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(typing(&mut seen), 0, "an old typing signal was replayed as live");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn friend_requests_cannot_be_forged_or_outlive_a_cancel() {
    let _ = tracing_subscriber::fmt().with_env_filter("umbra_core=debug,warn").with_test_writer().try_init();
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let mallory = client(&dir, "mallory", &relay).await;
    let alice_card = alice.profile().await.card;
    let bob_card = bob.profile().await.card;

    // --- Mallory sends Bob a friend request wearing Alice's public card --------
    mallory.debug_forged_friend_request(&bob_card, &alice_card).await.unwrap();
    // A genuine one from Mallory, sent after it, shows the inbox works.
    mallory.add_friend(&bob_card).await.unwrap();
    eventually("bob gets mallory's real request", || async { !requests_from(&bob, "mallory").await.is_empty() }).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(requests_from(&bob, "alice").await.is_empty(), "a request in alice's name that alice never sent");

    // --- Alice cancels a request before Bob answers: accepting it lets him in to
    // nothing, and no request is left on either side.
    let dm = alice.add_friend(&bob_card).await.unwrap();
    eventually("bob gets alice's request", || async { !requests_from(&bob, "alice").await.is_empty() }).await;
    alice.set_friend(&dm, false).await.unwrap();
    assert_eq!(friend_state(&alice, &dm).await, None, "the cancel shows at once");
    tokio::time::sleep(Duration::from_secs(2)).await;
    let req = requests_from(&bob, "alice").await.remove(0);
    let _ = bob.accept_dm(&req.id).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let alice_dm = alice.community(&dm).await.unwrap();
    assert_eq!(alice_dm.members.len(), 1, "a withdrawn request's invite must not admit anyone");
    assert_eq!(friend_state(&alice, &dm).await, None);
}

async fn listed(c: &Core, dm: &str) -> bool {
    c.conversations().await.0.iter().any(|s| s.id == dm)
}

/// Closing a DM is one-sided: it is hidden on your side only, nothing reaches
/// the other person, and it comes back (with its history) once either of you
/// writes again. A DM with nobody else left in it goes for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_a_dm_only_hides_it_on_your_side() {
    let _ = tracing_subscriber::fmt().with_env_filter("umbra_core=debug,warn").with_test_writer().try_init();
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;

    let bob_card = bob.profile().await.card;
    let dm = alice.start_dm(&bob_card, "hello bob").await.unwrap();
    eventually("bob gets the request", || async { !requests_from(&bob, "alice").await.is_empty() }).await;
    bob.accept_dm(&requests_from(&bob, "alice").await[0].id).await.unwrap();
    in_dm_together(&alice, &bob, &dm).await;
    say(&alice, &dm, "one").await;
    eventually("bob reads one", || async { texts(&bob, &dm).await.contains(&"one".to_owned()) }).await;
    tokio::time::sleep(Duration::from_secs(3)).await;

    // --- Alice closes it: hidden for her, nothing changes for Bob ------------------
    alice.close_dm(&dm).await.unwrap();
    assert!(!listed(&alice, &dm).await, "a closed DM leaves the list");
    tokio::time::sleep(Duration::from_secs(2)).await;
    let theirs = bob.conversations().await.0.into_iter().find(|s| s.id == dm).unwrap();
    assert!(theirs.peer.is_some(), "the other side is not told");

    // --- Bob writes: it comes back with its history -------------------------------
    say(&bob, &dm, "still there?").await;
    eventually("alice's DM comes back", || async { listed(&alice, &dm).await }).await;
    eventually("alice reads it", || async { texts(&alice, &dm).await.contains(&"still there?".to_owned()) }).await;
    assert!(texts(&alice, &dm).await.contains(&"one".to_owned()), "closing keeps the history");
    assert!(requests_from(&alice, "bob").await.is_empty(), "it is the same DM, not a new request");

    // --- Opening it again from his card goes back to the same DM ------------------
    alice.close_dm(&dm).await.unwrap();
    assert!(!listed(&alice, &dm).await);
    assert_eq!(alice.start_dm(&bob_card, "").await.unwrap(), dm);
    assert!(listed(&alice, &dm).await);

    // --- Once Bob has left, closing forgets it -------------------------------------
    bob.leave(&dm).await.unwrap();
    eventually("alice sees bob gone", || async {
        alice.conversations().await.0.iter().any(|s| s.id == dm && s.peer.is_none())
    })
    .await;
    alice.close_dm(&dm).await.unwrap();
    assert!(!listed(&alice, &dm).await);
    assert!(alice.community(&dm).await.is_err(), "a DM with nobody left is forgotten");
}

/// Sending a friend request again (after a relay failed, or a double click)
/// goes to the same DM, so the other person sees one request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resent_friend_request_is_one_request() {
    let _ = tracing_subscriber::fmt().with_env_filter("umbra_core=debug,warn").with_test_writer().try_init();
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let card = bob.profile().await.card;

    let dm = alice.add_friend(&card).await.unwrap();
    for _ in 0..3 {
        assert_eq!(alice.add_friend(&card).await.unwrap(), dm, "sent again into the same DM");
    }
    assert_eq!(alice.start_dm(&card, "hi").await.unwrap(), dm, "a DM to them goes there too");
    let pending = alice.conversations().await.0.into_iter().filter(|s| s.id == dm || s.name == "bob").count();
    assert_eq!(pending, 1, "one pending DM on alice's side");

    eventually("bob gets the request", || async { !requests_from(&bob, "alice").await.is_empty() }).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let reqs = requests_from(&bob, "alice").await;
    assert_eq!(reqs.len(), 1, "one request however often it was sent");
    assert!(reqs[0].friend, "still a friend request after a plain DM to the same place");

    bob.accept_dm(&reqs[0].id).await.unwrap();
    in_dm_together(&alice, &bob, &dm).await;
    eventually("friends", || async { friend_state(&bob, &dm).await == Some("friends") }).await;
}

/// Copies of a request that arrive in separate DMs (sent before this was
/// fixed, or through a community and a card) go away once one is accepted,
/// and copies arriving later are not shown at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn other_requests_go_once_one_is_accepted() {
    let _ = tracing_subscriber::fmt().with_env_filter("umbra_core=debug,warn").with_test_writer().try_init();
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;

    let conv = alice.create_community("Hangout").await.unwrap();
    let link = alice.create_invite(&conv, 10, 24).await.unwrap();
    bob.join(&link).await.unwrap();
    for c in [&alice, &bob] {
        eventually("2 members", || async { c.community(&conv).await.is_ok_and(|x| x.members.len() == 2) }).await;
    }
    let bob_member = bob.community(&conv).await.unwrap().my_id;

    // Two requests in two DMs: one from the member list, one from his card.
    let via_community = alice.message_member(&conv, &bob_member, true, "").await.unwrap();
    let via_card = alice.add_friend(&bob.profile().await.card).await.unwrap();
    assert_ne!(via_community, via_card);
    eventually("bob gets both", || async { requests_from(&bob, "alice").await.len() == 2 }).await;

    let keep = requests_from(&bob, "alice").await.into_iter().find(|r| r.via.is_none()).unwrap();
    bob.accept_dm(&keep.id).await.unwrap();
    assert!(requests_from(&bob, "alice").await.is_empty(), "the other copy went with the accept");
    in_dm_together(&alice, &bob, &via_card).await;
    eventually("friends", || async { friend_state(&bob, &via_card).await == Some("friends") }).await;

    // A copy that turns up now is old news.
    alice.message_member(&conv, &bob_member, true, "").await.unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(requests_from(&bob, "alice").await.is_empty(), "no request from a friend");
}
