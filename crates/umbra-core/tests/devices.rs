//! Multi-device, end to end: real clients and a real relay over localhost.

use std::{future::Future, path::Path, sync::Arc, time::Duration};

use tokio::sync::Mutex;
use umbra_core::{ActionInput, Anonymity, Core, CoreEvent, Settings};
use umbra_crypto::kdf::PassphraseParams;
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

async fn has(c: &Core, conv: &str, channel: &str, text: &str) -> bool {
    c.messages(conv, channel, None, 200).await.is_ok_and(|m| m.iter().any(|m| m.text == text))
}

async fn active(c: &Core, conv: &str) -> bool {
    c.conversations().await.0.iter().any(|x| x.id == conv && x.status == "active")
}

/// Alice founds a community and Bob joins. Returns (conv, #general).
async fn pair(alice: &Core, bob: &Core) -> (String, String) {
    let conv = alice.create_community("Night Owls").await.unwrap();
    let general = alice.community(&conv).await.unwrap().channels.iter().find(|c| c.name == "general").unwrap().id.clone();
    let link = alice.create_invite(&conv, 10, 24).await.unwrap();
    bob.join(&link).await.unwrap();
    eventually("bob joined", || async { active(bob, &conv).await }).await;
    eventually("alice sees bob", || async { alice.community(&conv).await.unwrap().members.len() == 2 }).await;
    eventually("bob sees both", || async { bob.community(&conv).await.is_ok_and(|c| c.members.len() == 2) }).await;
    (conv, general)
}

/// Link a new device to `existing`, checking that both sides show the same
/// digits before approving.
async fn link(existing: &Core, dir: &Path, name: &str, history: bool) -> Core {
    let mut events = existing.subscribe();
    let code = existing.link_start().await.unwrap();
    assert!(code.starts_with("umbra-link:"));
    let shown = Arc::new(Mutex::new(None::<String>));
    let shown2 = shown.clone();
    let dir = dir.to_owned();
    let name2 = name.to_owned();
    let new = tokio::spawn(async move {
        Core::link(&dir, "test-pass-2", &code, &name2, None, umbra_core::NetRoute::Hops, umbra_core::Prefs::direct(), P, move |d| {
            *shown2.try_lock().unwrap() = Some(d);
        })
        .await
    });
    let (req_name, digits) = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Ok(CoreEvent::LinkRequest { name, digits }) = events.recv().await {
                return (name, digits);
            }
        }
    })
    .await
    .expect("the existing device hears the new one");
    assert_eq!(req_name, name);
    assert_eq!(shown.lock().await.clone().as_deref(), Some(digits.as_str()), "both devices show the same check digits");
    existing.link_confirm(history).await.unwrap();
    new.await.unwrap().expect("link completes")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_linked_device_gets_conversations_history_and_new_messages() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let (conv, general) = pair(&alice, &bob).await;
    bob.send_message(&conv, &general, "before the laptop", None).await.unwrap();
    eventually("alice has it", || async { has(&alice, &conv, &general, "before the laptop").await }).await;

    // Confirming before the new device has answered is refused.
    alice.link_start().await.unwrap();
    assert!(alice.link_confirm(true).await.is_err());
    alice.link_cancel().await;

    let laptop = link(&alice, &dir.path().join("alice-laptop"), "Laptop", true).await;
    assert_eq!(laptop.profile().await.fingerprint, alice.profile().await.fingerprint, "same identity");
    assert_eq!(laptop.devices().len(), 2);
    assert_eq!(alice.devices().len(), 2);
    assert!(laptop.devices()[0].current && laptop.devices()[0].name == "Laptop");

    eventually("laptop is in the community", || async { active(&laptop, &conv).await }).await;
    eventually("laptop got the history", || async { has(&laptop, &conv, &general, "before the laptop").await }).await;
    // One member, however many devices.
    assert_eq!(bob.community(&conv).await.unwrap().members.len(), 2);
    assert_eq!(laptop.community(&conv).await.unwrap().members.len(), 2);

    // Messages flow to and from the new device.
    bob.send_message(&conv, &general, "to both of you", None).await.unwrap();
    eventually("laptop receives", || async { has(&laptop, &conv, &general, "to both of you").await }).await;
    eventually("phone receives", || async { has(&alice, &conv, &general, "to both of you").await }).await;
    let sent = laptop.send_message(&conv, &general, "from the laptop", None).await.unwrap();
    let alice_id = alice.conversations().await.0.iter().find(|c| c.id == conv).unwrap().my_id.clone();
    assert_eq!(sent.author, alice_id, "the laptop speaks as the same member");
    eventually("bob sees it as alice", || async {
        bob.messages(&conv, &general, None, 50).await.unwrap().iter().any(|m| m.text == "from the laptop" && m.author == alice_id)
    })
    .await;
    eventually("the first device sees it too", || async { has(&alice, &conv, &general, "from the laptop").await }).await;
    // It sorts after the history it was given.
    let texts: Vec<String> = laptop.messages(&conv, &general, None, 50).await.unwrap().into_iter().map(|m| m.text).collect();
    let pos = |t: &str| texts.iter().position(|x| x == t).unwrap();
    assert!(pos("before the laptop") < pos("from the laptop"));

    // A community created later on one device shows up on the other.
    let later = alice.create_community("Later").await.unwrap();
    eventually("laptop joins the later community", || async { active(&laptop, &later).await }).await;
    let later_general =
        laptop.community(&later).await.unwrap().channels.iter().find(|c| c.name == "general").unwrap().id.clone();
    laptop.send_message(&later, &later_general, "hello from the laptop", None).await.unwrap();
    eventually("first device reads it", || async { has(&alice, &later, &later_general, "hello from the laptop").await }).await;

    // The display name follows between devices.
    alice.set_display_name("Alice A.").await.unwrap();
    eventually("name synced", || async { laptop.profile().await.display_name == "Alice A." }).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_device_stops_receiving() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let (conv, general) = pair(&alice, &bob).await;
    let tablet = link(&alice, &dir.path().join("alice-tablet"), "Tablet", false).await;
    eventually("tablet is in", || async { active(&tablet, &conv).await }).await;
    bob.send_message(&conv, &general, "while linked", None).await.unwrap();
    eventually("tablet receives", || async { has(&tablet, &conv, &general, "while linked").await }).await;

    let tablet_id = alice.devices().iter().find(|d| !d.current).unwrap().id.clone();
    assert!(tablet.revoke_device(&tablet.devices()[0].id).await.is_err(), "a device cannot revoke itself");
    alice.revoke_device(&tablet_id).await.unwrap();
    assert!(alice.devices().iter().any(|d| d.id == tablet_id && d.revoked));

    eventually("tablet is out of the community", || async {
        tablet.conversations().await.0.iter().any(|c| c.id == conv && c.status == "removed")
    })
    .await;
    eventually("tablet knows it was unlinked", || async { tablet.devices().iter().any(|d| d.current && d.revoked) }).await;

    bob.send_message(&conv, &general, "after the revoke", None).await.unwrap();
    eventually("alice still receives", || async { has(&alice, &conv, &general, "after the revoke").await }).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!has(&tablet, &conv, &general, "after the revoke").await, "a revoked device reads nothing new");
    // Alice herself is still a member, and so is Bob.
    assert_eq!(bob.community(&conv).await.unwrap().members.len(), 2);
    assert!(tablet.send_message(&conv, &general, "let me back in", None).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kicking_a_member_removes_every_device() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let (conv, general) = pair(&alice, &bob).await;
    let bob2 = link(&bob, &dir.path().join("bob-2"), "Second", false).await;
    eventually("bob's second device is in", || async { active(&bob2, &conv).await }).await;

    let bob_id = bob.conversations().await.0.iter().find(|c| c.id == conv).unwrap().my_id.clone();
    alice.act(&conv, ActionInput::Kick { member: bob_id, reason: "test".into() }).await.unwrap();
    for (who, c) in [("first", &bob), ("second", &bob2)] {
        eventually(&format!("bob's {who} device is removed"), || async {
            c.conversations().await.0.iter().any(|x| x.id == conv && x.status == "removed")
        })
        .await;
    }
    alice.send_message(&conv, &general, "owls only", None).await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!has(&bob, &conv, &general, "owls only").await);
    assert!(!has(&bob2, &conv, &general, "owls only").await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_link_codes_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    for code in ["", "hello", "umbra-link:", "umbra-link:AAAA", "umbra://join/abc"] {
        let r = Core::link(&dir.path().join("x"), "test-pass", code, "X", None, umbra_core::NetRoute::Hops, umbra_core::Prefs::direct(), P, |_| {}).await;
        assert!(r.is_err(), "{code:?} should be refused");
        assert!(!Core::profile_exists(&dir.path().join("x")), "nothing is created for {code:?}");
    }
}
