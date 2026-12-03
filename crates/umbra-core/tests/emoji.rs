//! Custom emojis: a community's own, and using them in another community
//! whose members aren't in the first one, over a real relay.

use std::{future::Future, time::Duration};

use base64::Engine as _;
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

fn png(seed: u8, len: usize) -> Vec<u8> {
    let mut v = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    v.extend(std::iter::repeat_n(seed, len));
    v
}

fn add(name: &str, image: &[u8]) -> ActionInput {
    ActionInput::AddEmoji { name: name.into(), image: base64::engine::general_purpose::STANDARD.encode(image), animated: false }
}

async fn general(c: &Core, conv: &str) -> String {
    c.community(conv).await.unwrap().channels.iter().find(|c| c.name == "general").unwrap().id.clone()
}

async fn invite(owner: &Core, conv: &str, who: &[&Core]) {
    let link = owner.create_invite(conv, 10, 24).await.unwrap();
    for c in who {
        c.join(&link).await.unwrap();
        eventually("joined", || async { c.community(conv).await.is_ok() }).await;
    }
    let n = who.len() + 1;
    for c in who.iter().copied().chain([owner]) {
        eventually("all members", || async { c.community(conv).await.unwrap().members.len() == n }).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn emojis_work_in_their_community_and_travel_to_others() {
    let _ = tracing_subscriber::fmt().with_env_filter("umbra_core=debug,warn").with_test_writer().try_init();
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let carol = client(&dir, "carol", &relay).await;

    // --- Community A: Alice and Bob; Alice adds an emoji ------------------------
    let a = alice.create_community("Cats").await.unwrap();
    invite(&alice, &a, &[&bob]).await;
    let cat = png(7, 3000);
    alice.act(&a, add("party_cat", &cat)).await.unwrap();
    // Bob can't: no permission. Bad names and non-images are refused.
    assert!(bob.act(&a, add("bobs", &png(8, 100))).await.is_err());
    assert!(alice.act(&a, add("no spaces", &png(9, 100))).await.is_err());
    assert!(alice.act(&a, add("text", b"just some text, not an image")).await.is_err());
    assert!(alice.act(&a, add("PARTY_CAT", &png(10, 100))).await.is_err(), "names are unique ignoring case");

    let emojis = alice.community(&a).await.unwrap().emojis;
    assert_eq!(emojis.len(), 1);
    let id = emojis[0].id.clone();
    assert_eq!(id.len(), 32);
    let token = format!("<:party_cat:{id}>");
    eventually("bob has the emoji", || async { bob.community(&a).await.unwrap().emojis.iter().any(|e| e.id == id) }).await;
    let imgs = bob.emoji_images(std::slice::from_ref(&id)).await;
    assert!(imgs[&id].starts_with("data:image/png;base64,"));
    let packs = bob.emoji_catalog().await;
    assert_eq!(packs.len(), 1);
    assert_eq!(packs[0].name, "Cats");

    let ga = general(&alice, &a).await;
    let m = alice.send_message(&a, &ga, &format!("hi {token}"), None).await.unwrap();
    assert!(m.html.contains(&format!("data-e=\"{id}\"")), "{}", m.html);

    // --- Community B: Alice and Carol; Carol isn't in A -------------------------
    let b = alice.create_community("Elsewhere").await.unwrap();
    invite(&alice, &b, &[&carol]).await;
    assert!(carol.emoji_images(std::slice::from_ref(&id)).await.is_empty());
    let gb = general(&alice, &b).await;
    let sent = alice.send_message(&b, &gb, &token, None).await.unwrap();
    assert!(sent.html.contains("cemoji jumbo"), "{}", sent.html);
    eventually("carol gets the message", || async {
        carol.messages(&b, &gb, None, 50).await.unwrap().iter().any(|m| m.id == sent.id)
    })
    .await;
    eventually("carol gets the image", || async { carol.emoji_images(std::slice::from_ref(&id)).await.contains_key(&id) }).await;
    assert_eq!(carol.emoji_images(std::slice::from_ref(&id)).await[&id], imgs[&id]);
    // It's not one of B's emojis, and Carol can't pick it.
    assert!(carol.community(&b).await.unwrap().emojis.is_empty());
    assert!(carol.emoji_catalog().await.is_empty());

    // --- As a reaction: the whole token is the key ------------------------------
    carol.react(&b, &sent.id, "👍", true).await.unwrap();
    alice.react(&b, &sent.id, &token, true).await.unwrap();
    eventually("carol sees both reactions", || async {
        let ms = carol.messages(&b, &gb, None, 50).await.unwrap();
        let r = &ms.iter().find(|m| m.id == sent.id).unwrap().reactions;
        r.iter().any(|r| r.emoji == token) && r.iter().any(|r| r.emoji == "👍")
    })
    .await;

    // --- Safeguards --------------------------------------------------------------
    // Carol holds the picture but isn't in A: she can't pass it on, and her
    // message carries no id.
    let m = carol.send_message(&b, &gb, &format!("copy {token}"), None).await.unwrap();
    assert_eq!(m.text, "copy :party_cat:");
    assert!(carol.react(&b, &sent.id, &token, true).await.is_err());

    // A can keep its emojis to itself; only managers decide.
    assert!(bob.act(&a, ActionInput::SetEmojiSharing { allow: false }).await.is_err());
    alice.act(&a, ActionInput::SetEmojiSharing { allow: false }).await.unwrap();
    assert!(!alice.community(&a).await.unwrap().emojis_shared);
    assert!(!alice.emoji_catalog().await[0].shared);
    let m = alice.send_message(&b, &gb, &format!("again {token}"), None).await.unwrap();
    assert_eq!(m.text, "again :party_cat:");
    assert!(alice.react(&b, &m.id, &token, true).await.is_err());
    // Taking a reaction back is always fine, and A itself still works.
    alice.react(&b, &sent.id, &token, false).await.unwrap();
    let m = alice.send_message(&a, &ga, &token, None).await.unwrap();
    assert_eq!(m.text, token);
    alice.act(&a, ActionInput::SetEmojiSharing { allow: true }).await.unwrap();

    // DMs: off unless this device turns it on.
    let carol_id = carol.community(&b).await.unwrap().my_id;
    let dm = alice.message_member(&b, &carol_id, false, "").await.unwrap();
    let gd = alice.community(&dm).await.unwrap().channels[0].id.clone();
    let m = alice.send_message(&dm, &gd, &token, None).await.unwrap();
    assert_eq!(m.text, ":party_cat:");
    let mut p = alice.prefs();
    p.share_emojis_in_dms = true;
    alice.update_prefs(p).await.unwrap();
    let m = alice.send_message(&dm, &gd, &token, None).await.unwrap();
    assert_eq!(m.text, token);

    // --- Deleting and renaming --------------------------------------------------
    alice.act(&a, ActionInput::RenameEmoji { id: id.clone(), name: "cat".into() }).await.unwrap();
    assert_eq!(alice.community(&a).await.unwrap().emojis[0].name, "cat");
    alice.act(&a, ActionInput::DeleteEmoji { id: id.clone() }).await.unwrap();
    assert!(alice.community(&a).await.unwrap().emojis.is_empty());
    eventually("bob sees it deleted", || async { bob.community(&a).await.unwrap().emojis.is_empty() }).await;
}
