//! Upgraded (protocol 4) communities end to end: the upgrade itself,
//! checkpoints that shrink the ledger, joining from a snapshot, and what
//! happens when a member tampers with the encrypted group.

use std::{future::Future, time::Duration};

use umbra_core::{ActionInput, Anonymity, Core, Settings};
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

/// Alice's community with Bob in it, upgraded.
async fn upgraded(dir: &tempfile::TempDir, relay: &str) -> (Core, Core, String, String, String) {
    let alice = client(dir, "alice", relay).await;
    let bob = client(dir, "bob", relay).await;
    let conv = alice.debug_create_old_community("Night Owls").await.unwrap();
    let general = alice.community(&conv).await.unwrap().channels.iter().find(|c| c.name == "general").unwrap().id.clone();
    let link = alice.create_invite(&conv, 10, 24).await.unwrap();
    bob.join(&link).await.unwrap();
    eventually("bob joined", || async { active(&bob, &conv).await }).await;
    eventually("alice sees bob", || async { alice.community(&conv).await.unwrap().members.len() == 2 }).await;
    assert!(bob.upgrade_community(&conv).await.is_err(), "only the owner upgrades");
    alice.upgrade_community(&conv).await.unwrap();
    eventually("bob sees the upgrade", || async { bob.community(&conv).await.unwrap().proto == umbra_ledger::PROTO_MAX }).await;
    (alice, bob, conv, general, link)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upgrade_checkpoints_and_joining_from_a_snapshot() {
    let _ = tracing_subscriber::fmt().with_env_filter("umbra_core=debug,warn").with_test_writer().try_init();
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob, conv, general, link) = upgraded(&dir, &relay).await;
    assert!(texts(&bob, &conv, &general).await.iter().any(|t| t.contains("please update the app")), "the notice was posted");
    let fresh = alice.create_community("Early Birds").await.unwrap();
    assert_eq!(alice.community(&fresh).await.unwrap().proto, umbra_ledger::PROTO_MAX, "a new community starts on the current format");

    // The ledger grows, then two checkpoints let everyone drop the old part.
    for i in 0..6 {
        alice.act(&conv, ActionInput::CreateChannel { name: format!("room-{i}"), kind: "text".into(), topic: String::new(), category: None }).await.unwrap();
    }
    let grown = alice.community(&conv).await.unwrap().ledger_ops;
    alice.debug_checkpoint(&conv).await.unwrap();
    alice.act(&conv, ActionInput::CreateChannel { name: "after".into(), kind: "text".into(), topic: String::new(), category: None }).await.unwrap();
    alice.debug_checkpoint(&conv).await.unwrap();
    let kept = alice.community(&conv).await.unwrap().ledger_ops;
    assert!(kept <= 3 && kept < grown, "{kept} of {grown} ops kept");
    eventually("bob dropped them too", || async { bob.community(&conv).await.unwrap().ledger_ops == kept }).await;
    assert!(bob.debug_checkpoint(&conv).await.is_err(), "only the owner checkpoints");

    // Carol joins: she gets the snapshot and the group's tree in chunks.
    let carol = client(&dir, "carol", &relay).await;
    carol.join(&link).await.unwrap();
    eventually("carol joined", || async { active(&carol, &conv).await }).await;
    eventually("carol sees everything", || async {
        let c = carol.community(&conv).await.unwrap();
        c.members.len() == 3 && c.proto == umbra_ledger::PROTO_MAX && c.channels.iter().any(|ch| ch.name == "after") && c.channels.iter().any(|ch| ch.name == "room-0")
    })
    .await;
    says(&carol, &alice, &conv, &general, "hello from the snapshot").await;
    says(&bob, &carol, &conv, &general, "welcome").await;

    // Carol's ledger works like anyone's: a later change and checkpoint reach her.
    alice.act(&conv, ActionInput::CreateChannel { name: "later".into(), kind: "text".into(), topic: String::new(), category: None }).await.unwrap();
    alice.debug_checkpoint(&conv).await.unwrap();
    eventually("carol follows", || async { carol.community(&conv).await.unwrap().channels.iter().any(|ch| ch.name == "later") }).await;
    let size = alice.community(&conv).await.unwrap().ledger_ops;
    eventually("carol prunes", || async { carol.community(&conv).await.unwrap().ledger_ops == size }).await;

    // And it survives a restart: the snapshot is what the ledger loads from.
    let before = carol.community(&conv).await.unwrap();
    carol.shutdown();
    drop(carol);
    let carol = Core::unlock(&dir.path().join("carol"), "test-pass", P).await.unwrap();
    let after = carol.community(&conv).await.unwrap();
    assert_eq!(after.channels.len(), before.channels.len());
    assert_eq!((after.members.len(), after.proto, after.ledger_ops), (3, umbra_ledger::PROTO_MAX, before.ledger_ops));
    says(&alice, &carol, &conv, &general, "still here?").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_but_the_owner_removes_the_owner() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob, conv, general, link) = upgraded(&dir, &relay).await;
    let carol = client(&dir, "carol", &relay).await;
    carol.join(&link).await.unwrap();
    eventually("carol joined", || async { active(&carol, &conv).await }).await;
    eventually("bob sees carol", || async { bob.community(&conv).await.unwrap().members.len() == 3 }).await;
    says(&alice, &carol, &conv, &general, "before").await;

    // Bob, alone online with a modified client, removes the owner from the
    // encrypted group. Nobody else goes along with it.
    let alice_id = alice.community(&conv).await.unwrap().my_id;
    let epoch = carol.community(&conv).await.unwrap().epoch;
    bob.debug_force_remove(&conv, &alice_id).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(active(&alice, &conv).await, "the owner is still in");
    assert_eq!(carol.community(&conv).await.unwrap().epoch, epoch, "carol did not merge the removal");
    says(&alice, &carol, &conv, &general, "after").await;
    says(&carol, &alice, &conv, &general, "still with you").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_pushed_out_without_a_decision_can_come_back() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob, conv, general, link) = upgraded(&dir, &relay).await;
    let carol = client(&dir, "carol", &relay).await;
    carol.join(&link).await.unwrap();
    eventually("carol joined", || async { active(&carol, &conv).await }).await;
    eventually("bob sees carol", || async { bob.community(&conv).await.unwrap().members.len() == 3 }).await;

    let carol_id = carol.community(&conv).await.unwrap().my_id;
    bob.debug_force_remove(&conv, &carol_id).await.unwrap();
    eventually("carol is out of the group", || async { !active(&carol, &conv).await }).await;
    // The ledger never removed her, so the invite lets her straight back in.
    assert_eq!(alice.community(&conv).await.unwrap().members.len(), 3);
    carol.join(&link).await.unwrap();
    eventually("carol is back", || async { active(&carol, &conv).await }).await;
    says(&carol, &alice, &conv, &general, "back").await;
    says(&alice, &carol, &conv, &general, "good").await;
    assert_eq!(alice.community(&conv).await.unwrap().members.len(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_community_decides_what_is_kept() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob, conv, general, _link) = upgraded(&dir, &relay).await;
    says(&alice, &bob, &conv, &general, "to be forgotten").await;
    says(&bob, &alice, &conv, &general, "this too").await;
    let mine = bob.messages(&conv, &general, None, 100).await.unwrap().into_iter().find(|m| m.text == "this too").unwrap().id;

    // Only someone who manages the community sets the policy.
    let mut policy = alice.community(&conv).await.unwrap().policy;
    assert_eq!(policy.retention_days, 0);
    policy.retention_days = 1;
    policy.edits = false;
    policy.attachments = false;
    assert!(bob.act(&conv, ActionInput::SetStoragePolicy { policy: policy.clone() }).await.is_err());
    alice.act(&conv, ActionInput::SetStoragePolicy { policy }).await.unwrap();
    eventually("bob has the policy", || async { bob.community(&conv).await.unwrap().policy.retention_days == 1 }).await;

    // Switched-off features are refused where they start.
    assert!(bob.edit_message(&conv, &mine, "changed").await.is_err());
    assert!(bob.send_file(&conv, &general, "a.txt", "text/plain", vec![1, 2, 3], "").await.is_err());

    // Nothing is a day old yet; a day and a bit later everything is.
    assert_eq!(bob.debug_sweep(&conv, 0).await.unwrap(), 0);
    let later = 86_400_000 + 60_000;
    assert!(bob.debug_sweep(&conv, later).await.unwrap() >= 2);
    assert!(alice.debug_sweep(&conv, later).await.unwrap() >= 2);
    assert!(!texts(&bob, &conv, &general).await.iter().any(|t| t == "to be forgotten" || t == "this too"));
    assert!(!texts(&alice, &conv, &general).await.iter().any(|t| t == "to be forgotten" || t == "this too"));
    says(&alice, &bob, &conv, &general, "a new day").await;
}

async fn join(dir: &tempfile::TempDir, name: &str, relay: &str, link: &str, conv: &str) -> Core {
    let c = client(dir, name, relay).await;
    c.join(link).await.unwrap();
    eventually("joined", || async { active(&c, conv).await }).await;
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn earlier_messages_come_from_other_members_and_are_checked() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob, conv, general, link) = upgraded(&dir, &relay).await;
    says(&alice, &bob, &conv, &general, "first").await;
    says(&bob, &alice, &conv, &general, "second, before the edit").await;
    says(&alice, &bob, &conv, &general, "a secret I take back").await;
    let find = |c: &Core, text: &'static str| {
        let (c, conv, general) = (c.clone(), conv.clone(), general.clone());
        async move { c.messages(&conv, &general, None, 100).await.unwrap().into_iter().find(|m| m.text == text).unwrap().id }
    };
    bob.edit_message(&conv, &find(&bob, "second, before the edit").await, "second, edited").await.unwrap();
    alice.retract_message(&conv, &find(&alice, "a secret I take back").await).await.unwrap();
    eventually("alice has the edit", || async { texts(&alice, &conv, &general).await.contains(&"second, edited".to_string()) }).await;
    eventually("bob has the retraction", || async { !texts(&bob, &conv, &general).await.contains(&"a secret I take back".to_string()) }).await;

    // By default a new member gets nothing from before they joined, whoever
    // they ask.
    let carol = join(&dir, "carol", &relay, &link, &conv).await;
    eventually("alice sees carol", || async { alice.community(&conv).await.unwrap().members.len() == 3 }).await;
    eventually("bob sees carol", || async { bob.community(&conv).await.unwrap().members.len() == 3 }).await;
    assert!(carol.request_history(&conv, &general).await.unwrap());
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!texts(&carol, &conv, &general).await.contains(&"first".to_string()));

    // The community allows it: Carol asks again and gets the channel as it
    // stands, edit and retraction included.
    let mut policy = alice.community(&conv).await.unwrap().policy;
    policy.history_for_new_members = true;
    alice.act(&conv, ActionInput::SetStoragePolicy { policy: policy.clone() }).await.unwrap();
    for c in [&bob, &carol] {
        eventually("policy", || async { c.community(&conv).await.unwrap().policy.history_for_new_members }).await;
    }
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert!(carol.request_history(&conv, &general).await.unwrap());
    eventually("carol has the history", || async {
        let t = texts(&carol, &conv, &general).await;
        t.contains(&"first".to_string()) && t.contains(&"second, edited".to_string())
    })
    .await;
    let t = texts(&carol, &conv, &general).await;
    assert!(!t.iter().any(|x| x.contains("secret") || x.contains("before the edit")), "{t:?}");
    let got = carol.messages(&conv, &general, None, 100).await.unwrap();
    let second = got.iter().find(|m| m.text == "second, edited").unwrap();
    assert_eq!(second.author, bob.community(&conv).await.unwrap().my_id, "under its real author");

    // Dave asks members who alter what they hand on: nothing of it is kept.
    alice.debug_tamper_history(&conv, true).await.unwrap();
    bob.debug_tamper_history(&conv, true).await.unwrap();
    carol.debug_tamper_history(&conv, true).await.unwrap();
    let dave = join(&dir, "dave", &relay, &link, &conv).await;
    for c in [&alice, &bob, &carol] {
        eventually("sees dave", || async { c.community(&conv).await.unwrap().members.len() == 4 }).await;
    }
    eventually("dave has the policy", || async { dave.community(&conv).await.unwrap().policy.history_for_new_members }).await;
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert!(dave.request_history(&conv, &general).await.unwrap());
    tokio::time::sleep(Duration::from_secs(4)).await;
    let t = texts(&dave, &conv, &general).await;
    assert!(!t.iter().any(|x| x.contains("altered") || x.contains("first")), "{t:?}");

    // The same members answering honestly are believed.
    for c in [&alice, &bob, &carol] {
        c.debug_tamper_history(&conv, false).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert!(dave.request_history(&conv, &general).await.unwrap());
    eventually("dave has the history", || async { texts(&dave, &conv, &general).await.contains(&"first".to_string()) }).await;

    // With the switch off nobody asks and nobody answers.
    policy.backfill = false;
    alice.act(&conv, ActionInput::SetStoragePolicy { policy }).await.unwrap();
    eventually("dave has it", || async { !dave.community(&conv).await.unwrap().policy.backfill }).await;
    assert!(!dave.request_history(&conv, &general).await.unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sizes_are_reported_and_an_invite_can_be_looked_at_first() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob, conv, general, _) = upgraded(&dir, &relay).await;
    says(&alice, &bob, &conv, &general, "hello").await;

    let fp = alice.footprint(&conv).await.unwrap();
    assert_eq!((fp.members, fp.devices, fp.upgraded, fp.tier.as_str()), (2, 2, true, "small"));
    assert!(fp.messages >= 1 && fp.message_bytes > 0 && fp.join_bytes > 0);
    assert!(fp.relays.len() == 1 && fp.relays[0].reachable && fp.relays[0].files);
    assert!(fp.warnings.is_empty(), "{:?}", fp.warnings);

    let disk = bob.storage().await.unwrap();
    let mine = disk.convs.iter().find(|c| c.conv == conv).unwrap();
    assert!(disk.total_bytes > 0 && mine.messages >= 1 && mine.name == "Night Owls" && !mine.gone);

    // Someone holding a link sees what it leads to before asking to join.
    let link = alice.create_invite(&conv, 5, 24).await.unwrap();
    let carol = client(&dir, "carol", &relay).await;
    let p = carol.preview_invite(&link).await.unwrap();
    assert_eq!((p.name.as_str(), p.already_member, p.members, p.upgraded, p.retention_days), ("Night Owls", false, Some(2), Some(true), Some(0)));
    assert!(p.relays[0].reachable && p.sync_bytes > 0);
    assert!(carol.conversations().await.0.is_empty(), "looking is not joining");
    assert!(alice.preview_invite(&link).await.unwrap().already_member);
    assert!(carol.preview_invite("umbra://join/nonsense").await.is_err());

    // A relay that refuses attachments while the community has them on.
    let lean = {
        let relay = Relay::new(RelayConfig { pow_bits: 6, files: false, ..Default::default() }).unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, router(relay)).await.unwrap() });
        format!("http://{addr}")
    };
    alice.act(&conv, ActionInput::SetRelays { relays: vec![lean] }).await.unwrap();
    let fp = alice.footprint(&conv).await.unwrap();
    assert!(fp.warnings.iter().any(|w| w.level == "danger" && w.text.contains("none of this community's relays carries them")), "{:?}", fp.warnings);
}
