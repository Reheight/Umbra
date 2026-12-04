//! End-to-end checks for backups, mentions, mute/preferences and shared
//! blocklists: real clients and a real relay over localhost.

use std::{future::Future, time::Duration};

use umbra_core::{ActionInput, Anonymity, Core, CoreError, NotifyMode, Prefs, Settings};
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

async fn has(c: &Core, conv: &str, channel: &str, text: &str) -> bool {
    texts(c, conv, channel).await.iter().any(|t| t == text)
}

/// Alice founds a community and Bob joins. Returns (conv, #general).
async fn pair(alice: &Core, bob: &Core) -> (String, String) {
    let conv = alice.create_community("Night Owls").await.unwrap();
    let general = alice.community(&conv).await.unwrap().channels.iter().find(|c| c.name == "general").unwrap().id.clone();
    let link = alice.create_invite(&conv, 10, 24).await.unwrap();
    bob.join(&link).await.unwrap();
    eventually("bob joined", || async { bob.conversations().await.0.iter().any(|c| c.id == conv && c.status == "active") }).await;
    eventually("alice sees bob", || async { alice.community(&conv).await.unwrap().members.len() == 2 }).await;
    eventually("bob sees both", || async { bob.community(&conv).await.is_ok_and(|c| c.members.len() == 2) }).await;
    (conv, general)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_restores_membership_and_history() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let (conv, general) = pair(&alice, &bob).await;

    bob.send_message(&conv, &general, "before the backup", None).await.unwrap();
    eventually("alice has it", || async { has(&alice, &conv, &general, "before the backup").await }).await;
    alice.set_muted(&conv, true).unwrap();

    assert!(alice.export_backup("test-pass", None, "short", true, P).await.is_err());
    let full = alice.export_backup("test-pass", None, "backup-pass", true, P).await.unwrap();
    let slim = alice.export_backup("test-pass", None, "backup-pass", false, P).await.unwrap();
    assert!(slim.len() < full.len());
    // Nothing recognisable in the file.
    assert!(!full.windows(17).any(|w| w == b"before the backup"));
    assert!(!full.windows(10).any(|w| w == b"Night Owls"));
    let alice_id = alice.profile().await.home_id;

    // The old copy stops; from here only the restored one runs.
    alice.shutdown();
    drop(alice);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // While Alice is away, the conversation moves on.
    bob.send_message(&conv, &general, "while you were gone", None).await.unwrap();

    let new_dir = dir.path().join("alice-restored");
    assert!(matches!(Core::import_backup(&new_dir, &full, "wrong-pass", "new-local-pass", P).await, Err(CoreError::BadInput(_))));
    assert!(!Core::profile_exists(&new_dir), "a failed import must not leave a profile behind");
    assert!(Core::import_backup(&new_dir, b"not a backup", "backup-pass", "new-local-pass", P).await.is_err());

    let alice2 = Core::import_backup(&new_dir, &full, "backup-pass", "new-local-pass", P).await.unwrap();
    assert_eq!(alice2.profile().await.home_id, alice_id);
    let list = alice2.conversations().await.0;
    let c = list.iter().find(|c| c.id == conv).expect("community restored");
    assert_eq!((c.status, c.muted, c.member_count), ("active", true, 2));
    assert!(has(&alice2, &conv, &general, "before the backup").await);

    // Group keys came along: messages flow in both directions again.
    eventually("restored alice catches up", || async { has(&alice2, &conv, &general, "while you were gone").await }).await;
    alice2.send_message(&conv, &general, "back again", None).await.unwrap();
    eventually("bob hears restored alice", || async { has(&bob, &conv, &general, "back again").await }).await;

    // The restored profile opens with the new local passphrase only.
    alice2.shutdown();
    drop(alice2);
    assert!(Core::unlock(&new_dir, "test-pass", P).await.is_err());
    let again = Core::unlock(&new_dir, "new-local-pass", P).await.unwrap();
    assert!(has(&again, &conv, &general, "back again").await);
    assert!(matches!(
        Core::import_backup(&new_dir, &full, "backup-pass", "x-local-pass", P).await,
        Err(CoreError::ProfileExists)
    ));

    // A backup without history restores membership but not old messages.
    let slim_dir = dir.path().join("alice-slim");
    again.shutdown();
    drop(again);
    let slim_alice = Core::import_backup(&slim_dir, &slim, "backup-pass", "new-local-pass", P).await.unwrap();
    assert!(slim_alice.conversations().await.0.iter().any(|c| c.id == conv));
    assert!(!has(&slim_alice, &conv, &general, "before the backup").await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mentions_replies_and_everyone() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let (conv, general) = pair(&alice, &bob).await;
    let find = |c: Core, text: &'static str| {
        let (conv, general) = (conv.clone(), general.clone());
        async move { c.messages(&conv, &general, None, 100).await.unwrap().into_iter().find(|m| m.text == text) }
    };

    let sent = alice.send_message(&conv, &general, "hey @BOB, look", None).await.unwrap();
    assert!(!sent.mentions_me, "your own message never mentions you");
    assert!(sent.html.contains("<span class=\"mention\">@BOB</span>"), "{}", sent.html);
    eventually("bob got the mention", || async { find(bob.clone(), "hey @BOB, look").await.is_some() }).await;
    let got = find(bob.clone(), "hey @BOB, look").await.unwrap();
    assert!(got.mentions_me);
    assert!(got.html.contains("<span class=\"mention me\">@BOB</span>"), "{}", got.html);

    // A reply counts as a mention for the person replied to.
    bob.send_message(&conv, &general, "replying", Some(&sent.id)).await.unwrap();
    eventually("alice got the reply", || async { find(alice.clone(), "replying").await.is_some() }).await;
    assert!(find(alice.clone(), "replying").await.unwrap().mentions_me);

    // @everyone works for the founder, not for a regular member.
    alice.send_message(&conv, &general, "@everyone meeting", None).await.unwrap();
    bob.send_message(&conv, &general, "@everyone spam", None).await.unwrap();
    eventually("both delivered", || async {
        find(bob.clone(), "@everyone meeting").await.is_some() && find(alice.clone(), "@everyone spam").await.is_some()
    })
    .await;
    assert!(find(bob.clone(), "@everyone meeting").await.unwrap().mentions_me);
    let spam = find(alice.clone(), "@everyone spam").await.unwrap();
    assert!(!spam.mentions_me);
    assert!(!spam.html.contains("mention"), "{}", spam.html);

    // An ordinary message mentions nobody.
    alice.send_message(&conv, &general, "nothing special", None).await.unwrap();
    eventually("plain delivered", || async { find(bob.clone(), "nothing special").await.is_some() }).await;
    assert!(!find(bob.clone(), "nothing special").await.unwrap().mentions_me);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prefs_and_mute_survive_a_restart() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let conv = alice.create_community("Solo").await.unwrap();

    assert_eq!(alice.prefs(), Prefs::direct());
    assert_eq!((Prefs::default().auto_lock_minutes, Prefs::default().lock_with_system), (15, true));
    alice
        .update_prefs(Prefs { auto_lock_minutes: 99_999, lock_with_system: false, notifications: NotifyMode::Full, ..Prefs::direct() })
        .await
        .unwrap();
    alice.set_muted(&conv, true).unwrap();
    alice.shutdown();
    drop(alice);

    let alice = Core::unlock(&dir.path().join("alice"), "test-pass", P).await.unwrap();
    let p = alice.profile().await.prefs;
    assert_eq!((p.auto_lock_minutes, p.lock_with_system, p.notifications), (24 * 60, false, NotifyMode::Full));
    assert!(alice.conversations().await.0[0].muted);
    alice.set_muted(&conv, false).unwrap();
    assert!(!alice.conversations().await.0[0].muted);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_blocklist_stops_matching_files() {
    // The list is served on loopback, which members otherwise refuse.
    Core::debug_allow_local_blocklists();
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &relay).await;
    let bob = client(&dir, "bob", &relay).await;
    let (conv, general) = pair(&alice, &bob).await;

    let bad = b"this file is on the list".to_vec();
    let fine = b"this one is not".to_vec();
    let list = format!(
        "# test list\n{}  bad.bin\nnot-a-hash\n{}\n",
        hex(&umbra_crypto::sha256(&bad)),
        "zz".repeat(32)
    );
    assert_eq!(umbra_core::parse_blocklist(&list), vec![umbra_crypto::sha256(&bad)]);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/list.txt", l.local_addr().unwrap());
    let app = axum::Router::new().route("/list.txt", axum::routing::get(move || async move { list }));
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

    // Sent before the community subscribes: still downloadable for now.
    let early = bob.send_file(&conv, &general, "bad.bin", "application/octet-stream", bad.clone(), "").await.unwrap();
    eventually("alice sees the file", || async { alice.attachment(&conv, &early.id, 0).await.is_ok() }).await;

    alice.act(&conv, ActionInput::SetBlocklists { lists: vec![url.clone()] }).await.unwrap();
    eventually("alice fetched the list", || async { alice.community(&conv).await.unwrap().blocked_hashes == 1 }).await;
    eventually("bob fetched the list", || async { bob.community(&conv).await.is_ok_and(|c| c.blocked_hashes == 1) }).await;
    assert_eq!(bob.community(&conv).await.unwrap().blocklists, vec![url]);

    // Now it is refused on both ends, even though Alice has it cached.
    let err = alice.attachment(&conv, &early.id, 0).await.unwrap_err().to_string();
    assert!(err.contains("blocked"), "{err}");
    let err = bob.send_file(&conv, &general, "again.bin", "application/octet-stream", bad, "").await.unwrap_err().to_string();
    assert!(err.contains("blocked"), "{err}");

    // Other files are unaffected.
    let ok = bob.send_file(&conv, &general, "fine.bin", "application/octet-stream", fine.clone(), "").await.unwrap();
    eventually("alice gets the other file", || async {
        alice.attachment(&conv, &ok.id, 0).await.is_ok_and(|(_, _, b)| b == fine)
    })
    .await;

    // Unsubscribing lifts the block.
    alice.act(&conv, ActionInput::SetBlocklists { lists: vec![] }).await.unwrap();
    eventually("block lifted", || async { alice.attachment(&conv, &early.id, 0).await.is_ok() }).await;
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
