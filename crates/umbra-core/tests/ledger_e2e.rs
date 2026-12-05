//! The community ledger end to end, with relays that go down, lie or split
//! the members (docs/PLAN_LEDGER_HARDENING.md, E1 to E10). Slow: each test
//! runs only with UMBRA_SLOW=1 and `--ignored`.
//!
//! After each test the honest clients agree on members and channels, which
//! is what the plan's invariants come to from outside the engine.

mod common;

use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use common::relays::{Policy, RelayHandle};
use umbra_core::{ActionInput, Anonymity, Core, CoreEvent, Settings};
use umbra_crypto::kdf::PassphraseParams;

const P: PassphraseParams = PassphraseParams::TEST;
const BAN: u64 = 1 << 5;
const KICK: u64 = 1 << 4;
const MANAGE_COMMUNITY: u64 = 1 << 10;

fn slow() -> bool {
    std::env::var("UMBRA_SLOW").is_ok()
}

async fn client(dir: &tempfile::TempDir, name: &str, relays: &[&RelayHandle]) -> Core {
    let settings = Settings { relays: relays.iter().map(|r| r.url.clone()).collect(), anonymity: Anonymity::Standard, ..Default::default() };
    Core::create_with(&dir.path().join(name), "test-pass", name, settings, umbra_core::Prefs::direct(), P).await.unwrap().0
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
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

async fn active(c: &Core, conv: &str) -> bool {
    c.conversations().await.0.iter().any(|x| x.id == conv && x.status == "active")
}

async fn texts(c: &Core, conv: &str, channel: &str) -> Vec<String> {
    c.messages(conv, channel, None, 100).await.map(|m| m.into_iter().map(|m| m.text).collect()).unwrap_or_default()
}

async fn says(from: &Core, to: &Core, conv: &str, channel: &str, text: &str) {
    from.send_message(conv, channel, text, None).await.unwrap();
    eventually(text, || async { texts(to, conv, channel).await.contains(&text.to_string()) }).await;
}

fn notices(c: &Core) -> Arc<Mutex<Vec<String>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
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

async fn my_id(c: &Core, conv: &str) -> String {
    c.community(conv).await.unwrap().my_id
}

/// What honest members must agree on: members and channels.
async fn agree(cs: &[&Core], conv: &str) {
    let view = |c: &Core| {
        let conv = conv.to_owned();
        let c = c.clone();
        async move {
            let x = c.community(&conv).await.unwrap();
            let mut m: Vec<String> = x.members.iter().map(|m| m.id.clone()).collect();
            let mut ch: Vec<String> = x.channels.iter().map(|c| c.name.clone()).collect();
            m.sort();
            ch.sort();
            (m, ch, x.proto)
        }
    };
    eventually("honest members agree", || async {
        let first = view(cs[0]).await;
        for c in &cs[1..] {
            if view(c).await != first {
                return false;
            }
        }
        true
    })
    .await;
}

/// The owner's community on `relays`, with each of `others` joined through
/// the owner's invite.
async fn community(owner: &Core, others: &[&Core], relays: &[&RelayHandle]) -> (String, String) {
    let conv = owner.create_community("Harbour").await.unwrap();
    owner.act(&conv, ActionInput::SetRelays { relays: relays.iter().map(|r| r.url.clone()).collect() }).await.unwrap();
    let general = owner.community(&conv).await.unwrap().channels.iter().find(|c| c.name == "general").unwrap().id.clone();
    let link = owner.create_invite(&conv, 50, 24).await.unwrap();
    for c in others {
        c.join(&link).await.unwrap();
        eventually("joined", || async { active(c, &conv).await }).await;
    }
    let n = others.len() + 1;
    for c in std::iter::once(owner).chain(others.iter().copied()) {
        eventually("everyone sees everyone", || async { c.community(&conv).await.is_ok_and(|x| x.members.len() == n) }).await;
    }
    (conv, general)
}

/// Give `member` a new role with `perms`.
async fn grant_role(owner: &Core, conv: &str, member: &str, name: &str, perms: u64) {
    owner.act(conv, ActionInput::CreateRole { name: name.into(), color: 0, perms }).await.unwrap();
    let role = owner.community(conv).await.unwrap().roles.iter().find(|r| r.name == name).unwrap().id.clone();
    owner.act(conv, ActionInput::AssignRole { member: member.into(), role }).await.unwrap();
}

/// E1: two of three relays go down, the sequencer among them. Messages
/// still flow, and the group does not fork.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow: run with UMBRA_SLOW=1 cargo test -- --ignored"]
async fn e1_two_relays_down() {
    if !slow() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (r1, r2, r3) = (RelayHandle::start(dir.path()).await, RelayHandle::start(dir.path()).await, RelayHandle::start(dir.path()).await);
    let all = [&r1, &r2, &r3];
    let alice = client(&dir, "alice", &all).await;
    let bob = client(&dir, "bob", &all).await;
    let (conv, general) = community(&alice, &[&bob], &all).await;
    r1.stop().await;
    r2.stop().await;
    says(&alice, &bob, &conv, &general, "only one relay left").await;
    says(&bob, &alice, &conv, &general, "still here").await;
    let epoch = |c: &Core| {
        let (c, conv) = (c.clone(), conv.clone());
        async move { c.community(&conv).await.unwrap().epoch }
    };
    assert_eq!(epoch(&alice).await, epoch(&bob).await, "no fork while the sequencer is away");
    agree(&[&alice, &bob], &conv).await;
}

/// E2 (in part): a relay that replays every post, or withholds some, cannot
/// make anyone accept a message twice or lose one for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow: run with UMBRA_SLOW=1 cargo test -- --ignored"]
async fn e2_replaying_and_withholding_relays() {
    if !slow() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (r1, r2) = (RelayHandle::start(dir.path()).await, RelayHandle::start(dir.path()).await);
    let all = [&r1, &r2];
    let alice = client(&dir, "alice", &all).await;
    let bob = client(&dir, "bob", &all).await;
    let (conv, general) = community(&alice, &[&bob], &all).await;
    r1.set_policy(Policy::Replay);
    says(&alice, &bob, &conv, &general, "once only").await;
    assert!(r1.replay().await > 0, "the relay kept posts to replay");
    tokio::time::sleep(Duration::from_secs(3)).await;
    let n = texts(&bob, &conv, &general).await.iter().filter(|t| *t == "once only").count();
    assert_eq!(n, 1, "a replayed message shows once");

    r1.set_policy(Policy::Withhold(1.0));
    says(&alice, &bob, &conv, &general, "through the other relay").await;
    r1.set_policy(Policy::Honest);
    agree(&[&alice, &bob], &conv).await;
}

/// E3: Mallory, an admin, moves the community to other relays while the
/// moderators are away. Everyone is told who did it (F7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow: run with UMBRA_SLOW=1 cargo test -- --ignored"]
async fn e3_relay_list_changed_by_an_admin_is_announced() {
    if !slow() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (r1, r2) = (RelayHandle::start(dir.path()).await, RelayHandle::start(dir.path()).await);
    let alice = client(&dir, "alice", &[&r1, &r2]).await;
    let mallory = client(&dir, "mallory", &[&r1, &r2]).await;
    let (conv, _) = community(&alice, &[&mallory], &[&r1, &r2]).await;
    let mid = my_id(&mallory, &conv).await;
    grant_role(&alice, &conv, &mid, "Admin", MANAGE_COMMUNITY).await;
    eventually("mallory is an admin", || async { mallory.community(&conv).await.unwrap().my_perms & MANAGE_COMMUNITY != 0 }).await;
    let told = notices(&alice);
    mallory.act(&conv, ActionInput::SetRelays { relays: vec![r2.url.clone()] }).await.unwrap();
    eventually("alice is told", || async { told.lock().unwrap().iter().any(|t| t.contains("mallory") && t.contains("relays") && t.contains(&r2.url)) }).await;
    agree(&[&alice, &mallory], &conv).await;
}

/// E4: a member claims a ledger far ahead of everyone's and has nothing to
/// back it. Nothing is adopted, and the claim is not chased (F6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow: run with UMBRA_SLOW=1 cargo test -- --ignored"]
async fn e4_a_false_lead_is_not_adopted() {
    if !slow() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let r1 = RelayHandle::start(dir.path()).await;
    let alice = client(&dir, "alice", &[&r1]).await;
    let bob = client(&dir, "bob", &[&r1]).await;
    let mallory = client(&dir, "mallory", &[&r1]).await;
    let (conv, _) = community(&alice, &[&bob, &mallory], &[&r1]).await;
    let before = alice.community(&conv).await.unwrap();
    for lamport in [u64::MAX - 1, before.ledger_ops as u64 + 50] {
        mallory.debug_ledger_pull(&conv, vec![umbra_crypto::random_bytes()], Some(umbra_crypto::random_bytes()), lamport).await.unwrap();
    }
    // A stale bundle (just the start of the ledger) changes nothing either.
    let (snap, ops) = mallory.debug_ledger(&conv).await.unwrap();
    let stale = umbra_proto::JoinBundle { snapshot: snap, ops: ops.into_iter().take(2).collect(), tree: Vec::new() };
    mallory.debug_send_bundle(&conv, stale).await.unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let after = alice.community(&conv).await.unwrap();
    assert_eq!((after.members.len(), after.ledger_ops), (before.members.len(), before.ledger_ops), "nothing was adopted");
    agree(&[&alice, &bob, &mallory], &conv).await;
}

/// E6a: the members split across relays, both sides work, and they agree
/// again when the split ends. E6b: a moderator's ban during the split cuts
/// off what the banned member did on the other side (F10).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow: run with UMBRA_SLOW=1 cargo test -- --ignored"]
async fn e6_a_split_heals() {
    if !slow() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (r1, r2) = (RelayHandle::start(dir.path()).await, RelayHandle::start(dir.path()).await);
    let all = [&r1, &r2];
    // Each device's own relay is on its side of the split to come.
    let alice = client(&dir, "alice", &[&r1]).await;
    let modr = client(&dir, "mod", &[&r1]).await;
    let mallory = client(&dir, "mallory", &[&r2]).await;
    let (conv, _) = community(&alice, &[&modr, &mallory], &all).await;
    let (mod_id, mal_id) = (my_id(&modr, &conv).await, my_id(&mallory, &conv).await);
    // Roles made later rank higher: the moderator's must be above hers.
    grant_role(&alice, &conv, &mal_id, "Builder", 1 << 2).await;
    grant_role(&alice, &conv, &mod_id, "Moderator", BAN | KICK).await;
    agree(&[&alice, &modr, &mallory], &conv).await;

    for c in [&alice, &modr] {
        c.debug_partition(&conv, Some(vec![r1.url.clone()])).await.unwrap();
    }
    mallory.debug_partition(&conv, Some(vec![r2.url.clone()])).await.unwrap();
    alice.act(&conv, ActionInput::CreateChannel { name: "alice-side".into(), kind: "text".into(), topic: String::new(), category: None }).await.unwrap();
    mallory.act(&conv, ActionInput::CreateChannel { name: "mallory-side".into(), kind: "text".into(), topic: String::new(), category: None }).await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!alice.community(&conv).await.unwrap().channels.iter().any(|c| c.name == "mallory-side"), "the split holds");

    // E6b: the moderator bans Mallory while she builds on her side.
    modr.act(&conv, ActionInput::Ban { member: mal_id.clone(), reason: "split".into() }).await.unwrap();
    mallory.act(&conv, ActionInput::CreateChannel { name: "after-the-ban".into(), kind: "text".into(), topic: String::new(), category: None }).await.unwrap();

    for c in [&alice, &modr, &mallory] {
        c.debug_partition(&conv, None).await.unwrap();
    }
    agree(&[&alice, &modr], &conv).await;
    let x = alice.community(&conv).await.unwrap();
    assert!(x.channels.iter().any(|c| c.name == "alice-side"));
    assert!(!x.members.iter().any(|m| m.id == mal_id), "the ban stands");
    assert!(!x.channels.iter().any(|c| c.name == "after-the-ban"), "what she did beside the ban is cut off");
}

/// E10: with co-signing on, a member's invite waits until a moderator
/// approves it, and the person it lets in starts on probation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow: run with UMBRA_SLOW=1 cargo test -- --ignored"]
async fn e10_a_cosigned_invite_and_probation() {
    if !slow() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let r1 = RelayHandle::start(dir.path()).await;
    let alice = client(&dir, "alice", &[&r1]).await;
    let modr = client(&dir, "mod", &[&r1]).await;
    let carol = client(&dir, "carol", &[&r1]).await;
    let (conv, general) = community(&alice, &[&modr, &carol], &[&r1]).await;
    let mod_id = my_id(&modr, &conv).await;
    grant_role(&alice, &conv, &mod_id, "Moderator", BAN | KICK).await;
    let mut sec = alice.community(&conv).await.unwrap().security.expect("a new community is on protocol 5");
    sec.cosign = 1;
    alice.act(&conv, ActionInput::SetSecurity { security: sec }).await.unwrap();
    eventually("carol sees the setting", || async { carol.community(&conv).await.unwrap().security.is_some_and(|s| s.cosign == 1) }).await;
    eventually("mod is a moderator", || async { modr.community(&conv).await.unwrap().my_perms & BAN != 0 }).await;

    let link = carol.create_invite(&conv, 1, 24).await.unwrap();
    assert!(carol.community(&conv).await.unwrap().invites.iter().any(|i| i.waiting), "the invite waits for a co-signer");
    eventually("the moderator is asked", || async { !modr.community(&conv).await.unwrap().cosign_requests.is_empty() }).await;
    let req = modr.community(&conv).await.unwrap().cosign_requests[0].req.clone();
    modr.answer_cosign(&conv, &req, true).await.unwrap();
    eventually("the invite works", || async { carol.community(&conv).await.unwrap().invites.iter().all(|i| !i.waiting) }).await;

    let dave = client(&dir, "dave", &[&r1]).await;
    dave.join(&link).await.unwrap();
    eventually("dave joined", || async { active(&dave, &conv).await }).await;
    let dave_id = my_id(&dave, &conv).await;
    eventually("dave is on probation", || async {
        alice.community(&conv).await.unwrap().members.iter().any(|m| m.id == dave_id && m.probation)
    })
    .await;
    assert!(!dave.community(&conv).await.unwrap().channels.is_empty(), "he sees the welcome channel");
    alice.act(&conv, ActionInput::EndProbation { member: dave_id.clone() }).await.unwrap();
    eventually("dave is a full member", || async {
        dave.community(&conv).await.unwrap().members.iter().any(|m| m.id == dave_id && !m.probation)
    })
    .await;
    says(&dave, &alice, &conv, &general, "glad to be here").await;
    agree(&[&alice, &modr, &carol, &dave], &conv).await;
}
