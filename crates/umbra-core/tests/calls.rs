//! Call infrastructure seen from a client: what the community's relays offer.

use std::time::Duration;

use umbra_core::{ActionInput, Anonymity, CallSignalDto, Core, CoreEvent, Settings};
use umbra_crypto::kdf::PassphraseParams;
use umbra_relay::{
    Relay, RelayConfig,
    media::{SfuConfig, TurnConfig},
    router,
};

const P: PassphraseParams = PassphraseParams::TEST;

async fn spawn_relay(media: bool) -> (String, umbra_relay::Shared) {
    let local = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
    let ip = [127, 0, 0, 1].into();
    let relay = Relay::new(RelayConfig {
        pow_bits: 6,
        turn: media.then_some(TurnConfig { listen: local, public_ip: ip, ports: (42000, 42999) }),
        sfu: media.then_some(SfuConfig { listen: local, public_ip: ip }),
        ..Default::default()
    })
    .unwrap();
    relay.start_media().await.unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let r2 = relay.clone();
    tokio::spawn(async move { axum::serve(l, router(r2)).await.unwrap() });
    (format!("http://{addr}"), relay)
}

async fn client(dir: &tempfile::TempDir, name: &str, relay: &str) -> Core {
    let settings = Settings { relays: vec![relay.to_owned()], anonymity: Anonymity::Standard, ..Default::default() };
    Core::create_with(&dir.path().join(name), "test-pass", name, settings, umbra_core::Prefs::direct(), P).await.unwrap().0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_with_media_offers_turn_and_forwarding() {
    let (url, relay) = spawn_relay(true).await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &url).await;
    let conv = alice.create_community("Night Owls").await.unwrap();

    let s = alice.call_servers(&conv).await.unwrap();
    let port = relay.turn_port().unwrap();
    assert_eq!(s.sfu, vec![url.clone()]);
    let turn = s.ice.iter().find(|i| i.urls[0].starts_with("turn:")).expect("a turn entry");
    assert_eq!(turn.urls[0], format!("turn:127.0.0.1:{port}?transport=udp"));
    assert!(turn.username.as_deref().is_some_and(|u| u.parse::<u64>().is_ok()), "the username is an expiry time");
    assert!(turn.credential.as_deref().is_some_and(|c| !c.is_empty()));
    assert!(!s.ice.iter().any(|i| i.urls[0].starts_with("stun:")), "no STUN: calls only use relayed addresses");

    // Stream labels: one per member, stable for a secret, different across secrets.
    let secret = "11".repeat(32);
    let (mine, labels) = alice.sfu_labels(&conv, &secret).await.unwrap();
    assert_eq!(labels.len(), 1);
    assert_eq!(labels[0].0, mine);
    assert_eq!(alice.sfu_labels(&conv, &secret).await.unwrap().0, mine);
    assert_ne!(alice.sfu_labels(&conv, &"22".repeat(32)).await.unwrap().0, mine);
    assert!(!mine.contains(&labels[0].1[..8]), "a label does not show the member id");

    // Joining is only possible on the community's own relays, and a bad offer
    // is the relay's to refuse.
    let elsewhere = alice.sfu_join(&conv, "http://127.0.0.1:9", &secret, "v=0").await.unwrap_err();
    assert!(elsewhere.to_string().contains("not one of this community's"), "{elsewhere}");
    let bad = alice.sfu_join(&conv, &url, &secret, "v=0 nonsense").await.unwrap_err();
    assert!(bad.to_string().contains("400"), "{bad}");

    // The signal that moves a call to the forwarder round-trips.
    let general = alice.community(&conv).await.unwrap().channels.iter().find(|c| c.kind == "voice").unwrap().id.clone();
    alice.call_signal(&conv, &general, &general, None, CallSignalDto::Sfu { relay: url, secret }).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_relay_offers_nothing() {
    let (url, _relay) = spawn_relay(false).await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &url).await;
    let conv = alice.create_community("Quiet").await.unwrap();
    let s = alice.call_servers(&conv).await.unwrap();
    assert!(s.ice.is_empty() && s.sfu.is_empty());
    assert!(alice.sfu_join(&conv, &url, &"11".repeat(32), "v=0").await.is_err());
}

/// Call signals `c` is shown from now on, as `(from, signal)`.
fn watch(c: &Core) -> tokio::sync::mpsc::UnboundedReceiver<(String, CallSignalDto)> {
    let mut events = c.subscribe();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok(e) = events.recv().await {
            if let CoreEvent::Call { from, signal, .. } = e
                && tx.send((from, signal)).is_err()
            {
                break;
            }
        }
    });
    rx
}

async fn next_matching(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<(String, CallSignalDto)>,
    what: &str,
    f: impl Fn(&CallSignalDto) -> bool,
) -> (String, CallSignalDto) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let got = rx.recv().await.expect("event stream open");
            if f(&got.1) {
                return got;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for: {what}"))
}

const HOST: &str = "candidate:1 1 udp 2122260223 192.168.1.20 54321 typ host generation 0";
const RELAY: &str = "candidate:3 1 udp 41885439 198.51.100.7 42010 typ relay raddr 203.0.113.9 rport 54321 generation 0";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_details_reach_one_member_and_carry_no_local_address() {
    let (url, _relay) = spawn_relay(false).await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &url).await;
    let bob = client(&dir, "bob", &url).await;
    let carol = client(&dir, "carol", &url).await;
    let conv = alice.create_community("Night Owls").await.unwrap();
    let link = alice.create_invite(&conv, 10, 24).await.unwrap();
    for c in [&bob, &carol] {
        c.join(&link).await.unwrap();
    }
    for c in [&alice, &bob, &carol] {
        for _ in 0..300 {
            if c.community(&conv).await.is_ok_and(|com| com.members.len() == 3) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(c.community(&conv).await.unwrap().members.len(), 3);
    }
    let voice = alice.community(&conv).await.unwrap().channels.iter().find(|c| c.kind == "voice").unwrap().id.clone();
    let bob_id = bob.community(&conv).await.unwrap().my_id;
    let alice_id = alice.community(&conv).await.unwrap().my_id;
    let (mut at_alice, mut at_bob, mut at_carol) = (watch(&alice), watch(&bob), watch(&carol));

    // Outside a call there is nobody to send connection details to.
    let offer = |sdp: String| CallSignalDto::Offer { sdp };
    assert!(alice.call_signal(&conv, &voice, &voice, Some(&bob_id), offer("v=0\r\n".into())).await.is_err());

    // Everyone joins. Each learns of the others as an ordinary join.
    alice.call_signal(&conv, &voice, &voice, None, CallSignalDto::Join { video: false }).await.unwrap();
    bob.call_signal(&conv, &voice, &voice, None, CallSignalDto::Join { video: true }).await.unwrap();
    let (from, _) = next_matching(&mut at_alice, "bob's join at alice", |s| matches!(s, CallSignalDto::Join { video: true })).await;
    assert_eq!(from, bob_id);
    carol.call_signal(&conv, &voice, &voice, None, CallSignalDto::Join { video: false }).await.unwrap();
    next_matching(&mut at_bob, "carol's join at bob", |s| matches!(s, CallSignalDto::Join { .. })).await;

    // Alice's offer to Bob: he gets it without her local addresses.
    let sdp = format!("v=0\r\na=ice-ufrag:abcd\r\na={HOST}\r\na={RELAY}\r\n");
    alice.call_signal(&conv, &voice, &voice, Some(&bob_id), offer(sdp)).await.unwrap();
    let (from, got) = next_matching(&mut at_bob, "the offer at bob", |s| matches!(s, CallSignalDto::Offer { .. })).await;
    assert_eq!(from, alice_id);
    let CallSignalDto::Offer { sdp } = got else { unreachable!() };
    assert!(sdp.contains("a=ice-ufrag:abcd") && sdp.contains("198.51.100.7 42010 typ relay raddr 0.0.0.0 rport 0"), "{sdp}");
    assert!(!sdp.contains("192.168.1.20") && !sdp.contains("203.0.113.9"), "{sdp}");

    // A candidate that is not relayed never leaves; a relayed one arrives cleaned.
    let ice = |c: &str| CallSignalDto::Ice { candidate: format!(r#"{{"candidate":"{c}","sdpMid":"0","sdpMLineIndex":0}}"#) };
    alice.call_signal(&conv, &voice, &voice, Some(&bob_id), ice(HOST)).await.unwrap();
    alice.call_signal(&conv, &voice, &voice, Some(&bob_id), ice(RELAY)).await.unwrap();
    let (_, got) = next_matching(&mut at_bob, "a candidate at bob", |s| matches!(s, CallSignalDto::Ice { .. })).await;
    let CallSignalDto::Ice { candidate } = got else { unreachable!() };
    assert!(candidate.contains("typ relay raddr 0.0.0.0 rport 0") && !candidate.contains("192.168.1.20"), "{candidate}");

    // Carol is in the same call and the same group, and saw none of it. A
    // broadcast after the fact shows her stream was live the whole time.
    alice.call_signal(&conv, &voice, &voice, None, CallSignalDto::State { muted: true, video: false, screen: false }).await.unwrap();
    loop {
        let (_, s) = next_matching(&mut at_carol, "alice's state at carol", |_| true).await;
        assert!(!matches!(s, CallSignalDto::Offer { .. } | CallSignalDto::Answer { .. } | CallSignalDto::Ice { .. }), "carol saw {s:?}");
        if matches!(s, CallSignalDto::State { muted: true, .. }) {
            break;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn moving_members_needs_the_permission_and_reaches_only_them() {
    let (url, _relay) = spawn_relay(false).await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &url).await;
    let bob = client(&dir, "bob", &url).await;
    let carol = client(&dir, "carol", &url).await;
    let conv = alice.create_community("Night Owls").await.unwrap();
    let link = alice.create_invite(&conv, 10, 24).await.unwrap();
    for c in [&bob, &carol] {
        c.join(&link).await.unwrap();
    }
    for c in [&alice, &bob, &carol] {
        for _ in 0..300 {
            if c.community(&conv).await.is_ok_and(|com| com.members.len() == 3) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    let voice_ch = |name: &'static str| ActionInput::CreateChannel { name: name.into(), kind: "voice".into(), topic: String::new(), category: None };
    alice.act(&conv, voice_ch("lounge")).await.unwrap();
    alice.act(&conv, voice_ch("backroom")).await.unwrap();
    let com = alice.community(&conv).await.unwrap();
    let id_of = |n: &str| com.channels.iter().find(|c| c.name == n).unwrap().id.clone();
    let general = com.channels.iter().find(|c| c.kind == "voice").unwrap().id.clone();
    let (lounge, back) = (id_of("lounge"), id_of("backroom"));
    // The back room is hidden from everyone but its owner.
    alice
        .act(
            &conv,
            ActionInput::SetOverwrite { scope: "channel".into(), scope_id: back.clone(), target: "role".into(), target_id: "00".repeat(16), allow: 0, deny: 1 << 13 },
        )
        .await
        .unwrap();
    let bob_id = bob.community(&conv).await.unwrap().my_id;
    let alice_id = alice.community(&conv).await.unwrap().my_id;
    for _ in 0..300 {
        if bob.community(&conv).await.is_ok_and(|c| c.channels.iter().any(|x| x.id == lounge) && !c.channels.iter().any(|x| x.id == back)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (mut at_bob, mut at_carol) = (watch(&bob), watch(&carol));

    // Members without Move members can't.
    let denied = bob.move_member(&conv, &alice_id, &general, Some(&lounge)).await.unwrap_err();
    assert!(denied.to_string().contains("can't move"), "{denied}");
    // Nobody is moved into a channel they can't join.
    let hidden = alice.move_member(&conv, &bob_id, &general, Some(&back)).await.unwrap_err();
    assert!(hidden.to_string().contains("can't connect"), "{hidden}");

    alice.move_member(&conv, &bob_id, &general, Some(&lounge)).await.unwrap();
    let (from, got) = next_matching(&mut at_bob, "the move at bob", |s| matches!(s, CallSignalDto::Move { .. })).await;
    assert_eq!(from, alice_id);
    assert!(matches!(got, CallSignalDto::Move { to: Some(ref t) } if *t == lounge), "{got:?}");

    // Given access, Bob can be moved into the hidden room.
    alice
        .act(
            &conv,
            ActionInput::SetOverwrite { scope: "channel".into(), scope_id: back.clone(), target: "member".into(), target_id: bob_id.clone(), allow: (1 << 13) | (1 << 11), deny: 0 },
        )
        .await
        .unwrap();
    alice.move_member(&conv, &bob_id, &lounge, Some(&back)).await.unwrap();
    let (_, got) = next_matching(&mut at_bob, "the move to the back room", |s| matches!(s, CallSignalDto::Move { .. })).await;
    assert!(matches!(got, CallSignalDto::Move { to: Some(ref t) } if *t == back), "{got:?}");

    // Signals about a hidden channel travel in its own key group: by the
    // time Bob is in its call, he holds its keys.
    for _ in 0..300 {
        if bob.community(&conv).await.is_ok_and(|c| c.channels.iter().any(|x| x.id == back && x.keys)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    alice.move_member(&conv, &bob_id, &back, None).await.unwrap();
    next_matching(&mut at_bob, "the disconnect", |s| matches!(s, CallSignalDto::Move { to: None })).await;

    // A broadcast afterwards reaches Carol; none of the moves did.
    alice.call_signal(&conv, &general, &general, None, CallSignalDto::State { muted: true, video: false, screen: false }).await.unwrap();
    loop {
        let (_, s) = next_matching(&mut at_carol, "alice's state at carol", |_| true).await;
        assert!(!matches!(s, CallSignalDto::Move { .. }), "carol saw {s:?}");
        if matches!(s, CallSignalDto::State { muted: true, .. }) {
            break;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn high_anonymity_without_a_proxy_stays_offline() {
    let (url, _relay) = spawn_relay(false).await;
    let dir = tempfile::tempdir().unwrap();
    let settings = Settings { relays: vec![url.clone()], anonymity: Anonymity::High, ..Default::default() };
    let alice = Core::create_with(&dir.path().join("alice"), "test-pass", "alice", settings.clone(), umbra_core::Prefs::direct(), P).await.unwrap().0;
    let conv = alice.create_community("Quiet").await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(alice.status().await.relays.iter().all(|(_, up)| !up), "no relay connection without the proxy");
    let general = alice.community(&conv).await.unwrap().channels.iter().find(|c| c.kind != "voice").unwrap().id.clone();
    let _ = alice.send_message(&conv, &general, "hello", None).await;
    assert!(alice.call_servers(&conv).await.unwrap().ice.is_empty());

    // A proxy address that cannot be used is refused, not ignored.
    let bad = Settings { socks5: Some("http://127.0.0.1:8080".into()), ..settings.clone() };
    assert!(alice.update_settings(bad).await.is_err());
    // With the proxy requirement lifted, the same client connects.
    alice.update_settings(Settings { anonymity: Anonymity::Standard, ..settings }).await.unwrap();
    for _ in 0..100 {
        if alice.status().await.relays.iter().any(|(_, up)| *up) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("never connected after the proxy requirement was lifted");
}
