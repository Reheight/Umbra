//! Call infrastructure seen from a client: what the community's relays offer.

use umbra_core::{Anonymity, CallSignalDto, Core, GovModelInput, Settings};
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
    let settings = Settings { relays: vec![relay.to_owned()], anonymity: Anonymity::High, ..Default::default() };
    Core::create(&dir.path().join(name), "test-pass", name, settings, P).await.unwrap().0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_with_media_offers_turn_and_forwarding() {
    let (url, relay) = spawn_relay(true).await;
    let dir = tempfile::tempdir().unwrap();
    let alice = client(&dir, "alice", &url).await;
    let conv = alice.create_community("Night Owls", GovModelInput::FounderLed).await.unwrap();

    let s = alice.call_servers(&conv).await.unwrap();
    let port = relay.turn_port().unwrap();
    assert_eq!(s.sfu, vec![url.clone()]);
    let turn = s.ice.iter().find(|i| i.urls[0].starts_with("turn:")).expect("a turn entry");
    assert_eq!(turn.urls[0], format!("turn:127.0.0.1:{port}?transport=udp"));
    assert!(turn.username.as_deref().is_some_and(|u| u.parse::<u64>().is_ok()), "the username is an expiry time");
    assert!(turn.credential.as_deref().is_some_and(|c| !c.is_empty()));
    assert!(s.ice.iter().any(|i| i.urls[0] == format!("stun:127.0.0.1:{port}") && i.username.is_none()));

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
    let conv = alice.create_community("Quiet", GovModelInput::FounderLed).await.unwrap();
    let s = alice.call_servers(&conv).await.unwrap();
    assert!(s.ice.is_empty() && s.sfu.is_empty());
    assert!(alice.sfu_join(&conv, &url, &"11".repeat(32), "v=0").await.is_err());
}
