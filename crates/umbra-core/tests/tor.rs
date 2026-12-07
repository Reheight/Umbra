//! The Tor routes, end to end, with a stand-in for Tor: the SOCKS5 server the
//! built-in Tor uses, connecting directly and writing down every target. The
//! real Tor network is not reachable from tests; what matters here is that
//! everything goes through it, and that nothing falls back to going around.

use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use umbra_core::{Anonymity, Core, NetRoute, Settings};
use umbra_crypto::kdf::PassphraseParams;
use umbra_relay::{Relay, RelayConfig, router};
use umbra_tor::socks::{BoxFuture, BoxIo, Connector, DirectConnector, Refusal, SocksServer};

const P: PassphraseParams = PassphraseParams::TEST;

#[derive(Clone, Default)]
struct FakeTor(Arc<Mutex<Vec<String>>>);

impl Connector for FakeTor {
    fn connect(&self, host: String, port: u16) -> BoxFuture<Result<BoxIo, (Refusal, String)>> {
        self.0.lock().unwrap().push(format!("{host}:{port}"));
        DirectConnector.connect(host, port)
    }
}

async fn spawn_relay() -> String {
    // Loopback stands for another machine: a relay there is not "this
    // computer's own", which would be reached directly.
    umbra_net::hop::test_on_loopback(true);
    let relay = Relay::new(RelayConfig { pow_bits: 6, ..Default::default() }).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router(relay)).await.unwrap() });
    format!("http://{addr}")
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_community_talks_through_tor() {
    let relay = spawn_relay().await;
    let tor = FakeTor::default();
    let socks = SocksServer::start(Arc::new(tor.clone())).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let settings = Settings {
        relays: vec![relay.clone()],
        anonymity: Anonymity::High,
        socks5: Some(socks.url()),
        route: Some(NetRoute::Tor),
        ..Default::default()
    };
    let mk = |name: &'static str| {
        let (dir, settings) = (dir.path().join(name), settings.clone());
        async move { Core::create_with(&dir, "test-pass", name, settings, umbra_core::Prefs::direct(), P).await.unwrap().0 }
    };
    let (alice, bob) = (mk("alice").await, mk("bob").await);
    let st = alice.status().await;
    assert_eq!((st.path, st.route), ("proxy", NetRoute::Tor));
    assert!(st.tor.is_some_and(|t| t.custom_proxy));

    let conv = alice.create_community("Onions").await.unwrap();
    let general = alice.community(&conv).await.unwrap().channels.iter().find(|c| c.name == "general").unwrap().id.clone();
    let link = alice.create_invite(&conv, 5, 24).await.unwrap();
    bob.join(&link).await.unwrap();
    eventually("bob joined", || async { bob.community(&conv).await.is_ok_and(|c| c.members.len() == 2) }).await;
    alice.send_message(&conv, &general, "through tor", None).await.unwrap();
    eventually("bob got it", || async {
        bob.messages(&conv, &general, None, 10).await.is_ok_and(|m| m.iter().any(|m| m.text == "through tor"))
    })
    .await;
    assert!(tor.0.lock().unwrap().iter().any(|t| relay.ends_with(t.as_str())), "relay traffic went through Tor");

    // Calls: UDP cannot go through Tor, and with call hops off they are
    // refused rather than sent straight to the relay.
    let err = alice.call_servers(&conv).await.unwrap_err().to_string();
    assert!(err.contains("Tor"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn high_anonymity_never_runs_on_hops_alone() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let settings = Settings { relays: vec![relay], anonymity: Anonymity::High, route: Some(NetRoute::Hops), ..Default::default() };
    let alice = Core::create_with(&dir.path().join("alice"), "test-pass", "alice", settings, umbra_core::Prefs::direct(), P).await.unwrap().0;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let st = alice.status().await;
    assert_eq!(st.path, "blocked");
    assert!(st.relays.iter().all(|(_, up)| !up));
}

/// A profile from before routes, with a proxy set, meant "everything through
/// the proxy". It must not quietly switch to hops (or a direct connection).
#[test]
fn an_old_profile_with_a_proxy_keeps_using_it() {
    let old: Settings = serde_json::from_str(
        r#"{"relays":["https://r.example"],"anonymity":"standard","socks5":"127.0.0.1:9050","p2pBootstrap":[],"linkedPersonas":false,"iceServers":[]}"#,
    )
    .unwrap();
    assert_eq!(old.route, None);
    assert_eq!(old.route(), NetRoute::Tor);
    assert_eq!(old.clone().settled().route, Some(NetRoute::Tor));
    let plain: Settings = serde_json::from_str(r#"{"relays":[],"anonymity":"standard","socks5":null,"p2pBootstrap":[],"linkedPersonas":false,"iceServers":[]}"#).unwrap();
    assert_eq!(plain.route(), NetRoute::Hops);
    // Chosen explicitly, a proxy with the hop route serves onion relays only.
    let chosen = Settings { route: Some(NetRoute::Hops), ..old };
    assert_eq!(chosen.route(), NetRoute::Hops);
}

/// The route through a web server's gateway is the web edition's: the
/// desktop app has no page origin to send it to, so it stays offline rather
/// than connect some other way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_gateway_route_is_only_for_browsers() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let settings = Settings { relays: vec![relay], route: Some(NetRoute::Gateway), ..Default::default() };
    let alice = Core::create_with(&dir.path().join("alice"), "test-pass", "alice", settings, umbra_core::Prefs::direct(), P).await.unwrap().0;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let st = alice.status().await;
    assert_eq!(st.path, "blocked");
    assert!(st.relays.iter().all(|(_, up)| !up));
    assert_eq!(serde_json::to_value(NetRoute::Gateway).unwrap(), "gateway");
    assert!(!NetRoute::Gateway.uses_tor());
}
