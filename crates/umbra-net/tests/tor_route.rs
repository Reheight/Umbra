//! Routes that use Tor, with a stand-in for Tor: the same SOCKS5 server the
//! built-in Tor uses, connecting directly and writing down every target. It
//! shows what would have gone through Tor, and that nothing went around it.

use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use umbra_net::{
    NetConfig, NetEvent, NetHub,
    hop::{HopConfig, HopNet},
};
use umbra_relay::{Relay, RelayConfig};
use umbra_tor::socks::{BoxFuture, BoxIo, Connector, DirectConnector, Refusal, SocksServer};

/// "Tor": connects directly, and remembers where to.
#[derive(Clone, Default)]
struct FakeTor(Arc<Mutex<Vec<String>>>);

impl Connector for FakeTor {
    fn connect(&self, host: String, port: u16) -> BoxFuture<Result<BoxIo, (Refusal, String)>> {
        self.0.lock().unwrap().push(format!("{host}:{port}"));
        // An onion service is only reachable through the real Tor.
        if host.ends_with(".onion") {
            return Box::pin(async { Err((Refusal::HostUnreachable, "no such onion service".into())) });
        }
        DirectConnector.connect(host, port)
    }
}

impl FakeTor {
    fn saw(&self, target: &str) -> bool {
        self.0.lock().unwrap().iter().any(|t| t == target)
    }
}

async fn spawn_relay() -> String {
    umbra_net::hop::test_on_loopback(true);
    let relay = Relay::new(RelayConfig { pow_bits: 4, ..Default::default() }).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { umbra_relay::serve(l, relay).await.unwrap() });
    format!("http://{addr}")
}

fn member(relay: &str) -> HopNet {
    let net = HopNet::start(HopConfig {
        hops: 2,
        relay_for_others: true,
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        allow_internal: true,
        ..Default::default()
    })
    .unwrap();
    net.set_relays(&[relay.to_owned()]);
    net
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..300 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// Tor + hops: the directory is fetched through Tor, the link to the first
/// member goes through Tor, and no node runs on this device, whatever it
/// asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hops_ride_on_tor() {
    let relay = spawn_relay().await;
    let members: Vec<HopNet> = (0..3).map(|_| member(&relay)).collect();
    for m in &members {
        until("a member's node is listed", || m.status().listed_as.is_some()).await;
    }
    let tor = FakeTor::default();
    let socks = SocksServer::start(Arc::new(tor.clone())).unwrap();
    let me = HopNet::start(HopConfig {
        hops: 2,
        relay_for_others: true,
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        allow_internal: true,
        tor: Some(socks.url()),
        over_tor: true,
        ..Default::default()
    })
    .unwrap();
    me.set_relays(std::slice::from_ref(&relay));
    assert!(!me.status().relaying, "no node runs over Tor: listing it would name this device's address");
    until("the directory arrives", || me.status().nodes == 3).await;
    let relay_hostport = relay.trim_start_matches("http://");
    assert!(tor.saw(relay_hostport), "the directory came through Tor");

    let mb = [5u8; 32];
    let (hub, mut rx) = NetHub::new(NetConfig { socks5: Some(me.proxy_url()), onion_proxy: Some(socks.url()), ..Default::default() }, Arc::new(|_, _| 0)).unwrap();
    hub.set_relays(std::slice::from_ref(&relay));
    hub.set_mailboxes(HashSet::from([mb]));
    until("the live connection is up", || hub.relay_status().get(&relay) == Some(&true)).await;
    hub.post(&relay, mb, b"sealed".to_vec()).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(NetEvent::Blob { blob, .. }) = rx.recv().await {
                return blob;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(got, b"sealed");

    // The first member was reached through Tor: it saw Tor, not this device.
    let listed: Vec<String> = members.iter().filter_map(|m| m.status().listed_as).map(|a| a.trim_start_matches("tcp://").to_owned()).collect();
    assert!(listed.iter().any(|a| tor.saw(a)), "a link to a member went through Tor: {:?} vs {listed:?}", tor.0.lock().unwrap());
    let entered = members.iter().filter(|m| m.status().carried.circuits > 0).count();
    assert_eq!(entered, 2, "two members carried the circuit");
    for m in &members {
        m.shutdown();
    }
    me.shutdown();
}

/// Onion relays: through Tor when there is one, and otherwise nowhere. Never
/// directly, never through the hop network (whose exits cannot reach them).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onion_relays_only_go_through_tor() {
    let onion = "http://umbratestaddressaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";
    let tor = FakeTor::default();
    let socks = SocksServer::start(Arc::new(tor.clone())).unwrap();
    let (hub, _rx) = NetHub::new(NetConfig { onion_proxy: Some(socks.url()), ..Default::default() }, Arc::new(|_, _| 0)).unwrap();
    assert!(hub.info(onion).await.is_err());
    assert!(tor.saw(&format!("{}:80", onion.trim_start_matches("http://"))), "asked of Tor: {:?}", tor.0.lock().unwrap());

    // No Tor: refused here, with nothing sent anywhere.
    let (hub, _rx) = NetHub::new(NetConfig::default(), Arc::new(|_, _| 0)).unwrap();
    let r = tokio::time::timeout(Duration::from_secs(5), hub.info(onion)).await.expect("refused at once, not after a lookup");
    assert!(r.is_err());
}

/// A hop network whose exits are asked for an onion relay finds no exit.
#[test]
fn nodes_never_exit_to_onion_services() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let net = HopNet::start(HopConfig { hops: 1, relay_for_others: false, allow_internal: true, ..Default::default() }).unwrap();
        net.set_relays(&["http://umbratestaddressaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion".into()]);
        let through = umbra_net::relay::http_client(Some(&net.proxy_url())).unwrap();
        assert!(through.get("http://umbratestaddressaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion/v1/info").send().await.is_err());
        net.shutdown();
    });
}

/// A program that runs inside Tor (the web edition in Tor Browser) fetches
/// onion relays like any other: its own connection is Tor, and reaches them.
/// Here the whole program's connection is the stand-in Tor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inside_tor_onion_relays_take_the_programs_own_connection() {
    let onion = "http://umbratestaddressaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";
    let tor = FakeTor::default();
    let socks = SocksServer::start(Arc::new(tor.clone())).unwrap();
    let (hub, _rx) = NetHub::new(NetConfig { socks5: Some(socks.url()), inside_tor: true, ..Default::default() }, Arc::new(|_, _| 0)).unwrap();
    assert!(hub.info(onion).await.is_err());
    assert!(tor.saw(&format!("{}:80", onion.trim_start_matches("http://"))), "asked of Tor: {:?}", tor.0.lock().unwrap());
}
