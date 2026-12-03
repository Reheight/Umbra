//! The whole path: a client's relay traffic through other members' nodes.

use std::{collections::HashSet, net::SocketAddr, sync::Arc, time::Duration};

use umbra_net::{
    NetConfig, NetEvent, NetHub,
    hop::{HopConfig, HopNet},
};
use umbra_relay::{Relay, RelayConfig};

async fn spawn_relay() -> String {
    let relay = Relay::new(RelayConfig { pow_bits: 4, ..Default::default() }).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { umbra_relay::serve(l, relay).await.unwrap() });
    format!("http://{addr}")
}

fn member(hops: usize, relay_for_others: bool, relay: &str) -> HopNet {
    let net = HopNet::start(HopConfig {
        hops,
        relay_for_others,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_traffic_travels_through_members() {
    let relay = spawn_relay().await;
    let members: Vec<HopNet> = (0..5).map(|_| member(3, true, &relay)).collect();
    for m in &members {
        until("a member's node is listed", || m.status().listed_as.is_some()).await;
    }
    // A member who does not relay for others still uses the network.
    let me = member(3, false, &relay);
    assert!(!me.status().relaying);
    until("the directory arrives", || me.status().nodes == 5).await;
    // Each member sees the four others, never itself.
    until("members see each other", || members.iter().all(|m| m.status().nodes == 4)).await;

    let mb = [9u8; 32];
    let cfg = NetConfig { socks5: Some(me.proxy_url()), ..Default::default() };
    let (hub, mut rx) = NetHub::new(cfg.clone(), Arc::new(|_, _| 0)).unwrap();
    hub.set_relays(std::slice::from_ref(&relay));
    hub.set_mailboxes(HashSet::from([mb]));
    until("the live connection is up", || hub.relay_status().get(&relay) == Some(&true)).await;

    // Post through the circuit; the live connection (also through it) delivers.
    let seq = hub.post(&relay, mb, b"sealed".to_vec()).await.unwrap();
    assert!(seq > 0);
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

    // One circuit carried it all, and it was three members long: three of
    // them carried a circuit, two passed it on, one connected to the relay.
    let st = me.status();
    assert_eq!((st.circuits, st.problem), (1, None));
    let carried: Vec<_> = members.iter().map(|m| m.status().carried).collect();
    assert_eq!(carried.iter().filter(|c| c.circuits > 0).count(), 3, "{carried:?}");
    assert_eq!(carried.iter().filter(|c| c.extended > 0).count(), 2, "{carried:?}");
    assert_eq!(carried.iter().filter(|c| c.exits > 0).count(), 1, "{carried:?}");

    // Another program on this machine cannot use the proxy.
    let stranger = umbra_net::relay::http_client(Some(&format!("socks5h://umbra:guess@{}", me.proxy_url().rsplit('@').next().unwrap()))).unwrap();
    assert!(stranger.get(format!("{relay}/v1/info")).send().await.is_err());

    // The exit only connects to relays in use, not to anywhere else.
    let through = umbra_net::relay::http_client(Some(&me.proxy_url())).unwrap();
    assert!(through.get(format!("{relay}/v1/info")).send().await.is_ok());
    let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    assert!(through.get(format!("http://{}/", other.local_addr().unwrap())).send().await.is_err());

    // Losing the circuit is noticed at once, and the connection drops with it.
    let mut lost = me.lost();
    lost.borrow_and_update();
    for m in &members {
        m.shutdown();
    }
    tokio::time::timeout(Duration::from_secs(10), lost.changed()).await.expect("the loss is reported").unwrap();
    until("the live connection is gone", || hub.relay_status().get(&relay) == Some(&false)).await;
    // With no members left there is no way out, and none is taken.
    assert!(hub.post(&relay, mb, b"again".to_vec()).await.is_err());
    assert_eq!(me.status().circuits, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn too_few_members_means_no_connection() {
    let relay = spawn_relay().await;
    let members: Vec<HopNet> = (0..2).map(|_| member(3, true, &relay)).collect();
    for m in &members {
        until("a member's node is listed", || m.status().listed_as.is_some()).await;
    }
    let me = member(3, false, &relay);
    until("the directory arrives", || me.status().nodes == 2).await;
    let (hub, _rx) = NetHub::new(NetConfig { socks5: Some(me.proxy_url()), ..Default::default() }, Arc::new(|_, _| 0)).unwrap();
    hub.set_relays(std::slice::from_ref(&relay));
    assert!(hub.post(&relay, [1; 32], b"x".to_vec()).await.is_err());
    let problem = me.status().problem.expect("the reason is kept");
    assert!(problem.contains('3') && problem.contains('2'), "{problem}");
    assert_eq!(hub.relay_status().get(&relay).copied().unwrap_or(false), false);

    // Two hops is within reach of two members.
    let two = member(2, false, &relay);
    until("the directory arrives", || two.status().nodes == 2).await;
    let (hub, _rx) = NetHub::new(NetConfig { socks5: Some(two.proxy_url()), ..Default::default() }, Arc::new(|_, _| 0)).unwrap();
    assert!(hub.post(&relay, [1; 32], b"x".to_vec()).await.is_ok());
}
