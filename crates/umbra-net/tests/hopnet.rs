//! The whole path: a client's relay traffic through other members' nodes.

use std::{collections::HashSet, net::SocketAddr, sync::Arc, time::Duration};

use umbra_net::{
    NetConfig, NetEvent, NetHub,
    hop::{HopConfig, HopNet},
};
use umbra_relay::{Relay, RelayConfig};

async fn spawn_relay() -> String {
    // Loopback stands for other machines here: relays on it are reached
    // through hops, not directly as a relay on this computer would be.
    umbra_net::hop::test_on_loopback(true);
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

/// Ask a STUN server what address it sees us at, by way of `to`.
async fn seen_as(sock: &tokio::net::UdpSocket, to: SocketAddr) -> SocketAddr {
    let mut req = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
    req.extend_from_slice(&[7u8; 12]);
    let mut buf = [0u8; 512];
    for _ in 0..20 {
        sock.send_to(&req, to).await.unwrap();
        let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_millis(500), sock.recv_from(&mut buf)).await else { continue };
        let mut at = 20;
        while at + 4 <= n {
            let (kind, len) = (u16::from_be_bytes([buf[at], buf[at + 1]]), u16::from_be_bytes([buf[at + 2], buf[at + 3]]) as usize);
            if kind == 0x0020 {
                let port = u16::from_be_bytes([buf[at + 6], buf[at + 7]]) ^ 0x2112;
                let ip = [buf[at + 8] ^ 0x21, buf[at + 9] ^ 0x12, buf[at + 10] ^ 0xa4, buf[at + 11] ^ 0x42];
                return SocketAddr::from((ip, port));
            }
            at += 4 + len.div_ceil(4) * 4;
        }
    }
    panic!("no answer from the media port");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn call_media_reaches_the_relay_from_the_last_member() {
    use umbra_relay::media::TurnConfig;
    let local = SocketAddr::from(([127, 0, 0, 1], 0));
    let relay = Relay::new(RelayConfig {
        pow_bits: 4,
        turn: Some(TurnConfig { listen: local, public_ip: [127, 0, 0, 1].into(), ports: (43000, 43999) }),
        ..Default::default()
    })
    .unwrap();
    relay.start_media().await.unwrap();
    let turn = SocketAddr::from(([127, 0, 0, 1], relay.turn_port().unwrap()));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { umbra_relay::serve(l, relay).await.unwrap() });

    let members: Vec<HopNet> = (0..3).map(|_| member(3, true, &url)).collect();
    for m in &members {
        until("a member's node is listed", || m.status().listed_as.is_some()).await;
    }
    let me = member(3, false, &url);
    until("the directory arrives", || me.status().nodes == 3).await;

    // Two senders on this device, as an app with two network interfaces has.
    let a = tokio::net::UdpSocket::bind(local).await.unwrap();
    let b = tokio::net::UdpSocket::bind(local).await.unwrap();
    // Asked directly, the relay sees each sender's own address.
    assert_eq!(seen_as(&a, turn).await, a.local_addr().unwrap());

    // Through a two-hop tunnel it sees someone else's, and a different one
    // for each sender, so its answers find their way back to the right one.
    let tunnel = me.media_tunnel(&url, turn.port(), 2).await.unwrap();
    assert!(tunnel.ip().is_loopback());
    assert_eq!(me.media_tunnel(&url, turn.port(), 2).await.unwrap(), tunnel, "one tunnel per destination");
    let (via_a, via_b) = (seen_as(&a, tunnel).await, seen_as(&b, tunnel).await);
    let own = [a.local_addr().unwrap(), b.local_addr().unwrap(), tunnel];
    assert!(!own.contains(&via_a) && !own.contains(&via_b) && via_a != via_b, "{via_a} {via_b}");
    let carried: Vec<_> = members.iter().map(|m| m.status().carried).collect();
    assert_eq!(carried.iter().filter(|c| c.circuits > 0).count(), 2, "two hops: {carried:?}");

    // The last member sends datagrams to relays' media ports and nowhere else.
    let other = tokio::net::UdpSocket::bind(local).await.unwrap();
    let elsewhere = format!("http://127.0.0.1:{}", other.local_addr().unwrap().port());
    assert!(me.media_tunnel(&elsewhere, 40000, 2).await.is_err(), "not a relay anyone uses");
    let low = me.media_tunnel(&url, 53, 2).await.unwrap();
    a.send_to(b"x", low).await.unwrap();
    let mut buf = [0u8; 16];
    assert!(tokio::time::timeout(Duration::from_millis(800), a.recv_from(&mut buf)).await.is_err(), "nothing comes back from a refused port");

    // More hops than members: no tunnel, rather than a shorter one.
    assert!(me.media_tunnel(&url, turn.port(), 4).await.is_err());

    // Dropping the circuits closes the path; the next packet builds a new one.
    me.drop_circuits().await;
    until("the members see the circuits end", || me.status().circuits == 0).await;
    assert_ne!(seen_as(&a, tunnel).await, a.local_addr().unwrap());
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
    assert!(!hub.relay_status().get(&relay).copied().unwrap_or(false));

    // Two hops is within reach of two members.
    let two = member(2, false, &relay);
    until("the directory arrives", || two.status().nodes == 2).await;
    let (hub, _rx) = NetHub::new(NetConfig { socks5: Some(two.proxy_url()), ..Default::default() }, Arc::new(|_, _| 0)).unwrap();
    assert!(hub.post(&relay, [1; 32], b"x".to_vec()).await.is_ok());
}
