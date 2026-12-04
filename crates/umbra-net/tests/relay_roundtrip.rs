use std::{collections::HashSet, sync::Arc, time::Duration};

use umbra_net::{NetConfig, NetEvent, NetHub, Source};
use umbra_relay::{Relay, RelayConfig, router};

async fn spawn_relay(pow_bits: u32) -> String {
    let relay = Relay::new(RelayConfig { pow_bits, ..Default::default() }).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router(relay)).await.unwrap() });
    format!("http://{addr}")
}

async fn next_blob(rx: &mut tokio::sync::mpsc::Receiver<NetEvent>) -> (Source, [u8; 32], u64, Vec<u8>) {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.expect("timeout").expect("closed") {
            NetEvent::Blob { source, mailbox, seq, blob } => return (source, mailbox, seq, blob),
            _ => continue,
        }
    }
}

#[tokio::test]
async fn publish_live_push_and_catch_up() {
    let r1 = spawn_relay(8).await;
    let r2 = spawn_relay(8).await;
    let mb = [7u8; 32];

    // Reader subscribes to both relays
    let (reader, mut rx) = NetHub::new(NetConfig::default(), Arc::new(|_, _| 0)).unwrap();
    reader.set_relays(&[r1.clone(), r2.clone()]);
    reader.set_mailboxes(HashSet::from([mb]));
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Writer fans out to both
    let (writer, _wrx) = NetHub::new(NetConfig::default(), Arc::new(|_, _| 0)).unwrap();
    let ok = writer.publish(&[r1.clone(), r2.clone()], mb, b"ciphertext".to_vec(), false).await;
    assert_eq!(ok, 2);

    let mut sources = HashSet::new();
    for _ in 0..2 {
        let (src, m, seq, blob) = next_blob(&mut rx).await;
        assert_eq!(m, mb);
        assert_eq!(blob, b"ciphertext");
        assert!(seq > 0);
        sources.insert(src);
    }
    assert_eq!(sources.len(), 2, "received from both relays");

    // A late joiner catches up from stored blobs via its cursor
    let (late, mut lrx) = NetHub::new(NetConfig::default(), Arc::new(|_, _| 0)).unwrap();
    late.set_relays(std::slice::from_ref(&r1));
    late.set_mailboxes(HashSet::from([mb]));
    let (_, _, _, blob) = next_blob(&mut lrx).await;
    assert_eq!(blob, b"ciphertext");
}

#[tokio::test]
async fn relay_rejects_missing_pow() {
    umbra_net::init_tls();
    let r = spawn_relay(16).await;
    let resp = reqwest::Client::new().post(format!("{r}/v1/mbox/{}", hex::encode([1u8; 32]))).body("x").send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 428);
}

/// A node listening on loopback: the relay checks a listed node answers.
async fn listening_node() -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { while l.accept().await.is_ok() {} });
    format!("tcp://{addr}")
}

#[tokio::test]
async fn the_node_directory_lists_renews_and_drops_nodes() {
    use umbra_proto::relay_api::{NODES_POW_TAG, NodeAnnounce, NodeEntry, POW_HEADER};
    // Served the way a relay runs, seeing who calls: a node lists the
    // address it calls from (here loopback).
    let relay = Relay::new(RelayConfig { pow_bits: 4, ..Default::default() }).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { umbra_relay::serve(l, relay).await.unwrap() });
    let c = umbra_net::relay::RelayClient::new(&url, umbra_net::relay::http_client(None).unwrap(), None);
    assert!(c.info().await.unwrap().nodes);
    assert!(c.nodes().await.unwrap().is_empty());
    let pow = c.pow_params().await.unwrap();
    let node = |addr: &str| NodeEntry { addr: addr.into(), onion: vec![7; 1216], exits: vec![[1; 32]] };
    let (a, b) = (listening_node().await, listening_node().await);
    c.announce_node(node(&a), false, &pow).await.unwrap();
    c.announce_node(node(&a), false, &pow).await.unwrap();
    c.announce_node(node(&b), false, &pow).await.unwrap();
    let mut listed = c.nodes().await.unwrap();
    listed.sort_by(|x, y| x.addr.cmp(&y.addr));
    let mut want = vec![node(&a), node(&b)];
    want.sort_by(|x, y| x.addr.cmp(&y.addr));
    assert_eq!(listed, want, "one listing per address");
    c.announce_node(node(&a), true, &pow).await.unwrap();
    assert_eq!(c.nodes().await.unwrap(), vec![node(&b)]);

    // Refused: not enough work, a name instead of an address, a key of the
    // wrong size, an address where nothing answers.
    let body = postcard::to_stdvec(&NodeAnnounce { ts: umbra_proto::now_ms() / 1000, node: node(&a), leave: false }).unwrap();
    let weak = (0u64..)
        .map(|nonce| umbra_proto::pow::Stamp { minute: pow.minute(), nonce })
        .find(|s| !umbra_proto::pow::verify(&NODES_POW_TAG, &pow.relay, &body, s, 4))
        .unwrap();
    let r = reqwest::Client::new().post(format!("{url}/v1/nodes")).header(POW_HEADER, weak.header()).body(body).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 428);
    assert!(c.announce_node(node("tcp://node.example:7711"), false, &pow).await.is_err());
    assert!(c.announce_node(node("127.0.0.1:7711"), false, &pow).await.is_err());
    assert!(c.announce_node(NodeEntry { onion: vec![7; 32], ..node(&b) }, false, &pow).await.is_err());
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("tcp://{}", l.local_addr().unwrap())
    };
    assert!(c.announce_node(node(&dead), false, &pow).await.is_err());
    assert_eq!(c.nodes().await.unwrap(), vec![node(&b)]);
    assert_eq!(c.host_port().unwrap().0, "127.0.0.1");
}
