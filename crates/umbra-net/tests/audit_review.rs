//! Reproductions for audit findings that have no clean-room test.

use std::{sync::Arc, time::Duration};

use umbra_net::hop::{
    ExitPolicy, Node, NodeConfig, TcpDialer,
    cell::Cell,
    link::{read_cell, write_cell},
};

async fn node() -> (Arc<Node>, String) {
    let node = Node::new(NodeConfig { dialer: Arc::new(TcpDialer), exit: Arc::new(ExitPolicy::default()), max_circuits: 16, allow_internal: true });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    node.listen_tcp(l);
    (node, addr)
}

/// Send one CREATE cell and return what the node answers, if anything.
async fn open(addr: &str, create: &[u8]) -> Option<Cell> {
    let s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut r, mut w) = tokio::io::split(s);
    write_cell(&mut w, &Cell::Create(create.to_vec())).await.ok()?;
    tokio::time::timeout(Duration::from_secs(5), read_cell(&mut r)).await.ok()?.ok()
}

/// A-02: layer keys come from the CREATE cell alone, so a node that accepts
/// the same CREATE twice rebuilds a circuit with the same keys and counters
/// (keystream reuse, replayed exit traffic). A replay must be refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a02_replayed_create_is_refused() {
    let (node, addr) = node().await;
    let (create, hs) = umbra_crypto::onion::create(node.onion()).unwrap();
    match open(&addr, &create).await {
        Some(Cell::Created(c)) => assert!(hs.finish(&c).is_ok(), "control: the first opening works"),
        other => panic!("control: first CREATE not answered: {other:?}"),
    }
    let again = open(&addr, &create).await;
    assert!(!matches!(again, Some(Cell::Created(_))), "the node accepted a replayed CREATE and rebuilt the same circuit keys");
    // A fresh opening still works.
    let (fresh, hs) = umbra_crypto::onion::create(node.onion()).unwrap();
    let Some(Cell::Created(c)) = open(&addr, &fresh).await else { panic!("a fresh CREATE was not answered") };
    assert!(hs.finish(&c).is_ok());
}
