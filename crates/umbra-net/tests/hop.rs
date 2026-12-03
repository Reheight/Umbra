//! Circuits through real nodes over localhost.

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use umbra_net::hop::{
    BoxIo, Circuit, Dialer, ExitPolicy, HopError, Node, NodeConfig, NodeDescriptor, TcpDialer, link::BoxFuture, select_path,
};

/// Everything written on one link, kept for inspection.
type Tap = Arc<Mutex<Vec<u8>>>;

struct Tapped {
    inner: BoxIo,
    tap: Tap,
}

impl AsyncRead for Tapped {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        let got = buf.filled()[before..].to_vec();
        self.tap.lock().extend_from_slice(&got);
        r
    }
}

impl AsyncWrite for Tapped {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &r {
            self.tap.lock().extend_from_slice(&data[..*n]);
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Dials over TCP and records every byte on every link it opens, both ways.
#[derive(Clone, Default)]
struct TapDialer {
    taps: Arc<Mutex<Vec<(String, Tap)>>>,
}

impl Dialer for TapDialer {
    fn dial(&self, addr: &str) -> BoxFuture<io::Result<BoxIo>> {
        let (taps, addr) = (self.taps.clone(), addr.to_owned());
        Box::pin(async move {
            let inner = TcpDialer.dial(&addr).await?;
            let tap = Tap::default();
            taps.lock().push((addr, tap.clone()));
            Ok(Box::new(Tapped { inner, tap }) as BoxIo)
        })
    }
}

struct TestNode {
    node: Arc<Node>,
    desc: NodeDescriptor,
    task: tokio::task::JoinHandle<()>,
}

async fn spawn_node(dialer: &TapDialer, exits: &[(String, u16)]) -> TestNode {
    let node = Node::new(NodeConfig {
        dialer: Arc::new(dialer.clone()),
        exit: Arc::new(ExitPolicy::new(exits.iter().cloned())),
        max_circuits: 64,
        allow_internal: true,
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let desc = node.descriptor(&format!("tcp://{}", l.local_addr().unwrap()));
    let task = node.listen_tcp(l);
    TestNode { node, desc, task }
}

/// A stand-in relay: echoes what it gets, upper-cased, so the test can tell
/// the reply from its own bytes.
async fn spawn_echo() -> (String, u16) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n].to_ascii_uppercase()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    ("127.0.0.1".to_owned(), port)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn traffic_crosses_three_hops_and_only_the_last_meets_the_relay() {
    let dialer = TapDialer::default();
    let relay = spawn_echo().await;
    let mut nodes = Vec::new();
    for _ in 0..6 {
        nodes.push(spawn_node(&dialer, std::slice::from_ref(&relay)).await);
    }
    let descs: Vec<_> = nodes.iter().map(|n| n.desc.clone()).collect();
    let path = select_path(&descs, 3, &relay.0, relay.1, None, None).unwrap();
    let circuit = Circuit::build(&dialer, &path).await.unwrap();
    assert_eq!(circuit.hops(), 3);

    let mut s = circuit.connect(&relay.0, relay.1).await.unwrap();
    let secret = b"the quick brown fox says hello through three hops";
    s.write_all(secret).await.unwrap();
    let mut got = vec![0u8; secret.len()];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(got, secret.to_ascii_uppercase());

    // More than one cell each way, on a second stream of the same circuit.
    let mut s2 = circuit.connect(&relay.0, relay.1).await.unwrap();
    let big: Vec<u8> = (0..200_000u32).map(|i| b'a' + (i % 26) as u8).collect();
    let (mut rd, mut wr) = tokio::io::split(&mut s2);
    let send = async {
        wr.write_all(&big).await.unwrap();
    };
    let recv = async {
        let mut back = vec![0u8; big.len()];
        rd.read_exact(&mut back).await.unwrap();
        back
    };
    let (_, back) = tokio::join!(send, recv);
    assert_eq!(back, big.to_ascii_uppercase());

    // Who did what: every node on the path carried the circuit, the first
    // two passed it on, and only the last one connected out.
    let by_id = |id: &[u8; 32]| nodes.iter().find(|n| &n.desc.id() == id).unwrap().node.stats();
    let on_path: Vec<_> = circuit.path().iter().map(by_id).collect();
    assert_eq!(on_path.iter().map(|s| s.circuits).collect::<Vec<_>>(), [1, 1, 1]);
    assert_eq!(on_path.iter().map(|s| s.extended).collect::<Vec<_>>(), [1, 1, 0]);
    assert_eq!(on_path.iter().map(|s| s.exits).collect::<Vec<_>>(), [0, 0, 2]);
    for n in nodes.iter().filter(|n| !circuit.path().contains(&n.desc.id())) {
        assert_eq!(n.node.stats(), Default::default(), "a node off the path saw nothing");
    }

    // On the wire: three links (us to hop 1, 1 to 2, 2 to 3), whole cells
    // only, and nowhere the text we sent or the reply.
    let taps = dialer.taps.lock().clone();
    assert_eq!(taps.iter().map(|(a, _)| a.clone()).collect::<Vec<_>>(), path.iter().map(|n| n.addr.clone()).collect::<Vec<_>>());
    let reply = secret.to_ascii_uppercase();
    for (addr, tap) in &taps {
        let bytes = tap.lock().clone();
        assert!(bytes.len() >= 2 * 2048 && bytes.len() % 2048 == 0, "{addr}: {} bytes", bytes.len());
        assert!(!contains(&bytes, secret) && !contains(&bytes, &reply), "plaintext on the link to {addr}");
        assert!(!contains(&bytes, &big[..64]), "plaintext on the link to {addr}");
    }
    // The same cell never looks the same on two links.
    let (a, b) = (taps[0].1.lock().clone(), taps[1].1.lock().clone());
    let cells_b: std::collections::HashSet<&[u8]> = b.chunks(2048).collect();
    assert!(a.chunks(2048).all(|c| !cells_b.contains(c)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_to_ten_hops_all_work() {
    let dialer = TapDialer::default();
    let relay = spawn_echo().await;
    let mut nodes = Vec::new();
    for _ in 0..10 {
        nodes.push(spawn_node(&dialer, std::slice::from_ref(&relay)).await);
    }
    let descs: Vec<_> = nodes.iter().map(|n| n.desc.clone()).collect();
    for hops in 1..=10 {
        let path = select_path(&descs, hops, &relay.0, relay.1, None, None).unwrap();
        let circuit = Circuit::build(&dialer, &path).await.unwrap();
        let mut s = circuit.connect(&relay.0, relay.1).await.unwrap();
        s.write_all(format!("hops {hops}").as_bytes()).await.unwrap();
        let mut got = vec![0u8; 6 + hops.to_string().len() - 1];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, format!("HOPS {hops}").as_bytes());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_hop_only_connects_where_its_owner_allows() {
    let dialer = TapDialer::default();
    let relay = spawn_echo().await;
    let other = spawn_echo().await;
    let a = spawn_node(&dialer, std::slice::from_ref(&relay)).await;
    let b = spawn_node(&dialer, std::slice::from_ref(&relay)).await;
    let circuit = Circuit::build(&dialer, &[a.desc.clone(), b.desc.clone()]).await.unwrap();
    // Not on its list: refused, and the circuit lives on.
    let refused = circuit.connect(&other.0, other.1).await.unwrap_err();
    assert!(matches!(refused, HopError::Refused(why) if why.contains("does not connect")), "{refused}");
    assert!(matches!(circuit.connect("example.com", 443).await, Err(HopError::Refused(_))));
    assert_eq!(b.node.stats().exits, 0);
    let mut s = circuit.connect(&relay.0, relay.1).await.unwrap();
    s.write_all(b"ok").await.unwrap();
    let mut got = [0u8; 2];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"OK");

    // A node that will not extend to private addresses says so.
    let strict = Node::new(NodeConfig { dialer: Arc::new(dialer.clone()), exit: Arc::new(ExitPolicy::default()), max_circuits: 4, allow_internal: false });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strict_desc = strict.descriptor(&format!("tcp://{}", l.local_addr().unwrap()));
    let _t = strict.listen_tcp(l);
    let e = Circuit::build(&dialer, &[strict_desc, a.desc.clone()]).await.err().expect("refused");
    assert!(matches!(&e, HopError::HopFailed { index: 1, source } if matches!(**source, HopError::Refused(_))), "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_is_not_who_it_claims_is_caught() {
    let dialer = TapDialer::default();
    let relay = spawn_echo().await;
    let a = spawn_node(&dialer, std::slice::from_ref(&relay)).await;
    let b = spawn_node(&dialer, std::slice::from_ref(&relay)).await;
    let c = spawn_node(&dialer, std::slice::from_ref(&relay)).await;
    // The directory says C's address, but with B's key (or the other way
    // round): whoever answers there cannot open the layer meant for the key.
    let fake = NodeDescriptor { addr: c.desc.addr.clone(), onion: b.desc.onion.clone(), exits: c.desc.exits.clone() };
    assert!(Circuit::build(&dialer, std::slice::from_ref(&fake)).await.is_err(), "as the first hop");
    assert!(Circuit::build(&dialer, &[a.desc.clone(), fake]).await.is_err(), "as a later hop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn losing_any_hop_ends_the_circuit_and_its_connections() {
    for lost in 0..3 {
        let dialer = TapDialer::default();
        let relay = spawn_echo().await;
        let mut nodes = Vec::new();
        for _ in 0..3 {
            nodes.push(spawn_node(&dialer, std::slice::from_ref(&relay)).await);
        }
        let path: Vec<_> = nodes.iter().map(|n| n.desc.clone()).collect();
        let circuit = Circuit::build(&dialer, &path).await.unwrap();
        let mut s = circuit.connect(&relay.0, relay.1).await.unwrap();
        s.write_all(b"up").await.unwrap();
        let mut got = [0u8; 2];
        s.read_exact(&mut got).await.unwrap();
        assert!(!circuit.is_closed());

        // One node stops. The circuit notices at once, whichever it was.
        nodes[lost].node.shutdown();
        tokio::time::timeout(Duration::from_secs(5), circuit.closed()).await.unwrap_or_else(|_| panic!("circuit survived losing hop {lost}"));
        assert!(circuit.is_closed());
        // The connection on it ends, and no new one can be opened.
        let mut rest = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut rest)).await.expect("the stream ended");
        assert!(matches!(n, Ok(0) | Err(_)), "{n:?}");
        assert!(matches!(circuit.connect(&relay.0, relay.1).await, Err(HopError::Closed)));
        // A stopped node takes no new circuits either.
        nodes[lost].task.abort();
        assert!(Circuit::build(&dialer, std::slice::from_ref(&nodes[lost].desc)).await.is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn too_many_circuits_are_turned_away() {
    let dialer = TapDialer::default();
    let node = Node::new(NodeConfig { dialer: Arc::new(dialer.clone()), exit: Arc::new(ExitPolicy::default()), max_circuits: 2, allow_internal: true });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let desc = node.descriptor(&format!("tcp://{}", l.local_addr().unwrap()));
    let _t = node.listen_tcp(l);
    let c1 = Circuit::build(&dialer, std::slice::from_ref(&desc)).await.unwrap();
    let _c2 = Circuit::build(&dialer, std::slice::from_ref(&desc)).await.unwrap();
    assert!(Circuit::build(&dialer, std::slice::from_ref(&desc)).await.is_err());
    // A circuit that ends frees its place.
    drop(c1);
    for _ in 0..50 {
        if Circuit::build(&dialer, std::slice::from_ref(&desc)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the place of a closed circuit was never freed");
}
