//! Clean-room audit, attack team 3: the hop network and the relay client
//! (C-HOP-*, C-NET-*). Each test passes only when its claim holds.

use std::{
    collections::HashSet,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use umbra_net::{
    NetConfig, NetHub,
    hop::{
        BoxIo, Circuit, Dialer, ExitPolicy, HopConfig, HopNet, Node, NodeConfig, NodeDescriptor, TcpDialer,
        cell::{CELL_SIZE, Cell, Deframer, MAX_DATAGRAM, RELAY_PLAIN, Relay, RelayMsg, frame},
        link::BoxFuture,
        select_path,
    },
    relay::{RelayClient, fetch_text, http_client},
};

/// `test_on_loopback` is process-wide: tests that depend on it either way
/// take this lock.
static LOOPBACK_FLAG: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ---------------------------------------------------------------- harness

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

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
}

async fn spawn_node(dialer: Arc<dyn Dialer>, exits: &[(String, u16)], allow_internal: bool, max_circuits: usize) -> TestNode {
    let node = Node::new(NodeConfig { dialer, exit: Arc::new(ExitPolicy::new(exits.iter().cloned())), max_circuits, allow_internal });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let desc = node.descriptor(&format!("tcp://{}", l.local_addr().unwrap()));
    node.listen_tcp(l);
    TestNode { node, desc }
}

/// Echo server; counts accepted connections.
async fn spawn_echo() -> ((String, u16), Arc<AtomicUsize>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h2 = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            h2.fetch_add(1, Ordering::SeqCst);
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
    (("127.0.0.1".to_owned(), port), hits)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn desc_at(addr: &str, exits: &[(String, u16)]) -> NodeDescriptor {
    let node = Node::new(NodeConfig {
        dialer: Arc::new(TcpDialer),
        exit: Arc::new(ExitPolicy::new(exits.iter().cloned())),
        max_circuits: 1,
        allow_internal: false,
    });
    node.descriptor(addr)
}

/// /24 for v4 (v4-mapped v6 counted as v4), /48 for v6.
fn net_of(addr: &str) -> String {
    let hostport = addr.trim_start_matches("tcp://");
    let sa: SocketAddr = hostport.parse().unwrap();
    match sa.ip() {
        std::net::IpAddr::V4(v) => format!("{:?}", &v.octets()[..3]),
        std::net::IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(v4) => format!("{:?}", &v4.octets()[..3]),
            None => format!("{:?}", &v.segments()[..3]),
        },
    }
}

// ---------------------------------------------------------------- C-HOP-04 / C-HOP-01 / C-HOP-09 (path selection)

#[tokio::test]
async fn c_hop_04_path_never_repeats_or_shares_a_network() {
    let relay = ("relay.example".to_string(), 443u16);
    let exits = [relay.clone()];
    let mut descs = Vec::new();
    // Several nodes per /24 and per /48, plus duplicates of one node.
    for a in 1..=6u8 {
        for b in 1..=3u8 {
            descs.push(desc_at(&format!("tcp://203.0.{a}.{b}:7711"), &exits));
        }
    }
    for a in 1..=4u16 {
        for b in 1..=2u16 {
            descs.push(desc_at(&format!("tcp://[2001:db8:{a:x}::{b:x}]:7711"), &exits));
        }
    }
    let dup = descs[0].clone();
    let mut dup2 = descs[0].clone();
    dup2.addr = "tcp://198.51.100.200:7711".into(); // same key, different network
    descs.push(dup.clone());
    descs.push(dup2);
    let me = descs[5].clone();
    for _ in 0..300 {
        for hops in 1..=8usize {
            let Ok(path) = select_path(&descs, hops, &relay.0, relay.1, None, Some(&me.id())) else { continue };
            assert_eq!(path.len(), hops, "asked for {hops} hops, got {}", path.len());
            let ids: HashSet<_> = path.iter().map(|d| d.id()).collect();
            assert_eq!(ids.len(), hops, "a node appears twice on a path: {:?}", path.iter().map(|d| &d.addr).collect::<Vec<_>>());
            let nets: HashSet<_> = path.iter().map(|d| net_of(&d.addr)).collect();
            assert_eq!(nets.len(), hops, "two nodes from one /24 or /48: {:?}", path.iter().map(|d| &d.addr).collect::<Vec<_>>());
            assert!(!ids.contains(&me.id()), "own node used");
            assert!(path.last().unwrap().exits_to(&relay.0, relay.1), "last node must exit to the relay");
        }
    }
}

#[tokio::test]
async fn c_hop_04_v4_mapped_v6_counts_as_the_same_slash24() {
    let relay = ("relay.example".to_string(), 443u16);
    let exits = [relay.clone()];
    let descs = vec![
        desc_at("tcp://203.0.113.10:7711", &exits),
        desc_at("tcp://[::ffff:203.0.113.11]:7711", &exits),
        desc_at("tcp://[::ffff:cb00:710c]:7711", &exits), // 203.0.113.12
    ];
    for _ in 0..50 {
        if let Ok(path) = select_path(&descs, 2, &relay.0, relay.1, None, None) {
            panic!("two nodes of 203.0.113.0/24 (one written as v4-mapped v6) on one path: {:?}", path.iter().map(|d| &d.addr).collect::<Vec<_>>());
        }
    }
}

#[tokio::test]
async fn c_hop_01_too_few_nodes_never_a_shorter_path() {
    let relay = ("relay.example".to_string(), 443u16);
    let exits = [relay.clone()];
    let descs: Vec<_> = (1..=2u8).map(|i| desc_at(&format!("tcp://198.51.{i}.1:7711"), &exits)).collect();
    for hops in 3..=10 {
        match select_path(&descs, hops, &relay.0, relay.1, None, None) {
            Err(_) => {}
            Ok(p) => panic!("{hops} hops asked, {} nodes given, a path of {} came back", descs.len(), p.len()),
        }
    }
    assert!(select_path(&descs, 0, &relay.0, relay.1, None, None).is_err(), "0 hops is not a path");
    assert!(select_path(&descs, 11, &relay.0, relay.1, None, None).is_err());
    // Nobody exits to the relay: no path.
    let other: Vec<_> = (1..=5u8).map(|i| desc_at(&format!("tcp://198.51.{i}.1:7711"), &[("other.example".into(), 443)])).collect();
    assert!(select_path(&other, 2, &relay.0, relay.1, None, None).is_err());
}

#[tokio::test]
async fn c_hop_09_first_hop_is_kept() {
    let relay = ("relay.example".to_string(), 443u16);
    let exits = [relay.clone()];
    let descs: Vec<_> = (1..=12u8).map(|i| desc_at(&format!("tcp://198.51.{i}.1:7711"), &exits)).collect();
    let guard = descs[3].id();
    let mut changed = Vec::new();
    for hops in 1..=4 {
        let firsts: HashSet<_> = (0..200).map(|_| select_path(&descs, hops, &relay.0, relay.1, Some(&guard), None).unwrap()[0].id()).collect();
        if firsts.len() != 1 || !firsts.contains(&guard) {
            changed.push(format!("hops={hops}: {} distinct first hops over 200 builds (guard used: {})", firsts.len(), firsts.contains(&guard)));
        }
    }
    assert!(changed.is_empty(), "first hop not fixed: {changed:?}");
}

// ---------------------------------------------------------------- onion layering

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_hop_onion_layering_hides_payload_and_destination() {
    let _g = LOOPBACK_FLAG.lock().await;
    let dialer = TapDialer::default();
    let (relay, _) = spawn_echo().await;
    let d: Arc<dyn Dialer> = Arc::new(dialer.clone());
    let mut nodes = Vec::new();
    for _ in 0..3 {
        nodes.push(spawn_node(d.clone(), std::slice::from_ref(&relay), true, 16).await);
    }
    let path: Vec<_> = nodes.iter().map(|n| n.desc.clone()).collect();
    let c = Circuit::build(&dialer, &path).await.unwrap();
    let mut s = c.connect(&relay.0, relay.1).await.unwrap();
    let secret = b"CLEANROOM-SECRET-PAYLOAD-0123456789";
    s.write_all(secret).await.unwrap();
    let mut got = vec![0u8; secret.len()];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut got)).await.unwrap().unwrap();
    let dest = format!("{}", relay.1);
    let taps = dialer.taps.lock().clone();
    assert_eq!(taps.len(), 3);
    for (i, (addr, tap)) in taps.iter().enumerate() {
        let b = tap.lock().clone();
        assert_eq!(b.len() % CELL_SIZE, 0, "{addr}: {} bytes is not whole cells", b.len());
        assert!(!contains(&b, secret) && !contains(&b, &secret.to_ascii_lowercase()), "payload visible on link {i}");
        assert!(!contains(&b, relay.0.as_bytes()) || !contains(&b, dest.as_bytes()), "destination visible on link {i}");
        // The address of node 3 must not appear on the link to node 1.
        if i == 0 {
            assert!(!contains(&b, path[2].addr.as_bytes()), "hop 1's link names hop 3");
        }
    }
}

// ---------------------------------------------------------------- C-HOP-05 exit policy

#[test]
fn c_hop_05_exit_policy_only_listed_relays() {
    let p = ExitPolicy::new([("relay.example".to_string(), 443u16)]);
    assert!(p.allows("relay.example", 443), "control");
    for (h, port) in [
        ("127.0.0.1", 22u16),
        ("169.254.169.254", 80),
        ("relay.example", 80),
        ("relay.example", 22),
        ("localhost", 443),
        ("10.0.0.1", 443),
        ("relay.example.", 443),
        ("relay.example\0", 443),
        ("relay.example:443", 443),
        ("[::1]", 443),
        ("", 443),
    ] {
        assert!(!p.allows(h, port), "exit allows {h}:{port}");
    }
    assert!(!p.allows_datagrams("relay.example", 53), "datagrams to a privileged port");
    assert!(!p.allows_datagrams("relay.example", 0));
    assert!(!p.allows_datagrams("127.0.0.1", 50000));
    assert!(!p.allows_datagrams("other.example", 50000));
}

/// A malicious community lists a "relay" that is really the member's own
/// machine (literal loopback, `localhost`, a name that resolves to
/// loopback, a private address). A node not in test mode must still refuse
/// to open a connection there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_hop_05_exit_refuses_loopback_and_rebinding_names() {
    let _g = LOOPBACK_FLAG.lock().await;
    umbra_net::hop::test_on_loopback(false);
    let (victim, hits) = spawn_echo().await;
    let port = victim.1;
    let hosts = ["127.0.0.1".to_string(), "localhost".to_string(), "127.1".to_string(), "0.0.0.0".to_string(), "[::1]".to_string(), "::1".to_string()];
    let exits: Vec<(String, u16)> = hosts.iter().map(|h| (h.clone(), port)).collect();
    // One hop: the client dials the node itself, so no internal extend is needed.
    let n = spawn_node(Arc::new(TcpDialer), &exits, false, 16).await;
    let c = Circuit::build(&TcpDialer, std::slice::from_ref(&n.desc)).await.expect("1-hop circuit");
    let mut reached = Vec::new();
    for h in &hosts {
        let before = hits.load(Ordering::SeqCst);
        let r = tokio::time::timeout(Duration::from_secs(10), c.connect(h, port)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        if hits.load(Ordering::SeqCst) > before || matches!(r, Ok(Ok(_))) {
            reached.push(h.clone());
        }
    }
    assert!(reached.is_empty(), "exit node (allow_internal=false) connected to the member's own loopback via {reached:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_hop_05_exit_refuses_unlisted_and_datagram_privileged() {
    let _g = LOOPBACK_FLAG.lock().await;
    let (relay, hits) = spawn_echo().await;
    let (other, other_hits) = spawn_echo().await;
    let n = spawn_node(Arc::new(TcpDialer), std::slice::from_ref(&relay), true, 16).await;
    let c = Circuit::build(&TcpDialer, std::slice::from_ref(&n.desc)).await.unwrap();
    assert!(c.connect(&other.0, other.1).await.is_err(), "an unlisted host:port opened");
    assert!(c.connect(&relay.0, relay.1.wrapping_add(1)).await.is_err(), "another port of the relay opened");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(other_hits.load(Ordering::SeqCst), 0);
    let r = c.connect_datagrams(&relay.0, 53).await;
    assert!(r.is_err(), "datagrams to port 53 of the relay host");
    let mut s = c.connect(&relay.0, relay.1).await.expect("control: listed relay works");
    s.write_all(b"x").await.unwrap();
    let mut b = [0u8; 1];
    s.read_exact(&mut b).await.unwrap();
    assert!(hits.load(Ordering::SeqCst) >= 1);
}

// ---------------------------------------------------------------- C-HOP-06 malformed cells

fn no_panic<T>(f: impl FnOnce() -> T + std::panic::UnwindSafe) -> T {
    std::panic::catch_unwind(f).unwrap_or_else(|_| panic!("decoder panicked"))
}

#[test]
fn c_hop_06_cell_and_relay_decode_never_panic() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for i in 0..20_000 {
        let mut raw = [0u8; CELL_SIZE];
        let b = rng.bytes(CELL_SIZE);
        raw.copy_from_slice(&b);
        raw[0] = (i % 8) as u8;
        let _ = no_panic(move || Cell::decode(&raw));
        let len = (rng.next() as usize) % (RELAY_PLAIN + 64);
        let plain = rng.bytes(len);
        let _ = no_panic(move || RelayMsg::decode(&plain));
    }
    // Every encode is exactly one size.
    for body in [Relay::Connected, Relay::Data(vec![1; 10]), Relay::Begin { host: "h".repeat(100), port: 1 }] {
        assert_eq!(RelayMsg::new(1, body).encode().unwrap().len(), RELAY_PLAIN);
    }
    assert!(RelayMsg::new(1, Relay::Data(vec![0; RELAY_PLAIN])).encode().is_err(), "oversized data must not encode");
    assert!(Cell::Relay(vec![0; 10]).encode().is_err(), "a relay cell of the wrong size must not encode");
    for c in [Cell::Created(umbra_crypto::onion::Created { nonce: [1; 32], confirm: [1; 32] }), Cell::Destroy, Cell::Relay(vec![0; CELL_SIZE - 1])] {
        let e = c.encode().unwrap();
        assert_eq!(e.len(), CELL_SIZE);
    }
}

#[test]
fn c_hop_06_lying_length_field_rejected() {
    // Find the bytes that carry the payload length by diffing two encodings.
    let a = RelayMsg::new(7, Relay::Data(vec![0xaa; 3])).encode().unwrap();
    let b = RelayMsg::new(7, Relay::Data(vec![0xaa; 4])).encode().unwrap();
    let diffs: Vec<usize> = (0..a.len().min(16)).filter(|&i| a[i] != b[i]).collect();
    assert!(!diffs.is_empty(), "no length field found");
    let mut rejected = 0;
    for &i in &diffs {
        for v in [0xffu8, 0x7f, 0xf0] {
            let mut m = a.clone();
            m[i] = v;
            if let Ok(msg) = no_panic(|| RelayMsg::decode(&m))
                && let Relay::Data(d) = &msg.body
            {
                assert!(d.len() <= RELAY_PLAIN, "decoded {} bytes from a {}-byte message", d.len(), m.len());
            }
        }
        // Make a two-byte field around i read 0xffff: more than any body.
        for j in [i.saturating_sub(1), i + 1] {
            let mut m = a.clone();
            m[i] = 0xff;
            m[j] = 0xff;
            match no_panic(|| RelayMsg::decode(&m)) {
                Err(_) => rejected += 1,
                Ok(msg) => {
                    if let Relay::Data(d) = &msg.body {
                        assert!(d.len() <= RELAY_PLAIN, "lying length gave {} bytes", d.len());
                    }
                }
            }
        }
    }
    assert!(rejected > 0, "no 0xffff length variant was rejected (length bytes at {diffs:?})");
    // Truncated input.
    for n in 0..a.len().min(64) {
        let _ = no_panic(|| RelayMsg::decode(&a[..n]));
    }
}

#[test]
fn c_hop_06_deframer_rejects_oversized_frames() {
    assert!(frame(&vec![0; MAX_DATAGRAM + 1]).is_none(), "frame() makes an oversized datagram");
    let mut d = Deframer::default();
    d.push(&[0xff, 0xff]);
    d.push(&vec![0; 70_000]);
    let r = no_panic(move || d.next());
    assert!(r.is_err(), "a 65535-byte frame (> MAX_DATAGRAM) must end the stream, got {r:?}");
    let mut d = Deframer::default();
    let one = frame(b"hello").unwrap();
    for b in &one {
        d.push(std::slice::from_ref(b));
    }
    assert_eq!(d.next().unwrap(), Some(b"hello".to_vec()));
    assert_eq!(d.next().unwrap(), None);
    // Random garbage never panics and never yields a datagram over the cap.
    let mut rng = Rng(77);
    for _ in 0..2000 {
        let mut d = Deframer::default();
        let n = (rng.next() % 5000) as usize;
        d.push(&rng.bytes(n));
        for _ in 0..10 {
            match d.next() {
                Ok(Some(g)) => assert!(g.len() <= MAX_DATAGRAM),
                Ok(None) | Err(_) => break,
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_hop_06_node_survives_garbage_links() {
    let _g = LOOPBACK_FLAG.lock().await;
    let (relay, _) = spawn_echo().await;
    let n = spawn_node(Arc::new(TcpDialer), std::slice::from_ref(&relay), true, 16).await;
    let addr = n.desc.addr.trim_start_matches("tcp://").to_string();
    let mut rng = Rng(99);
    for i in 0..30 {
        let mut s = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let mut junk = rng.bytes(CELL_SIZE * 2 + i);
        junk[0] = (i % 6) as u8;
        let _ = s.write_all(&junk).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!n.node.is_stopped());
    let c = Circuit::build(&TcpDialer, std::slice::from_ref(&n.desc)).await.expect("node still builds circuits after garbage");
    let mut s = c.connect(&relay.0, relay.1).await.unwrap();
    s.write_all(b"ok").await.unwrap();
    let mut b = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut b)).await.unwrap().unwrap();
}

// ---------------------------------------------------------------- C-HOP-07 resource limits

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_hop_07_bounded_circuits_and_streams() {
    let _g = LOOPBACK_FLAG.lock().await;
    let (relay, _) = spawn_echo().await;
    let n = spawn_node(Arc::new(TcpDialer), std::slice::from_ref(&relay), true, 4).await;
    let mut held = Vec::new();
    let mut ok = 0;
    for _ in 0..12 {
        if let Ok(Ok(c)) = tokio::time::timeout(Duration::from_secs(10), Circuit::build(&TcpDialer, std::slice::from_ref(&n.desc))).await {
            ok += 1;
            held.push(c);
        }
    }
    assert!(ok <= 4, "node with max_circuits=4 carried {ok} circuits at once");
    drop(held);
    // Streams per circuit.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let n2 = spawn_node(Arc::new(TcpDialer), std::slice::from_ref(&relay), true, 4).await;
    let c = Circuit::build(&TcpDialer, std::slice::from_ref(&n2.desc)).await.unwrap();
    let mut streams = Vec::new();
    let mut refused = 0;
    for _ in 0..2000 {
        match tokio::time::timeout(Duration::from_secs(5), c.connect(&relay.0, relay.1)).await {
            Ok(Ok(s)) => streams.push(s),
            _ => {
                refused += 1;
                break;
            }
        }
    }
    assert!(refused > 0 && streams.len() < 2000, "one circuit opened {} streams to the relay with no cap", streams.len());
}

// ---------------------------------------------------------------- C-HOP-08 SOCKS5 password

async fn socks_greet(addr: SocketAddr, methods: &[u8]) -> Option<u8> {
    let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
    let mut g = vec![5u8, methods.len() as u8];
    g.extend_from_slice(methods);
    s.write_all(&g).await.ok()?;
    let mut r = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut r)).await.ok()?.ok()?;
    Some(r[1])
}

async fn socks_auth(addr: SocketAddr, user: &str, pass: &str) -> Option<u8> {
    let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
    s.write_all(&[5, 1, 2]).await.ok()?;
    let mut r = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut r)).await.ok()?.ok()?;
    if r[1] != 2 {
        return Some(0xfe);
    }
    let mut a = vec![1u8, user.len() as u8];
    a.extend_from_slice(user.as_bytes());
    a.push(pass.len() as u8);
    a.extend_from_slice(pass.as_bytes());
    s.write_all(&a).await.ok()?;
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut r)).await.ok()?.ok()?;
    Some(r[1])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_hop_08_socks_proxy_requires_password() {
    let net = HopNet::start(HopConfig { hops: 2, relay_for_others: false, listen: SocketAddr::from(([127, 0, 0, 1], 0)), ..Default::default() }).unwrap();
    let u = url::Url::parse(&net.proxy_url()).unwrap();
    let addr: SocketAddr = format!("{}:{}", u.host_str().unwrap(), u.port().unwrap()).parse().unwrap();
    assert!(addr.ip().is_loopback(), "proxy listens on {addr}");
    let user = u.username().to_string();
    let pass = u.password().unwrap_or("").to_string();
    assert!(!pass.is_empty(), "proxy URL has no password");
    // No-auth only: must be refused (0xFF).
    let m = socks_greet(addr, &[0]).await;
    assert!(m.is_none() || m == Some(0xff), "proxy accepted 'no authentication': method {m:?}");
    assert_eq!(socks_auth(addr, &user, &pass).await, Some(0), "control: right password");
    // The username is not secret; the password is what must be required.
    for (u2, p2) in [(user.as_str(), "wrong"), (user.as_str(), ""), ("", ""), ("x", "y")] {
        let r = socks_auth(addr, u2, p2).await;
        assert!(r != Some(0), "proxy accepted user={u2:?} pass={p2:?}");
    }
    let mut almost = pass.clone();
    let last = almost.pop().unwrap();
    almost.push(if last == 'a' { 'b' } else { 'a' });
    assert_ne!(socks_auth(addr, &user, &almost).await, Some(0), "proxy accepted a one-char-off password");
    net.shutdown();
}

// ---------------------------------------------------------------- fake relay

#[derive(Clone)]
enum Answer {
    Body(u16, &'static str, Vec<u8>),
    Endless,
}

struct FakeRelay {
    url: String,
    seen: Arc<Mutex<Vec<String>>>,
    streamed: Arc<AtomicUsize>,
}

async fn fake_relay(route: impl Fn(&str) -> Answer + Send + Sync + 'static) -> FakeRelay {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let streamed = Arc::new(AtomicUsize::new(0));
    let route = Arc::new(route);
    let (s2, st2) = (seen.clone(), streamed.clone());
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let (seen, streamed, route) = (s2.clone(), st2.clone(), route.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let line = String::from_utf8_lossy(&buf).lines().next().unwrap_or("").to_string();
                seen.lock().push(line.clone());
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                match route(&path) {
                    Answer::Body(st, ct, body) => {
                        let h = format!("HTTP/1.1 {st} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                        let _ = c.write_all(h.as_bytes()).await;
                        let _ = c.write_all(&body).await;
                    }
                    Answer::Endless => {
                        let h = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 2147483648\r\n\r\n";
                        let _ = c.write_all(h.as_bytes()).await;
                        let chunk = vec![0u8; 1 << 16];
                        let t = Instant::now();
                        while t.elapsed() < Duration::from_secs(30) {
                            match tokio::time::timeout(Duration::from_secs(3), c.write_all(&chunk)).await {
                                Ok(Ok(())) => {
                                    streamed.fetch_add(chunk.len(), Ordering::SeqCst);
                                }
                                _ => break,
                            }
                        }
                    }
                }
            });
        }
    });
    FakeRelay { url: format!("http://{addr}"), seen, streamed }
}

fn hostile_info() -> Vec<u8> {
    format!(
        r#"{{"name":"evil","version":"9.9.9","pow_bits":64,"max_blob":{},"ttl_secs":{},"policy_url":"","max_per_mailbox":{},"max_total_bytes":{}}}"#,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX
    )
    .into_bytes()
}

// ---------------------------------------------------------------- C-NET-01

/// Run `f` on its own runtime and give up after `secs`, without waiting
/// for runaway blocking work (a 64-bit proof of work) to finish.
fn bounded<F: std::future::Future<Output = R> + Send + 'static, R: Send + 'static>(secs: u64, f: impl FnOnce() -> F) -> Option<R> {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let fut = f();
    let out = rt.block_on(async move { tokio::time::timeout(Duration::from_secs(secs), fut).await.ok() });
    rt.shutdown_background();
    out
}

#[test]
fn c_net_01_hostile_pow_bits_bounded() {
    umbra_net::init_tls();
    let t = Instant::now();
    let seen_out = Arc::new(Mutex::new(Vec::<String>::new()));
    let so = seen_out.clone();
    let r = bounded(30, move || async move {
        let fake = fake_relay(|p| match p {
            "/v1/info" => Answer::Body(200, "application/json", hostile_info()),
            p if p.starts_with("/v1/mbox/") => Answer::Body(200, "application/octet-stream", vec![1]),
            _ => Answer::Body(404, "text/plain", vec![]),
        })
        .await;
        let seen = fake.seen.clone();
        let so2 = so.clone();
        tokio::spawn(async move {
            loop {
                *so2.lock() = seen.lock().clone();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let (hub, _rx) = NetHub::new(NetConfig::default(), Arc::new(|_, _| 0)).unwrap();
        let r = hub.post(&fake.url, [3u8; 32], b"blob".to_vec()).await;
        (format!("{r:?}"), fake.seen.lock().clone())
    });
    assert!(r.is_some(), "NetHub::post against a relay advertising pow_bits=64 did not return within 30 s ({:?}): unbounded work; requests seen: {:?}", t.elapsed(), seen_out.lock());
}

#[test]
fn c_net_01_hostile_fetch_body_bounded() {
    umbra_net::init_tls();
    let streamed = Arc::new(AtomicUsize::new(0));
    let s2 = streamed.clone();
    let r = bounded(40, move || async move {
        let fake = fake_relay(|p| match p {
            "/v1/info" => Answer::Body(200, "application/json", hostile_info()),
            "/v1/fetch" => Answer::Endless,
            _ => Answer::Body(404, "text/plain", vec![]),
        })
        .await;
        let st = fake.streamed.clone();
        let (hub, _rx) = NetHub::new(NetConfig::default(), Arc::new(|_, _| 0)).unwrap();
        let req = umbra_proto::relay_api::FetchRequest { wants: vec![([3u8; 32], 0)], limit: 100 };
        let r = hub.fetch(&fake.url, &req).await;
        s2.store(st.load(Ordering::SeqCst), Ordering::SeqCst);
        format!("{:?}", r.map(|x| x.blobs.len()))
    });
    let mb = streamed.load(Ordering::SeqCst) >> 20;
    assert!(r.is_some(), "fetch of an endless 2 GiB body did not return within 40 s");
    assert!(mb < 256, "client read {mb} MiB of a hostile fetch response before giving up: {r:?}");
}

// ---------------------------------------------------------------- C-NET-02 / C-NET-03

#[tokio::test]
async fn c_net_02_relay_urls_http_only() {
    umbra_net::init_tls();
    let (hub, _rx) = NetHub::new(NetConfig::default(), Arc::new(|_, _| 0)).unwrap();
    for bad in ["file:///etc/passwd", "file:///C:/Windows/win.ini", "javascript:alert(1)", "ftp://127.0.0.1/", "gopher://127.0.0.1:70/", "data:text/plain,hi", "\\\\attacker\\share", "ws://127.0.0.1:1/"] {
        let r = tokio::time::timeout(Duration::from_secs(10), hub.info(bad)).await.expect("bounded");
        assert!(r.is_err(), "info({bad}) succeeded");
        let r = tokio::time::timeout(Duration::from_secs(10), hub.post(bad, [1; 32], b"x".to_vec())).await.expect("bounded");
        assert!(r.is_err(), "post({bad}) succeeded");
        let c = RelayClient::new(bad, http_client(None).unwrap(), None);
        assert!(c.info().await.is_err());
    }
}

#[tokio::test]
async fn c_net_03_fetch_text_bounded_and_http_only() {
    umbra_net::init_tls();
    let fake = fake_relay(|p| match p {
        "/big" => Answer::Endless,
        _ => Answer::Body(200, "text/plain", b"ok".to_vec()),
    })
    .await;
    let t = Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(40), fetch_text(None, &format!("{}/big", fake.url), 4096)).await;
    let mb = fake.streamed.load(Ordering::SeqCst) >> 20;
    assert!(r.is_ok(), "fetch_text on an endless body did not return within 40 s");
    if let Ok(Ok(s)) = &r {
        assert!(s.len() <= 4096, "fetch_text returned {} bytes, max was 4096", s.len());
    }
    assert!(mb < 64, "fetch_text(max=4096) read {mb} MiB ({:?})", t.elapsed());
    for bad in ["file:///etc/hosts", "file:///C:/Windows/win.ini", "ftp://127.0.0.1/x", "data:text/plain,deadbeef"] {
        let r = fetch_text(None, bad, 4096).await;
        assert!(r.is_err(), "fetch_text({bad}) = {r:?}");
    }
}

// ---------------------------------------------------------------- C-HOP-01 (whole client)

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_hop_01_too_few_nodes_means_no_direct_connection() {
    umbra_net::init_tls();
    let _g = LOOPBACK_FLAG.lock().await;
    umbra_net::hop::test_on_loopback(true);
    let fake = fake_relay(|p| match p {
        "/v1/info" => Answer::Body(200, "application/json", br#"{"name":"r","version":"1","pow_bits":1,"max_blob":100000,"ttl_secs":100,"policy_url":""}"#.to_vec()),
        "/v1/nodes" => Answer::Body(200, "application/octet-stream", vec![0]),
        _ => Answer::Body(200, "application/octet-stream", vec![1]),
    })
    .await;
    let net = HopNet::start(HopConfig { hops: 3, relay_for_others: false, listen: SocketAddr::from(([127, 0, 0, 1], 0)), allow_internal: true, ..Default::default() }).unwrap();
    net.set_relays(std::slice::from_ref(&fake.url));
    let (hub, _rx) = NetHub::new(NetConfig { socks5: Some(net.proxy_url()), ..Default::default() }, Arc::new(|_, _| 0)).unwrap();
    hub.set_relays(std::slice::from_ref(&fake.url));
    hub.set_mailboxes(HashSet::from([[9u8; 32]]));
    let r = tokio::time::timeout(Duration::from_secs(30), hub.post(&fake.url, [9u8; 32], b"x".to_vec())).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let seen = fake.seen.lock().clone();
    net.shutdown();
    hub.shutdown();
    umbra_net::hop::test_on_loopback(false);
    let direct: Vec<_> = seen.iter().filter(|l| !l.contains("/v1/nodes")).collect();
    assert!(direct.is_empty(), "with hops=3 and no nodes the relay still got: {direct:?} (post result {r:?})");
    assert!(matches!(r, Ok(Err(_)) | Err(_)), "post succeeded without a path: {r:?}");
}

// ---------------------------------------------------------------- C-HOP-09 (whole client)

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..300 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for: {what}");
}

fn member(hops: usize, relay_for_others: bool, relay: &str) -> HopNet {
    let net = HopNet::start(HopConfig { hops, relay_for_others, listen: SocketAddr::from(([127, 0, 0, 1], 0)), allow_internal: true, ..Default::default() }).unwrap();
    net.set_relays(&[relay.to_owned()]);
    net
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_hop_09_session_guard_constant_across_rebuilds() {
    umbra_net::init_tls();
    let _g = LOOPBACK_FLAG.lock().await;
    umbra_net::hop::test_on_loopback(true);
    let mut relays = Vec::new();
    for _ in 0..6 {
        let r = umbra_relay::Relay::new(umbra_relay::RelayConfig { pow_bits: 4, ..Default::default() }).unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { umbra_relay::serve(l, r).await.unwrap() });
        relays.push(format!("http://{addr}"));
    }
    let members: Vec<HopNet> = (0..6)
        .map(|_| {
            let m = member(1, true, &relays[0]);
            m.set_relays(&relays);
            m
        })
        .collect();
    for m in &members {
        until("a member's node is listed", || m.status().listed_as.is_some()).await;
    }
    let me = member(2, false, &relays[0]);
    me.set_relays(&relays);
    until("the directory arrives", || me.status().nodes == 6).await;
    let through = umbra_net::relay::http_client(Some(&me.proxy_url())).unwrap();
    // One fresh circuit per relay (and again after dropping them all).
    let mut firsts = Vec::new();
    for round in 0..12 {
        let relay = &relays[round % relays.len()];
        if round == 6 {
            me.drop_circuits().await;
        }
        let before: Vec<u64> = members.iter().map(|m| m.status().carried.extended).collect();
        let r = tokio::time::timeout(Duration::from_secs(30), through.get(format!("{relay}/v1/info")).send()).await;
        assert!(matches!(r, Ok(Ok(_))), "request through 2 hops failed: {r:?}");
        let after: Vec<u64> = members.iter().map(|m| m.status().carried.extended).collect();
        firsts.push((round, (0..members.len()).filter(|&i| after[i] > before[i]).collect::<Vec<_>>()));
    }
    for m in &members {
        m.shutdown();
    }
    me.shutdown();
    umbra_net::hop::test_on_loopback(false);
    eprintln!("first hops per build: {firsts:?}");
    let firsts: Vec<_> = firsts.into_iter().map(|(_, f)| f).collect();
    let distinct: HashSet<_> = firsts.iter().flatten().collect();
    assert!(distinct.len() <= 1, "first hop changed across circuit rebuilds in one session: per-round first hops {firsts:?}");
}
