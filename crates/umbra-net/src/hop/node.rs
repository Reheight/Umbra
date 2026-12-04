//! A node: this device's part in other people's circuits.
//!
//! A node accepts circuit segments. For each it holds one layer of keys and
//! does one of three things with a cell: answer it (if it opens under this
//! node's key), pass it on, or pass it back. It never learns more than the
//! node before it and, if there is one, the node after it.
//!
//! As the last hop of a circuit a node also opens connections out, but only
//! to relays its owner allows ([`ExitPolicy`]): a node is not a way onto the
//! open internet or into anyone's home network.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use parking_lot::RwLock;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, WriteHalf},
    sync::{Semaphore, mpsc, watch},
};
use umbra_crypto::{
    kem::{XWingKeypair, XWingPublicKey},
    onion::{self, Layer, Peeled},
};

use super::{
    HopError, NodeDescriptor,
    cell::{Cell, Deframer, EndReason, MAX_DATA, Relay, RelayMsg, frame},
    exit_key,
    link::{BoxIo, Dialer, cell_reader, read_cell, write_cell},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// A datagram path with nothing on it for this long is closed.
const DATAGRAM_IDLE: Duration = Duration::from_secs(90);
/// Connections out that one circuit may hold at once.
const MAX_STREAMS: usize = 32;

/// Which relays this node connects out to. Kept as hashes, like the
/// descriptor's list, and changeable while the node runs.
#[derive(Default)]
pub struct ExitPolicy {
    allowed: RwLock<HashSet<[u8; 32]>>,
    /// The same relays by host alone, for their media ports.
    hosts: RwLock<HashSet<[u8; 32]>>,
    /// Hosts that are this computer (a relay it hosts, under its public
    /// address): reached on loopback, since many routers cannot connect to
    /// their own public address.
    local: RwLock<HashSet<String>>,
}

impl ExitPolicy {
    pub fn new(relays: impl IntoIterator<Item = (String, u16)>) -> Self {
        let p = Self::default();
        p.set(relays);
        p
    }

    pub fn set(&self, relays: impl IntoIterator<Item = (String, u16)>) {
        let relays: Vec<(String, u16)> = relays.into_iter().collect();
        *self.hosts.write() = relays.iter().map(|(h, _)| exit_key(h, 0)).collect();
        *self.allowed.write() = relays.into_iter().map(|(h, p)| exit_key(&h, p)).collect();
    }

    /// Whether datagrams may go to `host:port`: any unprivileged port of a
    /// relay this node connects to. A relay's media ports are not fixed, so
    /// they cannot be listed one by one.
    pub fn allows_datagrams(&self, host: &str, port: u16) -> bool {
        port >= 1024 && self.hosts.read().contains(&exit_key(host, 0))
    }

    pub fn allows(&self, host: &str, port: u16) -> bool {
        self.allowed.read().contains(&exit_key(host, port))
    }

    pub fn set_local(&self, hosts: impl IntoIterator<Item = String>) {
        *self.local.write() = hosts.into_iter().map(|h| h.trim().to_ascii_lowercase()).collect();
    }

    /// Where an exit to `host` really connects.
    pub fn target(&self, host: &str) -> String {
        if self.is_local(host) { "127.0.0.1".into() } else { host.to_owned() }
    }

    /// Whether `host` is this computer by the owner's own say-so (a relay it
    /// hosts): the one case where an exit may connect to loopback.
    pub fn is_local(&self, host: &str) -> bool {
        self.local.read().contains(&host.trim().to_ascii_lowercase())
    }

    pub fn keys(&self) -> Vec<[u8; 32]> {
        let mut k: Vec<_> = self.allowed.read().iter().copied().collect();
        k.sort();
        k
    }
}

pub struct NodeConfig {
    /// How this node reaches the next one when asked to lengthen a circuit.
    pub dialer: Arc<dyn Dialer>,
    pub exit: Arc<ExitPolicy>,
    /// Circuits carried at once. More are turned away.
    pub max_circuits: usize,
    /// Let circuits be extended to loopback and private addresses. Off
    /// outside tests: otherwise anyone could make this node connect to
    /// machines on its owner's own network.
    pub allow_internal: bool,
}

/// What a node has done since it started, for the status display.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeStats {
    /// Circuit segments accepted.
    pub circuits: u64,
    /// Of those, how many this node lengthened to another node.
    pub extended: u64,
    /// Connections opened out to relays.
    pub exits: u64,
    /// Cells carried in either direction.
    pub cells: u64,
}

pub struct Node {
    onion: XWingKeypair,
    cfg: NodeConfig,
    permits: Arc<Semaphore>,
    /// Set when the node stops: every circuit through it ends at once.
    stop: watch::Sender<bool>,
    circuits: AtomicU64,
    extended: AtomicU64,
    exits: AtomicU64,
    cells: AtomicU64,
    /// Circuit openings already seen under this node's key.
    seen: parking_lot::Mutex<SeenCreates>,
}

/// Most circuit openings remembered. The layer keys come from the opening
/// alone, so a recorded one sent again would rebuild a circuit with the same
/// keys and counters: it is refused while remembered. The oldest are
/// forgotten first; the key itself lasts only until the node stops.
const SEEN_CREATES: usize = 1 << 18;

#[derive(Default)]
struct SeenCreates {
    set: HashSet<[u8; 32]>,
    order: std::collections::VecDeque<[u8; 32]>,
}

impl SeenCreates {
    /// Remember `h`; false if it was already remembered.
    fn insert(&mut self, h: [u8; 32]) -> bool {
        if !self.set.insert(h) {
            return false;
        }
        self.order.push_back(h);
        if self.order.len() > SEEN_CREATES
            && let Some(old) = self.order.pop_front()
        {
            self.set.remove(&old);
        }
        true
    }
}

enum ExitEvent {
    Connected { stream: u16, tx: mpsc::Sender<Vec<u8>> },
    Data { stream: u16, bytes: Vec<u8> },
    Closed { stream: u16, reason: EndReason },
}

type Next = Option<(WriteHalf<BoxIo>, mpsc::Receiver<Cell>)>;

/// Resolves once the node has been told to stop.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

async fn recv_next(next: &mut Next) -> Option<Cell> {
    match next {
        Some((_, rx)) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Whether a node address may be dialled on someone else's say-so.
fn dialable(addr: &str, allow_internal: bool) -> bool {
    let Some(hostport) = addr.strip_prefix("tcp://") else { return allow_internal || !addr.contains("://") || addr.starts_with('/') };
    let host = match hostport.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or_default(),
        None => hostport.rsplit_once(':').map_or(hostport, |(h, _)| h),
    };
    // A name could resolve to anything, so only literal addresses.
    let Ok(ip) = host.parse::<IpAddr>() else { return false };
    allow_internal || !is_internal(ip)
}

/// Addresses a node must never connect to on someone else's say-so: this
/// machine, its owner's networks, and ranges that are not the public internet.
pub(crate) fn is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
                || o[0] == 0
                // Shared address space (carrier-grade NAT).
                || (o[0] == 100 && (64..128).contains(&o[1]))
                // IETF protocol assignments, benchmarking, reserved.
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || o[0] >= 240
        }
        IpAddr::V6(v) => {
            if let Some(m) = v.to_ipv4_mapped() {
                return is_internal(IpAddr::V4(m));
            }
            let s = v.segments();
            let embedded = |hi: u16, lo: u16| is_internal(IpAddr::V4(std::net::Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo))));
            // ::, ::1 and the old IPv4-compatible form.
            if s[..6].iter().all(|x| *x == 0) {
                return true;
            }
            // NAT64 (well-known prefix): the IPv4 address it stands for.
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                return embedded(s[6], s[7]);
            }
            // 6to4: the IPv4 address in bits 16..48.
            if s[0] == 0x2002 {
                return embedded(s[1], s[2]);
            }
            v.is_multicast()
                // Unique local, link-local, local-use NAT64.
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1)
        }
    }
}

/// Where an exit may connect for `host:port`. Every address the name
/// resolves to is checked, and the connection goes to one of those checked
/// addresses: never a second lookup, which a hostile name server could
/// answer differently.
async fn exit_addr(host: &str, port: u16, allow_internal: bool) -> Result<std::net::SocketAddr, EndReason> {
    let addrs: Vec<std::net::SocketAddr> = match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(a)) => a.collect(),
        _ => return Err(EndReason::Unreachable),
    };
    if !allow_internal && addrs.iter().any(|a| is_internal(a.ip())) {
        return Err(EndReason::NotAllowed);
    }
    addrs.first().copied().ok_or(EndReason::Unreachable)
}

impl Node {
    /// A node with a fresh key. The key lasts until the node is dropped and
    /// is tied to no identity.
    pub fn new(cfg: NodeConfig) -> Arc<Self> {
        let permits = Arc::new(Semaphore::new(cfg.max_circuits));
        Arc::new(Self {
            onion: XWingKeypair::generate(),
            cfg,
            permits,
            stop: watch::channel(false).0,
            circuits: AtomicU64::new(0),
            extended: AtomicU64::new(0),
            exits: AtomicU64::new(0),
            cells: AtomicU64::new(0),
            seen: parking_lot::Mutex::new(SeenCreates::default()),
        })
    }

    pub fn onion(&self) -> &XWingPublicKey {
        self.onion.public()
    }

    pub fn exit_policy(&self) -> &Arc<ExitPolicy> {
        &self.cfg.exit
    }

    /// What to tell the directory, given the address others reach this node at.
    pub fn descriptor(&self, addr: &str) -> NodeDescriptor {
        NodeDescriptor { addr: addr.to_owned(), onion: self.onion.public().clone(), exits: self.cfg.exit.keys() }
    }

    pub fn stats(&self) -> NodeStats {
        NodeStats {
            circuits: self.circuits.load(Ordering::Relaxed),
            extended: self.extended.load(Ordering::Relaxed),
            exits: self.exits.load(Ordering::Relaxed),
            cells: self.cells.load(Ordering::Relaxed),
        }
    }

    /// Stop for good: end every circuit running through this node and take
    /// no more. Used when the owner stops relaying for others, and when the
    /// network path is lost.
    pub fn shutdown(&self) {
        self.stop.send_replace(true);
    }

    pub fn is_stopped(&self) -> bool {
        *self.stop.borrow()
    }

    /// Accept circuits on a TCP listener until the node stops.
    pub fn listen_tcp(self: &Arc<Self>, listener: tokio::net::TcpListener) -> tokio::task::JoinHandle<()> {
        let node = self.clone();
        let mut stop = self.stop.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stopped(&mut stop) => return,
                    conn = listener.accept() => {
                        let Ok((s, _)) = conn else { return };
                        let _ = s.set_nodelay(true);
                        let node = node.clone();
                        tokio::spawn(async move { node.serve(Box::new(s)).await });
                    }
                }
            }
        })
    }

    /// Carry one circuit segment that arrived on `io`, until it ends.
    pub async fn serve(self: Arc<Self>, io: BoxIo) {
        if self.is_stopped() {
            return;
        }
        let Ok(_permit) = self.permits.clone().try_acquire_owned() else { return };
        if let Err(e) = self.run(io).await {
            tracing::debug!(error = %e, "circuit ended");
        }
    }

    async fn run(&self, io: BoxIo) -> Result<(), HopError> {
        let (mut r, mut w) = tokio::io::split(io);
        let first = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_cell(&mut r)).await.map_err(|_| HopError::Timeout)??;
        let Cell::Create(create) = first else { return Err(HopError::Protocol) };
        if !self.seen.lock().insert(umbra_crypto::hash(&[b"umbra-hop-create-seen", &create])) {
            return Err(HopError::Refused("circuit opening replayed"));
        }
        // The node's fresh nonce in `created` makes these keys new even if
        // `create` was seen before; the replay check above is kept as well,
        // so a recorded opening cannot even make the node do the work.
        let (created, keys) = onion::accept(&self.onion, &create).map_err(|_| HopError::Handshake)?;
        write_cell(&mut w, &Cell::Created(created)).await?;
        self.circuits.fetch_add(1, Ordering::Relaxed);

        let mut layer = Layer::new(keys);
        let mut prev = cell_reader(r);
        let mut next: Next = None;
        let (ev_tx, mut ev_rx) = mpsc::channel::<ExitEvent>(64);
        let mut streams: HashMap<u16, mpsc::Sender<Vec<u8>>> = HashMap::new();
        let mut connecting: HashSet<u16> = HashSet::new();
        let mut stop = self.stop.subscribe();

        let result = loop {
            tokio::select! {
                _ = stopped(&mut stop) => break Ok(()),
                cell = prev.recv() => {
                    let Some(Cell::Relay(body)) = cell else { break Ok(()) };
                    self.cells.fetch_add(1, Ordering::Relaxed);
                    match layer.peel(body) {
                        Peeled::Onward(body) => {
                            // Not for this node. Without a next node there is
                            // nowhere for it to go: the circuit is broken.
                            let Some((nw, _)) = &mut next else { break Err(HopError::Protocol) };
                            if let Err(e) = write_cell(nw, &Cell::Relay(body)).await {
                                break Err(e);
                            }
                        }
                        Peeled::Mine(plain) => {
                            let msg = match RelayMsg::decode(&plain) {
                                Ok(m) => m,
                                Err(e) => break Err(e),
                            };
                            let reply = match msg.body {
                                Relay::Extend { addr, create } => Some(match self.extend(&mut next, &addr, create).await {
                                    Ok(created) => Relay::Extended(created),
                                    Err(reason) => Relay::End(reason),
                                }),
                                Relay::Begin { host, port } => {
                                    if streams.len() + connecting.len() >= MAX_STREAMS || streams.contains_key(&msg.stream) || !connecting.insert(msg.stream) {
                                        Some(Relay::End(EndReason::TooMany))
                                    } else if !self.cfg.exit.allows(&host, port) {
                                        connecting.remove(&msg.stream);
                                        Some(Relay::End(EndReason::NotAllowed))
                                    } else {
                                        self.exits.fetch_add(1, Ordering::Relaxed);
                                        let inside = self.cfg.allow_internal || self.cfg.exit.is_local(&host);
                                        tokio::spawn(exit_stream(msg.stream, self.cfg.exit.target(&host), port, inside, ev_tx.clone()));
                                        None
                                    }
                                }
                                Relay::BeginUdp { host, port } => {
                                    if streams.len() + connecting.len() >= MAX_STREAMS || streams.contains_key(&msg.stream) || !connecting.insert(msg.stream) {
                                        Some(Relay::End(EndReason::TooMany))
                                    } else if !self.cfg.exit.allows_datagrams(&host, port) {
                                        connecting.remove(&msg.stream);
                                        Some(Relay::End(EndReason::NotAllowed))
                                    } else {
                                        self.exits.fetch_add(1, Ordering::Relaxed);
                                        let inside = self.cfg.allow_internal || self.cfg.exit.is_local(&host);
                                        tokio::spawn(exit_datagrams(msg.stream, self.cfg.exit.target(&host), port, inside, ev_tx.clone()));
                                        None
                                    }
                                }
                                Relay::Data(bytes) => {
                                    if let Some(tx) = streams.get(&msg.stream)
                                        && tx.send(bytes).await.is_err()
                                    {
                                        streams.remove(&msg.stream);
                                    }
                                    None
                                }
                                Relay::End(_) => {
                                    streams.remove(&msg.stream);
                                    connecting.remove(&msg.stream);
                                    None
                                }
                                Relay::Extended(_) | Relay::Connected => break Err(HopError::Protocol),
                            };
                            if let Some(body) = reply
                                && let Err(e) = self.reply(&mut layer, &mut w, msg.stream, body).await
                            {
                                break Err(e);
                            }
                        }
                    }
                }
                cell = recv_next(&mut next) => {
                    // From further along: add this node's layer and pass it back.
                    let Some(Cell::Relay(body)) = cell else { break Ok(()) };
                    self.cells.fetch_add(1, Ordering::Relaxed);
                    if let Err(e) = write_cell(&mut w, &Cell::Relay(layer.back(body))).await {
                        break Err(e);
                    }
                }
                Some(ev) = ev_rx.recv() => {
                    let (stream, body) = match ev {
                        ExitEvent::Connected { stream, tx } => {
                            // Ended by the client while connecting: let it go.
                            if !connecting.remove(&stream) {
                                continue;
                            }
                            streams.insert(stream, tx);
                            (stream, Relay::Connected)
                        }
                        ExitEvent::Data { stream, bytes } => {
                            if !streams.contains_key(&stream) {
                                continue;
                            }
                            (stream, Relay::Data(bytes))
                        }
                        ExitEvent::Closed { stream, reason } => {
                            if streams.remove(&stream).is_none() && !connecting.remove(&stream) {
                                continue;
                            }
                            (stream, Relay::End(reason))
                        }
                    };
                    if let Err(e) = self.reply(&mut layer, &mut w, stream, body).await {
                        break Err(e);
                    }
                }
            }
        };
        // Tell both neighbours it is over. Dropping the halves closes the
        // links, and with them everything further along.
        let _ = write_cell(&mut w, &Cell::Destroy).await;
        if let Some((nw, _)) = &mut next {
            let _ = write_cell(nw, &Cell::Destroy).await;
        }
        result
    }

    async fn reply(&self, layer: &mut Layer, w: &mut WriteHalf<BoxIo>, stream: u16, body: Relay) -> Result<(), HopError> {
        let plain = RelayMsg::new(stream, body).encode()?;
        self.cells.fetch_add(1, Ordering::Relaxed);
        write_cell(w, &Cell::Relay(layer.reply(&plain))).await
    }

    /// Connect to the next node and hand it the sender's `create`. This node
    /// cannot read it, and passes the answer back without learning the keys.
    async fn extend(&self, next: &mut Next, addr: &str, create: Vec<u8>) -> Result<onion::Created, EndReason> {
        if next.is_some() {
            return Err(EndReason::Failed);
        }
        if !dialable(addr, self.cfg.allow_internal) {
            return Err(EndReason::NotAllowed);
        }
        let attempt = async {
            let io = self.cfg.dialer.dial(addr).await?;
            let (mut r, mut w) = tokio::io::split(io);
            write_cell(&mut w, &Cell::Create(create)).await?;
            match read_cell(&mut r).await? {
                Cell::Created(created) => Ok::<_, HopError>((created, w, r)),
                _ => Err(HopError::Protocol),
            }
        };
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, attempt).await {
            Ok(Ok((created, w, r))) => {
                *next = Some((w, cell_reader(r)));
                self.extended.fetch_add(1, Ordering::Relaxed);
                Ok(created)
            }
            _ => Err(EndReason::Unreachable),
        }
    }
}

/// One connection out to a relay, for the last hop of a circuit.
async fn exit_stream(stream: u16, host: String, port: u16, allow_internal: bool, ev: mpsc::Sender<ExitEvent>) {
    let addr = match exit_addr(&host, port, allow_internal).await {
        Ok(a) => a,
        Err(reason) => {
            let _ = ev.send(ExitEvent::Closed { stream, reason }).await;
            return;
        }
    };
    let conn = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr)).await;
    let Ok(Ok(s)) = conn else {
        let _ = ev.send(ExitEvent::Closed { stream, reason: EndReason::Unreachable }).await;
        return;
    };
    let _ = s.set_nodelay(true);
    let (mut r, mut w) = s.into_split();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
    if ev.send(ExitEvent::Connected { stream, tx }).await.is_err() {
        return;
    }
    // Ends when the circuit drops its sender for this stream.
    tokio::spawn(async move {
        while let Some(bytes) = rx.recv().await {
            if w.write_all(&bytes).await.is_err() {
                return;
            }
        }
        let _ = w.shutdown().await;
    });
    let mut buf = vec![0u8; MAX_DATA];
    loop {
        tokio::select! {
            // The circuit is gone: stop reading, which closes the connection.
            _ = ev.closed() => return,
            n = r.read(&mut buf) => match n {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ev.send(ExitEvent::Data { stream, bytes: buf[..n].to_vec() }).await.is_err() {
                        return;
                    }
                }
            }
        }
    }
    let _ = ev.send(ExitEvent::Closed { stream, reason: EndReason::Done }).await;
}

/// One datagram path out to a relay's media port, for the last hop of a
/// circuit. The socket only ever talks to that one address.
async fn exit_datagrams(stream: u16, host: String, port: u16, allow_internal: bool, ev: mpsc::Sender<ExitEvent>) {
    let addr = match exit_addr(&host, port, allow_internal).await {
        Ok(a) => a,
        Err(reason) => {
            let _ = ev.send(ExitEvent::Closed { stream, reason }).await;
            return;
        }
    };
    let open = async {
        let local: std::net::SocketAddr = if addr.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
        let s = tokio::net::UdpSocket::bind(local).await.ok()?;
        s.connect(addr).await.ok()?;
        Some(s)
    };
    let Ok(Some(sock)) = tokio::time::timeout(CONNECT_TIMEOUT, open).await else {
        let _ = ev.send(ExitEvent::Closed { stream, reason: EndReason::Unreachable }).await;
        return;
    };
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    if ev.send(ExitEvent::Connected { stream, tx }).await.is_err() {
        return;
    }
    let mut frames = Deframer::default();
    let mut buf = vec![0u8; 2048];
    let reason = loop {
        tokio::select! {
            bytes = rx.recv() => {
                // The circuit dropped this stream.
                let Some(bytes) = bytes else { return };
                frames.push(&bytes);
                loop {
                    match frames.next() {
                        Ok(Some(d)) => { let _ = sock.send(&d).await; }
                        Ok(None) => break,
                        Err(_) => {
                            let _ = ev.send(ExitEvent::Closed { stream, reason: EndReason::Failed }).await;
                            return;
                        }
                    }
                }
            }
            n = sock.recv(&mut buf) => match n {
                Ok(n) => {
                    // Media is live: when the circuit is backed up, a late
                    // datagram is worth less than none.
                    if let Some(f) = frame(&buf[..n])
                        && let Err(mpsc::error::TrySendError::Closed(_)) = ev.try_send(ExitEvent::Data { stream, bytes: f })
                    {
                        return;
                    }
                }
                // Windows reports an unreachable port on the next read: not
                // the end of the path, the far side may yet come up.
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
                Err(_) => break EndReason::Done,
            },
            // Nothing either way for a while: the call is over.
            _ = tokio::time::sleep(DATAGRAM_IDLE) => break EndReason::Done,
        }
    };
    let _ = ev.send(ExitEvent::Closed { stream, reason }).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nodes_are_not_a_way_into_private_networks() {
        for a in ["tcp://127.0.0.1:1", "tcp://10.0.0.5:22", "tcp://192.168.1.1:80", "tcp://169.254.169.254:80", "tcp://100.64.0.1:1", "tcp://[::1]:1", "tcp://[fd00::1]:1", "tcp://[::ffff:10.0.0.1]:1", "tcp://0.0.0.0:1", "tcp://[64:ff9b::7f00:1]:1", "tcp://[2002:c0a8:101::1]:1", "tcp://[::127.0.0.1]:1", "tcp://198.18.0.1:1", "tcp://240.0.0.1:1", "tcp://192.0.0.8:1"] {
            assert!(!dialable(a, false), "{a}");
            assert!(dialable(a, true), "{a}");
        }
        for a in ["tcp://203.0.113.9:7711", "tcp://[2001:db8::1]:7711", "tcp://[64:ff9b::808:808]:1", "tcp://[2002:808:808::1]:1"] {
            assert!(dialable(a, false), "{a}");
        }
        // Names could resolve to anything.
        assert!(!dialable("tcp://router.local:80", false) && !dialable("tcp://example.com:80", true));
    }

    #[test]
    fn the_exit_list_is_exact() {
        let p = ExitPolicy::new([("relay.example".to_owned(), 443)]);
        assert!(p.allows("relay.example", 443) && p.allows("Relay.Example", 443));
        assert!(!p.allows("relay.example", 80) && !p.allows("evil.example", 443) && !p.allows("sub.relay.example", 443));
        // Datagrams: the same relays, any unprivileged port, and no more
        // entries in the published list for it.
        assert!(p.allows_datagrams("relay.example", 3478) && p.allows_datagrams("RELAY.example", 42010));
        assert!(!p.allows_datagrams("relay.example", 53) && !p.allows_datagrams("evil.example", 3478));
        assert_eq!(p.keys().len(), 1);
        p.set([]);
        assert!(!p.allows("relay.example", 443) && p.keys().is_empty() && !p.allows_datagrams("relay.example", 3478));
    }
}
