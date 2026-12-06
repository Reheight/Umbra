//! The hop network as the rest of the client uses it.
//!
//! [`HopNet`] keeps a list of nodes from the relays' directories, builds
//! circuits when they are needed, and offers them as a SOCKS5 proxy on
//! loopback. The relay client is pointed at that proxy, so everything it
//! does (posting, fetching, the live WebSocket, attachments, blocklists)
//! leaves through a circuit without knowing it. There is no other way out:
//! when no circuit can be built, the proxy refuses the connection and
//! nothing falls back to a direct one.
//!
//! When the owner allows, it also runs this device's own node, which carries
//! other people's circuits.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
};
use umbra_proto::pow::PowParams;

use super::{
    Circuit, Dialer, ExitPolicy, HopError, MAX_HOPS, MIN_HOPS, Node, NodeConfig, NodeDescriptor, SocksDialer, TcpDialer,
    cell::{Deframer, frame},
    node::NodeStats,
    select_path,
};
use crate::{
    is_onion_url,
    relay::{RelayClient, RelayError, http_client},
};

const DIRECTORY_EVERY: Duration = Duration::from_secs(60);
const ANNOUNCE_EVERY: Duration = Duration::from_secs(240);
const BUILD_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a node that failed while a circuit was being built is left out.
const AVOID_FOR: Duration = Duration::from_secs(600);
const BUILD_TRIES: usize = 4;

#[derive(Clone)]
pub struct HopConfig {
    /// Nodes on every circuit, 1 to 10. With 0 no circuits are built and
    /// the proxy refuses everything: only the node runs.
    pub hops: usize,
    /// Nodes on a circuit that carries call media (asked for per tunnel;
    /// kept here so enough nodes are looked for). 0 when calls do not use
    /// hops.
    pub call_hops: usize,
    /// Run a node that carries other people's circuits.
    pub relay_for_others: bool,
    /// Where that node listens.
    pub listen: SocketAddr,
    /// The address others reach it at (`tcp://<ip>:<port>`), if it is not
    /// simply this device's public address and the listening port.
    pub public_addr: Option<String>,
    /// Circuits the node carries at once.
    pub max_circuits: usize,
    /// Allow nodes on loopback and private addresses. For tests.
    pub allow_internal: bool,
    /// Ask the router (UPnP) to forward the node's port while it runs.
    pub upnp: bool,
    /// Tor's SOCKS5 proxy, when Tor is available. Relays at `.onion`
    /// addresses are always asked for their directories through it (no
    /// circuit of ours can reach them).
    pub tor: Option<String>,
    /// Build every circuit on top of Tor: links to the first node, and the
    /// directory requests made before any circuit exists, go through
    /// [`Self::tor`]. No node then learns this device's address, and no
    /// relay sees it fetch a directory. Needs `tor`, and rules out
    /// relaying for others (a listed node names its address).
    pub over_tor: bool,
}

impl Default for HopConfig {
    fn default() -> Self {
        Self {
            hops: 3,
            call_hops: 2,
            relay_for_others: true,
            listen: SocketAddr::from(([0, 0, 0, 0], 7711)),
            public_addr: None,
            max_circuits: 256,
            allow_internal: false,
            upnp: true,
            tor: None,
            over_tor: false,
        }
    }
}

/// The lock one build to a relay holds, with when its last attempt failed and why.
type Building = Arc<tokio::sync::Mutex<Option<(Instant, String)>>>;

/// What the hop network is doing, for the status display.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HopStatus {
    pub hops: usize,
    /// Nodes known from the relays' directories, not counting this one.
    pub nodes: usize,
    /// Circuits open now.
    pub circuits: usize,
    /// Whether this device's node is running, and where it is listed.
    pub relaying: bool,
    pub listed_as: Option<String>,
    /// Why the relays would not list this device's node, if they would not.
    pub listing_problem: Option<String>,
    /// What the router said when asked to forward the node's port.
    pub upnp: Option<String>,
    pub carried: NodeStats,
    /// Why the last circuit could not be built, if it could not.
    pub problem: Option<String>,
}

struct Inner {
    cfg: HopConfig,
    dialer: Arc<dyn Dialer>,
    node: Option<Arc<Node>>,
    exit: Arc<ExitPolicy>,
    relays: Mutex<Vec<String>>,
    nodes: Mutex<Vec<NodeDescriptor>>,
    /// Open circuits, by relay and length. Held only to look up or change
    /// the map, never while a circuit is built.
    pool: tokio::sync::Mutex<HashMap<(String, u16, usize), Arc<Circuit>>>,
    /// One build at a time per relay and length, so callers for the same
    /// relay share a build, and a relay that cannot be reached holds up no
    /// other. With when the last build for it failed, and why.
    building: Mutex<HashMap<(String, u16, usize), Building>>,
    /// Media tunnels: where each one listens on loopback.
    tunnels: Mutex<HashMap<(String, u16, u16, usize), SocketAddr>>,
    /// The node every circuit of this session enters through.
    guard: Mutex<Option<[u8; 32]>>,
    avoid: Mutex<HashMap<[u8; 32], Instant>>,
    token: String,
    socks: SocketAddr,
    direct: reqwest::Client,
    /// Through Tor, when [`HopConfig::tor`] is set.
    tor_http: Option<reqwest::Client>,
    listed_as: Mutex<Option<String>>,
    listing_problem: Mutex<Option<String>>,
    upnp: Mutex<Option<String>>,
    /// The router's public address, learnt while forwarding the node's port.
    external_ip: Mutex<Option<IpAddr>>,
    /// The port forwarded on the router, to take back on shutdown.
    mapped_port: Mutex<Option<u16>>,
    problem: Mutex<Option<String>>,
    /// Counts circuits lost while in use.
    lost: watch::Sender<u64>,
    /// Wakes the directory and announce loops early.
    poke: watch::Sender<u64>,
    stopped: AtomicBool,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

#[derive(Clone)]
pub struct HopNet {
    inner: Arc<Inner>,
}

static LOOPBACK: AtomicBool = AtomicBool::new(false);

/// For tests that run several clients on one machine: every node started
/// after this listens on loopback, on any free port, and may connect to
/// loopback addresses.
#[doc(hidden)]
pub fn test_on_loopback(on: bool) {
    LOOPBACK.store(on, Ordering::SeqCst);
}

/// Whether [`test_on_loopback`] is on: loopback then stands for other
/// machines, and relays there are reached through hops like any other.
pub(crate) fn loopback_is_remote() -> bool {
    LOOPBACK.load(Ordering::SeqCst)
}

fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let l = std::net::TcpListener::bind(addr)?;
    l.set_nonblocking(true)?;
    TcpListener::from_std(l)
}

fn host_port(relay: &str) -> Option<(String, u16)> {
    RelayClient::new(relay, reqwest::Client::new(), None).host_port()
}

/// What a relay URL adds to this node's exit list: only web relays, and
/// (outside tests) none on loopback or a private network. A community could
/// otherwise name a member's own machine or router as one of its relays.
/// The node checks again, on the resolved address, before connecting.
fn exit_target(relay: &str, allow_internal: bool) -> Option<(String, u16)> {
    let u = url::Url::parse(relay).ok()?;
    if !matches!(u.scheme(), "http" | "https") {
        return None;
    }
    // A node reaches relays over the open internet: never an onion service.
    if u.host_str().is_some_and(crate::is_onion_host) {
        return None;
    }
    let internal = match u.host()? {
        url::Host::Ipv4(ip) => super::node::is_internal(ip.into()),
        url::Host::Ipv6(ip) => super::node::is_internal(ip.into()),
        url::Host::Domain(d) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            d == "localhost" || d.ends_with(".localhost")
        }
    };
    if internal && !allow_internal {
        return None;
    }
    host_port(relay)
}

impl HopNet {
    /// Start the local proxy and, if asked to, this device's node. Must be
    /// called inside a Tokio runtime.
    pub fn start(mut cfg: HopConfig) -> Result<Self, HopError> {
        if LOOPBACK.load(Ordering::SeqCst) {
            cfg.listen = SocketAddr::from(([127, 0, 0, 1], 0));
            cfg.allow_internal = true;
        }
        if cfg.hops != 0 && !(MIN_HOPS..=MAX_HOPS).contains(&cfg.hops) {
            return Err(HopError::BadHopCount);
        }
        let io_err = |e: RelayError| HopError::Io(std::io::Error::other(e.to_string()));
        if cfg.over_tor {
            if cfg.tor.is_none() {
                return Err(HopError::Io(std::io::Error::other("hops over Tor need Tor")));
            }
            // A node would have to be listed under this device's address.
            cfg.relay_for_others = false;
        }
        let tor_http = cfg.tor.as_deref().map(|p| http_client(Some(p))).transpose().map_err(io_err)?;
        let dialer: Arc<dyn Dialer> = match (&cfg.tor, cfg.over_tor) {
            (Some(p), true) => Arc::new(SocksDialer::new(p).map_err(io_err)?),
            _ => Arc::new(TcpDialer),
        };
        let exit = Arc::new(ExitPolicy::default());
        let socks_listener = bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let socks = socks_listener.local_addr()?;
        let mut tasks = Vec::new();
        let mut node = None;
        let mut listen_port = cfg.listen.port();
        if cfg.relay_for_others {
            // A node that cannot listen is no reason to stay offline: carry
            // on without one.
            match bind(cfg.listen) {
                Ok(l) => {
                    listen_port = l.local_addr()?.port();
                    let n = Node::new(NodeConfig {
                        dialer: dialer.clone(),
                        exit: exit.clone(),
                        max_circuits: cfg.max_circuits,
                        allow_internal: cfg.allow_internal,
                    });
                    tasks.push(n.listen_tcp(l));
                    node = Some(n);
                }
                Err(e) => tracing::warn!(error = %e, addr = %cfg.listen, "cannot listen for circuits: not relaying for others"),
            }
        }
        let direct = http_client(None).map_err(|e| HopError::Io(std::io::Error::other(e.to_string())))?;
        let inner = Arc::new(Inner {
            cfg,
            dialer,
            node,
            exit,
            relays: Mutex::new(Vec::new()),
            nodes: Mutex::new(Vec::new()),
            pool: tokio::sync::Mutex::new(HashMap::new()),
            building: Mutex::new(HashMap::new()),
            tunnels: Mutex::new(HashMap::new()),
            guard: Mutex::new(None),
            avoid: Mutex::new(HashMap::new()),
            token: hex::encode(umbra_crypto::random_bytes::<16>()),
            socks,
            direct,
            tor_http,
            listed_as: Mutex::new(None),
            listing_problem: Mutex::new(None),
            upnp: Mutex::new(None),
            external_ip: Mutex::new(None),
            mapped_port: Mutex::new(None),
            problem: Mutex::new(None),
            lost: watch::channel(0).0,
            poke: watch::channel(0).0,
            stopped: AtomicBool::new(false),
            tasks: Mutex::new(Vec::new()),
        });
        tasks.push(tokio::spawn(socks_loop(inner.clone(), socks_listener)));
        tasks.push(tokio::spawn(directory_loop(inner.clone())));
        if inner.node.is_some() {
            #[cfg(feature = "upnp")]
            if inner.cfg.upnp && !inner.cfg.allow_internal && !inner.cfg.listen.ip().is_loopback() {
                tasks.push(tokio::spawn(upnp::keep_mapped(inner.clone(), listen_port)));
            }
            tasks.push(tokio::spawn(announce_loop(inner.clone(), listen_port)));
        }
        *inner.tasks.lock() = tasks;
        Ok(Self { inner })
    }

    /// The proxy address to give the relay client. The password keeps other
    /// programs on this machine from using the proxy.
    pub fn proxy_url(&self) -> String {
        format!("socks5h://umbra:{}@{}", self.inner.token, self.inner.socks)
    }

    /// The relays in use: their directories are read, this device's node is
    /// listed in them, and the node connects out to these and nothing else.
    pub fn set_relays(&self, urls: &[String]) {
        let mut relays: Vec<String> = urls.iter().map(|u| u.trim_end_matches('/').to_owned()).collect();
        relays.sort();
        relays.dedup();
        let allow_internal = self.inner.cfg.allow_internal;
        self.inner.exit.set(relays.iter().filter_map(|r| exit_target(r, allow_internal)));
        let mut cur = self.inner.relays.lock();
        if *cur != relays {
            *cur = relays;
            self.inner.poke.send_modify(|n| *n += 1);
        }
    }

    /// Learn the relaying members listed by `relays` now, before this device
    /// uses them for anything (a relay named in an invite, say): without a
    /// list there is no path to them. The list is fetched directly, as the
    /// very first list always is, and merged with the ones already known.
    /// Returns how many members are known afterwards.
    pub async fn learn_relays(&self, relays: &[String]) -> usize {
        let i = &self.inner;
        let lists = futures_util::future::join_all(relays.iter().map(|r| {
            let c = RelayClient::new(r, i.bootstrap_http(r), None);
            async move { tokio::time::timeout(Duration::from_secs(8), c.nodes()).await.ok().and_then(|r| r.ok()).unwrap_or_default() }
        }))
        .await;
        {
            let mut nodes = i.nodes.lock();
            for e in lists.into_iter().flatten() {
                let d = NodeDescriptor::from(e);
                if !nodes.iter().any(|n| n.id() == d.id()) {
                    nodes.push(d);
                }
            }
        }
        i.usable_nodes().len()
    }

    /// Hosts that are this computer (the public name of a relay it hosts):
    /// circuits that end here reach them on loopback.
    pub fn set_local_hosts(&self, hosts: Vec<String>) {
        self.inner.exit.set_local(hosts);
    }

    pub fn status(&self) -> HopStatus {
        let i = &self.inner;
        HopStatus {
            hops: i.cfg.hops,
            nodes: i.usable_nodes().len(),
            circuits: i.pool.try_lock().map(|p| p.iter().filter(|((_, _, n), c)| *n == i.cfg.hops && !c.is_closed()).count()).unwrap_or(0),
            relaying: i.node.is_some() && !i.stopped.load(Ordering::Relaxed),
            listed_as: i.listed_as.lock().clone(),
            listing_problem: i.listing_problem.lock().clone(),
            upnp: i.upnp.lock().clone(),
            carried: i.node.as_ref().map(|n| n.stats()).unwrap_or_default(),
            problem: i.problem.lock().clone(),
        }
    }

    /// A way for call media to reach a relay's media port (`udp_port` on the
    /// host of `relay`) through a circuit of `hops` nodes. Returns a UDP
    /// address on loopback: datagrams sent to it come out at the last node,
    /// and the answers come back to whoever sent them. The relay sees the
    /// last node's address.
    pub async fn media_tunnel(&self, relay: &str, udp_port: u16, hops: usize) -> Result<SocketAddr, HopError> {
        if !(MIN_HOPS..=MAX_HOPS).contains(&hops) {
            return Err(HopError::BadHopCount);
        }
        let (host, port) = host_port(relay).ok_or(HopError::NoExit)?;
        let i = &self.inner;
        // Fail now, not at the first packet, if there is no path.
        i.circuit(&host, port, hops).await?;
        let key = (host.to_ascii_lowercase(), port, udp_port, hops);
        if let Some(addr) = i.tunnels.lock().get(&key) {
            return Ok(*addr);
        }
        let sock = tokio::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let addr = sock.local_addr()?;
        i.tunnels.lock().insert(key, addr);
        let task = tokio::spawn(tunnel_loop(Arc::downgrade(i), Arc::new(sock), host, port, udp_port, hops));
        i.tasks.lock().push(task);
        Ok(addr)
    }

    /// Changes each time a circuit that was in use is lost.
    pub fn lost(&self) -> watch::Receiver<u64> {
        self.inner.lost.subscribe()
    }

    /// Drop every circuit now, ours and the ones carried for others. The
    /// proxy stays up and builds fresh circuits for whatever connects next.
    pub async fn drop_circuits(&self) {
        self.inner.pool.lock().await.clear();
    }

    /// Stop everything: circuits, the proxy, the node. Takes this device's
    /// node off the relays' lists on the way out.
    pub fn shutdown(&self) {
        let i = &self.inner;
        if i.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        for t in i.tasks.lock().drain(..) {
            t.abort();
        }
        if let Some(n) = &i.node {
            n.shutdown();
        }
        if let Ok(mut pool) = i.pool.try_lock() {
            pool.clear();
        }
        #[cfg(feature = "upnp")]
        if let Some(port) = i.mapped_port.lock().take() {
            tokio::spawn(upnp::unmap(port));
        }
        if let (Some(node), Some(addr)) = (i.node.clone(), i.listed_as.lock().take()) {
            let (relays, http) = (i.relays.lock().clone(), i.direct.clone());
            tokio::spawn(async move {
                for r in relays {
                    let c = RelayClient::new(&r, http.clone(), None);
                    if let Ok(pow) = c.pow_params().await {
                        let _ = c.announce_node(node.descriptor(&addr).into(), true, &pow).await;
                    }
                }
            });
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        for t in self.tasks.get_mut().drain(..) {
            t.abort();
        }
        if let Some(n) = &self.node {
            n.shutdown();
        }
    }
}

impl Inner {
    /// How to reach a relay before (or without) a circuit: through Tor for
    /// an onion relay or when the hops ride on Tor, otherwise directly.
    fn bootstrap_http(&self, relay: &str) -> reqwest::Client {
        match &self.tor_http {
            Some(t) if self.cfg.over_tor || is_onion_url(relay) => t.clone(),
            _ => self.direct.clone(),
        }
    }

    fn own_id(&self) -> Option<[u8; 32]> {
        self.node.as_ref().map(|n| n.descriptor("").id())
    }

    /// Known nodes other than this device's own and those that just failed.
    fn usable_nodes(&self) -> Vec<NodeDescriptor> {
        let own = self.own_id();
        let now = Instant::now();
        let mut avoid = self.avoid.lock();
        avoid.retain(|_, until| *until > now);
        self.nodes.lock().iter().filter(|n| Some(n.id()) != own && !avoid.contains_key(&n.id())).cloned().collect()
    }

    /// A circuit to `host:port`: the one already open, or a new one.
    async fn circuit(self: &Arc<Self>, host: &str, port: u16, hops: usize) -> Result<Arc<Circuit>, HopError> {
        let key = (host.to_ascii_lowercase(), port, hops);
        if let Some(c) = self.pooled(&key).await {
            return Ok(c);
        }
        let asked = Instant::now();
        let gate = self.building.lock().entry(key.clone()).or_default().clone();
        let mut failed = gate.lock().await;
        // Built, or given up on, while this one waited its turn.
        if let Some(c) = self.pooled(&key).await {
            return Ok(c);
        }
        if let Some((at, why)) = failed.as_ref()
            && *at >= asked
        {
            return Err(HopError::BuildFailed(why.clone()));
        }
        let mut last = HopError::NoExit;
        for _ in 0..BUILD_TRIES {
            let nodes = self.usable_nodes();
            let guard = *self.guard.lock();
            let path = match select_path(&nodes, hops, host, port, guard.as_ref(), None) {
                Ok(p) => p,
                Err(e) => {
                    last = e;
                    break;
                }
            };
            let built = tokio::time::timeout(BUILD_TIMEOUT, Circuit::build(self.dialer.as_ref(), &path)).await.unwrap_or(Err(HopError::Timeout));
            match built {
                Ok(c) => {
                    let c = Arc::new(c);
                    // Keep entering through the same node from now on.
                    if hops > 1 {
                        self.guard.lock().get_or_insert(path[0].id());
                    }
                    *self.problem.lock() = None;
                    *failed = None;
                    self.pool.lock().await.insert(key.clone(), c.clone());
                    // Watch without holding the circuit: dropping it from the
                    // pool has to be enough to tear it down.
                    let (me, watched, mut gone) = (Arc::downgrade(self), Arc::downgrade(&c), c.closed_watch());
                    tokio::spawn(async move {
                        let _ = gone.wait_for(|g| *g).await;
                        let Some(me) = me.upgrade() else { return };
                        let mut pool = me.pool.lock().await;
                        // Lost while still ours (not dropped on purpose).
                        if pool.get(&key).is_some_and(|c| std::sync::Weak::ptr_eq(&Arc::downgrade(c), &watched)) {
                            pool.remove(&key);
                            me.lost.send_modify(|n| *n += 1);
                        }
                    });
                    return Ok(c);
                }
                Err(e) => {
                    if let HopError::HopFailed { index, .. } = &e
                        && let Some(n) = path.get(*index)
                    {
                        self.avoid.lock().insert(n.id(), Instant::now() + AVOID_FOR);
                        // A first hop that is gone is no longer the way in.
                        if *index == 0 {
                            let mut g = self.guard.lock();
                            if *g == Some(n.id()) {
                                *g = None;
                            }
                        }
                    }
                    tracing::debug!(error = %e, "circuit build failed");
                    last = e;
                }
            }
        }
        *self.problem.lock() = Some(last.to_string());
        *failed = Some((Instant::now(), last.to_string()));
        Err(last)
    }

    /// The open circuit for `key`, if there is one; a closed one is dropped.
    async fn pooled(&self, key: &(String, u16, usize)) -> Option<Arc<Circuit>> {
        let mut pool = self.pool.lock().await;
        match pool.get(key) {
            Some(c) if !c.is_closed() => Some(c.clone()),
            Some(_) => {
                pool.remove(key);
                None
            }
            None => None,
        }
    }

    /// Open a connection to `host:port` through a circuit.
    async fn open(self: &Arc<Self>, host: &str, port: u16) -> Result<DuplexStream, HopError> {
        let mut last = HopError::Closed;
        for _ in 0..2 {
            let c = self.circuit(host, port, self.cfg.hops).await?;
            match c.connect(host, port).await {
                Ok(s) => return Ok(s),
                // It died between being found and being used: build another.
                Err(HopError::Closed) => continue,
                Err(e) => {
                    last = e;
                    break;
                }
            }
        }
        Err(last)
    }
}

// ---- directory and announcements ------------------------------------------

async fn pause(poke: &mut watch::Receiver<u64>, d: Duration) {
    tokio::select! {
        _ = tokio::time::sleep(d) => {}
        _ = poke.changed() => {}
    }
}

/// Keep the node list current. The very first list has to be fetched
/// directly (there are no nodes to go through yet), which tells the relay
/// that this address uses Umbra and nothing more. After that the lists come
/// through circuits like everything else.
async fn directory_loop(inner: Arc<Inner>) {
    let proxied = http_client(Some(&format!("socks5h://umbra:{}@{}", inner.token, inner.socks))).ok();
    let mut poke = inner.poke.subscribe();
    loop {
        poke.borrow_and_update();
        let relays = inner.relays.lock().clone();
        let mut found: HashMap<[u8; 32], NodeDescriptor> = HashMap::new();
        let mut answered = false;
        for relay in &relays {
            let through_hops = inner.cfg.hops > 0
                && host_port(relay).is_some_and(|(h, p)| select_path(&inner.usable_nodes(), inner.cfg.hops, &h, p, None, None).is_ok());
            let http = match (&proxied, through_hops) {
                (Some(p), true) => p.clone(),
                _ => inner.bootstrap_http(relay),
            };
            match RelayClient::new(relay, http, None).nodes().await {
                Ok(list) => {
                    answered = true;
                    for e in list {
                        let d = NodeDescriptor::from(e);
                        found.insert(d.id(), d);
                    }
                }
                Err(e) => tracing::debug!(relay, error = %e, "node directory unavailable"),
            }
        }
        // Keep the old list if nobody answered: better stale than empty.
        if answered {
            *inner.nodes.lock() = found.into_values().collect();
        }
        // Look again soon while there are too few nodes to build a circuit.
        let enough = answered && inner.usable_nodes().len() >= inner.cfg.hops.max(inner.cfg.call_hops).max(1);
        pause(&mut poke, if relays.is_empty() || enough { DIRECTORY_EVERY } else { Duration::from_secs(5) }).await;
    }
}

async fn public_ip(http: &reqwest::Client, relay: &str) -> Result<IpAddr, RelayError> {
    #[derive(serde::Deserialize)]
    struct Ip {
        ip: String,
    }
    let r = http.get(format!("{relay}/v1/ip")).send().await?;
    if !r.status().is_success() {
        return Err(RelayError::Status(r.status().as_u16()));
    }
    crate::relay::json_capped::<Ip>(r, 4096).await?.ip.parse().map_err(|_| RelayError::Url("the relay gave no address".into()))
}

/// List this device's node with every relay in use, and keep it listed.
/// Announcing is direct by nature: the point is to say where the node is.
async fn announce_loop(inner: Arc<Inner>, port: u16) {
    let Some(node) = inner.node.clone() else { return };
    let mut poke = inner.poke.subscribe();
    loop {
        poke.borrow_and_update();
        let relays = inner.relays.lock().clone();
        // Listed with at least one relay this pass, and the last refusal.
        let mut listed_at: Option<String> = None;
        let mut problem: Option<String> = None;
        for relay in &relays {
            let client = RelayClient::new(relay, inner.direct.clone(), None);
            // The address tried, if it got that far, and what went wrong.
            let mut tried: Option<String> = None;
            let result: Result<String, RelayError> = async {
                let info = client.info().await?;
                if !info.nodes {
                    return Err(RelayError::Status(404));
                }
                let addr = match &inner.cfg.public_addr {
                    Some(a) => a.clone(),
                    None => {
                        let mut ip = public_ip(&inner.direct, relay).await?;
                        // A relay on this device's own network (one this
                        // computer hosts, say) sees a local address. Others
                        // reach the node at the router's public one.
                        if super::node::is_internal(ip)
                            && let Some(ext) = *inner.external_ip.lock()
                        {
                            ip = ext;
                        }
                        format!("tcp://{}", SocketAddr::new(ip, port))
                    }
                };
                tried = Some(addr.clone());
                client.announce_node(node.descriptor(&addr).into(), false, &PowParams::from_info(&info).map_err(RelayError::Pow)?).await?;
                Ok(addr)
            }
            .await;
            match result {
                Ok(addr) => listed_at = listed_at.or(Some(addr)),
                Err(e) => {
                    tracing::warn!(relay, error = %e, "could not list this node");
                    problem = Some(listing_problem(relay, tried.as_deref(), port, &e));
                }
            }
        }
        // One relay that refuses (an outdated one, say) does not undo a
        // listing elsewhere: the problem is shown only when none listed it.
        if let Some(addr) = listed_at {
            *inner.listed_as.lock() = Some(addr);
            *inner.listing_problem.lock() = None;
        } else if problem.is_some() {
            *inner.listing_problem.lock() = problem;
        }
        // Try again soon while no relay lists this node.
        let listed = inner.listing_problem.lock().is_none() && inner.listed_as.lock().is_some();
        pause(&mut poke, if listed || relays.is_empty() { ANNOUNCE_EVERY } else { Duration::from_secs(30) }).await;
    }
}

/// Why a relay would not list this node, in words for the settings page.
fn listing_problem(relay: &str, addr: Option<&str>, port: u16, e: &RelayError) -> String {
    let at = addr.unwrap_or("this device");
    match e {
        RelayError::Status(422) => format!(
            "The relay could not reach {at}. Other members connect to TCP port {port} on this device: turn on UPnP on your router, or forward the port by hand."
        ),
        RelayError::Status(403) => format!("The relay refused {at}: it is not the address this device connects from (a VPN or a second connection can cause this)."),
        RelayError::Status(404) => format!("The relay at {relay} does not keep a list of relaying members."),
        RelayError::Pow(why) => format!("The relay at {relay} would not list this device: {why}."),
        other => format!("Could not reach the relay at {relay} to list this device ({other})."),
    }
}

// ---- media tunnels --------------------------------------------------------

/// Senders the app may have at once on one tunnel (it sends from one socket
/// per network interface).
const TUNNEL_SENDERS: usize = 16;
const TUNNEL_IDLE: Duration = Duration::from_secs(90);

/// One loopback UDP socket. Each local sender gets its own datagram stream
/// on the circuit, and so its own socket at the last node: the relay tells
/// them apart exactly as it would have without the tunnel.
async fn tunnel_loop(inner: std::sync::Weak<Inner>, sock: Arc<tokio::net::UdpSocket>, host: String, port: u16, udp_port: u16, hops: usize) {
    let senders: Arc<Mutex<HashMap<SocketAddr, tokio::sync::mpsc::Sender<Vec<u8>>>>> = Arc::default();
    let mut buf = vec![0u8; 2048];
    loop {
        let (n, from) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Err(_) => return,
        };
        let Some(framed) = frame(&buf[..n]) else { continue };
        let known = senders.lock().get(&from).cloned();
        let tx = match known {
            Some(tx) => tx,
            None => {
                if senders.lock().len() >= TUNNEL_SENDERS {
                    continue;
                }
                let Some(inner) = inner.upgrade() else { return };
                let (tx, rx) = tokio::sync::mpsc::channel(256);
                senders.lock().insert(from, tx.clone());
                let (senders, sock, host) = (senders.clone(), sock.clone(), host.clone());
                tokio::spawn(async move {
                    if let Err(e) = tunnel_sender(&inner, &sock, from, rx, &host, port, udp_port, hops).await {
                        tracing::debug!(error = %e, "media tunnel");
                    }
                    senders.lock().remove(&from);
                });
                tx
            }
        };
        // Live media: when the path is backed up, drop rather than delay.
        let _ = tx.try_send(framed);
    }
}

#[allow(clippy::too_many_arguments)]
async fn tunnel_sender(
    inner: &Arc<Inner>,
    sock: &tokio::net::UdpSocket,
    from: SocketAddr,
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    host: &str,
    port: u16,
    udp_port: u16,
    hops: usize,
) -> Result<(), HopError> {
    let circuit = inner.circuit(host, port, hops).await?;
    let stream = circuit.connect_datagrams(host, udp_port).await?;
    let (mut r, mut w) = tokio::io::split(stream);
    let mut frames = Deframer::default();
    let mut buf = vec![0u8; 4096];
    loop {
        tokio::select! {
            out = rx.recv() => {
                let Some(out) = out else { return Ok(()) };
                w.write_all(&out).await?;
            }
            n = r.read(&mut buf) => {
                let n = n?;
                if n == 0 {
                    return Ok(());
                }
                frames.push(&buf[..n]);
                while let Some(d) = frames.next()? {
                    let _ = sock.send_to(&d, from).await;
                }
            }
            _ = tokio::time::sleep(TUNNEL_IDLE) => return Ok(()),
        }
    }
}

// ---- the local proxy ------------------------------------------------------

async fn socks_loop(inner: Arc<Inner>, listener: TcpListener) {
    while let Ok((s, _)) = listener.accept().await {
        let inner = inner.clone();
        tokio::spawn(async move {
            if let Err(e) = socks_conn(inner, s).await {
                tracing::debug!(error = %e, "proxy connection");
            }
        });
    }
}

/// One SOCKS5 connection (RFC 1928, with RFC 1929 username/password).
/// Only `CONNECT` is offered.
async fn socks_conn(inner: Arc<Inner>, mut s: TcpStream) -> std::io::Result<()> {
    let bad = |what: &'static str| std::io::Error::new(std::io::ErrorKind::InvalidData, what);
    let _ = s.set_nodelay(true);
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(bad("not SOCKS5"));
    }
    let mut methods = vec![0u8; head[1] as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&2) {
        s.write_all(&[5, 0xff]).await?;
        return Err(bad("no password offered"));
    }
    s.write_all(&[5, 2]).await?;
    // Username and password.
    s.read_exact(&mut head).await?;
    let mut user = vec![0u8; head[1] as usize];
    s.read_exact(&mut user).await?;
    let mut len = [0u8; 1];
    s.read_exact(&mut len).await?;
    let mut pass = vec![0u8; len[0] as usize];
    s.read_exact(&mut pass).await?;
    if head[0] != 1 || pass != inner.token.as_bytes() {
        s.write_all(&[1, 1]).await?;
        return Err(bad("wrong proxy password"));
    }
    s.write_all(&[1, 0]).await?;
    // The request.
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            IpAddr::from(a).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            IpAddr::from(a).to_string()
        }
        3 => {
            s.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            s.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| bad("host name"))?
        }
        _ => return Err(bad("address type")),
    };
    let mut port = [0u8; 2];
    s.read_exact(&mut port).await?;
    let port = u16::from_be_bytes(port);
    let reply = |code: u8| [5, code, 0, 1, 0, 0, 0, 0, 0, 0];
    if req[1] != 1 {
        s.write_all(&reply(7)).await?;
        return Err(bad("only CONNECT"));
    }
    if inner.cfg.hops == 0 {
        s.write_all(&reply(2)).await?;
        return Err(bad("hops are off"));
    }
    match inner.open(&host, port).await {
        Ok(mut stream) => {
            s.write_all(&reply(0)).await?;
            let _ = tokio::io::copy_bidirectional(&mut s, &mut stream).await;
            Ok(())
        }
        Err(e) => {
            // 2: not allowed, 4: host unreachable, 1: general failure.
            let code = match &e {
                HopError::Refused(_) => 2,
                HopError::NotEnoughNodes { .. } | HopError::NoExit => 4,
                _ => 1,
            };
            s.write_all(&reply(code)).await?;
            Err(std::io::Error::other(e.to_string()))
        }
    }
}

/// Forwarding the node's port on the router, so other members can reach it
/// without anyone setting up the router by hand.
#[cfg(feature = "upnp")]
mod upnp {
    use std::{
        net::{IpAddr, SocketAddr},
        sync::Arc,
        time::Duration,
    };

    use igd_next::PortMappingProtocol::TCP;

    use crate::upnp::{find_router, lan_ip};

    use super::Inner;

    /// Each mapping lasts an hour and is renewed well before then.
    const LEASE_SECS: u32 = 3600;
    const RENEW_EVERY: Duration = Duration::from_secs(20 * 60);
    const RETRY_EVERY: Duration = Duration::from_secs(2 * 60);

    async fn map_once(port: u16) -> Result<IpAddr, String> {
        let local = lan_ip().ok_or("this computer has no local network address")?;
        let gw = find_router(Duration::from_secs(4)).await.map_err(|e| format!("no UPnP router answered ({e})"))?;
        gw.add_port(TCP, port, SocketAddr::new(local, port), LEASE_SECS, "Umbra hops").await.map_err(|e| format!("the router refused TCP {port} ({e})"))?;
        gw.get_external_ip().await.map_err(|e| format!("the router gave no public address ({e})"))
    }

    pub(super) async fn keep_mapped(inner: Arc<Inner>, port: u16) {
        loop {
            let wait = match map_once(port).await {
                Ok(ext) => {
                    let first = inner.mapped_port.lock().replace(port).is_none();
                    let moved = inner.external_ip.lock().replace(ext) != Some(ext);
                    *inner.upnp.lock() = Some(format!("Router forwards TCP {port} here"));
                    if first || moved {
                        // List the node now, at the right address.
                        inner.poke.send_modify(|n| *n += 1);
                    }
                    RENEW_EVERY
                }
                Err(e) => {
                    tracing::info!(error = %e, "UPnP: could not forward the hop port");
                    *inner.upnp.lock() = Some(format!("UPnP: {e}"));
                    RETRY_EVERY
                }
            };
            tokio::time::sleep(wait).await;
        }
    }

    pub(super) async fn unmap(port: u16) {
        if let Ok(gw) = find_router(Duration::from_secs(4)).await {
            let _ = gw.remove_port(TCP, port).await;
        }
    }
}
