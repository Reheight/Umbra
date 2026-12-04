//! Call infrastructure a relay can offer: a TURN/STUN server and a media
//! forwarder (SFU) for calls too large for a mesh.
//!
//! Neither sees anything readable. Call media is SFrame-encrypted end to end
//! with keys from the community's MLS group, so the forwarder moves frames it
//! cannot open, and TURN moves DTLS-SRTP packets. What the operator does learn
//! is network metadata: the IP addresses of the people in a call and how much
//! they send.
//!
//! There are no accounts. TURN credentials are time-limited HMAC values handed
//! to anyone who solves the relay's proof of work, and a forwarding room is
//! named by a random value only the call's members know.

use std::{
    collections::{HashMap, VecDeque},
    io::ErrorKind,
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use parking_lot::Mutex;
use str0m::{
    Candidate, Event, IceConnectionState, Input, Output, Rtc,
    change::{SdpAnswer, SdpOffer, SdpPendingOffer},
    channel::{ChannelData, ChannelId},
    media::{Direction, KeyframeRequest, KeyframeRequestKind, MediaData, MediaKind, Mid, Rid},
    net::{Protocol, Receive},
};
use turn::{
    auth::{LongTermAuthHandler, generate_long_term_credentials},
    relay::RelayAddressGenerator,
    server::{
        Server,
        config::{ConnConfig, ServerConfig},
    },
};
use umbra_proto::relay_api::TurnCreds;
use webrtc_util::Conn;

/// How long handed-out TURN credentials work. Refreshes of a running
/// allocation are checked too, so this bounds the length of a relayed call.
pub const TURN_TTL: Duration = Duration::from_secs(12 * 3600);
/// People in one forwarding room.
pub const ROOM_LIMIT: usize = 50;
/// People across all rooms on this relay.
pub const SFU_LIMIT: usize = 400;

#[derive(Clone, Debug)]
pub struct TurnConfig {
    /// UDP address to listen on.
    pub listen: SocketAddr,
    /// Address clients reach this machine at; relayed addresses use it.
    pub public_ip: IpAddr,
    /// Inclusive UDP port range for relayed traffic.
    pub ports: (u16, u16),
}

#[derive(Clone, Debug)]
pub struct SfuConfig {
    /// UDP address to listen on. All rooms share the one socket.
    pub listen: SocketAddr,
    /// Address clients reach this machine at.
    pub public_ip: IpAddr,
}

/// Addresses a TURN relay must never forward to, or it becomes a way into the
/// operator's own network.
fn is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
                || v.is_documentation()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || o[0] == 0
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
            // ::, ::1 and IPv4-compatible addresses; NAT64 and 6to4, which
            // lead to IPv4 addresses (the operator's own among them).
            s[..6].iter().all(|x| *x == 0)
                || (s[0] == 0x64 && s[1] == 0xff9b)
                || s[0] == 0x2002
                || v.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Loopback and "any" addresses, however written: never a relay target.
fn is_self(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => v.is_loopback() || v.octets()[0] == 0,
        IpAddr::V6(v) => v.segments()[..6].iter().all(|x| *x == 0),
    }
}

/// An address on a private network (a relay serving a LAN, or a test on
/// loopback), as opposed to the public internet. Documentation and
/// reserved ranges are not LAN addresses.
fn is_lan(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_loopback() || v.is_private() || v.is_link_local() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            v.is_loopback() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

/// A relayed socket that drops packets addressed into internal networks.
struct GuardConn {
    inner: tokio::net::UdpSocket,
    allow_internal: bool,
    public_ip: IpAddr,
    ports: (u16, u16),
}

impl GuardConn {
    fn blocked(&self, target: SocketAddr) -> bool {
        let ip = target.ip().to_canonical();
        // This machine: only another allocation of this server (two people
        // who both need TURN), never its other services.
        if ip == self.public_ip.to_canonical() {
            return !(self.ports.0..=self.ports.1).contains(&target.port());
        }
        is_self(ip) || (!self.allow_internal && is_internal(ip))
    }
}

#[async_trait]
impl Conn for GuardConn {
    async fn connect(&self, addr: SocketAddr) -> webrtc_util::Result<()> {
        Conn::connect(&self.inner, addr).await
    }
    async fn recv(&self, buf: &mut [u8]) -> webrtc_util::Result<usize> {
        Conn::recv(&self.inner, buf).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> webrtc_util::Result<(usize, SocketAddr)> {
        Conn::recv_from(&self.inner, buf).await
    }
    async fn send(&self, buf: &[u8]) -> webrtc_util::Result<usize> {
        Conn::send(&self.inner, buf).await
    }
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> webrtc_util::Result<usize> {
        if self.blocked(target) {
            return Ok(buf.len());
        }
        Conn::send_to(&self.inner, buf, target).await
    }
    fn local_addr(&self) -> webrtc_util::Result<SocketAddr> {
        Conn::local_addr(&self.inner)
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }
    async fn close(&self) -> webrtc_util::Result<()> {
        Ok(())
    }
    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}

struct GuardedRelay {
    public_ip: IpAddr,
    ports: (u16, u16),
    allow_internal: bool,
}

#[async_trait]
impl RelayAddressGenerator for GuardedRelay {
    fn validate(&self) -> Result<(), turn::Error> {
        if self.ports.0 == 0 || self.ports.1 < self.ports.0 {
            return Err(turn::Error::ErrMaxPortLessThanMinPort);
        }
        Ok(())
    }

    fn supports_family(&self, use_ipv4: bool) -> bool {
        self.public_ip.is_ipv4() == use_ipv4
    }

    async fn allocate_conn(&self, use_ipv4: bool, requested_port: u16) -> Result<(Arc<dyn Conn + Send + Sync>, SocketAddr), turn::Error> {
        if !self.supports_family(use_ipv4) {
            return Err(turn::Error::ErrInvalidRequestedFamilyValue);
        }
        let any: IpAddr = if use_ipv4 { [0, 0, 0, 0].into() } else { [0u16; 8].into() };
        let span = u32::from(self.ports.1 - self.ports.0) + 1;
        for attempt in 0..16u32 {
            let port = if requested_port != 0 {
                if attempt > 0 || !(self.ports.0..=self.ports.1).contains(&requested_port) {
                    break;
                }
                requested_port
            } else {
                self.ports.0 + (u32::from_be_bytes(umbra_crypto::random_bytes::<4>()) % span) as u16
            };
            let Ok(sock) = tokio::net::UdpSocket::bind(SocketAddr::new(any, port)).await else { continue };
            let addr = SocketAddr::new(self.public_ip, port);
            return Ok((Arc::new(GuardConn { inner: sock, allow_internal: self.allow_internal, public_ip: self.public_ip, ports: self.ports }), addr));
        }
        Err(turn::Error::ErrMaxRetriesExceeded)
    }
}

/// A running TURN server and what is needed to mint credentials for it.
pub struct Turn {
    secret: String,
    port: u16,
    _server: Server,
}

impl Turn {
    pub async fn start(cfg: &TurnConfig) -> anyhow::Result<Self> {
        let conn = Arc::new(tokio::net::UdpSocket::bind(cfg.listen).await?);
        let port = conn.local_addr()?.port();
        let secret = hex::encode(umbra_crypto::random_bytes::<32>());
        // A relay on a private or loopback address (a LAN or a test) has to
        // forward to such addresses; a public one never does. Only the
        // operator's configured address decides this, never a caller's.
        let allow_internal = is_lan(cfg.public_ip);
        let server = Server::new(ServerConfig {
            conn_configs: vec![ConnConfig {
                conn,
                relay_addr_generator: Box::new(GuardedRelay { public_ip: cfg.public_ip, ports: cfg.ports, allow_internal }),
            }],
            realm: "umbra".into(),
            auth_handler: Arc::new(LongTermAuthHandler::new(secret.clone())),
            channel_bind_timeout: Duration::from_secs(0),
            alloc_close_notify: None,
        })
        .await
        .map_err(|e| anyhow::anyhow!("turn: {e}"))?;
        Ok(Self { secret, port, _server: server })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Stop serving and release the UDP socket.
    pub async fn close(&self) {
        let _ = self._server.close().await;
    }

    pub fn credentials(&self) -> anyhow::Result<TurnCreds> {
        let (username, credential) = generate_long_term_credentials(&self.secret, TURN_TTL).map_err(|e| anyhow::anyhow!("turn: {e}"))?;
        Ok(TurnCreds { username, credential, ttl_secs: TURN_TTL.as_secs(), port: self.port })
    }
}

// ---- forwarder -----------------------------------------------------------

pub type RoomId = [u8; 32];

struct NewClient {
    room: RoomId,
    sid: String,
    rtc: Rtc,
}

#[derive(Debug, thiserror::Error)]
pub enum SfuError {
    #[error("bad offer")]
    BadOffer,
    #[error("room is full")]
    Full,
    #[error("forwarder is not running")]
    Down,
}

/// Handle to the forwarding thread.
pub struct Sfu {
    tx: SyncSender<NewClient>,
    candidate: SocketAddr,
    /// People per room, kept by the forwarding thread.
    counts: Arc<Mutex<HashMap<RoomId, usize>>>,
    pub forwarded: Arc<AtomicU64>,
}

impl Sfu {
    pub fn start(cfg: &SfuConfig) -> anyhow::Result<Self> {
        static CRYPTO: OnceLock<()> = OnceLock::new();
        CRYPTO.get_or_init(|| str0m::crypto::from_feature_flags().install_process_default());
        let socket = UdpSocket::bind(cfg.listen)?;
        let candidate = SocketAddr::new(cfg.public_ip, socket.local_addr()?.port());
        let (tx, rx) = mpsc::sync_channel(64);
        let counts = Arc::new(Mutex::new(HashMap::new()));
        let forwarded = Arc::new(AtomicU64::new(0));
        let (c2, f2) = (counts.clone(), forwarded.clone());
        std::thread::Builder::new().name("umbra-sfu".into()).spawn(move || run(socket, candidate, rx, c2, f2))?;
        Ok(Self { tx, candidate, counts, forwarded })
    }

    pub fn addr(&self) -> SocketAddr {
        self.candidate
    }

    pub fn clients(&self) -> usize {
        self.counts.lock().values().sum()
    }

    /// Accept a client's SDP offer into `room` and return the answer.
    pub fn join(&self, room: RoomId, sid: String, offer: &str) -> Result<String, SfuError> {
        {
            let c = self.counts.lock();
            if c.get(&room).copied().unwrap_or(0) >= ROOM_LIMIT || c.values().sum::<usize>() >= SFU_LIMIT {
                return Err(SfuError::Full);
            }
        }
        let offer = SdpOffer::from_sdp_string(offer).map_err(|_| SfuError::BadOffer)?;
        // Opus and VP8 only: both keep the few header bytes the forwarder
        // needs outside the end-to-end encrypted part of each frame.
        let mut rtc = Rtc::builder().clear_codecs().enable_opus(true, false).enable_vp8(true).build(Instant::now());
        let cand = Candidate::host(self.candidate, "udp").map_err(|_| SfuError::Down)?;
        rtc.add_local_candidate(cand);
        let answer = rtc.sdp_api().accept_offer(offer).map_err(|_| SfuError::BadOffer)?;
        self.tx.try_send(NewClient { room, sid, rtc }).map_err(|_| SfuError::Down)?;
        Ok(answer.to_sdp_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClientId(u64);

#[derive(Debug)]
struct TrackIn {
    origin: ClientId,
    sid: String,
    mid: Mid,
    kind: MediaKind,
}

struct TrackInEntry {
    id: Arc<TrackIn>,
    last_keyframe_request: Option<Instant>,
}

struct TrackOut {
    track_in: Weak<TrackIn>,
    state: TrackOutState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrackOutState {
    ToOpen,
    Negotiating(Mid),
    Open(Mid),
    ToStop(Mid),
    NegotiatingStop(Mid),
}

impl TrackOut {
    fn mid(&self) -> Option<Mid> {
        match self.state {
            TrackOutState::ToOpen => None,
            TrackOutState::Negotiating(m) | TrackOutState::Open(m) | TrackOutState::ToStop(m) | TrackOutState::NegotiatingStop(m) => Some(m),
        }
    }
}

struct Client {
    id: ClientId,
    room: RoomId,
    sid: String,
    rtc: Rtc,
    born: Instant,
    connected: bool,
    pending: Option<SdpPendingOffer>,
    cid: Option<ChannelId>,
    tracks_in: Vec<TrackInEntry>,
    tracks_out: Vec<TrackOut>,
    chosen_rid: Option<Rid>,
}

#[allow(clippy::large_enum_variant)]
enum Propagated {
    Noop,
    Timeout(Instant),
    TrackOpen(ClientId, Weak<TrackIn>),
    MediaData(ClientId, MediaData),
    KeyframeRequest(ClientId, KeyframeRequest, ClientId, Mid),
}

impl Propagated {
    fn client_id(&self) -> Option<ClientId> {
        match self {
            Propagated::TrackOpen(c, _) | Propagated::MediaData(c, _) | Propagated::KeyframeRequest(c, _, _, _) => Some(*c),
            _ => None,
        }
    }
}

/// The forwarding loop: one thread, one UDP socket, every room.
fn run(socket: UdpSocket, candidate: SocketAddr, rx: Receiver<NewClient>, counts: Arc<Mutex<HashMap<RoomId, usize>>>, forwarded: Arc<AtomicU64>) {
    let mut clients: Vec<Client> = vec![];
    let mut queue: VecDeque<Propagated> = VecDeque::new();
    let mut buf = vec![0; 2000];
    let mut next_id = 0u64;
    let mut population = usize::MAX;

    loop {
        // Drop anyone who left, and anyone who never finished connecting.
        clients.retain(|c| c.rtc.is_alive() && (c.connected || c.born.elapsed() < Duration::from_secs(30)));

        loop {
            match rx.try_recv() {
                Ok(n) => {
                    let mut client = Client::new(ClientId(next_id), n);
                    next_id += 1;
                    let room = client.room;
                    for track in clients.iter().filter(|c| c.room == room).flat_map(|c| c.tracks_in.iter()) {
                        client.handle_track_open(Arc::downgrade(&track.id));
                    }
                    clients.push(client);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }

        if clients.len() != population {
            population = clients.len();
            let mut m = HashMap::new();
            for c in &clients {
                *m.entry(c.room).or_insert(0) += 1;
            }
            *counts.lock() = m;
        }

        let mut timeout = Instant::now() + Duration::from_millis(100);
        for client in clients.iter_mut() {
            let t = poll_until_timeout(client, &mut queue, &socket);
            timeout = timeout.min(t);
        }

        if let Some(p) = queue.pop_front() {
            if matches!(p, Propagated::MediaData(..)) {
                forwarded.fetch_add(1, Ordering::Relaxed);
            }
            propagate(&p, &mut clients);
            continue;
        }

        let wait = timeout.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
        let _ = socket.set_read_timeout(Some(wait));

        if let Some(input) = read_socket_input(&socket, candidate, &mut buf)
            && let Some(client) = clients.iter_mut().find(|c| c.rtc.accepts(&input))
        {
            client.handle_input(input);
        }

        let now = Instant::now();
        for client in &mut clients {
            client.handle_input(Input::Timeout(now));
        }
    }
}

fn poll_until_timeout(client: &mut Client, queue: &mut VecDeque<Propagated>, socket: &UdpSocket) -> Instant {
    loop {
        if !client.rtc.is_alive() {
            return Instant::now();
        }
        match client.poll_output(socket) {
            Propagated::Timeout(t) => return t,
            p => queue.push_back(p),
        }
    }
}

fn propagate(p: &Propagated, clients: &mut [Client]) {
    let Some(from) = p.client_id() else { return };
    let Some(room) = clients.iter().find(|c| c.id == from).map(|c| c.room) else { return };
    for client in clients.iter_mut().filter(|c| c.id != from && c.room == room) {
        match p {
            Propagated::TrackOpen(_, track_in) => client.handle_track_open(track_in.clone()),
            Propagated::MediaData(_, data) => client.handle_media_data_out(from, data),
            Propagated::KeyframeRequest(_, req, origin, mid_in) => {
                if *origin == client.id {
                    client.handle_keyframe_request(*req, *mid_in)
                }
            }
            Propagated::Noop | Propagated::Timeout(_) => {}
        }
    }
}

fn read_socket_input<'a>(socket: &UdpSocket, destination: SocketAddr, buf: &'a mut Vec<u8>) -> Option<Input<'a>> {
    buf.resize(2000, 0);
    match socket.recv_from(buf) {
        Ok((n, source)) => {
            buf.truncate(n);
            let contents = buf.as_slice().try_into().ok()?;
            Some(Input::Receive(Instant::now(), Receive { proto: Protocol::Udp, source, destination, contents }))
        }
        Err(e) => {
            // Timeouts are the normal case. Windows also reports a peer's
            // ICMP "port unreachable" here as a reset; neither is fatal.
            if !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::ConnectionReset) {
                tracing::debug!(error = %e, "sfu socket read");
                std::thread::sleep(Duration::from_millis(1));
            }
            None
        }
    }
}

impl Client {
    fn new(id: ClientId, n: NewClient) -> Self {
        Self {
            id,
            room: n.room,
            sid: n.sid,
            rtc: n.rtc,
            born: Instant::now(),
            connected: false,
            pending: None,
            cid: None,
            tracks_in: vec![],
            tracks_out: vec![],
            chosen_rid: None,
        }
    }

    fn handle_input(&mut self, input: Input) {
        if self.rtc.is_alive() && self.rtc.handle_input(input).is_err() {
            self.rtc.disconnect();
        }
    }

    fn poll_output(&mut self, socket: &UdpSocket) -> Propagated {
        if !self.rtc.is_alive() {
            return Propagated::Noop;
        }
        if self.negotiate_if_needed() {
            return Propagated::Noop;
        }
        match self.rtc.poll_output() {
            Ok(output) => self.handle_output(output, socket),
            Err(_) => {
                self.rtc.disconnect();
                Propagated::Noop
            }
        }
    }

    fn handle_output(&mut self, output: Output, socket: &UdpSocket) -> Propagated {
        match output {
            Output::Transmit(t) => {
                let _ = socket.send_to(&t.contents, t.destination);
                Propagated::Noop
            }
            Output::Timeout(t) => Propagated::Timeout(t),
            Output::Event(e) => match e {
                Event::IceConnectionStateChange(v) => {
                    match v {
                        IceConnectionState::Disconnected => self.rtc.disconnect(),
                        IceConnectionState::Connected | IceConnectionState::Completed => self.connected = true,
                        _ => {}
                    }
                    Propagated::Noop
                }
                Event::MediaAdded(e) => self.handle_media_added(e.mid, e.kind),
                Event::MediaData(data) => self.handle_media_data_in(data),
                Event::KeyframeRequest(req) => self.handle_incoming_keyframe_req(req),
                Event::ChannelOpen(cid, _) => {
                    self.cid = Some(cid);
                    Propagated::Noop
                }
                Event::ChannelData(data) => {
                    self.handle_channel_data(data);
                    Propagated::Noop
                }
                _ => Propagated::Noop,
            },
        }
    }

    fn handle_media_added(&mut self, mid: Mid, kind: MediaKind) -> Propagated {
        // Only media this client sends counts as an incoming track; lines the
        // forwarder added towards it show up here as well.
        if self.tracks_out.iter().any(|t| t.mid() == Some(mid)) || self.tracks_in.len() >= 4 {
            return Propagated::Noop;
        }
        let entry = TrackInEntry { id: Arc::new(TrackIn { origin: self.id, sid: self.sid.clone(), mid, kind }), last_keyframe_request: None };
        let weak = Arc::downgrade(&entry.id);
        self.tracks_in.push(entry);
        Propagated::TrackOpen(self.id, weak)
    }

    fn handle_media_data_in(&mut self, data: MediaData) -> Propagated {
        if !data.contiguous {
            self.request_keyframe_throttled(data.mid, data.rid, KeyframeRequestKind::Fir);
        }
        Propagated::MediaData(self.id, data)
    }

    fn request_keyframe_throttled(&mut self, mid: Mid, rid: Option<Rid>, kind: KeyframeRequestKind) {
        let Some(entry) = self.tracks_in.iter_mut().find(|t| t.id.mid == mid) else { return };
        if entry.last_keyframe_request.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
            return;
        }
        let Some(mut writer) = self.rtc.writer(mid) else { return };
        let _ = writer.request_keyframe(rid, kind);
        entry.last_keyframe_request = Some(Instant::now());
    }

    fn handle_incoming_keyframe_req(&self, mut req: KeyframeRequest) -> Propagated {
        let Some(track_out) = self.tracks_out.iter().find(|t| t.mid() == Some(req.mid)) else { return Propagated::Noop };
        let Some(track_in) = track_out.track_in.upgrade() else { return Propagated::Noop };
        req.rid = self.chosen_rid;
        Propagated::KeyframeRequest(self.id, req, track_in.origin, track_in.mid)
    }

    /// Offer the client any tracks that appeared or went away. Offers travel
    /// over the client's data channel.
    fn negotiate_if_needed(&mut self) -> bool {
        if self.cid.is_none() || self.pending.is_some() {
            return false;
        }
        for track in &mut self.tracks_out {
            if let TrackOutState::Open(m) = track.state
                && track.track_in.upgrade().is_none()
            {
                track.state = TrackOutState::ToStop(m);
            }
        }
        // A track whose sender left before it was ever offered is forgotten.
        self.tracks_out.retain(|t| t.state != TrackOutState::ToOpen || t.track_in.upgrade().is_some());

        let mut change = self.rtc.sdp_api();
        for track in &mut self.tracks_out {
            match track.state {
                TrackOutState::ToOpen => {
                    if let Some(track_in) = track.track_in.upgrade() {
                        let mid = change.add_media(track_in.kind, Direction::SendOnly, Some(track_in.sid.clone()), None, None);
                        track.state = TrackOutState::Negotiating(mid);
                    }
                }
                TrackOutState::ToStop(mid) => {
                    change.stop_media(mid);
                    track.state = TrackOutState::NegotiatingStop(mid);
                }
                _ => {}
            }
        }
        if !change.has_changes() {
            return false;
        }
        let Some((offer, pending)) = change.apply() else { return false };
        if !self.send_json(&offer) {
            return false;
        }
        self.pending = Some(pending);
        true
    }

    fn send_json<T: serde::Serialize>(&mut self, v: &T) -> bool {
        let Ok(json) = serde_json::to_vec(v) else { return false };
        let ok = self.cid.and_then(|id| self.rtc.channel(id)).is_some_and(|mut ch| ch.write(false, &json).is_ok());
        if !ok {
            self.rtc.disconnect();
        }
        ok
    }

    fn handle_channel_data(&mut self, d: ChannelData) {
        if d.data.len() > 256 * 1024 {
            self.rtc.disconnect();
        } else if let Ok(offer) = serde_json::from_slice::<SdpOffer>(&d.data) {
            self.handle_offer(offer);
        } else if let Ok(answer) = serde_json::from_slice::<SdpAnswer>(&d.data) {
            self.handle_answer(answer);
        }
    }

    fn handle_offer(&mut self, offer: SdpOffer) {
        let Ok(answer) = self.rtc.sdp_api().accept_offer(offer) else {
            self.rtc.disconnect();
            return;
        };
        // The client's offer wins over one of ours in flight; redo ours after.
        self.pending = None;
        for track in &mut self.tracks_out {
            match track.state {
                TrackOutState::Negotiating(_) => track.state = TrackOutState::ToOpen,
                TrackOutState::NegotiatingStop(m) => track.state = TrackOutState::ToStop(m),
                _ => {}
            }
        }
        self.send_json(&answer);
    }

    fn handle_answer(&mut self, answer: SdpAnswer) {
        let Some(pending) = self.pending.take() else { return };
        if self.rtc.sdp_api().accept_answer(pending, answer).is_err() {
            self.rtc.disconnect();
            return;
        }
        for track in &mut self.tracks_out {
            if let TrackOutState::Negotiating(m) = track.state {
                track.state = TrackOutState::Open(m);
            }
        }
        self.tracks_out.retain(|t| !matches!(t.state, TrackOutState::NegotiatingStop(_)));
    }

    fn handle_track_open(&mut self, track_in: Weak<TrackIn>) {
        self.tracks_out.push(TrackOut { track_in, state: TrackOutState::ToOpen });
    }

    fn handle_media_data_out(&mut self, origin: ClientId, data: &MediaData) {
        let Some(mid) = self
            .tracks_out
            .iter()
            .find(|o| matches!(o.state, TrackOutState::Open(_)) && o.track_in.upgrade().is_some_and(|i| i.origin == origin && i.mid == data.mid))
            .and_then(|o| o.mid())
        else {
            return;
        };
        if data.rid.is_some() && data.rid != Some("h".into()) {
            return;
        }
        if self.chosen_rid != data.rid {
            self.chosen_rid = data.rid;
        }
        let Some(writer) = self.rtc.writer(mid) else { return };
        let Some(pt) = writer.match_params(data.params) else { return };
        if writer.write(pt, data.network_time, data.time, data.data.clone()).is_err() {
            self.rtc.disconnect();
        }
    }

    fn handle_keyframe_request(&mut self, req: KeyframeRequest, mid_in: Mid) {
        if !self.tracks_in.iter().any(|i| i.id.mid == mid_in) {
            return;
        }
        if let Some(mut writer) = self.rtc.writer(mid_in) {
            let _ = writer.request_keyframe(req.rid, req.kind);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_addresses_are_recognised() {
        for a in ["127.0.0.1", "10.1.2.3", "192.168.0.9", "172.16.5.5", "169.254.1.1", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1", "198.18.0.1", "198.19.255.1", "240.0.0.1", "192.0.0.8", "64:ff9b::a00:1", "2002:7f00:1::1", "::127.0.0.1", "::ffff:127.0.0.2"] {
            assert!(is_internal(a.parse().unwrap()), "{a}");
        }
        for a in ["1.1.1.1", "8.8.8.8", "100.128.0.1", "2606:4700::1111", "198.20.0.1"] {
            assert!(!is_internal(a.parse().unwrap()), "{a}");
        }
        // Which public addresses make a LAN relay (one allowed to reach private peers).
        for a in ["127.0.0.1", "192.168.1.5", "10.0.0.2", "fd00::5"] {
            assert!(is_lan(a.parse().unwrap()), "{a}");
        }
        for a in ["203.0.113.5", "198.51.100.1", "8.8.8.8", "240.0.0.1", "2606:4700::1111"] {
            assert!(!is_lan(a.parse().unwrap()), "{a}");
        }
        for a in ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::"] {
            assert!(is_self(a.parse().unwrap()), "{a}");
        }
    }
}
