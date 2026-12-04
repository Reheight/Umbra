//! # umbra-relay
//!
//! A deliberately simple store-and-forward node. It holds **opaque, padded
//! ciphertext** keyed by mailbox IDs that rotate daily. It has no accounts, no
//! user IDs, no contact graph and no keys. Blobs expire after a TTL. Spam
//! control is proof-of-work per write.
//!
//! Anyone can run one, including from the desktop app. Communities list their
//! relays in their ledger (Manage community), and
//! clients write to several relays, so no single relay is essential. The
//! operator gets a takedown endpoint (by envelope ID, given to them by a
//! reporting member) to meet their own legal duties without being able to read
//! anything.

pub mod gateway;
pub mod media;
pub mod stun;

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    body::Bytes,
    extract::{
        ConnectInfo, DefaultBodyLimit, Path, Request, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use futures_util::{SinkExt, StreamExt};
use parking_lot::Mutex;
use rusqlite::{Connection, params};
use tokio::sync::{broadcast, watch};
use umbra_proto::{
    MailboxId, pow,
    relay_api::{
        FetchRequest, FetchResponse, MEDIA_POW_TAG, MEDIA_STAMP_WINDOW_SECS, NODE_MAX_EXITS, NODE_TTL_SECS, NODES_POW_TAG, NodeAnnounce, NodeEntry,
        POW_HEADER, PostResponse, RelayInfo, SfuAnswer, SfuJoin, StoredBlob, WsClientMsg, WsServerMsg,
    },
};

#[derive(Clone, Debug)]
pub struct RelayConfig {
    pub name: String,
    pub db_path: Option<PathBuf>,
    pub pow_bits: u32,
    pub max_blob: usize,
    pub ttl_secs: u64,
    pub max_per_mailbox: usize,
    pub admin_token: Option<String>,
    pub policy_url: String,
    /// Run a TURN/STUN server for calls.
    pub turn: Option<media::TurnConfig>,
    /// Forward media for large calls.
    pub sfu: Option<media::SfuConfig>,
    /// Total blob storage; the oldest blobs are dropped to make room. 0 = no cap.
    pub max_total_bytes: u64,
    /// Keep a directory of hop-network nodes (in memory only).
    pub nodes: bool,
    /// Carry attachment chunks. When false, blobs over
    /// [`umbra_proto::relay_api::SMALL_BLOB`] are refused: messages, joins
    /// and calls still work, files do not.
    pub files: bool,
    /// Reverse proxies (Caddy, Traefik, a load balancer) whose
    /// `X-Forwarded-For` is believed. Empty = the header is ignored and the
    /// caller is whoever opened the connection.
    pub trusted_proxies: Vec<Cidr>,
}

/// An address range such as `10.0.0.0/8` or `fd00::/8`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    bits: u8,
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.bits)).unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(self.bits)).unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

impl std::str::FromStr for Cidr {
    type Err = String;
    /// `10.0.0.0/8`, `fd00::/8`, or a bare address (a single host).
    fn from_str(s: &str) -> Result<Self, String> {
        let (ip, bits) = match s.trim().split_once('/') {
            Some((ip, bits)) => (ip, Some(bits)),
            None => (s.trim(), None),
        };
        let net: IpAddr = ip.parse().map_err(|_| format!("{s:?} is not an address or range"))?;
        let net = net.to_canonical();
        let max = if net.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            Some(b) => b.parse::<u8>().ok().filter(|b| *b <= max).ok_or_else(|| format!("{s:?}: prefix length must be 0-{max}"))?,
            None => max,
        };
        Ok(Self { net, bits })
    }
}

/// The address of whoever is calling. `peer` is the connection's own source.
/// Only when that is a trusted proxy is `X-Forwarded-For` read, right to
/// left, skipping further trusted proxies: the first address that is not one
/// is the client. Entries to its left were written by the client itself and
/// are never believed.
pub fn client_ip(trusted: &[Cidr], peer: Option<IpAddr>, headers: &HeaderMap) -> Option<IpAddr> {
    let peer = peer?.to_canonical();
    let is_trusted = |ip: IpAddr| trusted.iter().any(|c| c.contains(ip));
    if !is_trusted(peer) {
        return Some(peer);
    }
    let mut client = peer;
    for value in headers.get_all("x-forwarded-for").iter().rev() {
        let Ok(value) = value.to_str() else { return Some(client) };
        for hop in value.rsplit(',') {
            let Ok(ip) = hop.trim().parse::<IpAddr>() else { return Some(client) };
            client = ip.to_canonical();
            if !is_trusted(client) {
                return Some(client);
            }
        }
    }
    Some(client)
}

impl RelayConfig {
    /// The largest blob this relay accepts.
    pub fn blob_cap(&self) -> usize {
        if self.files { self.max_blob } else { self.max_blob.min(umbra_proto::relay_api::SMALL_BLOB) }
    }
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            name: "umbra-relay".into(),
            db_path: None,
            pow_bits: 14,
            max_blob: 2 * 1024 * 1024 + 4096,
            ttl_secs: 14 * 86_400,
            max_per_mailbox: 20_000,
            admin_token: None,
            policy_url: String::new(),
            turn: None,
            sfu: None,
            max_total_bytes: 0,
            nodes: true,
            files: true,
            trusted_proxies: Vec::new(),
        }
    }
}

/// A snapshot of what the relay is doing, for an operator's dashboard.
#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayStats {
    pub blobs: u64,
    pub bytes: u64,
    pub max_bytes: u64,
    pub ws_clients: u64,
    pub posts: u64,
    pub fetches: u64,
    pub rejected_pow: u64,
    pub takedowns: u64,
    pub expired: u64,
    pub evicted: u64,
    pub turn_credentials: u64,
    pub sfu_joins: u64,
    pub sfu_clients: u64,
    pub turn_port: Option<u16>,
    pub sfu_addr: Option<String>,
}

#[derive(Default)]
struct Metrics {
    posts: AtomicU64,
    fetches: AtomicU64,
    rejected_pow: AtomicU64,
    ws_clients: AtomicU64,
    takedowns: AtomicU64,
    expired: AtomicU64,
    turn_creds: AtomicU64,
    sfu_joins: AtomicU64,
    evicted: AtomicU64,
}

pub struct Relay {
    cfg: RelayConfig,
    db: Mutex<Connection>,
    tx: broadcast::Sender<Arc<StoredBlob>>,
    metrics: Metrics,
    turn: OnceLock<media::Turn>,
    sfu: OnceLock<media::Sfu>,
    /// Bytes of blob data stored (kept in step with the table).
    bytes: AtomicU64,
    /// Flipped once to end WebSocket sessions, so a graceful stop can finish.
    stop: watch::Sender<bool>,
    /// Hop-network nodes by address, with when each listing runs out. Never
    /// written to disk: the list is rebuilt by the nodes within minutes.
    nodes: Mutex<HashMap<String, (NodeEntry, u64)>>,
    /// TURN credential requests already answered, with their timestamps,
    /// for as long as such a request is fresh: one solved stamp buys one
    /// set of credentials.
    turn_stamps: Mutex<HashMap<[u8; 16], u64>>,
    /// This relay's id, which every proof of work it takes is bound to.
    /// Kept in the database, so it survives restarts.
    pow_id: [u8; 32],
    /// Proof-of-work stamps already taken, with their minute, for as long
    /// as they are within the window: a stamp is good once.
    pow_seen: Mutex<HashMap<[u8; 32], u64>>,
}

/// Most proof-of-work stamps remembered at once. Each cost a solve, and
/// leaves after at most twice the window. Past this, writes wait for room.
const MAX_POW_STAMPS: usize = 250_000;

/// Most TURN credential stamps remembered at once (each is fresh for
/// `MEDIA_STAMP_WINDOW_SECS`). Past this, requests wait for room.
const MAX_TURN_STAMPS: usize = 100_000;

/// Most nodes listed at once, and most handed out in one answer.
const MAX_NODES: usize = 5000;
const MAX_NODES_LISTED: usize = 2000;
/// Blob bytes in one fetch answer. Past it the answer stops early with
/// `more` set, so one request cannot make the relay build (and hold the
/// database for) gigabytes.
pub const FETCH_BUDGET: usize = 16 * 1024 * 1024;

/// The IP address in a node address, which must be `tcp://<ip>:<port>`.
fn node_ip(addr: &str) -> Option<IpAddr> {
    let sock: SocketAddr = addr.strip_prefix("tcp://")?.parse().ok()?;
    (sock.port() != 0).then(|| sock.ip().to_canonical())
}

/// Loopback, private and link-local addresses: callers that did not come in
/// through the router.
fn on_own_network(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local() || (v.octets()[0] == 100 && (64..128).contains(&v.octets()[1])),
        IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
    }
}

pub type Shared = Arc<Relay>;

/// [`Relay::store`] refused a blob the operator took down.
#[derive(Debug, thiserror::Error)]
#[error("this blob was taken down")]
pub struct TakenDown;

impl Relay {
    pub fn new(cfg: RelayConfig) -> anyhow::Result<Shared> {
        let conn = match &cfg.db_path {
            Some(p) => Connection::open(p)?,
            None => Connection::open_in_memory()?,
        };
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS blobs (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                mailbox BLOB NOT NULL, env_id BLOB NOT NULL UNIQUE,
                ts INTEGER NOT NULL, blob BLOB NOT NULL);
             CREATE INDEX IF NOT EXISTS blobs_mb ON blobs (mailbox, seq);
             CREATE INDEX IF NOT EXISTS blobs_ts ON blobs (ts);
             CREATE TABLE IF NOT EXISTS taken_down (env_id BLOB PRIMARY KEY);
             CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);",
        )?;
        conn.execute("INSERT OR IGNORE INTO meta (k, v) VALUES ('pow_id', ?1)", params![umbra_crypto::random_bytes::<32>().to_vec()])?;
        let pow_id: Vec<u8> = conn.query_row("SELECT v FROM meta WHERE k = 'pow_id'", [], |r| r.get(0))?;
        let pow_id: [u8; 32] = pow_id.try_into().map_err(|_| anyhow::anyhow!("bad pow_id in the relay database"))?;
        let (tx, _) = broadcast::channel(4096);
        let bytes: i64 = conn.query_row("SELECT COALESCE(SUM(length(blob)), 0) FROM blobs", [], |r| r.get(0))?;
        let (stop, _) = watch::channel(false);
        Ok(Arc::new(Self {
            cfg,
            db: Mutex::new(conn),
            tx,
            metrics: Metrics::default(),
            turn: OnceLock::new(),
            sfu: OnceLock::new(),
            bytes: AtomicU64::new(bytes as u64),
            stop,
            nodes: Mutex::new(HashMap::new()),
            turn_stamps: Mutex::new(HashMap::new()),
            pow_id,
            pow_seen: Mutex::new(HashMap::new()),
        }))
    }

    pub fn config(&self) -> &RelayConfig {
        &self.cfg
    }

    /// The id proof of work for this relay is bound to (`pow_id` in
    /// `/v1/info`).
    pub fn pow_id(&self) -> [u8; 32] {
        self.pow_id
    }

    /// End live connections and stop the TURN server. The forwarder thread
    /// ends when the relay is dropped.
    pub async fn shutdown(&self) {
        let _ = self.stop.send(true);
        if let Some(t) = self.turn.get() {
            t.close().await;
        }
    }

    /// Resolves once `shutdown` was called.
    pub async fn stopped(&self) {
        let mut rx = self.stop.subscribe();
        let _ = rx.wait_for(|v| *v).await;
    }

    fn recount(&self, db: &Connection) {
        let n: i64 = db.query_row("SELECT COALESCE(SUM(length(blob)), 0) FROM blobs", [], |r| r.get(0)).unwrap_or(0);
        self.bytes.store(n as u64, Ordering::Relaxed);
    }

    pub fn stats(&self) -> RelayStats {
        let m = &self.metrics;
        let blobs: i64 = self.db.lock().query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get(0)).unwrap_or(0);
        RelayStats {
            blobs: blobs as u64,
            bytes: self.bytes.load(Ordering::Relaxed),
            max_bytes: self.cfg.max_total_bytes,
            ws_clients: m.ws_clients.load(Ordering::Relaxed),
            posts: m.posts.load(Ordering::Relaxed),
            fetches: m.fetches.load(Ordering::Relaxed),
            rejected_pow: m.rejected_pow.load(Ordering::Relaxed),
            takedowns: m.takedowns.load(Ordering::Relaxed),
            expired: m.expired.load(Ordering::Relaxed),
            evicted: m.evicted.load(Ordering::Relaxed),
            turn_credentials: m.turn_creds.load(Ordering::Relaxed),
            sfu_joins: m.sfu_joins.load(Ordering::Relaxed),
            sfu_clients: self.sfu.get().map_or(0, |s| s.clients() as u64),
            turn_port: self.turn_port(),
            sfu_addr: self.sfu_addr().map(|a| a.to_string()),
        }
    }

    /// Start the TURN server and the forwarder if they are configured. Until
    /// this is called the media endpoints answer "not found".
    pub async fn start_media(&self) -> anyhow::Result<()> {
        if let Some(cfg) = &self.cfg.turn
            && self.turn.get().is_none()
        {
            let t = media::Turn::start(cfg).await?;
            tracing::info!(port = t.port(), public_ip = %cfg.public_ip, "turn server listening");
            let _ = self.turn.set(t);
        }
        if let Some(cfg) = &self.cfg.sfu
            && self.sfu.get().is_none()
        {
            let s = media::Sfu::start(cfg)?;
            tracing::info!(addr = %s.addr(), "media forwarder listening");
            let _ = self.sfu.set(s);
        }
        Ok(())
    }

    /// UDP port of the running TURN server.
    pub fn turn_port(&self) -> Option<u16> {
        self.turn.get().map(|t| t.port())
    }

    /// UDP address the forwarder tells clients to send media to.
    pub fn sfu_addr(&self) -> Option<std::net::SocketAddr> {
        self.sfu.get().map(|s| s.addr())
    }

    fn now() -> i64 {
        umbra_proto::now_ms() as i64 / 1000
    }

    /// Store a blob. Returns `(seq, inserted)`. Duplicates return the existing seq.
    pub fn store(&self, mailbox: MailboxId, blob: Vec<u8>) -> anyhow::Result<(u64, bool)> {
        let env_id = umbra_crypto::hash(&[&mailbox, &blob]);
        let db = self.db.lock();
        if let Ok(seq) = db.query_row("SELECT seq FROM blobs WHERE env_id=?1", params![env_id.to_vec()], |r| r.get::<_, i64>(0)) {
            return Ok((seq as u64, false));
        }
        if db.query_row("SELECT 1 FROM taken_down WHERE env_id=?1", params![env_id.to_vec()], |_| Ok(())).is_ok() {
            return Err(TakenDown.into());
        }
        let cap = self.cfg.max_total_bytes;
        if cap > 0 && blob.len() as u64 > cap {
            anyhow::bail!("blob larger than the storage cap");
        }
        // Make room under the storage cap: the oldest blobs go first.
        if cap > 0 && self.bytes.load(Ordering::Relaxed) + blob.len() as u64 > cap {
            while self.bytes.load(Ordering::Relaxed) + blob.len() as u64 > cap {
                let n = db.execute("DELETE FROM blobs WHERE seq IN (SELECT seq FROM blobs ORDER BY seq LIMIT 64)", [])?;
                self.metrics.evicted.fetch_add(n as u64, Ordering::Relaxed);
                self.recount(&db);
                if n == 0 {
                    break;
                }
            }
        }
        db.execute(
            "INSERT INTO blobs (mailbox, env_id, ts, blob) VALUES (?1, ?2, ?3, ?4)",
            params![mailbox.to_vec(), env_id.to_vec(), Self::now(), &blob],
        )?;
        let seq = db.last_insert_rowid() as u64;
        self.bytes.fetch_add(blob.len() as u64, Ordering::Relaxed);
        // Enforce per-mailbox quota by evicting oldest
        let n = db.execute(
            "DELETE FROM blobs WHERE mailbox=?1 AND seq NOT IN
               (SELECT seq FROM blobs WHERE mailbox=?1 ORDER BY seq DESC LIMIT ?2)",
            params![mailbox.to_vec(), self.cfg.max_per_mailbox as i64],
        )?;
        if n > 0 {
            self.recount(&db);
        }
        drop(db);
        let _ = self.tx.send(Arc::new(StoredBlob { mailbox, seq, blob }));
        Ok((seq, true))
    }

    pub fn fetch(&self, req: &FetchRequest) -> anyhow::Result<FetchResponse> {
        let limit = req.limit.clamp(1, 2000) as usize;
        let db = self.db.lock();
        // Blobs past their time are gone, whether or not gc has run yet.
        let cutoff = Self::now() - self.cfg.ttl_secs as i64;
        let mut st = db.prepare_cached("SELECT seq, blob FROM blobs WHERE mailbox=?1 AND seq>?2 AND ts>=?4 ORDER BY seq LIMIT ?3")?;
        let mut blobs = Vec::new();
        let mut bytes = 0usize;
        let mut more = false;
        'wants: for (mb, after) in req.wants.iter().take(512) {
            let remaining = limit.saturating_sub(blobs.len());
            if remaining == 0 {
                more = true;
                break;
            }
            let rows = st.query_map(params![mb.to_vec(), *after as i64, remaining as i64 + 1, cutoff], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?))
            })?;
            let mut n = 0;
            for row in rows {
                let (seq, blob) = row?;
                n += 1;
                if n > remaining {
                    more = true;
                    break;
                }
                // One answer carries at most FETCH_BUDGET bytes (but always
                // at least one blob); the client asks again for the rest.
                if !blobs.is_empty() && bytes + blob.len() > FETCH_BUDGET {
                    more = true;
                    break 'wants;
                }
                bytes += blob.len();
                blobs.push(StoredBlob { mailbox: *mb, seq, blob });
            }
        }
        Ok(FetchResponse { blobs, more })
    }

    /// Delete a blob and refuse it from now on: the same envelope posted
    /// again is not stored. Returns whether a stored blob was deleted.
    pub fn takedown(&self, env_id: &[u8; 32]) -> anyhow::Result<bool> {
        let db = self.db.lock();
        db.execute("INSERT OR IGNORE INTO taken_down (env_id) VALUES (?1)", params![env_id.to_vec()])?;
        let n = db.execute("DELETE FROM blobs WHERE env_id=?1", params![env_id.to_vec()])?;
        if n > 0 {
            self.metrics.takedowns.fetch_add(1, Ordering::Relaxed);
            self.recount(&db);
        }
        Ok(n > 0)
    }

    pub fn gc(&self) -> anyhow::Result<usize> {
        let cutoff = Self::now() - self.cfg.ttl_secs as i64;
        let db = self.db.lock();
        let n = db.execute("DELETE FROM blobs WHERE ts < ?1", params![cutoff])?;
        if n > 0 {
            self.recount(&db);
        }
        self.metrics.expired.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

pub fn router(relay: Shared) -> Router {
    let max = relay.cfg.blob_cap();
    Router::new()
        .route("/v1/info", get(info))
        .route("/v1/ip", get(caller_ip))
        .route("/v1/mbox/{mailbox}", post(post_blob))
        .route("/v1/fetch", post(fetch))
        .route("/v1/ws", get(ws))
        .route("/v1/turn", post(turn_creds))
        .route("/v1/sfu/{room}", post(sfu_join))
        .route("/v1/nodes", get(list_nodes).post(announce_node))
        .route("/v1/admin/blob/{env_id}", delete(takedown))
        .route("/metrics", get(metrics))
        .layer(DefaultBodyLimit::max(max + 1024))
        .with_state(relay)
}

/// Serve the relay on `listener` until `Relay::shutdown` is called. Records
/// callers' addresses for `/v1/ip` (never stored).
pub async fn serve(listener: tokio::net::TcpListener, relay: Shared) -> std::io::Result<()> {
    serve_with(listener, relay, false).await
}

/// [`serve`], with the [`gateway`] to plain-http relays when `gateway`.
pub async fn serve_with(listener: tokio::net::TcpListener, relay: Shared, gateway: bool) -> std::io::Result<()> {
    let r2 = relay.clone();
    let mut app = router(relay);
    if gateway {
        app = app.merge(gateway::router());
    }
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async move { r2.stopped().await })
        .await
}

/// Spawn periodic TTL garbage collection. Abort the handle to stop it.
pub fn spawn_gc(relay: Shared) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_secs(60));
        loop {
            iv.tick().await;
            match relay.gc() {
                Ok(n) if n > 0 => tracing::info!(expired = n, "gc"),
                Err(e) => tracing::warn!(error = %e, "gc failed"),
                _ => {}
            }
        }
    })
}

fn parse32(s: &str) -> Option<[u8; 32]> {
    hex::decode(s).ok()?.try_into().ok()
}

fn bin<T: serde::Serialize>(v: &T) -> Response {
    ([(header::CONTENT_TYPE, "application/octet-stream")], postcard::to_stdvec(v).unwrap_or_default()).into_response()
}

async fn info(State(r): State<Shared>) -> impl IntoResponse {
    axum::Json(RelayInfo {
        name: r.cfg.name.clone(),
        version: env!("CARGO_PKG_VERSION").into(),
        pow_bits: r.cfg.pow_bits,
        pow_version: pow::VERSION,
        pow_id: hex::encode(r.pow_id),
        time: Relay::now() as u64,
        max_blob: r.cfg.blob_cap(),
        ttl_secs: r.cfg.ttl_secs,
        policy_url: r.cfg.policy_url.clone(),
        turn: r.turn.get().is_some(),
        sfu: r.sfu.get().is_some(),
        nodes: r.cfg.nodes,
        files: r.cfg.files,
        max_per_mailbox: r.cfg.max_per_mailbox as u64,
        max_total_bytes: r.cfg.max_total_bytes,
    })
}

/// The caller's address as this relay sees it, so someone setting up a relay
/// at home can learn their public IP. Needs the server to be started with
/// `into_make_service_with_connect_info::<SocketAddr>()`.
async fn caller_ip(State(r): State<Shared>, headers: HeaderMap, req: Request) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    match client_ip(&r.cfg.trusted_proxies, peer, &headers) {
        Some(ip) => axum::Json(serde_json::json!({ "ip": ip.to_string() })).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn post_blob(State(r): State<Shared>, Path(mb): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(mailbox) = parse32(&mb) else { return (StatusCode::BAD_REQUEST, "bad mailbox").into_response() };
    if body.len() > r.cfg.blob_cap() {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    if let Err(refused) = check_pow(&r, &headers, mailbox, &body).await {
        return refused;
    }
    let rr = r.clone();
    match tokio::task::spawn_blocking(move || rr.store(mailbox, body.to_vec())).await {
        Ok(Ok((seq, _))) => {
            r.metrics.posts.fetch_add(1, Ordering::Relaxed);
            bin(&PostResponse { seq })
        }
        Ok(Err(e)) if e.is::<TakenDown>() => (StatusCode::GONE, "taken down").into_response(),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Check the proof of work on a write: a stamp for this tag, this relay and
/// this body, at the bits the body's size needs, within the time window, and
/// not seen before. The error is the answer to send.
async fn check_pow(r: &Shared, headers: &HeaderMap, tag: [u8; 32], body: &Bytes) -> Result<(), Response> {
    let refuse = |why: &'static str| {
        r.metrics.rejected_pow.fetch_add(1, Ordering::Relaxed);
        Err((StatusCode::PRECONDITION_REQUIRED, why).into_response())
    };
    let Some(stamp) = headers.get(POW_HEADER).and_then(|v| v.to_str().ok()).and_then(pow::Stamp::parse) else {
        return refuse("proof of work required (version 2: <minute>:<nonce>, see /v1/info)");
    };
    let now = pow::minute_now(0);
    if !stamp.fresh(now) {
        return refuse("proof of work made for another time; check the clock against /v1/info");
    }
    let (body, bits, relay) = (body.clone(), pow::required_bits(r.cfg.pow_bits, body.len()), r.pow_id);
    let checked = tokio::task::spawn_blocking(move || {
        let bh = pow::body_hash(&body);
        (pow::leading_zero_bits(&pow::work(&tag, &relay, stamp.minute, &bh, stamp.nonce)) >= bits).then_some(bh)
    });
    let Some(bh) = checked.await.ok().flatten() else { return refuse("proof of work required") };
    let mut seen = r.pow_seen.lock();
    if seen.len() >= MAX_POW_STAMPS / 2 {
        seen.retain(|_, m| m.abs_diff(now) <= pow::WINDOW_MINUTES);
    }
    if seen.len() >= MAX_POW_STAMPS {
        return Err(StatusCode::SERVICE_UNAVAILABLE.into_response());
    }
    if seen.insert(stamp.replay_key(&tag, &bh), stamp.minute).is_some() {
        r.metrics.rejected_pow.fetch_add(1, Ordering::Relaxed);
        return Err((StatusCode::CONFLICT, "proof of work already used").into_response());
    }
    Ok(())
}

/// Whether `caller` may list (or unlist) a node at `ip`.
///
/// * Never loopback (except by a caller on this same machine, which is
///   several clients on one computer or a test), unspecified, link-local
///   (169.254.169.254 among them), multicast or reserved addresses.
/// * A node lists the address it calls from.
/// * A caller on the relay's own network (the computer hosting it, or one
///   beside it, or a reverse proxy in front) reaches the relay without
///   passing the router, so may list a public address instead: the router's,
///   which is where others will reach it. Never another private address,
///   which would point every client at a machine on the relay's network.
///
/// Every listing is then checked by connecting to it.
fn may_list(caller: Option<IpAddr>, ip: IpAddr) -> Result<(), &'static str> {
    let ip = ip.to_canonical();
    let caller = caller.map(|c| c.to_canonical());
    let never = match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_unspecified() || v.is_link_local() || v.is_multicast() || v.is_broadcast() || o[0] == 0 || o[0] >= 240
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            v.is_unspecified() || v.is_multicast() || (s[0] & 0xffc0) == 0xfe80 || (s[..6].iter().all(|x| *x == 0) && !v.is_loopback())
        }
    };
    if never {
        return Err("that address cannot be listed");
    }
    if ip.is_loopback() {
        return if caller.is_some_and(|c| c.is_loopback()) { Ok(()) } else { Err("a loopback address cannot be listed") };
    }
    match caller {
        Some(c) if c == ip => Ok(()),
        Some(c) if on_own_network(c) && public(ip) => Ok(()),
        Some(_) => Err("a node can only list its own address"),
        // No caller address (embedded without connection info): only public
        // addresses, and only those that answer.
        None if public(ip) => Ok(()),
        None => Err("a node can only list its own address"),
    }
}

/// An address on the public internet: not private, shared, loopback,
/// link-local, documentation or otherwise reserved.
fn public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(on_own_network(ip)
                || v.is_unspecified()
                || v.is_multicast()
                || v.is_broadcast()
                || v.is_documentation()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] & 0xfe) == 18))
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            !(on_own_network(ip)
                || v.is_multicast()
                || s[..6].iter().all(|x| *x == 0)
                || (s[0] == 0x2001 && s[1] == 0xdb8)
                || (s[0] == 0x64 && s[1] == 0xff9b)
                || s[0] == 0x2002)
        }
    }
}

/// List a hop-network node, renew its listing, or take it off.
///
/// A listing costs proof of work and lasts ten minutes. A node may only list
/// the address it is calling from (see [`may_list`] for a relay's own
/// network), so nobody can list someone else's machine or fill the list with
/// addresses they do not hold, and the relay checks the node answers there.
async fn announce_node(State(r): State<Shared>, headers: HeaderMap, req: Request) -> Response {
    if !r.cfg.nodes {
        return StatusCode::NOT_FOUND.into_response();
    }
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    let caller = client_ip(&r.cfg.trusted_proxies, peer, &headers);
    let Ok(body) = axum::body::to_bytes(req.into_body(), 8 * 1024).await else { return StatusCode::PAYLOAD_TOO_LARGE.into_response() };
    let Ok(a) = postcard::from_bytes::<NodeAnnounce>(&body) else { return StatusCode::BAD_REQUEST.into_response() };
    let Some(ip) = node_ip(&a.node.addr) else { return (StatusCode::BAD_REQUEST, "address must be tcp://<ip>:<port>").into_response() };
    if a.node.onion.len() != 1216 || a.node.exits.len() > NODE_MAX_EXITS || a.node.addr.len() > 96 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !fresh(a.ts) {
        return (StatusCode::BAD_REQUEST, "clock too far off").into_response();
    }
    if let Err(why) = may_list(caller, ip) {
        return (StatusCode::FORBIDDEN, why).into_response();
    }
    if let Err(refused) = check_pow(&r, &headers, NODES_POW_TAG, &body).await {
        return refused;
    }
    // A node nobody can reach (behind a router that does not forward the
    // port) would break every circuit that picks it: check before listing,
    // whoever is asking.
    if !a.leave
        && let Some(Ok(sock)) = a.node.addr.strip_prefix("tcp://").map(str::parse::<SocketAddr>)
        && !matches!(
            tokio::time::timeout(Duration::from_secs(4), tokio::net::TcpStream::connect(SocketAddr::new(ip, sock.port()))).await,
            Ok(Ok(_))
        )
    {
        return (StatusCode::UNPROCESSABLE_ENTITY, "this node cannot be reached from outside").into_response();
    }
    let now = Relay::now() as u64;
    let mut nodes = r.nodes.lock();
    nodes.retain(|_, (_, until)| *until > now);
    if a.leave {
        nodes.remove(&a.node.addr);
    } else {
        if nodes.len() >= MAX_NODES && !nodes.contains_key(&a.node.addr) {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        nodes.insert(a.node.addr.clone(), (a.node, now + NODE_TTL_SECS));
    }
    StatusCode::NO_CONTENT.into_response()
}

/// The nodes currently listed (a random part of them, if there are many).
async fn list_nodes(State(r): State<Shared>) -> Response {
    if !r.cfg.nodes {
        return StatusCode::NOT_FOUND.into_response();
    }
    let now = Relay::now() as u64;
    // HashMap order is already arbitrary per process; good enough to keep
    // any one node from always being left out.
    let list: Vec<NodeEntry> = r.nodes.lock().values().filter(|(_, until)| *until > now).map(|(n, _)| n.clone()).take(MAX_NODES_LISTED).collect();
    bin(&list)
}

fn fresh(ts: u64) -> bool {
    (Relay::now() as u64).abs_diff(ts) <= MEDIA_STAMP_WINDOW_SECS
}

/// Hand out time-limited TURN credentials to anyone who did the work.
async fn turn_creds(State(r): State<Shared>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(turn) = r.turn.get() else { return StatusCode::NOT_FOUND.into_response() };
    let Some(ts) = body.get(..8).filter(|_| body.len() == 16).map(|b| u64::from_be_bytes(b.try_into().unwrap_or_default())) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !fresh(ts) {
        return (StatusCode::BAD_REQUEST, "clock too far off").into_response();
    }
    if let Err(refused) = check_pow(&r, &headers, MEDIA_POW_TAG, &body).await {
        return refused;
    }
    // The same solved stamp, sent again within its window, is refused.
    {
        let mut seen = r.turn_stamps.lock();
        let now = Relay::now() as u64;
        if seen.len() >= MAX_TURN_STAMPS / 2 {
            seen.retain(|_, t| now.abs_diff(*t) <= MEDIA_STAMP_WINDOW_SECS);
        }
        if seen.len() >= MAX_TURN_STAMPS {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        let key: [u8; 16] = body[..16].try_into().unwrap_or_default();
        if seen.insert(key, ts).is_some() {
            return (StatusCode::CONFLICT, "request already answered").into_response();
        }
    }
    match turn.credentials() {
        Ok(c) => {
            r.metrics.turn_creds.fetch_add(1, Ordering::Relaxed);
            axum::Json(c).into_response()
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Join a forwarding room with an SDP offer; the answer comes back.
async fn sfu_join(State(r): State<Shared>, Path(room): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(sfu) = r.sfu.get() else { return StatusCode::NOT_FOUND.into_response() };
    let Some(room) = parse32(&room) else { return (StatusCode::BAD_REQUEST, "bad room").into_response() };
    if body.len() > 64 * 1024 {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(req) = serde_json::from_slice::<SfuJoin>(&body) else { return StatusCode::BAD_REQUEST.into_response() };
    if !fresh(req.ts) || req.sid.is_empty() || req.sid.len() > 64 || !req.sid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if let Err(refused) = check_pow(&r, &headers, MEDIA_POW_TAG, &body).await {
        return refused;
    }
    match sfu.join(room, req.sid, &req.offer) {
        Ok(answer) => {
            r.metrics.sfu_joins.fetch_add(1, Ordering::Relaxed);
            axum::Json(SfuAnswer { answer }).into_response()
        }
        Err(media::SfuError::BadOffer) => (StatusCode::BAD_REQUEST, "bad offer").into_response(),
        Err(media::SfuError::Full) => (StatusCode::SERVICE_UNAVAILABLE, "room is full").into_response(),
        Err(media::SfuError::Down) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn fetch(State(r): State<Shared>, body: Bytes) -> Response {
    let Ok(req) = postcard::from_bytes::<FetchRequest>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    r.metrics.fetches.fetch_add(1, Ordering::Relaxed);
    let rr = r.clone();
    match tokio::task::spawn_blocking(move || rr.fetch(&req)).await {
        Ok(Ok(resp)) => bin(&resp),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn takedown(State(r): State<Shared>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    // A blank token (an empty flag or config field) is no token: takedown
    // stays off rather than open to "Bearer ".
    let Some(token) = r.cfg.admin_token.as_deref().filter(|t| !t.trim().is_empty()) else { return StatusCode::NOT_FOUND.into_response() };
    let given = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    use subtle::ConstantTimeEq;
    if given.len() != token.len() || !bool::from(given.as_bytes().ct_eq(token.as_bytes())) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(env_id) = parse32(&id) else { return StatusCode::BAD_REQUEST.into_response() };
    match r.takedown(&env_id) {
        Ok(true) => {
            tracing::info!(env_id = %id, "takedown");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn metrics(State(r): State<Shared>) -> String {
    let m = &r.metrics;
    let blobs: i64 = r.db.lock().query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get(0)).unwrap_or(0);
    format!(
        "umbra_relay_posts_total {}\numbra_relay_fetches_total {}\numbra_relay_pow_rejected_total {}\n\
         umbra_relay_ws_clients {}\numbra_relay_takedowns_total {}\numbra_relay_expired_total {}\numbra_relay_blobs {}\n\
         umbra_relay_turn_credentials_total {}\numbra_relay_sfu_joins_total {}\numbra_relay_sfu_clients {}\numbra_relay_sfu_frames_total {}\n",
        m.posts.load(Ordering::Relaxed),
        m.fetches.load(Ordering::Relaxed),
        m.rejected_pow.load(Ordering::Relaxed),
        m.ws_clients.load(Ordering::Relaxed),
        m.takedowns.load(Ordering::Relaxed),
        m.expired.load(Ordering::Relaxed),
        blobs,
        m.turn_creds.load(Ordering::Relaxed),
        m.sfu_joins.load(Ordering::Relaxed),
        r.sfu.get().map_or(0, |s| s.clients()),
        r.sfu.get().map_or(0, |s| s.forwarded.load(Ordering::Relaxed)),
    )
}

/// Live connections at once. Each holds a place in the stream of new blobs.
pub const MAX_WS_SESSIONS: u64 = 10_000;
/// How long one message to a live connection may take. A client that reads
/// slower than this is cut off (it catches up with /v1/fetch): otherwise it
/// would hold every blob posted meanwhile in memory.
pub const WS_SEND_TIMEOUT: Duration = Duration::from_secs(10);

async fn ws(State(r): State<Shared>, up: WebSocketUpgrade) -> Response {
    if r.metrics.ws_clients.load(Ordering::Relaxed) >= MAX_WS_SESSIONS {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    up.max_message_size(64 * 1024).on_upgrade(move |sock| ws_session(r, sock))
}

/// Send one message, or give up on a client that does not take it in time.
async fn ws_send<S: futures_util::Sink<Message> + Unpin>(sink: &mut S, msg: &WsServerMsg) -> bool {
    let out = postcard::to_stdvec(msg).unwrap_or_default();
    matches!(tokio::time::timeout(WS_SEND_TIMEOUT, sink.send(Message::Binary(out.into()))).await, Ok(Ok(())))
}

async fn ws_session(r: Shared, sock: WebSocket) {
    r.metrics.ws_clients.fetch_add(1, Ordering::Relaxed);
    let (mut sink, mut stream) = sock.split();
    let mut rx = r.tx.subscribe();
    let mut stop = r.stop.subscribe();
    let mut subs: HashSet<MailboxId> = HashSet::new();
    loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            _ = stop.changed() => break,
            msg = stream.next() => {
                let Some(Ok(msg)) = msg else { break };
                let Message::Binary(b) = msg else {
                    if matches!(msg, Message::Close(_)) { break; }
                    continue;
                };
                match postcard::from_bytes::<WsClientMsg>(&b) {
                    Ok(WsClientMsg::Subscribe(m)) => {
                        for x in m.into_iter().take(4096) { if subs.len() < 4096 { subs.insert(x); } }
                    }
                    Ok(WsClientMsg::Unsubscribe(m)) => { for x in m { subs.remove(&x); } }
                    Ok(WsClientMsg::Ping(n)) => {
                        if !ws_send(&mut sink, &WsServerMsg::Pong(n)).await { break; }
                    }
                    Err(_) => break,
                }
            }
            blob = rx.recv() => {
                match blob {
                    Ok(b) if subs.contains(&b.mailbox) => {
                        if !ws_send(&mut sink, &WsServerMsg::Blob((*b).clone())).await { break; }
                    }
                    Ok(_) => {}
                    // Slow consumer: it will catch up via /v1/fetch using its cursors.
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => break,
                }
            }
        }
    }
    r.metrics.ws_clients.fetch_sub(1, Ordering::Relaxed);
}

/// Cap the media libraries' logging at warnings, whatever `RUST_LOG` asks
/// for. Their debug output names the socket address of every caller, and a
/// relay must not be one environment variable away from keeping that.
pub fn quiet_media_logs(filter: tracing_subscriber::EnvFilter) -> tracing_subscriber::EnvFilter {
    ["turn", "stun", "str0m", "str0m_proto", "webrtc_util", "webrtc"]
        .into_iter()
        .fold(filter, |f, target| f.add_directive(format!("{target}=warn").parse().expect("valid directive")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn xff(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append("x-forwarded-for", v.parse().unwrap());
        }
        h
    }

    #[test]
    fn cidr_ranges() {
        let docker: Cidr = "172.16.0.0/12".parse().unwrap();
        assert!(docker.contains(ip("172.18.0.5")));
        assert!(docker.contains(ip("::ffff:172.18.0.5")), "v4-mapped addresses are the v4 address");
        assert!(!docker.contains(ip("172.32.0.1")));
        assert!(!docker.contains(ip("fd00::1")));
        let host: Cidr = "10.1.2.3".parse().unwrap();
        assert!(host.contains(ip("10.1.2.3")) && !host.contains(ip("10.1.2.4")));
        let all: Cidr = "::/0".parse().unwrap();
        assert!(all.contains(ip("2001:db8::1")));
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!("not-an-ip".parse::<Cidr>().is_err());
    }

    #[test]
    fn forwarded_for_is_only_believed_from_trusted_proxies() {
        let trusted: Vec<Cidr> = vec!["10.0.0.0/8".parse().unwrap(), "172.16.0.0/12".parse().unwrap()];
        let client = ip("203.0.113.7");
        // No proxies configured: the header is ignored, whoever sends it.
        assert_eq!(client_ip(&[], Some(ip("10.0.0.2")), &xff(&["203.0.113.7"])), Some(ip("10.0.0.2")));
        // A caller that is not a proxy cannot claim another address.
        assert_eq!(client_ip(&trusted, Some(client), &xff(&["198.51.100.1"])), Some(client));
        // Through one proxy.
        assert_eq!(client_ip(&trusted, Some(ip("172.18.0.3")), &xff(&["203.0.113.7"])), Some(client));
        // Traefik then Caddy: skip both, and ignore what the client wrote on
        // the left.
        let h = xff(&["6.6.6.6, 203.0.113.7, 10.0.1.4"]);
        assert_eq!(client_ip(&trusted, Some(ip("172.18.0.3")), &h), Some(client));
        // Proxies that add a header line each instead of appending.
        let h = xff(&["6.6.6.6", "203.0.113.7", "10.0.1.4"]);
        assert_eq!(client_ip(&trusted, Some(ip("172.18.0.3")), &h), Some(client));
        // A proxy with no header, or garbage: the last address known.
        assert_eq!(client_ip(&trusted, Some(ip("172.18.0.3")), &HeaderMap::new()), Some(ip("172.18.0.3")));
        assert_eq!(client_ip(&trusted, Some(ip("172.18.0.3")), &xff(&["junk, 10.0.1.4"])), Some(ip("10.0.1.4")));
        assert_eq!(client_ip(&trusted, None, &xff(&["203.0.113.7"])), None);
    }

    #[test]
    fn who_may_list_which_node_address() {
        let lan = Some(ip("192.168.1.20"));
        let lo = Some(ip("127.0.0.1"));
        let outside = Some(ip("8.8.4.4"));
        // Its own address, from anywhere.
        for (c, a) in [(lan, "192.168.1.20"), (outside, "8.8.4.4"), (lo, "127.0.0.1"), (Some(ip("::ffff:192.168.1.20")), "192.168.1.20")] {
            assert!(may_list(c, ip(a)).is_ok(), "{c:?} {a}");
        }
        // From the relay's own network, the router's public address (a
        // relay hosted at home, its owner's node behind the same router).
        assert!(may_list(lan, ip("8.8.8.8")).is_ok());
        assert!(may_list(lo, ip("8.8.8.8")).is_ok());
        // Never: someone else's address, other machines on the relay's
        // network, loopback from elsewhere, metadata, any, reserved.
        for (c, a) in [
            (outside, "8.8.8.8"),
            (outside, "192.168.1.20"),
            (lan, "192.168.1.1"),
            (lan, "10.0.0.1"),
            (lan, "127.0.0.1"),
            (lan, "::1"),
            (outside, "127.0.0.1"),
            (lan, "169.254.169.254"),
            (lo, "169.254.169.254"),
            (lo, "0.0.0.0"),
            (lan, "::"),
            (lan, "198.51.100.7"),
            (lan, "224.0.0.1"),
            (None, "127.0.0.1"),
            (None, "10.0.0.1"),
        ] {
            assert!(may_list(c, ip(a)).is_err(), "{c:?} may list {a}");
        }
        assert!(may_list(None, ip("8.8.8.8")).is_ok());
    }
}
