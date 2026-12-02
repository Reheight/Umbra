//! # umbra-relay
//!
//! A deliberately simple store-and-forward node. It holds **opaque, padded
//! ciphertext** keyed by mailbox IDs that rotate daily. It has no accounts, no
//! user IDs, no contact graph and no keys. Blobs expire after a TTL. Spam
//! control is proof-of-work per write.
//!
//! Anyone can run one. Communities choose their relays by governance vote, and
//! clients write to several relays, so no single relay is essential. The
//! operator gets a takedown endpoint (by envelope ID, given to them by a
//! reporting member) to meet their own legal duties without being able to read
//! anything.

pub mod media;

use std::{
    collections::HashSet,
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
        DefaultBodyLimit, Path, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use futures_util::{SinkExt, StreamExt};
use parking_lot::Mutex;
use rusqlite::{Connection, params};
use tokio::sync::broadcast;
use umbra_proto::{
    MailboxId, pow,
    relay_api::{
        FetchRequest, FetchResponse, MEDIA_POW_TAG, MEDIA_STAMP_WINDOW_SECS, POW_HEADER, PostResponse, RelayInfo, SfuAnswer, SfuJoin, StoredBlob,
        WsClientMsg, WsServerMsg,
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
        }
    }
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
}

pub struct Relay {
    cfg: RelayConfig,
    db: Mutex<Connection>,
    tx: broadcast::Sender<Arc<StoredBlob>>,
    metrics: Metrics,
    turn: OnceLock<media::Turn>,
    sfu: OnceLock<media::Sfu>,
}

pub type Shared = Arc<Relay>;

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
             CREATE INDEX IF NOT EXISTS blobs_ts ON blobs (ts);",
        )?;
        let (tx, _) = broadcast::channel(4096);
        Ok(Arc::new(Self { cfg, db: Mutex::new(conn), tx, metrics: Metrics::default(), turn: OnceLock::new(), sfu: OnceLock::new() }))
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
        db.execute(
            "INSERT INTO blobs (mailbox, env_id, ts, blob) VALUES (?1, ?2, ?3, ?4)",
            params![mailbox.to_vec(), env_id.to_vec(), Self::now(), &blob],
        )?;
        let seq = db.last_insert_rowid() as u64;
        // Enforce per-mailbox quota by evicting oldest
        db.execute(
            "DELETE FROM blobs WHERE mailbox=?1 AND seq NOT IN
               (SELECT seq FROM blobs WHERE mailbox=?1 ORDER BY seq DESC LIMIT ?2)",
            params![mailbox.to_vec(), self.cfg.max_per_mailbox as i64],
        )?;
        drop(db);
        let _ = self.tx.send(Arc::new(StoredBlob { mailbox, seq, blob }));
        Ok((seq, true))
    }

    pub fn fetch(&self, req: &FetchRequest) -> anyhow::Result<FetchResponse> {
        let limit = req.limit.clamp(1, 2000) as usize;
        let db = self.db.lock();
        let mut st = db.prepare_cached("SELECT seq, blob FROM blobs WHERE mailbox=?1 AND seq>?2 ORDER BY seq LIMIT ?3")?;
        let mut blobs = Vec::new();
        let mut more = false;
        for (mb, after) in req.wants.iter().take(512) {
            let remaining = limit.saturating_sub(blobs.len());
            if remaining == 0 {
                more = true;
                break;
            }
            let rows = st.query_map(params![mb.to_vec(), *after as i64, remaining as i64 + 1], |r| {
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
                blobs.push(StoredBlob { mailbox: *mb, seq, blob });
            }
        }
        Ok(FetchResponse { blobs, more })
    }

    pub fn takedown(&self, env_id: &[u8; 32]) -> anyhow::Result<bool> {
        let n = self.db.lock().execute("DELETE FROM blobs WHERE env_id=?1", params![env_id.to_vec()])?;
        Ok(n > 0)
    }

    pub fn gc(&self) -> anyhow::Result<usize> {
        let cutoff = Self::now() - self.cfg.ttl_secs as i64;
        let n = self.db.lock().execute("DELETE FROM blobs WHERE ts < ?1", params![cutoff])?;
        self.metrics.expired.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

pub fn router(relay: Shared) -> Router {
    let max = relay.cfg.max_blob;
    Router::new()
        .route("/v1/info", get(info))
        .route("/v1/mbox/{mailbox}", post(post_blob))
        .route("/v1/fetch", post(fetch))
        .route("/v1/ws", get(ws))
        .route("/v1/turn", post(turn_creds))
        .route("/v1/sfu/{room}", post(sfu_join))
        .route("/v1/admin/blob/{env_id}", delete(takedown))
        .route("/metrics", get(metrics))
        .layer(DefaultBodyLimit::max(max + 1024))
        .with_state(relay)
}

/// Spawn periodic TTL garbage collection.
pub fn spawn_gc(relay: Shared) {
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
    });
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
        max_blob: r.cfg.max_blob,
        ttl_secs: r.cfg.ttl_secs,
        policy_url: r.cfg.policy_url.clone(),
        turn: r.turn.get().is_some(),
        sfu: r.sfu.get().is_some(),
    })
}

async fn post_blob(State(r): State<Shared>, Path(mb): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(mailbox) = parse32(&mb) else { return (StatusCode::BAD_REQUEST, "bad mailbox").into_response() };
    if body.len() > r.cfg.max_blob {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let nonce = headers.get(POW_HEADER).and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<u64>().ok());
    let pow_ok = match nonce {
        Some(n) => {
            let body = body.clone();
            let bits = r.cfg.pow_bits;
            tokio::task::spawn_blocking(move || pow::verify(&mailbox, &body, n, bits)).await.unwrap_or(false)
        }
        None => false,
    };
    if !pow_ok {
        r.metrics.rejected_pow.fetch_add(1, Ordering::Relaxed);
        return (StatusCode::PRECONDITION_REQUIRED, "proof of work required").into_response();
    }
    let rr = r.clone();
    match tokio::task::spawn_blocking(move || rr.store(mailbox, body.to_vec())).await {
        Ok(Ok((seq, _))) => {
            r.metrics.posts.fetch_add(1, Ordering::Relaxed);
            bin(&PostResponse { seq })
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Proof of work for a media endpoint, over the request body.
async fn media_pow(r: &Shared, headers: &HeaderMap, body: &Bytes) -> bool {
    let Some(nonce) = headers.get(POW_HEADER).and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<u64>().ok()) else { return false };
    let (body, bits) = (body.clone(), r.cfg.pow_bits);
    let ok = tokio::task::spawn_blocking(move || pow::verify(&MEDIA_POW_TAG, &body, nonce, bits)).await.unwrap_or(false);
    if !ok {
        r.metrics.rejected_pow.fetch_add(1, Ordering::Relaxed);
    }
    ok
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
    if !media_pow(&r, &headers, &body).await {
        return (StatusCode::PRECONDITION_REQUIRED, "proof of work required").into_response();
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
    if !media_pow(&r, &headers, &body).await {
        return (StatusCode::PRECONDITION_REQUIRED, "proof of work required").into_response();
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
    let Some(token) = &r.cfg.admin_token else { return StatusCode::NOT_FOUND.into_response() };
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
            r.metrics.takedowns.fetch_add(1, Ordering::Relaxed);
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

async fn ws(State(r): State<Shared>, up: WebSocketUpgrade) -> Response {
    up.max_message_size(64 * 1024).on_upgrade(move |sock| ws_session(r, sock))
}

async fn ws_session(r: Shared, sock: WebSocket) {
    r.metrics.ws_clients.fetch_add(1, Ordering::Relaxed);
    let (mut sink, mut stream) = sock.split();
    let mut rx = r.tx.subscribe();
    let mut subs: HashSet<MailboxId> = HashSet::new();
    loop {
        tokio::select! {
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
                        let out = postcard::to_stdvec(&WsServerMsg::Pong(n)).unwrap_or_default();
                        if sink.send(Message::Binary(out.into())).await.is_err() { break; }
                    }
                    Err(_) => break,
                }
            }
            blob = rx.recv() => {
                match blob {
                    Ok(b) if subs.contains(&b.mailbox) => {
                        let out = postcard::to_stdvec(&WsServerMsg::Blob((*b).clone())).unwrap_or_default();
                        if sink.send(Message::Binary(out.into())).await.is_err() { break; }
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
