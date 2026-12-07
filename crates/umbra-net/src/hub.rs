use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use parking_lot::Mutex;
use tokio::sync::{mpsc, watch};

use crate::rt::{self, JoinHandle};
use umbra_proto::{
    MailboxId,
    relay_api::{FetchRequest, WsClientMsg, WsServerMsg},
};

use umbra_proto::pow::PowParams;

use crate::relay::{RelayClient, RelayError, http_client, ws_recv, ws_send};

#[derive(Clone, Debug, Default)]
pub struct NetConfig {
    /// e.g. `socks5h://127.0.0.1:9050` to route all relay traffic over Tor.
    pub socks5: Option<String>,
    /// How to reach relays at `.onion` addresses, when [`Self::socks5`] does
    /// not lead into Tor (it is the hop network's proxy, or unset): Tor's
    /// SOCKS5 proxy. Without it onion relays are not dialled at all.
    pub onion_proxy: Option<String>,
    /// The program itself runs inside Tor (the web edition in Tor Browser):
    /// onion relays are fetched like any other, and Tor reaches them.
    pub inside_tor: bool,
    /// Enable libp2p gossip (reveals IP to peers; disabled in high-anonymity mode).
    pub p2p: bool,
    /// libp2p multiaddrs to dial at startup.
    pub p2p_bootstrap: Vec<String>,
    /// When set, nothing may connect anywhere, and this says why (for
    /// example: a proxy is required and none is configured). Better no
    /// network than one that shows the address the user meant to hide.
    pub blocked: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    Relay(String),
    P2p,
}

#[derive(Debug)]
pub enum NetEvent {
    Blob { source: Source, mailbox: MailboxId, seq: u64, blob: Vec<u8> },
    RelayStatus { url: String, connected: bool, error: Option<String> },
    Peers(usize),
}

/// A proxy address that never answers: onion relays are given it when
/// there is no Tor, so their requests fail instead of going out directly.
/// (The discard port on loopback: nothing is looked up, and nothing leaves
/// this machine.)
const NO_TOR: &str = "socks5h://127.0.0.1:9";

/// How long [`NetHub::publish`] waits on the other relays once one has
/// taken the blob.
const PUBLISH_GRACE: Duration = Duration::from_secs(3);

/// Looks up the last-seen sequence number for (relay, mailbox).
pub type CursorFn = Arc<dyn Fn(&str, &MailboxId) -> u64 + Send + Sync>;

struct RelayHandle {
    client: RelayClient,
    task: JoinHandle<()>,
    pow: PowCache,
}

/// A relay's proof-of-work parameters, once fetched.
type PowCache = Arc<Mutex<Option<PowParams>>>;

struct Inner {
    cfg: NetConfig,
    http: reqwest::Client,
    relays: Mutex<HashMap<String, RelayHandle>>,
    mailboxes: watch::Sender<Arc<HashSet<MailboxId>>>,
    events: mpsc::Sender<NetEvent>,
    cursors: CursorFn,
    status: Mutex<HashMap<String, bool>>,
    /// Relays on this computer, by the name communities use, with the
    /// loopback address to reach them at.
    local: Mutex<HashMap<String, String>>,
    /// A client that uses no proxy, for relays on this computer.
    direct: reqwest::Client,
    /// Through [`NetConfig::onion_proxy`], for onion relays.
    onion: Option<reqwest::Client>,
    /// A client whose every request fails on this machine: for onion relays
    /// while Tor is not available. (In a browser, the page's own client:
    /// browsers refuse `.onion` names themselves.)
    refuse: reqwest::Client,
    #[cfg(all(feature = "p2p", not(target_arch = "wasm32")))]
    p2p: Mutex<Option<crate::p2p::P2pHandle>>,
}

#[derive(Clone)]
pub struct NetHub {
    inner: Arc<Inner>,
}

impl NetHub {
    pub fn new(cfg: NetConfig, cursors: CursorFn) -> Result<(Self, mpsc::Receiver<NetEvent>), RelayError> {
        let (events, rx) = mpsc::channel(8192);
        let mut cfg = cfg;
        let http = match http_client(cfg.socks5.as_deref()) {
            Ok(h) => h,
            // A proxy address that cannot be used: stay offline.
            Err(e @ RelayError::Proxy(_)) => {
                cfg.blocked.get_or_insert(e.to_string());
                cfg.socks5 = None;
                http_client(None)?
            }
            Err(e) => return Err(e),
        };
        let onion = match cfg.onion_proxy.as_deref().map(|p| http_client(Some(p))) {
            Some(Ok(c)) => Some(c),
            Some(Err(e)) => {
                tracing::warn!(error = %e, "onion relays unreachable");
                cfg.onion_proxy = None;
                None
            }
            None => None,
        };
        let (mailboxes, _) = watch::channel(Arc::new(HashSet::new()));
        let hub = Self {
            inner: Arc::new(Inner {
                cfg,
                http,
                relays: Mutex::new(HashMap::new()),
                mailboxes,
                events,
                cursors,
                status: Mutex::new(HashMap::new()),
                local: Mutex::new(HashMap::new()),
                direct: http_client(None)?,
                onion,
                refuse: http_client(Some(NO_TOR)).or_else(|_| http_client(None))?,
                #[cfg(all(feature = "p2p", not(target_arch = "wasm32")))]
                p2p: Mutex::new(None),
            }),
        };
        #[cfg(all(feature = "p2p", not(target_arch = "wasm32")))]
        if hub.inner.cfg.p2p && hub.inner.cfg.blocked.is_none() {
            match crate::p2p::spawn(hub.inner.cfg.p2p_bootstrap.clone(), hub.inner.events.clone()) {
                Ok(h) => *hub.inner.p2p.lock() = Some(h),
                Err(e) => tracing::warn!(error = %e, "p2p disabled: failed to start"),
            }
        }
        Ok((hub, rx))
    }

    pub fn config(&self) -> &NetConfig {
        &self.inner.cfg
    }

    /// Reconcile the set of relays we maintain live connections to.
    /// Why nothing may connect, if so.
    pub fn blocked(&self) -> Option<&str> {
        self.inner.cfg.blocked.as_deref()
    }

    fn check_open(&self) -> Result<(), RelayError> {
        match self.blocked() {
            Some(why) => Err(RelayError::Blocked(why.to_owned())),
            None => Ok(()),
        }
    }

    pub fn set_relays(&self, urls: &[String]) {
        let urls = if self.blocked().is_some() { &[] } else { urls };
        let wanted: HashSet<String> = urls.iter().map(|u| u.trim_end_matches('/').to_owned()).collect();
        let mut relays = self.inner.relays.lock();
        relays.retain(|url, h| {
            let keep = wanted.contains(url);
            if !keep {
                h.task.abort();
            }
            keep
        });
        for url in wanted {
            if relays.contains_key(&url) {
                continue;
            }
            self.spawn_relay(&mut relays, url);
        }
    }

    pub fn relays(&self) -> Vec<String> {
        self.inner.relays.lock().keys().cloned().collect()
    }

    pub fn relay_status(&self) -> HashMap<String, bool> {
        self.inner.status.lock().clone()
    }

    pub fn set_mailboxes(&self, set: HashSet<MailboxId>) {
        #[cfg(all(feature = "p2p", not(target_arch = "wasm32")))]
        if let Some(p) = self.inner.p2p.lock().as_ref() {
            p.set_topics(set.iter().copied().collect());
        }
        self.inner.mailboxes.send_replace(Arc::new(set));
    }

    fn client(&self, url: &str) -> (RelayClient, PowCache) {
        let url = url.trim_end_matches('/');
        if let Some(h) = self.inner.relays.lock().get(url) {
            return (h.client.clone(), h.pow.clone());
        }
        (self.make_client(url), Arc::new(Mutex::new(None)))
    }

    /// A relay on this computer (at a loopback address, or one it hosts for
    /// others) is reached directly: going round through other members or a
    /// proxy would hide nothing from it, and would make this device's own
    /// relay depend on someone else's being reachable.
    fn make_client(&self, url: &str) -> RelayClient {
        let url = url.trim_end_matches('/');
        if let Some(local) = self.inner.local.lock().get(url) {
            return RelayClient::new(url, self.inner.direct.clone(), None).via(local);
        }
        if is_loopback_url(url) && !loopback_is_remote() {
            return RelayClient::new(url, self.inner.direct.clone(), None);
        }
        // Only Tor reaches an onion service. When relay traffic does not
        // already go into Tor, onion relays take Tor's proxy; with none,
        // the request fails at the proxy (it is never made directly).
        if crate::is_onion_url(url) {
            if self.inner.cfg.inside_tor {
                return RelayClient::new(url, self.inner.http.clone(), None);
            }
            return match (&self.inner.onion, &self.inner.cfg.onion_proxy) {
                (Some(c), Some(p)) => RelayClient::new(url, c.clone(), Some(p.clone())),
                _ => RelayClient::new(url, self.inner.refuse.clone(), Some(NO_TOR.into())),
            };
        }
        RelayClient::new(url, self.inner.http.clone(), self.inner.cfg.socks5.clone())
    }

    /// Relays this computer hosts: `(the name communities use, loopback
    /// address)`. Their connections are made again, directly.
    pub fn set_local_relays(&self, relays: &[(String, String)]) {
        let map: HashMap<String, String> =
            relays.iter().map(|(name, local)| (name.trim_end_matches('/').to_owned(), local.trim_end_matches('/').to_owned())).collect();
        let changed: Vec<String> = {
            let mut cur = self.inner.local.lock();
            let changed = cur.keys().chain(map.keys()).filter(|k| cur.get(*k) != map.get(*k)).cloned().collect();
            *cur = map;
            changed
        };
        if changed.is_empty() {
            return;
        }
        let mut relays = self.inner.relays.lock();
        for url in changed {
            if let Some(h) = relays.remove(&url) {
                h.task.abort();
                self.spawn_relay(&mut relays, url);
            }
        }
    }

    fn spawn_relay(&self, relays: &mut HashMap<String, RelayHandle>, url: String) {
        let client = self.make_client(&url);
        let pow = Arc::new(Mutex::new(None));
        let task = rt::spawn(relay_task(self.inner.clone(), client.clone(), pow.clone()));
        relays.insert(url, RelayHandle { client, task, pow });
    }

    async fn pow_params(client: &RelayClient, cache: &Mutex<Option<PowParams>>) -> Result<PowParams, RelayError> {
        if let Some(p) = *cache.lock() {
            return Ok(p);
        }
        let p = client.pow_params().await?;
        *cache.lock() = Some(p);
        Ok(p)
    }

    /// Run a proof-of-work request with the relay's cached parameters. If
    /// the relay refuses the work (it restarted with a new id, or its clock
    /// moved), fetch them again and try once more.
    async fn with_pow<T, F, Fut>(client: &RelayClient, cache: &Mutex<Option<PowParams>>, f: F) -> Result<T, RelayError>
    where
        F: Fn(PowParams) -> Fut,
        Fut: Future<Output = Result<T, RelayError>>,
    {
        let p = Self::pow_params(client, cache).await?;
        match f(p).await {
            Err(RelayError::Status(428)) => {
                *cache.lock() = None;
                f(Self::pow_params(client, cache).await?).await
            }
            r => r,
        }
    }

    /// What a relay says about itself: limits, retention, what it carries.
    pub async fn info(&self, relay: &str) -> Result<umbra_proto::relay_api::RelayInfo, RelayError> {
        self.check_open()?;
        let (client, cache) = self.client(relay);
        let info = client.info().await?;
        *cache.lock() = PowParams::from_info(&info).ok();
        Ok(info)
    }

    /// TURN/STUN entries and forwarder availability for one relay:
    /// `(host, turn credentials, forwards media)`.
    pub async fn media_offer(&self, relay: &str) -> Result<(String, Option<umbra_proto::relay_api::TurnCreds>, bool), RelayError> {
        self.check_open()?;
        let (client, cache) = self.client(relay);
        let host = client.media_host().ok_or_else(|| RelayError::Url("not reachable for media".into()))?;
        let info = client.info().await?;
        let creds = if info.turn {
            let pow = PowParams::from_info(&info).map_err(RelayError::Pow)?;
            *cache.lock() = Some(pow);
            Some(client.turn_credentials(&pow).await?)
        } else {
            None
        };
        Ok((host, creds, info.sfu))
    }

    /// Join a relay's forwarding room. Returns the SDP answer.
    pub async fn sfu_join(&self, relay: &str, room: &[u8; 32], sid: &str, offer: &str) -> Result<String, RelayError> {
        self.check_open()?;
        let (client, cache) = self.client(relay);
        Self::with_pow(&client, &cache, |p| {
            let client = client.clone();
            async move { client.sfu_join(room, sid, offer, &p).await }
        })
        .await
    }

    /// Write to one relay. Returns the relay-assigned sequence number.
    pub async fn post(&self, relay: &str, mailbox: MailboxId, blob: Vec<u8>) -> Result<u64, RelayError> {
        self.check_open()?;
        let (client, cache) = self.client(relay);
        Self::with_pow(&client, &cache, |p| {
            let (client, blob) = (client.clone(), blob.clone());
            async move { client.post(mailbox, blob, &p).await }
        })
        .await
    }

    /// Fan a blob out to all `relays` concurrently (and gossip, if `gossip`).
    /// Returns how many relays accepted it. Once one has, the rest get
    /// [`PUBLISH_GRACE`] to answer before this returns; the slow ones keep
    /// trying in the background, so a relay that is down does not hold up
    /// a message the others already carry.
    pub async fn publish(&self, relays: &[String], mailbox: MailboxId, blob: Vec<u8>, gossip: bool) -> usize {
        #[cfg(all(feature = "p2p", not(target_arch = "wasm32")))]
        if gossip
            && let Some(p) = self.inner.p2p.lock().as_ref() {
                p.publish(mailbox, blob.clone());
            }
        #[cfg(not(all(feature = "p2p", not(target_arch = "wasm32"))))]
        let _ = gossip;
        let (tx, mut rx) = mpsc::unbounded_channel();
        for r in relays {
            let (hub, r, blob, tx) = (self.clone(), r.clone(), blob.clone(), tx.clone());
            rt::spawn(async move {
                let ok = match hub.post(&r, mailbox, blob).await {
                    Ok(_) => true,
                    Err(e) => {
                        tracing::warn!(relay = %r, error = %e, "publish failed");
                        false
                    }
                };
                let _ = tx.send(ok);
            });
        }
        drop(tx);
        let mut ok = 0;
        let mut deadline: Option<rt::Instant> = None;
        loop {
            let next = match deadline {
                Some(d) => match rt::timeout_at(d, rx.recv()).await {
                    Ok(n) => n,
                    Err(_) => break,
                },
                None => rx.recv().await,
            };
            match next {
                Some(true) => {
                    ok += 1;
                    deadline.get_or_insert_with(|| rt::Instant::now() + PUBLISH_GRACE);
                }
                Some(false) => {}
                None => break,
            }
        }
        ok
    }

    /// One-off fetch from a specific relay (used for attachment chunks).
    pub async fn fetch(&self, relay: &str, req: &FetchRequest) -> Result<umbra_proto::relay_api::FetchResponse, RelayError> {
        self.check_open()?;
        self.client(relay).0.fetch(req).await
    }

    /// Stop all relay connections and the p2p node. The event receiver closes
    /// once every in-flight task has finished.
    pub fn shutdown(&self) {
        self.set_relays(&[]);
        #[cfg(all(feature = "p2p", not(target_arch = "wasm32")))]
        self.inner.p2p.lock().take();
    }

    pub fn p2p_peers(&self) -> usize {
        #[cfg(all(feature = "p2p", not(target_arch = "wasm32")))]
        if let Some(p) = self.inner.p2p.lock().as_ref() {
            return p.peer_count();
        }
        0
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        for h in self.relays.get_mut().values() {
            h.task.abort();
        }
    }
}

async fn catch_up(inner: &Inner, client: &RelayClient, mailboxes: &[MailboxId]) -> Result<(), RelayError> {
    let mut cursors: HashMap<MailboxId, u64> =
        mailboxes.iter().map(|m| (*m, (inner.cursors)(&client.base, m))).collect();
    // Fewer blobs per answer if a relay's answers run past what this client
    // reads (an older relay that does not stop at a byte budget).
    let mut limit = 1000;
    for chunk in mailboxes.chunks(256) {
        loop {
            let req = FetchRequest { wants: chunk.iter().map(|m| (*m, cursors[m])).collect(), limit };
            let resp = match client.fetch(&req).await {
                Ok(r) => r,
                Err(RelayError::TooLarge(_)) if limit > 1 => {
                    limit = (limit / 8).max(1);
                    continue;
                }
                Err(e) => return Err(e),
            };
            for b in resp.blobs {
                let c = cursors.get_mut(&b.mailbox).expect("requested");
                *c = (*c).max(b.seq);
                let _ = inner
                    .events
                    .send(NetEvent::Blob { source: Source::Relay(client.base.clone()), mailbox: b.mailbox, seq: b.seq, blob: b.blob })
                    .await;
            }
            if !resp.more {
                break;
            }
        }
    }
    Ok(())
}

async fn set_status(inner: &Inner, url: &str, connected: bool, error: Option<String>) {
    let changed = inner.status.lock().insert(url.to_owned(), connected) != Some(connected);
    if changed || error.is_some() {
        let _ = inner.events.send(NetEvent::RelayStatus { url: url.to_owned(), connected, error }).await;
    }
}

/// Longest a connection step may take before the connection counts as dead.
const STEP_LIMIT: Duration = Duration::from_secs(20);
/// Catching up can move many blobs; it still has to end.
const CATCH_UP_LIMIT: Duration = Duration::from_secs(120);
/// Pings go out this often; the relay answers each one.
const PING_EVERY: Duration = Duration::from_secs(25);
/// Nothing at all from the relay for this long (two unanswered pings): the
/// connection is dead, whatever the socket says.
const SILENCE_LIMIT: Duration = Duration::from_secs(60);

/// `fut`, or [`RelayError::Timeout`] once `limit` has passed.
async fn within<T>(limit: Duration, what: &'static str, fut: impl Future<Output = Result<T, RelayError>>) -> Result<T, RelayError> {
    rt::timeout(limit, fut).await.unwrap_or(Err(RelayError::Timeout(what)))
}

/// Maintain one relay connection: subscribe, catch up, stream; reconnect with
/// jittered exponential backoff. Every step has a time limit and a silent
/// connection is dropped, so an outage (or a proxy holding a dead connection
/// open) never leaves the loop waiting forever.
async fn relay_task(inner: Arc<Inner>, client: RelayClient, pow: PowCache) {
    let mut backoff = Duration::from_millis(500);
    let mut mb_rx = inner.mailboxes.subscribe();
    loop {
        let result: Result<(), RelayError> = async {
            if pow.lock().is_none() {
                // A relay on another proof-of-work version can still be read
                // from; writing to it fails with the reason when tried.
                let info = within(STEP_LIMIT, "asking the relay for its details", client.info()).await?;
                *pow.lock() = PowParams::from_info(&info).ok();
            }
            let mut subscribed: HashSet<MailboxId> = (**mb_rx.borrow_and_update()).clone();
            let mut ws = within(STEP_LIMIT, "connecting", async {
                let mut ws = client.connect_ws().await?;
                ws_send(&mut ws, &WsClientMsg::Subscribe(subscribed.iter().copied().collect())).await?;
                Ok(ws)
            })
            .await?;
            set_status(&inner, &client.base, true, None).await;
            backoff = Duration::from_millis(500);
            within(CATCH_UP_LIMIT, "catching up", catch_up(&inner, &client, &subscribed.iter().copied().collect::<Vec<_>>())).await?;
            let mut ping = rt::interval(PING_EVERY);
            let mut heard = rt::Instant::now();
            loop {
                tokio::select! {
                    msg = ws_recv(&mut ws) => match msg {
                        Some(Ok(WsServerMsg::Blob(b))) => {
                            heard = rt::Instant::now();
                            let _ = inner.events.send(NetEvent::Blob {
                                source: Source::Relay(client.base.clone()), mailbox: b.mailbox, seq: b.seq, blob: b.blob }).await;
                        }
                        Some(Ok(WsServerMsg::Pong(_))) => heard = rt::Instant::now(),
                        Some(Err(e)) => return Err(e),
                        None => return Ok(()),
                    },
                    changed = mb_rx.changed() => {
                        if changed.is_err() { return Ok(()); }
                        let new: HashSet<MailboxId> = (**mb_rx.borrow_and_update()).clone();
                        let added: Vec<_> = new.difference(&subscribed).copied().collect();
                        let removed: Vec<_> = subscribed.difference(&new).copied().collect();
                        if !added.is_empty() { within(STEP_LIMIT, "subscribing", ws_send(&mut ws, &WsClientMsg::Subscribe(added.clone()))).await?; }
                        if !removed.is_empty() { within(STEP_LIMIT, "unsubscribing", ws_send(&mut ws, &WsClientMsg::Unsubscribe(removed))).await?; }
                        subscribed = new;
                        if !added.is_empty() { within(CATCH_UP_LIMIT, "catching up", catch_up(&inner, &client, &added)).await?; }
                    }
                    _ = ping.tick() => {
                        if heard.elapsed() > SILENCE_LIMIT {
                            return Err(RelayError::Timeout("waiting for the relay (no answer to pings)"));
                        }
                        within(STEP_LIMIT, "pinging", ws_send(&mut ws, &WsClientMsg::Ping(umbra_proto::now_ms()))).await?;
                    }
                }
            }
        }
        .await;
        let err = result.err().map(|e| e.to_string());
        if let Some(e) = &err {
            tracing::debug!(relay = %client.base, error = %e, "relay connection lost");
        }
        set_status(&inner, &client.base, false, err).await;
        let jitter = Duration::from_millis(u64::from(umbra_crypto::random_bytes::<1>()[0]) * 4);
        rt::sleep(backoff + jitter).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

/// Whether loopback addresses are being treated as remote (a hop-network
/// test setup). Browsers have no hop network.
fn loopback_is_remote() -> bool {
    #[cfg(not(target_arch = "wasm32"))]
    return crate::hop::net::loopback_is_remote();
    #[cfg(target_arch = "wasm32")]
    false
}

/// A relay address on this computer.
pub fn is_loopback_url(url: &str) -> bool {
    url::Url::parse(url).ok().and_then(|u| u.host().map(|h| match h {
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
        url::Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
    })).unwrap_or(false)
}
