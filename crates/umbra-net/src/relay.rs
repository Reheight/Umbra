use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
#[cfg(target_arch = "wasm32")]
use gloo_net::websocket::Message;
#[cfg(not(target_arch = "wasm32"))]
use tokio::net::TcpStream;
#[cfg(not(target_arch = "wasm32"))]
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, tungstenite::Message};
use umbra_proto::{
    MailboxId,
    pow::{self, PowParams, Stamp},
    relay_api::{
        FetchRequest, FetchResponse, MEDIA_POW_TAG, NODES_POW_TAG, NodeAnnounce, NodeEntry, POW_HEADER, PostResponse, RelayInfo, SfuAnswer, SfuJoin,
        TurnCreds, WsClientMsg, WsServerMsg, media_stamp,
    },
};

#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[cfg(not(target_arch = "wasm32"))]
    #[error("websocket: {0}")]
    Ws(#[from] tokio_tungstenite::tungstenite::Error),
    #[cfg(target_arch = "wasm32")]
    #[error("websocket: {0}")]
    Ws(String),
    #[error("proxy: {0}")]
    Proxy(String),
    #[error("relay returned {0}")]
    Status(u16),
    #[error("decode: {0}")]
    Decode(#[from] postcard::Error),
    #[error("bad url: {0}")]
    Url(String),
    #[error("networking is off: {0}")]
    Blocked(String),
    #[error("proof of work: {0}")]
    Pow(String),
    #[error("decode: {0}")]
    Json(#[from] serde_json::Error),
    /// The relay's answer ran past what this kind of answer can honestly be.
    #[error("the relay's answer is larger than {0} bytes")]
    TooLarge(usize),
    /// A step that should take seconds did not finish: the connection is
    /// dead even if nothing said so (a proxy in front can keep it looking
    /// open, and a browser's fetch has no time limit of its own).
    #[error("timed out {0}")]
    Timeout(&'static str),
}

/// Largest answers read from a relay, by kind. A relay is not trusted to
/// keep its answers small: past these the answer is dropped unread.
const INFO_MAX: usize = 64 * 1024;
const SMALL_MAX: usize = 16 * 1024;
const SFU_ANSWER_MAX: usize = 256 * 1024;
/// A full node list: the most a relay hands out, each at its largest.
const NODES_MAX: usize = 2000 * (1216 + 96 + 32 * umbra_proto::relay_api::NODE_MAX_EXITS + 64) + 64;
/// One stored blob in a fetch answer, at the largest a relay takes (2 MiB
/// of chunk plus padding), with its mailbox, sequence number and lengths.
const FETCH_PER_BLOB: usize = 2 * 1024 * 1024 + 4096 + 64;
/// However many blobs were asked for, no fetch answer is read past this.
/// Current relays stop well short of it and say there is more.
const FETCH_MAX: usize = 64 * 1024 * 1024;

/// How much of a fetch answer to read for `limit` blobs.
pub fn fetch_cap(limit: u32) -> usize {
    (limit.clamp(1, 2000) as usize * FETCH_PER_BLOB + 1024).min(FETCH_MAX)
}

/// Read a response body, but no more than `max` bytes of it.
pub(crate) async fn body_capped(r: reqwest::Response, max: usize) -> Result<Vec<u8>, RelayError> {
    if r.content_length().is_some_and(|n| n > max as u64) {
        return Err(RelayError::TooLarge(max));
    }
    let mut out = Vec::new();
    let mut body = r.bytes_stream();
    while let Some(chunk) = body.next().await.transpose()? {
        if out.len() + chunk.len() > max {
            return Err(RelayError::TooLarge(max));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub(crate) async fn json_capped<T: serde::de::DeserializeOwned>(r: reqwest::Response, max: usize) -> Result<T, RelayError> {
    Ok(serde_json::from_slice(&body_capped(r, max).await?)?)
}

/// The most proof of work this client does for one request. A relay can
/// advertise any difficulty; past this it is refused rather than attempted
/// (each bit doubles the work, and 64 would never finish). Relays hosted
/// from the app allow at most this many as their base, and the size-scaled
/// difficulty is capped here too ([`pow::MAX_BITS`]).
pub const MAX_POW_BITS: u32 = pow::MAX_BITS;
/// Longest one proof of work may run before it is abandoned.
const POW_TIME_LIMIT: Duration = Duration::from_secs(120);

/// Stops the solver when the request that wanted it goes away.
struct CancelOnDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The same search as [`pow::solve`], but it gives up when `stop` is set or
/// `deadline` passes.
fn solve_bounded(
    tag: &[u8; 32],
    relay: &[u8; 32],
    minute: u64,
    body: &[u8],
    bits: u32,
    stop: &std::sync::atomic::AtomicBool,
    deadline: web_time::Instant,
) -> Option<Stamp> {
    let bh = pow::body_hash(body);
    let mut nonce = u64::from_le_bytes(umbra_crypto::random_bytes());
    loop {
        for _ in 0..4096 {
            if pow::leading_zero_bits(&pow::work(tag, relay, minute, &bh, nonce)) >= bits {
                return Some(Stamp { minute, nonce });
            }
            nonce = nonce.wrapping_add(1);
        }
        if stop.load(std::sync::atomic::Ordering::Relaxed) || web_time::Instant::now() >= deadline {
            return None;
        }
    }
}

/// Solve a relay's proof of work for `body` off the async runtime, at the
/// difficulty its size needs there: refused above [`MAX_POW_BITS`], abandoned
/// after [`POW_TIME_LIMIT`] or as soon as the caller stops waiting.
pub async fn solve_pow(tag: [u8; 32], body: std::sync::Arc<Vec<u8>>, params: &PowParams) -> Result<Stamp, RelayError> {
    let bits = params.bits_for(body.len());
    if bits > MAX_POW_BITS {
        return Err(RelayError::Pow(format!("the relay asks for {bits} bits, more than the {MAX_POW_BITS} this client will do")));
    }
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _cancel = CancelOnDrop(stop.clone());
    let deadline = web_time::Instant::now() + POW_TIME_LIMIT;
    let (relay, minute) = (params.relay, params.minute());
    #[cfg(not(target_arch = "wasm32"))]
    let stamp = tokio::task::spawn_blocking(move || solve_bounded(&tag, &relay, minute, &body, bits, &stop, deadline))
        .await
        .map_err(|e| RelayError::Pow(e.to_string()))?;
    // No threads in the browser: search in short slices and let the rest
    // of the engine run in between. Dropping the future stops the search.
    #[cfg(target_arch = "wasm32")]
    let stamp = loop {
        let slice = (web_time::Instant::now() + POW_SLICE).min(deadline);
        if let Some(s) = solve_bounded(&tag, &relay, minute, &body, bits, &stop, slice) {
            break Some(s);
        }
        if web_time::Instant::now() >= deadline {
            break None;
        }
        crate::rt::yield_now().await;
    };
    stamp.ok_or_else(|| RelayError::Pow("gave up: it took too long".into()))
}

/// How long the web edition searches before yielding to other tasks.
#[cfg(target_arch = "wasm32")]
const POW_SLICE: Duration = Duration::from_millis(40);

/// The time now by a relay's clock, in seconds.
fn relay_secs(pow: &PowParams) -> u64 {
    (umbra_proto::now_ms() / 1000).saturating_add_signed(pow.clock_offset)
}

#[cfg(not(target_arch = "wasm32"))]
pub type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;
/// The browser's WebSocket.
#[cfg(target_arch = "wasm32")]
pub type WsStream = gloo_net::websocket::futures::WebSocket;

/// A SOCKS5 proxy address as the clients here need it: `socks5h://host:port`,
/// where the `h` makes the proxy look names up (so no DNS query leaves this
/// machine, and `.onion` relays work). A bare `host:port` and `socks5://` are
/// accepted and mean the same. Anything else is refused rather than guessed
/// at: a proxy setting that is quietly ignored would expose the address it
/// was set to hide.
pub fn normalize_proxy(proxy: &str) -> Result<url::Url, RelayError> {
    let p = proxy.trim();
    let bad = |why: &str| RelayError::Proxy(format!("{why} (expected socks5h://host:port)"));
    let rest = match p.split_once("://") {
        None => p,
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("socks5") || scheme.eq_ignore_ascii_case("socks5h") => rest,
        Some(_) => return Err(bad("only SOCKS5 proxies are supported")),
    };
    let u = url::Url::parse(&format!("socks5h://{rest}")).map_err(|_| bad("not a proxy address"))?;
    if u.host_str().is_none_or(str::is_empty) || u.port().is_none() {
        return Err(bad("the proxy needs a host and a port"));
    }
    if u.path().len() > 1 || u.query().is_some() || u.fragment().is_some() {
        return Err(bad("not a proxy address"));
    }
    Ok(u)
}

/// Build an HTTP client, optionally routed through SOCKS5 (see
/// [`normalize_proxy`]).
#[cfg(not(target_arch = "wasm32"))]
pub fn http_client(socks5: Option<&str>) -> Result<reqwest::Client, RelayError> {
    crate::init_tls();
    // Through a proxy, connecting can mean building a circuit first (or Tor
    // bootstrapping, or an onion service being looked up): allow longer.
    let (total, connect) = if socks5.is_some() { (120, 90) } else { (60, 30) };
    let mut b = reqwest::Client::builder()
        .timeout(Duration::from_secs(total))
        .connect_timeout(Duration::from_secs(connect))
        .user_agent("umbra")
        .pool_max_idle_per_host(4);
    if let Some(p) = socks5 {
        b = b.proxy(reqwest::Proxy::all(normalize_proxy(p)?.as_str()).map_err(RelayError::Http)?);
    }
    Ok(b.build()?)
}

/// The web edition's HTTP client: the browser's `fetch`. A browser page
/// cannot route its traffic through a SOCKS5 proxy, so asking for one is
/// refused rather than quietly ignored (which would expose the address the
/// proxy was meant to hide).
#[cfg(target_arch = "wasm32")]
pub fn http_client(socks5: Option<&str>) -> Result<reqwest::Client, RelayError> {
    if let Some(p) = socks5 {
        normalize_proxy(p)?;
        return Err(RelayError::Proxy("a browser cannot use a SOCKS5 proxy; use the desktop app or Tor Browser".into()));
    }
    Ok(reqwest::Client::new())
}

/// Web edition: whether every relay is reached through the page's own
/// server (its gateway), so that no other relay sees this browser's
/// address. Set by the engine from the route the user chose; read whenever
/// a relay client is made.
static GATEWAY_ALL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// See [`GATEWAY_ALL`]. Has no effect outside a browser.
pub fn set_gateway_all(on: bool) {
    GATEWAY_ALL.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn gateway_all() -> bool {
    GATEWAY_ALL.load(std::sync::atomic::Ordering::Relaxed)
}

/// Where a browser page at `origin` sends requests for the relay at `base`
/// through its server's gateway, or `None` to reach `base` as it is:
///
/// * a plain `http://` relay, from an https page, always goes through the
///   gateway (the browser would refuse it);
/// * with `all`, an `https://` relay does too (`/v1/vias/`, TLS from the
///   gateway on), and so does a plain one from a plain-http page;
/// * relays on this computer, and onion relays (reachable only from Tor
///   Browser, and never by the gateway), never do.
pub fn gateway_url(base: &str, origin: &str, all: bool) -> Option<String> {
    let u = url::Url::parse(base).ok()?;
    if !matches!(u.path(), "" | "/") {
        return None;
    }
    let host = u.host_str()?;
    let bare = host.trim_matches(['[', ']']);
    if bare == "localhost" || bare.ends_with(".localhost") || bare.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
        return None;
    }
    if crate::is_onion_host(bare) {
        return None;
    }
    let origin = origin.trim_end_matches('/');
    let page_secure = origin.starts_with("https://");
    if !page_secure && !origin.starts_with("http://") {
        return None;
    }
    let via = match u.scheme() {
        "http" if page_secure || all => "via",
        "https" if all => "vias",
        _ => return None,
    };
    let target = match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    }
    .replace('[', "%5B")
    .replace(']', "%5D");
    Some(format!("{origin}/v1/{via}/{target}"))
}

/// [`gateway_url`] for this page. Always `None` outside a browser.
#[cfg(target_arch = "wasm32")]
pub fn gateway_for(base: &str) -> Option<String> {
    let loc = js_sys::Reflect::get(&js_sys::global(), &"location".into()).ok()?;
    let origin = js_sys::Reflect::get(&loc, &"origin".into()).ok()?.as_string()?;
    gateway_url(base, &origin, gateway_all())
}

#[cfg(not(target_arch = "wasm32"))]
pub fn gateway_for(_base: &str) -> Option<String> {
    None
}

#[derive(Clone)]
pub struct RelayClient {
    /// The relay's address as communities name it.
    pub base: String,
    /// Where requests actually go: `base`; for a relay on this computer its
    /// loopback address; in a browser, for a plain-http relay, the page's
    /// own server's gateway to it ([`gateway_for`]).
    dial: String,
    http: reqwest::Client,
    socks5: Option<String>,
}

impl RelayClient {
    pub fn new(base: &str, http: reqwest::Client, socks5: Option<String>) -> Self {
        let base = base.trim_end_matches('/').to_owned();
        let dial = gateway_for(&base).unwrap_or_else(|| base.clone());
        Self { dial, base, http, socks5 }
    }

    /// Send requests to `dial` instead (a relay this computer hosts, reached
    /// on loopback), keeping `base` as its name.
    pub fn via(mut self, dial: &str) -> Self {
        self.dial = dial.trim_end_matches('/').to_owned();
        self
    }

    pub async fn info(&self) -> Result<RelayInfo, RelayError> {
        let r = self.http.get(format!("{}/v1/info", self.dial)).send().await?;
        if !r.status().is_success() {
            return Err(RelayError::Status(r.status().as_u16()));
        }
        json_capped(r, INFO_MAX).await
    }

    /// What making a proof of work for this relay takes, from its
    /// `/v1/info`. Fails for a relay on another proof-of-work version.
    pub async fn pow_params(&self) -> Result<PowParams, RelayError> {
        PowParams::from_info(&self.info().await?).map_err(RelayError::Pow)
    }

    /// Write a blob, solving the relay's proof of work off the async runtime.
    pub async fn post(&self, mailbox: MailboxId, blob: Vec<u8>, pow: &PowParams) -> Result<u64, RelayError> {
        let blob = std::sync::Arc::new(blob);
        let stamp = solve_pow(mailbox, blob.clone(), pow).await?;
        let r = self
            .http
            .post(format!("{}/v1/mbox/{}", self.dial, hex::encode(mailbox)))
            .header(POW_HEADER, stamp.header())
            .body(blob.as_ref().clone())
            .send()
            .await?;
        if !r.status().is_success() {
            return Err(RelayError::Status(r.status().as_u16()));
        }
        let resp: PostResponse = postcard::from_bytes(&body_capped(r, SMALL_MAX).await?)?;
        Ok(resp.seq)
    }

    pub async fn fetch(&self, req: &FetchRequest) -> Result<FetchResponse, RelayError> {
        let r = self
            .http
            .post(format!("{}/v1/fetch", self.dial))
            .body(postcard::to_stdvec(req).expect("serializable"))
            .send()
            .await?;
        if !r.status().is_success() {
            return Err(RelayError::Status(r.status().as_u16()));
        }
        Ok(postcard::from_bytes(&body_capped(r, fetch_cap(req.limit)).await?)?)
    }

    /// POST to a media endpoint with proof of work over the body.
    async fn media_post(&self, path: &str, body: Vec<u8>, pow: &PowParams) -> Result<reqwest::Response, RelayError> {
        let body = std::sync::Arc::new(body);
        let stamp = solve_pow(MEDIA_POW_TAG, body.clone(), pow).await?;
        let r = self.http.post(format!("{}{path}", self.dial)).header(POW_HEADER, stamp.header()).body(body.as_ref().clone()).send().await?;
        if !r.status().is_success() {
            return Err(RelayError::Status(r.status().as_u16()));
        }
        Ok(r)
    }

    /// Time-limited credentials for the relay's TURN server.
    pub async fn turn_credentials(&self, pow: &PowParams) -> Result<TurnCreds, RelayError> {
        let stamp = media_stamp(relay_secs(pow), umbra_crypto::random_bytes::<8>());
        json_capped(self.media_post("/v1/turn", stamp.to_vec(), pow).await?, SMALL_MAX).await
    }

    /// Join a forwarding room with an SDP offer. Returns the SDP answer.
    pub async fn sfu_join(&self, room: &[u8; 32], sid: &str, offer: &str, pow: &PowParams) -> Result<String, RelayError> {
        let body = serde_json::to_vec(&SfuJoin { sid: sid.to_owned(), offer: offer.to_owned(), ts: relay_secs(pow) })
            .map_err(|e| RelayError::Proxy(e.to_string()))?;
        let a: SfuAnswer = json_capped(self.media_post(&format!("/v1/sfu/{}", hex::encode(room)), body, pow).await?, SFU_ANSWER_MAX).await?;
        Ok(a.answer)
    }

    /// List this device's hop-network node in the relay's directory for the
    /// next ten minutes, or (`leave`) take it off.
    pub async fn announce_node(&self, node: NodeEntry, leave: bool, pow: &PowParams) -> Result<(), RelayError> {
        let body = postcard::to_stdvec(&NodeAnnounce { ts: relay_secs(pow), node, leave }).expect("serializable");
        let body = std::sync::Arc::new(body);
        let stamp = solve_pow(NODES_POW_TAG, body.clone(), pow).await?;
        let r = self.http.post(format!("{}/v1/nodes", self.dial)).header(POW_HEADER, stamp.header()).body(body.as_ref().clone()).send().await?;
        if !r.status().is_success() {
            return Err(RelayError::Status(r.status().as_u16()));
        }
        Ok(())
    }

    /// The hop-network nodes the relay lists.
    pub async fn nodes(&self) -> Result<Vec<NodeEntry>, RelayError> {
        let r = self.http.get(format!("{}/v1/nodes", self.dial)).send().await?;
        if !r.status().is_success() {
            return Err(RelayError::Status(r.status().as_u16()));
        }
        Ok(postcard::from_bytes(&body_capped(r, NODES_MAX).await?)?)
    }

    /// Host and port of the relay, as a hop-network exit is asked for it.
    pub fn host_port(&self) -> Option<(String, u16)> {
        let u = url::Url::parse(&self.base).ok()?;
        Some((u.host_str()?.trim_matches(['[', ']']).to_owned(), u.port_or_known_default()?))
    }

    /// The host part of the relay's address, as it goes into a `turn:` URI.
    /// `None` for addresses a WebRTC stack cannot reach, such as onion services.
    pub fn media_host(&self) -> Option<String> {
        let u = url::Url::parse(&self.base).ok()?;
        let h = u.host_str()?;
        (!h.ends_with(".onion")).then(|| h.to_owned())
    }

    fn ws_url(&self) -> Result<url::Url, RelayError> {
        let mut u = url::Url::parse(&format!("{}/v1/ws", self.dial)).map_err(|e| RelayError::Url(e.to_string()))?;
        let scheme = match u.scheme() {
            "https" => "wss",
            "http" => "ws",
            other => return Err(RelayError::Url(format!("unsupported scheme {other}"))),
        };
        u.set_scheme(scheme).map_err(|_| RelayError::Url("scheme".into()))?;
        Ok(u)
    }

    #[cfg(target_arch = "wasm32")]
    pub async fn connect_ws(&self) -> Result<WsStream, RelayError> {
        let url = self.ws_url()?;
        if self.socks5.is_some() {
            return Err(RelayError::Proxy("a browser cannot use a SOCKS5 proxy".into()));
        }
        WsStream::open(url.as_str()).map_err(|e| RelayError::Ws(e.to_string()))
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect_ws(&self) -> Result<WsStream, RelayError> {
        let url = self.ws_url()?;
        match &self.socks5 {
            None => Ok(tokio_tungstenite::connect_async(url.as_str()).await?.0),
            Some(proxy) => {
                let p = normalize_proxy(proxy)?;
                let paddr = format!("{}:{}", p.host_str().unwrap_or_default(), p.port().unwrap_or_default());
                let host = url.host_str().ok_or_else(|| RelayError::Url("no host".into()))?.to_owned();
                let port = url.port_or_known_default().unwrap_or(443);
                let target = (host.as_str(), port);
                let s = match p.password() {
                    Some(pw) => tokio_socks::tcp::Socks5Stream::connect_with_password(paddr.as_str(), target, p.username(), pw).await,
                    None => tokio_socks::tcp::Socks5Stream::connect(paddr.as_str(), target).await,
                }
                .map_err(|e| RelayError::Proxy(e.to_string()))?;
                let (ws, _) =
                    tokio_tungstenite::client_async_tls_with_config(url.as_str(), s.into_inner(), None, None).await?;
                Ok(ws)
            }
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub async fn ws_send(ws: &mut WsStream, m: &WsClientMsg) -> Result<(), RelayError> {
    ws.send(Message::Bytes(postcard::to_stdvec(m).expect("serializable"))).await.map_err(|e| RelayError::Ws(e.to_string()))
}

#[cfg(target_arch = "wasm32")]
pub async fn ws_recv(ws: &mut WsStream) -> Option<Result<WsServerMsg, RelayError>> {
    use gloo_net::websocket::WebSocketError;
    loop {
        match ws.next().await? {
            Ok(Message::Bytes(b)) => return Some(postcard::from_bytes(&b).map_err(RelayError::from)),
            Ok(Message::Text(_)) => continue,
            Err(WebSocketError::ConnectionClose(_)) => return None,
            Err(e) => return Some(Err(RelayError::Ws(e.to_string()))),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn ws_send(ws: &mut WsStream, m: &WsClientMsg) -> Result<(), RelayError> {
    ws.send(Message::Binary(postcard::to_stdvec(m).expect("serializable").into())).await?;
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn ws_recv(ws: &mut WsStream) -> Option<Result<WsServerMsg, RelayError>> {
    loop {
        match ws.next().await? {
            Ok(Message::Binary(b)) => return Some(postcard::from_bytes(&b).map_err(RelayError::from)),
            Ok(Message::Close(_)) => return None,
            Ok(_) => continue,
            Err(e) => return Some(Err(e.into())),
        }
    }
}

/// Download a small text document (such as a shared blocklist) through the
/// same proxy settings as relay traffic. Reads at most `max` bytes.
pub async fn fetch_text(socks5: Option<&str>, url: &str, max: usize) -> Result<String, RelayError> {
    let u = url::Url::parse(url).map_err(|e| RelayError::Url(e.to_string()))?;
    if !matches!(u.scheme(), "https" | "http") {
        return Err(RelayError::Url(format!("unsupported scheme {}", u.scheme())));
    }
    let r = http_client(socks5)?.get(u).send().await?;
    if !r.status().is_success() {
        return Err(RelayError::Status(r.status().as_u16()));
    }
    let body = body_capped(r, max).await.map_err(|e| match e {
        RelayError::TooLarge(_) => RelayError::Url(format!("document is larger than {max} bytes")),
        e => e,
    })?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn which_relays_go_through_the_web_servers_gateway() {
        let o = "https://umbra.example";
        // Plain http: always (the page may not open it), port kept.
        assert_eq!(gateway_url("http://1.2.3.4:7700", o, false).as_deref(), Some("https://umbra.example/v1/via/1.2.3.4:7700"));
        assert_eq!(gateway_url("http://relay.example/", o, false).as_deref(), Some("https://umbra.example/v1/via/relay.example"));
        // https: only when the user asked for everything through it.
        assert_eq!(gateway_url("https://relay.example", o, false), None);
        assert_eq!(gateway_url("https://relay.example", o, true).as_deref(), Some("https://umbra.example/v1/vias/relay.example"));
        assert_eq!(gateway_url("https://relay.example:8443", o, true).as_deref(), Some("https://umbra.example/v1/vias/relay.example:8443"));
        assert_eq!(gateway_url("https://[2606:4700::1]:8443", o, true).as_deref(), Some("https://umbra.example/v1/vias/%5B2606:4700::1%5D:8443"));
        // Never: this computer, onion services (Tor Browser only), paths.
        for all in [false, true] {
            for base in ["http://127.0.0.1:7700", "http://localhost:7700", "https://[::1]", "http://abcdefgh.onion", "https://abcdefgh.onion", "https://relay.example/sub"] {
                assert_eq!(gateway_url(base, o, all), None, "{base} {all}");
            }
        }
        // A plain-http page (development) uses it only when asked to.
        assert_eq!(gateway_url("http://1.2.3.4:7700", "http://localhost:5173", false), None);
        assert_eq!(gateway_url("https://relay.example", "http://localhost:5173", true).as_deref(), Some("http://localhost:5173/v1/vias/relay.example"));
        // Not a page.
        assert_eq!(gateway_url("https://relay.example", "null", true), None);
    }

    #[test]
    fn bounded_solver_matches_the_relay_and_stops() {
        let stop = std::sync::atomic::AtomicBool::new(false);
        let far = web_time::Instant::now() + Duration::from_secs(60);
        let n = solve_bounded(&[7; 32], &[8; 32], 5, b"body", 10, &stop, far).unwrap();
        assert!(pow::verify(&[7; 32], &[8; 32], b"body", &n, 10), "a stamp the relay accepts");
        assert_eq!(n.minute, 5);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(solve_bounded(&[7; 32], &[8; 32], 5, b"body", 64, &stop, far), None, "stops when told");
        let gone = std::sync::atomic::AtomicBool::new(false);
        assert_eq!(solve_bounded(&[7; 32], &[8; 32], 5, b"body", 64, &gone, web_time::Instant::now()), None, "stops at the deadline");
    }

    #[test]
    fn proxy_addresses_are_normalised_or_refused() {
        for ok in ["127.0.0.1:9050", " 127.0.0.1:9050 ", "socks5://127.0.0.1:9050", "socks5h://127.0.0.1:9050", "SOCKS5://127.0.0.1:9050"] {
            assert_eq!(normalize_proxy(ok).unwrap().as_str(), "socks5h://127.0.0.1:9050", "{ok}");
        }
        assert_eq!(normalize_proxy("user:pw@localhost:1080").unwrap().as_str(), "socks5h://user:pw@localhost:1080");
        assert_eq!(normalize_proxy("[::1]:9050").unwrap().port(), Some(9050));
        for bad in ["", "127.0.0.1", "http://127.0.0.1:8080", "https://proxy:443", "socks4://127.0.0.1:9050", "socks5h://:9050", "127.0.0.1:9050/path", "not a proxy"] {
            assert!(normalize_proxy(bad).is_err(), "{bad}");
        }
        // The clients refuse a bad address instead of connecting without it.
        assert!(http_client(Some("http://127.0.0.1:8080")).is_err());
        assert!(http_client(Some("127.0.0.1:9050")).is_ok());
    }
}
