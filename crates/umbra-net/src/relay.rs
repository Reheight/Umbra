use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, tungstenite::Message};
use umbra_proto::{
    MailboxId, pow,
    relay_api::{
        FetchRequest, FetchResponse, MEDIA_POW_TAG, NODES_POW_TAG, NodeAnnounce, NodeEntry, POW_HEADER, PostResponse, RelayInfo, SfuAnswer, SfuJoin,
        TurnCreds, WsClientMsg, WsServerMsg, media_stamp,
    },
};

#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("websocket: {0}")]
    Ws(#[from] tokio_tungstenite::tungstenite::Error),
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
}

pub type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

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
pub fn http_client(socks5: Option<&str>) -> Result<reqwest::Client, RelayError> {
    crate::init_tls();
    let mut b = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(30))
        .user_agent("umbra")
        .pool_max_idle_per_host(4);
    if let Some(p) = socks5 {
        b = b.proxy(reqwest::Proxy::all(normalize_proxy(p)?.as_str()).map_err(RelayError::Http)?);
    }
    Ok(b.build()?)
}

#[derive(Clone)]
pub struct RelayClient {
    /// The relay's address as communities name it.
    pub base: String,
    /// Where requests actually go: `base`, or for a relay on this computer
    /// its loopback address.
    dial: String,
    http: reqwest::Client,
    socks5: Option<String>,
}

impl RelayClient {
    pub fn new(base: &str, http: reqwest::Client, socks5: Option<String>) -> Self {
        let base = base.trim_end_matches('/').to_owned();
        Self { dial: base.clone(), base, http, socks5 }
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
        Ok(r.json().await?)
    }

    /// Write a blob, solving the relay's proof of work off the async runtime.
    pub async fn post(&self, mailbox: MailboxId, blob: Vec<u8>, pow_bits: u32) -> Result<u64, RelayError> {
        let blob = std::sync::Arc::new(blob);
        let b2 = blob.clone();
        let nonce = tokio::task::spawn_blocking(move || pow::solve(&mailbox, &b2, pow_bits))
            .await
            .map_err(|e| RelayError::Proxy(e.to_string()))?;
        let r = self
            .http
            .post(format!("{}/v1/mbox/{}", self.dial, hex::encode(mailbox)))
            .header(POW_HEADER, nonce.to_string())
            .body(blob.as_ref().clone())
            .send()
            .await?;
        if !r.status().is_success() {
            return Err(RelayError::Status(r.status().as_u16()));
        }
        let resp: PostResponse = postcard::from_bytes(&r.bytes().await?)?;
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
        Ok(postcard::from_bytes(&r.bytes().await?)?)
    }

    /// POST to a media endpoint with proof of work over the body.
    async fn media_post(&self, path: &str, body: Vec<u8>, pow_bits: u32) -> Result<reqwest::Response, RelayError> {
        let body = std::sync::Arc::new(body);
        let b2 = body.clone();
        let nonce = tokio::task::spawn_blocking(move || pow::solve(&MEDIA_POW_TAG, &b2, pow_bits))
            .await
            .map_err(|e| RelayError::Proxy(e.to_string()))?;
        let r = self.http.post(format!("{}{path}", self.dial)).header(POW_HEADER, nonce.to_string()).body(body.as_ref().clone()).send().await?;
        if !r.status().is_success() {
            return Err(RelayError::Status(r.status().as_u16()));
        }
        Ok(r)
    }

    /// Time-limited credentials for the relay's TURN server.
    pub async fn turn_credentials(&self, pow_bits: u32) -> Result<TurnCreds, RelayError> {
        let stamp = media_stamp(umbra_proto::now_ms() / 1000, umbra_crypto::random_bytes::<8>());
        Ok(self.media_post("/v1/turn", stamp.to_vec(), pow_bits).await?.json().await?)
    }

    /// Join a forwarding room with an SDP offer. Returns the SDP answer.
    pub async fn sfu_join(&self, room: &[u8; 32], sid: &str, offer: &str, pow_bits: u32) -> Result<String, RelayError> {
        let body = serde_json::to_vec(&SfuJoin { sid: sid.to_owned(), offer: offer.to_owned(), ts: umbra_proto::now_ms() / 1000 })
            .map_err(|e| RelayError::Proxy(e.to_string()))?;
        let a: SfuAnswer = self.media_post(&format!("/v1/sfu/{}", hex::encode(room)), body, pow_bits).await?.json().await?;
        Ok(a.answer)
    }

    /// List this device's hop-network node in the relay's directory for the
    /// next ten minutes, or (`leave`) take it off.
    pub async fn announce_node(&self, node: NodeEntry, leave: bool, pow_bits: u32) -> Result<(), RelayError> {
        let body = postcard::to_stdvec(&NodeAnnounce { ts: umbra_proto::now_ms() / 1000, node, leave }).expect("serializable");
        let b2 = body.clone();
        let nonce = tokio::task::spawn_blocking(move || pow::solve(&NODES_POW_TAG, &b2, pow_bits))
            .await
            .map_err(|e| RelayError::Proxy(e.to_string()))?;
        let r = self.http.post(format!("{}/v1/nodes", self.dial)).header(POW_HEADER, nonce.to_string()).body(body).send().await?;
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
        Ok(postcard::from_bytes(&r.bytes().await?)?)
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

pub async fn ws_send(ws: &mut WsStream, m: &WsClientMsg) -> Result<(), RelayError> {
    ws.send(Message::Binary(postcard::to_stdvec(m).expect("serializable").into())).await?;
    Ok(())
}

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
    let mut r = http_client(socks5)?.get(u).send().await?;
    if !r.status().is_success() {
        return Err(RelayError::Status(r.status().as_u16()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = r.chunk().await? {
        if body.len() + chunk.len() > max {
            return Err(RelayError::Url(format!("document is larger than {max} bytes")));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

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
