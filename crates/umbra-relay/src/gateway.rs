//! A gateway to relays that speak only plain `http://`.
//!
//! A page served over https (the web edition, and the phone app installed
//! from it) is not allowed to open `http://` addresses. Relays hosted from the
//! desktop app have no certificate, so communities that list them were out of
//! reach from a browser. The web edition's own relay therefore forwards to
//! them: `/v1/via/<host:port>/v1/...` is that relay's `/v1/...`.
//!
//! What it forwards is what the relay API is anyway: padded ciphertext, with
//! proof of work checked by the relay at the far end. Only the relay API is
//! forwarded (never `/v1/admin`, `/metrics` or anything else), and only to
//! public addresses: a name that resolves to loopback, a private network,
//! link-local and the like is refused, and the connection goes to the
//! address that was checked, so a name cannot be re-pointed in between.
//! The far relay sees this server's address, not the browser's.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{
        FromRequestParts, Path, Request,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::any,
};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::{self, protocol::WebSocketConfig};
use umbra_proto::relay_api::POW_HEADER;

/// Name lookup and connecting, each.
const CONNECT_LIMIT: Duration = Duration::from_secs(10);
/// From sending a request to the far relay's response headers.
const ANSWER_LIMIT: Duration = Duration::from_secs(60);
/// Requests in flight through the gateway at once.
pub const MAX_REQUESTS: u64 = 512;
/// Live connections held open through the gateway at once.
pub const MAX_SOCKETS: u64 = 4096;
/// What one WebSocket message from the far relay, or one request body to
/// it, may be: a whole blob and then some.
const FAR_MESSAGE_MAX: usize = 4 * 1024 * 1024;

static REQUESTS: AtomicU64 = AtomicU64::new(0);
static SOCKETS: AtomicU64 = AtomicU64::new(0);

/// The gateway's routes, to merge into the relay's router.
pub fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new().route("/v1/via/{target}/v1/{*rest}", any(forward))
}

/// A slot counted in `n` while it lives.
struct Slot(&'static AtomicU64);

impl Slot {
    fn take(n: &'static AtomicU64, max: u64) -> Option<Self> {
        if n.fetch_add(1, Ordering::Relaxed) >= max {
            n.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(Self(n))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`; port 80 when none is given.
pub fn parse_target(t: &str) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = t.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        h.parse::<Ipv6Addr>().ok()?;
        let port = match after {
            "" => 80,
            p => p.strip_prefix(':')?.parse().ok()?,
        };
        (h.to_owned(), port)
    } else {
        let (h, port) = match t.split_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (t, 80),
        };
        let ok = !h.is_empty() && h.len() <= 253 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if !ok {
            return None;
        }
        (h.to_ascii_lowercase(), port)
    };
    (port != 0).then_some((host, port))
}

/// Whether an address is on the public internet: not this machine, not a
/// private or carrier-grade NAT network, not link-local, multicast,
/// documentation or reserved space, and not a translation prefix that could
/// lead to one of those.
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => public_v4(a),
        IpAddr::V6(a) => public_v6(a),
    }
}

fn public_v4(a: Ipv4Addr) -> bool {
    let [o0, o1, o2, _] = a.octets();
    !(a.is_unspecified()
        || a.is_loopback()
        || a.is_private()
        || a.is_link_local()
        || a.is_broadcast()
        || a.is_documentation()
        || a.is_multicast()
        || o0 == 0
        || (o0 == 100 && (o1 & 0xc0) == 64)
        || (o0 == 192 && o1 == 0 && o2 == 0)
        || (o0 == 198 && (o1 & 0xfe) == 18)
        || o0 >= 240)
}

fn public_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    !(a.is_unspecified()
        || a.is_loopback()
        || a.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        || (s[0] == 0x0064 && s[1] == 0xff9b)
        || s[0] == 0x2002
        || (s[0] == 0x2001 && s[1] == 0))
}

/// The relay API calls the gateway carries: `rest` is the path after `/v1/`.
fn allowed(method: &Method, rest: &str) -> bool {
    let hex32 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    match (method.as_str(), rest) {
        ("GET", "info" | "ws" | "nodes") => true,
        ("POST", "fetch" | "turn" | "nodes") => true,
        ("POST", r) => r.strip_prefix("mbox/").is_some_and(hex32) || r.strip_prefix("sfu/").is_some_and(hex32),
        _ => false,
    }
}

/// Look `host` up and connect to the first address, if every address it
/// has is public.
async fn connect(host: &str, port: u16) -> Result<TcpStream, (StatusCode, &'static str)> {
    let addrs: Vec<SocketAddr> = match tokio::time::timeout(CONNECT_LIMIT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(a)) => a.collect(),
        _ => return Err((StatusCode::BAD_GATEWAY, "relay name not found")),
    };
    if addrs.is_empty() {
        return Err((StatusCode::BAD_GATEWAY, "relay name not found"));
    }
    if !addrs.iter().all(|a| is_public(a.ip())) {
        return Err((StatusCode::FORBIDDEN, "not a public address"));
    }
    for a in addrs {
        if let Ok(Ok(s)) = tokio::time::timeout(CONNECT_LIMIT, TcpStream::connect(a)).await {
            let _ = s.set_nodelay(true);
            return Ok(s);
        }
    }
    Err((StatusCode::BAD_GATEWAY, "relay did not answer"))
}

async fn forward(Path((target, rest)): Path<(String, String)>, req: Request) -> Response {
    let Some((host, port)) = parse_target(&target) else {
        return (StatusCode::BAD_REQUEST, "bad relay address").into_response();
    };
    if !allowed(req.method(), &rest) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let authority = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    if rest == "ws" {
        let (mut parts, _) = req.into_parts();
        let Ok(up) = WebSocketUpgrade::from_request_parts(&mut parts, &()).await else {
            return (StatusCode::BAD_REQUEST, "expected a WebSocket").into_response();
        };
        let Some(slot) = Slot::take(&SOCKETS, MAX_SOCKETS) else { return StatusCode::SERVICE_UNAVAILABLE.into_response() };
        let stream = match connect(&host, port).await {
            Ok(s) => s,
            Err(e) => return e.into_response(),
        };
        let url = format!("ws://{authority}/v1/ws");
        let cfg = WebSocketConfig::default().max_message_size(Some(FAR_MESSAGE_MAX)).max_frame_size(Some(FAR_MESSAGE_MAX));
        let far = match tokio::time::timeout(ANSWER_LIMIT, tokio_tungstenite::client_async_with_config(url, stream, Some(cfg))).await {
            Ok(Ok((far, _))) => far,
            _ => return (StatusCode::BAD_GATEWAY, "relay refused the connection").into_response(),
        };
        return up.max_message_size(64 * 1024).on_upgrade(move |sock| pump(sock, far, slot));
    }
    let Some(_slot) = Slot::take(&REQUESTS, MAX_REQUESTS) else { return StatusCode::SERVICE_UNAVAILABLE.into_response() };
    let method = req.method().clone();
    let pow = req.headers().get(POW_HEADER).cloned();
    let ctype = req.headers().get(header::CONTENT_TYPE).cloned();
    let body: Bytes = match axum::body::to_bytes(req.into_body(), FAR_MESSAGE_MAX).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "body too large").into_response(),
    };
    let stream = match connect(&host, port).await {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let Ok((mut send, conn)) = hyper::client::conn::http1::handshake::<_, Body>(hyper_util::rt::TokioIo::new(stream)).await else {
        return (StatusCode::BAD_GATEWAY, "relay did not answer").into_response();
    };
    tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(600), conn).await;
    });
    let mut out = axum::http::Request::builder().method(method).uri(format!("/v1/{rest}")).header(header::HOST, authority);
    if let Some(p) = pow {
        out = out.header(POW_HEADER, p);
    }
    if let Some(c) = ctype {
        out = out.header(header::CONTENT_TYPE, c);
    }
    let Ok(out) = out.body(Body::from(body)) else { return StatusCode::BAD_REQUEST.into_response() };
    let answer = match tokio::time::timeout(ANSWER_LIMIT, send.send_request(out)).await {
        Ok(Ok(a)) => a,
        _ => return (StatusCode::BAD_GATEWAY, "relay did not answer").into_response(),
    };
    let (parts, incoming) = answer.into_parts();
    let mut resp = Response::new(Body::new(incoming));
    *resp.status_mut() = parts.status;
    if let Some(c) = parts.headers.get(header::CONTENT_TYPE) {
        resp.headers_mut().insert(header::CONTENT_TYPE, c.clone());
    }
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Carry binary messages both ways until either side closes.
async fn pump(near: WebSocket, far: tokio_tungstenite::WebSocketStream<TcpStream>, _slot: Slot) {
    let (mut near_tx, mut near_rx) = near.split();
    let (mut far_tx, mut far_rx) = far.split();
    let up = async {
        while let Some(Ok(m)) = near_rx.next().await {
            let m = match m {
                Message::Binary(b) => tungstenite::Message::Binary(b),
                Message::Close(_) => break,
                _ => continue,
            };
            if far_tx.send(m).await.is_err() {
                break;
            }
        }
        let _ = far_tx.close().await;
    };
    let down = async {
        while let Some(Ok(m)) = far_rx.next().await {
            let m = match m {
                tungstenite::Message::Binary(b) => Message::Binary(b),
                tungstenite::Message::Close(_) => break,
                _ => continue,
            };
            match tokio::time::timeout(crate::WS_SEND_TIMEOUT, near_tx.send(m)).await {
                Ok(Ok(())) => {}
                _ => break,
            }
        }
        let _ = near_tx.close().await;
    };
    tokio::select! {
        _ = up => {}
        _ = down => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn only_public_addresses() {
        for s in ["104.229.81.35", "8.8.8.8", "2606:4700::1111"] {
            assert!(is_public(ip(s)), "{s}");
        }
        for s in [
            "127.0.0.1", "10.1.2.3", "172.18.0.2", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "255.255.255.255",
            "192.0.0.8", "198.18.0.1", "240.0.0.1", "224.0.0.1", "::1", "::", "fd00::1", "fe80::1", "::ffff:127.0.0.1",
            "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::", "2001:db8::1",
        ] {
            assert!(!is_public(ip(s)), "{s}");
        }
    }

    #[test]
    fn targets() {
        assert_eq!(parse_target("104.229.81.35:7700"), Some(("104.229.81.35".into(), 7700)));
        assert_eq!(parse_target("Relay.Example.org"), Some(("relay.example.org".into(), 80)));
        assert_eq!(parse_target("[2606:4700::1]:7700"), Some(("2606:4700::1".into(), 7700)));
        for bad in ["", "a:b", "a:0", "user@host:1", "host/x", "[nope]:1", "a:1:2", "a b"] {
            assert_eq!(parse_target(bad), None, "{bad}");
        }
    }

    #[test]
    fn only_the_relay_api() {
        let h = "ab".repeat(32);
        assert!(allowed(&Method::GET, "info"));
        assert!(allowed(&Method::GET, "ws"));
        assert!(allowed(&Method::POST, &format!("mbox/{h}")));
        assert!(allowed(&Method::POST, &format!("sfu/{h}")));
        assert!(!allowed(&Method::DELETE, &format!("admin/blob/{h}")));
        assert!(!allowed(&Method::GET, "ip"));
        assert!(!allowed(&Method::POST, "mbox/../admin"));
        assert!(!allowed(&Method::GET, "via/x/v1/info"));
    }
}
