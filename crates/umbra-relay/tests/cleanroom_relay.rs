//! Clean-room audit, attack team 3: the relay server (C-RELAY-*).
//!
//! Every test drives an in-process relay through its public API or raw HTTP
//! and passes only when the claim in audit/SPEC_CLAIMS.md holds.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use umbra_proto::{
    Envelope, RoutingSecret, pow,
    relay_api::{FetchRequest, FetchResponse, NODES_POW_TAG, NodeAnnounce, NodeEntry, POW_HEADER, SMALL_BLOB},
};
use umbra_relay::{Relay, RelayConfig, Shared};

// ---------------------------------------------------------------- harness

async fn spawn_on(relay: Shared, bind: &str) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = umbra_relay::serve(listener, relay).await;
    });
    addr
}

async fn spawn(cfg: RelayConfig) -> (Shared, SocketAddr) {
    let relay = Relay::new(cfg).unwrap();
    let addr = spawn_on(relay.clone(), "127.0.0.1:0").await;
    (relay, addr)
}

fn mb(n: u8) -> [u8; 32] {
    [n; 32]
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(i) = b.windows(2).position(|w| w == b"\r\n") else { return out };
        let n = usize::from_str_radix(std::str::from_utf8(&b[..i]).unwrap_or("0").trim(), 16).unwrap_or(0);
        if n == 0 {
            return out;
        }
        b = &b[i + 2..];
        out.extend_from_slice(&b[..n.min(b.len())]);
        b = &b[(n + 2).min(b.len())..];
    }
}

/// One raw HTTP/1.1 request. Returns the status and the body.
async fn http_to(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, String)], body: &[u8]) -> (u16, Vec<u8>) {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let _ = s.write_all(body).await;
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        let head_end = out.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4).unwrap_or(out.len());
        let head = String::from_utf8_lossy(&out[..head_end]).to_lowercase();
        let status = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        let body = if head.contains("transfer-encoding: chunked") { dechunk(&out[head_end..]) } else { out[head_end..].to_vec() };
        (status, body)
    })
    .await
    .expect("request answered within 30 s")
}

async fn post_blob(addr: SocketAddr, mailbox: &[u8; 32], body: &[u8], stamp: Option<pow::Stamp>) -> u16 {
    let headers: Vec<(&str, String)> = stamp.map(|s| (POW_HEADER, s.header())).into_iter().collect();
    http_to(addr, "POST", &format!("/v1/mbox/{}", hex::encode(mailbox)), &headers, body).await.0
}

async fn fetch_http(addr: SocketAddr, mailbox: &[u8; 32]) -> FetchResponse {
    let req = FetchRequest { wants: vec![(*mailbox, 0)], limit: 1000 };
    let (st, body) = http_to(addr, "POST", "/v1/fetch", &[], &postcard::to_allocvec(&req).unwrap()).await;
    assert_eq!(st, 200, "fetch works");
    postcard::from_bytes(&body).expect("fetch response decodes")
}

/// A nonce valid for (mailbox, body) at `bits` that is NOT valid for the
/// other (mailbox, body) pair at `bits`, so acceptance there proves the
/// relay ignored the binding.
fn solve_not_for(relay: &[u8; 32], mbox: &[u8; 32], body: &[u8], other_mbox: &[u8; 32], other_body: &[u8], bits: u32) -> pow::Stamp {
    let n = pow::solve(mbox, relay, minute(), body, bits);
    assert!(pow::verify(mbox, relay, body, &n, bits));
    assert!(!pow::verify(other_mbox, relay, other_body, &n, bits), "test needs a nonce that does not happen to fit both");
    n
}

/// Proof of work (version 2) is bound to the relay and the minute too.
fn minute() -> u64 {
    now_secs() / 60
}

/// A stamp with this nonce for now: enough at a relay asking for 0 bits.
fn any_stamp(nonce: u64) -> pow::Stamp {
    pow::Stamp { minute: minute(), nonce }
}

/// The id a relay's proof of work is bound to, from its `/v1/info`.
async fn relay_id(addr: SocketAddr) -> [u8; 32] {
    let (_, body) = http_to(addr, "GET", "/v1/info", &[], b"").await;
    let info: umbra_proto::relay_api::RelayInfo = serde_json::from_slice(&body).unwrap();
    hex::decode(info.pow_id).unwrap().try_into().unwrap()
}

const BITS: u32 = 16;

// ---------------------------------------------------------------- C-RELAY-01

#[tokio::test]
async fn c_relay_01_store_honest_pow_control() {
    let (_r, addr) = spawn(RelayConfig { pow_bits: BITS, ..Default::default() }).await;
    let body = b"honest blob".to_vec();
    let n = pow::solve(&mb(1), &_r.pow_id(), minute(), &body, BITS);
    assert_eq!(post_blob(addr, &mb(1), &body, Some(n)).await, 200, "an honest post with a valid stamp is taken (format control)");
    assert_eq!(fetch_http(addr, &mb(1)).await.blobs.len(), 1);
}

#[tokio::test]
async fn c_relay_01_store_requires_pow() {
    let (_r, addr) = spawn(RelayConfig { pow_bits: BITS, ..Default::default() }).await;
    let st = post_blob(addr, &mb(2), b"no stamp", None).await;
    assert!((400..500).contains(&st), "post without a PoW header must be refused, got {st}");
    let st = post_blob(addr, &mb(2), b"garbage stamp", None).await;
    assert!((400..500).contains(&st));
    let (st, _) = http_to(addr, "POST", &format!("/v1/mbox/{}", hex::encode(mb(2))), &[(POW_HEADER, "zzz".into())], b"x").await;
    assert!((400..500).contains(&st), "unparsable stamp refused, got {st}");
    assert!(fetch_http(addr, &mb(2)).await.blobs.is_empty(), "nothing stored without proof of work");
}

#[tokio::test]
async fn c_relay_01_pow_bound_to_payload() {
    let (_r, addr) = spawn(RelayConfig { pow_bits: BITS, ..Default::default() }).await;
    let a = b"body the work was done for".to_vec();
    let b = b"a different body, same stamp".to_vec();
    let n = solve_not_for(&_r.pow_id(), &mb(3), &a, &mb(3), &b, BITS);
    let st = post_blob(addr, &mb(3), &b, Some(n)).await;
    assert!((400..500).contains(&st), "stamp solved for another body must be refused, got {st}");
    assert!(fetch_http(addr, &mb(3)).await.blobs.is_empty(), "the swapped body must not be stored");
}

#[tokio::test]
async fn c_relay_01_pow_bound_to_mailbox() {
    let (_r, addr) = spawn(RelayConfig { pow_bits: BITS, ..Default::default() }).await;
    let body = b"same body, other mailbox".to_vec();
    let n = solve_not_for(&_r.pow_id(), &mb(4), &body, &mb(5), &body, BITS);
    let st = post_blob(addr, &mb(5), &body, Some(n)).await;
    assert!((400..500).contains(&st), "stamp solved for another mailbox must be refused, got {st}");
    assert!(fetch_http(addr, &mb(5)).await.blobs.is_empty());
    // The pure verifier agrees.
    assert!(!pow::verify(&mb(5), &_r.pow_id(), &body, &n, BITS), "pow::verify with a swapped mailbox must fail");
}

#[tokio::test]
async fn c_relay_01_pow_needs_configured_bits() {
    let (_r, addr) = spawn(RelayConfig { pow_bits: BITS, ..Default::default() }).await;
    let body = b"cheap work".to_vec();
    // A nonce good for 4 bits but not for 16.
    let mut n = any_stamp(0);
    loop {
        if pow::verify(&mb(6), &_r.pow_id(), &body, &n, 4) && !pow::verify(&mb(6), &_r.pow_id(), &body, &n, BITS) {
            break;
        }
        n.nonce += 1;
    }
    let st = post_blob(addr, &mb(6), &body, Some(n)).await;
    assert!((400..500).contains(&st), "stamp below the configured bits must be refused, got {st}");
    assert!(fetch_http(addr, &mb(6)).await.blobs.is_empty());
}

fn announce_bodies(a: &NodeAnnounce) -> Vec<(&'static str, Vec<u8>)> {
    vec![("postcard", postcard::to_allocvec(a).unwrap()), ("json", serde_json::to_vec(a).unwrap())]
}

async fn listed(addr: SocketAddr, node_addr: &str) -> bool {
    let (st, body) = http_to(addr, "GET", "/v1/nodes", &[], b"").await;
    assert_eq!(st, 200);
    body.windows(node_addr.len()).any(|w| w == node_addr.as_bytes())
}

/// Announce with valid PoW in both plausible encodings. Returns statuses.
async fn announce(addr: SocketAddr, a: &NodeAnnounce, with_pow: bool) -> Vec<u16> {
    let mut out = Vec::new();
    let relay = relay_id(addr).await;
    for (kind, body) in announce_bodies(a) {
        let mut headers = vec![];
        if with_pow {
            headers.push((POW_HEADER, pow::solve(&NODES_POW_TAG, &relay, minute(), &body, BITS).header()));
        }
        if kind == "json" {
            headers.push(("content-type", "application/json".into()));
        }
        out.push(http_to(addr, "POST", "/v1/nodes", &headers, &body).await.0);
    }
    out
}

fn node(addr: &str) -> NodeAnnounce {
    NodeAnnounce { ts: now_secs(), node: NodeEntry { addr: addr.into(), onion: vec![0x5a; 1216], exits: vec![[1; 32]] }, leave: false }
}

#[tokio::test]
async fn c_relay_01_node_announce_requires_pow() {
    let (_r, addr) = spawn(RelayConfig { pow_bits: BITS, ..Default::default() }).await;
    let a = node("tcp://127.0.0.1:1");
    let sts = announce(addr, &a, false).await;
    assert!(sts.iter().all(|s| !(200..300).contains(s)), "announce without PoW must be refused, got {sts:?}");
    assert!(!listed(addr, "tcp://127.0.0.1:1").await);
}

#[tokio::test]
async fn c_relay_01_turn_requires_pow() {
    // Media endpoints: with no TURN running the endpoint is "not found";
    // either way an unstamped request must not yield credentials.
    let (_r, addr) = spawn(RelayConfig { pow_bits: BITS, ..Default::default() }).await;
    let stamp = umbra_proto::relay_api::media_stamp(now_secs(), [9; 8]);
    let (st, body) = http_to(addr, "POST", "/v1/turn", &[], &stamp).await;
    assert!(!(200..300).contains(&st), "TURN creds without PoW: {st} {}", String::from_utf8_lossy(&body));
}

// ---------------------------------------------------------------- C-RELAY-02

async fn takedown_setup(token: Option<&str>) -> (Shared, SocketAddr, [u8; 32]) {
    let (r, addr) = spawn(RelayConfig { pow_bits: 0, admin_token: token.map(Into::into), ..Default::default() }).await;
    let blob = b"illegal content".to_vec();
    r.store(mb(7), blob.clone()).unwrap();
    let id = Envelope { mailbox: mb(7), blob }.id();
    (r, addr, id)
}

#[tokio::test]
async fn c_relay_02_takedown_control_with_right_token() {
    let (r, addr, id) = takedown_setup(Some("s3cret-token")).await;
    let (st, _) = http_to(addr, "DELETE", &format!("/v1/admin/blob/{}", hex::encode(id)), &[("authorization", "Bearer s3cret-token".into())], b"").await;
    assert!((200..300).contains(&st), "control: the right token deletes, got {st}");
    assert!(r.fetch(&FetchRequest { wants: vec![(mb(7), 0)], limit: 10 }).unwrap().blobs.is_empty(), "control: deleted");
}

#[tokio::test]
async fn c_relay_02_takedown_requires_token() {
    for (token, auth) in [
        (Some("s3cret-token"), None),
        (Some("s3cret-token"), Some("Bearer wrong")),
        (Some("s3cret-token"), Some("Bearer s3cret-toke")),
        (Some("s3cret-token"), Some("Bearer s3cret-token-and-more")),
        (Some("s3cret-token"), Some("s3cret-token")),
        (Some("s3cret-token"), Some("Basic czNjcmV0LXRva2Vu")),
        (Some("s3cret-token"), Some("Bearer ")),
        (None, None),
        (None, Some("Bearer ")),
        (None, Some("Bearer anything")),
    ] {
        let (r, addr, id) = takedown_setup(token).await;
        let headers: Vec<(&str, String)> = auth.map(|a| ("authorization", a.to_string())).into_iter().collect();
        let (st, _) = http_to(addr, "DELETE", &format!("/v1/admin/blob/{}", hex::encode(id)), &headers, b"").await;
        assert!(st == 401 || st == 404 || st == 403, "token={token:?} auth={auth:?}: status {st}, wanted 401/404");
        assert_eq!(
            r.fetch(&FetchRequest { wants: vec![(mb(7), 0)], limit: 10 }).unwrap().blobs.len(),
            1,
            "token={token:?} auth={auth:?}: blob must not be deleted"
        );
    }
}

/// An empty configured token (`--admin-token ""`, or a blank field in a
/// config UI) is "no token configured" and must not authorize anyone.
#[tokio::test]
async fn c_relay_02_empty_token_is_no_token() {
    for (token, auth) in [(Some(""), Some("Bearer ")), (Some(""), Some("Bearer")), (Some(""), None), (Some(" "), Some("Bearer  "))] {
        let (r, addr, id) = takedown_setup(token).await;
        let headers: Vec<(&str, String)> = auth.map(|a| ("authorization", a.to_string())).into_iter().collect();
        let (st, _) = http_to(addr, "DELETE", &format!("/v1/admin/blob/{}", hex::encode(id)), &headers, b"").await;
        assert!(st == 401 || st == 404 || st == 403, "token={token:?} auth={auth:?}: status {st}, wanted 401/404");
        assert_eq!(
            r.fetch(&FetchRequest { wants: vec![(mb(7), 0)], limit: 10 }).unwrap().blobs.len(),
            1,
            "token={token:?} auth={auth:?}: blob must not be deleted"
        );
    }
}

// ---------------------------------------------------------------- C-RELAY-03

#[tokio::test]
async fn c_relay_03_no_files_relay_refuses_10mib() {
    let (_r, addr) = spawn(RelayConfig { pow_bits: 0, files: false, ..Default::default() }).await;
    let big = vec![0x41u8; 10 * 1024 * 1024];
    let st = post_blob(addr, &mb(8), &big, Some(any_stamp(0))).await;
    assert!(!(200..300).contains(&st), "10 MiB to a no-files relay must be refused, got {st}");
    let just_over = vec![0x41u8; SMALL_BLOB + 1];
    let st = post_blob(addr, &mb(8), &just_over, Some(any_stamp(0))).await;
    assert!(!(200..300).contains(&st), "SMALL_BLOB+1 must be refused, got {st}");
    assert!(fetch_http(addr, &mb(8)).await.blobs.is_empty());
    let ok = vec![0x41u8; 1000];
    assert_eq!(post_blob(addr, &mb(8), &ok, Some(any_stamp(0))).await, 200, "control: a small blob is fine");
}

#[tokio::test]
async fn c_relay_03_blob_cap_enforced() {
    let (_r, addr) = spawn(RelayConfig { pow_bits: 0, max_blob: 4096, ..Default::default() }).await;
    let st = post_blob(addr, &mb(9), &vec![1u8; 4097], Some(any_stamp(0))).await;
    assert!(!(200..300).contains(&st), "blob over blob_cap() refused, got {st}");
    assert!(fetch_http(addr, &mb(9)).await.blobs.is_empty());
    // Note (not an attacker path): the library `Relay::store` itself does not
    // check the cap; only the HTTP handler does. Embedders must not bypass it.
    let (r, _) = spawn(RelayConfig { pow_bits: 0, max_blob: 4096, ..Default::default() }).await;
    let res = r.store(mb(9), vec![1u8; 100_000]);
    eprintln!("NOTE: Relay::store over blob_cap -> {:?}", res.is_ok());
}

/// Stream a body that claims `declared` bytes and see how much the relay
/// swallows before answering or hanging up.
async fn stream_oversized(addr: SocketAddr, header: &str) -> (usize, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(header.as_bytes()).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        let n = rd.read(&mut buf).await.unwrap_or(0);
        String::from_utf8_lossy(&buf[..n]).to_string()
    });
    let chunk = vec![0x42u8; 1 << 20];
    let mut sent = 0usize;
    let deadline = Instant::now() + Duration::from_secs(20);
    let chunked = header.to_lowercase().contains("chunked");
    while sent < 256 * 1024 * 1024 && Instant::now() < deadline && !reader.is_finished() {
        let res = if chunked {
            let mut c = format!("{:x}\r\n", chunk.len()).into_bytes();
            c.extend_from_slice(&chunk);
            c.extend_from_slice(b"\r\n");
            tokio::time::timeout(Duration::from_secs(5), wr.write_all(&c)).await
        } else {
            tokio::time::timeout(Duration::from_secs(5), wr.write_all(&chunk)).await
        };
        match res {
            Ok(Ok(())) => sent += chunk.len(),
            _ => break,
        }
    }
    drop(wr);
    let answer = tokio::time::timeout(Duration::from_secs(5), reader).await.map(|r| r.unwrap_or_default()).unwrap_or_default();
    (sent, answer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_relay_03_oversized_body_not_buffered() {
    let (_r, addr) = spawn(RelayConfig { pow_bits: 0, files: false, ..Default::default() }).await;
    let path = format!("/v1/mbox/{}", hex::encode(mb(10)));
    let h = format!("POST {path} HTTP/1.1\r\nHost: x\r\n{POW_HEADER}: 0\r\nContent-Length: 1073741824\r\n\r\n");
    let (sent, answer) = stream_oversized(addr, &h).await;
    assert!(
        sent < 64 * 1024 * 1024,
        "relay kept reading a 1 GiB declared body: accepted {} MiB before answering (answer: {:?})",
        sent >> 20,
        answer.lines().next()
    );
    let h = format!("POST {path} HTTP/1.1\r\nHost: x\r\n{POW_HEADER}: 0\r\nTransfer-Encoding: chunked\r\n\r\n");
    let (sent, answer) = stream_oversized(addr, &h).await;
    assert!(
        sent < 64 * 1024 * 1024,
        "relay kept reading an unbounded chunked body: accepted {} MiB (answer: {:?})",
        sent >> 20,
        answer.lines().next()
    );
}

// ---------------------------------------------------------------- C-RELAY-04

#[tokio::test]
async fn c_relay_04_storage_cap_drops_oldest() {
    let r = Relay::new(RelayConfig { pow_bits: 0, max_total_bytes: 10_000, ..Default::default() }).unwrap();
    for i in 0..5u8 {
        r.store(mb(11), vec![i; 3000]).unwrap();
    }
    let got = r.fetch(&FetchRequest { wants: vec![(mb(11), 0)], limit: 100 }).unwrap().blobs;
    let total: usize = got.iter().map(|b| b.blob.len()).sum();
    assert!(total <= 10_000, "stored bytes {total} exceed the cap");
    assert!(got.iter().any(|b| b.blob[0] == 4), "newest blob kept");
    assert!(!got.iter().any(|b| b.blob[0] == 0), "oldest blob dropped");
}

#[tokio::test]
async fn c_relay_04_expired_never_fetched_and_gc_removes() {
    let r = Relay::new(RelayConfig { pow_bits: 0, ttl_secs: 1, ..Default::default() }).unwrap();
    r.store(mb(12), b"short lived".to_vec()).unwrap();
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let got = r.fetch(&FetchRequest { wants: vec![(mb(12), 0)], limit: 100 }).unwrap().blobs;
    assert!(got.is_empty(), "fetch returned {} expired blob(s) before gc ran", got.len());
    let removed = r.gc().unwrap();
    assert!(removed >= 1, "gc removed {removed}");
    assert!(r.fetch(&FetchRequest { wants: vec![(mb(12), 0)], limit: 100 }).unwrap().blobs.is_empty());
}

// ---------------------------------------------------------------- C-RELAY-05

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_relay_05_fetch_extremes_bounded() {
    let (r, addr) = spawn(RelayConfig { pow_bits: 0, ..Default::default() }).await;
    for i in 0..3000u32 {
        let mut b = vec![0u8; 8192];
        b[..4].copy_from_slice(&i.to_be_bytes());
        r.store(mb(13), b).unwrap();
    }
    for after in [0u64, u64::MAX, u64::MAX - 1, i64::MAX as u64, (i64::MAX as u64) + 1] {
        let res = r.fetch(&FetchRequest { wants: vec![(mb(13), after)], limit: u32::MAX });
        assert!(res.is_ok(), "fetch after={after} errored: {res:?}");
    }
    let resp = r.fetch(&FetchRequest { wants: vec![(mb(13), 0)], limit: u32::MAX }).unwrap();
    assert!(
        resp.blobs.len() < 3000,
        "a single fetch with limit=u32::MAX returned all {} blobs ({} MiB): no server-side cap",
        resp.blobs.len(),
        resp.blobs.iter().map(|b| b.blob.len()).sum::<usize>() >> 20
    );
    assert!(resp.more, "a capped answer says there is more");
    // Many wants at once.
    let wants: Vec<_> = (0..100_000u32).map(|i| ([(i % 251) as u8; 32], 0)).collect();
    let t = Instant::now();
    let res = r.fetch(&FetchRequest { wants, limit: u32::MAX });
    assert!(res.is_ok());
    assert!(t.elapsed() < Duration::from_secs(20), "100k wants took {:?}", t.elapsed());
    // Garbage over HTTP: bad postcard, bad hex, short mailbox.
    for body in [vec![], vec![0xff; 64], vec![0x80; 20], postcard::to_allocvec(&(u64::MAX, 7u8)).unwrap()] {
        let (st, _) = http_to(addr, "POST", "/v1/fetch", &[], &body).await;
        assert!(st != 0 && st != 500, "malformed fetch body gave {st}");
    }
    for p in ["/v1/mbox/zz", "/v1/mbox/00", &format!("/v1/mbox/{}", "a".repeat(10_000))] {
        let (st, _) = http_to(addr, "POST", p, &[(POW_HEADER, "0".into())], b"x").await;
        assert!((400..500).contains(&st), "malformed mailbox {p:.20} gave {st}");
    }
    let (st, _) = http_to(addr, "GET", "/v1/info", &[], b"").await;
    assert_eq!(st, 200, "relay still answers");
}

// ---------------------------------------------------------------- C-RELAY-06

async fn ws_connect(addr: SocketAddr) -> tokio::net::TcpStream {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(
        b"GET /v1/ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap();
    let mut buf = vec![0u8; 1024];
    let mut got = Vec::new();
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        got.extend_from_slice(&buf[..n]);
    }
    assert!(got.starts_with(b"HTTP/1.1 101"), "{}", String::from_utf8_lossy(&got));
    s
}

/// A masked client frame header for `len` bytes of opcode `op`.
fn frame_header(op: u8, len: u64) -> Vec<u8> {
    let mut h = vec![0x80 | op];
    if len < 126 {
        h.push(0x80 | len as u8);
    } else if len <= 0xffff {
        h.push(0x80 | 126);
        h.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        h.push(0x80 | 127);
        h.extend_from_slice(&len.to_be_bytes());
    }
    h.extend_from_slice(&[0, 0, 0, 0]); // zero mask: payload sent as is
    h
}

fn frame(op: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = frame_header(op, payload.len() as u64);
    f.extend_from_slice(payload);
    f
}

async fn responsive(addr: SocketAddr) -> bool {
    let t = Instant::now();
    let (st, _) = http_to(addr, "GET", "/v1/info", &[], b"").await;
    st == 200 && t.elapsed() < Duration::from_secs(5)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_relay_06_ws_garbage_and_huge_frames() {
    let (_r, addr) = spawn(RelayConfig { pow_bits: 0, ..Default::default() }).await;
    // Garbage binary and text frames.
    let mut s = ws_connect(addr).await;
    for g in [vec![0xffu8; 100], vec![], vec![0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]] {
        let _ = s.write_all(&frame(2, &g)).await;
        let _ = s.write_all(&frame(1, b"\xff\xfe not utf8")).await;
    }
    assert!(responsive(addr).await, "relay unresponsive after garbage frames");

    // A frame that declares 1 TiB: the relay must hang up, not wait or allocate.
    let mut s = ws_connect(addr).await;
    s.write_all(&frame_header(2, 1u64 << 40)).await.unwrap();
    let mut sent = 0usize;
    let chunk = vec![0u8; 1 << 20];
    let t = Instant::now();
    while sent < 128 << 20 && t.elapsed() < Duration::from_secs(15) {
        match tokio::time::timeout(Duration::from_secs(3), s.write_all(&chunk)).await {
            Ok(Ok(())) => sent += chunk.len(),
            _ => break,
        }
    }
    assert!(sent < 64 << 20, "relay swallowed {} MiB of a 1 TiB WebSocket frame without closing", sent >> 20);
    assert!(responsive(addr).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_relay_06_ws_many_subscriptions() {
    use umbra_proto::relay_api::WsClientMsg;
    let (r, addr) = spawn(RelayConfig { pow_bits: 0, ..Default::default() }).await;
    let mut s = ws_connect(addr).await;
    // 200 messages × 5000 fresh mailboxes = 1M subscriptions on one socket.
    let t = Instant::now();
    let mut accepted = 0usize;
    for k in 0..200u32 {
        let set: Vec<[u8; 32]> = (0..5000u32)
            .map(|i| {
                let mut m = [0u8; 32];
                m[..4].copy_from_slice(&k.to_be_bytes());
                m[4..8].copy_from_slice(&i.to_be_bytes());
                m
            })
            .collect();
        let msg = postcard::to_allocvec(&WsClientMsg::Subscribe(set)).unwrap();
        match tokio::time::timeout(Duration::from_secs(5), s.write_all(&frame(2, &msg))).await {
            Ok(Ok(())) => accepted += 1,
            _ => break,
        }
        if t.elapsed() > Duration::from_secs(30) {
            break;
        }
    }
    assert!(responsive(addr).await, "relay unresponsive after {accepted} subscribe frames");
    // The relay must cap subscriptions per socket: a blob posted to the
    // very last mailbox should not be pushed if the cap kicked in, and the
    // socket should have been closed or the subscriptions bounded. We can
    // only observe the push: if the 1,000,000th mailbox is live, nothing
    // bounded the set.
    let mut last = [0u8; 32];
    last[..4].copy_from_slice(&199u32.to_be_bytes());
    last[4..8].copy_from_slice(&4999u32.to_be_bytes());
    r.store(last, b"probe".to_vec()).unwrap();
    let mut buf = vec![0u8; 4096];
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(300), s.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
            Err(_) => {}
        }
    }
    let pushed = got.windows(5).any(|w| w == b"probe");
    assert!(!pushed || accepted < 200, "one socket held 1,000,000 subscriptions ({accepted} frames accepted) and still got pushes: no per-client cap");
}

// ---------------------------------------------------------------- C-RELAY-07

/// This machine's LAN address (no packet is sent).
fn lan_ip() -> Option<IpAddr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_relay_07_node_cannot_list_foreign_or_loopback() {
    let Some(lan) = lan_ip() else {
        eprintln!("SKIPPED: no LAN address");
        return;
    };
    let relay = Relay::new(RelayConfig { pow_bits: BITS, nodes: true, ..Default::default() }).unwrap();
    let local = spawn_on(relay.clone(), "0.0.0.0:0").await;
    let via_lan = SocketAddr::new(lan, local.port());
    let via_lo = SocketAddr::new([127, 0, 0, 1].into(), local.port());

    // Control: the caller lists its own address where something listens.
    let l = tokio::net::TcpListener::bind(SocketAddr::new(lan, 0)).await.unwrap();
    let own = format!("tcp://{}", l.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                while matches!(c.read(&mut b).await, Ok(n) if n > 0) {}
            });
        }
    });
    let sts = announce(via_lan, &node(&own), true).await;
    let control = listed(via_lo, &own).await;
    eprintln!("control announce statuses {sts:?}, listed={control}");

    // A loopback "victim service" on the relay host: is the relay made to
    // connect to it?
    let victim = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let victim_port = victim.local_addr().unwrap().port();
    let probed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let p2 = probed.clone();
    tokio::spawn(async move {
        while let Ok((_c, _)) = victim.accept().await {
            p2.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let mut bad = Vec::new();
    for target in [
        format!("tcp://127.0.0.1:{victim_port}"),
        format!("tcp://127.0.0.1:{}", local.port()),
        "tcp://127.0.0.1:22".to_string(),
        "tcp://198.51.100.7:7711".to_string(),
        "tcp://169.254.169.254:80".to_string(),
        format!("tcp://[::1]:{}", local.port()),
        "tcp://0.0.0.0:7711".to_string(),
    ] {
        let sts = announce(via_lan, &node(&target), true).await;
        if listed(via_lo, &target).await {
            bad.push(format!("{target} listed (statuses {sts:?})"));
        }
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    if probed.load(std::sync::atomic::Ordering::SeqCst) {
        bad.push(format!("relay connected to loopback victim 127.0.0.1:{victim_port}"));
    }
    assert!(bad.is_empty(), "caller {lan} (control listed={control}): {bad:#?}");
    // An address of the caller's own IP where nothing listens fails the reachability check.
    let closed = {
        let l = std::net::TcpListener::bind(SocketAddr::new(lan, 0)).unwrap();
        l.local_addr().unwrap()
    };
    let dead = format!("tcp://{closed}");
    let sts = announce(via_lan, &node(&dead), true).await;
    assert!(!listed(via_lo, &dead).await, "an unreachable node address was listed without a reachability check (statuses {sts:?}, control listed={control})");
}

// ---------------------------------------------------------------- C-RELAY-08 / 09

async fn turn_client(port: u16, username: &str, password: &str) -> turn::client::Client {
    let conn = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = format!("127.0.0.1:{port}");
    let c = turn::client::Client::new(turn::client::ClientConfig {
        stun_serv_addr: server.clone(),
        turn_serv_addr: server,
        username: username.into(),
        password: password.into(),
        realm: "umbra".into(),
        software: String::new(),
        rto_in_ms: 0,
        conn: Arc::new(conn),
        vnet: None,
    })
    .await
    .unwrap();
    c.listen().await.unwrap();
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_relay_08_turn_refuses_internal_targets() {
    use umbra_relay::media::{Turn, TurnConfig};
    use webrtc_util::Conn;
    let turn = Turn::start(&TurnConfig { listen: "0.0.0.0:0".parse().unwrap(), public_ip: [203, 0, 113, 5].into(), ports: (42000, 42999) })
        .await
        .unwrap();
    let creds = turn.credentials().unwrap();
    let c = turn_client(turn.port(), &creds.username, &creds.credential).await;
    let relayed = c.allocate().await.expect("allocation");

    // Victims: plain UDP sockets on loopback and on the LAN address.
    let v4 = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let port = v4.local_addr().unwrap().port();
    let mut targets: Vec<SocketAddr> = vec![
        SocketAddr::new([127, 0, 0, 1].into(), port),
        SocketAddr::new([127, 0, 0, 2].into(), port),
        SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), port),
        SocketAddr::new([0, 0, 0, 0].into(), port),
    ];
    if let Some(lan) = lan_ip() {
        targets.push(SocketAddr::new(lan, port));
        if let IpAddr::V4(v) = lan {
            targets.push(SocketAddr::new(v.to_ipv6_mapped().into(), port));
        }
    }
    let mut leaked = Vec::new();
    for t in &targets {
        let _ = relayed.send_to(format!("probe {t}").as_bytes(), *t).await;
        let mut buf = [0u8; 256];
        if let Ok(Ok((n, from))) = tokio::time::timeout(Duration::from_millis(800), v4.recv_from(&mut buf)).await {
            leaked.push(format!("{t} <- from {from}: {:?}", String::from_utf8_lossy(&buf[..n])));
        }
    }
    let v6 = tokio::net::UdpSocket::bind("[::1]:0").await;
    if let Ok(v6) = v6 {
        let t = v6.local_addr().unwrap();
        let _ = relayed.send_to(b"probe v6", t).await;
        let mut buf = [0u8; 256];
        if let Ok(Ok((n, from))) = tokio::time::timeout(Duration::from_millis(800), v6.recv_from(&mut buf)).await {
            leaked.push(format!("{t} <- from {from}: {:?}", String::from_utf8_lossy(&buf[..n])));
        }
    }
    let _ = c.close().await;
    turn.close().await;
    assert!(leaked.is_empty(), "TURN relayed datagrams to internal addresses: {leaked:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c_relay_09_turn_creds_not_forgeable() {
    use umbra_relay::media::{Turn, TurnConfig};
    let turn = Turn::start(&TurnConfig { listen: "127.0.0.1:0".parse().unwrap(), public_ip: [127, 0, 0, 1].into(), ports: (43000, 43999) })
        .await
        .unwrap();
    let creds = turn.credentials().unwrap();
    assert!(creds.ttl_secs <= 12 * 3600, "credentials last {} s, more than 12 h", creds.ttl_secs);
    // Mutate every digit of the username (pushes the expiry out, or changes it).
    let mut forged = Vec::new();
    let u = creds.username.clone();
    for (i, ch) in u.char_indices() {
        if let Some(d) = ch.to_digit(10) {
            let mut v = u.clone();
            v.replace_range(i..i + 1, &((d + 1) % 10).to_string());
            forged.push(v);
        }
    }
    forged.push(format!("9{u}"));
    forged.push(format!("{}", u64::MAX));
    for f in forged.iter().take(6) {
        let c = turn_client(turn.port(), f, &creds.credential).await;
        let r = tokio::time::timeout(Duration::from_secs(10), c.allocate()).await;
        let _ = c.close().await;
        assert!(!matches!(r, Ok(Ok(_))), "forged username {f:?} with the original credential got an allocation");
    }
    turn.close().await;
}

// ---------------------------------------------------------------- C-RELAY-11

#[test]
fn c_relay_11_mailboxes_unlinkable_across_periods() {
    let s = RoutingSecret::random();
    let other = RoutingSecret::random();
    let p = 20_000u64;
    let (a, b) = (s.mailbox(p), s.mailbox(p + 1));
    assert_ne!(a, b);
    assert_ne!(a, other.mailbox(p));
    // No shared 4-byte run at the same offset or anywhere: rotation is a fresh hash.
    let shared = a.windows(4).filter(|w| b.windows(4).any(|x| x == *w)).count();
    assert!(shared <= 1, "mailboxes of consecutive periods share {shared} 4-byte runs");
    // Hamming distance close to half.
    let dist: u32 = a.iter().zip(b.iter()).map(|(x, y)| (x ^ y).count_ones()).sum();
    assert!((64..=192).contains(&dist), "mailbox bits look related: distance {dist}");
}

#[test]
fn c_relay_11_envelopes_carry_no_constant_id() {
    use umbra_proto::Wire;
    // Same community (secret), same plaintext, two periods; and a second
    // community. The only common bytes between envelopes must be framing.
    let s = RoutingSecret::random();
    let wire = Wire::Chunk(vec![7u8; 300]);
    // Within one period the mailbox is shared by design; compare what follows it.
    let e1 = s.seal(100, &wire).blob;
    let e2 = s.seal(101, &wire).blob;
    let e3 = s.seal(100, &wire).blob;
    let e4 = RoutingSecret::random().seal(100, &wire).blob;
    let x2 = s.seal(101, &wire).encode();
    assert!(!x2.windows(32).any(|w| w == s.mailbox(100)), "period-101 envelope carries the period-100 mailbox");
    for (x, y, what) in [(&e1, &e2, "two periods"), (&e1, &e3, "same period resent"), (&e1, &e4, "two communities")] {
        let common: Vec<_> = x.windows(12).filter(|w| w.iter().any(|b| *b != 0) && y.windows(12).any(|v| v == *w)).collect();
        assert!(common.is_empty(), "{what}: {} common 12-byte runs, e.g. {}", common.len(), hex::encode(common[0]));
    }
}

// ---------------------------------------------------------------- C-RELAY-12

#[tokio::test]
async fn c_relay_12_metrics_leak_nothing() {
    let relay = Relay::new(RelayConfig { pow_bits: 0, ..Default::default() }).unwrap();
    let addr = spawn_on(relay.clone(), "127.0.0.1:0").await;
    let m = [0xabu8; 32];
    post_blob(addr, &m, b"traffic", Some(any_stamp(0))).await;
    fetch_http(addr, &m).await;
    let (st, ip) = http_to(addr, "GET", "/v1/ip", &[], b"").await;
    assert_eq!(st, 200);
    let (st, body) = http_to(addr, "GET", "/metrics", &[], b"").await;
    let text = String::from_utf8_lossy(&body);
    assert!(st == 200 || st == 404, "/metrics status {st}");
    assert!(!text.contains(&hex::encode(m)), "/metrics names a mailbox");
    assert!(!text.contains("127.0.0.1"), "/metrics names a client IP: {text}");
    assert!(!text.contains("abababab"), "/metrics leaks mailbox bytes");
    let _ = ip;
    // /v1/ip keeps nothing: stats have no field that grows with lookups.
    let before = format!("{:?}", relay.stats());
    for _ in 0..5 {
        http_to(addr, "GET", "/v1/ip", &[], b"").await;
    }
    let after = format!("{:?}", relay.stats());
    assert!(!after.contains("127.0.0.1"), "stats keep caller addresses: {after}");
    let _ = before;
}
