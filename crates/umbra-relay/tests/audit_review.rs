//! Reproductions for audit findings that have no clean-room test.

use std::{net::SocketAddr, time::Duration};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use umbra_proto::relay_api::{FetchRequest, POW_HEADER};
use umbra_relay::{Relay, RelayConfig, Shared};

async fn spawn(cfg: RelayConfig) -> (Shared, SocketAddr) {
    let relay = Relay::new(cfg).unwrap();
    relay.start_media().await.unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let r2 = relay.clone();
    tokio::spawn(async move { umbra_relay::serve(l, r2).await });
    (relay, addr)
}

/// One raw HTTP/1.1 request; the status code.
async fn http(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, String)], body: &[u8]) -> u16 {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        s.write_all(body).await.unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
    })
    .await
    .expect("answered")
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// What one fetch answer may carry (the relay's `FETCH_BUDGET`).
const FETCH_BUDGET: usize = 16 * 1024 * 1024;

/// A-03: fetch capped the number of blobs (2000) but not their bytes, so
/// one request for blobs of ~2 MiB built gigabytes while holding the
/// database. One answer now stays within a byte budget and says there is
/// more; asking again from the cursor gets the rest.
#[test]
fn a03_fetch_answer_has_a_byte_budget() {
    let r = Relay::new(RelayConfig { pow_bits: 0, ..Default::default() }).unwrap();
    let mb = [1u8; 32];
    let blob = 2 * 1024 * 1024;
    for i in 0..20u8 {
        r.store(mb, vec![i; blob]).unwrap();
    }
    let first = r.fetch(&FetchRequest { wants: vec![(mb, 0)], limit: 2000 }).unwrap();
    let bytes: usize = first.blobs.iter().map(|b| b.blob.len()).sum();
    assert!(bytes <= FETCH_BUDGET, "one fetch answer carried {} MiB", bytes >> 20);
    assert!(!first.blobs.is_empty() && first.more, "a cut-short answer says there is more");
    // The rest comes in later answers, in order, nothing lost.
    let mut seen = first.blobs.len();
    let mut cursor = first.blobs.last().unwrap().seq;
    loop {
        let next = r.fetch(&FetchRequest { wants: vec![(mb, cursor)], limit: 2000 }).unwrap();
        seen += next.blobs.len();
        if let Some(b) = next.blobs.last() {
            cursor = b.seq;
        }
        if !next.more {
            break;
        }
    }
    assert_eq!(seen, 20);
    // A blob larger than the whole budget still comes out, one per answer.
    let big = Relay::new(RelayConfig { pow_bits: 0, ..Default::default() }).unwrap();
    big.store(mb, vec![7; FETCH_BUDGET + 1]).unwrap();
    big.store(mb, vec![8; 10]).unwrap();
    let a = big.fetch(&FetchRequest { wants: vec![(mb, 0)], limit: 10 }).unwrap();
    assert_eq!(a.blobs.len(), 1);
    assert!(a.more);
}

/// A-08a: one solved TURN credential request could be sent again and again
/// for the whole freshness window, each time for new credentials. A stamp
/// buys one answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a08a_turn_credential_request_is_not_replayable() {
    use umbra_proto::relay_api::{MEDIA_POW_TAG, media_stamp};
    use umbra_relay::media::TurnConfig;
    let turn = TurnConfig { listen: "127.0.0.1:0".parse().unwrap(), public_ip: [127, 0, 0, 1].into(), ports: (44000, 44999) };
    let (relay, addr) = spawn(RelayConfig { pow_bits: 4, turn: Some(turn), ..Default::default() }).await;
    let stamp = media_stamp(now_secs(), [5; 8]);
    let nonce = umbra_proto::pow::solve(&MEDIA_POW_TAG, &stamp, 4);
    let headers = [(POW_HEADER, nonce.to_string())];
    assert_eq!(http(addr, "POST", "/v1/turn", &headers, &stamp).await, 200, "control: the first request gets credentials");
    let again = http(addr, "POST", "/v1/turn", &headers, &stamp).await;
    assert!(!(200..300).contains(&again), "the same solved request got credentials twice ({again})");
    assert_eq!(relay.stats().turn_credentials, 1);
    // A new stamp works.
    let stamp = media_stamp(now_secs(), [6; 8]);
    let nonce = umbra_proto::pow::solve(&MEDIA_POW_TAG, &stamp, 4);
    assert_eq!(http(addr, "POST", "/v1/turn", &[(POW_HEADER, nonce.to_string())], &stamp).await, 200);
    relay.shutdown().await;
}

/// A-07: a WebSocket client that subscribes and then stops reading blocked
/// its session in a send forever, and its place in the broadcast ring pinned
/// up to 4096 blobs (gigabytes) in memory. A client that does not keep up
/// is now cut off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a07_a_stalled_websocket_client_is_cut_off() {
    use umbra_proto::relay_api::WsClientMsg;
    let (relay, addr) = spawn(RelayConfig { pow_bits: 0, ..Default::default() }).await;
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(
        b"GET /v1/ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap();
    let mut head = Vec::new();
    let mut buf = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut buf).await.unwrap();
        head.push(buf[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 101"));
    let mb = [3u8; 32];
    let msg = postcard::to_allocvec(&WsClientMsg::Subscribe(vec![mb])).unwrap();
    // One masked binary frame (zero mask).
    let mut frame = vec![0x82, 0x80 | msg.len() as u8, 0, 0, 0, 0];
    frame.extend_from_slice(&msg);
    s.write_all(&frame).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(relay.stats().ws_clients, 1);
    // Far more than the socket buffers hold, and never read.
    for i in 0..128u32 {
        let mut b = vec![0u8; 1 << 20];
        b[..4].copy_from_slice(&i.to_be_bytes());
        relay.store(mb, b).unwrap();
    }
    let t = std::time::Instant::now();
    while relay.stats().ws_clients > 0 && t.elapsed() < Duration::from_secs(40) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(relay.stats().ws_clients, 0, "a client that stopped reading still holds its session after {:?}", t.elapsed());
    drop(s);
}

/// A-04: a takedown deleted the blob, but anyone holding it could post the
/// same envelope again and it was stored and served anew. A taken-down
/// envelope stays refused.
#[tokio::test]
async fn a04_taken_down_blob_cannot_be_posted_again() {
    let (relay, addr) = spawn(RelayConfig { pow_bits: 0, admin_token: Some("tok".into()), ..Default::default() }).await;
    let mb = [9u8; 32];
    let blob = b"reported content".to_vec();
    let path = format!("/v1/mbox/{}", hex::encode(mb));
    assert_eq!(http(addr, "POST", &path, &[(POW_HEADER, "0".into())], &blob).await, 200);
    let id = umbra_crypto::hash(&[&mb, &blob]);
    assert_eq!(http(addr, "DELETE", &format!("/v1/admin/blob/{}", hex::encode(id)), &[("authorization", "Bearer tok".into())], b"").await, 204);
    let again = http(addr, "POST", &path, &[(POW_HEADER, "0".into())], &blob).await;
    assert!(!(200..300).contains(&again), "the taken-down blob was accepted again ({again})");
    assert!(relay.store(mb, blob.clone()).is_err(), "Relay::store took it too");
    assert!(relay.fetch(&FetchRequest { wants: vec![(mb, 0)], limit: 10 }).unwrap().blobs.is_empty(), "and serves it again");
    // Other blobs in the mailbox are unaffected.
    assert_eq!(http(addr, "POST", &path, &[(POW_HEADER, "0".into())], b"something else").await, 200);
}
