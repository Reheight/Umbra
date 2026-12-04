//! Running a relay embedded in another program: the storage cap, the
//! caller-address endpoint, stats, and a clean stop.

use std::{net::SocketAddr, time::Duration};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use umbra_relay::{Relay, RelayConfig, router, spawn_gc};

fn mailbox(n: u8) -> [u8; 32] {
    [n; 32]
}

#[test]
fn storage_cap_drops_the_oldest_blobs() {
    let r = Relay::new(RelayConfig { max_total_bytes: 10_000, ..Default::default() }).unwrap();
    for i in 0..30u8 {
        r.store(mailbox(i % 3), vec![i; 1000]).unwrap();
    }
    let s = r.stats();
    assert!(s.bytes <= 10_000, "stays under the cap: {}", s.bytes);
    assert_eq!(s.blobs, 10);
    assert_eq!(s.evicted, 20);
    // The newest blobs survive.
    let resp = r.fetch(&umbra_proto::relay_api::FetchRequest { wants: vec![(mailbox(29 % 3), 0)], limit: 100 }).unwrap();
    assert!(resp.blobs.iter().any(|b| b.blob[0] == 29));
    assert!(resp.blobs.iter().all(|b| b.blob[0] >= 20));
    // A blob bigger than the whole cap is refused instead of emptying the relay.
    assert!(r.store(mailbox(9), vec![0; 20_000]).is_err());
    assert_eq!(r.stats().blobs, 10);
}

#[test]
fn byte_count_follows_takedown_and_expiry() {
    let r = Relay::new(RelayConfig { ttl_secs: 0, ..Default::default() }).unwrap();
    r.store(mailbox(1), vec![1; 500]).unwrap();
    r.store(mailbox(1), vec![2; 700]).unwrap();
    assert_eq!(r.stats().bytes, 1200);
    let id = umbra_crypto::hash(&[&mailbox(1), &vec![1u8; 500]]);
    assert!(r.takedown(&id).unwrap());
    assert_eq!(r.stats().bytes, 700);
    assert_eq!(r.stats().takedowns, 1);
    std::thread::sleep(Duration::from_millis(1100));
    r.gc().unwrap();
    assert_eq!(r.stats().bytes, 0);
}

async fn get(addr: SocketAddr, path: &str) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn reports_caller_ip_and_stops_cleanly() {
    let relay = Relay::new(RelayConfig::default()).unwrap();
    let gc = spawn_gc(relay.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let r2 = relay.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, router(r2.clone()).into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(async move { r2.stopped().await })
            .await
            .unwrap();
    });

    let body = get(addr, "/v1/ip").await;
    assert!(body.starts_with("HTTP/1.1 200"), "{body}");
    assert!(body.contains(r#""ip":"127.0.0.1""#), "{body}");

    // An open WebSocket must not keep the server alive after shutdown.
    let mut ws = tokio::net::TcpStream::connect(addr).await.unwrap();
    ws.write_all(
        b"GET /v1/ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap();
    let mut buf = [0u8; 256];
    let n = ws.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 101"));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(relay.stats().ws_clients, 1);

    relay.shutdown().await;
    tokio::time::timeout(Duration::from_secs(5), server).await.expect("server stops").unwrap();
    gc.abort();
    // The port is free again.
    tokio::net::TcpListener::bind(addr).await.expect("port released");
}

#[tokio::test]
async fn a_relay_without_files_says_so_and_refuses_large_blobs() {
    use umbra_proto::relay_api::{RelayInfo, SMALL_BLOB};
    let relay = Relay::new(RelayConfig { files: false, pow_bits: 0, ..Default::default() }).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let r2 = relay.clone();
    tokio::spawn(async move { umbra_relay::serve(listener, r2).await.unwrap() });

    let body = get(addr, "/v1/info").await;
    let info: RelayInfo = serde_json::from_str(&body[body.find('{').unwrap()..=body.rfind('}').unwrap()]).unwrap();
    assert!(!info.files);
    assert_eq!(info.max_blob, SMALL_BLOB);
    assert!(info.max_per_mailbox > 0);
    // An older relay's answer has none of the new fields: files are assumed.
    let old: RelayInfo =
        serde_json::from_str(r#"{"name":"r","version":"0.3.0","pow_bits":14,"max_blob":2101248,"ttl_secs":1209600,"policy_url":""}"#).unwrap();
    assert!(old.files && old.max_per_mailbox == 0);

    // Proof of work (version 2): bound to this relay and the minute, and a
    // body this size needs a few bits even at base 0.
    let (id, mb) = (relay.pow_id(), [7u8; 32]);
    let post = |len: usize| async move {
        let body = vec![7u8; len];
        let pow = umbra_proto::pow::solve(&mb, &id, umbra_proto::now_ms() / 60_000, &body, umbra_proto::pow::required_bits(0, len)).header();
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST /v1/mbox/{} HTTP/1.1
Host: x
x-umbra-pow: {pow}
Content-Length: {len}
Connection: close

",
            "07".repeat(32)
        );
        s.write_all(head.as_bytes()).await.unwrap();
        let _ = s.write_all(&body).await;
        let mut out = String::new();
        let _ = s.read_to_string(&mut out).await;
        out
    };
    assert!(post(SMALL_BLOB).await.starts_with("HTTP/1.1 200"));
    assert!(post(SMALL_BLOB + 1).await.starts_with("HTTP/1.1 413"));
    relay.shutdown().await;
}
