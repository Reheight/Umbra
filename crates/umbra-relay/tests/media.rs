//! The relay's call infrastructure: TURN with time-limited credentials and
//! joining a forwarding room.

use std::{net::SocketAddr, sync::Arc, time::Instant};

use str0m::{
    Rtc,
    media::{Direction, MediaKind},
};
use turn::client::{Client, ClientConfig};
use umbra_relay::media::{ROOM_LIMIT, Sfu, SfuConfig, SfuError, Turn, TurnConfig};
use webrtc_util::Conn;

fn local(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

async fn turn_client(port: u16, username: &str, password: &str) -> Client {
    let conn = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = format!("127.0.0.1:{port}");
    let c = Client::new(ClientConfig {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turn_relays_for_fresh_credentials_only() {
    let turn = Turn::start(&TurnConfig { listen: local(0), public_ip: [127, 0, 0, 1].into(), ports: (41000, 41999) }).await.unwrap();
    let creds = turn.credentials().unwrap();
    assert_eq!(creds.port, turn.port());

    // Two clients allocate, and a packet sent to one's relayed address
    // reaches it through the server.
    let a = turn_client(turn.port(), &creds.username, &creds.credential).await;
    let b = turn_client(turn.port(), &creds.username, &creds.credential).await;
    let relay_a = a.allocate().await.expect("allocation with fresh credentials");
    let relay_b = b.allocate().await.expect("second allocation");
    let addr_a = relay_a.local_addr().unwrap();
    let addr_b = relay_b.local_addr().unwrap();
    assert!((41000..=41999).contains(&addr_a.port()), "relayed port stays in the configured range");
    // Each side must first send towards the other to open a permission.
    relay_b.send_to(b"open", addr_a).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    relay_a.send_to(b"hello through turn", addr_b).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, from) = tokio::time::timeout(std::time::Duration::from_secs(5), relay_b.recv_from(&mut buf)).await.expect("relayed in time").unwrap();
    assert_eq!(&buf[..n], b"hello through turn");
    assert_eq!(from, addr_a);
    a.close().await.unwrap();
    b.close().await.unwrap();

    // A wrong password and an expired username are both refused.
    let bad = turn_client(turn.port(), &creds.username, "not-the-password").await;
    assert!(bad.allocate().await.is_err());
    bad.close().await.unwrap();
    let old = turn_client(turn.port(), "1000000000", &creds.credential).await;
    assert!(old.allocate().await.is_err());
    old.close().await.unwrap();
}

fn offer() -> String {
    let mut rtc = Rtc::builder().build(Instant::now());
    let mut change = rtc.sdp_api();
    change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
    change.add_media(MediaKind::Video, Direction::SendOnly, None, None, None);
    change.add_channel("umbra".into());
    change.apply().unwrap().0.to_sdp_string()
}

#[test]
fn the_forwarder_answers_offers_and_caps_rooms() {
    let sfu = Sfu::start(&SfuConfig { listen: local(0), public_ip: [127, 0, 0, 1].into() }).unwrap();
    let room = [7u8; 32];
    let answer = sfu.join(room, "ab".repeat(16), &offer()).expect("a valid offer is answered");
    assert!(answer.contains("m=audio") && answer.contains("m=video") && answer.contains("m=application"), "{answer}");
    assert!(answer.contains(&format!("{} typ host", sfu.addr().port())), "the answer names the forwarder's address: {answer}");
    assert!(answer.to_lowercase().contains("vp8") && !answer.to_lowercase().contains("h264"));

    assert!(matches!(sfu.join(room, "cd".repeat(16), "v=0 nonsense"), Err(SfuError::BadOffer)));

    // The room fills up; another room still has space.
    for i in 1..ROOM_LIMIT {
        sfu.join(room, format!("{i:032x}"), &offer()).unwrap();
    }
    let deadline = Instant::now() + std::time::Duration::from_secs(10);
    while sfu.clients() < ROOM_LIMIT {
        assert!(Instant::now() < deadline, "the forwarder takes the clients in");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(matches!(sfu.join(room, "ef".repeat(16), &offer()), Err(SfuError::Full)));
    sfu.join([8u8; 32], "ef".repeat(16), &offer()).expect("other rooms are unaffected");
}
