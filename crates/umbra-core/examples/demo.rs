//! A local demo: a relay on this machine and two ready-made profiles
//! (Alice and Bob) in one community with some conversation in it.
//!
//! ```text
//! cargo run --release -p umbra-core --example demo -- <folder>
//! ```
//!
//! Then start the desktop app twice, with `UMBRA_DATA_DIR` set to
//! `<folder>/alice` and `<folder>/bob`. The passphrase for both is
//! [`PASSPHRASE`]. Keep this program running: it is the relay.
//!
//! Hops are off in both profiles (two devices cannot hide behind each
//! other), so everything here connects to the local relay directly.

use std::{net::SocketAddr, path::Path, time::Duration};

use umbra_core::{Anonymity, Core, Prefs, Settings};
use umbra_crypto::kdf::PassphraseParams;
use umbra_relay::{
    Relay, RelayConfig,
    media::{SfuConfig, TurnConfig},
};

/// For the demo profiles only. They hold nothing but the sample data.
const PASSPHRASE: &str = "umbra-demo-2026";
const RELAY: &str = "http://127.0.0.1:7700";
// The desktop app unlocks with these, so the profiles are made with them.
const P: PassphraseParams = PassphraseParams::INTERACTIVE;

async fn until<F: Future<Output = bool>>(what: &str, mut f: impl FnMut() -> F) {
    for _ in 0..600 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for: {what}");
}

async fn profile(dir: &Path, name: &str) -> Core {
    let settings = Settings { relays: vec![RELAY.to_owned()], anonymity: Anonymity::Standard, ..Default::default() };
    Core::create_with(&dir.join(name.to_lowercase()), PASSPHRASE, name, settings, Prefs::direct(), P).await.expect("create profile").0
}

async fn seed(dir: &Path) {
    let (alice, bob) = (profile(dir, "Alice").await, profile(dir, "Bob").await);
    let conv = alice.create_community("Night Owls").await.unwrap();
    let link = alice.create_invite(&conv, 10, 24).await.unwrap();
    bob.join(&link).await.unwrap();
    for c in [&alice, &bob] {
        until("both are members", || async { c.community(&conv).await.is_ok_and(|x| x.members.len() == 2) }).await;
    }
    let general = alice.community(&conv).await.unwrap().channels.iter().find(|c| c.kind == "text").unwrap().id.clone();
    let script: [(&Core, &str); 8] = [
        (&alice, "Welcome to Night Owls. This community lives on a relay running on this computer."),
        (&bob, "Made it in. So nothing here goes through anybody's server?"),
        (&alice, "Only the local relay, and it just holds sealed blobs. It cannot read any of this."),
        (&bob, "And if I reply from my window you see it right away?"),
        (&alice, "Yes. Try it: type something in the other window."),
        (&bob, "Voice works too? I see a Lounge channel."),
        (&alice, "The relay here carries call media, so join Lounge from both windows to test it."),
        (&bob, "Nice. Trying it now."),
    ];
    let mut last = String::new();
    for (i, (who, text)) in script.iter().enumerate() {
        let other = if std::ptr::eq(*who, &alice) { &bob } else { &alice };
        let sent = who.send_message(&conv, &general, text, None).await.unwrap();
        // In order, one at a time, as people would have typed them.
        until("the other one reads it", || async { other.messages(&conv, &general, None, 50).await.is_ok_and(|m| m.iter().any(|m| m.id == sent.id)) }).await;
        if i == 4 {
            last = sent.id.clone();
        }
    }
    let _ = bob.react(&conv, &last, "👍", true).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    for c in [alice, bob] {
        c.shutdown();
        drop(c);
    }
    // Let the stores close before the apps open them.
    tokio::time::sleep(Duration::from_secs(1)).await;
}

#[tokio::main]
async fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("usage: demo <folder>"));
    std::fs::create_dir_all(&dir).unwrap();
    let local = SocketAddr::from(([127, 0, 0, 1], 0));
    let ip = [127, 0, 0, 1].into();
    let relay = Relay::new(RelayConfig {
        db_path: Some(dir.join("relay.db")),
        pow_bits: 8,
        turn: Some(TurnConfig { listen: local, public_ip: ip, ports: (45000, 45999) }),
        sfu: Some(SfuConfig { listen: local, public_ip: ip }),
        ..Default::default()
    })
    .expect("relay");
    relay.start_media().await.expect("relay media");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:7700").await.expect("port 7700 is in use");
    let serving = tokio::spawn(umbra_relay::serve(listener, relay));
    println!("relay: {RELAY}");

    if dir.join("alice").exists() && dir.join("bob").exists() {
        println!("profiles already there: not seeding again");
    } else {
        println!("seeding Alice and Bob (key derivation takes a moment)...");
        seed(&dir).await;
    }
    std::fs::write(
        dir.join("README.txt"),
        format!(
            "Umbra local demo\r\n\r\nProfiles: alice, bob (folders next to this file)\r\nPassphrase for both: {PASSPHRASE}\r\nRelay: {RELAY} (the demo program; keep it running)\r\n\r\nStart the app with UMBRA_DATA_DIR set to one of the profile folders.\r\nHops are off in both profiles.\r\n"
        ),
    )
    .unwrap();
    println!("READY");
    let _ = serving.await;
}
