//! Clients whose relay traffic goes through other members' devices.

use std::time::Duration;

use umbra_core::{Anonymity, Core, CoreEvent, Prefs, Settings};
use umbra_crypto::kdf::PassphraseParams;
use umbra_relay::{Relay, RelayConfig};

const P: PassphraseParams = PassphraseParams::TEST;

async fn spawn_relay() -> String {
    let relay = Relay::new(RelayConfig { pow_bits: 6, ..Default::default() }).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { umbra_relay::serve(l, relay).await.unwrap() });
    format!("http://{addr}")
}

async fn client(dir: &tempfile::TempDir, name: &str, relay: &str, prefs: Prefs) -> Core {
    let settings = Settings { relays: vec![relay.to_owned()], anonymity: Anonymity::Standard, ..Default::default() };
    Core::create_with(&dir.path().join(name), "test-pass", name, settings, prefs, P).await.unwrap().0
}

async fn until<F: Future<Output = bool>>(what: &str, mut f: impl FnMut() -> F) {
    for _ in 0..400 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for: {what}");
}

async fn online(c: &Core) -> bool {
    c.status().await.relays.iter().any(|(_, up)| *up)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn members_chat_through_each_other() {
    umbra_net::hop::test_on_loopback(true);
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();

    // The defaults: three hops, and relaying for others.
    assert_eq!((Prefs::default().hops, Prefs::default().call_hops, Prefs::default().relay_for_others), (3, 2, true));
    // Alone, there is nobody to go through: Alice stays offline rather
    // than connect directly.
    let alice = client(&dir, "alice", &relay, Prefs::default()).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let st = alice.status().await;
    assert_eq!(st.path, "hops");
    assert!(!online(&alice).await, "no direct connection in place of the missing hops");
    let hop = st.hops.expect("the hop network runs");
    assert!(hop.relaying && hop.nodes == 0 && hop.circuits == 0, "{hop:?}");

    // Three more members relay. Now everyone has three others to go through.
    let mut others = Vec::new();
    for name in ["bob", "carol", "dave"] {
        others.push(client(&dir, name, &relay, Prefs::default()).await);
    }
    until("alice comes online through the others", || online(&alice)).await;
    let hop = alice.status().await.hops.unwrap();
    assert_eq!((hop.hops, hop.nodes, hop.problem), (3, 3, None));
    assert!(hop.listed_as.is_some());

    // Ordinary use works over it.
    let bob = &others[0];
    until("bob comes online", || online(bob)).await;
    let conv = alice.create_community("Night Owls").await.unwrap();
    let link = alice.create_invite(&conv, 10, 24).await.unwrap();
    bob.join(&link).await.unwrap();
    until("bob is a member", || async { bob.community(&conv).await.is_ok_and(|c| c.members.len() == 2) }).await;
    let general = alice.community(&conv).await.unwrap().channels.iter().find(|c| c.kind != "voice").unwrap().id.clone();
    alice.send_message(&conv, &general, "through three of you", None).await.unwrap();
    until("bob reads it", || async {
        bob.messages(&conv, &general, None, 50).await.is_ok_and(|m| m.iter().any(|m| m.text == "through three of you"))
    })
    .await;
    assert!(alice.status().await.hops.unwrap().carried > 0, "alice carried others' connections too");

    // Calls would go to the relay's media address directly, so with hops
    // on none is offered.
    assert!(alice.call_servers(&conv).await.unwrap().ice.is_empty());

    // The members carrying Alice's connection leave. She is told at once,
    // drops offline, and does not reconnect another way.
    let mut events = alice.subscribe();
    for o in &others {
        o.shutdown();
    }
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(CoreEvent::NetworkCut { .. }) = events.recv().await {
                break;
            }
        }
    })
    .await
    .expect("the cut is announced");
    until("alice is offline", || async { !online(&alice).await }).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!online(&alice).await);

    // Her choice: turn hops off and connect directly.
    alice.update_prefs(Prefs { hops: 0, ..alice.prefs() }).await.unwrap();
    until("alice connects directly", || online(&alice)).await;
    let st = alice.status().await;
    assert_eq!(st.path, "direct");
    assert!(st.hops.is_some_and(|h| h.relaying && h.hops == 0), "still relaying for others");
    // And relaying off as well: no part of the hop network is left.
    alice.update_prefs(Prefs::direct()).await.unwrap();
    assert!(alice.status().await.hops.is_none());
}
