#![allow(unreachable_code)] // emitted by the NetworkBehaviour derive macro

//! libp2p gossip transport.
//!
//! * Ephemeral peer identity, regenerated every launch, so the peer ID can't
//!   be used as a long-term identifier.
//! * Gossipsub in **anonymous** mode: messages carry no author or sequence
//!   number. Authenticity comes from MLS inside the envelope.
//! * One topic per mailbox (`umbra/<hex>`). Mailboxes rotate daily, so topic
//!   subscriptions do too.
//! * Discovery: mDNS on the LAN, Kademlia plus explicit bootstrap addresses on
//!   the WAN, and circuit-relay v2 + DCUtR for NAT hole punching.

use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use futures_util::StreamExt;
use libp2p::{
    Multiaddr, StreamProtocol, dcutr, gossipsub, identify, identity, kad, mdns, noise, ping, relay,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux,
};
use tokio::sync::mpsc;
use umbra_proto::{Envelope, MailboxId};

use crate::hub::{NetEvent, Source};

#[derive(NetworkBehaviour)]
struct Behaviour {
    gossipsub: gossipsub::Behaviour,
    mdns: mdns::tokio::Behaviour,
    kad: kad::Behaviour<kad::store::MemoryStore>,
    identify: identify::Behaviour,
    ping: ping::Behaviour,
    relay_client: relay::client::Behaviour,
    dcutr: dcutr::Behaviour,
}

enum Cmd {
    Topics(Vec<MailboxId>),
    Publish(MailboxId, Vec<u8>),
}

pub struct P2pHandle {
    tx: mpsc::UnboundedSender<Cmd>,
    peers: Arc<AtomicUsize>,
}

impl P2pHandle {
    pub fn set_topics(&self, m: Vec<MailboxId>) {
        let _ = self.tx.send(Cmd::Topics(m));
    }
    pub fn publish(&self, m: MailboxId, blob: Vec<u8>) {
        let _ = self.tx.send(Cmd::Publish(m, blob));
    }
    pub fn peer_count(&self) -> usize {
        self.peers.load(Ordering::Relaxed)
    }
}

fn topic(m: &MailboxId) -> gossipsub::IdentTopic {
    gossipsub::IdentTopic::new(format!("umbra/{}", hex::encode(m)))
}

pub fn spawn(bootstrap: Vec<String>, events: mpsc::Sender<NetEvent>) -> anyhow::Result<P2pHandle> {
    let key = identity::Keypair::generate_ed25519();
    let mut swarm = libp2p::SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(tcp::Config::default().nodelay(true), noise::Config::new, yamux::Config::default)?
        .with_quic()
        .with_relay_client(noise::Config::new, yamux::Config::default)?
        .with_behaviour(|key, relay_client| {
            let gs_cfg = gossipsub::ConfigBuilder::default()
                .heartbeat_interval(Duration::from_secs(1))
                .validation_mode(gossipsub::ValidationMode::Anonymous)
                .max_transmit_size(4 * 1024 * 1024)
                .message_id_fn(|m: &gossipsub::Message| {
                    gossipsub::MessageId::from(umbra_crypto::hash(&[&m.data]).to_vec())
                })
                .build()
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let gossipsub = gossipsub::Behaviour::new(gossipsub::MessageAuthenticity::Anonymous, gs_cfg)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let peer_id = key.public().to_peer_id();
            let mut kad_cfg = kad::Config::new(StreamProtocol::new("/umbra/kad/1.0.0"));
            kad_cfg.set_query_timeout(Duration::from_secs(30));
            Ok(Behaviour {
                gossipsub,
                mdns: mdns::tokio::Behaviour::new(mdns::Config::default(), peer_id)?,
                kad: kad::Behaviour::with_config(peer_id, kad::store::MemoryStore::new(peer_id), kad_cfg),
                identify: identify::Behaviour::new(identify::Config::new("/umbra/1.0.0".into(), key.public())),
                ping: ping::Behaviour::default(),
                relay_client,
                dcutr: dcutr::Behaviour::new(peer_id),
            })
        })?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(120)))
        .build();

    swarm.listen_on("/ip4/0.0.0.0/udp/0/quic-v1".parse()?)?;
    swarm.listen_on("/ip4/0.0.0.0/tcp/0".parse()?)?;
    for addr in bootstrap {
        match addr.parse::<Multiaddr>() {
            Ok(a) => {
                if let Err(e) = swarm.dial(a) {
                    tracing::warn!(error = %e, "bootstrap dial failed");
                }
            }
            Err(e) => tracing::warn!(error = %e, addr, "bad bootstrap address"),
        }
    }

    let (tx, mut rx) = mpsc::unbounded_channel();
    let peers = Arc::new(AtomicUsize::new(0));
    let peers2 = peers.clone();
    tokio::spawn(async move {
        let mut topics: HashSet<MailboxId> = HashSet::new();
        loop {
            tokio::select! {
                cmd = rx.recv() => match cmd {
                    None => break,
                    Some(Cmd::Topics(new)) => {
                        let new: HashSet<_> = new.into_iter().collect();
                        for m in topics.difference(&new) { let _ = swarm.behaviour_mut().gossipsub.unsubscribe(&topic(m)); }
                        for m in new.difference(&topics) { let _ = swarm.behaviour_mut().gossipsub.subscribe(&topic(m)); }
                        topics = new;
                    }
                    Some(Cmd::Publish(m, blob)) => {
                        let env = Envelope { mailbox: m, blob }.encode();
                        if let Err(e) = swarm.behaviour_mut().gossipsub.publish(topic(&m), env) {
                            tracing::trace!(error = ?e, "gossip publish (no peers yet?)");
                        }
                    }
                },
                ev = swarm.select_next_some() => match ev {
                    SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(gossipsub::Event::Message { message, .. })) => {
                        if let Ok(env) = Envelope::decode(&message.data)
                            && topics.contains(&env.mailbox) {
                                let _ = events.send(NetEvent::Blob { source: Source::P2p, mailbox: env.mailbox, seq: 0, blob: env.blob }).await;
                            }
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Discovered(list))) => {
                        for (peer, addr) in list {
                            swarm.behaviour_mut().gossipsub.add_explicit_peer(&peer);
                            swarm.behaviour_mut().kad.add_address(&peer, addr);
                        }
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Expired(list))) => {
                        for (peer, _) in list { swarm.behaviour_mut().gossipsub.remove_explicit_peer(&peer); }
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) => {
                        for a in info.listen_addrs { swarm.behaviour_mut().kad.add_address(&peer_id, a); }
                    }
                    SwarmEvent::ConnectionEstablished { .. } | SwarmEvent::ConnectionClosed { .. } => {
                        let n = swarm.connected_peers().count();
                        peers2.store(n, Ordering::Relaxed);
                        let _ = events.send(NetEvent::Peers(n)).await;
                    }
                    SwarmEvent::NewListenAddr { address, .. } => tracing::debug!(%address, "p2p listening"),
                    _ => {}
                }
            }
        }
    });
    Ok(P2pHandle { tx, peers })
}
