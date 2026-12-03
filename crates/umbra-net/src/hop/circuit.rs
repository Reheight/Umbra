//! The sender's end of a circuit.

use std::{collections::HashMap, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf},
    sync::{mpsc, oneshot, watch},
};
use umbra_crypto::onion::{self, Onion};

use super::{
    HopError, MAX_HOPS, NodeDescriptor,
    cell::{Cell, EndReason, MAX_DATA, Relay, RelayMsg},
    link::{BoxIo, Dialer, cell_reader, read_cell, write_cell},
};

const STEP_TIMEOUT: Duration = Duration::from_secs(30);
/// Bytes buffered between a stream's user and the circuit.
const STREAM_BUFFER: usize = 256 * 1024;

enum Cmd {
    Open { host: String, port: u16, datagrams: bool, reply: oneshot::Sender<Result<DuplexStream, HopError>> },
}

/// A circuit through one or more nodes. Connections opened on it leave from
/// the last node. Dropping it tears the circuit down.
pub struct Circuit {
    cmd: mpsc::Sender<Cmd>,
    closed: watch::Receiver<bool>,
    path: Vec<[u8; 32]>,
}

async fn step<T>(f: impl Future<Output = Result<T, HopError>>) -> Result<T, HopError> {
    tokio::time::timeout(STEP_TIMEOUT, f).await.map_err(|_| HopError::Timeout)?
}

async fn send(w: &mut WriteHalf<BoxIo>, onion: &mut Onion, to: usize, stream: u16, body: Relay) -> Result<(), HopError> {
    let plain = RelayMsg::new(stream, body).encode()?;
    write_cell(w, &Cell::Relay(onion.wrap(to, &plain))).await
}

impl Circuit {
    /// Build a circuit along `path`, nearest node first. Each node is given
    /// a layer of keys in turn, through the ones before it, so only the
    /// first ever sees this device's address and none sees the whole path.
    pub async fn build(dialer: &dyn Dialer, path: &[NodeDescriptor]) -> Result<Self, HopError> {
        if path.is_empty() || path.len() > MAX_HOPS {
            return Err(HopError::BadHopCount);
        }
        let at = |index: usize| move |source: HopError| HopError::HopFailed { index, source: Box::new(source) };
        let (mut r, mut w, mut onion) = async {
            let io = step(async { Ok(dialer.dial(&path[0].addr).await?) }).await?;
            let (mut r, mut w) = tokio::io::split(io);
            let mut onion = Onion::default();
            let (create, keys) = onion::create(&path[0].onion).map_err(|_| HopError::Handshake)?;
            write_cell(&mut w, &Cell::Create(create)).await?;
            match step(read_cell(&mut r)).await? {
                Cell::Created(confirm) if &confirm == keys.confirm() => onion.push(keys),
                Cell::Created(_) => return Err(HopError::Handshake),
                _ => return Err(HopError::Protocol),
            }
            Ok((r, w, onion))
        }
        .await
        .map_err(at(0))?;

        for (i, node) in path.iter().enumerate().skip(1) {
            let last = onion.len() - 1;
            let keys = async {
                let (create, keys) = onion::create(&node.onion).map_err(|_| HopError::Handshake)?;
                send(&mut w, &mut onion, last, 0, Relay::Extend { addr: node.addr.clone(), create }).await?;
                let Cell::Relay(body) = step(read_cell(&mut r)).await? else { return Err(HopError::Protocol) };
                let (from, plain) = onion.unwrap(body).ok_or(HopError::Protocol)?;
                if from != last {
                    return Err(HopError::Protocol);
                }
                match RelayMsg::decode(&plain)?.body {
                    // Only the node holding the key could have produced this,
                    // so the node in between cannot swap in one of its own.
                    Relay::Extended(confirm) if &confirm == keys.confirm() => Ok(keys),
                    Relay::Extended(_) => Err(HopError::Handshake),
                    Relay::End(reason) => Err(HopError::Refused(reason.as_str())),
                    _ => Err(HopError::Protocol),
                }
            }
            .await
            .map_err(at(i))?;
            onion.push(keys);
        }

        let (cmd, cmd_rx) = mpsc::channel(16);
        let (closed_tx, closed) = watch::channel(false);
        tokio::spawn(async move {
            if let Err(e) = drive(r, &mut w, onion, cmd_rx).await {
                tracing::debug!(error = %e, "circuit lost");
            }
            let _ = write_cell(&mut w, &Cell::Destroy).await;
            let _ = closed_tx.send(true);
        });
        Ok(Self { cmd, closed, path: path.iter().map(NodeDescriptor::id).collect() })
    }

    /// Open a connection from the last node to `host:port`. What comes back
    /// reads and writes like a socket. The last node sees these bytes, so
    /// what goes over it must be encrypted to the far end (TLS).
    pub async fn connect(&self, host: &str, port: u16) -> Result<DuplexStream, HopError> {
        self.open(host, port, false).await
    }

    /// Open a datagram path from the last node to a relay's media port.
    /// What comes back carries datagrams as [`super::cell::frame`] makes
    /// them, both ways.
    pub async fn connect_datagrams(&self, host: &str, port: u16) -> Result<DuplexStream, HopError> {
        self.open(host, port, true).await
    }

    async fn open(&self, host: &str, port: u16, datagrams: bool) -> Result<DuplexStream, HopError> {
        let (reply, rx) = oneshot::channel();
        self.cmd.send(Cmd::Open { host: host.to_owned(), port, datagrams, reply }).await.map_err(|_| HopError::Closed)?;
        tokio::time::timeout(STEP_TIMEOUT, rx).await.map_err(|_| HopError::Timeout)?.map_err(|_| HopError::Closed)?
    }

    pub fn hops(&self) -> usize {
        self.path.len()
    }

    /// The nodes of this circuit, by [`NodeDescriptor::id`], nearest first.
    pub fn path(&self) -> &[[u8; 32]] {
        &self.path
    }

    /// Turns true when the circuit is gone. Holding this does not keep the
    /// circuit open.
    pub fn closed_watch(&self) -> watch::Receiver<bool> {
        self.closed.clone()
    }

    pub fn is_closed(&self) -> bool {
        *self.closed.borrow() || self.cmd.is_closed()
    }

    /// Resolves when the circuit is gone: a node left, a link dropped, or a
    /// cell arrived that no node of the circuit made.
    pub async fn closed(&self) {
        let mut c = self.closed.clone();
        let _ = c.wait_for(|gone| *gone).await;
    }
}

/// Bytes a stream's user wrote (`None`: they closed it).
type Up = (u16, Option<Vec<u8>>);

async fn drive(r: ReadHalf<BoxIo>, w: &mut WriteHalf<BoxIo>, mut onion: Onion, mut cmd: mpsc::Receiver<Cmd>) -> Result<(), HopError> {
    let last = onion.len() - 1;
    let mut link = cell_reader(r);
    let (up_tx, mut up_rx) = mpsc::channel::<Up>(64);
    let mut opening: HashMap<u16, oneshot::Sender<Result<DuplexStream, HopError>>> = HashMap::new();
    let mut streams: HashMap<u16, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut next_id: u16 = 1;
    loop {
        tokio::select! {
            cell = link.recv() => {
                let Some(Cell::Relay(body)) = cell else { return Ok(()) };
                // A cell no node of ours made: someone altered or injected
                // it, and the counters are now out of step. Give up.
                let (from, plain) = onion.unwrap(body).ok_or(HopError::Protocol)?;
                if from != last {
                    return Err(HopError::Protocol);
                }
                let msg = RelayMsg::decode(&plain)?;
                match msg.body {
                    Relay::Connected => {
                        let Some(reply) = opening.remove(&msg.stream) else { continue };
                        let (user, ours) = tokio::io::duplex(STREAM_BUFFER);
                        let (mut or, mut ow) = tokio::io::split(ours);
                        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
                        tokio::spawn(async move {
                            while let Some(bytes) = rx.recv().await {
                                if ow.write_all(&bytes).await.is_err() {
                                    return;
                                }
                            }
                            let _ = ow.shutdown().await;
                        });
                        let (up, id) = (up_tx.clone(), msg.stream);
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; MAX_DATA];
                            loop {
                                match or.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if up.send((id, Some(buf[..n].to_vec()))).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                            }
                            let _ = up.send((id, None)).await;
                        });
                        streams.insert(msg.stream, tx);
                        if reply.send(Ok(user)).is_err() {
                            // Nobody is waiting any more.
                            streams.remove(&msg.stream);
                            send(w, &mut onion, last, msg.stream, Relay::End(EndReason::Done)).await?;
                        }
                    }
                    Relay::Data(bytes) => {
                        if let Some(tx) = streams.get(&msg.stream)
                            && tx.send(bytes).await.is_err()
                        {
                            streams.remove(&msg.stream);
                            send(w, &mut onion, last, msg.stream, Relay::End(EndReason::Done)).await?;
                        }
                    }
                    Relay::End(reason) => {
                        streams.remove(&msg.stream);
                        if let Some(reply) = opening.remove(&msg.stream) {
                            let _ = reply.send(Err(HopError::Refused(reason.as_str())));
                        }
                    }
                    Relay::Extend { .. } | Relay::Extended(_) | Relay::Begin { .. } | Relay::BeginUdp { .. } => return Err(HopError::Protocol),
                }
            }
            c = cmd.recv() => {
                // The `Circuit` was dropped.
                let Some(Cmd::Open { host, port, datagrams, reply }) = c else { return Ok(()) };
                let mut tries = 0u32;
                while next_id == 0 || streams.contains_key(&next_id) || opening.contains_key(&next_id) {
                    next_id = next_id.wrapping_add(1);
                    tries += 1;
                    if tries > u32::from(u16::MAX) {
                        break;
                    }
                }
                if tries > u32::from(u16::MAX) {
                    let _ = reply.send(Err(HopError::Refused("too many connections on this circuit")));
                    continue;
                }
                let id = next_id;
                next_id = next_id.wrapping_add(1);
                opening.insert(id, reply);
                let begin = if datagrams { Relay::BeginUdp { host, port } } else { Relay::Begin { host, port } };
                send(w, &mut onion, last, id, begin).await?;
            }
            Some((id, bytes)) = up_rx.recv() => match bytes {
                Some(bytes) => {
                    if streams.contains_key(&id) {
                        send(w, &mut onion, last, id, Relay::Data(bytes)).await?;
                    }
                }
                None => {
                    if streams.remove(&id).is_some() {
                        send(w, &mut onion, last, id, Relay::End(EndReason::Done)).await?;
                    }
                }
            },
        }
    }
}
