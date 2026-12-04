//! Cells: the fixed-size units everything on a circuit travels in.
//!
//! On a link every cell is [`CELL_SIZE`] bytes: one command byte and a body.
//! A relay cell's body is onion-encrypted; under the layers is a
//! [`RelayMsg`], padded to the same length whatever it says.

use serde::{Deserialize, Serialize};
use umbra_crypto::onion::{CREATED_LEN, Created, TAG_LEN};

use super::HopError;

pub const CELL_SIZE: usize = 2048;
/// Bytes after the command byte.
pub const BODY: usize = CELL_SIZE - 1;
/// A relay message before it is sealed.
pub const RELAY_PLAIN: usize = BODY - TAG_LEN;
/// Stream number and length, in front of every relay message.
const RELAY_HEADER: usize = 4;
/// Most payload bytes one data cell carries (the message kind and the
/// payload's own length take three more).
pub const MAX_DATA: usize = RELAY_PLAIN - RELAY_HEADER - 3;

const CREATE: u8 = 1;
const CREATED: u8 = 2;
const RELAY: u8 = 3;
const DESTROY: u8 = 4;

#[derive(Debug, PartialEq, Eq)]
pub enum Cell {
    /// Start a circuit segment: a seed sealed to the node's key.
    Create(Vec<u8>),
    /// The node's fresh nonce and its proof that it opened the seed (and
    /// derived the keys from it, the CREATE and that nonce).
    Created(Created),
    /// An onion-encrypted body of exactly [`BODY`] bytes.
    Relay(Vec<u8>),
    /// The circuit is over.
    Destroy,
}

impl Cell {
    pub fn encode(&self) -> Result<[u8; CELL_SIZE], HopError> {
        // Unused space is random, so cells of different kinds look alike.
        let mut out = [0u8; CELL_SIZE];
        for chunk in out.chunks_mut(64) {
            chunk.copy_from_slice(&umbra_crypto::random_bytes::<64>()[..chunk.len()]);
        }
        match self {
            Cell::Create(bytes) => {
                if bytes.len() > BODY - 2 {
                    return Err(HopError::Protocol);
                }
                out[0] = CREATE;
                out[1..3].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
                out[3..3 + bytes.len()].copy_from_slice(bytes);
            }
            Cell::Created(created) => {
                out[0] = CREATED;
                out[1..1 + CREATED_LEN].copy_from_slice(&created.to_bytes());
            }
            Cell::Relay(body) => {
                if body.len() != BODY {
                    return Err(HopError::Protocol);
                }
                out[0] = RELAY;
                out[1..].copy_from_slice(body);
            }
            Cell::Destroy => out[0] = DESTROY,
        }
        Ok(out)
    }

    pub fn decode(raw: &[u8; CELL_SIZE]) -> Result<Self, HopError> {
        Ok(match raw[0] {
            CREATE => {
                let len = u16::from_le_bytes([raw[1], raw[2]]) as usize;
                Cell::Create(raw.get(3..3 + len).ok_or(HopError::Protocol)?.to_vec())
            }
            CREATED => {
                let body = raw.get(1..1 + CREATED_LEN).ok_or(HopError::Protocol)?;
                Cell::Created(Created::from_bytes(body).ok_or(HopError::Protocol)?)
            }
            RELAY => Cell::Relay(raw[1..].to_vec()),
            DESTROY => Cell::Destroy,
            _ => return Err(HopError::Protocol),
        })
    }
}

/// What a relay cell says once its layers are off.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Relay {
    /// Lengthen the circuit: connect to `addr` and pass it `create`.
    Extend { addr: String, create: Vec<u8> },
    /// The next node's answer to the CREATE, passed back.
    Extended(Created),
    /// Open a connection from this hop to a relay.
    Begin { host: String, port: u16 },
    Connected,
    Data(Vec<u8>),
    /// A stream (or a failed `Extend`, on stream 0) is over.
    End(EndReason),
    /// Open a datagram path from this hop to a relay's media port. The
    /// stream then carries datagrams, each behind its length (see
    /// [`frame`]).
    BeginUdp { host: String, port: u16 },
}

/// The largest datagram a datagram stream carries. Call media stays well
/// under this.
pub const MAX_DATAGRAM: usize = 1500;

/// A datagram as it travels on a stream: two bytes of length, then it.
pub fn frame(datagram: &[u8]) -> Option<Vec<u8>> {
    if datagram.len() > MAX_DATAGRAM {
        return None;
    }
    let mut out = Vec::with_capacity(datagram.len() + 2);
    out.extend_from_slice(&(datagram.len() as u16).to_be_bytes());
    out.extend_from_slice(datagram);
    Some(out)
}

/// Takes the bytes of a datagram stream as they arrive, in pieces of any
/// size, and gives back whole datagrams.
#[derive(Default)]
pub struct Deframer {
    buf: Vec<u8>,
}

impl Deframer {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// The next whole datagram. `Err` when the stream is not made of
    /// frames: the caller should end it.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<Vec<u8>>, HopError> {
        if self.buf.len() < 2 {
            return Ok(None);
        }
        let len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
        if len > MAX_DATAGRAM {
            return Err(HopError::Protocol);
        }
        if self.buf.len() < 2 + len {
            return Ok(None);
        }
        let d = self.buf[2..2 + len].to_vec();
        self.buf.drain(..2 + len);
        Ok(Some(d))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EndReason {
    Done,
    /// This node does not connect to that address.
    NotAllowed,
    Unreachable,
    TooMany,
    Failed,
}

impl EndReason {
    pub fn as_str(self) -> &'static str {
        match self {
            EndReason::Done => "the connection was closed",
            EndReason::NotAllowed => "the last hop does not connect to that address",
            EndReason::Unreachable => "the address could not be reached from the last hop",
            EndReason::TooMany => "too many connections on this circuit",
            EndReason::Failed => "the hop could not do it",
        }
    }
}

/// A relay message and the stream on the circuit it belongs to (0 for the
/// circuit itself).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayMsg {
    pub stream: u16,
    pub body: Relay,
}

impl RelayMsg {
    pub fn new(stream: u16, body: Relay) -> Self {
        Self { stream, body }
    }

    /// Always [`RELAY_PLAIN`] bytes: a short message is as long as a full one.
    pub fn encode(&self) -> Result<Vec<u8>, HopError> {
        let data = postcard::to_stdvec(&self.body).map_err(|_| HopError::Protocol)?;
        if data.len() > RELAY_PLAIN - RELAY_HEADER {
            return Err(HopError::Protocol);
        }
        let mut out = vec![0u8; RELAY_PLAIN];
        out[..2].copy_from_slice(&self.stream.to_le_bytes());
        out[2..4].copy_from_slice(&(data.len() as u16).to_le_bytes());
        out[4..4 + data.len()].copy_from_slice(&data);
        Ok(out)
    }

    pub fn decode(plain: &[u8]) -> Result<Self, HopError> {
        if plain.len() != RELAY_PLAIN {
            return Err(HopError::Protocol);
        }
        let stream = u16::from_le_bytes([plain[0], plain[1]]);
        let len = u16::from_le_bytes([plain[2], plain[3]]) as usize;
        let data = plain.get(4..4 + len).ok_or(HopError::Protocol)?;
        Ok(Self { stream, body: postcard::from_bytes(data).map_err(|_| HopError::Protocol)? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cells_round_trip_at_one_size() {
        let create = vec![7u8; 1300];
        for c in [Cell::Create(create), Cell::Created(Created { nonce: [8; 32], confirm: [9; 32] }), Cell::Relay(vec![3; BODY]), Cell::Destroy] {
            let raw = c.encode().unwrap();
            assert_eq!(raw.len(), CELL_SIZE);
            assert_eq!(Cell::decode(&raw).unwrap(), c);
        }
        assert!(Cell::Relay(vec![0; BODY - 1]).encode().is_err());
        assert!(Cell::Create(vec![0; BODY]).encode().is_err());
        let mut bad = [0u8; CELL_SIZE];
        bad[0] = 99;
        assert!(Cell::decode(&bad).is_err());
        bad[0] = CREATE;
        bad[1..3].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(Cell::decode(&bad).is_err(), "a length past the end of the cell");
    }

    #[test]
    fn relay_messages_are_all_the_same_length() {
        let msgs = [
            Relay::Extend { addr: "tcp://203.0.113.9:7711".into(), create: vec![1; 1300] },
            Relay::Extended(Created { nonce: [3; 32], confirm: [4; 32] }),
            Relay::Begin { host: "relay.example".into(), port: 443 },
            Relay::Connected,
            Relay::Data(vec![5; MAX_DATA]),
            Relay::Data(vec![]),
            Relay::End(EndReason::NotAllowed),
            Relay::BeginUdp { host: "relay.example".into(), port: 3478 },
        ];
        for (i, body) in msgs.into_iter().enumerate() {
            let m = RelayMsg::new(i as u16, body);
            let plain = m.encode().unwrap();
            assert_eq!(plain.len(), RELAY_PLAIN);
            assert_eq!(RelayMsg::decode(&plain).unwrap(), m);
        }
        assert!(RelayMsg::new(1, Relay::Data(vec![0; MAX_DATA + 1])).encode().is_err());
        assert!(RelayMsg::decode(&[0u8; 10]).is_err());
    }

    #[test]
    fn datagrams_keep_their_edges_however_the_stream_is_cut() {
        let grams: Vec<Vec<u8>> = vec![vec![1; 3], vec![], vec![2; MAX_DATAGRAM], vec![3; 700]];
        let stream: Vec<u8> = grams.iter().flat_map(|g| frame(g).unwrap()).collect();
        for piece in [1, 2, 7, 1000, stream.len()] {
            let mut d = Deframer::default();
            let mut got = Vec::new();
            for chunk in stream.chunks(piece) {
                d.push(chunk);
                while let Some(g) = d.next().unwrap() {
                    got.push(g);
                }
            }
            assert_eq!(got, grams, "pieces of {piece}");
        }
        assert!(frame(&vec![0; MAX_DATAGRAM + 1]).is_none());
        let mut d = Deframer::default();
        d.push(&u16::MAX.to_be_bytes());
        assert!(d.next().is_err());
    }
}
