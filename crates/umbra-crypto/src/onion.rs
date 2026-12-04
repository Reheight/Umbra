//! Layered ("onion") encryption for the hop network.
//!
//! A circuit runs through several hops. With each hop the sender shares four
//! keys, agreed by sealing a random seed to the hop's X-Wing key:
//!
//! * a stream key per direction. Every cell passing a hop is XORed with that
//!   hop's keystream, so a cell looks different on every link and no hop can
//!   match what it receives to what another hop sends. XOR keeps the cell the
//!   same size at every hop, so its size says nothing about where on the path
//!   it is.
//! * a sealing key per direction. A cell meant for one hop is sealed
//!   (ChaCha20-Poly1305) to that hop under all the stream layers. A hop strips
//!   its stream layer and tries its sealing key: if the cell opens it is for
//!   this hop, otherwise it goes on. A cell altered on the way opens nowhere.
//!
//! Nonces are cell counters. Cells of a circuit travel in order over reliable
//! links, so both ends count the same, and a (key, counter) pair is used once.
//!
//! ## Handshake
//!
//! The sender seals a random seed to the hop's X-Wing onion key (CREATE). The
//! hop opens it, draws a fresh random nonce of its own, and derives the layer
//! keys from seed, CREATE and that nonce. It answers with the nonce and a key
//! confirmation over the whole transcript ([`Created`]). The sender derives
//! the same keys from the nonce and checks the confirmation before using
//! them ([`Handshake::finish`]).
//!
//! The hop's nonce is what keeps a (key, counter) pair from ever being used
//! twice: a CREATE recorded and replayed to the hop gets a new nonce, so new
//! keys, and the replayer (who does not know the seed) can neither read nor
//! forge anything on the new layer.

use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    CryptoError, kdf,
    kem::{SealedBox, XWingKeypair, XWingPublicKey},
    random_bytes,
};

/// Bytes the seal adds to a cell.
pub const TAG_LEN: usize = 16;
/// Version 2 adds the hop's nonce. A version 1 CREATE does not open under
/// this label, so an old sender fails at the handshake instead of building a
/// layer whose keys a replay could repeat.
const CREATE_AAD: &[u8] = b"umbra-hop-create-v2";
/// Bytes of a [`Created`] on the wire.
pub const CREATED_LEN: usize = 64;

/// The hop's answer to a CREATE: its fresh nonce, and proof that it derived
/// the keys (so holds the onion key) and saw this CREATE and this nonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Created {
    pub nonce: [u8; 32],
    pub confirm: [u8; 32],
}

impl Created {
    pub fn to_bytes(&self) -> [u8; CREATED_LEN] {
        let mut out = [0u8; CREATED_LEN];
        out[..32].copy_from_slice(&self.nonce);
        out[32..].copy_from_slice(&self.confirm);
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() != CREATED_LEN {
            return None;
        }
        Some(Self { nonce: raw[..32].try_into().ok()?, confirm: raw[32..].try_into().ok()? })
    }
}

/// The keys shared with one hop of a circuit.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LayerKeys {
    fwd_stream: [u8; 32],
    fwd_seal: [u8; 32],
    bwd_stream: [u8; 32],
    bwd_seal: [u8; 32],
    /// Proof that the hop derived the same keys, and so holds the X-Wing key
    /// the circuit was built to.
    confirm: [u8; 32],
}

impl LayerKeys {
    fn derive(seed: &[u8; 32], create_hash: &[u8; 32], hop_nonce: &[u8; 32]) -> Self {
        let salt = crate::hash(&[b"umbra-hop-layer-v2", create_hash, hop_nonce]);
        let k = |info: &[u8]| *kdf::derive::<32>(seed, &salt, info);
        let mut confirm_key = k(b"confirm");
        let confirm = crate::hash(&[b"umbra-hop-created-v2", &confirm_key, create_hash, hop_nonce]);
        confirm_key.zeroize();
        Self { fwd_stream: k(b"fwd-stream"), fwd_seal: k(b"fwd-seal"), bwd_stream: k(b"bwd-stream"), bwd_seal: k(b"bwd-seal"), confirm }
    }

    /// The key confirmation both ends compute for this layer.
    pub fn confirm(&self) -> &[u8; 32] {
        &self.confirm
    }
}

fn create_hash(create: &[u8]) -> [u8; 32] {
    crate::hash(&[b"umbra-hop-create-hash", create])
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The sender's half of a handshake in flight: what it needs to finish it
/// once the hop's [`Created`] arrives.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Handshake {
    seed: [u8; 32],
    create_hash: [u8; 32],
}

impl Handshake {
    /// Derive the layer's keys from the hop's answer. Fails if the answer
    /// does not confirm: it was altered, or made by someone without the onion
    /// key, or for a different CREATE.
    pub fn finish(self, created: &Created) -> Result<LayerKeys, CryptoError> {
        let keys = LayerKeys::derive(&self.seed, &self.create_hash, &created.nonce);
        if ct_eq(&keys.confirm, &created.confirm) { Ok(keys) } else { Err(CryptoError::Decrypt) }
    }
}

/// Start a layer with the hop that holds `onion`: the bytes to send it, and
/// the handshake to [`finish`](Handshake::finish) with its answer.
pub fn create(onion: &XWingPublicKey) -> Result<(Vec<u8>, Handshake), CryptoError> {
    // Held in the handshake from the start, so it is wiped on every path.
    let mut hs = Handshake { seed: random_bytes(), create_hash: [0; 32] };
    let sealed = onion.seal(CREATE_AAD, &hs.seed)?;
    let bytes = postcard::to_stdvec(&sealed).map_err(|_| CryptoError::InvalidKey)?;
    hs.create_hash = create_hash(&bytes);
    Ok((bytes, hs))
}

/// The hop's side of [`create`]: the answer to send back, and this hop's
/// keys. Every call draws a fresh nonce, so the same CREATE accepted twice
/// gives two unrelated sets of keys.
pub fn accept(onion: &XWingKeypair, create: &[u8]) -> Result<(Created, LayerKeys), CryptoError> {
    let sealed: SealedBox = postcard::from_bytes(create).map_err(|_| CryptoError::Decrypt)?;
    let mut seed: [u8; 32] = onion.open(CREATE_AAD, &sealed)?.try_into().map_err(|_| CryptoError::Decrypt)?;
    let nonce: [u8; 32] = random_bytes();
    let keys = LayerKeys::derive(&seed, &create_hash(create), &nonce);
    seed.zeroize();
    Ok((Created { nonce, confirm: keys.confirm }, keys))
}

fn nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}

fn xor(key: &[u8; 32], counter: u64, buf: &mut [u8]) {
    ChaCha20::new(key.into(), (&nonce(counter)).into()).apply_keystream(buf);
}

fn seal(key: &[u8; 32], counter: u64, plain: &[u8]) -> Vec<u8> {
    ChaCha20Poly1305::new(key.into())
        .encrypt((&nonce(counter)).into(), Payload { msg: plain, aad: &[] })
        .expect("encryption cannot fail for in-memory buffers")
}

fn open(key: &[u8; 32], counter: u64, sealed: &[u8]) -> Option<Vec<u8>> {
    ChaCha20Poly1305::new(key.into()).decrypt((&nonce(counter)).into(), Payload { msg: sealed, aad: &[] }).ok()
}

/// One hop's layer and how many cells have passed it each way.
pub struct Layer {
    keys: LayerKeys,
    fwd: u64,
    bwd: u64,
}

impl Layer {
    pub fn new(keys: LayerKeys) -> Self {
        Self { keys, fwd: 0, bwd: 0 }
    }
}

/// The sender's end of a circuit: one layer per hop, nearest first.
#[derive(Default)]
pub struct Onion {
    layers: Vec<Layer>,
}

impl Onion {
    pub fn push(&mut self, keys: LayerKeys) {
        self.layers.push(Layer::new(keys));
    }

    pub fn len(&self) -> usize {
        self.layers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }

    /// Wrap `plain` for hop `to` (0 is the nearest). The result is
    /// `plain.len() + TAG_LEN` bytes.
    pub fn wrap(&mut self, to: usize, plain: &[u8]) -> Vec<u8> {
        let mut body = seal(&self.layers[to].keys.fwd_seal, self.layers[to].fwd, plain);
        for l in self.layers[..=to].iter_mut().rev() {
            xor(&l.keys.fwd_stream, l.fwd, &mut body);
            l.fwd += 1;
        }
        body
    }

    /// Unwrap a cell that came back. Returns which hop sent it and what it
    /// said, or `None` if no hop of this circuit made it (the circuit must
    /// then be dropped: the counters no longer agree).
    pub fn unwrap(&mut self, mut body: Vec<u8>) -> Option<(usize, Vec<u8>)> {
        for (i, l) in self.layers.iter_mut().enumerate() {
            let c = l.bwd;
            l.bwd += 1;
            xor(&l.keys.bwd_stream, c, &mut body);
            if let Some(plain) = open(&l.keys.bwd_seal, c, &body) {
                return Some((i, plain));
            }
        }
        None
    }
}

/// What a hop finds in a cell from the sender's side.
pub enum Peeled {
    /// It was sealed to this hop.
    Mine(Vec<u8>),
    /// It is for a hop further on; this is what to pass along.
    Onward(Vec<u8>),
}

impl Layer {
    /// A hop handling a cell on its way out.
    pub fn peel(&mut self, mut body: Vec<u8>) -> Peeled {
        let c = self.fwd;
        self.fwd += 1;
        xor(&self.keys.fwd_stream, c, &mut body);
        match open(&self.keys.fwd_seal, c, &body) {
            Some(plain) => Peeled::Mine(plain),
            None => Peeled::Onward(body),
        }
    }

    /// A hop sending its own message back to the sender.
    pub fn reply(&mut self, plain: &[u8]) -> Vec<u8> {
        let body = seal(&self.keys.bwd_seal, self.bwd, plain);
        self.back(body)
    }

    /// A hop passing back a cell from further on.
    pub fn back(&mut self, mut body: Vec<u8>) -> Vec<u8> {
        xor(&self.keys.bwd_stream, self.bwd, &mut body);
        self.bwd += 1;
        body
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn circuit(n: usize) -> (Onion, Vec<Layer>) {
        let mut onion = Onion::default();
        let mut hops = Vec::new();
        for _ in 0..n {
            let kp = XWingKeypair::generate();
            let (bytes, hs) = create(kp.public()).unwrap();
            let (created, theirs) = accept(&kp, &bytes).unwrap();
            let keys = hs.finish(&created).unwrap();
            assert_eq!(keys.confirm(), theirs.confirm());
            onion.push(keys);
            hops.push(Layer::new(theirs));
        }
        (onion, hops)
    }

    /// Carry a wrapped cell along the hops until one opens it.
    fn deliver(hops: &mut [Layer], mut body: Vec<u8>, seen: &mut Vec<Vec<u8>>) -> Option<(usize, Vec<u8>)> {
        for (i, h) in hops.iter_mut().enumerate() {
            seen.push(body.clone());
            match h.peel(body) {
                Peeled::Mine(p) => return Some((i, p)),
                Peeled::Onward(b) => body = b,
            }
        }
        None
    }

    #[test]
    fn every_hop_count_from_one_to_ten_round_trips() {
        for n in 1..=10 {
            let (mut onion, mut hops) = circuit(n);
            let plain = vec![0xabu8; 500];
            for round in 0..3 {
                for to in 0..n {
                    let mut seen = Vec::new();
                    let wrapped = onion.wrap(to, &plain);
                    assert_eq!(wrapped.len(), plain.len() + TAG_LEN);
                    let (at, got) = deliver(&mut hops, wrapped, &mut seen).expect("opens somewhere");
                    assert_eq!((at, &got), (to, &plain), "n={n} round={round}");
                    // Same size on every link, and never the same bytes twice.
                    assert!(seen.iter().all(|c| c.len() == plain.len() + TAG_LEN));
                    for (i, a) in seen.iter().enumerate() {
                        assert!(!a.windows(32).any(|w| w == &plain[..32]), "plaintext on a link");
                        assert!(seen[i + 1..].iter().all(|b| a != b), "a cell looked the same on two links");
                    }
                    // And back from that hop.
                    let mut body = hops[to].reply(b"pong");
                    for h in hops[..to].iter_mut().rev() {
                        body = h.back(body);
                    }
                    assert_eq!(onion.unwrap(body), Some((to, b"pong".to_vec())));
                }
            }
        }
    }

    #[test]
    fn a_changed_cell_opens_nowhere() {
        let (mut onion, mut hops) = circuit(3);
        let mut wrapped = onion.wrap(2, b"hello");
        wrapped[0] ^= 1;
        assert!(deliver(&mut hops, wrapped, &mut Vec::new()).is_none());
        let (mut onion, mut hops) = circuit(3);
        let mut body = hops[2].reply(b"pong");
        body[3] ^= 0x80;
        for h in hops[..2].iter_mut().rev() {
            body = h.back(body);
        }
        assert_eq!(onion.unwrap(body), None);
    }

    #[test]
    fn only_the_holder_of_the_key_gets_the_layer() {
        let (kp, other) = (XWingKeypair::generate(), XWingKeypair::generate());
        let (bytes, hs) = create(kp.public()).unwrap();
        assert!(accept(&other, &bytes).is_err());
        assert!(accept(&kp, &bytes[..bytes.len() - 1]).is_err());
        assert!(accept(&kp, b"junk").is_err());
        let (created, theirs) = accept(&kp, &bytes).unwrap();
        assert_eq!(Created::from_bytes(&created.to_bytes()), Some(created));
        assert_eq!(hs.finish(&created).unwrap().confirm(), theirs.confirm());
    }
}
