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

use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    CryptoError, kdf,
    kem::{SealedBox, XWingKeypair, XWingPublicKey},
    random_bytes,
};

/// Bytes the seal adds to a cell.
pub const TAG_LEN: usize = 16;
const CREATE_AAD: &[u8] = b"umbra-hop-create-v1";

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
    fn derive(seed: &[u8; 32], create: &[u8]) -> Self {
        let salt = crate::hash(&[b"umbra-hop-layer", create]);
        let k = |info: &[u8]| *kdf::derive::<32>(seed, &salt, info);
        Self {
            fwd_stream: k(b"fwd-stream"),
            fwd_seal: k(b"fwd-seal"),
            bwd_stream: k(b"bwd-stream"),
            bwd_seal: k(b"bwd-seal"),
            confirm: k(b"confirm"),
        }
    }

    pub fn confirm(&self) -> &[u8; 32] {
        &self.confirm
    }
}

/// Start a layer with the hop that holds `onion`: the bytes to send it and
/// the keys they will produce there.
pub fn create(onion: &XWingPublicKey) -> Result<(Vec<u8>, LayerKeys), CryptoError> {
    let mut seed: [u8; 32] = random_bytes();
    let sealed = onion.seal(CREATE_AAD, &seed)?;
    let bytes = postcard::to_stdvec(&sealed).map_err(|_| CryptoError::InvalidKey)?;
    let keys = LayerKeys::derive(&seed, &bytes);
    seed.zeroize();
    Ok((bytes, keys))
}

/// The hop's side of [`create`].
pub fn accept(onion: &XWingKeypair, create: &[u8]) -> Result<LayerKeys, CryptoError> {
    let sealed: SealedBox = postcard::from_bytes(create).map_err(|_| CryptoError::Decrypt)?;
    let mut seed: [u8; 32] = onion.open(CREATE_AAD, &sealed)?.try_into().map_err(|_| CryptoError::Decrypt)?;
    let keys = LayerKeys::derive(&seed, create);
    seed.zeroize();
    Ok(keys)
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
            let (bytes, keys) = create(kp.public()).unwrap();
            let theirs = accept(&kp, &bytes).unwrap();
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
        let (bytes, keys) = create(kp.public()).unwrap();
        assert!(accept(&other, &bytes).is_err());
        assert!(accept(&kp, &bytes[..bytes.len() - 1]).is_err());
        assert!(accept(&kp, b"junk").is_err());
        assert_eq!(accept(&kp, &bytes).unwrap().confirm(), keys.confirm());
    }
}
