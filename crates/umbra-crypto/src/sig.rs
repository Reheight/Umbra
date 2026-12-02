//! Hybrid signatures: Ed25519 + ML-DSA-65 (FIPS 204).
//!
//! A [`HybridSignature`] is valid only if **both** components verify, so
//! forging one requires breaking classical *and* post-quantum assumptions.
//! Every signature is domain-separated by a context string, so a signature
//! made for one purpose (a ledger op) can't be replayed as another
//! (an identity binding).

use ed25519_dalek::{Signer as _, SigningKey as EdSk, VerifyingKey as EdVk};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed, Signature as PqSig, SigningKey as PqSk,
    VerifyingKey as PqVk,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{CryptoError, kdf};

const DOMAIN: &[u8] = b"umbra-sig-v1";

/// Public half of a hybrid identity key.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HybridVerifyingKey {
    pub ed: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub pq: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignature {
    #[serde(with = "serde_bytes")]
    pub ed: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub pq: Vec<u8>,
}

/// Secret half. Built deterministically from a 32-byte seed, so it can be
/// re-derived from the recovery mnemonic.
pub struct HybridSigningKey {
    seed: Zeroizing<[u8; 32]>,
    ed: EdSk,
    pq: PqSk<MlDsa65>,
    vk: HybridVerifyingKey,
}

impl HybridSigningKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let ed_seed = kdf::derive::<32>(seed, b"umbra", b"sig/ed25519");
        let pq_seed = kdf::derive::<32>(seed, b"umbra", b"sig/ml-dsa-65");
        let ed = EdSk::from_bytes(&ed_seed);
        let pq = PqSk::<MlDsa65>::from_seed(&Seed::from(*pq_seed));
        let vk = HybridVerifyingKey {
            ed: ed.verifying_key().to_bytes(),
            pq: pq.expanded_key().verifying_key().encode().as_slice().to_vec(),
        };
        Self { seed: Zeroizing::new(*seed), ed, pq, vk }
    }

    pub fn generate() -> Self {
        Self::from_seed(&crate::random_bytes())
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn verifying_key(&self) -> &HybridVerifyingKey {
        &self.vk
    }

    pub fn sign(&self, context: &[u8], msg: &[u8]) -> HybridSignature {
        let ed = self.ed.sign(&frame(context, msg)).to_bytes().to_vec();
        let pq = self
            .pq
            .expanded_key()
            .sign_deterministic(msg, &ctx_bytes(context))
            .expect("context is <= 255 bytes")
            .encode()
            .as_slice()
            .to_vec();
        HybridSignature { ed, pq }
    }
}

impl HybridVerifyingKey {
    pub fn verify(&self, context: &[u8], msg: &[u8], sig: &HybridSignature) -> Result<(), CryptoError> {
        // Ed25519 (strict: rejects malleable / small-order encodings)
        let ed_vk = EdVk::from_bytes(&self.ed).map_err(|_| CryptoError::InvalidKey)?;
        let ed_sig: [u8; 64] = sig.ed.as_slice().try_into().map_err(|_| CryptoError::BadSignature)?;
        ed_vk
            .verify_strict(&frame(context, msg), &ed25519_dalek::Signature::from_bytes(&ed_sig))
            .map_err(|_| CryptoError::BadSignature)?;
        // ML-DSA-65
        let enc_vk = EncodedVerifyingKey::<MlDsa65>::try_from(self.pq.as_slice())
            .map_err(|_| CryptoError::InvalidKey)?;
        let pq_vk = PqVk::<MlDsa65>::decode(&enc_vk);
        let enc_sig = EncodedSignature::<MlDsa65>::try_from(sig.pq.as_slice())
            .map_err(|_| CryptoError::BadSignature)?;
        let pq_sig = PqSig::<MlDsa65>::decode(&enc_sig).ok_or(CryptoError::BadSignature)?;
        if !pq_vk.verify_with_context(msg, &ctx_bytes(context), &pq_sig) {
            return Err(CryptoError::BadSignature);
        }
        Ok(())
    }

    /// Stable 32-byte identifier for this key.
    pub fn id(&self) -> [u8; 32] {
        crate::hash(&[b"umbra-id", &self.ed, &self.pq])
    }

    /// Human-checkable fingerprint: 8 groups of 4 hex chars.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.id())
    }
}

pub fn fingerprint(id: &[u8; 32]) -> String {
    id[..16].chunks(2).map(hex::encode).collect::<Vec<_>>().join("-")
}

impl std::fmt::Debug for HybridVerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HybridVerifyingKey({})", self.fingerprint())
    }
}

impl std::fmt::Debug for HybridSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HybridSignature({}..)", hex::encode(&self.ed[..self.ed.len().min(8)]))
    }
}

fn ctx_bytes(context: &[u8]) -> Vec<u8> {
    let mut c = DOMAIN.to_vec();
    c.push(b'/');
    c.extend_from_slice(context);
    c
}

fn frame(context: &[u8], msg: &[u8]) -> Vec<u8> {
    let c = ctx_bytes(context);
    let mut v = Vec::with_capacity(2 + c.len() + msg.len());
    v.extend_from_slice(&(c.len() as u16).to_le_bytes());
    v.extend_from_slice(&c);
    v.extend_from_slice(msg);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify() {
        let k = HybridSigningKey::generate();
        let s = k.sign(b"test", b"msg");
        k.verifying_key().verify(b"test", b"msg", &s).unwrap();
        assert!(k.verifying_key().verify(b"other", b"msg", &s).is_err());
        assert!(k.verifying_key().verify(b"test", b"msh", &s).is_err());
    }

    #[test]
    fn deterministic_from_seed() {
        let a = HybridSigningKey::from_seed(&[7; 32]);
        let b = HybridSigningKey::from_seed(&[7; 32]);
        assert_eq!(a.verifying_key(), b.verifying_key());
        assert_eq!(a.verifying_key().pq.len(), 1952); // ML-DSA-65 public key size
    }

    #[test]
    fn both_halves_required() {
        let a = HybridSigningKey::generate();
        let b = HybridSigningKey::generate();
        let sa = a.sign(b"c", b"m");
        let sb = b.sign(b"c", b"m");
        let mixed = HybridSignature { ed: sa.ed.clone(), pq: sb.pq.clone() };
        assert!(a.verifying_key().verify(b"c", b"m", &mixed).is_err());
        assert!(b.verifying_key().verify(b"c", b"m", &mixed).is_err());
    }
}
