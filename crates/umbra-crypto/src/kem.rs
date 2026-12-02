//! X-Wing (X25519 + ML-KEM-768) sealed boxes.
//!
//! Used for one-shot messages to someone whose public key we know but with
//! whom we share no MLS group yet, such as a DM invitation sent to a contact's inbox.

use libcrux_kem::{Algorithm, Ct, PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{CryptoError, aead::SymKey, kdf, random_bytes};

const ALG: Algorithm = Algorithm::XWingKemDraft06;
/// Encoded sizes: ML-KEM-768 (1184 / 1088) plus X25519 (32).
const PK_LEN: usize = 1216;
const CT_LEN: usize = 1120;

pub struct XWingKeypair {
    sk: PrivateKey,
    pk: XWingPublicKey,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XWingPublicKey(#[serde(with = "serde_bytes")] pub Vec<u8>);

impl std::fmt::Debug for XWingPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "XWingPublicKey({}..)", hex::encode(&self.0[..8.min(self.0.len())]))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedBox {
    #[serde(with = "serde_bytes")]
    pub kem_ct: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

impl XWingKeypair {
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, CryptoError> {
        let s = kdf::derive::<32>(seed, b"umbra", b"kem/x-wing");
        let (sk, pk) =
            libcrux_kem::key_gen_derand(ALG, s.as_ref()).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { sk, pk: XWingPublicKey(pk.encode()) })
    }

    pub fn generate() -> Self {
        Self::from_seed(&random_bytes()).expect("fresh seed is valid")
    }

    pub fn public(&self) -> &XWingPublicKey {
        &self.pk
    }

    pub fn open(&self, aad: &[u8], sealed: &SealedBox) -> Result<Vec<u8>, CryptoError> {
        // Lengths are checked here as well as in the KEM library: these bytes
        // come from strangers (see RUSTSEC-2026-0331).
        if sealed.kem_ct.len() != CT_LEN {
            return Err(CryptoError::Decrypt);
        }
        let ct = Ct::decode(ALG, &sealed.kem_ct).map_err(|_| CryptoError::Decrypt)?;
        let ss = ct.decapsulate(&self.sk).map_err(|_| CryptoError::Decrypt)?;
        let key = box_key(&ss.encode(), &sealed.kem_ct, &self.pk.0);
        key.open(aad, &sealed.ciphertext)
    }
}

impl XWingPublicKey {
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<SealedBox, CryptoError> {
        if self.0.len() != PK_LEN {
            return Err(CryptoError::InvalidKey);
        }
        let pk = PublicKey::decode(ALG, &self.0).map_err(|_| CryptoError::InvalidKey)?;
        let rand: Zeroizing<[u8; 64]> = Zeroizing::new(random_bytes());
        let (ss, ct) = pk.encapsulate_derand(rand.as_ref()).map_err(|_| CryptoError::InvalidKey)?;
        let kem_ct = ct.encode();
        let key = box_key(&ss.encode(), &kem_ct, &self.0);
        Ok(SealedBox { ciphertext: key.seal(aad, plaintext), kem_ct })
    }
}

fn box_key(ss: &[u8], ct: &[u8], pk: &[u8]) -> SymKey {
    let salt = crate::hash(&[ct, pk]);
    SymKey::from_bytes(*kdf::derive::<32>(ss, &salt, b"umbra/sealed-box"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open() {
        let kp = XWingKeypair::generate();
        let sb = kp.public().seal(b"aad", b"secret").unwrap();
        assert_eq!(kp.open(b"aad", &sb).unwrap(), b"secret");
        assert!(kp.open(b"wrong-aad", &sb).is_err());
        let other = XWingKeypair::generate();
        assert!(other.open(b"aad", &sb).is_err());
        assert_eq!(kp.public().0.len(), 1216); // ML-KEM-768 pk (1184) + X25519 pk (32)
    }

    #[test]
    fn malformed_keys_and_ciphertexts_are_errors_not_panics() {
        let kp = XWingKeypair::generate();
        let good = kp.public().seal(b"aad", b"secret").unwrap();
        assert_eq!(good.kem_ct.len(), CT_LEN);
        for len in [0, 1, 31, 32, 33, 1087, 1119, 1121, 4096] {
            assert!(XWingPublicKey(vec![7; len]).seal(b"aad", b"x").is_err(), "public key of {len} bytes");
            let bad = SealedBox { kem_ct: vec![7; len], ciphertext: good.ciphertext.clone() };
            assert!(kp.open(b"aad", &bad).is_err(), "ciphertext of {len} bytes");
        }
        for len in [0, 1215, 1217] {
            assert!(XWingPublicKey(vec![7; len]).seal(b"aad", b"x").is_err());
        }
        // Right length, wrong contents: must fail to decrypt, not panic.
        let junk = SealedBox { kem_ct: vec![7; CT_LEN], ciphertext: good.ciphertext.clone() };
        assert!(kp.open(b"aad", &junk).is_err());
        let _ = XWingPublicKey(vec![7; PK_LEN]).seal(b"aad", b"x");
    }

    #[test]
    fn key_derivation_is_stable_across_library_versions() {
        // Identities are derived from the recovery phrase, so this must never
        // change: a different key here would orphan every existing inbox.
        // (Checked equal on libcrux-kem 0.0.9 and 0.0.11.)
        let a = XWingKeypair::from_seed(&[3; 32]).unwrap();
        assert_eq!(
            hex::encode(crate::hash(&[&a.public().0])),
            "480b3f4f00f90842399cb0d6d0f3041d6c938f453e744e6fdae5aada9dbb9ad0"
        );
    }

    #[test]
    fn deterministic() {
        let a = XWingKeypair::from_seed(&[3; 32]).unwrap();
        let b = XWingKeypair::from_seed(&[3; 32]).unwrap();
        assert_eq!(a.public(), b.public());
    }
}
