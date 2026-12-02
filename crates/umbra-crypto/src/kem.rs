//! X-Wing (X25519 + ML-KEM-768) sealed boxes.
//!
//! Used for one-shot messages to someone whose public key we know but with
//! whom we share no MLS group yet, such as a DM invitation sent to a contact's inbox.

use libcrux_kem::{Algorithm, Ct, PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{CryptoError, aead::SymKey, kdf, random_bytes};

const ALG: Algorithm = Algorithm::XWingKemDraft06;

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
        let ct = Ct::decode(ALG, &sealed.kem_ct).map_err(|_| CryptoError::Decrypt)?;
        let ss = ct.decapsulate(&self.sk).map_err(|_| CryptoError::Decrypt)?;
        let key = box_key(&ss.encode(), &sealed.kem_ct, &self.pk.0);
        key.open(aad, &sealed.ciphertext)
    }
}

impl XWingPublicKey {
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<SealedBox, CryptoError> {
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
    fn deterministic() {
        let a = XWingKeypair::from_seed(&[3; 32]).unwrap();
        let b = XWingKeypair::from_seed(&[3; 32]).unwrap();
        assert_eq!(a.public(), b.public());
    }
}
