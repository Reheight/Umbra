//! XChaCha20-Poly1305 with random 192-bit nonces (safe to generate randomly).

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{CryptoError, random_bytes};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymKey([u8; 32]);

impl SymKey {
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }
    pub fn random() -> Self {
        Self(random_bytes())
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Output layout: `nonce(24) || ciphertext+tag`.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let cipher = XChaCha20Poly1305::new((&self.0).into());
        let nonce: [u8; 24] = random_bytes();
        let ct = cipher
            .encrypt(&XNonce::try_from(&nonce[..]).expect("24 bytes"), Payload { msg: plaintext, aad })
            .expect("encryption cannot fail for in-memory buffers");
        let mut out = Vec::with_capacity(24 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if sealed.len() < 24 + 16 {
            return Err(CryptoError::Decrypt);
        }
        let cipher = XChaCha20Poly1305::new((&self.0).into());
        let (nonce, ct) = sealed.split_at(24);
        cipher
            .decrypt(&XNonce::try_from(nonce).expect("24 bytes"), Payload { msg: ct, aad })
            .map_err(|_| CryptoError::Decrypt)
    }
}

impl std::fmt::Debug for SymKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SymKey(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_and_tamper() {
        let k = SymKey::random();
        let ct = k.seal(b"aad", b"hello");
        assert_eq!(k.open(b"aad", &ct).unwrap(), b"hello");
        assert!(k.open(b"other", &ct).is_err());
        let mut bad = ct.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(k.open(b"aad", &bad).is_err());
    }
}
