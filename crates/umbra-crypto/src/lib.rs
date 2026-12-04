//! # umbra-crypto
//!
//! All cryptography used by Umbra lives here:
//!
//! * [`sig`]: hybrid **Ed25519 + ML-DSA-65** signatures. Both halves must verify.
//! * [`kem`]: **X-Wing** (X25519 + ML-KEM-768) sealed boxes for one-shot messages.
//! * [`aead`]: XChaCha20-Poly1305 helpers for symmetric encryption.
//! * [`identity`]: root seed and mnemonic, unlinkable per-community personas.
//! * [`mls`]: RFC 9420 group messaging with the PQ-hybrid X-Wing ciphersuite.
//! * [`kdf`]: HKDF and Argon2id helpers.

pub mod aead;
pub mod error;
pub mod identity;
pub mod kdf;
pub mod kem;
pub mod onion;
pub mod mls;
mod mls_storage;
pub mod sig;
pub mod wipe;

pub use error::CryptoError;

/// Fill `buf` with OS randomness. Panics only if the OS RNG is unavailable,
/// which is unrecoverable for a cryptographic application.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("OS RNG unavailable");
    buf
}

/// Plain SHA-256 of `data`, as printed by `sha256sum`. Used only where an
/// outside format calls for it (shared attachment blocklists).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

/// SHA3-256 convenience hash.
pub fn hash(parts: &[&[u8]]) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}
