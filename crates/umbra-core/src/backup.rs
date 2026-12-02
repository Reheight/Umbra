//! Encrypted profile backups.
//!
//! A backup is the decrypted contents of the local store (identity, group
//! state, governance ledgers, optionally message history) sealed under a
//! key stretched from a **backup passphrase** with Argon2id. The file is
//! self-describing: `magic | salt | argon2 params | XChaCha20-Poly1305 box`,
//! with the header bound in as associated data.
//!
//! A backup is a copy of this device, not a second device: restore it on one
//! machine and stop using the old copy. Group keys move forward with every
//! membership change, so an old backup can only catch up while the relays
//! still hold what it missed (about two weeks).

use umbra_crypto::{aead::SymKey, kdf};
use umbra_store::Dump;

use crate::{CoreError, Result};

const MAGIC: &[u8; 8] = b"UMBRABK1";
const HEADER: usize = 8 + 16 + 12;
/// Refuse absurd parameters from a hostile file (memory or CPU exhaustion).
const MAX_M_KIB: u32 = 1024 * 1024;
const MAX_T: u32 = 16;
const MAX_P: u32 = 16;

fn bad() -> CoreError {
    CoreError::BadInput("wrong backup passphrase, or the file is damaged or not an Umbra backup".into())
}

pub fn seal(dump: &Dump, passphrase: &str, params: kdf::PassphraseParams) -> Result<Vec<u8>> {
    let salt: [u8; 16] = umbra_crypto::random_bytes();
    let mut out = Vec::with_capacity(HEADER);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&params.m_cost_kib.to_le_bytes());
    out.extend_from_slice(&params.t_cost.to_le_bytes());
    out.extend_from_slice(&params.p_cost.to_le_bytes());
    let key = SymKey::from_bytes(*kdf::passphrase_key(passphrase, &salt, params)?);
    let plain = zeroize::Zeroizing::new(postcard::to_stdvec(dump).map_err(|e| CoreError::BadInput(e.to_string()))?);
    let sealed = key.seal(&out, &plain);
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub fn open(bytes: &[u8], passphrase: &str) -> Result<Dump> {
    if bytes.len() < HEADER || &bytes[..8] != MAGIC {
        return Err(bad());
    }
    let (header, sealed) = bytes.split_at(HEADER);
    let salt: [u8; 16] = header[8..24].try_into().expect("16 bytes");
    let word = |i: usize| u32::from_le_bytes(header[24 + i * 4..28 + i * 4].try_into().expect("4 bytes"));
    let params = kdf::PassphraseParams { m_cost_kib: word(0), t_cost: word(1), p_cost: word(2) };
    if params.m_cost_kib > MAX_M_KIB || params.t_cost > MAX_T || params.p_cost > MAX_P {
        return Err(bad());
    }
    let key = SymKey::from_bytes(*kdf::passphrase_key(passphrase, &salt, params).map_err(|_| bad())?);
    let plain = zeroize::Zeroizing::new(key.open(header, sealed).map_err(|_| bad())?);
    postcard::from_bytes(&plain).map_err(|_| bad())
}

#[cfg(test)]
mod tests {
    use super::*;
    use umbra_crypto::kdf::PassphraseParams;

    fn sample() -> Dump {
        let mut d = Dump::default();
        d.kv.push(("root".into(), vec![7; 32]));
        d.ops.push(([1; 32], [2; 32], vec![3, 4]));
        d
    }

    #[test]
    fn roundtrip_wrong_passphrase_and_tamper() {
        let b = seal(&sample(), "backup-pass", PassphraseParams::TEST).unwrap();
        let d = open(&b, "backup-pass").unwrap();
        assert_eq!(d.kv[0].1, vec![7; 32]);
        assert_eq!(d.ops.len(), 1);
        assert!(open(&b, "other").is_err());
        // Any flipped bit, header included, is rejected.
        for i in [0, 9, 25, HEADER + 3, b.len() - 1] {
            let mut t = b.clone();
            t[i] ^= 1;
            assert!(open(&t, "backup-pass").is_err(), "byte {i}");
        }
        assert!(open(&b[..20], "backup-pass").is_err());
    }

    #[test]
    fn hostile_parameters_are_refused_before_any_work() {
        let mut b = seal(&sample(), "p", PassphraseParams::TEST).unwrap();
        b[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        let t = std::time::Instant::now();
        assert!(open(&b, "p").is_err());
        assert!(t.elapsed().as_secs() < 2);
    }
}
