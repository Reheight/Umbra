use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::CryptoError;

/// HKDF-SHA256 expand to a fixed-size output.
pub fn derive<const N: usize>(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; N]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; N]);
    hk.expand(info, out.as_mut()).expect("HKDF output length is valid");
    out
}

/// Argon2id parameters. Tuned for an interactive unlock on desktop hardware
/// (~0.5 s, 64 MiB). Tests use a cheaper profile.
#[derive(Clone, Copy, Debug)]
pub struct PassphraseParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl PassphraseParams {
    pub const INTERACTIVE: Self = Self { m_cost_kib: 64 * 1024, t_cost: 3, p_cost: 1 };
    pub const TEST: Self = Self { m_cost_kib: 1024, t_cost: 1, p_cost: 1 };

    /// Upper bounds for parameters read back from disk. Anything above them
    /// is refused before Argon2 runs, so an edited file cannot make an
    /// unlock hang or exhaust memory. They leave ample room above
    /// [`Self::INTERACTIVE`].
    pub const MAX_M_COST_KIB: u32 = 1024 * 1024; // 1 GiB
    pub const MAX_T_COST: u32 = 16;
    pub const MAX_P_COST: u32 = 16;

    /// Whether these parameters are within the bounds above.
    pub fn in_bounds(&self) -> bool {
        self.m_cost_kib <= Self::MAX_M_COST_KIB && self.t_cost <= Self::MAX_T_COST && self.p_cost <= Self::MAX_P_COST
    }
}

/// Stretch a passphrase into a 32-byte key with Argon2id. Parameters beyond
/// the [`PassphraseParams`] bounds are refused without running Argon2.
pub fn passphrase_key(
    passphrase: &str,
    salt: &[u8; 16],
    params: PassphraseParams,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if !params.in_bounds() {
        return Err(CryptoError::Encoding(format!("argon2 parameters out of range: {params:?}")));
    }
    let p = argon2::Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p);
    let mut out = Zeroizing::new([0u8; 32]);
    a.hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    Ok(out)
}
