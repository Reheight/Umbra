//! # umbra-auth
//!
//! Platform providers that release a 32-byte **slot secret** used to unwrap
//! the store's data key (see `umbra-store` key slots). The passphrase always
//! remains; these are additional, optional ways to unlock on one machine:
//!
//! * [`device`]: a random secret in the OS credential store (Windows
//!   Credential Manager, macOS Keychain, Secret Service). Silent: anyone
//!   running as the same OS user can read it.
//! * [`hello`]: a secret derived from a Windows Hello signature, so every
//!   unlock needs a PIN, fingerprint or face check.
//! * [`fido2`]: a secret from a FIDO2 security key's `hmac-secret`
//!   extension, through the Windows WebAuthn API.
//!
//! None of these functions touch the store, and all of them block (they may
//! show OS prompts), so call them from a blocking thread.

use zeroize::Zeroizing;

pub mod clipboard;
pub mod device;
pub mod fido2;
pub mod hello;
pub mod session;

pub type Secret = Zeroizing<[u8; 32]>;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("not available on this system: {0}")]
    Unavailable(String),
    #[error("cancelled")]
    Cancelled,
    #[error("{0}")]
    Failed(String),
}

pub type Result<T> = std::result::Result<T, AuthError>;

/// Domain-separate a provider's raw output into a slot secret.
fn to_secret(raw: &[u8], context: &[u8]) -> Secret {
    umbra_crypto::kdf::derive::<32>(raw, b"umbra-auth", context)
}
