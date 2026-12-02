//! Windows Hello unlock.
//!
//! Enrollment creates a Hello-protected key pair (kept in the TPM where there
//! is one). To unlock, Hello signs a fixed per-slot challenge after a PIN or
//! biometric check; the signature is deterministic (RSA PKCS#1 v1.5), so
//! hashing it gives the same slot secret every time. Without the Hello
//! gesture the signature, and so the secret, cannot be produced.

use crate::{Result, Secret};

/// True when Windows Hello is set up for this user.
pub fn available() -> bool {
    imp::available()
}

/// Create the Hello key `key_name` and derive the slot secret for `challenge`.
pub fn enroll(key_name: &str, challenge: &[u8; 32]) -> Result<Secret> {
    imp::sign(key_name, challenge, true)
}

pub fn unlock(key_name: &str, challenge: &[u8; 32]) -> Result<Secret> {
    imp::sign(key_name, challenge, false)
}

pub fn forget(key_name: &str) -> Result<()> {
    imp::forget(key_name)
}

#[cfg(windows)]
mod imp {
    use windows::{
        Security::{
            Credentials::{KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus},
            Cryptography::CryptographicBuffer,
        },
        core::{Array, HSTRING},
    };

    use crate::{AuthError, Result, Secret, to_secret};

    fn fail(e: windows::core::Error) -> AuthError {
        AuthError::Failed(format!("Windows Hello: {}", e.message()))
    }

    fn status(s: KeyCredentialStatus) -> Result<()> {
        match s {
            KeyCredentialStatus::Success => Ok(()),
            KeyCredentialStatus::UserCanceled => Err(AuthError::Cancelled),
            KeyCredentialStatus::NotFound => {
                Err(AuthError::Failed("the Windows Hello key for this profile no longer exists".into()))
            }
            KeyCredentialStatus::UserPrefersPassword => Err(AuthError::Cancelled),
            other => Err(AuthError::Failed(format!("Windows Hello failed (status {})", other.0))),
        }
    }

    pub fn available() -> bool {
        KeyCredentialManager::IsSupportedAsync().and_then(|op| op.join()).unwrap_or(false)
    }

    pub fn sign(key_name: &str, challenge: &[u8; 32], create: bool) -> Result<Secret> {
        if !available() {
            return Err(AuthError::Unavailable("Windows Hello is not set up".into()));
        }
        let name = HSTRING::from(key_name);
        let got = if create {
            KeyCredentialManager::RequestCreateAsync(&name, KeyCredentialCreationOption::ReplaceExisting)
        } else {
            KeyCredentialManager::OpenAsync(&name)
        }
        .and_then(|op| op.join())
        .map_err(fail)?;
        status(got.Status().map_err(fail)?)?;
        let cred = got.Credential().map_err(fail)?;
        let data = CryptographicBuffer::CreateFromByteArray(challenge).map_err(fail)?;
        let signed = cred.RequestSignAsync(&data).and_then(|op| op.join()).map_err(fail)?;
        status(signed.Status().map_err(fail)?)?;
        let buf = signed.Result().map_err(fail)?;
        let mut sig = Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(&buf, &mut sig).map_err(fail)?;
        if sig.len() < 32 {
            return Err(AuthError::Failed("Windows Hello returned an empty signature".into()));
        }
        let secret = to_secret(&sig, b"hello");
        // The signature is key material: wipe our copy before the buffer is freed.
        sig.fill(0);
        Ok(secret)
    }

    pub fn forget(key_name: &str) -> Result<()> {
        let _ = KeyCredentialManager::DeleteAsync(&HSTRING::from(key_name)).and_then(|op| op.join());
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::{AuthError, Result, Secret};

    pub fn available() -> bool {
        false
    }
    pub fn sign(_: &str, _: &[u8; 32], _: bool) -> Result<Secret> {
        Err(AuthError::Unavailable("Windows Hello needs Windows".into()))
    }
    pub fn forget(_: &str) -> Result<()> {
        Ok(())
    }
}
