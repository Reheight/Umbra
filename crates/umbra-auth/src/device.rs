//! "Stay signed in on this device": a random secret kept in the OS
//! credential store. It is protected by the OS login only, so this is a
//! convenience trade-off the user opts into.

use zeroize::Zeroizing;

use crate::{AuthError, Result, Secret};

const SERVICE: &str = "umbra";

fn entry(account: &str) -> Result<keyring::Entry> {
    keyring::Entry::new(SERVICE, account).map_err(|e| AuthError::Unavailable(e.to_string()))
}

/// Generate a secret and store it under `account`.
pub fn enroll(account: &str) -> Result<Secret> {
    let secret: Secret = Zeroizing::new(umbra_crypto::random_bytes());
    entry(account)?.set_secret(secret.as_slice()).map_err(|e| AuthError::Failed(e.to_string()))?;
    Ok(secret)
}

pub fn unlock(account: &str) -> Result<Secret> {
    let raw = Zeroizing::new(entry(account)?.get_secret().map_err(|e| match e {
        keyring::Error::NoEntry => AuthError::Failed("this device's saved key is missing from the credential store".into()),
        e => AuthError::Failed(e.to_string()),
    })?);
    let bytes: [u8; 32] =
        raw.as_slice().try_into().map_err(|_| AuthError::Failed("saved key has the wrong size".into()))?;
    Ok(Zeroizing::new(bytes))
}

/// Remove the saved secret. Missing entries are not an error.
pub fn forget(account: &str) -> Result<()> {
    match entry(account)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(AuthError::Failed(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_in_os_store() {
        let account = format!("test-{}", umbra_crypto::random_bytes::<8>().iter().map(|b| format!("{b:02x}")).collect::<String>());
        let Ok(s) = enroll(&account) else {
            eprintln!("no credential store here; skipping");
            return;
        };
        assert_eq!(*unlock(&account).unwrap(), *s);
        forget(&account).unwrap();
        assert!(unlock(&account).is_err());
        forget(&account).unwrap();
    }
}
