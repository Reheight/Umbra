//! FIDO2 hardware-key unlock through the Windows WebAuthn API (`webauthn.dll`).
//!
//! Enrollment creates a credential on the key with the `hmac-secret`
//! extension. To unlock, the key computes HMAC(credential secret, salt)
//! inside the device after a touch (and PIN when the key has one). That
//! output never leaves the machine and becomes the slot secret. The key holds
//! no Umbra data and learns nothing about the profile.
//!
//! Windows blocks direct USB access to FIDO devices for non-admin processes,
//! so the system API (and its own prompt) is the only route.

use crate::{Result, Secret};

/// The relying-party id credentials are scoped to. It never leaves the
/// device and names no server.
pub const RP_ID: &str = "umbra.invalid";

/// What a hardware-key slot needs to store.
pub struct Enrolled {
    pub credential_id: Vec<u8>,
    pub salt: [u8; 32],
    pub secret: Secret,
}

/// True when this system can talk to FIDO2 keys with `hmac-secret`.
pub fn available() -> bool {
    imp::available()
}

/// Create a credential on a key and read back its secret. `hwnd` is the
/// native handle of the window the system prompt belongs to.
pub fn enroll(hwnd: isize, label: &str) -> Result<Enrolled> {
    let salt: [u8; 32] = umbra_crypto::random_bytes();
    let credential_id = imp::make_credential(hwnd, label)?;
    let secret = imp::hmac_secret(hwnd, &credential_id, &salt)?;
    Ok(Enrolled { credential_id, salt, secret })
}

pub fn unlock(hwnd: isize, credential_id: &[u8], salt: &[u8; 32]) -> Result<Secret> {
    imp::hmac_secret(hwnd, credential_id, salt)
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;

    use base64::Engine;
    use windows::{
        Win32::{Foundation::HWND, Networking::WindowsWebServices::*},
        core::{BOOL, HRESULT, HSTRING, PCWSTR},
    };

    use crate::{AuthError, Result, Secret, to_secret};

    use super::RP_ID;

    // NTE_USER_CANCELLED / ERROR_CANCELLED as HRESULTs.
    const CANCELLED: [u32; 2] = [0x8009_0036, 0x8007_04C7];

    fn fail(e: windows::core::Error) -> AuthError {
        if CANCELLED.contains(&(e.code().0 as u32)) {
            return AuthError::Cancelled;
        }
        let name = unsafe { WebAuthNGetErrorName(HRESULT(e.code().0)).to_string().unwrap_or_default() };
        match name.as_str() {
            "NotAllowedError" => AuthError::Cancelled,
            "NotSupportedError" => AuthError::Unavailable("this key does not support hmac-secret".into()),
            _ => AuthError::Failed(format!("security key: {name} ({})", e.message())),
        }
    }

    pub fn available() -> bool {
        // hmac-secret salts on GetAssertion need WebAuthn API version 4+.
        unsafe { WebAuthNGetApiVersionNumber() >= WEBAUTHN_API_VERSION_4 }
    }

    /// Minimal client data. There is no relying-party server to check it, but
    /// the API requires a well-formed value with a fresh challenge.
    fn client_data(kind: &str) -> Vec<u8> {
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(umbra_crypto::random_bytes::<32>());
        format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"https://{RP_ID}","crossOrigin":false}}"#).into_bytes()
    }

    pub fn make_credential(hwnd: isize, label: &str) -> Result<Vec<u8>> {
        if !available() {
            return Err(AuthError::Unavailable("this version of Windows cannot use hmac-secret".into()));
        }
        let rp_id = HSTRING::from(RP_ID);
        let rp_name = HSTRING::from("Umbra");
        let user_name = HSTRING::from(label);
        let mut user_id: [u8; 16] = umbra_crypto::random_bytes();
        let mut cdata = client_data("webauthn.create");

        let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
            pwszId: PCWSTR(rp_id.as_ptr()),
            pwszName: PCWSTR(rp_name.as_ptr()),
            pwszIcon: PCWSTR::null(),
        };
        let user = WEBAUTHN_USER_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
            cbId: user_id.len() as u32,
            pbId: user_id.as_mut_ptr(),
            pwszName: PCWSTR(user_name.as_ptr()),
            pwszIcon: PCWSTR::null(),
            pwszDisplayName: PCWSTR(user_name.as_ptr()),
        };
        let mut alg = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
            dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
        };
        let algs = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS { cCredentialParameters: 1, pCredentialParameters: &mut alg };
        let client = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: cdata.len() as u32,
            pbClientDataJSON: cdata.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };
        let mut want_hmac = BOOL(1);
        let mut ext = WEBAUTHN_EXTENSION {
            pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
            cbExtension: size_of::<BOOL>() as u32,
            pvExtension: (&mut want_hmac as *mut BOOL).cast::<c_void>(),
        };
        // Version 3 of the options struct is enough for hmac-secret and is
        // understood by every WebAuthn API version we accept.
        let opts = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
            dwVersion: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_3,
            dwTimeoutMilliseconds: 120_000,
            Extensions: WEBAUTHN_EXTENSIONS { cExtensions: 1, pExtensions: &mut ext },
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
            bRequireResidentKey: BOOL(0),
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_PREFERRED,
            dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            ..Default::default()
        };
        unsafe {
            let att = WebAuthNAuthenticatorMakeCredential(HWND(hwnd as *mut c_void), &rp, &user, &algs, &client, Some(&opts))
                .map_err(fail)?;
            let a = &*att;
            let id = std::slice::from_raw_parts(a.pbCredentialId, a.cbCredentialId as usize).to_vec();
            WebAuthNFreeCredentialAttestation(Some(att));
            if id.is_empty() {
                return Err(AuthError::Failed("the key returned no credential".into()));
            }
            Ok(id)
        }
    }

    pub fn hmac_secret(hwnd: isize, credential_id: &[u8], salt: &[u8; 32]) -> Result<Secret> {
        if !available() {
            return Err(AuthError::Unavailable("this version of Windows cannot use hmac-secret".into()));
        }
        let rp_id = HSTRING::from(RP_ID);
        let mut cdata = client_data("webauthn.get");
        let client = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: cdata.len() as u32,
            pbClientDataJSON: cdata.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };
        let mut id = credential_id.to_vec();
        let mut cred = WEBAUTHN_CREDENTIAL_EX {
            dwVersion: WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION,
            cbId: id.len() as u32,
            pbId: id.as_mut_ptr(),
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            dwTransports: 0,
        };
        let mut cred_ptr: *mut WEBAUTHN_CREDENTIAL_EX = &mut cred;
        let mut allow = WEBAUTHN_CREDENTIAL_LIST { cCredentials: 1, ppCredentials: &mut cred_ptr };
        let mut salt_buf = *salt;
        let mut hmac_salt = WEBAUTHN_HMAC_SECRET_SALT {
            cbFirst: salt_buf.len() as u32,
            pbFirst: salt_buf.as_mut_ptr(),
            cbSecond: 0,
            pbSecond: std::ptr::null_mut(),
        };
        let mut salts = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
            pGlobalHmacSalt: &mut hmac_salt,
            cCredWithHmacSecretSaltList: 0,
            pCredWithHmacSecretSaltList: std::ptr::null_mut(),
        };
        let opts = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
            dwTimeoutMilliseconds: 120_000,
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_PREFERRED,
            // The salt is already a raw 32-byte hmac-secret input.
            dwFlags: WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG,
            pAllowCredentialList: &mut allow,
            pHmacSecretSaltValues: &mut salts,
            ..Default::default()
        };
        unsafe {
            let assertion = WebAuthNAuthenticatorGetAssertion(HWND(hwnd as *mut c_void), &rp_id, &client, Some(&opts))
                .map_err(fail)?;
            let a = &*assertion;
            let out = if a.dwVersion >= WEBAUTHN_ASSERTION_VERSION_3 && !a.pHmacSecret.is_null() {
                let h = &*a.pHmacSecret;
                (h.cbFirst == 32 && !h.pbFirst.is_null())
                    .then(|| to_secret(std::slice::from_raw_parts(h.pbFirst, 32), b"fido2"))
            } else {
                None
            };
            WebAuthNFreeAssertion(assertion);
            out.ok_or_else(|| AuthError::Unavailable("this key does not support hmac-secret".into()))
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::{AuthError, Result, Secret};

    pub fn available() -> bool {
        false
    }
    pub fn make_credential(_: isize, _: &str) -> Result<Vec<u8>> {
        Err(AuthError::Unavailable("hardware keys are only supported on Windows for now".into()))
    }
    pub fn hmac_secret(_: isize, _: &[u8], _: &[u8; 32]) -> Result<Secret> {
        Err(AuthError::Unavailable("hardware keys are only supported on Windows for now".into()))
    }
}
