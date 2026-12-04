//! Identities, personas and recovery.
//!
//! A user has a single 256-bit **root secret** (backed up as a 24-word
//! mnemonic). Nothing derived from it is ever sent to a server. From the root
//! we derive **personas**: a hybrid signing key, an X-Wing inbox key and an inbox
//! routing secret. By default every community gets its own persona, derived
//! with the community ID as HKDF info, so two communities cannot link the same
//! user by key material.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    CryptoError, kdf,
    kem::{XWingKeypair, XWingPublicKey},
    sig::{HybridSignature, HybridSigningKey, HybridVerifyingKey},
};

pub struct RootSecret(Zeroizing<[u8; 32]>);

impl RootSecret {
    pub fn generate() -> Self {
        Self(Zeroizing::new(crate::random_bytes()))
    }

    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(Zeroizing::new(b))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// 24-word BIP-39 recovery phrase.
    pub fn mnemonic(&self) -> Zeroizing<String> {
        let m = bip39::Mnemonic::from_entropy(self.0.as_ref()).expect("32 bytes is valid entropy");
        Zeroizing::new(m.to_string())
    }

    pub fn from_mnemonic(phrase: &str) -> Result<Self, CryptoError> {
        let m = bip39::Mnemonic::parse_normalized(phrase.trim()).map_err(|_| CryptoError::InvalidMnemonic)?;
        let ent = Zeroizing::new(m.to_entropy());
        let b: [u8; 32] = ent.as_slice().try_into().map_err(|_| CryptoError::InvalidMnemonic)?;
        Ok(Self::from_bytes(b))
    }

    /// The "home" persona, used for contact cards and DMs.
    pub fn home_persona(&self) -> Persona {
        Persona::from_seed(&kdf::derive::<32>(self.0.as_ref(), b"umbra", b"persona/home"))
    }

    /// A persona scoped to a single community. With `linked = true` the home
    /// persona is reused, so others can recognize you across communities.
    pub fn community_persona(&self, community_id: &[u8; 32], linked: bool) -> Persona {
        if linked {
            return self.home_persona();
        }
        let mut info = b"persona/community/".to_vec();
        info.extend_from_slice(community_id);
        Persona::from_seed(&kdf::derive::<32>(self.0.as_ref(), b"umbra", &info))
    }
}

/// A signing identity plus inbox keys.
pub struct Persona {
    seed: Zeroizing<[u8; 32]>,
    pub sig: HybridSigningKey,
    pub kem: XWingKeypair,
    /// Secret from which inbox mailbox IDs are derived. It is shared in the
    /// contact card, so anyone holding the card can write to the inbox.
    pub inbox_secret: [u8; 32],
}

impl Persona {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let sig = HybridSigningKey::from_seed(&kdf::derive::<32>(seed, b"umbra", b"persona/sig"));
        let kem = XWingKeypair::from_seed(&kdf::derive::<32>(seed, b"umbra", b"persona/kem"))
            .expect("derived seed is valid");
        let inbox_secret = *kdf::derive::<32>(seed, b"umbra", b"persona/inbox");
        Self { seed: Zeroizing::new(*seed), sig, kem, inbox_secret }
    }
}

impl Drop for Persona {
    fn drop(&mut self) {
        // The seed is already `Zeroizing`; the inbox secret stays a plain
        // public array so existing callers keep working.
        zeroize::Zeroize::zeroize(&mut self.inbox_secret);
    }
}

impl Persona {
    pub fn id(&self) -> [u8; 32] {
        self.sig.verifying_key().id()
    }

    /// Seed for the persona's MLS leaf signature key (Ed25519, as required by
    /// the MLS ciphersuite; the hybrid key signs a binding to it).
    pub fn mls_seed(&self) -> Zeroizing<[u8; 32]> {
        kdf::derive::<32>(self.seed.as_ref(), b"umbra", b"persona/mls-leaf")
    }

    /// Seed for one device's MLS leaf key. Every device that holds the root
    /// secret can derive it, which is what lets a sibling device recognise and
    /// remove a specific device's leaf. It grants nothing the root secret does
    /// not already grant.
    pub fn device_mls_seed(&self, device: &[u8; 16]) -> Zeroizing<[u8; 32]> {
        let mut info = b"persona/mls-leaf/".to_vec();
        info.extend_from_slice(device);
        kdf::derive::<32>(self.seed.as_ref(), b"umbra", &info)
    }

    pub fn card(&self, display_name: &str, relays: Vec<String>) -> ContactCard {
        let body = ContactCardBody {
            vk: self.sig.verifying_key().clone(),
            kem: self.kem.public().clone(),
            inbox_secret: self.inbox_secret,
            display_name: display_name.to_owned(),
            relays,
        };
        let bytes = postcard::to_stdvec(&body).expect("serializable");
        let sig = self.sig.sign(b"contact-card", &bytes);
        ContactCard { body, sig }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContactCardBody {
    pub vk: HybridVerifyingKey,
    pub kem: XWingPublicKey,
    pub inbox_secret: [u8; 32],
    pub display_name: String,
    pub relays: Vec<String>,
}

/// Shareable, self-signed contact card (exchanged out of band, as a QR code or link).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContactCard {
    pub body: ContactCardBody,
    pub sig: HybridSignature,
}

impl ContactCard {
    pub fn verify(&self) -> Result<(), CryptoError> {
        let bytes = postcard::to_stdvec(&self.body)?;
        self.body.vk.verify(b"contact-card", &bytes, &self.sig)
    }

    pub fn encode(&self) -> String {
        use base64::Engine as _;
        let b = postcard::to_stdvec(self).expect("serializable");
        format!("umbra-card:{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
    }

    pub fn decode(s: &str) -> Result<Self, CryptoError> {
        use base64::Engine as _;
        let s = s.trim().strip_prefix("umbra-card:").ok_or(CryptoError::Encoding("not a card".into()))?;
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;
        let c: Self = postcard::from_bytes(&b)?;
        c.verify()?;
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mnemonic_roundtrip() {
        let r = RootSecret::generate();
        let m = r.mnemonic();
        assert_eq!(m.split_whitespace().count(), 24);
        let r2 = RootSecret::from_mnemonic(&m).unwrap();
        assert_eq!(r.as_bytes(), r2.as_bytes());
        assert!(RootSecret::from_mnemonic("not a real phrase").is_err());
    }

    #[test]
    fn personas_unlinkable() {
        let r = RootSecret::generate();
        let a = r.community_persona(&[1; 32], false);
        let b = r.community_persona(&[2; 32], false);
        let a2 = r.community_persona(&[1; 32], false);
        assert_ne!(a.id(), b.id());
        assert_eq!(a.id(), a2.id());
        assert_eq!(r.community_persona(&[1; 32], true).id(), r.home_persona().id());
    }

    #[test]
    fn card_roundtrip() {
        let p = RootSecret::generate().home_persona();
        let c = p.card("alice", vec!["https://relay.example".into()]);
        let d = ContactCard::decode(&c.encode()).unwrap();
        assert_eq!(d.body.display_name, "alice");
        let mut forged = d.clone();
        forged.body.display_name = "mallory".into();
        assert!(ContactCard::decode(&forged.encode()).is_err());
    }
}
