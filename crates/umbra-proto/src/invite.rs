use base64::Engine as _;
use serde::{Deserialize, Serialize};
use umbra_crypto::identity::ContactCard;
use umbra_ledger::OpHash;

use crate::{ProtoError, RoutingSecret};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Invite link payload: `umbra://join/<base64url(postcard(Invite))>`.
///
/// Holding the link lets someone *ask* to join. The request is end-to-end
/// encrypted to the community, and the invite creator's client admits them
/// (if the invite is still valid under the ledger).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Invite {
    pub community: [u8; 32],
    /// Pins the governance ledger: a forged genesis is rejected.
    pub genesis: OpHash,
    pub invite_id: [u8; 16],
    pub secret: [u8; 32],
    pub relays: Vec<String>,
    pub name_hint: String,
}

impl Invite {
    pub fn routing(&self) -> RoutingSecret {
        RoutingSecret::derive(&self.secret, "invite")
    }

    pub fn encode(&self) -> String {
        format!("umbra://join/{}", B64.encode(postcard::to_stdvec(self).expect("serializable")))
    }

    pub fn decode(s: &str) -> Result<Self, ProtoError> {
        let s = s.trim();
        let payload = s
            .strip_prefix("umbra://join/")
            .or_else(|| s.rsplit_once("/join/").map(|(_, p)| p))
            .ok_or_else(|| ProtoError::Decode("not an umbra invite".into()))?;
        let b = B64.decode(payload).map_err(|e| ProtoError::Decode(e.to_string()))?;
        Ok(postcard::from_bytes(&b)?)
    }
}

/// Plaintext of a [`crate::Wire::DmInvite`] sealed box.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DmInvitePayload {
    pub from: ContactCard,
    pub invite: Invite,
    pub greeting: String,
}

/// Plaintext of an [`crate::AppBody::Direct`] sealed box, and of a
/// [`crate::Wire::FriendInvite`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum DirectBody {
    /// "Let's talk": an invite to a new DM.
    Dm(DmInvitePayload),
    /// A friend request: an invite to a new DM, which becomes a friendship
    /// when accepted.
    Friend(DmInvitePayload),
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invite_roundtrip() {
        let i = Invite {
            community: [1; 32],
            genesis: [2; 32],
            invite_id: [3; 16],
            secret: [4; 32],
            relays: vec!["https://r1".into()],
            name_hint: "Cafe".into(),
        };
        let s = i.encode();
        assert!(s.starts_with("umbra://join/"));
        let d = Invite::decode(&s).unwrap();
        assert_eq!(d.name_hint, "Cafe");
        assert!(Invite::decode("https://example.com").is_err());
    }
}
