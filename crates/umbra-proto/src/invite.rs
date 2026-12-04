use base64::Engine as _;
use serde::{Deserialize, Serialize};
use umbra_crypto::identity::ContactCard;
use umbra_crypto::sig::{HybridSignature, HybridSigningKey};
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

/// What the inviter says about the community, after the invite itself in
/// the link. Nothing checks it, and clients that do not know it skip it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteHint {
    pub members: u32,
    /// Days messages are kept; 0 = for good.
    pub retention_days: u32,
    pub attachments: bool,
    pub upgraded: bool,
}

impl Invite {
    /// The link with a hint about the community's size after the invite.
    pub fn encode_with_hint(&self, hint: Option<&InviteHint>) -> String {
        let mut b = postcard::to_stdvec(self).expect("serializable");
        if let Some(h) = hint {
            b.extend(postcard::to_stdvec(h).expect("serializable"));
        }
        format!("umbra://join/{}", B64.encode(b))
    }

    pub fn decode_with_hint(s: &str) -> Result<(Self, Option<InviteHint>), ProtoError> {
        let s = s.trim();
        let payload = s
            .strip_prefix("umbra://join/")
            .or_else(|| s.rsplit_once("/join/").map(|(_, p)| p))
            .ok_or_else(|| ProtoError::Decode("not an umbra invite".into()))?;
        let b = B64.decode(payload).map_err(|e| ProtoError::Decode(e.to_string()))?;
        let (invite, rest) = postcard::take_from_bytes::<Self>(&b)?;
        Ok((invite, postcard::from_bytes(rest).ok()))
    }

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
///
/// `from` is public (cards are posted in every community), so the card alone
/// proves nothing about who sent this. `sig` does: the card's own key signs
/// the invite, the greeting, whether it is a friend request, and who it is
/// for, so nobody else can put someone's card on a request, turn a DM
/// invite into a friend request, or pass one person's request on to another.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DmInvitePayload {
    pub from: ContactCard,
    pub invite: Invite,
    pub greeting: String,
    pub sig: HybridSignature,
}

const DM_INVITE_CTX: &[u8] = b"umbra-dm-invite-from";

impl DmInvitePayload {
    /// A request from the holder of `key`, whose card is `from`, to `to`.
    pub fn signed(key: &HybridSigningKey, from: ContactCard, invite: Invite, greeting: String, friend: bool, to: &[u8; 32]) -> Self {
        let sig = key.sign(DM_INVITE_CTX, &Self::signed_bytes(&invite, &greeting, friend, to));
        Self { from, invite, greeting, sig }
    }

    /// Check the card, and that its owner sent this, as a friend request or
    /// not, to `to`.
    pub fn verify(&self, friend: bool, to: &[u8; 32]) -> Result<(), ProtoError> {
        self.from.verify()?;
        let msg = Self::signed_bytes(&self.invite, &self.greeting, friend, to);
        self.from.body.vk.verify(DM_INVITE_CTX, &msg, &self.sig)?;
        Ok(())
    }

    fn signed_bytes(invite: &Invite, greeting: &str, friend: bool, to: &[u8; 32]) -> Vec<u8> {
        postcard::to_stdvec(&(invite, greeting, friend, to)).expect("serializable")
    }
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
        // A hint rides along; readers that do not know it still get the invite.
        assert_eq!(Invite::decode_with_hint(&s).unwrap().1, None);
        let hint = InviteHint { members: 1200, retention_days: 30, attachments: false, upgraded: true };
        let s = i.encode_with_hint(Some(&hint));
        assert_eq!(Invite::decode(&s).unwrap().name_hint, "Cafe");
        let (d, h) = Invite::decode_with_hint(&s).unwrap();
        assert_eq!((d.invite_id, h), ([3; 16], Some(hint)));
        assert!(Invite::decode("https://example.com").is_err());
    }
}
