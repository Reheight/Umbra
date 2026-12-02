//! What a conversation's relays offer for calls: TURN/STUN servers and media
//! forwarding for calls too large for a mesh.
//!
//! The requests here go out through the configured proxy like all other relay
//! traffic. The media itself does not: WebRTC sends UDP straight from this
//! machine, so a relay used for TURN or forwarding sees this device's IP
//! address. Peers do not, when ICE is relay-only.

use std::time::Duration;

use super::{ConvId, Core};
use crate::{
    CoreError, Result,
    api::{CallServersDto, IceServerDto, unhex},
};

/// Relays asked per call. More would only add connection attempts.
const MAX_RELAYS: usize = 3;

/// The room a forwarder sees for a call secret.
pub(crate) fn sfu_room(secret: &[u8; 32]) -> [u8; 32] {
    umbra_crypto::hash(&[b"umbra-sfu-room", secret])
}

/// The label one member's streams carry in a room. Members can work out each
/// other's labels; the relay cannot tie a label to a member.
pub(crate) fn sfu_stream_id(secret: &[u8; 32], member: &[u8; 32]) -> String {
    hex::encode(&umbra_crypto::hash(&[b"umbra-sfu-stream", secret, member])[..16])
}

fn same_relay(a: &str, b: &str) -> bool {
    a.trim().trim_end_matches('/') == b.trim().trim_end_matches('/')
}

impl Core {
    async fn conv_relays(&self, conv: &str) -> Result<(ConvId, Vec<String>)> {
        let id: ConvId = unhex(conv)?;
        let st = self.inner.st.lock().await;
        let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
        Ok((id, c.relays()))
    }

    /// TURN/STUN servers with fresh credentials, and the relays that forward
    /// media, for a conversation. Relays that do not answer are left out.
    pub async fn call_servers(&self, conv: &str) -> Result<CallServersDto> {
        let (_, relays) = self.conv_relays(conv).await?;
        let Some(net) = self.net() else { return Ok(CallServersDto::default()) };
        let asks = relays.iter().take(MAX_RELAYS).map(|r| {
            let net = net.clone();
            async move { (r.clone(), tokio::time::timeout(Duration::from_secs(20), net.media_offer(r)).await) }
        });
        let mut out = CallServersDto::default();
        for (relay, res) in futures_util::future::join_all(asks).await {
            let Ok(Ok((host, creds, sfu))) = res else { continue };
            if let Some(c) = creds {
                out.ice.push(IceServerDto {
                    urls: vec![format!("turn:{host}:{}?transport=udp", c.port)],
                    username: Some(c.username),
                    credential: Some(c.credential),
                });
                out.ice.push(IceServerDto { urls: vec![format!("stun:{host}:{}", c.port)], username: None, credential: None });
            }
            if sfu {
                out.sfu.push(relay);
            }
        }
        Ok(out)
    }

    /// The stream labels of everyone in a conversation for a call secret, as
    /// `(label, member id)`, plus this device's own label first.
    pub async fn sfu_labels(&self, conv: &str, secret: &str) -> Result<(String, Vec<(String, String)>)> {
        let id: ConvId = unhex(conv)?;
        let secret: [u8; 32] = unhex(secret)?;
        let st = self.inner.st.lock().await;
        let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
        let s = c.ledger.state().ok_or(CoreError::NotFound("ledger"))?;
        let labels = s.members.keys().map(|m| (sfu_stream_id(&secret, m), hex::encode(m))).collect();
        Ok((sfu_stream_id(&secret, &c.my_id()), labels))
    }

    /// Join the forwarding room for a call on one of the conversation's
    /// relays. `secret` came from a member's `sfu` signal. Returns the SDP
    /// answer.
    pub async fn sfu_join(&self, conv: &str, relay: &str, secret: &str, offer: &str) -> Result<String> {
        let (id, relays) = self.conv_relays(conv).await?;
        // Only the community's own relays: a member must not be able to send
        // everyone's media, and with it their IP addresses, somewhere else.
        let relay = relays.iter().find(|r| same_relay(r, relay)).ok_or_else(|| CoreError::Denied("that relay is not one of this community's".into()))?;
        let secret: [u8; 32] = unhex(secret)?;
        let me = {
            let st = self.inner.st.lock().await;
            st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?.my_id()
        };
        let net = self.net().ok_or_else(|| CoreError::Net("offline".into()))?;
        net.sfu_join(relay, &sfu_room(&secret), &sfu_stream_id(&secret, &me), offer).await.map_err(|e| CoreError::Net(e.to_string()))
    }
}
