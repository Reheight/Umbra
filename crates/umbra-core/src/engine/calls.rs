//! What a conversation's relays offer for calls: TURN/STUN servers and media
//! forwarding for calls too large for a mesh.
//!
//! The requests here go out through the configured proxy like all other relay
//! traffic. The media itself does not: WebRTC sends UDP straight from this
//! machine, so a relay used for TURN or forwarding sees this device's IP
//! address. Peers do not, when ICE is relay-only.

//!
//! Two rules keep a member's address away from other members:
//!
//! * Only relayed ICE candidates ever leave this device ([`sanitize`]). The
//!   UI asks WebRTC for relay-only gathering too, but this is the check that
//!   counts: a WebView bug or a careless change cannot leak an address.
//! * A signal meant for one member is sealed to a key that member made for
//!   the call ([`CallSession`]), so the rest of the group cannot read it.

use std::{collections::HashMap, time::Duration};

use crate::NetRoute;

use umbra_crypto::kem::{SealedBox, XWingKeypair, XWingPublicKey};
use umbra_ledger::{ChannelId, MemberId};
use umbra_proto::CallKind;

use super::{ConvId, Core};
use crate::{
    CoreError, Result,
    api::{CallServersDto, IceServerDto, unhex},
};

/// Relays asked per call. More would only add connection attempts.
const MAX_RELAYS: usize = 3;
/// Signals held for a member whose call key has not arrived yet.
const MAX_WAITING: usize = 64;
const WAITING_TTL_MS: u64 = 20_000;
/// How often to ask one member for their call key.
const ASK_EVERY_MS: u64 = 5_000;

/// One ICE candidate attribute (`candidate:…`, with or without `a=`), kept
/// only if it is a relayed address. The related address, which is this
/// device's own, is blanked.
pub(crate) fn relay_candidate(attr: &str) -> Option<String> {
    let attr = attr.trim();
    let body = attr.strip_prefix("a=").unwrap_or(attr);
    if !body.starts_with("candidate:") {
        return None;
    }
    let mut parts: Vec<&str> = body.split_ascii_whitespace().collect();
    let typ = parts.iter().position(|p| *p == "typ")?;
    if parts.get(typ + 1) != Some(&"relay") {
        return None;
    }
    for i in typ..parts.len().saturating_sub(1) {
        match parts[i] {
            "raddr" => parts[i + 1] = "0.0.0.0",
            "rport" => parts[i + 1] = "0",
            _ => {}
        }
    }
    let prefix = if attr.starts_with("a=") { "a=" } else { "" };
    Some(format!("{prefix}{}", parts.join(" ")))
}

/// `line` (`c=`, `o=` or `a=rtcp:`) with the address after its last
/// `IN IP4`/`IN IP6` replaced by `v4`/`v6`. Unchanged if it names none.
fn blank_address(line: &str, v4: &str, v6: &str) -> String {
    let (at, addr) = match (line.rfind("IN IP4 "), line.rfind("IN IP6 ")) {
        (Some(a), Some(b)) if b > a => (b, v6),
        (Some(a), _) => (a, v4),
        (None, Some(b)) => (b, v6),
        (None, None) => return line.to_owned(),
    };
    // Anything after the address (a multicast TTL, a count) goes with it.
    format!("{}{addr}", &line[..at + "IN IP4 ".len()])
}

/// A session description with every candidate that is not relayed removed,
/// and the connection and origin addresses (which a browser fills with this
/// device's own) replaced with ones that say nothing.
pub(crate) fn relay_only_sdp(sdp: &str) -> String {
    let mut out = String::with_capacity(sdp.len());
    for line in sdp.split_inclusive('\n') {
        let text = line.trim_end_matches(['\r', '\n']);
        let end = &line[text.len()..];
        if text.starts_with("a=candidate:") {
            if let Some(c) = relay_candidate(text) {
                out.push_str(&c);
                out.push_str(end);
            }
        } else if text.starts_with("c=") || text.starts_with("a=rtcp:") {
            out.push_str(&blank_address(text, "0.0.0.0", "::"));
            out.push_str(end);
        } else if text.starts_with("o=") {
            out.push_str(&blank_address(text, "127.0.0.1", "::1"));
            out.push_str(end);
        } else {
            out.push_str(line);
        }
    }
    out
}

fn candidate_port(line: &str) -> Option<u16> {
    let parts: Vec<&str> = line.strip_prefix("a=candidate:")?.split_ascii_whitespace().collect();
    if !parts.get(2)?.eq_ignore_ascii_case("udp") {
        return None;
    }
    parts.get(5)?.parse().ok()
}

/// The UDP ports named by the candidates of a session description.
pub(crate) fn candidate_ports(sdp: &str) -> Vec<u16> {
    let mut ports: Vec<u16> = sdp.lines().filter_map(|l| candidate_port(l.trim_end())).collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// A session description with each candidate's address replaced by the
/// tunnel for its port. Candidates with no tunnel are removed: what is left
/// never names an address outside this machine.
pub(crate) fn retarget_candidates(sdp: &str, tunnels: &HashMap<u16, std::net::SocketAddr>) -> String {
    let mut out = String::with_capacity(sdp.len());
    for line in sdp.split_inclusive('\n') {
        let text = line.trim_end_matches(['\r', '\n']);
        if !text.starts_with("a=candidate:") {
            out.push_str(line);
            continue;
        }
        let Some(to) = candidate_port(text).and_then(|p| tunnels.get(&p)) else { continue };
        let mut parts: Vec<String> = text.split_ascii_whitespace().map(str::to_owned).collect();
        parts[4] = to.ip().to_string();
        parts[5] = to.port().to_string();
        out.push_str(&parts.join(" "));
        out.push_str(&line[text.len()..]);
    }
    out
}

/// What may be sent of a signal: relayed candidates only. `None` when nothing
/// of it may go out (a candidate that is not relayed).
pub(crate) fn sanitize(kind: CallKind) -> Option<CallKind> {
    Some(match kind {
        CallKind::Offer { sdp } => CallKind::Offer { sdp: relay_only_sdp(&sdp) },
        CallKind::Answer { sdp } => CallKind::Answer { sdp: relay_only_sdp(&sdp) },
        CallKind::Ice { candidate } => {
            // An RTCIceCandidateInit as JSON.
            let mut v: serde_json::Value = serde_json::from_str(&candidate).ok()?;
            let line = v.get("candidate")?.as_str()?.to_owned();
            // An empty candidate marks the end of gathering.
            if !line.trim().is_empty() {
                v["candidate"] = serde_json::Value::String(relay_candidate(&line)?);
            }
            CallKind::Ice { candidate: v.to_string() }
        }
        other => other,
    })
}

/// This device's side of one call: the key others seal to, and theirs.
pub(crate) struct CallSession {
    kem: XWingKeypair,
    peers: HashMap<MemberId, XWingPublicKey>,
    /// Signals for members whose key has not arrived, with when they were made.
    waiting: HashMap<MemberId, Vec<(u64, CallKind)>>,
    asked: HashMap<MemberId, u64>,
}

/// What a sealed signal is bound to, so it cannot be replayed into another
/// call or passed off as coming from someone else.
fn seal_aad(conv: &ConvId, channel: &ChannelId, from: &MemberId, to: &MemberId) -> [u8; 32] {
    umbra_crypto::hash(&[b"umbra-call-signal", conv, channel, from, to])
}

impl CallSession {
    pub(crate) fn new() -> Self {
        Self { kem: XWingKeypair::generate(), peers: HashMap::new(), waiting: HashMap::new(), asked: HashMap::new() }
    }

    pub(crate) fn public(&self) -> XWingPublicKey {
        self.kem.public().clone()
    }

    pub(crate) fn knows(&self, member: &MemberId) -> bool {
        self.peers.contains_key(member)
    }

    /// Whether to ask `member` for their key now (at most every few seconds).
    pub(crate) fn should_ask(&mut self, member: &MemberId, now: u64) -> bool {
        if self.knows(member) || self.asked.get(member).is_some_and(|t| now.saturating_sub(*t) < ASK_EVERY_MS) {
            return false;
        }
        self.asked.insert(*member, now);
        true
    }

    /// Seal `kind` for `to`, or keep it until their key arrives.
    pub(crate) fn seal_or_hold(
        &mut self,
        conv: &ConvId,
        channel: &ChannelId,
        me: &MemberId,
        to: &MemberId,
        kind: CallKind,
        now: u64,
    ) -> Result<Option<CallKind>> {
        let Some(pk) = self.peers.get(to) else {
            let q = self.waiting.entry(*to).or_default();
            q.retain(|(t, _)| now.saturating_sub(*t) < WAITING_TTL_MS);
            if q.len() < MAX_WAITING {
                q.push((now, kind));
            }
            return Ok(None);
        };
        let plain = postcard::to_stdvec(&kind).expect("serializable");
        Ok(Some(CallKind::Sealed(pk.seal(&seal_aad(conv, channel, me, to), &plain)?)))
    }

    /// Learn a member's key. Returns the signals that were waiting for it,
    /// sealed and ready to send.
    pub(crate) fn learn(
        &mut self,
        conv: &ConvId,
        channel: &ChannelId,
        me: &MemberId,
        member: MemberId,
        key: XWingPublicKey,
        now: u64,
    ) -> Vec<CallKind> {
        self.peers.insert(member, key);
        self.asked.remove(&member);
        let held = self.waiting.remove(&member).unwrap_or_default();
        held.into_iter()
            .filter(|(t, _)| now.saturating_sub(*t) < WAITING_TTL_MS)
            .filter_map(|(_, k)| self.seal_or_hold(conv, channel, me, &member, k, now).ok().flatten())
            .collect()
    }

    /// Open a signal `from` sealed to this device. Key exchange and nested
    /// seals are not valid contents.
    pub(crate) fn open(&self, conv: &ConvId, channel: &ChannelId, from: &MemberId, me: &MemberId, sealed: &SealedBox) -> Option<CallKind> {
        let plain = self.kem.open(&seal_aad(conv, channel, from, me), sealed).ok()?;
        match postcard::from_bytes(&plain).ok()? {
            CallKind::Sealed(_) | CallKind::Hello { .. } | CallKind::Key { .. } | CallKind::Move { .. } => None,
            k => Some(k),
        }
    }
}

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
    /// Whether this device's member may join a call anywhere in `conv` now.
    async fn may_call(&self, conv: &str) -> Result<bool> {
        let id: ConvId = unhex(conv)?;
        let st = self.inner.st.lock().await;
        let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
        let (me, now) = (c.my_id(), super::now_ms());
        Ok(c.ledger.state().is_some_and(|s| s.channels.keys().any(|ch| s.can_connect(&me, ch, now))))
    }

    async fn conv_relays(&self, conv: &str) -> Result<(ConvId, Vec<String>)> {
        let id: ConvId = unhex(conv)?;
        let st = self.inner.st.lock().await;
        let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
        Ok((id, c.relays()))
    }

    /// TURN servers with fresh credentials, and the relays that forward
    /// media, for a conversation. Relays that do not answer are left out.
    /// No STUN entry: calls only use relayed addresses, and a STUN query
    /// would show this device's address for nothing.
    pub async fn call_servers(&self, conv: &str) -> Result<CallServersDto> {
        // TURN credentials cost the relay bandwidth: none for a member who
        // can join no call here (timed out, or without CONNECT anywhere).
        if !self.may_call(conv).await? {
            return Err(CoreError::Denied("you can't join voice here".into()));
        }
        let (_, relays) = self.conv_relays(conv).await?;
        let Some(net) = self.net() else { return Ok(CallServersDto::default()) };
        let path = self.call_path();
        self.check_call_route(&path).await?;
        // Media is UDP, which Tor does not carry: an onion relay cannot
        // serve calls (and its name would be looked up in DNS).
        let relays: Vec<String> = relays.into_iter().filter(|r| !umbra_net::is_onion_url(r)).collect();
        let asks = relays.iter().take(MAX_RELAYS).map(|r| {
            let net = net.clone();
            async move { (r.clone(), umbra_net::rt::timeout(Duration::from_secs(20), net.media_offer(r)).await) }
        });
        let mut out = CallServersDto { hops: path.is_some(), ..Default::default() };
        for (relay, res) in futures_util::future::join_all(asks).await {
            let Ok(Ok((host, creds, sfu))) = res else { continue };
            if let Some(c) = creds {
                // Through hops the app is given a tunnel on this machine in
                // place of the relay's address, so the media cannot go to
                // the relay directly. No tunnel, no entry.
                let at = match &path {
                    None => format!("{host}:{}", c.port),
                    Some((hop, hops)) => match hop.media_tunnel(&relay, c.port, *hops).await {
                        Ok(addr) => addr.to_string(),
                        Err(e) => {
                            tracing::debug!(relay, error = %e, "no call path through hops");
                            continue;
                        }
                    },
                };
                out.ice.push(IceServerDto {
                    urls: vec![format!("turn:{at}?transport=udp")],
                    username: Some(c.username),
                    credential: Some(c.credential),
                });
            }
            if sfu {
                out.sfu.push(relay);
            }
        }
        Ok(out)
    }

    /// With Tor in the route, call media must go through hops (over Tor):
    /// sent directly it would show the relay the address Tor hides.
    async fn check_call_route(&self, path: &Option<(umbra_net::hop::HopNet, usize)>) -> Result<()> {
        let route = self.inner.st.lock().await.profile.settings.route();
        // Web edition: no hops, so call media always goes straight to the
        // call's relay. With relay traffic hidden, that needs a yes first.
        if cfg!(target_arch = "wasm32") && route != NetRoute::Hops && !self.prefs().direct_calls {
            return Err(CoreError::Net(
                "with your relay traffic hidden, calls are off: call audio and video can't go through the site's gateway or Tor, \
                 and would show the call's relay your address. Allow calls in Settings, Privacy & network."
                    .into(),
            ));
        }
        if path.is_none() && route.uses_tor() && !cfg!(target_arch = "wasm32") {
            return Err(CoreError::Net(
                "calls can't go through Tor, and sent directly they would show the relay your address. \
                 Set call hops above 0 in Settings, Privacy & network."
                    .into(),
            ));
        }
        Ok(())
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
        if umbra_net::is_onion_url(relay) {
            return Err(CoreError::Net("an onion relay cannot forward call media".into()));
        }
        let secret: [u8; 32] = unhex(secret)?;
        let me = {
            let st = self.inner.st.lock().await;
            st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?.my_id()
        };
        let net = self.net().ok_or_else(|| CoreError::Net("offline".into()))?;
        // The forwarder learns where this device is from the packets it gets.
        // Local network addresses in the offer would tell it more than that.
        // Relayed candidates stay: they are the relay's own addresses.
        let offer = relay_only_sdp(offer);
        let path = self.call_path();
        self.check_call_route(&path).await?;
        if let Some((hop, hops)) = &path {
            // Before anything is asked of the relay: is there a way to it?
            let short = hop.status().nodes < *hops;
            if short {
                return Err(CoreError::Net(format!("calls are set to {hops} hops and fewer members than that are relaying right now")));
            }
        }
        let answer =
            net.sfu_join(relay, &sfu_room(&secret), &sfu_stream_id(&secret, &me), &offer).await.map_err(|e| CoreError::Net(e.to_string()))?;
        let Some((hop, hops)) = path else { return Ok(answer) };
        // The answer names the relay's media address. Put a tunnel on this
        // machine in its place, so the app sends there and nowhere else.
        let mut tunnels = HashMap::new();
        for port in candidate_ports(&answer) {
            if let Ok(addr) = hop.media_tunnel(relay, port, hops).await {
                tunnels.insert(port, addr);
            }
        }
        if tunnels.is_empty() {
            return Err(CoreError::Net("no path through hops to the relay's media port".into()));
        }
        Ok(retarget_candidates(&answer, &tunnels))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "candidate:1 1 udp 2122260223 192.168.1.20 54321 typ host generation 0 ufrag abcd network-id 1";
    const SRFLX: &str = "candidate:2 1 udp 1686052607 203.0.113.9 54321 typ srflx raddr 192.168.1.20 rport 54321 generation 0";
    const PRFLX: &str = "candidate:5 1 udp 1845501695 203.0.113.9 4444 typ prflx raddr 10.0.0.2 rport 4444";
    const RELAY: &str = "candidate:3 1 udp 41885439 198.51.100.7 42010 typ relay raddr 203.0.113.9 rport 54321 generation 0 ufrag abcd";
    const MDNS: &str = "candidate:4 1 udp 2113937151 3f5a1c2e-aaaa-bbbb-cccc-0123456789ab.local 5000 typ host";
    const V6: &str = "candidate:6 1 udp 2122197247 2001:db8::1 5000 typ host";

    #[test]
    fn a_forwarder_answer_is_pointed_at_the_tunnels() {
        let sdp = "v=0\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:wxyz\r\na=candidate:1 1 udp 2130706431 198.51.100.7 40111 typ host\r\na=candidate:2 1 UDP 2130706431 198.51.100.7 40222 typ host\r\na=candidate:3 1 tcp 1 198.51.100.7 9 typ host tcptype active\r\na=end-of-candidates\r\n";
        assert_eq!(candidate_ports(sdp), vec![40111, 40222]);
        let tunnels = HashMap::from([(40111u16, "127.0.0.1:50001".parse().unwrap())]);
        let out = retarget_candidates(sdp, &tunnels);
        assert!(out.contains("a=candidate:1 1 udp 2130706431 127.0.0.1 50001 typ host\r\n"), "{out}");
        assert!(!out.contains("198.51.100.7") && !out.contains("40222") && !out.contains("tcp"), "{out}");
        assert!(out.starts_with("v=0\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:wxyz\r\n") && out.ends_with("a=end-of-candidates\r\n"));
        assert!(!retarget_candidates(sdp, &HashMap::new()).contains("candidate:1"));
    }

    #[test]
    fn only_relayed_candidates_pass_and_lose_the_related_address() {
        for c in [HOST, SRFLX, PRFLX, MDNS, V6, "", "candidate:9 1 udp 1 1.2.3.4 5 typ", "nonsense typ relay"] {
            assert_eq!(relay_candidate(c), None, "{c}");
        }
        let kept = relay_candidate(RELAY).unwrap();
        assert!(kept.contains("198.51.100.7 42010 typ relay raddr 0.0.0.0 rport 0 generation 0"), "{kept}");
        assert!(!kept.contains("203.0.113.9"));
        assert!(relay_candidate(&format!("a={RELAY}")).unwrap().starts_with("a=candidate:3"));
    }

    #[test]
    fn descriptions_keep_everything_but_local_candidates() {
        let sdp = format!("v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:abcd\r\na={HOST}\r\na={SRFLX}\r\na={RELAY}\r\na={V6}\r\na=end-of-candidates\r\n");
        let out = relay_only_sdp(&sdp);
        for gone in ["192.168.1.20", "203.0.113.9", "2001:db8::1"] {
            assert!(!out.contains(gone), "{gone} in {out}");
        }
        assert!(out.contains("198.51.100.7 42010 typ relay raddr 0.0.0.0 rport 0"));
        assert!(out.starts_with("v=0\r\nm=audio") && out.ends_with("a=end-of-candidates\r\n"));
        assert_eq!(out.matches("a=candidate:").count(), 1);
        // Bare newlines too.
        assert_eq!(relay_only_sdp(&format!("v=0\na={HOST}\na=mid:0\n")), "v=0\na=mid:0\n");
    }

    #[test]
    fn connection_and_origin_addresses_are_blanked() {
        let sdp = "v=0\r\no=- 46117 2 IN IP4 192.168.1.20\r\ns=-\r\nm=audio 54321 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 192.168.1.20\r\na=rtcp:9 IN IP4 10.0.0.2\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP6 2001:db8::1\r\na=mid:1\r\n";
        let out = relay_only_sdp(sdp);
        for gone in ["192.168.1.20", "10.0.0.2", "2001:db8::1"] {
            assert!(!out.contains(gone), "{gone} in {out}");
        }
        assert!(out.contains("o=- 46117 2 IN IP4 127.0.0.1\r\n"), "{out}");
        assert!(out.contains("c=IN IP4 0.0.0.0\r\n") && out.contains("c=IN IP6 ::\r\n") && out.contains("a=rtcp:9 IN IP4 0.0.0.0\r\n"), "{out}");
        assert!(out.ends_with("a=mid:1\r\n"));
    }

    #[test]
    fn signals_are_cleaned_or_dropped() {
        let ice = |c: &str| CallKind::Ice { candidate: serde_json::json!({ "candidate": c, "sdpMid": "0", "sdpMLineIndex": 0 }).to_string() };
        assert!(sanitize(ice(HOST)).is_none());
        assert!(sanitize(ice(SRFLX)).is_none());
        assert!(sanitize(CallKind::Ice { candidate: "not json".into() }).is_none());
        let Some(CallKind::Ice { candidate }) = sanitize(ice(RELAY)) else { panic!("relay candidate dropped") };
        assert!(candidate.contains("raddr 0.0.0.0 rport 0") && candidate.contains("\"sdpMid\":\"0\""), "{candidate}");
        assert!(matches!(sanitize(ice("")), Some(CallKind::Ice { .. })), "end of candidates passes");
        let Some(CallKind::Offer { sdp }) = sanitize(CallKind::Offer { sdp: format!("v=0\r\na={HOST}\r\n") }) else { panic!() };
        assert_eq!(sdp, "v=0\r\n");
        assert!(matches!(sanitize(CallKind::Heartbeat), Some(CallKind::Heartbeat)));
    }

    #[test]
    fn a_sealed_signal_opens_only_for_its_recipient_in_its_call() {
        let (conv, chan) = ([1u8; 32], [2u8; 16]);
        let (a, b, c) = ([10u8; 32], [11u8; 32], [12u8; 32]);
        let (mut alice, bob, carol) = (CallSession::new(), CallSession::new(), CallSession::new());
        // Held until Bob's key is known, then released sealed.
        assert!(alice.seal_or_hold(&conv, &chan, &a, &b, CallKind::Offer { sdp: "o".into() }, 1000).unwrap().is_none());
        let released = alice.learn(&conv, &chan, &a, b, bob.public(), 2000);
        let [CallKind::Sealed(sealed)] = &released[..] else { panic!("one sealed signal expected") };
        assert!(matches!(bob.open(&conv, &chan, &a, &b, sealed), Some(CallKind::Offer { sdp }) if sdp == "o"));
        assert!(carol.open(&conv, &chan, &a, &c, sealed).is_none(), "another member cannot read it");
        assert!(bob.open(&conv, &chan, &c, &b, sealed).is_none(), "nor can it be passed off as someone else's");
        assert!(bob.open(&conv, &[9u8; 16], &a, &b, sealed).is_none(), "or replayed into another call");
        // Stale held signals are not sent late.
        let mut dave = CallSession::new();
        dave.seal_or_hold(&conv, &chan, &a, &b, CallKind::Heartbeat, 0).unwrap();
        assert!(dave.learn(&conv, &chan, &a, b, bob.public(), WAITING_TTL_MS + 1).is_empty());
        assert!(dave.knows(&b) && !dave.should_ask(&b, 0));
        assert!(dave.should_ask(&c, 0) && !dave.should_ask(&c, 100) && dave.should_ask(&c, ASK_EVERY_MS));
    }
}
