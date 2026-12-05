//! A relay this computer hosts for others.
//!
//! The app reaches it at a loopback address (`http://127.0.0.1:7700`), which
//! on anyone else's computer names their own machine. So everything that
//! tells other people where to find us (communities we found, invites,
//! contact cards, link codes) names the address the relay is reachable at
//! instead, and communities this device may manage move to it.

use super::*;

/// A relay URL in one spelling: no trailing slash, `localhost` as 127.0.0.1.
fn norm(url: &str) -> String {
    url.trim().trim_end_matches('/').replacen("://localhost", "://127.0.0.1", 1).to_ascii_lowercase()
}

/// A relay on this computer: other people cannot reach it at this address.
pub(super) fn is_loopback(url: &str) -> bool {
    let u = norm(url);
    let host = u.split("://").nth(1).unwrap_or(&u);
    host.starts_with("127.") || host.starts_with("[::1]")
}

/// `relays`, written for other people: this computer's own relay under the
/// address others reach it at, and other loopback addresses left out while
/// anything else is listed.
pub(super) fn shareable(relays: &[String], public: Option<&(String, String)>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in relays {
        let r = match public {
            Some((local, public)) if norm(r) == norm(local) => public.clone(),
            _ => r.clone(),
        };
        if !out.iter().any(|o| norm(o) == norm(&r)) {
            out.push(r);
        }
    }
    if out.iter().any(|r| !is_loopback(r)) {
        out.retain(|r| !is_loopback(r));
    }
    out
}

/// Most relays an invite or a join answer names.
const MAX_REACH: usize = 8;

/// Where the hosted relay's last public address is kept, so a change of
/// address (a new IP from the provider) can be followed.
const LAST_PUBLIC: &str = "hosting/public";

/// `relays` with every entry spelled as one of `from` replaced by `to`, in
/// the same place, and no address twice.
fn replaced(relays: &[String], from: &[String], to: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in relays {
        let r = if from.iter().any(|f| norm(f) == norm(r)) { to.to_owned() } else { r.clone() };
        if !out.iter().any(|o| norm(o) == norm(&r)) {
            out.push(r);
        }
    }
    out
}

impl Core {
    /// Before using relays this device has not used yet (an invite's), learn
    /// the relaying members they list, so hops have a path to them.
    pub(super) async fn learn_hop_relays(&self, relays: &[String]) {
        let hop = self.inner.hop.lock().as_ref().map(|(_, h)| h.clone());
        if let Some(h) = hop {
            h.learn_relays(relays).await;
        }
    }

    /// This computer's own relay is reached on loopback under its public
    /// name, not through other members: hops would hide nothing from it,
    /// and would leave the host offline whenever no other member's device
    /// can be reached.
    pub(super) fn dial_own_relay_directly(&self) {
        let pair = self.inner.public_relay.lock().clone();
        if let Some((_, hop)) = self.inner.hop.lock().as_ref() {
            let host = pair.as_ref().and_then(|(_, public)| url::Url::parse(public).ok()?.host_str().map(|h| h.trim_matches(['[', ']']).to_owned()));
            hop.set_local_hosts(host.into_iter().collect());
        }
        if let Some(net) = self.net() {
            net.set_local_relays(&pair.map(|(local, public)| vec![(public, local)]).unwrap_or_default());
        }
    }

    /// Relays as they go to other people. See [`shareable`].
    pub(super) fn shared_relays(&self, relays: &[String]) -> Vec<String> {
        shareable(relays, self.inner.public_relay.lock().as_ref())
    }

    /// Every relay someone outside a community might get through on, for an
    /// invite or a join answer: the community's own first, then this
    /// profile's default relays. A joiner needs only one of them to work.
    /// Relays of the device's other communities are left out: naming them
    /// would tell the invitees which other communities it is in.
    pub(super) fn reach_relays(&self, st: &St, community: &[String]) -> Vec<String> {
        let all: Vec<String> = community.iter().chain(&st.profile.settings.relays).cloned().collect();
        let mut out = self.shared_relays(&all);
        out.truncate(MAX_REACH.max(community.len()));
        out
    }

    /// Tell the core about the relay this computer hosts: reached here at
    /// `local`, and by others at `public` (`None` while it is open to this
    /// computer only or its address isn't known yet; given even while it is
    /// stopped, so nothing handed out names 127.0.0.1).
    ///
    /// With an address for others, every community and DM that lists `local`
    /// (or the address the relay had before) and that this device may change
    /// moves to `public`, in the same place in the list. Returns how many did.
    pub async fn set_public_relay(&self, local: &str, public: Option<String>) -> Result<usize> {
        let public = public.filter(|p| !p.trim().is_empty() && !is_loopback(p));
        *self.inner.public_relay.lock() = public.clone().map(|p| (local.to_owned(), p));
        self.dial_own_relay_directly();
        let Some(public) = public else { return Ok(0) };
        // The address it had before, if that has changed: communities move
        // off it too. Members still on it hear of the move there, if it
        // still answers; a host name (dynamic DNS) avoids the problem.
        let last: Option<String> = self.inner.store.get(LAST_PUBLIC).ok().flatten();
        let _ = self.inner.store.put(LAST_PUBLIC, &public);
        let from: Vec<String> = std::iter::once(local.to_owned()).chain(last.filter(|l| norm(l) != norm(&public))).collect();
        let mut moved = 0;
        let mut outs = Vec::new();
        {
            let mut st = self.inner.st.lock().await;
            let ids: Vec<ConvId> =
                st.convs.iter().filter(|(_, c)| c.relays().iter().any(|r| from.iter().any(|f| norm(f) == norm(r)))).map(|(id, _)| *id).collect();
            for id in ids {
                let relays = shareable(&replaced(&st.convs[&id].relays(), &from, &public), None);
                match self.author_op(&mut st, &id, OpKind::Act(umbra_ledger::Action::SetRelays { relays })) {
                    Ok((_, o)) => {
                        outs.extend(o);
                        moved += 1;
                    }
                    // Not ours to change: leave it to someone who may.
                    Err(e) => tracing::debug!(conv = %hx(&id), error = %e, "relay list left as it is"),
                }
            }
            if moved > 0 {
                self.refresh_subscriptions(&mut st);
            }
        }
        self.flush(outs).await;
        if moved > 0 {
            self.emit(CoreEvent::ConvListChanged);
        }
        Ok(moved)
    }
}

#[cfg(test)]
mod tests {
    use super::{replaced, shareable};

    #[test]
    fn an_old_address_is_replaced_in_place() {
        let from = v(&["http://127.0.0.1:7700", "http://203.0.113.5:7700"]);
        assert_eq!(replaced(&v(&["https://a.example", "http://203.0.113.5:7700/"]), &from, "http://198.51.100.7:7700"), v(&["https://a.example", "http://198.51.100.7:7700"]));
        assert_eq!(replaced(&v(&["http://127.0.0.1:7700", "http://203.0.113.5:7700"]), &from, "http://198.51.100.7:7700"), v(&["http://198.51.100.7:7700"]));
    }

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn own_relay_is_shared_at_its_public_address() {
        let alias = ("http://127.0.0.1:7700".to_string(), "http://203.0.113.5:7700".to_string());
        assert_eq!(shareable(&v(&["http://127.0.0.1:7700/"]), Some(&alias)), v(&["http://203.0.113.5:7700"]));
        assert_eq!(shareable(&v(&["http://localhost:7700", "https://relay.example"]), Some(&alias)), v(&["http://203.0.113.5:7700", "https://relay.example"]));
        // Already listed under both names: once.
        assert_eq!(shareable(&v(&["http://127.0.0.1:7700", "http://203.0.113.5:7700"]), Some(&alias)), v(&["http://203.0.113.5:7700"]));
    }

    #[test]
    fn loopback_goes_only_when_something_else_is_left() {
        assert_eq!(shareable(&v(&["http://127.0.0.1:7700", "https://relay.example"]), None), v(&["https://relay.example"]));
        // Profiles on one computer (and the tests) share a loopback relay.
        assert_eq!(shareable(&v(&["http://127.0.0.1:7700"]), None), v(&["http://127.0.0.1:7700"]));
    }
}
