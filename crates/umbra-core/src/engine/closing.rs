//! Closing a direct message is one-sided: it only hides the conversation on
//! this person's devices. Nothing is sent to the other side, the group and
//! its history stay, and the DM comes back as soon as either side writes in
//! it again (or this side opens it from a community or a contact card).
//!
//! A DM with nobody else in it (the other side left or never joined, or
//! this device was removed) has nothing to come back from, so closing it
//! forgets it entirely, as leaving does.

use super::*;

/// Where the moment a DM was closed is kept, by conversation.
pub(super) const CLOSED_PREFIX: &str = "closed/";

fn closed_key(conv: &ConvId) -> String {
    format!("{CLOSED_PREFIX}{}", hx(conv))
}

/// The closed DMs saved in `store`, with when each was closed.
pub(super) fn load_closed(store: &Store) -> Result<HashMap<ConvId, u64>> {
    let mut out = HashMap::new();
    for k in store.keys_with_prefix(CLOSED_PREFIX)? {
        if let (Ok(id), Some(at)) = (unhex::<32>(&k[CLOSED_PREFIX.len()..]), store.get::<u64>(&k)?) {
            out.insert(id, at);
        }
    }
    Ok(out)
}

impl Core {
    /// Close a DM on this person's devices only.
    pub async fn close_dm(&self, conv: &str) -> Result<()> {
        let id: ConvId = unhex(conv)?;
        let ended = {
            let st = self.inner.st.lock().await;
            let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
            if !c.rec.is_dm {
                return Err(CoreError::BadInput("only a direct message can be closed".into()));
            }
            // Removed, or alone in it (they left, or never joined).
            c.rec.status != ConvStatus::Active || c.ledger.state().is_none_or(|s| s.members.len() <= 1)
        };
        if ended {
            // Nobody is left to tell, so this needs no relay.
            self.forget_closed(&id);
            return self.leave(conv).await;
        }
        self.mark_closed(id, Some(now_ms()))?;
        self.sync_closed(id, Some(now_ms()));
        Ok(())
    }

    /// Whether `conv` is a DM this person closed.
    pub(super) fn is_closed(&self, conv: &ConvId) -> bool {
        self.inner.closed.lock().contains_key(conv)
    }

    /// Bring a closed DM back into the list, on every device. `after`: only
    /// for something newer than the moment it was closed (a message sent
    /// before that, arriving late, leaves it closed).
    pub(super) fn reopen(&self, conv: &ConvId, after: Option<u64>) {
        let Some(at) = self.inner.closed.lock().get(conv).copied() else { return };
        if after.is_some_and(|ts| ts <= at) {
            return;
        }
        if self.mark_closed(*conv, None).is_ok() {
            self.sync_closed(*conv, None);
        }
    }

    /// Record `conv` as closed at `at`, or as open with `None`, here only.
    pub(super) fn mark_closed(&self, conv: ConvId, at: Option<u64>) -> Result<()> {
        let key = closed_key(&conv);
        match at {
            Some(at) => {
                self.inner.store.put(&key, &at)?;
                self.inner.closed.lock().insert(conv, at);
            }
            None => {
                self.inner.store.delete(&key)?;
                if self.inner.closed.lock().remove(&conv).is_none() {
                    return Ok(());
                }
            }
        }
        self.emit(CoreEvent::ConvListChanged);
        Ok(())
    }

    /// Drop what this device remembers about closing `conv`, when the
    /// conversation itself goes.
    pub(super) fn forget_closed(&self, conv: &ConvId) {
        let _ = self.inner.store.delete(&closed_key(conv));
        self.inner.closed.lock().remove(conv);
    }
}
