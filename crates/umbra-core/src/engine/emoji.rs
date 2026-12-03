//! Custom emojis.
//!
//! A community's emojis live in its ledger (`Action::AddEmoji`), so every
//! member holds them. A member may also use the emojis of any other
//! community they are in, anywhere (as Discord's Nitro allows). The people
//! reading such a message may not be in that community, so before a message
//! or reaction that uses an emoji the conversation doesn't have, the sender
//! posts its image once (`AppBody::Emojis`) in the same channel, encrypted
//! like the message. An emoji's id is the hash of its image, so receivers
//! can't be handed a different picture for an id: they file each image under
//! the id they compute themselves. A device without the image shows
//! `:name:` as text; nothing is fetched from anywhere else.
//!
//! **What may travel.** A picture or its id says something about where it
//! came from, so an emoji leaves its community only when:
//! - the community allows it (`Action::SetEmojiSharing`, on by default);
//! - this device is a member there (not a picture merely received elsewhere);
//! - the destination isn't a DM, unless `Prefs::share_emojis_in_dms` is on.
//!
//! Any other token is sent as plain `:name:`, without its id.

use super::*;
use umbra_ledger::{EmojiId, emoji_id, valid_emoji_image, valid_emoji_name};
use umbra_proto::EmojiBlob;

/// Images sent or accepted per message.
const MAX_PER_MESSAGE: usize = 20;
/// Send an image again after this long, for people who joined since.
const RESEND_MS: u64 = 24 * 3600 * 1000;
/// Image bytes per `AppBody::Emojis` message (relays take up to 2 MB).
const MAX_MESSAGE_BYTES: usize = 768 * 1024;
/// Images kept from other communities.
const MAX_CACHED: usize = 2000;

enum EmojiUse {
    /// One of the conversation's own.
    Own,
    /// Another community's, with its picture.
    Shared(Vec<u8>, bool),
    No,
}

/// An emoji image received from another community's member.
#[derive(Serialize, Deserialize)]
struct CachedEmoji {
    name: String,
    #[serde(with = "serde_bytes")]
    image: Vec<u8>,
    animated: bool,
}

impl Core {
    /// An emoji's image and whether it is animated: from a community this
    /// device is in, or else from images received.
    fn emoji_image(&self, st: &St, eid: &EmojiId) -> Option<(Vec<u8>, bool)> {
        st.convs
            .values()
            .find_map(|c| c.ledger.state().and_then(|s| s.emojis.get(eid)).map(|e| (e.image.clone(), e.animated)))
            .or_else(|| self.cached_emoji(eid).map(|c| (c.image, c.animated)))
    }

    fn cached_emoji(&self, eid: &EmojiId) -> Option<CachedEmoji> {
        self.inner.store.get::<CachedEmoji>(&format!("emoji/{}", hx(eid))).ok().flatten()
    }

    /// Whether conversation `id` may carry emoji `eid`, and the picture to
    /// send with it if it is another community's.
    fn emoji_use(&self, st: &St, id: &ConvId, eid: &EmojiId) -> EmojiUse {
        let Some(here) = st.convs.get(id).and_then(|c| c.ledger.state()) else { return EmojiUse::No };
        if here.emojis.contains_key(eid) {
            return EmojiUse::Own;
        }
        if here.is_dm && !self.inner.prefs.lock().share_emojis_in_dms {
            return EmojiUse::No;
        }
        st.convs
            .iter()
            .filter(|(cid, _)| *cid != id)
            .find_map(|(_, c)| {
                let s = c.ledger.state()?;
                let e = s.emojis.get(eid)?;
                (!s.is_dm && !s.emojis_private && s.members.contains_key(&c.my_id())).then(|| EmojiUse::Shared(e.image.clone(), e.animated))
            })
            .unwrap_or(EmojiUse::No)
    }

    /// `text` with every emoji this conversation may not carry written as
    /// plain `:name:`.
    pub(super) fn filter_emojis(&self, st: &St, id: &ConvId, text: &str) -> String {
        let mut out = text.to_owned();
        for t in markdown::emoji_tokens(text) {
            let ok = unhex::<16>(&t.id).is_ok_and(|eid| !matches!(self.emoji_use(st, id, &eid), EmojiUse::No));
            if !ok {
                out = out.replacen(&t.raw, &format!(":{}:", t.name), 1);
            }
        }
        out
    }

    /// Whether a reaction key may be used in conversation `id`.
    pub(super) fn reaction_allowed(&self, st: &St, id: &ConvId, key: &str) -> bool {
        markdown::emoji_tokens(key)
            .first()
            .is_none_or(|t| unhex::<16>(&t.id).is_ok_and(|eid| !matches!(self.emoji_use(st, id, &eid), EmojiUse::No)))
    }

    /// The images a message or reaction in `channel` needs sent first: the
    /// emojis in `text` from other communities that weren't sent to this
    /// channel lately. Call [`Self::filter_emojis`] on `text` first.
    pub(super) fn emoji_out(&self, st: &mut St, id: &ConvId, channel: ChannelId, text: &str) -> Result<Vec<Out>> {
        let toks = markdown::emoji_tokens(text);
        if toks.is_empty() {
            return Ok(Vec::new());
        }
        let now = now_ms();
        let mut seen = HashSet::new();
        let mut keys = Vec::new();
        let mut emojis = Vec::new();
        for t in toks {
            let Ok(eid) = unhex::<16>(&t.id) else { continue };
            if emojis.len() >= MAX_PER_MESSAGE || !seen.insert(eid) {
                continue;
            }
            let key = format!("emojisent/{}/{}/{}", hx(id), hx(&channel), t.id);
            if self.inner.store.get::<u64>(&key).ok().flatten().is_some_and(|at| now.saturating_sub(at) < RESEND_MS) {
                continue;
            }
            let EmojiUse::Shared(image, animated) = self.emoji_use(st, id, &eid) else { continue };
            keys.push(key);
            emojis.push(EmojiBlob { name: t.name, image, animated });
        }
        let mut outs = Vec::new();
        let mut batch: Vec<EmojiBlob> = Vec::new();
        let mut size = 0;
        let n = emojis.len();
        for (i, e) in emojis.into_iter().enumerate() {
            size += e.image.len();
            batch.push(e);
            if size >= MAX_MESSAGE_BYTES - 128 * 1024 || i + 1 == n {
                outs.push(self.send_app(st, id, AppBody::Emojis { channel, emojis: std::mem::take(&mut batch) })?);
                size = 0;
            }
        }
        for k in keys {
            let _ = self.inner.store.put(&k, &now);
        }
        Ok(outs)
    }

    /// Images from another member: keep the valid ones under their own hash.
    pub(super) fn on_emojis(&self, emojis: Vec<EmojiBlob>) {
        let mut cached = None;
        let mut ids = Vec::new();
        for e in emojis.into_iter().take(MAX_PER_MESSAGE) {
            if !valid_emoji_name(&e.name) || valid_emoji_image(&e.image, e.animated).is_err() {
                continue;
            }
            let eid = emoji_id(&e.image);
            let key = format!("emoji/{}", hx(&eid));
            if self.inner.store.get_raw(&key).ok().flatten().is_some() {
                continue;
            }
            let n = *cached.get_or_insert_with(|| self.inner.store.keys_with_prefix("emoji/").map(|k| k.len()).unwrap_or(0));
            if n >= MAX_CACHED {
                break;
            }
            cached = Some(n + 1);
            if self.inner.store.put(&key, &CachedEmoji { name: e.name, image: e.image, animated: e.animated }).is_ok() {
                ids.push(hx(&eid));
            }
        }
        if !ids.is_empty() {
            self.emit(CoreEvent::Emojis { ids });
        }
    }

    /// The emojis of every community this device is in, for the picker.
    pub async fn emoji_catalog(&self) -> Vec<EmojiPackDto> {
        let st = self.inner.st.lock().await;
        let mut packs: Vec<EmojiPackDto> = st
            .convs
            .values()
            .filter_map(|c| {
                let s = c.ledger.state()?;
                (!s.is_dm && !s.emojis.is_empty() && s.members.contains_key(&c.my_id())).then(|| EmojiPackDto {
                    conv: hx(&c.rec.id),
                    name: c.name(),
                    icon: icon_url(&s.icon),
                    shared: !s.emojis_private,
                    emojis: EmojiDto::list(s),
                })
            })
            .collect();
        packs.sort_by_key(|p| p.name.to_lowercase());
        packs
    }

    /// Images for emoji ids, as `data:` URLs. Unknown ids are left out.
    pub async fn emoji_images(&self, ids: &[String]) -> HashMap<String, String> {
        let st = self.inner.st.lock().await;
        ids.iter()
            .take(500)
            .filter_map(|h| {
                let eid = unhex::<16>(h).ok()?;
                let (image, _) = self.emoji_image(&st, &eid)?;
                Some((hx(&eid), icon_url(&image)?))
            })
            .collect()
    }
}
