use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use umbra_crypto::sig::{HybridSignature, HybridSigningKey, HybridVerifyingKey};

use crate::{CategoryId, ChannelId, MemberId, MessageId, OpHash, RoleId};

const OP_CTX: &[u8] = b"ledger-op";

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
    pub struct Perms: u64 {
        const SEND_MESSAGES    = 1 << 0;
        /// Create invites.
        const INVITE           = 1 << 1;
        const MANAGE_CHANNELS  = 1 << 2;
        const MANAGE_ROLES     = 1 << 3;
        const KICK             = 1 << 4;
        const BAN              = 1 << 5;
        const TIMEOUT          = 1 << 6;
        /// Delete and restore others' messages, pin and unpin.
        const MANAGE_MESSAGES  = 1 << 7;
        /// Unused since community voting was removed.
        const PROPOSE          = 1 << 8;
        /// Unused since community voting was removed.
        const VOTE             = 1 << 9;
        const MANAGE_COMMUNITY = 1 << 10;
        const CONNECT_VOICE    = 1 << 11;
        const ATTACH_FILES     = 1 << 12;
        /// See the channel and receive its messages. In a private channel this
        /// decides who holds its keys.
        const VIEW_CHANNEL     = 1 << 13;
        const READ_HISTORY     = 1 << 14;
        const MENTION_EVERYONE = 1 << 15;
        const CHANGE_NICKNAME  = 1 << 16;
        const MANAGE_NICKNAMES = 1 << 17;
        const ADD_REACTIONS    = 1 << 18;
        const SPEAK            = 1 << 19;
        /// Unused since community voting was removed.
        const COUNCIL          = 1 << 20;
        const VIDEO            = 1 << 21;
        const MUTE_MEMBERS     = 1 << 22;
        const MOVE_MEMBERS     = 1 << 23;
        const VIEW_AUDIT_LOG   = 1 << 24;
        /// Add, rename and delete the community's custom emojis.
        const MANAGE_EMOJIS    = 1 << 25;
        /// Holds every permission and ignores channel overwrites, but still
        /// cannot act on members or roles at or above its own highest role.
        const ADMIN            = 1 << 62;
    }
}

impl Perms {
    /// The bits added in v3. A role written by an older client has none of them.
    pub const V3: Perms = Perms::VIEW_CHANNEL
        .union(Perms::READ_HISTORY)
        .union(Perms::MENTION_EVERYONE)
        .union(Perms::CHANGE_NICKNAME)
        .union(Perms::MANAGE_NICKNAMES)
        .union(Perms::ADD_REACTIONS)
        .union(Perms::SPEAK)
        .union(Perms::VIDEO)
        .union(Perms::MUTE_MEMBERS)
        .union(Perms::MOVE_MEMBERS)
        .union(Perms::VIEW_AUDIT_LOG);

    pub fn default_everyone() -> Self {
        Self::SEND_MESSAGES
            | Self::INVITE
            | Self::CONNECT_VOICE
            | Self::ATTACH_FILES
            | Self::VIEW_CHANNEL
            | Self::READ_HISTORY
            | Self::CHANGE_NICKNAME
            | Self::ADD_REACTIONS
            | Self::SPEAK
            | Self::VIDEO
    }

    /// Permissions a channel or category overwrite may change.
    pub fn channel_scoped() -> Self {
        Self::VIEW_CHANNEL
            | Self::READ_HISTORY
            | Self::SEND_MESSAGES
            | Self::ATTACH_FILES
            | Self::ADD_REACTIONS
            | Self::MENTION_EVERYONE
            | Self::MANAGE_MESSAGES
            | Self::MANAGE_CHANNELS
            | Self::INVITE
            | Self::CONNECT_VOICE
            | Self::SPEAK
            | Self::VIDEO
            | Self::MUTE_MEMBERS
            | Self::MOVE_MEMBERS
    }

    /// A role written before v3 lacks the new bits; give it what @everyone
    /// gets by default so old communities keep working.
    pub fn upgrade_legacy(self) -> Self {
        if self.intersects(Self::V3) { self } else { self | (Self::default_everyone() & Self::V3) }
    }
    pub fn allows(self, needed: Perms) -> bool {
        self.contains(Perms::ADMIN) || self.contains(needed)
    }
}

/// How a community made high-impact decisions before v3. Kept so old genesis
/// ops decode; every community now works as an owner plus roles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GovModel {
    /// Members holding the needed permission act directly. Simple and familiar.
    FounderLed,
    /// High-impact actions need `threshold` yes-votes from COUNCIL holders.
    Council { threshold: u8 },
    /// High-impact actions need a member vote: turnout >= quorum_pct and
    /// yes/(yes+no) >= pass_pct.
    Democracy { quorum_pct: u8, pass_pct: u8 },
    /// Like Democracy, but members may delegate their vote (transitively).
    Liquid { quorum_pct: u8, pass_pct: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChannelKind {
    Text,
    Voice,
    Announcement,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    CreateChannel { id: ChannelId, name: String, kind: ChannelKind, topic: String, category: String },
    EditChannel { id: ChannelId, name: String, topic: String, category: String },
    DeleteChannel { id: ChannelId },
    CreateRole { id: RoleId, name: String, color: u32, perms: Perms },
    EditRole { id: RoleId, name: String, color: u32, perms: Perms },
    DeleteRole { id: RoleId },
    AssignRole { member: MemberId, role: RoleId },
    UnassignRole { member: MemberId, role: RoleId },
    Kick { member: MemberId, reason: String },
    Ban { member: MemberId, reason: String },
    Unban { member: MemberId },
    Timeout { member: MemberId, until_ts: u64, reason: String },
    DeleteMessage { channel: ChannelId, message: MessageId, reason: String },
    RestoreMessage { channel: ChannelId, message: MessageId },
    SetGovernance { model: GovModel },
    SetRelays { relays: Vec<String> },
    SetBlocklists { lists: Vec<String> },
    SetRules { rules: String },
    Rename { name: String },
    // ---- v3. Append only: postcard encodes the variant index. ----
    /// Only the owner may hand ownership to another member.
    TransferOwnership { to: MemberId },
    /// Roles listed bottom to top. Only roles below the author's highest role
    /// may be listed; they trade positions among themselves.
    ReorderRoles { order: Vec<RoleId> },
    SetRoleStyle { id: RoleId, hoist: bool, mentionable: bool, icon: String },
    /// An empty `nick` clears it. Yourself needs CHANGE_NICKNAME, others MANAGE_NICKNAMES.
    SetNickname { member: MemberId, nick: String },
    Pin { channel: ChannelId, message: MessageId },
    Unpin { channel: ChannelId, message: MessageId },
    /// Seconds between messages per member; 0 turns it off.
    SetSlowmode { channel: ChannelId, secs: u32 },
    CreateCategory { id: CategoryId, name: String },
    EditCategory { id: CategoryId, name: String },
    /// Channels in it become uncategorized.
    DeleteCategory { id: CategoryId },
    ReorderCategories { order: Vec<CategoryId> },
    CreateChannelIn { id: ChannelId, name: String, kind: ChannelKind, topic: String, category: Option<CategoryId> },
    EditChannelInfo { id: ChannelId, name: String, topic: String },
    /// Move a channel into `category` at `position` among its siblings. With
    /// `sync`, it takes the category's permission overwrites.
    MoveChannel { id: ChannelId, category: Option<CategoryId>, position: u32, sync: bool },
    SetOverwrite { scope: Scope, target: Target, allow: Perms, deny: Perms },
    ClearOverwrite { scope: Scope, target: Target },
    /// A small image of at most [`MAX_ICON`] bytes; empty removes it.
    SetIcon { icon: Vec<u8> },
    /// A custom emoji: a PNG, GIF or WebP of at most [`MAX_EMOJI_STATIC`]
    /// bytes ([`MAX_EMOJI_ANIMATED`] when animated). Its id is [`emoji_id`].
    AddEmoji { name: String, image: Vec<u8>, animated: bool },
    RenameEmoji { id: EmojiId, name: String },
    DeleteEmoji { id: EmojiId },
    /// Whether members may use this community's emojis in other communities
    /// and DMs (on by default).
    SetEmojiSharing { allow: bool },
    // ---- v4. Append only. ----
    /// What the community keeps and which features it uses. Needs an
    /// upgraded community.
    SetStoragePolicy(Policy),
    // ---- v5. Append only. ----
    /// The community's security settings. Anyone but the owner needs a
    /// co-signature under the current settings to change them.
    SetSecurity(Security),
    /// A full member speaks for someone on probation. Enough vouches end it.
    Vouch { member: MemberId },
    /// A moderator ends someone's probation.
    EndProbation { member: MemberId },
    /// Remove everyone `root` let in, directly or through people they let
    /// in, who joined at or after `since`. `root` stays.
    RemoveLineage { root: MemberId, since: u64 },
}

/// What a community keeps, and which features it has switched off to stay
/// small. Every member's app enforces it: what the policy does not allow is
/// dropped on arrival, and what is past its retention is deleted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Messages older than this many days are deleted on every device.
    /// 0 keeps them for good.
    pub retention_days: u32,
    /// Channels with their own retention, in days (0 = for good).
    pub channel_retention: BTreeMap<ChannelId, u32>,
    pub attachments: bool,
    /// Largest attachment in MiB; 0 is the app's own limit.
    pub max_attachment_mb: u32,
    pub reactions: bool,
    pub edits: bool,
    pub pins: bool,
    pub nicknames: bool,
    pub emojis: bool,
    pub icon: bool,
    /// Channels hidden from part of the community. Each has its own
    /// encrypted group, which costs every viewer storage.
    pub private_channels: bool,
    /// Members hand each other history they missed.
    pub backfill: bool,
    /// New members may be given messages from before they joined.
    pub history_for_new_members: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            retention_days: 0,
            channel_retention: BTreeMap::new(),
            attachments: true,
            max_attachment_mb: 0,
            reactions: true,
            edits: true,
            pins: true,
            nicknames: true,
            emojis: true,
            icon: true,
            private_channels: true,
            backfill: true,
            history_for_new_members: false,
        }
    }
}

/// Longest retention that can be set, in days.
pub const MAX_RETENTION_DAYS: u32 = 3650;

impl Policy {
    pub fn valid(&self) -> Result<(), &'static str> {
        if self.retention_days > MAX_RETENTION_DAYS || self.channel_retention.values().any(|d| *d > MAX_RETENTION_DAYS) {
            return Err("retention is at most ten years");
        }
        if self.channel_retention.len() > 500 {
            return Err("too many channels with their own retention");
        }
        if self.max_attachment_mb > 1024 {
            return Err("that attachment size is not possible");
        }
        Ok(())
    }

    /// How long messages in `channel` are kept, in milliseconds.
    pub fn retention_ms(&self, channel: &ChannelId) -> Option<u64> {
        let days = *self.channel_retention.get(channel).unwrap_or(&self.retention_days);
        (days > 0).then(|| days as u64 * 86_400_000)
    }
}

/// Who may sign alongside someone, and for what (protocol 5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Security {
    /// Co-signatures an action in `scope` needs besides its author's; 0
    /// switches co-signing off.
    pub cosign: u8,
    /// Which actions need co-signing ([`CosignScope`] bits).
    pub scope: u8,
    /// Members holding any of these permissions co-sign (the owner always can).
    pub signers: Perms,
    pub fallback: Fallback,
    /// Vouches from full members that end someone's probation.
    pub vouches: u8,
    /// How long a grant stays usable after its anchor, in days.
    pub grant_days: u16,
    /// How long the owner must be silent before the recovery council may
    /// hand the community on, in days.
    pub council_days: u16,
    /// The one channel members on probation see. `None`: the first open text channel.
    pub welcome: Option<ChannelId>,
}

/// Where co-signers come from when the community's signers are too few or
/// do not answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Fallback {
    /// Only signers. If too few exist, the action cannot be taken.
    None,
    /// Any eligible member, but only while fewer than `cosign` signers exist.
    WhenTooFewExist,
    /// Any eligible member, at any time. The app asks signers first.
    WhenNoneRespond,
}

bitflags::bitflags! {
    /// Actions that need co-signing when it is on.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CosignScope: u8 {
        /// Invites (grants that let people in).
        const INVITES = 1 << 0;
        /// Creating, editing, assigning and granting roles.
        const ROLES   = 1 << 1;
        /// Bans and removing whole lineages.
        const BANS    = 1 << 2;
        const RELAYS  = 1 << 3;
        /// Changing these settings. A non-owner always needs co-signing for this.
        const POLICY  = 1 << 4;
    }
}

/// Days a grant stays usable by default.
pub const DEFAULT_GRANT_DAYS: u16 = 14;
/// Longest a grant can stay usable, in days.
pub const MAX_GRANT_DAYS: u16 = 90;
/// Days of owner silence before the council may act, by default.
pub const DEFAULT_COUNCIL_DAYS: u16 = 30;
/// Vouches that end probation, by default.
pub const DEFAULT_VOUCHES: u8 = 2;
/// Anchors are recorded at most this often, so a few weeks of them stay small.
pub const ANCHOR_EVERY_MS: u64 = 6 * 3_600_000;
/// Most members on a recovery council.
pub const MAX_COUNCIL: usize = 9;

impl Default for Security {
    fn default() -> Self {
        Self {
            cosign: 0,
            scope: CosignScope::all().bits(),
            signers: Perms::BAN,
            fallback: Fallback::None,
            vouches: DEFAULT_VOUCHES,
            grant_days: DEFAULT_GRANT_DAYS,
            council_days: DEFAULT_COUNCIL_DAYS,
            welcome: None,
        }
    }
}

impl Security {
    pub fn valid(&self) -> Result<(), &'static str> {
        if self.cosign > 5 {
            return Err("at most 5 co-signers");
        }
        if !(1..=MAX_GRANT_DAYS).contains(&self.grant_days) {
            return Err("grants last 1 to 90 days");
        }
        if !(1..=365).contains(&self.council_days) {
            return Err("the council waits 1 to 365 days");
        }
        if self.vouches == 0 || self.vouches > 10 {
            return Err("probation ends with 1 to 10 vouches");
        }
        if self.signers.is_empty() {
            return Err("name a permission whose holders co-sign");
        }
        Ok(())
    }

    pub fn scope(&self) -> CosignScope {
        CosignScope::from_bits_truncate(self.scope)
    }

    pub fn grant_ms(&self) -> u64 {
        self.grant_days as u64 * 86_400_000
    }
}

/// A co-signature: someone other than the author agrees to an action or a
/// grant (see [`cosign_payload`] and [`SignedGrant`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cosig {
    pub by: HybridVerifyingKey,
    pub sig: HybridSignature,
}

const COSIGN_CTX: &[u8] = b"ledger-cosign";

impl Cosig {
    pub fn sign(key: &HybridSigningKey, payload: &[u8]) -> Self {
        Self { by: key.verifying_key().clone(), sig: key.sign(COSIGN_CTX, payload) }
    }
    pub fn verify(&self, payload: &[u8]) -> bool {
        self.by.verify(COSIGN_CTX, payload, &self.sig).is_ok()
    }
}

/// What co-signers of an action sign: the action, who takes it and the
/// anchor it is judged at.
pub fn cosign_payload(community: &[u8; 32], anchor: &OpHash, author: &MemberId, action: &Action) -> Vec<u8> {
    postcard::to_stdvec(&(b"umbra-cosign-act", community, anchor, author, action)).expect("serializable")
}

/// What the council signs to hand the community from `owner` to `to`.
pub fn council_transfer_payload(community: &[u8; 32], owner: &MemberId, to: &MemberId) -> Vec<u8> {
    postcard::to_stdvec(&(b"umbra-council-transfer", community, owner, to)).expect("serializable")
}

/// What the council signs to say it is still here on `day` (days since 1970).
pub fn council_anchor_payload(community: &[u8; 32], day: u64) -> Vec<u8> {
    postcard::to_stdvec(&(b"umbra-council-anchor", community, day)).expect("serializable")
}

/// Who may use a grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Grantee {
    /// Whoever holds the link it travels in. Only the grantor's devices
    /// admit people with it.
    Anyone,
    Member(MemberId),
}

/// What a grant hands over.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GrantWhat {
    /// Let up to `uses` people in.
    Invite { uses: u32 },
    /// Give the grantee a role.
    Role(RoleId),
}

/// A permission handed to someone, tied to one point on the community's
/// spine (protocol 5). It replaces invite secrets in the ledger: nothing is
/// recorded until it is used, and it stops working `valid_days` after its
/// anchor, whose time the owner (or the council) signed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub community: [u8; 32],
    /// A spine op recorded as an anchor in the community's state.
    pub anchor: OpHash,
    pub grantee: Grantee,
    pub what: GrantWhat,
    pub valid_days: u16,
    pub nonce: [u8; 16],
}

const GRANT_CTX: &[u8] = b"ledger-grant";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedGrant {
    pub grant: Grant,
    pub by: HybridVerifyingKey,
    pub sig: HybridSignature,
    pub cosigs: Vec<Cosig>,
}

impl Grant {
    pub fn bytes(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("serializable")
    }
    /// What co-signers of this grant sign.
    pub fn cosign_payload(&self) -> Vec<u8> {
        postcard::to_stdvec(&(b"umbra-cosign-grant", self)).expect("serializable")
    }
    pub fn id(&self) -> [u8; 32] {
        umbra_crypto::hash(&[b"umbra-grant", &self.bytes()])
    }
    /// The 16 bytes invites are known by.
    pub fn invite_id(&self) -> [u8; 16] {
        self.id()[..16].try_into().expect("16 bytes")
    }
    pub fn sign(self, key: &HybridSigningKey) -> SignedGrant {
        let sig = key.sign(GRANT_CTX, &self.bytes());
        SignedGrant { grant: self, by: key.verifying_key().clone(), sig, cosigs: Vec::new() }
    }
}

impl SignedGrant {
    pub fn verify(&self) -> bool {
        self.by.verify(GRANT_CTX, &self.grant.bytes(), &self.sig).is_ok()
    }
    pub fn grantor(&self) -> MemberId {
        self.by.id()
    }
}

/// Largest community icon, in bytes.
pub const MAX_ICON: usize = 64 * 1024;
/// Longest timeout, in milliseconds after the op that sets it (28 days).
pub const MAX_TIMEOUT_MS: u64 = 28 * 86_400_000;

/// Whether `icon` is a PNG, JPEG, GIF or WebP image within the size limit.
/// Empty removes the icon and is always fine.
pub fn valid_icon(icon: &[u8]) -> Result<(), &'static str> {
    if icon.len() > MAX_ICON {
        return Err("the icon is larger than 64 KB");
    }
    let png = icon.starts_with(b"\x89PNG");
    let jpeg = icon.starts_with(&[0xff, 0xd8]);
    let gif = icon.starts_with(b"GIF8");
    let webp = icon.len() > 12 && &icon[..4] == b"RIFF" && &icon[8..12] == b"WEBP";
    if icon.is_empty() || png || jpeg || gif || webp { Ok(()) } else { Err("the icon must be a PNG, JPEG, GIF or WebP image") }
}
/// Largest still custom emoji, in bytes.
pub const MAX_EMOJI_STATIC: usize = 64 * 1024;
/// Largest animated custom emoji, in bytes.
pub const MAX_EMOJI_ANIMATED: usize = 128 * 1024;
/// Custom emojis one community may hold.
pub const MAX_EMOJIS: usize = 100;

/// Longest name (community, channel, category, role, nickname, display
/// name), in characters. Shown names are cut shorter still.
pub const MAX_NAME_CHARS: usize = 100;
/// Longest channel topic or moderation reason, in characters.
pub const MAX_TEXT_CHARS: usize = 1024;
/// Longest community rules, in characters.
pub const MAX_RULES_CHARS: usize = 8000;
/// Longest role icon, in characters.
pub const MAX_ROLE_ICON_CHARS: usize = 32;
/// Most relays or blocklists a community may name.
pub const MAX_URLS: usize = 16;
/// Longest relay address, in bytes.
pub const MAX_RELAY_URL: usize = 512;
/// Longest blocklist address, in bytes.
pub const MAX_BLOCKLIST_URL: usize = 1024;

/// Whether `s` is at most `max` characters.
pub fn fits(s: &str, max: usize) -> bool {
    s.len() <= max || (s.len() <= max * 4 && s.chars().count() <= max)
}

/// An http(s) address with a host, no spaces or control characters, at most
/// `max` bytes. The app checks more before dialling one.
pub fn valid_url(url: &str, max: usize) -> bool {
    let lower = url.get(..8).unwrap_or(url).to_ascii_lowercase();
    let rest = if lower.starts_with("https://") {
        &url[8..]
    } else if lower.starts_with("http://") {
        &url[7..]
    } else {
        return false;
    };
    url.len() <= max && !rest.is_empty() && !rest.starts_with('/') && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// A custom emoji's id: derived from its image, so anyone holding the bytes
/// can check they belong to the id.
pub type EmojiId = [u8; 16];

pub fn emoji_id(image: &[u8]) -> EmojiId {
    umbra_crypto::hash(&[b"umbra-emoji", image])[..16].try_into().expect("16 bytes")
}

/// An emoji name: 2 to 32 letters, digits or underscores.
pub fn valid_emoji_name(name: &str) -> bool {
    (2..=32).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Whether `image` is a PNG, GIF or WebP within the size limit.
pub fn valid_emoji_image(image: &[u8], animated: bool) -> Result<(), &'static str> {
    let max = if animated { MAX_EMOJI_ANIMATED } else { MAX_EMOJI_STATIC };
    if image.len() > max {
        return Err(if animated { "an animated emoji may be at most 128 KB" } else { "an emoji may be at most 64 KB" });
    }
    let png = image.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
    let gif = image.starts_with(b"GIF87a") || image.starts_with(b"GIF89a");
    let webp = image.len() > 12 && &image[..4] == b"RIFF" && &image[8..12] == b"WEBP";
    if png || gif || webp { Ok(()) } else { Err("an emoji must be a PNG, GIF or WebP image") }
}

/// What a permission overwrite is attached to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Scope {
    Channel(ChannelId),
    Category(CategoryId),
}

/// Who a permission overwrite applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Target {
    Role(RoleId),
    Member(MemberId),
}

impl Action {
    pub fn required_perm(&self) -> Perms {
        use Action::*;
        match self {
            CreateChannel { .. } | EditChannel { .. } | DeleteChannel { .. } => Perms::MANAGE_CHANNELS,
            CreateRole { .. }
            | EditRole { .. }
            | DeleteRole { .. }
            | AssignRole { .. }
            | UnassignRole { .. }
            | ReorderRoles { .. }
            | SetRoleStyle { .. } => Perms::MANAGE_ROLES,
            Kick { .. } => Perms::KICK,
            Ban { .. } | Unban { .. } => Perms::BAN,
            Timeout { .. } => Perms::TIMEOUT,
            DeleteMessage { .. } | RestoreMessage { .. } | Pin { .. } | Unpin { .. } => Perms::MANAGE_MESSAGES,
            SetGovernance { .. }
            | SetRelays { .. }
            | SetBlocklists { .. }
            | SetRules { .. }
            | Rename { .. }
            | SetIcon { .. }
            | SetEmojiSharing { .. }
            | SetStoragePolicy(_)
            | SetSecurity(_)
            | TransferOwnership { .. } => Perms::MANAGE_COMMUNITY,
            Vouch { .. } => Perms::empty(),
            EndProbation { .. } => Perms::KICK,
            RemoveLineage { .. } => Perms::BAN,
            AddEmoji { .. } | RenameEmoji { .. } | DeleteEmoji { .. } => Perms::MANAGE_EMOJIS,
            SetNickname { .. } => Perms::MANAGE_NICKNAMES,
            SetSlowmode { .. }
            | CreateCategory { .. }
            | EditCategory { .. }
            | DeleteCategory { .. }
            | ReorderCategories { .. }
            | CreateChannelIn { .. }
            | EditChannelInfo { .. }
            | MoveChannel { .. }
            | SetOverwrite { .. }
            | ClearOverwrite { .. } => Perms::MANAGE_CHANNELS,
        }
    }

    /// Whether the action's text and lists are within the limits every
    /// member holds it to. Depends on the action alone.
    pub fn check_limits(&self) -> Result<(), &'static str> {
        use Action::*;
        let name = |s: &str| if fits(s, MAX_NAME_CHARS) { Ok(()) } else { Err("that name is too long") };
        let text = |s: &str| if fits(s, MAX_TEXT_CHARS) { Ok(()) } else { Err("that text is too long") };
        let urls = |v: &[String], max: usize| {
            if v.len() > MAX_URLS {
                Err("at most 16 addresses")
            } else if v.iter().any(|u| !valid_url(u, max)) {
                Err("not an http(s) address")
            } else {
                Ok(())
            }
        };
        match self {
            CreateChannel { name: n, topic, category, .. } | EditChannel { name: n, topic, category, .. } => {
                name(n)?;
                name(category)?;
                text(topic)
            }
            CreateChannelIn { name: n, topic, .. } | EditChannelInfo { name: n, topic, .. } => {
                name(n)?;
                text(topic)
            }
            CreateRole { name: n, .. }
            | EditRole { name: n, .. }
            | Rename { name: n }
            | CreateCategory { name: n, .. }
            | EditCategory { name: n, .. }
            | SetNickname { nick: n, .. } => name(n),
            Kick { reason, .. } | Ban { reason, .. } | Timeout { reason, .. } | DeleteMessage { reason, .. } => text(reason),
            SetRules { rules } => if fits(rules, MAX_RULES_CHARS) { Ok(()) } else { Err("the rules are too long") },
            SetRoleStyle { icon, .. } => if fits(icon, MAX_ROLE_ICON_CHARS) { Ok(()) } else { Err("that role icon is too long") },
            SetRelays { relays } => urls(relays, MAX_RELAY_URL),
            SetBlocklists { lists } => urls(lists, MAX_BLOCKLIST_URL),
            _ => Ok(()),
        }
    }

    /// The channel whose overwrites apply to this action's permission check.
    pub fn channel(&self) -> Option<ChannelId> {
        use Action::*;
        match self {
            DeleteMessage { channel, .. } | RestoreMessage { channel, .. } | Pin { channel, .. } | Unpin { channel, .. } => {
                Some(*channel)
            }
            EditChannel { id, .. } | EditChannelInfo { id, .. } | SetSlowmode { channel: id, .. } => Some(*id),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VoteChoice {
    Yes,
    No,
    Abstain,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpKind {
    Genesis { name: String, model: GovModel, founder_name: String, relays: Vec<String>, is_dm: bool },
    /// Records that `member` was admitted (the author is the admitting member).
    Join { member: HybridVerifyingKey, display_name: String, invite: [u8; 16] },
    Leave,
    SetProfile { display_name: String },
    CreateInvite { id: [u8; 16], secret: [u8; 32], max_uses: u32, expires_ts: u64 },
    RevokeInvite { id: [u8; 16] },
    /// Take an action directly (allowed if the author has permission and the
    /// governance model allows direct action for its impact class).
    Act(Action),
    Propose { action: Action, expires_ts: u64, rationale: String },
    Vote { proposal: OpHash, choice: VoteChoice },
    /// Execute a proposal that has passed. Anyone may submit this.
    Enact { proposal: OpHash },
    Delegate { to: Option<MemberId> },
    // ---- v4. Append only: postcard encodes the variant index. ----
    /// Switch the community to protocol `proto`. Owner only. From here on
    /// the ledger has a **spine**: this op, then every checkpoint and every
    /// transfer of ownership, each descending from the one before. An op
    /// that neither leads up to the latest spine op nor descends from it
    /// does not count.
    Upgrade { proto: u16 },
    /// The owner's signed summary of the ledger up to this point:
    /// `state_hash` is [`State::digest`] of the state folded from this op's
    /// ancestors and compacted. Every member recomputes it. Once a later
    /// checkpoint follows, the ops before this one can be dropped, and a new
    /// member starts from the state instead of replaying them.
    Checkpoint { prev: OpHash, state_hash: [u8; 32] },
    // ---- v5. Append only. ----
    /// Let `member` in with a grant. The author is the grantor, or the
    /// grantee the grant names.
    Admit { member: HybridVerifyingKey, display_name: String, grant: SignedGrant },
    /// The grantee takes up a grant that gives them a role.
    Claim { grant: SignedGrant },
    /// An action with the co-signatures the community's security settings
    /// ask for, judged at `anchor`.
    Cosigned { action: Action, anchor: OpHash, sigs: Vec<Cosig> },
    /// The owner names a recovery council: `k` of `members` may hand the
    /// community on once the owner has been silent long enough. A spine op.
    SetCouncil { members: Vec<MemberId>, k: u8 },
    /// `k` council members hand the community to `to` after the owner went
    /// silent. A spine op, signed by a council member.
    CouncilTransfer { to: MemberId, sigs: Vec<Cosig> },
    /// `k` council members say they are still here on `day`: a new anchor
    /// for grants while the owner is away.
    CouncilAnchor { day: u64, sigs: Vec<Cosig> },
}

/// The protocol version that introduced the spine, checkpoints and
/// restriction-first ordering.
pub const PROTO_V4: u16 = 4;
/// Grants, co-signing, probation and the recovery council.
pub const PROTO_V5: u16 = 5;
/// The newest protocol version this code understands.
pub const PROTO_MAX: u16 = PROTO_V5;

impl OpKind {
    /// Whether this op belongs on the spine once the community is on v4.
    pub fn is_spine(&self, v4: bool) -> bool {
        match self {
            OpKind::Upgrade { .. } | OpKind::Checkpoint { .. } | OpKind::SetCouncil { .. } | OpKind::CouncilTransfer { .. } => true,
            OpKind::Act(Action::TransferOwnership { .. }) => v4,
            _ => false,
        }
    }

    /// The action this op takes, plain or co-signed.
    pub fn action(&self) -> Option<&Action> {
        match self {
            OpKind::Act(a) | OpKind::Cosigned { action: a, .. } => Some(a),
            _ => None,
        }
    }

    /// Whether this kind of op takes authority away from anyone.
    pub fn is_restriction(&self) -> bool {
        use Action::*;
        matches!(self, OpKind::RevokeInvite { .. })
            || matches!(
                self.action(),
                Some(
                    Kick { .. }
                        | Ban { .. }
                        | Timeout { .. }
                        | UnassignRole { .. }
                        | SetOverwrite { .. }
                        | ClearOverwrite { .. }
                        | EditRole { .. }
                        | DeleteRole { .. }
                        | ReorderRoles { .. }
                        | RemoveLineage { .. }
                )
            )
    }

    /// Whether this op takes authority away in a way that must be judged
    /// before `other` when the two are concurrent. Someone who is being
    /// kicked, banned, timed out or stripped of a role cannot get an op in
    /// "first" by building it on older history: it is ordered after the
    /// restriction and judged by the permissions they have left.
    ///
    /// `Some(true)` when the restriction is aimed at the author of `other`
    /// (or at the invite it uses), `Some(false)` when it changes what whole
    /// groups may do.
    pub fn restricts(&self, other: &SignedOp) -> Option<bool> {
        use Action::*;
        let aimed = |hit: bool| hit.then_some(true);
        if let OpKind::RevokeInvite { id } = self {
            return aimed(match &other.op.kind {
                OpKind::Join { invite, .. } => invite == id,
                OpKind::Admit { grant, .. } | OpKind::Claim { grant } => grant.grant.invite_id() == *id,
                _ => false,
            });
        }
        match self.action()? {
            Kick { member, .. } | Ban { member, .. } | Timeout { member, .. } | UnassignRole { member, .. } => {
                aimed(other.author_id() == *member)
            }
            SetOverwrite { target: Target::Member(m), .. } | ClearOverwrite { target: Target::Member(m), .. } => {
                aimed(other.author_id() == *m)
            }
            EditRole { .. }
            | DeleteRole { .. }
            | ReorderRoles { .. }
            | RemoveLineage { .. }
            | SetOverwrite { target: Target::Role(_), .. }
            | ClearOverwrite { target: Target::Role(_), .. } => Some(false),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Op {
    pub community: [u8; 32],
    pub parents: Vec<OpHash>,
    pub lamport: u64,
    /// Author-claimed time in ms. Must be >= every parent's ts.
    pub ts: u64,
    pub author: HybridVerifyingKey,
    pub kind: OpKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOp {
    pub op: Op,
    pub sig: HybridSignature,
}

impl Op {
    pub fn sign(self, key: &HybridSigningKey) -> SignedOp {
        let bytes = postcard::to_stdvec(&self).expect("serializable");
        let sig = key.sign(OP_CTX, &bytes);
        SignedOp { op: self, sig }
    }
}

impl SignedOp {
    pub fn hash(&self) -> OpHash {
        let bytes = postcard::to_stdvec(&self.op).expect("serializable");
        umbra_crypto::hash(&[b"umbra-op", &bytes])
    }

    pub fn verify(&self) -> Result<(), umbra_crypto::CryptoError> {
        let bytes = postcard::to_stdvec(&self.op)?;
        self.op.author.verify(OP_CTX, &bytes, &self.sig)
    }

    pub fn author_id(&self) -> MemberId {
        self.op.author.id()
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("serializable")
    }

    pub fn decode(b: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(b)
    }
}
