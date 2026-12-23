//! JSON-facing types shared with the UI (camelCase, hex-string IDs).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use umbra_ledger::{Action, Channel, ChannelKind, Overwrite, Perms, Scope, State, Target};

use crate::CoreError;

pub fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

pub fn unhex<const N: usize>(s: &str) -> Result<[u8; N], CoreError> {
    hex::decode(s.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| CoreError::BadInput(format!("expected {N}-byte hex id")))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Anonymity {
    /// Relays plus direct peer-to-peer when possible.
    #[default]
    Standard,
    /// Relays only, and only through Tor ([`NetRoute::Tor`] or
    /// [`NetRoute::Both`]): never directly, and never with a member's
    /// device as the only thing between this one and the relays.
    High,
}

/// How connections to relays leave this device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NetRoute {
    /// Through other members' devices (Umbra's hop network), as many as
    /// [`Prefs::hops`]; directly with 0. Onion relays still go through Tor,
    /// the only way to reach them.
    #[default]
    Hops,
    /// Through Tor: the one built into Umbra, or the user's own SOCKS5
    /// proxy ([`Settings::socks5`]). Call media, which Tor cannot carry,
    /// goes through member hops that themselves ride on Tor.
    Tor,
    /// Through Tor, then through member hops: neither the first hop nor any
    /// relay learns this device's address, and Tor never sees which relay
    /// it is talking to.
    Both,
    /// Web edition only: every relay through the gateway of the server the
    /// page came from. Relays see that server's address; the server sees
    /// this browser's, and which relays it uses, but not what it sends.
    Gateway,
}

impl NetRoute {
    /// Relay traffic goes through Tor. In the web edition that is the
    /// browser's own doing ([`NetRoute::Tor`]: the page is open in Tor
    /// Browser).
    pub fn uses_tor(self) -> bool {
        matches!(self, NetRoute::Tor | NetRoute::Both)
    }
}

/// Network settings. In JSON (the app's API) every field is named. In the
/// binary form a profile is stored and a device link is sent in (postcard,
/// where fields go by position), it keeps exactly the fields it had before
/// [`Settings::route`] existed, so profiles and devices from older versions
/// still read it: the route is device-local and stored next to it (see the
/// engine's `Profile`).
#[derive(Clone, Debug)]
pub struct Settings {
    pub relays: Vec<String>,
    pub anonymity: Anonymity,
    /// The user's own Tor (or other SOCKS5) proxy, used in place of the
    /// built-in Tor. Profiles from before [`NetRoute`] that set one meant
    /// "everything through this proxy", which is [`NetRoute::Tor`].
    pub socks5: Option<String>,
    /// See [`Settings::route`]. `None` in profiles saved before routes.
    pub route: Option<NetRoute>,
    pub p2p_bootstrap: Vec<String>,
    /// Use the same persona in every community (default: unlinkable personas).
    pub linked_personas: bool,
    /// STUN/TURN servers for calls (JSON-compatible RTCIceServer URLs).
    pub ice_servers: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            relays: vec!["http://127.0.0.1:7700".into()],
            anonymity: Anonymity::Standard,
            socks5: None,
            route: Some(NetRoute::Hops),
            p2p_bootstrap: vec![],
            linked_personas: false,
            // No third-party STUN by default: it would reveal call activity and
            // IPs to an outside operator. Communities run their own STUN/TURN.
            ice_servers: vec![],
        }
    }
}

/// [`Settings`] as JSON.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingsJson {
    relays: Vec<String>,
    anonymity: Anonymity,
    socks5: Option<String>,
    #[serde(default)]
    route: Option<NetRoute>,
    p2p_bootstrap: Vec<String>,
    linked_personas: bool,
    ice_servers: Vec<String>,
}

/// [`Settings`] in binary form: the layout of 0.3.2 and earlier. Never add,
/// remove or reorder fields here; postcard would misread every stored
/// profile.
#[derive(Serialize, Deserialize)]
struct SettingsBin {
    relays: Vec<String>,
    anonymity: Anonymity,
    socks5: Option<String>,
    p2p_bootstrap: Vec<String>,
    linked_personas: bool,
    ice_servers: Vec<String>,
}

impl Serialize for Settings {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> std::result::Result<S::Ok, S::Error> {
        let s = self.clone();
        if ser.is_human_readable() {
            SettingsJson {
                relays: s.relays,
                anonymity: s.anonymity,
                socks5: s.socks5,
                route: s.route,
                p2p_bootstrap: s.p2p_bootstrap,
                linked_personas: s.linked_personas,
                ice_servers: s.ice_servers,
            }
            .serialize(ser)
        } else {
            SettingsBin {
                relays: s.relays,
                anonymity: s.anonymity,
                socks5: s.socks5,
                p2p_bootstrap: s.p2p_bootstrap,
                linked_personas: s.linked_personas,
                ice_servers: s.ice_servers,
            }
            .serialize(ser)
        }
    }
}

impl<'de> Deserialize<'de> for Settings {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        if de.is_human_readable() {
            let s = SettingsJson::deserialize(de)?;
            Ok(Settings {
                relays: s.relays,
                anonymity: s.anonymity,
                socks5: s.socks5,
                route: s.route,
                p2p_bootstrap: s.p2p_bootstrap,
                linked_personas: s.linked_personas,
                ice_servers: s.ice_servers,
            })
        } else {
            let s = SettingsBin::deserialize(de)?;
            Ok(Settings {
                relays: s.relays,
                anonymity: s.anonymity,
                socks5: s.socks5,
                route: None,
                p2p_bootstrap: s.p2p_bootstrap,
                linked_personas: s.linked_personas,
                ice_servers: s.ice_servers,
            })
        }
    }
}

impl Settings {
    /// The user's own proxy, if one is set.
    pub fn custom_proxy(&self) -> Option<&str> {
        self.socks5.as_deref().map(str::trim).filter(|p| !p.is_empty())
    }

    /// How relay traffic goes. A profile saved before this choice existed
    /// with a proxy set sent everything through it: that is Tor.
    pub fn route(&self) -> NetRoute {
        self.route.unwrap_or(if self.custom_proxy().is_some() { NetRoute::Tor } else { NetRoute::Hops })
    }

    /// With [`Self::route`] written out, as the UI gets it.
    pub fn settled(mut self) -> Self {
        self.route = Some(self.route());
        self
    }
}

/// What a desktop notification may show.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NotifyMode {
    Off,
    /// "New message", with no names or text (safe on a lock screen).
    #[default]
    Private,
    /// Sender, place and the start of the message.
    Full,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NotifyOn {
    /// Mentions, replies to you and direct messages.
    #[default]
    Mentions,
    All,
}

/// Device-local preferences. Stored as JSON so fields can be added later
/// without breaking older profiles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Prefs {
    /// Lock after this many minutes without input. 0 = never.
    pub auto_lock_minutes: u32,
    /// Lock when the operating system session locks or the machine sleeps.
    pub lock_with_system: bool,
    pub notifications: NotifyMode,
    pub notify_on: NotifyOn,
    /// Show "Copy ID" in menus.
    pub dev_mode: bool,
    /// Private notes about members, keyed `conv:member` (personas differ per
    /// community). Kept only on this device, in the encrypted store.
    pub notes: BTreeMap<String, String>,
    /// Members whose messages are hidden on this device, as `conv:member`.
    pub blocked: Vec<String>,
    /// Notification level per community (`conv`) or channel
    /// (`conv:channel`): "all", "mentions" or "none".
    pub notify: BTreeMap<String, String>,
    /// Muted until this time (ms), per community or channel.
    pub mute_until: BTreeMap<String, u64>,
    /// How many other members' devices every connection to a relay passes
    /// through, 0 to 10. With 0 this device connects to relays directly and
    /// they see its address.
    pub hops: u8,
    /// The same for calls.
    pub call_hops: u8,
    /// Carry other members' connections on this device.
    pub relay_for_others: bool,
    /// The port this device's node listens on.
    pub node_port: u16,
    /// Use other communities' emojis in DMs (their pictures go to the DM).
    pub share_emojis_in_dms: bool,
    /// Web edition: allow calls while relay traffic is hidden (through the
    /// site's gateway, or in Tor Browser). Call media cannot take that
    /// path: it goes straight to the call's relay, which then sees this
    /// device's address.
    pub direct_calls: bool,
    /// The most disk space cached attachments may take on this device, in
    /// MiB. The least recently opened files are dropped first.
    pub file_cache_mb: u32,
    /// Ask GitHub for new versions every few hours, download them in the
    /// background and install them at the next restart. Off unless the user
    /// turns it on: with it off, Umbra never contacts the update server on
    /// its own, and only "Check for updates" asks, once.
    ///
    /// This replaced `autoUpdate` (on by default, while no build had an
    /// update address), so every profile starts with it off; the old key is
    /// ignored.
    pub auto_update_checks: bool,
}

impl Prefs {
    /// Defaults, but connecting to relays directly and not relaying for
    /// others: no part of the hop network runs.
    pub fn direct() -> Self {
        Self { hops: 0, call_hops: 0, relay_for_others: false, ..Default::default() }
    }
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            auto_lock_minutes: 15,
            lock_with_system: true,
            notifications: NotifyMode::Private,
            notify_on: NotifyOn::Mentions,
            dev_mode: false,
            notes: BTreeMap::new(),
            blocked: Vec::new(),
            notify: BTreeMap::new(),
            mute_until: BTreeMap::new(),
            hops: 3,
            call_hops: 2,
            relay_for_others: true,
            node_port: 7711,
            share_emojis_in_dms: false,
            direct_calls: false,
            file_cache_mb: 2048,
            auto_update_checks: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileDto {
    pub display_name: String,
    pub home_id: String,
    pub fingerprint: String,
    /// Shareable contact card for DMs.
    pub card: String,
    pub settings: Settings,
    pub prefs: Prefs,
}

/// A permission overwrite on a channel or category.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverwriteDto {
    /// "role" or "member".
    pub kind: &'static str,
    pub id: String,
    pub allow: u64,
    pub deny: u64,
}

fn overwrite_dtos(m: &std::collections::BTreeMap<Target, Overwrite>) -> Vec<OverwriteDto> {
    m.iter()
        .map(|(t, o)| {
            let (kind, id) = match t {
                Target::Role(r) => ("role", hx(r)),
                Target::Member(m) => ("member", hx(m)),
            };
            OverwriteDto { kind, id, allow: o.allow.bits(), deny: o.deny.bits() }
        })
        .collect()
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelDto {
    pub id: String,
    pub name: String,
    pub kind: &'static str,
    pub topic: String,
    /// Category id, or `None` when uncategorized.
    pub category: Option<String>,
    /// Name of the category, for display ("" when uncategorized).
    pub category_name: String,
    pub position: u32,
    pub synced: bool,
    /// Only some members can see it; it has its own key group.
    pub private: bool,
    pub slowmode: u32,
    pub pins: Vec<String>,
    /// The overwrites in effect (the category's while synced).
    pub overwrites: Vec<OverwriteDto>,
    /// What the local member may do here.
    pub my_perms: u64,
    /// This device holds the channel's keys (always true for public ones).
    pub keys: bool,
}

impl ChannelDto {
    pub fn new(s: &State, c: &Channel, me: &[u8; 32]) -> Self {
        let cat = c.category.and_then(|id| s.categories.get(&id));
        Self {
            id: hx(&c.id),
            name: c.name.clone(),
            kind: match c.kind {
                ChannelKind::Text => "text",
                ChannelKind::Voice => "voice",
                ChannelKind::Announcement => "announcement",
            },
            topic: c.topic.clone(),
            category: c.category.map(|id| hx(&id)),
            category_name: cat.map(|c| c.name.clone()).unwrap_or_default(),
            position: c.position,
            synced: c.synced && cat.is_some(),
            private: s.is_private(&c.id),
            slowmode: c.slowmode_secs,
            pins: c.pins.iter().map(|p| hx(p)).collect(),
            overwrites: overwrite_dtos(s.overwrites(c)),
            my_perms: s.channel_perms(me, &c.id).bits(),
            keys: true,
        }
    }

    pub fn category_overwrites(s: &State, id: &[u8; 16]) -> Vec<OverwriteDto> {
        s.categories.get(id).map(|c| overwrite_dtos(&c.overwrites)).unwrap_or_default()
    }

    /// The channels `me` can see, in display order: categories by position,
    /// uncategorized channels first, then by position within each.
    pub fn visible(s: &State, me: &[u8; 32]) -> Vec<Self> {
        let cat_pos = |c: &Channel| c.category.and_then(|id| s.categories.get(&id)).map(|c| (1u8, c.position, c.id)).unwrap_or((0, 0, [0; 16]));
        let mut v: Vec<&Channel> = s.channels.values().filter(|c| s.can_view(me, &c.id)).collect();
        v.sort_by_key(|c| (cat_pos(c), c.position, c.id));
        v.into_iter().map(|c| Self::new(s, c, me)).collect()
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CategoryDto {
    pub id: String,
    pub name: String,
    pub position: u32,
    pub overwrites: Vec<OverwriteDto>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConvSummary {
    pub id: String,
    pub name: String,
    pub is_dm: bool,
    pub status: &'static str,
    pub my_id: String,
    pub member_count: usize,
    /// For a DM: "friends", "outgoing" (you asked) or "incoming" (they asked).
    pub friend: Option<&'static str>,
    /// For a DM: the other person's member id, once they have joined.
    pub peer: Option<String>,
    pub channels: Vec<ChannelDto>,
    /// Notifications are silenced for this conversation on this device.
    pub muted: bool,
    /// Community icon as a `data:` URL, if one is set.
    pub icon: Option<String>,
}

/// One device linked to this identity.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceDto {
    pub id: String,
    pub name: String,
    pub created: u64,
    /// This is the device you are using.
    pub current: bool,
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingJoinDto {
    pub id: String,
    pub name_hint: String,
    pub since: u64,
    /// The community still counts this identity in and its seat has been
    /// in use lately: the join is asked for again at this time (ms). 0: not
    /// waiting.
    pub wait_until: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberDto {
    pub id: String,
    /// Shown name: the nickname if set, else the display name.
    pub name: String,
    pub display_name: String,
    pub nick: Option<String>,
    /// Role ids, highest first.
    pub roles: Vec<String>,
    pub color: Option<u32>,
    /// Highest hoisted role, which groups the member list.
    pub hoist: Option<String>,
    /// Icon of the highest role that has one.
    pub icon: String,
    pub owner: bool,
    pub timeout_until: u64,
    pub fingerprint: String,
    pub joined: u64,
    /// Joined again right after leaving (ms): often a new device, possibly
    /// someone else holding this identity.
    pub rejoined: Option<u64>,
    /// On probation (protocol 5): sees only the welcome channel.
    pub probation: bool,
    /// Who vouched for them while on probation.
    pub vouches: Vec<String>,
    /// Who let them in (protocol 5).
    pub admitted_by: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleDto {
    pub id: String,
    pub name: String,
    pub color: u32,
    pub perms: u64,
    pub position: u32,
    pub hoist: bool,
    pub mentionable: bool,
    pub icon: String,
    pub members: usize,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModLogDto {
    pub op: String,
    pub ts: u64,
    pub actor: String,
    pub actor_name: String,
    /// Short action type for filtering, such as "ban" or "createRole".
    pub kind: &'static str,
    pub summary: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteDto {
    pub id: String,
    pub uses: u32,
    pub max_uses: u32,
    pub expires: u64,
    pub mine: bool,
    pub link: Option<String>,
    /// Waiting for co-signatures before it works.
    pub waiting: bool,
}

/// A community's security settings (protocol 5).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityDto {
    /// Co-signatures needed besides the author's; 0 is off.
    pub cosign: u8,
    /// Bits: 1 invites, 2 roles, 4 bans, 8 relays, 16 these settings.
    pub scope: u8,
    /// Permission bits whose holders co-sign.
    pub signers: u64,
    /// "none", "too_few" or "no_answer".
    pub fallback: String,
    pub vouches: u8,
    pub grant_days: u16,
    pub council_days: u16,
    pub welcome: Option<String>,
}

/// A co-sign request: one sent to us (`from` set) or one of ours.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CosignDto {
    pub req: String,
    pub from: String,
    /// What is asked, in words.
    pub what: String,
    pub signed: u32,
    pub declined: u32,
    pub asked: u32,
    pub at: u64,
}

/// The recovery council (protocol 5).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CouncilDto {
    pub members: Vec<String>,
    pub k: u8,
    /// Time of the council's latest check-in.
    pub last_anchor: u64,
    /// Time of the owner's latest op.
    pub owner_seen: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommunityDto {
    pub id: String,
    pub name: String,
    pub is_dm: bool,
    pub status: &'static str,
    pub my_id: String,
    /// Community-wide permissions of the local member.
    pub my_perms: u64,
    /// The local member's highest role position (u32::MAX for the owner).
    pub my_rank: u32,
    pub rules: String,
    pub icon: Option<String>,
    /// Custom emojis, without images (see `emoji_images`).
    pub emojis: Vec<EmojiDto>,
    /// Members may use them in other communities and DMs.
    pub emojis_shared: bool,
    pub members: Vec<MemberDto>,
    /// Highest first.
    pub roles: Vec<RoleDto>,
    pub categories: Vec<CategoryDto>,
    /// Only the channels the local member can see.
    pub channels: Vec<ChannelDto>,
    pub mod_log: Vec<ModLogDto>,
    pub invites: Vec<InviteDto>,
    pub banned: Vec<(String, String)>,
    pub relays: Vec<String>,
    pub epoch: u64,
    pub ledger_ops: usize,
    /// 0 until the owner upgrades the community, then 4 or later.
    pub proto: u16,
    pub owner: String,
    /// Shared blocklist URLs from community policy, and how many hashes the
    /// last successful fetch gave this device.
    pub blocklists: Vec<String>,
    pub blocked_hashes: usize,
    pub policy: PolicyDto,
    /// Protocol 5 only.
    pub security: Option<SecurityDto>,
    pub council: Option<CouncilDto>,
    /// Co-sign requests sent to the local member.
    pub cosign_requests: Vec<CosignDto>,
    /// Co-sign requests the local member sent, still waiting.
    pub cosign_asking: Vec<CosignDto>,
    /// The channel members on probation see.
    pub welcome: Option<String>,
    /// This device started a new community to replace this one.
    pub replaced_by: Option<String>,
}

/// Disk use of this profile.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageDto {
    /// Size of the database file.
    pub total_bytes: u64,
    /// Freed inside the file and not yet given back to the disk.
    pub free_bytes: u64,
    /// Encrypted-group state, all conversations together.
    pub mls_bytes: u64,
    /// Cached attachments.
    pub file_bytes: u64,
    pub file_cache_mb: u32,
    /// Largest first.
    pub convs: Vec<ConvStorageDto>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConvStorageDto {
    pub conv: String,
    pub name: String,
    pub is_dm: bool,
    /// Data of a conversation this profile is no longer in.
    pub gone: bool,
    pub messages: u64,
    pub message_bytes: u64,
    pub ledger_ops: u64,
    pub ledger_bytes: u64,
    pub file_bytes: u64,
    pub other_bytes: u64,
    pub total_bytes: u64,
}

/// What a relay says it does.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayCapsDto {
    pub url: String,
    pub reachable: bool,
    pub files: bool,
    pub sfu: bool,
    pub turn: bool,
    pub ttl_days: u32,
    pub max_blob_kb: u32,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WarningDto {
    /// "info", "warn" or "danger".
    pub level: &'static str,
    pub text: String,
}

/// What a community costs: on every member's device (the group and the
/// ledger) and on this one (messages and files).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FootprintDto {
    pub members: u32,
    pub devices: u32,
    /// "small", "medium", "large" or "very large".
    pub tier: String,
    pub upgraded: bool,
    /// Estimate of the encrypted group's member tree.
    pub tree_bytes: u64,
    pub ledger_ops: u64,
    pub ledger_bytes: u64,
    /// What someone joining downloads before reading anything.
    pub join_bytes: u64,
    pub messages: u64,
    pub message_bytes: u64,
    pub file_bytes: u64,
    pub month_messages: u64,
    pub month_bytes: u64,
    /// Message growth over a year at the last month's pace, or the level
    /// it settles at under the retention time.
    pub year_bytes: u64,
    pub retention_days: u32,
    pub relays: Vec<RelayCapsDto>,
    pub warnings: Vec<WarningDto>,
}

/// What an invite link leads to. Everything but the relay checks is the
/// inviter's word.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InvitePreviewDto {
    pub community: String,
    pub name: String,
    pub already_member: bool,
    pub members: Option<u32>,
    pub retention_days: Option<u32>,
    pub attachments: Option<bool>,
    pub upgraded: Option<bool>,
    /// Least a new member downloads; 0 = not stated.
    pub sync_bytes: u64,
    pub relays: Vec<RelayCapsDto>,
    pub warnings: Vec<WarningDto>,
}

/// What a community keeps and which features it uses.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDto {
    /// Days messages are kept; 0 = for good.
    pub retention_days: u32,
    /// Channels with their own retention: channel id to days.
    pub channel_retention: std::collections::BTreeMap<String, u32>,
    pub attachments: bool,
    /// MiB; 0 = the app's own limit.
    pub max_attachment_mb: u32,
    pub reactions: bool,
    pub edits: bool,
    pub pins: bool,
    pub nicknames: bool,
    pub emojis: bool,
    pub icon: bool,
    pub private_channels: bool,
    pub backfill: bool,
    pub history_for_new_members: bool,
}

impl From<&umbra_ledger::Policy> for PolicyDto {
    fn from(p: &umbra_ledger::Policy) -> Self {
        Self {
            retention_days: p.retention_days,
            channel_retention: p.channel_retention.iter().map(|(c, d)| (hex::encode(c), *d)).collect(),
            attachments: p.attachments,
            max_attachment_mb: p.max_attachment_mb,
            reactions: p.reactions,
            edits: p.edits,
            pins: p.pins,
            nicknames: p.nicknames,
            emojis: p.emojis,
            icon: p.icon,
            private_channels: p.private_channels,
            backfill: p.backfill,
            history_for_new_members: p.history_for_new_members,
        }
    }
}

impl PolicyDto {
    fn to_policy(&self) -> Result<umbra_ledger::Policy, CoreError> {
        let mut channel_retention = std::collections::BTreeMap::new();
        for (c, d) in &self.channel_retention {
            channel_retention.insert(unhex(c)?, *d);
        }
        let p = umbra_ledger::Policy {
            retention_days: self.retention_days,
            channel_retention,
            attachments: self.attachments,
            max_attachment_mb: self.max_attachment_mb,
            reactions: self.reactions,
            edits: self.edits,
            pins: self.pins,
            nicknames: self.nicknames,
            emojis: self.emojis,
            icon: self.icon,
            private_channels: self.private_channels,
            backfill: self.backfill,
            history_for_new_members: self.history_for_new_members,
        };
        p.valid().map_err(|e| CoreError::BadInput(e.into()))?;
        Ok(p)
    }
}

/// A custom emoji of a community.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmojiDto {
    pub id: String,
    pub name: String,
    pub animated: bool,
    /// Member who added it.
    pub by: String,
}

impl EmojiDto {
    /// A community's emojis, by name.
    pub fn list(s: &umbra_ledger::State) -> Vec<EmojiDto> {
        let mut v: Vec<EmojiDto> =
            s.emojis.iter().map(|(id, e)| EmojiDto { id: hx(id), name: e.name.clone(), animated: e.animated, by: hx(&e.by) }).collect();
        v.sort_by_key(|e| e.name.to_lowercase());
        v
    }
}

/// The emojis of one community, for the picker.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmojiPackDto {
    pub conv: String,
    pub name: String,
    pub icon: Option<String>,
    /// Members may use these outside the community.
    pub shared: bool,
    pub emojis: Vec<EmojiDto>,
}

/// A small image as a `data:` URL, sniffing PNG, JPEG, GIF and WebP.
pub fn icon_url(b: &[u8]) -> Option<String> {
    use base64::Engine;
    if b.is_empty() {
        return None;
    }
    let mime = if b.starts_with(b"\x89PNG") {
        "image/png"
    } else if b.starts_with(&[0xff, 0xd8]) {
        "image/jpeg"
    } else if b.starts_with(b"GIF8") {
        "image/gif"
    } else if b.len() > 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        "image/webp"
    } else {
        return None;
    };
    Some(format!("data:{mime};base64,{}", base64::engine::general_purpose::STANDARD.encode(b)))
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentDto {
    pub index: u32,
    pub name: String,
    pub mime: String,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReactionDto {
    pub emoji: String,
    pub count: usize,
    pub mine: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageDto {
    pub id: String,
    pub channel: String,
    pub author: String,
    pub author_name: String,
    pub author_color: Option<u32>,
    pub ts: u64,
    pub lamport: u64,
    pub text: String,
    /// Sanitized HTML rendering of the Markdown text.
    pub html: String,
    pub reply_to: Option<String>,
    pub attachments: Vec<AttachmentDto>,
    pub edited: Option<u64>,
    pub reactions: Vec<ReactionDto>,
    pub removed_by_mods: bool,
    pub retracted: bool,
    pub mine: bool,
    /// The author is blocked on this device. The message is kept (unblocking
    /// shows it again) but the UI collapses it and nothing notifies.
    pub blocked: bool,
    /// Someone else's message that @-mentions the local user or replies to them.
    pub mentions_me: bool,
    pub pinned: bool,
}

/// UI → core: actions with string IDs.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ActionInput {
    #[serde(rename_all = "camelCase")]
    CreateChannel { name: String, kind: String, topic: String, category: Option<String> },
    EditChannel { id: String, name: String, topic: String },
    DeleteChannel { id: String },
    #[serde(rename_all = "camelCase")]
    MoveChannel { id: String, category: Option<String>, position: u32, sync: bool },
    SetSlowmode { channel: String, secs: u32 },
    CreateCategory { name: String },
    EditCategory { id: String, name: String },
    DeleteCategory { id: String },
    ReorderCategories { order: Vec<String> },
    /// `scope` is "channel" or "category"; `target` is "role" or "member".
    #[serde(rename_all = "camelCase")]
    SetOverwrite { scope: String, scope_id: String, target: String, target_id: String, allow: u64, deny: u64 },
    #[serde(rename_all = "camelCase")]
    ClearOverwrite { scope: String, scope_id: String, target: String, target_id: String },
    CreateRole { name: String, color: u32, perms: u64 },
    EditRole { id: String, name: String, color: u32, perms: u64 },
    SetRoleStyle { id: String, hoist: bool, mentionable: bool, icon: String },
    /// Roles bottom to top.
    ReorderRoles { order: Vec<String> },
    DeleteRole { id: String },
    AssignRole { member: String, role: String },
    UnassignRole { member: String, role: String },
    SetNickname { member: String, nick: String },
    TransferOwnership { to: String },
    Kick { member: String, reason: String },
    Ban { member: String, reason: String },
    Unban { member: String },
    /// `seconds` replaces the old `minutes` (0 lifts a timeout).
    Timeout { member: String, seconds: u64, reason: String },
    DeleteMessage { channel: String, message: String, reason: String },
    RestoreMessage { channel: String, message: String },
    Pin { channel: String, message: String },
    Unpin { channel: String, message: String },
    SetRelays { relays: Vec<String> },
    SetBlocklists { lists: Vec<String> },
    SetRules { rules: String },
    Rename { name: String },
    /// Base64 image bytes; empty removes the icon.
    SetIcon { icon: String },
    /// Base64 PNG, GIF or WebP.
    AddEmoji { name: String, image: String, animated: bool },
    RenameEmoji { id: String, name: String },
    DeleteEmoji { id: String },
    SetEmojiSharing { allow: bool },
    SetStoragePolicy { policy: PolicyDto },
    Vouch { member: String },
    EndProbation { member: String },
    /// Remove everyone `root` let in since `since` (ms; 0 for all of them).
    RemoveLineage { root: String, since: u64 },
    SetSecurity { security: SecurityDto },
}

fn kind_of(s: &str) -> ChannelKind {
    match s {
        "voice" => ChannelKind::Voice,
        "announcement" => ChannelKind::Announcement,
        _ => ChannelKind::Text,
    }
}

fn opt_hex(s: Option<String>) -> Result<Option<[u8; 16]>, CoreError> {
    s.filter(|s| !s.is_empty()).map(|s| unhex(&s)).transpose()
}

fn scope(kind: &str, id: &str) -> Result<Scope, CoreError> {
    Ok(match kind {
        "category" => Scope::Category(unhex(id)?),
        _ => Scope::Channel(unhex(id)?),
    })
}

fn target(kind: &str, id: &str) -> Result<Target, CoreError> {
    Ok(match kind {
        "member" => Target::Member(unhex(id)?),
        _ => Target::Role(unhex(id)?),
    })
}

impl ActionInput {
    pub fn into_action(self, now_ms: u64) -> Result<Action, CoreError> {
        let rid = || -> [u8; 16] { umbra_crypto::random_bytes() };
        let perms = Perms::from_bits_truncate;
        Ok(match self {
            ActionInput::CreateChannel { name, kind, topic, category } => {
                Action::CreateChannelIn { id: rid(), name, kind: kind_of(&kind), topic, category: opt_hex(category)? }
            }
            ActionInput::EditChannel { id, name, topic } => Action::EditChannelInfo { id: unhex(&id)?, name, topic },
            ActionInput::DeleteChannel { id } => Action::DeleteChannel { id: unhex(&id)? },
            ActionInput::MoveChannel { id, category, position, sync } => {
                Action::MoveChannel { id: unhex(&id)?, category: opt_hex(category)?, position, sync }
            }
            ActionInput::SetSlowmode { channel, secs } => Action::SetSlowmode { channel: unhex(&channel)?, secs },
            ActionInput::CreateCategory { name } => Action::CreateCategory { id: rid(), name },
            ActionInput::EditCategory { id, name } => Action::EditCategory { id: unhex(&id)?, name },
            ActionInput::DeleteCategory { id } => Action::DeleteCategory { id: unhex(&id)? },
            ActionInput::ReorderCategories { order } => {
                Action::ReorderCategories { order: order.iter().map(|c| unhex(c)).collect::<Result<_, _>>()? }
            }
            ActionInput::SetOverwrite { scope: s, scope_id, target: t, target_id, allow, deny } => Action::SetOverwrite {
                scope: scope(&s, &scope_id)?,
                target: target(&t, &target_id)?,
                allow: perms(allow),
                deny: perms(deny),
            },
            ActionInput::ClearOverwrite { scope: s, scope_id, target: t, target_id } => {
                Action::ClearOverwrite { scope: scope(&s, &scope_id)?, target: target(&t, &target_id)? }
            }
            ActionInput::CreateRole { name, color, perms: p } => Action::CreateRole { id: rid(), name, color, perms: perms(p) },
            ActionInput::EditRole { id, name, color, perms: p } => {
                Action::EditRole { id: unhex(&id)?, name, color, perms: perms(p) }
            }
            ActionInput::SetRoleStyle { id, hoist, mentionable, icon } => {
                Action::SetRoleStyle { id: unhex(&id)?, hoist, mentionable, icon }
            }
            ActionInput::ReorderRoles { order } => {
                Action::ReorderRoles { order: order.iter().map(|r| unhex(r)).collect::<Result<_, _>>()? }
            }
            ActionInput::DeleteRole { id } => Action::DeleteRole { id: unhex(&id)? },
            ActionInput::AssignRole { member, role } => Action::AssignRole { member: unhex(&member)?, role: unhex(&role)? },
            ActionInput::UnassignRole { member, role } => {
                Action::UnassignRole { member: unhex(&member)?, role: unhex(&role)? }
            }
            ActionInput::SetNickname { member, nick } => Action::SetNickname { member: unhex(&member)?, nick },
            ActionInput::TransferOwnership { to } => Action::TransferOwnership { to: unhex(&to)? },
            ActionInput::Kick { member, reason } => Action::Kick { member: unhex(&member)?, reason },
            ActionInput::Ban { member, reason } => Action::Ban { member: unhex(&member)?, reason },
            ActionInput::Unban { member } => Action::Unban { member: unhex(&member)? },
            ActionInput::Timeout { member, seconds, reason } => Action::Timeout {
                member: unhex(&member)?,
                until_ts: if seconds == 0 { 0 } else { now_ms + seconds.min(28 * 86_400) * 1000 },
                reason,
            },
            ActionInput::DeleteMessage { channel, message, reason } => {
                Action::DeleteMessage { channel: unhex(&channel)?, message: unhex(&message)?, reason }
            }
            ActionInput::RestoreMessage { channel, message } => {
                Action::RestoreMessage { channel: unhex(&channel)?, message: unhex(&message)? }
            }
            ActionInput::Pin { channel, message } => Action::Pin { channel: unhex(&channel)?, message: unhex(&message)? },
            ActionInput::Unpin { channel, message } => Action::Unpin { channel: unhex(&channel)?, message: unhex(&message)? },
            ActionInput::SetRelays { relays } => {
                let relays: Vec<String> = relays.iter().map(|r| r.trim().to_owned()).filter(|r| !r.is_empty()).collect();
                if relays.len() > crate::engine::MAX_NAMED_RELAYS {
                    return Err(CoreError::BadInput(format!("at most {} relays", crate::engine::MAX_NAMED_RELAYS)));
                }
                if let Some(bad) = relays.iter().find(|r| !crate::engine::relay_url_ok(r)) {
                    return Err(CoreError::BadInput(format!("not an http(s) relay address: {bad}")));
                }
                Action::SetRelays { relays }
            }
            ActionInput::SetBlocklists { lists } => {
                let lists: Vec<String> = lists.iter().map(|l| l.trim().to_owned()).filter(|l| !l.is_empty()).collect();
                if lists.len() > crate::engine::MAX_BLOCKLISTS {
                    return Err(CoreError::BadInput(format!("at most {} blocklists", crate::engine::MAX_BLOCKLISTS)));
                }
                if let Some(bad) = lists.iter().find(|l| !crate::engine::blocklist_url_ok(l)) {
                    return Err(CoreError::BadInput(format!("a blocklist must be an https address on the internet: {bad}")));
                }
                Action::SetBlocklists { lists }
            }
            ActionInput::SetRules { rules } => Action::SetRules { rules },
            ActionInput::Rename { name } => Action::Rename { name },
            ActionInput::SetIcon { icon } => {
                use base64::Engine;
                let b = base64::engine::general_purpose::STANDARD
                    .decode(icon.trim())
                    .map_err(|_| CoreError::BadInput("the icon is not valid base64".into()))?;
                if !b.is_empty() && icon_url(&b).is_none() {
                    return Err(CoreError::BadInput("the icon must be a PNG, JPEG, GIF or WebP image".into()));
                }
                Action::SetIcon { icon: b }
            }
            ActionInput::AddEmoji { name, image, animated } => {
                use base64::Engine;
                let image = base64::engine::general_purpose::STANDARD
                    .decode(image.trim())
                    .map_err(|_| CoreError::BadInput("the emoji is not valid base64".into()))?;
                umbra_ledger::valid_emoji_image(&image, animated).map_err(|e| CoreError::BadInput(e.into()))?;
                if !umbra_ledger::valid_emoji_name(&name) {
                    return Err(CoreError::BadInput("an emoji name is 2 to 32 letters, digits or underscores".into()));
                }
                Action::AddEmoji { name, image, animated }
            }
            ActionInput::RenameEmoji { id, name } => Action::RenameEmoji { id: unhex(&id)?, name },
            ActionInput::DeleteEmoji { id } => Action::DeleteEmoji { id: unhex(&id)? },
            ActionInput::SetEmojiSharing { allow } => Action::SetEmojiSharing { allow },
            ActionInput::SetStoragePolicy { policy } => Action::SetStoragePolicy(policy.to_policy()?),
            ActionInput::Vouch { member } => Action::Vouch { member: unhex(&member)? },
            ActionInput::EndProbation { member } => Action::EndProbation { member: unhex(&member)? },
            ActionInput::RemoveLineage { root, since } => Action::RemoveLineage { root: unhex(&root)?, since },
            ActionInput::SetSecurity { security } => Action::SetSecurity(security.into_security()?),
        })
    }
}

/// Short action type, for filtering the audit log.
pub fn action_kind(a: &Action) -> &'static str {
    use Action::*;
    match a {
        CreateChannel { .. } | CreateChannelIn { .. } => "createChannel",
        EditChannel { .. } | EditChannelInfo { .. } | SetSlowmode { .. } => "editChannel",
        MoveChannel { .. } => "moveChannel",
        DeleteChannel { .. } => "deleteChannel",
        CreateCategory { .. } | EditCategory { .. } | DeleteCategory { .. } | ReorderCategories { .. } => "category",
        SetOverwrite { .. } | ClearOverwrite { .. } => "permissions",
        CreateRole { .. } | EditRole { .. } | DeleteRole { .. } | SetRoleStyle { .. } | ReorderRoles { .. } => "role",
        AssignRole { .. } | UnassignRole { .. } => "memberRoles",
        SetNickname { .. } => "nickname",
        TransferOwnership { .. } => "ownership",
        Kick { .. } => "kick",
        Ban { .. } | Unban { .. } => "ban",
        Timeout { .. } => "timeout",
        DeleteMessage { .. } | RestoreMessage { .. } => "message",
        Pin { .. } | Unpin { .. } => "pin",
        SetGovernance { .. }
        | SetRelays { .. }
        | SetBlocklists { .. }
        | SetRules { .. }
        | Rename { .. }
        | SetIcon { .. }
        | SetStoragePolicy(_)
        | SetSecurity(_) => "community",
        Vouch { .. } | EndProbation { .. } => "probation",
        RemoveLineage { .. } => "kick",
        AddEmoji { .. } | RenameEmoji { .. } | DeleteEmoji { .. } | SetEmojiSharing { .. } => "emoji",
    }
}

/// Human-readable action summary for the audit log.
pub fn describe(
    a: &Action,
    name_of: &dyn Fn(&[u8; 32]) -> String,
    chan_of: &dyn Fn(&[u8; 16]) -> String,
    role_of: &dyn Fn(&[u8; 16]) -> String,
) -> String {
    let tgt = |t: &Target| match t {
        Target::Role(r) => format!("@{}", role_of(r)),
        Target::Member(m) => name_of(m),
    };
    let reason = |r: &str| if r.trim().is_empty() { String::new() } else { format!(" ({r})") };
    match a {
        Action::CreateChannel { name, .. } | Action::CreateChannelIn { name, .. } => format!("Created #{name}"),
        Action::EditChannel { id, name, .. } | Action::EditChannelInfo { id, name, .. } => {
            format!("Edited #{} → #{name}", chan_of(id))
        }
        Action::MoveChannel { id, .. } => format!("Moved #{}", chan_of(id)),
        Action::DeleteChannel { id } => format!("Deleted #{}", chan_of(id)),
        Action::SetSlowmode { channel, secs: 0 } => format!("Turned off slowmode in #{}", chan_of(channel)),
        Action::SetSlowmode { channel, secs } => format!("Set slowmode in #{} to {secs}s", chan_of(channel)),
        Action::CreateCategory { name, .. } => format!("Created category “{name}”"),
        Action::EditCategory { name, .. } => format!("Renamed a category to “{name}”"),
        Action::DeleteCategory { .. } => "Deleted a category".into(),
        Action::ReorderCategories { .. } => "Reordered categories".into(),
        Action::SetOverwrite { scope, target, .. } | Action::ClearOverwrite { scope, target } => match scope {
            Scope::Channel(c) => format!("Changed permissions of {} in #{}", tgt(target), chan_of(c)),
            Scope::Category(_) => format!("Changed category permissions of {}", tgt(target)),
        },
        Action::CreateRole { name, .. } => format!("Created role @{name}"),
        Action::EditRole { name, .. } => format!("Edited role @{name}"),
        Action::SetRoleStyle { id, .. } => format!("Changed how @{} is shown", role_of(id)),
        Action::ReorderRoles { .. } => "Reordered roles".into(),
        Action::DeleteRole { id } => format!("Deleted role @{}", role_of(id)),
        Action::AssignRole { member, role } => format!("Gave @{} to {}", role_of(role), name_of(member)),
        Action::UnassignRole { member, role } => format!("Removed @{} from {}", role_of(role), name_of(member)),
        Action::SetNickname { member, nick } if nick.is_empty() => format!("Cleared the nickname of {}", name_of(member)),
        Action::SetNickname { member, nick } => format!("Set the nickname of {} to “{nick}”", name_of(member)),
        Action::TransferOwnership { to } => format!("Transferred ownership to {}", name_of(to)),
        Action::Kick { member, reason: r } => format!("Kicked {}{}", name_of(member), reason(r)),
        Action::Ban { member, reason: r } => format!("Banned {}{}", name_of(member), reason(r)),
        Action::Unban { member } => format!("Unbanned {}", name_of(member)),
        Action::Timeout { member, until_ts: 0, .. } => format!("Lifted the timeout of {}", name_of(member)),
        Action::Timeout { member, reason: r, .. } => format!("Timed out {}{}", name_of(member), reason(r)),
        Action::DeleteMessage { channel, reason: r, .. } => format!("Removed a message in #{}{}", chan_of(channel), reason(r)),
        Action::RestoreMessage { channel, .. } => format!("Restored a message in #{}", chan_of(channel)),
        Action::Pin { channel, .. } => format!("Pinned a message in #{}", chan_of(channel)),
        Action::Unpin { channel, .. } => format!("Unpinned a message in #{}", chan_of(channel)),
        Action::SetGovernance { .. } => "Changed governance (no longer supported)".into(),
        Action::SetRelays { relays } => format!("Set relays: {}", relays.join(", ")),
        Action::SetBlocklists { lists } => format!("Set {} blocklist(s)", lists.len()),
        Action::SetRules { .. } => "Updated the rules".into(),
        Action::Rename { name } => format!("Renamed the community to “{name}”"),
        Action::SetIcon { icon } if icon.is_empty() => "Removed the community icon".into(),
        Action::SetIcon { .. } => "Changed the community icon".into(),
        Action::AddEmoji { name, .. } => format!("Added the emoji :{name}:"),
        Action::RenameEmoji { name, .. } => format!("Renamed an emoji to :{name}:"),
        Action::DeleteEmoji { .. } => "Deleted an emoji".into(),
        Action::SetEmojiSharing { allow: true } => "Let members use the emojis elsewhere".into(),
        Action::SetEmojiSharing { allow: false } => "Kept the emojis to this community".into(),
        Action::SetStoragePolicy(p) if p.retention_days > 0 => {
            format!("Changed what the community keeps (messages for {} days)", p.retention_days)
        }
        Action::SetStoragePolicy(_) => "Changed what the community keeps".into(),
        Action::SetSecurity(sec) if sec.cosign > 0 => format!("Changed the security settings ({} co-signer(s) needed)", sec.cosign),
        Action::SetSecurity(_) => "Changed the security settings".into(),
        Action::Vouch { member } => format!("Vouched for {}", name_of(member)),
        Action::EndProbation { member } => format!("Ended the probation of {}", name_of(member)),
        Action::RemoveLineage { root, since: 0 } => format!("Removed everyone {} let in", name_of(root)),
        Action::RemoveLineage { root, .. } => format!("Removed everyone {} let in recently", name_of(root)),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum CallSignalDto {
    Join { video: bool },
    Leave,
    Offer { sdp: String },
    Answer { sdp: String },
    Ice { candidate: String },
    State { muted: bool, video: bool, screen: bool },
    Heartbeat,
    Sfu { relay: String, secret: String },
    /// A moderator moved you to channel `to`, or disconnected you (`None`).
    /// Arrives only; moves are sent with `Core::move_member`.
    Move { to: Option<String> },
}

impl From<CallSignalDto> for umbra_proto::CallKind {
    fn from(c: CallSignalDto) -> Self {
        use umbra_proto::CallKind as K;
        match c {
            CallSignalDto::Join { video } => K::Join { video },
            CallSignalDto::Leave => K::Leave,
            CallSignalDto::Offer { sdp } => K::Offer { sdp },
            CallSignalDto::Answer { sdp } => K::Answer { sdp },
            CallSignalDto::Ice { candidate } => K::Ice { candidate },
            CallSignalDto::State { muted, video, screen } => K::State { muted, video, screen },
            CallSignalDto::Heartbeat => K::Heartbeat,
            CallSignalDto::Sfu { relay, secret } => K::Sfu { relay, secret },
            // Never sent this way (it needs a permission check): harmless.
            CallSignalDto::Move { .. } => K::Heartbeat,
        }
    }
}

impl From<umbra_proto::CallKind> for CallSignalDto {
    fn from(c: umbra_proto::CallKind) -> Self {
        use umbra_proto::CallKind as K;
        match c {
            K::Join { video } => Self::Join { video },
            K::Leave => Self::Leave,
            K::Offer { sdp } => Self::Offer { sdp },
            K::Answer { sdp } => Self::Answer { sdp },
            K::Ice { candidate } => Self::Ice { candidate },
            K::State { muted, video, screen } => Self::State { muted, video, screen },
            K::Heartbeat => Self::Heartbeat,
            K::Sfu { relay, secret } => Self::Sfu { relay, secret },
            K::Hello { video, .. } => Self::Join { video },
            K::Move { to } => Self::Move { to: to.map(|c| hx(&c)) },
            // Key exchange and sealed signals are handled inside the engine
            // and never reach the UI in this form.
            K::Key { .. } | K::Sealed(_) => Self::Heartbeat,
        }
    }
}

/// One entry for a WebRTC `iceServers` list.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IceServerDto {
    pub urls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

/// What a conversation's relays offer for calls.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CallServersDto {
    /// TURN and STUN servers, with fresh credentials.
    pub ice: Vec<IceServerDto>,
    /// Relays that forward media for large calls.
    pub sfu: Vec<String>,
    /// Call media goes through hops: the entries in `ice` are tunnels on
    /// this machine, and no other server may be used for the call.
    pub hops: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CallKeyDto {
    pub epoch: u64,
    /// base64 AES-256 key material for the SFrame worker.
    pub key: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DmRequestDto {
    pub id: String,
    /// The sender's identity, as used in the block list.
    pub from_id: String,
    pub from_name: String,
    pub fingerprint: String,
    pub greeting: String,
    pub received: u64,
    /// A friend request rather than a plain message request.
    pub friend: bool,
    /// The community it came through, if any.
    pub via: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusDto {
    pub relays: Vec<(String, bool)>,
    pub peers: usize,
    pub anonymity: Anonymity,
    /// How relay traffic leaves this device: "direct", "hops", "tor",
    /// "torHops" (Tor, then hops), "proxy" (the user's own proxy), in the
    /// web edition "gateway" (through the site's server) or "torBrowser",
    /// or "blocked" when nothing may connect.
    pub path: &'static str,
    pub route: NetRoute,
    pub hops: Option<HopStatusDto>,
    /// The built-in Tor, while this profile uses it.
    pub tor: Option<TorStatusDto>,
}

/// The built-in Tor as this device sees it.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TorStatusDto {
    /// Tor has been asked to connect (it starts at first use).
    pub started: bool,
    /// Bootstrapping progress, 0 to 100.
    pub progress: u8,
    pub ready: bool,
    pub problem: Option<String>,
    /// Relay traffic goes through the user's own proxy instead; this Tor
    /// only serves onion relays, if any.
    pub custom_proxy: bool,
}

/// The hop network as this device sees it.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HopStatusDto {
    /// Hops per circuit in use (0 when only relaying for others).
    pub hops: usize,
    /// Other members' nodes known right now: the crowd to hide in.
    pub nodes: usize,
    pub circuits: usize,
    /// This device is carrying connections for others.
    pub relaying: bool,
    /// The address this device's node is listed at, once a relay lists it.
    pub listed_as: Option<String>,
    /// Why no relay would list this device's node, if none would.
    pub listing_problem: Option<String>,
    /// What the router said about forwarding the node's port (UPnP).
    pub upnp: Option<String>,
    /// Connections carried for others since the app started.
    pub carried: u64,
    /// Why no circuit could be built, if none could.
    pub problem: Option<String>,
}

/// Events pushed to the UI.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum CoreEvent {
    /// Images arrived for these custom emoji ids.
    #[serde(rename_all = "camelCase")]
    Emojis { ids: Vec<String> },
    #[serde(rename_all = "camelCase")]
    MessageUpserted { conv: String, message: MessageDto },
    #[serde(rename_all = "camelCase")]
    ConvUpdated { conv: String },
    ConvListChanged,
    #[serde(rename_all = "camelCase")]
    /// `ts` is when the member sent it (their clock), so the UI can drop a
    /// signal that is older than their last message.
    Typing { conv: String, channel: String, member: String, name: String, ts: u64 },
    #[serde(rename_all = "camelCase")]
    Call { conv: String, channel: String, call_id: String, from: String, from_name: String, signal: CallSignalDto },
    #[serde(rename_all = "camelCase")]
    EpochChanged { conv: String, epoch: u64 },
    #[serde(rename_all = "camelCase")]
    RelayStatus { url: String, connected: bool, error: Option<String> },
    Peers { count: usize },
    DmRequest(DmRequestDto),
    Notice { level: &'static str, text: String },
    /// The protected path to the relays was lost. Every connection that used
    /// it is gone and calls must end now; nothing reconnects another way.
    NetworkCut { reason: String },
    /// The list of linked devices changed.
    DevicesChanged,
    /// Display name or relays changed on another of our devices.
    ProfileChanged,
    /// A new device answered the link code this device is showing.
    #[serde(rename_all = "camelCase")]
    LinkRequest { name: String, digits: String },
    /// The link code stopped being valid ("linked" or "expired").
    #[serde(rename_all = "camelCase")]
    LinkEnded { reason: &'static str },
    /// A channel was read on another of our devices.
    #[serde(rename_all = "camelCase")]
    ReadElsewhere { conv: String, channel: String },
    /// Older messages arrived from another of our devices.
    #[serde(rename_all = "camelCase")]
    HistorySynced { conv: String },
}

#[cfg(test)]
mod prefs_tests {
    use super::Prefs;

    #[test]
    fn update_checks_are_off_by_default() {
        assert!(!Prefs::default().auto_update_checks);
        assert!(!Prefs::direct().auto_update_checks);
    }

    /// Profiles saved before 0.4 carry `autoUpdate: true`, the old default,
    /// from a time when no build had an update address. It must not turn
    /// the new automatic checks on.
    #[test]
    fn old_auto_update_key_does_not_turn_checks_on() {
        let p: Prefs = serde_json::from_str(r#"{"autoLockMinutes":5,"autoUpdate":true}"#).unwrap();
        assert!(!p.auto_update_checks);
        assert_eq!(p.auto_lock_minutes, 5);
        let p: Prefs = serde_json::from_str(r#"{"autoUpdateChecks":true}"#).unwrap();
        assert!(p.auto_update_checks);
    }
}
