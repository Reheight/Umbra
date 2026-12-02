//! JSON-facing types shared with the UI (camelCase, hex-string IDs).

use serde::{Deserialize, Serialize};
use umbra_ledger::{Action, ChannelKind, GovModel, Perms, VoteChoice};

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
    /// Relays only, through SOCKS5 (Tor). No P2P, so peers never learn your IP.
    High,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub relays: Vec<String>,
    pub anonymity: Anonymity,
    pub socks5: Option<String>,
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
            p2p_bootstrap: vec![],
            linked_personas: false,
            // No third-party STUN by default: it would reveal call activity and
            // IPs to an outside operator. Communities run their own STUN/TURN.
            ice_servers: vec![],
        }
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
}

impl Default for Prefs {
    fn default() -> Self {
        Self { auto_lock_minutes: 15, lock_with_system: true, notifications: NotifyMode::Private, notify_on: NotifyOn::Mentions }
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

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelDto {
    pub id: String,
    pub name: String,
    pub kind: &'static str,
    pub topic: String,
    pub category: String,
    pub position: u32,
}

impl ChannelDto {
    pub fn from(c: &umbra_ledger::Channel) -> Self {
        Self {
            id: hx(&c.id),
            name: c.name.clone(),
            kind: match c.kind {
                ChannelKind::Text => "text",
                ChannelKind::Voice => "voice",
                ChannelKind::Announcement => "announcement",
            },
            topic: c.topic.clone(),
            category: c.category.clone(),
            position: c.position,
        }
    }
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
    pub channels: Vec<ChannelDto>,
    /// Notifications are silenced for this conversation on this device.
    pub muted: bool,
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
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberDto {
    pub id: String,
    pub name: String,
    pub roles: Vec<String>,
    pub color: Option<u32>,
    pub timeout_until: u64,
    pub fingerprint: String,
    pub delegate: Option<String>,
    pub joined: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleDto {
    pub id: String,
    pub name: String,
    pub color: u32,
    pub perms: u64,
    pub position: u32,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TallyDto {
    pub yes: u64,
    pub no: u64,
    pub abstain: u64,
    pub eligible: u64,
    pub passes: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalDto {
    pub id: String,
    pub author: String,
    pub author_name: String,
    pub summary: String,
    pub rationale: String,
    pub created: u64,
    pub expires: u64,
    pub enacted: bool,
    pub expired: bool,
    pub my_vote: Option<VoteChoice>,
    pub tally: TallyDto,
    pub votes: Vec<(String, String, VoteChoice)>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModLogDto {
    pub op: String,
    pub ts: u64,
    pub actor: String,
    pub actor_name: String,
    pub summary: String,
    pub via_proposal: Option<String>,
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
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GovModelDto {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub threshold: Option<u8>,
    pub quorum: Option<u8>,
    pub pass: Option<u8>,
}

impl From<GovModel> for GovModelDto {
    fn from(m: GovModel) -> Self {
        match m {
            GovModel::FounderLed => Self { kind: "founderLed", threshold: None, quorum: None, pass: None },
            GovModel::Council { threshold } => Self { kind: "council", threshold: Some(threshold), quorum: None, pass: None },
            GovModel::Democracy { quorum_pct, pass_pct } => {
                Self { kind: "democracy", threshold: None, quorum: Some(quorum_pct), pass: Some(pass_pct) }
            }
            GovModel::Liquid { quorum_pct, pass_pct } => {
                Self { kind: "liquid", threshold: None, quorum: Some(quorum_pct), pass: Some(pass_pct) }
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum GovModelInput {
    FounderLed,
    Council { threshold: u8 },
    Democracy { quorum: u8, pass: u8 },
    Liquid { quorum: u8, pass: u8 },
}

impl From<GovModelInput> for GovModel {
    fn from(m: GovModelInput) -> Self {
        match m {
            GovModelInput::FounderLed => GovModel::FounderLed,
            GovModelInput::Council { threshold } => GovModel::Council { threshold },
            GovModelInput::Democracy { quorum, pass } => GovModel::Democracy { quorum_pct: quorum, pass_pct: pass },
            GovModelInput::Liquid { quorum, pass } => GovModel::Liquid { quorum_pct: quorum, pass_pct: pass },
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommunityDto {
    pub id: String,
    pub name: String,
    pub is_dm: bool,
    pub status: &'static str,
    pub my_id: String,
    pub my_perms: u64,
    pub model: GovModelDto,
    pub rules: String,
    pub members: Vec<MemberDto>,
    pub roles: Vec<RoleDto>,
    pub channels: Vec<ChannelDto>,
    pub proposals: Vec<ProposalDto>,
    pub mod_log: Vec<ModLogDto>,
    pub invites: Vec<InviteDto>,
    pub banned: Vec<(String, String)>,
    pub relays: Vec<String>,
    pub epoch: u64,
    pub ledger_ops: usize,
    pub founder: String,
    /// Shared blocklist URLs from community policy, and how many hashes the
    /// last successful fetch gave this device.
    pub blocklists: Vec<String>,
    pub blocked_hashes: usize,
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
    /// Someone else's message that @-mentions the local user or replies to them.
    pub mentions_me: bool,
}

/// UI → core: actions with string IDs.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ActionInput {
    CreateChannel { name: String, kind: String, topic: String, category: String },
    EditChannel { id: String, name: String, topic: String, category: String },
    DeleteChannel { id: String },
    CreateRole { name: String, color: u32, perms: u64 },
    EditRole { id: String, name: String, color: u32, perms: u64 },
    DeleteRole { id: String },
    AssignRole { member: String, role: String },
    UnassignRole { member: String, role: String },
    Kick { member: String, reason: String },
    Ban { member: String, reason: String },
    Unban { member: String },
    Timeout { member: String, minutes: u64, reason: String },
    DeleteMessage { channel: String, message: String, reason: String },
    RestoreMessage { channel: String, message: String },
    SetGovernance { model: GovModelInput },
    SetRelays { relays: Vec<String> },
    SetBlocklists { lists: Vec<String> },
    SetRules { rules: String },
    Rename { name: String },
}

impl ActionInput {
    pub fn into_action(self, now_ms: u64) -> Result<Action, CoreError> {
        let rid = || -> [u8; 16] { umbra_crypto::random_bytes() };
        Ok(match self {
            ActionInput::CreateChannel { name, kind, topic, category } => Action::CreateChannel {
                id: rid(),
                name,
                kind: match kind.as_str() {
                    "voice" => ChannelKind::Voice,
                    "announcement" => ChannelKind::Announcement,
                    _ => ChannelKind::Text,
                },
                topic,
                category,
            },
            ActionInput::EditChannel { id, name, topic, category } => {
                Action::EditChannel { id: unhex(&id)?, name, topic, category }
            }
            ActionInput::DeleteChannel { id } => Action::DeleteChannel { id: unhex(&id)? },
            ActionInput::CreateRole { name, color, perms } => {
                Action::CreateRole { id: rid(), name, color, perms: Perms::from_bits_truncate(perms) }
            }
            ActionInput::EditRole { id, name, color, perms } => {
                Action::EditRole { id: unhex(&id)?, name, color, perms: Perms::from_bits_truncate(perms) }
            }
            ActionInput::DeleteRole { id } => Action::DeleteRole { id: unhex(&id)? },
            ActionInput::AssignRole { member, role } => Action::AssignRole { member: unhex(&member)?, role: unhex(&role)? },
            ActionInput::UnassignRole { member, role } => {
                Action::UnassignRole { member: unhex(&member)?, role: unhex(&role)? }
            }
            ActionInput::Kick { member, reason } => Action::Kick { member: unhex(&member)?, reason },
            ActionInput::Ban { member, reason } => Action::Ban { member: unhex(&member)?, reason },
            ActionInput::Unban { member } => Action::Unban { member: unhex(&member)? },
            ActionInput::Timeout { member, minutes, reason } => {
                Action::Timeout { member: unhex(&member)?, until_ts: now_ms + minutes.min(60 * 24 * 28) * 60_000, reason }
            }
            ActionInput::DeleteMessage { channel, message, reason } => {
                Action::DeleteMessage { channel: unhex(&channel)?, message: unhex(&message)?, reason }
            }
            ActionInput::RestoreMessage { channel, message } => {
                Action::RestoreMessage { channel: unhex(&channel)?, message: unhex(&message)? }
            }
            ActionInput::SetGovernance { model } => Action::SetGovernance { model: model.into() },
            ActionInput::SetRelays { relays } => Action::SetRelays { relays },
            ActionInput::SetBlocklists { lists } => Action::SetBlocklists { lists },
            ActionInput::SetRules { rules } => Action::SetRules { rules },
            ActionInput::Rename { name } => Action::Rename { name },
        })
    }
}

/// Human-readable action summary for proposals and the audit log.
pub fn describe(a: &Action, name_of: &dyn Fn(&[u8; 32]) -> String, chan_of: &dyn Fn(&[u8; 16]) -> String) -> String {
    match a {
        Action::CreateChannel { name, kind, .. } => format!("Create {kind:?} channel #{name}").to_lowercase(),
        Action::EditChannel { id, name, .. } => format!("Edit channel #{} → #{name}", chan_of(id)),
        Action::DeleteChannel { id } => format!("Delete channel #{}", chan_of(id)),
        Action::CreateRole { name, .. } => format!("Create role “{name}”"),
        Action::EditRole { name, .. } => format!("Edit role “{name}”"),
        Action::DeleteRole { .. } => "Delete a role".into(),
        Action::AssignRole { member, .. } => format!("Grant a role to {}", name_of(member)),
        Action::UnassignRole { member, .. } => format!("Remove a role from {}", name_of(member)),
        Action::Kick { member, reason } => format!("Kick {} ({reason})", name_of(member)),
        Action::Ban { member, reason } => format!("Ban {} ({reason})", name_of(member)),
        Action::Unban { member } => format!("Unban {}", name_of(member)),
        Action::Timeout { member, reason, .. } => format!("Time out {} ({reason})", name_of(member)),
        Action::DeleteMessage { channel, reason, .. } => format!("Remove a message in #{} ({reason})", chan_of(channel)),
        Action::RestoreMessage { channel, .. } => format!("Restore a message in #{}", chan_of(channel)),
        Action::SetGovernance { model } => format!("Change governance to {}", model_name(model)),
        Action::SetRelays { relays } => format!("Use relays: {}", relays.join(", ")),
        Action::SetBlocklists { lists } => format!("Subscribe to {} blocklist(s)", lists.len()),
        Action::SetRules { .. } => "Update community rules".into(),
        Action::Rename { name } => format!("Rename community to “{name}”"),
    }
}

pub fn model_name(m: &GovModel) -> String {
    match m {
        GovModel::FounderLed => "founder-led".into(),
        GovModel::Council { threshold } => format!("council ({threshold} approvals)"),
        GovModel::Democracy { quorum_pct, pass_pct } => format!("democracy ({quorum_pct}% quorum, {pass_pct}% to pass)"),
        GovModel::Liquid { quorum_pct, pass_pct } => format!("liquid democracy ({quorum_pct}% quorum, {pass_pct}% to pass)"),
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
    pub from_name: String,
    pub fingerprint: String,
    pub greeting: String,
    pub received: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusDto {
    pub relays: Vec<(String, bool)>,
    pub peers: usize,
    pub anonymity: Anonymity,
}

/// Events pushed to the UI.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum CoreEvent {
    #[serde(rename_all = "camelCase")]
    MessageUpserted { conv: String, message: MessageDto },
    #[serde(rename_all = "camelCase")]
    ConvUpdated { conv: String },
    ConvListChanged,
    #[serde(rename_all = "camelCase")]
    Typing { conv: String, channel: String, member: String, name: String },
    #[serde(rename_all = "camelCase")]
    Call { conv: String, channel: String, call_id: String, from: String, from_name: String, signal: CallSignalDto },
    #[serde(rename_all = "camelCase")]
    EpochChanged { conv: String, epoch: u64 },
    #[serde(rename_all = "camelCase")]
    RelayStatus { url: String, connected: bool, error: Option<String> },
    Peers { count: usize },
    DmRequest(DmRequestDto),
    Notice { level: &'static str, text: String },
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
