use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use base64::Engine as _;
use parking_lot::Mutex as PMutex;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, broadcast, mpsc};
use umbra_crypto::{
    identity::{ContactCard, Persona, RootSecret},
    kdf::PassphraseParams,
    mls::{Incoming, Mls, MlsGroup, MlsIdentity, UmbraMlsProvider},
    sig::fingerprint,
};
use umbra_ledger::{
    ChannelId, Effect, Founding, GovModel, Ledger, MemberId, MessageId, OpHash, OpKind, PROTO_MAX, PROTO_V4, Perms, SignedOp, Snapshot,
};
use umbra_net::{
    NetConfig, NetEvent, NetHub, Source,
    hop::{HopConfig, HopNet},
    hub::CursorFn,
};
use umbra_proto::{
    AppBody, AppMessage, Attachment, CallKind, CallSignal, DirectBody, DmInvitePayload, Envelope, Invite, JoinAccept, JoinAcceptV4, JoinBundle,
    JoinRequest, MailboxId,
    RoutingSecret, Wire, now_ms, period_of, relay_api::FetchRequest,
};
use umbra_store::{SlotInfo, SlotParams, Store, Unlock};
use zeroize::Zeroizing;

use crate::{
    CoreError, Result,
    api::*,
    backup,
    conv::{Conv, ConvId, ConvRecord, ConvStatus, Intent, PendingCommit, RetryItem, StoredMessage},
    markdown,
};

mod calls;
mod chans;
mod closing;
mod devices;
mod emoji;
mod friends;
mod backfill;
mod debug;
pub use debug::DebugGroup;
mod footprint;
mod hosting;
mod rejoin;
mod tor;
mod v4;
mod v5;
use devices::{DeviceEntry, Pairing, PendingDevice};

const MAX_RETRY: usize = 2000;
const RETRY_KEEP_MS: u64 = 86_400_000;
const COMMIT_TIMEOUT_MS: u64 = 45_000;
const RELAY_WARN_EVERY_MS: u64 = 60_000;
const SELF_UPDATE_EVERY_MS: u64 = 7 * 86_400_000;
const CHUNK: usize = 1024 * 1024 - 64;
/// Chunk size for what every relay must carry, whether or not it takes files.
const SMALL_CHUNK: usize = 256 * 1024 - 64;
/// Most chunks a join bundle may have (about 128 MiB).
const MAX_BUNDLE_CHUNKS: u32 = 512;
pub const MAX_FILE: usize = 25 * 1024 * 1024;
/// A received message may raise our Lamport clock by at most this much, and
/// the clock never passes [`LAMPORT_CAP`], so one sender cannot wrap it or
/// push everyone's counter out of range.
const LAMPORT_STEP: u64 = 1 << 20;
const LAMPORT_CAP: u64 = 1 << 62;
/// A message cannot claim to be older than relays keep traffic (plus slack),
/// nor more than a minute newer than our clock.
const MAX_MESSAGE_AGE_MS: u64 = 15 * 86_400_000;
const MAX_CLOCK_AHEAD_MS: u64 = 60_000;

/// KeyPackages published for one purpose that may still be in use, newest last.
type PublishedKeyPackages = Vec<(u64, Vec<u8>)>;
/// How long a published KeyPackage stays usable. Whoever lets us in uses the
/// latest one they were shown, but may already be acting on an earlier one.
const KEY_PACKAGE_KEEP_MS: u64 = 15 * 60_000;

/// Make a KeyPackage for `purpose`, forgetting those made for it that have
/// gone unused for [`KEY_PACKAGE_KEEP_MS`]. A device that keeps asking to be
/// let in somewhere publishes a new KeyPackage each time, and the old ones
/// (with their private keys) must not pile up.
pub(crate) fn renew_key_package(mls: &Mls, store: &Store, id: &MlsIdentity, purpose: &str) -> Result<Vec<u8>> {
    let key = format!("kp/{purpose}");
    let now = now_ms();
    let mut list: PublishedKeyPackages = store.get(&key).ok().flatten().unwrap_or_default();
    list.retain(|(made, old)| {
        let keep = now.saturating_sub(*made) < KEY_PACKAGE_KEEP_MS;
        if !keep {
            let _ = mls.discard_key_package(old);
        }
        keep
    });
    let kp = mls.key_package(id)?;
    list.push((now, kp.clone()));
    store.put(&key, &list)?;
    Ok(kp)
}

/// Forget every unused KeyPackage published for purposes under `prefix`.
pub(crate) fn drop_key_packages(mls: &Mls, store: &Store, prefix: &str) -> Result<()> {
    for k in store.keys_with_prefix(&format!("kp/{prefix}"))? {
        for (_, old) in store.get::<PublishedKeyPackages>(&k).ok().flatten().unwrap_or_default() {
            let _ = mls.discard_key_package(&old);
        }
        store.delete(&k)?;
    }
    Ok(())
}

/// The Lamport value we accept from a message, given our own clock.
fn clamp_lamport(local: u64, claimed: u64) -> u64 {
    // A device that has seen nothing yet takes the first value it is shown.
    let ceiling = if local == 0 { LAMPORT_CAP } else { local.saturating_add(LAMPORT_STEP).min(LAMPORT_CAP) };
    claimed.min(ceiling)
}

/// The timestamp we record for a message that claims `claimed`.
fn clamp_ts(claimed: u64, now: u64) -> u64 {
    claimed.clamp(now.saturating_sub(MAX_MESSAGE_AGE_MS), now + MAX_CLOCK_AHEAD_MS)
}

/// How far a typing signal's time may be from our clock and still be shown.
/// Wide enough for slow routes (Tor) and small clock differences; anything
/// older was fetched late, such as relay catch-up after being offline.
const TYPING_LIVE_MS: u64 = 15_000;

/// Whether a typing signal sent at `ts` means the member is typing now.
fn typing_is_live(ts: u64, now: u64) -> bool {
    now.saturating_sub(ts) <= TYPING_LIVE_MS && ts.saturating_sub(now) <= TYPING_LIVE_MS
}
/// How often one member's LedgerSync is answered by this device, at most.
const SYNC_ANSWER_GAP_MS: u64 = 15_000;
/// Shared blocklists: refresh interval, retry after a failure, size limits.
const BLOCKLIST_REFRESH_MS: u64 = 6 * 3_600_000;
const BLOCKLIST_RETRY_MS: u64 = 15 * 60_000;
const BLOCKLIST_MAX_BYTES: usize = 8 * 1024 * 1024;
const BLOCKLIST_MAX_HASHES: usize = 200_000;
/// Cached attachment files are left out of backups (they can be fetched again).
const BACKUP_SKIP: &[&str] = &["file/"];

/// A community's fetched blocklist, as persisted.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct BlocklistRecord {
    lists: Vec<String>,
    hashes: Vec<[u8; 32]>,
}

/// In-memory blocklist state for one community.
#[derive(Default)]
struct Blocklist {
    /// The policy URLs these hashes were fetched for.
    lists: Vec<String>,
    hashes: Arc<HashSet<[u8; 32]>>,
    last_attempt: u64,
    ok: bool,
    fetching: bool,
}

/// One hash per line: 64 hex characters (SHA-256 of the file), optionally
/// followed by a comment. Lines starting with `#` are ignored.
pub fn parse_blocklist(text: &str) -> Vec<[u8; 32]> {
    text.lines()
        .filter_map(|l| {
            let tok = l.split('#').next()?.split_whitespace().next()?;
            (tok.len() == 64).then(|| hex::decode(tok).ok()?.try_into().ok()).flatten()
        })
        .take(BLOCKLIST_MAX_HASHES)
        .collect()
}

/// Stored with postcard under "profile", in the layout 0.3.2 and earlier
/// wrote ([`Settings`]' binary form leaves out the route), so older versions
/// still read it. The route, device-local, is stored on its own as JSON
/// under "route" (see [`save_profile`]).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Profile {
    display_name: String,
    settings: Settings,
}

/// A profile as written by development builds between the route's arrival
/// and the fix to its storage: `route` sat inside the settings, after
/// `socks5`, which older versions cannot read.
#[derive(Deserialize)]
struct InterimProfile {
    display_name: String,
    relays: Vec<String>,
    anonymity: Anonymity,
    socks5: Option<String>,
    route: Option<NetRoute>,
    p2p_bootstrap: Vec<String>,
    linked_personas: bool,
    ice_servers: Vec<String>,
}

fn save_profile(store: &Store, p: &Profile) -> Result<()> {
    store.put("profile", p)?;
    store.put_raw(
        "route",
        &serde_json::to_vec(&p.settings.route).expect("serializable"),
    )?;
    Ok(())
}

/// Reads the stored profile. With a stored route it was written by
/// [`save_profile`]. Without, it is from 0.3.2 or earlier, or from an
/// interim development build; either way it is rewritten in the current
/// form.
fn load_profile(store: &Store) -> Result<Profile> {
    let raw = store.get_raw("profile")?.ok_or(CoreError::NoProfile)?;
    let enc = |e: String| CoreError::from(umbra_store::StoreError::Encoding(e));
    if let Some(route) = store.get_raw("route")? {
        let mut p: Profile = postcard::from_bytes(&raw).map_err(|e| enc(e.to_string()))?;
        p.settings.route = serde_json::from_slice(&route).unwrap_or(None);
        return Ok(p);
    }
    let p = decode_legacy_profile(&raw).map_err(enc)?;
    save_profile(store, &p)?;
    Ok(p)
}

/// A profile stored without a route: the 0.3.2 layout, or the interim one.
/// A layout counts only if it accounts for every byte and every string in
/// it is free of control characters (relay and server addresses, a name):
/// that tells the two apart.
fn decode_legacy_profile(raw: &[u8]) -> std::result::Result<Profile, String> {
    fn clean(s: &str) -> bool {
        !s.chars().any(char::is_control)
    }
    fn plausible(p: &Profile) -> bool {
        let s = &p.settings;
        clean(&p.display_name)
            && s.relays
                .iter()
                .chain(&s.p2p_bootstrap)
                .chain(&s.ice_servers)
                .all(|x| clean(x))
            && s.socks5.as_deref().is_none_or(clean)
    }
    if let Ok((p, rest)) = postcard::take_from_bytes::<Profile>(raw)
        && rest.is_empty()
        && plausible(&p)
    {
        return Ok(p);
    }
    if let Ok((i, rest)) = postcard::take_from_bytes::<InterimProfile>(raw) {
        let p = Profile {
            display_name: i.display_name,
            settings: Settings {
                relays: i.relays,
                anonymity: i.anonymity,
                socks5: i.socks5,
                route: i.route,
                p2p_bootstrap: i.p2p_bootstrap,
                linked_personas: i.linked_personas,
                ice_servers: i.ice_servers,
            },
        };
        if rest.is_empty() && plausible(&p) {
            return Ok(p);
        }
    }
    // The 0.3.2 layout's error says more.
    postcard::from_bytes::<Profile>(raw).map_err(|e| e.to_string())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingJoin {
    id: [u8; 16],
    invite: Invite,
    reply_secret: [u8; 32],
    linked: bool,
    display_name: String,
    created: u64,
    is_dm: bool,
    /// Told the community still counts us in, and sent our leave: once.
    #[serde(default)]
    left_stale: bool,
    /// Told our seat there is still in use: ask again at this time (ms).
    #[serde(default)]
    wait_until: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DmRequest {
    id: [u8; 16],
    payload: DmInvitePayload,
    received: u64,
}

#[derive(Clone, Copy, Debug)]
enum Route {
    Conv { id: ConvId, idx: usize },
    Invite { conv: ConvId, invite: [u8; 16] },
    JoinReply { pending: [u8; 16] },
    Inbox,
    /// Messages between our own devices.
    SelfSync,
    /// A sibling's answer to this device asking into a conversation.
    DeviceReply { conv: ConvId },
    /// The new device's answer to a link code we are showing.
    Pair,
}

struct Out {
    relays: Vec<String>,
    env: Envelope,
    gossip: bool,
}

/// What a join accept delivers, in the old format or the chunked one.
struct Admission {
    welcome: Vec<u8>,
    community: ConvId,
    genesis: OpHash,
    routing: RoutingSecret,
    relays: Vec<String>,
    is_dm: bool,
    snapshot: Option<Snapshot>,
    ops: Vec<SignedOp>,
    /// The MLS tree, when the Welcome came without it.
    tree: Option<Vec<u8>>,
}

impl From<JoinAccept> for Admission {
    fn from(a: JoinAccept) -> Self {
        Self {
            welcome: a.welcome,
            community: a.community,
            genesis: a.genesis,
            routing: a.routing,
            relays: clean_relays(&a.relays),
            is_dm: a.is_dm,
            snapshot: None,
            ops: a.ledger,
            tree: None,
        }
    }
}

impl Admission {
    fn v4(head: JoinAcceptV4, bundle: JoinBundle) -> Self {
        Self {
            welcome: head.welcome,
            community: head.community,
            genesis: head.genesis,
            routing: head.routing,
            relays: clean_relays(&head.relays),
            is_dm: head.is_dm,
            snapshot: bundle.snapshot,
            ops: bundle.ops,
            tree: Some(bundle.tree),
        }
    }

    /// The ledger this accept delivers, with everything checked that can
    /// be: rooted in the expected genesis, every op signed, and a snapshot
    /// signed along its spine by the owners of the time.
    fn ledger(&mut self) -> Result<Ledger> {
        let mut ledger = match self.snapshot.take() {
            Some(snap) => Ledger::from_snapshot(self.community, self.genesis, snap, true)
                .map_err(|e| CoreError::Denied(format!("join accept: {e}")))?,
            None => Ledger::new(self.community, self.genesis),
        };
        let mut ops = std::mem::take(&mut self.ops);
        ops.sort_by_key(|o| o.op.lamport);
        for op in ops {
            let _ = ledger.insert(op);
        }
        Ok(ledger)
    }

    /// Join the MLS group, which must be this community's.
    fn join(&self, mls: &Mls) -> Result<MlsGroup> {
        Ok(match &self.tree {
            Some(tree) => mls.join_with_tree(&self.welcome, &self.community, tree)?,
            None => mls.join_expecting(&self.welcome, &self.community)?,
        })
    }
}

/// Seal `data` in chunks under `key`, one relay blob each.
fn seal_chunks(key: &[u8; 32], data: &[u8], size: usize) -> Vec<Envelope> {
    let rs = file_routing(key);
    data.chunks(size).enumerate().map(|(i, c)| rs.seal(i as u64, &Wire::Chunk(c.to_vec()))).collect()
}

/// Whether an attachment's numbers agree with each other and the limits.
fn attachment_ok(a: &Attachment) -> bool {
    a.size > 0 && a.size <= MAX_FILE as u64 && a.chunks as u64 == a.size.div_ceil(CHUNK as u64)
}

struct St {
    mls: Mls,
    convs: HashMap<ConvId, Conv>,
    pending_joins: HashMap<[u8; 16], PendingJoin>,
    /// Conversations a sibling device is in and this one is waiting to be added to.
    pending_devices: HashMap<ConvId, PendingDevice>,
    dm_requests: HashMap<[u8; 16], DmRequest>,
    routes: HashMap<MailboxId, (Route, u64)>,
    profile: Profile,
    period: u64,
    /// Join requests from people the ledger still counts as members, held
    /// until their leave arrives.
    stale_joins: HashMap<(ConvId, MemberId), JoinRequest>,
}

struct Inner {
    /// When "couldn't reach any relay" was last shown, so it shows once.
    relay_warned: std::sync::atomic::AtomicU64,
    store: Store,
    root: RootSecret,
    home: Persona,
    st: Mutex<St>,
    net: PMutex<Option<NetHub>>,
    /// The hop network, with the settings it was started for.
    hop: PMutex<Option<(HopKey, HopNet)>>,
    prefs: PMutex<Prefs>,
    muted: PMutex<HashSet<ConvId>>,
    /// DMs closed on this person's devices, with when: see [`closing`].
    closed: PMutex<HashMap<ConvId, u64>>,
    blocklists: PMutex<HashMap<ConvId, Blocklist>>,
    friends: PMutex<friends::Friends>,
    /// Last accepted message time per (conversation, channel, sender), for slowmode.
    slowmode: PMutex<HashMap<(ConvId, ChannelId, MemberId), u64>>,
    /// Calls this device is in, by (conversation, voice channel).
    calls: PMutex<HashMap<(ConvId, ChannelId), calls::CallSession>>,
    /// This device, as created (its ID and leaf kind never change).
    device: DeviceEntry,
    /// Every device linked to this identity, this one included.
    devices: PMutex<Vec<DeviceEntry>>,
    pairing: PMutex<Option<Pairing>>,
    last_announce: PMutex<u64>,
    /// A relay this computer hosts, as `(address here, address others use)`:
    /// what goes to other people names the second.
    public_relay: PMutex<Option<(String, String)>>,
    /// The Tor in use, if any (see [`tor`]).
    tor: PMutex<Option<tor::TorUse>>,
    /// When each member was last heard from in each community, as
    /// (latest, latest written to disk). See [`rejoin`].
    active: PMutex<HashMap<(ConvId, MemberId), (u64, u64)>>,
    events: broadcast::Sender<CoreEvent>,
    #[allow(dead_code)]
    data_dir: PathBuf,
    /// Short-lived tasks that hold the whole engine (fetching a join bundle
    /// or history, syncing linked devices): aborted by [`Core::shutdown`],
    /// so none keeps the store's key and the decrypted state alive past a lock.
    tasks: PMutex<Vec<umbra_net::rt::JoinHandle<()>>>,
    /// Set by [`Core::shutdown`]: tasks started after it are aborted at once.
    shut: std::sync::atomic::AtomicBool,
}

/// The client engine. Cheap to clone.
#[derive(Clone)]
pub struct Core {
    inner: Arc<Inner>,
}

enum Handled {
    Done,
    /// Can't be processed yet (future epoch, unknown sender): retry later.
    Defer,
}

fn db_path(dir: &Path) -> PathBuf {
    dir.join("umbra.db")
}

fn mailbox_hex(m: &MailboxId) -> String {
    hex::encode(&m[..6])
}

impl Core {
    pub fn profile_exists(data_dir: &Path) -> bool {
        Store::exists(&db_path(data_dir))
    }

    /// Create a new profile. Returns the core and the 24-word recovery phrase.
    pub async fn create(
        data_dir: &Path,
        passphrase: &str,
        display_name: &str,
        settings: Settings,
        params: PassphraseParams,
    ) -> Result<(Self, String)> {
        Self::create_with(data_dir, passphrase, display_name, settings, Prefs::default(), params).await
    }

    /// [`Core::create`] with this device's preferences set from the start,
    /// so the first connection already follows them.
    pub async fn create_with(
        data_dir: &Path,
        passphrase: &str,
        display_name: &str,
        settings: Settings,
        prefs: Prefs,
        params: PassphraseParams,
    ) -> Result<(Self, String)> {
        Self::create_from(data_dir, passphrase, display_name, settings, prefs, params, RootSecret::generate()).await
    }

    /// Restore a profile from its recovery phrase (group memberships are not
    /// recoverable, since MLS state is device-local; communities must re-invite).
    pub async fn restore(
        data_dir: &Path,
        passphrase: &str,
        mnemonic: &str,
        display_name: &str,
        settings: Settings,
        prefs: Prefs,
        params: PassphraseParams,
    ) -> Result<Self> {
        let root = RootSecret::from_mnemonic(mnemonic)?;
        Ok(Self::create_from(data_dir, passphrase, display_name, settings, prefs, params, root).await?.0)
    }

    async fn create_from(
        data_dir: &Path,
        passphrase: &str,
        display_name: &str,
        settings: Settings,
        prefs: Prefs,
        params: PassphraseParams,
        root: RootSecret,
    ) -> Result<(Self, String)> {
        if Self::profile_exists(data_dir) {
            return Err(CoreError::ProfileExists);
        }
        Store::prepare_dir(data_dir).map_err(|e| CoreError::BadInput(e.to_string()))?;
        let store = Store::open(&db_path(data_dir), passphrase, params)?;
        store.put_raw("root", root.as_bytes())?;
        save_profile(&store, &Profile { display_name: clean_name(display_name), settings })?;
        store.put_raw("prefs", &serde_json::to_vec(&clean_prefs(prefs)).map_err(|e| CoreError::BadInput(e.to_string()))?)?;
        let mnemonic = root.mnemonic().to_string();
        drop(store);
        Ok((Self::unlock(data_dir, passphrase, params).await?, mnemonic))
    }

    pub async fn unlock(data_dir: &Path, passphrase: &str, params: PassphraseParams) -> Result<Self> {
        Self::unlock_with(data_dir, Unlock::Passphrase { passphrase, second: None }, params).await
    }

    /// The unlock methods enrolled for the profile in `data_dir`, readable
    /// while locked.
    pub fn unlock_methods(data_dir: &Path, params: PassphraseParams) -> Result<Vec<SlotInfo>> {
        if !Self::profile_exists(data_dir) {
            return Err(CoreError::NoProfile);
        }
        Ok(Store::slots_at(&db_path(data_dir), params)?)
    }

    /// Seconds until the next unlock attempt is allowed after repeated failures.
    pub fn retry_after(data_dir: &Path) -> u64 {
        if !Self::profile_exists(data_dir) {
            return 0;
        }
        Store::retry_after(&db_path(data_dir)).unwrap_or(0)
    }

    /// Unlock with any enrolled method (passphrase, device, Hello, hardware key).
    pub async fn unlock_with(data_dir: &Path, unlock: Unlock<'_>, params: PassphraseParams) -> Result<Self> {
        if !Self::profile_exists(data_dir) {
            return Err(CoreError::NoProfile);
        }
        let store = Store::open_with(&db_path(data_dir), unlock, params)?;
        let root_bytes: [u8; 32] = store
            .get_raw("root")?
            .ok_or(CoreError::NoProfile)?
            .try_into()
            .map_err(|_| CoreError::NotFound("root secret"))?;
        let root = RootSecret::from_bytes(root_bytes);
        let profile = load_profile(&store)?;
        // MLS state is one row per key. A profile from an older version, or
        // one just restored from a backup, still has it as a single value:
        // move it into rows once.
        let provider = match store.get_raw("mls")? {
            Some(b) => {
                let p = UmbraMlsProvider::restore(&b)?;
                let (rows, _) = p.take_changes();
                store.mls_import(&rows)?;
                p
            }
            None => UmbraMlsProvider::from_rows(store.mls_load()?),
        };
        let mls = Mls::new(provider);

        let conv_keys = store.keys_with_prefix("conv/")?;
        let device = devices::load_device(&store, !conv_keys.is_empty())?;
        let registry = devices::load_registry(&store, &device)?;
        let pending_devices = devices::load_pending(&store)?;

        let mut convs = HashMap::new();
        for key in conv_keys {
            let Some(rec) = store.get::<ConvRecord>(&key)? else { continue };
            let persona = root.community_persona(&rec.id, rec.linked);
            let mid = MlsIdentity::for_device(&persona, device.leaf());
            let mut group = mls.load_group(&rec.id)?;
            // A pending commit without its in-memory metadata can't be finalized
            // safely: discard it, and the persisted intent will be retried.
            if let Some(g) = group.as_mut()
                && mls.has_pending_commit(g) {
                    let _ = mls.clear_pending(g);
                }
            // Old ops are dropped after checkpoints: then the ledger starts
            // from the snapshot stored at the time.
            let snapshot = store.get::<Snapshot>(&format!("snap/{}", hx(&rec.id))).ok().flatten();
            let mut ledger = snapshot
                .and_then(|s| Ledger::from_snapshot(rec.id, rec.genesis, s, false).ok())
                .unwrap_or_else(|| Ledger::new(rec.id, rec.genesis));
            // These ops were verified when they were first received, and the
            // store authenticates every row, so signatures aren't re-checked.
            ledger.load_trusted(store.ops(&rec.id)?.iter().filter_map(|b| SignedOp::decode(b).ok()).collect());
            let mut conv = Conv::new(rec, persona, mid, group, ledger);
            // Messages that could not be processed yet when the app closed.
            let prefix = format!("retry/{}/", hx(&conv.rec.id));
            for key in store.keys_with_prefix(&prefix)? {
                if let (Ok(env_id), Ok(Some(mls))) = (unhex::<32>(&key[prefix.len()..]), store.get_raw(&key)) {
                    conv.retry.push(RetryItem { mls, env_id, first_seen: now_ms(), attempts: 0 });
                }
            }
            Self::load_chans(&store, &mls, &mut conv)?;
            convs.insert(conv.rec.id, conv);
        }
        // One pending join per community: the newest. Older ones (from
        // before this rule) are dropped.
        let mut newest: HashMap<ConvId, PendingJoin> = HashMap::new();
        for key in store.keys_with_prefix("join/")? {
            if let Some(p) = store.get::<PendingJoin>(&key)? {
                let older = match newest.get(&p.invite.community) {
                    Some(cur) if cur.created >= p.created => Some(p),
                    _ => newest.insert(p.invite.community, p),
                };
                if let Some(o) = older {
                    store.delete(&format!("join/{}", hx(&o.id)))?;
                }
            }
        }
        let pending_joins: HashMap<[u8; 16], PendingJoin> = newest.into_values().map(|p| (p.id, p)).collect();
        let mut dm_requests = HashMap::new();
        for key in store.keys_with_prefix("dmreq/")? {
            // Requests saved before they were signed no longer decode, and
            // could not be checked anyway: drop them.
            match store.get::<DmRequest>(&key) {
                Ok(Some(p)) => {
                    dm_requests.insert(p.id, p);
                }
                Ok(None) => {}
                Err(_) => store.delete(&key)?,
            }
        }

        let friends = friends::Friends::load(&store)?;
        let closed = closing::load_closed(&store)?;
        let prefs: Prefs =
            store.get_raw("prefs")?.and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let muted: HashSet<ConvId> =
            store.keys_with_prefix("mute/")?.iter().filter_map(|k| unhex(&k["mute/".len()..]).ok()).collect();
        let mut blocklists = HashMap::new();
        for key in store.keys_with_prefix("blocklist/")? {
            if let (Ok(id), Some(rec)) = (unhex::<32>(&key["blocklist/".len()..]), store.get::<BlocklistRecord>(&key)?) {
                // `last_attempt: 0` makes the first tick refresh it.
                blocklists.insert(
                    id,
                    Blocklist { lists: rec.lists, hashes: Arc::new(rec.hashes.into_iter().collect()), ok: true, ..Default::default() },
                );
            }
        }

        let home = root.home_persona();
        let (events, _) = broadcast::channel(4096);
        let core = Self {
            inner: Arc::new(Inner {
                relay_warned: Default::default(),
                store,
                root,
                home,
                st: Mutex::new(St {
                    mls,
                    convs,
                    pending_joins,
                    pending_devices,
                    stale_joins: HashMap::new(),
                    dm_requests,
                    routes: HashMap::new(),
                    profile,
                    // Zero, so that the first tick does the daily upkeep.
                    period: 0,
                }),
                net: PMutex::new(None),
                hop: PMutex::new(None),
                prefs: PMutex::new(prefs),
                muted: PMutex::new(muted),
                closed: PMutex::new(closed),
                blocklists: PMutex::new(blocklists),
                friends: PMutex::new(friends),
                slowmode: PMutex::new(HashMap::new()),
                active: PMutex::new(HashMap::new()),
                calls: PMutex::new(HashMap::new()),
                device,
                devices: PMutex::new(registry),
                pairing: PMutex::new(None),
                last_announce: PMutex::new(0),
                public_relay: PMutex::new(None),
                tor: PMutex::new(None),
                events,
                data_dir: data_dir.to_owned(),
                tasks: PMutex::new(Vec::new()),
                shut: Default::default(),
            }),
        };
        core.restart_net().await?;
        core.spawn_ticker();
        Ok(core)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.inner.events.subscribe()
    }

    fn emit(&self, e: CoreEvent) {
        let _ = self.inner.events.send(e);
    }

    fn net(&self) -> Option<NetHub> {
        self.inner.net.lock().clone()
    }

    /// Deliver an envelope to someone's inbox: to the relays their contact
    /// card names, and to this profile's own relays as a spare copy (they
    /// may share some). It counts as delivered only when one of *theirs*
    /// took it: a copy on a relay they never read reaches nobody.
    pub(crate) async fn deliver_to_card(&self, theirs: &[String], ours: Vec<String>, mailbox: MailboxId, blob: Vec<u8>, what: &str) -> Result<()> {
        let Some(n) = self.net() else {
            return Err(CoreError::Net(format!("couldn't deliver the {what}: the network is off")));
        };
        let spare: Vec<String> = ours.into_iter().filter(|r| !theirs.contains(r)).collect();
        if !spare.is_empty() {
            let (n2, b2) = (n.clone(), blob.clone());
            self.spawn_owned(async move {
                n2.publish(&spare, mailbox, b2, false).await;
            });
        }
        if n.publish(theirs, mailbox, blob, false).await == 0 {
            return Err(CoreError::Net(format!("couldn't deliver the {what}: none of their relays answered ({})", theirs.join(", "))));
        }
        Ok(())
    }

    /// (Re)create the network hub from current settings.
    ///
    /// Where relay traffic goes, by [`NetRoute`]:
    ///
    /// | route | relay traffic           | call media              | onion relays |
    /// |-------|-------------------------|-------------------------|--------------|
    /// | hops  | hops (direct with 0)    | call hops, or direct    | Tor          |
    /// | tor   | Tor                     | call hops over Tor      | Tor          |
    /// | both  | Tor, then hops          | call hops over Tor      | Tor          |
    ///
    /// "Tor" is the user's own proxy when one is set, else the built-in one.
    /// Whatever a route needs and cannot get, nothing connects: no route
    /// falls back to a more exposed one.
    async fn restart_net(&self) -> Result<()> {
        let settings = self.inner.st.lock().await.profile.settings.clone();
        if let Some(old) = self.inner.net.lock().take() {
            old.shutdown();
        }
        let route = settings.route();
        let custom = settings.custom_proxy().map(str::to_owned);
        let mut blocked = net_blocked(&settings);
        // Tor: the user's own, or the built-in one. Started (without any
        // network traffic) whenever the profile might need it: to route
        // through, or for an onion relay.
        let builtin = match (&blocked, &custom) {
            // A browser runs no Tor of its own (in Tor Browser, the page is
            // already inside Tor).
            _ if cfg!(target_arch = "wasm32") => None,
            (None, None) => match self.builtin_tor() {
                Ok(t) => Some(t),
                Err(e) if route.uses_tor() => {
                    blocked = Some(format!("Tor could not start ({e})"));
                    None
                }
                Err(e) => {
                    tracing::debug!(error = %e, "no Tor: onion relays are unreachable");
                    None
                }
            },
            _ => None,
        };
        let tor_url = custom.clone().or_else(|| builtin.as_ref().map(tor::proxy_url));
        if route.uses_tor()
            && let Some(t) = &builtin
        {
            // It will be needed at once: connect now.
            tor::warm_up(t);
        }
        *self.inner.tor.lock() = (tor_url.is_some()).then(|| tor::TorUse { builtin: builtin.clone(), custom: custom.is_some() });

        // The hop network. With Tor in the route, hops ride on Tor and this
        // device runs no node (listing one would name its address).
        let prefs = self.prefs();
        let over_tor = route.uses_tor();
        let (hops, call_hops, relay_for_others) = match route {
            NetRoute::Hops => (prefs.hops, prefs.call_hops, prefs.relay_for_others),
            NetRoute::Tor => (0, prefs.call_hops, false),
            NetRoute::Both => (prefs.hops, prefs.call_hops, false),
            NetRoute::Gateway => (0, 0, false),
        };
        let want = (blocked.is_none() && (route.uses_tor() || settings.anonymity != Anonymity::High) && (hops > 0 || call_hops > 0 || relay_for_others))
            .then(|| HopKey { hops, call_hops, relay_for_others, port: prefs.node_port, tor: tor_url.clone(), over_tor });
        let stale = self.inner.hop.lock().take_if(|(key, _)| Some(&*key) != want.as_ref());
        if let Some((key, old)) = stale {
            old.shutdown();
            if key.relay_for_others {
                // Let the old node's port go before a new node asks for it.
                umbra_net::rt::sleep(Duration::from_millis(200)).await;
            }
        }
        let mut hop_proxy = None;
        if let Some(key) = want {
            let running = self.inner.hop.lock().as_ref().map(|(_, h)| h.clone());
            let started = match running {
                Some(h) => Ok(h),
                None => HopNet::start(HopConfig {
                    hops: key.hops as usize,
                    call_hops: key.call_hops as usize,
                    relay_for_others: key.relay_for_others,
                    listen: std::net::SocketAddr::from(([0, 0, 0, 0], key.port)),
                    tor: key.tor.clone(),
                    over_tor: key.over_tor,
                    ..Default::default()
                })
                .inspect(|h| {
                    self.watch_hops(h);
                    *self.inner.hop.lock() = Some((key.clone(), h.clone()));
                }),
            };
            match started {
                Ok(h) if key.hops > 0 => hop_proxy = Some(h.proxy_url()),
                Ok(_) => {}
                Err(e) if key.hops > 0 => blocked = Some(format!("the hop network could not start ({e})")),
                Err(e) => tracing::warn!(error = %e, "hop network not started"),
            }
        }
        // Relay traffic: hops when there are any, else Tor in a Tor route,
        // else (hops route, 0 hops) directly.
        let socks5 = match route {
            _ if blocked.is_some() => None,
            NetRoute::Hops | NetRoute::Gateway => hop_proxy,
            NetRoute::Tor => tor_url.clone(),
            NetRoute::Both => hop_proxy.or_else(|| tor_url.clone()),
        };
        if route.uses_tor() && socks5.is_none() && blocked.is_none() && !cfg!(target_arch = "wasm32") {
            blocked = Some("Tor is not available".into());
        }
        // Web edition: every relay through the site's gateway, or only the
        // plain-http ones the page could not open itself. Set before any
        // relay client below is made.
        umbra_net::relay::set_gateway_all(route == NetRoute::Gateway);
        if let Some(why) = &blocked {
            self.emit(CoreEvent::Notice { level: "error", text: format!("Umbra is offline: {why}") });
        }
        // Direct peer-to-peer (gossip, LAN discovery) shows this device's
        // address to other members, so it never starts on its own.
        let inside_tor = cfg!(target_arch = "wasm32") && route == NetRoute::Tor;
        let cfg = NetConfig { socks5, onion_proxy: tor_url, inside_tor, p2p: false, p2p_bootstrap: vec![], blocked };
        let weak = Arc::downgrade(&self.inner);
        let cursors: CursorFn = Arc::new(move |relay: &str, mb: &MailboxId| {
            weak.upgrade().and_then(|i| i.store.cursor(relay, mb).ok()).unwrap_or(0)
        });
        let (hub, rx) = NetHub::new(cfg, cursors).map_err(|e| CoreError::Net(e.to_string()))?;
        *self.inner.net.lock() = Some(hub);
        self.dial_own_relay_directly();
        self.spawn_net_loop(rx);
        let mut st = self.inner.st.lock().await;
        self.refresh_subscriptions(&mut st);
        Ok(())
    }

    /// Tell the app the moment a circuit in use is lost, so calls end with it.
    fn watch_hops(&self, hop: &HopNet) {
        let (weak, mut lost) = (Arc::downgrade(&self.inner), hop.lost());
        umbra_net::rt::spawn(async move {
            while lost.changed().await.is_ok() {
                let Some(inner) = weak.upgrade() else { break };
                Core { inner }.emit(CoreEvent::NetworkCut { reason: "a member carrying your connection went away".into() });
            }
        });
    }

    /// The hop network and the number of hops for call media, when calls
    /// go through hops. `None`: the user turned that off (0 call hops), or
    /// a proxy is in use and no hop network runs.
    pub(crate) fn call_path(&self) -> Option<(HopNet, usize)> {
        self.inner.hop.lock().as_ref().filter(|(k, _)| k.call_hops > 0).map(|(k, h)| (h.clone(), k.call_hops as usize))
    }

    /// The proxy relay traffic goes through right now: the user's, or the
    /// hop network's.
    /// How a request to an address outside the communities (an update
    /// check) may travel: refused while the privacy settings cut the
    /// network, otherwise through the SOCKS5 proxy when one is set.
    pub async fn web_route(&self) -> Result<Option<String>> {
        if let Some(why) = net_blocked(&self.inner.st.lock().await.profile.settings) {
            return Err(CoreError::Net(why));
        }
        // No network running means no settled route either.
        if self.net().is_none() {
            return Err(CoreError::Net("the network is off".into()));
        }
        Ok(self.proxy())
    }

    fn proxy(&self) -> Option<String> {
        self.net().and_then(|n| n.config().socks5.clone())
    }

    fn spawn_net_loop(&self, mut rx: mpsc::Receiver<NetEvent>) {
        let weak = Arc::downgrade(&self.inner);
        umbra_net::rt::spawn(async move {
            while let Some(ev) = rx.recv().await {
                let Some(inner) = weak.upgrade() else { break };
                let core = Core { inner };
                match ev {
                    NetEvent::Blob { source, mailbox, seq, blob } => core.on_blob(source, mailbox, seq, blob).await,
                    NetEvent::RelayStatus { url, connected, error } => {
                        core.emit(CoreEvent::RelayStatus { url, connected, error })
                    }
                    NetEvent::Peers(n) => core.emit(CoreEvent::Peers { count: n }),
                }
            }
        });
    }

    fn spawn_ticker(&self) {
        let weak = Arc::downgrade(&self.inner);
        umbra_net::rt::spawn(async move {
            let mut iv = umbra_net::rt::interval(Duration::from_secs(3));
            loop {
                iv.tick().await;
                let Some(inner) = weak.upgrade() else { break };
                Core { inner }.tick().await;
            }
        });
    }

    async fn tick(&self) {
        let now = now_ms();
        let mut outs = Vec::new();
        let notes;
        {
            let mut st = self.inner.st.lock().await;
            let st = &mut *st;
            let ids: Vec<ConvId> = st.convs.keys().copied().collect();
            for id in ids {
                let conv = st.convs.get_mut(&id).expect("exists");
                if let Some(p) = &conv.pending
                    && now.saturating_sub(p.created) > COMMIT_TIMEOUT_MS {
                        tracing::warn!("commit not confirmed by sequencer; retrying");
                        let p = conv.pending.take().expect("some");
                        if let Some(g) = conv.group.as_mut() {
                            let _ = st.mls.clear_pending(g);
                        }
                        conv.rec.intents.insert(0, p.intent);
                    }
                if conv.rec.status == ConvStatus::Active
                    && conv.group.is_some()
                    && now.saturating_sub(conv.rec.last_self_update) > SELF_UPDATE_EVERY_MS
                    && !conv.rec.intents.iter().any(|i| matches!(i, Intent::SelfUpdate))
                {
                    conv.rec.intents.push(Intent::SelfUpdate);
                    conv.rec.last_self_update = now;
                }
                outs.extend(self.drive(st, &id));
                outs.extend(self.chan_tick(st, &id, now));
                outs.extend(self.v4_tick(st, &id, now));
                outs.extend(self.v5_tick(st, &id, now));
            }
            if period_of(now) != st.period {
                st.period = period_of(now);
                self.prune_routing(st);
                self.refresh_subscriptions(st);
                // Cursors for mailboxes nobody watches any more.
                let routes = &st.routes;
                let _ = self.inner.store.prune_cursors(|m| routes.contains_key(m));
                self.trim_file_cache();
                self.check_stored_rows(st);
                let _ = self.inner.store.reclaim(u32::MAX);
            }
            let _ = self.inner.store.prune_seen(now.saturating_sub(16 * 86_400_000));
            self.refresh_blocklists(st, now);
            outs.extend(self.device_tick(st, now));
            let (o, n) = self.friends_tick(st, now);
            outs.extend(o);
            notes = n;
            outs.extend(self.rejoin_tick(st, now));
        }
        self.flush_quiet(outs).await;
        self.deliver_friend_notes(notes).await;
    }

    // ------------------------------------------------------------------
    // shared blocklists

    /// Start a background fetch for every community whose blocklist policy
    /// changed or whose copy is stale. Fetches go through the configured proxy.
    fn refresh_blocklists(&self, st: &St, now: u64) {
        if net_blocked(&st.profile.settings).is_some() {
            return;
        }
        let socks5 = self.proxy();
        let mut bl = self.inner.blocklists.lock();
        for (id, conv) in &st.convs {
            let lists: Vec<String> = match conv.ledger.state() {
                Some(s) if conv.rec.status == ConvStatus::Active => s.blocklists.clone(),
                _ => Vec::new(),
            };
            if lists.is_empty() {
                if bl.remove(id).is_some() {
                    let _ = self.inner.store.delete(&format!("blocklist/{}", hx(id)));
                }
                continue;
            }
            let e = bl.entry(*id).or_default();
            if e.fetching {
                continue;
            }
            let changed = e.lists != lists;
            if changed {
                // Never apply hashes fetched for a different policy.
                e.lists = lists.clone();
                e.hashes = Arc::default();
                e.ok = false;
            }
            let wait = if e.ok { BLOCKLIST_REFRESH_MS } else { BLOCKLIST_RETRY_MS };
            if !changed && e.last_attempt != 0 && now.saturating_sub(e.last_attempt) < wait {
                continue;
            }
            e.fetching = true;
            e.last_attempt = now;
            let (weak, id, socks5) = (Arc::downgrade(&self.inner), *id, socks5.clone());
            umbra_net::rt::spawn(async move {
                let mut hashes = HashSet::new();
                let mut ok = true;
                for url in &lists {
                    match fetch_blocklist(socks5.as_deref(), url, BLOCKLIST_MAX_BYTES).await {
                        Ok(text) => hashes.extend(parse_blocklist(&text)),
                        Err(e) => {
                            tracing::warn!(error = %e, "blocklist fetch failed");
                            ok = false;
                        }
                    }
                    if hashes.len() >= BLOCKLIST_MAX_HASHES {
                        break;
                    }
                }
                let Some(inner) = weak.upgrade() else { return };
                let mut bl = inner.blocklists.lock();
                let Some(e) = bl.get_mut(&id) else { return };
                e.fetching = false;
                if e.lists != lists {
                    // Policy changed while we were fetching: the next tick refetches.
                    e.last_attempt = 0;
                    return;
                }
                e.ok = ok;
                // A failed refresh keeps the previous hashes rather than unblocking.
                if ok || hashes.len() > e.hashes.len() {
                    let rec = BlocklistRecord { lists, hashes: hashes.iter().copied().collect() };
                    let _ = inner.store.put(&format!("blocklist/{}", hx(&id)), &rec);
                    e.hashes = Arc::new(hashes);
                }
                drop(bl);
                let _ = inner.events.send(CoreEvent::ConvUpdated { conv: hx(&id) });
            });
        }
        bl.retain(|id, _| st.convs.contains_key(id));
    }

    /// Refuse content whose SHA-256 is on the community's shared blocklist.
    fn check_blocked(&self, conv: &ConvId, data: &[u8]) -> Result<()> {
        let hashes = match self.inner.blocklists.lock().get(conv) {
            Some(b) if !b.hashes.is_empty() => b.hashes.clone(),
            _ => return Ok(()),
        };
        if hashes.contains(&umbra_crypto::sha256(data)) {
            return Err(CoreError::Denied("blocked: this file is on a blocklist this community subscribes to".into()));
        }
        Ok(())
    }

    /// Drop routing secrets that were replaced so long ago that no relay
    /// still holds anything sent under them.
    fn prune_routing(&self, st: &mut St) {
        let today = st.period;
        for c in st.convs.values_mut() {
            let r = &c.rec.routing;
            let n = r.len();
            let keep: Vec<(u64, [u8; 32])> =
                r.iter().enumerate().filter(|(i, _)| i + 1 == n || r[i + 1].0 + 16 > today).map(|(_, e)| *e).collect();
            if keep.len() != n {
                c.rec.routing = keep;
                self.save_conv(c);
            }
        }
    }

    /// Compare every conversation's rows with their sealed summary, off the
    /// main loop, and say so if something was removed or replaced on disk.
    fn check_stored_rows(&self, st: &St) {
        let convs: Vec<(ConvId, String)> = st.convs.iter().map(|(id, c)| (*id, c.name())).collect();
        // Weak: a lock while this runs must not keep the store open.
        let weak = Arc::downgrade(&self.inner);
        umbra_net::rt::spawn_blocking(move || {
            for (id, name) in convs {
                let Some(inner) = weak.upgrade() else { return };
                if let Ok(false) = inner.store.verify_rows(&id) {
                    tracing::warn!(conv = %hx(&id), "stored rows do not match their summary");
                    let _ = inner.events.send(CoreEvent::Notice {
                        level: "warn",
                        text: format!("Stored data for {name} was changed outside Umbra: messages or records may be missing."),
                    });
                    let _ = inner.store.accept_rows(&id);
                }
            }
        });
    }

    // ------------------------------------------------------------------
    // persistence helpers

    fn save_conv(&self, c: &Conv) {
        if let Err(e) = self.inner.store.put(&format!("conv/{}", hx(&c.rec.id)), &c.rec) {
            tracing::error!(error = %e, "failed to persist conversation");
        }
    }

    /// MLS state MUST hit disk before any ciphertext produced from it leaves
    /// the device; otherwise a crash could reuse a ratchet generation.
    fn save_mls(&self, st: &St) {
        let (puts, dels) = st.mls.provider.take_changes();
        if let Err(e) = self.inner.store.mls_apply(&puts, &dels) {
            tracing::error!(error = %e, "failed to persist MLS state");
            st.mls.provider.put_back(puts, dels);
        }
    }

    fn save_op(&self, conv: &ConvId, op: &SignedOp) {
        let _ = self.inner.store.put_op(conv, &op.hash(), &op.encode());
    }

    // ------------------------------------------------------------------
    // routing / subscriptions

    fn refresh_subscriptions(&self, st: &mut St) {
        let now = now_ms();
        let today = period_of(now);
        let mut routes: HashMap<MailboxId, (Route, u64)> = HashMap::new();
        let mut relays: HashSet<String> = st.profile.settings.relays.iter().cloned().collect();
        let periods = |n: u64| today.saturating_sub(n)..=today + 1;

        // our inbox (for DM invites)
        let inbox = RoutingSecret::derive(&self.inner.home.inbox_secret, "inbox");
        for p in periods(14) {
            routes.insert(inbox.mailbox(p), (Route::Inbox, p));
        }
        for (id, c) in &st.convs {
            if c.rec.status != ConvStatus::Active {
                continue;
            }
            relays.extend(c.relays());
            for (idx, p) in c.mailbox_periods(now) {
                let rs = RoutingSecret(c.rec.routing[idx].1);
                routes.insert(rs.mailbox(p), (Route::Conv { id: *id, idx }, p));
            }
            // invites we created that are still usable
            if let Some(s) = c.ledger.state() {
                let me = c.my_id();
                for inv in s.invites.values() {
                    if inv.creator == me && inv.uses < inv.max_uses && inv.expires_ts > now {
                        let rs = invite_routing(&inv.secret);
                        for p in periods(14) {
                            routes.insert(rs.mailbox(p), (Route::Invite { conv: *id, invite: inv.id }, p));
                        }
                    }
                }
                if s.is_v5() {
                    for g in self.local_grants(id).iter().filter(|g| Self::grant_usable(s, g, now)) {
                        let rs = invite_routing(&g.secret);
                        for p in periods(14) {
                            routes.insert(rs.mailbox(p), (Route::Invite { conv: *id, invite: g.grant.grant.invite_id() }, p));
                        }
                    }
                }
            }
        }
        for (pid, j) in &st.pending_joins {
            relays.extend(j.invite.relays.iter().cloned());
            let rs = reply_routing(&j.reply_secret);
            for p in period_of(j.created).saturating_sub(1)..=today + 1 {
                routes.insert(rs.mailbox(p), (Route::JoinReply { pending: *pid }, p));
            }
        }
        self.device_routes(st, &mut routes, &mut relays, today);
        st.routes = routes;
        if let Some(net) = self.net() {
            let rl: Vec<String> = relays.into_iter().filter(|r| !r.trim().is_empty()).collect();
            // First: the hop network has to know a relay before it will
            // carry a connection to it.
            if let Some((_, hop)) = self.inner.hop.lock().as_ref() {
                hop.set_relays(&rl);
            }
            net.set_relays(&rl);
            net.set_mailboxes(st.routes.keys().copied().collect());
        }
    }

    /// Send what the user just did, and say so (at most once a minute) if no
    /// relay took it.
    async fn flush(&self, outs: Vec<Out>) {
        if self.publish_outs(outs).await {
            use std::sync::atomic::Ordering;
            let now = now_ms();
            let last = self.inner.relay_warned.load(Ordering::Relaxed);
            if now.saturating_sub(last) >= RELAY_WARN_EVERY_MS
                && self.inner.relay_warned.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
            {
                self.emit(CoreEvent::Notice {
                    level: "warn",
                    text: "Couldn't reach any relay; the message will be retried when you resend.".into(),
                });
            }
        }
    }

    /// Send background traffic (the tick, answers to what arrived). Whatever
    /// fails is retried by the tick, so it only goes to the log.
    async fn flush_quiet(&self, outs: Vec<Out>) {
        if self.publish_outs(outs).await {
            tracing::info!("background send reached no relay");
        }
    }

    /// Publish each out; true if any of them reached no relay.
    async fn publish_outs(&self, outs: Vec<Out>) -> bool {
        if outs.is_empty() {
            return false;
        }
        let Some(net) = self.net() else { return false };
        let mut failed = false;
        for o in outs {
            let ok = net.publish(&o.relays, o.env.mailbox, o.env.blob, o.gossip).await;
            failed |= ok == 0 && !o.relays.is_empty();
        }
        failed
    }

    // ------------------------------------------------------------------
    // incoming

    async fn on_blob(&self, source: Source, mailbox: MailboxId, seq: u64, blob: Vec<u8>) {
        let env = Envelope { mailbox, blob };
        let env_id = env.id();
        // The cursor moves only once the envelope has been dealt with, so a
        // crash in between has the relay hand it to us again.
        let advance = || {
            if let Source::Relay(url) = &source {
                let _ = self.inner.store.set_cursor(url, &mailbox, seq);
            }
        };
        if self.inner.store.is_seen(&env_id).unwrap_or(false) {
            advance();
            return;
        }
        let outs = {
            let mut st = self.inner.st.lock().await;
            let Some((route, period)) = st.routes.get(&mailbox).copied() else {
                tracing::trace!(mailbox = %mailbox_hex(&mailbox), "no route for mailbox");
                advance();
                return;
            };
            tracing::trace!(mailbox = %mailbox_hex(&mailbox), ?route, "envelope");
            // Conversation traffic can legitimately fail (old epochs, our own
            // echoes); a failed join reply or DM invite is a real problem.
            let quiet = matches!(route, Route::Conv { .. } | Route::Invite { .. } | Route::SelfSync | Route::Pair);
            match self.dispatch(&mut st, route, period, &source, &env, env_id) {
                Ok(outs) => outs,
                Err(e) => {
                    if quiet {
                        tracing::debug!(mailbox = %mailbox_hex(&mailbox), error = %e, "dropping envelope");
                    } else {
                        tracing::warn!(mailbox = %mailbox_hex(&mailbox), error = %e, "could not process join reply / inbox message");
                        self.emit(CoreEvent::Notice { level: "error", text: format!("Could not complete a join or DM request: {e}") });
                    }
                    let _ = self.inner.store.mark_seen(&env_id, now_ms());
                    vec![]
                }
            }
        };
        advance();
        self.flush_quiet(outs).await;
    }

    fn dispatch(
        &self,
        st: &mut St,
        route: Route,
        period: u64,
        source: &Source,
        env: &Envelope,
        env_id: [u8; 32],
    ) -> Result<Vec<Out>> {
        let mut outs = Vec::new();
        match route {
            Route::Conv { id, idx } => {
                let Some(conv) = st.convs.get(&id) else { return Ok(outs) };
                let wire = RoutingSecret(conv.rec.routing[idx].1).open(period, env)?;
                match wire {
                    Wire::MlsApp(bytes) => {
                        self.process_mls(st, &id, bytes, env_id, &mut outs);
                    }
                    Wire::MlsCommit(bytes) => {
                        // Only the sequencer's ordering counts for commits.
                        let seq = conv.sequencer();
                        let from_seq = matches!(source, Source::Relay(u) if Some(u.trim_end_matches('/')) == seq.as_deref());
                        if !from_seq {
                            tracing::debug!(?source, sequencer = ?seq, "ignoring commit not from sequencer");
                            return Ok(outs);
                        }
                        self.process_mls(st, &id, bytes, env_id, &mut outs);
                    }
                    Wire::ChanCommit { channel, commit, welcome, .. } => {
                        let seq = conv.sequencer();
                        let from_seq = matches!(source, Source::Relay(u) if Some(u.trim_end_matches('/')) == seq.as_deref());
                        if !from_seq {
                            return Ok(outs);
                        }
                        self.inner.store.mark_seen(&env_id, now_ms())?;
                        self.on_chan_commit(st, &id, channel, commit, welcome, &mut outs);
                    }
                    Wire::ChanApp { channel, data } => {
                        self.on_chan_app(st, &id, channel, data, env_id, &mut outs);
                    }
                    Wire::Beacon { epoch, salt, tag } => {
                        self.inner.store.mark_seen(&env_id, now_ms())?;
                        self.on_beacon(st, &id, epoch, salt, tag, &mut outs);
                    }
                    _ => {
                        self.inner.store.mark_seen(&env_id, now_ms())?;
                    }
                }
            }
            Route::Invite { conv, invite } => {
                let Some(c) = st.convs.get(&conv) else { return Ok(outs) };
                let secret = c
                    .ledger
                    .state()
                    .and_then(|s| s.invites.get(&invite))
                    .map(|i| i.secret)
                    .or_else(|| self.local_grant(&conv, &invite).map(|g| g.secret));
                let Some(secret) = secret else { return Ok(outs) };
                match invite_routing(&secret).open(period, env)? {
                    Wire::JoinRequest(req) => {
                        if let Some(mid) = self.on_join_request(st, &conv, req.clone())? {
                            outs.extend(self.ask_for_leave(st, &conv, mid, req));
                        }
                        outs.extend(self.drive(st, &conv));
                    }
                    Wire::JoinLeave(op) => self.on_join_leave(st, &conv, *op, &mut outs),
                    _ => {}
                }
                self.inner.store.mark_seen(&env_id, now_ms())?;
            }
            Route::JoinReply { pending } => {
                let Some(pj) = st.pending_joins.get(&pending).cloned() else { return Ok(outs) };
                match reply_routing(&pj.reply_secret).open(period, env)? {
                    Wire::JoinAccept(acc) => self.on_join_accept(st, pj, (*acc).into())?,
                    Wire::StillMember { parents, lamport, ts } => outs.extend(self.leave_stale(st, pj, parents, lamport, ts)?),
                    Wire::StillActive { until } => self.wait_to_rejoin(st, pj, until)?,
                    Wire::JoinAcceptV4(head) => {
                        let pending = pj.id;
                        self.spawn_admission(*head, move |core, st, adm| match st.pending_joins.get(&pending).cloned() {
                            Some(pj) => core.on_join_accept(st, pj, adm),
                            None => Ok(()),
                        });
                    }
                    _ => {}
                }
                self.inner.store.mark_seen(&env_id, now_ms())?;
            }
            Route::Inbox => {
                let inbox = RoutingSecret::derive(&self.inner.home.inbox_secret, "inbox");
                match inbox.open(period, env)? {
                    Wire::DmInvite(sealed) => {
                        let plain = self.inner.home.kem.open(b"umbra-dm-invite", &sealed)?;
                        let payload: DmInvitePayload =
                            postcard::from_bytes(&plain).map_err(|e| CoreError::BadInput(e.to_string()))?;
                        payload.verify(false, &self.inner.home.id())?;
                        self.add_dm_request(st, payload, false, String::new())?;
                    }
                    Wire::FriendInvite(sealed) => self.on_friend_invite(st, &sealed)?,
                    _ => {}
                }
                self.inner.store.mark_seen(&env_id, now_ms())?;
            }
            Route::SelfSync => {
                self.inner.store.mark_seen(&env_id, now_ms())?;
                outs.extend(self.on_self(st, period, env)?);
            }
            Route::DeviceReply { conv } => {
                self.on_device_reply(st, conv, period, env)?;
                self.inner.store.mark_seen(&env_id, now_ms())?;
            }
            Route::Pair => {
                self.inner.store.mark_seen(&env_id, now_ms())?;
                self.on_pair(env)?;
            }
        }
        Ok(outs)
    }

    fn process_mls(&self, st: &mut St, id: &ConvId, bytes: Vec<u8>, env_id: [u8; 32], outs: &mut Vec<Out>) {
        match self.try_mls(st, id, &bytes, outs) {
            Handled::Done => {
                let _ = self.inner.store.mark_seen(&env_id, now_ms());
                self.drain_retry(st, id, outs);
            }
            Handled::Defer => {
                let conv = st.convs.get_mut(id).expect("exists");
                if conv.retry.len() < MAX_RETRY && !conv.retry.iter().any(|r| r.env_id == env_id) {
                    // Kept across restarts: the relay will not send it again.
                    let _ = self.inner.store.put_raw(&format!("retry/{}/{}", hx(id), hx(&env_id)), &bytes);
                    conv.retry.push(RetryItem { mls: bytes, env_id, first_seen: now_ms(), attempts: 0 });
                }
            }
        }
    }

    /// Re-attempt deferred messages until no further progress is made.
    fn drain_retry(&self, st: &mut St, id: &ConvId, outs: &mut Vec<Out>) {
        loop {
            let items = std::mem::take(&mut st.convs.get_mut(id).expect("exists").retry);
            if items.is_empty() {
                return;
            }
            let mut progressed = false;
            let mut keep = Vec::new();
            for mut it in items {
                match self.try_mls(st, id, &it.mls, outs) {
                    Handled::Done => {
                        progressed = true;
                        let _ = self.inner.store.mark_seen(&it.env_id, now_ms());
                        let _ = self.inner.store.delete(&format!("retry/{}/{}", hx(id), hx(&it.env_id)));
                    }
                    Handled::Defer => {
                        it.attempts += 1;
                        // What it waits for (a ledger op, an earlier commit)
                        // can take a while to arrive: keep it for a day.
                        if now_ms().saturating_sub(it.first_seen) < RETRY_KEEP_MS {
                            keep.push(it);
                        } else {
                            let _ = self.inner.store.delete(&format!("retry/{}/{}", hx(id), hx(&it.env_id)));
                        }
                    }
                }
            }
            let c = st.convs.get_mut(id).expect("exists");
            c.retry.extend(keep);
            if !progressed {
                return;
            }
        }
    }

    fn try_mls(&self, st: &mut St, id: &ConvId, bytes: &[u8], outs: &mut Vec<Out>) -> Handled {
        let St { mls, convs, .. } = st;
        let conv = convs.get_mut(id).expect("exists");
        let Some(group) = conv.group.as_mut() else { return Handled::Defer };
        if conv.rec.status != ConvStatus::Active {
            return Handled::Done;
        }
        let own_commit = conv.pending.as_ref().is_some_and(|p| p.commit_hash == umbra_crypto::hash(&[bytes]));
        // Nobody but the owner takes the owner's devices out of the group.
        let owner = conv.ledger.state().map(|s| s.owner);
        let res = if own_commit {
            mls.merge_own_commit(group)
        } else {
            mls.process_with(group, bytes, |by, removes| owner.is_some_and(|o| *by != o && removes.contains(&o)))
        };
        let snapshot_needed = !matches!(res, Err(_) | Ok(Incoming::Own));
        if snapshot_needed {
            self.save_mls(st);
        }
        match res {
            Ok(Incoming::Application { sender, data }) => match AppMessage::decode(&data) {
                Ok(msg) => self.on_app(st, id, sender, msg, None, outs),
                Err(_) => Handled::Done,
            },
            Ok(Incoming::Commit { added, removed, epoch, we_were_removed, own, by }) => {
                self.on_commit(st, id, added, removed, epoch, we_were_removed, own, by, outs);
                Handled::Done
            }
            Ok(Incoming::Held(held)) => {
                self.hold_commit(st, id, held, outs);
                Handled::Done
            }
            Ok(Incoming::Proposal) | Ok(Incoming::Own) => Handled::Done,
            Err(e) => {
                tracing::trace!(error = %e, "mls process deferred");
                Handled::Defer
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_commit(
        &self,
        st: &mut St,
        id: &ConvId,
        added: Vec<MemberId>,
        removed: Vec<MemberId>,
        epoch: u64,
        we_were_removed: bool,
        own: bool,
        by: MemberId,
        outs: &mut Vec<Out>,
    ) {
        tracing::debug!(conv = %hx(&id[..4]), epoch, ?own, added = added.len(), removed = removed.len(), "commit merged");
        self.note_commit(st, id, &removed, by, we_were_removed);
        let conv = st.convs.get_mut(id).expect("exists");
        if we_were_removed {
            conv.rec.status = ConvStatus::Removed;
            conv.rec.intents.clear();
            self.save_conv(conv);
            self.emit(CoreEvent::ConvUpdated { conv: hx(id) });
            self.emit(CoreEvent::ConvListChanged);
            if rejoin::left_by_own_leave(conv) {
                self.warn_left_elsewhere(st, id);
            } else {
                self.emit(CoreEvent::Notice { level: "info", text: format!("You were removed from {}", conv.name()) });
            }
            self.refresh_subscriptions(st);
            return;
        }
        if own {
            if let Some(p) = conv.pending.take() {
                self.finalize_commit(st, id, p, outs);
            }
        } else if let Some(p) = conv.pending.take() {
            // Someone else's commit won the race for this epoch. Retry ours.
            conv.rec.intents.insert(0, p.intent);
            self.save_conv(conv);
        }
        self.emit(CoreEvent::EpochChanged { conv: hx(id), epoch });
        self.reconcile(st, id);
        outs.extend(self.drive(st, id));
        // Devices that left the community leave its private channels too.
        outs.extend(self.sync_chans(st, id));
    }

    fn finalize_commit(&self, st: &mut St, id: &ConvId, p: PendingCommit, outs: &mut Vec<Out>) {
        let now = now_ms();
        match p.intent {
            Intent::Add { key_package, display_name, invite_id, reply_secret } => {
                let Ok((_, binding)) = st.mls.parse_key_package(&key_package) else { return };
                let conv = st.convs.get_mut(id).expect("exists");
                // A test playing a modified client: in, and nothing else.
                if conv.rogue_add {
                    return;
                }
                if conv.ledger.state().is_some_and(|s| s.members.contains_key(&binding.member_id())) {
                    // A member whose leaf went missing is let back in. The
                    // ledger already has them: no new op.
                    outs.extend(self.join_accept_outs(st, id, p.welcome.unwrap_or_default(), &reply_secret));
                    return;
                }
                let grant = conv
                    .ledger
                    .state()
                    .filter(|s| s.is_v5() && !s.invites.contains_key(&invite_id))
                    .and_then(|_| self.local_grant(id, &invite_id));
                let kind = match grant {
                    Some(g) => OpKind::Admit { member: binding.vk.clone(), display_name, grant: g.grant },
                    None => OpKind::Join { member: binding.vk.clone(), display_name, invite: invite_id },
                };
                let conv = st.convs.get_mut(id).expect("exists");
                let op = match conv.ledger.author_checked(&conv.persona.sig, kind, now) {
                    Ok((op, _)) => op,
                    Err(r) => {
                        // Admitted to MLS but the ledger refuses (invite raced
                        // out). Undo: queue removal of the new leaf.
                        tracing::warn!(reason = %r, "join op rejected after MLS add; removing");
                        conv.rec.intents.push(Intent::Remove { members: vec![binding.member_id()] });
                        self.save_conv(conv);
                        return;
                    }
                };
                self.save_op(id, &op);
                outs.extend(self.join_accept_outs(st, id, p.welcome.unwrap_or_default(), &reply_secret));
                if let Ok(o) = self.send_app(st, id, AppBody::Ledger(vec![op])) {
                    outs.push(o);
                }
                self.emit(CoreEvent::ConvUpdated { conv: hx(id) });
                self.refresh_subscriptions(st);
            }
            Intent::AddDevice { reply_secret, history, .. } => {
                self.finalize_add_device(st, id, p.welcome, reply_secret, history, outs);
            }
            Intent::Remove { .. } | Intent::RemoveLeaf { .. } => {
                // Rotate routing so removed members lose even traffic metadata.
                let secret: [u8; 32] = umbra_crypto::random_bytes();
                let from = period_of(now);
                if let Ok(o) = self.send_app(st, id, AppBody::RotateRouting { secret, from_period: from }) {
                    outs.push(o);
                }
                let conv = st.convs.get_mut(id).expect("exists");
                conv.rec.add_routing(from, secret, true);
                self.save_conv(conv);
                self.refresh_subscriptions(st);
            }
            Intent::SelfUpdate => {}
        }
    }

    /// Make MLS membership match the ledger: remove anyone the ledger says is
    /// banned or departed.
    fn reconcile(&self, st: &mut St, id: &ConvId) {
        let St { mls, convs, .. } = st;
        let conv = convs.get_mut(id).expect("exists");
        let (Some(group), Some(state)) = (conv.group.as_ref(), conv.ledger.state()) else { return };
        let me = conv.my_id();
        let now = now_ms();
        let in_group = mls.member_ids(group);
        // After the upgrade, someone who sits in the encrypted group without
        // ever being admitted in the ledger is taken out again. The grace
        // period covers the moment between a commit and its Join op.
        // A DM is for its two people, whatever its protocol version.
        if state.proto >= PROTO_V4 || state.is_dm {
            conv.strangers.retain(|m, _| in_group.contains(m) && !state.members.contains_key(m));
            for m in in_group.iter().filter(|m| **m != me && !state.members.contains_key(*m)) {
                conv.strangers.entry(*m).or_insert(now);
            }
        }
        // Once both people are in a DM, nobody else is waiting for a Join
        // op: anyone else in its group goes at once.
        let dm_full = state.is_dm && state.members.len() >= 2;
        let strangers = &conv.strangers;
        let overdue = |m: &MemberId| {
            strangers.get(m).is_some_and(|t| dm_full || now.saturating_sub(*t) > debug::stranger_grace())
        };
        let targets: Vec<MemberId> =
            in_group.into_iter().filter(|m| *m != me && (state.should_be_removed(m) || overdue(m))).collect();
        if targets.is_empty() {
            return;
        }
        let queued: HashSet<MemberId> = conv
            .rec
            .intents
            .iter()
            .chain(conv.pending.iter().map(|p| &p.intent))
            .filter_map(|i| if let Intent::Remove { members } = i { Some(members.clone()) } else { None })
            .flatten()
            .collect();
        let new: Vec<MemberId> = targets.into_iter().filter(|t| !queued.contains(t)).collect();
        if !new.is_empty() {
            conv.rec.intents.push(Intent::Remove { members: new });
            self.save_conv(conv);
        }
    }

    /// Start the next queued membership change, if none is in flight.
    fn drive(&self, st: &mut St, id: &ConvId) -> Vec<Out> {
        let mut outs = Vec::new();
        loop {
            let St { mls, convs, .. } = &mut *st;
            let conv = convs.get_mut(id).expect("exists");
            if conv.pending.is_some() || conv.rec.status != ConvStatus::Active || conv.rec.intents.is_empty() {
                break;
            }
            let Some(seqr) = conv.sequencer() else { break };
            let Some(group) = conv.group.as_mut() else { break };
            let intent = conv.rec.intents.remove(0);
            let result = match &intent {
                Intent::Add { key_package, .. } => match mls.parse_key_package(key_package) {
                    Ok((kp, binding)) if !mls.member_ids(group).contains(&binding.member_id()) => {
                        if conv.ledger.state().is_some_and(|s| s.proto >= PROTO_V4) {
                            mls.add_members_lean(group, &conv.mid, &[kp])
                        } else {
                            mls.add_members(group, &conv.mid, &[kp])
                        }
                    }
                    _ => {
                        self.save_conv(conv);
                        continue;
                    }
                },
                Intent::Remove { members } => {
                    let present: Vec<_> =
                        mls.member_ids(group).into_iter().filter(|m| members.contains(m)).collect();
                    if present.is_empty() {
                        self.save_conv(conv);
                        continue;
                    }
                    mls.remove_members(group, &conv.mid, &present)
                }
                Intent::SelfUpdate => mls.self_update(group, &conv.mid),
                Intent::AddDevice { key_package, .. } => match mls.parse_key_package(key_package) {
                    // Only ever our own persona, and only a leaf not already in.
                    Ok((kp, binding))
                        if binding.member_id() == conv.mid.member_id
                            && !mls.leaf_keys(group).contains(&binding.mls_sig_pk) =>
                    {
                        if conv.ledger.state().is_some_and(|s| s.proto >= PROTO_V4) {
                            mls.add_members_lean(group, &conv.mid, &[kp])
                        } else {
                            mls.add_members(group, &conv.mid, &[kp])
                        }
                    }
                    _ => {
                        self.save_conv(conv);
                        continue;
                    }
                },
                Intent::RemoveLeaf { leaf } => {
                    if leaf.as_slice() == conv.mid.leaf_key() || !mls.leaf_keys(group).contains(leaf) {
                        self.save_conv(conv);
                        continue;
                    }
                    mls.remove_leaves(group, &conv.mid, std::slice::from_ref(leaf))
                }
            };
            match result {
                Ok(c) => {
                    let commit_hash = umbra_crypto::hash(&[&c.commit]);
                    let env = conv.rec.current_routing().seal(period_of(now_ms()), &Wire::MlsCommit(c.commit));
                    conv.pending = Some(PendingCommit {
                        intent: intent.clone(),
                        commit_hash,
                        welcome: c.welcome,
                        created: now_ms(),
                    });
                    // Persist the intent so it survives a restart before confirmation.
                    conv.rec.intents.insert(0, intent);
                    self.save_conv(conv);
                    conv.rec.intents.remove(0);
                    self.save_mls(st);
                    outs.push(Out { relays: vec![seqr], env, gossip: false });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to create commit; dropping intent");
                    self.save_conv(conv);
                }
            }
            break;
        }
        outs
    }

    /// An application message, from the community's group (`via: None`) or
    /// from a private channel's own group.
    fn on_app(
        &self,
        st: &mut St,
        id: &ConvId,
        sender: MemberId,
        msg: AppMessage,
        via: Option<ChannelId>,
        outs: &mut Vec<Out>,
    ) -> Handled {
        let mut msg = msg;
        // A proved message is checked and unwrapped first; the proof is
        // kept with the message once the message itself is accepted.
        let mut proved = None;
        if matches!(msg.body, AppBody::Proved { .. }) {
            match self.open_proved(st, id, &sender, msg) {
                Some((m, p)) => {
                    msg = m;
                    proved = p;
                }
                None => return Handled::Done,
            }
        }
        let conv = st.convs.get_mut(id).expect("exists");
        msg.lamport = clamp_lamport(conv.rec.lamport, msg.lamport);
        msg.ts = clamp_ts(msg.ts, now_ms());
        conv.rec.lamport = conv.rec.lamport.max(msg.lamport);
        let Some(state) = conv.ledger.state() else { return Handled::Defer };
        // A private channel's content only counts when it comes through that
        // channel's group, and a channel group carries nothing else.
        match (via, msg.body.channel()) {
            (Some(v), Some(c)) if v == c => {}
            (Some(_), _) => return Handled::Done,
            (None, Some(c)) if state.is_private(&c) => return Handled::Done,
            _ => {}
        }
        let known = state.members.contains_key(&sender);
        let banned = state.banned.contains_key(&sender) || state.departed.contains(&sender);
        if known {
            self.note_active(id, sender, msg.ts.min(now_ms()));
        }
        match msg.body {
            AppBody::Chat { channel, text, reply_to, attachments } => {
                if !known {
                    return if banned { Handled::Done } else { Handled::Defer };
                }
                let at = msg.ts.min(now_ms());
                if !state.can_send(&sender, &channel, at)
                    || (!attachments.is_empty() && !state.can_attach(&sender, &channel, at))
                {
                    return Handled::Done;
                }
                // Already past what the community keeps: not stored at all.
                if state.policy.retention_ms(&channel).is_some_and(|keep| msg.ts.saturating_add(keep) < now_ms()) {
                    return Handled::Done;
                }
                let max_file = match state.policy.max_attachment_mb {
                    0 => MAX_FILE as u64,
                    mb => (mb as u64 * 1024 * 1024).min(MAX_FILE as u64),
                };
                // Slowmode: each member's messages must be spaced by the
                // channel's interval, by their own timestamps (which cannot
                // run more than a minute ahead of ours).
                let slow = state.channels.get(&channel).map(|c| c.slowmode_secs).unwrap_or(0);
                if slow > 0 && !state.slowmode_exempt(&sender, &channel) {
                    let key = (*id, channel, sender);
                    let mut last = self.inner.slowmode.lock();
                    // A message dated before the sender's last one does not
                    // get around the interval.
                    if last.get(&key).is_some_and(|t| msg.ts < t + slow as u64 * 1000) {
                        return Handled::Done;
                    }
                    last.insert(key, msg.ts);
                }
                let author_name = state.members[&sender].shown_name().to_owned();
                let sm = StoredMessage {
                    id: msg.id,
                    channel,
                    author: sender,
                    author_name,
                    lamport: msg.lamport,
                    ts: msg.ts,
                    text: text.chars().take(8000).collect(),
                    reply_to,
                    attachments: attachments.into_iter().filter(|a| attachment_ok(a) && a.size <= max_file).take(10).collect(),
                    edited: None,
                    reactions: BTreeMap::new(),
                    retracted: false,
                };
                if self.inner.store.get_message(id, &msg.id).ok().flatten().is_some() {
                    return Handled::Done;
                }
                self.put_message(id, &sm);
                if let Some(p) = proved {
                    self.note_proof(id, &msg.id, backfill::Slot::Chat, p);
                }
                // Either side writing again brings a closed DM back.
                if conv.rec.is_dm {
                    self.reopen(id, Some(sm.ts));
                }
                let dto = self.message_dto(conv, &sm);
                self.emit(CoreEvent::MessageUpserted { conv: hx(id), message: dto });
            }
            AppBody::Edit { channel, target, text } => {
                if let Some(mut sm) = self.get_message(id, &target) {
                    // Only a current member edits, and an older edit never
                    // replaces a newer one, whatever order they arrive in.
                    let newest = sm.edited.unwrap_or(sm.ts);
                    if known && state.policy.edits && sm.author == sender && sm.channel == channel && !sm.retracted && msg.ts >= newest {
                        if let Some(p) = proved {
                            self.note_proof(id, &msg.id, backfill::Slot::Edit { target, was: umbra_proto::text_digest(&sm.text) }, p);
                        }
                        sm.text = text.chars().take(8000).collect();
                        sm.edited = Some(msg.ts);
                        self.put_message(id, &sm);
                        self.emit(CoreEvent::MessageUpserted { conv: hx(id), message: self.message_dto(conv, &sm) });
                    }
                } else if known {
                    return Handled::Defer;
                }
            }
            AppBody::Retract { channel, target } => {
                if let Some(mut sm) = self.get_message(id, &target) {
                    if known && sm.author == sender && sm.channel == channel {
                        if let Some(p) = proved {
                            self.note_proof(id, &msg.id, backfill::Slot::Retract { target, was: umbra_proto::text_digest(&sm.text) }, p);
                        }
                        sm.retracted = true;
                        sm.text.clear();
                        sm.attachments.clear();
                        self.put_message(id, &sm);
                        self.emit(CoreEvent::MessageUpserted { conv: hx(id), message: self.message_dto(conv, &sm) });
                    }
                } else if known {
                    return Handled::Defer;
                }
            }
            AppBody::React { channel, target, emoji, add } => {
                if !known {
                    return if banned { Handled::Done } else { Handled::Defer };
                }
                let emoji = markdown::reaction_key(&emoji);
                if add && !state.can_react(&sender, &channel, msg.ts.min(now_ms())) {
                    return Handled::Done;
                }
                if let Some(mut sm) = self.get_message(id, &target) {
                    if sm.channel != channel {
                        return Handled::Done;
                    }
                    let list = sm.reactions.entry(emoji.clone()).or_default();
                    list.retain(|m| *m != sender);
                    if add {
                        list.push(sender);
                    }
                    if list.is_empty() {
                        sm.reactions.remove(&emoji);
                    }
                    self.put_message(id, &sm);
                    self.emit(CoreEvent::MessageUpserted { conv: hx(id), message: self.message_dto(conv, &sm) });
                } else {
                    return Handled::Defer;
                }
            }
            AppBody::Typing { channel } => {
                // Only a live signal is shown: one fetched late (relay
                // catch-up after reconnecting or unlocking) is stale.
                if known && sender != conv.my_id() && !self.blocked(&sender) && typing_is_live(msg.ts, now_ms()) {
                    self.emit(CoreEvent::Typing {
                        conv: hx(id),
                        channel: hx(&channel),
                        member: hx(&sender),
                        name: state.members[&sender].shown_name().to_owned(),
                        ts: msg.ts,
                    });
                }
            }
            AppBody::Ledger(ops) => {
                self.ingest_ops(st, id, ops, sender, outs);
            }
            AppBody::LedgerPull { heads, tip, tip_lamport } => {
                if known {
                    self.on_ledger_pull(st, id, sender, msg.id, heads, tip, tip_lamport, outs);
                }
            }
            AppBody::LedgerBundle { key, chunks, sha3 } => {
                if known {
                    self.on_ledger_bundle(st, id, sender, key, chunks, sha3);
                }
            }
            AppBody::HistoryPull { channel, to, after, before, kem } => {
                if known {
                    self.on_history_pull(st, id, sender, channel, to, after, before, kem, outs);
                }
            }
            AppBody::HistoryBundle { channel, to, key, chunks, sha3 } => {
                if known {
                    self.on_history_bundle(st, id, sender, channel, to, &key, chunks, sha3);
                }
            }
            AppBody::CosignRequest { req, what, to } => {
                if known {
                    self.on_cosign_request(st, id, sender, req, what, to, outs);
                }
            }
            AppBody::CosignReply { req, to, sig } => {
                if known {
                    self.on_cosign_reply(st, id, sender, req, to, sig, outs);
                }
            }
            // Unwrapped above; a proof inside a proof is nothing.
            AppBody::Proved { .. } => {}
            AppBody::Card(card) => {
                if !known {
                    return if banned { Handled::Done } else { Handled::Defer };
                }
                if sender != conv.my_id() {
                    self.on_card(id, sender, *card, state.is_dm);
                }
            }
            AppBody::CardRequest { to } => {
                if known && !state.is_dm && to == conv.my_id() && sender != to {
                    self.on_card_request(id);
                }
            }
            AppBody::Direct { to, sealed } => {
                if !known {
                    return if banned { Handled::Done } else { Handled::Defer };
                }
                if !state.is_dm
                    && to == conv.my_id()
                    && sender != to
                    && let Err(e) = self.on_direct(st, id, sender, &sealed)
                {
                    tracing::debug!(error = %e, "direct message");
                }
            }
            AppBody::Emojis { channel, emojis } => {
                if !known {
                    return if banned { Handled::Done } else { Handled::Defer };
                }
                if sender != conv.my_id() && state.can_view(&sender, &channel) && !self.blocked(&sender) {
                    self.on_emojis(emojis);
                }
            }
            AppBody::Friend { on } => {
                if !known {
                    return if banned { Handled::Done } else { Handled::Defer };
                }
                let from_me = sender == conv.my_id();
                if state.is_dm && (from_me || !self.blocked(&sender)) {
                    self.on_friend(id, from_me, on);
                }
            }
            AppBody::ChannelKeyPackage { channel, key_package } => {
                if !known {
                    return if banned { Handled::Done } else { Handled::Defer };
                }
                self.on_chan_key_package(st, id, sender, channel, key_package);
                outs.extend(self.sync_chans(st, id));
            }
            AppBody::LedgerSync { heads } => {
                // Upgraded communities catch up with LedgerPull. Before that,
                // one ask must not make every member send its whole ledger:
                // a few answer, at most every few seconds per asker, with only
                // what the asker's heads do not cover.
                let me = conv.my_id();
                if !known || sender == me || state.proto >= PROTO_V4 || heads.len() > 64 {
                    return Handled::Done;
                }
                let my_heads: Vec<OpHash> = conv.ledger.heads().copied().collect();
                let answerers = state.members.len().div_ceil(3).max(1);
                let chosen = (umbra_crypto::hash(&[&me, &msg.id])[0] as usize).is_multiple_of(answerers);
                let now = now_ms();
                let recent = conv.synced.get(&sender).is_some_and(|t| now.saturating_sub(*t) < SYNC_ANSWER_GAP_MS);
                if heads == my_heads || !chosen || recent {
                    return Handled::Done;
                }
                if conv.synced.len() >= 1024 {
                    conv.synced.retain(|_, t| now.saturating_sub(*t) < SYNC_ANSWER_GAP_MS);
                }
                conv.synced.insert(sender, now);
                let ops: Vec<SignedOp> = conv.ledger.missing_for(&heads).into_iter().cloned().collect();
                if !ops.is_empty() {
                    self.send_ops(st, id, ops, outs);
                }
            }
            AppBody::RotateRouting { secret, from_period } => {
                if !known {
                    return Handled::Defer;
                }
                // Never for a period further ahead than the next one. After
                // the upgrade the new secret comes from whoever just removed
                // someone.
                if from_period > period_of(now_ms()) + 1
                    || (state.proto >= PROTO_V4 && conv.last_remover.is_some_and(|r| r != sender))
                {
                    return Handled::Done;
                }
                let after_removal = conv.last_remover == Some(sender);
                let before = conv.rec.routing.clone();
                conv.rec.add_routing(from_period, secret, after_removal);
                if conv.rec.routing != before {
                    self.save_conv(conv);
                    self.refresh_subscriptions(st);
                }
            }
            AppBody::Call(sig) => {
                if !known {
                    return Handled::Done;
                }
                let me = conv.my_id();
                if sender == me || !(sig.to.is_none() || sig.to == Some(me)) || !state.can_connect(&sender, &sig.channel, now_ms()) {
                    return Handled::Done;
                }
                // Someone you blocked can't ring you, in a DM or a community.
                if self.blocked(&sender) {
                    return Handled::Done;
                }
                let from_name = state.members[&sender].shown_name().to_owned();
                let (channel, call_id, now) = (sig.channel, sig.call_id, now_ms());
                // Replies to send to the sender alone, and what the UI gets.
                let mut replies = Vec::new();
                let shown = {
                    let mut calls = self.inner.calls.lock();
                    let mut session = calls.get_mut(&(*id, channel));
                    match sig.kind {
                        CallKind::Hello { video, kem } => {
                            if let Some(s) = session.as_deref_mut() {
                                replies.push(CallKind::Key { kem: s.public(), reply: false });
                                replies.extend(s.learn(id, &channel, &me, sender, kem, now));
                            }
                            Some(CallKind::Join { video })
                        }
                        CallKind::Key { kem, reply } => {
                            if let Some(s) = session.as_deref_mut() {
                                if reply {
                                    replies.push(CallKind::Key { kem: s.public(), reply: false });
                                }
                                replies.extend(s.learn(id, &channel, &me, sender, kem, now));
                            }
                            None
                        }
                        // What a modified client sends is cleaned here too:
                        // its own addresses are not for the UI either.
                        CallKind::Sealed(sealed) if sig.to == Some(me) => {
                            session.and_then(|s| s.open(id, &channel, &sender, &me, &sealed)).and_then(calls::sanitize)
                        }
                        // Only someone allowed to move members, in both channels.
                        CallKind::Move { to } => {
                            let may = |c: &ChannelId| state.channel_perms(&sender, c).contains(Perms::MOVE_MEMBERS);
                            (sig.to == Some(me) && may(&channel) && to.is_none_or(|t| state.channels.contains_key(&t) && may(&t)))
                                .then_some(CallKind::Move { to })
                        }
                        // Connection details arrive sealed or not at all.
                        CallKind::Sealed(_) | CallKind::Offer { .. } | CallKind::Answer { .. } | CallKind::Ice { .. } => None,
                        other => {
                            // Someone in the call whose key we never got: ask.
                            if !matches!(other, CallKind::Leave)
                                && let Some(s) = session
                                && s.should_ask(&sender, now)
                            {
                                replies.push(CallKind::Key { kem: s.public(), reply: true });
                            }
                            Some(other)
                        }
                    }
                };
                for kind in replies {
                    match self.send_app(st, id, AppBody::Call(CallSignal { channel, call_id, to: Some(sender), kind })) {
                        Ok(o) => outs.push(o),
                        Err(e) => tracing::debug!(error = %e, "call key reply"),
                    }
                }
                if let Some(kind) = shown {
                    self.emit(CoreEvent::Call {
                        conv: hx(id),
                        channel: hx(&channel),
                        call_id: hx(&call_id),
                        from: hx(&sender),
                        from_name,
                        signal: kind.into(),
                    });
                }
            }
        }
        Handled::Done
    }

    fn ingest_ops(&self, st: &mut St, id: &ConvId, ops: Vec<SignedOp>, from: MemberId, outs: &mut Vec<Out>) {
        let conv = st.convs.get_mut(id).expect("exists");
        let mut changed = false;
        let mut missing = false;
        let mut effects = Vec::new();
        let mut replayed = false;
        let mut settled = v4::Settled::default();
        let now = now_ms();
        let me = conv.my_id();
        let mut left_elsewhere = false;
        let relays_before = conv.ledger.state().map(|s| s.relays.clone());
        let was_member = conv.ledger.state().is_some_and(|s| s.members.contains_key(&me));
        let mut added_all: Vec<OpHash> = Vec::new();
        for op in ops.into_iter().take(5000) {
            if op.op.ts > now + v4::MAX_OP_AHEAD_MS {
                tracing::debug!("ledger op from the future ignored");
                continue;
            }
            // Our own leave, signed on another device: someone holding this
            // identity is taking the seat over (see `rejoin`).
            let own_leave = matches!(op.op.kind, OpKind::Leave) && op.op.author.id() == me;
            let h = op.hash();
            match conv.ledger.insert_from(op, from) {
                Ok(out) => {
                    if out.duplicate {
                        continue;
                    }
                    left_elsewhere |= own_leave && out.added.contains(&h) && conv.ledger.rejection(&h).is_none();
                    // An op that waits for a parent is not stored until the
                    // parent arrives: it shows up in `added` then.
                    for h in &out.added {
                        if let Some(op) = conv.ledger.get(h) {
                            self.save_op(id, op);
                        }
                    }
                    settled.note(&out);
                    added_all.extend(&out.added);
                    missing |= out.pending;
                    changed |= !out.added.is_empty();
                    replayed |= out.replayed;
                    effects.extend(out.effects);
                }
                Err(e) => tracing::debug!(error = %e, "rejected ledger op"),
            }
        }
        if missing {
            if conv.ledger.state().is_some_and(|s| s.proto >= PROTO_V4) {
                if now.saturating_sub(conv.last_asked) > 5_000 {
                    conv.last_asked = now;
                    outs.extend(self.pull_out(st, id));
                }
            } else {
                let heads = conv.ledger.heads().copied().collect();
                if let Ok(o) = self.send_app(st, id, AppBody::LedgerSync { heads }) {
                    outs.push(o);
                }
            }
        }
        self.ledger_settled(st, id, settled, outs);
        self.notice_relays_changed(st, id, relays_before, &added_all);
        if was_member {
            self.notice_seat_unwound(st, id);
        }
        // Said when the commit that takes this device out arrives.
        if left_elsewhere && !rejoin::counts(st, id, &me) {
            effects.retain(|e| !matches!(e, Effect::MemberRemoved(m) if *m == me));
        }
        if changed {
            self.apply_effects(st, id, &effects, replayed);
            self.reconcile(st, id);
            outs.extend(self.drive(st, id));
            self.refresh_subscriptions(st);
            outs.extend(self.sync_chans(st, id));
            self.emit(CoreEvent::ConvUpdated { conv: hx(id) });
            // Messages from new members may have been waiting on the ledger,
            // and so may a commit that was held back.
            self.retry_held(st, id, outs);
            self.drain_retry(st, id, outs);
        }
    }

    fn apply_effects(&self, st: &mut St, id: &ConvId, effects: &[Effect], replayed: bool) {
        let conv = st.convs.get(id).expect("exists");
        for e in effects {
            match e {
                Effect::MemberJoined(m) if !replayed && *m != conv.my_id() => {
                    if rejoin::rejoined_at(conv, m).is_some() {
                        let name = conv.ledger.state().and_then(|s| s.members.get(m)).map(|x| x.shown_name().to_owned()).unwrap_or_default();
                        self.emit(CoreEvent::Notice {
                            level: "info",
                            text: format!("{name} left {} and joined again right away, maybe from a new device. Their member card shows it.", conv.name()),
                        });
                    }
                }
                Effect::MessageDeleted(_, m) | Effect::MessageRestored(_, m) => {
                    if let Some(sm) = self.get_message(id, m) {
                        self.emit(CoreEvent::MessageUpserted { conv: hx(id), message: self.message_dto(conv, &sm) });
                    }
                }
                Effect::MemberRemoved(m) if *m == conv.my_id() => {
                    self.emit(CoreEvent::Notice { level: "warn", text: format!("You were removed from {}", conv.name()) });
                }
                _ => {}
            }
        }
    }

    /// Queue the admission of someone who asked to join. Returns their ID
    /// if the ledger still counts them as a member (they left, and the
    /// leave never arrived): they are asked for it first.
    fn on_join_request(&self, st: &mut St, conv_id: &ConvId, req: JoinRequest) -> Result<Option<MemberId>> {
        let St { mls, convs, .. } = st;
        let conv = convs.get_mut(conv_id).ok_or(CoreError::NotFound("conversation"))?;
        let state = conv.ledger.state().ok_or(CoreError::NotFound("ledger"))?;
        match state.invites.get(&req.invite_id) {
            Some(inv) => {
                if inv.uses >= inv.max_uses || inv.expires_ts < now_ms() {
                    return Err(CoreError::Denied("invite exhausted or expired".into()));
                }
            }
            None => {
                let g = self.local_grant(conv_id, &req.invite_id).ok_or(CoreError::Denied("unknown invite".into()))?;
                if !Self::grant_usable(state, &g, now_ms()) {
                    return Err(CoreError::Denied("invite exhausted, expired or not co-signed yet".into()));
                }
            }
        }
        let (_, binding) = mls.parse_key_package(&req.key_package)?;
        let mid = binding.member_id();
        // After the upgrade, a member whose device was pushed out of the
        // encrypted group without a ledger decision may come back in.
        let lost_leaf = state.proto >= PROTO_V4 && conv.group.as_ref().is_some_and(|g| !mls.member_ids(g).contains(&mid));
        if state.banned.contains_key(&mid) {
            return Err(CoreError::Denied("banned".into()));
        }
        if state.members.contains_key(&mid) && !lost_leaf {
            return Ok(Some(mid));
        }
        let already = conv.rec.intents.iter().chain(conv.pending.iter().map(|p| &p.intent)).any(
            |i| matches!(i, Intent::Add { key_package, .. } if mls.parse_key_package(key_package).map(|(_, b)| b.member_id()).ok() == Some(mid)),
        );
        if already {
            return Ok(None);
        }
        conv.rec.intents.push(Intent::Add {
            key_package: req.key_package,
            display_name: clean_name(&req.display_name),
            invite_id: req.invite_id,
            reply_secret: req.reply_secret,
        });
        self.save_conv(conv);
        Ok(None)
    }

    /// The envelopes that let a newly added member (or device) in: the old
    /// single accept, or for an upgraded community the bundle in chunks
    /// followed by a small accept that points at it.
    fn join_accept_outs(&self, st: &St, id: &ConvId, welcome: Vec<u8>, reply_secret: &[u8; 32]) -> Vec<Out> {
        let Some(conv) = st.convs.get(id) else { return vec![] };
        let period = period_of(now_ms());
        // The community's relays, and every other one this device can reach:
        // the newcomer may know only some of them (an invite names them all).
        let relays = self.reach_relays(st, &conv.relays());
        let reply = reply_routing(reply_secret);
        let is_dm = conv.rec.is_dm || conv.ledger.state().is_some_and(|s| s.is_dm);
        let ops: Vec<SignedOp> = conv.ledger.ops().cloned().collect();
        let upgraded = conv.ledger.state().is_some_and(|s| s.proto >= PROTO_V4);
        let tree = conv.group.as_ref().filter(|_| upgraded).and_then(|g| st.mls.export_tree(g).ok());
        let Some(tree) = tree else {
            let accept = JoinAccept {
                welcome,
                community: *id,
                genesis: conv.rec.genesis,
                routing: conv.rec.current_routing(),
                relays: relays.clone(),
                ledger: ops,
                is_dm,
            };
            return vec![Out { relays, env: reply.seal(period, &Wire::JoinAccept(Box::new(accept))), gossip: false }];
        };
        let bundle = postcard::to_stdvec(&JoinBundle { snapshot: conv.ledger.snapshot(), ops, tree }).expect("serializable");
        let bundle_key: [u8; 32] = umbra_crypto::random_bytes();
        let mut outs: Vec<Out> = seal_chunks(&bundle_key, &bundle, SMALL_CHUNK)
            .into_iter()
            .map(|env| Out { relays: relays.clone(), env, gossip: false })
            .collect();
        let head = JoinAcceptV4 {
            welcome,
            community: *id,
            genesis: conv.rec.genesis,
            routing: conv.rec.current_routing(),
            relays: relays.clone(),
            is_dm,
            bundle_key,
            chunks: outs.len() as u32,
            sha3: umbra_crypto::hash(&[&bundle]),
        };
        outs.push(Out { relays, env: reply.seal(period, &Wire::JoinAcceptV4(Box::new(head))), gossip: false });
        outs
    }

    /// Fetch the bundle a chunked join accept points at, then finish the
    /// join with `then`. The chunks are uploaded just before the accept, so
    /// a relay may not have them all yet: try for a while.
    fn spawn_admission(&self, head: JoinAcceptV4, then: impl FnOnce(&Core, &mut St, Admission) -> Result<()> + Send + 'static) {
        let core = self.clone();
        self.spawn_owned(async move {
            let mut bundle = Err(CoreError::Denied("join accept is too large".into()));
            if head.chunks <= MAX_BUNDLE_CHUNKS {
                for attempt in 0..8u64 {
                    umbra_net::rt::sleep(Duration::from_secs(attempt * 2)).await;
                    bundle = core.fetch_chunks(&head.bundle_key, head.chunks, &clean_relays(&head.relays), &head.sha3).await;
                    if bundle.is_ok() {
                        break;
                    }
                }
            }
            let done = match bundle.and_then(|b| postcard::from_bytes::<JoinBundle>(&b).map_err(|e| CoreError::BadInput(e.to_string()))) {
                Ok(b) => {
                    let mut st = core.inner.st.lock().await;
                    then(&core, &mut st, Admission::v4(head, b))
                }
                Err(e) => Err(e),
            };
            if let Err(e) = done {
                tracing::warn!(error = %e, "could not finish joining");
                core.emit(CoreEvent::Notice { level: "warn", text: format!("Could not finish joining: {e}. Ask for a new invite.") });
            }
        });
    }

    /// Download and open `chunks` chunks sealed under `key`, and check the
    /// whole against `sha3`. A mailbox may hold blobs that do not open
    /// (anyone who learns its name can post there): the first that does counts.
    pub(crate) async fn fetch_chunks(&self, key: &[u8; 32], chunks: u32, relays: &[String], sha3: &[u8; 32]) -> Result<Vec<u8>> {
        let net = self.net().ok_or(CoreError::Net("offline".into()))?;
        let rs = file_routing(key);
        let mut data = Vec::new();
        for i in 0..chunks as u64 {
            let mb = rs.mailbox(i);
            let mut got = None;
            'relays: for r in relays {
                let Ok(resp) = net.fetch(r, &FetchRequest { wants: vec![(mb, 0)], limit: 8 }).await else { continue };
                for b in resp.blobs {
                    if let Ok(Wire::Chunk(c)) = rs.open(i, &Envelope { mailbox: mb, blob: b.blob }) {
                        got = Some(c);
                        break 'relays;
                    }
                }
            }
            data.extend(got.ok_or(CoreError::Net("no longer on the relay".into()))?);
        }
        if umbra_crypto::hash(&[&data]) != *sha3 {
            return Err(CoreError::Denied("failed its integrity check".into()));
        }
        Ok(data)
    }

    /// Store a freshly received ledger: its ops, and its snapshot if it has one.
    pub(crate) fn save_ledger(&self, conv: &ConvId, ledger: &Ledger) -> Result<()> {
        // Ops left from an earlier membership that this ledger no longer holds.
        let stale: Vec<OpHash> = self
            .inner
            .store
            .ops(conv)?
            .iter()
            .filter_map(|b| SignedOp::decode(b).ok())
            .map(|o| o.hash())
            .filter(|h| ledger.get(h).is_none())
            .collect();
        self.inner.store.delete_ops(conv, &stale)?;
        for op in ledger.ops() {
            self.inner.store.put_op(conv, &op.hash(), &op.encode())?;
        }
        match ledger.snapshot() {
            Some(snap) => self.inner.store.put(&format!("snap/{}", hx(conv)), &snap)?,
            None => self.inner.store.delete(&format!("snap/{}", hx(conv)))?,
        }
        Ok(())
    }

    fn on_join_accept(&self, st: &mut St, pj: PendingJoin, mut acc: Admission) -> Result<()> {
        if acc.community != pj.invite.community || acc.genesis != pj.invite.genesis {
            return Err(CoreError::Denied("join accept for a different community".into()));
        }
        if st.convs.get(&acc.community).is_some_and(|c| c.rec.status == ConvStatus::Active) {
            return Ok(());
        }
        let persona = self.inner.root.community_persona(&acc.community, pj.linked);
        let mid = MlsIdentity::for_device(&persona, self.inner.device.leaf());
        // Check the ledger before touching any state: it must be rooted in
        // the invite's genesis and must show that we were admitted.
        let ledger = acc.ledger()?;
        if !ledger.state().is_some_and(|s| s.members.contains_key(&persona.id())) {
            return Err(CoreError::Denied("join accept does not show us as a member".into()));
        }
        // Back in a community we were in: its ledger must carry on from ours.
        if st.convs.get(&acc.community).is_some_and(|old| !v4::extends(&old.ledger, &ledger)) {
            return Err(CoreError::Denied("join accept: its ledger does not carry on from the one we hold".into()));
        }
        // A DM request names its sender by their contact card, which anyone
        // can copy. The person behind that card must really be in the DM.
        let me = persona.id();
        if pj.is_dm
            && !ledger.state().is_some_and(|s| s.members.keys().any(|m| *m != me && self.has_card(&acc.community, m)))
        {
            return Err(CoreError::Denied("the person named in this DM request is not in the DM".into()));
        }
        // Any MLS state left from an earlier membership would block the join.
        // The Welcome must be for this community's group and nothing else.
        st.mls.delete_group(&acc.community)?;
        let group = acc.join(&st.mls)?;
        if !st.mls.member_ids(&group).contains(&persona.id()) {
            let _ = st.mls.delete_group(&acc.community);
            return Err(CoreError::Denied("join accept is for a group we are not in".into()));
        }
        self.save_mls(st);
        self.save_ledger(&acc.community, &ledger)?;
        let now = now_ms();
        let rec = ConvRecord {
            id: acc.community,
            genesis: acc.genesis,
            is_dm: acc.is_dm,
            linked: pj.linked,
            routing: vec![(period_of(now).saturating_sub(1), acc.routing.0)],
            fallback_relays: acc.relays,
            lamport: 0,
            joined_period: period_of(now),
            status: ConvStatus::Active,
            intents: vec![],
            last_self_update: now,
        };
        let conv = Conv::new(rec, persona, mid, Some(group), ledger);
        self.save_conv(&conv);
        self.sync_conv(&conv);
        let name = conv.name();
        st.convs.insert(acc.community, conv);
        st.pending_joins.remove(&pj.id);
        self.inner.store.delete(&format!("join/{}", hx(&pj.id)))?;
        self.refresh_subscriptions(st);
        self.emit(CoreEvent::ConvListChanged);
        self.emit(CoreEvent::Notice { level: "info", text: format!("Joined {name}") });
        Ok(())
    }

    // ------------------------------------------------------------------
    // outgoing helpers

    /// Encrypt an application message to the group and seal it for transport.
    fn send_app(&self, st: &mut St, id: &ConvId, body: AppBody) -> Result<Out> {
        Ok(self.send_app_full(st, id, body)?.0)
    }

    /// Like [`Self::send_app`] but also returns the new message's ID.
    fn send_app_full(&self, st: &mut St, id: &ConvId, body: AppBody) -> Result<(Out, MessageId)> {
        let St { mls, convs, .. } = &mut *st;
        let conv = convs.get_mut(id).ok_or(CoreError::NotFound("conversation"))?;
        if conv.rec.status != ConvStatus::Active {
            return Err(CoreError::Denied("you are no longer a member".into()));
        }
        let private = body.channel().filter(|c| conv.ledger.state().is_some_and(|s| s.is_private(c)));
        conv.rec.lamport = (conv.rec.lamport + 1).min(LAMPORT_CAP);
        let mut msg = AppMessage { id: umbra_crypto::random_bytes(), lamport: conv.rec.lamport, ts: now_ms(), body };
        self.prove(id, conv, &mut msg);
        if let Some(channel) = private {
            let out = self.send_chan_app(st, id, channel, &msg)?;
            return Ok((out, msg.id));
        }
        let group = conv.group.as_mut().ok_or(CoreError::NotFound("group"))?;
        let ct = mls.encrypt(group, &conv.mid, &msg.encode())?;
        let env = conv.rec.current_routing().seal(period_of(now_ms()), &Wire::MlsApp(ct));
        let relays = conv.relays();
        self.save_mls(st);
        Ok((Out { relays, env, gossip: false }, msg.id))
    }

    fn put_message(&self, conv: &ConvId, m: &StoredMessage) {
        let bytes = postcard::to_stdvec(m).expect("serializable");
        if let Err(e) = self.inner.store.put_message(conv, &m.channel, &m.id, m.lamport, m.ts, &bytes) {
            tracing::error!(error = %e, "store message");
        }
    }

    fn get_message(&self, conv: &ConvId, id: &MessageId) -> Option<StoredMessage> {
        self.inner.store.get_message(conv, id).ok().flatten().and_then(|r| postcard::from_bytes(&r.value).ok())
    }

    fn message_dto(&self, conv: &Conv, m: &StoredMessage) -> MessageDto {
        let state = conv.ledger.state();
        let me = conv.my_id();
        let member = state.and_then(|s| s.members.get(&m.author));
        let color = member.and_then(|mm| {
            let s = state.expect("member implies state");
            mm.roles.iter().filter_map(|r| s.roles.get(r)).max_by_key(|r| r.position).map(|r| r.color)
        });
        let removed = state.is_some_and(|s| s.deleted_messages.contains(&(m.channel, m.id)));
        // Moderators keep seeing removed content so the community can review
        // (and vote to restore) it; everyone else gets the tombstone only.
        let moderator = state.is_some_and(|s| s.channel_perms(&me, &m.channel).contains(Perms::MANAGE_MESSAGES));
        let hidden = m.retracted || (removed && !moderator);
        let text = if hidden { String::new() } else { m.text.clone() };
        let mine = m.author == me;
        let (html, mut mentions_me) = if text.is_empty() {
            (String::new(), false)
        } else if !text.contains('@') {
            (markdown::render(&text), false)
        } else {
            let mut names: Vec<markdown::Mention> = Vec::new();
            if let Some(s) = state {
                for x in s.members.values() {
                    names.push(markdown::Mention { name: x.shown_name().to_owned(), me: x.id == me });
                    if x.nick.is_some() {
                        names.push(markdown::Mention { name: x.display_name.clone(), me: x.id == me });
                    }
                }
                // `@everyone` and unmentionable roles only count from people
                // allowed to mention everyone in that channel.
                let loud = !s.is_dm && s.channel_perms(&m.author, &m.channel).contains(Perms::MENTION_EVERYONE);
                if loud {
                    names.push(markdown::Mention { name: "everyone".into(), me: true });
                }
                let my_roles = s.members.get(&me).map(|x| x.roles.clone()).unwrap_or_default();
                for r in s.roles.values().filter(|r| r.id != umbra_ledger::EVERYONE_ROLE && (r.mentionable || loud)) {
                    names.push(markdown::Mention { name: r.name.clone(), me: my_roles.contains(&r.id) });
                }
            }
            markdown::render_with(&text, &names)
        };
        if !hidden
            && !mentions_me
            && let Some(parent) = m.reply_to.and_then(|r| self.get_message(&conv.rec.id, &r))
        {
            mentions_me = parent.author == me;
        }
        MessageDto {
            id: hx(&m.id),
            channel: hx(&m.channel),
            author: hx(&m.author),
            author_name: member.map(|x| x.shown_name().to_owned()).unwrap_or_else(|| m.author_name.clone()),
            author_color: color,
            ts: m.ts,
            lamport: m.lamport,
            html,
            text,
            reply_to: m.reply_to.map(|r| hx(&r)),
            attachments: if hidden {
                vec![]
            } else {
                m.attachments
                    .iter()
                    .enumerate()
                    .map(|(i, a)| AttachmentDto { index: i as u32, name: a.name.clone(), mime: a.mime.clone(), size: a.size })
                    .collect()
            },
            edited: m.edited,
            reactions: m
                .reactions
                .iter()
                // Reactions of people you blocked don't count on your side.
                .map(|(e, who)| ReactionDto {
                    emoji: e.clone(),
                    count: who.iter().filter(|w| !self.blocked(w)).count(),
                    mine: who.contains(&me),
                })
                .filter(|r| r.count > 0)
                .collect(),
            removed_by_mods: removed,
            retracted: m.retracted,
            mine,
            // A blocked member's message is kept, so unblocking shows it
            // again, but it is flagged and never mentions you.
            blocked: !mine && self.blocked(&m.author),
            mentions_me: mentions_me && !mine && !self.blocked(&m.author),
            pinned: state.is_some_and(|s| s.channels.get(&m.channel).is_some_and(|c| c.pins.contains(&m.id))),
        }
    }

    async fn with_conv_out<T>(
        &self,
        conv: &str,
        f: impl FnOnce(&Core, &mut St, &ConvId) -> Result<(T, Vec<Out>)>,
    ) -> Result<T> {
        let id: ConvId = unhex(conv)?;
        let (v, outs) = {
            let mut st = self.inner.st.lock().await;
            if !st.convs.contains_key(&id) {
                return Err(CoreError::NotFound("conversation"));
            }
            f(self, &mut st, &id)?
        };
        self.flush(outs).await;
        Ok(v)
    }

    /// Author a ledger op, broadcast it, and apply local effects.
    fn author_op(&self, st: &mut St, id: &ConvId, kind: OpKind) -> Result<(SignedOp, Vec<Out>)> {
        let conv = st.convs.get_mut(id).ok_or(CoreError::NotFound("conversation"))?;
        let before = conv.relays();
        let now = now_ms();
        let (op, out) =
            conv.ledger.author_checked(&conv.persona.sig, kind, now).map_err(|r| CoreError::Denied(r.to_string()))?;
        self.save_op(id, &op);
        let mut first = self.send_app(st, id, AppBody::Ledger(vec![op.clone()]))?;
        // A change of relays goes out on the old ones as well: members still
        // listening there learn of it from them.
        for r in before {
            if !first.relays.contains(&r) {
                first.relays.push(r);
            }
        }
        let mut outs = vec![first];
        self.ledger_settled(st, id, v4::Settled::of(&out), &mut outs);
        self.apply_effects(st, id, &out.effects, out.replayed);
        self.reconcile(st, id);
        outs.extend(self.drive(st, id));
        outs.extend(self.sync_chans(st, id));
        self.refresh_subscriptions(st);
        self.emit(CoreEvent::ConvUpdated { conv: hx(id) });
        Ok((op, outs))
    }

    // ==================================================================
    // Public API
    // ==================================================================

    pub async fn profile(&self) -> ProfileDto {
        let st = self.inner.st.lock().await;
        let card = self.inner.home.card(&st.profile.display_name, self.shared_relays(&st.profile.settings.relays));
        ProfileDto {
            display_name: st.profile.display_name.clone(),
            home_id: hx(&self.inner.home.id()),
            fingerprint: self.inner.home.sig.verifying_key().fingerprint(),
            card: card.encode(),
            settings: st.profile.settings.clone().settled(),
            prefs: self.prefs(),
        }
    }

    /// Device-local preferences (auto-lock, notifications).
    pub fn prefs(&self) -> Prefs {
        self.inner.prefs.lock().clone()
    }

    pub async fn update_prefs(&self, p: Prefs) -> Result<()> {
        let p = clean_prefs(p);
        let bytes = serde_json::to_vec(&p).map_err(|e| CoreError::BadInput(e.to_string()))?;
        self.inner.store.put_raw("prefs", &bytes)?;
        let net = |p: &Prefs| (p.hops, p.call_hops, p.relay_for_others, p.node_port);
        let rewire = {
            let mut cur = self.inner.prefs.lock();
            let changed = net(&cur) != net(&p);
            *cur = p;
            changed
        };
        self.drop_blocked_requests().await;
        if rewire {
            // Everything open used the old path: it all goes, and comes
            // back on the new one.
            self.restart_net().await?;
        }
        Ok(())
    }

    /// Silence notifications for one conversation on this device.
    pub fn set_muted(&self, conv: &str, muted: bool) -> Result<()> {
        let id: ConvId = unhex(conv)?;
        let key = format!("mute/{}", hx(&id));
        if muted {
            self.inner.store.put_raw(&key, &[1])?;
            self.inner.muted.lock().insert(id);
        } else {
            self.inner.store.delete(&key)?;
            self.inner.muted.lock().remove(&id);
        }
        self.sync_mute(id, muted);
        self.emit(CoreEvent::ConvListChanged);
        Ok(())
    }

    // ---- backup -----------------------------------------------------------

    /// Everything needed to carry on from this device, sealed under
    /// `passphrase`: identity, group keys, ledgers, settings and (optionally)
    /// message history. Cached attachment files are left out.
    ///
    /// The file carries the root secret, so `current` (this profile's
    /// passphrase, plus `second`, the required hardware key's secret, when
    /// one is required) must be given: an unlocked session alone cannot
    /// take everything away under a passphrase of its own choosing.
    pub async fn export_backup(
        &self,
        current: &str,
        second: Option<&[u8; 32]>,
        passphrase: &str,
        history: bool,
        params: PassphraseParams,
    ) -> Result<Vec<u8>> {
        if !self.inner.store.verify_passphrase(current, second)? {
            return Err(CoreError::Denied("wrong passphrase".into()));
        }
        if passphrase.chars().count() < 8 {
            return Err(CoreError::BadInput("backup passphrase must be at least 8 characters".into()));
        }
        let dump = {
            // Hold the state lock so group state and ledgers are consistent.
            let st = self.inner.st.lock().await;
            self.save_mls(&st);
            self.inner.store.dump(BACKUP_SKIP, history)?
        };
        let pass = Zeroizing::new(passphrase.to_owned());
        umbra_net::rt::blocking(move || backup::seal(&dump, &pass, params))
            .await
            .map_err(|e| CoreError::BadInput(e.to_string()))?
    }

    /// Create the profile in `data_dir` from a backup file, protected by a
    /// new local `passphrase`.
    pub async fn import_backup(
        data_dir: &Path,
        bytes: &[u8],
        backup_passphrase: &str,
        passphrase: &str,
        params: PassphraseParams,
    ) -> Result<Self> {
        if Self::profile_exists(data_dir) {
            return Err(CoreError::ProfileExists);
        }
        let mut dump = backup::open(bytes, backup_passphrase)?;
        // Ledger ops are loaded without signature checks at every unlock, so
        // nothing unsigned or mislabelled may get into the store from a file.
        dump.ops.retain(|(conv, hash, bytes)| {
            SignedOp::decode(bytes).is_ok_and(|op| op.op.community == *conv && op.hash() == *hash && op.verify().is_ok())
        });
        if !dump.kv.iter().any(|(k, _)| k == "root") || !dump.kv.iter().any(|(k, _)| k == "profile") {
            return Err(CoreError::BadInput("this backup does not contain a profile".into()));
        }
        Store::prepare_dir(data_dir).map_err(|e| CoreError::BadInput(e.to_string()))?;
        let path = db_path(data_dir);
        let filled = (|| -> Result<()> {
            let store = Store::open(&path, passphrase, params)?;
            store.restore(&dump)?;
            // Rotate our keys in every group soon after restoring, in case the
            // backup file was ever exposed.
            for key in store.keys_with_prefix("conv/")? {
                if let Some(mut rec) = store.get::<ConvRecord>(&key)? {
                    rec.last_self_update = 0;
                    store.put(&key, &rec)?;
                }
            }
            Ok(())
        })();
        if let Err(e) = filled {
            // Don't leave half a profile behind.
            Store::destroy(&path);
            return Err(e);
        }
        Self::unlock(data_dir, passphrase, params).await
    }

    pub async fn set_display_name(&self, name: &str) -> Result<()> {
        let mut st = self.inner.st.lock().await;
        st.profile.display_name = clean_name(name);
        save_profile(&self.inner.store, &st.profile)?;
        self.sync_profile(&st.profile);
        Ok(())
    }

    pub async fn update_settings(&self, s: Settings) -> Result<()> {
        if let Some(p) = s.custom_proxy() {
            umbra_net::relay::normalize_proxy(p).map_err(|e| CoreError::BadInput(e.to_string()))?;
        }
        let s = s.settled();
        {
            let mut st = self.inner.st.lock().await;
            st.profile.settings = s;
            save_profile(&self.inner.store, &st.profile)?;
            self.sync_profile(&st.profile);
        }
        self.restart_net().await
    }

    /// `current` is the current passphrase; `second` is the hardware-key
    /// secret when a key is required.
    pub async fn change_passphrase(&self, current: &str, new: &str, second: Option<&[u8; 32]>) -> Result<()> {
        if new.chars().count() < 8 {
            return Err(CoreError::BadInput("passphrase must be at least 8 characters".into()));
        }
        Ok(self.inner.store.change_passphrase_with(current, new, PassphraseParams::INTERACTIVE, second)?)
    }

    // ---- unlock methods ---------------------------------------------------

    pub fn slots(&self) -> Result<Vec<SlotInfo>> {
        Ok(self.inner.store.slots()?)
    }

    /// The hardware-key slot required alongside the passphrase, if any.
    pub fn required_key(&self) -> Result<Option<i64>> {
        Ok(self.inner.store.required_key()?)
    }

    /// Enroll an unlock method whose provider released `secret`.
    /// `passphrase` is the current passphrase.
    pub fn add_slot(&self, passphrase: &str, label: &str, params: SlotParams, secret: &[u8; 32]) -> Result<i64> {
        Ok(self.inner.store.add_slot(passphrase, clean_name(label).as_str(), params, secret)?)
    }

    pub fn remove_slot(&self, id: i64) -> Result<()> {
        Ok(self.inner.store.remove_slot(id)?)
    }

    /// Require hardware key `slot` together with the passphrase from now on.
    pub fn require_key(&self, passphrase: &str, slot: i64, secret: &[u8; 32]) -> Result<()> {
        if !self.inner.store.verify_passphrase(passphrase, None)? {
            return Err(CoreError::Denied("wrong passphrase".into()));
        }
        Ok(self.inner.store.require_key(passphrase, PassphraseParams::INTERACTIVE, slot, secret)?)
    }

    /// Let the passphrase (and other methods) unlock on their own again.
    /// `secret` is the required key's secret: it proves possession and keeps
    /// the key enrolled as a standalone method.
    pub fn relax_key(&self, passphrase: &str, secret: &[u8; 32]) -> Result<()> {
        if !self.inner.store.verify_passphrase(passphrase, Some(secret))? {
            return Err(CoreError::Denied("wrong passphrase or key".into()));
        }
        Ok(self.inner.store.relax_key(passphrase, PassphraseParams::INTERACTIVE, Some(secret))?)
    }

    pub async fn status(&self) -> StatusDto {
        let anonymity = self.inner.st.lock().await.profile.settings.anonymity;
        let (relays, peers) = match self.net() {
            Some(n) => {
                let mut r: Vec<_> = n.relay_status().into_iter().collect();
                r.sort();
                (r, n.p2p_peers())
            }
            None => (vec![], 0),
        };
        let route = self.inner.st.lock().await.profile.settings.route();
        let hop = self.inner.hop.lock().as_ref().map(|(_, h)| h.status());
        let net = self.net();
        let custom = self.inner.tor.lock().as_ref().is_some_and(|t| t.custom);
        let with_hops = hop.as_ref().is_some_and(|h| h.hops > 0);
        let path = match &net {
            Some(n) if n.blocked().is_some() => "blocked",
            _ if cfg!(target_arch = "wasm32") && route == NetRoute::Gateway => "gateway",
            _ if cfg!(target_arch = "wasm32") && route == NetRoute::Tor => "torBrowser",
            _ if with_hops && route == NetRoute::Both => "torHops",
            _ if with_hops => "hops",
            Some(n) if n.config().socks5.is_some() && custom => "proxy",
            Some(n) if n.config().socks5.is_some() => "tor",
            _ => "direct",
        };
        let tor = self.tor_status();
        let hops = hop.map(|h| HopStatusDto {
            hops: h.hops,
            nodes: h.nodes,
            circuits: h.circuits,
            relaying: h.relaying,
            listed_as: h.listed_as,
            listing_problem: h.listing_problem,
            upnp: h.upnp,
            carried: h.carried.circuits,
            problem: h.problem,
        });
        StatusDto { relays, peers, anonymity, path, route, hops, tor }
    }

    pub async fn conversations(&self) -> (Vec<ConvSummary>, Vec<PendingJoinDto>, Vec<DmRequestDto>) {
        let st = self.inner.st.lock().await;
        let muted = self.inner.muted.lock().clone();
        let mut convs: Vec<ConvSummary> = st
            .convs
            .values()
            .filter(|c| !self.is_closed(&c.rec.id))
            .map(|c| {
                let mut channels: Vec<ChannelDto> =
                    c.ledger.state().map(|s| ChannelDto::visible(s, &c.my_id())).unwrap_or_default();
                Self::mark_keys(c, &mut channels);
                let me = c.my_id();
                // The person whose card we hold, not whoever sorts first.
                let peer = c.ledger.state().filter(|s| s.is_dm).and_then(|s| {
                    let others: Vec<MemberId> = s.members.keys().filter(|m| **m != me).copied().collect();
                    self.dm_card(&c.rec.id, &me)
                        .map(|k| k.body.vk.id())
                        .filter(|id| s.members.contains_key(id))
                        .or_else(|| if let [only] = others[..] { Some(only) } else { None })
                });
                let name = if c.rec.is_dm && peer.is_none() {
                    self.friend_name(&c.rec.id)
                        .or_else(|| self.dm_card(&c.rec.id, &me).map(|k| k.body.display_name))
                        .unwrap_or_else(|| c.name())
                } else {
                    c.name()
                };
                ConvSummary {
                    id: hx(&c.rec.id),
                    name,
                    friend: if c.rec.is_dm { self.friend_status(&c.rec.id) } else { None },
                    peer: peer.map(|p| hx(&p)),
                    is_dm: c.rec.is_dm,
                    status: status_str(c.rec.status),
                    my_id: hx(&c.my_id()),
                    member_count: c.ledger.state().map(|s| s.members.len()).unwrap_or(0),
                    channels,
                    muted: muted.contains(&c.rec.id),
                    icon: c.ledger.state().and_then(|s| icon_url(&s.icon)),
                }
            })
            .collect();
        convs.sort_by_key(|a| a.name.to_lowercase());
        let pending = st
            .pending_joins
            .values()
            .map(|p| PendingJoinDto { id: hx(&p.id), name_hint: p.invite.name_hint.clone(), since: p.created, wait_until: p.wait_until })
            .chain(self.pending_device_dtos(&st))
            .collect();
        let dms = st.dm_requests.values().map(|r| self.dm_dto(r)).collect();
        (convs, pending, dms)
    }

    pub async fn community(&self, conv: &str) -> Result<CommunityDto> {
        let id: ConvId = unhex(conv)?;
        let st = self.inner.st.lock().await;
        let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
        let s = c.ledger.state().ok_or(CoreError::NotFound("ledger"))?;
        let me = c.my_id();
        let name_of = |m: &[u8; 32]| s.members.get(m).map(|x| x.shown_name().to_owned()).unwrap_or_else(|| fingerprint(m)[..9].to_owned());
        let chan_of = |ch: &[u8; 16]| s.channels.get(ch).map(|x| x.name.clone()).unwrap_or_else(|| "deleted".into());
        let role_of = |r: &[u8; 16]| s.roles.get(r).map(|x| x.name.clone()).unwrap_or_else(|| "deleted-role".into());
        let left = rejoin::last_leaves(c);
        let mut members: Vec<MemberDto> = s
            .members
            .values()
            .map(|m| {
                let mut rs: Vec<&umbra_ledger::Role> = m.roles.iter().filter_map(|r| s.roles.get(r)).collect();
                rs.sort_by_key(|r| std::cmp::Reverse(r.position));
                MemberDto {
                    id: hx(&m.id),
                    name: m.shown_name().to_owned(),
                    display_name: m.display_name.clone(),
                    nick: m.nick.clone(),
                    roles: rs.iter().map(|r| hx(&r.id)).collect(),
                    color: rs.iter().find(|r| r.color != 0).map(|r| r.color),
                    hoist: rs.iter().find(|r| r.hoist).map(|r| hx(&r.id)),
                    icon: rs.iter().find(|r| !r.icon.is_empty()).map(|r| r.icon.clone()).unwrap_or_default(),
                    owner: s.is_owner(&m.id),
                    timeout_until: m.timeout_until,
                    fingerprint: fingerprint(&m.id),
                    joined: m.joined_ts,
                    rejoined: rejoin::rejoined(m.joined_ts, left.get(&m.id).copied()),
                    probation: s.on_probation(&m.id),
                    vouches: s.v5.probation.get(&m.id).map(|v| v.iter().map(|x| hx(x)).collect()).unwrap_or_default(),
                    admitted_by: s.v5.admitted_by.get(&m.id).map(|x| hx(x)),
                }
            })
            .collect();
        members.sort_by_key(|a| a.name.to_lowercase());
        let mut roles: Vec<RoleDto> = s
            .roles
            .values()
            .map(|r| RoleDto {
                id: hx(&r.id),
                name: r.name.clone(),
                color: r.color,
                perms: r.perms.bits(),
                position: r.position,
                hoist: r.hoist,
                mentionable: r.mentionable,
                icon: r.icon.clone(),
                members: if r.id == umbra_ledger::EVERYONE_ROLE {
                    s.members.len()
                } else {
                    s.members.values().filter(|m| m.roles.contains(&r.id)).count()
                },
            })
            .collect();
        roles.sort_by_key(|r| std::cmp::Reverse(r.position));
        let mut categories: Vec<CategoryDto> = s
            .categories
            .values()
            .map(|c| CategoryDto { id: hx(&c.id), name: c.name.clone(), position: c.position, overwrites: Vec::new() })
            .collect();
        for c in categories.iter_mut() {
            let id: [u8; 16] = unhex(&c.id)?;
            c.overwrites = ChannelDto::category_overwrites(s, &id);
        }
        categories.sort_by_key(|c| c.position);
        let mut channels = ChannelDto::visible(s, &me);
        Self::mark_keys(c, &mut channels);
        let mod_log = if s.perms(&me).contains(Perms::VIEW_AUDIT_LOG) {
            s.mod_log
                .iter()
                .rev()
                .take(500)
                .map(|e| ModLogDto {
                    op: hx(&e.op),
                    ts: e.ts,
                    actor: hx(&e.actor),
                    actor_name: name_of(&e.actor),
                    kind: action_kind(&e.action),
                    summary: describe(&e.action, &name_of, &chan_of, &role_of),
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut invites: Vec<InviteDto> = s
            .invites
            .values()
            .map(|i| InviteDto {
                id: hx(&i.id),
                uses: i.uses,
                max_uses: i.max_uses,
                expires: i.expires_ts,
                mine: i.creator == me,
                link: (i.creator == me).then(|| self.invite_link(&st, c, i.id, i.secret)),
                waiting: false,
            })
            .collect();
        if s.is_v5() {
            let now = now_ms();
            for g in self.local_grants(&id) {
                let umbra_ledger::GrantWhat::Invite { uses } = g.grant.grant.what else { continue };
                let gid = g.grant.grant.invite_id();
                if g.expires <= now || s.v5.revoked.contains_key(&gid) {
                    continue;
                }
                invites.push(InviteDto {
                    id: hx(&gid),
                    uses: s.v5.grant_uses.get(&g.grant.grant.id()).map_or(0, |u| u.0),
                    max_uses: uses,
                    expires: g.expires,
                    mine: true,
                    link: Some(self.invite_link(&st, c, gid, g.secret)),
                    waiting: !g.ready,
                });
            }
        }
        Ok(CommunityDto {
            id: hx(&id),
            name: c.name(),
            is_dm: s.is_dm,
            status: status_str(c.rec.status),
            my_id: hx(&me),
            my_perms: s.perms(&me).bits(),
            my_rank: s.rank(&me),
            rules: s.rules.clone(),
            icon: icon_url(&s.icon),
            emojis: EmojiDto::list(s),
            emojis_shared: !s.emojis_private,
            members,
            roles,
            categories,
            channels,
            mod_log,
            invites,
            banned: s.banned.iter().map(|(m, r)| (hx(m), r.clone())).collect(),
            relays: c.relays(),
            epoch: c.group.as_ref().map(|g| st.mls.epoch(g)).unwrap_or(0),
            ledger_ops: c.ledger.len(),
            proto: s.proto,
            owner: hx(&s.owner),
            blocklists: s.blocklists.clone(),
            blocked_hashes: self.inner.blocklists.lock().get(&id).map(|b| b.hashes.len()).unwrap_or(0),
            policy: (&s.policy).into(),
            security: Self::security_dto(s),
            council: s.v5.council.as_ref().filter(|_| s.is_v5()).map(|k| CouncilDto {
                members: k.members.iter().map(|x| hx(x)).collect(),
                k: k.k,
                last_anchor: k.last_anchor,
                owner_seen: s.v5.owner_seen,
            }),
            cosign_requests: c
                .cosign_in
                .iter()
                .map(|a| CosignDto {
                    req: hx(&a.req),
                    from: hx(&a.from),
                    what: v5::describe(s, &a.what),
                    signed: 0,
                    declined: 0,
                    asked: 0,
                    at: a.at,
                })
                .collect(),
            cosign_asking: if s.is_v5() { self.asking_dto(&id, s) } else { Vec::new() },
            welcome: s.is_v5().then(|| s.welcome_channel()).flatten().map(|w| hx(&w)),
            replaced_by: self.replaced_by(&id),
        })
    }

    fn invite_link(&self, st: &St, c: &Conv, invite_id: [u8; 16], secret: [u8; 32]) -> String {
        Invite {
            community: c.rec.id,
            genesis: c.rec.genesis,
            invite_id,
            secret,
            relays: self.reach_relays(st, &c.relays()),
            name_hint: c.ledger.state().map(|s| s.name.clone()).unwrap_or_default(),
        }
        .encode_with_hint(Self::invite_hint(c).as_ref())
    }

    /// Found a new community in which every member may invite others.
    /// Returns its ID.
    pub async fn create_community(&self, name: &str) -> Result<String> {
        self.create_community_with(name, true).await
    }

    /// Found a new community. Members do not invite others unless
    /// `members_can_invite`: only the owner and roles given the permission
    /// do. Returns its ID.
    pub async fn create_community_with(&self, name: &str, members_can_invite: bool) -> Result<String> {
        let id = hx(&self.found(name, GovModel::FounderLed, false).await?);
        // Nobody else is in it yet, so it can start on the current format
        // without a notice.
        self.with_conv_out(&id, |core, st, cid| {
            let (_, mut outs) = core.author_op(st, cid, OpKind::Upgrade { proto: PROTO_MAX })?;
            if !members_can_invite {
                let everyone = st.convs[cid].ledger.state().and_then(|s| s.roles.get(&umbra_ledger::EVERYONE_ROLE).cloned());
                if let Some(e) = everyone {
                    let edit = umbra_ledger::Action::EditRole { id: e.id, name: e.name, color: e.color, perms: e.perms.difference(Perms::INVITE) };
                    outs.extend(core.author_op(st, cid, OpKind::Act(edit))?.1);
                }
            }
            core.checkpoint_now(st, cid, &mut outs)?;
            Ok(((), outs))
        })
        .await?;
        Ok(id)
    }

    async fn found(&self, name: &str, model: GovModel, is_dm: bool) -> Result<ConvId> {
        let name = clean_name(name);
        if name.is_empty() {
            return Err(CoreError::BadInput("name required".into()));
        }
        let mut st = self.inner.st.lock().await;
        let id: ConvId = umbra_crypto::random_bytes();
        let linked = is_dm || st.profile.settings.linked_personas;
        let persona = self.inner.root.community_persona(&id, linked);
        let mid = MlsIdentity::for_device(&persona, self.inner.device.leaf());
        let group = st.mls.create_group(&mid, &id)?;
        self.save_mls(&st);
        let relays = self.shared_relays(&st.profile.settings.relays);
        if relays.is_empty() {
            return Err(CoreError::BadInput("add at least one relay in Settings first".into()));
        }
        let now = now_ms();
        let (ledger, genesis) = Ledger::found(
            &persona.sig,
            id,
            Founding { name, model, founder_name: st.profile.display_name.clone(), relays: relays.clone(), is_dm },
            now,
        );
        self.inner.store.put_op(&id, &genesis.hash(), &genesis.encode())?;
        let rec = ConvRecord {
            id,
            genesis: genesis.hash(),
            is_dm,
            linked,
            routing: vec![(period_of(now).saturating_sub(1), umbra_crypto::random_bytes())],
            fallback_relays: relays,
            lamport: 0,
            joined_period: period_of(now),
            status: ConvStatus::Active,
            intents: vec![],
            last_self_update: now,
        };
        let conv = Conv::new(rec, persona, mid, Some(group), ledger);
        self.save_conv(&conv);
        self.sync_conv(&conv);
        st.convs.insert(id, conv);
        self.refresh_subscriptions(&mut st);
        drop(st);
        self.emit(CoreEvent::ConvListChanged);
        Ok(id)
    }

    /// Create an invite link (recorded in the ledger so other members can see
    /// and revoke it).
    pub async fn create_invite(&self, conv: &str, max_uses: u32, expires_hours: u64) -> Result<String> {
        self.with_conv_out(conv, |core, st, id| {
            if st.convs[id].ledger.state().is_some_and(|s| s.is_v5()) {
                return core.create_grant_invite(st, id, max_uses, expires_hours);
            }
            let inv_id: [u8; 16] = umbra_crypto::random_bytes();
            let secret: [u8; 32] = umbra_crypto::random_bytes();
            let expires_ts = now_ms() + expires_hours.clamp(1, 24 * 30) * 3_600_000;
            let (_, outs) = core.author_op(
                st,
                id,
                OpKind::CreateInvite { id: inv_id, secret, max_uses: max_uses.clamp(1, 1000), expires_ts },
            )?;
            let link = core.invite_link(st, &st.convs[id], inv_id, secret);
            Ok((link, outs))
        })
        .await
    }

    pub async fn revoke_invite(&self, conv: &str, invite: &str) -> Result<()> {
        let inv: [u8; 16] = unhex(invite)?;
        self.with_conv_out(conv, |core, st, id| {
            let outs = core.author_op(st, id, OpKind::RevokeInvite { id: inv })?.1;
            let mut grants = core.local_grants(id);
            let before = grants.len();
            grants.retain(|g| g.grant.grant.invite_id() != inv);
            if grants.len() != before {
                let _ = core.inner.store.put(&format!("grants/{}", hx(id)), &grants);
                core.refresh_subscriptions(st);
            }
            Ok(((), outs))
        })
        .await
    }

    /// Ask to join via an invite link. Membership arrives asynchronously
    /// (`ConvListChanged`) once the inviter's client admits us.
    pub async fn join(&self, link: &str) -> Result<String> {
        let invite = Invite::decode(link)?;
        self.request_join(invite, false).await
    }

    async fn request_join(&self, mut invite: Invite, is_dm: bool) -> Result<String> {
        invite.relays = clean_relays(&invite.relays);
        if invite.relays.is_empty() {
            return Err(CoreError::BadInput("this invite names no usable relay".into()));
        }
        let (out, pid) = {
            let mut st = self.inner.st.lock().await;
            match st.convs.get(&invite.community).map(|c| c.rec.status) {
                Some(ConvStatus::Active) => return Err(CoreError::BadInput("you're already in this community".into())),
                // Removed earlier (kicked, or left via removal): drop the dead
                // record so a fresh join can replace it. Messages and ledger
                // ops stay, so history is still there after rejoining; banned
                // members are refused by the admitting member's ledger check.
                Some(_) => {
                    st.convs.remove(&invite.community);
                    st.mls.delete_group(&invite.community)?;
                    self.save_mls(&st);
                    self.inner.store.delete(&format!("conv/{}", hx(&invite.community)))?;
                }
                None => {}
            }
            // One attempt per community: a new invite replaces the one still
            // waiting (it may name relays that work where the old did not).
            let stale: Vec<[u8; 16]> = st.pending_joins.values().filter(|p| p.invite.community == invite.community).map(|p| p.id).collect();
            for old in stale {
                st.pending_joins.remove(&old);
                self.inner.store.delete(&format!("join/{}", hx(&old)))?;
            }
            let linked = is_dm || st.profile.settings.linked_personas;
            let persona = self.inner.root.community_persona(&invite.community, linked);
            let mid = MlsIdentity::for_device(&persona, self.inner.device.leaf());
            let kp = st.mls.key_package(&mid)?;
            self.save_mls(&st);
            let pid: [u8; 16] = umbra_crypto::random_bytes();
            let pj = PendingJoin {
                id: pid,
                reply_secret: umbra_crypto::random_bytes(),
                linked,
                display_name: st.profile.display_name.clone(),
                created: now_ms(),
                is_dm,
                invite: invite.clone(),
                left_stale: false,
                wait_until: 0,
            };
            let req = JoinRequest {
                key_package: kp,
                display_name: pj.display_name.clone(),
                invite_id: invite.invite_id,
                reply_secret: pj.reply_secret,
            };
            let env = invite.routing().seal(period_of(now_ms()), &Wire::JoinRequest(req));
            self.inner.store.put(&format!("join/{}", hx(&pid)), &pj)?;
            st.pending_joins.insert(pid, pj);
            self.refresh_subscriptions(&mut st);
            (Out { relays: invite.relays.clone(), env, gossip: false }, pid)
        };
        self.learn_hop_relays(&out.relays).await;
        // Sent again every half minute until a relay takes it: the request
        // is the only thing that gets an answer, and the join waits on it.
        if !self.deliver_while(vec![out], Some(pid)).await {
            self.emit(CoreEvent::Notice {
                level: "warn",
                text: "None of the invite's relays answered yet. Your request is sent again until one does; you can cancel it from the server list.".into(),
            });
        }
        self.emit(CoreEvent::ConvListChanged);
        Ok(hx(&pid))
    }

    pub async fn cancel_join(&self, pending: &str) -> Result<()> {
        let mut st = self.inner.st.lock().await;
        if self.cancel_pending_device(&mut st, pending) {
            self.refresh_subscriptions(&mut st);
            drop(st);
            self.emit(CoreEvent::ConvListChanged);
            return Ok(());
        }
        let pid: [u8; 16] = unhex(pending)?;
        st.pending_joins.remove(&pid);
        self.inner.store.delete(&format!("join/{}", hx(&pid)))?;
        self.refresh_subscriptions(&mut st);
        drop(st);
        self.emit(CoreEvent::ConvListChanged);
        Ok(())
    }

    /// Leave a community: record it in the ledger and forget local state.
    /// The remaining members' clients then remove our MLS leaf.
    pub async fn leave(&self, conv: &str) -> Result<()> {
        let id: ConvId = unhex(conv)?;
        // Everything of the community is deleted here once the others are
        // told. If no relay carries the news, they would count this member
        // in for good, and refuse every later attempt to rejoin. A live
        // connection proves a relay is there; without one (it may only be
        // between reconnects), ask the relays themselves.
        let relays = {
            let st = self.inner.st.lock().await;
            // Alone in it, there is nobody to tell.
            st.convs
                .get(&id)
                .filter(|c| c.rec.status == ConvStatus::Active && c.ledger.state().is_some_and(|s| s.members.len() > 1))
                .map(|c| c.relays())
        };
        let reachable = match &relays {
            Some(r) => self.reaches_any(r) || self.answers_any(r).await,
            None => true,
        };
        let outs = {
            let mut st = self.inner.st.lock().await;
            let active = st.convs.get(&id).is_some_and(|c| c.rec.status == ConvStatus::Active);
            if active && !reachable {
                return Err(CoreError::Net(
                    "none of this community's relays can be reached right now, so the others would not learn that you left. Try again once you are online.".into(),
                ));
            }
            let outs = if active { self.author_op(&mut st, &id, OpKind::Leave).map(|(_, o)| o).unwrap_or_default() } else { vec![] };
            // Nothing of this conversation stays on the device: its groups,
            // its records, its messages, ledger and cached files.
            if let Some(c) = st.convs.remove(&id) {
                for ch in c.chans.keys() {
                    let _ = st.mls.delete_group(&chans::chan_group_id(&id, ch));
                }
            }
            let _ = st.mls.delete_group(&id);
            let h = hx(&id);
            for k in self.inner.store.keys_with_prefix(&format!("chan/{h}/"))? {
                self.inner.store.delete(&k)?;
            }
            drop_key_packages(&st.mls, &self.inner.store, &format!("chan/{h}/"))?;
            drop_key_packages(&st.mls, &self.inner.store, &format!("dev/{h}"))?;
            for k in ["retry", "proof", "leaf", "seq", "active"].iter().flat_map(|p| self.inner.store.keys_with_prefix(&format!("{p}/{h}/")).unwrap_or_default()) {
            let _ = self.inner.store.delete(&k);
        }
        for k in [format!("conv/{h}"), format!("snap/{h}"), format!("blocklist/{h}"), format!("mute/{h}"), format!("seenat/{h}")] {
                self.inner.store.delete(&k)?;
            }
            self.inner.blocklists.lock().remove(&id);
            self.save_mls(&st);
            self.inner.store.delete_conversation(&id)?;
            let _ = self.inner.store.reclaim(u32::MAX);
            self.forget_friend(&id);
            self.forget_closed(&id);
            self.refresh_subscriptions(&mut st);
            outs
        };
        self.deliver_while(outs, None).await;
        self.emit(CoreEvent::ConvListChanged);
        Ok(())
    }

    /// Whether a live connection to any of `relays` is up.
    fn reaches_any(&self, relays: &[String]) -> bool {
        let Some(net) = self.net() else { return false };
        let up = net.relay_status();
        relays.iter().any(|r| up.get(r.trim_end_matches('/')).copied().unwrap_or(false))
    }

    /// Whether any of `relays` answers a request now, within 20 seconds.
    async fn answers_any(&self, relays: &[String]) -> bool {
        let Some(net) = self.net() else { return false };
        let asks = relays.iter().map(|r| {
            let net = net.clone();
            Box::pin(async move { matches!(umbra_net::rt::timeout(Duration::from_secs(20), net.info(r)).await, Ok(Ok(_))) })
        });
        let mut asks: Vec<_> = asks.collect();
        while !asks.is_empty() {
            let (ok, _, rest) = futures_util::future::select_all(asks).await;
            if ok {
                return true;
            }
            asks = rest;
        }
        false
    }

    /// Like [`Self::flush`], for envelopes that must arrive although nothing
    /// is left to send them again (a leave): what no relay took is tried
    /// again every half minute for a day while the app runs.
    /// With `pending`, only while that join is still waiting. Returns
    /// whether everything went out at once.
    async fn deliver_while(&self, outs: Vec<Out>, pending: Option<[u8; 16]>) -> bool {
        let mut left = Vec::new();
        let net = self.net();
        for o in outs {
            let sent = match &net {
                Some(n) => n.publish(&o.relays, o.env.mailbox, o.env.blob.clone(), o.gossip).await,
                None => 0,
            };
            if sent == 0 && !o.relays.is_empty() {
                left.push(o);
            }
        }
        if left.is_empty() {
            return true;
        }
        let weak = Arc::downgrade(&self.inner);
        umbra_net::rt::spawn(async move {
            for _ in 0..2880 {
                umbra_net::rt::sleep(Duration::from_secs(30)).await;
                let Some(inner) = weak.upgrade() else { return };
                let core = Core { inner };
                if let Some(pid) = pending
                    && !core.inner.st.lock().await.pending_joins.contains_key(&pid)
                {
                    return;
                }
                let Some(net) = core.net() else { continue };
                let mut still = Vec::new();
                for o in left {
                    if net.publish(&o.relays, o.env.mailbox, o.env.blob.clone(), o.gossip).await == 0 {
                        still.push(o);
                    }
                }
                left = still;
                if left.is_empty() {
                    return;
                }
            }
        });
        false
    }

    pub async fn send_message(&self, conv: &str, channel: &str, text: &str, reply_to: Option<&str>) -> Result<MessageDto> {
        let channel: ChannelId = unhex(channel)?;
        let reply_to: Option<MessageId> = reply_to.map(unhex).transpose()?;
        let text = text.trim();
        if text.is_empty() {
            return Err(CoreError::BadInput("empty message".into()));
        }
        if text.chars().count() > 8000 {
            return Err(CoreError::BadInput("message too long (8000 characters max)".into()));
        }
        let sent = self.post_chat(conv, channel, text.to_owned(), reply_to, vec![]).await?;
        self.reinvite(conv, text).await;
        Ok(sent)
    }

    async fn post_chat(
        &self,
        conv: &str,
        channel: ChannelId,
        text: String,
        reply_to: Option<MessageId>,
        attachments: Vec<Attachment>,
    ) -> Result<MessageDto> {
        self.with_conv_out(conv, |core, st, id| {
            let c = &st.convs[id];
            let s = c.ledger.state().ok_or(CoreError::NotFound("ledger"))?;
            if !s.can_send(&c.my_id(), &channel, now_ms()) {
                return Err(CoreError::Denied("you can't post in this channel".into()));
            }
            let text = core.filter_emojis(st, id, &text);
            let mut outs = core.emoji_out(st, id, channel, &text)?;
            let (out, msg_id) = core.send_app_full(
                st,
                id,
                AppBody::Chat { channel, text: text.clone(), reply_to, attachments: attachments.clone() },
            )?;
            let c = &st.convs[id];
            let sm = StoredMessage {
                id: msg_id,
                channel,
                author: c.my_id(),
                author_name: st.profile.display_name.clone(),
                lamport: c.rec.lamport,
                ts: now_ms(),
                text,
                reply_to,
                attachments,
                edited: None,
                reactions: BTreeMap::new(),
                retracted: false,
            };
            core.put_message(id, &sm);
            let dto = core.message_dto(c, &sm);
            core.save_conv(c);
            outs.push(out);
            Ok((dto, outs))
        })
        .await
    }

    pub async fn edit_message(&self, conv: &str, message: &str, text: &str) -> Result<()> {
        let mid: MessageId = unhex(message)?;
        let text = text.trim().to_owned();
        self.with_conv_out(conv, |core, st, id| {
            let mut sm = core.get_message(id, &mid).ok_or(CoreError::NotFound("message"))?;
            if sm.author != st.convs[id].my_id() {
                return Err(CoreError::Denied("you can only edit your own messages".into()));
            }
            if st.convs[id].ledger.state().is_some_and(|s| !s.policy.edits) {
                return Err(CoreError::Denied("this community has editing switched off".into()));
            }
            let text = core.filter_emojis(st, id, &text);
            let mut outs = core.emoji_out(st, id, sm.channel, &text)?;
            let out = core.send_app(st, id, AppBody::Edit { channel: sm.channel, target: mid, text: text.clone() })?;
            sm.text = text;
            sm.edited = Some(now_ms());
            core.put_message(id, &sm);
            core.emit(CoreEvent::MessageUpserted { conv: hx(id), message: core.message_dto(&st.convs[id], &sm) });
            outs.push(out);
            Ok(((), outs))
        })
        .await
    }

    pub async fn retract_message(&self, conv: &str, message: &str) -> Result<()> {
        let mid: MessageId = unhex(message)?;
        self.with_conv_out(conv, |core, st, id| {
            let mut sm = core.get_message(id, &mid).ok_or(CoreError::NotFound("message"))?;
            if sm.author != st.convs[id].my_id() {
                return Err(CoreError::Denied("use moderation to remove others' messages".into()));
            }
            let out = core.send_app(st, id, AppBody::Retract { channel: sm.channel, target: mid })?;
            sm.retracted = true;
            sm.text.clear();
            sm.attachments.clear();
            core.put_message(id, &sm);
            core.emit(CoreEvent::MessageUpserted { conv: hx(id), message: core.message_dto(&st.convs[id], &sm) });
            Ok(((), vec![out]))
        })
        .await
    }

    pub async fn react(&self, conv: &str, message: &str, emoji: &str, add: bool) -> Result<()> {
        let mid: MessageId = unhex(message)?;
        let emoji = markdown::reaction_key(emoji);
        self.with_conv_out(conv, |core, st, id| {
            let mut sm = core.get_message(id, &mid).ok_or(CoreError::NotFound("message"))?;
            let me = st.convs[id].my_id();
            if add && !core.reaction_allowed(st, id, &emoji) {
                return Err(CoreError::Denied("that emoji can't be used here".into()));
            }
            let mut outs = Vec::new();
            if add {
                outs.extend(core.emoji_out(st, id, sm.channel, &emoji)?);
            }
            let out = core.send_app(st, id, AppBody::React { channel: sm.channel, target: mid, emoji: emoji.clone(), add })?;
            let list = sm.reactions.entry(emoji.clone()).or_default();
            list.retain(|m| *m != me);
            if add {
                list.push(me);
            }
            if list.is_empty() {
                sm.reactions.remove(&emoji);
            }
            core.put_message(id, &sm);
            core.emit(CoreEvent::MessageUpserted { conv: hx(id), message: core.message_dto(&st.convs[id], &sm) });
            outs.push(out);
            Ok(((), outs))
        })
        .await
    }

    pub async fn typing(&self, conv: &str, channel: &str) -> Result<()> {
        let channel: ChannelId = unhex(channel)?;
        self.with_conv_out(conv, |core, st, id| {
            let out = core.send_app(st, id, AppBody::Typing { channel })?;
            Ok(((), vec![out]))
        })
        .await
    }

    /// Page through a channel, newest last. `before` is a message ID.
    pub async fn messages(&self, conv: &str, channel: &str, before: Option<&str>, limit: usize) -> Result<Vec<MessageDto>> {
        let id: ConvId = unhex(conv)?;
        let channel: ChannelId = unhex(channel)?;
        let before = match before {
            Some(b) => {
                let mid: MessageId = unhex(b)?;
                self.inner.store.get_message(&id, &mid)?.map(|r| (r.lamport, r.ts, r.id))
            }
            None => None,
        };
        let rows = self.inner.store.messages(&id, &channel, before, limit.clamp(1, 500))?;
        let st = self.inner.st.lock().await;
        let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
        if c.ledger.state().is_some_and(|s| s.channels.contains_key(&channel) && !s.can_view(&c.my_id(), &channel)) {
            return Ok(vec![]);
        }
        Ok(rows
            .into_iter()
            .filter_map(|r| postcard::from_bytes::<StoredMessage>(&r.value).ok())
            .map(|m| self.message_dto(c, &m))
            .collect())
    }

    /// The pinned messages of a channel, newest pin first.
    pub async fn pinned(&self, conv: &str, channel: &str) -> Result<Vec<MessageDto>> {
        let id: ConvId = unhex(conv)?;
        let channel: ChannelId = unhex(channel)?;
        let st = self.inner.st.lock().await;
        let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
        let Some(s) = c.ledger.state() else { return Ok(vec![]) };
        let Some(ch) = s.channels.get(&channel) else { return Ok(vec![]) };
        if !s.can_view(&c.my_id(), &channel) {
            return Ok(vec![]);
        }
        Ok(ch.pins.iter().filter_map(|m| self.get_message(&id, m)).map(|m| self.message_dto(c, &m)).collect())
    }

    /// Local full-text search (decrypt-and-scan; nothing is indexed in plaintext).
    pub async fn search(&self, conv: &str, query: &str, limit: usize) -> Result<Vec<MessageDto>> {
        let id: ConvId = unhex(conv)?;
        let q = query.to_lowercase();
        if q.trim().is_empty() {
            return Ok(vec![]);
        }
        let mut hits = Vec::new();
        self.inner.store.scan_messages(&id, |row| {
            if let Ok(m) = postcard::from_bytes::<StoredMessage>(&row.value)
                && !m.retracted && m.text.to_lowercase().contains(&q) {
                    hits.push(m);
                }
            hits.len() < limit.clamp(1, 200)
        })?;
        let st = self.inner.st.lock().await;
        let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
        let me = c.my_id();
        Ok(hits
            .iter()
            .filter(|m| {
                !c.ledger.state().is_some_and(|s| {
                    s.deleted_messages.contains(&(m.channel, m.id))
                        || (s.channels.contains_key(&m.channel) && !s.can_view(&me, &m.channel))
                })
            })
            .map(|m| self.message_dto(c, m))
            .collect())
    }

    // ---- governance ------------------------------------------------------

    pub async fn act(&self, conv: &str, action: ActionInput) -> Result<()> {
        let action = action.into_action(now_ms())?;
        self.with_conv_out(conv, |core, st, id| {
            if let Some(outs) = core.cosign_instead(st, id, &action)? {
                return Ok(((), outs));
            }
            Ok(((), core.author_op(st, id, OpKind::Act(action))?.1))
        })
        .await
    }

    pub async fn set_nickname(&self, conv: &str, name: &str) -> Result<()> {
        let display_name = clean_name(name);
        self.with_conv_out(conv, |core, st, id| Ok(((), core.author_op(st, id, OpKind::SetProfile { display_name })?.1)))
            .await
    }

    // ---- DMs --------------------------------------------------------------

    /// Start a DM with someone from their contact card. Creates a 2-person
    /// group and sends them a sealed (X-Wing) invite in their inbox.
    pub async fn start_dm(&self, card: &str, greeting: &str) -> Result<String> {
        let card = ContactCard::decode(card)?;
        if card.body.vk.id() == self.inner.home.id() {
            return Err(CoreError::BadInput("that's your own card".into()));
        }
        let card_relays = card_relays(&card)?;
        // Already talking to them (maybe in a DM closed since): go back there.
        let them = card.body.vk.id();
        let existing = {
            let st = self.inner.st.lock().await;
            st.convs
                .values()
                .find(|d| {
                    d.rec.is_dm
                        && d.rec.status == ConvStatus::Active
                        && d.ledger.state().is_some_and(|s| s.members.contains_key(&them))
                        && self.has_card(&d.rec.id, &them)
                })
                .map(|d| d.rec.id)
        };
        if let Some(dm) = existing {
            self.reopen(&dm, None);
            return Ok(hx(&dm));
        }
        // Invited before and not joined yet: the same DM again, so they see
        // one request however often it is sent.
        let waiting = self.waiting_dm_to(&*self.inner.st.lock().await, &them);
        let id = match waiting {
            Some(dm) => dm,
            None => self.found("Direct message", GovModel::FounderLed, true).await?,
        };
        // Kept before sending, so a send that fails is retried in this DM.
        self.remember_card(&id, &card);
        let link = self.create_invite(&hx(&id), 1, 24 * 30).await?;
        let invite = Invite::decode(&link)?;
        let (env, ours) = {
            let st = self.inner.st.lock().await;
            let me = self.inner.home.card(&st.profile.display_name, self.shared_relays(&st.profile.settings.relays));
            let greeting = greeting.chars().take(500).collect();
            let payload = DmInvitePayload::signed(&self.inner.home.sig, me, invite, greeting, false, &card.body.vk.id());
            let sealed = card.body.kem.seal(b"umbra-dm-invite", &postcard::to_stdvec(&payload).expect("ser"))?;
            let inbox = RoutingSecret::derive(&card.body.inbox_secret, "inbox");
            (inbox.seal(period_of(now_ms()), &Wire::DmInvite(sealed)), self.shared_relays(&st.profile.settings.relays))
        };
        self.deliver_to_card(&card_relays, ours, env.mailbox, env.blob, "DM invite").await?;
        Ok(hx(&id))
    }

    pub async fn accept_dm(&self, request: &str) -> Result<String> {
        let rid: [u8; 16] = unhex(request)?;
        let req = {
            let mut st = self.inner.st.lock().await;
            let r = st.dm_requests.get(&rid).cloned().ok_or(CoreError::NotFound("DM request"))?;
            // Their other requests are copies of this one (sent again while
            // a relay was down): answered by accepting it.
            self.drop_requests_from(&mut st, &r.payload.from.body.vk.id(), Some(&rid));
            st.dm_requests.remove(&rid);
            self.inner.store.delete(&format!("dmreq/{}", hx(&rid)))?;
            r
        };
        self.remember_card(&req.payload.invite.community, &req.payload.from);
        self.accepted_request(&rid, &req.payload.invite.community, &req.payload.from.body.display_name);
        self.request_join(req.payload.invite, true).await
    }

    pub async fn decline_dm(&self, request: &str) -> Result<()> {
        let rid: [u8; 16] = unhex(request)?;
        let mut st = self.inner.st.lock().await;
        st.dm_requests.remove(&rid);
        self.inner.store.delete(&format!("dmreq/{}", hx(&rid)))?;
        drop(st);
        self.forget_request(&rid);
        self.emit(CoreEvent::ConvListChanged);
        Ok(())
    }

    // ---- attachments --------------------------------------------------------

    /// Encrypt a file in 1 MiB chunks under a fresh key, upload the chunks as
    /// relay blobs, and post a message referencing them.
    pub async fn send_file(&self, conv: &str, channel: &str, name: &str, mime: &str, data: Vec<u8>, caption: &str) -> Result<MessageDto> {
        if data.is_empty() || data.len() > MAX_FILE {
            return Err(CoreError::BadInput(format!("files must be 1 byte to {} MiB", MAX_FILE / 1024 / 1024)));
        }
        let channel_id: ChannelId = unhex(channel)?;
        let id: ConvId = unhex(conv)?;
        let relays = {
            let st = self.inner.st.lock().await;
            let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
            let s = c.ledger.state().ok_or(CoreError::NotFound("ledger"))?;
            if !s.perms(&c.my_id()).allows(Perms::ATTACH_FILES) {
                return Err(CoreError::Denied("you can't attach files here".into()));
            }
            if !s.policy.attachments {
                return Err(CoreError::Denied("this community has attachments switched off".into()));
            }
            if s.policy.max_attachment_mb > 0 && data.len() as u64 > s.policy.max_attachment_mb as u64 * 1024 * 1024 {
                return Err(CoreError::Denied(format!("this community takes files up to {} MiB", s.policy.max_attachment_mb)));
            }
            c.relays()
        };
        self.check_blocked(&id, &data)?;
        let key: [u8; 32] = umbra_crypto::random_bytes();
        let net = self.net().ok_or(CoreError::Net("offline".into()))?;
        // Relays say whether they carry files. One that cannot be asked is
        // still tried.
        let mut carriers = Vec::new();
        for r in &relays {
            match net.info(r).await {
                Ok(info) if !info.files || info.max_blob < CHUNK + 1024 => {}
                _ => carriers.push(r.clone()),
            }
        }
        if carriers.is_empty() {
            return Err(CoreError::Denied("none of this community's relays carry files".into()));
        }
        let chunks = seal_chunks(&key, &data, CHUNK);
        let count = chunks.len() as u32;
        for env in chunks {
            if net.publish(&carriers, env.mailbox, env.blob, false).await == 0 {
                return Err(CoreError::Net("upload failed".into()));
            }
        }
        let att = Attachment {
            name: clean_name(name),
            mime: mime.chars().take(100).collect(),
            size: data.len() as u64,
            key,
            chunks: count,
            sha3: umbra_crypto::hash(&[&data]),
        };
        let _ = self.inner.store.file_put(&att.sha3, &id, &data, now_ms());
        self.trim_file_cache();
        let caption = if caption.trim().is_empty() { String::new() } else { caption.trim().to_owned() };
        let sent = self.post_chat(conv, channel_id, caption, None, vec![att]).await?;
        self.reinvite(conv, if sent.text.is_empty() { "Sent a file" } else { &sent.text }).await;
        Ok(sent)
    }

    /// Keep cached attachments within the size this device allows.
    fn trim_file_cache(&self) {
        let cap = self.prefs().file_cache_mb as u64 * 1024 * 1024;
        match self.inner.store.file_evict(cap) {
            Ok(n) if n > 0 => {
                let _ = self.inner.store.reclaim(u32::MAX);
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "could not trim the attachment cache"),
        }
    }

    /// Download (or read from cache) and decrypt an attachment.
    pub async fn attachment(&self, conv: &str, message: &str, index: u32) -> Result<(String, String, Vec<u8>)> {
        let id: ConvId = unhex(conv)?;
        let mid: MessageId = unhex(message)?;
        let (att, relays) = {
            let st = self.inner.st.lock().await;
            let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
            let sm = self.get_message(&id, &mid).ok_or(CoreError::NotFound("message"))?;
            if c.ledger.state().is_some_and(|s| s.deleted_messages.contains(&(sm.channel, sm.id))) {
                return Err(CoreError::Denied("removed by moderators".into()));
            }
            (sm.attachments.get(index as usize).cloned().ok_or(CoreError::NotFound("attachment"))?, c.relays())
        };
        if let Some(b) = self.inner.store.file_get(&att.sha3, &id, now_ms())? {
            self.check_blocked(&id, &b)?;
            return Ok((att.name, att.mime, b));
        }
        if !attachment_ok(&att) {
            return Err(CoreError::Denied("attachment is malformed".into()));
        }
        let data = self.fetch_chunks(&att.key, att.chunks, &relays, &att.sha3).await.map_err(|e| match e {
            CoreError::Net(_) => CoreError::Net("attachment expired or unavailable".into()),
            CoreError::Denied(_) => CoreError::Denied("attachment failed integrity check".into()),
            e => e,
        })?;
        self.check_blocked(&id, &data)?;
        let _ = self.inner.store.file_put(&att.sha3, &id, &data, now_ms());
        self.trim_file_cache();
        Ok((att.name, att.mime, data))
    }

    // ---- calls ---------------------------------------------------------------

    /// SFrame media key for a voice channel, derived from the MLS exporter. It
    /// changes every epoch, so anyone removed loses access to media at once.
    pub async fn call_key(&self, conv: &str, channel: &str) -> Result<CallKeyDto> {
        let id: ConvId = unhex(conv)?;
        let channel: ChannelId = unhex(channel)?;
        let st = self.inner.st.lock().await;
        // Only someone who may join this channel's call now: not while timed
        // out, nor without CONNECT there.
        let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
        if !c.ledger.state().is_some_and(|s| s.can_connect(&c.my_id(), &channel, now_ms())) {
            return Err(CoreError::Denied("you can't join voice here".into()));
        }
        let g = self.call_group(&st, &id, &channel)?;
        let key = st.mls.export(g, "umbra-sframe-v1", &channel, 32)?;
        Ok(CallKeyDto { epoch: st.mls.epoch(g), key: base64::engine::general_purpose::STANDARD.encode(key) })
    }

    pub async fn call_signal(&self, conv: &str, channel: &str, call_id: &str, to: Option<&str>, signal: CallSignalDto) -> Result<()> {
        let channel: ChannelId = unhex(channel)?;
        let call_id: [u8; 16] = unhex(call_id)?;
        let to: Option<MemberId> = to.map(unhex).transpose()?;
        self.with_conv_out(conv, |core, st, id| {
            let c = &st.convs[id];
            let s = c.ledger.state().ok_or(CoreError::NotFound("ledger"))?;
            if !s.perms(&c.my_id()).allows(Perms::CONNECT_VOICE) {
                return Err(CoreError::Denied("you can't join voice here".into()));
            }
            let me = c.my_id();
            // Nothing but relayed addresses leaves this device.
            let Some(kind) = calls::sanitize(signal.into()) else { return Ok(((), vec![])) };
            let key = (*id, channel);
            let kind = {
                let mut calls = core.inner.calls.lock();
                match (kind, to) {
                    (CallKind::Join { video }, None) => {
                        let session = calls::CallSession::new();
                        let kem = session.public();
                        calls.insert(key, session);
                        Some(CallKind::Hello { video, kem })
                    }
                    (CallKind::Leave, _) => {
                        calls.remove(&key);
                        Some(CallKind::Leave)
                    }
                    (kind, None) => Some(kind),
                    // For one member: sealed to their key for this call, or
                    // held until that key arrives.
                    (kind, Some(to)) => {
                        let session = calls.get_mut(&key).ok_or_else(|| CoreError::Denied("you are not in this call".into()))?;
                        session.seal_or_hold(id, &channel, &me, &to, kind, now_ms())?
                    }
                }
            };
            let Some(kind) = kind else { return Ok(((), vec![])) };
            let out = core.send_app(st, id, AppBody::Call(CallSignal { channel, call_id, to, kind }))?;
            Ok(((), vec![out]))
        })
        .await
    }

    /// Move `member` from voice channel `from` to `to`, or disconnect them
    /// (`to` = None). Needs MOVE_MEMBERS in both channels, and the member must
    /// be able to connect to `to`: give them access to a hidden channel first.
    pub async fn move_member(&self, conv: &str, member: &str, from: &str, to: Option<&str>) -> Result<()> {
        let member: MemberId = unhex(member)?;
        let from: ChannelId = unhex(from)?;
        let to: Option<ChannelId> = to.map(unhex).transpose()?;
        self.with_conv_out(conv, |core, st, id| {
            let c = &st.convs[id];
            let s = c.ledger.state().ok_or(CoreError::NotFound("ledger"))?;
            let me = c.my_id();
            let may = |ch: &ChannelId| s.channel_perms(&me, ch).contains(Perms::MOVE_MEMBERS);
            if !may(&from) || to.is_some_and(|t| !may(&t)) {
                return Err(CoreError::Denied("you can't move members here".into()));
            }
            if !s.members.contains_key(&member) {
                return Err(CoreError::NotFound("member"));
            }
            if let Some(t) = to {
                if !s.channels.get(&t).is_some_and(|ch| matches!(ch.kind, umbra_ledger::ChannelKind::Voice)) {
                    return Err(CoreError::BadInput("not a voice channel".into()));
                }
                if !s.can_connect(&member, &t, now_ms()) {
                    return Err(CoreError::Denied("they can't connect to that channel".into()));
                }
            }
            let out = core.send_app(st, id, AppBody::Call(CallSignal { channel: from, call_id: from, to: Some(member), kind: CallKind::Move { to } }))?;
            Ok(((), vec![out]))
        })
        .await
    }

    /// Shut down networking (on lock or exit).
    /// Spawn a task that holds this engine. Tracked, so [`Core::shutdown`]
    /// can abort it: otherwise it would keep the unlocked store alive (and
    /// might write to it) after the profile locked.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn spawn_owned(&self, f: impl std::future::Future<Output = ()> + Send + 'static) {
        self.track(umbra_net::rt::spawn(f));
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) fn spawn_owned(&self, f: impl std::future::Future<Output = ()> + 'static) {
        self.track(umbra_net::rt::spawn(f));
    }

    fn track(&self, task: umbra_net::rt::JoinHandle<()>) {
        let mut tasks = self.inner.tasks.lock();
        if self.inner.shut.load(std::sync::atomic::Ordering::SeqCst) {
            task.abort();
            return;
        }
        tasks.retain(|t| !t.is_finished());
        tasks.push(task);
    }

    /// Stop the network and every task this session started. Locking calls
    /// this; once the caller drops its `Core` nothing holds the engine, and
    /// the store's key and the decrypted state are freed (keys are wiped).
    pub fn shutdown(&self) {
        self.inner.shut.store(true, std::sync::atomic::Ordering::SeqCst);
        for t in std::mem::take(&mut *self.inner.tasks.lock()) {
            t.abort();
        }
        if let Some(n) = self.inner.net.lock().take() {
            n.shutdown();
        }
        if let Some((_, h)) = self.inner.hop.lock().take() {
            h.shutdown();
        }
    }
}

/// What the hop network was started with: a change means a new one.
#[derive(Clone, PartialEq, Eq)]
struct HopKey {
    hops: u8,
    call_hops: u8,
    relay_for_others: bool,
    port: u16,
    /// Tor's proxy, for onion relays' directories and (with `over_tor`)
    /// for every link.
    tor: Option<String>,
    over_tor: bool,
}

fn clean_prefs(mut p: Prefs) -> Prefs {
    p.auto_lock_minutes = p.auto_lock_minutes.min(24 * 60);
    // A browser can neither build circuits through other members nor carry
    // theirs (no raw sockets): the web edition has no hop network.
    #[cfg(target_arch = "wasm32")]
    {
        p.hops = 0;
        p.call_hops = 0;
        p.relay_for_others = false;
    }
    p.hops = p.hops.min(umbra_net::hop::MAX_HOPS as u8);
    p.call_hops = p.call_hops.min(umbra_net::hop::MAX_HOPS as u8);
    if p.node_port == 0 {
        p.node_port = Prefs::default().node_port;
    }
    p
}

/// Why these settings allow no connections at all, if they do not: a proxy
/// that is required but missing, or one whose address cannot be used. Going
/// ahead without it would show relays the address it is there to hide.
fn net_blocked(s: &Settings) -> Option<String> {
    if let Some(p) = s.custom_proxy()
        && let Err(e) = umbra_net::relay::normalize_proxy(p)
    {
        return Some(format!("the proxy setting cannot be used ({e}). Fix it in Settings."));
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        if s.anonymity == Anonymity::High && !s.route().uses_tor() {
            return Some("High anonymity needs Tor. Choose \"Tor\" or \"Tor + hops\" in Settings.".into());
        }
        if s.route() == NetRoute::Gateway {
            return Some("that route is the web edition's. Choose another in Settings.".into());
        }
    }
    // In a browser, Tor is the browser's own: the page is open in Tor
    // Browser, which carries everything it fetches. There are no hops.
    #[cfg(target_arch = "wasm32")]
    {
        if s.anonymity == Anonymity::High && s.route() != NetRoute::Tor {
            return Some("High anonymity needs Tor. Open Umbra in Tor Browser and choose \"Tor Browser\" in Settings.".into());
        }
        if s.route() == NetRoute::Both {
            return Some("a browser cannot add hops after Tor. Choose another route in Settings, or use the desktop app.".into());
        }
        if s.custom_proxy().is_some() {
            return Some("a browser cannot use a proxy. Clear it in Settings, or use the desktop app.".into());
        }
    }
    None
}

/// Shared blocklists are fetched by every member, so the address must not be
/// readable or changeable on the way: `https`, or an onion service. Plain
/// `http` is left for this machine only (development).
/// The most relays a community, an invite or a contact card may name.
pub(crate) const MAX_NAMED_RELAYS: usize = 16;
const MAX_RELAY_URL: usize = 256;

/// Whether `url` may be used as a relay: an http(s) address with a host and
/// no credentials. Relay lists come from ledgers, invites and contact cards,
/// which anyone can write: nothing else is dialled.
pub(crate) fn relay_url_ok(url: &str) -> bool {
    if url.len() > MAX_RELAY_URL {
        return false;
    }
    let Ok(u) = url::Url::parse(url.trim()) else { return false };
    matches!(u.scheme(), "http" | "https") && u.host_str().is_some_and(|h| !h.is_empty()) && u.username().is_empty() && u.password().is_none()
}

/// The usable relays of a list someone else wrote, without repeats.
pub(crate) fn clean_relays(relays: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in relays.iter().filter(|r| relay_url_ok(r)) {
        if out.len() >= MAX_NAMED_RELAYS {
            break;
        }
        if !out.contains(r) {
            out.push(r.clone());
        }
    }
    out
}

/// Where to reach the owner of a contact card: its usable relays. A card
/// that names none is refused.
pub(crate) fn card_relays(card: &ContactCard) -> Result<Vec<String>> {
    let relays = clean_relays(&card.body.relays);
    if relays.is_empty() {
        return Err(CoreError::BadInput("this contact card names no usable relay".into()));
    }
    Ok(relays)
}

/// The most blocklists a community may subscribe to.
pub(crate) const MAX_BLOCKLISTS: usize = 16;

/// Whether `ip` is this machine, its local network or otherwise not a public
/// address: a blocklist URL is set by a moderator, and must not make every
/// member's device reach into its own network (SSRF).
pub(crate) fn internal_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
                || a.is_multicast()
                || o[0] == 0
                // Carrier-grade NAT, 100.64.0.0/10.
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                // IETF protocol assignments, 192.0.0.0/24.
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                // Benchmarking, 198.18.0.0/15, and the reserved 240.0.0.0/4.
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || o[0] >= 240
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return internal_ip(IpAddr::V4(v4));
            }
            let s = a.segments();
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                // IPv4-compatible (::a.b.c.d) and everything else in ::/96.
                || s[..6].iter().all(|x| *x == 0)
                // Unique local fc00::/7, link-local fe80::/10, site-local fec0::/10.
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                // NAT64 64:ff9b::/96 can lead to any IPv4 address.
                || (s[0] == 0x64 && s[1] == 0xff9b)
        }
    }
}

/// Whether a host name means this machine or its network whatever DNS says.
fn local_name(d: &str) -> bool {
    let d = d.trim_end_matches('.').to_ascii_lowercase();
    d == "localhost" || d.ends_with(".localhost") || d.ends_with(".local") || d.ends_with(".internal") || !d.contains('.')
}

/// Whether a blocklist may be fetched from `url`, judged on the URL alone:
/// https to a public host, or http to an onion service.
pub(crate) fn blocklist_url_ok(url: &str) -> bool {
    if url.len() > 1024 {
        return false;
    }
    let Ok(u) = url::Url::parse(url) else { return false };
    if !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    if debug::local_blocklists() && matches!(u.scheme(), "http" | "https") {
        return true;
    }
    match (u.scheme(), u.host()) {
        ("https", Some(url::Host::Domain(d))) => !local_name(d),
        ("https", Some(url::Host::Ipv4(a))) => !internal_ip(a.into()),
        ("https", Some(url::Host::Ipv6(a))) => !internal_ip(a.into()),
        ("http", Some(url::Host::Domain(d))) => d.ends_with(".onion"),
        _ => false,
    }
}

/// Download a blocklist from the browser (web edition). The browser does the
/// fetch with its own rules: the host must answer CORS, and Chromium-based
/// browsers refuse requests from a public page to private-network
/// addresses. There is no proxy to go through.
#[cfg(target_arch = "wasm32")]
async fn fetch_blocklist(socks5: Option<&str>, url: &str, max: usize) -> std::result::Result<String, String> {
    if !blocklist_url_ok(url) {
        return Err("its address must be https to a public host".into());
    }
    umbra_net::relay::fetch_text(socks5, url, max).await.map_err(|e| e.to_string())
}

#[cfg(not(target_arch = "wasm32"))]
/// Download a blocklist, never from an internal address. Without a proxy the
/// host is resolved here, every address it resolves to is checked, and the
/// connection goes only to those addresses (a second lookup could answer
/// differently). Through a proxy, the proxy resolves the name and connects
/// from where it is. Redirects are not followed.
async fn fetch_blocklist(socks5: Option<&str>, url: &str, max: usize) -> std::result::Result<String, String> {
    if !blocklist_url_ok(url) {
        return Err("its address must be https to a public host".into());
    }
    let u = url::Url::parse(url).map_err(|e| e.to_string())?;
    umbra_net::init_tls();
    let mut b = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(30))
        .user_agent("umbra")
        .redirect(reqwest::redirect::Policy::none());
    match socks5 {
        Some(p) => {
            let proxy = umbra_net::relay::normalize_proxy(p).map_err(|e| e.to_string())?;
            b = b.proxy(reqwest::Proxy::all(proxy.as_str()).map_err(|e| e.to_string())?);
        }
        None => {
            if let Some(url::Host::Domain(d)) = u.host() {
                let port = u.port_or_known_default().unwrap_or(443);
                let addrs: Vec<std::net::SocketAddr> =
                    tokio::net::lookup_host((d, port)).await.map_err(|e| e.to_string())?.collect();
                if addrs.is_empty() {
                    return Err("its host does not resolve".into());
                }
                if !debug::local_blocklists() && addrs.iter().any(|a| internal_ip(a.ip())) {
                    return Err("its host resolves to an address on this machine or its network".into());
                }
                b = b.resolve_to_addrs(d, &addrs);
            }
        }
    }
    let client = b.build().map_err(|e| e.to_string())?;
    let mut r = client.get(u).send().await.map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("status {}", r.status().as_u16()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > max {
            return Err(format!("larger than {max} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

fn invite_routing(secret: &[u8; 32]) -> RoutingSecret {
    RoutingSecret::derive(secret, "invite")
}

fn reply_routing(secret: &[u8; 32]) -> RoutingSecret {
    RoutingSecret::derive(secret, "reply")
}

fn file_routing(key: &[u8; 32]) -> RoutingSecret {
    RoutingSecret::derive(key, "file")
}

fn clean_name(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(64).collect::<String>().trim().to_owned()
}

fn status_str(s: ConvStatus) -> &'static str {
    match s {
        ConvStatus::Active => "active",
        ConvStatus::Removed => "removed",
    }
}


#[cfg(test)]
mod clock_tests {
    use super::*;

    #[test]
    fn lamport_cannot_be_pushed_out_of_range() {
        // A device that has seen nothing adopts what it is shown, up to the cap.
        assert_eq!(clamp_lamport(0, 50_000), 50_000);
        assert_eq!(clamp_lamport(0, u64::MAX), LAMPORT_CAP);
        // After that, one message moves the clock a bounded distance.
        assert_eq!(clamp_lamport(10, 11), 11);
        assert_eq!(clamp_lamport(10, u64::MAX), 10 + LAMPORT_STEP);
        assert_eq!(clamp_lamport(LAMPORT_CAP, u64::MAX), LAMPORT_CAP);
        // Stored as i64, so it must stay positive.
        assert!(clamp_lamport(0, u64::MAX) < i64::MAX as u64);
    }

    #[test]
    fn timestamps_stay_inside_the_window() {
        let now = 100 * 86_400_000;
        assert_eq!(clamp_ts(now, now), now);
        assert_eq!(clamp_ts(u64::MAX, now), now + MAX_CLOCK_AHEAD_MS);
        assert_eq!(clamp_ts(0, now), now - MAX_MESSAGE_AGE_MS);
    }

    #[test]
    fn only_recent_typing_is_live() {
        let now = 1_700_000_000_000;
        assert!(typing_is_live(now, now));
        assert!(typing_is_live(now - TYPING_LIVE_MS, now));
        assert!(typing_is_live(now + 2_000, now), "a little clock difference");
        assert!(!typing_is_live(now - TYPING_LIVE_MS - 1, now), "a replayed signal");
        assert!(!typing_is_live(now - 3_600_000, now));
        assert!(!typing_is_live(now + MAX_CLOCK_AHEAD_MS, now));
    }
}

#[cfg(test)]
mod address_tests {
    use super::*;

    #[test]
    fn blocklists_only_from_public_https() {
        for bad in [
            "http://example.com/list.txt",
            "https://127.0.0.1/x",
            "https://localhost/x",
            "https://foo.localhost/x",
            "https://10.0.0.5/x",
            "https://192.168.1.1/x",
            "https://172.16.0.1/x",
            "https://169.254.169.254/latest",
            "https://100.64.0.1/x",
            "https://0.0.0.0/x",
            "https://[::1]/x",
            "https://[::ffff:127.0.0.1]/x",
            "https://[fd00::1]/x",
            "https://[fe80::1]/x",
            "https://2130706433/x",
            "https://router/x",
            "https://user:pw@example.com/x",
            "file:///etc/hosts",
            "ftp://example.com/x",
        ] {
            assert!(!blocklist_url_ok(bad), "{bad}");
        }
        for good in ["https://example.com/list.txt", "https://93.184.216.34/x", "http://abcdefghijklmnop.onion/list"] {
            assert!(blocklist_url_ok(good), "{good}");
        }
    }

    #[test]
    fn relays_only_http() {
        assert!(relay_url_ok("http://127.0.0.1:8080") && relay_url_ok("https://relay.example"));
        for bad in ["file:///etc/passwd", "javascript:alert(1)", "ftp://127.0.0.1/x", "http://", "https://u:p@relay.example"] {
            assert!(!relay_url_ok(bad), "{bad}");
        }
        let many: Vec<String> = (0..40).map(|i| format!("https://r{i}.example")).collect();
        assert_eq!(clean_relays(&many).len(), MAX_NAMED_RELAYS);
    }
}

#[cfg(test)]
mod lock_tests {
    use super::*;

    /// After `shutdown` and the caller's drop, nothing keeps the engine (and
    /// with it the store's key and the decrypted state) alive, even a task
    /// still waiting on the network with its own handle on the engine.
    #[tokio::test]
    async fn locking_frees_the_engine_even_with_tasks_running() {
        let dir = tempfile::tempdir().unwrap();
        let settings = Settings { relays: vec!["http://127.0.0.1:9".into()], ..Default::default() };
        let (core, _) = Core::create_with(&dir.path().join("p"), "test-pass", "p", settings, Prefs::direct(), PassphraseParams::TEST)
            .await
            .unwrap();
        let held = core.clone();
        core.spawn_owned(async move {
            umbra_net::rt::sleep(Duration::from_secs(3600)).await;
            drop(held);
        });
        let weak = Arc::downgrade(&core.inner);
        core.shutdown();
        drop(core);
        // Aborted tasks drop what they hold when the runtime next polls them.
        for _ in 0..50 {
            if weak.upgrade().is_none() {
                break;
            }
            umbra_net::rt::sleep(Duration::from_millis(10)).await;
        }
        assert!(weak.upgrade().is_none(), "something still holds the engine after lock");
    }

    #[tokio::test]
    async fn tasks_started_after_lock_do_not_run() {
        let dir = tempfile::tempdir().unwrap();
        let settings = Settings { relays: vec!["http://127.0.0.1:9".into()], ..Default::default() };
        let (core, _) = Core::create_with(&dir.path().join("p"), "test-pass", "p", settings, Prefs::direct(), PassphraseParams::TEST)
            .await
            .unwrap();
        core.shutdown();
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let r = ran.clone();
        core.spawn_owned(async move {
            umbra_net::rt::sleep(Duration::from_millis(1)).await;
            r.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        umbra_net::rt::sleep(Duration::from_millis(50)).await;
        assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
    }
}

#[cfg(test)]
mod profile_layout_tests {
    use super::*;

    /// `Settings` and `Profile` exactly as 0.3.2 and earlier stored them.
    #[derive(Serialize)]
    struct OldSettings {
        relays: Vec<String>,
        anonymity: Anonymity,
        socks5: Option<String>,
        p2p_bootstrap: Vec<String>,
        linked_personas: bool,
        ice_servers: Vec<String>,
    }
    #[derive(Serialize)]
    struct OldProfile {
        display_name: String,
        settings: OldSettings,
    }
    /// What the interim development builds stored.
    #[derive(Serialize)]
    struct Interim {
        display_name: String,
        relays: Vec<String>,
        anonymity: Anonymity,
        socks5: Option<String>,
        route: Option<NetRoute>,
        p2p_bootstrap: Vec<String>,
        linked_personas: bool,
        ice_servers: Vec<String>,
    }

    fn old(socks5: Option<&str>, ice: &[&str]) -> OldProfile {
        OldProfile {
            display_name: "ada".into(),
            settings: OldSettings {
                relays: vec![
                    "http://relay.example:7700".into(),
                    "http://abc.onion".into(),
                ],
                anonymity: Anonymity::Standard,
                socks5: socks5.map(Into::into),
                p2p_bootstrap: vec![],
                linked_personas: true,
                ice_servers: ice.iter().map(|s| s.to_string()).collect(),
            },
        }
    }

    /// The unlock error users saw ("Hit the end of buffer"): a profile from
    /// 0.3.2 must still read, with the route it implies.
    #[test]
    fn a_profile_from_0_3_2_still_reads() {
        for (socks5, ice, route) in [
            (None, &[][..], NetRoute::Hops),
            (
                Some("socks5h://127.0.0.1:9050"),
                &["stun:stun.example:3478"][..],
                NetRoute::Tor,
            ),
            (None, &["turn:a", "turn:b"][..], NetRoute::Hops),
        ] {
            let bytes = postcard::to_stdvec(&old(socks5, ice)).unwrap();
            let p = decode_legacy_profile(&bytes).unwrap();
            assert_eq!(p.display_name, "ada");
            assert_eq!(p.settings.relays.len(), 2);
            assert_eq!(p.settings.socks5.as_deref(), socks5);
            assert!(p.settings.linked_personas);
            assert_eq!(p.settings.ice_servers, ice);
            assert_eq!(p.settings.route, None);
            assert_eq!(p.settings.route(), route);
        }
    }

    /// What the fixed code stores under "profile" is byte for byte what
    /// 0.3.2 stored, so going back a version still works; the route is kept
    /// next to it.
    #[tokio::test]
    async fn the_route_is_kept_beside_a_profile_older_versions_read() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = Settings {
            relays: vec!["http://127.0.0.1:9".into()],
            ice_servers: vec!["stun:x".into()],
            ..Default::default()
        };
        settings.route = Some(NetRoute::Both);
        let (core, _) = Core::create_with(
            &dir.path().join("p"),
            "test-pass",
            "bo",
            settings.clone(),
            Prefs::direct(),
            PassphraseParams::TEST,
        )
        .await
        .unwrap();
        let store = &core.inner.store;
        let was = OldProfile {
            display_name: "bo".into(),
            settings: OldSettings {
                relays: settings.relays.clone(),
                anonymity: settings.anonymity,
                socks5: None,
                p2p_bootstrap: vec![],
                linked_personas: false,
                ice_servers: settings.ice_servers.clone(),
            },
        };
        assert_eq!(
            store.get_raw("profile").unwrap().unwrap(),
            postcard::to_stdvec(&was).unwrap()
        );
        assert_eq!(
            load_profile(store).unwrap().settings.route,
            Some(NetRoute::Both)
        );

        // A 0.3.2 profile (no stored route) is read and then stored anew.
        store
            .put("profile", &old(Some("socks5h://127.0.0.1:9050"), &[]))
            .unwrap();
        store.delete("route").unwrap();
        let p = load_profile(store).unwrap();
        assert_eq!(p.settings.route, None);
        assert_eq!(p.settings.route(), NetRoute::Tor);
        assert!(store.get_raw("route").unwrap().is_some());
        assert_eq!(
            load_profile(store).unwrap().settings.socks5,
            p.settings.socks5
        );
        core.shutdown();
    }

    /// Device links send `Settings` on its own: its binary form is 0.3.2's.
    #[test]
    fn settings_binary_form_is_unchanged() {
        let o = old(Some("socks5h://127.0.0.1:9150"), &["stun:x"]).settings;
        let s = Settings {
            relays: o.relays.clone(),
            anonymity: o.anonymity,
            socks5: o.socks5.clone(),
            route: Some(NetRoute::Both),
            p2p_bootstrap: vec![],
            linked_personas: true,
            ice_servers: o.ice_servers.clone(),
        };
        assert_eq!(
            postcard::to_stdvec(&s).unwrap(),
            postcard::to_stdvec(&o).unwrap()
        );
        let back: Settings = postcard::from_bytes(&postcard::to_stdvec(&o).unwrap()).unwrap();
        assert_eq!(back.route, None);
        assert_eq!(back.socks5, o.socks5);
        // JSON, the app's API, carries the route.
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["route"], "both");
        assert_eq!(json["iceServers"][0], "stun:x");
        let back: Settings = serde_json::from_value(json).unwrap();
        assert_eq!(back.route, Some(NetRoute::Both));
        // And JSON from before routes still reads.
        let back: Settings =
            serde_json::from_str(r#"{"relays":[],"anonymity":"high","socks5":null,"p2pBootstrap":[],"linkedPersonas":false,"iceServers":[]}"#).unwrap();
        assert_eq!(back.route, None);
    }

    #[test]
    fn an_interim_profile_still_reads() {
        for (route, p2p, ice) in [
            (Some(NetRoute::Both), vec![], vec![]),
            (
                Some(NetRoute::Hops),
                vec!["tcp://1.2.3.4:5".to_string()],
                vec!["stun:x".to_string()],
            ),
            (None, vec![], vec!["turn:y".to_string()]),
            (Some(NetRoute::Tor), vec![], vec![]),
        ] {
            let i = Interim {
                display_name: "cy".into(),
                relays: vec!["http://r:1".into()],
                anonymity: Anonymity::High,
                socks5: None,
                route,
                p2p_bootstrap: p2p.clone(),
                linked_personas: false,
                ice_servers: ice.clone(),
            };
            let p = decode_legacy_profile(&postcard::to_stdvec(&i).unwrap()).unwrap();
            assert_eq!(p.display_name, "cy");
            assert_eq!(p.settings.route, route);
            assert_eq!(p.settings.anonymity, Anonymity::High);
            assert_eq!(p.settings.p2p_bootstrap, p2p);
            assert_eq!(p.settings.ice_servers, ice);
        }
    }
}
