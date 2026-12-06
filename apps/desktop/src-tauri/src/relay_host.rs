//! A relay that runs inside the app, controlled from Settings → Relay.
//!
//! Its config is a plain JSON file next to the profile (`relay/config.json`,
//! blobs in `relay/relay.db`), not in the encrypted store: it holds no
//! secrets, and the relay can start with Umbra and keep running while the
//! profile is locked. The relay itself is the same code as the standalone
//! `umbra-relay` binary.
//!
//! It can also be offered as a Tor onion service: reachable at a `.onion`
//! address from anywhere, with no open port, no port forwarding, and no IP
//! address shown to anyone. The onion key lives with Tor's state (`tor/`
//! next to the profile), so the address stays the same between runs.

use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::{sync::Mutex, task::JoinHandle};
use umbra_relay::{
    Relay, RelayConfig, RelayStats, Shared,
    media::{SfuConfig, TurnConfig},
    spawn_gc,
};

use crate::{AppState, R, e};

/// Who can reach the relay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Scope {
    /// 127.0.0.1 only: for testing, or several profiles on one computer.
    #[default]
    Computer,
    /// Every interface, advertised at the LAN address.
    Lan,
    /// Every interface, advertised at the public address (port forwarding or UPnP).
    Internet,
    /// 127.0.0.1 only, published as a Tor onion service and advertised at
    /// its `.onion` address. Nobody learns this computer's address.
    Onion,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HostConfig {
    pub autostart: bool,
    pub scope: Scope,
    pub port: u16,
    pub name: String,
    pub ttl_days: u64,
    /// Storage cap in MB; 0 = none.
    pub max_mb: u64,
    /// Carry attachments. Off saves most of the storage a relay uses.
    pub files: bool,
    pub pow_bits: u32,
    pub policy_url: String,
    pub turn: bool,
    pub turn_port: u16,
    pub turn_min_port: u16,
    pub turn_max_port: u16,
    pub sfu: bool,
    pub sfu_port: u16,
    /// Address clients use to reach this computer from the internet. Empty = detected.
    pub public_host: String,
    pub upnp: bool,
    /// Keep the relay running in the tray when the window is closed.
    pub keep_running: bool,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            // On by default: new profiles point at http://127.0.0.1:7700, this relay.
            autostart: true,
            scope: Scope::Computer,
            port: 7700,
            name: "umbra-relay".into(),
            ttl_days: 14,
            max_mb: 2048,
            files: true,
            pow_bits: 14,
            policy_url: String::new(),
            turn: false,
            turn_port: 3478,
            turn_min_port: 49160,
            turn_max_port: 49200,
            sfu: false,
            sfu_port: 7701,
            public_host: String::new(),
            upnp: false,
            keep_running: true,
        }
    }
}

impl HostConfig {
    fn validate(&self) -> Result<(), String> {
        if self.port == 0 || self.turn_port == 0 || self.sfu_port == 0 {
            return Err("ports must be between 1 and 65535".into());
        }
        if self.scope == Scope::Onion && (self.turn || self.sfu) {
            return Err("calls use UDP, which Tor cannot carry: TURN and the media forwarder would show callers this computer's address. \
                        Turn them off for an onion relay (a community can list a second relay for calls)."
                .into());
        }
        if self.turn && self.sfu && self.turn_port == self.sfu_port {
            return Err("TURN and the media forwarder need different UDP ports".into());
        }
        if self.turn_min_port == 0 || self.turn_min_port > self.turn_max_port || self.turn_max_port - self.turn_min_port > 16_000 {
            return Err("the TURN relay port range is not valid".into());
        }
        if !(1..=90).contains(&self.ttl_days) {
            return Err("retention must be between 1 and 90 days".into());
        }
        if self.max_mb > 1_000_000 {
            return Err("the storage cap is at most 1 TB".into());
        }
        if !(8..=24).contains(&self.pow_bits) {
            return Err("proof-of-work difficulty must be between 8 and 24 bits".into());
        }
        if self.name.trim().is_empty() || self.name.chars().count() > 64 {
            return Err("the relay name must be 1 to 64 characters".into());
        }
        if self.policy_url.len() > 512 || !(self.policy_url.is_empty() || self.policy_url.starts_with("https://") || self.policy_url.starts_with("http://")) {
            return Err("the policy URL must be an http(s) link".into());
        }
        let h = self.public_host.trim();
        if h.len() > 253 || !h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']')) {
            return Err("the public address must be an IP address or host name".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogLine {
    pub ts: u64,
    pub level: &'static str,
    pub text: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStatus {
    pub running: bool,
    pub busy: bool,
    pub config: HostConfig,
    pub error: Option<String>,
    pub started: Option<u64>,
    /// The address communities should use, for the chosen scope.
    pub url: Option<String>,
    pub local_url: String,
    pub lan_ip: Option<String>,
    pub public_ip: Option<String>,
    pub upnp: Option<String>,
    pub stats: Option<RelayStats>,
    pub log: Vec<LogLine>,
    /// The onion service, when the relay is offered over Tor.
    pub onion: Option<OnionStatus>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OnionStatus {
    /// `….onion`, known after the first start.
    pub address: Option<String>,
    /// "off", "starting", "running", "degraded" or "down".
    pub state: &'static str,
    /// Tor's bootstrap progress, 0 to 100.
    pub tor_progress: u8,
    pub problem: Option<String>,
}

struct Running {
    relay: Shared,
    server: JoinHandle<()>,
    gc: JoinHandle<()>,
    started: u64,
    /// UPnP mappings to remove on stop.
    mapped: Vec<(igd_next::PortMappingProtocol, u16)>,
    /// The onion service; dropping it takes the service down.
    onion: Option<umbra_tor::OnionHost>,
}

/// What the relay was doing when the app last ran, kept next to its config
/// (`relay/state.json`): whether it was running, and the public address it
/// last learnt.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct LastState {
    /// `None` before the first start or stop.
    running: Option<bool>,
    public_ip: Option<IpAddr>,
    /// The onion service's address (`….onion`), once it has one. Named in
    /// invites and cards even while the relay is stopped.
    onion: Option<String>,
}

#[derive(Default)]
struct Inner {
    cfg: HostConfig,
    last: LastState,
    run: Option<Running>,
    busy: bool,
    error: Option<String>,
    public_ip: Option<IpAddr>,
    upnp: Option<String>,
    log: VecDeque<LogLine>,
}

pub struct RelayHost {
    dir: PathBuf,
    inner: Mutex<Inner>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

impl Inner {
    fn log(&mut self, level: &'static str, text: impl Into<String>) {
        let text = text.into();
        match level {
            "error" => tracing::warn!(target: "relay_host", "{text}"),
            _ => tracing::info!(target: "relay_host", "{text}"),
        }
        self.log.push_back(LogLine { ts: now_ms(), level, text });
        while self.log.len() > 200 {
            self.log.pop_front();
        }
    }

    /// The IP address clients are told to use for media and for the relay URL.
    fn advertised_ip(&self) -> Option<IpAddr> {
        match self.cfg.scope {
            Scope::Computer => Some(Ipv4Addr::LOCALHOST.into()),
            Scope::Lan => lan_ip(),
            Scope::Internet => self.cfg.public_host.trim().parse::<IpAddr>().ok().or(self.public_ip),
            // Never: an onion relay must not name this computer.
            Scope::Onion => None,
        }
    }

    fn url(&self) -> Option<String> {
        let port = self.cfg.port;
        if self.cfg.scope == Scope::Onion {
            // Port 80 of the onion service: no port in the URL.
            return self.last.onion.as_ref().map(|a| format!("http://{a}"));
        }
        if self.cfg.scope == Scope::Internet && !self.cfg.public_host.trim().is_empty() {
            let h = self.cfg.public_host.trim();
            // A bare IPv6 address needs brackets in a URL.
            return Some(if h.parse::<std::net::Ipv6Addr>().is_ok() { format!("http://[{h}]:{port}") } else { format!("http://{h}:{port}") });
        }
        self.advertised_ip().map(|ip| match ip {
            IpAddr::V6(v6) => format!("http://[{v6}]:{port}"),
            IpAddr::V4(v4) => format!("http://{v4}:{port}"),
        })
    }
}

pub use umbra_net::upnp::lan_ip;

impl RelayHost {
    /// Tor's directory: next to the relay's, shared with the profile.
    fn tor_dir(&self) -> PathBuf {
        self.dir.parent().map(|p| p.join("tor")).unwrap_or_else(|| self.dir.join("tor"))
    }

    pub fn new(dir: PathBuf) -> Self {
        let cfg = std::fs::read(dir.join("config.json")).ok().and_then(|b| serde_json::from_slice::<HostConfig>(&b).ok()).unwrap_or_default();
        let last = std::fs::read(dir.join("state.json")).ok().and_then(|b| serde_json::from_slice::<LastState>(&b).ok()).unwrap_or_default();
        // The address it had last time, until a fresh look says otherwise.
        let public_ip = last.public_ip;
        Self { dir, inner: Mutex::new(Inner { cfg, last, public_ip, ..Default::default() }) }
    }

    fn save_state(&self, i: &mut Inner) {
        i.last.public_ip = i.public_ip;
        let _ = std::fs::create_dir_all(&self.dir);
        if let Ok(b) = serde_json::to_vec_pretty(&i.last) {
            let tmp = self.dir.join("state.json.tmp");
            if std::fs::write(&tmp, b).is_ok() {
                let _ = std::fs::rename(&tmp, self.dir.join("state.json"));
            }
        }
    }

    /// The user started or stopped the relay: do the same at the next launch.
    pub async fn remember_running(&self, running: bool) {
        let mut i = self.inner.lock().await;
        i.last.running = Some(running);
        self.save_state(&mut i);
    }

    /// Ask the router (UPnP) for this network's public address and keep it.
    /// Skipped when the user entered the address. Returns whether it changed.
    pub async fn refresh_public_ip(&self) -> bool {
        if !self.inner.lock().await.cfg.public_host.trim().is_empty() {
            return false;
        }
        let Ok(gw) = find_router().await else { return false };
        let Ok(ip) = gw.get_external_ip().await else { return false };
        let mut i = self.inner.lock().await;
        if i.public_ip == Some(ip) {
            return false;
        }
        let before = i.public_ip.replace(ip);
        i.log("info", match before {
            Some(old) => format!("Public address changed: {old} → {ip} (from the router)"),
            None => format!("Public address is {ip} (from the router)"),
        });
        self.save_state(&mut i);
        true
    }

    pub async fn config(&self) -> HostConfig {
        self.inner.lock().await.cfg.clone()
    }

    pub async fn is_running(&self) -> bool {
        self.inner.lock().await.run.is_some()
    }

    pub async fn status(&self) -> HostStatus {
        let i = self.inner.lock().await;
        HostStatus {
            running: i.run.is_some(),
            busy: i.busy,
            config: i.cfg.clone(),
            error: i.error.clone(),
            started: i.run.as_ref().map(|r| r.started),
            url: i.url(),
            local_url: format!("http://127.0.0.1:{}", i.cfg.port),
            lan_ip: lan_ip().map(|ip| ip.to_string()),
            public_ip: i.public_ip.map(|ip| ip.to_string()),
            upnp: i.upnp.clone(),
            stats: i.run.as_ref().map(|r| r.relay.stats()),
            log: i.log.iter().cloned().collect(),
            onion: (i.cfg.scope == Scope::Onion).then(|| {
                let tor = umbra_tor::Tor::shared(&self.tor_dir()).ok().map(|t| t.status()).unwrap_or_default();
                let (state, problem) = match i.run.as_ref().and_then(|r| r.onion.as_ref()) {
                    None => ("off", None),
                    Some(o) => match o.state() {
                        (umbra_tor::OnionState::Running, _) => ("running", None),
                        (umbra_tor::OnionState::Starting, p) => ("starting", p),
                        (umbra_tor::OnionState::Degraded, p) => ("degraded", p),
                        (umbra_tor::OnionState::Down, p) => ("down", p),
                    },
                };
                OnionStatus { address: i.last.onion.clone(), state, tor_progress: tor.progress, problem: problem.or(tor.problem) }
            }),
        }
    }

    pub async fn save(&self, cfg: HostConfig) -> Result<bool, String> {
        cfg.validate()?;
        std::fs::create_dir_all(&self.dir).map_err(e)?;
        let tmp = self.dir.join("config.json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&cfg).map_err(e)?).map_err(e)?;
        std::fs::rename(&tmp, self.dir.join("config.json")).map_err(e)?;
        let mut i = self.inner.lock().await;
        // Settings that only the UI uses don't need a restart.
        let restart = i.run.is_some() && {
            let mut a = i.cfg.clone();
            let mut b = cfg.clone();
            (a.autostart, a.keep_running, b.autostart, b.keep_running) = (false, false, false, false);
            a != b
        };
        i.cfg = cfg;
        i.log("info", "Settings saved");
        Ok(restart)
    }

    pub async fn start(&self) -> Result<(), String> {
        let mut i = self.inner.lock().await;
        if i.run.is_some() || i.busy {
            return Ok(());
        }
        i.busy = true;
        let r = self.start_locked(&mut i).await;
        i.busy = false;
        match &r {
            Ok(()) => i.error = None,
            Err(err) => {
                i.error = Some(err.clone());
                i.log("error", format!("Could not start: {err}"));
            }
        }
        r
    }

    async fn start_locked(&self, i: &mut Inner) -> Result<(), String> {
        let cfg = i.cfg.clone();
        cfg.validate()?;
        std::fs::create_dir_all(&self.dir).map_err(e)?;
        let bind_ip: IpAddr =
            if matches!(cfg.scope, Scope::Computer | Scope::Onion) { Ipv4Addr::LOCALHOST.into() } else { Ipv4Addr::UNSPECIFIED.into() };
        let media_ip = if cfg.turn || cfg.sfu {
            Some(i.advertised_ip().ok_or(match cfg.scope {
                Scope::Internet => "Calls need the public address: detect it or enter it first",
                _ => "This computer has no local network address",
            })?)
        } else {
            None
        };
        let turn = match (cfg.turn, media_ip) {
            (true, Some(public_ip)) => {
                Some(TurnConfig { listen: SocketAddr::new(bind_ip, cfg.turn_port), public_ip, ports: (cfg.turn_min_port, cfg.turn_max_port) })
            }
            _ => None,
        };
        let sfu = match (cfg.sfu, media_ip) {
            (true, Some(public_ip)) => Some(SfuConfig { listen: SocketAddr::new(bind_ip, cfg.sfu_port), public_ip }),
            _ => None,
        };
        let relay = Relay::new(RelayConfig {
            name: cfg.name.trim().to_owned(),
            db_path: Some(self.dir.join("relay.db")),
            pow_bits: cfg.pow_bits,
            ttl_secs: cfg.ttl_days * 86_400,
            policy_url: cfg.policy_url.clone(),
            turn,
            sfu,
            max_total_bytes: cfg.max_mb * 1024 * 1024,
            files: cfg.files,
            // Listing a node makes the relay connect to it to check it: an
            // onion relay must never connect out where a caller says.
            nodes: cfg.scope != Scope::Onion,
            ..Default::default()
        })
        .map_err(e)?;
        let listener = tokio::net::TcpListener::bind(SocketAddr::new(bind_ip, cfg.port))
            .await
            .map_err(|err| format!("port {} is not free ({err})", cfg.port))?;
        if let Err(err) = relay.start_media().await {
            relay.shutdown().await;
            return Err(format!("call services: {err}"));
        }
        let r2 = relay.clone();
        let server = tokio::spawn(async move {
            if let Err(err) = umbra_relay::serve(listener, r2).await {
                tracing::warn!(target: "relay_host", "relay server ended: {err}");
            }
        });
        let gc = spawn_gc(relay.clone());
        i.log("info", format!("Started on {}:{} ({})", bind_ip, cfg.port, scope_name(cfg.scope)));
        if cfg.turn {
            i.log("info", format!("TURN on UDP {} (relaying from {}-{})", cfg.turn_port, cfg.turn_min_port, cfg.turn_max_port));
        }
        if cfg.sfu {
            i.log("info", format!("Media forwarder on UDP {}", cfg.sfu_port));
        }
        let mut run = Running { relay, server, gc, started: now_ms(), mapped: vec![], onion: None };
        if cfg.scope == Scope::Onion {
            let host = umbra_tor::Tor::shared(&self.tor_dir())
                .and_then(|t| t.host_onion(ONION_NICKNAME, SocketAddr::new(bind_ip, cfg.port), 80));
            match host {
                Ok(h) => {
                    let addr = h.address().to_owned();
                    if i.last.onion.as_deref() != Some(addr.as_str()) {
                        i.log("info", format!("Onion address: {addr}"));
                    }
                    i.last.onion = Some(addr);
                    i.log("info", "Publishing the onion service (Tor may take a minute to connect)");
                    run.onion = Some(h);
                }
                Err(err) => {
                    run.relay.shutdown().await;
                    run.server.abort();
                    run.gc.abort();
                    return Err(err.to_string());
                }
            }
        }
        if cfg.scope == Scope::Internet && cfg.upnp {
            map_ports(i, &cfg, &mut run).await;
        } else {
            i.upnp = None;
        }
        i.run = Some(run);
        self.save_state(i);
        Ok(())
    }

    pub async fn stop(&self) {
        let mut i = self.inner.lock().await;
        let Some(run) = i.run.take() else { return };
        i.busy = true;
        run.relay.shutdown().await;
        let mut server = run.server;
        if tokio::time::timeout(Duration::from_secs(5), &mut server).await.is_err() {
            server.abort();
        }
        run.gc.abort();
        if !run.mapped.is_empty() {
            unmap_ports(&run.mapped).await;
            i.upnp = Some("Port mappings removed".into());
        }
        i.busy = false;
        i.log("info", "Stopped");
    }

    pub async fn restart(&self) -> Result<(), String> {
        self.stop().await;
        self.start().await
    }

    /// Learn the public address: from the router (UPnP) or by asking a relay.
    pub async fn detect(&self, via: &str) -> Result<String, String> {
        let ip = if via == "router" {
            let gw = find_router().await.map_err(|err| format!("no UPnP router found ({err})"))?;
            gw.get_external_ip().await.map_err(e)?
        } else {
            if !(via.starts_with("https://") || via.starts_with("http://")) {
                return Err("pick one of your relays".into());
            }
            umbra_net::init_tls();
            // A direct connection on purpose: through Tor this would report the exit node.
            let body = umbra_net::relay::fetch_text(None, &format!("{}/v1/ip", via.trim_end_matches('/')), 256)
                .await
                .map_err(|err| format!("{via} did not answer ({err}); it may be an older relay"))?;
            let v: serde_json::Value = serde_json::from_str(&body).map_err(e)?;
            v["ip"].as_str().and_then(|s| s.parse::<IpAddr>().ok()).ok_or("the relay sent no address")?
        };
        let mut i = self.inner.lock().await;
        i.public_ip = Some(ip);
        i.log("info", format!("Public address is {ip} (from {})", if via == "router" { "the router" } else { via }));
        self.save_state(&mut i);
        Ok(ip.to_string())
    }

    /// Try to reach the relay at its advertised address. Many routers can't
    /// loop back to their own public address, so a failure from inside the
    /// network is not proof that it's unreachable from outside.
    pub async fn check(&self) -> Result<String, String> {
        let (url, onion) = {
            let i = self.inner.lock().await;
            (i.url().ok_or("no address to check yet")?, i.cfg.scope == Scope::Onion)
        };
        // An onion service is checked the way others reach it: through Tor.
        let via = if onion { Some(umbra_tor::Tor::shared(&self.tor_dir()).map_err(e)?.proxy_url()) } else { None };
        let r = umbra_net::relay::fetch_text(via.as_deref(), &format!("{url}/v1/info"), 4096).await;
        let mut i = self.inner.lock().await;
        match r {
            Ok(_) => {
                i.log("info", format!("Reachable at {url}"));
                Ok(url)
            }
            Err(err) => {
                i.log("error", format!("Not reachable at {url}: {err}"));
                Err(if onion {
                    format!("Could not reach {url} through Tor ({err}). A new onion service can take a few minutes to be published.")
                } else {
                    format!("Could not reach {url} ({err}). Routers often can't connect to their own public address, so ask someone outside your network to try.")
                })
            }
        }
    }

    pub async fn takedown(&self, env_id: &str) -> Result<bool, String> {
        let id: [u8; 32] = umbra_crypto_hex(env_id).ok_or("an envelope ID is 64 hex characters")?;
        // From the decoded ID, never the raw string: slicing that could cut
        // through a multibyte character and panic with the lock held.
        let short: String = id[..6].iter().map(|b| format!("{b:02x}")).collect();
        let mut i = self.inner.lock().await;
        let run = i.run.as_ref().ok_or("the relay is not running")?;
        let gone = run.relay.takedown(&id).map_err(e)?;
        i.log("info", if gone { format!("Took down {short}…") } else { format!("No blob {short}…") });
        Ok(gone)
    }
}

fn umbra_crypto_hex(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (k, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(k * 2..k * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn scope_name(s: Scope) -> &'static str {
    match s {
        Scope::Computer => "this computer only",
        Scope::Lan => "local network",
        Scope::Internet => "internet",
        Scope::Onion => "Tor onion service",
    }
}

/// The onion service's name in Tor's key store: its key, and so its
/// address, is kept under it.
const ONION_NICKNAME: &str = "umbra-relay";

/// The router, asked from this computer's local network address first (see
/// [`umbra_net::upnp`]).
async fn find_router() -> Result<igd_next::aio::Gateway<igd_next::aio::tokio::Tokio>, String> {
    umbra_net::upnp::find_router(Duration::from_secs(4)).await
}

/// Ask the router to forward the relay's ports here. The TURN relay range is
/// too wide to map; it needs manual forwarding for calls through TURN.
async fn map_ports(i: &mut Inner, cfg: &HostConfig, run: &mut Running) {
    use igd_next::PortMappingProtocol::{TCP, UDP};
    let Some(local) = lan_ip() else {
        i.upnp = Some("No local network address".into());
        return;
    };
    let gw = match find_router().await {
        Ok(g) => g,
        Err(err) => {
            i.upnp = Some(format!("No UPnP router found ({err}). Forward the ports by hand."));
            i.log("error", "UPnP: no router found");
            return;
        }
    };
    let mut wanted = vec![(TCP, cfg.port)];
    if cfg.turn {
        wanted.push((UDP, cfg.turn_port));
    }
    if cfg.sfu {
        wanted.push((UDP, cfg.sfu_port));
    }
    let mut failed = vec![];
    for (proto, port) in wanted {
        // A day's lease, renewed on every start; removed on stop.
        match gw.add_port(proto, port, SocketAddr::new(local, port), 86_400, "Umbra relay").await {
            Ok(()) => run.mapped.push((proto, port)),
            Err(err) => failed.push(format!("{proto} {port}: {err}")),
        }
    }
    if let Ok(ip) = gw.get_external_ip().await {
        i.public_ip = Some(ip);
    }
    let ok = run.mapped.iter().map(|(p, n)| format!("{p} {n}")).collect::<Vec<_>>().join(", ");
    i.upnp = Some(if failed.is_empty() { format!("Mapped {ok}") } else { format!("Mapped {ok}; failed {}", failed.join("; ")) });
    let msg = format!("UPnP: {}", i.upnp.clone().unwrap_or_default());
    i.log(if failed.is_empty() { "info" } else { "error" }, msg);
}

async fn unmap_ports(mapped: &[(igd_next::PortMappingProtocol, u16)]) {
    let Ok(gw) = find_router().await else { return };
    for (proto, port) in mapped {
        let _ = gw.remove_port(*proto, *port).await;
    }
}

// ---------------------------------------------------------------- commands

pub(crate) struct HostState(pub RelayHost);

pub fn notify_changed(app: &AppHandle) {
    let _ = app.emit("relay-changed", ());
    crate::tray::refresh(app);
    let app = app.clone();
    tauri::async_runtime::spawn(async move { share_with_core(&app).await });
}

/// Tell the unlocked profile where others reach the relay this computer
/// hosts, so invites and communities name that address and not 127.0.0.1,
/// which on anyone else's computer is their own machine.
pub async fn share_with_core(app: &AppHandle) {
    let Some(core) = app.state::<crate::AppState>().core.read().await.clone() else { return };
    let host = &app.state::<HostState>().0;
    let mut s = host.status().await;
    // No address from the router and none entered: ask a relay this profile
    // is connected to, as "Ask this relay" does. It sees this address
    // anyway once communities list the relay.
    if s.config.scope == Scope::Internet && s.config.public_host.trim().is_empty() && s.public_ip.is_none() {
        for (relay, up) in core.status().await.relays {
            if up && !umbra_net::hub::is_loopback_url(&relay) && host.detect(&relay).await.is_ok() {
                if s.running {
                    let _ = host.restart().await;
                }
                let _ = app.emit("relay-changed", ());
                break;
            }
        }
        s = host.status().await;
    }
    // Named whether or not the relay is up right now: cards, invites and link
    // codes handed out while it is stopped (or still starting) must still
    // point at the address it answers on, never at 127.0.0.1, which on
    // anyone else's device is that device.
    let public = if s.config.scope != Scope::Computer { s.url.clone() } else { None };
    match core.set_public_relay(&s.local_url, public.clone()).await {
        Ok(0) => {}
        Ok(n) => {
            let text = format!("{n} conversation{} now use{} {}", if n == 1 { "" } else { "s" }, if n == 1 { "s" } else { "" }, public.unwrap_or_default());
            app.state::<HostState>().0.inner.lock().await.log("info", text);
            let _ = app.emit("relay-changed", ());
        }
        Err(err) => tracing::warn!(target: "relay_host", "could not share the relay address: {err}"),
    }
}

fn changed(app: &AppHandle) {
    notify_changed(app);
}

#[tauri::command]
pub async fn relay_status(h: State<'_, HostState>) -> R<HostStatus> {
    Ok(h.0.status().await)
}

/// Changing the relay (its config, starting it, taking blobs down, looking
/// up the public address) needs an unlocked profile. Reading its status and
/// stopping it do not: a locked app can still be made to expose less.
async fn unlocked(s: &AppState) -> R<()> {
    if s.core.read().await.is_some() { Ok(()) } else { Err("locked".into()) }
}

#[tauri::command]
pub async fn relay_save(
    app: AppHandle,
    s: State<'_, AppState>,
    h: State<'_, HostState>,
    config: HostConfig,
) -> R<HostStatus> {
    unlocked(&s).await?;
    if h.0.save(config).await? {
        h.0.restart().await?;
    }
    changed(&app);
    Ok(h.0.status().await)
}

#[tauri::command]
pub async fn relay_start(app: AppHandle, s: State<'_, AppState>, h: State<'_, HostState>) -> R<HostStatus> {
    unlocked(&s).await?;
    let r = h.0.start().await;
    if r.is_ok() {
        h.0.remember_running(true).await;
    }
    changed(&app);
    r?;
    Ok(h.0.status().await)
}

#[tauri::command]
pub async fn relay_stop(app: AppHandle, h: State<'_, HostState>) -> R<HostStatus> {
    h.0.stop().await;
    h.0.remember_running(false).await;
    changed(&app);
    Ok(h.0.status().await)
}

#[tauri::command]
pub async fn relay_detect(s: State<'_, AppState>, h: State<'_, HostState>, via: String) -> R<String> {
    unlocked(&s).await?;
    h.0.detect(&via).await
}

#[tauri::command]
pub async fn relay_check(h: State<'_, HostState>) -> R<String> {
    h.0.check().await
}

#[tauri::command]
pub async fn relay_takedown(s: State<'_, AppState>, h: State<'_, HostState>, env_id: String) -> R<bool> {
    unlocked(&s).await?;
    h.0.takedown(&env_id).await
}

/// How often the public address is looked up again while the app runs: a
/// home connection gets a new one now and then.
const RECHECK_IP_EVERY: Duration = Duration::from_secs(15 * 60);

/// At launch: learn the public address, then start the relay if "Start with
/// Umbra" is on and it was running when the app last closed (stopping it by
/// hand keeps it stopped). Afterwards, look the address up again now and
/// then, and follow a change.
pub fn autostart(app: &AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let h = app.state::<HostState>();
        let cfg = h.0.config().await;
        let was_running = h.0.inner.lock().await.last.running.unwrap_or(true);
        // Before starting, so the relay comes up at the right address.
        if cfg.scope == Scope::Internet {
            h.0.refresh_public_ip().await;
        }
        if cfg.autostart && was_running {
            let _ = h.0.start().await;
        }
        changed(&app);
        loop {
            tokio::time::sleep(RECHECK_IP_EVERY).await;
            let h = app.state::<HostState>();
            if h.0.config().await.scope != Scope::Internet || !h.0.refresh_public_ip().await {
                continue;
            }
            // Calls advertise the address they were started with.
            if h.0.is_running().await {
                let _ = h.0.restart().await;
            }
            // Communities follow the new address (see `share_with_core`).
            changed(&app);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Starts `h` on a port the OS just reported free. Between finding the
    /// port and binding it, another socket can take it (on Windows, often an
    /// outgoing connection from a test running alongside), so a few fresh
    /// ports are tried before giving up.
    async fn start_on_a_free_port(h: &RelayHost) -> u16 {
        let mut last = String::new();
        for _ in 0..10 {
            let port = {
                let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                l.local_addr().unwrap().port()
            };
            h.save(HostConfig { port, ..Default::default() }).await.unwrap();
            match h.start().await {
                Ok(()) => return port,
                Err(err) if err.contains("is not free") => last = err,
                Err(err) => panic!("{err}"),
            }
        }
        panic!("no free port after 10 tries: {last}");
    }

    #[test]
    fn rejects_bad_configs() {
        assert!(HostConfig::default().validate().is_ok());
        assert!(HostConfig { port: 0, ..Default::default() }.validate().is_err());
        assert!(HostConfig { ttl_days: 0, ..Default::default() }.validate().is_err());
        assert!(HostConfig { pow_bits: 30, ..Default::default() }.validate().is_err());
        assert!(HostConfig { public_host: "evil host/path".into(), ..Default::default() }.validate().is_err());
        assert!(HostConfig { policy_url: "javascript:x".into(), ..Default::default() }.validate().is_err());
        assert!(HostConfig { turn: true, sfu: true, turn_port: 7701, sfu_port: 7701, ..Default::default() }.validate().is_err());
        // UDP cannot go through Tor: an onion relay with call services would
        // show callers its address.
        assert!(HostConfig { scope: Scope::Onion, turn: true, ..Default::default() }.validate().is_err());
        assert!(HostConfig { scope: Scope::Onion, sfu: true, ..Default::default() }.validate().is_err());
        assert!(HostConfig { scope: Scope::Onion, ..Default::default() }.validate().is_ok());
    }

    /// An onion relay is named by its onion address, never by an IP, and
    /// keeps that name while stopped.
    #[tokio::test]
    async fn an_onion_relay_is_named_by_its_onion_address() {
        let dir = std::env::temp_dir().join(format!("umbra-host-onion-{}", now_ms()));
        let h = RelayHost::new(dir.clone());
        h.save(HostConfig { scope: Scope::Onion, ..Default::default() }).await.unwrap();
        assert_eq!(h.status().await.url, None, "no address before the service has a key");
        {
            let mut i = h.inner.lock().await;
            i.public_ip = Some("203.0.113.5".parse().unwrap());
            i.last.onion = Some("abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcd.onion".into());
            assert_eq!(i.advertised_ip(), None);
            h.save_state(&mut i);
        }
        let again = RelayHost::new(dir.clone());
        let s = again.status().await;
        assert_eq!(s.url.as_deref(), Some("http://abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcd.onion"));
        assert_eq!(s.onion.as_ref().map(|o| o.state), Some("off"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unknown_fields_and_missing_ones_load() {
        let c: HostConfig = serde_json::from_str(r#"{"port": 8800, "future": true}"#).unwrap();
        assert_eq!(c.port, 8800);
        assert_eq!(c.ttl_days, 14);
        // A missing field takes the default, so the relay starts with Umbra.
        assert!(c.autostart);
        assert_eq!(c.scope, Scope::Computer);
    }

    #[tokio::test]
    async fn the_last_state_is_kept_across_launches() {
        let dir = std::env::temp_dir().join(format!("umbra-host-state-{}", now_ms()));
        let h = RelayHost::new(dir.clone());
        assert_eq!(h.inner.lock().await.last.running, None, "never started or stopped");
        h.remember_running(false).await;
        {
            let mut i = h.inner.lock().await;
            i.public_ip = Some("203.0.113.5".parse().unwrap());
            h.save_state(&mut i);
        }
        let again = RelayHost::new(dir.clone());
        let i = again.inner.lock().await;
        assert_eq!(i.last.running, Some(false), "stopped by hand stays stopped");
        assert_eq!(i.public_ip, Some("203.0.113.5".parse().unwrap()), "the last address is known before any lookup");
        drop(i);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn starts_stops_and_restarts_on_this_computer() {
        let dir = std::env::temp_dir().join(format!("umbra-host-{}", now_ms()));
        let h = RelayHost::new(dir.clone());
        let port = start_on_a_free_port(&h).await;
        let s = h.status().await;
        assert!(s.running);
        assert_eq!(s.url.as_deref(), Some(format!("http://127.0.0.1:{port}").as_str()));
        let info = umbra_net::relay::fetch_text(None, &format!("http://127.0.0.1:{port}/v1/info"), 4096).await.unwrap();
        assert!(info.contains("umbra-relay"));
        h.stop().await;
        assert!(!h.status().await.running);
        // The port is released, so it can start again at once.
        h.start().await.unwrap();
        assert!(h.status().await.running);
        h.stop().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A-10: the relay-changing commands refuse while the profile is locked.
    #[tokio::test]
    async fn relay_changes_need_an_unlocked_profile() {
        let s = AppState { core: tokio::sync::RwLock::new(None), data_dir: PathBuf::new(), activity: Default::default() };
        assert_eq!(unlocked(&s).await, Err("locked".to_string()));
    }

    /// A-11: an envelope ID with multibyte whitespace around it is valid once
    /// trimmed, and logging it must not slice through a character (a panic
    /// while the host's lock is held).
    #[tokio::test]
    async fn takedown_with_multibyte_whitespace_does_not_panic() {
        let dir = std::env::temp_dir().join(format!("umbra-host-a11-{}", now_ms()));
        let h = RelayHost::new(dir.clone());
        start_on_a_free_port(&h).await;
        // Byte 12 falls inside the ideographic space (bytes 11..14).
        let id = format!("{}\u{3000}{}", " ".repeat(11), "ab".repeat(32));
        assert_eq!(h.takedown(&id).await, Ok(false));
        h.stop().await;
        let _ = std::fs::remove_dir_all(dir);
    }
}
