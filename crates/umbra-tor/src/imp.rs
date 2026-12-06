use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use arti_client::{
    BootstrapBehavior, IsolationToken, StreamPrefs, TorClient, TorClientConfig, config::TorClientConfigBuilder,
};
use futures::StreamExt;
use parking_lot::Mutex;
use safelog::DisplayRedacted;
use tor_cell::relaycell::msg::{Connected, End, EndReason};
use tor_hsservice::{
    RunningOnionService, StreamRequest, config::OnionServiceConfigBuilder, handle_rend_requests, status::State,
};
use tor_proto::stream::IncomingStreamRequest;
use tor_rtcompat::PreferredRuntime;

use crate::socks::{BoxFuture, BoxIo, Connector, Refusal, SocksServer};

#[derive(Debug, thiserror::Error)]
pub enum TorError {
    #[error("Tor could not start: {0}")]
    Start(String),
    #[error("the onion service could not start: {0}")]
    Onion(String),
}

type Client = TorClient<PreferredRuntime>;

/// What Tor is doing, for the status display.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TorStatus {
    /// Something has asked Tor to connect (it starts on first use).
    pub started: bool,
    /// How far bootstrapping has got, 0 to 100.
    pub progress: u8,
    /// Circuits can be built now.
    pub ready: bool,
    /// Why Tor is stuck or failed, if it is.
    pub problem: Option<String>,
}

/// The embedded Tor client. Cheap to clone.
#[derive(Clone)]
pub struct Tor {
    inner: Arc<Inner>,
}

struct Inner {
    client: Arc<Client>,
    dir: PathBuf,
    socks: SocksServer,
    isolation: Arc<Mutex<HashMap<(String, u16), IsolationToken>>>,
    started: Arc<AtomicBool>,
    problem: Arc<Mutex<Option<String>>>,
}

static SHARED: Mutex<Vec<(PathBuf, Tor)>> = Mutex::new(Vec::new());

impl Tor {
    /// The Tor that keeps its state in `dir`, started if it is not running
    /// yet. It does not contact the Tor network until something uses it.
    /// Must be called inside a Tokio runtime.
    pub fn shared(dir: &Path) -> Result<Tor, TorError> {
        let mut all = SHARED.lock();
        if let Some((_, t)) = all.iter().find(|(d, _)| d == dir) {
            return Ok(t.clone());
        }
        let t = Self::start(dir)?;
        all.push((dir.to_owned(), t.clone()));
        Ok(t)
    }

    fn start(dir: &Path) -> Result<Tor, TorError> {
        // The same TLS provider as the rest of Umbra (idempotent).
        let _ = rustls::crypto::ring::default_provider().install_default();
        std::fs::create_dir_all(dir).map_err(|e| TorError::Start(format!("{}: {e}", dir.display())))?;
        let config: TorClientConfig = TorClientConfigBuilder::from_directories(dir.join("state"), dir.join("cache"))
            .build()
            .map_err(|e| TorError::Start(e.to_string()))?;
        let client = TorClient::builder()
            .config(config)
            .bootstrap_behavior(BootstrapBehavior::Manual)
            .create_unbootstrapped()
            .map_err(|e| TorError::Start(e.to_string()))?;
        let started = Arc::new(AtomicBool::new(false));
        let problem = Arc::new(Mutex::new(None));
        let isolation = Arc::new(Mutex::new(HashMap::new()));
        let connector = ArtiConnector {
            client: client.clone(),
            isolation: isolation.clone(),
            started: started.clone(),
            problem: problem.clone(),
        };
        let socks = SocksServer::start(Arc::new(connector)).map_err(|e| TorError::Start(e.to_string()))?;
        Ok(Tor { inner: Arc::new(Inner { client, dir: dir.to_owned(), socks, isolation, started, problem }) })
    }

    /// The SOCKS5 proxy into Tor, with its password: `socks5h://umbra:…@127.0.0.1:port`.
    pub fn proxy_url(&self) -> String {
        self.inner.socks.url()
    }

    pub fn dir(&self) -> &Path {
        &self.inner.dir
    }

    /// Start connecting to the Tor network now, rather than at first use.
    pub fn warm_up(&self) {
        bootstrap(&self.inner.client, &self.inner.started, &self.inner.problem);
    }

    pub fn status(&self) -> TorStatus {
        let i = &self.inner;
        let s = i.client.bootstrap_status();
        let blocked = s.blocked().map(|b| b.to_string());
        TorStatus {
            started: i.started.load(Ordering::SeqCst),
            progress: (s.as_frac().clamp(0.0, 1.0) * 100.0).round() as u8,
            ready: s.ready_for_traffic(),
            problem: i.problem.lock().clone().or(blocked),
        }
    }

    /// Use fresh circuits for every connection from now on. Connections
    /// already open keep theirs.
    pub fn new_identity(&self) {
        self.inner.isolation.lock().clear();
    }

    /// Publish an onion service named `nickname` that forwards connections
    /// to its virtual port `port` to `local` (an address on this machine).
    /// The service's key is kept in Tor's state directory, so the address
    /// stays the same from one run to the next. Other ports are refused.
    pub fn host_onion(&self, nickname: &str, local: SocketAddr, port: u16) -> Result<OnionHost, TorError> {
        let bad = |e: &dyn std::fmt::Display| TorError::Onion(e.to_string());
        let nick = nickname.parse().map_err(|e| bad(&e))?;
        let cfg = OnionServiceConfigBuilder::default().nickname(nick).build().map_err(|e| bad(&e))?;
        bootstrap(&self.inner.client, &self.inner.started, &self.inner.problem);
        let (service, rend) =
            self.inner.client.launch_onion_service(cfg).map_err(|e| bad(&e))?.ok_or_else(|| TorError::Onion("disabled".into()))?;
        let address = service
            .onion_address()
            .ok_or_else(|| TorError::Onion("it has no key".into()))?
            .display_unredacted()
            .to_string();
        let task = tokio::spawn(async move {
            let mut requests = std::pin::pin!(handle_rend_requests(rend));
            while let Some(r) = requests.next().await {
                tokio::spawn(serve_stream(r, local, port));
            }
        });
        Ok(OnionHost { service, address, task })
    }
}

/// Start bootstrapping, once; again after a failure.
fn bootstrap(client: &Arc<Client>, started: &Arc<AtomicBool>, problem: &Arc<Mutex<Option<String>>>) {
    if started.swap(true, Ordering::SeqCst) {
        return;
    }
    let (client, started, problem) = (client.clone(), started.clone(), problem.clone());
    tokio::spawn(async move {
        *problem.lock() = None;
        if let Err(e) = client.bootstrap().await {
            tracing::warn!(error = %e, "tor bootstrap failed");
            *problem.lock() = Some(e.to_string());
            // Let the next use try again.
            started.store(false, Ordering::SeqCst);
        }
    });
}

struct ArtiConnector {
    client: Arc<Client>,
    isolation: Arc<Mutex<HashMap<(String, u16), IsolationToken>>>,
    started: Arc<AtomicBool>,
    problem: Arc<Mutex<Option<String>>>,
}

impl Connector for ArtiConnector {
    fn connect(&self, host: String, port: u16) -> BoxFuture<Result<BoxIo, (Refusal, String)>> {
        bootstrap(&self.client, &self.started, &self.problem);
        // Each destination gets circuits of its own: two relays (two
        // communities) never share one, so no Tor relay sees both.
        let token = *self.isolation.lock().entry((host.to_ascii_lowercase(), port)).or_insert_with(IsolationToken::new);
        let client = self.client.clone();
        Box::pin(async move {
            let mut prefs = StreamPrefs::new();
            prefs.set_isolation(token);
            prefs.connect_to_onion_services(arti_client::config::BoolOrAuto::Explicit(true));
            if !client.bootstrap_status().ready_for_traffic() {
                // Wait for bootstrapping rather than fail at once.
                client.bootstrap().await.map_err(|e| (Refusal::Failure, e.to_string()))?;
            }
            match client.connect_with_prefs((host.as_str(), port), &prefs).await {
                Ok(s) => Ok(Box::new(s) as BoxIo),
                Err(e) => {
                    use arti_client::{ErrorKind as K, HasKind};
                    let why = match e.kind() {
                        K::RemoteConnectionRefused => Refusal::Refused,
                        K::ForbiddenStreamTarget => Refusal::NotAllowed,
                        K::RemoteHostNotFound | K::OnionServiceNotFound | K::OnionServiceNotRunning => Refusal::HostUnreachable,
                        _ => Refusal::Failure,
                    };
                    Err((why, e.to_string()))
                }
            }
        })
    }
}

async fn serve_stream(req: StreamRequest, local: SocketAddr, port: u16) {
    let wanted = matches!(req.request(), IncomingStreamRequest::Begin(b) if b.port().get() == port);
    // Refuse other ports the way every onion service does: END with DONE.
    if !wanted {
        let _ = req.reject(End::new_with_reason(EndReason::DONE)).await;
        return;
    }
    let Ok(mut target) = tokio::net::TcpStream::connect(local).await else {
        let _ = req.reject(End::new_with_reason(EndReason::DONE)).await;
        return;
    };
    let Ok(mut stream) = req.accept(Connected::new_empty()).await else { return };
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
}

/// How a hosted onion service is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnionState {
    /// Tor is connecting, or the service is being published.
    Starting,
    /// Reachable.
    Running,
    /// Reachable, but something is wrong (it is recovering).
    Degraded,
    /// Not reachable now.
    Down,
}

/// A running onion service. Dropping it takes the service down.
pub struct OnionHost {
    service: Arc<RunningOnionService>,
    address: String,
    task: tokio::task::JoinHandle<()>,
}

impl OnionHost {
    /// `….onion`, without a scheme or port.
    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn state(&self) -> (OnionState, Option<String>) {
        let s = self.service.status();
        let state = match s.state() {
            State::Running => OnionState::Running,
            State::Bootstrapping => OnionState::Starting,
            State::DegradedReachable | State::Recovering => OnionState::Degraded,
            _ => OnionState::Down,
        };
        (state, s.current_problem().map(|p| format!("{p:?}")))
    }
}

impl Drop for OnionHost {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Starting Tor contacts nothing: a profile that never uses it never
    /// shows up on the Tor network.
    #[tokio::test]
    async fn starts_idle_and_is_shared_per_directory() {
        let dir = std::env::temp_dir().join(format!("umbra-tor-test-{}", std::process::id()));
        let a = Tor::shared(&dir).unwrap();
        let b = Tor::shared(&dir).unwrap();
        assert_eq!(a.proxy_url(), b.proxy_url(), "one Tor per directory");
        assert!(a.proxy_url().starts_with("socks5h://umbra:"));
        let s = a.status();
        assert!(!s.started && !s.ready, "{s:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Against the real Tor network: `cargo test -p umbra-tor -- --ignored`.
#[cfg(test)]
mod live {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    #[ignore = "needs the Tor network"]
    async fn reaches_a_host_through_tor() {
        let dir = std::env::temp_dir().join(format!("umbra-tor-live-{}", std::process::id()));
        let tor = Tor::shared(&dir).unwrap();
        let url = url::Url::parse(&tor.proxy_url()).unwrap();
        let addr = format!("{}:{}", url.host_str().unwrap(), url.port().unwrap());
        let mut s = tokio_socks::tcp::Socks5Stream::connect_with_password(addr.as_str(), ("example.com", 80), "umbra", url.password().unwrap())
            .await
            .expect("through tor");
        s.write_all(b"HEAD / HTTP/1.0\r\nHost: example.com\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 12];
        s.read_exact(&mut buf).await.unwrap();
        assert!(buf.starts_with(b"HTTP/1."));
        assert!(tor.status().ready);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
