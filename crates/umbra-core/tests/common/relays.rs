//! Relays for end-to-end tests: real ones that can be stopped and started
//! again on the same port with their data, and a hostile front for them.

#![allow(dead_code)]

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use umbra_relay::{Relay, RelayConfig, Shared, router};

/// What a hostile relay does to the traffic it carries.
#[derive(Clone, Debug, PartialEq)]
pub enum Policy {
    /// Pass everything through.
    Honest,
    /// Answer nothing, as a relay that is down.
    DropAll,
    /// Say it took posts to this mailbox (hex) and throw them away.
    DropFrom(String),
    /// Keep every post, to send again with [`HostileRelay::replay`].
    Replay,
    /// Hold every request this long first.
    Delay(Duration),
    /// Say it took this share of posts (0.0 to 1.0) and throw them away.
    Withhold(f64),
}

/// A real relay that a test can stop and start again. A restarted relay
/// comes back on the same port with the data it had.
pub struct RelayHandle {
    pub url: String,
    pub db_path: PathBuf,
    addr: SocketAddr,
    relay: Shared,
    policy: Arc<Mutex<Policy>>,
    kept: Arc<Mutex<Vec<(String, Bytes)>>>,
}

/// A relay behind a front that applies a [`Policy`]. Honest until told
/// otherwise.
pub type HostileRelay = RelayHandle;

fn config(db_path: &std::path::Path) -> RelayConfig {
    RelayConfig { pow_bits: 6, db_path: Some(db_path.to_owned()), ..Default::default() }
}

struct Front {
    policy: Arc<Mutex<Policy>>,
    kept: Arc<Mutex<Vec<(String, Bytes)>>>,
}

async fn front(State(f): State<Arc<Front>>, req: Request, next: Next) -> Response {
    let policy = f.policy.lock().unwrap().clone();
    let path = req.uri().path().to_owned();
    let post = path.starts_with("/v1/mbox/");
    match policy {
        Policy::Honest => next.run(req).await,
        Policy::DropAll => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Policy::Delay(d) => {
            tokio::time::sleep(d).await;
            next.run(req).await
        }
        Policy::DropFrom(mailbox) if post && path.ends_with(&mailbox) => StatusCode::OK.into_response(),
        Policy::Withhold(share) if post && rand_unit() < share => StatusCode::OK.into_response(),
        Policy::Replay if post => {
            let (parts, body) = req.into_parts();
            let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap_or_default();
            f.kept.lock().unwrap().push((path, bytes.clone()));
            next.run(Request::from_parts(parts, Body::from(bytes))).await
        }
        _ => next.run(req).await,
    }
}

fn serve(listener: tokio::net::TcpListener, db_path: &std::path::Path, policy: &Arc<Mutex<Policy>>, kept: &Arc<Mutex<Vec<(String, Bytes)>>>) -> Shared {
    let relay = Relay::new(config(db_path)).unwrap();
    let state = Arc::new(Front { policy: policy.clone(), kept: kept.clone() });
    let app: Router = router(relay.clone()).layer(middleware::from_fn_with_state(state, front));
    let r2 = relay.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(async move { r2.stopped().await })
            .await;
    });
    relay
}

fn rand_unit() -> f64 {
    let b: [u8; 8] = umbra_crypto::random_bytes();
    (u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64
}

impl RelayHandle {
    /// Start a relay keeping its data in `dir`.
    pub async fn start(dir: &std::path::Path) -> Self {
        let db_path = dir.join(format!("relay-{}.db", hex(&umbra_crypto::random_bytes::<6>())));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let policy = Arc::new(Mutex::new(Policy::Honest));
        let kept = Arc::default();
        let relay = serve(listener, &db_path, &policy, &kept);
        Self { url: format!("http://{addr}"), db_path, addr, relay, policy, kept }
    }

    fn serve(&self, listener: tokio::net::TcpListener) -> Shared {
        serve(listener, &self.db_path, &self.policy, &self.kept)
    }


    /// Stop answering and close live connections. The data stays on disk.
    pub async fn stop(&self) {
        self.relay.shutdown().await;
        // Let the listener close before anyone binds the port again.
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    /// Start again on the same port, with the same data.
    pub async fn restart(&mut self) {
        let listener = loop {
            match tokio::net::TcpListener::bind(self.addr).await {
                Ok(l) => break l,
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        };
        self.relay = self.serve(listener);
    }

    pub fn set_policy(&self, p: Policy) {
        *self.policy.lock().unwrap() = p;
    }

    /// Send every post kept under [`Policy::Replay`] to the relay again.
    pub async fn replay(&self) -> usize {
        let kept = self.kept.lock().unwrap().clone();
        let client = reqwest::Client::new();
        let mut n = 0;
        for (path, body) in kept {
            if client.post(format!("{}{path}", self.url)).body(body).send().await.is_ok() {
                n += 1;
            }
        }
        n
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
