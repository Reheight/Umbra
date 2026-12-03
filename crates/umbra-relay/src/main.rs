use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use clap::Parser;
use tracing_subscriber::EnvFilter;
use umbra_relay::{
    Relay, RelayConfig,
    media::{SfuConfig, TurnConfig},
    serve, spawn_gc,
};

/// Umbra relay: stores opaque ciphertext under rotating mailbox IDs.
#[derive(Parser, Debug)]
#[command(version, about)]
struct Args {
    /// Address to listen on.
    #[arg(long, env = "UMBRA_RELAY_LISTEN", default_value = "0.0.0.0:7700")]
    listen: String,
    /// SQLite file for blobs (in-memory if omitted).
    #[arg(long, env = "UMBRA_RELAY_DB")]
    db: Option<PathBuf>,
    /// Public name shown to clients.
    #[arg(long, env = "UMBRA_RELAY_NAME", default_value = "umbra-relay")]
    name: String,
    /// Proof-of-work difficulty in leading zero bits per write.
    #[arg(long, env = "UMBRA_RELAY_POW_BITS", default_value_t = 14)]
    pow_bits: u32,
    /// Blob retention in days.
    #[arg(long, env = "UMBRA_RELAY_TTL_DAYS", default_value_t = 14)]
    ttl_days: u64,
    /// Bearer token for the takedown endpoint (disabled if unset).
    #[arg(long, env = "UMBRA_RELAY_ADMIN_TOKEN")]
    admin_token: Option<String>,
    /// URL of this relay's content/abuse policy.
    #[arg(long, env = "UMBRA_RELAY_POLICY_URL", default_value = "")]
    policy_url: String,
    /// UDP address for a TURN/STUN server, for example 0.0.0.0:3478. Calls
    /// between people behind strict networks need one. Off if unset.
    #[arg(long, env = "UMBRA_RELAY_TURN_LISTEN")]
    turn_listen: Option<SocketAddr>,
    /// UDP address for the media forwarder used by large calls, for example
    /// 0.0.0.0:7701. Off if unset.
    #[arg(long, env = "UMBRA_RELAY_SFU_LISTEN")]
    sfu_listen: Option<SocketAddr>,
    /// The IP address clients reach this machine at. Required with
    /// --turn-listen or --sfu-listen.
    #[arg(long, env = "UMBRA_RELAY_PUBLIC_IP")]
    public_ip: Option<IpAddr>,
    /// First UDP port TURN may relay from.
    #[arg(long, env = "UMBRA_RELAY_TURN_MIN_PORT", default_value_t = 49152)]
    turn_min_port: u16,
    /// Last UDP port TURN may relay from.
    #[arg(long, env = "UMBRA_RELAY_TURN_MAX_PORT", default_value_t = 49999)]
    turn_max_port: u16,
    /// Storage cap in megabytes; the oldest blobs are dropped to make room. 0 = none.
    #[arg(long, env = "UMBRA_RELAY_MAX_MB", default_value_t = 0)]
    max_mb: u64,
    /// Refuse attachment chunks. Messages, joins and calls still work.
    #[arg(long, env = "UMBRA_RELAY_NO_FILES")]
    no_files: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(umbra_relay::quiet_media_logs(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))).init();
    let a = Args::parse();
    let need_ip = || a.public_ip.ok_or_else(|| anyhow::anyhow!("--public-ip is required with --turn-listen and --sfu-listen"));
    let turn = match a.turn_listen {
        Some(listen) => Some(TurnConfig { listen, public_ip: need_ip()?, ports: (a.turn_min_port, a.turn_max_port) }),
        None => None,
    };
    let sfu = match a.sfu_listen {
        Some(listen) => Some(SfuConfig { listen, public_ip: need_ip()? }),
        None => None,
    };
    let relay = Relay::new(RelayConfig {
        name: a.name,
        db_path: a.db,
        pow_bits: a.pow_bits,
        ttl_secs: a.ttl_days * 86_400,
        admin_token: a.admin_token,
        policy_url: a.policy_url,
        turn,
        sfu,
        max_total_bytes: a.max_mb * 1024 * 1024,
        files: !a.no_files,
        ..Default::default()
    })?;
    relay.start_media().await?;
    spawn_gc(relay.clone());
    let listener = tokio::net::TcpListener::bind(&a.listen).await?;
    tracing::info!(addr = %listener.local_addr()?, "umbra relay listening");
    let r2 = relay.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        r2.shutdown().await;
    });
    serve(listener, relay).await?;
    Ok(())
}
