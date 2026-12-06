use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use clap::Parser;
use tracing_subscriber::EnvFilter;
use umbra_relay::{
    Relay, RelayConfig,
    media::{SfuConfig, TurnConfig},
    serve_with, spawn_gc,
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
    /// Base proof-of-work difficulty in leading zero bits per write. A body
    /// over 4 KiB needs one more bit each time its size doubles (at most 24).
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
    /// The IP address clients reach this machine at, used by
    /// --turn-listen and --sfu-listen. Empty or "auto": found by asking
    /// public STUN servers; if none answers, the relay runs without them.
    #[arg(long, env = "UMBRA_RELAY_PUBLIC_IP")]
    public_ip: Option<String>,
    /// First UDP port TURN may relay from.
    #[arg(long, env = "UMBRA_RELAY_TURN_MIN_PORT", default_value_t = 49152)]
    turn_min_port: u16,
    /// Last UDP port TURN may relay from.
    #[arg(long, env = "UMBRA_RELAY_TURN_MAX_PORT", default_value_t = 49999)]
    turn_max_port: u16,
    /// Storage cap in megabytes; the oldest blobs are dropped to make room.
    /// 0 = none with --db; without --db (blobs in memory) 0 means the
    /// default of 2048, since memory cannot be left unbounded.
    #[arg(long, env = "UMBRA_RELAY_MAX_MB", default_value_t = 0)]
    max_mb: u64,
    /// Refuse attachment chunks. Messages, joins and calls still work.
    #[arg(long, env = "UMBRA_RELAY_NO_FILES")]
    no_files: bool,
    /// Reverse proxies whose X-Forwarded-For header is believed, as
    /// comma-separated addresses or ranges (for example
    /// 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16 behind Docker). Without it the
    /// header is ignored. Never list a range that clients can connect from.
    #[arg(long, env = "UMBRA_RELAY_TRUSTED_PROXIES", value_delimiter = ',')]
    trusted_proxies: Vec<umbra_relay::Cidr>,
    /// Forward browsers to relays that speak only plain http (as relays
    /// hosted from the desktop app do), at /v1/via/<host:port>/v1/... . A
    /// page served over https cannot reach those itself. Only the relay API
    /// is forwarded, and only to public addresses.
    #[arg(long, env = "UMBRA_RELAY_GATEWAY")]
    gateway: bool,
    /// Also publish the relay as a Tor onion service, reachable at a
    /// `.onion` address (printed at start, and kept the same between runs).
    /// Listen on 127.0.0.1 to be reachable only that way: then nothing shows
    /// this machine's address. The node directory is off, since listing a
    /// node makes the relay connect out to it.
    #[cfg(feature = "onion")]
    #[arg(long, env = "UMBRA_RELAY_ONION")]
    onion: bool,
    /// Where Tor keeps its state, including the onion service's key (back it
    /// up to keep the address).
    #[cfg(feature = "onion")]
    #[arg(long, env = "UMBRA_RELAY_TOR_DIR", default_value = "tor")]
    tor_dir: PathBuf,
}

/// The storage cap for an in-memory relay when none is given (as the desktop
/// app's hosted relay uses).
const IN_MEMORY_DEFAULT_MB: u64 = 2048;

/// The storage cap to run with: blobs kept in memory always have one.
fn storage_cap_mb(db: Option<&std::path::Path>, max_mb: u64) -> u64 {
    if db.is_none() && max_mb == 0 { IN_MEMORY_DEFAULT_MB } else { max_mb }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(umbra_relay::quiet_media_logs(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))).init();
    let a = Args::parse();
    let wants_media = a.turn_listen.is_some() || a.sfu_listen.is_some();
    #[cfg(feature = "onion")]
    let onion = a.onion;
    #[cfg(not(feature = "onion"))]
    let onion = false;
    let listen: SocketAddr = tokio::net::lookup_host(&a.listen).await?.next().ok_or_else(|| anyhow::anyhow!("--listen {:?} is not an address", a.listen))?;
    if onion && a.gateway && listen.ip().is_loopback() {
        anyhow::bail!(
            "--onion with --listen on loopback hides this machine's address, but --gateway makes the relay connect \
             out wherever a browser asks, which shows it. Drop --gateway, or listen publicly as well."
        );
    }
    if onion && wants_media && listen.ip().is_loopback() {
        anyhow::bail!(
            "--onion with --listen on loopback hides this machine's address, but TURN and the media forwarder \
             (UDP, which Tor cannot carry) would show it to every caller. Drop --turn-listen/--sfu-listen, \
             or listen publicly as well."
        );
    }
    let given = a.public_ip.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"));
    let public_ip: Option<IpAddr> = match given {
        Some(s) => Some(s.parse().map_err(|_| anyhow::anyhow!("--public-ip {s:?} is not an IP address"))?),
        None if wants_media => match umbra_relay::stun::public_ip().await {
            Some(ip) => {
                tracing::info!(%ip, "public address found by STUN (set --public-ip to choose it yourself)");
                Some(ip)
            }
            None => {
                tracing::warn!("no STUN server answered, so this machine's public address is unknown: TURN and the media forwarder are off (set --public-ip to turn them on)");
                None
            }
        },
        None => None,
    };
    let turn = match (a.turn_listen, public_ip) {
        (Some(listen), Some(public_ip)) => Some(TurnConfig { listen, public_ip, ports: (a.turn_min_port, a.turn_max_port) }),
        _ => None,
    };
    let sfu = match (a.sfu_listen, public_ip) {
        (Some(listen), Some(public_ip)) => Some(SfuConfig { listen, public_ip }),
        _ => None,
    };
    let max_mb = storage_cap_mb(a.db.as_deref(), a.max_mb);
    if max_mb != a.max_mb {
        tracing::info!(max_mb, "no --db: blobs are kept in memory, capped at {max_mb} MB (set --max-mb to change)");
    }
    let relay = Relay::new(RelayConfig {
        name: a.name,
        db_path: a.db,
        pow_bits: a.pow_bits,
        ttl_secs: a.ttl_days * 86_400,
        admin_token: a.admin_token,
        policy_url: a.policy_url,
        turn,
        sfu,
        max_total_bytes: max_mb.saturating_mul(1024 * 1024),
        files: !a.no_files,
        trusted_proxies: a.trusted_proxies,
        // Listing a node makes the relay connect to it: through the onion
        // service anyone could make it connect anywhere, and learn its address.
        nodes: !onion,
        ..Default::default()
    })?;
    relay.start_media().await?;
    spawn_gc(relay.clone());
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(addr = %listener.local_addr()?, "umbra relay listening");
    #[cfg(feature = "onion")]
    let _onion = if onion {
        let mut local = listener.local_addr()?;
        if local.ip().is_unspecified() {
            local.set_ip(if local.is_ipv4() { std::net::Ipv4Addr::LOCALHOST.into() } else { std::net::Ipv6Addr::LOCALHOST.into() });
        }
        let host = umbra_tor::Tor::shared(&a.tor_dir)?.host_onion("umbra-relay", local, 80)?;
        tracing::info!(address = %format!("http://{}", host.address()), "onion service: give clients this address (Tor may take a few minutes to publish it)");
        Some(host)
    } else {
        None
    };
    let r2 = relay.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        r2.shutdown().await;
    });
    if a.gateway {
        tracing::info!("forwarding to plain-http relays for browsers at /v1/via/");
    }
    serve_with(listener, relay, a.gateway).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blobs_in_memory_always_have_a_cap() {
        assert_eq!(storage_cap_mb(None, 0), IN_MEMORY_DEFAULT_MB);
        assert_eq!(storage_cap_mb(None, 100), 100);
        assert_eq!(storage_cap_mb(Some(std::path::Path::new("relay.db")), 0), 0, "on disk, 0 still means no cap");
        assert_eq!(storage_cap_mb(Some(std::path::Path::new("relay.db")), 500), 500);
    }
}
