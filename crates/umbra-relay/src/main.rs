use std::path::PathBuf;

use clap::Parser;
use tracing_subscriber::EnvFilter;
use umbra_relay::{Relay, RelayConfig, router, spawn_gc};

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
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())).init();
    let a = Args::parse();
    let relay = Relay::new(RelayConfig {
        name: a.name,
        db_path: a.db,
        pow_bits: a.pow_bits,
        ttl_secs: a.ttl_days * 86_400,
        admin_token: a.admin_token,
        policy_url: a.policy_url,
        ..Default::default()
    })?;
    spawn_gc(relay.clone());
    let listener = tokio::net::TcpListener::bind(&a.listen).await?;
    tracing::info!(addr = %listener.local_addr()?, "umbra relay listening");
    axum::serve(listener, router(relay)).with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}
