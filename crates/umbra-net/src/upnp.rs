//! Finding the UPnP router.
//!
//! A search sent from `0.0.0.0` leaves on whichever interface Windows picks
//! for multicast, which on a computer with Hyper-V, WSL or VPN adapters is
//! often not the one the router is on: the router never hears it. So the
//! search goes out from this computer's local network address first, and
//! from every interface only if that finds nothing.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use igd_next::{SearchOptions, aio::tokio::Tokio, aio::Gateway};

/// This computer's address on the local network: the source address the OS
/// would use to reach the internet. Nothing is sent.
pub fn lan_ip() -> Option<IpAddr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

fn opts(bind: IpAddr, timeout: Duration) -> SearchOptions {
    let mut o = SearchOptions::default();
    o.bind_addr = SocketAddr::new(bind, 0);
    o.timeout = Some(timeout);
    o
}

/// The router, asked from the local network address, then from every
/// interface. `timeout` is for each try.
pub async fn find_router(timeout: Duration) -> Result<Gateway<Tokio>, String> {
    let mut first = None;
    if let Some(ip @ IpAddr::V4(_)) = lan_ip() {
        match igd_next::aio::tokio::search_gateway(opts(ip, timeout)).await {
            Ok(gw) => return Ok(gw),
            Err(e) => first = Some(format!("from {ip}: {e}")),
        }
    }
    igd_next::aio::tokio::search_gateway(opts([0, 0, 0, 0].into(), timeout)).await.map_err(|e| match first {
        Some(f) => format!("{f}; from every interface: {e}"),
        None => e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    /// Needs a UPnP router on the network: `cargo test -p umbra-net upnp -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn finds_the_router_on_this_network() {
        let gw = super::find_router(std::time::Duration::from_secs(4)).await.expect("router");
        println!("router at {}, public address {:?}", gw.addr, gw.get_external_ip().await);
    }
}
