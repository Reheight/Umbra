//! Finding this machine's public IP address without being told it.
//!
//! TURN and the media forwarder hand clients the address to send media to,
//! so they need the public IP. Behind Docker or a cloud provider's NAT the
//! machine's own interfaces only show private addresses. Instead, ask public
//! STUN servers (RFC 5389) where our UDP packets come from: the answer is the
//! address the outside world sees, which is exactly what media needs.
//!
//! Only a STUN Binding request is sent: 20 bytes holding a random
//! transaction ID, nothing about this relay.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use tokio::net::UdpSocket;

/// Public STUN servers asked, in order. Two independent operators, so one
/// being down or wrong doesn't decide the answer.
pub const SERVERS: &[&str] = &["stun.cloudflare.com:3478", "stun.l.google.com:19302"];

const MAGIC: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

fn request(txid: &[u8; 12]) -> [u8; 20] {
    let mut m = [0u8; 20];
    m[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    // Message length 0: no attributes.
    m[4..8].copy_from_slice(&MAGIC.to_be_bytes());
    m[8..20].copy_from_slice(txid);
    m
}

/// The address a Binding success response reports, if `buf` is one for `txid`.
pub fn parse_response(buf: &[u8], txid: &[u8; 12]) -> Option<IpAddr> {
    if buf.len() < 20 || u16::from_be_bytes([buf[0], buf[1]]) != BINDING_SUCCESS {
        return None;
    }
    if u32::from_be_bytes(buf[4..8].try_into().ok()?) != MAGIC || buf[8..20] != txid[..] {
        return None;
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let attrs = buf.get(20..20 + len)?;
    let (mut plain, mut i) = (None, 0);
    while i + 4 <= attrs.len() {
        let kind = u16::from_be_bytes([attrs[i], attrs[i + 1]]);
        let alen = u16::from_be_bytes([attrs[i + 2], attrs[i + 3]]) as usize;
        let value = attrs.get(i + 4..i + 4 + alen)?;
        match kind {
            ATTR_XOR_MAPPED_ADDRESS => return address(value, Some(txid)),
            ATTR_MAPPED_ADDRESS => plain = address(value, None),
            _ => {}
        }
        // Attributes are padded to 4 bytes.
        i += 4 + alen.div_ceil(4) * 4;
    }
    plain
}

/// An address attribute: reserved byte, family, port, then the address,
/// XORed with the magic cookie (and the transaction ID for IPv6) when `xor`.
fn address(v: &[u8], xor: Option<&[u8; 12]>) -> Option<IpAddr> {
    let family = *v.get(1)?;
    let mut key = [0u8; 16];
    if xor.is_some() {
        key[..4].copy_from_slice(&MAGIC.to_be_bytes());
    }
    if let Some(txid) = xor {
        key[4..].copy_from_slice(txid);
    }
    match family {
        0x01 => {
            let a: [u8; 4] = v.get(4..8)?.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(std::array::from_fn::<u8, 4, _>(|i| a[i] ^ key[i]))))
        }
        0x02 => {
            let a: [u8; 16] = v.get(4..20)?.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(std::array::from_fn::<u8, 16, _>(|i| a[i] ^ key[i]))))
        }
        _ => None,
    }
}

/// Ask one STUN server, over IPv4, for our public address.
pub async fn ask(server: &str, wait: Duration) -> Option<IpAddr> {
    let target: SocketAddr = tokio::net::lookup_host(server).await.ok()?.find(SocketAddr::is_ipv4)?;
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let txid: [u8; 12] = umbra_crypto::random_bytes();
    let mut buf = [0u8; 576];
    // UDP may drop a packet: try a few times within the wait.
    for _ in 0..3 {
        sock.send_to(&request(&txid), target).await.ok()?;
        let Ok(Ok((n, from))) = tokio::time::timeout(wait / 3, sock.recv_from(&mut buf)).await else { continue };
        if from == target
            && let Some(ip) = parse_response(&buf[..n], &txid)
        {
            return Some(ip);
        }
    }
    None
}

/// This machine's public IPv4 address as STUN servers see it, or `None` if
/// none answered. When servers disagree, the first one to answer wins and
/// the disagreement is logged.
pub async fn public_ip() -> Option<IpAddr> {
    let answers = futures_util::future::join_all(SERVERS.iter().map(|s| async move { (*s, ask(s, Duration::from_secs(3)).await) })).await;
    let found: Vec<(&str, IpAddr)> = answers.into_iter().filter_map(|(s, ip)| ip.map(|ip| (s, ip))).collect();
    if found.windows(2).any(|w| w[0].1 != w[1].1) {
        tracing::warn!(?found, "STUN servers disagree about this machine's public address; using the first");
    }
    found.first().map(|(_, ip)| *ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(txid: &[u8; 12], attrs: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        m.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        m.extend_from_slice(&MAGIC.to_be_bytes());
        m.extend_from_slice(txid);
        m.extend_from_slice(attrs);
        m
    }

    #[test]
    fn reads_xor_mapped_ipv4() {
        let txid = [7u8; 12];
        let ip = [203u8, 0, 113, 9];
        let cookie = MAGIC.to_be_bytes();
        let mut attr = vec![0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0x12 ^ 0x21, 0x34 ^ 0x12];
        attr.extend(ip.iter().zip(cookie).map(|(a, k)| a ^ k));
        assert_eq!(parse_response(&response(&txid, &attr), &txid), Some(IpAddr::from(ip)));
    }

    #[test]
    fn reads_plain_mapped_and_skips_unknown_attributes() {
        let txid = [1u8; 12];
        let mut attrs = vec![0x80, 0x22, 0x00, 0x03, b'a', b'b', b'c', 0x00]; // SOFTWARE, padded
        attrs.extend_from_slice(&[0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x0d, 0x96, 198, 51, 100, 4]);
        assert_eq!(parse_response(&response(&txid, &attrs), &txid), Some(IpAddr::from([198, 51, 100, 4])));
    }

    #[test]
    fn ignores_answers_to_someone_else_or_garbage() {
        let txid = [7u8; 12];
        let attr = [0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x00, 0x50, 1, 2, 3, 4];
        assert_eq!(parse_response(&response(&[8u8; 12], &attr), &txid), None, "another transaction");
        assert_eq!(parse_response(&[0u8; 10], &txid), None);
        let mut bad = response(&txid, &attr);
        bad[2] = 0xff; // claims more attributes than it has
        assert_eq!(parse_response(&bad, &txid), None);
    }
}
