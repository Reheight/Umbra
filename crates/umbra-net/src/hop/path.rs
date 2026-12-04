//! Choosing the nodes of a circuit.

use std::{collections::HashSet, net::IpAddr};

use super::{HopError, MAX_HOPS, MIN_HOPS, NodeDescriptor};

/// The network a node is on, as far as its address shows: two nodes on one
/// /24 (or /48) are likely one operator, and a path should not trust one
/// operator twice.
fn network(addr: &str) -> Option<Vec<u8>> {
    let hostport = addr.split_once("://").map_or(addr, |(_, r)| r);
    let host = match hostport.strip_prefix('[') {
        Some(rest) => rest.split(']').next()?,
        None => hostport.rsplit_once(':').map_or(hostport, |(h, _)| h),
    };
    // An IPv4 address written as IPv4-mapped IPv6 is the same network.
    match host.parse::<IpAddr>().ok()?.to_canonical() {
        // Loopback addresses (tests, several nodes on one machine) are told
        // apart by the whole address.
        IpAddr::V4(a) if a.is_loopback() => None,
        IpAddr::V4(a) => Some(a.octets()[..3].to_vec()),
        IpAddr::V6(a) if a.is_loopback() => None,
        IpAddr::V6(a) => Some(a.octets()[..6].to_vec()),
    }
}

fn random_below(n: usize) -> usize {
    // Rejection sampling: no value is favoured.
    let n = n as u64;
    let zone = u64::MAX - (u64::MAX % n);
    loop {
        let v = u64::from_le_bytes(umbra_crypto::random_bytes());
        if v < zone {
            return (v % n) as usize;
        }
    }
}

fn shuffle<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        v.swap(i, random_below(i + 1));
    }
}

/// Pick `hops` nodes for a circuit to the relay at `host:port`.
///
/// * No node twice, and no two from one network.
/// * The last node is one that connects to that relay.
/// * `first`, when given and still listed, is kept as the first hop: always
///   entering through the same node shows this device's address to one node
///   per session instead of a new one for every circuit.
/// * `avoid` (this device's own node) is never used.
///
/// If the nodes on offer cannot make a path of the length asked for, this
/// fails. It never quietly builds a shorter one.
pub fn select_path(
    nodes: &[NodeDescriptor],
    hops: usize,
    host: &str,
    port: u16,
    first: Option<&[u8; 32]>,
    avoid: Option<&[u8; 32]>,
) -> Result<Vec<NodeDescriptor>, HopError> {
    if !(MIN_HOPS..=MAX_HOPS).contains(&hops) {
        return Err(HopError::BadHopCount);
    }
    let mut pool: Vec<&NodeDescriptor> = Vec::new();
    let mut ids = HashSet::new();
    for n in nodes {
        let id = n.id();
        if Some(&id) != avoid && ids.insert(id) {
            pool.push(n);
        }
    }
    shuffle(&mut pool);
    let short = |available| HopError::NotEnoughNodes { wanted: hops, available };
    if pool.len() < hops {
        return Err(short(pool.len()));
    }
    let guard = first.and_then(|f| pool.iter().copied().find(|n| &n.id() == f));
    let exits: Vec<&NodeDescriptor> = pool.iter().copied().filter(|n| n.exits_to(host, port)).collect();
    if exits.is_empty() {
        return Err(HopError::NoExit);
    }
    let mut best = 0;
    // Through the guard if any path can be made with it first; only if none
    // can, without it.
    if let Some(g) = guard {
        match build(&pool, &exits, hops, Some(g)) {
            Ok(p) => return Ok(p),
            Err(n) => best = n,
        }
    }
    build(&pool, &exits, hops, None).map_err(|n| short(n.max(best)))
}

/// Try each exit in turn and fill the rest of the path greedily around it.
/// With `entry`, the path must start there (with one hop, the entry has to
/// be the exit). Returns the longest partial path's length on failure.
fn build(pool: &[&NodeDescriptor], exits: &[&NodeDescriptor], hops: usize, entry: Option<&NodeDescriptor>) -> Result<Vec<NodeDescriptor>, usize> {
    let mut best = 0;
    for exit in exits {
        let mut path: Vec<&NodeDescriptor> = Vec::with_capacity(hops);
        let mut nets: HashSet<Vec<u8>> = HashSet::new();
        let mut used: HashSet<[u8; 32]> = HashSet::new();
        let take = |n: &NodeDescriptor, nets: &mut HashSet<Vec<u8>>, used: &mut HashSet<[u8; 32]>| {
            if used.contains(&n.id()) {
                return false;
            }
            if let Some(net) = network(&n.addr)
                && !nets.insert(net)
            {
                return false;
            }
            used.insert(n.id())
        };
        if let Some(g) = entry {
            // With one hop the exit is also the entry; with more, the guard
            // cannot also be the exit.
            if (hops == 1) != (g.id() == exit.id()) {
                continue;
            }
        }
        if !take(exit, &mut nets, &mut used) {
            continue;
        }
        if hops > 1
            && let Some(g) = entry
        {
            if !take(g, &mut nets, &mut used) {
                continue;
            }
            path.push(g);
        }
        for n in pool {
            if path.len() + 1 >= hops {
                break;
            }
            if take(n, &mut nets, &mut used) {
                path.push(n);
            }
        }
        path.push(exit);
        if path.len() == hops {
            return Ok(path.into_iter().cloned().collect());
        }
        best = best.max(path.len());
    }
    Err(best)
}

#[cfg(test)]
mod tests {
    use umbra_crypto::kem::XWingKeypair;

    use super::*;
    use crate::hop::exit_key;

    fn node(addr: &str, exit: bool) -> NodeDescriptor {
        NodeDescriptor {
            addr: addr.into(),
            onion: XWingKeypair::generate().public().clone(),
            exits: if exit { vec![exit_key("relay.example", 443)] } else { vec![] },
        }
    }

    fn pick(nodes: &[NodeDescriptor], hops: usize) -> Result<Vec<NodeDescriptor>, HopError> {
        select_path(nodes, hops, "relay.example", 443, None, None)
    }

    #[test]
    fn paths_end_at_an_exit_and_repeat_nothing() {
        let mut nodes: Vec<_> = (1..=12).map(|i| node(&format!("tcp://198.51.{i}.7:7711"), i % 4 == 0)).collect();
        nodes.push(nodes[0].clone()); // listed twice
        for hops in 1..=10 {
            for _ in 0..20 {
                let p = pick(&nodes, hops).unwrap();
                assert_eq!(p.len(), hops);
                assert!(p.last().unwrap().exits_to("RELAY.example", 443), "ends at an exit (names compare without case)");
                let ids: HashSet<_> = p.iter().map(NodeDescriptor::id).collect();
                assert_eq!(ids.len(), hops, "no node twice");
            }
        }
        // Different paths come out, not one fixed order.
        let firsts: HashSet<_> = (0..40).map(|_| pick(&nodes, 3).unwrap()[0].id()).collect();
        assert!(firsts.len() > 3);
    }

    #[test]
    fn too_few_nodes_is_an_error_not_a_shorter_path() {
        let nodes: Vec<_> = (1..=3).map(|i| node(&format!("tcp://198.51.{i}.7:7711"), true)).collect();
        assert!(pick(&nodes, 3).is_ok());
        assert!(matches!(pick(&nodes, 4), Err(HopError::NotEnoughNodes { wanted: 4, available: 3 })));
        assert!(matches!(pick(&nodes, 0), Err(HopError::BadHopCount)));
        assert!(matches!(pick(&nodes, 11), Err(HopError::BadHopCount)));
        let no_exit: Vec<_> = (1..=5).map(|i| node(&format!("tcp://198.51.{i}.7:7711"), false)).collect();
        assert!(matches!(pick(&no_exit, 2), Err(HopError::NoExit)));
        assert!(matches!(select_path(&nodes, 2, "other.example", 443, None, None), Err(HopError::NoExit)));
    }

    #[test]
    fn one_network_is_used_once() {
        // Four nodes, but three share a /24: only two networks.
        let nodes = vec![
            node("tcp://203.0.113.1:1", true),
            node("tcp://203.0.113.2:1", true),
            node("tcp://203.0.113.3:1", true),
            node("tcp://198.51.100.1:1", true),
        ];
        assert!(pick(&nodes, 2).is_ok());
        assert!(matches!(pick(&nodes, 3), Err(HopError::NotEnoughNodes { wanted: 3, available: 2 })));
        let v6 = vec![node("tcp://[2001:db8:1::1]:1", true), node("tcp://[2001:db8:1::2]:1", true)];
        assert!(pick(&v6, 2).is_err());
        // Loopback nodes (tests, one machine) are all usable together.
        let local: Vec<_> = (1..=4).map(|i| node(&format!("tcp://127.0.0.1:{i}"), true)).collect();
        assert!(pick(&local, 4).is_ok());
    }

    #[test]
    fn the_first_hop_is_kept_and_our_own_node_is_never_used() {
        let nodes: Vec<_> = (1..=8).map(|i| node(&format!("tcp://198.51.{i}.7:7711"), i == 8)).collect();
        let guard = nodes[2].id();
        for _ in 0..20 {
            let p = select_path(&nodes, 3, "relay.example", 443, Some(&guard), None).unwrap();
            assert_eq!(p[0].id(), guard);
        }
        let me = nodes[7].id();
        assert!(matches!(select_path(&nodes, 3, "relay.example", 443, None, Some(&me)), Err(HopError::NoExit)), "our node was the only exit");
        let me = nodes[0].id();
        for _ in 0..20 {
            assert!(select_path(&nodes, 7, "relay.example", 443, None, Some(&me)).unwrap().iter().all(|n| n.id() != me));
        }
        // A guard that has left the directory is simply not used.
        assert!(select_path(&nodes, 3, "relay.example", 443, Some(&[0; 32]), None).is_ok());
    }
}
