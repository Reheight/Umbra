//! # umbra-tor
//!
//! Tor, built into Umbra with [Arti](https://gitlab.torproject.org/tpo/core/arti),
//! the Tor Project's Rust implementation. Two things use it:
//!
//! * **Connections out.** [`Tor::proxy_url`] is a password-protected SOCKS5
//!   proxy on loopback, the same shape as the hop network's, so the relay
//!   client needs nothing new to use it. Every relay gets circuits of its
//!   own (streams are isolated by destination), so one Tor exit or relay
//!   cannot see that the same device talks to two communities' relays.
//! * **Hosting.** [`Tor::host_onion`] publishes an onion service that
//!   forwards to a port on loopback: a relay reachable at a `.onion`
//!   address, with no open port, no port forwarding, and no IP address for
//!   anyone to see.
//!
//! Tor keeps its state (guards, the consensus cache, onion service keys) in
//! one directory. Only one Tor may use a directory at a time, so the process
//! shares one instance per directory ([`Tor::shared`]).
//!
//! Bootstrapping starts on first use: a profile that never asks for Tor
//! never contacts the Tor network.

#[cfg(not(target_arch = "wasm32"))]
mod imp;
#[cfg(not(target_arch = "wasm32"))]
pub mod socks;

#[cfg(not(target_arch = "wasm32"))]
pub use imp::{OnionHost, OnionState, Tor, TorError, TorStatus};
