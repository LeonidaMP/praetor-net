//! PRAETOR NET/1 — an encrypted, datagram-native game networking stack.
//!
//! pnet provides a raw UDP transport, a hybrid post-quantum handshake, a
//! reliable control channel, an authoritative world and a parallel snapshot
//! pipeline. The optional `game_protocol` module defines a versioned
//! open-world game schema that a game adapter can use.
//!
//! The stack is standalone: it does not contain a game client, launcher, mod
//! or game server.

// The status line is one json! object with more than 64 fields.
#![recursion_limit = "256"]

pub mod cells;
pub mod client;
pub mod crypto;
pub mod flow;
pub mod game_backend;
pub mod game_protocol;
pub mod handoff;
pub mod handoff_transport;
pub mod interest;
mod inbox;
pub mod join;
pub mod metrics;
pub mod npcs;
pub mod packet;
pub mod proto;
pub mod proto10;
pub mod proto8;
pub mod rendezvous;
pub mod server;
pub mod session;
pub mod shard;
pub mod vehicles;
pub mod view;
pub mod world;

pub const VERSION: &str = "PRAETOR-NET/1";
/// The game protocol this core speaks and reports to the master
/// registry (version 9 with game servers from 0.10.0; the name is kept for callers).
pub const PROTOCOL8_VERSION: u16 = game_protocol::PROTOCOL_VERSION;

/// Returns true when an IP can be published as a public server address.
/// Loopback, private, link-local, CGNAT, multicast, broadcast, and reserved
/// ranges are rejected. Documentation ranges are accepted so examples and
/// tests can use them.
pub fn is_public_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || octets[0] >= 240
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let segments = v6.segments();
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80)
        }
    }
}
