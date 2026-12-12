//! PRAETOR NET/1 — an encrypted, datagram-native game networking stack.
//!
//! pnet provides a raw UDP transport, a hybrid post-quantum handshake, a
//! reliable control channel, an authoritative world and a parallel snapshot
//! pipeline. The optional `game_protocol` module defines a versioned
//! open-world game schema that a game adapter can use.
//!
//! The stack is standalone: it does not contain a game client, launcher, mod
//! or game server.

pub mod cells;
pub mod client;
pub mod crypto;
pub mod flow;
pub mod game_backend;
pub mod game_protocol;
pub mod handoff;
pub mod handoff_transport;
pub mod interest;
pub mod join;
pub mod metrics;
pub mod npcs;
pub mod packet;
pub mod proto;
pub mod proto8;
pub mod rendezvous;
pub mod server;
pub mod session;
pub mod shard;
pub mod vehicles;
pub mod view;
pub mod world;

pub const VERSION: &str = "PRAETOR-NET/1";
pub const PROTOCOL8_VERSION: u16 = 8;
