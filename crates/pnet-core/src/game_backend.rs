//! Transport hook for a full authoritative game core.
//!
//! The default `pnet-server` game path carries a small built-in world. A
//! production shard can instead provide a `GameBackend`: the transport keeps
//! its handshake, reliable channel, congestion control and fragmentation, and
//! the backend owns the game rules, accounts, snapshots and moderation.
//!
//! Messages are opaque protocol-8 bincode bytes. That keeps this crate free of
//! a dependency on the game server and lets both sides use their existing
//! types.

use std::sync::Arc;

use crate::proto10::StateFrame;

/// One reliable or unreliable application message.
#[derive(Clone, Debug)]
pub struct AppFrame {
    /// `None` broadcasts to every joined player; `Some(id)` sends to one
    /// authoritative player id.
    pub target: Option<u64>,
    /// A bincode `ServerMessage` body, without the `KIND_APP8` prefix.
    pub data: Vec<u8>,
    pub reliable: bool,
    /// Send the frame, then stop snapshots for that session. Used for a Kick.
    pub close: bool,
}

impl AppFrame {
    pub fn broadcast(data: Vec<u8>, reliable: bool) -> Self {
        Self {
            target: None,
            data,
            reliable,
            close: false,
        }
    }

    pub fn to(target: u64, data: Vec<u8>, reliable: bool) -> Self {
        Self {
            target: Some(target),
            data,
            reliable,
            close: false,
        }
    }

    pub fn kick(target: u64, data: Vec<u8>) -> Self {
        Self {
            target: Some(target),
            data,
            reliable: true,
            close: true,
        }
    }
}

/// Result of admitting one session.
#[derive(Clone, Debug)]
pub struct JoinTicket {
    pub player_id: u64,
    /// The authoritative name. Accounts may resolve a different name from the
    /// one the client asked for.
    pub name: String,
    /// A bincode `ServerMessage::Welcome` body.
    pub welcome: Vec<u8>,
    pub frames: Vec<AppFrame>,
}

/// The game rules behind the transport. Every method is `&self` so snapshot
/// threads can call it; an implementation uses its own lock.
pub trait GameBackend: Send + Sync {
    fn join(&self, slot: u32, name: &str, token: &str) -> Result<JoinTicket, String>;
    fn leave(&self, player_id: u64) -> Vec<AppFrame>;
    /// Handles a decoded protocol-8 client message (Player, Vehicle, Event,
    /// voice or NPC data).
    fn message(&self, player_id: u64, data: &[u8]) -> Vec<AppFrame>;
    /// Rebuilds a Welcome for a client that retries Hello.
    fn welcome(&self, player_id: u64) -> Option<Vec<u8>>;
    /// A bincode `ServerMessage::Snapshot` for one player.
    fn snapshot(&self, player_id: u64) -> Option<Vec<u8>>;
    /// The whole world for one snapshot pass, for protocol 10 sessions. Called
    /// once per pass on the packet loop, never from a snapshot worker: copy the
    /// state under the lock, release it, then call `StateFrame::build`.
    ///
    /// `None` keeps protocol 10 sessions on `snapshot()` and `periodic()`.
    fn snapshot_frame(&self) -> Option<Arc<StateFrame>> {
        None
    }
    /// Called once per server tick. Returns events and kicks.
    fn tick(&self) -> Vec<AppFrame>;
    /// Called at 10 Hz. Used for NPC snapshots and other extra channels. A
    /// protocol 10 session does not get the `NpcSnapshot` messages from here:
    /// its state frames carry the NPCs.
    fn periodic(&self) -> Vec<AppFrame>;

    /// A short label for status output.
    fn label(&self) -> &'static str {
        "game"
    }
}
