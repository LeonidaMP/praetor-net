//! Companion voice room state: presence and WebRTC signaling inboxes.
//!
//! The companion is a separate browser client. It never reads the game
//! process, so this state is independent from the game world. Audio travels
//! peer to peer over WebRTC; this server only carries small signals.

use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// A full mesh of eight peers is the safe browser limit for this room.
pub const MAX_VOICE_PEERS: usize = 8;
/// A closed tab stops polling; drop it after this long.
pub const VOICE_TTL_MS: u64 = 25_000;
const MAX_SIGNALS_PER_PEER: usize = 64;
const MAX_SIGNAL_BYTES: usize = 32 * 1024;
const MAX_NAME_CHARS: usize = 48;
const DEFAULT_STUN_URLS: &str = "stun:stun.l.google.com:19302";

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VoicePeer {
    pub conn_id: String,
    pub name: String,
    pub muted: bool,
    pub joined_at: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoiceSignal {
    pub id: u64,
    pub from: String,
    pub from_name: String,
    pub kind: String,
    pub data: Value,
    #[serde(skip)]
    queued_at: u64,
}

#[derive(Clone, Debug)]
pub struct JoinOutcome {
    pub peers: Vec<VoicePeer>,
    pub after: u64,
}

#[derive(Clone, Debug)]
pub struct PollOutcome {
    pub peers: Vec<VoicePeer>,
    pub signals: Vec<VoiceSignal>,
    pub after: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoiceError {
    Invalid,
    NotFound,
    AlreadyJoined,
    Full,
    TooLarge,
}

struct Peer {
    account_id: u64,
    name: String,
    muted: bool,
    joined_at: u64,
    last_seen: u64,
    inbox: Vec<VoiceSignal>,
}

impl Peer {
    fn view(&self, conn_id: &str) -> VoicePeer {
        VoicePeer {
            conn_id: conn_id.to_string(),
            name: self.name.clone(),
            muted: self.muted,
            joined_at: self.joined_at,
        }
    }
}

pub struct VoiceRoom {
    peers: HashMap<String, Peer>,
    next_signal_id: u64,
}

impl Default for VoiceRoom {
    fn default() -> Self {
        Self::new()
    }
}

impl VoiceRoom {
    pub fn new() -> Self {
        Self {
            peers: HashMap::new(),
            next_signal_id: 1,
        }
    }

    pub fn prune(&mut self, now: u64) {
        self.peers
            .retain(|_, peer| now.saturating_sub(peer.last_seen) <= VOICE_TTL_MS);
        for peer in self.peers.values_mut() {
            peer.inbox
                .retain(|signal| now.saturating_sub(signal.queued_at) <= VOICE_TTL_MS);
        }
    }

    fn views(&self) -> Vec<VoicePeer> {
        let mut peers: Vec<VoicePeer> = self
            .peers
            .iter()
            .map(|(conn_id, peer)| peer.view(conn_id))
            .collect();
        peers.sort_by(|left, right| {
            left.joined_at
                .cmp(&right.joined_at)
                .then_with(|| left.conn_id.cmp(&right.conn_id))
        });
        peers
    }

    pub fn join(
        &mut self,
        conn_id: &str,
        account_id: u64,
        raw_name: &str,
        muted: bool,
        now: u64,
    ) -> Result<JoinOutcome, VoiceError> {
        if !valid_conn_id(conn_id) {
            return Err(VoiceError::Invalid);
        }
        self.prune(now);
        if let Some(peer) = self.peers.get_mut(conn_id) {
            if peer.account_id != account_id {
                return Err(VoiceError::Invalid);
            }
            peer.last_seen = now;
            let after = self.next_signal_id.saturating_sub(1);
            return Ok(JoinOutcome {
                peers: self.views(),
                after,
            });
        }
        if self
            .peers
            .values()
            .any(|peer| peer.account_id == account_id)
        {
            return Err(VoiceError::AlreadyJoined);
        }
        if self.peers.len() >= MAX_VOICE_PEERS {
            return Err(VoiceError::Full);
        }
        let name = clean_name(raw_name).ok_or(VoiceError::Invalid)?;
        self.peers.insert(
            conn_id.to_string(),
            Peer {
                account_id,
                name,
                muted,
                joined_at: now,
                last_seen: now,
                inbox: Vec::new(),
            },
        );
        let after = self.next_signal_id.saturating_sub(1);
        Ok(JoinOutcome {
            peers: self.views(),
            after,
        })
    }

    pub fn poll(
        &mut self,
        conn_id: &str,
        account_id: u64,
        after: u64,
        now: u64,
    ) -> Result<PollOutcome, VoiceError> {
        self.prune(now);
        let (signals, cursor) = {
            let peer = self.peers.get_mut(conn_id).ok_or(VoiceError::NotFound)?;
            if peer.account_id != account_id {
                return Err(VoiceError::NotFound);
            }
            peer.last_seen = now;
            let mut signals: Vec<VoiceSignal> = peer
                .inbox
                .iter()
                .filter(|signal| signal.id > after)
                .cloned()
                .collect();
            signals.sort_by_key(|signal| signal.id);
            let cursor = signals.last().map(|signal| signal.id).unwrap_or(after);
            (signals, cursor)
        };
        Ok(PollOutcome {
            peers: self.views(),
            signals,
            after: cursor,
        })
    }

    pub fn set_muted(
        &mut self,
        conn_id: &str,
        account_id: u64,
        muted: bool,
        now: u64,
    ) -> Result<(), VoiceError> {
        self.prune(now);
        let Some(peer) = self.peers.get_mut(conn_id) else {
            return Err(VoiceError::NotFound);
        };
        if peer.account_id != account_id {
            return Err(VoiceError::NotFound);
        }
        peer.muted = muted;
        peer.last_seen = now;
        Ok(())
    }

    pub fn leave(&mut self, conn_id: &str, account_id: u64) -> bool {
        let owned = self
            .peers
            .get(conn_id)
            .map(|peer| peer.account_id == account_id)
            .unwrap_or(false);
        if owned {
            self.peers.remove(conn_id).is_some()
        } else {
            false
        }
    }

    pub fn signal(
        &mut self,
        conn_id: &str,
        account_id: u64,
        to: &str,
        kind: &str,
        data: Value,
        now: u64,
    ) -> Result<u64, VoiceError> {
        if !matches!(kind, "offer" | "answer" | "ice") || to == conn_id || !data.is_object() {
            return Err(VoiceError::Invalid);
        }
        match kind {
            "offer" | "answer" => {
                if data
                    .get("sdp")
                    .and_then(Value::as_str)
                    .map(|sdp| sdp.trim().is_empty())
                    .unwrap_or(true)
                {
                    return Err(VoiceError::Invalid);
                }
            }
            "ice" => {
                if !data.get("candidate").map(Value::is_object).unwrap_or(false) {
                    return Err(VoiceError::Invalid);
                }
            }
            _ => return Err(VoiceError::Invalid),
        }
        let size = serde_json::to_vec(&data)
            .map_err(|_| VoiceError::Invalid)?
            .len();
        if size > MAX_SIGNAL_BYTES {
            return Err(VoiceError::TooLarge);
        }
        self.prune(now);
        let (from_name, id) = {
            let Some(source) = self.peers.get_mut(conn_id) else {
                return Err(VoiceError::NotFound);
            };
            if source.account_id != account_id {
                return Err(VoiceError::NotFound);
            }
            source.last_seen = now;
            let id = self.next_signal_id;
            self.next_signal_id = self.next_signal_id.wrapping_add(1).max(1);
            (source.name.clone(), id)
        };
        let Some(target) = self.peers.get_mut(to) else {
            return Err(VoiceError::NotFound);
        };
        if target.inbox.len() >= MAX_SIGNALS_PER_PEER {
            target.inbox.remove(0);
        }
        target.inbox.push(VoiceSignal {
            id,
            from: conn_id.to_string(),
            from_name,
            kind: kind.to_string(),
            data,
            queued_at: now,
        });
        Ok(id)
    }
}

pub fn valid_conn_id(conn_id: &str) -> bool {
    (8..=64).contains(&conn_id.len())
        && conn_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn clean_name(name: &str) -> Option<String> {
    let cleaned: String = name
        .trim()
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    if cleaned.trim().is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// ICE servers for the browser. Public STUN works for most home networks.
/// Set LEONIDAMP_TURN_URL, LEONIDAMP_TURN_USERNAME and LEONIDAMP_TURN_CREDENTIAL
/// on the server for a TURN relay when both peers sit behind strict NATs.
pub fn ice_servers() -> Vec<Value> {
    let mut servers = Vec::new();
    let stun = std::env::var("LEONIDAMP_STUN_URLS")
        .unwrap_or_else(|_| DEFAULT_STUN_URLS.to_string());
    let urls: Vec<String> = stun
        .split(',')
        .map(str::trim)
        .filter(|url| url.starts_with("stun:") || url.starts_with("stuns:"))
        .map(str::to_string)
        .collect();
    if !urls.is_empty() {
        servers.push(json!({ "urls": urls }));
    }
    let turn = std::env::var("LEONIDAMP_TURN_URL").ok();
    let username = std::env::var("LEONIDAMP_TURN_USERNAME").ok();
    let credential = std::env::var("LEONIDAMP_TURN_CREDENTIAL").ok();
    if let (Some(turn), Some(username), Some(credential)) = (turn, username, credential) {
        let urls: Vec<String> = turn
            .split(',')
            .map(str::trim)
            .filter(|url| url.starts_with("turn:") || url.starts_with("turns:"))
            .map(str::to_string)
            .collect();
        if !urls.is_empty() && !username.is_empty() && !credential.is_empty() {
            servers.push(json!({
                "urls": urls,
                "username": username,
                "credential": credential,
            }));
        }
    }
    servers
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voice_join_enforces_one_tab_per_account_and_the_room_cap() {
        let mut room = VoiceRoom::new();
        let joined = room.join("conn-0001", 1, "Alpha", false, 1_000).unwrap();
        assert_eq!(joined.peers.len(), 1);
        assert_eq!(
            room.join("conn-0002", 1, "Alpha", false, 1_000).err(),
            Some(VoiceError::AlreadyJoined)
        );
        assert!(room.join("conn-0001", 1, "Alpha", true, 1_000).is_ok());
        for index in 2..=MAX_VOICE_PEERS as u64 {
            let conn = format!("conn-{index:04}");
            room.join(&conn, index, &format!("Player {index}"), false, 1_000)
                .unwrap();
        }
        assert_eq!(
            room.join("conn-extra", 99, "Extra", false, 1_000).err(),
            Some(VoiceError::Full)
        );
        assert!(room.leave("conn-0001", 1));
        assert!(!room.leave("conn-0001", 1));
        let joined = room.join("conn-extra", 99, "Extra", false, 1_000).unwrap();
        assert_eq!(joined.peers.len(), MAX_VOICE_PEERS);
        assert!(room.join("bad id", 7, "Bad", false, 1_000).is_err());
    }

    #[test]
    fn voice_signals_are_private_and_advance_the_cursor() {
        let mut room = VoiceRoom::new();
        let first = room.join("conn-aaaa", 1, "Alpha", false, 1_000).unwrap();
        let second = room.join("conn-bbbb", 2, "Bravo", false, 1_000).unwrap();
        assert_eq!(first.after, 0);
        assert_eq!(second.after, 0);
        let signal_id = room
            .signal(
                "conn-aaaa",
                1,
                "conn-bbbb",
                "offer",
                json!({"type": "offer", "sdp": "v=0"}),
                1_100,
            )
            .unwrap();
        assert_eq!(signal_id, 1);
        let polled = room.poll("conn-bbbb", 2, 0, 1_200).unwrap();
        assert_eq!(polled.signals.len(), 1);
        assert_eq!(polled.signals[0].from, "conn-aaaa");
        assert_eq!(polled.signals[0].from_name, "Alpha");
        assert_eq!(polled.after, 1);
        assert!(room.poll("conn-bbbb", 2, 1, 1_200).unwrap().signals.is_empty());
        assert!(room.poll("conn-aaaa", 1, 0, 1_200).unwrap().signals.is_empty());
        assert_eq!(
            room.poll("conn-bbbb", 1, 0, 1_200).err(),
            Some(VoiceError::NotFound)
        );
        assert_eq!(
            room.signal(
                "conn-aaaa",
                1,
                "conn-bbbb",
                "offer",
                json!({"sdp": ""}),
                1_300
            )
            .err(),
            Some(VoiceError::Invalid)
        );
        assert_eq!(
            room.signal(
                "conn-aaaa",
                1,
                "conn-bbbb",
                "ice",
                json!({"candidate": {"candidate": "candidate:1"}}),
                1_300
            )
            .unwrap(),
            2
        );
        let too_big = json!({"candidate": {"candidate": "x".repeat(MAX_SIGNAL_BYTES)}});
        assert_eq!(
            room.signal("conn-aaaa", 1, "conn-bbbb", "ice", too_big, 1_300)
                .err(),
            Some(VoiceError::TooLarge)
        );
    }

    #[test]
    fn voice_peers_and_signals_expire() {
        let mut room = VoiceRoom::new();
        room.join("conn-aaaa", 1, "Alpha", false, 1_000).unwrap();
        assert!(room.poll("conn-aaaa", 1, 0, 1_000 + VOICE_TTL_MS).is_ok());
        assert_eq!(
            room.poll("conn-aaaa", 1, 0, 1_000 + 2 * VOICE_TTL_MS + 1)
                .err(),
            Some(VoiceError::NotFound)
        );
        let joined = room.join("conn-aaaa", 1, "Alpha", false, 1_000).unwrap();
        assert_eq!(joined.peers.len(), 1);
    }
}
