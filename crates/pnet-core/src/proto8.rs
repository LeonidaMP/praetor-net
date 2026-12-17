//! Game protocol v8 compatibility layer.
//!
//! The wire types live in `game_protocol.rs` in this crate. This module maps
//! the internal world to that schema and back. It is transport agnostic: it
//! only needs serde and bincode.

pub use crate::game_protocol::*;

use bincode::Options;

use crate::proto::Input;
use crate::world::PlayerView;

/// A reliable frame body is at most 900 bytes. Leave 20 bytes for the kind,
/// message id and ack so a busy server's Welcome still fits one datagram.
pub const MAX_WELCOME_BODY: usize = 880;
/// The Welcome peer list is capped; snapshots carry the rest.
pub const MAX_WELCOME_PEERS: usize = 64;

/// The game protocol uses x/y as the ground plane and z as height. The compact
/// world uses x/z as the ground plane and y as height. Convert only here.
pub fn to_game_position(pos: [f32; 3]) -> Vec3 {
    Vec3::new(pos[0], pos[2], pos[1])
}

pub fn from_game_position(pos: Vec3) -> [f32; 3] {
    [pos.x, pos.z, pos.y]
}

pub fn hello(name: &str) -> Vec<u8> {
    hello_with_token(name, "")
}

/// Protocol-8 Hello with the account session token from the launcher.
/// Servers with accounts reject an empty or expired token.
pub fn hello_with_token(name: &str, token: &str) -> Vec<u8> {
    hello_with_version(PROTOCOL_VERSION, name, token)
}

/// The Hello layout is the same in every version, so a server can always read
/// the version and refuse it with a clear reason.
pub fn hello_with_version(version: u16, name: &str, token: &str) -> Vec<u8> {
    bincode::serialize(&ClientMessage::Hello {
        version,
        name: name.to_string(),
        token: token.to_string(),
    })
    .expect("bincode of Hello cannot fail")
}

pub fn welcome(player_id: u64, tick_hz: u16, snapshot_hz: u16, server_name: &str) -> Vec<u8> {
    welcome_with_peers(
        player_id,
        tick_hz,
        snapshot_hz,
        server_name,
        Vec::new(),
        WorldSnapshot::default(),
    )
}

pub fn welcome_with_peers(
    player_id: u64,
    tick_hz: u16,
    snapshot_hz: u16,
    server_name: &str,
    mut peers: Vec<PlayerProfile>,
    world: WorldSnapshot,
) -> Vec<u8> {
    // The peer roster is a convenience: snapshots carry every visible name.
    // Drop the oldest entries until the whole Welcome fits one reliable frame.
    // Without this, the 100th player joining a busy server makes the Welcome
    // exceed MAX_RELIABLE_BODY and the server can never welcome them.
    peers.truncate(MAX_WELCOME_PEERS);
    let server_name: String = server_name.chars().take(64).collect();
    loop {
        let bytes = bincode::serialize(&ServerMessage::Welcome {
            player_id,
            tick_hz,
            snapshot_hz,
            server_name: server_name.clone(),
            admin: false,
            peers: peers.clone(),
            vehicles: Vec::new(),
            world: world.clone(),
        })
        .expect("bincode of Welcome cannot fail");
        if bytes.len() <= MAX_WELCOME_BODY || peers.is_empty() {
            return bytes;
        }
        peers.pop();
    }
}

pub fn player_input(input: &Input) -> Vec<u8> {
    bincode::serialize(&ClientMessage::Player(PlayerInput {
        seq: input.seq,
        position: to_game_position([input.x, input.y, input.z]),
        velocity: Vec3::default(),
        yaw: input.yaw,
        pitch: input.pitch,
        health: 100.0,
        armor: 0.0,
        weapon: 0,
        flags: input.flags,
        vehicle_id: 0,
        seat: 0,
        character_hash: 0,
        model: 0,
    }))
    .expect("bincode of Player cannot fail")
}

/// Build a game-protocol snapshot. The receiver is included first so the
/// client can verify its own authoritative position against its local echo.
pub fn snapshot(
    tick: u64,
    server_ms: u64,
    now_ms: u64,
    world: WorldSnapshot,
    me: &PlayerView,
    nearby: &[&PlayerView],
    vehicles: &[VehicleSnapshot],
) -> Vec<u8> {
    let mut players = Vec::with_capacity(nearby.len() + 1);
    players.push(player_snapshot(me, now_ms));
    for view in nearby {
        if view.slot != me.slot {
            players.push(player_snapshot(view, now_ms));
        }
    }
    let message = ServerMessage::Snapshot(ServerSnapshot {
        tick,
        server_time_ms: server_ms,
        players,
        vehicles: vehicles.to_vec(),
        world,
    });
    bincode::serialize(&message).expect("bincode of Snapshot cannot fail")
}

fn player_snapshot(view: &PlayerView, now_ms: u64) -> PlayerSnapshot {
    PlayerSnapshot {
        id: view.slot as u64 + 1,
        name: view.name.clone(),
        position: to_game_position(view.pos),
        velocity: to_game_position(view.vel),
        yaw: view.yaw,
        pitch: view.pitch,
        health: view.health,
        armor: view.armor,
        weapon: view.weapon,
        flags: view.flags,
        vehicle_id: view.vehicle_id,
        seat: view.seat,
        seq: view.input_seq,
        age_ms: view.age_ms(now_ms).min(u16::MAX as u32) as u16,
        character_hash: view.character_hash,
        model: view.model,
        level: 1,
        xp: 0,
    }
}

pub fn decode_client(data: &[u8]) -> Option<ClientMessage> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        // Match the fragment reassembly cap: a legitimate NPC/voice message
        // can exceed one datagram, but no allocation may be unbounded.
        .with_limit(75_000)
        .deserialize(data)
        .ok()
}

pub fn decode_server(data: &[u8]) -> Option<ServerMessage> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .with_limit(75_000)
        .deserialize(data)
        .ok()
}

/// Decode a game-protocol Player message into the internal x/y-height form.
pub fn input_from_player(player: &PlayerInput) -> Input {
    Input {
        seq: player.seq,
        x: player.position.x,
        y: player.position.z,
        z: player.position.y,
        yaw: player.yaw,
        pitch: player.pitch,
        flags: player.flags,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(slot: u32, name: &str) -> PlayerView {
        PlayerView {
            slot,
            name: name.into(),
            pos: [1.0, 2.0, 3.0],
            vel: [0.0; 3],
            yaw: 0.0,
            pitch: 0.0,
            health: 100.0,
            armor: 0.0,
            weapon: 0,
            flags: 1,
            input_seq: 7,
            last_input_ms: 0,
            vehicle_id: 0,
            seat: 0,
            character_hash: 0,
            model: 0,
        }
    }

    #[test]
    fn hello_matches_the_shared_protocol_type() {
        let bytes = hello("V");
        match decode_client(&bytes).unwrap() {
            ClientMessage::Hello {
                version,
                name,
                token,
                ..
            } => {
                assert_eq!(version, PROTOCOL_VERSION);
                assert_eq!(name, "V");
                assert!(token.is_empty());
            }
            _ => panic!("expected Hello"),
        }
    }

    #[test]
    fn hello_carries_the_account_session_token() {
        let bytes = hello_with_token("V", "abc123");
        match decode_client(&bytes).unwrap() {
            ClientMessage::Hello { name, token, .. } => {
                assert_eq!(name, "V");
                assert_eq!(token, "abc123");
            }
            _ => panic!("expected Hello"),
        }
    }

    #[test]
    fn player_input_decodes_as_protocol_8() {
        let flags = 512 | FLAG_CROUCHING | FLAG_DODGING | FLAG_AIMING;
        let input = Input {
            seq: 5,
            x: 1.0,
            y: 2.0,
            z: 3.0,
            yaw: 0.5,
            pitch: 0.25,
            flags,
        };
        match decode_client(&player_input(&input)).unwrap() {
            ClientMessage::Player(player) => {
                assert_eq!(player.seq, 5);
                // The game protocol is x/y ground and z up; the internal form is x/z ground.
                assert_eq!(player.position.x, 1.0);
                assert_eq!(player.position.y, 3.0);
                assert_eq!(player.position.z, 2.0);
                assert_eq!(player.flags, flags);
                assert_eq!(player.pitch, 0.25);
                let back = input_from_player(&player);
                assert_eq!((back.x, back.y, back.z), (1.0, 2.0, 3.0));
                assert_eq!(back.flags, flags);
                assert_eq!(back.pitch, 0.25);
            }
            _ => panic!("expected Player"),
        }
    }

    #[test]
    fn busy_welcome_fits_one_reliable_frame() {
        let peers: Vec<PlayerProfile> = (0..200)
            .map(|i| PlayerProfile {
                id: i + 2,
                name: format!("player-{i}"),
                admin: false,
                balance: 0,
                level: 1,
                xp: 0,
                character_hash: 0,
                model: 0,
            })
            .collect();
        let bytes = welcome_with_peers(1, 30, 20, "Praetor Net", peers, WorldSnapshot::default());
        assert!(
            bytes.len() <= MAX_WELCOME_BODY,
            "welcome is {} bytes",
            bytes.len()
        );
        match decode_server(&bytes).unwrap() {
            ServerMessage::Welcome { peers, .. } => assert!(peers.len() < 200),
            _ => panic!("expected Welcome"),
        }
    }

    #[test]
    fn snapshot_decodes_as_protocol_8_and_contains_self() {
        let me = view(1, "V");
        let other = view(2, "Jackie");
        let bytes = snapshot(
            4,
            5,
            1005,
            WorldSnapshot::default(),
            &me,
            &[&me, &other],
            &[],
        );
        match bincode::deserialize::<ServerMessage>(&bytes).unwrap() {
            ServerMessage::Snapshot(snap) => {
                assert_eq!(snap.players.len(), 2);
                assert_eq!(snap.players[0].id, 2);
                assert_eq!(snap.players[0].name, "V");
                assert_eq!(snap.players[1].name, "Jackie");
            }
            _ => panic!("expected Snapshot"),
        }
    }
}
