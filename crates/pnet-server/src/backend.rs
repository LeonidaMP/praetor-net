//! Game rules behind the Praetor transport.
//!
//! This is deliberately thin. The accounts, character store, moderation,
//! anti-cheat, vehicles, NPCs and snapshots are the same `Core` used by the
//! legacy GNS listener. Praetor only moves the encoded messages.

use std::sync::Arc;

use parking_lot::Mutex;
use pnet_core::game_backend::{AppFrame, GameBackend, JoinTicket};
use tracing::{info, warn};

use crate::auth::{Identity, SessionCache};
use crate::mods::ModManifest;
use crate::protocol::{
    ClientEvent, ClientMessage, ServerMessage, WorldEvent, DEFAULT_VOICE_RANGE_METRES,
};
use crate::state::{now_ms, Core};

const MAX_WELCOME_BODY: usize = 880;

/// The full game core, shared with the admin and account HTTP API.
pub struct PraetorBackend {
    core: Arc<Mutex<Core>>,
    sessions: Option<Arc<Mutex<SessionCache>>>,
    mod_welcome: Vec<String>,
    voice_range: f32,
    last_save_ms: Mutex<u64>,
}

impl PraetorBackend {
    pub fn new(
        core: Arc<Mutex<Core>>,
        sessions: Option<Arc<Mutex<SessionCache>>>,
        mods: &[ModManifest],
        voice_range: f32,
    ) -> Self {
        Self {
            core,
            sessions,
            mod_welcome: mods
                .iter()
                .filter_map(|manifest| manifest.welcome.clone())
                .collect(),
            voice_range: if voice_range.is_finite() {
                voice_range.clamp(0.0, 500.0)
            } else {
                DEFAULT_VOICE_RANGE_METRES
            },
            last_save_ms: Mutex::new(now_ms()),
        }
    }

    /// Save online characters and progression before the process exits.
    pub fn shutdown(&self) {
        let mut core = self.core.lock();
        if let Err(error) = core.save_progression() {
            warn!("progression save failed at shutdown: {error}");
        }
        core.save_characters();
        core.shutdown_character_store();
        info!("character store drained for shutdown");
    }

    fn account(&self, token: &str) -> Result<Option<Identity>, String> {
        let Some(cache) = &self.sessions else {
            return Ok(None);
        };
        if token.trim().is_empty() {
            return Err("sign in to a game account".into());
        }
        cache
            .lock()
            .verify(token)
            .map(Some)
            .map_err(|error| error.message())
    }
}

impl GameBackend for PraetorBackend {
    fn join(&self, _slot: u32, name: &str, token: &str) -> Result<JoinTicket, String> {
        let account = self.account(token)?;
        let mut core = self.core.lock();
        let (player_id, profile) = core
            .join_account(name, account.as_ref())
            .map_err(|error| error.to_string())?;
        let welcome = core
            .welcome(player_id)
            .and_then(fit_welcome)
            .ok_or_else(|| "could not build Welcome".to_string())?;
        let mut frames = Vec::new();
        for text in &self.mod_welcome {
            if let Some(data) = encode(ServerMessage::Event(WorldEvent::Announcement {
                text: text.clone(),
            })) {
                frames.push(AppFrame::to(player_id, data, true));
            }
        }
        frames.extend(drain_events(&mut core));
        info!(player = player_id, "player joined as {}", profile.name);
        Ok(JoinTicket {
            player_id,
            name: profile.name,
            welcome,
            frames,
        })
    }

    fn leave(&self, player_id: u64) -> Vec<AppFrame> {
        let mut core = self.core.lock();
        core.leave(player_id);
        drain_events(&mut core)
    }

    fn message(&self, player_id: u64, data: &[u8]) -> Vec<AppFrame> {
        let Ok(message) = bincode::deserialize::<ClientMessage>(data) else {
            return Vec::new();
        };
        let mut core = self.core.lock();
        let mut frames = Vec::new();
        match message {
            ClientMessage::Player(input) => {
                core.apply_player_input(player_id, input);
            }
            ClientMessage::Vehicle(input) => {
                core.apply_vehicle_input(player_id, input);
            }
            ClientMessage::Event(event) => {
                if let ClientEvent::Ping { client_time_ms } = event {
                    frames.push(AppFrame::to(
                        player_id,
                        encode(ServerMessage::Pong {
                            client_time_ms,
                            server_time_ms: now_ms(),
                        })
                        .unwrap_or_default(),
                        true,
                    ));
                } else {
                    let outcome = core.client_event(player_id, event);
                    for event in outcome.reply {
                        if let Some(data) = encode(ServerMessage::Event(event)) {
                            frames.push(AppFrame::to(player_id, data, true));
                        }
                    }
                    for event in outcome.broadcast {
                        if let Some(data) = encode(ServerMessage::Event(event)) {
                            frames.push(AppFrame::broadcast(data, true));
                        }
                    }
                }
            }
            ClientMessage::NpcClaim(claims) => {
                if !claims.is_empty() && claims.len() <= 256 {
                    let replies = core.npc_claim_at(player_id, &claims, now_ms());
                    if let Some(data) = encode(ServerMessage::NpcClaimed(replies)) {
                        frames.push(AppFrame::to(player_id, data, true));
                    }
                }
            }
            ClientMessage::NpcStates(batch) => {
                if batch.states.len() <= 512 {
                    core.npc_states_at(player_id, &batch, now_ms());
                }
            }
            ClientMessage::NpcGone { ids } => {
                if let Some(event) = core.npc_gone(player_id, &ids) {
                    if let Some(data) = encode(ServerMessage::Event(event)) {
                        frames.push(AppFrame::broadcast(data, true));
                    }
                }
            }
            ClientMessage::VoicePacket { sequence, opus } => {
                if !opus.is_empty() && opus.len() <= crate::protocol::VOICE_MAX_PACKET_BYTES {
                    let targets = core.voice_targets(player_id, self.voice_range);
                    if let Some(data) = encode(ServerMessage::VoicePacket {
                        player_id,
                        sequence,
                        opus,
                    }) {
                        for target in targets {
                            frames.push(AppFrame::to(target, data.clone(), false));
                        }
                    }
                }
            }
            ClientMessage::Hello { .. } | ClientMessage::VoicePcm { .. } => {}
        }
        frames.extend(drain_events(&mut core));
        frames
    }

    fn welcome(&self, player_id: u64) -> Option<Vec<u8>> {
        self.core.lock().welcome(player_id).and_then(fit_welcome)
    }

    fn snapshot(&self, player_id: u64) -> Option<Vec<u8>> {
        let core = self.core.lock();
        encode(ServerMessage::Snapshot(core.snapshot_for(player_id)?))
    }

    fn tick(&self) -> Vec<AppFrame> {
        let mut core = self.core.lock();
        core.tick();
        let mut frames = drain_events(&mut core);
        for (player_id, reason) in core.take_kicks() {
            if let Some(data) = encode(ServerMessage::Kick {
                reason: reason.chars().take(200).collect(),
            }) {
                frames.push(AppFrame::kick(player_id, data));
            }
            core.leave(player_id);
        }
        let now = now_ms();
        let mut last = self.last_save_ms.lock();
        if now.saturating_sub(*last) >= 30_000 {
            *last = now;
            if let Err(error) = core.save_progression() {
                warn!("progression save failed: {error}");
            }
            core.save_characters();
        }
        frames
    }

    fn periodic(&self) -> Vec<AppFrame> {
        let core = self.core.lock();
        let now = now_ms();
        let mut frames = Vec::new();
        for player in core.players_view() {
            let Some(batch) = core.npc_snapshot_for(player.id, now) else {
                continue;
            };
            if batch.npcs.is_empty() {
                continue;
            }
            if let Some(data) = encode(ServerMessage::NpcSnapshot(batch)) {
                frames.push(AppFrame::to(player.id, data, false));
            }
        }
        frames
    }

    fn label(&self) -> &'static str {
        "game"
    }
}

fn encode(message: ServerMessage) -> Option<Vec<u8>> {
    bincode::serialize(&message).ok()
}

/// Keep Welcome to one Praetor reliable frame. Snapshots carry the full player
/// and vehicle view, so old entries are safe to drop from this convenience list.
fn fit_welcome(message: ServerMessage) -> Option<Vec<u8>> {
    let mut message = message;
    loop {
        let bytes = bincode::serialize(&message).ok()?;
        if bytes.len() <= MAX_WELCOME_BODY {
            return Some(bytes);
        }
        match &mut message {
            ServerMessage::Welcome {
                peers, vehicles, ..
            } => {
                if peers.pop().is_none() && vehicles.pop().is_none() {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{SessionCache, SessionInfo};
    use crate::protocol::{
        ClientEvent, ClientMessage, NpcClaim, NpcState, NpcStateBatch, PlayerInput, ServerMessage,
        Vec3, WorldEvent, NPC_KIND_PED, NPC_OK,
    };
    use pnet_core::game_backend::GameBackend;

    fn backend() -> PraetorBackend {
        let core = Arc::new(Mutex::new(Core::new("Test", 0)));
        PraetorBackend::new(core, None, &[], 60.0)
    }

    #[test]
    fn join_chat_snapshot_and_kick_stay_on_the_core() {
        let backend = backend();
        let ticket = backend.join(0, "Alice", "").expect("join");
        assert_eq!(ticket.player_id, 1);
        let welcome: ServerMessage = bincode::deserialize(&ticket.welcome).expect("welcome");
        match welcome {
            ServerMessage::Welcome { player_id, .. } => assert_eq!(player_id, 1),
            _ => panic!("expected Welcome"),
        }

        let input = ClientMessage::Player(PlayerInput {
            seq: 1,
            position: Vec3::new(10.0, 20.0, 0.0),
            velocity: Vec3::default(),
            yaw: 0.0,
            pitch: 0.0,
            health: 100.0,
            armor: 0.0,
            weapon: 0,
            flags: 1,
            vehicle_id: 0,
            seat: 0,
            character_hash: 7,
            model: 9,
        });
        backend.message(1, &bincode::serialize(&input).unwrap());
        let snapshot: ServerMessage =
            bincode::deserialize(&backend.snapshot(1).expect("snapshot")).expect("snapshot decode");
        match snapshot {
            ServerMessage::Snapshot(snapshot) => {
                let me = snapshot.players.iter().find(|p| p.id == 1).expect("self");
                assert_eq!((me.position.x, me.position.y), (10.0, 20.0));
                assert_eq!(me.character_hash, 7);
                assert_eq!(me.model, 9);
            }
            _ => panic!("expected Snapshot"),
        }

        let chat = ClientMessage::Event(ClientEvent::Chat {
            text: "hello".into(),
        });
        let frames = backend.message(1, &bincode::serialize(&chat).unwrap());
        assert!(frames.iter().any(|frame| {
            matches!(
                bincode::deserialize::<ServerMessage>(&frame.data),
                Ok(ServerMessage::Event(WorldEvent::Chat { text, .. })) if text == "hello"
            )
        }));

        backend.core.lock().admin_kick(1);
        let frames = backend.tick();
        assert!(frames.iter().any(|frame| {
            frame.close
                && frame.target == Some(1)
                && matches!(
                    bincode::deserialize::<ServerMessage>(&frame.data),
                    Ok(ServerMessage::Kick { .. })
                )
        }));
    }

    #[test]
    fn accounts_and_mod_welcome_use_the_same_backend() {
        let core = Arc::new(Mutex::new(Core::new("Test", 0)));
        core.lock().enable_test_accounts();
        let mut cache = SessionCache::default();
        let token = "a".repeat(64);
        cache.insert(&SessionInfo {
            account_id: 7,
            token: token.clone(),
            username: "alice".into(),
            display_name: "Alice".into(),
            expires_at_ms: now_ms() + 60_000,
        });
        let mods = vec![ModManifest {
            name: "welcome".into(),
            welcome: Some("Welcome to the test".into()),
            vehicles: Vec::new(),
        }];
        let backend = PraetorBackend::new(core, Some(Arc::new(Mutex::new(cache))), &mods, 60.0);

        assert!(backend.join(0, "Alice", "").is_err());
        let ticket = backend.join(0, "Alice", &token).expect("account join");
        assert_eq!(ticket.player_id, 1);
        assert!(ticket.frames.iter().any(|frame| {
            matches!(
                bincode::deserialize::<ServerMessage>(&frame.data),
                Ok(ServerMessage::Event(WorldEvent::Announcement { text }))
                    if text == "Welcome to the test"
            )
        }));
    }

    #[test]
    fn mod_vehicle_is_in_the_welcome() {
        let core = Arc::new(Mutex::new(Core::new("Test", 0)));
        let mods = vec![ModManifest {
            name: "cars".into(),
            welcome: None,
            vehicles: vec![crate::mods::ModVehicleSpawn {
                model: 0x65a4_6d35_b8a9_cfad,
                x: 1.0,
                y: 2.0,
                z: 0.0,
            }],
        }];
        apply_mod_vehicles(&core, &mods);
        let backend = PraetorBackend::new(core, None, &mods, 60.0);
        let ticket = backend.join(0, "Alice", "").expect("join");
        match bincode::deserialize::<ServerMessage>(&ticket.welcome).expect("welcome") {
            ServerMessage::Welcome { vehicles, .. } => {
                assert_eq!(vehicles.len(), 1);
                assert_eq!(vehicles[0].model, 0x65a4_6d35_b8a9_cfad);
            }
            _ => panic!("expected Welcome"),
        }
    }

    #[test]
    fn two_players_agree_on_shared_npc_state_through_live_backend() {
        let backend = backend();
        let alpha = backend.join(0, "Alpha", "").expect("alpha join");
        let bravo = backend.join(1, "Bravo", "").expect("bravo join");
        assert_eq!(alpha.player_id, 1);
        assert_eq!(bravo.player_id, 2);

        let input = |seq, x| {
            ClientMessage::Player(PlayerInput {
                seq,
                position: Vec3::new(x, 0.0, 0.0),
                velocity: Vec3::default(),
                yaw: 0.0,
                pitch: 0.0,
                health: 100.0,
                armor: 0.0,
                weapon: 0,
                flags: 1,
                vehicle_id: 0,
                seat: 0,
                character_hash: 7,
                model: 9,
            })
        };
        backend.message(
            alpha.player_id,
            &bincode::serialize(&input(1, 10.0)).unwrap(),
        );
        backend.message(
            bravo.player_id,
            &bincode::serialize(&input(1, 11.0)).unwrap(),
        );

        let claim = ClientMessage::NpcClaim(vec![NpcClaim {
            key: 1,
            kind: NPC_KIND_PED,
            model: 0x1234_5678_9abc_def0,
            position: Vec3::new(12.0, 0.0, 0.0),
            yaw: 0.0,
            vehicle_key: 0,
            seat: 0,
        }]);
        let mut npc_id = 0;
        for frame in backend.message(alpha.player_id, &bincode::serialize(&claim).unwrap()) {
            if let Ok(ServerMessage::NpcClaimed(replies)) =
                bincode::deserialize::<ServerMessage>(&frame.data)
            {
                let reply = replies.first().expect("claim reply");
                assert_eq!(reply.key, 1);
                assert_eq!(reply.reason, NPC_OK);
                npc_id = reply.id;
            }
        }
        assert_ne!(npc_id, 0, "Alpha did not receive an accepted NpcClaim");

        let state = NpcState {
            id: npc_id,
            position: Vec3::new(12.5, 0.0, 0.0),
            velocity: Vec3::new(1.0, 0.0, 0.0),
            yaw: 0.25,
            pitch: 0.0,
            flags: 256,
            vehicle: 0,
            seat: 0,
        };
        let update = ClientMessage::NpcStates(NpcStateBatch {
            seq: 1,
            states: vec![state.clone()],
        });
        backend.message(alpha.player_id, &bincode::serialize(&update).unwrap());

        let replica = backend
            .periodic()
            .into_iter()
            .find_map(|frame| {
                if frame.target != Some(bravo.player_id) {
                    return None;
                }
                let ServerMessage::NpcSnapshot(batch) =
                    bincode::deserialize::<ServerMessage>(&frame.data).ok()?
                else {
                    return None;
                };
                batch
                    .npcs
                    .into_iter()
                    .find(|npc| npc.id == npc_id && npc.position == state.position)
            })
            .expect("Bravo did not receive the shared NPC state");

        // The owner keeps its local NPC; the backend snapshot returns only
        // other players' NPCs. The accepted owner claim plus the replica's
        // exact state is the two-player contract.
        assert_eq!(replica.id, npc_id);
        assert_eq!(replica.owner, alpha.player_id);
        assert_eq!(replica.kind, NPC_KIND_PED);
        assert_eq!(replica.model, 0x1234_5678_9abc_def0);
        assert_eq!(replica.position, state.position);
        assert_eq!(replica.velocity, state.velocity);
        assert_eq!(replica.yaw, state.yaw);
        assert_eq!(replica.pitch, state.pitch);
        assert_eq!(replica.flags, state.flags);
        assert_eq!(replica.vehicle, state.vehicle);
        assert_eq!(replica.seat, state.seat);
    }
}

fn drain_events(core: &mut Core) -> Vec<AppFrame> {
    core.take_events()
        .into_iter()
        .filter_map(|event| encode(ServerMessage::Event(event)))
        .map(|data| AppFrame::broadcast(data, true))
        .collect()
}

/// Load data-only manifests and spawn their fixed vehicles.
pub fn apply_mod_vehicles(core: &Arc<Mutex<Core>>, mods: &[ModManifest]) {
    let mut core = core.lock();
    for manifest in mods {
        for vehicle in &manifest.vehicles {
            core.spawn_vehicle(
                vehicle.model,
                crate::protocol::Vec3::new(vehicle.x, vehicle.y, vehicle.z),
            );
        }
    }
}
