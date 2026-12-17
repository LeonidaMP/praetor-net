//! Game rules behind the Praetor transport.
//!
//! This is deliberately thin. The accounts, character store, moderation,
//! anti-cheat, vehicles, NPCs and snapshots are the same `Core` used by the
//! legacy GNS listener. Praetor only moves the encoded messages.

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::Mutex;
use pnet_core::game_backend::{AppFrame, GameBackend, JoinTicket};
use pnet_core::proto10::StateFrame;
use tracing::{info, warn};

use crate::auth::{Identity, SessionCache};
use crate::extensions::{ExtConfig, Extensions, Out, World, WorldPlayer};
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
    /// Player names shared between state frames. Locked before the core.
    names: Mutex<HashMap<u64, Arc<str>>>,
    /// Protocol 9: appearance, player damage, Lua/JavaScript resources. Locked
    /// after the core, never before it.
    ext: Mutex<Extensions>,
}

/// The core as the extensions see it.
struct CoreWorld<'a>(&'a mut Core);

impl World for CoreWorld<'_> {
    fn players(&self) -> Vec<WorldPlayer> {
        self.0
            .players_view()
            .into_iter()
            .map(|p| WorldPlayer {
                id: p.id,
                name: p.name,
                admin: p.admin,
                position: p.position,
                health: p.health,
                flags: p.flags,
            })
            .collect()
    }

    fn player(&self, id: u64) -> Option<WorldPlayer> {
        self.0.snapshot_source().players.get(&id).map(|p| WorldPlayer {
            id,
            name: p.profile.name.clone(),
            admin: p.profile.admin,
            position: p.position,
            health: p.health,
            flags: p.flags,
        })
    }

    fn kick(&mut self, player: u64, reason: &str) {
        self.0.kick_with_reason(player, reason);
    }
}

/// Turns the extensions' output into reliable app frames.
fn out_frames(core: &Core, outs: Vec<Out>) -> Vec<AppFrame> {
    let mut frames = Vec::new();
    for out in outs {
        match out {
            Out::To(player, message) => {
                if let Some(data) = encode(message) {
                    frames.push(AppFrame::to(player, data, true));
                }
            }
            Out::All(message) => {
                if let Some(data) = encode(message) {
                    frames.push(AppFrame::broadcast(data, true));
                }
            }
            Out::Others(skip, message) => {
                if let Some(data) = encode(message) {
                    for player in core.players_view() {
                        if player.id != skip {
                            frames.push(AppFrame::to(player.id, data.clone(), true));
                        }
                    }
                }
            }
        }
    }
    frames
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
            names: Mutex::new(HashMap::new()),
            ext: Mutex::new(Extensions::new(ExtConfig::default())),
        }
    }

    /// Appearance storage, resources and the damage rules of this shard.
    pub fn with_extensions(self, config: ExtConfig) -> Self {
        *self.ext.lock() = Extensions::new(config);
        self
    }

    /// Starts every resource in the resources folder. Nobody is in the world
    /// yet, so client scripts go to players as they join.
    pub fn start_resources(&self) {
        let mut core = self.core.lock();
        let mut ext = self.ext.lock();
        let _ = ext.start_resources(&mut CoreWorld(&mut core));
        info!("resources running: {}", ext.resource_names().join(", "));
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
        self.ext.lock().shutdown(&mut CoreWorld(&mut core));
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
        let outs = self
            .ext
            .lock()
            .on_join(&mut CoreWorld(&mut core), player_id, &profile.name);
        frames.extend(out_frames(&core, outs));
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
        let mut frames = drain_events(&mut core);
        let outs = self.ext.lock().on_leave(&mut CoreWorld(&mut core), player_id);
        frames.extend(out_frames(&core, outs));
        frames
    }

    fn message(&self, player_id: u64, data: &[u8]) -> Vec<AppFrame> {
        let Ok(message) = bincode::deserialize::<ClientMessage>(data) else {
            return Vec::new();
        };
        let mut core = self.core.lock();
        let mut frames = Vec::new();
        let (handled, outs) = self
            .ext
            .lock()
            .on_message(&mut CoreWorld(&mut core), player_id, &message);
        frames.extend(out_frames(&core, outs));
        if handled {
            frames.extend(drain_events(&mut core));
            return frames;
        }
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
            // Handled by the extensions above.
            ClientMessage::SetAppearance(_)
            | ClientMessage::Damage(_)
            | ClientMessage::ScriptEvent { .. } => {}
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

    fn snapshot_frame(&self) -> Option<Arc<StateFrame>> {
        let mut names = self.names.lock();
        // The core is locked for the copy only. Quantising, sorting and the
        // grid run after it is free again.
        let raw = self.core.lock().raw_state(&mut names);
        drop(names);
        Some(Arc::new(StateFrame::build(raw)))
    }

    fn tick(&self) -> Vec<AppFrame> {
        let mut core = self.core.lock();
        core.tick();
        let mut frames = drain_events(&mut core);
        let outs = self.ext.lock().tick(&mut CoreWorld(&mut core));
        frames.extend(out_frames(&core, outs));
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
/// and vehicle view, so this convenience list may be cut: vehicles come first,
/// then as many players as still fit.
fn fit_welcome(mut message: ServerMessage) -> Option<Vec<u8>> {
    let ServerMessage::Welcome {
        peers, vehicles, ..
    } = &mut message
    else {
        return None;
    };
    let (all_peers, all_vehicles) = (std::mem::take(peers), std::mem::take(vehicles));
    // Adding up the sizes once. Building the whole message again for every
    // entry too many made one join on a full server take milliseconds.
    let empty = bincode::serialized_size(&message).ok()? as usize;
    let mut room = MAX_WELCOME_BODY.checked_sub(empty)?;
    let kept_vehicles = take_fitting(all_vehicles.iter(), &mut room);
    let kept_peers = if kept_vehicles == all_vehicles.len() {
        take_fitting(all_peers.iter(), &mut room)
    } else {
        0
    };
    if let ServerMessage::Welcome {
        peers, vehicles, ..
    } = &mut message
    {
        *vehicles = all_vehicles.into_iter().take(kept_vehicles).collect();
        *peers = all_peers.into_iter().take(kept_peers).collect();
    }
    bincode::serialize(&message).ok()
}

/// How many items from the front fit into `room` bytes.
fn take_fitting<'a, T: serde::Serialize + 'a>(
    items: impl Iterator<Item = &'a T>,
    room: &mut usize,
) -> usize {
    let mut kept = 0;
    for item in items {
        match bincode::serialized_size(item) {
            Ok(size) if size as usize <= *room => {
                *room -= size as usize;
                kept += 1;
            }
            _ => break,
        }
    }
    kept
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

    fn frames_for(frames: &[AppFrame], player: u64) -> Vec<ServerMessage> {
        frames
            .iter()
            .filter(|frame| frame.target.is_none() || frame.target == Some(player))
            .filter_map(|frame| bincode::deserialize::<ServerMessage>(&frame.data).ok())
            .collect()
    }

    fn walk(backend: &PraetorBackend, player: u64, x: f32) {
        let input = ClientMessage::Player(PlayerInput {
            seq: 1,
            position: Vec3::new(x, 0.0, 0.0),
            velocity: Vec3::default(),
            yaw: 0.0,
            pitch: 0.0,
            health: 200.0,
            armor: 0.0,
            weapon: 0,
            flags: 1,
            vehicle_id: 0,
            seat: 0,
            character_hash: 0,
            model: 9,
        });
        backend.message(player, &bincode::serialize(&input).unwrap());
    }

    /// What scripts send on a join or a client event comes with a later tick.
    fn tick_until(backend: &PraetorBackend, player: u64, done: impl Fn(&ServerMessage) -> bool) {
        for _ in 0..1_000 {
            if frames_for(&backend.tick(), player).iter().any(&done) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!("the scripts' answer did not come");
    }

    #[test]
    fn protocol_9_appearance_damage_and_scripts_through_the_live_backend() {
        use crate::protocol::{Appearance, DamageReport};
        let dir = std::env::temp_dir().join(format!("pnet-v9-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let res = dir.join("resources").join("demo");
        std::fs::create_dir_all(&res).unwrap();
        std::fs::write(
            res.join("resource.json"),
            r#"{"server_scripts": ["s.lua", "s.js"], "client_scripts": ["c.js"]}"#,
        )
        .unwrap();
        std::fs::write(
            res.join("s.lua"),
            r#"onNet("ping", function(source, n) emitClient("pong", source, n * 2) end)
               on("playerJoined", function(id, name) sendChat(-1, "welcome " .. name) end)"#,
        )
        .unwrap();
        std::fs::write(res.join("s.js"), r#"registerCommand("where", (src) => { const p = getPlayerPosition(src); sendChat(src, "x=" + p.x); });"#).unwrap();
        std::fs::write(res.join("c.js"), "onNet('pong', (n) => emitServer('thanks', n));").unwrap();

        let core = Arc::new(Mutex::new(Core::new("Test", 0)));
        let backend = PraetorBackend::new(core, None, &[], 60.0).with_extensions(ExtConfig {
            appearance_store: Some(dir.join("appearances.json")),
            resources_dir: Some(dir.join("resources")),
            resource_data_dir: Some(dir.join("data")),
            pvp: true,
        });
        backend.start_resources();
        let alpha = backend.join(0, "Alpha", "").expect("alpha");
        let alpha_frames = frames_for(&alpha.frames, alpha.player_id);
        assert!(alpha_frames.iter().any(|m| matches!(m, ServerMessage::ResourceStart { name, .. } if name == "demo")));
        assert!(alpha_frames.iter().any(|m| matches!(m, ServerMessage::ResourceChunk { name, .. } if name == "demo")));
        tick_until(&backend, alpha.player_id, |m| {
            matches!(m, ServerMessage::Event(WorldEvent::Chat { text, .. }) if text == "welcome Alpha")
        });
        walk(&backend, alpha.player_id, 10.0);

        // Alpha's look reaches Bravo when Bravo joins.
        let look = Appearance { model: 0x13bb_5f76_1689_9f6d, gender: 1, items: vec![1, 2, 3], revision: 1 };
        backend.message(alpha.player_id, &bincode::serialize(&ClientMessage::SetAppearance(look.clone())).unwrap());
        let bravo = backend.join(1, "Bravo", "").expect("bravo");
        let bravo_frames = frames_for(&bravo.frames, bravo.player_id);
        assert!(bravo_frames.iter().any(|m| matches!(m, ServerMessage::Appearance { player_id, appearance } if *player_id == alpha.player_id && *appearance == look)));
        walk(&backend, bravo.player_id, 13.0);

        // Alpha shoots Bravo: Bravo is told, Alpha gets the result.
        let shot = ClientMessage::Damage(DamageReport {
            target: bravo.player_id,
            weapon: 7,
            amount: 25.0,
            bone: 1,
            melee: false,
            from: Vec3::new(10.0, 0.0, 0.0),
            at: Vec3::new(13.0, 0.0, 0.0),
        });
        let frames = backend.message(alpha.player_id, &bincode::serialize(&shot).unwrap());
        assert!(frames_for(&frames, bravo.player_id)
            .iter()
            .any(|m| matches!(m, ServerMessage::Damaged { attacker, amount, .. } if *attacker == alpha.player_id && *amount == 25.0)));
        assert!(frames_for(&frames, alpha.player_id)
            .iter()
            .any(|m| matches!(m, ServerMessage::DamageResult { accepted: true, .. })));

        // A client net event reaches the server script and its answer comes back.
        let ping = ClientMessage::ScriptEvent { name: "ping".into(), payload: "[21]".into() };
        backend.message(bravo.player_id, &bincode::serialize(&ping).unwrap());
        tick_until(&backend, bravo.player_id, |m| {
            matches!(m, ServerMessage::ScriptEvent { name, payload } if name == "pong" && payload == "[42]")
        });
        // A JavaScript command reads the core's position.
        let chat = ClientMessage::Event(ClientEvent::Chat { text: "/where".into() });
        let frames = backend.message(bravo.player_id, &bincode::serialize(&chat).unwrap());
        assert!(frames_for(&frames, bravo.player_id)
            .iter()
            .any(|m| matches!(m, ServerMessage::Event(WorldEvent::Chat { text, .. }) if text == "x=13")));
        backend.shutdown();
        assert!(dir.join("appearances.json").is_file());
    }

    /// What a protocol 10 client reconstructs from this backend's state frame.
    fn through_state_wire(
        backend: &PraetorBackend,
        player: u64,
    ) -> (
        pnet_core::game_protocol::ServerSnapshot,
        pnet_core::game_protocol::NpcSnapshotBatch,
    ) {
        use pnet_core::proto10::{Scratch, StateDecoder, StateEncoder, StateLimits};
        let frame = backend.snapshot_frame().expect("frame");
        let mut body = Vec::new();
        StateEncoder::default()
            .encode(
                &frame,
                1,
                player,
                &StateLimits::default(),
                0,
                50,
                &mut Scratch::default(),
                &mut body,
            )
            .expect("player is in the frame");
        let mut decoder = StateDecoder::default();
        assert!(decoder.receive(&body, 0).applied);
        let state = decoder.latest().unwrap();
        (state.to_snapshot(), state.to_npc_batch())
    }

    #[test]
    fn state_frame_matches_the_protocol_9_snapshot_field_for_field() {
        use crate::protocol::{Quat, VehicleInput, NPC_KIND_VEHICLE};
        let backend = backend();
        let send = |player: u64, message: ClientMessage| {
            frames_for(
                &backend.message(player, &bincode::serialize(&message).unwrap()),
                player,
            )
        };
        let players: Vec<u64> = (0..6)
            .map(|slot| {
                backend
                    .join(slot, &format!("Player {slot}"), "")
                    .unwrap()
                    .player_id
            })
            .collect();
        for (at, player) in players.iter().enumerate() {
            let at = at as f32;
            send(
                *player,
                ClientMessage::Player(PlayerInput {
                    seq: 40 + at as u32,
                    // The last one stands out of everybody's interest radius.
                    position: Vec3::new(
                        if at == 5.0 { 900.0 } else { 100.0 + at * 4.13 },
                        50.0,
                        20.0,
                    ),
                    velocity: Vec3::new(1.5, -0.25, 0.0),
                    yaw: -2.5 + at,
                    pitch: 0.3,
                    health: 150.5,
                    armor: 33.0,
                    weapon: 12,
                    flags: crate::protocol::FLAG_ON_FOOT | crate::protocol::FLAG_AIMING,
                    vehicle_id: 0,
                    seat: 0,
                    character_hash: 0xabc0 + at as u32,
                    model: 0x13bb_5f76_1689_9f6d,
                }),
            );
        }
        // Player 1 drives a claimed car, player 2 rides in it.
        let claimed = send(
            players[0],
            ClientMessage::Event(ClientEvent::ClaimVehicle {
                claim: 9,
                model: 0x65a4_6d35_b8a9_cfad,
                position: Vec3::new(101.0, 50.0, 20.0),
                rotation: Quat::IDENTITY,
                seat: 0,
                npc: 0,
            }),
        );
        let vehicle_id = claimed
            .iter()
            .find_map(|message| match message {
                ServerMessage::Event(WorldEvent::VehicleClaimed { vehicle_id, .. }) => {
                    Some(*vehicle_id)
                }
                _ => None,
            })
            .expect("claimed");
        send(
            players[1],
            ClientMessage::Event(ClientEvent::EnterVehicle {
                vehicle_id,
                seat: 1,
            }),
        );
        send(
            players[0],
            ClientMessage::Vehicle(VehicleInput {
                seq: 3,
                vehicle_id,
                position: Vec3::new(101.5, 50.5, 20.0),
                rotation: Quat {
                    x: 0.0,
                    y: 0.0,
                    z: 0.6,
                    w: 0.8,
                },
                velocity: Vec3::new(4.0, 0.0, 0.0),
                health: 912.25,
                doors: 5,
                honk: true,
                engine: true,
                flags: 0x8100_0003,
            }),
        );
        // A parked server vehicle that never got an update.
        backend
            .core
            .lock()
            .spawn_vehicle(0x77, Vec3::new(110.0, 60.0, 20.0));
        let npc = |key, kind, x| NpcClaim {
            key,
            kind,
            model: 0x1000 + key as u64,
            position: Vec3::new(x, 70.0, 20.0),
            yaw: 1.0,
            vehicle_key: 0,
            seat: 0,
        };
        send(
            players[2],
            ClientMessage::NpcClaim(vec![
                npc(1, NPC_KIND_PED, 105.0),
                npc(2, NPC_KIND_VEHICLE, 120.0),
                NpcClaim {
                    vehicle_key: 2,
                    ..npc(3, NPC_KIND_PED, 120.0)
                },
            ]),
        );

        let near = |a: f32, b: f32, limit: f32| (a - b).abs() <= limit;
        for player in &players {
            let old = match bincode::deserialize(&backend.snapshot(*player).unwrap()).unwrap() {
                ServerMessage::Snapshot(snapshot) => snapshot,
                _ => panic!("expected Snapshot"),
            };
            let (new, npcs) = through_state_wire(&backend, *player);
            assert_eq!(new.tick, old.tick);
            assert_eq!(
                (
                    new.world.clock_seconds,
                    new.world.day,
                    new.world.weather,
                    new.world.revision
                ),
                (
                    old.world.clock_seconds,
                    old.world.day,
                    old.world.weather,
                    old.world.revision
                )
            );
            let mut want = old.players;
            want.sort_by_key(|p| p.id);
            assert_eq!(new.players.len(), want.len(), "player {player}");
            for (got, want) in new.players.iter().zip(&want) {
                assert_eq!(
                    (got.id, &got.name, got.weapon, got.flags, got.vehicle_id, got.seat),
                    (want.id, &want.name, want.weapon, want.flags, want.vehicle_id, want.seat)
                );
                assert_eq!(
                    (got.seq, got.character_hash, got.model, got.level, got.xp),
                    (want.seq, want.character_hash, want.model, want.level, want.xp)
                );
                assert_eq!((got.health, got.armor), (want.health, want.armor));
                assert!(near(got.position.x, want.position.x, 0.011));
                assert!(near(got.position.y, want.position.y, 0.011));
                assert!(near(got.position.z, want.position.z, 0.011));
                assert!(near(got.velocity.x, want.velocity.x, 0.0051));
                assert!(near(got.velocity.y, want.velocity.y, 0.0051));
                assert!(near(got.yaw, want.yaw, 1e-3) && near(got.pitch, want.pitch, 1e-3));
                // Built a moment apart from the old snapshot.
                assert!(got.age_ms.abs_diff(want.age_ms) < 1_000);
            }
            let mut want = old.vehicles;
            want.sort_by_key(|v| v.id);
            assert_eq!(new.vehicles.len(), want.len(), "player {player}");
            for (got, want) in new.vehicles.iter().zip(&want) {
                assert_eq!(
                    (got.id, got.model, got.health, got.doors, got.honk, got.engine),
                    (want.id, want.model, want.health, want.doors, want.honk, want.engine)
                );
                assert_eq!(
                    (got.flags, got.driver, got.owner, got.seq),
                    (want.flags, want.driver, want.owner, want.seq)
                );
                let seats = |list: Vec<(u8, u64)>| {
                    let mut list = list;
                    list.sort_unstable();
                    list
                };
                assert_eq!(
                    seats(got.occupants.iter().map(|o| (o.seat, o.player)).collect()),
                    seats(want.occupants.iter().map(|o| (o.seat, o.player)).collect())
                );
                assert_eq!(got.age_ms == u16::MAX, want.age_ms == u16::MAX);
                assert!(near(got.position.x, want.position.x, 0.011));
                assert!(near(got.rotation.z, want.rotation.z, 0.002));
            }
            let old_batch = backend.core.lock().npc_snapshot_for(*player, now_ms()).unwrap();
            let mut want = old_batch.npcs;
            want.sort_by_key(|n| n.id);
            assert_eq!(npcs.npcs.len(), want.len(), "player {player}");
            for (got, want) in npcs.npcs.iter().zip(&want) {
                assert_eq!(
                    (got.id, got.kind, got.model, got.owner, got.flags, got.vehicle, got.seat),
                    (want.id, want.kind, want.model, want.owner, want.flags, want.vehicle, want.seat)
                );
                assert!(near(got.position.x, want.position.x, 0.011));
                assert!(near(got.yaw, want.yaw, 1e-3));
            }
            assert!(near(npcs.ped_density, old_batch.ped_density, 1e-5));
            assert!(near(npcs.vehicle_density, old_batch.vehicle_density, 1e-5));
        }
        // The fixture really covers the interesting cases.
        let (seen, batch) = through_state_wire(&backend, players[1]);
        assert_eq!((seen.players.len(), seen.vehicles.len()), (5, 2));
        assert_eq!(batch.npcs.len(), 3);
        assert_eq!(through_state_wire(&backend, players[2]).1.npcs.len(), 0);
        assert_eq!(through_state_wire(&backend, players[5]).0.players.len(), 1);
    }

    #[test]
    fn state_frames_share_player_names() {
        let backend = backend();
        backend.join(0, "Alice", "").unwrap();
        let a = backend.snapshot_frame().unwrap();
        let b = backend.snapshot_frame().unwrap();
        assert!(Arc::ptr_eq(&a.players[0].name, &b.players[0].name));
        backend.leave(1);
        assert!(backend.snapshot_frame().unwrap().players.is_empty());
        assert!(backend.names.lock().is_empty());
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
