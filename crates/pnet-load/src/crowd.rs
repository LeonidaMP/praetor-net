//! The fixed `crowd40` gate scene (see docs/CAPACITY.md).
//!
//! 40 clients within 25 m of one point: 20 on foot, 20 each driving a claimed
//! car. Together they share 24 NPC cars and 40 NPC pedestrians. Everything
//! moves on a circle that only depends on its index and the time, so any client
//! can check what it is shown against the truth: the right entity, on the right
//! path, and how old the shown position is.

use std::collections::HashMap;
use std::f32::consts::TAU;

use pnet_core::client::{Client, ClientEvent};
use pnet_core::game_protocol as game;
use pnet_core::proto::{KIND_APP8, KIND_PLAYER8, KIND_SNAPSHOT8};

pub const CLIENTS: usize = 40;
const NPC_CARS: usize = 24;
const NPC_PEDS: usize = 40;
const CENTER: game::Vec3 = game::Vec3::new(500.0, 500.0, 30.0);
const NPC_HZ: u64 = 10;
/// NPC models carry the NPC index, so a receiver knows which path to check.
const NPC_MODEL: u64 = 0x4e50_4300_0000_0000;
const CAR_MODEL: u64 = 0x65a4_6d35_b8a9_cfad;
/// A shown position may be this far off its circle: one quantisation step plus
/// float error.
const PATH_TOLERANCE_M: f32 = 0.05;

/// A circle at constant speed.
#[derive(Clone, Copy)]
struct Path {
    center: game::Vec3,
    radius: f32,
    speed: f32,
    phase: f32,
}

#[derive(Clone, Copy)]
struct Pose {
    position: game::Vec3,
    velocity: game::Vec3,
    yaw: f32,
}

impl Path {
    fn at(&self, t: f32) -> Pose {
        let angle = self.phase + t * self.speed / self.radius;
        let (sin, cos) = angle.sin_cos();
        Pose {
            position: game::Vec3::new(
                self.center.x + cos * self.radius,
                self.center.y + sin * self.radius,
                self.center.z,
            ),
            velocity: game::Vec3::new(-sin * self.speed, cos * self.speed, 0.0),
            // Radians, counter-clockwise from +Y, like the game.
            yaw: (angle + std::f32::consts::PI).rem_euclid(TAU) - std::f32::consts::PI,
        }
    }

    /// `None` when the point is not on this path, else how long ago (ms) the
    /// entity was there.
    fn age_ms(&self, at: game::Vec3, t: f32) -> Option<f32> {
        let (dx, dy) = (at.x - self.center.x, at.y - self.center.y);
        let off = ((dx * dx + dy * dy).sqrt() - self.radius).abs();
        if off > PATH_TOLERANCE_M || (at.z - self.center.z).abs() > PATH_TOLERANCE_M {
            return None;
        }
        let now = self.phase + t * self.speed / self.radius;
        let behind = (now - dy.atan2(dx)).rem_euclid(TAU);
        // Slightly ahead of this thread's clock is "now", not a whole lap ago.
        let behind = if behind > TAU * 0.95 { 0.0 } else { behind };
        Some(behind * self.radius / self.speed * 1000.0)
    }
}

fn is_driver(index: usize) -> bool {
    index % 2 == 1
}

fn player_path(index: usize) -> Path {
    let ring = index as f32 / CLIENTS as f32 * TAU;
    if is_driver(index) {
        Path {
            center: CENTER,
            radius: 10.0 + (index % 8) as f32 * 2.0,
            speed: 6.0,
            phase: ring,
        }
    } else {
        // A small stroll around a spot on a 15 m ring.
        Path {
            center: game::Vec3::new(
                CENTER.x + ring.cos() * 15.0,
                CENTER.y + ring.sin() * 15.0,
                CENTER.z,
            ),
            radius: 3.0 + (index % 5) as f32,
            speed: 1.5,
            phase: ring * 3.0,
        }
    }
}

/// NPCs `0..24` are cars, `24..64` are pedestrians.
fn npc_path(npc: usize) -> Path {
    if npc < NPC_CARS {
        Path {
            center: CENTER,
            radius: 60.0 + npc as f32 * 5.0,
            speed: 10.0,
            phase: npc as f32 * 2.4,
        }
    } else {
        let ped = npc - NPC_CARS;
        Path {
            center: CENTER,
            radius: 30.0 + ped as f32 * 2.5,
            speed: 1.4,
            phase: ped as f32 * 2.4,
        }
    }
}

struct CrowdNpc {
    npc: usize,
    id: u32,
    retry_ms: u64,
}

/// One scene client: its inputs, its car and the NPCs it owns.
pub struct CrowdBot {
    index: usize,
    seq: u32,
    vehicle_seq: u32,
    npc_seq: u32,
    vehicle_id: u64,
    claim_retry_ms: u64,
    npcs: Vec<CrowdNpc>,
    first_input_ms: Option<u64>,
    next_input_ms: u64,
    next_npc_ms: u64,
}

fn encode(message: &game::ClientMessage) -> Vec<u8> {
    game::encode(message).expect("bincode of a client message cannot fail")
}

impl CrowdBot {
    pub fn new(index: usize) -> Self {
        Self {
            index,
            seq: 0,
            vehicle_seq: 0,
            npc_seq: 0,
            vehicle_id: 0,
            claim_retry_ms: 0,
            npcs: (0..NPC_CARS + NPC_PEDS)
                .filter(|npc| npc % CLIENTS == index)
                .map(|npc| CrowdNpc {
                    npc,
                    id: 0,
                    retry_ms: 0,
                })
                .collect(),
            first_input_ms: None,
            // Spread the clients over one input interval.
            next_input_ms: index as u64,
            next_npc_ms: index as u64 * 2,
        }
    }

    /// The scene is complete for this client: its car and NPCs are shared.
    pub fn ready(&self) -> bool {
        (!is_driver(self.index) || self.vehicle_id != 0) && self.npcs.iter().all(|npc| npc.id != 0)
    }

    /// What is still missing, for the log of a run that never got ready.
    pub fn waiting_for(&self) -> String {
        let npcs: Vec<usize> = self
            .npcs
            .iter()
            .filter(|npc| npc.id == 0)
            .map(|npc| npc.npc)
            .collect();
        format!(
            "car {} npcs unclaimed {npcs:?}",
            match (is_driver(self.index), self.vehicle_id) {
                (false, _) => "not needed".to_string(),
                (true, 0) => "unclaimed".to_string(),
                (true, id) => format!("#{id}"),
            }
        )
    }

    pub fn on_event(&mut self, event: &ClientEvent) {
        let ClientEvent::App { kind, data } = event else {
            return;
        };
        if *kind != KIND_APP8 {
            return;
        }
        match pnet_core::proto8::decode_server(data) {
            Some(game::ServerMessage::Event(game::WorldEvent::VehicleClaimed {
                claim,
                vehicle_id,
                ..
            })) if claim == self.index as u32 + 1 => self.vehicle_id = vehicle_id,
            Some(game::ServerMessage::NpcClaimed(replies)) => {
                for reply in replies.iter().filter(|reply| reply.id != 0) {
                    if let Some(npc) = self.npcs.iter_mut().find(|n| n.npc as u32 + 1 == reply.key)
                    {
                        npc.id = reply.id;
                    }
                }
            }
            Some(game::ServerMessage::Event(game::WorldEvent::NpcRemoved { ids, .. })) => {
                // Claim it again: the scene's population is fixed.
                for npc in self.npcs.iter_mut().filter(|npc| ids.contains(&npc.id)) {
                    npc.id = 0;
                }
            }
            _ => {}
        }
    }

    /// Send whatever is due. The channels match the game bridge: movement and
    /// NPC states are unreliable, claims are reliable.
    pub fn drive(&mut self, client: &mut Client, now: u64, rate_hz: u64) {
        let t = now as f32 / 1000.0;
        if now >= self.next_input_ms {
            let period = (1000 / rate_hz.max(1)).max(1);
            self.next_input_ms = (self.next_input_ms + period).max(now.saturating_sub(period));
            self.first_input_ms.get_or_insert(now);
            self.send_movement(client, t);
        }
        // The server needs a position before it can judge a claim's distance.
        if !self
            .first_input_ms
            .is_some_and(|first| now.saturating_sub(first) >= 300)
        {
            return;
        }
        if is_driver(self.index) && self.vehicle_id == 0 && now >= self.claim_retry_ms {
            self.claim_retry_ms = now + 2_000;
            let pose = player_path(self.index).at(t);
            let claim = game::ClientMessage::Event(game::ClientEvent::ClaimVehicle {
                claim: self.index as u32 + 1,
                model: CAR_MODEL,
                position: pose.position,
                rotation: upright(pose.yaw),
                seat: 0,
                npc: 0,
            });
            client.send_raw_reliable(KIND_APP8, &encode(&claim));
        }
        let mut claims = Vec::new();
        for npc in self.npcs.iter_mut().filter(|npc| npc.id == 0) {
            if now < npc.retry_ms {
                continue;
            }
            npc.retry_ms = now + 2_000;
            let pose = npc_path(npc.npc).at(t);
            claims.push(game::NpcClaim {
                key: npc.npc as u32 + 1,
                kind: if npc.npc < NPC_CARS {
                    game::NPC_KIND_VEHICLE
                } else {
                    game::NPC_KIND_PED
                },
                model: NPC_MODEL | npc.npc as u64,
                position: pose.position,
                yaw: pose.yaw,
                vehicle_key: 0,
                seat: 0,
            });
        }
        if !claims.is_empty() {
            client.send_raw_reliable(KIND_APP8, &encode(&game::ClientMessage::NpcClaim(claims)));
        }
        if now >= self.next_npc_ms {
            self.next_npc_ms = now + 1000 / NPC_HZ;
            let states: Vec<game::NpcState> = self
                .npcs
                .iter()
                .filter(|npc| npc.id != 0)
                .map(|npc| {
                    let pose = npc_path(npc.npc).at(t);
                    game::NpcState {
                        id: npc.id,
                        position: pose.position,
                        velocity: pose.velocity,
                        yaw: pose.yaw,
                        pitch: 0.0,
                        flags: game::FLAG_WALKING,
                        vehicle: 0,
                        seat: 0,
                    }
                })
                .collect();
            if !states.is_empty() {
                self.npc_seq += 1;
                let batch = game::ClientMessage::NpcStates(game::NpcStateBatch {
                    seq: self.npc_seq,
                    states,
                });
                client.send_raw_data(KIND_APP8, &encode(&batch));
            }
        }
    }

    fn send_movement(&mut self, client: &mut Client, t: f32) {
        let pose = player_path(self.index).at(t);
        let driving = self.vehicle_id != 0;
        self.seq += 1;
        let player = game::ClientMessage::Player(game::PlayerInput {
            seq: self.seq,
            position: pose.position,
            velocity: pose.velocity,
            yaw: pose.yaw,
            pitch: 0.1 * (t * 0.7).sin(),
            health: 200.0,
            armor: 50.0,
            weapon: 3,
            flags: if driving {
                game::FLAG_IN_VEHICLE
            } else {
                game::FLAG_ON_FOOT | game::FLAG_WALKING
            },
            vehicle_id: self.vehicle_id,
            seat: 0,
            character_hash: 0x1234_0000 | self.index as u32,
            model: 0x13bb_5f76_1689_9f6d,
        });
        client.send_raw_data(KIND_PLAYER8, &encode(&player));
        client.inputs_sent += 1;
        client.last_sent_input = Some(pnet_core::proto8::from_game_position(pose.position));
        if driving {
            self.vehicle_seq += 1;
            let vehicle = game::ClientMessage::Vehicle(game::VehicleInput {
                seq: self.vehicle_seq,
                vehicle_id: self.vehicle_id,
                position: pose.position,
                rotation: upright(pose.yaw),
                velocity: pose.velocity,
                health: 1000.0,
                doors: 0,
                honk: false,
                engine: true,
                flags: 1,
            });
            client.send_raw_data(KIND_APP8, &encode(&vehicle));
        }
    }
}

fn upright(yaw: f32) -> game::Quat {
    game::Quat {
        x: 0.0,
        y: 0.0,
        z: (yaw / 2.0).sin(),
        w: (yaw / 2.0).cos(),
    }
}

/// What one client was shown, checked against the scene.
#[derive(Default)]
pub struct Checked {
    pub entities: u64,
    /// Entities that were not on their own path.
    pub wrong: u64,
    /// Expected entities that were missing from a complete scene.
    pub missing: u64,
    /// Age of each shown player position when it arrived, in ms.
    pub ages_ms: Vec<u32>,
}

impl Checked {
    fn entity(&mut self, path: Option<Path>, at: game::Vec3, t: f32) -> Option<f32> {
        self.entities += 1;
        let age = path.and_then(|path| path.age_ms(at, t));
        self.wrong += age.is_none() as u64;
        age
    }

    fn snapshot(&mut self, snapshot: &game::ServerSnapshot, t: f32) {
        let mut index_of = HashMap::new();
        for player in &snapshot.players {
            let index = player
                .name
                .strip_prefix("bot-")
                .and_then(|index| index.parse::<usize>().ok())
                .filter(|index| *index < CLIENTS);
            if let Some(index) = index {
                index_of.insert(player.id, index);
            }
            if let Some(age) = self.entity(index.map(player_path), player.position, t) {
                self.ages_ms.push(age as u32);
            }
        }
        for vehicle in &snapshot.vehicles {
            let path = index_of
                .get(&vehicle.owner)
                .filter(|_| vehicle.model == CAR_MODEL)
                .map(|index| player_path(*index));
            self.entity(path, vehicle.position, t);
        }
        self.missing += CLIENTS.saturating_sub(snapshot.players.len()) as u64;
        self.missing += (CLIENTS / 2).saturating_sub(snapshot.vehicles.len()) as u64;
    }

    fn npcs(&mut self, batch: &game::NpcSnapshotBatch, own: usize, t: f32) {
        for npc in &batch.npcs {
            let index = (npc.model ^ NPC_MODEL) as usize;
            let path = (index < NPC_CARS + NPC_PEDS).then(|| npc_path(index));
            self.entity(path, npc.position, t);
        }
        self.missing += (NPC_CARS + NPC_PEDS - own).saturating_sub(batch.npcs.len()) as u64;
    }

    /// Check one received state event. Protocol 9 arrives as two messages,
    /// protocol 10 as one state.
    pub fn event(&mut self, event: &ClientEvent, bot: &CrowdBot, t: f32) {
        match event {
            ClientEvent::State { state, npcs } => {
                self.snapshot(&state.to_snapshot(), t);
                if *npcs {
                    self.npcs(&state.to_npc_batch(), bot.npcs.len(), t);
                }
            }
            ClientEvent::App { kind, data } if *kind == KIND_SNAPSHOT8 || *kind == KIND_APP8 => {
                match pnet_core::proto8::decode_server(data) {
                    Some(game::ServerMessage::Snapshot(snapshot)) => self.snapshot(&snapshot, t),
                    Some(game::ServerMessage::NpcSnapshot(batch)) => {
                        self.npcs(&batch, bot.npcs.len(), t)
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scene_has_the_frozen_counts_and_extent() {
        assert_eq!((0..CLIENTS).filter(|i| is_driver(*i)).count(), 20);
        let owned: usize = (0..CLIENTS).map(|i| CrowdBot::new(i).npcs.len()).sum();
        assert_eq!(owned, 64);
        for step in 0..2_000 {
            let t = step as f32 * 0.37;
            for index in 0..CLIENTS {
                let at = player_path(index).at(t).position;
                assert!(at.distance_sq(CENTER).sqrt() <= 25.0, "client {index}");
            }
            for npc in 0..NPC_CARS + NPC_PEDS {
                let at = npc_path(npc).at(t).position;
                assert!(at.distance_sq(CENTER).sqrt() <= 200.0, "npc {npc}");
            }
        }
    }

    #[test]
    fn a_path_knows_its_own_age_and_rejects_strangers() {
        let path = player_path(3);
        let age = path.age_ms(path.at(10.0).position, 10.15).unwrap();
        assert!((age - 150.0).abs() < 2.0, "{age}");
        assert!(path.age_ms(npc_path(5).at(10.0).position, 10.0).is_none());
    }
}
