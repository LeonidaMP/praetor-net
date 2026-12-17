//! Shared NPC population for the protocol-8 path.
//!
//! The server does not run NPC AI. One player owns each shared NPC and reports
//! its state. This registry accepts claims, keeps the latest state, hands an
//! NPC to a nearer player when its owner leaves or moves away, and builds the
//! per-player batches. The rules match `server/src/npc.rs`; the transport is
//! different, the game-facing behaviour is the same.

use std::collections::{BTreeMap, HashMap};

use crate::proto8::{
    NpcClaim, NpcClaimReply, NpcSnapshot, NpcSnapshotBatch, NpcState, NpcStateBatch, Vec3,
    WorldEvent, NPC_GONE_CLAIMED, NPC_GONE_DESPAWNED, NPC_GONE_NO_OWNER, NPC_GONE_TIMEOUT,
    NPC_KIND_PED, NPC_KIND_VEHICLE, NPC_OK, NPC_REJECT_BUDGET, NPC_REJECT_DUPLICATE,
    NPC_REJECT_FULL, NPC_REJECT_INVALID, NPC_REJECT_NO_VEHICLE, NPC_REJECT_RATE,
    NPC_REJECT_TOO_FAR,
};

pub const NPC_RADIUS: f32 = 200.0;
pub const NPC_CLAIM_RANGE: f32 = 220.0;
pub const NPC_OWNER_RANGE: f32 = 260.0;
pub const NPC_INTEREST: f32 = 250.0;
pub const NPC_VEHICLE_BUDGET: usize = 24;
pub const NPC_PED_BUDGET: usize = 40;
pub const NPC_SNAPSHOT_VEHICLES: usize = 48;
pub const NPC_SNAPSHOT_PEDS: usize = 80;
pub const NPC_SNAPSHOT_SEATED: usize = 96;
pub const NPC_MAX_TOTAL: usize = 4_000;
pub const NPC_CLAIMS_PER_SECOND: u32 = 64;
pub const NPC_TIMEOUT_MS: u64 = 3_000;
pub const NPC_DUPLICATE_PED: f32 = 2.0;
pub const NPC_DUPLICATE_VEHICLE: f32 = 4.0;
pub const NPC_MAX_SEAT: u8 = 15;
pub const NPC_TAKEOVER_RANGE: f32 = 15.0;
const MAINTAIN_INTERVAL_MS: u64 = 500;
const MAX_PED_SPEED: f32 = 60.0;
const MAX_VEHICLE_SPEED: f32 = 150.0;

#[derive(Clone, Debug)]
pub struct Npc {
    pub id: u32,
    pub kind: u8,
    pub model: u64,
    pub owner: u64,
    pub position: Vec3,
    pub velocity: Vec3,
    pub yaw: f32,
    pub pitch: f32,
    pub flags: u32,
    pub vehicle: u32,
    pub seat: u8,
    last_update_ms: u64,
}

impl Npc {
    fn on_foot_ped(&self) -> bool {
        self.kind == NPC_KIND_PED && self.vehicle == 0
    }

    fn snapshot(&self, at_ms: u64) -> NpcSnapshot {
        NpcSnapshot {
            id: self.id,
            kind: self.kind,
            model: self.model,
            owner: self.owner,
            position: self.position,
            velocity: self.velocity,
            yaw: self.yaw,
            pitch: self.pitch,
            flags: self.flags,
            vehicle: self.vehicle,
            seat: self.seat,
            age_ms: at_ms
                .saturating_sub(self.last_update_ms)
                .min(u16::MAX as u64) as u16,
        }
    }
}

#[derive(Default)]
pub struct NpcRegistry {
    npcs: HashMap<u32, Npc>,
    next_id: u32,
    /// (owner, claim key) -> id, so a repeated claim is idempotent and a seated
    /// ped can name its vehicle by key.
    keys: HashMap<(u64, u32), u32>,
    claim_window: HashMap<u64, (u64, u32)>,
    last_batch_seq: HashMap<u64, u32>,
    last_maintain_ms: u64,
}

fn dist(a: Vec3, b: Vec3) -> f32 {
    a.distance_sq(b).sqrt()
}

fn newer(seq: u32, last: u32) -> bool {
    seq.wrapping_sub(last) as i32 > 0
}

impl NpcRegistry {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            ..Default::default()
        }
    }

    pub fn len(&self) -> usize {
        self.npcs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.npcs.is_empty()
    }

    fn alloc_id(&mut self) -> u32 {
        loop {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1).max(1);
            if !self.npcs.contains_key(&id) {
                return id;
            }
        }
    }

    fn count_near(&self, at: Vec3, radius: f32, kind: u8, except_owner: Option<u64>) -> usize {
        let r2 = radius * radius;
        self.npcs
            .values()
            .filter(|n| {
                let same_kind = if kind == NPC_KIND_PED {
                    n.on_foot_ped()
                } else {
                    n.kind == NPC_KIND_VEHICLE
                };
                same_kind
                    && except_owner.map_or(true, |owner| n.owner != owner)
                    && n.position.distance_sq(at) <= r2
            })
            .count()
    }

    pub fn claim(
        &mut self,
        player: u64,
        player_pos: Vec3,
        claims: &[NpcClaim],
        at_ms: u64,
    ) -> Vec<NpcClaimReply> {
        let mut replies = Vec::with_capacity(claims.len());
        for claim in claims {
            let reason = self.claim_one(player, player_pos, claim, at_ms);
            let id = match reason {
                Ok(id) => id,
                Err(_) => 0,
            };
            let reason = reason.err().unwrap_or(NPC_OK);
            replies.push(NpcClaimReply {
                key: claim.key,
                id,
                reason,
            });
        }
        replies
    }

    fn claim_one(
        &mut self,
        player: u64,
        player_pos: Vec3,
        claim: &NpcClaim,
        at_ms: u64,
    ) -> Result<u32, u8> {
        if let Some(&id) = self.keys.get(&(player, claim.key)) {
            if self.npcs.get(&id).map_or(false, |n| n.owner == player) {
                return Ok(id);
            }
            self.keys.remove(&(player, claim.key));
        }
        if claim.key == 0
            || claim.model == 0
            || (claim.kind != NPC_KIND_PED && claim.kind != NPC_KIND_VEHICLE)
            || !claim.position.is_finite()
            || !claim.yaw.is_finite()
            || claim.seat > NPC_MAX_SEAT
            || (claim.kind == NPC_KIND_VEHICLE && claim.vehicle_key != 0)
        {
            return Err(NPC_REJECT_INVALID);
        }
        let window = self.claim_window.entry(player).or_insert((at_ms, 0));
        if at_ms.saturating_sub(window.0) >= 1_000 {
            *window = (at_ms, 0);
        }
        if window.1 >= NPC_CLAIMS_PER_SECOND {
            return Err(NPC_REJECT_RATE);
        }
        window.1 += 1;
        if self.npcs.len() >= NPC_MAX_TOTAL {
            return Err(NPC_REJECT_FULL);
        }
        if dist(claim.position, player_pos) > NPC_CLAIM_RANGE {
            return Err(NPC_REJECT_TOO_FAR);
        }
        let mut vehicle = 0;
        if claim.kind == NPC_KIND_PED && claim.vehicle_key != 0 {
            let Some(&vehicle_id) = self.keys.get(&(player, claim.vehicle_key)) else {
                return Err(NPC_REJECT_NO_VEHICLE);
            };
            match self.npcs.get(&vehicle_id) {
                Some(v) if v.kind == NPC_KIND_VEHICLE && v.owner == player => {}
                _ => return Err(NPC_REJECT_NO_VEHICLE),
            }
            let seat_taken = self
                .npcs
                .values()
                .any(|n| n.vehicle == vehicle_id && n.seat == claim.seat);
            if seat_taken {
                return Err(NPC_REJECT_DUPLICATE);
            }
            vehicle = vehicle_id;
        } else {
            let budget = if claim.kind == NPC_KIND_VEHICLE {
                NPC_VEHICLE_BUDGET
            } else {
                NPC_PED_BUDGET
            };
            if self.count_near(player_pos, NPC_RADIUS, claim.kind, None) >= budget {
                return Err(NPC_REJECT_BUDGET);
            }
            let radius = if claim.kind == NPC_KIND_VEHICLE {
                NPC_DUPLICATE_VEHICLE
            } else {
                NPC_DUPLICATE_PED
            };
            if self.count_near(claim.position, radius, claim.kind, Some(player)) > 0 {
                return Err(NPC_REJECT_DUPLICATE);
            }
        }
        let id = self.alloc_id();
        self.npcs.insert(
            id,
            Npc {
                id,
                kind: claim.kind,
                model: claim.model,
                owner: player,
                position: claim.position,
                velocity: Vec3::default(),
                yaw: claim.yaw,
                pitch: 0.0,
                flags: 0,
                vehicle,
                seat: if vehicle != 0 { claim.seat } else { 0 },
                last_update_ms: at_ms,
            },
        );
        self.keys.insert((player, claim.key), id);
        Ok(id)
    }

    pub fn apply_states(&mut self, player: u64, batch: &NpcStateBatch, at_ms: u64) -> usize {
        if let Some(&last) = self.last_batch_seq.get(&player) {
            if !newer(batch.seq, last) {
                return 0;
            }
        }
        self.last_batch_seq.insert(player, batch.seq);
        let mut applied = 0;
        for state in &batch.states {
            if self.apply_state(player, state, at_ms) {
                applied += 1;
            }
        }
        applied
    }

    fn apply_state(&mut self, player: u64, state: &NpcState, at_ms: u64) -> bool {
        if !state.position.is_finite()
            || !state.velocity.is_finite()
            || !state.yaw.is_finite()
            || !state.pitch.is_finite()
        {
            return false;
        }
        let vehicle_ok = state.vehicle == 0
            || self
                .npcs
                .get(&state.vehicle)
                .map_or(false, |v| v.kind == NPC_KIND_VEHICLE && v.owner == player);
        let Some(npc) = self.npcs.get_mut(&state.id) else {
            return false;
        };
        if npc.owner != player {
            return false;
        }
        let limit = if npc.kind == NPC_KIND_VEHICLE {
            MAX_VEHICLE_SPEED
        } else {
            MAX_PED_SPEED
        };
        let speed = state.velocity.distance_sq(Vec3::default()).sqrt();
        npc.position = state.position;
        npc.velocity = if speed > limit {
            Vec3::default()
        } else {
            state.velocity
        };
        npc.yaw = state.yaw;
        npc.pitch = state.pitch;
        npc.flags = state.flags;
        if npc.kind == NPC_KIND_PED {
            if vehicle_ok && state.seat <= NPC_MAX_SEAT {
                npc.vehicle = state.vehicle;
                npc.seat = if state.vehicle != 0 { state.seat } else { 0 };
            } else {
                npc.vehicle = 0;
                npc.seat = 0;
            }
        }
        npc.last_update_ms = at_ms;
        true
    }

    pub fn gone(&mut self, player: u64, ids: &[u32]) -> Option<WorldEvent> {
        let owned: Vec<u32> = ids
            .iter()
            .copied()
            .filter(|id| self.npcs.get(id).map_or(false, |n| n.owner == player))
            .collect();
        self.remove(&owned, NPC_GONE_DESPAWNED)
    }

    fn remove(&mut self, ids: &[u32], reason: u8) -> Option<WorldEvent> {
        let mut removed = Vec::new();
        for id in ids {
            if self.npcs.remove(id).is_some() {
                removed.push(*id);
            }
        }
        if removed.is_empty() {
            return None;
        }
        for npc in self.npcs.values_mut() {
            if npc.vehicle != 0 && removed.contains(&npc.vehicle) {
                npc.vehicle = 0;
                npc.seat = 0;
            }
        }
        self.keys.retain(|_, id| !removed.contains(id));
        removed.sort_unstable();
        Some(WorldEvent::NpcRemoved {
            ids: removed,
            reason,
        })
    }

    /// A player takes over shared NPC vehicle `id` (carjack or boarding).
    pub fn take_over_vehicle(&mut self, id: u32, position: Vec3) -> Option<WorldEvent> {
        let ok = self.npcs.get(&id).map_or(false, |n| {
            n.kind == NPC_KIND_VEHICLE && dist(n.position, position) <= NPC_TAKEOVER_RANGE
        });
        if !ok {
            return None;
        }
        self.remove(&[id], NPC_GONE_CLAIMED)
    }

    /// Timeouts and ownership changes. Runs at most every 500 ms.
    pub fn maintain(
        &mut self,
        players: &[(u64, Vec3)],
        left: Option<u64>,
        at_ms: u64,
    ) -> Vec<WorldEvent> {
        if left.is_none() && at_ms.saturating_sub(self.last_maintain_ms) < MAINTAIN_INTERVAL_MS {
            return Vec::new();
        }
        if left.is_none() {
            self.last_maintain_ms = at_ms;
        }
        let mut events = Vec::new();
        if let Some(player) = left {
            self.last_batch_seq.remove(&player);
            self.claim_window.remove(&player);
            self.keys.retain(|(owner, _), _| *owner != player);
        }
        if left.is_none() {
            let stale: Vec<u32> = self
                .npcs
                .values()
                .filter(|n| at_ms.saturating_sub(n.last_update_ms) > NPC_TIMEOUT_MS)
                .map(|n| n.id)
                .collect();
            events.extend(self.remove(&stale, NPC_GONE_TIMEOUT));
        }

        let owner_pos: HashMap<u64, Vec3> = players.iter().copied().collect();
        let roots: Vec<(u32, u64, Vec3)> = self
            .npcs
            .values()
            .filter(|n| n.kind == NPC_KIND_VEHICLE || n.vehicle == 0)
            .map(|n| (n.id, n.owner, n.position))
            .collect();
        let mut transfers: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
        let mut orphans = Vec::new();
        for (id, owner, position) in roots {
            let owner_ok = Some(owner) != left
                && owner_pos
                    .get(&owner)
                    .map_or(false, |p| dist(*p, position) <= NPC_OWNER_RANGE);
            if owner_ok {
                continue;
            }
            let best = players
                .iter()
                .filter(|(p, _)| *p != owner && Some(*p) != left)
                .map(|(p, pos)| (*p, dist(*pos, position)))
                .filter(|(_, d)| *d <= NPC_RADIUS)
                .min_by(|a, b| a.1.total_cmp(&b.1));
            match best {
                Some((new_owner, _)) => transfers.entry(new_owner).or_default().push(id),
                None => orphans.push(id),
            }
        }
        for (new_owner, roots) in transfers {
            let mut ids = Vec::new();
            for root in roots {
                ids.push(root);
                ids.extend(
                    self.npcs
                        .values()
                        .filter(|n| n.vehicle == root)
                        .map(|n| n.id),
                );
            }
            for id in &ids {
                if let Some(npc) = self.npcs.get_mut(id) {
                    npc.owner = new_owner;
                    npc.last_update_ms = at_ms;
                }
            }
            self.keys.retain(|_, id| !ids.contains(id));
            ids.sort_unstable();
            events.push(WorldEvent::NpcOwner {
                ids,
                owner: new_owner,
            });
        }
        if !orphans.is_empty() {
            let mut ids = orphans.clone();
            ids.extend(
                self.npcs
                    .values()
                    .filter(|n| n.vehicle != 0 && orphans.contains(&n.vehicle))
                    .map(|n| n.id),
            );
            events.extend(self.remove(&ids, NPC_GONE_NO_OWNER));
        }
        events
    }

    pub fn count(&self) -> usize {
        self.npcs.len()
    }

    pub fn all_snapshots(&self, at_ms: u64) -> Vec<NpcSnapshot> {
        self.npcs.values().map(|npc| npc.snapshot(at_ms)).collect()
    }

    pub fn snapshot_for(&self, player: u64, position: Vec3, at_ms: u64) -> NpcSnapshotBatch {
        let r2 = NPC_INTEREST * NPC_INTEREST;
        let mut near: Vec<(&Npc, f32)> = self
            .npcs
            .values()
            .filter(|n| n.owner != player)
            .map(|n| (n, n.position.distance_sq(position)))
            .filter(|(_, d)| *d <= r2)
            .collect();
        near.sort_by(|a, b| a.1.total_cmp(&b.1).then(a.0.id.cmp(&b.0.id)));
        let mut vehicles = Vec::new();
        let mut peds = Vec::new();
        for (npc, _) in &near {
            if npc.kind == NPC_KIND_VEHICLE {
                if vehicles.len() < NPC_SNAPSHOT_VEHICLES {
                    vehicles.push(npc.id);
                }
            } else if npc.vehicle == 0 && peds.len() < NPC_SNAPSHOT_PEDS {
                peds.push(npc.id);
            }
        }
        let mut npcs: Vec<NpcSnapshot> = Vec::new();
        for (npc, _) in &near {
            let include = if npc.kind == NPC_KIND_VEHICLE {
                vehicles.contains(&npc.id)
            } else if npc.vehicle == 0 {
                peds.contains(&npc.id)
            } else {
                vehicles.contains(&npc.vehicle)
            };
            if include {
                npcs.push(npc.snapshot(at_ms));
            }
        }
        let mut seated = 0;
        npcs.retain(|n| {
            if n.kind == NPC_KIND_PED && n.vehicle != 0 {
                seated += 1;
                seated <= NPC_SNAPSHOT_SEATED
            } else {
                true
            }
        });
        let others_vehicles = self.count_near(position, NPC_RADIUS, NPC_KIND_VEHICLE, Some(player));
        let others_peds = self.count_near(position, NPC_RADIUS, NPC_KIND_PED, Some(player));
        NpcSnapshotBatch {
            server_time_ms: at_ms,
            npcs,
            ped_density: (1.0 - others_peds as f32 / NPC_PED_BUDGET as f32).clamp(0.0, 1.0),
            vehicle_density: (1.0 - others_vehicles as f32 / NPC_VEHICLE_BUDGET as f32)
                .clamp(0.0, 1.0),
        }
    }
}
