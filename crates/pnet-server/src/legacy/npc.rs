//! Shared NPC population (protocol 6).
//!
//! The server does not run NPC AI. Each NPC is owned by one player whose game
//! simulates it; the registry decides which claims are accepted (budget,
//! duplicates, distance), keeps the latest state, hands NPCs to another player
//! when their owner leaves or moves away, and builds per-player snapshots.
//! See `docs/NPC_SYNC.md`.

use std::collections::{BTreeMap, HashMap};

use crate::protocol::{
    NpcClaim, NpcClaimReply, NpcSnapshot, NpcSnapshotBatch, NpcState, NpcStateBatch, Vec3,
    WorldEvent, NPC_GONE_CLAIMED, NPC_GONE_DESPAWNED, NPC_GONE_NO_OWNER, NPC_GONE_TIMEOUT,
    NPC_KIND_PED, NPC_KIND_VEHICLE, NPC_OK, NPC_REJECT_BUDGET, NPC_REJECT_DUPLICATE,
    NPC_REJECT_FULL, NPC_REJECT_INVALID, NPC_REJECT_NO_VEHICLE, NPC_REJECT_RATE,
    NPC_REJECT_TOO_FAR,
};

/// Radius around a player whose population is shared and budgeted.
pub const NPC_RADIUS: f32 = 200.0;
/// A claim may be this far from the claimer (a little past the radius, so an
/// NPC walking out of it is not refused at the edge).
pub const NPC_CLAIM_RANGE: f32 = 220.0;
/// An owner this far from its NPC hands it to a nearer player.
pub const NPC_OWNER_RANGE: f32 = 260.0;
/// Snapshot radius around the recipient.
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
/// Seated NPCs in one vehicle (network seats 0..).
pub const NPC_MAX_SEAT: u8 = 15;
/// How far from the claim position an NPC vehicle a player takes over may be.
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

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct NpcStats {
    pub peds: usize,
    pub vehicles: usize,
    pub claims_accepted: u64,
    pub claims_rejected: u64,
    pub rejected_budget: u64,
    pub rejected_duplicate: u64,
    pub ownership_changes: u64,
    pub removed: u64,
    pub timeouts: u64,
    pub takeovers: u64,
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
    stats: NpcStats,
}

/// Player positions the registry needs: (player id, position).
pub type PlayerPositions<'a> = &'a [(u64, Vec3)];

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

    #[allow(dead_code)]
    pub fn get(&self, id: u32) -> Option<&Npc> {
        self.npcs.get(&id)
    }

    pub fn stats(&self) -> NpcStats {
        let mut stats = self.stats;
        stats.peds = self
            .npcs
            .values()
            .filter(|n| n.kind == NPC_KIND_PED)
            .count();
        stats.vehicles = self.npcs.len() - stats.peds;
        stats
    }

    #[allow(dead_code)]
    pub fn owned_by(&self, player: u64) -> usize {
        self.npcs.values().filter(|n| n.owner == player).count()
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

    /// Handles one `NpcClaim` batch from `player` standing at `player_pos`.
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
            if id != 0 {
                self.stats.claims_accepted += 1;
            } else {
                self.stats.claims_rejected += 1;
                match reason {
                    NPC_REJECT_BUDGET => self.stats.rejected_budget += 1,
                    NPC_REJECT_DUPLICATE => self.stats.rejected_duplicate += 1,
                    _ => {}
                }
            }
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
            // A seated ped rides with its vehicle: no budget or duplicate
            // check of its own, but the vehicle must be ours and shared.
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

    /// Applies an owner's state batch. Returns how many states were applied.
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

    /// The owner reports NPCs that left its world.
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
        // Peds riding in a removed vehicle are on foot now.
        for npc in self.npcs.values_mut() {
            if npc.vehicle != 0 && removed.contains(&npc.vehicle) {
                npc.vehicle = 0;
                npc.seat = 0;
            }
        }
        self.keys.retain(|_, id| !removed.contains(id));
        self.stats.removed += removed.len() as u64;
        if reason == NPC_GONE_TIMEOUT {
            self.stats.timeouts += removed.len() as u64;
        }
        removed.sort_unstable();
        Some(WorldEvent::NpcRemoved {
            ids: removed,
            reason,
        })
    }

    /// A player is taking over NPC vehicle `id` (carjack or boarding) at
    /// `position`. Returns the removal event when it was a shared NPC vehicle.
    pub fn take_over_vehicle(&mut self, id: u32, position: Vec3) -> Option<WorldEvent> {
        let ok = self.npcs.get(&id).map_or(false, |n| {
            n.kind == NPC_KIND_VEHICLE && dist(n.position, position) <= NPC_TAKEOVER_RANGE
        });
        if !ok {
            return None;
        }
        self.stats.takeovers += 1;
        self.remove(&[id], NPC_GONE_CLAIMED)
    }

    /// Timeouts and ownership changes. `players` lists every connected
    /// player; `left` names a player that just disconnected (its NPCs move
    /// immediately). Runs at most every 500 ms unless a player left.
    pub fn maintain(
        &mut self,
        players: PlayerPositions,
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

        // Owners that went quiet: their NPCs left their world (or the client
        // stalled). New owners get a fresh grace period when they take over.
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
        // Roots move; seated peds follow their vehicle.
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
            self.stats.ownership_changes += ids.len() as u64;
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

    /// NPCs near `player` that someone else owns, nearest first and capped,
    /// plus the density hint for the player's own population.
    /// Every shared NPC, for the protocol 10 state frame.
    pub fn all_snapshots(&self, at_ms: u64) -> impl Iterator<Item = NpcSnapshot> + '_ {
        self.npcs.values().map(move |npc| npc.snapshot(at_ms))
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
                // Seated peds only travel with their vehicle.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ped(key: u32, x: f32, y: f32) -> NpcClaim {
        NpcClaim {
            key,
            kind: NPC_KIND_PED,
            model: 0x1111,
            position: Vec3::new(x, y, 0.0),
            yaw: 0.0,
            vehicle_key: 0,
            seat: 0,
        }
    }

    fn car(key: u32, x: f32, y: f32) -> NpcClaim {
        NpcClaim {
            key,
            kind: NPC_KIND_VEHICLE,
            model: 0x2222,
            position: Vec3::new(x, y, 0.0),
            yaw: 0.0,
            vehicle_key: 0,
            seat: 0,
        }
    }

    fn rider(key: u32, vehicle_key: u32, seat: u8, x: f32, y: f32) -> NpcClaim {
        NpcClaim {
            key,
            kind: NPC_KIND_PED,
            model: 0x3333,
            position: Vec3::new(x, y, 0.0),
            yaw: 0.0,
            vehicle_key,
            seat,
        }
    }

    fn state(id: u32, x: f32, y: f32) -> NpcState {
        NpcState {
            id,
            position: Vec3::new(x, y, 0.0),
            velocity: Vec3::new(1.0, 0.0, 0.0),
            yaw: 0.5,
            pitch: 0.0,
            flags: 256,
            vehicle: 0,
            seat: 0,
        }
    }

    const ORIGIN: Vec3 = Vec3::new(0.0, 0.0, 0.0);

    #[test]
    fn claims_are_accepted_up_to_the_budget_and_counted_for_everyone() {
        let mut reg = NpcRegistry::new();
        let claims: Vec<NpcClaim> = (1..=45).map(|k| ped(k, k as f32 * 3.0, 0.0)).collect();
        let replies = reg.claim(1, ORIGIN, &claims, 1_000);
        let accepted = replies.iter().filter(|r| r.id != 0).count();
        assert_eq!(accepted, NPC_PED_BUDGET);
        assert!(replies[44].id == 0 && replies[44].reason == NPC_REJECT_BUDGET);
        // A second player on the same street finds the budget already full.
        let replies = reg.claim(2, Vec3::new(10.0, 50.0, 0.0), &[ped(1, 10.0, 60.0)], 1_100);
        assert_eq!(replies[0].reason, NPC_REJECT_BUDGET);
        // Far away, the second player's own population is accepted.
        let far = Vec3::new(2_000.0, 0.0, 0.0);
        let replies = reg.claim(2, far, &[ped(2, 2_010.0, 0.0), car(3, 2_020.0, 0.0)], 1_200);
        assert!(replies.iter().all(|r| r.id != 0), "{replies:?}");
    }

    #[test]
    fn a_duplicate_of_another_players_npc_is_refused_but_a_repeat_claim_is_idempotent() {
        let mut reg = NpcRegistry::new();
        let first = reg.claim(1, ORIGIN, &[car(7, 10.0, 0.0)], 1_000)[0];
        assert!(first.id != 0);
        let again = reg.claim(1, ORIGIN, &[car(7, 10.0, 0.0)], 1_010)[0];
        assert_eq!(again.id, first.id);
        let dup = reg.claim(2, ORIGIN, &[car(1, 12.0, 0.0)], 1_020)[0];
        assert_eq!((dup.id, dup.reason), (0, NPC_REJECT_DUPLICATE));
        let far_enough = reg.claim(2, ORIGIN, &[car(2, 20.0, 0.0)], 1_030)[0];
        assert!(far_enough.id != 0);
    }

    #[test]
    fn seated_peds_need_their_vehicle_and_a_free_seat() {
        let mut reg = NpcRegistry::new();
        let replies = reg.claim(
            1,
            ORIGIN,
            &[
                car(10, 5.0, 5.0),
                rider(11, 10, 0, 5.0, 5.0),
                rider(12, 10, 1, 5.0, 5.0),
                rider(13, 10, 1, 5.0, 5.0),
                rider(14, 99, 0, 5.0, 5.0),
            ],
            1_000,
        );
        assert!(replies[0].id != 0 && replies[1].id != 0 && replies[2].id != 0);
        assert_eq!(replies[3].reason, NPC_REJECT_DUPLICATE);
        assert_eq!(replies[4].reason, NPC_REJECT_NO_VEHICLE);
        let driver = reg.get(replies[1].id).unwrap();
        assert_eq!((driver.vehicle, driver.seat), (replies[0].id, 0));
        // Seated peds do not use the pedestrian budget.
        let walkers: Vec<NpcClaim> = (20..60)
            .map(|k| ped(k, (k - 20) as f32 * 3.0, -20.0))
            .collect();
        let replies = reg.claim(1, ORIGIN, &walkers, 1_100);
        assert_eq!(replies.iter().filter(|r| r.id != 0).count(), NPC_PED_BUDGET);
    }

    #[test]
    fn far_bad_and_flooding_claims_are_refused() {
        let mut reg = NpcRegistry::new();
        assert_eq!(
            reg.claim(1, ORIGIN, &[ped(1, 500.0, 0.0)], 1_000)[0].reason,
            NPC_REJECT_TOO_FAR
        );
        let mut bad = ped(2, 1.0, 0.0);
        bad.position.x = f32::NAN;
        assert_eq!(
            reg.claim(1, ORIGIN, &[bad], 1_000)[0].reason,
            NPC_REJECT_INVALID
        );
        let flood: Vec<NpcClaim> = (100..200)
            .map(|k| car(k, 3_000.0 + k as f32 * 5.0, 0.0))
            .collect();
        let replies = reg.claim(1, Vec3::new(3_500.0, 0.0, 0.0), &flood, 1_000);
        assert!(replies.iter().any(|r| r.reason == NPC_REJECT_RATE));
    }

    #[test]
    fn only_the_owner_moves_an_npc_and_old_batches_are_dropped() {
        let mut reg = NpcRegistry::new();
        let id = reg.claim(1, ORIGIN, &[ped(1, 1.0, 0.0)], 1_000)[0].id;
        let batch = |seq, x| NpcStateBatch {
            seq,
            states: vec![state(id, x, 0.0)],
        };
        assert_eq!(reg.apply_states(1, &batch(5, 3.0), 1_100), 1);
        assert_eq!(reg.apply_states(1, &batch(4, 9.0), 1_200), 0);
        assert_eq!(reg.apply_states(2, &batch(9, 9.0), 1_200), 0);
        assert_eq!(reg.get(id).unwrap().position.x, 3.0);
        assert_eq!(reg.get(id).unwrap().flags, 256);
    }

    #[test]
    fn snapshots_show_other_owners_npcs_with_seated_peds_and_a_density_hint() {
        let mut reg = NpcRegistry::new();
        let r = reg.claim(
            1,
            ORIGIN,
            &[
                car(1, 30.0, 0.0),
                rider(2, 1, 0, 30.0, 0.0),
                ped(3, 40.0, 0.0),
            ],
            1_000,
        );
        let snap = reg.snapshot_for(1, ORIGIN, 1_050);
        assert!(
            snap.npcs.is_empty(),
            "owners do not get their own NPCs back"
        );
        let snap = reg.snapshot_for(2, Vec3::new(10.0, 0.0, 0.0), 1_050);
        assert_eq!(snap.npcs.len(), 3);
        let driver = snap.npcs.iter().find(|n| n.id == r[1].id).unwrap();
        assert_eq!((driver.vehicle, driver.seat, driver.owner), (r[0].id, 0, 1));
        assert_eq!(driver.age_ms, 50);
        assert!((snap.vehicle_density - (1.0 - 1.0 / 24.0)).abs() < 1e-4);
        assert!((snap.ped_density - (1.0 - 1.0 / 40.0)).abs() < 1e-4);
        let far = reg.snapshot_for(2, Vec3::new(1_000.0, 0.0, 0.0), 1_050);
        assert!(far.npcs.is_empty());
        assert_eq!(far.ped_density, 1.0);
    }

    #[test]
    fn a_leaving_owner_hands_npcs_to_the_nearest_player_and_vehicles_keep_their_riders() {
        let mut reg = NpcRegistry::new();
        let r = reg.claim(
            1,
            ORIGIN,
            &[
                car(1, 50.0, 0.0),
                rider(2, 1, 0, 50.0, 0.0),
                ped(3, -20.0, 0.0),
            ],
            1_000,
        );
        let players = [
            (2u64, Vec3::new(60.0, 0.0, 0.0)),
            (3u64, Vec3::new(150.0, 0.0, 0.0)),
        ];
        let events = reg.maintain(&players, Some(1), 1_100);
        let owner_event = events
            .iter()
            .find_map(|e| match e {
                WorldEvent::NpcOwner { ids, owner } => Some((ids.clone(), *owner)),
                _ => None,
            })
            .expect("ownership event");
        assert_eq!(owner_event.1, 2);
        assert!(
            owner_event.0.contains(&r[0].id)
                && owner_event.0.contains(&r[1].id)
                && owner_event.0.contains(&r[2].id)
        );
        assert!(reg
            .get(r[1].id)
            .map_or(false, |n| n.owner == 2 && n.vehicle == r[0].id));
    }

    #[test]
    fn an_owner_that_walks_away_hands_over_and_npcs_nobody_is_near_are_removed() {
        let mut reg = NpcRegistry::new();
        let r = reg.claim(1, ORIGIN, &[ped(1, 10.0, 0.0), ped(2, -150.0, 0.0)], 1_000);
        // Player 1 moved 300 m away; player 2 stands near the first NPC only.
        let players = [
            (1u64, Vec3::new(300.0, 0.0, 0.0)),
            (2u64, Vec3::new(20.0, 0.0, 0.0)),
        ];
        let events = reg.maintain(&players, None, 1_600);
        assert!(events.iter().any(
            |e| matches!(e, WorldEvent::NpcOwner { ids, owner: 2 } if ids.contains(&r[0].id))
        ));
        assert_eq!(reg.get(r[0].id).unwrap().owner, 2);
        // The second NPC is within 200 m of player 2 too (170 m), so it moves as well.
        assert_eq!(reg.get(r[1].id).unwrap().owner, 2);
        // Now everyone leaves the area: nobody within 200 m.
        let players = [
            (1u64, Vec3::new(5_000.0, 0.0, 0.0)),
            (2u64, Vec3::new(5_000.0, 10.0, 0.0)),
        ];
        let events = reg.maintain(&players, None, 2_200);
        assert!(events.iter().any(
            |e| matches!(e, WorldEvent::NpcRemoved { reason, .. } if *reason == NPC_GONE_NO_OWNER)
        ));
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn silent_npcs_time_out_and_gone_reports_remove_only_owned_npcs() {
        let mut reg = NpcRegistry::new();
        let r = reg.claim(
            1,
            ORIGIN,
            &[ped(1, 1.0, 0.0), ped(2, 9.0, 0.0), ped(3, 18.0, 0.0)],
            1_000,
        );
        assert!(reg.gone(2, &[r[0].id]).is_none());
        let event = reg.gone(1, &[r[0].id]).unwrap();
        assert!(
            matches!(event, WorldEvent::NpcRemoved { ref ids, reason } if ids == &vec![r[0].id] && reason == NPC_GONE_DESPAWNED)
        );
        let players = [(1u64, ORIGIN)];
        reg.apply_states(
            1,
            &NpcStateBatch {
                seq: 1,
                states: vec![state(r[1].id, 9.0, 0.0)],
            },
            3_500,
        );
        let events = reg.maintain(&players, None, 4_100);
        assert!(events.iter().any(|e| matches!(e, WorldEvent::NpcRemoved { ids, reason } if ids == &vec![r[2].id] && *reason == NPC_GONE_TIMEOUT)));
        assert!(reg.get(r[1].id).is_some());
    }

    #[test]
    fn taking_over_an_npc_vehicle_puts_its_riders_on_foot() {
        let mut reg = NpcRegistry::new();
        let r = reg.claim(
            1,
            ORIGIN,
            &[car(1, 30.0, 0.0), rider(2, 1, 0, 30.0, 0.0)],
            1_000,
        );
        assert!(reg
            .take_over_vehicle(r[0].id, Vec3::new(100.0, 0.0, 0.0))
            .is_none());
        let event = reg
            .take_over_vehicle(r[0].id, Vec3::new(31.0, 0.0, 0.0))
            .unwrap();
        assert!(
            matches!(event, WorldEvent::NpcRemoved { reason, .. } if reason == NPC_GONE_CLAIMED)
        );
        let driver = reg.get(r[1].id).unwrap();
        assert_eq!((driver.vehicle, driver.seat), (0, 0));
    }
}
