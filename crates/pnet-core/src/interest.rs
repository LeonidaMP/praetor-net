//! Interest management and update prioritization for prioritized snapshots.
//!
//! Two separate decisions are made for every viewer and frame:
//!
//! * **Membership** (who the viewer sees). Candidates within `radius_m` may
//!   enter; members leave only beyond `radius_m + hysteresis_m`, so a player
//!   walking along the edge does not flicker. At most `max_members` are kept,
//!   nearest first, with a rank bonus for current members so a crowd does not
//!   churn the set. At most `enter_budget` new members are admitted per frame,
//!   so a join wave is spread over frames instead of landing in one.
//! * **Freshness** (whose state is sent this frame). Every member carries a
//!   priority accumulator that grows each frame by its tier weight: a distance
//!   band, promoted one band for fast movers. The largest accumulators are
//!   sent within `update_budget`. A member whose tier interval has elapsed is
//!   forced, so nothing starves: staleness is bounded by the tier interval
//!   unless the forced set alone exceeds the budget (counted in the stats).
//!
//! Baselines are protected. Entities that the acknowledged base frame does not
//! contain, and renames, are always sent because the client cannot rebuild
//! them otherwise. A keyframe (every `keyframe_interval` frames, after a NACK,
//! when the base is unknown, or when the forced set would not fit) lists every
//! member and is never cut by the budget. Low-priority deferral therefore
//! never leaves a late-joining or recovering client without a full picture.

use std::collections::{BTreeMap, HashMap, VecDeque};

/// One distance band.
#[derive(Clone, Copy, Debug)]
pub struct Tier {
    /// Upper bound of the band (horizontal metres). The last tier is open.
    pub max_dist_m: f32,
    /// A member of this band is sent at least every `interval` frames.
    pub interval: u32,
    /// Accumulator growth per frame.
    pub weight: f32,
}

#[derive(Clone, Debug)]
pub struct InterestConfig {
    pub radius_m: f32,
    pub hysteresis_m: f32,
    pub max_members: usize,
    pub update_budget: usize,
    pub enter_budget: usize,
    pub tiers: [Tier; 3],
    /// Above this speed a member moves one tier closer and its weight grows.
    pub fast_mps: f32,
    pub keyframe_interval: u32,
    /// Byte budget of one delta frame (header included). A delta whose
    /// forced part does not fit becomes a keyframe, which may fragment.
    pub byte_budget: usize,
    /// Current members rank this many metres closer than they are.
    pub rank_bonus_m: f32,
    /// Sent frames kept for base lookup.
    pub history: usize,
}

impl Default for InterestConfig {
    fn default() -> Self {
        Self {
            radius_m: 150.0,
            hysteresis_m: 20.0,
            max_members: 64,
            update_budget: 24,
            enter_budget: 8,
            tiers: [
                Tier {
                    max_dist_m: 35.0,
                    interval: 1,
                    weight: 6.0,
                },
                Tier {
                    max_dist_m: 90.0,
                    interval: 3,
                    weight: 2.0,
                },
                Tier {
                    max_dist_m: f32::INFINITY,
                    interval: 8,
                    weight: 1.0,
                },
            ],
            fast_mps: 12.0,
            keyframe_interval: crate::proto::KEYFRAME_INTERVAL,
            byte_budget: crate::packet::MAX_PLAIN,
            rank_bonus_m: 10.0,
            history: 24,
        }
    }
}

impl InterestConfig {
    pub fn leave_radius_m(&self) -> f32 {
        self.radius_m + self.hysteresis_m.max(0.0)
    }

    /// Relative positions use decimetres when the leave radius does not fit
    /// the centimetre range of an i16.
    pub fn decimetres(&self) -> bool {
        self.leave_radius_m() > 320.0
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(self.radius_m.is_finite() && self.radius_m > 0.0 && self.radius_m <= 3000.0) {
            return Err("interest radius must be in (0, 3000] m".into());
        }
        if self.max_members == 0 || self.max_members > 255 {
            return Err("interest members must be 1..=255".into());
        }
        if self.update_budget == 0 || self.enter_budget == 0 {
            return Err("interest budgets must be at least 1".into());
        }
        if self
            .tiers
            .iter()
            .any(|tier| tier.interval == 0 || !(tier.weight > 0.0))
        {
            return Err("interest tiers need an interval >= 1 and a weight > 0".into());
        }
        if self.keyframe_interval == 0 || self.history < 4 {
            return Err("keyframe interval must be >= 1 and history >= 4".into());
        }
        Ok(())
    }

    fn tier_of(&self, dist_m: f32, speed_mps: f32) -> usize {
        let mut tier = self
            .tiers
            .iter()
            .position(|tier| dist_m <= tier.max_dist_m)
            .unwrap_or(self.tiers.len() - 1);
        if speed_mps > self.fast_mps && tier > 0 {
            tier -= 1;
        }
        tier
    }
}

/// An entity as the planner sees it.
#[derive(Clone, Copy, Debug)]
pub struct Candidate {
    pub id: u32,
    /// Squared horizontal distance to the viewer.
    pub dist_sq: f32,
    pub speed_mps: f32,
}

#[derive(Clone, Copy, Debug)]
struct Member {
    acc: f32,
    /// Frames since this member's state was last sent.
    since: u32,
    tier: u8,
}

/// What one frame sends to one viewer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Plan {
    pub tick: u32,
    pub keyframe: bool,
    pub base_tick: u32,
    pub renamed: Vec<(u32, u32)>,
    pub removed: Vec<u32>,
    /// Entities whose fresh state goes in this frame.
    pub updates: Vec<u32>,
}

/// Why a keyframe was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyReason {
    First,
    Periodic,
    Nack,
    BaseLost,
    Overflow,
}

/// Counters of one viewer. The server sums them over sessions.
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct InterestStats {
    pub frames: u64,
    pub keyframes: u64,
    pub key_periodic: u64,
    pub key_nack: u64,
    pub key_base_lost: u64,
    pub key_overflow: u64,
    pub updates: u64,
    pub forced_new: u64,
    pub forced_stale: u64,
    pub renames: u64,
    pub entered: u64,
    pub enter_deferred: u64,
    pub left: u64,
    pub evicted_by_rank: u64,
    /// Members whose tier interval passed but the budget had no room.
    pub stale_overflow: u64,
    pub members_sum: u64,
    /// Largest `since` (frames) of any member when it was finally sent.
    pub max_since: u64,
}

impl InterestStats {
    pub fn add(&mut self, other: &InterestStats) {
        self.frames += other.frames;
        self.keyframes += other.keyframes;
        self.key_periodic += other.key_periodic;
        self.key_nack += other.key_nack;
        self.key_base_lost += other.key_base_lost;
        self.key_overflow += other.key_overflow;
        self.updates += other.updates;
        self.forced_new += other.forced_new;
        self.forced_stale += other.forced_stale;
        self.renames += other.renames;
        self.entered += other.entered;
        self.enter_deferred += other.enter_deferred;
        self.left += other.left;
        self.evicted_by_rank += other.evicted_by_rank;
        self.stale_overflow += other.stale_overflow;
        self.members_sum += other.members_sum;
        self.max_since = self.max_since.max(other.max_since);
    }
}

struct SentFrame {
    tick: u32,
    /// Sorted member ids.
    members: Vec<u32>,
}

/// Per-viewer interest state. It lives in the session and is touched only by
/// the sender thread that owns the session during a snapshot pass.
pub struct ViewerState {
    members: BTreeMap<u32, Member>,
    sent: VecDeque<SentFrame>,
    frames_since_key: u32,
    first: bool,
    pub stats: InterestStats,
}

impl Default for ViewerState {
    fn default() -> Self {
        Self::new()
    }
}

impl ViewerState {
    pub fn new() -> Self {
        Self {
            members: BTreeMap::new(),
            sent: VecDeque::new(),
            frames_since_key: 0,
            first: true,
            stats: InterestStats::default(),
        }
    }

    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    pub fn is_member(&self, id: u32) -> bool {
        self.members.contains_key(&id)
    }

    /// Plan one frame.
    ///
    /// * `candidates`: entities within `radius_m` of the viewer (the viewer
    ///   itself excluded), from the caller's spatial grid.
    /// * `member_now`: current distance and speed of an existing member, or
    ///   `None` when it no longer exists under that id.
    /// * `renamed_to`: the new id of an entity whose id changed (a shard
    ///   handoff), keyed by the old id.
    /// * `acked_base`: the newest frame tick the client acknowledged.
    #[allow(clippy::too_many_arguments)]
    pub fn plan(
        &mut self,
        cfg: &InterestConfig,
        tick: u32,
        candidates: &[Candidate],
        member_now: &dyn Fn(u32) -> Option<Candidate>,
        renamed_to: &HashMap<u32, u32>,
        acked_base: Option<u32>,
        nack: bool,
    ) -> Plan {
        let leave_sq = cfg.leave_radius_m() * cfg.leave_radius_m();
        let mut plan = Plan {
            tick,
            ..Default::default()
        };
        // 1. Existing members: follow renames, drop the gone and the far.
        let mut renamed_now: Vec<(u32, u32)> = Vec::new();
        let ids: Vec<u32> = self.members.keys().copied().collect();
        let mut current: HashMap<u32, Candidate> = HashMap::with_capacity(ids.len() + 8);
        for id in ids {
            let mut found = member_now(id);
            if found.is_none() {
                if let Some(&to) = renamed_to.get(&id) {
                    if let Some(now) = member_now(to) {
                        if !self.members.contains_key(&to) {
                            let member = self.members.remove(&id).expect("member exists");
                            self.members.insert(to, member);
                            renamed_now.push((id, to));
                            current.insert(to, now);
                            continue;
                        }
                    }
                }
            }
            match found.take() {
                Some(now) if now.dist_sq <= leave_sq => {
                    current.insert(id, now);
                }
                _ => {
                    self.members.remove(&id);
                    self.stats.left += 1;
                }
            }
        }
        self.stats.renames += renamed_now.len() as u64;

        // 2. Rank members and newcomers together: nearest first, members get
        //    a bonus, at most `max_members` survive.
        let bonus = cfg.rank_bonus_m.max(0.0);
        let mut ranked: Vec<(f32, u32, bool)> =
            Vec::with_capacity(current.len() + candidates.len());
        for (id, now) in &current {
            ranked.push((now.dist_sq.max(0.0).sqrt() - bonus, *id, true));
        }
        for candidate in candidates {
            if current.contains_key(&candidate.id) || self.members.contains_key(&candidate.id) {
                continue;
            }
            ranked.push((candidate.dist_sq.max(0.0).sqrt(), candidate.id, false));
        }
        let cap = cfg.max_members.max(1);
        if ranked.len() > cap {
            ranked.select_nth_unstable_by(cap - 1, |a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            for (_, id, member) in ranked.drain(cap..) {
                if member {
                    self.members.remove(&id);
                    current.remove(&id);
                    self.stats.evicted_by_rank += 1;
                }
            }
        }
        // 3. Newcomers, nearest first, within the enter budget.
        let mut newcomers: Vec<(f32, u32)> = ranked
            .iter()
            .filter(|(_, _, member)| !member)
            .map(|(rank, id, _)| (*rank, *id))
            .collect();
        newcomers.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        let admit = newcomers.len().min(cfg.enter_budget.max(1));
        self.stats.enter_deferred += (newcomers.len() - admit) as u64;
        for (_, id) in newcomers.into_iter().take(admit) {
            let Some(candidate) = candidates.iter().find(|c| c.id == id).copied() else {
                continue;
            };
            self.members.insert(
                id,
                Member {
                    acc: 0.0,
                    since: u32::MAX / 2,
                    tier: 0,
                },
            );
            current.insert(id, candidate);
            self.stats.entered += 1;
        }

        // 4. Accumulators and tiers.
        for (id, member) in self.members.iter_mut() {
            let Some(now) = current.get(id) else { continue };
            let dist = now.dist_sq.max(0.0).sqrt();
            let tier = cfg.tier_of(dist, now.speed_mps);
            member.tier = tier as u8;
            let speed_boost = if cfg.fast_mps > 0.0 {
                (now.speed_mps / cfg.fast_mps).clamp(0.0, 2.0)
            } else {
                0.0
            };
            member.acc += cfg.tiers[tier].weight * (1.0 + speed_boost);
            member.since = member.since.saturating_add(1);
        }
        self.stats.frames += 1;
        self.stats.members_sum += self.members.len() as u64;

        // 5. Base and keyframe decision.
        let base =
            acked_base.and_then(|tick| self.sent.iter().rev().find(|sent| sent.tick == tick));
        let mut reason = if self.first {
            Some(KeyReason::First)
        } else if nack {
            Some(KeyReason::Nack)
        } else if base.is_none() {
            Some(KeyReason::BaseLost)
        } else if self.frames_since_key >= cfg.keyframe_interval {
            Some(KeyReason::Periodic)
        } else {
            None
        };
        let unit_vel = |id: &u32| current.get(id).is_some_and(|c| c.speed_mps > 0.25);
        let mut members: Vec<u32> = self.members.keys().copied().collect();
        members.sort_unstable();

        if reason.is_none() {
            let base = base.expect("checked");
            plan.base_tick = base.tick;
            // Removed: in the base, not a member now, not renamed away.
            let renamed_from: HashMap<u32, u32> = renamed_now.iter().copied().collect();
            for id in &base.members {
                if members.binary_search(id).is_err() {
                    match renamed_from.get(id) {
                        Some(to) => plan.renamed.push((*id, *to)),
                        None => plan.removed.push(*id),
                    }
                }
            }
            // A rename that happened in an earlier, unacknowledged frame is
            // still unknown to this base: resend it while the base predates it.
            for (from, to) in renamed_to {
                if base.members.binary_search(from).is_ok()
                    && members.binary_search(to).is_ok()
                    && !plan.renamed.iter().any(|(f, _)| f == from)
                {
                    if let Some(at) = plan.removed.iter().position(|id| id == from) {
                        plan.removed.remove(at);
                        plan.renamed.push((*from, *to));
                    }
                }
            }
            // Forced for consistency: members the base lacks, rename targets.
            let mut forced: Vec<u32> = Vec::new();
            for id in &members {
                if base.members.binary_search(id).is_err() {
                    forced.push(*id);
                }
            }
            for (_, to) in &plan.renamed {
                if !forced.contains(to) {
                    forced.push(*to);
                }
            }
            self.stats.forced_new += forced.len() as u64;
            let mut bytes =
                crate::proto::PFRAME_HDR + 3 + plan.renamed.len() * 4 + plan.removed.len() * 2;
            let entry_bytes = |id: &u32| {
                if unit_vel(id) {
                    crate::proto::PENTRY_VEL_BYTES
                } else {
                    crate::proto::PENTRY_BYTES
                }
            };
            for id in &forced {
                bytes += entry_bytes(id);
            }
            if bytes > cfg.byte_budget || forced.len() > 255 || plan.removed.len() > 255 {
                reason = Some(KeyReason::Overflow);
            } else {
                plan.updates = forced;
                // Bounded staleness: members whose interval elapsed, longest
                // waiting first, then the largest accumulators.
                let budget = cfg.update_budget.max(plan.updates.len());
                let mut stale: Vec<(u32, u32)> = self
                    .members
                    .iter()
                    .filter(|(id, member)| {
                        member.since >= cfg.tiers[member.tier as usize].interval
                            && !plan.updates.contains(id)
                    })
                    .map(|(id, member)| (member.since, *id))
                    .collect();
                stale.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
                for (_, id) in stale {
                    let cost = entry_bytes(&id);
                    if plan.updates.len() >= budget || bytes + cost > cfg.byte_budget {
                        self.stats.stale_overflow += 1;
                        continue;
                    }
                    bytes += cost;
                    plan.updates.push(id);
                    self.stats.forced_stale += 1;
                }
                let mut optional: Vec<(f32, u32)> = self
                    .members
                    .iter()
                    .filter(|(id, _)| !plan.updates.contains(id))
                    .map(|(id, member)| (member.acc, *id))
                    .collect();
                optional.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
                for (_, id) in optional {
                    let cost = entry_bytes(&id);
                    if plan.updates.len() >= budget || bytes + cost > cfg.byte_budget {
                        break;
                    }
                    bytes += cost;
                    plan.updates.push(id);
                }
            }
        }

        if let Some(reason) = reason {
            plan.keyframe = true;
            plan.base_tick = 0;
            plan.renamed.clear();
            plan.removed.clear();
            plan.updates = members.clone();
            self.stats.keyframes += 1;
            match reason {
                KeyReason::Periodic => self.stats.key_periodic += 1,
                KeyReason::Nack => self.stats.key_nack += 1,
                KeyReason::BaseLost => self.stats.key_base_lost += 1,
                KeyReason::Overflow => self.stats.key_overflow += 1,
                KeyReason::First => {}
            }
            self.frames_since_key = 0;
            self.first = false;
        } else {
            self.frames_since_key += 1;
        }

        for id in &plan.updates {
            if let Some(member) = self.members.get_mut(id) {
                if member.since < u32::MAX / 4 {
                    self.stats.max_since = self.stats.max_since.max(member.since as u64);
                }
                member.acc = 0.0;
                member.since = 0;
            }
        }
        self.stats.updates += plan.updates.len() as u64;
        self.sent.push_back(SentFrame { tick, members });
        while self.sent.len() > cfg.history.max(4) {
            self.sent.pop_front();
        }
        plan
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// A tiny world: id -> (x, z, speed).
    struct Toy {
        entities: RefCell<HashMap<u32, (f32, f32, f32)>>,
        viewer: (f32, f32),
    }

    impl Toy {
        fn new(viewer: (f32, f32)) -> Self {
            Self {
                entities: RefCell::new(HashMap::new()),
                viewer,
            }
        }
        fn put(&self, id: u32, x: f32, z: f32, speed: f32) {
            self.entities.borrow_mut().insert(id, (x, z, speed));
        }
        fn remove(&self, id: u32) {
            self.entities.borrow_mut().remove(&id);
        }
        fn cand(&self, id: u32) -> Option<Candidate> {
            let (x, z, speed) = *self.entities.borrow().get(&id)?;
            let dx = x - self.viewer.0;
            let dz = z - self.viewer.1;
            Some(Candidate {
                id,
                dist_sq: dx * dx + dz * dz,
                speed_mps: speed,
            })
        }
        fn within(&self, radius: f32) -> Vec<Candidate> {
            let ids: Vec<u32> = self.entities.borrow().keys().copied().collect();
            let mut out: Vec<Candidate> = ids
                .into_iter()
                .filter_map(|id| self.cand(id))
                .filter(|c| c.dist_sq <= radius * radius)
                .collect();
            out.sort_by_key(|c| c.id);
            out
        }
    }

    /// A client that applies plans like `view` does, by id only.
    #[derive(Default)]
    struct Mirror {
        frames: BTreeMap<u32, (Vec<u32>, HashMap<u32, u32>)>,
    }

    impl Mirror {
        /// Returns false when the base is missing (the client would NACK).
        fn apply(&mut self, plan: &Plan) -> bool {
            let (mut members, mut fresh) = if plan.keyframe {
                (Vec::new(), HashMap::new())
            } else {
                match self.frames.get(&plan.base_tick) {
                    Some(base) => base.clone(),
                    None => return false,
                }
            };
            for (from, to) in &plan.renamed {
                if let Some(at) = members.iter().position(|id| id == from) {
                    members[at] = *to;
                    if let Some(tick) = fresh.remove(from) {
                        fresh.insert(*to, tick);
                    }
                }
            }
            members.retain(|id| !plan.removed.contains(id));
            for id in &plan.updates {
                if !members.contains(id) {
                    members.push(*id);
                }
                fresh.insert(*id, plan.tick);
            }
            members.sort_unstable();
            self.frames.insert(plan.tick, (members, fresh));
            true
        }
    }

    fn run(
        toy: &Toy,
        cfg: &InterestConfig,
        viewer: &mut ViewerState,
        tick: u32,
        acked: Option<u32>,
        renames: &HashMap<u32, u32>,
    ) -> Plan {
        let candidates = toy.within(cfg.radius_m);
        viewer.plan(
            cfg,
            tick,
            &candidates,
            &|id| toy.cand(id),
            renames,
            acked,
            false,
        )
    }

    #[test]
    fn crowd_is_capped_nearest_first_and_enters_in_waves() {
        let cfg = InterestConfig::default();
        let toy = Toy::new((0.0, 0.0));
        for id in 1..=500u32 {
            let angle = id as f32 * 0.7;
            let dist = 5.0 + (id as f32 % 140.0);
            toy.put(id, angle.cos() * dist, angle.sin() * dist, 1.0);
        }
        let mut viewer = ViewerState::new();
        let mut acked = None;
        let mut entered = Vec::new();
        for tick in 1..=20u32 {
            run(&toy, &cfg, &mut viewer, tick, acked, &HashMap::new());
            entered.push(viewer.member_count());
            acked = Some(tick);
            assert!(viewer.member_count() <= cfg.max_members);
        }
        // 8 per frame until the cap.
        assert_eq!(entered[0], 8);
        assert_eq!(entered[1], 16);
        assert_eq!(*entered.last().unwrap(), cfg.max_members);
        // The members are the nearest 64.
        let mut dists: Vec<(f32, u32)> = (1..=500u32)
            .map(|id| (toy.cand(id).unwrap().dist_sq, id))
            .collect();
        dists.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        let farthest_member = viewer
            .members
            .keys()
            .map(|id| toy.cand(*id).unwrap().dist_sq)
            .fold(0.0f32, f32::max);
        assert!(farthest_member <= dists[cfg.max_members + 8].0);
    }

    #[test]
    fn hysteresis_keeps_an_edge_walker() {
        let cfg = InterestConfig::default();
        let toy = Toy::new((0.0, 0.0));
        toy.put(1, 140.0, 0.0, 1.0);
        let mut viewer = ViewerState::new();
        run(&toy, &cfg, &mut viewer, 1, None, &HashMap::new());
        assert!(viewer.is_member(1));
        for (tick, x) in [(2u32, 155.0f32), (3, 168.0), (4, 152.0)] {
            toy.put(1, x, 0.0, 1.0);
            run(
                &toy,
                &cfg,
                &mut viewer,
                tick,
                Some(tick - 1),
                &HashMap::new(),
            );
            assert!(viewer.is_member(1), "left at x={x}");
        }
        toy.put(1, 175.0, 0.0, 1.0);
        let plan = run(&toy, &cfg, &mut viewer, 5, Some(4), &HashMap::new());
        assert!(!viewer.is_member(1));
        assert_eq!(plan.removed, vec![1]);
    }

    #[test]
    fn staleness_is_bounded_by_the_tier_interval() {
        let cfg = InterestConfig::default();
        let toy = Toy::new((0.0, 0.0));
        // 48 members in all three bands; budget 24 < 48, forced load ~22.
        for id in 1..=48u32 {
            let dist = 10.0 + (id as f32 - 1.0) * 2.1;
            toy.put(id, dist, 0.0, 2.0);
        }
        let mut viewer = ViewerState::new();
        let mut client = Mirror::default();
        let mut last_fresh: HashMap<u32, u32> = HashMap::new();
        let mut worst: HashMap<u32, u32> = HashMap::new();
        let mut acked = None;
        for tick in 1..=200u32 {
            let plan = run(&toy, &cfg, &mut viewer, tick, acked, &HashMap::new());
            assert!(client.apply(&plan));
            acked = Some(tick);
            for id in &plan.updates {
                if let Some(prev) = last_fresh.insert(*id, tick) {
                    let gap = tick - prev;
                    let entry = worst.entry(*id).or_insert(0);
                    *entry = (*entry).max(gap);
                }
            }
        }
        assert_eq!(viewer.stats.stale_overflow, 0);
        for id in 1..=48u32 {
            let dist = 10.0 + (id as f32 - 1.0) * 2.1;
            let interval = cfg.tiers[cfg.tier_of(dist, 2.0)].interval;
            let gap = worst.get(&id).copied().unwrap_or(0);
            assert!(
                gap <= interval,
                "id {id} at {dist} m waited {gap} > {interval}"
            );
        }
    }

    #[test]
    fn lost_acks_keep_the_client_consistent() {
        let cfg = InterestConfig::default();
        let toy = Toy::new((0.0, 0.0));
        for id in 1..=40u32 {
            toy.put(id, id as f32 * 3.0, 0.0, 1.0);
        }
        let mut viewer = ViewerState::new();
        let mut client = Mirror::default();
        let mut acked: Option<u32> = None;
        let mut rng = 7u32;
        for tick in 1..=300u32 {
            // Churn: entities come and go.
            rng = rng.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let id = 1 + (rng >> 16) % 60;
            if rng & 1 == 0 {
                toy.remove(id);
            } else {
                toy.put(id, ((rng >> 8) % 160) as f32, 0.0, 1.0);
            }
            let plan = run(&toy, &cfg, &mut viewer, tick, acked, &HashMap::new());
            // Lose about a third of the frames; ack only some received ones.
            let delivered = (rng >> 3) % 3 != 0;
            if delivered && client.apply(&plan) {
                let mut server_members: Vec<u32> = viewer.members.keys().copied().collect();
                server_members.sort_unstable();
                assert_eq!(client.frames[&tick].0, server_members, "tick {tick}");
                if (rng >> 5) % 2 == 0 {
                    acked = Some(tick);
                }
            }
        }
        assert!(viewer.stats.keyframes >= 2);
    }

    #[test]
    fn a_rename_keeps_the_member_and_forces_its_state() {
        let cfg = InterestConfig::default();
        let toy = Toy::new((0.0, 0.0));
        toy.put(5, 20.0, 0.0, 1.0);
        let mut viewer = ViewerState::new();
        let mut client = Mirror::default();
        let plan = run(&toy, &cfg, &mut viewer, 1, None, &HashMap::new());
        assert!(client.apply(&plan));
        // Handoff: entity 5 becomes ghost 9000.
        toy.remove(5);
        toy.put(9000, 21.0, 0.0, 1.0);
        let renames: HashMap<u32, u32> = [(5u32, 9000u32)].into_iter().collect();
        let plan = run(&toy, &cfg, &mut viewer, 2, Some(1), &renames);
        assert_eq!(plan.renamed, vec![(5, 9000)]);
        assert!(plan.removed.is_empty());
        assert!(plan.updates.contains(&9000));
        assert!(client.apply(&plan));
        assert_eq!(client.frames[&2].0, vec![9000]);
        // The ack of frame 1 is all the server has: the rename is resent.
        let plan = run(&toy, &cfg, &mut viewer, 3, Some(1), &renames);
        assert_eq!(plan.renamed, vec![(5, 9000)]);
        assert!(client.apply(&plan));
        let plan = run(&toy, &cfg, &mut viewer, 4, Some(3), &renames);
        assert!(plan.renamed.is_empty());
        assert!(client.apply(&plan));
    }

    #[test]
    fn fast_movers_are_promoted() {
        let cfg = InterestConfig::default();
        assert_eq!(cfg.tier_of(100.0, 1.0), 2);
        assert_eq!(cfg.tier_of(100.0, 30.0), 1);
        assert_eq!(cfg.tier_of(10.0, 30.0), 0);
    }
}
