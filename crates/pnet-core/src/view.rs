//! Client-side reconstruction of prioritized snapshots.
//!
//! A prioritized frame names its acknowledged base and carries fresh state
//! only for some members (see `interest`). The client rebuilds the full view:
//!
//! * membership comes from the base frame plus the frame's renames, removals
//!   and updates, so it always equals the server's membership for that tick;
//! * a member without fresh state keeps the newest state the client has seen
//!   for it, in the base or in any later frame, so a lost or out-of-order
//!   delta never moves an entity back in time;
//! * between updates an entity is extrapolated from its velocity, for at most
//!   `max_extrapolate_ms`;
//! * a correction (the difference between where the client predicted the
//!   entity and where the server now says it is) is blended out over
//!   `blend_ms` instead of snapping, unless it is larger than `snap_m`
//!   (a teleport). A rename (shard handoff) keeps the entity's smoothing.
//!
//! [`ViewStats`] measures what a player would notice: correction sizes,
//! snaps, the age of the state on screen, and handoff jumps.

use std::collections::{BTreeMap, HashMap, VecDeque};

use crate::proto::PFrame;

/// Frames kept for base lookup. At 20 Hz, 1.6 s.
pub const VIEW_HISTORY: usize = 32;

#[derive(Clone, Copy, Debug)]
pub struct SmoothConfig {
    pub max_extrapolate_ms: u64,
    pub snap_m: f32,
    pub blend_ms: f32,
}

impl Default for SmoothConfig {
    fn default() -> Self {
        Self {
            max_extrapolate_ms: 500,
            snap_m: 4.0,
            blend_ms: 120.0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RemoteEntity {
    pub id: u16,
    /// Absolute position, authoritative at `at_ms`.
    pub pos: [f32; 3],
    pub vel: [f32; 3],
    pub yaw_deg: f32,
    pub flags: u8,
    /// Server time of this state.
    pub at_ms: u64,
}

impl RemoteEntity {
    /// Where this state puts the entity at `now_ms`, extrapolated.
    pub fn predict(&self, now_ms: u64, max_extrapolate_ms: u64) -> [f32; 3] {
        let dt = now_ms.saturating_sub(self.at_ms).min(max_extrapolate_ms) as f32 / 1000.0;
        [
            self.pos[0] + self.vel[0] * dt,
            self.pos[1] + self.vel[1] * dt,
            self.pos[2] + self.vel[2] * dt,
        ]
    }
}

#[derive(Clone)]
struct ViewFrame {
    tick: u32,
    server_ms: u64,
    self_pos: [f32; 3],
    entities: BTreeMap<u16, RemoteEntity>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Smooth {
    offset: [f32; 3],
    set_ms: u64,
}

impl Smooth {
    fn at(&self, now_ms: u64, blend_ms: f32) -> [f32; 3] {
        if blend_ms <= 0.0 {
            return [0.0; 3];
        }
        let k = (-(now_ms.saturating_sub(self.set_ms) as f32) / blend_ms).exp();
        [self.offset[0] * k, self.offset[1] * k, self.offset[2] * k]
    }
}

/// A small log-scale histogram (quarter octaves). Mergeable and cheap.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Hist {
    pub buckets: Vec<u64>,
    pub count: u64,
    pub max: u64,
    pub sum: u64,
}

impl Default for Hist {
    fn default() -> Self {
        Self {
            buckets: vec![0; 72],
            count: 0,
            max: 0,
            sum: 0,
        }
    }
}

impl Hist {
    fn bucket(value: u64) -> usize {
        if value == 0 {
            return 0;
        }
        let log = ((value as f64 + 1.0).log2() * 4.0) as usize;
        log.min(71)
    }

    fn upper(bucket: usize) -> u64 {
        if bucket == 0 {
            return 0;
        }
        (2f64.powf((bucket + 1) as f64 / 4.0) - 1.0).ceil() as u64
    }

    pub fn record(&mut self, value: u64) {
        self.buckets[Self::bucket(value)] += 1;
        self.count += 1;
        self.max = self.max.max(value);
        self.sum = self.sum.saturating_add(value);
    }

    pub fn merge(&mut self, other: &Hist) {
        for (a, b) in self.buckets.iter_mut().zip(&other.buckets) {
            *a += b;
        }
        self.count += other.count;
        self.max = self.max.max(other.max);
        self.sum = self.sum.saturating_add(other.sum);
    }

    /// Upper bound of the bucket that holds quantile `q` (0..=1).
    pub fn quantile(&self, q: f64) -> u64 {
        if self.count == 0 {
            return 0;
        }
        let want = ((self.count as f64) * q.clamp(0.0, 1.0)).ceil().max(1.0) as u64;
        let mut seen = 0;
        for (bucket, n) in self.buckets.iter().enumerate() {
            seen += n;
            if seen >= want {
                return Self::upper(bucket).min(self.max);
            }
        }
        self.max
    }

    pub fn mean(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            self.sum as f64 / self.count as f64
        }
    }
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct ViewStats {
    pub frames: u64,
    pub keyframes: u64,
    /// Deltas whose base was not here; each makes the client ask for a keyframe.
    pub base_missing: u64,
    /// Frames older than the newest applied one, ignored.
    pub stale_frames: u64,
    pub updates: u64,
    pub renames: u64,
    /// Prediction error at each update of a known entity, centimetres.
    pub correction_cm: Hist,
    /// Corrections larger than `snap_m`: the entity jumps.
    pub snaps: u64,
    /// The same, for the first update after a rename (shard handoff).
    pub handoff_correction_cm: Hist,
    pub handoff_snaps: u64,
    /// Age of each member's state when a frame was applied, milliseconds.
    pub state_age_ms: Hist,
    pub members_sum: u64,
}

impl ViewStats {
    pub fn merge(&mut self, other: &ViewStats) {
        self.frames += other.frames;
        self.keyframes += other.keyframes;
        self.base_missing += other.base_missing;
        self.stale_frames += other.stale_frames;
        self.updates += other.updates;
        self.renames += other.renames;
        self.correction_cm.merge(&other.correction_cm);
        self.snaps += other.snaps;
        self.handoff_correction_cm
            .merge(&other.handoff_correction_cm);
        self.handoff_snaps += other.handoff_snaps;
        self.state_age_ms.merge(&other.state_age_ms);
        self.members_sum += other.members_sum;
    }
}

/// What applying a frame did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    /// Applied; the frame's tick may be acknowledged.
    Ok,
    /// Older than the newest applied frame: ignored.
    Old,
    /// The base is not held: ask for a keyframe.
    NeedKeyframe,
}

pub struct RemoteView {
    pub cfg: SmoothConfig,
    history: VecDeque<ViewFrame>,
    smooth: HashMap<u16, Smooth>,
    pub stats: ViewStats,
}

impl Default for RemoteView {
    fn default() -> Self {
        Self::new(SmoothConfig::default())
    }
}

impl RemoteView {
    pub fn new(cfg: SmoothConfig) -> Self {
        Self {
            cfg,
            history: VecDeque::with_capacity(VIEW_HISTORY),
            smooth: HashMap::new(),
            stats: ViewStats::default(),
        }
    }

    pub fn reset(&mut self) {
        self.history.clear();
        self.smooth.clear();
    }

    pub fn latest_tick(&self) -> Option<u32> {
        self.history.back().map(|frame| frame.tick)
    }

    pub fn self_pos(&self) -> Option<[f32; 3]> {
        self.history.back().map(|frame| frame.self_pos)
    }

    pub fn server_ms(&self) -> Option<u64> {
        self.history.back().map(|frame| frame.server_ms)
    }

    pub fn members(&self) -> usize {
        self.history.back().map_or(0, |frame| frame.entities.len())
    }

    pub fn entity(&self, id: u16) -> Option<&RemoteEntity> {
        self.history.back()?.entities.get(&id)
    }

    pub fn entities(&self) -> impl Iterator<Item = &RemoteEntity> {
        self.history
            .back()
            .into_iter()
            .flat_map(|frame| frame.entities.values())
    }

    /// The position to draw for an entity at server time `now_ms`:
    /// extrapolated state plus the decaying correction offset.
    pub fn render(&self, id: u16, now_ms: u64) -> Option<[f32; 3]> {
        let entity = self.entity(id)?;
        let mut pos = entity.predict(now_ms, self.cfg.max_extrapolate_ms);
        if let Some(smooth) = self.smooth.get(&id) {
            let offset = smooth.at(now_ms, self.cfg.blend_ms);
            for axis in 0..3 {
                pos[axis] += offset[axis];
            }
        }
        Some(pos)
    }

    pub fn apply(&mut self, frame: &PFrame) -> Applied {
        if let Some(latest) = self.history.back() {
            if frame.tick <= latest.tick {
                self.stats.stale_frames += 1;
                return Applied::Old;
            }
        }
        let mut entities = if frame.keyframe() {
            BTreeMap::new()
        } else {
            match self
                .history
                .iter()
                .rev()
                .find(|view| view.tick == frame.base_tick)
            {
                Some(base) => base.entities.clone(),
                None => {
                    self.stats.base_missing += 1;
                    return Applied::NeedKeyframe;
                }
            }
        };
        let latest = self.history.back();
        let renamed_from: HashMap<u16, u16> = frame
            .renamed
            .iter()
            .map(|(from, to)| (*to, *from))
            .collect();
        for (from, to) in &frame.renamed {
            if let Some(mut entity) = entities.remove(from) {
                entity.id = *to;
                entities.insert(*to, entity);
            }
            if let Some(smooth) = self.smooth.remove(from) {
                self.smooth.insert(*to, smooth);
            }
            self.stats.renames += 1;
        }
        for id in &frame.removed {
            entities.remove(id);
        }
        // Newest state wins: a member without an update keeps whatever the
        // client saw last for it, here or in a newer frame than the base.
        if let Some(latest) = latest {
            for (id, entity) in entities.iter_mut() {
                let newer = latest.entities.get(id).or_else(|| {
                    renamed_from
                        .get(id)
                        .and_then(|from| latest.entities.get(from))
                });
                if let Some(newer) = newer {
                    if newer.at_ms > entity.at_ms {
                        *entity = RemoteEntity { id: *id, ..*newer };
                    }
                }
            }
        }
        let unit = frame.unit_m();
        for update in &frame.updates {
            let pos = [
                frame.self_pos[0] + update.rel[0] as f32 * unit,
                frame.self_pos[1] + update.rel[1] as f32 * unit,
                frame.self_pos[2] + update.rel[2] as f32 * unit,
            ];
            let vel = update.vel.map_or([0.0; 3], |v| {
                [
                    v[0] as f32 / 100.0,
                    v[1] as f32 / 100.0,
                    v[2] as f32 / 100.0,
                ]
            });
            let renamed = renamed_from.get(&update.id).copied();
            let before = entities.get(&update.id).copied().or_else(|| {
                latest.and_then(|latest| {
                    latest
                        .entities
                        .get(&update.id)
                        .or_else(|| renamed.and_then(|from| latest.entities.get(&from)))
                        .copied()
                })
            });
            if let Some(before) = before {
                let predicted = before.predict(frame.server_ms, self.cfg.max_extrapolate_ms);
                let err = [
                    predicted[0] - pos[0],
                    predicted[1] - pos[1],
                    predicted[2] - pos[2],
                ];
                let dist = (err[0] * err[0] + err[1] * err[1] + err[2] * err[2]).sqrt();
                let cm = (dist * 100.0).round() as u64;
                let snapped = dist > self.cfg.snap_m;
                if renamed.is_some() {
                    self.stats.handoff_correction_cm.record(cm);
                    if snapped {
                        self.stats.handoff_snaps += 1;
                    }
                } else {
                    self.stats.correction_cm.record(cm);
                    if snapped {
                        self.stats.snaps += 1;
                    }
                }
                let smooth = self.smooth.entry(update.id).or_default();
                if snapped {
                    *smooth = Smooth {
                        offset: [0.0; 3],
                        set_ms: frame.server_ms,
                    };
                } else {
                    // Keep the drawn position continuous, then blend it out.
                    let carry = smooth.at(frame.server_ms, self.cfg.blend_ms);
                    *smooth = Smooth {
                        offset: [carry[0] + err[0], carry[1] + err[1], carry[2] + err[2]],
                        set_ms: frame.server_ms,
                    };
                }
            }
            entities.insert(
                update.id,
                RemoteEntity {
                    id: update.id,
                    pos,
                    vel,
                    yaw_deg: update.yaw as f32 / 100.0,
                    flags: update.flags,
                    at_ms: frame.server_ms,
                },
            );
        }
        self.smooth.retain(|id, _| entities.contains_key(id));
        for entity in entities.values() {
            self.stats
                .state_age_ms
                .record(frame.server_ms.saturating_sub(entity.at_ms));
        }
        self.stats.frames += 1;
        if frame.keyframe() {
            self.stats.keyframes += 1;
        }
        self.stats.updates += frame.updates.len() as u64;
        self.stats.members_sum += entities.len() as u64;
        self.history.push_back(ViewFrame {
            tick: frame.tick,
            server_ms: frame.server_ms,
            self_pos: frame.self_pos,
            entities,
        });
        while self.history.len() > VIEW_HISTORY {
            self.history.pop_front();
        }
        Applied::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{PEntity, PFRAME_KEYFRAME};

    fn update(id: u16, rel_m: [f32; 3], vel_mps: Option<[f32; 3]>) -> PEntity {
        PEntity {
            id,
            rel: [
                (rel_m[0] * 100.0).round() as i16,
                (rel_m[1] * 100.0).round() as i16,
                (rel_m[2] * 100.0).round() as i16,
            ],
            yaw: 0,
            flags: 0,
            vel: vel_mps.map(|v| {
                [
                    (v[0] * 100.0).round() as i16,
                    (v[1] * 100.0).round() as i16,
                    (v[2] * 100.0).round() as i16,
                ]
            }),
        }
    }

    #[test]
    fn deltas_rebuild_membership_and_keep_the_newest_state() {
        let mut view = RemoteView::default();
        let key = PFrame {
            tick: 1,
            server_ms: 1000,
            flags: PFRAME_KEYFRAME,
            updates: vec![
                update(1, [10.0, 0.0, 0.0], None),
                update(2, [20.0, 0.0, 0.0], None),
            ],
            ..Default::default()
        };
        assert_eq!(view.apply(&key), Applied::Ok);
        // Frame 2 (base 1) refreshes entity 1 only.
        let two = PFrame {
            tick: 2,
            server_ms: 1050,
            base_tick: 1,
            updates: vec![update(1, [11.0, 0.0, 0.0], None)],
            ..Default::default()
        };
        assert_eq!(view.apply(&two), Applied::Ok);
        // Frame 3 is still based on 1 (ack lost) and refreshes entity 2 only:
        // entity 1 must keep frame 2's newer state, not roll back to frame 1.
        let three = PFrame {
            tick: 3,
            server_ms: 1100,
            base_tick: 1,
            updates: vec![update(2, [19.0, 0.0, 0.0], None)],
            ..Default::default()
        };
        assert_eq!(view.apply(&three), Applied::Ok);
        assert_eq!(view.entity(1).unwrap().pos[0], 11.0);
        assert_eq!(view.entity(2).unwrap().pos[0], 19.0);
        assert_eq!(view.members(), 2);
        // A frame based on an unknown tick asks for a keyframe.
        let lost = PFrame {
            tick: 4,
            server_ms: 1150,
            base_tick: 99,
            ..Default::default()
        };
        assert_eq!(view.apply(&lost), Applied::NeedKeyframe);
        // An old frame is ignored.
        assert_eq!(view.apply(&two), Applied::Old);
    }

    #[test]
    fn extrapolation_and_blending_hide_small_corrections() {
        let mut view = RemoteView::default();
        let key = PFrame {
            tick: 1,
            server_ms: 0,
            flags: PFRAME_KEYFRAME,
            updates: vec![update(7, [0.0, 0.0, 0.0], Some([10.0, 0.0, 0.0]))],
            ..Default::default()
        };
        view.apply(&key);
        // 200 ms later the client predicts x = 2.0; the server says 2.3.
        assert!((view.render(7, 200).unwrap()[0] - 2.0).abs() < 1e-3);
        let next = PFrame {
            tick: 2,
            server_ms: 200,
            base_tick: 1,
            updates: vec![update(7, [2.3, 0.0, 0.0], Some([10.0, 0.0, 0.0]))],
            ..Default::default()
        };
        view.apply(&next);
        // Drawn position is continuous at the correction, then converges.
        let at = view.render(7, 200).unwrap()[0];
        assert!((at - 2.0).abs() < 0.01, "jumped to {at}");
        // 400 ms later: extrapolated 4 m further, the 30 cm offset almost gone.
        let later = view.render(7, 600).unwrap()[0];
        assert!((later - 6.3).abs() < 0.03, "did not converge: {later}");
        assert_eq!(view.stats.snaps, 0);
        assert_eq!(view.stats.correction_cm.count, 1);
        assert!(view.stats.correction_cm.max >= 29 && view.stats.correction_cm.max <= 31);
        // A teleport snaps.
        let teleport = PFrame {
            tick: 3,
            server_ms: 250,
            base_tick: 2,
            updates: vec![update(7, [100.0, 0.0, 0.0], None)],
            ..Default::default()
        };
        view.apply(&teleport);
        assert_eq!(view.stats.snaps, 1);
        assert!((view.render(7, 250).unwrap()[0] - 100.0).abs() < 1e-3);
    }

    #[test]
    fn a_rename_is_a_handoff_not_a_new_entity() {
        let mut view = RemoteView::default();
        view.apply(&PFrame {
            tick: 1,
            server_ms: 0,
            flags: PFRAME_KEYFRAME,
            updates: vec![update(3, [5.0, 0.0, 0.0], Some([4.0, 0.0, 0.0]))],
            ..Default::default()
        });
        view.apply(&PFrame {
            tick: 2,
            server_ms: 100,
            base_tick: 1,
            renamed: vec![(3, 9000)],
            updates: vec![update(9000, [5.42, 0.0, 0.0], Some([4.0, 0.0, 0.0]))],
            ..Default::default()
        });
        assert!(view.entity(3).is_none());
        assert_eq!(view.members(), 1);
        assert_eq!(view.stats.renames, 1);
        assert_eq!(view.stats.handoff_correction_cm.count, 1);
        assert!(view.stats.handoff_correction_cm.max <= 3);
        assert_eq!(view.stats.correction_cm.count, 0);
    }

    #[test]
    fn histogram_quantiles_are_upper_bounds() {
        let mut hist = Hist::default();
        for value in 1..=1000u64 {
            hist.record(value);
        }
        let p50 = hist.quantile(0.5);
        let p95 = hist.quantile(0.95);
        assert!((500..=620).contains(&p50), "p50 {p50}");
        assert!((950..=1000).contains(&p95), "p95 {p95}");
        assert_eq!(hist.quantile(1.0), 1000);
        let mut other = Hist::default();
        other.record(5000);
        hist.merge(&other);
        assert_eq!(hist.max, 5000);
        assert_eq!(hist.count, 1001);
    }
}
