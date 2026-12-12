//! Dynamic spatial partitioning: a quadtree of cells, each owned by one shard.
//!
//! The rendezvous registry keeps one [`CellMap`] per region and a [`Planner`]
//! that changes it from the populations the shards report:
//!
//! * **Split** a crowded cell into four children (initially owned by the same
//!   shard, so a split alone moves nobody) - unless the cell is already at
//!   the minimum size or the maximum depth, or the split would create more
//!   border crossings per second than `max_handoffs_per_s`. A dense district
//!   therefore does not split finer and finer: past those limits it is marked
//!   *hot* and its owner degrades update rates instead (interest LOD).
//! * **Rebalance** by moving one whole cell from the most loaded shard to the
//!   least loaded one, preferring a cell that borders the receiver, at most
//!   one per planning pass. The players in a moved cell follow by handoff.
//! * **Merge** four sibling cells of the same owner when together they are
//!   quiet. Split and merge thresholds are far apart and every cell has a
//!   cooldown, so the map does not oscillate.
//!
//! Shards look up owners through an [`OwnerGrid`]: a flat array at the finest
//! depth, so a lookup is two multiplications and an index.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

pub const MAX_DEPTH: u8 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CellKey {
    pub depth: u8,
    pub x: u32,
    pub z: u32,
}

impl CellKey {
    pub const ROOT: CellKey = CellKey {
        depth: 0,
        x: 0,
        z: 0,
    };

    pub fn children(self) -> [CellKey; 4] {
        let depth = self.depth + 1;
        let (x, z) = (self.x * 2, self.z * 2);
        [
            CellKey { depth, x, z },
            CellKey { depth, x: x + 1, z },
            CellKey { depth, x, z: z + 1 },
            CellKey {
                depth,
                x: x + 1,
                z: z + 1,
            },
        ]
    }

    pub fn parent(self) -> Option<CellKey> {
        (self.depth > 0).then(|| CellKey {
            depth: self.depth - 1,
            x: self.x / 2,
            z: self.z / 2,
        })
    }
}

impl std::fmt::Display for CellKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}/{}", self.depth, self.x, self.z)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CellConfig {
    /// South-west corner (x, z) of the square region.
    pub origin: [f32; 2],
    pub size_m: f32,
    pub max_depth: u8,
    /// Never split into children smaller than this.
    pub min_cell_m: f32,
    /// A cell with more players splits (when the limits allow).
    pub split_players: u32,
    /// Four same-owner siblings with fewer players together merge.
    pub merge_players: u32,
    /// Minimum time between two changes of the same cell.
    pub cooldown_ms: u64,
    /// Refuse a split whose new borders would carry more crossings.
    pub max_handoffs_per_s: f32,
    /// Rebalance when the busiest shard has more than this times the mean.
    pub imbalance: f32,
    /// Ignore an imbalance smaller than this many players.
    pub min_move_players: u32,
    /// A player must be this far inside another shard's cell to be handed off.
    pub border_margin_m: f32,
    /// Players this close to another shard's cell are ghosted to it.
    pub halo_m: f32,
    /// Speed assumed for the crossing estimate when a shard reports none.
    pub assumed_speed_mps: f32,
}

impl Default for CellConfig {
    fn default() -> Self {
        Self {
            origin: [-1000.0, -1000.0],
            size_m: 2000.0,
            max_depth: 5,
            min_cell_m: 125.0,
            split_players: 400,
            merge_players: 120,
            cooldown_ms: 10_000,
            max_handoffs_per_s: 40.0,
            imbalance: 1.3,
            min_move_players: 40,
            border_margin_m: 8.0,
            halo_m: 60.0,
            assumed_speed_mps: 3.0,
        }
    }
}

impl CellConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(self.size_m.is_finite() && self.size_m > 0.0) {
            return Err("cell region size must be positive".into());
        }
        if self.max_depth > MAX_DEPTH {
            return Err(format!("cell depth is at most {MAX_DEPTH}"));
        }
        if self.merge_players * 2 > self.split_players {
            return Err("merge threshold must be at most half the split threshold".into());
        }
        if !(self.border_margin_m >= 0.0 && self.halo_m >= self.border_margin_m) {
            return Err("halo must be at least the border margin".into());
        }
        Ok(())
    }

    pub fn cell_size(&self, depth: u8) -> f32 {
        self.size_m / (1u32 << depth) as f32
    }

    /// (min x, min z, side) of a cell.
    pub fn bounds(&self, key: CellKey) -> (f32, f32, f32) {
        let side = self.cell_size(key.depth);
        (
            self.origin[0] + key.x as f32 * side,
            self.origin[1] + key.z as f32 * side,
            side,
        )
    }

    /// Expected border crossings per second if a cell of side `side` holding
    /// `players` moving at `speed` splits in four: the two new inner lines
    /// (total length 2 * side) see an isotropic flux of density * speed / pi
    /// per metre.
    pub fn split_crossings(&self, players: u32, speed: f32, side: f32) -> f32 {
        if side <= 0.0 {
            return f32::INFINITY;
        }
        2.0 * players as f32 * speed / (std::f32::consts::PI * side)
    }
}

/// One leaf of the map.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Cell {
    pub key: CellKey,
    pub owner: u32,
    /// Population the owner last reported.
    pub players: u32,
    /// Mean player speed the owner last reported, m/s.
    pub speed_mps: f32,
    /// Handoffs out of this cell per second, as the owner last reported.
    pub crossings_per_s: f32,
    /// Too dense to split further: the owner degrades update rates instead.
    pub hot: bool,
    /// Planner time of the last change to this cell.
    pub changed_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CellMap {
    pub epoch: u64,
    pub config: CellConfig,
    /// Leaves, sorted by key.
    pub cells: Vec<Cell>,
}

impl CellMap {
    /// A map split evenly to `depth`, every leaf owned by `owner`.
    pub fn uniform(config: CellConfig, depth: u8, owner: u32) -> CellMap {
        let depth = depth.min(config.max_depth);
        let side = 1u32 << depth;
        let mut cells = Vec::with_capacity((side * side) as usize);
        for z in 0..side {
            for x in 0..side {
                cells.push(Cell {
                    key: CellKey { depth, x, z },
                    owner,
                    players: 0,
                    speed_mps: 0.0,
                    crossings_per_s: 0.0,
                    hot: false,
                    changed_ms: 0,
                });
            }
        }
        let mut map = CellMap {
            epoch: 1,
            config,
            cells,
        };
        map.sort();
        map
    }

    fn sort(&mut self) {
        self.cells.sort_by_key(|cell| cell.key);
    }

    pub fn cell(&self, key: CellKey) -> Option<&Cell> {
        self.cells
            .binary_search_by_key(&key, |cell| cell.key)
            .ok()
            .map(|index| &self.cells[index])
    }

    fn cell_mut(&mut self, key: CellKey) -> Option<&mut Cell> {
        self.cells
            .binary_search_by_key(&key, |cell| cell.key)
            .ok()
            .map(|index| &mut self.cells[index])
    }

    /// The leaf that contains a point, by descending from the root.
    pub fn leaf_at(&self, x: f32, z: f32) -> Option<&Cell> {
        let fx = (x - self.config.origin[0]) / self.config.size_m;
        let fz = (z - self.config.origin[1]) / self.config.size_m;
        if !(0.0..1.0).contains(&fx) || !(0.0..1.0).contains(&fz) {
            return None;
        }
        for depth in 0..=self.config.max_depth {
            let n = (1u32 << depth) as f32;
            let key = CellKey {
                depth,
                x: (fx * n) as u32,
                z: (fz * n) as u32,
            };
            if let Some(cell) = self.cell(key) {
                return Some(cell);
            }
        }
        None
    }

    pub fn owners(&self) -> Vec<u32> {
        let mut owners: Vec<u32> = self.cells.iter().map(|cell| cell.owner).collect();
        owners.sort_unstable();
        owners.dedup();
        owners
    }

    pub fn load_of(&self, owner: u32) -> u32 {
        self.cells
            .iter()
            .filter(|cell| cell.owner == owner)
            .map(|cell| cell.players)
            .sum()
    }

    /// True when two cells share an edge (not just a corner).
    pub fn adjacent(&self, a: CellKey, b: CellKey) -> bool {
        let (ax, az, aside) = self.config.bounds(a);
        let (bx, bz, bside) = self.config.bounds(b);
        let eps = 0.01;
        let overlap = |a0: f32, a1: f32, b0: f32, b1: f32| a0.max(b0) < a1.min(b1) - eps;
        let touch_x = (ax + aside - bx).abs() < eps || (bx + bside - ax).abs() < eps;
        let touch_z = (az + aside - bz).abs() < eps || (bz + bside - az).abs() < eps;
        (touch_x && overlap(az, az + aside, bz, bz + bside))
            || (touch_z && overlap(ax, ax + aside, bx, bx + bside))
    }

    pub fn grid(&self) -> OwnerGrid {
        OwnerGrid::build(self)
    }

    /// Structural checks: leaves tile the region exactly once.
    pub fn check(&self) -> Result<(), String> {
        let finest = self.config.max_depth;
        let n = 1usize << finest;
        let mut seen = vec![false; n * n];
        for cell in &self.cells {
            if cell.key.depth > finest {
                return Err(format!("cell {} is deeper than the map", cell.key));
            }
            let scale = 1usize << (finest - cell.key.depth);
            for z in 0..scale {
                for x in 0..scale {
                    let gx = cell.key.x as usize * scale + x;
                    let gz = cell.key.z as usize * scale + z;
                    if gx >= n || gz >= n {
                        return Err(format!("cell {} is outside the region", cell.key));
                    }
                    if std::mem::replace(&mut seen[gz * n + gx], true) {
                        return Err(format!("cell {} overlaps another", cell.key));
                    }
                }
            }
        }
        if seen.iter().any(|covered| !covered) {
            return Err("the leaves leave a hole".into());
        }
        Ok(())
    }
}

/// Flat owner lookup at the finest depth.
#[derive(Clone, Debug)]
pub struct OwnerGrid {
    origin: [f32; 2],
    cell_m: f32,
    dim: usize,
    owners: Vec<u32>,
    leaves: Vec<u32>,
    /// (min x, min z, side) of each leaf, by leaf index.
    bounds: Vec<(f32, f32, f32)>,
    keys: Vec<CellKey>,
    pub epoch: u64,
}

impl OwnerGrid {
    pub fn build(map: &CellMap) -> OwnerGrid {
        let finest = map.config.max_depth;
        let dim = 1usize << finest;
        let mut owners = vec![0u32; dim * dim];
        let mut leaves = vec![u32::MAX; dim * dim];
        let mut bounds = Vec::with_capacity(map.cells.len());
        let mut keys = Vec::with_capacity(map.cells.len());
        for (index, cell) in map.cells.iter().enumerate() {
            bounds.push(map.config.bounds(cell.key));
            keys.push(cell.key);
            let scale = 1usize << (finest - cell.key.depth);
            for z in 0..scale {
                for x in 0..scale {
                    let gx = cell.key.x as usize * scale + x;
                    let gz = cell.key.z as usize * scale + z;
                    if gx < dim && gz < dim {
                        owners[gz * dim + gx] = cell.owner;
                        leaves[gz * dim + gx] = index as u32;
                    }
                }
            }
        }
        OwnerGrid {
            origin: map.config.origin,
            cell_m: map.config.cell_size(finest),
            dim,
            owners,
            leaves,
            bounds,
            keys,
            epoch: map.epoch,
        }
    }

    fn index(&self, x: f32, z: f32) -> Option<usize> {
        let gx = ((x - self.origin[0]) / self.cell_m).floor();
        let gz = ((z - self.origin[1]) / self.cell_m).floor();
        if !(gx >= 0.0 && gz >= 0.0) {
            return None;
        }
        let (gx, gz) = (gx as usize, gz as usize);
        (gx < self.dim && gz < self.dim).then_some(gz * self.dim + gx)
    }

    /// Owner of a point; 0 outside the region.
    pub fn owner_at(&self, x: f32, z: f32) -> u32 {
        self.index(x, z).map_or(0, |index| self.owners[index])
    }

    /// The leaf that contains a point.
    pub fn leaf_at(&self, x: f32, z: f32) -> Option<CellKey> {
        let index = self.index(x, z)?;
        let leaf = self.leaves[index];
        (leaf != u32::MAX).then(|| self.keys[leaf as usize])
    }

    /// Distance from a point inside a leaf to that leaf's nearest edge.
    pub fn inner_distance(&self, x: f32, z: f32) -> f32 {
        let Some(index) = self.index(x, z) else {
            return 0.0;
        };
        let leaf = self.leaves[index];
        if leaf == u32::MAX {
            return 0.0;
        }
        let (bx, bz, side) = self.bounds[leaf as usize];
        (x - bx)
            .min(bx + side - x)
            .min(z - bz)
            .min(bz + side - z)
            .max(0.0)
    }

    /// Owners other than `me` of the points within `radius` of (x, z),
    /// sampled on two rings and the axes. Exact enough for ghosting: a halo
    /// is much wider than the finest cell.
    pub fn foreign_owners_near(&self, x: f32, z: f32, radius: f32, me: u32, out: &mut Vec<u32>) {
        out.clear();
        if self.inner_distance(x, z) > radius && self.owner_at(x, z) == me {
            return;
        }
        let mut probe = |px: f32, pz: f32| {
            let owner = self.owner_at(px, pz);
            if owner != 0 && owner != me && !out.contains(&owner) {
                out.push(owner);
            }
        };
        probe(x, z);
        for ring in [radius * 0.5, radius] {
            for step in 0..12 {
                let angle = step as f32 * std::f32::consts::TAU / 12.0;
                probe(x + angle.cos() * ring, z + angle.sin() * ring);
            }
        }
    }

    /// The other shard whose cells hold this point by at least `margin` in
    /// every axis direction, or `None` while the point is near a border.
    pub fn settled_foreign_owner(&self, x: f32, z: f32, margin: f32, me: u32) -> Option<u32> {
        let owner = self.owner_at(x, z);
        if owner == 0 || owner == me {
            return None;
        }
        for (dx, dz) in [(margin, 0.0), (-margin, 0.0), (0.0, margin), (0.0, -margin)] {
            if self.owner_at(x + dx, z + dz) != owner {
                return None;
            }
        }
        Some(owner)
    }
}

/// What a shard reports about one of its cells.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct CellReport {
    pub key: CellKey,
    pub players: u32,
    pub speed_mps: f32,
    pub crossings_per_s: f32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum PlanEvent {
    Split {
        cell: CellKey,
        players: u32,
        owner: u32,
    },
    Merge {
        cell: CellKey,
        players: u32,
        owner: u32,
    },
    Move {
        cell: CellKey,
        players: u32,
        from: u32,
        to: u32,
    },
    /// Split refused: at the size or depth limit, or too many crossings.
    Hot {
        cell: CellKey,
        players: u32,
        reason: String,
    },
    /// A dead shard's cell went to a live one.
    Failover { cell: CellKey, from: u32, to: u32 },
    /// Cells shared out among the shards of an empty region.
    Layout { shards: Vec<u32> },
}

/// Changes a [`CellMap`] from the shards' reports.
pub struct Planner {
    pub map: CellMap,
    /// Every change, newest last (bounded).
    pub log: Vec<(u64, PlanEvent)>,
    hot_logged: HashMap<CellKey, u64>,
}

impl Planner {
    pub fn new(map: CellMap) -> Self {
        Self {
            map,
            log: Vec::new(),
            hot_logged: HashMap::new(),
        }
    }

    fn record(&mut self, now_ms: u64, event: PlanEvent) {
        self.log.push((now_ms, event));
        if self.log.len() > 4096 {
            self.log.drain(..1024);
        }
    }

    /// Apply a shard's report to the cells it owns.
    pub fn report(&mut self, shard: u32, reports: &[CellReport]) {
        for report in reports {
            if let Some(cell) = self.map.cell_mut(report.key) {
                if cell.owner == shard {
                    cell.players = report.players;
                    cell.speed_mps = if report.speed_mps.is_finite() {
                        report.speed_mps.max(0.0)
                    } else {
                        0.0
                    };
                    cell.crossings_per_s = report.crossings_per_s.max(0.0);
                }
            }
        }
    }

    /// Share the cells of an empty region out among `shards` in contiguous
    /// blocks (row-major quadrants). Used when shards come up.
    pub fn layout(&mut self, shards: &[u32], now_ms: u64) -> bool {
        if shards.is_empty() || self.map.cells.iter().any(|cell| cell.players > 0) {
            return false;
        }
        let mut shards = shards.to_vec();
        shards.sort_unstable();
        shards.dedup();
        // Split to the depth that gives every shard at least one cell.
        let mut depth = 0u8;
        while (1usize << (2 * depth)) < shards.len() && depth < self.map.config.max_depth {
            depth += 1;
        }
        let mut map = CellMap::uniform(self.map.config.clone(), depth, shards[0]);
        // Z-order (Morton) keeps each shard's cells contiguous.
        let morton = |x: u32, z: u32| -> u64 {
            let mut code = 0u64;
            for bit in 0..16 {
                code |= (((x >> bit) & 1) as u64) << (2 * bit);
                code |= (((z >> bit) & 1) as u64) << (2 * bit + 1);
            }
            code
        };
        let mut order: Vec<usize> = (0..map.cells.len()).collect();
        order.sort_by_key(|index| morton(map.cells[*index].key.x, map.cells[*index].key.z));
        let per = order.len().div_ceil(shards.len());
        for (rank, index) in order.into_iter().enumerate() {
            map.cells[index].owner = shards[(rank / per).min(shards.len() - 1)];
            map.cells[index].changed_ms = now_ms;
        }
        map.epoch = self.map.epoch + 1;
        let same = map.cells.len() == self.map.cells.len()
            && map
                .cells
                .iter()
                .zip(&self.map.cells)
                .all(|(a, b)| a.key == b.key && a.owner == b.owner);
        if same {
            return false;
        }
        self.map = map;
        self.record(now_ms, PlanEvent::Layout { shards });
        true
    }

    /// One planning pass. `live` are the healthy shards of this region.
    /// Returns true when the map changed (its epoch is then bumped).
    pub fn plan(&mut self, live: &[u32], now_ms: u64) -> bool {
        if live.is_empty() {
            return false;
        }
        let mut changed = false;
        let cfg = self.map.config.clone();
        let cooled = |cell: &Cell| now_ms.saturating_sub(cell.changed_ms) >= cfg.cooldown_ms;

        // 1. Failover: a dead shard's cells go to the least loaded live one.
        let dead: Vec<CellKey> = self
            .map
            .cells
            .iter()
            .filter(|cell| !live.contains(&cell.owner))
            .map(|cell| cell.key)
            .collect();
        for key in dead {
            let to = *live
                .iter()
                .min_by_key(|shard| (self.map.load_of(**shard), **shard))
                .expect("live is not empty");
            let cell = self.map.cell_mut(key).expect("listed");
            let from = cell.owner;
            cell.owner = to;
            cell.players = 0;
            cell.changed_ms = now_ms;
            self.record(
                now_ms,
                PlanEvent::Failover {
                    cell: key,
                    from,
                    to,
                },
            );
            changed = true;
        }

        // 2. Splits.
        let crowded: Vec<CellKey> = self
            .map
            .cells
            .iter()
            .filter(|cell| cell.players > cfg.split_players && cooled(cell))
            .map(|cell| cell.key)
            .collect();
        for key in crowded {
            let cell = self.map.cell(key).expect("listed").clone();
            let child_side = cfg.cell_size(key.depth + 1);
            let speed = if cell.speed_mps > 0.0 {
                cell.speed_mps
            } else {
                cfg.assumed_speed_mps
            };
            let crossings = cfg.split_crossings(cell.players, speed, cfg.cell_size(key.depth))
                + cell.crossings_per_s;
            let refusal = if key.depth >= cfg.max_depth {
                Some(format!("at the maximum depth {}", cfg.max_depth))
            } else if child_side < cfg.min_cell_m {
                Some(format!(
                    "children would be {child_side:.0} m, below {:.0} m",
                    cfg.min_cell_m
                ))
            } else if crossings > cfg.max_handoffs_per_s {
                Some(format!(
                    "about {crossings:.1} crossings/s after a split, above {:.1}",
                    cfg.max_handoffs_per_s
                ))
            } else {
                None
            };
            if let Some(reason) = refusal {
                if let Some(cell) = self.map.cell_mut(key) {
                    cell.hot = true;
                }
                let last = self.hot_logged.get(&key).copied().unwrap_or(0);
                if last == 0 || now_ms.saturating_sub(last) >= 30_000 {
                    self.hot_logged.insert(key, now_ms);
                    self.record(
                        now_ms,
                        PlanEvent::Hot {
                            cell: key,
                            players: cell.players,
                            reason,
                        },
                    );
                }
                continue;
            }
            let at = self
                .map
                .cells
                .binary_search_by_key(&key, |cell| cell.key)
                .expect("listed");
            self.map.cells.remove(at);
            let share = cell.players / 4;
            for child in key.children() {
                self.map.cells.push(Cell {
                    key: child,
                    owner: cell.owner,
                    players: share,
                    speed_mps: cell.speed_mps,
                    crossings_per_s: 0.0,
                    hot: false,
                    changed_ms: now_ms,
                });
            }
            self.map.sort();
            self.record(
                now_ms,
                PlanEvent::Split {
                    cell: key,
                    players: cell.players,
                    owner: cell.owner,
                },
            );
            changed = true;
        }
        for cell in self.map.cells.iter_mut() {
            if cell.hot && cell.players <= cfg.split_players {
                cell.hot = false;
            }
        }

        // 3. Rebalance: one cell per pass from the busiest to the idlest.
        let loads: Vec<(u32, u32)> = live
            .iter()
            .map(|shard| (*shard, self.map.load_of(*shard)))
            .collect();
        let total: u32 = loads.iter().map(|(_, load)| *load).sum();
        let mean = total as f32 / loads.len() as f32;
        let (busy, busy_load) = *loads
            .iter()
            .max_by_key(|(shard, load)| (*load, *shard))
            .expect("live");
        let (idle, idle_load) = *loads
            .iter()
            .min_by_key(|(shard, load)| (*load, *shard))
            .expect("live");
        if busy != idle
            && busy_load as f32 > mean * cfg.imbalance
            && busy_load - idle_load >= cfg.min_move_players
        {
            let gap = (busy_load - idle_load) as i64;
            let idle_cells: Vec<CellKey> = self
                .map
                .cells
                .iter()
                .filter(|cell| cell.owner == idle)
                .map(|cell| cell.key)
                .collect();
            // Best: a cooled cell of the busy shard that moves about half the
            // gap and, if possible, borders the idle shard's region.
            let mut best: Option<(i64, bool, CellKey, u32)> = None;
            for cell in self
                .map
                .cells
                .iter()
                .filter(|cell| cell.owner == busy && cooled(cell))
            {
                if cell.players == 0 || cell.players as i64 >= gap {
                    continue;
                }
                let borders = idle_cells
                    .iter()
                    .any(|other| self.map.adjacent(cell.key, *other));
                let miss = (gap / 2 - cell.players as i64).abs();
                let better = match best {
                    None => true,
                    Some((best_miss, best_borders, _, _)) => {
                        (borders && !best_borders) || (borders == best_borders && miss < best_miss)
                    }
                };
                if better {
                    best = Some((miss, borders, cell.key, cell.players));
                }
            }
            if let Some((_, _, key, players)) = best {
                let cell = self.map.cell_mut(key).expect("chosen");
                cell.owner = idle;
                cell.changed_ms = now_ms;
                self.record(
                    now_ms,
                    PlanEvent::Move {
                        cell: key,
                        players,
                        from: busy,
                        to: idle,
                    },
                );
                changed = true;
            }
        }

        // 4. Merges: four cooled, quiet siblings of one owner.
        let mut parents: BTreeMap<CellKey, Vec<usize>> = BTreeMap::new();
        for (index, cell) in self.map.cells.iter().enumerate() {
            if let Some(parent) = cell.key.parent() {
                parents.entry(parent).or_default().push(index);
            }
        }
        let mut merged: Vec<(CellKey, u32, u32, f32)> = Vec::new();
        for (parent, children) in parents {
            if children.len() != 4 {
                continue;
            }
            let cells: Vec<&Cell> = children
                .iter()
                .map(|index| &self.map.cells[*index])
                .collect();
            let owner = cells[0].owner;
            let players: u32 = cells.iter().map(|cell| cell.players).sum();
            if cells
                .iter()
                .all(|cell| cell.owner == owner && cooled(cell) && !cell.hot)
                && players < cfg.merge_players
            {
                let speed = cells.iter().map(|cell| cell.speed_mps).sum::<f32>() / 4.0;
                merged.push((parent, owner, players, speed));
            }
        }
        for (parent, owner, players, speed) in merged {
            self.map
                .cells
                .retain(|cell| cell.key.parent() != Some(parent));
            self.map.cells.push(Cell {
                key: parent,
                owner,
                players,
                speed_mps: speed,
                crossings_per_s: 0.0,
                hot: false,
                changed_ms: now_ms,
            });
            self.record(
                now_ms,
                PlanEvent::Merge {
                    cell: parent,
                    players,
                    owner,
                },
            );
            changed = true;
        }
        self.map.sort();
        if changed {
            self.map.epoch += 1;
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> CellConfig {
        CellConfig {
            cooldown_ms: 1_000,
            ..CellConfig::default()
        }
    }

    #[test]
    fn layout_tiles_the_region_and_lookups_agree() {
        let mut planner = Planner::new(CellMap::uniform(config(), 0, 1));
        assert!(planner.layout(&[1, 2, 3, 4], 0));
        let map = &planner.map;
        map.check().unwrap();
        assert_eq!(map.owners(), vec![1, 2, 3, 4]);
        let grid = map.grid();
        for (x, z) in [
            (-900.0, -900.0),
            (900.0, -900.0),
            (-900.0, 900.0),
            (900.0, 900.0),
            (0.5, 0.5),
        ] {
            let owner = grid.owner_at(x, z);
            assert_eq!(owner, map.leaf_at(x, z).unwrap().owner);
            assert_eq!(grid.leaf_at(x, z), Some(map.leaf_at(x, z).unwrap().key));
        }
        assert_eq!(grid.owner_at(5000.0, 0.0), 0);
        // Near the centre four owners meet: a halo sees the other three.
        let mut near = Vec::new();
        let me = grid.owner_at(-5.0, -5.0);
        grid.foreign_owners_near(-5.0, -5.0, 30.0, me, &mut near);
        near.sort_unstable();
        assert_eq!(near.len(), 3);
        // Deep inside a quadrant: nobody.
        grid.foreign_owners_near(-500.0, -500.0, 30.0, me, &mut near);
        assert!(near.is_empty());
        // Settled only beyond the margin.
        let other = grid.owner_at(5.0, -5.0);
        assert_ne!(other, me);
        assert_eq!(grid.settled_foreign_owner(5.0, -500.0, 8.0, me), None);
        assert_eq!(
            grid.settled_foreign_owner(9.0, -500.0, 8.0, me),
            Some(other)
        );
    }

    #[test]
    fn a_crowd_splits_until_the_limits_then_stays_hot_without_oscillating() {
        let mut planner = Planner::new(CellMap::uniform(config(), 1, 1));
        planner.layout(&[1, 2, 3, 4], 0);
        let mut now = 10_000;
        // 1,500 players crowd one 60 m district in the south-west quadrant.
        let crowd = (-700.0f32, -700.0f32);
        let mut epochs = Vec::new();
        for _ in 0..40 {
            now += 2_000;
            let grid = planner.map.grid();
            let leaf = grid.leaf_at(crowd.0, crowd.1).unwrap();
            let owner = grid.owner_at(crowd.0, crowd.1);
            let reports: Vec<CellReport> = planner
                .map
                .cells
                .iter()
                .filter(|cell| cell.owner == owner)
                .map(|cell| CellReport {
                    key: cell.key,
                    players: if cell.key == leaf { 1_500 } else { 0 },
                    speed_mps: 2.0,
                    crossings_per_s: 0.0,
                })
                .collect();
            planner.report(owner, &reports);
            planner.plan(&[1, 2, 3, 4], now);
            planner.map.check().unwrap();
            epochs.push(planner.map.epoch);
        }
        let grid = planner.map.grid();
        let leaf = planner
            .map
            .cell(grid.leaf_at(crowd.0, crowd.1).unwrap())
            .unwrap();
        // 2,000 m / 2^4 = 125 m: split down to the minimum size, then hot.
        assert_eq!(leaf.key.depth, 4);
        assert!(leaf.hot);
        assert!(planner
            .log
            .iter()
            .any(|(_, event)| matches!(event, PlanEvent::Hot { .. })));
        // The map settles: the last ten passes changed nothing.
        let tail = &epochs[epochs.len() - 10..];
        assert!(
            tail.windows(2).all(|pair| pair[0] == pair[1]),
            "epochs {epochs:?}"
        );
    }

    #[test]
    fn a_fast_crowd_is_not_split_into_a_handoff_storm() {
        let mut planner = Planner::new(CellMap::uniform(config(), 0, 1));
        let key = CellKey::ROOT;
        planner.report(
            1,
            &[CellReport {
                key,
                players: 1_000,
                speed_mps: 80.0,
                crossings_per_s: 0.0,
            }],
        );
        planner.plan(&[1], 5_000);
        // 2 * 1000 * 80 / (pi * 2000) = 25 crossings/s: allowed.
        assert_eq!(planner.map.cells.len(), 4);
        let mut planner = Planner::new(CellMap::uniform(config(), 0, 1));
        planner.report(
            1,
            &[CellReport {
                key,
                players: 4_000,
                speed_mps: 80.0,
                crossings_per_s: 0.0,
            }],
        );
        planner.plan(&[1], 5_000);
        // 102 crossings/s: refused, the cell is hot.
        assert_eq!(planner.map.cells.len(), 1);
        assert!(planner.map.cells[0].hot);
    }

    #[test]
    fn rebalance_moves_one_bordering_cell_per_pass_and_merges_quiet_siblings() {
        let mut planner = Planner::new(CellMap::uniform(config(), 2, 1));
        // Shard 2 owns the east half, shard 1 the west half and all players.
        for cell in planner.map.cells.iter_mut() {
            if cell.key.x >= 2 {
                cell.owner = 2;
            }
        }
        let reports: Vec<CellReport> = planner
            .map
            .cells
            .iter()
            .filter(|cell| cell.owner == 1)
            .map(|cell| CellReport {
                key: cell.key,
                players: 100,
                speed_mps: 1.0,
                crossings_per_s: 0.0,
            })
            .collect();
        planner.report(1, &reports);
        assert!(planner.plan(&[1, 2], 5_000));
        let moves: Vec<&PlanEvent> = planner
            .log
            .iter()
            .map(|(_, event)| event)
            .filter(|event| matches!(event, PlanEvent::Move { .. }))
            .collect();
        assert_eq!(moves.len(), 1);
        if let PlanEvent::Move { cell, from, to, .. } = moves[0] {
            assert_eq!((*from, *to), (1, 2));
            assert_eq!(cell.x, 1, "the moved cell borders shard 2's half");
        }
        // Later everyone leaves: four quiet siblings of one owner merge.
        let all: Vec<(u32, Vec<CellReport>)> = [1u32, 2]
            .iter()
            .map(|shard| {
                (
                    *shard,
                    planner
                        .map
                        .cells
                        .iter()
                        .filter(|cell| cell.owner == *shard)
                        .map(|cell| CellReport {
                            key: cell.key,
                            players: 0,
                            speed_mps: 0.0,
                            crossings_per_s: 0.0,
                        })
                        .collect(),
                )
            })
            .collect();
        for (shard, reports) in all {
            planner.report(shard, &reports);
        }
        assert!(planner.plan(&[1, 2], 20_000));
        planner.map.check().unwrap();
        assert!(planner
            .log
            .iter()
            .any(|(_, event)| matches!(event, PlanEvent::Merge { .. })));
    }

    #[test]
    fn a_dead_shard_fails_over() {
        let mut planner = Planner::new(CellMap::uniform(config(), 1, 1));
        planner.layout(&[1, 2], 0);
        assert!(planner.plan(&[1], 1_000));
        assert_eq!(planner.map.owners(), vec![1]);
        planner.map.check().unwrap();
    }
}
