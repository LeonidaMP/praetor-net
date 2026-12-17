//! Protocol 10 state wire: keyframes and deltas for players, vehicles, NPCs
//! and the world, encoded from one shared frame per snapshot pass.
//!
//! Design (see `docs/WIRE.md`):
//!
//! * The backend builds one [`StateFrame`] per pass. It is quantised, sorted by
//!   id and indexed by a grid once, then shared by every snapshot worker.
//! * A delta is encoded against the newest frame the client has **confirmed**.
//!   Any frame that carried every section can be that base, not only a
//!   keyframe. A lost frame, ACK or NACK therefore never stalls a client:
//!   deltas against the previous base keep flowing.
//! * Every delta is complete against its base. An entity that is not in the
//!   base is sent in full (name and model included) in every delta until the
//!   client confirms a frame that holds it, normally one round trip later. No
//!   one-shot static record can be lost.
//! * Keyframes are sent on join and after a NACK only. Both ends quantise the
//!   same way, so a chain of deltas cannot drift and needs no refresh.
//! * Frames are numbered by snapshot pass, not by world tick: two passes can
//!   share one world tick.
//!
//! All integers are little-endian or LEB128 varints. Positions are 2 cm units:
//! relative to the receiver's anchor for a new entity, relative to the base
//! entity for a changed one. Varints have no range limit, so a pinned vehicle
//! 700 m away cannot overflow an `i16`.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use crate::game_protocol::{
    NpcSnapshot, NpcSnapshotBatch, PlayerSnapshot, Quat, SeatOccupant, ServerSnapshot, Vec3,
    VehicleSnapshot, WorldSnapshot, NPC_KIND_PED, NPC_KIND_VEHICLE,
};
use crate::npcs;
use crate::proto;

/// Game Hello version that asks for this state wire.
pub const STATE10_VERSION: u16 = 10;

// Only in data records of the game protocol. Elsewhere the same numbers mean
// something else: 19 is the compact protocol's prioritized snapshot, 20 a
// selective ack in its own record type, 21 and 22 are reliable messages (see
// docs/SCALE.md). Games in use speak these numbers, so they stay.

/// Server to client: a full state frame.
pub const KIND_STATE_KEY: u8 = 19;
/// Server to client: changes against an earlier frame.
pub const KIND_STATE_DELTA: u8 = 20;
/// Client to server: this frame arrived and is stored as a possible base.
pub const KIND_STATE_ACK: u8 = 21;
/// Client to server: the delta names a base this client does not have.
pub const KIND_STATE_NACK: u8 = 22;

/// A keyframe that nothing confirmed is followed by a fresh one after this long
/// (or three round trips, whichever is longer).
const KEY_ACK_TIMEOUT_MS: u64 = 250;
/// Shortest wait before a keyframe the client reported missing is sent again.
/// Both waits double with every unanswered keyframe, so a full link gets fewer
/// large frames, not more.
const KEY_RETRY_MS: u64 = 100;
const MAX_KEY_BACKOFF: u32 = 4;
/// Unconfirmed frames the server remembers per session: 3.2 s of complete
/// frames. An ACK for an older one is ignored and the next ACK counts.
const MAX_SENT: usize = 32;
/// Frames a client stores as possible bases. The one in use is never dropped.
const MAX_STORED: usize = 40;
/// A client confirms its newest complete frame at most this often. Together
/// with the 10 Hz of complete frames this is five small packets a second.
const ACK_INTERVAL_MS: u64 = 180;
/// A client repeats a NACK at most this often.
const NACK_INTERVAL_MS: u64 = 100;
/// How long a base must stay missing before the client says so. On a jittery
/// path the first deltas overtake a keyframe that is still on its way.
const NACK_GRACE_MS: u64 = 75;
/// NACKs that overrule an ACK for the same frame. One or two are messages that
/// crossed that ACK; a client that really lost a frame keeps asking.
const NACKS_AGAINST_ACK: u32 = 3;

/// A state frame must fit the transport's fragment limit, with the fragment
/// header of every piece accounted for.
pub const MAX_STATE_BYTES: usize =
    (crate::packet::MAX_PLAIN - proto::FRAG_HDR) * proto::MAX_FRAGMENTS as usize;
/// Decoder bound on entities in one section.
pub const MAX_SECTION: usize = 4_096;
const MAX_NAME_BYTES: usize = 255;
const MAX_OCCUPANTS: usize = 64;

/// Metres per position unit.
pub const POS_STEP: f32 = 0.02;
const PITCH_STEP: f32 = 1.0 / 1024.0;
/// Both NPC budgets (40 and 24) divide 240, so a density survives exactly.
const DENSITY_STEPS: f32 = 240.0;
const CELL_M: f32 = 64.0;
/// Entities already in the base rank as if they were this much closer
/// (squared distance), so two entities at the cap edge do not swap every pass
/// and get re-sent in full each time.
const STICKY_RANK: f32 = 0.81;

// ---------------------------------------------------------------------------
// Raw state from a backend
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct PlayerState {
    pub id: u64,
    pub name: Arc<str>,
    pub position: Vec3,
    pub velocity: Vec3,
    pub yaw: f32,
    pub pitch: f32,
    pub health: f32,
    pub armor: f32,
    pub weapon: u32,
    pub flags: u32,
    pub vehicle_id: u64,
    pub seat: u8,
    pub seq: u32,
    pub age_ms: u16,
    pub character_hash: u32,
    pub model: u64,
    pub level: u16,
    pub xp: u32,
}

/// One pass of authoritative state, copied out of the backend under one lock.
#[derive(Clone, Debug, Default)]
pub struct RawState {
    /// The world tick, as in `ServerSnapshot::tick`.
    pub tick: u64,
    pub server_time_ms: u64,
    pub world: WorldSnapshot,
    pub players: Vec<PlayerState>,
    pub vehicles: Vec<VehicleSnapshot>,
    pub npcs: Vec<NpcSnapshot>,
}

// ---------------------------------------------------------------------------
// Quantised entities
// ---------------------------------------------------------------------------

fn quant_pos(p: Vec3) -> [i32; 3] {
    let q = |v: f32| (v as f64 / POS_STEP as f64).round() as i32;
    [q(p.x), q(p.y), q(p.z)]
}

fn unquant_pos(p: [i32; 3]) -> Vec3 {
    let u = |v: i32| (v as f64 * POS_STEP as f64) as f32;
    Vec3::new(u(p[0]), u(p[1]), u(p[2]))
}

/// cm/s, saturating.
fn quant_vel(v: Vec3) -> [i16; 3] {
    let q = |v: f32| (v * 100.0).round() as i16;
    [q(v.x), q(v.y), q(v.z)]
}

fn unquant_vel(v: [i16; 3]) -> Vec3 {
    Vec3::new(
        v[0] as f32 / 100.0,
        v[1] as f32 / 100.0,
        v[2] as f32 / 100.0,
    )
}

/// A radian angle on a `u16` circle.
fn quant_yaw(yaw: f32) -> u16 {
    if !yaw.is_finite() {
        return 0;
    }
    let turns = (yaw as f64 / std::f64::consts::TAU).rem_euclid(1.0);
    ((turns * 65_536.0).round() as u32 & 0xffff) as u16
}

/// Back to (-pi, pi].
fn unquant_yaw(yaw: u16) -> f32 {
    (yaw as i16 as f64 / 65_536.0 * std::f64::consts::TAU) as f32
}

fn quant_pitch(pitch: f32) -> i32 {
    (pitch / PITCH_STEP).round() as i32
}

fn unquant_pitch(pitch: i32) -> f32 {
    pitch as f32 * PITCH_STEP
}

/// Smallest-three quaternion: two bits name the largest component, ten bits
/// carry each of the others. Zero is exact, so an upright car stays upright.
pub fn pack_quat(q: Quat) -> u32 {
    let mut c = [q.x as f64, q.y as f64, q.z as f64, q.w as f64];
    let norm = c.iter().map(|v| v * v).sum::<f64>().sqrt();
    if !norm.is_finite() || norm < 1e-6 {
        c = [0.0, 0.0, 0.0, 1.0];
    } else {
        c.iter_mut().for_each(|v| *v /= norm);
    }
    let mut largest = 0;
    for i in 1..4 {
        if c[i].abs() > c[largest].abs() {
            largest = i;
        }
    }
    let sign = if c[largest] < 0.0 { -1.0 } else { 1.0 };
    let mut out = largest as u32;
    for (i, v) in c.iter().enumerate() {
        if i == largest {
            continue;
        }
        let scaled = (v * sign * std::f64::consts::SQRT_2 * 511.0)
            .round()
            .clamp(-511.0, 511.0) as i32;
        out = (out << 10) | (scaled + 511) as u32;
    }
    out
}

pub fn unpack_quat(packed: u32) -> Quat {
    let largest = (packed >> 30) as usize;
    let mut c = [0.0f64; 4];
    let mut shift = 20i32;
    let mut sum = 0.0;
    for (i, slot) in c.iter_mut().enumerate() {
        if i == largest {
            continue;
        }
        let raw = ((packed >> shift) & 0x3ff) as i32 - 511;
        *slot = raw as f64 / 511.0 * std::f64::consts::FRAC_1_SQRT_2;
        sum += *slot * *slot;
        shift -= 10;
    }
    c[largest] = (1.0 - sum).max(0.0).sqrt();
    Quat {
        x: c[0] as f32,
        y: c[1] as f32,
        z: c[2] as f32,
        w: c[3] as f32,
    }
}

/// The age a state has after `dt` ms without a new update. `u16::MAX` means
/// "never updated" and stays that way.
fn aged(age: u16, dt: u64) -> u16 {
    (age as u64).saturating_add(dt).min(u16::MAX as u64) as u16
}

#[derive(Clone, Debug, PartialEq)]
pub struct PlayerQ {
    pub id: u64,
    pub pos: [i32; 3],
    pub vel: [i16; 3],
    pub yaw: u16,
    pub pitch: i32,
    /// `f32` bits: health changes rarely, so it travels exactly.
    pub health: u32,
    pub armor: u32,
    pub weapon: u32,
    pub flags: u32,
    pub vehicle_id: u64,
    pub seat: u8,
    pub seq: u32,
    pub age: u16,
    pub character_hash: u32,
    pub model: u64,
    pub level: u16,
    pub xp: u32,
    pub name: Arc<str>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VehicleQ {
    pub id: u64,
    pub pos: [i32; 3],
    pub rot: u32,
    pub vel: [i16; 3],
    pub seq: u32,
    pub age: u16,
    pub flags: u32,
    pub doors: u8,
    /// Bit 0 honk, bit 1 engine.
    pub bits: u8,
    pub health: u32,
    pub driver: u64,
    pub occupants: Vec<(u8, u64)>,
    pub owner: u64,
    pub model: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NpcQ {
    pub id: u64,
    pub pos: [i32; 3],
    pub vel: [i16; 3],
    pub yaw: u16,
    pub pitch: i32,
    pub age: u16,
    pub flags: u32,
    pub owner: u64,
    pub vehicle: u32,
    pub seat: u8,
    pub kind: u8,
    pub model: u64,
}

impl PlayerQ {
    fn from_state(p: PlayerState) -> Self {
        Self {
            id: p.id,
            pos: quant_pos(p.position),
            vel: quant_vel(p.velocity),
            yaw: quant_yaw(p.yaw),
            pitch: quant_pitch(p.pitch),
            health: p.health.to_bits(),
            armor: p.armor.to_bits(),
            weapon: p.weapon,
            flags: p.flags,
            vehicle_id: p.vehicle_id,
            seat: p.seat,
            seq: p.seq,
            age: p.age_ms,
            character_hash: p.character_hash,
            model: p.model,
            level: p.level,
            xp: p.xp,
            name: p.name,
        }
    }

    pub fn to_snapshot(&self) -> PlayerSnapshot {
        PlayerSnapshot {
            id: self.id,
            name: self.name.to_string(),
            position: unquant_pos(self.pos),
            velocity: unquant_vel(self.vel),
            yaw: unquant_yaw(self.yaw),
            pitch: unquant_pitch(self.pitch),
            health: f32::from_bits(self.health),
            armor: f32::from_bits(self.armor),
            weapon: self.weapon,
            flags: self.flags,
            vehicle_id: self.vehicle_id,
            seat: self.seat,
            seq: self.seq,
            age_ms: self.age,
            character_hash: self.character_hash,
            model: self.model,
            level: self.level,
            xp: self.xp,
        }
    }
}

impl VehicleQ {
    fn from_snapshot(v: VehicleSnapshot) -> Self {
        Self {
            id: v.id,
            pos: quant_pos(v.position),
            rot: pack_quat(v.rotation),
            vel: quant_vel(v.velocity),
            seq: v.seq,
            age: v.age_ms,
            flags: v.flags,
            doors: v.doors,
            bits: v.honk as u8 | (v.engine as u8) << 1,
            health: v.health.to_bits(),
            driver: v.driver,
            occupants: v
                .occupants
                .iter()
                .take(MAX_OCCUPANTS)
                .map(|o| (o.seat, o.player))
                .collect(),
            owner: v.owner,
            model: v.model,
        }
    }

    pub fn to_snapshot(&self) -> VehicleSnapshot {
        VehicleSnapshot {
            id: self.id,
            model: self.model,
            position: unquant_pos(self.pos),
            rotation: unpack_quat(self.rot),
            velocity: unquant_vel(self.vel),
            health: f32::from_bits(self.health),
            doors: self.doors,
            honk: self.bits & 1 != 0,
            engine: self.bits & 2 != 0,
            flags: self.flags,
            driver: self.driver,
            owner: self.owner,
            occupants: self
                .occupants
                .iter()
                .map(|(seat, player)| SeatOccupant {
                    seat: *seat,
                    player: *player,
                })
                .collect(),
            seq: self.seq,
            age_ms: self.age,
        }
    }
}

impl NpcQ {
    fn from_snapshot(n: NpcSnapshot) -> Self {
        Self {
            id: n.id as u64,
            pos: quant_pos(n.position),
            vel: quant_vel(n.velocity),
            yaw: quant_yaw(n.yaw),
            pitch: quant_pitch(n.pitch),
            age: n.age_ms,
            flags: n.flags,
            owner: n.owner,
            vehicle: n.vehicle,
            seat: n.seat,
            kind: n.kind,
            model: n.model,
        }
    }

    pub fn to_snapshot(&self) -> NpcSnapshot {
        NpcSnapshot {
            id: self.id as u32,
            kind: self.kind,
            model: self.model,
            owner: self.owner,
            position: unquant_pos(self.pos),
            velocity: unquant_vel(self.vel),
            yaw: unquant_yaw(self.yaw),
            pitch: unquant_pitch(self.pitch),
            flags: self.flags,
            vehicle: self.vehicle,
            seat: self.seat,
            age_ms: self.age,
        }
    }
}

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

fn put_var(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn zigzag(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

fn unzigzag(v: u64) -> i64 {
    (v >> 1) as i64 ^ -((v & 1) as i64)
}

fn put_zig(out: &mut Vec<u8>, v: i64) {
    put_var(out, zigzag(v));
}

/// A bounds-checked reader. Every method returns `None` past the end.
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.data.len() {
            return None;
        }
        let (head, rest) = self.data.split_at(n);
        self.data = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn i32(&mut self) -> Option<i32> {
        self.u32().map(|v| v as i32)
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn var(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..70).step_by(7) {
            let byte = self.u8()?;
            let part = (byte & 0x7f) as u64;
            if shift == 63 && part > 1 {
                return None;
            }
            value |= part << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }

    fn var32(&mut self) -> Option<u32> {
        u32::try_from(self.var()?).ok()
    }

    fn zig(&mut self) -> Option<i64> {
        self.var().map(unzigzag)
    }

    /// A section count. Each entry costs at least `min_bytes`, so a forged
    /// count can never reserve more than the datagram could hold.
    fn count(&mut self, min_bytes: usize) -> Option<usize> {
        let n = usize::try_from(self.var()?).ok()?;
        (n <= MAX_SECTION && n.saturating_mul(min_bytes) <= self.data.len()).then_some(n)
    }
}

fn put_vec3i(out: &mut Vec<u8>, now: &[i32; 3], base: &[i32; 3]) {
    for axis in 0..3 {
        put_zig(out, now[axis].wrapping_sub(base[axis]) as i64);
    }
}

fn get_vec3i(r: &mut Reader, base: &[i32; 3]) -> Option<[i32; 3]> {
    let mut out = [0; 3];
    for axis in 0..3 {
        out[axis] = base[axis].wrapping_add(i32::try_from(r.zig()?).ok()?);
    }
    Some(out)
}

fn put_vel(out: &mut Vec<u8>, now: &[i16; 3], base: &[i16; 3]) {
    for axis in 0..3 {
        put_zig(out, now[axis] as i64 - base[axis] as i64);
    }
}

fn get_vel(r: &mut Reader, base: &[i16; 3]) -> Option<[i16; 3]> {
    let mut out = [0; 3];
    for axis in 0..3 {
        out[axis] = i16::try_from((base[axis] as i64).checked_add(r.zig()?)?).ok()?;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Entity records: one mask, then the fields the mask names
// ---------------------------------------------------------------------------

/// One entity type on the wire. A keyframe and a "new" entity use the same
/// record as a change; their base is [`Record::blank`] at the anchor.
trait Record: Clone {
    fn id(&self) -> u64;
    fn blank(id: u64, anchor: [i32; 3]) -> Self;
    /// Fields that differ from `base` after `dt` ms.
    fn mask(&self, base: &Self, dt: u64) -> u32;
    fn write(&self, base: &Self, mask: u32, out: &mut Vec<u8>);
    fn read(base: &Self, dt: u64, mask: u32, r: &mut Reader) -> Option<Self>;
}

fn bit(on: bool, bit: u32) -> u32 {
    (on as u32) << bit
}

impl Record for PlayerQ {
    fn id(&self) -> u64 {
        self.id
    }

    fn blank(id: u64, anchor: [i32; 3]) -> Self {
        Self {
            id,
            pos: anchor,
            vel: [0; 3],
            yaw: 0,
            pitch: 0,
            health: 100.0f32.to_bits(),
            armor: 0,
            weapon: 0,
            flags: 0,
            vehicle_id: 0,
            seat: 0,
            seq: 0,
            age: u16::MAX,
            character_hash: 0,
            model: 0,
            level: 1,
            xp: 0,
            name: Arc::from(""),
        }
    }

    // Bits 0-6 are the ones a walking player changes: they fit one mask byte.
    fn mask(&self, b: &Self, dt: u64) -> u32 {
        bit(self.pos != b.pos, 0)
            | bit(self.vel != b.vel, 1)
            | bit(self.yaw != b.yaw, 2)
            | bit(self.seq != b.seq, 3)
            | bit(self.age != aged(b.age, dt), 4)
            | bit(self.flags != b.flags, 5)
            | bit(self.pitch != b.pitch, 6)
            | bit(self.health != b.health || self.armor != b.armor, 7)
            | bit(self.weapon != b.weapon, 8)
            | bit(self.vehicle_id != b.vehicle_id || self.seat != b.seat, 9)
            | bit(
                self.character_hash != b.character_hash || self.model != b.model,
                10,
            )
            | bit(self.level != b.level || self.xp != b.xp, 11)
            | bit(self.name != b.name, 12)
    }

    fn write(&self, b: &Self, mask: u32, out: &mut Vec<u8>) {
        if mask & 1 != 0 {
            put_vec3i(out, &self.pos, &b.pos);
        }
        if mask & 1 << 1 != 0 {
            put_vel(out, &self.vel, &b.vel);
        }
        if mask & 1 << 2 != 0 {
            out.extend_from_slice(&self.yaw.to_le_bytes());
        }
        if mask & 1 << 3 != 0 {
            put_zig(out, self.seq.wrapping_sub(b.seq) as i32 as i64);
        }
        if mask & 1 << 4 != 0 {
            put_var(out, self.age as u64);
        }
        if mask & 1 << 5 != 0 {
            put_var(out, (self.flags ^ b.flags) as u64);
        }
        if mask & 1 << 6 != 0 {
            put_zig(out, self.pitch.wrapping_sub(b.pitch) as i64);
        }
        if mask & 1 << 7 != 0 {
            out.extend_from_slice(&self.health.to_le_bytes());
            out.extend_from_slice(&self.armor.to_le_bytes());
        }
        if mask & 1 << 8 != 0 {
            put_var(out, self.weapon as u64);
        }
        if mask & 1 << 9 != 0 {
            put_var(out, self.vehicle_id);
            out.push(self.seat);
        }
        if mask & 1 << 10 != 0 {
            out.extend_from_slice(&self.character_hash.to_le_bytes());
            out.extend_from_slice(&self.model.to_le_bytes());
        }
        if mask & 1 << 11 != 0 {
            put_var(out, self.level as u64);
            put_var(out, self.xp as u64);
        }
        if mask & 1 << 12 != 0 {
            let name = clip_name(&self.name);
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
        }
    }

    fn read(b: &Self, dt: u64, mask: u32, r: &mut Reader) -> Option<Self> {
        if mask >> 13 != 0 {
            return None;
        }
        let mut e = b.clone();
        e.age = aged(b.age, dt);
        if mask & 1 != 0 {
            e.pos = get_vec3i(r, &b.pos)?;
        }
        if mask & 1 << 1 != 0 {
            e.vel = get_vel(r, &b.vel)?;
        }
        if mask & 1 << 2 != 0 {
            e.yaw = u16::from_le_bytes(r.take(2)?.try_into().ok()?);
        }
        if mask & 1 << 3 != 0 {
            e.seq = b.seq.wrapping_add(i32::try_from(r.zig()?).ok()? as u32);
        }
        if mask & 1 << 4 != 0 {
            e.age = u16::try_from(r.var()?).ok()?;
        }
        if mask & 1 << 5 != 0 {
            e.flags = b.flags ^ r.var32()?;
        }
        if mask & 1 << 6 != 0 {
            e.pitch = b.pitch.wrapping_add(i32::try_from(r.zig()?).ok()?);
        }
        if mask & 1 << 7 != 0 {
            e.health = r.u32()?;
            e.armor = r.u32()?;
        }
        if mask & 1 << 8 != 0 {
            e.weapon = r.var32()?;
        }
        if mask & 1 << 9 != 0 {
            e.vehicle_id = r.var()?;
            e.seat = r.u8()?;
        }
        if mask & 1 << 10 != 0 {
            e.character_hash = r.u32()?;
            e.model = r.u64()?;
        }
        if mask & 1 << 11 != 0 {
            e.level = u16::try_from(r.var()?).ok()?;
            e.xp = r.var32()?;
        }
        if mask & 1 << 12 != 0 {
            let len = r.u8()? as usize;
            e.name = Arc::from(std::str::from_utf8(r.take(len)?).ok()?);
        }
        Some(e)
    }
}

/// At most `MAX_NAME_BYTES`, cut on a character boundary.
fn clip_name(name: &str) -> &str {
    let mut end = name.len().min(MAX_NAME_BYTES);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

impl Record for VehicleQ {
    fn id(&self) -> u64 {
        self.id
    }

    fn blank(id: u64, anchor: [i32; 3]) -> Self {
        Self {
            id,
            pos: anchor,
            rot: pack_quat(Quat::IDENTITY),
            vel: [0; 3],
            seq: 0,
            age: u16::MAX,
            flags: 0,
            doors: 0,
            bits: 0,
            health: 1000.0f32.to_bits(),
            driver: 0,
            occupants: Vec::new(),
            owner: 0,
            model: 0,
        }
    }

    fn mask(&self, b: &Self, dt: u64) -> u32 {
        bit(self.pos != b.pos, 0)
            | bit(self.rot != b.rot, 1)
            | bit(self.vel != b.vel, 2)
            | bit(self.seq != b.seq, 3)
            | bit(self.age != aged(b.age, dt), 4)
            | bit(self.flags != b.flags, 5)
            | bit(self.doors != b.doors || self.bits != b.bits, 6)
            | bit(self.health != b.health, 7)
            | bit(self.driver != b.driver || self.occupants != b.occupants, 8)
            | bit(self.owner != b.owner, 9)
            | bit(self.model != b.model, 10)
    }

    fn write(&self, b: &Self, mask: u32, out: &mut Vec<u8>) {
        if mask & 1 != 0 {
            put_vec3i(out, &self.pos, &b.pos);
        }
        if mask & 1 << 1 != 0 {
            out.extend_from_slice(&self.rot.to_le_bytes());
        }
        if mask & 1 << 2 != 0 {
            put_vel(out, &self.vel, &b.vel);
        }
        if mask & 1 << 3 != 0 {
            put_zig(out, self.seq.wrapping_sub(b.seq) as i32 as i64);
        }
        if mask & 1 << 4 != 0 {
            put_var(out, self.age as u64);
        }
        if mask & 1 << 5 != 0 {
            put_var(out, (self.flags ^ b.flags) as u64);
        }
        if mask & 1 << 6 != 0 {
            out.push(self.doors);
            out.push(self.bits);
        }
        if mask & 1 << 7 != 0 {
            out.extend_from_slice(&self.health.to_le_bytes());
        }
        if mask & 1 << 8 != 0 {
            put_var(out, self.driver);
            out.push(self.occupants.len() as u8);
            for (seat, player) in &self.occupants {
                out.push(*seat);
                put_var(out, *player);
            }
        }
        if mask & 1 << 9 != 0 {
            put_var(out, self.owner);
        }
        if mask & 1 << 10 != 0 {
            out.extend_from_slice(&self.model.to_le_bytes());
        }
    }

    fn read(b: &Self, dt: u64, mask: u32, r: &mut Reader) -> Option<Self> {
        if mask >> 11 != 0 {
            return None;
        }
        let mut e = b.clone();
        e.age = aged(b.age, dt);
        if mask & 1 != 0 {
            e.pos = get_vec3i(r, &b.pos)?;
        }
        if mask & 1 << 1 != 0 {
            e.rot = r.u32()?;
        }
        if mask & 1 << 2 != 0 {
            e.vel = get_vel(r, &b.vel)?;
        }
        if mask & 1 << 3 != 0 {
            e.seq = b.seq.wrapping_add(i32::try_from(r.zig()?).ok()? as u32);
        }
        if mask & 1 << 4 != 0 {
            e.age = u16::try_from(r.var()?).ok()?;
        }
        if mask & 1 << 5 != 0 {
            e.flags = b.flags ^ r.var32()?;
        }
        if mask & 1 << 6 != 0 {
            e.doors = r.u8()?;
            e.bits = r.u8()?;
        }
        if mask & 1 << 7 != 0 {
            e.health = r.u32()?;
        }
        if mask & 1 << 8 != 0 {
            e.driver = r.var()?;
            let n = r.u8()? as usize;
            if n > MAX_OCCUPANTS || n * 2 > r.data.len() {
                return None;
            }
            e.occupants = Vec::with_capacity(n);
            for _ in 0..n {
                e.occupants.push((r.u8()?, r.var()?));
            }
        }
        if mask & 1 << 9 != 0 {
            e.owner = r.var()?;
        }
        if mask & 1 << 10 != 0 {
            e.model = r.u64()?;
        }
        Some(e)
    }
}

impl Record for NpcQ {
    fn id(&self) -> u64 {
        self.id
    }

    fn blank(id: u64, anchor: [i32; 3]) -> Self {
        Self {
            id,
            pos: anchor,
            vel: [0; 3],
            yaw: 0,
            pitch: 0,
            age: u16::MAX,
            flags: 0,
            owner: 0,
            vehicle: 0,
            seat: 0,
            kind: 0,
            model: 0,
        }
    }

    fn mask(&self, b: &Self, dt: u64) -> u32 {
        bit(self.pos != b.pos, 0)
            | bit(self.vel != b.vel, 1)
            | bit(self.yaw != b.yaw, 2)
            | bit(self.age != aged(b.age, dt), 3)
            | bit(self.flags != b.flags, 4)
            | bit(self.pitch != b.pitch, 5)
            | bit(self.owner != b.owner, 6)
            | bit(self.vehicle != b.vehicle || self.seat != b.seat, 7)
            | bit(self.kind != b.kind || self.model != b.model, 8)
    }

    fn write(&self, b: &Self, mask: u32, out: &mut Vec<u8>) {
        if mask & 1 != 0 {
            put_vec3i(out, &self.pos, &b.pos);
        }
        if mask & 1 << 1 != 0 {
            put_vel(out, &self.vel, &b.vel);
        }
        if mask & 1 << 2 != 0 {
            out.extend_from_slice(&self.yaw.to_le_bytes());
        }
        if mask & 1 << 3 != 0 {
            put_var(out, self.age as u64);
        }
        if mask & 1 << 4 != 0 {
            put_var(out, (self.flags ^ b.flags) as u64);
        }
        if mask & 1 << 5 != 0 {
            put_zig(out, self.pitch.wrapping_sub(b.pitch) as i64);
        }
        if mask & 1 << 6 != 0 {
            put_var(out, self.owner);
        }
        if mask & 1 << 7 != 0 {
            put_var(out, self.vehicle as u64);
            out.push(self.seat);
        }
        if mask & 1 << 8 != 0 {
            out.push(self.kind);
            out.extend_from_slice(&self.model.to_le_bytes());
        }
    }

    fn read(b: &Self, dt: u64, mask: u32, r: &mut Reader) -> Option<Self> {
        if mask >> 9 != 0 {
            return None;
        }
        let mut e = b.clone();
        e.age = aged(b.age, dt);
        if mask & 1 != 0 {
            e.pos = get_vec3i(r, &b.pos)?;
        }
        if mask & 1 << 1 != 0 {
            e.vel = get_vel(r, &b.vel)?;
        }
        if mask & 1 << 2 != 0 {
            e.yaw = u16::from_le_bytes(r.take(2)?.try_into().ok()?);
        }
        if mask & 1 << 3 != 0 {
            e.age = u16::try_from(r.var()?).ok()?;
        }
        if mask & 1 << 4 != 0 {
            e.flags = b.flags ^ r.var32()?;
        }
        if mask & 1 << 5 != 0 {
            e.pitch = b.pitch.wrapping_add(i32::try_from(r.zig()?).ok()?);
        }
        if mask & 1 << 6 != 0 {
            e.owner = r.var()?;
        }
        if mask & 1 << 7 != 0 {
            e.vehicle = r.var32()?;
            e.seat = r.u8()?;
        }
        if mask & 1 << 8 != 0 {
            e.kind = r.u8()?;
            e.model = r.u64()?;
        }
        Some(e)
    }
}

// ---------------------------------------------------------------------------
// The shared frame and its grid
// ---------------------------------------------------------------------------

/// Entity indices bucketed by ground cell, for radius queries.
#[derive(Debug, Default)]
struct Grid {
    cells: HashMap<(i32, i32), (u32, u32)>,
    order: Vec<u32>,
    pos: Vec<[f32; 3]>,
}

fn cell_of(v: f32) -> i32 {
    (v / CELL_M).floor() as i32
}

impl Grid {
    fn build(pos: Vec<[f32; 3]>) -> Self {
        let key = |i: &u32| (cell_of(pos[*i as usize][0]), cell_of(pos[*i as usize][1]));
        let mut order: Vec<u32> = (0..pos.len() as u32).collect();
        order.sort_unstable_by_key(key);
        let mut cells: HashMap<(i32, i32), (u32, u32)> = HashMap::new();
        for (at, index) in order.iter().enumerate() {
            cells.entry(key(index)).or_insert((at as u32, 0)).1 += 1;
        }
        Self { cells, order, pos }
    }

    fn dist_sq(&self, index: u32, from: [f32; 3]) -> f32 {
        let p = self.pos[index as usize];
        let (dx, dy, dz) = (p[0] - from[0], p[1] - from[1], p[2] - from[2]);
        dx * dx + dy * dy + dz * dz
    }

    /// Call `f(index, distance squared)` for everything within `radius`.
    fn within(&self, from: [f32; 3], radius: f32, mut f: impl FnMut(u32, f32)) {
        let r2 = radius * radius;
        let (x0, x1) = (cell_of(from[0] - radius), cell_of(from[0] + radius));
        let (y0, y1) = (cell_of(from[1] - radius), cell_of(from[1] + radius));
        let span = (x1 as i64 - x0 as i64 + 1).saturating_mul(y1 as i64 - y0 as i64 + 1);
        let mut visit = |index: u32| {
            let d = self.dist_sq(index, from);
            if d <= r2 {
                f(index, d);
            }
        };
        if span > self.cells.len() as i64 {
            (0..self.pos.len() as u32).for_each(visit);
            return;
        }
        for x in x0..=x1 {
            for y in y0..=y1 {
                if let Some((start, len)) = self.cells.get(&(x, y)) {
                    self.order[*start as usize..(*start + *len) as usize]
                        .iter()
                        .for_each(|index| visit(*index));
                }
            }
        }
    }
}

/// One immutable pass of state, shared by every snapshot worker and kept alive
/// by the sessions that use it as their delta base.
#[derive(Debug, Default)]
pub struct StateFrame {
    pub tick: u64,
    pub server_time_ms: u64,
    pub world: WorldSnapshot,
    /// Each list is sorted by id and has no duplicate id.
    pub players: Vec<PlayerQ>,
    pub vehicles: Vec<VehicleQ>,
    pub npcs: Vec<NpcQ>,
    player_grid: Grid,
    vehicle_grid: Grid,
    npc_grid: Grid,
}

fn flat(p: Vec3) -> [f32; 3] {
    // A non-finite position must not poison the grid or a distance compare.
    let f = |v: f32| if v.is_finite() { v } else { 0.0 };
    [f(p.x), f(p.y), f(p.z)]
}

impl StateFrame {
    /// Quantise, sort and index the raw state. Run this outside the backend's
    /// lock.
    pub fn build(mut raw: RawState) -> Self {
        raw.players.sort_unstable_by_key(|p| p.id);
        raw.players.dedup_by_key(|p| p.id);
        raw.vehicles.sort_unstable_by_key(|v| v.id);
        raw.vehicles.dedup_by_key(|v| v.id);
        raw.npcs.sort_unstable_by_key(|n| n.id);
        raw.npcs.dedup_by_key(|n| n.id);
        Self {
            tick: raw.tick,
            server_time_ms: raw.server_time_ms,
            world: raw.world,
            player_grid: Grid::build(raw.players.iter().map(|p| flat(p.position)).collect()),
            vehicle_grid: Grid::build(raw.vehicles.iter().map(|v| flat(v.position)).collect()),
            npc_grid: Grid::build(raw.npcs.iter().map(|n| flat(n.position)).collect()),
            players: raw.players.into_iter().map(PlayerQ::from_state).collect(),
            vehicles: raw
                .vehicles
                .into_iter()
                .map(VehicleQ::from_snapshot)
                .collect(),
            npcs: raw.npcs.into_iter().map(NpcQ::from_snapshot).collect(),
        }
    }

    pub fn player_index(&self, id: u64) -> Option<u32> {
        index_of(&self.players, id)
    }

    /// The same, with the index the player had last time as a first guess.
    fn player_index_near(&self, id: u64, guess: u32) -> Option<u32> {
        match self.players.get(guess as usize) {
            Some(player) if player.id == id => Some(guess),
            _ => self.player_index(id),
        }
    }
}

fn index_of<E: Record>(list: &[E], id: u64) -> Option<u32> {
    list.binary_search_by_key(&id, Record::id)
        .ok()
        .map(|i| i as u32)
}

/// Interest limits of one server.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StateLimits {
    pub player_radius: f32,
    pub max_players: usize,
    pub vehicle_radius: f32,
    pub max_vehicles: usize,
}

impl Default for StateLimits {
    /// What the protocol 9 backend shows at up to 200 players.
    fn default() -> Self {
        Self {
            player_radius: 350.0,
            max_players: 64,
            vehicle_radius: 450.0,
            max_vehicles: 128,
        }
    }
}

/// What one receiver sees in one frame: indices into the frame, by id.
#[derive(Clone, Debug, Default)]
struct View {
    players: Vec<u32>,
    vehicles: Vec<u32>,
    npcs: Vec<u32>,
    ped_density: u8,
    vehicle_density: u8,
}

/// Reused per worker so interest allocates nothing in steady state.
#[derive(Default)]
pub struct Scratch {
    ranked: Vec<(f32, u32)>,
    seated: Vec<(f32, u32)>,
    sticky: Marks,
}

/// A set of indices that is emptied without touching its memory: an index is in
/// it when its entry holds the current round.
#[derive(Default)]
struct Marks {
    round: u32,
    marked: Vec<u32>,
}

impl Marks {
    /// Empties the set, for indices below `len`.
    fn start(&mut self, len: usize) {
        if self.round == u32::MAX {
            self.marked.clear();
            self.round = 0;
        }
        self.round += 1;
        if self.marked.len() < len {
            self.marked.resize(len, 0);
        }
    }

    fn insert(&mut self, index: u32) {
        self.marked[index as usize] = self.round;
    }

    fn contains(&self, index: u32) -> bool {
        self.marked[index as usize] == self.round
    }
}

/// Keep the `cap` lowest ranks. Ties break on the index, which is id order, so
/// the choice is deterministic.
fn keep_nearest(ranked: &mut Vec<(f32, u32)>, cap: usize) {
    let order = |a: &(f32, u32), b: &(f32, u32)| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1));
    if cap == 0 {
        ranked.clear();
    } else if ranked.len() > cap {
        ranked.select_nth_unstable_by(cap - 1, order);
        ranked.truncate(cap);
    }
}

/// Marks the current-frame indices of the entities in a base list.
fn carry<E: Record>(now: &[E], base: &[E], picked: &[u32], out: &mut Marks) {
    out.start(now.len());
    for index in picked {
        let id = base[*index as usize].id();
        // Nobody with a lower id came or went since the base: same index. The
        // search costs a cache miss per step in a list of thousands.
        let same = now.get(*index as usize).is_some_and(|e| e.id() == id);
        if let Some(at) = same.then_some(*index).or_else(|| index_of(now, id)) {
            out.insert(at);
        }
    }
}

impl StateFrame {
    fn view(
        &self,
        me: u32,
        limits: &StateLimits,
        base: Option<&Baseline>,
        with_npcs: bool,
        scratch: &mut Scratch,
    ) -> View {
        let mut view = View::default();
        let at = self.player_grid.pos[me as usize];
        let own_vehicle = self.players[me as usize].vehicle_id;
        let Scratch {
            ranked,
            seated,
            sticky,
        } = scratch;

        // Self and everyone in the same vehicle are pinned: a passenger must
        // never lose its driver to the radius or the cap.
        ranked.clear();
        sticky.start(self.players.len());
        if let Some(base) = base {
            carry(
                &self.players,
                &base.frame.players,
                &base.view.players,
                sticky,
            );
        }
        let rank = |sticky: &Marks, index: u32, d: f32| {
            if sticky.contains(index) {
                d * STICKY_RANK
            } else {
                d
            }
        };
        let pinned = |index: u32| {
            index == me
                || (own_vehicle != 0 && self.players[index as usize].vehicle_id == own_vehicle)
        };
        view.players.push(me);
        self.player_grid
            .within(at, limits.player_radius, |index, d| {
                if pinned(index) {
                    view.players.push(index);
                } else {
                    ranked.push((rank(sticky, index, d), index));
                }
            });
        if own_vehicle != 0 {
            if let Some(vehicle) = index_of(&self.vehicles, own_vehicle) {
                for (_, player) in &self.vehicles[vehicle as usize].occupants {
                    // Occupants the radius query missed.
                    view.players.extend(index_of(&self.players, *player));
                }
            }
        }
        view.players.sort_unstable();
        view.players.dedup();
        // The seat list and a player's own vehicle_id can disagree for a tick:
        // an occupant added above may also have been ranked as a bystander.
        ranked.retain(|(_, index)| view.players.binary_search(index).is_err());
        keep_nearest(
            ranked,
            limits.max_players.max(1).saturating_sub(view.players.len()),
        );
        view.players.extend(ranked.iter().map(|(_, index)| *index));
        view.players.sort_unstable();

        ranked.clear();
        sticky.start(self.vehicles.len());
        if let Some(base) = base {
            carry(
                &self.vehicles,
                &base.frame.vehicles,
                &base.view.vehicles,
                sticky,
            );
        }
        let own = (own_vehicle != 0)
            .then(|| index_of(&self.vehicles, own_vehicle))
            .flatten();
        self.vehicle_grid
            .within(at, limits.vehicle_radius, |index, d| {
                if Some(index) != own {
                    ranked.push((rank(sticky, index, d), index));
                }
            });
        view.vehicles.extend(own);
        keep_nearest(
            ranked,
            limits.max_vehicles.saturating_sub(view.vehicles.len()),
        );
        view.vehicles.extend(ranked.iter().map(|(_, index)| *index));
        view.vehicles.sort_unstable();

        if with_npcs {
            self.view_npcs(me, at, base, ranked, seated, sticky, &mut view);
        }
        view
    }

    /// The same selection as `NpcRegistry::snapshot_for`: other owners' NPCs
    /// within `NPC_INTEREST`, nearest vehicles and pedestrians first, and
    /// seated peds only with their vehicle.
    #[allow(clippy::too_many_arguments)]
    fn view_npcs(
        &self,
        me: u32,
        at: [f32; 3],
        base: Option<&Baseline>,
        ranked: &mut Vec<(f32, u32)>,
        seated: &mut Vec<(f32, u32)>,
        sticky: &mut Marks,
        view: &mut View,
    ) {
        let my_id = self.players[me as usize].id;
        sticky.start(self.npcs.len());
        if let Some(base) = base {
            carry(&self.npcs, &base.frame.npcs, &base.view.npcs, sticky);
        }
        let (mut near_peds, mut near_vehicles) = (0usize, 0usize);
        let mut peds: Vec<(f32, u32)> = Vec::new();
        ranked.clear();
        seated.clear();
        let budget = npcs::NPC_RADIUS * npcs::NPC_RADIUS;
        self.npc_grid.within(at, npcs::NPC_INTEREST, |index, d| {
            let npc = &self.npcs[index as usize];
            if npc.owner == my_id {
                return;
            }
            // Like the registry's budget count: peds on foot and vehicles.
            let on_foot = npc.kind == NPC_KIND_PED && npc.vehicle == 0;
            if d <= budget {
                near_vehicles += (npc.kind == NPC_KIND_VEHICLE) as usize;
                near_peds += on_foot as usize;
            }
            let d = if sticky.contains(index) {
                d * STICKY_RANK
            } else {
                d
            };
            if npc.kind == NPC_KIND_VEHICLE {
                ranked.push((d, index));
            } else if on_foot {
                peds.push((d, index));
            } else {
                seated.push((d, index));
            }
        });
        keep_nearest(ranked, npcs::NPC_SNAPSHOT_VEHICLES);
        keep_nearest(&mut peds, npcs::NPC_SNAPSHOT_PEDS);
        view.npcs.extend(ranked.iter().map(|(_, index)| *index));
        view.npcs.sort_unstable();
        seated.retain(|(_, index)| {
            index_of(&self.npcs, self.npcs[*index as usize].vehicle as u64)
                .is_some_and(|vehicle| view.npcs.binary_search(&vehicle).is_ok())
        });
        keep_nearest(seated, npcs::NPC_SNAPSHOT_SEATED);
        view.npcs.extend(peds.iter().map(|(_, index)| *index));
        view.npcs.extend(seated.iter().map(|(_, index)| *index));
        view.npcs.sort_unstable();
        let free = |used: usize, budget: usize| {
            let share = (1.0 - used as f32 / budget as f32).clamp(0.0, 1.0);
            (share * DENSITY_STEPS).round() as u8
        };
        view.ped_density = free(near_peds, npcs::NPC_PED_BUDGET);
        view.vehicle_density = free(near_vehicles, npcs::NPC_VEHICLE_BUDGET);
    }
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

/// A sent frame as the server remembers it: the shared frame plus the indices
/// this client was sent. No per-session copy of any entity.
#[derive(Clone, Debug)]
struct Baseline {
    number: u32,
    /// Where new entities are measured from. A delta inherits its base's
    /// anchor, so both ends agree on it without sending it.
    anchor: [i32; 3],
    frame: Arc<StateFrame>,
    view: View,
}

/// Wire bytes of one encoded frame, by section.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SectionBytes {
    pub header: usize,
    pub players: usize,
    pub vehicles: usize,
    pub npcs: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Encoded {
    pub keyframe: bool,
    pub bytes: SectionBytes,
}

/// Counters a server adds up for its status line and report.
#[derive(Clone, Copy, Debug, Default)]
pub struct EncoderStats {
    pub keyframes: u64,
    /// Keyframes sent because nothing confirmed the earlier one in time.
    pub key_resends: u64,
    pub deltas: u64,
    pub acks: u64,
    pub nacks: u64,
    /// Frames rebuilt with lower caps to fit the fragment limit.
    pub shrunk: u64,
}

/// Per-session state of the server side.
#[derive(Debug, Default)]
pub struct StateEncoder {
    /// The newest confirmed frame.
    base: Option<Baseline>,
    /// The keyframe just sent. It almost always arrives, so deltas use it
    /// before its ACK; if it was lost, the first delta makes the client say so.
    root: Option<Baseline>,
    /// Complete frames that may still be confirmed, oldest first.
    sent: VecDeque<Baseline>,
    last_key_ms: u64,
    /// Keyframes in a row that nothing confirmed.
    unanswered: u32,
    /// NACKs since the confirmed base last changed.
    doubts: u32,
    last_npc_number: Option<u32>,
    /// Where the player was in the last frame's list.
    me: u32,
    pub stats: EncoderStats,
}

const FLAG_CLOCK: u8 = 1;
const FLAG_WORLD: u8 = 2;
const FLAG_NPCS: u8 = 4;

impl StateEncoder {
    /// The client stored this frame: deltas use it from now on.
    pub fn on_ack(&mut self, number: u32) {
        if let Some(at) = self.sent.iter().position(|sent| sent.number == number) {
            self.stats.acks += 1;
            self.unanswered = 0;
            self.doubts = 0;
            self.root = None;
            self.base = self.sent.drain(..=at).next_back();
        }
    }

    /// The client does not have the frame the deltas use: start over. A NACK
    /// for any other frame is late and means nothing now.
    pub fn on_nack(&mut self, wanted: u32) {
        self.stats.nacks += 1;
        if self.delta_base().map(|base| base.number) != Some(wanted) {
            return;
        }
        self.doubts += 1;
        if self.base.is_none() || self.doubts >= NACKS_AGAINST_ACK {
            self.doubts = 0;
            self.base = None;
            self.root = None;
            self.sent.clear();
        }
    }

    fn delta_base(&self) -> Option<&Baseline> {
        self.base.as_ref().or(self.root.as_ref())
    }

    /// The frame deltas are encoded against, for diagnosis.
    pub fn base_number(&self) -> Option<u32> {
        self.delta_base().map(|base| base.number)
    }

    fn keyframe_due(&mut self, now_ms: u64, rtt_ms: u64) -> bool {
        if self.base.is_some() {
            return false;
        }
        let waited = now_ms.saturating_sub(self.last_key_ms);
        let backoff = self.unanswered.saturating_sub(1).min(MAX_KEY_BACKOFF);
        if self.root.is_some() {
            let due = waited >= KEY_ACK_TIMEOUT_MS.max(rtt_ms.saturating_mul(3)) << backoff;
            self.stats.key_resends += due as u64;
            return due;
        }
        self.unanswered == 0 || waited >= KEY_RETRY_MS << backoff
    }

    /// Encode this session's frame into `out` (cleared first), including the
    /// kind byte. Returns `None` when there is nothing useful to send: the
    /// player is not in the frame, or the client has no keyframe and the next
    /// one is not due yet.
    #[allow(clippy::too_many_arguments)]
    pub fn encode(
        &mut self,
        frame: &Arc<StateFrame>,
        number: u32,
        player_id: u64,
        limits: &StateLimits,
        now_ms: u64,
        rtt_ms: u64,
        scratch: &mut Scratch,
        out: &mut Vec<u8>,
    ) -> Option<Encoded> {
        let me = frame.player_index_near(player_id, self.me)?;
        self.me = me;
        let keyframe = self.keyframe_due(now_ms, rtt_ms);
        if !keyframe && self.delta_base().is_none() {
            return None;
        }
        // NPCs run at half the snapshot rate, per session, so a pacer skip
        // delays them one pass instead of dropping a whole NPC update.
        let npcs = keyframe
            || self
                .last_npc_number
                .map_or(true, |last| number.wrapping_sub(last) >= 2);
        let mut limits = *limits;
        loop {
            let view = frame.view(me, &limits, self.delta_base(), npcs, scratch);
            let anchor = frame.players[me as usize].pos;
            out.clear();
            let bytes = match (self.delta_base(), keyframe) {
                (Some(base), false) => write_delta(frame, number, &view, npcs, base, out),
                _ => write_key(frame, number, &view, anchor, out),
            };
            if out.len() > MAX_STATE_BYTES && limits.max_players + limits.max_vehicles > 2 {
                self.stats.shrunk += 1;
                limits.max_players = (limits.max_players / 2).max(1);
                limits.max_vehicles = (limits.max_vehicles / 2).max(1);
                continue;
            }
            let sent = Baseline {
                number,
                anchor: match self.delta_base() {
                    Some(base) if !keyframe => base.anchor,
                    _ => anchor,
                },
                frame: frame.clone(),
                view,
            };
            if keyframe {
                // The base only ever moves forward. Once deltas use this
                // keyframe the client drops what came before it, so a late ACK
                // for an earlier frame must not bring that one back.
                self.sent.clear();
                self.stats.keyframes += 1;
                self.unanswered = self.unanswered.saturating_add(1);
                self.last_key_ms = now_ms;
                self.root = Some(sent.clone());
            } else {
                self.stats.deltas += 1;
            }
            // Only a frame with every section can be a base: without the NPCs
            // the server would have to guess which NPC list the client kept.
            if npcs {
                self.last_npc_number = Some(number);
                while self.sent.len() >= MAX_SENT {
                    self.sent.pop_front();
                }
                self.sent.push_back(sent);
            }
            return Some(Encoded { keyframe, bytes });
        }
    }
}

fn write_world(world: &WorldSnapshot, out: &mut Vec<u8>) {
    put_var(out, world.day as u64);
    out.push(world.weather);
    put_var(out, world.revision);
}

fn write_key(
    frame: &StateFrame,
    number: u32,
    view: &View,
    anchor: [i32; 3],
    out: &mut Vec<u8>,
) -> SectionBytes {
    out.push(KIND_STATE_KEY);
    out.extend_from_slice(&number.to_le_bytes());
    out.extend_from_slice(&frame.tick.to_le_bytes());
    out.extend_from_slice(&frame.server_time_ms.to_le_bytes());
    put_var(out, frame.world.clock_seconds as u64);
    write_world(&frame.world, out);
    for axis in anchor {
        out.extend_from_slice(&axis.to_le_bytes());
    }
    let header = out.len();
    write_new(&frame.players, &view.players, anchor, out);
    let players = out.len();
    write_new(&frame.vehicles, &view.vehicles, anchor, out);
    let vehicles = out.len();
    out.push(view.ped_density);
    out.push(view.vehicle_density);
    write_new(&frame.npcs, &view.npcs, anchor, out);
    SectionBytes {
        header,
        players: players - header,
        vehicles: vehicles - players,
        npcs: out.len() - vehicles,
    }
}

fn write_new<E: Record>(list: &[E], picked: &[u32], anchor: [i32; 3], out: &mut Vec<u8>) {
    put_var(out, picked.len() as u64);
    let mut last = 0u64;
    for index in picked {
        write_full(&list[*index as usize], anchor, &mut last, out);
    }
}

fn write_full<E: Record>(entity: &E, anchor: [i32; 3], last: &mut u64, out: &mut Vec<u8>) {
    let blank = E::blank(entity.id(), anchor);
    let mask = entity.mask(&blank, 0);
    put_var(out, entity.id().wrapping_sub(*last));
    *last = entity.id();
    put_var(out, mask as u64);
    entity.write(&blank, mask, out);
}

fn write_delta(
    frame: &StateFrame,
    number: u32,
    view: &View,
    npcs: bool,
    base: &Baseline,
    out: &mut Vec<u8>,
) -> SectionBytes {
    let key = &base.frame;
    let dt = frame.server_time_ms.saturating_sub(key.server_time_ms);
    out.push(KIND_STATE_DELTA);
    out.extend_from_slice(&base.number.to_le_bytes());
    put_var(out, number.wrapping_sub(base.number) as u64);
    put_var(out, frame.tick.wrapping_sub(key.tick));
    put_var(out, dt);
    let world = WorldSnapshot {
        clock_seconds: key.world.clock_seconds,
        ..frame.world
    };
    let clock = frame.world.clock_seconds != key.world.clock_seconds;
    let other = world != key.world;
    out.push(
        if clock { FLAG_CLOCK } else { 0 }
            | if other { FLAG_WORLD } else { 0 }
            | if npcs { FLAG_NPCS } else { 0 },
    );
    if clock {
        put_zig(
            out,
            frame.world.clock_seconds as i64 - key.world.clock_seconds as i64,
        );
    }
    if other {
        write_world(&frame.world, out);
    }
    let header = out.len();
    write_changes(
        &frame.players,
        &view.players,
        &key.players,
        &base.view.players,
        base.anchor,
        dt,
        out,
    );
    let players = out.len();
    write_changes(
        &frame.vehicles,
        &view.vehicles,
        &key.vehicles,
        &base.view.vehicles,
        base.anchor,
        dt,
        out,
    );
    let vehicles = out.len();
    if npcs {
        out.push(view.ped_density);
        out.push(view.vehicle_density);
        write_changes(
            &frame.npcs,
            &view.npcs,
            &key.npcs,
            &base.view.npcs,
            base.anchor,
            dt,
            out,
        );
    }
    SectionBytes {
        header,
        players: players - header,
        vehicles: vehicles - players,
        npcs: out.len() - vehicles,
    }
}

/// Removed base slots, then changed base slots, then new entities. A base
/// entity that is in neither list is present and unchanged.
fn write_changes<E: Record>(
    now: &[E],
    picked: &[u32],
    key: &[E],
    key_picked: &[u32],
    anchor: [i32; 3],
    dt: u64,
    out: &mut Vec<u8>,
) {
    // Both lists are in id order: one merge finds all three groups. Each group
    // is written to the end of `out`, then its count is put in front.
    let mut removed: Vec<u32> = Vec::new();
    let mut changed: Vec<(u32, u32, u32)> = Vec::new();
    let mut fresh: Vec<u32> = Vec::new();
    let mut slot = 0usize;
    for index in picked {
        let entity = &now[*index as usize];
        while slot < key_picked.len() && key[key_picked[slot] as usize].id() < entity.id() {
            removed.push(slot as u32);
            slot += 1;
        }
        if slot < key_picked.len() && key[key_picked[slot] as usize].id() == entity.id() {
            let mask = entity.mask(&key[key_picked[slot] as usize], dt);
            if mask != 0 {
                changed.push((slot as u32, *index, mask));
            }
            slot += 1;
        } else {
            fresh.push(*index);
        }
    }
    removed.extend(slot as u32..key_picked.len() as u32);

    put_var(out, removed.len() as u64);
    let mut next = 0u32;
    for slot in removed {
        put_var(out, (slot - next) as u64);
        next = slot + 1;
    }
    put_var(out, changed.len() as u64);
    next = 0;
    for (slot, index, mask) in changed {
        put_var(out, (slot - next) as u64);
        next = slot + 1;
        put_var(out, mask as u64);
        now[index as usize].write(&key[key_picked[slot as usize] as usize], mask, out);
    }
    put_var(out, fresh.len() as u64);
    let mut last = 0u64;
    for index in fresh {
        write_full(&now[index as usize], anchor, &mut last, out);
    }
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

/// Reconstructed state on the client. Lists are sorted by id.
#[derive(Clone, Debug, PartialEq)]
pub struct ClientState {
    /// Snapshot pass number; orders frames and names bases.
    pub number: u32,
    pub tick: u64,
    pub server_time_ms: u64,
    pub world: WorldSnapshot,
    anchor: [i32; 3],
    pub players: Vec<PlayerQ>,
    pub vehicles: Vec<VehicleQ>,
    pub npcs: Vec<NpcQ>,
    /// Server time of the NPC section: it can be one pass older than the rest.
    pub npc_time_ms: u64,
    ped_density: u8,
    vehicle_density: u8,
}

impl ClientState {
    /// The protocol 9 snapshot the game adapter reads.
    pub fn to_snapshot(&self) -> ServerSnapshot {
        ServerSnapshot {
            tick: self.tick,
            server_time_ms: self.server_time_ms,
            players: self.players.iter().map(PlayerQ::to_snapshot).collect(),
            vehicles: self.vehicles.iter().map(VehicleQ::to_snapshot).collect(),
            world: self.world,
        }
    }

    /// The protocol 9 NPC batch the game adapter reads.
    pub fn to_npc_batch(&self) -> NpcSnapshotBatch {
        NpcSnapshotBatch {
            server_time_ms: self.npc_time_ms,
            npcs: self.npcs.iter().map(NpcQ::to_snapshot).collect(),
            ped_density: self.ped_density as f32 / DENSITY_STEPS,
            vehicle_density: self.vehicle_density as f32 / DENSITY_STEPS,
        }
    }
}

/// What a received frame asks the client to do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Received {
    /// `StateDecoder::latest` moved forward.
    pub applied: bool,
    pub keyframe: bool,
    /// The frame carried an NPC section, so it is complete.
    pub npcs: bool,
    /// Confirm this frame.
    pub ack: Option<u32>,
    /// Report this base as missing.
    pub nack: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DecoderStats {
    pub keyframes: u64,
    pub deltas: u64,
    /// Frames that arrived after a newer one.
    pub stale: u64,
    /// Deltas whose base is not stored.
    pub missing_key: u64,
    pub malformed: u64,
}

/// Per-connection state of the client side.
#[derive(Debug, Default)]
pub struct StateDecoder {
    /// Complete frames that a delta may name, by number. The first one is the
    /// base the server used last; older ones are gone for good.
    stored: VecDeque<Arc<ClientState>>,
    latest: Option<Arc<ClientState>>,
    last_ack_ms: Option<u64>,
    last_nack_ms: Option<u64>,
    /// The base that is missing, and since when.
    missing: Option<(u32, u64)>,
    pub stats: DecoderStats,
}

/// `a` is a later pass than `b`, across a wrap.
fn newer(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) as i32 > 0
}

fn due(last: &mut Option<u64>, now_ms: u64, interval_ms: u64) -> bool {
    if last.is_some_and(|at| now_ms.saturating_sub(at) < interval_ms) {
        return false;
    }
    *last = Some(now_ms);
    true
}

impl StateDecoder {
    pub fn latest(&self) -> Option<&Arc<ClientState>> {
        self.latest.as_ref()
    }

    /// Handle one state frame body, kind byte included. Malformed input is
    /// counted and dropped; it never changes the stored state.
    pub fn receive(&mut self, body: &[u8], now_ms: u64) -> Received {
        match body.first() {
            Some(&KIND_STATE_KEY) => match read_key(&body[1..]) {
                Some(state) => {
                    self.stats.keyframes += 1;
                    self.accept(state, true, true, true, now_ms)
                }
                None => self.malformed(),
            },
            Some(&KIND_STATE_DELTA) => self.receive_delta(&body[1..], now_ms),
            _ => self.malformed(),
        }
    }

    fn malformed(&mut self) -> Received {
        self.stats.malformed += 1;
        Received::default()
    }

    fn receive_delta(&mut self, body: &[u8], now_ms: u64) -> Received {
        let mut r = Reader { data: body };
        let Some(wanted) = r.u32() else {
            return self.malformed();
        };
        let Some(at) = self.stored.iter().position(|s| s.number == wanted) else {
            // Older than anything stored: this frame was overtaken by one that
            // already moved the base, or the server is behind. A NACK would
            // throw a good base away; the newest stored frame answers both.
            if self.stored.front().is_some_and(|s| newer(s.number, wanted)) {
                self.stats.stale += 1;
                let newest = self.stored.back().map(|newest| newest.number);
                let repeat = due(&mut self.last_ack_ms, now_ms, ACK_INTERVAL_MS);
                return Received {
                    ack: newest.filter(|_| repeat),
                    ..Received::default()
                };
            }
            self.stats.missing_key += 1;
            let since = match self.missing {
                Some((number, since)) if number == wanted => since,
                _ => now_ms,
            };
            self.missing = Some((wanted, since));
            let lost = now_ms.saturating_sub(since) >= NACK_GRACE_MS
                && due(&mut self.last_nack_ms, now_ms, NACK_INTERVAL_MS);
            return Received {
                nack: lost.then_some(wanted),
                ..Received::default()
            };
        };
        let base = self.stored[at].clone();
        let Some((state, npcs, fresh)) = read_delta(&mut r, &base, self.latest.as_deref()) else {
            return self.malformed();
        };
        self.stats.deltas += 1;
        // The server only moves forward: everything before this base is done.
        self.stored.drain(..at);
        self.accept(state, false, npcs, fresh, now_ms)
    }

    /// Store a decoded frame if it can be a base, and show it unless a newer
    /// one is already shown.
    fn accept(
        &mut self,
        state: ClientState,
        keyframe: bool,
        npcs: bool,
        fresh: bool,
        now_ms: u64,
    ) -> Received {
        let number = state.number;
        let state = Arc::new(state);
        let mut ack = None;
        if npcs {
            // A late frame is still a valid base, so it goes in its place.
            let at = self
                .stored
                .iter()
                .position(|s| !newer(number, s.number))
                .unwrap_or(self.stored.len());
            if self.stored.get(at).map_or(true, |s| s.number != number) {
                self.stored.insert(at, state.clone());
            }
            if self.stored.len() > MAX_STORED {
                // No ACK got through for a long time. Keep the base in use and
                // the newest frames.
                self.stored.remove(1);
            }
            // New entities cost a full record per frame until this frame is
            // confirmed, so do not make the server wait for the interval.
            if fresh {
                self.last_ack_ms = None;
            }
            if due(&mut self.last_ack_ms, now_ms, ACK_INTERVAL_MS) {
                ack = self.stored.back().map(|newest| newest.number);
            }
        }
        let applied = self
            .latest
            .as_ref()
            .map_or(true, |latest| newer(number, latest.number));
        if applied {
            self.latest = Some(state);
        } else {
            self.stats.stale += 1;
        }
        Received {
            applied,
            keyframe,
            npcs,
            ack,
            nack: None,
        }
    }
}

fn read_key(body: &[u8]) -> Option<ClientState> {
    let mut r = Reader { data: body };
    let number = r.u32()?;
    let tick = r.u64()?;
    let server_time_ms = r.u64()?;
    let clock_seconds = r.var32()?;
    let world = read_world(&mut r, clock_seconds)?;
    let anchor = [r.i32()?, r.i32()?, r.i32()?];
    let players = read_new(&mut r, anchor)?;
    let vehicles = read_new(&mut r, anchor)?;
    let (ped_density, vehicle_density) = (r.u8()?, r.u8()?);
    let npcs: Vec<NpcQ> = read_new(&mut r, anchor)?;
    if !r.data.is_empty() || !npc_ids_fit(&npcs) {
        return None;
    }
    Some(ClientState {
        number,
        tick,
        server_time_ms,
        world,
        anchor,
        players,
        vehicles,
        npcs,
        npc_time_ms: server_time_ms,
        ped_density,
        vehicle_density,
    })
}

fn npc_ids_fit(npcs: &[NpcQ]) -> bool {
    npcs.last().map_or(true, |npc| npc.id <= u32::MAX as u64)
}

fn read_world(r: &mut Reader, clock_seconds: u32) -> Option<WorldSnapshot> {
    Some(WorldSnapshot {
        clock_seconds,
        day: r.var32()?,
        weather: r.u8()?,
        revision: r.var()?,
    })
}

fn read_full<E: Record>(r: &mut Reader, anchor: [i32; 3], last: &mut Option<u64>) -> Option<E> {
    let gap = r.var()?;
    let id = match *last {
        // Strictly increasing ids: no duplicates and no wrap.
        Some(last) => last.checked_add(gap).filter(|id| *id > last)?,
        None => gap,
    };
    *last = Some(id);
    let mask = r.var32()?;
    E::read(&E::blank(id, anchor), 0, mask, r)
}

fn read_new<E: Record>(r: &mut Reader, anchor: [i32; 3]) -> Option<Vec<E>> {
    let count = r.count(2)?;
    let mut out = Vec::with_capacity(count);
    let mut last = None;
    for _ in 0..count {
        out.push(read_full(r, anchor, &mut last)?);
    }
    Some(out)
}

fn read_delta(
    r: &mut Reader,
    key: &ClientState,
    latest: Option<&ClientState>,
) -> Option<(ClientState, bool, bool)> {
    let number = key.number.wrapping_add(r.var32()?);
    let tick = key.tick.wrapping_add(r.var()?);
    let dt = r.var()?;
    let flags = r.u8()?;
    if flags & !(FLAG_CLOCK | FLAG_WORLD | FLAG_NPCS) != 0 {
        return None;
    }
    let mut world = key.world;
    if flags & FLAG_CLOCK != 0 {
        world.clock_seconds =
            u32::try_from((world.clock_seconds as i64).checked_add(r.zig()?)?).ok()?;
    }
    if flags & FLAG_WORLD != 0 {
        world = read_world(r, world.clock_seconds)?;
    }
    let server_time_ms = key.server_time_ms.checked_add(dt)?;
    let mut fresh = false;
    let players = read_changes(r, &key.players, key.anchor, dt, &mut fresh)?;
    let vehicles = read_changes(r, &key.vehicles, key.anchor, dt, &mut fresh)?;
    let has_npcs = flags & FLAG_NPCS != 0;
    let (npcs, npc_time_ms, ped_density, vehicle_density) = if has_npcs {
        let (peds, cars) = (r.u8()?, r.u8()?);
        let npcs = read_changes(r, &key.npcs, key.anchor, dt, &mut fresh)?;
        (npcs, server_time_ms, peds, cars)
    } else {
        // No NPC section this pass: keep what is on screen.
        let from = latest.unwrap_or(key);
        (
            from.npcs.clone(),
            from.npc_time_ms,
            from.ped_density,
            from.vehicle_density,
        )
    };
    if !r.data.is_empty() || !npc_ids_fit(&npcs) {
        return None;
    }
    Some((
        ClientState {
            number,
            tick,
            server_time_ms,
            world,
            anchor: key.anchor,
            players,
            vehicles,
            npcs,
            npc_time_ms,
            ped_density,
            vehicle_density,
        },
        has_npcs,
        fresh,
    ))
}

fn read_changes<E: Record>(
    r: &mut Reader,
    key: &[E],
    anchor: [i32; 3],
    dt: u64,
    any_new: &mut bool,
) -> Option<Vec<E>> {
    /// The next strictly increasing slot in the base list.
    fn slot(r: &mut Reader, next: &mut usize, len: usize) -> Option<usize> {
        let at = next.checked_add(usize::try_from(r.var()?).ok()?)?;
        *next = at + 1;
        (at < len).then_some(at)
    }
    let mut gone = vec![false; key.len()];
    let count = r.count(1)?;
    let mut next = 0;
    for _ in 0..count {
        gone[slot(r, &mut next, key.len())?] = true;
    }
    let count = r.count(2)?;
    let mut changed: Vec<(usize, E)> = Vec::with_capacity(count);
    next = 0;
    for _ in 0..count {
        let at = slot(r, &mut next, key.len())?;
        let mask = r.var32()?;
        if gone[at] || mask == 0 {
            return None;
        }
        changed.push((at, E::read(&key[at], dt, mask, r)?));
    }
    let fresh: Vec<E> = read_new(r, anchor)?;
    *any_new |= !fresh.is_empty();

    let mut out = Vec::with_capacity(key.len() + fresh.len());
    let mut changed = changed.into_iter().peekable();
    let mut fresh = fresh.into_iter().peekable();
    for (at, base) in key.iter().enumerate() {
        while fresh.peek().is_some_and(|entity| entity.id() < base.id()) {
            out.push(fresh.next()?);
        }
        if fresh.peek().is_some_and(|entity| entity.id() == base.id()) && !gone[at] {
            return None;
        }
        if gone[at] {
            continue;
        }
        if changed.peek().is_some_and(|(slot, _)| *slot == at) {
            out.push(changed.next()?.1);
        } else {
            // Unchanged on the wire: only its age moved, with the clock.
            out.push(E::read(base, dt, 0, &mut Reader { data: &[] })?);
        }
    }
    out.extend(fresh);
    Some(out)
}

/// `KIND_STATE_ACK` or `KIND_STATE_NACK` with a frame number.
pub fn encode_feedback(kind: u8, number: u32) -> [u8; 5] {
    let mut out = [kind, 0, 0, 0, 0];
    out[1..].copy_from_slice(&number.to_le_bytes());
    out
}

pub fn decode_feedback(body: &[u8]) -> Option<u32> {
    (body.len() == 5).then(|| u32::from_le_bytes([body[1], body[2], body[3], body[4]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_forget_the_last_round_and_grow() {
        let mut marks = Marks::default();
        marks.start(4);
        marks.insert(3);
        assert!(marks.contains(3) && !marks.contains(0));
        marks.start(6);
        assert!((0..6).all(|index| !marks.contains(index)));
        marks.insert(5);
        assert!(marks.contains(5));
        // The round counter starts over without old marks coming back.
        marks.round = u32::MAX - 1;
        marks.start(6);
        marks.insert(1);
        marks.start(6);
        assert_eq!(marks.round, 1);
        assert!((0..6).all(|index| !marks.contains(index)));
    }

    /// The base's index is only a first guess: it is wrong for everybody with a
    /// higher id as soon as somebody joins or leaves.
    #[test]
    fn players_are_found_again_after_others_join_and_leave() {
        let list = |ids: &[u64]| -> Vec<PlayerQ> { ids.iter().map(|id| PlayerQ::blank(*id, [0; 3])).collect() };
        let base = list(&[1, 2, 4, 7, 9]);
        let mut marks = Marks::default();
        for (now, expected) in [
            (list(&[1, 2, 4, 7, 9]), vec![1, 3, 4]),
            (list(&[1, 2, 3, 4, 7, 9]), vec![1, 4, 5]),
            (list(&[2, 7, 9]), vec![0, 1, 2]),
            (list(&[1, 4, 9, 11, 12]), vec![2]),
            (list(&[]), vec![]),
        ] {
            carry(&now, &base, &[1, 3, 4], &mut marks);
            let found: Vec<u32> = (0..now.len() as u32).filter(|index| marks.contains(*index)).collect();
            assert_eq!(found, expected);
        }
    }
}
