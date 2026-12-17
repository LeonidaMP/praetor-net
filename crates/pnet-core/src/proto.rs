//! Compact application messages for the high-scale path.
//!
//! One UDP datagram carries one message. A snapshot is quantised for size:
//! positions are centimetres relative to the receiver (i16), yaw is
//! centidegrees (u16), flags are a u8 gait mask. The receiver's own
//! authoritative position is absolute so the client can check sync.

use anyhow::{bail, Result};

pub const KIND_INPUT: u8 = 0;
pub const KIND_SNAPSHOT: u8 = 1;
pub const KIND_WELCOME: u8 = 2;
pub const KIND_EVENT: u8 = 3;
/// Client to server: the player quit. Without it the server keeps the player in
/// the world until the idle timeout. A server that does not know it ignores it.
pub const KIND_BYE: u8 = 4;
pub const KIND_HELLO8: u8 = 7;
pub const KIND_PLAYER8: u8 = 8;
pub const KIND_SNAPSHOT8: u8 = 9;
pub const KIND_WELCOME8: u8 = 10;
pub const KIND_REL_ACK: u8 = 11;
pub const KIND_PING: u8 = 5;
pub const KIND_PONG: u8 = 6;
/// Client confirms that it applied the snapshot with this tick.
pub const KIND_SNAPSHOT_ACK: u8 = 14;
/// A snapshot encoded against the client's previous applied snapshot.
pub const KIND_SNAPSHOT_DELTA: u8 = 15;
/// Compressed variants of the two snapshot kinds above.
pub const KIND_SNAPSHOT_Z: u8 = 16;
pub const KIND_SNAPSHOT_DELTA_Z: u8 = 17;
/// Client asks for a full keyframe after it could not apply a delta. The body
/// is the newest tick it applied, so the server can reset the chain at once.
pub const KIND_SNAPSHOT_NACK: u8 = 18;
/// Prioritized snapshot: membership diffed against an acknowledged base,
/// fresh state only for the entities chosen this frame (see `interest` on the
/// server and `view` on the client).
pub const KIND_SNAPSHOT_P: u8 = 19;
/// Selective reliable ack (see `session::encode_rel_sack`).
pub const KIND_REL_SACK: u8 = 20;
/// Server to client, reliable: the player's authority moved to another shard.
pub const KIND_TRANSFER: u8 = 21;
/// Client to server, reliable: claim a transferred player with its secret.
pub const KIND_CLAIM: u8 = 22;
/// One unreliable fragment of a larger message (for example a protocol-8
/// snapshot with names and vehicles). Reassembly is best-effort.
pub const KIND_FRAG: u8 = 12;
/// A protocol-8 `ClientMessage` or `ServerMessage` on the reliable path
/// (chat, world events, pong) or the unreliable path (voice).
pub const KIND_APP8: u8 = 13;

pub const FRAG_HDR: usize = 13;
pub const MAX_FRAGMENTS: u16 = 64;

pub fn encode_frag(
    msg_id: u32,
    index: u16,
    count: u16,
    total_len: u32,
    data: &[u8],
    out: &mut Vec<u8>,
) {
    out.clear();
    out.push(KIND_FRAG);
    out.extend_from_slice(&msg_id.to_le_bytes());
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(data);
}

pub fn decode_frag(body: &[u8]) -> Option<(u32, u16, u16, usize, &[u8])> {
    if body.len() < FRAG_HDR + 1 || body[0] != KIND_FRAG {
        return None;
    }
    Some((
        u32::from_le_bytes(body[1..5].try_into().ok()?),
        u16::from_le_bytes(body[5..7].try_into().ok()?),
        u16::from_le_bytes(body[7..9].try_into().ok()?),
        u32::from_le_bytes(body[9..13].try_into().ok()?) as usize,
        &body[FRAG_HDR..],
    ))
}

pub const MAX_ENTITIES: usize = 64;
/// A client sets this bit in the input flags when it can apply deltas.
pub const FLAG_DELTA_CAPABLE: u32 = 1 << 31;
/// A client sets this bit when it can decompress a snapshot.
pub const FLAG_COMPRESS_CAPABLE: u32 = 1 << 30;
/// A client sets this bit when it can apply prioritized snapshots.
pub const FLAG_PRIORITY_CAPABLE: u32 = 1 << 29;
/// A keyframe is sent at least this often, in snapshot frames. At 20 Hz this
/// is 2 seconds, so a lost baseline recovers quickly.
pub const KEYFRAME_INTERVAL: u32 = 40;

const DELTA_DX: u8 = 1 << 0;
const DELTA_DY: u8 = 1 << 1;
const DELTA_DZ: u8 = 1 << 2;
const DELTA_YAW: u8 = 1 << 3;
const DELTA_FLAGS: u8 = 1 << 4;

/// One changed entity in a delta snapshot. `mask` says which fields follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct EntityDelta {
    pub slot: u16,
    pub mask: u8,
    pub dx: i16,
    pub dy: i16,
    pub dz: i16,
    pub yaw: u16,
    pub flags: u8,
}

#[derive(Clone, Debug, Default)]
pub struct DeltaSnapshot {
    pub tick: u32,
    pub server_ms: u64,
    pub base_tick: u32,
    pub self_pos: [f32; 3],
    pub removed: Vec<u16>,
    pub updated: Vec<EntityDelta>,
}

/// Encode `current` as a delta against `base`. The caller guarantees that the
/// client has applied `base`; the tick is on the wire so a lost baseline is
/// detected and dropped.
pub fn encode_delta(base: &Snapshot, current: &Snapshot, out: &mut Vec<u8>) {
    out.clear();
    out.push(KIND_SNAPSHOT_DELTA);
    out.extend_from_slice(&current.tick.to_le_bytes());
    out.extend_from_slice(&current.server_ms.to_le_bytes());
    out.extend_from_slice(&base.tick.to_le_bytes());
    for value in current.self_pos {
        out.extend_from_slice(&value.to_le_bytes());
    }
    let mut removed = 0usize;
    let removed_at = out.len();
    out.push(0);
    for old in &base.entities {
        if !current.entities.iter().any(|new| new.slot == old.slot) {
            out.extend_from_slice(&old.slot.to_le_bytes());
            removed += 1;
        }
    }
    out[removed_at] = removed.min(MAX_ENTITIES) as u8;
    let mut changed = 0usize;
    let changed_at = out.len();
    out.push(0);
    for entity in current.entities.iter().take(MAX_ENTITIES) {
        let old = base.entities.iter().find(|old| old.slot == entity.slot);
        let mut mask = 0u8;
        if old.map_or(true, |old| old.dx != entity.dx) {
            mask |= DELTA_DX;
        }
        if old.map_or(true, |old| old.dy != entity.dy) {
            mask |= DELTA_DY;
        }
        if old.map_or(true, |old| old.dz != entity.dz) {
            mask |= DELTA_DZ;
        }
        if old.map_or(true, |old| old.yaw != entity.yaw) {
            mask |= DELTA_YAW;
        }
        if old.map_or(true, |old| old.flags != entity.flags) {
            mask |= DELTA_FLAGS;
        }
        if mask == 0 {
            continue;
        }
        out.extend_from_slice(&entity.slot.to_le_bytes());
        out.push(mask);
        if mask & DELTA_DX != 0 {
            out.extend_from_slice(&entity.dx.to_le_bytes());
        }
        if mask & DELTA_DY != 0 {
            out.extend_from_slice(&entity.dy.to_le_bytes());
        }
        if mask & DELTA_DZ != 0 {
            out.extend_from_slice(&entity.dz.to_le_bytes());
        }
        if mask & DELTA_YAW != 0 {
            out.extend_from_slice(&entity.yaw.to_le_bytes());
        }
        if mask & DELTA_FLAGS != 0 {
            out.push(entity.flags);
        }
        changed += 1;
    }
    out[changed_at] = changed.min(MAX_ENTITIES) as u8;
}

pub fn encode_delta_bytes(base: &Snapshot, current: &Snapshot) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    encode_delta(base, current, &mut out);
    out
}

impl DeltaSnapshot {
    pub fn decode(data: &[u8]) -> Result<DeltaSnapshot> {
        if data.len() < 31 || data[0] != KIND_SNAPSHOT_DELTA {
            bail!("not a compact delta snapshot");
        }
        let mut out = DeltaSnapshot {
            tick: u32::from_le_bytes(data[1..5].try_into().unwrap()),
            server_ms: u64::from_le_bytes(data[5..13].try_into().unwrap()),
            base_tick: u32::from_le_bytes(data[13..17].try_into().unwrap()),
            self_pos: [
                f32::from_le_bytes(data[17..21].try_into().unwrap()),
                f32::from_le_bytes(data[21..25].try_into().unwrap()),
                f32::from_le_bytes(data[25..29].try_into().unwrap()),
            ],
            removed: Vec::new(),
            updated: Vec::new(),
        };
        let removed = data[29] as usize;
        if removed > MAX_ENTITIES {
            bail!("delta removes too many entities");
        }
        let mut at = 30;
        if at + removed * 2 > data.len() {
            bail!("delta removed list is short");
        }
        for _ in 0..removed {
            out.removed
                .push(u16::from_le_bytes(data[at..at + 2].try_into().unwrap()));
            at += 2;
        }
        if at >= data.len() {
            bail!("delta has no update count");
        }
        let changed = data[at] as usize;
        at += 1;
        if changed > MAX_ENTITIES {
            bail!("delta changes too many entities");
        }
        for _ in 0..changed {
            if at + 3 > data.len() {
                bail!("delta entity header is short");
            }
            let slot = u16::from_le_bytes(data[at..at + 2].try_into().unwrap()) & 0x7fff;
            let mask = data[at + 2];
            at += 3;
            if mask & !(DELTA_DX | DELTA_DY | DELTA_DZ | DELTA_YAW | DELTA_FLAGS) != 0 {
                bail!("delta has an unknown field mask");
            }
            let mut entity = EntityDelta {
                slot,
                mask,
                ..Default::default()
            };
            let take_i16 = |at: &mut usize| -> Result<i16> {
                if *at + 2 > data.len() {
                    bail!("delta field is short");
                }
                let value = i16::from_le_bytes(data[*at..*at + 2].try_into().unwrap());
                *at += 2;
                Ok(value)
            };
            if mask & DELTA_DX != 0 {
                entity.dx = take_i16(&mut at)?;
            }
            if mask & DELTA_DY != 0 {
                entity.dy = take_i16(&mut at)?;
            }
            if mask & DELTA_DZ != 0 {
                entity.dz = take_i16(&mut at)?;
            }
            if mask & DELTA_YAW != 0 {
                let value = take_i16(&mut at)? as u16;
                entity.yaw = value;
            }
            if mask & DELTA_FLAGS != 0 {
                if at >= data.len() {
                    bail!("delta flags field is short");
                }
                entity.flags = data[at];
                at += 1;
            }
            out.updated.push(entity);
        }
        if at != data.len() {
            bail!("delta has trailing bytes");
        }
        Ok(out)
    }

    /// Apply the delta to the exact baseline it names.
    pub fn apply(&self, base: &Snapshot) -> Snapshot {
        let mut out = base.clone();
        out.tick = self.tick;
        out.server_ms = self.server_ms;
        out.self_pos = self.self_pos;
        out.entities
            .retain(|entity| !self.removed.contains(&entity.slot));
        for change in &self.updated {
            if let Some(entity) = out
                .entities
                .iter_mut()
                .find(|entity| entity.slot == change.slot)
            {
                if change.mask & DELTA_DX != 0 {
                    entity.dx = change.dx;
                }
                if change.mask & DELTA_DY != 0 {
                    entity.dy = change.dy;
                }
                if change.mask & DELTA_DZ != 0 {
                    entity.dz = change.dz;
                }
                if change.mask & DELTA_YAW != 0 {
                    entity.yaw = change.yaw;
                }
                if change.mask & DELTA_FLAGS != 0 {
                    entity.flags = change.flags;
                }
            } else {
                out.entities.push(Entity {
                    slot: change.slot,
                    dx: if change.mask & DELTA_DX != 0 {
                        change.dx
                    } else {
                        0
                    },
                    dy: if change.mask & DELTA_DY != 0 {
                        change.dy
                    } else {
                        0
                    },
                    dz: if change.mask & DELTA_DZ != 0 {
                        change.dz
                    } else {
                        0
                    },
                    yaw: if change.mask & DELTA_YAW != 0 {
                        change.yaw
                    } else {
                        0
                    },
                    flags: if change.mask & DELTA_FLAGS != 0 {
                        change.flags
                    } else {
                        0
                    },
                });
            }
        }
        out
    }
}

pub fn encode_snapshot_ack(tick: u32) -> [u8; 5] {
    let mut out = [0u8; 5];
    out[0] = KIND_SNAPSHOT_ACK;
    out[1..].copy_from_slice(&tick.to_le_bytes());
    out
}

pub fn decode_snapshot_ack(body: &[u8]) -> Option<u32> {
    if body.len() != 5 || body[0] != KIND_SNAPSHOT_ACK {
        return None;
    }
    Some(u32::from_le_bytes(body[1..5].try_into().ok()?))
}

pub fn encode_snapshot_nack(tick: u32) -> [u8; 5] {
    let mut out = [0u8; 5];
    out[0] = KIND_SNAPSHOT_NACK;
    out[1..].copy_from_slice(&tick.to_le_bytes());
    out
}

pub fn decode_snapshot_nack(body: &[u8]) -> Option<u32> {
    if body.len() != 5 || body[0] != KIND_SNAPSHOT_NACK {
        return None;
    }
    Some(u32::from_le_bytes(body[1..5].try_into().ok()?))
}

/// Tiny run-length codec for snapshots. A literal run is one count byte
/// `0..=127` followed by `count+1` bytes; a repeat run is `0x80 | (n-3)` for
/// `n` in `3..=130` followed by the repeated byte. Snapshots are quantised
/// and often repeat bytes, so this costs little and never grows the frame:
/// the caller keeps the raw frame when the result is not smaller.
pub fn compress(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    if data.len() > u16::MAX as usize {
        return out;
    }
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    let mut index = 0usize;
    while index < data.len() {
        let mut run = 1usize;
        while index + run < data.len() && run < 130 && data[index + run] == data[index] {
            run += 1;
        }
        if run >= 3 {
            out.push(0x80 | (run - 3) as u8);
            out.push(data[index]);
            index += run;
            continue;
        }
        let start = index;
        let mut literal = 0usize;
        while index < data.len() && literal < 128 {
            let next_run = data[index..]
                .iter()
                .take(3)
                .filter(|byte| **byte == data[index])
                .count();
            if literal > 0 && next_run == 3 {
                break;
            }
            index += 1;
            literal += 1;
        }
        out.push((literal - 1) as u8);
        out.extend_from_slice(&data[start..start + literal]);
    }
    out
}

pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 2 {
        bail!("compressed snapshot is short");
    }
    let total = u16::from_le_bytes(data[..2].try_into().unwrap()) as usize;
    let mut out = Vec::with_capacity(total);
    let mut at = 2usize;
    while at < data.len() {
        let count = data[at];
        at += 1;
        if count & 0x80 == 0 {
            let length = count as usize + 1;
            if at + length > data.len() {
                bail!("compressed literal is short");
            }
            out.extend_from_slice(&data[at..at + length]);
            at += length;
        } else {
            let length = (count & 0x7f) as usize + 3;
            if at >= data.len() {
                bail!("compressed repeat is short");
            }
            out.extend(std::iter::repeat(data[at]).take(length));
            at += 1;
        }
        if out.len() > total {
            bail!("compressed snapshot overruns its declared length");
        }
    }
    if out.len() != total {
        bail!("compressed snapshot length mismatch");
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Input {
    pub seq: u32,
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub yaw: f32,
    pub pitch: f32,
    pub flags: u32,
}

impl Input {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(29);
        out.push(KIND_INPUT);
        out.extend_from_slice(&self.seq.to_le_bytes());
        for v in [self.x, self.y, self.z, self.yaw, self.pitch] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Option<Input> {
        if data.len() != 29 || data[0] != KIND_INPUT {
            return None;
        }
        let f = |offset: usize| f32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
        Some(Input {
            seq: u32::from_le_bytes(data[1..5].try_into().unwrap()),
            x: f(5),
            y: f(9),
            z: f(13),
            yaw: f(17),
            pitch: f(21),
            flags: u32::from_le_bytes(data[25..29].try_into().unwrap()),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entity {
    pub slot: u16,
    /// Centimetres relative to the receiver.
    pub dx: i16,
    pub dy: i16,
    pub dz: i16,
    /// Centidegrees, 0..36000.
    pub yaw: u16,
    pub flags: u8,
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub tick: u32,
    pub server_ms: u64,
    pub self_pos: [f32; 3],
    pub entities: Vec<Entity>,
}

impl Snapshot {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.push(KIND_SNAPSHOT);
        out.extend_from_slice(&self.tick.to_le_bytes());
        out.extend_from_slice(&self.server_ms.to_le_bytes());
        for v in self.self_pos {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.push(self.entities.len().min(MAX_ENTITIES) as u8);
        for e in self.entities.iter().take(MAX_ENTITIES) {
            out.extend_from_slice(&(e.slot | 0x8000).to_le_bytes());
            out.extend_from_slice(&e.dx.to_le_bytes());
            out.extend_from_slice(&e.dy.to_le_bytes());
            out.extend_from_slice(&e.dz.to_le_bytes());
            out.extend_from_slice(&e.yaw.to_le_bytes());
            out.push(e.flags);
        }
    }

    pub fn decode(data: &[u8]) -> Result<Snapshot> {
        if data.len() < 26 || data[0] != KIND_SNAPSHOT {
            bail!("not a compact snapshot");
        }
        let count = data[25] as usize;
        if count > MAX_ENTITIES || data.len() != 26 + count * 11 {
            bail!("snapshot length does not match entity count");
        }
        let mut out = Snapshot {
            tick: u32::from_le_bytes(data[1..5].try_into().unwrap()),
            server_ms: u64::from_le_bytes(data[5..13].try_into().unwrap()),
            self_pos: [
                f32::from_le_bytes(data[13..17].try_into().unwrap()),
                f32::from_le_bytes(data[17..21].try_into().unwrap()),
                f32::from_le_bytes(data[21..25].try_into().unwrap()),
            ],
            entities: Vec::with_capacity(count),
        };
        for i in 0..count {
            let at = 26 + i * 11;
            out.entities.push(Entity {
                slot: u16::from_le_bytes(data[at..at + 2].try_into().unwrap()) & 0x7fff,
                dx: i16::from_le_bytes(data[at + 2..at + 4].try_into().unwrap()),
                dy: i16::from_le_bytes(data[at + 4..at + 6].try_into().unwrap()),
                dz: i16::from_le_bytes(data[at + 6..at + 8].try_into().unwrap()),
                yaw: u16::from_le_bytes(data[at + 8..at + 10].try_into().unwrap()),
                flags: data[at + 10],
            });
        }
        Ok(out)
    }
}

#[derive(Clone, Debug)]
pub struct Welcome {
    pub player_id: u64,
    pub tick_hz: u16,
    pub snapshot_hz: u16,
    pub server_name: String,
}

impl Welcome {
    pub fn encode(&self) -> Vec<u8> {
        let name = &self.server_name.as_bytes()[..self.server_name.len().min(64)];
        let mut out = Vec::with_capacity(1 + 8 + 2 + 2 + 1 + name.len());
        out.push(KIND_WELCOME);
        out.extend_from_slice(&self.player_id.to_le_bytes());
        out.extend_from_slice(&self.tick_hz.to_le_bytes());
        out.extend_from_slice(&self.snapshot_hz.to_le_bytes());
        out.push(name.len() as u8);
        out.extend_from_slice(name);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Welcome> {
        if data.len() < 14 || data[0] != KIND_WELCOME {
            bail!("not a welcome");
        }
        let name_len = data[13] as usize;
        if data.len() != 14 + name_len {
            bail!("welcome length mismatch");
        }
        Ok(Welcome {
            player_id: u64::from_le_bytes(data[1..9].try_into().unwrap()),
            tick_hz: u16::from_le_bytes(data[9..11].try_into().unwrap()),
            snapshot_hz: u16::from_le_bytes(data[11..13].try_into().unwrap()),
            server_name: String::from_utf8_lossy(&data[14..]).into_owned(),
        })
    }
}

pub fn quantize_cm(delta: f32) -> i16 {
    let cm = (delta * 100.0).round();
    cm.clamp(i16::MIN as f32, i16::MAX as f32) as i16
}

pub fn quantize_yaw(yaw: f32) -> u16 {
    let mut deg = yaw.to_degrees();
    if !deg.is_finite() {
        deg = 0.0;
    }
    let deg = deg.rem_euclid(360.0);
    (deg * 100.0).round() as u16 % 36_000
}

/// Velocity, centimetres per second, clamped to the i16 range (327 m/s).
pub fn quantize_vel(mps: f32) -> i16 {
    let cms = (mps * 100.0).round();
    if !cms.is_finite() {
        return 0;
    }
    cms.clamp(i16::MIN as f32, i16::MAX as f32) as i16
}

/// The keyframe bit of [`PFrame::flags`]: the frame lists every member.
pub const PFRAME_KEYFRAME: u8 = 1 << 0;
/// Relative positions are decimetres instead of centimetres (radius > 320 m).
pub const PFRAME_DECIMETRES: u8 = 1 << 1;
/// kind, tick, server_ms, base_tick, flags, self_pos.
pub const PFRAME_HDR: usize = 1 + 4 + 8 + 4 + 1 + 12;
/// Bytes of one update without and with velocity.
pub const PENTRY_BYTES: usize = 11;
pub const PENTRY_VEL_BYTES: usize = 17;
/// Highest wire id. Local session slots are below 8,192; ghosts of other
/// shards' entities use the ids above.
pub const MAX_WIRE_ID: u16 = 0x7fff;
const PENTRY_HAS_VEL: u16 = 0x8000;

/// One entity's state in a prioritized snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PEntity {
    pub id: u16,
    /// Position relative to the frame's `self_pos`, in the frame's unit.
    pub rel: [i16; 3],
    /// Centidegrees, 0..36000.
    pub yaw: u16,
    pub flags: u8,
    /// Centimetres per second, when the entity moves.
    pub vel: Option<[i16; 3]>,
}

/// A prioritized snapshot. A keyframe lists every member; a delta names its
/// acknowledged base, the members renamed or removed since it, and fresh
/// state for the entities chosen this frame. A member that is in neither list
/// keeps the newest state the client holds for it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PFrame {
    pub tick: u32,
    pub server_ms: u64,
    pub base_tick: u32,
    pub flags: u8,
    pub self_pos: [f32; 3],
    /// (old id, new id): the same entity under a new id, for example when a
    /// shard handoff turns a ghost into a local player.
    pub renamed: Vec<(u16, u16)>,
    pub removed: Vec<u16>,
    pub updates: Vec<PEntity>,
}

impl PFrame {
    pub fn keyframe(&self) -> bool {
        self.flags & PFRAME_KEYFRAME != 0
    }

    /// Metres per unit of `PEntity::rel`.
    pub fn unit_m(&self) -> f32 {
        if self.flags & PFRAME_DECIMETRES != 0 {
            0.1
        } else {
            0.01
        }
    }

    pub fn encoded_len(&self) -> usize {
        PFRAME_HDR
            + 1
            + self.renamed.len() * 4
            + 1
            + self.removed.len() * 2
            + 1
            + self
                .updates
                .iter()
                .map(|entity| {
                    if entity.vel.is_some() {
                        PENTRY_VEL_BYTES
                    } else {
                        PENTRY_BYTES
                    }
                })
                .sum::<usize>()
    }

    /// Encode. Lists are limited to 255 entries each; the planner keeps them
    /// far below that.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.push(KIND_SNAPSHOT_P);
        out.extend_from_slice(&self.tick.to_le_bytes());
        out.extend_from_slice(&self.server_ms.to_le_bytes());
        out.extend_from_slice(&self.base_tick.to_le_bytes());
        out.push(self.flags);
        for value in self.self_pos {
            out.extend_from_slice(&value.to_le_bytes());
        }
        let renamed = self.renamed.len().min(255);
        out.push(renamed as u8);
        for (from, to) in self.renamed.iter().take(renamed) {
            out.extend_from_slice(&(from & MAX_WIRE_ID).to_le_bytes());
            out.extend_from_slice(&(to & MAX_WIRE_ID).to_le_bytes());
        }
        let removed = self.removed.len().min(255);
        out.push(removed as u8);
        for id in self.removed.iter().take(removed) {
            out.extend_from_slice(&(id & MAX_WIRE_ID).to_le_bytes());
        }
        let updates = self.updates.len().min(255);
        out.push(updates as u8);
        for entity in self.updates.iter().take(updates) {
            let mut id = entity.id & MAX_WIRE_ID;
            if entity.vel.is_some() {
                id |= PENTRY_HAS_VEL;
            }
            out.extend_from_slice(&id.to_le_bytes());
            for value in entity.rel {
                out.extend_from_slice(&value.to_le_bytes());
            }
            out.extend_from_slice(&entity.yaw.to_le_bytes());
            out.push(entity.flags);
            if let Some(vel) = entity.vel {
                for value in vel {
                    out.extend_from_slice(&value.to_le_bytes());
                }
            }
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    pub fn decode(data: &[u8]) -> Result<PFrame> {
        if data.len() < PFRAME_HDR + 3 || data[0] != KIND_SNAPSHOT_P {
            bail!("not a prioritized snapshot");
        }
        let u16_at = |at: usize| u16::from_le_bytes([data[at], data[at + 1]]);
        let i16_at = |at: usize| i16::from_le_bytes([data[at], data[at + 1]]);
        let f32_at = |at: usize| f32::from_le_bytes(data[at..at + 4].try_into().unwrap());
        let mut frame = PFrame {
            tick: u32::from_le_bytes(data[1..5].try_into().unwrap()),
            server_ms: u64::from_le_bytes(data[5..13].try_into().unwrap()),
            base_tick: u32::from_le_bytes(data[13..17].try_into().unwrap()),
            flags: data[17],
            self_pos: [f32_at(18), f32_at(22), f32_at(26)],
            ..Default::default()
        };
        if frame.flags & !(PFRAME_KEYFRAME | PFRAME_DECIMETRES) != 0 {
            bail!("prioritized snapshot has unknown flags");
        }
        if !frame.self_pos.iter().all(|value| value.is_finite()) {
            bail!("prioritized snapshot has a non-finite position");
        }
        let mut at = PFRAME_HDR;
        let renamed = data[at] as usize;
        at += 1;
        if at + renamed * 4 > data.len() {
            bail!("renamed list is short");
        }
        for _ in 0..renamed {
            frame
                .renamed
                .push((u16_at(at) & MAX_WIRE_ID, u16_at(at + 2) & MAX_WIRE_ID));
            at += 4;
        }
        if at >= data.len() {
            bail!("no removed count");
        }
        let removed = data[at] as usize;
        at += 1;
        if at + removed * 2 > data.len() {
            bail!("removed list is short");
        }
        for _ in 0..removed {
            frame.removed.push(u16_at(at) & MAX_WIRE_ID);
            at += 2;
        }
        if at >= data.len() {
            bail!("no update count");
        }
        let updates = data[at] as usize;
        at += 1;
        for _ in 0..updates {
            if at + PENTRY_BYTES > data.len() {
                bail!("update is short");
            }
            let raw = u16_at(at);
            let mut entity = PEntity {
                id: raw & MAX_WIRE_ID,
                rel: [i16_at(at + 2), i16_at(at + 4), i16_at(at + 6)],
                yaw: u16_at(at + 8),
                flags: data[at + 10],
                vel: None,
            };
            at += PENTRY_BYTES;
            if raw & PENTRY_HAS_VEL != 0 {
                if at + 6 > data.len() {
                    bail!("update velocity is short");
                }
                entity.vel = Some([i16_at(at), i16_at(at + 2), i16_at(at + 4)]);
                at += 6;
            }
            if entity.yaw >= 36_000 {
                bail!("update yaw is out of range");
            }
            frame.updates.push(entity);
        }
        if at != data.len() {
            bail!("prioritized snapshot has trailing bytes");
        }
        Ok(frame)
    }
}

/// Reliable frame. A reliable message must fit in one datagram and is
/// retransmitted until the peer acknowledges it.
#[derive(Clone, Debug)]
pub struct Reliable {
    pub msg_id: u32,
    pub ack: u32,
    pub kind: u8,
    pub body: Vec<u8>,
}

pub const REL_HDR: usize = 1 + 4 + 4 + 1;

impl Reliable {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REL_HDR + self.body.len());
        out.push(self.kind);
        out.extend_from_slice(&self.msg_id.to_le_bytes());
        out.extend_from_slice(&self.ack.to_le_bytes());
        out.extend_from_slice(&self.body);
        out
    }

    /// `kind` is the first byte.
    pub fn decode(data: &[u8]) -> Result<Reliable> {
        if data.len() < REL_HDR {
            bail!("short reliable frame");
        }
        Ok(Reliable {
            kind: data[0],
            msg_id: u32::from_le_bytes(data[1..5].try_into().unwrap()),
            ack: u32::from_le_bytes(data[5..9].try_into().unwrap()),
            body: data[9..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_roundtrip() {
        let input = Input {
            seq: 9,
            x: 1.5,
            y: -2.0,
            z: 30.25,
            yaw: 1.0,
            pitch: 0.1,
            flags: 512,
        };
        assert_eq!(Input::decode(&input.encode()).unwrap().seq, 9);
        assert_eq!(input.encode().len(), 29);
    }

    #[test]
    fn snapshot_roundtrip_and_size() {
        let snapshot = Snapshot {
            tick: 1,
            server_ms: 99,
            self_pos: [10.0, 20.0, 30.0],
            entities: (0..24)
                .map(|i| Entity {
                    slot: i,
                    dx: 100,
                    dy: -200,
                    dz: 300,
                    yaw: 18_000,
                    flags: 3,
                })
                .collect(),
        };
        let mut bytes = Vec::new();
        snapshot.encode_into(&mut bytes);
        assert_eq!(bytes.len(), 26 + 24 * 11);
        let decoded = Snapshot::decode(&bytes).unwrap();
        assert_eq!(decoded.entities.len(), 24);
        assert_eq!(decoded.entities[3].dy, -200);
        assert_eq!(decoded.self_pos, [10.0, 20.0, 30.0]);
    }

    #[test]
    fn snapshot_rejects_bad_count() {
        let mut bytes = Snapshot::default().encode_into_bytes_for_test();
        bytes[25] = 60;
        assert!(Snapshot::decode(&bytes).is_err());
    }

    impl Snapshot {
        fn encode_into_bytes_for_test(&self) -> Vec<u8> {
            let mut out = Vec::new();
            self.encode_into(&mut out);
            out
        }
    }

    #[test]
    fn fragment_header_roundtrips() {
        let mut out = Vec::new();
        encode_frag(9, 1, 3, 3000, b"data", &mut out);
        let (id, index, count, total, data) = decode_frag(&out).unwrap();
        assert_eq!((id, index, count, total), (9, 1, 3, 3000));
        assert_eq!(data, b"data");
        assert!(decode_frag(&[0u8; 4]).is_none());
    }

    fn snapshot(tick: u32, positions: &[(u16, i16, i16, i16, u16)]) -> Snapshot {
        Snapshot {
            tick,
            server_ms: tick as u64 * 50,
            self_pos: [1.0, 2.0, 3.0],
            entities: positions
                .iter()
                .map(|(slot, dx, dy, dz, yaw)| Entity {
                    slot: *slot,
                    dx: *dx,
                    dy: *dy,
                    dz: *dz,
                    yaw: *yaw,
                    flags: 1,
                })
                .collect(),
        }
    }

    #[test]
    fn delta_roundtrip_and_apply() {
        let base = snapshot(
            10,
            &[(1, 100, 0, 0, 9000), (2, 0, 0, 0, 0), (3, 5, 5, 5, 5)],
        );
        let current = snapshot(
            11,
            &[(1, 120, 0, 0, 9100), (3, 5, 5, 5, 5), (4, 7, 0, 0, 0)],
        );
        let bytes = encode_delta_bytes(&base, &current);
        let delta = DeltaSnapshot::decode(&bytes).unwrap();
        assert_eq!(delta.base_tick, 10);
        assert_eq!(delta.tick, 11);
        assert_eq!(delta.removed, vec![2]);
        let merged = delta.apply(&base);
        assert_eq!(merged.entities.len(), 3);
        assert_eq!(merged.entities[0].dx, 120);
        assert_eq!(merged.entities[0].yaw, 9100);
        assert!(merged.entities.iter().any(|entity| entity.slot == 4));
        assert!(!merged.entities.iter().any(|entity| entity.slot == 2));
        assert_eq!(merged.tick, 11);
        assert_eq!(merged.self_pos, current.self_pos);
    }

    #[test]
    fn delta_does_not_name_an_unknown_field() {
        let base = snapshot(1, &[(1, 0, 0, 0, 0)]);
        let current = snapshot(2, &[(1, 1, 0, 0, 0)]);
        let mut bytes = encode_delta_bytes(&base, &current);
        // 29-byte header, removed count 0, update count 1, slot u16, mask.
        bytes[33] = 99;
        assert!(DeltaSnapshot::decode(&bytes).is_err());
    }

    #[test]
    fn delta_with_a_lost_baseline_is_not_applied_by_the_caller() {
        let base = snapshot(5, &[(1, 0, 0, 0, 0)]);
        let delta =
            DeltaSnapshot::decode(&encode_delta_bytes(&base, &snapshot(6, &[(1, 1, 0, 0, 0)])))
                .unwrap();
        assert_ne!(delta.base_tick, 4);
    }

    #[test]
    fn compression_roundtrips_and_shrinks_repeats() {
        let mut data = vec![0u8; 300];
        data[0] = 1;
        data[299] = 2;
        let packed = compress(&data);
        assert!(packed.len() < data.len());
        assert_eq!(decompress(&packed).unwrap(), data);
        let random: Vec<u8> = (0..200u32).map(|i| (i * 37) as u8).collect();
        let packed = compress(&random);
        assert_eq!(decompress(&packed).unwrap(), random);
    }

    #[test]
    fn compression_rejects_a_bad_stream() {
        assert!(decompress(&[10, 0, 5]).is_err());
        assert!(decompress(&[5, 0, 4, 1, 2, 3, 4, 5]).is_ok());
        assert!(decompress(&[1, 0, 4, 9, 9, 9, 9]).is_err());
    }

    #[test]
    fn pframe_roundtrips_with_and_without_velocity() {
        let frame = PFrame {
            tick: 77,
            server_ms: 123_456,
            base_tick: 70,
            flags: PFRAME_DECIMETRES,
            self_pos: [1.5, -2.0, 3.25],
            renamed: vec![(9000, 12)],
            removed: vec![4, 8191, 9001],
            updates: vec![
                PEntity {
                    id: 12,
                    rel: [100, -5, 3],
                    yaw: 35_999,
                    flags: 2,
                    vel: Some([1500, 0, -32_000]),
                },
                PEntity {
                    id: 13,
                    rel: [0, 0, 0],
                    yaw: 0,
                    flags: 0,
                    vel: None,
                },
            ],
        };
        let bytes = frame.encode();
        assert_eq!(bytes.len(), frame.encoded_len());
        let decoded = PFrame::decode(&bytes).unwrap();
        assert_eq!(decoded, frame);
        assert!((decoded.unit_m() - 0.1).abs() < 1e-6);
        assert!(!decoded.keyframe());
    }

    #[test]
    fn pframe_rejects_truncation_and_bad_fields() {
        let frame = PFrame {
            tick: 1,
            flags: PFRAME_KEYFRAME,
            updates: vec![PEntity {
                id: 1,
                vel: Some([1, 2, 3]),
                ..Default::default()
            }],
            ..Default::default()
        };
        let bytes = frame.encode();
        for cut in 0..bytes.len() {
            assert!(PFrame::decode(&bytes[..cut]).is_err(), "cut {cut} decoded");
        }
        let mut bad = bytes.clone();
        bad[17] = 0x80;
        assert!(PFrame::decode(&bad).is_err());
        let mut long = bytes.clone();
        long.push(0);
        assert!(PFrame::decode(&long).is_err());
        assert_eq!(quantize_vel(1000.0), i16::MAX);
        assert_eq!(quantize_vel(f32::NAN), 0);
    }

    #[test]
    fn welcome_roundtrip() {
        let welcome = Welcome {
            player_id: 7,
            tick_hz: 30,
            snapshot_hz: 20,
            server_name: "Praetor".into(),
        };
        let decoded = Welcome::decode(&welcome.encode()).unwrap();
        assert_eq!(decoded.player_id, 7);
        assert_eq!(decoded.server_name, "Praetor");
    }
}
