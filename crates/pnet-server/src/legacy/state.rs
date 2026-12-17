//! Authoritative server state. This module has no GNS or HTTP dependency so
//! the state machine can be tested at 2048-player scale without sockets.

use crate::auth::Identity;
use crate::charstore::CharacterStore;
use crate::database::{CharacterRow, CharacterSave};
use crate::npc::{NpcRegistry, NpcStats};
use crate::protocol::*;
use pnet_core::game_protocol as core_protocol;
use pnet_core::proto10::{PlayerState, RawState, StateLimits};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

pub const PLAYER_INTEREST_RADIUS: f32 = 350.0;
pub const VEHICLE_INTEREST_RADIUS: f32 = 450.0;
/// Most players and vehicles in one protocol 9 snapshot, whatever the server's
/// view limits say: it repeats every field, so more would not fit a frame.
pub const MAX_SNAPSHOT_PLAYERS: usize = 64;
pub const MAX_SNAPSHOT_VEHICLES: usize = 128;
/// The same two limits above this many players online.
const CROWDED_SERVER: usize = 200;
const CROWDED_SNAPSHOT_PLAYERS: usize = 32;
const CROWDED_SNAPSHOT_VEHICLES: usize = 64;
/// Profiles sent in a Welcome. Clients use snapshots for the player view; a
/// full roster would make every join serialize and send the whole server.
pub const MAX_WELCOME_PEERS: usize = 256;
/// Snapshots carry every vehicle in view; far fewer than this fit a Welcome.
const MAX_WELCOME_VEHICLES: usize = 64;
/// Horizontal ground speed envelope on foot. Sprinting is ~7-8 m/s; the
/// headroom covers ladders, vaults and short ragdoll slides.
const MAX_FOOT_SPEED: f32 = 14.0;
/// Vertical envelope on foot: a fall from a roof reaches ~55 m/s.
const MAX_FOOT_VERTICAL_SPEED: f32 = 70.0;
/// Any validated vehicle occupant. Jets and fast helicopters are the upper
/// bound; cars, bikes and boats are far below it.
pub const MAX_VEHICLE_SPEED: f32 = 220.0;
const MAX_VEHICLE_VERTICAL_SPEED: f32 = 120.0;
/// The adapter sends 20-30 movement packets a second. A burst after a hitch is
/// fine; more than this is spam or a forged client.
const MAX_INPUTS_PER_SECOND: u32 = 80;
/// A velocity above this multiple of the envelope is a violation; the value is
/// clamped to the envelope either way.
const VELOCITY_VIOLATION_SCALE: f32 = 2.0;
/// A re-anchored move that jumps this far is a menu teleport, not a hitch.
/// Respawns and interior transitions are short; cheat menus cross the map.
const TELEPORT_STRIKE_DISTANCE: f32 = 250.0;
/// The highest weapon id the protocol carries.
const MAX_WEAPON_ID: u32 = 255;
/// Fixed slack on top of the speed envelope (position noise, step-ups).
const MOVEMENT_SLACK: f32 = 3.0;
/// Packets can arrive bunched in one poll. Never judge a packet against less
/// than this much elapsed time, or a burst of honest packets is rejected.
const MIN_MOVE_WINDOW_MS: u64 = 150;
/// A long title hitch (streaming, shader compile) is still a legal gap.
const MAX_MOVE_WINDOW_MS: u64 = 5_000;
/// A transform the envelope refused is accepted after this many consecutive,
/// mutually consistent reports spanning RESYNC_MIN_MS. This is how a respawn,
/// a story teleport or an interior transition re-anchors the server instead of
/// freezing the player at a stale point forever (which used to make the client
/// reconcile yank the driver out of the car).
const RESYNC_CONSISTENT_PACKETS: u32 = 5;
const RESYNC_MIN_MS: u64 = 600;
/// Entering is validated against the vehicle's last and predicted position.
const MAX_VEHICLE_ENTRY_DISTANCE: f32 = 12.0;
/// A claim is the claimer's own report of the vehicle it is sitting in.
const MAX_VEHICLE_CLAIM_DISTANCE: f32 = 30.0;
/// Claimed vehicles per player. The oldest empty one is recycled first.
const MAX_CLAIMED_PER_PLAYER: usize = 6;
/// An empty claimed vehicle is removed after this long.
const CLAIMED_IDLE_DESPAWN_MS: u64 = 10 * 60_000;
/// An empty vehicle whose claimer left is removed after this long by default.
pub const DEFAULT_VEHICLE_ORPHAN_MS: u64 = 30_000;
const MAX_XP_PER_PACKET: u32 = 5;
const XP_PER_METRE: f32 = 0.1;
const XP_PER_LEVEL: u32 = 500;
const CHAT_WINDOW_MS: u64 = 1_000;
const MAX_CHAT_PER_WINDOW: u8 = 3;
/// The companion keeps a small shared history. In-game chat and companion
/// chat both go into it, so either side sees the same conversation.
const MAX_COMPANION_CHAT: usize = 200;
const COMPANION_CHAT_INITIAL: usize = 50;
const COMPANION_CHAT_BATCH: usize = 100;
const COMPANION_CHAT_NAME_LEN: usize = 48;
/// One real second advances 30 in-game seconds: a full day is 48 real minutes.
const WORLD_CLOCK_SCALE: f64 = 30.0;
/// Weather is re-rolled once per in-game hour (two real minutes).
const WEATHER_BLOCK_SECONDS: u32 = 3_600;
pub const WEATHER_NAMES: [&str; 9] = [
    "EXTRASUNNY",
    "CLEAR",
    "CLOUDS",
    "OVERCAST",
    "FOGGY",
    "RAIN",
    "THUNDER",
    "SMOG",
    "WINDY",
];

fn weather_for_block(day: u32, block: u64) -> u8 {
    let mut hash = (day as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ block.wrapping_mul(0xD6E8_FEB8_6659_FD93);
    hash ^= hash >> 30;
    hash = hash.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    hash ^= hash >> 27;
    hash = hash.wrapping_mul(0x94D0_49BB_1331_11EB);
    hash ^= hash >> 31;
    (hash % WEATHER_NAMES.len() as u64) as u8
}

/// Server-side envelope state for one moving thing (a player or a vehicle).
#[derive(Clone, Debug, Default)]
struct MoveGuard {
    /// Time of the last accepted transform; 0 before the first one.
    last_ms: u64,
    /// Consecutive refused transforms.
    streak: u32,
    streak_since_ms: u64,
    /// How many of the refused transforms in this streak agree with the one
    /// before them (a real warp produces a consistent new track).
    consistent: u32,
    last_rejected: Option<(Vec3, u64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveVerdict {
    Accepted,
    /// Refused by the envelope but accepted as a re-anchor after a sustained,
    /// self-consistent track (respawn, story teleport, long hitch).
    Resynced,
    Rejected,
}

impl MoveGuard {
    fn window_secs(from_ms: u64, to_ms: u64) -> f32 {
        to_ms
            .saturating_sub(from_ms)
            .clamp(MIN_MOVE_WINDOW_MS, MAX_MOVE_WINDOW_MS) as f32
            / 1_000.0
    }

    fn within(from: Vec3, to: Vec3, secs: f32, horizontal: f32, vertical: f32) -> bool {
        let dx = to.x - from.x;
        let dy = to.y - from.y;
        let dz = (to.z - from.z).abs();
        let planar = (dx * dx + dy * dy).sqrt();
        planar.is_finite()
            && planar <= horizontal * secs + MOVEMENT_SLACK
            && dz <= vertical * secs + MOVEMENT_SLACK
    }

    fn check(
        &mut self,
        from: Vec3,
        to: Vec3,
        at_ms: u64,
        horizontal: f32,
        vertical: f32,
    ) -> MoveVerdict {
        if self.last_ms == 0 {
            self.accept(at_ms);
            return MoveVerdict::Accepted;
        }
        let secs = Self::window_secs(self.last_ms, at_ms);
        if Self::within(from, to, secs, horizontal, vertical) {
            self.accept(at_ms);
            return MoveVerdict::Accepted;
        }
        if self.streak == 0 {
            self.streak_since_ms = at_ms;
            self.consistent = 0;
        }
        self.streak += 1;
        if let Some((previous, previous_ms)) = self.last_rejected {
            let secs = Self::window_secs(previous_ms, at_ms);
            if Self::within(previous, to, secs, horizontal, vertical) {
                self.consistent += 1;
            } else {
                self.consistent = 0;
            }
        }
        self.last_rejected = Some((to, at_ms));
        if self.consistent >= RESYNC_CONSISTENT_PACKETS
            && at_ms.saturating_sub(self.streak_since_ms) >= RESYNC_MIN_MS
        {
            self.accept(at_ms);
            return MoveVerdict::Resynced;
        }
        MoveVerdict::Rejected
    }

    fn accept(&mut self, at_ms: u64) {
        self.last_ms = at_ms;
        self.streak = 0;
        self.consistent = 0;
        self.last_rejected = None;
    }
}

#[derive(Clone, Debug)]
pub struct Player {
    pub profile: PlayerProfile,
    /// `normalized_name` of the profile's name, which never changes online.
    name_key: String,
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
    pub character_hash: u32,
    pub model: u64,
    pub level: u16,
    pub xp: u32,
    /// A client may report the landing-screen placeholder before it enters the
    /// world. Until its first real position is accepted, allow that one world
    /// spawn jump; ordinary movement stays distance-checked afterwards.
    spawn_confirmed: bool,
    last_update_ms: u64,
    last_chat_ms: u64,
    chat_in_window: u8,
    metres_since_xp: f32,
    guard: MoveGuard,
    /// Anti-cheat strikes and the start of their window.
    ac_window_start_ms: u64,
    ac_violations: u32,
    /// Movement packets counted in the current one-second window.
    input_window_start_ms: u64,
    input_count: u32,
}

/// Counts one anti-cheat strike. Returns the reason when the player reaches the
/// configured strike count inside the window; the caller queues the kick.
fn ac_strike(
    player: &mut Player,
    at_ms: u64,
    strikes: u32,
    window_ms: u64,
    reason: &'static str,
) -> Option<&'static str> {
    if at_ms.saturating_sub(player.ac_window_start_ms) >= window_ms {
        player.ac_window_start_ms = at_ms;
        player.ac_violations = 0;
    }
    player.ac_violations = player.ac_violations.saturating_add(1);
    if strikes > 0 && player.ac_violations >= strikes {
        player.ac_violations = 0;
        Some(reason)
    } else {
        None
    }
}

#[derive(Clone, Debug)]
pub struct Vehicle {
    pub id: u64,
    pub model: u64,
    pub position: Vec3,
    pub rotation: Quat,
    pub velocity: Vec3,
    pub health: f32,
    pub doors: u8,
    pub honk: bool,
    pub engine: bool,
    pub flags: u32,
    pub driver: u64,
    /// Claiming player, 0 for server/mod vehicles (which never despawn).
    pub owner: u64,
    /// The claimer's token for this vehicle, so a repeated claim is idempotent.
    pub claim: u32,
    pub occupants: [u64; MAX_VEHICLE_SEATS],
    pub seq: u32,
    last_update_ms: u64,
    last_occupied_ms: u64,
    created_ms: u64,
    guard: MoveGuard,
}

impl Vehicle {
    pub fn snapshot(&self) -> VehicleSnapshot {
        self.snapshot_at(now_ms())
    }

    pub fn snapshot_at(&self, at_ms: u64) -> VehicleSnapshot {
        VehicleSnapshot {
            id: self.id,
            model: self.model,
            position: self.position,
            rotation: self.rotation,
            velocity: self.velocity,
            health: self.health,
            doors: self.doors,
            honk: self.honk,
            engine: self.engine,
            flags: self.flags,
            driver: self.driver,
            owner: self.owner,
            occupants: self
                .occupants
                .iter()
                .enumerate()
                .filter(|(_, id)| **id != 0)
                .map(|(seat, id)| SeatOccupant {
                    seat: seat as u8,
                    player: *id,
                })
                .collect(),
            seq: self.seq,
            age_ms: age_ms(self.last_update_ms, at_ms),
        }
    }

    fn new(id: u64, model: u64, position: Vec3, at_ms: u64) -> Self {
        Self {
            id,
            model,
            position,
            rotation: Quat::IDENTITY,
            velocity: Vec3::new(0.0, 0.0, 0.0),
            health: 1000.0,
            doors: 0,
            honk: false,
            engine: false,
            flags: 0,
            driver: 0,
            owner: 0,
            claim: 0,
            occupants: [0; MAX_VEHICLE_SEATS],
            seq: 0,
            last_update_ms: 0,
            last_occupied_ms: at_ms,
            created_ms: at_ms,
            guard: MoveGuard::default(),
        }
    }

    pub fn contains(&self, player_id: u64) -> bool {
        self.occupants.contains(&player_id)
    }

    pub fn is_empty(&self) -> bool {
        self.occupants.iter().all(|id| *id == 0)
    }

    /// Where the vehicle should be now, given its last report and velocity.
    fn predicted(&self, at_ms: u64) -> Vec3 {
        let age = at_ms.saturating_sub(self.last_update_ms).min(1_000) as f32 / 1_000.0;
        if self.last_update_ms == 0 || !self.velocity.is_finite() {
            return self.position;
        }
        Vec3::new(
            self.position.x + self.velocity.x * age,
            self.position.y + self.velocity.y * age,
            self.position.z + self.velocity.z * age,
        )
    }

    fn speed(&self) -> f32 {
        let v = self.velocity;
        let speed = (v.x * v.x + v.y * v.y + v.z * v.z).sqrt();
        if speed.is_finite() {
            speed
        } else {
            0.0
        }
    }
}

impl Player {
    #[allow(dead_code)]
    pub fn snapshot(&self) -> PlayerSnapshot {
        self.snapshot_at(now_ms())
    }

    pub fn snapshot_at(&self, at_ms: u64) -> PlayerSnapshot {
        PlayerSnapshot {
            id: self.profile.id,
            name: self.profile.name.clone(),
            position: self.position,
            velocity: self.velocity,
            yaw: self.yaw,
            pitch: self.pitch,
            health: self.health,
            armor: self.armor,
            weapon: self.weapon,
            flags: self.flags,
            vehicle_id: self.vehicle_id,
            seat: self.seat,
            seq: self.seq,
            age_ms: age_ms(self.last_update_ms, at_ms),
            character_hash: self.character_hash,
            model: self.model,
            level: self.level,
            xp: self.xp,
        }
    }
}

/// What a client event produced: events for everyone, and events only for
/// the sender (claim answers and enter rejections).
#[derive(Clone, Debug, Default)]
pub struct EventOutcome {
    pub broadcast: Vec<WorldEvent>,
    pub reply: Vec<WorldEvent>,
}

impl EventOutcome {
    fn broadcast(event: WorldEvent) -> Self {
        Self {
            broadcast: vec![event],
            reply: Vec::new(),
        }
    }

    fn rejected(vehicle_id: u64, seat: u8, reason: impl Into<String>) -> Self {
        Self {
            broadcast: Vec::new(),
            reply: vec![WorldEvent::VehicleEnterRejected {
                vehicle_id,
                seat,
                reason: reason.into(),
            }],
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionChatEntry {
    pub id: u64,
    pub name: String,
    pub text: String,
    /// Unix milliseconds.
    pub at: u64,
    /// True when the line came from a player in the game, false when it came
    /// from the companion web client.
    pub from_game: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct PlayerAdminView {
    pub id: u64,
    pub name: String,
    pub position: Vec3,
    pub health: f32,
    pub armor: f32,
    /// `FLAG_*` state bits (dead, in vehicle...), for the damage checks.
    pub flags: u32,
    pub vehicle_id: u64,
    pub seat: u8,
    pub balance: i64,
    pub admin: bool,
    pub level: u16,
    pub xp: u32,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AntiCheatStats {
    pub rejected_movement: u64,
    pub rejected_vehicle: u64,
    pub rejected_chat: u64,
    pub rejected_rate: u64,
    pub rejected_velocity: u64,
    pub rejected_teleport: u64,
    pub rejected_pitch: u64,
    pub rejected_weapon: u64,
    pub kicked: u64,
    pub xp_awarded: u64,
    /// Refused transforms later accepted as a re-anchor (respawn, teleport,
    /// long hitch). A steadily climbing value for one player is suspicious.
    pub resynced_movement: u64,
    pub resynced_vehicle: u64,
    pub vehicle_claims: u64,
    pub vehicle_enters: u64,
    pub vehicle_enter_rejected: u64,
    pub vehicles_despawned: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ProgressRecord {
    #[serde(default)]
    name: String,
    #[serde(default)]
    xp: u32,
    #[serde(default = "default_level")]
    level: u16,
    #[serde(default)]
    balance: i64,
    #[serde(default)]
    last_seen_ms: u64,
}

fn default_level() -> u16 {
    1
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ProgressFile {
    #[serde(default = "default_progress_version")]
    version: u32,
    #[serde(default)]
    players: HashMap<String, ProgressRecord>,
}

fn default_progress_version() -> u32 {
    1
}

impl Default for ProgressFile {
    fn default() -> Self {
        Self {
            version: 1,
            players: HashMap::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinError {
    Full,
    Blocked,
    NotAllowlisted,
    InvalidName,
    Banned,
    NameTaken,
    /// The name belongs to a pre-account character row with no owner.
    LegacyNameReserved,
    AuthRequired,
}

impl std::fmt::Display for JoinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::Full => "server full",
            Self::Blocked => "join blocked",
            Self::NotAllowlisted => "not allowlisted",
            Self::InvalidName => "invalid name",
            Self::Banned => "banned",
            Self::NameTaken => "name already in use",
            // Keep this under 58 characters: the Eagle Eye kick card truncates
            // the reason field after 58 characters.
            Self::LegacyNameReserved => "old character holds this name; ask an admin to link it",
            Self::AuthRequired => "account token required",
        };
        f.write_str(text)
    }
}

impl std::error::Error for JoinError {}

pub struct Core {
    pub server_name: String,
    pub allowlist_only: bool,
    pub starting_balance: i64,
    players: HashMap<u64, Player>,
    vehicles: HashMap<u64, Vehicle>,
    blocked_names: HashSet<String>,
    allowed_names: HashSet<String>,
    banned_names: HashSet<String>,
    /// Names the server marks as admins. The client never sets this.
    admin_names: HashSet<String>,
    pending_disconnects: Vec<u64>,
    /// Violations in one window that kick a player (0 = detect only).
    ac_strikes: u32,
    ac_window_ms: u64,
    /// Anti-cheat kicks waiting for the server loop, with their reason.
    pending_kicks: Vec<(u64, String)>,
    next_player_id: u64,
    next_vehicle_id: u64,
    tick: u64,
    world_clock_seconds: f64,
    world_day: u32,
    world_weather: u8,
    world_weather_block: u64,
    world_revision: u64,
    world_last_ms: u64,
    progression_path: Option<PathBuf>,
    progress: HashMap<String, ProgressRecord>,
    /// Account-owned characters, preloaded at startup and updated in memory.
    characters: HashMap<u64, CharacterRow>,
    /// Pre-account rows. They reserve their names but no account loads them.
    legacy_characters: Vec<CharacterRow>,
    /// Every known character name -> owner. `None` is a legacy, unowned row.
    character_names: HashMap<String, Option<u64>>,
    /// Writer thread. Enqueue only; the game loop never calls MariaDB.
    character_store: Option<CharacterStore>,
    accounts_enabled: bool,
    stats: AntiCheatStats,
    /// Events produced by the tick (vehicle despawns) for the server loop.
    pending_events: Vec<WorldEvent>,
    /// Shared chat history for the non-injected companion client.
    companion_chat: VecDeque<CompanionChatEntry>,
    companion_chat_next_id: u64,
    snapshot_hz: u16,
    /// How far and how much one player sees: `--radius`, `--entities`,
    /// `--vehicle-radius` and `--vehicles`. The same on both protocols.
    view: StateLimits,
    vehicle_orphan_ms: u64,
    last_vehicle_sweep_ms: u64,
    /// Shared NPC population (protocol 6).
    npcs: NpcRegistry,
}

impl Core {
    pub fn new(server_name: impl Into<String>, starting_balance: i64) -> Self {
        Self {
            server_name: server_name.into(),
            allowlist_only: false,
            starting_balance,
            players: HashMap::new(),
            vehicles: HashMap::new(),
            blocked_names: HashSet::new(),
            allowed_names: HashSet::new(),
            banned_names: HashSet::new(),
            admin_names: HashSet::new(),
            pending_disconnects: Vec::new(),
            ac_strikes: 0,
            ac_window_ms: 60_000,
            pending_kicks: Vec::new(),
            next_player_id: 1,
            next_vehicle_id: 1,
            tick: 0,
            world_clock_seconds: 12.0 * 3600.0,
            world_day: 0,
            world_weather: weather_for_block(0, 12),
            world_weather_block: 12,
            world_revision: 1,
            world_last_ms: 0,
            progression_path: None,
            progress: HashMap::new(),
            characters: HashMap::new(),
            legacy_characters: Vec::new(),
            character_names: HashMap::new(),
            character_store: None,
            accounts_enabled: false,
            stats: AntiCheatStats::default(),
            pending_events: Vec::new(),
            companion_chat: VecDeque::new(),
            companion_chat_next_id: 1,
            snapshot_hz: 20,
            view: StateLimits {
                player_radius: PLAYER_INTEREST_RADIUS,
                max_players: MAX_SNAPSHOT_PLAYERS,
                vehicle_radius: VEHICLE_INTEREST_RADIUS,
                max_vehicles: MAX_SNAPSHOT_VEHICLES,
            },
            vehicle_orphan_ms: DEFAULT_VEHICLE_ORPHAN_MS,
            last_vehicle_sweep_ms: 0,
            npcs: NpcRegistry::new(),
        }
    }

    pub fn set_snapshot_hz(&mut self, hz: u16) {
        self.snapshot_hz = hz.max(1);
    }

    pub fn set_view(&mut self, view: StateLimits) {
        self.view = view;
    }

    pub fn set_vehicle_orphan_ms(&mut self, ms: u64) {
        self.vehicle_orphan_ms = ms;
    }

    pub fn take_events(&mut self) -> Vec<WorldEvent> {
        std::mem::take(&mut self.pending_events)
    }

    fn normalized_name(name: &str) -> String {
        name.trim().to_lowercase()
    }

    fn clean_chat_text(text: &str) -> Option<String> {
        let text: String = text
            .trim()
            .chars()
            .filter(|character| !character.is_control())
            .take(MAX_CHAT_LEN)
            .collect();
        if text.trim().is_empty() {
            None
        } else {
            Some(text)
        }
    }

    fn clean_companion_name(name: &str) -> Option<String> {
        let name: String = name
            .trim()
            .chars()
            .filter(|character| !character.is_control())
            .take(COMPANION_CHAT_NAME_LEN)
            .collect();
        if name.is_empty() {
            None
        } else {
            Some(name)
        }
    }

    fn clean_name(name: &str) -> Option<String> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > MAX_NAME_LEN {
            return None;
        }
        if name.chars().any(|c| c.is_control()) {
            return None;
        }
        Some(name.to_string())
    }

    pub fn player_count(&self) -> usize {
        self.players.len()
    }

    /// Names only. The companion must never receive positions, health or
    /// account data; it is a public chat client, not an admin tool.
    pub fn companion_players(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .players
            .values()
            .map(|player| player.profile.name.clone())
            .collect();
        names.sort();
        names
    }

    /// The newest chat id, even when the caller already has every message.
    /// The client uses this to notice a server restart and reset its cursor.
    pub fn companion_chat_latest_id(&self) -> u64 {
        self.companion_chat_next_id.saturating_sub(1)
    }

    /// Messages newer than `after`. A fresh client gets the last 50 lines;
    /// a polling client gets at most 100 so one request cannot grow without
    /// bound. The log itself is capped at 200 entries.
    pub fn companion_chat_since(&self, after: u64) -> Vec<CompanionChatEntry> {
        let mut entries: Vec<CompanionChatEntry> = self
            .companion_chat
            .iter()
            .filter(|entry| entry.id > after)
            .cloned()
            .collect();
        let limit = if after == 0 {
            COMPANION_CHAT_INITIAL
        } else {
            COMPANION_CHAT_BATCH
        };
        if entries.len() > limit {
            entries.drain(..entries.len() - limit);
        }
        entries
    }

    /// Add a companion message to the shared log and queue it for in-game
    /// clients. The caller supplies an already-authenticated display name.
    pub fn companion_chat_post(
        &mut self,
        name: &str,
        text: &str,
    ) -> Option<CompanionChatEntry> {
        let name = Self::clean_companion_name(name)?;
        let text = Self::clean_chat_text(text)?;
        let entry = self.push_companion_chat(&name, &text, false);
        self.pending_events.push(WorldEvent::Chat {
            from: 0,
            name,
            text,
        });
        Some(entry)
    }

    fn push_companion_chat(
        &mut self,
        name: &str,
        text: &str,
        from_game: bool,
    ) -> CompanionChatEntry {
        let entry = CompanionChatEntry {
            id: self.companion_chat_next_id,
            name: name.to_string(),
            text: text.to_string(),
            at: now_ms(),
            from_game,
        };
        self.companion_chat_next_id = self.companion_chat_next_id.wrapping_add(1).max(1);
        self.companion_chat.push_back(entry.clone());
        while self.companion_chat.len() > MAX_COMPANION_CHAT {
            self.companion_chat.pop_front();
        }
        entry
    }

    pub fn vehicle_count(&self) -> usize {
        self.vehicles.len()
    }

    pub fn tick(&mut self) {
        self.tick = self.tick.wrapping_add(1);
        let now = now_ms();
        self.advance_world(now);
        if now.saturating_sub(self.last_vehicle_sweep_ms) >= 1_000 {
            self.last_vehicle_sweep_ms = now;
            self.sweep_vehicles(now);
        }
        self.maintain_npcs_at(None, now);
    }

    /// Spawned players and where they stand, for NPC ownership decisions.
    fn npc_player_positions(&self) -> Vec<(u64, Vec3)> {
        self.players
            .values()
            .filter(|p| p.spawn_confirmed)
            .map(|p| (p.profile.id, p.position))
            .collect()
    }

    /// NPC timeouts and ownership changes; events go to `pending_events`.
    pub fn maintain_npcs_at(&mut self, left: Option<u64>, at_ms: u64) {
        let players = self.npc_player_positions();
        let events = self.npcs.maintain(&players, left, at_ms);
        for event in &events {
            match event {
                WorldEvent::NpcOwner { ids, owner } => {
                    info!(owner = *owner, count = ids.len(), "npc ownership moved")
                }
                WorldEvent::NpcRemoved { ids, reason } => {
                    debug!(reason = *reason, count = ids.len(), "npcs removed")
                }
                _ => {}
            }
        }
        self.pending_events.extend(events);
    }

    /// An `NpcClaim` batch from `player_id`.
    pub fn npc_claim_at(
        &mut self,
        player_id: u64,
        claims: &[NpcClaim],
        at_ms: u64,
    ) -> Vec<NpcClaimReply> {
        let position = match self.players.get(&player_id) {
            Some(player) if player.spawn_confirmed => player.position,
            _ => {
                return claims
                    .iter()
                    .map(|claim| NpcClaimReply {
                        key: claim.key,
                        id: 0,
                        reason: NPC_REJECT_TOO_FAR,
                    })
                    .collect();
            }
        };
        let replies = self.npcs.claim(player_id, position, claims, at_ms);
        let accepted = replies.iter().filter(|r| r.id != 0).count();
        debug!(
            player = player_id,
            claims = claims.len(),
            accepted,
            "npc claims"
        );
        replies
    }

    pub fn npc_states_at(&mut self, player_id: u64, batch: &NpcStateBatch, at_ms: u64) -> usize {
        self.npcs.apply_states(player_id, batch, at_ms)
    }

    pub fn npc_gone(&mut self, player_id: u64, ids: &[u32]) -> Option<WorldEvent> {
        self.npcs.gone(player_id, ids)
    }

    pub fn npc_snapshot_for(&self, player_id: u64, at_ms: u64) -> Option<NpcSnapshotBatch> {
        let player = self.players.get(&player_id)?;
        if !player.spawn_confirmed {
            return None;
        }
        Some(self.npcs.snapshot_for(player_id, player.position, at_ms))
    }

    pub fn npc_stats(&self) -> NpcStats {
        self.npcs.stats()
    }

    pub fn npc_count(&self) -> usize {
        self.npcs.len()
    }

    /// Removes empty claimed vehicles that nobody needs any more: idle for
    /// ten minutes, or empty after their claimer left. Server/mod vehicles
    /// (owner 0) are permanent.
    pub fn sweep_vehicles(&mut self, at_ms: u64) {
        let orphan_ms = self.vehicle_orphan_ms;
        let doomed: Vec<u64> = self
            .vehicles
            .values()
            .filter(|vehicle| vehicle.owner != 0 && vehicle.is_empty())
            .filter(|vehicle| {
                let idle = at_ms.saturating_sub(vehicle.last_occupied_ms);
                idle >= CLAIMED_IDLE_DESPAWN_MS
                    || (!self.players.contains_key(&vehicle.owner) && idle >= orphan_ms)
            })
            .map(|vehicle| vehicle.id)
            .collect();
        for vehicle_id in doomed {
            if let Some(vehicle) = self.vehicles.remove(&vehicle_id) {
                self.stats.vehicles_despawned += 1;
                info!(
                    vehicle = vehicle_id,
                    owner = vehicle.owner,
                    model = format_args!("{:016x}", vehicle.model),
                    "vehicle despawned (empty, idle or claimer gone)"
                );
                self.pending_events
                    .push(WorldEvent::VehicleRemoved { vehicle_id });
            }
        }
    }

    /// Advances the authoritative clock and resolves the weather block. The
    /// separate timestamp form keeps server tests deterministic.
    pub fn advance_world(&mut self, at_ms: u64) {
        if self.world_last_ms == 0 {
            self.world_last_ms = at_ms;
            return;
        }
        let elapsed_ms = at_ms.saturating_sub(self.world_last_ms).min(5_000);
        self.world_last_ms = at_ms;
        self.world_clock_seconds += elapsed_ms as f64 / 1_000.0 * WORLD_CLOCK_SCALE;
        let day_seconds = 86_400.0;
        while self.world_clock_seconds >= day_seconds {
            self.world_clock_seconds -= day_seconds;
            self.world_day = self.world_day.wrapping_add(1);
        }
        let block = (self.world_clock_seconds as u64) / WEATHER_BLOCK_SECONDS as u64;
        if block != self.world_weather_block {
            // A console override only holds for the in-game hour it was set in.
            // When that hour rolls over, resume the deterministic schedule.
            self.world_weather_block = block;
            let weather = weather_for_block(self.world_day, block);
            if weather != self.world_weather {
                self.world_weather = weather;
                self.world_revision = self.world_revision.wrapping_add(1);
            }
        }
    }

    pub fn world_snapshot(&self) -> WorldSnapshot {
        WorldSnapshot {
            clock_seconds: self.world_clock_seconds as u32 % 86_400,
            day: self.world_day,
            weather: self.world_weather,
            revision: self.world_revision,
        }
    }

    /// Server-console control. Setting either value bumps the revision so
    /// every connected client applies it on the next snapshot.
    pub fn set_world_time(&mut self, hour: u32, minute: u32) -> bool {
        if hour > 23 || minute > 59 {
            return false;
        }
        self.world_clock_seconds = (hour * 3600 + minute * 60) as f64;
        self.world_weather_block = (self.world_clock_seconds as u64) / WEATHER_BLOCK_SECONDS as u64;
        // Dropping an override must restore the schedule for the hour the
        // clock was just moved into, not leave the old override in place.
        self.world_weather = weather_for_block(self.world_day, self.world_weather_block);
        self.world_revision = self.world_revision.wrapping_add(1);
        true
    }

    pub fn set_world_weather(&mut self, weather: u8) -> bool {
        if weather as usize >= WEATHER_NAMES.len() {
            return false;
        }
        self.world_weather = weather;
        self.world_weather_block = (self.world_clock_seconds as u64) / WEATHER_BLOCK_SECONDS as u64;
        self.world_revision = self.world_revision.wrapping_add(1);
        true
    }

    pub fn current_tick(&self) -> u64 {
        self.tick
    }

    pub fn stats(&self) -> AntiCheatStats {
        self.stats.clone()
    }

    /// Loads the server-owned progression file. A missing file is a fresh
    /// server; a malformed file is an error instead of silently wiping XP.
    pub fn load_progression(&mut self, path: &Path) -> Result<(), String> {
        self.progression_path = Some(path.to_path_buf());
        if !path.exists() {
            return Ok(());
        }
        let bytes = std::fs::read(path)
            .map_err(|error| format!("could not read {}: {error}", path.display()))?;
        let file: ProgressFile = serde_json::from_slice(&bytes).map_err(|error| {
            format!(
                "{} is not a readable progression file: {error}",
                path.display()
            )
        })?;
        if file.version != 1 {
            return Err(format!(
                "{} uses progression version {}; this server supports version 1.",
                path.display(),
                file.version
            ));
        }
        self.progress = file.players;
        Ok(())
    }

    /// Persists every joined player's XP/balance and the last-known progress
    /// records. Writes are atomic and a failed save leaves the previous file
    /// intact.
    pub fn save_progression(&mut self) -> Result<(), String> {
        let Some(path) = self.progression_path.clone() else {
            return Ok(());
        };
        let players: Vec<(String, ProgressRecord)> = self
            .players
            .values()
            .map(|player| {
                let key = Self::normalized_name(&player.profile.name);
                (
                    key,
                    ProgressRecord {
                        name: player.profile.name.clone(),
                        xp: player.xp,
                        level: player.level,
                        balance: player.profile.balance,
                        last_seen_ms: now_ms(),
                    },
                )
            })
            .collect();
        for (key, record) in players {
            self.progress.insert(key, record);
        }
        let file = ProgressFile {
            version: 1,
            players: self.progress.clone(),
        };
        let body = serde_json::to_vec_pretty(&file)
            .map_err(|error| format!("could not serialize progression: {error}"))?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("could not create {}: {error}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, body)
            .map_err(|error| format!("could not write {}: {error}", tmp.display()))?;
        match std::fs::rename(&tmp, &path) {
            Ok(()) => Ok(()),
            Err(_) => {
                std::fs::copy(&tmp, &path)
                    .map_err(|error| format!("could not replace {}: {error}", path.display()))?;
                let _ = std::fs::remove_file(&tmp);
                Ok(())
            }
        }
    }

    /// Queue a save for every online character. The 30-second timer calls
    /// this; a leave queues only the leaving player through `leave_inner`.
    pub fn save_characters(&mut self) {
        if self.character_store.is_none() {
            return;
        }
        let saves: Vec<CharacterSave> = self
            .players
            .values()
            .filter_map(|player| self.save_for_player(player))
            .collect();
        for save in saves {
            self.apply_save(save);
        }
    }

    /// Save every online character, then drain the writer before exit.
    pub fn shutdown_character_store(&mut self) {
        self.save_characters();
        self.character_store = None;
    }

    fn remember_progress(&mut self, player: &Player) {
        self.progress.insert(
            Self::normalized_name(&player.profile.name),
            ProgressRecord {
                name: player.profile.name.clone(),
                xp: player.xp,
                level: player.level,
                balance: player.profile.balance,
                last_seen_ms: now_ms(),
            },
        );
    }

    fn check_name_policy(&self, key: &str) -> Result<(), JoinError> {
        if self.banned_names.contains(key) {
            return Err(JoinError::Banned);
        }
        if self.blocked_names.contains(key) {
            return Err(JoinError::Blocked);
        }
        if self.allowlist_only && !self.allowed_names.contains(key) {
            return Err(JoinError::NotAllowlisted);
        }
        Ok(())
    }

    pub fn join(&mut self, name: &str) -> Result<(u64, PlayerProfile), JoinError> {
        self.join_account(name, None)
    }

    /// Join with an account already verified by the in-memory session cache.
    /// Characters and name ownership are in memory, so this does no database
    /// work and cannot stall on MariaDB. Without accounts the server keeps the
    /// name-based behaviour for local tests.
    pub fn join_account(
        &mut self,
        hello_name: &str,
        account: Option<&Identity>,
    ) -> Result<(u64, PlayerProfile), JoinError> {
        if self.players.len() >= MAX_PLAYERS {
            return Err(JoinError::Full);
        }
        let Some(requested) = Self::clean_name(hello_name) else {
            return Err(JoinError::InvalidName);
        };
        let mut resolved_name = requested;
        let mut character: Option<CharacterRow> = None;
        if self.accounts_enabled {
            let Some(identity) = account else {
                return Err(JoinError::AuthRequired);
            };
            match self.characters.get(&identity.account_id).cloned() {
                Some(row) => {
                    // The account owns this character. Ignore the requested
                    // name so a client cannot choose someone else's row.
                    debug!(
                        "account {} ({}) loads {}",
                        identity.username, identity.display_name, row.name
                    );
                    resolved_name = row.name.clone();
                    character = Some(row);
                }
                None => {
                    let key = Self::normalized_name(&resolved_name);
                    // Check policy before the first-character insert, or a
                    // banned name would create an owned row that can never
                    // join.
                    self.check_name_policy(&key)?;
                    // Legacy and owned rows both reserve their name. Keep the
                    // reasons separate: an unowned legacy row is a linking
                    // problem, not a live name collision.
                    if let Some(owner) = self.character_names.get(&key) {
                        return Err(if owner.is_none() {
                            JoinError::LegacyNameReserved
                        } else {
                            JoinError::NameTaken
                        });
                    }
                    let saved = self.progress.get(&key).cloned();
                    let xp = saved.as_ref().map(|record| record.xp).unwrap_or(0);
                    let balance = saved
                        .as_ref()
                        .map(|record| record.balance)
                        .unwrap_or(self.starting_balance);
                    let last_seen_ms = saved
                        .as_ref()
                        .map(|record| record.last_seen_ms)
                        .unwrap_or(0);
                    let row = CharacterRow {
                        id: 0,
                        account_id: Some(identity.account_id),
                        name: resolved_name.clone(),
                        xp,
                        level: level_for_xp(xp),
                        balance,
                        character_hash: 0,
                        model: 0,
                        position: Vec3::new(0.0, 0.0, 0.0),
                        health: 100.0,
                        armor: 0.0,
                        last_seen_ms,
                    };
                    self.characters.insert(identity.account_id, row.clone());
                    self.character_names.insert(key, Some(identity.account_id));
                    // The writer upserts, so this is also the first insert.
                    self.enqueue_save(&row);
                    character = Some(row);
                }
            }
        }
        let Some(name) = Self::clean_name(&resolved_name) else {
            return Err(JoinError::InvalidName);
        };
        let key = Self::normalized_name(&name);
        self.check_name_policy(&key)?;
        if self.players.values().any(|player| player.name_key == key) {
            return Err(JoinError::NameTaken);
        }

        let id = self.next_player_id;
        self.next_player_id = self.next_player_id.wrapping_add(1).max(1);
        let saved = self.progress.get(&key).cloned();
        let mut xp = saved.as_ref().map(|record| record.xp).unwrap_or(0);
        let mut balance = saved
            .as_ref()
            .map(|record| record.balance)
            .unwrap_or(self.starting_balance);
        let mut level = level_for_xp(xp);
        let mut character_hash = 0;
        let mut model = 0;
        let mut position = Vec3::new(0.0, 0.0, 0.0);
        let mut health = 100.0;
        let mut armor = 0.0;
        if let Some(row) = character {
            xp = row.xp;
            level = level_for_xp(xp);
            balance = row.balance;
            character_hash = row.character_hash;
            model = row.model;
            position = row.position;
            health = row.health.clamp(1.0, 100.0);
            armor = row.armor.clamp(0.0, 100.0);
            debug!("character {name} loaded for account");
        }
        let profile = PlayerProfile {
            id,
            name,
            admin: self.admin_names.contains(&key),
            balance,
            level,
            xp,
            character_hash,
            model,
        };
        self.players.insert(
            id,
            Player {
                profile: profile.clone(),
                name_key: key,
                position,
                velocity: Vec3::new(0.0, 0.0, 0.0),
                yaw: 0.0,
                pitch: 0.0,
                health,
                armor,
                weapon: 0,
                flags: 1,
                vehicle_id: 0,
                seat: 0,
                seq: 0,
                character_hash,
                model,
                level,
                xp,
                spawn_confirmed: false,
                last_update_ms: 0,
                last_chat_ms: 0,
                chat_in_window: 0,
                metres_since_xp: 0.0,
                guard: MoveGuard::default(),
                ac_window_start_ms: 0,
                ac_violations: 0,
                input_window_start_ms: 0,
                input_count: 0,
            },
        );
        Ok((id, profile))
    }

    pub fn leave(&mut self, player_id: u64) {
        let had_player = self.players.contains_key(&player_id);
        self.leave_inner(player_id);
        if had_player {
            // Hand the departing player's NPCs to whoever is nearest now.
            self.maintain_npcs_at(Some(player_id), now_ms());
        }
    }

    fn leave_inner(&mut self, player_id: u64) {
        if let Some(player) = self.players.remove(&player_id) {
            self.persist_character(&player);
            self.remember_progress(&player);
            if player.vehicle_id != 0 {
                // The player is already out of the map; clear the seat only.
                let now = now_ms();
                if let Some(vehicle) = self.vehicles.get_mut(&player.vehicle_id) {
                    for seat in 0..MAX_VEHICLE_SEATS {
                        if vehicle.occupants[seat] == player_id {
                            vehicle.occupants[seat] = 0;
                        }
                    }
                    if vehicle.driver == player_id {
                        vehicle.driver = 0;
                        vehicle.velocity = Vec3::new(0.0, 0.0, 0.0);
                        // Nobody is left to hold the horn.
                        vehicle.honk = false;
                    }
                    vehicle.last_occupied_ms = now;
                }
            }
        }
    }

    pub fn welcome(&self, player_id: u64) -> Option<ServerMessage> {
        let player = self.players.get(&player_id)?;
        Some(ServerMessage::Welcome {
            player_id,
            tick_hz: 30,
            snapshot_hz: self.snapshot_hz,
            server_name: self.server_name.clone(),
            admin: player.profile.admin,
            // The welcome is not a roster: snapshots carry the players each
            // client needs. Cap the list so a 2048-player join stays small.
            peers: self
                .players
                .values()
                .filter(|p| p.profile.id != player_id)
                .take(MAX_WELCOME_PEERS)
                .map(|p| p.profile.clone())
                .collect(),
            vehicles: self
                .vehicles
                .values()
                .take(MAX_WELCOME_VEHICLES)
                .map(Vehicle::snapshot)
                .collect(),
            world: self.world_snapshot(),
        })
    }

    pub fn player_name(&self, player_id: u64) -> Option<String> {
        self.players.get(&player_id).map(|p| p.profile.name.clone())
    }

    /// Server-side proximity filter for voice. The source must be in the
    /// world; every other player within the range receives the packet.
    pub fn voice_targets(&self, source: u64, range_metres: f32) -> Vec<u64> {
        let Some(source_player) = self.players.get(&source) else {
            return Vec::new();
        };
        let range = if range_metres.is_finite() {
            range_metres.clamp(0.0, 500.0)
        } else {
            crate::protocol::DEFAULT_VOICE_RANGE_METRES
        };
        if range <= 0.0 {
            return Vec::new();
        }
        let limit = range * range;
        self.players
            .values()
            .filter(|player| {
                player.profile.id != source
                    && player.position.distance_sq(source_player.position) <= limit
            })
            .map(|player| player.profile.id)
            .collect()
    }

    pub fn apply_player_input(&mut self, player_id: u64, input: PlayerInput) -> bool {
        self.apply_player_input_at(player_id, input, now_ms())
    }

    /// Deterministic form used by the tests and the server loop. Movement is
    /// validated against elapsed time so one packet cannot cross the map, but
    /// a refused track that stays self-consistent re-anchors the player (see
    /// `MoveGuard`) instead of freezing them at a stale point.
    pub fn apply_player_input_at(
        &mut self,
        player_id: u64,
        input: PlayerInput,
        at_ms: u64,
    ) -> bool {
        let Some(player) = self.players.get_mut(&player_id) else {
            return false;
        };
        if input.seq <= player.seq {
            return false;
        }
        if input.pitch.abs() > 90.0 {
            self.stats.rejected_pitch += 1;
            player.seq = input.seq;
            let kick = ac_strike(
                player,
                at_ms,
                self.ac_strikes,
                self.ac_window_ms,
                "pitch outside -90..90",
            );
            if let Some(reason) = kick {
                self.queue_ac_kick(player_id, reason);
            }
            return false;
        }
        if input.weapon > MAX_WEAPON_ID {
            self.stats.rejected_weapon += 1;
            player.seq = input.seq;
            let kick = ac_strike(
                player,
                at_ms,
                self.ac_strikes,
                self.ac_window_ms,
                "weapon id out of range",
            );
            if let Some(reason) = kick {
                self.queue_ac_kick(player_id, reason);
            }
            return false;
        }
        if at_ms.saturating_sub(player.input_window_start_ms) >= 1_000 {
            player.input_window_start_ms = at_ms;
            player.input_count = 0;
        }
        player.input_count = player.input_count.saturating_add(1);
        if player.input_count > MAX_INPUTS_PER_SECOND {
            self.stats.rejected_rate += 1;
            player.seq = input.seq;
            let kick = ac_strike(
                player,
                at_ms,
                self.ac_strikes,
                self.ac_window_ms,
                "too many movement packets",
            );
            if let Some(reason) = kick {
                self.queue_ac_kick(player_id, reason);
            }
            return false;
        }
        if !input.position.is_finite()
            || !input.velocity.is_finite()
            || !input.yaw.is_finite()
            || !input.pitch.is_finite()
            || !input.health.is_finite()
            || !input.armor.is_finite()
        {
            return false;
        }
        let first_packet = player.last_update_ms == 0;
        let landing_placeholder = is_landing_placeholder(player.position);
        let world_spawn = !player.spawn_confirmed
            && landing_placeholder
            && !is_landing_placeholder(input.position);
        // Only the server's validated enter event may unlock vehicle pace.
        // `input.flags`/`input.vehicle_id` are client-authored and cannot be
        // trusted to choose the movement envelope.
        let in_vehicle = player.vehicle_id != 0;
        let (horizontal, vertical) = if in_vehicle {
            (MAX_VEHICLE_SPEED, MAX_VEHICLE_VERTICAL_SPEED)
        } else {
            (MAX_FOOT_SPEED, MAX_FOOT_VERTICAL_SPEED)
        };
        let mut late_kick: Option<&'static str> = None;
        if first_packet || world_spawn {
            player.guard.accept(at_ms);
        } else {
            let from = player.position;
            match player
                .guard
                .check(from, input.position, at_ms, horizontal, vertical)
            {
                MoveVerdict::Accepted => {}
                MoveVerdict::Resynced => {
                    self.stats.resynced_movement += 1;
                    let jump = from.distance_sq(input.position).sqrt();
                    if jump >= TELEPORT_STRIKE_DISTANCE {
                        self.stats.rejected_teleport += 1;
                        late_kick = ac_strike(
                            player,
                            at_ms,
                            self.ac_strikes,
                            self.ac_window_ms,
                            "teleport-sized movement",
                        );
                    }
                    info!(
                        player = player_id,
                        name = %player.profile.name,
                        in_vehicle,
                        from = ?(from.x, from.y, from.z),
                        to = ?(input.position.x, input.position.y, input.position.z),
                        distance = jump,
                        "movement re-anchored after a sustained consistent track"
                    );
                }
                MoveVerdict::Rejected => {
                    self.stats.rejected_movement += 1;
                    if player.guard.streak == 1 {
                        debug!(
                            player = player_id,
                            in_vehicle,
                            distance = from.distance_sq(input.position).sqrt(),
                            "movement outside the envelope; holding until it is consistent"
                        );
                    }
                    // Keep the sequence so stale packets are still refused,
                    // but do not move the authoritative position.
                    player.seq = input.seq;
                    return false;
                }
            }
        }
        if !is_landing_placeholder(input.position) {
            player.spawn_confirmed = true;
        }
        let distance = player.position.distance_sq(input.position).sqrt();
        player.seq = input.seq;
        player.position = input.position;
        // The relayed velocity is client data too: clamp it to the movement
        // envelope so a forged value cannot fling remote bodies or the camera.
        let speed_h = input.velocity.x.hypot(input.velocity.y);
        let speed_v = input.velocity.z.abs();
        let velocity = if speed_h > horizontal || speed_v > vertical {
            let scale = if speed_h > horizontal {
                horizontal / speed_h
            } else {
                1.0
            };
            Vec3::new(
                input.velocity.x * scale,
                input.velocity.y * scale,
                input.velocity.z.clamp(-vertical, vertical),
            )
        } else {
            input.velocity
        };
        let kick = if speed_h > horizontal * VELOCITY_VIOLATION_SCALE + 5.0
            || speed_v > vertical * VELOCITY_VIOLATION_SCALE + 5.0
        {
            self.stats.rejected_velocity += 1;
            ac_strike(
                player,
                at_ms,
                self.ac_strikes,
                self.ac_window_ms,
                "velocity outside the envelope",
            )
        } else {
            None
        };
        player.velocity = velocity;
        player.yaw = input.yaw;
        player.pitch = input.pitch;
        // Health and armour can fall freely, but a packet cannot restore a
        // large pool. A respawn is allowed when the previous value was zero.
        let health_cap = if player.health <= 0.0 {
            100.0
        } else {
            player.health + 50.0
        };
        let armor_cap = if player.armor <= 0.0 {
            100.0
        } else {
            player.armor + 50.0
        };
        player.health = input.health.clamp(0.0, health_cap.min(100.0));
        player.armor = input.armor.clamp(0.0, armor_cap.min(100.0));
        player.weapon = input.weapon;
        // Vehicle membership is server-owned: keep the in-vehicle bit in step
        // with the validated seat no matter what the client reported, while
        // relaying its gait/enter/exit bits for the remote animation.
        player.flags = if player.vehicle_id != 0 {
            (input.flags | FLAG_IN_VEHICLE) & !FLAG_ON_FOOT
        } else {
            input.flags & !FLAG_IN_VEHICLE
        };
        player.character_hash = input.character_hash;
        if input.model != 0 {
            player.model = input.model;
        }
        player.profile.character_hash = player.character_hash;
        player.profile.model = player.model;
        player.last_update_ms = at_ms;
        if distance.is_finite() && distance > 0.01 && distance < 50.0 {
            player.metres_since_xp += distance;
            let whole = (player.metres_since_xp * XP_PER_METRE).floor() as u32;
            if whole > 0 {
                let gain = whole.min(MAX_XP_PER_PACKET);
                player.metres_since_xp -= gain as f32 / XP_PER_METRE;
                player.xp = player.xp.saturating_add(gain);
                player.level = level_for_xp(player.xp);
                player.profile.xp = player.xp;
                player.profile.level = player.level;
                self.stats.xp_awarded += gain as u64;
            }
        }
        if let Some(reason) = kick.or(late_kick) {
            self.queue_ac_kick(player_id, reason);
        }
        true
    }

    pub fn apply_vehicle_input(&mut self, player_id: u64, input: VehicleInput) -> bool {
        self.apply_vehicle_input_at(player_id, input, now_ms())
    }

    pub fn apply_vehicle_input_at(
        &mut self,
        player_id: u64,
        input: VehicleInput,
        at_ms: u64,
    ) -> bool {
        let Some(vehicle) = self.vehicles.get_mut(&input.vehicle_id) else {
            return false;
        };
        if vehicle.driver != player_id || input.seq <= vehicle.seq {
            return false;
        }
        if !input.position.is_finite()
            || !input.velocity.is_finite()
            || !input.rotation.is_finite()
            || !input.health.is_finite()
        {
            return false;
        }
        let from = vehicle.position;
        match vehicle.guard.check(
            from,
            input.position,
            at_ms,
            MAX_VEHICLE_SPEED,
            MAX_VEHICLE_VERTICAL_SPEED,
        ) {
            MoveVerdict::Accepted => {}
            MoveVerdict::Resynced => {
                self.stats.resynced_vehicle += 1;
                info!(
                    vehicle = vehicle.id,
                    driver = player_id,
                    distance = from.distance_sq(input.position).sqrt(),
                    "vehicle re-anchored after a sustained consistent track"
                );
            }
            MoveVerdict::Rejected => {
                // A vehicle that jumps more than a plausible distance in one
                // packet is held, not silently snapped.
                self.stats.rejected_vehicle += 1;
                vehicle.seq = input.seq;
                return false;
            }
        }
        vehicle.seq = input.seq;
        vehicle.position = input.position;
        vehicle.rotation = input.rotation;
        let speed_h = input.velocity.x.hypot(input.velocity.y);
        let speed_v = input.velocity.z.abs();
        vehicle.velocity = if speed_h > MAX_VEHICLE_SPEED || speed_v > MAX_VEHICLE_VERTICAL_SPEED {
            let scale = if speed_h > MAX_VEHICLE_SPEED {
                MAX_VEHICLE_SPEED / speed_h
            } else {
                1.0
            };
            Vec3::new(
                input.velocity.x * scale,
                input.velocity.y * scale,
                input
                    .velocity
                    .z
                    .clamp(-MAX_VEHICLE_VERTICAL_SPEED, MAX_VEHICLE_VERTICAL_SPEED),
            )
        } else {
            input.velocity
        };
        let forged_speed = speed_h > MAX_VEHICLE_SPEED * VELOCITY_VIOLATION_SCALE + 5.0
            || speed_v > MAX_VEHICLE_VERTICAL_SPEED * VELOCITY_VIOLATION_SCALE + 5.0;
        let health_cap = if vehicle.health <= 0.0 {
            5000.0
        } else {
            vehicle.health + 200.0
        };
        vehicle.health = input.health.clamp(0.0, health_cap.min(5000.0));
        vehicle.doors = input.doors & 0x0f;
        vehicle.honk = input.honk;
        vehicle.engine = input.engine;
        vehicle.flags = input.flags;
        vehicle.last_update_ms = at_ms;
        vehicle.last_occupied_ms = at_ms;
        if forged_speed {
            self.stats.rejected_velocity += 1;
            let kick = self.players.get_mut(&player_id).and_then(|player| {
                ac_strike(
                    player,
                    at_ms,
                    self.ac_strikes,
                    self.ac_window_ms,
                    "vehicle velocity outside the envelope",
                )
            });
            if let Some(reason) = kick {
                self.queue_ac_kick(player_id, reason);
            }
        }
        true
    }

    /// Seats `player_id` in `vehicle_id`. Returns the broadcast events on
    /// success, or a human-readable reason that is sent back to the client.
    pub fn enter_vehicle(
        &mut self,
        player_id: u64,
        vehicle_id: u64,
        seat: u8,
    ) -> Option<WorldEvent> {
        self.enter_vehicle_at(player_id, vehicle_id, seat, now_ms())
            .ok()
            .and_then(|events| events.into_iter().last())
    }

    pub fn enter_vehicle_at(
        &mut self,
        player_id: u64,
        vehicle_id: u64,
        seat: u8,
        at_ms: u64,
    ) -> Result<Vec<WorldEvent>, String> {
        if seat as usize >= MAX_VEHICLE_SEATS {
            return Err(format!("seat {seat} is out of range"));
        }
        let player = self
            .players
            .get(&player_id)
            .ok_or_else(|| "unknown player".to_string())?;
        let player_position = player.position;
        let old_vehicle = player.vehicle_id;
        let old_seat = player.seat;
        let vehicle = self
            .vehicles
            .get(&vehicle_id)
            .ok_or_else(|| format!("vehicle {vehicle_id} does not exist"))?;
        // A moving vehicle is checked against its last report and where its
        // velocity says it is now; the faster it moves, the more latency.
        let near_last = player_position.distance_sq(vehicle.position).sqrt();
        let near_predicted = player_position.distance_sq(vehicle.predicted(at_ms)).sqrt();
        let entry_distance = near_last.min(near_predicted);
        let allowed = MAX_VEHICLE_ENTRY_DISTANCE + vehicle.speed() * 0.5;
        if !entry_distance.is_finite() || entry_distance > allowed {
            return Err(format!(
                "too far from vehicle {vehicle_id} ({entry_distance:.1} m, limit {allowed:.1} m)"
            ));
        }
        if old_vehicle == vehicle_id
            && old_seat == seat
            && vehicle.occupants[seat as usize] == player_id
        {
            return Ok(Vec::new());
        }
        let holder = vehicle.occupants[seat as usize];
        if holder != 0 && holder != player_id {
            let name = self
                .players
                .get(&holder)
                .map(|p| p.profile.name.clone())
                .unwrap_or_else(|| holder.to_string());
            return Err(format!(
                "seat {seat} of vehicle {vehicle_id} is taken by {name}"
            ));
        }
        let mut events = Vec::new();
        if old_vehicle != 0 && old_vehicle != vehicle_id {
            self.remove_from_vehicle(player_id, old_vehicle, at_ms);
            events.push(WorldEvent::VehicleExited {
                player_id,
                vehicle_id: old_vehicle,
            });
        }
        let vehicle = self
            .vehicles
            .get_mut(&vehicle_id)
            .ok_or_else(|| format!("vehicle {vehicle_id} does not exist"))?;
        // A seat shuffle inside the same vehicle frees the old seat first.
        for (index, occupant) in vehicle.occupants.iter_mut().enumerate() {
            if *occupant == player_id && index != seat as usize {
                *occupant = 0;
            }
        }
        if vehicle.driver == player_id && seat != 0 {
            vehicle.driver = 0;
        }
        vehicle.occupants[seat as usize] = player_id;
        if seat == 0 {
            vehicle.driver = player_id;
            // A new driver owns the transform from its first packet; do not
            // judge it against the previous driver's last report time.
            vehicle.guard.last_ms = 0;
        }
        vehicle.last_occupied_ms = at_ms;
        if let Some(player) = self.players.get_mut(&player_id) {
            player.vehicle_id = vehicle_id;
            player.seat = seat;
            player.flags = (player.flags | FLAG_IN_VEHICLE) & !FLAG_ON_FOOT;
        }
        self.stats.vehicle_enters += 1;
        events.push(WorldEvent::VehicleEntered {
            player_id,
            vehicle_id,
            seat,
        });
        Ok(events)
    }

    /// Creates a network vehicle for a game vehicle the claimer is entering or
    /// sitting in, and seats the claimer. A repeated claim with the same token
    /// returns the existing vehicle.
    pub fn claim_vehicle_at(
        &mut self,
        player_id: u64,
        claim: u32,
        model: u64,
        position: Vec3,
        rotation: Quat,
        seat: u8,
        npc: u32,
        at_ms: u64,
    ) -> EventOutcome {
        if seat as usize >= MAX_VEHICLE_SEATS {
            return EventOutcome::rejected(0, seat, format!("seat {seat} is out of range"));
        }
        if model == 0 || !position.is_finite() || !rotation.is_finite() {
            return EventOutcome::rejected(0, seat, "invalid vehicle claim");
        }
        let Some(player) = self.players.get(&player_id) else {
            return EventOutcome::default();
        };
        if !player.spawn_confirmed {
            return EventOutcome::rejected(0, seat, "player has not entered the world yet");
        }
        let distance = player.position.distance_sq(position).sqrt();
        if !distance.is_finite() || distance > MAX_VEHICLE_CLAIM_DISTANCE {
            return EventOutcome::rejected(
                0,
                seat,
                format!("claimed vehicle is {distance:.1} m away"),
            );
        }
        if let Some(existing) = self
            .vehicles
            .values()
            .find(|vehicle| vehicle.owner == player_id && vehicle.claim == claim)
            .map(|vehicle| vehicle.id)
        {
            let mut outcome = EventOutcome::default();
            match self.enter_vehicle_at(player_id, existing, seat, at_ms) {
                Ok(events) => outcome.broadcast = events,
                Err(reason) => {
                    return EventOutcome::rejected(existing, seat, reason);
                }
            }
            outcome.reply.push(WorldEvent::VehicleClaimed {
                player_id,
                claim,
                vehicle_id: existing,
                seat,
            });
            return outcome;
        }
        let mut outcome = EventOutcome::default();
        // Recycle the claimer's oldest empty vehicle past the per-player cap.
        let mut owned: Vec<(u64, u64, bool)> = self
            .vehicles
            .values()
            .filter(|vehicle| vehicle.owner == player_id)
            .map(|vehicle| (vehicle.created_ms, vehicle.id, vehicle.is_empty()))
            .collect();
        owned.sort_unstable();
        while owned.len() >= MAX_CLAIMED_PER_PLAYER {
            let Some(index) = owned.iter().position(|(_, _, empty)| *empty) else {
                return EventOutcome::rejected(
                    0,
                    seat,
                    "too many occupied vehicles claimed by this player",
                );
            };
            let (_, vehicle_id, _) = owned.remove(index);
            self.vehicles.remove(&vehicle_id);
            self.stats.vehicles_despawned += 1;
            info!(
                vehicle = vehicle_id,
                owner = player_id,
                "recycled oldest empty claimed vehicle"
            );
            outcome
                .broadcast
                .push(WorldEvent::VehicleRemoved { vehicle_id });
        }
        if self.vehicles.len() >= MAX_VEHICLES {
            return EventOutcome::rejected(0, seat, "server vehicle limit reached");
        }
        if npc != 0 {
            // A player got into a shared NPC car (carjack or boarding): it
            // leaves the NPC population and becomes this player vehicle.
            if let Some(event) = self.npcs.take_over_vehicle(npc, position) {
                info!(
                    player = player_id,
                    npc, "npc vehicle taken over by a player"
                );
                outcome.broadcast.push(event);
            }
        }
        let id = self.next_vehicle_id;
        self.next_vehicle_id = self.next_vehicle_id.wrapping_add(1).max(1);
        let mut vehicle = Vehicle::new(id, model, position, at_ms);
        vehicle.rotation = rotation;
        vehicle.owner = player_id;
        vehicle.claim = claim;
        vehicle.last_update_ms = at_ms;
        self.vehicles.insert(id, vehicle);
        self.stats.vehicle_claims += 1;
        let snapshot = self.vehicles[&id].snapshot();
        outcome
            .broadcast
            .push(WorldEvent::VehicleSpawned { vehicle: snapshot });
        match self.enter_vehicle_at(player_id, id, seat, at_ms) {
            Ok(events) => outcome.broadcast.extend(events),
            Err(reason) => {
                // Cannot happen for a fresh vehicle at the claimer's position,
                // but never leave a claim half-done.
                warn!(vehicle = id, player = player_id, %reason, "claim could not seat its claimer");
                self.vehicles.remove(&id);
                outcome.broadcast.clear();
                outcome.reply.push(WorldEvent::VehicleEnterRejected {
                    vehicle_id: 0,
                    seat,
                    reason,
                });
                return outcome;
            }
        }
        info!(
            vehicle = id,
            owner = player_id,
            claim,
            seat,
            model = format_args!("{model:016x}"),
            at = ?(position.x, position.y, position.z),
            "vehicle claimed"
        );
        outcome.reply.push(WorldEvent::VehicleClaimed {
            player_id,
            claim,
            vehicle_id: id,
            seat,
        });
        outcome
    }

    #[allow(dead_code)]
    pub fn exit_vehicle(&mut self, player_id: u64) -> Option<WorldEvent> {
        self.exit_vehicle_at(player_id, now_ms())
    }

    pub fn exit_vehicle_at(&mut self, player_id: u64, at_ms: u64) -> Option<WorldEvent> {
        let vehicle_id = self.players.get(&player_id)?.vehicle_id;
        if vehicle_id == 0 {
            return None;
        }
        self.remove_from_vehicle(player_id, vehicle_id, at_ms);
        Some(WorldEvent::VehicleExited {
            player_id,
            vehicle_id,
        })
    }

    fn remove_from_vehicle(&mut self, player_id: u64, vehicle_id: u64, at_ms: u64) {
        if let Some(vehicle) = self.vehicles.get_mut(&vehicle_id) {
            for seat in 0..MAX_VEHICLE_SEATS {
                if vehicle.occupants[seat] == player_id {
                    vehicle.occupants[seat] = 0;
                }
            }
            if vehicle.driver == player_id {
                vehicle.driver = 0;
                // A parked vehicle keeps its last transform but no velocity,
                // so entry prediction does not drift it down the road. Nobody
                // is left to hold the horn either.
                vehicle.velocity = Vec3::new(0.0, 0.0, 0.0);
                vehicle.honk = false;
            }
            vehicle.last_occupied_ms = at_ms;
        }
        if let Some(player) = self.players.get_mut(&player_id) {
            player.vehicle_id = 0;
            player.seat = 0;
            player.flags &= !FLAG_IN_VEHICLE;
            // Leaving a fast vehicle: the next on-foot packet is judged from
            // here with the vehicle envelope already spent.
            player.guard.last_ms = 0;
        }
    }

    #[allow(dead_code)]
    pub fn vehicle_event(&mut self, player_id: u64, event: ClientEvent) -> Option<WorldEvent> {
        self.vehicle_event_at(player_id, event, now_ms())
    }

    /// Compatibility form: the first event to broadcast, if any.
    #[allow(dead_code)]
    pub fn vehicle_event_at(
        &mut self,
        player_id: u64,
        event: ClientEvent,
        at_ms: u64,
    ) -> Option<WorldEvent> {
        self.client_event_at(player_id, event, at_ms)
            .broadcast
            .into_iter()
            .last()
    }

    pub fn client_event(&mut self, player_id: u64, event: ClientEvent) -> EventOutcome {
        self.client_event_at(player_id, event, now_ms())
    }

    pub fn client_event_at(
        &mut self,
        player_id: u64,
        event: ClientEvent,
        at_ms: u64,
    ) -> EventOutcome {
        match event {
            ClientEvent::EnterVehicle { vehicle_id, seat } => {
                match self.enter_vehicle_at(player_id, vehicle_id, seat, at_ms) {
                    Ok(events) => {
                        if !events.is_empty() {
                            info!(
                                player = player_id,
                                vehicle = vehicle_id,
                                seat,
                                "vehicle entered"
                            );
                        }
                        EventOutcome {
                            broadcast: events,
                            reply: Vec::new(),
                        }
                    }
                    Err(reason) => {
                        self.stats.vehicle_enter_rejected += 1;
                        info!(player = player_id, vehicle = vehicle_id, seat, %reason, "vehicle enter rejected");
                        EventOutcome::rejected(vehicle_id, seat, reason)
                    }
                }
            }
            ClientEvent::ClaimVehicle {
                claim,
                model,
                position,
                rotation,
                seat,
                npc,
            } => {
                let outcome = self.claim_vehicle_at(
                    player_id, claim, model, position, rotation, seat, npc, at_ms,
                );
                for event in &outcome.reply {
                    if let WorldEvent::VehicleEnterRejected { reason, .. } = event {
                        self.stats.vehicle_enter_rejected += 1;
                        info!(player = player_id, claim, %reason, "vehicle claim rejected");
                    }
                }
                outcome
            }
            ClientEvent::ExitVehicle => match self.exit_vehicle_at(player_id, at_ms) {
                Some(event) => {
                    info!(player = player_id, "vehicle exited");
                    EventOutcome::broadcast(event)
                }
                None => EventOutcome::default(),
            },
            ClientEvent::Door { vehicle_id, doors } => {
                let Some(vehicle) = self.vehicles.get_mut(&vehicle_id) else {
                    return EventOutcome::default();
                };
                if !vehicle.contains(player_id) {
                    return EventOutcome::default();
                }
                vehicle.doors = doors & 0x0f;
                EventOutcome::broadcast(WorldEvent::VehicleDoor {
                    source: player_id,
                    vehicle_id,
                    doors: vehicle.doors,
                })
            }
            ClientEvent::Honk { vehicle_id, honk } => {
                let Some(vehicle) = self.vehicles.get_mut(&vehicle_id) else {
                    return EventOutcome::default();
                };
                if !vehicle.contains(player_id) {
                    return EventOutcome::default();
                }
                vehicle.honk = honk;
                EventOutcome::broadcast(WorldEvent::VehicleHonk {
                    source: player_id,
                    vehicle_id,
                    honk,
                })
            }
            ClientEvent::Chat { text } => {
                let Some(player) = self.players.get_mut(&player_id) else {
                    return EventOutcome::default();
                };
                if at_ms.saturating_sub(player.last_chat_ms) >= CHAT_WINDOW_MS {
                    player.last_chat_ms = at_ms;
                    player.chat_in_window = 0;
                }
                if player.chat_in_window >= MAX_CHAT_PER_WINDOW {
                    self.stats.rejected_chat += 1;
                    return EventOutcome::default();
                }
                player.chat_in_window += 1;
                let Some(text) = Self::clean_chat_text(&text) else {
                    return EventOutcome::default();
                };
                let name = player.profile.name.clone();
                self.push_companion_chat(&name, &text, true);
                EventOutcome::broadcast(WorldEvent::Chat {
                    from: player_id,
                    name,
                    text,
                })
            }
            ClientEvent::Ping { .. } => EventOutcome::default(),
        }
    }

    pub fn snapshot_for(&self, player_id: u64) -> Option<ServerSnapshot> {
        self.snapshot_source().snapshot_for(player_id)
    }

    /// Everything protocol 10 sends, copied in one pass. `names` shares one
    /// `Arc` per player between passes, so this does not allocate a string for
    /// every player at 20 Hz.
    pub fn raw_state(&self, names: &mut HashMap<u64, std::sync::Arc<str>>) -> RawState {
        let now = now_ms();
        names.retain(|id, _| self.players.contains_key(id));
        RawState {
            tick: self.tick,
            server_time_ms: now,
            world: to_core_world(self.world_snapshot()),
            players: self
                .players
                .values()
                .map(|p| {
                    let name = names
                        .entry(p.profile.id)
                        .or_insert_with(|| p.profile.name.as_str().into());
                    if **name != *p.profile.name {
                        *name = p.profile.name.as_str().into();
                    }
                    PlayerState {
                        id: p.profile.id,
                        name: name.clone(),
                        position: to_core_vec(p.position),
                        velocity: to_core_vec(p.velocity),
                        yaw: p.yaw,
                        pitch: p.pitch,
                        health: p.health,
                        armor: p.armor,
                        weapon: p.weapon,
                        flags: p.flags,
                        vehicle_id: p.vehicle_id,
                        seat: p.seat,
                        seq: p.seq,
                        age_ms: age_ms(p.last_update_ms, now),
                        character_hash: p.character_hash,
                        model: p.model,
                        level: p.level,
                        xp: p.xp,
                    }
                })
                .collect(),
            vehicles: self
                .vehicles
                .values()
                .map(|v| to_core_vehicle(v.snapshot_at(now)))
                .collect(),
            npcs: self
                .npcs
                .all_snapshots(now)
                .map(to_core_npc)
                .collect(),
        }
    }

    /// The read-only state a snapshot needs. The server builds and encodes
    /// snapshots on several threads, so this borrows only the maps and copies
    /// the small world value instead of requiring the whole `Core` to be Sync.
    pub fn snapshot_source(&self) -> SnapshotSource<'_> {
        SnapshotSource {
            players: &self.players,
            vehicles: &self.vehicles,
            tick: self.tick,
            world: self.world_snapshot(),
            view: self.view,
        }
    }

    /// Server/mod/admin vehicle. These have no owner and never despawn.
    pub fn spawn_vehicle(&mut self, model: u64, position: Vec3) -> Option<VehicleSnapshot> {
        if self.vehicles.len() >= MAX_VEHICLES || !position.is_finite() || model == 0 {
            return None;
        }
        let id = self.next_vehicle_id;
        self.next_vehicle_id = self.next_vehicle_id.wrapping_add(1).max(1);
        let vehicle = Vehicle::new(id, model, position, now_ms());
        let snapshot = vehicle.snapshot();
        self.vehicles.insert(id, vehicle);
        Some(snapshot)
    }

    #[allow(dead_code)]
    pub fn vehicle_count_owned_by(&self, player_id: u64) -> usize {
        self.vehicles
            .values()
            .filter(|vehicle| vehicle.owner == player_id)
            .count()
    }

    pub fn vehicle_snapshots(&self) -> Vec<VehicleSnapshot> {
        self.vehicles.values().map(Vehicle::snapshot).collect()
    }

    pub fn players_view(&self) -> Vec<PlayerAdminView> {
        self.players
            .values()
            .map(|p| PlayerAdminView {
                id: p.profile.id,
                name: p.profile.name.clone(),
                position: p.position,
                health: p.health,
                armor: p.armor,
                flags: p.flags,
                vehicle_id: p.vehicle_id,
                seat: p.seat,
                balance: p.profile.balance,
                admin: p.profile.admin,
                level: p.level,
                xp: p.xp,
            })
            .collect()
    }

    /// A kick with its own reason (server scripts).
    pub fn kick_with_reason(&mut self, player_id: u64, reason: &str) -> bool {
        if !self.players.contains_key(&player_id) {
            return false;
        }
        self.pending_kicks.push((player_id, reason.to_string()));
        self.pending_disconnects.push(player_id);
        true
    }

    pub fn admin_kick(&mut self, player_id: u64) -> bool {
        if !self.players.contains_key(&player_id) {
            return false;
        }
        self.pending_kicks
            .push((player_id, "kicked by a server administrator".to_string()));
        self.pending_disconnects.push(player_id);
        true
    }

    pub fn admin_ban(&mut self, player_id: u64) -> bool {
        let Some(player) = self.players.get(&player_id) else {
            return false;
        };
        self.banned_names
            .insert(Self::normalized_name(&player.profile.name));
        self.pending_kicks
            .push((player_id, "banned by a server administrator".to_string()));
        self.pending_disconnects.push(player_id);
        true
    }

    /// Attach the characters preloaded at startup and start the writer. The
    /// game loop never loads or saves a character through MariaDB again.
    pub fn set_character_store(&mut self, rows: Vec<CharacterRow>, store: CharacterStore) {
        self.accounts_enabled = true;
        self.character_store = Some(store);
        for row in rows {
            self.install_character(row);
        }
    }

    fn install_character(&mut self, mut row: CharacterRow) {
        let key = Self::normalized_name(&row.name);
        if let Some(account_id) = row.account_id {
            self.character_names.insert(key.clone(), Some(account_id));
            if let Some(saved) = self.progress.get(&key).cloned() {
                if saved.last_seen_ms > row.last_seen_ms {
                    row.xp = saved.xp;
                    row.level = level_for_xp(saved.xp);
                    row.balance = saved.balance;
                    row.last_seen_ms = saved.last_seen_ms;
                    self.enqueue_save(&row);
                }
            }
            self.characters.insert(account_id, row);
        } else {
            // A pre-account row reserves its name but no account loads it.
            self.character_names.insert(key, None);
            self.legacy_characters.push(row);
        }
    }

    /// Test-only: account-enabled core with no database behind it.
    #[cfg(test)]
    pub fn enable_test_accounts(&mut self) {
        self.accounts_enabled = true;
    }

    #[cfg(test)]
    pub fn set_test_characters(&mut self, rows: Vec<CharacterRow>) {
        self.accounts_enabled = true;
        for row in rows {
            self.install_character(row);
        }
    }

    fn save_for_player(&self, player: &Player) -> Option<CharacterSave> {
        let key = Self::normalized_name(&player.profile.name);
        let account_id = (*self.character_names.get(&key)?)?;
        Some(CharacterSave {
            account_id,
            name: player.profile.name.clone(),
            xp: player.xp,
            level: player.level,
            balance: player.profile.balance,
            character_hash: player.character_hash,
            model: player.model,
            position: player.position,
            health: player.health,
            armor: player.armor,
        })
    }

    fn enqueue_save(&self, row: &CharacterRow) {
        let (Some(account_id), Some(store)) = (row.account_id, &self.character_store) else {
            return;
        };
        store.save(CharacterSave {
            account_id,
            name: row.name.clone(),
            xp: row.xp,
            level: row.level,
            balance: row.balance,
            character_hash: row.character_hash,
            model: row.model,
            position: row.position,
            health: row.health,
            armor: row.armor,
        });
    }

    fn apply_save(&mut self, save: CharacterSave) {
        if let Some(row) = self.characters.get_mut(&save.account_id) {
            row.xp = save.xp;
            row.level = save.level;
            row.balance = save.balance;
            row.character_hash = save.character_hash;
            row.model = save.model;
            row.position = save.position;
            row.health = save.health;
            row.armor = save.armor;
            row.last_seen_ms = now_ms();
        }
        if let Some(store) = &self.character_store {
            store.save(save);
        }
    }

    fn persist_character(&mut self, player: &Player) {
        if let Some(save) = self.save_for_player(player) {
            self.apply_save(save);
        }
    }

    /// Character list from memory, for the read-only admin endpoint.
    pub fn character_rows(&self, limit: u32) -> Result<Vec<CharacterRow>, String> {
        if !self.accounts_enabled {
            return Err("no character database is configured".to_string());
        }
        let mut rows: Vec<CharacterRow> = self.characters.values().cloned().collect();
        rows.extend(self.legacy_characters.iter().cloned());
        rows.sort_by(|left, right| right.last_seen_ms.cmp(&left.last_seen_ms));
        rows.truncate(limit.clamp(1, 500) as usize);
        Ok(rows)
    }

    /// Replace the admin list from a comma-separated setting. Names use the
    /// same cleaning and case folding as joins, so `--admins Alice` matches
    /// `alice` when she connects.
    pub fn set_admins(&mut self, names: &str) {
        self.admin_names.clear();
        for part in names.split(',') {
            let Some(name) = Self::clean_name(part) else {
                continue;
            };
            self.admin_names.insert(Self::normalized_name(&name));
        }
        // A player already online keeps the flag they joined with; the next
        // join picks the new list up.
    }

    pub fn admin_names(&self) -> usize {
        self.admin_names.len()
    }

    pub fn admin_allow(&mut self, name: &str) -> bool {
        let Some(name) = Self::clean_name(name) else {
            return false;
        };
        let key = Self::normalized_name(&name);
        self.blocked_names.remove(&key);
        self.allowed_names.insert(key);
        true
    }

    pub fn admin_block(&mut self, name: &str) -> bool {
        let Some(name) = Self::clean_name(name) else {
            return false;
        };
        let key = Self::normalized_name(&name);
        self.allowed_names.remove(&key);
        self.blocked_names.insert(key.clone());
        let affected: Vec<u64> = self
            .players
            .values()
            .filter(|p| Self::normalized_name(&p.profile.name) == key)
            .map(|p| p.profile.id)
            .collect();
        self.pending_disconnects.extend(affected);
        true
    }

    pub fn set_allowlist_only(&mut self, value: bool) {
        self.allowlist_only = value;
    }

    pub fn allowlist_only(&self) -> bool {
        self.allowlist_only
    }

    pub fn allowed_name_count(&self) -> usize {
        self.allowed_names.len()
    }

    pub fn blocked_name_count(&self) -> usize {
        self.blocked_names.len()
    }

    pub fn take_disconnects(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.pending_disconnects)
    }

    /// Anti-cheat strikes and window. `strikes` 0 keeps every violation in the
    /// stats and log only; any higher value kicks on that count.
    pub fn set_ac(&mut self, strikes: u32, window_ms: u64) {
        self.ac_strikes = strikes;
        self.ac_window_ms = window_ms.max(1_000);
    }

    pub fn take_kicks(&mut self) -> Vec<(u64, String)> {
        std::mem::take(&mut self.pending_kicks)
    }

    fn queue_ac_kick(&mut self, player_id: u64, reason: &'static str) {
        self.stats.kicked += 1;
        warn!(player = player_id, "anti-cheat kick: {reason}");
        self.pending_kicks
            .push((player_id, format!("anti-cheat: {reason}")));
        if !self.pending_disconnects.contains(&player_id) {
            self.pending_disconnects.push(player_id);
        }
    }

    pub fn economy_grant(&mut self, player_id: u64, amount: i64) -> bool {
        if amount == 0 {
            return false;
        }
        let Some(player) = self.players.get_mut(&player_id) else {
            return false;
        };
        let Some(next) = player.profile.balance.checked_add(amount) else {
            return false;
        };
        player.profile.balance = next;
        true
    }

    pub fn economy_transfer(&mut self, from: u64, to: u64, amount: i64) -> bool {
        if from == to || amount <= 0 {
            return false;
        }
        let Some(balance) = self.players.get(&from).map(|p| p.profile.balance) else {
            return false;
        };
        if balance < amount || !self.players.contains_key(&to) {
            return false;
        }
        let Some(to_balance) = self.players.get(&to).map(|p| p.profile.balance) else {
            return false;
        };
        let Some(next_to) = to_balance.checked_add(amount) else {
            return false;
        };
        if let Some(player) = self.players.get_mut(&from) {
            player.profile.balance -= amount;
        }
        if let Some(player) = self.players.get_mut(&to) {
            player.profile.balance = next_to;
        }
        true
    }
}

pub fn level_for_xp(xp: u32) -> u16 {
    (1 + xp / XP_PER_LEVEL).min(100) as u16
}

/// Borrowed, read-only view used to build snapshots outside the core lock on
/// one or more worker threads. It stays `Sync`, so the network loop can build
/// every player's snapshot in parallel while holding the same read guard.
pub struct SnapshotSource<'a> {
    pub players: &'a HashMap<u64, Player>,
    pub vehicles: &'a HashMap<u64, Vehicle>,
    pub tick: u64,
    pub world: WorldSnapshot,
    pub view: StateLimits,
}

impl SnapshotSource<'_> {
    pub fn snapshot_for(&self, player_id: u64) -> Option<ServerSnapshot> {
        let now = now_ms();
        let player = self.players.get(&player_id)?;
        let origin = player.position;
        // At high population, keep each client's outgoing snapshot bounded so
        // the server can sustain the snapshot rate instead of serializing the
        // entire neighbourhood for every player.
        let (most_players, most_vehicles) = if self.players.len() > CROWDED_SERVER {
            (CROWDED_SNAPSHOT_PLAYERS, CROWDED_SNAPSHOT_VEHICLES)
        } else {
            (MAX_SNAPSHOT_PLAYERS, MAX_SNAPSHOT_VEHICLES)
        };
        let max_players = self.view.max_players.min(most_players);
        let max_vehicles = self.view.max_vehicles.min(most_vehicles);
        let own_vehicle = player.vehicle_id;
        let player_radius = self.view.player_radius * self.view.player_radius;
        let vehicle_radius = self.view.vehicle_radius * self.view.vehicle_radius;
        // The receiver, its own vehicle and everyone sharing that vehicle are
        // always in the snapshot: a passenger must never lose its driver to
        // the interest radius or the player cap.
        let pinned = |other: &Player| {
            other.profile.id == player_id || (own_vehicle != 0 && other.vehicle_id == own_vehicle)
        };
        // Keep references, not cloned snapshots. A dense group has hundreds of
        // players in range for every receiver; cloning all of them and then
        // dropping all but 32 name strings was a large part of the per-tick
        // cost above 1,000 players.
        let mut candidates: Vec<(f32, &Player)> = self
            .players
            .values()
            .filter(|other| pinned(other) || other.position.distance_sq(origin) <= player_radius)
            .map(|other| {
                let rank = if pinned(other) {
                    // Sort ahead of every real distance, including a crowd of
                    // players standing at exactly the same point as us.
                    f32::NEG_INFINITY
                } else {
                    other.position.distance_sq(origin)
                };
                (rank, other)
            })
            .collect();
        // Select the nearest `max_players` in linear time, then serialize only
        // that bounded set. The old full sort cloned every candidate first.
        if candidates.len() > max_players {
            candidates.select_nth_unstable_by(max_players, |a, b| a.0.total_cmp(&b.0));
            candidates.truncate(max_players);
        }
        candidates.sort_by(|a, b| a.0.total_cmp(&b.0));
        let players: Vec<PlayerSnapshot> = candidates
            .into_iter()
            .map(|(_, p)| p.snapshot_at(now))
            .collect();

        let mut candidates: Vec<(f32, &Vehicle)> = self
            .vehicles
            .values()
            .filter(|vehicle| {
                vehicle.id == own_vehicle || vehicle.position.distance_sq(origin) <= vehicle_radius
            })
            .map(|vehicle| {
                let rank = if vehicle.id == own_vehicle {
                    f32::NEG_INFINITY
                } else {
                    vehicle.position.distance_sq(origin)
                };
                (rank, vehicle)
            })
            .collect();
        if candidates.len() > max_vehicles {
            candidates.select_nth_unstable_by(max_vehicles, |a, b| a.0.total_cmp(&b.0));
            candidates.truncate(max_vehicles);
        }
        candidates.sort_by(|a, b| a.0.total_cmp(&b.0));
        let vehicles: Vec<VehicleSnapshot> = candidates
            .into_iter()
            .map(|(_, v)| v.snapshot_at(now))
            .collect();

        Some(ServerSnapshot {
            tick: self.tick,
            server_time_ms: now,
            players,
            vehicles,
            world: self.world,
        })
    }
}

// This crate and pnet-core each carry the same protocol 9 structs. These
// conversions are the one place where they meet.
fn to_core_vec(v: Vec3) -> core_protocol::Vec3 {
    core_protocol::Vec3::new(v.x, v.y, v.z)
}

fn to_core_world(w: WorldSnapshot) -> core_protocol::WorldSnapshot {
    core_protocol::WorldSnapshot {
        clock_seconds: w.clock_seconds,
        day: w.day,
        weather: w.weather,
        revision: w.revision,
    }
}

fn to_core_vehicle(v: VehicleSnapshot) -> core_protocol::VehicleSnapshot {
    core_protocol::VehicleSnapshot {
        id: v.id,
        model: v.model,
        position: to_core_vec(v.position),
        rotation: core_protocol::Quat {
            x: v.rotation.x,
            y: v.rotation.y,
            z: v.rotation.z,
            w: v.rotation.w,
        },
        velocity: to_core_vec(v.velocity),
        health: v.health,
        doors: v.doors,
        honk: v.honk,
        engine: v.engine,
        flags: v.flags,
        driver: v.driver,
        owner: v.owner,
        occupants: v
            .occupants
            .into_iter()
            .map(|o| core_protocol::SeatOccupant {
                seat: o.seat,
                player: o.player,
            })
            .collect(),
        seq: v.seq,
        age_ms: v.age_ms,
    }
}

fn to_core_npc(n: NpcSnapshot) -> core_protocol::NpcSnapshot {
    core_protocol::NpcSnapshot {
        id: n.id,
        kind: n.kind,
        model: n.model,
        owner: n.owner,
        position: to_core_vec(n.position),
        velocity: to_core_vec(n.velocity),
        yaw: n.yaw,
        pitch: n.pitch,
        flags: n.flags,
        vehicle: n.vehicle,
        seat: n.seat,
        age_ms: n.age_ms,
    }
}

/// The landing screen uses this exact placeholder ped position. It is not a
/// valid world spawn and must not anchor the server's movement envelope.
fn is_landing_placeholder(position: Vec3) -> bool {
    position.x.abs() < 0.01 && position.y.abs() < 0.01 && (position.z - 1.0).abs() < 0.01
}

/// Age of a state in milliseconds, saturated to u16 (never-updated = max).
fn age_ms(updated_ms: u64, at_ms: u64) -> u16 {
    if updated_ms == 0 {
        return u16::MAX;
    }
    at_ms.saturating_sub(updated_ms).min(u16::MAX as u64) as u16
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn add_players(core: &mut Core, count: usize) -> Vec<u64> {
        (0..count)
            .map(|i| {
                let (id, _) = core.join(&format!("p{i}")).unwrap();
                let input = PlayerInput {
                    seq: 1,
                    position: Vec3::new((i % 25) as f32 * 20.0, 0.0, (i / 25) as f32 * 20.0),
                    velocity: Vec3::new(0.0, 0.0, 0.0),
                    yaw: 0.0,
                    pitch: 0.0,
                    health: 100.0,
                    armor: 0.0,
                    weapon: 1,
                    flags: 1,
                    vehicle_id: 0,
                    seat: 0,
                    character_hash: 0,
                    model: 0x6B13B6B43F959856,
                };
                assert!(core.apply_player_input(id, input));
                id
            })
            .collect()
    }

    #[test]
    fn joins_are_capped_at_max_players() {
        let mut core = Core::new("test", 0);
        add_players(&mut core, MAX_PLAYERS);
        assert_eq!(core.player_count(), MAX_PLAYERS);
        assert_eq!(core.join("overflow"), Err(JoinError::Full));
    }

    #[test]
    fn only_server_named_admins_get_the_admin_flag() {
        let mut core = Core::new("test", 0);
        core.set_admins("Undisclosedstoner710, Nightwatch");
        assert_eq!(core.admin_names(), 2);

        let (admin_id, admin) = core.join("undisclosedstoner710").unwrap();
        assert!(admin.admin);
        let (player_id, player) = core.join("regular").unwrap();
        assert!(!player.admin);

        let Some(ServerMessage::Welcome { admin, peers, .. }) = core.welcome(admin_id) else {
            panic!("welcome was not built");
        };
        assert!(admin, "the admin's welcome carries the flag");
        assert!(peers.iter().any(|p| p.id == player_id && !p.admin));
        let Some(ServerMessage::Welcome { admin, .. }) = core.welcome(player_id) else {
            panic!("welcome was not built");
        };
        assert!(!admin, "a normal player's welcome does not");
    }

    #[test]
    fn welcome_peer_list_is_bounded() {
        let mut core = Core::new("test", 0);
        let ids = add_players(&mut core, MAX_PLAYERS);
        let Some(ServerMessage::Welcome { peers, .. }) = core.welcome(ids[0]) else {
            panic!("welcome was not built");
        };
        assert_eq!(peers.len(), MAX_WELCOME_PEERS);
        assert!(peers.iter().all(|p| p.id != ids[0]));
    }

    #[test]
    fn interest_snapshot_is_bounded() {
        let mut core = Core::new("test", 0);
        let ids = add_players(&mut core, 500);
        let snap = core.snapshot_for(ids[0]).unwrap();
        assert!(snap.players.len() <= MAX_SNAPSHOT_PLAYERS);
        assert!(snap.players.iter().any(|p| p.id == ids[0]));
    }

    /// `--radius`, `--entities`, `--vehicle-radius` and `--vehicles` hold for
    /// protocol 9 too; before, only protocol 10 looked at them.
    #[test]
    fn the_view_limits_hold_for_full_snapshots() {
        let mut core = Core::new("test", 0);
        let mut ids = Vec::new();
        for i in 0..20u32 {
            let (id, _) = core.join(&format!("p{i}")).unwrap();
            // One player every 20 m: 0, 20, 40 .. 380 m away from the first.
            core.players.get_mut(&id).unwrap().position = Vec3::new(i as f32 * 20.0, 0.0, 0.0);
            ids.push(id);
        }
        let seen = |core: &Core| core.snapshot_for(ids[0]).unwrap().players.len();
        // Without flags, what it always was: 350 m, so 0..=340 m.
        assert_eq!(seen(&core), 18);
        let mut view = core.view;
        view.player_radius = 100.0;
        core.set_view(view);
        assert_eq!(seen(&core), 6);
        view.max_players = 3;
        core.set_view(view);
        let snap = core.snapshot_for(ids[0]).unwrap();
        let nearest: Vec<u64> = snap.players.iter().map(|p| p.id).collect();
        assert_eq!(nearest, ids[..3]);
        // More than one protocol 9 frame can hold is cut to what it can.
        view.max_players = 5_000;
        view.player_radius = 10_000.0;
        core.set_view(view);
        for i in 20..100 {
            core.join(&format!("p{i}")).unwrap();
        }
        assert_eq!(seen(&core), MAX_SNAPSHOT_PLAYERS);
    }

    #[test]
    fn stale_player_input_is_ignored() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("V").unwrap();
        let mut input = PlayerInput {
            seq: 2,
            position: Vec3::new(1.0, 0.0, 0.0),
            velocity: Vec3::new(0.0, 0.0, 0.0),
            yaw: 0.0,
            pitch: 0.0,
            health: 100.0,
            armor: 0.0,
            weapon: 1,
            flags: 1,
            vehicle_id: 0,
            seat: 0,
            character_hash: 0,
            model: 0x6B13B6B43F959856,
        };
        assert!(core.apply_player_input(id, input.clone()));
        input.seq = 1;
        input.position = Vec3::new(99.0, 0.0, 0.0);
        assert!(!core.apply_player_input(id, input));
        assert_eq!(core.snapshot_for(id).unwrap().players[0].position.x, 1.0);
    }

    #[test]
    fn vehicle_doors_and_honk_are_stateful() {
        let mut core = Core::new("test", 0);
        let ids = add_players(&mut core, 2);
        let vehicle = core.spawn_vehicle(1234, Vec3::new(0.0, 0.0, 0.0)).unwrap();
        assert!(core.enter_vehicle(ids[0], vehicle.id, 0).is_some());
        let door = core
            .vehicle_event(
                ids[0],
                ClientEvent::Door {
                    vehicle_id: vehicle.id,
                    doors: 0b0101,
                },
            )
            .unwrap();
        assert!(matches!(door, WorldEvent::VehicleDoor { doors: 5, .. }));
        let honk = core
            .vehicle_event(
                ids[0],
                ClientEvent::Honk {
                    vehicle_id: vehicle.id,
                    honk: true,
                },
            )
            .unwrap();
        assert!(matches!(honk, WorldEvent::VehicleHonk { honk: true, .. }));
        let snap = core.snapshot_for(ids[1]).unwrap();
        let v = snap.vehicles.iter().find(|v| v.id == vehicle.id).unwrap();
        assert_eq!(v.doors, 5);
        assert!(v.honk);
    }

    #[test]
    fn a_distant_vehicle_cannot_be_entered_remotely() {
        let mut core = Core::new("test", 0);
        let ids = add_players(&mut core, 1);
        let vehicle = core
            .spawn_vehicle(1234, Vec3::new(100.0, 0.0, 0.0))
            .unwrap();
        assert!(core.enter_vehicle(ids[0], vehicle.id, 0).is_none());
        assert_eq!(core.players_view()[0].vehicle_id, 0);
    }

    #[test]
    fn economy_rejects_overdraft() {
        let mut core = Core::new("test", 100);
        let ids = add_players(&mut core, 2);
        assert!(core.economy_transfer(ids[0], ids[1], 50));
        assert!(!core.economy_transfer(ids[0], ids[1], 500));
        assert_eq!(
            core.players_view()
                .iter()
                .find(|p| p.id == ids[1])
                .unwrap()
                .balance,
            150
        );
    }

    #[test]
    fn ban_blocks_rejoin_by_name() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Trouble").unwrap();
        assert!(core.admin_ban(id));
        assert_eq!(core.join("trouble"), Err(JoinError::Banned));
        let kicks = core.take_kicks();
        assert_eq!(kicks.len(), 1);
        assert!(kicks[0].1.contains("banned"));
    }

    #[test]
    fn an_online_name_cannot_be_impersonated() {
        let mut core = Core::new("test", 0);
        core.join("Unique").unwrap();
        assert_eq!(core.join("unique"), Err(JoinError::NameTaken));
    }

    fn test_input(seq: u32, x: f32, y: f32, z: f32) -> PlayerInput {
        PlayerInput {
            seq,
            position: Vec3::new(x, y, z),
            velocity: Vec3::new(0.0, 0.0, 0.0),
            yaw: 0.0,
            pitch: 0.0,
            health: 100.0,
            armor: 0.0,
            weapon: 1,
            flags: 1,
            vehicle_id: 0,
            seat: 0,
            character_hash: 7,
            model: 0x6B13B6B43F959856,
        }
    }

    #[test]
    fn landing_placeholder_does_not_block_the_world_spawn() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Spawner").unwrap();
        assert!(core.apply_player_input_at(id, test_input(1, 0.0, 0.0, 1.0), 1_000));
        assert!(core.apply_player_input_at(id, test_input(2, -2337.4, -5538.0, 2.9), 1_100));
        assert_eq!(
            core.snapshot_for(id).unwrap().players[0].position.x,
            -2337.4
        );
        assert_eq!(core.stats().rejected_movement, 0);
    }

    #[test]
    fn voice_targets_use_proximity() {
        let mut core = Core::new("test", 0);
        let (alice, _) = core.join("Alice").unwrap();
        let (bob, _) = core.join("Bob").unwrap();
        let (carol, _) = core.join("Carol").unwrap();
        assert!(core.apply_player_input_at(alice, test_input(1, 0.0, 0.0, 0.0), 1_000));
        assert!(core.apply_player_input_at(bob, test_input(1, 10.0, 0.0, 0.0), 1_000));
        assert!(core.apply_player_input_at(carol, test_input(1, 200.0, 0.0, 0.0), 1_000));
        let targets = core.voice_targets(alice, 60.0);
        assert!(targets.contains(&bob));
        assert!(!targets.contains(&carol));
        assert!(!targets.contains(&alice));
        assert!(core.voice_targets(carol, 60.0).is_empty());
        assert!(core.voice_targets(alice, 0.0).is_empty());
        assert!(core.voice_targets(alice, -10.0).is_empty());
    }

    #[test]
    fn teleport_between_packets_is_rejected() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Runner").unwrap();
        assert!(core.apply_player_input_at(id, test_input(1, 0.0, 0.0, 0.0), 1_000));
        assert!(!core.apply_player_input_at(id, test_input(2, 500.0, 0.0, 0.0), 1_100));
        assert_eq!(core.stats().rejected_movement, 1);
        assert_eq!(core.snapshot_for(id).unwrap().players[0].position.x, 0.0);
    }

    #[test]
    fn forged_vehicle_flags_do_not_unlock_vehicle_speed() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Runner").unwrap();
        assert!(core.apply_player_input_at(id, test_input(1, 0.0, 0.0, 0.0), 1_000));
        let mut forged = test_input(2, 50.0, 0.0, 0.0);
        forged.flags = 32;
        forged.vehicle_id = 999;
        assert!(!core.apply_player_input_at(id, forged, 2_000));
        assert_eq!(core.stats().rejected_movement, 1);
    }

    #[test]
    fn anti_cheat_pitch_violations_kick() {
        let mut core = Core::new("test", 0);
        core.set_ac(3, 60_000);
        let (id, _) = core.join("Cheater").unwrap();
        assert!(core.apply_player_input_at(id, test_input(1, 0.0, 0.0, 0.0), 1_000));
        for seq in 2..=4 {
            let mut bad = test_input(seq, 0.0, 0.0, 0.0);
            bad.pitch = 200.0;
            assert!(!core.apply_player_input_at(id, bad, 1_000 + u64::from(seq) * 50));
        }
        assert_eq!(core.stats().rejected_pitch, 3);
        assert_eq!(core.stats().kicked, 1);
        assert_eq!(core.take_disconnects(), vec![id]);
        let kicks = core.take_kicks();
        assert_eq!(kicks.len(), 1);
        assert_eq!(kicks[0].0, id);
        assert!(kicks[0].1.contains("anti-cheat"));
    }

    #[test]
    fn anti_cheat_teleport_spam_kicks() {
        let mut core = Core::new("test", 0);
        core.set_ac(5, 60_000);
        let (id, _) = core.join("Teleporter").unwrap();
        let mut t = 1_000;
        assert!(core.apply_player_input_at(id, test_input(1, 0.0, 0.0, 0.0), t));
        let mut seq = 1;
        for jump in 0..5 {
            let x = 1_000.0 * (jump + 1) as f32;
            t += 1_000;
            seq += 1;
            assert!(!core.apply_player_input_at(id, test_input(seq, x, 0.0, 0.0), t));
            // The first jump is held; five consistent reports re-anchor.
            for _ in 0..6 {
                t += 150;
                seq += 1;
                core.apply_player_input_at(id, test_input(seq, x, 0.0, 0.0), t);
            }
        }
        assert_eq!(core.stats().rejected_teleport, 5);
        assert_eq!(core.stats().kicked, 1);
        let kicks = core.take_kicks();
        assert_eq!(kicks.len(), 1);
        assert_eq!(kicks[0].0, id);
        assert!(kicks[0].1.contains("teleport"));
    }

    #[test]
    fn anti_cheat_rate_limit_rejects_a_burst() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Spammer").unwrap();
        for seq in 1..=MAX_INPUTS_PER_SECOND {
            assert!(core.apply_player_input_at(id, test_input(seq, 0.0, 0.0, 0.0), 1_000));
        }
        assert!(!core.apply_player_input_at(
            id,
            test_input(MAX_INPUTS_PER_SECOND + 1, 0.0, 0.0, 0.0),
            1_000
        ));
        assert_eq!(core.stats().rejected_rate, 1);
    }

    #[test]
    fn anti_cheat_velocity_is_clamped() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Rocket").unwrap();
        let mut fast = test_input(1, 0.0, 0.0, 0.0);
        fast.velocity = Vec3::new(5_000.0, 0.0, 500.0);
        assert!(core.apply_player_input_at(id, fast, 1_000));
        assert_eq!(core.stats().rejected_velocity, 1);
        let velocity = core.snapshot_for(id).unwrap().players[0].velocity;
        assert!(velocity.x <= MAX_FOOT_SPEED);
        assert!(velocity.z <= MAX_FOOT_VERTICAL_SPEED);
    }

    #[test]
    fn companion_chat_is_shared_and_capped() {
        let mut core = Core::new("test", 0);
        let entry = core
            .companion_chat_post("Companion", "  hello  ")
            .expect("valid companion chat");
        assert_eq!(entry.text, "hello");
        assert!(!entry.from_game);
        assert_eq!(core.companion_chat_since(0).len(), 1);
        let events = core.take_events();
        assert!(matches!(
            events.as_slice(),
            [WorldEvent::Chat { from: 0, name, text }]
                if name == "Companion" && text == "hello"
        ));
        for i in 0..(MAX_COMPANION_CHAT + 5) {
            assert!(core
                .companion_chat_post("Companion", &format!("message {i}"))
                .is_some());
        }
        assert_eq!(core.companion_chat.len(), MAX_COMPANION_CHAT);
        assert_eq!(core.companion_chat_since(0).len(), COMPANION_CHAT_INITIAL);
    }

    #[test]
    fn chat_is_rate_limited() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Chatty").unwrap();
        for i in 0..MAX_CHAT_PER_WINDOW {
            assert!(core
                .vehicle_event_at(
                    id,
                    ClientEvent::Chat {
                        text: format!("hello {i}")
                    },
                    1_000
                )
                .is_some());
        }
        assert!(core
            .vehicle_event_at(
                id,
                ClientEvent::Chat {
                    text: "too fast".into()
                },
                1_000
            )
            .is_none());
        assert_eq!(core.stats().rejected_chat, 1);
        assert!(core
            .vehicle_event_at(
                id,
                ClientEvent::Chat {
                    text: "later".into()
                },
                2_001
            )
            .is_some());
        let mirrored = core.companion_chat_since(0);
        assert!(mirrored
            .iter()
            .any(|entry| entry.from_game && entry.name == "Chatty" && entry.text == "later"));
    }

    #[test]
    fn progression_and_balance_survive_a_restart() {
        let path = std::env::temp_dir().join(format!(
            "pnet-progression-test-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let mut core = Core::new("test", 100);
        core.load_progression(&path).unwrap();
        let (id, _) = core.join("Persistent").unwrap();
        let mut seq = 1;
        for step in 1..=60 {
            assert!(core.apply_player_input_at(
                id,
                test_input(seq, step as f32 * 0.5, 0.0, 0.0),
                1_000 + u64::from(seq) * 200
            ));
            seq += 1;
        }
        let before = core.snapshot_for(id).unwrap().players[0].xp;
        assert!(before > 0);
        core.save_progression().unwrap();
        let mut restarted = Core::new("test", 0);
        restarted.load_progression(&path).unwrap();
        let (_, profile) = restarted.join("Persistent").unwrap();
        assert_eq!(profile.xp, before);
        assert_eq!(profile.level, level_for_xp(before));
        assert_eq!(profile.balance, 100);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn world_clock_advances_at_thirty_x_and_wraps() {
        let mut core = Core::new("test", 0);
        core.advance_world(1_000);
        core.advance_world(2_000);
        assert_eq!(core.world_snapshot().clock_seconds, 12 * 3600 + 30);
        assert!(core.set_world_time(23, 59));
        core.advance_world(3_000);
        core.advance_world(4_000);
        let world = core.world_snapshot();
        assert_eq!(world.clock_seconds, 0);
        assert_eq!(world.day, 1);
    }

    #[test]
    fn manual_weather_holds_for_its_hour_then_resumes_schedule() {
        let mut core = Core::new("test", 0);
        core.advance_world(1_000);
        assert!(core.set_world_weather(5));
        let revision = core.world_snapshot().revision;
        core.advance_world(2_000);
        assert_eq!(core.world_snapshot().weather, 5);
        assert!(core.world_snapshot().revision >= revision);
        assert!(core.set_world_time(12, 59));
        core.advance_world(3_000);
        core.advance_world(4_000);
        let world = core.world_snapshot();
        assert_eq!(world.clock_seconds, 13 * 3600);
        assert_eq!(world.weather, weather_for_block(0, 13));
    }

    #[test]
    fn setting_time_clears_weather_override_to_the_new_hour() {
        let mut core = Core::new("test", 0);
        assert!(core.set_world_weather(5));
        assert!(core.set_world_time(18, 30));
        let world = core.world_snapshot();
        assert_eq!(world.weather, weather_for_block(0, 18));
    }

    #[test]
    fn world_snapshot_is_identical_for_every_player() {
        let mut core = Core::new("test", 0);
        let (a, _) = core.join("Alpha").unwrap();
        let (b, _) = core.join("Beta").unwrap();
        assert_eq!(
            core.snapshot_for(a).unwrap().world,
            core.snapshot_for(b).unwrap().world
        );
    }
    // ---- Vehicle and movement regression tests (protocol 5) ----

    fn vehicle_input(
        seq: u32,
        vehicle_id: u64,
        x: f32,
        y: f32,
        z: f32,
        speed: f32,
    ) -> VehicleInput {
        VehicleInput {
            seq,
            vehicle_id,
            position: Vec3::new(x, y, z),
            rotation: Quat::IDENTITY,
            velocity: Vec3::new(0.0, speed, 0.0),
            health: 1000.0,
            doors: 0,
            honk: false,
            engine: true,
            flags: 0,
        }
    }

    fn claim(core: &mut Core, id: u64, token: u32, x: f32, y: f32, seat: u8, at: u64) -> u64 {
        let outcome = core.client_event_at(
            id,
            ClientEvent::ClaimVehicle {
                claim: token,
                model: 0x65A4_6D35_B8A9_CFAD,
                position: Vec3::new(x, y, 0.0),
                rotation: Quat::IDENTITY,
                seat,
                npc: 0,
            },
            at,
        );
        outcome
            .reply
            .iter()
            .find_map(|event| match event {
                WorldEvent::VehicleClaimed {
                    vehicle_id, claim, ..
                } if *claim == token => Some(*vehicle_id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("claim refused: {:?}", outcome.reply))
    }

    /// The bug: a player driving an ambient car at highway speed was frozen by
    /// the on-foot envelope and the client then teleported them out of the car.
    #[test]
    fn driving_a_claimed_vehicle_fast_is_accepted_every_packet() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Driver").unwrap();
        assert!(core.apply_player_input_at(id, test_input(1, 0.0, 0.0, 0.0), 1_000));
        let vehicle = claim(&mut core, id, 7, 1.0, 0.0, 0, 1_050);
        let mut seq = 1;
        // 30 Hz, accelerating to 95 m/s (342 km/h) over ~20 seconds.
        let mut y = 0.0f32;
        let mut t = 1_050u64;
        for step in 0..600 {
            let speed = (step as f32 * 0.16).min(95.0);
            y += speed / 30.0;
            t += 33;
            seq += 1;
            assert!(
                core.apply_player_input_at(id, test_input(seq, 1.0, y, 0.0), t),
                "player packet {step} refused at {speed} m/s"
            );
            assert!(
                core.apply_vehicle_input_at(id, vehicle_input(seq, vehicle, 1.0, y, 0.0, speed), t),
                "vehicle packet {step} refused"
            );
        }
        assert_eq!(core.stats().rejected_movement, 0);
        assert_eq!(core.stats().rejected_vehicle, 0);
        let snap = core.snapshot_for(id).unwrap();
        assert!((snap.players[0].position.y - y).abs() < 0.01);
        assert_eq!(snap.players[0].vehicle_id, vehicle);
    }

    /// A streaming hitch at speed used to cause a permanent freeze because the
    /// window was capped at one second and refused packets never re-anchored.
    #[test]
    fn a_two_second_hitch_at_speed_does_not_freeze_the_driver() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Hitch").unwrap();
        assert!(core.apply_player_input_at(id, test_input(1, 0.0, 0.0, 0.0), 1_000));
        let vehicle = claim(&mut core, id, 1, 0.0, 1.0, 0, 1_010);
        assert!(core.apply_player_input_at(id, test_input(2, 0.0, 2.0, 0.0), 1_040));
        // 2.2 s with no packets at 70 m/s: 154 m between two packets.
        assert!(core.apply_player_input_at(id, test_input(3, 0.0, 156.0, 0.0), 3_240));
        assert!(core.apply_vehicle_input_at(
            id,
            vehicle_input(3, vehicle, 0.0, 156.0, 0.0, 70.0),
            3_240
        ));
        assert_eq!(core.stats().rejected_movement, 0);
    }

    #[test]
    fn bunched_packets_at_speed_are_not_refused() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Burst").unwrap();
        assert!(core.apply_player_input_at(id, test_input(1, 0.0, 0.0, 0.0), 1_000));
        let _vehicle = claim(&mut core, id, 1, 0.0, 0.0, 0, 1_000);
        // Five packets of 100 m/s motion all arrive in the same server poll.
        let mut seq = 1;
        for step in 1..=5 {
            seq += 1;
            assert!(core.apply_player_input_at(
                id,
                test_input(seq, 0.0, step as f32 * 3.3, 0.0),
                1_200
            ));
        }
        assert_eq!(core.stats().rejected_movement, 0);
    }

    /// A respawn or story teleport is refused at first, then re-anchors once
    /// the client keeps reporting a consistent new track.
    #[test]
    fn a_consistent_warp_reanchors_instead_of_freezing() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Respawn").unwrap();
        assert!(core.apply_player_input_at(id, test_input(1, 0.0, 0.0, 0.0), 1_000));
        let mut seq = 1;
        let mut t = 1_000;
        let mut accepted_at = None;
        for step in 0..40 {
            seq += 1;
            t += 50;
            let x = 2_000.0 + step as f32 * 0.07;
            if core.apply_player_input_at(id, test_input(seq, x, 0.0, 0.0), t) {
                accepted_at = Some(t);
                break;
            }
        }
        let accepted_at = accepted_at.expect("a consistent warp never re-anchored");
        assert!(accepted_at - 1_000 >= RESYNC_MIN_MS);
        assert!(
            accepted_at - 1_000 <= 1_500,
            "re-anchor took {} ms",
            accepted_at - 1_000
        );
        assert_eq!(core.stats().resynced_movement, 1);
        assert!(core.snapshot_for(id).unwrap().players[0].position.x >= 2_000.0);
        // Ordinary movement continues from the new anchor.
        seq += 1;
        assert!(core.apply_player_input_at(
            id,
            test_input(seq, 2_001.0, 0.0, 0.0),
            accepted_at + 50
        ));
    }

    #[test]
    fn a_single_teleport_spike_is_still_refused() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Spike").unwrap();
        assert!(core.apply_player_input_at(id, test_input(1, 0.0, 0.0, 0.0), 1_000));
        assert!(!core.apply_player_input_at(id, test_input(2, 900.0, 0.0, 0.0), 1_050));
        assert!(core.apply_player_input_at(id, test_input(3, 1.0, 0.0, 0.0), 1_100));
        // Alternating junk never builds a consistent track.
        let mut seq = 3;
        for step in 0..30 {
            seq += 1;
            let x = if step % 2 == 0 { 5_000.0 } else { -5_000.0 };
            assert!(!core.apply_player_input_at(
                id,
                test_input(seq, x, 0.0, 0.0),
                1_150 + step * 50
            ));
        }
        assert_eq!(core.stats().resynced_movement, 0);
    }

    #[test]
    fn falling_from_a_roof_is_not_a_teleport() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Faller").unwrap();
        assert!(core.apply_player_input_at(id, test_input(1, 0.0, 0.0, 80.0), 1_000));
        let mut z = 80.0f32;
        let mut v = 0.0f32;
        let mut seq = 1;
        for step in 0..60 {
            v = (v + 9.8 / 30.0).min(55.0);
            z = (z - v / 30.0).max(0.0);
            seq += 1;
            assert!(core.apply_player_input_at(
                id,
                test_input(seq, 0.0, 0.0, z),
                1_000 + 33 * (step + 1)
            ));
        }
        assert_eq!(core.stats().rejected_movement, 0);
    }

    #[test]
    fn passengers_take_distinct_seats_and_a_taken_seat_is_refused_with_a_reason() {
        let mut core = Core::new("test", 0);
        let (driver, _) = core.join("Driver").unwrap();
        let (bob, _) = core.join("Bob").unwrap();
        let (carol, _) = core.join("Carol").unwrap();
        for (seq, (id, x)) in [(driver, 0.0), (bob, 2.0), (carol, 3.0)]
            .into_iter()
            .enumerate()
        {
            assert!(core.apply_player_input_at(id, test_input(seq as u32 + 1, x, 0.0, 0.0), 1_000));
        }
        let vehicle = claim(&mut core, driver, 3, 0.5, 0.0, 0, 1_100);
        let ok = core.client_event_at(
            bob,
            ClientEvent::EnterVehicle {
                vehicle_id: vehicle,
                seat: 1,
            },
            1_200,
        );
        assert!(ok.reply.is_empty());
        assert!(matches!(
            ok.broadcast.last(),
            Some(WorldEvent::VehicleEntered { seat: 1, .. })
        ));
        let refused = core.client_event_at(
            carol,
            ClientEvent::EnterVehicle {
                vehicle_id: vehicle,
                seat: 1,
            },
            1_250,
        );
        assert!(refused.broadcast.is_empty());
        match refused.reply.first() {
            Some(WorldEvent::VehicleEnterRejected {
                reason, seat: 1, ..
            }) => assert!(reason.contains("Bob"), "{reason}"),
            other => panic!("expected a rejection, got {other:?}"),
        }
        let ok = core.client_event_at(
            carol,
            ClientEvent::EnterVehicle {
                vehicle_id: vehicle,
                seat: 2,
            },
            1_300,
        );
        assert!(ok.reply.is_empty());
        let snap = core.snapshot_for(carol).unwrap();
        let v = snap.vehicles.iter().find(|v| v.id == vehicle).unwrap();
        assert_eq!(v.driver, driver);
        let mut seats: Vec<(u8, u64)> = v.occupants.iter().map(|o| (o.seat, o.player)).collect();
        seats.sort();
        assert_eq!(seats, vec![(0, driver), (1, bob), (2, carol)]);
        assert_eq!(snap.players.iter().find(|p| p.id == bob).unwrap().seat, 1);
        assert_eq!(v.model, 0x65A4_6D35_B8A9_CFAD);
        // A passenger cannot drive the vehicle.
        assert!(!core.apply_vehicle_input_at(
            bob,
            vehicle_input(9, vehicle, 0.0, 5.0, 0.0, 1.0),
            1_400
        ));
    }

    #[test]
    fn sixteen_seats_bus_and_seat_17_is_refused() {
        let mut core = Core::new("test", 0);
        let mut ids = Vec::new();
        for i in 0..17 {
            let (id, _) = core.join(&format!("rider{i}")).unwrap();
            assert!(core.apply_player_input_at(id, test_input(1, i as f32 * 0.3, 0.0, 0.0), 1_000));
            ids.push(id);
        }
        let bus = claim(&mut core, ids[0], 1, 1.0, 0.0, 0, 1_100);
        for seat in 1..MAX_VEHICLE_SEATS {
            let outcome = core.client_event_at(
                ids[seat],
                ClientEvent::EnterVehicle {
                    vehicle_id: bus,
                    seat: seat as u8,
                },
                1_200,
            );
            assert!(outcome.reply.is_empty(), "seat {seat}: {:?}", outcome.reply);
        }
        let outcome = core.client_event_at(
            ids[16],
            ClientEvent::EnterVehicle {
                vehicle_id: bus,
                seat: 16,
            },
            1_300,
        );
        assert!(matches!(
            outcome.reply.first(),
            Some(WorldEvent::VehicleEnterRejected { .. })
        ));
    }

    #[test]
    fn the_horn_stops_when_the_driver_exits_or_disconnects() {
        for disconnect in [false, true] {
            let mut core = Core::new("test", 0);
            let (driver, _) = core.join("Driver").unwrap();
            assert!(core.apply_player_input_at(driver, test_input(1, 0.0, 0.0, 0.0), 1_000));
            let car = claim(&mut core, driver, 1, 1.0, 0.0, 0, 1_000);
            let mut input = vehicle_input(1, car, 1.0, 0.0, 0.0, 0.0);
            input.honk = true;
            input.doors = 0b0101;
            assert!(core.apply_vehicle_input_at(driver, input, 1_100));
            let state = |core: &Core| {
                core.vehicle_snapshots()
                    .into_iter()
                    .find(|v| v.id == car)
                    .unwrap()
            };
            assert!(state(&core).honk);
            if disconnect {
                core.leave(driver);
            } else {
                core.exit_vehicle_at(driver, 1_200);
            }
            let parked = state(&core);
            assert!(
                !parked.honk,
                "horn still on after the driver left (disconnect={disconnect})"
            );
            assert_eq!(parked.doors, 0b0101, "doors keep their last state");
            assert_eq!(parked.driver, 0);
        }
    }

    #[test]
    fn a_passenger_can_board_a_moving_vehicle_using_its_predicted_position() {
        let mut core = Core::new("test", 0);
        let (driver, _) = core.join("Driver").unwrap();
        let (bob, _) = core.join("Bob").unwrap();
        assert!(core.apply_player_input_at(driver, test_input(1, 0.0, 0.0, 0.0), 1_000));
        let vehicle = claim(&mut core, driver, 1, 0.0, 0.0, 0, 1_000);
        assert!(core.apply_vehicle_input_at(
            driver,
            vehicle_input(1, vehicle, 0.0, 0.0, 0.0, 10.0),
            1_000
        ));
        // Bob is where the car will be 0.8 s later.
        assert!(core.apply_player_input_at(bob, test_input(1, 0.0, 8.0, 0.0), 1_800));
        let outcome = core.client_event_at(
            bob,
            ClientEvent::EnterVehicle {
                vehicle_id: vehicle,
                seat: 1,
            },
            1_800,
        );
        assert!(outcome.reply.is_empty(), "{:?}", outcome.reply);
    }

    #[test]
    fn a_repeated_claim_is_idempotent_and_claims_are_capped_per_player() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Collector").unwrap();
        assert!(core.apply_player_input_at(id, test_input(1, 0.0, 0.0, 0.0), 1_000));
        let first = claim(&mut core, id, 42, 1.0, 0.0, 0, 1_000);
        let again = claim(&mut core, id, 42, 1.0, 0.0, 0, 1_050);
        assert_eq!(first, again);
        assert_eq!(core.vehicle_count(), 1);
        for token in 100..110 {
            let _ = claim(&mut core, id, token, 1.0, 0.0, 0, 1_100 + token as u64);
        }
        assert!(core.vehicle_count_owned_by(id) <= MAX_CLAIMED_PER_PLAYER);
    }

    #[test]
    fn a_far_claim_is_refused() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Faraway").unwrap();
        assert!(core.apply_player_input_at(id, test_input(1, 0.0, 0.0, 0.0), 1_000));
        let outcome = core.client_event_at(
            id,
            ClientEvent::ClaimVehicle {
                claim: 1,
                model: 5,
                position: Vec3::new(500.0, 0.0, 0.0),
                rotation: Quat::IDENTITY,
                seat: 0,
                npc: 0,
            },
            1_100,
        );
        assert!(matches!(
            outcome.reply.first(),
            Some(WorldEvent::VehicleEnterRejected { .. })
        ));
        assert_eq!(core.vehicle_count(), 0);
    }

    #[test]
    fn empty_vehicles_of_a_departed_claimer_are_despawned_and_announced() {
        let mut core = Core::new("test", 0);
        core.set_vehicle_orphan_ms(2_000);
        let (id, _) = core.join("Leaver").unwrap();
        let (stayer, _) = core.join("Stayer").unwrap();
        assert!(core.apply_player_input_at(id, test_input(1, 0.0, 0.0, 0.0), 1_000));
        assert!(core.apply_player_input_at(stayer, test_input(1, 1.0, 0.0, 0.0), 1_000));
        let vehicle = claim(&mut core, id, 1, 0.0, 0.0, 0, 1_000);
        let mod_vehicle = core.spawn_vehicle(77, Vec3::new(3.0, 0.0, 0.0)).unwrap().id;
        assert!(core.exit_vehicle_at(id, 1_500).is_some());
        core.leave(id);
        core.sweep_vehicles(2_000);
        assert_eq!(core.vehicle_count(), 2, "grace period not respected");
        core.sweep_vehicles(4_000);
        assert_eq!(core.vehicle_count(), 1);
        assert!(core.take_events().iter().any(
            |e| matches!(e, WorldEvent::VehicleRemoved { vehicle_id } if *vehicle_id == vehicle)
        ));
        assert!(core.vehicle_snapshots().iter().any(|v| v.id == mod_vehicle));
    }

    #[test]
    fn a_passenger_never_loses_its_vehicle_or_driver_from_the_snapshot() {
        let mut core = Core::new("test", 0);
        let (driver, _) = core.join("Driver").unwrap();
        let (bob, _) = core.join("Bob").unwrap();
        assert!(core.apply_player_input_at(driver, test_input(1, 0.0, 0.0, 0.0), 1_000));
        assert!(core.apply_player_input_at(bob, test_input(1, 1.0, 0.0, 0.0), 1_000));
        let vehicle = claim(&mut core, driver, 1, 0.0, 0.0, 0, 1_000);
        assert!(core
            .client_event_at(
                bob,
                ClientEvent::EnterVehicle {
                    vehicle_id: vehicle,
                    seat: 1
                },
                1_000
            )
            .reply
            .is_empty());
        // Fill the area with 70 closer strangers than the driver would be.
        for i in 0..70 {
            let (id, _) = core.join(&format!("crowd{i}")).unwrap();
            assert!(core.apply_player_input_at(id, test_input(1, 1.0, 0.1 * i as f32, 0.0), 1_000));
        }
        let snap = core.snapshot_for(bob).unwrap();
        assert!(snap.players.iter().any(|p| p.id == driver));
        assert!(snap.vehicles.iter().any(|v| v.id == vehicle));
    }

    #[test]
    fn server_owns_the_in_vehicle_flag() {
        let mut core = Core::new("test", 0);
        let (id, _) = core.join("Flags").unwrap();
        assert!(core.apply_player_input_at(id, test_input(1, 0.0, 0.0, 0.0), 1_000));
        let mut forged = test_input(2, 0.5, 0.0, 0.0);
        forged.flags = FLAG_IN_VEHICLE | FLAG_SPRINTING;
        assert!(core.apply_player_input_at(id, forged, 1_050));
        let flags = core.snapshot_for(id).unwrap().players[0].flags;
        assert_eq!(flags & FLAG_IN_VEHICLE, 0);
        assert_ne!(flags & FLAG_SPRINTING, 0);
        let _vehicle = claim(&mut core, id, 1, 0.0, 0.0, 0, 1_100);
        let mut walking = test_input(3, 0.5, 0.0, 0.0);
        walking.flags = FLAG_ON_FOOT;
        assert!(core.apply_player_input_at(id, walking, 1_150));
        let flags = core.snapshot_for(id).unwrap().players[0].flags;
        assert_ne!(flags & FLAG_IN_VEHICLE, 0);
        assert_eq!(flags & FLAG_ON_FOOT, 0);
    }

    #[test]
    fn combat_and_stance_flags_relay_with_aim_pitch() {
        let mut core = Core::new("test", 0);
        let (actor, _) = core.join("Actor").unwrap();
        let (viewer, _) = core.join("Viewer").unwrap();
        assert!(core.apply_player_input_at(actor, test_input(1, 0.0, 0.0, 0.0), 1_000));
        assert!(core.apply_player_input_at(viewer, test_input(1, 1.0, 0.0, 0.0), 1_000));
        let wanted = FLAG_ON_FOOT
            | FLAG_AIMING
            | FLAG_SHOOTING
            | FLAG_RELOADING
            | FLAG_CROUCHING
            | FLAG_DODGING
            | FLAG_WALKING;
        let mut stance = test_input(2, 0.0, 0.0, 0.0);
        stance.pitch = 0.35;
        stance.flags = wanted;
        assert!(core.apply_player_input_at(actor, stance, 1_040));
        let snap = core.snapshot_for(viewer).unwrap();
        let seen = snap.players.iter().find(|p| p.id == actor).unwrap();
        assert_eq!(seen.flags & wanted, wanted);
        assert!((seen.pitch - 0.35).abs() < 1e-6);
        assert_eq!(seen.flags & FLAG_IN_VEHICLE, 0);
    }

    #[test]
    fn weapon_class_is_relayed_and_limited_to_255() {
        let mut core = Core::new("test", 0);
        let (actor, _) = core.join("Actor").unwrap();
        let (viewer, _) = core.join("Viewer").unwrap();
        assert!(core.apply_player_input_at(actor, test_input(1, 0.0, 0.0, 0.0), 1_000));
        assert!(core.apply_player_input_at(viewer, test_input(1, 1.0, 0.0, 0.0), 1_000));
        let mut rifle = test_input(2, 0.0, 0.0, 0.0);
        rifle.weapon = 3;
        rifle.flags = FLAG_ON_FOOT | FLAG_AIMING;
        assert!(core.apply_player_input_at(actor, rifle, 1_040));
        let snap = core.snapshot_for(viewer).unwrap();
        let seen = snap.players.iter().find(|p| p.id == actor).unwrap();
        assert_eq!(seen.weapon, 3);
        let mut max_id = test_input(3, 0.0, 0.0, 0.0);
        max_id.weapon = MAX_WEAPON_ID;
        assert!(core.apply_player_input_at(actor, max_id, 1_080));
        let snap = core.snapshot_for(viewer).unwrap();
        let seen = snap.players.iter().find(|p| p.id == actor).unwrap();
        assert_eq!(seen.weapon, 255);
        let mut too_big = test_input(4, 0.0, 0.0, 0.0);
        too_big.weapon = 256;
        assert!(!core.apply_player_input_at(actor, too_big, 1_120));
        assert_eq!(core.stats().rejected_weapon, 1);
        let snap = core.snapshot_for(viewer).unwrap();
        let seen = snap.players.iter().find(|p| p.id == actor).unwrap();
        assert_eq!(seen.weapon, 255);
    }

    #[test]
    fn model_keys_parse_from_hex_and_decimal() {
        assert_eq!(
            parse_model_key("65a46d35b8a9cfad"),
            Some(0x65A4_6D35_B8A9_CFAD)
        );
        assert_eq!(
            parse_model_key("0x65A46D35B8A9CFAD"),
            Some(0x65A4_6D35_B8A9_CFAD)
        );
        assert_eq!(parse_model_key("1234"), Some(1234));
        assert_eq!(parse_model_key("0"), None);
        assert_eq!(parse_model_key("zz"), None);
    }

    fn test_identity(account_id: u64) -> Identity {
        Identity {
            account_id,
            username: format!("user{account_id}"),
            display_name: format!("User {account_id}"),
        }
    }

    #[test]
    fn account_join_uses_the_memory_character_and_reserves_names() {
        let mut core = Core::new("test", 7);
        core.enable_test_accounts();
        let alice = test_identity(1);
        let bob = test_identity(2);
        let (alice_id, alice_profile) = core.join_account("Alice One", Some(&alice)).unwrap();
        assert_eq!(alice_profile.name, "Alice One");
        assert_eq!(alice_profile.balance, 7);
        core.leave(alice_id);

        // A different Hello name still loads Alice's own character.
        let (alice_id, alice_profile) = core.join_account("Somebody Else", Some(&alice)).unwrap();
        assert_eq!(alice_profile.name, "Alice One");

        // Bob cannot take the name or the row.
        assert!(matches!(
            core.join_account("Alice One", Some(&bob)),
            Err(JoinError::NameTaken)
        ));
        core.leave(alice_id);
        let (bob_id, bob_profile) = core.join_account("Bob One", Some(&bob)).unwrap();
        assert_eq!(bob_profile.name, "Bob One");
        core.leave(bob_id);

        // Accounts are mandatory when the store is enabled.
        assert!(matches!(
            core.join_account("Nobody", None),
            Err(JoinError::AuthRequired)
        ));
    }

    #[test]
    fn legacy_character_row_reserves_its_name() {
        let mut core = Core::new("test", 0);
        core.set_test_characters(vec![CharacterRow {
            id: 9,
            account_id: None,
            name: "Legacy".into(),
            xp: 10,
            level: 1,
            balance: 0,
            character_hash: 0,
            model: 0,
            position: Vec3::new(0.0, 0.0, 0.0),
            health: 100.0,
            armor: 0.0,
            last_seen_ms: 1,
        }]);
        let alice = test_identity(3);
        assert!(matches!(
            core.join_account("Legacy", Some(&alice)),
            Err(JoinError::LegacyNameReserved)
        ));
        let legacy_message = JoinError::LegacyNameReserved.to_string();
        assert_eq!(legacy_message, "old character holds this name; ask an admin to link it");
        assert!(legacy_message.len() <= 58);
        assert!(core.join_account("Free Name", Some(&alice)).is_ok());
    }
}
