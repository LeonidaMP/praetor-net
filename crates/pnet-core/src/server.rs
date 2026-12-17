//! High-scale authoritative server loop.
//!
//! One packet thread, worker pools for ML-KEM handshakes and join-token
//! checks, and one 20 Hz snapshot pass. Nodes shard by UDP port or source
//! address (SO_REUSEPORT on Linux); a single shard carries 8,192 sessions.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::PathBuf;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use crate::game_backend::{AppFrame, GameBackend};
use crate::inbox::Inbox;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::Serialize;
use socket2::SockRef;

use crate::client::Protocol;
use crate::crypto::{self, ServerHandshake};
use crate::packet::{
    Header, HDR, MAX_DATAGRAM, TYPE_DATA, TYPE_PATH_CHALLENGE, TYPE_PATH_RESPONSE, TYPE_REL,
    TYPE_REL_ACK,
};
use crate::proto::{self, Input, Welcome};
use crate::proto10::{self, Scratch, StateEncoder, StateFrame, StateLimits};
use crate::proto8;
use crate::session::{
    decode_rel_ack, decode_rel_sack, encode_rel_ack, encode_rel_sack, PathCandidate, RelPolicy,
    RelStats, ReliableTx, Session,
};
use crate::vehicles::EventOutcome;
use crate::world::{World, SLOT_COUNT, SLOT_MASK};

#[cfg(windows)]
mod process_cpu {
    use std::ffi::c_void;

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn GetProcessTimes(
            process: *mut c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
    }

    pub fn seconds() -> Option<f64> {
        unsafe {
            let mut creation = FileTime { low: 0, high: 0 };
            let mut exit = FileTime { low: 0, high: 0 };
            let mut kernel = FileTime { low: 0, high: 0 };
            let mut user = FileTime { low: 0, high: 0 };
            if GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            ) == 0
            {
                return None;
            }
            let kernel = ((kernel.high as u64) << 32) | kernel.low as u64;
            let user = ((user.high as u64) << 32) | user.low as u64;
            Some((kernel + user) as f64 / 10_000_000.0)
        }
    }
}

#[cfg(windows)]
fn process_cpu_seconds() -> Option<f64> {
    process_cpu::seconds()
}

/// User plus system time from `/proc/self/stat`. Linux exposes it to user space
/// in fixed 1/100 s ticks.
#[cfg(target_os = "linux")]
fn process_cpu_seconds() -> Option<f64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    // The command name may hold spaces and brackets; fields follow the last one.
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace().skip(11);
    let user: u64 = fields.next()?.parse().ok()?;
    let system: u64 = fields.next()?.parse().ok()?;
    Some((user + system) as f64 / 100.0)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn process_cpu_seconds() -> Option<f64> {
    None
}

pub const DEFAULT_PORT: u16 = 39400;
pub const SESSION_IDLE_MS: u64 = 20_000;
pub const PENDING_TTL_MS: u64 = 10_000;
const SOCKET_BUFFER: usize = 16 * 1024 * 1024;

#[derive(Clone)]
pub struct ServerConfig {
    pub bind: String,
    pub port: u16,
    pub max_sessions: usize,
    pub tick_hz: u32,
    pub snapshot_hz: u32,
    pub protocol: Protocol,
    pub radius_m: f32,
    pub max_entities: usize,
    /// Protocol-8 vehicle interest radius and per-snapshot cap.
    pub vehicle_radius_m: f32,
    pub max_vehicles: usize,
    pub snapshot_threads: usize,
    pub handshake_workers: usize,
    pub handshakes_per_ip: u32,
    pub seconds: u64,
    pub server_name: String,
    pub report: Option<PathBuf>,
    pub quiet: bool,
    /// Optional registry heartbeat. None keeps a private test server.
    pub heartbeat: Option<HeartbeatConfig>,
    /// Ed25519 join-token verification key. `None` keeps an open private test
    /// server; a public shard must set this.
    pub join_public_key: Option<[u8; crate::join::JOIN_PK_LEN]>,
    /// Offer optional snapshot compression to clients that can decode it.
    pub compress_snapshots: bool,
    /// Rekey a send direction after this many records. Lower is safer for
    /// tests; the default leaves a wide margin below 2^32.
    pub rekey_records: u32,
    /// Test-only fixed cookie secret.
    #[cfg(test)]
    cookie_secret: Option<[u8; 32]>,
    /// Test-only bound for the token verify queue.
    #[cfg(test)]
    verify_queue_cap: usize,
    /// Test-only gate: verify workers wait while this is false.
    #[cfg(test)]
    verify_queue_gate: Option<Arc<AtomicBool>>,
    /// Test-only count of inits that reached the verify decision.
    #[cfg(test)]
    verify_queue_seen: Option<Arc<AtomicUsize>>,
    /// Accept game clients that ask for the protocol 10 state wire (Hello
    /// version 10). Protocol 9 clients keep the full bincode snapshots.
    pub state_v10: bool,
    /// Protocol 10 interest limits.
    pub state_limits: StateLimits,
    /// Full authoritative game core. When set, protocol-8 messages go to it
    /// instead of the small built-in world.
    pub backend: Option<Arc<dyn GameBackend>>,
    /// Set by the process signal handler to stop the loop cleanly.
    pub shutdown: Option<Arc<AtomicBool>>,
    /// Optional sink rendered at the loopback `/metrics` endpoint.
    pub metrics: Option<Arc<crate::metrics::Metrics>>,
    /// Send prioritized snapshots (interest management, LOD, smoothing) to
    /// compact clients that declare support for them.
    pub priority_snapshots: bool,
    /// Interest and prioritization settings for prioritized snapshots.
    pub interest: crate::interest::InterestConfig,
    /// Reliable queue policy: window, class caps and deadlines.
    pub reliable: RelPolicy,
    /// Run as one shard of a multi-shard region (cells, handoff, ghosts).
    pub shard: Option<crate::shard::ShardConfig>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1".into(),
            port: DEFAULT_PORT,
            max_sessions: SLOT_COUNT,
            tick_hz: 30,
            snapshot_hz: 20,
            protocol: Protocol::Compact,
            radius_m: 80.0,
            max_entities: 24,
            vehicle_radius_m: 450.0,
            max_vehicles: 48,
            snapshot_threads: 8,
            handshake_workers: 8,
            handshakes_per_ip: 100_000,
            seconds: 0,
            server_name: "Praetor Net".into(),
            report: None,
            quiet: false,
            heartbeat: None,
            join_public_key: None,
            compress_snapshots: false,
            rekey_records: crate::packet::DEFAULT_REKEY_RECORDS,
            #[cfg(test)]
            cookie_secret: None,
            #[cfg(test)]
            verify_queue_cap: VERIFY_QUEUE_CAP,
            #[cfg(test)]
            verify_queue_gate: None,
            #[cfg(test)]
            verify_queue_seen: None,
            state_v10: true,
            state_limits: StateLimits::default(),
            backend: None,
            shutdown: None,
            metrics: None,
            priority_snapshots: false,
            interest: crate::interest::InterestConfig::default(),
            reliable: RelPolicy::default(),
            shard: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct HeartbeatConfig {
    pub master_url: String,
    pub token: String,
    /// Explicit public IP and UDP port. `None` detects the public IP at
    /// heartbeat time, refreshes it periodically, and joins it with `port`.
    pub address: Option<String>,
    /// UDP port used with the auto-detected public IP.
    pub port: u16,
    pub name: String,
    pub region: String,
    pub interval_secs: u64,
    /// Official registry header. The official shard sends this over loopback;
    /// community shards leave it empty.
    pub official_token: Option<String>,
    /// Registry version string, separate from the pnet crate version.
    pub version: String,
    /// Always "pnet" for this binary; kept explicit in the registry response.
    pub transport: String,
    /// Base64 of server.pub, so a launcher can pin this shard without a
    /// hand-copied key file.
    pub public_key: String,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct ViolationReasons {
    pub non_finite: u64,
    pub out_of_bounds: u64,
    pub invalid_slot: u64,
    pub weapon_out_of_range: u64,
    pub impossible_move: u64,
}

impl ViolationReasons {
    fn record(&mut self, reason: crate::world::InputRejection) {
        match reason {
            crate::world::InputRejection::NonFinite => self.non_finite += 1,
            crate::world::InputRejection::OutOfBounds => self.out_of_bounds += 1,
            crate::world::InputRejection::InvalidSlot => self.invalid_slot += 1,
            crate::world::InputRejection::WeaponOutOfRange => self.weapon_out_of_range += 1,
            crate::world::InputRejection::ImpossibleMove => self.impossible_move += 1,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ServerReport {
    pub protocol: String,
    pub version: String,
    pub uptime_ms: u64,
    pub sessions_peak: usize,
    pub sessions_current: usize,
    pub handshakes: u64,
    pub handshake_failures: u64,
    pub handshake_rate_limited: u64,
    pub join_rejected: u64,
    /// Token inits dropped because the bounded verify queue was full.
    pub join_verify_queue_full: u64,
    /// Stateless cookie challenges sent. These allocate no pending slot.
    pub cookies_challenged: u64,
    /// Cookie-bearing inits with a cookie that did not match address or time.
    pub cookie_failures: u64,
    /// Sessions that moved to a validated new source address.
    pub migrations: u64,
    /// Sum of key epochs across live sessions; every increment is a rekey.
    pub key_rekeys: u64,
    /// Snapshots sent as deltas, and snapshots sent compressed.
    pub delta_snapshots: u64,
    pub compressed_snapshots: u64,
    /// Delta failures reported by clients. Each forces a keyframe.
    pub snapshot_nacks: u64,
    pub packets_in: u64,
    pub packets_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub snapshots_sent: u64,
    pub inputs: u64,
    pub violations: u64,
    /// Rejected player inputs split by validation reason.
    pub violation_reasons: ViolationReasons,
    pub send_errors: u64,
    pub recv_errors: u64,
    /// Datagrams refused because the packet loop was too far behind, and the
    /// most that ever waited for it.
    pub recv_dropped: u64,
    pub recv_queue_peak: usize,
    pub reliable_sent: u64,
    pub reliable_retransmits: u64,
    pub world_players: usize,
    pub tick: u64,
    pub tick_hz: u32,
    pub snapshot_hz: u32,
    pub max_entities: usize,
    pub radius_m: f32,
    pub snapshot_passes: u64,
    pub snapshot_pass_last_ms: u64,
    pub snapshot_pass_p50_ms: f64,
    pub snapshot_pass_p95_ms: f64,
    pub snapshot_pass_max_ms: u64,
    pub loop_lag_max_ms: u64,
    /// What the packet loop did with its time over the whole run.
    pub loop_pct: LoopPercent,
    /// Process CPU over the run, percent of one core.
    pub cpu_pct_avg: f64,
    /// Protocol 10 state wire.
    pub state10: State10Report,
    pub flow_loss_pct_avg: f64,
    pub flow_rate_hz_avg: f64,
    pub flow_cwnd_bytes_avg: f64,
    pub flow_rtt_ms_avg: f64,
    pub flow_paced: u64,
    /// Prioritized snapshots sent.
    pub priority_snapshots: u64,
    /// Interest management over all sessions (live and closed).
    pub interest: crate::interest::InterestStats,
    /// Reliable queues over all sessions (live and closed).
    pub reliable: RelStats,
    /// Sessions closed because their essential reliable backlog overflowed
    /// or a reliable frame stayed unacknowledged too long.
    pub reliable_overflow_closed: u64,
    /// Reliable messages waiting or in flight right now, all sessions.
    pub reliable_queued_now: u64,
    pub reliable_in_flight_now: u64,
    /// Join-path latency and Welcome acknowledgement counters.
    pub join_calls: u64,
    pub join_us_total: u64,
    pub join_us_max: u64,
    pub welcome_sent: u64,
    pub welcome_acked: u64,
    pub welcome_ack_us_total: u64,
    pub welcome_ack_us_max: u64,
    /// Sessions closed by an essential queue overflow and by a reliable stall.
    pub reliable_queue_overflow_closed: u64,
    pub reliable_stall_closed: u64,
    /// Multi-shard counters, when this server runs as a shard.
    pub shard: Option<crate::shard::ShardStats>,
    /// `flow_paced` split: held by the loss-scaled rate, and by the window.
    pub flow_paced_rate: u64,
    pub flow_paced_window: u64,
}

/// Totals of the protocol 10 state wire since the server started.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct State10Report {
    pub sessions: u64,
    pub keyframes: u64,
    pub deltas: u64,
    /// Keyframes repeated because no ACK came in time.
    pub key_resends: u64,
    pub acks: u64,
    pub nacks: u64,
    /// Frames cut to lower caps to fit the fragment limit.
    pub shrunk: u64,
    pub key_bytes: u64,
    pub delta_bytes: u64,
    pub header_bytes: u64,
    pub player_bytes: u64,
    pub vehicle_bytes: u64,
    pub npc_bytes: u64,
    /// Time on the packet loop to copy and index the shared frame.
    pub build_us_avg: f64,
    pub build_us_max: u64,
}

impl State10Report {
    /// Add one worker's counts. ACKs, NACKs and build times are counted on the
    /// packet loop, not by workers.
    fn add(&mut self, other: &State10Report) {
        self.keyframes += other.keyframes;
        self.deltas += other.deltas;
        self.key_resends += other.key_resends;
        self.shrunk += other.shrunk;
        self.key_bytes += other.key_bytes;
        self.delta_bytes += other.delta_bytes;
        self.header_bytes += other.header_bytes;
        self.player_bytes += other.player_bytes;
        self.vehicle_bytes += other.vehicle_bytes;
        self.npc_bytes += other.npc_bytes;
    }
}

/// What the packet loop does with its time. One thread does all of it, so a
/// server at its limit shows here what to make faster: `idle` is near zero then.
#[derive(Clone, Copy, Default, Debug)]
struct LoopTime {
    /// Opening, checking and applying what the players sent, and joins.
    packets: Duration,
    /// The game rules, the scripts' results and events.
    tick: Duration,
    /// Building the state and waiting for the snapshot workers.
    snapshots: Duration,
    /// Reliable repeats, protocol 9 NPC updates, housekeeping and this status.
    other: Duration,
    idle: Duration,
}

/// The shares of `LoopTime`, in percent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct LoopPercent {
    pub packets: f64,
    pub tick: f64,
    pub snapshots: f64,
    pub other: f64,
    pub idle: f64,
}

impl LoopTime {
    fn since(&self, before: &Self) -> Self {
        Self {
            packets: self.packets.saturating_sub(before.packets),
            tick: self.tick.saturating_sub(before.tick),
            snapshots: self.snapshots.saturating_sub(before.snapshots),
            other: self.other.saturating_sub(before.other),
            idle: self.idle.saturating_sub(before.idle),
        }
    }

    fn percent(&self) -> LoopPercent {
        let total = self.packets + self.tick + self.snapshots + self.other + self.idle;
        let share = |part: Duration| {
            let percent = part.as_secs_f64() * 100.0 / total.as_secs_f64().max(1e-9);
            (percent * 10.0).round() / 10.0
        };
        LoopPercent {
            packets: share(self.packets),
            tick: share(self.tick),
            snapshots: share(self.snapshots),
            other: share(self.other),
            idle: share(self.idle),
        }
    }
}

struct LoopClock(Instant);

impl LoopClock {
    /// Books the time since the last lap.
    fn lap(&mut self, part: &mut Duration) {
        let now = Instant::now();
        *part += now - self.0;
        self.0 = now;
    }
}

/// Snapshot pass durations in 0.1 ms buckets; the last bucket holds the rest.
struct PassHistogram {
    buckets: Vec<u64>,
    count: u64,
}

impl PassHistogram {
    const BUCKETS: usize = 5_000;

    fn new() -> Self {
        Self {
            buckets: vec![0; Self::BUCKETS],
            count: 0,
        }
    }

    fn record(&mut self, elapsed: Duration) {
        let bucket = (elapsed.as_micros() / 100) as usize;
        self.buckets[bucket.min(Self::BUCKETS - 1)] += 1;
        self.count += 1;
    }

    /// Upper edge of the bucket that holds this percentile, in milliseconds.
    fn percentile_ms(&self, percent: u64) -> f64 {
        if self.count == 0 {
            return 0.0;
        }
        let rank = (self.count * percent).div_ceil(100).max(1);
        let mut seen = 0;
        let bucket = self.buckets.iter().position(|count| {
            seen += count;
            seen >= rank
        });
        (bucket.unwrap_or(Self::BUCKETS - 1) + 1) as f64 / 10.0
    }
}

/// What one snapshot worker did in one pass.
#[derive(Clone, Copy, Default)]
struct PassStats {
    sent: u64,
    bytes: u64,
    errors: u64,
    deltas: u64,
    compressed: u64,
    prioritized: u64,
    state10: State10Report,
}

impl PassStats {
    fn add(&mut self, other: &PassStats) {
        self.sent += other.sent;
        self.bytes += other.bytes;
        self.errors += other.errors;
        self.deltas += other.deltas;
        self.compressed += other.compressed;
        self.prioritized += other.prioritized;
        self.state10.add(&other.state10);
    }
}

struct Pending {
    slot: u32,
    conn: u32,
    accept: Option<Vec<u8>>,
    handshake: Option<ServerHandshake>,
    created_ms: u64,
    bad_confirms: u8,
}

struct Job {
    addr: SocketAddr,
    slot: u32,
    conn: u32,
    init: Vec<u8>,
}

struct JobResult {
    addr: SocketAddr,
    slot: u32,
    conn: u32,
    handshake: Option<ServerHandshake>,
}

/// A token-bearing init waiting for Ed25519 verification off the packet thread.
struct VerifyJob {
    addr: SocketAddr,
    init: Vec<u8>,
}

struct VerifyResult {
    addr: SocketAddr,
    /// Present only when the token is valid, so bad inits free their buffer.
    init: Option<Vec<u8>>,
    result: std::result::Result<(), u8>,
}

/// Bound on in-flight token checks. One full 8,192-client join fits.
const VERIFY_QUEUE_CAP: usize = 8192;

#[derive(Default)]
struct Counters {
    handshakes: u64,
    handshake_failures: u64,
    rate_limited: u64,
    join_rejected: u64,
    verify_queue_full: u64,
    cookies_challenged: u64,
    cookie_failures: u64,
    migrations: u64,
    delta_snapshots: u64,
    compressed_snapshots: u64,
    snapshot_nacks: u64,
    packets_in: u64,
    packets_out: u64,
    bytes_in: u64,
    bytes_out: u64,
    snapshots_sent: u64,
    inputs: u64,
    violations: u64,
    violation_reasons: ViolationReasons,
    send_errors: u64,
    recv_errors: u64,
    recv_dropped: u64,
    recv_queue_peak: usize,
    sessions_peak: usize,
    priority_snapshots: u64,
    reliable_overflow_closed: u64,
    /// Stats of closed sessions, so the report covers the whole run.
    retired_interest: crate::interest::InterestStats,
    retired_reliable: RelStats,
    join_calls: u64,
    join_us_total: u64,
    join_us_max: u64,
    welcome_sent: u64,
    welcome_acked: u64,
    welcome_ack_us_total: u64,
    welcome_ack_us_max: u64,
    reliable_queue_overflow_closed: u64,
    reliable_stall_closed: u64,
    state10: State10Report,
    state10_build_us: u64,
    state10_builds: u64,
}

pub struct Server {
    cfg: ServerConfig,
    players: Arc<AtomicU32>,
    socket: UdpSocket,
    slots: Vec<Option<Session>>,
    free: Vec<u32>,
    /// Slots owned by a pending handshake. A slot in `slots` is owned by a
    /// session; a reserved slot must never be handed out twice.
    reserved: Vec<bool>,
    salt: u32,
    world: World,
    backend: Option<Arc<dyn GameBackend>>,
    shutdown: Option<Arc<AtomicBool>>,
    metrics: Option<Arc<crate::metrics::Metrics>>,
    backend_tick: u64,
    pending: HashMap<SocketAddr, Pending>,
    recent: HashMap<SocketAddr, (u32, u64)>,
    jobs: crossbeam_channel::Sender<Job>,
    results: crossbeam_channel::Receiver<JobResult>,
    /// Set only when the server requires a join token. Verification runs on
    /// a worker pool; this thread keeps the per-IP budget and slot allocation.
    verify_jobs: Option<crossbeam_channel::Sender<VerifyJob>>,
    verify_results: Option<crossbeam_channel::Receiver<VerifyResult>>,
    verifying: HashSet<SocketAddr>,
    verify_queue_cap: usize,
    #[cfg(test)]
    verify_queue_seen: Option<Arc<AtomicUsize>>,
    cookie_secret: [u8; 32],
    ip_rate: HashMap<IpAddr, (u64, u32)>,
    counters: Counters,
    start: Instant,
    unix_start_ms: u64,
    world_snapshot: proto8::WorldSnapshot,
    next_tick_ms: u64,
    next_snapshot_ms: u64,
    next_reliable_ms: u64,
    next_npc_ms: u64,
    next_sweep_ms: u64,
    next_house_ms: u64,
    next_status_ms: u64,
    status_last_ms: u64,
    status_last_tick: u64,
    status_cpu_secs: Option<f64>,
    snapshot_lag_last_ms: u64,
    /// First slot of the next time-budgeted snapshot pass.
    snapshot_pass_last_ms: u64,
    snapshot_pass_max_ms: u64,
    loop_lag_max_ms: u64,
    shard: Option<crate::shard::ShardLink>,
    loop_time: LoopTime,
    status_loop_time: LoopTime,
    pass_times: PassHistogram,
    /// Snapshot passes so far. Numbers protocol 10 frames, so it must move on
    /// every pass even when the world tick does not.
    pass_number: u32,
    /// The last pass served protocol 10 sessions from a shared frame.
    state10_live: bool,
    start_cpu_secs: Option<f64>,
    /// Sessions in `slots`, so a join does not count all 8,192.
    live_sessions: usize,
    next_drop_log_ms: u64,
    /// Slot of every backend player, see `slot_of_player`.
    player_slots: HashMap<u64, u32>,
}

impl Server {
    pub fn new(cfg: ServerConfig, server_sk: Vec<u8>) -> Result<Self> {
        if cfg.protocol == Protocol::Game && cfg.max_sessions > crate::game_protocol::MAX_PLAYERS {
            bail!(
                "game protocol supports at most {0} sessions; set --sessions {0} or lower",
                crate::game_protocol::MAX_PLAYERS
            );
        }
        let addr: SocketAddr = format!("{}:{}", cfg.bind, cfg.port)
            .parse()
            .context("invalid bind address")?;
        if cfg.shard.is_some() && cfg.backend.is_some() {
            bail!("shard mode drives the built-in world; it cannot run with a game backend yet");
        }
        let shard = match cfg.shard.clone() {
            Some(shard_cfg) => Some(crate::shard::ShardLink::start(shard_cfg)?),
            None => None,
        };
        let socket = UdpSocket::bind(addr)?;
        let sref = SockRef::from(&socket);
        let _ = sref.set_recv_buffer_size(SOCKET_BUFFER);
        let _ = sref.set_send_buffer_size(SOCKET_BUFFER);
        // The system grants less without an error. The receive thread makes up
        // for a small receive buffer; nothing does for the send side.
        let recv_buffer = sref.recv_buffer_size().unwrap_or(0);
        let send_buffer = sref.send_buffer_size().unwrap_or(0);
        tracing::info!(recv_buffer, send_buffer, "socket buffers in bytes");
        tracing::info!(
            nanoseconds = crate::packet::seal_cost_ns(),
            "encrypting one packet (about 600 is normal, 2,000 means a build without the poly1305_force_soft flag, see README.md)"
        );
        if cfg.max_sessions > 256 && send_buffer < SOCKET_BUFFER / 4 {
            tracing::warn!(
                "the system limits the socket send buffer to {} KB; for many players raise it, on Linux with \
                 sysctl -w net.core.wmem_max={SOCKET_BUFFER} net.core.rmem_max={SOCKET_BUFFER}",
                send_buffer / 1024
            );
        }
        socket.set_nonblocking(true)?;
        let local = socket.local_addr()?;

        let (job_tx, job_rx) = crossbeam_channel::bounded(8192);
        let (result_tx, result_rx) = crossbeam_channel::unbounded();
        let sk = Arc::new(server_sk);
        let workers = cfg.handshake_workers.clamp(1, 32);
        for _ in 0..workers {
            let job_rx: crossbeam_channel::Receiver<Job> = job_rx.clone();
            let result_tx: crossbeam_channel::Sender<JobResult> = result_tx.clone();
            let sk = sk.clone();
            thread::Builder::new()
                .name("pnet-handshake".into())
                .spawn(move || {
                    while let Ok(job) = job_rx.recv() {
                        let span = tracing::debug_span!(
                            "handshake",
                            addr = %job.addr,
                            slot = job.slot
                        );
                        let handshake =
                            span.in_scope(|| crypto::server_accept(&sk, &job.init, job.conn).ok());
                        let _ = result_tx.send(JobResult {
                            addr: job.addr,
                            slot: job.slot,
                            conn: job.conn,
                            handshake,
                        });
                    }
                })?;
        }

        #[cfg(test)]
        let (queue_cap, verify_gate, queue_seen) = (
            cfg.verify_queue_cap,
            cfg.verify_queue_gate.clone(),
            cfg.verify_queue_seen.clone(),
        );
        #[cfg(not(test))]
        let (queue_cap, verify_gate): (usize, Option<Arc<AtomicBool>>) = (VERIFY_QUEUE_CAP, None);
        let queue_cap = queue_cap.max(1);

        let (verify_jobs, verify_results) = match cfg.join_public_key {
            Some(join_pk) => {
                let (job_tx, job_rx) = crossbeam_channel::bounded(queue_cap);
                let (result_tx, result_rx) = crossbeam_channel::unbounded();
                for _ in 0..workers {
                    let job_rx: crossbeam_channel::Receiver<VerifyJob> = job_rx.clone();
                    let result_tx: crossbeam_channel::Sender<VerifyResult> = result_tx.clone();
                    let gate = verify_gate.clone();
                    thread::Builder::new()
                        .name("pnet-verify".into())
                        .spawn(move || {
                            while let Some(gate) = &gate {
                                if gate.load(Ordering::SeqCst) {
                                    break;
                                }
                                thread::sleep(Duration::from_millis(1));
                            }
                            while let Ok(job) = job_rx.recv() {
                                let now_unix = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_secs();
                                let span = tracing::debug_span!(
                                    "token_verify",
                                    addr = %job.addr
                                );
                                let result = span.in_scope(|| {
                                    crypto::verify_init_token(&job.init, &join_pk, now_unix)
                                });
                                let init = result.is_ok().then_some(job.init);
                                let _ = result_tx.send(VerifyResult {
                                    addr: job.addr,
                                    init,
                                    result,
                                });
                            }
                        })?;
                }
                (Some(job_tx), Some(result_rx))
            }
            None => (None, None),
        };

        let backend = cfg.backend.clone();
        let shutdown = cfg.shutdown.clone();
        let metrics = cfg.metrics.clone();
        let now = Instant::now();
        let unix_start_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let salt = random_salt();
        #[cfg(test)]
        let cookie_secret = cfg.cookie_secret.unwrap_or_else(random_secret);
        #[cfg(not(test))]
        let cookie_secret = random_secret();
        let max_sessions = cfg.max_sessions.min(SLOT_COUNT).max(1);
        let players = Arc::new(AtomicU32::new(0));
        if let Some(heartbeat) = cfg.heartbeat.clone() {
            spawn_heartbeat(heartbeat, players.clone(), max_sessions as u32);
        }
        let mut free: Vec<u32> = (0..max_sessions as u32).collect();
        free.reverse();
        let mut slots: Vec<Option<Session>> = (0..SLOT_COUNT).map(|_| None).collect();
        slots.truncate(SLOT_COUNT);

        if !cfg.quiet {
            println!(
                "pnet-server listening on {local} protocol={:?} sessions={max_sessions} tick={}Hz snap={}Hz",
                cfg.protocol, cfg.tick_hz, cfg.snapshot_hz
            );
        }

        Ok(Self {
            cfg,
            players,
            socket,
            slots,
            free,
            reserved: vec![false; SLOT_COUNT],
            salt,
            world: World::new(),
            backend,
            shutdown,
            metrics,
            backend_tick: 0,
            pending: HashMap::new(),
            recent: HashMap::new(),
            jobs: job_tx,
            results: result_rx,
            verify_jobs,
            verify_results,
            verifying: HashSet::new(),
            verify_queue_cap: queue_cap,
            #[cfg(test)]
            verify_queue_seen: queue_seen,
            cookie_secret,
            ip_rate: HashMap::new(),
            counters: Counters::default(),
            start: now,
            unix_start_ms,
            world_snapshot: proto8::WorldSnapshot {
                clock_seconds: 12 * 3600,
                day: 1,
                weather: 1,
                revision: 1,
            },
            next_tick_ms: 0,
            next_snapshot_ms: 0,
            next_reliable_ms: 0,
            next_npc_ms: 0,
            next_sweep_ms: 0,
            next_house_ms: 1000,
            next_status_ms: 1000,
            status_last_ms: 0,
            status_last_tick: 0,
            status_cpu_secs: process_cpu_seconds(),
            snapshot_lag_last_ms: 0,
            snapshot_pass_last_ms: 0,
            snapshot_pass_max_ms: 0,
            loop_lag_max_ms: 0,
            shard,
            loop_time: LoopTime::default(),
            status_loop_time: LoopTime::default(),
            pass_times: PassHistogram::new(),
            pass_number: 0,
            state10_live: false,
            start_cpu_secs: process_cpu_seconds(),
            live_sessions: 0,
            next_drop_log_ms: 0,
            player_slots: HashMap::new(),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn run(mut self) -> Result<ServerReport> {
        // A token-bearing init is larger than a data record. Accept datagrams
        // at least as large as the largest handshake.
        let inbox = Inbox::start(&self.socket, MAX_DATAGRAM.max(crypto::MAX_INIT_LEN))?;
        let mut clock = LoopClock(Instant::now());
        loop {
            if self
                .shutdown
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::SeqCst))
            {
                break;
            }
            let now = self.now_ms();
            let mut received = 0usize;
            // Everything that waited, but not what arrives meanwhile: that would
            // starve the snapshot pass. A fixed number per round is worse on a
            // full server: the queue then stays full, every packet is old, and
            // the flow control takes the delay for a bad link.
            let batch = inbox.waiting();
            while received < batch {
                let Some(mut packet) = inbox.next() else {
                    break;
                };
                received += 1;
                self.counters.packets_in += 1;
                self.counters.bytes_in += packet.data.len() as u64;
                self.handle(&mut packet.data, packet.from, now);
            }
            self.counters.recv_errors = inbox.errors();
            self.counters.recv_queue_peak = inbox.peak();
            let dropped = inbox.dropped();
            if dropped > self.counters.recv_dropped && now >= self.next_drop_log_ms {
                self.next_drop_log_ms = now + 10_000;
                tracing::warn!(
                    dropped,
                    loop_lag_max_ms = self.loop_lag_max_ms,
                    snapshot_pass_ms = self.snapshot_pass_last_ms,
                    "receive queue full: this server cannot keep up with its players"
                );
            }
            self.counters.recv_dropped = dropped;
            self.drain_verify_results(now);
            self.drain_results(now);
            self.shard_step(now);
            clock.lap(&mut self.loop_time.packets);
            if now >= self.next_tick_ms {
                if let Some(backend) = self.backend.clone() {
                    self.backend_tick = self.backend_tick.wrapping_add(1);
                    let frames = backend.tick();
                    self.emit_frames(frames, now);
                } else {
                    self.world.tick();
                }
                self.next_tick_ms = now + (1000 / self.cfg.tick_hz.max(1)) as u64;
            }
            clock.lap(&mut self.loop_time.tick);
            if now >= self.next_snapshot_ms {
                let behind = now.saturating_sub(self.next_snapshot_ms);
                self.snapshot_lag_last_ms = behind;
                self.loop_lag_max_ms = self.loop_lag_max_ms.max(behind);
                self.send_snapshots(now);
                // Stay on the schedule's own grid. Counting the next interval
                // from the (late) loop pass lost up to a millisecond each time.
                let period = (1000 / self.cfg.snapshot_hz.max(1)) as u64;
                self.next_snapshot_ms = if behind < period {
                    self.next_snapshot_ms + period
                } else {
                    now + period
                };
            }
            clock.lap(&mut self.loop_time.snapshots);
            if now >= self.next_reliable_ms {
                self.send_reliable(now);
                self.next_reliable_ms = now + 50;
            }
            if now >= self.next_npc_ms {
                if let Some(backend) = self.backend.clone() {
                    self.send_periodic(backend.as_ref(), now);
                } else {
                    self.send_npc_snapshots(now);
                }
                self.next_npc_ms = now + 100;
            }
            if now >= self.next_sweep_ms {
                if self.backend.is_none() {
                    self.sweep(now);
                }
                self.next_sweep_ms = now + 1000;
            }
            if now >= self.next_house_ms {
                self.housekeeping(now);
                self.next_house_ms = now + 1000;
            }
            if now >= self.next_status_ms {
                if !self.cfg.quiet {
                    self.print_status(now);
                }
                self.publish_metrics();
                self.next_status_ms = now + 1000;
            }
            clock.lap(&mut self.loop_time.other);
            if self.cfg.seconds > 0 && now >= self.cfg.seconds * 1000 {
                break;
            }
            if received == 0 {
                thread::sleep(Duration::from_micros(200));
            }
            clock.lap(&mut self.loop_time.idle);
        }
        self.publish_metrics();
        if let Some(link) = self.shard.as_mut() {
            let now = self.start.elapsed().as_millis() as u64;
            let ctx = crate::shard::ShardCtx {
                world: &mut self.world,
                slots: &mut self.slots,
                socket: &self.socket,
                now,
                unix_ms: self.unix_start_ms + now,
            };
            link.flush_audit(&ctx);
        }
        let report = self.report();
        if !self.cfg.quiet {
            println!("{}", serde_json::to_string(&report)?);
        }
        if let Some(path) = &self.cfg.report {
            std::fs::write(path, serde_json::to_string_pretty(&report)?)?;
        }
        Ok(report)
    }

    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// One step of the multi-shard runtime (cheap unless a timer is due).
    fn shard_step(&mut self, now: u64) {
        let Some(link) = self.shard.as_mut() else {
            return;
        };
        let mut ctx = crate::shard::ShardCtx {
            world: &mut self.world,
            slots: &mut self.slots,
            socket: &self.socket,
            now,
            unix_ms: self.unix_start_ms + now,
        };
        link.tick(&mut ctx);
    }

    /// A transferred client claims its player with the one-time secret.
    fn on_claim(&mut self, slot: u32, body: &[u8], now: u64) {
        let status = match self.shard.as_mut() {
            Some(link) => {
                let mut ctx = crate::shard::ShardCtx {
                    world: &mut self.world,
                    slots: &mut self.slots,
                    socket: &self.socket,
                    now,
                    unix_ms: self.unix_start_ms + now,
                };
                link.claim(slot, body, &mut ctx)
            }
            None => 1,
        };
        if let Some(session) = self.slots[slot as usize].as_mut() {
            session
                .rel_tx
                .enqueue(proto::KIND_CLAIM, &[status], session.rel_rx.ack(), now);
            let _ = session.send_due_reliable(&self.socket, now);
        }
    }

    fn report(&self) -> ServerReport {
        let flow = self.flow_averages();
        ServerReport {
            protocol: format!("{:?}", self.cfg.protocol).to_lowercase(),
            version: crate::VERSION.into(),
            uptime_ms: self.now_ms(),
            sessions_peak: self.counters.sessions_peak,
            sessions_current: self.slots.iter().filter(|s| s.is_some()).count(),
            handshakes: self.counters.handshakes,
            handshake_failures: self.counters.handshake_failures,
            handshake_rate_limited: self.counters.rate_limited,
            join_rejected: self.counters.join_rejected,
            join_verify_queue_full: self.counters.verify_queue_full,
            cookies_challenged: self.counters.cookies_challenged,
            cookie_failures: self.counters.cookie_failures,
            migrations: self.counters.migrations,
            key_rekeys: self
                .slots
                .iter()
                .filter_map(|session| session.as_ref())
                .map(|session| session.tx.epoch() as u64)
                .sum(),
            delta_snapshots: self.counters.delta_snapshots,
            compressed_snapshots: self.counters.compressed_snapshots,
            snapshot_nacks: self.counters.snapshot_nacks,
            packets_in: self.counters.packets_in,
            packets_out: self.counters.packets_out,
            bytes_in: self.counters.bytes_in,
            bytes_out: self.counters.bytes_out,
            snapshots_sent: self.counters.snapshots_sent,
            inputs: self.counters.inputs,
            violations: self.counters.violations,
            violation_reasons: self.counters.violation_reasons,
            send_errors: self.counters.send_errors,
            recv_errors: self.counters.recv_errors,
            recv_dropped: self.counters.recv_dropped,
            recv_queue_peak: self.counters.recv_queue_peak,
            reliable_sent: self
                .slots
                .iter()
                .filter_map(|s| s.as_ref())
                .map(|s| s.rel_tx.enqueued)
                .sum(),
            reliable_retransmits: self
                .slots
                .iter()
                .filter_map(|s| s.as_ref())
                .map(|s| s.rel_tx.retransmits)
                .sum(),
            world_players: if self.backend.is_some() {
                self.slots
                    .iter()
                    .filter(|slot| slot.as_ref().is_some_and(|s| s.joined))
                    .count()
            } else {
                self.world.count()
            },
            tick: if self.backend.is_some() {
                self.backend_tick
            } else {
                self.world.tick
            },
            tick_hz: self.cfg.tick_hz,
            snapshot_hz: self.cfg.snapshot_hz,
            max_entities: self.cfg.max_entities,
            radius_m: self.cfg.radius_m,
            snapshot_passes: self.pass_times.count,
            snapshot_pass_last_ms: self.snapshot_pass_last_ms,
            snapshot_pass_p50_ms: self.pass_times.percentile_ms(50),
            snapshot_pass_p95_ms: self.pass_times.percentile_ms(95),
            snapshot_pass_max_ms: self.snapshot_pass_max_ms,
            loop_lag_max_ms: self.loop_lag_max_ms,
            loop_pct: self.loop_time.percent(),
            cpu_pct_avg: match (process_cpu_seconds(), self.start_cpu_secs) {
                (Some(now), Some(start)) => (now - start) * 100_000.0 / self.now_ms().max(1) as f64,
                _ => 0.0,
            },
            state10: self.state10_report(),
            flow_loss_pct_avg: flow.0,
            flow_rate_hz_avg: flow.1,
            flow_cwnd_bytes_avg: flow.2,
            flow_rtt_ms_avg: flow.3,
            flow_paced: flow.4,
            priority_snapshots: self.counters.priority_snapshots,
            interest: self.interest_totals(),
            reliable: self.reliable_totals(),
            reliable_overflow_closed: self.counters.reliable_overflow_closed,
            reliable_queued_now: self
                .slots
                .iter()
                .flatten()
                .map(|s| s.rel_tx.queued() as u64)
                .sum(),
            reliable_in_flight_now: self
                .slots
                .iter()
                .flatten()
                .map(|s| s.rel_tx.in_flight() as u64)
                .sum(),
            join_calls: self.counters.join_calls,
            join_us_total: self.counters.join_us_total,
            join_us_max: self.counters.join_us_max,
            welcome_sent: self.counters.welcome_sent,
            welcome_acked: self.counters.welcome_acked,
            welcome_ack_us_total: self.counters.welcome_ack_us_total,
            welcome_ack_us_max: self.counters.welcome_ack_us_max,
            reliable_queue_overflow_closed: self.counters.reliable_queue_overflow_closed,
            reliable_stall_closed: self.counters.reliable_stall_closed,
            shard: self.shard.as_ref().map(|link| link.stats.clone()),
            flow_paced_rate: self.paced_split().0,
            flow_paced_window: self.paced_split().1,
        }
    }

    /// The tick of the world in use: the backend's when there is one.
    fn current_tick(&self) -> u64 {
        if self.backend.is_some() {
            self.backend_tick
        } else {
            self.world.tick
        }
    }

    fn paced_split(&self) -> (u64, u64) {
        self.slots
            .iter()
            .flatten()
            .map(|session| session.flow.paced_split())
            .fold((0, 0), |sum, one| (sum.0 + one.0, sum.1 + one.1))
    }

    fn state10_report(&self) -> State10Report {
        let builds = self.counters.state10_builds.max(1) as f64;
        State10Report {
            sessions: self
                .slots
                .iter()
                .flatten()
                .filter(|session| session.joined && session.state10.is_some())
                .count() as u64,
            build_us_avg: (self.counters.state10_build_us as f64 / builds).round(),
            ..self.counters.state10
        }
    }

    fn interest_totals(&self) -> crate::interest::InterestStats {
        let mut total = self.counters.retired_interest;
        for session in self.slots.iter().flatten() {
            if let Some(interest) = &session.interest {
                total.add(&interest.stats);
            }
        }
        total
    }

    fn reliable_totals(&self) -> RelStats {
        let mut total = self.counters.retired_reliable;
        for session in self.slots.iter().flatten() {
            total.add(&session.rel_tx.stats);
        }
        total
    }

    /// Publish a snapshot of the counters for the metrics endpoint. Runs on
    /// the packet loop once per second; it never blocks on the endpoint.
    fn publish_metrics(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        let Some(metrics) = &self.metrics else {
            return;
        };
        let flow = self.flow_averages();
        let sessions = self.slots.iter().filter(|slot| slot.is_some()).count() as u64;
        metrics.sessions.store(sessions, Relaxed);
        metrics
            .sessions_peak
            .store(self.counters.sessions_peak as u64, Relaxed);
        metrics.handshakes.store(self.counters.handshakes, Relaxed);
        metrics
            .handshake_failures
            .store(self.counters.handshake_failures, Relaxed);
        metrics
            .handshake_rate_limited
            .store(self.counters.rate_limited, Relaxed);
        metrics
            .join_rejected
            .store(self.counters.join_rejected, Relaxed);
        metrics
            .join_verify_queue_full
            .store(self.counters.verify_queue_full, Relaxed);
        metrics
            .cookies_challenged
            .store(self.counters.cookies_challenged, Relaxed);
        metrics
            .cookie_failures
            .store(self.counters.cookie_failures, Relaxed);
        metrics.migrations.store(self.counters.migrations, Relaxed);
        let rekeys: u64 = self
            .slots
            .iter()
            .filter_map(|session| session.as_ref())
            .map(|session| session.tx.epoch() as u64)
            .sum();
        metrics.key_rekeys.store(rekeys, Relaxed);
        metrics.packets_in.store(self.counters.packets_in, Relaxed);
        metrics
            .packets_out
            .store(self.counters.packets_out, Relaxed);
        metrics.bytes_in.store(self.counters.bytes_in, Relaxed);
        metrics.bytes_out.store(self.counters.bytes_out, Relaxed);
        metrics
            .snapshots_sent
            .store(self.counters.snapshots_sent, Relaxed);
        metrics
            .delta_snapshots
            .store(self.counters.delta_snapshots, Relaxed);
        metrics
            .compressed_snapshots
            .store(self.counters.compressed_snapshots, Relaxed);
        metrics.inputs.store(self.counters.inputs, Relaxed);
        metrics.violations.store(self.counters.violations, Relaxed);
        metrics
            .send_errors
            .store(self.counters.send_errors, Relaxed);
        metrics
            .recv_errors
            .store(self.counters.recv_errors, Relaxed);
        metrics
            .recv_dropped
            .store(self.counters.recv_dropped, Relaxed);
        let (reliable_sent, reliable_retransmits) = self
            .slots
            .iter()
            .filter_map(|session| session.as_ref())
            .fold((0u64, 0u64), |(sent, retransmits), session| {
                (
                    sent + session.rel_tx.enqueued,
                    retransmits + session.rel_tx.retransmits,
                )
            });
        metrics.reliable_sent.store(reliable_sent, Relaxed);
        metrics
            .reliable_retransmits
            .store(reliable_retransmits, Relaxed);
        let players = if self.backend.is_some() {
            self.slots
                .iter()
                .filter(|slot| slot.as_ref().is_some_and(|session| session.joined))
                .count()
        } else {
            self.world.count()
        };
        metrics.world_players.store(players as u64, Relaxed);
        metrics.tick.store(self.current_tick(), Relaxed);
        let state10 = self.state10_report();
        metrics.state10_sessions.store(state10.sessions, Relaxed);
        metrics.state10_keyframes.store(state10.keyframes, Relaxed);
        metrics.state10_deltas.store(state10.deltas, Relaxed);
        metrics
            .state10_key_resends
            .store(state10.key_resends, Relaxed);
        metrics.state10_nacks.store(state10.nacks, Relaxed);
        metrics
            .state10_bytes
            .store(state10.key_bytes + state10.delta_bytes, Relaxed);
        metrics
            .snapshot_pass_p95_us
            .store((self.pass_times.percentile_ms(95) * 1000.0) as u64, Relaxed);
        metrics
            .snapshot_pass_last_ms
            .store(self.snapshot_pass_last_ms, Relaxed);
        metrics
            .snapshot_pass_max_ms
            .store(self.snapshot_pass_max_ms, Relaxed);
        metrics.loop_lag_max_ms.store(self.loop_lag_max_ms, Relaxed);
        metrics.flow_paced.store(flow.4, Relaxed);
        metrics
            .flow_loss_pct_x100
            .store((flow.0 * 100.0) as u64, Relaxed);
        metrics
            .flow_rate_hz_x100
            .store((flow.1 * 100.0) as u64, Relaxed);
        metrics.flow_cwnd_bytes.store(flow.2 as u64, Relaxed);
        metrics
            .flow_rtt_ms_x100
            .store((flow.3 * 100.0) as u64, Relaxed);
    }

    fn flow_averages(&self) -> (f64, f64, f64, f64, u64) {
        let mut count = 0u64;
        let mut loss = 0.0;
        let mut rate = 0.0;
        let mut cwnd = 0.0;
        let mut rtt = 0.0;
        let mut paced = 0u64;
        for session in self
            .slots
            .iter()
            .filter_map(|session| session.as_ref())
            .filter(|session| session.joined)
        {
            count += 1;
            loss += session.flow.loss_pct();
            rate += session.flow.target_hz();
            cwnd += session.flow.cwnd_bytes();
            rtt += session.flow.rtt_ms();
            paced += session.flow.paced();
        }
        if count == 0 {
            return (0.0, 0.0, 0.0, 0.0, 0);
        }
        let count = count as f64;
        (loss / count, rate / count, cwnd / count, rtt / count, paced)
    }

    fn print_status(&mut self, now: u64) {
        let elapsed_ms = now.saturating_sub(self.status_last_ms).max(1);
        let tick_delta = self.current_tick().saturating_sub(self.status_last_tick);
        let tick_hz_actual = tick_delta as f64 * 1000.0 / elapsed_ms as f64;
        let flow = self.flow_averages();
        let cpu_now = process_cpu_seconds();
        let cpu_pct = match (cpu_now, self.status_cpu_secs) {
            (Some(current), Some(previous)) if elapsed_ms > 0 => {
                (current - previous).max(0.0) * 100.0 / (elapsed_ms as f64 / 1000.0)
            }
            _ => 0.0,
        };
        let shard_status = self.shard.as_ref().map(|link| {
            serde_json::json!({
                "id": link.id(),
                "epoch": link.stats.map_epoch,
                "cells": link.stats.cells_owned,
                "ghosts": link.stats.ghosts,
                "exports": link.stats.exports_committed,
                "export_fail": link.stats.exports_failed,
                "in_flight": link.stats.exports_in_flight,
                "imports": link.stats.imports_committed,
                "claims": link.stats.claims,
                "claim_timeouts": link.stats.claim_timeouts,
                "handoff_p95_ms": link.stats.handoff_ms.quantile(0.95),
                "events_applied": link.stats.events_applied,
                "events_dup": link.stats.events_duplicate,
                "events_dropped": link.stats.events_dropped,
            })
        });
        let state10 = self.state10_report();
        let paced = self.paced_split();
        let status = serde_json::json!({
            "event": "status",
            "uptime_ms": now,
            "sessions": self.slots.iter().filter(|s| s.is_some()).count(),
            "peak": self.counters.sessions_peak,
            "handshakes": self.counters.handshakes,
            "join_rejected": self.counters.join_rejected,
            "join_verify_queue_full": self.counters.verify_queue_full,
            "cookies_challenged": self.counters.cookies_challenged,
            "cookie_failures": self.counters.cookie_failures,
            "migrations": self.counters.migrations,
            "packets_in": self.counters.packets_in,
            "packets_out": self.counters.packets_out,
            "recv_dropped": self.counters.recv_dropped,
            "recv_queue_peak": self.counters.recv_queue_peak,
            "mbps_in": (self.counters.bytes_in as f64 * 8.0 / 1e6 / (now as f64 / 1000.0).max(0.001)),
            "mbps_out": (self.counters.bytes_out as f64 * 8.0 / 1e6 / (now as f64 / 1000.0).max(0.001)),
            "inputs": self.counters.inputs,
            "snapshots": self.counters.snapshots_sent,
            "cpu_pct": (cpu_pct * 10.0).round() / 10.0,
            "snapshot_lag_ms": self.snapshot_lag_last_ms,
            "snapshot_pass_ms": self.snapshot_pass_last_ms,
            "snapshot_pass_p95_ms": self.pass_times.percentile_ms(95),
            "loop_lag_max_ms": self.loop_lag_max_ms,
            "loop_pct": self.loop_time.since(&self.status_loop_time).percent(),
            "tick": self.current_tick(),
            "tick_hz_actual": (tick_hz_actual * 100.0).round() / 100.0,
            "flow_loss_pct_avg": (flow.0 * 100.0).round() / 100.0,
            "flow_rate_hz_avg": (flow.1 * 100.0).round() / 100.0,
            "flow_cwnd_bytes_avg": (flow.2 * 10.0).round() / 10.0,
            "flow_rtt_ms_avg": (flow.3 * 10.0).round() / 10.0,
            "flow_paced": flow.4,
            "priority_snapshots": self.counters.priority_snapshots,
            "rel_queued": self.slots.iter().flatten().map(|s| s.rel_tx.queued()).sum::<usize>(),
            "rel_in_flight": self.slots.iter().flatten().map(|s| s.rel_tx.in_flight()).sum::<usize>(),
            "rel_dropped": self.slots.iter().flatten().map(|s| s.rel_tx.dropped).sum::<u64>(),
            "rel_overflow_closed": self.counters.reliable_overflow_closed,
            "rel_overflow_queue": self.counters.reliable_queue_overflow_closed,
            "rel_overflow_stall": self.counters.reliable_stall_closed,
            "join_calls": self.counters.join_calls,
            "join_us_max": self.counters.join_us_max,
            "welcome_sent": self.counters.welcome_sent,
            "welcome_acked": self.counters.welcome_acked,
            "snapshot_passes": self.pass_times.count,
            "shard": shard_status,
            "flow_paced_rate": paced.0,
            "flow_paced_window": paced.1,
            "state10": state10,
        });
        println!("{status}");
        self.status_loop_time = self.loop_time;
        self.status_last_ms = now;
        self.status_last_tick = self.current_tick();
        if cpu_now.is_some() {
            self.status_cpu_secs = cpu_now;
        }
    }

    fn handle(&mut self, data: &mut [u8], addr: SocketAddr, now: u64) {
        if data.len() >= 6 && &data[..4] == b"PNET" {
            match data[5] {
                crypto::HS_INIT => self.on_init(data, addr, now),
                crypto::HS_CONFIRM => self.on_confirm(data, addr, now),
                _ => {}
            }
            return;
        }
        let Some(header) = Header::decode(data) else {
            return;
        };
        let peer_ack = header.ack;
        let peer_ack_bits = header.ack_bits;
        if header.conn == 0 || (header.conn & !SLOT_MASK) != self.salt {
            return;
        }
        let slot = (header.conn & SLOT_MASK) as u32;
        let mut ready: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut announce_identity = false;
        {
            let Some(session) = self.slots[slot as usize].as_mut() else {
                return;
            };
            if session.conn != header.conn {
                return;
            }
            if session.addr != addr {
                // The session may be moving to a new NAT binding. Authenticate
                // the datagram first: only the real peer holds the key. The old
                // address stays authoritative until the new one echoes a
                // nonce that arrived on the new path.
                let Some((candidate, plain_len)) = session.rx.open(data) else {
                    return;
                };
                session.last_seen_ms = now;
                session.bytes_in += data.len() as u64;
                let body = &data[HDR..HDR + plain_len];
                if candidate.ty == TYPE_PATH_RESPONSE && plain_len == 16 {
                    let matched = session.path_candidate.as_ref().is_some_and(|candidate| {
                        candidate.addr == addr && candidate.nonce[..] == body[..]
                    });
                    if matched {
                        session.addr = addr;
                        session.path_candidate = None;
                        self.counters.migrations += 1;
                    }
                    return;
                }
                // Reuse the nonce while a challenge to this address is fresh.
                // A burst of records from the new path must not race several
                // challenges and invalidate the response that is in flight.
                let nonce = match session.path_candidate.take() {
                    Some(candidate)
                        if candidate.addr == addr
                            && now.saturating_sub(candidate.created_ms) < 5_000 =>
                    {
                        candidate.nonce
                    }
                    _ => random_nonce(),
                };
                session.path_candidate = Some(PathCandidate {
                    addr,
                    nonce,
                    created_ms: now,
                });
                let _ = session.send_plain_to(&self.socket, TYPE_PATH_CHALLENGE, addr, &nonce, now);
                return;
            }
            session.last_seen_ms = now;
            session.bytes_in += data.len() as u64;
            let Some((header, plain_len)) = session.rx.open(data) else {
                return;
            };
            session.last_send_ms = now;
            session.flow.on_feedback(peer_ack, peer_ack_bits, now);
            let ty = header.ty;
            let body = &data[HDR..HDR + plain_len];
            match ty {
                TYPE_DATA => {
                    if body.is_empty() {
                        return;
                    }
                    match body[0] {
                        proto::KIND_INPUT => {
                            if session.transfer_out {
                                // Authority moved to another shard; this session
                                // only watches until the client has moved.
                                return;
                            }
                            if let Some(input) = Input::decode(body) {
                                if input.seq <= session.last_input_seq {
                                    return;
                                }
                                session.delta_enabled =
                                    input.flags & proto::FLAG_DELTA_CAPABLE != 0;
                                session.compress_enabled = self.cfg.compress_snapshots
                                    && input.flags & proto::FLAG_COMPRESS_CAPABLE != 0;
                                session.priority_enabled = self.cfg.priority_snapshots
                                    && input.flags & proto::FLAG_PRIORITY_CAPABLE != 0;
                                session.last_input_seq = input.seq;
                                session.inputs += 1;
                                self.counters.inputs += 1;
                                if let Err(reason) = self.world.set_input_detail(
                                    session.slot,
                                    &session.name,
                                    &input,
                                    now,
                                ) {
                                    session.violations += 1;
                                    self.counters.violations += 1;
                                    self.counters.violation_reasons.record(reason);
                                }
                            }
                        }
                        proto::KIND_PLAYER8 => {
                            if self.cfg.protocol != Protocol::Game {
                                return;
                            }
                            if self.backend.is_some() {
                                session.inputs += 1;
                                self.counters.inputs += 1;
                                ready.push((proto::KIND_APP8, body[1..].to_vec()));
                            } else if let Some(proto8::ClientMessage::Player(player)) =
                                proto8::decode_client(&body[1..])
                            {
                                if player.seq <= session.last_input_seq {
                                    return;
                                }
                                session.last_input_seq = player.seq;
                                let state = crate::world::PlayerState {
                                    health: player.health,
                                    armor: player.armor,
                                    weapon: player.weapon,
                                    vehicle_id: player.vehicle_id,
                                    seat: player.seat,
                                    character_hash: player.character_hash,
                                    model: player.model,
                                };
                                let input = proto8::input_from_player(&player);
                                session.inputs += 1;
                                self.counters.inputs += 1;
                                // Pass the appearance state with the input. A
                                // separate set_state followed by set_input would
                                // reset model/character to the defaults and leave
                                // every peer waiting for a remote body.
                                let accepted = self.world.set_input_full_detail(
                                    session.slot,
                                    &session.name,
                                    &input,
                                    Some(&state),
                                    now,
                                );
                                match accepted {
                                    Ok(()) => {
                                        if (player.character_hash != 0 || player.model != 0)
                                            && !session.identity_sent
                                        {
                                            session.identity_sent = true;
                                            announce_identity = true;
                                        }
                                    }
                                    Err(reason) => {
                                        session.violations += 1;
                                        self.counters.violations += 1;
                                        self.counters.violation_reasons.record(reason);
                                    }
                                }
                            }
                        }
                        proto::KIND_APP8 => {
                            // Voice and other protocol-8 app messages may arrive
                            // on the unreliable path, as the game adapter sends them.
                            ready.push((proto::KIND_APP8, body[1..].to_vec()));
                        }
                        proto::KIND_SNAPSHOT_ACK => {
                            if let Some(tick) = proto::decode_snapshot_ack(body) {
                                session.snapshot_ack_tick = tick;
                                session.snapshot_acked = true;
                            }
                        }
                        proto::KIND_SNAPSHOT_NACK => {
                            if proto::decode_snapshot_nack(body).is_some() {
                                session.force_keyframe = true;
                                self.counters.snapshot_nacks += 1;
                            }
                        }
                        proto10::KIND_STATE_ACK => {
                            if let (Some(encoder), Some(number)) =
                                (session.state10.as_mut(), proto10::decode_feedback(body))
                            {
                                let before = encoder.stats.acks;
                                encoder.on_ack(number);
                                self.counters.state10.acks += encoder.stats.acks - before;
                            }
                        }
                        proto10::KIND_STATE_NACK => {
                            if let (Some(encoder), Some(number)) =
                                (session.state10.as_mut(), proto10::decode_feedback(body))
                            {
                                tracing::debug!(
                                    player = session.player_id,
                                    wanted = number,
                                    base = ?encoder.base_number(),
                                    "client lost its state keyframe; sending a new one"
                                );
                                encoder.on_nack(number);
                                self.counters.state10.nacks += 1;
                            }
                        }
                        proto::KIND_BYE => {
                            session.leaving = true;
                            // Run the normal leave path on this loop pass.
                            self.next_house_ms = now;
                        }
                        proto::KIND_PING => {
                            if body.len() >= 5 {
                                let mut pong = Vec::with_capacity(13);
                                pong.push(proto::KIND_PONG);
                                pong.extend_from_slice(&body[1..5]);
                                pong.extend_from_slice(&(self.unix_start_ms + now).to_le_bytes());
                                if let Ok(n) =
                                    session.send_plain(&self.socket, TYPE_DATA, &pong, now)
                                {
                                    self.counters.packets_out += 1;
                                    self.counters.bytes_out += n as u64;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                TYPE_REL => {
                    if let Ok(frame) = proto::Reliable::decode(body) {
                        if frame.ack != u32::MAX {
                            session.rel_tx.ack(frame.ack);
                        }
                        ready = session.rel_rx.receive(frame.msg_id, frame.kind, frame.body);
                        let ack = encode_rel_ack(session.rel_rx.ack());
                        if let Ok(n) = session.send_plain(&self.socket, TYPE_REL_ACK, &ack, now) {
                            self.counters.packets_out += 1;
                            self.counters.bytes_out += n as u64;
                        }
                        // Frames held beyond a gap: tell the peer, so it does
                        // not resend them with the missing one.
                        if let Some((next, bits)) = session.rel_rx.sack() {
                            let sack = encode_rel_sack(next, bits);
                            if let Ok(n) =
                                session.send_plain(&self.socket, TYPE_REL_ACK, &sack, now)
                            {
                                self.counters.packets_out += 1;
                                self.counters.bytes_out += n as u64;
                            }
                        }
                    }
                }
                TYPE_REL_ACK => {
                    if let Some(ack) = decode_rel_ack(body) {
                        session.rel_tx.ack(ack);
                    } else if let Some((next, bits)) = decode_rel_sack(body) {
                        session.rel_tx.sack(next, bits);
                    }
                }
                _ => {}
            }
        }
        self.note_welcome_ack(slot, now);
        if announce_identity {
            self.announce_identity(slot);
        }
        for (kind, body) in ready {
            self.on_reliable(slot, kind, body, now);
        }
    }

    fn on_reliable(&mut self, slot: u32, kind: u8, body: Vec<u8>, now: u64) {
        if kind == proto::KIND_CLAIM {
            self.on_claim(slot, &body, now);
            return;
        }
        // Reliable application frames belong to protocol 8. A compact bot must
        // not be able to inject them (the 8k flood was exactly this path).
        if self.cfg.protocol != Protocol::Game {
            return;
        }
        match kind {
            proto::KIND_HELLO8 => self.on_hello(slot, &body, now),
            proto::KIND_APP8 => self.on_app(slot, &body, now),
            _ => {}
        }
    }

    fn on_hello(&mut self, slot: u32, body: &[u8], now: u64) {
        let Some(proto8::ClientMessage::Hello {
            version,
            name,
            token,
        }) = proto8::decode_client(&body)
        else {
            return;
        };
        // Check before `backend.join`: a second Hello must not create a second
        // player that no session owns and nothing ever removes.
        if self.slots[slot as usize]
            .as_ref()
            .map_or(true, |session| session.joined)
        {
            return;
        }
        let state10 = self.cfg.state_v10 && version == proto10::STATE10_VERSION;
        if version != pnet_core_protocol_version() && !state10 {
            tracing::info!(
                slot,
                client = version,
                server = pnet_core_protocol_version(),
                state_v10 = self.cfg.state_v10,
                "join refused: protocol mismatch"
            );
            // The bridge looks for the words "protocol mismatch".
            let reason = format!(
                "protocol mismatch: this server speaks {}{}, the game sent {version}",
                pnet_core_protocol_version(),
                if self.cfg.state_v10 { " and 10" } else { "" }
            );
            self.reject_join(slot, &reason, now);
            return;
        }
        if let Some(session) = self.slots[slot as usize].as_mut() {
            session.state10 = state10.then(Box::<StateEncoder>::default);
        }
        if let Some(backend) = self.backend.clone() {
            // A retried Hello for a session that already has a Welcome must
            // not create a second backend player or inflate the join counters.
            if self.slots[slot as usize]
                .as_ref()
                .is_some_and(|session| session.joined)
            {
                return;
            }
            let join_started = Instant::now();
            let ticket = match backend.join(slot, &name, &token) {
                Ok(ticket) => ticket,
                Err(reason) => {
                    self.reject_join(slot, &reason, now);
                    return;
                }
            };
            let join_us = join_started.elapsed().as_micros() as u64;
            self.counters.join_calls += 1;
            self.counters.join_us_total += join_us;
            self.counters.join_us_max = self.counters.join_us_max.max(join_us);
            if ticket.welcome.len() > crate::session::MAX_RELIABLE_BODY {
                self.counters.send_errors += 1;
                self.reject_join(slot, "welcome does not fit one reliable frame", now);
                return;
            }
            {
                let Some(session) = self.slots[slot as usize].as_mut() else {
                    return;
                };
                if session.joined {
                    return;
                }
                session.player_id = ticket.player_id;
                session.name = ticket.name;
                self.player_slots.insert(ticket.player_id, slot);
                session.welcome_acked = false;
                session.welcome_at_ms = now;
                session.welcome_msg_id = session.rel_tx.enqueue(
                    proto::KIND_WELCOME8,
                    &ticket.welcome,
                    session.rel_rx.ack(),
                    now,
                );
                self.counters.welcome_sent += 1;
                session.joined = true;
                session.last_welcome_ms = now;
                let _ = session.send_due_reliable(&self.socket, now);
            }
            self.emit_frames(ticket.frames, now);
            return;
        }
        {
            let Some(session) = self.slots[slot as usize].as_mut() else {
                return;
            };
            if session.joined {
                return;
            }
            session.name = crypto::sanitize_name(&name);
        }
        // send_welcome marks the session joined only after it builds a Welcome
        // that fits one reliable frame.
        self.send_welcome(slot, now);
    }

    fn reject_join(&mut self, slot: u32, reason: &str, now: u64) {
        let reason: String = reason.chars().take(200).collect();
        let message = proto8::ServerMessage::Kick { reason };
        let Ok(bytes) = bincode::serialize(&message) else {
            return;
        };
        let Some(session) = self.slots[slot as usize].as_mut() else {
            return;
        };
        session
            .rel_tx
            .enqueue(proto::KIND_APP8, &bytes, session.rel_rx.ack(), now);
        session.joined = false;
        let _ = session.send_due_reliable(&self.socket, now);
        self.counters.join_rejected = self.counters.join_rejected.saturating_add(1);
    }

    /// Protocol-8 application messages from a joined game client. Chat is
    /// broadcast, ping is answered, voice is relayed by distance, and vehicle
    /// and NPC messages go to the authoritative stores.
    fn on_app(&mut self, slot: u32, body: &[u8], now: u64) {
        if self.cfg.protocol != Protocol::Game {
            return;
        }
        let player_id = match self.slots.get(slot as usize).and_then(|s| s.as_ref()) {
            Some(session) if session.joined => session.player_id,
            _ => return,
        };
        if let Some(backend) = self.backend.clone() {
            let frames = backend.message(player_id, body);
            self.emit_frames(frames, now);
            return;
        }
        let name = match self.slots[slot as usize].as_ref() {
            Some(session) => session.name.clone(),
            None => return,
        };
        let Some(message) = proto8::decode_client(body) else {
            return;
        };
        let server_ms = self.unix_start_ms + now;
        match message {
            proto8::ClientMessage::Event(proto8::ClientEvent::Ping { client_time_ms }) => {
                let pong = proto8::ServerMessage::Pong {
                    client_time_ms,
                    server_time_ms: server_ms,
                };
                self.send_reliable_message(slot, &pong);
            }
            proto8::ClientMessage::Event(proto8::ClientEvent::Chat { text }) => {
                let text: String = text
                    .trim()
                    .chars()
                    .filter(|character| !character.is_control())
                    .take(proto8::MAX_CHAT_LEN)
                    .collect();
                if text.trim().is_empty() {
                    return;
                }
                self.broadcast_message(
                    proto8::ServerMessage::Event(proto8::WorldEvent::Chat {
                        from: player_id,
                        name,
                        text,
                    }),
                    now,
                );
            }
            proto8::ClientMessage::Event(event) => {
                let outcome = self.world.client_event(slot, event, now);
                self.send_outcome(slot, outcome);
            }
            proto8::ClientMessage::Vehicle(input) => {
                self.world.apply_vehicle_input(slot, &input, now);
            }
            proto8::ClientMessage::NpcClaim(claims) => {
                if claims.is_empty() || claims.len() > 256 {
                    return;
                }
                let replies = self.world.npc_claim(slot, &claims, server_ms);
                if !replies.is_empty() {
                    self.send_reliable_message(slot, &proto8::ServerMessage::NpcClaimed(replies));
                }
            }
            proto8::ClientMessage::NpcStates(batch) => {
                if batch.states.len() <= 512 {
                    self.world.npc_states(slot, &batch, server_ms);
                }
            }
            proto8::ClientMessage::NpcGone { ids } => {
                if let Some(event) = self.world.npc_gone(slot, &ids) {
                    self.broadcast_event(event, now);
                }
            }
            proto8::ClientMessage::VoicePacket { sequence, opus } => {
                self.relay_voice(slot, player_id, sequence, opus, now);
            }
            proto8::ClientMessage::Hello { .. }
            | proto8::ClientMessage::Player(_)
            | proto8::ClientMessage::VoicePcm { .. } => {}
            // Protocol 9 appearance, damage and script messages need the full
            // game backend; the built-in world ignores them.
            proto8::ClientMessage::SetAppearance(_)
            | proto8::ClientMessage::Damage(_)
            | proto8::ClientMessage::ScriptEvent { .. } => {}
        }
    }

    fn relay_voice(&mut self, slot: u32, player_id: u64, sequence: u32, opus: Vec<u8>, now: u64) {
        if opus.is_empty() || opus.len() > proto8::VOICE_MAX_PACKET_BYTES {
            return;
        }
        let Some(session) = self.slots[slot as usize].as_mut() else {
            return;
        };
        if now.saturating_sub(session.last_voice_ms) < 15 {
            return;
        }
        session.last_voice_ms = now;
        let Some(me) = self.world.get(slot) else {
            return;
        };
        let voice = proto8::ServerMessage::VoicePacket {
            player_id,
            sequence,
            opus,
        };
        let Ok(bytes) = bincode::serialize(&voice) else {
            return;
        };
        let mut framed = Vec::with_capacity(bytes.len() + 1);
        framed.push(proto::KIND_APP8);
        framed.extend_from_slice(&bytes);
        let targets: Vec<u32> = self
            .world
            .active()
            .iter()
            .copied()
            .filter(|other| {
                if *other == slot {
                    return false;
                }
                let Some(peer) = self.world.get(*other) else {
                    return false;
                };
                let dx = peer.pos[0] - me.pos[0];
                let dy = peer.pos[1] - me.pos[1];
                let dz = peer.pos[2] - me.pos[2];
                dx * dx + dy * dy + dz * dz <= 60.0 * 60.0
            })
            .collect();
        for target_slot in targets {
            let Some(target) = self.slots[target_slot as usize].as_mut() else {
                continue;
            };
            if !target.joined {
                continue;
            }
            let _ = send_payload(target, &self.socket, &framed, now);
        }
    }

    /// Send every reliable event to every joined client, in order.
    fn broadcast_message(&mut self, message: proto8::ServerMessage, now: u64) {
        if self.cfg.protocol != Protocol::Game {
            return;
        }
        let Ok(bytes) = bincode::serialize(&message) else {
            return;
        };
        for session in self.slots.iter_mut().flatten() {
            if !session.joined {
                continue;
            }
            session
                .rel_tx
                .enqueue(proto::KIND_APP8, &bytes, session.rel_rx.ack(), now);
        }
    }

    fn broadcast_event(&mut self, event: proto8::WorldEvent, now: u64) {
        self.broadcast_message(proto8::ServerMessage::Event(event), now);
    }

    /// Tell every other joined client who just appeared, with the character and
    /// model the game needs to build the remote body. Welcome carries the peers
    /// that were already online; this covers the other direction and clients
    /// whose first Player frame had no appearance yet.
    fn announce_identity(&mut self, slot: u32) {
        let Some(view) = self.world.get(slot) else {
            return;
        };
        if view.character_hash == 0 && view.model == 0 {
            return;
        }
        let Some(session) = self
            .slots
            .get(slot as usize)
            .and_then(|session| session.as_ref())
        else {
            return;
        };
        let player = proto8::PlayerProfile {
            id: session.player_id,
            name: session.name.clone(),
            admin: false,
            balance: 0,
            level: 1,
            xp: 0,
            character_hash: view.character_hash,
            model: view.model,
        };
        for index in 0..self.slots.len() {
            if index == slot as usize {
                continue;
            }
            let joined = self.slots[index]
                .as_ref()
                .is_some_and(|session| session.joined);
            if joined {
                self.send_reliable_message(
                    index as u32,
                    &proto8::ServerMessage::Event(proto8::WorldEvent::PlayerJoined {
                        player: player.clone(),
                    }),
                );
            }
        }
    }

    fn send_outcome(&mut self, slot: u32, outcome: EventOutcome) {
        for event in outcome.reply {
            self.send_reliable_message(slot, &proto8::ServerMessage::Event(event));
        }
        let now = self.now_ms();
        for event in outcome.broadcast {
            self.broadcast_event(event, now);
        }
    }

    fn send_npc_snapshots(&mut self, now: u64) {
        // Compact clients do not decode protocol-8 application frames. Do not
        // spend 10 Hz of bandwidth on 8,000 bot sessions that cannot use them.
        if self.cfg.protocol != Protocol::Game {
            return;
        }
        // Every empty batch is still a serialized, encrypted datagram per
        // client. At 8,000 bots and 10 Hz that was 80,000 empty packets/s on
        // the main loop, competing with the real snapshot pass. If nobody has
        // claimed an NPC, do not send an empty population hint at all.
        if self.world.npcs.count() == 0 {
            return;
        }
        let server_ms = self.unix_start_ms + now;
        for index in 0..self.slots.len() {
            // Protocol 10 sessions get NPCs in their state frame.
            let wants_batch = self.slots[index]
                .as_ref()
                .is_some_and(|session| session.joined && session.state10.is_none());
            if !wants_batch {
                continue;
            }
            let Some(batch) = self.world.npc_snapshot(index as u32, server_ms) else {
                continue;
            };
            if batch.npcs.is_empty() {
                continue;
            }
            let Ok(bytes) = bincode::serialize(&proto8::ServerMessage::NpcSnapshot(batch)) else {
                continue;
            };
            let mut framed = Vec::with_capacity(bytes.len() + 1);
            framed.push(proto::KIND_APP8);
            framed.extend_from_slice(&bytes);
            let Some(session) = self.slots[index].as_mut() else {
                continue;
            };
            if let Ok(written) = send_payload(session, &self.socket, &framed, now) {
                self.counters.packets_out += 1;
                self.counters.bytes_out += written as u64;
            }
        }
    }

    fn sweep(&mut self, now: u64) {
        let connected: HashSet<u64> = self
            .slots
            .iter()
            .filter_map(|session| {
                session
                    .as_ref()
                    .filter(|session| session.joined)
                    .map(|session| session.player_id)
            })
            .collect();
        let events = self.world.sweep_vehicles(now, &connected);
        for event in events {
            self.broadcast_event(event, now);
        }
        let events = self.world.maintain_npcs(self.unix_start_ms + now);
        for event in events {
            self.broadcast_event(event, now);
        }
    }

    /// The backend's 10 Hz channel. Protocol 10 sessions get their NPCs in the
    /// state frame, so their `NpcSnapshot` messages are dropped here, and the
    /// call itself is skipped when every player is on protocol 10.
    fn send_periodic(&mut self, backend: &dyn GameBackend, now: u64) {
        let live10 = self.state10_live;
        let on10 = |session: &&Session| session.state10.is_some() && live10;
        let joined = || self.slots.iter().flatten().filter(|s| s.joined);
        if joined().next().is_some() && joined().all(|s| on10(&s)) {
            return;
        }
        let on_state10: HashSet<u64> = joined().filter(on10).map(|s| s.player_id).collect();
        let mut frames = backend.periodic();
        if !on_state10.is_empty() {
            let tag = NPC_SNAPSHOT_TAG.to_le_bytes();
            frames.retain(|frame| {
                !(frame.data.starts_with(&tag)
                    && frame.target.is_some_and(|id| on_state10.contains(&id)))
            });
        }
        self.emit_frames(frames, now);
    }

    /// Send backend application frames. A targeted frame resolves the
    /// authoritative player id to the current transport slot, so a recycled
    /// slot can never receive another player's event.
    /// Where a backend player's session is. The map is a hint: the session in
    /// that slot has the last word.
    fn slot_of_player(&self, player_id: u64) -> Option<usize> {
        let index = *self.player_slots.get(&player_id)? as usize;
        self.slots[index]
            .as_ref()
            .filter(|session| session.joined && session.player_id == player_id)
            .map(|_| index)
    }

    fn emit_frames(&mut self, frames: Vec<AppFrame>, now: u64) {
        for frame in frames {
            let targets: Vec<usize> = match frame.target {
                Some(player_id) => self.slot_of_player(player_id).into_iter().collect(),
                None => self
                    .slots
                    .iter()
                    .enumerate()
                    .filter_map(|(index, session)| {
                        session
                            .as_ref()
                            .filter(|session| session.joined)
                            .map(|_| index)
                    })
                    .collect(),
            };
            if targets.is_empty() {
                continue;
            }
            let mut unreliable = Vec::with_capacity(frame.data.len() + 1);
            if !frame.reliable {
                unreliable.push(proto::KIND_APP8);
                unreliable.extend_from_slice(&frame.data);
            }
            for index in targets {
                let Some(session) = self.slots[index].as_mut() else {
                    continue;
                };
                if !session.joined {
                    continue;
                }
                let sent = if frame.reliable {
                    session.rel_tx.enqueue(
                        proto::KIND_APP8,
                        &frame.data,
                        session.rel_rx.ack(),
                        now,
                    );
                    session.send_due_reliable(&self.socket, now).unwrap_or(0)
                } else {
                    send_payload(session, &self.socket, &unreliable, now).unwrap_or(0)
                };
                if sent > 0 {
                    self.counters.packets_out += 1;
                    self.counters.bytes_out += sent as u64;
                }
                if frame.close {
                    session.joined = false;
                    session.last_seen_ms = now.saturating_sub(SESSION_IDLE_MS);
                }
            }
        }
    }

    /// Mark the game Welcome acknowledged once its frame leaves the reliable
    /// window. Until then the session gets no snapshots: a client cannot use
    /// world state before it has the Welcome, and the extra sends are what
    /// starve the receive loop during a join wave.
    fn note_welcome_ack(&mut self, slot: u32, now: u64) {
        let Some(session) = self.slots[slot as usize].as_mut() else {
            return;
        };
        if session.welcome_acked || session.welcome_msg_id == u32::MAX {
            return;
        }
        if session.rel_tx.is_pending(session.welcome_msg_id) {
            return;
        }
        session.welcome_acked = true;
        let wait_us = now
            .saturating_sub(session.welcome_at_ms)
            .saturating_mul(1000);
        self.counters.welcome_acked += 1;
        self.counters.welcome_ack_us_total += wait_us;
        self.counters.welcome_ack_us_max = self.counters.welcome_ack_us_max.max(wait_us);
    }

    fn send_reliable_message(&mut self, slot: u32, message: &proto8::ServerMessage) {
        if self.cfg.protocol != Protocol::Game {
            return;
        }
        let Ok(bytes) = bincode::serialize(message) else {
            return;
        };
        let now = self.now_ms();
        let Some(session) = self.slots[slot as usize].as_mut() else {
            return;
        };
        if !session.joined {
            return;
        }
        session
            .rel_tx
            .enqueue(proto::KIND_APP8, &bytes, session.rel_rx.ack(), now);
        let _ = session.send_due_reliable(&self.socket, now);
    }

    fn on_init(&mut self, data: &[u8], addr: SocketAddr, now: u64) {
        let now_unix = (self.unix_start_ms + now) / 1000;
        let Ok(meta) = crypto::init_meta(data) else {
            return;
        };
        // Stateless cookie first: no slot, no queue entry and no ML-KEM work
        // happen until the claimed source has answered a challenge. A spoofed
        // source therefore fills no pending slot.
        if meta.cookie.len() != crypto::COOKIE_LEN {
            self.send_cookie_challenge(addr, now_unix);
            return;
        }
        if !crypto::verify_cookie(&self.cookie_secret, meta.cookie, addr, now_unix) {
            self.counters.cookie_failures += 1;
            self.send_cookie_challenge(addr, now_unix);
            return;
        }
        // A retried init for an already authenticated pending handshake can
        // resend its accept without doing the token check again.
        if let Some(pending) = self.pending.get(&addr) {
            if let Some(accept) = &pending.accept {
                let _ = self.socket.send_to(accept, addr);
            }
            return;
        }
        // A retry while the token check is in flight is ignored. The first
        // attempt already spent one slot in the per-IP budget.
        if self.verifying.contains(&addr) {
            return;
        }
        // Charge every new attempt to the per-IP budget before the token
        // check, so forged tokens cannot bypass admission control.
        if !self.allow_ip(addr.ip(), now) {
            self.counters.rate_limited += 1;
            return;
        }
        if let Some(jobs) = self.verify_jobs.clone() {
            // The queue is bounded. A full queue drops the init; the client
            // retries after 250 ms and nothing is allocated here.
            if self.verifying.len() >= self.verify_queue_cap {
                self.counters.verify_queue_full += 1;
            } else if jobs
                .try_send(VerifyJob {
                    addr,
                    init: data.to_vec(),
                })
                .is_ok()
            {
                self.verifying.insert(addr);
            }
            #[cfg(test)]
            if let Some(seen) = &self.verify_queue_seen {
                seen.fetch_add(1, Ordering::SeqCst);
            }
            return;
        }
        self.begin_handshake(addr, data.to_vec(), now);
    }

    fn send_cookie_challenge(&mut self, addr: SocketAddr, now_unix: u64) {
        let challenge = crypto::cookie_challenge(&self.cookie_secret, addr, now_unix);
        let _ = self.socket.send_to(&challenge, addr);
        self.counters.cookies_challenged += 1;
    }

    /// Reserve a slot and queue the ML-KEM job. Call only after a valid token
    /// check, or on an open server, so a bad token never owns a slot.
    fn begin_handshake(&mut self, addr: SocketAddr, init: Vec<u8>, now: u64) {
        let Some(slot) = self.alloc_slot() else {
            self.counters.handshake_failures += 1;
            return;
        };
        let conn = self.salt | slot;
        if self
            .jobs
            .try_send(Job {
                addr,
                slot,
                conn,
                init,
            })
            .is_err()
        {
            self.release_slot(slot);
            return;
        }
        self.pending.insert(
            addr,
            Pending {
                slot,
                conn,
                accept: None,
                handshake: None,
                created_ms: now,
                bad_confirms: 0,
            },
        );
    }

    fn drain_verify_results(&mut self, now: u64) {
        let Some(receiver) = self.verify_results.take() else {
            return;
        };
        while let Ok(result) = receiver.try_recv() {
            self.verifying.remove(&result.addr);
            match result.result {
                Ok(()) => {
                    if let Some(init) = result.init {
                        self.begin_handshake(result.addr, init, now);
                    }
                }
                Err(reason) => {
                    self.counters.join_rejected = self.counters.join_rejected.saturating_add(1);
                    let reject = crypto::reject_packet(reason);
                    let _ = self.socket.send_to(&reject, result.addr);
                }
            }
        }
        self.verify_results = Some(receiver);
    }

    fn on_confirm(&mut self, data: &[u8], addr: SocketAddr, now: u64) {
        if !self.pending.contains_key(&addr) {
            // A retransmitted confirm after the session exists: resend Welcome.
            // A game session joins through its Hello and nothing else: that is
            // where the version, the name and the account token are checked.
            // Answering here before the Hello used to admit the client as the
            // placeholder id `slot + 1`, which can be another online player.
            if let Some((slot, _)) = self.recent.get(&addr).copied() {
                // The client repeats its confirm until it has the Welcome, and
                // the reliable channel repeats the Welcome by itself. Another
                // copy only helps when the channel has nothing left to send.
                let resend = self.slots[slot as usize].as_ref().is_some_and(|session| {
                    session.addr == addr
                        && session.rel_tx.pending() == 0
                        && now.saturating_sub(session.last_welcome_ms) >= 1_000
                        && (session.joined || self.cfg.protocol == Protocol::Compact)
                });
                if resend {
                    self.send_welcome(slot, now);
                }
            }
            return;
        }
        let (handshake_ready, confirm_ok) = {
            let pending = self.pending.get(&addr).expect("checked above");
            (
                pending.handshake.is_some(),
                pending
                    .handshake
                    .as_ref()
                    .map(|handshake| handshake.verify_confirm(data))
                    .unwrap_or(false),
            )
        };
        if !handshake_ready {
            let pending = self.pending.remove(&addr).expect("checked above");
            self.release_slot(pending.slot);
            return;
        }
        if !confirm_ok {
            // Keep the pending handshake for a retried confirm. Deleting it on
            // one corrupted datagram used to dead-end the client: it retried
            // the confirm, but the server no longer had the keys.
            self.counters.handshake_failures += 1;
            let mut give_up = false;
            if let Some(pending) = self.pending.get_mut(&addr) {
                pending.bad_confirms = pending.bad_confirms.saturating_add(1);
                give_up = pending.bad_confirms >= 3;
            }
            if give_up {
                let pending = self.pending.remove(&addr).expect("still pending");
                self.release_slot(pending.slot);
            }
            return;
        }
        let pending = self.pending.remove(&addr).expect("checked above");
        let handshake = pending.handshake.expect("checked above");
        let mut session = Session::new(
            pending.conn,
            pending.slot,
            addr,
            handshake.name.clone(),
            handshake.keys(),
            now,
            self.cfg.snapshot_hz,
            self.cfg.rekey_records,
        );
        session.rel_tx = ReliableTx::with_policy(self.cfg.reliable);
        if let Some(link) = &self.shard {
            // Globally unique across the region: the id travels with handoffs.
            session.player_id = link.player_id_for(pending.slot);
        }
        if self.backend.is_some() {
            // The backend names its players. Until it does, this is nobody.
            session.player_id = 0;
        }
        self.slots[pending.slot as usize] = Some(session);
        // The session now owns the slot; do not put it back on the free list.
        self.reserved[pending.slot as usize] = false;
        self.recent.insert(addr, (pending.slot, now));
        self.counters.handshakes += 1;
        self.live_sessions += 1;
        self.counters.sessions_peak = self.counters.sessions_peak.max(self.live_sessions);
        if self.cfg.protocol == Protocol::Compact {
            self.send_welcome(pending.slot, now);
        }
    }

    fn drain_results(&mut self, now: u64) {
        while let Ok(result) = self.results.try_recv() {
            let Some(pending) = self.pending.get_mut(&result.addr) else {
                // The handshake timed out and the slot may already belong to a
                // newer pending handshake. Never free a slot from a stale job.
                continue;
            };
            if pending.slot != result.slot || pending.conn != result.conn {
                continue;
            }
            match result.handshake {
                Some(handshake) => {
                    let accept = handshake.accept().to_vec();
                    let _ = self.socket.send_to(&accept, result.addr);
                    pending.accept = Some(accept);
                    pending.handshake = Some(handshake);
                }
                None => {
                    self.pending.remove(&result.addr);
                    self.release_slot(result.slot);
                    self.counters.handshake_failures += 1;
                }
            }
            let _ = now;
        }
    }

    fn send_welcome(&mut self, slot: u32, now: u64) {
        if let Some(backend) = self.backend.clone() {
            let player_id = self.slots[slot as usize]
                .as_ref()
                .map(|session| session.player_id)
                .unwrap_or(0);
            let Some(welcome) = backend.welcome(player_id) else {
                return;
            };
            if welcome.len() > crate::session::MAX_RELIABLE_BODY {
                self.counters.send_errors += 1;
                return;
            }
            let Some(session) = self.slots[slot as usize].as_mut() else {
                return;
            };
            session.welcome_acked = false;
            session.welcome_at_ms = now;
            session.welcome_msg_id = session
                .rel_tx
                .enqueue(proto::KIND_WELCOME8, &welcome, session.rel_rx.ack(), now);
            self.counters.welcome_sent += 1;
            session.joined = true;
            session.last_welcome_ms = now;
            let _ = session.send_due_reliable(&self.socket, now);
            return;
        }
        let protocol = self.cfg.protocol;
        let player_id = self.slots[slot as usize]
            .as_ref()
            .map(|session| session.player_id)
            .unwrap_or(slot as u64 + 1);
        let tick_hz = self.cfg.tick_hz.min(u16::MAX as u32) as u16;
        let snap_hz = self.cfg.snapshot_hz.min(u16::MAX as u32) as u16;
        let server_name = self.cfg.server_name.clone();
        let mut peers = Vec::new();
        // The welcome carries at most 64 peers; snapshots carry the rest.
        // Stop the scan at the same cap. Scanning every slot for every join is
        // quadratic, and welcome is sent from the main packet loop.
        if protocol != Protocol::Compact {
            for (index, other) in self.slots.iter().enumerate() {
                if index == slot as usize {
                    continue;
                }
                if peers.len() >= proto8::MAX_WELCOME_PEERS {
                    break;
                }
                let Some(other) = other else {
                    continue;
                };
                if !other.joined {
                    continue;
                }
                let Some(view) = self.world.get(index as u32) else {
                    continue;
                };
                peers.push(proto8::PlayerProfile {
                    id: other.player_id,
                    name: other.name.clone(),
                    admin: false,
                    balance: 0,
                    level: 1,
                    xp: 0,
                    character_hash: view.character_hash,
                    model: view.model,
                });
            }
        }
        let Some(session) = self.slots[slot as usize].as_mut() else {
            return;
        };
        if protocol == Protocol::Compact {
            let welcome = Welcome {
                player_id,
                tick_hz,
                snapshot_hz: snap_hz,
                server_name,
            };
            session.rel_tx.enqueue(
                proto::KIND_WELCOME,
                &welcome.encode(),
                session.rel_rx.ack(),
                now,
            );
        } else {
            let body = proto8::welcome_with_peers(
                player_id,
                tick_hz,
                snap_hz,
                &server_name,
                peers,
                self.world_snapshot,
            );
            if body.len() > crate::session::MAX_RELIABLE_BODY {
                self.counters.send_errors += 1;
                return;
            }
            session
                .rel_tx
                .enqueue(proto::KIND_WELCOME8, &body, session.rel_rx.ack(), now);
        }
        session.joined = true;
        session.last_welcome_ms = now;
        if let Ok(_) = session.send_due_reliable(&self.socket, now) {}
        // A welcome already contains the capped peer list, and snapshots carry
        // every visible player. Do not send one reliable PlayerJoined per peer:
        // at large joins that is O(n^2) sends in the main loop, which stalls
        // snapshots and inputs long enough for the idle sweep to drop the swarm.
    }

    fn send_snapshots(&mut self, now: u64) {
        // Split the work over live sessions, not over slots: slots fill from
        // zero, so a split over all 8,192 gave 2,000 players to one worker.
        let mut live: Vec<(u32, &mut Session)> = self
            .slots
            .iter_mut()
            .enumerate()
            .filter_map(|(slot, session)| {
                let session = session.as_mut()?;
                (session.confirmed && session.joined).then_some((slot as u32, session))
            })
            .collect();
        let threads = self
            .cfg
            .snapshot_threads
            .clamp(1, 32)
            .min(live.len().div_ceil(MIN_SESSIONS_PER_WORKER).max(1));
        let span = tracing::debug_span!("snapshot_pass", sessions = live.len(), threads);
        let _enter = span.enter();
        let pass_start = Instant::now();
        let server_ms = self.unix_start_ms + now;
        self.pass_number = self.pass_number.wrapping_add(1);

        let state10 = live.iter().filter(|(_, s)| s.state10.is_some()).count();
        let mut shared = None;
        if state10 > 0 {
            shared = match &self.backend {
                Some(backend) => backend.snapshot_frame(),
                None => Some(Arc::new(StateFrame::build(self.world.raw_state(
                    now,
                    server_ms,
                    self.world_snapshot,
                )))),
            };
            let build_us = pass_start.elapsed().as_micros() as u64;
            self.counters.state10_builds += 1;
            self.counters.state10_build_us += build_us;
            let max = &mut self.counters.state10.build_us_max;
            *max = (*max).max(build_us);
            if shared.is_none() && self.state10_live {
                tracing::warn!(
                    sessions = state10,
                    "backend gave no state frame; protocol 10 sessions get full snapshots"
                );
            }
        }
        self.state10_live = shared.is_some();

        // The built-in world's own frame is only for sessions that still use it.
        let legacy_world = self.backend.is_none() && (state10 < live.len() || shared.is_none());
        let frame = if legacy_world {
            self.world.rebuild_grid();
            self.world.frame(now)
        } else {
            crate::world::Frame::default()
        };
        let pass = Pass {
            sock: &self.socket,
            cfg: &self.cfg,
            frame: &frame,
            shared: shared.as_ref(),
            number: self.pass_number,
            backend: self.backend.as_deref(),
            now,
            server_ms,
            world_snapshot: self.world_snapshot,
        };
        let mut total = PassStats::default();
        if threads == 1 {
            let mut worker = Worker::default();
            send_chunk(&pass, &mut live, &mut worker);
            total = worker.stats;
        } else {
            // Workers take the next few sessions when they are done with the
            // last ones. With one fixed share each, the pass took as long as
            // the worker that the system gave the least time.
            let shares = Mutex::new(live.chunks_mut(SESSIONS_PER_SHARE));
            let work = || {
                let mut worker = Worker::default();
                loop {
                    // Not `while let`: that would hold the lock while sending.
                    let share = shares.lock().expect("a sender panicked").next();
                    let Some(share) = share else {
                        return worker.stats;
                    };
                    send_chunk(&pass, share, &mut worker);
                }
            };
            std::thread::scope(|scope| {
                let handles: Vec<_> = (1..threads).map(|_| scope.spawn(&work)).collect();
                total = work();
                for handle in handles {
                    total.add(&handle.join().expect("sender panicked"));
                }
            });
        }
        self.counters.priority_snapshots += total.prioritized;
        self.counters.packets_out += total.sent;
        self.counters.bytes_out += total.bytes;
        self.counters.snapshots_sent += total.sent;
        self.counters.send_errors += total.errors;
        self.counters.delta_snapshots += total.deltas;
        self.counters.compressed_snapshots += total.compressed;
        self.counters.state10.add(&total.state10);
        let elapsed = pass_start.elapsed();
        self.pass_times.record(elapsed);
        self.snapshot_pass_last_ms = elapsed.as_millis() as u64;
        self.snapshot_pass_max_ms = self.snapshot_pass_max_ms.max(self.snapshot_pass_last_ms);
    }

    fn send_reliable(&mut self, now: u64) {
        let mut sent = 0u64;
        for slot in self.slots.iter_mut().flatten() {
            if slot.rel_tx.pending() == 0 {
                continue;
            }
            if let Ok(bytes) = slot.send_due_reliable(&self.socket, now) {
                if bytes > 0 {
                    sent += 1;
                    self.counters.packets_out += 1;
                    self.counters.bytes_out += bytes as u64;
                }
            }
        }
        let _ = sent;
    }

    fn housekeeping(&mut self, now: u64) {
        let expired: Vec<SocketAddr> = self
            .pending
            .iter()
            .filter(|(_, p)| now.saturating_sub(p.created_ms) > PENDING_TTL_MS)
            .map(|(addr, _)| *addr)
            .collect();
        for addr in expired {
            if let Some(pending) = self.pending.remove(&addr) {
                self.release_slot(pending.slot);
            }
        }
        let mut stale_slots = Vec::new();
        let mut stale_players = Vec::new();
        for slot in 0..self.slots.len() {
            let overflow = self.slots[slot].as_ref().and_then(|s| {
                // A join wave delays the server's own packet loop, so a Welcome
                // can stay unacknowledged past the stall limit while the client
                // is alive and sending. Keep a live session; only an essential
                // queue overflow, an idle session or a silent stalled one closes.
                let quiet_ms = now.saturating_sub(s.last_seen_ms);
                let queue = s.rel_tx.queue_overflowed();
                let stall = s.rel_tx.stall_overflowed();
                let live = stall && !queue && quiet_ms <= 5_000;
                (s.rel_tx.overflowed() && !live && quiet_ms <= SESSION_IDLE_MS)
                    .then_some((queue, stall))
            });
            if let Some((queue, stall)) = overflow {
                // The ordered channel can no longer keep its promise. Close
                // instead of stalling.
                self.counters.reliable_overflow_closed += 1;
                self.counters.reliable_queue_overflow_closed += queue as u64;
                self.counters.reliable_stall_closed += stall as u64;
            }
            let Some(reason) = self.slots[slot].as_ref().and_then(|s| {
                if s.leaving {
                    Some("left")
                } else if now.saturating_sub(s.last_seen_ms) > SESSION_IDLE_MS {
                    Some("silent")
                } else if let Some((queue, _)) = overflow {
                    Some(if queue {
                        "too many unconfirmed messages"
                    } else {
                        "not confirming messages"
                    })
                } else {
                    None
                }
            }) else {
                continue;
            };
            let Some(session) = self.slots[slot].take() else {
                continue;
            };
            if let Some(link) = self.shard.as_mut() {
                link.on_session_closed(
                    session.player_id,
                    session.slot,
                    self.unix_start_ms + now,
                );
            }
            self.counters.retired_reliable.add(&session.rel_tx.stats);
            if let Some(interest) = &session.interest {
                self.counters.retired_interest.add(&interest.stats);
            }
            self.live_sessions = self.live_sessions.saturating_sub(1);
            tracing::info!(
                player = session.player_id,
                joined = session.joined,
                addr = %session.addr,
                seconds = now.saturating_sub(session.created_ms) / 1000,
                silent_ms = now.saturating_sub(session.last_seen_ms),
                unconfirmed = session.rel_tx.pending(),
                "session closed: {reason}"
            );
            stale_slots.push(session.slot);
            if session.joined {
                stale_players.push(session.player_id);
            }
            if self.player_slots.get(&session.player_id) == Some(&session.slot) {
                self.player_slots.remove(&session.player_id);
            }
            self.push_free(session.slot);
        }
        if !stale_slots.is_empty() {
            if let Some(backend) = self.backend.clone() {
                for player_id in stale_players {
                    let frames = backend.leave(player_id);
                    self.emit_frames(frames, now);
                }
            } else {
                // One pass over the surviving players, not one per timed-out
                // session: a mass disconnect must not make housekeeping O(n²).
                let leaving = self
                    .world
                    .leave_many(&stale_slots, now, self.unix_start_ms + now);
                for event in leaving {
                    self.broadcast_event(event, now);
                }
            }
        }
        self.recent
            .retain(|_, (_, created)| now.saturating_sub(*created) <= PENDING_TTL_MS);
        let joined = self
            .slots
            .iter()
            .filter(|session| session.as_ref().is_some_and(|session| session.joined))
            .count();
        self.players.store(joined as u32, Ordering::Relaxed);
        let cutoff = now.saturating_sub(2000);
        self.ip_rate.retain(|_, (start, _)| *start >= cutoff);
        if self.ip_rate.len() > 65_536 {
            self.ip_rate.clear();
        }
    }

    fn allow_ip(&mut self, ip: IpAddr, now: u64) -> bool {
        if self.cfg.handshakes_per_ip == 0 {
            return true;
        }
        let entry = self.ip_rate.entry(ip).or_insert((now, 0));
        if now.saturating_sub(entry.0) >= 1000 {
            *entry = (now, 0);
        }
        entry.1 += 1;
        entry.1 <= self.cfg.handshakes_per_ip
    }

    fn alloc_slot(&mut self) -> Option<u32> {
        while let Some(slot) = self.free.pop() {
            let index = slot as usize;
            if index >= self.slots.len() {
                continue;
            }
            if self.slots[index].is_none() && !self.reserved[index] {
                self.reserved[index] = true;
                return Some(slot);
            }
        }
        None
    }

    /// Release a slot owned by a pending handshake. It is an error to call
    /// this for a slot that a session owns: the session keeps the slot.
    fn release_slot(&mut self, slot: u32) {
        let index = slot as usize;
        if index >= self.slots.len() || !self.reserved[index] {
            return;
        }
        self.reserved[index] = false;
        self.push_free(slot);
    }

    fn push_free(&mut self, slot: u32) {
        let index = slot as usize;
        if index < self.slots.len() && self.slots[index].is_none() && !self.reserved[index] {
            self.free.push(slot);
        }
    }
}

/// A worker thread costs more to start than this many sessions cost to serve.
const MIN_SESSIONS_PER_WORKER: usize = 16;
/// How many sessions a snapshot worker takes at a time.
const SESSIONS_PER_SHARE: usize = 64;

/// One snapshot worker's buffers, reused from session to session, and its sums.
#[derive(Default)]
struct Worker {
    plain: Vec<u8>,
    scratch: Scratch,
    candidates: Vec<crate::interest::Candidate>,
    stats: PassStats,
}

/// The bincode variant index of `ServerMessage::NpcSnapshot`.
const NPC_SNAPSHOT_TAG: u32 = 8;

/// Everything the snapshot workers of one pass share, read-only.
struct Pass<'a> {
    sock: &'a UdpSocket,
    cfg: &'a ServerConfig,
    frame: &'a crate::world::Frame,
    /// The protocol 10 frame. `None` when no session needs it.
    shared: Option<&'a Arc<StateFrame>>,
    number: u32,
    backend: Option<&'a dyn GameBackend>,
    now: u64,
    server_ms: u64,
    world_snapshot: proto8::WorldSnapshot,
}

fn send_chunk(pass: &Pass, sessions: &mut [(u32, &mut Session)], worker: &mut Worker) {
    let Pass {
        sock,
        cfg,
        frame,
        shared,
        number,
        backend,
        now,
        server_ms,
        world_snapshot,
    } = *pass;
    let Worker {
        plain,
        scratch,
        candidates,
        stats,
    } = worker;
    for (slot, session) in sessions.iter_mut() {
        let slot = *slot;
        let session: &mut Session = session;
        // Do not send world state before the client has the Welcome. During a
        // join wave these writes are wasted and keep the receive loop from
        // reading the Acknowledgements that unblock the reliable channel.
        if cfg.protocol == Protocol::Game && !session.welcome_acked {
            continue;
        }
        // A session whose player moved to another shard keeps its view only
        // while the client still talks to it: once the client has gone quiet
        // for a second it has moved, and every frame would be a wasted
        // keyframe (no acknowledgements come back).
        let quiet_ms = now.saturating_sub(session.last_seen_ms);
        if session.transfer_out && quiet_ms > 1_000 {
            continue;
        }
        // A prioritized viewer that has sent nothing (inputs, acks, pings) for
        // two seconds is gone or stalled. Without its acks every frame would be
        // a keyframe until the idle sweep closes it: pause until it talks.
        if session.priority_enabled && quiet_ms > 2_000 {
            continue;
        }
        let mut was_delta = false;
        let mut was_compressed = false;
        let result = match cfg.protocol {
            Protocol::Compact if session.priority_enabled => {
                if !session.flow.try_snapshot(now) {
                    continue;
                }
                match build_priority(cfg, frame, session, slot, server_ms, candidates) {
                    Some(pframe) => {
                        pframe.encode_into(plain);
                        let result = send_payload(session, sock, plain, now);
                        stats.prioritized += result.is_ok() as u64;
                        result
                    }
                    None => continue,
                }
            }
            Protocol::Compact => {
                // Gate before building and encrypting. A pacer skip must not
                // pay the full snapshot cost; that cost is visible in tick.
                if !session.flow.try_snapshot(now) {
                    continue;
                }
                // Keep the old byte builder for plain clients. Delta and
                // compression clients pay for a decoded snapshot value because
                // they need the previous frame to diff against.
                if !session.delta_enabled && !session.compress_enabled {
                    if !frame.snapshot_into(slot, cfg.radius_m, cfg.max_entities, now, plain) {
                        continue;
                    }
                    session.send_plain(sock, TYPE_DATA, plain, now)
                } else {
                    let Some(snapshot) =
                        frame.snapshot_view(slot, cfg.radius_m, cfg.max_entities, now)
                    else {
                        continue;
                    };
                    // The base is the newest snapshot the client confirmed.
                    // The client stores recent frames and applies the delta to
                    // that exact base, so a lost ACK does not stall the chain
                    // and a value that changes and changes back stays correct.
                    let base = session
                        .snapshot_acked
                        .then(|| {
                            session
                                .snapshot_history
                                .iter()
                                .rev()
                                .find(|sent| sent.tick == session.snapshot_ack_tick)
                        })
                        .flatten();
                    // An ACK that stayed in flight longer than the history
                    // window must not pin every later frame to a keyframe.
                    let acked_base_lost = session.snapshot_acked && base.is_none();
                    if acked_base_lost {
                        session.snapshot_acked = false;
                    }
                    let keyframe = !session.delta_enabled
                        || base.is_none()
                        || session.force_keyframe
                        || session.snapshot_frames >= proto::KEYFRAME_INTERVAL;
                    let mut delta = false;
                    if keyframe {
                        snapshot.encode_into(plain);
                        session.snapshot_frames = 0;
                    } else {
                        proto::encode_delta(base.expect("checked above"), &snapshot, plain);
                        session.snapshot_frames += 1;
                        delta = true;
                    }
                    session.snapshot_history.push_back(snapshot);
                    while session.snapshot_history.len() > crate::session::SNAPSHOT_HISTORY {
                        session.snapshot_history.pop_front();
                    }
                    session.force_keyframe = false;
                    was_delta = delta;
                    if session.compress_enabled {
                        let packed = proto::compress(plain);
                        if !packed.is_empty() && packed.len() + 1 < plain.len() {
                            let mut framed = Vec::with_capacity(packed.len() + 1);
                            framed.push(if delta {
                                proto::KIND_SNAPSHOT_DELTA_Z
                            } else {
                                proto::KIND_SNAPSHOT_Z
                            });
                            framed.extend_from_slice(&packed);
                            let result = session.send_plain(sock, TYPE_DATA, &framed, now);
                            was_compressed = result.is_ok();
                            result
                        } else {
                            session.send_plain(sock, TYPE_DATA, plain, now)
                        }
                    } else {
                        session.send_plain(sock, TYPE_DATA, plain, now)
                    }
                }
            }
            // Protocol 10: no backend call and no lock in here.
            Protocol::Game if shared.is_some() && session.state10.is_some() => {
                let (Some(shared), Some(mut encoder)) = (shared, session.state10.take()) else {
                    continue;
                };
                if !session.flow.try_snapshot(now) {
                    session.state10 = Some(encoder);
                    continue;
                }
                let before = encoder.stats;
                let encoded = encoder.encode(
                    shared,
                    number,
                    session.player_id,
                    &cfg.state_limits,
                    now,
                    session.flow.rtt_ms() as u64,
                    scratch,
                    plain,
                );
                let after = encoder.stats;
                session.state10 = Some(encoder);
                // Joined but not in the world yet, or just left it.
                let Some(encoded) = encoded else {
                    continue;
                };
                let one = &mut stats.state10;
                one.key_resends += after.key_resends - before.key_resends;
                one.shrunk += after.shrunk - before.shrunk;
                one.header_bytes += encoded.bytes.header as u64;
                one.player_bytes += encoded.bytes.players as u64;
                one.vehicle_bytes += encoded.bytes.vehicles as u64;
                one.npc_bytes += encoded.bytes.npcs as u64;
                if encoded.keyframe {
                    one.keyframes += 1;
                    one.key_bytes += plain.len() as u64;
                } else {
                    one.deltas += 1;
                    one.delta_bytes += plain.len() as u64;
                }
                was_delta = !encoded.keyframe;
                send_payload(session, sock, plain, now)
            }
            Protocol::Game if backend.is_some() => {
                if !session.flow.try_snapshot(now) {
                    continue;
                }
                let Some(body) = backend.and_then(|backend| backend.snapshot(session.player_id))
                else {
                    continue;
                };
                plain.clear();
                plain.push(proto::KIND_SNAPSHOT8);
                plain.extend_from_slice(&body);
                send_payload(session, sock, plain, now)
            }
            Protocol::Game => {
                if !session.flow.try_snapshot(now) {
                    continue;
                }
                let Some(me) = frame.get(slot) else {
                    continue;
                };
                let nearby = frame.nearby(slot, cfg.radius_m, cfg.max_entities);
                let vehicles = frame.nearby_vehicles(
                    proto8::to_game_position(me.pos),
                    cfg.radius_m,
                    cfg.max_entities,
                    me.vehicle_id,
                );
                let body = proto8::snapshot(
                    frame.tick,
                    server_ms,
                    now,
                    world_snapshot,
                    me,
                    &nearby,
                    &vehicles,
                );
                plain.clear();
                plain.push(proto::KIND_SNAPSHOT8);
                plain.extend_from_slice(&body);
                send_payload(session, sock, plain, now)
            }
        };
        match result {
            Ok(n) => {
                session.snapshots_sent += 1;
                stats.sent += 1;
                stats.bytes += n as u64;
                stats.deltas += was_delta as u64;
                stats.compressed += was_compressed as u64;
            }
            Err(error) => {
                stats.errors += 1;
                tracing::debug!(player = session.player_id, %error, "snapshot send failed");
            }
        }
    }
}

/// Plan and build one prioritized snapshot for a session. Runs on the sender
/// thread that owns the session for this pass.
fn build_priority(
    cfg: &ServerConfig,
    frame: &crate::world::Frame,
    session: &mut Session,
    slot: u32,
    server_ms: u64,
    candidates: &mut Vec<crate::interest::Candidate>,
) -> Option<proto::PFrame> {
    let me = frame.get(slot)?;
    let origin = me.pos;
    let interest = &cfg.interest;
    frame.interest_candidates(slot, origin, interest.radius_m, candidates);
    let viewer = session
        .interest
        .get_or_insert_with(|| Box::new(crate::interest::ViewerState::new()));
    let acked = session.snapshot_acked.then_some(session.snapshot_ack_tick);
    let nack = std::mem::take(&mut session.force_keyframe);
    let tick = frame.tick as u32;
    let plan = viewer.plan(
        interest,
        tick,
        candidates,
        &|id| frame.member_now(origin, id),
        &frame.renames,
        acked,
        nack,
    );
    let decimetres = interest.decimetres();
    let unit = if decimetres { 10.0 } else { 100.0 };
    let quantize = |metres: f32| -> i16 {
        let value = (metres * unit).round();
        value.clamp(i16::MIN as f32, i16::MAX as f32) as i16
    };
    let mut pframe = proto::PFrame {
        tick,
        server_ms,
        base_tick: plan.base_tick,
        flags: if plan.keyframe {
            proto::PFRAME_KEYFRAME
        } else {
            0
        } | if decimetres {
            proto::PFRAME_DECIMETRES
        } else {
            0
        },
        self_pos: origin,
        renamed: plan
            .renamed
            .iter()
            .map(|(from, to)| (*from as u16, *to as u16))
            .collect(),
        removed: plan.removed.iter().map(|id| *id as u16).collect(),
        updates: Vec::with_capacity(plan.updates.len()),
    };
    for id in &plan.updates {
        let Some(entity) = frame.entity(*id) else {
            continue;
        };
        let moving = crate::world::speed(entity.vel) > 0.25;
        pframe.updates.push(proto::PEntity {
            id: *id as u16,
            rel: [
                quantize(entity.pos[0] - origin[0]),
                quantize(entity.pos[1] - origin[1]),
                quantize(entity.pos[2] - origin[2]),
            ],
            yaw: proto::quantize_yaw(entity.yaw),
            flags: crate::world::gait(entity.flags),
            vel: moving.then(|| {
                [
                    proto::quantize_vel(entity.vel[0]),
                    proto::quantize_vel(entity.vel[1]),
                    proto::quantize_vel(entity.vel[2]),
                ]
            }),
        });
    }
    Some(pframe)
}

/// Send one application message, splitting it into unreliable fragments when
/// it does not fit a datagram. Returns the bytes written.
fn send_payload(
    session: &mut Session,
    sock: &UdpSocket,
    framed: &[u8],
    now_ms: u64,
) -> io::Result<usize> {
    use crate::packet::MAX_PLAIN;
    if framed.len() <= MAX_PLAIN {
        return session.send_plain(sock, TYPE_DATA, framed, now_ms);
    }
    let chunk = MAX_PLAIN - proto::FRAG_HDR;
    let count = framed.len().div_ceil(chunk);
    if count > proto::MAX_FRAGMENTS as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "message too large",
        ));
    }
    let msg_id = session.frag_msg;
    session.frag_msg = session.frag_msg.wrapping_add(1);
    let mut total = 0usize;
    let mut packet = Vec::with_capacity(MAX_PLAIN);
    for index in 0..count {
        let from = index * chunk;
        let to = (from + chunk).min(framed.len());
        proto::encode_frag(
            msg_id,
            index as u16,
            count as u16,
            framed.len() as u32,
            &framed[from..to],
            &mut packet,
        );
        total += session.send_plain(sock, TYPE_DATA, &packet, now_ms)?;
    }
    Ok(total)
}

fn pnet_core_protocol_version() -> u16 {
    crate::PROTOCOL8_VERSION
}

/// Publish this server to the master registry. Failures are logged, never
/// fatal: a master outage must not stop the game server.
fn spawn_heartbeat(mut heartbeat: HeartbeatConfig, players: Arc<AtomicU32>, max_players: u32) {
    thread::spawn(move || {
        let interval = Duration::from_secs(heartbeat.interval_secs.max(10));
        let auto_address = heartbeat.address.is_none();
        let mut next_detect = Instant::now();
        let mut last_detect_failed = false;
        let mut last_ok: Option<bool> = None;
        loop {
            if auto_address && Instant::now() >= next_detect {
                match detect_public_ip() {
                    Ok(ip) => {
                        let address = SocketAddr::new(ip, heartbeat.port).to_string();
                        if heartbeat.address.as_deref() != Some(address.as_str()) {
                            if heartbeat.address.is_some() {
                                eprintln!("pnet heartbeat public address changed to {address}");
                            } else {
                                eprintln!("pnet heartbeat detected public address {address}");
                            }
                            heartbeat.address = Some(address);
                            last_ok = None;
                        }
                        last_detect_failed = false;
                        next_detect = Instant::now() + Duration::from_secs(300);
                    }
                    Err(error) => {
                        if heartbeat.address.is_none() {
                            if last_ok != Some(false) {
                                eprintln!("pnet heartbeat public IP detection failed: {error:#}");
                            }
                            last_ok = Some(false);
                            next_detect = Instant::now() + interval;
                            thread::sleep(interval);
                            continue;
                        }
                        if !last_detect_failed {
                            eprintln!(
                                "pnet heartbeat public IP refresh failed, keeping {}: {error:#}",
                                heartbeat.address.as_deref().unwrap_or("")
                            );
                        }
                        last_detect_failed = true;
                        next_detect = Instant::now() + Duration::from_secs(60);
                    }
                }
            }
            let count = players.load(Ordering::Relaxed);
            let result = heartbeat_once(&heartbeat, count, max_players);
            let address = heartbeat.address.as_deref().unwrap_or("");
            match (&result, last_ok) {
                (Ok(()), Some(true)) => {}
                (Ok(()), _) => eprintln!("pnet heartbeat accepted for {address} ({count} players)"),
                (Err(_error), Some(false)) => {}
                (Err(error), _) => eprintln!("pnet heartbeat failed: {error:#}"),
            }
            last_ok = Some(result.is_ok());
            thread::sleep(interval);
        }
    });
}

fn detect_public_ip() -> Result<IpAddr> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(6))
        .build();
    let response = agent
        .get("https://api.ipify.org")
        .call()
        .context("public IP lookup failed")?;
    parse_public_ip_response(&response.into_string().context("read public IP response")?)
}

fn parse_public_ip_response(body: &str) -> Result<IpAddr> {
    let ip: IpAddr = body
        .trim()
        .parse()
        .context("public IP service returned an invalid address")?;
    if !crate::is_public_ip(ip) {
        bail!("public IP service returned a non-public address");
    }
    Ok(ip)
}

fn heartbeat_once(heartbeat: &HeartbeatConfig, players: u32, max_players: u32) -> Result<()> {
    let url = heartbeat.master_url.trim().trim_end_matches('/');
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        bail!("master URL must start with http:// or https:// (got {url})");
    }
    let address = heartbeat
        .address
        .as_deref()
        .map(str::trim)
        .filter(|address| !address.is_empty())
        .context("registry public address is not known yet")?;
    let body = serde_json::json!({
        "name": heartbeat.name,
        "address": address,
        "region": heartbeat.region,
        "version": heartbeat.version,
        "players": players,
        "maxPlayers": max_players,
        "transport": heartbeat.transport,
        "pnetPublicKey": heartbeat.public_key,
    })
    .to_string();
    let endpoint = format!("{url}/v1/servers/heartbeat");
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_write(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(8))
        // Do not follow a redirect that could move a heartbeat to cleartext.
        .redirects(0)
        .build();
    let mut request = agent
        .post(&endpoint)
        .set("Content-Type", "application/json");
    let token = heartbeat.token.trim();
    if !token.is_empty() {
        if token.contains(['\r', '\n']) {
            bail!("registry token must not contain line breaks");
        }
        request = request.set("Authorization", &format!("Bearer {token}"));
    }
    if let Some(official) = heartbeat
        .official_token
        .as_deref()
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        if official.contains(['\r', '\n']) {
            bail!("official registry token must not contain line breaks");
        }
        request = request.set("X-Praetor-Official-Token", official);
    }
    match request.send_string(&body) {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(status, response)) => {
            let detail = response.into_string().unwrap_or_default();
            let detail = detail.trim();
            bail!(
                "master returned HTTP {status}{}",
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            )
        }
        Err(ureq::Error::Transport(error)) => Err(anyhow::anyhow!(
            "master request failed over {endpoint}: {error}"
        )),
    }
}

fn random_secret() -> [u8; 32] {
    let mut out = [0u8; 32];
    getrandom::getrandom(&mut out).expect("rng");
    out
}

fn random_nonce() -> [u8; 16] {
    let mut out = [0u8; 16];
    getrandom::getrandom(&mut out).expect("rng");
    out
}

fn random_salt() -> u32 {
    loop {
        let mut bytes = [0u8; 4];
        getrandom::getrandom(&mut bytes).expect("rng");
        let salt = u32::from_le_bytes(bytes) & !SLOT_MASK;
        if salt != 0 {
            return salt;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::game_backend::JoinTicket;

    struct TestBackend;

    impl GameBackend for TestBackend {
        fn join(&self, slot: u32, name: &str, _token: &str) -> Result<JoinTicket, String> {
            Ok(JoinTicket {
                player_id: slot as u64 + 1,
                name: name.into(),
                welcome: proto8::welcome(slot as u64 + 1, 30, 20, "Test"),
                frames: Vec::new(),
            })
        }

        fn leave(&self, _player_id: u64) -> Vec<AppFrame> {
            Vec::new()
        }

        fn message(&self, _player_id: u64, _data: &[u8]) -> Vec<AppFrame> {
            Vec::new()
        }

        fn welcome(&self, player_id: u64) -> Option<Vec<u8>> {
            Some(proto8::welcome(player_id, 30, 20, "Test"))
        }

        fn snapshot(&self, _player_id: u64) -> Option<Vec<u8>> {
            Some(vec![0])
        }

        fn tick(&self) -> Vec<AppFrame> {
            Vec::new()
        }

        fn periodic(&self) -> Vec<AppFrame> {
            Vec::new()
        }
    }

    fn test_server() -> Server {
        Server::new(
            ServerConfig {
                bind: "127.0.0.1".into(),
                port: 0,
                max_sessions: 4,
                protocol: Protocol::Game,
                quiet: true,
                snapshot_threads: 2,
                handshake_workers: 1,
                backend: Some(Arc::new(TestBackend)),
                ..Default::default()
            },
            vec![0u8; crypto::SERVER_SK_LEN],
        )
        .unwrap()
    }

    fn test_session(slot: u32, now: u64) -> Session {
        let mut session = Session::new(
            1,
            slot,
            "127.0.0.1:9".parse().unwrap(),
            "Test".into(),
            crypto::SessionKeys {
                c2s: [1u8; 32],
                s2c: [2u8; 32],
            },
            now,
            20,
            1_000_000,
        );
        session.joined = true;
        session
    }

    #[test]
    fn config_defaults_are_bounded() {
        let cfg = ServerConfig::default();
        assert!(cfg.max_sessions <= SLOT_COUNT);
        assert!(cfg.max_entities <= proto::MAX_ENTITIES);
    }

    #[test]
    fn loop_shares_cover_one_interval_and_add_up() {
        let ms = Duration::from_millis;
        let before = LoopTime {
            packets: ms(100),
            idle: ms(900),
            ..Default::default()
        };
        let now = LoopTime {
            packets: ms(350),
            tick: ms(50),
            snapshots: ms(600),
            other: ms(50),
            idle: ms(950),
        };
        let shares = now.since(&before).percent();
        assert_eq!((shares.packets, shares.tick, shares.snapshots), (25.0, 5.0, 60.0));
        assert_eq!((shares.other, shares.idle), (5.0, 5.0));
        assert_eq!(LoopTime::default().percent(), LoopPercent::default());
    }

    #[test]
    fn public_ip_detection_rejects_non_public_values() {
        assert_eq!(
            parse_public_ip_response("203.0.113.7\n").unwrap(),
            "203.0.113.7".parse::<IpAddr>().unwrap()
        );
        assert!(parse_public_ip_response("127.0.0.1").is_err());
        assert!(parse_public_ip_response("0.0.0.0").is_err());
        assert!(parse_public_ip_response("10.0.0.5").is_err());
        assert!(parse_public_ip_response("192.168.1.5").is_err());
        assert!(parse_public_ip_response("::1").is_err());
        assert!(parse_public_ip_response("fe80::1").is_err());
        assert!(parse_public_ip_response("not-an-ip").is_err());
    }

    #[test]
    fn heartbeat_posts_without_an_empty_authorization_header() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 1024];
            loop {
                let read = stream.read(&mut buffer).unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
                let Some(head_end) = request.windows(4).position(|window| window == b"\r\n\r\n")
                else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&request[..head_end]);
                let length = headers
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("Content-Length: ")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if request.len() >= head_end + 4 + length {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .unwrap();
            String::from_utf8_lossy(&request).to_string()
        });
        let heartbeat = HeartbeatConfig {
            master_url: format!("http://{address}/leonidamp"),
            token: String::new(),
            address: Some("203.0.113.7:49251".into()),
            port: 49251,
            name: "Community".into(),
            region: "Community".into(),
            interval_secs: 30,
            official_token: None,
            version: "0.8.5".into(),
            transport: "pnet".into(),
            public_key: "key".into(),
        };
        heartbeat_once(&heartbeat, 0, 2048).unwrap();
        let request = server.join().unwrap();
        assert!(request.starts_with("POST /leonidamp/v1/servers/heartbeat HTTP/1.1"));
        assert!(!request.to_ascii_lowercase().contains("authorization:"));
        assert!(request.contains("\"address\":\"203.0.113.7:49251\""));
    }

    #[test]
    fn game_mode_rejects_more_than_schema_players() {
        let cfg = ServerConfig {
            protocol: Protocol::Game,
            max_sessions: crate::game_protocol::MAX_PLAYERS + 1,
            ..Default::default()
        };
        let error = Server::new(cfg, vec![0u8; crate::crypto::SERVER_SK_LEN])
            .err()
            .expect("game mode must reject too many sessions");
        assert!(error.to_string().contains("at most"));
    }

    #[test]
    fn salt_keeps_slot_bits_clear() {
        for _ in 0..32 {
            let salt = random_salt();
            assert_eq!(salt & SLOT_MASK, 0);
            assert_ne!(salt, 0);
        }
    }

    #[test]
    fn full_verify_queue_drops_extras_and_admits_nobody() {
        use crate::crypto;
        use crate::join;
        use std::net::UdpSocket;
        use std::time::{SystemTime, UNIX_EPOCH};

        fn init_with_token(token: &str, cookie: [u8; crypto::COOKIE_LEN]) -> Vec<u8> {
            let mut init = vec![0u8; crypto::HS_INIT_FIXED];
            init[..4].copy_from_slice(&crypto::HS_MAGIC);
            init[4] = crypto::HS_VERSION;
            init[5] = crypto::HS_INIT;
            init.push(1);
            init.push(b'A');
            init.extend_from_slice(&(token.len() as u16).to_le_bytes());
            init.extend_from_slice(token.as_bytes());
            init.push(crypto::COOKIE_LEN as u8);
            init.extend_from_slice(&cookie);
            init
        }

        let dir = std::env::temp_dir().join(format!("pnet-verify-queue-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (_public, secret) = crypto::keygen(&dir).unwrap();
        let join_public = crypto::load_join_public(&dir.join("join.pub")).unwrap();
        let bad_dir = dir.join("bad");
        crypto::join_keygen(&bad_dir).unwrap();
        let bad_secret = crypto::load_join_secret(&bad_dir.join("join.key")).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let token = join::issue(&bad_secret, None, 600, now).unwrap();

        let gate = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let cfg = ServerConfig {
            bind: "127.0.0.1".into(),
            port: 0,
            max_sessions: 4,
            quiet: true,
            join_public_key: Some(join_public),
            handshake_workers: 2,
            shutdown: Some(shutdown.clone()),
            verify_queue_cap: 2,
            verify_queue_gate: Some(gate.clone()),
            verify_queue_seen: Some(seen.clone()),
            cookie_secret: Some([7u8; 32]),
            ..Default::default()
        };
        let server = Server::new(cfg, crypto::load_secret(&secret).unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let handle = thread::spawn(move || server.run());

        let sockets: Vec<UdpSocket> = (0..8)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        for socket in &sockets {
            let cookie = crypto::cookie_for(&[7u8; 32], socket.local_addr().unwrap(), now);
            let init = init_with_token(&token, cookie);
            socket.send_to(&init, addr).unwrap();
        }
        // Both workers are gated, so two inits fill the queue and the other
        // six are dropped and counted at the bound. Wait until the packet
        // thread has handled all eight before letting the workers run.
        let wait = std::time::Instant::now();
        while seen.load(Ordering::SeqCst) < 8 {
            assert!(
                wait.elapsed() < Duration::from_secs(2),
                "server did not process all eight inits"
            );
            thread::sleep(Duration::from_millis(1));
        }
        gate.store(true, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(500));
        shutdown.store(true, Ordering::SeqCst);
        let report = handle.join().unwrap().unwrap();

        assert_eq!(report.join_verify_queue_full, 6);
        assert_eq!(report.join_rejected, 2);
        assert_eq!(report.join_verify_queue_full + report.join_rejected, 8);
        assert_eq!(report.handshakes, 0);
        assert_eq!(report.sessions_peak, 0);
        assert_eq!(report.handshake_rate_limited, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cookie_challenge_allocates_no_pending_slot() {
        use crate::crypto;
        use std::net::UdpSocket;

        let dir = std::env::temp_dir().join(format!("pnet-cookie-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (_public, secret) = crypto::keygen(&dir).unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let cfg = ServerConfig {
            bind: "127.0.0.1".into(),
            port: 0,
            max_sessions: 4,
            quiet: true,
            shutdown: Some(shutdown.clone()),
            cookie_secret: Some([9u8; 32]),
            ..Default::default()
        };
        let server = Server::new(cfg, crypto::load_secret(&secret).unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let handle = thread::spawn(move || server.run());

        // A hand-built init with no cookie. It is shaped like a spoofed init:
        // the server can answer the source but must not reserve a slot.
        let mut init = vec![0u8; crypto::HS_INIT_FIXED];
        init[..4].copy_from_slice(&crypto::HS_MAGIC);
        init[4] = crypto::HS_VERSION;
        init[5] = crypto::HS_INIT;
        init.push(1);
        init.push(b'A');
        init.extend_from_slice(&0u16.to_le_bytes());
        init.push(0);
        let sockets: Vec<UdpSocket> = (0..32)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        for socket in &sockets {
            socket.send_to(&init, addr).unwrap();
        }
        thread::sleep(Duration::from_millis(300));
        shutdown.store(true, Ordering::SeqCst);
        let report = handle.join().unwrap().unwrap();
        assert_eq!(report.cookies_challenged, 32);
        assert_eq!(report.handshakes, 0);
        assert_eq!(report.sessions_peak, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn welcome_ack_gates_snapshots() {
        let mut server = test_server();
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut session = test_session(0, 0);
        session.addr = receiver.local_addr().unwrap();
        let welcome_id = session.rel_tx.enqueue(
            proto::KIND_WELCOME8,
            b"welcome",
            session.rel_rx.ack(),
            0,
        );
        session.welcome_msg_id = welcome_id;
        session.welcome_at_ms = 0;
        session.welcome_acked = false;
        server.slots[0] = Some(session);

        server.send_snapshots(0);
        assert_eq!(
            server.counters.snapshots_sent, 0,
            "no snapshot before Welcome is acknowledged"
        );
        assert_eq!(server.slots[0].as_ref().unwrap().snapshots_sent, 0);

        assert_eq!(server.slots[0].as_mut().unwrap().rel_tx.ack(welcome_id), 1);
        server.note_welcome_ack(0, 0);
        assert!(server.slots[0].as_ref().unwrap().welcome_acked);
        assert_eq!(server.counters.welcome_acked, 1);

        server.send_snapshots(0);
        assert!(
            server.counters.snapshots_sent > 0,
            "snapshots start after the real Welcome ACK"
        );
        assert!(server.slots[0].as_ref().unwrap().snapshots_sent > 0);
    }

    #[test]
    fn retried_hello_does_not_send_a_second_welcome() {
        let mut server = test_server();
        let mut session = test_session(0, 0);
        session.joined = false;
        server.slots[0] = Some(session);
        let hello = proto8::hello("Test");

        server.on_hello(0, &hello, 0);
        assert_eq!(server.counters.welcome_sent, 1);
        assert_eq!(server.counters.join_calls, 1);
        assert_eq!(server.slots[0].as_ref().unwrap().rel_tx.in_flight(), 1);

        server.on_hello(0, &hello, 500);
        assert_eq!(
            server.counters.welcome_sent, 1,
            "a retried Hello must not enqueue another Welcome"
        );
        assert_eq!(
            server.counters.join_calls, 1,
            "a retried Hello must not join the backend twice"
        );
        assert_eq!(server.slots[0].as_ref().unwrap().rel_tx.in_flight(), 1);
    }

    #[test]
    fn live_stalled_session_is_kept_and_silent_one_closes() {
        let mut server = test_server();
        let now = 31_000;
        let mut session = test_session(0, now);
        let mut tx = ReliableTx::with_policy(RelPolicy {
            stall_ms: 30_000,
            ..Default::default()
        });
        tx.enqueue(proto::KIND_EVENT, b"x", None, 0);
        assert_eq!(tx.due(now), vec![0]);
        assert!(tx.stall_overflowed());
        session.rel_tx = tx;
        session.last_seen_ms = now - 1_000;
        server.slots[0] = Some(session);

        server.housekeeping(now);
        assert!(
            server.slots[0].is_some(),
            "a session that is still sending must survive the 30 s stall"
        );
        assert_eq!(server.counters.reliable_stall_closed, 0);

        server.slots[0].as_mut().unwrap().last_seen_ms = now - 5_000;
        server.housekeeping(now);
        assert!(
            server.slots[0].is_some(),
            "5 s is the live boundary"
        );
        assert_eq!(server.counters.reliable_stall_closed, 0);

        server.slots[0].as_mut().unwrap().last_seen_ms = now - 5_001;
        server.housekeeping(now);
        assert!(
            server.slots[0].is_none(),
            "a silent stalled session must close"
        );
        assert_eq!(server.counters.reliable_stall_closed, 1);
    }

    #[test]
    fn live_queue_overflow_still_closes() {
        let mut server = test_server();
        let now = 31_000;
        let mut session = test_session(0, now);
        let mut tx = ReliableTx::with_policy(RelPolicy {
            window: 1,
            max_queued: [0, 16, 4],
            ..Default::default()
        });
        tx.enqueue(proto::KIND_WELCOME8, b"one", None, 0);
        tx.enqueue(proto::KIND_WELCOME8, b"two", None, 0);
        assert!(tx.queue_overflowed());
        session.rel_tx = tx;
        session.last_seen_ms = now - 1_000;
        server.slots[0] = Some(session);

        server.housekeeping(now);
        assert!(
            server.slots[0].is_none(),
            "a queue overflow must close even a live session"
        );
        assert_eq!(server.counters.reliable_queue_overflow_closed, 1);
        assert_eq!(server.counters.reliable_stall_closed, 0);
    }
}
