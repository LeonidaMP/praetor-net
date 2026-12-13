//! High-scale authoritative server loop.
//!
//! One packet thread, worker pools for ML-KEM handshakes and join-token
//! checks, and one 20 Hz snapshot pass. Nodes shard by UDP port or source
//! address (SO_REUSEPORT on Linux); a single shard carries 8,192 sessions.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use crate::game_backend::{AppFrame, GameBackend};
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

#[cfg(not(windows))]
fn process_cpu_seconds() -> Option<f64> {
    None
}

pub const DEFAULT_PORT: u16 = 39400;
pub const SESSION_IDLE_MS: u64 = 20_000;
pub const PENDING_TTL_MS: u64 = 10_000;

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
    pub address: String,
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
    pub impossible_move: u64,
}

impl ViolationReasons {
    fn record(&mut self, reason: crate::world::InputRejection) {
        match reason {
            crate::world::InputRejection::NonFinite => self.non_finite += 1,
            crate::world::InputRejection::OutOfBounds => self.out_of_bounds += 1,
            crate::world::InputRejection::InvalidSlot => self.invalid_slot += 1,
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
    pub reliable_sent: u64,
    pub reliable_retransmits: u64,
    pub world_players: usize,
    pub tick: u64,
    pub tick_hz: u32,
    pub snapshot_hz: u32,
    pub max_entities: usize,
    pub radius_m: f32,
    pub snapshot_pass_last_ms: u64,
    pub snapshot_pass_max_ms: u64,
    pub loop_lag_max_ms: u64,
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
    /// Snapshot passes, including passes that stopped on the time budget.
    pub snapshot_passes: u64,
    pub snapshot_partial_passes: u64,
    /// Multi-shard counters, when this server runs as a shard.
    pub shard: Option<crate::shard::ShardStats>,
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
    snapshot_passes: u64,
    snapshot_partial_passes: u64,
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
    snapshot_cursor: usize,
    snapshot_pass_last_ms: u64,
    snapshot_pass_max_ms: u64,
    loop_lag_max_ms: u64,
    shard: Option<crate::shard::ShardLink>,
}

impl Server {
    pub fn new(cfg: ServerConfig, server_sk: Vec<u8>) -> Result<Self> {
        if cfg.protocol == Protocol::Game && cfg.max_sessions > crate::game_protocol::MAX_PLAYERS {
            bail!(
                "game protocol supports at most {} sessions; set --sessions 2048 or lower",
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
        let _ = sref.set_recv_buffer_size(16 * 1024 * 1024);
        let _ = sref.set_send_buffer_size(16 * 1024 * 1024);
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
            snapshot_cursor: 0,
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
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn run(mut self) -> Result<ServerReport> {
        // A token-bearing init is larger than a data record. Keep the receive
        // buffer at least as large as the largest accepted handshake.
        let mut buf = vec![0u8; MAX_DATAGRAM.max(crypto::MAX_INIT_LEN) + 64];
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
            // Bounded batch: a greedy drain starves the 20 Hz snapshot pass
            // when 8,000 clients are sending 10 Hz inputs.
            for _ in 0..4096 {
                match self.socket.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        received += 1;
                        self.counters.packets_in += 1;
                        self.counters.bytes_in += n as u64;
                        self.handle(&mut buf[..n], from, now);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error)
                        if error.kind() == io::ErrorKind::ConnectionReset
                            || error.kind() == io::ErrorKind::ConnectionAborted =>
                    {
                        continue;
                    }
                    Err(_) => {
                        self.counters.recv_errors += 1;
                        break;
                    }
                }
            }
            self.drain_verify_results(now);
            self.drain_results(now);
            self.shard_step(now);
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
            if now >= self.next_snapshot_ms {
                let behind = now.saturating_sub(self.next_snapshot_ms);
                self.snapshot_lag_last_ms = behind;
                self.loop_lag_max_ms = self.loop_lag_max_ms.max(behind);
                self.send_snapshots(now);
                let snapshot_interval = (1000 / self.cfg.snapshot_hz.max(1)) as u64;
                // A pass that stopped on its time budget resumes on the next
                // loop, after the packet drain, instead of blocking the socket.
                self.next_snapshot_ms = if self.snapshot_cursor == 0 {
                    now + snapshot_interval
                } else {
                    now
                };
            }
            if now >= self.next_reliable_ms {
                self.send_reliable(now);
                self.next_reliable_ms = now + 50;
            }
            if now >= self.next_npc_ms {
                if let Some(backend) = self.backend.clone() {
                    let frames = backend.periodic();
                    self.emit_frames(frames, now);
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
            if self.cfg.seconds > 0 && now >= self.cfg.seconds * 1000 {
                break;
            }
            if received == 0 {
                thread::sleep(Duration::from_micros(200));
            }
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
            snapshot_pass_last_ms: self.snapshot_pass_last_ms,
            snapshot_pass_max_ms: self.snapshot_pass_max_ms,
            loop_lag_max_ms: self.loop_lag_max_ms,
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
            snapshot_passes: self.counters.snapshot_passes,
            snapshot_partial_passes: self.counters.snapshot_partial_passes,
            shard: self.shard.as_ref().map(|link| link.stats.clone()),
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
        metrics.tick.store(self.world.tick, Relaxed);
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
        let tick_delta = self.world.tick.saturating_sub(self.status_last_tick);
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
            "mbps_in": (self.counters.bytes_in as f64 * 8.0 / 1e6 / (now as f64 / 1000.0).max(0.001)),
            "mbps_out": (self.counters.bytes_out as f64 * 8.0 / 1e6 / (now as f64 / 1000.0).max(0.001)),
            "inputs": self.counters.inputs,
            "snapshots": self.counters.snapshots_sent,
            "cpu_pct": (cpu_pct * 10.0).round() / 10.0,
            "snapshot_lag_ms": self.snapshot_lag_last_ms,
            "snapshot_pass_ms": self.snapshot_pass_last_ms,
            "loop_lag_max_ms": self.loop_lag_max_ms,
            "tick": self.world.tick,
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
            "snapshot_passes": self.counters.snapshot_passes,
            "snapshot_partial": self.counters.snapshot_partial_passes,
            "shard": shard_status,
        });
        println!("{status}");
        self.status_last_ms = now;
        self.status_last_tick = self.world.tick;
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
        if version != pnet_core_protocol_version() {
            self.reject_join(slot, "protocol mismatch", now);
            return;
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
        let (player_id, name, joined) = match self.slots.get(slot as usize).and_then(|s| s.as_ref())
        {
            Some(session) => (session.player_id, session.name.clone(), session.joined),
            None => return,
        };
        if !joined {
            return;
        }
        if let Some(backend) = self.backend.clone() {
            let frames = backend.message(player_id, body);
            self.emit_frames(frames, now);
            return;
        }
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
            let joined = self.slots[index]
                .as_ref()
                .is_some_and(|session| session.joined);
            if !joined {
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

    /// Send backend application frames. A targeted frame resolves the
    /// authoritative player id to the current transport slot, so a recycled
    /// slot can never receive another player's event.
    fn emit_frames(&mut self, frames: Vec<AppFrame>, now: u64) {
        for frame in frames {
            let targets: Vec<usize> = match frame.target {
                Some(player_id) => self
                    .slots
                    .iter()
                    .enumerate()
                    .filter_map(|(index, session)| {
                        session
                            .as_ref()
                            .filter(|session| session.joined && session.player_id == player_id)
                            .map(|_| index)
                    })
                    .collect(),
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
            if let Some((slot, _)) = self.recent.get(&addr).copied() {
                let exists = self.slots[slot as usize]
                    .as_ref()
                    .map(|s| s.addr == addr)
                    .unwrap_or(false);
                // Compact clients rely on this repeat; game clients have a
                // reliable Welcome and retry Hello instead. Re-sending here
                // doubled every game Welcome during the 8k join wave.
                if exists && self.cfg.protocol == Protocol::Compact {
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
        self.slots[pending.slot as usize] = Some(session);
        // The session now owns the slot; do not put it back on the free list.
        self.reserved[pending.slot as usize] = false;
        self.recent.insert(addr, (pending.slot, now));
        self.counters.handshakes += 1;
        let current = self.slots.iter().filter(|s| s.is_some()).count();
        self.counters.sessions_peak = self.counters.sessions_peak.max(current);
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
        const SNAPSHOT_BUDGET_MS: u128 = 15;
        const SNAPSHOT_BATCH: usize = 64;
        // A full 2,048 pass took 352 ms and blocked packet intake. Budget the
        // production cap too: a 256-session batch took up to 26 ms in the local
        // 2k check. The scale-test cap keeps the tighter 64-session batch.
        const SNAPSHOT_BUDGET_AT_CAP: usize = 2_048;
        const SNAPSHOT_BATCH_AT_CAP: usize = 256;
        let span = tracing::debug_span!(
            "snapshot_pass",
            sessions = self.slots.len(),
            threads = self.cfg.snapshot_threads
        );
        let _enter = span.enter();
        let pass_start = Instant::now();
        let server_ms = self.unix_start_ms + now;
        self.world.rebuild_grid();
        let frame = self.world.frame(now);
        let threads = self.cfg.snapshot_threads.clamp(1, 32);
        let total = self.slots.len();
        if total == 0 {
            return;
        }
        let mut cursor = self.snapshot_cursor % total;
        let mut processed = 0usize;
        let at_cap = self.cfg.max_sessions as usize >= SNAPSHOT_BUDGET_AT_CAP;
        let budget = if at_cap {
            SNAPSHOT_BUDGET_MS
        } else {
            u128::MAX
        };
        let batch = if self.cfg.max_sessions as usize == SNAPSHOT_BUDGET_AT_CAP {
            SNAPSHOT_BATCH_AT_CAP
        } else if at_cap {
            SNAPSHOT_BATCH
        } else {
            total
        };
        let (mut sent, mut bytes, mut errors) = (0u64, 0u64, 0u64);
        let (mut deltas, mut compressed, mut prioritized) = (0u64, 0u64, 0u64);
        while processed < total {
            if processed > 0 && pass_start.elapsed().as_millis() >= budget {
                break;
            }
            let end = (cursor + batch).min(total);
            let len = (end - cursor).min(total - processed);
            if len == 0 {
                break;
            }
            let end = cursor + len;
            let chunk_size = len.div_ceil(threads);
            let sock = &self.socket;
            let cfg = &self.cfg;
            let frame_ref = &frame;
            let backend = self.backend.as_deref();
            let world_snapshot = self.world_snapshot;
            let (chunk_sent, chunk_bytes, chunk_errors, chunk_deltas, chunk_compressed, chunk_prioritized) =
                std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(threads);
                    for (index, slice) in self.slots[cursor..end].chunks_mut(chunk_size).enumerate() {
                        handles.push(scope.spawn(move || {
                            send_chunk(
                                sock,
                                cfg,
                                frame_ref,
                                backend,
                                slice,
                                cursor + index * chunk_size,
                                now,
                                server_ms,
                                world_snapshot,
                            )
                        }));
                    }
                    let mut sent = 0u64;
                    let mut bytes = 0u64;
                    let mut errors = 0u64;
                    let mut deltas = 0u64;
                    let mut compressed = 0u64;
                    let mut prioritized = 0u64;
                    for handle in handles {
                        let (
                            chunk_sent,
                            chunk_bytes,
                            chunk_errors,
                            chunk_deltas,
                            chunk_compressed,
                            chunk_prioritized,
                        ) = handle.join().expect("sender panicked");
                        sent += chunk_sent;
                        bytes += chunk_bytes;
                        errors += chunk_errors;
                        deltas += chunk_deltas;
                        compressed += chunk_compressed;
                        prioritized += chunk_prioritized;
                    }
                    (sent, bytes, errors, deltas, compressed, prioritized)
                });
            sent += chunk_sent;
            bytes += chunk_bytes;
            errors += chunk_errors;
            deltas += chunk_deltas;
            compressed += chunk_compressed;
            prioritized += chunk_prioritized;
            processed += len;
            cursor = if end == total { 0 } else { end };
        }
        self.snapshot_cursor = if processed >= total { 0 } else { cursor };
        self.counters.priority_snapshots += prioritized;
        self.counters.packets_out += sent;
        self.counters.bytes_out += bytes;
        self.counters.snapshots_sent += sent;
        self.counters.send_errors += errors;
        self.counters.delta_snapshots += deltas;
        self.counters.compressed_snapshots += compressed;
        self.counters.snapshot_passes += 1;
        if processed < total {
            self.counters.snapshot_partial_passes += 1;
        }
        let elapsed = pass_start.elapsed().as_millis() as u64;
        self.snapshot_pass_last_ms = elapsed;
        self.snapshot_pass_max_ms = self.snapshot_pass_max_ms.max(elapsed);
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
            let (idle, overflowed, queue_overflowed, stall_overflowed, quiet_ms) = self.slots[slot]
                .as_ref()
                .map(|s| {
                    (
                        now.saturating_sub(s.last_seen_ms) > SESSION_IDLE_MS,
                        s.rel_tx.overflowed(),
                        s.rel_tx.queue_overflowed(),
                        s.rel_tx.stall_overflowed(),
                        now.saturating_sub(s.last_seen_ms),
                    )
                })
                .unwrap_or((false, false, false, false, u64::MAX));
            // A join wave delays the server's own packet loop, so a Welcome
            // can stay unacknowledged past the stall limit while the client
            // is alive and sending. Keep a live session; only an essential
            // queue overflow, an idle session or a silent stalled one closes.
            let stalled_but_live = stall_overflowed && !queue_overflowed && quiet_ms <= 5_000;
            let close = idle || (overflowed && !stalled_but_live);
            if overflowed && !idle && !stalled_but_live {
                // The essential backlog overflowed or a reliable frame stayed
                // unacknowledged for the stall limit: the ordered channel can
                // no longer keep its promise. Close instead of stalling.
                self.counters.reliable_overflow_closed += 1;
                if queue_overflowed {
                    self.counters.reliable_queue_overflow_closed += 1;
                }
                if stall_overflowed {
                    self.counters.reliable_stall_closed += 1;
                }
                tracing::warn!(
                    slot,
                    queue_overflow = queue_overflowed,
                    stall = stall_overflowed,
                    "reliable channel overflowed: closing the session"
                );
            }
            if close {
                if let Some(session) = self.slots[slot].take() {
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
                    stale_slots.push(session.slot);
                    if session.joined {
                        stale_players.push(session.player_id);
                    }
                    self.push_free(session.slot);
                }
            }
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

#[allow(clippy::too_many_arguments)]
fn send_chunk(
    sock: &UdpSocket,
    cfg: &ServerConfig,
    frame: &crate::world::Frame,
    backend: Option<&dyn GameBackend>,
    sessions: &mut [Option<Session>],
    base: usize,
    now: u64,
    server_ms: u64,
    world_snapshot: proto8::WorldSnapshot,
) -> (u64, u64, u64, u64, u64, u64) {
    let mut plain = Vec::with_capacity(1024);
    let mut sent = 0u64;
    let mut bytes = 0u64;
    let mut errors = 0u64;
    let mut deltas = 0u64;
    let mut compressed = 0u64;
    let mut prioritized = 0u64;
    let mut candidates: Vec<crate::interest::Candidate> = Vec::with_capacity(256);
    for (offset, slot) in sessions.iter_mut().enumerate() {
        let Some(session) = slot.as_mut() else {
            continue;
        };
        if !session.confirmed || !session.joined {
            continue;
        }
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
        let slot = (base + offset) as u32;
        let mut was_delta = false;
        let mut was_compressed = false;
        let result = match cfg.protocol {
            Protocol::Compact if session.priority_enabled => {
                if !session.flow.try_snapshot(now) {
                    continue;
                }
                match build_priority(cfg, frame, session, slot, server_ms, &mut candidates) {
                    Some(pframe) => {
                        pframe.encode_into(&mut plain);
                        let body = std::mem::take(&mut plain);
                        let result = send_payload(session, sock, &body, now);
                        plain = body;
                        if result.is_ok() {
                            prioritized += 1;
                        }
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
                    if !frame.snapshot_into(slot, cfg.radius_m, cfg.max_entities, now, &mut plain) {
                        continue;
                    }
                    session.send_plain(sock, TYPE_DATA, &plain, now)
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
                        snapshot.encode_into(&mut plain);
                        session.snapshot_frames = 0;
                    } else {
                        proto::encode_delta(base.expect("checked above"), &snapshot, &mut plain);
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
                        let packed = proto::compress(&plain);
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
                            session.send_plain(sock, TYPE_DATA, &plain, now)
                        }
                    } else {
                        session.send_plain(sock, TYPE_DATA, &plain, now)
                    }
                }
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
                let framed = std::mem::take(&mut plain);
                let result = send_payload(session, sock, &framed, now);
                plain = framed;
                result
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
                let body = std::mem::take(&mut plain);
                let result = send_payload(session, sock, &body, now);
                plain = body;
                result
            }
        };
        match result {
            Ok(n) => {
                session.snapshots_sent += 1;
                sent += 1;
                bytes += n as u64;
                if was_delta {
                    deltas += 1;
                }
                if was_compressed {
                    compressed += 1;
                }
            }
            Err(_) => errors += 1,
        }
    }
    (sent, bytes, errors, deltas, compressed, prioritized)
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
fn spawn_heartbeat(heartbeat: HeartbeatConfig, players: Arc<AtomicU32>, max_players: u32) {
    thread::spawn(move || {
        let interval = Duration::from_secs(heartbeat.interval_secs.max(10));
        let mut last_ok: Option<bool> = None;
        loop {
            let count = players.load(Ordering::Relaxed);
            let result = heartbeat_once(&heartbeat, count, max_players);
            match (&result, last_ok) {
                (Ok(()), Some(true)) => {}
                (Ok(()), _) => eprintln!(
                    "pnet heartbeat accepted for {} ({count} players)",
                    heartbeat.address
                ),
                (Err(_error), Some(false)) => {}
                (Err(error), _) => eprintln!("pnet heartbeat failed: {error:#}"),
            }
            last_ok = Some(result.is_ok());
            thread::sleep(interval);
        }
    });
}

fn heartbeat_once(heartbeat: &HeartbeatConfig, players: u32, max_players: u32) -> Result<()> {
    let url = heartbeat.master_url.trim().trim_end_matches('/');
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow::anyhow!("master URL must start with http:// (got {url})"))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        bail!("master URL has no host");
    }
    let endpoint = format!("{path}/v1/servers/heartbeat");
    let address = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    let body = serde_json::json!({
        "name": heartbeat.name,
        "address": heartbeat.address,
        "region": heartbeat.region,
        "version": heartbeat.version,
        "players": players,
        "maxPlayers": max_players,
        "transport": heartbeat.transport,
        "pnetPublicKey": heartbeat.public_key,
    })
    .to_string();
    let official = heartbeat
        .official_token
        .as_deref()
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(|token| {
            if token.contains(['\r', '\n']) {
                bail!("official registry token must not contain line breaks");
            }
            Ok(format!("X-Leonidamp-Official-Token: {token}\r\n"))
        })
        .transpose()?
        .unwrap_or_default();
    let mut stream = TcpStream::connect_timeout(
        &address.parse().context("bad master address")?,
        Duration::from_secs(5),
    )?;
    stream.set_read_timeout(Some(Duration::from_secs(8)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let request = format!(
        "POST {endpoint} HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {token}\r\n{official}Content-Type: application/json\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}",
        token = heartbeat.token,
        length = body.len(),
    );
    stream.write_all(request.as_bytes())?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    let status = response.lines().next().unwrap_or("");
    if !status.contains(" 200 ") {
        let detail = response.split("\r\n\r\n").nth(1).unwrap_or("").trim();
        bail!(
            "master returned {status}{}",
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            }
        );
    }
    Ok(())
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
