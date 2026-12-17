//! `pnet-load` — real UDP clients for the Praetor Net scale test.
//!
//! Every bot owns its own UDP socket and performs the real hybrid handshake.
//! It sends authoritative movement samples and checks that the snapshot's
//! echoed position matches what it sent, so a "connected" count cannot be
//! faked by a socket that never synchronised. Each bot also times its own
//! wait from the init send to the first Welcome the load loop reads, so the
//! wait for the next tick is part of the number.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::Parser;
use pnet_core::client::{Client, ClientEvent, Protocol};
use pnet_core::proto::Input;
use pnet_core::view::{Hist, ViewStats};
use serde::Serialize;

mod crowd;

use crowd::{Checked, CrowdBot};

#[derive(Parser)]
#[command(
    name = "pnet-load",
    version,
    about = "Real encrypted UDP client swarm for PRAETOR NET/1"
)]
struct Cli {
    #[arg(long, default_value = "127.0.0.1:39400")]
    server: String,
    #[arg(long, default_value = "keys/server.pub")]
    public_key: PathBuf,
    #[arg(long, default_value_t = 8000)]
    clients: usize,
    #[arg(long, default_value_t = 16)]
    threads: usize,
    #[arg(long, default_value_t = 30)]
    seconds: u64,
    #[arg(long, default_value = "compact")]
    protocol: String,
    /// grid (walkers on a 20 m grid) or crowd40 (the fixed gate scene of
    /// docs/CAPACITY.md; needs --protocol game --clients 40).
    #[arg(long, default_value = "grid")]
    scene: String,
    /// How many of the game clients join with protocol 9; the others use 10.
    /// Give the --clients number for a protocol 9 run, or less for a mixed one.
    #[arg(long, default_value_t = 0)]
    v9_clients: usize,
    /// Measure rates and bytes only after every client is in sync; --seconds
    /// then counts from that moment. Without it the join ramp is included.
    #[arg(long)]
    steady: bool,
    /// Longest join ramp --steady waits for.
    #[arg(long, default_value_t = 90)]
    ramp_seconds: u64,
    /// Input samples per second per client.
    #[arg(long, default_value_t = 10)]
    rate: u64,
    /// Metres allowed between the last sent position and the server echo.
    #[arg(long, default_value_t = 3.0)]
    sync_radius: f32,
    /// WAN profile preset: cable, wan, lossy or mobile. Explicit loss and
    /// jitter flags override the preset.
    #[arg(long, default_value = "cable")]
    profile: String,
    /// Simulated packet loss in both directions, percent. Overrides --profile.
    #[arg(long)]
    loss_pct: Option<f64>,
    /// Simulated downstream jitter, milliseconds. Overrides --profile.
    #[arg(long)]
    jitter_ms: Option<u32>,
    /// Soak gate: minimum p05 per-client snapshot rate in Hz.
    #[arg(long, default_value_t = 15.0)]
    min_hz: f64,
    /// Soak gate: minimum percent of requested clients that must be synced.
    #[arg(long, default_value_t = 99.0)]
    min_sync_pct: f64,
    /// Signed join token. Use one with no name binding for a bot swarm.
    #[arg(long)]
    join_token: Option<String>,
    #[arg(long)]
    report: Option<PathBuf>,
    #[arg(long)]
    quiet: bool,
    /// Ask for prioritized snapshots (interest management, LOD tiers,
    /// client-side extrapolation and smoothing). The report then includes
    /// correction, snap and state-age figures.
    #[arg(long)]
    priority: bool,
    /// Multi-shard: rendezvous HOST:PORT. Every bot joins the shard that owns
    /// its spawn point and follows transfers when it crosses a border.
    #[arg(long)]
    directory: Option<String>,
    #[arg(long, default_value = "Official")]
    region: String,
    /// A crowd: COUNT,X,Z,RADIUS (repeatable). These bots wander in the disc.
    #[arg(long = "hotspot", value_name = "COUNT,X,Z,RADIUS")]
    hotspots: Vec<String>,
    /// Fast movers: COUNT,SPEED. Bots on long circles around the centre at
    /// SPEED m/s, crossing cell borders.
    #[arg(long, value_name = "COUNT,SPEED")]
    movers: Option<String>,
    /// Spread the remaining bots evenly over a square of this half-size (m)
    /// instead of the classic grid.
    #[arg(long)]
    spread: Option<f32>,
}

/// How one bot moves. `at` gives (x, z, yaw) at time `t` seconds.
#[derive(Clone, Copy, Debug)]
enum Motion {
    Classic {
        center: [f32; 2],
        phase: f32,
    },
    Wander {
        cx: f32,
        cz: f32,
        radius: f32,
        phase: f32,
    },
    Circle {
        radius: f32,
        speed: f32,
        phase: f32,
    },
    Spread {
        cx: f32,
        cz: f32,
        phase: f32,
    },
}

impl Motion {
    fn at(&self, t: f32) -> (f32, f32, f32) {
        match *self {
            Motion::Classic { center, phase } => {
                let angle = phase + t * 0.15;
                (
                    center[0] + angle.cos() * 6.0,
                    center[1] + angle.sin() * 6.0,
                    angle,
                )
            }
            Motion::Wander {
                cx,
                cz,
                radius,
                phase,
            } => {
                // A walker (about 1.4 m/s) tracing a Lissajous path in the disc.
                let r = radius.max(5.0) * 0.85;
                let w = 1.4 / r;
                let a = phase + t * w;
                let b = phase * 1.7 + t * w * 0.73;
                (cx + r * a.sin(), cz + r * b.sin(), a)
            }
            Motion::Circle {
                radius,
                speed,
                phase,
            } => {
                let angle = phase + t * speed / radius.max(1.0);
                (
                    radius * angle.cos(),
                    radius * angle.sin(),
                    angle + std::f32::consts::FRAC_PI_2,
                )
            }
            Motion::Spread { cx, cz, phase } => {
                let angle = phase + t * 0.12;
                (cx + angle.cos() * 8.0, cz + angle.sin() * 8.0, angle)
            }
        }
    }
}

fn parse_list(text: &str, parts: usize, what: &str) -> Result<Vec<f32>> {
    let values: Vec<f32> = text
        .split(',')
        .map(|part| part.trim().parse::<f32>())
        .collect::<std::result::Result<_, _>>()
        .with_context(|| format!("bad {what} '{text}'"))?;
    if values.len() != parts {
        bail!("{what} needs {parts} comma-separated numbers, got '{text}'");
    }
    Ok(values)
}

/// Every bot's motion, by global index: hotspots first, then movers, then
/// the rest (classic grid or even spread).
fn plan_motions(cli: &Cli) -> Result<Vec<Motion>> {
    let mut motions = Vec::with_capacity(cli.clients);
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        (rng % 1_000_000) as f32 / 1_000_000.0
    };
    for spot in &cli.hotspots {
        let v = parse_list(spot, 4, "--hotspot")?;
        for _ in 0..(v[0] as usize) {
            if motions.len() >= cli.clients {
                break;
            }
            // Uniform in the disc, then wander around that point.
            let angle = next() * std::f32::consts::TAU;
            let dist = next().sqrt() * v[3] * 0.6;
            motions.push(Motion::Wander {
                cx: v[1] + angle.cos() * dist,
                cz: v[2] + angle.sin() * dist,
                radius: v[3] * 0.4,
                phase: next() * std::f32::consts::TAU,
            });
        }
    }
    if let Some(movers) = &cli.movers {
        let v = parse_list(movers, 2, "--movers")?;
        for _ in 0..(v[0] as usize) {
            if motions.len() >= cli.clients {
                break;
            }
            motions.push(Motion::Circle {
                radius: 250.0 + next() * 550.0,
                speed: v[1] * (0.7 + next() * 0.6),
                phase: next() * std::f32::consts::TAU,
            });
        }
    }
    let rest = cli.clients.saturating_sub(motions.len());
    let side = (rest as f32).sqrt().ceil().max(1.0) as usize;
    for i in 0..rest {
        let global = motions.len();
        motions.push(match cli.spread {
            Some(half) => {
                let (col, row) = ((i % side) as f32, (i / side) as f32);
                let step = 2.0 * half / side as f32;
                Motion::Spread {
                    cx: -half + (col + 0.5) * step,
                    cz: -half + (row + 0.5) * step,
                    phase: next() * std::f32::consts::TAU,
                }
            }
            None => {
                let col = (global % 100) as f32;
                let row = (global / 100) as f32;
                Motion::Classic {
                    center: [(col - 50.0) * 20.0, (row - 40.0) * 20.0],
                    phase: global as f32 * 0.37,
                }
            }
        });
    }
    Ok(motions)
}

/// Shard directory for multi-shard runs: who owns which point.
struct Directory {
    grid: pnet_core::cells::OwnerGrid,
    shards: std::collections::HashMap<u32, SocketAddr>,
    fallback: SocketAddr,
}

impl Directory {
    fn fetch(addr: &str, region: &str) -> Result<Directory> {
        let registry: SocketAddr = addr
            .parse()
            .with_context(|| format!("bad --directory {addr}"))?;
        let (status, body) =
            pnet_core::shard::http(registry, "GET", &format!("/v1/cells?region={region}"), "")
                .with_context(|| format!("rendezvous {registry}"))?;
        if status != 200 {
            bail!("rendezvous answered {status}: {body}");
        }
        #[derive(serde::Deserialize)]
        struct Reply {
            map: pnet_core::cells::CellMap,
            shards: Vec<pnet_core::shard::PeerInfo>,
        }
        let reply: Reply = serde_json::from_str(&body).context("rendezvous cells reply")?;
        let mut shards = std::collections::HashMap::new();
        for shard in &reply.shards {
            if let Ok(game) = shard.game.parse::<SocketAddr>() {
                shards.insert(shard.id, game);
            }
        }
        let fallback = *shards
            .values()
            .next()
            .context("the rendezvous lists no shard")?;
        Ok(Directory {
            grid: reply.map.grid(),
            shards,
            fallback,
        })
    }

    fn server_for(&self, x: f32, z: f32) -> SocketAddr {
        self.shards
            .get(&self.grid.owner_at(x, z))
            .copied()
            .unwrap_or(self.fallback)
    }
}

#[derive(Default)]
struct Live {
    connected: AtomicU64,
    welcomed: AtomicU64,
    synced: AtomicU64,
    peers: AtomicU64,
    snapshots: AtomicU64,
    inputs: AtomicU64,
    /// Clients whose scene is complete (synced, and crowd claims answered).
    ready: AtomicU64,
    /// PHASE_*: the main thread moves every worker through the run together.
    phase: AtomicU8,
    transfers: AtomicU64,
}

const PHASE_RAMP: u8 = 0;
const PHASE_MEASURE: u8 = 1;
const PHASE_DONE: u8 = 2;

/// Client counters at the start of the measured window.
#[derive(Clone, Copy, Default)]
struct Mark {
    snapshots: u64,
    bytes_in: u64,
    bytes_out: u64,
    state_bytes: u64,
    npc_batch_bytes: u64,
    nacks: u64,
    keyframes: u64,
    deltas: u64,
    stale: u64,
    missing_key: u64,
    malformed: u64,
}

impl Mark {
    fn of(client: &Client) -> Self {
        let decoder = client
            .state_decoder()
            .map(|decoder| decoder.stats)
            .unwrap_or_default();
        Self {
            snapshots: client.snapshots + client.snapshots8,
            bytes_in: client.bytes_in,
            bytes_out: client.bytes_out,
            state_bytes: client.state_bytes,
            npc_batch_bytes: client.npc_batch_bytes,
            nacks: client.snapshot_nacks,
            keyframes: decoder.keyframes,
            deltas: decoder.deltas,
            stale: decoder.stale,
            missing_key: decoder.missing_key,
            malformed: decoder.malformed,
        }
    }

    fn fold(self, other: Self, op: impl Fn(u64, u64) -> u64) -> Self {
        Self {
            snapshots: op(self.snapshots, other.snapshots),
            bytes_in: op(self.bytes_in, other.bytes_in),
            bytes_out: op(self.bytes_out, other.bytes_out),
            state_bytes: op(self.state_bytes, other.state_bytes),
            npc_batch_bytes: op(self.npc_batch_bytes, other.npc_batch_bytes),
            nacks: op(self.nacks, other.nacks),
            keyframes: op(self.keyframes, other.keyframes),
            deltas: op(self.deltas, other.deltas),
            stale: op(self.stale, other.stale),
            missing_key: op(self.missing_key, other.missing_key),
            malformed: op(self.malformed, other.malformed),
        }
    }
}

/// A transfer in progress: the new session, then the claim.
struct NextHop {
    client: Client,
    transfer: pnet_core::shard::Transfer,
    claimed: bool,
    since_ms: u64,
}

struct Bot {
    client: Client,
    next: Option<NextHop>,
    v9: bool,
    crowd: Option<CrowdBot>,
    mark: Mark,
    /// Received in the window on shards this bot has left.
    carried: Mark,
    /// Last state this bot received, and the longest wait between two.
    last_state_ms: u64,
    last_count: u64,
    longest_gap_ms: u64,
    seq: u32,
    motion: Motion,
    transfers: u32,
    transfer_failures: u32,
    /// Snapshots and inputs of the sessions this bot left behind.
    snapshots_before: u64,
    inputs_before: u64,
    next_send_ms: u64,
    ever_synced: bool,
    ever_peer: bool,
    handshake_started: Instant,
    handshake_ms: Option<u32>,
}

impl Bot {
    fn ready(&self) -> bool {
        self.ever_synced && self.crowd.as_ref().map_or(true, CrowdBot::ready)
    }

    fn log_if_not_ready(&self) {
        if self.ready() {
            return;
        }
        let client = &self.client;
        eprintln!(
            "not ready: {} connected={} welcomed={} failed={:?} player={} synced={} snapshots={} \
             inputs={} reliable_in={} rtt={}ms sent={:?} echo={:?} {}",
            client.label(),
            client.connected,
            client.welcomed,
            client.fail_reason,
            client.player_id,
            self.ever_synced,
            client.snapshots + client.snapshots8,
            client.inputs_sent,
            client.reliable_in,
            client.rtt_ms,
            client.last_sent_input,
            client.self_pos,
            self.crowd
                .as_ref()
                .map(CrowdBot::waiting_for)
                .unwrap_or_default(),
        );
    }
}

#[derive(Serialize, Default)]
struct LoadReport {
    protocol: String,
    version: String,
    clients_requested: usize,
    clients_created: usize,
    connected: u64,
    welcomed: u64,
    synced: u64,
    saw_peers: u64,
    total_snapshots: u64,
    total_inputs: u64,
    /// Bots that read a Welcome. The time runs from the init send to that
    /// Welcome, so the wait for the next load-loop tick is included.
    handshake_clients: u64,
    handshake_avg_ms: f64,
    handshake_p50_ms: u32,
    handshake_p95_ms: u32,
    handshake_max_ms: u32,
    rtt_avg_ms: f64,
    rtt_p50_ms: u32,
    rtt_p95_ms: u32,
    snapshot_hz: f64,
    /// 5th percentile of per-client snapshot rate across all created bots.
    snapshot_hz_p05: f64,
    /// Median per-client snapshot rate across all created bots.
    snapshot_hz_p50: f64,
    /// Created clients below the --min-hz soak gate.
    sessions_below_min_hz: u64,
    min_hz: f64,
    min_sync_pct: f64,
    /// Resident set size of the load process. Linux only; 0 elsewhere.
    rss_kb: u64,
    /// True when every soak gate passed.
    passed: bool,
    errors: u64,
    threads: usize,
    seconds: u64,
    rate_hz: u64,
    profile: String,
    sync_radius_m: f32,
    sim_loss_pct: f64,
    sim_jitter_ms: u32,
    wan_dropped: u64,
    wan_delayed: u64,
    scene: String,
    /// The state wire the clients asked for: 9 or 10 (0 in compact mode).
    state_wire: u16,
    /// Clients on protocol 9. In a mixed run the next two show each side.
    v9_clients: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_hz_p50_v9: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_hz_p50_v10: Option<f64>,
    /// True when the numbers below cover only the window after the join ramp.
    steady: bool,
    ramp_ms: u64,
    window_seconds: f64,
    /// UDP payload received per delivered snapshot, everything included.
    wire_bytes_per_snapshot: f64,
    down_kbps_per_client: f64,
    up_kbps_per_client: f64,
    /// Decrypted game state per delivered snapshot (NPC batches included).
    state_bytes_per_snapshot: f64,
    npc_batch_bytes: u64,
    keyframes: u64,
    deltas: u64,
    nacks: u64,
    stale_frames: u64,
    missing_key_frames: u64,
    malformed_frames: u64,
    /// Longest time a client went without a new state: median and worst client.
    longest_gap_ms_p50: u64,
    longest_gap_ms_max: u64,
    /// crowd40 truth check: entities shown, entities off their path, entities
    /// missing, and the age of shown player positions on arrival.
    checked_entities: u64,
    wrong_entities: u64,
    missing_entities: u64,
    shown_age_ms_p50: u32,
    shown_age_ms_p95: u32,
    /// Prioritized snapshots: what the players would see.
    priority: bool,
    view: Option<ViewSummary>,
    /// Multi-shard: border transfers the bots completed and their time from
    /// the server's Transfer to the new shard's claim answer.
    transfers: u64,
    transfer_failures: u64,
    transfer_ms_p50: u64,
    transfer_ms_p95: u64,
    transfer_ms_max: u64,
    bots_per_shard: std::collections::BTreeMap<String, u64>,
}

#[derive(Serialize, Default)]
struct ViewSummary {
    frames: u64,
    keyframes: u64,
    base_missing: u64,
    members_avg: f64,
    correction_cm_p50: u64,
    correction_cm_p95: u64,
    correction_cm_p99: u64,
    correction_cm_max: u64,
    snaps: u64,
    handoff_renames: u64,
    handoff_correction_cm_p95: u64,
    handoff_correction_cm_max: u64,
    handoff_snaps: u64,
    state_age_ms_p50: u64,
    state_age_ms_p95: u64,
    state_age_ms_p99: u64,
    state_age_ms_max: u64,
}

impl ViewSummary {
    fn from(stats: &ViewStats) -> Self {
        Self {
            frames: stats.frames,
            keyframes: stats.keyframes,
            base_missing: stats.base_missing,
            members_avg: stats.members_sum as f64 / stats.frames.max(1) as f64,
            correction_cm_p50: stats.correction_cm.quantile(0.5),
            correction_cm_p95: stats.correction_cm.quantile(0.95),
            correction_cm_p99: stats.correction_cm.quantile(0.99),
            correction_cm_max: stats.correction_cm.max,
            snaps: stats.snaps,
            handoff_renames: stats.renames,
            handoff_correction_cm_p95: stats.handoff_correction_cm.quantile(0.95),
            handoff_correction_cm_max: stats.handoff_correction_cm.max,
            handoff_snaps: stats.handoff_snaps,
            state_age_ms_p50: stats.state_age_ms.quantile(0.5),
            state_age_ms_p95: stats.state_age_ms.quantile(0.95),
            state_age_ms_p99: stats.state_age_ms.quantile(0.99),
            state_age_ms_max: stats.state_age_ms.max,
        }
    }
}

/// Packet loss and jitter presets. A soak run must name the profile it used,
/// so two reports with the same numbers are comparable.
fn profile_preset(name: &str) -> Result<(f64, u32)> {
    match name.to_ascii_lowercase().as_str() {
        "cable" => Ok((0.0, 0)),
        "wan" => Ok((2.0, 20)),
        "lossy" => Ok((5.0, 30)),
        "mobile" => Ok((5.0, 50)),
        other => bail!("unknown --profile '{other}' (cable|wan|lossy|mobile)"),
    }
}

fn rss_kb() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(value) = line.strip_prefix("VmRSS:") {
                    return value
                        .split_whitespace()
                        .next()
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(0);
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let protocol = Protocol::parse(&cli.protocol)?;
    let (preset_loss, preset_jitter) = profile_preset(&cli.profile)?;
    let loss_pct = cli.loss_pct.unwrap_or(preset_loss);
    let jitter_ms = cli.jitter_ms.unwrap_or(preset_jitter);
    if !(0.0..=100.0).contains(&loss_pct) {
        bail!("--loss-pct must be 0..=100, got {loss_pct}");
    }
    if cli.min_sync_pct > 100.0 {
        bail!("--min-sync-pct must be 0..=100, got {}", cli.min_sync_pct);
    }
    let crowd = match cli.scene.as_str() {
        "grid" => false,
        "crowd40" => true,
        other => bail!("unknown --scene '{other}' (grid|crowd40)"),
    };
    if crowd && (protocol != Protocol::Game || cli.clients != crowd::CLIENTS) {
        bail!("--scene crowd40 is fixed: use --protocol game --clients 40");
    }
    if cli.v9_clients > 0 && protocol != Protocol::Game {
        bail!("--v9-clients needs --protocol game");
    }
    let v9_clients = cli.v9_clients.min(cli.clients);
    let pk = pnet_core::crypto::load_public(&cli.public_key)?;
    let server: SocketAddr = cli
        .server
        .parse()
        .with_context(|| format!("bad --server {}", cli.server))?;
    let motions = Arc::new(plan_motions(&cli)?);
    let directory = match &cli.directory {
        Some(addr) => Some(Arc::new(Directory::fetch(addr, &cli.region)?)),
        None => None,
    };
    let threads = cli.threads.clamp(1, 64).min(cli.clients.max(1));
    let base = cli.clients / threads;
    let rem = cli.clients % threads;
    let barrier = Arc::new(Barrier::new(threads + 1));
    let live = Arc::new(Live::default());
    let mut workers = Vec::new();
    let config = Arc::new(Config {
        pk,
        server,
        protocol,
        crowd,
        steady: cli.steady,
        clients: cli.clients,
        v9_clients,
        rate: cli.rate,
        base,
        rem,
        sync_radius: cli.sync_radius,
        loss_pct,
        jitter_ms,
        join_token: cli.join_token.clone(),
        quiet: cli.quiet,
        priority: cli.priority,
        motions,
        directory,
    });

    for index in 0..threads {
        let cfg = config.clone();
        let barrier = barrier.clone();
        let live = live.clone();
        workers.push(
            thread::Builder::new()
                .name(format!("pnet-load-{index}"))
                .spawn(move || run_thread(cfg, barrier, live, index))?,
        );
    }

    barrier.wait();
    let started = Instant::now();
    if !cli.quiet {
        println!(
            "{}",
            serde_json::json!({
                "event": "start",
                "clients": cli.clients,
                "threads": threads,
                "protocol": cli.protocol,
                "server": cli.server,
                "seconds": cli.seconds,
                "profile": cli.profile,
                "loss_pct": loss_pct,
                "jitter_ms": jitter_ms,
                "priority": cli.priority,
                "directory": cli.directory,
                "hotspots": cli.hotspots,
                "movers": cli.movers,
            })
        );
    }
    // Without --steady the window is the whole run, join ramp included.
    let mut window = started;
    let mut synced_in_time = true;
    if cli.steady {
        while live.ready.load(Ordering::Relaxed) < cli.clients as u64 {
            if started.elapsed() >= Duration::from_secs(cli.ramp_seconds) {
                eprintln!(
                    "ramp: only {} of {} clients ready after {} s; measuring anyway",
                    live.ready.load(Ordering::Relaxed),
                    cli.clients,
                    cli.ramp_seconds
                );
                synced_in_time = false;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        window = Instant::now();
    }
    let ramp_ms = started.elapsed().as_millis() as u64;
    live.phase.store(PHASE_MEASURE, Ordering::SeqCst);
    while window.elapsed() < Duration::from_secs(cli.seconds) {
        let left = Duration::from_secs(cli.seconds).saturating_sub(window.elapsed());
        thread::sleep(left.min(Duration::from_millis(1000)));
        if !cli.quiet {
            println!(
                "{}",
                serde_json::json!({
                    "event": "live",
                    "t_ms": started.elapsed().as_millis() as u64,
                    "welcomed": live.welcomed.load(Ordering::Relaxed),
                    "connected": live.connected.load(Ordering::Relaxed),
                    "synced": live.synced.load(Ordering::Relaxed),
                    "peers": live.peers.load(Ordering::Relaxed),
                    "snapshots": live.snapshots.load(Ordering::Relaxed),
                    "inputs": live.inputs.load(Ordering::Relaxed),
                    "transfers": live.transfers.load(Ordering::Relaxed),
                })
            );
        }
    }

    live.phase.store(PHASE_DONE, Ordering::SeqCst);
    let window_seconds = window.elapsed().as_secs_f64().max(0.001);

    let mut report = LoadReport {
        scene: cli.scene.clone(),
        state_wire: match protocol {
            Protocol::Compact => 0,
            Protocol::Game if v9_clients == cli.clients => {
                pnet_core::game_protocol::PROTOCOL_VERSION
            }
            Protocol::Game => pnet_core::proto10::STATE10_VERSION,
        },
        v9_clients,
        steady: cli.steady && synced_in_time,
        ramp_ms,
        window_seconds,
        protocol: cli.protocol.clone(),
        version: pnet_core::VERSION.into(),
        clients_requested: cli.clients,
        threads,
        seconds: cli.seconds,
        rate_hz: cli.rate,
        sync_radius_m: cli.sync_radius,
        profile: cli.profile.clone(),
        sim_loss_pct: loss_pct,
        sim_jitter_ms: jitter_ms,
        min_hz: cli.min_hz,
        min_sync_pct: cli.min_sync_pct,
        ..Default::default()
    };
    let mut rtts = Vec::new();
    let mut handshakes = Vec::new();
    let mut v9_snapshots = Vec::new();
    let mut v10_snapshots = Vec::new();
    let mut total = Mark::default();
    let mut gaps = Vec::new();
    let mut ages = Vec::new();
    let mut view = ViewStats::default();
    let mut transfer_ms = Hist::default();
    for worker in workers {
        let result = worker.join().expect("load thread panicked");
        report.clients_created += result.created;
        report.connected += result.connected;
        report.welcomed += result.welcomed;
        report.synced += result.synced;
        report.saw_peers += result.saw_peers;
        report.total_snapshots += result.snapshots;
        report.total_inputs += result.inputs;
        report.errors += result.errors;
        report.wan_dropped += result.wan_dropped;
        report.wan_delayed += result.wan_delayed;
        rtts.extend(result.rtts);
        handshakes.extend(result.handshakes);
        view.merge(&result.view);
        transfer_ms.merge(&result.transfer_ms);
        report.transfers += result.transfers;
        report.transfer_failures += result.transfer_failures;
        for (shard, count) in result.bots_per_shard {
            *report.bots_per_shard.entry(shard).or_default() += count;
        }
        v9_snapshots.extend(result.v9_snapshots);
        v10_snapshots.extend(result.v10_snapshots);
        total = total.fold(result.window, |a, b| a + b);
        gaps.extend(result.longest_gaps_ms);
        ages.extend(result.checked.ages_ms);
        report.checked_entities += result.checked.entities;
        report.wrong_entities += result.checked.wrong;
        report.missing_entities += result.checked.missing;
    }
    let clients = report.clients_created.max(1) as f64;
    let snapshots = total.snapshots.max(1) as f64;
    report.wire_bytes_per_snapshot = total.bytes_in as f64 / snapshots;
    report.state_bytes_per_snapshot =
        (total.state_bytes + total.npc_batch_bytes) as f64 / snapshots;
    report.down_kbps_per_client = total.bytes_in as f64 * 8.0 / 1000.0 / window_seconds / clients;
    report.up_kbps_per_client = total.bytes_out as f64 * 8.0 / 1000.0 / window_seconds / clients;
    report.npc_batch_bytes = total.npc_batch_bytes;
    report.keyframes = total.keyframes;
    report.deltas = total.deltas;
    report.nacks = total.nacks;
    report.stale_frames = total.stale;
    report.missing_key_frames = total.missing_key;
    report.malformed_frames = total.malformed;
    gaps.sort_unstable();
    if let Some(worst) = gaps.last() {
        report.longest_gap_ms_max = *worst;
        report.longest_gap_ms_p50 = gaps[gaps.len() / 2];
    }
    ages.sort_unstable();
    if !ages.is_empty() {
        report.shown_age_ms_p50 = ages[ages.len() / 2];
        report.shown_age_ms_p95 = ages[(ages.len() * 95 / 100).min(ages.len() - 1)];
    }
    report.priority = cli.priority;
    if cli.priority {
        report.view = Some(ViewSummary::from(&view));
    }
    report.transfer_ms_p50 = transfer_ms.quantile(0.5);
    report.transfer_ms_p95 = transfer_ms.quantile(0.95);
    report.transfer_ms_max = transfer_ms.max;
    if !rtts.is_empty() {
        let sum: u64 = rtts.iter().map(|v| *v as u64).sum();
        report.rtt_avg_ms = sum as f64 / rtts.len() as f64;
        rtts.sort_unstable();
        report.rtt_p50_ms = rtts[rtts.len() / 2];
        report.rtt_p95_ms = rtts[(rtts.len() * 95 / 100).min(rtts.len() - 1)];
    }
    if !handshakes.is_empty() {
        handshakes.sort_unstable();
        let sum: u64 = handshakes.iter().map(|v| *v as u64).sum();
        report.handshake_clients = handshakes.len() as u64;
        report.handshake_avg_ms = sum as f64 / handshakes.len() as f64;
        report.handshake_p50_ms = handshakes[handshakes.len() / 2];
        report.handshake_p95_ms =
            handshakes[(handshakes.len() * 95 / 100).min(handshakes.len() - 1)];
        report.handshake_max_ms = handshakes[handshakes.len() - 1];
    }
    let seconds = window_seconds;
    let mut per_client_snapshots = [v9_snapshots.as_slice(), v10_snapshots.as_slice()].concat();
    if v9_clients > 0 && v9_clients < cli.clients {
        let median = |mut counts: Vec<u64>| {
            counts.sort_unstable();
            counts.get(counts.len() / 2).map(|count| *count as f64 / seconds)
        };
        report.snapshot_hz_p50_v9 = median(v9_snapshots);
        report.snapshot_hz_p50_v10 = median(v10_snapshots);
    }
    report.snapshot_hz = total.snapshots as f64 / clients / seconds;
    if !per_client_snapshots.is_empty() {
        per_client_snapshots.sort_unstable();
        let len = per_client_snapshots.len();
        report.snapshot_hz_p05 =
            per_client_snapshots[(len * 5 / 100).min(len - 1)] as f64 / seconds;
        report.snapshot_hz_p50 = per_client_snapshots[len / 2] as f64 / seconds;
        report.sessions_below_min_hz = per_client_snapshots
            .iter()
            .filter(|snapshots| **snapshots as f64 / seconds < cli.min_hz)
            .count() as u64;
    }
    report.rss_kb = rss_kb();

    let requested = cli.clients as u64;
    let created = report.clients_created as u64;
    // Every gate is explicit in the report, so a soak log says why it failed.
    let ok = report.clients_created == cli.clients
        && report.welcomed >= requested
        // At least 95% of the clients that were created must be synced.
        && report.synced * 100 >= created * 95
        && report.synced as f64 * 100.0 >= requested as f64 * cli.min_sync_pct
        && report.snapshot_hz >= cli.min_hz
        && report.snapshot_hz_p05 >= cli.min_hz
        && (!cli.steady || synced_in_time)
        && report.wrong_entities == 0
        && report.malformed_frames == 0;
    report.passed = ok;

    let text = serde_json::to_string_pretty(&report)?;
    if let Some(path) = &cli.report {
        std::fs::write(path, &text)?;
    }
    println!("{text}");

    if !ok {
        eprintln!(
            "FAIL: created={} welcomed={} synced={} avg_hz={:.2} p05_hz={:.2} below_min_hz={} \
             (need all clients created and welcomed, {:.1}% synced, {:.1} Hz average and p05)",
            report.clients_created,
            report.welcomed,
            report.synced,
            report.snapshot_hz,
            report.snapshot_hz_p05,
            report.sessions_below_min_hz,
            cli.min_sync_pct,
            cli.min_hz,
        );
        std::process::exit(1);
    }
    Ok(())
}

struct Config {
    pk: Vec<u8>,
    server: SocketAddr,
    protocol: Protocol,
    crowd: bool,
    steady: bool,
    clients: usize,
    v9_clients: usize,
    rate: u64,
    base: usize,
    rem: usize,
    sync_radius: f32,
    loss_pct: f64,
    jitter_ms: u32,
    join_token: Option<String>,
    quiet: bool,
    priority: bool,
    motions: Arc<Vec<Motion>>,
    directory: Option<Arc<Directory>>,
}

#[derive(Default)]
struct ThreadResult {
    view: ViewStats,
    transfer_ms: Hist,
    transfers: u64,
    transfer_failures: u64,
    bots_per_shard: std::collections::BTreeMap<String, u64>,
    created: usize,
    connected: u64,
    welcomed: u64,
    synced: u64,
    saw_peers: u64,
    snapshots: u64,
    inputs: u64,
    errors: u64,
    wan_dropped: u64,
    wan_delayed: u64,
    rtts: Vec<u32>,
    handshakes: Vec<u32>,
    /// Counters over the measured window.
    v9_snapshots: Vec<u64>,
    /// Protocol 10 clients, and every client of a compact run.
    v10_snapshots: Vec<u64>,
    window: Mark,
    longest_gaps_ms: Vec<u64>,
    checked: Checked,
}

fn run_thread(
    cfg: Arc<Config>,
    barrier: Arc<Barrier>,
    live: Arc<Live>,
    index: usize,
) -> ThreadResult {
    let mut result = ThreadResult::default();
    let count = cfg.base + usize::from(index < cfg.rem);
    let first = index * cfg.base + index.min(cfg.rem);
    let mut bots = Vec::with_capacity(count);
    for i in 0..count {
        let global = first + i;
        let name = format!("bot-{global}");
        let motion = cfg.motions.get(global).copied().unwrap_or(Motion::Classic {
            center: [0.0, 0.0],
            phase: global as f32,
        });
        let server = match &cfg.directory {
            Some(directory) => {
                let (x, z, _) = motion.at(0.0);
                directory.server_for(x, z)
            }
            None => cfg.server,
        };
        match Client::new_with_token(
            &cfg.pk,
            server,
            &name,
            cfg.protocol,
            cfg.join_token.as_deref(),
        ) {
            Ok(mut client) => {
                // The constructor sends the init just before it returns.
                let handshake_started = Instant::now();
                client.set_wan(cfg.loss_pct, cfg.jitter_ms);
                client.set_priority(cfg.priority);
                // Spread evenly, so both sides see the same mix of the scene.
                let v9 = (global + 1) * cfg.v9_clients / cfg.clients
                    != global * cfg.v9_clients / cfg.clients;
                client.set_state_v10(cfg.protocol == Protocol::Game && !v9);
                bots.push(Bot {
                    client,
                    next: None,
                    v9,
                    crowd: cfg.crowd.then(|| CrowdBot::new(global)),
                    mark: Mark::default(),
                    carried: Mark::default(),
                    last_state_ms: 0,
                    last_count: 0,
                    longest_gap_ms: 0,
                    seq: 0,
                    motion,
                    transfers: 0,
                    transfer_failures: 0,
                    snapshots_before: 0,
                    inputs_before: 0,
                    next_send_ms: (global as u64 % 100) * 10,
                    ever_synced: false,
                    ever_peer: false,
                    handshake_started,
                    handshake_ms: None,
                });
                result.created += 1;
            }
            Err(_) => result.errors += 1,
        }
    }
    barrier.wait();
    let start = Instant::now();
    let period_ms = (1000 / cfg.rate.max(1)).max(1);
    let mut last_live = 0u64;
    let mut last_snapshots = 0u64;
    let mut last_inputs = 0u64;
    let mut last_welcomed = 0u64;
    let mut last_connected = 0u64;
    let mut last_synced = 0u64;
    let mut last_peers = 0u64;
    let mut last_ready = 0u64;
    let mut phase = PHASE_RAMP;

    loop {
        let now = start.elapsed().as_millis() as u64;
        let current = live.phase.load(Ordering::SeqCst);
        if phase == PHASE_RAMP && current != PHASE_RAMP {
            phase = PHASE_MEASURE;
            for bot in &mut bots {
                if cfg.steady {
                    bot.log_if_not_ready();
                }
                // A run without --steady starts here at zero.
                bot.mark = Mark::of(&bot.client);
                bot.last_state_ms = now;
                bot.longest_gap_ms = 0;
            }
        }
        if current == PHASE_DONE {
            break;
        }
        for bot in &mut bots {
            let events = bot.client.tick(now);
            let count = bot.client.snapshots + bot.client.snapshots8;
            if count != bot.last_count {
                bot.last_count = count;
                bot.longest_gap_ms = bot
                    .longest_gap_ms
                    .max(now.saturating_sub(bot.last_state_ms));
                bot.last_state_ms = now;
            }
            if let Some(crowd) = bot.crowd.as_mut() {
                let t = now as f32 / 1000.0;
                for event in &events {
                    crowd.on_event(event);
                    if phase == PHASE_MEASURE {
                        result.checked.event(event, crowd, t);
                    }
                }
                if bot.client.welcomed {
                    crowd.drive(&mut bot.client, now, cfg.rate);
                }
            }
            // A transfer order may arrive on the current session at any time,
            // including in the same tick as the claim answer that made it
            // current: take it from the client, not from this tick's events.
            if let Some(transfer) = bot.client.transfer.take() {
                if bot.next.is_some() {
                    bot.transfer_failures += 1;
                }
                {
                    // Connect to the new shard while the old session keeps
                    // the view alive (make before break).
                    if let Ok(addr) = transfer.addr.parse::<SocketAddr>() {
                        if let Ok(mut client) = Client::new_with_token(
                            &cfg.pk,
                            addr,
                            &bot.client.name.clone(),
                            cfg.protocol,
                            cfg.join_token.as_deref(),
                        ) {
                            client.set_wan(cfg.loss_pct, cfg.jitter_ms);
                            client.set_priority(cfg.priority);
                            bot.next = Some(NextHop {
                                client,
                                transfer,
                                claimed: false,
                                since_ms: now,
                            });
                        } else {
                            bot.transfer_failures += 1;
                        }
                    } else {
                        bot.transfer_failures += 1;
                    }
                }
            }
            let mut finished: Option<bool> = None;
            if let Some(hop) = bot.next.as_mut() {
                for event in hop.client.tick(now) {
                    if let ClientEvent::Claimed(status) = event {
                        finished = Some(status == 0);
                    }
                }
                if hop.client.welcomed && !hop.claimed {
                    hop.client
                        .claim(hop.transfer.player_id, &hop.transfer.secret);
                    hop.claimed = true;
                }
                if finished.is_none() && now.saturating_sub(hop.since_ms) > 10_000 {
                    finished = Some(false);
                }
            }
            match finished {
                Some(true) => {
                    let hop = bot.next.take().expect("hop in progress");
                    result.transfer_ms.record(now.saturating_sub(hop.since_ms));
                    result.view.merge(&bot.client.view.stats);
                    bot.snapshots_before += bot.client.snapshots + bot.client.snapshots8;
                    bot.inputs_before += bot.client.inputs_sent;
                    // The new session counts from zero: keep what this one
                    // received in the measured window.
                    let used = Mark::of(&bot.client).fold(bot.mark, u64::saturating_sub);
                    bot.carried = bot.carried.fold(used, |a, b| a + b);
                    bot.mark = Mark::default();
                    bot.last_count = 0;
                    bot.client = hop.client;
                    bot.transfers += 1;
                    live.transfers.fetch_add(1, Ordering::Relaxed);
                }
                Some(false) => {
                    bot.next = None;
                    bot.transfer_failures += 1;
                }
                None => {}
            }
            if bot.handshake_ms.is_none() && bot.client.welcomed {
                bot.handshake_ms = Some(
                    bot.handshake_started
                        .elapsed()
                        .as_millis()
                        .min(u32::MAX as u128) as u32,
                );
            }
            if bot.crowd.is_none() && bot.client.welcomed && now >= bot.next_send_ms {
                bot.seq = bot.seq.wrapping_add(1);
                let t = now as f32 / 1000.0;
                let (x, z, yaw) = bot.motion.at(t);
                bot.client.send_input(&Input {
                    seq: bot.seq,
                    x,
                    y: 0.0,
                    z,
                    yaw,
                    pitch: 0.0,
                    flags: 1 | 512,
                });
                bot.next_send_ms = if now > bot.next_send_ms + period_ms * 4 {
                    now + period_ms
                } else {
                    bot.next_send_ms + period_ms
                };
            }
            if !bot.ever_synced {
                if let (Some(sent), Some(echo)) = (bot.client.last_sent_input, bot.client.self_pos)
                {
                    let dx = sent[0] - echo[0];
                    let dz = sent[2] - echo[2];
                    if dx * dx + dz * dz <= cfg.sync_radius * cfg.sync_radius {
                        bot.ever_synced = true;
                    }
                }
            }
            if bot.client.peers_seen > 0 {
                bot.ever_peer = true;
            }
        }

        if now.saturating_sub(last_live) >= 250 {
            last_live = now;
            let connected = bots.iter().filter(|b| b.client.connected).count() as u64;
            let welcomed = bots.iter().filter(|b| b.client.welcomed).count() as u64;
            let synced = bots.iter().filter(|b| b.ever_synced).count() as u64;
            let peers = bots.iter().filter(|b| b.ever_peer).count() as u64;
            let ready = bots.iter().filter(|b| b.ready()).count() as u64;
            live.ready
                .fetch_add(ready.saturating_sub(last_ready), Ordering::Relaxed);
            last_ready = last_ready.max(ready);
            let snapshots = bots
                .iter()
                .map(|b| b.snapshots_before + b.client.snapshots + b.client.snapshots8)
                .sum::<u64>();
            let inputs = bots
                .iter()
                .map(|b| b.inputs_before + b.client.inputs_sent)
                .sum::<u64>();
            live.connected
                .fetch_add(connected.saturating_sub(last_connected), Ordering::Relaxed);
            live.welcomed
                .fetch_add(welcomed.saturating_sub(last_welcomed), Ordering::Relaxed);
            live.synced
                .fetch_add(synced.saturating_sub(last_synced), Ordering::Relaxed);
            live.peers
                .fetch_add(peers.saturating_sub(last_peers), Ordering::Relaxed);
            live.snapshots
                .fetch_add(snapshots.saturating_sub(last_snapshots), Ordering::Relaxed);
            live.inputs
                .fetch_add(inputs.saturating_sub(last_inputs), Ordering::Relaxed);
            last_connected = connected;
            last_welcomed = welcomed;
            last_synced = synced;
            last_peers = peers;
            last_snapshots = snapshots;
            last_inputs = inputs;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let end = start.elapsed().as_millis() as u64;
    for bot in &bots {
        result.view.merge(&bot.client.view.stats);
        result.transfers += bot.transfers as u64;
        result.transfer_failures += bot.transfer_failures as u64;
        *result
            .bots_per_shard
            .entry(bot.client.server.to_string())
            .or_default() += 1;
        let used = Mark::of(&bot.client)
            .fold(bot.mark, u64::saturating_sub)
            .fold(bot.carried, |a, b| a + b);
        result.window = result.window.fold(used, |a, b| a + b);
        // A client that went silent shows up here, not as a missing sample.
        result.longest_gaps_ms.push(
            bot.longest_gap_ms
                .max(end.saturating_sub(bot.last_state_ms)),
        );
        if bot.v9 {
            result.v9_snapshots.push(used.snapshots);
        } else {
            result.v10_snapshots.push(used.snapshots);
        }
        if bot.client.connected {
            result.connected += 1;
        }
        if bot.client.welcomed {
            result.welcomed += 1;
        }
        if bot.ever_synced {
            result.synced += 1;
        }
        if bot.ever_peer {
            result.saw_peers += 1;
        }
        result.snapshots += bot.snapshots_before + bot.client.snapshots + bot.client.snapshots8;
        result.inputs += bot.inputs_before + bot.client.inputs_sent;
        if let Some(ms) = bot.handshake_ms {
            result.handshakes.push(ms);
        }
        result.errors += bot.client.errors;
        result.wan_dropped += bot.client.wan_dropped;
        result.wan_delayed += bot.client.wan_delayed;
        if bot.client.connected {
            result.rtts.push(bot.client.rtt_ms);
        }
    }
    if !cfg.quiet {
        println!(
            "{}",
            serde_json::json!({
                "event": "thread_done",
                "thread": index,
                "created": result.created,
                "welcomed": result.welcomed,
                "synced": result.synced,
                "snapshots": result.snapshots,
            })
        );
    }
    result
}
