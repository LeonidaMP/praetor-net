//! Multi-shard runtime: cell ownership, border handoff, ghosts and causal
//! edge events.
//!
//! A shard owns the cells the rendezvous [`crate::cells::Planner`] gives it.
//! The packet thread runs [`ShardLink::tick`]; slow work (HTTP to the
//! registry, TCP handoffs, edge delivery) runs on background threads and
//! reports back over channels, so the game loop never blocks on the network.
//!
//! **Border handoff (two-phase ownership).** A player who is `border_margin_m`
//! inside another shard's cells is exported: the source signs a ticket and
//! keeps authority while the target stages it (`Import`); only the target's
//! commit moves authority, and the source releases after it sees the commit
//! (or a status query confirms it). There is never a moment with two writers:
//! until the commit the source is the only authority, after it the target.
//! The client is told to move (`Transfer`, reliable and essential) and claims
//! its player on the target with a one-time secret. During the gap the old
//! shard keeps a read-only *residual ghost* of the player and the new shard
//! shows its ghost from the halo stream, so viewers on both sides see one
//! continuous entity (prioritized snapshots announce the id change as a
//! rename, not a remove and an add).
//!
//! **Ghosts (halo).** Every `1/ghost_hz` s a shard sends the players within
//! `halo_m` of a neighbour's cells to that neighbour over UDP, signed with
//! its handoff key. Ghosts are read-only and expire quickly; a shard never
//! accepts a ghost of a player it holds authority for.
//!
//! **Causal edge events.** Damage and blasts that cross a border are applied
//! only by the shard that has authority over the victim, exactly once:
//! applications are keyed by `(event, victim)`; an event that reaches a
//! player in the middle of an export is buffered and forwarded to the new
//! owner after the commit; an event for a player that already left follows
//! the forwarding pointer; and the ids of the events applied to a player
//! travel with it in the commit, so a late copy of an event on the new shard
//! is recognised as a duplicate. Every application, buffer, forward and drop
//! is written to the audit log so a run can be checked offline.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crossbeam_channel::{Receiver, Sender};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::cells::{CellKey, CellMap, CellReport, OwnerGrid};
use crate::handoff::{EntitySnapshot, HandoffManager, ShardId};
use crate::handoff_transport;
use crate::session::Session;
use crate::world::{PlayerView, World, GHOST_BASE, MAX_ENTITY_ID};

const GHOST_MAGIC: [u8; 4] = *b"PNGH";
const GHOSTS_PER_PACKET: usize = 22;
const EVENT_MAX_AGE_MS: u64 = 10_000;
const MAX_FORWARD_HOPS: u8 = 4;
/// Failed claims come from clients: at most this many audit lines a second,
/// the rest are only counted (`claim_audits_suppressed`).
const CLAIM_AUDITS_PER_S: u32 = 20;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub id: u32,
    /// Game UDP address clients connect to.
    pub game: String,
    /// Mesh control TCP address (handoffs, edge events).
    pub control: String,
    /// Mesh ghost UDP address.
    pub mesh: String,
    /// Hex SHA-256 of the shard's server.pub, for clients that move there.
    pub key_sha256: String,
}

/// Built-in event generator for tests: blasts on players near a border and
/// damage aimed at other shards' ghosts (players about to cross).
#[derive(Clone, Copy, Debug, Default)]
pub struct EdgeTest {
    pub blasts_per_s: f32,
    pub damage_per_s: f32,
    pub blast_radius_m: f32,
}

#[derive(Clone, Debug)]
pub struct ShardConfig {
    pub id: u32,
    pub region: String,
    /// Rendezvous registry (HTTP). `None` with a `static_map` for tests.
    pub rendezvous: Option<SocketAddr>,
    pub static_map: Option<CellMap>,
    pub static_peers: Vec<PeerInfo>,
    /// Address that other shards and moving clients use for this shard's game port.
    pub game_addr: String,
    pub control_bind: SocketAddr,
    pub mesh_bind: SocketAddr,
    /// Advertised control and mesh addresses (default: the bind addresses).
    pub control_public: Option<String>,
    pub mesh_public: Option<String>,
    pub signing_key: [u8; 32],
    pub trusted: Vec<(ShardId, [u8; 32])>,
    pub key_sha256: [u8; 32],
    pub max_players: u32,
    pub max_exports_in_flight: usize,
    pub claim_timeout_ms: u64,
    pub transit_close_ms: u64,
    pub ghost_hz: u32,
    pub ghost_timeout_ms: u64,
    pub residual_ms: u64,
    pub heartbeat_ms: u64,
    pub audit: Option<PathBuf>,
    pub edge_test: EdgeTest,
    /// Simulated slow link between shards, for tests: every export waits
    /// this long inside its two-phase window, every edge event this long
    /// before delivery. 0 in production.
    pub test_export_delay_ms: u64,
    pub test_edge_delay_ms: u64,
}

impl ShardConfig {
    pub fn new(id: u32, signing_key: [u8; 32]) -> Self {
        Self {
            id,
            region: "default".into(),
            rendezvous: None,
            static_map: None,
            static_peers: Vec::new(),
            game_addr: String::new(),
            control_bind: "127.0.0.1:0".parse().expect("static address"),
            mesh_bind: "127.0.0.1:0".parse().expect("static address"),
            control_public: None,
            mesh_public: None,
            signing_key,
            trusted: Vec::new(),
            key_sha256: [0; 32],
            max_players: crate::world::SLOT_COUNT as u32,
            max_exports_in_flight: 64,
            claim_timeout_ms: 15_000,
            transit_close_ms: 5_000,
            ghost_hz: 20,
            ghost_timeout_ms: 600,
            residual_ms: 1_500,
            heartbeat_ms: 1_000,
            audit: None,
            edge_test: EdgeTest::default(),
            test_export_delay_ms: 0,
            test_edge_delay_ms: 0,
        }
    }
}

/// The global player id of a session that joined this shard directly.
pub fn player_id_for(shard: u32, slot: u32) -> u64 {
    ((shard as u64) << 32) | (slot as u64 + 1)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum EdgeKind {
    /// Damage to one player, wherever its authority is.
    Damage { victim: u64, amount: f32 },
    /// Damage to everyone within `radius_m` of `pos` (horizontal).
    Blast {
        pos: [f32; 3],
        radius_m: f32,
        damage: f32,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EdgeEvent {
    /// Globally unique: origin shard in the top bits, a sequence below.
    pub id: u64,
    pub origin: u32,
    pub sent_unix_ms: u64,
    pub hops: u8,
    pub kind: EdgeKind,
}

/// Counters, reported in the server report and the per-second status line.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ShardStats {
    pub map_epoch: u64,
    pub cells_owned: u64,
    pub peers: u64,
    pub exports_started: u64,
    pub exports_committed: u64,
    pub exports_failed: u64,
    pub exports_in_flight: u64,
    pub imports_committed: u64,
    pub claims: u64,
    pub claim_failures: u64,
    pub claim_audits_suppressed: u64,
    pub claim_timeouts: u64,
    pub transit_closed: u64,
    pub ghosts: u64,
    pub ghost_packets_out: u64,
    pub ghost_packets_in: u64,
    pub ghost_bad_signatures: u64,
    pub ghost_rejected_local: u64,
    pub ghost_entries_out: u64,
    pub events_originated: u64,
    pub events_applied: u64,
    pub events_buffered: u64,
    pub events_forwarded: u64,
    pub events_duplicate: u64,
    pub events_dropped: u64,
    pub events_send_failed: u64,
    /// Export start to commit, ms.
    pub handoff_ms: crate::view::Hist,
    /// Commit to the client's claim on the target, ms.
    pub claim_ms: crate::view::Hist,
}

/// Messages from background threads to the packet thread.
pub enum ShardMsg {
    Map {
        map: CellMap,
        peers: Vec<PeerInfo>,
    },
    Imported {
        entity: EntitySnapshot,
        secret: [u8; 32],
        recent: Vec<u64>,
    },
    ExportDone {
        player_id: u64,
        target: u32,
        result: Result<(), String>,
    },
    Edge(EdgeEvent),
}

struct ExportJob {
    entity: EntitySnapshot,
    target: u32,
    addr: SocketAddr,
    secret: [u8; 32],
    recent: Vec<u64>,
}

struct EdgeJob {
    addr: SocketAddr,
    event: EdgeEvent,
}

struct Peer {
    info: PeerInfo,
    control: Option<SocketAddr>,
    mesh: Option<SocketAddr>,
    key: Option<VerifyingKey>,
}

struct Exporting {
    slot: u32,
    target: u32,
    started_ms: u64,
    buffered: Vec<(u64, f32)>,
}

struct Incoming {
    entity: EntitySnapshot,
    secret: [u8; 32],
    health: f32,
    recent: Vec<u64>,
    committed_ms: u64,
    deadline_ms: u64,
}

struct Ghost {
    id: u32,
    view: PlayerView,
    owner: u32,
    last_ms: u64,
    last_sent_ms: u64,
    residual: bool,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct GhostEntry {
    player_id: u64,
    pos: [f32; 3],
    vel: [f32; 3],
    yaw: f32,
    flags: u32,
    health: f32,
}

#[derive(Serialize, Deserialize)]
struct GhostPacket {
    shard: u32,
    seq: u64,
    sent_unix_ms: u64,
    entries: Vec<GhostEntry>,
}

/// What the packet thread lends the shard link each step.
pub struct ShardCtx<'a> {
    pub world: &'a mut World,
    pub slots: &'a mut [Option<Session>],
    pub socket: &'a UdpSocket,
    pub now: u64,
    pub unix_ms: u64,
}

/// Packet-thread side of the shard runtime.
pub struct ShardLink {
    cfg: ShardConfig,
    manager: Arc<Mutex<HandoffManager>>,
    msgs: Receiver<ShardMsg>,
    exports: Sender<ExportJob>,
    edges: Sender<EdgeJob>,
    mesh: UdpSocket,
    signer: SigningKey,
    reports: Arc<Mutex<Vec<CellReport>>>,
    players_now: Arc<std::sync::atomic::AtomicU32>,
    map: Option<CellMap>,
    grid: Option<OwnerGrid>,
    peers: HashMap<u32, Peer>,
    local: HashMap<u64, u32>,
    exporting: HashMap<u64, Exporting>,
    released: HashMap<u64, (u32, u64)>,
    incoming: HashMap<u64, Incoming>,
    transit: HashMap<u32, (u64, u64)>,
    retry_after: HashMap<u64, u64>,
    /// Claim secrets of exports in flight, for the Transfer after commit.
    secrets: HashMap<u64, [u8; 32]>,
    ghosts: HashMap<u64, Ghost>,
    ghost_ids: VecDeque<u32>,
    ghost_quarantine: VecDeque<(u32, u64)>,
    next_ghost_id: u32,
    ghost_seq: u64,
    ghost_last_seq: HashMap<u32, u64>,
    event_seq: u64,
    seen_blasts: HashSet<u64>,
    seen_order: VecDeque<(u64, u64)>,
    applied: HashSet<(u64, u64)>,
    applied_order: VecDeque<((u64, u64), u64)>,
    recent_by_player: HashMap<u64, VecDeque<(u64, u64)>>,
    crossings: HashMap<CellKey, u32>,
    rng: u64,
    next_ghost_ms: u64,
    next_report_ms: u64,
    next_test_ms: u64,
    pub stats: ShardStats,
    audit: Option<BufWriter<std::fs::File>>,
    audit_lines: u64,
    /// (window start ms, failed-claim audit lines in it).
    claim_audit_window: (u64, u32),
    pub control_addr: SocketAddr,
    pub mesh_addr: SocketAddr,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, chunk) in text.as_bytes().chunks(2).enumerate() {
        let pair = std::str::from_utf8(chunk).ok()?;
        out[index] = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

fn random32() -> [u8; 32] {
    let mut out = [0u8; 32];
    let _ = getrandom::getrandom(&mut out);
    out
}

/// One blocking HTTP/1.1 request with `Connection: close`. Small and
/// dependency-free; the registry is a loopback or private-network service.
pub fn http(addr: SocketAddr, method: &str, path: &str, body: &str) -> io::Result<(u16, String)> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no HTTP header end"))?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no HTTP status"))?;
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        dechunk(body)
    } else {
        body.to_string()
    };
    Ok((status, body))
}

fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    loop {
        let Some((size, tail)) = rest.split_once("\r\n") else {
            break;
        };
        let Ok(size) = usize::from_str_radix(size.trim(), 16) else {
            break;
        };
        if size == 0 || tail.len() < size {
            break;
        }
        out.push_str(&tail[..size]);
        rest = tail[size..].trim_start_matches("\r\n");
    }
    out
}

impl ShardLink {
    /// Bind the mesh sockets and start the background threads.
    pub fn start(cfg: ShardConfig) -> anyhow::Result<ShardLink> {
        let manager = Arc::new(Mutex::new(HandoffManager::new(ShardId(cfg.id))));
        let (msg_tx, msg_rx) = crossbeam_channel::unbounded::<ShardMsg>();
        let control = std::net::TcpListener::bind(cfg.control_bind)?;
        let control_addr = control.local_addr()?;
        let mesh = UdpSocket::bind(cfg.mesh_bind)?;
        mesh.set_nonblocking(true)?;
        let mesh_addr = mesh.local_addr()?;
        let _ = socket2::SockRef::from(&mesh).set_recv_buffer_size(4 * 1024 * 1024);

        // Mesh control listener.
        let hooks = {
            let commit_tx = msg_tx.clone();
            let edge_tx = msg_tx.clone();
            Arc::new(handoff_transport::MeshHooks {
                on_commit: Box::new(move |entity, secret, recent| {
                    let _ = commit_tx.send(ShardMsg::Imported {
                        entity,
                        secret,
                        recent,
                    });
                }),
                on_edge: Box::new(move |event| {
                    let _ = edge_tx.send(ShardMsg::Edge(event));
                }),
            })
        };
        handoff_transport::serve_mesh(control, manager.clone(), cfg.trusted.clone(), hooks);

        // Export workers: the TCP two-phase exchange, off the game loop.
        let (export_tx, export_rx) = crossbeam_channel::unbounded::<ExportJob>();
        for index in 0..4 {
            let rx = export_rx.clone();
            let tx = msg_tx.clone();
            let manager = manager.clone();
            let key = cfg.signing_key;
            let delay = Duration::from_millis(cfg.test_export_delay_ms);
            std::thread::Builder::new()
                .name(format!("pnet-export-{index}"))
                .spawn(move || {
                    for job in rx.iter() {
                        if !delay.is_zero() {
                            std::thread::sleep(delay);
                        }
                        let player_id = job.entity.player_id;
                        let result = handoff_transport::export_transfer(
                            &manager,
                            &key,
                            ShardId(job.target),
                            job.addr,
                            job.entity,
                            job.secret,
                            job.recent,
                            30,
                        )
                        .map(|_| ());
                        let _ = tx.send(ShardMsg::ExportDone {
                            player_id,
                            target: job.target,
                            result,
                        });
                    }
                })?;
        }

        // Edge event sender: reliable delivery with a few retries.
        let (edge_tx, edge_rx) = crossbeam_channel::unbounded::<EdgeJob>();
        {
            let failed_tx = msg_tx.clone();
            let delay = Duration::from_millis(cfg.test_edge_delay_ms);
            std::thread::Builder::new()
                .name("pnet-edge-send".into())
                .spawn(move || {
                    for job in edge_rx.iter() {
                        if !delay.is_zero() {
                            std::thread::sleep(delay);
                        }
                        let mut delivered = false;
                        for attempt in 0..3 {
                            match handoff_transport::send_edge(job.addr, &job.event) {
                                Ok(()) => {
                                    delivered = true;
                                    break;
                                }
                                Err(error) => {
                                    tracing::debug!(attempt, "edge send to {}: {error}", job.addr);
                                    std::thread::sleep(Duration::from_millis(20 << attempt));
                                }
                            }
                        }
                        if !delivered {
                            // Hand it back: the packet thread records the drop.
                            let mut event = job.event;
                            event.hops = u8::MAX;
                            let _ = failed_tx.send(ShardMsg::Edge(event));
                        }
                    }
                })?;
        }

        let reports = Arc::new(Mutex::new(Vec::new()));
        let players_now = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let control_public = cfg
            .control_public
            .clone()
            .unwrap_or_else(|| control_addr.to_string());
        let mesh_public = cfg
            .mesh_public
            .clone()
            .unwrap_or_else(|| mesh_addr.to_string());
        if let Some(registry) = cfg.rendezvous {
            let agent = Agent {
                registry,
                id: cfg.id,
                region: cfg.region.clone(),
                entry: serde_json::json!({
                    "id": cfg.id,
                    "address": cfg.game_addr,
                    "region": cfg.region,
                    "players": 0,
                    "max_players": cfg.max_players,
                    "last_seen_ms": 0,
                    "control": control_public,
                    "mesh": mesh_public,
                    "key_sha256": hex(&cfg.key_sha256),
                }),
                max_players: cfg.max_players,
                interval: Duration::from_millis(cfg.heartbeat_ms.max(100)),
                reports: reports.clone(),
                players: players_now.clone(),
                tx: msg_tx.clone(),
            };
            std::thread::Builder::new()
                .name("pnet-shard-agent".into())
                .spawn(move || agent.run())?;
        } else if let Some(map) = cfg.static_map.clone() {
            let _ = msg_tx.send(ShardMsg::Map {
                map,
                peers: cfg.static_peers.clone(),
            });
        }

        let audit = match &cfg.audit {
            Some(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                Some(BufWriter::new(
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)?,
                ))
            }
            None => None,
        };
        let signer = SigningKey::from_bytes(&cfg.signing_key);
        let rng = u64::from_le_bytes(random32()[..8].try_into().expect("8 bytes")) | 1;
        tracing::info!(
            shard = cfg.id,
            control = %control_addr,
            mesh = %mesh_addr,
            "shard mesh ready (handoff control, ghost stream)"
        );
        Ok(ShardLink {
            cfg,
            manager,
            msgs: msg_rx,
            exports: export_tx,
            edges: edge_tx,
            mesh,
            signer,
            reports,
            players_now,
            map: None,
            grid: None,
            peers: HashMap::new(),
            local: HashMap::new(),
            exporting: HashMap::new(),
            released: HashMap::new(),
            incoming: HashMap::new(),
            transit: HashMap::new(),
            retry_after: HashMap::new(),
            secrets: HashMap::new(),
            ghosts: HashMap::new(),
            ghost_ids: VecDeque::new(),
            ghost_quarantine: VecDeque::new(),
            next_ghost_id: GHOST_BASE,
            ghost_seq: 0,
            ghost_last_seq: HashMap::new(),
            event_seq: 0,
            seen_blasts: HashSet::new(),
            seen_order: VecDeque::new(),
            applied: HashSet::new(),
            applied_order: VecDeque::new(),
            recent_by_player: HashMap::new(),
            crossings: HashMap::new(),
            rng,
            next_ghost_ms: 0,
            next_report_ms: 0,
            next_test_ms: 0,
            stats: ShardStats::default(),
            audit,
            audit_lines: 0,
            claim_audit_window: (0, 0),
            control_addr,
            mesh_addr,
        })
    }

    pub fn id(&self) -> u32 {
        self.cfg.id
    }

    fn audit(&mut self, unix_ms: u64, event: &str, fields: serde_json::Value) {
        let Some(out) = self.audit.as_mut() else {
            return;
        };
        let mut line = serde_json::json!({"t": unix_ms, "shard": self.cfg.id, "ev": event});
        if let (Some(line), serde_json::Value::Object(extra)) = (line.as_object_mut(), fields) {
            line.extend(extra);
        }
        let _ = writeln!(out, "{line}");
        self.audit_lines += 1;
        if self.audit_lines % 256 == 0 {
            let _ = out.flush();
        }
    }

    /// Audits a failed claim within the per-second bound: a client can send
    /// claims as fast as it likes, the audit file grows by at most
    /// `CLAIM_AUDITS_PER_S` lines a second.
    fn audit_claim_failure(&mut self, ctx: &ShardCtx, event: &str, fields: serde_json::Value) {
        let (start, count) = &mut self.claim_audit_window;
        if ctx.now.saturating_sub(*start) >= 1000 {
            *start = ctx.now;
            *count = 0;
        }
        if *count >= CLAIM_AUDITS_PER_S {
            self.stats.claim_audits_suppressed += 1;
            return;
        }
        *count += 1;
        self.audit(ctx.unix_ms, event, fields);
    }

    pub fn flush_audit(&mut self, ctx: &ShardCtx) {
        let local: Vec<u64> = self.local.keys().copied().collect();
        let incoming: Vec<u64> = self.incoming.keys().copied().collect();
        self.audit(
            ctx.unix_ms,
            "final",
            serde_json::json!({"local": local, "incoming": incoming, "stats": self.stats}),
        );
        if let Some(out) = self.audit.as_mut() {
            let _ = out.flush();
        }
    }

    fn rand(&mut self) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng
    }

    fn alloc_ghost_id(&mut self, now: u64) -> Option<u32> {
        while let Some((id, until)) = self.ghost_quarantine.front().copied() {
            if until > now {
                break;
            }
            self.ghost_quarantine.pop_front();
            self.ghost_ids.push_back(id);
        }
        if let Some(id) = self.ghost_ids.pop_front() {
            return Some(id);
        }
        if self.next_ghost_id <= MAX_ENTITY_ID {
            let id = self.next_ghost_id;
            self.next_ghost_id += 1;
            return Some(id);
        }
        None
    }

    fn free_ghost_id(&mut self, id: u32, now: u64) {
        // A freed id waits before reuse: a client must not mistake a new ghost
        // for an old one under the same id in a base frame.
        self.ghost_quarantine.push_back((id, now + 5_000));
    }

    /// The session's player id when it joins here directly.
    pub fn player_id_for(&self, slot: u32) -> u64 {
        player_id_for(self.cfg.id, slot)
    }

    /// One step of the packet loop.
    pub fn tick(&mut self, ctx: &mut ShardCtx) {
        for _ in 0..4096 {
            let Ok(msg) = self.msgs.try_recv() else { break };
            self.on_msg(msg, ctx);
        }
        self.read_mesh(ctx);
        self.border_pass(ctx);
        self.expire(ctx);
        if ctx.now >= self.next_ghost_ms {
            self.next_ghost_ms = ctx.now + (1000 / self.cfg.ghost_hz.max(1)) as u64;
            self.send_ghosts(ctx);
        }
        if ctx.now >= self.next_test_ms {
            self.next_test_ms = ctx.now + 50;
            self.edge_test(ctx, 0.05);
        }
        if ctx.now >= self.next_report_ms {
            self.next_report_ms = ctx.now + 1000;
            self.report_cells(ctx);
        }
        let ghosts: Vec<(u32, PlayerView)> = self
            .ghosts
            .values()
            .map(|ghost| (ghost.id, ghost.view.clone()))
            .collect();
        self.stats.ghosts = ghosts.len() as u64;
        ctx.world.set_ghosts(ghosts);
        ctx.world.prune_aliases(ctx.now);
        self.stats.exports_in_flight = self.exporting.len() as u64;
    }

    fn on_msg(&mut self, msg: ShardMsg, ctx: &mut ShardCtx) {
        match msg {
            ShardMsg::Map { map, peers } => self.on_map(map, peers, ctx),
            ShardMsg::Imported {
                entity,
                secret,
                recent,
            } => {
                let player_id = entity.player_id;
                for event in &recent {
                    self.mark_applied(*event, player_id, ctx.now);
                }
                self.stats.imports_committed += 1;
                self.audit(
                    ctx.unix_ms,
                    "import_committed",
                    serde_json::json!({"player": player_id, "from_slot": entity.slot, "events": recent.len()}),
                );
                self.incoming.insert(
                    player_id,
                    Incoming {
                        health: entity.health as f32,
                        entity,
                        secret,
                        recent,
                        committed_ms: ctx.now,
                        deadline_ms: ctx.now + self.cfg.claim_timeout_ms,
                    },
                );
            }
            ShardMsg::ExportDone {
                player_id,
                target,
                result,
            } => self.on_export_done(player_id, target, result, ctx),
            ShardMsg::Edge(event) => {
                if event.hops == u8::MAX {
                    self.stats.events_send_failed += 1;
                    let victim = match &event.kind {
                        EdgeKind::Damage { victim, .. } => *victim,
                        EdgeKind::Blast { .. } => 0,
                    };
                    self.audit(
                        ctx.unix_ms,
                        "edge_send_failed",
                        serde_json::json!({"event": event.id, "victim": victim}),
                    );
                } else {
                    self.apply_event(event, ctx);
                }
            }
        }
    }

    fn on_map(&mut self, map: CellMap, peers: Vec<PeerInfo>, ctx: &mut ShardCtx) {
        let changed = self.map.as_ref().map_or(true, |old| old.epoch != map.epoch);
        self.peers.clear();
        for info in peers {
            if info.id == self.cfg.id {
                continue;
            }
            let key = self
                .cfg
                .trusted
                .iter()
                .find(|(shard, _)| shard.0 == info.id)
                .and_then(|(_, public)| VerifyingKey::from_bytes(public).ok());
            let control = info.control.parse().ok();
            let mesh = info.mesh.parse().ok();
            self.peers.insert(
                info.id,
                Peer {
                    info,
                    control,
                    mesh,
                    key,
                },
            );
        }
        self.stats.peers = self.peers.len() as u64;
        if changed {
            let owned = map
                .cells
                .iter()
                .filter(|cell| cell.owner == self.cfg.id)
                .count();
            self.stats.map_epoch = map.epoch;
            self.stats.cells_owned = owned as u64;
            tracing::info!(
                shard = self.cfg.id,
                epoch = map.epoch,
                cells = map.cells.len(),
                owned,
                "cell map"
            );
            self.audit(
                ctx.unix_ms,
                "map",
                serde_json::json!({"epoch": map.epoch, "cells": map.cells.len(), "owned": owned}),
            );
            self.grid = Some(map.grid());
            self.map = Some(map);
        }
    }

    fn peer_control(&self, shard: u32) -> Option<SocketAddr> {
        self.peers.get(&shard).and_then(|peer| peer.control)
    }

    /// Players this shard has authority over right now: keep the manager in
    /// step and start exports for the ones settled inside another shard.
    fn border_pass(&mut self, ctx: &mut ShardCtx) {
        let Some(grid) = self.grid.as_ref() else {
            return;
        };
        let margin = self
            .map
            .as_ref()
            .map_or(8.0, |map| map.config.border_margin_m);
        let me = self.cfg.id;
        let mut starts: Vec<(u64, u32, u32)> = Vec::new();
        let mut holds: Vec<(u64, EntitySnapshot)> = Vec::new();
        for slot in ctx.world.active().to_vec() {
            let Some(session) = ctx.slots.get(slot as usize).and_then(|s| s.as_ref()) else {
                continue;
            };
            if !session.joined || session.transfer_out {
                continue;
            }
            let player_id = session.player_id;
            let Some(view) = ctx.world.get(slot) else {
                continue;
            };
            if !self.local.contains_key(&player_id) {
                holds.push((player_id, entity_of(player_id, slot, view)));
            }
            if self.exporting.contains_key(&player_id)
                || self
                    .retry_after
                    .get(&player_id)
                    .is_some_and(|until| *until > ctx.now)
            {
                continue;
            }
            if let Some(target) = grid.settled_foreign_owner(view.pos[0], view.pos[2], margin, me) {
                starts.push((player_id, slot, target));
            }
        }
        for (player_id, entity) in holds {
            let slot = entity.slot;
            let held = {
                let mut manager = self.manager.lock().unwrap_or_else(|p| p.into_inner());
                manager.holds(player_id) || manager.hold(entity).is_ok()
            };
            if held {
                self.local.insert(player_id, slot);
            }
        }
        for (player_id, slot, target) in starts {
            if self.exporting.len() >= self.cfg.max_exports_in_flight {
                break;
            }
            if !self.local.contains_key(&player_id) {
                continue;
            }
            let Some(addr) = self.peer_control(target) else {
                continue;
            };
            let Some(view) = ctx.world.get(slot) else {
                continue;
            };
            let entity = entity_of(player_id, slot, view);
            let secret = random32();
            let recent: Vec<u64> = self
                .recent_by_player
                .get(&player_id)
                .map(|events| events.iter().map(|(event, _)| *event).collect())
                .unwrap_or_default();
            if let Some(leaf) = grid_leaf(self.grid.as_ref(), view.pos) {
                *self.crossings.entry(leaf).or_default() += 1;
            }
            self.exporting.insert(
                player_id,
                Exporting {
                    slot,
                    target,
                    started_ms: ctx.now,
                    buffered: Vec::new(),
                },
            );
            self.stats.exports_started += 1;
            let pos = view.pos;
            self.audit(
                ctx.unix_ms,
                "export_start",
                serde_json::json!({"player": player_id, "to": target, "pos": pos}),
            );
            let _ = self.exports.send(ExportJob {
                entity,
                target,
                addr,
                secret,
                recent,
            });
            // Remember the secret: the Transfer message needs it after commit.
            self.pending_secret_insert(player_id, secret);
        }
    }

    fn pending_secret_insert(&mut self, player_id: u64, secret: [u8; 32]) {
        self.retry_after.remove(&player_id);
        self.secrets.insert(player_id, secret);
    }

    fn on_export_done(
        &mut self,
        player_id: u64,
        target: u32,
        result: Result<(), String>,
        ctx: &mut ShardCtx,
    ) {
        let Some(export) = self.exporting.remove(&player_id) else {
            return;
        };
        let secret = self.secrets.remove(&player_id).unwrap_or([0; 32]);
        let elapsed = ctx.now.saturating_sub(export.started_ms);
        match result {
            Ok(()) => {
                self.stats.exports_committed += 1;
                self.stats.handoff_ms.record(elapsed);
                self.local.remove(&player_id);
                self.released.insert(player_id, (target, ctx.now));
                self.recent_by_player.remove(&player_id);
                // The player stays visible here as a read-only residual ghost
                // until the new owner's halo stream takes over.
                let session_ok = ctx
                    .slots
                    .get(export.slot as usize)
                    .and_then(|s| s.as_ref())
                    .is_some_and(|s| s.player_id == player_id);
                if let Some(view) = ctx.world.take(export.slot) {
                    if let Some(id) = self.alloc_ghost_id(ctx.now) {
                        ctx.world.alias(export.slot, id, ctx.now);
                        self.ghosts.insert(
                            player_id,
                            Ghost {
                                id,
                                view,
                                owner: target,
                                last_ms: ctx.now,
                                last_sent_ms: 0,
                                residual: true,
                            },
                        );
                    }
                }
                if session_ok {
                    if let Some(session) = ctx.slots[export.slot as usize].as_mut() {
                        session.transfer_out = true;
                        if let Some(peer) = self.peers.get(&target) {
                            let body = transfer_body(player_id, &secret, &peer.info);
                            session.rel_tx.enqueue(
                                crate::proto::KIND_TRANSFER,
                                &body,
                                session.rel_rx.ack(),
                                ctx.now,
                            );
                            let _ = session.send_due_reliable(ctx.socket, ctx.now);
                        }
                    }
                    self.transit.insert(export.slot, (player_id, ctx.now));
                }
                self.audit(
                    ctx.unix_ms,
                    "export_committed",
                    serde_json::json!({"player": player_id, "to": target, "planned_to": export.target, "ms": elapsed, "buffered": export.buffered.len()}),
                );
                // Events that arrived during the two-phase window go to the
                // new owner with their original ids.
                for (event, amount) in export.buffered {
                    self.forward_damage(event, player_id, amount, target, 1, ctx);
                }
            }
            Err(error) => {
                self.stats.exports_failed += 1;
                self.retry_after.insert(player_id, ctx.now + 1_000);
                self.audit(
                    ctx.unix_ms,
                    "export_failed",
                    serde_json::json!({"player": player_id, "to": target, "ms": elapsed, "error": error}),
                );
                tracing::warn!(player_id, target, "export failed: {error}");
                // Authority never left: apply what was buffered here.
                for (event, amount) in export.buffered {
                    self.apply_damage(event, player_id, amount, 0, "after_abort", ctx);
                }
            }
        }
    }

    /// A client asks for its transferred player. Returns the reply status:
    /// 0 claimed, 1 unknown or expired, 2 wrong secret.
    pub fn claim(&mut self, slot: u32, body: &[u8], ctx: &mut ShardCtx) -> u8 {
        if body.len() != 40 {
            self.stats.claim_failures += 1;
            return 1;
        }
        let player_id = u64::from_le_bytes(body[..8].try_into().expect("8 bytes"));
        let Some(incoming) = self.incoming.get(&player_id) else {
            self.stats.claim_failures += 1;
            self.audit_claim_failure(
                ctx,
                "claim_unknown",
                serde_json::json!({"player": player_id, "slot": slot}),
            );
            return 1;
        };
        if !bool::from(subtle::ConstantTimeEq::ct_eq(
            &incoming.secret[..],
            &body[8..40],
        )) {
            self.stats.claim_failures += 1;
            self.audit_claim_failure(
                ctx,
                "claim_bad_secret",
                serde_json::json!({"player": player_id, "slot": slot}),
            );
            return 2;
        }
        let incoming = self.incoming.remove(&player_id).expect("checked");
        let ghost = self.ghosts.remove(&player_id);
        let vel = ghost.as_ref().map_or([0.0; 3], |g| g.view.vel);
        // The old owner kept streaming the player until it released it, so
        // the ghost is fresher than the ticket: start from its extrapolated
        // position, which is also where viewers here last saw the player.
        let pos = match ghost.as_ref() {
            Some(g) => {
                let dt = ctx.now.saturating_sub(g.last_ms).min(500) as f32 / 1000.0;
                [
                    g.view.pos[0] + g.view.vel[0] * dt,
                    g.view.pos[1] + g.view.vel[1] * dt,
                    g.view.pos[2] + g.view.vel[2] * dt,
                ]
            }
            None => incoming.entity.position,
        };
        let name = incoming.entity.name.clone();
        let view = PlayerView {
            slot,
            name,
            pos,
            vel,
            yaw: incoming.entity.yaw,
            pitch: 0.0,
            health: incoming.health,
            armor: 0.0,
            weapon: 0,
            flags: 1,
            input_seq: 0,
            last_input_ms: ctx.now,
            vehicle_id: 0,
            seat: 0,
            character_hash: incoming.entity.character_hash as u32,
            model: incoming.entity.model as u64,
        };
        ctx.world.place(slot, view, ctx.now);
        if let Some(ghost) = ghost {
            ctx.world.alias(ghost.id, slot, ctx.now);
            self.free_ghost_id(ghost.id, ctx.now);
        }
        if let Some(session) = ctx.slots.get_mut(slot as usize).and_then(|s| s.as_mut()) {
            session.player_id = player_id;
            session.last_input_seq = 0;
        }
        self.local.insert(player_id, slot);
        self.released.remove(&player_id);
        let mut log = VecDeque::new();
        for event in incoming.recent {
            log.push_back((event, ctx.now));
        }
        self.recent_by_player.insert(player_id, log);
        let waited = ctx.now.saturating_sub(incoming.committed_ms);
        self.stats.claims += 1;
        self.stats.claim_ms.record(waited);
        self.audit(
            ctx.unix_ms,
            "claimed",
            serde_json::json!({"player": player_id, "slot": slot, "ms": waited, "health": incoming.health}),
        );
        0
    }

    /// The server closed a session (idle, overflow or transfer done).
    pub fn on_session_closed(&mut self, player_id: u64, slot: u32, ctx_unix_ms: u64) {
        self.transit.remove(&slot);
        if self.local.get(&player_id) == Some(&slot) && !self.exporting.contains_key(&player_id) {
            self.local.remove(&player_id);
            self.recent_by_player.remove(&player_id);
            self.manager
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .release(player_id);
            self.audit(
                ctx_unix_ms,
                "left",
                serde_json::json!({"player": player_id, "slot": slot}),
            );
        }
    }

    fn expire(&mut self, ctx: &mut ShardCtx) {
        let now = ctx.now;
        // Unclaimed imports.
        let late: Vec<u64> = self
            .incoming
            .iter()
            .filter(|(_, incoming)| incoming.deadline_ms <= now)
            .map(|(id, _)| *id)
            .collect();
        for player_id in late {
            self.incoming.remove(&player_id);
            self.manager
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .release(player_id);
            if let Some(ghost) = self.ghosts.remove(&player_id) {
                self.free_ghost_id(ghost.id, now);
            }
            self.stats.claim_timeouts += 1;
            self.audit(
                ctx.unix_ms,
                "claim_timeout",
                serde_json::json!({"player": player_id}),
            );
        }
        // Sessions that moved away: close them after the grace period.
        let done: Vec<u32> = self
            .transit
            .iter()
            .filter(|(_, (_, since))| now.saturating_sub(*since) >= self.cfg.transit_close_ms)
            .map(|(slot, _)| *slot)
            .collect();
        for slot in done {
            self.transit.remove(&slot);
            if let Some(session) = ctx.slots.get_mut(slot as usize).and_then(|s| s.as_mut()) {
                if session.transfer_out {
                    session.joined = false;
                    session.last_seen_ms = 0;
                    self.stats.transit_closed += 1;
                }
            }
        }
        // Ghosts: halo ghosts expire fast, residuals a little later, and the
        // ghost of a player committed here waits for its claim.
        let timeout = self.cfg.ghost_timeout_ms;
        let residual = self.cfg.residual_ms;
        let stale: Vec<u64> = self
            .ghosts
            .iter()
            .filter(|(player_id, ghost)| {
                !self.incoming.contains_key(player_id)
                    && now.saturating_sub(ghost.last_ms)
                        > if ghost.residual { residual } else { timeout }
            })
            .map(|(id, _)| *id)
            .collect();
        for player_id in stale {
            if let Some(ghost) = self.ghosts.remove(&player_id) {
                self.free_ghost_id(ghost.id, now);
            }
        }
        self.released
            .retain(|_, (_, at)| now.saturating_sub(*at) < 60_000);
        self.retry_after.retain(|_, until| *until > now);
        while let Some(((event, player), at)) = self.applied_order.front().copied() {
            if now.saturating_sub(at) < 30_000 {
                break;
            }
            self.applied_order.pop_front();
            self.applied.remove(&(event, player));
        }
        while let Some((event, at)) = self.seen_order.front().copied() {
            if now.saturating_sub(at) < 30_000 {
                break;
            }
            self.seen_order.pop_front();
            self.seen_blasts.remove(&event);
        }
        for log in self.recent_by_player.values_mut() {
            while log
                .front()
                .is_some_and(|(_, at)| now.saturating_sub(*at) > 20_000)
            {
                log.pop_front();
            }
        }
    }

    fn send_ghosts(&mut self, ctx: &mut ShardCtx) {
        let Some(grid) = self.grid.as_ref() else {
            return;
        };
        let halo = self.map.as_ref().map_or(60.0, |map| map.config.halo_m);
        let me = self.cfg.id;
        let mut batches: HashMap<u32, Vec<GhostEntry>> = HashMap::new();
        let mut owners = Vec::new();
        for (player_id, slot) in &self.local {
            let Some(view) = ctx.world.get(*slot) else {
                continue;
            };
            grid.foreign_owners_near(view.pos[0], view.pos[2], halo, me, &mut owners);
            for owner in &owners {
                batches.entry(*owner).or_default().push(GhostEntry {
                    player_id: *player_id,
                    pos: view.pos,
                    vel: view.vel,
                    yaw: view.yaw,
                    flags: view.flags,
                    health: view.health,
                });
            }
        }
        for (owner, entries) in batches {
            let Some(addr) = self.peers.get(&owner).and_then(|peer| peer.mesh) else {
                continue;
            };
            for chunk in entries.chunks(GHOSTS_PER_PACKET) {
                self.ghost_seq += 1;
                let packet = GhostPacket {
                    shard: me,
                    seq: self.ghost_seq,
                    sent_unix_ms: ctx.unix_ms,
                    entries: chunk.to_vec(),
                };
                let Ok(payload) = bincode::serialize(&packet) else {
                    continue;
                };
                let signature = self.signer.sign(&payload);
                let mut datagram = Vec::with_capacity(payload.len() + 70);
                datagram.extend_from_slice(&GHOST_MAGIC);
                datagram.extend_from_slice(&(payload.len() as u16).to_le_bytes());
                datagram.extend_from_slice(&payload);
                datagram.extend_from_slice(&signature.to_bytes());
                if self.mesh.send_to(&datagram, addr).is_ok() {
                    self.stats.ghost_packets_out += 1;
                    self.stats.ghost_entries_out += chunk.len() as u64;
                }
            }
        }
    }

    fn read_mesh(&mut self, ctx: &mut ShardCtx) {
        let mut buf = [0u8; 2048];
        for _ in 0..512 {
            let n = match self.mesh.recv_from(&mut buf) {
                Ok((n, _)) => n,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => continue,
            };
            if n < 6 + 64 || buf[..4] != GHOST_MAGIC {
                continue;
            }
            let len = u16::from_le_bytes([buf[4], buf[5]]) as usize;
            if 6 + len + 64 != n {
                continue;
            }
            let payload = &buf[6..6 + len];
            let Ok(signature) = <[u8; 64]>::try_from(&buf[6 + len..n]) else {
                continue;
            };
            let Ok(packet) = bincode::deserialize::<GhostPacket>(payload) else {
                continue;
            };
            let Some(key) = self.peers.get(&packet.shard).and_then(|peer| peer.key) else {
                self.stats.ghost_bad_signatures += 1;
                continue;
            };
            if key
                .verify(payload, &Signature::from_bytes(&signature))
                .is_err()
            {
                self.stats.ghost_bad_signatures += 1;
                continue;
            }
            let last = self.ghost_last_seq.entry(packet.shard).or_insert(0);
            if packet.seq.saturating_add(4096) < *last {
                continue;
            }
            *last = (*last).max(packet.seq);
            self.stats.ghost_packets_in += 1;
            for entry in packet.entries {
                // Never shadow a player we hold authority for.
                if self.local.contains_key(&entry.player_id)
                    || self.exporting.contains_key(&entry.player_id)
                {
                    self.stats.ghost_rejected_local += 1;
                    continue;
                }
                if !entry
                    .pos
                    .iter()
                    .chain(entry.vel.iter())
                    .all(|v| v.is_finite())
                {
                    continue;
                }
                match self.ghosts.get_mut(&entry.player_id) {
                    Some(ghost) => {
                        if packet.sent_unix_ms < ghost.last_sent_ms {
                            continue;
                        }
                        ghost.view.pos = entry.pos;
                        ghost.view.vel = entry.vel;
                        ghost.view.yaw = entry.yaw;
                        ghost.view.flags = entry.flags;
                        ghost.view.health = entry.health;
                        ghost.owner = packet.shard;
                        ghost.last_ms = ctx.now;
                        ghost.last_sent_ms = packet.sent_unix_ms;
                        ghost.residual = false;
                    }
                    None => {
                        let Some(id) = self.alloc_ghost_id(ctx.now) else {
                            continue;
                        };
                        let view = PlayerView {
                            slot: id,
                            name: String::new(),
                            pos: entry.pos,
                            vel: entry.vel,
                            yaw: entry.yaw,
                            pitch: 0.0,
                            health: entry.health,
                            armor: 0.0,
                            weapon: 0,
                            flags: entry.flags,
                            input_seq: 0,
                            last_input_ms: ctx.now,
                            vehicle_id: 0,
                            seat: 0,
                            character_hash: 0,
                            model: 0,
                        };
                        self.ghosts.insert(
                            entry.player_id,
                            Ghost {
                                id,
                                view,
                                owner: packet.shard,
                                last_ms: ctx.now,
                                last_sent_ms: packet.sent_unix_ms,
                                residual: false,
                            },
                        );
                    }
                }
            }
        }
    }

    fn report_cells(&mut self, ctx: &mut ShardCtx) {
        let Some(grid) = self.grid.as_ref() else {
            return;
        };
        let mut cells: HashMap<CellKey, (u32, f32)> = HashMap::new();
        for slot in self.local.values() {
            let Some(view) = ctx.world.get(*slot) else {
                continue;
            };
            if let Some(leaf) = grid.leaf_at(view.pos[0], view.pos[2]) {
                let entry = cells.entry(leaf).or_default();
                entry.0 += 1;
                entry.1 += crate::world::speed(view.vel);
            }
        }
        let crossings = std::mem::take(&mut self.crossings);
        let mut reports: Vec<CellReport> = Vec::new();
        if let Some(map) = &self.map {
            for cell in map.cells.iter().filter(|cell| cell.owner == self.cfg.id) {
                let (players, speed_sum) = cells.get(&cell.key).copied().unwrap_or((0, 0.0));
                reports.push(CellReport {
                    key: cell.key,
                    players,
                    speed_mps: if players > 0 {
                        speed_sum / players as f32
                    } else {
                        0.0
                    },
                    crossings_per_s: crossings.get(&cell.key).copied().unwrap_or(0) as f32,
                });
            }
        }
        *self.reports.lock().unwrap_or_else(|p| p.into_inner()) = reports;
        self.players_now.store(
            self.local.len() as u32,
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    // ---- edge events ----

    fn next_event_id(&mut self) -> u64 {
        self.event_seq += 1;
        ((self.cfg.id as u64) << 40) | self.event_seq
    }

    fn mark_applied(&mut self, event: u64, player: u64, now: u64) {
        if self.applied.insert((event, player)) {
            self.applied_order.push_back(((event, player), now));
        }
    }

    fn apply_damage(
        &mut self,
        event: u64,
        victim: u64,
        amount: f32,
        hops: u8,
        via: &str,
        ctx: &mut ShardCtx,
    ) {
        if self.applied.contains(&(event, victim)) {
            self.stats.events_duplicate += 1;
            self.audit(
                ctx.unix_ms,
                "edge_duplicate",
                serde_json::json!({"event": event, "victim": victim, "via": via}),
            );
            return;
        }
        if let Some(export) = self.exporting.get_mut(&victim) {
            if !export.buffered.iter().any(|(id, _)| *id == event) {
                export.buffered.push((event, amount));
                self.stats.events_buffered += 1;
                self.audit(
                    ctx.unix_ms,
                    "edge_buffered",
                    serde_json::json!({"event": event, "victim": victim, "via": via}),
                );
            } else {
                self.stats.events_duplicate += 1;
            }
            return;
        }
        if let Some(slot) = self.local.get(&victim).copied() {
            if let Some(player) = ctx.world.player_mut(slot) {
                player.health -= amount;
            }
            self.mark_applied(event, victim, ctx.now);
            self.recent_by_player
                .entry(victim)
                .or_default()
                .push_back((event, ctx.now));
            self.stats.events_applied += 1;
            self.audit(
                ctx.unix_ms,
                "edge_applied",
                serde_json::json!({"event": event, "victim": victim, "amount": amount, "via": via}),
            );
            return;
        }
        if let Some(incoming) = self.incoming.get_mut(&victim) {
            incoming.health -= amount;
            incoming.recent.push(event);
            self.mark_applied(event, victim, ctx.now);
            self.stats.events_applied += 1;
            self.audit(ctx.unix_ms, "edge_applied", serde_json::json!({"event": event, "victim": victim, "amount": amount, "via": format!("{via}+incoming")}));
            return;
        }
        if let Some((target, _)) = self.released.get(&victim).copied() {
            if hops < MAX_FORWARD_HOPS {
                self.forward_damage(event, victim, amount, target, hops + 1, ctx);
                return;
            }
        }
        self.stats.events_dropped += 1;
        self.audit(ctx.unix_ms, "edge_dropped", serde_json::json!({"event": event, "victim": victim, "via": via, "reason": "no authority here and no forwarding pointer"}));
    }

    fn forward_damage(
        &mut self,
        event: u64,
        victim: u64,
        amount: f32,
        target: u32,
        hops: u8,
        ctx: &mut ShardCtx,
    ) {
        let Some(addr) = self.peer_control(target) else {
            self.stats.events_dropped += 1;
            self.audit(
                ctx.unix_ms,
                "edge_dropped",
                serde_json::json!({"event": event, "victim": victim, "reason": "unknown peer"}),
            );
            return;
        };
        let forwarded = EdgeEvent {
            id: event,
            origin: self.cfg.id,
            sent_unix_ms: ctx.unix_ms,
            hops,
            kind: EdgeKind::Damage { victim, amount },
        };
        let _ = self.edges.send(EdgeJob {
            addr,
            event: forwarded,
        });
        self.stats.events_forwarded += 1;
        self.audit(
            ctx.unix_ms,
            "edge_forwarded",
            serde_json::json!({"event": event, "victim": victim, "to": target, "hops": hops}),
        );
    }

    fn apply_event(&mut self, event: EdgeEvent, ctx: &mut ShardCtx) {
        if ctx.unix_ms.saturating_sub(event.sent_unix_ms) > EVENT_MAX_AGE_MS {
            self.stats.events_dropped += 1;
            self.audit(
                ctx.unix_ms,
                "edge_dropped",
                serde_json::json!({"event": event.id, "reason": "stale"}),
            );
            return;
        }
        match event.kind {
            EdgeKind::Damage { victim, amount } => {
                self.apply_damage(event.id, victim, amount, event.hops, "damage", ctx);
            }
            EdgeKind::Blast {
                pos,
                radius_m,
                damage,
            } => {
                if !self.seen_blasts.insert(event.id) {
                    self.stats.events_duplicate += 1;
                    return;
                }
                self.seen_order.push_back((event.id, ctx.now));
                let r2 = radius_m * radius_m;
                let inside = |p: [f32; 3]| {
                    let dx = p[0] - pos[0];
                    let dz = p[2] - pos[2];
                    dx * dx + dz * dz <= r2
                };
                let mut victims: Vec<u64> = Vec::new();
                for (player_id, slot) in &self.local {
                    if ctx.world.get(*slot).is_some_and(|view| inside(view.pos)) {
                        victims.push(*player_id);
                    }
                }
                for (player_id, incoming) in &self.incoming {
                    if inside(incoming.entity.position) {
                        victims.push(*player_id);
                    }
                }
                victims.sort_unstable();
                victims.dedup();
                self.audit(
                    ctx.unix_ms,
                    "blast",
                    serde_json::json!({"event": event.id, "origin": event.origin, "pos": pos, "radius": radius_m, "victims": victims}),
                );
                for victim in victims {
                    self.apply_damage(event.id, victim, damage, 0, "blast", ctx);
                }
                // The origin fans the blast out to every shard it touches.
                if event.origin == self.cfg.id && event.hops == 0 {
                    let mut owners = Vec::new();
                    if let Some(grid) = self.grid.as_ref() {
                        grid.foreign_owners_near(
                            pos[0],
                            pos[2],
                            radius_m,
                            self.cfg.id,
                            &mut owners,
                        );
                    }
                    for owner in owners {
                        let Some(addr) = self.peer_control(owner) else {
                            continue;
                        };
                        let mut copy = event.clone();
                        copy.hops = 1;
                        let _ = self.edges.send(EdgeJob { addr, event: copy });
                        self.stats.events_forwarded += 1;
                    }
                }
            }
        }
    }

    /// Built-in event generator (off unless configured): blasts on players
    /// near a border and damage aimed at other shards' ghosts.
    fn edge_test(&mut self, ctx: &mut ShardCtx, dt_s: f32) {
        let test = self.cfg.edge_test;
        if test.blasts_per_s <= 0.0 && test.damage_per_s <= 0.0 {
            return;
        }
        let Some(grid) = self.grid.clone() else {
            return;
        };
        let halo = self.map.as_ref().map_or(60.0, |map| map.config.halo_m);
        let chance = |rate: f32, rng: u64| (rng % 1_000_000) as f32 / 1_000_000.0 < rate * dt_s;
        let roll = self.rand();
        if chance(test.blasts_per_s, roll) && !self.local.is_empty() {
            // A local player with a foreign shard within the blast radius.
            let radius = if test.blast_radius_m > 0.0 {
                test.blast_radius_m
            } else {
                20.0
            };
            let mut near_border: Vec<[f32; 3]> = Vec::new();
            let mut owners = Vec::new();
            for slot in self.local.values() {
                if let Some(view) = ctx.world.get(*slot) {
                    grid.foreign_owners_near(
                        view.pos[0],
                        view.pos[2],
                        radius,
                        self.cfg.id,
                        &mut owners,
                    );
                    if !owners.is_empty() {
                        near_border.push(view.pos);
                    }
                }
            }
            if !near_border.is_empty() {
                let pos = near_border[(self.rand() % near_border.len() as u64) as usize];
                let event = EdgeEvent {
                    id: self.next_event_id(),
                    origin: self.cfg.id,
                    sent_unix_ms: ctx.unix_ms,
                    hops: 0,
                    kind: EdgeKind::Blast {
                        pos,
                        radius_m: radius,
                        damage: 1.0,
                    },
                };
                self.stats.events_originated += 1;
                self.audit(ctx.unix_ms, "edge_sent", serde_json::json!({"event": event.id, "kind": "blast", "pos": pos, "radius": radius}));
                self.apply_event(event, ctx);
            }
        }
        let roll = self.rand();
        if chance(test.damage_per_s, roll) && !self.ghosts.is_empty() {
            let candidates: Vec<(u64, u32)> = self
                .ghosts
                .iter()
                .filter(|(_, ghost)| !ghost.residual)
                .map(|(player_id, ghost)| (*player_id, ghost.owner))
                .collect();
            if !candidates.is_empty() {
                let (victim, owner) = candidates[(self.rand() % candidates.len() as u64) as usize];
                let id = self.next_event_id();
                self.stats.events_originated += 1;
                self.audit(ctx.unix_ms, "edge_sent", serde_json::json!({"event": id, "kind": "damage", "victim": victim, "to": owner}));
                if let Some(addr) = self.peer_control(owner) {
                    let event = EdgeEvent {
                        id,
                        origin: self.cfg.id,
                        sent_unix_ms: ctx.unix_ms,
                        hops: 0,
                        kind: EdgeKind::Damage {
                            victim,
                            amount: 1.0,
                        },
                    };
                    let _ = self.edges.send(EdgeJob { addr, event });
                } else {
                    self.stats.events_dropped += 1;
                }
            }
        }
        let _ = halo;
    }
}

fn entity_of(player_id: u64, slot: u32, view: &PlayerView) -> EntitySnapshot {
    let mut name: String = view
        .name
        .chars()
        .filter(|c| !c.is_control())
        .take(48)
        .collect();
    if name.is_empty() {
        name = format!("player-{player_id}");
    }
    EntitySnapshot {
        player_id,
        slot,
        name,
        position: view.pos,
        yaw: if view.yaw.is_finite() { view.yaw } else { 0.0 },
        health: view.health.round().clamp(i32::MIN as f32, i32::MAX as f32) as i32,
        character_hash: view.character_hash as u64,
        model: view.model as u32,
    }
}

fn grid_leaf(grid: Option<&OwnerGrid>, pos: [f32; 3]) -> Option<CellKey> {
    grid.and_then(|grid| grid.leaf_at(pos[0], pos[2]))
}

/// `Transfer` body: player id, claim secret, the target's key fingerprint and
/// its game address.
pub fn transfer_body(player_id: u64, secret: &[u8; 32], peer: &PeerInfo) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + 32 + 32 + 1 + peer.game.len());
    body.extend_from_slice(&player_id.to_le_bytes());
    body.extend_from_slice(secret);
    body.extend_from_slice(&parse_hex32(&peer.key_sha256).unwrap_or([0; 32]));
    let addr = peer.game.as_bytes();
    body.push(addr.len().min(255) as u8);
    body.extend_from_slice(&addr[..addr.len().min(255)]);
    body
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    pub player_id: u64,
    pub secret: [u8; 32],
    pub key_sha256: [u8; 32],
    pub addr: String,
}

pub fn decode_transfer(body: &[u8]) -> Option<Transfer> {
    if body.len() < 73 {
        return None;
    }
    let len = body[72] as usize;
    if body.len() != 73 + len {
        return None;
    }
    Some(Transfer {
        player_id: u64::from_le_bytes(body[..8].try_into().ok()?),
        secret: body[8..40].try_into().ok()?,
        key_sha256: body[40..72].try_into().ok()?,
        addr: String::from_utf8(body[73..].to_vec()).ok()?,
    })
}

/// Background agent: registers with the rendezvous, heartbeats the cell
/// populations and fetches the map when its epoch changes.
struct Agent {
    registry: SocketAddr,
    id: u32,
    region: String,
    entry: serde_json::Value,
    max_players: u32,
    interval: Duration,
    reports: Arc<Mutex<Vec<CellReport>>>,
    players: Arc<std::sync::atomic::AtomicU32>,
    tx: Sender<ShardMsg>,
}

#[derive(Deserialize)]
struct CellsReply {
    map: CellMap,
    shards: Vec<PeerInfo>,
}

impl Agent {
    fn run(self) {
        let mut registered = false;
        let mut epoch = 0u64;
        let mut last_fetch = std::time::Instant::now() - Duration::from_secs(60);
        loop {
            if !registered {
                match http(
                    self.registry,
                    "POST",
                    "/v1/register",
                    &self.entry.to_string(),
                ) {
                    Ok((201, _)) | Ok((200, _)) => {
                        registered = true;
                        tracing::info!(shard = self.id, "registered with the rendezvous");
                    }
                    Ok((status, body)) => tracing::warn!(status, "rendezvous register: {body}"),
                    Err(error) => tracing::warn!("rendezvous register: {error}"),
                }
            }
            let cells = self
                .reports
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let players = self
                .players
                .load(std::sync::atomic::Ordering::Relaxed)
                .min(self.max_players);
            let beat = serde_json::json!({
                "id": self.id,
                "players": players,
                "max_players": self.max_players,
                "cells": cells,
            });
            let mut remote_epoch = 0u64;
            match http(self.registry, "POST", "/v1/heartbeat", &beat.to_string()) {
                Ok((200, body)) => {
                    remote_epoch = serde_json::from_str::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|value| value.get("epoch").and_then(|e| e.as_u64()))
                        .unwrap_or(0);
                }
                Ok((404, _)) => registered = false,
                Ok((status, body)) => tracing::warn!(status, "rendezvous heartbeat: {body}"),
                Err(error) => tracing::warn!("rendezvous heartbeat: {error}"),
            }
            if registered
                && (remote_epoch != epoch || last_fetch.elapsed() >= Duration::from_secs(5))
            {
                let path = format!("/v1/cells?region={}", self.region);
                match http(self.registry, "GET", &path, "") {
                    Ok((200, body)) => match serde_json::from_str::<CellsReply>(&body) {
                        Ok(reply) => {
                            epoch = reply.map.epoch;
                            last_fetch = std::time::Instant::now();
                            let _ = self.tx.send(ShardMsg::Map {
                                map: reply.map,
                                peers: reply.shards,
                            });
                        }
                        Err(error) => tracing::warn!("rendezvous cells: {error}"),
                    },
                    Ok((status, body)) => tracing::warn!(status, "rendezvous cells: {body}"),
                    Err(error) => tracing::warn!("rendezvous cells: {error}"),
                }
            }
            std::thread::sleep(self.interval);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_body_roundtrips() {
        let peer = PeerInfo {
            id: 2,
            game: "127.0.0.1:40002".into(),
            control: String::new(),
            mesh: String::new(),
            key_sha256: hex(&[7u8; 32]),
        };
        let body = transfer_body(99, &[5u8; 32], &peer);
        let transfer = decode_transfer(&body).unwrap();
        assert_eq!(transfer.player_id, 99);
        assert_eq!(transfer.secret, [5u8; 32]);
        assert_eq!(transfer.key_sha256, [7u8; 32]);
        assert_eq!(transfer.addr, "127.0.0.1:40002");
        assert!(decode_transfer(&body[..body.len() - 1]).is_none());
        assert_eq!(parse_hex32(&hex(&[0xab; 32])), Some([0xab; 32]));
        assert_eq!(player_id_for(3, 0), (3u64 << 32) | 1);
    }

    #[test]
    fn failed_claims_are_counted_and_their_audit_lines_bounded() {
        let dir = std::env::temp_dir().join(format!(
            "pnet-claim-audit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let path = dir.join("audit.jsonl");
        let mut cfg = ShardConfig::new(1, [9u8; 32]);
        cfg.audit = Some(path.clone());
        let mut link = ShardLink::start(cfg).expect("shard link");
        let mut world = World::new();
        let mut slots: Vec<Option<Session>> = (0..4).map(|_| None).collect();
        let socket = UdpSocket::bind("127.0.0.1:0").expect("socket");
        let mut ctx = ShardCtx {
            world: &mut world,
            slots: &mut slots,
            socket: &socket,
            now: 5_000,
            unix_ms: 1_700_000_005_000,
        };
        // A client claiming a player this shard never imported, as fast as
        // it likes: every attempt fails and is counted, the audit file gets
        // at most CLAIM_AUDITS_PER_S lines a second.
        let mut body = 77u64.to_le_bytes().to_vec();
        body.extend_from_slice(&[1u8; 32]);
        for _ in 0..100 {
            assert_eq!(link.claim(0, &body, &mut ctx), 1);
        }
        assert_eq!(link.claim(0, &body[..39], &mut ctx), 1);
        ctx.now += 1_000;
        assert_eq!(link.claim(0, &body, &mut ctx), 1);
        assert_eq!(link.stats.claim_failures, 102);
        assert_eq!(
            link.stats.claim_audits_suppressed,
            100 - CLAIM_AUDITS_PER_S as u64
        );
        link.flush_audit(&ctx);
        let text = std::fs::read_to_string(&path).expect("audit file");
        let audited = text
            .lines()
            .filter(|line| line.contains("\"claim_unknown\""))
            .count();
        assert_eq!(audited, CLAIM_AUDITS_PER_S as usize + 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
