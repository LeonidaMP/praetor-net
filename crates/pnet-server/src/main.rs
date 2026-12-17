//! `pnet-server` — Praetor Net game server entry point.
//!
//! The `game` protocol runs the same authoritative game core as the legacy
//! listener. Praetor carries its protocol-8 messages, so accounts, characters,
//! moderation, anti-cheat, vehicles, NPCs and data-only mods keep their behavior.

use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use clap::{Parser, Subcommand};
use parking_lot::Mutex;
use pnet_core::client::Protocol;
use pnet_core::crypto;
use pnet_core::game_backend::GameBackend;
use pnet_core::handoff::{EntitySnapshot, HandoffManager, ShardId};
use pnet_core::handoff_transport;
use pnet_core::metrics::Metrics;
use pnet_core::proto10::StateLimits;
use pnet_core::rendezvous::Registry;
use pnet_core::server::{HeartbeatConfig, Server, ServerConfig};

#[path = "legacy/admin.rs"]
mod admin;
#[path = "legacy/auth.rs"]
mod auth;
mod backend;
#[path = "legacy/charstore.rs"]
mod charstore;
#[path = "legacy/companion.rs"]
mod companion;
#[path = "legacy/database.rs"]
mod database;
/// Protocol 9: appearance, player damage and Lua/JavaScript resources. The
/// same file the GNS server uses.
mod extensions;
mod metrics_http;
#[path = "legacy/mods.rs"]
mod mods;
#[path = "legacy/npc.rs"]
mod npc;
#[path = "legacy/protocol.rs"]
mod protocol;
#[path = "legacy/state.rs"]
mod state;

use backend::{apply_mod_vehicles, PraetorBackend};

#[derive(Parser)]
#[command(
    name = "pnet-server",
    version,
    about = "PRAETOR NET/1 — encrypted raw-UDP game server"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create server.key (secret) and server.pub (pinned by clients).
    Keygen {
        #[arg(long, default_value = "keys")]
        out: PathBuf,
    },
    /// Create join.token keys without rotating server.key.
    JoinKeygen {
        #[arg(long, default_value = "keys")]
        out: PathBuf,
    },
    /// Create an Ed25519 secret/public keypair for shard-to-shard handoff.
    HandoffKeygen {
        #[arg(long, default_value = "keys/handoff")]
        out: PathBuf,
    },
    /// Serve the shard rendezvous registry (register, heartbeat, lookup).
    Rendezvous {
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        #[arg(long, default_value_t = 39080)]
        port: u16,
        #[command(flatten)]
        cells: CellArgs,
    },
    /// Issue a signed, expiring join token. Print it to stdout.
    Token {
        #[arg(long, default_value = "keys/join.key")]
        join_key: PathBuf,
        /// Bind the token to this exact player name. Omit for a bearer token.
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value_t = 3600)]
        ttl_seconds: u64,
    },
    Serve(ServeArgs),
}

/// Dynamic cell map that the rendezvous plans for multi-shard regions.
#[derive(clap::Args, Clone, Debug)]
struct CellArgs {
    /// Plan cell maps: split crowded cells, rebalance shards, merge quiet ones.
    #[arg(long)]
    cells: bool,
    /// South-west corner of each region, metres.
    #[arg(long, default_value_t = -1000.0, allow_hyphen_values = true)]
    cells_origin_x: f32,
    #[arg(long, default_value_t = -1000.0, allow_hyphen_values = true)]
    cells_origin_z: f32,
    /// Side of the square region, metres.
    #[arg(long, default_value_t = 2000.0)]
    cells_size: f32,
    #[arg(long, default_value_t = 5)]
    cells_depth: u8,
    /// Never split below this cell side, metres.
    #[arg(long, default_value_t = 125.0)]
    cells_min_m: f32,
    /// Split a cell above this many players.
    #[arg(long, default_value_t = 400)]
    cells_split: u32,
    /// Merge four siblings below this many players together.
    #[arg(long, default_value_t = 120)]
    cells_merge: u32,
    #[arg(long, default_value_t = 10_000)]
    cells_cooldown_ms: u64,
    /// Refuse a split whose borders would carry more crossings per second.
    #[arg(long, default_value_t = 40.0)]
    cells_max_handoffs: f32,
    /// Players this close to another shard's cells are ghosted to it, metres.
    /// Keep it at least the interest radius.
    #[arg(long, default_value_t = 160.0)]
    cells_halo: f32,
    /// A player must be this far inside another shard's cell to move.
    #[arg(long, default_value_t = 8.0)]
    cells_margin: f32,
    #[arg(long, default_value_t = 2_000)]
    cells_plan_ms: u64,
}

impl CellArgs {
    fn config(&self) -> pnet_core::cells::CellConfig {
        pnet_core::cells::CellConfig {
            origin: [self.cells_origin_x, self.cells_origin_z],
            size_m: self.cells_size,
            max_depth: self.cells_depth,
            min_cell_m: self.cells_min_m,
            split_players: self.cells_split,
            merge_players: self.cells_merge,
            cooldown_ms: self.cells_cooldown_ms,
            max_handoffs_per_s: self.cells_max_handoffs,
            halo_m: self.cells_halo,
            border_margin_m: self.cells_margin,
            ..pnet_core::cells::CellConfig::default()
        }
    }
}

#[derive(clap::Args, Clone)]
struct ServeArgs {
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,
    #[arg(long, default_value_t = pnet_core::server::DEFAULT_PORT)]
    port: u16,
    #[arg(long, default_value = "keys/server.key")]
    key: PathBuf,
    /// compact (high-scale sync) or game (full game protocol).
    #[arg(long, default_value = "game")]
    protocol: String,
    #[arg(long, default_value_t = 2048)]
    sessions: usize,
    #[arg(long, default_value_t = 30)]
    tick_hz: u32,
    #[arg(long, default_value_t = 20)]
    snapshot_hz: u32,
    /// Offer the optional snapshot compressor to clients that advertise it.
    #[arg(long)]
    compress_snapshots: bool,
    /// Player interest radius in metres. Default: 350 game, 80 compact.
    #[arg(long)]
    radius: Option<f32>,
    /// Most players in one snapshot. Default: 64 game, 24 compact. Protocol 9
    /// clients get at most 64, or 32 above 200 players online.
    #[arg(long)]
    entities: Option<usize>,
    /// Vehicle interest radius in metres (game protocol). Default 450.
    #[arg(long)]
    vehicle_radius: Option<f32>,
    /// Most vehicles in one snapshot. Default: 128 game, 48 compact. Protocol 9
    /// clients get at most 128, or 64 above 200 players online.
    #[arg(long)]
    vehicles: Option<usize>,
    /// Refuse protocol 10 clients. Both protocols are served by default; the
    /// game then joins with protocol 9 by itself.
    #[arg(long)]
    no_state_v10: bool,
    /// Parallel snapshot build+seal+send threads for this shard.
    #[arg(long, default_value_t = 8)]
    snap_threads: usize,
    #[arg(long, default_value_t = 8)]
    handshake_workers: usize,
    /// Per-IP handshake attempts per second. The loopback load test needs a
    /// high value; a public server should use 16–64.
    #[arg(long, default_value_t = 100_000)]
    hs_per_ip: u32,
    /// Stop after this many seconds and write the report. 0 runs forever.
    #[arg(long, default_value_t = 0)]
    seconds: u64,
    #[arg(long, default_value = "Praetor Official")]
    name: String,
    #[arg(long)]
    report: Option<PathBuf>,
    #[arg(long)]
    quiet: bool,
    /// Master registry base URL, for example https://leonidamp.org/leonidamp.
    /// Omit on a private server to keep it off the public list.
    #[arg(long)]
    master_url: Option<String>,
    /// Ed25519 join-token verification key. Required on a public shard.
    #[arg(long)]
    join_public_key: Option<PathBuf>,
    /// Permit a non-loopback bind without a join token. Use only for a
    /// deliberate open test shard.
    #[arg(long)]
    allow_open: bool,
    /// Optional registry bearer token. Also read from PNET_MASTER_TOKEN.
    /// Community servers do not need a token.
    #[arg(long, default_value = "")]
    master_token: String,
    /// Official registry header. Also read from
    /// PRAETOR_MASTER_OFFICIAL_TOKEN. Leave empty for a community shard.
    #[arg(long, default_value = "")]
    master_official_token: String,
    /// Public IP and UDP port written to the registry. When omitted, the
    /// public IP is detected automatically and this server's UDP port is used.
    #[arg(long)]
    public_address: Option<String>,
    #[arg(long, default_value = "Community")]
    region: String,
    /// Registry display name. Defaults to --name.
    #[arg(long)]
    registry_name: Option<String>,
    /// Version shown in the master list. Defaults to the pnet-server version.
    #[arg(long, default_value = env!("CARGO_PKG_VERSION"))]
    registry_version: String,
    /// Pinned public key written to the registry. Defaults to server.pub next
    /// to --key.
    #[arg(long)]
    public_key: Option<PathBuf>,
    #[arg(long, default_value_t = 30)]
    master_interval: u64,
    /// JSON progression backup. The official server uses /opt/praetor/data/progression.json.
    #[arg(long, default_value = "progression.json")]
    progression: PathBuf,
    /// MariaDB/MySQL URL for account characters. Also PRAETOR_DATABASE_URL.
    #[arg(long)]
    database_url: Option<String>,
    /// Data-only JSON mods. Each may add welcome text and fixed vehicle spawns.
    #[arg(long, default_value = "mods")]
    mods_dir: PathBuf,
    /// Lua/JavaScript resources: one folder each with a resource.json.
    #[arg(long, default_value = "resources")]
    resources: PathBuf,
    /// Saved data of the resources (kvpSet), one JSON file per resource.
    #[arg(long, default_value = "resource-data")]
    resource_data: PathBuf,
    /// Every character's appearance (protocol 9).
    #[arg(long, default_value = "appearances.json")]
    appearance_store: PathBuf,
    /// Turn player versus player damage off.
    #[arg(long)]
    no_pvp: bool,
    /// Comma-separated names that get admin menus. Never taken from a client.
    #[arg(long, default_value = "")]
    admins: String,
    #[arg(long, default_value_t = 0)]
    starting_balance: i64,
    /// Anti-cheat violations inside the window that kick a player. 0 logs only.
    #[arg(long, default_value_t = 5)]
    ac_strikes: u32,
    #[arg(long, default_value_t = 60)]
    ac_window_seconds: u64,
    #[arg(long, default_value_t = 30)]
    vehicle_orphan_seconds: u64,
    #[arg(long, default_value_t = 60.0)]
    voice_range: f32,
    /// Serve Prometheus `/metrics` on a loopback port. Needs the admin token.
    #[arg(long)]
    metrics: bool,
    #[arg(long, default_value = "127.0.0.1")]
    metrics_bind: String,
    #[arg(long, default_value_t = 39003)]
    metrics_port: u16,
    /// Loopback admin and account API. Keep this off the public interface.
    #[arg(long, default_value = "127.0.0.1")]
    admin_bind: String,
    #[arg(long, default_value_t = 39002)]
    admin_port: u16,
    #[arg(long, default_value = "logs/admin-audit.log")]
    audit_log: PathBuf,
    /// Serve shard-to-shard handoff on this TCP control port. Off by default.
    #[arg(long)]
    handoff_port: Option<u16>,
    /// Bind address for the handoff control listener.
    #[arg(long, default_value = "127.0.0.1")]
    handoff_bind: String,
    /// This shard id. Required with --handoff-port.
    #[arg(long)]
    handoff_shard: Option<u32>,
    /// Ed25519 secret (32 raw bytes) used to sign exports from this shard.
    #[arg(long)]
    handoff_key: Option<PathBuf>,
    /// Trusted source shard and Ed25519 public key (32 raw bytes), as
    /// SHARD_ID=PATH. Repeat for more than one source shard.
    #[arg(long = "handoff-trust", value_name = "SHARD_ID=PATH")]
    handoff_trust: Vec<String>,
    /// Append each committed handoff entity to this JSON Lines file.
    #[arg(long)]
    handoff_report: Option<PathBuf>,
    /// Send prioritized snapshots (interest management, LOD tiers, smoothing
    /// data) to compact clients that declare support.
    #[arg(long)]
    priority_snapshots: bool,
    /// Prioritized snapshots: enter radius, metres (members leave 20 m later).
    #[arg(long, default_value_t = 150.0)]
    interest_radius: f32,
    /// Prioritized snapshots: most entities one viewer tracks.
    #[arg(long, default_value_t = 64)]
    interest_members: usize,
    /// Prioritized snapshots: entities refreshed per frame (besides forced).
    #[arg(long, default_value_t = 24)]
    interest_budget: usize,
    /// Prioritized snapshots: new members admitted per frame.
    #[arg(long, default_value_t = 8)]
    interest_enters: usize,
    /// Run as shard N of a multi-shard region (needs --shard-rendezvous,
    /// --handoff-key and --handoff-trust for every peer).
    #[arg(long)]
    shard_id: Option<u32>,
    /// Rendezvous registry address (HOST:PORT) that plans the cell map.
    #[arg(long)]
    shard_rendezvous: Option<String>,
    /// Game address other shards hand clients to. Default: --bind:--port.
    #[arg(long)]
    shard_game_addr: Option<String>,
    /// Mesh control listener (TCP: handoffs, edge events).
    #[arg(long, default_value = "127.0.0.1:0")]
    shard_control: String,
    /// Mesh ghost socket (UDP: halo stream).
    #[arg(long, default_value = "127.0.0.1:0")]
    shard_mesh: String,
    /// Audit log of every handoff and edge event (JSON Lines).
    #[arg(long)]
    shard_audit: Option<PathBuf>,
    /// Test generator: border blasts per second (0 = off).
    #[arg(long, default_value_t = 0.0)]
    edge_test_blasts: f32,
    /// Test generator: damage events at other shards' ghosts per second.
    #[arg(long, default_value_t = 0.0)]
    edge_test_damage: f32,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let cli = Cli::parse();
    match cli.command {
        Command::Keygen { out } => {
            let (public, secret) = crypto::keygen(&out)?;
            println!("public: {}", public.display());
            println!("secret: {}", secret.display());
            println!("join public: {}", out.join("join.pub").display());
            println!("join secret: {}", out.join("join.key").display());
            Ok(())
        }
        Command::JoinKeygen { out } => {
            let (public, secret) = crypto::join_keygen(&out)?;
            println!("join public: {}", public.display());
            println!("join secret: {}", secret.display());
            Ok(())
        }
        Command::HandoffKeygen { out } => {
            let (secret, public) = pnet_core::handoff::keygen()?;
            let key_path = out.with_extension("key");
            let public_path = out.with_extension("pub");
            if let Some(parent) = key_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .with_context(|| format!("create {}", parent.display()))?;
                }
            }
            std::fs::write(&key_path, secret)
                .with_context(|| format!("write {}", key_path.display()))?;
            std::fs::write(&public_path, public)
                .with_context(|| format!("write {}", public_path.display()))?;
            println!("secret: {}", key_path.display());
            println!("public: {}", public_path.display());
            Ok(())
        }
        Command::Token {
            join_key,
            name,
            ttl_seconds,
        } => {
            let key = crypto::load_join_secret(&join_key)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            println!(
                "{}",
                pnet_core::join::issue(&key, name.as_deref(), ttl_seconds, now)?
            );
            Ok(())
        }
        Command::Rendezvous { bind, port, cells } => run_rendezvous(&bind, port, &cells),
        Command::Serve(args) => run(args),
    }
}

/// Small blocking HTTP registry. It uses the same request handler as the unit
/// tests, so the lookup rules are tested without sockets.
fn run_rendezvous(bind: &str, port: u16, cells: &CellArgs) -> Result<()> {
    use tiny_http::{Header, Response, Server};

    let address: IpAddr = bind.parse().context("invalid rendezvous bind")?;
    let server = Server::http((bind, port)).map_err(|error| anyhow::anyhow!("{error}"))?;
    if let Some(local) = server.server_addr().to_ip() {
        tracing::info!("rendezvous registry listening on http://{local}");
    } else {
        tracing::info!("rendezvous registry listening on {bind}:{port}");
    }
    let _ = address;
    let json =
        Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).expect("static header");
    let mut registry = if cells.cells {
        let config = cells.config();
        config.validate().map_err(|error| anyhow::anyhow!("cell config: {error}"))?;
        tracing::info!(?config, "rendezvous plans cell maps");
        Registry::with_cells(config, cells.cells_plan_ms)
    } else {
        Registry::new()
    };
    let mut next_prune = now_ms() + 30_000;
    for mut request in server.incoming_requests() {
        let mut body = Vec::new();
        let _ = request.as_reader().read_to_end(&mut body);
        let now = now_ms();
        if now >= next_prune {
            registry.prune(now, 60_000);
            next_prune = now + 30_000;
        }
        let method = request.method().as_str().to_string();
        let path = request.url().to_string();
        let (status, reply) =
            pnet_core::rendezvous::handle_http(&method, &path, &body, now, &mut registry);
        let _ = request.respond(
            Response::from_string(reply)
                .with_status_code(status)
                .with_header(json.clone()),
        );
    }
    Ok(())
}

fn read_handoff_key(path: &Path) -> Result<[u8; 32]> {
    let bytes =
        std::fs::read(path).with_context(|| format!("read handoff key {}", path.display()))?;
    bytes.as_slice().try_into().map_err(|_| {
        anyhow::anyhow!(
            "handoff key {} must be exactly 32 raw bytes",
            path.display()
        )
    })
}

fn start_handoff(args: &ServeArgs) -> Result<()> {
    let any = args.handoff_port.is_some()
        || args.handoff_shard.is_some()
        || args.handoff_key.is_some()
        || !args.handoff_trust.is_empty()
        || args.handoff_report.is_some();
    if !any {
        return Ok(());
    }
    let port = args
        .handoff_port
        .context("--handoff-port is required for handoff options")?;
    let shard = args
        .handoff_shard
        .context("--handoff-port needs --handoff-shard")?;
    let bind: IpAddr = args
        .handoff_bind
        .parse()
        .context("invalid --handoff-bind address")?;
    let listener = TcpListener::bind(SocketAddr::new(bind, port))
        .with_context(|| format!("bind handoff transport on {bind}:{port}"))?;
    let signing_key = args
        .handoff_key
        .as_deref()
        .map(read_handoff_key)
        .transpose()?;
    let mut trusted = Vec::new();
    for entry in &args.handoff_trust {
        let (source, path) = entry
            .split_once('=')
            .with_context(|| format!("--handoff-trust {entry} must be SHARD_ID=PATH"))?;
        let source: u32 = source
            .parse()
            .with_context(|| format!("invalid trusted shard id in {entry}"))?;
        if trusted.iter().any(|(shard, _)| *shard == ShardId(source)) {
            bail!("duplicate trusted source shard {source}");
        }
        trusted.push((ShardId(source), read_handoff_key(Path::new(path))?));
    }
    let on_commit: Option<handoff_transport::CommitHook> =
        args.handoff_report.as_ref().map(|path| {
            let path = path.clone();
            let hook: handoff_transport::CommitHook =
                std::sync::Arc::new(move |entity: EntitySnapshot| {
                    let line = serde_json::json!({"event": "handoff_committed", "entity": entity});
                    match std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&path)
                    {
                        Ok(mut file) => {
                            if let Err(error) = writeln!(file, "{line}") {
                                tracing::warn!("write handoff report {}: {error}", path.display());
                            }
                        }
                        Err(error) => {
                            tracing::warn!("open handoff report {}: {error}", path.display());
                        }
                    }
                });
            hook
        });
    let local = listener
        .local_addr()
        .context("handoff listener local address")?;
    tracing::info!("handoff transport shard-{shard} on tcp://{local}");
    handoff_transport::start(
        listener,
        HandoffManager::new(ShardId(shard)),
        signing_key,
        trusted,
        on_commit,
    );
    Ok(())
}

/// Shard mode: handoff keys, peers' trusted keys, rendezvous and mesh sockets.
fn build_shard(args: &ServeArgs) -> Result<Option<pnet_core::shard::ShardConfig>> {
    let Some(id) = args.shard_id else {
        return Ok(None);
    };
    if args.handoff_port.is_some() {
        bail!("--shard-id runs its own mesh control listener; drop --handoff-port");
    }
    if Protocol::parse(&args.protocol)? != Protocol::Compact {
        bail!("shard mode drives the compact world for now; use --protocol compact");
    }
    let key_path = args
        .handoff_key
        .as_deref()
        .context("--shard-id needs --handoff-key (32-byte Ed25519 secret)")?;
    let signing_key = read_handoff_key(key_path)?;
    let mut trusted = Vec::new();
    for entry in &args.handoff_trust {
        let (source, path) = entry
            .split_once('=')
            .with_context(|| format!("--handoff-trust {entry} must be SHARD_ID=PATH"))?;
        let source: u32 = source
            .parse()
            .with_context(|| format!("invalid trusted shard id in {entry}"))?;
        trusted.push((ShardId(source), read_handoff_key(Path::new(path))?));
    }
    let public_key_path = args
        .public_key
        .clone()
        .unwrap_or_else(|| args.key.with_file_name("server.pub"));
    let public_key = std::fs::read(&public_key_path)
        .with_context(|| format!("read {}", public_key_path.display()))?;
    let key_sha256: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(&public_key).into()
    };
    let rendezvous = args
        .shard_rendezvous
        .as_deref()
        .context("--shard-id needs --shard-rendezvous HOST:PORT")?
        .parse::<SocketAddr>()
        .context("--shard-rendezvous must be IP:PORT")?;
    let mut shard = pnet_core::shard::ShardConfig::new(id, signing_key);
    shard.region = args.region.clone();
    shard.rendezvous = Some(rendezvous);
    shard.game_addr = args
        .shard_game_addr
        .clone()
        .unwrap_or_else(|| format!("{}:{}", args.bind, args.port));
    shard.control_bind = args.shard_control.parse().context("--shard-control must be IP:PORT")?;
    shard.mesh_bind = args.shard_mesh.parse().context("--shard-mesh must be IP:PORT")?;
    shard.trusted = trusted;
    shard.key_sha256 = key_sha256;
    shard.max_players = args.sessions as u32;
    shard.audit = args.shard_audit.clone();
    shard.edge_test = pnet_core::shard::EdgeTest {
        blasts_per_s: args.edge_test_blasts,
        damage_per_s: args.edge_test_damage,
        blast_radius_m: 20.0,
    };
    tracing::info!(
        shard = id,
        region = %shard.region,
        game = %shard.game_addr,
        peers_trusted = shard.trusted.len(),
        "shard mode"
    );
    Ok(Some(shard))
}

fn env_token(names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| {
        std::env::var(name)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn database_url(args: &ServeArgs) -> Option<String> {
    args.database_url
        .clone()
                    .or_else(|| std::env::var("PRAETOR_DATABASE_URL").ok())
        .map(|url| url.trim().to_string())
        .filter(|url| !url.is_empty())
}

/// How far and how much one player sees, on both game protocols.
fn view_limits(args: &ServeArgs) -> Result<StateLimits> {
    let defaults = StateLimits::default();
    let limits = StateLimits {
        player_radius: args.radius.unwrap_or(defaults.player_radius),
        max_players: args.entities.unwrap_or(defaults.max_players),
        vehicle_radius: args.vehicle_radius.unwrap_or(defaults.vehicle_radius),
        max_vehicles: args.vehicles.unwrap_or(defaults.max_vehicles),
    };
    for (flag, metres) in [
        ("--radius", limits.player_radius),
        ("--vehicle-radius", limits.vehicle_radius),
    ] {
        if !metres.is_finite() || metres <= 0.0 {
            bail!("{flag} must be a distance above 0 metres, got {metres}");
        }
    }
    if limits.max_players == 0 || limits.max_vehicles == 0 {
        bail!("--entities and --vehicles must be at least 1");
    }
    Ok(limits)
}

fn run(args: ServeArgs) -> Result<()> {
    let protocol = Protocol::parse(&args.protocol)?;
    if args.sessions == 0 || args.sessions > pnet_core::world::SLOT_COUNT {
        bail!(
            "--sessions must be 1..={} (one shard = 8,192 slots)",
            pnet_core::world::SLOT_COUNT
        );
    }
    let state_limits = view_limits(&args)?;
    let secret = crypto::load_secret(&args.key)?;
    let join_public_key = match &args.join_public_key {
        Some(path) => Some(crypto::load_join_public(path)?),
        None => None,
    };
    let loopback_bind = args
        .bind
        .parse::<IpAddr>()
        .map(|address| address.is_loopback())
        .unwrap_or(false);
    if !loopback_bind && join_public_key.is_none() && !args.allow_open {
        bail!(
            "a non-loopback bind needs --join-public-key PATH; use --allow-open only for a deliberate open test shard"
        );
    }
    let heartbeat = build_heartbeat(&args)?;

    let shutdown = Arc::new(AtomicBool::new(false));
    {
        let flag = shutdown.clone();
        ctrlc::set_handler(move || flag.store(true, Ordering::SeqCst))
            .context("install shutdown handler")?;
    }

    let mut initial_core = state::Core::new(args.name.clone(), args.starting_balance);
    initial_core.set_admins(&args.admins);
    initial_core.set_snapshot_hz(args.snapshot_hz.clamp(1, 60) as u16);
    initial_core.set_view(state_limits);
    initial_core.set_vehicle_orphan_ms(args.vehicle_orphan_seconds.saturating_mul(1_000));
    initial_core.set_ac(
        args.ac_strikes,
        args.ac_window_seconds.saturating_mul(1_000),
    );
    initial_core
        .load_progression(&args.progression)
        .map_err(|error| anyhow::anyhow!("could not load progression: {error}"))?;

    let mut auth_db: Option<database::Database> = None;
    let mut auth_cache: Option<Arc<Mutex<auth::SessionCache>>> = None;
    if let Some(url) = database_url(&args) {
        let mut connected = None;
        for attempt in 1..=5 {
            match database::Database::connect(&url) {
                Ok(database) => {
                    connected = Some(database);
                    break;
                }
                Err(error) if attempt < 5 => {
                    tracing::warn!("character database attempt {attempt}/5 failed: {error}");
                    thread::sleep(Duration::from_secs(1));
                }
                Err(error) => {
                    tracing::warn!("character database unavailable: {error}");
                }
            }
        }
        let Some(database) = connected else {
            bail!("character database is configured but unavailable; refusing name-based joins");
        };
        let characters = database
            .load_all_characters()
            .context("load character rows")?;
        let sessions = database
            .load_active_sessions(now_ms())
            .context("load active sessions")?;
        tracing::info!(
            "character database {}: {} character row(s), {} active session(s)",
            database.label(),
            characters.len(),
            sessions.len()
        );
        let cache = Arc::new(Mutex::new(auth::SessionCache::from_stored(sessions)));
        initial_core.set_character_store(
            characters,
            charstore::CharacterStore::start(database.clone()),
        );
        auth_db = Some(database);
        auth_cache = Some(cache);
    } else {
        tracing::info!("character database: not configured, using progression.json");
    }

    let core = Arc::new(Mutex::new(initial_core));
    let manifests = mods::load(&args.mods_dir);
    apply_mod_vehicles(&core, &manifests);

    let admin_token = env_token(&[
        "PRAETOR_SERVER_TOKEN",
        "PRAETOR_ADMIN_TOKEN",
        "EAGLE_EYE_SERVER_TOKEN",
        "EAGLE_EYE_ADMIN_TOKEN",
    ]);
    if auth_db.is_some() && admin_token.is_none() {
        bail!("accounts need the admin API for logins; set PRAETOR_SERVER_TOKEN");
    }
    let metrics = Arc::new(Metrics::default());
    if args.metrics {
        let token = admin_token
            .clone()
            .context("--metrics needs PRAETOR_SERVER_TOKEN (the admin token)")?;
        metrics_http::start(
            &args.metrics_bind,
            args.metrics_port,
            token,
            metrics.clone(),
        )
        .context("start metrics endpoint")?;
    }
    if let Some(token) = admin_token {
        if !args.admin_bind.parse::<IpAddr>()?.is_loopback() {
            bail!("admin API must bind to a loopback address");
        }
        let config = admin::AdminConfig {
            bind: args.admin_bind.clone(),
            port: args.admin_port,
            token,
            audit_path: args.audit_log.clone(),
        };
        admin::start(core.clone(), config, auth_db, auth_cache.clone())
            .context("start admin API")?;
    } else {
        tracing::warn!("PRAETOR_SERVER_TOKEN is not set; admin HTTP API disabled");
    }

    let shard = build_shard(&args)?;
    if shard.is_none() {
        start_handoff(&args)?;
    }
    let interest = pnet_core::interest::InterestConfig {
        radius_m: args.interest_radius,
        max_members: args.interest_members,
        update_budget: args.interest_budget,
        enter_budget: args.interest_enters,
        ..pnet_core::interest::InterestConfig::default()
    };
    interest
        .validate()
        .map_err(|error| anyhow::anyhow!("interest settings: {error}"))?;

    let backend = if protocol == Protocol::Game {
        let backend = PraetorBackend::new(core.clone(), auth_cache, &manifests, args.voice_range)
            .with_extensions(extensions::ExtConfig {
                appearance_store: Some(args.appearance_store.clone()),
                resources_dir: Some(args.resources.clone()),
                resource_data_dir: Some(args.resource_data.clone()),
                pvp: !args.no_pvp,
            });
        backend.start_resources();
        Some(Arc::new(backend))
    } else {
        None
    };
    let backend_dyn: Option<Arc<dyn GameBackend>> = backend
        .as_ref()
        .map(|backend| backend.clone() as Arc<dyn GameBackend>);

    if protocol == Protocol::Game {
        tracing::info!(
            sessions = args.sessions,
            "game protocols {}; each player sees up to {} players within {} m and {} vehicles within {} m",
            if args.no_state_v10 { "9" } else { "9 and 10" },
            state_limits.max_players,
            state_limits.player_radius,
            state_limits.max_vehicles,
            state_limits.vehicle_radius
        );
    }
    let cfg = ServerConfig {
        bind: args.bind,
        port: args.port,
        max_sessions: args.sessions,
        tick_hz: args.tick_hz,
        snapshot_hz: args.snapshot_hz,
        compress_snapshots: args.compress_snapshots,
        rekey_records: pnet_core::packet::DEFAULT_REKEY_RECORDS,
        protocol,
        radius_m: args.radius.unwrap_or(80.0),
        max_entities: args
            .entities
            .unwrap_or(24)
            .min(pnet_core::proto::MAX_ENTITIES),
        vehicle_radius_m: args.vehicle_radius.unwrap_or(450.0),
        max_vehicles: args
            .vehicles
            .unwrap_or(48)
            .min(pnet_core::game_protocol::MAX_VEHICLES),
        state_v10: !args.no_state_v10,
        state_limits,
        snapshot_threads: args.snap_threads,
        handshake_workers: args.handshake_workers,
        handshakes_per_ip: args.hs_per_ip,
        seconds: args.seconds,
        server_name: args.name,
        report: args.report,
        quiet: args.quiet,
        heartbeat,
        join_public_key,
        backend: backend_dyn,
        shutdown: Some(shutdown),
        metrics: Some(metrics),
        priority_snapshots: args.priority_snapshots,
        interest,
        reliable: pnet_core::session::RelPolicy::default(),
        shard,
    };

    let server = Server::new(cfg, secret)?;
    let result = server.run();
    if let Some(backend) = &backend {
        backend.shutdown();
    }
    let report = result?;
    if args.quiet {
        println!("{}", serde_json::to_string(&report)?);
    }
    Ok(())
}

fn build_heartbeat(args: &ServeArgs) -> Result<Option<HeartbeatConfig>> {
    let Some(master_url) = args
        .master_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(str::to_string)
    else {
        return Ok(None);
    };
    if !(master_url.starts_with("http://") || master_url.starts_with("https://")) {
        bail!("--master-url must start with http:// or https://");
    }
    let token = if args.master_token.trim().is_empty() {
        env_token(&["PNET_MASTER_TOKEN", "PRAETOR_MASTER_TOKEN"]).unwrap_or_default()
    } else {
        args.master_token.trim().to_string()
    };
    let address = args
        .public_address
        .as_deref()
        .map(str::trim)
        .filter(|address| !address.is_empty())
        .map(|address| {
            let parsed: SocketAddr = address
                .parse()
                .context("--public-address must be an IP and port")?;
            if parsed.port() == 0 || !pnet_core::is_public_ip(parsed.ip()) {
                bail!("--public-address must be a public IP and port");
            }
            Ok(parsed.to_string())
        })
        .transpose()?;
    let public_key_path = args
        .public_key
        .clone()
        .unwrap_or_else(|| args.key.with_file_name("server.pub"));
    let public_key = std::fs::read(&public_key_path)
        .with_context(|| format!("read pinned public key {}", public_key_path.display()))?;
    if public_key.len() != pnet_core::crypto::SERVER_PK_LEN {
        bail!(
            "pinned public key must be {} bytes, got {}",
            pnet_core::crypto::SERVER_PK_LEN,
            public_key.len()
        );
    }
    let official_token = if args.master_official_token.trim().is_empty() {
        env_token(&[
            "PRAETOR_MASTER_OFFICIAL_TOKEN",
            "PNET_MASTER_OFFICIAL_TOKEN",
        ])
        .unwrap_or_default()
    } else {
        args.master_official_token.trim().to_string()
    };
    Ok(Some(HeartbeatConfig {
        master_url,
        token,
        address,
        port: args.port,
        name: args
            .registry_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or(&args.name)
            .to_string(),
        region: args.region.clone(),
        interval_secs: args.master_interval,
        official_token: (!official_token.is_empty()).then_some(official_token),
        version: args.registry_version.clone(),
        transport: "pnet".into(),
        public_key: BASE64.encode(public_key),
    }))
}

#[allow(dead_code)]
fn _path_is_absolute(path: &Path) -> bool {
    path.is_absolute()
}
