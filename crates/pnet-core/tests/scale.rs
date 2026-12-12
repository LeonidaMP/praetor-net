//! End-to-end checks for the scale-out features over real UDP: prioritized
//! snapshots with interest management, LOD tiers and client-side smoothing.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use pnet_core::client::{Client, Protocol};
use pnet_core::crypto;
use pnet_core::interest::InterestConfig;
use pnet_core::proto::Input;
use pnet_core::server::{Server, ServerConfig, ServerReport};

fn keypair(tag: &str) -> (std::path::PathBuf, Vec<u8>, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!(
        "pnet-scale-{}-{tag}-{:?}",
        std::process::id(),
        thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (public, secret) = crypto::keygen(&dir).unwrap();
    (
        dir,
        crypto::load_public(&public).unwrap(),
        crypto::load_secret(&secret).unwrap(),
    )
}

fn start(
    cfg: ServerConfig,
    key: Vec<u8>,
) -> (SocketAddr, thread::JoinHandle<anyhow::Result<ServerReport>>) {
    let server = Server::new(cfg, key).unwrap();
    let addr = server.local_addr().unwrap();
    (addr, thread::spawn(move || server.run()))
}

struct Mover {
    client: Client,
    seq: u32,
    radius: f32,
    speed: f32,
    phase: f32,
}

impl Mover {
    fn position(&self, t: f32) -> (f32, f32) {
        let angle = self.phase + t * self.speed / self.radius.max(1.0);
        (angle.cos() * self.radius, angle.sin() * self.radius)
    }
}

#[test]
fn prioritized_snapshots_follow_a_crowd_end_to_end() {
    let (dir, public, secret) = keypair("crowd");
    let shutdown = Arc::new(AtomicBool::new(false));
    let interest = InterestConfig {
        radius_m: 60.0,
        hysteresis_m: 10.0,
        max_members: 16,
        update_budget: 6,
        enter_budget: 4,
        ..InterestConfig::default()
    };
    let cfg = ServerConfig {
        bind: "127.0.0.1".into(),
        port: 0,
        max_sessions: 64,
        tick_hz: 60,
        snapshot_hz: 40,
        quiet: true,
        shutdown: Some(shutdown.clone()),
        priority_snapshots: true,
        interest,
        ..Default::default()
    };
    let (addr, handle) = start(cfg, secret);

    // One observer at the centre and 30 movers around it: near walkers, a
    // middle ring and fast "vehicles" on the outer ring.
    let mut observer = Client::new(&public, addr, "observer", Protocol::Compact).unwrap();
    observer.set_priority(true);
    let mut movers: Vec<Mover> = (0..30)
        .map(|i| {
            let mut client =
                Client::new(&public, addr, &format!("mover-{i}"), Protocol::Compact).unwrap();
            client.set_priority(true);
            let (radius, speed) = match i % 3 {
                0 => (10.0 + i as f32, 1.5),
                1 => (30.0 + i as f32 * 0.5, 4.0),
                _ => (45.0 + i as f32 * 0.3, 25.0),
            };
            Mover {
                client,
                seq: 0,
                radius,
                speed,
                phase: i as f32 * 0.21,
            }
        })
        .collect();

    let start_at = Instant::now();
    let mut observer_seq = 0u32;
    let mut next_input = 0u64;
    while start_at.elapsed() < Duration::from_millis(4_000) {
        let now = start_at.elapsed().as_millis() as u64;
        let t = now as f32 / 1000.0;
        let _ = observer.tick(now);
        for mover in &mut movers {
            let _ = mover.client.tick(now);
        }
        if now >= next_input {
            next_input = now + 50;
            if observer.welcomed {
                observer_seq += 1;
                observer.send_input(&Input {
                    seq: observer_seq,
                    x: 0.0,
                    y: 0.0,
                    z: 0.0,
                    yaw: 0.0,
                    pitch: 0.0,
                    flags: 1,
                });
            }
            for mover in &mut movers {
                if !mover.client.welcomed {
                    continue;
                }
                mover.seq += 1;
                let (x, z) = mover.position(t);
                let seq = mover.seq;
                mover.client.send_input(&Input {
                    seq,
                    x,
                    y: 0.0,
                    z,
                    yaw: t,
                    pitch: 0.0,
                    flags: 1 | 512,
                });
            }
        }
        thread::sleep(Duration::from_millis(3));
    }

    shutdown.store(true, Ordering::SeqCst);
    let report = handle.join().unwrap().unwrap();
    let stats = &observer.view.stats;
    eprintln!(
        "observer: pframes {} members {} keyframes {} base_missing {} corrections n={} p50={}cm p95={}cm max={}cm snaps {} age p50={}ms p95={}ms max={}ms",
        observer.pframes,
        observer.view.members(),
        stats.keyframes,
        stats.base_missing,
        stats.correction_cm.count,
        stats.correction_cm.quantile(0.5),
        stats.correction_cm.quantile(0.95),
        stats.correction_cm.max,
        stats.snaps,
        stats.state_age_ms.quantile(0.5),
        stats.state_age_ms.quantile(0.95),
        stats.state_age_ms.max,
    );
    eprintln!("server interest: {:?}", report.interest);
    eprintln!("server reliable: {:?}", report.reliable);

    assert!(
        observer.pframes > 60,
        "observer applied only {} frames",
        observer.pframes
    );
    assert_eq!(
        observer.view.members(),
        16,
        "membership is capped at 16 nearest"
    );
    assert!(
        report.priority_snapshots > 500,
        "server sent {} prioritized frames",
        report.priority_snapshots
    );
    // Budget 6 is below the 16 near members of a mover in the middle of the
    // crowd, so near state is refreshed every 2-3 frames instead of every
    // frame (counted as stale overflow). The wait stays bounded by
    // members / budget: nothing starves.
    assert!(
        report.interest.max_since <= 4,
        "a member waited {} frames",
        report.interest.max_since
    );
    assert_eq!(report.interest.key_overflow, 0);
    assert!(stats.keyframes >= 1);
    assert!(
        stats.base_missing <= 2,
        "{} deltas had no base",
        stats.base_missing
    );
    // Budget 6 of 16 members per frame: some state is older than one frame,
    // but never older than the far tier allows (8 frames at 40 Hz = 200 ms)
    // plus delivery and ack slack.
    assert!(
        stats.state_age_ms.max <= 400,
        "state aged {} ms",
        stats.state_age_ms.max
    );
    // Fast movers on a 45 m circle at 25 m/s turn hard; extrapolation and
    // the update rate keep the typical correction small.
    assert!(stats.correction_cm.count > 200);
    assert!(
        stats.correction_cm.quantile(0.95) <= 150,
        "p95 correction {} cm",
        stats.correction_cm.quantile(0.95)
    );
    assert_eq!(stats.snaps, 0, "an entity jumped");
    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// Two shards: border handoff, ghosts and exactly-once edge events.
// ---------------------------------------------------------------------------

use pnet_core::cells::{CellConfig, CellMap};
use pnet_core::client::ClientEvent;
use pnet_core::handoff::ShardId;
use pnet_core::shard::{EdgeTest, PeerInfo, ShardConfig};

fn free_udp() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_tcp() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn sha_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A bot that follows transfers between shards.
struct Walker {
    name: String,
    client: Client,
    next: Option<(Client, pnet_core::shard::Transfer, bool, u64)>,
    seq: u32,
    path: fn(f32) -> (f32, f32),
    transfers: u32,
    claim_ms: Vec<u64>,
    failed: u32,
}

impl Walker {
    fn new(public: &[u8], addr: SocketAddr, name: &str, path: fn(f32) -> (f32, f32)) -> Self {
        let mut client = Client::new(public, addr, name, Protocol::Compact).unwrap();
        client.set_priority(true);
        Self {
            name: name.into(),
            client,
            next: None,
            seq: 0,
            path,
            transfers: 0,
            claim_ms: Vec::new(),
            failed: 0,
        }
    }

    fn step(&mut self, public: &[u8], now: u64, send: bool) {
        let _ = self.client.tick(now);
        // Take the order from the client: it may have arrived in the same
        // tick as the claim answer that made this session current.
        if let Some(transfer) = self.client.transfer.take() {
            let addr: SocketAddr = transfer.addr.parse().unwrap();
            let mut next = Client::new(public, addr, &self.name, Protocol::Compact).unwrap();
            next.set_priority(true);
            self.next = Some((next, transfer, false, now));
        }
        let mut swap = false;
        if let Some((next, transfer, claimed, since)) = self.next.as_mut() {
            for event in next.tick(now) {
                if let ClientEvent::Claimed(status) = event {
                    if status == 0 {
                        swap = true;
                    } else {
                        self.failed += 1;
                    }
                }
            }
            if next.welcomed && !*claimed {
                next.claim(transfer.player_id, &transfer.secret);
                *claimed = true;
            }
            if swap {
                self.claim_ms.push(now - *since);
            }
        }
        if swap {
            let (next, _, _, _) = self.next.take().unwrap();
            self.client = next;
            self.transfers += 1;
        }
        if send && self.client.welcomed {
            self.seq += 1;
            let (x, z) = (self.path)(now as f32 / 1000.0);
            let seq = self.seq;
            self.client.send_input(&Input {
                seq,
                x,
                y: 0.0,
                z,
                yaw: 0.0,
                pitch: 0.0,
                flags: 1 | 512,
            });
        }
    }
}

#[test]
fn two_shards_hand_off_ghost_and_apply_edge_events_exactly_once() {
    let (dir, public, secret) = keypair("shards");
    let key_sha = sha_hex(&public);
    let (sk1, pk1) = pnet_core::handoff::keygen().unwrap();
    let (sk2, pk2) = pnet_core::handoff::keygen().unwrap();
    let (game1, game2) = (free_udp(), free_udp());
    let (control1, control2) = (free_tcp(), free_tcp());
    let (mesh1, mesh2) = (free_udp(), free_udp());
    let cells = CellConfig {
        halo_m: 160.0,
        border_margin_m: 8.0,
        ..CellConfig::default()
    };
    let mut map = CellMap::uniform(cells, 1, 1);
    for cell in map.cells.iter_mut() {
        cell.owner = if cell.key.x == 0 { 1 } else { 2 };
    }
    let peers = vec![
        PeerInfo {
            id: 1,
            game: format!("127.0.0.1:{game1}"),
            control: format!("127.0.0.1:{control1}"),
            mesh: format!("127.0.0.1:{mesh1}"),
            key_sha256: key_sha.clone(),
        },
        PeerInfo {
            id: 2,
            game: format!("127.0.0.1:{game2}"),
            control: format!("127.0.0.1:{control2}"),
            mesh: format!("127.0.0.1:{mesh2}"),
            key_sha256: key_sha.clone(),
        },
    ];
    let audit1 = dir.join("audit-1.jsonl");
    let audit2 = dir.join("audit-2.jsonl");
    let make = |id: u32,
                sk: [u8; 32],
                trust: (u32, [u8; 32]),
                game: u16,
                control: u16,
                mesh: u16,
                audit: std::path::PathBuf| {
        let mut shard = ShardConfig::new(id, sk);
        shard.static_map = Some(map.clone());
        shard.static_peers = peers.clone();
        shard.game_addr = format!("127.0.0.1:{game}");
        shard.control_bind = format!("127.0.0.1:{control}").parse().unwrap();
        shard.mesh_bind = format!("127.0.0.1:{mesh}").parse().unwrap();
        shard.trusted = vec![(ShardId(trust.0), trust.1)];
        shard.audit = Some(audit);
        shard.edge_test = EdgeTest {
            blasts_per_s: 6.0,
            damage_per_s: 12.0,
            blast_radius_m: 20.0,
        };
        // A slow link between the shards: events land inside open two-phase
        // windows and late copies race the entities they hit.
        shard.test_export_delay_ms = 60;
        shard.test_edge_delay_ms = 40;
        shard
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let server_cfg = |port: u16, shard: ShardConfig| ServerConfig {
        bind: "127.0.0.1".into(),
        port,
        max_sessions: 64,
        tick_hz: 30,
        snapshot_hz: 20,
        quiet: true,
        shutdown: Some(shutdown.clone()),
        priority_snapshots: true,
        shard: Some(shard),
        ..Default::default()
    };
    let (addr1, handle1) = start(
        server_cfg(
            game1,
            make(1, sk1, (2, pk2), game1, control1, mesh1, audit1.clone()),
        ),
        secret.clone(),
    );
    let (addr2, handle2) = start(
        server_cfg(
            game2,
            make(2, sk2, (1, pk1), game2, control2, mesh2, audit2.clone()),
        ),
        secret,
    );

    // A runner crossing the border at 20 m/s, a crowd swaying across it, and
    // one observer on each side.
    fn runner(t: f32) -> (f32, f32) {
        let phase = (t * 20.0) % 240.0;
        let x = if phase < 120.0 {
            -60.0 + phase
        } else {
            60.0 - (phase - 120.0)
        };
        (x, 0.0)
    }
    fn sway(t: f32) -> (f32, f32) {
        ((t * 0.9).sin() * 18.0, 15.0)
    }
    fn sway2(t: f32) -> (f32, f32) {
        ((t * 0.9 + 2.0).sin() * 18.0, -15.0)
    }
    fn west(_: f32) -> (f32, f32) {
        (-30.0, 5.0)
    }
    fn east(_: f32) -> (f32, f32) {
        (30.0, -5.0)
    }
    let mut walkers = vec![
        Walker::new(&public, addr1, "runner", runner),
        Walker::new(&public, addr1, "sway-a", sway),
        Walker::new(&public, addr2, "sway-b", sway2),
        Walker::new(&public, addr1, "observer-west", west),
        Walker::new(&public, addr2, "observer-east", east),
    ];
    let started = Instant::now();
    let mut next_input = 0u64;
    while started.elapsed() < Duration::from_secs(14) {
        let now = started.elapsed().as_millis() as u64;
        let send = now >= next_input;
        if send {
            next_input = now + 50;
        }
        for walker in &mut walkers {
            walker.step(&public, now, send);
        }
        thread::sleep(Duration::from_millis(3));
    }
    shutdown.store(true, Ordering::SeqCst);
    let report1 = handle1.join().unwrap().unwrap();
    let report2 = handle2.join().unwrap().unwrap();
    let s1 = report1.shard.clone().unwrap();
    let s2 = report2.shard.clone().unwrap();
    for walker in &walkers {
        let stats = &walker.client.view.stats;
        eprintln!(
            "{}: transfers {} claim_ms {:?} failed {} members {} renames {} handoff_corr max {}cm snaps {}+{} age p95 {}ms",
            walker.name,
            walker.transfers,
            walker.claim_ms,
            walker.failed,
            walker.client.view.members(),
            stats.renames,
            stats.handoff_correction_cm.max,
            stats.snaps,
            stats.handoff_snaps,
            stats.state_age_ms.quantile(0.95)
        );
    }
    eprintln!("interest 1: {:?}", report1.interest);
    eprintln!("interest 2: {:?}", report2.interest);
    eprintln!("shard 1: {}", serde_json::to_string(&s1).unwrap());
    eprintln!("shard 2: {}", serde_json::to_string(&s2).unwrap());

    // Handoffs happened both ways, every client claimed, nobody timed out.
    let runner = &walkers[0];
    assert!(
        runner.transfers >= 2,
        "runner moved {} times",
        runner.transfers
    );
    assert!(walkers.iter().all(|w| w.failed == 0), "a claim failed");
    assert!(s1.exports_committed >= 2 && s2.exports_committed >= 2);
    assert_eq!(s1.exports_failed + s2.exports_failed, 0);
    assert_eq!(s1.claim_timeouts + s2.claim_timeouts, 0);
    assert!(s1.ghost_packets_in > 50 && s2.ghost_packets_in > 50);
    assert_eq!(s1.ghost_bad_signatures + s2.ghost_bad_signatures, 0);
    // The observers saw the movers change shards as renames, without jumps.
    for observer in &walkers[3..] {
        let stats = &observer.client.view.stats;
        assert!(
            stats.renames >= 2,
            "{} saw {} renames",
            observer.name,
            stats.renames
        );
        assert_eq!(
            stats.handoff_snaps, 0,
            "{} saw a handoff jump",
            observer.name
        );
        assert_eq!(stats.snaps, 0, "{} saw a jump", observer.name);
        assert!(
            observer.client.view.members() >= 3,
            "{} lost sight of the movers",
            observer.name
        );
    }
    // Exactly once: no (event, victim) applied twice across both shards.
    let mut applied: std::collections::HashMap<(u64, u64), u32> = std::collections::HashMap::new();
    let mut lines = 0;
    for path in [&audit1, &audit2] {
        for line in std::fs::read_to_string(path).unwrap().lines() {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            lines += 1;
            if value["ev"] == "edge_applied" {
                let key = (
                    value["event"].as_u64().unwrap(),
                    value["victim"].as_u64().unwrap(),
                );
                *applied.entry(key).or_default() += 1;
            }
        }
    }
    let doubles: Vec<_> = applied.iter().filter(|(_, n)| **n > 1).collect();
    eprintln!("audit lines {lines}, applications {}", applied.len());
    assert!(
        applied.len() > 20,
        "too few edge applications: {}",
        applied.len()
    );
    assert!(doubles.is_empty(), "applied twice: {doubles:?}");
    assert!(
        s1.events_buffered + s2.events_buffered > 0,
        "no event landed in a two-phase window"
    );
    assert!(s1.events_forwarded + s2.events_forwarded > 0);
    assert_eq!(
        s1.events_dropped + s2.events_dropped,
        0,
        "an event was dropped"
    );
    let _ = std::fs::remove_dir_all(dir);
}
