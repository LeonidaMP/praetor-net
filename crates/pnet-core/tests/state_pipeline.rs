//! The protocol 10 snapshot pipeline over real sockets: one backend build per
//! pass, no backend call from a snapshot worker, protocol 9 and 10 clients on
//! one server, and a clean refusal when the state wire is off.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use pnet_core::client::{Client, ClientEvent, Protocol};
use pnet_core::game_backend::{AppFrame, GameBackend, JoinTicket};
use pnet_core::game_protocol::*;
use pnet_core::proto::{KIND_APP8, KIND_SNAPSHOT8};
use pnet_core::proto10::{PlayerState, RawState, StateFrame};
use pnet_core::proto8;
use pnet_core::server::{Server, ServerConfig, ServerReport};

/// Counts every state call. `legacy_lock` stands for the core mutex that
/// `snapshot()` needs and `snapshot_frame()` must not hold while encoding.
#[derive(Default)]
struct CountingBackend {
    players: AtomicU64,
    frames: AtomicU64,
    legacy_snapshots: AtomicU64,
    periodic: AtomicU64,
    legacy_lock: Mutex<()>,
    frames_off: AtomicBool,
}

impl CountingBackend {
    fn player(&self, id: u64, tick: u64) -> PlayerState {
        PlayerState {
            id,
            name: format!("p{id}").into(),
            position: Vec3::new(id as f32, tick as f32 * 0.01, 0.0),
            velocity: Vec3::default(),
            yaw: 0.0,
            pitch: 0.0,
            health: 100.0,
            armor: 0.0,
            weapon: 0,
            flags: FLAG_ON_FOOT,
            vehicle_id: 0,
            seat: 0,
            seq: tick as u32,
            age_ms: 5,
            character_hash: 0,
            model: 1,
            level: 1,
            xp: 0,
        }
    }

    fn npc(&self) -> NpcSnapshot {
        NpcSnapshot {
            id: 77,
            kind: NPC_KIND_PED,
            model: 5,
            owner: 999,
            position: Vec3::new(3.0, 0.0, 0.0),
            velocity: Vec3::default(),
            yaw: 0.0,
            pitch: 0.0,
            flags: 0,
            vehicle: 0,
            seat: 0,
            age_ms: 1,
        }
    }
}

impl GameBackend for CountingBackend {
    fn join(&self, _slot: u32, name: &str, _token: &str) -> Result<JoinTicket, String> {
        let player_id = self.players.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(JoinTicket {
            player_id,
            name: name.into(),
            welcome: proto8::welcome(player_id, 30, 20, "Test"),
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
    fn snapshot(&self, player_id: u64) -> Option<Vec<u8>> {
        let _core = self.legacy_lock.lock().unwrap();
        let tick = self.legacy_snapshots.fetch_add(1, Ordering::SeqCst) + 1;
        let me = self.player(player_id, tick);
        bincode::serialize(&ServerMessage::Snapshot(ServerSnapshot {
            tick: 1_000_000 + tick,
            server_time_ms: tick,
            players: vec![PlayerSnapshot {
                id: me.id,
                name: me.name.to_string(),
                position: me.position,
                velocity: me.velocity,
                yaw: 0.0,
                pitch: 0.0,
                health: 100.0,
                armor: 0.0,
                weapon: 0,
                flags: 1,
                vehicle_id: 0,
                seat: 0,
                seq: 1,
                age_ms: 0,
                character_hash: 0,
                model: 1,
                level: 1,
                xp: 0,
            }],
            vehicles: vec![],
            world: WorldSnapshot::default(),
        }))
        .ok()
    }
    fn snapshot_frame(&self) -> Option<Arc<StateFrame>> {
        if self.frames_off.load(Ordering::SeqCst) {
            return None;
        }
        let tick = self.frames.fetch_add(1, Ordering::SeqCst) + 1;
        let players = self.players.load(Ordering::SeqCst);
        Some(Arc::new(StateFrame::build(RawState {
            tick,
            server_time_ms: 1_000 + tick * 50,
            world: WorldSnapshot::default(),
            players: (1..=players).map(|id| self.player(id, tick)).collect(),
            vehicles: vec![],
            npcs: vec![self.npc()],
        })))
    }
    fn tick(&self) -> Vec<AppFrame> {
        Vec::new()
    }
    fn periodic(&self) -> Vec<AppFrame> {
        self.periodic.fetch_add(1, Ordering::SeqCst);
        let batch = bincode::serialize(&ServerMessage::NpcSnapshot(NpcSnapshotBatch {
            server_time_ms: 1,
            npcs: vec![self.npc()],
            ped_density: 1.0,
            vehicle_density: 1.0,
        }))
        .unwrap();
        (1..=self.players.load(Ordering::SeqCst))
            .map(|id| AppFrame::to(id, batch.clone(), false))
            .collect()
    }
}

struct Shard {
    addr: SocketAddr,
    public: Vec<u8>,
    stop: Arc<AtomicBool>,
    run: Option<JoinHandle<ServerReport>>,
}

impl Shard {
    fn start(name: &str, backend: Option<Arc<CountingBackend>>, state_v10: bool) -> Self {
        let dir = std::env::temp_dir().join(format!("pnet-state10-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (public, secret) = pnet_core::crypto::keygen(&dir).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server = Server::new(
            ServerConfig {
                port: 0,
                protocol: Protocol::Game,
                max_sessions: 64,
                snapshot_threads: 4,
                quiet: true,
                state_v10,
                shutdown: Some(stop.clone()),
                backend: backend.map(|backend| backend as Arc<dyn GameBackend>),
                ..Default::default()
            },
            pnet_core::crypto::load_secret(&secret).unwrap(),
        )
        .unwrap();
        Self {
            addr: server.local_addr().unwrap(),
            public: pnet_core::crypto::load_public(&public).unwrap(),
            stop,
            run: Some(thread::spawn(move || server.run().unwrap())),
        }
    }

    fn client(&self, name: &str, state_v10: bool) -> Client {
        let mut client = Client::new(&self.public, self.addr, name, Protocol::Game).unwrap();
        client.set_state_v10(state_v10);
        client
    }

    fn stop(mut self) -> ServerReport {
        self.stop.store(true, Ordering::SeqCst);
        self.run.take().unwrap().join().unwrap()
    }
}

/// Drive clients together until `done`, collecting every event per client.
fn drive(
    clients: &mut [Client],
    limit: Duration,
    mut done: impl FnMut(&[Vec<ClientEvent>]) -> bool,
) -> Vec<Vec<ClientEvent>> {
    let start = Instant::now();
    let mut events: Vec<Vec<ClientEvent>> = clients.iter().map(|_| Vec::new()).collect();
    while start.elapsed() < limit && !done(&events) {
        let now = start.elapsed().as_millis() as u64;
        for (client, log) in clients.iter_mut().zip(&mut events) {
            log.extend(client.tick(now));
        }
        thread::sleep(Duration::from_millis(1));
    }
    events
}

fn states(log: &[ClientEvent]) -> usize {
    log.iter()
        .filter(|event| matches!(event, ClientEvent::State { .. }))
        .count()
}

fn messages(log: &[ClientEvent], want: u8) -> Vec<ServerMessage> {
    log.iter()
        .filter_map(|event| match event {
            ClientEvent::App { kind, data } if *kind == want => proto8::decode_server(data),
            _ => None,
        })
        .collect()
}

#[test]
fn one_build_per_pass_and_no_backend_call_from_a_worker() {
    let backend = Arc::new(CountingBackend::default());
    let shard = Shard::start("once", Some(backend.clone()), true);
    // Held for the whole test: any per-client snapshot would hang the server.
    let core = backend.legacy_lock.lock().unwrap();
    let mut clients: Vec<Client> = (0..40)
        .map(|i| shard.client(&format!("c{i}"), true))
        .collect();
    let events = drive(&mut clients, Duration::from_secs(15), |logs| {
        logs.iter().all(|log| states(log) >= 20)
    });
    for log in &events {
        assert!(states(log) >= 20, "only {} states", states(log));
        // The NPC arrives inside the state, never as a second message.
        assert!(messages(log, KIND_APP8)
            .iter()
            .all(|message| !matches!(message, ServerMessage::NpcSnapshot(_))));
        let last = log.iter().rev().find_map(|event| match event {
            ClientEvent::State { state, .. } => Some(state.clone()),
            _ => None,
        });
        let last = last.unwrap();
        assert_eq!(last.players.len(), 40);
        assert_eq!(last.npcs.len(), 1);
    }
    drop(core);
    let report = shard.stop();
    assert_eq!(backend.legacy_snapshots.load(Ordering::SeqCst), 0);
    // One build per pass that had a protocol 10 player, whatever the number of
    // players and workers.
    let builds = backend.frames.load(Ordering::SeqCst);
    assert!(
        builds <= report.snapshot_passes,
        "{builds} {}",
        report.snapshot_passes
    );
    assert!(report.state10.keyframes >= 40 && report.state10.deltas > report.state10.keyframes);
    assert_eq!(report.state10.nacks, 0);
    assert_eq!(
        report.state10.key_bytes + report.state10.delta_bytes,
        report.state10.header_bytes
            + report.state10.player_bytes
            + report.state10.vehicle_bytes
            + report.state10.npc_bytes
    );
}

#[test]
fn protocol_9_and_10_clients_share_one_server() {
    let backend = Arc::new(CountingBackend::default());
    let shard = Shard::start("mixed", Some(backend.clone()), true);
    let mut clients = vec![shard.client("old", false), shard.client("new", true)];
    let events = drive(&mut clients, Duration::from_secs(15), |logs| {
        messages(&logs[0], KIND_SNAPSHOT8).len() >= 20
            && messages(&logs[0], KIND_APP8).len() >= 5
            && states(&logs[1]) >= 20
    });
    let (old, new) = (&events[0], &events[1]);
    assert_eq!(states(old), 0);
    assert!(messages(old, KIND_SNAPSHOT8).len() >= 20);
    assert!(messages(old, KIND_APP8)
        .iter()
        .any(|message| matches!(message, ServerMessage::NpcSnapshot(_))));
    assert!(states(new) >= 20);
    assert!(messages(new, KIND_SNAPSHOT8).is_empty());
    assert!(messages(new, KIND_APP8)
        .iter()
        .all(|message| !matches!(message, ServerMessage::NpcSnapshot(_))));
    assert_eq!(shard.stop().state10.sessions, 1);
}

/// The order the game uses on a server from before protocol 10: refused with 10,
/// then welcomed with 9 under the same name.
#[test]
fn a_refused_protocol_10_client_can_join_with_9_at_once() {
    let backend = Arc::new(CountingBackend::default());
    let shard = Shard::start("retry", Some(backend), false);
    let mut first = vec![shard.client("Alex", true)];
    let refused = |log: &[ClientEvent]| {
        messages(log, KIND_APP8)
            .iter()
            .any(|message| matches!(message, ServerMessage::Kick { .. }))
    };
    let events = drive(&mut first, Duration::from_secs(10), |logs| refused(&logs[0]));
    assert!(refused(&events[0]) && !first[0].welcomed);
    first[0].close();
    let mut second = vec![shard.client("Alex", false)];
    let events = drive(&mut second, Duration::from_secs(10), |logs| {
        messages(&logs[0], KIND_SNAPSHOT8).len() >= 5
    });
    assert!(second[0].welcomed && messages(&events[0], KIND_SNAPSHOT8).len() >= 5);
    shard.stop();
}

#[test]
fn a_protocol_10_client_is_refused_while_the_state_wire_is_off() {
    let shard = Shard::start("off", Some(Arc::new(CountingBackend::default())), false);
    let mut clients = vec![shard.client("new", true)];
    let kicked = |log: &[ClientEvent]| {
        messages(log, KIND_APP8).iter().any(
            |message| matches!(message, ServerMessage::Kick { reason } if reason.contains("protocol mismatch")),
        )
    };
    let events = drive(&mut clients, Duration::from_secs(10), |logs| {
        kicked(&logs[0])
    });
    assert!(kicked(&events[0]), "{:?}", events[0]);
    assert!(!clients[0].welcomed);
    assert_eq!(shard.stop().join_rejected, 1);
}

#[test]
fn a_backend_without_frames_falls_back_to_full_snapshots() {
    let backend = Arc::new(CountingBackend::default());
    backend.frames_off.store(true, Ordering::SeqCst);
    let shard = Shard::start("fallback", Some(backend), true);
    let mut clients = vec![shard.client("new", true)];
    let events = drive(&mut clients, Duration::from_secs(10), |logs| {
        messages(&logs[0], KIND_SNAPSHOT8).len() >= 5 && !messages(&logs[0], KIND_APP8).is_empty()
    });
    assert!(messages(&events[0], KIND_SNAPSHOT8).len() >= 5);
    // Its NPCs come from the old channel too.
    assert!(!messages(&events[0], KIND_APP8).is_empty());
    shard.stop();
}

#[test]
fn a_goodbye_removes_the_player_at_once() {
    let shard = Shard::start("bye", None, true);
    let mut clients = vec![shard.client("stays", true), shard.client("quits", true)];
    let seen = |log: &[ClientEvent]| {
        log.iter().rev().find_map(|event| match event {
            ClientEvent::State { state, .. } => Some(state.players.len()),
            _ => None,
        })
    };
    let start = Instant::now();
    let mut both = false;
    let mut left_after = None;
    let mut quit_at = None;
    let mut seq = 0;
    while start.elapsed() < Duration::from_secs(15) && left_after.is_none() {
        let now = start.elapsed().as_millis() as u64;
        seq += 1;
        for (index, client) in clients.iter_mut().enumerate() {
            let log = client.tick(now);
            if index == 0 {
                both |= seen(&log) == Some(2);
                if let Some(at) = quit_at {
                    if seen(&log) == Some(1) {
                        left_after = Some(Instant::now().duration_since(at));
                    }
                }
            }
            client.send_input(&pnet_core::proto::Input {
                seq,
                x: index as f32,
                y: 0.0,
                z: 0.0,
                yaw: 0.0,
                pitch: 0.0,
                flags: 1,
            });
        }
        if both && quit_at.is_none() {
            clients[1].close();
            clients.truncate(1);
            quit_at = Some(Instant::now());
        }
        thread::sleep(Duration::from_millis(10));
    }
    let left_after = left_after.expect("the quitter left the world");
    assert!(left_after < Duration::from_secs(1), "{left_after:?}");
    shard.stop();
}

#[test]
fn the_built_in_world_uses_the_same_wire() {
    let shard = Shard::start("world", None, true);
    let mut clients = vec![
        shard.client("a", true),
        shard.client("b", true),
        shard.client("c", false),
    ];
    let start = Instant::now();
    let mut seq = 0;
    let mut seen = [false; 3];
    while start.elapsed() < Duration::from_secs(15) && seen != [true; 3] {
        let now = start.elapsed().as_millis() as u64;
        seq += 1;
        for (index, client) in clients.iter_mut().enumerate() {
            for event in client.tick(now) {
                let players = match event {
                    ClientEvent::State { state, .. } => state.to_snapshot().players,
                    ClientEvent::App {
                        kind: KIND_SNAPSHOT8,
                        data,
                    } => match proto8::decode_server(&data) {
                        Some(ServerMessage::Snapshot(snapshot)) => snapshot.players,
                        _ => continue,
                    },
                    _ => continue,
                };
                seen[index] |= players.len() == 3
                    && ["a", "b", "c"].iter().enumerate().all(|(at, name)| {
                        players.iter().any(|p| {
                            p.name == *name && (p.position.x - at as f32 * 5.0).abs() < 0.02
                        })
                    });
            }
            client.send_input(&pnet_core::proto::Input {
                seq,
                x: index as f32 * 5.0,
                y: 1.0,
                z: 2.0,
                yaw: 0.5,
                pitch: 0.0,
                flags: 1,
            });
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(seen, [true; 3]);
    shard.stop();
}

#[test]
fn a_bad_link_costs_frames_but_never_freezes() {
    let shard = Shard::start("loss", Some(Arc::new(CountingBackend::default())), true);
    let mut clients: Vec<Client> = (0..8)
        .map(|i| shard.client(&format!("c{i}"), true))
        .collect();
    // Join first: this test is about the state stream, not the handshake.
    drive(&mut clients, Duration::from_secs(10), |logs| {
        logs.iter().all(|log| states(log) >= 3)
    });
    clients
        .iter_mut()
        .for_each(|client| client.set_wan(10.0, 40));
    let start = Instant::now();
    let mut last = vec![Instant::now(); clients.len()];
    let mut count = vec![0u32; clients.len()];
    let mut worst = Duration::ZERO;
    let mut seq = 0;
    while start.elapsed() < Duration::from_secs(8) {
        let now = 20_000 + start.elapsed().as_millis() as u64;
        for (index, client) in clients.iter_mut().enumerate() {
            for event in client.tick(now) {
                if matches!(event, ClientEvent::State { .. }) {
                    worst = worst.max(last[index].elapsed());
                    last[index] = Instant::now();
                    count[index] += 1;
                }
            }
            if now % 50 < 4 {
                seq += 1;
                client.send_input(&pnet_core::proto::Input {
                    seq,
                    x: 0.0,
                    y: 0.0,
                    z: 0.0,
                    yaw: 0.0,
                    pitch: 0.0,
                    flags: 1,
                });
            }
        }
        thread::sleep(Duration::from_millis(3));
    }
    // 10% loss both ways. A lost keyframe used to mean waiting up to 2 s.
    assert!(worst < Duration::from_millis(900), "longest gap {worst:?}");
    assert!(count.iter().all(|n| *n >= 70), "{count:?}");
    let report = shard.stop();
    assert!(report.state10.keyframes <= 8 * 4, "{:?}", report.state10);
}

/// A relay that loses everything but the handshake until `open` is set, like a
/// bad link that happens to lose the Hello and its first retries.
fn lossy_relay(server: SocketAddr, open: Arc<AtomicBool>, stop: Arc<AtomicBool>) -> SocketAddr {
    relay(server, open, Arc::new(AtomicBool::new(false)), stop)
}

/// The same relay; while `dark` is set nothing passes in either direction.
fn relay(
    server: SocketAddr,
    open: Arc<AtomicBool>,
    dark: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) -> SocketAddr {
    let front = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let back = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    back.connect(server).unwrap();
    for socket in [&front, &back] {
        socket
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
    }
    let addr = front.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut client = None;
        while !stop.load(Ordering::SeqCst) {
            if let Ok((n, from)) = front.recv_from(&mut buf) {
                client = Some(from);
                if dark.load(Ordering::SeqCst) {
                    continue;
                }
                if buf.starts_with(b"PNET") || open.load(Ordering::SeqCst) {
                    let _ = back.send(&buf[..n]);
                }
            }
            if let (Ok(n), Some(client)) = (back.recv(&mut buf), client) {
                if dark.load(Ordering::SeqCst) {
                    continue;
                }
                let _ = front.send_to(&buf[..n], client);
            }
        }
    });
    addr
}

#[test]
fn a_repeated_confirm_never_joins_without_a_hello() {
    for state_v10 in [false, true] {
        let backend = Arc::new(CountingBackend::default());
        // The backend knows players 1 to 50, so every placeholder id `slot + 1`
        // is somebody else.
        backend.players.store(50, Ordering::SeqCst);
        let shard = Shard::start(&format!("hello-{state_v10}"), Some(backend.clone()), true);
        let (open, stop) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let addr = lossy_relay(shard.addr, open.clone(), stop.clone());
        let mut client = Client::new(&shard.public, addr, "late", Protocol::Game).unwrap();
        client.set_state_v10(state_v10);
        let mut clients = vec![client];
        // Long enough for several confirm retries (one every 250 ms).
        let events = drive(&mut clients, Duration::from_millis(1_500), |_| false);
        assert!(clients[0].connected, "the handshake itself finished");
        assert!(
            !clients[0].welcomed,
            "joined without a Hello as {}",
            clients[0].player_id
        );
        assert_eq!(
            states(&events[0]) + messages(&events[0], KIND_SNAPSHOT8).len(),
            0
        );
        assert_eq!(backend.players.load(Ordering::SeqCst), 50, "no join yet");
        // The link recovers: the Hello gets through and the join is normal.
        open.store(true, Ordering::SeqCst);
        let start = Instant::now();
        while !clients[0].welcomed && start.elapsed() < Duration::from_secs(10) {
            clients[0].tick(1_500 + start.elapsed().as_millis() as u64);
            thread::sleep(Duration::from_millis(1));
        }
        assert!(clients[0].welcomed);
        assert_eq!(clients[0].player_id, 51, "its own identity");
        assert_eq!(
            backend.players.load(Ordering::SeqCst),
            51,
            "joined exactly once"
        );
        stop.store(true, Ordering::SeqCst);
        shard.stop();
    }
}

/// The link of one player is dead for 8 seconds: shorter than the 12 after
/// which the game connects again, longer than the server used to keep a
/// message. That player then never got another chat line or event.
#[test]
fn chat_still_arrives_after_an_eight_second_outage() {
    use pnet_core::proto8::{ClientEvent as GameEvent, ClientMessage, WorldEvent};
    let shard = Shard::start("outage", None, true);
    let (open, dark, stop) = (
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let addr = relay(shard.addr, open, dark.clone(), stop.clone());
    let mut clients = vec![
        shard.client("talks", true),
        Client::new(&shard.public, addr, "cut off", Protocol::Game).unwrap(),
    ];
    clients[1].set_state_v10(true);
    let start = Instant::now();
    let mut lines = Vec::new();
    let run = |clients: &mut Vec<Client>, until: Duration, lines: &mut Vec<String>| {
        while start.elapsed() < until {
            let now = start.elapsed().as_millis() as u64;
            clients[0].tick(now);
            let log = clients[1].tick(now);
            for message in messages(&log, KIND_APP8) {
                if let ServerMessage::Event(WorldEvent::Chat { text, .. }) = message {
                    lines.push(text);
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
    };
    let say = |clients: &mut Vec<Client>, text: &str| {
        let chat = ClientMessage::Event(GameEvent::Chat { text: text.into() });
        clients[0].send_raw_reliable(KIND_APP8, &bincode::serialize(&chat).unwrap());
    };
    run(&mut clients, Duration::from_secs(1), &mut lines);
    assert!(clients.iter().all(|client| client.welcomed));
    dark.store(true, Ordering::SeqCst);
    say(&mut clients, "during");
    run(&mut clients, Duration::from_secs(9), &mut lines);
    assert!(lines.is_empty());
    dark.store(false, Ordering::SeqCst);
    say(&mut clients, "after");
    run(&mut clients, Duration::from_secs(12), &mut lines);
    assert_eq!(lines, ["during", "after"]);
    stop.store(true, Ordering::SeqCst);
    shard.stop();
}
