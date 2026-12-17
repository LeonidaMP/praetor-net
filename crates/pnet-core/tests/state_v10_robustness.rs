//! Protocol 10 codec under fire: a random world over a lossy, reordering wire
//! must always equal what a fresh keyframe would show, and malformed bytes must
//! never panic, loop or allocate without a bound.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use pnet_core::game_protocol::*;
use pnet_core::proto10::*;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    fn f(&mut self, lo: f32, hi: f32) -> f32 {
        lo + (self.next() >> 40) as f32 / (1u64 << 24) as f32 * (hi - lo)
    }
    fn vec(&mut self, r: f32) -> Vec3 {
        Vec3::new(self.f(-r, r), self.f(-r, r), self.f(-5.0, 5.0))
    }
}

/// A mutable world. Every mutation the game can make, including a field that
/// changes and changes back, seat changes, despawns and re-entries.
struct World {
    rng: Rng,
    tick: u64,
    time: u64,
    world: WorldSnapshot,
    players: BTreeMap<u64, (PlayerState, u64)>,
    vehicles: BTreeMap<u64, (VehicleSnapshot, u64)>,
    npcs: BTreeMap<u32, (NpcSnapshot, u64)>,
}

impl World {
    fn new(seed: u64) -> Self {
        let mut world = Self {
            rng: Rng(seed | 1),
            tick: 0,
            time: 1_000_000,
            world: WorldSnapshot {
                clock_seconds: 86_300,
                day: 1,
                weather: 0,
                revision: 1,
            },
            players: BTreeMap::new(),
            vehicles: BTreeMap::new(),
            npcs: BTreeMap::new(),
        };
        world.add_player(1);
        world
    }

    fn add_player(&mut self, id: u64) {
        let r = &mut self.rng;
        let player = PlayerState {
            id,
            name: Arc::from(format!("pl\u{e4}yer-{id}-{}", r.below(1000))),
            position: r.vec(400.0),
            velocity: r.vec(5.0),
            yaw: r.f(-7.0, 7.0),
            pitch: r.f(-1.5, 1.5),
            health: r.f(0.0, 200.0),
            armor: 0.0,
            weapon: r.below(256) as u32,
            flags: r.next() as u32,
            vehicle_id: 0,
            seat: 0,
            seq: r.next() as u32,
            age_ms: 0,
            character_hash: r.next() as u32,
            model: r.next(),
            level: 1,
            xp: 0,
        };
        let time = self.time;
        self.players.insert(id, (player, time));
    }

    fn step(&mut self) {
        self.tick += 1 + self.rng.below(2);
        self.time += 40 + self.rng.below(30);
        self.world.clock_seconds = (self.world.clock_seconds + 2) % 86_400;
        if self.rng.chance(2) {
            self.world.day += 1;
            self.world.weather = self.rng.below(9) as u8;
            self.world.revision += 1;
        }
        if self.rng.chance(25) {
            let id = 2 + self.rng.below(60);
            if self.players.remove(&id).is_none() {
                self.add_player(id);
            }
        }
        if self.rng.chance(25) {
            let id = 1 + self.rng.below(60);
            if self.vehicles.remove(&id).is_none() {
                let r = &mut self.rng;
                let vehicle = VehicleSnapshot {
                    id,
                    model: r.next(),
                    position: r.vec(500.0),
                    rotation: Quat {
                        x: r.f(-1.0, 1.0),
                        y: r.f(-1.0, 1.0),
                        z: r.f(-1.0, 1.0),
                        w: r.f(-1.0, 1.0),
                    },
                    velocity: r.vec(40.0),
                    health: 1000.0,
                    doors: 0,
                    honk: false,
                    engine: false,
                    flags: r.next() as u32,
                    driver: 0,
                    owner: r.below(60),
                    occupants: vec![],
                    seq: 0,
                    age_ms: 0,
                };
                // Some vehicles never get an update (mod spawns).
                let at = if self.rng.chance(30) { 0 } else { self.time };
                self.vehicles.insert(id, (vehicle, at));
            }
        }
        if self.rng.chance(60) {
            let id = 1 + self.rng.below(250) as u32;
            if self.npcs.remove(&id).is_none() {
                let r = &mut self.rng;
                let npc = NpcSnapshot {
                    id,
                    kind: r.below(2) as u8,
                    model: r.next(),
                    owner: 1 + r.below(5),
                    position: r.vec(300.0),
                    velocity: r.vec(2.0),
                    yaw: r.f(-3.0, 3.0),
                    pitch: 0.0,
                    flags: 256,
                    vehicle: if r.chance(20) {
                        1 + r.below(250) as u32
                    } else {
                        0
                    },
                    seat: r.below(4) as u8,
                    age_ms: 0,
                };
                let time = self.time;
                self.npcs.insert(id, (npc, time));
            }
        }
        let time = self.time;
        let vehicle_ids: Vec<u64> = self.vehicles.keys().copied().collect();
        for (player, at) in self.players.values_mut() {
            let r = &mut self.rng;
            if r.chance(70) {
                player.position.x += r.f(-2.0, 2.0);
                player.position.y += r.f(-2.0, 2.0);
                player.seq = player.seq.wrapping_add(1 + r.below(3) as u32);
                *at = time - r.below(40);
            }
            if r.chance(1) {
                player.position = r.vec(20_000.0);
            }
            if r.chance(10) {
                player.yaw = r.f(-7.0, 7.0);
                player.pitch = r.f(-1.5, 1.5);
            }
            if r.chance(10) {
                // Toggles: change, then change back to the base value.
                player.flags ^= FLAG_AIMING;
            }
            if r.chance(4) {
                player.health = if player.health == 100.0 { 55.5 } else { 100.0 };
                player.xp += 7;
            }
            if r.chance(3) {
                player.vehicle_id = if player.vehicle_id == 0 && !vehicle_ids.is_empty() {
                    vehicle_ids[r.below(vehicle_ids.len() as u64) as usize]
                } else {
                    0
                };
                player.seat = r.below(4) as u8;
            }
        }
        let seats: Vec<(u64, u64, u8)> = self
            .players
            .values()
            .filter(|(p, _)| p.vehicle_id != 0)
            .map(|(p, _)| (p.vehicle_id, p.id, p.seat))
            .collect();
        for (vehicle, at) in self.vehicles.values_mut() {
            let r = &mut self.rng;
            vehicle.occupants = seats
                .iter()
                .filter(|seat| seat.0 == vehicle.id)
                .map(|seat| SeatOccupant {
                    seat: seat.2,
                    player: seat.1,
                })
                .collect();
            vehicle.driver = vehicle
                .occupants
                .iter()
                .find(|o| o.seat == 0)
                .map_or(0, |o| o.player);
            if *at != 0 && r.chance(50) {
                vehicle.position.x += r.f(-3.0, 3.0);
                vehicle.rotation.z = r.f(-1.0, 1.0);
                vehicle.seq += 1;
                vehicle.honk = r.chance(50);
                *at = time;
            }
        }
        for (npc, at) in self.npcs.values_mut() {
            let r = &mut self.rng;
            if r.chance(60) {
                npc.position.x += r.f(-1.0, 1.0);
                *at = time;
            }
            if r.chance(2) {
                npc.owner = 1 + r.below(5);
            }
        }
    }

    fn raw(&self) -> RawState {
        let age = |at: u64| {
            if at == 0 {
                u16::MAX
            } else {
                (self.time - at).min(u16::MAX as u64) as u16
            }
        };
        RawState {
            tick: self.tick,
            server_time_ms: self.time,
            world: self.world,
            players: self
                .players
                .values()
                .map(|(p, at)| PlayerState {
                    age_ms: age(*at),
                    ..p.clone()
                })
                .collect(),
            vehicles: self
                .vehicles
                .values()
                .map(|(v, at)| VehicleSnapshot {
                    age_ms: age(*at),
                    ..v.clone()
                })
                .collect(),
            npcs: self
                .npcs
                .values()
                .map(|(n, at)| NpcSnapshot {
                    age_ms: age(*at),
                    ..n.clone()
                })
                .collect(),
        }
    }
}

/// Property: whatever the wire does, an applied frame holds exactly the
/// quantised source entities of its own pass. Nothing stale, nothing invented.
fn run_world(
    seed: u64,
    loss: u64,
    passes: u32,
    limits: StateLimits,
) -> (StateDecoder, EncoderStats, u32) {
    let mut world = World::new(seed);
    let mut enc = StateEncoder::default();
    let mut dec = StateDecoder::default();
    let mut scratch = Scratch::default();
    let mut wire = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut down: VecDeque<(u32, Vec<u8>)> = VecDeque::new();
    let mut up: VecDeque<(u32, Received)> = VecDeque::new();
    let mut frames: BTreeMap<u32, Arc<StateFrame>> = BTreeMap::new();
    let mut applied = 0;
    for number in 1..=passes {
        world.step();
        let now = number as u64 * 50;
        let frame = Arc::new(StateFrame::build(world.raw()));
        frames.insert(number, frame.clone());
        frames.retain(|n, _| n + 200 > number);
        while up.front().is_some_and(|(at, _)| *at <= number) {
            let (_, got) = up.pop_front().unwrap();
            got.ack.into_iter().for_each(|n| enc.on_ack(n));
            got.nack.into_iter().for_each(|n| enc.on_nack(n));
        }
        let mut body = Vec::new();
        // `None`: the client has no base and its next keyframe is not due yet.
        let sent = enc
            .encode(
                &frame,
                number,
                1,
                &limits,
                now,
                100,
                &mut scratch,
                &mut body,
            )
            .is_some();
        assert!(body.len() <= MAX_STATE_BYTES);
        if !wire.chance(loss) && sent {
            // One to four passes of delay: frames overtake each other.
            let at = number + 1 + wire.below(4) as u32;
            let place = down
                .iter()
                .position(|(due, _)| *due > at)
                .unwrap_or(down.len());
            down.insert(place, (at, body));
        }
        while down.front().is_some_and(|(at, _)| *at <= number) {
            let (_, body) = down.pop_front().unwrap();
            let got = dec.receive(&body, now);
            if got.applied {
                applied += 1;
                let state = dec.latest().unwrap().clone();
                let source = &frames[&state.number];
                assert_eq!(
                    (state.tick, state.server_time_ms, state.world),
                    (source.tick, source.server_time_ms, source.world)
                );
                for player in &state.players {
                    let at = source.player_index(player.id).expect("player exists") as usize;
                    assert_eq!(
                        *player, source.players[at],
                        "seed {seed} frame {}",
                        state.number
                    );
                }
                for vehicle in &state.vehicles {
                    let at = source
                        .vehicles
                        .binary_search_by_key(&vehicle.id, |v| v.id)
                        .expect("vehicle exists");
                    assert_eq!(
                        *vehicle, source.vehicles[at],
                        "seed {seed} frame {}",
                        state.number
                    );
                }
                if got.npcs {
                    assert_eq!(state.npc_time_ms, state.server_time_ms);
                    for npc in &state.npcs {
                        let at = source
                            .npcs
                            .binary_search_by_key(&npc.id, |n| n.id)
                            .expect("npc exists");
                        assert_eq!(*npc, source.npcs[at], "seed {seed} frame {}", state.number);
                        assert_ne!(npc.owner, 1);
                    }
                }
                assert!(
                    state.players.iter().any(|p| p.id == 1),
                    "self is always present"
                );
                assert!(state.players.len() <= limits.max_players + 60);
            }
            if (got.ack.is_some() || got.nack.is_some()) && !wire.chance(loss) {
                up.push_back((number + 2, got));
            }
        }
    }
    assert_eq!(dec.stats.malformed, 0);
    (dec, enc.stats, applied)
}

#[test]
fn any_delta_sequence_equals_the_source_on_a_clean_wire() {
    for seed in 1..=12 {
        let (dec, enc, _) = run_world(seed, 0, 400, StateLimits::default());
        // This wire reorders by up to 200 ms, so the first deltas can overtake
        // the join keyframe.
        assert!(
            enc.nacks <= 2 && dec.stats.missing_key <= 4,
            "{enc:?} {:?}",
            dec.stats
        );
        assert!(enc.keyframes <= 3, "{enc:?}");
    }
}

#[test]
fn any_delta_sequence_equals_the_source_on_a_lossy_reordering_wire() {
    for seed in 100..=112 {
        for loss in [5, 25] {
            let (dec, enc, applied) = run_world(seed, loss, 400, StateLimits::default());
            // Loss may cost the lost frames and the overtaken ones, never more.
            let floor = if loss == 5 { 200 } else { 130 };
            assert!(
                applied >= floor,
                "seed {seed} loss {loss}: {applied} {:?} {enc:?}",
                dec.stats
            );
            // Only a lost join keyframe can need a NACK.
            assert!(
                enc.nacks <= 12 && enc.keyframes <= 8,
                "seed {seed} loss {loss}: {enc:?}"
            );
        }
    }
}

#[test]
fn tight_interest_caps_keep_the_same_property() {
    let limits = StateLimits {
        player_radius: 200.0,
        max_players: 6,
        vehicle_radius: 200.0,
        max_vehicles: 4,
    };
    for seed in 200..=210 {
        run_world(seed, 10, 300, limits);
    }
}

/// The reference selection, written the slow obvious way.
#[test]
fn interest_matches_a_brute_force_reference() {
    let limits = StateLimits {
        player_radius: 250.0,
        max_players: 16,
        vehicle_radius: 300.0,
        max_vehicles: 12,
    };
    for seed in 300..=315 {
        let mut world = World::new(seed);
        (0..200).for_each(|_| world.step());
        let raw = world.raw();
        let frame = Arc::new(StateFrame::build(raw.clone()));
        let (mut enc, mut dec) = (StateEncoder::default(), StateDecoder::default());
        let mut body = Vec::new();
        enc.encode(
            &frame,
            1,
            1,
            &limits,
            0,
            50,
            &mut Scratch::default(),
            &mut body,
        )
        .unwrap();
        assert!(dec.receive(&body, 0).applied);
        let me = raw.players.iter().find(|p| p.id == 1).unwrap();
        let mut want: Vec<(f32, u64)> = raw
            .players
            .iter()
            .map(|p| {
                let pinned = p.id == 1 || (me.vehicle_id != 0 && p.vehicle_id == me.vehicle_id);
                (
                    if pinned {
                        -1.0
                    } else {
                        p.position.distance_sq(me.position)
                    },
                    p.id,
                )
            })
            .filter(|(d, _)| *d <= 250.0 * 250.0)
            .collect();
        want.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        want.truncate(16);
        let mut want: Vec<u64> = want.into_iter().map(|(_, id)| id).collect();
        want.sort_unstable();
        let got: Vec<u64> = dec.latest().unwrap().players.iter().map(|p| p.id).collect();
        assert_eq!(got, want, "seed {seed}");
        let mut want: Vec<(f32, u64)> = raw
            .vehicles
            .iter()
            .map(|v| {
                (
                    if v.id == me.vehicle_id {
                        -1.0
                    } else {
                        v.position.distance_sq(me.position)
                    },
                    v.id,
                )
            })
            .filter(|(d, _)| *d <= 300.0 * 300.0)
            .collect();
        want.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        want.truncate(12);
        let mut want: Vec<u64> = want.into_iter().map(|(_, id)| id).collect();
        want.sort_unstable();
        let got: Vec<u64> = dec
            .latest()
            .unwrap()
            .vehicles
            .iter()
            .map(|v| v.id)
            .collect();
        assert_eq!(got, want, "seed {seed}");
    }
}

/// Real frames to damage: a keyframe, then deltas with every section.
fn samples() -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut world = World::new(77);
    (0..150).for_each(|_| world.step());
    let mut enc = StateEncoder::default();
    let mut scratch = Scratch::default();
    let mut frames = Vec::new();
    for number in 1..=20 {
        let frame = Arc::new(StateFrame::build(world.raw()));
        let mut body = Vec::new();
        enc.encode(
            &frame,
            number,
            1,
            &StateLimits::default(),
            number as u64 * 50,
            50,
            &mut scratch,
            &mut body,
        )
        .unwrap();
        enc.on_ack(1);
        frames.push(body);
        world.step();
    }
    let key = frames.remove(0);
    assert!(frames.iter().all(|f| f[0] == KIND_STATE_DELTA));
    (key, frames)
}

#[test]
fn every_truncation_is_rejected_without_changing_state() {
    let (key, deltas) = samples();
    for cut in 0..key.len() {
        let mut dec = StateDecoder::default();
        assert!(!dec.receive(&key[..cut], 0).applied, "cut {cut}");
        assert!(dec.latest().is_none());
    }
    let mut dec = StateDecoder::default();
    assert!(dec.receive(&key, 0).applied);
    let before = dec.latest().unwrap().clone();
    for delta in deltas.iter().take(4) {
        for cut in 0..delta.len() {
            assert!(!dec.receive(&delta[..cut], 0).applied, "cut {cut}");
        }
    }
    assert_eq!(*dec.latest().unwrap(), before);
    // Trailing bytes are not a valid frame either.
    let mut long = deltas[0].clone();
    long.push(0);
    assert!(!dec.receive(&long, 0).applied);
    assert!(
        dec.receive(&deltas[0], 0).applied,
        "the intact frame still applies"
    );
}

#[test]
fn damaged_frames_never_panic_and_stay_bounded() {
    let (key, deltas) = samples();
    let mut rng = Rng(0xfeed_beef);
    for round in 0..60_000 {
        let mut dec = StateDecoder::default();
        dec.receive(&key, 0);
        let source = if round % 3 == 0 {
            &key
        } else {
            &deltas[rng.below(deltas.len() as u64) as usize]
        };
        let mut body = source.clone();
        for _ in 0..1 + rng.below(6) {
            let at = 1 + rng.below(body.len() as u64 - 1) as usize;
            match rng.below(3) {
                0 => body[at] = rng.next() as u8,
                1 => body[at] = 0xff,
                _ => body[at] ^= 1 << rng.below(8),
            }
        }
        if rng.chance(20) {
            body.truncate(1 + rng.below(body.len() as u64) as usize);
        }
        dec.receive(&body, 0);
        if let Some(state) = dec.latest() {
            assert!(state.players.len() <= MAX_SECTION * 2);
            let _ = (state.to_snapshot(), state.to_npc_batch());
        }
    }
    // Pure noise.
    for _ in 0..60_000 {
        let len = 1 + rng.below(200) as usize;
        let mut body: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        body[0] = if rng.chance(50) {
            KIND_STATE_KEY
        } else {
            KIND_STATE_DELTA
        };
        let mut dec = StateDecoder::default();
        if rng.chance(50) {
            dec.receive(&key, 0);
            if body.len() > 5 {
                body[1..5].copy_from_slice(&1u32.to_le_bytes());
            }
        }
        dec.receive(&body, 0);
    }
}

#[test]
fn a_forged_count_cannot_reserve_memory() {
    // A keyframe header, then a player count of 2^40.
    let (key, _) = samples();
    let mut body = key[..1 + 4 + 8 + 8].to_vec();
    body.extend_from_slice(&[0, 0, 0, 0]); // clock, day, weather, revision
    body.extend_from_slice(&[0; 12]); // anchor
    body.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x20]);
    let mut dec = StateDecoder::default();
    assert!(!dec.receive(&body, 0).applied);
    assert_eq!(dec.stats.malformed, 1);
}

#[test]
fn pass_numbers_wrap() {
    let mut enc = StateEncoder::default();
    let mut dec = StateDecoder::default();
    let mut world = World::new(5);
    let mut scratch = Scratch::default();
    for step in 0..200u32 {
        let number = (u32::MAX - 100).wrapping_add(step);
        world.step();
        let frame = Arc::new(StateFrame::build(world.raw()));
        let mut body = Vec::new();
        enc.encode(
            &frame,
            number,
            1,
            &StateLimits::default(),
            step as u64 * 50,
            50,
            &mut scratch,
            &mut body,
        )
        .unwrap();
        let got = dec.receive(&body, step as u64 * 50);
        assert!(got.applied, "step {step}");
        got.ack.into_iter().for_each(|n| enc.on_ack(n));
    }
}

/// Round trips longer than the keyframe retry, with loss in both directions:
/// retries, late ACKs and NACKs all cross each other. The stream must always
/// come back by itself. Every lost join keyframe costs a round trip, so the
/// limit is in round trips: at 35% loss a few in a row do get lost.
#[test]
fn a_slow_lossy_path_never_deadlocks() {
    for seed in 1..=150u64 {
        let mut world = World::new(seed);
        let mut wire = Rng(seed.wrapping_mul(0x9e37_79b9) | 1);
        let (mut enc, mut dec) = (StateEncoder::default(), StateDecoder::default());
        let mut scratch = Scratch::default();
        let mut down: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut up: Vec<(u32, Received)> = Vec::new();
        let loss = 5 + wire.below(30);
        let delay = 1 + wire.below(12) as u32;
        let mut last_applied = 0;
        let mut longest = 0;
        for number in 1..=400u32 {
            world.step();
            let now = number as u64 * 50;
            up.retain(|(at, got)| {
                if *at <= number {
                    got.ack.into_iter().for_each(|n| enc.on_ack(n));
                    got.nack.into_iter().for_each(|n| enc.on_nack(n));
                }
                *at > number
            });
            let frame = Arc::new(StateFrame::build(world.raw()));
            let mut body = Vec::new();
            let sent = enc.encode(
                &frame,
                number,
                1,
                &StateLimits::default(),
                now,
                // A session starts with this guess, whatever the path is. So
                // the keyframe retry can fire before the first ACK is back.
                50,
                &mut scratch,
                &mut body,
            );
            if sent.is_some() && !wire.chance(loss) {
                down.push((number + delay + wire.below(4) as u32, body));
            }
            let mut arrived = Vec::new();
            down.retain(|(at, body)| {
                if *at <= number {
                    arrived.push(body.clone());
                }
                *at > number
            });
            for body in arrived {
                let got = dec.receive(&body, now);
                if got.applied {
                    last_applied = number;
                }
                if !wire.chance(loss) {
                    up.push((number + delay + wire.below(4) as u32, got));
                }
            }
            longest = longest.max(number - last_applied);
        }
        assert!(
            longest <= 40 + 6 * (2 * delay + 3),
            "seed {seed}, loss {loss}%, delay {delay} passes: {longest} passes without a frame, {:?} {:?}",
            enc.stats,
            dec.stats
        );
    }
}
