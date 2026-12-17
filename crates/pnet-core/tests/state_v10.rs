//! Protocol 10 state codec: round trips, masks, quantisation, stale frames,
//! interest limits and the fragment size limit.

use std::sync::Arc;

use pnet_core::game_protocol::*;
use pnet_core::proto10::*;

fn player(id: u64, x: f32, y: f32) -> PlayerState {
    PlayerState {
        id,
        name: Arc::from(format!("Player {id}")),
        position: Vec3::new(x, y, 30.0),
        velocity: Vec3::new(1.25, -0.5, 0.0),
        yaw: 1.0,
        pitch: 0.1,
        health: 187.5,
        armor: 20.0,
        weapon: 7,
        flags: FLAG_ON_FOOT | FLAG_WALKING,
        vehicle_id: 0,
        seat: 0,
        seq: 1000,
        age_ms: 12,
        character_hash: 0xdead_beef,
        model: 0x13bb_5f76_1689_9f6d,
        level: 3,
        xp: 1200,
    }
}

fn car(id: u64, x: f32, y: f32) -> VehicleSnapshot {
    VehicleSnapshot {
        id,
        model: 0x65a4_6d35_b8a9_cfad,
        position: Vec3::new(x, y, 30.0),
        rotation: Quat {
            x: 0.0,
            y: 0.0,
            z: 0.6,
            w: 0.8,
        },
        velocity: Vec3::new(20.0, 0.0, 0.0),
        health: 987.0,
        doors: 2,
        honk: true,
        engine: true,
        // Above 24 bits on purpose: the server relays vehicle flags untouched.
        flags: 0xf000_0001,
        driver: 0,
        owner: 1,
        occupants: vec![],
        seq: 50,
        age_ms: 8,
    }
}

fn npc(id: u32, kind: u8, owner: u64, x: f32) -> NpcSnapshot {
    NpcSnapshot {
        id,
        kind,
        model: 0x1234_5678_9abc_def0,
        owner,
        position: Vec3::new(x, 5.0, 30.0),
        velocity: Vec3::new(0.0, 1.5, 0.0),
        yaw: -2.0,
        pitch: 0.0,
        flags: FLAG_WALKING,
        vehicle: 0,
        seat: 0,
        age_ms: 40,
    }
}

fn raw(tick: u64, players: Vec<PlayerState>) -> RawState {
    RawState {
        tick,
        server_time_ms: 1_700_000_000_000 + tick * 50,
        world: WorldSnapshot {
            clock_seconds: 43_200 + tick as u32,
            day: 2,
            weather: 1,
            revision: 9,
        },
        players,
        vehicles: vec![],
        npcs: vec![],
    }
}

/// One server session and one client joined by a perfect wire.
struct Link {
    enc: StateEncoder,
    dec: StateDecoder,
    limits: StateLimits,
    scratch: Scratch,
    me: u64,
    number: u32,
}

impl Link {
    fn new(me: u64) -> Self {
        Self {
            enc: StateEncoder::default(),
            dec: StateDecoder::default(),
            limits: StateLimits::default(),
            scratch: Scratch::default(),
            me,
            number: 0,
        }
    }

    fn now(&self) -> u64 {
        self.number as u64 * 50
    }

    fn encode(&mut self, state: RawState) -> (Encoded, Vec<u8>) {
        self.number += 1;
        let mut out = Vec::new();
        let frame = Arc::new(StateFrame::build(state));
        let now = self.now();
        let encoded = self
            .enc
            .encode(
                &frame,
                self.number,
                self.me,
                &self.limits,
                now,
                50,
                &mut self.scratch,
                &mut out,
            )
            .expect("player is in the frame");
        assert_eq!(
            encoded.bytes.header
                + encoded.bytes.players
                + encoded.bytes.vehicles
                + encoded.bytes.npcs,
            out.len()
        );
        (encoded, out)
    }

    fn deliver(&mut self, body: &[u8]) -> Received {
        let now = self.now();
        let got = self.dec.receive(body, now);
        if let Some(number) = got.ack {
            self.enc.on_ack(number);
        }
        if let Some(number) = got.nack {
            self.enc.on_nack(number);
        }
        got
    }

    fn step(&mut self, state: RawState) -> (Encoded, usize) {
        let (encoded, out) = self.encode(state);
        assert!(self.deliver(&out).applied);
        (encoded, out.len())
    }
}

fn close(a: Vec3, b: Vec3, limit: f32) -> bool {
    (a.x - b.x).abs() <= limit && (a.y - b.y).abs() <= limit && (a.z - b.z).abs() <= limit
}

#[test]
fn keyframe_carries_every_protocol_9_field() {
    let mut link = Link::new(1);
    let mut state = raw(7, vec![player(1, 10.0, 20.0), player(2, 12.0, 20.0)]);
    state.players[0].vehicle_id = 5;
    state.players[0].seat = 1;
    let mut own = car(5, 10.0, 20.0);
    own.driver = 2;
    own.occupants = vec![
        SeatOccupant { seat: 0, player: 2 },
        SeatOccupant { seat: 1, player: 1 },
    ];
    state.vehicles = vec![own];
    state.npcs = vec![
        npc(3, NPC_KIND_PED, 2, 15.0),
        npc(4, NPC_KIND_VEHICLE, 2, 25.0),
        npc(9, NPC_KIND_PED, 1, 15.0),
    ];
    let (encoded, _) = link.step(state.clone());
    assert!(encoded.keyframe);
    let latest = link.dec.latest().unwrap();
    let snap = latest.to_snapshot();
    assert_eq!(snap.tick, 7);
    assert_eq!(snap.server_time_ms, state.server_time_ms);
    assert_eq!(snap.world, state.world);
    assert_eq!(snap.players.len(), 2);
    for (sent, got) in state.players.iter().zip(&snap.players) {
        assert_eq!(got.id, sent.id);
        assert_eq!(got.name, *sent.name);
        assert!(close(got.position, sent.position, 0.0101));
        assert!(close(got.velocity, sent.velocity, 0.0051));
        assert!((got.yaw - sent.yaw).abs() < 1e-4);
        assert!((got.pitch - sent.pitch).abs() < 5e-4);
        assert_eq!((got.health, got.armor), (sent.health, sent.armor));
        assert_eq!((got.weapon, got.flags), (sent.weapon, sent.flags));
        assert_eq!((got.vehicle_id, got.seat), (sent.vehicle_id, sent.seat));
        // The adapter drops a motion sample whose seq did not change and
        // stamps it with server_time - age: both must survive exactly.
        assert_eq!((got.seq, got.age_ms), (sent.seq, sent.age_ms));
        assert_eq!(
            (got.character_hash, got.model),
            (sent.character_hash, sent.model)
        );
        assert_eq!((got.level, got.xp), (sent.level, sent.xp));
    }
    let (sent, got) = (&state.vehicles[0], &snap.vehicles[0]);
    assert!(close(got.position, sent.position, 0.0101));
    let dot = got.rotation.x * sent.rotation.x
        + got.rotation.y * sent.rotation.y
        + got.rotation.z * sent.rotation.z
        + got.rotation.w * sent.rotation.w;
    assert!(dot.abs() > 0.99999, "{dot}");
    assert_eq!(
        (got.id, got.model, got.health),
        (sent.id, sent.model, sent.health)
    );
    assert_eq!(
        (got.doors, got.honk, got.engine, got.flags),
        (2, true, true, 0xf000_0001)
    );
    assert_eq!((got.driver, got.owner, got.seq, got.age_ms), (2, 1, 50, 8));
    assert_eq!(got.occupants, sent.occupants);
    // The receiver's own NPC (id 9) is not echoed, and the density shares match
    // the registry's formula: one ped of 40 and one car of 24 in use by others.
    let batch = latest.to_npc_batch();
    assert_eq!(
        batch.npcs.iter().map(|n| n.id).collect::<Vec<_>>(),
        vec![3, 4]
    );
    assert_eq!(batch.server_time_ms, state.server_time_ms);
    assert!((batch.ped_density - 39.0 / 40.0).abs() < 1e-6);
    assert!((batch.vehicle_density - 23.0 / 24.0).abs() < 1e-6);
    let (sent, got) = (&state.npcs[0], &batch.npcs[0]);
    assert!(
        close(got.position, sent.position, 0.0101) && close(got.velocity, sent.velocity, 0.0051)
    );
    assert!((got.yaw - sent.yaw).abs() < 1e-4);
    assert_eq!(
        (got.kind, got.model, got.owner, got.flags, got.age_ms),
        (sent.kind, sent.model, sent.owner, sent.flags, sent.age_ms)
    );
}

#[test]
fn only_changed_fields_travel() {
    let mut link = Link::new(1);
    let mut state = raw(1, vec![player(1, 0.0, 0.0), player(2, 5.0, 0.0)]);
    state.vehicles = (0..20).map(|i| car(i + 1, i as f32, 3.0)).collect();
    let (key, key_len) = link.step(state.clone());
    assert!(key.keyframe);
    // Nothing moved; the clock and every age advanced with time. Parked cars
    // and idle players cost no bytes at all.
    let mut idle = state.clone();
    idle.tick += 1;
    idle.server_time_ms += 50;
    idle.players.iter_mut().for_each(|p| p.age_ms += 50);
    idle.vehicles.iter_mut().for_each(|v| v.age_ms += 50);
    let (delta, len) = link.step(idle.clone());
    assert!(!delta.keyframe);
    assert_eq!(
        (delta.bytes.players, delta.bytes.vehicles),
        (3, 3),
        "only the three empty counts"
    );
    assert!(len < 20 && key_len > 400, "{len} {key_len}");
    let snap = link.dec.latest().unwrap().to_snapshot();
    assert_eq!(snap.vehicles.len(), 20);
    assert!(snap.players.iter().all(|p| p.age_ms == 62));
    assert!(snap.vehicles.iter().all(|v| v.age_ms == 58));
    // One walking player: a few bytes.
    let mut walk = idle.clone();
    walk.tick += 1;
    walk.server_time_ms += 50;
    walk.players.iter_mut().for_each(|p| p.age_ms += 50);
    walk.vehicles.iter_mut().for_each(|v| v.age_ms += 50);
    walk.players[1].position.x += 0.3;
    walk.players[1].yaw += 0.1;
    walk.players[1].seq += 2;
    walk.players[1].age_ms = 9;
    let (delta, _) = link.step(walk);
    assert!(
        delta.bytes.players - 3 <= 12,
        "walking player delta is {} bytes",
        delta.bytes.players - 3
    );
    let snap = link.dec.latest().unwrap().to_snapshot();
    assert_eq!((snap.players[1].seq, snap.players[1].age_ms), (1002, 9));
    assert!((snap.players[1].position.x - 5.3).abs() < 0.011);
}

#[test]
fn an_unreported_state_keeps_its_never_updated_age() {
    let mut link = Link::new(1);
    let mut state = raw(1, vec![player(1, 0.0, 0.0)]);
    let mut spawned = car(4, 1.0, 1.0);
    spawned.age_ms = u16::MAX;
    state.vehicles = vec![spawned];
    link.step(state.clone());
    state.tick += 1;
    state.server_time_ms += 50;
    link.step(state);
    assert_eq!(link.dec.latest().unwrap().vehicles[0].age, u16::MAX);
}

#[test]
fn quantisation_limits() {
    for q in [
        Quat::IDENTITY,
        Quat {
            x: 0.5,
            y: 0.5,
            z: 0.5,
            w: 0.5,
        },
        Quat {
            x: -0.7071,
            y: 0.0,
            z: 0.7071,
            w: 0.0,
        },
        Quat {
            x: 0.1,
            y: -0.2,
            z: 0.3,
            w: -0.927,
        },
    ] {
        let back = unpack_quat(pack_quat(q));
        let norm = (q.x * q.x + q.y * q.y + q.z * q.z + q.w * q.w).sqrt();
        let dot = (back.x * q.x + back.y * q.y + back.z * q.z + back.w * q.w).abs() / norm;
        // Under 0.2 degrees.
        assert!(
            2.0 * dot.min(1.0).acos().to_degrees() < 0.2,
            "{q:?} {back:?}"
        );
    }
    assert_eq!(unpack_quat(pack_quat(Quat::IDENTITY)), Quat::IDENTITY);
    // A broken rotation becomes upright, never NaN.
    let nan = Quat {
        x: f32::NAN,
        y: 0.0,
        z: 0.0,
        w: 0.0,
    };
    assert_eq!(unpack_quat(pack_quat(nan)), Quat::IDENTITY);

    let mut link = Link::new(1);
    // Far from the origin, and yaw outside one turn.
    let mut a = player(1, 9_500.37, -8_000.12);
    a.yaw = 7.5;
    a.velocity = Vec3::new(9_999.0, -9_999.0, 0.0);
    a.pitch = -89.9;
    link.step(raw(1, vec![a.clone()]));
    let got = link.dec.latest().unwrap().to_snapshot().players[0].clone();
    assert!(
        close(got.position, a.position, 0.0115),
        "{:?}",
        got.position
    );
    assert!(
        ((got.yaw - a.yaw + std::f32::consts::TAU).abs()) < 1e-3,
        "{}",
        got.yaw
    );
    assert_eq!((got.velocity.x, got.velocity.y), (327.67, -327.68));
    assert!((got.pitch - a.pitch).abs() < 0.001);
}

#[test]
fn own_vehicle_and_co_occupants_survive_distance_and_caps() {
    let mut link = Link::new(1);
    link.limits = StateLimits {
        player_radius: 50.0,
        max_players: 4,
        vehicle_radius: 50.0,
        max_vehicles: 2,
    };
    let mut players: Vec<PlayerState> = (1..=40)
        .map(|id| player(id, id as f32 * 0.1, 0.0))
        .collect();
    players[0].vehicle_id = 9;
    // The driver's reported position is far past the radius and past the range
    // of an i16 in 2 cm steps (655 m).
    players[39].vehicle_id = 9;
    players[39].position = Vec3::new(900.0, 0.0, 0.0);
    let mut state = raw(1, players);
    let mut own = car(9, 900.0, 0.0);
    own.occupants = vec![
        SeatOccupant {
            seat: 0,
            player: 40,
        },
        SeatOccupant { seat: 1, player: 1 },
    ];
    state.vehicles = vec![car(1, 0.0, 0.0), car(2, 1.0, 0.0), car(3, 2.0, 0.0), own];
    link.step(state);
    let snap = link.dec.latest().unwrap().to_snapshot();
    assert_eq!(
        snap.players.iter().map(|p| p.id).collect::<Vec<_>>(),
        vec![1, 2, 3, 40]
    );
    assert!((snap.players[3].position.x - 900.0).abs() < 0.011);
    assert_eq!(
        snap.vehicles.iter().map(|v| v.id).collect::<Vec<_>>(),
        vec![1, 9]
    );
}

#[test]
fn a_new_entity_is_complete_in_every_delta_until_a_confirmed_keyframe() {
    let mut link = Link::new(1);
    link.step(raw(1, vec![player(1, 0.0, 0.0)]));
    let both = |tick| raw(tick, vec![player(1, 0.0, 0.0), player(2, 4.0, 0.0)]);
    // The first delta that shows player 2 is lost.
    let (first, _lost) = link.encode(both(2));
    assert!(!first.keyframe);
    link.step(both(3));
    let snap = link.dec.latest().unwrap().to_snapshot();
    assert_eq!(snap.players[1].name, "Player 2");
    assert_eq!(snap.players[1].model, 0x13bb_5f76_1689_9f6d);
}

#[test]
fn lost_frames_and_lost_acks_never_stop_the_stream() {
    let mut link = Link::new(8);
    let state = |tick: u64| {
        let mut s = raw(
            tick,
            vec![player(8, tick as f32 * 0.1, 0.0), player(2, 4.0, 0.0)],
        );
        s.players[0].seq = tick as u32;
        s
    };
    link.step(state(1));
    let mut lost = 0;
    for tick in 2..600 {
        let (_, body) = link.encode(state(tick));
        // Every fifth frame is lost, and nine ACKs out of ten.
        if tick % 5 == 0 {
            lost += 1;
            continue;
        }
        let got = link.dec.receive(&body, tick * 50);
        assert!(got.applied, "tick {tick}: {got:?}");
        assert_eq!(got.nack, None, "tick {tick}");
        assert_eq!(
            link.dec.latest().unwrap().to_snapshot().players[1].seq,
            tick as u32
        );
        if let Some(number) = got.ack {
            if tick % 10 == 1 {
                link.enc.on_ack(number);
            }
        }
    }
    assert!(lost > 100);
    assert_eq!(
        link.enc.stats.keyframes, 1,
        "only the join needs a keyframe"
    );
}

#[test]
fn no_ack_at_all_still_never_drops_the_base_in_use() {
    let mut link = Link::new(8);
    let state = |tick: u64| raw(tick, vec![player(8, tick as f32, 0.0)]);
    let (_, key) = link.encode(state(1));
    let got = link.dec.receive(&key, 50);
    link.enc
        .on_ack(got.ack.expect("a keyframe is confirmed at once"));
    // 30 s without a single ACK: far past both history limits.
    for tick in 2..600 {
        let (encoded, body) = link.encode(state(tick));
        assert!(!encoded.keyframe);
        assert!(link.dec.receive(&body, tick * 50).applied, "tick {tick}");
    }
}

#[test]
fn a_lost_join_keyframe_is_asked_for_and_replaced() {
    let mut link = Link::new(1);
    let state = |tick| raw(tick, vec![player(1, 0.0, 0.0)]);
    let (key, _lost) = link.encode(state(1));
    assert!(key.keyframe);
    // The deltas against it keep coming. The first two may just have overtaken
    // it; then the client asks, well before the server's own retry.
    let nacks: Vec<bool> = (2..6)
        .map(|tick| {
            let (_, body) = link.encode(state(tick));
            let got = link.dec.receive(&body, tick * 50);
            assert!(!got.applied);
            got.nack.map(|wanted| assert_eq!(wanted, 1)).is_some()
        })
        .collect();
    let asked = nacks.iter().filter(|asked| **asked).count();
    assert!(!nacks[0] && !nacks[1] && asked >= 1, "{nacks:?}");
    link.enc.on_nack(1);
    assert!(link.step(state(6)).0.keyframe);
    assert!(!link.step(state(7)).0.keyframe);
    // NACKs that were delayed on the way name a finished base: ignored.
    (0..5).for_each(|_| link.enc.on_nack(1));
    assert!(!link.step(state(8)).0.keyframe);
}

#[test]
fn one_crossing_nack_does_not_overrule_an_ack_but_a_real_loss_does() {
    let mut link = Link::new(1);
    let state = |tick| raw(tick, vec![player(1, 0.0, 0.0)]);
    link.step(state(1));
    let base = link.enc.base_number().unwrap();
    link.enc.on_nack(base);
    assert!(
        !link.step(state(2)).0.keyframe,
        "a confirmed base survives one NACK"
    );
    // A client that really lost everything keeps asking until it is heard.
    link.dec = StateDecoder::default();
    let mut recovered = None;
    for tick in 3..40 {
        let (_, body) = link.encode(state(tick));
        if link.deliver(&body).applied {
            recovered = Some(tick);
            break;
        }
    }
    assert!(recovered.is_some_and(|tick| tick <= 14), "{recovered:?}");
}

#[test]
fn unanswered_keyframes_back_off() {
    let mut enc = StateEncoder::default();
    let frame = Arc::new(StateFrame::build(raw(1, vec![player(1, 0.0, 0.0)])));
    let mut keys = Vec::new();
    let mut out = Vec::new();
    for pass in 0..200u64 {
        let now = pass * 50;
        let sent = enc.encode(
            &frame,
            pass as u32,
            1,
            &StateLimits::default(),
            now,
            50,
            &mut Scratch::default(),
            &mut out,
        );
        if sent.expect("deltas keep flowing meanwhile").keyframe {
            keys.push(now);
        }
    }
    let gaps: Vec<u64> = keys.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps[..4], [250, 500, 1_000, 2_000], "{keys:?}");
}

#[test]
fn reordered_frames_do_not_roll_back_or_reset_the_base() {
    let mut link = Link::new(8);
    let state = |tick: u64| raw(tick, vec![player(8, tick as f32, 0.0)]);
    link.step(state(1));
    let (_, late) = link.encode(state(2));
    // The base moves on, so the client has dropped the one `late` needs.
    (3..30).for_each(|tick| {
        link.step(state(tick));
    });
    let before = link.dec.latest().unwrap().clone();
    let got = link.deliver(&late);
    assert!(!got.applied && got.nack.is_none());
    assert_eq!(*link.dec.latest().unwrap(), before);
    assert!(!link.step(state(30)).0.keyframe, "the base survived");
}

#[test]
fn a_new_player_costs_its_full_record_for_one_round_trip_only() {
    let mut link = Link::new(1);
    let state = |tick: u64, extra: bool| {
        let mut players = vec![player(1, 0.0, 0.0)];
        if extra {
            players.extend((2..30).map(|id| player(id, id as f32, 0.0)));
        }
        // Everyone reports on every pass, so nobody's age is the cost here.
        players
            .iter_mut()
            .for_each(|p| p.age_ms = (tick * 50) as u16);
        raw(tick, players)
    };
    (1..10).for_each(|tick| {
        link.step(state(tick, false));
    });
    let sizes: Vec<usize> = (10..22)
        .map(|tick| link.step(state(tick, true)).1)
        .collect();
    assert!(sizes[0] > 800, "{sizes:?}");
    // Confirmed with the first complete frame that held them.
    assert!(sizes[2..].iter().all(|size| *size < 60), "{sizes:?}");
}

#[test]
fn npcs_update_every_second_pass() {
    let mut link = Link::new(8);
    let state = |tick: u64| {
        let mut s = raw(tick, vec![player(8, 0.0, 0.0)]);
        s.npcs = vec![npc(1, NPC_KIND_PED, 2, tick as f32 * 0.1)];
        s
    };
    link.step(state(1));
    let sections: Vec<bool> = (2..12)
        .map(|tick| link.step(state(tick)).0.bytes.npcs > 0)
        .collect();
    assert_eq!(
        sections,
        [false, true, false, true, false, true, false, true, false, true]
    );
    // Between sections the batch keeps its own older time stamp, so the
    // adapter does not read a 50 ms old position as current.
    let (_, _) = link.step(state(12));
    let latest = link.dec.latest().unwrap();
    assert_eq!(latest.npc_time_ms + 50, latest.server_time_ms);
}

#[test]
fn seated_npcs_travel_only_with_their_vehicle() {
    let mut link = Link::new(1);
    let mut state = raw(1, vec![player(1, 0.0, 0.0)]);
    let mut rider = npc(10, NPC_KIND_PED, 2, 240.0);
    rider.vehicle = 11;
    let mut stray = npc(12, NPC_KIND_PED, 2, 10.0);
    stray.vehicle = 13;
    // 13 is out of interest range.
    state.npcs = vec![
        rider,
        npc(11, NPC_KIND_VEHICLE, 2, 240.0),
        stray,
        npc(13, NPC_KIND_VEHICLE, 2, 300.0),
    ];
    link.step(state);
    let batch = link.dec.latest().unwrap().to_npc_batch();
    assert_eq!(
        batch.npcs.iter().map(|n| n.id).collect::<Vec<_>>(),
        vec![10, 11]
    );
    // Both are past the 200 m budget radius.
    assert_eq!((batch.ped_density, batch.vehicle_density), (1.0, 1.0));
}

#[test]
fn an_oversized_view_shrinks_to_the_fragment_limit() {
    let mut link = Link::new(1);
    link.limits = StateLimits {
        player_radius: 1e6,
        max_players: 4_000,
        vehicle_radius: 1e6,
        max_vehicles: 4_000,
    };
    let players: Vec<PlayerState> = (1..=2_000u64)
        .map(|id| {
            let mut p = player(id, id as f32 * 3.0, (id % 7) as f32);
            p.name = Arc::from("x".repeat(24));
            p
        })
        .collect();
    let (_, len) = link.step(raw(1, players));
    assert!(len <= MAX_STATE_BYTES, "{len}");
    assert!(link.enc.stats.shrunk > 0);
    let seen = link.dec.latest().unwrap().players.len();
    assert!(seen >= 500, "{seen}");
    assert_eq!(link.dec.latest().unwrap().players[0].id, 1);
}

#[test]
fn a_player_missing_from_the_frame_gets_no_frame() {
    let mut enc = StateEncoder::default();
    let frame = Arc::new(StateFrame::build(raw(1, vec![player(1, 0.0, 0.0)])));
    let mut out = Vec::new();
    assert!(enc
        .encode(
            &frame,
            1,
            77,
            &StateLimits::default(),
            0,
            50,
            &mut Scratch::default(),
            &mut out
        )
        .is_none());
}

#[test]
fn feedback_round_trips() {
    for kind in [KIND_STATE_ACK, KIND_STATE_NACK] {
        assert_eq!(
            decode_feedback(&encode_feedback(kind, 0x1234_5678)),
            Some(0x1234_5678)
        );
    }
    assert_eq!(decode_feedback(&[KIND_STATE_ACK, 1, 2]), None);
}

#[test]
fn a_late_ack_never_moves_the_base_backwards() {
    // Join on a slow path: the first ACK takes longer than the retry, so a
    // second keyframe is out when it arrives.
    let mut link = Link::new(1);
    let state = |tick: u64| raw(tick, vec![player(1, tick as f32, 0.0)]);
    let mut late_ack = None;
    let mut second_key = false;
    for tick in 1..20 {
        let (encoded, body) = link.encode(state(tick));
        let got = link.dec.receive(&body, tick * 50);
        assert!(got.applied, "tick {tick}");
        if tick > 1 && encoded.keyframe {
            // Its ACK is lost. The client has already seen a delta against it
            // when the first ACK finally reaches the server.
            second_key = true;
            let (_, next) = link.encode(state(20));
            assert!(link.dec.receive(&next, 1_000).applied);
            break;
        }
        late_ack = late_ack.or(got.ack);
    }
    assert!(second_key);
    link.enc
        .on_ack(late_ack.expect("the join keyframe was confirmed"));
    let mut applied = 0;
    for tick in 21..60 {
        let (_, body) = link.encode(state(tick));
        let got = link.deliver(&body);
        applied += got.applied as u32;
    }
    assert_eq!(applied, 39, "the stream stopped");
}

#[test]
fn a_client_ahead_of_the_server_pulls_it_forward() {
    let mut link = Link::new(1);
    let state = |tick: u64| raw(tick, vec![player(1, tick as f32, 0.0)]);
    (1..13).for_each(|tick| {
        link.step(state(tick));
    });
    // Whatever the reason, the server is back on a base the client dropped.
    let mut old = StateEncoder::default();
    let mut out = Vec::new();
    let encode = |enc: &mut StateEncoder, number: u32, out: &mut Vec<u8>| {
        let frame = Arc::new(StateFrame::build(state(number as u64)));
        enc.encode(
            &frame,
            number,
            1,
            &StateLimits::default(),
            number as u64 * 50,
            50,
            &mut Scratch::default(),
            out,
        )
        .unwrap();
    };
    encode(&mut old, 1, &mut out);
    old.on_ack(1);
    encode(&mut old, 13, &mut out);
    let got = link.dec.receive(&out, 2_000);
    assert!(!got.applied && got.nack.is_none());
    assert!(got.ack.is_some(), "the client must say where it is");
}
