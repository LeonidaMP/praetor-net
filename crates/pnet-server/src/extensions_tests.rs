use super::*;
use crate::protocol::FLAG_ON_FOOT;

#[derive(Default)]
struct FakeWorld {
    players: Vec<WorldPlayer>,
    kicked: Vec<(u64, String)>,
    /// How often somebody asked for a copy of everybody.
    copies: std::cell::Cell<usize>,
}

impl FakeWorld {
    fn with(players: &[(u64, &str, bool, f32)]) -> Self {
        Self {
            players: players
                .iter()
                .map(|(id, name, admin, x)| WorldPlayer {
                    id: *id,
                    name: name.to_string(),
                    admin: *admin,
                    position: Vec3::new(*x, 0.0, 0.0),
                    health: 200.0,
                    flags: FLAG_ON_FOOT,
                })
                .collect(),
            ..Default::default()
        }
    }

    fn add(&mut self, id: u64, name: &str, x: f32) {
        self.players.extend(Self::with(&[(id, name, false, x)]).players);
    }
}

/// Ticks until the scripts' answer is out, the way a server does.
fn tick_until(ext: &mut Extensions, world: &mut FakeWorld, done: impl Fn(&[Out]) -> bool) -> Vec<Out> {
    let mut outs = Vec::new();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        outs.extend(ext.tick(world));
        if done(&outs) {
            return outs;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("the scripts' answer did not come: {outs:?}");
}

fn script_events(outs: &[Out]) -> Vec<(u64, String, String)> {
    outs.iter()
        .filter_map(|o| match o {
            Out::To(id, ServerMessage::ScriptEvent { name, payload }) => Some((*id, name.clone(), payload.clone())),
            _ => None,
        })
        .collect()
}

impl World for FakeWorld {
    fn players(&self) -> Vec<WorldPlayer> {
        self.copies.set(self.copies.get() + 1);
        self.players.clone()
    }
    fn player(&self, id: u64) -> Option<WorldPlayer> {
        self.players.iter().find(|p| p.id == id).cloned()
    }
    fn kick(&mut self, player: u64, reason: &str) {
        self.kicked.push((player, reason.to_string()));
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("lmp-ext-{tag}-{}-{:?}", std::process::id(), std::thread::current().id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn look(items: &[u32], revision: u32) -> Appearance {
    Appearance {
        model: 0x13bb_5f76_1689_9f6d,
        gender: 1,
        items: items.to_vec(),
        revision,
    }
}

fn chat_texts(out: &[Out]) -> Vec<(Option<u64>, String)> {
    out.iter()
        .filter_map(|o| match o {
            Out::To(id, ServerMessage::Event(WorldEvent::Chat { text, .. })) => Some((Some(*id), text.clone())),
            Out::All(ServerMessage::Event(WorldEvent::Chat { text, .. })) => Some((None, text.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn appearance_is_relayed_stored_and_sent_to_late_joiners() {
    let dir = temp_dir("look");
    let store = dir.join("appearances.json");
    let config = ExtConfig {
        appearance_store: Some(store.clone()),
        ..Default::default()
    };
    let mut world = FakeWorld::with(&[(1, "Alpha", false, 0.0), (2, "Beta", false, 1.0)]);
    let mut ext = Extensions::new(config.clone());
    ext.on_join(&mut world, 1, "Alpha");
    let (handled, out) = ext.on_message(&mut world, 1, &ClientMessage::SetAppearance(look(&[10, 20, 20, 30], 1)));
    assert!(handled);
    match &out[..] {
        [Out::Others(1, ServerMessage::Appearance { player_id: 1, appearance })] => {
            assert_eq!(appearance.items, vec![10, 20, 30], "duplicates next to each other are dropped");
        }
        other => panic!("{other:?}"),
    }
    // A late joiner gets Alpha's look.
    let out = ext.on_join(&mut world, 2, "Beta");
    assert!(out.iter().any(|o| matches!(o, Out::To(2, ServerMessage::Appearance { player_id: 1, .. }))));
    ext.save_now(&mut world);
    assert!(store.is_file());

    // After a server restart Alpha's stored look reaches the others when Alpha joins.
    let mut ext = Extensions::new(config);
    let out = ext.on_join(&mut world, 7, "alpha");
    match &out[..] {
        [Out::Others(7, ServerMessage::Appearance { player_id: 7, appearance })] => assert_eq!(appearance.items, vec![10, 20, 30]),
        other => panic!("{other:?}"),
    }
}

#[test]
fn bad_or_spammed_appearances_are_refused() {
    let mut world = FakeWorld::with(&[(1, "Alpha", false, 0.0)]);
    let mut ext = Extensions::new(ExtConfig::default());
    ext.on_join(&mut world, 1, "Alpha");
    let too_many: Vec<u32> = (0..=MAX_APPEARANCE_ITEMS as u32).collect();
    assert!(ext.on_message(&mut world, 1, &ClientMessage::SetAppearance(look(&too_many, 1))).1.is_empty());
    let mut no_model = look(&[1], 1);
    no_model.model = 0;
    assert!(ext.on_message(&mut world, 1, &ClientMessage::SetAppearance(no_model)).1.is_empty());
    let mut accepted = 0;
    for revision in 0..10 {
        if !ext.on_message(&mut world, 1, &ClientMessage::SetAppearance(look(&[1], revision))).1.is_empty() {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 4, "four quick changes, then the limit");
    assert_eq!(ext.stats.appearances_rejected, 2 + 6);
}

fn hit(target: u64, amount: f32, melee: bool, from_x: f32, at_x: f32) -> ClientMessage {
    ClientMessage::Damage(DamageReport {
        target,
        weapon: 0x1b06_d571,
        amount,
        bone: 31086,
        melee,
        from: Vec3::new(from_x, 0.0, 0.0),
        at: Vec3::new(at_x, 0.0, 0.0),
    })
}

fn accepted(out: &[Out]) -> Option<bool> {
    out.iter().find_map(|o| match o {
        Out::To(_, ServerMessage::DamageResult { accepted, .. }) => Some(*accepted),
        _ => None,
    })
}

#[test]
fn hits_in_range_reach_the_victim_and_bad_hits_do_not() {
    let mut world = FakeWorld::with(&[(1, "Alpha", false, 0.0), (2, "Beta", false, 4.0), (3, "Far", false, 900.0)]);
    let mut ext = Extensions::new(ExtConfig::default());
    let (_, out) = ext.on_message(&mut world, 1, &hit(2, 30.0, false, 0.0, 4.0));
    assert!(out.iter().any(|o| matches!(o, Out::To(2, ServerMessage::Damaged { attacker: 1, amount, .. }) if *amount == 30.0)));
    assert_eq!(accepted(&out), Some(true));
    // Melee works within a few metres.
    let (_, out) = ext.on_message(&mut world, 1, &hit(2, 10.0, true, 0.0, 4.0));
    assert_eq!(accepted(&out), Some(true));
    // Out of range, self damage, absurd amounts and made-up positions are refused.
    assert_eq!(accepted(&ext.on_message(&mut world, 1, &hit(3, 10.0, false, 0.0, 900.0)).1), Some(false));
    assert_eq!(accepted(&ext.on_message(&mut world, 1, &hit(1, 10.0, false, 0.0, 0.0)).1), Some(false));
    assert_eq!(accepted(&ext.on_message(&mut world, 1, &hit(2, 5000.0, false, 0.0, 4.0)).1), Some(false));
    assert_eq!(accepted(&ext.on_message(&mut world, 1, &hit(2, 10.0, false, 400.0, 4.0)).1), Some(false));
    // A dead victim takes no more hits.
    world.players[1].flags |= FLAG_DEAD;
    assert_eq!(accepted(&ext.on_message(&mut world, 1, &hit(2, 10.0, false, 0.0, 4.0)).1), Some(false));
    world.players[1].flags &= !FLAG_DEAD;
    // Melee is rate limited.
    let mut melee_ok = 0;
    for _ in 0..10 {
        if accepted(&ext.on_message(&mut world, 1, &hit(2, 5.0, true, 0.0, 4.0)).1) == Some(true) {
            melee_ok += 1;
        }
    }
    assert!(melee_ok <= 3, "{melee_ok}");
    assert!(ext.stats.hits_rejected >= 5);
}

#[test]
fn pvp_off_refuses_every_hit() {
    let mut world = FakeWorld::with(&[(1, "Alpha", false, 0.0), (2, "Beta", false, 4.0)]);
    let mut ext = Extensions::new(ExtConfig {
        pvp: false,
        ..Default::default()
    });
    assert_eq!(accepted(&ext.on_message(&mut world, 1, &hit(2, 30.0, false, 0.0, 4.0)).1), Some(false));
}

fn write_resource(dir: &Path, name: &str, files: &[(&str, &str)], manifest: &str) {
    let root = dir.join(name);
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("resource.json"), manifest).unwrap();
    for (path, text) in files {
        fs::write(root.join(path), text).unwrap();
    }
}

#[test]
fn resources_run_commands_filter_chat_talk_to_clients_and_ship_client_scripts() {
    let dir = temp_dir("res");
    let resources = dir.join("resources");
    let big_client = format!("-- {}\nprint('client lua')\n", "x".repeat(2000));
    write_resource(
        &resources,
        "demo",
        &[
            (
                "server.lua",
                r#"
                registerCommand("hello", function(source, args, raw)
                    sendChat(source, "hello " .. getPlayerName(source) .. " " .. (args[1] or ""))
                end)
                registerCommand("secret", function(source) sendChat(-1, "secret ran") end, true)
                onNet("ping", function(source, n) emitClient("pong", source, n + 1) end)
                on("playerJoined", function(id, name) kvpSet("last", name) end)
                "#,
            ),
            ("server.js", r#"on("chatMessage", (id, name, text) => !text.includes("spam"));"#),
            ("client.lua", big_client.as_str()),
            ("client.js", "onNet('pong', (n) => emitServer('done', n));"),
        ],
        r#"{"description": "test", "server_scripts": ["server.lua", "server.js"], "client_scripts": ["client.lua", "client.js"]}"#,
    );
    write_resource(&resources, "_disabled", &[("a.lua", "error('should not run')")], r#"{"server_scripts": ["a.lua"]}"#);
    write_resource(&resources, "broken", &[], r#"{"server_scripts": ["../escape.lua"]}"#);
    let config = ExtConfig {
        resources_dir: Some(resources.clone()),
        resource_data_dir: Some(dir.join("data")),
        ..Default::default()
    };
    let mut world = FakeWorld::with(&[(1, "Alpha", true, 0.0), (2, "Beta", false, 3.0)]);
    let mut ext = Extensions::new(config);
    ext.start_resources(&mut world);
    assert_eq!(ext.resource_names(), vec!["demo".to_string()]);

    // The joining player gets the client scripts in order, and they add up.
    let out = ext.on_join(&mut world, 2, "Beta");
    let mut files: Vec<(String, u32)> = Vec::new();
    let mut hash = 0;
    let mut bodies: BTreeMap<u16, Vec<u8>> = BTreeMap::new();
    for o in &out {
        match o {
            Out::To(2, ServerMessage::ResourceStart { name, files: f, hash: h }) => {
                assert_eq!(name, "demo");
                files = f.clone();
                hash = *h;
            }
            Out::To(2, ServerMessage::ResourceChunk { file, offset, data, .. }) => {
                let body = bodies.entry(*file).or_default();
                assert_eq!(*offset as usize, body.len());
                assert!(data.len() <= RESOURCE_CHUNK_BYTES);
                body.extend_from_slice(data);
            }
            _ => {}
        }
    }
    assert_eq!(files.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(), vec!["client.lua", "client.js"]);
    assert_eq!(bodies[&0], big_client.as_bytes());
    assert_eq!(fnv1a64(&[&bodies[&0], &bodies[&1]]), hash);
    assert!(out.iter().filter(|o| matches!(o, Out::To(2, ServerMessage::ResourceChunk { .. }))).count() >= 4);

    // A script command answers in chat; an unknown one goes on as chat.
    let (handled, out) = ext.on_message(&mut world, 2, &ClientMessage::Event(ClientEvent::Chat { text: "/hello there".into() }));
    assert!(handled);
    assert_eq!(chat_texts(&out), vec![(Some(2), "hello Beta there".into())]);
    let (handled, _) = ext.on_message(&mut world, 2, &ClientMessage::Event(ClientEvent::Chat { text: "/unknown".into() }));
    assert!(!handled);
    // A restricted command is for admins only.
    let (_, out) = ext.on_message(&mut world, 2, &ClientMessage::Event(ClientEvent::Chat { text: "/secret".into() }));
    assert_eq!(chat_texts(&out), vec![(Some(2), "/secret is for server admins".into())]);
    let (_, out) = ext.on_message(&mut world, 1, &ClientMessage::Event(ClientEvent::Chat { text: "/secret".into() }));
    assert_eq!(chat_texts(&out), vec![(None, "secret ran".into())]);

    // The JavaScript chat filter holds back spam; normal chat goes to the core.
    assert!(ext.on_message(&mut world, 2, &ClientMessage::Event(ClientEvent::Chat { text: "buy spam now".into() })).0);
    assert!(!ext.on_message(&mut world, 2, &ClientMessage::Event(ClientEvent::Chat { text: "hi all".into() })).0);

    // A client net event reaches the server script, which answers that client.
    let (handled, out) = ext.on_message(
        &mut world,
        2,
        &ClientMessage::ScriptEvent {
            name: "ping".into(),
            payload: "[41]".into(),
        },
    );
    assert!(handled);
    assert!(out.is_empty(), "the server does not wait for the scripts here");
    let out = tick_until(&mut ext, &mut world, |outs| !outs.is_empty());
    assert_eq!(script_events(&out), vec![(2, "pong".into(), "[42]".into())]);
    // Bad payloads are refused.
    let (_, out) = ext.on_message(&mut world, 2, &ClientMessage::ScriptEvent { name: "ping".into(), payload: "not json".into() });
    assert!(out.is_empty());
    assert_eq!(ext.stats.script_events_rejected, 1);

    // Admins can restart a resource; players cannot.
    let (_, out) = ext.on_message(&mut world, 2, &ClientMessage::Event(ClientEvent::Chat { text: "/restart demo".into() }));
    assert_eq!(chat_texts(&out), vec![(Some(2), "/restart is for server admins".into())]);
    let (_, out) = ext.on_message(&mut world, 1, &ClientMessage::Event(ClientEvent::Chat { text: "/restart demo".into() }));
    assert!(out.iter().any(|o| matches!(o, Out::All(ServerMessage::ResourceStop { name }) if name == "demo")));
    assert!(out.iter().any(|o| matches!(o, Out::All(ServerMessage::ResourceStart { name, .. }) if name == "demo")));
    assert!(chat_texts(&out).contains(&(Some(1), "started demo".into())));

    // Script data survives a save.
    ext.save_now(&mut world);
    let saved = fs::read_to_string(dir.join("data").join("demo.json")).unwrap();
    assert!(saved.contains("Beta"), "{saved}");
}

#[test]
fn script_kick_and_player_damage_veto() {
    let dir = temp_dir("veto");
    let resources = dir.join("resources");
    write_resource(
        &resources,
        "rules",
        &[(
            "rules.lua",
            r#"
            on("playerDamage", function(attacker, victim, amount, weapon, melee) return not melee end)
            registerCommand("boot", function(source, args) kickPlayer(tonumber(args[1]), "booted") end, true)
            "#,
        )],
        r#"{"server_scripts": ["rules.lua"]}"#,
    );
    let mut world = FakeWorld::with(&[(1, "Alpha", true, 0.0), (2, "Beta", false, 2.0)]);
    let mut ext = Extensions::new(ExtConfig {
        resources_dir: Some(resources),
        ..Default::default()
    });
    ext.start_resources(&mut world);
    assert_eq!(accepted(&ext.on_message(&mut world, 1, &hit(2, 10.0, true, 0.0, 2.0)).1), Some(false));
    assert_eq!(accepted(&ext.on_message(&mut world, 1, &hit(2, 10.0, false, 0.0, 2.0)).1), Some(true));
    ext.on_message(&mut world, 1, &ClientMessage::Event(ClientEvent::Chat { text: "/boot 2".into() }));
    assert_eq!(world.kicked, vec![(2, "booted".to_string())]);
}

fn scripted(tag: &str, lua: &str, world: &mut FakeWorld) -> Extensions {
    let resources = temp_dir(tag).join("resources");
    write_resource(&resources, "test", &[("server.lua", lua)], r#"{"server_scripts": ["server.lua"]}"#);
    let mut ext = Extensions::new(ExtConfig {
        resources_dir: Some(resources),
        ..Default::default()
    });
    ext.start_resources(world);
    assert_eq!(ext.resource_names(), vec!["test".to_string()]);
    ext
}

/// A rush of joins used to stop the server: each one copied every player and
/// waited for the scripts. 8,000 at once took 7.8 s.
#[test]
fn joins_and_leaves_do_not_wait_for_slow_scripts() {
    let mut world = FakeWorld::default();
    let mut ext = scripted(
        "rush",
        r#"
        local heard = 0
        on("playerJoined", function(id, name)
            heard = heard + 1
            local x = 0
            for i = 1, 200000 do x = x + i % 7 end
            emitClient("joined", id, heard, getPlayerName(id) == name)
        end)
        on("playerDropped", function(id, name) emitClient("left", id, name, getPlayerName(id) == nil) end)
        "#,
        &mut world,
    );
    let before = world.copies.get();
    let start = Instant::now();
    for id in 1..=200 {
        world.add(id, &format!("p{id}"), id as f32);
        ext.on_join(&mut world, id, &format!("p{id}"));
    }
    world.players.retain(|p| p.id != 7);
    ext.on_leave(&mut world, 7);
    let took = start.elapsed();
    assert_eq!(world.copies.get(), before, "a join must not copy every player");

    let outs = tick_until(&mut ext, &mut world, |outs| outs.len() == 201);
    assert!(took * 4 < start.elapsed(), "200 joins waited {took:?} for the scripts");
    let events = script_events(&outs);
    for (index, (id, name, payload)) in events.iter().take(200).enumerate() {
        assert_eq!((*id, name.as_str()), (index as u64 + 1, "joined"));
        assert_eq!(*payload, format!("[{},true]", index + 1), "in order, and the scripts know the player");
    }
    assert_eq!(events[200], (7, "left".into(), r#"["p7",true]"#.into()));
}

/// Scripts that run while the server goes on still read real positions, and
/// many of them share one copy of the world.
#[test]
fn posted_scripts_read_live_positions_from_few_copies() {
    let mut world = FakeWorld::default();
    let mut ext = scripted(
        "where",
        r#"
        onNet("where", function(id)
            local p = getPlayerPosition(id)
            emitClient("at", id, p.x, getPlayerHealth(id), isPlayerAdmin(id))
        end)
        "#,
        &mut world,
    );
    for id in 1..=50 {
        world.add(id, &format!("p{id}"), 0.0);
        ext.on_join(&mut world, id, &format!("p{id}"));
    }
    // Everybody moves after the join; the scripts must not see the old place.
    for player in &mut world.players {
        player.position.x = player.id as f32 * 10.0;
        player.admin = player.id == 3;
    }
    let before = world.copies.get();
    for id in 1..=50 {
        let ask = ClientMessage::ScriptEvent {
            name: "where".into(),
            payload: "[]".into(),
        };
        assert!(ext.on_message(&mut world, id, &ask).0);
    }
    let outs = tick_until(&mut ext, &mut world, |outs| outs.len() == 50);
    for (id, name, payload) in script_events(&outs) {
        let place: Vec<Value> = serde_json::from_str(&payload).unwrap();
        assert_eq!(name, "at");
        assert_eq!(place[0].as_f64(), Some(id as f64 * 10.0));
        assert_eq!(place[1].as_f64(), Some(200.0));
        assert_eq!(place[2].as_bool(), Some(id == 3));
    }
    assert!(world.copies.get() - before <= 10, "{} copies for 50 scripts", world.copies.get() - before);
}

/// A command waits for its script, so it reads the world as it is now.
#[test]
fn commands_see_the_world_as_it_is_and_earlier_answers_come_first() {
    let mut world = FakeWorld::with(&[(1, "Alpha", false, 5.0)]);
    let mut ext = scripted(
        "now",
        r#"
        on("playerJoined", function(id) sendChat(id, "welcome") end)
        registerCommand("at", function(id) sendChat(id, "at " .. getPlayerPosition(id).x .. " " .. tostring(isPlayerAdmin(id))) end)
        "#,
        &mut world,
    );
    ext.on_join(&mut world, 1, "Alpha");
    let ask = |ext: &mut Extensions, world: &mut FakeWorld| {
        let chat = ClientMessage::Event(ClientEvent::Chat { text: "/at".into() });
        chat_texts(&ext.on_message(world, 1, &chat).1)
    };
    assert_eq!(
        ask(&mut ext, &mut world),
        vec![(Some(1), "welcome".into()), (Some(1), "at 5.0 false".into())]
    );
    world.players[0].position.x = 6.5;
    world.players[0].admin = true;
    assert_eq!(ask(&mut ext, &mut world), vec![(Some(1), "at 6.5 true".into())]);
}
