use super::*;

#[derive(Default)]
struct TestHost {
    logs: Vec<(String, Level, String)>,
    calls: Vec<(String, String, Vec<Value>)>,
    sent: Vec<(String, String, i64, Vec<Value>)>,
    commands: Vec<(String, String, bool)>,
}

impl TestHost {
    fn info(&self) -> Vec<String> {
        self.logs
            .iter()
            .filter(|(_, level, _)| *level == Level::Info)
            .map(|(resource, _, text)| format!("{resource}: {text}"))
            .collect()
    }
    fn errors(&self) -> Vec<String> {
        self.logs
            .iter()
            .filter(|(_, level, _)| *level == Level::Error)
            .map(|(resource, _, text)| format!("{resource}: {text}"))
            .collect()
    }
    fn has_info(&self, needle: &str) -> bool {
        self.info().iter().any(|line| line.contains(needle))
    }
}

impl Host for TestHost {
    fn log(&mut self, resource: &str, level: Level, message: &str) {
        self.logs.push((resource.to_string(), level, message.to_string()));
    }
    fn call(&mut self, resource: &str, function: &str, args: &[Value]) -> Result<Value, String> {
        self.calls.push((resource.to_string(), function.to_string(), args.to_vec()));
        match function {
            "getPlayers" => Ok(serde_json::json!([
                {"id": 1, "name": "Alpha", "admin": true},
                {"id": 2, "name": "Beta", "admin": false}
            ])),
            "getPlayerName" => Ok(Value::String(match args.first().and_then(Value::as_u64) {
                Some(1) => "Alpha".into(),
                Some(2) => "Beta".into(),
                _ => String::new(),
            })),
            "fail" => Err("host said no".into()),
            _ => Ok(Value::Null),
        }
    }
    fn send_net(&mut self, resource: &str, event: &str, target: i64, args: Vec<Value>) {
        self.sent.push((resource.to_string(), event.to_string(), target, args));
    }
    fn command_registered(&mut self, resource: &str, name: &str, restricted: bool) {
        self.commands.push((resource.to_string(), name.to_string(), restricted));
    }
}

fn server() -> Runtime {
    Runtime::new(Side::Server, &["getPlayers", "getPlayerName", "fail"], Duration::from_millis(250))
}

#[test]
fn lua_and_js_resources_start_and_see_each_others_events() {
    let mut host = TestHost::default();
    let mut rt = server();
    rt.start(
        &mut host,
        "luares",
        &[ScriptFile::new(
            "server.lua",
            r#"
            on("onResourceStart", function(name) print("lua saw start of " .. name) end)
            on("ping", function(a, b) print("lua ping " .. a .. " " .. tostring(b)) emit("pong", a + 1) end)
            "#,
        )],
    )
    .expect("lua start");
    rt.start(
        &mut host,
        "jsres",
        &[ScriptFile::new(
            "server.js",
            r#"
            on("onResourceStart", (name) => console.log("js saw start of " + name));
            on("pong", (n) => console.log("js pong " + n));
            "#,
        )],
    )
    .expect("js start");
    assert!(host.has_info("lua saw start of luares"), "{:?}", host.info());
    assert!(host.has_info("lua saw start of jsres"), "{:?}", host.info());
    assert!(host.has_info("js saw start of jsres"), "{:?}", host.info());
    assert!(rt.emit(&mut host, "ping", &[Value::from(41), Value::Bool(true)]));
    assert!(host.has_info("lua ping 41 true"), "{:?}", host.info());
    assert!(host.has_info("js pong 42"), "{:?}", host.info());
    assert!(host.errors().is_empty(), "{:?}", host.errors());
}

#[test]
fn a_handler_returning_false_cancels_a_host_event() {
    let mut host = TestHost::default();
    let mut rt = server();
    rt.start(
        &mut host,
        "filter",
        &[ScriptFile::new(
            "f.js",
            r#"on("chatMessage", (id, name, text) => text.indexOf("badword") < 0);"#,
        )],
    )
    .unwrap();
    rt.start(
        &mut host,
        "logger",
        &[ScriptFile::new("l.lua", r#"on("chatMessage", function(id, name, text) print(name .. ": " .. text) end)"#)],
    )
    .unwrap();
    let ok = rt.emit(&mut host, "chatMessage", &[Value::from(1), Value::from("Alpha"), Value::from("hello")]);
    assert!(ok);
    let blocked = rt.emit(&mut host, "chatMessage", &[Value::from(1), Value::from("Alpha"), Value::from("a badword")]);
    assert!(!blocked);
    assert!(host.has_info("Alpha: hello"));
    assert!(host.has_info("Alpha: a badword"), "every handler still runs");
}

#[test]
fn net_events_carry_the_source_and_emit_client_reaches_the_host() {
    let mut host = TestHost::default();
    let mut rt = server();
    rt.start(
        &mut host,
        "net",
        &[
            ScriptFile::new(
                "a.lua",
                r#"onNet("hello", function(source, text, n)
                    print("lua from " .. source .. ": " .. text .. " " .. n)
                    emitClient("welcome", source, "hi " .. getPlayerName(source), {n = n})
                end)"#,
            ),
            ScriptFile::new(
                "b.js",
                r#"onNet("hello", (source, text) => emitClient("everyone", -1, text.toUpperCase()));"#,
            ),
        ],
    )
    .unwrap();
    rt.net(&mut host, "hello", Some(2), vec![Value::from("yo"), Value::from(7)]);
    assert!(host.has_info("lua from 2: yo 7"), "{:?} {:?}", host.info(), host.errors());
    assert_eq!(host.sent.len(), 2, "{:?}", host.sent);
    assert_eq!(host.sent[0].1, "welcome");
    assert_eq!(host.sent[0].2, 2);
    assert_eq!(host.sent[0].3[0], Value::from("hi Beta"));
    assert_eq!(host.sent[0].3[1], serde_json::json!({"n": 7}));
    assert_eq!(host.sent[1], ("net".into(), "everyone".into(), -1, vec![Value::from("YO")]));
}

#[test]
fn client_scripts_use_emit_server() {
    let mut host = TestHost::default();
    let mut rt = Runtime::new(Side::Client, &["notify"], Duration::from_millis(50));
    rt.start(
        &mut host,
        "c",
        &[
            ScriptFile::new("c.lua", r#"onNet("welcome", function(text) notify(text) emitServer("thanks", 1, 2) end)"#),
            ScriptFile::new("c.js", r#"onNet("welcome", (text) => emitServer("thanks-js", text.length));"#),
        ],
    )
    .unwrap();
    rt.net(&mut host, "welcome", None, vec![Value::from("hi")]);
    assert_eq!(host.calls.iter().filter(|c| c.1 == "notify").count(), 1);
    assert_eq!(host.sent[0], ("c".into(), "thanks".into(), 0, vec![Value::from(1), Value::from(2)]));
    assert_eq!(host.sent[1], ("c".into(), "thanks-js".into(), 0, vec![Value::from(2)]));
    // A client script cannot call the server-only function.
    rt.start(&mut host, "bad", &[ScriptFile::new("x.lua", "emitClient('x', -1)")]).unwrap_err();
}

#[test]
fn commands_get_source_words_and_raw_text() {
    let mut host = TestHost::default();
    let mut rt = server();
    rt.start(
        &mut host,
        "cmds",
        &[
            ScriptFile::new(
                "c.lua",
                r#"registerCommand("heal", function(source, args, raw) print("heal " .. source .. " " .. args[1] .. " [" .. raw .. "]") end, true)"#,
            ),
            ScriptFile::new(
                "c.js",
                r#"registerCommand("dice", (source, args) => console.log("dice " + source + " " + args.length));"#,
            ),
        ],
    )
    .unwrap();
    assert_eq!(host.commands, vec![("cmds".into(), "heal".into(), true), ("cmds".into(), "dice".into(), false)]);
    assert!(rt.command("heal").unwrap().restricted);
    assert!(rt.run_command(&mut host, 3, "heal", "/heal 50"));
    assert!(rt.run_command(&mut host, 4, "dice", "/dice"));
    assert!(!rt.run_command(&mut host, 4, "nope", "/nope"));
    assert!(host.has_info("heal 3 50 [/heal 50]"), "{:?}", host.info());
    assert!(host.has_info("dice 4 0"), "{:?}", host.info());
    rt.stop(&mut host, "cmds");
    assert!(rt.command("heal").is_none());
}

#[test]
fn timers_fire_repeat_and_clear() {
    let mut host = TestHost::default();
    let mut rt = server();
    rt.start(
        &mut host,
        "t",
        &[
            ScriptFile::new(
                "t.lua",
                r#"
                count = 0
                setTimeout(function() print("lua once") end, 0)
                local id
                id = setInterval(function() count = count + 1; print("lua tick " .. count); if count == 3 then clearTimer(id) end end, 1)
                "#,
            ),
            ScriptFile::new("t.js", r#"let n = 0; const id = setInterval(() => { n++; if (n === 2) { clearInterval(id); console.log("js done"); } }, 1);"#),
        ],
    )
    .unwrap();
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(3));
        rt.tick(&mut host);
    }
    let info = host.info();
    assert_eq!(info.iter().filter(|l| l.contains("lua once")).count(), 1, "{info:?}");
    assert_eq!(info.iter().filter(|l| l.contains("lua tick")).count(), 3, "{info:?}");
    assert_eq!(info.iter().filter(|l| l.contains("js done")).count(), 1, "{info:?}");
}

#[test]
fn host_functions_return_json_to_both_languages() {
    let mut host = TestHost::default();
    let mut rt = server();
    rt.start(
        &mut host,
        "h",
        &[
            ScriptFile::new(
                "h.lua",
                r#"local players = getPlayers(); print("lua players " .. #players .. " " .. players[2].name .. " " .. tostring(players[1].admin))
                   local ok, err = pcall(fail); print("lua fail " .. tostring(ok) .. " " .. tostring(err):match("host said no"))"#,
            ),
            ScriptFile::new(
                "h.js",
                r#"const p = getPlayers(); console.log("js players " + p.length + " " + p[0].name);
                   try { fail(); } catch (e) { console.log("js fail " + String(e).includes("host said no")); }
                   console.log("js resource " + getResourceName());"#,
            ),
        ],
    )
    .unwrap();
    assert!(host.has_info("lua players 2 Beta true"), "{:?} {:?}", host.info(), host.errors());
    assert!(host.has_info("lua fail false host said no"), "{:?}", host.info());
    assert!(host.has_info("js players 2 Alpha"), "{:?}", host.info());
    assert!(host.has_info("js fail true"), "{:?}", host.info());
    assert!(host.has_info("js resource h"), "{:?}", host.info());
}

#[test]
fn errors_are_logged_and_other_handlers_still_run() {
    let mut host = TestHost::default();
    let mut rt = server();
    rt.start(
        &mut host,
        "e",
        &[
            ScriptFile::new("e.lua", r#"on("x", function() error("lua boom") end) on("x", function() print("lua after") end)"#),
            ScriptFile::new("e.js", r#"on("x", () => { throw new Error("js boom"); }); on("x", () => console.log("js after"));"#),
        ],
    )
    .unwrap();
    rt.emit(&mut host, "x", &[]);
    assert!(host.has_info("lua after"));
    assert!(host.has_info("js after"));
    let errors = host.errors().join("\n");
    assert!(errors.contains("lua boom"), "{errors}");
    assert!(errors.contains("js boom"), "{errors}");
    // A syntax error fails the start and names the file.
    let error = rt.start(&mut host, "broken", &[ScriptFile::new("bad.lua", "function (")]).unwrap_err();
    assert!(error.contains("bad.lua"), "{error}");
    let error = rt.start(&mut host, "broken2", &[ScriptFile::new("bad.js", "function (")]).unwrap_err();
    assert!(error.contains("bad.js"), "{error}");
    assert!(!rt.is_running("broken") && !rt.is_running("broken2"));
}

#[test]
fn endless_loops_are_stopped() {
    let mut host = TestHost::default();
    let mut rt = server();
    rt.start(
        &mut host,
        "loop",
        &[
            ScriptFile::new("l.lua", r#"on("spin", function() while true do end end) on("spin", function() print("lua still alive") end)"#),
            ScriptFile::new("l.js", r#"on("spin", () => { for (;;) {} }); on("after", () => console.log("js still alive"));"#),
        ],
    )
    .unwrap();
    let started = Instant::now();
    rt.emit(&mut host, "spin", &[]);
    assert!(started.elapsed() < Duration::from_secs(30));
    assert!(host.has_info("lua still alive"));
    let errors = host.errors().join("\n");
    assert!(errors.contains("time budget"), "{errors}");
    assert!(errors.to_lowercase().contains("loop"), "{errors}");
    // The JavaScript context still works for the next event.
    rt.emit(&mut host, "after", &[]);
    assert!(host.has_info("js still alive"));
}

#[test]
fn lua_has_no_files_or_processes() {
    let mut host = TestHost::default();
    let mut rt = server();
    rt.start(
        &mut host,
        "sandbox",
        &[ScriptFile::new(
            "s.lua",
            r#"print("io " .. tostring(io) .. " os " .. tostring(os) .. " require " .. tostring(require) .. " dofile " .. tostring(dofile) .. " package " .. tostring(package))"#,
        )],
    )
    .unwrap();
    assert!(host.has_info("io nil os nil require nil dofile nil package nil"), "{:?}", host.info());
}

#[test]
fn stopping_a_resource_runs_its_stop_handler_and_drops_it() {
    let mut host = TestHost::default();
    let mut rt = server();
    rt.start(
        &mut host,
        "s",
        &[ScriptFile::new("s.js", r#"on("onResourceStop", (n) => console.log("stopping " + n)); on("y", () => console.log("y"));"#)],
    )
    .unwrap();
    assert!(rt.stop(&mut host, "s"));
    assert!(host.has_info("stopping s"));
    rt.emit(&mut host, "y", &[]);
    assert!(!host.has_info("s: y"));
    assert!(!rt.stop(&mut host, "s"));
}

#[test]
fn oversized_arguments_are_refused() {
    let mut host = TestHost::default();
    let mut rt = server();
    rt.start(
        &mut host,
        "big",
        &[ScriptFile::new(
            "b.lua",
            r#"local ok, err = pcall(emitClient, "x", -1, string.rep("a", 20000)) print("big " .. tostring(ok))"#,
        )],
    )
    .unwrap();
    assert!(host.has_info("big false"), "{:?}", host.info());
    assert!(host.sent.is_empty());
}
