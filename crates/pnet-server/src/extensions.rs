//! Protocol 9 features of the reference game server: every player's full appearance, player
//! versus player damage checked by the server, and Lua/JavaScript resources.
//!
//! Each server keeps its own `Core`; this module only needs the small `World`
//! view of it and returns the messages to send as `Out`. Everything it does is
//! logged with the `ext` target so a session can be followed from the log.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use pnet_script::{CommandInfo, Host, Level, Runtime, ScriptFile, Side, Value};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::protocol::{
    fnv1a64, Appearance, ClientEvent, ClientMessage, DamageReport, ServerMessage, Vec3, WorldEvent,
    FLAG_DEAD, MAX_APPEARANCE_ITEMS, MAX_CLIENT_SCRIPT_BYTES, MAX_RESOURCE_NAME, MAX_SCRIPT_EVENT_NAME,
    MAX_SCRIPT_PAYLOAD, RESOURCE_CHUNK_BYTES,
};

/// What the extensions see of one player in the server's core.
#[derive(Clone, Debug)]
pub struct WorldPlayer {
    pub id: u64,
    pub name: String,
    pub admin: bool,
    pub position: Vec3,
    pub health: f32,
    pub flags: u32,
}

/// The server core, as the extensions use it.
pub trait World {
    /// A copy of everybody. It costs a millisecond on a full server, so use
    /// `player` for one of them.
    fn players(&self) -> Vec<WorldPlayer>;
    fn player(&self, id: u64) -> Option<WorldPlayer>;
    fn kick(&mut self, player: u64, reason: &str);
}

/// A message the server should send.
#[derive(Clone, Debug)]
pub enum Out {
    To(u64, ServerMessage),
    All(ServerMessage),
    /// Everyone except this player.
    Others(u64, ServerMessage),
}

#[derive(Clone, Debug)]
pub struct ExtConfig {
    /// JSON file with every character's appearance (by character name).
    pub appearance_store: Option<PathBuf>,
    /// Folder of resources (one sub-folder each, with `resource.json`).
    pub resources_dir: Option<PathBuf>,
    /// Folder for the resources' saved key/value data.
    pub resource_data_dir: Option<PathBuf>,
    /// Player versus player damage on or off.
    pub pvp: bool,
}

impl Default for ExtConfig {
    fn default() -> Self {
        Self {
            appearance_store: None,
            resources_dir: None,
            resource_data_dir: None,
            pvp: true,
        }
    }
}

/// `resource.json`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ResourceManifest {
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub server_scripts: Vec<String>,
    #[serde(default)]
    pub client_scripts: Vec<String>,
}

#[derive(Clone, Debug)]
struct LoadedResource {
    name: String,
    server: Vec<ScriptFile>,
    client: Vec<ScriptFile>,
}

/// Server-side damage rules.
const MAX_HIT_AMOUNT: f32 = 200.0;
const MELEE_RANGE: f32 = 6.0;
const WEAPON_RANGE: f32 = 350.0;
/// How far the reported attacker/victim positions may be from what the server
/// last heard (latency, interpolation).
const POSITION_SLACK: f32 = 12.0;
const HIT_BUCKET: f32 = 20.0;
const HIT_REFILL_PER_SEC: f32 = 15.0;
const MELEE_BUCKET: f32 = 3.0;
const MELEE_REFILL_PER_SEC: f32 = 2.5;
const APPEARANCE_BUCKET: f32 = 4.0;
const APPEARANCE_REFILL_PER_SEC: f32 = 0.4;
const SCRIPT_EVENT_BUCKET: f32 = 60.0;
const SCRIPT_EVENT_REFILL_PER_SEC: f32 = 40.0;
const SAVE_EVERY: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f32,
    at: Instant,
}

impl Bucket {
    fn new(capacity: f32) -> Self {
        Self {
            tokens: capacity,
            at: Instant::now(),
        }
    }

    fn take(&mut self, capacity: f32, refill_per_sec: f32) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.at).as_secs_f32();
        self.at = now;
        self.tokens = (self.tokens + elapsed * refill_per_sec).min(capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Default)]
struct Limits {
    hits: HashMap<u64, Bucket>,
    melee: HashMap<u64, Bucket>,
    appearance: HashMap<u64, Bucket>,
    script: HashMap<u64, Bucket>,
}

impl Limits {
    fn allow(map: &mut HashMap<u64, Bucket>, player: u64, capacity: f32, refill: f32) -> bool {
        map.entry(player).or_insert_with(|| Bucket::new(capacity)).take(capacity, refill)
    }

    fn forget(&mut self, player: u64) {
        self.hits.remove(&player);
        self.melee.remove(&player);
        self.appearance.remove(&player);
        self.script.remove(&player);
    }
}

#[derive(Default)]
struct KeyValues {
    dir: Option<PathBuf>,
    data: BTreeMap<String, BTreeMap<String, Value>>,
    loaded: std::collections::BTreeSet<String>,
    dirty: std::collections::BTreeSet<String>,
    last_save: Option<Instant>,
}

impl KeyValues {
    fn save_if_due(&mut self) {
        if self.dirty.is_empty() {
            return;
        }
        if self.last_save.map(|at| at.elapsed() >= SAVE_EVERY).unwrap_or(true) {
            self.save();
        }
    }

    fn file(&self, resource: &str) -> Option<PathBuf> {
        self.dir.as_ref().map(|dir| dir.join(format!("{resource}.json")))
    }

    fn load(&mut self, resource: &str) {
        if !self.loaded.insert(resource.to_string()) {
            return;
        }
        let Some(path) = self.file(resource) else {
            return;
        };
        if let Ok(text) = fs::read_to_string(&path) {
            match serde_json::from_str::<BTreeMap<String, Value>>(&text) {
                Ok(map) => {
                    self.data.insert(resource.to_string(), map);
                }
                Err(error) => warn!(target: "ext", "{}: {error}; starting empty", path.display()),
            }
        }
    }

    fn get(&mut self, resource: &str, key: &str) -> Value {
        self.load(resource);
        self.data
            .get(resource)
            .and_then(|map| map.get(key))
            .cloned()
            .unwrap_or(Value::Null)
    }

    fn set(&mut self, resource: &str, key: &str, value: Value) {
        self.load(resource);
        let map = self.data.entry(resource.to_string()).or_default();
        if value.is_null() {
            map.remove(key);
        } else {
            map.insert(key.to_string(), value);
        }
        self.dirty.insert(resource.to_string());
    }

    fn save(&mut self) {
        self.last_save = Some(Instant::now());
        for resource in std::mem::take(&mut self.dirty) {
            let Some(path) = self.file(&resource) else {
                continue;
            };
            if let Some(dir) = path.parent() {
                let _ = fs::create_dir_all(dir);
            }
            let map = self.data.get(&resource).cloned().unwrap_or_default();
            let text = serde_json::to_string_pretty(&map).unwrap_or_else(|_| "{}".into());
            let temp = path.with_extension("json.tmp");
            if let Err(error) = fs::write(&temp, text).and_then(|_| fs::rename(&temp, &path)) {
                warn!(target: "ext", "{}: {error}", path.display());
            }
        }
    }
}

/// How old positions may be for a script that runs while the server goes on.
const WORLD_FRESH: Duration = Duration::from_millis(50);
/// How long a script waits for the server to answer a question about the world.
const WORLD_ANSWER_WAIT: Duration = Duration::from_secs(2);
/// How long the server waits for the scripts where it needs their answer.
const SCRIPT_ANSWER_WAIT: Duration = Duration::from_secs(10);
/// Client events are refused while this many jobs wait for the script thread.
const MAX_SCRIPT_BACKLOG: usize = 10_000;

/// The host the server's scripts run against, on the script thread. Names come
/// from the roster, which the server keeps up to date; positions, health and
/// admin rights are asked from the server when a script wants them.
struct ServerHost<'a> {
    roster: &'a mut BTreeMap<u64, WorldPlayer>,
    roster_at: &'a mut Option<Instant>,
    link: &'a WorldLink,
    /// The server waits for this job, so it answers at once and exactly.
    awaited: bool,
    commands_changed: bool,
    out: &'a mut Vec<Out>,
    kicks: &'a mut Vec<(u64, String)>,
    kvp: &'a mut KeyValues,
    appearances: &'a HashMap<u64, Appearance>,
}

/// A request to the script thread.
enum Request {
    Start(String, Vec<ScriptFile>),
    Stop(String),
    StopAll,
    Emit(String, Vec<Value>),
    Net(String, Option<u64>, Vec<Value>),
    Command(u64, String, String),
    Tick,
    SaveData,
}

/// What the server sends to the script thread. One queue, so a script hears
/// about a player only after the roster has them.
enum ToScripts {
    Job { id: u64, awaited: bool, request: Request },
    /// Everybody and their appearances, before a resource starts.
    World(Vec<WorldPlayer>, HashMap<u64, Appearance>),
    Joined(WorldPlayer),
    Left(u64),
    Look(u64, Appearance),
}

/// What the script thread sends back.
enum FromScripts {
    /// A script wants positions, health or admin rights.
    AskPlayer(u64),
    AskPlayers,
    Done(u64, Reply),
}

/// The server's answer to `AskPlayer` and `AskPlayers`.
enum Seen {
    One(u64, Option<WorldPlayer>),
    All(Vec<WorldPlayer>),
}

/// The script thread's end of the questions about the world.
struct WorldLink {
    ask: mpsc::Sender<FromScripts>,
    seen: mpsc::Receiver<Seen>,
}

#[derive(Default)]
struct Reply {
    started: Option<Result<(), String>>,
    keep: bool,
    ran: bool,
    outs: Vec<Out>,
    kicks: Vec<(u64, String)>,
    /// Sent when they may have changed.
    commands: Option<BTreeMap<String, CommandInfo>>,
    resources: Option<Vec<String>>,
}

/// Lua states and JavaScript contexts cannot move between threads, and the
/// servers call the game rules from several threads. So the scripts live on
/// one thread of their own.
///
/// The server waits for that thread only where it needs the scripts' decision:
/// chat, commands, damage, and starting or stopping a resource. Joins, leaves,
/// client events and ticks are posted, and what the scripts want sent goes out
/// with a later `collect`. Waiting for each of those, with a copy of every
/// player, stopped a server for 7.8 s when 8,000 players joined at once.
struct Scripts {
    tx: Option<mpsc::Sender<ToScripts>>,
    rx: mpsc::Receiver<FromScripts>,
    seen: mpsc::Sender<Seen>,
    thread: Option<JoinHandle<()>>,
    commands: BTreeMap<String, CommandInfo>,
    resources: Vec<String>,
    next_job: u64,
    /// Posted jobs without an answer yet.
    backlog: usize,
    /// The last posted tick; the next one waits for its answer.
    tick_job: Option<u64>,
    /// What posted jobs want sent or kicked, until the next `collect`.
    outs: Vec<Out>,
    kicks: Vec<(u64, String)>,
    refused: u64,
    refused_logged: Option<Instant>,
}

impl Scripts {
    fn new(data_dir: Option<PathBuf>) -> Self {
        let (tx, jobs) = mpsc::channel::<ToScripts>();
        let (ask, rx) = mpsc::channel::<FromScripts>();
        let (seen, answers) = mpsc::channel::<Seen>();
        let link = WorldLink { ask, seen: answers };
        let thread = std::thread::Builder::new()
            .name("scripts".into())
            .spawn(move || script_thread(jobs, link, data_dir))
            .ok();
        if thread.is_none() {
            warn!(target: "ext", "could not start the script thread; resources are off");
        }
        Self {
            tx: thread.as_ref().map(|_| tx),
            rx,
            seen,
            thread,
            commands: BTreeMap::new(),
            resources: Vec::new(),
            next_job: 0,
            backlog: 0,
            tick_job: None,
            outs: Vec::new(),
            kicks: Vec::new(),
            refused: 0,
            refused_logged: None,
        }
    }

    /// Without a running resource no script can listen.
    fn listening(&self) -> bool {
        self.tx.is_some() && !self.resources.is_empty()
    }

    fn send(&mut self, message: ToScripts) -> bool {
        let sent = self.tx.as_ref().is_some_and(|tx| tx.send(message).is_ok());
        if !sent && self.tx.take().is_some() {
            warn!(target: "ext", "the script thread is gone; resources are off");
        }
        sent
    }

    /// Tells the script thread about a player. Nothing to tell while no
    /// resource runs: a starting one gets the whole world.
    fn tell(&mut self, message: ToScripts) {
        if self.listening() {
            self.send(message);
        }
    }

    fn job(&mut self, awaited: bool, request: Request) -> Option<u64> {
        self.next_job += 1;
        let id = self.next_job;
        self.send(ToScripts::Job { id, awaited, request }).then_some(id)
    }

    /// Runs a request without waiting for it.
    fn post(&mut self, request: Request) -> Option<u64> {
        if !self.listening() {
            return None;
        }
        // Joins and leaves always go through: scripts keep lists of players.
        if self.backlog >= MAX_SCRIPT_BACKLOG && matches!(request, Request::Net(..)) {
            self.refused += 1;
            if self.refused_logged.is_none_or(|at| at.elapsed() >= Duration::from_secs(10)) {
                self.refused_logged = Some(Instant::now());
                warn!(
                    target: "ext",
                    "the scripts are {} jobs behind; {} client event(s) refused so far", self.backlog, self.refused
                );
            }
            return None;
        }
        let id = self.job(false, request)?;
        self.backlog += 1;
        Some(id)
    }

    /// Posts a tick, unless the scripts are still busy with the last one.
    fn post_tick(&mut self) {
        if self.tick_job.is_none() {
            self.tick_job = self.post(Request::Tick);
        }
    }

    /// Runs a request and waits for the scripts' decision. What earlier jobs
    /// wanted sent comes first in `outs`.
    fn call(&mut self, world: &mut dyn World, request: Request) -> Reply {
        let nothing = || Reply {
            keep: true,
            ..Default::default()
        };
        let for_resources = matches!(request, Request::Emit(..) | Request::Command(..));
        if for_resources && !self.listening() {
            return nothing();
        }
        let Some(id) = self.job(true, request) else {
            return nothing();
        };
        let deadline = Instant::now() + SCRIPT_ANSWER_WAIT;
        loop {
            match self.rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(FromScripts::Done(done, mut reply)) if done == id => {
                    self.note(&mut reply);
                    reply.outs = std::mem::take(&mut self.outs).into_iter().chain(reply.outs).collect();
                    self.kicks.append(&mut reply.kicks);
                    self.kick(world);
                    return reply;
                }
                Ok(message) => self.handle(world, message),
                Err(error) => {
                    warn!(
                        target: "ext",
                        "the script thread did not answer in {} s ({error}); event skipped",
                        SCRIPT_ANSWER_WAIT.as_secs()
                    );
                    return nothing();
                }
            }
        }
    }

    /// Answers the scripts' questions and returns what posted jobs want sent.
    fn collect(&mut self, world: &mut dyn World) -> Vec<Out> {
        while let Ok(message) = self.rx.try_recv() {
            self.handle(world, message);
        }
        self.kick(world);
        std::mem::take(&mut self.outs)
    }

    fn handle(&mut self, world: &mut dyn World, message: FromScripts) {
        match message {
            FromScripts::AskPlayer(id) => {
                let _ = self.seen.send(Seen::One(id, world.player(id)));
            }
            FromScripts::AskPlayers => {
                let _ = self.seen.send(Seen::All(world.players()));
            }
            FromScripts::Done(id, mut reply) => {
                self.backlog = self.backlog.saturating_sub(1);
                if self.tick_job == Some(id) {
                    self.tick_job = None;
                }
                self.note(&mut reply);
                self.outs.append(&mut reply.outs);
                self.kicks.append(&mut reply.kicks);
            }
        }
    }

    fn note(&mut self, reply: &mut Reply) {
        if let Some(commands) = reply.commands.take() {
            self.commands = commands;
        }
        if let Some(resources) = reply.resources.take() {
            self.resources = resources;
        }
    }

    fn kick(&mut self, world: &mut dyn World) {
        for (player, reason) in self.kicks.drain(..) {
            world.kick(player, &reason);
        }
    }
}

impl Drop for Scripts {
    fn drop(&mut self) {
        self.tx = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn script_thread(rx: mpsc::Receiver<ToScripts>, link: WorldLink, data_dir: Option<PathBuf>) {
    let mut runtime = Runtime::new(Side::Server, SERVER_FUNCTIONS, Duration::from_millis(250));
    let mut kvp = KeyValues {
        dir: data_dir,
        ..Default::default()
    };
    let mut roster: BTreeMap<u64, WorldPlayer> = BTreeMap::new();
    let mut roster_at: Option<Instant> = None;
    let mut appearances: HashMap<u64, Appearance> = HashMap::new();
    while let Ok(message) = rx.recv() {
        let (id, awaited, request) = match message {
            ToScripts::Job { id, awaited, request } => (id, awaited, request),
            ToScripts::World(players, looks) => {
                roster = players.into_iter().map(|p| (p.id, p)).collect();
                appearances = looks;
                continue;
            }
            ToScripts::Joined(player) => {
                roster.insert(player.id, player);
                continue;
            }
            ToScripts::Left(player) => {
                roster.remove(&player);
                appearances.remove(&player);
                continue;
            }
            ToScripts::Look(player, look) => {
                appearances.insert(player, look);
                continue;
            }
        };
        let mut reply = Reply {
            keep: true,
            ..Default::default()
        };
        let mut changed = matches!(request, Request::Start(..) | Request::Stop(..) | Request::StopAll);
        {
            let mut host = ServerHost {
                roster: &mut roster,
                roster_at: &mut roster_at,
                link: &link,
                awaited,
                commands_changed: false,
                out: &mut reply.outs,
                kicks: &mut reply.kicks,
                kvp: &mut kvp,
                appearances: &appearances,
            };
            match request {
                Request::Start(name, files) => reply.started = Some(runtime.start(&mut host, &name, &files)),
                Request::Stop(name) => {
                    runtime.stop(&mut host, &name);
                }
                Request::StopAll => runtime.stop_all(&mut host),
                Request::Emit(event, args) => reply.keep = runtime.emit(&mut host, &event, &args),
                Request::Net(event, source, args) => runtime.net(&mut host, &event, source, args),
                Request::Command(source, name, raw) => reply.ran = runtime.run_command(&mut host, source, &name, &raw),
                Request::Tick => runtime.tick(&mut host),
                Request::SaveData => host.kvp.save(),
            }
            changed |= host.commands_changed;
        }
        kvp.save_if_due();
        if changed {
            reply.commands = Some(runtime.commands().clone());
            reply.resources = Some(runtime.resource_names());
        }
        if link.ask.send(FromScripts::Done(id, reply)).is_err() {
            break;
        }
    }
    kvp.save();
}

pub const SERVER_FUNCTIONS: &[&str] = &[
    "getPlayers",
    "getPlayerName",
    "getPlayerPosition",
    "getPlayerHealth",
    "isPlayerAdmin",
    "getAppearance",
    "sendChat",
    "announce",
    "kickPlayer",
    "kvpGet",
    "kvpSet",
    "kvpDelete",
];

impl ServerHost<'_> {
    /// The roster's entry: the name and who is here, not where they are now.
    fn known(&mut self, id: u64) -> Option<WorldPlayer> {
        match self.roster.get(&id) {
            Some(player) => Some(player.clone()),
            None => self.live(id),
        }
    }

    /// The player as the server sees them now.
    fn live(&mut self, id: u64) -> Option<WorldPlayer> {
        if self.awaited {
            // Answers to older questions may still be on their way.
            self.link.ask.send(FromScripts::AskPlayer(id)).ok()?;
            while let Ok(seen) = self.link.seen.recv_timeout(WORLD_ANSWER_WAIT) {
                match seen {
                    Seen::One(asked, player) if asked == id => return player,
                    _ => {}
                }
            }
            return None;
        }
        // The server answers with its next tick. One answer with everybody
        // serves every script that asks within the next moment.
        if self.roster_at.is_none_or(|at| at.elapsed() > WORLD_FRESH) {
            self.link.ask.send(FromScripts::AskPlayers).ok()?;
            while let Ok(seen) = self.link.seen.recv_timeout(WORLD_ANSWER_WAIT) {
                if let Seen::All(players) = seen {
                    *self.roster = players.into_iter().map(|p| (p.id, p)).collect();
                    *self.roster_at = Some(Instant::now());
                    break;
                }
            }
        }
        self.roster.get(&id).cloned()
    }
}

fn arg_u64(args: &[Value], index: usize) -> Option<u64> {
    match args.get(index)? {
        Value::Number(number) => number.as_u64().or_else(|| number.as_f64().map(|f| f.max(0.0) as u64)),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

fn arg_i64(args: &[Value], index: usize) -> Option<i64> {
    match args.get(index)? {
        Value::Number(number) => number.as_i64().or_else(|| number.as_f64().map(|f| f as i64)),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

fn arg_text(args: &[Value], index: usize) -> String {
    match args.get(index) {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

fn clean_text(text: &str, limit: usize) -> String {
    text.chars().filter(|c| !c.is_control()).take(limit).collect::<String>().trim().to_string()
}

impl Host for ServerHost<'_> {
    fn log(&mut self, resource: &str, level: Level, message: &str) {
        match level {
            Level::Info => info!(target: "script", "[{resource}] {message}"),
            Level::Warn => warn!(target: "script", "[{resource}] {message}"),
            Level::Error => warn!(target: "script", "[{resource}] ERROR {message}"),
        }
    }

    fn call(&mut self, resource: &str, function: &str, args: &[Value]) -> Result<Value, String> {
        match function {
            "getPlayers" => Ok(Value::Array(
                self.roster
                    .values()
                    .map(|p| serde_json::json!({"id": p.id, "name": p.name, "admin": p.admin}))
                    .collect(),
            )),
            "getPlayerName" => Ok(arg_u64(args, 0)
                .and_then(|id| self.known(id))
                .map(|p| Value::String(p.name))
                .unwrap_or(Value::Null)),
            "getPlayerPosition" => Ok(arg_u64(args, 0)
                .and_then(|id| self.live(id))
                .map(|p| serde_json::json!({"x": p.position.x, "y": p.position.y, "z": p.position.z}))
                .unwrap_or(Value::Null)),
            "getPlayerHealth" => Ok(arg_u64(args, 0)
                .and_then(|id| self.live(id))
                .map(|p| serde_json::json!(p.health))
                .unwrap_or(Value::Null)),
            "isPlayerAdmin" => Ok(Value::Bool(
                arg_u64(args, 0).and_then(|id| self.live(id)).map(|p| p.admin).unwrap_or(false),
            )),
            "getAppearance" => Ok(arg_u64(args, 0)
                .and_then(|id| self.appearances.get(&id))
                .map(|a| serde_json::json!({"model": format!("{:016x}", a.model), "gender": a.gender, "items": a.items}))
                .unwrap_or(Value::Null)),
            "sendChat" => {
                let target = arg_i64(args, 0).unwrap_or(-1);
                let text = clean_text(&arg_text(args, 1), crate::protocol::MAX_CHAT_LEN);
                if text.is_empty() {
                    return Err("sendChat expects (target, text)".into());
                }
                let event = ServerMessage::Event(WorldEvent::Chat {
                    from: 0,
                    name: clean_text(resource, 24),
                    text,
                });
                if target < 0 {
                    self.out.push(Out::All(event));
                } else {
                    self.out.push(Out::To(target as u64, event));
                }
                Ok(Value::Null)
            }
            "announce" => {
                let text = clean_text(&arg_text(args, 0), 200);
                if text.is_empty() {
                    return Err("announce expects (text)".into());
                }
                self.out.push(Out::All(ServerMessage::Event(WorldEvent::Announcement { text })));
                Ok(Value::Null)
            }
            "kickPlayer" => {
                let id = arg_u64(args, 0).ok_or("kickPlayer expects (id, reason)")?;
                let reason = clean_text(&arg_text(args, 1), 160);
                let reason = if reason.is_empty() { format!("kicked by {resource}") } else { reason };
                info!(target: "ext", "script {resource} kicks player {id}: {reason}");
                self.kicks.push((id, reason));
                Ok(Value::Null)
            }
            "kvpGet" => Ok(self.kvp.get(resource, &arg_text(args, 0))),
            "kvpSet" => {
                let key = arg_text(args, 0);
                if key.is_empty() || key.len() > 128 {
                    return Err("kvpSet expects (key, value); keys are 1-128 characters".into());
                }
                self.kvp.set(resource, &key, args.get(1).cloned().unwrap_or(Value::Null));
                Ok(Value::Null)
            }
            "kvpDelete" => {
                self.kvp.set(resource, &arg_text(args, 0), Value::Null);
                Ok(Value::Null)
            }
            _ => Err(format!("unknown function {function}")),
        }
    }

    fn send_net(&mut self, resource: &str, event: &str, target: i64, args: Vec<Value>) {
        let payload = serde_json::to_string(&args).unwrap_or_else(|_| "[]".into());
        if payload.len() > MAX_SCRIPT_PAYLOAD || event.is_empty() || event.len() > MAX_SCRIPT_EVENT_NAME {
            warn!(
                target: "script",
                "[{resource}] emitClient {event}: {} bytes of arguments (limit {MAX_SCRIPT_PAYLOAD}) or a bad name; not sent",
                payload.len()
            );
            return;
        }
        let message = ServerMessage::ScriptEvent {
            name: event.to_string(),
            payload,
        };
        if target < 0 {
            self.out.push(Out::All(message));
        } else {
            self.out.push(Out::To(target as u64, message));
        }
    }

    fn command_registered(&mut self, resource: &str, name: &str, restricted: bool) {
        self.commands_changed = true;
        info!(target: "script", "[{resource}] registered /{name}{}", if restricted { " (admins only)" } else { "" });
    }
}

pub struct Extensions {
    config: ExtConfig,
    appearances: HashMap<u64, Appearance>,
    stored: BTreeMap<String, Appearance>,
    names: HashMap<u64, String>,
    stored_dirty: bool,
    last_save: Instant,
    limits: Limits,
    scripts: Scripts,
    resources: Vec<LoadedResource>,
    pub stats: ExtStats,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtStats {
    pub appearances_set: u64,
    pub appearances_rejected: u64,
    pub hits_accepted: u64,
    pub hits_rejected: u64,
    pub script_events_in: u64,
    pub script_events_rejected: u64,
    pub commands_run: u64,
}

impl Extensions {
    pub fn new(config: ExtConfig) -> Self {
        let stored = config
            .appearance_store
            .as_ref()
            .and_then(|path| fs::read_to_string(path).ok())
            .and_then(|text| serde_json::from_str::<BTreeMap<String, Appearance>>(&text).ok())
            .unwrap_or_default();
        info!(target: "ext", "{} stored appearance(s); player damage {}", stored.len(), if config.pvp { "on" } else { "off" });
        let scripts = Scripts::new(config.resource_data_dir.clone());
        Self {
            config,
            appearances: HashMap::new(),
            stored,
            names: HashMap::new(),
            stored_dirty: false,
            last_save: Instant::now(),
            limits: Limits::default(),
            scripts,
            resources: Vec::new(),
            stats: ExtStats::default(),
        }
    }

    pub fn resource_names(&self) -> Vec<String> {
        self.scripts.resources.clone()
    }

    /// Loads every resource in the resources folder (sorted by name) and starts
    /// it. Folders whose names start with `_` or `.` are skipped.
    pub fn start_resources(&mut self, world: &mut dyn World) -> Vec<Out> {
        let mut out = Vec::new();
        let Some(dir) = self.config.resources_dir.clone() else {
            return out;
        };
        let mut names: Vec<String> = match fs::read_dir(&dir) {
            Ok(entries) => entries
                .filter_map(Result::ok)
                .filter(|entry| entry.path().join("resource.json").is_file())
                .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
                .filter(|name| !name.starts_with('_') && !name.starts_with('.'))
                .collect(),
            Err(error) => {
                info!(target: "ext", "no resources folder at {} ({error})", dir.display());
                return out;
            }
        };
        names.sort();
        info!(target: "ext", "{} resource(s) in {}: {}", names.len(), dir.display(), names.join(", "));
        for name in names {
            out.extend(self.start_resource(world, &name));
        }
        out
    }

    /// Starts (or restarts) one resource from the resources folder and sends
    /// its client scripts to everyone in the world.
    pub fn start_resource(&mut self, world: &mut dyn World, name: &str) -> Vec<Out> {
        let mut out = Vec::new();
        let Some(dir) = self.config.resources_dir.clone() else {
            return out;
        };
        let loaded = match load_resource(&dir, name) {
            Ok(loaded) => loaded,
            Err(error) => {
                warn!(target: "ext", "resource {name}: {error}");
                return out;
            }
        };
        if self.resources.iter().any(|r| r.name == name) {
            out.extend(self.stop_resource(world, name));
        }
        self.scripts.send(ToScripts::World(world.players(), self.appearances.clone()));
        let reply = self.scripts.call(world, Request::Start(name.to_string(), loaded.server.clone()));
        out.extend(reply.outs);
        if let Some(Err(error)) = reply.started {
            warn!(target: "ext", "resource {name} did not start: {error}");
            return out;
        }
        let client_bytes: usize = loaded.client.iter().map(|f| f.source.len()).sum();
        info!(
            target: "ext",
            "resource {name} started: {} server file(s), {} client file(s) ({client_bytes} bytes)",
            loaded.server.len(),
            loaded.client.len()
        );
        if !loaded.client.is_empty() {
            for message in client_resource_messages(&loaded) {
                out.push(Out::All(message));
            }
        }
        self.resources.push(loaded);
        out
    }

    pub fn stop_resource(&mut self, world: &mut dyn World, name: &str) -> Vec<Out> {
        let mut out = Vec::new();
        out.extend(self.scripts.call(world, Request::Stop(name.to_string())).outs);
        if let Some(index) = self.resources.iter().position(|r| r.name == name) {
            let removed = self.resources.remove(index);
            if !removed.client.is_empty() {
                out.push(Out::All(ServerMessage::ResourceStop { name: name.to_string() }));
            }
            info!(target: "ext", "resource {name} stopped");
        }
        out
    }

    /// A player is in the world: they get everyone's appearance and the client
    /// scripts; everyone else gets their stored appearance; scripts hear
    /// `playerJoined(id, name)`.
    pub fn on_join(&mut self, world: &mut dyn World, player: u64, name: &str) -> Vec<Out> {
        let mut out = Vec::new();
        self.names.insert(player, name.to_string());
        for (other, appearance) in &self.appearances {
            if *other != player {
                out.push(Out::To(
                    player,
                    ServerMessage::Appearance {
                        player_id: *other,
                        appearance: appearance.clone(),
                    },
                ));
            }
        }
        if let Some(stored) = self.stored.get(&character_key(name)).cloned() {
            info!(target: "ext", "player {player} ({name}) joins with a stored appearance: {} piece(s)", stored.items.len());
            self.appearances.insert(player, stored.clone());
            out.push(Out::Others(
                player,
                ServerMessage::Appearance {
                    player_id: player,
                    appearance: stored,
                },
            ));
        }
        let mut sent = 0;
        for resource in &self.resources {
            if resource.client.is_empty() {
                continue;
            }
            for message in client_resource_messages(resource) {
                out.push(Out::To(player, message));
            }
            sent += 1;
        }
        if sent > 0 {
            info!(target: "ext", "player {player} gets the client scripts of {sent} resource(s)");
        }
        if self.scripts.listening() {
            let here = world.player(player).unwrap_or_else(|| WorldPlayer {
                id: player,
                name: name.to_string(),
                admin: false,
                position: Vec3::default(),
                health: 0.0,
                flags: 0,
            });
            self.scripts.tell(ToScripts::Joined(here));
            if let Some(look) = self.appearances.get(&player) {
                self.scripts.tell(ToScripts::Look(player, look.clone()));
            }
            self.scripts
                .post(Request::Emit("playerJoined".into(), vec![Value::from(player), Value::from(name)]));
        }
        out
    }

    pub fn on_leave(&mut self, _world: &mut dyn World, player: u64) -> Vec<Out> {
        let name = self.names.remove(&player).unwrap_or_default();
        self.appearances.remove(&player);
        self.limits.forget(player);
        self.scripts.tell(ToScripts::Left(player));
        self.scripts
            .post(Request::Emit("playerDropped".into(), vec![Value::from(player), Value::from(name)]));
        Vec::new()
    }

    /// Handles the protocol 9 messages, chat commands and the scripts' chat
    /// filter. Returns true when the message was handled here and the core
    /// must not see it.
    pub fn on_message(&mut self, world: &mut dyn World, player: u64, message: &ClientMessage) -> (bool, Vec<Out>) {
        let mut out = Vec::new();
        let handled = match message {
            ClientMessage::SetAppearance(appearance) => {
                self.set_appearance(player, appearance, &mut out);
                true
            }
            ClientMessage::Damage(report) => {
                self.damage(world, player, report, &mut out);
                true
            }
            ClientMessage::ScriptEvent { name, payload } => {
                self.script_event(player, name, payload);
                true
            }
            ClientMessage::Event(ClientEvent::Chat { text }) => self.chat(world, player, text, &mut out),
            _ => false,
        };
        (handled, out)
    }

    fn set_appearance(&mut self, player: u64, appearance: &Appearance, out: &mut Vec<Out>) {
        let problem = if appearance.items.len() > MAX_APPEARANCE_ITEMS {
            Some(format!("{} pieces (limit {MAX_APPEARANCE_ITEMS})", appearance.items.len()))
        } else if appearance.model == 0 {
            Some("no model".to_string())
        } else if !(appearance.gender == 1 || appearance.gender == 2) {
            Some(format!("body {}", appearance.gender))
        } else if !Limits::allow(&mut self.limits.appearance, player, APPEARANCE_BUCKET, APPEARANCE_REFILL_PER_SEC) {
            Some("too many changes".to_string())
        } else {
            None
        };
        if let Some(problem) = problem {
            self.stats.appearances_rejected += 1;
            warn!(target: "ext", "appearance from player {player} refused: {problem}");
            return;
        }
        let mut appearance = appearance.clone();
        appearance.items.dedup();
        self.stats.appearances_set += 1;
        info!(
            target: "ext",
            "player {player} appearance r{}: model {:016x} body {} with {} piece(s)",
            appearance.revision,
            appearance.model,
            appearance.gender,
            appearance.items.len()
        );
        if let Some(name) = self.names.get(&player) {
            self.stored.insert(character_key(name), appearance.clone());
            self.stored_dirty = true;
        }
        self.appearances.insert(player, appearance.clone());
        self.scripts.tell(ToScripts::Look(player, appearance.clone()));
        out.push(Out::Others(
            player,
            ServerMessage::Appearance {
                player_id: player,
                appearance,
            },
        ));
    }

    fn damage(&mut self, world: &mut dyn World, attacker: u64, report: &DamageReport, out: &mut Vec<Out>) {
        let me = world.player(attacker);
        let victim = world.player(report.target);
        let amount = report.amount;
        let reason: Option<String> = if !self.config.pvp {
            Some("player damage is off on this server".into())
        } else if me.is_none() {
            Some("attacker not in the world".into())
        } else if victim.is_none() {
            Some("victim not in the world".into())
        } else if attacker == report.target {
            Some("self damage".into())
        } else if !amount.is_finite() || amount <= 0.0 || amount > MAX_HIT_AMOUNT {
            Some(format!("damage {amount}"))
        } else if !report.from.is_finite() || !report.at.is_finite() {
            Some("bad positions".into())
        } else {
            let me = me.unwrap();
            let victim = victim.unwrap();
            let range = if report.melee { MELEE_RANGE } else { WEAPON_RANGE };
            let distance = me.position.distance_sq(victim.position).sqrt();
            if me.flags & FLAG_DEAD != 0 || me.health <= 0.0 {
                Some("attacker is dead".into())
            } else if victim.flags & FLAG_DEAD != 0 || victim.health <= 0.0 {
                Some("victim is already dead".into())
            } else if distance > range + POSITION_SLACK {
                Some(format!("{distance:.1} m apart (range {range} m)"))
            } else if report.from.distance_sq(me.position).sqrt() > POSITION_SLACK {
                Some("attacker position does not match the server".into())
            } else if report.at.distance_sq(victim.position).sqrt() > POSITION_SLACK {
                Some("hit position does not match the victim".into())
            } else if report.melee
                && !Limits::allow(&mut self.limits.melee, attacker, MELEE_BUCKET, MELEE_REFILL_PER_SEC)
            {
                Some("melee faster than allowed".into())
            } else if !Limits::allow(&mut self.limits.hits, attacker, HIT_BUCKET, HIT_REFILL_PER_SEC) {
                Some("hits faster than allowed".into())
            } else {
                None
            }
        };
        let reason = match reason {
            Some(reason) => Some(reason),
            None if self.scripts.resources.is_empty() => None,
            None => {
                let args = vec![
                    Value::from(attacker),
                    Value::from(report.target),
                    serde_json::json!(amount),
                    Value::from(report.weapon),
                    Value::Bool(report.melee),
                ];
                let reply = self.scripts.call(world, Request::Emit("playerDamage".into(), args));
                out.extend(reply.outs);
                if reply.keep {
                    None
                } else {
                    Some("blocked by a server script".into())
                }
            }
        };
        match reason {
            None => {
                self.stats.hits_accepted += 1;
                info!(
                    target: "ext",
                    "hit: {attacker} -> {} {:.1} hp, weapon {:08x}, bone {}, {}",
                    report.target,
                    amount,
                    report.weapon,
                    report.bone,
                    if report.melee { "melee" } else { "ranged" }
                );
                out.push(Out::To(
                    report.target,
                    ServerMessage::Damaged {
                        attacker,
                        weapon: report.weapon,
                        amount,
                        bone: report.bone,
                        melee: report.melee,
                    },
                ));
                out.push(Out::To(
                    attacker,
                    ServerMessage::DamageResult {
                        target: report.target,
                        accepted: true,
                        reason: String::new(),
                    },
                ));
            }
            Some(reason) => {
                self.stats.hits_rejected += 1;
                info!(target: "ext", "hit refused: {attacker} -> {}: {reason}", report.target);
                out.push(Out::To(
                    attacker,
                    ServerMessage::DamageResult {
                        target: report.target,
                        accepted: false,
                        reason,
                    },
                ));
            }
        }
    }

    /// The scripts' answer goes out with a later `tick`.
    fn script_event(&mut self, player: u64, name: &str, payload: &str) {
        let args = if name.is_empty() || name.len() > MAX_SCRIPT_EVENT_NAME || payload.len() > MAX_SCRIPT_PAYLOAD {
            None
        } else if !Limits::allow(&mut self.limits.script, player, SCRIPT_EVENT_BUCKET, SCRIPT_EVENT_REFILL_PER_SEC) {
            None
        } else {
            match serde_json::from_str::<Value>(payload) {
                Ok(Value::Array(args)) => Some(args),
                Ok(other) => Some(vec![other]),
                Err(_) => None,
            }
        };
        let Some(args) = args else {
            self.stats.script_events_rejected += 1;
            warn!(target: "ext", "script event {name:?} from player {player} refused ({} bytes)", payload.len());
            return;
        };
        self.stats.script_events_in += 1;
        self.scripts.post(Request::Net(name.to_string(), Some(player), args));
    }

    fn chat(&mut self, world: &mut dyn World, player: u64, text: &str, out: &mut Vec<Out>) -> bool {
        let text = text.trim();
        let (admin, name) = world.player(player).map(|p| (p.admin, p.name)).unwrap_or_default();
        if let Some(command_line) = text.strip_prefix('/') {
            let command = command_line.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
            if let Some(reply) = self.builtin_command(world, player, admin, &command, command_line, out) {
                out.push(Out::To(
                    player,
                    ServerMessage::Event(WorldEvent::Chat {
                        from: 0,
                        name: "server".into(),
                        text: reply,
                    }),
                ));
                return true;
            }
            if let Some(info) = self.scripts.commands.get(&command).cloned() {
                if info.restricted && !admin {
                    out.push(Out::To(
                        player,
                        ServerMessage::Event(WorldEvent::Chat {
                            from: 0,
                            name: "server".into(),
                            text: format!("/{command} is for server admins"),
                        }),
                    ));
                    return true;
                }
                self.stats.commands_run += 1;
                info!(target: "ext", "player {player} ({name}) runs /{command} from {}", info.resource);
                out.extend(self.scripts.call(world, Request::Command(player, command, text.to_string())).outs);
                return true;
            }
            return false;
        }
        if !self.scripts.listening() {
            return false;
        }
        let reply = self.scripts.call(
            world,
            Request::Emit("chatMessage".into(), vec![Value::from(player), Value::from(name.clone()), Value::from(text)]),
        );
        out.extend(reply.outs);
        let keep = reply.keep;
        if !keep {
            info!(target: "ext", "chat from {player} ({name}) held back by a script");
        }
        !keep
    }

    /// `/resources`, `/start <name>`, `/stop <name>`, `/restart <name>` for admins.
    fn builtin_command(
        &mut self,
        world: &mut dyn World,
        player: u64,
        admin: bool,
        command: &str,
        line: &str,
        out: &mut Vec<Out>,
    ) -> Option<String> {
        if !matches!(command, "resources" | "start" | "stop" | "restart") {
            return None;
        }
        if !admin {
            return Some(format!("/{command} is for server admins"));
        }
        let target = line.split_whitespace().nth(1).unwrap_or("").to_string();
        info!(target: "ext", "admin {player} runs /{command} {target}");
        Some(match command {
            "resources" => {
                let running = self.scripts.resources.clone();
                format!("{} resource(s) running: {}", running.len(), running.join(", "))
            }
            _ if target.is_empty() => format!("/{command} <resource>"),
            "stop" => {
                out.extend(self.stop_resource(world, &target));
                format!("stopped {target}")
            }
            _ => {
                out.extend(self.start_resource(world, &target));
                if self.scripts.resources.contains(&target) {
                    format!("started {target}")
                } else {
                    format!("{target} did not start; see the server log")
                }
            }
        })
    }

    /// What the scripts wanted sent since the last call, and the next round of
    /// their timers and ticks; saves appearances and script data every few
    /// seconds when something changed.
    pub fn tick(&mut self, world: &mut dyn World) -> Vec<Out> {
        let out = self.scripts.collect(world);
        self.scripts.post_tick();
        if self.last_save.elapsed() >= SAVE_EVERY {
            self.last_save = Instant::now();
            self.save();
        }
        out
    }

    /// Writes the appearances (and asks the script thread to write the
    /// resources' data) now.
    #[allow(dead_code)]
    pub fn save_now(&mut self, world: &mut dyn World) {
        self.scripts.call(world, Request::SaveData);
        self.save();
    }

    fn save(&mut self) {
        if !self.stored_dirty {
            return;
        }
        self.stored_dirty = false;
        let Some(path) = self.config.appearance_store.clone() else {
            return;
        };
        if let Some(dir) = path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let text = serde_json::to_string(&self.stored).unwrap_or_else(|_| "{}".into());
        let temp = path.with_extension("json.tmp");
        match fs::write(&temp, text).and_then(|_| fs::rename(&temp, &path)) {
            Ok(()) => info!(target: "ext", "saved {} appearance(s) to {}", self.stored.len(), path.display()),
            Err(error) => warn!(target: "ext", "{}: {error}", path.display()),
        }
    }

    pub fn shutdown(&mut self, world: &mut dyn World) {
        self.scripts.call(world, Request::StopAll);
        self.scripts.call(world, Request::SaveData);
        self.save();
    }
}

fn character_key(name: &str) -> String {
    name.trim().to_lowercase()
}

fn valid_resource_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_RESOURCE_NAME
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn valid_script_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    !path.is_empty()
        && path.len() <= 96
        && !path.starts_with('/')
        && !path.starts_with('\\')
        && !path.contains(':')
        && path.split(['/', '\\']).all(|part| !part.is_empty() && part != ".." && part != ".")
        && (lower.ends_with(".lua") || lower.ends_with(".js"))
}

fn load_resource(dir: &Path, name: &str) -> Result<LoadedResource, String> {
    if !valid_resource_name(name) {
        return Err("resource names are 1-32 letters, digits, '-' or '_'".into());
    }
    let root = dir.join(name);
    let manifest_path = root.join("resource.json");
    let text = fs::read_to_string(&manifest_path).map_err(|error| format!("{}: {error}", manifest_path.display()))?;
    let manifest: ResourceManifest =
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", manifest_path.display()))?;
    let read = |paths: &[String]| -> Result<Vec<ScriptFile>, String> {
        let mut files = Vec::new();
        for path in paths {
            if !valid_script_path(path) {
                return Err(format!("{path}: script paths are relative .lua or .js files inside the resource"));
            }
            let source = fs::read_to_string(root.join(path)).map_err(|error| format!("{path}: {error}"))?;
            files.push(ScriptFile::new(path.replace('\\', "/"), source));
        }
        Ok(files)
    };
    let server = read(&manifest.server_scripts)?;
    let client = read(&manifest.client_scripts)?;
    let client_bytes: usize = client.iter().map(|f| f.source.len()).sum();
    if client_bytes > MAX_CLIENT_SCRIPT_BYTES {
        return Err(format!("client scripts are {client_bytes} bytes (limit {MAX_CLIENT_SCRIPT_BYTES})"));
    }
    Ok(LoadedResource {
        name: name.to_string(),
        server,
        client,
    })
}

/// `ResourceStart` and the `ResourceChunk`s of a resource's client scripts.
fn client_resource_messages(resource: &LoadedResource) -> Vec<ServerMessage> {
    let parts: Vec<&[u8]> = resource.client.iter().map(|f| f.source.as_bytes()).collect();
    let mut messages = vec![ServerMessage::ResourceStart {
        name: resource.name.clone(),
        files: resource
            .client
            .iter()
            .map(|f| (f.path.clone(), f.source.len() as u32))
            .collect(),
        hash: fnv1a64(&parts),
    }];
    for (index, file) in resource.client.iter().enumerate() {
        let bytes = file.source.as_bytes();
        let mut offset = 0usize;
        while offset < bytes.len() {
            let end = (offset + RESOURCE_CHUNK_BYTES).min(bytes.len());
            messages.push(ServerMessage::ResourceChunk {
                name: resource.name.clone(),
                file: index as u16,
                offset: offset as u32,
                data: bytes[offset..end].to_vec(),
            });
            offset = end;
        }
    }
    messages
}

#[cfg(test)]
#[path = "extensions_tests.rs"]
mod tests;
