//! Praetor resource scripting: Lua 5.4 and JavaScript, shared by the server
//! and the game adapter.
//!
//! A resource is a folder with a `resource.json` manifest and its script files.
//! Every resource gets its own Lua state and its own JavaScript context (only
//! the languages it uses), so resources cannot reach into each other except
//! through events.
//!
//! An endless JavaScript loop is stopped by an uncatchable error, which also
//! ends the rest of that dispatch for that resource's JavaScript; the next
//! event runs normally.
//!
//! The same API exists in both languages:
//!
//! - `on(name, fn)`, `off(name, fn)`, `emit(name, ...)`: local events. A
//!   handler that returns `false` cancels a cancellable host event
//!   (`chatMessage`). Events emitted by scripts are delivered right after the
//!   current handler returns, in the same tick.
//! - `onNet(name, fn)`: events from the other side. On the server the first
//!   argument is the sending player's id.
//! - Server: `emitClient(name, target, ...)` (`target` -1 is everyone).
//!   Client: `emitServer(name, ...)`.
//! - `setTimeout`, `setInterval`, `clearTimer` (also `clearTimeout`,
//!   `clearInterval`), `onTick(fn)` (every frame on the client, every server
//!   tick on the server), `registerCommand(name, fn, restricted)`,
//!   `print`/`console.log`, `getResourceName()`.
//! - Host functions: whatever the embedding passes to [`Runtime::new`]
//!   (server: players, chat, kick, storage; client: natives, notifications).
//!
//! Lua runs without `io`, `os`, `package`, `debug.*` setters, `dofile`,
//! `loadfile` and `require`; JavaScript has no file or network access. A Lua
//! call that runs longer than the budget is stopped; a JavaScript loop is
//! stopped after a fixed number of iterations.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use boa_engine::{js_string, Context, JsArgs, JsResult, JsValue, NativeFunction, Source};
use mlua::{DeserializeOptions, HookTriggers, Lua, LuaOptions, LuaSerdeExt, SerializeOptions, StdLib, VmState};
pub use serde_json::Value;

const LUA_PRELUDE: &str = include_str!("prelude.lua");
const JS_PRELUDE: &str = include_str!("prelude.js");
/// Most data one net event, host call or log line may carry.
pub const MAX_ARGS_BYTES: usize = 16 * 1024;
const MAX_PENDING_ROUNDS: usize = 32;
const JS_RECURSION_LIMIT: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Server,
    Client,
}

impl Side {
    fn name(self) -> &'static str {
        match self {
            Side::Server => "server",
            Side::Client => "client",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    fn parse(text: &str) -> Self {
        match text {
            "warn" => Level::Warn,
            "error" => Level::Error,
            _ => Level::Info,
        }
    }
}

/// What the embedding (server or game adapter) does for the scripts.
pub trait Host {
    fn log(&mut self, resource: &str, level: Level, message: &str);
    /// A host function a script called by name, with JSON arguments.
    fn call(&mut self, resource: &str, function: &str, args: &[Value]) -> Result<Value, String>;
    /// `emitClient` on the server (`target` -1 = everyone) or `emitServer` on
    /// the client (`target` 0).
    fn send_net(&mut self, resource: &str, event: &str, target: i64, args: Vec<Value>);
    /// A resource registered a command (server: a chat command).
    fn command_registered(&mut self, _resource: &str, _name: &str, _restricted: bool) {}
}

/// One script file of a resource: its path inside the resource and its text.
#[derive(Clone, Debug)]
pub struct ScriptFile {
    pub path: String,
    pub source: String,
}

impl ScriptFile {
    pub fn new(path: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            source: source.into(),
        }
    }

    fn language(&self) -> Option<Language> {
        let lower = self.path.to_ascii_lowercase();
        if lower.ends_with(".lua") {
            Some(Language::Lua)
        } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
            Some(Language::Js)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Language {
    Lua,
    Js,
}

#[derive(Clone, Debug)]
pub struct CommandInfo {
    pub resource: String,
    pub restricted: bool,
}

struct Shared {
    side: Side,
    clock: Instant,
    functions: Vec<String>,
    /// Local events emitted by scripts, delivered after the current call.
    pending: Vec<(String, Vec<Value>)>,
    commands: BTreeMap<String, CommandInfo>,
    budget: Duration,
}

/// The state a native callback needs while a script runs. Set around every
/// call into a VM; the VMs themselves are not reachable from it.
struct CallContext {
    host: *mut (dyn Host + 'static),
    shared: *mut Shared,
    resource: String,
    deadline: Instant,
}

thread_local! {
    static CONTEXT: RefCell<Vec<CallContext>> = const { RefCell::new(Vec::new()) };
}

struct Resource {
    name: String,
    lua: Option<Lua>,
    js: Option<Context>,
}

pub struct Runtime {
    shared: Shared,
    resources: Vec<Resource>,
}

impl Runtime {
    /// `functions` are the host functions scripts may call by name (passed to
    /// [`Host::call`]). `budget` is how long one Lua call may run.
    pub fn new(side: Side, functions: &[&str], budget: Duration) -> Self {
        Self {
            shared: Shared {
                side,
                clock: Instant::now(),
                functions: functions.iter().map(|name| name.to_string()).collect(),
                pending: Vec::new(),
                commands: BTreeMap::new(),
                budget,
            },
            resources: Vec::new(),
        }
    }

    pub fn side(&self) -> Side {
        self.shared.side
    }

    pub fn resource_names(&self) -> Vec<String> {
        self.resources.iter().map(|r| r.name.clone()).collect()
    }

    pub fn is_running(&self, name: &str) -> bool {
        self.resources.iter().any(|r| r.name == name)
    }

    pub fn command(&self, name: &str) -> Option<&CommandInfo> {
        self.shared.commands.get(name)
    }

    pub fn commands(&self) -> &BTreeMap<String, CommandInfo> {
        &self.shared.commands
    }

    /// Loads and runs a resource's files (Lua and JavaScript, in the given
    /// order within each language), then sends `onResourceStart(name)` to
    /// every resource. A resource that is already running is stopped first.
    pub fn start(&mut self, host: &mut dyn Host, name: &str, files: &[ScriptFile]) -> Result<(), String> {
        if self.is_running(name) {
            self.stop(host, name);
        }
        let mut resource = Resource {
            name: name.to_string(),
            lua: None,
            js: None,
        };
        let mut loaded = 0usize;
        for file in files {
            let Some(language) = file.language() else {
                host.log(name, Level::Warn, &format!("{}: not a .lua or .js file; skipped", file.path));
                continue;
            };
            let result = match language {
                Language::Lua => self.load_lua(host, &mut resource, file),
                Language::Js => self.load_js(host, &mut resource, file),
            };
            if let Err(error) = result {
                host.log(name, Level::Error, &format!("{}: {error}", file.path));
                return Err(format!("{}: {error}", file.path));
            }
            loaded += 1;
        }
        host.log(
            name,
            Level::Info,
            &format!(
                "started ({loaded} file(s): Lua {}, JavaScript {})",
                if resource.lua.is_some() { "yes" } else { "no" },
                if resource.js.is_some() { "yes" } else { "no" }
            ),
        );
        self.resources.push(resource);
        self.emit(host, "onResourceStart", &[Value::String(name.to_string())]);
        Ok(())
    }

    /// Sends `onResourceStop(name)` to the resource and drops its VMs and
    /// commands.
    pub fn stop(&mut self, host: &mut dyn Host, name: &str) -> bool {
        let Some(index) = self.resources.iter().position(|r| r.name == name) else {
            return false;
        };
        let args = [Value::String(name.to_string())];
        Self::dispatch_one(&mut self.shared, host, &mut self.resources[index], "event", "onResourceStop", &args);
        self.resources.remove(index);
        self.shared.commands.retain(|_, info| info.resource != name);
        host.log(name, Level::Info, "stopped");
        true
    }

    pub fn stop_all(&mut self, host: &mut dyn Host) {
        for name in self.resource_names().into_iter().rev() {
            self.stop(host, &name);
        }
    }

    /// A local or host event (`playerJoined`, `chatMessage`...). Returns false
    /// when a handler cancelled it.
    pub fn emit(&mut self, host: &mut dyn Host, event: &str, args: &[Value]) -> bool {
        let keep = self.dispatch_all(host, "event", event, args);
        self.flush(host);
        keep
    }

    /// An event from the other side (`onNet` handlers). On the server pass the
    /// sender as `source`; it becomes the first argument.
    pub fn net(&mut self, host: &mut dyn Host, event: &str, source: Option<u64>, args: Vec<Value>) {
        let mut all = Vec::with_capacity(args.len() + 1);
        if let Some(source) = source {
            all.push(Value::from(source));
        }
        all.extend(args);
        self.dispatch_all(host, "net", event, &all);
        self.flush(host);
    }

    /// Runs a registered command. Returns false when no resource registered it.
    /// `source` is the player id on the server (0 for the console).
    pub fn run_command(&mut self, host: &mut dyn Host, source: u64, name: &str, raw: &str) -> bool {
        let Some(info) = self.shared.commands.get(name).cloned() else {
            return false;
        };
        let Some(index) = self.resources.iter().position(|r| r.name == info.resource) else {
            return false;
        };
        let words: Vec<Value> = raw
            .split_whitespace()
            .skip(1)
            .map(|word| Value::String(word.to_string()))
            .collect();
        let args = [Value::from(source), Value::Array(words), Value::String(raw.to_string())];
        Self::dispatch_one(&mut self.shared, host, &mut self.resources[index], "command", name, &args);
        self.flush(host);
        true
    }

    /// Fires due timers and the `onTick` handlers of every resource.
    pub fn tick(&mut self, host: &mut dyn Host) {
        for index in 0..self.resources.len() {
            let resource = &mut self.resources[index];
            Self::call_hook(&mut self.shared, host, resource, "__lmp_timers");
            Self::call_hook(&mut self.shared, host, resource, "__lmp_tick");
        }
        self.flush(host);
    }

    fn flush(&mut self, host: &mut dyn Host) {
        for _ in 0..MAX_PENDING_ROUNDS {
            if self.shared.pending.is_empty() {
                return;
            }
            let pending = std::mem::take(&mut self.shared.pending);
            for (event, args) in pending {
                self.dispatch_all(host, "event", &event, &args);
            }
        }
        if !self.shared.pending.is_empty() {
            let dropped = self.shared.pending.len();
            self.shared.pending.clear();
            host.log("runtime", Level::Warn, &format!("{dropped} event(s) dropped: scripts kept emitting events from event handlers"));
        }
    }

    fn dispatch_all(&mut self, host: &mut dyn Host, kind: &str, event: &str, args: &[Value]) -> bool {
        let mut keep = true;
        for index in 0..self.resources.len() {
            if !Self::dispatch_one(&mut self.shared, host, &mut self.resources[index], kind, event, args) {
                keep = false;
            }
        }
        keep
    }

    fn dispatch_one(
        shared: &mut Shared,
        host: &mut dyn Host,
        resource: &mut Resource,
        kind: &str,
        event: &str,
        args: &[Value],
    ) -> bool {
        let mut keep = true;
        let name = resource.name.clone();
        if let Some(lua) = &resource.lua {
            let result = with_context(shared, host, &name, || -> mlua::Result<bool> {
                let dispatch: mlua::Function = lua.globals().get("__lmp_dispatch")?;
                let table = args_to_lua(lua, args)?;
                let value: mlua::Value = dispatch.call((kind, event, table))?;
                Ok(!matches!(value, mlua::Value::Boolean(false)))
            });
            match result {
                Ok(true) => {}
                Ok(false) => keep = false,
                Err(error) => host.log(&name, Level::Error, &format!("{kind} {event}: {error}")),
            }
        }
        if let Some(js) = resource.js.as_mut() {
            let json = serde_json::to_string(args).unwrap_or_else(|_| "[]".into());
            let result = with_context(shared, host, &name, || -> JsResult<bool> {
                let dispatch = js.global_object().get(js_string!("__lmp_dispatch"), js)?;
                let function = dispatch
                    .as_callable()
                    .ok_or_else(|| boa_engine::JsNativeError::typ().with_message("runtime missing"))?
                    .clone();
                let value = function.call(
                    &JsValue::undefined(),
                    &[
                        JsValue::from(js_string!(kind)),
                        JsValue::from(js_string!(event)),
                        JsValue::from(js_string!(json.as_str())),
                    ],
                    js,
                )?;
                let text = value.to_string(js)?.to_std_string_escaped();
                Ok(text != "false")
            });
            match result {
                Ok(true) => {}
                Ok(false) => keep = false,
                Err(error) => host.log(&name, Level::Error, &format!("{kind} {event}: {error}")),
            }
        }
        keep
    }

    fn call_hook(shared: &mut Shared, host: &mut dyn Host, resource: &mut Resource, hook: &str) {
        let name = resource.name.clone();
        if let Some(lua) = &resource.lua {
            let result = with_context(shared, host, &name, || -> mlua::Result<()> {
                let function: mlua::Function = lua.globals().get(hook)?;
                function.call::<()>(())
            });
            if let Err(error) = result {
                host.log(&name, Level::Error, &format!("{hook}: {error}"));
            }
        }
        if let Some(js) = resource.js.as_mut() {
            let result = with_context(shared, host, &name, || -> JsResult<()> {
                let value = js.global_object().get(js_string!(hook), js)?;
                if let Some(function) = value.as_callable() {
                    function.clone().call(&JsValue::undefined(), &[], js)?;
                }
                Ok(())
            });
            if let Err(error) = result {
                host.log(&name, Level::Error, &format!("{hook}: {error}"));
            }
        }
    }

    fn exposed_functions(&self) -> Vec<String> {
        let mut names = self.shared.functions.clone();
        names.push("getResourceName".into());
        names.retain(|name| {
            !matches!(
                name.as_str(),
                "emit" | "emitClient" | "emitServer" | "registerCommand" | "log"
            )
        });
        names.sort();
        names.dedup();
        names
    }

    fn load_lua(&mut self, host: &mut dyn Host, resource: &mut Resource, file: &ScriptFile) -> Result<(), String> {
        if resource.lua.is_none() {
            resource.lua = Some(self.new_lua().map_err(|error| error.to_string())?);
            let lua = resource.lua.as_ref().unwrap();
            with_context(&mut self.shared, host, &resource.name, || {
                lua.load(LUA_PRELUDE).set_name("@runtime/prelude.lua").exec()
            })
            .map_err(|error| format!("Lua runtime: {error}"))?;
        }
        let lua = resource.lua.as_ref().unwrap();
        let chunk_name = format!("@{}/{}", resource.name, file.path);
        with_context(&mut self.shared, host, &resource.name, || {
            lua.load(file.source.as_str()).set_name(chunk_name).exec()
        })
        .map_err(|error| error.to_string())
    }

    fn new_lua(&self) -> mlua::Result<Lua> {
        let libs = StdLib::COROUTINE | StdLib::TABLE | StdLib::STRING | StdLib::UTF8 | StdLib::MATH;
        let lua = Lua::new_with(libs, LuaOptions::default())?;
        let globals = lua.globals();
        for name in ["dofile", "loadfile", "require", "collectgarbage"] {
            globals.set(name, mlua::Value::Nil)?;
        }
        globals.set(
            "__lmp_host",
            lua.create_function(|lua, (name, args): (String, mlua::Table)| {
                let options = DeserializeOptions::new().deny_unsupported_types(false).deny_recursive_tables(false);
                let n: usize = args.get::<Option<usize>>("n")?.unwrap_or_else(|| args.raw_len());
                let mut values = Vec::with_capacity(n);
                for i in 1..=n {
                    let value: mlua::Value = args.get(i)?;
                    values.push(lua.from_value_with::<Value>(value, options).unwrap_or(Value::Null));
                }
                match host_call(&name, values) {
                    Ok(Value::Null) => Ok(mlua::Value::Nil),
                    Ok(value) => lua.to_value_with(
                        &value,
                        SerializeOptions::new().serialize_none_to_null(false).serialize_unit_to_null(false),
                    ),
                    Err(error) => Err(mlua::Error::runtime(error)),
                }
            })?,
        )?;
        globals.set("__lmp_now", lua.create_function(|_, ()| Ok(now_ms() as f64))?)?;
        globals.set("__lmp_functions", self.exposed_functions())?;
        globals.set("__lmp_side", self.shared.side.name())?;
        // A Lua call that runs past its budget is stopped (an endless loop in a
        // handler must not freeze the server or the game).
        lua.set_hook(HookTriggers::new().every_nth_instruction(20_000), |_, _| {
            let late = CONTEXT.with(|stack| {
                stack
                    .borrow()
                    .last()
                    .map(|context| Instant::now() > context.deadline)
                    .unwrap_or(false)
            });
            if late {
                Err(mlua::Error::runtime("script ran past its time budget and was stopped"))
            } else {
                Ok(VmState::Continue)
            }
        })?;
        Ok(lua)
    }

    fn load_js(&mut self, host: &mut dyn Host, resource: &mut Resource, file: &ScriptFile) -> Result<(), String> {
        if resource.js.is_none() {
            let mut context = Context::default();
            // A loop runs at most this many iterations (about the Lua budget's worth).
            let iterations = (self.shared.budget.as_millis() as u64).max(10) * 20_000;
            context.runtime_limits_mut().set_loop_iteration_limit(iterations);
            context.runtime_limits_mut().set_recursion_limit(JS_RECURSION_LIMIT);
            context
                .register_global_callable(js_string!("__lmp_host"), 2, NativeFunction::from_fn_ptr(js_host))
                .map_err(|error| error.to_string())?;
            context
                .register_global_callable(js_string!("__lmp_now"), 0, NativeFunction::from_fn_ptr(js_now))
                .map_err(|error| error.to_string())?;
            let functions = serde_json::to_string(&self.exposed_functions()).unwrap_or_else(|_| "[]".into());
            let global = context.global_object();
            global
                .set(js_string!("__lmp_functions"), JsValue::from(js_string!(functions.as_str())), false, &mut context)
                .map_err(|error| error.to_string())?;
            global
                .set(js_string!("__lmp_side"), JsValue::from(js_string!(self.shared.side.name())), false, &mut context)
                .map_err(|error| error.to_string())?;
            resource.js = Some(context);
            let js = resource.js.as_mut().unwrap();
            with_context(&mut self.shared, host, &resource.name, || {
                js.eval(Source::from_bytes(JS_PRELUDE)).map(|_| ())
            })
            .map_err(|error| format!("JavaScript runtime: {error}"))?;
        }
        let js = resource.js.as_mut().unwrap();
        let path = format!("{}/{}", resource.name, file.path);
        with_context(&mut self.shared, host, &resource.name, || {
            js.eval(Source::from_bytes(file.source.as_str())).map(|_| ())
        })
        .map_err(|error| format!("{path}: {error}"))
    }
}

fn now_ms() -> u64 {
    CONTEXT.with(|stack| {
        stack
            .borrow()
            .last()
            .map(|context| unsafe { (*context.shared).clock.elapsed().as_millis() as u64 })
            .unwrap_or(0)
    })
}

/// Runs `f` with the host and shared state reachable from native callbacks.
fn with_context<R>(shared: &mut Shared, host: &mut dyn Host, resource: &str, f: impl FnOnce() -> R) -> R {
    // SAFETY: the pointers are only used by callbacks that run inside `f`,
    // while `shared` and `host` are borrowed here and not touched otherwise.
    let host: *mut (dyn Host + '_) = host;
    let host: *mut (dyn Host + 'static) = unsafe { std::mem::transmute(host) };
    let deadline = Instant::now() + shared.budget;
    CONTEXT.with(|stack| {
        stack.borrow_mut().push(CallContext {
            host,
            shared: shared as *mut Shared,
            resource: resource.to_string(),
            deadline,
        })
    });
    let result = f();
    CONTEXT.with(|stack| {
        stack.borrow_mut().pop();
    });
    result
}

/// A host function call from a script.
fn host_call(name: &str, args: Vec<Value>) -> Result<Value, String> {
    let (host, shared, resource) = CONTEXT.with(|stack| {
        stack
            .borrow()
            .last()
            .map(|context| (context.host, context.shared, context.resource.clone()))
    })
    .ok_or_else(|| "no script is running".to_string())?;
    // SAFETY: see `with_context`.
    let host = unsafe { &mut *host };
    let shared = unsafe { &mut *shared };
    let size = serde_json::to_string(&args).map(|text| text.len()).unwrap_or(usize::MAX);
    if size > MAX_ARGS_BYTES {
        return Err(format!("{name}: arguments are {size} bytes; the limit is {MAX_ARGS_BYTES}"));
    }
    let text = |index: usize| -> String {
        match args.get(index) {
            Some(Value::String(text)) => text.clone(),
            Some(other) => other.to_string(),
            None => String::new(),
        }
    };
    match name {
        "log" => {
            host.log(&resource, Level::parse(&text(0)), &text(1));
            Ok(Value::Null)
        }
        "getResourceName" => Ok(Value::String(resource)),
        "emit" => {
            let event = text(0);
            if event.is_empty() {
                return Err("emit expects an event name".into());
            }
            shared.pending.push((event, args.into_iter().skip(1).collect()));
            Ok(Value::Null)
        }
        "emitClient" if shared.side == Side::Server => {
            let event = text(0);
            let target = args.get(1).and_then(Value::as_i64).unwrap_or(-1);
            if event.is_empty() {
                return Err("emitClient expects (name, target, ...)".into());
            }
            host.send_net(&resource, &event, target, args.into_iter().skip(2).collect());
            Ok(Value::Null)
        }
        "emitServer" if shared.side == Side::Client => {
            let event = text(0);
            if event.is_empty() {
                return Err("emitServer expects (name, ...)".into());
            }
            host.send_net(&resource, &event, 0, args.into_iter().skip(1).collect());
            Ok(Value::Null)
        }
        "registerCommand" => {
            let command = text(0).trim_start_matches('/').to_ascii_lowercase();
            if command.is_empty() || command.len() > 32 || !command.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                return Err(format!("registerCommand: bad command name {command:?}"));
            }
            let restricted = args.get(1).and_then(Value::as_bool).unwrap_or(false);
            if let Some(existing) = shared.commands.get(&command) {
                if existing.resource != resource {
                    return Err(format!("command /{command} already belongs to {}", existing.resource));
                }
            }
            shared.commands.insert(
                command.clone(),
                CommandInfo {
                    resource: resource.clone(),
                    restricted,
                },
            );
            host.command_registered(&resource, &command, restricted);
            Ok(Value::Null)
        }
        _ if shared.functions.iter().any(|function| function == name) => host.call(&resource, name, &args),
        _ => Err(format!("unknown function {name}")),
    }
}

fn args_to_lua(lua: &Lua, args: &[Value]) -> mlua::Result<mlua::Table> {
    let table = lua.create_table_with_capacity(args.len(), 1)?;
    let options = SerializeOptions::new().serialize_none_to_null(false).serialize_unit_to_null(false);
    for (index, value) in args.iter().enumerate() {
        table.raw_set(index + 1, lua.to_value_with(value, options)?)?;
    }
    table.raw_set("n", args.len())?;
    Ok(table)
}

fn js_host(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let name = args.get_or_undefined(0).to_string(context)?.to_std_string_escaped();
    let json = args.get_or_undefined(1).to_string(context)?.to_std_string_escaped();
    let values: Vec<Value> = serde_json::from_str(&json).unwrap_or_default();
    match host_call(&name, values) {
        Ok(Value::Null) => Ok(JsValue::from(js_string!(""))),
        Ok(value) => {
            let text = serde_json::to_string(&value).unwrap_or_default();
            Ok(JsValue::from(js_string!(text.as_str())))
        }
        Err(error) => Err(boa_engine::JsNativeError::error().with_message(error).into()),
    }
}

fn js_now(_this: &JsValue, _args: &[JsValue], _context: &mut Context) -> JsResult<JsValue> {
    Ok(JsValue::from(now_ms() as f64))
}

#[cfg(test)]
mod tests;
