//! Loopback-only, bearer-token admin API.
//!
//! The API never returns or logs player IP addresses. The server is authoritative
//! for every kick, ban, join policy change and economy mutation.

use crate::auth;
use crate::companion::{self, VoiceError, VoiceRoom};
use crate::database::Database;
use crate::protocol::Vec3;
use crate::state::Core;
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{create_dir_all, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Method, Request, Response, Server};

#[derive(Clone, Debug)]
pub struct AdminConfig {
    pub bind: String,
    pub port: u16,
    pub token: String,
    pub audit_path: PathBuf,
}

#[derive(Serialize)]
struct AuditEntry {
    timestamp_ms: u64,
    action: String,
    target: String,
    reason: String,
}

pub fn start(
    core: Arc<Mutex<Core>>,
    config: AdminConfig,
    auth_db: Option<Database>,
    session_cache: Option<Arc<Mutex<auth::SessionCache>>>,
) -> std::io::Result<thread::JoinHandle<()>> {
    let server = Server::http(format!("{}:{}", config.bind, config.port))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::AddrInUse, e.to_string()))?;
    tracing::info!(
        "admin API listening on http://{}:{} (loopback/bearer-token)",
        config.bind,
        config.port
    );
    Ok(thread::spawn(move || {
        let mut auth_attempts: HashMap<String, (Instant, u32)> = HashMap::new();
        let mut chat_attempts: HashMap<u64, (Instant, u32)> = HashMap::new();
        let mut signal_attempts: HashMap<u64, (Instant, u32)> = HashMap::new();
        let mut companion_voice = VoiceRoom::new();
        for request in server.incoming_requests() {
            handle(
                request,
                &core,
                &config,
                auth_db.as_ref(),
                session_cache.as_ref(),
                &mut auth_attempts,
                &mut chat_attempts,
                &mut signal_attempts,
                &mut companion_voice,
            );
        }
    }))
}

fn handle(
    mut request: Request,
    core: &Arc<Mutex<Core>>,
    config: &AdminConfig,
    auth_db: Option<&Database>,
    session_cache: Option<&Arc<Mutex<auth::SessionCache>>>,
    auth_attempts: &mut HashMap<String, (Instant, u32)>,
    chat_attempts: &mut HashMap<u64, (Instant, u32)>,
    signal_attempts: &mut HashMap<u64, (Instant, u32)>,
    companion_voice: &mut VoiceRoom,
) {
    let method = request.method().clone();
    let path = request.url().split('?').next().unwrap_or("").to_string();

    // Public account routes. The admin token is not needed here, but the
    // server must have a database and each IP gets a small attempt budget.
    if method == Method::Post
        && matches!(
            path.as_str(),
            "/v1/auth/register"
                | "/v1/auth/login"
                | "/v1/auth/refresh"
                | "/v1/auth/check"
        )
    {
        let (Some(database), Some(session_cache)) = (auth_db, session_cache) else {
            respond(
                request,
                503,
                json!({"ok": false, "error": "account storage is not configured"}),
            );
            return;
        };
        let client = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("X-Real-IP"))
            .map(|header| header.value.as_str().to_string())
            .or_else(|| {
                request
                    .remote_addr()
                    .map(|address| address.ip().to_string())
            })
            .unwrap_or_else(|| "unknown".to_string());
        if !auth_allowed(auth_attempts, &client) {
            respond(
                request,
                429,
                json!({"ok": false, "error": "too many attempts; wait a minute"}),
            );
            return;
        }
        let mut body = String::new();
        if request
            .as_reader()
            .take(8192)
            .read_to_string(&mut body)
            .is_err()
        {
            respond(request, 400, json!({"ok": false, "error": "invalid body"}));
            return;
        }
        let value: Value = if body.trim().is_empty() {
            json!({})
        } else {
            match serde_json::from_str(&body) {
                Ok(value) => value,
                Err(_) => {
                    respond(request, 400, json!({"ok": false, "error": "invalid json"}));
                    return;
                }
            }
        };
        let old_token = if matches!(path.as_str(), "/v1/auth/refresh" | "/v1/auth/check") {
            bearer_token(&request)
        } else {
            None
        };
        let result = match path.as_str() {
            "/v1/auth/register" => {
                let username = value.get("username").and_then(Value::as_str).unwrap_or("");
                let password = value.get("password").and_then(Value::as_str).unwrap_or("");
                let display = value
                    .get("displayName")
                    .and_then(Value::as_str)
                    .filter(|name| !name.trim().is_empty())
                    .unwrap_or(username);
                auth::register(database, username, password, display)
            }
            "/v1/auth/login" => {
                let username = value.get("username").and_then(Value::as_str).unwrap_or("");
                let password = value.get("password").and_then(Value::as_str).unwrap_or("");
                auth::login(database, username, password)
            }
            "/v1/auth/check" => match old_token.clone() {
                Some(token) => auth::check(database, &token),
                None => {
                    respond(
                        request,
                        401,
                        json!({"ok": false, "error": "missing session token"}),
                    );
                    return;
                }
            },
            _ => match old_token.clone() {
                Some(token) => auth::refresh(database, &token),
                None => {
                    respond(
                        request,
                        401,
                        json!({"ok": false, "error": "missing session token"}),
                    );
                    return;
                }
            },
        };
        match result {
            Ok(session) => {
                {
                    let mut cache = session_cache.lock();
                    if path == "/v1/auth/refresh" {
                        if let Some(old_token) = &old_token {
                            cache.remove(old_token);
                        }
                    }
                    cache.insert(&session);
                }
                respond(
                    request,
                    200,
                    json!({
                        "ok": true,
                        "token": session.token,
                        "username": session.username,
                        "displayName": session.display_name,
                        "expiresAt": session.expires_at_ms,
                    }),
                )
            }
            Err(error) => respond(
                request,
                error.status(),
                json!({"ok": false, "error": error.message()}),
            ),
        }
        return;
    }

    // Companion routes use their own session checks (or none for public
    // reads) and never accept the admin token.
    if path.starts_with("/v1/companion/") {
        handle_companion(
            request,
            method,
            core,
            session_cache,
            chat_attempts,
            signal_attempts,
            companion_voice,
        );
        return;
    }

    let authorized = request.headers().iter().any(|h| {
        h.field.equiv("Authorization")
            && h.value.as_str().strip_prefix("Bearer ").is_some_and(|got| secret_eq(got, &config.token))
    });
    if !authorized {
        respond(request, 401, json!({"ok": false, "error": "unauthorized"}));
        return;
    }

    let mut body = String::new();
    if method == Method::Post {
        if request.as_reader().read_to_string(&mut body).is_err() {
            respond(request, 400, json!({"ok": false, "error": "invalid body"}));
            return;
        }
    }
    let value: Value = if body.trim().is_empty() {
        json!({})
    } else {
        match serde_json::from_str(&body) {
            Ok(value) => value,
            Err(_) => {
                respond(request, 400, json!({"ok": false, "error": "invalid json"}));
                return;
            }
        }
    };

    if method == Method::Get && path == "/v1/health" {
        let core = core.lock();
        respond(
            request,
            200,
            json!({
                "ok": true,
                "server": core.server_name,
                "players": core.player_count(),
                "vehicles": core.vehicle_count(),
                "tick": core.current_tick(),
                "protocol": crate::protocol::PROTOCOL_VERSION,
                "npcs": core.npc_count(),
                "npc": core.npc_stats(),
                "anticheat": core.stats(),
            }),
        );
        return;
    }

    if method == Method::Get && path == "/v1/joins" {
        let core = core.lock();
        respond(
            request,
            200,
            json!({
                "ok": true,
                "allowlist_only": core.allowlist_only(),
                "allowed": core.allowed_name_count(),
                "blocked": core.blocked_name_count(),
            }),
        );
        return;
    }

    if method == Method::Get && path == "/v1/audit" {
        let limit = request
            .url()
            .split_once("lines=")
            .and_then(|(_, value)| value.split('&').next())
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(50)
            .clamp(1, 200);
        respond(
            request,
            200,
            json!({"ok": true, "entries": audit_tail(&config.audit_path, limit)}),
        );
        return;
    }

    if method == Method::Get && path == "/v1/players" {
        let core = core.lock();
        respond(
            request,
            200,
            json!({"ok": true, "players": core.players_view()}),
        );
        return;
    }

    if method == Method::Get && path == "/v1/characters" {
        let core = core.lock();
        match core.character_rows(200) {
            Ok(characters) => respond(request, 200, json!({"ok": true, "characters": characters})),
            Err(error) => respond(request, 503, json!({"ok": false, "error": error})),
        }
        return;
    }

    if method == Method::Get && path == "/v1/vehicles" {
        let core = core.lock();
        respond(
            request,
            200,
            json!({"ok": true, "vehicles": core.vehicle_snapshots()}),
        );
        return;
    }

    if method == Method::Post {
        if let Some(id) = path
            .strip_prefix("/v1/players/")
            .and_then(|rest| rest.strip_suffix("/kick"))
            .and_then(|id| id.parse::<u64>().ok())
        {
            let reason = reason_from(&value);
            let ok = core.lock().admin_kick(id);
            audit(config, "kick", id.to_string(), &reason);
            respond(request, if ok { 200 } else { 404 }, json!({"ok": ok}));
            return;
        }
        if let Some(id) = path
            .strip_prefix("/v1/players/")
            .and_then(|rest| rest.strip_suffix("/ban"))
            .and_then(|id| id.parse::<u64>().ok())
        {
            let reason = reason_from(&value);
            let ok = core.lock().admin_ban(id);
            audit(config, "ban", id.to_string(), &reason);
            respond(request, if ok { 200 } else { 404 }, json!({"ok": ok}));
            return;
        }
        if path == "/v1/joins/allow" || path == "/v1/joins/block" {
            let Some(name) = value.get("name").and_then(Value::as_str) else {
                respond(request, 400, json!({"ok": false, "error": "name required"}));
                return;
            };
            let allowed = path.ends_with("allow");
            let ok = if allowed {
                core.lock().admin_allow(name)
            } else {
                core.lock().admin_block(name)
            };
            audit(
                config,
                if allowed { "join_allow" } else { "join_block" },
                name.to_string(),
                &reason_from(&value),
            );
            respond(request, if ok { 200 } else { 400 }, json!({"ok": ok}));
            return;
        }
        if path == "/v1/joins/allowlist-mode" {
            let enabled = value
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            core.lock().set_allowlist_only(enabled);
            audit(
                config,
                "allowlist_mode",
                enabled.to_string(),
                "admin toggle",
            );
            respond(request, 200, json!({"ok": true, "enabled": enabled}));
            return;
        }
        if path == "/v1/vehicles/spawn" {
            let model = value
                .get("model")
                .and_then(|model| {
                    model
                        .as_u64()
                        .or_else(|| model.as_str().and_then(crate::protocol::parse_model_key))
                })
                .unwrap_or(0);
            let position = value
                .get("position")
                .map(|p| Vec3 {
                    x: p.get("x").and_then(Value::as_f64).unwrap_or(0.0) as f32,
                    y: p.get("y").and_then(Value::as_f64).unwrap_or(0.0) as f32,
                    z: p.get("z").and_then(Value::as_f64).unwrap_or(0.0) as f32,
                })
                .unwrap_or_default();
            let vehicle = core.lock().spawn_vehicle(model, position);
            let ok = vehicle.is_some();
            if let Some(vehicle) = &vehicle {
                audit(
                    config,
                    "vehicle_spawn",
                    vehicle.id.to_string(),
                    &format!("model {model:016x}"),
                );
            }
            respond(
                request,
                if ok { 200 } else { 409 },
                json!({"ok": ok, "vehicle": vehicle}),
            );
            return;
        }
        if path == "/v1/economy/grant" {
            let Some(player_id) = value.get("playerId").and_then(Value::as_u64) else {
                respond(
                    request,
                    400,
                    json!({"ok": false, "error": "playerId required"}),
                );
                return;
            };
            let amount = value.get("amount").and_then(Value::as_i64).unwrap_or(0);
            let ok = core.lock().economy_grant(player_id, amount);
            audit(
                config,
                "economy_grant",
                player_id.to_string(),
                &format!("amount {amount}"),
            );
            respond(request, if ok { 200 } else { 400 }, json!({"ok": ok}));
            return;
        }
        if path == "/v1/economy/transfer" {
            let from = value.get("from").and_then(Value::as_u64).unwrap_or(0);
            let to = value.get("to").and_then(Value::as_u64).unwrap_or(0);
            let amount = value.get("amount").and_then(Value::as_i64).unwrap_or(0);
            let ok = core.lock().economy_transfer(from, to, amount);
            audit(
                config,
                "economy_transfer",
                format!("{from}->{to}"),
                &format!("amount {amount}"),
            );
            respond(request, if ok { 200 } else { 400 }, json!({"ok": ok}));
            return;
        }
    }

    respond(request, 404, json!({"ok": false, "error": "not found"}));
}

const COMPANION_CHAT_BURST: u32 = 8;
const COMPANION_CHAT_WINDOW: Duration = Duration::from_secs(10);
const COMPANION_SIGNAL_BURST: u32 = 120;
const COMPANION_SIGNAL_WINDOW: Duration = Duration::from_secs(10);
const COMPANION_BODY_LIMIT: usize = 4 * 1024;
const COMPANION_SIGNAL_LIMIT: usize = 48 * 1024;

/// Public and session-authenticated endpoints for the separate companion web
/// client. The admin bearer token is never accepted here. These routes never
/// touch the game process; they read the shared chat log and carry WebRTC
/// voice signals between companion browsers.
fn handle_companion(
    mut request: Request,
    method: Method,
    core: &Arc<Mutex<Core>>,
    session_cache: Option<&Arc<Mutex<auth::SessionCache>>>,
    chat_attempts: &mut HashMap<u64, (Instant, u32)>,
    signal_attempts: &mut HashMap<u64, (Instant, u32)>,
    voice: &mut VoiceRoom,
) {
    let url = request.url().to_string();
    let path = url.split('?').next().unwrap_or("").to_string();

    if method == Method::Get && path == "/v1/companion/status" {
        let (server, player_count, players) = {
            let core = core.lock();
            (
                core.server_name.clone(),
                core.player_count(),
                core.companion_players(),
            )
        };
        respond(
            request,
            200,
            json!({
                "ok": true,
                "server": server,
                "playerCount": player_count,
                "players": players,
            }),
        );
        return;
    }

    if method == Method::Get && path == "/v1/companion/chat" {
        let after = query_param(&url, "after")
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        let (server, player_count, messages, latest_id) = {
            let core = core.lock();
            (
                core.server_name.clone(),
                core.player_count(),
                core.companion_chat_since(after),
                core.companion_chat_latest_id(),
            )
        };
        respond(
            request,
            200,
            json!({
                "ok": true,
                "server": server,
                "playerCount": player_count,
                "messages": messages,
                "latestId": latest_id,
            }),
        );
        return;
    }

    if method == Method::Get && path == "/v1/companion/voice/config" {
        respond(
            request,
            200,
            json!({
                "ok": true,
                "iceServers": companion::ice_servers(),
                "maxParticipants": companion::MAX_VOICE_PEERS,
                "ttlSeconds": companion::VOICE_TTL_MS / 1_000,
            }),
        );
        return;
    }

    if method == Method::Get && path == "/v1/companion/me" {
        let identity = match companion_auth(&request, session_cache) {
            Ok(identity) => identity,
            Err((status, error)) => {
                respond(request, status, json!({"ok": false, "error": error}));
                return;
            }
        };
        respond(
            request,
            200,
            json!({
                "ok": true,
                "username": identity.username,
                "displayName": identity.display_name,
            }),
        );
        return;
    }

    if method == Method::Post && path == "/v1/companion/chat" {
        let identity = match companion_auth(&request, session_cache) {
            Ok(identity) => identity,
            Err((status, error)) => {
                respond(request, status, json!({"ok": false, "error": error}));
                return;
            }
        };
        let value = match read_companion_json(&mut request, COMPANION_BODY_LIMIT) {
            Ok(value) => value,
            Err((status, error)) => {
                respond(request, status, json!({"ok": false, "error": error}));
                return;
            }
        };
        let text = value.get("text").and_then(Value::as_str).unwrap_or("");
        if !companion_rate_allowed(
            chat_attempts,
            identity.account_id,
            COMPANION_CHAT_BURST,
            COMPANION_CHAT_WINDOW,
        ) {
            respond(
                request,
                429,
                json!({"ok": false, "error": "too many messages; wait a few seconds"}),
            );
            return;
        }
        let entry = core
            .lock()
            .companion_chat_post(&identity.display_name, text);
        match entry {
            Some(message) => respond(request, 200, json!({"ok": true, "message": message})),
            None => respond(
                request,
                400,
                json!({"ok": false, "error": "message is empty or too long"}),
            ),
        }
        return;
    }

    if method == Method::Post && path == "/v1/companion/voice/join" {
        let identity = match companion_auth(&request, session_cache) {
            Ok(identity) => identity,
            Err((status, error)) => {
                respond(request, status, json!({"ok": false, "error": error}));
                return;
            }
        };
        let value = match read_companion_json(&mut request, COMPANION_BODY_LIMIT) {
            Ok(value) => value,
            Err((status, error)) => {
                respond(request, status, json!({"ok": false, "error": error}));
                return;
            }
        };
        let conn_id = value.get("connId").and_then(Value::as_str).unwrap_or("");
        let muted = value.get("muted").and_then(Value::as_bool).unwrap_or(false);
        let display = if identity.display_name.trim().is_empty() {
            &identity.username
        } else {
            &identity.display_name
        };
        match voice.join(
            conn_id,
            identity.account_id,
            display,
            muted,
            companion::now_ms(),
        ) {
            Ok(outcome) => respond(
                request,
                200,
                json!({
                    "ok": true,
                    "connId": conn_id,
                    "peers": outcome.peers,
                    "after": outcome.after,
                    "iceServers": companion::ice_servers(),
                    "maxParticipants": companion::MAX_VOICE_PEERS,
                }),
            ),
            Err(error) => {
                let (status, message) = voice_error(error);
                respond(request, status, json!({"ok": false, "error": message}));
            }
        }
        return;
    }

    if method == Method::Get && path == "/v1/companion/voice/poll" {
        let identity = match companion_auth(&request, session_cache) {
            Ok(identity) => identity,
            Err((status, error)) => {
                respond(request, status, json!({"ok": false, "error": error}));
                return;
            }
        };
        let conn_id = query_param(&url, "connId").unwrap_or_default();
        let after = query_param(&url, "after")
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        match voice.poll(&conn_id, identity.account_id, after, companion::now_ms()) {
            Ok(outcome) => respond(
                request,
                200,
                json!({
                    "ok": true,
                    "peers": outcome.peers,
                    "signals": outcome.signals,
                    "after": outcome.after,
                }),
            ),
            Err(error) => {
                let (status, message) = voice_error(error);
                respond(request, status, json!({"ok": false, "error": message}));
            }
        }
        return;
    }

    if method == Method::Post && path == "/v1/companion/voice/update" {
        let identity = match companion_auth(&request, session_cache) {
            Ok(identity) => identity,
            Err((status, error)) => {
                respond(request, status, json!({"ok": false, "error": error}));
                return;
            }
        };
        let value = match read_companion_json(&mut request, COMPANION_BODY_LIMIT) {
            Ok(value) => value,
            Err((status, error)) => {
                respond(request, status, json!({"ok": false, "error": error}));
                return;
            }
        };
        let conn_id = value.get("connId").and_then(Value::as_str).unwrap_or("");
        let muted = value.get("muted").and_then(Value::as_bool).unwrap_or(false);
        match voice.set_muted(conn_id, identity.account_id, muted, companion::now_ms()) {
            Ok(()) => respond(request, 200, json!({"ok": true, "muted": muted})),
            Err(error) => {
                let (status, message) = voice_error(error);
                respond(request, status, json!({"ok": false, "error": message}));
            }
        }
        return;
    }

    if method == Method::Post && path == "/v1/companion/voice/signal" {
        let identity = match companion_auth(&request, session_cache) {
            Ok(identity) => identity,
            Err((status, error)) => {
                respond(request, status, json!({"ok": false, "error": error}));
                return;
            }
        };
        if !companion_rate_allowed(
            signal_attempts,
            identity.account_id,
            COMPANION_SIGNAL_BURST,
            COMPANION_SIGNAL_WINDOW,
        ) {
            respond(
                request,
                429,
                json!({"ok": false, "error": "too many voice signals; wait a second"}),
            );
            return;
        }
        let value = match read_companion_json(&mut request, COMPANION_SIGNAL_LIMIT) {
            Ok(value) => value,
            Err((status, error)) => {
                respond(request, status, json!({"ok": false, "error": error}));
                return;
            }
        };
        let conn_id = value.get("connId").and_then(Value::as_str).unwrap_or("");
        let to = value.get("to").and_then(Value::as_str).unwrap_or("");
        let kind = value.get("kind").and_then(Value::as_str).unwrap_or("");
        let Some(data) = value.get("data").cloned() else {
            respond(
                request,
                400,
                json!({"ok": false, "error": "invalid voice signal"}),
            );
            return;
        };
        match voice.signal(
            conn_id,
            identity.account_id,
            to,
            kind,
            data,
            companion::now_ms(),
        ) {
            Ok(id) => respond(request, 200, json!({"ok": true, "id": id})),
            Err(VoiceError::NotFound) => respond(
                request,
                404,
                json!({"ok": false, "error": "voice peer has left"}),
            ),
            Err(error) => {
                let (status, message) = voice_error(error);
                respond(request, status, json!({"ok": false, "error": message}));
            }
        }
        return;
    }

    if method == Method::Post && path == "/v1/companion/voice/leave" {
        let identity = match companion_auth(&request, session_cache) {
            Ok(identity) => identity,
            Err((status, error)) => {
                respond(request, status, json!({"ok": false, "error": error}));
                return;
            }
        };
        let value = match read_companion_json(&mut request, COMPANION_BODY_LIMIT) {
            Ok(value) => value,
            Err((status, error)) => {
                respond(request, status, json!({"ok": false, "error": error}));
                return;
            }
        };
        let conn_id = value.get("connId").and_then(Value::as_str).unwrap_or("");
        voice.leave(conn_id, identity.account_id);
        respond(request, 200, json!({"ok": true}));
        return;
    }

    respond(
        request,
        404,
        json!({"ok": false, "error": "not found"}),
    );
}

fn companion_auth(
    request: &Request,
    session_cache: Option<&Arc<Mutex<auth::SessionCache>>>,
) -> Result<auth::Identity, (u16, String)> {
    let Some(cache) = session_cache else {
        return Err((
            503,
            "account storage is not configured".to_string(),
        ));
    };
    let Some(token) = bearer_token(request) else {
        return Err((401, "sign in to use this feature".to_string()));
    };
    cache
        .lock()
        .verify(&token)
        .map_err(|error| (error.status(), error.message()))
}

fn read_companion_json(
    request: &mut Request,
    limit: usize,
) -> Result<Value, (u16, &'static str)> {
    let mut body = String::new();
    request
        .as_reader()
        .take(limit as u64 + 1)
        .read_to_string(&mut body)
        .map_err(|_| (400, "invalid body"))?;
    if body.len() > limit {
        return Err((413, "request is too large"));
    }
    if body.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(&body).map_err(|_| (400, "invalid json"))
}

fn companion_rate_allowed(
    attempts: &mut HashMap<u64, (Instant, u32)>,
    account_id: u64,
    burst: u32,
    window: Duration,
) -> bool {
    let now = Instant::now();
    if attempts.len() > 4096 {
        attempts.clear();
    }
    let entry = attempts.entry(account_id).or_insert((now, 0));
    if now.duration_since(entry.0) >= window {
        *entry = (now, 0);
    }
    entry.1 += 1;
    entry.1 <= burst
}

fn voice_error(error: VoiceError) -> (u16, &'static str) {
    match error {
        VoiceError::Invalid => (400, "invalid voice request"),
        VoiceError::NotFound => (410, "voice session ended"),
        VoiceError::AlreadyJoined => (
            409,
            "voice is already open in another tab or still closing; wait a few seconds",
        ),
        VoiceError::Full => (409, "the voice room is full"),
        VoiceError::TooLarge => (413, "voice signal is too large"),
    }
}

fn query_param(url: &str, key: &str) -> Option<String> {
    let (_, query) = url.split_once('?')?;
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then(|| value.to_string())
    })
}

fn bearer_token(request: &Request) -> Option<String> {
    request
        .headers()
        .iter()
        .find(|header| header.field.equiv("Authorization"))
        .and_then(|header| header.value.as_str().strip_prefix("Bearer "))
        .map(|token| token.trim().to_string())
        .filter(|token| !token.is_empty())
}

/// Twenty account requests per minute per client address. The game server's
/// auth port is loopback-only; nginx supplies the real address in X-Real-IP.
fn auth_allowed(attempts: &mut HashMap<String, (Instant, u32)>, client: &str) -> bool {
    let now = Instant::now();
    if attempts.len() > 4096 {
        attempts.clear();
    }
    let entry = attempts.entry(client.to_string()).or_insert((now, 0));
    if now.duration_since(entry.0).as_secs() >= 60 {
        *entry = (now, 0);
    }
    entry.1 += 1;
    entry.1 <= 20
}

fn reason_from(value: &Value) -> String {
    value
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("admin action")
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

fn respond(request: Request, status: u16, value: Value) {
    let body = value.to_string();
    let content_type =
        Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).expect("static header");
    let cache = Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]).expect("static header");
    let nosniff = Header::from_bytes(&b"X-Content-Type-Options"[..], &b"nosniff"[..])
        .expect("static header");
    let response = Response::from_string(body)
        .with_status_code(status)
        .with_header(content_type)
        .with_header(cache)
        .with_header(nosniff);
    let _ = request.respond(response);
}

fn audit_tail(path: &std::path::Path, limit: usize) -> Vec<Value> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut entries: Vec<Value> = text
        .lines()
        .rev()
        .take(limit)
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    entries.reverse();
    entries
}

fn audit(config: &AdminConfig, action: &str, target: String, reason: &str) {
    let entry = AuditEntry {
        timestamp_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        action: action.to_string(),
        target,
        reason: reason.to_string(),
    };
    if let Some(parent) = config.audit_path.parent() {
        let _ = create_dir_all(parent);
    }
    if let Ok(line) = serde_json::to_string(&entry) {
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&config.audit_path)
        {
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Constant-time comparison of a presented secret with the expected one (no early exit on the first
/// differing byte, so response timing does not reveal how much of a guess was right).
fn secret_eq(got: &str, expected: &str) -> bool {
    let (a, b) = (got.as_bytes(), expected.as_bytes());
    let mut diff = (a.len() ^ b.len()) as u8 | u8::from(a.len() != b.len());
    for i in 0..a.len().max(b.len()) {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0xff);
    }
    diff == 0
}
