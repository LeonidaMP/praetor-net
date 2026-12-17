//! The protocol-8 Hello must carry the launcher's account session token on
//! the Praetor game path, or a database-backed server rejects every client.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use pnet_core::client::{Client, ClientEvent, Protocol};
use pnet_core::crypto;
use pnet_core::game_backend::{AppFrame, GameBackend, JoinTicket};
use pnet_core::proto::{KIND_APP8, KIND_WELCOME8};
use pnet_core::proto8;
use pnet_core::server::{Server, ServerConfig};

#[derive(Default)]
struct AccountsBackend {
    token: Mutex<Option<String>>,
}

impl GameBackend for AccountsBackend {
    fn join(&self, _slot: u32, name: &str, token: &str) -> Result<JoinTicket, String> {
        if token.trim().is_empty() {
            return Err("sign in to an account".into());
        }
        *self.token.lock().unwrap() = Some(token.to_string());
        Ok(JoinTicket {
            player_id: 1,
            name: name.to_string(),
            welcome: proto8::welcome(1, 20, 20, "Test"),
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
        if player_id == 0 {
            None
        } else {
            Some(proto8::welcome(player_id, 20, 20, "Test"))
        }
    }

    fn snapshot(&self, _player_id: u64) -> Option<Vec<u8>> {
        None
    }

    fn tick(&self) -> Vec<AppFrame> {
        Vec::new()
    }

    fn periodic(&self) -> Vec<AppFrame> {
        Vec::new()
    }

    fn label(&self) -> &'static str {
        "test"
    }
}

fn wait_welcome(client: &mut Client, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        for event in client.tick(start.elapsed().as_millis() as u64) {
            if let ClientEvent::App { kind, .. } = event {
                if kind == KIND_WELCOME8 {
                    return true;
                }
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    false
}

#[test]
fn game_hello_sends_the_session_token_and_rejects_an_empty_one() {
    let dir = std::env::temp_dir().join(format!(
        "pnet-session-token-{}-{:?}",
        std::process::id(),
        thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (public, secret) = crypto::keygen(&dir).unwrap();
    let backend = Arc::new(AccountsBackend::default());
    let cfg = ServerConfig {
        bind: "127.0.0.1".into(),
        port: 0,
        protocol: Protocol::Game,
        max_sessions: 8,
        tick_hz: 20,
        snapshot_hz: 20,
        seconds: 8,
        quiet: true,
        backend: Some(backend.clone()),
        ..Default::default()
    };
    let server = Server::new(cfg, crypto::load_secret(&secret).unwrap()).unwrap();
    let addr: SocketAddr = server.local_addr().unwrap();
    thread::spawn(move || {
        let _ = server.run();
    });
    let public = crypto::load_public(&public).unwrap();

    let mut anonymous = Client::new(&public, addr, "Alice", Protocol::Game).unwrap();
    let start = Instant::now();
    let mut kick_reason = None;
    while start.elapsed() < Duration::from_millis(600) && kick_reason.is_none() {
        for event in anonymous.tick(start.elapsed().as_millis() as u64) {
            if let ClientEvent::App { kind, data } = event {
                assert_ne!(
                    kind, KIND_WELCOME8,
                    "the server welcomed a client with no account session token"
                );
                if kind == KIND_APP8 {
                    if let Ok(proto8::ServerMessage::Kick { reason }) =
                        bincode::deserialize::<proto8::ServerMessage>(&data)
                    {
                        kick_reason = Some(reason);
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(kick_reason.as_deref(), Some("sign in to an account"));
    assert!(backend.token.lock().unwrap().is_none());

    let token = "a".repeat(64);
    let mut signed_in = Client::new(&public, addr, "Alice", Protocol::Game).unwrap();
    signed_in.set_session_token(token.clone());
    assert!(
        wait_welcome(&mut signed_in, Duration::from_secs(5)),
        "the server did not welcome a client with a session token"
    );
    assert_eq!(
        backend.token.lock().unwrap().as_deref(),
        Some(token.as_str())
    );
}
