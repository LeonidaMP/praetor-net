//! Single client state machine. The load generator and the tunnel use the
//! same code path, so the 8,000-session test exercises the real handshake,
//! packet protection, replay checks and snapshot decoder.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use socket2::SockRef;

use crate::crypto::{self, ClientHandshake};
use crate::packet::{
    RxKey, TxKey, HDR, TYPE_DATA, TYPE_PATH_CHALLENGE, TYPE_PATH_RESPONSE, TYPE_REL, TYPE_REL_ACK,
};
use crate::proto::{self, DeltaSnapshot, Input, PFrame, Snapshot, Welcome};
use crate::proto10::{self, ClientState, StateDecoder};
use crate::proto8;
use crate::session::{
    decode_rel_ack, decode_rel_sack, encode_rel_ack, encode_rel_sack, ReliableRx, ReliableTx,
    SNAPSHOT_HISTORY,
};
use crate::view::{Applied, RemoteView};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Compact,
    Game,
}

impl Protocol {
    pub fn parse(text: &str) -> Result<Self> {
        match text.to_ascii_lowercase().as_str() {
            "compact" | "pnet" => Ok(Self::Compact),
            "game" | "full" | "protocol8" | "pnet8" => Ok(Self::Game),
            other => bail!("unknown protocol '{other}' (compact|game)"),
        }
    }
}

#[derive(Debug)]
pub enum ClientEvent {
    Welcome(Welcome),
    Welcome8 {
        player_id: u64,
        server_name: String,
    },
    Snapshot,
    Reliable(u8),
    /// One application message exactly as it arrived. `kind` is the pnet kind
    /// (`KIND_SNAPSHOT8`, `KIND_WELCOME8` or `KIND_APP8`) and `data` is the
    /// protocol-8 bincode body without the kind byte.
    App {
        kind: u8,
        data: Vec<u8>,
    },
    /// New protocol 10 state. `npcs` says that this frame carried the NPCs;
    /// otherwise the NPC list is the one already reported.
    State {
        state: Arc<ClientState>,
        npcs: bool,
    },
    Rtt(u32),
    Failed(String),
    /// The server moved this player's authority to another shard. Connect
    /// there and call [`Client::claim`] with these values.
    Transfer(crate::shard::Transfer),
    /// The answer to a claim: 0 claimed, 1 unknown or expired, 2 bad secret.
    Claimed(u8),
}

/// A join without an answer after this long has failed. The server forgets an
/// unfinished handshake after 10 s.
pub const JOIN_TIMEOUT_MS: u64 = 12_000;

pub struct Client {
    pub socket: UdpSocket,
    pub server: SocketAddr,
    pub name: String,
    pub protocol: Protocol,
    pub conn: u32,
    pub player_id: u64,
    pub connected: bool,
    pub welcomed: bool,
    pub failed: bool,
    pub fail_reason: Option<String>,
    pub snapshots: u64,
    pub snapshots8: u64,
    pub inputs_sent: u64,
    pub reliable_in: u64,
    pub peers_seen: u32,
    pub self_pos: Option<[f32; 3]>,
    pub last_sent_input: Option<[f32; 3]>,
    pub last_snapshot: Option<Snapshot>,
    /// Recently applied snapshots. A delta names its exact base, and the base
    /// may be older than the newest applied frame when an ACK was lost. Apply
    /// it to the stored base, never to the newer state: a field can change and
    /// change back, so a diff against the old base omits it.
    snapshot_history: VecDeque<Snapshot>,
    pub welcome: Option<Welcome>,
    pub rtt_ms: u32,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub errors: u64,
    pub ready_ms: u64,
    /// Simulated WAN loss for this test client, in packets per 100,000.
    pub wan_loss_ppm: u32,
    /// Simulated downstream jitter, in milliseconds.
    pub wan_jitter_ms: u32,
    pub wan_dropped: u64,
    pub wan_delayed: u64,
    /// Path challenges answered. The server only switches after one echo.
    pub path_responses: u64,
    /// Delta frames that could not be applied; each sends one NACK.
    pub snapshot_nacks: u64,
    /// Ask for prioritized snapshots (interest-managed, LOD, smoothing).
    pub priority: bool,
    /// The rebuilt remote view when `priority` is on.
    pub view: RemoteView,
    /// Prioritized frames applied.
    pub pframes: u64,
    /// The last transfer order from the server, if any.
    pub transfer: Option<crate::shard::Transfer>,
    /// A claim is in flight: inputs wait for its answer so the server never
    /// creates a second player for this session.
    pub claim_pending: bool,
    pub claim_status: Option<u8>,
    /// Game state bytes after decryption: protocol 9 `Snapshot` and
    /// `NpcSnapshot` messages, or protocol 10 state frames.
    pub state_bytes: u64,
    pub npc_batch_bytes: u64,
    /// Protocol 10 decoder. `None` speaks protocol 9.
    state10: Option<StateDecoder>,

    tx: Option<TxKey>,
    rx: Option<RxKey>,
    handshake: Option<ClientHandshake>,
    confirm: Option<Vec<u8>>,
    last_init_ms: u64,
    last_confirm_ms: u64,
    bad_accepts: u8,
    bad_rejects: u8,
    last_ping_ms: u64,
    ping_sent_ms: u64,
    rel_tx: ReliableTx,
    rel_rx: ReliableRx,
    session_token: String,
    hello_sent: bool,
    connected_ms: u64,
    label: String,
    last_tick_ms: u64,
    frag_msg: u32,
    frags: HashMap<u32, FragSet>,
    wan_rng: u32,
    wan_delay: VecDeque<(u64, Vec<u8>)>,
}

/// Apply a delta to the exact snapshot it names. The client may have newer
/// frames than the base, but applying to the base is the only correct choice.
fn rebase_delta(history: &VecDeque<Snapshot>, delta: &DeltaSnapshot) -> Option<Snapshot> {
    history
        .iter()
        .rev()
        .find(|snapshot| snapshot.tick == delta.base_tick)
        .map(|base| delta.apply(base))
}

/// A snapshot is usable only when its tick is newer than the last one applied.
fn snapshot_is_newer(last: Option<&Snapshot>, tick: u32) -> bool {
    last.map_or(true, |snapshot| tick > snapshot.tick)
}

struct FragSet {
    count: u16,
    total_len: usize,
    parts: Vec<Option<Vec<u8>>>,
    have: usize,
    bytes: usize,
    started_ms: u64,
}

impl Client {
    pub fn new(
        server_pk: &[u8],
        server: SocketAddr,
        name: &str,
        protocol: Protocol,
    ) -> Result<Self> {
        Self::new_with_token(server_pk, server, name, protocol, None)
    }

    /// Join a server that requires a signed join token. Pass `None` for an
    /// open private test server.
    pub fn new_with_token(
        server_pk: &[u8],
        server: SocketAddr,
        name: &str,
        protocol: Protocol,
        join_token: Option<&str>,
    ) -> Result<Self> {
        let bind = if server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind)?;
        socket.set_nonblocking(true)?;
        let sref = SockRef::from(&socket);
        // Protocol-8 snapshots can be several KB. A 32 KB buffer holds only a
        // few when the receive loop is briefly behind, and the kernel drops the
        // rest. Keep enough for a short burst; an 8k load test creates many
        // sockets, so do not make this unbounded.
        let _ = sref.set_recv_buffer_size(256 * 1024);
        let _ = sref.set_send_buffer_size(32 * 1024);
        let hs = crypto::client_init_with_token(server_pk, name, join_token)?;
        let label = crypto::sanitize_name(name);
        let mut client = Self {
            socket,
            server,
            name: label.clone(),
            protocol,
            conn: 0,
            player_id: 0,
            connected: false,
            welcomed: false,
            failed: false,
            fail_reason: None,
            snapshots: 0,
            snapshots8: 0,
            inputs_sent: 0,
            reliable_in: 0,
            peers_seen: 0,
            self_pos: None,
            last_sent_input: None,
            last_snapshot: None,
            snapshot_history: VecDeque::with_capacity(SNAPSHOT_HISTORY),
            welcome: None,
            rtt_ms: 0,
            bytes_in: 0,
            bytes_out: 0,
            errors: 0,
            ready_ms: 0,
            wan_loss_ppm: 0,
            wan_jitter_ms: 0,
            wan_dropped: 0,
            wan_delayed: 0,
            path_responses: 0,
            snapshot_nacks: 0,
            priority: false,
            view: RemoteView::default(),
            pframes: 0,
            transfer: None,
            claim_pending: false,
            claim_status: None,
            state_bytes: 0,
            npc_batch_bytes: 0,
            state10: None,
            tx: None,
            rx: None,
            handshake: Some(hs),
            confirm: None,
            last_init_ms: 0,
            last_confirm_ms: 0,
            bad_accepts: 0,
            bad_rejects: 0,
            last_ping_ms: 0,
            ping_sent_ms: 0,
            rel_tx: ReliableTx::default(),
            rel_rx: ReliableRx::default(),
            session_token: String::new(),
            hello_sent: false,
            connected_ms: 0,
            label,
            last_tick_ms: 0,
            frag_msg: 1,
            frags: HashMap::new(),
            wan_rng: 0,
            wan_delay: VecDeque::new(),
        };
        client.send_init()?;
        Ok(client)
    }

    /// Declare prioritized-snapshot support on every input. The server uses
    /// it only when it runs with prioritized snapshots enabled.
    pub fn set_priority(&mut self, on: bool) {
        self.priority = on;
    }

    /// Claim a transferred player on this (new) shard. Inputs wait until the
    /// server answers with [`ClientEvent::Claimed`].
    pub fn claim(&mut self, player_id: u64, secret: &[u8; 32]) {
        let mut body = Vec::with_capacity(40);
        body.extend_from_slice(&player_id.to_le_bytes());
        body.extend_from_slice(secret);
        self.claim_pending = true;
        self.claim_status = None;
        self.send_reliable(proto::KIND_CLAIM, &body, self.last_tick_ms);
    }

    /// Ask for the protocol 10 state wire. Call it before the first `tick`:
    /// the version goes out with the Hello.
    pub fn set_state_v10(&mut self, enabled: bool) {
        self.state10 = enabled.then(StateDecoder::default);
    }

    /// The protocol 10 decoder, for its counters and the latest state.
    pub fn state_decoder(&self) -> Option<&StateDecoder> {
        self.state10.as_ref()
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    /// Enable a deterministic, client-side WAN simulation for load tests.
    /// Loss applies in both directions; jitter delays received datagrams only.
    pub fn set_wan(&mut self, loss_pct: f64, jitter_ms: u32) {
        self.wan_loss_ppm = (loss_pct.clamp(0.0, 100.0) * 1000.0).round() as u32;
        self.wan_jitter_ms = jitter_ms.min(1_000);
        self.wan_dropped = 0;
        self.wan_delayed = 0;
        self.wan_delay.clear();
        let mut seed = [0u8; 4];
        if getrandom::getrandom(&mut seed).is_err() || seed == [0u8; 4] {
            self.wan_rng = 0x9e37_79b9;
        } else {
            self.wan_rng = u32::from_le_bytes(seed);
        }
    }

    fn wan_rand(&mut self) -> u32 {
        let mut x = self.wan_rng;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.wan_rng = x;
        x
    }

    fn wan_drop(&mut self) -> bool {
        self.wan_loss_ppm > 0 && self.wan_rand() % 100_000 < self.wan_loss_ppm
    }

    fn send_init(&mut self) -> Result<()> {
        let Some(hs) = self.handshake.as_ref() else {
            return Ok(());
        };
        let n = self.socket.send_to(hs.init(), self.server)?;
        self.bytes_out += n as u64;
        Ok(())
    }

    /// Bind a new local UDP socket and keep the session. The next record from
    /// this address triggers a path challenge; the server switches only after
    /// the client echoes the nonce on the new path.
    pub fn rebind(&mut self) -> Result<()> {
        let bind = if self.server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind)?;
        socket.set_nonblocking(true)?;
        let sref = SockRef::from(&socket);
        let _ = sref.set_recv_buffer_size(256 * 1024);
        let _ = sref.set_send_buffer_size(32 * 1024);
        self.socket = socket;
        // A new local port is a new path; the old address must not get traffic.
        self.last_ping_ms = self.last_tick_ms;
        Ok(())
    }

    fn send_confirm(&mut self) -> Result<()> {
        let Some(confirm) = self.confirm.as_ref() else {
            return Ok(());
        };
        let n = self.socket.send_to(confirm, self.server)?;
        self.bytes_out += n as u64;
        Ok(())
    }

    /// Drive timers and receive. Returns events that are useful to a gateway
    /// or a test harness; counters are always updated.
    pub fn tick(&mut self, now_ms: u64) -> Vec<ClientEvent> {
        self.last_tick_ms = now_ms;
        let mut events = Vec::new();
        if self.failed {
            return events;
        }
        if self.handshake.is_some() && now_ms.saturating_sub(self.last_init_ms) >= 250 {
            self.last_init_ms = now_ms;
            if let Err(error) = self.send_init() {
                self.fail(error.to_string(), &mut events);
                return events;
            }
        }
        if self.confirm.is_some()
            && !self.welcomed
            && now_ms.saturating_sub(self.last_confirm_ms) >= 250
        {
            self.last_confirm_ms = now_ms;
            if let Err(error) = self.send_confirm() {
                self.fail(error.to_string(), &mut events);
                return events;
            }
        }
        self.drain(now_ms, &mut events);
        if self.failed {
            return events;
        }
        // Nothing tells a client that its session is gone: the server ignores
        // packets it has no keys for. Say so here, so the game connects again
        // instead of waiting for an answer that cannot come.
        if self.connected
            && !self.welcomed
            && now_ms.saturating_sub(self.connected_ms) > JOIN_TIMEOUT_MS
        {
            self.fail("the server did not answer the join".into(), &mut events);
            return events;
        }
        if self.rel_tx.stalled(now_ms) {
            self.fail("the server stopped confirming messages".into(), &mut events);
            return events;
        }
        self.flush_reliable(now_ms);
        if !self.frags.is_empty() {
            self.frags
                .retain(|_, set| now_ms.saturating_sub(set.started_ms) < 2000);
        }
        if self.welcomed && now_ms.saturating_sub(self.last_ping_ms) >= 1000 {
            self.last_ping_ms = now_ms;
            self.send_ping(now_ms);
        }
        events
    }

    fn fail(&mut self, message: String, events: &mut Vec<ClientEvent>) {
        self.failed = true;
        self.fail_reason = Some(message.clone());
        self.errors += 1;
        events.push(ClientEvent::Failed(message));
    }

    fn drain(&mut self, now_ms: u64, events: &mut Vec<ClientEvent>) {
        let mut due = Vec::new();
        while let Some((due_ms, _)) = self.wan_delay.front() {
            if *due_ms > now_ms {
                break;
            }
            due.push(self.wan_delay.pop_front().expect("checked front").1);
        }
        for mut data in due {
            self.handle_datagram(&mut data, now_ms, events);
        }
        let mut buf = [0u8; 1600];
        // Drain a short burst, not the whole socket: one slow peer must not
        // delay the next peer by an unbounded amount.
        for _ in 0..64 {
            match self.socket.recv_from(&mut buf) {
                Ok((n, from)) => {
                    if from != self.server {
                        continue;
                    }
                    self.bytes_in += n as u64;
                    if self.wan_drop() {
                        self.wan_dropped += 1;
                        continue;
                    }
                    let mut data = buf[..n].to_vec();
                    if self.wan_jitter_ms > 0 {
                        let delay = self.wan_rand() % (self.wan_jitter_ms + 1);
                        if delay == 0 {
                            self.handle_datagram(&mut data, now_ms, events);
                        } else if self.wan_delay.len() >= 4096 {
                            self.wan_dropped += 1;
                        } else {
                            self.wan_delayed += 1;
                            self.wan_delay.push_back((now_ms + delay as u64, data));
                        }
                    } else {
                        self.handle_datagram(&mut data, now_ms, events);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error)
                    if error.kind() == io::ErrorKind::ConnectionReset
                        || error.kind() == io::ErrorKind::ConnectionAborted =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
    }

    fn handle_datagram(&mut self, data: &mut [u8], now_ms: u64, events: &mut Vec<ClientEvent>) {
        if data.len() >= 6 && &data[..4] == b"PNET" {
            if data[5] == crypto::HS_CHALLENGE {
                if let Some(cookie) = crypto::parse_cookie_challenge(data) {
                    let mut ready = false;
                    if let Some(handshake) = self.handshake.as_mut() {
                        handshake.set_cookie(cookie);
                        ready = true;
                    }
                    if ready {
                        self.last_init_ms = now_ms;
                        let _ = self.send_init();
                    }
                }
                return;
            }
            if data[5] == crypto::HS_REJECT {
                // The reject is not authenticated. Do not let one spoofed
                // datagram kill a handshake that may still succeed.
                if data.len() >= crypto::HS_REJECT_FIXED && data[4] == crypto::HS_VERSION {
                    self.bad_rejects = self.bad_rejects.saturating_add(1);
                    if self.bad_rejects >= 8 {
                        let reason = match data[7] {
                            crypto::REJECT_EXPIRED_TOKEN => "join token expired",
                            crypto::REJECT_NAME_MISMATCH => "join token is for another name",
                            _ => "join token rejected",
                        };
                        self.fail(reason.to_string(), events);
                    }
                }
                return;
            }
            if data[5] != crypto::HS_ACCEPT {
                return;
            }
            let Some(hs) = self.handshake.as_ref() else {
                return;
            };
            match crypto::client_finish(hs, data) {
                Ok((keys, confirm, conn)) => {
                    use crate::packet::{DIR_C2S, DIR_S2C};
                    self.tx = Some(TxKey::new(&keys.c2s, DIR_C2S));
                    self.rx = Some(RxKey::new(&keys.s2c, DIR_S2C));
                    self.conn = conn;
                    self.connected = true;
                    self.connected_ms = now_ms;
                    self.bad_accepts = 0;
                    self.bad_rejects = 0;
                    self.handshake = None;
                    self.confirm = Some(confirm.clone());
                    self.last_confirm_ms = now_ms;
                    if let Err(error) = self.socket.send_to(&confirm, self.server) {
                        self.fail(error.to_string(), events);
                        return;
                    }
                    self.bytes_out += confirm.len() as u64;
                    if self.protocol == Protocol::Game && !self.hello_sent {
                        self.hello_sent = true;
                        let version = if self.state10.is_some() {
                            proto10::STATE10_VERSION
                        } else {
                            proto8::PROTOCOL_VERSION
                        };
                        let hello =
                            proto8::hello_with_version(version, &self.name, &self.session_token);
                        self.send_reliable(proto::KIND_HELLO8, &hello, now_ms);
                    }
                }
                Err(error) => {
                    // A corrupted or spoofed accept must not kill a handshake
                    // that can still complete with the real server.
                    self.bad_accepts = self.bad_accepts.saturating_add(1);
                    if self.bad_accepts >= 8 {
                        self.fail(error.to_string(), events);
                    }
                }
            }
            return;
        }

        let Some(rx) = self.rx.as_mut() else {
            return;
        };
        let Some((header, len)) = rx.open(data) else {
            return;
        };
        let ty = header.ty;
        let body = &data[HDR..HDR + len];
        match ty {
            TYPE_DATA => self.handle_body(body, now_ms, events),
            TYPE_REL => {
                if let Ok(frame) = proto::Reliable::decode(body) {
                    if frame.ack != u32::MAX {
                        self.rel_tx.ack(frame.ack);
                    }
                    let ready = self.rel_rx.receive(frame.msg_id, frame.kind, frame.body);
                    self.reliable_in += ready.len() as u64;
                    let ack = encode_rel_ack(self.rel_rx.ack());
                    let _ = self.send_plain(TYPE_REL_ACK, &ack);
                    if let Some((next, bits)) = self.rel_rx.sack() {
                        let sack = encode_rel_sack(next, bits);
                        let _ = self.send_plain(TYPE_REL_ACK, &sack);
                    }
                    for (kind, data) in ready {
                        events.push(ClientEvent::Reliable(kind));
                        self.handle_reliable(kind, &data, now_ms, events);
                    }
                }
            }
            TYPE_REL_ACK => {
                if let Some(ack) = decode_rel_ack(body) {
                    self.rel_tx.ack(ack);
                } else if let Some((next, bits)) = decode_rel_sack(body) {
                    self.rel_tx.sack(next, bits);
                }
            }
            TYPE_PATH_CHALLENGE => {
                if body.len() == 16 {
                    let nonce = body.to_vec();
                    if self.send_plain(TYPE_PATH_RESPONSE, &nonce).is_ok() {
                        self.path_responses += 1;
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_reliable(
        &mut self,
        kind: u8,
        body: &[u8],
        now_ms: u64,
        events: &mut Vec<ClientEvent>,
    ) {
        events.push(ClientEvent::App {
            kind,
            data: body.to_vec(),
        });
        if kind == proto::KIND_APP8 {
            return;
        }
        if kind == proto::KIND_TRANSFER {
            if let Some(transfer) = crate::shard::decode_transfer(body) {
                self.transfer = Some(transfer.clone());
                events.push(ClientEvent::Transfer(transfer));
            }
            return;
        }
        if kind == proto::KIND_CLAIM {
            let status = body.first().copied().unwrap_or(1);
            self.claim_pending = false;
            self.claim_status = Some(status);
            events.push(ClientEvent::Claimed(status));
            return;
        }
        if kind == proto::KIND_WELCOME8 {
            if let Some(crate::proto8::ServerMessage::Welcome {
                player_id,
                server_name,
                ..
            }) = crate::proto8::decode_server(body)
            {
                self.reset_snapshot_state();
                self.player_id = player_id;
                self.welcomed = true;
                self.ready_ms = now_ms;
                events.push(ClientEvent::Welcome8 {
                    player_id,
                    server_name,
                });
            }
            return;
        }
        self.handle_body(body, now_ms, events);
    }

    fn handle_body(&mut self, body: &[u8], now_ms: u64, events: &mut Vec<ClientEvent>) {
        if body.is_empty() {
            return;
        }
        match body[0] {
            proto::KIND_WELCOME => {
                if let Ok(welcome) = Welcome::decode(body) {
                    self.reset_snapshot_state();
                    self.player_id = welcome.player_id;
                    self.welcomed = true;
                    self.ready_ms = now_ms;
                    events.push(ClientEvent::Welcome(welcome.clone()));
                    self.welcome = Some(welcome);
                }
            }
            proto::KIND_SNAPSHOT => {
                if let Ok(snapshot) = Snapshot::decode(body) {
                    // A delayed keyframe must not roll the client back.
                    if snapshot_is_newer(self.last_snapshot.as_ref(), snapshot.tick) {
                        self.accept_snapshot(snapshot, events);
                    }
                }
            }
            // The same number is a state keyframe in the game protocol.
            proto::KIND_SNAPSHOT_P if self.state10.is_none() => match PFrame::decode(body) {
                Ok(frame) => match self.view.apply(&frame) {
                    Applied::Ok => {
                        self.pframes += 1;
                        let snapshot = Snapshot {
                            tick: frame.tick,
                            server_ms: frame.server_ms,
                            self_pos: frame.self_pos,
                            entities: Vec::new(),
                        };
                        self.accept_snapshot(snapshot, events);
                        self.peers_seen = self.view.members() as u32;
                    }
                    Applied::Old => {}
                    Applied::NeedKeyframe => self.request_keyframe(),
                },
                Err(_) => self.request_keyframe(),
            },
            proto::KIND_SNAPSHOT_DELTA => match DeltaSnapshot::decode(body) {
                Ok(delta) => self.apply_delta(&delta, events),
                Err(_) => self.request_keyframe(),
            },
            proto::KIND_SNAPSHOT_Z | proto::KIND_SNAPSHOT_DELTA_Z => {
                if let Ok(plain) = proto::decompress(&body[1..]) {
                    self.handle_body(&plain, now_ms, events);
                }
            }
            proto::KIND_WELCOME8 => {
                if let Some(crate::proto8::ServerMessage::Welcome {
                    player_id,
                    server_name,
                    ..
                }) = crate::proto8::decode_server(body)
                {
                    self.reset_snapshot_state();
                    self.player_id = player_id;
                    self.welcomed = true;
                    self.ready_ms = now_ms;
                    events.push(ClientEvent::Welcome8 {
                        player_id,
                        server_name,
                    });
                }
            }
            proto::KIND_SNAPSHOT8 => {
                if let Some(crate::proto8::ServerMessage::Snapshot(snapshot)) =
                    crate::proto8::decode_server(&body[1..])
                {
                    if !snapshot_is_newer(self.last_snapshot.as_ref(), snapshot.tick as u32) {
                        return;
                    }
                    self.snapshots8 += 1;
                    self.state_bytes += body.len() as u64;
                    events.push(ClientEvent::App {
                        kind: proto::KIND_SNAPSHOT8,
                        data: body[1..].to_vec(),
                    });
                    self.peers_seen = snapshot.players.len() as u32;
                    if let Some(me) = snapshot.players.iter().find(|p| p.id == self.player_id) {
                        self.self_pos = Some(crate::proto8::from_game_position(me.position));
                    }
                    self.last_snapshot = Some(Snapshot {
                        tick: snapshot.tick as u32,
                        server_ms: snapshot.server_time_ms,
                        self_pos: self.self_pos.unwrap_or([0.0; 3]),
                        entities: Vec::new(),
                    });
                }
            }
            proto::KIND_APP8 => {
                // `ServerMessage::NpcSnapshot` is bincode variant 8.
                if body[1..].starts_with(&8u32.to_le_bytes()) {
                    self.npc_batch_bytes += body.len() as u64;
                }
                events.push(ClientEvent::App {
                    kind: proto::KIND_APP8,
                    data: body[1..].to_vec(),
                })
            }
            proto10::KIND_STATE_KEY | proto10::KIND_STATE_DELTA => {
                self.handle_state10(body, now_ms, events)
            }
            proto::KIND_FRAG => self.handle_frag(body, now_ms, events),
            proto::KIND_PONG => {
                if body.len() >= 13 {
                    let sent = u32::from_le_bytes(body[1..5].try_into().unwrap()) as u64;
                    if self.ping_sent_ms != 0 && sent == (self.ping_sent_ms & 0xffff_ffff) {
                        let rtt = now_ms.saturating_sub(self.ping_sent_ms).min(60_000) as u32;
                        self.rtt_ms = rtt;
                        events.push(ClientEvent::Rtt(rtt));
                    }
                }
            }
            _ => {}
        }
    }

    /// Decode one protocol 10 frame, answer it, and publish the new state. The
    /// decoder is not reset by a Welcome: state frames are unreliable and can
    /// arrive before the reliable Welcome does.
    fn handle_state10(&mut self, body: &[u8], now_ms: u64, events: &mut Vec<ClientEvent>) {
        let Some(decoder) = self.state10.as_mut() else {
            return;
        };
        self.state_bytes += body.len() as u64;
        let got = decoder.receive(body, now_ms);
        let state = decoder.latest().filter(|_| got.applied).cloned();
        if let Some(number) = got.ack {
            let ack = proto10::encode_feedback(proto10::KIND_STATE_ACK, number);
            let _ = self.send_plain(TYPE_DATA, &ack);
        }
        if let Some(number) = got.nack {
            self.snapshot_nacks += 1;
            let nack = proto10::encode_feedback(proto10::KIND_STATE_NACK, number);
            let _ = self.send_plain(TYPE_DATA, &nack);
        }
        let Some(state) = state else {
            return;
        };
        self.snapshots8 += 1;
        self.peers_seen = state.players.len() as u32;
        let me = state
            .players
            .binary_search_by_key(&self.player_id, |player| player.id);
        if let Ok(at) = me {
            let position = state.players[at].to_snapshot().position;
            self.self_pos = Some(proto8::from_game_position(position));
        }
        events.push(ClientEvent::State {
            state,
            npcs: got.npcs,
        });
    }

    fn reset_snapshot_state(&mut self) {
        self.last_snapshot = None;
        self.snapshot_history.clear();
        self.view.reset();
    }

    fn accept_snapshot(&mut self, snapshot: Snapshot, events: &mut Vec<ClientEvent>) {
        self.snapshots += 1;
        self.self_pos = Some(snapshot.self_pos);
        self.peers_seen = snapshot.entities.len() as u32;
        // Confirm every second frame. The server uses the newest acknowledged
        // tick as the delta base, so it needs to know how far the client has
        // advanced. Two frames per ack keeps the extra traffic small.
        if self.snapshots % 2 == 0 {
            let ack = proto::encode_snapshot_ack(snapshot.tick);
            let _ = self.send_plain(TYPE_DATA, &ack);
        }
        self.snapshot_history.push_back(snapshot.clone());
        while self.snapshot_history.len() > SNAPSHOT_HISTORY {
            self.snapshot_history.pop_front();
        }
        self.last_snapshot = Some(snapshot);
        events.push(ClientEvent::Snapshot);
    }

    fn apply_delta(&mut self, delta: &DeltaSnapshot, events: &mut Vec<ClientEvent>) {
        let current = self.last_snapshot.as_ref().map(|s| s.tick).unwrap_or(0);
        if delta.tick <= current {
            // An older datagram arrived after a newer one. Drop it.
            return;
        }
        if let Some(snapshot) = rebase_delta(&self.snapshot_history, delta) {
            self.accept_snapshot(snapshot, events);
        } else {
            // The base is not in the recent history: it was lost, or it fell
            // out of the window. Ask for one full frame instead of waiting
            // for the periodic keyframe.
            self.request_keyframe();
        }
    }

    fn request_keyframe(&mut self) {
        self.snapshot_nacks += 1;
        let tick = self.last_snapshot.as_ref().map(|s| s.tick).unwrap_or(0);
        let nack = proto::encode_snapshot_nack(tick);
        let _ = self.send_plain(TYPE_DATA, &nack);
    }

    fn handle_frag(&mut self, body: &[u8], now_ms: u64, events: &mut Vec<ClientEvent>) {
        let Some((msg_id, index, count, total_len, data)) = proto::decode_frag(body) else {
            return;
        };
        if count == 0 || count > proto::MAX_FRAGMENTS || index >= count {
            return;
        }
        if total_len > crate::packet::MAX_PLAIN * proto::MAX_FRAGMENTS as usize {
            return;
        }
        if !self.frags.contains_key(&msg_id) {
            if self.frags.len() >= 4 {
                if let Some(key) = self.frags.keys().next().copied() {
                    self.frags.remove(&key);
                }
            }
            self.frags.insert(
                msg_id,
                FragSet {
                    count,
                    total_len,
                    parts: vec![None; count as usize],
                    have: 0,
                    bytes: 0,
                    started_ms: now_ms,
                },
            );
        }
        let Some(set) = self.frags.get_mut(&msg_id) else {
            return;
        };
        if set.count != count || set.total_len != total_len {
            self.frags.remove(&msg_id);
            return;
        }
        if set.parts[index as usize].is_none() {
            set.parts[index as usize] = Some(data.to_vec());
            set.have += 1;
            set.bytes += data.len();
        }
        if set.have != set.count as usize {
            return;
        }
        let Some(set) = self.frags.remove(&msg_id) else {
            return;
        };
        let mut full = Vec::with_capacity(set.total_len);
        for part in set.parts {
            let Some(part) = part else {
                return;
            };
            full.extend_from_slice(&part);
        }
        if full.len() != set.total_len {
            return;
        }
        self.handle_body(&full, now_ms, events);
    }

    fn send_plain(&mut self, ty: u8, plain: &[u8]) -> io::Result<usize> {
        if self.wan_drop() {
            self.wan_dropped += 1;
            return Ok(0);
        }
        let Some(tx) = self.tx.as_mut() else {
            return Ok(0);
        };
        let (ack, bits) = self.rx.as_ref().map(|rx| rx.ack()).unwrap_or((u32::MAX, 0));
        let packet = tx
            .seal(ty, self.conn, ack, bits, plain)
            .map_err(|error| io::Error::new(io::ErrorKind::Other, error.to_string()))?;
        let n = self.socket.send_to(packet, self.server)?;
        self.bytes_out += n as u64;
        Ok(n)
    }

    fn send_reliable(&mut self, kind: u8, body: &[u8], now_ms: u64) -> u32 {
        if body.len() > crate::session::MAX_RELIABLE_BODY {
            return u32::MAX;
        }
        let ack = self.rel_rx.ack();
        let id = self.rel_tx.enqueue(kind, body, ack, now_ms);
        if let Some(frame) = self.rel_tx.frame(id).map(|f| f.to_vec()) {
            let _ = self.send_plain(TYPE_REL, &frame);
            self.rel_tx.note_sent(id, now_ms);
        }
        id
    }

    /// Send one application message on the unreliable path. A message larger
    /// than one datagram is fragmented; a lost fragment drops this message,
    /// which is correct for voice and snapshots.
    pub fn send_raw_data(&mut self, kind: u8, body: &[u8]) {
        let mut framed = Vec::with_capacity(body.len() + 1);
        framed.push(kind);
        framed.extend_from_slice(body);
        let _ = self.send_framed_data(&framed);
    }

    /// Tell the server that this player is leaving. Sent three times because
    /// nobody stays to repeat a lost one; if all are lost, the server's idle
    /// timeout still removes the session.
    pub fn close(&mut self) {
        if !self.connected || self.failed {
            return;
        }
        for _ in 0..3 {
            let _ = self.send_plain(TYPE_DATA, &[proto::KIND_BYE]);
        }
    }

    /// Send one application message on the reliable path (chat, events).
    pub fn send_raw_reliable(&mut self, kind: u8, body: &[u8]) {
        if !self.welcomed || body.len() > crate::session::MAX_RELIABLE_BODY {
            return;
        }
        self.send_reliable(kind, body, self.last_tick_ms);
    }

    fn send_framed_data(&mut self, framed: &[u8]) -> io::Result<usize> {
        use crate::packet::MAX_PLAIN;
        if framed.len() <= MAX_PLAIN {
            return self.send_plain(TYPE_DATA, framed);
        }
        let chunk = MAX_PLAIN - proto::FRAG_HDR;
        let count = framed.len().div_ceil(chunk);
        if count > proto::MAX_FRAGMENTS as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "message too large",
            ));
        }
        let msg_id = self.frag_msg;
        self.frag_msg = self.frag_msg.wrapping_add(1);
        let mut total = 0usize;
        let mut packet = Vec::with_capacity(MAX_PLAIN);
        for index in 0..count {
            let from = index * chunk;
            let to = (from + chunk).min(framed.len());
            proto::encode_frag(
                msg_id,
                index as u16,
                count as u16,
                framed.len() as u32,
                &framed[from..to],
                &mut packet,
            );
            total += self.send_plain(TYPE_DATA, &packet)?;
        }
        Ok(total)
    }

    fn flush_reliable(&mut self, now_ms: u64) {
        for id in self.rel_tx.due(now_ms) {
            if let Some(frame) = self.rel_tx.frame(id).map(|frame| frame.to_vec()) {
                let _ = self.send_plain(TYPE_REL, &frame);
            }
        }
    }

    /// Send one input sample. Compact mode uses the 29-byte record;
    /// game protocol mode uses the real `ClientMessage::Player` bincode.
    pub fn send_input(&mut self, input: &Input) {
        if !self.welcomed || self.claim_pending {
            return;
        }
        // Declare the optional snapshot features on every input. The server
        // enables them per session only when it sees this bit.
        let mut input = *input;
        input.flags |= proto::FLAG_DELTA_CAPABLE | proto::FLAG_COMPRESS_CAPABLE;
        if self.priority {
            input.flags |= proto::FLAG_PRIORITY_CAPABLE;
        }
        let plain = match self.protocol {
            Protocol::Compact => input.encode(),
            Protocol::Game => {
                let mut framed = proto8::player_input(&input);
                framed.insert(0, proto::KIND_PLAYER8);
                framed
            }
        };
        // Only record the echo target when the input actually left the client.
        // Under simulated upstream loss, a dropped sample must not be used to
        // prove the session is synchronized.
        if let Ok(n) = self.send_plain(TYPE_DATA, &plain) {
            if n > 0 {
                self.last_sent_input = Some([input.x, input.y, input.z]);
                self.inputs_sent += 1;
            }
        }
    }

    fn send_ping(&mut self, now_ms: u64) {
        let mut body = Vec::with_capacity(5);
        body.push(proto::KIND_PING);
        body.extend_from_slice(&(now_ms as u32).to_le_bytes());
        self.ping_sent_ms = now_ms;
        let _ = self.send_plain(TYPE_DATA, &body);
    }

    /// Blocking connect for tools that need a live session before doing work.
    pub fn connect(
        server_pk: &[u8],
        server: SocketAddr,
        name: &str,
        protocol: Protocol,
        timeout: Duration,
    ) -> Result<Client> {
        Self::connect_with_token(server_pk, server, name, protocol, None, timeout)
    }

    /// Blocking connect for a token-protected shard.
    pub fn connect_with_token(
        server_pk: &[u8],
        server: SocketAddr,
        name: &str,
        protocol: Protocol,
        join_token: Option<&str>,
        timeout: Duration,
    ) -> Result<Client> {
        let mut client = Self::new_with_token(server_pk, server, name, protocol, join_token)?;
        let start = std::time::Instant::now();
        let mut events = Vec::new();
        while !client.welcomed {
            if client.failed {
                bail!(
                    "{}",
                    client
                        .fail_reason
                        .clone()
                        .unwrap_or_else(|| "client failed during handshake".to_string())
                );
            }
            if start.elapsed() > timeout {
                bail!("timed out waiting for Welcome");
            }
            let now = start.elapsed().as_millis() as u64;
            events.extend(client.tick(now));
            std::thread::sleep(Duration::from_millis(2));
        }
        if client.failed {
            bail!("client failed during handshake");
        }
        Ok(client)
    }

    /// Account session token sent in the protocol-8 Hello. Leave it empty for
    /// a server without accounts. This is separate from the signed join token
    /// used by the encrypted handshake.
    pub fn set_session_token(&mut self, token: impl Into<String>) {
        self.session_token = token.into();
    }

    pub fn is_live(&self, now_ms: u64) -> bool {
        self.welcomed && now_ms.saturating_sub(self.ready_ms) < 60_000
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_names_parse() {
        assert_eq!(Protocol::parse("compact").unwrap(), Protocol::Compact);
        assert_eq!(Protocol::parse("game").unwrap(), Protocol::Game);
        assert!(Protocol::parse("other").is_err());
    }

    #[test]
    fn a_full_snapshot_must_be_newer_than_the_last_one() {
        let snapshot = Snapshot {
            tick: 7,
            server_ms: 0,
            self_pos: [0.0; 3],
            entities: Vec::new(),
        };
        assert!(snapshot_is_newer(None, 1));
        assert!(snapshot_is_newer(Some(&snapshot), 8));
        assert!(!snapshot_is_newer(Some(&snapshot), 7));
        assert!(!snapshot_is_newer(Some(&snapshot), 6));
    }

    #[test]
    fn a_delta_is_applied_to_its_named_base_not_the_newest_state() {
        let entity = |dx| crate::proto::Entity {
            slot: 1,
            dx,
            dy: 0,
            dz: 0,
            yaw: 0,
            flags: 0,
        };
        let snapshot = |tick, dx| Snapshot {
            tick,
            server_ms: tick as u64,
            self_pos: [0.0; 3],
            entities: vec![entity(dx)],
        };
        // The entity is at 10, moves to 20, then back to 10. The delta from
        // tick 1 to tick 3 therefore carries no update for it.
        let mut history = VecDeque::new();
        history.push_back(snapshot(1, 10));
        history.push_back(snapshot(2, 20));
        let delta = DeltaSnapshot {
            tick: 3,
            server_ms: 3,
            base_tick: 1,
            self_pos: [0.0; 3],
            removed: Vec::new(),
            updated: Vec::new(),
        };
        let rebuilt = rebase_delta(&history, &delta).expect("base is in history");
        assert_eq!(rebuilt.tick, 3);
        assert_eq!(rebuilt.entities[0].dx, 10);
    }
}
