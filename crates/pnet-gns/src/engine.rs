//! The transport engine: sockets, connections, the pnet handshake, reliable and unreliable
//! messages, lanes, pacing, timers, the fake-network impairment and the status callbacks.
//!
//! Threads: one reactor (mio: epoll on Linux, IOCP on Windows) receives every datagram --
//! the listen sockets' and each client connection's own socket -- decrypts it and queues the
//! messages; it also runs the 10 ms timer sweep (retransmissions, the pacer, keepalives,
//! timeouts). A small pool runs the server side of the X-Wing handshake (the ML-KEM step) off
//! the packet path. API calls send directly from the caller's thread.
//!
//! Locks are always taken in this order: the handle tables, then one connection, then a poll
//! group's queue / the callback queue / the shared config. Status callbacks run only inside
//! RunCallbacks, on the caller's thread, with no lock held.

use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};
use std::sync::{
    Arc, LazyLock, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard,
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender};
use mio::net::UdpSocket;
use mio::{Events, Interest, Poll, Registry, Token, Waker};
use pnet_core::crypto;
use pnet_core::packet::{
    Header, Reserved, RxKey, TxKey, DIR_C2S, DIR_S2C, HDR, MAX_DATAGRAM, MAX_PLAIN, OVERHEAD,
    TYPE_DATA,
};

use crate::abi::*;
use crate::config::{self, Fake, Rng, Table, Val};
use crate::log::{ERROR, IMPORTANT, MSG, VERBOSE, WARNING};
use crate::plog;
use crate::stream::{self, FragRx, Frame, RelRx, RelTx};
use crate::telemetry::{self as tele, TELE};

pub const VERSION: &str = concat!(
    "pnet-gns ",
    env!("CARGO_PKG_VERSION"),
    " (PRAETOR NET/1 under the GameNetworkingSockets ABI: SteamNetworkingSockets012 / SteamNetworkingUtils004, flat v009 / v003)"
);
const WAKER: Token = Token(0);
const SWEEP: Duration = Duration::from_millis(10);
/// Handshake init retries: 250 ms, then 500 ms, then every second.
fn hs_resend(sends: u32) -> Duration {
    match sends {
        0 | 1 => Duration::from_millis(250),
        2 => Duration::from_millis(500),
        _ => Duration::from_millis(1000),
    }
}
/// After the application closes a connected connection, its CLOSE is repeated this often
/// until the peer answers with its own CLOSE, for at most FIN_WAIT.
const FIN_RESEND: Duration = Duration::from_millis(200);
const FIN_WAIT: Duration = Duration::from_secs(2);
const CONFIRM_RESEND: Duration = Duration::from_millis(250);
const PING_EVERY: Duration = Duration::from_millis(1000);
const STATS_EVERY: Duration = Duration::from_secs(10);
const LINGER_MAX: Duration = Duration::from_secs(5);
/// Reliable data is acknowledged at once after a gap, a duplicate or every ACK_EVERY-th segment;
/// otherwise within ACK_DELAY, sooner when a record going the other way can carry the ACK.
/// (GNS holds data acks for up to 50 ms; the ACK says how long it was held.)
const ACK_DELAY: Duration = Duration::from_millis(10);
const ACK_EVERY: u32 = 4;
pub const MAX_LANES: usize = 255;
const MAX_PENDING_HANDSHAKES: usize = 16_384;
/// What one datagram costs on the wire beyond its frames: the record's header and tag, UDP and IPv4.
const WIRE_EXTRA: usize = OVERHEAD + 28;
/// k_ESteamNetworkingConfig_ConnectionUserData
const CFG_CONNECTION_USER_DATA: i32 = 40;

// ---------------------------------------------------------------------------------------- messages

pub struct MsgPtr(pub *mut SteamNetworkingMessage);
unsafe impl Send for MsgPtr {}

/// Our allocation behind every SteamNetworkingMessage_t we hand out (the message first).
#[repr(C)]
struct MsgAlloc {
    msg: SteamNetworkingMessage,
    data_len: usize,
    /// The receiving connection's inbound counters while the message waits for the host
    /// (an `Arc<InQ>` turned into a raw pointer; null once handed over or for our own sends).
    inq: *const InQ,
    reliable: bool,
}

/// What one connection has waiting for the host: the overload rules read it.
#[derive(Default)]
pub struct InQ {
    pub unrel: AtomicU32,
    pub rel_bytes: AtomicUsize,
}

/// The overload rules and the stats interval, read once at Init from the environment.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// An unreliable message older than this when the host takes it is dropped (0: never).
    pub recv_max_age_us: i64,
    /// Unreliable messages one connection may have waiting; more are dropped (0: no cap).
    pub recv_max_unrel: u32,
    /// Reliable bytes one connection may have waiting; past it new reliable segments are not
    /// taken (not acknowledged), so the sender slows down and sends them again (0: no cap).
    pub recv_max_rel_bytes: usize,
    /// An unreliable message that waited longer than this in a lane queue is not sent.
    pub send_max_age: Option<Duration>,
    pub stats_ms: u64,
}

fn env_num(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

static LIMITS: OnceLock<Limits> = OnceLock::new();

pub fn limits() -> &'static Limits {
    LIMITS.get_or_init(|| {
        let send_age = env_num("PNET_GNS_SEND_MAX_AGE_MS", 500);
        Limits {
            recv_max_age_us: env_num("PNET_GNS_RECV_MAX_AGE_MS", 250).min(3_600_000) as i64 * 1000,
            recv_max_unrel: env_num("PNET_GNS_RECV_MAX_UNRELIABLE", 128).min(u32::MAX as u64)
                as u32,
            recv_max_rel_bytes: env_num("PNET_GNS_RECV_MAX_RELIABLE_BYTES", 1 << 20) as usize,
            send_max_age: if send_age == 0 {
                None
            } else {
                Some(Duration::from_millis(send_age))
            },
            stats_ms: env_num("PNET_GNS_STATS_MS", 1000),
        }
    })
}

/// Take a received message's inbound accounting off its connection (when the host takes it,
/// or when it is dropped): (reliable, stale). Stale: unreliable and older than the age limit.
unsafe fn settle_inbound(
    m: *mut SteamNetworkingMessage,
    now_us: i64,
    lim: &Limits,
) -> (bool, bool) {
    let a = m as *mut MsgAlloc;
    let reliable = (*a).reliable;
    let p = (*a).inq;
    if !p.is_null() {
        (*a).inq = std::ptr::null();
        let q = Arc::from_raw(p);
        if reliable {
            q.rel_bytes.fetch_sub(
                (*a).data_len.min(q.rel_bytes.load(Ordering::Relaxed)),
                Ordering::Relaxed,
            );
        } else {
            let _ = q
                .unrel
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub(1))
                });
        }
    }
    let stale = !reliable
        && lim.recv_max_age_us > 0
        && now_us - (*m).usec_time_received > lim.recv_max_age_us;
    (reliable, stale)
}

/// The payload lives in the same allocation as the message: nothing to free separately.
unsafe extern "C" fn free_data(m: *mut SteamNetworkingMessage) {
    (*m).data = std::ptr::null_mut();
}

fn msg_layout(len: usize) -> std::alloc::Layout {
    std::alloc::Layout::from_size_align(
        std::mem::size_of::<MsgAlloc>() + len,
        std::mem::align_of::<MsgAlloc>(),
    )
    .expect("message layout")
}

pub unsafe extern "C" fn release_message(m: *mut SteamNetworkingMessage) {
    if m.is_null() {
        return;
    }
    if let Some(f) = (*m).free_data {
        f(m);
    }
    let a = m as *mut MsgAlloc;
    if !(*a).inq.is_null() {
        // Released before the host took it (its connection closed): settle the counters.
        settle_inbound(
            m,
            0,
            &Limits {
                recv_max_age_us: 0,
                recv_max_unrel: 0,
                recv_max_rel_bytes: 0,
                send_max_age: None,
                stats_ms: 0,
            },
        );
    }
    let layout = msg_layout((*a).data_len);
    std::ptr::drop_in_place(a);
    std::alloc::dealloc(a as *mut u8, layout);
}

/// A message with `len` bytes of our own buffer (AllocateMessage, and every received one): one
/// allocation holds both, the payload right after the message (the buffer is not zeroed; every
/// caller fills it).
pub fn alloc_message(len: usize) -> *mut SteamNetworkingMessage {
    let layout = msg_layout(len);
    let a = unsafe { std::alloc::alloc(layout) } as *mut MsgAlloc;
    if a.is_null() {
        std::alloc::handle_alloc_error(layout);
    }
    let (data, free): (
        *mut c_void,
        Option<unsafe extern "C" fn(*mut SteamNetworkingMessage)>,
    ) = if len > 0 {
        (
            unsafe { (a as *mut u8).add(std::mem::size_of::<MsgAlloc>()) } as *mut c_void,
            Some(free_data),
        )
    } else {
        (std::ptr::null_mut(), None)
    };
    let value = MsgAlloc {
        msg: SteamNetworkingMessage {
            data,
            size: len as i32,
            conn: 0,
            identity_peer: [0u8; IDENTITY_SIZE],
            conn_user_data: 0,
            usec_time_received: 0,
            message_number: 0,
            free_data: free,
            release: Some(release_message),
            channel: -1,
            flags: 0,
            user_data: 0,
            lane: 0,
            pad: 0,
        },
        data_len: len,
        inq: std::ptr::null(),
        reliable: false,
    };
    unsafe { a.write(value) };
    a as *mut SteamNetworkingMessage
}

// ---------------------------------------------------------------------------------------- shared config

/// Process-wide settings that outlive an Init/Kill cycle, as GNS's global configuration does.
pub struct Shared {
    pub global: Mutex<Table>,
    pub fake: Mutex<Fake>,
    pub fake_active: AtomicBool,
    pub rng: Mutex<Rng>,
    pub global_callback: AtomicUsize,
    /// Open77_GNS_SetUDPSocketBufferSize (0: not set).
    pub socket_buffer: AtomicI32,
}

pub static SHARED: LazyLock<Shared> = LazyLock::new(|| Shared {
    global: Mutex::new(Table::default()),
    fake: Mutex::new(Fake::default()),
    fake_active: AtomicBool::new(false),
    rng: Mutex::new(Rng::new()),
    global_callback: AtomicUsize::new(0),
    socket_buffer: AtomicI32::new(0),
});

// ---------------------------------------------------------------------------------------- objects

#[derive(Default)]
pub struct PollGroup {
    pub queue: Mutex<Inbound>,
}

/// Messages waiting for the host, reliable and unreliable in two queues handed out oldest first
/// (GNS orders neither against the other): a reliable message at the head never keeps stale
/// unreliable ones behind it from being dropped.
#[derive(Default)]
pub struct Inbound {
    rel: VecDeque<MsgPtr>,
    unrel: VecDeque<MsgPtr>,
}

impl Inbound {
    pub fn push_back(&mut self, m: MsgPtr) {
        if unsafe { (*(m.0 as *mut MsgAlloc)).reliable } {
            self.rel.push_back(m);
        } else {
            self.unrel.push_back(m);
        }
    }
    pub fn extend<I: IntoIterator<Item = MsgPtr>>(&mut self, it: I) {
        for m in it {
            self.push_back(m);
        }
    }
    pub fn len(&self) -> usize {
        self.rel.len() + self.unrel.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rel.is_empty() && self.unrel.is_empty()
    }
    /// The oldest message, reliable or not.
    pub fn pop_front(&mut self) -> Option<MsgPtr> {
        match (self.rel.front(), self.unrel.front()) {
            (Some(r), Some(u)) => {
                if unsafe { (*r.0).usec_time_received <= (*u.0).usec_time_received } {
                    self.rel.pop_front()
                } else {
                    self.unrel.pop_front()
                }
            }
            (Some(_), None) => self.rel.pop_front(),
            (None, Some(_)) => self.unrel.pop_front(),
            (None, None) => None,
        }
    }
    /// When the oldest waiting message arrived (engine microseconds).
    pub fn oldest_received(&self) -> Option<i64> {
        let r = self
            .rel
            .front()
            .map(|m| unsafe { (*m.0).usec_time_received });
        let u = self
            .unrel
            .front()
            .map(|m| unsafe { (*m.0).usec_time_received });
        match (r, u) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
    /// Drop stale unreliable messages at the head (at most `max`): how many went.
    pub fn shed_stale_heads(&mut self, now: i64, lim: &Limits, max: usize) -> u64 {
        let mut n = 0u64;
        for _ in 0..max {
            let Some(front) = self.unrel.front() else {
                break;
            };
            let f = front.0;
            if now - unsafe { (*f).usec_time_received } <= lim.recv_max_age_us {
                break;
            }
            self.unrel.pop_front();
            unsafe {
                settle_inbound(f, now, lim);
                release_message(f);
            }
            n += 1;
        }
        n
    }
    pub fn retain<F: FnMut(&MsgPtr) -> bool>(&mut self, mut f: F) {
        self.rel.retain(&mut f);
        self.unrel.retain(&mut f);
    }
    /// Everything, oldest first.
    pub fn drain_all(&mut self) -> Vec<MsgPtr> {
        let mut out = Vec::with_capacity(self.len());
        while let Some(m) = self.pop_front() {
            out.push(m);
        }
        out
    }
    pub fn iter(&self) -> impl Iterator<Item = &MsgPtr> {
        self.rel.iter().chain(self.unrel.iter())
    }
}

pub struct Listen {
    pub handle: u32,
    pub socket: Arc<UdpSocket>,
    pub local: SocketAddr,
    pub token: Token,
    pub secret: Arc<Vec<u8>>,
    pub opts: Mutex<Table>,
    pub inits: AtomicU64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side {
    Server { listen: u32 },
    Client { token: Token },
}

pub enum QFrames {
    One(Vec<u8>),
    Many(Vec<Vec<u8>>),
}

pub struct Queued {
    pub frames: QFrames,
    pub wire: usize,
    pub enq: u64,
    /// When the application queued it (an unreliable message that waits too long expires).
    pub at: Instant,
}

pub struct Lanes {
    pub count: usize,
    pub prio: Vec<i32>,
    pub weight: Vec<u16>,
    pub queues: Vec<VecDeque<Queued>>,
    pub queued: Vec<usize>,
    pub vtime: Vec<f64>,
    pub sent_msgs: Vec<u64>,
    pub recv_msgs: Vec<u64>,
    /// Reliable bytes queued on each lane and not sent yet.
    pub rel_unsent: Vec<usize>,
    /// The connection-wide enqueue counter.
    pub next_enq: u64,
}

impl Lanes {
    fn new() -> Lanes {
        Lanes {
            count: 1,
            prio: vec![0],
            weight: vec![1],
            queues: vec![VecDeque::new()],
            queued: vec![0],
            vtime: vec![0.0],
            sent_msgs: vec![0],
            recv_msgs: vec![0],
            rel_unsent: vec![0],
            next_enq: 1,
        }
    }
    fn busy(&self, l: usize) -> bool {
        !self.queues[l].is_empty() || self.rel_unsent[l] > 0
    }
    /// The scheduling key of a lane's head item: lower is sooner (priority, share, queue order).
    fn key(&self, l: usize, enq: u64) -> (i32, f64, u64) {
        (self.prio[l], self.vtime[l], enq)
    }
    fn total_queued(&self) -> usize {
        self.queued.iter().sum()
    }
    /// The unreliable lane to send from next: the lowest priority number with something queued,
    /// among those the one furthest behind its weighted share (virtual time), then queue order.
    fn pick(&self) -> Option<(usize, (i32, f64, u64))> {
        let mut best: Option<(usize, (i32, f64, u64))> = None;
        for l in 0..self.count {
            let Some(head) = self.queues[l].front() else {
                continue;
            };
            let k = self.key(l, head.enq);
            best = match best {
                Some((b, bk))
                    if bk.0 < k.0
                        || (bk.0 == k.0 && (bk.1 < k.1 || (bk.1 == k.1 && bk.2 <= k.2))) =>
                {
                    Some((b, bk))
                }
                _ => Some((l, k)),
            };
        }
        best
    }
    /// The virtual time a lane that just became busy starts from, so an idle lane cannot
    /// claim a backlog of share it never used.
    fn active_floor(&self) -> f64 {
        (0..self.count)
            .filter(|&l| self.busy(l))
            .map(|l| self.vtime[l])
            .fold(f64::INFINITY, f64::min)
    }
}

#[derive(Default, Clone, Copy)]
pub struct ConnStats {
    pub pkts_in: u64,
    pub pkts_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub msgs_in: u64,
    pub msgs_out: u64,
    pub rel_msgs_in: u64,
    pub rel_msgs_out: u64,
    pub decrypt_fail: u64,
    pub malformed: u64,
    pub send_errors: u64,
    pub limit_exceeded: u64,
    pub ignored: u64,
}

/// One-second windows for the per-second rates GNS reports.
#[derive(Clone, Copy)]
pub struct Meter {
    pub window_start: Instant,
    pub cur: [u64; 4],
    pub last: [f32; 4],
}

impl Meter {
    fn new(now: Instant) -> Meter {
        Meter {
            window_start: now,
            cur: [0; 4],
            last: [0.0; 4],
        }
    }
    fn roll(&mut self, now: Instant) {
        let el = now.saturating_duration_since(self.window_start);
        if el >= Duration::from_secs(1) {
            let s = el.as_secs_f32();
            for i in 0..4 {
                self.last[i] = self.cur[i] as f32 / s;
                self.cur[i] = 0;
            }
            self.window_start = now;
        }
    }
    fn add(&mut self, now: Instant, out: bool, bytes: usize) {
        self.roll(now);
        let i = if out { 0 } else { 2 };
        self.cur[i] += 1;
        self.cur[i + 1] += bytes as u64;
    }
}

pub struct Conn {
    pub handle: u32,
    pub side: Side,
    pub socket: Arc<UdpSocket>,
    pub peer: SocketAddr,
    pub state: i32,
    pub end_reason: i32,
    pub end_debug: String,
    /// GNS's connection name (SetConnectionName); the client's handshake name to start with.
    pub name: String,
    pub user_data: i64,
    pub opts: Table,
    pub conn_id: u32,
    pub tx: Option<TxKey>,
    pub rx: Option<RxKey>,
    pub hs_client: Option<crypto::ClientHandshake>,
    pub hs_server: Option<crypto::ServerHandshake>,
    pub hs_error: Option<String>,
    pub init_nonce: [u8; 16],
    pub init_packet: Vec<u8>,
    pub accept_packet: Vec<u8>,
    pub confirm_packet: Vec<u8>,
    pub accepted: bool,
    pub heard_from_peer: bool,
    pub hs_sends: u32,
    pub last_hs_send: Instant,
    pub rel_tx: RelTx,
    pub rel_rx: RelRx,
    pub frag_rx: FragRx,
    pub next_frag_msg: u32,
    pub lanes: Lanes,
    pub tokens: f64,
    pub last_refill: Instant,
    pub rate: i32,
    pub send_buffer: usize,
    pub timeout_initial: Duration,
    pub timeout_connected: Duration,
    pub group: Option<(u32, Arc<PollGroup>)>,
    pub inbox: Inbound,
    /// What this connection has waiting for the host (read by the overload rules).
    pub inq: Arc<InQ>,
    pub msg_out: i64,
    pub msg_in: i64,
    pub created: Instant,
    pub connected_at: Option<Instant>,
    pub last_recv: Instant,
    pub last_send: Instant,
    pub last_ping: Instant,
    pub ping_ms: i32,
    pub linger_until: Option<Instant>,
    /// FinWait after the application closed it: (give up at, last CLOSE sent, CLOSEs sent).
    pub fin: Option<(Instant, Instant, u32)>,
    /// A delayed ACK is due by then.
    pub ack_due: Option<Instant>,
    /// When a stuck reliable stream was last reported.
    pub stuck_said: Instant,
    pub app_closed: bool,
    /// Queued for a sender thread to flush (GNS sends from its service thread, so messages
    /// the application sends back to back share packets).
    pub dirty: bool,
    pub callback: usize,
    pub stats: ConnStats,
    pub meter: Meter,
}

fn effective_i32(opts: &Table, value: i32) -> i32 {
    opts.get(value)
        .or_else(|| lock(&SHARED.global).get(value))
        .or_else(|| config::default_value(value))
        .map(|x| x.as_i64() as i32)
        .unwrap_or(0)
}

impl Conn {
    fn new(
        handle: u32,
        side: Side,
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
        opts: Table,
        now: Instant,
    ) -> Conn {
        let rate = effective_i32(&opts, CFG_SEND_RATE_MAX)
            .max(effective_i32(&opts, CFG_SEND_RATE_MIN))
            .max(1024);
        let callback = opts
            .get(CFG_CALLBACK_CONNECTION_STATUS_CHANGED)
            .map(|v| v.as_i64() as usize)
            .unwrap_or(0);
        let user_data = opts
            .get(CFG_CONNECTION_USER_DATA)
            .map(|v| v.as_i64())
            .unwrap_or(-1);
        Conn {
            handle,
            side,
            socket,
            peer,
            state: STATE_NONE,
            end_reason: 0,
            end_debug: String::new(),
            name: String::new(),
            user_data,
            conn_id: 0,
            tx: None,
            rx: None,
            hs_client: None,
            hs_server: None,
            hs_error: None,
            init_nonce: [0u8; 16],
            init_packet: Vec::new(),
            accept_packet: Vec::new(),
            confirm_packet: Vec::new(),
            accepted: false,
            heard_from_peer: false,
            hs_sends: 0,
            last_hs_send: now,
            rel_tx: RelTx::default(),
            rel_rx: RelRx::default(),
            frag_rx: FragRx::default(),
            next_frag_msg: 1,
            lanes: Lanes::new(),
            tokens: 0.0,
            last_refill: now,
            rate,
            send_buffer: effective_i32(&opts, CFG_SEND_BUFFER_SIZE).max(4096) as usize,
            timeout_initial: Duration::from_millis(
                effective_i32(&opts, CFG_TIMEOUT_INITIAL).max(0) as u64,
            ),
            timeout_connected: Duration::from_millis(
                effective_i32(&opts, CFG_TIMEOUT_CONNECTED).max(0) as u64,
            ),
            group: None,
            inbox: Inbound::default(),
            inq: Arc::new(InQ::default()),
            msg_out: 0,
            msg_in: 0,
            created: now,
            connected_at: None,
            last_recv: now,
            last_send: now,
            last_ping: now,
            ping_ms: -1,
            linger_until: None,
            fin: None,
            ack_due: None,
            stuck_said: now,
            app_closed: false,
            dirty: false,
            callback,
            stats: ConnStats::default(),
            meter: Meter::new(now),
            opts,
        }
    }

    pub fn describe(&self) -> String {
        let side = match self.side {
            Side::Server { listen } => format!("from {} (listen #{listen})", self.peer),
            Side::Client { .. } => format!("to {}", self.peer),
        };
        if self.name.is_empty() {
            format!("#{} {}", self.handle, side)
        } else {
            format!("#{} {} '{}'", self.handle, side, self.name)
        }
    }

    fn bucket_cap(&self) -> f64 {
        (self.rate as f64 * 0.05).max(4.0 * MAX_DATAGRAM as f64)
    }

    fn refill(&mut self, now: Instant) {
        let dt = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + dt * self.rate as f64).min(self.bucket_cap());
    }

    pub fn pending_unreliable(&self) -> usize {
        self.lanes.total_queued()
    }
    /// Whether the sender thread has something to do for this connection now (cheap; a false
    /// alarm costs one empty pump, never a missed send).
    pub fn has_due(&self, now: Instant) -> bool {
        self.state == STATE_CONNECTED
            && self.tx.is_some()
            && (self.rel_tx.retransmit_maybe_due(now)
                || self.rel_tx.next_new().is_some()
                || self.lanes.total_queued() > 0)
    }
    pub fn pending_reliable(&self) -> usize {
        self.rel_tx.unsent_bytes
    }
    /// How long a message queued now would wait before going on the wire (one lane).
    pub fn queue_time_us(&self) -> i64 {
        let pending = (self.pending_unreliable() + self.pending_reliable()) as f64;
        let debt = (-self.tokens).max(0.0);
        (((pending + debt) / self.rate.max(1) as f64) * 1e6) as i64
    }
    /// The same for one lane, with the lanes' priorities and weights: reliable data goes
    /// first, then every lane of a better priority, then this lane at its weighted share.
    pub fn lane_queue_time_us(&self, l: usize) -> i64 {
        let rate = self.rate.max(1) as f64;
        let debt = (-self.tokens).max(0.0);
        let p = self.lanes.prio[l];
        let ahead: f64 = (0..self.lanes.count)
            .filter(|&o| self.lanes.prio[o] < p)
            .map(|o| self.lanes.queued[o] as f64)
            .sum();
        let same_w: f64 = (0..self.lanes.count)
            .filter(|&o| self.lanes.prio[o] == p && (o == l || self.lanes.queued[o] > 0))
            .map(|o| self.lanes.weight[o].max(1) as f64)
            .sum();
        let share = self.lanes.weight[l].max(1) as f64 / same_w.max(1.0);
        let t = (debt + self.pending_reliable() as f64 + ahead) / rate
            + self.lanes.queued[l] as f64 / (rate * share);
        (t * 1e6) as i64
    }

    pub fn info_bytes(&self) -> [u8; CONN_INFO_SIZE] {
        let mut b = [0u8; CONN_INFO_SIZE];
        // identity: the remote IP address
        put_i32(&mut b, 0, IDENTITY_TYPE_IP_ADDRESS);
        put_i32(&mut b, 4, 18);
        b[8..26].copy_from_slice(&ipaddr_bytes(&self.peer));
        put_i64(&mut b, INFO_USER_DATA, self.user_data);
        put_u32(&mut b, INFO_LISTEN_SOCKET, self.listen_handle());
        b[INFO_ADDR_REMOTE..INFO_ADDR_REMOTE + 18].copy_from_slice(&ipaddr_bytes(&self.peer));
        put_i32(&mut b, INFO_STATE, self.state);
        put_i32(&mut b, INFO_END_REASON, self.end_reason);
        put_str(&mut b, INFO_END_DEBUG, 128, &self.end_debug);
        let desc = if self.name.is_empty() {
            format!("#{} pnet {}", self.handle, self.peer)
        } else {
            format!("#{} pnet {} '{}'", self.handle, self.peer, self.name)
        };
        put_str(&mut b, INFO_DESCRIPTION, 128, &desc);
        put_i32(&mut b, INFO_FLAGS, CONN_INFO_FLAGS_UNAUTHENTICATED);
        b
    }

    fn listen_handle(&self) -> u32 {
        match self.side {
            Side::Server { listen } => listen,
            Side::Client { .. } => 0,
        }
    }

    fn release_inbox(&mut self) {
        while let Some(m) = self.inbox.pop_front() {
            unsafe { release_message(m.0) };
        }
    }
}

pub struct StatusEvent {
    pub handle: u32,
    pub callback: usize,
    pub old_state: i32,
    pub info: Box<[u8; CONN_INFO_SIZE]>,
}

#[derive(Default)]
pub struct Stats {
    pub pkts_in: AtomicU64,
    pub pkts_out: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub inits: AtomicU64,
    pub accepts_sent: AtomicU64,
    pub confirmed: AtomicU64,
    pub hs_done: AtomicU64,
    pub hs_us_total: AtomicU64,
    pub hs_us_max: AtomicU64,
    pub client_connects: AtomicU64,
    pub client_connected: AtomicU64,
    pub decrypt_fail: AtomicU64,
    pub unknown_conn: AtomicU64,
    pub bad_handshake: AtomicU64,
    pub send_errors: AtomicU64,
    pub retransmits: AtomicU64,
    pub fake_dropped: AtomicU64,
    pub fake_delayed: AtomicU64,
    pub fake_dup: AtomicU64,
    pub closed_timeout: AtomicU64,
    pub closed_by_peer: AtomicU64,
    pub closed_by_app: AtomicU64,
    pub msgs_in: AtomicU64,
    pub msgs_out: AtomicU64,
    pub limit_exceeded: AtomicU64,
    pub ignored: AtomicU64,
    pub callbacks: AtomicU64,
    /// Reactor turns that ended with a socket still holding datagrams (it fell behind).
    pub behind: AtomicU64,
}

struct Delayed {
    at: Instant,
    seq: u64,
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    bytes: Vec<u8>,
}
impl PartialEq for Delayed {
    fn eq(&self, o: &Self) -> bool {
        self.at == o.at && self.seq == o.seq
    }
}
impl Eq for Delayed {}
impl PartialOrd for Delayed {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Delayed {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        // a min-heap on time
        o.at.cmp(&self.at).then(o.seq.cmp(&self.seq))
    }
}

struct HsJob {
    listen: Arc<Listen>,
    init: Vec<u8>,
    from: SocketAddr,
    nonce: [u8; 16],
    name: String,
    at: Instant,
}

#[derive(Default)]
pub struct Tables {
    next_handle: u32,
    next_token: usize,
    next_conn_id: u32,
    pub conns: HashMap<u32, Arc<Mutex<Conn>>>,
    by_conn_id: HashMap<u32, u32>,
    pending_by_addr: HashMap<SocketAddr, u32>,
    hs_jobs: HashSet<SocketAddr>,
    pub listens: HashMap<u32, Arc<Listen>>,
    listen_by_token: HashMap<Token, u32>,
    client_by_token: HashMap<Token, u32>,
    pub groups: HashMap<u32, Arc<PollGroup>>,
}

impl Tables {
    fn handle(&mut self) -> u32 {
        loop {
            self.next_handle = self.next_handle.wrapping_add(1);
            let h = self.next_handle;
            if h != 0
                && !self.conns.contains_key(&h)
                && !self.listens.contains_key(&h)
                && !self.groups.contains_key(&h)
            {
                return h;
            }
        }
    }
    fn token(&mut self) -> Token {
        self.next_token += 1;
        Token(self.next_token)
    }
    fn conn_id(&mut self) -> u32 {
        loop {
            let mut b = [0u8; 4];
            let _ = getrandom::getrandom(&mut b);
            let id = u32::from_le_bytes(b) ^ self.next_conn_id.wrapping_mul(0x9E37_79B9);
            self.next_conn_id = self.next_conn_id.wrapping_add(1);
            if id != 0 && !self.by_conn_id.contains_key(&id) {
                return id;
            }
        }
    }
}

pub struct Engine {
    pub tables: RwLock<Tables>,
    pub callbacks: Mutex<VecDeque<StatusEvent>>,
    registry: Registry,
    waker: Waker,
    delayed: Mutex<BinaryHeap<Delayed>>,
    delayed_seq: AtomicU64,
    stop: AtomicBool,
    pub stats: Stats,
    pub t0: Instant,
    threads: Mutex<Vec<JoinHandle<()>>>,
    hs_tx: Mutex<Option<Sender<HsJob>>>,
    flushers: Vec<Flusher>,
    /// When the reactor last left a socket with datagrams still waiting (now_us), 0 when it has
    /// caught up. ACKs may be sitting unread meanwhile: retransmitting then only adds load.
    rx_behind_since: AtomicI64,
}

/// One sender thread: connections with queued messages, flushed in a batch.
pub struct Flusher {
    queue: Mutex<Vec<Arc<Mutex<Conn>>>>,
    cv: std::sync::Condvar,
    scheduled: AtomicBool,
}

thread_local! {
    /// Sender threads to wake when the current SendMessages batch ends (bit 63: a batch is on).
    static WAKE_DEFER: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
const WAKE_ACTIVE: u64 = 1 << 63;

/// One SendMessages call: the sender threads are woken once, when it ends.
pub struct WakeBatch<'a> {
    e: Option<&'a Engine>,
}

impl<'a> WakeBatch<'a> {
    pub fn begin(e: Option<&'a Engine>) -> WakeBatch<'a> {
        if e.is_some() {
            WAKE_DEFER.with(|d| d.set(WAKE_ACTIVE));
        }
        WakeBatch { e }
    }
}

impl Drop for WakeBatch<'_> {
    fn drop(&mut self) {
        let Some(e) = self.e else { return };
        let mask = WAKE_DEFER.with(|d| d.replace(0)) & !WAKE_ACTIVE;
        if mask == 0 {
            return;
        }
        for i in 0..e.flushers.len().min(63) {
            if mask & (1u64 << i) != 0 {
                e.wake_flusher(i);
            }
        }
        // more than 63 sender threads: the rest share bits; wake them all
        for i in 63..e.flushers.len() {
            e.wake_flusher(i);
        }
    }
}

/// k_nSteamNetworkingSend_UseCurrentThread: send in the caller's thread, not the service thread.
pub const SEND_USE_CURRENT_THREAD: i32 = 16;
/// k_cbMaxUnreliableMsgSizeSend: GNS sends a larger unreliable message as reliable.
pub const MAX_UNRELIABLE_SEND: usize = 15 * 1100;

/// sendmmsg/recvmmsg (Linux): on unless PNET_GNS_MMSG=0.
#[cfg(target_os = "linux")]
fn mmsg_enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var("PNET_GNS_MMSG")
            .map(|v| v.trim() != "0")
            .unwrap_or(true)
    })
}

fn send_threads() -> usize {
    std::env::var("PNET_GNS_SEND_THREADS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| (1..=32).contains(n))
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| (n.get() / 8).clamp(1, 4))
                .unwrap_or(1)
        })
}

static ENGINE: Mutex<Option<Arc<Engine>>> = Mutex::new(None);
static MODULE_DIR: OnceLock<PathBuf> = OnceLock::new();

pub fn engine() -> Option<Arc<Engine>> {
    lock(&ENGINE).clone()
}

/// The running engine for an API call: one atomic load, no lock, no reference count. Every
/// engine ever started is kept (KEPT) until the process ends, so the reference stays valid even
/// if Kill runs meanwhile (the call then sees a stopped engine and fails as it should).
static CURRENT: std::sync::atomic::AtomicPtr<Engine> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
static KEPT: Mutex<Vec<Arc<Engine>>> = Mutex::new(Vec::new());

pub fn current() -> Option<&'static Engine> {
    let p = CURRENT.load(Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        Some(unsafe { &*p })
    }
}

pub fn set_module_dir(dir: PathBuf) {
    let _ = MODULE_DIR.set(dir);
}

pub fn module_dir() -> PathBuf {
    MODULE_DIR
        .get()
        .cloned()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default())
}

/// A lock taken on behalf of the host: a wait (another pnet thread held it) is counted and timed.
pub fn lock_host<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    match m.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => {
            let t = Instant::now();
            let g = lock(m);
            tele::add(&TELE.lock_waits, 1);
            tele::add(&TELE.lock_wait_ns, t.elapsed().as_nanos() as u64);
            g
        }
    }
}

/// Hand waiting messages to the host, oldest first, dropping stale unreliable ones on the way
/// (at most 65,536 per call, so one call never holds the queue for long): (taken, dropped).
fn take_messages(
    q: &mut Inbound,
    out: &mut [*mut SteamNetworkingMessage],
    now: i64,
    lim: &Limits,
) -> (usize, u64) {
    let mut n = 0usize;
    let mut shed = 0u64;
    while n < out.len() {
        let Some(m) = q.pop_front() else { break };
        let (_, stale) = unsafe { settle_inbound(m.0, now, lim) };
        if stale {
            unsafe { release_message(m.0) };
            shed += 1;
            if shed >= 65_536 {
                break;
            }
            continue;
        }
        out[n] = m.0;
        n += 1;
    }
    (n, shed)
}

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

pub fn hex(b: &[u8], n: usize) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for x in b.iter().take(n) {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// First 8 bytes of SHA-256 of a public key, as hex: how logs name a server key.
pub fn key_fingerprint(public: &[u8]) -> String {
    hex(&sha256(public), 8)
}

/// A small SHA-256 (fingerprints in the log only), so this crate needs no hash dependency.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut m = data.to_vec();
    let bits = (data.len() as u64) * 8;
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&bits.to_be_bytes());
    for chunk in m.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v[7] = v[6];
            v[6] = v[5];
            v[5] = v[4];
            v[4] = v[3].wrapping_add(t1);
            v[3] = v[2];
            v[2] = v[1];
            v[1] = v[0];
            v[0] = t1.wrapping_add(t2);
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

// ---------------------------------------------------------------------------------------- keys

pub fn key_dir() -> PathBuf {
    match std::env::var("PNET_GNS_KEY_DIR") {
        Ok(d) if !d.trim().is_empty() => PathBuf::from(d),
        _ => module_dir().join("pnet-keys"),
    }
}

/// The server's X-Wing secret: PNET_GNS_SERVER_KEY, else server.key in the key folder
/// (PNET_GNS_KEY_DIR, else pnet-keys next to the library). When there is none, a new pair
/// is made there, its public half beside it for the clients to pin.
pub fn server_secret() -> Result<(Vec<u8>, Option<Vec<u8>>, String), String> {
    if let Ok(p) = std::env::var("PNET_GNS_SERVER_KEY") {
        let p = PathBuf::from(p);
        let sk = crypto::load_secret(&p)
            .map_err(|e| format!("PNET_GNS_SERVER_KEY {}: {e}", p.display()))?;
        let pk = std::fs::read(p.with_extension("pub")).ok();
        return Ok((sk, pk, p.display().to_string()));
    }
    let dir = key_dir();
    let skp = dir.join("server.key");
    if !skp.exists() {
        match crypto::keygen(&dir) {
            Ok((pk, sk)) => plog!(IMPORTANT, "no server key was given: made a new pnet key pair in {} ({} and {}); clients must pin {}",
                dir.display(), sk.display(), pk.display(), pk.display()),
            Err(e) => return Err(format!("cannot make a server key in {}: {e}", dir.display())),
        }
    }
    let sk = crypto::load_secret(&skp).map_err(|e| format!("{}: {e}", skp.display()))?;
    let pk = std::fs::read(dir.join("server.pub")).ok();
    Ok((sk, pk, skp.display().to_string()))
}

/// The server public key a client pins: PNET_GNS_SERVER_PUB, else server.pub in the key folder.
pub fn server_public() -> Result<(Vec<u8>, PathBuf), String> {
    let p = match std::env::var("PNET_GNS_SERVER_PUB") {
        Ok(p) if !p.trim().is_empty() => PathBuf::from(p),
        _ => key_dir().join("server.pub"),
    };
    crypto::load_public(&p)
        .map(|k| (k, p.clone()))
        .map_err(|e| format!("{}: {e}", p.display()))
}

pub fn now_us(e: &Engine) -> i64 {
    e.t0.elapsed().as_micros() as i64 + 1_000_000
}

// ---------------------------------------------------------------------------------------- lifecycle

fn hs_workers() -> usize {
    std::env::var("PNET_GNS_HS_WORKERS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| (1..=32).contains(n))
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| (n.get() / 4).clamp(1, 4))
                .unwrap_or(2)
        })
}

pub fn start() -> Result<Arc<Engine>, String> {
    let mut slot = lock(&ENGINE);
    if let Some(e) = slot.as_ref() {
        return Ok(e.clone());
    }
    crate::init_logging();
    let poll = Poll::new().map_err(|e| format!("mio poll: {e}"))?;
    let registry = poll
        .registry()
        .try_clone()
        .map_err(|e| format!("mio registry: {e}"))?;
    let waker = Waker::new(poll.registry(), WAKER).map_err(|e| format!("mio waker: {e}"))?;
    let (hs_tx, hs_rx) = crossbeam_channel::unbounded::<HsJob>();
    let e = Arc::new(Engine {
        tables: RwLock::new(Tables {
            next_handle: 0x1000,
            next_token: 1,
            ..Default::default()
        }),
        callbacks: Mutex::new(VecDeque::new()),
        registry,
        waker,
        delayed: Mutex::new(BinaryHeap::new()),
        delayed_seq: AtomicU64::new(0),
        stop: AtomicBool::new(false),
        stats: Stats::default(),
        t0: crate::log::start(),
        threads: Mutex::new(Vec::new()),
        hs_tx: Mutex::new(Some(hs_tx)),
        flushers: (0..send_threads())
            .map(|_| Flusher {
                queue: Mutex::new(Vec::new()),
                cv: std::sync::Condvar::new(),
                scheduled: AtomicBool::new(false),
            })
            .collect(),
        rx_behind_since: AtomicI64::new(0),
    });
    let mut threads = Vec::new();
    let r = e.clone();
    threads.push(
        std::thread::Builder::new()
            .name("pnet-gns-reactor".into())
            .spawn(move || reactor(r, poll))
            .map_err(|e| format!("reactor thread: {e}"))?,
    );
    for i in 0..e.flushers.len() {
        let r = e.clone();
        threads.push(
            std::thread::Builder::new()
                .name(format!("pnet-gns-send{i}"))
                .spawn(move || flusher(r, i))
                .map_err(|e| format!("sender thread: {e}"))?,
        );
    }
    let workers = hs_workers();
    for i in 0..workers {
        let r = e.clone();
        let rx = hs_rx.clone();
        threads.push(
            std::thread::Builder::new()
                .name(format!("pnet-gns-hs{i}"))
                .spawn(move || hs_worker(r, rx))
                .map_err(|e| format!("handshake thread: {e}"))?,
        );
    }
    if limits().stats_ms > 0 {
        let r = e.clone();
        threads.push(
            std::thread::Builder::new()
                .name("pnet-gns-stats".into())
                .spawn(move || stats_writer(r))
                .map_err(|e| format!("stats thread: {e}"))?,
        );
    }
    *lock(&e.threads) = threads;
    let none = Table::default();
    plog!(IMPORTANT, "GameNetworkingSockets_Init: {VERSION}; {workers} handshake worker(s), {} sender thread(s); send rate {} B/s, send buffer {} B, timeouts {} / {} ms",
        e.flushers.len(), effective_i32(&none, CFG_SEND_RATE_MAX), effective_i32(&none, CFG_SEND_BUFFER_SIZE),
        effective_i32(&none, CFG_TIMEOUT_INITIAL), effective_i32(&none, CFG_TIMEOUT_CONNECTED));
    let lim = limits();
    plog!(IMPORTANT, "overload rules: unreliable messages older than {} ms when the host takes them are dropped; at most {} unreliable message(s) and {} reliable byte(s) wait per connection (past that: unreliable dropped, reliable not acknowledged so the peer resends); unreliable sends expire after {} ms in a lane; stats every {} ms; {}",
        lim.recv_max_age_us / 1000, lim.recv_max_unrel, lim.recv_max_rel_bytes,
        lim.send_max_age.map(|d| d.as_millis() as i64).unwrap_or(0), lim.stats_ms, io_note());
    *slot = Some(e.clone());
    lock(&KEPT).push(e.clone());
    CURRENT.store(Arc::as_ptr(&e) as *mut Engine, Ordering::Release);
    tele::calibrate();
    Ok(e)
}

fn io_note() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        if mmsg_enabled() {
            return "datagrams in batches (recvmmsg/sendmmsg)";
        }
    }
    "datagrams one system call each"
}

/// Where the stats lines go: PNET_GNS_STATS_FILE, else beside the log.
fn stats_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("PNET_GNS_STATS_FILE") {
        if !p.trim().is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    let log = crate::log::path()?;
    let name = log
        .file_name()?
        .to_string_lossy()
        .replace("pnet-gns-", "pnet-gns-stats-")
        .replace(".log", ".jsonl");
    Some(log.with_file_name(name))
}

/// One JSON line per interval (see telemetry.rs), and the host-stall warnings.
fn stats_writer(e: Arc<Engine>) {
    use std::io::Write;
    let lim = *limits();
    let every = Duration::from_millis(lim.stats_ms.max(100));
    let path = stats_path();
    let mut file = path.as_ref().and_then(|p| {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .ok()
    });
    match (&path, &file) {
        (Some(p), Some(_)) => plog!(
            MSG,
            "stats: one JSON line every {} ms in {}",
            every.as_millis(),
            p.display()
        ),
        (Some(p), None) => plog!(
            WARNING,
            "stats: cannot open {}; no stats lines",
            p.display()
        ),
        _ => plog!(WARNING, "stats: no log folder; no stats lines"),
    }
    let mut stall_since: Option<i64> = None;
    let mut stall_said = 0i64;
    let mut next = Instant::now() + every;
    loop {
        while Instant::now() < next {
            if e.stop.load(Ordering::Relaxed) {
                if let Some(f) = file.as_mut() {
                    let _ = f.write_all(e.stats_line("final").as_bytes());
                }
                return;
            }
            std::thread::sleep(Duration::from_millis(50).min(every));
        }
        next += every;
        let line = e.stats_line("periodic");
        if let Some(f) = file.as_mut() {
            let _ = f.write_all(line.as_bytes());
        }
        // A host that stopped taking messages while some wait: a frozen game thread, an
        // overloaded server loop. Said when it starts, every 10 s while it lasts, and when it ends.
        let now = now_us(&e);
        let last = TELE.last_host_poll_us.load(Ordering::Relaxed);
        let (waiting, oldest_ms) = e.inbound_waiting(now);
        let idle_ms = if last > 0 { (now - last) / 1000 } else { 0 };
        if last > 0 && waiting > 0 && idle_ms >= 2000 {
            match stall_since {
                None => {
                    stall_since = Some(last);
                    stall_said = now;
                    plog!(WARNING, "the host has not taken messages for {:.1} s; {waiting} waiting (oldest {oldest_ms} ms)", idle_ms as f64 / 1000.0);
                }
                Some(_) if now - stall_said >= 10_000_000 => {
                    stall_said = now;
                    plog!(WARNING, "the host still has not taken messages ({:.1} s); {waiting} waiting (oldest {oldest_ms} ms)", idle_ms as f64 / 1000.0);
                }
                _ => {}
            }
        } else if let Some(since) = stall_since {
            if idle_ms < 2000 {
                plog!(
                    MSG,
                    "the host takes messages again after {:.1} s",
                    (now - since) as f64 / 1e6
                );
                stall_since = None;
            }
        }
    }
}

pub fn kill() {
    let e = lock(&ENGINE).take();
    let Some(e) = e else { return };
    CURRENT.store(std::ptr::null_mut(), Ordering::Release);
    let (nconn, nlisten) = {
        let t = e.rtables();
        (t.conns.len(), t.listens.len())
    };
    plog!(
        IMPORTANT,
        "GameNetworkingSockets_Kill: closing {nconn} connection(s) and {nlisten} listen socket(s)"
    );
    let conns: Vec<Arc<Mutex<Conn>>> = e.rtables().conns.values().cloned().collect();
    let now = Instant::now();
    for c in conns {
        let mut c = lock(&c);
        if c.state == STATE_CONNECTED {
            let f = stream::close_frame(END_APP_GENERIC, "pnet: the peer shut its networking down");
            e.send_frames(&mut c, &[f.clone()], now);
            e.send_frames(&mut c, &[f], now);
        }
        c.state = STATE_NONE;
        c.release_inbox();
    }
    {
        let t = e.rtables();
        for g in t.groups.values() {
            let mut q = lock(&g.queue);
            while let Some(m) = q.pop_front() {
                unsafe { release_message(m.0) };
            }
        }
    }
    e.stop.store(true, Ordering::SeqCst);
    lock(&e.hs_tx).take();
    for f in &e.flushers {
        f.scheduled.store(true, Ordering::SeqCst);
        f.cv.notify_all();
    }
    let _ = e.waker.wake();
    let threads: Vec<JoinHandle<()>> = lock(&e.threads).drain(..).collect();
    for h in threads {
        let _ = h.join();
    }
    e.flush_delayed(Instant::now() + Duration::from_secs(3600));
    e.log_stats("final");
    *e.wtables() = Tables::default();
    lock(&e.callbacks).clear();
}

// ---------------------------------------------------------------------------------------- threads

/// ACKs to send: now (end of this receive batch), or by a deadline (delayed ACKs).
#[derive(Default)]
struct Acks {
    now: Vec<Arc<Mutex<Conn>>>,
    later: VecDeque<(Instant, Arc<Mutex<Conn>>)>,
}

enum Target {
    Listen(Arc<Listen>),
    Client(Arc<Mutex<Conn>>, Arc<UdpSocket>),
}

/// recvmmsg buffers: 32 datagrams of up to 2 KiB (pnet's largest is a ~1.4 KB handshake init).
#[cfg(target_os = "linux")]
struct RecvBatch {
    bufs: Vec<[u8; 2048]>,
    addrs: Vec<libc::sockaddr_storage>,
    iovs: Vec<libc::iovec>,
    hdrs: Vec<libc::mmsghdr>,
}

#[cfg(target_os = "linux")]
impl RecvBatch {
    const N: usize = 32;

    fn new() -> RecvBatch {
        RecvBatch {
            bufs: vec![[0u8; 2048]; Self::N],
            addrs: vec![unsafe { std::mem::zeroed() }; Self::N],
            iovs: Vec::with_capacity(Self::N),
            hdrs: Vec::with_capacity(Self::N),
        }
    }

    /// Up to N datagrams from the socket (WouldBlock when none waits).
    fn recv(&mut self, socket: &UdpSocket) -> std::io::Result<usize> {
        use std::os::fd::AsRawFd;
        self.iovs.clear();
        self.hdrs.clear();
        for i in 0..Self::N {
            self.iovs.push(libc::iovec {
                iov_base: self.bufs[i].as_mut_ptr() as *mut libc::c_void,
                iov_len: 2048,
            });
        }
        for i in 0..Self::N {
            let mut h: libc::mmsghdr = unsafe { std::mem::zeroed() };
            h.msg_hdr.msg_name =
                &mut self.addrs[i] as *mut libc::sockaddr_storage as *mut libc::c_void;
            h.msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            h.msg_hdr.msg_iov = &mut self.iovs[i] as *mut libc::iovec;
            h.msg_hdr.msg_iovlen = 1;
            self.hdrs.push(h);
        }
        let r = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                self.hdrs.as_mut_ptr(),
                Self::N as libc::c_uint,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        if r < 0 {
            Err(std::io::Error::last_os_error())
        } else if r == 0 {
            Err(std::io::ErrorKind::WouldBlock.into())
        } else {
            Ok(r as usize)
        }
    }

    /// The i-th datagram: (length, source, truncated).
    fn meta(&self, i: usize) -> (usize, Option<SocketAddr>, bool) {
        let h = &self.hdrs[i];
        let truncated = h.msg_hdr.msg_flags & libc::MSG_TRUNC != 0;
        (h.msg_len as usize, sockaddr_to(&self.addrs[i]), truncated)
    }
}

#[cfg(target_os = "linux")]
fn sockaddr_to(s: &libc::sockaddr_storage) -> Option<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};
    match s.ss_family as i32 {
        libc::AF_INET => {
            let a = unsafe { &*(s as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
            Some(SocketAddr::new(
                Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)).into(),
                u16::from_be(a.sin_port),
            ))
        }
        libc::AF_INET6 => {
            let a = unsafe { &*(s as *const libc::sockaddr_storage as *const libc::sockaddr_in6) };
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(a.sin6_addr.s6_addr),
                u16::from_be(a.sin6_port),
                a.sin6_flowinfo,
                a.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// Datagrams taken from one socket per reactor turn before the others get theirs.
const DRAIN_BUDGET: usize = 2048;
/// The longest retransmissions wait for the reactor to catch up with its sockets.
const RETX_HOLD_MAX: Duration = Duration::from_millis(2000);

fn reactor(e: Arc<Engine>, mut poll: Poll) {
    let mut events = Events::with_capacity(1024);
    let mut buf = vec![0u8; 65_536];
    let mut next_sweep = Instant::now() + SWEEP;
    let mut next_stats = Instant::now() + STATS_EVERY;
    let mut acks = Acks::default();
    // Sockets not drained to WouldBlock last turn. They must be finished: on Windows a
    // socket's readiness is re-armed only by a read that would block.
    let mut unfinished: Vec<Token> = Vec::new();
    let mut tokens: Vec<Token> = Vec::new();
    let mut seen: HashSet<Token> = HashSet::new();
    let mut recv_errors = 0u64;
    let mut behind_turns = 0u64;
    #[cfg(target_os = "linux")]
    let mut rb = RecvBatch::new();
    while !e.stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        let mut timeout = next_sweep.saturating_duration_since(now);
        if let Some(t) = e.next_delayed() {
            timeout = timeout.min(t.saturating_duration_since(now));
        }
        if let Some((t, _)) = acks.later.front() {
            timeout = timeout.min(t.saturating_duration_since(now));
        }
        if !unfinished.is_empty() {
            timeout = Duration::ZERO;
        }
        if let Err(err) = poll.poll(&mut events, Some(timeout)) {
            if err.kind() != std::io::ErrorKind::Interrupted {
                plog!(ERROR, "reactor: poll failed: {err}");
                std::thread::sleep(Duration::from_millis(5));
            }
            continue;
        }
        let busy_from = Instant::now();
        tokens.clear();
        seen.clear();
        for t in unfinished.drain(..) {
            if seen.insert(t) {
                tokens.push(t);
            }
        }
        for ev in events.iter() {
            if ev.token() != WAKER && seen.insert(ev.token()) {
                tokens.push(ev.token());
            }
        }
        for &token in &tokens {
            let target = {
                let t = e.rtables();
                if let Some(h) = t.listen_by_token.get(&token) {
                    t.listens.get(h).cloned().map(Target::Listen)
                } else if let Some(h) = t.client_by_token.get(&token) {
                    t.conns.get(h).cloned().map(|c| {
                        let s = lock(&c).socket.clone();
                        Target::Client(c, s)
                    })
                } else {
                    None
                }
            };
            let Some(target) = target else { continue };
            let socket = match &target {
                Target::Listen(l) => l.socket.clone(),
                Target::Client(_, s) => s.clone(),
            };
            let mut drained = 0usize;
            let mut errors_here = 0usize;
            #[cfg(target_os = "linux")]
            if mmsg_enabled() {
                // recvmmsg: up to 32 datagrams a system call
                loop {
                    if drained >= DRAIN_BUDGET || errors_here >= 64 {
                        unfinished.push(token);
                        break;
                    }
                    match rb.recv(&socket) {
                        Ok(k) => {
                            tele::add(&TELE.reactor_reads, 1);
                            for i in 0..k {
                                let (n, from, truncated) = rb.meta(i);
                                drained += 1;
                                if drained % 64 == 63 {
                                    e.flush_acks(&mut acks);
                                }
                                let Some(from) = from else { continue };
                                if truncated {
                                    continue;
                                }
                                let now = Instant::now();
                                e.stats.pkts_in.fetch_add(1, Ordering::Relaxed);
                                e.stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                                if SHARED.fake_active.load(Ordering::Relaxed) && e.fake_drop_recv()
                                {
                                    continue;
                                }
                                let data = &mut rb.bufs[i][..n];
                                match &target {
                                    Target::Listen(l) => {
                                        e.on_server_datagram(l, data, from, now, &mut acks)
                                    }
                                    Target::Client(c, _) => {
                                        e.on_client_datagram(c, data, from, now, &mut acks)
                                    }
                                }
                            }
                            tele::add(&TELE.reactor_dgrams, k as u64);
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(err)
                            if err.kind() == std::io::ErrorKind::ConnectionReset
                                || err.kind() == std::io::ErrorKind::ConnectionRefused =>
                        {
                            continue
                        }
                        Err(err) => {
                            errors_here += 1;
                            recv_errors += 1;
                            if recv_errors <= 20 || recv_errors % 1000 == 0 {
                                plog!(WARNING, "reactor: receive error on socket {token:?} ({recv_errors} so far): {err}");
                            }
                        }
                    }
                }
                continue;
            }
            loop {
                if drained % 64 == 63 {
                    // keep ACK delay bounded while a busy socket is drained
                    e.flush_acks(&mut acks);
                }
                if drained >= DRAIN_BUDGET || errors_here >= 64 {
                    unfinished.push(token);
                    break;
                }
                drained += 1;
                tele::add(&TELE.reactor_reads, 1);
                match socket.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        let now = Instant::now();
                        tele::add(&TELE.reactor_dgrams, 1);
                        e.stats.pkts_in.fetch_add(1, Ordering::Relaxed);
                        e.stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                        if SHARED.fake_active.load(Ordering::Relaxed) && e.fake_drop_recv() {
                            continue;
                        }
                        match &target {
                            Target::Listen(l) => {
                                e.on_server_datagram(l, &mut buf[..n], from, now, &mut acks)
                            }
                            Target::Client(c, _) => {
                                e.on_client_datagram(c, &mut buf[..n], from, now, &mut acks)
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    // Windows reports an ICMP port-unreachable as a reset on the UDP socket.
                    Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(err) => {
                        // Keep reading: stopping short of WouldBlock would leave the socket
                        // un-armed on Windows. A run of errors is retried next turn.
                        errors_here += 1;
                        recv_errors += 1;
                        if recv_errors <= 20 || recv_errors % 1000 == 0 {
                            plog!(WARNING, "reactor: receive error on socket {token:?} ({recv_errors} so far): {err}");
                        }
                    }
                }
            }
        }
        // Behind (a socket still holds datagrams) or caught up: the retransmission guard reads it.
        if unfinished.is_empty() {
            e.rx_behind_since.store(0, Ordering::Relaxed);
        } else if e.rx_behind_since.load(Ordering::Relaxed) == 0 {
            e.rx_behind_since.store(now_us(&e), Ordering::Relaxed);
            behind_turns += 1;
            e.stats.behind.fetch_add(1, Ordering::Relaxed);
            if behind_turns <= 20 || behind_turns % 1000 == 0 {
                plog!(MSG, "reactor: behind on {} socket(s) ({} time(s) so far): retransmissions wait until it catches up (up to {} ms)",
                    unfinished.len(), behind_turns, RETX_HOLD_MAX.as_millis());
            }
        }
        // ACKs for every reliable segment received in this batch that wants one now, then the
        // delayed ones whose time has come (a record may have carried them meanwhile)
        e.flush_acks(&mut acks);
        e.flush_delayed_acks(&mut acks);
        let now = Instant::now();
        e.flush_delayed(now);
        if now >= next_sweep {
            let t = Instant::now();
            e.sweep(now);
            tele::add(&TELE.sweep_ns, t.elapsed().as_nanos() as u64);
            tele::add(&TELE.sweeps, 1);
            next_sweep = now + SWEEP;
        }
        if now >= next_stats {
            e.log_stats("periodic");
            next_stats = now + STATS_EVERY;
        }
        tele::add(&TELE.reactor_busy_ns, busy_from.elapsed().as_nanos() as u64);
        tele::add(&TELE.reactor_turns, 1);
    }
    plog!(MSG, "reactor stopped");
}

fn flusher(e: Arc<Engine>, i: usize) {
    let f = &e.flushers[i];
    loop {
        let batch: Vec<Arc<Mutex<Conn>>> = {
            let mut q = lock(&f.queue);
            while q.is_empty() && !e.stop.load(Ordering::Relaxed) {
                q = match f.cv.wait_timeout(q, Duration::from_millis(100)) {
                    Ok((g, _)) => g,
                    Err(p) => p.into_inner().0,
                };
            }
            f.scheduled.store(false, Ordering::SeqCst);
            std::mem::take(&mut *q)
        };
        if e.stop.load(Ordering::Relaxed) {
            break;
        }
        let t0 = Instant::now();
        let conns = batch.len();
        let mut outgoing: Vec<(Arc<UdpSocket>, SocketAddr, Vec<Vec<u8>>)> =
            Vec::with_capacity(conns);
        for c in batch {
            // Frames chosen and sealed under the connection's lock; the datagrams go on the wire
            // after it, so the application's calls on this connection never wait for a send.
            let (socket, peer, records) = {
                let mut g = lock(&c);
                g.dirty = false;
                let now = Instant::now();
                let frames = e.pump_frames(&mut g, now);
                let records = if frames.is_empty() {
                    Vec::new()
                } else {
                    e.plan_frames(&mut g, &frames, now)
                };
                (g.socket.clone(), g.peer, records)
            };
            if !records.is_empty() {
                // encrypted here, with the connection's lock released
                let mut out = Vec::with_capacity(records.len());
                for (r, plain) in &records {
                    let mut d = Vec::new();
                    match r.seal_into(plain, &mut d) {
                        Ok(()) => out.push(d),
                        Err(err) => plog!(ERROR, "sealing a record failed: {err}"),
                    }
                }
                outgoing.push((socket, peer, out));
            }
        }
        e.send_out(&outgoing);
        tele::add(&TELE.send_batches, 1);
        tele::add(&TELE.send_conns, conns as u64);
        tele::add(&TELE.send_busy_ns, t0.elapsed().as_nanos() as u64);
    }
}

fn hs_worker(e: Arc<Engine>, rx: Receiver<HsJob>) {
    while let Ok(job) = rx.recv() {
        if e.stop.load(Ordering::Relaxed) {
            break;
        }
        e.finish_init(job);
    }
}

// ---------------------------------------------------------------------------------------- engine

impl Engine {
    /// The handle tables for a lookup (many readers at once: the reactor, the host's threads).
    pub fn rtables(&self) -> RwLockReadGuard<'_, Tables> {
        self.tables.read().unwrap_or_else(|p| p.into_inner())
    }
    /// The handle tables to change them.
    pub fn wtables(&self) -> RwLockWriteGuard<'_, Tables> {
        self.tables.write().unwrap_or_else(|p| p.into_inner())
    }

    fn flush_acks(&self, acks: &mut Acks) {
        if acks.now.is_empty() {
            return;
        }
        let now = Instant::now();
        for c in acks.now.drain(..) {
            let mut c = lock(&c);
            if c.rel_rx.need_ack && c.tx.is_some() {
                let f = c.rel_rx.ack_frame(now);
                c.ack_due = None;
                self.send_frames(&mut c, &[f], now);
            }
        }
    }

    fn flush_delayed_acks(&self, acks: &mut Acks) {
        let now = Instant::now();
        while let Some((t, _)) = acks.later.front() {
            if *t > now {
                break;
            }
            let (_, c) = acks.later.pop_front().unwrap();
            let mut c = lock(&c);
            if c.ack_due.map(|d| d <= now).unwrap_or(false) {
                c.ack_due = None;
                if c.rel_rx.need_ack && c.tx.is_some() {
                    let f = c.rel_rx.ack_frame(now);
                    self.send_frames(&mut c, &[f], now);
                }
            }
        }
    }

    fn queue_status(&self, c: &Conn, old_state: i32) {
        let cb = if c.callback != 0 {
            c.callback
        } else {
            SHARED.global_callback.load(Ordering::Relaxed)
        };
        let info = Box::new(c.info_bytes());
        lock(&self.callbacks).push_back(StatusEvent {
            handle: c.handle,
            callback: cb,
            old_state,
            info,
        });
    }

    fn set_state(&self, c: &mut Conn, state: i32, reason: i32, debug: &str) {
        if c.state == state {
            return;
        }
        let old = c.state;
        c.state = state;
        if state == STATE_CLOSED_BY_PEER || state == STATE_PROBLEM {
            c.end_reason = reason;
            c.end_debug = debug.to_string();
            plog!(if state == STATE_PROBLEM { WARNING } else { MSG },
                "connection {} {}: {} '{}' after {:.1} s (in {} pkts {} B / {} msgs, out {} pkts {} B / {} msgs, {} retransmits, ping {} ms, {} decrypt drops)",
                c.describe(), if state == STATE_PROBLEM { "FAILED" } else { "closed by the peer" }, reason, debug,
                c.created.elapsed().as_secs_f64(), c.stats.pkts_in, c.stats.bytes_in, c.stats.msgs_in, c.stats.pkts_out,
                c.stats.bytes_out, c.stats.msgs_out, c.rel_tx.retransmits, c.ping_ms, c.stats.decrypt_fail);
            if state == STATE_PROBLEM {
                self.stats.closed_timeout.fetch_add(1, Ordering::Relaxed);
            } else {
                self.stats.closed_by_peer.fetch_add(1, Ordering::Relaxed);
            }
        }
        if !c.app_closed {
            self.queue_status(c, old);
        }
    }

    // ------------------------------------------------------------------- sending

    /// Put one datagram on the wire, through the fake-network impairment when it is on.
    fn transmit(&self, socket: &Arc<UdpSocket>, peer: SocketAddr, bytes: &[u8]) -> bool {
        if SHARED.fake_active.load(Ordering::Relaxed) {
            let f = *lock(&SHARED.fake);
            let mut rng = lock(&SHARED.rng);
            if f.loss_send > 0.0 && rng.pct() < f.loss_send {
                self.stats.fake_dropped.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            let mut delay_ms = f.lag_send_ms.max(0) as f32;
            if f.jitter_avg_ms > 0.0 && rng.pct() < f.jitter_pct.max(0.0) {
                // exponential around the average, capped
                let u = rng.unit().max(1e-6);
                let cap = if f.jitter_max_ms > 0.0 {
                    f.jitter_max_ms
                } else {
                    4.0 * f.jitter_avg_ms
                };
                delay_ms += (-u.ln() * f.jitter_avg_ms).min(cap);
            }
            if f.reorder_send > 0.0 && rng.pct() < f.reorder_send {
                delay_ms += f.reorder_time_ms.max(1) as f32;
            }
            let dup = f.dup_send > 0.0 && rng.pct() < f.dup_send;
            let dup_ms = if dup {
                rng.unit() * f.dup_time_max_ms.max(1) as f32
            } else {
                0.0
            };
            drop(rng);
            if dup {
                self.stats.fake_dup.fetch_add(1, Ordering::Relaxed);
                self.delay(socket, peer, bytes, delay_ms + dup_ms);
            }
            if delay_ms > 0.0 {
                self.delay(socket, peer, bytes, delay_ms);
                return true;
            }
        }
        self.raw_send(socket, peer, bytes)
    }

    fn raw_send(&self, socket: &UdpSocket, peer: SocketAddr, bytes: &[u8]) -> bool {
        let mut attempt = 0;
        loop {
            match socket.send_to(bytes, peer) {
                Ok(n) => {
                    self.stats.pkts_out.fetch_add(1, Ordering::Relaxed);
                    self.stats.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
                    return true;
                }
                // A full socket send buffer (common on Windows): give the stack a moment.
                Err(err)
                    if (err.kind() == std::io::ErrorKind::WouldBlock
                        || err.kind() == std::io::ErrorKind::Interrupted)
                        && attempt < 8 =>
                {
                    attempt += 1;
                    std::thread::yield_now();
                }
                Err(err) => {
                    let n = self.stats.send_errors.fetch_add(1, Ordering::Relaxed);
                    if n < 20 || n % 1000 == 0 {
                        plog!(
                            WARNING,
                            "send to {peer} failed ({} so far, the datagram is dropped): {err}",
                            n + 1
                        );
                    }
                    return false;
                }
            }
        }
    }

    /// A sender thread's datagrams for many connections: on Linux in sendmmsg calls of up to 64
    /// (connections that share the listen socket share the calls), elsewhere one by one.
    fn send_out(&self, outgoing: &[(Arc<UdpSocket>, SocketAddr, Vec<Vec<u8>>)]) {
        let total: usize = outgoing.iter().map(|o| o.2.len()).sum();
        if total == 0 {
            return;
        }
        tele::add(&TELE.send_dgrams, total as u64);
        #[cfg(target_os = "linux")]
        {
            if !SHARED.fake_active.load(Ordering::Relaxed) && mmsg_enabled() {
                let mut i = 0;
                while i < outgoing.len() {
                    // a run of connections on the same socket
                    let mut j = i + 1;
                    while j < outgoing.len() && Arc::ptr_eq(&outgoing[j].0, &outgoing[i].0) {
                        j += 1;
                    }
                    let list: Vec<(SocketAddr, &[u8])> = outgoing[i..j]
                        .iter()
                        .flat_map(|(_, peer, ds)| ds.iter().map(move |d| (*peer, d.as_slice())))
                        .collect();
                    self.sendmmsg_all(&outgoing[i].0, &list);
                    i = j;
                }
                return;
            }
        }
        for (socket, peer, ds) in outgoing {
            for d in ds {
                tele::add(&TELE.send_calls, 1);
                self.transmit(socket, *peer, d);
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn sendmmsg_all(&self, socket: &UdpSocket, list: &[(SocketAddr, &[u8])]) {
        use std::os::fd::AsRawFd;
        let fd = socket.as_raw_fd();
        let mut start = 0usize;
        let mut spins = 0u32;
        while start < list.len() {
            let chunk = &list[start..list.len().min(start + 64)];
            let addrs: Vec<socket2::SockAddr> = chunk
                .iter()
                .map(|(a, _)| socket2::SockAddr::from(*a))
                .collect();
            let mut iovs: Vec<libc::iovec> = chunk
                .iter()
                .map(|(_, d)| libc::iovec {
                    iov_base: d.as_ptr() as *mut libc::c_void,
                    iov_len: d.len(),
                })
                .collect();
            let mut hdrs: Vec<libc::mmsghdr> = Vec::with_capacity(chunk.len());
            for k in 0..chunk.len() {
                let mut h: libc::mmsghdr = unsafe { std::mem::zeroed() };
                h.msg_hdr.msg_name = addrs[k].as_ptr() as *mut libc::c_void;
                h.msg_hdr.msg_namelen = addrs[k].len();
                h.msg_hdr.msg_iov = &mut iovs[k] as *mut libc::iovec;
                h.msg_hdr.msg_iovlen = 1;
                hdrs.push(h);
            }
            tele::add(&TELE.send_calls, 1);
            let r = unsafe { libc::sendmmsg(fd, hdrs.as_mut_ptr(), hdrs.len() as libc::c_uint, 0) };
            if r > 0 {
                let r = r as usize;
                let bytes: usize = chunk[..r].iter().map(|(_, d)| d.len()).sum();
                self.stats.pkts_out.fetch_add(r as u64, Ordering::Relaxed);
                self.stats
                    .bytes_out
                    .fetch_add(bytes as u64, Ordering::Relaxed);
                start += r;
                spins = 0;
                continue;
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) | Some(libc::ENOBUFS) if spins < 8 => {
                    // the socket's send buffer is full: give the stack a moment, as raw_send does
                    spins += 1;
                    std::thread::yield_now();
                }
                _ => {
                    // this datagram cannot go (an unreachable address, a full buffer that stays
                    // full): counted and logged like a failed send_to, then the rest go on
                    let n = self.stats.send_errors.fetch_add(1, Ordering::Relaxed);
                    if n < 20 || n % 1000 == 0 {
                        plog!(
                            WARNING,
                            "send to {} failed ({} so far, the datagram is dropped): {err}",
                            chunk[0].0,
                            n + 1
                        );
                    }
                    start += 1;
                    spins = 0;
                }
            }
        }
    }

    fn delay(&self, socket: &Arc<UdpSocket>, peer: SocketAddr, bytes: &[u8], ms: f32) {
        self.stats.fake_delayed.fetch_add(1, Ordering::Relaxed);
        let at = Instant::now() + Duration::from_micros((ms * 1000.0) as u64);
        let seq = self.delayed_seq.fetch_add(1, Ordering::Relaxed);
        lock(&self.delayed).push(Delayed {
            at,
            seq,
            socket: socket.clone(),
            peer,
            bytes: bytes.to_vec(),
        });
        let _ = self.waker.wake();
    }

    fn next_delayed(&self) -> Option<Instant> {
        lock(&self.delayed).peek().map(|d| d.at)
    }

    fn flush_delayed(&self, now: Instant) {
        loop {
            let d = {
                let mut q = lock(&self.delayed);
                match q.peek() {
                    Some(d) if d.at <= now => q.pop(),
                    _ => None,
                }
            };
            let Some(d) = d else { break };
            self.raw_send(&d.socket, d.peer, &d.bytes);
        }
    }

    fn fake_drop_recv(&self) -> bool {
        let loss = lock(&SHARED.fake).loss_recv;
        if loss > 0.0 && lock(&SHARED.rng).pct() < loss {
            self.stats.fake_dropped.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// Seal frames into as few records as they fit in and send them.
    pub fn send_frames(&self, c: &mut Conn, frames: &[Vec<u8>], now: Instant) {
        let mut plain: Vec<u8> = Vec::with_capacity(MAX_PLAIN);
        for f in frames {
            if !plain.is_empty() && plain.len() + f.len() > MAX_PLAIN {
                self.seal_send(c, &plain, now);
                plain.clear();
            }
            plain.extend_from_slice(f);
        }
        if !plain.is_empty() {
            self.seal_send(c, &plain, now);
        }
    }

    fn seal_send(&self, c: &mut Conn, plain: &[u8], now: Instant) {
        if let Some(d) = self.seal(c, plain, now) {
            let socket = c.socket.clone();
            if !self.transmit(&socket, c.peer, &d) {
                c.stats.send_errors += 1;
            }
        }
    }

    /// Records for these frames, numbered but not encrypted yet (the sender threads encrypt them
    /// after letting go of the connection's lock, so the host's calls wait less).
    fn plan_frames(
        &self,
        c: &mut Conn,
        frames: &[Vec<u8>],
        now: Instant,
    ) -> Vec<(Reserved, Vec<u8>)> {
        let mut out = Vec::new();
        let mut plain: Vec<u8> = Vec::with_capacity(MAX_PLAIN);
        for f in frames {
            if !plain.is_empty() && plain.len() + f.len() > MAX_PLAIN {
                out.extend(self.reserve_record(c, &plain, now));
                plain.clear();
            }
            plain.extend_from_slice(f);
        }
        if !plain.is_empty() {
            out.extend(self.reserve_record(c, &plain, now));
        }
        out
    }

    /// One record reserved (a pending ACK riding along when it fits), with its plaintext.
    fn reserve_record(
        &self,
        c: &mut Conn,
        plain: &[u8],
        now: Instant,
    ) -> Option<(Reserved, Vec<u8>)> {
        let mut body: Vec<u8> = Vec::with_capacity(plain.len() + stream::ACK_MAX);
        body.extend_from_slice(plain);
        if c.rel_rx.need_ack && plain.len() + stream::ACK_MAX <= MAX_PLAIN && c.rx.is_some() {
            body.extend_from_slice(&c.rel_rx.ack_frame(now));
            c.ack_due = None;
        }
        let (ack, bits) = c.rx.as_ref()?.ack();
        let conn_id = c.conn_id;
        let handle = c.handle;
        let tx = c.tx.as_mut()?;
        match tx.reserve(TYPE_DATA, conn_id, ack, bits) {
            Ok(r) => {
                let len = body.len() + OVERHEAD;
                c.stats.pkts_out += 1;
                c.stats.bytes_out += len as u64;
                c.meter.add(now, true, len);
                c.last_send = now;
                Some((r, body))
            }
            Err(err) => {
                plog!(
                    ERROR,
                    "connection #{handle}: reserving a record failed: {err}"
                );
                None
            }
        }
    }

    /// One record sealed (a pending ACK riding along when it fits): the datagram to send.
    fn seal(&self, c: &mut Conn, plain: &[u8], now: Instant) -> Option<Vec<u8>> {
        // A pending ACK rides along when it fits.
        let mut joined: Vec<u8>;
        let plain =
            if c.rel_rx.need_ack && plain.len() + stream::ACK_MAX <= MAX_PLAIN && c.rx.is_some() {
                joined = Vec::with_capacity(plain.len() + stream::ACK_MAX);
                joined.extend_from_slice(plain);
                joined.extend_from_slice(&c.rel_rx.ack_frame(now));
                c.ack_due = None;
                &joined[..]
            } else {
                plain
            };
        let (ack, bits) = match c.rx.as_ref() {
            Some(rx) => rx.ack(),
            None => return None,
        };
        let conn_id = c.conn_id;
        let handle = c.handle;
        let tx = c.tx.as_mut()?;
        match tx.seal(TYPE_DATA, conn_id, ack, bits, plain) {
            Ok(d) => {
                let d = d.to_vec();
                c.stats.pkts_out += 1;
                c.stats.bytes_out += d.len() as u64;
                c.meter.add(now, true, d.len());
                c.last_send = now;
                Some(d)
            }
            Err(err) => {
                plog!(
                    ERROR,
                    "connection #{handle}: sealing a record failed: {err}"
                );
                None
            }
        }
    }

    /// Everything the pacer allows now: reliable segments (retransmissions first), then the
    /// unreliable lanes by priority and weight. Frames share records where they fit.
    fn pump(&self, c: &mut Conn, now: Instant) {
        let frames = self.pump_frames(c, now);
        if !frames.is_empty() {
            self.send_frames(c, &frames, now);
        }
    }

    /// Retransmissions wait while the reactor is behind on its sockets (the ACKs that would make
    /// them needless may be among the datagrams not read yet), at most RETX_HOLD_MAX.
    fn retransmit_allowed(&self) -> bool {
        let since = self.rx_behind_since.load(Ordering::Relaxed);
        since == 0 || now_us(self) - since > RETX_HOLD_MAX.as_micros() as i64
    }

    /// Hand a connection to its sender thread, once until that thread has flushed it.
    fn schedule(&self, c: &mut Conn, me: &Arc<Mutex<Conn>>) {
        if c.dirty {
            return;
        }
        c.dirty = true;
        let i = c.handle as usize % self.flushers.len();
        lock(&self.flushers[i].queue).push(me.clone());
        // Inside a SendMessages batch the wake-up waits for the end of the batch (one per
        // sender thread instead of one per connection).
        let deferred = WAKE_DEFER.with(|d| {
            let v = d.get();
            if v & WAKE_ACTIVE != 0 {
                d.set(v | (1u64 << (i % 63)));
                true
            } else {
                false
            }
        });
        if !deferred {
            self.wake_flusher(i);
        }
    }

    fn wake_flusher(&self, i: usize) {
        let f = &self.flushers[i];
        if !f.scheduled.swap(true, Ordering::SeqCst) {
            tele::add(&TELE.send_wakeups, 1);
            f.cv.notify_one();
        }
    }

    /// The host is taking messages or running callbacks (the stall detector reads it).
    pub fn note_host_poll(&self) {
        TELE.last_host_poll_us
            .store(now_us(self), Ordering::Relaxed);
    }

    /// The frames the pacer allows now (sent by the caller).
    fn pump_frames(&self, c: &mut Conn, now: Instant) -> Vec<Vec<u8>> {
        let mut frames: Vec<Vec<u8>> = Vec::new();
        if c.state != STATE_CONNECTED || c.tx.is_none() {
            return frames;
        }
        c.refill(now);
        let retransmit = self.retransmit_allowed();
        while c.tokens > 0.0 {
            let budget = (c.tokens as usize).max(MAX_DATAGRAM);
            // Retransmissions go first, whatever their lane.
            if retransmit {
                if let Some((f, _lane)) = c.rel_tx.take_retransmit(now, budget) {
                    self.stats.retransmits.fetch_add(1, Ordering::Relaxed);
                    c.tokens -= (f.len() + WIRE_EXTRA) as f64;
                    frames.push(f);
                    continue;
                }
            }
            // Then the lanes, as GNS schedules them: strict priority, then the weighted share,
            // then the order messages were queued in -- reliable and unreliable alike.
            let rel = c
                .rel_tx
                .next_new()
                .map(|(lane, enq, len)| (lane as usize, enq, len));
            let unrel = c.lanes.pick();
            let take_rel = match (rel, unrel) {
                (None, None) => break,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (Some((rl, renq, _)), Some((_, uk))) => {
                    let rk = c.lanes.key(rl.min(c.lanes.count - 1), renq);
                    rk.0 < uk.0 || (rk.0 == uk.0 && (rk.1 < uk.1 || (rk.1 == uk.1 && rk.2 <= uk.2)))
                }
            };
            if take_rel {
                let (rl, _, len) = rel.unwrap();
                if len > budget {
                    break;
                }
                let (f, _lane) = c.rel_tx.take_new(now);
                let l = rl.min(c.lanes.count - 1);
                let payload = f.len().saturating_sub(stream::REL_HDR);
                c.lanes.rel_unsent[l] = c.lanes.rel_unsent[l].saturating_sub(payload);
                c.lanes.vtime[l] += (f.len() + WIRE_EXTRA) as f64 / c.lanes.weight[l].max(1) as f64;
                c.tokens -= (f.len() + WIRE_EXTRA) as f64;
                frames.push(f);
            } else {
                let (l, _) = unrel.unwrap();
                let q = c.lanes.queues[l].pop_front().unwrap();
                c.lanes.queued[l] -= q.wire;
                if let Some(max_age) = limits().send_max_age {
                    if now.saturating_duration_since(q.at) > max_age {
                        // Too late to be useful (the pacer or a slow peer held it back): not sent.
                        tele::add(&TELE.out_expired, 1);
                        tele::add(&TELE.out_expired_bytes, q.wire as u64);
                        continue;
                    }
                }
                c.lanes.vtime[l] += q.wire as f64 / c.lanes.weight[l].max(1) as f64;
                c.tokens -= q.wire as f64;
                match q.frames {
                    QFrames::One(f) => frames.push(f),
                    QFrames::Many(fs) => frames.extend(fs),
                }
            }
        }
        frames
    }

    /// One message from the application: (EResult, message number).
    pub fn send_message(&self, h: u32, data: &[u8], flags: i32, lane: u16) -> (EResult, i64) {
        let Some(conn_arc) = self.conn_any(h) else {
            return (INVALID_PARAM, 0);
        };
        let mut c = lock_host(&conn_arc);
        if c.app_closed {
            return (INVALID_PARAM, 0);
        }
        if c.state != STATE_CONNECTED && c.state != STATE_CONNECTING {
            return (NO_CONNECTION, 0);
        }
        if data.len() > MAX_MESSAGE_SEND || lane as usize >= c.lanes.count {
            return (INVALID_PARAM, 0);
        }
        let l = lane as usize;
        // GNS: an unreliable message over 16500 bytes goes reliable.
        let reliable = flags & SEND_RELIABLE != 0 || data.len() > MAX_UNRELIABLE_SEND;
        let now = Instant::now();
        if !reliable && flags & SEND_NO_DELAY != 0 {
            // The pinned GNS drops an unreliable NoDelay message only while the connection is
            // not yet connected; once connected it queues it like any other (its age check is
            // a FIXME there, and Open77's admission control is built around that).
            if c.state != STATE_CONNECTED {
                c.stats.ignored += 1;
                self.stats.ignored.fetch_add(1, Ordering::Relaxed);
                return (IGNORED, 0);
            }
        }
        let pending = c.pending_reliable() + c.pending_unreliable();
        if pending + data.len() > c.send_buffer {
            c.stats.limit_exceeded += 1;
            let n = self.stats.limit_exceeded.fetch_add(1, Ordering::Relaxed);
            if n < 20 || n % 1000 == 0 {
                plog!(WARNING, "connection {}: send buffer full ({} B pending + {} B > {} B): LimitExceeded ({} so far)",
                    c.describe(), pending, data.len(), c.send_buffer, n + 1);
            }
            return (LIMIT_EXCEEDED, 0);
        }
        let enq = c.lanes.next_enq;
        c.lanes.next_enq += 1;
        if !c.lanes.busy(l) {
            // An idle lane that becomes busy starts from the busy lanes' share, not behind it.
            let floor = c.lanes.active_floor();
            if floor.is_finite() && c.lanes.vtime[l] < floor {
                c.lanes.vtime[l] = floor;
            }
        }
        if reliable {
            c.rel_tx.push_enq(lane, data, enq);
            c.lanes.rel_unsent[l] += data.len();
            c.stats.rel_msgs_out += 1;
        } else {
            let frames = if data.len() <= stream::MAX_UNREL_PAYLOAD {
                QFrames::One(stream::unrel_frame(lane, data))
            } else {
                let id = c.next_frag_msg;
                c.next_frag_msg = c.next_frag_msg.wrapping_add(1);
                match stream::frag_frames(lane, id, data) {
                    Some(f) => QFrames::Many(f),
                    None => {
                        plog!(
                            WARNING,
                            "connection {}: an unreliable message of {} B is too large to fragment",
                            c.describe(),
                            data.len()
                        );
                        return (INVALID_PARAM, 0);
                    }
                }
            };
            let wire: usize = match &frames {
                QFrames::One(f) => f.len() + WIRE_EXTRA,
                QFrames::Many(fs) => fs.iter().map(|f| f.len() + WIRE_EXTRA).sum(),
            };
            c.lanes.queues[l].push_back(Queued {
                frames,
                wire,
                enq,
                at: now,
            });
            c.lanes.queued[l] += wire;
        }
        c.msg_out += 1;
        let number = c.msg_out;
        c.stats.msgs_out += 1;
        c.lanes.sent_msgs[l] += 1;
        self.stats.msgs_out.fetch_add(1, Ordering::Relaxed);
        if flags & SEND_USE_CURRENT_THREAD != 0 || c.state != STATE_CONNECTED {
            self.pump(&mut c, now);
        } else {
            // Like GNS's service thread: a sender thread flushes this connection very soon,
            // with whatever else the application queues for it meanwhile.
            self.schedule(&mut c, &conn_arc);
        }
        (OK, number)
    }

    // ------------------------------------------------------------------- receiving

    fn deliver(&self, c: &mut Conn, lane: u16, data: &[u8], reliable: bool) {
        if c.app_closed {
            return;
        }
        let lim = limits();
        if !reliable
            && lim.recv_max_unrel > 0
            && c.inq.unrel.load(Ordering::Relaxed) >= lim.recv_max_unrel
        {
            // This connection already has its share of unreliable messages waiting for the
            // host (the host is behind): newer ones are dropped until it catches up.
            tele::add(&TELE.shed_cap, 1);
            return;
        }
        let m = alloc_message(data.len());
        c.msg_in += 1;
        unsafe {
            if !data.is_empty() {
                std::ptr::copy_nonoverlapping(data.as_ptr(), (*m).data as *mut u8, data.len());
            }
            (*m).conn = c.handle;
            (*m).conn_user_data = c.user_data;
            (*m).usec_time_received = now_us(self);
            (*m).message_number = c.msg_in;
            (*m).flags = if reliable { SEND_RELIABLE } else { 0 };
            (*m).lane = lane;
            let id = &mut (*m).identity_peer;
            id[0..4].copy_from_slice(&IDENTITY_TYPE_IP_ADDRESS.to_le_bytes());
            id[4..8].copy_from_slice(&18i32.to_le_bytes());
            id[8..26].copy_from_slice(&ipaddr_bytes(&c.peer));
        }
        c.stats.msgs_in += 1;
        if reliable {
            c.stats.rel_msgs_in += 1;
        }
        if (lane as usize) < c.lanes.recv_msgs.len() {
            c.lanes.recv_msgs[lane as usize] += 1;
        }
        self.stats.msgs_in.fetch_add(1, Ordering::Relaxed);
        unsafe {
            let a = m as *mut MsgAlloc;
            (*a).inq = Arc::into_raw(c.inq.clone());
            (*a).reliable = reliable;
        }
        if reliable {
            c.inq.rel_bytes.fetch_add(data.len(), Ordering::Relaxed);
        } else {
            c.inq.unrel.fetch_add(1, Ordering::Relaxed);
        }
        match &c.group {
            Some((_, g)) => {
                let mut q = lock(&g.queue);
                q.push_back(MsgPtr(m));
                // Stale unreliable messages at the head go now, a few per arrival, so a host
                // that stopped taking messages does not keep a growing backlog in memory.
                if lim.recv_max_age_us > 0 {
                    let n = q.shed_stale_heads(now_us(self), lim, 8);
                    if n > 0 {
                        tele::add(&TELE.shed_stale, n);
                    }
                }
            }
            None => {
                c.inbox.push_back(MsgPtr(m));
                if lim.recv_max_age_us > 0 {
                    let n = c.inbox.shed_stale_heads(now_us(self), lim, 8);
                    if n > 0 {
                        tele::add(&TELE.shed_stale, n);
                    }
                }
            }
        }
    }

    fn mark_connected(&self, c: &mut Conn, now: Instant, how: &str) {
        if c.state == STATE_CONNECTED {
            return;
        }
        c.connected_at = Some(now);
        c.last_recv = now;
        c.last_ping = now;
        plog!(
            MSG,
            "connection {} connected in {:.1} ms ({how})",
            c.describe(),
            now.saturating_duration_since(c.created).as_secs_f64() * 1000.0
        );
        self.set_state(c, STATE_CONNECTED, 0, "");
        if matches!(c.side, Side::Server { .. }) {
            self.stats.confirmed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.stats.client_connected.fetch_add(1, Ordering::Relaxed);
        }
        c.tokens = c.bucket_cap();
        c.last_refill = now;
        self.pump(c, now);
    }

    /// One encrypted record for a connection. True when it is what moved a server-side
    /// connection to Connected (the caller then drops its pending-handshake entry).
    fn on_record(
        &self,
        c: &mut Conn,
        buf: &mut [u8],
        now: Instant,
        acks: &mut Acks,
        me: &Arc<Mutex<Conn>>,
    ) -> bool {
        let Some(rx) = c.rx.as_mut() else {
            return false;
        };
        let Some((_hdr, len)) = rx.open(buf) else {
            c.stats.decrypt_fail += 1;
            let n = self.stats.decrypt_fail.fetch_add(1, Ordering::Relaxed);
            if n < 20 || n % 1000 == 0 {
                plog!(
                    VERBOSE,
                    "connection {}: a record failed authentication or was a replay ({} so far)",
                    c.describe(),
                    n + 1
                );
            }
            return false;
        };
        c.stats.pkts_in += 1;
        c.stats.bytes_in += (len + OVERHEAD) as u64;
        c.meter.add(now, false, len + OVERHEAD);
        c.last_recv = now;
        c.heard_from_peer = true;
        let mut became = false;
        if matches!(c.side, Side::Server { .. })
            && c.state == STATE_CONNECTING
            && c.accepted
            && !c.app_closed
        {
            // A record under the session keys proves the client finished the handshake.
            self.mark_connected(c, now, "first record");
            became = true;
        }
        let Some(frames) = stream::parse(&buf[HDR..HDR + len]) else {
            c.stats.malformed += 1;
            plog!(
                WARNING,
                "connection {}: a malformed record ({} B) was dropped",
                c.describe(),
                len
            );
            return became;
        };
        let mut rel_out: Vec<(u16, Vec<u8>)> = Vec::new();
        let mut reply: Vec<Vec<u8>> = Vec::new();
        let mut acked = false;
        let mut closed: Option<(i32, String)> = None;
        for f in frames {
            match f {
                Frame::Unrel { lane, data } => self.deliver(c, lane, data, false),
                Frame::Frag {
                    lane,
                    msg,
                    idx,
                    cnt,
                    data,
                } => {
                    if let Some((lane, m)) = c.frag_rx.insert(lane, msg, idx, cnt, data, now) {
                        self.deliver(c, lane, &m, false);
                    }
                }
                Frame::Rel {
                    seg,
                    flags,
                    lane,
                    data,
                } => {
                    if !c.app_closed {
                        let cap = limits().recv_max_rel_bytes;
                        if cap > 0 && c.inq.rel_bytes.load(Ordering::Relaxed) >= cap {
                            // The host has this connection's share of reliable data waiting:
                            // not taken (not acknowledged), so the peer slows down and resends.
                            tele::add(&TELE.rel_held, 1);
                        } else {
                            c.rel_rx.insert(seg, flags, lane, data, &mut rel_out, now);
                        }
                    }
                }
                Frame::Ack {
                    next,
                    delay_us,
                    mask,
                } => {
                    c.rel_tx.on_ack(next, mask, delay_us, now);
                    acked = true;
                }
                Frame::Ping(t) => reply.push(stream::ping_frame(stream::F_PONG, t)),
                Frame::Pong(t) => {
                    let sample = (now_us(self) as u64).saturating_sub(t) as f64;
                    if sample < 60_000_000.0 {
                        c.rel_tx.ping_sample(sample);
                        c.ping_ms = (c.rel_tx.srtt_us / 1000.0).round() as i32;
                    }
                }
                Frame::Close { reason, text } => {
                    closed = Some((reason, String::from_utf8_lossy(text).into_owned()))
                }
            }
        }
        for (lane, m) in rel_out {
            self.deliver(c, lane, &m, true);
        }
        if !reply.is_empty() {
            self.send_frames(c, &reply, now);
        }
        if acked && c.has_due(now) {
            // What the ACKs let go is sent by the sender thread: the reactor keeps reading.
            self.schedule(c, me);
        }
        if c.rel_rx.need_ack {
            if c.rel_rx.urgent || c.rel_rx.since_ack >= ACK_EVERY {
                acks.now.push(me.clone());
            } else if c.ack_due.is_none() {
                let due = now + ACK_DELAY;
                c.ack_due = Some(due);
                acks.later.push_back((due, me.clone()));
            }
        }
        if let Some((reason, text)) = closed {
            if c.app_closed {
                // The peer answered our CLOSE (or closed too): nothing more to wait for.
                if let Some(f) = c.fin.as_mut() {
                    f.0 = now;
                }
                c.linger_until = Some(now);
            } else {
                if c.state == STATE_CONNECTED || c.state == STATE_CONNECTING {
                    self.set_state(c, STATE_CLOSED_BY_PEER, reason, &text);
                }
                // Answer every CLOSE, so the closing side can stop repeating it.
                let f = stream::close_frame(END_APP_GENERIC, "pnet: close acknowledged");
                self.send_frames(c, &[f], now);
            }
        }
        became
    }

    fn on_server_datagram(
        &self,
        l: &Arc<Listen>,
        buf: &mut [u8],
        from: SocketAddr,
        now: Instant,
        acks: &mut Acks,
    ) {
        if buf.len() >= 8 && buf[..4] == crypto::HS_MAGIC {
            match buf[5] {
                crypto::HS_INIT => self.on_init(l, buf, from, now),
                crypto::HS_CONFIRM => self.on_confirm(buf, from, now),
                _ => {
                    self.stats.bad_handshake.fetch_add(1, Ordering::Relaxed);
                }
            }
            return;
        }
        let Some(h) = Header::decode(buf) else { return };
        let c = {
            let t = self.rtables();
            t.by_conn_id
                .get(&h.conn)
                .and_then(|hh| t.conns.get(hh))
                .cloned()
        };
        let Some(c) = c else {
            let n = self.stats.unknown_conn.fetch_add(1, Ordering::Relaxed);
            if n < 10 || n % 1000 == 0 {
                plog!(
                    VERBOSE,
                    "a record for an unknown connection id {:08x} from {from} ({} so far)",
                    h.conn,
                    n + 1
                );
            }
            return;
        };
        let (became, handle) = {
            let mut g = lock(&c);
            if g.peer != from {
                let n = self.stats.unknown_conn.fetch_add(1, Ordering::Relaxed);
                if n < 10 || n % 1000 == 0 {
                    plog!(
                        WARNING,
                        "connection {}: a record from another address {from} was dropped",
                        g.describe()
                    );
                }
                return;
            }
            (self.on_record(&mut g, buf, now, acks, &c), g.handle)
        };
        if became {
            let mut t = self.wtables();
            if t.pending_by_addr.get(&from) == Some(&handle) {
                t.pending_by_addr.remove(&from);
            }
        }
    }

    /// A client's first flight, on the reactor: cheap checks only. The KEM runs on a worker.
    fn on_init(&self, l: &Arc<Listen>, init: &[u8], from: SocketAddr, now: Instant) {
        let name = match crypto::init_meta(init) {
            Ok(m) => m.name.to_string(),
            Err(err) => {
                let n = self.stats.bad_handshake.fetch_add(1, Ordering::Relaxed);
                if n < 20 {
                    plog!(
                        WARNING,
                        "listen #{}: a bad handshake init from {from}: {err}",
                        l.handle
                    );
                }
                return;
            }
        };
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&init[8..24]);
        l.inits.fetch_add(1, Ordering::Relaxed);
        self.stats.inits.fetch_add(1, Ordering::Relaxed);
        let (existing, in_progress, pending) = {
            let t = self.rtables();
            (
                t.pending_by_addr
                    .get(&from)
                    .and_then(|h| t.conns.get(h))
                    .cloned(),
                t.hs_jobs.contains(&from),
                t.pending_by_addr.len() + t.hs_jobs.len(),
            )
        };
        if in_progress {
            return;
        }
        if let Some(ec) = existing {
            let mut ec = lock(&ec);
            if ec.init_nonce == nonce {
                // A repeat of an init we answered (our accept was lost): answer again.
                if ec.accepted && !ec.app_closed && ec.state == STATE_CONNECTING {
                    let a = ec.accept_packet.clone();
                    self.transmit(&ec.socket.clone(), from, &a);
                    ec.hs_sends += 1;
                }
                return;
            }
            // The same address with a new handshake: the old one is abandoned.
            if !ec.app_closed && (ec.state == STATE_CONNECTING || ec.state == STATE_CONNECTED) {
                plog!(
                    MSG,
                    "connection {} replaced by a new handshake from the same address",
                    ec.describe()
                );
                self.set_state(
                    &mut ec,
                    STATE_PROBLEM,
                    END_MISC_GENERIC,
                    "pnet: the client started a new handshake",
                );
            }
        }
        if pending >= MAX_PENDING_HANDSHAKES {
            let n = self.stats.bad_handshake.fetch_add(1, Ordering::Relaxed);
            if n < 20 || n % 1000 == 0 {
                plog!(
                    WARNING,
                    "listen #{}: {pending} handshakes pending: the init from {from} was dropped",
                    l.handle
                );
            }
            return;
        }
        self.wtables().hs_jobs.insert(from);
        let job = HsJob {
            listen: l.clone(),
            init: init.to_vec(),
            from,
            nonce,
            name,
            at: now,
        };
        if let Some(tx) = lock(&self.hs_tx).as_ref() {
            let _ = tx.send(job);
        }
    }

    /// The server side of the handshake (X-Wing decapsulation), on a worker thread.
    fn finish_init(&self, job: HsJob) {
        let (handle, conn_id) = {
            let mut t = self.wtables();
            let h = t.handle();
            let id = t.conn_id();
            t.by_conn_id.insert(id, h);
            (h, id)
        };
        let started = Instant::now();
        let result = crypto::server_accept(&job.listen.secret, &job.init, conn_id);
        let us = started.elapsed().as_micros() as u64;
        self.stats.hs_done.fetch_add(1, Ordering::Relaxed);
        self.stats.hs_us_total.fetch_add(us, Ordering::Relaxed);
        self.stats.hs_us_max.fetch_max(us, Ordering::Relaxed);
        let cleanup = |e: &Engine| {
            let mut t = e.wtables();
            t.by_conn_id.remove(&conn_id);
            t.hs_jobs.remove(&job.from);
        };
        let hs = match result {
            Ok(hs) => hs,
            Err(err) => {
                cleanup(self);
                let n = self.stats.bad_handshake.fetch_add(1, Ordering::Relaxed);
                if n < 20 || n % 1000 == 0 {
                    plog!(WARNING, "listen #{}: the handshake from {} failed: {err} (a client pinned to another server key?)",
                        job.listen.handle, job.from);
                }
                return;
            }
        };
        if self.stop.load(Ordering::Relaxed)
            || !self.rtables().listens.contains_key(&job.listen.handle)
        {
            cleanup(self);
            return;
        }
        let now = Instant::now();
        let keys = hs.keys();
        let opts = lock(&job.listen.opts).clone();
        let mut c = Conn::new(
            handle,
            Side::Server {
                listen: job.listen.handle,
            },
            job.listen.socket.clone(),
            job.from,
            opts,
            now,
        );
        c.name = job.name.clone();
        c.conn_id = conn_id;
        c.init_nonce = job.nonce;
        c.accept_packet = hs.accept().to_vec();
        c.tx = Some(TxKey::new(&keys.s2c, DIR_S2C));
        c.rx = Some(RxKey::new(&keys.c2s, DIR_C2S));
        c.hs_server = Some(hs);
        c.created = job.at;
        let c = Arc::new(Mutex::new(c));
        {
            let mut t = self.wtables();
            t.conns.insert(handle, c.clone());
            t.pending_by_addr.insert(job.from, handle);
            t.hs_jobs.remove(&job.from);
        }
        let mut g = lock(&c);
        plog!(VERBOSE, "listen #{}: connection {} is asking to connect (X-Wing {} us, {:.1} ms after its init)",
            job.listen.handle, g.describe(), us, now.saturating_duration_since(job.at).as_secs_f64() * 1000.0);
        self.set_state(&mut g, STATE_CONNECTING, 0, "");
    }

    fn on_confirm(&self, msg: &[u8], from: SocketAddr, now: Instant) {
        let c = {
            let t = self.rtables();
            t.pending_by_addr
                .get(&from)
                .and_then(|h| t.conns.get(h))
                .cloned()
        };
        let Some(c) = c else { return };
        let mut g = lock(&c);
        if g.state != STATE_CONNECTING || !g.accepted || g.app_closed {
            return;
        }
        let ok = g
            .hs_server
            .as_ref()
            .map(|hs| hs.verify_confirm(msg))
            .unwrap_or(false);
        if !ok {
            self.stats.bad_handshake.fetch_add(1, Ordering::Relaxed);
            plog!(
                WARNING,
                "connection {}: a handshake confirmation that does not verify was dropped",
                g.describe()
            );
            return;
        }
        g.heard_from_peer = true;
        self.mark_connected(&mut g, now, "confirmed");
        let h = g.handle;
        drop(g);
        let mut t = self.wtables();
        if t.pending_by_addr.get(&from) == Some(&h) {
            t.pending_by_addr.remove(&from);
        }
    }

    fn on_client_datagram(
        &self,
        c: &Arc<Mutex<Conn>>,
        buf: &mut [u8],
        from: SocketAddr,
        now: Instant,
        acks: &mut Acks,
    ) {
        let mut g = lock(c);
        if from != g.peer {
            return;
        }
        if buf.len() >= 8 && buf[..4] == crypto::HS_MAGIC {
            match buf[5] {
                crypto::HS_ACCEPT => {
                    if g.state == STATE_CONNECTING && !g.app_closed {
                        let Some(hs) = g.hs_client.as_ref() else {
                            return;
                        };
                        match crypto::client_finish(hs, buf) {
                            Ok((keys, confirm, conn_id)) => {
                                g.tx = Some(TxKey::new(&keys.c2s, DIR_C2S));
                                g.rx = Some(RxKey::new(&keys.s2c, DIR_S2C));
                                g.conn_id = conn_id;
                                g.confirm_packet = confirm.clone();
                                self.transmit(&g.socket.clone(), g.peer, &confirm);
                                g.hs_sends = 1;
                                g.last_hs_send = now;
                                g.hs_client = None;
                                g.hs_error = None;
                                self.mark_connected(&mut g, now, "accepted");
                            }
                            Err(err) => {
                                self.stats.bad_handshake.fetch_add(1, Ordering::Relaxed);
                                let msg = format!("the server's accept does not verify ({err}): this client pins another server key");
                                if g.hs_error.is_none() {
                                    plog!(ERROR, "connection {}: {msg}", g.describe());
                                }
                                g.hs_error = Some(msg);
                            }
                        }
                    } else if g.state == STATE_CONNECTED
                        && !g.confirm_packet.is_empty()
                        && !g.heard_from_peer
                    {
                        let p = g.confirm_packet.clone();
                        self.transmit(&g.socket.clone(), g.peer, &p);
                    }
                }
                crypto::HS_REJECT => {
                    let text = match buf[7] {
                        crypto::REJECT_BAD_TOKEN => "pnet: the server refused the join token",
                        crypto::REJECT_EXPIRED_TOKEN => "pnet: the join token expired",
                        crypto::REJECT_NAME_MISMATCH => "pnet: the join token is for another name",
                        _ => "pnet: the server closed the connection before accepting it",
                    };
                    if g.state == STATE_CONNECTING && !g.app_closed {
                        self.set_state(&mut g, STATE_CLOSED_BY_PEER, END_APP_GENERIC, text);
                    }
                }
                _ => {}
            }
            return;
        }
        self.on_record(&mut g, buf, now, acks, c);
    }

    // ------------------------------------------------------------------- timers

    fn sweep(&self, now: Instant) {
        let conns: Vec<Arc<Mutex<Conn>>> = self.rtables().conns.values().cloned().collect();
        let mut remove: Vec<u32> = Vec::new();
        for c in conns {
            let mut g = lock(&c);
            if g.app_closed {
                if let Some((until, last, sends)) = g.fin {
                    // FinWait: repeat the CLOSE until the peer answers, or give up.
                    if now >= until {
                        g.state = STATE_NONE;
                        remove.push(g.handle);
                    } else if now.saturating_duration_since(last) >= FIN_RESEND {
                        let f = stream::close_frame(g.end_reason, &g.end_debug.clone());
                        self.send_frames(&mut g, &[f], now);
                        g.fin = Some((until, now, sends + 1));
                    }
                    continue;
                }
                // Lingering after the application closed it: flush reliable data, then close.
                let done = g.state != STATE_CONNECTED
                    || g.rel_tx.is_empty()
                    || g.linger_until.map(|t| now >= t).unwrap_or(true);
                if done {
                    if g.state == STATE_CONNECTED {
                        let f = stream::close_frame(g.end_reason, &g.end_debug.clone());
                        self.send_frames(&mut g, &[f.clone()], now);
                        self.send_frames(&mut g, &[f], now);
                        g.fin = Some((now + FIN_WAIT, now, 2));
                    } else {
                        g.state = STATE_NONE;
                        remove.push(g.handle);
                    }
                } else if g.has_due(now) {
                    self.schedule(&mut g, &c);
                }
                continue;
            }
            match g.state {
                STATE_CONNECTING => match g.side {
                    Side::Client { .. } => {
                        if now.saturating_duration_since(g.created) >= g.timeout_initial {
                            let secs = g.timeout_initial.as_secs_f32();
                            let why = match g.hs_error.clone() {
                                Some(e) => format!("pnet: no connection in {secs:.0} s: {e}"),
                                None => format!("pnet: no answer to the handshake in {secs:.0} s (is the server up and running pnet-gns, with the key this client pins?)"),
                            };
                            self.set_state(&mut g, STATE_PROBLEM, END_MISC_TIMEOUT, &why);
                        } else if now.saturating_duration_since(g.last_hs_send)
                            >= hs_resend(g.hs_sends)
                        {
                            let p = g.init_packet.clone();
                            self.transmit(&g.socket.clone(), g.peer, &p);
                            g.hs_sends += 1;
                            g.last_hs_send = now;
                        }
                    }
                    Side::Server { .. } => {
                        if now.saturating_duration_since(g.created) >= g.timeout_initial {
                            let why = if g.accepted {
                                "pnet: the client did not finish the handshake"
                            } else {
                                "pnet: the application did not accept the connection in time"
                            };
                            self.set_state(&mut g, STATE_PROBLEM, END_MISC_TIMEOUT, why);
                        }
                    }
                },
                STATE_CONNECTED => {
                    if matches!(g.side, Side::Client { .. })
                        && !g.heard_from_peer
                        && g.hs_sends < 12
                        && now.saturating_duration_since(g.last_hs_send) >= CONFIRM_RESEND
                    {
                        let p = g.confirm_packet.clone();
                        self.transmit(&g.socket.clone(), g.peer, &p);
                        g.hs_sends += 1;
                        g.last_hs_send = now;
                    }
                    // Data the pacer held back and retransmissions that came due: the sender
                    // thread puts them on the wire, so the reactor stays on its sockets.
                    if g.has_due(now) {
                        self.schedule(&mut g, &c);
                    }
                    if now.saturating_duration_since(g.last_ping) >= PING_EVERY {
                        g.last_ping = now;
                        let f = stream::ping_frame(stream::F_PING, now_us(self) as u64);
                        self.send_frames(&mut g, &[f], now);
                    }
                    let quiet = now.saturating_duration_since(g.last_recv);
                    if quiet >= g.timeout_connected {
                        let why = format!(
                            "pnet: nothing from the peer in {:.1} s",
                            quiet.as_secs_f32()
                        );
                        self.set_state(&mut g, STATE_PROBLEM, END_MISC_TIMEOUT, &why);
                    } else if let Some(age) = g.rel_tx.oldest_age(now) {
                        // GNS ends a connection only on silence. A peer that answers pings but has
                        // not acknowledged reliable data for long is reported, and ended only past
                        // two minutes.
                        if age >= Duration::from_secs(120) {
                            let why = format!(
                                "pnet: reliable data unacknowledged for {:.1} s ({} sends)",
                                age.as_secs_f32(),
                                g.rel_tx.max_sends()
                            );
                            self.set_state(&mut g, STATE_PROBLEM, END_MISC_TIMEOUT, &why);
                        } else if age >= Duration::from_secs(30)
                            && now.saturating_duration_since(g.stuck_said).as_secs() >= 30
                        {
                            g.stuck_said = now;
                            plog!(WARNING, "connection {}: reliable data unacknowledged for {:.1} s ({} sends, ping {} ms)",
                                g.describe(), age.as_secs_f32(), g.rel_tx.max_sends(), g.ping_ms);
                        }
                    }
                    g.frag_rx.expire(now);
                }
                _ => {}
            }
        }
        if !remove.is_empty() {
            let mut t = self.wtables();
            for h in remove {
                Self::forget(&mut t, &self.registry, h);
            }
        }
    }

    /// Drop a connection from the tables (deregistering a client connection's own socket).
    fn forget(t: &mut Tables, registry: &Registry, h: u32) {
        if let Some(c) = t.conns.remove(&h) {
            let g = lock(&c);
            if g.conn_id != 0 && t.by_conn_id.get(&g.conn_id) == Some(&h) {
                t.by_conn_id.remove(&g.conn_id);
            }
            if t.pending_by_addr.get(&g.peer) == Some(&h) {
                t.pending_by_addr.remove(&g.peer);
            }
            if let Side::Client { token } = g.side {
                t.client_by_token.remove(&token);
                let _ = deregister_shared(registry, &g.socket);
            }
        }
    }

    /// Messages waiting for the host (all poll groups and connection inboxes) and the oldest's age.
    pub fn inbound_waiting(&self, now: i64) -> (usize, i64) {
        let (groups, conns): (Vec<Arc<PollGroup>>, Vec<Arc<Mutex<Conn>>>) = {
            let t = self.rtables();
            (
                t.groups.values().cloned().collect(),
                t.conns.values().cloned().collect(),
            )
        };
        let mut n = 0usize;
        let mut oldest = 0i64;
        for g in groups {
            let q = lock(&g.queue);
            n += q.len();
            if let Some(t) = q.oldest_received() {
                oldest = oldest.max(now - t);
            }
        }
        for c in conns {
            let g = lock(&c);
            n += g.inbox.len();
            if let Some(t) = g.inbox.oldest_received() {
                oldest = oldest.max(now - t);
            }
        }
        (n, oldest / 1000)
    }

    /// One stats line (JSON, newline-terminated): counters since start, gauges now.
    pub fn stats_line(&self, why: &str) -> String {
        use std::fmt::Write;
        let now_i = Instant::now();
        let now = now_us(self);
        let unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let conns: Vec<Arc<Mutex<Conn>>> = self.rtables().conns.values().cloned().collect();
        let (mut connecting, mut connected, mut other) = (0usize, 0usize, 0usize);
        let mut pings: Vec<i32> = Vec::new();
        let (mut unrel_b, mut unrel_max, mut rel_unsent, mut rel_unsent_max, mut unacked) =
            (0usize, 0usize, 0usize, 0usize, 0usize);
        let mut out_oldest_ms = 0u128;
        let (mut in_unrel, mut in_rel_b) = (0u64, 0u64);
        for c in &conns {
            let g = lock(c);
            match g.state {
                STATE_CONNECTING => connecting += 1,
                STATE_CONNECTED => {
                    connected += 1;
                    if g.ping_ms >= 0 {
                        pings.push(g.ping_ms);
                    }
                }
                _ => other += 1,
            }
            let u = g.pending_unreliable();
            unrel_b += u;
            unrel_max = unrel_max.max(u);
            let r = g.pending_reliable();
            rel_unsent += r;
            rel_unsent_max = rel_unsent_max.max(r);
            unacked += g.rel_tx.unacked_bytes;
            for l in 0..g.lanes.count {
                if let Some(q) = g.lanes.queues[l].front() {
                    out_oldest_ms =
                        out_oldest_ms.max(now_i.saturating_duration_since(q.at).as_millis());
                }
            }
            in_unrel += g.inq.unrel.load(Ordering::Relaxed) as u64;
            in_rel_b += g.inq.rel_bytes.load(Ordering::Relaxed) as u64;
        }
        pings.sort_unstable();
        let pct = |p: f64| -> i32 {
            if pings.is_empty() {
                -1
            } else {
                pings[((pings.len() - 1) as f64 * p).round() as usize]
            }
        };
        let (waiting, in_oldest_ms) = self.inbound_waiting(now);
        let last = TELE.last_host_poll_us.load(Ordering::Relaxed);
        let s = &self.stats;
        let r = |x: &AtomicU64| x.load(Ordering::Relaxed);
        let g = tele::get;
        let mut o = String::with_capacity(1600);
        let _ = write!(
            o,
            "{{\"t\":{unix_ms},\"up_s\":{:.3},\"why\":\"{why}\",\"v\":\"{}\",",
            self.t0.elapsed().as_secs_f64(),
            env!("CARGO_PKG_VERSION")
        );
        let _ = write!(o, "\"conns\":{{\"total\":{},\"connecting\":{connecting},\"connected\":{connected},\"closing\":{other},\"ping_p50\":{},\"ping_p95\":{},\"ping_max\":{}}},",
            conns.len(), pct(0.5), pct(0.95), pings.last().copied().unwrap_or(-1));
        let _ = write!(o, "\"wire\":{{\"pkts_in\":{},\"bytes_in\":{},\"pkts_out\":{},\"bytes_out\":{},\"retx\":{},\"send_errors\":{},\"decrypt_drops\":{},\"unknown_conn\":{}}},",
            r(&s.pkts_in), r(&s.bytes_in), r(&s.pkts_out), r(&s.bytes_out), r(&s.retransmits), r(&s.send_errors), r(&s.decrypt_fail), r(&s.unknown_conn));
        let _ = write!(
            o,
            "\"msgs\":{{\"in\":{},\"out\":{},\"limit_exceeded\":{},\"nodelay_drops\":{}}},",
            r(&s.msgs_in),
            r(&s.msgs_out),
            r(&s.limit_exceeded),
            r(&s.ignored)
        );
        let _ = write!(o, "\"inq\":{{\"waiting\":{waiting},\"oldest_ms\":{in_oldest_ms},\"unrel\":{in_unrel},\"rel_bytes\":{in_rel_b},\"delivered\":{},\"shed_stale\":{},\"shed_cap\":{},\"rel_held\":{}}},",
            g(&TELE.delivered), g(&TELE.shed_stale), g(&TELE.shed_cap), g(&TELE.rel_held));
        let _ = write!(o, "\"outq\":{{\"unrel_bytes\":{unrel_b},\"unrel_max_conn\":{unrel_max},\"rel_unsent\":{rel_unsent},\"rel_unsent_max_conn\":{rel_unsent_max},\"unacked\":{unacked},\"oldest_ms\":{out_oldest_ms},\"expired\":{},\"expired_bytes\":{}}},",
            g(&TELE.out_expired), g(&TELE.out_expired_bytes));
        o.push_str("\"api\":");
        tele::api_json(&mut o);
        let _ = write!(
            o,
            ",\"host\":{{\"lock_waits\":{},\"lock_wait_ns\":{},\"idle_ms\":{}}},",
            g(&TELE.lock_waits),
            g(&TELE.lock_wait_ns),
            if last > 0 { (now - last) / 1000 } else { -1 }
        );
        let _ = write!(o, "\"threads\":{{\"reactor_busy_ns\":{},\"reactor_turns\":{},\"reactor_dgrams\":{},\"reactor_reads\":{},\"senders\":{},\"send_busy_ns\":{},\"send_batches\":{},\"send_conns\":{},\"send_dgrams\":{},\"send_calls\":{},\"send_wakeups\":{},\"sweep_ns\":{},\"sweeps\":{},\"behind\":{}}}",
            g(&TELE.reactor_busy_ns), g(&TELE.reactor_turns), g(&TELE.reactor_dgrams), g(&TELE.reactor_reads), self.flushers.len(),
            g(&TELE.send_busy_ns), g(&TELE.send_batches), g(&TELE.send_conns), g(&TELE.send_dgrams), g(&TELE.send_calls),
            g(&TELE.send_wakeups), g(&TELE.sweep_ns), g(&TELE.sweeps), r(&s.behind));
        o.push_str("}\n");
        o
    }

    pub fn log_stats(&self, why: &str) {
        let (
            n,
            connecting,
            connected,
            other,
            listens,
            groups,
            rel_pending,
            unrel_pending,
            ping_sum,
            ping_n,
            ping_max,
            inbox,
        ) = {
            let t = self.rtables();
            let mut a = (
                t.conns.len(),
                0,
                0,
                0,
                t.listens.len(),
                t.groups.len(),
                0usize,
                0usize,
                0i64,
                0i64,
                -1i32,
                0usize,
            );
            for c in t.conns.values() {
                let g = lock(c);
                match g.state {
                    STATE_CONNECTING => a.1 += 1,
                    STATE_CONNECTED => {
                        a.2 += 1;
                        if g.ping_ms >= 0 {
                            a.8 += g.ping_ms as i64;
                            a.9 += 1;
                            a.10 = a.10.max(g.ping_ms);
                        }
                    }
                    _ => a.3 += 1,
                }
                a.6 += g.pending_reliable() + g.rel_tx.unacked_bytes;
                a.7 += g.pending_unreliable();
                a.11 += g.inbox.len();
            }
            for g in t.groups.values() {
                a.11 += lock(&g.queue).len();
            }
            a
        };
        let s = &self.stats;
        let r = |x: &AtomicU64| x.load(Ordering::Relaxed);
        let hs = r(&s.hs_done);
        plog!(MSG,
            "stats ({why}): {n} connection(s): {connecting} connecting, {connected} connected, {other} closing; {listens} listen socket(s), {groups} poll group(s); \
             wire in {} pkts / {} B, out {} pkts / {} B; messages in {} out {}, {} waiting to be received; \
             handshakes: {} inits, {} done (X-Wing avg {} us, max {} us), {} connected as server, client {} started / {} connected, {} bad; \
             {} retransmits; reliable unsent+unacked {} B, unreliable queued {} B; ping avg {} max {} ms; \
             {} decrypt/replay drops, {} records for unknown connections, {} send errors, {} LimitExceeded, {} NoDelay drops; \
             closed: {} by the peer, {} failed, {} by the app; {} callbacks run; fake net: {} dropped, {} delayed, {} duplicated; \
             reactor behind {} time(s); overload: {} stale + {} over-cap unreliable dropped, {} reliable segments held back, {} sends expired",
            r(&s.pkts_in), r(&s.bytes_in), r(&s.pkts_out), r(&s.bytes_out), r(&s.msgs_in), r(&s.msgs_out), inbox,
            r(&s.inits), hs, if hs > 0 { r(&s.hs_us_total) / hs } else { 0 }, r(&s.hs_us_max), r(&s.confirmed),
            r(&s.client_connects), r(&s.client_connected), r(&s.bad_handshake), r(&s.retransmits), rel_pending, unrel_pending,
            if ping_n > 0 { ping_sum / ping_n } else { -1 }, ping_max, r(&s.decrypt_fail), r(&s.unknown_conn), r(&s.send_errors),
            r(&s.limit_exceeded), r(&s.ignored), r(&s.closed_by_peer), r(&s.closed_timeout), r(&s.closed_by_app), r(&s.callbacks),
            r(&s.fake_dropped), r(&s.fake_delayed), r(&s.fake_dup), r(&s.behind), tele::get(&TELE.shed_stale), tele::get(&TELE.shed_cap),
            tele::get(&TELE.rel_held), tele::get(&TELE.out_expired));
    }

    // ------------------------------------------------------------------- API operations

    pub fn create_listen(&self, addr: SocketAddr, opts: Vec<(i32, Val)>) -> u32 {
        let (secret, public, key_path) = match server_secret() {
            Ok(k) => k,
            Err(err) => {
                plog!(ERROR, "CreateListenSocketIP {addr}: no server key: {err}");
                return 0;
            }
        };
        let bind_addr = if addr.ip().is_unspecified() {
            SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                addr.port(),
            )
        } else {
            addr
        };
        let wanted = SHARED.socket_buffer.load(Ordering::Relaxed);
        // A listen socket takes every client's datagrams: 4 MiB unless the host asked otherwise.
        let (socket, rcvbuf) =
            match bind_udp(bind_addr, if wanted > 0 { wanted } else { 4 * 1024 * 1024 }) {
                Ok(s) => s,
                Err(err) => {
                    plog!(
                        ERROR,
                        "CreateListenSocketIP: cannot bind UDP {bind_addr}: {err}"
                    );
                    return 0;
                }
            };
        let local = socket.local_addr().unwrap_or(bind_addr);
        let mut t = self.wtables();
        let handle = t.handle();
        let token = t.token();
        let mut socket = socket;
        if let Err(err) = self
            .registry
            .register(&mut socket, token, Interest::READABLE)
        {
            plog!(
                ERROR,
                "CreateListenSocketIP: cannot register the socket: {err}"
            );
            return 0;
        }
        let mut table = Table::default();
        for (k, v) in &opts {
            table.set(*k, Some(*v));
        }
        let l = Arc::new(Listen {
            handle,
            socket: Arc::new(socket),
            local,
            token,
            secret: Arc::new(secret),
            opts: Mutex::new(table),
            inits: AtomicU64::new(0),
        });
        t.listens.insert(handle, l);
        t.listen_by_token.insert(token, handle);
        drop(t);
        let loopback = local.ip().is_loopback();
        plog!(IMPORTANT, "listen socket #{handle} on UDP {local} ({}), receive buffer {} B (asked {} B); server key {} ({key_path}); options: {}{}",
            if loopback { "this machine only" } else { "reachable from the network" }, rcvbuf, wanted,
            public.as_deref().map(key_fingerprint).unwrap_or_else(|| "?".into()), describe_opts(&opts),
            if loopback { "" } else { "; no join tokens: anyone holding the server's public key can connect" });
        handle
    }

    pub fn close_listen(&self, h: u32) -> bool {
        let l = {
            let mut t = self.wtables();
            let Some(l) = t.listens.remove(&h) else {
                return false;
            };
            t.listen_by_token.remove(&l.token);
            let conns: Vec<u32> = t
                .conns
                .iter()
                .filter(|(_, c)| matches!(lock(c).side, Side::Server { listen } if listen == h))
                .map(|(k, _)| *k)
                .collect();
            let now = Instant::now();
            for ch in &conns {
                if let Some(c) = t.conns.get(ch).cloned() {
                    let mut g = lock(&c);
                    if g.state == STATE_CONNECTED {
                        let f = stream::close_frame(
                            END_APP_GENERIC,
                            "pnet: the server closed its listen socket",
                        );
                        self.send_frames(&mut g, &[f], now);
                    }
                    g.release_inbox();
                    g.app_closed = true;
                }
                Self::forget(&mut t, &self.registry, *ch);
            }
            l
        };
        let _ = deregister_shared(&self.registry, &l.socket);
        plog!(
            MSG,
            "listen socket #{h} on {} closed (it answered {} handshake init(s))",
            l.local,
            l.inits.load(Ordering::Relaxed)
        );
        true
    }

    pub fn listen_address(&self, h: u32) -> Option<SocketAddr> {
        self.rtables().listens.get(&h).map(|l| l.local)
    }

    pub fn connect(&self, addr: SocketAddr, opts: Vec<(i32, Val)>) -> u32 {
        let (public, path) = match server_public() {
            Ok(k) => k,
            Err(err) => {
                plog!(ERROR, "ConnectByIPAddress {addr}: no pinned server key ({err}). Set PNET_GNS_SERVER_PUB to the server's server.pub, or put it in {}",
                    key_dir().display());
                return 0;
            }
        };
        // A server on this machine is reached from a loopback socket: nothing is opened to the
        // network (and Windows' firewall has nothing to ask about).
        let bind_addr: SocketAddr = match (addr.is_ipv4(), addr.ip().is_loopback()) {
            (true, true) => "127.0.0.1:0".parse().unwrap(),
            (true, false) => "0.0.0.0:0".parse().unwrap(),
            (false, true) => "[::1]:0".parse().unwrap(),
            (false, false) => "[::]:0".parse().unwrap(),
        };
        // Thousands of connections from one machine can find Windows short of socket buffer space
        // for a moment (WSAENOBUFS, seen at the 8,000th connection on a laptop): a few retries.
        let mut opened = bind_udp(bind_addr, 256 * 1024);
        let mut tries = 1;
        while opened.is_err() && tries < 6 {
            let err = opened
                .as_ref()
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            plog!(WARNING, "ConnectByIPAddress {addr}: cannot open a UDP socket ({err}): again in {} ms (try {} of 6)", 20 * tries, tries + 1);
            std::thread::sleep(Duration::from_millis(20 * tries as u64));
            tries += 1;
            opened = bind_udp(bind_addr, 256 * 1024);
        }
        let (socket, _) = match opened {
            Ok(s) => s,
            Err(err) => {
                plog!(
                    ERROR,
                    "ConnectByIPAddress {addr}: cannot open a UDP socket: {err}"
                );
                return 0;
            }
        };
        let name = std::env::var("PNET_GNS_CLIENT_NAME").unwrap_or_else(|_| "open77".into());
        let hs = match crypto::client_init(&public, &name) {
            Ok(hs) => hs,
            Err(err) => {
                plog!(
                    ERROR,
                    "ConnectByIPAddress {addr}: the handshake could not start: {err} (key {})",
                    path.display()
                );
                return 0;
            }
        };
        let now = Instant::now();
        let mut t = self.wtables();
        let handle = t.handle();
        let token = t.token();
        let mut socket = socket;
        if let Err(err) = self
            .registry
            .register(&mut socket, token, Interest::READABLE)
        {
            plog!(
                ERROR,
                "ConnectByIPAddress: cannot register the socket: {err}"
            );
            return 0;
        }
        let mut table = Table::default();
        for (k, v) in &opts {
            table.set(*k, Some(*v));
        }
        let socket = Arc::new(socket);
        let mut c = Conn::new(
            handle,
            Side::Client { token },
            socket.clone(),
            addr,
            table,
            now,
        );
        c.init_packet = hs.init().to_vec();
        c.hs_client = Some(hs);
        c.hs_sends = 1;
        c.last_hs_send = now;
        let init = c.init_packet.clone();
        let local = socket
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_default();
        let c = Arc::new(Mutex::new(c));
        t.conns.insert(handle, c.clone());
        t.client_by_token.insert(token, handle);
        drop(t);
        self.stats.client_connects.fetch_add(1, Ordering::Relaxed);
        self.transmit(&socket, addr, &init);
        let mut g = lock(&c);
        plog!(MSG, "connection #{handle}: connecting to {addr} from {local} (pinned server key {} from {}); options: {}",
            key_fingerprint(&public), path.display(), describe_opts(&opts));
        self.set_state(&mut g, STATE_CONNECTING, 0, "");
        handle
    }

    pub fn accept(&self, h: u32) -> EResult {
        let Some(c) = self.conn(h) else {
            return INVALID_PARAM;
        };
        let mut g = lock(&c);
        if !matches!(g.side, Side::Server { .. }) {
            return INVALID_PARAM;
        }
        if g.state != STATE_CONNECTING || g.accepted {
            return INVALID_STATE;
        }
        g.accepted = true;
        let a = g.accept_packet.clone();
        self.transmit(&g.socket.clone(), g.peer, &a);
        g.hs_sends = 1;
        g.last_hs_send = Instant::now();
        self.stats.accepts_sent.fetch_add(1, Ordering::Relaxed);
        OK
    }

    pub fn close(&self, h: u32, reason: i32, debug: &str, linger: bool) -> bool {
        let Some(c) = self.rtables().conns.get(&h).cloned() else {
            return false;
        };
        let mut g = lock(&c);
        if g.app_closed {
            return false;
        }
        let now = Instant::now();
        let reason = if reason == 0 { END_APP_GENERIC } else { reason };
        let was = g.state;
        g.app_closed = true;
        if was == STATE_CONNECTED || was == STATE_CONNECTING {
            g.end_reason = reason;
            g.end_debug = debug.to_string();
        }
        self.stats.closed_by_app.fetch_add(1, Ordering::Relaxed);
        plog!(if was == STATE_CONNECTED { MSG } else { VERBOSE },
            "connection {} closed by the application in state {was}: {reason} '{debug}'{} after {:.1} s (in {} pkts {} B / {} msgs, out {} pkts {} B / {} msgs, {} retransmits, ping {} ms)",
            g.describe(), if linger { " (linger)" } else { "" }, g.created.elapsed().as_secs_f64(), g.stats.pkts_in, g.stats.bytes_in,
            g.stats.msgs_in, g.stats.pkts_out, g.stats.bytes_out, g.stats.msgs_out, g.rel_tx.retransmits, g.ping_ms);
        g.release_inbox();
        if let Some((_, grp)) = g.group.take() {
            let mut q = lock(&grp.queue);
            q.retain(|m| {
                if unsafe { (*m.0).conn } == h {
                    unsafe { release_message(m.0) };
                    false
                } else {
                    true
                }
            });
        }
        if linger && was == STATE_CONNECTED && !g.rel_tx.is_empty() {
            g.linger_until = Some(now + LINGER_MAX);
            self.pump(&mut g, now);
            return true;
        }
        match (was, g.side) {
            (STATE_CONNECTED, _) => {
                let f = stream::close_frame(reason, debug);
                self.send_frames(&mut g, &[f.clone()], now);
                self.send_frames(&mut g, &[f], now);
                // Stay reachable for the peer's answer; the sweep repeats the CLOSE until then.
                g.fin = Some((now + FIN_WAIT, now, 2));
                return true;
            }
            (STATE_CONNECTING, Side::Server { .. }) => {
                if g.accepted {
                    // The client may already hold the keys and think it is connected.
                    let f = stream::close_frame(reason, debug);
                    self.send_frames(&mut g, &[f], now);
                }
                let p = crypto::reject_packet(0xff);
                self.transmit(&g.socket.clone(), g.peer, &p);
            }
            _ => {}
        }
        g.state = STATE_NONE;
        drop(g);
        let mut t = self.wtables();
        Self::forget(&mut t, &self.registry, h);
        true
    }

    /// A connection the application still holds (not closed by it).
    /// A connection by handle, closed by the application or not: the caller checks
    /// `app_closed` under the lock it takes anyway (one lock instead of two on hot paths).
    pub fn conn_any(&self, h: u32) -> Option<Arc<Mutex<Conn>>> {
        self.rtables().conns.get(&h).cloned()
    }

    pub fn conn(&self, h: u32) -> Option<Arc<Mutex<Conn>>> {
        let c = self.rtables().conns.get(&h).cloned()?;
        let closed = lock(&c).app_closed;
        if closed {
            None
        } else {
            Some(c)
        }
    }

    pub fn flush(&self, h: u32) -> EResult {
        let Some(c) = self.conn(h) else {
            return INVALID_PARAM;
        };
        let mut g = lock(&c);
        match g.state {
            STATE_CONNECTED => {
                self.pump(&mut g, Instant::now());
                OK
            }
            STATE_CONNECTING => IGNORED,
            _ => NO_CONNECTION,
        }
    }

    pub fn configure_lanes(&self, h: u32, n: i32, prio: &[i32], weights: &[u16]) -> EResult {
        let Some(c) = self.conn(h) else {
            return NO_CONNECTION;
        };
        if n < 1 || n as usize > MAX_LANES {
            return INVALID_PARAM;
        }
        let mut g = lock(&c);
        if g.state != STATE_CONNECTED && g.state != STATE_CONNECTING {
            return NO_CONNECTION;
        }
        let n = n as usize;
        if n < g.lanes.count {
            // GNS: the number of lanes can't be reduced.
            return INVALID_PARAM;
        }
        g.lanes.count = n;
        g.lanes.prio = prio.to_vec();
        g.lanes.weight = weights.iter().map(|w| (*w).max(1)).collect();
        g.lanes.queues.resize_with(n, VecDeque::new);
        g.lanes.queued.resize(n, 0);
        g.lanes.vtime.resize(n, 0.0);
        g.lanes.sent_msgs.resize(n, 0);
        g.lanes.recv_msgs.resize(n, 0);
        g.lanes.rel_unsent.resize(n, 0);
        plog!(
            VERBOSE,
            "connection {}: {n} lane(s), priorities {:?}, weights {:?}",
            g.describe(),
            prio,
            weights
        );
        OK
    }

    pub fn set_poll_group(&self, h: u32, gh: u32) -> bool {
        let (c, grp) = {
            let t = self.rtables();
            (
                t.conns.get(&h).cloned(),
                if gh == 0 {
                    None
                } else {
                    t.groups.get(&gh).cloned()
                },
            )
        };
        let Some(c) = c else { return false };
        if gh != 0 && grp.is_none() {
            return false;
        }
        let mut g = lock(&c);
        if g.app_closed {
            return false;
        }
        // Messages already waiting move along (GNS does the same).
        let mut moving: Vec<MsgPtr> = g.inbox.drain_all();
        if let Some((_, old)) = g.group.take() {
            let mut q = lock(&old.queue);
            let mut keep = Inbound::default();
            while let Some(m) = q.pop_front() {
                if unsafe { (*m.0).conn } == h {
                    moving.push(m);
                } else {
                    keep.push_back(m);
                }
            }
            *q = keep;
        }
        match grp {
            Some(grp) => {
                lock(&grp.queue).extend(moving);
                g.group = Some((gh, grp));
            }
            None => g.inbox.extend(moving),
        }
        true
    }

    pub fn create_group(&self) -> u32 {
        let mut t = self.wtables();
        let h = t.handle();
        t.groups.insert(h, Arc::new(PollGroup::default()));
        h
    }

    pub fn destroy_group(&self, gh: u32) -> bool {
        let grp = self.wtables().groups.remove(&gh);
        let Some(grp) = grp else { return false };
        let conns: Vec<Arc<Mutex<Conn>>> = self.rtables().conns.values().cloned().collect();
        for c in conns {
            let mut g = lock(&c);
            if matches!(&g.group, Some((h, _)) if *h == gh) {
                g.group = None;
            }
        }
        let mut q = lock(&grp.queue);
        while let Some(m) = q.pop_front() {
            unsafe { release_message(m.0) };
        }
        true
    }

    pub fn receive_group(&self, gh: u32, out: &mut [*mut SteamNetworkingMessage]) -> i32 {
        let Some(grp) = self.rtables().groups.get(&gh).cloned() else {
            return -1;
        };
        let now = now_us(self);
        TELE.last_host_poll_us.store(now, Ordering::Relaxed);
        let lim = limits();
        let mut q = lock_host(&grp.queue);
        let (n, shed) = take_messages(&mut q, out, now, lim);
        drop(q);
        tele::add(&TELE.delivered, n as u64);
        if shed > 0 {
            tele::add(&TELE.shed_stale, shed);
        }
        n as i32
    }

    pub fn receive_conn(&self, h: u32, out: &mut [*mut SteamNetworkingMessage]) -> i32 {
        let Some(c) = self.conn_any(h) else { return -1 };
        let now = now_us(self);
        TELE.last_host_poll_us.store(now, Ordering::Relaxed);
        let lim = limits();
        let mut g = lock_host(&c);
        if g.app_closed {
            return -1;
        }
        let (n, shed) = take_messages(&mut g.inbox, out, now, lim);
        drop(g);
        tele::add(&TELE.delivered, n as u64);
        if shed > 0 {
            tele::add(&TELE.shed_stale, shed);
        }
        n as i32
    }

    pub fn run_callbacks(&self) {
        let events: Vec<StatusEvent> = lock(&self.callbacks).drain(..).collect();
        for ev in events {
            if ev.callback == 0 {
                continue;
            }
            // SteamNetConnectionStatusChangedCallback_t, laid out for this platform.
            let mut buf = vec![0u64; CB_SIZE.div_ceil(8)];
            {
                let bytes =
                    unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, CB_SIZE) };
                put_u32(bytes, 0, ev.handle);
                bytes[CB_INFO_OFFSET..CB_INFO_OFFSET + CONN_INFO_SIZE]
                    .copy_from_slice(&ev.info[..]);
                put_i32(bytes, CB_OLD_STATE_OFFSET, ev.old_state);
            }
            self.stats.callbacks.fetch_add(1, Ordering::Relaxed);
            let f: StatusChangedFn =
                unsafe { std::mem::transmute::<usize, StatusChangedFn>(ev.callback) };
            unsafe { f(buf.as_mut_ptr() as *mut c_void) };
        }
    }

    pub fn info(&self, h: u32) -> Option<[u8; CONN_INFO_SIZE]> {
        let c = self.conn(h)?;
        let g = lock(&c);
        Some(g.info_bytes())
    }

    pub fn status(&self, h: u32, status: *mut u8, nlanes: i32, lanes: *mut u8) -> EResult {
        let Some(c) = self.conn_any(h) else {
            return NO_CONNECTION;
        };
        let mut g = lock_host(&c);
        if g.app_closed {
            return NO_CONNECTION;
        }
        if nlanes < 0 || nlanes as usize > g.lanes.count {
            return INVALID_PARAM;
        }
        let now = Instant::now();
        g.refill(now);
        g.meter.roll(now);
        let connected = g.state == STATE_CONNECTED;
        if !status.is_null() {
            let b = unsafe { std::slice::from_raw_parts_mut(status, STATUS_SIZE) };
            b.fill(0);
            put_i32(b, 0, g.state);
            put_i32(b, 4, g.ping_ms.max(0));
            put_f32(b, 8, if connected { 1.0 } else { -1.0 });
            put_f32(b, 12, if connected { 1.0 } else { -1.0 });
            put_f32(b, 16, g.meter.last[0]);
            put_f32(b, 20, g.meter.last[1]);
            put_f32(b, 24, g.meter.last[2]);
            put_f32(b, 28, g.meter.last[3]);
            put_i32(b, 32, g.rate);
            put_i32(b, 36, g.pending_unreliable() as i32);
            put_i32(b, 40, g.pending_reliable() as i32);
            put_i32(b, 44, g.rel_tx.unacked_bytes as i32);
            // GNS: the connection-wide queue time is meaningless once several lanes are in use.
            let q = if !connected || g.lanes.count > 1 {
                i64::MAX
            } else {
                g.queue_time_us()
            };
            put_i64(b, 48, q);
            put_i32(b, 56, -1);
        }
        if nlanes > 0 && !lanes.is_null() {
            let b = unsafe {
                std::slice::from_raw_parts_mut(lanes, LANE_STATUS_SIZE * nlanes as usize)
            };
            b.fill(0);
            for l in 0..nlanes as usize {
                let (unsent, unacked) = g.rel_tx.lane_bytes(l as u16);
                let at = l * LANE_STATUS_SIZE;
                put_i32(b, at, g.lanes.queued[l] as i32);
                put_i32(b, at + 4, unsent as i32);
                put_i32(b, at + 8, unacked as i32);
                put_i64(
                    b,
                    at + 16,
                    if connected {
                        g.lane_queue_time_us(l)
                    } else {
                        i64::MAX
                    },
                );
            }
        }
        OK
    }

    pub fn detailed_status(&self, h: u32) -> Option<String> {
        use std::fmt::Write;
        let c = self.conn(h)?;
        let mut g = lock(&c);
        let now = Instant::now();
        g.refill(now);
        g.meter.roll(now);
        let mut s = String::new();
        let _ = writeln!(s, "{VERSION}");
        let _ = writeln!(
            s,
            "Connection {} state {} ({} {})",
            g.describe(),
            g.state,
            g.end_reason,
            g.end_debug
        );
        let _ = writeln!(
            s,
            "Ping {} ms (srtt {:.1} ms, rttvar {:.1} ms, rto {} ms)",
            g.ping_ms,
            g.rel_tx.srtt_us / 1000.0,
            g.rel_tx.rttvar_us / 1000.0,
            g.rel_tx.current_rto().as_millis()
        );
        let _ = writeln!(
            s,
            "Rate {} B/s, tokens {:.0} B, send buffer {} B",
            g.rate, g.tokens, g.send_buffer
        );
        let _ = writeln!(
            s,
            "Out: {:.1} pkts/s {:.0} B/s; in: {:.1} pkts/s {:.0} B/s",
            g.meter.last[0], g.meter.last[1], g.meter.last[2], g.meter.last[3]
        );
        let _ = writeln!(
            s,
            "Totals: in {} pkts {} B {} msgs ({} reliable); out {} pkts {} B {} msgs ({} reliable)",
            g.stats.pkts_in,
            g.stats.bytes_in,
            g.stats.msgs_in,
            g.stats.rel_msgs_in,
            g.stats.pkts_out,
            g.stats.bytes_out,
            g.stats.msgs_out,
            g.stats.rel_msgs_out
        );
        let _ = writeln!(s, "Reliable: {} B unsent, {} B unacked, {} segments queued, {} retransmits ({} fast), {} acked; rx {} buffered out of order, {} duplicates",
            g.rel_tx.unsent_bytes, g.rel_tx.unacked_bytes, g.rel_tx.segs.len(), g.rel_tx.retransmits, g.rel_tx.fast_retransmits,
            g.rel_tx.acked_segments, g.rel_rx.buffered(), g.rel_rx.duplicates);
        let _ = writeln!(s, "Drops: {} decrypt/replay, {} malformed, {} send errors, {} LimitExceeded, {} NoDelay, {} fragments expired",
            g.stats.decrypt_fail, g.stats.malformed, g.stats.send_errors, g.stats.limit_exceeded, g.stats.ignored, g.frag_rx.dropped);
        for l in 0..g.lanes.count {
            let _ = writeln!(s, "Lane {l}: priority {} weight {}, {} B queued, sent {} msgs, received {} msgs, queue time {} us",
                g.lanes.prio[l], g.lanes.weight[l], g.lanes.queued[l], g.lanes.sent_msgs[l], g.lanes.recv_msgs[l], g.lane_queue_time_us(l));
        }
        Some(s)
    }

    pub fn set_user_data(&self, h: u32, v: i64) -> bool {
        let Some(c) = self.conn(h) else { return false };
        let mut g = lock(&c);
        g.user_data = v;
        // GNS also updates the messages already waiting to be received.
        for m in g.inbox.iter() {
            unsafe { (*m.0).conn_user_data = v };
        }
        if let Some((_, grp)) = g.group.as_ref() {
            for m in lock(&grp.queue).iter() {
                if unsafe { (*m.0).conn } == h {
                    unsafe { (*m.0).conn_user_data = v };
                }
            }
        }
        true
    }

    pub fn user_data(&self, h: u32) -> i64 {
        match self.conn(h) {
            Some(c) => lock(&c).user_data,
            None => -1,
        }
    }

    pub fn set_name(&self, h: u32, name: &str) {
        if let Some(c) = self.conn(h) {
            lock(&c).name = name.chars().take(127).collect();
        }
    }

    pub fn name(&self, h: u32) -> Option<String> {
        self.conn(h).map(|c| lock(&c).name.clone())
    }

    /// CreateSocketPair over real network loopback: two connections, each on its own UDP
    /// socket on 127.0.0.1, already connected under fresh random keys (no callbacks posted).
    pub fn socket_pair(&self) -> Option<(u32, u32)> {
        let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (mut s1, _) = bind_udp(lo, 256 * 1024).ok()?;
        let (mut s2, _) = bind_udp(lo, 256 * 1024).ok()?;
        let a1 = s1.local_addr().ok()?;
        let a2 = s2.local_addr().ok()?;
        let mut k1 = [0u8; 32];
        let mut k2 = [0u8; 32];
        getrandom::getrandom(&mut k1).ok()?;
        getrandom::getrandom(&mut k2).ok()?;
        let now = Instant::now();
        let mut t = self.wtables();
        let h1 = t.handle();
        let h2 = t.handle();
        let t1 = t.token();
        let t2 = t.token();
        let conn_id = t.conn_id();
        self.registry
            .register(&mut s1, t1, Interest::READABLE)
            .ok()?;
        self.registry
            .register(&mut s2, t2, Interest::READABLE)
            .ok()?;
        let make = |h: u32,
                    tok: Token,
                    s: UdpSocket,
                    peer: SocketAddr,
                    txk: &[u8; 32],
                    txd: u32,
                    rxk: &[u8; 32],
                    rxd: u32| {
            let mut c = Conn::new(
                h,
                Side::Client { token: tok },
                Arc::new(s),
                peer,
                Table::default(),
                now,
            );
            c.name = "socket pair".into();
            c.conn_id = conn_id;
            c.tx = Some(TxKey::new(txk, txd));
            c.rx = Some(RxKey::new(rxk, rxd));
            c.state = STATE_CONNECTED;
            c.accepted = true;
            c.heard_from_peer = true;
            c.connected_at = Some(now);
            c.tokens = c.bucket_cap();
            Arc::new(Mutex::new(c))
        };
        let c1 = make(h1, t1, s1, a2, &k1, DIR_C2S, &k2, DIR_S2C);
        let c2 = make(h2, t2, s2, a1, &k2, DIR_S2C, &k1, DIR_C2S);
        t.conns.insert(h1, c1);
        t.conns.insert(h2, c2);
        t.client_by_token.insert(t1, h1);
        t.client_by_token.insert(t2, h2);
        drop(t);
        plog!(
            MSG,
            "socket pair #{h1} ({a1}) <-> #{h2} ({a2}) over network loopback"
        );
        Some((h1, h2))
    }

    // ------------------------------------------------------------------- configuration

    pub fn set_config(&self, value: i32, scope: i32, obj: isize, v: Option<Val>) -> bool {
        match scope {
            SCOPE_GLOBAL | SCOPE_SOCKETS => set_global_config(value, v),
            SCOPE_LISTEN => {
                let l = self.rtables().listens.get(&(obj as u32)).cloned();
                match l {
                    Some(l) => {
                        lock(&l.opts).set(value, v);
                        true
                    }
                    None => false,
                }
            }
            SCOPE_CONNECTION => {
                let Some(c) = self.conn(obj as u32) else {
                    return false;
                };
                let mut g = lock(&c);
                g.opts.set(value, v);
                let opts = g.opts.clone();
                match value {
                    CFG_SEND_RATE_MAX | CFG_SEND_RATE_MIN => {
                        g.rate = effective_i32(&opts, CFG_SEND_RATE_MAX)
                            .max(effective_i32(&opts, CFG_SEND_RATE_MIN))
                            .max(1024)
                    }
                    CFG_SEND_BUFFER_SIZE => {
                        g.send_buffer =
                            effective_i32(&opts, CFG_SEND_BUFFER_SIZE).max(4096) as usize
                    }
                    CFG_TIMEOUT_INITIAL => {
                        g.timeout_initial = Duration::from_millis(
                            effective_i32(&opts, CFG_TIMEOUT_INITIAL).max(0) as u64,
                        )
                    }
                    CFG_TIMEOUT_CONNECTED => {
                        g.timeout_connected = Duration::from_millis(
                            effective_i32(&opts, CFG_TIMEOUT_CONNECTED).max(0) as u64,
                        )
                    }
                    CFG_CALLBACK_CONNECTION_STATUS_CHANGED => {
                        g.callback = v.map(|x| x.as_i64() as usize).unwrap_or(0)
                    }
                    CFG_CONNECTION_USER_DATA => g.user_data = v.map(|x| x.as_i64()).unwrap_or(-1),
                    _ => {}
                }
                plog!(
                    VERBOSE,
                    "connection {}: config value {value} = {}",
                    g.describe(),
                    v.map(|x| format!("{x:?}"))
                        .unwrap_or_else(|| "inherited".into())
                );
                true
            }
            _ => false,
        }
    }

    /// (result, value) for GetConfigValue at any scope.
    pub fn get_config(&self, value: i32, scope: i32, obj: isize) -> (i32, Option<Val>) {
        match scope {
            SCOPE_LISTEN => {
                let Some(l) = self.rtables().listens.get(&(obj as u32)).cloned() else {
                    return (GETCFG_BAD_SCOPE_OBJ, None);
                };
                let own = lock(&l.opts).get(value);
                match own {
                    Some(v) => (GETCFG_OK, Some(v)),
                    None => inherited(get_global_config(value).1),
                }
            }
            SCOPE_CONNECTION => {
                let Some(c) = self.conn(obj as u32) else {
                    return (GETCFG_BAD_SCOPE_OBJ, None);
                };
                let g = lock(&c);
                if let Some(v) = g.opts.get(value) {
                    return (GETCFG_OK, Some(v));
                }
                let eff = match value {
                    CFG_SEND_RATE_MAX | CFG_SEND_RATE_MIN => Some(Val::I32(g.rate)),
                    CFG_SEND_BUFFER_SIZE => Some(Val::I32(g.send_buffer as i32)),
                    CFG_TIMEOUT_INITIAL => Some(Val::I32(g.timeout_initial.as_millis() as i32)),
                    CFG_TIMEOUT_CONNECTED => Some(Val::I32(g.timeout_connected.as_millis() as i32)),
                    CFG_CONNECTION_USER_DATA => Some(Val::I64(g.user_data)),
                    _ => None,
                };
                drop(g);
                inherited(eff.or_else(|| get_global_config(value).1))
            }
            _ => get_global_config(value),
        }
    }
}

fn inherited(v: Option<Val>) -> (i32, Option<Val>) {
    match v {
        Some(v) => (GETCFG_OK_INHERITED, Some(v)),
        None => (GETCFG_BAD_VALUE, None),
    }
}

fn is_fake_value(value: i32) -> bool {
    (2..=8).contains(&value) || (26..=28).contains(&value) || (53..=58).contains(&value)
}

/// The global scope, usable before Init and after Kill.
pub fn set_global_config(value: i32, v: Option<Val>) -> bool {
    {
        let mut g = lock(&SHARED.global);
        g.set(value, v);
        if is_fake_value(value) {
            let f = Fake::from_table(&g);
            *lock(&SHARED.fake) = f;
            SHARED.fake_active.store(f.active(), Ordering::Relaxed);
            plog!(
                IMPORTANT,
                "fake network (GNS FakePacket* values, applied to pnet's own datagrams): {}",
                f.describe()
            );
        }
    }
    if value == CFG_CALLBACK_CONNECTION_STATUS_CHANGED {
        let f = v.map(|x| x.as_i64() as usize).unwrap_or(0);
        SHARED.global_callback.store(f, Ordering::Relaxed);
        plog!(
            VERBOSE,
            "global connection-status callback {}",
            if f != 0 { "set" } else { "cleared" }
        );
    } else if !is_fake_value(value) {
        plog!(
            MSG,
            "global config value {value} = {}",
            v.map(|x| format!("{x:?}"))
                .unwrap_or_else(|| "default".into())
        );
    }
    true
}

pub fn get_global_config(value: i32) -> (i32, Option<Val>) {
    let own = lock(&SHARED.global).get(value);
    match own {
        Some(v) => (GETCFG_OK, Some(v)),
        None => match config::default_value(value) {
            Some(v) => (GETCFG_OK_INHERITED, Some(v)),
            None => (GETCFG_BAD_VALUE, None),
        },
    }
}

fn describe_opts(opts: &[(i32, Val)]) -> String {
    if opts.is_empty() {
        return "none".into();
    }
    opts.iter()
        .map(|(k, v)| match (k, v) {
            (&CFG_CALLBACK_CONNECTION_STATUS_CHANGED, _) => "status callback".to_string(),
            (k, v) => format!("{k}={v:?}"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// A non-blocking UDP socket with the buffers asked for; returns the receive buffer the OS gave.
fn bind_udp(addr: SocketAddr, buffer: i32) -> std::io::Result<(UdpSocket, usize)> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        let _ = s.set_only_v6(false);
    }
    let want = buffer.max(64 * 1024) as usize;
    let _ = s.set_recv_buffer_size(want);
    let _ = s.set_send_buffer_size(want.max(512 * 1024));
    let got = s.recv_buffer_size().unwrap_or(0);
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    #[cfg(windows)]
    disable_udp_connreset(&s);
    let std_sock: std::net::UdpSocket = s.into();
    Ok((UdpSocket::from_std(std_sock), got))
}

/// Windows: stop an ICMP port-unreachable (a client that went away) from failing the next
/// receive on a UDP socket with WSAECONNRESET, as GNS does.
#[cfg(windows)]
fn disable_udp_connreset(s: &socket2::Socket) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{WSAIoctl, SIO_UDP_CONNRESET};
    let off: u32 = 0;
    let mut ret: u32 = 0;
    unsafe {
        WSAIoctl(
            s.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            &off as *const u32 as *const std::ffi::c_void,
            4,
            std::ptr::null_mut(),
            0,
            &mut ret,
            std::ptr::null_mut(),
            None,
        );
    }
}

/// mio's deregister wants `&mut`; the socket is shared, so deregister through its OS handle.
fn deregister_shared(registry: &Registry, socket: &Arc<UdpSocket>) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = socket.as_raw_fd();
        registry.deregister(&mut mio::unix::SourceFd(&fd))
    }
    #[cfg(windows)]
    {
        // On Windows mio drops a socket's registration with the socket itself.
        let _ = (registry, socket);
        Ok(())
    }
}
