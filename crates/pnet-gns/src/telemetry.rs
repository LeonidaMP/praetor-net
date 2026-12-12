//! What the library measures about itself, for the host and for whoever reads its logs:
//!
//! - every hot API call the host makes (calls, time inside the library, the longest call, and
//!   how many messages it carried), so a host's tick can be split into "inside pnet" and "the
//!   host's own work";
//! - how often a host call had to wait for a connection's lock (another pnet thread held it);
//! - the inbound queues (messages waiting for the host, the oldest one's age) and what the
//!   overload rules dropped (stale unreliable messages, a connection's unreliable cap,
//!   reliable data held back by flow control);
//! - the outbound side (pending bytes, unreliable messages that expired before they could go);
//! - how busy the library's own threads were (reactor, senders, the timer sweep), the
//!   datagrams they moved and the system calls that took;
//! - whether the host keeps taking messages: a host that stops (a frozen game thread, an
//!   overloaded server loop) is reported in the log while it lasts and when it ends.
//!
//! One JSON line per interval goes to `pnet-gns-stats-<time>-<pid>.jsonl` next to the log
//! (PNET_GNS_STATS_FILE to choose the file, PNET_GNS_STATS_MS for the interval, 0 to turn it
//! off). Counters are cumulative since the library started, so any two lines give rates;
//! gauges (queues, connections) are the value at that moment.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Instant;

/// The host calls timed one by one.
#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Api {
    SendMessages = 0,
    SendMessageToConnection,
    ReceiveOnPollGroup,
    ReceiveOnConnection,
    RealTimeStatus,
    RunCallbacks,
    Release,
    Flush,
    ConnectionInfo,
    Other,
}

pub const API_N: usize = 10;
pub const API_NAMES: [&str; API_N] = [
    "send_messages",
    "send_message_to_connection",
    "receive_on_poll_group",
    "receive_on_connection",
    "real_time_status",
    "run_callbacks",
    "release",
    "flush",
    "connection_info",
    "other",
];

pub struct ApiStat {
    pub calls: AtomicU64,
    pub ns: AtomicU64,
    pub max_ns: AtomicU64,
    /// Messages the calls carried (sent, or handed to the host).
    pub items: AtomicU64,
}

impl ApiStat {
    const fn new() -> ApiStat {
        ApiStat {
            calls: AtomicU64::new(0),
            ns: AtomicU64::new(0),
            max_ns: AtomicU64::new(0),
            items: AtomicU64::new(0),
        }
    }
}

pub struct Tele {
    pub api: [ApiStat; API_N],
    /// Host calls that found a connection (or a poll group's queue) locked by a pnet thread.
    pub lock_waits: AtomicU64,
    pub lock_wait_ns: AtomicU64,
    /// Inbound: messages handed to the host, and what the overload rules dropped instead.
    pub delivered: AtomicU64,
    pub shed_stale: AtomicU64,
    pub shed_cap: AtomicU64,
    /// Reliable segments not taken (not acknowledged) because the connection already had its
    /// share of reliable data waiting for the host: the sender sends them again later.
    pub rel_held: AtomicU64,
    /// Outbound: unreliable messages that waited longer than the send age limit.
    pub out_expired: AtomicU64,
    pub out_expired_bytes: AtomicU64,
    /// The reactor: time spent working (not waiting in poll), turns, datagrams read, reads.
    pub reactor_busy_ns: AtomicU64,
    pub reactor_turns: AtomicU64,
    pub reactor_dgrams: AtomicU64,
    pub reactor_reads: AtomicU64,
    /// The sender threads: time spent working, batches, connections flushed, datagrams sent
    /// and the system calls that took (sendmmsg sends many in one).
    pub send_busy_ns: AtomicU64,
    pub send_batches: AtomicU64,
    pub send_conns: AtomicU64,
    pub send_dgrams: AtomicU64,
    pub send_calls: AtomicU64,
    pub send_wakeups: AtomicU64,
    /// The 10 ms timer sweep.
    pub sweep_ns: AtomicU64,
    pub sweeps: AtomicU64,
    pub sweep_conns: AtomicU64,
    /// The last time (engine microseconds) the host took messages or ran callbacks.
    pub last_host_poll_us: AtomicI64,
}

pub static TELE: Tele = Tele {
    api: [
        ApiStat::new(),
        ApiStat::new(),
        ApiStat::new(),
        ApiStat::new(),
        ApiStat::new(),
        ApiStat::new(),
        ApiStat::new(),
        ApiStat::new(),
        ApiStat::new(),
        ApiStat::new(),
    ],
    lock_waits: AtomicU64::new(0),
    lock_wait_ns: AtomicU64::new(0),
    delivered: AtomicU64::new(0),
    shed_stale: AtomicU64::new(0),
    shed_cap: AtomicU64::new(0),
    rel_held: AtomicU64::new(0),
    out_expired: AtomicU64::new(0),
    out_expired_bytes: AtomicU64::new(0),
    reactor_busy_ns: AtomicU64::new(0),
    reactor_turns: AtomicU64::new(0),
    reactor_dgrams: AtomicU64::new(0),
    reactor_reads: AtomicU64::new(0),
    send_busy_ns: AtomicU64::new(0),
    send_batches: AtomicU64::new(0),
    send_conns: AtomicU64::new(0),
    send_dgrams: AtomicU64::new(0),
    send_calls: AtomicU64::new(0),
    send_wakeups: AtomicU64::new(0),
    sweep_ns: AtomicU64::new(0),
    sweeps: AtomicU64::new(0),
    sweep_conns: AtomicU64::new(0),
    last_host_poll_us: AtomicI64::new(0),
};

#[inline]
pub fn add(c: &AtomicU64, v: u64) {
    c.fetch_add(v, Ordering::Relaxed);
}

#[inline]
pub fn get(c: &AtomicU64) -> u64 {
    c.load(Ordering::Relaxed)
}

/// A cheap clock for the call timers: the CPU's time-stamp counter on x86-64 (calibrated once
/// against the monotonic clock at Init), else the monotonic clock.
static NS_PER_TICK_BITS: AtomicU64 = AtomicU64::new(0);

#[cfg(target_arch = "x86_64")]
#[inline]
fn ticks() -> u64 {
    if NS_PER_TICK_BITS.load(Ordering::Relaxed) != 0 {
        unsafe { core::arch::x86_64::_rdtsc() }
    } else {
        mono_ns()
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
fn ticks() -> u64 {
    mono_ns()
}

fn mono_ns() -> u64 {
    static T0: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    T0.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

#[inline]
fn ticks_to_ns(d: u64) -> u64 {
    let bits = NS_PER_TICK_BITS.load(Ordering::Relaxed);
    if bits == 0 {
        d
    } else {
        (d as f64 * f64::from_bits(bits)) as u64
    }
}

/// Measure the time-stamp counter against the monotonic clock (20 ms). A counter that does not
/// tick steadily (not invariant) leaves the timers on the monotonic clock.
pub fn calibrate() {
    #[cfg(target_arch = "x86_64")]
    {
        if NS_PER_TICK_BITS.load(Ordering::Relaxed) != 0 {
            return;
        }
        let t0 = Instant::now();
        let c0 = unsafe { core::arch::x86_64::_rdtsc() };
        std::thread::sleep(std::time::Duration::from_millis(20));
        let c1 = unsafe { core::arch::x86_64::_rdtsc() };
        let ns = t0.elapsed().as_nanos() as f64;
        let per = ns / (c1.wrapping_sub(c0) as f64);
        // 0.05-5 ns a tick: 200 MHz to 20 GHz
        if per.is_finite() && per > 0.05 && per < 5.0 {
            NS_PER_TICK_BITS.store(per.to_bits(), Ordering::Relaxed);
        }
    }
}

/// Times one host call from creation to drop.
pub struct Timer {
    api: Api,
    t: u64,
    items: u64,
}

impl Timer {
    #[inline]
    pub fn new(api: Api) -> Timer {
        Timer {
            api,
            t: ticks(),
            items: 0,
        }
    }
    #[inline]
    pub fn items(&mut self, n: u64) {
        self.items += n;
    }
}

impl Drop for Timer {
    #[inline]
    fn drop(&mut self) {
        let ns = ticks_to_ns(ticks().wrapping_sub(self.t));
        let s = &TELE.api[self.api as usize];
        s.calls.fetch_add(1, Ordering::Relaxed);
        s.ns.fetch_add(ns, Ordering::Relaxed);
        if ns > s.max_ns.load(Ordering::Relaxed) {
            s.max_ns.fetch_max(ns, Ordering::Relaxed);
        }
        if self.items > 0 {
            s.items.fetch_add(self.items, Ordering::Relaxed);
        }
    }
}

/// The API counters as JSON: {"name": [calls, ns, max_ns, items], ...} (max since the last line).
pub fn api_json(out: &mut String) {
    use std::fmt::Write;
    out.push('{');
    for (i, s) in TELE.api.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let max = s.max_ns.swap(0, Ordering::Relaxed);
        let _ = write!(
            out,
            "\"{}\":[{},{},{},{}]",
            API_NAMES[i],
            get(&s.calls),
            get(&s.ns),
            max,
            get(&s.items)
        );
    }
    out.push('}');
}
