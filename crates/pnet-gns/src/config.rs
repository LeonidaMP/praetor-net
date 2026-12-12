//! GNS configuration values: the global table, listen-socket and connection overrides,
//! and the fake-network impairment (GNS's FakePacket* values) that pnet applies to its
//! own datagrams -- the same knobs Open77's OP77_GNS_FAKE_* environment sets.

use std::collections::HashMap;

use crate::abi::*;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Val {
    I32(i32),
    I64(i64),
    F32(f32),
    Ptr(usize),
}

impl Val {
    pub fn data_type(&self) -> i32 {
        match self {
            Val::I32(_) => TYPE_INT32,
            Val::I64(_) => TYPE_INT64,
            Val::F32(_) => TYPE_FLOAT,
            Val::Ptr(_) => TYPE_PTR,
        }
    }
    pub fn as_i64(&self) -> i64 {
        match *self {
            Val::I32(v) => v as i64,
            Val::I64(v) => v,
            Val::F32(v) => v as i64,
            Val::Ptr(v) => v as i64,
        }
    }
    pub fn as_f32(&self) -> f32 {
        match *self {
            Val::I32(v) => v as f32,
            Val::I64(v) => v as f32,
            Val::F32(v) => v,
            Val::Ptr(v) => v as f32,
        }
    }
}

/// The type GNS declares for a value (what GetConfigValue reports and what a set must
/// match), for the values this library knows. Unknown values are stored as given.
pub fn declared_type(value: i32) -> Option<i32> {
    Some(match value {
        CFG_FAKE_LOSS_SEND
        | CFG_FAKE_LOSS_RECV
        | CFG_FAKE_REORDER_SEND
        | CFG_FAKE_REORDER_RECV
        | CFG_FAKE_DUP_SEND
        | CFG_FAKE_DUP_RECV
        | CFG_FAKE_JITTER_SEND_AVG
        | CFG_FAKE_JITTER_SEND_MAX
        | CFG_FAKE_JITTER_SEND_PCT
        | 56
        | 57
        | 58 => TYPE_FLOAT,
        CFG_FAKE_LAG_SEND
        | CFG_FAKE_LAG_RECV
        | CFG_FAKE_REORDER_TIME
        | CFG_FAKE_DUP_TIME_MAX
        | CFG_SEND_BUFFER_SIZE
        | CFG_SEND_RATE_MIN
        | CFG_SEND_RATE_MAX
        | CFG_NAGLE_TIME
        | CFG_TIMEOUT_INITIAL
        | CFG_TIMEOUT_CONNECTED
        | CFG_MTU_PACKET_SIZE => TYPE_INT32,
        CFG_CALLBACK_CONNECTION_STATUS_CHANGED | 202..=209 => TYPE_PTR,
        _ => return None,
    })
}

/// GNS's defaults (csteamnetworkingsockets.cpp at fa489fd2). The send rate's default can be
/// changed with PNET_GNS_DEFAULT_SEND_RATE (bytes/s); GNS itself uses 256 KiB/s.
pub fn default_value(value: i32) -> Option<Val> {
    Some(match value {
        CFG_TIMEOUT_INITIAL => Val::I32(10_000),
        CFG_TIMEOUT_CONNECTED => Val::I32(10_000),
        CFG_SEND_BUFFER_SIZE => Val::I32(512 * 1024),
        CFG_SEND_RATE_MIN | CFG_SEND_RATE_MAX => Val::I32(default_rate()),
        CFG_NAGLE_TIME => Val::I32(5000),
        CFG_MTU_PACKET_SIZE => Val::I32(1300),
        CFG_CALLBACK_CONNECTION_STATUS_CHANGED | 202..=209 => Val::Ptr(0),
        v if declared_type(v) == Some(TYPE_FLOAT) => Val::F32(0.0),
        v if declared_type(v) == Some(TYPE_INT32) => Val::I32(0),
        _ => return None,
    })
}

pub fn default_rate() -> i32 {
    std::env::var("PNET_GNS_DEFAULT_SEND_RATE")
        .ok()
        .and_then(|v| v.trim().parse::<i32>().ok())
        .filter(|v| *v >= 1024)
        .unwrap_or(256 * 1024)
}

#[derive(Default, Clone)]
pub struct Table {
    pub values: HashMap<i32, Val>,
}

impl Table {
    pub fn get(&self, v: i32) -> Option<Val> {
        self.values.get(&v).copied()
    }
    pub fn set(&mut self, v: i32, val: Option<Val>) {
        match val {
            Some(x) => {
                self.values.insert(v, x);
            }
            None => {
                self.values.remove(&v);
            }
        }
    }
}

/// Read a SteamNetworkingConfigValue_t array (options passed to Connect / CreateListenSocket).
pub unsafe fn read_options(n: i32, p: *const SteamNetworkingConfigValue) -> Vec<(i32, Val)> {
    let mut out = Vec::new();
    if n <= 0 || p.is_null() {
        return out;
    }
    for i in 0..n as usize {
        let o = &*p.add(i);
        let v = match o.data_type {
            TYPE_INT32 => Val::I32(o.val as u32 as i32),
            TYPE_INT64 => Val::I64(o.val as i64),
            TYPE_FLOAT => Val::F32(f32::from_bits(o.val as u32)),
            TYPE_PTR => Val::Ptr(o.val as usize),
            _ => continue,
        };
        out.push((o.value, v));
    }
    out
}

/// GNS's fake-network impairment, as pnet applies it to its own UDP datagrams.
#[derive(Clone, Copy, Debug, Default)]
pub struct Fake {
    pub loss_send: f32,
    pub loss_recv: f32,
    pub lag_send_ms: i32,
    pub lag_recv_ms: i32,
    pub reorder_send: f32,
    pub reorder_time_ms: i32,
    pub dup_send: f32,
    pub dup_time_max_ms: i32,
    pub jitter_avg_ms: f32,
    pub jitter_max_ms: f32,
    pub jitter_pct: f32,
}

impl Fake {
    pub fn from_table(t: &Table) -> Fake {
        let f = |v: i32| t.get(v).map(|x| x.as_f32()).unwrap_or(0.0);
        let i = |v: i32| t.get(v).map(|x| x.as_i64() as i32).unwrap_or(0);
        Fake {
            loss_send: f(CFG_FAKE_LOSS_SEND),
            loss_recv: f(CFG_FAKE_LOSS_RECV),
            lag_send_ms: i(CFG_FAKE_LAG_SEND),
            lag_recv_ms: i(CFG_FAKE_LAG_RECV),
            reorder_send: f(CFG_FAKE_REORDER_SEND),
            reorder_time_ms: i(CFG_FAKE_REORDER_TIME),
            dup_send: f(CFG_FAKE_DUP_SEND),
            dup_time_max_ms: i(CFG_FAKE_DUP_TIME_MAX),
            jitter_avg_ms: f(CFG_FAKE_JITTER_SEND_AVG),
            jitter_max_ms: f(CFG_FAKE_JITTER_SEND_MAX),
            jitter_pct: f(CFG_FAKE_JITTER_SEND_PCT),
        }
    }
    pub fn active(&self) -> bool {
        self.loss_send > 0.0
            || self.loss_recv > 0.0
            || self.lag_send_ms > 0
            || self.lag_recv_ms > 0
            || self.reorder_send > 0.0
            || self.dup_send > 0.0
            || (self.jitter_avg_ms > 0.0 && self.jitter_pct > 0.0)
    }
    pub fn describe(&self) -> String {
        if !self.active() {
            return "off".into();
        }
        format!(
            "loss send {}% recv {}%, lag send {} ms recv {} ms, jitter avg {} max {} ms on {}%, reorder {}% ({} ms), dup {}% (<= {} ms)",
            self.loss_send, self.loss_recv, self.lag_send_ms, self.lag_recv_ms, self.jitter_avg_ms, self.jitter_max_ms,
            self.jitter_pct, self.reorder_send, self.reorder_time_ms, self.dup_send, self.dup_time_max_ms
        )
    }
}

/// A small fast PRNG for the impairment decisions (xorshift64*).
pub struct Rng(u64);
impl Rng {
    pub fn new() -> Rng {
        let mut seed = [0u8; 8];
        let _ = getrandom::getrandom(&mut seed);
        Rng(u64::from_le_bytes(seed) | 1)
    }
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// Uniform in [0, 100).
    pub fn pct(&mut self) -> f32 {
        (self.next() >> 40) as f32 / (1u64 << 24) as f32 * 100.0
    }
    /// Uniform in [0, 1).
    pub fn unit(&mut self) -> f32 {
        (self.next() >> 40) as f32 / (1u64 << 24) as f32
    }
}
