//! The GameNetworkingSockets ABI this library stands in for: Valve's GNS at commit
//! fa489fd2 (the build Open77 pins), interface versions SteamNetworkingSockets012 /
//! SteamNetworkingUtils004, flat API _v009 / _v003.
//!
//! Every offset below was measured from Valve's own headers with gcc (Linux x64) and
//! mingw-w64 (Windows x64): both platforms agree on every struct here except the status
//! callback, whose `m_info` sits at 4 on Linux (pack 4) and at 8 on Windows (pack 8).

#![allow(non_upper_case_globals)]

use std::ffi::c_void;

pub type HSteamNetConnection = u32;
pub type HSteamListenSocket = u32;
pub type HSteamNetPollGroup = u32;
pub type EResult = i32;

pub const k_HSteamNetConnection_Invalid: u32 = 0;

// EResult
pub const OK: EResult = 1;
pub const FAIL: EResult = 2;
pub const NO_CONNECTION: EResult = 3;
pub const INVALID_PARAM: EResult = 8;
pub const INVALID_STATE: EResult = 11;
pub const LIMIT_EXCEEDED: EResult = 25;
pub const IGNORED: EResult = 41;

// ESteamNetworkingConnectionState
pub const STATE_NONE: i32 = 0;
pub const STATE_CONNECTING: i32 = 1;
pub const STATE_CONNECTED: i32 = 3;
pub const STATE_CLOSED_BY_PEER: i32 = 4;
pub const STATE_PROBLEM: i32 = 5;

// ESteamNetConnectionEnd
pub const END_APP_GENERIC: i32 = 1000;
pub const END_REMOTE_TIMEOUT: i32 = 4001;
pub const END_REMOTE_BAD_CRYPT: i32 = 4002;
pub const END_MISC_GENERIC: i32 = 5001;
pub const END_MISC_INTERNAL: i32 = 5002;
pub const END_MISC_TIMEOUT: i32 = 5003;

// Send flags
pub const SEND_NO_NAGLE: i32 = 1;
pub const SEND_NO_DELAY: i32 = 4;
pub const SEND_RELIABLE: i32 = 8;

/// k_cbMaxSteamNetworkingSocketsMessageSizeSend
pub const MAX_MESSAGE_SEND: usize = 512 * 1024;

// ESteamNetworkingConfigScope
pub const SCOPE_GLOBAL: i32 = 1;
pub const SCOPE_SOCKETS: i32 = 2;
pub const SCOPE_LISTEN: i32 = 3;
pub const SCOPE_CONNECTION: i32 = 4;

// ESteamNetworkingConfigDataType
pub const TYPE_INT32: i32 = 1;
pub const TYPE_INT64: i32 = 2;
pub const TYPE_FLOAT: i32 = 3;
pub const TYPE_STRING: i32 = 4;
pub const TYPE_PTR: i32 = 5;

// ESteamNetworkingConfigValue (the ones this library acts on)
pub const CFG_FAKE_LOSS_SEND: i32 = 2;
pub const CFG_FAKE_LOSS_RECV: i32 = 3;
pub const CFG_FAKE_LAG_SEND: i32 = 4;
pub const CFG_FAKE_LAG_RECV: i32 = 5;
pub const CFG_FAKE_REORDER_SEND: i32 = 6;
pub const CFG_FAKE_REORDER_RECV: i32 = 7;
pub const CFG_FAKE_REORDER_TIME: i32 = 8;
pub const CFG_SEND_BUFFER_SIZE: i32 = 9;
pub const CFG_SEND_RATE_MIN: i32 = 10;
pub const CFG_SEND_RATE_MAX: i32 = 11;
pub const CFG_NAGLE_TIME: i32 = 12;
pub const CFG_TIMEOUT_INITIAL: i32 = 24;
pub const CFG_TIMEOUT_CONNECTED: i32 = 25;
pub const CFG_FAKE_DUP_SEND: i32 = 26;
pub const CFG_FAKE_DUP_RECV: i32 = 27;
pub const CFG_FAKE_DUP_TIME_MAX: i32 = 28;
pub const CFG_MTU_PACKET_SIZE: i32 = 32;
pub const CFG_FAKE_JITTER_SEND_AVG: i32 = 53;
pub const CFG_FAKE_JITTER_SEND_MAX: i32 = 54;
pub const CFG_FAKE_JITTER_SEND_PCT: i32 = 55;
pub const CFG_CALLBACK_CONNECTION_STATUS_CHANGED: i32 = 201;

// ESteamNetworkingGetConfigValueResult
pub const GETCFG_BAD_VALUE: i32 = -1;
pub const GETCFG_BAD_SCOPE_OBJ: i32 = -2;
pub const GETCFG_BUFFER_TOO_SMALL: i32 = -3;
pub const GETCFG_OK: i32 = 1;
pub const GETCFG_OK_INHERITED: i32 = 2;

// ESteamNetworkingAvailability
pub const AVAILABILITY_CANNOT_TRY: i32 = -102;
pub const AVAILABILITY_CURRENT: i32 = 100;

pub const IDENTITY_TYPE_IP_ADDRESS: i32 = 1;
pub const CONN_INFO_FLAGS_UNAUTHENTICATED: i32 = 1;

/// SteamNetworkingIPAddr: 16 bytes of IPv6 (IPv4 is ::ffff:a.b.c.d), then the port in host order.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct SteamNetworkingIPAddr {
    pub ipv6: [u8; 16],
    pub port: u16,
}

pub const IDENTITY_SIZE: usize = 136;
pub const CONN_INFO_SIZE: usize = 696;
pub const STATUS_SIZE: usize = 120;
pub const LANE_STATUS_SIZE: usize = 64;
pub const MESSAGE_SIZE: usize = 216;

/// SteamNetConnectionStatusChangedCallback_t, per platform.
#[cfg(windows)]
pub const CB_INFO_OFFSET: usize = 8;
#[cfg(windows)]
pub const CB_OLD_STATE_OFFSET: usize = 704;
#[cfg(windows)]
pub const CB_SIZE: usize = 712;
#[cfg(not(windows))]
pub const CB_INFO_OFFSET: usize = 4;
#[cfg(not(windows))]
pub const CB_OLD_STATE_OFFSET: usize = 700;
#[cfg(not(windows))]
pub const CB_SIZE: usize = 704;

// SteamNetConnectionInfo_t offsets
pub const INFO_USER_DATA: usize = 136;
pub const INFO_LISTEN_SOCKET: usize = 144;
pub const INFO_ADDR_REMOTE: usize = 148;
pub const INFO_STATE: usize = 176;
pub const INFO_END_REASON: usize = 180;
pub const INFO_END_DEBUG: usize = 184;
pub const INFO_DESCRIPTION: usize = 312;
pub const INFO_FLAGS: usize = 440;

/// SteamNetworkingMessage_t (216 bytes, align 8, identical on both platforms).
#[repr(C)]
pub struct SteamNetworkingMessage {
    pub data: *mut c_void,
    pub size: i32,
    pub conn: u32,
    pub identity_peer: [u8; IDENTITY_SIZE],
    pub conn_user_data: i64,
    pub usec_time_received: i64,
    pub message_number: i64,
    pub free_data: Option<unsafe extern "C" fn(*mut SteamNetworkingMessage)>,
    pub release: Option<unsafe extern "C" fn(*mut SteamNetworkingMessage)>,
    pub channel: i32,
    pub flags: i32,
    pub user_data: i64,
    pub lane: u16,
    pub pad: u16,
}

/// SteamNetworkingConfigValue_t
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SteamNetworkingConfigValue {
    pub value: i32,
    pub data_type: i32,
    pub val: u64,
}

pub type StatusChangedFn = unsafe extern "C" fn(*mut c_void);
pub type DebugOutputFn = unsafe extern "C" fn(i32, *const std::ffi::c_char);

const _: () = assert!(std::mem::size_of::<SteamNetworkingIPAddr>() == 18);
const _: () = assert!(std::mem::size_of::<SteamNetworkingMessage>() == MESSAGE_SIZE);
const _: () = assert!(std::mem::offset_of!(SteamNetworkingMessage, conn_user_data) == 152);
const _: () = assert!(std::mem::offset_of!(SteamNetworkingMessage, free_data) == 176);
const _: () = assert!(std::mem::offset_of!(SteamNetworkingMessage, release) == 184);
const _: () = assert!(std::mem::offset_of!(SteamNetworkingMessage, flags) == 196);
const _: () = assert!(std::mem::offset_of!(SteamNetworkingMessage, lane) == 208);
const _: () = assert!(std::mem::size_of::<SteamNetworkingConfigValue>() == 16);

pub fn put_i32(buf: &mut [u8], at: usize, v: i32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
pub fn put_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
pub fn put_i64(buf: &mut [u8], at: usize, v: i64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
pub fn put_f32(buf: &mut [u8], at: usize, v: f32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
/// A NUL-terminated string in a fixed char array.
pub fn put_str(buf: &mut [u8], at: usize, cap: usize, s: &str) {
    let bytes = s.as_bytes();
    let n = bytes.len().min(cap - 1);
    buf[at..at + n].copy_from_slice(&bytes[..n]);
    buf[at + n] = 0;
}

/// SteamNetworkingIPAddr <-> std::net::SocketAddr
pub fn ipaddr_to_socket(a: &SteamNetworkingIPAddr) -> std::net::SocketAddr {
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};
    let ipv6 = a.ipv6;
    let port = a.port;
    let ip6 = Ipv6Addr::from(ipv6);
    match ip6.to_ipv4_mapped() {
        Some(v4) => SocketAddr::new(IpAddr::V4(v4), port),
        None => SocketAddr::new(IpAddr::V6(ip6), port),
    }
}

pub fn socket_to_ipaddr(s: &std::net::SocketAddr) -> SteamNetworkingIPAddr {
    let ipv6 = match s.ip() {
        std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        std::net::IpAddr::V6(v6) => v6.octets(),
    };
    SteamNetworkingIPAddr {
        ipv6,
        port: s.port(),
    }
}

/// The 18 wire bytes of a SteamNetworkingIPAddr.
pub fn ipaddr_bytes(s: &std::net::SocketAddr) -> [u8; 18] {
    let a = socket_to_ipaddr(s);
    let mut out = [0u8; 18];
    out[..16].copy_from_slice(&a.ipv6);
    let port = a.port;
    out[16..18].copy_from_slice(&port.to_le_bytes());
    out
}
