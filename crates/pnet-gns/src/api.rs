//! Everything a GameNetworkingSockets host can call:
//!
//! - GameNetworkingSockets_Init / _Kill;
//! - the flat API (`SteamAPI_ISteamNetworkingSockets_*`, `SteamAPI_ISteamNetworkingUtils_*`)
//!   that Open77's .NET server and bots P/Invoke;
//! - the C++ interfaces (`SteamNetworkingSockets_LibV12`, `SteamNetworkingUtils_LibV4`) that
//!   the game client calls through their vtables.
//!
//! A flat function takes the interface pointer first, exactly where a C++ method takes `this`
//! (x64 has one calling convention for both), so each method is one function: exported under
//! its flat name and placed in its vtable slot. The slot order is ISteamNetworkingSockets012 /
//! ISteamNetworkingUtils004 at GNS fa489fd2 (declaration order, measured with g++). `bool`
//! parameters are read as bytes. Every entry point catches panics and logs them.

#![allow(non_snake_case, clippy::missing_safety_doc, clippy::too_many_arguments)]

use std::ffi::{c_char, c_void, CStr};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

use crate::abi::*;
use crate::config::{self, Val};
use crate::engine::{self, lock, Engine, SHARED};
use crate::log::{BUG, ERROR, IMPORTANT, MSG, WARNING};
use crate::plog;
use crate::telemetry::{Api, Timer};

type Ptr = *mut c_void;
type CPtr = *const c_void;

// ---------------------------------------------------------------------------------------- helpers

macro_rules! guard {
    ($name:expr, $default:expr, $body:block) => {{
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| $body)) {
            Ok(v) => v,
            Err(p) => {
                let what = p
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| p.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "?".into());
                plog!(BUG, "{}: internal error (panic): {what}", $name);
                $default
            }
        }
    }};
}

fn once(seen: &Mutex<Vec<&'static str>>, name: &'static str) -> bool {
    let mut s = lock(seen);
    if s.contains(&name) {
        false
    } else {
        s.push(name);
        true
    }
}

fn unsupported(name: &'static str) {
    static SEEN: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    if once(&SEEN, name) {
        plog!(WARNING, "{name}: not available in pnet-gns (Steam relay, P2P, FakeIP and certificate calls are not implemented); returned failure");
    }
}

fn eng(name: &'static str) -> Option<&'static Engine> {
    static SEEN: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    let e = engine::current();
    if e.is_none() && once(&SEEN, name) {
        plog!(
            ERROR,
            "{name} called before GameNetworkingSockets_Init (or after Kill)"
        );
    }
    e
}

unsafe fn cstr(p: *const c_char) -> String {
    if p.is_null() {
        String::new()
    } else {
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

/// Copy a string into a C buffer of `cap` bytes, NUL-terminated and truncated to fit.
unsafe fn write_cstr(buf: *mut c_char, cap: usize, s: &str) {
    if buf.is_null() || cap == 0 {
        return;
    }
    let b = s.as_bytes();
    let n = b.len().min(cap - 1);
    std::ptr::copy_nonoverlapping(b.as_ptr(), buf as *mut u8, n);
    *buf.add(n) = 0;
}

/// SteamNetworkingErrMsg is char[1024].
unsafe fn write_err(err: *mut c_char, s: &str) {
    write_cstr(err, 1024, s);
}

unsafe fn release(m: *mut SteamNetworkingMessage) {
    if m.is_null() {
        return;
    }
    match (*m).release {
        Some(f) => f(m),
        None => engine::release_message(m),
    }
}

fn format_ipaddr(a: &SteamNetworkingIPAddr, with_port: bool) -> String {
    let s = ipaddr_to_socket(a);
    match (s.ip(), with_port) {
        (IpAddr::V4(v4), true) => format!("{v4}:{}", s.port()),
        (IpAddr::V4(v4), false) => v4.to_string(),
        (IpAddr::V6(v6), true) => format!("[{v6}]:{}", s.port()),
        (IpAddr::V6(v6), false) => v6.to_string(),
    }
}

fn parse_ipaddr(s: &str) -> Option<SocketAddr> {
    let s = s.trim();
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Some(a);
    }
    s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 0))
}

// ---------------------------------------------------------------------------------------- lifecycle

#[no_mangle]
pub unsafe extern "C" fn GameNetworkingSockets_Init(_identity: CPtr, err: *mut c_char) -> bool {
    guard!("GameNetworkingSockets_Init", false, {
        crate::init_logging();
        match engine::start() {
            Ok(_) => true,
            Err(e) => {
                plog!(ERROR, "GameNetworkingSockets_Init failed: {e}");
                write_err(err, &format!("pnet-gns: {e}"));
                false
            }
        }
    })
}

#[no_mangle]
pub extern "C" fn GameNetworkingSockets_Kill() {
    guard!("GameNetworkingSockets_Kill", (), { engine::kill() })
}

#[no_mangle]
pub extern "C" fn SteamAPI_SteamNetworkingSockets_v009() -> Ptr {
    crate::init_logging();
    &SOCKETS as *const Iface as Ptr
}

#[no_mangle]
pub extern "C" fn SteamAPI_SteamNetworkingUtils_v003() -> Ptr {
    crate::init_logging();
    &UTILS as *const Iface as Ptr
}

#[no_mangle]
pub extern "C" fn SteamNetworkingSockets_LibV12() -> Ptr {
    crate::init_logging();
    &SOCKETS as *const Iface as Ptr
}

#[no_mangle]
pub extern "C" fn SteamGameServerNetworkingSockets_LibV12() -> Ptr {
    crate::init_logging();
    &SOCKETS as *const Iface as Ptr
}

#[no_mangle]
pub extern "C" fn SteamNetworkingUtils_LibV4() -> Ptr {
    crate::init_logging();
    &UTILS as *const Iface as Ptr
}

/// Open77's patch to its pinned GNS: the dedicated server's UDP socket buffer, set before the
/// listen socket is made. Returns the size taken (256 KiB..16 MiB), else 0.
#[no_mangle]
pub extern "C" fn Open77_GNS_SetUDPSocketBufferSize(bytes: i32) -> i32 {
    crate::init_logging();
    if (256 * 1024..=16 * 1024 * 1024).contains(&bytes) {
        SHARED
            .socket_buffer
            .store(bytes, std::sync::atomic::Ordering::Relaxed);
        plog!(
            MSG,
            "Open77_GNS_SetUDPSocketBufferSize: {bytes} B for the listen sockets made from now on"
        );
        bytes
    } else {
        plog!(
            WARNING,
            "Open77_GNS_SetUDPSocketBufferSize: {bytes} B refused (256 KiB to 16 MiB)"
        );
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_SteamNetworkingMessage_t_Release(m: *mut SteamNetworkingMessage) {
    guard!("SteamNetworkingMessage_t_Release", (), {
        let _t = Timer::new(Api::Release);
        release(m)
    })
}

// ---------------------------------------------------------------------------------------- ISteamNetworkingSockets

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_CreateListenSocketIP(
    _s: Ptr,
    addr: *const SteamNetworkingIPAddr,
    n: i32,
    opts: *const SteamNetworkingConfigValue,
) -> u32 {
    guard!("CreateListenSocketIP", 0, {
        let Some(e) = eng("CreateListenSocketIP") else {
            return 0;
        };
        if addr.is_null() {
            return 0;
        }
        let a = ipaddr_to_socket(&*addr);
        e.create_listen(a, config::read_options(n, opts))
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_ConnectByIPAddress(
    _s: Ptr,
    addr: *const SteamNetworkingIPAddr,
    n: i32,
    opts: *const SteamNetworkingConfigValue,
) -> u32 {
    guard!("ConnectByIPAddress", 0, {
        let Some(e) = eng("ConnectByIPAddress") else {
            return 0;
        };
        if addr.is_null() {
            return 0;
        }
        let a = ipaddr_to_socket(&*addr);
        e.connect(a, config::read_options(n, opts))
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_CreateListenSocketP2P(
    _s: Ptr,
    _port: i32,
    _n: i32,
    _opts: CPtr,
) -> u32 {
    unsupported("CreateListenSocketP2P");
    0
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_ConnectP2P(
    _s: Ptr,
    _id: CPtr,
    _port: i32,
    _n: i32,
    _opts: CPtr,
) -> u32 {
    unsupported("ConnectP2P");
    0
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_AcceptConnection(_s: Ptr, h: u32) -> i32 {
    guard!("AcceptConnection", FAIL, {
        match eng("AcceptConnection") {
            Some(e) => e.accept(h),
            None => INVALID_STATE,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_CloseConnection(
    _s: Ptr,
    h: u32,
    reason: i32,
    debug: *const c_char,
    linger: u8,
) -> bool {
    guard!("CloseConnection", false, {
        match eng("CloseConnection") {
            Some(e) => e.close(h, reason, &cstr(debug), linger != 0),
            None => false,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_CloseListenSocket(
    _s: Ptr,
    h: u32,
) -> bool {
    guard!("CloseListenSocket", false, {
        match eng("CloseListenSocket") {
            Some(e) => e.close_listen(h),
            None => false,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_SetConnectionUserData(
    _s: Ptr,
    h: u32,
    v: i64,
) -> bool {
    guard!("SetConnectionUserData", false, {
        match eng("SetConnectionUserData") {
            Some(e) => e.set_user_data(h, v),
            None => false,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_GetConnectionUserData(
    _s: Ptr,
    h: u32,
) -> i64 {
    guard!("GetConnectionUserData", -1, {
        match eng("GetConnectionUserData") {
            Some(e) => e.user_data(h),
            None => -1,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_SetConnectionName(
    _s: Ptr,
    h: u32,
    name: *const c_char,
) {
    guard!("SetConnectionName", (), {
        if let Some(e) = eng("SetConnectionName") {
            e.set_name(h, &cstr(name));
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_GetConnectionName(
    _s: Ptr,
    h: u32,
    buf: *mut c_char,
    max: i32,
) -> bool {
    guard!("GetConnectionName", false, {
        let Some(e) = eng("GetConnectionName") else {
            return false;
        };
        match e.name(h) {
            Some(n) => {
                write_cstr(buf, max.max(0) as usize, &n);
                true
            }
            None => false,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_SendMessageToConnection(
    _s: Ptr,
    h: u32,
    data: CPtr,
    len: u32,
    flags: i32,
    out: *mut i64,
) -> i32 {
    guard!("SendMessageToConnection", FAIL, {
        let mut _t = Timer::new(Api::SendMessageToConnection);
        _t.items(1);
        let Some(e) = eng("SendMessageToConnection") else {
            return INVALID_STATE;
        };
        let bytes: &[u8] = if len == 0 {
            &[]
        } else if data.is_null() {
            return INVALID_PARAM;
        } else {
            std::slice::from_raw_parts(data as *const u8, len as usize)
        };
        let (r, num) = e.send_message(h, bytes, flags, 0);
        if !out.is_null() {
            *out = if r == OK { num } else { 0 };
        }
        r
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_SendMessages(
    _s: Ptr,
    n: i32,
    msgs: *mut *mut SteamNetworkingMessage,
    out: *mut i64,
    delete_failed: u8,
) {
    guard!("SendMessages", (), {
        let mut _t = Timer::new(Api::SendMessages);
        if n <= 0 || msgs.is_null() {
            return;
        }
        _t.items(n as u64);
        let e = eng("SendMessages");
        // The sender threads are woken once for the whole batch, not once per connection.
        let _batch = engine::WakeBatch::begin(e);
        let mut failed: Vec<u32> = Vec::new();
        for i in 0..n as usize {
            let mp = *msgs.add(i);
            if mp.is_null() {
                if !out.is_null() {
                    *out.add(i) = -(INVALID_PARAM as i64);
                }
                continue;
            }
            let m = &*mp;
            let result: i64 = if failed.contains(&m.conn) {
                0
            } else {
                let bytes: &[u8] = if m.size <= 0 || m.data.is_null() {
                    &[]
                } else {
                    std::slice::from_raw_parts(m.data as *const u8, m.size as usize)
                };
                let (r, num) = match &e {
                    Some(e) if m.size >= 0 => e.send_message(m.conn, bytes, m.flags, m.lane),
                    Some(_) => (INVALID_PARAM, 0),
                    None => (INVALID_STATE, 0),
                };
                if r == OK {
                    num
                } else {
                    failed.push(m.conn);
                    -(r as i64)
                }
            };
            if !out.is_null() {
                *out.add(i) = result;
            }
            if result > 0 {
                // the payload was copied: the message is ours to release now
                release(mp);
                if delete_failed == 0 {
                    *msgs.add(i) = std::ptr::null_mut();
                }
            } else if delete_failed != 0 {
                release(mp);
            }
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_FlushMessagesOnConnection(
    _s: Ptr,
    h: u32,
) -> i32 {
    guard!("FlushMessagesOnConnection", FAIL, {
        let _t = Timer::new(Api::Flush);
        match eng("FlushMessagesOnConnection") {
            Some(e) => e.flush(h),
            None => INVALID_STATE,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_ReceiveMessagesOnConnection(
    _s: Ptr,
    h: u32,
    out: *mut *mut SteamNetworkingMessage,
    max: i32,
) -> i32 {
    guard!("ReceiveMessagesOnConnection", -1, {
        let mut _t = Timer::new(Api::ReceiveOnConnection);
        let Some(e) = eng("ReceiveMessagesOnConnection") else {
            return -1;
        };
        if out.is_null() || max <= 0 {
            return if e.conn(h).is_some() { 0 } else { -1 };
        }
        let n = e.receive_conn(h, std::slice::from_raw_parts_mut(out, max as usize));
        _t.items(n.max(0) as u64);
        n
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_GetConnectionInfo(
    _s: Ptr,
    h: u32,
    info: *mut u8,
) -> bool {
    guard!("GetConnectionInfo", false, {
        let _t = Timer::new(Api::ConnectionInfo);
        let Some(e) = eng("GetConnectionInfo") else {
            return false;
        };
        match e.info(h) {
            Some(b) => {
                if !info.is_null() {
                    std::ptr::copy_nonoverlapping(b.as_ptr(), info, CONN_INFO_SIZE);
                }
                true
            }
            None => false,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_GetConnectionRealTimeStatus(
    _s: Ptr,
    h: u32,
    status: *mut u8,
    nlanes: i32,
    lanes: *mut u8,
) -> i32 {
    guard!("GetConnectionRealTimeStatus", FAIL, {
        let _t = Timer::new(Api::RealTimeStatus);
        match eng("GetConnectionRealTimeStatus") {
            Some(e) => e.status(h, status, nlanes, lanes),
            None => NO_CONNECTION,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_GetDetailedConnectionStatus(
    _s: Ptr,
    h: u32,
    buf: *mut c_char,
    cb: i32,
) -> i32 {
    guard!("GetDetailedConnectionStatus", -1, {
        let Some(e) = eng("GetDetailedConnectionStatus") else {
            return -1;
        };
        let Some(text) = e.detailed_status(h) else {
            return -1;
        };
        let need = text.len() + 1;
        if buf.is_null() || cb <= 0 {
            return need as i32;
        }
        write_cstr(buf, cb as usize, &text);
        if need > cb as usize {
            need as i32
        } else {
            0
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_GetListenSocketAddress(
    _s: Ptr,
    h: u32,
    addr: *mut SteamNetworkingIPAddr,
) -> bool {
    guard!("GetListenSocketAddress", false, {
        let Some(e) = eng("GetListenSocketAddress") else {
            return false;
        };
        match e.listen_address(h) {
            Some(a) => {
                if !addr.is_null() {
                    *addr = socket_to_ipaddr(&a);
                }
                true
            }
            None => false,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_CreateSocketPair(
    _s: Ptr,
    out1: *mut u32,
    out2: *mut u32,
    network: u8,
    _id1: CPtr,
    _id2: CPtr,
) -> bool {
    guard!("CreateSocketPair", false, {
        let Some(e) = eng("CreateSocketPair") else {
            return false;
        };
        if network == 0 {
            static SEEN: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
            if once(&SEEN, "pair") {
                plog!(
                    MSG,
                    "CreateSocketPair: in-memory pairs are made over network loopback by pnet-gns"
                );
            }
        }
        match e.socket_pair() {
            Some((a, b)) => {
                if !out1.is_null() {
                    *out1 = a;
                }
                if !out2.is_null() {
                    *out2 = b;
                }
                true
            }
            None => false,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_ConfigureConnectionLanes(
    _s: Ptr,
    h: u32,
    n: i32,
    prio: *const i32,
    weights: *const u16,
) -> i32 {
    guard!("ConfigureConnectionLanes", FAIL, {
        let Some(e) = eng("ConfigureConnectionLanes") else {
            return INVALID_STATE;
        };
        if n <= 0 || n as usize > engine::MAX_LANES {
            return INVALID_PARAM;
        }
        let n_us = n as usize;
        let p: Vec<i32> = if prio.is_null() {
            vec![0; n_us]
        } else {
            std::slice::from_raw_parts(prio, n_us).to_vec()
        };
        let w: Vec<u16> = if weights.is_null() {
            vec![1; n_us]
        } else {
            std::slice::from_raw_parts(weights, n_us).to_vec()
        };
        e.configure_lanes(h, n, &p, &w)
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_GetIdentity(
    _s: Ptr,
    identity: *mut u8,
) -> bool {
    if !identity.is_null() {
        std::ptr::write_bytes(identity, 0, IDENTITY_SIZE);
    }
    false
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_InitAuthentication(_s: Ptr) -> i32 {
    AVAILABILITY_CANNOT_TRY
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_GetAuthenticationStatus(
    _s: Ptr,
    details: *mut u8,
) -> i32 {
    if !details.is_null() {
        put_i32(
            std::slice::from_raw_parts_mut(details, 4),
            0,
            AVAILABILITY_CANNOT_TRY,
        );
        *details.add(4) = 0;
    }
    AVAILABILITY_CANNOT_TRY
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_CreatePollGroup(_s: Ptr) -> u32 {
    guard!("CreatePollGroup", 0, {
        match eng("CreatePollGroup") {
            Some(e) => e.create_group(),
            None => 0,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_DestroyPollGroup(
    _s: Ptr,
    g: u32,
) -> bool {
    guard!("DestroyPollGroup", false, {
        match eng("DestroyPollGroup") {
            Some(e) => e.destroy_group(g),
            None => false,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_SetConnectionPollGroup(
    _s: Ptr,
    h: u32,
    g: u32,
) -> bool {
    guard!("SetConnectionPollGroup", false, {
        match eng("SetConnectionPollGroup") {
            Some(e) => e.set_poll_group(h, g),
            None => false,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_ReceiveMessagesOnPollGroup(
    _s: Ptr,
    g: u32,
    out: *mut *mut SteamNetworkingMessage,
    max: i32,
) -> i32 {
    guard!("ReceiveMessagesOnPollGroup", -1, {
        let mut _t = Timer::new(Api::ReceiveOnPollGroup);
        let Some(e) = eng("ReceiveMessagesOnPollGroup") else {
            return -1;
        };
        if out.is_null() || max <= 0 {
            return 0;
        }
        let n = e.receive_group(g, std::slice::from_raw_parts_mut(out, max as usize));
        _t.items(n.max(0) as u64);
        n
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_ReceivedRelayAuthTicket(
    _s: Ptr,
    _t: CPtr,
    _cb: i32,
    _out: Ptr,
) -> bool {
    unsupported("ReceivedRelayAuthTicket");
    false
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_FindRelayAuthTicketForServer(
    _s: Ptr,
    _id: CPtr,
    _port: i32,
    _out: Ptr,
) -> i32 {
    unsupported("FindRelayAuthTicketForServer");
    0
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_ConnectToHostedDedicatedServer(
    _s: Ptr,
    _id: CPtr,
    _port: i32,
    _n: i32,
    _opts: CPtr,
) -> u32 {
    unsupported("ConnectToHostedDedicatedServer");
    0
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_GetHostedDedicatedServerPort(
    _s: Ptr,
) -> u16 {
    0
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_GetHostedDedicatedServerPOPID(
    _s: Ptr,
) -> u32 {
    0
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_GetHostedDedicatedServerAddress(
    _s: Ptr,
    _routing: Ptr,
) -> i32 {
    unsupported("GetHostedDedicatedServerAddress");
    FAIL
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_CreateHostedDedicatedServerListenSocket(
    _s: Ptr,
    _port: i32,
    _n: i32,
    _opts: CPtr,
) -> u32 {
    unsupported("CreateHostedDedicatedServerListenSocket");
    0
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_GetGameCoordinatorServerLogin(
    _s: Ptr,
    _login: Ptr,
    _pcb: *mut i32,
    _blob: Ptr,
) -> i32 {
    unsupported("GetGameCoordinatorServerLogin");
    FAIL
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_ConnectP2PCustomSignaling(
    _s: Ptr,
    _sig: Ptr,
    _id: CPtr,
    _port: i32,
    _n: i32,
    _opts: CPtr,
) -> u32 {
    unsupported("ConnectP2PCustomSignaling");
    0
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_ReceivedP2PCustomSignal(
    _s: Ptr,
    _msg: CPtr,
    _cb: i32,
    _ctx: Ptr,
) -> bool {
    unsupported("ReceivedP2PCustomSignal");
    false
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_GetCertificateRequest(
    _s: Ptr,
    _pcb: *mut i32,
    _blob: Ptr,
    err: *mut c_char,
) -> bool {
    unsupported("GetCertificateRequest");
    write_err(
        err,
        "pnet-gns: certificates are not used (pnet pins the server's X-Wing key)",
    );
    false
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_SetCertificate(
    _s: Ptr,
    _cert: CPtr,
    _cb: i32,
    err: *mut c_char,
) -> bool {
    unsupported("SetCertificate");
    write_err(
        err,
        "pnet-gns: certificates are not used (pnet pins the server's X-Wing key)",
    );
    false
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_ResetIdentity(_s: Ptr, _id: CPtr) {}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_RunCallbacks(_s: Ptr) {
    guard!("RunCallbacks", (), {
        let _t = Timer::new(Api::RunCallbacks);
        if let Some(e) = eng("RunCallbacks") {
            e.note_host_poll();
            e.run_callbacks();
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_BeginAsyncRequestFakeIP(
    _s: Ptr,
    _n: i32,
) -> bool {
    unsupported("BeginAsyncRequestFakeIP");
    false
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_GetFakeIP(
    _s: Ptr,
    _idx: i32,
    info: *mut u8,
) {
    unsupported("GetFakeIP");
    if !info.is_null() {
        put_i32(std::slice::from_raw_parts_mut(info, 4), 0, FAIL);
    }
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_CreateListenSocketP2PFakeIP(
    _s: Ptr,
    _idx: i32,
    _n: i32,
    _opts: CPtr,
) -> u32 {
    unsupported("CreateListenSocketP2PFakeIP");
    0
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_GetRemoteFakeIPForConnection(
    _s: Ptr,
    _h: u32,
    _out: Ptr,
) -> i32 {
    unsupported("GetRemoteFakeIPForConnection");
    FAIL
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingSockets_CreateFakeUDPPort(
    _s: Ptr,
    _idx: i32,
) -> Ptr {
    unsupported("CreateFakeUDPPort");
    std::ptr::null_mut()
}

// ---------------------------------------------------------------------------------------- ISteamNetworkingUtils

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_AllocateMessage(
    _s: Ptr,
    cb: i32,
) -> *mut SteamNetworkingMessage {
    guard!("AllocateMessage", std::ptr::null_mut(), {
        if cb < 0 || cb as usize > MAX_MESSAGE_SEND {
            std::ptr::null_mut()
        } else {
            engine::alloc_message(cb as usize)
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_InitRelayNetworkAccess(_s: Ptr) {}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_GetRelayNetworkStatus(
    _s: Ptr,
    details: *mut u8,
) -> i32 {
    if !details.is_null() {
        let b = std::slice::from_raw_parts_mut(details, 17);
        put_i32(b, 0, AVAILABILITY_CANNOT_TRY);
        put_i32(b, 4, 0);
        put_i32(b, 8, AVAILABILITY_CANNOT_TRY);
        put_i32(b, 12, AVAILABILITY_CANNOT_TRY);
        b[16] = 0;
    }
    AVAILABILITY_CANNOT_TRY
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_GetLocalPingLocation(
    _s: Ptr,
    _out: Ptr,
) -> f32 {
    -1.0
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_EstimatePingTimeBetweenTwoLocations(
    _s: Ptr,
    _a: CPtr,
    _b: CPtr,
) -> i32 {
    -1
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_EstimatePingTimeFromLocalHost(
    _s: Ptr,
    _a: CPtr,
) -> i32 {
    -1
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_ConvertPingLocationToString(
    _s: Ptr,
    _loc: CPtr,
    buf: *mut c_char,
    cb: i32,
) {
    write_cstr(buf, cb.max(0) as usize, "");
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_ParsePingLocationString(
    _s: Ptr,
    _str: *const c_char,
    _out: Ptr,
) -> bool {
    false
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_CheckPingDataUpToDate(
    _s: Ptr,
    _age: f32,
) -> bool {
    true
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_GetPingToDataCenter(
    _s: Ptr,
    _pop: u32,
    _via: *mut u32,
) -> i32 {
    -1
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_GetDirectPingToPOP(
    _s: Ptr,
    _pop: u32,
) -> i32 {
    -1
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_GetPOPCount(_s: Ptr) -> i32 {
    0
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_GetPOPList(
    _s: Ptr,
    _list: *mut u32,
    _n: i32,
) -> i32 {
    0
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_GetLocalTimestamp(_s: Ptr) -> i64 {
    match engine::engine() {
        Some(e) => engine::now_us(&e),
        None => crate::log::start().elapsed().as_micros() as i64 + 1_000_000,
    }
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetDebugOutputFunction(
    _s: Ptr,
    level: i32,
    f: Option<DebugOutputFn>,
) {
    crate::init_logging();
    crate::log::set_debug_output(level, f);
    plog!(
        MSG,
        "SetDebugOutputFunction: the host receives pnet-gns lines up to detail level {level}{}",
        if f.is_none() { " (cleared)" } else { "" }
    );
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_GetIPv4FakeIPType(
    _s: Ptr,
    _ip: u32,
) -> i32 {
    1 // k_ESteamNetworkingFakeIPType_NotFake
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_IsFakeIPv4(_s: Ptr, _ip: u32) -> bool {
    false
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_GetRealIdentityForFakeIP(
    _s: Ptr,
    _addr: CPtr,
    _out: Ptr,
) -> i32 {
    FAIL
}

/// What SetConfigValue's `pArg` holds, converted to the type GNS declares for the value.
/// None: an unusable data type. Some(None): back to the inherited value.
unsafe fn read_arg(value: i32, dtype: i32, arg: CPtr) -> Option<Option<Val>> {
    if arg.is_null() {
        return Some(None);
    }
    let raw = match dtype {
        TYPE_INT32 => Val::I32(*(arg as *const i32)),
        TYPE_INT64 => Val::I64(*(arg as *const i64)),
        TYPE_FLOAT => Val::F32(*(arg as *const f32)),
        TYPE_PTR => Val::Ptr(*(arg as *const usize)),
        _ => return None,
    };
    Some(Some(match config::declared_type(value) {
        Some(TYPE_FLOAT) => Val::F32(raw.as_f32()),
        Some(TYPE_INT32) => Val::I32(raw.as_i64() as i32),
        Some(TYPE_INT64) => Val::I64(raw.as_i64()),
        Some(TYPE_PTR) => Val::Ptr(raw.as_i64() as usize),
        _ => raw,
    }))
}

fn set_config(value: i32, scope: i32, obj: isize, v: Option<Val>) -> bool {
    match scope {
        SCOPE_GLOBAL | SCOPE_SOCKETS => engine::set_global_config(value, v),
        SCOPE_LISTEN | SCOPE_CONNECTION => match eng("SetConfigValue") {
            Some(e) => e.set_config(value, scope, obj, v),
            None => false,
        },
        _ => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetConfigValue(
    _s: Ptr,
    value: i32,
    scope: i32,
    obj: isize,
    dtype: i32,
    arg: CPtr,
) -> bool {
    guard!("SetConfigValue", false, {
        crate::init_logging();
        if dtype == TYPE_STRING {
            plog!(
                MSG,
                "SetConfigValue: string value {value} = '{}' accepted and not used by pnet-gns",
                cstr(arg as *const c_char)
            );
            return true;
        }
        match read_arg(value, dtype, arg) {
            Some(v) => set_config(value, scope, obj, v),
            None => false,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetConfigValueStruct(
    s: Ptr,
    opt: *const SteamNetworkingConfigValue,
    scope: i32,
    obj: isize,
) -> bool {
    if opt.is_null() {
        return false;
    }
    let o = *opt;
    let val = o.val;
    SteamAPI_ISteamNetworkingUtils_SetConfigValue(
        s,
        o.value,
        scope,
        obj,
        o.data_type,
        &val as *const u64 as CPtr,
    )
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_GetConfigValue(
    _s: Ptr,
    value: i32,
    scope: i32,
    obj: isize,
    out_type: *mut i32,
    result: Ptr,
    cb: *mut usize,
) -> i32 {
    guard!("GetConfigValue", GETCFG_BAD_VALUE, {
        let (res, v) = match scope {
            SCOPE_GLOBAL | SCOPE_SOCKETS => engine::get_global_config(value),
            SCOPE_LISTEN | SCOPE_CONNECTION => match eng("GetConfigValue") {
                Some(e) => e.get_config(value, scope, obj),
                None => (GETCFG_BAD_SCOPE_OBJ, None),
            },
            _ => (GETCFG_BAD_SCOPE_OBJ, None),
        };
        let Some(v) = v else { return res };
        if res < 0 {
            return res;
        }
        let dtype = config::declared_type(value).unwrap_or(v.data_type());
        if !out_type.is_null() {
            *out_type = dtype;
        }
        let size = match dtype {
            TYPE_INT64 => 8,
            TYPE_PTR => std::mem::size_of::<usize>(),
            _ => 4,
        };
        if cb.is_null() {
            return GETCFG_BUFFER_TOO_SMALL;
        }
        if result.is_null() || *cb < size {
            *cb = size;
            return GETCFG_BUFFER_TOO_SMALL;
        }
        match dtype {
            TYPE_FLOAT => *(result as *mut f32) = v.as_f32(),
            TYPE_INT64 => *(result as *mut i64) = v.as_i64(),
            TYPE_PTR => *(result as *mut usize) = v.as_i64() as usize,
            _ => *(result as *mut i32) = v.as_i64() as i32,
        }
        *cb = size;
        res
    })
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_GetConfigValueInfo(
    _s: Ptr,
    value: i32,
    out_type: *mut i32,
    out_scope: *mut i32,
) -> *const c_char {
    let name: Option<&'static CStr> = match value {
        CFG_FAKE_LOSS_SEND => Some(c"FakePacketLoss_Send"),
        CFG_FAKE_LOSS_RECV => Some(c"FakePacketLoss_Recv"),
        CFG_FAKE_LAG_SEND => Some(c"FakePacketLag_Send"),
        CFG_FAKE_LAG_RECV => Some(c"FakePacketLag_Recv"),
        CFG_FAKE_REORDER_SEND => Some(c"FakePacketReorder_Send"),
        CFG_FAKE_REORDER_RECV => Some(c"FakePacketReorder_Recv"),
        CFG_FAKE_REORDER_TIME => Some(c"FakePacketReorder_Time"),
        CFG_SEND_BUFFER_SIZE => Some(c"SendBufferSize"),
        CFG_SEND_RATE_MIN => Some(c"SendRateMin"),
        CFG_SEND_RATE_MAX => Some(c"SendRateMax"),
        CFG_NAGLE_TIME => Some(c"NagleTime"),
        CFG_TIMEOUT_INITIAL => Some(c"TimeoutInitial"),
        CFG_TIMEOUT_CONNECTED => Some(c"TimeoutConnected"),
        CFG_FAKE_DUP_SEND => Some(c"FakePacketDup_Send"),
        CFG_FAKE_DUP_RECV => Some(c"FakePacketDup_Recv"),
        CFG_FAKE_DUP_TIME_MAX => Some(c"FakePacketDup_TimeMax"),
        CFG_MTU_PACKET_SIZE => Some(c"MTU_PacketSize"),
        CFG_FAKE_JITTER_SEND_AVG => Some(c"FakePacketJitter_Send_Avg"),
        CFG_FAKE_JITTER_SEND_MAX => Some(c"FakePacketJitter_Send_Max"),
        CFG_FAKE_JITTER_SEND_PCT => Some(c"FakePacketJitter_Send_Pct"),
        CFG_CALLBACK_CONNECTION_STATUS_CHANGED => Some(c"Callback_ConnectionStatusChanged"),
        _ => None,
    };
    let Some(name) = name else {
        return std::ptr::null();
    };
    if !out_type.is_null() {
        *out_type = config::declared_type(value).unwrap_or(TYPE_INT32);
    }
    if !out_scope.is_null() {
        *out_scope =
            if (2..=8).contains(&value) || (26..=28).contains(&value) || (53..=55).contains(&value)
            {
                SCOPE_GLOBAL
            } else {
                SCOPE_CONNECTION
            };
    }
    name.as_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_IterateGenericEditableConfigValues(
    _s: Ptr,
    _cur: i32,
    _dev: u8,
) -> i32 {
    0
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SteamNetworkingIPAddr_ToString(
    _s: Ptr,
    addr: *const SteamNetworkingIPAddr,
    buf: *mut c_char,
    cb: usize,
    with_port: u8,
) {
    SteamNetworkingIPAddr_ToString(addr, buf, cb, with_port)
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SteamNetworkingIPAddr_ParseString(
    _s: Ptr,
    addr: *mut SteamNetworkingIPAddr,
    text: *const c_char,
) -> bool {
    SteamNetworkingIPAddr_ParseString(addr, text)
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SteamNetworkingIPAddr_GetFakeIPType(
    _s: Ptr,
    _addr: CPtr,
) -> i32 {
    1
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SteamNetworkingIdentity_ToString(
    _s: Ptr,
    id: *const u8,
    buf: *mut c_char,
    cb: usize,
) {
    SteamNetworkingIdentity_ToString(id, buf, cb)
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SteamNetworkingIdentity_ParseString(
    _s: Ptr,
    id: *mut u8,
    text: *const c_char,
) -> bool {
    SteamNetworkingIdentity_ParseString(id, text)
}

// --- the flat API's inline helpers (SetGlobalConfigValue*, SetGlobalCallback_*, ...)

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValueInt32(
    s: Ptr,
    value: i32,
    v: i32,
) -> bool {
    SteamAPI_ISteamNetworkingUtils_SetConfigValue(
        s,
        value,
        SCOPE_GLOBAL,
        0,
        TYPE_INT32,
        &v as *const i32 as CPtr,
    )
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValueFloat(
    s: Ptr,
    value: i32,
    v: f32,
) -> bool {
    SteamAPI_ISteamNetworkingUtils_SetConfigValue(
        s,
        value,
        SCOPE_GLOBAL,
        0,
        TYPE_FLOAT,
        &v as *const f32 as CPtr,
    )
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValueString(
    s: Ptr,
    value: i32,
    v: *const c_char,
) -> bool {
    SteamAPI_ISteamNetworkingUtils_SetConfigValue(s, value, SCOPE_GLOBAL, 0, TYPE_STRING, v as CPtr)
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValuePtr(
    s: Ptr,
    value: i32,
    v: Ptr,
) -> bool {
    SteamAPI_ISteamNetworkingUtils_SetConfigValue(
        s,
        value,
        SCOPE_GLOBAL,
        0,
        TYPE_PTR,
        &v as *const Ptr as CPtr,
    )
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetConnectionConfigValueInt32(
    s: Ptr,
    h: u32,
    value: i32,
    v: i32,
) -> bool {
    SteamAPI_ISteamNetworkingUtils_SetConfigValue(
        s,
        value,
        SCOPE_CONNECTION,
        h as isize,
        TYPE_INT32,
        &v as *const i32 as CPtr,
    )
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetConnectionConfigValueFloat(
    s: Ptr,
    h: u32,
    value: i32,
    v: f32,
) -> bool {
    SteamAPI_ISteamNetworkingUtils_SetConfigValue(
        s,
        value,
        SCOPE_CONNECTION,
        h as isize,
        TYPE_FLOAT,
        &v as *const f32 as CPtr,
    )
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetConnectionConfigValueString(
    s: Ptr,
    h: u32,
    value: i32,
    v: *const c_char,
) -> bool {
    SteamAPI_ISteamNetworkingUtils_SetConfigValue(
        s,
        value,
        SCOPE_CONNECTION,
        h as isize,
        TYPE_STRING,
        v as CPtr,
    )
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetGlobalCallback_SteamNetConnectionStatusChanged(
    s: Ptr,
    f: Ptr,
) -> bool {
    SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValuePtr(
        s,
        CFG_CALLBACK_CONNECTION_STATUS_CHANGED,
        f,
    )
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetGlobalCallback_SteamNetAuthenticationStatusChanged(
    s: Ptr,
    f: Ptr,
) -> bool {
    SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValuePtr(s, 202, f)
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetGlobalCallback_SteamRelayNetworkStatusChanged(
    s: Ptr,
    f: Ptr,
) -> bool {
    SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValuePtr(s, 203, f)
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetGlobalCallback_FakeIPResult(
    s: Ptr,
    f: Ptr,
) -> bool {
    SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValuePtr(s, 207, f)
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetGlobalCallback_MessagesSessionRequest(
    s: Ptr,
    f: Ptr,
) -> bool {
    SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValuePtr(s, 204, f)
}

#[no_mangle]
pub unsafe extern "C" fn SteamAPI_ISteamNetworkingUtils_SetGlobalCallback_MessagesSessionFailed(
    s: Ptr,
    f: Ptr,
) -> bool {
    SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValuePtr(s, 205, f)
}

// --- the standalone library's free functions behind SteamNetworkingIPAddr / Identity's inline methods

#[no_mangle]
pub unsafe extern "C" fn SteamNetworkingIPAddr_ToString(
    addr: *const SteamNetworkingIPAddr,
    buf: *mut c_char,
    cb: usize,
    with_port: u8,
) {
    if addr.is_null() {
        write_cstr(buf, cb, "");
        return;
    }
    write_cstr(buf, cb, &format_ipaddr(&*addr, with_port != 0));
}

#[no_mangle]
pub unsafe extern "C" fn SteamNetworkingIPAddr_ParseString(
    addr: *mut SteamNetworkingIPAddr,
    text: *const c_char,
) -> bool {
    if addr.is_null() {
        return false;
    }
    match parse_ipaddr(&cstr(text)) {
        Some(a) => {
            *addr = socket_to_ipaddr(&a);
            true
        }
        None => {
            *addr = SteamNetworkingIPAddr {
                ipv6: [0; 16],
                port: 0,
            };
            false
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn SteamNetworkingIPAddr_GetFakeIPType(_addr: CPtr) -> i32 {
    1
}

#[no_mangle]
pub unsafe extern "C" fn SteamNetworkingIdentity_ToString(
    id: *const u8,
    buf: *mut c_char,
    cb: usize,
) {
    if id.is_null() {
        write_cstr(buf, cb, "invalid");
        return;
    }
    let ty = i32::from_le_bytes([*id, *id.add(1), *id.add(2), *id.add(3)]);
    let text = if ty == IDENTITY_TYPE_IP_ADDRESS {
        let a = std::ptr::read_unaligned(id.add(8) as *const SteamNetworkingIPAddr);
        format!("ip:{}", format_ipaddr(&a, true))
    } else if ty == 0 {
        "invalid".to_string()
    } else {
        format!("type{ty}")
    };
    write_cstr(buf, cb, &text);
}

#[no_mangle]
pub unsafe extern "C" fn SteamNetworkingIdentity_ParseString(
    id: *mut u8,
    text: *const c_char,
) -> bool {
    if id.is_null() {
        return false;
    }
    std::ptr::write_bytes(id, 0, IDENTITY_SIZE);
    let t = cstr(text);
    let Some(rest) = t.strip_prefix("ip:") else {
        return false;
    };
    let Some(a) = parse_ipaddr(rest) else {
        return false;
    };
    let b = std::slice::from_raw_parts_mut(id, IDENTITY_SIZE);
    put_i32(b, 0, IDENTITY_TYPE_IP_ADDRESS);
    put_i32(b, 4, 18);
    b[8..26].copy_from_slice(&ipaddr_bytes(&a));
    true
}

// ---------------------------------------------------------------------------------------- the C++ interfaces

/// A C++ object with a vtable and nothing else.
#[repr(C)]
pub struct Iface {
    vtbl: *const CPtr,
}
unsafe impl Sync for Iface {}

#[repr(C)]
struct VTable<const N: usize>([CPtr; N]);
unsafe impl<const N: usize> Sync for VTable<N> {}

static SOCKETS_VT: VTable<47> = VTable([
    SteamAPI_ISteamNetworkingSockets_CreateListenSocketIP as CPtr, // 0
    SteamAPI_ISteamNetworkingSockets_ConnectByIPAddress as CPtr,
    SteamAPI_ISteamNetworkingSockets_CreateListenSocketP2P as CPtr,
    SteamAPI_ISteamNetworkingSockets_ConnectP2P as CPtr,
    SteamAPI_ISteamNetworkingSockets_AcceptConnection as CPtr,
    SteamAPI_ISteamNetworkingSockets_CloseConnection as CPtr, // 5
    SteamAPI_ISteamNetworkingSockets_CloseListenSocket as CPtr,
    SteamAPI_ISteamNetworkingSockets_SetConnectionUserData as CPtr,
    SteamAPI_ISteamNetworkingSockets_GetConnectionUserData as CPtr,
    SteamAPI_ISteamNetworkingSockets_SetConnectionName as CPtr,
    SteamAPI_ISteamNetworkingSockets_GetConnectionName as CPtr, // 10
    SteamAPI_ISteamNetworkingSockets_SendMessageToConnection as CPtr,
    SteamAPI_ISteamNetworkingSockets_SendMessages as CPtr,
    SteamAPI_ISteamNetworkingSockets_FlushMessagesOnConnection as CPtr,
    SteamAPI_ISteamNetworkingSockets_ReceiveMessagesOnConnection as CPtr,
    SteamAPI_ISteamNetworkingSockets_GetConnectionInfo as CPtr, // 15
    SteamAPI_ISteamNetworkingSockets_GetConnectionRealTimeStatus as CPtr,
    SteamAPI_ISteamNetworkingSockets_GetDetailedConnectionStatus as CPtr,
    SteamAPI_ISteamNetworkingSockets_GetListenSocketAddress as CPtr,
    SteamAPI_ISteamNetworkingSockets_CreateSocketPair as CPtr,
    SteamAPI_ISteamNetworkingSockets_ConfigureConnectionLanes as CPtr, // 20
    SteamAPI_ISteamNetworkingSockets_GetIdentity as CPtr,
    SteamAPI_ISteamNetworkingSockets_InitAuthentication as CPtr,
    SteamAPI_ISteamNetworkingSockets_GetAuthenticationStatus as CPtr,
    SteamAPI_ISteamNetworkingSockets_CreatePollGroup as CPtr,
    SteamAPI_ISteamNetworkingSockets_DestroyPollGroup as CPtr, // 25
    SteamAPI_ISteamNetworkingSockets_SetConnectionPollGroup as CPtr,
    SteamAPI_ISteamNetworkingSockets_ReceiveMessagesOnPollGroup as CPtr,
    SteamAPI_ISteamNetworkingSockets_ReceivedRelayAuthTicket as CPtr,
    SteamAPI_ISteamNetworkingSockets_FindRelayAuthTicketForServer as CPtr,
    SteamAPI_ISteamNetworkingSockets_ConnectToHostedDedicatedServer as CPtr, // 30
    SteamAPI_ISteamNetworkingSockets_GetHostedDedicatedServerPort as CPtr,
    SteamAPI_ISteamNetworkingSockets_GetHostedDedicatedServerPOPID as CPtr,
    SteamAPI_ISteamNetworkingSockets_GetHostedDedicatedServerAddress as CPtr,
    SteamAPI_ISteamNetworkingSockets_CreateHostedDedicatedServerListenSocket as CPtr,
    SteamAPI_ISteamNetworkingSockets_GetGameCoordinatorServerLogin as CPtr, // 35
    SteamAPI_ISteamNetworkingSockets_ConnectP2PCustomSignaling as CPtr,
    SteamAPI_ISteamNetworkingSockets_ReceivedP2PCustomSignal as CPtr,
    SteamAPI_ISteamNetworkingSockets_GetCertificateRequest as CPtr,
    SteamAPI_ISteamNetworkingSockets_SetCertificate as CPtr,
    SteamAPI_ISteamNetworkingSockets_ResetIdentity as CPtr, // 40
    SteamAPI_ISteamNetworkingSockets_RunCallbacks as CPtr,
    SteamAPI_ISteamNetworkingSockets_BeginAsyncRequestFakeIP as CPtr,
    SteamAPI_ISteamNetworkingSockets_GetFakeIP as CPtr,
    SteamAPI_ISteamNetworkingSockets_CreateListenSocketP2PFakeIP as CPtr,
    SteamAPI_ISteamNetworkingSockets_GetRemoteFakeIPForConnection as CPtr, // 45
    SteamAPI_ISteamNetworkingSockets_CreateFakeUDPPort as CPtr,
]);

static UTILS_VT: VTable<25> = VTable([
    SteamAPI_ISteamNetworkingUtils_AllocateMessage as CPtr, // 0
    SteamAPI_ISteamNetworkingUtils_GetRelayNetworkStatus as CPtr,
    SteamAPI_ISteamNetworkingUtils_GetLocalPingLocation as CPtr,
    SteamAPI_ISteamNetworkingUtils_EstimatePingTimeBetweenTwoLocations as CPtr,
    SteamAPI_ISteamNetworkingUtils_EstimatePingTimeFromLocalHost as CPtr,
    SteamAPI_ISteamNetworkingUtils_ConvertPingLocationToString as CPtr, // 5
    SteamAPI_ISteamNetworkingUtils_ParsePingLocationString as CPtr,
    SteamAPI_ISteamNetworkingUtils_CheckPingDataUpToDate as CPtr,
    SteamAPI_ISteamNetworkingUtils_GetPingToDataCenter as CPtr,
    SteamAPI_ISteamNetworkingUtils_GetDirectPingToPOP as CPtr,
    SteamAPI_ISteamNetworkingUtils_GetPOPCount as CPtr, // 10
    SteamAPI_ISteamNetworkingUtils_GetPOPList as CPtr,
    SteamAPI_ISteamNetworkingUtils_GetLocalTimestamp as CPtr,
    SteamAPI_ISteamNetworkingUtils_SetDebugOutputFunction as CPtr,
    SteamAPI_ISteamNetworkingUtils_GetIPv4FakeIPType as CPtr,
    SteamAPI_ISteamNetworkingUtils_GetRealIdentityForFakeIP as CPtr, // 15
    SteamAPI_ISteamNetworkingUtils_SetConfigValue as CPtr,
    SteamAPI_ISteamNetworkingUtils_GetConfigValue as CPtr,
    SteamAPI_ISteamNetworkingUtils_GetConfigValueInfo as CPtr,
    SteamAPI_ISteamNetworkingUtils_IterateGenericEditableConfigValues as CPtr,
    SteamAPI_ISteamNetworkingUtils_SteamNetworkingIPAddr_ToString as CPtr, // 20
    SteamAPI_ISteamNetworkingUtils_SteamNetworkingIPAddr_ParseString as CPtr,
    SteamAPI_ISteamNetworkingUtils_SteamNetworkingIPAddr_GetFakeIPType as CPtr,
    SteamAPI_ISteamNetworkingUtils_SteamNetworkingIdentity_ToString as CPtr,
    SteamAPI_ISteamNetworkingUtils_SteamNetworkingIdentity_ParseString as CPtr,
]);

pub static SOCKETS: Iface = Iface {
    vtbl: &SOCKETS_VT.0 as *const [CPtr; 47] as *const CPtr,
};
pub static UTILS: Iface = Iface {
    vtbl: &UTILS_VT.0 as *const [CPtr; 25] as *const CPtr,
};

/// For the log at load time: where the interfaces live.
pub fn describe_interfaces() -> String {
    format!(
        "ISteamNetworkingSockets012 at {:p} (47 methods), ISteamNetworkingUtils004 at {:p} (25 methods)",
        &SOCKETS as *const Iface, &UTILS as *const Iface
    )
}

#[allow(dead_code)]
fn _levels_used() -> [i32; 2] {
    [IMPORTANT, MSG]
}
