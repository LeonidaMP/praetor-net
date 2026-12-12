//! pnet-gns-bench: what one GameNetworkingSockets call costs the host's thread.
//!
//!   pnet-gns-bench <libGameNetworkingSockets.so | GameNetworkingSockets.dll> [connections] [calls]
//!
//! Loads the library given (pnet-gns of any version, or Valve's GNS), connects `connections`
//! clients to a listen socket in the same process over UDP loopback, then times, on one thread:
//! AllocateMessage + SendMessages of one 100-byte unreliable message (as Open77's server sends),
//! GetConnectionRealTimeStatus with three lanes, and a receive + Release round. The numbers are
//! per call, from the host's side; the library's own threads are not counted here.
#![allow(non_snake_case)]

use std::ffi::{c_char, c_void, CString};
use std::time::{Duration, Instant};

type Ptr = *mut c_void;

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IpAddr {
    ipv6: [u8; 16],
    port: u16,
}

#[repr(C)]
struct Msg {
    data: *mut c_void,
    size: i32,
    conn: u32,
    identity: [u8; 136],
    conn_user_data: i64,
    usec_time_received: i64,
    message_number: i64,
    free_data: Option<unsafe extern "C" fn(*mut Msg)>,
    release: Option<unsafe extern "C" fn(*mut Msg)>,
    channel: i32,
    flags: i32,
    user_data: i64,
    lane: u16,
    pad: u16,
}

struct Lib {
    h: *mut c_void,
}

impl Lib {
    unsafe fn sym<T: Copy>(&self, name: &str) -> T {
        let c = CString::new(name).unwrap();
        let p = libc_dlsym(self.h, c.as_ptr());
        if p.is_null() {
            panic!("{name} not found");
        }
        std::mem::transmute_copy(&p)
    }
}

#[cfg(unix)]
unsafe fn libc_dlopen(path: &str) -> *mut c_void {
    let c = CString::new(path).unwrap();
    libc::dlopen(c.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL)
}
#[cfg(unix)]
unsafe fn libc_dlsym(h: *mut c_void, name: *const c_char) -> *mut c_void {
    libc::dlsym(h, name)
}
#[cfg(windows)]
unsafe fn libc_dlopen(path: &str) -> *mut c_void {
    use std::os::windows::ffi::OsStrExt;
    let w: Vec<u16> = std::ffi::OsStr::new(path)
        .encode_wide()
        .chain(Some(0))
        .collect();
    windows_sys::Win32::System::LibraryLoader::LoadLibraryW(w.as_ptr()) as *mut c_void
}
#[cfg(windows)]
unsafe fn libc_dlsym(h: *mut c_void, name: *const c_char) -> *mut c_void {
    match windows_sys::Win32::System::LibraryLoader::GetProcAddress(h as _, name as *const u8) {
        Some(f) => f as *mut c_void,
        None => std::ptr::null_mut(),
    }
}

static mut EVENTS: Vec<(u32, i32, u32)> = Vec::new();

// SteamNetConnectionStatusChangedCallback_t: the handle, then SteamNetConnectionInfo_t (8 bytes
// in on Windows, 4 elsewhere: GNS packs to 4 there), whose listen socket is at 144, state at 176.
unsafe extern "C" fn on_status(cb: *mut c_void) {
    let b = std::slice::from_raw_parts(cb as *const u8, 704);
    let rd = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    let handle = rd(0);
    let info = if cfg!(windows) { 8 } else { 4 };
    let listen = rd(info + 144);
    let state = rd(info + 176) as i32;
    #[allow(static_mut_refs)]
    EVENTS.push((handle, state, listen));
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(path) = args.get(1) else {
        eprintln!("usage: pnet-gns-bench <library> [connections] [calls]");
        std::process::exit(2);
    };
    let nconn: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(64);
    let calls: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(400_000);
    unsafe { run(path, nconn, calls) }
}

unsafe fn run(path: &str, nconn: usize, calls: usize) {
    let h = libc_dlopen(path);
    if h.is_null() {
        eprintln!("cannot load {path}");
        std::process::exit(1);
    }
    let lib = Lib { h };
    let init: unsafe extern "C" fn(*const c_void, *mut c_char) -> bool =
        lib.sym("GameNetworkingSockets_Init");
    let kill: unsafe extern "C" fn() = lib.sym("GameNetworkingSockets_Kill");
    let sockets: unsafe extern "C" fn() -> Ptr = lib.sym("SteamAPI_SteamNetworkingSockets_v009");
    let utils: unsafe extern "C" fn() -> Ptr = lib.sym("SteamAPI_SteamNetworkingUtils_v003");
    let set_cb: unsafe extern "C" fn(Ptr, Ptr) -> bool =
        lib.sym("SteamAPI_ISteamNetworkingUtils_SetGlobalCallback_SteamNetConnectionStatusChanged");
    let set_i32: unsafe extern "C" fn(Ptr, i32, i32) -> bool =
        lib.sym("SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValueInt32");
    let listen_ip: unsafe extern "C" fn(Ptr, *const IpAddr, i32, *const c_void) -> u32 =
        lib.sym("SteamAPI_ISteamNetworkingSockets_CreateListenSocketIP");
    let listen_addr: unsafe extern "C" fn(Ptr, u32, *mut IpAddr) -> bool =
        lib.sym("SteamAPI_ISteamNetworkingSockets_GetListenSocketAddress");
    let connect: unsafe extern "C" fn(Ptr, *const IpAddr, i32, *const c_void) -> u32 =
        lib.sym("SteamAPI_ISteamNetworkingSockets_ConnectByIPAddress");
    let accept: unsafe extern "C" fn(Ptr, u32) -> i32 =
        lib.sym("SteamAPI_ISteamNetworkingSockets_AcceptConnection");
    let run_cb: unsafe extern "C" fn(Ptr) =
        lib.sym("SteamAPI_ISteamNetworkingSockets_RunCallbacks");
    let lanes: unsafe extern "C" fn(Ptr, u32, i32, *const i32, *const u16) -> i32 =
        lib.sym("SteamAPI_ISteamNetworkingSockets_ConfigureConnectionLanes");
    let alloc: unsafe extern "C" fn(Ptr, i32) -> *mut Msg =
        lib.sym("SteamAPI_ISteamNetworkingUtils_AllocateMessage");
    let send_msgs: unsafe extern "C" fn(Ptr, i32, *mut *mut Msg, *mut i64) =
        lib.sym("SteamAPI_ISteamNetworkingSockets_SendMessages");
    let status: unsafe extern "C" fn(Ptr, u32, *mut u8, i32, *mut u8) -> i32 =
        lib.sym("SteamAPI_ISteamNetworkingSockets_GetConnectionRealTimeStatus");
    let recv_conn: unsafe extern "C" fn(Ptr, u32, *mut *mut Msg, i32) -> i32 =
        lib.sym("SteamAPI_ISteamNetworkingSockets_ReceiveMessagesOnConnection");
    let release: unsafe extern "C" fn(*mut Msg) =
        lib.sym("SteamAPI_SteamNetworkingMessage_t_Release");
    let close: unsafe extern "C" fn(Ptr, u32, i32, *const c_char, bool) -> bool =
        lib.sym("SteamAPI_ISteamNetworkingSockets_CloseConnection");

    let mut err = [0i8; 1024];
    if !init(std::ptr::null(), err.as_mut_ptr()) {
        eprintln!("Init failed");
        std::process::exit(1);
    }
    let s = sockets();
    let u = utils();
    set_cb(u, on_status as Ptr);
    // Open77's server: 8 MB/s per connection would never pace this test
    set_i32(u, 10, 8 * 1024 * 1024); // SendRateMin
    set_i32(u, 11, 8 * 1024 * 1024); // SendRateMax
    set_i32(u, 23, 1); // IP_AllowWithoutAuth (Valve's GNS wants it for plain IP connections)
    let mut a = IpAddr {
        ipv6: [0; 16],
        port: 0,
    };
    a.ipv6[10] = 0xff;
    a.ipv6[11] = 0xff;
    a.ipv6[12] = 127;
    a.ipv6[15] = 1;
    let l = listen_ip(s, &a, 0, std::ptr::null());
    let mut bound = a;
    listen_addr(s, l, &mut bound);
    let mut target = a;
    target.port = bound.port;
    let mut clients = Vec::new();
    for _ in 0..nconn {
        clients.push(connect(s, &target, 0, std::ptr::null()));
    }
    let prio = [0i32, 1, 1];
    let weights = [1u16, 8, 1];
    let mut server: Vec<u32> = Vec::new();
    let mut up = 0usize;
    let deadline = Instant::now() + Duration::from_secs(30);
    while (server.len() < nconn || up < nconn) && Instant::now() < deadline {
        run_cb(s);
        #[allow(static_mut_refs)]
        let evs: Vec<_> = EVENTS.drain(..).collect();
        for (h, state, listen) in evs {
            if listen != 0 {
                if state == 1 {
                    accept(s, h);
                } else if state == 3 {
                    lanes(s, h, 3, prio.as_ptr(), weights.as_ptr());
                    server.push(h);
                }
            } else if state == 3 {
                up += 1;
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    if server.len() < nconn {
        eprintln!("only {} of {nconn} connected", server.len());
        std::process::exit(1);
    }
    let payload = [0x5au8; 100];
    let drain = vec![std::ptr::null_mut::<Msg>(); 256];
    let drain_clients = |budget: usize| {
        let mut n = 0;
        for &c in &clients {
            loop {
                let k = recv_conn(s, c, drain.as_ptr() as *mut *mut Msg, 256);
                if k <= 0 {
                    break;
                }
                for &m in &drain[..k as usize] {
                    release(m);
                }
                n += k as usize;
                if n > budget {
                    return n;
                }
            }
        }
        n
    };
    // warm-up
    for i in 0..20_000 {
        let m = alloc(u, payload.len() as i32);
        std::ptr::copy_nonoverlapping(payload.as_ptr(), (*m).data as *mut u8, payload.len());
        (*m).conn = server[i % nconn];
        (*m).flags = 0;
        (*m).lane = 1;
        let mut arr = [m];
        let mut out = 0i64;
        send_msgs(s, 1, arr.as_mut_ptr(), &mut out);
    }
    std::thread::sleep(Duration::from_millis(200));
    drain_clients(usize::MAX);
    // 1) AllocateMessage + SendMessages(1): in rounds of 64 messages a connection, draining between
    let mut send_ns = 0u128;
    let mut sent = 0usize;
    while sent < calls {
        let round = (nconn * 16).min(calls - sent);
        let t = Instant::now();
        for i in 0..round {
            let m = alloc(u, payload.len() as i32);
            std::ptr::copy_nonoverlapping(payload.as_ptr(), (*m).data as *mut u8, payload.len());
            (*m).conn = server[i % nconn];
            (*m).flags = 0;
            (*m).lane = 1;
            let mut arr = [m];
            let mut out = 0i64;
            send_msgs(s, 1, arr.as_mut_ptr(), &mut out);
        }
        send_ns += t.elapsed().as_nanos();
        sent += round;
        std::thread::sleep(Duration::from_millis(2));
        drain_clients(usize::MAX);
    }
    // 2) GetConnectionRealTimeStatus with three lanes
    let mut st = [0u8; 256];
    let mut ls = [0u8; 64 * 3];
    let t = Instant::now();
    for i in 0..calls {
        status(s, server[i % nconn], st.as_mut_ptr(), 3, ls.as_mut_ptr());
    }
    let status_ns = t.elapsed().as_nanos();
    // 3) receive + Release, per message: the clients send, the server side... (client side here)
    let mut recv_ns = 0u128;
    let mut received = 0usize;
    while received < calls / 4 {
        for i in 0..nconn * 16 {
            let m = alloc(u, payload.len() as i32);
            std::ptr::copy_nonoverlapping(payload.as_ptr(), (*m).data as *mut u8, payload.len());
            (*m).conn = server[i % nconn];
            (*m).flags = 0;
            (*m).lane = 1;
            let mut arr = [m];
            let mut out = 0i64;
            send_msgs(s, 1, arr.as_mut_ptr(), &mut out);
        }
        std::thread::sleep(Duration::from_millis(20));
        let t = Instant::now();
        received += drain_clients(usize::MAX);
        recv_ns += t.elapsed().as_nanos();
    }
    for &c in &clients {
        close(s, c, 0, std::ptr::null(), false);
    }
    kill();
    println!(
        "{path}: {nconn} connections; send (AllocateMessage + SendMessages of one 100 B message) {:.0} ns; real-time status (3 lanes) {:.0} ns; receive + Release {:.0} ns a message",
        send_ns as f64 / sent as f64,
        status_ns as f64 / calls as f64,
        recv_ns as f64 / received.max(1) as f64
    );
}
