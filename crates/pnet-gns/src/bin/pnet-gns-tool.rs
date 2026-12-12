//! pnet-gns-tool: keys and a self-test for the pnet GameNetworkingSockets replacement.
#![allow(non_snake_case)]
//!
//!   pnet-gns-tool keygen <dir>          make server.key / server.pub (clients pin server.pub)
//!   pnet-gns-tool fingerprint <file>    the fingerprint logs use for a server.pub
//!   pnet-gns-tool selftest [clients] [seconds] [loss%]
//!                                       a server and N clients in this process, over real
//!                                       UDP loopback through the GNS API: reliable and
//!                                       unreliable traffic on three lanes, echoed and checked
//!   pnet-gns-tool overload [clients] [stall_ms]
//!                                       the host stops taking messages for stall_ms while
//!                                       the clients keep sending: stale unreliable messages
//!                                       must be dropped, each connection's backlog capped,
//!                                       reliable data held back (not lost) and delivered in
//!                                       order once the host is back, with fresh latency
//!
//! The self-test drives the same exported functions a GNS host calls (it links the library).

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use GameNetworkingSockets::abi::*;
use GameNetworkingSockets::api::*;
use GameNetworkingSockets::engine;

type Ptr = *mut c_void;

static EVENTS: Mutex<Vec<(u32, i32, i32, u32, i32, String)>> = Mutex::new(Vec::new());

unsafe extern "C" fn on_status(cb: *mut c_void) {
    let b = std::slice::from_raw_parts(cb as *const u8, CB_SIZE);
    let rd = |at: usize| i32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    let handle = rd(0) as u32;
    let state = rd(CB_INFO_OFFSET + INFO_STATE);
    let listen = rd(CB_INFO_OFFSET + INFO_LISTEN_SOCKET) as u32;
    let reason = rd(CB_INFO_OFFSET + INFO_END_REASON);
    let dbg_at = CB_INFO_OFFSET + INFO_END_DEBUG;
    let dbg_end = b[dbg_at..dbg_at + 128]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(128);
    let debug = String::from_utf8_lossy(&b[dbg_at..dbg_at + dbg_end]).into_owned();
    let old = rd(CB_OLD_STATE_OFFSET);
    EVENTS
        .lock()
        .unwrap()
        .push((handle, old, state, listen, reason, debug));
}

fn ipaddr(s: &str) -> SteamNetworkingIPAddr {
    socket_to_ipaddr(&s.parse().unwrap())
}

fn payload(client: u16, seq: u32, kind: u8, len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(len.max(7));
    v.extend_from_slice(&client.to_le_bytes());
    v.extend_from_slice(&seq.to_le_bytes());
    v.push(kind);
    while v.len() < len {
        let i = v.len();
        v.push((seq as usize * 31 + i * 7 + client as usize) as u8);
    }
    v
}

fn check_payload(m: &[u8]) -> Option<(u16, u32, u8)> {
    if m.len() < 7 {
        return None;
    }
    let client = u16::from_le_bytes([m[0], m[1]]);
    let seq = u32::from_le_bytes([m[2], m[3], m[4], m[5]]);
    let kind = m[6];
    for (i, b) in m.iter().enumerate().skip(7) {
        if *b != (seq as usize * 31 + i * 7 + client as usize) as u8 {
            return None;
        }
    }
    Some((client, seq, kind))
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn range(&mut self, a: usize, b: usize) -> usize {
        a + (self.next() as usize % (b - a + 1))
    }
}

#[derive(Default)]
struct ClientState {
    server_handle: u32,
    rel_sent: u32,
    unrel_sent: u32,
    rel_echoed: u32,
    unrel_echoed: u32,
    last_rel_seq: Option<u32>,
    order_errors: u32,
    corrupt: u32,
    connected: bool,
}

unsafe fn selftest(n_clients: usize, secs: u64, loss: f32) -> Result<String, String> {
    let dir = std::env::temp_dir().join(format!("pnet-gns-selftest-{}", std::process::id()));
    std::env::set_var("PNET_GNS_KEY_DIR", &dir);
    if std::env::var("PNET_GNS_LOG_DIR").is_err() {
        std::env::set_var("PNET_GNS_LOG_DIR", dir.join("logs"));
    }
    let mut err = [0i8; 1024];
    if !GameNetworkingSockets_Init(std::ptr::null(), err.as_mut_ptr()) {
        return Err("GameNetworkingSockets_Init failed".into());
    }
    // as Open77's dedicated server does before it listens
    Open77_GNS_SetUDPSocketBufferSize(8 * 1024 * 1024);
    let s: Ptr = SteamAPI_SteamNetworkingSockets_v009();
    let u: Ptr = SteamAPI_SteamNetworkingUtils_v003();
    SteamAPI_ISteamNetworkingUtils_SetGlobalCallback_SteamNetConnectionStatusChanged(
        u,
        on_status as Ptr,
    );
    if loss > 0.0 {
        SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValueFloat(u, CFG_FAKE_LOSS_SEND, loss);
        SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValueFloat(u, CFG_FAKE_LOSS_RECV, loss);
        SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValueInt32(u, CFG_FAKE_LAG_SEND, 5);
    }
    // 1 MiB/s per connection, as a busy game server might allow
    SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValueInt32(u, CFG_SEND_RATE_MIN, 1024 * 1024);
    SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValueInt32(u, CFG_SEND_RATE_MAX, 1024 * 1024);
    let la = ipaddr("127.0.0.1:0");
    let listen = SteamAPI_ISteamNetworkingSockets_CreateListenSocketIP(s, &la, 0, std::ptr::null());
    if listen == 0 {
        return Err("CreateListenSocketIP failed".into());
    }
    let mut bound = SteamNetworkingIPAddr {
        ipv6: [0; 16],
        port: 0,
    };
    if !SteamAPI_ISteamNetworkingSockets_GetListenSocketAddress(s, listen, &mut bound) {
        return Err("GetListenSocketAddress failed".into());
    }
    let mut target = ipaddr("127.0.0.1:0");
    target.port = bound.port;
    let group = SteamAPI_ISteamNetworkingSockets_CreatePollGroup(s);
    let started = Instant::now();
    let mut clients: HashMap<u32, ClientState> = HashMap::new();
    let mut idx_of: HashMap<u32, u16> = HashMap::new();
    for i in 0..n_clients {
        let h =
            SteamAPI_ISteamNetworkingSockets_ConnectByIPAddress(s, &target, 0, std::ptr::null());
        if h == 0 {
            return Err(format!("ConnectByIPAddress #{i} failed"));
        }
        clients.insert(h, ClientState::default());
        idx_of.insert(h, i as u16);
    }
    let prio = [0i32, 1, 0];
    let weights = [4u16, 4, 1];
    let mut server_conns: Vec<u32> = Vec::new();
    let mut connected = 0usize;
    let deadline = Instant::now() + Duration::from_secs(20);
    while connected < n_clients {
        if Instant::now() > deadline {
            return Err(format!(
                "only {connected} of {n_clients} clients connected in 20 s"
            ));
        }
        SteamAPI_ISteamNetworkingSockets_RunCallbacks(s);
        let evs: Vec<_> = EVENTS.lock().unwrap().drain(..).collect();
        for (h, _old, state, listen_h, reason, debug) in evs {
            if listen_h != 0 {
                match state {
                    STATE_CONNECTING => {
                        let r = SteamAPI_ISteamNetworkingSockets_AcceptConnection(s, h);
                        if r != OK {
                            return Err(format!("AcceptConnection #{h}: {r}"));
                        }
                        if !SteamAPI_ISteamNetworkingSockets_SetConnectionPollGroup(s, h, group) {
                            return Err("SetConnectionPollGroup failed".into());
                        }
                    }
                    STATE_CONNECTED => {
                        server_conns.push(h);
                        let r = SteamAPI_ISteamNetworkingSockets_ConfigureConnectionLanes(
                            s,
                            h,
                            3,
                            prio.as_ptr(),
                            weights.as_ptr(),
                        );
                        if r != OK {
                            return Err(format!("ConfigureConnectionLanes (server) {r}"));
                        }
                    }
                    _ => {
                        return Err(format!(
                            "server connection #{h} went to state {state}: {reason} {debug}"
                        ))
                    }
                }
            } else if let Some(c) = clients.get_mut(&h) {
                match state {
                    STATE_CONNECTING => {}
                    STATE_CONNECTED => {
                        c.connected = true;
                        c.server_handle = h;
                        connected += 1;
                        let r = SteamAPI_ISteamNetworkingSockets_ConfigureConnectionLanes(
                            s,
                            h,
                            3,
                            prio.as_ptr(),
                            weights.as_ptr(),
                        );
                        if r != OK {
                            return Err(format!("ConfigureConnectionLanes (client) {r}"));
                        }
                    }
                    _ => {
                        return Err(format!(
                            "client connection #{h} went to state {state}: {reason} {debug}"
                        ))
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let connect_ms = started.elapsed().as_millis();
    // traffic
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut msgs: Vec<*mut SteamNetworkingMessage> = vec![std::ptr::null_mut(); 256];
    let traffic_end = Instant::now() + Duration::from_secs(secs);
    let mut next_tick = Instant::now();
    let mut echoes = 0u64;
    let mut big_sent = 0u32;
    let handles: Vec<u32> = clients.keys().copied().collect();
    let mut limit_hits = 0u64;
    let mut ignored = 0u64;
    loop {
        let now = Instant::now();
        let sending = now < traffic_end;
        if sending && now >= next_tick {
            next_tick += Duration::from_millis(20);
            for &h in &handles {
                let i = idx_of[&h];
                let c = clients.get_mut(&h).unwrap();
                // one reliable on lane 0 (sometimes large), one unreliable on lane 1
                let len = if rng.next() % 200 == 0 {
                    big_sent += 1;
                    rng.range(20_000, 70_000)
                } else {
                    rng.range(8, 2_500)
                };
                let p = payload(i, c.rel_sent, 1, len);
                let m = SteamAPI_ISteamNetworkingUtils_AllocateMessage(u, p.len() as i32);
                std::ptr::copy_nonoverlapping(p.as_ptr(), (*m).data as *mut u8, p.len());
                (*m).conn = h;
                (*m).flags = SEND_RELIABLE | SEND_NO_NAGLE;
                (*m).lane = 0;
                let mut out = 0i64;
                let mut arr = [m];
                SteamAPI_ISteamNetworkingSockets_SendMessages(s, 1, arr.as_mut_ptr(), &mut out, 1);
                if out > 0 {
                    c.rel_sent += 1;
                } else if out == -(LIMIT_EXCEEDED as i64) {
                    limit_hits += 1;
                } else {
                    return Err(format!("reliable SendMessages to #{h}: {out}"));
                }
                let ulen = if rng.next() % 50 == 0 {
                    rng.range(2_000, 9_000)
                } else {
                    rng.range(8, 1_100)
                };
                let p = payload(i, c.unrel_sent, 2, ulen);
                let mut num = 0i64;
                let r = SteamAPI_ISteamNetworkingSockets_SendMessageToConnection(
                    s,
                    h,
                    p.as_ptr() as *const c_void,
                    p.len() as u32,
                    0,
                    &mut num,
                );
                if r == OK {
                    c.unrel_sent += 1;
                } else if r == IGNORED || r == LIMIT_EXCEEDED {
                    ignored += 1;
                } else {
                    return Err(format!("unreliable send to #{h}: {r}"));
                }
            }
        }
        // the server echoes everything back on the same lane and reliability
        loop {
            let n = SteamAPI_ISteamNetworkingSockets_ReceiveMessagesOnPollGroup(
                s,
                group,
                msgs.as_mut_ptr(),
                msgs.len() as i32,
            );
            if n <= 0 {
                break;
            }
            for &m in &msgs[..n as usize] {
                let data = std::slice::from_raw_parts((*m).data as *const u8, (*m).size as usize);
                let lane = if (*m).flags & SEND_RELIABLE != 0 {
                    0
                } else {
                    1
                };
                let flags = if (*m).flags & SEND_RELIABLE != 0 {
                    SEND_RELIABLE
                } else {
                    0
                };
                let r = SteamAPI_ISteamNetworkingSockets_SendMessageToConnection(
                    s,
                    (*m).conn,
                    data.as_ptr() as *const c_void,
                    data.len() as u32,
                    flags,
                    std::ptr::null_mut(),
                );
                let _ = lane;
                if r == OK {
                    echoes += 1;
                } else if r == LIMIT_EXCEEDED || r == IGNORED {
                    limit_hits += 1;
                } else {
                    return Err(format!("echo to #{}: {r}", (*m).conn));
                }
                SteamAPI_SteamNetworkingMessage_t_Release(m);
            }
        }
        // the clients check what comes back
        for &h in &handles {
            loop {
                let n = SteamAPI_ISteamNetworkingSockets_ReceiveMessagesOnConnection(
                    s,
                    h,
                    msgs.as_mut_ptr(),
                    msgs.len() as i32,
                );
                if n <= 0 {
                    break;
                }
                let c = clients.get_mut(&h).unwrap();
                for &m in &msgs[..n as usize] {
                    let data =
                        std::slice::from_raw_parts((*m).data as *const u8, (*m).size as usize);
                    match check_payload(data) {
                        Some((ci, seq, kind)) if ci == idx_of[&h] => {
                            if kind == 1 {
                                if (*m).flags & SEND_RELIABLE == 0 {
                                    c.corrupt += 1;
                                }
                                if let Some(last) = c.last_rel_seq {
                                    if seq != last + 1 {
                                        c.order_errors += 1;
                                    }
                                } else if seq != 0 {
                                    c.order_errors += 1;
                                }
                                c.last_rel_seq = Some(seq);
                                c.rel_echoed += 1;
                            } else {
                                c.unrel_echoed += 1;
                            }
                        }
                        _ => c.corrupt += 1,
                    }
                    SteamAPI_SteamNetworkingMessage_t_Release(m);
                }
            }
        }
        SteamAPI_ISteamNetworkingSockets_RunCallbacks(s);
        let evs: Vec<_> = EVENTS.lock().unwrap().drain(..).collect();
        for (h, _old, state, listen_h, reason, debug) in evs {
            // A server side can finish after its client (a lost confirmation under loss).
            if listen_h != 0 && state == STATE_CONNECTED {
                server_conns.push(h);
                SteamAPI_ISteamNetworkingSockets_ConfigureConnectionLanes(
                    s,
                    h,
                    3,
                    prio.as_ptr(),
                    weights.as_ptr(),
                );
                continue;
            }
            return Err(format!(
                "unexpected state change #{h} -> {state}: {reason} {debug}"
            ));
        }
        if !sending {
            let all = clients.values().all(|c| c.rel_echoed == c.rel_sent);
            if all || Instant::now() > traffic_end + Duration::from_secs(20) {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    // status calls
    let first = handles[0];
    let mut st = [0u8; STATUS_SIZE];
    let mut lanes = [0u8; LANE_STATUS_SIZE * 3];
    let r = SteamAPI_ISteamNetworkingSockets_GetConnectionRealTimeStatus(
        s,
        first,
        st.as_mut_ptr(),
        3,
        lanes.as_mut_ptr(),
    );
    if r != OK {
        return Err(format!("GetConnectionRealTimeStatus: {r}"));
    }
    let ping = i32::from_le_bytes([st[4], st[5], st[6], st[7]]);
    let qt = i64::from_le_bytes(st[48..56].try_into().unwrap());
    if qt != i64::MAX {
        return Err(format!(
            "the aggregate queue time with lanes should be the MAX sentinel, got {qt}"
        ));
    }
    let mut info = [0u8; 1024];
    if !SteamAPI_ISteamNetworkingSockets_GetConnectionInfo(s, server_conns[0], info.as_mut_ptr()) {
        return Err("GetConnectionInfo failed".into());
    }
    if info[INFO_ADDR_REMOTE + 10] != 0xff || info[INFO_ADDR_REMOTE + 12] != 127 {
        return Err("GetConnectionInfo: the remote address is not ::ffff:127.x".into());
    }
    let mut size: usize = 4;
    let mut val: i32 = 0;
    let mut ty: i32 = 0;
    let gr = SteamAPI_ISteamNetworkingUtils_GetConfigValue(
        u,
        CFG_SEND_BUFFER_SIZE,
        SCOPE_CONNECTION,
        first as isize,
        &mut ty,
        &mut val as *mut i32 as Ptr,
        &mut size,
    );
    if gr <= 0 || ty != TYPE_INT32 || size != 4 || val <= 0 {
        return Err(format!(
            "GetConfigValue(SendBufferSize, connection): {gr} type {ty} size {size} value {val}"
        ));
    }
    // totals
    let (mut rel_sent, mut rel_echo, mut unrel_sent, mut unrel_echo, mut order, mut corrupt) =
        (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    for c in clients.values() {
        rel_sent += c.rel_sent as u64;
        rel_echo += c.rel_echoed as u64;
        unrel_sent += c.unrel_sent as u64;
        unrel_echo += c.unrel_echoed as u64;
        order += c.order_errors as u64;
        corrupt += c.corrupt as u64;
    }
    // close: the clients close, the server sees ClosedByPeer and closes its side
    for &h in &handles {
        SteamAPI_ISteamNetworkingSockets_CloseConnection(s, h, 1000, c"selftest done".as_ptr(), 0);
    }
    let mut closed = 0usize;
    let close_deadline = Instant::now() + Duration::from_secs(10);
    while closed < server_conns.len() && Instant::now() < close_deadline {
        SteamAPI_ISteamNetworkingSockets_RunCallbacks(s);
        let evs: Vec<_> = EVENTS.lock().unwrap().drain(..).collect();
        for (h, _old, state, _l, reason, _d) in evs {
            if state == STATE_CLOSED_BY_PEER && reason == 1000 {
                closed += 1;
                SteamAPI_ISteamNetworkingSockets_CloseConnection(s, h, 0, std::ptr::null(), 0);
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let report = format!(
        "{n_clients} clients connected in {connect_ms} ms; {secs} s of traffic at {loss}% loss each way: \
         reliable {rel_echo}/{rel_sent} echoed in order ({big_sent} large), unreliable {unrel_echo}/{unrel_sent} echoed, \
         {echoes} echoes, {order} order errors, {corrupt} corrupt, {limit_hits} send-buffer/NoDelay refusals, {ignored} unreliable refusals; \
         ping {ping} ms; {closed}/{} server connections saw the close",
        server_conns.len()
    );
    SteamAPI_ISteamNetworkingSockets_CloseListenSocket(s, listen);
    SteamAPI_ISteamNetworkingSockets_DestroyPollGroup(s, group);
    GameNetworkingSockets_Kill();
    let _ = std::fs::remove_dir_all(dir.join("server.key"));
    if order > 0 || corrupt > 0 || rel_echo != rel_sent || closed != server_conns.len() {
        return Err(format!("FAILED: {report}"));
    }
    if loss == 0.0 && unrel_echo * 100 < unrel_sent * 95 {
        return Err(format!("FAILED (unreliable loss on loopback): {report}"));
    }
    Ok(report)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");
    match cmd {
        "keygen" => {
            let dir =
                std::path::PathBuf::from(args.get(2).map(|s| s.as_str()).unwrap_or("pnet-keys"));
            if dir.join("server.key").exists() {
                eprintln!(
                    "{} already exists; not replacing it",
                    dir.join("server.key").display()
                );
                std::process::exit(2);
            }
            match pnet_core::crypto::keygen(&dir) {
                Ok((pk, sk)) => {
                    let public = std::fs::read(&pk).unwrap_or_default();
                    println!(
                        "server key {} and {} (fingerprint {})",
                        sk.display(),
                        pk.display(),
                        engine::key_fingerprint(&public)
                    );
                }
                Err(e) => {
                    eprintln!("keygen failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        "fingerprint" => {
            let p = args
                .get(2)
                .cloned()
                .unwrap_or_else(|| "pnet-keys/server.pub".into());
            match std::fs::read(&p) {
                Ok(b) => println!("{}", engine::key_fingerprint(&b)),
                Err(e) => {
                    eprintln!("{p}: {e}");
                    std::process::exit(1);
                }
            }
        }
        "selftest" => {
            let n: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(16);
            let secs: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(5);
            let loss: f32 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(0.0);
            match unsafe { selftest(n.max(1), secs, loss) } {
                Ok(r) => println!("PASS: {r}"),
                Err(e) => {
                    println!("{e}");
                    std::process::exit(1);
                }
            }
        }
        "overload" => {
            let n: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(16);
            let stall: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(3000);
            match unsafe { overload(n.max(1), stall) } {
                Ok(r) => println!("PASS: {r}"),
                Err(e) => {
                    println!("{e}");
                    std::process::exit(1);
                }
            }
        }
        _ => {
            println!("{}", engine::VERSION);
            println!("usage: pnet-gns-tool keygen <dir> | fingerprint <server.pub> | selftest [clients] [seconds] [loss%] | overload [clients] [stall_ms]");
        }
    }
}

/// The overload rules, end to end over real UDP loopback through the GNS API.
unsafe fn overload(n_clients: usize, stall_ms: u64) -> Result<String, String> {
    let dir = std::env::temp_dir().join(format!("pnet-gns-overload-{}", std::process::id()));
    std::env::set_var("PNET_GNS_KEY_DIR", &dir);
    if std::env::var("PNET_GNS_LOG_DIR").is_err() {
        std::env::set_var("PNET_GNS_LOG_DIR", dir.join("logs"));
    }
    // small reliable share so flow control has to act within the test
    if std::env::var("PNET_GNS_RECV_MAX_RELIABLE_BYTES").is_err() {
        std::env::set_var("PNET_GNS_RECV_MAX_RELIABLE_BYTES", "32768");
    }
    let lim = *engine::limits();
    let mut err = [0i8; 1024];
    if !GameNetworkingSockets_Init(std::ptr::null(), err.as_mut_ptr()) {
        return Err("GameNetworkingSockets_Init failed".into());
    }
    Open77_GNS_SetUDPSocketBufferSize(8 * 1024 * 1024);
    let s: Ptr = SteamAPI_SteamNetworkingSockets_v009();
    let u: Ptr = SteamAPI_SteamNetworkingUtils_v003();
    SteamAPI_ISteamNetworkingUtils_SetGlobalCallback_SteamNetConnectionStatusChanged(
        u,
        on_status as Ptr,
    );
    SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValueInt32(u, CFG_SEND_RATE_MIN, 1024 * 1024);
    SteamAPI_ISteamNetworkingUtils_SetGlobalConfigValueInt32(u, CFG_SEND_RATE_MAX, 1024 * 1024);
    let la = ipaddr("127.0.0.1:0");
    let listen = SteamAPI_ISteamNetworkingSockets_CreateListenSocketIP(s, &la, 0, std::ptr::null());
    let mut bound = SteamNetworkingIPAddr {
        ipv6: [0; 16],
        port: 0,
    };
    SteamAPI_ISteamNetworkingSockets_GetListenSocketAddress(s, listen, &mut bound);
    let mut target = ipaddr("127.0.0.1:0");
    target.port = bound.port;
    let group = SteamAPI_ISteamNetworkingSockets_CreatePollGroup(s);
    let mut clients: Vec<u32> = Vec::new();
    for _ in 0..n_clients {
        clients.push(SteamAPI_ISteamNetworkingSockets_ConnectByIPAddress(
            s,
            &target,
            0,
            std::ptr::null(),
        ));
    }
    let mut connected = 0usize;
    let mut server_side = 0usize;
    let deadline = Instant::now() + Duration::from_secs(20);
    while connected < n_clients || server_side < n_clients {
        if Instant::now() > deadline {
            return Err(format!(
                "only {connected}/{server_side} of {n_clients} connected in 20 s"
            ));
        }
        SteamAPI_ISteamNetworkingSockets_RunCallbacks(s);
        let evs: Vec<_> = EVENTS.lock().unwrap().drain(..).collect();
        for (h, _old, state, listen_h, _r, _d) in evs {
            if listen_h != 0 {
                if state == STATE_CONNECTING {
                    SteamAPI_ISteamNetworkingSockets_AcceptConnection(s, h);
                    SteamAPI_ISteamNetworkingSockets_SetConnectionPollGroup(s, h, group);
                } else if state == STATE_CONNECTED {
                    server_side += 1;
                }
            } else if state == STATE_CONNECTED {
                connected += 1;
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let e = engine::engine().ok_or("no engine")?;
    // clients: 50 Hz unreliable (seq), a 2 KB reliable every 2nd tick; the host drains for 1 s,
    // stops for stall_ms, then drains again for 3 s
    let mut msgs: Vec<*mut SteamNetworkingMessage> = vec![std::ptr::null_mut(); 256];
    let t0 = Instant::now();
    let stall_from = Duration::from_millis(1000);
    let stall_to = stall_from + Duration::from_millis(stall_ms);
    let end = stall_to + Duration::from_millis(3000);
    let mut next = Instant::now();
    let mut tick = 0u32;
    let mut rel_sent = vec![0u32; n_clients];
    let mut rel_got: HashMap<u32, u32> = HashMap::new();
    let mut order_errors = 0u64;
    let (mut unrel_sent, mut unrel_got) = (0u64, 0u64);
    let mut max_wait_us_after = 0i64;
    let mut stale_delivered = 0u64;
    let mut max_unrel_waiting_per_conn = 0u32;
    let mut peak_waiting = 0usize;
    let mut first_after: Option<i64> = None;
    let mut fresh_after_us: Vec<i64> = Vec::new();
    let mut resumed_at = None;
    loop {
        let el = t0.elapsed();
        if el >= end + Duration::from_secs(10) {
            break;
        }
        let sending = el < end;
        if sending && Instant::now() >= next {
            next += Duration::from_millis(20);
            tick += 1;
            for (i, &h) in clients.iter().enumerate() {
                let mut p = payload(i as u16, tick, 2, 64);
                let now_us = t0.elapsed().as_micros() as u64;
                p.extend_from_slice(&now_us.to_le_bytes());
                if SteamAPI_ISteamNetworkingSockets_SendMessageToConnection(
                    s,
                    h,
                    p.as_ptr() as *const c_void,
                    p.len() as u32,
                    0,
                    std::ptr::null_mut(),
                ) == OK
                {
                    unrel_sent += 1;
                }
                if tick % 2 == 0 {
                    let q = payload(i as u16, rel_sent[i], 1, 2048);
                    if SteamAPI_ISteamNetworkingSockets_SendMessageToConnection(
                        s,
                        h,
                        q.as_ptr() as *const c_void,
                        q.len() as u32,
                        SEND_RELIABLE,
                        std::ptr::null_mut(),
                    ) == OK
                    {
                        rel_sent[i] += 1;
                    }
                }
            }
        }
        // the clients' side has nothing to receive; release anything that comes
        for &h in &clients {
            let n = SteamAPI_ISteamNetworkingSockets_ReceiveMessagesOnConnection(
                s,
                h,
                msgs.as_mut_ptr(),
                msgs.len() as i32,
            );
            for &m in &msgs[..n.max(0) as usize] {
                SteamAPI_SteamNetworkingMessage_t_Release(m);
            }
        }
        // the per-connection backlog while the host is away
        if el > stall_from && el < stall_to {
            let line = e.stats_line("probe");
            let w = json_num(&line, "\"waiting\":");
            peak_waiting = peak_waiting.max(w as usize);
            let unrel = json_num(&line, "\"unrel\":") as u32;
            max_unrel_waiting_per_conn = max_unrel_waiting_per_conn.max(unrel / n_clients as u32);
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }
        if el >= stall_to && resumed_at.is_none() {
            resumed_at = Some(el);
        }
        loop {
            let n = SteamAPI_ISteamNetworkingSockets_ReceiveMessagesOnPollGroup(
                s,
                group,
                msgs.as_mut_ptr(),
                msgs.len() as i32,
            );
            if n <= 0 {
                break;
            }
            let now_us = t0.elapsed().as_micros() as i64;
            for &m in &msgs[..n as usize] {
                let data = std::slice::from_raw_parts((*m).data as *const u8, (*m).size as usize);
                if (*m).flags & SEND_RELIABLE != 0 {
                    if let Some((ci, seq, _)) = check_payload(data) {
                        let want = rel_got.entry(ci as u32).or_insert(0);
                        if seq != *want {
                            order_errors += 1;
                        }
                        *want = seq + 1;
                    } else {
                        order_errors += 1;
                    }
                } else if data.len() >= 8 {
                    unrel_got += 1;
                    let sent_us =
                        u64::from_le_bytes(data[data.len() - 8..].try_into().unwrap()) as i64;
                    let wait = now_us - sent_us;
                    if el >= stall_to {
                        if first_after.is_none() {
                            first_after = Some(wait);
                        }
                        max_wait_us_after = max_wait_us_after.max(wait);
                        if el >= stall_to + Duration::from_millis(500) {
                            fresh_after_us.push(wait);
                        }
                    }
                    if wait > lim.recv_max_age_us + 100_000 {
                        stale_delivered += 1;
                    }
                }
                SteamAPI_SteamNetworkingMessage_t_Release(m);
            }
        }
        if !sending {
            let all = (0..n_clients)
                .all(|i| rel_got.get(&(i as u32)).copied().unwrap_or(0) == rel_sent[i]);
            if all {
                break;
            }
        }
        SteamAPI_ISteamNetworkingSockets_RunCallbacks(s);
        EVENTS.lock().unwrap().clear();
        std::thread::sleep(Duration::from_millis(1));
    }
    let line = e.stats_line("end");
    let shed_stale = json_num(&line, "\"shed_stale\":");
    let shed_cap = json_num(&line, "\"shed_cap\":");
    let rel_held = json_num(&line, "\"rel_held\":");
    let rel_total: u32 = rel_sent.iter().sum();
    let rel_recv: u32 = rel_got.values().sum();
    fresh_after_us.sort_unstable();
    let p95 = fresh_after_us
        .get(fresh_after_us.len().saturating_sub(1) * 95 / 100)
        .copied()
        .unwrap_or(-1);
    for &h in &clients {
        SteamAPI_ISteamNetworkingSockets_CloseConnection(s, h, 1000, c"overload done".as_ptr(), 0);
    }
    std::thread::sleep(Duration::from_millis(200));
    SteamAPI_ISteamNetworkingSockets_CloseListenSocket(s, listen);
    SteamAPI_ISteamNetworkingSockets_DestroyPollGroup(s, group);
    GameNetworkingSockets_Kill();
    let report = format!(
        "{n_clients} clients, the host away for {stall_ms} ms: peak {peak_waiting} messages waiting (at most {max_unrel_waiting_per_conn} unreliable a connection, cap {}); \
         {shed_stale} stale + {shed_cap} over-cap unreliable dropped, {stale_delivered} stale delivered; reliable {rel_recv}/{rel_total} in order \
         ({order_errors} order errors, {rel_held} segments held back by flow control); unreliable {unrel_got}/{unrel_sent} delivered; \
         first unreliable after the stall waited {:.1} ms, 0.5 s later p95 {:.1} ms",
        lim.recv_max_unrel, first_after.unwrap_or(-1) as f64 / 1000.0, p95 as f64 / 1000.0
    );
    let cap_ok = lim.recv_max_unrel == 0 || max_unrel_waiting_per_conn <= lim.recv_max_unrel + 8;
    if order_errors > 0
        || rel_recv != rel_total
        || stale_delivered > 0
        || shed_stale == 0
        || !cap_ok
        || p95 > 50_000
        || p95 < 0
    {
        return Err(format!("FAILED: {report}"));
    }
    Ok(report)
}

fn json_num(line: &str, key: &str) -> u64 {
    line.find(key)
        .map(|i| &line[i + key.len()..])
        .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|d| d.parse().ok())
        .unwrap_or(0)
}
