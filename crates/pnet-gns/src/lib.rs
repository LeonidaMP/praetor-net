//! pnet-gns: PRAETOR NET/1 as a drop-in GameNetworkingSockets.
//!
//! Built as `libGameNetworkingSockets.so` / `GameNetworkingSockets.dll`, it takes the place of
//! Valve's library in any host built against GNS 1.4-era headers (SteamNetworkingSockets012,
//! SteamNetworkingUtils004, flat API v009 / v003) -- here, Open77's dedicated server, its bots
//! and the game client -- and carries every connection over pnet: a raw-UDP transport whose
//! handshake is X-Wing (ML-KEM-768 + X25519) with the server's key pinned by the client, and
//! whose records are ChaCha20-Poly1305 with a 32-packet replay window.
//!
//! On top of pnet's records this crate provides what GNS hosts rely on: connection states and
//! status callbacks, reliable ordered messages (selective acks, RTO, fast retransmit),
//! unreliable messages (fragmented when large), lanes with priorities and weights, a token-
//! bucket pacer at the configured send rate, send-buffer limits, poll groups, real-time status,
//! GNS's fake-network impairment knobs, and keepalives and timeouts.
//!
//! Keys: a server uses PNET_GNS_SERVER_KEY, else `pnet-keys/server.key` next to the library
//! (made on first use); a client pins PNET_GNS_SERVER_PUB, else `pnet-keys/server.pub` next to
//! the library. Logs: one file per process in PNET_GNS_LOG_DIR, else `pnet-gns-logs` next to
//! the library (PNET_GNS_LOG_LEVEL, PNET_GNS_STDERR=1).

#![allow(non_snake_case)]

pub mod abi;
pub mod api;
pub mod config;
pub mod engine;
pub mod log;
pub mod stream;
pub mod telemetry;

use std::path::PathBuf;
use std::sync::Once;

use crate::log::IMPORTANT;

static INIT: Once = Once::new();

/// Find where this library lives, open the log, and say who loaded us. Runs once.
pub fn init_logging() {
    INIT.call_once(|| {
        let module = module_path();
        let dir = module
            .as_ref()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
        engine::set_module_dir(dir.clone());
        let log_dir = match std::env::var("PNET_GNS_LOG_DIR") {
            Ok(d) if !d.trim().is_empty() => PathBuf::from(d),
            _ => dir.join("pnet-gns-logs"),
        };
        log::init(log_dir);
        plog!(
            IMPORTANT,
            "{} loaded from {} into process {} ({}); log {}; {}",
            engine::VERSION,
            module
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "?".into()),
            std::process::id(),
            std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            log::path()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "(none)".into()),
            api::describe_interfaces()
        );
        let env: Vec<String> = std::env::vars()
            .filter(|(k, _)| k.starts_with("PNET_GNS_") || k.starts_with("OP77_GNS_"))
            .map(|(k, v)| {
                if k.contains("KEY") && !k.ends_with("PUB") && !k.ends_with("KEY_DIR") {
                    format!("{k}=<set>")
                } else {
                    format!("{k}={v}")
                }
            })
            .collect();
        if !env.is_empty() {
            plog!(IMPORTANT, "environment: {}", env.join(" "));
        }
    });
}

#[cfg(unix)]
fn module_path() -> Option<PathBuf> {
    unsafe {
        let mut info: libc::Dl_info = std::mem::zeroed();
        if libc::dladdr(init_logging as *const libc::c_void, &mut info) == 0
            || info.dli_fname.is_null()
        {
            return None;
        }
        let p = PathBuf::from(
            std::ffi::CStr::from_ptr(info.dli_fname)
                .to_string_lossy()
                .into_owned(),
        );
        Some(std::fs::canonicalize(&p).unwrap_or(p))
    }
}

#[cfg(windows)]
fn module_path() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleFileNameW, GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    };
    unsafe {
        let mut module = std::ptr::null_mut();
        let flags =
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;
        if GetModuleHandleExW(flags, init_logging as *const u16, &mut module) == 0 {
            return None;
        }
        let mut buf = vec![0u16; 32_768];
        let n = GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) as usize;
        if n == 0 {
            return None;
        }
        Some(PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])))
    }
}
