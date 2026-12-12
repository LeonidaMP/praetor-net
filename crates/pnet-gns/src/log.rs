//! The library's own log: one file per process, every line stamped with the UTC time and
//! the seconds since the library started. Where it goes: `PNET_GNS_LOG_DIR`, else a
//! `pnet-gns-logs` folder next to the library itself (the game's plugin folder, the
//! server's folder). `PNET_GNS_STDERR=1` copies every line to stderr as well, and a host
//! that installed GNS's debug output function gets the lines at its detail level too.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::abi::DebugOutputFn;

// ESteamNetworkingSocketsDebugOutputType
pub const BUG: i32 = 1;
pub const ERROR: i32 = 2;
pub const IMPORTANT: i32 = 3;
pub const WARNING: i32 = 4;
pub const MSG: i32 = 5;
pub const VERBOSE: i32 = 6;
pub const DEBUG: i32 = 7;

struct Sink {
    file: Option<File>,
    path: Option<PathBuf>,
}

static SINK: OnceLock<Mutex<Sink>> = OnceLock::new();
static START: OnceLock<Instant> = OnceLock::new();
static DEBUG_FN: AtomicUsize = AtomicUsize::new(0);
static DEBUG_LEVEL: AtomicI32 = AtomicI32::new(0);
static FILE_LEVEL: AtomicI32 = AtomicI32::new(MSG);
static STDERR: AtomicI32 = AtomicI32::new(0);

pub fn start() -> Instant {
    *START.get_or_init(Instant::now)
}

/// UTC "YYYY-MM-DD HH:MM:SS.mmm" without a date crate (civil-from-days).
pub fn utc_now() -> String {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = d.as_secs() as i64;
    let ms = d.subsec_millis();
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02} {h:02}:{m:02}:{s:02}.{ms:03}")
}

fn stamp_for_file() -> String {
    utc_now().replace([' ', ':'], "-").replace('.', "-")
}

/// Open the log file once. `dir` is where it goes; the name carries the time and the PID.
pub fn init(dir: PathBuf) {
    start();
    if std::env::var("PNET_GNS_STDERR")
        .map(|v| v == "1")
        .unwrap_or(false)
    {
        STDERR.store(1, Ordering::Relaxed);
    }
    if let Ok(level) = std::env::var("PNET_GNS_LOG_LEVEL") {
        let l = match level.to_ascii_lowercase().as_str() {
            "error" => ERROR,
            "warn" | "warning" => WARNING,
            "info" | "msg" => MSG,
            "verbose" => VERBOSE,
            "debug" | "trace" => DEBUG,
            _ => MSG,
        };
        FILE_LEVEL.store(l, Ordering::Relaxed);
    }
    let sink = SINK.get_or_init(|| {
        Mutex::new(Sink {
            file: None,
            path: None,
        })
    });
    let mut sink = sink.lock().unwrap();
    if sink.file.is_some() {
        return;
    }
    let _ = fs::create_dir_all(&dir);
    let path = dir.join(format!(
        "pnet-gns-{}-{}.log",
        stamp_for_file(),
        std::process::id()
    ));
    match OpenOptions::new().create(true).append(true).open(&path) {
        Ok(f) => {
            sink.file = Some(f);
            sink.path = Some(path);
        }
        Err(e) => {
            eprintln!("[pnet-gns] cannot open the log in {}: {e}", dir.display());
        }
    }
}

pub fn path() -> Option<PathBuf> {
    SINK.get()
        .and_then(|s| s.lock().ok().and_then(|s| s.path.clone()))
}

pub fn set_debug_output(level: i32, f: Option<DebugOutputFn>) {
    DEBUG_LEVEL.store(level, Ordering::Relaxed);
    DEBUG_FN.store(f.map(|f| f as usize).unwrap_or(0), Ordering::Relaxed);
}

pub fn enabled(level: i32) -> bool {
    level <= FILE_LEVEL.load(Ordering::Relaxed) || level <= DEBUG_LEVEL.load(Ordering::Relaxed)
}

pub fn write(level: i32, line: &str) {
    let t = START
        .get()
        .map(|s| s.elapsed().as_secs_f64())
        .unwrap_or(0.0);
    let tag = match level {
        BUG => "BUG",
        ERROR => "ERR",
        IMPORTANT => "IMP",
        WARNING => "WRN",
        MSG => "INF",
        VERBOSE => "VRB",
        _ => "DBG",
    };
    if level <= FILE_LEVEL.load(Ordering::Relaxed) {
        let text = format!("{} [{t:9.3}] [{tag}] {line}\n", utc_now());
        if let Some(sink) = SINK.get() {
            if let Ok(mut sink) = sink.lock() {
                if let Some(f) = sink.file.as_mut() {
                    let _ = f.write_all(text.as_bytes());
                    let _ = f.flush();
                }
            }
        }
        if STDERR.load(Ordering::Relaxed) == 1 {
            eprint!("[pnet-gns] {text}");
        }
    }
    let f = DEBUG_FN.load(Ordering::Relaxed);
    if f != 0 && level <= DEBUG_LEVEL.load(Ordering::Relaxed) {
        if let Ok(c) = std::ffi::CString::new(format!("pnet: {line}")) {
            let f: DebugOutputFn = unsafe { std::mem::transmute::<usize, DebugOutputFn>(f) };
            unsafe { f(level, c.as_ptr()) };
        }
    }
}

#[macro_export]
macro_rules! plog {
    ($level:expr, $($arg:tt)*) => {
        if $crate::log::enabled($level) {
            $crate::log::write($level, &format!($($arg)*));
        }
    };
}
