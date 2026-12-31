//! Rust SDK for blink-gate WebAssembly plugins (ABI v1).
//!
//! Implement a function `fn decide(req: &Request) -> &'static str` (or any
//! closure returning a verdict token) and export it with `blink_plugin!(my_fn)`.

pub const ABI_VERSION: i32 = 1;

/// Protocol verdict strings accepted by the host.
pub mod verdict {
    pub const SKIP: &str = "skip";
    pub const MATCH: &str = "match";
    pub const ALLOW: &str = "allow";
    pub const CHALLENGE: &str = "challenge";
    pub const DENY: &str = "deny";
}

use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Parsed request fields. Header keys are lowercased by the host and exposed
/// with the `header:` prefix stripped; query keys are under `query:`.
pub struct Request {
    pub ip: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub ua: String,
    pub css_load: bool,
    pub passed: Vec<String>,
    pub config: String,
    kv: Vec<(String, String)>,
}

impl Request {
    /// Looks up a request header case-insensitively by header name.
    pub fn header(&self, lower_name: &str) -> Option<&str> {
        let key = format!("header:{}", lower_name.to_ascii_lowercase());
        self.get(&key)
    }

    /// Returns the comma-joined values of a query parameter (exact key match).
    pub fn query(&self, key: &str) -> Option<&str> {
        let key = format!("query:{}", key);
        self.get(&key)
    }

    /// Looks up a raw line key (before URL-unescaping values is already done).
    pub fn get(&self, key: &str) -> Option<&str> {
        self.kv.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    /// Convenience check for the `passed` list.
    pub fn has_passed(&self, token: &str) -> bool {
        self.passed.iter().any(|s| s == token)
    }
}

fn unescape(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses the host's newline-delimited `key=value` input block.
pub fn parse_request(input: &str) -> Request {
    let mut ip = String::new();
    let mut method = String::new();
    let mut host = String::new();
    let mut path = String::new();
    let mut ua = String::new();
    let mut css_load = false;
    let mut passed = Vec::new();
    let mut config = String::new();
    let mut kv = Vec::new();

    for line in input.split('\n') {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let val = unescape(v);
        match k {
            "config" => config = val,
            "css_load" => css_load = v == "1",
            "host" => host = val,
            "ip" => ip = val,
            "method" => method = val,
            "passed" => {
                if !val.is_empty() {
                    passed = val.split(',').map(|s| s.to_string()).collect();
                }
            }
            "path" => path = val,
            "ua" => ua = val,
            _ => {
                kv.push((k.to_string(), val));
            }
        }
    }
    Request { ip, method, host, path, ua, css_load, passed, config, kv }
}

const ARENA_SIZE: usize = 262144; // 256 KiB bump arena per fresh instance
const OUT_SIZE: usize = 128;

struct Arena(UnsafeCell<[u8; ARENA_SIZE]>);
unsafe impl Sync for Arena {}
static ARENA: Arena = Arena(UnsafeCell::new([0u8; ARENA_SIZE]));
static BUMP: AtomicUsize = AtomicUsize::new(0);

struct OutBuf(UnsafeCell<[u8; OUT_SIZE]>);
unsafe impl Sync for OutBuf {}
static OUT: OutBuf = OutBuf(UnsafeCell::new([0u8; OUT_SIZE]));

#[doc(hidden)]
pub unsafe fn bump_alloc(size: i32) -> i32 {
    let size = if size <= 0 { 0 } else { size as usize };
    let base = BUMP.fetch_add((size + 7) & !7, Ordering::Relaxed);
    if base + size > ARENA_SIZE {
        return -1;
    }
    ARENA.0.get() as *mut u8 as usize as i32 + base as i32
}

#[doc(hidden)]
pub unsafe fn write_verdict(v: &str) -> i64 {
    let bytes = v.as_bytes();
    let n = bytes.len().min(64);
    let out_ptr = OUT.0.get() as *mut u8;
    core::ptr::copy_nonoverlapping(bytes.as_ptr(), out_ptr, n);
    (((out_ptr as usize as u64) << 32) | (n as u64)) as i64
}

/// Exports the three functions required by blink-gate ABI v1.
#[macro_export]
macro_rules! blink_plugin {
    ($decide:expr) => {
        #[no_mangle]
        pub extern "C" fn blink_abi_version() -> i32 {
            $crate::ABI_VERSION
        }

        #[no_mangle]
        pub extern "C" fn blink_alloc(size: i32) -> i32 {
            unsafe { $crate::bump_alloc(size) }
        }

        #[no_mangle]
        pub extern "C" fn blink_decide(ptr: i32, len: i32) -> i64 {
            unsafe {
                if ptr < 0 || len < 0 {
                    return 0;
                }
                let slice = core::slice::from_raw_parts(ptr as *const u8, len as usize);
                let text = core::str::from_utf8(slice).unwrap_or("");
                let req = $crate::parse_request(text);
                let handler: fn(&$crate::Request) -> &'static str = $decide;
                $crate::write_verdict(handler(&req))
            }
        }
    };
}
