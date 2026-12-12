//! Small helpers.

use std::io::Write;

/// Print a warning to stderr, first flushing pending stdout text so that the
/// two streams interleave the way GNU objdump's do.
pub fn warn(out: &mut String, msg: &str) {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = lock.write_all(out.as_bytes());
    let _ = lock.flush();
    out.clear();
    eprintln!("kire: {msg}");
}

/// Convert days since 1970-01-01 to (year, month, day).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];

struct Tm {
    year: i64,
    mon: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
    wday: usize,
}

fn gmtime(t: i64) -> Tm {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400) as u32;
    let (year, mon, day) = civil_from_days(days);
    Tm {
        year,
        mon,
        day,
        hour: secs / 3600,
        min: (secs / 60) % 60,
        sec: secs % 60,
        wday: days.rem_euclid(7) as usize,
    }
}

/// `ctime`-style timestamp in local time: "Sun Oct 11 20:05:37 2026".
pub fn ctime(t: i64) -> String {
    use chrono::{Local, TimeZone};
    match Local.timestamp_opt(t, 0).single() {
        Some(dt) => dt.format("%a %b %e %H:%M:%S %Y").to_string(),
        None => ctime_utc(t),
    }
}

/// `ctime`-style timestamp in UTC.
pub fn ctime_utc(t: i64) -> String {
    let tm = gmtime(t);
    format!(
        "{} {} {:2} {:02}:{:02}:{:02} {}",
        DAYS[tm.wday],
        MONTHS[(tm.mon - 1) as usize],
        tm.day,
        tm.hour,
        tm.min,
        tm.sec,
        tm.year
    )
}

/// Archive member date as `ar tv` prints it (local time): "Jan  1 00:00 1970".
pub fn ar_date(t: i64) -> String {
    use chrono::{Local, TimeZone};
    match Local.timestamp_opt(t, 0).single() {
        Some(dt) => dt.format("%b %e %H:%M %Y").to_string(),
        None => {
            let tm = gmtime(t);
            format!(
                "{} {:2} {:02}:{:02} {}",
                MONTHS[(tm.mon - 1) as usize],
                tm.day,
                tm.hour,
                tm.min,
                tm.year
            )
        }
    }
}

/// `rw-r--r--` from a Unix mode.
pub fn mode_string(mode: u64) -> String {
    let mut s = String::with_capacity(9);
    for shift in [6u32, 3, 0] {
        let bits = (mode >> shift) & 7;
        s.push(if bits & 4 != 0 { 'r' } else { '-' });
        s.push(if bits & 2 != 0 { 'w' } else { '-' });
        s.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    s
}

/// Parse a number the way objdump accepts addresses: 0x-prefixed hex,
/// leading-0 octal, or decimal.
pub fn parse_number(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let r = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16)
    } else if s.len() > 1 && s.starts_with('0') {
        u64::from_str_radix(&s[1..], 8)
    } else {
        s.parse::<u64>()
    };
    r.map_err(|_| format!("bad number: {s}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctime_epoch() {
        assert_eq!(ctime_utc(0), "Thu Jan  1 00:00:00 1970");
        assert_eq!(ctime_utc(1_791_741_937), "Sun Oct 11 18:05:37 2026");
    }

    #[test]
    fn numbers() {
        assert_eq!(parse_number("0x10").unwrap(), 16);
        assert_eq!(parse_number("010").unwrap(), 8);
        assert_eq!(parse_number("10").unwrap(), 10);
    }

    #[test]
    fn modes() {
        assert_eq!(mode_string(0o644), "rw-r--r--");
        assert_eq!(mode_string(0o755), "rwxr-xr-x");
    }
}

/// The same file as seen from the other side of WSL: `C:\\dir\\file` and
/// `/mnt/c/dir/file`.
/// The folders of the projects opened: where a binary that isn't at the
/// path it was added from may be now (the project copied elsewhere with
/// its binaries).
static BINARY_ROOTS: std::sync::Mutex<Vec<std::path::PathBuf>> = std::sync::Mutex::new(Vec::new());

/// The project files opened, whose kept binaries (`binary_files`) may
/// be read.
static PROJECT_FILES: std::sync::Mutex<Vec<std::path::PathBuf>> = std::sync::Mutex::new(Vec::new());

pub fn project_files() -> Vec<std::path::PathBuf> {
    PROJECT_FILES.lock().map(|v| v.clone()).unwrap_or_default()
}

/// Remember the project file `project` and its folder.
pub fn add_binary_root(project: &std::path::Path) {
    if let Ok(p) = std::path::absolute(project)
        && let Ok(mut v) = PROJECT_FILES.lock()
        && !v.contains(&p)
    {
        v.push(p);
    }
    let dir = std::path::absolute(project)
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    if let Some(dir) = dir
        && let Ok(mut v) = BINARY_ROOTS.lock()
        && !v.contains(&dir)
    {
        v.push(dir);
    }
}

pub fn binary_roots() -> Vec<std::path::PathBuf> {
    BINARY_ROOTS.lock().map(|v| v.clone()).unwrap_or_default()
}

/// Where a binary added from `path` (on this computer or another, with
/// either kind of slash) may be under the projects' folders: each folder
/// joined with the path's last parts, the most parts first.
pub fn moved_paths(path: &str) -> Vec<String> {
    let parts: Vec<&str> = path
        .split(['/', '\\'])
        .filter(|p| !p.is_empty() && !(p.len() == 2 && p.ends_with(':')))
        .collect();
    let mut out = Vec::new();
    for root in binary_roots() {
        for k in 0..parts.len() {
            let mut p = root.clone();
            for part in &parts[k..] {
                p.push(part);
            }
            let p = p.display().to_string();
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

pub fn other_system_path(path: &str) -> Option<String> {
    let b = path.as_bytes();
    if b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
    {
        return Some(format!(
            "/mnt/{}/{}",
            (b[0] as char).to_ascii_lowercase(),
            path[3..].replace('\\', "/")
        ));
    }
    let rest = path.strip_prefix("/mnt/")?;
    let mut chars = rest.chars();
    let drive = chars.next().filter(char::is_ascii_alphabetic)?;
    let tail = chars.as_str().strip_prefix('/')?;
    Some(format!(
        "{}:\\{}",
        drive.to_ascii_uppercase(),
        tail.replace('/', "\\")
    ))
}

#[cfg(test)]
mod wsl_tests {
    use super::other_system_path;

    #[test]
    fn wsl_paths() {
        assert_eq!(
            other_system_path(r"C:\Users\me\lib.a(x.o)").as_deref(),
            Some("/mnt/c/Users/me/lib.a(x.o)")
        );
        assert_eq!(
            other_system_path("/mnt/d/work/app.exe").as_deref(),
            Some(r"D:\work\app.exe")
        );
        assert_eq!(other_system_path("/usr/lib/libc.so.6"), None);
        assert_eq!(other_system_path("/mnt/data/x"), None);
    }
}

/// The stack a worker thread gets: 64 MB, as the main thread's 8 MB is
/// not enough for every function either (the decompiler's passes, the
/// structuring and the printer walk expressions and nested regions
/// recursively, and a thread's default is 2 MB). Virtual memory only:
/// pages are used as the stack grows.
pub const WORKER_STACK: usize = 64 << 20;

/// `std::thread::spawn` with `WORKER_STACK`.
pub fn spawn<F, T>(f: F) -> std::thread::JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn(f)
        .expect("spawning a thread")
}

/// `Scope::spawn` with `WORKER_STACK`.
pub fn spawn_scoped<'scope, 'env, F, T>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    f: F,
) -> std::thread::ScopedJoinHandle<'scope, T>
where
    F: FnOnce() -> T + Send + 'scope,
    T: Send + 'scope,
{
    std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn_scoped(scope, f)
        .expect("spawning a thread")
}

/// A path made absolute with its links resolved, as `canonicalize` does,
/// but without the `\\?\` that Windows puts in front (`\\?\C:\x` is
/// `C:\x`, `\\?\UNC\server\share` is `\\server\share`): those paths are
/// shown to people and handed to other programs. The path as given when it
/// can't be resolved.
pub fn canonical(p: &std::path::Path) -> std::path::PathBuf {
    match p.canonicalize() {
        Ok(c) => plain_windows_path(c),
        Err(_) => p.to_path_buf(),
    }
}

fn plain_windows_path(c: std::path::PathBuf) -> std::path::PathBuf {
    let s = c.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return std::path::PathBuf::from(format!(r"\\{rest}"));
    }
    match s.strip_prefix(r"\\?\") {
        // (Only a drive path: `\\?\` also lets a path be longer than 260
        // characters, or name what Windows would otherwise refuse.)
        Some(rest)
            if rest.len() < 260
                && rest.as_bytes().get(1) == Some(&b':')
                && !rest.contains(['<', '>', '"', '|', '?', '*']) =>
        {
            std::path::PathBuf::from(rest)
        }
        _ => c,
    }
}

#[cfg(test)]
mod path_tests {
    use super::plain_windows_path;
    use std::path::PathBuf;

    #[test]
    fn windows_verbatim_prefix_left_out() {
        let p = |s: &str| {
            plain_windows_path(PathBuf::from(s))
                .to_string_lossy()
                .into_owned()
        };
        assert_eq!(p(r"\\?\C:\Users\x\include"), r"C:\Users\x\include");
        assert_eq!(p(r"\\?\UNC\server\share\x"), r"\\server\share\x");
        assert_eq!(p("/home/x/include"), "/home/x/include");
    }
}

// ---------------------------------------------------------------------------
// Memory budget for very large binaries
// ---------------------------------------------------------------------------

static THREAD_CAP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Active thread cap set while analysing an oversized binary (`0` = uncapped).
pub fn active_thread_cap() -> Option<usize> {
    let v = THREAD_CAP.load(std::sync::atomic::Ordering::Relaxed);
    (v > 0).then_some(v)
}

/// Run `f` with an optional upper bound on internal worker threads.
pub fn with_thread_cap<T>(cap: Option<usize>, f: impl FnOnce() -> T) -> T {
    let prev = THREAD_CAP.swap(cap.unwrap_or(0), std::sync::atomic::Ordering::Relaxed);
    struct Restore(usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            THREAD_CAP.store(self.0, std::sync::atomic::Ordering::Relaxed);
        }
    }
    let _g = Restore(prev);
    f()
}

/// Physical RAM installed on this machine, in bytes.
pub fn physical_memory_bytes() -> Option<u64> {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            dw_length: u32,
            dw_memory_load: u32,
            ull_total_phys: u64,
            ull_avail_phys: u64,
            ull_total_page_file: u64,
            ull_avail_page_file: u64,
            ull_total_virtual: u64,
            ull_avail_virtual: u64,
            ull_avail_extended_virtual: u64,
        }
        unsafe extern "system" {
            fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        }
        let mut st = MemoryStatusEx {
            dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
            dw_memory_load: 0,
            ull_total_phys: 0,
            ull_avail_phys: 0,
            ull_total_page_file: 0,
            ull_avail_page_file: 0,
            ull_total_virtual: 0,
            ull_avail_virtual: 0,
            ull_avail_extended_virtual: 0,
        };
        let ok = unsafe { GlobalMemoryStatusEx(&mut st) };
        (ok != 0 && st.ull_total_phys > 0).then_some(st.ull_total_phys)
    }
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/meminfo").ok()?;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
                return Some(kb.saturating_mul(1024));
            }
        }
        None
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        None
    }
}

/// Parse a human-readable byte size (`8G`, `4096M`, `512K`, or raw bytes).
pub fn parse_byte_size(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let last = s.as_bytes().last().copied()?;
    let (num, mult) = match last.to_ascii_uppercase() {
        b'G' => (&s[..s.len() - 1], 1024u64 * 1024 * 1024),
        b'M' => (&s[..s.len() - 1], 1024u64 * 1024),
        b'K' => (&s[..s.len() - 1], 1024u64),
        _ => (s, 1u64),
    };
    num.trim().parse::<u64>().ok()?.checked_mul(mult)
}

/// Memory budget for parallel binary analysis: `KIRE_MEMORY_BUDGET` if set,
/// otherwise half of physical memory (clamped to 1 GiB..64 GiB, 4 GiB fallback).
pub fn memory_budget_bytes() -> u64 {
    if let Ok(v) = crate::switches::var("KIRE_MEMORY_BUDGET")
        && let Some(b) = parse_byte_size(&v)
        && b > 0
    {
        return b;
    }
    let gib = 1024u64 * 1024 * 1024;
    match physical_memory_bytes() {
        Some(phys) => (phys / 2).clamp(gib, 64 * gib),
        None => 4 * gib,
    }
}

/// Conservative estimate of peak RAM needed to analyse a binary of `file_size`
/// bytes in full (~150x file size, measured on `Spotify.exe` & `libcef.dll`).
pub fn estimate_analysis_bytes(file_size: u64) -> u64 {
    file_size.saturating_mul(150)
}

#[cfg(test)]
mod memory_budget_tests {
    use super::{estimate_analysis_bytes, memory_budget_bytes, parse_byte_size, with_thread_cap};

    #[test]
    fn byte_size_and_budget_helpers() {
        assert_eq!(parse_byte_size("8G"), Some(8 * 1024 * 1024 * 1024));
        assert_eq!(parse_byte_size("512m"), Some(512 * 1024 * 1024));
        assert_eq!(parse_byte_size("1024"), Some(1024));
        assert!(memory_budget_bytes() >= 1024 * 1024 * 1024);
        assert_eq!(estimate_analysis_bytes(4 * 1024 * 1024), 600 * 1024 * 1024);
        assert_eq!(super::active_thread_cap(), None);
        with_thread_cap(Some(2), || {
            assert_eq!(super::active_thread_cap(), Some(2));
        });
        assert_eq!(super::active_thread_cap(), None);
    }
}
