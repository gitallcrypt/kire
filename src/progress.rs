//! What a long piece of work is doing, as it goes (`KIRE_PROGRESS=1`, or
//! `db add --progress`): each step as it starts and ends, with the time
//! it took and the memory in use, and inside the long ones a line at most
//! every 30 seconds with how far it is (`analysis round 2: level 1,234 of
//! 9,876`). On standard error, so it never mixes with the output.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

static FORCED: AtomicBool = AtomicBool::new(false);

/// Turn the lines on (`db add --progress`), as `KIRE_PROGRESS=1` does.
pub fn force() {
    FORCED.store(true, Ordering::Relaxed);
}

/// Whether the lines are wanted.
pub fn on() -> bool {
    FORCED.load(Ordering::Relaxed) || crate::switches::on("KIRE_PROGRESS")
}

/// When the process started (the first call): the times printed are
/// since then.
fn start() -> Instant {
    static T0: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *T0.get_or_init(Instant::now)
}

/// The memory the process uses now, in MB (its working set on Windows,
/// its resident set elsewhere), where the system says.
pub fn memory_mb() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let s = std::fs::read_to_string("/proc/self/statm").ok()?;
        let pages: u64 = s.split_whitespace().nth(1)?.parse().ok()?;
        Some(pages * 4096 / (1 << 20))
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        struct Counters {
            cb: u32,
            page_faults: u32,
            peak_working_set: usize,
            working_set: usize,
            quota_peak_paged: usize,
            quota_paged: usize,
            quota_peak_nonpaged: usize,
            quota_nonpaged: usize,
            pagefile: usize,
            peak_pagefile: usize,
        }
        unsafe extern "system" {
            fn GetCurrentProcess() -> isize;
            fn K32GetProcessMemoryInfo(p: isize, c: *mut Counters, cb: u32) -> i32;
        }
        let mut c: Counters = unsafe { std::mem::zeroed() };
        c.cb = std::mem::size_of::<Counters>() as u32;
        // SAFETY: a pseudo-handle for this process and a struct of the
        // size given.
        let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) };
        (ok != 0).then_some(c.working_set as u64 / (1 << 20))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        None
    }
}

/// The machine's physical memory, in MB, where the system says.
pub fn physical_mb() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let s = std::fs::read_to_string("/proc/meminfo").ok()?;
        let kb: u64 = s
            .lines()
            .find_map(|l| l.strip_prefix("MemTotal:"))?
            .split_whitespace()
            .next()?
            .parse()
            .ok()?;
        Some(kb / 1024)
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        struct Status {
            length: u32,
            load: u32,
            total_phys: u64,
            avail_phys: u64,
            total_pagefile: u64,
            avail_pagefile: u64,
            total_virtual: u64,
            avail_virtual: u64,
            avail_extended: u64,
        }
        unsafe extern "system" {
            fn GlobalMemoryStatusEx(s: *mut Status) -> i32;
        }
        let mut st: Status = unsafe { std::mem::zeroed() };
        st.length = std::mem::size_of::<Status>() as u32;
        // SAFETY: a struct of the size given.
        let ok = unsafe { GlobalMemoryStatusEx(&mut st) };
        (ok != 0).then_some(st.total_phys / (1 << 20))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        None
    }
}

/// The memory Kire means to stay under, in MB: half the machine's
/// (`KIRE_MEMORY_MB` to say), none when unknown.
pub fn budget_mb() -> Option<u64> {
    if let Some(m) = crate::switches::var("KIRE_MEMORY_MB").ok().and_then(|v| v.trim().parse().ok()) {
        return Some(m);
    }
    physical_mb().map(|m| m / 2)
}

/// Whether the process uses more than the budget now: then what is kept
/// only for speed isn't kept any more (the whole-program analysis's
/// functions as lifted, Spotify's libcef.dll's 29 GB). Looked at again
/// every 256 calls; once over, it stays so. Since change 435.
pub fn over_budget() -> bool {
    use std::sync::atomic::AtomicUsize;
    static N: AtomicUsize = AtomicUsize::new(0);
    static OVER: AtomicBool = AtomicBool::new(false);
    if OVER.load(Ordering::Relaxed) {
        return true;
    }
    if !N.fetch_add(1, Ordering::Relaxed).is_multiple_of(256) {
        return false;
    }
    let (Some(now), Some(budget)) = (memory_mb(), budget_mb()) else {
        return false;
    };
    if now > budget {
        OVER.store(true, Ordering::Relaxed);
        say(&format!(
            "memory {now} MB, over the budget of {budget} MB (half the machine's; KIRE_MEMORY_MB to say): what is kept for speed no longer kept"
        ));
        return true;
    }
    false
}

/// One line: the time since the start, the memory, the text.
pub fn say(text: &str) {
    if !on() {
        return;
    }
    let mem = memory_mb().map_or(String::new(), |m| format!(", {m} MB"));
    eprintln!("progress [{:.0}s{mem}] {text}", start().elapsed().as_secs_f64());
}

/// A step: said as it starts, and as it ends with the time it took.
pub struct Step {
    name: String,
    t0: Instant,
}

/// Start a step (nothing said when the lines aren't wanted).
pub fn step(name: impl Into<String>) -> Step {
    let name = name.into();
    say(&format!("{name} ..."));
    Step {
        name,
        t0: Instant::now(),
    }
}

impl Drop for Step {
    fn drop(&mut self) {
        say(&format!("{} done in {:.1}s", self.name, self.t0.elapsed().as_secs_f64()));
    }
}

/// Inside a long step: how far it is, said at most every 30 seconds (and
/// the first time after 30 seconds), so a step that takes long says so
/// while it runs. Cheap when nothing is said. A total of 0: none known.
pub fn tick(what: &str, done: usize, total: usize) {
    if !on() {
        return;
    }
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let now = Instant::now();
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let since = last.get_or_insert_with(start);
    if now.duration_since(*since) < Duration::from_secs(30) {
        return;
    }
    *since = now;
    drop(last);
    if total > 0 {
        say(&format!("{what}: {done} of {total}"));
    } else {
        say(&format!("{what}: {done}"));
    }
}
