//! The calls the MCP server is working on, and those it finished: how far
//! each has got (`progress`, from the long loops: decompiling a binary's
//! functions), and what the finished ones answered, so a call whose
//! client stopped waiting (its time limit) is not lost: `decompile_status`
//! shows them, and with `job` gives the answer.

use std::cell::Cell;
use std::sync::Mutex;
use std::time::Instant;

/// One call.
#[derive(Clone)]
pub(crate) struct Job {
    pub id: u64,
    pub tool: String,
    pub args: String,
    pub started: Instant,
    /// How far: done of total, and what is counted.
    pub done: usize,
    pub total: usize,
    pub what: &'static str,
    /// The last line it said of how far it has got (an `add`'s).
    pub said: Option<String>,
    pub ended: Option<Instant>,
    pub result: Option<String>,
    /// The client stopped waiting for it (it went on).
    pub given_up: bool,
}

/// How many finished calls are kept (the latest).
const KEEP_ENDED: usize = 20;

static JOBS: Mutex<Vec<Job>> = Mutex::new(Vec::new());
static NEXT_BG_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(100_000);

/// Allocate a unique job id for background jobs started outside MCP requests.
pub(crate) fn next_bg_id() -> u64 {
    NEXT_BG_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Return the id of a currently running job with `tool`, if any.
pub(crate) fn running_tool(tool: &str) -> Option<u64> {
    jobs()
        .iter()
        .find(|j| j.ended.is_none() && j.tool == tool)
        .map(|j| j.id)
}

thread_local! {
    static CURRENT: Cell<Option<u64>> = const { Cell::new(None) };
}

fn jobs() -> std::sync::MutexGuard<'static, Vec<Job>> {
    JOBS.lock().unwrap_or_else(|e| e.into_inner())
}

/// A call started (its number, its tool, its arguments as JSON).
pub(crate) fn start(id: u64, tool: &str, args: &str) {
    let mut args = args.to_string();
    if args.len() > 300 {
        let mut end = 300;
        while !args.is_char_boundary(end) {
            end -= 1;
        }
        args.truncate(end);
        args.push('…');
    }
    jobs().push(Job {
        id,
        tool: tool.to_string(),
        args,
        started: Instant::now(),
        done: 0,
        total: 0,
        what: "",
        said: None,
        ended: None,
        result: None,
        given_up: false,
    });
}

/// `f` run as call `id`: what it reports with `progress` is that call's.
pub(crate) fn with<T>(id: u64, f: impl FnOnce() -> T) -> T {
    let before = CURRENT.with(|c| c.replace(Some(id)));
    let r = f();
    CURRENT.with(|c| c.set(before));
    r
}

/// How far the call running on this thread has got (nothing when no call
/// is: the command line).
pub(crate) fn progress(done: usize, total: usize, what: &'static str) {
    let Some(id) = CURRENT.with(|c| c.get()) else {
        return;
    };
    if let Some(j) = jobs().iter_mut().find(|j| j.id == id) {
        j.done = done;
        j.total = total;
        j.what = what;
    }
}

/// A line the call running on this thread says of how far it has got.
pub(crate) fn say(line: &str) {
    let Some(id) = CURRENT.with(|c| c.get()) else {
        return;
    };
    if let Some(j) = jobs().iter_mut().find(|j| j.id == id) {
        j.said = Some(line.trim().to_string());
    }
}

/// The client stopped waiting for call `id`.
pub(crate) fn give_up(id: u64) {
    if let Some(j) = jobs().iter_mut().find(|j| j.id == id) {
        j.given_up = true;
    }
}

/// Call `id` finished with this answer. Whether its client still waits.
pub(crate) fn end(id: u64, result: String) -> bool {
    let mut all = jobs();
    let mut waited = true;
    if let Some(j) = all.iter_mut().find(|j| j.id == id) {
        j.ended = Some(Instant::now());
        j.result = Some(result);
        waited = !j.given_up;
    }
    // Only the latest finished ones are kept.
    let ended = all.iter().filter(|j| j.ended.is_some()).count();
    if ended > KEEP_ENDED {
        let mut drop = ended - KEEP_ENDED;
        all.retain(|j| {
            if drop > 0 && j.ended.is_some() {
                drop -= 1;
                false
            } else {
                true
            }
        });
    }
    waited
}

/// The calls, the earliest first (the asking one left out: `except`).
pub(crate) fn list(except: Option<u64>) -> Vec<Job> {
    jobs()
        .iter()
        .filter(|j| Some(j.id) != except)
        .cloned()
        .collect()
}

/// The call this thread runs, if any.
pub(crate) fn current() -> Option<u64> {
    CURRENT.with(|c| c.get())
}
