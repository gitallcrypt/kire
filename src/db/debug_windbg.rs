//! WinDbg (`cdb.exe`) debugger backend for `src/db/debug.rs`.
//!
//! Drives Microsoft's command-line debugger `cdb.exe` over stdin/stdout pipes
//! using `.echo` sentinel markers for exact command framing and async stop
//! detection. Supports:
//! - Launching a local executable with arguments
//! - Attaching to a running process by PID (`-p <pid>`)
//! - Connecting to a remote WinDbg/`dbgsrv` server (`-remote tcp:...`)
//! - Opening a crash dump (`-z <file.dmp>`)
//! - Full WinDbg command relay (`k`, `lm`, `!peb`, `dt`, `u`, etc.)

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use super::{BpKind, ExecState, TargetArch};

pub type RegValues = Vec<(String, u64, u32)>;

static SENTINEL_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_sentinel(tag: &str) -> String {
    let n = SENTINEL_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("__KIRE_{tag}_{n}__")
}

/// How to start/attach a WinDbg (`cdb.exe`) session.
#[derive(Debug, Clone)]
pub enum WinDbgTarget {
    Launch { program: String, args: Vec<String> },
    Attach { pid: u32 },
    Remote { connection: String },
    Dump { path: String },
}

impl WinDbgTarget {
    pub fn display_label(&self) -> String {
        match self {
            Self::Launch { program, .. } => format!("cdb:{program}"),
            Self::Attach { pid } => format!("cdb:pid={pid}"),
            Self::Remote { connection } => format!("cdb:{connection}"),
            Self::Dump { path } => format!("cdb:dump={path}"),
        }
    }
}

/// Locate `cdb.exe` / `cdbX64.exe` on Windows (or use explicit override).
pub fn find_cdb_exe(explicit: Option<&str>) -> Result<PathBuf, String> {
    if let Some(p) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let pb = PathBuf::from(p);
        if pb.is_file() || !p.contains(['/', '\\']) {
            return Ok(pb);
        }
        return Err(format!("cdb executable not found at '{p}'"));
    }

    // 1. Check standard Windows SDK / WinDbg Store locations first.
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(&local).join(r"Microsoft\WindowsApps\cdbX64.exe"));
        candidates.push(PathBuf::from(&local).join(r"Microsoft\WindowsApps\cdbX86.exe"));
        candidates.push(PathBuf::from(&local).join(r"Microsoft\WindowsApps\cdb.exe"));
    }
    for root in [
        r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe",
        r"C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe",
        r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\cdb.exe",
        r"C:\Program Files\Windows Kits\10\Debuggers\x86\cdb.exe",
        r"C:\Program Files (x86)\Windows Kits\10\Debuggers\arm64\cdb.exe",
    ] {
        candidates.push(PathBuf::from(root));
    }
    for c in candidates {
        if c.is_file() {
            return Ok(c);
        }
    }

    // 2. Fallback to PATH lookup (`cdb.exe` / `cdbX64.exe`).
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            for name in ["cdb.exe", "cdbX64.exe", "cdb"] {
                let p = dir.join(name);
                if p.is_file() {
                    return Ok(p);
                }
            }
        }
    }

    Err(
        "cdb.exe not found; install WinDbg / Windows SDK Debugging Tools or pass `cdb_path`".into(),
    )
}

pub struct CdbConn {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    pub cdb_path: PathBuf,
    pub target: WinDbgTarget,
    pub target_pid: Option<u32>,
    next_bp_id: u32,
}

impl CdbConn {
    pub fn spawn(cdb_path: PathBuf, target: WinDbgTarget) -> Result<(Self, String), String> {
        let mut cmd = Command::new(&cdb_path);
        match &target {
            WinDbgTarget::Launch { program, args } => {
                // -G ignores final breakpoint at exit; stop at initial breakpoint.
                cmd.arg("-G").arg(program).args(args);
            }
            WinDbgTarget::Attach { pid } => {
                cmd.arg("-G").arg("-p").arg(pid.to_string());
            }
            WinDbgTarget::Remote { connection } => {
                cmd.arg("-remote").arg(connection);
            }
            WinDbgTarget::Dump { path } => {
                cmd.arg("-z").arg(path);
            }
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to launch {}: {e}", cdb_path.display()))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "cdb stdin unavailable".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "cdb stdout unavailable".to_string())?;

        let mut conn = Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            cdb_path,
            target,
            target_pid: None,
            next_bp_id: 0,
        };

        // Wait for initial prompt using a sentinel `.echo`.
        let banner = conn.run_cmd("")?;
        // Capture debuggee PID for interrupt (`DebugBreakProcess`) on Windows.
        if let Ok(proc_info) = conn.run_cmd("|.") {
            conn.target_pid = parse_cdb_pid(&proc_info);
        }
        Ok((conn, banner))
    }

    pub fn alloc_bp_id(&mut self) -> u32 {
        let id = self.next_bp_id;
        self.next_bp_id = self.next_bp_id.wrapping_add(1);
        id
    }

    /// Run a synchronous WinDbg command and collect all output up to the sentinel.
    pub fn run_cmd(&mut self, cmd: &str) -> Result<String, String> {
        let sentinel = next_sentinel("END");
        let payload = if cmd.trim().is_empty() {
            format!(".echo {sentinel}\n")
        } else {
            format!("{cmd}\n.echo {sentinel}\n")
        };
        self.stdin
            .write_all(payload.as_bytes())
            .map_err(|e| format!("cdb write: {e}"))?;
        self.stdin.flush().map_err(|e| format!("cdb flush: {e}"))?;

        let mut out = String::new();
        let mut line = String::new();
        loop {
            line.clear();
            let n = self
                .stdout
                .read_line(&mut line)
                .map_err(|e| format!("cdb read: {e}"))?;
            if n == 0 {
                return Err("cdb process exited unexpectedly".into());
            }
            if line.contains(&sentinel) {
                break;
            }
            out.push_str(&strip_cdb_prompt(&line));
        }
        Ok(out)
    }

    /// Start an asynchronous execution command (`g`, `t`, `p`, `gu`, `g 0x...`)
    /// and queue a stop sentinel that `cdb` will echo the moment the target stops.
    pub fn start_async(&mut self, cmd: &str) -> Result<String, String> {
        let sentinel = next_sentinel("STOP");
        let payload = format!("{cmd}\n.echo {sentinel}\n");
        self.stdin
            .write_all(payload.as_bytes())
            .map_err(|e| format!("cdb write: {e}"))?;
        self.stdin.flush().map_err(|e| format!("cdb flush: {e}"))?;
        Ok(sentinel)
    }

    /// Read one line from `cdb` stdout (used by the background run reader).
    pub fn read_line(&mut self, buf: &mut String) -> Result<usize, String> {
        buf.clear();
        self.stdout
            .read_line(buf)
            .map_err(|e| format!("cdb read: {e}"))
    }

    pub fn read_regs(&mut self) -> Result<(RegValues, Option<TargetArch>), String> {
        let out = self.run_cmd("r")?;
        Ok(parse_cdb_regs(&out))
    }

    pub fn write_reg(&mut self, name: &str, value: u64) -> Result<(), String> {
        let out = self.run_cmd(&format!("r {name}={value:x}"))?;
        if out.to_ascii_lowercase().contains("error") {
            return Err(format!("register write failed: {}", out.trim()));
        }
        Ok(())
    }

    pub fn read_memory(&mut self, addr: u64, size: usize) -> Result<Vec<u8>, String> {
        let out = self.run_cmd(&format!("db 0x{addr:x} L{size:x}"))?;
        let bytes = parse_cdb_db(&out);
        if bytes.is_empty() && size > 0 {
            return Err(format!(
                "memory read failed at 0x{addr:x}: {}",
                out.trim()
            ));
        }
        Ok(bytes)
    }

    pub fn write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), String> {
        for (i, chunk) in data.chunks(32).enumerate() {
            let a = addr.wrapping_add((i * 32) as u64);
            let hex_bytes: String = chunk
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            let out = self.run_cmd(&format!("eb 0x{a:x} {hex_bytes}"))?;
            if out.to_ascii_lowercase().contains("error")
                || out.to_ascii_lowercase().contains("memory access")
            {
                return Err(format!("memory write failed at 0x{a:x}: {}", out.trim()));
            }
        }
        Ok(())
    }

    pub fn set_bp(&mut self, bp_id: u32, kind: BpKind, addr: u64, size: u32) -> Result<(), String> {
        let sz = size.clamp(1, 8);
        let cmd = match kind {
            BpKind::Sw => format!("bp{bp_id} 0x{addr:x}"),
            BpKind::Hw => format!("ba{bp_id} e 1 0x{addr:x}"),
            BpKind::Write => format!("ba{bp_id} w {sz} 0x{addr:x}"),
            BpKind::Read | BpKind::Access => format!("ba{bp_id} r {sz} 0x{addr:x}"),
        };
        let out = self.run_cmd(&cmd)?;
        let low = out.to_ascii_lowercase();
        if low.contains("error") || low.contains("couldn't resolve") || low.contains("unable to") {
            return Err(format!("set breakpoint failed: {}", out.trim()));
        }
        Ok(())
    }

    pub fn remove_bp(&mut self, bp_id: u32) -> Result<(), String> {
        let _ = self.run_cmd(&format!("bc {bp_id}"))?;
        Ok(())
    }

    pub fn list_modules(&mut self) -> Vec<(String, u64)> {
        self.run_cmd("lm")
            .map(|o| parse_cdb_modules(&o))
            .unwrap_or_default()
    }

    pub fn list_threads(&mut self) -> (Vec<String>, Option<String>) {
        self.run_cmd("~")
            .map(|o| parse_cdb_threads(&o))
            .unwrap_or_default()
    }

    pub fn select_thread(&mut self, tid: &str) -> Result<(), String> {
        let out = self.run_cmd(&format!("~{tid}s"))?;
        if out.to_ascii_lowercase().contains("illegal thread")
            || out.to_ascii_lowercase().contains("error")
        {
            return Err(format!("select thread {tid} failed: {}", out.trim()));
        }
        Ok(())
    }

    pub fn detach_and_close(mut self) {
        let _ = self.stdin.write_all(b".detach\nq\n");
        let _ = self.stdin.flush();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Break into a running debuggee process on Windows using `DebugBreakProcess`.
#[cfg(windows)]
pub fn interrupt_process(pid: u32) -> Result<(), String> {
    const PROCESS_ALL_ACCESS: u32 = 0x001F_0FFF;
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
        fn DebugBreakProcess(process: *mut core::ffi::c_void) -> i32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }
    unsafe {
        let h = OpenProcess(PROCESS_ALL_ACCESS, 0, pid);
        if h.is_null() {
            return Err(format!("OpenProcess({pid}) failed"));
        }
        let ok = DebugBreakProcess(h);
        CloseHandle(h);
        if ok == 0 {
            return Err(format!("DebugBreakProcess({pid}) failed"));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn interrupt_process(_pid: u32) -> Result<(), String> {
    Err("WinDbg process interrupt is only supported on Windows".into())
}

// ---------------------------------------------------------------------------
// Output parsers (pure functions, unit-tested)
// ---------------------------------------------------------------------------

/// Strip leading `0:000> ` or `0:000:x86> ` prompt prefixes from a `cdb` line.
fn strip_cdb_prompt(line: &str) -> String {
    let mut s = line;
    while let Some(pos) = s.find("> ") {
        let prefix = &s[..pos];
        if !prefix.is_empty()
            && prefix.len() <= 20
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b' ' | b'_' | b'.'))
            && prefix.contains(':')
        {
            s = &s[pos + 2..];
        } else {
            break;
        }
    }
    s.to_string()
}

/// Parse a WinDbg hex address/value that may contain a 64-bit backtick separator
/// (e.g. `00007ff6\`12340000`).
pub fn parse_windbg_hex(s: &str) -> Option<u64> {
    let clean: String = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim())
        .chars()
        .filter(|&c| c != '`')
        .collect();
    if clean.is_empty() || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(&clean, 16).ok()
}

/// Parse WinDbg `r` output into `(registers, detected_arch)`.
pub fn parse_cdb_regs(output: &str) -> (RegValues, Option<TargetArch>) {
    let mut regs = Vec::new();
    let mut arch = None;
    for line in output.lines() {
        let trimmed = line.trim();
        // Skip disassembly preview line (`00007ff6`12341000 4883ec28 sub rsp,28h`)
        if trimmed.is_empty() || !trimmed.contains('=') {
            continue;
        }
        for tok in trimmed.split_whitespace() {
            let Some((name, val_s)) = tok.split_once('=') else {
                continue;
            };
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                continue;
            }
            let Some(val) = parse_windbg_hex(val_s) else {
                continue;
            };
            let clean_len = val_s.bytes().filter(|b| b.is_ascii_hexdigit()).count();
            let bits = if clean_len > 8 {
                64
            } else if clean_len > 4 {
                32
            } else {
                16
            };
            match name {
                "rip" => arch = Some(TargetArch::X86_64),
                "eip" => arch = Some(TargetArch::X86),
                "pc" => arch = Some(TargetArch::Aarch64),
                _ => {}
            }
            regs.push((name.to_string(), val, bits));
        }
    }
    (regs, arch)
}

/// Parse WinDbg `lm` output into `(module_name, base_addr)` pairs.
pub fn parse_cdb_modules(output: &str) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some(start_s) = parts.next() else {
            continue;
        };
        let Some(end_s) = parts.next() else {
            continue;
        };
        let Some(name) = parts.next() else {
            continue;
        };
        if let (Some(start), Some(_end)) = (parse_windbg_hex(start_s), parse_windbg_hex(end_s)) {
            out.push((name.to_string(), start));
        }
    }
    out
}

/// Parse WinDbg `db` hex dump output into raw bytes.
pub fn parse_cdb_db(output: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some(addr_tok) = parts.next() else {
            continue;
        };
        if parse_windbg_hex(addr_tok).is_none() {
            continue;
        }
        // Up to 16 hex byte tokens follow; the 8th/9th may be joined by `-` (e.g. `48-89`).
        let mut count = 0usize;
        for tok in parts {
            if count >= 16 {
                break;
            }
            if tok.len() == 5 && tok.as_bytes()[2] == b'-' {
                if let (Ok(a), Ok(b)) = (
                    u8::from_str_radix(&tok[..2], 16),
                    u8::from_str_radix(&tok[3..5], 16),
                ) {
                    out.push(a);
                    out.push(b);
                    count += 2;
                    continue;
                }
                break;
            }
            if tok.len() == 2
                && let Ok(v) = u8::from_str_radix(tok, 16)
            {
                out.push(v);
                count += 1;
            } else {
                break;
            }
        }
    }
    out
}

/// Parse WinDbg `~` thread list into `(thread_ids, current_thread)`.
pub fn parse_cdb_threads(output: &str) -> (Vec<String>, Option<String>) {
    let mut threads = Vec::new();
    let mut current = None;
    for line in output.lines() {
        let trimmed = line.trim_start();
        let (is_cur, rest) = if let Some(r) = trimmed.strip_prefix('.') {
            (true, r.trim_start())
        } else if let Some(r) = trimmed.strip_prefix('#') {
            (false, r.trim_start())
        } else {
            (false, trimmed)
        };
        let Some(id_tok) = rest.split_whitespace().next() else {
            continue;
        };
        if !id_tok.is_empty() && id_tok.bytes().all(|b| b.is_ascii_digit()) {
            threads.push(id_tok.to_string());
            if is_cur {
                current = Some(id_tok.to_string());
            }
        }
    }
    (threads, current)
}

/// Parse debuggee PID from `|.` output (e.g. `.  0  id: 1a2c  create  name: app.exe`).
pub fn parse_cdb_pid(output: &str) -> Option<u32> {
    let pos = output.find("id:")?;
    let tok = output[pos + 3..].split_whitespace().next()?;
    u32::from_str_radix(tok.trim(), 16).ok()
}

/// Infer stop state and human-readable stop reason from `cdb` output captured
/// between starting execution (`g`/`t`/`p`) and hitting the stop sentinel.
pub fn parse_cdb_stop_reason(output: &str) -> (ExecState, String) {
    let low = output.to_ascii_lowercase();
    if low.contains("ntterminateprocess")
        || low.contains("process exited")
        || low.contains("no debuggee")
    {
        return (ExecState::Exited, "process exited".into());
    }
    for line in output.lines().rev() {
        let t = line.trim();
        let tl = t.to_ascii_lowercase();
        if tl.contains("breakpoint") && tl.contains("hit") {
            return (ExecState::Stopped, t.to_string());
        }
        if tl.contains("access violation")
            || tl.contains("exception")
            || tl.contains("break instruction")
        {
            return (ExecState::Stopped, t.to_string());
        }
    }
    (ExecState::Stopped, "stopped".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cdb_registers_modules_memory_and_threads() {
        let r_out = "\
rax=000000000000002a rbx=0000000000000000 rcx=00007ff612340000
rdx=0000000000000001 rsi=0000000000000000 rdi=0000000000000000
rip=00007ff612341040 rsp=000000100000ff00 rbp=000000100000ff20
efl=00000246
00007ff6`12341040 90              nop
";
        let (regs, arch) = parse_cdb_regs(r_out);
        assert_eq!(arch, Some(TargetArch::X86_64));
        assert!(regs.iter().any(|r| r.0 == "rax" && r.1 == 0x2a && r.2 == 64));
        assert!(regs.iter().any(|r| r.0 == "rip" && r.1 == 0x7ff6_1234_1040));

        let lm_out = "\
start             end                 module name
00007ff6`12340000 00007ff6`12350000   app        (deferred)
00007ff9`a0000000 00007ff9`a01f0000   ntdll      (pdb symbols)
";
        let mods = parse_cdb_modules(lm_out);
        assert_eq!(
            mods,
            vec![
                ("app".to_string(), 0x7ff6_1234_0000),
                ("ntdll".to_string(), 0x7ff9_a000_0000),
            ]
        );

        let db_out = "\
00007ff6`12341040  de ad be ef 90 90 90 90-48 89 e5 c3 00 01 02 03  ........H.......
";
        assert_eq!(
            parse_cdb_db(db_out),
            vec![
                0xde, 0xad, 0xbe, 0xef, 0x90, 0x90, 0x90, 0x90, 0x48, 0x89, 0xe5, 0xc3, 0x00, 0x01,
                0x02, 0x03
            ]
        );

        let t_out = "\
.  0  Id: 1a2c.1b00 Suspend: 1 Teb: 00000010`00001000 Unfrozen
   1  Id: 1a2c.1b04 Suspend: 1 Teb: 00000010`00003000 Unfrozen
";
        let (tids, cur) = parse_cdb_threads(t_out);
        assert_eq!(tids, vec!["0".to_string(), "1".to_string()]);
        assert_eq!(cur.as_deref(), Some("0"));
        assert_eq!(parse_cdb_pid(".  0\tid: 1a2c\tcreate\tname: app.exe"), Some(0x1a2c));
    }
}
