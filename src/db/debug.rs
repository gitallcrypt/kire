//! Live debugger integration via the GDB Remote Serial Protocol (RSP).
//!
//! Shared by both the web viewer (`serve.rs`, `/api/debug/*`) and MCP
//! (`mcp.rs`, `debug_*` tools): one `DebugManager` holds the active TCP
//! session so a human in the browser and an AI agent over MCP see and
//! control the exact same target.
//!
//! While the target is running (`continue`, `step_over`, `step_out`,
//! `run_to`), a dedicated background reader thread listens on the RSP socket
//! for pushed stop-reply packets (`T`/`S`/`W`/`X`) and console output (`O`),
//! updates the shared state, increments `event_seq`, and wakes `Condvar`
//! waiters immediately (powering both browser long-polling and MCP
//! `debug_status` / `debug_control` timeouts).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use serde_json::{Value, json};

#[path = "debug_windbg.rs"]
mod windbg;

const MAX_LOG_LINES: usize = 200;
const MEM_CHUNK: usize = 2048;

/// Register descriptor (either parsed from `target.xml` or built-in fallback).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegDesc {
    pub name: String,
    pub regnum: usize,
    pub bits: u32,
    pub offset_bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetArch {
    X86_64,
    X86,
    Aarch64,
    Arm32,
    Mips32,
}

impl TargetArch {
    pub fn from_name(s: &str) -> Self {
        let low = s.to_ascii_lowercase();
        if low.contains("x86-64") || low.contains("x86_64") || low.contains("amd64") {
            Self::X86_64
        } else if low.contains("aarch64") || low.contains("arm64") {
            Self::Aarch64
        } else if low.contains("arm") {
            Self::Arm32
        } else if low.contains("mips") {
            Self::Mips32
        } else if low.contains("i386") || low.contains("x86") {
            Self::X86
        } else {
            Self::X86_64
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::X86 => "x86",
            Self::Aarch64 => "aarch64",
            Self::Arm32 => "arm32",
            Self::Mips32 => "mips32",
        }
    }

    pub fn ptr_bytes(self) -> usize {
        match self {
            Self::X86_64 | Self::Aarch64 => 8,
            Self::X86 | Self::Arm32 | Self::Mips32 => 4,
        }
    }

    pub fn pc_name(self) -> &'static str {
        match self {
            Self::X86_64 => "rip",
            Self::X86 => "eip",
            Self::Aarch64 | Self::Arm32 | Self::Mips32 => "pc",
        }
    }

    pub fn sp_name(self) -> &'static str {
        match self {
            Self::X86_64 => "rsp",
            Self::X86 => "esp",
            Self::Aarch64 | Self::Arm32 => "sp",
            Self::Mips32 => "sp",
        }
    }

    pub fn sw_bp_kind(self) -> u32 {
        match self {
            Self::X86_64 | Self::X86 => 1,
            Self::Aarch64 | Self::Arm32 | Self::Mips32 => 4,
        }
    }

    pub fn fallback_regs(self) -> Vec<RegDesc> {
        let specs: &[(&str, u32)] = match self {
            Self::X86_64 => &[
                ("rax", 64), ("rbx", 64), ("rcx", 64), ("rdx", 64),
                ("rsi", 64), ("rdi", 64), ("rbp", 64), ("rsp", 64),
                ("r8", 64), ("r9", 64), ("r10", 64), ("r11", 64),
                ("r12", 64), ("r13", 64), ("r14", 64), ("r15", 64),
                ("rip", 64), ("eflags", 32), ("cs", 32), ("ss", 32),
                ("ds", 32), ("es", 32), ("fs", 32), ("gs", 32),
            ],
            Self::X86 => &[
                ("eax", 32), ("ecx", 32), ("edx", 32), ("ebx", 32),
                ("esp", 32), ("ebp", 32), ("esi", 32), ("edi", 32),
                ("eip", 32), ("eflags", 32), ("cs", 32), ("ss", 32),
                ("ds", 32), ("es", 32), ("fs", 32), ("gs", 32),
            ],
            Self::Aarch64 => &[
                ("x0", 64), ("x1", 64), ("x2", 64), ("x3", 64),
                ("x4", 64), ("x5", 64), ("x6", 64), ("x7", 64),
                ("x8", 64), ("x9", 64), ("x10", 64), ("x11", 64),
                ("x12", 64), ("x13", 64), ("x14", 64), ("x15", 64),
                ("x16", 64), ("x17", 64), ("x18", 64), ("x19", 64),
                ("x20", 64), ("x21", 64), ("x22", 64), ("x23", 64),
                ("x24", 64), ("x25", 64), ("x26", 64), ("x27", 64),
                ("x28", 64), ("x29", 64), ("x30", 64), ("sp", 64),
                ("pc", 64), ("cpsr", 32),
            ],
            Self::Arm32 => &[
                ("r0", 32), ("r1", 32), ("r2", 32), ("r3", 32),
                ("r4", 32), ("r5", 32), ("r6", 32), ("r7", 32),
                ("r8", 32), ("r9", 32), ("r10", 32), ("r11", 32),
                ("r12", 32), ("sp", 32), ("lr", 32), ("pc", 32),
            ],
            Self::Mips32 => &[
                ("zero", 32), ("at", 32), ("v0", 32), ("v1", 32),
                ("a0", 32), ("a1", 32), ("a2", 32), ("a3", 32),
                ("t0", 32), ("t1", 32), ("t2", 32), ("t3", 32),
                ("t4", 32), ("t5", 32), ("t6", 32), ("t7", 32),
                ("s0", 32), ("s1", 32), ("s2", 32), ("s3", 32),
                ("s4", 32), ("s5", 32), ("s6", 32), ("s7", 32),
                ("t8", 32), ("t9", 32), ("k0", 32), ("k1", 32),
                ("gp", 32), ("sp", 32), ("fp", 32), ("ra", 32),
                ("sr", 32), ("lo", 32), ("hi", 32), ("bad", 32),
                ("cause", 32), ("pc", 32),
            ],
        };
        let mut out = Vec::with_capacity(specs.len());
        let mut off = 0usize;
        for (i, &(name, bits)) in specs.iter().enumerate() {
            out.push(RegDesc {
                name: name.to_string(),
                regnum: i,
                bits,
                offset_bytes: off,
            });
            off += (bits as usize).div_ceil(8);
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpKind {
    Sw,
    Hw,
    Write,
    Read,
    Access,
}

impl BpKind {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "" | "sw" | "software" => Ok(Self::Sw),
            "hw" | "hardware" => Ok(Self::Hw),
            "write" | "w" => Ok(Self::Write),
            "read" | "r" => Ok(Self::Read),
            "access" | "rw" => Ok(Self::Access),
            other => Err(format!("unknown breakpoint kind '{other}' (use sw, hw, write, read, access)")),
        }
    }

    pub fn rsp_code(self) -> u8 {
        match self {
            Self::Sw => 0,
            Self::Hw => 1,
            Self::Write => 2,
            Self::Read => 3,
            Self::Access => 4,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sw => "sw",
            Self::Hw => "hw",
            Self::Write => "write",
            Self::Read => "read",
            Self::Access => "access",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Breakpoint {
    pub static_addr: u64,
    pub runtime_addr: u64,
    pub kind: BpKind,
    pub size: u32,
    pub bp_id: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecState {
    Stopped,
    Running,
    Exited,
}

impl ExecState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Running => "running",
            Self::Exited => "exited",
        }
    }
}

// ---------------------------------------------------------------------------
// GDB Remote Serial Protocol (RSP) wire framing
// ---------------------------------------------------------------------------

fn rsp_checksum(body: &[u8]) -> u8 {
    body.iter().fold(0u8, |acc, &b| acc.wrapping_add(b))
}

/// Frame an outgoing RSP packet: `$<escaped-body>#<2-hex-checksum>`.
pub fn frame_packet(body: &[u8]) -> Vec<u8> {
    let mut escaped = Vec::with_capacity(body.len() + 8);
    for &b in body {
        if matches!(b, b'$' | b'#' | b'}' | b'*') {
            escaped.push(b'}');
            escaped.push(b ^ 0x20);
        } else {
            escaped.push(b);
        }
    }
    let sum = rsp_checksum(&escaped);
    let mut out = Vec::with_capacity(escaped.len() + 4);
    out.push(b'$');
    out.extend_from_slice(&escaped);
    out.push(b'#');
    out.extend_from_slice(format!("{sum:02x}").as_bytes());
    out
}

/// Unescape `}` bytes and expand GDB RSP RLE (`<prev>*<n>`) in a received payload.
pub fn decode_payload(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let b = raw[i];
        if b == b'}' && i + 1 < raw.len() {
            out.push(raw[i + 1] ^ 0x20);
            i += 2;
        } else if b == b'*' && i + 1 < raw.len() && !out.is_empty() {
            let count = (raw[i + 1] as usize).saturating_sub(29);
            let prev = *out.last().unwrap();
            for _ in 0..count {
                out.push(prev);
            }
            i += 2;
        } else {
            out.push(b);
            i += 1;
        }
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("hex string must have an even number of digits".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for chunk in clean.as_bytes().as_chunks::<2>().0 {
        let pair = std::str::from_utf8(chunk).map_err(|_| "invalid hex".to_string())?;
        let v = u8::from_str_radix(pair, 16).map_err(|_| format!("invalid hex byte '{pair}'"))?;
        out.push(v);
    }
    Ok(out)
}

fn hex_decode_g(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("hex string must have an even number of digits".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for chunk in clean.as_bytes().as_chunks::<2>().0 {
        let pair = std::str::from_utf8(chunk).map_err(|_| "invalid hex".to_string())?;
        if pair.eq_ignore_ascii_case("xx") {
            out.push(0);
        } else {
            let v =
                u8::from_str_radix(pair, 16).map_err(|_| format!("invalid hex byte '{pair}'"))?;
            out.push(v);
        }
    }
    Ok(out)
}

fn parse_hex_u64(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    u64::from_str_radix(t, 16).map_err(|_| format!("invalid hex number '{s}'"))
}

struct RspConn {
    stream: TcpStream,
    no_ack: bool,
    buf: Vec<u8>,
}

impl RspConn {
    fn connect(host: &str, port: u16) -> Result<Self, String> {
        let addr_str = format!("{host}:{port}");
        let addrs: Vec<SocketAddr> = addr_str
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve {addr_str}: {e}"))?
            .collect();
        let addr = *addrs
            .first()
            .ok_or_else(|| format!("no address resolved for {addr_str}"))?;
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .map_err(|e| format!("connect {addr_str}: {e}"))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        Ok(Self {
            stream,
            no_ack: false,
            buf: Vec::new(),
        })
    }

    fn send_raw(&mut self, body: &[u8]) -> Result<(), String> {
        let pkt = frame_packet(body);
        for _ in 0..3 {
            self.stream
                .write_all(&pkt)
                .map_err(|e| format!("rsp write: {e}"))?;
            let _ = self.stream.flush();
            if self.no_ack {
                return Ok(());
            }
            match self.read_byte()? {
                b'+' => return Ok(()),
                b'-' => continue,
                other => {
                    // Some stubs skip '+' and start '$' immediately.
                    self.buf.insert(0, other);
                    return Ok(());
                }
            }
        }
        Err("target rejected RSP packet after 3 retries".into())
    }

    fn read_byte(&mut self) -> Result<u8, String> {
        if !self.buf.is_empty() {
            return Ok(self.buf.remove(0));
        }
        let mut b = [0u8; 1];
        self.stream
            .read_exact(&mut b)
            .map_err(|e| format!("rsp read: {e}"))?;
        Ok(b[0])
    }

    /// Read one `$payload#cc` packet. Returns `Ok(None)` on read timeout when
    /// `allow_timeout` is true (used by the background stop-reply reader).
    fn recv_packet(&mut self, allow_timeout: bool) -> Result<Option<Vec<u8>>, String> {
        // Wait for '$'
        loop {
            let b = if !self.buf.is_empty() {
                self.buf.remove(0)
            } else {
                let mut tmp = [0u8; 1];
                match self.stream.read(&mut tmp) {
                    Ok(0) => return Err("debugger connection closed".into()),
                    Ok(_) => tmp[0],
                    Err(e)
                        if allow_timeout
                            && matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                    {
                        return Ok(None);
                    }
                    Err(e) => return Err(format!("rsp read: {e}")),
                }
            };
            if b == b'$' {
                break;
            }
        }
        let mut raw = Vec::new();
        loop {
            let b = self.read_byte()?;
            if b == b'#' {
                break;
            }
            raw.push(b);
        }
        let c0 = self.read_byte()?;
        let c1 = self.read_byte()?;
        let cs_bytes = [c0, c1];
        let cs_str = std::str::from_utf8(&cs_bytes).unwrap_or("00");
        let want = u8::from_str_radix(cs_str, 16).unwrap_or(0);
        let got = rsp_checksum(&raw);
        if !self.no_ack {
            let ack = if got == want { b"+" } else { b"-" };
            let _ = self.stream.write_all(ack);
            let _ = self.stream.flush();
        }
        Ok(Some(decode_payload(&raw)))
    }

    fn exchange(&mut self, cmd: &str) -> Result<String, String> {
        self.send_raw(cmd.as_bytes())?;
        let bytes = self
            .recv_packet(false)?
            .ok_or_else(|| "timeout waiting for RSP reply".to_string())?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn qxfer_read_bytes(&mut self, object: &str, annex: &str) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut off = 0usize;
        for _ in 0..64 {
            let cmd = format!("qXfer:{object}:read:{annex}:{off:x},fff");
            self.send_raw(cmd.as_bytes()).ok()?;
            let bytes = self.recv_packet(false).ok()??;
            if bytes.is_empty() || bytes[0] == b'E' {
                return (!out.is_empty()).then_some(out);
            }
            let flag = bytes[0];
            let rest = &bytes[1..];
            out.extend_from_slice(rest);
            off += rest.len();
            if flag == b'l' || rest.is_empty() {
                break;
            }
        }
        (!out.is_empty()).then_some(out)
    }

    fn qxfer_read(&mut self, object: &str, annex: &str) -> Option<String> {
        self.qxfer_read_bytes(object, annex)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    fn read_memory(&mut self, addr: u64, size: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(size);
        let mut off = 0usize;
        while off < size {
            let n = (size - off).min(MEM_CHUNK);
            let reply = self.exchange(&format!("m{:x},{:x}", addr.wrapping_add(off as u64), n))?;
            if reply.is_empty() || reply.starts_with('E') {
                return Err(format!(
                    "memory read failed at 0x{:x} ({reply})",
                    addr.wrapping_add(off as u64)
                ));
            }
            let chunk = hex_decode(&reply)?;
            if chunk.is_empty() {
                break;
            }
            off += chunk.len();
            out.extend_from_slice(&chunk);
            if chunk.len() < n {
                break;
            }
        }
        Ok(out)
    }

    fn write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), String> {
        let mut off = 0usize;
        while off < data.len() {
            let n = (data.len() - off).min(MEM_CHUNK / 2);
            let slice = &data[off..off + n];
            let cmd = format!(
                "M{:x},{:x}:{}",
                addr.wrapping_add(off as u64),
                n,
                hex_encode(slice)
            );
            let reply = self.exchange(&cmd)?;
            if reply != "OK" {
                return Err(format!(
                    "memory write failed at 0x{:x} ({reply})",
                    addr.wrapping_add(off as u64)
                ));
            }
            off += n;
        }
        Ok(())
    }

    fn read_regs(&mut self, descs: &[RegDesc], big_endian: bool) -> Result<Vec<(String, u64, u32)>, String> {
        let reply = self.exchange("g")?;
        if reply.is_empty() || reply.starts_with('E') {
            return Err(format!("register read failed ({reply})"));
        }
        let raw = hex_decode_g(&reply)?;
        let mut out = Vec::with_capacity(descs.len());
        for d in descs {
            let sz = (d.bits as usize).div_ceil(8);
            if sz == 0 || sz > 8 || d.offset_bytes + sz > raw.len() {
                continue;
            }
            let slice = &raw[d.offset_bytes..d.offset_bytes + sz];
            let mut buf = [0u8; 8];
            if big_endian {
                buf[8 - sz..].copy_from_slice(slice);
                out.push((d.name.clone(), u64::from_be_bytes(buf), d.bits));
            } else {
                buf[..sz].copy_from_slice(slice);
                out.push((d.name.clone(), u64::from_le_bytes(buf), d.bits));
            }
        }
        Ok(out)
    }

    fn write_reg(
        &mut self,
        desc: &RegDesc,
        value: u64,
        big_endian: bool,
    ) -> Result<(), String> {
        let sz = (desc.bits as usize).div_ceil(8).clamp(1, 8);
        let bytes = if big_endian {
            let b = value.to_be_bytes();
            b[8 - sz..].to_vec()
        } else {
            let b = value.to_le_bytes();
            b[..sz].to_vec()
        };
        let cmd = format!("P{:x}={}", desc.regnum, hex_encode(&bytes));
        let reply = self.exchange(&cmd)?;
        if reply == "OK" {
            return Ok(());
        }
        // Fallback: read-modify-write via `g`/`G` if stub doesn't implement `P`.
        let g = self.exchange("g")?;
        let mut raw = hex_decode(&g)?;
        if desc.offset_bytes + sz > raw.len() {
            return Err(format!("register '{}' out of g-packet bounds", desc.name));
        }
        raw[desc.offset_bytes..desc.offset_bytes + sz].copy_from_slice(&bytes);
        let reply2 = self.exchange(&format!("G{}", hex_encode(&raw)))?;
        if reply2 != "OK" {
            return Err(format!("register write failed ({reply2})"));
        }
        Ok(())
    }

    fn set_bp(&mut self, kind: BpKind, addr: u64, size: u32) -> Result<(), String> {
        let cmd = format!("Z{},{:x},{:x}", kind.rsp_code(), addr, size);
        let reply = self.exchange(&cmd)?;
        if reply == "OK" {
            Ok(())
        } else if reply.is_empty() {
            Err(format!("target does not support {} breakpoints/watchpoints", kind.as_str()))
        } else {
            Err(format!("set breakpoint failed ({reply})"))
        }
    }

    fn remove_bp(&mut self, kind: BpKind, addr: u64, size: u32) -> Result<(), String> {
        let cmd = format!("z{},{:x},{:x}", kind.rsp_code(), addr, size);
        let reply = self.exchange(&cmd)?;
        if reply == "OK" || reply.is_empty() {
            Ok(())
        } else {
            Err(format!("remove breakpoint failed ({reply})"))
        }
    }

    fn monitor_command(&mut self, text: &str) -> Result<String, String> {
        let cmd = format!("qRcmd,{}", hex_encode(text.as_bytes()));
        self.send_raw(cmd.as_bytes())?;
        let mut out = String::new();
        for _ in 0..256 {
            let bytes = self
                .recv_packet(false)?
                .ok_or_else(|| "timeout waiting for monitor reply".to_string())?;
            let reply = String::from_utf8_lossy(&bytes).into_owned();
            if reply == "OK" {
                break;
            }
            if reply.is_empty() {
                return Err("target does not support qRcmd (monitor) commands".into());
            }
            if reply.starts_with('E') {
                return Err(format!("monitor command error ({reply})"));
            }
            if let Some(hex_chunk) = reply.strip_prefix('O') {
                if let Ok(decoded) = hex_decode(hex_chunk) {
                    out.push_str(&String::from_utf8_lossy(&decoded));
                }
            } else if let Ok(decoded) = hex_decode(&reply) {
                out.push_str(&String::from_utf8_lossy(&decoded));
                break;
            } else {
                out.push_str(&reply);
                break;
            }
        }
        Ok(out)
    }

    fn list_threads(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        let mut cmd = "qfThreadInfo";
        for _ in 0..32 {
            let Ok(reply) = self.exchange(cmd) else {
                break;
            };
            if let Some(rest) = reply.strip_prefix('m') {
                for tid in rest.split(',').filter(|t| !t.is_empty()) {
                    out.push(tid.to_string());
                }
                cmd = "qsThreadInfo";
            } else {
                break;
            }
        }
        out
    }

    fn current_thread(&mut self) -> Option<String> {
        let reply = self.exchange("qC").ok()?;
        reply.strip_prefix("QC").map(str::to_string)
    }
}

/// Extract an XML attribute `key="value"` from a tag fragment.
fn xml_attr<'a>(tag: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("{key}=\"");
    let pos = tag.find(&pat)?;
    let rest = &tag[pos + pat.len()..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Parse `<reg name="..." bitsize="..." [regnum="..."]/>` elements from GDB
/// target description XML into `RegDesc`s (keeping only integer/PC/flag
/// registers up to 64 bits so `g`-packet offsets stay accurate).
pub fn parse_target_xml_regs(xml: &str) -> Vec<RegDesc> {
    let mut out = Vec::new();
    let mut next_regnum = 0usize;
    let mut offset_bytes = 0usize;
    let mut rest = xml;
    while let Some(pos) = rest.find("<reg ") {
        rest = &rest[pos + 5..];
        let Some(end) = rest.find('>') else { break };
        let tag = &rest[..end];
        rest = &rest[end + 1..];
        let Some(name) = xml_attr(tag, "name") else {
            continue;
        };
        let bits = xml_attr(tag, "bitsize")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(64);
        let regnum = xml_attr(tag, "regnum")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(next_regnum);
        next_regnum = regnum + 1;
        let sz = (bits as usize).div_ceil(8);
        if bits <= 64 {
            out.push(RegDesc {
                name: name.to_string(),
                regnum,
                bits,
                offset_bytes,
            });
        }
        offset_bytes += sz;
    }
    out
}

fn parse_target_xml_arch(xml: &str) -> Option<TargetArch> {
    let pos = xml.find("<architecture>")?;
    let rest = &xml[pos + "<architecture>".len()..];
    let end = rest.find("</architecture>")?;
    Some(TargetArch::from_name(&rest[..end]))
}

fn parse_target_xml_includes(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(pos) = rest.find("<xi:include ") {
        rest = &rest[pos + 12..];
        let Some(end) = rest.find('>') else { break };
        let tag = &rest[..end];
        rest = &rest[end + 1..];
        if let Some(href) = xml_attr(tag, "href") {
            out.push(href.to_string());
        }
    }
    out
}

fn parse_stop_reply(reply: &str) -> (ExecState, String, Option<String>) {
    if let Some(rest) = reply.strip_prefix('W') {
        let code = u32::from_str_radix(rest.get(..2).unwrap_or("0"), 16).unwrap_or(0);
        return (ExecState::Exited, format!("exited with code {code}"), None);
    }
    if let Some(rest) = reply.strip_prefix('X') {
        let sig = u32::from_str_radix(rest.get(..2).unwrap_or("0"), 16).unwrap_or(0);
        return (ExecState::Exited, format!("terminated by signal {sig}"), None);
    }
    if let Some(rest) = reply.strip_prefix('S') {
        let sig = u32::from_str_radix(rest.get(..2).unwrap_or("0"), 16).unwrap_or(0);
        return (ExecState::Stopped, signal_label(sig), None);
    }
    if let Some(rest) = reply.strip_prefix('T') {
        let sig = u32::from_str_radix(rest.get(..2).unwrap_or("0"), 16).unwrap_or(0);
        let mut reason = signal_label(sig);
        let mut thread = None;
        for kv in rest.get(2..).unwrap_or("").split(';') {
            if let Some((k, v)) = kv.split_once(':') {
                match k {
                    "thread" => thread = Some(v.to_string()),
                    "swbreak" => reason = "software breakpoint".into(),
                    "hwbreak" => reason = "hardware breakpoint".into(),
                    "watch" => reason = format!("write watchpoint at 0x{v}"),
                    "rwatch" => reason = format!("read watchpoint at 0x{v}"),
                    "awatch" => reason = format!("access watchpoint at 0x{v}"),
                    _ => {}
                }
            }
        }
        return (ExecState::Stopped, reason, thread);
    }
    (ExecState::Stopped, format!("stopped ({reply})"), None)
}

fn signal_label(sig: u32) -> String {
    match sig {
        2 => "SIGINT (interrupted)".into(),
        4 => "SIGILL".into(),
        5 => "SIGTRAP (breakpoint/step)".into(),
        6 => "SIGABRT".into(),
        7 => "SIGBUS".into(),
        8 => "SIGFPE".into(),
        11 => "SIGSEGV".into(),
        _ => format!("signal {sig}"),
    }
}

/// Parse `qOffsets` reply (`Text=HEX;Data=HEX;Bss=HEX` or `TextSeg=HEX`).
fn parse_qoffsets(reply: &str) -> Option<u64> {
    for part in reply.split(';') {
        if let Some(hex) = part
            .strip_prefix("Text=")
            .or_else(|| part.strip_prefix("TextSeg="))
            && let Ok(v) = u64::from_str_radix(hex.trim(), 16)
        {
            return Some(v);
        }
    }
    None
}

/// Parse Linux `auxv` (`qXfer:auxv:read`) for `AT_PHDR` (type 3) to recover
/// the page-aligned runtime load base of the main executable (works on PIE
/// binaries even at initial stop in `ld.so` when `qOffsets` is unsupported).
fn parse_auxv_base(bytes: &[u8], ptr_bytes: usize, big_endian: bool) -> Option<u64> {
    let read_word = |slice: &[u8]| -> u64 {
        let mut b = [0u8; 8];
        if big_endian {
            b[8 - ptr_bytes..].copy_from_slice(slice);
            u64::from_be_bytes(b)
        } else {
            b[..ptr_bytes].copy_from_slice(slice);
            u64::from_le_bytes(b)
        }
    };
    let stride = ptr_bytes * 2;
    for pair in bytes.chunks_exact(stride) {
        let kind = read_word(&pair[..ptr_bytes]);
        let val = read_word(&pair[ptr_bytes..]);
        if kind == 0 {
            break;
        }
        if kind == 3 && val >= 0x1000 {
            // AT_PHDR sits inside the first page of the ELF image (typically base + 0x40).
            return Some(val & !0xfff);
        }
    }
    None
}

/// Parse `qXfer:libraries-svr4:read` XML into `(name, base_addr)` modules.
fn parse_svr4_libraries(xml: &str) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(pos) = rest.find("<library ") {
        rest = &rest[pos + 9..];
        let Some(end) = rest.find('>') else { break };
        let tag = &rest[..end];
        rest = &rest[end + 1..];
        let name = xml_attr(tag, "name").unwrap_or("").to_string();
        let addr = xml_attr(tag, "l_addr")
            .and_then(|v| parse_hex_u64(v).ok())
            .unwrap_or(0);
        if !name.is_empty() || addr != 0 {
            out.push((name, addr));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Shared DebugSession & DebugManager
// ---------------------------------------------------------------------------

enum DebugBackend {
    Gdb(RspConn),
    WinDbg(windbg::CdbConn),
}

struct SessionInner {
    backend: &'static str,
    host: String,
    port: u16,
    binary_id: Option<i64>,
    binary_name: Option<String>,
    arch: TargetArch,
    big_endian: bool,
    static_base: u64,
    runtime_base: u64,
    slide: u64,
    state: ExecState,
    stop_reason: String,
    event_seq: u64,
    reg_descs: Vec<RegDesc>,
    regs: Vec<(String, u64, u32)>,
    prev_regs: HashMap<String, u64>,
    stack_words: Vec<(u64, u64)>,
    breakpoints: BTreeMap<u64, Breakpoint>,
    temp_bp: Option<(u64, u32)>,
    reinsert_bp: Option<Breakpoint>,
    threads: Vec<String>,
    current_thread: Option<String>,
    modules: Vec<(String, u64)>,
    program: Option<String>,
    args: Vec<String>,
    live_disasm: Vec<(u64, String, String)>,
    console: VecDeque<String>,
    /// `Some(conn)` when stopped and idle; `None` while the background reader
    /// thread owns the connection during `Running`.
    conn: Option<DebugBackend>,
}

impl SessionInner {
    fn to_runtime(&self, static_vma: u64) -> u64 {
        static_vma.wrapping_add(self.slide)
    }

    fn to_static(&self, runtime_va: u64) -> u64 {
        runtime_va.wrapping_sub(self.slide)
    }

    fn pc(&self) -> Option<u64> {
        let want = self.arch.pc_name();
        self.regs.iter().find(|r| r.0 == want).map(|r| r.1)
    }

    fn sp(&self) -> Option<u64> {
        let want = self.arch.sp_name();
        self.regs.iter().find(|r| r.0 == want).map(|r| r.1)
    }

    fn push_log(&mut self, line: impl Into<String>) {
        let line = line.into();
        if line.is_empty() {
            return;
        }
        if self.console.len() >= MAX_LOG_LINES {
            self.console.pop_front();
        }
        self.console.push_back(line);
    }

    fn refresh_stopped_state(&mut self) {
        let prev: HashMap<String, u64> = self.regs.iter().map(|r| (r.0.clone(), r.1)).collect();
        let descs = self.reg_descs.clone();
        let big = self.big_endian;
        let Some(conn) = self.conn.as_mut() else {
            return;
        };
        match conn {
            DebugBackend::Gdb(rsp) => {
                if let Some((tb_addr, tb_sz)) = self.temp_bp.take() {
                    let _ = rsp.remove_bp(BpKind::Sw, tb_addr, tb_sz);
                }
                if let Some(bp) = self.reinsert_bp.take()
                    && self.breakpoints.contains_key(&bp.static_addr)
                {
                    let _ = rsp.set_bp(bp.kind, bp.runtime_addr, bp.size);
                }
                if let Ok(regs) = rsp.read_regs(&descs, big) {
                    if !prev.is_empty() {
                        self.prev_regs = prev;
                    }
                    self.regs = regs;
                }
                let threads = rsp.list_threads();
                if !threads.is_empty() {
                    self.threads = threads;
                }
                if let Some(ct) = rsp.current_thread() {
                    self.current_thread = Some(ct);
                }
            }
            DebugBackend::WinDbg(cdb) => {
                if let Ok((regs, detected_arch)) = cdb.read_regs() {
                    if let Some(a) = detected_arch {
                        self.arch = a;
                    }
                    if !prev.is_empty() {
                        self.prev_regs = prev;
                    }
                    self.regs = regs;
                }
                let (threads, cur) = cdb.list_threads();
                if !threads.is_empty() {
                    self.threads = threads;
                }
                if cur.is_some() {
                    self.current_thread = cur;
                }
            }
        }
        let ptr_w = self.arch.ptr_bytes();
        self.stack_words.clear();
        let sp_name = self.arch.sp_name();
        let sp = self
            .regs
            .iter()
            .find(|r| r.0 == sp_name)
            .map(|r| r.1);
        let Some(conn) = self.conn.as_mut() else {
            return;
        };
        if let Some(sp) = sp
            && sp != 0
        {
            let mem_res = match conn {
                DebugBackend::Gdb(rsp) => rsp.read_memory(sp, ptr_w * 16),
                DebugBackend::WinDbg(cdb) => cdb.read_memory(sp, ptr_w * 16),
            };
            if let Ok(bytes) = mem_res {
                for (i, chunk) in bytes.chunks_exact(ptr_w).enumerate() {
                    let mut b = [0u8; 8];
                    let val = if big {
                        b[8 - ptr_w..].copy_from_slice(chunk);
                        u64::from_be_bytes(b)
                    } else {
                        b[..ptr_w].copy_from_slice(chunk);
                        u64::from_le_bytes(b)
                    };
                    self.stack_words
                        .push((sp.wrapping_add((i * ptr_w) as u64), val));
                }
            }
        }
        self.live_disasm.clear();
        let pc_name = self.arch.pc_name();
        let pc = self.regs.iter().find(|r| r.0 == pc_name).map(|r| r.1);
        if let Some(pc) = pc
            && pc != 0
        {
            let code_res = match conn {
                DebugBackend::Gdb(rsp) => rsp.read_memory(pc, 64),
                DebugBackend::WinDbg(cdb) => cdb.read_memory(pc, 64),
            };
            if let Ok(code) = code_res {
                self.live_disasm = disassemble_live_bytes(self.arch, pc, &code, 16);
            }
        }
        let _ = ptr_w;
    }
}

pub struct DebugSession {
    inner: Mutex<SessionInner>,
    cv: Condvar,
    interrupt_tx: Mutex<Option<TcpStream>>,
    cdb_target_pid: Mutex<Option<u32>>,
    closing: AtomicBool,
}

pub struct DebugManager {
    session: Mutex<Option<Arc<DebugSession>>>,
}

static MANAGER: OnceLock<DebugManager> = OnceLock::new();

pub fn manager() -> &'static DebugManager {
    MANAGER.get_or_init(|| DebugManager {
        session: Mutex::new(None),
    })
}

fn binary_info(conn: &Connection, binary_id: Option<i64>) -> (Option<i64>, Option<String>, TargetArch, u64) {
    let bid = binary_id.or_else(|| {
        conn.query_row("SELECT id FROM binaries ORDER BY id LIMIT 1", [], |r| r.get(0))
            .ok()
    });
    let Some(id) = bid else {
        return (None, None, TargetArch::X86_64, 0);
    };
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT name, arch FROM binaries WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    let (name, arch) = match row {
        Some((n, a)) => (Some(n), TargetArch::from_name(&a)),
        None => (None, TargetArch::X86_64),
    };
    let min_vma: u64 = conn
        .query_row(
            "SELECT MIN(vma) FROM sections WHERE binary_id = ?1 AND vma > 0",
            [id],
            |r| r.get::<_, Option<i64>>(0),
        )
        .ok()
        .flatten()
        .map(|v| v as u64)
        .unwrap_or(0);
    // PIE ELFs start below 0x10000 (base 0); fixed-base binaries use page-aligned base.
    let static_base = if min_vma < 0x10000 {
        0
    } else {
        min_vma & !0xffff
    };
    (Some(id), name, arch, static_base)
}

/// Parse an offset after `+` or `-` (defaults to hex, matching GDB/Kire conventions).
fn parse_offset_hex(s: &str) -> Result<u64, String> {
    parse_hex_u64(s)
}

/// Resolve a breakpoint / `run_to` target expression into `(static_addr, runtime_addr, label)`.
///
/// Accepts:
/// - Base-relative: `base+0x1234`, `base+1234`, `+0x1234`, `+1234`, `rva:1234`
/// - Symbol / function name (with optional `+0xoff` / `-0xoff`): `main`, `main+0x10`, `app!foo`
/// - Hex address: `0x401000`, `401000` (static by default, or runtime when `raw` is true)
fn resolve_debug_target(
    db: &Connection,
    g: &SessionInner,
    input: &str,
    raw: bool,
) -> Result<(u64, u64, String), String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("address or symbol is required".into());
    }

    // 1. Explicit base-relative forms: `base+OFF`, `+OFF`, `rva:OFF`
    let base_rel = s
        .strip_prefix("base+")
        .or_else(|| s.strip_prefix("BASE+"))
        .or_else(|| s.strip_prefix("rva:"))
        .or_else(|| s.strip_prefix("RVA:"))
        .or_else(|| s.strip_prefix('+'));
    if let Some(off_s) = base_rel {
        let off = parse_offset_hex(off_s)?;
        let st = g.static_base.wrapping_add(off);
        let rt = g.runtime_base.wrapping_add(off);
        return Ok((st, rt, format!("base+0x{off:x}")));
    }

    // 2. Explicit `0x...` hex address
    if s.starts_with("0x") || s.starts_with("0X") {
        let a = parse_hex_u64(s)?;
        return Ok(if raw {
            (g.to_static(a), a, format!("0x{a:x}"))
        } else {
            (a, g.to_runtime(a), format!("0x{a:x}"))
        });
    }

    // 3. Split optional trailing `+off` / `-off` for symbol expressions (e.g. `main+0x10`)
    let (sym_part, delta_sign, delta_val) = if let Some((lhs, rhs)) = s.rsplit_once('+')
        && !lhs.trim().is_empty()
        && let Ok(off) = parse_offset_hex(rhs)
    {
        (lhs.trim(), 1i8, off)
    } else if let Some((lhs, rhs)) = s.rsplit_once('-')
        && !lhs.trim().is_empty()
        && let Ok(off) = parse_offset_hex(rhs)
    {
        (lhs.trim(), -1i8, off)
    } else {
        (s, 0i8, 0u64)
    };

    // 4. Try resolving as a symbol / function name in the project DB.
    if let Some((base_addr, matched_name)) = lookup_symbol_addr(db, g.binary_id, sym_part) {
        let st = if delta_sign < 0 {
            base_addr.wrapping_sub(delta_val)
        } else {
            base_addr.wrapping_add(delta_val)
        };
        let rt = g.to_runtime(st);
        let desc = if delta_val == 0 {
            matched_name
        } else if delta_sign < 0 {
            format!("{matched_name}-0x{delta_val:x}")
        } else {
            format!("{matched_name}+0x{delta_val:x}")
        };
        return Ok((st, rt, desc));
    }

    // 5. Fallback: bare hex address (e.g. `401000`, `1040`)
    if delta_sign == 0
        && let Ok(a) = parse_hex_u64(s)
    {
        return Ok(if raw {
            (g.to_static(a), a, format!("0x{a:x}"))
        } else {
            (a, g.to_runtime(a), format!("0x{a:x}"))
        });
    }

    // 6. Helpful error with close symbol suggestions
    let suggestions = suggest_symbols(db, g.binary_id, sym_part);
    if suggestions.is_empty() {
        Err(format!(
            "cannot resolve '{s}' as a symbol, base+offset, or hex address"
        ))
    } else {
        Err(format!(
            "symbol '{sym_part}' not found; did you mean: {}?",
            suggestions.join(", ")
        ))
    }
}

fn lookup_symbol_addr(db: &Connection, binary_id: Option<i64>, sym: &str) -> Option<(u64, String)> {
    // Prefer exact matches in the attached binary's functions (including user renames & entry).
    if let Some(bid) = binary_id {
        let lbl = super::funcs::label("f");
        let sql = format!(
            "SELECT f.address, {lbl} FROM functions f \
             WHERE f.binary_id = ?1 AND (f.name = ?2 OR f.demangled = ?2 OR f.matched_name = ?2 OR {lbl} = ?2) \
             ORDER BY f.address LIMIT 1"
        );
        if let Ok((addr, name)) =
            db.query_row(&sql, rusqlite::params![bid, sym], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?))
            })
        {
            return Some((addr, name));
        }
        // Check symbols table in the attached binary (covers exports/data/non-function symbols).
        if let Ok((addr, name)) = db.query_row(
            "SELECT address, COALESCE(demangled, name) FROM symbols \
             WHERE binary_id = ?1 AND (name = ?2 OR demangled = ?2) AND address > 0 \
             ORDER BY address LIMIT 1",
            rusqlite::params![bid, sym],
            |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?)),
        ) {
            return Some((addr, name));
        }
    }
    // Fallback to project-wide function resolver (handles `binary!name`, qualified names, etc.).
    if let Ok(fid) = super::funcs::resolve(db, sym) {
        let lbl = super::funcs::label("f");
        let sql = format!("SELECT f.address, {lbl} FROM functions f WHERE f.id = ?1");
        if let Ok((addr, name)) = db.query_row(&sql, [fid], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?))
        }) {
            return Some((addr, name));
        }
    }
    None
}

fn suggest_symbols(db: &Connection, binary_id: Option<i64>, sym: &str) -> Vec<String> {
    let pat = format!("%{sym}%");
    let lbl = super::funcs::label("f");
    let sql = if binary_id.is_some() {
        format!(
            "SELECT {lbl} FROM functions f \
             WHERE f.binary_id = ?1 AND (f.name LIKE ?2 OR f.demangled LIKE ?2 OR {lbl} LIKE ?2) \
             ORDER BY length({lbl}) LIMIT 5"
        )
    } else {
        format!(
            "SELECT {lbl} FROM functions f \
             WHERE f.name LIKE ?1 OR f.demangled LIKE ?1 OR {lbl} LIKE ?1 \
             ORDER BY length({lbl}) LIMIT 5"
        )
    };
    let mut out = Vec::new();
    if let Ok(mut st) = db.prepare(&sql) {
        let map_row = |r: &rusqlite::Row<'_>| r.get::<_, String>(0);
        let rows = if let Some(bid) = binary_id {
            st.query_map(rusqlite::params![bid, pat], map_row)
        } else {
            st.query_map(rusqlite::params![pat], map_row)
        };
        if let Ok(rows) = rows {
            for r in rows.flatten() {
                if !out.contains(&r) {
                    out.push(r);
                }
            }
        }
    }
    out
}

fn resolve_location(conn: &Connection, binary_id: Option<i64>, static_addr: u64) -> Option<Value> {
    let bid = binary_id?;
    let lbl = super::funcs::label("f");
    let sql = format!(
        "SELECT f.id, f.address, f.size, CASE WHEN f.demangled IS NOT NULL AND f.demangled <> {lbl} THEN f.demangled ELSE {lbl} END \
         FROM functions f WHERE f.binary_id = ?1 AND f.address <= ?2 ORDER BY f.address DESC LIMIT 1"
    );
    if let Ok((fid, faddr, fsize, fname)) = conn.query_row(&sql, [bid, static_addr as i64], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)? as u64,
            r.get::<_, i64>(2)? as u64,
            r.get::<_, String>(3)?,
        ))
    }) {
        let off = static_addr.saturating_sub(faddr);
        let limit = if fsize > 0 { fsize } else { 0x10000 };
        if off < limit {
            let label = if off == 0 {
                fname.clone()
            } else {
                format!("{fname}+0x{off:x}")
            };
            return Some(json!({
                "function_id": fid,
                "function": fname,
                "offset": off,
                "label": label,
            }));
        }
    }
    None
}

fn snapshot_json(conn: &Connection, sess: &DebugSession) -> Value {
    let g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
    let runtime_pc = g.pc();
    let static_pc = runtime_pc.map(|p| g.to_static(p));
    let loc = static_pc.and_then(|sp| resolve_location(conn, g.binary_id, sp));
    let regs: Vec<Value> = g
        .regs
        .iter()
        .map(|(name, val, bits)| {
            let changed = g.prev_regs.get(name).is_some_and(|p| p != val);
            json!({
                "name": name,
                "value": val,
                "hex": format!("{val:x}"),
                "bits": bits,
                "changed": changed,
            })
        })
        .collect();
    let stack: Vec<Value> = g
        .stack_words
        .iter()
        .map(|&(addr, val)| {
            let static_val = g.to_static(val);
            let sym = resolve_location(conn, g.binary_id, static_val)
                .and_then(|v| v["label"].as_str().map(str::to_string));
            json!({
                "address": format!("{addr:x}"),
                "hex": format!("{val:x}"),
                "value": val,
                "symbol": sym,
            })
        })
        .collect();
    let bps: Vec<Value> = g
        .breakpoints
        .values()
        .map(|bp| {
            let sym = resolve_location(conn, g.binary_id, bp.static_addr)
                .and_then(|v| v["label"].as_str().map(str::to_string));
            json!({
                "address": format!("{:x}", bp.static_addr),
                "runtime_address": format!("{:x}", bp.runtime_addr),
                "kind": bp.kind.as_str(),
                "size": bp.size,
                "symbol": sym,
            })
        })
        .collect();
    let mods: Vec<Value> = g
        .modules
        .iter()
        .map(|(name, addr)| json!({ "name": name, "base": format!("{addr:x}") }))
        .collect();
    let console: Vec<String> = g.console.iter().cloned().collect();
    let live_disasm: Vec<Value> = g
        .live_disasm
        .iter()
        .map(|(rt_addr, bytes_hex, text)| {
            let st_addr = g.to_static(*rt_addr);
            json!({
                "address": format!("{st_addr:x}"),
                "runtime_address": format!("{rt_addr:x}"),
                "bytes": bytes_hex,
                "text": text,
            })
        })
        .collect();
    json!({
        "connected": true,
        "backend": g.backend,
        "host": g.host,
        "port": g.port,
        "binary_id": g.binary_id,
        "binary_name": g.binary_name,
        "arch": g.arch.as_str(),
        "state": g.state.as_str(),
        "stop_reason": g.stop_reason,
        "event_seq": g.event_seq,
        "program": g.program,
        "args": g.args,
        "static_base": format!("{:x}", g.static_base),
        "runtime_base": format!("{:x}", g.runtime_base),
        "slide": format!("{:x}", g.slide),
        "pc": static_pc.map(|p| format!("{p:x}")),
        "runtime_pc": runtime_pc.map(|p| format!("{p:x}")),
        "location": loc,
        "registers": regs,
        "stack": stack,
        "breakpoints": bps,
        "threads": g.threads,
        "current_thread": g.current_thread,
        "modules": mods,
        "live_disasm": live_disasm,
        "console": console,
    })
}

/// Spawn the background reader thread that owns `RspConn` while the target is
/// running and wakes waiters immediately when a stop-reply arrives.
fn spawn_run_reader(sess: Arc<DebugSession>, mut conn: RspConn) {
    let _ = conn.stream.set_read_timeout(Some(Duration::from_millis(80)));
    std::thread::spawn(move || {
        loop {
            if sess.closing.load(Ordering::Relaxed) {
                break;
            }
            match conn.recv_packet(true) {
                Ok(None) => continue,
                Ok(Some(bytes)) => {
                    let reply = String::from_utf8_lossy(&bytes).into_owned();
                    if let Some(hex_out) = reply.strip_prefix('O') {
                        if let Ok(decoded) = hex_decode(hex_out) {
                            let text = String::from_utf8_lossy(&decoded).into_owned();
                            let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
                            g.push_log(text);
                            g.event_seq += 1;
                            sess.cv.notify_all();
                        }
                        continue;
                    }
                    let (new_state, reason, thread) = parse_stop_reply(&reply);
                    let _ = conn.stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
                    g.conn = Some(DebugBackend::Gdb(conn));
                    g.state = new_state;
                    g.stop_reason = reason.clone();
                    if thread.is_some() {
                        g.current_thread = thread;
                    }
                    if new_state == ExecState::Stopped {
                        g.refresh_stopped_state();
                    }
                    g.push_log(format!("[target] {reason}"));
                    g.event_seq += 1;
                    sess.cv.notify_all();
                    break;
                }
                Err(e) => {
                    let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
                    g.state = ExecState::Exited;
                    g.stop_reason = e.clone();
                    g.push_log(format!("[disconnected] {e}"));
                    g.event_seq += 1;
                    sess.cv.notify_all();
                    break;
                }
            }
        }
    });
}

/// Spawn the background reader thread that owns `CdbConn` while the target is
/// running under WinDbg (`cdb.exe`) and wakes waiters when the stop sentinel arrives.
fn spawn_cdb_run_reader(sess: Arc<DebugSession>, mut cdb: windbg::CdbConn, sentinel: String) {
    std::thread::spawn(move || {
        let mut captured = String::new();
        let mut line = String::new();
        loop {
            if sess.closing.load(Ordering::Relaxed) {
                cdb.detach_and_close();
                break;
            }
            match cdb.read_line(&mut line) {
                Ok(0) => {
                    let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
                    g.state = ExecState::Exited;
                    g.stop_reason = "cdb exited".into();
                    g.push_log("[target] cdb exited");
                    g.event_seq += 1;
                    sess.cv.notify_all();
                    break;
                }
                Ok(_) => {
                    if line.contains(&sentinel) {
                        let (new_state, reason) = windbg::parse_cdb_stop_reason(&captured);
                        let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
                        g.conn = Some(DebugBackend::WinDbg(cdb));
                        g.state = new_state;
                        g.stop_reason = reason.clone();
                        if new_state == ExecState::Stopped {
                            g.refresh_stopped_state();
                        }
                        g.push_log(format!("[target] {reason}"));
                        g.event_seq += 1;
                        sess.cv.notify_all();
                        break;
                    }
                    captured.push_str(&line);
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
                        g.push_log(trimmed.to_string());
                        g.event_seq += 1;
                        sess.cv.notify_all();
                    }
                }
                Err(e) => {
                    let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
                    g.state = ExecState::Exited;
                    g.stop_reason = e.clone();
                    g.push_log(format!("[disconnected] {e}"));
                    g.event_seq += 1;
                    sess.cv.notify_all();
                    break;
                }
            }
        }
    });
}

fn disassemble_live_bytes(
    arch: TargetArch,
    pc: u64,
    bytes: &[u8],
    max_insns: usize,
) -> Vec<(u64, String, String)> {
    let mut out = Vec::new();
    match arch {
        TargetArch::X86_64 | TargetArch::X86 => {
            use iced_x86::{Decoder, DecoderOptions, Formatter as _, IntelFormatter};
            let bits = if arch == TargetArch::X86_64 { 64 } else { 32 };
            let mut dec = Decoder::with_ip(bits, bytes, pc, DecoderOptions::NONE);
            let mut fmt = IntelFormatter::new();
            let mut text = String::new();
            while dec.can_decode() && out.len() < max_insns {
                let ins = dec.decode();
                let ip = ins.ip();
                let len = ins.len();
                let off = ip.wrapping_sub(pc) as usize;
                let slice = bytes.get(off..off + len).unwrap_or(&[]);
                let bhex = slice
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                text.clear();
                fmt.format(&ins, &mut text);
                out.push((ip, bhex, text.clone()));
            }
        }
        _ => {}
    }
    out
}

/// Parse program arguments from either a JSON array of strings or a shell-quoted string.
fn parse_args_value(v: &Value) -> Option<Vec<String>> {
    match v {
        Value::Null => None,
        Value::Array(arr) => Some(
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect(),
        ),
        Value::String(s) => {
            let mut out = Vec::new();
            let mut cur = String::new();
            let mut in_single = false;
            let mut in_double = false;
            let mut esc = false;
            let mut has_token = false;
            for ch in s.chars() {
                if esc {
                    cur.push(ch);
                    esc = false;
                    has_token = true;
                } else if ch == '\\' && !in_single {
                    esc = true;
                    has_token = true;
                } else if ch == '\'' && !in_double {
                    in_single = !in_single;
                    has_token = true;
                } else if ch == '"' && !in_single {
                    in_double = !in_double;
                    has_token = true;
                } else if ch.is_whitespace() && !in_single && !in_double {
                    if has_token {
                        out.push(std::mem::take(&mut cur));
                        has_token = false;
                    }
                } else {
                    cur.push(ch);
                    has_token = true;
                }
            }
            if has_token {
                out.push(cur);
            }
            Some(out)
        }
        _ => None,
    }
}

fn next_instruction_for_step_over(arch: TargetArch, pc: u64, bytes: &[u8]) -> Option<u64> {
    match arch {
        TargetArch::X86_64 | TargetArch::X86 => {
            use iced_x86::{Decoder, DecoderOptions, FlowControl};
            let bits = if arch == TargetArch::X86_64 { 64 } else { 32 };
            let mut dec = Decoder::with_ip(bits, bytes, pc, DecoderOptions::NONE);
            if !dec.can_decode() {
                return None;
            }
            let ins = dec.decode();
            if matches!(ins.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
                Some(ins.next_ip())
            } else {
                None
            }
        }
        TargetArch::Aarch64 => {
            if bytes.len() < 4 {
                return None;
            }
            let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let is_bl = (w >> 26) == 0x25;
            let is_blr = (w & 0xffff_fc1f) == 0xd63f_0000;
            (is_bl || is_blr).then_some(pc.wrapping_add(4))
        }
        _ => None,
    }
}

impl DebugManager {
    fn active(&self) -> Option<Arc<DebugSession>> {
        self.session.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn status(
        &self,
        conn: &Connection,
        since_seq: Option<u64>,
        wait_ms: u64,
    ) -> Value {
        let Some(sess) = self.active() else {
            return json!({
                "connected": false,
                "state": "disconnected",
                "event_seq": 0,
            });
        };
        if let Some(since) = since_seq
            && wait_ms > 0
        {
            let deadline = Instant::now() + Duration::from_millis(wait_ms.min(30_000));
            let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
            while g.event_seq <= since {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                if rem.is_zero() {
                    break;
                }
                let (ng, res) = sess.cv.wait_timeout(g, rem).unwrap_or_else(|e| e.into_inner());
                g = ng;
                if res.timed_out() {
                    break;
                }
            }
        }
        snapshot_json(conn, &sess)
    }

    pub fn connect(&self, db: &Connection, body: &Value) -> Result<Value, String> {
        let backend_req = body["backend"]
            .as_str()
            .unwrap_or("gdb")
            .trim()
            .to_ascii_lowercase();
        if matches!(backend_req.as_str(), "windbg" | "cdb") {
            return self.connect_windbg(db, body);
        }

        let host = body["host"].as_str().unwrap_or("127.0.0.1").trim();
        if host.is_empty() {
            return Err("host must not be empty".into());
        }
        let port = body["port"]
            .as_u64()
            .ok_or("port is required (e.g. 1234)")?
            .try_into()
            .map_err(|_| "port must be 1..=65535".to_string())?;
        let req_bid = body["binary_id"].as_i64();
        let (binary_id, binary_name, mut arch, static_base) = binary_info(db, req_bid);
        if let Some(a) = body["arch"].as_str().filter(|s| !s.trim().is_empty()) {
            arch = TargetArch::from_name(a);
        }

        // Disconnect any existing session cleanly first.
        let _ = self.disconnect();

        let mut rsp = RspConn::connect(host, port)?;
        let interrupt_tx = rsp
            .stream
            .try_clone()
            .map_err(|e| format!("clone rsp stream: {e}"))?;

        let _ = rsp.exchange("qSupported:swbreak+;hwbreak+;xmlRegisters=i386;qRelocInsn-");
        if rsp.exchange("QStartNoAckMode").is_ok_and(|r| r == "OK") {
            rsp.no_ack = true;
        }
        // Enable extended-remote mode if supported (allows `vRun;` / `R00` restart).
        let _ = rsp.exchange("!");
        let stop_reply = rsp.exchange("?").unwrap_or_else(|_| "S05".into());
        let (state, stop_reason, stop_thread) = if stop_reply.is_empty() || stop_reply.starts_with('E') {
            (ExecState::Exited, "no running target (use Restart/Run with program & args)".into(), None)
        } else {
            parse_stop_reply(&stop_reply)
        };

        // Fetch register description via target.xml (with fallback to built-in arch table).
        let mut reg_descs = Vec::new();
        if let Some(xml) = rsp.qxfer_read("features", "target.xml") {
            if let Some(xml_arch) = parse_target_xml_arch(&xml) {
                arch = xml_arch;
            }
            let mut full_xml = xml.clone();
            for inc in parse_target_xml_includes(&xml).into_iter().take(8) {
                if let Some(part) = rsp.qxfer_read("features", &inc) {
                    full_xml.push_str(&part);
                }
            }
            reg_descs = parse_target_xml_regs(&full_xml);
        }
        if reg_descs.is_empty() {
            reg_descs = arch.fallback_regs();
        }

        // Discover modules and ASLR slide.
        let modules = rsp
            .qxfer_read("libraries-svr4", "")
            .map(|x| parse_svr4_libraries(&x))
            .unwrap_or_default();
        let mut slide = 0u64;
        let mut base_source = "default";
        if let Some(base_str) = body["base"].as_str().filter(|s| !s.trim().is_empty()) {
            let rt_base = parse_hex_u64(base_str)?;
            slide = rt_base.wrapping_sub(static_base);
            base_source = "override";
        } else if let Some(base_num) = body["base"].as_u64() {
            slide = base_num.wrapping_sub(static_base);
            base_source = "override";
        } else if let Ok(off_reply) = rsp.exchange("qOffsets")
            && let Some(text_off) = parse_qoffsets(&off_reply)
        {
            slide = text_off;
            base_source = "qOffsets";
        } else if let Some(auxv) = rsp.qxfer_read_bytes("auxv", "")
            && let Some(rt_base) = parse_auxv_base(&auxv, arch.ptr_bytes(), false)
        {
            slide = rt_base.wrapping_sub(static_base);
            base_source = "auxv AT_PHDR";
        } else if let Some(bname) = binary_name.as_deref()
            && let Some(&(_, addr)) = modules
                .iter()
                .find(|(m, _)| m.ends_with(bname))
            && addr != 0
        {
            slide = addr.wrapping_sub(static_base);
            base_source = "libraries-svr4";
        }
        let runtime_base = static_base.wrapping_add(slide);

        let init_program = body["program"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let init_args = parse_args_value(&body["args"]).unwrap_or_default();
        let mut inner = SessionInner {
            backend: "gdb",
            host: host.to_string(),
            port,
            binary_id,
            binary_name,
            arch,
            big_endian: false,
            static_base,
            runtime_base,
            slide,
            state,
            stop_reason,
            event_seq: 1,
            reg_descs,
            regs: Vec::new(),
            prev_regs: HashMap::new(),
            stack_words: Vec::new(),
            breakpoints: BTreeMap::new(),
            temp_bp: None,
            reinsert_bp: None,
            threads: Vec::new(),
            current_thread: stop_thread,
            modules,
            program: init_program,
            args: init_args,
            live_disasm: Vec::new(),
            console: VecDeque::new(),
            conn: Some(DebugBackend::Gdb(rsp)),
        };
        inner.push_log(format!(
            "connected to {host}:{port} ({}) — base 0x{runtime_base:x} (slide +0x{slide:x} via {base_source})",
            arch.as_str()
        ));
        if state == ExecState::Stopped {
            inner.refresh_stopped_state();
        }

        let sess = Arc::new(DebugSession {
            inner: Mutex::new(inner),
            cv: Condvar::new(),
            interrupt_tx: Mutex::new(Some(interrupt_tx)),
            cdb_target_pid: Mutex::new(None),
            closing: AtomicBool::new(false),
        });
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) = Some(sess.clone());
        Ok(snapshot_json(db, &sess))
    }

    fn connect_windbg(&self, db: &Connection, body: &Value) -> Result<Value, String> {
        let req_bid = body["binary_id"].as_i64();
        let (binary_id, binary_name, mut arch, static_base) = binary_info(db, req_bid);
        if let Some(a) = body["arch"].as_str().filter(|s| !s.trim().is_empty()) {
            arch = TargetArch::from_name(a);
        }
        let cdb_path = windbg::find_cdb_exe(body["cdb_path"].as_str())?;
        let init_args = parse_args_value(&body["args"]).unwrap_or_default();

        let target = if let Some(remote) = body["remote"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            windbg::WinDbgTarget::Remote {
                connection: remote.to_string(),
            }
        } else if let Some(dump) = body["dump"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            windbg::WinDbgTarget::Dump {
                path: dump.to_string(),
            }
        } else if let Some(pid) = body["pid"]
            .as_u64()
            .or_else(|| body["pid"].as_str().and_then(|s| s.trim().parse().ok()))
        {
            windbg::WinDbgTarget::Attach { pid: pid as u32 }
        } else {
            let prog = body["program"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    binary_id.and_then(|bid| {
                        db.query_row("SELECT path FROM binaries WHERE id = ?1", [bid], |r| {
                            r.get::<_, String>(0)
                        })
                        .ok()
                    })
                })
                .ok_or(
                    "WinDbg connect requires `program`, `pid`, `remote`, or `dump` (or a project binary with a path)",
                )?;
            windbg::WinDbgTarget::Launch {
                program: prog,
                args: init_args.clone(),
            }
        };

        let _ = self.disconnect();
        let label = target.display_label();
        let init_program = match &target {
            windbg::WinDbgTarget::Launch { program, .. } => Some(program.clone()),
            _ => None,
        };
        let (mut cdb, banner) = windbg::CdbConn::spawn(cdb_path, target)?;
        let target_pid = cdb.target_pid;
        let modules = cdb.list_modules();

        let mut slide = 0u64;
        let mut base_source = "default";
        if let Some(base_str) = body["base"].as_str().filter(|s| !s.trim().is_empty()) {
            let rt_base = parse_hex_u64(base_str)?;
            slide = rt_base.wrapping_sub(static_base);
            base_source = "override";
        } else if let Some(base_num) = body["base"].as_u64() {
            slide = base_num.wrapping_sub(static_base);
            base_source = "override";
        } else if let Some(bname) = binary_name.as_deref() {
            let stem = std::path::Path::new(bname)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(bname);
            if let Some(&(_, addr)) = modules
                .iter()
                .find(|(m, _)| m.eq_ignore_ascii_case(stem) || m.eq_ignore_ascii_case(bname))
                && addr != 0
            {
                slide = addr.wrapping_sub(static_base);
                base_source = "lm";
            }
        }
        let runtime_base = static_base.wrapping_add(slide);

        let mut inner = SessionInner {
            backend: "windbg",
            host: label,
            port: 0,
            binary_id,
            binary_name,
            arch,
            big_endian: false,
            static_base,
            runtime_base,
            slide,
            state: ExecState::Stopped,
            stop_reason: "initial break (WinDbg)".into(),
            event_seq: 1,
            reg_descs: Vec::new(),
            regs: Vec::new(),
            prev_regs: HashMap::new(),
            stack_words: Vec::new(),
            breakpoints: BTreeMap::new(),
            temp_bp: None,
            reinsert_bp: None,
            threads: Vec::new(),
            current_thread: None,
            modules,
            program: init_program,
            args: init_args,
            live_disasm: Vec::new(),
            console: VecDeque::new(),
            conn: Some(DebugBackend::WinDbg(cdb)),
        };
        inner.push_log(format!(
            "connected via WinDbg (cdb) — base 0x{runtime_base:x} (slide +0x{slide:x} via {base_source})"
        ));
        for line in banner.lines().rev().take(6).collect::<Vec<_>>().into_iter().rev() {
            let t = line.trim();
            if !t.is_empty() {
                inner.push_log(t.to_string());
            }
        }
        inner.refresh_stopped_state();

        let sess = Arc::new(DebugSession {
            inner: Mutex::new(inner),
            cv: Condvar::new(),
            interrupt_tx: Mutex::new(None),
            cdb_target_pid: Mutex::new(target_pid),
            closing: AtomicBool::new(false),
        });
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) = Some(sess.clone());
        Ok(snapshot_json(db, &sess))
    }

    pub fn disconnect(&self) -> Result<Value, String> {
        let old = self.session.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(sess) = old {
            sess.closing.store(true, Ordering::Relaxed);
            if let Ok(mut tx_opt) = sess.interrupt_tx.lock()
                && let Some(mut tx) = tx_opt.take()
            {
                let _ = tx.write_all(&[0x03]);
                let _ = tx.shutdown(std::net::Shutdown::Both);
            }
            if let Ok(pid_opt) = sess.cdb_target_pid.lock()
                && let Some(pid) = *pid_opt
            {
                let _ = windbg::interrupt_process(pid);
            }
            let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
            match g.conn.take() {
                Some(DebugBackend::Gdb(mut conn)) => {
                    let _ = conn.exchange("D");
                    let _ = conn.stream.shutdown(std::net::Shutdown::Both);
                }
                Some(DebugBackend::WinDbg(cdb)) => {
                    cdb.detach_and_close();
                }
                None => {}
            }
            g.event_seq += 1;
            sess.cv.notify_all();
        }
        Ok(json!({ "connected": false, "state": "disconnected" }))
    }

    pub fn control(&self, db: &Connection, body: &Value) -> Result<Value, String> {
        let sess = self.active().ok_or("no active debugger session")?;
        let action = body["action"]
            .as_str()
            .ok_or("action is required (continue, interrupt, step_into, step_over, step_out, run_to, restart)")?;
        let timeout_ms = body["timeout_ms"].as_u64().unwrap_or(5_000).min(30_000);

        if action == "restart" {
            let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.state == ExecState::Running {
                return Err("pause the target before restarting".into());
            }
            if let Some(p) = body["program"].as_str().map(str::trim) {
                g.program = if p.is_empty() { None } else { Some(p.to_string()) };
            }
            if let Some(a) = parse_args_value(&body["args"]) {
                g.args = a;
            }
            match g.conn.take() {
                None => {
                    return Err(
                        "debugger connection closed after exit; start gdbserver with --multi or reconnect".into(),
                    );
                }
                Some(DebugBackend::WinDbg(mut cdb)) => {
                    let respawn_target = if let windbg::WinDbgTarget::Launch { .. } = &cdb.target {
                        g.program.clone().map(|program| windbg::WinDbgTarget::Launch {
                            program,
                            args: g.args.clone(),
                        })
                    } else {
                        None
                    };
                    if let Some(new_target) = respawn_target {
                        let cdb_path = cdb.cdb_path.clone();
                        cdb.detach_and_close();
                        let (new_cdb, _) = windbg::CdbConn::spawn(cdb_path, new_target)?;
                        cdb = new_cdb;
                    } else {
                        let _ = cdb.run_cmd(".restart")?;
                    }
                    if let Ok(mut pid_g) = sess.cdb_target_pid.lock() {
                        *pid_g = cdb.target_pid;
                    }
                    let modules = cdb.list_modules();
                    if !modules.is_empty() {
                        if let Some(bname) = g.binary_name.as_deref() {
                            let stem = std::path::Path::new(bname)
                                .file_stem()
                                .and_then(|s| s.to_str())
                                .unwrap_or(bname);
                            if let Some(&(_, addr)) = modules
                                .iter()
                                .find(|(m, _)| {
                                    m.eq_ignore_ascii_case(stem) || m.eq_ignore_ascii_case(bname)
                                })
                                && addr != 0
                            {
                                g.slide = addr.wrapping_sub(g.static_base);
                                g.runtime_base = addr;
                            }
                        }
                        g.modules = modules;
                    }
                    let slide = g.slide;
                    for bp in g.breakpoints.values_mut() {
                        bp.runtime_addr = bp.static_addr.wrapping_add(slide);
                        let id = cdb.alloc_bp_id();
                        bp.bp_id = Some(id);
                        let _ = cdb.set_bp(id, bp.kind, bp.runtime_addr, bp.size);
                    }
                    g.conn = Some(DebugBackend::WinDbg(cdb));
                    g.state = ExecState::Stopped;
                    g.stop_reason = "restarted (WinDbg)".into();
                    g.prev_regs.clear();
                    g.refresh_stopped_state();
                    g.push_log("[target] restarted (WinDbg)");
                    g.event_seq += 1;
                    drop(g);
                    sess.cv.notify_all();
                    return Ok(snapshot_json(db, &sess));
                }
                Some(DebugBackend::Gdb(mut conn)) => {
                    let mut vrun_cmd = format!(
                        "vRun;{}",
                        g.program
                            .as_deref()
                            .map(|p| hex_encode(p.as_bytes()))
                            .unwrap_or_default()
                    );
                    for arg in &g.args {
                        vrun_cmd.push(';');
                        vrun_cmd.push_str(&hex_encode(arg.as_bytes()));
                    }
                    let stop_reply = match conn.exchange(&vrun_cmd) {
                        Ok(r) if !r.is_empty() && !r.starts_with('E') => r,
                        _ => {
                            if conn.send_raw(b"R00").is_err() {
                                g.conn = Some(DebugBackend::Gdb(conn));
                                return Err(
                                    "target does not support restart; start gdbserver with `--multi` to restart after exit".into(),
                                );
                            }
                            std::thread::sleep(Duration::from_millis(50));
                            match conn.exchange("?") {
                                Ok(r) if !r.is_empty() && !r.starts_with('E') => r,
                                _ => {
                                    g.conn = Some(DebugBackend::Gdb(conn));
                                    return Err(
                                        "target does not support restart (vRun/R00); start gdbserver with `--multi` (e.g. `gdbserver --multi :1234 ./prog`)".into(),
                                    );
                                }
                            }
                        }
                    };
                    let (new_state, reason, thread) = parse_stop_reply(&stop_reply);
                    let modules = conn
                        .qxfer_read("libraries-svr4", "")
                        .map(|x| parse_svr4_libraries(&x))
                        .unwrap_or_default();
                    if !modules.is_empty() {
                        g.modules = modules;
                    }
                    if let Ok(off_reply) = conn.exchange("qOffsets")
                        && let Some(text_off) = parse_qoffsets(&off_reply)
                    {
                        g.slide = text_off;
                        g.runtime_base = g.static_base.wrapping_add(g.slide);
                    } else if let Some(auxv) = conn.qxfer_read_bytes("auxv", "")
                        && let Some(rt_base) = parse_auxv_base(&auxv, g.arch.ptr_bytes(), g.big_endian)
                    {
                        g.slide = rt_base.wrapping_sub(g.static_base);
                        g.runtime_base = rt_base;
                    }
                    let slide = g.slide;
                    for bp in g.breakpoints.values_mut() {
                        bp.runtime_addr = bp.static_addr.wrapping_add(slide);
                        let _ = conn.set_bp(bp.kind, bp.runtime_addr, bp.size);
                    }
                    g.conn = Some(DebugBackend::Gdb(conn));
                    g.state = new_state;
                    g.stop_reason = format!("restarted ({reason})");
                    if thread.is_some() {
                        g.current_thread = thread;
                    }
                    g.prev_regs.clear();
                    if new_state == ExecState::Stopped {
                        g.refresh_stopped_state();
                    }
                    g.push_log(format!("[target] restarted ({reason})"));
                    g.event_seq += 1;
                    drop(g);
                    sess.cv.notify_all();
                    return Ok(snapshot_json(db, &sess));
                }
            }
        }

        if action == "interrupt" {
            let seq_before = {
                let g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
                if g.state != ExecState::Running {
                    return Ok(snapshot_json(db, &sess));
                }
                g.event_seq
            };
            if let Some(tx) = sess
                .interrupt_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_mut()
            {
                tx.write_all(&[0x03])
                    .map_err(|e| format!("interrupt write: {e}"))?;
                let _ = tx.flush();
            } else if let Some(pid) = *sess.cdb_target_pid.lock().unwrap_or_else(|e| e.into_inner()) {
                windbg::interrupt_process(pid)?;
            } else {
                return Err("interrupt unavailable for this target".into());
            }
            return Ok(self.status(db, Some(seq_before), timeout_ms.max(2_000)));
        }

        let seq_before = {
            let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.state != ExecState::Stopped {
                return Err(format!("target is {}, not stopped", g.state.as_str()));
            }
            let backend = g.conn.take().ok_or("debugger connection busy")?;
            match backend {
                DebugBackend::WinDbg(mut cdb) => {
                    let cdb_cmd = match action {
                        "continue" => "g".to_string(),
                        "step_into" => "t".to_string(),
                        "step_over" => "p".to_string(),
                        "step_out" => "gu".to_string(),
                        "run_to" => {
                            let addr_s = match body["address"].as_str() {
                                Some(s) => s,
                                None => {
                                    g.conn = Some(DebugBackend::WinDbg(cdb));
                                    return Err("run_to requires address or symbol".into());
                                }
                            };
                            let raw = body["raw"].as_bool().unwrap_or(false);
                            let (_, rt, _) = match resolve_debug_target(db, &g, addr_s, raw) {
                                Ok(t) => t,
                                Err(e) => {
                                    g.conn = Some(DebugBackend::WinDbg(cdb));
                                    return Err(e);
                                }
                            };
                            format!("g 0x{rt:x}")
                        }
                        other => {
                            g.conn = Some(DebugBackend::WinDbg(cdb));
                            return Err(format!("unknown control action '{other}'"));
                        }
                    };
                    let sentinel = match cdb.start_async(&cdb_cmd) {
                        Ok(s) => s,
                        Err(e) => {
                            g.conn = Some(DebugBackend::WinDbg(cdb));
                            return Err(e);
                        }
                    };
                    g.state = ExecState::Running;
                    g.stop_reason = "running".into();
                    g.event_seq += 1;
                    let seq_now = g.event_seq;
                    spawn_cdb_run_reader(sess.clone(), cdb, sentinel);
                    seq_now
                }
                DebugBackend::Gdb(mut conn) => {
            let arch = g.arch;
            let sw_kind = arch.sw_bp_kind();
            let cur_pc = g.pc();
            let bp_at_pc: Option<Breakpoint> = cur_pc.and_then(|pc| {
                g.breakpoints
                    .values()
                    .find(|bp| {
                        bp.runtime_addr == pc && matches!(bp.kind, BpKind::Sw | BpKind::Hw)
                    })
                    .cloned()
            });
            // Temporarily remove any active breakpoint at PC so instruction decoding
            // (`step_over`) sees the real opcode (not 0xcc) and execution can advance.
            if let Some(ref bp) = bp_at_pc {
                let _ = conn.remove_bp(bp.kind, bp.runtime_addr, bp.size);
            }

            let rsp_cmd = match action {
                "continue" => "c",
                "step_into" => "s",
                "step_over" => {
                    let pc = cur_pc.unwrap_or(0);
                    let next_after_call = conn
                        .read_memory(pc, 16)
                        .ok()
                        .and_then(|b| next_instruction_for_step_over(arch, pc, &b));
                    if let Some(next_pc) = next_after_call {
                        if conn.set_bp(BpKind::Sw, next_pc, sw_kind).is_ok() {
                            g.temp_bp = Some((next_pc, sw_kind));
                            "c"
                        } else {
                            "s"
                        }
                    } else {
                        "s"
                    }
                }
                "step_out" => {
                    let ret_addr = match arch {
                        TargetArch::X86_64 | TargetArch::X86 => {
                            let sp = match g.sp() {
                                Some(s) => s,
                                None => {
                                    if let Some(ref bp) = bp_at_pc {
                                        let _ = conn.set_bp(bp.kind, bp.runtime_addr, bp.size);
                                    }
                                    g.conn = Some(DebugBackend::Gdb(conn));
                                    return Err("stack pointer unknown".into());
                                }
                            };
                            let w = arch.ptr_bytes();
                            let bytes = match conn.read_memory(sp, w) {
                                Ok(b) => b,
                                Err(e) => {
                                    if let Some(ref bp) = bp_at_pc {
                                        let _ = conn.set_bp(bp.kind, bp.runtime_addr, bp.size);
                                    }
                                    g.conn = Some(DebugBackend::Gdb(conn));
                                    return Err(e);
                                }
                            };
                            let mut b = [0u8; 8];
                            b[..w].copy_from_slice(&bytes[..w]);
                            u64::from_le_bytes(b)
                        }
                        TargetArch::Aarch64 => match g
                            .regs
                            .iter()
                            .find(|r| r.0 == "x30" || r.0 == "lr")
                            .map(|r| r.1)
                        {
                            Some(v) => v,
                            None => {
                                if let Some(ref bp) = bp_at_pc {
                                    let _ = conn.set_bp(bp.kind, bp.runtime_addr, bp.size);
                                }
                                g.conn = Some(DebugBackend::Gdb(conn));
                                return Err("link register unknown".into());
                            }
                        },
                        TargetArch::Arm32 => match g
                            .regs
                            .iter()
                            .find(|r| r.0 == "lr")
                            .map(|r| r.1)
                        {
                            Some(v) => v,
                            None => {
                                if let Some(ref bp) = bp_at_pc {
                                    let _ = conn.set_bp(bp.kind, bp.runtime_addr, bp.size);
                                }
                                g.conn = Some(DebugBackend::Gdb(conn));
                                return Err("link register unknown".into());
                            }
                        },
                        TargetArch::Mips32 => match g
                            .regs
                            .iter()
                            .find(|r| r.0 == "ra")
                            .map(|r| r.1)
                        {
                            Some(v) => v,
                            None => {
                                if let Some(ref bp) = bp_at_pc {
                                    let _ = conn.set_bp(bp.kind, bp.runtime_addr, bp.size);
                                }
                                g.conn = Some(DebugBackend::Gdb(conn));
                                return Err("return address register unknown".into());
                            }
                        },
                    };
                    if let Err(e) = conn.set_bp(BpKind::Sw, ret_addr, sw_kind) {
                        if let Some(ref bp) = bp_at_pc {
                            let _ = conn.set_bp(bp.kind, bp.runtime_addr, bp.size);
                        }
                        g.conn = Some(DebugBackend::Gdb(conn));
                        return Err(e);
                    }
                    g.temp_bp = Some((ret_addr, sw_kind));
                    "c"
                }
                "run_to" => {
                    let addr_s = match body["address"].as_str() {
                        Some(s) => s,
                        None => {
                            if let Some(ref bp) = bp_at_pc {
                                let _ = conn.set_bp(bp.kind, bp.runtime_addr, bp.size);
                            }
                            g.conn = Some(DebugBackend::Gdb(conn));
                            return Err("run_to requires address or symbol".into());
                        }
                    };
                    let raw = body["raw"].as_bool().unwrap_or(false);
                    let (_, rt, _) = match resolve_debug_target(db, &g, addr_s, raw) {
                        Ok(t) => t,
                        Err(e) => {
                            if let Some(ref bp) = bp_at_pc {
                                let _ = conn.set_bp(bp.kind, bp.runtime_addr, bp.size);
                            }
                            g.conn = Some(DebugBackend::Gdb(conn));
                            return Err(e);
                        }
                    };
                    if let Err(e) = conn.set_bp(BpKind::Sw, rt, sw_kind) {
                        if let Some(ref bp) = bp_at_pc {
                            let _ = conn.set_bp(bp.kind, bp.runtime_addr, bp.size);
                        }
                        g.conn = Some(DebugBackend::Gdb(conn));
                        return Err(e);
                    }
                    g.temp_bp = Some((rt, sw_kind));
                    "c"
                }
                other => {
                    if let Some(ref bp) = bp_at_pc {
                        let _ = conn.set_bp(bp.kind, bp.runtime_addr, bp.size);
                    }
                    g.conn = Some(DebugBackend::Gdb(conn));
                    return Err(format!("unknown control action '{other}'"));
                }
            };

            if rsp_cmd == "s" {
                // Re-insert the breakpoint at old PC once the single-step finishes.
                g.reinsert_bp = bp_at_pc;
            } else if let Some(bp) = bp_at_pc {
                // Step one instruction past the breakpoint at PC, re-insert it, then continue.
                match conn.exchange("s") {
                    Ok(step_reply) => {
                        let _ = conn.set_bp(bp.kind, bp.runtime_addr, bp.size);
                        let (st_after, reason, thread) = parse_stop_reply(&step_reply);
                        let is_trap = step_reply.starts_with("S05") || step_reply.starts_with("T05");
                        if st_after != ExecState::Stopped || !is_trap {
                            g.conn = Some(DebugBackend::Gdb(conn));
                            g.state = st_after;
                            g.stop_reason = reason.clone();
                            if thread.is_some() {
                                g.current_thread = thread;
                            }
                            if st_after == ExecState::Stopped {
                                g.refresh_stopped_state();
                            }
                            g.push_log(format!("[target] {reason}"));
                            g.event_seq += 1;
                            drop(g);
                            sess.cv.notify_all();
                            return Ok(snapshot_json(db, &sess));
                        }
                    }
                    Err(e) => {
                        let _ = conn.set_bp(bp.kind, bp.runtime_addr, bp.size);
                        g.conn = Some(DebugBackend::Gdb(conn));
                        return Err(e);
                    }
                }
            }

            if let Err(e) = conn.send_raw(rsp_cmd.as_bytes()) {
                if let Some(bp) = g.reinsert_bp.take() {
                    let _ = conn.set_bp(bp.kind, bp.runtime_addr, bp.size);
                }
                g.conn = Some(DebugBackend::Gdb(conn));
                return Err(e);
            }
            g.state = ExecState::Running;
            g.stop_reason = "running".into();
            g.event_seq += 1;
            let seq_now = g.event_seq;
            spawn_run_reader(sess.clone(), conn);
            seq_now
                }
            }
        };

        // Wait up to `timeout_ms` for a stop-reply (returns immediately on step or breakpoint hit).
        Ok(self.status(db, Some(seq_before), timeout_ms))
    }

    pub fn breakpoint(&self, db: &Connection, body: &Value, remove: bool) -> Result<Value, String> {
        let sess = self.active().ok_or("no active debugger session")?;
        let addr_s = body["address"]
            .as_str()
            .or_else(|| body["symbol"].as_str())
            .ok_or("address or symbol is required")?;
        let raw = body["raw"].as_bool().unwrap_or(false);
        let kind = BpKind::parse(body["kind"].as_str().unwrap_or("sw"))?;

        let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.state != ExecState::Stopped {
            return Err("pause the target before changing breakpoints".into());
        }
        let size = body["size"]
            .as_u64()
            .map(|v| v as u32)
            .unwrap_or_else(|| g.arch.sw_bp_kind());
        let (static_addr, runtime_addr, resolved_label) =
            match resolve_debug_target(db, &g, addr_s, raw) {
                Ok(t) => t,
                Err(e) => {
                    g.push_log(format!("[error] breakpoint '{addr_s}': {e}"));
                    g.event_seq += 1;
                    drop(g);
                    sess.cv.notify_all();
                    return Err(e);
                }
            };
        if remove {
            let bp = g.breakpoints.remove(&static_addr);
            let (rt, k, sz, bp_id) = bp
                .map(|b| (b.runtime_addr, b.kind, b.size, b.bp_id))
                .unwrap_or((runtime_addr, kind, size, None));
            let conn = g.conn.as_mut().ok_or("debugger connection busy")?;
            let res = match conn {
                DebugBackend::Gdb(rsp) => rsp.remove_bp(k, rt, sz),
                DebugBackend::WinDbg(cdb) => match bp_id {
                    Some(id) => cdb.remove_bp(id),
                    None => Ok(()),
                },
            };
            if let Err(e) = res {
                g.push_log(format!("[error] remove breakpoint at 0x{rt:x}: {e}"));
                g.event_seq += 1;
                drop(g);
                sess.cv.notify_all();
                return Err(e);
            }
            g.push_log(format!(
                "removed {} breakpoint at {} (0x{:x})",
                k.as_str(),
                resolved_label,
                static_addr
            ));
        } else {
            let slide_zero = g.slide == 0;
            let conn = g.conn.as_mut().ok_or("debugger connection busy")?;
            let (res, assigned_id) = match conn {
                DebugBackend::Gdb(rsp) => (rsp.set_bp(kind, runtime_addr, size), None),
                DebugBackend::WinDbg(cdb) => {
                    let id = cdb.alloc_bp_id();
                    (cdb.set_bp(id, kind, runtime_addr, size), Some(id))
                }
            };
            if let Err(mut e) = res {
                if slide_zero && runtime_addr < 0x100000 {
                    e.push_str(" (hint: target may be PIE with ASLR — set Base override if slide is 0)");
                }
                g.push_log(format!(
                    "[error] set {} breakpoint at {} (runtime 0x{runtime_addr:x}): {e}",
                    kind.as_str(),
                    resolved_label
                ));
                g.event_seq += 1;
                drop(g);
                sess.cv.notify_all();
                return Err(e);
            }
            g.breakpoints.insert(
                static_addr,
                Breakpoint {
                    static_addr,
                    runtime_addr,
                    kind,
                    size,
                    bp_id: assigned_id,
                },
            );
            g.push_log(format!(
                "set {} breakpoint at {} -> 0x{:x} (runtime 0x{:x})",
                kind.as_str(),
                resolved_label,
                static_addr,
                runtime_addr
            ));
        }
        g.event_seq += 1;
        drop(g);
        sess.cv.notify_all();
        Ok(snapshot_json(db, &sess))
    }

    pub fn read_memory(&self, addr_str: &str, size: usize, raw: bool) -> Result<Value, String> {
        let sess = self.active().ok_or("no active debugger session")?;
        let addr = parse_hex_u64(addr_str)?;
        let size = size.clamp(1, 65536);
        let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.state != ExecState::Stopped {
            return Err("pause the target before reading memory".into());
        }
        let (static_addr, runtime_addr) = if raw {
            (g.to_static(addr), addr)
        } else {
            (addr, g.to_runtime(addr))
        };
        let conn = g.conn.as_mut().ok_or("debugger connection busy")?;
        let bytes = match conn {
            DebugBackend::Gdb(rsp) => rsp.read_memory(runtime_addr, size)?,
            DebugBackend::WinDbg(cdb) => cdb.read_memory(runtime_addr, size)?,
        };
        let ascii: String = bytes
            .iter()
            .map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' })
            .collect();
        Ok(json!({
            "address": format!("{static_addr:x}"),
            "runtime_address": format!("{runtime_addr:x}"),
            "size": bytes.len(),
            "hex": hex_encode(&bytes),
            "ascii": ascii,
        }))
    }

    pub fn write_memory(&self, body: &Value) -> Result<Value, String> {
        let sess = self.active().ok_or("no active debugger session")?;
        let addr_s = body["address"]
            .as_str()
            .ok_or("address (hex) is required")?;
        let hex = body["hex"].as_str().ok_or("hex bytes are required")?;
        let raw = body["raw"].as_bool().unwrap_or(false);
        let addr = parse_hex_u64(addr_s)?;
        let bytes = hex_decode(hex)?;
        if bytes.is_empty() {
            return Err("hex must contain at least one byte".into());
        }
        let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.state != ExecState::Stopped {
            return Err("pause the target before writing memory".into());
        }
        let runtime_addr = if raw { addr } else { g.to_runtime(addr) };
        let conn = g.conn.as_mut().ok_or("debugger connection busy")?;
        match conn {
            DebugBackend::Gdb(rsp) => rsp.write_memory(runtime_addr, &bytes)?,
            DebugBackend::WinDbg(cdb) => cdb.write_memory(runtime_addr, &bytes)?,
        }
        g.push_log(format!("wrote {} bytes at 0x{runtime_addr:x}", bytes.len()));
        g.event_seq += 1;
        drop(g);
        sess.cv.notify_all();
        Ok(json!({
            "ok": true,
            "runtime_address": format!("{runtime_addr:x}"),
            "written": bytes.len(),
        }))
    }

    pub fn write_register(&self, db: &Connection, body: &Value) -> Result<Value, String> {
        let sess = self.active().ok_or("no active debugger session")?;
        let name = body["name"]
            .as_str()
            .ok_or("register name is required")?
            .trim();
        let value = if let Some(s) = body["value"].as_str() {
            parse_hex_u64(s)?
        } else if let Some(n) = body["value"].as_u64() {
            n
        } else {
            return Err("register value (hex string or integer) is required".into());
        };
        let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.state != ExecState::Stopped {
            return Err("pause the target before writing registers".into());
        }
        let big = g.big_endian;
        let desc = g
            .reg_descs
            .iter()
            .find(|r| r.name.eq_ignore_ascii_case(name))
            .cloned();
        let conn = g.conn.as_mut().ok_or("debugger connection busy")?;
        let written_name = match conn {
            DebugBackend::Gdb(rsp) => {
                let d = desc.ok_or_else(|| format!("unknown register '{name}'"))?;
                rsp.write_reg(&d, value, big)?;
                d.name
            }
            DebugBackend::WinDbg(cdb) => {
                cdb.write_reg(name, value)?;
                name.to_string()
            }
        };
        g.refresh_stopped_state();
        g.push_log(format!("set {written_name} = 0x{value:x}"));
        g.event_seq += 1;
        drop(g);
        sess.cv.notify_all();
        Ok(snapshot_json(db, &sess))
    }

    pub fn select_thread(&self, db: &Connection, body: &Value) -> Result<Value, String> {
        let sess = self.active().ok_or("no active debugger session")?;
        let tid = body["id"]
            .as_str()
            .ok_or("thread id is required")?
            .trim();
        let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.state != ExecState::Stopped {
            return Err("pause the target before switching threads".into());
        }
        let conn = g.conn.as_mut().ok_or("debugger connection busy")?;
        match conn {
            DebugBackend::Gdb(rsp) => {
                let r1 = rsp.exchange(&format!("Hg{tid}"))?;
                let _ = rsp.exchange(&format!("Hc{tid}"));
                if r1 != "OK" {
                    return Err(format!("select thread {tid} failed ({r1})"));
                }
            }
            DebugBackend::WinDbg(cdb) => {
                cdb.select_thread(tid)?;
            }
        }
        g.current_thread = Some(tid.to_string());
        g.refresh_stopped_state();
        g.event_seq += 1;
        drop(g);
        sess.cv.notify_all();
        Ok(snapshot_json(db, &sess))
    }

    pub fn command(&self, body: &Value) -> Result<Value, String> {
        let sess = self.active().ok_or("no active debugger session")?;
        let cmd = body["command"]
            .as_str()
            .ok_or("command text is required")?
            .trim();
        if cmd.is_empty() {
            return Err("command must not be empty".into());
        }
        let mut g = sess.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.state != ExecState::Stopped {
            return Err("pause the target before sending monitor commands".into());
        }
        let conn = g.conn.as_mut().ok_or("debugger connection busy")?;
        let output = match conn {
            DebugBackend::Gdb(rsp) => rsp.monitor_command(cmd)?,
            DebugBackend::WinDbg(cdb) => cdb.run_cmd(cmd)?,
        };
        g.push_log(format!("> {cmd}"));
        for line in output.lines() {
            g.push_log(line.to_string());
        }
        g.event_seq += 1;
        let event_seq = g.event_seq;
        drop(g);
        sess.cv.notify_all();
        Ok(json!({
            "command": cmd,
            "output": output,
            "event_seq": event_seq,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsp_framing_escape_and_rle() {
        let pkt = frame_packet(b"qSupported");
        let s = std::str::from_utf8(&pkt).unwrap();
        assert!(s.starts_with("$qSupported#"));
        assert_eq!(s.len(), "$qSupported#".len() + 2);
        let sum = rsp_checksum(b"qSupported");
        assert_eq!(&s[s.len() - 2..], format!("{sum:02x}"));

        // Escaping special bytes '$', '#', '}', '*'
        let framed = frame_packet(b"a$b#c}d*e");
        let inner = &framed[1..framed.len() - 3];
        assert_eq!(decode_payload(inner), b"a$b#c}d*e");

        // RLE expansion: '0' followed by '*' and (3 + 29 = 32 = ' ') -> 4 zeros total
        assert_eq!(decode_payload(b"0* 1"), b"00001");
    }

    #[test]
    fn parse_target_xml_and_offsets() {
        let xml = r#"
            <target version="1.0">
                <architecture>i386:x86-64</architecture>
                <feature name="org.gnu.gdb.i386.core">
                    <reg name="rax" bitsize="64" type="int64"/>
                    <reg name="rbx" bitsize="64" type="int64"/>
                    <reg name="rip" bitsize="64" regnum="16"/>
                    <reg name="xmm0" bitsize="128"/>
                    <reg name="eflags" bitsize="32"/>
                </feature>
            </target>
        "#;
        assert_eq!(parse_target_xml_arch(xml), Some(TargetArch::X86_64));
        let regs = parse_target_xml_regs(xml);
        assert_eq!(regs.len(), 4);
        assert_eq!(regs[0].name, "rax");
        assert_eq!(regs[0].offset_bytes, 0);
        assert_eq!(regs[2].name, "rip");
        assert_eq!(regs[2].regnum, 16);
        assert_eq!(regs[2].offset_bytes, 16);
        // xmm0 (16 bytes) skipped from list but advances g-packet offset
        assert_eq!(regs[3].name, "eflags");
        assert_eq!(regs[3].offset_bytes, 40);

        assert_eq!(parse_qoffsets("Text=555555554000;Data=555555554000"), Some(0x555555554000));
        let libs = parse_svr4_libraries(
            r#"<library-list-svr4 version="1.0"><library name="/bin/prog" l_addr="0x555555554000"/></library-list-svr4>"#,
        );
        assert_eq!(libs, vec![("/bin/prog".to_string(), 0x555555554000)]);
    }

    #[test]
    fn step_over_detects_x86_call() {
        // call rel32 (5 bytes): e8 10 00 00 00
        assert_eq!(
            next_instruction_for_step_over(TargetArch::X86_64, 0x1000, &[0xe8, 0x10, 0, 0, 0]),
            Some(0x1005)
        );
        // nop (1 byte): not a call -> single-step
        assert_eq!(
            next_instruction_for_step_over(TargetArch::X86_64, 0x1000, &[0x90]),
            None
        );
    }

    #[test]
    fn parse_auxv_at_phdr_base() {
        let mut auxv = Vec::new();
        for (k, v) in [
            (6u64, 0x1000u64),           // AT_PAGESZ
            (3u64, 0x5555_5555_4040u64), // AT_PHDR
            (0u64, 0u64),                // AT_NULL
        ] {
            auxv.extend_from_slice(&k.to_le_bytes());
            auxv.extend_from_slice(&v.to_le_bytes());
        }
        assert_eq!(parse_auxv_base(&auxv, 8, false), Some(0x5555_5555_4000));
    }
}
