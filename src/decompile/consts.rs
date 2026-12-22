//! Symbolic constants for the arguments of library functions: `open(path,
//! O_WRONLY | O_CREAT | O_TRUNC, 0644)` rather than `open(path, 577,
//! 420)`. The sets and which arguments take them are data
//! (`consts.txt`); their values differ between Linux (and its
//! architectures), macOS and Windows.

use crate::hmap::HashMap;
use std::sync::OnceLock;

/// What the binary runs on, for the constants' values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    /// Linux on x86 or x86-64.
    LinuxX86,
    LinuxArm64,
    MacOs,
    Windows,
}

impl Platform {
    /// Does a platform tag of `consts.txt` cover this platform?
    fn is(self, tag: &str) -> bool {
        match tag {
            "linux" => matches!(self, Platform::LinuxX86 | Platform::LinuxArm64),
            "linux-x86" => self == Platform::LinuxX86,
            "linux-arm64" => self == Platform::LinuxArm64,
            "macos" => self == Platform::MacOs,
            "windows" => self == Platform::Windows,
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Flags,
    Enum,
    Octal,
}

#[derive(Debug)]
struct Item {
    name: String,
    value: i64,
    platforms: Vec<String>,
}

/// Constants of a set: plain flags (`mask` none), or the values of the
/// bits `mask` (open's access mode).
#[derive(Debug)]
struct Group {
    mask: Option<u64>,
    items: Vec<Item>,
}

#[derive(Debug)]
struct Set {
    kind: Kind,
    platforms: Vec<String>,
    groups: Vec<Group>,
}

#[derive(Default)]
struct Table {
    sets: HashMap<String, Set>,
    /// (function, argument) -> the sets it takes (one per platform).
    uses: HashMap<(String, usize), Vec<String>>,
    /// Function -> the sets what it returns is one of.
    rets: HashMap<String, Vec<String>>,
    /// (function, argument) -> the sets of what it writes through that
    /// pointer argument (`GetExitCodeProcess`'s exit code).
    outs: HashMap<(String, usize), Vec<String>>,
}

fn number(s: &str) -> Option<i64> {
    let (neg, t) = match s.strip_prefix('-') {
        Some(t) => (true, t),
        None => (false, s),
    };
    let v = match t.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok()? as i64,
        None => t.parse::<i64>().ok()?,
    };
    Some(if neg { -v } else { v })
}

fn parse(text: &str) -> Table {
    let mut t = Table::default();
    let mut cur: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let w: Vec<&str> = line.split_whitespace().collect();
        match w[0] {
            "set" if w.len() >= 3 => {
                let kind = match w[2] {
                    "flags" => Kind::Flags,
                    "octal" => Kind::Octal,
                    _ => Kind::Enum,
                };
                t.sets.insert(
                    w[1].to_string(),
                    Set {
                        kind,
                        platforms: w[3..].iter().map(|s| s.to_string()).collect(),
                        groups: vec![Group {
                            mask: None,
                            items: Vec::new(),
                        }],
                    },
                );
                cur = Some(w[1].to_string());
            }
            "use" if w.len() == 4 => {
                if let Ok(k) = w[2].parse::<usize>() {
                    t.uses
                        .entry((w[1].to_string(), k))
                        .or_default()
                        .push(w[3].to_string());
                }
            }
            "out" if w.len() == 4 => {
                if let Ok(k) = w[2].parse::<usize>() {
                    t.outs
                        .entry((w[1].to_string(), k))
                        .or_default()
                        .push(w[3].to_string());
                }
            }
            "ret" if w.len() == 3 => {
                t.rets
                    .entry(w[1].to_string())
                    .or_default()
                    .push(w[2].to_string());
            }
            "mask" | "flags" => {
                let mask = if w[0] == "mask" {
                    w.get(1).and_then(|m| number(m)).map(|m| m as u64)
                } else {
                    None
                };
                if let Some(s) = cur.as_ref().and_then(|c| t.sets.get_mut(c)) {
                    s.groups.push(Group {
                        mask,
                        items: Vec::new(),
                    });
                }
            }
            name if w.len() >= 2 => {
                let (Some(value), Some(s)) =
                    (number(w[1]), cur.as_ref().and_then(|c| t.sets.get_mut(c)))
                else {
                    continue;
                };
                if let Some(g) = s.groups.last_mut() {
                    g.items.push(Item {
                        name: name.to_string(),
                        value,
                        platforms: w[2..].iter().map(|s| s.to_string()).collect(),
                    });
                }
            }
            _ => {}
        }
    }
    t
}

fn table() -> &'static Table {
    static T: OnceLock<Table> = OnceLock::new();
    T.get_or_init(|| parse(include_str!("consts.txt")))
}

/// The library function a name stands for (`_open` on macOS, `open@plt`,
/// `__imp_CreateFileW`).
fn base_name(name: &str) -> &str {
    let n = name.strip_prefix("__imp_").unwrap_or(name);
    n.split('@').next().unwrap_or(n)
}

/// Argument `arg` of a call to `func` with the value `value` (`width`
/// bytes), as the constants it stands for on `platform`: `O_WRONLY |
/// O_CREAT`, `AF_INET`, `0644`. `None` when the argument takes none, or
/// the value isn't made of them.
pub fn symbolic(
    func: &str,
    arg: usize,
    value: u64,
    width: u8,
    platform: Platform,
) -> Option<String> {
    let t = table();
    let name = base_name(func);
    let sets = t
        .uses
        .get(&(name.to_string(), arg))
        .or_else(|| t.uses.get(&(name.trim_start_matches('_').to_string(), arg)))?;
    in_sets(t, sets, value, width, platform)
}

/// What `func` returned (`errno` for C's errno), compared with `value`:
/// the constant it stands for (`EINTR`, `ERROR_ALREADY_EXISTS`).
pub fn symbolic_ret(func: &str, value: u64, width: u8, platform: Platform) -> Option<String> {
    let t = table();
    let name = base_name(func);
    let sets = t
        .rets
        .get(name)
        .or_else(|| t.rets.get(name.trim_start_matches('_')))?;
    in_sets(t, sets, value, width, platform)
}

/// What `func` wrote through its pointer argument `arg`, compared with
/// `value`: the constant it stands for (`STILL_ACTIVE`).
pub fn symbolic_out(
    func: &str,
    arg: usize,
    value: u64,
    width: u8,
    platform: Platform,
) -> Option<String> {
    let t = table();
    let name = base_name(func);
    let sets = t
        .outs
        .get(&(name.to_string(), arg))
        .or_else(|| t.outs.get(&(name.trim_start_matches('_').to_string(), arg)))?;
    in_sets(t, sets, value, width, platform)
}

/// `value` as a constant of the set `set` (`window_message`).
/// A constant's value by its name, where every set that has it agrees
/// (for C that names it: the readable view compiled, change 537).
pub fn value_of(name: &str) -> Option<i64> {
    let mut found: Option<i64> = None;
    for set in table().sets.values() {
        for g in &set.groups {
            for it in &g.items {
                if it.name == name {
                    match found {
                        Some(v) if v != it.value => return None,
                        _ => found = Some(it.value),
                    }
                }
            }
        }
    }
    found
}

/// `value_of` on one platform: the value of the constant there
/// (`RTLD_GLOBAL`: 0x100 on Linux, 8 on macOS), where it has one value.
pub fn value_on(name: &str, platform: Platform) -> Option<i64> {
    let mut found: Option<i64> = None;
    for set in table().sets.values() {
        for g in &set.groups {
            for it in &g.items {
                let here = if it.platforms.is_empty() {
                    set.platforms.is_empty() || set.platforms.iter().any(|p| platform.is(p))
                } else {
                    it.platforms.iter().any(|p| platform.is(p))
                };
                if it.name == name && here {
                    match found {
                        Some(v) if v != it.value => return None,
                        _ => found = Some(it.value),
                    }
                }
            }
        }
    }
    found
}

pub fn named(set: &str, value: u64, width: u8, platform: Platform) -> Option<String> {
    in_sets(table(), &[set.to_string()], value, width, platform)
}

/// A Windows exception code by its value alone (`0xc0000094` is
/// `EXCEPTION_INT_DIVIDE_BY_ZERO`): 32-bit values with the top bits of an
/// NTSTATUS error, warning or debugger code are unlikely to be anything
/// else.
pub fn windows_status(value: u64, width: u8, platform: Platform) -> Option<String> {
    if platform != Platform::Windows || width < 4 {
        return None;
    }
    let v = value & 0xffff_ffff;
    if width > 4 && value >> 32 != 0 && value >> 32 != 0xffff_ffff {
        return None;
    }
    if v < 0x4000_0000 {
        return None;
    }
    in_sets(table(), &["exception_code".to_string()], v, 4, platform)
}

/// `value` as constants of the first of `sets` for the platform.
fn in_sets(
    t: &Table,
    sets: &[String],
    value: u64,
    width: u8,
    platform: Platform,
) -> Option<String> {
    let set = sets
        .iter()
        .filter_map(|s| t.sets.get(s))
        .find(|s| s.platforms.is_empty() || s.platforms.iter().any(|p| platform.is(p)))?;
    let bits = if width >= 8 {
        u64::MAX
    } else {
        (1u64 << (width as u32 * 8)) - 1
    };
    let v = value & bits;
    let here = |i: &Item| {
        if i.platforms.is_empty() {
            set.platforms.is_empty() || set.platforms.iter().any(|p| platform.is(p))
        } else {
            i.platforms.iter().any(|p| platform.is(p))
        }
    };
    let val = |i: &Item| (i.value as u64) & bits;
    match set.kind {
        Kind::Octal => (v != 0 && v <= 0o7777).then(|| format!("0{v:o}")),
        Kind::Enum => set
            .groups
            .iter()
            .flat_map(|g| &g.items)
            .find(|i| here(i) && val(i) == v)
            .map(|i| i.name.clone()),
        Kind::Flags => {
            let mut parts: Vec<(u64, String)> = Vec::new();
            let mut rest = v;
            // Fields first (the access mode), in the order given.
            let mut fields = Vec::new();
            for g in set.groups.iter().filter(|g| g.mask.is_some()) {
                let m = g.mask.unwrap_or(0) & bits;
                let f = v & m;
                if let Some(i) = g.items.iter().find(|i| here(i) && val(i) == f) {
                    fields.push(i.name.clone());
                    rest &= !m;
                }
            }
            // Then the flags, the widest first (`O_SYNC` before `O_DSYNC`).
            // (Shown in the order the table gives them, as people write
            // them: `GENERIC_READ | GENERIC_WRITE`.)
            let mut flags: Vec<(usize, &Item)> = set
                .groups
                .iter()
                .filter(|g| g.mask.is_none())
                .flat_map(|g| &g.items)
                .enumerate()
                .filter(|(_, i)| here(i) && val(i) != 0)
                .collect();
            flags.sort_by_key(|(_, i)| (std::cmp::Reverse(val(i).count_ones()), val(i)));
            for (k, i) in flags {
                if rest & val(i) == val(i) {
                    parts.push((k as u64, i.name.clone()));
                    rest &= !val(i);
                }
            }
            parts.sort();
            let mut out: Vec<String> = fields;
            out.extend(parts.into_iter().map(|(_, n)| n));
            if v == 0 && out.is_empty() {
                // A flag that is 0 (`PROT_NONE`, `F_OK`).
                return set
                    .groups
                    .iter()
                    .filter(|g| g.mask.is_none())
                    .flat_map(|g| &g.items)
                    .find(|i| here(i) && val(i) == 0)
                    .map(|i| i.name.clone());
            }
            if out.is_empty() {
                return None;
            }
            // Bits none stands for: not these constants (a value computed
            // some other way, or a flag the table doesn't know).
            (rest == 0).then(|| out.join(" | "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_enums_and_platforms() {
        let l = Platform::LinuxX86;
        assert_eq!(
            symbolic("open", 1, 0x241, 4, l).as_deref(),
            Some("O_WRONLY | O_CREAT | O_TRUNC")
        );
        assert_eq!(symbolic("open", 1, 0, 4, l).as_deref(), Some("O_RDONLY"));
        assert_eq!(
            symbolic("open", 1, 0x80000, 4, l).as_deref(),
            Some("O_RDONLY | O_CLOEXEC")
        );
        assert_eq!(
            symbolic("_open", 1, 0x601, 4, Platform::MacOs).as_deref(),
            Some("O_WRONLY | O_CREAT | O_TRUNC")
        );
        assert_eq!(symbolic("open", 2, 0o644, 4, l).as_deref(), Some("0644"));
        assert_eq!(symbolic("socket", 0, 10, 4, l).as_deref(), Some("AF_INET6"));
        assert_eq!(
            symbolic("socket", 0, 23, 4, Platform::Windows).as_deref(),
            Some("AF_INET6")
        );
        assert_eq!(
            symbolic("socket", 1, 0x80001, 4, l).as_deref(),
            Some("SOCK_STREAM | SOCK_CLOEXEC")
        );
        assert_eq!(
            symbolic("mmap", 2, 3, 4, l).as_deref(),
            Some("PROT_READ | PROT_WRITE")
        );
        assert_eq!(symbolic("mmap", 2, 0, 4, l).as_deref(), Some("PROT_NONE"));
        let w = Platform::Windows;
        assert_eq!(
            symbolic("SetWindowsHookExA", 0, 0xffff_ffff, 4, w).as_deref(),
            Some("WH_MSGFILTER")
        );
        assert_eq!(
            symbolic("OpenProcess", 0, 0x1f0fff, 4, w).as_deref(),
            Some("PROCESS_ALL_ACCESS")
        );
        assert_eq!(
            symbolic("OpenProcess", 0, 0x410, 4, w).as_deref(),
            Some("PROCESS_VM_READ | PROCESS_QUERY_INFORMATION")
        );
        assert_eq!(
            named("window_message", 0x111, 4, w).as_deref(),
            Some("WM_COMMAND")
        );
        assert_eq!(named("window_message", 0x111, 4, l), None);
        assert_eq!(
            symbolic("mmap", 3, 0x22, 4, l).as_deref(),
            Some("MAP_PRIVATE | MAP_ANONYMOUS")
        );
        assert_eq!(symbolic("kill", 1, 9, 4, l).as_deref(), Some("SIGKILL"));
        assert_eq!(
            symbolic("kill", 1, 10, 4, Platform::MacOs).as_deref(),
            Some("SIGBUS")
        );
        assert_eq!(
            symbolic("CreateFileW", 1, 0xc0000000, 4, Platform::Windows).as_deref(),
            Some("GENERIC_READ | GENERIC_WRITE")
        );
        assert_eq!(
            symbolic("GetStdHandle", 0, 0xfffffff5, 4, Platform::Windows).as_deref(),
            Some("STD_OUTPUT_HANDLE")
        );
        assert_eq!(
            symbolic("MessageBoxA", 3, 0x34, 4, Platform::Windows).as_deref(),
            Some("MB_YESNO | MB_ICONWARNING")
        );
        assert_eq!(
            symbolic("VirtualAlloc", 2, 0x3000, 4, Platform::Windows).as_deref(),
            Some("MEM_COMMIT | MEM_RESERVE")
        );
        // Not the platform's, or not made of the constants.
        assert_eq!(symbolic("CreateFileW", 1, 0xc0000000, 4, l), None);
        assert_eq!(symbolic("open", 1, 0x12345678, 4, l), None);
        assert_eq!(symbolic("strlen", 0, 3, 8, l), None);
        // Results compared with constants.
        assert_eq!(symbolic_ret("errno", 4, 4, l).as_deref(), Some("EINTR"));
        assert_eq!(symbolic_ret("errno", 11, 4, l).as_deref(), Some("EAGAIN"));
        assert_eq!(
            symbolic_ret("errno", 35, 4, Platform::MacOs).as_deref(),
            Some("EAGAIN")
        );
        assert_eq!(
            symbolic_ret("GetLastError", 183, 4, Platform::Windows).as_deref(),
            Some("ERROR_ALREADY_EXISTS")
        );
        assert_eq!(
            symbolic_ret("WaitForSingleObject", 0x102, 4, Platform::Windows).as_deref(),
            Some("WAIT_TIMEOUT")
        );
        assert_eq!(symbolic_ret("GetLastError", 183, 4, l), None);
        assert_eq!(symbolic_ret("strlen", 3, 8, l), None);
        // Guard for decompile::stack_checks' stripped MinGW/MSVC SSP detector.
        assert_eq!(
            value_on("STATUS_STACK_BUFFER_OVERRUN", Platform::Windows),
            Some(0xc000_0409)
        );
    }
}
