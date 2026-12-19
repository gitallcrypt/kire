//! API hash resolution (HashDB-style): resolves 32-bit hashed imports used by
//! shellcode, loaders, and malware (`ROR13`, Metasploit `block_api` `ROR13+DLL`,
//! `ROR7`, `CRC-32`, `DJB2`, `DJB2-XOR`, `FNV-1a`, `FNV-1`, `SDBM`).

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use crate::model::{Arch, Obj};

/// Supported 32-bit API hashing algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HashAlgo {
    /// Classic ASCII `ROR13` (no trailing NUL): e.g. `LoadLibraryA` = `0xec0e4e8e`.
    Ror13,
    /// Metasploit / Stephen Fewer `block_api`: `ror13_utf16le_upper(dll\0) + ror13(api\0)`.
    Ror13AddDll,
    /// ASCII `ROR7` (no trailing NUL).
    Ror7,
    /// IEEE 802.3 CRC-32 (`0xedb88320`, standard zlib polynomial).
    Crc32,
    /// DJB2 (`h = 5381; h = h * 33 + c`).
    Djb2,
    /// DJB2 XOR (`h = 5381; h = (h * 33) ^ c`).
    Djb2Xor,
    /// FNV-1a 32-bit (`offset = 0x811c9dc5, prime = 0x01000193`).
    Fnv1a32,
    /// FNV-1 32-bit (`offset = 0x811c9dc5, prime = 0x01000193`).
    Fnv132,
    /// SDBM (`h = c + (h << 6) + (h << 16) - h`).
    Sdbm,
}

impl HashAlgo {
    pub const ALL: &'static [HashAlgo] = &[
        HashAlgo::Ror13,
        HashAlgo::Ror13AddDll,
        HashAlgo::Ror7,
        HashAlgo::Crc32,
        HashAlgo::Djb2,
        HashAlgo::Djb2Xor,
        HashAlgo::Fnv1a32,
        HashAlgo::Fnv132,
        HashAlgo::Sdbm,
    ];

    pub fn name(self) -> &'static str {
        match self {
            HashAlgo::Ror13 => "ror13",
            HashAlgo::Ror13AddDll => "ror13_add_dll",
            HashAlgo::Ror7 => "ror7",
            HashAlgo::Crc32 => "crc32",
            HashAlgo::Djb2 => "djb2",
            HashAlgo::Djb2Xor => "djb2_xor",
            HashAlgo::Fnv1a32 => "fnv1a_32",
            HashAlgo::Fnv132 => "fnv1_32",
            HashAlgo::Sdbm => "sdbm",
        }
    }

    pub fn parse(s: &str) -> Option<HashAlgo> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ror13" | "ror13_ascii" => Some(HashAlgo::Ror13),
            "ror13_add_dll" | "metasploit" | "block_api" | "ror13_dll" => {
                Some(HashAlgo::Ror13AddDll)
            }
            "ror7" => Some(HashAlgo::Ror7),
            "crc32" | "crc-32" => Some(HashAlgo::Crc32),
            "djb2" => Some(HashAlgo::Djb2),
            "djb2_xor" | "djb2-xor" => Some(HashAlgo::Djb2Xor),
            "fnv1a" | "fnv1a_32" | "fnv-1a" => Some(HashAlgo::Fnv1a32),
            "fnv1" | "fnv1_32" | "fnv-1" => Some(HashAlgo::Fnv132),
            "sdbm" => Some(HashAlgo::Sdbm),
            _ => None,
        }
    }
}

/// Compute a 32-bit hash of an API name for a single-string algorithm.
pub fn hash_api(algo: HashAlgo, name: &str) -> u32 {
    let bytes = name.as_bytes();
    match algo {
        HashAlgo::Ror13 => {
            let mut h: u32 = 0;
            for &b in bytes {
                h = h.rotate_right(13).wrapping_add(b as u32);
            }
            h
        }
        HashAlgo::Ror13AddDll => {
            // Standalone fallback (without DLL): ROR13 including trailing NUL.
            let mut h: u32 = 0;
            for &b in bytes {
                h = h.rotate_right(13).wrapping_add(b as u32);
            }
            h.rotate_right(13)
        }
        HashAlgo::Ror7 => {
            let mut h: u32 = 0;
            for &b in bytes {
                h = h.rotate_right(7).wrapping_add(b as u32);
            }
            h
        }
        HashAlgo::Crc32 => crc32_ieee(bytes),
        HashAlgo::Djb2 => {
            let mut h: u32 = 5381;
            for &b in bytes {
                h = h.wrapping_shl(5).wrapping_add(h).wrapping_add(b as u32);
            }
            h
        }
        HashAlgo::Djb2Xor => {
            let mut h: u32 = 5381;
            for &b in bytes {
                h = h.wrapping_shl(5).wrapping_add(h) ^ (b as u32);
            }
            h
        }
        HashAlgo::Fnv1a32 => {
            let mut h: u32 = 0x811c_9dc5;
            for &b in bytes {
                h ^= b as u32;
                h = h.wrapping_mul(0x0100_0193);
            }
            h
        }
        HashAlgo::Fnv132 => {
            let mut h: u32 = 0x811c_9dc5;
            for &b in bytes {
                h = h.wrapping_mul(0x0100_0193);
                h ^= b as u32;
            }
            h
        }
        HashAlgo::Sdbm => {
            let mut h: u32 = 0;
            for &b in bytes {
                h = (b as u32)
                    .wrapping_add(h.wrapping_shl(6))
                    .wrapping_add(h.wrapping_shl(16))
                    .wrapping_sub(h);
            }
            h
        }
    }
}

/// Compute Metasploit / Stephen Fewer `block_api` hash:
/// `ror13(utf16le_upper(dll + "\0")) + ror13(ascii(api + "\0"))`.
pub fn hash_ror13_dll_api(dll: &str, api: &str) -> u32 {
    let mut mod_h: u32 = 0;
    for b in dll.bytes().chain(std::iter::once(0)) {
        let up = b.to_ascii_uppercase();
        mod_h = mod_h.rotate_right(13).wrapping_add(up as u32);
        mod_h = mod_h.rotate_right(13); // high byte of UTF-16LE char is 0
    }
    let mut exp_h: u32 = 0;
    for b in api.bytes().chain(std::iter::once(0)) {
        exp_h = exp_h.rotate_right(13).wrapping_add(b as u32);
    }
    mod_h.wrapping_add(exp_h)
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// One resolved API hash match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashMatch {
    pub algo: HashAlgo,
    pub dll: Option<String>,
    pub name: String,
}

impl HashMatch {
    pub fn display_name(&self) -> String {
        match &self.dll {
            Some(d) => format!("{d}!{}", self.name),
            None => self.name.clone(),
        }
    }
}

/// One hashed-import hit discovered inside a binary's code or data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryHashHit {
    pub address: u64,
    pub func: Option<usize>,
    pub hash: u32,
    pub algo: HashAlgo,
    pub dll: Option<String>,
    pub name: String,
    pub in_code: bool,
}

struct HashIndex {
    by_hash: HashMap<u32, Vec<HashMatch>>,
}

static INDEX: OnceLock<HashIndex> = OnceLock::new();

fn builtin_index() -> &'static HashIndex {
    INDEX.get_or_init(build_index)
}

fn build_index() -> HashIndex {
    let mut names: HashSet<String> = HashSet::new();
    let mut dll_apis: Vec<(&'static str, &'static str)> = Vec::new();

    // 1. Curated Win32 / NT / shellcode APIs with their canonical DLLs.
    for &(dll, api) in WIN32_DLL_APIS {
        dll_apis.push((dll, api));
        names.insert(api.to_string());
    }

    // 2. All API names already declared in Kire's built-in `protos.txt`.
    for line in include_str!("decompile/protos.txt").lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(paren) = line.find('(') {
            let head = line[..paren].trim();
            if let Some(tok) = head.rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_').next()
                && !tok.is_empty()
                && tok.len() >= 3
            {
                names.insert(tok.to_string());
            }
        }
    }

    let mut by_hash: HashMap<u32, Vec<HashMatch>> = HashMap::new();
    let single_algos = [
        HashAlgo::Ror13,
        HashAlgo::Ror7,
        HashAlgo::Crc32,
        HashAlgo::Djb2,
        HashAlgo::Djb2Xor,
        HashAlgo::Fnv1a32,
        HashAlgo::Fnv132,
        HashAlgo::Sdbm,
    ];

    let mut api_to_dll: HashMap<&str, &str> = HashMap::new();
    for &(dll, api) in &dll_apis {
        api_to_dll.entry(api).or_insert(dll);
    }

    for name in &names {
        let dll = api_to_dll.get(name.as_str()).map(|s| (*s).to_string());
        for &algo in &single_algos {
            let h = hash_api(algo, name);
            by_hash.entry(h).or_default().push(HashMatch {
                algo,
                dll: dll.clone(),
                name: name.clone(),
            });
        }
    }

    // Metasploit `block_api` (DLL + API) hashes.
    for &(dll, api) in &dll_apis {
        let h = hash_ror13_dll_api(dll, api);
        let entry = by_hash.entry(h).or_default();
        let m = HashMatch {
            algo: HashAlgo::Ror13AddDll,
            dll: Some(dll.to_string()),
            name: api.to_string(),
        };
        if !entry.contains(&m) {
            entry.push(m);
        }
    }

    HashIndex { by_hash }
}

/// Look up a 32-bit API hash in Kire's built-in HashDB index.
/// If `algo` is `Some`, only matches for that algorithm are returned.
pub fn lookup(hash: u32, algo: Option<HashAlgo>) -> Vec<HashMatch> {
    let Some(list) = builtin_index().by_hash.get(&hash) else {
        return Vec::new();
    };
    list.iter()
        .filter(|m| algo.is_none_or(|a| m.algo == a))
        .cloned()
        .collect()
}

/// Parse a hex (`0x...` or bare hex) or decimal 32-bit hash string.
pub fn parse_hash(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else if t.chars().any(|c| matches!(c, 'a'..='f' | 'A'..='F')) {
        u32::from_str_radix(t, 16).ok()
    } else {
        t.parse::<u32>().ok().or_else(|| u32::from_str_radix(t, 16).ok())
    }
}

fn is_trivial_imm(v: u32) -> bool {
    if v < 0x10000 || v == 0xffff_ffff || v == 0x8000_0000 {
        return true;
    }
    // Skip 4-byte printable ASCII chunks (likely string literals, not hashes).
    let bs = v.to_le_bytes();
    bs.iter().all(|&b| (0x20..=0x7e).contains(&b))
}

/// Scan a binary's code immediates (and data 32-bit constants) for known API hashes.
///
/// When `algo` is `None` (auto-detect), requires at least `min_per_algo` distinct
/// API names matching the same algorithm across the scanned scope (default 2) so
/// normal binaries do not produce random 1-in-2^32 collisions.
pub fn scan_binary(
    obj: &Obj,
    funcs: &[(u64, u64)],
    algo: Option<HashAlgo>,
    only_func: Option<usize>,
) -> Vec<BinaryHashHit> {
    let mut order: Vec<usize> = (0..funcs.len()).filter(|&i| funcs[i].1 > 0).collect();
    order.sort_by_key(|&i| funcs[i].0);
    let func_at = |a: u64| -> Option<usize> {
        let k = order.partition_point(|&i| funcs[i].0 <= a);
        let i = *order.get(k.checked_sub(1)?)?;
        (a < funcs[i].0 + funcs[i].1).then_some(i)
    };

    let mut raw: Vec<BinaryHashHit> = Vec::new();
    let mut seen: HashSet<(u64, u32, HashAlgo)> = HashSet::new();

    // 1. Scan code immediates.
    let bitness = match obj.arch {
        Arch::X86 => Some(32u32),
        Arch::X86_64 => Some(64u32),
        _ => None,
    };
    if let Some(bits) = bitness {
        for sec in obj.sections.iter().filter(|s| s.code && !s.data.is_empty()) {
            let ranges: Vec<(u64, usize, usize, Option<usize>)> = if let Some(fi) = only_func {
                let Some(&(fa, fsz)) = funcs.get(fi) else {
                    continue;
                };
                if !sec.contains(fa) {
                    continue;
                }
                let start = (fa - sec.vma) as usize;
                let end = (start + fsz as usize).min(sec.data.len());
                vec![(fa, start, end, Some(fi))]
            } else {
                vec![(sec.vma, 0, sec.data.len(), None)]
            };
            for (base_va, start, end, fixed_fn) in ranges {
                let slice = &sec.data[start..end];
                let mut dec = iced_x86::Decoder::with_ip(bits, slice, base_va, iced_x86::DecoderOptions::NONE);
                let mut insn = iced_x86::Instruction::default();
                while dec.can_decode() {
                    dec.decode_out(&mut insn);
                    if insn.is_invalid() {
                        continue;
                    }
                    for op in 0..insn.op_count() {
                        let imm = match insn.op_kind(op) {
                            iced_x86::OpKind::Immediate32 => Some(insn.immediate32()),
                            iced_x86::OpKind::Immediate32to64 => Some(insn.immediate32to64() as u32),
                            iced_x86::OpKind::Immediate64 => {
                                let v = insn.immediate64();
                                (v <= u32::MAX as u64).then_some(v as u32)
                            }
                            _ => None,
                        };
                        let Some(val) = imm else { continue };
                        if is_trivial_imm(val) {
                            continue;
                        }
                        let matches = lookup(val, algo);
                        if matches.is_empty() {
                            continue;
                        }
                        let fidx = fixed_fn.or_else(|| func_at(insn.ip()));
                        for m in matches {
                            if seen.insert((insn.ip(), val, m.algo)) {
                                raw.push(BinaryHashHit {
                                    address: insn.ip(),
                                    func: fidx,
                                    hash: val,
                                    algo: m.algo,
                                    dll: m.dll,
                                    name: m.name,
                                    in_code: true,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Scan aligned 32-bit words in read-only / data sections (when scanning whole binary).
    if only_func.is_none() {
        let big = crate::pointers::big_endian(obj);
        for sec in obj
            .sections
            .iter()
            .filter(|s| s.contents && !s.code && s.data.len() >= 4)
        {
            for (idx, chunk) in sec.data.as_chunks::<4>().0.iter().enumerate() {
                let val = if big {
                    u32::from_be_bytes(*chunk)
                } else {
                    u32::from_le_bytes(*chunk)
                };
                if is_trivial_imm(val) {
                    continue;
                }
                let matches = lookup(val, algo);
                if matches.is_empty() {
                    continue;
                }
                let va = sec.vma + (idx as u64) * 4;
                for m in matches {
                    if seen.insert((va, val, m.algo)) {
                        raw.push(BinaryHashHit {
                            address: va,
                            func: None,
                            hash: val,
                            algo: m.algo,
                            dll: m.dll,
                            name: m.name,
                            in_code: false,
                        });
                    }
                }
            }
        }
    }

    // Auto-detect filter: when no algorithm was explicitly chosen, require >= 2
    // distinct API names matching the same algorithm to eliminate accidental hits.
    if algo.is_none() {
        let mut names_per_algo: HashMap<HashAlgo, HashSet<String>> = HashMap::new();
        for h in &raw {
            names_per_algo
                .entry(h.algo)
                .or_default()
                .insert(h.name.clone());
        }
        raw.retain(|h| {
            names_per_algo
                .get(&h.algo)
                .is_some_and(|set| set.len() >= 2)
        });
    }

    raw.sort_by_key(|h| (h.address, h.algo));
    raw
}

/// Curated Win32 / NT / Winsock / WinINet / Crypto / Shell APIs with canonical DLLs
/// (covers standard shellcode, reflective loaders, and malware API-hashing tables).
const WIN32_DLL_APIS: &[(&str, &str)] = &[
    // kernel32.dll
    ("kernel32.dll", "LoadLibraryA"),
    ("kernel32.dll", "LoadLibraryW"),
    ("kernel32.dll", "LoadLibraryExA"),
    ("kernel32.dll", "LoadLibraryExW"),
    ("kernel32.dll", "GetProcAddress"),
    ("kernel32.dll", "GetModuleHandleA"),
    ("kernel32.dll", "GetModuleHandleW"),
    ("kernel32.dll", "FreeLibrary"),
    ("kernel32.dll", "VirtualAlloc"),
    ("kernel32.dll", "VirtualAllocEx"),
    ("kernel32.dll", "VirtualProtect"),
    ("kernel32.dll", "VirtualProtectEx"),
    ("kernel32.dll", "VirtualFree"),
    ("kernel32.dll", "VirtualFreeEx"),
    ("kernel32.dll", "VirtualQuery"),
    ("kernel32.dll", "HeapCreate"),
    ("kernel32.dll", "HeapAlloc"),
    ("kernel32.dll", "HeapReAlloc"),
    ("kernel32.dll", "HeapFree"),
    ("kernel32.dll", "GetProcessHeap"),
    ("kernel32.dll", "CreateProcessA"),
    ("kernel32.dll", "CreateProcessW"),
    ("kernel32.dll", "OpenProcess"),
    ("kernel32.dll", "TerminateProcess"),
    ("kernel32.dll", "ExitProcess"),
    ("kernel32.dll", "GetCurrentProcess"),
    ("kernel32.dll", "GetCurrentProcessId"),
    ("kernel32.dll", "CreateThread"),
    ("kernel32.dll", "CreateRemoteThread"),
    ("kernel32.dll", "OpenThread"),
    ("kernel32.dll", "ResumeThread"),
    ("kernel32.dll", "SuspendThread"),
    ("kernel32.dll", "TerminateThread"),
    ("kernel32.dll", "ExitThread"),
    ("kernel32.dll", "GetCurrentThread"),
    ("kernel32.dll", "GetCurrentThreadId"),
    ("kernel32.dll", "GetThreadContext"),
    ("kernel32.dll", "SetThreadContext"),
    ("kernel32.dll", "QueueUserAPC"),
    ("kernel32.dll", "WaitForSingleObject"),
    ("kernel32.dll", "WaitForMultipleObjects"),
    ("kernel32.dll", "Sleep"),
    ("kernel32.dll", "SleepEx"),
    ("kernel32.dll", "ReadProcessMemory"),
    ("kernel32.dll", "WriteProcessMemory"),
    ("kernel32.dll", "CreateFileA"),
    ("kernel32.dll", "CreateFileW"),
    ("kernel32.dll", "ReadFile"),
    ("kernel32.dll", "WriteFile"),
    ("kernel32.dll", "DeleteFileA"),
    ("kernel32.dll", "DeleteFileW"),
    ("kernel32.dll", "CopyFileA"),
    ("kernel32.dll", "CopyFileW"),
    ("kernel32.dll", "MoveFileA"),
    ("kernel32.dll", "MoveFileW"),
    ("kernel32.dll", "GetFileSize"),
    ("kernel32.dll", "SetFilePointer"),
    ("kernel32.dll", "CloseHandle"),
    ("kernel32.dll", "CreatePipe"),
    ("kernel32.dll", "PeekNamedPipe"),
    ("kernel32.dll", "CreateNamedPipeA"),
    ("kernel32.dll", "ConnectNamedPipe"),
    ("kernel32.dll", "CreateMutexA"),
    ("kernel32.dll", "CreateMutexW"),
    ("kernel32.dll", "OpenMutexA"),
    ("kernel32.dll", "CreateEventA"),
    ("kernel32.dll", "GetTempPathA"),
    ("kernel32.dll", "GetTempPathW"),
    ("kernel32.dll", "GetTempFileNameA"),
    ("kernel32.dll", "GetModuleFileNameA"),
    ("kernel32.dll", "GetModuleFileNameW"),
    ("kernel32.dll", "GetSystemDirectoryA"),
    ("kernel32.dll", "GetWindowsDirectoryA"),
    ("kernel32.dll", "GetCommandLineA"),
    ("kernel32.dll", "GetCommandLineW"),
    ("kernel32.dll", "GetEnvironmentVariableA"),
    ("kernel32.dll", "ExpandEnvironmentStringsA"),
    ("kernel32.dll", "GetComputerNameA"),
    ("kernel32.dll", "GetVersionExA"),
    ("kernel32.dll", "GetTickCount"),
    ("kernel32.dll", "GetLastError"),
    ("kernel32.dll", "SetLastError"),
    ("kernel32.dll", "IsDebuggerPresent"),
    ("kernel32.dll", "CheckRemoteDebuggerPresent"),
    ("kernel32.dll", "OutputDebugStringA"),
    ("kernel32.dll", "WinExec"),
    ("kernel32.dll", "CreateToolhelp32Snapshot"),
    ("kernel32.dll", "Process32First"),
    ("kernel32.dll", "Process32Next"),
    ("kernel32.dll", "Process32FirstW"),
    ("kernel32.dll", "Process32NextW"),
    ("kernel32.dll", "Module32First"),
    ("kernel32.dll", "Module32Next"),
    ("kernel32.dll", "FlushInstructionCache"),
    ("kernel32.dll", "FindFirstFileA"),
    ("kernel32.dll", "FindNextFileA"),
    ("kernel32.dll", "FindClose"),
    ("kernel32.dll", "GlobalAlloc"),
    ("kernel32.dll", "GlobalFree"),
    ("kernel32.dll", "LocalAlloc"),
    ("kernel32.dll", "LocalFree"),
    // ntdll.dll
    ("ntdll.dll", "NtAllocateVirtualMemory"),
    ("ntdll.dll", "NtProtectVirtualMemory"),
    ("ntdll.dll", "NtFreeVirtualMemory"),
    ("ntdll.dll", "NtWriteVirtualMemory"),
    ("ntdll.dll", "NtReadVirtualMemory"),
    ("ntdll.dll", "NtCreateThreadEx"),
    ("ntdll.dll", "NtOpenProcess"),
    ("ntdll.dll", "NtCreateSection"),
    ("ntdll.dll", "NtMapViewOfSection"),
    ("ntdll.dll", "NtUnmapViewOfSection"),
    ("ntdll.dll", "NtQuerySystemInformation"),
    ("ntdll.dll", "NtQueryInformationProcess"),
    ("ntdll.dll", "NtSetInformationThread"),
    ("ntdll.dll", "NtDelayExecution"),
    ("ntdll.dll", "NtClose"),
    ("ntdll.dll", "NtResumeThread"),
    ("ntdll.dll", "NtQueueApcThread"),
    ("ntdll.dll", "RtlMoveMemory"),
    ("ntdll.dll", "RtlCopyMemory"),
    ("ntdll.dll", "RtlZeroMemory"),
    ("ntdll.dll", "RtlDecompressBuffer"),
    ("ntdll.dll", "RtlAddVectoredExceptionHandler"),
    ("ntdll.dll", "RtlExitUserThread"),
    ("ntdll.dll", "RtlExitUserProcess"),
    ("ntdll.dll", "LdrLoadDll"),
    ("ntdll.dll", "LdrGetProcedureAddress"),
    // user32.dll
    ("user32.dll", "MessageBoxA"),
    ("user32.dll", "MessageBoxW"),
    ("user32.dll", "FindWindowA"),
    ("user32.dll", "ShowWindow"),
    ("user32.dll", "GetAsyncKeyState"),
    ("user32.dll", "GetForegroundWindow"),
    ("user32.dll", "GetWindowTextA"),
    ("user32.dll", "SetWindowsHookExA"),
    ("user32.dll", "GetClipboardData"),
    ("user32.dll", "OpenClipboard"),
    // advapi32.dll
    ("advapi32.dll", "RegOpenKeyExA"),
    ("advapi32.dll", "RegOpenKeyExW"),
    ("advapi32.dll", "RegCreateKeyExA"),
    ("advapi32.dll", "RegSetValueExA"),
    ("advapi32.dll", "RegQueryValueExA"),
    ("advapi32.dll", "RegDeleteValueA"),
    ("advapi32.dll", "RegCloseKey"),
    ("advapi32.dll", "OpenProcessToken"),
    ("advapi32.dll", "AdjustTokenPrivileges"),
    ("advapi32.dll", "LookupPrivilegeValueA"),
    ("advapi32.dll", "GetUserNameA"),
    ("advapi32.dll", "OpenSCManagerA"),
    ("advapi32.dll", "CreateServiceA"),
    ("advapi32.dll", "StartServiceA"),
    ("advapi32.dll", "CryptAcquireContextA"),
    ("advapi32.dll", "CryptCreateHash"),
    ("advapi32.dll", "CryptHashData"),
    ("advapi32.dll", "CryptDeriveKey"),
    ("advapi32.dll", "CryptDecrypt"),
    ("advapi32.dll", "CryptEncrypt"),
    ("advapi32.dll", "CryptGenRandom"),
    // ws2_32.dll
    ("ws2_32.dll", "WSAStartup"),
    ("ws2_32.dll", "WSACleanup"),
    ("ws2_32.dll", "WSASocketA"),
    ("ws2_32.dll", "WSAConnect"),
    ("ws2_32.dll", "socket"),
    ("ws2_32.dll", "connect"),
    ("ws2_32.dll", "bind"),
    ("ws2_32.dll", "listen"),
    ("ws2_32.dll", "accept"),
    ("ws2_32.dll", "send"),
    ("ws2_32.dll", "recv"),
    ("ws2_32.dll", "closesocket"),
    ("ws2_32.dll", "gethostbyname"),
    ("ws2_32.dll", "getaddrinfo"),
    ("ws2_32.dll", "inet_addr"),
    ("ws2_32.dll", "htons"),
    // wininet.dll
    ("wininet.dll", "InternetOpenA"),
    ("wininet.dll", "InternetOpenW"),
    ("wininet.dll", "InternetConnectA"),
    ("wininet.dll", "InternetConnectW"),
    ("wininet.dll", "InternetOpenUrlA"),
    ("wininet.dll", "HttpOpenRequestA"),
    ("wininet.dll", "HttpSendRequestA"),
    ("wininet.dll", "InternetReadFile"),
    ("wininet.dll", "InternetWriteFile"),
    ("wininet.dll", "InternetSetOptionA"),
    ("wininet.dll", "InternetCloseHandle"),
    // winhttp.dll
    ("winhttp.dll", "WinHttpOpen"),
    ("winhttp.dll", "WinHttpConnect"),
    ("winhttp.dll", "WinHttpOpenRequest"),
    ("winhttp.dll", "WinHttpSendRequest"),
    ("winhttp.dll", "WinHttpReceiveResponse"),
    ("winhttp.dll", "WinHttpReadData"),
    ("winhttp.dll", "WinHttpCloseHandle"),
    // urlmon.dll / shell32.dll / crypt32.dll / ole32.dll
    ("urlmon.dll", "URLDownloadToFileA"),
    ("urlmon.dll", "URLDownloadToFileW"),
    ("shell32.dll", "ShellExecuteA"),
    ("shell32.dll", "ShellExecuteW"),
    ("shell32.dll", "SHGetFolderPathA"),
    ("crypt32.dll", "CryptUnprotectData"),
    ("crypt32.dll", "CryptStringToBinaryA"),
    ("ole32.dll", "CoInitialize"),
    ("ole32.dll", "CoCreateInstance"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors_for_ror13_metasploit_crc32_djb2_fnv() {
        // Classic ROR13 (ASCII, no NUL).
        assert_eq!(hash_api(HashAlgo::Ror13, "LoadLibraryA"), 0xec0e_4e8e);
        assert_eq!(hash_api(HashAlgo::Ror13, "VirtualAlloc"), 0x91af_ca54);
        assert_eq!(hash_api(HashAlgo::Ror13, "ExitProcess"), 0x73e2_d87e);

        // Stephen Fewer / Metasploit block_api (UTF-16LE upper DLL\0 + ASCII API\0).
        assert_eq!(hash_ror13_dll_api("kernel32.dll", "LoadLibraryA"), 0x0726_774c);
        assert_eq!(hash_ror13_dll_api("kernel32.dll", "VirtualAlloc"), 0xe553_a458);
        assert_eq!(hash_ror13_dll_api("kernel32.dll", "ExitProcess"), 0x56a2_b5f0);
        assert_eq!(hash_ror13_dll_api("wininet.dll", "InternetOpenA"), 0xa779_563a);
        assert_eq!(hash_ror13_dll_api("ws2_32.dll", "WSAStartup"), 0x006b_8029);

        // Lookup round-trip across all algorithms.
        for algo in [
            HashAlgo::Ror13,
            HashAlgo::Crc32,
            HashAlgo::Djb2,
            HashAlgo::Djb2Xor,
            HashAlgo::Fnv1a32,
            HashAlgo::Fnv132,
            HashAlgo::Sdbm,
        ] {
            let h = hash_api(algo, "VirtualAlloc");
            let hits = lookup(h, Some(algo));
            assert!(
                hits.iter().any(|m| m.name == "VirtualAlloc"),
                "failed lookup for {algo:?}: {h:#x}"
            );
        }

        let msf_hits = lookup(0x0726_774c, None);
        assert!(msf_hits.iter().any(|m| m.algo == HashAlgo::Ror13AddDll
            && m.dll.as_deref() == Some("kernel32.dll")
            && m.name == "LoadLibraryA"));
    }

    #[test]
    fn scans_x64_shellcode_fixture_and_resolves_hashed_imports() {
        // Assemble a tiny x86-64 stub loading 3 ROR13 API hashes into r10d.
        let src = format!(
            "mov r10d, {:#x}\nmov r10d, {:#x}\nmov r10d, {:#x}\nret\n",
            hash_api(HashAlgo::Ror13, "LoadLibraryA"),
            hash_api(HashAlgo::Ror13, "VirtualAlloc"),
            hash_api(HashAlgo::Ror13, "ExitProcess"),
        );
        let code =
            crate::asm::assemble(Arch::X86_64, "intel", &src, 0x1000).expect("assemble stub");
        let len = code.len() as u64;
        let mut obj = Obj::raw_binary("stub.bin", &code, Arch::X86_64, "x86-64", 0x1000);
        obj.sections[0].code = true;
        let hits = scan_binary(&obj, &[(0x1000, len)], None, None);
        let resolved: Vec<(&str, &str)> = hits
            .iter()
            .filter(|h| h.algo == HashAlgo::Ror13)
            .map(|h| (h.algo.name(), h.name.as_str()))
            .collect();
        assert!(resolved.contains(&("ror13", "LoadLibraryA")));
        assert!(resolved.contains(&("ror13", "VirtualAlloc")));
        assert!(resolved.contains(&("ror13", "ExitProcess")));
        assert!(hits.iter().all(|h| h.func == Some(0) && h.in_code));
    }
}
