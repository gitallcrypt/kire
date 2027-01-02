//! Code signatures: a hash of a function's machine code with everything
//! that depends on where it was linked masked out, so the same function
//! has the same signature in an object file, a static library, and every
//! program it was linked into. Functions without names (stripped
//! binaries) are named after functions with names that have the same
//! signature (`db` projects, and `--functions --match FILE`), the way
//! IDA's FLIRT signatures name library code.
//!
//! What is masked:
//! - x86: call and jump targets with 32-bit offsets, RIP-relative and
//!   absolute addresses (32-bit displacements), and immediates of 32 bits
//!   or more (they may be addresses); registers, opcodes, 8-bit offsets
//!   and small constants stay.
//! - AArch64: `b`/`bl` targets, `adrp` pages and the low 12 bits added to
//!   them, literal loads.
//! - 32-bit ARM (Thumb and ARM state): `bl`/`blx`/`b` targets, `movw`/
//!   `movt` immediates, the literal pool's words the code loads.
//!
//! Small functions (under 24 bytes of code, or 5 instructions) get no
//! signature: too many of them look alike.

use std::collections::HashMap;

use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind};

use crate::model::Arch;

const MIN_BYTES: usize = 24;
const MIN_INSNS: usize = 5;

struct Fnv(u64);

impl Fnv {
    fn new() -> Self {
        Fnv(0xcbf2_9ce4_8422_2325)
    }
    fn byte(&mut self, b: u8) {
        self.0 ^= b as u64;
        self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
    }
    fn bytes(&mut self, bs: &[u8]) {
        for &b in bs {
            self.byte(b);
        }
    }
}

/// The signature of the code `code` (a function, at address `addr`).
///
/// `is_addr(field, value)` says whether the 32- or 64-bit constant `value`
/// stored at address `field` is an address (one a linker filled in), as
/// opposed to a number: in an object file, whether a relocation covers it;
/// in a linked binary, whether it points into the image.
pub fn signature(
    code: &[u8],
    addr: u64,
    arch: Arch,
    bits: u32,
    is_addr: &dyn Fn(u64, u64) -> bool,
) -> Option<u64> {
    match arch {
        Arch::X86 | Arch::X86_64 => x86(
            code,
            addr,
            if arch == Arch::X86 { 32 } else { bits.max(64) },
            is_addr,
        ),
        Arch::Aarch64 => arm64(code),
        _ => None,
    }
}

/// The signature of 32-bit ARM code, Thumb or ARM state (change 716,
/// `KIRE_ARM_SIGS_OFF`). Masked: `bl`/`blx` and `b.w`/`b` targets (calls,
/// and jumps on to other functions), `movw`/`movt` immediates (the halves
/// of addresses), and the literal pool's words the code loads (addresses,
/// or offsets to them from the pc); the pool's place in the code stays.
pub fn signature_arm(code: &[u8], addr: u64, thumb: bool) -> Option<u64> {
    if crate::switches::on("KIRE_ARM_SIGS_OFF") {
        return None;
    }
    let mut h = Fnv::new();
    // The words literal loads read (offsets into `code`).
    let mut pool: std::collections::HashSet<usize> = Default::default();
    let mut n = 0usize;
    let mut end = code.len();
    if thumb {
        // Trailing padding: zero halfwords, `nop` (0xbf00, 0x46c0).
        while end >= 2 && matches!(u16::from_le_bytes([code[end - 2], code[end - 1]]), 0 | 0xbf00 | 0x46c0) {
            end -= 2;
        }
        // First the literal loads, for the pool's words.
        let mut o = 0usize;
        while o + 2 <= end {
            if pool.contains(&o) || (o >= 2 && pool.contains(&(o - 2))) {
                o += 2;
                continue;
            }
            let h1 = u16::from_le_bytes([code[o], code[o + 1]]) as u32;
            let wide = matches!(h1 >> 11, 0b11101..=0b11111);
            // (The pc as the load reads it, word-aligned: from the address,
            // as a function may start at a halfword.)
            let base = (((addr + o as u64 + 4) & !3) - addr) as usize;
            if !wide && h1 & 0xf800 == 0x4800 {
                pool.insert(base + 4 * (h1 & 0xff) as usize);
            }
            if wide && o + 4 <= end {
                let h2 = u16::from_le_bytes([code[o + 2], code[o + 3]]) as u32;
                // ldr.w rT, [pc, #+/-imm12]; vldr dN, [pc, #+/-imm8*4];
                // ldrd rT, rT2, [pc, #+/-imm8*4].
                let off = if h1 & 0xff7f == 0xf85f {
                    Some(((h2 & 0xfff) as i64, h1 & 0x80 != 0))
                } else if (h1 & 0xff3f == 0xed1f && h2 & 0x0e00 == 0x0a00)
                    || h1 & 0xfe7f == 0xe85f
                {
                    Some((4 * (h2 & 0xff) as i64, h1 & 0x80 != 0))
                } else {
                    None
                };
                if let Some((imm, up)) = off {
                    let a = if up { base as i64 + imm } else { base as i64 - imm };
                    if a >= 0 {
                        pool.insert(a as usize);
                        // (A doubleword: both its words.)
                        if h1 & 0xff7f != 0xf85f {
                            pool.insert(a as usize + 4);
                        }
                    }
                }
                o += 4;
                continue;
            }
            o += 2;
        }
        // (A pool word covers two halfwords.)
        let in_pool = |o: usize| pool.contains(&o) || (o >= 2 && pool.contains(&(o - 2)));
        let mut o = 0usize;
        while o + 2 <= end {
            if in_pool(o) {
                h.bytes(&[0xee, 0xee]);
                o += 2;
                continue;
            }
            let h1 = u16::from_le_bytes([code[o], code[o + 1]]) as u32;
            let wide = matches!(h1 >> 11, 0b11101..=0b11111) && o + 4 <= end;
            n += 1;
            if !wide {
                h.bytes(&(h1 as u16).to_le_bytes());
                o += 2;
                continue;
            }
            let h2 = u16::from_le_bytes([code[o + 2], code[o + 3]]) as u32;
            let (a, b) = if h1 >> 11 == 0b11110 && h2 & 0x8000 != 0 && h2 & 0x5000 != 0 {
                // bl, blx, b.w (T4): the kind only.
                (h1 & 0xf800, h2 & 0xd000)
            } else if h1 & 0xfbf0 == 0xf240 || h1 & 0xfbf0 == 0xf2c0 {
                // movw / movt rD, #imm16: the register only.
                (h1 & 0xfbf0, h2 & 0x0f00)
            } else {
                (h1, h2)
            };
            h.bytes(&(a as u16).to_le_bytes());
            h.bytes(&(b as u16).to_le_bytes());
            o += 4;
        }
    } else {
        let words: Vec<u32> = code[..end - end % 4].as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect();
        let mut last = words.len();
        while last > 0 && matches!(words[last - 1], 0 | 0xe320_f000 | 0xe1a0_0000) {
            last -= 1;
        }
        for (i, w) in words[..last].iter().enumerate() {
            // ldr rT, [pc, #+/-imm12]
            if w & 0x0f7f_0000 == 0x051f_0000 {
                let imm = (w & 0xfff) as i64;
                let a = 4 * i as i64 + 8 + if w & 0x0080_0000 != 0 { imm } else { -imm };
                if a >= 0 {
                    pool.insert(a as usize);
                }
            }
        }
        for (i, &w) in words[..last].iter().enumerate() {
            let v = if pool.contains(&(4 * i)) {
                0xeeee_eeee
            } else if w & 0x0e00_0000 == 0x0a00_0000 {
                // b, bl, blx (imm24): the kind only.
                w & 0xff00_0000
            } else if w & 0x0ff0_0000 == 0x0300_0000 || w & 0x0ff0_0000 == 0x0340_0000 {
                // movw / movt
                w & 0xfff0_f000
            } else {
                w
            };
            n += 1;
            h.bytes(&v.to_le_bytes());
        }
        end = last * 4;
    }
    (end >= MIN_BYTES && n >= MIN_INSNS).then_some(h.0)
}

fn x86(code: &[u8], addr: u64, bits: u32, is_addr: &dyn Fn(u64, u64) -> bool) -> Option<u64> {
    let mut h = Fnv::new();
    let mut d = Decoder::with_ip(bits, code, addr, DecoderOptions::NONE);
    let mut n = 0usize;
    let mut used = 0usize;
    // Up to the last instruction that isn't padding.
    let mut insns = Vec::new();
    while d.can_decode() {
        let ins = d.decode();
        if ins.is_invalid() {
            break;
        }
        // The offsets are those of the instruction just decoded.
        let co = d.get_constant_offsets(&ins);
        insns.push((ins, co));
    }
    while insns
        .last()
        .is_some_and(|i| matches!(i.0.mnemonic(), Mnemonic::Int3 | Mnemonic::Nop))
    {
        insns.pop();
    }
    for (ins, co) in &insns {
        let off = (ins.ip() - addr) as usize;
        let len = ins.len();
        let Some(bytes) = code.get(off..off + len) else {
            break;
        };
        // What linkers rewrite (relaxations) is hashed as what it does:
        // `call [rip+got]` becomes `addr32 call f`, `mov reg, [rip+got]`
        // becomes `lea reg, [rip+x]` or `mov reg, imm32` (TLS).
        if let Some(token) = relaxable(ins) {
            h.bytes(&token);
            n += 1;
            used += len;
            continue;
        }
        let mut b = bytes.to_vec();
        // Branch and call targets: 32-bit offsets to elsewhere.
        let branch = matches!(
            ins.flow_control(),
            FlowControl::Call | FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch
        ) && matches!(
            ins.op0_kind(),
            OpKind::NearBranch32 | OpKind::NearBranch64 | OpKind::NearBranch16
        );
        let value = |s: usize, n: usize| -> u64 {
            let mut v = 0u64;
            for (i, &x) in bytes[s..s + n].iter().enumerate() {
                v |= (x as u64) << (8 * i);
            }
            v
        };
        let field = |s: usize| ins.ip() + s as u64;
        if co.has_displacement() && co.displacement_size() >= 4 {
            let s = co.displacement_offset();
            let n = co.displacement_size();
            // TLS offsets (fs:/gs:) are filled in by the linker too.
            let tls = matches!(
                ins.segment_prefix(),
                iced_x86::Register::FS | iced_x86::Register::GS
            );
            if ins.is_ip_rel_memory_operand() || tls || is_addr(field(s), value(s, n)) {
                b[s..s + n].fill(0);
            }
        }
        if co.has_immediate() {
            let s = co.immediate_offset();
            let n = co.immediate_size();
            if branch || (n >= 4 && is_addr(field(s), value(s, n))) {
                b[s..s + n].fill(0);
            }
        }
        if co.has_immediate2() && co.immediate_size2() >= 4 {
            let s = co.immediate_offset2();
            let n = co.immediate_size2();
            if is_addr(field(s), value(s, n)) {
                b[s..s + n].fill(0);
            }
        }
        // Relative branch with a 32-bit offset (the decoder reports it as
        // an immediate of the branch's own size).
        if branch && len >= 5 && !co.has_immediate() {
            b[len - 4..].fill(0);
        }
        h.byte(len as u8);
        h.bytes(&b);
        n += 1;
        used += len;
    }
    (used >= MIN_BYTES && n >= MIN_INSNS).then_some(h.0)
}

/// A token for an instruction a linker may rewrite into another form.
fn relaxable(ins: &iced_x86::Instruction) -> Option<[u8; 4]> {
    let rip = ins.is_ip_rel_memory_operand();
    let near = matches!(ins.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch64);
    match ins.flow_control() {
        FlowControl::Call if near => return Some(*b"CALL"),
        FlowControl::IndirectCall if rip => return Some(*b"CALL"),
        FlowControl::UnconditionalBranch if near => return Some(*b"JUMP"),
        FlowControl::IndirectBranch if rip => return Some(*b"JUMP"),
        _ => {}
    }
    let to_reg = ins.op_count() == 2 && ins.op0_kind() == OpKind::Register;
    let addr_load = match ins.mnemonic() {
        Mnemonic::Mov | Mnemonic::Lea if to_reg && rip => true,
        // mov r64, imm32 (sign-extended): a relaxed TLS or GOT load.
        Mnemonic::Mov if to_reg && ins.op1_kind() == OpKind::Immediate32to64 => true,
        _ => false,
    };
    if addr_load {
        let r = ins.op0_register() as u8;
        return Some([b'A', b'D', b'R', r]);
    }
    None
}

fn arm64(code: &[u8]) -> Option<u64> {
    let mut words: Vec<u32> = code
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    // Trailing padding: zeros, nop, udf.
    while words.last().is_some_and(|&w| w == 0 || w == 0xd503_201f) {
        words.pop();
    }
    let mut h = Fnv::new();
    // Registers that hold an adrp page (bit set per register).
    let mut page_regs: u32 = 0;
    for &w in &words {
        let mut v = w;
        if w & 0x7c00_0000 == 0x1400_0000 {
            // b / bl imm26
            v &= 0xfc00_0000;
        } else if w == 0xd503_201f {
            // nop: linkers turn `adrp; add` into `nop; adr`.
            continue;
        } else if w & 0x1f00_0000 == 0x1000_0000 {
            // adrp / adr: an address, as one token (`adrp x; add x, x, lo`
            // and `adr x` are the same thing).
            v = 0x1000_0000 | (w & 0x1f);
            page_regs |= 1 << (w & 0x1f);
        } else if w & 0x3b00_0000 == 0x1800_0000 {
            // ldr (literal): imm19
            v &= 0xff00_001f;
        } else {
            let rn = (w >> 5) & 0x1f;
            let uses_page = page_regs & (1 << rn) != 0;
            // add (immediate), 64-bit: the low 12 bits of an address,
            // added to the page in place (part of the address token).
            if uses_page && w & 0xff80_0000 == 0x9100_0000 {
                if w & 0x1f == rn {
                    continue;
                }
                v &= !(0xfff << 10);
            }
            // ldr/str (unsigned immediate) through the page register.
            if uses_page && w & 0x3b00_0000 == 0x3900_0000 {
                v &= !(0xfff << 10);
            }
            // A register written by anything else no longer holds a page.
            let rd = w & 0x1f;
            if w & 0x9f00_0000 != 0x9000_0000 && rd != rn {
                page_regs &= !(1 << rd);
            }
        }
        h.bytes(&v.to_le_bytes());
    }
    (words.len() * 4 >= MIN_BYTES && words.len() >= MIN_INSNS).then_some(h.0)
}

/// Names by signature, from the functions with names in a file (an
/// archive: in each of its members). A signature that more than one name
/// has maps to `None`.
pub fn names_from_file(path: &std::path::Path) -> Result<HashMap<u64, Option<String>>, String> {
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // A signature set (see `write_set`).
    if let Some((_, names)) = read_set(&data) {
        return Ok(names);
    }
    let mut map: HashMap<u64, Option<String>> = HashMap::new();
    let mut add = |name: &str, bytes: &[u8]| {
        let Ok(obj) = crate::model::Obj::parse(name, bytes) else {
            return;
        };
        for f in crate::functions::find(&obj, false, None).list {
            let (Some(sig), Some(n)) = (f.sig, f.name) else {
                continue;
            };
            if f.import.is_some() {
                continue;
            }
            add_name(&mut map, sig, n);
        }
    };
    if let Ok(ar) = object::read::archive::ArchiveFile::parse(&*data) {
        for m in ar.members().flatten() {
            if let Ok(d) = m.data(&*data) {
                add(&String::from_utf8_lossy(m.name()), d);
            }
        }
    } else {
        add(&path.to_string_lossy(), &data);
    }
    Ok(map)
}

/// Record that `name` has signature `sig` (two names: ambiguous).
pub fn add_name(map: &mut HashMap<u64, Option<String>>, sig: u64, name: String) {
    match map.get(&sig) {
        None => {
            map.insert(sig, Some(name));
        }
        Some(Some(old)) if *old != name => {
            // `__fprintf_chk` and `___fprintf_chk` are one function.
            let (a, b) = (old.trim_start_matches('_'), name.trim_start_matches('_'));
            if a == b {
                if name.len() < old.len() {
                    map.insert(sig, Some(name));
                }
            } else {
                map.insert(sig, None);
            }
        }
        _ => {}
    }
}

/// Signature sets: names by signature for one target, written by
/// `--write-signatures` from libraries with symbols. A set is text (gzip
/// compressed when its name ends in `.gz`): a header line `# kire
/// signatures: ARCH OS: what it was made from`, then `SIGNATURE NAME` per
/// line (hex), `SIGNATURE -` for code that several names have.
pub fn write_set(
    path: &std::path::Path,
    target: &str,
    what: &str,
    names: &HashMap<u64, Option<String>>,
) -> Result<usize, String> {
    use std::io::Write as _;
    let mut rows: Vec<(u64, &str)> = names
        .iter()
        .map(|(s, n)| (*s, n.as_deref().unwrap_or("-")))
        .collect();
    rows.sort();
    let mut text = format!("# kire signatures: {target}: {what}\n");
    for (s, n) in &rows {
        text.push_str(&format!("{s:016x} {n}\n"));
    }
    let bytes = if path.extension().is_some_and(|e| e == "gz") {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        enc.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        enc.finish().map_err(|e| e.to_string())?
    } else {
        text.into_bytes()
    };
    std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(rows.len())
}

/// A set's target (`x86_64 linux`) and names, from its text.
pub fn read_set(data: &[u8]) -> Option<(String, HashMap<u64, Option<String>>)> {
    let text = if data.starts_with(&[0x1f, 0x8b]) {
        use std::io::Read as _;
        let mut s = String::new();
        flate2::read::GzDecoder::new(data)
            .read_to_string(&mut s)
            .ok()?;
        s
    } else {
        String::from_utf8(data.to_vec()).ok()?
    };
    let mut lines = text.lines();
    // (Sets written before the rename say rsobjdump.)
    let first = lines.next()?;
    let head = first
        .strip_prefix("# kire signatures: ")
        .or_else(|| first.strip_prefix("# rsobjdump signatures: "))?;
    let target = head.split(':').next()?.trim().to_string();
    let mut map = HashMap::new();
    for l in lines {
        let Some((s, n)) = l.split_once(' ') else {
            continue;
        };
        let Ok(s) = u64::from_str_radix(s, 16) else {
            continue;
        };
        map.insert(s, (n != "-").then(|| n.to_string()));
    }
    Some((target, map))
}

/// The signature sets that come with Kire (`src/sigsets`): libraries
/// often linked in statically (the C library, the compiler's runtime).
const SHIPPED: &[(&str, &[u8])] = &[
    ("glibc", include_bytes!("sigsets/x86_64-linux-glibc.sig.gz")),
    ("gcc", include_bytes!("sigsets/x86_64-linux-gcc.sig.gz")),
    (
        "glibc",
        include_bytes!("sigsets/aarch64-linux-glibc.sig.gz"),
    ),
    // 32-bit ARM, hard float (change 716; `KIRE_ARM_SIGS_OFF`): glibc
    // 2.39 and GCC 13's runtime, the EABI helpers (`__aeabi_ldivmod`,
    // `__floatdidf`) among it.
    ("glibc", include_bytes!("sigsets/arm-linux-glibc.sig.gz")),
    ("gcc", include_bytes!("sigsets/arm-linux-gcc.sig.gz")),
    (
        "mingw",
        include_bytes!("sigsets/x86_64-windows-mingw.sig.gz"),
    ),
    ("mingw", include_bytes!("sigsets/x86-windows-mingw.sig.gz")),
    // MSVC 14.50 (Visual Studio 2026, the EWDK's) with Windows SDK
    // 10.0.28000's UCRT: the static C library and runtime (change 503;
    // `KIRE_MSVC_SIGS_OFF`).
    ("msvc", include_bytes!("sigsets/x86-windows-msvc.sig.gz")),
    ("msvc", include_bytes!("sigsets/x86_64-windows-msvc.sig.gz")),
    ("msvc", include_bytes!("sigsets/aarch64-windows-msvc.sig.gz")),
];

/// The names the shipped sets give code of a target (`arch`: x86_64,
/// x86, aarch64; `os`: linux, windows, macos), merged (a signature two
/// sets name differently names nothing).
pub fn shipped(arch: &str, os: &str) -> std::sync::Arc<HashMap<u64, Option<String>>> {
    use std::sync::{Arc, Mutex, OnceLock};
    type Cache = Mutex<HashMap<String, Arc<HashMap<u64, Option<String>>>>>;
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let key = format!("{arch} {os}");
    let cache = CACHE.get_or_init(Default::default);
    if let Some(m) = cache.lock().ok().and_then(|c| c.get(&key).cloned()) {
        return m;
    }
    let mut map: HashMap<u64, Option<String>> = HashMap::new();
    for (what, data) in SHIPPED {
        if *what == "msvc" && crate::switches::on("KIRE_MSVC_SIGS_OFF") {
            continue;
        }
        let Some((target, names)) = read_set(data) else {
            continue;
        };
        if target != key {
            continue;
        }
        for (s, n) in names {
            match n {
                Some(n) => add_name(&mut map, s, n),
                None => {
                    map.insert(s, None);
                }
            }
        }
    }
    let map = Arc::new(map);
    if let Ok(mut c) = cache.lock() {
        c.insert(key, map.clone());
    }
    map
}

/// The target (`x86_64 linux`) of a file: an object, a binary, or the
/// first member of an archive with code.
pub fn target_of_file(path: &std::path::Path) -> Option<String> {
    let data = std::fs::read(path).ok()?;
    if let Ok(ar) = object::read::archive::ArchiveFile::parse(&*data) {
        for m in ar.members().flatten() {
            let Ok(d) = m.data(&*data) else { continue };
            if let Ok(obj) = crate::model::Obj::parse("member", d)
                && obj.arch != Arch::Other
            {
                let (a, o) = target_of(&obj);
                return Some(format!("{a} {o}"));
            }
        }
        return None;
    }
    let obj = crate::model::Obj::parse(&path.to_string_lossy(), &data).ok()?;
    let (a, o) = target_of(&obj);
    Some(format!("{a} {o}"))
}

/// The target as the sets name it, from a project's `format` and `arch`
/// (`pei-x86-64`, `i386:x86-64`).
pub fn target_from_names(format: &str, arch: &str) -> (&'static str, &'static str) {
    let a = if arch.contains("x86-64") {
        "x86_64"
    } else if arch.contains("aarch64") {
        "aarch64"
    } else if arch.starts_with("i386") {
        "x86"
    } else if arch.starts_with("arm") {
        "arm"
    } else {
        "other"
    };
    let os = if format.starts_with("pe") || format.starts_with("coff") {
        "windows"
    } else if format.starts_with("elf") {
        "linux"
    } else {
        "macos"
    };
    (a, os)
}

/// The target of a binary as the sets name it: (arch, os).
pub fn target_of(obj: &crate::model::Obj) -> (&'static str, &'static str) {
    let arch = match obj.arch {
        Arch::X86_64 => "x86_64",
        Arch::X86 => "x86",
        Arch::Aarch64 => "aarch64",
        Arch::Arm => "arm",
        Arch::Mips => "mips",
        Arch::RiscV32 => "riscv32",
        Arch::RiscV64 => "riscv64",
        Arch::Other => "other",
    };
    let os = if obj.format_name.starts_with("pe") || obj.format_name.starts_with("coff") {
        "windows"
    } else if obj.is_elf() {
        "linux"
    } else {
        "macos"
    };
    (arch, os)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arm_call_targets_and_pools_dont_matter() {
        // Thumb: push {r4, lr}; ldr r3, [pc, #16]; bl f; adds r0, r0, r3;
        // movw r1, #imm; adds r0, #1; pop {r4, pc}; .word (pool)
        let code = |bl: [u8; 4], mw: [u8; 2], pool: [u8; 4]| -> Vec<u8> {
            let mut v = vec![0x10, 0xb5, 0x04, 0x4b];
            v.extend_from_slice(&bl);
            v.extend_from_slice(&[0xc0, 0x18, 0x40, 0xf2]);
            v.extend_from_slice(&mw);
            v.extend_from_slice(&[0x01, 0x30, 0x10, 0xbd, 0x00, 0xbf]);
            v.extend_from_slice(&pool);
            v
        };
        let a = code([0x00, 0xf0, 0x10, 0xf8], [0x34, 0x01], [1, 2, 3, 4]);
        let b = code([0x01, 0xf0, 0x80, 0xf9], [0x78, 0x21], [9, 9, 9, 9]);
        let sa = signature_arm(&a, 0x1000, true);
        assert!(sa.is_some());
        assert_eq!(sa, signature_arm(&b, 0x2000, true));
        // Another instruction: another signature.
        let mut c = a.clone();
        c[8] = 0x80;
        assert_ne!(sa, signature_arm(&c, 0x1000, true));
    }

    #[test]
    fn x86_addresses_dont_matter() {
        // push rbp; mov rbp,rsp; call rel32; mov eax,[rip+disp]; add eax,1;
        // pop rbp; ret
        let a: Vec<u8> = vec![
            0x55, 0x48, 0x89, 0xe5, 0xe8, 0x10, 0x20, 0x00, 0x00, 0x8b, 0x05, 0x44, 0x33, 0x22,
            0x11, 0x83, 0xc0, 0x01, 0x48, 0x83, 0xc4, 0x08, 0x5d, 0xc3, 0xcc, 0xcc,
        ];
        let mut b = a.clone();
        b[5..9].copy_from_slice(&[0, 0, 0, 0]);
        b[11..15].copy_from_slice(&[0x99, 0x88, 0x77, 0x66]);
        let sa = signature(&a, 0x1000, Arch::X86_64, 64, &|_, _| true);
        assert!(sa.is_some());
        assert_eq!(sa, signature(&b, 0x7000, Arch::X86_64, 64, &|_, _| true));
        // A different constant (8-bit) is a different function.
        let mut c = a.clone();
        c[17] = 2;
        assert_ne!(sa, signature(&c, 0x1000, Arch::X86_64, 64, &|_, _| true));
    }
}
