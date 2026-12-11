//! Memory dumps read as a run's starting state (`run`'s `dumps`): what a
//! structure needs in memory, taken from where the program really ran.
//! A raw file at an address; an ELF core file (its loaded segments, and
//! the registers of its first thread from NT_PRSTATUS); a Windows
//! minidump (its memory lists, and the registers of the thread the
//! exception names, else the first). For x86-64, 32-bit x86, AArch64 and
//! 32-bit ARM. Only read: the dump is the emulator's memory, nothing else.

use crate::model::Arch;

/// What a dump gives.
#[derive(Default)]
pub struct Dump {
    /// Memory: (address, bytes).
    pub regions: Vec<(u64, Vec<u8>)>,
    /// Registers by the names `Machine::state` uses (`rax`, `x0`, `r0`).
    pub regs: Vec<(String, u64)>,
    /// Where its thread was.
    pub pc: Option<u64>,
    /// Its flags word (x86's EFLAGS; ARM's CPSR/PSTATE).
    pub flags: Option<u64>,
    /// What it was, for the result.
    pub what: String,
}

fn rd(d: &[u8], o: usize, n: usize) -> Option<u64> {
    let b = d.get(o..o.checked_add(n)?)?;
    let mut v = 0u64;
    for (i, x) in b.iter().enumerate() {
        v |= (*x as u64) << (8 * i);
    }
    Some(v)
}

/// A dump as a spec gives it: `{"file": PATH, "address": "0x..."}`,
/// `{"core": PATH}` or `{"minidump": PATH}`.
pub fn read(entry: &serde_json::Value, arch: Arch) -> Result<Dump, String> {
    let path = |k: &str| entry[k].as_str().map(str::to_string);
    if let Some(p) = path("file")
        && entry["address"].is_null()
    {
        // A core file or a minidump, told by what it starts with.
        let data = std::fs::read(&p).map_err(|e| format!("{p}: {e}"))?;
        return if data.starts_with(b"MDMP") {
            minidump(&data, arch)
        } else if data.starts_with(b"\x7fELF") {
            core(&data, arch)
        } else {
            Err("raw memory: give its address (FILE@ADDRESS)".into())
        }
        .map_err(|e| format!("{p}: {e}"));
    }
    if let Some(p) = path("file") {
        let a = match &entry["address"] {
            serde_json::Value::String(s) => u64::from_str_radix(s.trim().trim_start_matches("0x"), 16)
                .map_err(|_| format!("{p}: address isn't hexadecimal"))?,
            serde_json::Value::Number(n) => n.as_u64().ok_or("address: a number")?,
            _ => return Err(format!("{p}: give its address")),
        };
        let bytes = std::fs::read(&p).map_err(|e| format!("{p}: {e}"))?;
        return Ok(Dump {
            what: format!("{p} at 0x{a:x} ({} bytes)", bytes.len()),
            regions: vec![(a, bytes)],
            ..Default::default()
        });
    }
    if let Some(p) = path("core") {
        let data = std::fs::read(&p).map_err(|e| format!("{p}: {e}"))?;
        return core(&data, arch).map_err(|e| format!("{p}: {e}"));
    }
    if let Some(p) = path("minidump") {
        let data = std::fs::read(&p).map_err(|e| format!("{p}: {e}"))?;
        return minidump(&data, arch).map_err(|e| format!("{p}: {e}"));
    }
    Err("a dump is {\"file\": PATH, \"address\": ...}, {\"core\": PATH} or {\"minidump\": PATH}".into())
}

/// An ELF core file (`ET_CORE`).
pub fn core(data: &[u8], arch: Arch) -> Result<Dump, String> {
    if data.len() < 52 || &data[..4] != b"\x7fELF" || rd(data, 16, 2) != Some(4) {
        return Err("not an ELF core file".into());
    }
    let b64 = data[4] == 2;
    let bad = || "a damaged core file".to_string();
    let (phoff, phentsize, phnum) = if b64 {
        (rd(data, 32, 8), rd(data, 54, 2), rd(data, 56, 2))
    } else {
        (rd(data, 28, 4), rd(data, 42, 2), rd(data, 44, 2))
    };
    let (phoff, phentsize, phnum) =
        (phoff.ok_or_else(bad)? as usize, phentsize.ok_or_else(bad)? as usize, phnum.ok_or_else(bad)? as usize);
    let mut d = Dump::default();
    let mut prstatus: Option<&[u8]> = None;
    for i in 0..phnum {
        let o = phoff + i * phentsize;
        let typ = rd(data, o, 4).ok_or_else(bad)?;
        let (off, vaddr, filesz) = if b64 {
            (rd(data, o + 8, 8), rd(data, o + 16, 8), rd(data, o + 32, 8))
        } else {
            (rd(data, o + 4, 4), rd(data, o + 8, 4), rd(data, o + 16, 4))
        };
        let (off, vaddr, filesz) = (off.ok_or_else(bad)? as usize, vaddr.ok_or_else(bad)?, filesz.ok_or_else(bad)? as usize);
        match typ {
            // PT_LOAD: memory (what isn't in the file is zeros).
            1 if filesz > 0 => {
                let bytes = data.get(off..off + filesz).ok_or_else(bad)?;
                d.regions.push((vaddr, bytes.to_vec()));
            }
            // PT_NOTE: the first thread's NT_PRSTATUS.
            4 if prstatus.is_none() => {
                let notes = data.get(off..off + filesz).ok_or_else(bad)?;
                let mut k = 0;
                while k + 12 <= notes.len() {
                    let namesz = rd(notes, k, 4).unwrap_or(0) as usize;
                    let descsz = rd(notes, k + 4, 4).unwrap_or(0) as usize;
                    let ntype = rd(notes, k + 8, 4).unwrap_or(0);
                    let desc = k + 12 + namesz.div_ceil(4) * 4;
                    if ntype == 1 {
                        prstatus = notes.get(desc..desc + descsz);
                        break;
                    }
                    k = desc + descsz.div_ceil(4) * 4;
                }
            }
            _ => {}
        }
    }
    let total: usize = d.regions.iter().map(|r| r.1.len()).sum();
    d.what = format!("a core file: {} segments, {total} bytes", d.regions.len());
    // The registers in elf_prstatus's pr_reg (at 112 on 64-bit, 72 on
    // 32-bit), in the kernel's order.
    if let Some(p) = prstatus {
        let word = |k: usize| if b64 { rd(p, 112 + 8 * k, 8) } else { rd(p, 72 + 4 * k, 4) };
        let names: &[&str] = match arch {
            Arch::X86_64 => &[
                "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax", "rcx", "rdx", "rsi",
                "rdi", "", "pc", "", "flags", "rsp",
            ],
            Arch::X86 => &["ebx", "ecx", "edx", "esi", "edi", "ebp", "eax", "", "", "", "", "", "pc", "", "flags", "esp"],
            Arch::Aarch64 => &[],
            Arch::Arm => &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr", "pc",
                "flags",
            ],
            _ => &[],
        };
        if arch == Arch::Aarch64 {
            for k in 0..31 {
                if let Some(v) = word(k) {
                    d.regs.push((format!("x{k}"), v));
                }
            }
            d.regs.extend(word(31).map(|v| ("sp".to_string(), v)));
            d.pc = word(32);
            d.flags = word(33);
        } else {
            for (k, n) in names.iter().enumerate() {
                match (*n, word(k)) {
                    ("pc", Some(v)) => d.pc = Some(v),
                    ("flags", Some(v)) => d.flags = Some(v),
                    ("", _) | (_, None) => {}
                    (n, Some(v)) => d.regs.push((n.to_string(), v)),
                }
            }
        }
    }
    Ok(d)
}

/// A Windows minidump (`MDMP`).
pub fn minidump(data: &[u8], arch: Arch) -> Result<Dump, String> {
    if data.len() < 32 || &data[..4] != b"MDMP" {
        return Err("not a minidump".into());
    }
    let bad = || "a damaged minidump".to_string();
    let n = rd(data, 8, 4).ok_or_else(bad)? as usize;
    let dir = rd(data, 12, 4).ok_or_else(bad)? as usize;
    let mut streams: Vec<(u32, usize, usize)> = Vec::new();
    for k in 0..n.min(4096) {
        let o = dir + 12 * k;
        let (t, size, rva) = (rd(data, o, 4).ok_or_else(bad)?, rd(data, o + 4, 4).ok_or_else(bad)?, rd(data, o + 8, 4).ok_or_else(bad)?);
        streams.push((t as u32, size as usize, rva as usize));
    }
    let stream = |t: u32| streams.iter().find(|s| s.0 == t).map(|s| (s.2, s.1));
    let mut d = Dump::default();
    // Memory64ListStream (9): the ranges' bytes one after another.
    if let Some((o, _)) = stream(9) {
        let count = rd(data, o, 8).ok_or_else(bad)? as usize;
        let mut at = rd(data, o + 8, 8).ok_or_else(bad)? as usize;
        for k in 0..count.min(1 << 20) {
            let start = rd(data, o + 16 + 16 * k, 8).ok_or_else(bad)?;
            let size = rd(data, o + 24 + 16 * k, 8).ok_or_else(bad)? as usize;
            let bytes = data.get(at..at + size).ok_or_else(bad)?;
            d.regions.push((start, bytes.to_vec()));
            at += size;
        }
    }
    // MemoryListStream (5): each range where its descriptor says.
    if let Some((o, _)) = stream(5) {
        let count = rd(data, o, 4).ok_or_else(bad)? as usize;
        for k in 0..count.min(1 << 20) {
            let e = o + 4 + 16 * k;
            let start = rd(data, e, 8).ok_or_else(bad)?;
            let (size, rva) = (rd(data, e + 8, 4).ok_or_else(bad)? as usize, rd(data, e + 12, 4).ok_or_else(bad)? as usize);
            let bytes = data.get(rva..rva + size).ok_or_else(bad)?;
            d.regions.push((start, bytes.to_vec()));
        }
    }
    // The thread: the exception's (ExceptionStream, 6: its context at 160),
    // else the first in ThreadListStream (3: each 48 bytes, the context's
    // location at 40).
    let context: Option<(usize, usize)> = stream(6)
        .and_then(|(o, _)| Some((rd(data, o + 164, 4)? as usize, rd(data, o + 160, 4)? as usize)))
        .or_else(|| {
            let (o, _) = stream(3)?;
            (rd(data, o, 4)? > 0).then_some(())?;
            Some((rd(data, o + 4 + 44, 4)? as usize, rd(data, o + 4 + 40, 4)? as usize))
        });
    if let Some((rva, size)) = context
        && let Some(c) = data.get(rva..rva + size)
    {
        let q = |o: usize| rd(c, o, 8);
        let l = |o: usize| rd(c, o, 4);
        match arch {
            Arch::X86_64 => {
                for (k, n) in ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
                    .iter()
                    .enumerate()
                {
                    d.regs.extend(q(0x78 + 8 * k).map(|v| (n.to_string(), v)));
                }
                d.pc = q(0xf8);
                d.flags = l(0x44);
            }
            Arch::X86 => {
                for (o, n) in [(156, "edi"), (160, "esi"), (164, "ebx"), (168, "edx"), (172, "ecx"), (176, "eax"), (180, "ebp"), (196, "esp")] {
                    d.regs.extend(l(o).map(|v| (n.to_string(), v)));
                }
                d.pc = l(184);
                d.flags = l(192);
            }
            Arch::Aarch64 => {
                for k in 0..31 {
                    d.regs.extend(q(8 + 8 * k).map(|v| (format!("x{k}"), v)));
                }
                d.regs.extend(q(0x100).map(|v| ("sp".to_string(), v)));
                d.pc = q(0x108);
                d.flags = l(4);
            }
            _ => {}
        }
    }
    let total: usize = d.regions.iter().map(|r| r.1.len()).sum();
    d.what = format!("a minidump: {} ranges, {total} bytes", d.regions.len());
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(v: &mut [u8], o: usize, x: u64, n: usize) {
        v[o..o + n].copy_from_slice(&x.to_le_bytes()[..n]);
    }

    #[test]
    fn aarch64_core_and_minidump_registers() {
        // A core file: a PT_NOTE with NT_PRSTATUS (x0..x30, sp, pc,
        // pstate at 112) and a PT_LOAD of 16 bytes.
        let mut pr = vec![0u8; 112 + 34 * 8];
        for k in 0..31 {
            put(&mut pr, 112 + 8 * k, 0x100 + k as u64, 8);
        }
        put(&mut pr, 112 + 31 * 8, 0x7000, 8);
        put(&mut pr, 112 + 32 * 8, 0x401000, 8);
        put(&mut pr, 112 + 33 * 8, 0x6000_0000, 8);
        let mut note = vec![0u8; 12];
        put(&mut note, 0, 5, 4);
        put(&mut note, 4, pr.len() as u64, 4);
        put(&mut note, 8, 1, 4);
        note.extend_from_slice(b"CORE\0\0\0\0");
        note.extend_from_slice(&pr);
        let mut f = vec![0u8; 64 + 2 * 56];
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 2;
        f[5] = 1;
        put(&mut f, 16, 4, 2);
        put(&mut f, 18, 183, 2);
        put(&mut f, 32, 64, 8);
        put(&mut f, 54, 56, 2);
        put(&mut f, 56, 2, 2);
        let note_off = f.len();
        let load_off = note_off + note.len();
        put(&mut f, 64, 4, 4);
        put(&mut f, 64 + 8, note_off as u64, 8);
        put(&mut f, 64 + 32, note.len() as u64, 8);
        put(&mut f, 120, 1, 4);
        put(&mut f, 120 + 8, load_off as u64, 8);
        put(&mut f, 120 + 16, 0x5000, 8);
        put(&mut f, 120 + 32, 16, 8);
        f.extend_from_slice(&note);
        f.extend_from_slice(&[7u8; 16]);
        let d = core(&f, Arch::Aarch64).unwrap();
        assert_eq!(d.pc, Some(0x401000));
        assert_eq!(d.flags, Some(0x6000_0000));
        assert!(d.regs.contains(&("x0".to_string(), 0x100)));
        assert!(d.regs.contains(&("x30".to_string(), 0x11e)));
        assert!(d.regs.contains(&("sp".to_string(), 0x7000)));
        assert_eq!(d.regions, vec![(0x5000, vec![7u8; 16])]);
        // A minidump: one thread whose ARM64 CONTEXT has x0 at 8, sp at
        // 0x100, pc at 0x108.
        let mut ctx = vec![0u8; 0x390];
        put(&mut ctx, 4, 0x2000_0000, 4);
        put(&mut ctx, 8, 0xaa, 8);
        put(&mut ctx, 0x100, 0x7100, 8);
        put(&mut ctx, 0x108, 0x402000, 8);
        let mut m = vec![0u8; 32 + 12];
        m[..4].copy_from_slice(b"MDMP");
        put(&mut m, 8, 1, 4);
        put(&mut m, 12, 32, 4);
        let threads_off = m.len();
        let mut threads = vec![0u8; 4 + 48];
        put(&mut threads, 0, 1, 4);
        put(&mut threads, 4 + 40, ctx.len() as u64, 4);
        let ctx_at = (threads_off + threads.len()) as u64;
        put(&mut threads, 4 + 44, ctx_at, 4);
        put(&mut m, 32, 3, 4);
        put(&mut m, 36, threads.len() as u64, 4);
        put(&mut m, 40, threads_off as u64, 4);
        m.extend_from_slice(&threads);
        m.extend_from_slice(&ctx);
        let d = minidump(&m, Arch::Aarch64).unwrap();
        assert_eq!(d.pc, Some(0x402000));
        assert!(d.regs.contains(&("x0".to_string(), 0xaa)));
        assert!(d.regs.contains(&("sp".to_string(), 0x7100)));
        assert_eq!(d.flags, Some(0x2000_0000));
    }
}
