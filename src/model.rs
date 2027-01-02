//! A format-independent view of an object file, modelled on what GNU BFD
//! presents to objdump: a list of sections with BFD-style flags, a target
//! ("file format") name and an architecture name.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use object::read::elf::{ElfFile, FileHeader, ProgramHeader, SectionHeader};
use object::{
    Architecture, BinaryFormat, Endianness, Object, ObjectComdat, ObjectKind, ObjectSection,
    SectionFlags, SectionIndex, elf, macho, pe,
};

/// Architectures we can disassemble.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arch {
    X86,
    X86_64,
    Aarch64,
    /// 32-bit ARM (A32 and Thumb).
    Arm,
    /// 32-bit MIPS (MIPS I, II, MIPS32 Release 1 and 2), either byte
    /// order.
    Mips,
    /// 32-bit RISC-V (RV32IMAFDC).
    RiscV32,
    /// 64-bit RISC-V (RV64IMAFDC).
    RiscV64,
    Other,
}

impl Arch {
    pub fn from_machine_name(name: &str) -> Option<Arch> {
        match name.to_ascii_lowercase().as_str() {
            "i386:x86-64" | "x86-64" | "x86_64" | "x64" | "amd64" => Some(Arch::X86_64),
            "i386" | "i686" | "x86" | "i8086" => Some(Arch::X86),
            "aarch64" | "arm64" => Some(Arch::Aarch64),
            "arm" | "armel" | "armeb" | "armbe" | "armv7" | "armv7-a" | "thumb" | "cortex-m" => {
                Some(Arch::Arm)
            }
            "mips" | "mipsel" | "mipsbe" | "mipseb" | "mips:isa32r2" | "mips32" => {
                Some(Arch::Mips)
            }
            "riscv:rv32" | "riscv32" | "rv32" => Some(Arch::RiscV32),
            "riscv:rv64" | "riscv64" | "rv64" | "riscv" => Some(Arch::RiscV64),
            _ => None,
        }
    }
}

/// One section, with the information `objdump -h` shows.
pub struct Section<'a> {
    /// Index in the underlying object file (None for raw binary input).
    pub index: Option<SectionIndex>,
    pub name: String,
    pub size: u64,
    /// The size `-h` shows, where it differs (a PE section whose memory is
    /// bigger than its bytes in the file: those, as GNU objdump says).
    pub header_size: u64,
    pub vma: u64,
    pub lma: u64,
    pub file_off: u64,
    pub align_pow: u32,
    pub flags: Vec<String>,
    pub contents: bool,
    pub alloc: bool,
    pub code: bool,
    pub data: Cow<'a, [u8]>,
}

impl Section<'_> {
    pub fn end(&self) -> u64 {
        self.vma.wrapping_add(self.size)
    }
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.vma && addr < self.end()
    }
}

/// A parsed input file.
pub struct Obj<'a> {
    pub path: String,
    /// The raw bytes of the file (or archive member).
    pub data: &'a [u8],
    /// The file's own bytes, where `data` is an image rebuilt from them
    /// (an OS/2 LX executable, read as a PE image): what file offsets the
    /// person sees are into.
    pub own: Option<&'a [u8]>,
    /// An LX module's thunks to 16-bit functions of other modules
    /// (`lx::Left::thunks16`): each one's address, name and arguments' bytes.
    pub thunks16: Vec<(u64, String, u32)>,
    pub file: Option<object::File<'a>>,
    pub sections: Vec<Section<'a>>,
    pub bits64: bool,
    /// Address width used while disassembling (differs from `bits64` only
    /// for raw binary input, where `-m` only applies to the disassembler).
    pub disasm_bits64: std::sync::atomic::AtomicBool,
    /// x64 Windows: the `.pdata` table's (function start, unwind
    /// information) pairs, sorted by start, read once (`eh::frame_offsets`
    /// for each function had read all of it: libcef.dll's 780,000 entries
    /// for each of its 780,000 functions). Since change 444.
    pub pdata: std::sync::OnceLock<Vec<(u64, u64)>>,
    /// .NET (ECMA-335) assembly metadata, parsed once on demand.
    pub dotnet: std::sync::OnceLock<Option<crate::dotnet::Assembly>>,
    /// Java / JVM `.class` metadata, parsed once on load.
    pub jvm: std::sync::OnceLock<Option<crate::jvm::ClassFile>>,
    /// Lua 5.1–5.4 `.luac` bytecode chunk, parsed once on load.
    pub lua: std::sync::OnceLock<Option<crate::lua::LuaChunk>>,
    /// WebAssembly (`.wasm`) binary module, parsed once on load.
    pub wasm: std::sync::OnceLock<Option<crate::wasm::WasmModule>>,
    /// Python (`.pyc`) compiled bytecode file, parsed once on load.
    pub pyc: std::sync::OnceLock<Option<crate::pyc::PycFile>>,
    /// Android Dalvik (`.dex`) executable, parsed once on load.
    pub dex: std::sync::OnceLock<Option<crate::dex::DexFile>>,
    /// 32-bit MIPS: the GOT's global entries by their offset from gp, and
    /// whether the function each is for never returns (`__stack_chk_fail`,
    /// `exit`), read once for measuring functions (change 895).
    pub mips_got_calls: std::sync::OnceLock<std::collections::HashMap<i64, bool>>,
    /// 32-bit ARM: the functions' code once they are found (start, end,
    /// Thumb), for what reads the code without them (`strings::xrefs`: the
    /// addresses it makes). Since change 700.
    pub arm_code: std::sync::Mutex<Option<Vec<(u64, u64, bool)>>>,
    /// RISC-V enabled optional/vendor ISA extensions, detected once from
    /// `.riscv.attributes` / `PT_RISCV_ATTRIBUTES` (or overridden via `-M`).
    pub riscv_exts: std::sync::OnceLock<crate::disasm::riscv::RiscvExts>,
    /// For raw binary input: the `-m` machine and whether it is 64-bit.
    pub machine: Option<(String, bool)>,
    pub format_name: String,
    pub arch_name: String,
    pub arch: Arch,
    pub relocatable: bool,
}

impl<'a> Obj<'a> {
    pub fn parse(path: &str, data: &'a [u8]) -> Result<Obj<'a>, String> {
        // An OS/2 LX executable: rebuilt as a PE image (kept for the
        // program's life), read as one, and called what it is.
        let lx = crate::lx::header_offset(data).is_some();
        let own = lx.then_some(data);
        let mut thunks16 = Vec::new();
        let data: &'a [u8] = if lx {
            let (pe, _, left) = crate::lx::to_pe(data)
                .map_err(|e| format!("an OS/2 LX executable that can't be read: {e}"))?;
            thunks16 = left.thunks16;
            Box::leak(pe.into_boxed_slice())
        } else {
            data
        };
        // A Java / JVM `.class` file (`0xCAFEBABE`, major version >= 45).
        if !lx && let Some(cf) = crate::jvm::parse(data) {
            return Ok(Obj::from_jvm(path, data, cf));
        }
        // A Lua 5.1–5.4 `.luac` binary chunk (`\x1bLua`).
        if !lx
            && crate::lua::is_luac_file(data)
            && let Ok(chunk) = crate::lua::parse(data)
        {
            return Ok(Obj::from_lua(path, data, chunk));
        }
        // A WebAssembly v1 binary module (`\0asm\x01\x00\x00\x00`).
        if !lx
            && crate::wasm::is_wasm_file(data)
            && let Ok(wm) = crate::wasm::parse(data)
        {
            return Ok(Obj::from_wasm(path, data, wm));
        }
        // A CPython 3.8–3.13 `.pyc` bytecode file.
        if !lx
            && crate::pyc::is_pyc_file(data)
            && let Ok(pyc) = crate::pyc::parse(data)
        {
            return Ok(Obj::from_pyc(path, data, pyc));
        }
        // An Android Dalvik `.dex` bytecode file (`dex\n035\0`–`041\0`).
        if !lx
            && crate::dex::is_dex_file(data)
            && let Ok(dex) = crate::dex::parse(data)
        {
            return Ok(Obj::from_dex(path, data, dex));
        }
        // A 16-bit New Executable (Windows 3.x / OS/2 1.x): segments mapped
        // at `seg_idx * 0x10000`, disassembled as 16-bit x86 (`i8086`).
        if !lx && let Some(n) = crate::ne::parse(data) {
            return Ok(Obj::ne(path, data, &n));
        }
        // A DOS MZ executable (16-bit real mode).
        if !lx
            && !crate::switches::on("KIRE_MZ_OFF")
            && let Some(m) = crate::mz::parse(data)
        {
            return Ok(Obj::dos(path, data, &m));
        }
        let file = object::File::parse(data).map_err(|_| match what_it_is(data) {
            Some(w) => format!("file format not recognized ({w})"),
            None => "file format not recognized".to_string(),
        })?;
        let (mut format_name, mut arch_name) = bfd_names(&file);
        // (ARM: the architecture its build attributes name, `armv7`.)
        if file.architecture() == Architecture::Arm
            && let Some(sec) = object::Object::section_by_name(&file, ".ARM.attributes")
            && let Ok(d) = object::ObjectSection::data(&sec)
            && let Some(n) = crate::disasm::arm32::attributes_arch(d, file.is_little_endian())
        {
            arch_name = n.to_string();
        }
        // (MIPS: the one its header's flags name, `mips:isa32r2`.)
        if let object::File::Elf32(f) = &file
            && f.elf_header().e_machine(f.endian()) == object::elf::EM_MIPS
        {
            let flags = f.elf_header().e_flags(f.endian()).0;
            arch_name = crate::disasm::mips::arch_name(flags).to_string();
        }
        if lx {
            format_name = "lx-i386".to_string();
        }
        let arch = match file.architecture() {
            Architecture::X86_64 | Architecture::X86_64_X32 => Arch::X86_64,
            Architecture::I386 => Arch::X86,
            Architecture::Aarch64 => Arch::Aarch64,
            Architecture::Arm => Arch::Arm,
            Architecture::Mips
                if matches!(&file, object::File::Elf32(f)
                    if crate::disasm::mips::level(f.elf_header().e_flags(f.endian()).0).is_some()) =>
            {
                Arch::Mips
            }
            Architecture::Riscv32 => Arch::RiscV32,
            Architecture::Riscv64 => Arch::RiscV64,
            _ => Arch::Other,
        };
        let sections = match &file {
            object::File::Elf32(f) => elf_sections(f),
            object::File::Elf64(f) => elf_sections(f),
            _ => match file.format() {
                BinaryFormat::Coff | BinaryFormat::Pe => coff_sections(&file),
                BinaryFormat::MachO => macho_sections(&file),
                _ => generic_sections(&file),
            },
        };
        Ok(Obj {
            path: path.to_string(),
            data,
            own,
            thunks16,
            bits64: file
                .architecture()
                .address_size()
                .map(|a| a.bytes() == 8)
                .unwrap_or(file.is_64()),
            disasm_bits64: std::sync::atomic::AtomicBool::new(false),
            pdata: std::sync::OnceLock::new(),
            dotnet: std::sync::OnceLock::new(),
            jvm: std::sync::OnceLock::new(),
            lua: std::sync::OnceLock::new(),
            wasm: std::sync::OnceLock::new(),
            pyc: std::sync::OnceLock::new(),
            dex: std::sync::OnceLock::new(),
            mips_got_calls: std::sync::OnceLock::new(),
            arm_code: std::sync::Mutex::new(None),
            riscv_exts: std::sync::OnceLock::new(),
            machine: None,
            relocatable: file.kind() == ObjectKind::Relocatable,
            file: Some(file),
            sections,
            format_name,
            arch_name,
            arch,
        })
    }

    /// Whether this binary uses 16-bit x86 (`i8086`) instructions (DOS MZ or 16-bit NE).
    pub fn is_16bit(&self) -> bool {
        self.arch_name == "i8086"
    }

    /// A 16-bit NE executable or DLL (Windows 3.x / OS/2 1.x).
    pub fn ne(path: &str, data: &'a [u8], n: &crate::ne::Ne) -> Obj<'a> {
        let sections: Vec<Section<'a>> = n
            .segments
            .iter()
            .map(|s| {
                let mut flags = vec!["ALLOC".to_string()];
                if !s.data.is_empty() {
                    flags.push("CONTENTS".into());
                    flags.push("LOAD".into());
                }
                if s.is_code {
                    flags.push("CODE".into());
                } else {
                    flags.push("DATA".into());
                }
                Section {
                    index: None,
                    name: format!(
                        "{}{}",
                        if s.is_code { "CODE" } else { "DATA" },
                        s.index
                    ),
                    size: s.mem_size,
                    header_size: s.file_len as u64,
                    vma: s.vma,
                    lma: s.vma,
                    file_off: s.file_off,
                    align_pow: 4,
                    flags,
                    contents: !s.data.is_empty(),
                    alloc: true,
                    code: s.is_code,
                    data: Cow::Owned(s.data.clone()),
                }
            })
            .collect();
        Obj {
            path: path.to_string(),
            data,
            own: None,
            thunks16: Vec::new(),
            file: None,
            sections,
            bits64: false,
            disasm_bits64: std::sync::atomic::AtomicBool::new(false),
            pdata: std::sync::OnceLock::new(),
            dotnet: std::sync::OnceLock::new(),
            jvm: std::sync::OnceLock::new(),
            lua: std::sync::OnceLock::new(),
            wasm: std::sync::OnceLock::new(),
            pyc: std::sync::OnceLock::new(),
            dex: std::sync::OnceLock::new(),
            mips_got_calls: std::sync::OnceLock::new(),
            arm_code: std::sync::Mutex::new(None),
            riscv_exts: std::sync::OnceLock::new(),
            machine: None,
            format_name: "ne-i8086".into(),
            arch_name: "i8086".into(),
            arch: Arch::X86,
            relocatable: false,
        }
    }

    /// A DOS MZ program: its load module as 16-bit x86 code & data, at offset 0.
    pub fn dos(path: &str, data: &'a [u8], m: &crate::mz::Mz) -> Obj<'a> {
        let body = &data[m.header as usize..m.load_end as usize];
        let section = Section {
            index: None,
            name: "load module".into(),
            size: body.len() as u64,
            header_size: body.len() as u64,
            vma: 0,
            lma: 0,
            file_off: m.header,
            align_pow: 4,
            flags: ["CONTENTS", "ALLOC", "LOAD", "CODE", "DATA"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            contents: true,
            alloc: true,
            code: true,
            data: Cow::Borrowed(body),
        };
        Obj {
            path: path.to_string(),
            data,
            own: None,
            thunks16: Vec::new(),
            file: None,
            sections: vec![section],
            bits64: false,
            disasm_bits64: std::sync::atomic::AtomicBool::new(false),
            pdata: std::sync::OnceLock::new(),
            dotnet: std::sync::OnceLock::new(),
            jvm: std::sync::OnceLock::new(),
            lua: std::sync::OnceLock::new(),
            wasm: std::sync::OnceLock::new(),
            pyc: std::sync::OnceLock::new(),
            dex: std::sync::OnceLock::new(),
            mips_got_calls: std::sync::OnceLock::new(),
            arm_code: std::sync::Mutex::new(None),
            riscv_exts: std::sync::OnceLock::new(),
            machine: None,
            format_name: "msdos".into(),
            arch_name: "i8086".into(),
            arch: Arch::X86,
            relocatable: false,
        }
    }

    /// Treat the whole input as one section of raw bytes (`-b binary`).
    pub fn raw_binary(
        path: &str,
        data: &'a [u8],
        arch: Arch,
        arch_name: &str,
        vma: u64,
    ) -> Obj<'a> {
        let bits64 = matches!(arch, Arch::X86_64 | Arch::Aarch64);
        let section = Section {
            index: None,
            name: ".data".into(),
            size: data.len() as u64,
            header_size: data.len() as u64,
            vma,
            lma: vma,
            file_off: 0,
            align_pow: 0,
            flags: ["CONTENTS", "ALLOC", "LOAD", "DATA"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            contents: true,
            alloc: true,
            code: false,
            data: Cow::Borrowed(data),
        };
        Obj {
            path: path.to_string(),
            data,
            own: None,
            thunks16: Vec::new(),
            file: None,
            sections: vec![section],
            bits64: false,
            disasm_bits64: std::sync::atomic::AtomicBool::new(false),
            pdata: std::sync::OnceLock::new(),
            dotnet: std::sync::OnceLock::new(),
            jvm: std::sync::OnceLock::new(),
            lua: std::sync::OnceLock::new(),
            wasm: std::sync::OnceLock::new(),
            pyc: std::sync::OnceLock::new(),
            dex: std::sync::OnceLock::new(),
            mips_got_calls: std::sync::OnceLock::new(),
            arm_code: std::sync::Mutex::new(None),
            riscv_exts: std::sync::OnceLock::new(),
            machine: Some((arch_name.to_string(), bits64)),
            format_name: if arch_name.to_ascii_lowercase().ends_with("be")
                || arch_name.to_ascii_lowercase().ends_with("eb")
            {
                "binary-big".into()
            } else {
                "binary".into()
            },
            arch_name: arch_name.to_string(),
            arch,
            relocatable: false,
        }
    }

    /// Number of hex digits used to print a full address.
    pub fn addr_digits(&self) -> usize {
        if self.bits64
            || self
                .disasm_bits64
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            16
        } else {
            8
        }
    }

    pub fn fmt_vma(&self, v: u64) -> String {
        format!("{:0w$x}", v, w = self.addr_digits())
    }

    pub fn section_by_index(&self, idx: SectionIndex) -> Option<&Section<'a>> {
        self.sections.iter().find(|s| s.index == Some(idx))
    }

    pub fn is_elf(&self) -> bool {
        matches!(
            self.file,
            Some(object::File::Elf32(_)) | Some(object::File::Elf64(_))
        )
    }

    /// Construct an `Obj` for a parsed JVM `.class` file.
    pub fn from_jvm(path: &str, data: &'a [u8], cf: crate::jvm::ClassFile) -> Obj<'a> {
        let section = Section {
            index: Some(object::SectionIndex(0)),
            name: ".class".into(),
            size: data.len() as u64,
            header_size: data.len() as u64,
            vma: 0,
            lma: 0,
            file_off: 0,
            align_pow: 0,
            flags: ["CONTENTS", "ALLOC", "LOAD", "CODE"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            contents: true,
            alloc: true,
            code: true,
            data: Cow::Borrowed(data),
        };
        let jvm_cell = std::sync::OnceLock::new();
        let _ = jvm_cell.set(Some(cf));
        Obj {
            path: path.to_string(),
            data,
            own: None,
            thunks16: Vec::new(),
            file: None,
            sections: vec![section],
            bits64: false,
            disasm_bits64: std::sync::atomic::AtomicBool::new(false),
            pdata: std::sync::OnceLock::new(),
            dotnet: std::sync::OnceLock::new(),
            jvm: jvm_cell,
            lua: std::sync::OnceLock::new(),
            wasm: std::sync::OnceLock::new(),
            pyc: std::sync::OnceLock::new(),
            dex: std::sync::OnceLock::new(),
            mips_got_calls: std::sync::OnceLock::new(),
            arm_code: std::sync::Mutex::new(None),
            riscv_exts: std::sync::OnceLock::new(),
            machine: None,
            format_name: "jvm-class".into(),
            arch_name: "jvm".into(),
            arch: Arch::Other,
            relocatable: false,
        }
    }

    /// Parsed .NET (ECMA-335) metadata, when the binary is a .NET assembly.
    pub fn dotnet(&self) -> Option<&crate::dotnet::Assembly> {
        self.dotnet
            .get_or_init(|| crate::dotnet::parse(self))
            .as_ref()
    }

    /// Parsed JVM `.class` metadata, when the binary is a Java class file.
    pub fn jvm(&self) -> Option<&crate::jvm::ClassFile> {
        self.jvm.get().and_then(|o| o.as_ref())
    }

    /// Construct an `Obj` for a parsed Lua 5.1–5.4 `.luac` binary chunk.
    pub fn from_lua(path: &str, data: &'a [u8], chunk: crate::lua::LuaChunk) -> Obj<'a> {
        let section = Section {
            index: Some(object::SectionIndex(0)),
            name: ".luac".into(),
            size: data.len() as u64,
            header_size: data.len() as u64,
            vma: 0,
            lma: 0,
            file_off: 0,
            align_pow: 0,
            flags: ["CONTENTS", "ALLOC", "LOAD", "CODE"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            contents: true,
            alloc: true,
            code: true,
            data: Cow::Borrowed(data),
        };
        let lua_cell = std::sync::OnceLock::new();
        let _ = lua_cell.set(Some(chunk));
        Obj {
            path: path.to_string(),
            data,
            own: None,
            thunks16: Vec::new(),
            file: None,
            sections: vec![section],
            bits64: false,
            disasm_bits64: std::sync::atomic::AtomicBool::new(false),
            pdata: std::sync::OnceLock::new(),
            dotnet: std::sync::OnceLock::new(),
            jvm: std::sync::OnceLock::new(),
            lua: lua_cell,
            wasm: std::sync::OnceLock::new(),
            pyc: std::sync::OnceLock::new(),
            dex: std::sync::OnceLock::new(),
            mips_got_calls: std::sync::OnceLock::new(),
            arm_code: std::sync::Mutex::new(None),
            riscv_exts: std::sync::OnceLock::new(),
            machine: None,
            format_name: "lua-chunk".into(),
            arch_name: "lua".into(),
            arch: Arch::Other,
            relocatable: false,
        }
    }

    /// Parsed Lua 5.1–5.4 `.luac` chunk, when the binary is a compiled Lua chunk.
    pub fn lua(&self) -> Option<&crate::lua::LuaChunk> {
        self.lua.get().and_then(|o| o.as_ref())
    }

    /// Construct an `Obj` for a parsed WebAssembly (`.wasm`) module.
    pub fn from_wasm(path: &str, data: &'a [u8], wm: crate::wasm::WasmModule) -> Obj<'a> {
        let section = Section {
            index: Some(object::SectionIndex(0)),
            name: ".wasm".into(),
            size: data.len() as u64,
            header_size: data.len() as u64,
            vma: 0,
            lma: 0,
            file_off: 0,
            align_pow: 0,
            flags: ["CONTENTS", "ALLOC", "LOAD", "CODE"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            contents: true,
            alloc: true,
            code: true,
            data: Cow::Borrowed(data),
        };
        let wasm_cell = std::sync::OnceLock::new();
        let _ = wasm_cell.set(Some(wm));
        Obj {
            path: path.to_string(),
            data,
            own: None,
            thunks16: Vec::new(),
            file: None,
            sections: vec![section],
            bits64: false,
            disasm_bits64: std::sync::atomic::AtomicBool::new(false),
            pdata: std::sync::OnceLock::new(),
            dotnet: std::sync::OnceLock::new(),
            jvm: std::sync::OnceLock::new(),
            lua: std::sync::OnceLock::new(),
            wasm: wasm_cell,
            pyc: std::sync::OnceLock::new(),
            dex: std::sync::OnceLock::new(),
            mips_got_calls: std::sync::OnceLock::new(),
            arm_code: std::sync::Mutex::new(None),
            riscv_exts: std::sync::OnceLock::new(),
            machine: None,
            format_name: "wasm".into(),
            arch_name: "wasm32".into(),
            arch: Arch::Other,
            relocatable: false,
        }
    }

    /// Parsed WebAssembly module, when the binary is a `.wasm` file.
    pub fn wasm(&self) -> Option<&crate::wasm::WasmModule> {
        self.wasm.get().and_then(|o| o.as_ref())
    }

    /// Construct an `Obj` for a parsed Python `.pyc` bytecode file.
    pub fn from_pyc(path: &str, data: &'a [u8], pyc: crate::pyc::PycFile) -> Obj<'a> {
        let format_name = pyc.format_name();
        let section = Section {
            index: Some(object::SectionIndex(0)),
            name: ".pyc".into(),
            size: data.len() as u64,
            header_size: data.len() as u64,
            vma: 0,
            lma: 0,
            file_off: 0,
            align_pow: 0,
            flags: ["CONTENTS", "ALLOC", "LOAD", "CODE"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            contents: true,
            alloc: true,
            code: true,
            data: Cow::Borrowed(data),
        };
        let pyc_cell = std::sync::OnceLock::new();
        let _ = pyc_cell.set(Some(pyc));
        Obj {
            path: path.to_string(),
            data,
            own: None,
            thunks16: Vec::new(),
            file: None,
            sections: vec![section],
            bits64: false,
            disasm_bits64: std::sync::atomic::AtomicBool::new(false),
            pdata: std::sync::OnceLock::new(),
            dotnet: std::sync::OnceLock::new(),
            jvm: std::sync::OnceLock::new(),
            lua: std::sync::OnceLock::new(),
            wasm: std::sync::OnceLock::new(),
            pyc: pyc_cell,
            dex: std::sync::OnceLock::new(),
            mips_got_calls: std::sync::OnceLock::new(),
            arm_code: std::sync::Mutex::new(None),
            riscv_exts: std::sync::OnceLock::new(),
            machine: None,
            format_name,
            arch_name: "python".into(),
            arch: Arch::Other,
            relocatable: false,
        }
    }

    /// Parsed Python `.pyc` file, when the binary is a compiled Python bytecode file.
    pub fn pyc(&self) -> Option<&crate::pyc::PycFile> {
        self.pyc.get().and_then(|o| o.as_ref())
    }

    /// Construct an `Obj` for a parsed Android Dalvik `.dex` file.
    pub fn from_dex(path: &str, data: &'a [u8], dex: crate::dex::DexFile) -> Obj<'a> {
        let format_name = format!("dalvik-dex-{}", dex.version);
        let section = Section {
            index: Some(object::SectionIndex(0)),
            name: ".dex".into(),
            size: data.len() as u64,
            header_size: data.len() as u64,
            vma: 0,
            lma: 0,
            file_off: 0,
            align_pow: 0,
            flags: ["CONTENTS", "ALLOC", "LOAD", "CODE"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            contents: true,
            alloc: true,
            code: true,
            data: Cow::Borrowed(data),
        };
        let dex_cell = std::sync::OnceLock::new();
        let _ = dex_cell.set(Some(dex));
        Obj {
            path: path.to_string(),
            data,
            own: None,
            thunks16: Vec::new(),
            file: None,
            sections: vec![section],
            bits64: false,
            disasm_bits64: std::sync::atomic::AtomicBool::new(false),
            pdata: std::sync::OnceLock::new(),
            dotnet: std::sync::OnceLock::new(),
            jvm: std::sync::OnceLock::new(),
            lua: std::sync::OnceLock::new(),
            wasm: std::sync::OnceLock::new(),
            pyc: std::sync::OnceLock::new(),
            dex: dex_cell,
            mips_got_calls: std::sync::OnceLock::new(),
            arm_code: std::sync::Mutex::new(None),
            riscv_exts: std::sync::OnceLock::new(),
            machine: None,
            format_name,
            arch_name: "dalvik".into(),
            arch: Arch::Other,
            relocatable: false,
        }
    }

    /// Parsed Android Dalvik `.dex` file, when the binary is a Dalvik executable.
    pub fn dex(&self) -> Option<&crate::dex::DexFile> {
        self.dex.get().and_then(|o| o.as_ref())
    }

    /// Enabled RISC-V optional and vendor ISA extensions for this binary.
    pub fn riscv_exts(&self) -> crate::disasm::riscv::RiscvExts {
        *self
            .riscv_exts
            .get_or_init(|| crate::disasm::riscv::detect_exts(self))
    }

    /// Apply `-M` RISC-V extension overrides on top of auto-detected extensions.
    pub fn apply_riscv_ext_options(&self, opts: &[String]) {
        if opts.is_empty() {
            return;
        }
        let mut exts = crate::disasm::riscv::detect_exts(self);
        for o in opts {
            exts.apply_option(o);
        }
        let _ = self.riscv_exts.set(exts);
    }
}

/// BFD target name and architecture name for a file.
fn bfd_names(file: &object::File) -> (String, String) {
    use Architecture as A;
    let le = file.is_little_endian();
    let arch = file.architecture();
    let arch_name = match arch {
        A::X86_64 => "i386:x86-64",
        A::X86_64_X32 => "i386:x64-32",
        A::I386 => "i386",
        A::Aarch64 => "aarch64",
        A::Aarch64_Ilp32 => "aarch64:ilp32",
        A::Arm => "arm",
        A::Riscv64 => "riscv:rv64",
        A::Riscv32 => "riscv:rv32",
        A::Mips => "mips",
        A::Mips64 => "mips:isa64",
        A::PowerPc => "powerpc:common",
        A::PowerPc64 => "powerpc:common64",
        A::S390x => "s390:64-bit",
        A::Sparc64 => "sparc:v9",
        A::Sparc => "sparc",
        A::LoongArch64 => "Loongarch64",
        A::Wasm32 => "wasm32",
        _ => "UNKNOWN!",
    }
    .to_string();
    let endian = if le { "little" } else { "big" };
    let format = match file.format() {
        BinaryFormat::Elf => {
            let bits = if file.is_64() { 64 } else { 32 };
            match arch {
                A::X86_64 => "elf64-x86-64".into(),
                A::X86_64_X32 => "elf32-x86-64".into(),
                A::I386 => "elf32-i386".into(),
                A::Aarch64 => format!("elf64-{endian}aarch64"),
                A::Aarch64_Ilp32 => format!("elf32-{endian}aarch64"),
                A::Arm => format!("elf32-{endian}arm"),
                A::Riscv64 | A::Riscv32 => format!("elf{bits}-{endian}riscv"),
                A::Mips | A::Mips64 => format!("elf{bits}-trad{endian}mips"),
                A::PowerPc => "elf32-powerpc".into(),
                A::PowerPc64 => {
                    if le {
                        "elf64-powerpcle".into()
                    } else {
                        "elf64-powerpc".into()
                    }
                }
                A::S390x => "elf64-s390".into(),
                A::Sparc64 => "elf64-sparc".into(),
                A::Sparc => "elf32-sparc".into(),
                A::LoongArch64 => "elf64-loongarch".into(),
                _ => format!("elf{bits}-{endian}"),
            }
        }
        BinaryFormat::Coff | BinaryFormat::Pe => {
            let prefix = if file.format() == BinaryFormat::Pe {
                "pei"
            } else {
                "pe"
            };
            match arch {
                A::X86_64 => format!("{prefix}-x86-64"),
                A::I386 => format!("{prefix}-i386"),
                A::Aarch64 => format!("{prefix}-aarch64-little"),
                A::Arm => format!("{prefix}-arm-little"),
                _ => format!("{prefix}-unknown"),
            }
        }
        BinaryFormat::MachO => match arch {
            A::X86_64 => "mach-o-x86-64".into(),
            A::Aarch64 => "mach-o-arm64".into(),
            A::I386 => "mach-o-i386".into(),
            A::Arm => "mach-o-arm".into(),
            _ => {
                if le {
                    "mach-o-le".into()
                } else {
                    "mach-o-be".into()
                }
            }
        },
        BinaryFormat::Wasm => "wasm".into(),
        BinaryFormat::Xcoff => {
            if file.is_64() {
                "aix5coff64-rs6000".into()
            } else {
                "aixcoff-rs6000".into()
            }
        }
        _ => "unknown".into(),
    };
    (format, arch_name)
}

fn log2_align(a: u64) -> u32 {
    // (The power of two at or above `a`, as its exponent; not
    // `next_power_of_two`, which overflows above 2^63 in a damaged file.)
    if a <= 1 {
        0
    } else {
        u64::BITS - (a - 1).leading_zeros()
    }
}

pub fn is_debug_name(name: &str) -> bool {
    name.starts_with(".debug")
        || name.starts_with(".zdebug")
        || name.starts_with(".gnu.debuglto_.debug_")
        || name.starts_with(".gnu.linkonce.wi.")
}

fn elf_sections<'a, Elf: FileHeader<Endian = Endianness>>(
    f: &ElfFile<'a, Elf>,
) -> Vec<Section<'a>> {
    let endian = f.endian();
    let data = f.data();
    let table = f.elf_section_table();
    let phdrs = f.elf_program_headers();

    // Sections that are the target of static (symtab-linked) relocation sections.
    let mut reloc_targets = HashSet::new();
    // SHT_GROUP sections that are COMDAT groups.
    let mut comdat_groups = HashSet::new();
    for (idx, sh) in table.enumerate() {
        if sh.sh_type(endian) == elf::SHT_GROUP
            && let Ok(Some((flag, _))) = sh.group(endian, data)
            && flag.contains(elf::GRP_COMDAT)
        {
            comdat_groups.insert(idx.0);
        }
        let t = sh.sh_type(endian);
        if t == elf::SHT_REL || t == elf::SHT_RELA || t == elf::SHT_CREL {
            let link = sh.sh_link(endian) as usize;
            let links_symtab = table
                .section(SectionIndex(link))
                .map(|l| l.sh_type(endian) == elf::SHT_SYMTAB)
                .unwrap_or(false);
            if links_symtab && sh.sh_info(endian) != 0 {
                reloc_targets.insert(sh.sh_info(endian) as usize);
            }
        }
    }

    let mut out = Vec::new();
    for section in f.sections() {
        let sh = section.elf_section_header();
        let t = sh.sh_type(endian);
        let fl = sh.sh_flags(endian);
        let alloc = fl.contains(elf::SHF_ALLOC);
        if t == elf::SHT_NULL || t == elf::SHT_SYMTAB || t == elf::SHT_SYMTAB_SHNDX {
            continue;
        }
        if !alloc
            && (t == elf::SHT_STRTAB
                || t == elf::SHT_REL
                || t == elf::SHT_RELA
                || t == elf::SHT_CREL)
        {
            continue;
        }
        let name = section.name().unwrap_or("").to_string();
        let contents = t != elf::SHT_NOBITS;
        let load = alloc && contents;
        let code = fl.contains(elf::SHF_EXECINSTR);
        let reloc = reloc_targets.contains(&section.index().0);
        let debugging = is_debug_name(&name)
            || name.starts_with(".line")
            || name.starts_with(".stab")
            || name == ".gdb_index";

        let mut flags: Vec<String> = Vec::new();
        let mut add = |c: bool, s: &str| {
            if c {
                flags.push(s.to_string())
            }
        };
        add(contents, "CONTENTS");
        add(alloc, "ALLOC");
        add(load, "LOAD");
        add(reloc, "RELOC");
        add(!fl.contains(elf::SHF_WRITE), "READONLY");
        add(code, "CODE");
        add(load && !code, "DATA");
        add(debugging, "DEBUGGING");
        add(
            fl.contains(elf::SHF_EXCLUDE) && t != elf::SHT_GROUP,
            "EXCLUDE",
        );
        add(is_debug_name(&name), "OCTETS");
        add(fl.contains(elf::SHF_TLS), "THREAD_LOCAL");
        add(t == elf::SHT_GROUP, "GROUP");
        if t == elf::SHT_GROUP && comdat_groups.contains(&section.index().0) {
            flags.push("LINK_ONCE_DISCARD".into());
        }
        // (MIPS: register usage and ABI flags, one of each kept when
        // linking.)
        if (t == elf::SHT_MIPS_REGINFO && name == ".reginfo" && sh.sh_size(endian).into() == 24)
            || (t == elf::SectionType(0x7000_002a) && name == ".MIPS.abiflags")
        {
            flags.push("LINK_ONCE_SAME_SIZE".into());
        }

        let vma: u64 = sh.sh_addr(endian).into();
        let size: u64 = sh.sh_size(endian).into();
        let offset: u64 = sh.sh_offset(endian).into();
        // LMA: translate through the PT_LOAD segment that holds the section.
        let mut lma = vma;
        if alloc {
            for ph in phdrs {
                if ph.p_type(endian) != elf::PT_LOAD {
                    continue;
                }
                let pv: u64 = ph.p_vaddr(endian).into();
                let pm: u64 = ph.p_memsz(endian).into();
                let pp: u64 = ph.p_paddr(endian).into();
                // (Checked sums: a damaged header can put a segment's end
                // past the address space.)
                let (Some(end), Some(pend)) = (vma.checked_add(size), pv.checked_add(pm)) else {
                    continue;
                };
                if vma >= pv && end <= pend && (size > 0 || vma < pend) {
                    lma = vma - pv + pp;
                    break;
                }
            }
        }
        let bytes: &'a [u8] = if contents {
            sh.data(endian, data).unwrap_or(&[])
        } else {
            &[]
        };
        out.push(Section {
            index: Some(section.index()),
            name,
            size,
            header_size: size,
            vma,
            lma,
            file_off: offset,
            align_pow: log2_align(sh.sh_addralign(endian).into()),
            flags,
            contents,
            alloc,
            code,
            data: Cow::Borrowed(bytes),
        });
    }
    // An executable or shared library whose section headers are stripped or
    // don't cover its code (OpenWrt `sstrip`, UPX, VMProtect): expose each
    // loaded PT_LOAD segment not covered by a section so code and data can be read.
    let entry: u64 = f.elf_header().e_entry(endian).into();
    let covered = |out: &[Section], a: u64| out.iter().any(|s| s.alloc && a >= s.vma && a < s.vma + s.size);
    let no_alloc = !out.iter().any(|s| s.alloc && s.size > 0);
    if f.elf_header().e_type(endian) != elf::ET_REL
        && (no_alloc || (entry != 0 && !covered(&out, entry)))
        && !crate::switches::on("KIRE_ELF_SEGMENTS_OFF")
    {
        for (k, ph) in phdrs.iter().enumerate() {
            if ph.p_type(endian) != elf::PT_LOAD {
                continue;
            }
            let vma: u64 = ph.p_vaddr(endian).into();
            let off: u64 = ph.p_offset(endian).into();
            let filesz: u64 = ph.p_filesz(endian).into();
            let pf = ph.p_flags(endian);
            if filesz == 0 || covered(&out, vma) || covered(&out, vma + filesz - 1) {
                continue;
            }
            let Some(bytes) = data.get(off as usize..(off + filesz) as usize) else {
                continue;
            };
            let code = pf.0 & elf::PF_X.0 != 0;
            let mut flags: Vec<String> = ["CONTENTS", "ALLOC", "LOAD"].iter().map(|x| x.to_string()).collect();
            if pf.0 & elf::PF_W.0 == 0 {
                flags.push("READONLY".into());
            }
            flags.push(if code { "CODE" } else { "DATA" }.into());
            out.push(Section {
                index: None,
                name: format!("segment{k}"),
                size: filesz,
                header_size: filesz,
                vma,
                lma: vma,
                file_off: off,
                align_pow: 12,
                flags,
                contents: true,
                alloc: true,
                code,
                data: Cow::Borrowed(bytes),
            });
        }
    }
    out
}

/// Dynamic symbol parsed directly from `PT_DYNAMIC` (for `sstrip`/packed ELFs
/// whose section headers have been removed).
#[derive(Clone, Debug)]
pub(crate) struct ElfDynSym {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub st_info: u8,
    pub st_other: u8,
    pub shndx: u16,
}

/// Dynamic relocation parsed directly from `PT_DYNAMIC` (`DT_JMPREL` / `DT_RELA` / `DT_REL`).
#[derive(Clone, Debug)]
pub(crate) struct ElfDynReloc {
    pub offset: u64,
    pub r_type: u32,
    pub sym_idx: usize,
}

/// Dynamic-linking metadata extracted straight from `PT_LOAD` + `PT_DYNAMIC`,
/// working even when section headers (`e_shnum == 0`) have been stripped.
#[derive(Clone, Debug, Default)]
pub(crate) struct ElfDynamicInfo {
    pub needed: Vec<String>,
    pub soname: Option<String>,
    pub rpath: Vec<String>,
    pub runpath: Vec<String>,
    pub flags_1: u64,
    pub init: Option<u64>,
    pub fini: Option<u64>,
    pub symbols: Vec<ElfDynSym>,
    pub relocs: Vec<ElfDynReloc>,
}

/// Parse `PT_DYNAMIC` metadata directly from ELF32 or ELF64 program headers.
pub(crate) fn elf_dynamic_info(d: &[u8]) -> Option<ElfDynamicInfo> {
    if d.len() < 52 || &d[..4] != b"\x7fELF" {
        return None;
    }
    let class64 = match d[4] {
        2 => true,
        1 => false,
        _ => return None,
    };
    let big = match d[5] {
        1 => false,
        2 => true,
        _ => return None,
    };
    if class64 && d.len() < 64 {
        return None;
    }
    let u16_at = |x: usize| -> Option<u16> {
        let b: [u8; 2] = d.get(x..x + 2)?.try_into().ok()?;
        Some(if big { u16::from_be_bytes(b) } else { u16::from_le_bytes(b) })
    };
    let u32_at = |x: usize| -> Option<u32> {
        let b: [u8; 4] = d.get(x..x + 4)?.try_into().ok()?;
        Some(if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    };
    let u64_at = |x: usize| -> Option<u64> {
        let b: [u8; 8] = d.get(x..x + 8)?.try_into().ok()?;
        Some(if big { u64::from_be_bytes(b) } else { u64::from_le_bytes(b) })
    };
    let (phoff, phentsize, phnum) = if class64 {
        (u64_at(32)?, u16_at(54)? as u64, u16_at(56)? as u64)
    } else {
        (u32_at(28)? as u64, u16_at(42)? as u64, u16_at(44)? as u64)
    };
    if phentsize < if class64 { 56 } else { 32 } {
        return None;
    }
    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut dynamic = None;
    for i in 0..phnum.min(256) {
        let p = phoff.checked_add(i.checked_mul(phentsize)?)? as usize;
        let (pt, off, va, fsz) = if class64 {
            (u32_at(p)?, u64_at(p + 8)?, u64_at(p + 16)?, u64_at(p + 32)?)
        } else {
            (u32_at(p)?, u32_at(p + 4)? as u64, u32_at(p + 8)? as u64, u32_at(p + 16)? as u64)
        };
        if pt == 1 && fsz > 0 {
            loads.push((va, off, fsz));
        } else if pt == 2 && fsz > 0 {
            dynamic = Some((off, fsz));
        }
    }
    let (doff, dsz) = dynamic?;
    let vma_to_off = |va: u64| -> Option<usize> {
        loads
            .iter()
            .find(|(v, _, n)| va >= *v && va < v.saturating_add(*n))
            .map(|(v, off, _)| (off + (va - v)) as usize)
    };
    let step = if class64 { 16usize } else { 8usize };
    let mut needed_offs: Vec<u64> = Vec::new();
    let mut soname_off: Option<u64> = None;
    let mut rpath_offs: Vec<u64> = Vec::new();
    let mut runpath_offs: Vec<u64> = Vec::new();
    let mut tags = crate::hmap::HashMap::default();
    let count = ((dsz as usize) / step).min(4096);
    for k in 0..count {
        let x = (doff as usize).checked_add(k * step)?;
        let (tag, val) = if class64 {
            (u64_at(x)?, u64_at(x + 8)?)
        } else {
            (u32_at(x)? as u64, u32_at(x + 4)? as u64)
        };
        if tag == 0 {
            break;
        }
        match tag {
            1 => needed_offs.push(val),
            14 => soname_off = Some(val),
            15 => rpath_offs.push(val),
            29 => runpath_offs.push(val),
            _ => {
                tags.entry(tag).or_insert(val);
            }
        }
    }
    let strtab_va = *tags.get(&5)?;
    let str_off = vma_to_off(strtab_va)?;
    let str_sz = tags
        .get(&10)
        .copied()
        .map(|n| (n as usize).min(d.len().saturating_sub(str_off)))
        .unwrap_or_else(|| d.len().saturating_sub(str_off));
    let strtab = d.get(str_off..str_off + str_sz)?;
    let cstr = |off: u64| -> Option<String> {
        let tail = strtab.get(off as usize..)?;
        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        Some(String::from_utf8_lossy(&tail[..end]).into_owned())
    };

    let mut info = ElfDynamicInfo {
        needed: needed_offs.into_iter().filter_map(&cstr).filter(|s| !s.is_empty()).collect(),
        soname: soname_off.and_then(cstr).filter(|s| !s.is_empty()),
        rpath: rpath_offs
            .into_iter()
            .filter_map(&cstr)
            .flat_map(|p| p.split(':').filter(|s| !s.is_empty()).map(str::to_string).collect::<Vec<_>>())
            .collect(),
        runpath: runpath_offs
            .into_iter()
            .filter_map(&cstr)
            .flat_map(|p| p.split(':').filter(|s| !s.is_empty()).map(str::to_string).collect::<Vec<_>>())
            .collect(),
        flags_1: tags.get(&0x6fff_fffb).copied().unwrap_or(0),
        init: tags.get(&12).copied().filter(|&v| v != 0),
        fini: tags.get(&13).copied().filter(|&v| v != 0),
        symbols: Vec::new(),
        relocs: Vec::new(),
    };

    // Parse DT_SYMTAB using DT_HASH nchain (or DT_STRTAB - DT_SYMTAB fallback).
    if let Some(&symtab_va) = tags.get(&6)
        && let Some(sym_off) = vma_to_off(symtab_va)
    {
        let syment = tags
            .get(&11)
            .copied()
            .filter(|&e| e >= if class64 { 24 } else { 16 })
            .unwrap_or(if class64 { 24 } else { 16 }) as usize;
        let nsyms_hash = tags
            .get(&4)
            .and_then(|&hva| vma_to_off(hva))
            .and_then(|hoff| u32_at(hoff + 4))
            .map(|n| n as usize);
        let nsyms_gap = (symtab_va < strtab_va).then(|| ((strtab_va - symtab_va) as usize) / syment);
        let nsyms = nsyms_hash.or(nsyms_gap).unwrap_or(0).min(65536);
        info.symbols.reserve(nsyms);
        for i in 0..nsyms {
            let x = sym_off + i * syment;
            if x + syment > d.len() {
                break;
            }
            let (name_off, addr, size, st_info, st_other, shndx) = if class64 {
                let name_off = u32_at(x)? as u64;
                let st_info = d[x + 4];
                let st_other = d[x + 5];
                let shndx = u16_at(x + 6)?;
                let addr = u64_at(x + 8)?;
                let size = u64_at(x + 16)?;
                (name_off, addr, size, st_info, st_other, shndx)
            } else {
                let name_off = u32_at(x)? as u64;
                let addr = u32_at(x + 4)? as u64;
                let size = u32_at(x + 8)? as u64;
                let st_info = d[x + 12];
                let st_other = d[x + 13];
                let shndx = u16_at(x + 14)?;
                (name_off, addr, size, st_info, st_other, shndx)
            };
            info.symbols.push(ElfDynSym {
                name: cstr(name_off).unwrap_or_default(),
                addr,
                size,
                st_info,
                st_other,
                shndx,
            });
        }
    }

    // Parse dynamic relocation tables: DT_JMPREL, DT_RELA, and DT_REL.
    let mut seen_offsets = crate::hmap::HashSet::default();
    let mut parse_relocs = |table_va: u64, total_sz: u64, is_rela: bool| {
        let Some(off) = vma_to_off(table_va) else { return };
        let ent = match (class64, is_rela) {
            (true, true) => 24usize,
            (true, false) => 16usize,
            (false, true) => 12usize,
            (false, false) => 8usize,
        };
        let n = ((total_sz as usize) / ent).min(65536);
        for i in 0..n {
            let x = off + i * ent;
            if x + ent > d.len() {
                break;
            }
            let (offset, sym_idx, r_type) = if class64 {
                let (Some(o), Some(ri)) = (u64_at(x), u64_at(x + 8)) else { break };
                (o, (ri >> 32) as usize, ri as u32)
            } else {
                let (Some(o), Some(ri)) = (u32_at(x), u32_at(x + 4)) else { break };
                (o as u64, (ri >> 8) as usize, ri & 0xff)
            };
            if seen_offsets.insert(offset) {
                info.relocs.push(ElfDynReloc {
                    offset,
                    r_type,
                    sym_idx,
                });
            }
        }
    };
    if let (Some(&va), Some(&sz)) = (tags.get(&23), tags.get(&2)) {
        let is_rela = tags.get(&20).copied().unwrap_or(if class64 { 7 } else { 17 }) == 7;
        parse_relocs(va, sz, is_rela);
    }
    if let (Some(&va), Some(&sz)) = (tags.get(&7), tags.get(&8)) {
        parse_relocs(va, sz, true);
    }
    if let (Some(&va), Some(&sz)) = (tags.get(&17), tags.get(&18)) {
        parse_relocs(va, sz, false);
    }
    Some(info)
}

fn coff_sections<'a>(file: &object::File<'a>) -> Vec<Section<'a>> {
    let image = file.format() == BinaryFormat::Pe;
    let default_align = match file.architecture() {
        Architecture::I386 => 2,
        _ => 4,
    };
    let mut comdat_members: HashMap<usize, (String, usize)> = HashMap::new();
    for comdat in file.comdats() {
        let name = comdat.name().unwrap_or("").to_string();
        let sym = comdat.symbol().0;
        for s in comdat.sections() {
            comdat_members.insert(s.0, (name.clone(), sym));
        }
    }
    let mut out = Vec::new();
    for section in file.sections() {
        let c = match section.flags() {
            SectionFlags::Coff { characteristics } => characteristics,
            _ => pe::SectionFlags(0),
        };
        let name = section.name().unwrap_or("").to_string();
        let uninit = c.contains(pe::IMAGE_SCN_CNT_UNINITIALIZED_DATA);
        // (Code: what holds code, or may run: a packer's section of both
        // its stub and the packed data says it is data, but executable.)
        let is_code = c.contains(pe::IMAGE_SCN_CNT_CODE) || c.contains(pe::IMAGE_SCN_MEM_EXECUTE);
        let init = c.contains(pe::IMAGE_SCN_CNT_INITIALIZED_DATA);
        // The header's own numbers: where its bytes are in the file, how
        // many, how big in memory.
        let raw = raw_section_header(file, section.index().0);
        // (Contents: bytes in the file, or a place for them: GNU objdump
        // goes by the header's file offset.)
        let contents = match raw {
            Some((ptr, _, _)) if image => ptr != 0,
            _ => !uninit,
        };
        // (Debugging information: initialised data, but neither loaded
        // nor data to BFD.)
        let dbg_name = name.starts_with(".debug") || name.starts_with(".zdebug");
        let dbg_data = init && dbg_name;
        let init = init && !dbg_data;
        let alloc = c.contains(pe::IMAGE_SCN_CNT_CODE) || init || uninit;
        let load = c.contains(pe::IMAGE_SCN_CNT_CODE) || init;
        let reloc = !image && section.relocations().next().is_some();
        let debugging = c.contains(pe::IMAGE_SCN_LNK_INFO) || dbg_name;
        let align_bits = (c.0 & pe::IMAGE_SCN_ALIGN_MASK) >> 20;
        let align_pow = if align_bits > 0 {
            align_bits - 1
        } else if name == ".pdata" {
            2
        } else if image && dbg_name {
            0
        } else if image && file.architecture() == Architecture::X86_64 {
            // (BFD's table for x86-64 images: 16 bytes for these, 4 for
            // the rest.)
            if name == ".bss"
                || [".data", ".rdata", ".text"]
                    .iter()
                    .any(|p| name.starts_with(p))
            {
                4
            } else {
                2
            }
        } else {
            default_align
        };

        let mut flags: Vec<String> = Vec::new();
        let mut add = |cond: bool, s: &str| {
            if cond {
                flags.push(s.to_string())
            }
        };
        add(contents, "CONTENTS");
        add(alloc, "ALLOC");
        add(load, "LOAD");
        add(reloc, "RELOC");
        add(!c.contains(pe::IMAGE_SCN_MEM_WRITE), "READONLY");
        add(is_code, "CODE");
        add(init, "DATA");
        add(debugging, "DEBUGGING");
        add(c.contains(pe::IMAGE_SCN_LNK_REMOVE), "EXCLUDE");
        add(c.contains(pe::IMAGE_SCN_MEM_SHARED), "SHARED");
        add(!c.contains(pe::IMAGE_SCN_MEM_READ), "NOREAD");
        if c.contains(pe::IMAGE_SCN_LNK_COMDAT) {
            match comdat_members.get(&section.index().0) {
                Some((n, i)) => flags.push(format!("LINK_ONCE_DISCARD (COMDAT {n} {i})")),
                None => flags.push("LINK_ONCE_DISCARD".into()),
            }
        }
        let data: Cow<'a, [u8]> = if contents {
            Cow::Borrowed(section.data().unwrap_or(&[]))
        } else {
            Cow::Borrowed(&[])
        };
        // (BFD: the bytes in the file, unless there are more of them than
        // memory, or none of a section of zeros.)
        let header_size = match raw {
            Some((_, raw_size, vsize)) if image => {
                let (raw_size, vsize) = (raw_size as u64, vsize as u64);
                if vsize > 0 && ((uninit && raw_size == 0) || raw_size > vsize) {
                    vsize
                } else {
                    raw_size
                }
            }
            _ => section.size(),
        };
        let file_off = match raw {
            Some((ptr, _, _)) if image => ptr as u64,
            _ => section.file_range().map(|r| r.0).unwrap_or(0),
        };
        out.push(Section {
            index: Some(section.index()),
            name,
            size: section.size(),
            header_size,
            vma: section.address(),
            lma: section.address(),
            file_off,
            align_pow,
            flags,
            contents,
            alloc,
            code: is_code,
            data,
        });
    }
    out
}

/// A PE or COFF section header's file offset, bytes in the file and size
/// in memory (`index` as the object crate counts, from 1).
fn raw_section_header(file: &object::File<'_>, index: usize) -> Option<(u32, u32, u32)> {
    use object::LittleEndian as LE;
    let h = match file {
        object::File::Pe32(f) => f
            .section_table()
            .section(object::SectionIndex(index))
            .ok()?,
        object::File::Pe64(f) => f
            .section_table()
            .section(object::SectionIndex(index))
            .ok()?,
        object::File::Coff(f) => f
            .coff_section_table()
            .section(object::SectionIndex(index))
            .ok()?,
        _ => return None,
    };
    Some((
        h.pointer_to_raw_data.get(LE),
        h.size_of_raw_data.get(LE),
        h.virtual_size.get(LE),
    ))
}

fn macho_section_name(seg: &str, sect: &str) -> String {
    let table = [
        (".text", "__TEXT", "__text"),
        (".const", "__TEXT", "__const"),
        (".cstring", "__TEXT", "__cstring"),
        (".literal4", "__TEXT", "__literal4"),
        (".literal8", "__TEXT", "__literal8"),
        (".data", "__DATA", "__data"),
        (".bss", "__DATA", "__bss"),
        (".const_data", "__DATA", "__const"),
        (".common", "__DATA", "__common"),
    ];
    for (bfd, s, n) in table {
        if s == seg && n == sect {
            return bfd.to_string();
        }
    }
    if seg == "__DWARF"
        && let Some(rest) = sect.strip_prefix("__")
    {
        return format!(".{rest}");
    }
    format!("{seg}.{sect}")
}

fn macho_sections<'a>(file: &object::File<'a>) -> Vec<Section<'a>> {
    let mut out = Vec::new();
    for section in file.sections() {
        let flags_raw = match section.flags() {
            SectionFlags::MachO { flags, .. } => flags.0,
            _ => 0,
        };
        let sect_type = (flags_raw & macho::SECTION_TYPE) as u8;
        let seg = section
            .segment_name()
            .ok()
            .flatten()
            .unwrap_or("")
            .to_string();
        let sect = section.name().unwrap_or("").to_string();
        let contents = sect_type != macho::S_ZEROFILL.0
            && sect_type != macho::S_GB_ZEROFILL.0
            && sect_type != macho::S_THREAD_LOCAL_ZEROFILL.0;
        let debug = flags_raw & macho::S_ATTR_DEBUG.0 != 0 || seg == "__DWARF";
        let alloc = !debug;
        let load = alloc && contents;
        let code = flags_raw
            & (macho::S_ATTR_PURE_INSTRUCTIONS.0 | macho::S_ATTR_SOME_INSTRUCTIONS.0)
            != 0;
        let reloc = section.relocations().next().is_some();
        let mut flags: Vec<String> = Vec::new();
        let mut add = |cond: bool, s: &str| {
            if cond {
                flags.push(s.to_string())
            }
        };
        add(contents, "CONTENTS");
        add(alloc, "ALLOC");
        add(load, "LOAD");
        add(reloc, "RELOC");
        add(seg == "__TEXT" || debug, "READONLY");
        add(code, "CODE");
        add(load && !code, "DATA");
        add(debug, "DEBUGGING");
        let data: Cow<'a, [u8]> = if contents {
            Cow::Borrowed(section.data().unwrap_or(&[]))
        } else {
            Cow::Borrowed(&[])
        };
        out.push(Section {
            index: Some(section.index()),
            name: macho_section_name(&seg, &sect),
            size: section.size(),
            header_size: section.size(),
            vma: section.address(),
            lma: section.address(),
            file_off: section.file_range().map(|r| r.0).unwrap_or(0),
            align_pow: log2_align(section.align()),
            flags,
            contents,
            alloc,
            code,
            data,
        });
    }
    out
}

fn generic_sections<'a>(file: &object::File<'a>) -> Vec<Section<'a>> {
    use object::SectionKind as K;
    let mut out = Vec::new();
    for section in file.sections() {
        let kind = section.kind();
        let contents = !matches!(kind, K::UninitializedData | K::UninitializedTls);
        let code = kind == K::Text;
        let alloc = !matches!(
            kind,
            K::Metadata | K::Debug | K::DebugString | K::Other | K::Note | K::Linker
        );
        let mut flags: Vec<String> = Vec::new();
        if contents {
            flags.push("CONTENTS".into())
        }
        if alloc {
            flags.push("ALLOC".into())
        }
        if alloc && contents {
            flags.push("LOAD".into())
        }
        if matches!(
            kind,
            K::ReadOnlyData | K::ReadOnlyString | K::Text | K::Debug
        ) {
            flags.push("READONLY".into())
        }
        if code {
            flags.push("CODE".into())
        } else if alloc && contents {
            flags.push("DATA".into())
        }
        if kind == K::Debug {
            flags.push("DEBUGGING".into())
        }
        let data: Cow<'a, [u8]> = if contents {
            Cow::Borrowed(section.data().unwrap_or(&[]))
        } else {
            Cow::Borrowed(&[])
        };
        out.push(Section {
            index: Some(section.index()),
            name: section.name().unwrap_or("").to_string(),
            size: section.size(),
            header_size: section.size(),
            vma: section.address(),
            lma: section.address(),
            file_off: section.file_range().map(|r| r.0).unwrap_or(0),
            align_pow: log2_align(section.align()),
            flags,
            contents,
            alloc,
            code,
            data,
        });
    }
    out
}

/// What a file no reader takes is, when it says so in its first bytes: an
/// executable of a kind not read (OS/2's LX, Windows 3.x's NE, a VxD's
/// LE, a DOS program), so the error tells more than "not recognized".
/// What `what_it_is` says of a DOS program.
pub const DOS_MZ: &str = "a DOS MZ executable (16-bit real mode): not supported";

pub fn what_it_is(data: &[u8]) -> Option<&'static str> {
    let at = |o: usize, n: usize| data.get(o..o + n);
    let new_header = |sig: &[u8]| -> Option<&'static str> {
        match sig {
            b"LE" => Some("an LE executable (a Windows VxD or a DOS extender's): not supported"),
            b"NE" => Some("an NE executable (16-bit Windows 3.x or OS/2 1.x) whose headers can't be read"),
            b"PE" => Some("a PE executable whose headers can't be read"),
            _ => None,
        }
    };
    if let Some(w) = at(0, 2).and_then(new_header) {
        return Some(w);
    }
    if at(0, 2) == Some(b"MZ") || at(0, 2) == Some(b"ZM") {
        // e_lfarlc of 0x40 or more says there is a new header at e_lfanew.
        let lfarlc = at(0x18, 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
        let lfanew = at(0x3c, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
        if let (Some(r), Some(n)) = (lfarlc, lfanew)
            && (r >= 0x40 || n >= 0x40)
            && let Some(w) = at(n, 2).and_then(new_header)
        {
            return Some(w);
        }
        return Some(DOS_MZ);
    }
    None
}

#[cfg(test)]
mod sstrip_tests {
    use super::*;

    #[test]
    fn parses_sstrip_shared_library_segments_and_pt_dynamic() {
        // Minimal sectionless (`e_shnum == 0`, `e_entry == 0`) ELF64 RISC-V shared library
        // with PT_LOAD (code + rodata/dynamic tables) and PT_DYNAMIC.
        let mut elf = vec![0u8; 0x600];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        // e_entry = 0 (shared library!)
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2
        // Program header 0: PT_LOAD (0x0..0x600, PF_R|PF_X)
        let ph0 = 64usize;
        elf[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        elf[ph0 + 4..ph0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
        elf[ph0 + 32..ph0 + 40].copy_from_slice(&0x600u64.to_le_bytes()); // p_filesz
        elf[ph0 + 40..ph0 + 48].copy_from_slice(&0x600u64.to_le_bytes()); // p_memsz
        elf[ph0 + 48..ph0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        // Program header 1: PT_DYNAMIC at 0x400 (size 0x100)
        let ph1 = 64 + 56;
        elf[ph1..ph1 + 4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
        elf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes()); // PF_R|PF_W
        elf[ph1 + 8..ph1 + 16].copy_from_slice(&0x400u64.to_le_bytes());
        elf[ph1 + 16..ph1 + 24].copy_from_slice(&0x400u64.to_le_bytes());
        elf[ph1 + 24..ph1 + 32].copy_from_slice(&0x400u64.to_le_bytes());
        elf[ph1 + 32..ph1 + 40].copy_from_slice(&0x100u64.to_le_bytes());
        elf[ph1 + 40..ph1 + 48].copy_from_slice(&0x100u64.to_le_bytes());
        elf[ph1 + 48..ph1 + 56].copy_from_slice(&8u64.to_le_bytes());

        // .dynstr at 0x200
        let dynstr = b"\0libc.so\0libdemo.so\0exported_fn\0ext_import\0";
        elf[0x200..0x200 + dynstr.len()].copy_from_slice(dynstr);
        // Offsets: libc.so=1, libdemo.so=9, exported_fn=20, ext_import=32
        // .dynsym at 0x180 (3 entries * 24 bytes: STN_UNDEF, exported_fn, ext_import)
        let s1 = 0x180 + 24;
        elf[s1..s1 + 4].copy_from_slice(&20u32.to_le_bytes()); // exported_fn
        elf[s1 + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
        elf[s1 + 6..s1 + 8].copy_from_slice(&1u16.to_le_bytes()); // shndx=1 (defined)
        elf[s1 + 8..s1 + 16].copy_from_slice(&0x100u64.to_le_bytes()); // addr=0x100
        elf[s1 + 16..s1 + 24].copy_from_slice(&4u64.to_le_bytes()); // size=4
        let s2 = 0x180 + 48;
        elf[s2..s2 + 4].copy_from_slice(&32u32.to_le_bytes()); // ext_import
        elf[s2 + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
        // shndx=0 (undefined)
        // DT_HASH at 0x280: nbucket=1, nchain=3
        elf[0x280..0x284].copy_from_slice(&1u32.to_le_bytes());
        elf[0x284..0x288].copy_from_slice(&3u32.to_le_bytes());
        // DT_JMPREL at 0x300: 1 RELA64 entry (offset=0x500, sym=2, type=5 R_RISCV_JUMP_SLOT)
        elf[0x300..0x308].copy_from_slice(&0x500u64.to_le_bytes());
        elf[0x308..0x310].copy_from_slice(&((2u64 << 32) | 5u64).to_le_bytes());
        // Code at 0x100: c.ret (0x8082)
        elf[0x100..0x102].copy_from_slice(&0x8082u16.to_le_bytes());
        // PT_DYNAMIC entries at 0x400
        let entries: &[(u64, u64)] = &[
            (1, 1),     // DT_NEEDED libc.so
            (14, 9),    // DT_SONAME libdemo.so
            (4, 0x280), // DT_HASH
            (5, 0x200), // DT_STRTAB
            (10, 64),   // DT_STRSZ
            (6, 0x180), // DT_SYMTAB
            (11, 24),   // DT_SYMENT
            (23, 0x300),// DT_JMPREL
            (2, 24),    // DT_PLTRELSZ
            (20, 7),    // DT_PLTREL = DT_RELA
            (0, 0),
        ];
        for (i, &(tag, val)) in entries.iter().enumerate() {
            let p = 0x400 + i * 16;
            elf[p..p + 8].copy_from_slice(&tag.to_le_bytes());
            elf[p + 8..p + 16].copy_from_slice(&val.to_le_bytes());
        }

        let obj = Obj::parse("libdemo.so", &elf).expect("parse sstrip shared lib");
        assert!(
            obj.sections.iter().any(|s| s.code && s.vma == 0),
            "sstrip shared library must expose executable PT_LOAD segment"
        );
        let di = elf_dynamic_info(&elf).expect("PT_DYNAMIC info");
        assert_eq!(di.needed, vec!["libc.so"]);
        assert_eq!(di.soname.as_deref(), Some("libdemo.so"));
        assert_eq!(di.symbols.len(), 3);
        assert_eq!(di.symbols[1].name, "exported_fn");
        assert_eq!(di.symbols[1].addr, 0x100);
        assert_eq!(di.symbols[2].name, "ext_import");
        assert_eq!(di.symbols[2].shndx, 0);
        assert_eq!(di.relocs.len(), 1);
        assert_eq!(di.relocs[0].offset, 0x500);
        assert_eq!(di.relocs[0].sym_idx, 2);
    }
}
