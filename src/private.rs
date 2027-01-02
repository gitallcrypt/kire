//! `-p`: format-specific ("private") headers.

use std::fmt::Write as _;

use object::read::elf::{Dyn, ElfFile, FileHeader, ProgramHeader};
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, PeFile};
use object::{Endianness, LittleEndian as LE, Object, ObjectSection, elf, macho, pe};

use crate::model::Obj;
use crate::util::ctime;

pub fn dump_private_headers(obj: &Obj, out: &mut String) {
    let Some(file) = obj.file.as_ref() else {
        return;
    };
    match file {
        object::File::Elf32(f) => dump_elf(obj, f, out),
        object::File::Elf64(f) => dump_elf(obj, f, out),
        object::File::Pe32(f) => dump_pe(obj, file, f, out),
        object::File::Pe64(f) => dump_pe(obj, file, f, out),
        object::File::Coff(f) => dump_coff_object(obj, f, out),
        object::File::MachO32(_) | object::File::MachO64(_) => dump_macho(file, out),
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// ELF
// ---------------------------------------------------------------------------

fn phdr_type_name(t: u32) -> String {
    let name = match t {
        0 => "NULL",
        1 => "LOAD",
        2 => "DYNAMIC",
        3 => "INTERP",
        4 => "NOTE",
        5 => "SHLIB",
        6 => "PHDR",
        7 => "TLS",
        0x6474e550 => "EH_FRAME",
        0x6474e551 => "STACK",
        0x6474e552 => "RELRO",
        _ => return format!("0x{t:x}"),
    };
    name.to_string()
}

fn pow2(a: u64) -> u32 {
    if a == 0 { 0 } else { a.trailing_zeros() }
}

fn dump_elf<Elf: FileHeader<Endian = Endianness>>(
    obj: &Obj,
    f: &ElfFile<'_, Elf>,
    out: &mut String,
) {
    let endian = f.endian();
    let data = f.data();
    let w = obj.addr_digits();
    let phdrs = f.elf_program_headers();
    if !phdrs.is_empty() {
        out.push_str("\nProgram Header:\n");
        for ph in phdrs {
            let flags = ph.p_flags(endian).0;
            let mut fl = String::new();
            fl.push(if flags & 4 != 0 { 'r' } else { '-' });
            fl.push(if flags & 2 != 0 { 'w' } else { '-' });
            fl.push(if flags & 1 != 0 { 'x' } else { '-' });
            let rest = flags & !7;
            if rest != 0 {
                let _ = write!(fl, " {rest:x}");
            }
            let off: u64 = ph.p_offset(endian).into();
            let vaddr: u64 = ph.p_vaddr(endian).into();
            let paddr: u64 = ph.p_paddr(endian).into();
            let filesz: u64 = ph.p_filesz(endian).into();
            let memsz: u64 = ph.p_memsz(endian).into();
            let align: u64 = ph.p_align(endian).into();
            let _ = writeln!(
                out,
                "{:>8} off    0x{off:0w$x} vaddr 0x{vaddr:0w$x} paddr 0x{paddr:0w$x} align 2**{}",
                phdr_type_name(ph.p_type(endian).0),
                pow2(align)
            );
            let _ = writeln!(
                out,
                "         filesz 0x{filesz:0w$x} memsz 0x{memsz:0w$x} flags {fl}"
            );
        }
    }

    // Dynamic section.
    if let Ok(dynamic) = f.elf_dynamic_table()
        && !dynamic.is_empty()
    {
        out.push_str("\nDynamic Section:\n");
        let names = elf::machine_names(f.elf_header().e_machine(endian));
        for d in dynamic.dynamics() {
            let tag = d.d_tag(endian);
            if tag == elf::DT_NULL {
                break;
            }
            let val: u64 = d.d_val(endian).into();
            let name = match names.dt.name(tag) {
                Some(n) => n.strip_prefix("DT_").unwrap_or(n).to_string(),
                None => format!("0x{:x}", tag.0),
            };
            let is_string = matches!(
                tag,
                elf::DT_NEEDED
                    | elf::DT_SONAME
                    | elf::DT_RPATH
                    | elf::DT_RUNPATH
                    | elf::DT_AUXILIARY
                    | elf::DT_FILTER
            );
            let value = if is_string {
                dynamic
                    .strings()
                    .get(val as u32)
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .unwrap_or_else(|_| format!("0x{val:0w$x}"))
            } else {
                format!("0x{val:0w$x}")
            };
            let _ = writeln!(out, "  {name:<20} {value}");
        }
    }

    let table = f.elf_section_table();
    // Version definitions.
    if let Ok(Some((mut iter, link))) = table.gnu_verdef(endian, data)
        && let Ok(strings) = table.strings(endian, data, link)
    {
        out.push_str("\nVersion definitions:\n");
        while let Ok(Some((vd, mut auxes))) = iter.next() {
            let mut first = true;
            while let Ok(Some(aux)) = auxes.next() {
                let name = aux
                    .name(endian, strings)
                    .map(|n| String::from_utf8_lossy(n).into_owned())
                    .unwrap_or_default();
                if first {
                    let _ = writeln!(
                        out,
                        "{} 0x{:02x} 0x{:08x} {}",
                        vd.vd_ndx.get(endian),
                        vd.vd_flags.get(endian),
                        vd.vd_hash.get(endian),
                        name
                    );
                    first = false;
                } else {
                    let _ = writeln!(out, "\t{name}");
                }
            }
        }
    }
    // Version references.
    if let Ok(Some((mut iter, link))) = table.gnu_verneed(endian, data)
        && let Ok(strings) = table.strings(endian, data, link)
    {
        out.push_str("\nVersion References:\n");
        while let Ok(Some((vn, mut auxes))) = iter.next() {
            let file = vn
                .file(endian, strings)
                .map(|n| String::from_utf8_lossy(n).into_owned())
                .unwrap_or_default();
            let _ = writeln!(out, "  required from {file}:");
            while let Ok(Some(aux)) = auxes.next() {
                let name = aux
                    .name(endian, strings)
                    .map(|n| String::from_utf8_lossy(n).into_owned())
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "    0x{:08x} 0x{:02x} {:02} {}",
                    aux.vna_hash.get(endian),
                    aux.vna_flags.get(endian),
                    aux.vna_other.get(endian),
                    name
                );
            }
        }
    }
    // ARM's backend says what the header's flags are.
    if f.elf_header().e_machine(endian) == object::elf::EM_ARM {
        let ef: u32 = f.elf_header().e_flags(endian).0;
        let _ = writeln!(out, "{}", crate::disasm::arm32::private_flags(ef));
    }
    // MIPS's: the header's flags, then what `.MIPS.abiflags` says.
    if f.elf_header().e_machine(endian) == object::elf::EM_MIPS {
        let ef: u32 = f.elf_header().e_flags(endian).0;
        let elf64 = f.elf_header().is_class_64();
        let _ = writeln!(out, "{}", crate::disasm::mips::private_flags(ef, elf64));
        if let Some(sec) = object::Object::section_by_name(f, ".MIPS.abiflags")
            && let Ok(d) = object::ObjectSection::data(&sec)
            && let Some(text) = crate::disasm::mips::abiflags(d, f.is_little_endian())
        {
            out.push_str(&text);
        }
    }
    if f.elf_header().e_machine(endian) == object::elf::EM_RISCV {
        let ef: u32 = f.elf_header().e_flags(endian).0;
        let _ = writeln!(out, "{}", crate::disasm::riscv::private_flags(ef));
        if let Some(arch) = crate::disasm::riscv::arch_attr(obj) {
            let _ = writeln!(out, "Tag_RISCV_arch: {arch}");
        }
    }
}

// ---------------------------------------------------------------------------
// PE
// ---------------------------------------------------------------------------

const FILE_CHARACTERISTICS: &[(u16, &str)] = &[
    (0x0001, "relocations stripped"),
    (0x0002, "executable"),
    (0x0004, "line numbers stripped"),
    (0x0008, "symbols stripped"),
    (0x0020, "large address aware"),
    (0x0080, "little endian"),
    (0x0100, "32 bit words"),
    (0x0200, "debugging information removed"),
    (0x0400, "copy to swap file if on removable media"),
    (0x0800, "copy to swap file if on network media"),
    (0x1000, "system file"),
    (0x2000, "DLL"),
    (0x4000, "run only on uniprocessor machine"),
    (0x8000, "big endian"),
];

const DLL_CHARACTERISTICS: &[(u16, &str)] = &[
    (0x0020, "HIGH_ENTROPY_VA"),
    (0x0040, "DYNAMIC_BASE"),
    (0x0080, "FORCE_INTEGRITY"),
    (0x0100, "NX_COMPAT"),
    (0x0200, "NO_ISOLATION"),
    (0x0400, "NO_SEH"),
    (0x0800, "NO_BIND"),
    (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"),
    (0x4000, "GUARD_CF"),
    (0x8000, "TERMINAL_SERVICE_AWARE"),
];

const DIR_NAMES: [&str; 16] = [
    "Export Directory [.edata (or where ever we found it)]",
    "Import Directory [parts of .idata]",
    "Resource Directory [.rsrc]",
    "Exception Directory [.pdata]",
    "Security Directory",
    "Base Relocation Directory [.reloc]",
    "Debug Directory",
    "Description Directory",
    "Special Directory",
    "Thread Storage Directory [.tls]",
    "Load Configuration Directory",
    "Bound Import Directory",
    "Import Address Table Directory",
    "Delay Import Directory",
    "CLR Runtime Header",
    "Reserved",
];

fn subsystem_name(s: u16) -> &'static str {
    match s {
        0 => "unspecified",
        1 => "NT native",
        2 => "Windows GUI",
        3 => "Windows CUI",
        5 => "OS/2 CUI",
        7 => "POSIX CUI",
        9 => "Wince CUI",
        10 => "EFI application",
        11 => "EFI boot service driver",
        12 => "EFI runtime driver",
        13 => "SAL runtime driver",
        14 => "XBOX",
        16 => "Windows boot application",
        _ => "unknown",
    }
}

fn section_name_for_rva(f: &object::File, image_base: u64, rva: u32) -> String {
    let va = image_base + rva as u64;
    for s in f.sections() {
        if va >= s.address() && va < s.address() + s.size().max(1) {
            return s.name().unwrap_or("").to_string();
        }
    }
    String::new()
}

/// Optional-header values, so images and COFF objects print the same way.
#[derive(Default)]
struct OptHdr {
    magic: u16,
    major_linker: u8,
    minor_linker: u8,
    size_of_code: u64,
    size_of_init: u64,
    size_of_uninit: u64,
    entry: u64,
    base_of_code: u64,
    base_of_data: Option<u64>,
    image_base: u64,
    section_alignment: u32,
    file_alignment: u32,
    os_ver: (u16, u16),
    image_ver: (u16, u16),
    subsys_ver: (u16, u16),
    win32_version: u32,
    size_of_image: u32,
    size_of_headers: u32,
    checksum: u32,
    subsystem: u16,
    dll_characteristics: u16,
    stack: (u64, u64),
    heap: (u64, u64),
    loader_flags: u32,
    number_of_rva_and_sizes: u32,
}

fn print_pe_headers(
    ch: u16,
    timestamp: u32,
    oh: &OptHdr,
    dirs: &[(u32, u32)],
    w: usize,
    out: &mut String,
) {
    out.push('\n');
    let _ = writeln!(out, "Characteristics 0x{ch:x}");
    for (bit, name) in FILE_CHARACTERISTICS {
        if ch & bit != 0 {
            let _ = writeln!(out, "\t{name}");
        }
    }
    out.push('\n');
    let _ = writeln!(out, "Time/Date\t\t{}", ctime(timestamp as i64));
    let magic_name = match oh.magic {
        pe::IMAGE_NT_OPTIONAL_HDR32_MAGIC => "\t(PE32)",
        pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => "\t(PE32+)",
        pe::IMAGE_ROM_OPTIONAL_HDR_MAGIC => "\t(ROM)",
        _ => "",
    };
    let _ = writeln!(out, "Magic\t\t\t{:04x}{magic_name}", oh.magic);
    let _ = writeln!(out, "MajorLinkerVersion\t{}", oh.major_linker);
    let _ = writeln!(out, "MinorLinkerVersion\t{}", oh.minor_linker);
    let _ = writeln!(out, "SizeOfCode\t\t{:0w$x}", oh.size_of_code);
    let _ = writeln!(out, "SizeOfInitializedData\t{:0w$x}", oh.size_of_init);
    let _ = writeln!(out, "SizeOfUninitializedData\t{:0w$x}", oh.size_of_uninit);
    let _ = writeln!(out, "AddressOfEntryPoint\t{:0w$x}", oh.entry);
    let _ = writeln!(out, "BaseOfCode\t\t{:0w$x}", oh.base_of_code);
    if let Some(bod) = oh.base_of_data {
        let _ = writeln!(out, "BaseOfData\t\t{:0w$x}", bod);
    }
    let _ = writeln!(out, "ImageBase\t\t{:0w$x}", oh.image_base);
    let _ = writeln!(out, "SectionAlignment\t{:08x}", oh.section_alignment);
    let _ = writeln!(out, "FileAlignment\t\t{:08x}", oh.file_alignment);
    let _ = writeln!(out, "MajorOSystemVersion\t{}", oh.os_ver.0);
    let _ = writeln!(out, "MinorOSystemVersion\t{}", oh.os_ver.1);
    let _ = writeln!(out, "MajorImageVersion\t{}", oh.image_ver.0);
    let _ = writeln!(out, "MinorImageVersion\t{}", oh.image_ver.1);
    let _ = writeln!(out, "MajorSubsystemVersion\t{}", oh.subsys_ver.0);
    let _ = writeln!(out, "MinorSubsystemVersion\t{}", oh.subsys_ver.1);
    let _ = writeln!(out, "Win32Version\t\t{:08x}", oh.win32_version);
    let _ = writeln!(out, "SizeOfImage\t\t{:08x}", oh.size_of_image);
    let _ = writeln!(out, "SizeOfHeaders\t\t{:08x}", oh.size_of_headers);
    let _ = writeln!(out, "CheckSum\t\t{:08x}", oh.checksum);
    let _ = writeln!(
        out,
        "Subsystem\t\t{:08x}\t({})",
        oh.subsystem,
        subsystem_name(oh.subsystem)
    );
    let dc = oh.dll_characteristics;
    let _ = writeln!(out, "DllCharacteristics\t{dc:08x}");
    for (bit, name) in DLL_CHARACTERISTICS {
        if dc & bit != 0 {
            let _ = writeln!(out, "\t\t\t\t\t{name}");
        }
    }
    let _ = writeln!(out, "SizeOfStackReserve\t{:0w$x}", oh.stack.0);
    let _ = writeln!(out, "SizeOfStackCommit\t{:0w$x}", oh.stack.1);
    let _ = writeln!(out, "SizeOfHeapReserve\t{:0w$x}", oh.heap.0);
    let _ = writeln!(out, "SizeOfHeapCommit\t{:0w$x}", oh.heap.1);
    let _ = writeln!(out, "LoaderFlags\t\t{:08x}", oh.loader_flags);
    let _ = writeln!(
        out,
        "NumberOfRvaAndSizes\t{:08x}",
        oh.number_of_rva_and_sizes
    );

    out.push_str("\nThe Data Directory\n");
    for (i, name) in DIR_NAMES.iter().enumerate() {
        let (va, size) = dirs.get(i).copied().unwrap_or((0, 0));
        let _ = writeln!(out, "Entry {:x} {:0w$x} {:08x} {}", i, va, size, name);
    }
}

fn dump_pe<Pe: ImageNtHeaders>(
    obj: &Obj,
    file: &object::File<'_>,
    f: &PeFile<'_, Pe>,
    out: &mut String,
) {
    let fh = f.nt_headers().file_header();
    let oh = f.nt_headers().optional_header();
    let w = obj.addr_digits();
    let ch = fh.characteristics.get(LE).0;
    let vals = OptHdr {
        magic: oh.magic(),
        major_linker: oh.major_linker_version(),
        minor_linker: oh.minor_linker_version(),
        size_of_code: oh.size_of_code() as u64,
        size_of_init: oh.size_of_initialized_data() as u64,
        size_of_uninit: oh.size_of_uninitialized_data() as u64,
        entry: oh.address_of_entry_point() as u64,
        base_of_code: oh.base_of_code() as u64,
        base_of_data: oh.base_of_data().map(|v| v as u64),
        image_base: oh.image_base(),
        section_alignment: oh.section_alignment(),
        file_alignment: oh.file_alignment(),
        os_ver: (
            oh.major_operating_system_version(),
            oh.minor_operating_system_version(),
        ),
        image_ver: (oh.major_image_version(), oh.minor_image_version()),
        subsys_ver: (oh.major_subsystem_version(), oh.minor_subsystem_version()),
        win32_version: oh.win32_version_value(),
        size_of_image: oh.size_of_image(),
        size_of_headers: oh.size_of_headers(),
        checksum: oh.check_sum(),
        subsystem: oh.subsystem().0,
        dll_characteristics: oh.dll_characteristics().0,
        stack: (oh.size_of_stack_reserve(), oh.size_of_stack_commit()),
        heap: (oh.size_of_heap_reserve(), oh.size_of_heap_commit()),
        loader_flags: oh.loader_flags(),
        number_of_rva_and_sizes: oh.number_of_rva_and_sizes(),
    };
    let dirs = f.data_directories();
    let dir_vals: Vec<(u32, u32)> = dirs
        .iter()
        .map(|d| (d.virtual_address.get(LE), d.size.get(LE)))
        .collect();
    print_pe_headers(ch, fh.time_date_stamp.get(LE), &vals, &dir_vals, w, out);

    let image_base = oh.image_base();

    // Import tables.
    if let Some(dir) = dirs.get(pe::IMAGE_DIRECTORY_ENTRY_IMPORT) {
        let rva = dir.virtual_address.get(LE);
        if rva != 0
            && let Ok(Some(table)) = f.import_table()
        {
            let secname = section_name_for_rva(file, image_base, rva);
            let _ = writeln!(
                out,
                "\nThere is an import table in {secname} at 0x{:x}",
                image_base + rva as u64
            );
            let _ = writeln!(
                out,
                "\nThe Import Tables (interpreted {secname} section contents)"
            );
            out.push_str(" vma:            Hint    Time      Forward  DLL       First\n");
            out.push_str("                 Table   Stamp     Chain    Name      Thunk\n");
            if let Ok(mut descs) = table.descriptors() {
                let mut drva = rva;
                while let Ok(Some(d)) = descs.next() {
                    let oft = d.original_first_thunk.get(LE);
                    let ft = d.first_thunk.get(LE);
                    let _ = writeln!(
                        out,
                        " {:08x}\t{:08x} {:08x} {:08x} {:08x} {:08x}",
                        drva,
                        oft,
                        d.time_date_stamp.get(LE),
                        d.forwarder_chain.get(LE),
                        d.name.get(LE),
                        ft
                    );
                    let dll = table
                        .name(d.name.get(LE))
                        .map(|n| String::from_utf8_lossy(n).into_owned())
                        .unwrap_or_default();
                    let _ = writeln!(out, "\n\tDLL Name: {dll}");
                    out.push_str("\tvma:  Hint/Ord Member-Name Bound-To\n");
                    let list = if oft != 0 { oft } else { ft };
                    if let Ok(mut thunks) = table.thunks(list) {
                        while let Ok(Some(thunk)) = thunks.next::<Pe>() {
                            use object::read::pe::ImageThunkData;
                            if thunk.is_ordinal() {
                                let _ = writeln!(out, "\t {:4}  <none>", thunk.ordinal());
                            } else {
                                let hn = thunk.address();
                                if let Ok((hint, name)) = table.hint_name(hn) {
                                    let _ = writeln!(
                                        out,
                                        "\t{:04x}\t {:4}  {}",
                                        hn,
                                        hint,
                                        String::from_utf8_lossy(name)
                                    );
                                }
                            }
                        }
                    }
                    out.push('\n');
                    drva += 20;
                }
                let _ = writeln!(
                    out,
                    " {:08x}\t{:08x} {:08x} {:08x} {:08x} {:08x}",
                    drva, 0, 0, 0, 0, 0
                );
            }
        }
    }

    // Export table.
    if let Some(dir) = dirs.get(pe::IMAGE_DIRECTORY_ENTRY_EXPORT) {
        let rva = dir.virtual_address.get(LE);
        if rva != 0
            && let Ok(Some(table)) = f.export_table()
        {
            let d = table.directory();
            let secname = section_name_for_rva(file, image_base, rva);
            let _ = writeln!(
                out,
                "\nThere is an export table in {secname} at 0x{:x}",
                image_base + rva as u64
            );
            let _ = writeln!(
                out,
                "\nThe Export Tables (interpreted {secname} section contents)\n"
            );
            let _ = writeln!(out, "Export Flags \t\t\t{:x}", d.characteristics.get(LE));
            let _ = writeln!(out, "Time/Date stamp \t\t{:x}", d.time_date_stamp.get(LE));
            let _ = writeln!(
                out,
                "Major/Minor \t\t\t{}/{}",
                d.major_version.get(LE),
                d.minor_version.get(LE)
            );
            let name_rva = d.name.get(LE);
            let dll_name = table
                .name_from_pointer(name_rva)
                .map(|n| String::from_utf8_lossy(n).into_owned())
                .unwrap_or_default();
            let _ = writeln!(out, "Name \t\t\t\t{:0w$x} {}", name_rva, dll_name);
            let _ = writeln!(out, "Ordinal Base \t\t\t{}", d.base.get(LE));
            out.push_str("Number in:\n");
            let _ = writeln!(
                out,
                "\tExport Address Table \t\t{:08x}",
                d.number_of_functions.get(LE)
            );
            let _ = writeln!(
                out,
                "\t[Name Pointer/Ordinal] Table\t{:08x}",
                d.number_of_names.get(LE)
            );
            out.push_str("Table Addresses\n");
            let _ = writeln!(
                out,
                "\tExport Address Table \t\t{:0w$x}",
                d.address_of_functions.get(LE)
            );
            let _ = writeln!(
                out,
                "\tName Pointer Table \t\t{:0w$x}",
                d.address_of_names.get(LE)
            );
            let _ = writeln!(
                out,
                "\tOrdinal Table \t\t\t{:0w$x}",
                d.address_of_name_ordinals.get(LE)
            );
            let base = d.base.get(LE);
            let _ = writeln!(out, "\nExport Address Table -- Ordinal Base {base}");
            for (i, a) in table.addresses().iter().enumerate() {
                let a = a.get(LE);
                if a == 0 {
                    continue;
                }
                let kind = if table.is_forward(a) {
                    "Forwarder RVA"
                } else {
                    "Export RVA"
                };
                let _ = writeln!(
                    out,
                    "\t[{:4}] +base[{:4}] {:x} {}",
                    i,
                    i as u32 + base,
                    a,
                    kind
                );
            }
            out.push_str("\n[Ordinal/Name Pointer] Table\n");
            for (name_ptr, idx) in table.name_iter() {
                let name = table
                    .name_from_pointer(name_ptr)
                    .map(|n| String::from_utf8_lossy(n).into_owned())
                    .unwrap_or_default();
                let _ = writeln!(out, "\t[{:4}] {}", idx.0, name);
            }
        }
    }

    if fh.machine.get(LE) == pe::IMAGE_FILE_MACHINE_AMD64 {
        dump_pe_pdata(f, file, image_base, out);
    }
    dump_pe_base_relocs(f, file, image_base, out);
    dump_pe_debug_dir(f, file, image_base, out);
}

/// Bytes of the image starting at `rva`, limited to `len`.
fn rva_bytes<'d, Pe: ImageNtHeaders>(f: &PeFile<'d, Pe>, rva: u32, len: usize) -> Option<&'d [u8]> {
    let d = f.section_table().pe_data_at(f.data(), rva)?;
    Some(&d[..d.len().min(len)])
}

fn u16le(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 2)
        .map(|x| u16::from_le_bytes([x[0], x[1]]) as u32)
        .unwrap_or(0)
}

fn u32le(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4)
        .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
        .unwrap_or(0)
}

const PEX_REGS: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

/// One `.pdata` entry, with the unwind info it refers to (if found).
struct PdataEntry<'d> {
    at: u64,
    begin: u64,
    end: u64,
    unwind: u64,
    xdata: Option<XData<'d>>,
}

struct XData<'d> {
    secname: String,
    va: u64,
    rva: u32,
    bytes: &'d [u8],
}

/// x86-64 `.pdata` function table of an image, and the unwind info it points at.
fn dump_pe_pdata<Pe: ImageNtHeaders>(
    f: &PeFile<'_, Pe>,
    file: &object::File,
    image_base: u64,
    out: &mut String,
) {
    let dirs = f.data_directories();
    let Some(dir) = dirs.get(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION) else {
        return;
    };
    let (rva, size) = (dir.virtual_address.get(LE), dir.size.get(LE));
    if rva == 0 || size == 0 {
        return;
    }
    let Some(data) = rva_bytes(f, rva, size as usize) else {
        return;
    };
    let mut entries = Vec::new();
    for (i, e) in data.as_chunks::<12>().0.iter().enumerate() {
        let (begin, end, unwind) = (u32le(e, 0), u32le(e, 4), u32le(e, 8));
        if begin == 0 && end == 0 && unwind == 0 {
            break;
        }
        let xdata = if unwind & 1 == 0 {
            rva_bytes(f, unwind, 4 + 2 * 256 + 16).map(|bytes| XData {
                secname: section_name_for_rva(file, image_base, unwind),
                va: image_base + unwind as u64,
                rva: unwind,
                bytes,
            })
        } else {
            None
        };
        entries.push(PdataEntry {
            at: image_base + rva as u64 + 12 * i as u64,
            begin: image_base + begin as u64,
            end: image_base + end as u64,
            unwind: image_base + unwind as u64,
            xdata,
        });
    }
    let secname = section_name_for_rva(file, image_base, rva);
    print_pdata(&secname, &entries, image_base, out);
}

fn print_pdata(secname: &str, entries: &[PdataEntry], image_base: u64, out: &mut String) {
    let _ = writeln!(
        out,
        "\nThe Function Table (interpreted {secname} section contents)"
    );
    out.push_str("vma:\t\t\tBeginAddress\t EndAddress\t  UnwindData\n");
    for e in entries {
        let _ = writeln!(
            out,
            " {:016x}:\t{:016x} {:016x} {:016x}",
            e.at, e.begin, e.end, e.unwind
        );
    }
    // Unwind info, once per distinct record, in address order.
    let mut order: Vec<(&PdataEntry, _)> = entries
        .iter()
        .filter_map(|e| e.xdata.as_ref().map(|x| (e, x)))
        .collect();
    order.sort_by(|(_, xa), (_, xb)| (&xa.secname, xa.va).cmp(&(&xb.secname, xb.va)));
    order.dedup_by(|(_, xa), (_, xb)| xa.secname == xb.secname && xa.va == xb.va);
    let mut cur_sec = String::new();
    for (e, x) in order {
        if x.secname != cur_sec {
            let _ = writeln!(out, "\nDump of {}", x.secname);
            cur_sec = x.secname.clone();
        }
        let _ = writeln!(
            out,
            " {:016x} (rva: {:08x}): {:016x} - {:016x}",
            x.va, x.rva, e.begin, e.end
        );
        print_unwind_info(x.bytes, image_base, out);
    }
}

fn print_unwind_info(x: &[u8], image_base: u64, out: &mut String) {
    if x.len() < 4 {
        return;
    }
    let version = x[0] & 7;
    let flags = x[0] >> 3;
    let ncodes = x[2] as usize;
    let frame_reg = (x[3] & 0xf) as usize;
    let frame_off = (x[3] >> 4) as u32;
    let flag_name = match flags {
        0 => "none".to_string(),
        1 => "EHANDLER".to_string(),
        2 => "UHANDLER".to_string(),
        3 => "EHANDLER, UHANDLER".to_string(),
        4 => "CHAININFO".to_string(),
        v => format!("unknown flags value 0x{v:x}"),
    };
    let _ = writeln!(out, "\tVersion: {version}, Flags: {flag_name}");
    let _ = writeln!(
        out,
        "\tNbr codes: {}, Prologue size: 0x{:02x}, Frame offset: 0x{:x}, Frame reg: {}",
        ncodes,
        x[1],
        frame_off,
        if frame_reg == 0 {
            "none"
        } else {
            PEX_REGS[frame_reg]
        }
    );
    let codes = &x[4..x.len().min(4 + 2 * ncodes)];
    let mut i = 0;
    let mut save_allowed = true;
    while i < ncodes && 2 * i + 1 < codes.len() {
        let off = codes[2 * i];
        let op = codes[2 * i + 1] & 0xf;
        let info = (codes[2 * i + 1] >> 4) as usize;
        let arg16 = u16le(codes, 2 * i + 2);
        let arg32 = u32le(codes, 2 * i + 2);
        let mut unexpected = false;
        let _ = write!(out, "\t  pc+0x{off:02x}: ");
        match op {
            0 => {
                let _ = write!(out, "push {}", PEX_REGS[info]);
            }
            1 => {
                let v = if info == 0 {
                    i += 1;
                    arg16 * 8
                } else {
                    i += 2;
                    arg32
                };
                let _ = write!(out, "alloc large area: rsp = rsp - 0x{v:x}");
            }
            2 => {
                let _ = write!(out, "alloc small area: rsp = rsp - 0x{:x}", (info + 1) * 8);
            }
            3 => {
                let _ = write!(
                    out,
                    "FPReg: {} = rsp + 0x{:x} (info = 0x{:x})",
                    PEX_REGS[frame_reg],
                    frame_off * 16,
                    info
                );
                unexpected = frame_reg == 0;
                save_allowed = false;
            }
            4 => {
                i += 1;
                let _ = write!(out, "save {} at rsp + 0x{:x}", PEX_REGS[info], arg16 * 8);
                unexpected = !save_allowed;
            }
            5 => {
                i += 2;
                let _ = write!(out, "save {} at rsp + 0x{:x}", PEX_REGS[info], arg32);
                unexpected = !save_allowed;
            }
            6 => {
                if version == 1 {
                    i += 1;
                    let _ = write!(out, "save mm{} at rsp + 0x{:x}", info, arg16 * 8);
                    unexpected = !save_allowed;
                } else {
                    let _ = write!(out, "epilog {:02x} {:01x}", off, info);
                    unexpected = true;
                }
            }
            7 => {
                i += 2;
                let _ = write!(out, "save mm{} at rsp + 0x{:x}", info, u64::from(arg32) * 8);
                unexpected = !save_allowed;
            }
            8 => {
                i += 1;
                let _ = write!(out, "save xmm{} at rsp + 0x{:x}", info, arg16 * 16);
                unexpected = !save_allowed;
            }
            9 => {
                i += 2;
                let _ = write!(out, "save xmm{} at rsp + 0x{:x}", info, arg32);
                unexpected = !save_allowed;
            }
            10 => {
                out.push_str("interrupt entry (SS, old RSP, EFLAGS, CS, RIP");
                match info {
                    0 => out.push(')'),
                    1 => out.push_str(",ErrorCode)"),
                    _ => {
                        let _ = write!(out, ", unknown({info}))");
                    }
                }
            }
            _ => {
                let _ = write!(out, "Unknown: {op:x}");
            }
        }
        if unexpected {
            out.push_str(" [Unexpected!]");
        }
        out.push('\n');
        i += 1;
    }
    let tail = 4 + 2 * ((ncodes + 1) & !1);
    match flags {
        1..=3 => {
            let _ = writeln!(
                out,
                "\tHandler: {:016x}.",
                image_base + u32le(x, tail) as u64
            );
        }
        4 => {
            let _ = writeln!(
                out,
                "\tChain: start: {:016x}, end: {:016x}",
                image_base + u32le(x, tail) as u64,
                image_base + u32le(x, tail + 4) as u64
            );
            let _ = writeln!(
                out,
                "\t  unwind data: {:016x}.",
                image_base + u32le(x, tail + 8) as u64
            );
        }
        _ => {}
    }
}

/// `-p` for COFF objects: GNU prints an all-zero PE header, then the
/// function table from `.pdata` (unwind info found through its relocations).
fn dump_coff_object(obj: &Obj, f: &object::read::coff::CoffFile<'_>, out: &mut String) {
    use object::read::coff::CoffHeader;
    let h = f.coff_header();
    let oh = OptHdr {
        base_of_data: if obj.bits64 { None } else { Some(0) },
        ..Default::default()
    };
    print_pe_headers(
        h.characteristics().0,
        h.time_date_stamp.get(LE),
        &oh,
        &[],
        obj.addr_digits(),
        out,
    );
    if f.architecture() != object::Architecture::X86_64 {
        return;
    }
    let Some(pdata) = obj.sections.iter().find(|s| s.name == ".pdata") else {
        return;
    };
    let Some(pidx) = pdata.index else { return };
    let Ok(psec) = f.section_by_index(pidx) else {
        return;
    };
    let relocs: Vec<(u64, object::Relocation)> = psec.relocations().collect();
    let mut entries = Vec::new();
    for (i, e) in pdata.data.as_chunks::<12>().0.iter().enumerate() {
        let (begin, end, unwind) = (u32le(e, 0), u32le(e, 4), u32le(e, 8));
        let xdata = relocs
            .iter()
            .find(|(off, _)| *off == 12 * i as u64 + 8)
            .and_then(|(_, r)| {
                let object::RelocationTarget::Symbol(si) = r.target() else {
                    return None;
                };
                let sym = f.symbol_by_index(si).ok()?;
                use object::ObjectSymbol;
                let sec = obj.section_by_index(sym.section_index()?)?;
                let start = (sym.address() + unwind as u64) as usize;
                let bytes = sec.data.get(start..)?;
                Some(XData {
                    secname: sec.name.clone(),
                    va: start as u64,
                    rva: start as u32,
                    bytes,
                })
            });
        entries.push(PdataEntry {
            at: pdata.vma + 12 * i as u64,
            begin: begin as u64,
            end: end as u64,
            unwind: unwind as u64,
            xdata,
        });
    }
    print_pdata(&pdata.name, &entries, 0, out);
}

const BASE_RELOC_TYPES: [&str; 13] = [
    "ABSOLUTE",
    "HIGH",
    "LOW",
    "HIGHLOW",
    "HIGHADJ",
    "MIPS_JMPADDR",
    "SECTION",
    "REL32",
    "RESERVED1",
    "MIPS_JMPADDR16",
    "DIR64",
    "HIGH3ADJ",
    "UNKNOWN",
];

fn dump_pe_base_relocs<Pe: ImageNtHeaders>(
    f: &PeFile<'_, Pe>,
    file: &object::File,
    image_base: u64,
    out: &mut String,
) {
    let dirs = f.data_directories();
    let Some(dir) = dirs.get(pe::IMAGE_DIRECTORY_ENTRY_BASERELOC) else {
        return;
    };
    let (rva, size) = (dir.virtual_address.get(LE), dir.size.get(LE));
    if rva == 0 || size == 0 {
        return;
    }
    let Some(data) = rva_bytes(f, rva, size as usize) else {
        return;
    };
    let secname = section_name_for_rva(file, image_base, rva);
    let _ = writeln!(
        out,
        "\n\nPE File Base Relocations (interpreted {secname} section contents)"
    );
    let mut p = 0usize;
    while p + 8 <= data.len() {
        let va = u32le(data, p);
        let bsize = u32le(data, p + 4) as usize;
        if bsize == 0 {
            break;
        }
        let number = bsize.saturating_sub(8) / 2;
        let _ = writeln!(
            out,
            "\nVirtual Address: {va:08x} Chunk size {bsize} (0x{bsize:x}) Number of fixups {number}"
        );
        let chunk_end = (p + bsize).min(data.len());
        p += 8;
        let mut j = 0;
        while p + 2 <= chunk_end {
            let e = u16le(data, p);
            let t = ((e >> 12) as usize).min(BASE_RELOC_TYPES.len() - 1);
            let off = e & 0xfff;
            let _ = write!(
                out,
                "\treloc {:4} offset {:4x} [{:4x}] {}",
                j,
                off,
                off + va,
                BASE_RELOC_TYPES[t]
            );
            p += 2;
            j += 1;
            if t == 4 && p + 2 <= chunk_end {
                let _ = write!(out, " ({:4x})", u16le(data, p));
                p += 2;
                j += 1;
            }
            out.push('\n');
        }
        p = chunk_end;
    }
}

const DEBUG_TYPE_NAMES: [&str; 21] = [
    "Unknown",
    "COFF",
    "CodeView",
    "FPO",
    "Misc",
    "Exception",
    "Fixup",
    "OMAP-to-SRC",
    "OMAP-from-SRC",
    "Borland",
    "Reserved",
    "CLSID",
    "Feature",
    "CoffGrp",
    "ILTCG",
    "MPX",
    "Repro",
    "EmbeddedPDB",
    "Unknown",
    "PDBChecksum",
    "ExDllCharacteristics",
];

fn dump_pe_debug_dir<Pe: ImageNtHeaders>(
    f: &PeFile<'_, Pe>,
    file: &object::File,
    image_base: u64,
    out: &mut String,
) {
    let dirs = f.data_directories();
    let Some(dir) = dirs.get(pe::IMAGE_DIRECTORY_ENTRY_DEBUG) else {
        return;
    };
    let (rva, size) = (dir.virtual_address.get(LE), dir.size.get(LE));
    if rva == 0 || size == 0 {
        return;
    }
    let Some(data) = rva_bytes(f, rva, size as usize) else {
        return;
    };
    let secname = section_name_for_rva(file, image_base, rva);
    let _ = writeln!(
        out,
        "\nThere is a debug directory in {secname} at 0x{:x}\n",
        image_base + rva as u64
    );
    out.push_str("Type                Size     Rva      Offset\n");
    for e in data.as_chunks::<28>().0.iter() {
        let typ = u32le(e, 12);
        let sz = u32le(e, 16);
        let raw_rva = u32le(e, 20);
        let raw_off = u32le(e, 24);
        let name = DEBUG_TYPE_NAMES
            .get(typ as usize)
            .copied()
            .unwrap_or("Unknown");
        let _ = writeln!(
            out,
            " {:2}  {:>14} {:08x} {:08x} {:08x}",
            typ, name, sz, raw_rva, raw_off
        );
        if typ == 2
            && let Some(cv) = rva_bytes(f, raw_rva, sz as usize)
            && cv.len() >= 24
            && &cv[..4] == b"RSDS"
        {
            let g = &cv[4..20];
            let mut sig = String::new();
            for b in [g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6]] {
                let _ = write!(sig, "{b:02x}");
            }
            for b in &g[8..16] {
                let _ = write!(sig, "{b:02x}");
            }
            let age = u32le(cv, 20);
            let pdb = cv[24..].split(|&c| c == 0).next().unwrap_or(&[]);
            let pdb = if pdb.is_empty() {
                "(none)".to_string()
            } else {
                String::from_utf8_lossy(pdb).into_owned()
            };
            let _ = writeln!(out, "(format RSDS signature {sig} age {age} pdb {pdb})");
        }
    }
}

// ---------------------------------------------------------------------------
// Mach-O
// ---------------------------------------------------------------------------

fn lc_name(cmd: u32) -> String {
    let n = match object::macho::LoadCommandType(cmd) {
        macho::LC_SEGMENT => "segment",
        macho::LC_SYMTAB => "symtab",
        macho::LC_DYSYMTAB => "dysymtab",
        macho::LC_LOAD_DYLIB => "load_dylib",
        macho::LC_ID_DYLIB => "id_dylib",
        macho::LC_LOAD_WEAK_DYLIB => "load_weak_dylib",
        macho::LC_REEXPORT_DYLIB => "reexport_dylib",
        macho::LC_LAZY_LOAD_DYLIB => "lazy_load_dylib",
        macho::LC_LOAD_UPWARD_DYLIB => "load_upward_dylib",
        macho::LC_ID_DYLINKER => "id_dylinker",
        macho::LC_SUB_FRAMEWORK => "sub_framework",
        macho::LC_SUB_CLIENT => "sub_client",
        macho::LC_ENCRYPTION_INFO => "encryption_info",
        macho::LC_ENCRYPTION_INFO_64 => "encryption_info_64",
        macho::LC_VERSION_MIN_IPHONEOS => "version_min_iphoneos",
        macho::LC_SEGMENT_SPLIT_INFO => "segment_split_info",
        macho::LC_LOAD_DYLINKER => "load_dylinker",
        macho::LC_SEGMENT_64 => "segment_64",
        macho::LC_UUID => "uuid",
        macho::LC_CODE_SIGNATURE => "code_signature",
        macho::LC_FUNCTION_STARTS => "function_starts",
        macho::LC_DATA_IN_CODE => "data_in_code",
        macho::LC_SOURCE_VERSION => "source_version",
        macho::LC_MAIN => "main",
        macho::LC_BUILD_VERSION => "build_version",
        macho::LC_DYLD_INFO => "dyld_info",
        macho::LC_DYLD_INFO_ONLY => "dyld_info_only",
        macho::LC_DYLD_EXPORTS_TRIE => "dyld_exports_trie",
        macho::LC_DYLD_CHAINED_FIXUPS => "dyld_chained_fixups",
        macho::LC_VERSION_MIN_MACOSX => "version_min_macosx",
        macho::LC_RPATH => "rpath",
        macho::LC_LINKER_OPTION => "linker_option",
        macho::LC_UNIXTHREAD => "unixthread",
        _ => return format!("0x{cmd:x}"),
    };
    n.to_string()
}

fn dump_macho(file: &object::File, out: &mut String) {
    match file {
        object::File::MachO64(f) => dump_macho_cmds(f.macho_load_commands(), f.endian(), out),
        object::File::MachO32(f) => dump_macho_cmds(f.macho_load_commands(), f.endian(), out),
        _ => {}
    }
}

fn dump_macho_cmds(
    cmds: object::Result<object::read::macho::LoadCommandIterator<'_, Endianness>>,
    endian: Endianness,
    out: &mut String,
) {
    let Ok(mut cmds) = cmds else { return };
    out.push_str("\nLoad commands:\n");
    let mut i = 0;
    while let Ok(Some(cmd)) = cmds.next() {
        let _ = writeln!(
            out,
            "Load command #{i:<2}: {} (cmdsize {})",
            lc_name(cmd.cmd().0),
            cmd.cmdsize()
        );
        if let Ok(variant) = cmd.variant() {
            use object::read::macho::LoadCommandVariant as V;
            match variant {
                V::Segment64(seg, _) => {
                    let _ = writeln!(
                        out,
                        "  {:<16} vmaddr 0x{:016x} vmsize 0x{:x} fileoff 0x{:x} filesize 0x{:x} nsects {}",
                        String::from_utf8_lossy(trim0(&seg.segname)),
                        seg.vmaddr.get(endian),
                        seg.vmsize.get(endian),
                        seg.fileoff.get(endian),
                        seg.filesize.get(endian),
                        seg.nsects.get(endian)
                    );
                }
                V::Segment32(seg, _) => {
                    let _ = writeln!(
                        out,
                        "  {:<16} vmaddr 0x{:08x} vmsize 0x{:x} fileoff 0x{:x} filesize 0x{:x} nsects {}",
                        String::from_utf8_lossy(trim0(&seg.segname)),
                        seg.vmaddr.get(endian),
                        seg.vmsize.get(endian),
                        seg.fileoff.get(endian),
                        seg.filesize.get(endian),
                        seg.nsects.get(endian)
                    );
                }
                V::Dylib(d) | V::IdDylib(d) => {
                    if let Ok(name) = cmd.string(endian, d.dylib.name) {
                        let _ = writeln!(out, "  name: {}", String::from_utf8_lossy(name));
                    }
                }
                V::Uuid(u) => {
                    let s: String = u.uuid.iter().map(|b| format!("{b:02x}")).collect();
                    let _ = writeln!(out, "  uuid: {s}");
                }
                V::EntryPoint(e) => {
                    let _ = writeln!(out, "  entryoff: 0x{:x}", e.entryoff.get(endian));
                }
                V::Symtab(s) => {
                    let _ = writeln!(
                        out,
                        "  symoff 0x{:x} nsyms {} stroff 0x{:x} strsize {}",
                        s.symoff.get(endian),
                        s.nsyms.get(endian),
                        s.stroff.get(endian),
                        s.strsize.get(endian)
                    );
                }
                _ => {}
            }
        }
        i += 1;
    }
}

fn trim0(b: &[u8]) -> &[u8] {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    &b[..end]
}
