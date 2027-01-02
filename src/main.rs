//! kire CLI: a Rust implementation of GNU objdump, decompiler, and project database.

use kire::*;

use std::collections::HashSet;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgAction, Parser};
use object::Object;
use object::read::archive::ArchiveFile;

use model::{Arch, Obj};

#[derive(Parser, Debug)]
#[command(
    name = "kire",
    version = VERSION,
    about = "Display information from object <file(s)> (a Rust implementation of objdump)",
    disable_help_flag = true,
    disable_version_flag = true,
    after_help = "Supported formats: ELF (32/64-bit), PE/COFF, Mach-O, ar archives, raw binary (-b binary).\n\
                  Disassembly: x86, x86-64 (AT&T or -M intel) and AArch64.\n\n\
                  Project database: kire db PROJECT.db <add|list|info|deps|rdeps|symbol|imports|\n\
                  exports|unresolved|strings|remove|relink|sql> ...  (see 'kire db --help')"
)]
struct Cli {
    /// Display archive header information
    #[arg(short = 'a', long = "archive-headers")]
    archive_headers: bool,

    /// Display the contents of the overall file header
    #[arg(short = 'f', long = "file-headers")]
    file_headers: bool,

    /// Display object format specific file header contents
    #[arg(short = 'p', long = "private-headers")]
    private_headers: bool,

    /// Display the contents of the section headers
    #[arg(short = 'h', long = "section-headers", visible_alias = "headers")]
    section_headers: bool,

    /// Display the contents of all headers (-a -f -h -p -r -t)
    #[arg(short = 'x', long = "all-headers")]
    all_headers: bool,

    /// Display assembler contents of executable sections; with =SYM, only that symbol
    #[arg(short = 'd', long = "disassemble", value_name = "SYM", num_args = 0..=1, require_equals = true, default_missing_value = "")]
    disassemble: Option<String>,

    /// Display assembler contents of all sections
    #[arg(short = 'D', long = "disassemble-all")]
    disassemble_all: bool,

    /// Intermix source code with disassembly (implies -d)
    #[arg(short = 'S', long = "source")]
    source: bool,

    /// Include line numbers and filenames in output
    #[arg(short = 'l', long = "line-numbers")]
    line_numbers: bool,

    /// Add DIR to the directories searched for source files (-S); files
    /// built elsewhere are found by the tail of their recorded path
    #[arg(short = 'I', long = "include", value_name = "DIR", action = ArgAction::Append)]
    include: Vec<PathBuf>,

    /// Display the full contents of all sections requested
    #[arg(short = 's', long = "full-contents")]
    full_contents: bool,

    /// Display the contents of the symbol table(s)
    #[arg(short = 't', long = "syms")]
    syms: bool,

    /// Display the contents of the dynamic symbol table
    #[arg(short = 'T', long = "dynamic-syms")]
    dynamic_syms: bool,

    /// Display the relocation entries in the file
    #[arg(short = 'r', long = "reloc")]
    reloc: bool,

    /// Display the dynamic relocation entries in the file
    #[arg(short = 'R', long = "dynamic-reloc")]
    dynamic_reloc: bool,

    /// Decode mangled/processed symbol names (C++ and Rust)
    #[arg(short = 'C', long = "demangle")]
    demangle: bool,

    /// Only display information for section NAME
    #[arg(short = 'j', long = "section", value_name = "NAME", action = ArgAction::Append)]
    sections: Vec<String>,

    /// Pass OPT on to the disassembler (intel, att, or RISC-V extensions: zcmp, xh3, xthead, march=...)
    #[arg(short = 'M', long = "disassembler-options", value_name = "OPT", action = ArgAction::Append, value_delimiter = ',')]
    disassembler_options: Vec<String>,

    /// List all strings with their addresses, file offsets, origin (section,
    /// resource, .NET heap, import/export) and the code/data that refers to them
    #[arg(long = "strings")]
    strings: bool,

    /// List the functions: from symbols, exports, the entry point, unwind
    /// data, import stubs and call targets, with the calls between them
    #[arg(long = "functions")]
    functions: bool,

    /// With --functions: name functions that have no name after functions
    /// with the same code in FILE (an object, library or archive with
    /// symbols, e.g. libc.a); repeatable
    #[arg(long = "match", value_name = "FILE")]
    match_files: Vec<PathBuf>,

    /// With --match: write the names the files give code to FILE as a
    /// signature set (gzip-compressed when FILE ends in .gz), for --match
    /// and for the sets that come with Kire (src/sigsets)
    #[arg(long = "write-signatures", value_name = "FILE")]
    write_signatures: Option<PathBuf>,

    /// List the types: classes, structs, unions, enums and typedefs, from
    /// debug information (DWARF, PDB) and C++ RTTI; with =PATTERN, only
    /// those whose name matches (substring, or * and ? wildcards)
    #[arg(long = "types", value_name = "PATTERN", num_args = 0..=1, require_equals = true, default_missing_value = "")]
    types: Option<String>,

    /// With --types: also list types of the standard library and runtime
    #[arg(long = "types-all")]
    types_all: bool,

    /// With --types: print the types as C++ declarations, with the layout
    /// in comments (also implies --types)
    #[arg(long = "types-cpp")]
    types_cpp: bool,

    /// Decompile functions to pseudo-C (x86, x86-64, AArch64, 32-bit ARM, MIPS32); with =NAME, only
    /// those whose name or address matches (substring, or * and ?
    /// wildcards). -j, --start-address, --stop-address and -C apply
    #[arg(long = "decompile", value_name = "NAME", num_args = 0..=1, require_equals = true, default_missing_value = "")]
    decompile: Option<String>,

    /// Dump Kire's lifted IR basic blocks for functions matching NAME (or all)
    #[arg(long = "ir", value_name = "NAME", num_args = 0..=1, require_equals = true, default_missing_value = "")]
    ir: Option<String>,

    /// With --decompile: C declarations to use (structs, unions, enums,
    /// typedefs, and prototypes of functions by name)
    #[arg(long = "declarations", value_name = "FILE")]
    declarations: Option<PathBuf>,

    /// Run functions of the file in the emulator, as SPEC (JSON, or @FILE)
    /// says: {"calls": [{"function": "name or 0xADDRESS", "args": [...]}],
    /// "buffers": {...}} (db run's spec). An object file (gcc -c) is laid
    /// out first; raw code with -b binary -m ARCH (at --adjust-vma)
    #[arg(long = "run", value_name = "SPEC")]
    run: Option<String>,

    /// With --run: the result as JSON
    #[arg(long = "run-json")]
    run_json: bool,

    /// With --decompile: C that compiles (for Compiler Explorer): the
    /// functions with the types, globals and prototypes they use declared
    #[arg(long = "compilable")]
    compilable: bool,

    /// Show the exception handling: for each function its handler or
    /// personality routine, the protected ranges of code, and what happens
    /// there (catch clauses with their types, cleanups, __except filters,
    /// __finally blocks, landing pads). Windows x64/ARM64 (.pdata/.xdata,
    /// SEH scope tables, C++ FuncInfo and FuncInfo4), ELF and Mach-O
    /// (.eh_frame and LSDAs)
    #[arg(long = "exceptions")]
    exceptions: bool,

    /// Show the languages and libraries the binary was built from, from
    /// the metadata their runtimes keep: Go version, module and
    /// dependencies; Rust crates and compiler; Objective-C classes; .NET
    #[arg(long = "lang")]
    lang: bool,

    /// Show how the binary was built: compiler and version, options,
    /// linker and its options (ASLR, RELRO, CFG, ...), C runtime, debug
    /// information. What the binary or its debug information records is
    /// marked as such; what is inferred from the code, as probable
    #[arg(long = "build")]
    build: bool,

    /// Show the binary's code signature: whether its bytes are the ones
    /// signed, whether the signer's signature holds, and who signed it
    /// (the certificates as embedded, the timestamp). PE Authenticode,
    /// Mach-O code signatures, Linux kernel modules' appended signatures.
    /// Not whether to trust the signer: check the certificate where the
    /// binary is meant to run
    #[arg(long = "code-signature")]
    code_signature: bool,

    /// Use FILE as the separate debug file (a .pdb, an ELF .debug file or
    /// a .dSYM); it must belong to the binary
    #[arg(long = "debug-file", value_name = "FILE")]
    debug_file: Option<PathBuf>,

    /// Also look for debug files in DIR: directly, as a symbol store
    /// (name.pdb/GUIDAGE/name.pdb) and as a debug root
    /// (.build-id/xx/yyyy.debug); repeatable
    #[arg(long = "debug-dir", value_name = "DIR", action = ArgAction::Append)]
    debug_dirs: Vec<PathBuf>,

    /// Don't look for separate debug files (PDB, .debug, .dSYM)
    #[arg(long = "no-debug-files")]
    no_debug_files: bool,

    /// Where to look for PDBs, in WinDbg's _NT_SYMBOL_PATH syntax (used
    /// instead of that variable), e.g.
    /// "srv*C:\symbols*https://msdl.microsoft.com/download/symbols"
    #[arg(long = "symbol-path", value_name = "PATH")]
    symbol_path: Option<String>,

    /// Don't download from symbol servers (their caches are still searched)
    #[arg(long = "offline")]
    offline: bool,

    /// Minimum length for strings found by scanning (default 4)
    #[arg(long = "string-min-len", value_name = "N", default_value_t = 4)]
    string_min_len: usize,

    /// String encodings to scan for: default, all, or a list of
    /// ascii,utf8,utf16le,utf16be,utf32le,utf32be; add xor for text hidden
    /// by XOR with one byte in data and resources (default,xor)
    #[arg(
        long = "string-encodings",
        value_name = "LIST",
        default_value = "default"
    )]
    string_encodings: String,

    /// Output format for --strings: text, json or csv
    #[arg(long = "string-format", value_name = "FMT", default_value = "text")]
    string_format: String,

    /// Do not look for references to strings (faster)
    #[arg(long = "no-xrefs")]
    no_xrefs: bool,

    /// Do not skip blocks of zeroes when disassembling
    #[arg(short = 'z', long = "disassemble-zeroes")]
    disassemble_zeroes: bool,

    /// Don't display hex alongside symbolic disassembly
    #[arg(long = "no-show-raw-insn")]
    no_show_raw_insn: bool,

    /// Display hex alongside symbolic disassembly (default)
    #[arg(long = "show-raw-insn")]
    show_raw_insn: bool,

    /// Only process data whose address is >= ADDR
    #[arg(long = "start-address", value_name = "ADDR", value_parser = util::parse_number)]
    start_address: Option<u64>,

    /// Only process data whose address is < ADDR
    #[arg(long = "stop-address", value_name = "ADDR", value_parser = util::parse_number)]
    stop_address: Option<u64>,

    /// Format output for more than 80 columns
    #[arg(short = 'w', long = "wide")]
    wide: bool,

    /// Specify the target object format as BFDNAME (only "binary" changes behaviour)
    #[arg(short = 'b', long = "target", value_name = "BFDNAME")]
    target: Option<String>,

    /// Specify the target architecture as MACHINE (for -b binary): i386, i386:x86-64, aarch64, arm, armeb, mips, mipsbe
    #[arg(short = 'm', long = "architecture", value_name = "MACHINE")]
    architecture: Option<String>,

    /// Heuristically find candidate load base addresses for a raw firmware blob (use -m for endianness/bitness)
    #[arg(long = "find-base")]
    find_base: bool,

    /// Add OFFSET to all displayed section addresses (raw binary input)
    #[arg(long = "adjust-vma", value_name = "OFFSET", value_parser = util::parse_number)]
    adjust_vma: Option<u64>,

    /// List object formats and architectures supported
    #[arg(short = 'i', long = "info")]
    info: bool,

    /// Display this information
    #[arg(short = 'H', long = "help", action = ArgAction::Help)]
    help: Option<bool>,

    /// Display this program's version number
    #[arg(short = 'v', short_alias = 'V', long = "version", action = ArgAction::Version)]
    version: Option<bool>,

    /// Input files (default: a.out)
    #[arg(value_name = "FILE")]
    files: Vec<PathBuf>,
}

struct Opts {
    archive_headers: bool,
    file_headers: bool,
    private_headers: bool,
    section_headers: bool,
    syms: bool,
    dynamic_syms: bool,
    reloc: bool,
    dynamic_reloc: bool,
    contents: bool,
    disassemble: bool,
    disassemble_all: bool,
    disassemble_symbol: Option<String>,
    source: bool,
    line_numbers: bool,
    demangle: bool,
    strings: bool,
    functions: bool,
    types: Option<String>,
    types_all: bool,
    types_cpp: bool,
    decompile: Option<String>,
    ir: Option<String>,
    declarations: Option<String>,
    run: Option<String>,
    run_json: bool,
    compilable: bool,
    exceptions: bool,
    lang: bool,
    build: bool,
    code_signature: bool,
    /// Signature -> name, from --match files (None: ambiguous).
    matches: std::collections::HashMap<u64, Option<String>>,
    include: Vec<PathBuf>,
    debug: debuginfo::Search,
    string_min_len: usize,
    string_encodings: String,
    string_format: strings::Format,
    xrefs: bool,
    sections: Vec<String>,
    intel: bool,
    riscv_ext_opts: Vec<String>,
    zeros: bool,
    show_raw: bool,
    start: Option<u64>,
    stop: Option<u64>,
    wide: bool,
    binary_arch: Option<String>,
    raw_binary: bool,
    find_base: bool,
    adjust_vma: u64,
}

impl Opts {
    fn from_cli(cli: &Cli) -> Opts {
        let x = cli.all_headers;
        let mut intel = false;
        let mut riscv_ext_opts = Vec::new();
        for o in &cli.disassembler_options {
            match o.as_str() {
                "intel" | "intel-mnemonic" => intel = true,
                "att" | "att-mnemonic" => intel = false,
                "" => {}
                other if disasm::riscv::is_ext_option(other) => {
                    riscv_ext_opts.push(other.to_string());
                }
                other => eprintln!("kire: warning: unrecognized disassembler option: {other}"),
            }
        }
        Opts {
            archive_headers: cli.archive_headers || x,
            file_headers: cli.file_headers || x,
            private_headers: cli.private_headers || x,
            section_headers: cli.section_headers || x,
            syms: cli.syms || x,
            dynamic_syms: cli.dynamic_syms,
            reloc: cli.reloc || x,
            dynamic_reloc: cli.dynamic_reloc,
            contents: cli.full_contents,
            disassemble: cli.disassemble.is_some() || cli.disassemble_all || cli.source,
            disassemble_all: cli.disassemble_all,
            disassemble_symbol: cli.disassemble.clone().filter(|s| !s.is_empty()),
            source: cli.source,
            line_numbers: cli.line_numbers,
            demangle: cli.demangle,
            strings: cli.strings,
            functions: cli.functions,
            // --types-all alone lists them all.
            types: cli
                .types
                .clone()
                .or_else(|| (cli.types_all || cli.types_cpp).then(String::new)),
            types_all: cli.types_all,
            types_cpp: cli.types_cpp,
            decompile: cli.decompile.clone(),
            ir: cli.ir.clone(),
            run: cli.run.clone(),
            run_json: cli.run_json,
            declarations: cli.declarations.as_ref().map(|p| {
                std::fs::read_to_string(p).unwrap_or_else(|e| {
                    eprintln!("kire: {}: {e}", p.display());
                    std::process::exit(1)
                })
            }),
            compilable: cli.compilable,
            exceptions: cli.exceptions,
            lang: cli.lang,
            build: cli.build,
            code_signature: cli.code_signature,
            matches: Default::default(),
            include: cli.include.clone(),
            debug: debuginfo::Search {
                disabled: cli.no_debug_files,
                file: cli.debug_file.clone(),
                dirs: cli.debug_dirs.clone(),
                sysroot: None,
                symbol_path: cli.symbol_path.clone(),
                offline: cli.offline,
            },
            string_min_len: cli.string_min_len,
            string_encodings: cli.string_encodings.clone(),
            string_format: match cli.string_format.to_ascii_lowercase().as_str() {
                "json" => strings::Format::Json,
                "csv" => strings::Format::Csv,
                _ => strings::Format::Text,
            },
            xrefs: !cli.no_xrefs,
            sections: cli.sections.clone(),
            intel,
            riscv_ext_opts,
            zeros: cli.disassemble_zeroes,
            show_raw: !cli.no_show_raw_insn || cli.show_raw_insn,
            start: cli.start_address,
            stop: cli.stop_address,
            wide: cli.wide,
            binary_arch: cli.architecture.clone(),
            raw_binary: cli.target.as_deref() == Some("binary"),
            find_base: cli.find_base,
            adjust_vma: cli.adjust_vma.unwrap_or(0),
        }
    }

    fn any_action(&self) -> bool {
        self.find_base
            || self.run.is_some()
            || self.archive_headers
            || self.file_headers
            || self.private_headers
            || self.section_headers
            || self.syms
            || self.dynamic_syms
            || self.reloc
            || self.dynamic_reloc
            || self.contents
            || self.disassemble
            || self.strings
            || self.functions
            || self.types.is_some()
            || self.decompile.is_some()
            || self.ir.is_some()
            || self.exceptions
            || self.lang
            || self.build
            || self.code_signature
    }

    /// Only --strings with a machine-readable format: no objdump headers.
    fn strings_only_machine(&self) -> bool {
        self.strings
            && self.string_format != strings::Format::Text
            && !(self.archive_headers
                || self.file_headers
                || self.private_headers
                || self.section_headers
                || self.syms
                || self.dynamic_syms
                || self.reloc
                || self.dynamic_reloc
                || self.contents
                || self.disassemble
                || self.functions
                || self.types.is_some())
    }
}

fn print_info() {
    let formats = [
        ("elf64-x86-64", "i386:x86-64"),
        ("elf32-i386", "i386"),
        ("elf32-x86-64", "i386:x64-32"),
        ("elf64-littleaarch64", "aarch64"),
        ("elf64-bigaarch64", "aarch64"),
        ("elf32-littlearm", "arm"),
        ("elf64-littleriscv", "riscv:rv64"),
        ("pe-x86-64", "i386:x86-64"),
        ("pei-x86-64", "i386:x86-64"),
        ("pe-i386", "i386"),
        ("pei-i386", "i386"),
        ("pei-aarch64-little", "aarch64"),
        ("mach-o-x86-64", "i386:x86-64"),
        ("mach-o-arm64", "aarch64"),
        ("binary", "(any, with -m)"),
    ];
    println!("kire {VERSION}");
    for (f, a) in formats {
        println!("{f}\n  {a}");
    }
    println!("\nDisassemblers: i386, i386:x86-64 (AT&T / Intel), aarch64");
    println!(
        "String extraction (--strings): ascii, utf-8, utf-16le/be, utf-32le/be, PE resources, .NET heaps"
    );
}

/// Dump one object (a file or an archive member).
fn dump_object(
    obj: &Obj<'static>,
    opts: &Opts,
    member: Option<&object::read::archive::ArchiveMember>,
    out: &mut String,
    seen: &mut HashSet<String>,
) {
    obj.apply_riscv_ext_options(&opts.riscv_ext_opts);
    seen.extend(obj.sections.iter().map(|s| s.name.clone()));
    // A separate debug file (PDB, .debug, .dSYM): for --functions, for
    // -l/-S line information and, for PE, for labels in the disassembly.
    let debug = (member.is_none()
        && (opts.functions
            || opts.disassemble
            || opts.line_numbers
            || opts.types.is_some()
            || opts.decompile.is_some()
            || opts.exceptions
            || opts.build))
        .then(|| debuginfo::find(obj, std::path::Path::new(&obj.path), &opts.debug));
    let debug_info = debug.as_ref().and_then(|d| d.1.as_ref());
    let underscore = match obj.file.as_ref() {
        Some(f) => match f.format() {
            object::BinaryFormat::MachO => true,
            object::BinaryFormat::Coff | object::BinaryFormat::Pe => {
                f.architecture() == object::Architecture::I386
            }
            _ => false,
        },
        None => false,
    };
    symbols::set_leading_underscore(underscore);
    if opts.strings_only_machine() {
        dump_strings(obj, opts, out);
        return;
    }
    // (C that compiles is C alone: the file is said in a comment.)
    if opts.compilable && opts.decompile.is_some() {
        out.push_str(&format!(
            "/* {}: file format {} */\n",
            obj.path, obj.format_name
        ));
    } else {
        out.push_str(&format!(
            "\n{}:     file format {}\n",
            obj.path, obj.format_name
        ));
    }
    if opts.archive_headers {
        if let Some(m) = member {
            let mode = m.mode().unwrap_or(0o644);
            out.push_str(&format!(
                "{} {}/{} {:6} {} {}\n",
                util::mode_string(mode),
                m.uid().unwrap_or(0),
                m.gid().unwrap_or(0),
                m.size(),
                util::ar_date(m.date().unwrap_or(0) as i64),
                obj.path
            ));
        } else {
            out.push_str(&obj.path);
            out.push('\n');
        }
    }
    if opts.file_headers {
        headers::dump_file_header(obj, out);
    }
    if opts.private_headers {
        private::dump_private_headers(obj, out);
    }
    out.push('\n');
    if opts.section_headers {
        headers::dump_section_headers(obj, &opts.sections, opts.wide, out);
    }
    if opts.syms {
        symbols::dump_symbols(obj, false, opts.demangle, out);
    }
    if opts.dynamic_syms {
        symbols::dump_symbols(obj, true, opts.demangle, out);
    }
    if opts.reloc && !opts.disassemble {
        relocs::dump_relocs(obj, &opts.sections, opts.demangle, out);
    }
    if opts.dynamic_reloc && !opts.disassemble {
        relocs::dump_dynamic_relocs(obj, opts.demangle, out);
    }
    if opts.contents {
        headers::dump_contents(obj, &opts.sections, opts.start, opts.stop, out);
    }
    if opts.disassemble {
        if let Some((_, is64)) = &obj.machine {
            obj.disasm_bits64
                .store(*is64, std::sync::atomic::Ordering::Relaxed);
        }
        if opts.dynamic_reloc
            && obj
                .file
                .as_ref()
                .map(|f| f.dynamic_symbol_table().is_none())
                .unwrap_or(true)
        {
            util::warn(out, &format!("{}: not a dynamic object", obj.path));
        }
        let syms = build_symmap_with(obj, opts.demangle, debug_info);
        let dopts = disasm::DisasmOpts {
            all: opts.disassemble_all,
            intel: opts.intel,
            show_raw: opts.show_raw,
            zeros: opts.zeros,
            start: opts.start,
            stop: opts.stop,
            relocs: opts.reloc,
            dyn_relocs: opts.dynamic_reloc,
            only: &opts.sections,
            symbol: opts.disassemble_symbol.clone(),
            demangle: opts.demangle,
            wide: opts.wide,
        };
        let own_lines = if (opts.source || opts.line_numbers)
            && debug_info.and_then(|d| d.lines.as_ref()).is_none()
        {
            obj.file.as_ref().and_then(lines::LineInfo::load)
        } else {
            None
        };
        let line_info = own_lines
            .as_ref()
            .or_else(|| debug_info.and_then(|d| d.lines.as_ref()))
            .filter(|_| opts.source || opts.line_numbers);
        let mut line_state = lines::LineState::new(opts.line_numbers, opts.source, opts.demangle);
        line_state.source_dirs = opts.include.clone();
        if let Some(parent) = std::path::Path::new(&obj.path).parent() {
            line_state.source_dirs.extend(lines::with_parents(parent));
        }
        let lines = line_info.map(|i| (i, &mut line_state));
        disasm::disassemble(obj, &syms, &dopts, lines, out);
    }
    if opts.functions {
        functions::dump(
            obj,
            &opts.sections,
            opts.start,
            opts.stop,
            opts.demangle,
            debug.as_ref(),
            &opts.matches,
            out,
        );
    }
    if let Some(pattern) = &opts.types {
        types::dump(
            obj,
            pattern,
            opts.types_all,
            opts.types_cpp,
            debug.as_ref(),
            out,
        );
    }
    if let Some(pattern) = &opts.ir {
        let fx = functions::find(obj, true, debug.as_ref().and_then(|d| d.1.as_ref()));
        let ctx = decompile::context_with(obj, Box::new(|_| None), Vec::new());
        for f in &fx.list {
            if f.import.is_some() {
                continue;
            }
            let fname = f.name.as_deref().unwrap_or("");
            if !pattern.is_empty()
                && !fname.contains(pattern.as_str())
                && !format!("{:#x}", f.address).contains(pattern.as_str())
            {
                continue;
            }
            if let Ok(ir) = decompile::dump_ir(obj, &ctx, f.address, f.size) {
                out.push_str(&ir);
                out.push('\n');
            }
        }
    }
    if let Some(pattern) = &opts.decompile {
        if obj.sections.iter().any(|s| s.name == ".kire.stubs") {
            let text = "an object file: its sections laid out by Kire, its relocations applied";
            out.push_str(&if opts.compilable { format!("/* {text} */\n") } else { format!("({text})\n") });
        }
        if let Some(cf) = obj.jvm()
            && pattern.is_empty()
        {
            out.push_str(&jvm::decompile::decompile_class(cf));
        } else if let Some(chunk) = obj.lua()
            && pattern.is_empty()
        {
            out.push_str(&lua::decompile::decompile_chunk(chunk));
        } else if let Some(wm) = obj.wasm()
            && pattern.is_empty()
        {
            out.push_str(&wasm::decompile::decompile_module(wm));
        } else if let Some(pyc) = obj.pyc()
            && pattern.is_empty()
        {
            out.push_str(&pyc::decompile::decompile_file(pyc));
        } else if let Some(dex) = obj.dex()
            && pattern.is_empty()
        {
            let rt = dex::arsc::ResourceTable::load_sibling_for_dex(&obj.path);
            out.push_str(&dex::decompile::decompile_dex_with_resources(
                dex,
                rt.as_ref(),
            ));
        } else if opts.compilable
            && let Some(asm) = obj.dotnet()
        {
            out.push_str(&dotnet::decompile::decompile_assembly(obj, asm));
        } else {
            decompile::dump(
                obj,
                pattern,
                &opts.sections,
                opts.start,
                opts.stop,
                opts.demangle,
                debug.as_ref().and_then(|d| d.1.as_ref()),
                opts.declarations.as_deref(),
                opts.compilable,
                out,
            );
        }
    }
    if opts.exceptions {
        eh::cli(obj, opts.demangle, debug_info, out);
    }
    if opts.lang {
        langmeta::dump(obj, out);
    }
    if opts.build {
        let funcs: Vec<u64> = functions::find(obj, true, debug_info)
            .list
            .iter()
            .filter(|f| f.import.is_none())
            .map(|f| f.address)
            .collect();
        let dbg = debug_info.map(|d| (d.path.as_path(), d.kind == debuginfo::Kind::Pdb));
        build::dump(obj, dbg, &funcs, out);
    }
    if opts.code_signature {
        out.push_str("\nCode signature:\n");
        out.push_str(&codesign::report(obj.data).text());
    }
    if opts.strings {
        dump_strings(obj, opts, out);
    }
}

/// The address -> symbol map used for disassembly and string references.
fn dump_strings(obj: &Obj, opts: &Opts, out: &mut String) {
    let big = obj
        .file
        .as_ref()
        .map(|f| !f.is_little_endian())
        .unwrap_or(false);
    let scan = match strings::ScanConfig::parse(&opts.string_encodings, opts.string_min_len, big) {
        Ok(s) => s,
        Err(e) => {
            util::warn(out, &e);
            return;
        }
    };
    let sopts = strings::Options {
        scan,
        format: opts.string_format,
        xrefs: opts.xrefs,
        only: opts.sections.clone(),
    };
    let syms = build_symmap(obj, opts.demangle);
    let mut found = strings::collect(obj, obj.data, &sopts, &syms);
    // Strings the code builds with stores, after the ones in the file.
    if !obj.relocatable && obj.file.is_some() {
        let funcs = functions::find(obj, true, None);
        let built = decompile::built_strings(obj, &funcs, sopts.scan.min_len);
        strings::add_built(obj, &sopts, &syms, &built, &mut found);
    }
    strings::print(obj, &sopts, &found, out);
}

fn emit(out: &mut String) -> io::Result<()> {
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    lock.write_all(out.as_bytes())?;
    lock.flush()?;
    out.clear();
    Ok(())
}

/// An ELF object file to be decompiled alone, laid out as a program with
/// its relocations applied (`objlink::laid_out`); beside its disassembly or
/// headers, as it is, so the addresses agree.
fn object_laid_out(data: &'static [u8], opts: &Opts) -> &'static [u8] {
    if opts.decompile.is_none() || opts.disassemble || opts.section_headers || opts.syms || opts.reloc || opts.functions {
        return data;
    }
    match objlink::laid_out(data) {
        std::borrow::Cow::Owned(d) => Box::leak(d.into_boxed_slice()),
        std::borrow::Cow::Borrowed(d) => d,
    }
}

fn process_file(path: &str, opts: &Opts, seen: &mut HashSet<String>) -> Result<(), String> {
    let data = std::fs::read(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => format!("'{path}': No such file"),
        _ => format!("{path}: {e}"),
    })?;
    // The file stays mapped for the life of the process; this lets the
    // DWARF reader borrow from it without self-referential structures.
    let data: &'static [u8] = Box::leak(data.into_boxed_slice());
    let mut out = String::new();

    // --find-base: heuristic link base-address finder for raw firmware blobs.
    if opts.find_base {
        let arch_str = opts.binary_arch.as_deref().unwrap_or("arm");
        let spec = firmware::parse_raw_arch(arch_str)?;
        let bits64 = matches!(spec.arch, Arch::X86_64 | Arch::Aarch64);
        if let Some(uimg) = firmware::UImageHeader::parse(data) {
            out.push_str(&format!("{}\n", uimg.describe()));
        }
        if let Some(cm) = firmware::detect_cortex_m_vectors(data) {
            out.push_str(&format!(
                "ARM Cortex-M vector table: SP={:#x}, Reset_Handler={:#x} (likely base {:#x})\n",
                cm.initial_sp,
                cm.reset_handler,
                cm.reset_handler & !0xffff
            ));
        }
        let cands = firmware::find_base_address(data, spec.big_endian, bits64);
        if cands.is_empty() {
            out.push_str("no candidate base addresses found from string pointer hits\n");
        } else {
            out.push_str(&format!(
                "Top candidate base addresses ({}, {}-bit, {}):\n",
                spec.name,
                if bits64 { 64 } else { 32 },
                if spec.big_endian { "big-endian" } else { "little-endian" }
            ));
            for (addr, hits) in cands {
                out.push_str(&format!("  {addr:#010x}  ({hits} string pointer hits)\n"));
            }
        }
        return emit(&mut out).map_err(|e| e.to_string());
    }

    // --run: functions of the file run in the emulator, nothing else.
    if let Some(spec) = &opts.run {
        let spec = runcode::spec_of(spec)?;
        let bytes = runcode::loadable(data).map_err(|e| format!("{path}: {e}"))?;
        let bytes: &'static [u8] = Box::leak(bytes.into_owned().into_boxed_slice());
        let mut obj = if opts.raw_binary {
            let arch_name = opts.binary_arch.clone().unwrap_or_else(|| "UNKNOWN!".into());
            let arch = Arch::from_machine_name(&arch_name).unwrap_or(Arch::Other);
            Obj::raw_binary(path, bytes, arch, &arch_name, opts.adjust_vma)
        } else {
            Obj::parse(path, bytes).map_err(|e| format!("{path}: {e}"))?
        };
        if opts.raw_binary {
            obj.sections[0].code = true;
        }
        obj.apply_riscv_ext_options(&opts.riscv_ext_opts);
        let v = runcode::run(&obj, &spec).map_err(|e| format!("{path}: {e}"))?;
        out.push_str(&if opts.run_json {
            serde_json::to_string_pretty(&v).unwrap_or_default() + "\n"
        } else {
            db::run::run_text(&v)
        });
        return emit(&mut out).map_err(|e| e.to_string());
    }

    if opts.raw_binary {
        let arch_name = opts
            .binary_arch
            .clone()
            .unwrap_or_else(|| "UNKNOWN!".into());
        let arch = Arch::from_machine_name(&arch_name).unwrap_or(Arch::Other);
        let mut obj = Obj::raw_binary(path, data, arch, &arch_name, opts.adjust_vma);
        // Raw bytes are only "code" when disassembling them explicitly.
        obj.sections[0].code = true;
        dump_object(&obj, opts, None, &mut out, seen);
        return emit(&mut out).map_err(|e| e.to_string());
    }

    let (jar, left) = util::left_out::during(|| jvm::jar::extract_jar(data));
    // (All of them too large, or damaged.)
    if let (None, Some(left)) = (&jar, &left) {
        return Err(format!("{path}: {left}"));
    }
    if let Some(jar) = jar {
        if !opts.strings_only_machine() {
            let left = left.map(|l| format!("; {l}")).unwrap_or_default();
            out.push_str(&format!("In JAR {path} ({} classes{left}):\n", jar.classes.len()));
        }
        // When decompiling the whole JAR (`--decompile`), parse all classes up front so
        // cross-class static string decoders (e.g. `Decryptor.d(...)`) can be resolved.
        if opts.decompile.as_deref() == Some("")
            && !opts.disassemble
            && !opts.functions
            && !opts.strings
            && !opts.file_headers
            && !opts.section_headers
            && !opts.syms
        {
            let parsed: Vec<(String, jvm::ClassFile)> = jar
                .classes
                .iter()
                .filter_map(|e| jvm::parse(&e.data).map(|cf| (e.path.clone(), cf)))
                .collect();
            let pool: std::collections::HashMap<String, &jvm::ClassFile> = parsed
                .iter()
                .map(|(_, cf)| (cf.this_class.clone(), cf))
                .collect();
            for (epath, cf) in &parsed {
                if jvm::decompile::is_nested_or_synthetic_inner(cf, &pool) {
                    continue;
                }
                out.push_str(&format!("\n{epath}:     file format jvm-class\n\n"));
                out.push_str(&jvm::decompile::decompile_class_with_pool(cf, Some(&pool)));
                emit(&mut out).map_err(|e| e.to_string())?;
            }
            return Ok(());
        }
        for entry in jar.classes {
            let entry_bytes: &'static [u8] = Box::leak(entry.data.into_boxed_slice());
            match Obj::parse(&entry.path, entry_bytes) {
                Ok(obj) => dump_object(&obj, opts, None, &mut out, seen),
                Err(e) => eprintln!("kire: {}: {e}", entry.path),
            }
            emit(&mut out).map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    let (apk, apk_left) = util::left_out::during(|| dex::apk::extract_apk(data));
    if let (None, Some(left)) = (&apk, &apk_left) {
        return Err(format!("{path}: {left}"));
    }
    if let Some(apk) = apk {
        if !opts.strings_only_machine() {
            out.push_str(&apk.summary(path));
            if let Some(left) = apk_left {
                out.push_str(&format!("  note: {left}\n"));
            }
            emit(&mut out).map_err(|e| e.to_string())?;
        }
        // When decompiling an APK (`--decompile` or `--decompile=SYM`), pass
        // `apk.resources` directly so `0x7f...` constants resolve to `R.string.*` / `R.id.*`.
        if let Some(pattern) = opts.decompile.as_deref()
            && !opts.disassemble
            && !opts.functions
            && !opts.strings
            && !opts.file_headers
            && !opts.section_headers
            && !opts.syms
        {
            for entry in apk.dex_files {
                if let Ok(dex) = dex::parse(&entry.data) {
                    let mut section = String::new();
                    if pattern.is_empty() {
                        section.push_str(&dex::decompile::decompile_dex_with_resources(
                            &dex,
                            apk.resources.as_ref(),
                        ));
                    } else {
                        decompile::dump_dex_with_resources(
                            &dex,
                            pattern,
                            apk.resources.as_ref(),
                            &mut section,
                        );
                    }
                    if !section.is_empty() {
                        out.push_str(&format!(
                            "\n{}:     file format dalvik-dex-{}\n\n",
                            entry.path, dex.version
                        ));
                        out.push_str(&section);
                        emit(&mut out).map_err(|e| e.to_string())?;
                    }
                }
            }
            return Ok(());
        }
        for entry in apk.dex_files {
            let entry_bytes: &'static [u8] = Box::leak(entry.data.into_boxed_slice());
            match Obj::parse(&entry.path, entry_bytes) {
                Ok(obj) => dump_object(&obj, opts, None, &mut out, seen),
                Err(e) => eprintln!("kire: {}: {e}", entry.path),
            }
            emit(&mut out).map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    if let Ok(archive) = ArchiveFile::parse(data) {
        if !opts.strings_only_machine() {
            out.push_str(&format!("In archive {path}:\n"));
        }
        for member in archive.members() {
            let member = member.map_err(|e| format!("{path}: {e}"))?;
            let name = String::from_utf8_lossy(member.name()).into_owned();
            let mdata = member
                .data(data)
                .map_err(|e| format!("{path}({name}): {e}"))?;
            match Obj::parse(&name, object_laid_out(mdata, opts)) {
                Ok(obj) => dump_object(&obj, opts, Some(&member), &mut out, seen),
                Err(e) => eprintln!("kire: {name}: {e}"),
            }
            emit(&mut out).map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    let obj = Obj::parse(path, object_laid_out(data, opts)).map_err(|e| format!("{path}: {e}"))?;
    dump_object(&obj, opts, None, &mut out, seen);
    emit(&mut out).map_err(|e| e.to_string())
}

/// `kire db ...`: the project database.
#[derive(Parser, Debug)]
#[command(
    name = "kire db",
    version,
    about = "Analyse binaries into a project database (SQLite) and link executables with the libraries they depend on",
    after_help = "Examples:\n  \
        kire db app.db add ./myprog            add a program and every library it loads\n  \
        kire db app.db add -L ./libs app.exe   also search ./libs for DLLs\n  \
        kire db app.db deps myprog             dependency tree\n  \
        kire db app.db symbol 'pthread_*'      who defines / imports a symbol\n  \
        kire db app.db unresolved              missing libraries and symbols\n  \
        kire db app.db sql 'SELECT * FROM links'"
)]
struct DbCli {
    #[command(flatten)]
    args: db::DbArgs,
}

fn db_main(args: Vec<std::ffi::OsString>) -> ExitCode {
    let cli = DbCli::parse_from(args);
    match db::run(&cli.args) {
        Ok(out) => {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(out.as_bytes());
            let _ = stdout.flush();
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("kire db: {e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if args.get(1).is_some_and(|a| a == "db") {
        // "kire db ..." -> parse as "kire db" with the rest.
        let mut sub = vec![std::ffi::OsString::from("kire db")];
        sub.extend(args.into_iter().skip(2));
        return db_main(sub);
    }
    let cli = Cli::parse();
    if cli.info {
        print_info();
        return ExitCode::SUCCESS;
    }
    let mut opts = Opts::from_cli(&cli);
    for m in &cli.match_files {
        match sigs::names_from_file(m) {
            Ok(names) => {
                for (sig, n) in names {
                    match n {
                        Some(n) => sigs::add_name(&mut opts.matches, sig, n),
                        None => {
                            opts.matches.insert(sig, None);
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("kire: {e}");
                return ExitCode::from(1);
            }
        }
    }
    if let Some(out) = &cli.write_signatures {
        let Some(target) = cli
            .match_files
            .first()
            .and_then(|f| sigs::target_of_file(f))
        else {
            eprintln!("kire: --write-signatures needs --match files with code");
            return ExitCode::from(1);
        };
        let what: Vec<String> = cli
            .match_files
            .iter()
            .map(|f| {
                f.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            })
            .collect();
        match sigs::write_set(out, &target, &what.join(", "), &opts.matches) {
            Ok(n) => {
                println!("{}: {n} signatures for {target}", out.display());
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("kire: {e}");
                return ExitCode::from(1);
            }
        }
    }
    if !opts.any_action() {
        eprintln!("Usage: kire <option(s)> <file(s)>");
        eprintln!(
            " At least one of -a -d -D -f -h -p -r -R -s -S -t -T -x --functions --types --decompile --ir --exceptions --lang --build --code-signature --strings --run must be given."
        );
        eprintln!(" Run 'kire --help' for the full list of options.");
        return ExitCode::from(1);
    }
    if let Err(e) = strings::ScanConfig::parse(&opts.string_encodings, opts.string_min_len, false) {
        eprintln!("kire: {e}");
        return ExitCode::from(1);
    }
    if !matches!(
        cli.string_format.to_ascii_lowercase().as_str(),
        "text" | "json" | "csv"
    ) {
        eprintln!(
            "kire: unknown string format '{}' (use text, json or csv)",
            cli.string_format
        );
        return ExitCode::from(1);
    }
    let files: Vec<String> = if cli.files.is_empty() {
        vec!["a.out".into()]
    } else {
        cli.files
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect()
    };
    let mut status = ExitCode::SUCCESS;
    let mut seen = HashSet::new();
    for f in &files {
        if let Err(e) = process_file(f, &opts, &mut seen) {
            if e.contains("Broken pipe") {
                return status;
            }
            eprintln!("kire: {e}");
            status = ExitCode::from(1);
        }
    }
    for name in &opts.sections {
        if !seen.contains(name) {
            eprintln!(
                "kire: section '{name}' mentioned in a -j option, but not found in any input file"
            );
        }
    }
    status
}
