//! `kire db PROJECT ...`: a project database (SQLite) of analysed
//! binaries, linked with the libraries they depend on.
//!
//! `add` analyses files (and, unless `--no-deps`, finds and adds the
//! libraries they need, recursively), stores their metadata, sections,
//! dependencies, symbols, imports, strings, functions and the calls between
//! them, and then links everything:
//! each dependency to the library's row, and each imported symbol to the
//! exported symbol that provides it. The other subcommands query the
//! project.

pub mod analysis;
pub mod asmfile;
mod callgraph;
mod check;
mod code;
mod compile;
mod consts;
pub mod coverage;
mod data;
pub mod debug;
pub mod debug_facts;
mod decls;
mod diff;
mod events;
pub mod external;
pub(crate) mod extract;
mod filebytes;
mod funcs;
mod goto;
mod grep;
pub mod inspect;
mod guess;
mod headers;
mod jobs;
mod kept;
mod layouts;
mod libpaths;
mod link;
mod mcp;
mod mcp_setup;
pub mod notes;
mod pending;
mod projects;
mod query;
pub mod recompile;
pub mod same;
mod resolve;
pub mod run;
mod serve;
mod store;
pub mod sync;
pub mod yara;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::json;

use crate::model::Obj;
use extract::Facts;
use resolve::{Lookup, Searcher};

pub const SCHEMA_VERSION: &str = "21";

#[derive(Args, Debug)]
pub struct DbArgs {
    /// Project database file (SQLite); created if it does not exist
    pub project: PathBuf,

    #[command(subcommand)]
    pub action: DbAction,
}

#[derive(Subcommand, Debug)]
pub enum HeadersAction {
    /// Read a directory of headers into the project (its .h files; those
    /// in subdirectories with --recursive, or only --file ones)
    Add {
        dir: PathBuf,
        /// The compiler and target whose predefined macros are used:
        /// gcc-x86_64-linux, gcc-i386-linux, gcc-aarch64-linux,
        /// clang-x86_64-macos, clang-arm64-macos, msvc-x64, msvc-x86,
        /// msvc-arm64, none (default: the project's first binary's)
        #[arg(long)]
        preset: Option<String>,
        /// Define a macro (NAME or NAME=VALUE)
        #[arg(short = 'D', value_name = "MACRO")]
        define: Vec<String>,
        /// Undefine a macro
        #[arg(short = 'U', value_name = "MACRO")]
        undefine: Vec<String>,
        /// Another directory to search for included files (after DIR)
        #[arg(short = 'I', value_name = "DIR")]
        include: Vec<PathBuf>,
        /// Read the headers in DIR's subdirectories too
        #[arg(long)]
        recursive: bool,
        /// Only this header (relative to DIR; repeat for more)
        #[arg(long)]
        file: Vec<String>,
    },
    /// The directories of headers, and how each is read
    List,
    /// How reading one went: the command line, the files read (and their
    /// sha256), every problem
    Show { id: i64 },
    /// Read a directory again (its files changed)
    Reparse { id: i64 },
    /// Remove a directory of headers
    Remove { id: i64 },
    /// Look a name up: functions, structs, typedefs, enums, macros (exact,
    /// then starting so, then containing it)
    Lookup {
        name: String,
        /// Only function, struct, union, enum, typedef or macro
        #[arg(long)]
        kind: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: i64,
    },
}

#[derive(Subcommand, Debug)]
pub enum ConstsAction {
    /// Read a file of known constants (the form of `src/consts.txt`) into
    /// the project; the functions using them are found again
    Add { file: PathBuf },
    /// The project's files of constants
    List,
    /// Remove a file of constants
    Remove { id: i64 },
}

#[derive(Subcommand, Debug)]
pub enum DbAction {
    /// Analyse binaries and add them (and the libraries they need) to the project
    Add {
        /// Executables, libraries, objects or archives
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Only add the given files; don't look for their dependencies
        #[arg(long)]
        no_deps: bool,
        /// Extra directory to search for libraries, before the system directories (repeatable)
        #[arg(short = 'L', long = "lib-path", value_name = "DIR")]
        lib_paths: Vec<PathBuf>,
        /// Root directory for system library paths (to analyse another system's files)
        #[arg(long, value_name = "DIR")]
        sysroot: Option<PathBuf>,
        /// Don't store strings
        #[arg(long)]
        no_strings: bool,
        /// Minimum length of scanned strings
        #[arg(long, value_name = "N", default_value_t = 4)]
        string_min_len: usize,
        /// Also store unreferenced strings found in code sections (mostly noise)
        #[arg(long)]
        code_strings: bool,
        /// Don't look for functions and the calls between them
        #[arg(long)]
        no_functions: bool,
        /// Don't look for types (classes, structs, enums, ...)
        #[arg(long)]
        no_types: bool,
        /// Don't run the whole-program analysis of the functions (what each
        /// takes and returns, whether it returns), which the decompiler uses
        #[arg(long)]
        no_analysis: bool,
        /// Also look for debug files (PDB, .debug, .dSYM) in DIR: directly,
        /// as a symbol store and as a debug root (repeatable)
        #[arg(long = "debug-dir", value_name = "DIR")]
        debug_dirs: Vec<PathBuf>,
        /// Don't look for separate debug files
        #[arg(long)]
        no_debug_files: bool,
        /// Where to look for PDBs, in WinDbg's _NT_SYMBOL_PATH syntax (used
        /// instead of that variable), e.g. "srv*C:\symbols*https://msdl.microsoft.com/download/symbols"
        #[arg(long, value_name = "PATH")]
        symbol_path: Option<String>,
        /// Don't download from symbol servers (their caches are still searched)
        #[arg(long)]
        offline: bool,
        /// Keep the bytes of all the project's binaries in it, the system
        /// libraries too (by default those of the binaries added, not the
        /// system libraries', are kept: compressed, so the project opens
        /// on another computer, or from the other system, without them;
        /// see `embed`)
        #[arg(long, conflicts_with = "no_embed")]
        embed: bool,
        /// Don't keep the bytes of the binaries added in the project
        #[arg(long)]
        no_embed: bool,
        /// Analyse the files given again though they haven't changed (as
        /// this version of Kire reads them; names, comments and the
        /// rest given are kept)
        #[arg(long)]
        again: bool,
        /// Don't work out the decompiled code of the files given now (it is
        /// then made when first shown or searched)
        #[arg(long)]
        no_code: bool,
        /// Don't guess names for the functions of the files given that have
        /// none (from a message naming the function, or a wrapper of one
        /// import: `guess-names`, which `add` does since change 520)
        #[arg(long)]
        no_guess_names: bool,
        /// Analyse the system's libraries the files need as fully as the
        /// files (functions, strings, types) and follow their own: without
        /// it a system library (the Windows directory, /usr/lib, ...) is
        /// added with its exports only, its own libraries not followed
        #[arg(long)]
        system_libraries: bool,
        /// Analyse the system libraries the files need directly for their
        /// functions (as the files, without their strings' scan of code
        /// sections), but don't follow the system libraries' own
        /// libraries: a middle way between the default (exports only) and
        /// `--system-libraries` (all of them, followed)
        #[arg(long, conflicts_with = "system_libraries")]
        system_functions: bool,
        /// Then unpack each file given (`unpack`: its start run in the
        /// emulator, never on this computer, until it jumps into code it
        /// wrote): a packed program's unpacked image, or the files an
        /// installer writes, added beside it; a file that unpacks nothing
        /// is left as it is (said so). Takes a while per file
        #[arg(long)]
        unpack: bool,
        /// Instructions at most per file for `--unpack` (default 1,000,000,000, or KIRE_UNPACK_STEPS)
        #[arg(long, value_name = "N")]
        unpack_max_steps: Option<u64>,
        /// Don't add the libraries the files load by name at run time
        /// (`LoadLibrary("x.dll")`, `dlopen`: kept as dependencies of kind
        /// run-time, not followed)
        #[arg(long)]
        no_run_time_libraries: bool,
        /// Don't analyse a library loaded by name at run time that is
        /// larger than this many megabytes (a system library's exports are
        /// read whatever its size): kept as a dependency, said so, not
        /// followed (Spotify's 280 MB `libcef.dll`). Without it, all are
        /// analysed
        #[arg(long, value_name = "MB")]
        run_time_max_mb: Option<u64>,
        /// Say what it is doing as it goes, on standard error: each step
        /// of each file's analysis as it starts and ends, with the time it
        /// took and the memory in use, and inside the long ones how far
        /// they are every 30 seconds (as `KIRE_PROGRESS=1`)
        #[arg(long)]
        progress: bool,
        /// Treat input file(s) as raw firmware blobs (or U-Boot uImage / ARM Cortex-M),
        /// wrapping them as ELF at `--base` so all Kire views, decompiler, and emulator work
        #[arg(long)]
        raw: bool,
        /// Target architecture for `--raw` (x86_64, x86, aarch64, arm, armeb, mips, mipsbe, rv32, rv64;
        /// auto-detected for U-Boot uImage and ARM Cortex-M)
        #[arg(long, value_name = "ARCH")]
        arch: Option<String>,
        /// Load base address in hex for `--raw` (e.g. 0x80000000; auto-detected for uImage/Cortex-M)
        #[arg(long, value_name = "HEX")]
        base: Option<String>,
        /// Entry point address in hex for `--raw` (defaults to `--base` or header entry)
        #[arg(long, value_name = "HEX")]
        entry: Option<String>,
        /// Pass OPT on to the disassembler (RISC-V extensions: zcmp, no-zcmp, xh3, xthead, march=...; persisted per binary)
        #[arg(
            short = 'M',
            long = "disassembler-options",
            value_name = "OPT",
            action = clap::ArgAction::Append,
            value_delimiter = ','
        )]
        disassembler_options: Vec<String>,
    },
    /// Keep binaries' own bytes in the project (compressed, by SHA-256):
    /// disassembly and decompiled code work on another computer without
    /// the files, and `extract` gives each back. Without BINARY, all of
    /// them; --remove stops keeping them
    Embed {
        binaries: Vec<String>,
        #[arg(long)]
        remove: bool,
    },
    /// A binary's code signature (PE Authenticode, Mach-O, Linux kernel
    /// module): whether its bytes are the ones signed, whether the
    /// signer's signature holds, who signed it (as embedded)
    Signature { binary: String },
    /// Write a binary as it was added, byte for byte (the project's copy,
    /// or the file if it is still where it was added from), checked by
    /// its SHA-256
    Extract { binary: String, out: PathBuf },
    /// Disassembly and decompiled code the project keeps so functions show
    /// at once: how much is current, by binary (a change to names,
    /// comments, prototypes, declarations, structs or the analysis drops
    /// the code it touches; headers make all of it out of date; code an
    /// older build made stays current, and so does the analysis another
    /// build made, under the same analysis version); --fill works out what
    /// isn't (for BINARY, or all), --refresh analyses again the binaries
    /// another build analysed and makes again what older builds made (to
    /// have what the decompiler does now), --clear drops it
    Cache {
        binaries: Vec<String>,
        #[arg(long)]
        fill: bool,
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        refresh: bool,
        /// With --fill: only the decompiled code (not the disassembly),
        /// several threads at once as `add` does, and only the binaries
        /// given reported (quick enough for a measure to ask for)
        #[arg(long)]
        decompiled: bool,
    },
    /// List the binaries in the project
    List,
    /// Details of one binary: metadata, dependencies and counts
    Info {
        /// Binary: id, file name or (part of the) path
        binary: String,
    },
    /// Dependency tree of a binary
    Deps {
        binary: String,
        /// Print each library once, as a flat list, instead of a tree
        #[arg(long)]
        flat: bool,
    },
    /// Binaries that depend on a library (directly or indirectly)
    Rdeps { library: String },
    /// Where a symbol is defined and who imports it (`*` and `?` wildcards)
    Symbol { name: String },
    /// Imports of a binary and the library/symbol each resolves to
    Imports {
        binary: String,
        /// Only show imports that are not resolved
        #[arg(long)]
        unresolved: bool,
    },
    /// Exported symbols of a binary
    Exports { binary: String },
    /// What each function of a binary computes, fact by fact (a store, a
    /// test, a return, a call, as canonical text), with the address each
    /// comes from: `function<TAB>address<TAB>fact`. With --generic,
    /// registers, parameters and locals all `x` (to match code inlined
    /// elsewhere: `tools/inline`)
    Facts {
        binary: String,
        #[arg(long)]
        generic: bool,
    },
    /// Functions of a binary (case-insensitive substring of the name or
    /// address; `*` and `?` wildcards)
    Functions {
        binary: String,
        pattern: Option<String>,
    },
    /// Types of a binary: classes, structs, unions, enums, typedefs
    /// (case-insensitive substring of the name; `*` and `?` wildcards)
    Types {
        binary: String,
        pattern: Option<String>,
        /// Also list standard library and runtime types
        #[arg(long)]
        all: bool,
    },
    /// One type: its layout, methods, vtables and derived classes
    Type {
        binary: String,
        /// Type name (fully qualified, e.g. ns::Class)
        name: String,
        /// As a C++ declaration, with the layout in comments
        #[arg(long)]
        cpp: bool,
    },
    /// What a function calls, and what calls it (in all binaries)
    Calls {
        binary: String,
        /// Function name or address (hex)
        function: String,
        /// Show the call graph this many levels up and down, as a tree
        #[arg(long, value_name = "N")]
        depth: Option<i32>,
    },
    /// Where the project's binaries call an imported function: each
    /// calling function with its call sites (`*` and `?` wildcards; without
    /// them, the name and its A and W forms)
    ImportCallers {
        name: String,
        /// Only this binary's calls
        #[arg(long)]
        binary: Option<String>,
    },
    /// What a binary does, from the APIs its functions call (network,
    /// files, registry, processes, ...), and what it was built with
    Capabilities { binary: String },
    /// Everything annotated so far, by binary and function: names given,
    /// comments, bookmarks, prototypes, variables, jump tables, structs
    /// renamed (BINARY: only that one)
    Annotations { binary: Option<String> },
    /// Export annotations (names, comments, prototypes, variables, bookmarks,
    /// struct names, debugger facts) as git-mergeable JSONL (BinSync-style)
    ExportAnnotations {
        binary: Option<String>,
        #[arg(short = 'o', long = "output", value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Import annotations from a `kire-annotations-v1` JSONL file by binary SHA-256
    ImportAnnotations { file: PathBuf },
    /// Generate a masked YARA rule from a function's machine code
    Yara {
        function: String,
        #[arg(long = "max-bytes", default_value_t = 256)]
        max_bytes: usize,
    },
    /// Run a function: its code on an emulated machine (its calls to the
    /// binary's functions run too; the C library's common ones have
    /// stand-ins), and what it returns, writes and prints. ARGS: numbers
    /// (with a fraction, a double), `@NAME` for a buffer, JSON
    /// (`{"double": 1}`, `{"string": "abc"}`), or text (a string). With
    /// --spec, several calls in order on one machine (see docs/guide/projects.md)
    Run {
        binary: String,
        /// Function name or address (hex); with --spec, unused
        function: Option<String>,
        args: Vec<String>,
        /// Calls, buffers and steps as JSON, or @FILE
        #[arg(long)]
        spec: Option<String>,
        /// A buffer to pass as `@NAME`: NAME=SIZE (zeroed)
        #[arg(long)]
        buffer: Vec<String>,
        /// Steps at most (default 2,000,000)
        #[arg(long)]
        max_steps: Option<u64>,
        /// Also run the same calls to the functions of the same names in
        /// this object file (gcc -c: the decompiled code compiled, or
        /// yours), beside the binary, and say what differs
        #[arg(long, value_name = "OBJECT")]
        against: Option<String>,
        /// Stop before instruction N of the run and show the machine's
        /// state there (registers, flags, stack)
        #[arg(long, value_name = "N")]
        step: Option<u64>,
        /// Stop at this address (hex; again for more) and show the state
        #[arg(long = "break", value_name = "ADDRESS")]
        breaks: Vec<String>,
        /// Memory from a dump before the calls: a core file, a minidump,
        /// or raw memory as FILE@ADDRESS (again for more)
        #[arg(long = "dump", value_name = "FILE")]
        dumps: Vec<String>,
        /// Run on from the dump's thread (its registers, from where it
        /// was), not a function
        #[arg(long)]
        from_dump: bool,
        #[arg(long)]
        json: bool,
    },
    /// Give a function a prototype (`int parse(const char *s, struct cfg
    /// *c)`), which names it too; without DECL, show it; an empty one
    /// removes it. The analysis runs again
    Prototype {
        binary: String,
        /// Function name or address (hex)
        function: String,
        decl: Option<String>,
    },
    /// Name a library's import for every binary importing it, whether or
    /// not the library is in the project (`msjet35.dll '#101' JetInit`);
    /// an empty NAME takes it back; without IMPORT, list those named
    ImportName {
        library: Option<String>,
        /// As the imports write it: `#101`, or a name
        import: Option<String>,
        name: Option<String>,
    },
    /// Name or type a variable of a function (`var_18`, `rbx`, as the
    /// decompiled code calls it); without VAR, list those given
    Variable {
        binary: String,
        /// Function name or address (hex)
        function: String,
        var: Option<String>,
        #[arg(long)]
        name: Option<String>,
        /// As C writes it: `struct node*`
        #[arg(long = "type")]
        ty: Option<String>,
    },
    /// Say where a binary's code and data are, where function discovery got
    /// it wrong: a function starts at ADDRESS (hexadecimal), or with
    /// --data END the bytes from ADDRESS to END are data (no function
    /// starts there, the one before ends there); --remove takes it back.
    /// The binary's functions are looked for again (kept when it is added
    /// again). Without ADDRESS, what was said about the binary
    Define {
        binary: String,
        address: Option<String>,
        /// Where the data ends (hexadecimal, exclusive)
        #[arg(long = "data", value_name = "END")]
        data: Option<String>,
        #[arg(long)]
        remove: bool,
    },
    /// A Windows program's events: its window classes and dialogs with
    /// the handler of each message and command (the menu item or control
    /// it is, and the calls it makes), and its other callbacks (timers,
    /// threads, hooks, enumeration callbacks), read from the decompiled
    /// code. With --name, the callbacks without a name are named for what
    /// registers them (`GuiTest_WndProc`, `TimerProc_7`, `ThreadProc`)
    Events {
        binary: String,
        #[arg(long)]
        name: bool,
    },
    /// Guess names for a stripped binary's functions that have none, from
    /// the evidence measured right often enough on binaries with symbols:
    /// a message of its own naming it (`"read_config(): ..."`) or a
    /// wrapper of one import. A guess starts `guess_`, ranks below every
    /// other name, and the function's comment says what it came from;
    /// renamed, it is a name like any other
    GuessNames { binary: String },
    /// What a run executed, from a coverage file: drcov (DynamoRIO's,
    /// Lighthouse's; difftest's --coverage), tiny_tracer's `.tag`, or a
    /// list of addresses (`0x401000`, with a count after it, or
    /// `prog.exe+0x1a2b`); kept in the project by the binary's content and
    /// shown on its functions, disassembly and decompiled lines. Without
    /// FILE, what is kept: the functions that ran and how much of each
    Coverage {
        binary: String,
        file: Option<PathBuf>,
        /// The set's name (default: the file's)
        #[arg(long)]
        name: Option<String>,
        /// Remove the binary's coverage (the set --name names, or all)
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        json: bool,
    },
    /// A binary's file as bytes: where its headers, sections, signature
    /// and overlay (what is past the image: an installer's payload) lie;
    /// with OFFSET (hexadecimal, a file offset) the bytes there, with
    /// --inflate inflated from there; --scan lists what is embedded (from
    /// OFFSET, or in the overlay); --carve writes the bytes from OFFSET
    /// (inflated with --inflate) beside the project, in PROJECT.carved/,
    /// and adds them as a binary
    File {
        binary: String,
        offset: Option<String>,
        /// How many bytes (hexadecimal; shown: 0x100 by default; carved:
        /// to the end)
        #[arg(long)]
        length: Option<String>,
        /// Inflate from OFFSET: auto, zlib, gzip or deflate
        #[arg(long, value_name = "HOW")]
        inflate: Option<String>,
        #[arg(long)]
        scan: bool,
        #[arg(long)]
        carve: bool,
    },
    /// A packed program unpacked: its own stub run in the emulator from the
    /// entry point until it runs the code it unpacked; the image then in
    /// memory written beside the project (PROJECT.carved/NAME.unpacked.exe)
    /// with the original entry point and the imports the stub looked up,
    /// and added as a binary (its facts say where it came from); a
    /// self-extractor's files written in PROJECT.carved/NAME.extracted/,
    /// the programs among them added
    Unpack {
        binary: String,
        /// Instructions at most (default 1,000,000,000, or KIRE_UNPACK_STEPS)
        #[arg(long, value_name = "N")]
        max_steps: Option<u64>,
    },
    /// Where the libraries the binaries need are looked for besides the
    /// system's places (kept in the project; `add -L DIR` and `--sysroot`
    /// keep theirs too): without options, the folders and sysroot kept.
    /// Libraries the binaries lacked that are in a folder added are added
    #[command(name = "lib-paths")]
    LibPaths {
        /// A folder to look in (repeatable)
        #[arg(long = "add", value_name = "DIR")]
        add: Vec<PathBuf>,
        /// A folder to stop looking in (repeatable)
        #[arg(long = "remove", value_name = "DIR")]
        remove: Vec<PathBuf>,
        /// Look up system paths under DIR (a copy of another machine's files)
        #[arg(long, value_name = "DIR", conflicts_with = "no_sysroot")]
        sysroot: Option<PathBuf>,
        /// No sysroot any more
        #[arg(long)]
        no_sysroot: bool,
    },
    /// A jump table's size, where the decompiler got it wrong or had to
    /// guess: JUMP (hexadecimal) is the indirect jump through the table;
    /// COUNT its entries, or --targets its targets outright; --remove gives
    /// the decompiler's own back. Without JUMP, the binary's tables given;
    /// without COUNT, what the decompiler finds there. The analysis runs
    /// again
    Switch {
        binary: String,
        /// The jump through the table (hexadecimal)
        jump: Option<String>,
        count: Option<u64>,
        /// The targets, hexadecimal, comma-separated
        #[arg(long)]
        targets: Option<String>,
        #[arg(long)]
        remove: bool,
    },
    /// Declare a struct for a pointer variable from the offsets the function
    /// reads and writes through it (`a1`, `rbx`, `var_18`); with --apply,
    /// add it to the project's declarations and give the variable its type
    Struct {
        binary: String,
        /// Function name or address (hex)
        function: String,
        var: String,
        /// The struct's name (default: FUNCTION_VAR)
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        apply: bool,
    },
    /// Header files for the decompiler and to look declarations up: add a
    /// directory (read as a compiler would, with the preset's predefined
    /// macros, -D, -U and -I, all recorded), list them, show how reading
    /// one went, read one again, remove one, or look a name up
    #[command(subcommand)]
    Headers(HeadersAction),
    /// Known constants beyond the built-in ones (tables and numbers
    /// algorithms are built from): add a file, list them, remove one
    #[command(subcommand)]
    Consts(ConstsAction),
    /// The structs recovered from how the whole program uses its pointers
    /// (`db analyze` finds them), with the functions whose parameters point
    /// to each; with --rename OLD NEW, name one (an empty NEW gives back
    /// the name made up)
    Structs {
        binary: String,
        /// Only this struct
        name: Option<String>,
        #[arg(long, num_args = 2, value_names = ["OLD", "NEW"])]
        rename: Option<Vec<String>>,
    },
    /// Export all decompiled Java `.class` binaries in the project as a
    /// standard Java package directory tree (`.zip` archive if OUTPUT ends
    /// with `.zip`, otherwise an unpacked directory).
    ExportJava {
        /// Destination `.zip` file or directory
        #[arg(short, long, value_name = "PATH")]
        output: PathBuf,
        /// Only export classes originating from this JAR (e.g. `demo.jar`)
        #[arg(long, value_name = "JAR")]
        jar: Option<String>,
    },
    /// A binary's functions decompiled as one C file that compiles (gcc,
    /// clang: -std=gnu17 -fno-strict-aliasing -fwrapv), with the types,
    /// globals and prototypes they use:
    /// to search, or give to tools that read source code
    ExportC {
        binary: String,
        /// Write it here instead of to standard output
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Functions whose C would still hold an instruction Kire doesn't
        /// translate (hand-written assembly: the C library's x87 routines,
        /// `cpuid`) written to this assembly file instead (`.S`: GNU as,
        /// clang, clang-cl), with the program's names; the C declares them.
        /// x86, x86-64 and AArch64
        #[arg(long, value_name = "FILE.S")]
        asm: Option<PathBuf>,
        /// Also the library code linked in (the C library and runtime a
        /// signature set knows) and the code the compiler made (exception
        /// handling funclets and stubs), which are left out otherwise: the
        /// program's calls to them stay, to the library or the compiler to
        /// supply
        #[arg(long)]
        all: bool,
    },
    /// Where each function comes from: the program's own code, library
    /// code linked in (the C library and runtime: by a signature set that
    /// comes with Kire, or where it lies in an MSVC program), or code the
    /// compiler made (exception-handling funclets and stubs), with why;
    /// what `export-c` leaves out but for `--all`. One line each:
    /// address, origin, why
    Origins {
        binary: String,
        /// Only the counts
        #[arg(long)]
        counts: bool,
    },
    /// Two binaries compared function by function (two versions, two
    /// compilers, one stripped and one not): which functions are
    /// identical, which changed and how much, which are only in one. By
    /// name, by code, by what they use, then outwards through calls
    Diff {
        /// The first binary (the older, or the one with names)
        a: String,
        /// The second
        b: String,
        /// Match without the names (to see how well the rest does)
        #[arg(long)]
        ignore_names: bool,
        /// List the identical pairs too (not only the changed ones)
        #[arg(long)]
        all: bool,
        /// Give the second binary's unnamed functions the names (and
        /// function comments) of the ones they matched surely in the first
        #[arg(long)]
        carry: bool,
        /// With --carry: the possible matches' names too, with a comment
        /// that says they are not sure
        #[arg(long)]
        carry_possible: bool,
        /// As JSON
        #[arg(long)]
        json: bool,
    },
    /// Recompile and compare: a function's decompiled code (or all of a
    /// binary's) compiled with the compiler and options the binary was
    /// built with, and the machine code that makes compared with the
    /// binary's (a score: how alike the instructions are; with a function,
    /// the two side by side). gcc and clang run here; MSVC needs a compile
    /// server (`--server`)
    Recompile {
        binary: String,
        /// One function (name or address); all of them without
        function: Option<String>,
        /// A compile server (`tools/compile-mcp`): a name from the viewer's
        /// Compiler tab, or its URL (the token from `COMPILE_MCP_TOKEN`)
        #[arg(long)]
        server: Option<String>,
        /// Compare with this object file instead of compiling (made from
        /// the C `--source` writes, with the compiler it names)
        #[arg(long)]
        object: Option<PathBuf>,
        /// Write the C that is compiled here (alone: only write it)
        #[arg(long)]
        source: Option<PathBuf>,
        /// Keep each function's object file and C in DIR, with a
        /// manifest.json (for tools/difftest: the two run side by side)
        #[arg(long, value_name = "DIR")]
        objects: Option<PathBuf>,
        /// Recompile another decompiler's output instead of Kire's: a
        /// dump in tools/compare's format
        #[arg(long, value_name = "DUMP")]
        external: Option<PathBuf>,
        /// The C that goes before each of the dump's functions (the header
        /// its code needs)
        #[arg(long, value_name = "FILE", requires = "external")]
        preamble: Option<PathBuf>,
        /// As JSON
        #[arg(long)]
        json: bool,
    },
    /// Show that two functions do the same thing, or find a case where
    /// they don't, with an SMT solver: both run symbolically (loops at
    /// most --rounds times), the solver asked for inputs that make their
    /// results or the memory they leave differ (z3, cvc5 or Python's z3
    /// module, found here; or the query written with --smt)
    Same {
        binary: String,
        /// The first function (name or address)
        function: String,
        /// The second (in the same binary, or in --in's)
        #[arg(required_unless_present = "recompiled")]
        other: Option<String>,
        /// Compare the function with its recompiled code instead: the
        /// object in DIR (`recompile --objects DIR`), linked beside the
        /// binary as difftest links it
        #[arg(long, value_name = "DIR", conflicts_with_all = ["other", "other_binary"])]
        recompiled: Option<PathBuf>,
        /// The binary the second is in
        #[arg(long = "in", value_name = "BINARY")]
        other_binary: Option<String>,
        /// How many times a path may go round a loop
        #[arg(long, default_value_t = 16)]
        rounds: u32,
        /// Bytes of the result compared (default: by the prototype, else
        /// the register's; 0: memory only)
        #[arg(long)]
        width: Option<u8>,
        /// The solver to run (a command reading SMT-LIB 2 on its input)
        #[arg(long)]
        solver: Option<String>,
        /// Seconds the solver may take
        #[arg(long, default_value_t = 60)]
        timeout: u32,
        /// Write the query (SMT-LIB 2) to FILE; alone, without a solver run
        #[arg(long, value_name = "FILE")]
        smt: Option<PathBuf>,
        /// As JSON
        #[arg(long)]
        json: bool,
    },
    /// kire's decompiled code as a dump in tools/compare's format (the
    /// one IDA's and Ghidra's scripts write), to score with
    /// `check-decompiler --external` and `recompile --external` as theirs
    ExportDump {
        binary: String,
        /// Write it to FILE (else standard output)
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// The project's C declarations for the decompiler (structs, unions,
    /// enums, typedefs, prototypes of functions by name): show them, or
    /// replace them with FILE's (`-`: standard input)
    Declarations { file: Option<PathBuf> },
    /// Run the whole-program analysis of the functions again (what each
    /// takes and returns, whether it returns), for the decompiler: for
    /// projects made before it existed, or after the code changed
    Analyze {
        binaries: Vec<String>,
        /// Only run what changes made in the project (prototypes,
        /// variables, declarations) wait for, for what they concern
        #[arg(long, conflicts_with_all = ["hold", "resume", "status"])]
        pending: bool,
        /// Hold the analysis: changes wait (for a batch of them) until
        /// `--resume`
        #[arg(long, conflicts_with_all = ["resume", "status"])]
        hold: bool,
        /// Stop holding the analysis, and run what waits
        #[arg(long, conflicts_with = "status")]
        resume: bool,
        /// Whether the analysis is held, and how many changes wait
        #[arg(long)]
        status: bool,
    },
    /// How close the decompiled code is to the source, for the functions
    /// whose source is known (debug information and the source file):
    /// calls, statement order and control flow, per binary (or all)
    CheckDecompiler {
        binaries: Vec<String>,
        /// Also look for source files in DIR (repeatable)
        #[arg(short = 'I', long = "source-dir", value_name = "DIR")]
        source_dirs: Vec<PathBuf>,
        /// Show the N functions that came out worst
        #[arg(long, default_value_t = 10)]
        worst: usize,
        /// Every function's scores, as JSON
        #[arg(long)]
        json: bool,
        /// Decompile with the prototypes from the debug information (by
        /// default they are only what signatures are scored against)
        #[arg(long)]
        use_prototypes: bool,
        /// Score another decompiler's output instead of Kire's: a dump
        /// in tools/compare's format (with --json)
        #[arg(long, value_name = "DUMP")]
        external: Option<PathBuf>,
    },
    /// Missing libraries and unresolved imports (for one binary, or all)
    Unresolved { binary: Option<String> },
    /// A binary's data, raw and parsed: its loaded sections; with WHERE (an
    /// address, hexadecimal, or a section name), the rows from there
    /// (pointers, import slots, strings, table entries, bytes) with the
    /// names that start there and what refers to them
    Data {
        binary: String,
        #[arg(value_name = "WHERE")]
        at: Option<String>,
        /// How many rows
        #[arg(long, default_value_t = 100)]
        rows: usize,
    },
    /// Everything known about an address in a binary: its section, file
    /// offset, the function (and instruction) or data it is in, what is
    /// there, what refers to it. ADDRESS as a crash report gives it:
    /// `0x4012a3`, `'./prog(+0x12a3) [0x55d4c00012a3]'`, `main+0x1a`,
    /// `prog.exe+0x12a3`, `prog!main+0x1a`, `0x55d4c00012a3-0x55d4c0000000`
    At { binary: String, address: String },
    /// Search stored strings (case-insensitive substring; `*` and `?` wildcards)
    Strings {
        pattern: String,
        /// Only search this binary
        #[arg(long)]
        binary: Option<String>,
    },
    /// Remove a binary, and dependencies no longer needed by anything
    Remove { binary: String },
    /// Re-run linking of dependencies and imports
    Relink,
    /// Run an SQL query (read-only) and print the result
    Sql { query: String },
    /// Serve the project to an AI assistant over MCP (Model Context
    /// Protocol, on stdin and stdout): its tools browse the project and add
    /// names, comments, bookmarks and binaries
    Mcp {
        /// Only the tools that read
        #[arg(long)]
        read_only: bool,
        /// Instead of serving: register the server with an AI app, by
        /// writing its configuration: claude-desktop, claude-code, cursor,
        /// vscode, windsurf, codex, gemini, opencode, or all (every app
        /// found); repeatable
        #[arg(long, value_name = "APP")]
        install: Vec<String>,
        /// Instead of serving: take the server out of an app's
        /// configuration; repeatable
        #[arg(long, value_name = "APP")]
        uninstall: Vec<String>,
        /// The server's name in the apps (default: kire-PROJECT)
        #[arg(long)]
        name: Option<String>,
        /// With --install or --uninstall: show the configuration instead
        /// of writing it
        #[arg(long)]
        print: bool,
        /// The folder whose projects the tools may switch to and make new
        /// ones in (by name only); default: the project's folder
        #[arg(long, value_name = "DIR")]
        projects_dir: Option<PathBuf>,
    },
    /// Browse the project in a web browser (local web server); names,
    /// comments, bookmarks and binaries can be added from the page
    Serve {
        /// Don't let the page (or anything else) change the project
        #[arg(long)]
        read_only: bool,
        /// Port to listen on
        #[arg(short, long, default_value_t = 8080)]
        port: u16,
        /// Address to listen on; use 0.0.0.0 to allow other machines (they can then read the project)
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        /// Also look for source files in DIR (for binaries built elsewhere;
        /// repeatable)
        #[arg(short = 'I', long = "source-dir", value_name = "DIR")]
        source_dirs: Vec<PathBuf>,
        /// A compile server for the Compiler tab (tools/compile-mcp), as
        /// URL or NAME=URL; its token from COMPILE_MCP_TOKEN (repeatable;
        /// more can be added on the page)
        #[arg(long = "compile-server", value_name = "[NAME=]URL")]
        compile_servers: Vec<String>,
        /// No MCP endpoint (by default /mcp serves the project to AI
        /// assistants over HTTP, as `db mcp` does over stdio: the same
        /// project as the page, at once; a token from KIRE_MCP_TOKEN,
        /// made up and printed when other machines can connect)
        #[arg(long)]
        no_mcp: bool,
        /// The folder whose projects the page and /mcp may switch to and
        /// make new ones in (by name only); default: the project's folder
        #[arg(long, value_name = "DIR")]
        projects_dir: Option<PathBuf>,
    },
}

pub fn run(args: &DbArgs) -> Result<String, String> {
    let mut out = String::new();
    match &args.action {
        DbAction::Add {
            files,
            no_deps,
            lib_paths,
            sysroot,
            no_strings,
            string_min_len,
            code_strings,
            no_functions,
            no_types,
            no_analysis,
            debug_dirs,
            no_debug_files,
            symbol_path,
            offline,
            embed,
            no_embed,
            again,
            no_code,
            no_guess_names,
            system_libraries,
            system_functions,
            unpack,
            unpack_max_steps,
            no_run_time_libraries,
            run_time_max_mb,
            progress,
            raw,
            arch,
            base,
            entry,
            disassembler_options,
        } => {
            if *progress {
                crate::progress::force();
            }
            let mut riscv_ext_opts = Vec::new();
            for o in disassembler_options {
                match o.as_str() {
                    "intel" | "intel-mnemonic" | "att" | "att-mnemonic" | "" => {}
                    other if crate::disasm::riscv::is_ext_option(other) => {
                        riscv_ext_opts.push(other.to_string());
                    }
                    other => eprintln!("kire: warning: unrecognized disassembler option: {other}"),
                }
            }
            let mut conn = open(&args.project, true)?;
            let parse_hex_opt = |s: &Option<String>, label: &str| -> Result<Option<u64>, String> {
                match s {
                    None => Ok(None),
                    Some(v) => {
                        let clean = v.trim().strip_prefix("0x").or_else(|| v.trim().strip_prefix("0X")).unwrap_or(v.trim());
                        u64::from_str_radix(clean, 16)
                            .map(Some)
                            .map_err(|_| format!("invalid hex {label}: `{v}`"))
                    }
                }
            };
            let base_addr = parse_hex_opt(base, "--base")?;
            let entry_addr = parse_hex_opt(entry, "--entry")?;
            let effective_files: Vec<PathBuf> = if *raw {
                let carved_dir = args.project.with_extension("carved");
                std::fs::create_dir_all(&carved_dir)
                    .map_err(|e| format!("{}: {e}", carved_dir.display()))?;
                let mut wrapped = Vec::with_capacity(files.len());
                for f in files {
                    let bytes = std::fs::read(f).map_err(|e| format!("{}: {e}", f.display()))?;
                    let (elf, note) = crate::firmware::prepare_raw_firmware_elf(
                        &bytes,
                        arch.as_deref(),
                        base_addr,
                        entry_addr,
                    )?;
                    let stem = f
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("firmware");
                    let out_path = carved_dir.join(format!("{stem}.raw.elf"));
                    std::fs::write(&out_path, &elf)
                        .map_err(|e| format!("{}: {e}", out_path.display()))?;
                    out.push_str(&format!("{note}\n"));
                    wrapped.push(out_path);
                }
                wrapped
            } else {
                expand_jar_inputs(&args.project, files, &mut out)?
            };
            let files = &effective_files;
            let no_deps = *no_deps || *raw;
            // (The folders and sysroot given are kept in the project for
            // later adds; those kept before are looked in too.)
            let searcher = libpaths::searcher(&conn, lib_paths, sysroot.as_deref())?;
            let scan = if *no_strings {
                None
            } else {
                Some(crate::strings::Options {
                    scan: crate::strings::ScanConfig::parse("default", *string_min_len, false)
                        .unwrap(),
                    format: crate::strings::Format::Text,
                    xrefs: true,
                    only: Vec::new(),
                })
            };
            with_progress(Box::new(|l: &str| eprintln!("{l}")), || {
                add(
                    &mut conn,
                    files,
                    &searcher,
                    &AddOpts {
                        follow: !no_deps,
                        strings: scan.as_ref(),
                        code_strings: *code_strings,
                        functions: !no_functions,
                        types: !no_types,
                        analysis: !no_analysis,
                        debug: &crate::debuginfo::Search {
                            disabled: *no_debug_files,
                            file: None,
                            dirs: debug_dirs
                                .iter()
                                .map(|d| std::path::absolute(d).unwrap_or_else(|_| d.clone()))
                                .collect(),
                            sysroot: sysroot.clone(),
                            symbol_path: symbol_path.clone(),
                            offline: *offline,
                        },
                        again: *again,
                        system_libraries: if *system_libraries {
                            SystemLibs::Full
                        } else if *system_functions {
                            SystemLibs::Functions
                        } else {
                            SystemLibs::Exports
                        },
                        embed: if *no_embed {
                            Embed::No
                        } else if *embed {
                            Embed::All
                        } else {
                            Embed::Added
                        },
                        run_time_libraries: !no_run_time_libraries,
                        run_time_max: run_time_max_mb.map(|m| m.saturating_mul(1 << 20)),
                        riscv_ext_opts: &riscv_ext_opts,
                    },
                    &mut out,
                )
            })?;
            // Names guessed for functions without one (change 520), before
            // the code is kept: it calls them by those names.
            // `--no-guess-names`, `KIRE_GUESS_NAMES_OFF`.
            if !no_functions && !no_guess_names && !crate::switches::on("KIRE_GUESS_NAMES_OFF") {
                let _s = crate::progress::step("names guessed for functions without one (--no-guess-names: not)");
                let mut named = 0;
                for id in added_ids(&conn, files)? {
                    named += guess::guess_names(&conn, id)?.len();
                }
                if named > 0 {
                    out.push_str(&format!("{named} functions named by a guess (`guess_`)\n"));
                }
            }
            if !no_functions && !no_analysis && !no_code {
                let _s = crate::progress::step("decompiled code kept for the functions (--no-code: not)");
                keep_code(&conn, &args.project, files, &mut out)?;
            }
            // (`--unpack`, change 644: each file given unpacked in the
            // emulator; one that unpacks nothing stays as it is.)
            if *unpack {
                let ids = added_ids(&conn, files)?;
                drop(conn);
                for id in ids {
                    let mut c = open(&args.project, false)?;
                    let name: String = c
                        .query_row("SELECT name FROM binaries WHERE id = ?1", [id], |r| r.get(0))
                        .unwrap_or_default();
                    let _s = crate::progress::step(format!("{name}: unpacked in the emulator (--unpack)"));
                    match filebytes::unpack(&mut c, id, *unpack_max_steps) {
                        Ok((file, said)) => out.push_str(&format!(
                            "unpacked {name}: written to {}\n{said}",
                            file.display()
                        )),
                        Err(e) => out.push_str(&format!("{name}: nothing unpacked ({e})\n")),
                    }
                }
            }
        }
        DbAction::Embed { binaries, remove } => {
            let conn = open(&args.project, false)?;
            store::embed(&conn, binaries, *remove, &mut out)?;
        }
        DbAction::Signature { binary } => {
            let conn = open(&args.project, false)?;
            let b = query::one(&conn, binary)?;
            let v = serve::code_signature(&conn, b.id).map_err(|(_, m)| m)?;
            out.push_str(v["text"].as_str().unwrap_or(""));
        }
        DbAction::Extract { binary, out: to } => {
            let conn = open(&args.project, false)?;
            store::extract(&conn, binary, to, &mut out)?;
        }
        DbAction::Cache {
            binaries,
            fill,
            clear,
            refresh,
            decompiled,
        } => {
            let mut conn = open(&args.project, false)?;
            if *fill && *decompiled {
                let ids: Vec<i64> = binaries.iter().map(|b| query::one(&conn, b).map(|r| r.id)).collect::<Result<_, _>>()?;
                let ids = if binaries.is_empty() { query::select_many(&conn, &[])?.into_iter().map(|r| r.id).collect() } else { ids };
                store::fill_decompiled(&args.project, &conn, &ids, &mut out)?;
            } else {
                store::cache(&args.project, &mut conn, binaries, *fill, *clear, *refresh, &mut out)?;
            }
        }
        DbAction::Serve {
            read_only,
            port,
            bind,
            source_dirs,
            compile_servers,
            no_mcp,
            projects_dir,
        } => {
            compile::set_cli(compile_servers);
            serve::serve(&args.project, bind, *port, source_dirs, *read_only, !*no_mcp, projects_dir.as_deref())?;
        }
        DbAction::Mcp {
            read_only,
            install,
            uninstall,
            name,
            print,
            projects_dir,
        } => {
            if !install.is_empty() {
                out.push_str(&mcp_setup::run(
                    &args.project,
                    install,
                    name.as_deref(),
                    *read_only,
                    false,
                    *print,
                )?);
            }
            if !uninstall.is_empty() {
                out.push_str(&mcp_setup::run(
                    &args.project,
                    uninstall,
                    name.as_deref(),
                    *read_only,
                    true,
                    *print,
                )?);
            }
            if install.is_empty() && uninstall.is_empty() {
                mcp::run(&args.project, *read_only, projects_dir.as_deref())?;
            }
        }
        DbAction::Sql { query } => {
            let conn = open_read_only(&args.project)?;
            query::sql(&conn, query, &mut out)?;
        }
        DbAction::Remove { binary } => {
            let mut conn = open(&args.project, false)?;
            let tx = conn.transaction().map_err(e)?;
            query::remove(&tx, binary, &mut out)?;
            link::link(&tx).map_err(e)?;
            tx.commit().map_err(e)?;
        }
        DbAction::Analyze {
            binaries,
            pending: only_pending,
            hold,
            resume,
            status,
        } => {
            let mut conn = open(&args.project, false)?;
            if *hold {
                pending::set_held(&conn, true)?;
                out.push_str("The analysis is held: changes wait until `db analyze --resume`.\n");
            } else if *resume || *only_pending {
                if *resume {
                    pending::set_held(&conn, false)?;
                }
                let ran = pending::run(&mut conn, |_| {})?;
                if ran.is_empty() {
                    out.push_str("No changes were waiting.\n");
                }
                pending::report(&ran, &mut out);
            } else if *status {
                let (n, _) = pending::waiting(&conn)?;
                out.push_str(&format!(
                    "Held: {}. Changes waiting: {n}.\n",
                    if pending::held(&conn) { "yes" } else { "no" }
                ));
            } else {
                let list = query::select_many(&conn, binaries)?;
                for b in &list {
                    let o = analysis::analyze_stored(&mut conn, b.id, None, "db analyze")?;
                    out.push_str(&format!(
                        "{}: {} functions analysed, {} structs recovered ({:.2}s)\n",
                        b.name, o.functions, o.structs, o.seconds
                    ));
                    conn.execute("DELETE FROM analysis_pending WHERE binary_id = ?1", [b.id])
                        .map_err(e)?;
                }
                if binaries.is_empty() {
                    conn.execute("DELETE FROM analysis_pending", [])
                        .map_err(e)?;
                }
            }
        }
        DbAction::Prototype {
            binary,
            function,
            decl,
        } => {
            let mut conn = open(&args.project, false)?;
            decls::cli_prototype(&mut conn, binary, function, decl.as_deref(), &mut out)?;
        }
        DbAction::ImportName {
            library,
            import,
            name,
        } => {
            let conn = open(&args.project, false)?;
            match (library, import) {
                (Some(l), Some(i)) => {
                    let n = name.as_deref().unwrap_or("");
                    let calls = notes::set_import_name(&conn, l, i, n)?;
                    out.push_str(&format!(
                        "{l}!{i}: {} ({calls} call{} in the project)\n",
                        if n.trim().is_empty() {
                            "name taken back"
                        } else {
                            n.trim()
                        },
                        if calls == 1 { "" } else { "s" }
                    ));
                }
                _ => {
                    let v = notes::annotations(&conn, None)?;
                    let rows = v["import_names"].as_array().cloned().unwrap_or_default();
                    for r in rows.iter().filter(|r| {
                        library.as_deref().is_none_or(|l| {
                            r["library"]
                                .as_str()
                                .is_some_and(|x| x.eq_ignore_ascii_case(l))
                        })
                    }) {
                        out.push_str(&format!(
                            "{}!{}: {}\n",
                            r["library"].as_str().unwrap_or(""),
                            r["import"].as_str().unwrap_or(""),
                            r["name"].as_str().unwrap_or("")
                        ));
                    }
                    if rows.is_empty() {
                        out.push_str("(no import named)\n");
                    }
                }
            }
        }
        DbAction::Events { binary, name } => {
            let conn = open(&args.project, false)?;
            let b = query::one(&conn, binary)?;
            let mut v = serve::events_json(&conn, b.id, true).map_err(|(_, m)| m)?;
            if *name {
                let done = events::name_callbacks(&conn, b.id, &v)?;
                for (a, old, new) in &done {
                    out.push_str(&format!("{a:x}: {old} named {new}\n"));
                }
                if done.is_empty() {
                    out.push_str("(no callback without a name)\n");
                } else {
                    out.push('\n');
                    v = serve::events_json(&conn, b.id, true).map_err(|(_, m)| m)?;
                }
            }
            out.push_str(&events::text(&b.name, &v));
        }
        DbAction::Coverage { binary, file, name, clear, json } => {
            let conn = open(&args.project, false)?;
            let b = query::one(&conn, binary)?;
            let v = if *clear {
                let n = coverage::clear(&conn, b.id, name.as_deref())?;
                out.push_str(&format!("{n} blocks of coverage removed\n"));
                coverage::report(&conn, b.id)?
            } else if let Some(f) = file {
                let bytes = std::fs::read(f).map_err(|err| format!("{}: {err}", f.display()))?;
                let set = name.clone().unwrap_or_else(|| {
                    f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "coverage".into())
                });
                coverage::import(&conn, b.id, &bytes, &set)?
            } else {
                coverage::report(&conn, b.id)?
            };
            if *json {
                out.push_str(&serde_json::to_string_pretty(&v).map_err(|err| err.to_string())?);
                out.push('\n');
            } else {
                out.push_str(&coverage::text(&v));
            }
        }
        DbAction::GuessNames { binary } => {
            let conn = open(&args.project, false)?;
            let b = query::one(&conn, binary)?;
            let done = guess::guess_names(&conn, b.id)?;
            for g in &done {
                out.push_str(&format!("{:x}: {} named {} ({})\n", g.address, g.was, g.name, g.from));
            }
            out.push_str(&format!(
                "{} functions of {} named by a guess\n",
                done.len(),
                b.name
            ));
        }
        DbAction::LibPaths {
            add,
            remove,
            sysroot,
            no_sysroot,
        } => {
            let mut conn = open(&args.project, false)?;
            libpaths::cli(
                &mut conn,
                add,
                remove,
                sysroot.as_deref(),
                *no_sysroot,
                &mut out,
            )?;
        }
        DbAction::File {
            binary,
            offset,
            length,
            inflate,
            scan,
            carve,
        } => {
            let mut conn = open(&args.project, false)?;
            let b = query::one(&conn, binary)?;
            let offset = offset.as_deref().map(code::parse_hex).transpose()?;
            let length = length.as_deref().map(code::parse_hex).transpose()?;
            if *carve {
                let off = offset.ok_or("--carve needs OFFSET")?;
                let (file, said) =
                    filebytes::carve(&mut conn, b.id, off, length, inflate.as_deref())?;
                out.push_str(&format!("carved into {}\n{said}", file.display()));
            } else {
                let v = filebytes::view(&conn, b.id, offset, length, inflate.as_deref(), *scan)?;
                out.push_str(&filebytes::view_text(&v));
            }
        }
        DbAction::Unpack { binary, max_steps } => {
            let mut conn = open(&args.project, false)?;
            let b = query::one(&conn, binary)?;
            let (file, said) = filebytes::unpack(&mut conn, b.id, *max_steps)?;
            out.push_str(&format!("written to {}\n{said}", file.display()));
        }
        DbAction::Define {
            binary,
            address,
            data,
            remove,
        } => {
            let mut conn = open(&args.project, false)?;
            code::cli(
                &mut conn,
                binary,
                address.as_deref(),
                data.as_deref(),
                *remove,
                &mut out,
            )?;
        }
        DbAction::Switch {
            binary,
            jump,
            count,
            targets,
            remove,
        } => {
            let mut conn = open(&args.project, false)?;
            decls::cli_switch(
                &mut conn,
                binary,
                jump.as_deref(),
                *count,
                targets.as_deref(),
                *remove,
                &mut out,
            )?;
        }
        DbAction::Variable {
            binary,
            function,
            var,
            name,
            ty,
        } => {
            let mut conn = open(&args.project, false)?;
            decls::cli_variable(
                &mut conn,
                binary,
                function,
                var.as_deref(),
                name.as_deref(),
                ty.as_deref(),
                &mut out,
            )?;
        }
        DbAction::Struct {
            binary,
            function,
            var,
            name,
            apply,
        } => {
            let mut conn = open(&args.project, false)?;
            decls::cli_struct(
                &mut conn,
                binary,
                function,
                var,
                name.as_deref(),
                *apply,
                &mut out,
            )?;
        }
        DbAction::Headers(action) => {
            let mut conn = open(&args.project, false)?;
            match action {
                HeadersAction::Add {
                    dir,
                    preset,
                    define,
                    undefine,
                    include,
                    recursive,
                    file,
                } => {
                    let preset = match preset {
                        Some(p) => p.clone(),
                        None => default_preset(&conn)?,
                    };
                    let cfg = crate::cheaders::Config {
                        dir: crate::util::canonical(dir),
                        recursive: *recursive,
                        files: file.clone(),
                        preset,
                        defines: define.clone(),
                        undefines: undefine.clone(),
                        include_dirs: include.iter().map(|d| crate::util::canonical(d)).collect(),
                    };
                    let (id, report) = headers::add(&mut conn, &cfg)?;
                    out.push_str(&format!("headers {id}: "));
                    out.push_str(&headers::report_text(
                        &json!({ "config": cfg.to_json(), "report": report }),
                    ));
                    headers::reanalyze_all(&mut conn, &mut out)?;
                }
                HeadersAction::List => {
                    let v = headers::list(&conn)?;
                    for s in v["sets"].as_array().into_iter().flatten() {
                        let sum = &s["summary"];
                        out.push_str(&format!(
                            "{}  {}
    {}
    {} headers, {} files; {} functions, {} structs, {} typedefs, {} macros; {} problems; read {}
",
                            s["id"],
                            s["config"]["dir"].as_str().unwrap_or(""),
                            sum["command_line"].as_str().unwrap_or(""),
                            sum["headers"],
                            s["files_read"],
                            sum["functions"],
                            sum["structs"],
                            sum["typedefs"],
                            sum["macros"],
                            sum["problem_count"],
                            s["parsed"].as_str().unwrap_or("")
                        ));
                    }
                    if v["sets"].as_array().is_none_or(Vec::is_empty) {
                        out.push_str("No headers in the project (add a directory with `db PROJECT headers add DIR`).
");
                    }
                }
                HeadersAction::Show { id } => {
                    let v = headers::report(&conn, *id)?;
                    out.push_str(&headers::report_text(&v));
                    for f in v["report"]["files"].as_array().into_iter().flatten() {
                        out.push_str(&format!(
                            "  {}  {} lines  {}
",
                            f["sha256"].as_str().unwrap_or(""),
                            f["lines"],
                            f["path"].as_str().unwrap_or("")
                        ));
                    }
                }
                HeadersAction::Reparse { id } => {
                    let report = headers::reparse(&mut conn, *id)?;
                    let cfg = headers::config(&conn, *id)?;
                    out.push_str(&headers::report_text(
                        &json!({ "config": cfg.to_json(), "report": report }),
                    ));
                    headers::reanalyze_all(&mut conn, &mut out)?;
                }
                HeadersAction::Remove { id } => {
                    headers::remove(&conn, *id)?;
                    out.push_str(&format!("headers {id} removed\n"));
                    headers::reanalyze_all(&mut conn, &mut out)?;
                }
                HeadersAction::Lookup { name, kind, limit } => {
                    let v = headers::lookup(&conn, name, kind.as_deref().unwrap_or(""), *limit)?;
                    out.push_str(&headers::lookup_text(&v));
                }
            }
        }
        DbAction::Consts(action) => {
            let mut conn = open(&args.project, false)?;
            match action {
                ConstsAction::Add { file } => {
                    let (id, holds) = consts::add(&conn, &crate::util::canonical(file))?;
                    out.push_str(&format!("constants {id}: {holds}\n"));
                    consts::refind_all(&mut conn, &mut out)?;
                }
                ConstsAction::List => out.push_str(&consts::list_text(&consts::list(&conn)?)),
                ConstsAction::Remove { id } => {
                    consts::remove(&conn, *id)?;
                    out.push_str(&format!("constants {id} removed\n"));
                    consts::refind_all(&mut conn, &mut out)?;
                }
            }
        }
        DbAction::Origins { binary, counts } => {
            let conn = open(&args.project, false)?;
            let b = query::one(&conn, binary)?;
            let all = serve::binary_origins(&conn, b.id).map_err(|(_, m)| m)?;
            if *counts {
                let mut c = std::collections::BTreeMap::new();
                for (_, o, _) in &all {
                    *c.entry(o.word()).or_insert(0usize) += 1;
                }
                for (k, n) in c {
                    out.push_str(&format!("{k}\t{n}\n"));
                }
            } else {
                for (a, o, w) in &all {
                    out.push_str(&format!("{a:#x}\t{}\t{w}\n", o.word()));
                }
            }
        }
        DbAction::ExportJava { output, jar } => {
            let conn = open(&args.project, false)?;
            let entries = export_java_entries(&conn, jar.as_deref())?;
            if entries.is_empty() {
                return Err("no JVM .class or Android DEX binaries found in the project".into());
            }
            let n = entries.len();
            if output
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
            {
                let zip_bytes = crate::jvm::jar::write_zip(&entries);
                if let Some(parent) = output.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(output, zip_bytes)
                    .map_err(|e| format!("{}: {e}", output.display()))?;
                out.push_str(&format!(
                    "wrote {} Java source file{} to {}\n",
                    n,
                    if n == 1 { "" } else { "s" },
                    output.display()
                ));
            } else {
                for (rel, bytes) in &entries {
                    let dst = output.join(rel);
                    if let Some(parent) = dst.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    std::fs::write(&dst, bytes).map_err(|e| format!("{}: {e}", dst.display()))?;
                }
                out.push_str(&format!(
                    "wrote {} Java source file{} into {}\n",
                    n,
                    if n == 1 { "" } else { "s" },
                    output.display()
                ));
            }
        }
        DbAction::ExportC { binary, output, asm, all } => {
            let conn = open(&args.project, false)?;
            let b = query::one(&conn, binary)?;
            if let Some(p) = asm
                && !matches!(p.extension().and_then(|e| e.to_str()), Some("S" | "s"))
            {
                return Err(format!(
                    "{}: the assembly file is for GNU as and clang: `.S` (MSVC's ml/armasm64 not yet)",
                    p.display()
                ));
            }
            let held = std::cell::RefCell::new(String::new());
            let (text, done) =
                serve::compilable_unit_asm(&conn, b.id, None, asm.as_ref().map(|_| &held), !*all).map_err(|(_, m)| m)?;
            if let Some(p) = asm {
                let body = held.into_inner();
                let kept = body.matches("\n/* ").count() - body.matches(": left in C with its asm:").count();
                let file = crate::db::serve::asm_header(&conn, b.id).unwrap_or_default() + &body;
                std::fs::write(p, &file).map_err(|e| format!("{}: {e}", p.display()))?;
                eprintln!("{kept} functions kept as assembly in {}", p.display());
            }
            match output {
                Some(p) => {
                    std::fs::write(p, &text).map_err(|e| format!("{}: {e}", p.display()))?;
                    out.push_str(&format!(
                        "{} functions written to {}\n",
                        done.len(),
                        p.display()
                    ));
                }
                None => out.push_str(&text),
            }
        }
        DbAction::Diff {
            a,
            b,
            ignore_names,
            all,
            carry,
            carry_possible,
            json,
        } => {
            let conn = open(&args.project, false)?;
            out.push_str(&diff::cli(
                &conn,
                a,
                b,
                &diff::CliOpts {
                    ignore_names: *ignore_names,
                    all: *all,
                    carry: *carry,
                    carry_possible: *carry_possible,
                    as_json: *json,
                },
            )?);
        }
        DbAction::Recompile {
            binary,
            function,
            server,
            object,
            source,
            objects,
            external,
            preamble,
            json,
        } => {
            let conn = open(&args.project, false)?;
            recompile::cli(
                &conn,
                binary,
                &recompile::CliOpts {
                    function: function.as_deref(),
                    server: server.as_deref(),
                    object: object.as_deref(),
                    source_out: source.as_deref(),
                    keep: objects.as_deref(),
                    external: external.as_deref().map(|d| (d, preamble.as_deref())),
                    as_json: *json,
                },
                &mut out,
            )?;
        }
        DbAction::Same {
            binary,
            function,
            other,
            other_binary,
            recompiled,
            rounds,
            width,
            solver,
            timeout,
            smt,
            json,
        } => {
            let conn = open(&args.project, false)?;
            let o = crate::decompile::same::Options {
                rounds: *rounds,
                width: *width,
                solver: solver.clone(),
                timeout: *timeout,
                smt_only: smt.is_some() && solver.is_none(),
                ..Default::default()
            };
            let ob = other_binary.as_deref().unwrap_or(binary);
            let other = other.clone().unwrap_or_else(|| "(recompiled)".into());
            let r = match recompiled {
                Some(dir) => same::compare_recompiled(&conn, binary, function, dir, &o)?,
                None => same::compare(&conn, (binary, function), (ob, &other), &o)?,
            };
            if let Some(p) = smt {
                std::fs::write(p, &r.smt).map_err(|e| format!("{}: {e}", p.display()))?;
                if r.verdict == "query" {
                    out.push_str(&format!("the query written to {} ({} paths and {})\n", p.display(), r.paths.0, r.paths.1));
                }
            }
            if *json {
                out.push_str(&serde_json::to_string_pretty(&same::json(&r)).unwrap_or_default());
                out.push('\n');
            } else {
                out.push_str(&same::text(&r, function, &other, *rounds));
            }
        }
        DbAction::Structs {
            binary,
            name,
            rename,
        } => {
            let conn = open(&args.project, false)?;
            let b = query::one(&conn, binary)?;
            if let Some(r) = rename {
                decls::rename_struct(&conn, b.id, &r[0], &r[1])?;
                out.push_str(&format!(
                    "{} is now {}\n",
                    r[0],
                    if r[1].trim().is_empty() {
                        "named as made up"
                    } else {
                        r[1].trim()
                    }
                ));
            } else {
                let v = decls::recovered_list(&conn, b.id)?;
                out.push_str(&decls::recovered_text(&v, name.as_deref()));
            }
        }
        DbAction::ExportDump { binary, output } => {
            let conn = open(&args.project, false)?;
            let b = query::one(&conn, binary)?;
            let mut text = String::new();
            external::export(&conn, b.id, &mut text)?;
            match output {
                Some(p) => std::fs::write(p, text).map_err(|e| format!("{}: {e}", p.display()))?,
                None => out.push_str(&text),
            }
        }
        DbAction::Declarations { file } => {
            let mut conn = open(&args.project, false)?;
            decls::cli_declarations(&mut conn, file.as_deref(), &mut out)?;
        }
        DbAction::Relink => {
            let mut conn = open(&args.project, false)?;
            let tx = conn.transaction().map_err(e)?;
            let stats = link::link(&tx).map_err(e)?;
            tx.commit().map_err(e)?;
            out.push_str(&stats.summary());
        }
        action => {
            let conn = open(&args.project, false)?;
            match action {
                DbAction::List => query::list(&conn, &mut out)?,
                DbAction::Info { binary } => query::info(&conn, binary, &mut out)?,
                DbAction::Deps { binary, flat } => query::deps(&conn, binary, *flat, &mut out)?,
                DbAction::Rdeps { library } => query::rdeps(&conn, library, &mut out)?,
                DbAction::Symbol { name } => query::symbol(&conn, name, &mut out)?,
                DbAction::Imports { binary, unresolved } => {
                    query::imports(&conn, binary, *unresolved, &mut out)?
                }
                DbAction::Exports { binary } => query::exports(&conn, binary, &mut out)?,
                DbAction::Facts { binary, generic } => diff::facts_cli(&conn, binary, *generic, &mut out)?,
                DbAction::Functions { binary, pattern } => {
                    query::functions(&conn, binary, pattern.as_deref(), &mut out)?
                }
                DbAction::Types {
                    binary,
                    pattern,
                    all,
                } => query::types(&conn, binary, pattern.as_deref(), *all, &mut out)?,
                DbAction::Type { binary, name, cpp } => {
                    query::type_detail(&conn, binary, name, *cpp, &mut out)?
                }
                DbAction::Capabilities { binary } => query::capabilities(&conn, binary, &mut out)?,
                DbAction::ImportCallers { name, binary } => {
                    let b = match binary {
                        Some(b) => Some(query::one(&conn, b)?.id),
                        None => None,
                    };
                    out.push_str(&callgraph::import_callers_text(&callgraph::import_callers(
                        &conn, name, b,
                    )?));
                }
                DbAction::Annotations { binary } => {
                    let b = match binary {
                        Some(b) => Some(query::one(&conn, b)?.id),
                        None => None,
                    };
                    out.push_str(&notes::annotations_text(&notes::annotations(&conn, b)?));
                }
                DbAction::ExportAnnotations { binary, output } => {
                    let b = match binary {
                        Some(b) => Some(query::one(&conn, b)?.id),
                        None => None,
                    };
                    let text = sync::export_annotations(&conn, b)?;
                    if let Some(p) = output {
                        std::fs::write(p, &text).map_err(|err| format!("{}: {err}", p.display()))?;
                        out.push_str(&format!("wrote {}\n", p.display()));
                    } else {
                        out.push_str(&text);
                    }
                }
                DbAction::ImportAnnotations { file } => {
                    let text = std::fs::read_to_string(file)
                        .map_err(|err| format!("{}: {err}", file.display()))?;
                    let stats = sync::import_annotations(&conn, &text)?;
                    out.push_str(&format!("{}\n", stats.summary()));
                }
                DbAction::Yara {
                    function,
                    max_bytes,
                } => {
                    let fid = funcs::resolve(&conn, function)?;
                    let v = yara::generate_for_function(&conn, fid, *max_bytes)?;
                    out.push_str(v["rule"].as_str().unwrap_or(""));
                }
                DbAction::Run {
                    binary,
                    function,
                    args,
                    spec,
                    buffer,
                    max_steps,
                    against,
                    step,
                    breaks,
                    dumps,
                    from_dump,
                    json,
                } => {
                    let b = query::one(&conn, binary)?.id;
                    let mut spec: serde_json::Value = match spec {
                        Some(s) => {
                            let text = match s.strip_prefix('@') {
                                Some(f) => {
                                    std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?
                                }
                                None => s.clone(),
                            };
                            serde_json::from_str(&text).map_err(|e| format!("--spec: {e}"))?
                        }
                        None if *from_dump && function.is_none() => serde_json::json!({ "calls": [] }),
                        None => {
                            let f = function.clone().ok_or("give FUNCTION (or --spec)")?;
                            let args: Vec<serde_json::Value> = args
                                .iter()
                                .map(|a| match a.strip_prefix('@') {
                                    Some(n) => serde_json::json!({ "buffer": n }),
                                    // (0x... a number, as hexadecimal.)
                                    None if a.len() > 2
                                        && a.starts_with("0x")
                                        && a[2..].chars().all(|c| c.is_ascii_hexdigit()) =>
                                    {
                                        serde_json::json!({ "pointer": a })
                                    }
                                    None => match serde_json::from_str::<serde_json::Value>(a) {
                                        Ok(serde_json::Value::String(s)) => {
                                            serde_json::json!({ "string": s })
                                        }
                                        Ok(v) => v,
                                        Err(_) => serde_json::json!({ "string": a }),
                                    },
                                })
                                .collect();
                            serde_json::json!({ "calls": [{ "function": f, "args": args }] })
                        }
                    };
                    for bdef in buffer {
                        let (n, size) = bdef.split_once('=').ok_or("--buffer NAME=SIZE")?;
                        let size: u64 = size
                            .trim()
                            .parse()
                            .map_err(|_| format!("--buffer {bdef}: SIZE"))?;
                        spec["buffers"][n.trim()] = serde_json::json!({ "size": size });
                    }
                    if let Some(m) = max_steps {
                        spec["max_steps"] = serde_json::json!(m);
                    }
                    if let Some(a) = against {
                        spec["against"] = serde_json::json!(a);
                    }
                    if let Some(n) = step {
                        spec["pause"]["after"] = serde_json::json!(n);
                    }
                    if !breaks.is_empty() {
                        spec["pause"]["at"] = serde_json::json!(breaks);
                    }
                    for d in dumps {
                        let entry = match d.rsplit_once('@') {
                            Some((f, a)) if a.trim_start_matches("0x").chars().all(|c| c.is_ascii_hexdigit()) => {
                                serde_json::json!({ "file": f, "address": a })
                            }
                            _ => serde_json::json!({ "file": d }),
                        };
                        match spec["dumps"].as_array_mut() {
                            Some(a) => a.push(entry),
                            None => spec["dumps"] = serde_json::json!([entry]),
                        }
                    }
                    if *from_dump {
                        spec["start"] = serde_json::json!("dump");
                    }
                    let v = run::run(&conn, Some(b), &spec)?;
                    if *json {
                        out.push_str(&serde_json::to_string_pretty(&v).unwrap_or_default());
                        out.push('\n');
                    } else {
                        out.push_str(&run::run_text(&v));
                    }
                }
                DbAction::CheckDecompiler {
                    binaries,
                    source_dirs,
                    worst,
                    json,
                    use_prototypes,
                    external,
                } => {
                    let list = query::select_many(&conn, binaries)?;
                    if *json || external.is_some() {
                        out.push_str(
                            &serde_json::to_string_pretty(&check::json_report(
                                &conn,
                                &list,
                                source_dirs,
                                !use_prototypes,
                                external.as_deref().map(|d| (d, None)),
                            ))
                            .unwrap_or_default(),
                        );
                        out.push('\n');
                    } else {
                        check::report(&conn, &list, source_dirs, *worst, !use_prototypes, &mut out)?
                    }
                }
                DbAction::Calls {
                    binary,
                    function,
                    depth,
                } => query::calls(&conn, binary, function, *depth, &mut out)?,
                DbAction::Unresolved { binary } => {
                    query::unresolved(&conn, binary.as_deref(), &mut out)?
                }
                DbAction::Strings { pattern, binary } => {
                    query::strings(&conn, pattern, binary.as_deref(), &mut out)?
                }
                DbAction::Data { binary, at, rows } => {
                    let b = query::one(&conn, binary)?;
                    let at = at.clone().unwrap_or_default();
                    let is_addr = !at.is_empty()
                        && u64::from_str_radix(at.trim_start_matches("0x"), 16).is_ok()
                        && !at.starts_with('.');
                    let (a, sec) = if is_addr {
                        (at.as_str(), "")
                    } else {
                        ("", at.as_str())
                    };
                    let v = data::data(&conn, b.id, a, sec, *rows).map_err(|(_, m)| m)?;
                    out.push_str(&data::as_text(&v));
                }
                DbAction::At { binary, address } => {
                    let b = query::one(&conn, binary)?;
                    let v = goto::goto(&conn, b.id, address).map_err(|(_, m)| m)?;
                    out.push_str(&data::at_text(&v));
                }
                _ => unreachable!(),
            }
        }
    }
    Ok(out)
}

/// The header preset for a project: its first binary's compiler and target.
pub(crate) fn default_preset(conn: &Connection) -> Result<String, String> {
    let row: Option<(String, String, i64)> = conn
        .query_row(
            "SELECT format, arch, bits FROM binaries WHERE explicit = 1 ORDER BY id LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(e)?;
    Ok(match row {
        Some((f, a, b)) => crate::cheaders::preset_for(&f, &a, b as u32).to_string(),
        None => "gcc-x86_64-linux".to_string(),
    })
}

pub fn e(err: rusqlite::Error) -> String {
    format!("database error: {err}")
}

/// Add a column unless the table has it (tables created by this version's
/// schema already do).
fn add_column(conn: &Connection, table: &str, column: &str, decl: &str) -> Result<(), String> {
    let has: bool = conn
        .query_row(
            &format!("SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name = ?1"),
            params![column],
            |r| r.get::<_, i64>(0),
        )
        .map_err(e)?
        > 0;
    if !has {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))
            .map_err(e)?;
    }
    Ok(())
}

/// Bring a project made by an earlier version up to date.
fn migrate(conn: &Connection, from: &str) -> Result<(), String> {
    let mut v: u32 = from
        .parse()
        .map_err(|_| format!("unsupported project schema version {from}"))?;
    // Any earlier version; not a later one (made by a newer Kire).
    let latest: u32 = SCHEMA_VERSION.parse().unwrap_or(0);
    if v == 0 || v >= latest {
        return Err(format!("unsupported project schema version {from}"));
    }
    if v == 1 {
        // Version 2: functions and calls (new tables, created by the
        // schema), and the marker for binaries whose functions are stored.
        add_column(
            conn,
            "binaries",
            "functions_scanned",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        v = 2;
    }
    if v == 2 {
        // Version 3: separate debug files, and source positions.
        add_column(conn, "binaries", "debug_file", "TEXT")?;
        add_column(conn, "binaries", "debug_kind", "TEXT")?;
        add_column(conn, "binaries", "debug_note", "TEXT")?;
        add_column(conn, "functions", "source_file", "TEXT")?;
        add_column(conn, "functions", "source_line", "INTEGER")?;
        v = 3;
    }
    if v == 3 {
        // Version 4: types (new tables, created by the schema).
        add_column(
            conn,
            "binaries",
            "types_scanned",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
    }
    // Version 5: names, comments and bookmarks (new tables, created by the
    // schema).
    // Version 6: language metadata, code signatures and behaviour tags
    // (filled in when binaries are added again, and when linking).
    add_column(conn, "binaries", "lang", "TEXT")?;
    add_column(conn, "functions", "sig", "INTEGER")?;
    add_column(conn, "functions", "matched_name", "TEXT")?;
    add_column(conn, "functions", "matched_from", "INTEGER")?;
    // Version 7: the whole-program analysis of each function (`db
    // analyze`, or when binaries are added again).
    add_column(conn, "functions", "analysis", "TEXT")?;
    // Version 8: prototypes, variables and declarations people give the
    // decompiler (new tables, created by the schema).
    // Version 9: addresses of functions taken (new table, created by the
    // schema), and functions only reached through pointers: found when
    // binaries are added again, which looks for their functions again.
    if v <= 8 {
        conn.execute("UPDATE binaries SET functions_scanned = 0", [])
            .map_err(e)?;
    }
    // Version 10: how binaries were built (new table, created by the
    // schema; filled in when they are added again, or when first shown).
    // Version 11: C++ special names demangled as c++filt does (`vtable for
    // X`, `VTT for X`, thunks), not `{vtable(X)}`.
    if v <= 10 {
        for table in ["symbols", "functions"] {
            let rows: Vec<(i64, String)> = {
                let mut st = conn
                    .prepare(&format!(
                        "SELECT id, name FROM {table} WHERE name LIKE '_ZT%' OR name LIKE '__ZT%'"
                    ))
                    .map_err(e)?;
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map_err(e)?
                    .collect::<Result<_, _>>()
                    .map_err(e)?
            };
            let mut up = conn
                .prepare(&format!("UPDATE {table} SET demangled = ?2 WHERE id = ?1"))
                .map_err(e)?;
            for (id, name) in rows {
                up.execute(params![id, extract::demangled(&name)])
                    .map_err(e)?;
            }
        }
    }
    // Version 12: structs recovered from the whole program, and names
    // given them (new tables, created by the schema; filled in by `db
    // analyze`); directories of header files (new tables).
    // Version 13: global variables from debug information (new table,
    // created by the schema; filled in when binaries are added again).
    // Version 14: binaries kept in the project, kept disassembly and
    // decompiled code, and the generation that tells when that is out of
    // date (new tables and triggers, created by the schema).
    // Version 15: a record of each analysis run (`analysis_runs`, a new
    // table created by the schema).
    // Version 16: names given to a library's imports (`user_import_names`,
    // a new table and triggers created by the schema).
    // Version 17: pieces of functions laid out in pieces
    // (`functions.piece_of`; filled in when the analysis runs again).
    add_column(conn, "functions", "piece_of", "INTEGER")?;
    // Version 18: coverage (`coverage`, `coverage_sets`: new tables
    // created by the schema).
    // Version 19: resolved virtual and indirect field calls (`vcalls`:
    // new table created by the schema, filled in when binaries are added
    // or analysis runs).
    // Version 20: explicitly recorded debugger runtime facts (`debugger_facts`:
    // new table created by the schema).
    // Version 21: multi-ABI VM-to-native link tables (`dep_targets`, `import_targets`:
    // new tables created by the schema, populated by `link`).
    conn.execute(
        "UPDATE meta SET value = ?1 WHERE key = 'schema_version'",
        params![SCHEMA_VERSION],
    )
    .map_err(e)?;
    Ok(())
}

pub(crate) fn open(path: &Path, create: bool) -> Result<Connection, String> {
    let mut conn = open_quick(path, create)?;
    analysis::refresh_old_analysis(&mut conn)
        .map_err(|err| format!("{}: {err}", path.display()))?;
    Ok(conn)
}

/// Tune a SQLite connection for large projects: memory-map up to 1 GiB so
/// the OS page cache keeps hot B-tree pages in RAM across requests, and
/// raise the per-connection page cache from SQLite's 2 MiB default to 64 MiB.
pub(crate) fn tune_connection(conn: &Connection) {
    let _ = conn.execute_batch(
        "PRAGMA mmap_size = 1073741824;
         PRAGMA cache_size = -65536;
         PRAGMA temp_store = MEMORY;",
    );
}

/// `open` without analysing the project again when an older Kire
/// analysed it (the MCP server and the viewer: they answer at once and
/// do that in the background, `analysis::refresh_in_background`).
pub(crate) fn open_quick(path: &Path, create: bool) -> Result<Connection, String> {
    crate::util::add_binary_root(path);
    if !create && !path.exists() {
        return Err(format!(
            "{}: no such project (create it with `db {} add FILE...`)",
            path.display(),
            path.display()
        ));
    }
    let conn = Connection::open(path).map_err(|err| format!("{}: {err}", path.display()))?;
    // Wait for readers (e.g. a running `serve`) instead of failing at once.
    conn.busy_timeout(std::time::Duration::from_secs(30))
        .map_err(e)?;
    tune_connection(&conn);
    conn.execute_batch(include_str!("schema.sql")).map_err(e)?;
    let version: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(e)?;
    match version {
        None => {
            conn.execute(
                "INSERT INTO meta(key, value) VALUES ('schema_version', ?1), ('created_by', ?2), ('created_at', ?3), ('analysis_version', ?4)",
                params![SCHEMA_VERSION, format!("kire {}", env!("KIRE_VERSION")), now(), analysis::ANALYSIS_VERSION],
            )
            .map_err(e)?;
        }
        Some(v) if v != SCHEMA_VERSION => {
            migrate(&conn, &v).map_err(|err| format!("{}: {err}", path.display()))?;
        }
        Some(_) => {}
    }
    // Indexes on columns that earlier versions didn't have.
    conn.execute_batch("CREATE INDEX IF NOT EXISTS functions_sig ON functions(sig)")
        .map_err(e)?;
    Ok(conn)
}

fn open_read_only(path: &Path) -> Result<Connection, String> {
    crate::util::add_binary_root(path);
    if !path.exists() {
        return Err(format!("{}: no such project", path.display()));
    }
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|err| format!("{}: {err}", path.display()))?;
    tune_connection(&conn);
    Ok(conn)
}

fn now() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// SQLite integers are signed; addresses are stored as their bit pattern.
pub fn to_i64(v: u64) -> i64 {
    v as i64
}

/// One file (or archive member, or Mach-O universal slice) to analyse.
struct Input<'d> {
    path: String,
    name: String,
    data: &'d [u8],
}

/// Split a file into the objects it contains.
fn inputs<'d>(path: &Path, data: &'d [u8], want_arch: Option<(&str, &str)>) -> Vec<Input<'d>> {
    let path_s = path.to_string_lossy().into_owned();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path_s.clone());
    if crate::jvm::is_class_file(data)
        || crate::lua::is_luac_file(data)
        || crate::wasm::is_wasm_file(data)
        || crate::pyc::is_pyc_file(data)
        || crate::dex::is_dex_file(data)
    {
        return vec![Input {
            path: path_s,
            name,
            data,
        }];
    }
    match object::FileKind::parse(data) {
        Ok(object::FileKind::Archive) => {
            let mut v = Vec::new();
            if let Ok(ar) = object::read::archive::ArchiveFile::parse(data) {
                for m in ar.members().flatten() {
                    let mname = String::from_utf8_lossy(m.name()).into_owned();
                    if let Ok(mdata) = m.data(data) {
                        v.push(Input {
                            path: format!("{path_s}({mname})"),
                            name: format!("{name}({mname})"),
                            data: mdata,
                        });
                    }
                }
            }
            v
        }
        Ok(object::FileKind::MachOFat32) | Ok(object::FileKind::MachOFat64) => {
            let mut v = Vec::new();
            let arches: Vec<(String, &'d [u8])> = fat_slices(data);
            for (arch, slice) in arches {
                if let Some((fmt, a)) = want_arch {
                    // For a dependency, take only the slice matching the dependent.
                    if let Ok(obj) = Obj::parse(&name, slice)
                        && (obj.format_name != fmt || obj.arch_name != a)
                    {
                        continue;
                    }
                    v.push(Input {
                        path: format!("{path_s}[{arch}]"),
                        name: format!("{name}[{arch}]"),
                        data: slice,
                    });
                    break;
                }
                v.push(Input {
                    path: format!("{path_s}[{arch}]"),
                    name: format!("{name}[{arch}]"),
                    data: slice,
                });
            }
            v
        }
        _ => vec![Input {
            path: path_s,
            name,
            data,
        }],
    }
}

fn fat_slices(data: &[u8]) -> Vec<(String, &[u8])> {
    use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
    let mut v = Vec::new();
    if let Ok(f) = MachOFatFile32::parse(data) {
        for a in f.arches() {
            if let Ok(d) = a.data(data) {
                v.push((format!("{:?}", a.architecture()).to_lowercase(), d));
            }
        }
    } else if let Ok(f) = MachOFatFile64::parse(data) {
        for a in f.arches() {
            if let Ok(d) = a.data(data) {
                v.push((format!("{:?}", a.architecture()).to_lowercase(), d));
            }
        }
    }
    v
}

/// Whether the file at `p` is a binary of the given format and architecture.
fn compatible(p: &Path, format: &str, arch: &str) -> bool {
    let Ok(data) = std::fs::read(p) else {
        return false;
    };
    inputs(p, &data, Some((format, arch)))
        .iter()
        .any(|i| match Obj::parse(&i.name, i.data) {
            Ok(o) => o.format_name == format && o.arch_name == arch,
            Err(_) => false,
        })
}

enum Stored {
    /// An identical file is already in the project under another path
    /// (typically a symlink, e.g. /lib64/ld-linux-x86-64.so.2).
    Duplicate(String),
    New,
    Updated,
    /// The file is unchanged; with Some(n), its n functions were added now
    /// (the project was made before functions were stored).
    Unchanged(Option<usize>),
}

/// Insert or update a binary's rows. Keeps the row id when a file at the
/// same path is re-analysed, so links to it survive.
fn store(
    tx: &Transaction,
    f: &Facts,
    explicit: bool,
    lookups: &[(Lookup, Option<String>)],
    again: bool,
) -> Result<Stored, String> {
    let existing: Option<(i64, String, i64, i64)> = tx
        .query_row(
            "SELECT id, sha256, explicit, functions_scanned FROM binaries WHERE path = ?1",
            params![f.path],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(e)?;
    if existing.is_none() && !explicit {
        let same: Option<String> = tx
            .query_row(
                "SELECT path FROM binaries WHERE sha256 = ?1 AND format = ?2 AND arch = ?3 LIMIT 1",
                params![f.sha256, f.format, f.arch],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)?;
        if let Some(p) = same {
            return Ok(Stored::Duplicate(p));
        }
    }
    let id = match existing {
        Some((id, sha, was_explicit, scanned)) if sha == f.sha256 && !again => {
            if explicit && was_explicit == 0 {
                tx.execute(
                    "UPDATE binaries SET explicit = 1 WHERE id = ?1",
                    params![id],
                )
                .map_err(e)?;
            }
            // The file is the same, but this search for its dependencies may
            // have found more (e.g. with new -L directories). Keep what an
            // earlier search found.
            let dep_ids: Vec<i64> = {
                let mut st = tx
                    .prepare("SELECT id FROM dependencies WHERE binary_id = ?1 ORDER BY id")
                    .map_err(e)?;
                st.query_map(params![id], |r| r.get(0))
                    .map_err(e)?
                    .collect::<Result<_, _>>()
                    .map_err(e)?
            };
            for (dep_id, (lookup, _)) in dep_ids.iter().zip(lookups) {
                if let Lookup::Found(p) = lookup {
                    tx.execute(
                        "UPDATE dependencies SET lookup = 'found', resolved_path = ?2 WHERE id = ?1",
                        params![dep_id, p.to_string_lossy()],
                    )
                    .map_err(e)?;
                }
            }
            if let Some(fx) = &f.functions {
                // Functions are looked for again when the project has none
                // yet, or when a debug file turned up.
                let _ = scanned;
                replace_functions(tx, id, f)?;
                return Ok(Stored::Unchanged(Some(fx.list.len())));
            }
            // Keep a debug file found earlier (e.g. with other -L or
            // --debug-dir options) when this search didn't find one.
            let had: Option<String> = tx
                .query_row(
                    "SELECT debug_file FROM binaries WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .map_err(e)?;
            if f.debug.found.is_some() || had.is_none() {
                store_debug(tx, id, f)?;
            }
            return Ok(Stored::Unchanged(None));
        }
        Some((id, _, was_explicit, _)) => {
            for table in [
                "types",
                "calls",
                "functions",
                "sections",
                "dependencies",
                "symbols",
                "imports",
                "strings",
            ] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE binary_id = ?1"),
                    params![id],
                )
                .map_err(e)?;
            }
            tx.execute(
                "UPDATE binaries SET name=?2, sha256=?3, size=?4, format=?5, arch=?6, kind=?7, bits=?8, endian=?9,
                 entry=?10, image_base=?11, soname=?12, interpreter=?13, rpath=?14, runpath=?15, build_id=?16,
                 pdb_path=?17, explicit=?18, added_at=?19, functions_scanned=0, types_scanned=0 WHERE id=?1",
                params![
                    id,
                    f.name,
                    f.sha256,
                    f.size as i64,
                    f.format,
                    f.arch,
                    f.kind,
                    f.bits,
                    f.endian,
                    to_i64(f.entry),
                    f.image_base.map(to_i64),
                    f.soname,
                    f.interpreter,
                    (!f.rpath.is_empty()).then(|| f.rpath.join(":")),
                    (!f.runpath.is_empty()).then(|| f.runpath.join(":")),
                    f.build_id,
                    f.pdb_path,
                    (explicit || was_explicit != 0) as i64,
                    now()
                ],
            )
            .map_err(e)?;
            id
        }
        None => {
            tx.execute(
                "INSERT INTO binaries(name, path, sha256, size, format, arch, kind, bits, endian, entry, image_base,
                 soname, interpreter, rpath, runpath, build_id, pdb_path, explicit, added_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
                params![
                    f.name,
                    f.path,
                    f.sha256,
                    f.size as i64,
                    f.format,
                    f.arch,
                    f.kind,
                    f.bits,
                    f.endian,
                    to_i64(f.entry),
                    f.image_base.map(to_i64),
                    f.soname,
                    f.interpreter,
                    (!f.rpath.is_empty()).then(|| f.rpath.join(":")),
                    (!f.runpath.is_empty()).then(|| f.runpath.join(":")),
                    f.build_id,
                    f.pdb_path,
                    explicit as i64,
                    now()
                ],
            )
            .map_err(e)?;
            tx.last_insert_rowid()
        }
    };
    let new = existing.is_none();

    let mut st = tx
        .prepare_cached("INSERT INTO sections(binary_id, idx, name, vma, size, file_offset, flags) VALUES (?1,?2,?3,?4,?5,?6,?7)")
        .map_err(e)?;
    for s in &f.sections {
        st.execute(params![
            id,
            s.idx as i64,
            s.name,
            to_i64(s.vma),
            to_i64(s.size),
            to_i64(s.file_offset),
            s.flags
        ])
        .map_err(e)?;
    }
    insert_deps(tx, id, f, lookups)?;
    let mut st = tx
        .prepare_cached(
            "INSERT INTO symbols(binary_id, name, demangled, version, address, size, kind, binding, section, exported, ordinal, forwarder)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        )
        .map_err(e)?;
    for s in &f.symbols {
        st.execute(params![
            id,
            s.name,
            extract::demangled(&s.name),
            s.version,
            to_i64(s.address),
            to_i64(s.size),
            s.kind,
            s.binding,
            s.section,
            s.exported as i64,
            s.ordinal,
            s.forwarder
        ])
        .map_err(e)?;
    }
    let mut st = tx
        .prepare_cached("INSERT INTO imports(binary_id, library, name, ordinal, version, weak, delay) VALUES (?1,?2,?3,?4,?5,?6,?7)")
        .map_err(e)?;
    for i in &f.imports {
        st.execute(params![
            id,
            i.library,
            i.name,
            i.ordinal,
            i.version,
            i.weak as i64,
            i.delay as i64
        ])
        .map_err(e)?;
    }
    insert_strings(tx, id, f.strings.iter())?;
    if f.functions.is_some() {
        store_functions(tx, id, f)?;
    }
    store_debug(tx, id, f)?;
    store_lang(tx, id, f)?;
    store_build(tx, id, &f.build)?;
    Ok(if new { Stored::New } else { Stored::Updated })
}

fn insert_strings<'s>(
    tx: &Transaction,
    id: i64,
    strings: impl Iterator<Item = &'s extract::StringRow>,
) -> Result<(), String> {
    let mut st = tx
        .prepare_cached(
            "INSERT INTO strings(binary_id, address, file_offset, encoding, origin, section, text, xrefs) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        )
        .map_err(e)?;
    for s in strings {
        st.execute(params![
            id,
            s.address.map(to_i64),
            s.file_offset.map(to_i64),
            s.encoding,
            s.origin,
            s.section,
            s.text,
            s.xrefs
        ])
        .map_err(e)?;
    }
    Ok(())
}

/// How the binary was built.
pub(crate) fn store_build(
    tx: &Connection,
    id: i64,
    facts: &[crate::build::Fact],
) -> Result<(), String> {
    tx.execute("DELETE FROM build_facts WHERE binary_id = ?1", params![id])
        .map_err(e)?;
    let mut st = tx
        .prepare_cached(
            "INSERT INTO build_facts(binary_id, idx, what, value, certain, source) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .map_err(e)?;
    for (i, b) in facts.iter().enumerate() {
        st.execute(params![id, i as i64, b.what, b.value, b.certain, b.source])
            .map_err(e)?;
    }
    Ok(())
}

/// How a binary was built, as stored; for one added before this was kept,
/// worked out now from the file (and stored, when the project can be
/// written).
pub(crate) fn build_facts(conn: &Connection, id: i64) -> Result<Vec<serde_json::Value>, String> {
    let read = |conn: &Connection| -> Result<Vec<serde_json::Value>, String> {
        let mut st = conn
            .prepare("SELECT what, value, certain, source FROM build_facts WHERE binary_id = ?1 ORDER BY idx")
            .map_err(e)?;
        let rows = st
            .query_map([id], |r| {
                Ok(serde_json::json!({
                    "what": r.get::<_, String>(0)?,
                    "value": r.get::<_, String>(1)?,
                    "certain": r.get::<_, bool>(2)?,
                    "source": r.get::<_, String>(3)?,
                }))
            })
            .map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    };
    let have = read(conn)?;
    if !have.is_empty() {
        return Ok(have);
    }
    let (path, sha, debug): (String, String, Option<String>) = conn
        .query_row(
            "SELECT path, sha256, debug_file FROM binaries WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(e)?;
    let funcs: Vec<u64> = {
        let mut st = conn
            .prepare("SELECT address FROM functions WHERE binary_id = ?1 AND import_name IS NULL")
            .map_err(e)?;
        let rows = st.query_map([id], |r| r.get::<_, i64>(0)).map_err(e)?;
        rows.filter_map(Result::ok).map(|a| a as u64).collect()
    };
    let facts = funcs::with_binary(&path, &sha, |obj, _, _| {
        let dbg = debug
            .as_deref()
            .map(|p| (Path::new(p), p.to_ascii_lowercase().ends_with(".pdb")));
        Ok(crate::build::detect(obj, dbg, &funcs))
    })
    .unwrap_or_default();
    let _ = store_build(conn, id, &facts);
    Ok(facts
        .iter()
        .map(|b| {
            serde_json::json!({ "what": b.what, "value": b.value, "certain": b.certain, "source": b.source })
        })
        .collect())
}

/// Languages and the libraries it was built with.
fn store_lang(tx: &Transaction, id: i64, f: &Facts) -> Result<(), String> {
    let l = &f.lang;
    let json = (!l.is_empty())
        .then(|| serde_json::json!({ "languages": l.languages, "facts": l.facts }).to_string());
    tx.execute(
        "UPDATE binaries SET lang = ?2 WHERE id = ?1",
        params![id, json],
    )
    .map_err(e)?;
    tx.execute("DELETE FROM built_with WHERE binary_id = ?1", params![id])
        .map_err(e)?;
    let mut st = tx
        .prepare_cached("INSERT INTO built_with(binary_id, name, version) VALUES (?1, ?2, ?3)")
        .map_err(e)?;
    for (n, v) in &l.deps {
        st.execute(params![id, n, v]).map_err(e)?;
    }
    Ok(())
}

/// Insert a binary's functions and calls, and mark them as stored.
/// Record the debug file used (or what was looked for).
fn store_debug(tx: &Transaction, id: i64, f: &Facts) -> Result<(), String> {
    let d = &f.debug;
    let (file, kind) = match &d.found {
        Some((p, _, k)) => (Some(p.to_string_lossy().into_owned()), Some(k.name())),
        None => (None, None),
    };
    let note = d.wanted.is_some().then(|| d.describe());
    tx.execute(
        "UPDATE binaries SET debug_file = ?2, debug_kind = ?3, debug_note = ?4 WHERE id = ?1",
        params![id, file, kind, note],
    )
    .map_err(e)?;
    Ok(())
}

/// A binary's functions (with their calls, references, types and debug
/// facts) replaced by those `f` found: when they are looked for again (a
/// debug file turned up, or the user said where code and data are).
pub(crate) fn replace_functions(tx: &Transaction, id: i64, f: &Facts) -> Result<(), String> {
    tx.execute("DELETE FROM types WHERE binary_id = ?1", params![id])
        .map_err(e)?;
    tx.execute(
        "DELETE FROM debug_globals WHERE binary_id = ?1",
        params![id],
    )
    .map_err(e)?;
    tx.execute("DELETE FROM calls WHERE binary_id = ?1", params![id])
        .map_err(e)?;
    tx.execute("DELETE FROM refs WHERE binary_id = ?1", params![id])
        .map_err(e)?;
    tx.execute(
        "DELETE FROM function_consts WHERE function_id IN (SELECT id FROM functions WHERE binary_id = ?1)",
        params![id],
    )
    .map_err(e)?;
    tx.execute("DELETE FROM functions WHERE binary_id = ?1", params![id])
        .map_err(e)?;
    store_functions(tx, id, f)?;
    store_debug(tx, id, f)?;
    store_lang(tx, id, f)?;
    // The strings the code builds are found with the functions.
    if !f.strings.is_empty() {
        tx.execute(
            "DELETE FROM strings WHERE binary_id = ?1 AND origin = 'built by code'",
            params![id],
        )
        .map_err(e)?;
        insert_strings(
            tx,
            id,
            f.strings.iter().filter(|s| s.origin == "built by code"),
        )?;
    }
    Ok(())
}

fn store_functions(tx: &Transaction, id: i64, f: &Facts) -> Result<(), String> {
    let Some(fx) = &f.functions else {
        return Ok(());
    };
    let lines = &f.function_lines;
    let analysis = &f.analysis;
    let protos = &f.protos;
    // Data the debug file names that the binary's own symbols don't (a
    // PE's PDB: globals, vtables, vbtables): `debug` symbols, replaced
    // each time the functions are.
    tx.execute(
        "DELETE FROM symbols WHERE binary_id = ?1 AND binding = 'debug'",
        params![id],
    )
    .map_err(e)?;
    if !fx.data.is_empty() {
        let have: std::collections::HashSet<i64> = {
            let mut st = tx
                .prepare("SELECT address FROM symbols WHERE binary_id = ?1 AND address IS NOT NULL")
                .map_err(e)?;
            st.query_map(params![id], |r| r.get(0))
                .map_err(e)?
                .flatten()
                .collect()
        };
        let mut st = tx
            .prepare_cached(
                "INSERT INTO symbols(binary_id, name, demangled, version, address, size, kind, binding, section, exported, ordinal, forwarder)
                 VALUES (?1,?2,NULL,NULL,?3,?4,'object','debug',?5,0,NULL,NULL)",
            )
            .map_err(e)?;
        for (address, size, name) in &fx.data {
            if have.contains(&to_i64(*address)) {
                continue;
            }
            let section = f
                .sections
                .iter()
                .find(|s| s.vma <= *address && *address < s.vma + s.size)
                .map(|s| s.name.clone());
            st.execute(params![id, name, to_i64(*address), to_i64(*size), section])
                .map_err(e)?;
        }
    }
    let (calls_out, calls_in) = fx.call_counts();
    let mut ids = Vec::with_capacity(fx.list.len());
    let mut st = tx
        .prepare_cached(
            "INSERT INTO functions(binary_id, address, size, size_known, name, demangled, section, sources,
             exported, import_library, import_name, calls, callers, source_file, source_line, sig, analysis)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
        )
        .map_err(e)?;
    for (i, f) in fx.list.iter().enumerate() {
        st.execute(params![
            id,
            to_i64(f.address),
            to_i64(f.size),
            // 1: from the file, 2: measured by following the code, 0: estimated.
            if f.size_known {
                1i64
            } else if f.size_measured {
                2
            } else {
                0
            },
            f.name,
            f.name.as_deref().and_then(extract::demangled),
            f.section_name,
            crate::functions::source_names(f.sources),
            f.exported as i64,
            f.import.as_ref().and_then(|i| i.library.clone()),
            f.import.as_ref().map(|i| i.name.clone()),
            calls_out[i] as i64,
            calls_in[i] as i64,
            lines.get(i).and_then(|l| l.as_ref().map(|l| l.0.clone())),
            lines.get(i).and_then(|l| l.as_ref().map(|l| l.1)),
            f.sig.map(|s| s as i64),
            crate::decompile::analysis_json(
                analysis.summaries.get(&f.address),
                protos.get(&f.address),
                analysis.facts.get(&f.address),
            ),
        ])
        .map_err(e)?;
        ids.push(tx.last_insert_rowid());
    }
    // The structs recovered from the whole program.
    // (A binary's functions stored anew: none has kept code yet.)
    if !analysis.summaries.is_empty() {
        kept::targeted(tx, |tx| {
            tx.execute(
                "INSERT OR REPLACE INTO recovered_structs(binary_id, data) VALUES (?1, ?2)",
                params![id, analysis.structs.to_json().to_string()],
            )
            .map(|_| ())
            .map_err(e)
        })?;
    }
    // A record of the analysis run (a binary analysed before: added again).
    if let Some(seconds) = f.analysis_seconds {
        let before: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM analysis_runs WHERE binary_id = ?1)",
                [id],
                |r| r.get(0),
            )
            .unwrap_or(false);
        analysis::record_run(
            tx,
            id,
            &analysis::Run {
                why: if before { "added again" } else { "added" },
                full_because: None,
                functions: analysis.summaries.len(),
                changed: None,
                structs: analysis.structs.anchors.len(),
                seconds,
            },
        )?;
    }
    let mut st = tx
        .prepare_cached(
            "INSERT INTO calls(binary_id, caller_id, site, target, callee_id, import_library, import_name, tail)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        )
        .map_err(e)?;
    for c in &fx.calls {
        st.execute(params![
            id,
            ids[c.caller],
            to_i64(c.site),
            c.target.map(to_i64),
            c.callee.map(|x| ids[x]),
            c.import.as_ref().and_then(|i| i.library.clone()),
            c.import.as_ref().map(|i| i.name.clone()),
            c.tail as i64,
        ])
        .map_err(e)?;
    }
    let mut st = tx
        .prepare_cached(
            "INSERT INTO function_consts(function_id, algo, kind, what, address) VALUES (?1,?2,?3,?4,?5)",
        )
        .map_err(e)?;
    for h in &f.consts {
        st.execute(params![
            ids[h.func],
            &h.algo.id,
            &h.algo.kind,
            &h.what,
            to_i64(h.address)
        ])
        .map_err(e)?;
    }
    let mut st = tx
        .prepare_cached(
            "INSERT INTO refs(binary_id, function_id, from_id, site) VALUES (?1,?2,?3,?4)",
        )
        .map_err(e)?;
    for r in &fx.refs {
        st.execute(params![
            id,
            ids[r.to],
            r.from.map(|x| ids[x]),
            to_i64(r.site)
        ])
        .map_err(e)?;
    }
    // The pieces of functions laid out in pieces, and their calls.
    analysis::store_pieces(tx, id, &analysis.outside)?;
    // Indirect calls resolved through C++ vtables and struct callback fields.
    analysis::store_vcalls(tx, id, &analysis.structs.resolved_calls)?;
    tx.execute(
        "UPDATE binaries SET functions_scanned = 1 WHERE id = ?1",
        params![id],
    )
    .map_err(e)?;
    if let Some(types) = &f.types {
        let by_addr: std::collections::HashMap<u64, i64> = fx
            .list
            .iter()
            .zip(&ids)
            .map(|(func, &fid)| (func.address, fid))
            .collect();
        store_types(tx, id, types, &by_addr)?;
        let mut st = tx
            .prepare_cached(
                "INSERT INTO debug_globals(binary_id, address, name, type, size) VALUES (?1,?2,?3,?4,?5)",
            )
            .map_err(e)?;
        for g in &types.globals {
            st.execute(params![
                id,
                to_i64(g.address),
                g.name,
                g.type_name,
                g.size.map(to_i64)
            ])
            .map_err(e)?;
        }
    }
    Ok(())
}

/// Insert a binary's types, their members and vtables (with the function
/// in each slot), and mark them as stored.
fn store_types(
    tx: &Transaction,
    id: i64,
    types: &crate::types::Types,
    functions: &std::collections::HashMap<u64, i64>,
) -> Result<(), String> {
    let mut st_t = tx
        .prepare_cached(
            "INSERT INTO types(binary_id, kind, name, size, source_file, source_line, sources, underlying,
             header, system, members, vtables) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        )
        .map_err(e)?;
    let mut st_m = tx
        .prepare_cached(
            "INSERT INTO type_members(type_id, idx, kind, name, type, offset, size, bit_offset, bit_size,
             value, flags, slot) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        )
        .map_err(e)?;
    let mut st_v = tx
        .prepare_cached(
            "INSERT INTO vtables(type_id, address, object_offset, slots) VALUES (?1,?2,?3,?4)",
        )
        .map_err(e)?;
    let mut st_s = tx
        .prepare_cached(
            "INSERT INTO vtable_slots(vtable_id, slot, address, function_id) VALUES (?1,?2,?3,?4)",
        )
        .map_err(e)?;
    let mut st_u = tx
        .prepare_cached("INSERT INTO type_units(type_id, unit) VALUES (?1,?2)")
        .map_err(e)?;
    // Names with two definitions, and the types that name one: two of a
    // kind, or two kinds of no common file (ash's `union node`, awk's
    // `typedef struct node_s node`; not `typedef struct a {..} a`).
    let several: std::collections::HashSet<&str> = {
        let sort = |t: &crate::types::TypeDef| {
            use crate::types::Kind::{Class, Struct};
            if matches!(t.kind, Class | Struct) { "struct" } else { t.kind.name() }
        };
        let mut by_name: std::collections::HashMap<&str, Vec<&crate::types::TypeDef>> = Default::default();
        for t in types.list.iter().filter(|t| !t.units.is_empty()) {
            by_name.entry(t.name.as_str()).or_default().push(t);
        }
        by_name.retain(|_, v| {
            v.iter().enumerate().any(|(i, a)| {
                v[..i]
                    .iter()
                    .any(|b| sort(a) == sort(b) || !a.units.iter().any(|u| b.units.contains(u)))
            })
        });
        by_name.into_keys().collect()
    };
    let names = |text: &str| {
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
            .any(|w| several.contains(w))
    };
    for t in &types.list {
        st_t.execute(params![
            id,
            t.kind.name(),
            t.name,
            t.size.map(to_i64),
            t.file,
            t.line,
            crate::types::source_names(t.sources),
            t.underlying,
            crate::types::header(t),
            crate::types::is_system_name(&t.name) as i64,
            t.members.len() as i64,
            t.vtables.len() as i64,
        ])
        .map_err(e)?;
        let tid = tx.last_insert_rowid();
        if !several.is_empty()
            && (several.contains(t.name.as_str())
                || t.underlying.as_deref().is_some_and(names)
                || t.members.iter().any(|m| m.kind == crate::types::MemberKind::Field && names(&m.type_name)))
        {
            let mut units: Vec<&str> = t.units.iter().map(|u| &**u).collect();
            units.sort_unstable();
            units.dedup();
            for u in units {
                st_u.execute(params![tid, u]).map_err(e)?;
            }
        }
        for (i, m) in t.members.iter().enumerate() {
            st_m.execute(params![
                tid,
                i as i64,
                m.kind.name(),
                m.name,
                m.type_name,
                m.offset.map(to_i64),
                m.size.map(to_i64),
                m.bits.map(|b| b.0),
                m.bits.map(|b| b.1),
                m.value,
                m.flags.join(","),
                m.slot,
            ])
            .map_err(e)?;
        }
        for vt in &t.vtables {
            st_v.execute(params![
                tid,
                to_i64(vt.address),
                vt.object_offset,
                vt.slots.len() as i64
            ])
            .map_err(e)?;
            let vid = tx.last_insert_rowid();
            for (i, &a) in vt.slots.iter().enumerate() {
                st_s.execute(params![vid, i as i64, to_i64(a), functions.get(&a)])
                    .map_err(e)?;
            }
        }
    }
    tx.execute(
        "UPDATE binaries SET types_scanned = 1 WHERE id = ?1",
        params![id],
    )
    .map_err(e)?;
    Ok(())
}

fn insert_deps(
    tx: &Transaction,
    id: i64,
    f: &Facts,
    lookups: &[(Lookup, Option<String>)],
) -> Result<(), String> {
    let mut st = tx
        .prepare_cached("INSERT INTO dependencies(binary_id, library, kind, lookup, resolved_path) VALUES (?1,?2,?3,?4,?5)")
        .map_err(e)?;
    for (d, (lookup, _)) in f.deps.iter().zip(lookups) {
        let (status, path) = match lookup {
            Lookup::Found(p) => ("found", Some(p.to_string_lossy().into_owned())),
            Lookup::ApiSet => ("api-set", None),
            Lookup::NotFound if lookups.iter().any(|l| l.1.as_deref() == Some("skip")) => {
                ("not-searched", None)
            }
            Lookup::NotFound => ("not-found", None),
        };
        st.execute(params![id, d.library, d.kind, status, path])
            .map_err(e)?;
    }
    Ok(())
}

/// A file waiting to be analysed.
/// How the system libraries the files need are added (`db add`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SystemLibs {
    /// Their exports only, their own libraries not followed (the default).
    Exports,
    /// Those the files need directly analysed for functions, their own
    /// libraries not followed (`--system-functions`, change 644).
    Functions,
    /// All analysed in full and followed (`--system-libraries`).
    Full,
}

impl From<bool> for SystemLibs {
    fn from(full: bool) -> Self {
        if full { SystemLibs::Full } else { SystemLibs::Exports }
    }
}

struct Pending {
    path: PathBuf,
    explicit: bool,
    /// Needed directly by a file given (not by one of its libraries).
    near: bool,
    /// Directory of the program that started the chain.
    root: PathBuf,
    /// Format and architecture a dependency must match.
    want: Option<(String, String)>,
    needed_by: Option<String>,
    /// A system library (`Searcher::is_system`).
    system: bool,
}

/// What analysing one file produced: per object in it, its facts and where
/// its dependencies were found (or an error).
type Analysed = Vec<Result<(Facts, Vec<(Lookup, Option<String>)>), String>>;

struct Ctx<'a> {
    follow: bool,
    /// How system libraries are analysed (exports only, functions of the
    /// near ones, or in full and followed).
    system_libraries: SystemLibs,
    searcher: &'a Searcher,
    strings: Option<&'a crate::strings::Options>,
    code_strings: bool,
    functions: bool,
    types: bool,
    analysis: bool,
    /// The project's declarations, for the analysis.
    declarations: &'a str,
    /// sha256 of the binaries already in the project, by path: those are
    /// not analysed again (only their dependencies are looked up)...
    known: &'a std::collections::HashMap<String, (String, Option<String>)>,
    debug: &'a crate::debuginfo::Search,
    /// ...except for their functions, when the project doesn't have them.
    scanned: &'a HashSet<String>,
    /// What the user said about each binary's code (by sha256): function
    /// starts and data ranges (`db define`).
    hints: &'a std::collections::HashMap<String, crate::functions::CodeHints>,
    /// The known constants looked for (the built-in set and the project's).
    consts: &'a [crate::consts::Set],
    /// The project's binaries by path (sha256): a file given that isn't
    /// where it was read from the project's copy.
    shas: &'a std::collections::HashMap<String, String>,
    /// Optional `-M` RISC-V extension overrides applied while analysing.
    riscv_ext_opts: &'a [String],
}

fn analyse(job: &Pending, ctx: &Ctx) -> Analysed {
    let _s = crate::progress::step(format!("{}", job.path.display()));
    let data = match std::fs::read(&job.path) {
        Ok(d) => d,
        // Gone, or seen from the other system: where the project finds
        // it (its kept copy, the other system's path, beside the project).
        Err(err) => match ctx
            .shas
            .get(job.path.to_string_lossy().as_ref())
            .and_then(|sha| funcs::load_binary(&job.path.to_string_lossy(), sha).ok())
        {
            Some(l) => l.data.to_vec(),
            None => return vec![Err(format!("{}: {err}", job.path.display()))],
        },
    };
    let want = job.want.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
    let items = inputs(&job.path, &data, want);
    if items.is_empty() {
        return vec![Err(format!("{}: no objects found", job.path.display()))];
    }
    let mut res = Vec::new();
    for item in items {
        // (An AROS program laid out as its loader does: `link`; an object
        // file as a program: `objlink::laid_out`.)
        let bytes = crate::link::linked(item.data);
        let bytes = crate::objlink::laid_out(&bytes);
        let obj = match Obj::parse(&item.name, &bytes) {
            Ok(o) => o,
            Err(err) => {
                res.push(Err(format!("{}: {err}", item.path)));
                continue;
            }
        };
        obj.apply_riscv_ext_options(ctx.riscv_ext_opts);
        let known = ctx.known.get(&item.path);
        let unchanged = known.is_some_and(|k| k.0 == extract::sha256_hex(item.data));
        // (A system library: its exports, imports and symbols only.)
        let light = job.system
            && match ctx.system_libraries {
                SystemLibs::Full => false,
                SystemLibs::Functions => !job.near,
                SystemLibs::Exports => true,
            };
        let strings = if light { None } else { ctx.strings };
        // (No debug file for a system library either: no PDB downloaded.)
        let debug = if light {
            crate::debuginfo::Lookup::default()
        } else {
            crate::debuginfo::locate(&obj, Path::new(&item.path), ctx.debug)
        };
        // An unchanged file is only looked at again for its functions: when
        // the project has none, or when its debug file changed.
        let debug_now = debug
            .found
            .as_ref()
            .map(|d| d.0.to_string_lossy().into_owned());
        let functions = ctx.functions
            && !light
            && !(unchanged
                && ctx.scanned.contains(&item.path)
                && known.is_some_and(|k| k.1 == debug_now || debug_now.is_none()));
        let none = crate::functions::CodeHints::default();
        let hints = ctx
            .hints
            .get(&extract::sha256_hex(item.data))
            .unwrap_or(&none);
        let facts = extract::extract(
            &obj,
            &item.path,
            &item.name,
            &extract::ExtractOpts {
                strings,
                scan_strings: !unchanged,
                code_strings: ctx.code_strings,
                functions,
                types: functions && ctx.types,
                analysis: (functions && ctx.analysis).then_some(ctx.declarations),
                debug: &debug,
                hints,
                consts: ctx.consts,
            },
        );
        // (The file's own bytes, laid out or not: what is checked when the
        // project opens it again.)
        let mut facts = facts;
        // (Or an image rebuilt from them: an OS/2 LX module's.)
        if matches!(bytes, std::borrow::Cow::Owned(_)) || obj.data.as_ptr() != bytes.as_ptr() {
            facts.sha256 = extract::sha256_hex(item.data);
            facts.size = item.data.len() as u64;
        }
        // Find the libraries this binary needs.
        let mut lookups: Vec<(Lookup, Option<String>)> = Vec::new();
        for d in &facts.deps {
            // (A system library's own libraries are the system's business.)
            if !ctx.follow || (job.system && ctx.system_libraries != SystemLibs::Full) {
                let l = if facts.format.starts_with("pe") && resolve::is_api_set(&d.library) {
                    Lookup::ApiSet
                } else {
                    Lookup::NotFound
                };
                lookups.push((l, Some("skip".into())));
                continue;
            }
            let (fmt, arch) = (facts.format.clone(), facts.arch.clone());
            let check = move |p: &Path| compatible(p, &fmt, &arch);
            lookups.push((
                ctx.searcher
                    .find(&d.library, &facts, &job.path, &job.root, &check),
                None,
            ));
        }
        res.push(Ok((facts, lookups)));
    }
    res
}

/// Analyse jobs on all cores; results in job order.
fn analyse_all(jobs: &[Pending], ctx: &Ctx) -> Vec<Analysed> {
    let threads = crate::decompile::analysis::cores().min(jobs.len()).max(1);
    // The cores are this pool's (the analysis of one binary takes those
    // left over).
    let held = crate::decompile::analysis::Threads::take(threads);
    if threads == 1 {
        return jobs.iter().map(|j| analyse(j, ctx)).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<std::sync::Mutex<Option<Analysed>>> =
        jobs.iter().map(|_| std::sync::Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            crate::util::spawn_scoped(scope, || {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(job) = jobs.get(i) else { break };
                    let r = analyse(job, ctx);
                    *results[i].lock().unwrap() = Some(r);
                }
                // (Nothing left for this thread: the binaries still being
                // analysed may take its core.)
                if !crate::switches::on("KIRE_THREADS_KEPT") {
                    held.give_back_one();
                }
            });
        }
    });
    results
        .into_iter()
        .map(|m| m.into_inner().unwrap().unwrap_or_default())
        .collect()
}

/// Add files with the default options of `db add` (for the web and MCP
/// servers); `deps`: also the libraries they need. Returns what `db add`
/// prints.
/// The decompiled code of the files given (and their archives' members)
/// worked out and kept, so that it shows, and is searched, at once.
fn keep_code(
    conn: &Connection,
    project: &Path,
    files: &[PathBuf],
    out: &mut String,
) -> Result<(), String> {
    let ids = added_ids(conn, files)?;
    store::fill_decompiled(project, conn, &ids, out)
}

/// The binaries `add` added for these files (members of an archive, a
/// fat file's slices too).
pub(crate) fn added_ids(conn: &Connection, files: &[PathBuf]) -> Result<Vec<i64>, String> {
    let mut ids: Vec<i64> = Vec::new();
    for f in files {
        let p = resolve::normalize(&std::path::absolute(f).unwrap_or_else(|_| f.clone()))
            .to_string_lossy()
            .into_owned();
        let mut st = conn
            .prepare(
                "SELECT id FROM binaries WHERE path = ?1 OR substr(path, 1, length(?1) + 1) IN (?1 || '(', ?1 || '[') ORDER BY id",
            )
            .map_err(e)?;
        let found: Vec<i64> = st
            .query_map([&p], |r| r.get(0))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?;
        for i in found {
            if !ids.contains(&i) {
                ids.push(i);
            }
        }
    }
    Ok(ids)
}

pub(crate) struct AddPathsOpts<'a> {
    pub deps: bool,
    pub again: bool,
    pub system_libraries: SystemLibs,
    pub embed: Embed,
    pub run_time_libraries: bool,
    pub lib_paths: &'a [PathBuf],
    pub sysroot: Option<&'a Path>,
    pub skip_decompile: bool,
}

pub(crate) fn add_paths(
    conn: &mut Connection,
    files: &[PathBuf],
    deps: bool,
    again: bool,
    system_libraries: impl Into<SystemLibs>,
    embed: Embed,
    run_time_libraries: bool,
) -> Result<String, String> {
    add_paths_with(
        conn,
        files,
        &AddPathsOpts {
            deps,
            again,
            system_libraries: system_libraries.into(),
            embed,
            run_time_libraries,
            lib_paths: &[],
            sysroot: None,
            skip_decompile: false,
        },
    )
}

/// `add_paths`, with library folders and a sysroot given (kept in the
/// project, as those kept before are used).
pub(crate) fn add_paths_with(
    conn: &mut Connection,
    files: &[PathBuf],
    opts: &AddPathsOpts,
) -> Result<String, String> {
    let AddPathsOpts {
        deps,
        again,
        system_libraries,
        embed,
        run_time_libraries,
        lib_paths,
        sysroot,
        skip_decompile,
    } = *opts;
    let searcher = libpaths::searcher(conn, lib_paths, sysroot)?;
    let scan = crate::strings::Options {
        scan: crate::strings::ScanConfig::parse("default", 4, false).unwrap(),
        format: crate::strings::Format::Text,
        xrefs: true,
        only: Vec::new(),
    };
    let mut out = String::new();
    let project = conn.path().filter(|p| !p.is_empty()).map(PathBuf::from);
    let expanded = if let Some(ref project) = project {
        expand_jar_inputs(project, files, &mut out)?
    } else {
        files.to_vec()
    };
    let files = &expanded;
    let debug = crate::debuginfo::Search {
        disabled: false,
        file: None,
        dirs: Vec::new(),
        sysroot: None,
        symbol_path: None,
        offline: false,
    };
    add(
        conn,
        files,
        &searcher,
        &AddOpts {
            follow: deps,
            strings: Some(&scan),
            code_strings: false,
            functions: true,
            types: true,
            analysis: true,
            debug: &debug,
            again,
            system_libraries,
            embed,
            run_time_libraries,
            run_time_max: None,
            riscv_ext_opts: &[],
        },
        &mut out,
    )?;
    if !crate::switches::on("KIRE_GUESS_NAMES_OFF") {
        let mut named = 0;
        for id in added_ids(conn, files)? {
            named += guess::guess_names(conn, id)?.len();
        }
        if named > 0 {
            out.push_str(&format!("{named} functions named by a guess (`guess_`)\n"));
        }
    }
    if !skip_decompile
        && let Some(ref project) = project
    {
        keep_code(conn, project, files, &mut out)?;
    }
    Ok(out)
}

/// Expand any `.jar` archives (and compressed `.ko.gz` / `.ko.xz` Linux kernel
/// modules) in `files` into `<project>.carved/` so each contained `.class` or
/// `.ko` file is added to the project. Other paths pass through unchanged.
pub(crate) fn expand_jar_inputs(
    project: &Path,
    files: &[PathBuf],
    out: &mut String,
) -> Result<Vec<PathBuf>, String> {
    use std::io::Read as _;
    let mut expanded = Vec::with_capacity(files.len());
    for f in files {
        let Ok(bytes) = std::fs::read(f) else {
            expanded.push(f.clone());
            continue;
        };
        let fname_lower = f
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if fname_lower.ends_with(".ko.gz") && bytes.starts_with(&[0x1f, 0x8b]) {
            let most = crate::util::limits::KERNEL_MODULE.bytes();
            let dec = flate2::read::GzDecoder::new(bytes.as_slice());
            let mut raw = Vec::new();
            dec.take(most as u64 + 1)
                .read_to_end(&mut raw)
                .map_err(|e| format!("{}: gzip decompress failed: {e}", f.display()))?;
            if raw.len() > most {
                return Err(format!("{}: {}", f.display(), crate::util::limits::KERNEL_MODULE.over()));
            }
            let stem = f
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|s| s.strip_suffix(".gz").or_else(|| s.strip_suffix(".GZ")))
                .unwrap_or("module.ko");
            let dir = project.with_extension("carved");
            let _ = std::fs::create_dir_all(&dir);
            let dst = dir.join(stem);
            std::fs::write(&dst, &raw).map_err(|e| format!("{}: {e}", dst.display()))?;
            out.push_str(&format!(
                "decompressed {} ({} bytes) from {}\n",
                stem,
                raw.len(),
                f.display()
            ));
            expanded.push(dst);
        } else if fname_lower.ends_with(".ko.xz") && bytes.starts_with(b"\xfd7zXZ\0") {
            let raw = crate::firmware::lzma::decompress_xz(&bytes, crate::util::limits::KERNEL_MODULE.bytes())
                .map_err(|e| {
                    let e = crate::util::limits::KERNEL_MODULE.named(e);
                    format!("{}: xz decompress failed: {e}", f.display())
                })?;
            let stem = f
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|s| s.strip_suffix(".xz").or_else(|| s.strip_suffix(".XZ")))
                .unwrap_or("module.ko");
            let dir = project.with_extension("carved");
            let _ = std::fs::create_dir_all(&dir);
            let dst = dir.join(stem);
            std::fs::write(&dst, &raw).map_err(|e| format!("{}: {e}", dst.display()))?;
            out.push_str(&format!(
                "decompressed {} ({} bytes) from {}\n",
                stem,
                raw.len(),
                f.display()
            ));
            expanded.push(dst);
        } else if let (Some(jar), left) = {
            let (jar, left) = crate::util::left_out::during(|| crate::jvm::jar::extract_jar(&bytes));
            if let (None, Some(left)) = (&jar, &left) {
                out.push_str(&format!("{}: {left}\n", f.display()));
            }
            (jar, left)
        } {
            let stem = f
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("archive");
            let dir = project
                .with_extension("carved")
                .join(format!("{stem}.jar.extracted"));
            for entry in &jar.classes {
                let safe = entry.path.replace('\\', "/");
                if safe.starts_with('/') || safe.contains("..") {
                    continue;
                }
                let dst = dir.join(&safe);
                if let Some(parent) = dst.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(&dst, &entry.data)
                    .map_err(|e| format!("{}: {e}", dst.display()))?;
                expanded.push(dst);
            }
            out.push_str(&format!(
                "extracted {} class{} from {}{}\n",
                jar.classes.len(),
                if jar.classes.len() == 1 { "" } else { "es" },
                f.display(),
                left.map(|l| format!("; {l}")).unwrap_or_default()
            ));
        } else if let (Some(apk), left) = {
            let (apk, left) = crate::util::left_out::during(|| crate::dex::apk::extract_apk(&bytes));
            if let (None, Some(left)) = (&apk, &left) {
                out.push_str(&format!("{}: {left}\n", f.display()));
            }
            (apk, left)
        } {
            let stem = f
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("app");
            let dir = project
                .with_extension("carved")
                .join(format!("{stem}.apk.extracted"));
            let _ = std::fs::create_dir_all(&dir);
            if let Some(m) = &apk.manifest
                && !m.xml.is_empty()
            {
                let _ = std::fs::write(dir.join("AndroidManifest.xml"), &m.xml);
            }
            if let Some(raw_arsc) = &apk.resources_raw {
                let _ = std::fs::write(dir.join("resources.arsc"), raw_arsc);
            }
            if let Some(rt) = &apk.resources {
                let _ = std::fs::write(dir.join("resources.txt"), rt.to_summary_text());
            }
            if !apk.xml_resources.is_empty() {
                let mut idx_lines = String::new();
                for xr in &apk.xml_resources {
                    let safe = xr.path.replace('\\', "/");
                    if safe.starts_with('/') || safe.contains("..") {
                        continue;
                    }
                    let dst = dir.join(&safe);
                    if let Some(parent) = dst.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    if std::fs::write(&dst, &xr.xml).is_ok() {
                        let rname = xr.resource_name.as_deref().unwrap_or("");
                        idx_lines.push_str(&safe);
                        idx_lines.push('\t');
                        idx_lines.push_str(rname);
                        idx_lines.push('\n');
                    }
                }
                if !idx_lines.is_empty() {
                    let _ = std::fs::write(dir.join("res_xml_index.txt"), idx_lines);
                }
            }
            for entry in apk.dex_files.iter().chain(apk.native_libs.iter()) {
                let safe = entry.path.replace('\\', "/");
                if safe.starts_with('/') || safe.contains("..") {
                    continue;
                }
                let dst = dir.join(&safe);
                if let Some(parent) = dst.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(&dst, &entry.data)
                    .map_err(|e| format!("{}: {e}", dst.display()))?;
                expanded.push(dst);
            }
            let pkg_note = apk
                .manifest
                .as_ref()
                .and_then(|m| m.package.as_deref())
                .map(|p| format!(" (package {p})"))
                .unwrap_or_default();
            out.push_str(&format!(
                "extracted {} DEX file{} and {} native lib{} from {}{}{}\n",
                apk.dex_files.len(),
                if apk.dex_files.len() == 1 { "" } else { "s" },
                apk.native_libs.len(),
                if apk.native_libs.len() == 1 { "" } else { "s" },
                f.display(),
                pkg_note,
                left.map(|l| format!("; {l}")).unwrap_or_default()
            ));
        } else {
            expanded.push(f.clone());
        }
    }
    Ok(expanded)
}

/// Which binaries' bytes an `add` keeps in the project.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Embed {
    No,
    /// Those added, but not the system libraries (exports only).
    Added,
    /// All of the project's.
    All,
}

/// A file this large analysed in full is said when it starts (`add`).
const BIG_FILE: u64 = 32 << 20;

struct AddOpts<'a> {
    follow: bool,
    strings: Option<&'a crate::strings::Options>,
    code_strings: bool,
    functions: bool,
    types: bool,
    analysis: bool,
    debug: &'a crate::debuginfo::Search,
    again: bool,
    system_libraries: SystemLibs,
    embed: Embed,
    run_time_libraries: bool,
    run_time_max: Option<u64>,
    riscv_ext_opts: &'a [String],
}

fn add(
    conn: &mut Connection,
    files: &[PathBuf],
    searcher: &Searcher,
    opts: &AddOpts,
    out: &mut String,
) -> Result<(), String> {
    let AddOpts {
        follow,
        strings,
        code_strings,
        functions,
        types,
        analysis,
        debug,
        again,
        system_libraries,
        embed,
        run_time_libraries,
        run_time_max,
        riscv_ext_opts,
    } = *opts;
    // The binaries in the project by path (a file given that is gone, or
    // seen from the other system, is read from where the project finds
    // it: its kept copy).
    let shas: std::collections::HashMap<String, String> = {
        let mut st = conn
            .prepare("SELECT path, sha256 FROM binaries")
            .map_err(e)?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?
    };
    // A path given as the project has it, though not a file here (from
    // the other system: `/root/x` on Windows), is taken as it is.
    let as_given = |f: &PathBuf| -> PathBuf {
        let raw = f.to_string_lossy();
        if !f.exists() && shas.contains_key(raw.as_ref()) {
            return f.clone();
        }
        resolve::normalize(&std::path::absolute(f).unwrap_or_else(|_| f.clone()))
    };
    // The bytes to keep: the binaries stored, but the exports-only ones.
    let mut to_keep: Vec<String> = Vec::new();
    let tx = conn.transaction().map_err(e)?;
    // `again`: the files given analysed again though they haven't changed
    // (as a newer Kire reads them), their annotations kept: they are
    // left out of what is known (an archive's members too).
    let given: Vec<String> = if again || !riscv_ext_opts.is_empty() {
        files
            .iter()
            .map(|f| as_given(f).to_string_lossy().into_owned())
            .filter(|p| {
                again
                    || shas
                        .get(p)
                        .is_none_or(|sha| store::read_riscv_exts_conn(&tx, sha) != riscv_ext_opts)
            })
            .collect()
    } else {
        Vec::new()
    };
    let is_given = |p: &str| {
        given.iter().any(|g| {
            p == g
                || p.strip_prefix(g.as_str())
                    .is_some_and(|r| r.starts_with('(') || r.starts_with('['))
        })
    };
    let known: std::collections::HashMap<String, (String, Option<String>)> = {
        let mut st = tx
            .prepare("SELECT path, sha256, debug_file FROM binaries")
            .map_err(e)?;
        st.query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))
            .map_err(e)?
            .collect::<Result<std::collections::HashMap<String, (String, Option<String>)>, _>>()
            .map_err(e)?
            .into_iter()
            .filter(|(p, _)| !is_given(p))
            .collect()
    };
    let scanned: HashSet<String> = {
        // Binaries that need no new look for functions (and types).
        let sql = if types {
            "SELECT path FROM binaries WHERE functions_scanned = 1 AND types_scanned = 1"
        } else {
            "SELECT path FROM binaries WHERE functions_scanned = 1"
        };
        let mut st = tx.prepare(sql).map_err(e)?;
        st.query_map([], |r| r.get(0))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?
    };
    let declarations = decls::declarations(&tx).map(|d| d.0).unwrap_or_default();
    let hints = code::code_hints(&tx).unwrap_or_default();
    let const_sets = consts::sets(&tx)?;
    let ctx = Ctx {
        follow,
        system_libraries,
        searcher,
        strings,
        code_strings,
        functions,
        types,
        analysis,
        declarations: &declarations,
        known: &known,
        debug,
        scanned: &scanned,
        hints: &hints,
        consts: &const_sets,
        shas: &shas,
        riscv_ext_opts,
    };
    let mut wave: Vec<Pending> = files
        .iter()
        .map(|f| {
            let path = as_given(f);
            let root = path.parent().map(Path::to_path_buf).unwrap_or_default();
            Pending {
                path,
                explicit: true,
                near: false,
                root,
                want: None,
                needed_by: None,
                system: false,
            }
        })
        .collect();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let (mut added, mut updated, mut unchanged, mut failed) = (0, 0, 0, 0);
    let mut updated_shas: Vec<String> = Vec::new();
    let mut light_libs = 0usize;
    let full = system_libraries == SystemLibs::Full;
    let light_of = |job: &Pending| {
        job.system
            && match system_libraries {
                SystemLibs::Full => false,
                SystemLibs::Functions => !job.near,
                SystemLibs::Exports => true,
            }
    };
    let mut level = 0usize;
    let started = std::time::Instant::now();
    // Breadth-first, one level of dependencies at a time; the files of a
    // level are analysed in parallel and stored in order, a few at a time
    // (what is analysed is held until it is stored: a level of a hundred
    // libraries at once took all the memory there was).
    while !wave.is_empty() {
        let all: Vec<Pending> = wave
            .drain(..)
            .filter(|j| {
                // Symlinks to the same file are one library.
                let key = std::fs::canonicalize(&j.path).unwrap_or_else(|_| j.path.clone());
                visited.insert(key)
            })
            .collect();
        level += 1;
        let total = all.len();
        if total > 0 {
            progress(&format!(
                "level {level}: {total} file{} to analyse ({:.0}s so far)",
                if total == 1 { "" } else { "s" },
                started.elapsed().as_secs_f64()
            ));
        }
        // Group jobs respecting the memory budget: any full-analysis file whose
        // estimated RAM exceeds the budget runs alone with fewer threads and
        // says so up front; smaller files pack up to `chunk` at once until the
        // batch estimate reaches the budget.
        let max_cores = crate::decompile::analysis::cores();
        let chunk = max_cores.clamp(1, 4);
        let budget = crate::util::memory_budget_bytes();
        let mut batches: Vec<(usize, usize, Option<usize>)> = Vec::new();
        let mut bi = 0usize;
        while bi < all.len() {
            let sz0 = std::fs::metadata(&all[bi].path).map(|m| m.len()).unwrap_or(0);
            let est0 = if light_of(&all[bi]) {
                0
            } else {
                crate::util::estimate_analysis_bytes(sz0)
            };
            if est0 > budget {
                let cap = (max_cores / 4).clamp(1, 4);
                progress(&format!(
                    "  {} ({} MB, est. {:.1} GB > {:.1} GB memory budget): analysing alone with {cap} thread{}",
                    all[bi].path.display(),
                    sz0 >> 20,
                    est0 as f64 / (1024.0 * 1024.0 * 1024.0),
                    budget as f64 / (1024.0 * 1024.0 * 1024.0),
                    if cap == 1 { "" } else { "s" }
                ));
                batches.push((bi, bi + 1, Some(cap)));
                bi += 1;
                continue;
            }
            let mut end = bi + 1;
            let mut batch_est = est0;
            while end < all.len() && end - bi < chunk {
                let sz = std::fs::metadata(&all[end].path).map(|m| m.len()).unwrap_or(0);
                let est = if light_of(&all[end]) {
                    0
                } else {
                    crate::util::estimate_analysis_bytes(sz)
                };
                if est > budget || (batch_est + est > budget && end > bi) {
                    break;
                }
                batch_est += est;
                end += 1;
            }
            let cap = if batch_est > budget / 2 {
                Some((max_cores / 2).clamp(1, 8))
            } else {
                None
            };
            batches.push((bi, end, cap));
            bi = end;
        }
        let mut done_in_level = 0usize;
        for (b_start, b_end, thread_cap) in batches {
            let jobs = &all[b_start..b_end];
            // (A big file analysed in full: said when it starts, as its
            // group's lines come only when all of them are done.)
            for job in jobs {
                let size = std::fs::metadata(&job.path).map(|m| m.len()).unwrap_or(0);
                if size >= BIG_FILE && !light_of(job) {
                    progress(&format!(
                        "  analysing {} ({} MB, {:.0}s so far)",
                        job.path.display(),
                        size >> 20,
                        started.elapsed().as_secs_f64()
                    ));
                }
            }
            let results = crate::util::with_thread_cap(thread_cap, || analyse_all(jobs, &ctx));
            for (job, items) in jobs.iter().zip(results) {
                done_in_level += 1;
                progress(&format!(
                    "  [{done_in_level}/{total}] {}{} ({:.0}s)",
                    job.path.display(),
                    if light_of(job) {
                        ", system library: exports only"
                    } else if job.system && !full {
                        ", system library: its own libraries not followed"
                    } else {
                        ""
                    },
                    started.elapsed().as_secs_f64()
                ));
                if light_of(job) {
                    light_libs += 1;
                }
                for item in items {
                    let (facts, lookups) = match item {
                        Ok(x) => x,
                        Err(err) => {
                            out.push_str(&format!("! {err}\n"));
                            failed += 1;
                            continue;
                        }
                    };
                    let mut backfilled = None;
                    if !(job.system && !full) {
                        to_keep.push(facts.sha256.clone());
                    }
                    let ext_changed = job.explicit
                        && !riscv_ext_opts.is_empty()
                        && store::read_riscv_exts_conn(&tx, &facts.sha256) != riscv_ext_opts;
                    let stored = {
                        let _s = crate::progress::step(format!("{}: written to the project", facts.path));
                        store(
                            &tx,
                            &facts,
                            job.explicit,
                            &lookups,
                            (again || ext_changed) && job.explicit,
                        )?
                    };
                    if job.explicit && !riscv_ext_opts.is_empty() {
                        store::write_riscv_exts(&tx, &facts.sha256, riscv_ext_opts)?;
                    }
                    let what =
                        match stored {
                            Stored::Duplicate(p) => {
                                out.push_str(&format!("= {} (same file as {p})\n", facts.path));
                                unchanged += 1;
                                continue;
                            }
                            Stored::New => {
                                added += 1;
                                "+"
                            }
                            Stored::Updated => {
                                updated += 1;
                                updated_shas.push(facts.sha256.clone());
                                "~"
                            }
                            Stored::Unchanged(n) => {
                                unchanged += 1;
                                backfilled = n;
                                "="
                            }
                        };
                    let via = job
                        .needed_by
                        .as_ref()
                        .map(|n| format!(", needed by {n}"))
                        .unwrap_or_default();
                    let counts = if let Some(n) = backfilled {
                        let mut c = format!("unchanged, {n} functions found");
                        if let Some((p, _, _)) = &facts.debug.found {
                            c.push_str(&format!(" with debug file {}", p.display()));
                        }
                        c
                    } else if what == "=" {
                        "unchanged".to_string()
                    } else {
                        let mut c = format!(
                            "{} dependencies, {} imports, {} exports, {} strings",
                            facts.deps.len(),
                            facts.imports.len(),
                            facts.symbols.iter().filter(|s| s.exported).count(),
                            facts.strings.len()
                        );
                        if let Some(fx) = &facts.functions {
                            c.push_str(&format!(", {} functions", fx.list.len()));
                        }
                        if let Some((p, _, _)) = &facts.debug.found {
                            c.push_str(&format!(", debug file {}", p.display()));
                        }
                        c
                    };
                    out.push_str(&format!(
                        "{what} {} ({} {}, {}{via}): {counts}\n",
                        facts.path, facts.kind, facts.format, facts.arch
                    ));
                    let mut run_time_missing: Vec<&str> = Vec::new();
                    let mut run_time_big: Vec<String> = Vec::new();
                    for (d, (l, note)) in facts.deps.iter().zip(&lookups) {
                        let run_time = d.kind == "run-time";
                        match l {
                            Lookup::Found(_) if run_time && !run_time_libraries => {}
                            // (Larger than `--run-time-max-mb`, and analysed
                            // in full: not followed.)
                            Lookup::Found(p)
                                if run_time
                                    && let Some(max) = run_time_max
                                    && !((job.system || searcher.is_system(p, &job.root)) && !full)
                                    && let Some(size) = std::fs::metadata(p).ok().map(|m| m.len()).filter(|s| *s > max) =>
                            {
                                run_time_big.push(format!("{} ({} MB)", d.library, size >> 20));
                            }
                            Lookup::NotFound if run_time => run_time_missing.push(&d.library),
                            Lookup::Found(p) => wave.push(Pending {
                                path: p.clone(),
                                explicit: false,
                                near: job.explicit,
                                root: job.root.clone(),
                                want: Some((facts.format.clone(), facts.arch.clone())),
                                needed_by: Some(if run_time {
                                    format!("{}, by name at run time", facts.name)
                                } else {
                                    facts.name.clone()
                                }),
                                system: job.system || searcher.is_system(p, &job.root),
                            }),
                            Lookup::NotFound if follow && note.as_deref() != Some("skip") => out
                                .push_str(&format!("    ! {} not found ({})\n", d.library, d.kind)),
                            _ => {}
                        }
                    }
                    if follow && !run_time_big.is_empty() {
                        out.push_str(&format!(
                            "    loaded by name at run time, larger than --run-time-max-mb, not analysed: {} (add it by itself to analyse it)\n",
                            run_time_big.join(", ")
                        ));
                    }
                    // (Loaded by name, maybe only on some path: one line.)
                    if follow && !run_time_missing.is_empty() {
                        out.push_str(&format!(
                            "    loaded by name at run time, not found: {}\n",
                            run_time_missing.join(", ")
                        ));
                    }
                }
            }
        }
    }
    let stats = link::link(&tx).map_err(e)?;
    tx.commit().map_err(e)?;
    // A binary analysed again that the project has said things about
    // (names, prototypes, declarations): its whole-program analysis run
    // once more with them, as `db analyze` does (the structs recovered
    // named after the names given, `Class::method`'s objects joined).
    if !updated_shas.is_empty() && !crate::switches::on("KIRE_AGAIN_ANALYZE_OFF") {
        let declared: bool = conn
            .query_row("SELECT EXISTS(SELECT 1 FROM user_declarations)", [], |r| {
                r.get(0)
            })
            .unwrap_or(false);
        for sha in &updated_shas {
            let said: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM user_names WHERE binary_sha256 = ?1)
                         OR EXISTS(SELECT 1 FROM user_prototypes WHERE binary_sha256 = ?1)",
                    [sha],
                    |r| r.get(0),
                )
                .unwrap_or(false);
            if !(said || declared) {
                continue;
            }
            let ids: Vec<i64> = {
                let mut st = conn
                    .prepare("SELECT id FROM binaries WHERE sha256 = ?1")
                    .map_err(e)?;
                let rows = st.query_map([sha], |r| r.get(0)).map_err(e)?;
                rows.filter_map(Result::ok).collect()
            };
            for id in ids {
                if analysis::analyze_stored(conn, id, None, "added again, with the project's names")
                    .is_ok()
                {
                    conn.execute("DELETE FROM analysis_pending WHERE binary_id = ?1", [id])
                        .map_err(e)?;
                }
            }
        }
    }
    out.push_str(&format!(
        "\n{added} added, {updated} updated, {unchanged} unchanged"
    ));
    if failed > 0 {
        out.push_str(&format!(", {failed} failed"));
    }
    out.push('\n');
    if light_libs > 0 {
        out.push_str(&format!(
            "{light_libs} system librar{} added with {} exports only, not analysed and {} own libraries not followed (--system-functions to analyse those the files need for functions, --system-libraries all of them)\n",
            if light_libs == 1 { "y" } else { "ies" },
            if light_libs == 1 { "its" } else { "their" },
            if light_libs == 1 { "its" } else { "their" },
        ));
    }
    out.push_str(&stats.summary());
    match embed {
        Embed::No => {}
        Embed::Added => store::embed_shas(conn, &to_keep, out)?,
        Embed::All => store::embed(conn, &[], false, out)?,
    }
    Ok(())
}

/// Told a line about how far a long `add` has got.
type ProgressHook = Box<dyn Fn(&str)>;

thread_local! {
    /// Where `add` says how far it has got (the command line's standard
    /// error, an MCP client's progress notifications), if anywhere.
    static PROGRESS: std::cell::RefCell<Option<ProgressHook>> =
        const { std::cell::RefCell::new(None) };
}

/// `f` with `hook` told how far a long `add` has got.
pub(crate) fn with_progress<T>(hook: ProgressHook, f: impl FnOnce() -> T) -> T {
    let old = PROGRESS.with(|p| p.replace(Some(hook)));
    let r = f();
    PROGRESS.with(|p| *p.borrow_mut() = old);
    r
}

fn progress(line: &str) {
    PROGRESS.with(|p| {
        if let Some(h) = p.borrow().as_ref() {
            h(line);
        }
    });
}

/// Decompile all `jvm-class` binaries in the project (optionally filtered to
/// one source JAR) into `(package/ClassName.java, utf8_bytes)` pairs.
pub(crate) fn export_java_entries(
    conn: &Connection,
    jar_filter: Option<&str>,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let archive_name = |p: &str| -> Option<String> {
        crate::jvm::jar::jar_name_from_path(p).or_else(|| {
            p.replace('\\', "/")
                .split('/')
                .find_map(|seg| seg.strip_suffix(".apk.extracted").map(|s| format!("{s}.apk")))
        })
    };

    let mut st = conn
        .prepare("SELECT path, sha256 FROM binaries WHERE format = 'jvm-class' ORDER BY path")
        .map_err(|e| e.to_string())?;
    let rows: Vec<(String, String)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|e| e.to_string())?
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;

    let mut parsed: Vec<(String, crate::jvm::ClassFile)> = Vec::new();
    let mut seen: std::collections::HashSet<String> = Default::default();
    for (path, sha) in rows {
        if let Some(jf) = jar_filter {
            let matches = archive_name(&path).is_some_and(|j| j.eq_ignore_ascii_case(jf));
            if !matches {
                continue;
            }
        }
        let Ok(bin) = funcs::load_binary(&path, &sha) else {
            continue;
        };
        let Some(cf) = crate::jvm::parse(&bin.data) else {
            continue;
        };
        let rel = format!("{}.java", cf.this_class);
        if !seen.insert(rel.clone()) {
            continue;
        }
        parsed.push((rel, cf));
    }
    let pool: std::collections::HashMap<String, &crate::jvm::ClassFile> = parsed
        .iter()
        .map(|(_, cf)| (cf.this_class.clone(), cf))
        .collect();
    let mut entries = Vec::with_capacity(parsed.len());
    for (rel, cf) in &parsed {
        if crate::jvm::decompile::is_nested_or_synthetic_inner(cf, &pool) {
            continue;
        }
        let java = crate::jvm::decompile::decompile_class_with_pool(cf, Some(&pool));
        entries.push((rel.clone(), java.into_bytes()));
    }

    // Also export decompiled Java classes (plus decoded manifest & resources) from Dalvik DEX binaries.
    let mut dex_st = conn
        .prepare("SELECT path, sha256 FROM binaries WHERE format LIKE 'dalvik-dex%' ORDER BY path")
        .map_err(|e| e.to_string())?;
    let dex_rows: Vec<(String, String)> = dex_st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|e| e.to_string())?
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    for (path, sha) in dex_rows {
        if let Some(jf) = jar_filter {
            let matches = archive_name(&path).is_some_and(|j| j.eq_ignore_ascii_case(jf));
            if !matches {
                continue;
            }
        }
        let Ok(bin) = funcs::load_binary(&path, &sha) else {
            continue;
        };
        let Ok(dex) = crate::dex::parse(&bin.data) else {
            continue;
        };
        let rt = crate::dex::arsc::ResourceTable::load_sibling_for_dex(&path);
        let mut user_names: std::collections::HashMap<u64, String> =
            std::collections::HashMap::new();
        if let Ok(mut st) =
            conn.prepare_cached("SELECT address, name FROM user_names WHERE binary_sha256 = ?1")
            && let Ok(rows) = st.query_map([&sha], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?))
            })
        {
            for (addr, uname) in rows.flatten() {
                user_names.insert(addr, uname);
            }
        }
        let dex_opts = crate::dex::decompile::DecompileOpts {
            resources: rt.as_ref(),
            user_names: (!user_names.is_empty()).then_some(&user_names),
        };
        for cls in &dex.classes {
            let internal = cls
                .class_desc
                .strip_prefix('L')
                .and_then(|s| s.strip_suffix(';'))
                .unwrap_or(&cls.class_desc);
            let rel = format!("{internal}.java");
            if !seen.insert(rel.clone()) {
                continue;
            }
            let java = crate::dex::decompile::decompile_class_with_opts(&dex, cls, dex_opts);
            entries.push((rel, java.into_bytes()));
        }
        if let Some(dir) = std::path::Path::new(&path).parent() {
            for extra in ["AndroidManifest.xml", "resources.txt"] {
                if seen.insert(extra.to_string())
                    && let Ok(bytes) = std::fs::read(dir.join(extra))
                {
                    entries.push((extra.to_string(), bytes));
                }
            }
            if let Ok(index_txt) = std::fs::read_to_string(dir.join("res_xml_index.txt")) {
                for line in index_txt.lines() {
                    let rel = line.split('\t').next().unwrap_or("");
                    if rel.is_empty()
                        || rel.starts_with('/')
                        || rel.contains("..")
                        || !seen.insert(rel.to_string())
                    {
                        continue;
                    }
                    if let Ok(bytes) = std::fs::read(dir.join(rel)) {
                        entries.push((rel.to_string(), bytes));
                    }
                }
            }
        }
    }
    Ok(entries)
}
