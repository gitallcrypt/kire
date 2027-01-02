//! Running a function of a binary: its instructions one at a time, each
//! lifted as the decompiler lifts it (`x86::Lifter`) and the statements
//! that make evaluated on a machine of registers and memory (the binary's
//! sections, a stack, a heap for what the caller sets up). What it returns
//! and what it writes are the answer: `GetRandomNumber(rng, 0, 127)` for a
//! few seeds, to check a reimplementation against.
//!
//! The functions of the binary it calls run too; the C library's common
//! ones (math, strings, memory, allocation, `printf`) have stand-ins here.
//! It stops, saying why, at an instruction the decompiler doesn't
//! translate (shown as `__asm`), a call to a function not in the binary
//! without a stand-in, memory outside what is set up, or too many steps.
//! 32-bit and 64-bit x86 (cdecl, System V, Win64).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};

use super::ir::*;
use super::{Conv, Ctx};
use crate::model::Obj;

/// A value: integer bits, or a floating-point number (the x87 stack and
/// values loaded as floats).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum V {
    I(u64),
    F(f64),
    /// 16 bytes (an SSE register, moved whole).
    X(u128),
}

/// An argument for a call.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Arg {
    Int(i64),
    Double(f64),
    Float(f32),
}

/// The page map's hash: page numbers, hashed fast (the map is looked up
/// for each memory access; never walked, so its order doesn't matter).
#[derive(Clone, Copy, Debug, Default)]
pub struct PageHash;

pub struct PageHasher(u64);

impl std::hash::BuildHasher for PageHash {
    type Hasher = PageHasher;
    fn build_hasher(&self) -> PageHasher {
        PageHasher(0)
    }
}

impl std::hash::Hasher for PageHasher {
    fn finish(&self) -> u64 {
        self.0 ^ (self.0 >> 31)
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(8) ^ b as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0 ^ v).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

/// How a call went.
#[derive(Clone, Debug, Default)]
pub struct CallResult {
    /// Why it stopped before returning (None: it returned).
    pub stop: Option<String>,
    /// The integer result register (eax/rax).
    pub ret_int: u64,
    /// The floating-point result (st(0) on 32-bit x86, xmm0 on 64-bit),
    /// where there is one.
    pub ret_float: Option<f64>,
    /// 32-bit code: the register a 64-bit result's high half comes back
    /// in (edx, r1), for a function whose prototype returns one.
    pub ret_hi: Option<u64>,
    /// Its low half, where that isn't `ret_int` (big-endian MIPS: v1,
    /// v0 the high one).
    pub ret_lo: Option<u64>,
    pub steps: u64,
    /// Where it stopped (the instruction), when it did.
    pub at: Option<u64>,
    /// The program exited with this code (`exit`, `exit_group`).
    pub exit: Option<i64>,
    /// Where it went into code it had written itself (with
    /// `stop_on_written`): the original entry point a packer's stub leads
    /// to.
    pub reached: Option<u64>,
    /// Where it stopped at `stop_at`, to be resumed (`resume`).
    pub paused: Option<u64>,
}

#[derive(Clone, Debug)]
struct FlagRec {
    op: FlagOp,
    a: V,
    b: V,
    w: u8,
}

const PAGE: u64 = 4096;

fn mask(v: u64, w: u8) -> u64 {
    if w >= 8 {
        v
    } else {
        v & ((1u64 << (w as u32 * 8)) - 1)
    }
}

fn sext(v: u64, w: u8) -> i64 {
    if w >= 8 {
        v as i64
    } else {
        let s = 64 - w as u32 * 8;
        ((v << s) as i64) >> s
    }
}

fn as_u(v: V, w: u8) -> u64 {
    match v {
        V::I(x) => x,
        V::X(x) => x as u64,
        V::F(f) => {
            if w == 4 {
                (f as f32).to_bits() as u64
            } else {
                f.to_bits()
            }
        }
    }
}

fn as_f(v: V, w: u8) -> f64 {
    match v {
        V::F(f) => f,
        V::X(x) => as_f(V::I(x as u64), w),
        V::I(x) => {
            if w == 4 {
                f32::from_bits(x as u32) as f64
            } else {
                f64::from_bits(x)
            }
        }
    }
}

/// An 80-bit x87 value as a double.
fn f80(b: &[u8]) -> f64 {
    let m = u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8]));
    let se = u16::from_le_bytes([b[8], b[9]]);
    let sign = if se & 0x8000 != 0 { -1.0 } else { 1.0 };
    let e = (se & 0x7fff) as i32;
    if e == 0 && m == 0 {
        return 0.0 * sign;
    }
    if e == 0x7fff {
        return if m << 1 == 0 {
            sign * f64::INFINITY
        } else {
            f64::NAN
        };
    }
    sign * (m as f64) * 2f64.powi(e - 16383 - 63)
}

/// What the program sees of memory: the binary's sections as they are in
/// the file, a stack and a heap; pages copied on first touch.
struct Memory {
    pages: std::collections::HashMap<u64, Box<[u8; PAGE as usize]>, PageHash>,
    /// Regions that exist: (start, end, what).
    regions: Vec<(u64, u64, &'static str)>,
    /// The last region looked up: (how many regions there were, the
    /// addresses around it no earlier region covers, what), so that the
    /// next look-up near it is quick (each instruction fetched and each
    /// byte read is one).
    last: std::cell::Cell<(usize, u64, u64, &'static str)>,
}

/// The machine: registers, flags, memory and what it has done.
/// The stack protector's canary: in the thread's block (x86), in
/// `__stack_chk_guard` (AArch64).
const CANARY: u64 = 0x2f8a_3b1c_4d5e_6f00;

/// Configurable MMIO peripheral stand-in for embedded/router emulation.
#[derive(Clone, Debug)]
pub enum MmioKind {
    /// UART TX/status: writes to `tx_offset` append bytes to `Machine::output`;
    /// reads from `status_offset` return `status_ready` (e.g. `0x60` for 16550 LSR).
    Uart {
        tx_offset: u64,
        status_offset: Option<u64>,
        status_ready: u64,
    },
    /// Constant/counter register: reads return `value` and advance it by `step`.
    Const { value: u64, step: u64 },
    /// Read/write scratch MMIO (stores written bytes and returns 0 if unwritten).
    Scratch,
}

#[derive(Clone, Debug)]
pub struct MmioRange {
    pub start: u64,
    pub size: u64,
    pub kind: MmioKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ElfOs {
    Linux,
    FreeBsd,
    OpenBsd,
    NetBsd,
}

impl ElfOs {
    fn is_bsd(self) -> bool {
        matches!(self, ElfOs::FreeBsd | ElfOs::OpenBsd | ElfOs::NetBsd)
    }
}

/// Identify the target operating system of an ELF binary from its `EI_OSABI` byte,
/// `.note*` sections (`FreeBSD`, `OpenBSD`, `NetBSD`, `DragonFly`, `GNU` ABI tag),
/// or `.interp` dynamic linker path. Defaults to `ElfOs::Linux`.
fn detect_elf_os(obj: &Obj) -> ElfOs {
    if !obj.is_elf() {
        return ElfOs::Linux;
    }
    match obj.data.get(7).copied().unwrap_or(0) {
        9 => return ElfOs::FreeBsd,
        12 => return ElfOs::OpenBsd,
        2 => return ElfOs::NetBsd,
        3 => return ElfOs::Linux,
        _ => {}
    }
    let big = obj.data.get(5) == Some(&2);
    let read_u32 = |b: &[u8]| -> u32 {
        let a: [u8; 4] = b[..4].try_into().unwrap_or([0; 4]);
        if big {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        }
    };
    for s in obj.sections.iter().filter(|s| s.name.starts_with(".note")) {
        let mut p = 0usize;
        while p + 12 <= s.data.len() {
            let namesz = read_u32(&s.data[p..p + 4]) as usize;
            let descsz = read_u32(&s.data[p + 4..p + 8]) as usize;
            let ntype = read_u32(&s.data[p + 8..p + 12]);
            p += 12;
            let name_end = match p.checked_add(namesz) {
                Some(e) if e <= s.data.len() => e,
                _ => break,
            };
            let name = &s.data[p..name_end];
            let name = name.strip_suffix(&[0]).unwrap_or(name);
            let p_desc = match p.checked_add((namesz + 3) & !3) {
                Some(e) if e <= s.data.len() => e,
                _ => break,
            };
            let desc_end = match p_desc.checked_add(descsz) {
                Some(e) if e <= s.data.len() => e,
                _ => break,
            };
            let desc = &s.data[p_desc..desc_end];
            p = match p_desc.checked_add((descsz + 3) & !3) {
                Some(e) => e,
                None => break,
            };
            match (name, ntype) {
                (b"FreeBSD" | b"DragonFly", 1) => return ElfOs::FreeBsd,
                (b"OpenBSD", 1) => return ElfOs::OpenBsd,
                (b"NetBSD", 1) => return ElfOs::NetBsd,
                (b"GNU", 1) if desc.len() >= 16 && read_u32(&desc[..4]) == 3 => {
                    return ElfOs::FreeBsd;
                }
                _ => {}
            }
        }
    }
    if let Some(interp) = obj.sections.iter().find(|s| s.name == ".interp") {
        let txt = String::from_utf8_lossy(&interp.data);
        if txt.contains("ld-elf.so") || txt.contains("ld-elf32.so") {
            return ElfOs::FreeBsd;
        }
        if txt.contains("/usr/libexec/ld.elf_so") {
            return ElfOs::NetBsd;
        }
        if txt.contains("/usr/libexec/ld.so") {
            return ElfOs::OpenBsd;
        }
    }
    ElfOs::Linux
}

pub struct Machine<'a> {
    obj: &'a Obj<'a>,
    ctx: &'a Ctx<'a>,
    /// The binaries loaded: the one run, then the libraries of the
    /// project it calls into, each with how far from its file's addresses
    /// it lies, and its name.
    modules: Vec<(&'a Obj<'a>, u64, String)>,
    /// Libraries the program loaded from files it wrote (`LoadLibraryW` of
    /// a DLL a self-extractor took out): their handle (where they lie)
    /// and exports.
    loaded_later: Vec<(u64, HashMap<String, u64>)>,
    /// Imports no loaded library gives: by name, at addresses of their own
    /// (`thunk_base` on), where a call runs the stand-in or stops.
    thunks: Vec<String>,
    thunk_base: u64,
    /// The binary's imports by name, where they lead (a library's function
    /// or a thunk), for calls the lifter names (`printf@plt`).
    imports: HashMap<String, u64>,
    /// The libraries' exports by name, and their functions' names by
    /// address.
    exports: HashMap<String, u64>,
    pub(crate) lib_names: HashMap<u64, String>,
    /// The libraries' ifuncs (their resolvers' addresses), and what they
    /// chose.
    ifuncs: BTreeSet<u64>,
    ifunc_done: HashMap<u64, u64>,
    /// Set when the program exits (`exit`, the `exit_group` system call).
    exited: Option<i64>,
    /// What the `read` system call reads from standard input.
    pub stdin: Vec<u8>,
    stdin_at: usize,
    /// The program break (`brk`): the end of the memory it took so.
    brk: u64,
    /// The stand-in streams' table (`__iob_func`).
    files: u64,
    /// The thread's blocks `fs:` and `gs:` address (thread-local storage,
    /// Windows' thread block): each starts with its own address, and holds
    /// the stack protector's canary.
    fs_base: u64,
    gs_base: u64,
    bits: u32,
    /// AArch64 (calls leave the return address in x30, not on the stack).
    arm: bool,
    /// 32-bit ARM (lr, like AArch64's x30), the state it runs in (Thumb
    /// or ARM) and the conditions an `it` gave the instructions after it.
    arm32: bool,
    /// 32-bit MIPS (o32): what its lifter needs (the GOT, `$gp`), and
    /// its byte order (big-endian memory).
    mips: Option<super::mips::Info>,
    /// RISC-V (RV32 / RV64 IMAFDC + Zicsr + Zba + Zbb).
    riscv: Option<super::riscv::Info>,
    /// RISC-V floating-point control/status register (`fcsr`).
    riscv_fcsr: u32,
    /// RISC-V `lr.w`/`lr.d` reservation address for `sc.w`/`sc.d`.
    riscv_lr: Option<u64>,
    big: bool,
    /// The stand-in running returns a `float` (MIPS: in $f0 alone).
    stub_single: bool,
    thumb: bool,
    it_queue: std::collections::VecDeque<yaxpeax_arm::armv7::ConditionCode>,
    conv: Conv,
    regs: HashMap<u8, V>,
    flags: Option<FlagRec>,
    temps: HashMap<u32, V>,
    depth: i32,
    cw: u16,
    mem: Memory,
    heap: u64,
    heap_end: u64,
    stack_lo: u64,
    stack_top: u64,
    stack_text_next: u64,
    init_frame_sp: Option<u64>,
    /// Blocks allocated (by `malloc` and the rest): start, size.
    allocs: BTreeMap<u64, u64>,
    /// Bytes of the binary's own sections written (not the stack, not the
    /// heap).
    pub written: BTreeSet<u64>,
    /// What `printf`, `puts` and `putchar` wrote.
    pub output: String,
    /// The functions called, by name, and how often.
    pub calls: BTreeMap<String, usize>,
    pub max_steps: u64,
    /// Evaluating flags made from the ones before (`FlagOp::Fixed`): old
    /// flags not known read as clear.
    flags_kept_in: bool,
    /// Flags left undefined (`div`'s) read as clear in `unpack` and VM tracing
    /// where protector junk code reads flags after `div`.
    pub unset_flags_clear: bool,
    /// What `rdtsc` gives next.
    tsc: u64,
    sentinel: u64,
    /// Stop on running bytes it wrote outside this range (the entry's
    /// section, where a stub decompresses into another): `reached`.
    pub stop_on_written: Option<(u64, u64)>,
    /// Stop on running bytes it wrote inside one of these ranges (a
    /// program's own segments a protector's stub decrypts in place):
    /// `reached`.
    pub stop_on_written_in: Vec<(u64, u64)>,
    /// Stop on jumping to an untouched original entry point inside one of
    /// these ranges with the initial return sentinel back at top of stack:
    /// `reached`.
    pub stop_on_oep_in: Vec<(u64, u64)>,
    /// Stop on reaching this address (not where `resume` starts):
    /// `paused`.
    pub stop_at: Option<u64>,
    /// Stepping (the emulator page, `run`'s `pause`): stop before the
    /// instruction that would be number `pause_after` of the whole run
    /// (counted over all its calls), or at one of `pause_at` once the run
    /// is past `pause_from` instructions.
    pub pause_after: Option<u64>,
    pub pause_at: Vec<u64>,
    pub pause_from: u64,
    /// Instructions run so far, over all calls.
    pub total_steps: u64,
    /// Code may run from the heap and mapped memory (a packed ELF's stub
    /// decompresses into what it maps).
    pub mapped_code: bool,
    /// Windows functions without a stand-in do nothing and return 0
    /// (running a caller up to a call that decodes: its `MessageBoxA`s
    /// don't matter).
    pub lenient: bool,
    /// Snapshot memory/heap state right before an error dialog (`MessageBox*`,
    /// `system()`, or protector lock message) so protector singletons built
    /// before an HWID/demo failure (`Core::self_`, `StringManager`) survive
    /// subsequent cleanup.
    pub capture_pre_error: bool,
    pub restored_pre_error: bool,
    pre_error_snap: Option<VmSnapshot>,
    /// Embedded MIPS mode: alias `kseg0` (`0x8000_0000..0xA000_0000`) and
    /// `kseg1` (`0xA000_0000..0xC000_0000`) to the same backing physical RAM.
    pub mips_kseg_alias: bool,
    /// Per-DSO relocated `(lo, hi, gp)` ranges for MIPS shared-library calls.
    mips_module_gps: Vec<(u64, u64, u64)>,
    /// MIPS FPU control registers (`cfc1`/`ctc1`, e.g. FCSR = reg 31).
    mips_fcsr: [u32; 32],
    /// Embedded ARM32 / Cortex-M exception vector table base (e.g. `0x0`,
    /// `0xFFFF_0000`, or Cortex-M VTOR such as `0x0800_0000`). When set,
    /// `svc` dispatches to the vector table instead of Linux EABI syscalls.
    pub arm_vector_base: Option<u64>,
    /// Configured MMIO peripheral regions (UART TX/status, timers/counters, scratch).
    pub mmio: Vec<MmioRange>,
    mmio_scratch: HashMap<u64, u8>,
    /// Calls of the time and counter functions so far (each a little later).
    ticks: u64,
    /// `KIRE_EMU_TRACE`: say where each instruction runs.
    trace: bool,
    /// `KIRE_EMU_CALLS`: say each call of a library function (a stand-in)
    /// and after how many instructions of the run.
    trace_calls: bool,
    /// (The instructions of the run so far, for `trace_calls`.)
    step_no: u64,
    /// The flags `popf` set beyond the arithmetic ones that a program may
    /// change and read back: AC (0x40000) and ID (0x200000).
    eflags_sys: u64,
    /// Inside a stand-in (`win_api`, `stub`): its writes go in the
    /// register trace.
    in_standin: bool,
    /// `KIRE_EMU_SNAPSHOT_AFTER`: the snapshot taken after this many
    /// instructions of the run instead of at an address.
    snapshot_after: Option<u64>,
    /// `KIRE_EMU_WATCH=START-END`: say each write there (debugging), and
    /// the instruction running.
    watch: Option<(u64, u64)>,
    cur_pc: u64,
    /// The state written out where `KIRE_EMU_SNAPSHOT_AT` says (an
    /// address), into `KIRE_EMU_SNAPSHOT` (a folder), then each
    /// instruction's registers for `KIRE_EMU_SNAPSHOT_STEPS`: for
    /// tools/emucheck to run the same from there in Unicorn and compare.
    snapshot: Option<(String, u64)>,
    regtrace: Option<(std::io::BufWriter<std::fs::File>, u64)>,
    /// The PE headers in memory: where, and their bytes (what a stub reads
    /// and makes writable).
    header: Option<(u64, &'a [u8])>,
    /// An ELF's loadable segments: where each goes, its bytes in the file,
    /// and whether `is_code` treats it as code (packed/sectionless ELFs).
    segments: Vec<(u64, &'a [u8], bool)>,
    /// Libraries loaded by name (`LoadLibraryA`), by handle: each as the
    /// program named it first.
    handles: Vec<String>,
    /// Where `windows_kernel32` put its kernel32 and ntdll images, if it
    /// did; and kernel32's name as the program first gave it (`KERNEL32.DLL`).
    pub k32_base: Option<u64>,
    pub ntdll_base: Option<u64>,
    k32_name: Option<String>,
    pub win_syscalls: HashMap<u32, String>,
    win_sections: HashMap<u64, usize>,
    pub irql: u8,
    pub kernel_thread: u64,
    pub kernel_proc: u64,
    kernel_data: HashMap<String, u64>,
    /// What the program showed in message boxes: caption, text (each
    /// answered OK).
    pub messages: Vec<(String, String)>,
    /// What `GetProcAddress` gave: the library, the function (or
    /// `#ordinal`), the address standing in for it.
    pub looked_up: Vec<(String, String, u64)>,
    /// The files it opened or made (`CreateFileA`): the first its own.
    pub vfiles: Vec<VFile>,
    /// Open files by handle: which, and where in it.
    open_files: crate::hmap::HashMap<u64, (usize, u64)>,
    /// Searches (`FindFirstFileA`) by handle: the files still to give.
    finds: crate::hmap::HashMap<u64, Vec<usize>>,
    /// Handles given so far.
    handles_given: u64,
    /// Thread-local slots (`TlsAlloc`).
    tls: Vec<u64>,
    /// The PE's resources (`FindResourceA`), read when first asked for.
    resources: Vec<(String, String, u16, u32, u32)>,
    /// The programs it started (`CreateProcessA`, `WinExec`,
    /// `ShellExecuteA`): their command lines.
    pub launched: Vec<String>,
    /// Synthetic Android `JavaVM` / `JNIEnv` runtime (`setup_jni`), when active.
    pub jni: Option<super::jni::JniState>,
    /// Synchronous POSIX `pthread_*` state (thread return values, thread IDs,
    /// thread-specific keys, and `pthread_exit` unwinding).
    pthread_results: HashMap<u64, u64>,
    pthread_next_tid: u64,
    pthread_current_tid: u64,
    pthread_exited: Option<u64>,
    pthread_keys: HashMap<u32, u64>,
    pthread_next_key: u32,
    /// Detected ELF target OS (Linux, FreeBSD, OpenBSD, NetBSD) for syscall
    /// numbering, carry-flag error conventions, struct layouts, and libc stubs.
    elf_os: ElfOs,
    /// Lazily allocated 4-byte `errno` cell returned by `__error` / `__errno` /
    /// `__errno_location` / `_errno`.
    errno_addr: u64,
    /// Lazily allocated program name pointer returned by `getprogname`.
    progname_addr: u64,
    /// Deterministic PRNG state for `arc4random*`, `getentropy`, `getrandom`, `KERN_ARND`.
    rng_state: u64,
    /// Per-module dynamic TLS blocks for ELF `__tls_get_addr`.
    tls_blocks: HashMap<u64, u64>,
}

const STUBS: &[&str] = &[
    "sqrt",
    "sqrtf",
    "sin",
    "cos",
    "tan",
    "asin",
    "acos",
    "atan",
    "atan2",
    "exp",
    "log",
    "log10",
    "pow",
    "floor",
    "ceil",
    "fabs",
    "fmod",
    "round",
    "trunc",
    "sinf",
    "cosf",
    "floorf",
    "ceilf",
    "fabsf",
    "powf",
    "expf",
    "logf",
    "strlen",
    "memcpy",
    "memmove",
    "memset",
    "strcpy",
    "strncpy",
    "strcmp",
    "strncmp",
    "memcmp",
    "strcat",
    "strchr",
    "malloc",
    "calloc",
    "realloc",
    "free",
    "_Znwj",
    "_Znwm",
    "_Znaj",
    "_Znam",
    "_ZdlPv",
    "_ZdaPv",
    "_ZdlPvj",
    "_ZdlPvm",
    "_ZdaPvj",
    "_ZdaPvm",
    "atoi",
    "atol",
    "atof",
    "abs",
    "labs",
    "puts",
    "putchar",
    "printf",
    "__printf_chk",
    "fprintf",
    "__fprintf_chk",
    "sprintf",
    "__sprintf_chk",
    "snprintf",
    "__snprintf_chk",
    "fputs",
    "fputc",
    "putc",
    "_IO_putc",
    "fwrite",
    "fflush",
    "strrchr",
    "strstr",
    "strdup",
    "wcsdup",
    "wcslen",
    "itow",
    "itoa",
    "toupper",
    "tolower",
    "__memcpy_chk",
    "__memset_chk",
    "__strcpy_chk",
    "atexit",
    "_onexit",
    "__cxa_atexit",
    "_crt_atexit",
    "__dllonexit",
    "__iob_func",
    "__acrt_iob_func",
    "vprintf",
    "vfprintf",
    "__stdio_common_vfprintf",
    "vsprintf",
    "vsnprintf",
    "__stdio_common_vsprintf",
    "__vprintf_chk",
    "__vfprintf_chk",
    "__vsprintf_chk",
    "__vsnprintf_chk",
    "exit",
    "_exit",
    "__libc_start_main",
    "abort",
    "__builtin_trap",
    "__stack_chk_fail",
    "__assert_fail",
    "dladdr",
    "sysconf",
    "getpagesize",
    "open",
    "open64",
    "read",
    "lseek",
    "lseek64",
    "close",
    "mmap",
    "mmap64",
    "munmap",
    "mprotect",
    "sched_getaffinity",
    "sched_setaffinity",
    "gethostname",
    "uname",
    "getpid",
    "prctl",
    "gettimeofday",
    "time",
    "localtime_r",
    "rand",
    "isalnum",
    "sleep",
    "usleep",
    "poll",
    "fopen",
    "fopen64",
    "fgets",
    "fread",
    "fclose",
    "opendir",
    "readdir",
    "closedir",
    "setmntent",
    "getmntent",
    "endmntent",
    "realpath",
    "socket",
    "ioctl",
    "kill",
    "system",
    "__cxa_finalize",
    "_ZNSsC1EPKcRKSaIcE",
    "_ZNSsC1EPKcmRKSaIcE",
    "_ZNSs6assignEPKcm",
    "_ZNSs6assignERKSs",
    "_ZNSs6appendEPKcm",
    "_ZNSs6appendERKSs",
    "_ZNSs7reserveEm",
    "_ZNKSs7compareEPKc",
    "_ZNSs4_Rep10_M_destroyERKSaIcE",
    "pthread_create",
    "pthread_join",
    "pthread_exit",
    "pthread_detach",
    "pthread_self",
    "pthread_equal",
    "pthread_once",
    "pthread_mutex_init",
    "pthread_mutex_lock",
    "pthread_mutex_trylock",
    "pthread_mutex_unlock",
    "pthread_mutex_destroy",
    "pthread_mutexattr_init",
    "pthread_mutexattr_destroy",
    "pthread_mutexattr_settype",
    "pthread_mutexattr_gettype",
    "pthread_rwlock_init",
    "pthread_rwlock_rdlock",
    "pthread_rwlock_wrlock",
    "pthread_rwlock_tryrdlock",
    "pthread_rwlock_trywrlock",
    "pthread_rwlock_unlock",
    "pthread_rwlock_destroy",
    "pthread_attr_init",
    "pthread_attr_destroy",
    "pthread_attr_setdetachstate",
    "pthread_attr_setstacksize",
    "pthread_attr_getstacksize",
    "pthread_cond_init",
    "pthread_cond_destroy",
    "pthread_cond_signal",
    "pthread_cond_broadcast",
    "pthread_cond_wait",
    "pthread_cond_timedwait",
    "pthread_key_create",
    "pthread_key_delete",
    "pthread_getspecific",
    "pthread_setspecific",
    "__error",
    "__errno",
    "__errno_location",
    "_errno",
    "arc4random",
    "arc4random_buf",
    "arc4random_uniform",
    "getentropy",
    "getrandom",
    "strlcpy",
    "strlcat",
    "reallocarray",
    "recallocarray",
    "explicit_bzero",
    "timingsafe_bcmp",
    "timingsafe_memcmp",
    "getprogname",
    "setprogname",
    "issetugid",
    "pledge",
    "unveil",
    "sysctl",
    "sysctlbyname",
    "getuid",
    "geteuid",
    "getgid",
    "getegid",
    "getppid",
    "__tls_get_addr",
    "strcasecmp",
    "strncasecmp",
];

/// The name a stand-in knows a function by (`sqrt` for `__imp_sqrt`,
/// `sqrt@plt`, `_sqrt`), if it has one.
fn stub_name(name: &str) -> Option<&'static str> {
    let n = name.strip_prefix("__imp_").unwrap_or(name);
    let n = n.split('@').next().unwrap_or(n);
    // (MinGW's own `printf` family, in the binary: `__mingw_vfprintf`.)
    let n = n.strip_prefix("__mingw_").unwrap_or(n);
    // MSVC's `operator new` and `delete`, scalar and array (`??2@YAPAXI@Z`,
    // its name to the first `@`): `malloc` and `free` (the Ardamax stub's
    // objects).
    let n = match n {
        "??2" | "??_U" => "malloc",
        "??3" | "??_V" => "free",
        _ => n,
    };
    if let Some(j) = super::jni::jni_stub_name(name) {
        return Some(j);
    }
    let found = |n: &str| STUBS.iter().find(|s| **s == n).copied();
    found(n)
        .or_else(|| {
            n.strip_prefix('_')
                .filter(|_| !n.starts_with("_Z"))
                .and_then(found)
        })
        .or_else(|| {
            // glibc's variants chosen by the processor (`__strlen_sse2`,
            // `__memcpy_avx_unaligned_erms`): the function they are.
            let rest = n.strip_prefix("__")?;
            let cut = [
                "_sse",
                "_ssse3",
                "_avx",
                "_evex",
                "_erms",
                "_unaligned",
                "_generic",
                "_ia32",
            ]
            .iter()
            .filter_map(|v| rest.find(v))
            .min()?;
            found(&rest[..cut])
        })
}

/// A file the program opened or made (Windows' file functions): its own
/// file to read, and what it writes.
#[derive(Clone, Debug, Default)]
pub struct VFile {
    /// As the program named it.
    pub name: String,
    pub data: Vec<u8>,
    /// Written by the program (made, or written to).
    pub written: bool,
}

/// How many arguments Windows functions a C library's startup calls take
/// (for `lenient`: those without a prototype; the emulator's alone, the
/// decompiler's prototypes left as they are).
fn lenient_counts(name: &str) -> Option<u32> {
    Some(match name {
        "IsDebuggerPresent"
        | "AreFileApisANSI"
        | "GetEnvironmentStringsW"
        | "GetEnvironmentStringsA"
        | "GetACP"
        | "GetOEMCP"
        | "GetUserDefaultLCID"
        | "GetCurrentThread" => 0,
        "IsProcessorFeaturePresent"
        | "UnhandledExceptionFilter"
        | "InitializeSListHead"
        | "FreeEnvironmentStringsW"
        | "FreeEnvironmentStringsA"
        | "GetFileType"
        | "SetHandleCount"
        | "FlsFree"
        | "InitializeCriticalSection"
        | "EnterCriticalSection"
        | "LeaveCriticalSection"
        | "DeleteCriticalSection"
        | "GetSystemTimeAsFileTime"
        | "QueryPerformanceCounter"
        | "SetUnhandledExceptionFilter"
        | "GetStdHandle"
        | "SetLastError"
        | "IsValidCodePage"
        | "GetSystemInfo"
        | "OutputDebugStringA"
        | "GetTimeZoneInformation"
        | "LockResource"
        | "FreeResource"
        | "GetModuleHandleW" => 1,
        "InitializeCriticalSectionAndSpinCount"
        | "GetCPInfo"
        | "TerminateProcess"
        | "GetSystemDirectoryA"
        | "GetWindowsDirectoryA"
        | "LoadResource"
        | "SizeofResource" => 2,
        "GetModuleHandleExW"
        | "VirtualQuery"
        | "HeapValidate"
        | "HeapSize"
        | "FindResourceA"
        | "FindResourceW"
        | "InitializeCriticalSectionEx" => 3,
        "HeapSetInformation" | "GetStringTypeW" | "RtlUnwind" | "GetLocaleInfoA"
        | "GetLocaleInfoW" | "RaiseException" => 4,
        "LCMapStringW" | "MultiByteToWideChar" | "CompareStringW" => 6,
        "WideCharToMultiByte" => 8,
        "LCMapStringEx" => 9,
        _ => return None,
    })
}

/// OS/2's functions with stand-ins (`os2_api`), and how many arguments
/// each takes (`_System`: the caller takes them off).
fn os2_args(name: &str) -> Option<u32> {
    if crate::switches::on("KIRE_OS2_STANDINS_OFF") {
        return None;
    }
    Some(match name {
        "DosGetInfoBlocks" | "DosExit" | "DosSetRelMaxFH" | "DosCreateDir" => 2,
        "DosQueryModuleName"
        | "DosAllocMem"
        | "DosSetMem"
        | "DosQueryHType"
        | "DosGetNamedSharedMem" => 3,
        "DosRead" | "DosWrite" | "DosSetFilePtr" | "DosQueryFileInfo" | "DosSetFileInfo"
        | "DosAllocSharedMem" => 4,
        "DosOpen" => 8,
        "DosClose" | "DosDelete" => 1,
        _ => return None,
    })
}

/// Windows kernel (`ntoskrnl.exe`, `HAL.dll`, `FLTMGR.SYS`, `ksecdd.sys`)
/// stand-ins and how many arguments each takes.
fn kernel_args(name: &str) -> Option<u32> {
    if crate::switches::on("KIRE_KERNEL_DRIVER_OFF") {
        return None;
    }
    Some(match name {
        "KeEnterCriticalRegion"
        | "KeLeaveCriticalRegion"
        | "KeEnterGuardedRegion"
        | "KeLeaveGuardedRegion"
        | "KeGetCurrentIrql"
        | "KeIsExecutingDpc"
        | "KeQueryTimeIncrement"
        | "KeQueryUnbiasedInterruptTime"
        | "KeQueryInterruptTime"
        | "PsGetCurrentProcess"
        | "PsGetCurrentThread"
        | "PsGetCurrentProcessId"
        | "PsGetCurrentThreadId"
        | "PsGetCurrentServerSilo"
        | "RtlGetNtSystemRoot"
        | "RtlQueryFeatureConfigurationChangeStamp"
        | "ExSystemExceptionFilter" => 0,

        "ExFreePool"
        | "ExAcquireFastMutex"
        | "ExAcquireFastMutexUnsafe"
        | "ExTryToAcquireFastMutex"
        | "ExReleaseFastMutex"
        | "ExReleaseFastMutexUnsafe"
        | "FltInitializePushLock"
        | "FltDeletePushLock"
        | "ExAcquireSpinLockExclusive"
        | "ExAcquireSpinLockShared"
        | "ExAcquireSpinLockSharedAtDpcLevel"
        | "ExReleaseSpinLockSharedFromDpcLevel"
        | "KeAcquireSpinLockRaiseToDpc"
        | "KeAcquireSpinLockAtDpcLevel"
        | "KeReleaseSpinLockFromDpcLevel"
        | "KfAcquireSpinLock"
        | "KeReleaseInStackQueuedSpinLock"
        | "KeReleaseInStackQueuedSpinLockFromDpcLevel"
        | "KeInitializeSpinLock"
        | "KfRaiseIrql"
        | "KeLowerIrql"
        | "KfLowerIrql"
        | "KeClearEvent"
        | "KeResetEvent"
        | "IoFreeMdl"
        | "MmBuildMdlForNonPagedPool"
        | "MmUnlockPages"
        | "MmLockPagableDataSection"
        | "MmLockPagableSectionByHandle"
        | "MmUnlockPagableImageSection"
        | "MmGetSystemRoutineAddress"
        | "MmIsAddressValid"
        | "MmIsVerifierEnabled"
        | "MmIsDriverVerifyingByAddress"
        | "MmUnmapViewInSystemSpace"
        | "MmFreeContiguousMemory"
        | "MmFreeNonCachedMemory"
        | "IoDeleteDevice"
        | "IoDeleteSymbolicLink"
        | "IoGetDeviceAttachmentBaseRef"
        | "KeQueryPerformanceCounter"
        | "KeQuerySystemTime"
        | "KeQuerySystemTimePrecise"
        | "KeQueryTickCount"
        | "KeBugCheck"
        | "ObfReferenceObject"
        | "ObReferenceObject"
        | "ObfDereferenceObject"
        | "ObDereferenceObject"
        | "PsIsHostSilo"
        | "PsGetProcessProtection"
        | "EtwUnregister"
        | "RtlLengthSid"
        | "RtlCheckPortableOperatingSystem"
        | "RtlUnregisterFeatureConfigurationChangeNotification"
        | "RtlUnregisterFeatureUsageProvider"
        | "RtlNotifyFeatureUsage"
        | "ZwDeleteKey"
        | "BCryptDestroyHash"
        | "BCryptDestroyKey"
        | "towupper"
        | "towlower"
        | "_wtoi"
        | "DbgPrint" => 1,

        "ExAllocatePool"
        | "ExFreePoolWithTag"
        | "ExAcquirePushLockExclusiveEx"
        | "ExReleasePushLockExclusiveEx"
        | "ExAcquirePushLockSharedEx"
        | "ExReleasePushLockSharedEx"
        | "ExTryAcquirePushLockExclusiveEx"
        | "FltAcquirePushLockExclusiveEx"
        | "FltAcquirePushLockSharedEx"
        | "FltReleasePushLockEx"
        | "ExReleaseSpinLockExclusive"
        | "ExReleaseSpinLockShared"
        | "KeReleaseSpinLock"
        | "KfReleaseSpinLock"
        | "KeAcquireInStackQueuedSpinLock"
        | "KeAcquireInStackQueuedSpinLockAtDpcLevel"
        | "KeRaiseIrql"
        | "ExQueueWorkItem"
        | "ExUpdateLicenseData"
        | "MmMapLockedPages"
        | "MmUnmapLockedPages"
        | "MmAllocateContiguousMemory"
        | "MmAllocateNonCachedMemory"
        | "IoCreateSymbolicLink"
        | "IofCompleteRequest"
        | "IoCompleteRequest"
        | "IofCallDriver"
        | "IoCallDriver"
        | "RtlCopyUnicodeString"
        | "RtlTimeToTimeFields"
        | "RtlStringFromGUID"
        | "RtlEqualSid"
        | "RtlRegisterFeatureUsageProvider"
        | "RtlArmFeatureUsageProviderFlushNotification"
        | "BCryptCloseAlgorithmProvider"
        | "BCryptFinalizeKeyPair"
        | "_wcsicmp"
        | "wcsnlen"
        | "_stricmp" => 2,

        "ExAllocatePoolWithTag"
        | "ExAllocatePoolWithQuotaTag"
        | "ExAllocatePool2"
        | "KeInitializeEvent"
        | "KeSetEvent"
        | "KeInitializeMutex"
        | "KeReleaseMutex"
        | "ExAllocateTimer"
        | "ExNotifyCallback"
        | "MmProbeAndLockPages"
        | "MmMapViewInSystemSpace"
        | "RtlEqualUnicodeString"
        | "RtlCompareUnicodeString"
        | "RtlPrefixUnicodeString"
        | "RtlCompareMemory"
        | "RtlConvertSidToUnicodeString"
        | "RtlFindAceByType"
        | "RtlRecordFeatureUsage"
        | "SeQueryInformationToken"
        | "ZwWaitForSingleObject"
        | "ZwOpenKey"
        | "ZwOpenSymbolicLinkObject"
        | "ZwQuerySymbolicLinkObject"
        | "wcscpy_s"
        | "DbgPrintEx" => 3,

        "ExSetTimer"
        | "ExDeleteTimer"
        | "MmChangeImageProtection"
        | "IoGetDeviceObjectPointer"
        | "IoGetDeviceInterfaces"
        | "RtlHashUnicodeString"
        | "RtlGetSaclSecurityDescriptor"
        | "RtlQueryFeatureConfiguration"
        | "RtlRegisterFeatureConfigurationChangeNotification"
        | "ObQueryNameString"
        | "EtwRegister"
        | "EtwSetInformation"
        | "FsRtlIsNameInExpression"
        | "BCryptOpenAlgorithmProvider"
        | "BCryptHashData"
        | "BCryptFinishHash"
        | "BCryptGenerateKeyPair"
        | "BCryptGenRandom"
        | "_vsnwprintf"
        | "qsort" => 4,

        "ExAllocatePool3"
        | "KeWaitForSingleObject"
        | "ZwCreateEvent"
        | "IoAllocateMdl"
        | "RtlCompareUnicodeStrings"
        | "EtwWrite"
        | "FsRtlFindExtraCreateParameter"
        | "ZwQueryLicenseValue"
        | "ZwQuerySecurityObject"
        | "BCryptSetProperty"
        | "bsearch" => 5,

        "MmMapLockedPagesSpecifyCache"
        | "ObReferenceObjectByHandle"
        | "EtwWriteTransfer"
        | "ZwSetValueKey"
        | "ZwQueryValueKey"
        | "ZwEnumerateKey"
        | "BCryptGetProperty"
        | "BCryptKeyDerivation" => 6,

        "IoCreateDevice"
        | "RtlGetPersistedStateLocation"
        | "ZwUpdateWnfStateData"
        | "ZwCreateKey"
        | "BCryptCreateHash"
        | "BCryptGenerateSymmetricKey"
        | "BCryptImportKeyPair"
        | "BCryptExportKey"
        | "BCryptVerifySignature" => 7,

        "IoGetDevicePropertyData"
        | "IoGetDeviceInterfacePropertyData"
        | "RtlQueryPackageClaims"
        | "BCryptSignHash" => 8,

        "IoBuildDeviceIoControlRequest"
        | "ZwWriteFile"
        | "ZwQueryEaFile"
        | "BCryptImportKey" => 9,

        "ZwDeviceIoControlFile" => 10,

        _ => return None,
    })
}

fn is_kernel_cdecl_32(bare: &str) -> bool {
    matches!(
        bare,
        "_wcsicmp"
            | "wcsnlen"
            | "towupper"
            | "towlower"
            | "_vsnwprintf"
            | "qsort"
            | "bsearch"
            | "_wtoi"
            | "wcscpy_s"
            | "_stricmp"
            | "DbgPrint"
            | "DbgPrintEx"
    )
}

fn is_kernel_fastcall_32(bare: &str, raw: &str) -> bool {
    let s = raw.strip_prefix("__imp_").unwrap_or(raw);
    s.starts_with('@')
        || matches!(
            bare,
            "KfRaiseIrql"
                | "KfLowerIrql"
                | "KfAcquireSpinLock"
                | "KfReleaseSpinLock"
                | "ExAcquireFastMutex"
                | "ExReleaseFastMutex"
                | "ExTryToAcquireFastMutex"
                | "ObfReferenceObject"
                | "ObfDereferenceObject"
                | "IofCallDriver"
                | "IofCompleteRequest"
                | "KeAcquireInStackQueuedSpinLock"
                | "KeReleaseInStackQueuedSpinLock"
        )
}

fn kernel_stack_pop_32(bare: &str, raw: &str) -> Option<u32> {
    let n = kernel_args(bare)?;
    if is_kernel_cdecl_32(bare) {
        Some(0)
    } else if is_kernel_fastcall_32(bare, raw) {
        Some(n.saturating_sub(2))
    } else {
        Some(n)
    }
}

/// Windows XP's system call, the stand-in `[0x7ffe0300]` leads to on
/// 32-bit (`windows_blocks`): the stand-ins' stubs call it.
const SYSCALL_STANDIN: &str = "KiFastSystemCall@ntdll.dll";

/// The functions the emulator's kernel32 exports (`windows_kernel32`):
/// what a stub looks up in kernel32 itself. Each leads to its stand-in;
/// one without a stand-in stops the run when called, saying so.
const KERNEL32_EXPORTS: &[&str] = &[
    "CloseHandle", "CreateDirectoryA", "CreateDirectoryW", "CreateFileA", "CreateFileW",
    "CreateFileMappingA", "CreateFileMappingW",
    "CreateProcessA", "CreateProcessW", "DecodePointer", "DeleteFileA", "DeleteFileW",
    "EncodePointer", "ExitProcess", "ExitThread", "FindResourceA", "FindResourceW",
    "FindClose", "FindFirstFileA", "FindFirstFileW", "FindNextFileA", "FindNextFileW",
    "FlsAlloc", "FlsFree", "FlsGetValue", "FlsSetValue", "FlushInstructionCache",
    "FreeEnvironmentStringsA", "FreeEnvironmentStringsW", "FreeLibrary",
    "FreeResource", "GetCommandLineA", "GetCommandLineW", "GetCurrentProcess",
    "GetCurrentProcessId", "GetCurrentThread", "GetCurrentThreadId",
    "GetEnvironmentStrings", "GetEnvironmentStringsA", "GetEnvironmentStringsW",
    "GetFileSize", "GetFileSizeEx", "GetFileType", "GetLastError",
    "GetLongPathNameA", "GetModuleFileNameA", "GetModuleFileNameW", "GetModuleHandleA",
    "GetModuleHandleW", "GetShortPathNameA", "GetStdHandle", "GetStringTypeW",
    "GetProcAddress", "GetProcessAffinityMask", "GetProcessHeap", "GetStartupInfoA",
    "GetStartupInfoW", "SetProcessAffinityMask", "SetThreadAffinityMask",
    "GetSystemDirectoryA", "GetSystemDirectoryW", "GetSystemTimeAsFileTime",
    "GetTempFileNameA", "GetTempFileNameW", "GetTempPathA", "GetTempPathW",
    "GetLocalTime", "GetSystemTime", "GetTickCount", "GetVersion", "GetVersionExA",
    "GetVersionExW", "GetWindowsDirectoryA",
    "GetWindowsDirectoryW", "GlobalAlloc", "GlobalFree", "HeapAlloc", "HeapCreate",
    "HeapDestroy", "HeapFree", "HeapReAlloc", "InitializeCriticalSection",
    "InitializeCriticalSectionAndSpinCount", "InitializeCriticalSectionEx",
    "InterlockedCompareExchange", "InterlockedDecrement", "InterlockedExchange",
    "InterlockedIncrement", "IsDebuggerPresent", "IsValidCodePage", "IsWow64Process",
    "LCMapStringEx", "LCMapStringW", "LoadLibraryA", "LoadLibraryExA",
    "LoadLibraryExW", "LoadLibraryW", "LoadResource", "LocalAlloc", "LocalFree",
    "LockResource", "MapViewOfFile", "MapViewOfFileEx", "MoveFileA", "MoveFileW",
    "MultiByteToWideChar", "OutputDebugStringA", "OutputDebugStringW",
    "QueryPerformanceCounter", "QueryPerformanceFrequency", "RaiseException", "ReadFile",
    "RtlAddFunctionTable", "RtlCaptureContext", "RtlDeleteFunctionTable",
    "RtlLookupFunctionEntry", "RtlPcToFileHeader", "RtlRestoreContext", "RtlUnwindEx",
    "RtlVirtualUnwind",
    "SetFileAttributesA", "SetFileAttributesW", "SetFilePointer", "SetHandleCount",
    "SetLastError",
    "SetUnhandledExceptionFilter", "SizeofResource", "Sleep", "TerminateProcess",
    "TlsAlloc", "TlsGetValue", "TlsSetValue", "UnhandledExceptionFilter",
    "UnmapViewOfFile", "VirtualAlloc", "VirtualFree", "VirtualProtect", "VirtualQuery",
    "GetSystemInfo", "GetNativeSystemInfo", "IsProcessorFeaturePresent", "InitializeSListHead",
    "WideCharToMultiByte", "WinExec", "WriteFile", "lstrcatA", "lstrcatW", "lstrcmpA",
    "lstrcmpW", "lstrcmpiA", "lstrcmpiW", "lstrcpyA", "lstrcpyW", "lstrlenA", "lstrlenW",
];

const NTDLL_EXPORTS: &[&str] = &[
    "CsrGetProcessId", "DbgBreakPoint", "DbgUiRemoteBreakin",
    "LdrFindEntryForAddress", "LdrGetDllHandle", "LdrGetProcedureAddress",
    "LdrLoadDll", "LdrUnloadDll",
    "NtAllocateVirtualMemory", "NtClose", "NtContinue", "NtCreateFile", "NtCreateSection",
    "NtDelayExecution", "NtFlushInstructionCache", "NtFreeVirtualMemory",
    "NtMapViewOfSection", "NtOpenFile", "NtOpenKey", "NtOpenProcess",
    "NtOpenProcessToken", "NtOpenSection", "NtOpenThread", "NtProtectVirtualMemory",
    "NtQueryAttributesFile", "NtQueryFullAttributesFile", "NtQueryInformationFile",
    "NtQueryInformationProcess", "NtQueryInformationThread", "NtQueryInformationToken",
    "NtQueryKey", "NtQueryPerformanceCounter", "NtQuerySection",
    "NtQuerySystemInformation", "NtQueryValueKey", "NtQueryVirtualMemory",
    "NtRaiseException", "NtRaiseHardError", "NtReadFile", "NtReadVirtualMemory",
    "NtResumeThread", "NtSetContextThread", "NtSetInformationProcess",
    "NtSetInformationThread", "NtSuspendThread", "NtTerminateProcess",
    "NtUnmapViewOfSection", "NtWaitForSingleObject", "NtWriteFile",
    "NtWriteVirtualMemory", "NtYieldExecution",
    "RtlAddFunctionTable", "RtlAddVectoredExceptionHandler", "RtlAllocateHeap",
    "RtlAnsiStringToUnicodeString", "RtlCaptureContext", "RtlCompareMemory",
    "RtlCompareUnicodeString", "RtlCopyUnicodeString", "RtlCreateUnicodeString",
    "RtlDeleteCriticalSection", "RtlDeleteFunctionTable", "RtlDosPathNameToNtPathName_U",
    "RtlEnterCriticalSection", "RtlEqualString", "RtlEqualUnicodeString",
    "RtlFreeAnsiString", "RtlFreeHeap", "RtlFreeUnicodeString", "RtlGetCurrentPeb",
    "RtlGetNtVersionNumbers", "RtlGetVersion", "RtlImageDirectoryEntryToData",
    "RtlImageNtHeader", "RtlInitAnsiString", "RtlInitString", "RtlInitUnicodeString",
    "RtlInitializeCriticalSection", "RtlInstallFunctionTableCallback",
    "RtlLeaveCriticalSection", "RtlLookupFunctionEntry", "RtlMoveMemory",
    "RtlNtStatusToDosError", "RtlPcToFileHeader", "RtlRaiseException", "RtlReAllocateHeap",
    "RtlRemoveVectoredExceptionHandler", "RtlRestoreContext", "RtlSizeHeap",
    "RtlUnicodeStringToAnsiString", "RtlUnwind", "RtlUnwindEx", "RtlUpcaseUnicodeChar",
    "RtlVirtualUnwind", "RtlZeroMemory",
    "ZwAllocateVirtualMemory", "ZwClose", "ZwContinue", "ZwCreateFile", "ZwCreateSection",
    "ZwDelayExecution", "ZwFlushInstructionCache", "ZwFreeVirtualMemory",
    "ZwMapViewOfSection", "ZwOpenFile", "ZwOpenKey", "ZwOpenProcess",
    "ZwOpenProcessToken", "ZwOpenSection", "ZwOpenThread", "ZwProtectVirtualMemory",
    "ZwQueryAttributesFile", "ZwQueryFullAttributesFile", "ZwQueryInformationFile",
    "ZwQueryInformationProcess", "ZwQueryInformationThread", "ZwQueryInformationToken",
    "ZwQueryKey", "ZwQueryPerformanceCounter", "ZwQuerySection",
    "ZwQuerySystemInformation", "ZwQueryValueKey", "ZwQueryVirtualMemory",
    "ZwRaiseException", "ZwRaiseHardError", "ZwReadFile", "ZwReadVirtualMemory",
    "ZwResumeThread", "ZwSetContextThread", "ZwSetInformationProcess",
    "ZwSetInformationThread", "ZwSuspendThread", "ZwTerminateProcess",
    "ZwUnmapViewOfSection", "ZwWaitForSingleObject", "ZwWriteFile",
    "ZwWriteVirtualMemory", "ZwYieldExecution",
];

/// The Windows functions with stand-ins (`win_api`), and how many
/// arguments each takes.
fn win_args(name: &str) -> Option<u32> {
    Some(match name {
        "LoadLibraryA" | "LoadLibraryW" | "GetModuleHandleA" | "GetModuleHandleW"
        | "ExitProcess" | "CloseHandle" | "FindClose" => 1,
        "GetProcAddress" => 2,
        "FindFirstFileA" | "FindFirstFileW" | "FindNextFileA" | "FindNextFileW" => 2,
        "LoadLibraryExA" | "LoadLibraryExW" | "VirtualFree" | "FlushInstructionCache" => 3,
        "VirtualProtect" | "VirtualAlloc" => 4,
        "VirtualLock" | "VirtualUnlock" => 2,
        // One processor.
        "GetProcessAffinityMask" => 3,
        "SetProcessAffinityMask" | "SetThreadAffinityMask" => 2,
        "GetLastError"
        | "GetCommandLineA"
        | "GetEnvironmentStrings"
        | "GetEnvironmentStringsA"
        | "GetEnvironmentStringsW"
        | "GetTickCount"
        | "GetProcessHeap"
        | "GetVersion"
        | "TlsAlloc"
        | "GetCurrentProcess"
        | "GetCurrentThreadId"
        | "GetCurrentProcessId" => 0,
        "FreeEnvironmentStringsA" | "FreeEnvironmentStringsW" => 1,
        "HeapCreate" | "HeapAlloc" | "HeapFree" => 3,
        "HeapReAlloc" => 4,
        "LocalAlloc" | "GlobalAlloc" | "TlsSetValue" | "FlsSetValue" | "InterlockedExchange" => 2,
        "LocalFree"
        | "GlobalFree"
        | "TlsGetValue"
        | "GetStartupInfoA"
        | "GetStartupInfoW"
        | "EncodePointer"
        | "DecodePointer"
        | "FlsAlloc"
        | "FlsFree"
        | "FlsGetValue"
        | "HeapDestroy"
        | "IsValidCodePage"
        | "GetStdHandle"
        | "GetFileType"
        | "SetHandleCount"
        | "InterlockedIncrement"
        | "InterlockedDecrement" => 1,
        "GetStringTypeW" => 4,
        "MultiByteToWideChar" | "LCMapStringW" => 6,
        "WideCharToMultiByte" => 8,
        "LCMapStringEx" => 9,
        "InterlockedCompareExchange" | "FindResourceA" | "FindResourceW" => 3,
        "LoadResource" | "SizeofResource" => 2,
        "LockResource" | "FreeResource" => 1,
        "GetModuleFileNameA" | "GetModuleFileNameW" => 3,
        "GetLongPathNameA" | "GetShortPathNameA" => 3,
        // No window; a message box answered OK (what it said kept).
        "GetActiveWindow" | "GetForegroundWindow" | "GetDesktopWindow" => 0,
        "CoCreateGuid" => 1,
        "MessageBoxA" | "MessageBoxW" => 4,
        // No network: Windows sockets not ready, none made.
        "WSAStartup" | "socket" => 2,
        "WSACleanup" | "WSAGetLastError" => 0,
        "gethostbyname" | "inet_addr" | "closesocket" => 1,
        "connect" | "send" | "recv" => 3,
        // A screen of 1024 by 768.
        "GetSystemMetrics" => 1,
        // A keyboard of 101 or 102 keys; Windows XP's version; code pages
        // 1252 and 437; no string resources of Windows'.
        "GetKeyboardType" => 1,
        "GetVersionExA" => 1,
        "GetCPInfo" => 2,
        "GetACP" | "GetOEMCP" => 0,
        "LoadStringA" | "LoadStringW" => 4,
        // The locale: US English.
        "GetThreadLocale" | "GetSystemDefaultLCID" | "GetUserDefaultLangID"
        | "GetSystemDefaultLangID" => 0,
        // The registry: an empty one.
        "RegOpenKeyExA" | "RegOpenKeyExW" => 5,
        "RegOpenKeyA" | "RegOpenKeyW" | "RegCreateKeyA" | "RegCreateKeyW" => 3,
        "RegCreateKeyExA" | "RegCreateKeyExW" => 9,
        "RegQueryValueExA" | "RegQueryValueExW" | "RegSetValueExA" | "RegSetValueExW" => 6,
        "RegCloseKey" => 1,
        "RegSetValueA" | "RegSetValueW" => 5,
        "RegQueryValueA" | "RegQueryValueW" => 4,
        "RegDeleteValueA" | "RegDeleteValueW" | "RegDeleteKeyA" | "RegDeleteKeyW" => 2,
        "CreateFileA" | "CreateFileW" => 7,
        "ReadFile" | "WriteFile" => 5,
        "SetFilePointer" | "GetTempFileNameA" | "GetTempFileNameW" => 4,
        "GetFileSize" | "GetTempPathA" | "GetTempPathW" | "CreateDirectoryA"
        | "CreateDirectoryW" | "SetFileAttributesA" | "SetFileAttributesW" | "WinExec"
        | "lstrcpyA" | "lstrcatA" | "lstrcmpA" | "lstrcmpiA" | "lstrcpyW" | "lstrcatW"
        | "lstrcmpW" | "lstrcmpiW" | "MoveFileA" | "MoveFileW" => 2,
        "DeleteFileA" | "DeleteFileW" | "lstrlenA" | "lstrlenW" | "Sleep" => 1,
        "GetCommandLineW" => 0,
        // What an MSVC program's security cookie is made from, and the
        // locks its C library sets up (they report success).
        "GetSystemTimeAsFileTime" | "QueryPerformanceCounter" | "QueryPerformanceFrequency" => 1,
        "GetLocalTime" | "GetSystemTime" => 1,
        "InitializeCriticalSectionAndSpinCount" => 2,
        "InitializeCriticalSectionEx" => 3,
        "CreateProcessA" => 10,
        "ShellExecuteA" | "ShellExecuteW" => 6,
        "CreateProcessW" => 10,
        // (A dropper looking for its running copy, telling it to go:
        // none here.)
        "FindWindowA" | "FindWindowW" => 2,
        "SendMessageA" | "SendMessageW" | "PostMessageA" | "PostMessageW" => 4,
        "GetSystemDirectoryW" | "GetWindowsDirectoryW" => 2,
        "GetSystemInfo" | "GetNativeSystemInfo" | "RtlGetVersion" | "GetVersionExW"
        | "IsProcessorFeaturePresent" | "InitializeSListHead"
        | "NtClose" | "ZwClose" | "RtlDeleteFunctionTable"
        | "UnmapViewOfFile" | "RtlFreeUnicodeString" | "RtlFreeAnsiString"
        | "RtlNtStatusToDosError" | "LdrUnloadDll" => 1,
        "GetFileSizeEx" | "IsWow64Process" | "RtlInitUnicodeString" | "RtlInitAnsiString"
        | "RtlInitString" | "NtUnmapViewOfSection" | "ZwUnmapViewOfSection"
        | "NtDelayExecution" | "ZwDelayExecution"
        | "NtQueryAttributesFile" | "ZwQueryAttributesFile"
        | "NtQueryFullAttributesFile" | "ZwQueryFullAttributesFile"
        | "NtQueryPerformanceCounter" | "ZwQueryPerformanceCounter"
        | "NtTerminateProcess" | "ZwTerminateProcess" => 2,
        "VirtualQuery" | "RtlAddFunctionTable" | "RtlGetNtVersionNumbers"
        | "NtFlushInstructionCache" | "ZwFlushInstructionCache"
        | "NtOpenSection" | "ZwOpenSection" => 3,
        "NtSetInformationThread" | "ZwSetInformationThread"
        | "NtSetInformationProcess" | "ZwSetInformationProcess"
        | "NtQuerySystemInformation" | "ZwQuerySystemInformation"
        | "NtFreeVirtualMemory" | "ZwFreeVirtualMemory"
        | "RtlDosPathNameToNtPathName_U" | "LdrLoadDll" | "LdrGetDllHandle"
        | "LdrGetProcedureAddress" => 4,
        "NtQueryInformationProcess" | "ZwQueryInformationProcess"
        | "NtQueryInformationThread" | "ZwQueryInformationThread"
        | "NtProtectVirtualMemory" | "ZwProtectVirtualMemory"
        | "NtQueryInformationFile" | "ZwQueryInformationFile"
        | "NtQuerySection" | "ZwQuerySection"
        | "MapViewOfFile" => 5,
        "NtAllocateVirtualMemory" | "ZwAllocateVirtualMemory"
        | "NtQueryVirtualMemory" | "ZwQueryVirtualMemory"
        | "NtOpenFile" | "ZwOpenFile"
        | "NtRaiseHardError" | "ZwRaiseHardError"
        | "CreateFileMappingA" | "CreateFileMappingW"
        | "MapViewOfFileEx" => 6,
        "NtCreateSection" | "ZwCreateSection" => 7,
        "NtReadFile" | "ZwReadFile" => 9,
        "NtMapViewOfSection" | "ZwMapViewOfSection" => 10,
        "NtCreateFile" | "ZwCreateFile" => 11,
        "NtYieldExecution" | "ZwYieldExecution" | "GetCurrentThread"
        | "RtlGetCurrentPeb" | "CsrGetProcessId" => 0,
        _ => return None,
    })
}

fn is_vm_sec_name(name: &str) -> bool {
    name.starts_with(".vmp")
        || matches!(
            name,
            ".vlizer" | ".rtcod" | ".themida" | ".winlice" | ".oreans"
        )
}

/// Extract PE `IMAGE_TLS_DIRECTORY` callback VAs (`DataDirectory[9]`),
/// returning `(image_base, callback_vas)`.
pub(crate) fn pe_tls_callbacks(obj: &crate::model::Obj) -> (u64, Vec<u64>) {
    use object::LittleEndian as LE;
    use object::pe;
    use object::read::pe::{ImageNtHeaders, PeFile};

    fn read_va_bytes<'a>(obj: &'a crate::model::Obj<'a>, va: u64, len: usize) -> Option<&'a [u8]> {
        let sec = obj
            .sections
            .iter()
            .find(|s| s.contents && va >= s.vma && va.saturating_add(len as u64) <= s.vma + s.data.len() as u64)?;
        let off = (va - sec.vma) as usize;
        Some(&sec.data[off..off + len])
    }

    fn of<Pe: ImageNtHeaders>(obj: &crate::model::Obj, p: &PeFile<Pe>, is_64: bool) -> (u64, Vec<u64>) {
        use object::Object;
        let base = p.relative_address_base();
        let Some(dir) = p.data_directories().get(pe::IMAGE_DIRECTORY_ENTRY_TLS) else {
            return (base, Vec::new());
        };
        let rva = dir.virtual_address.get(LE) as u64;
        if rva == 0 {
            return (base, Vec::new());
        }
        let tls_va = base.wrapping_add(rva);
        let ptr_w = if is_64 { 8usize } else { 4usize };
        let cb_field_off = if is_64 { 24usize } else { 12usize };
        let Some(tls_bytes) = read_va_bytes(obj, tls_va, cb_field_off + ptr_w) else {
            return (base, Vec::new());
        };
        let cb_table_va = if is_64 {
            crate::util::bytes::u64_le(tls_bytes, cb_field_off)
        } else {
            crate::util::bytes::u32_le(tls_bytes, cb_field_off).map(u64::from)
        }
        .unwrap_or(0);
        if cb_table_va == 0 {
            return (base, Vec::new());
        }
        let mut cbs = Vec::new();
        for i in 0..32u64 {
            let entry_va = cb_table_va.wrapping_add(i * ptr_w as u64);
            let Some(eb) = read_va_bytes(obj, entry_va, ptr_w) else {
                break;
            };
            let cb_va = if is_64 {
                crate::util::bytes::u64_le(eb, 0)
            } else {
                crate::util::bytes::u32_le(eb, 0).map(u64::from)
            }
            .unwrap_or(0);
            if cb_va == 0 {
                break;
            }
            if obj.sections.iter().any(|s| s.code && s.contains(cb_va)) {
                cbs.push(cb_va);
            }
        }
        (base, cbs)
    }

    match obj.file.as_ref() {
        Some(object::File::Pe32(p)) => of(obj, p, false),
        Some(object::File::Pe64(p)) => of(obj, p, true),
        _ => (0, Vec::new()),
    }
}

impl<'a> Machine<'a> {
    /// Another module placed where its file says (an object laid out for
    /// that address, `objlink::link_with`), its functions named by its
    /// symbols: run beside the binary (`db run`'s `against`).
    pub fn add_fixed(&mut self, o: &'a Obj<'a>, name: String) -> Result<(), String> {
        use object::{Object, ObjectSymbol};
        for s in o.sections.iter().filter(|s| s.alloc && s.size > 0) {
            let (lo, hi) = (s.vma, s.vma + s.size);
            if self.mem.regions.iter().any(|r| lo < r.1 && r.0 < hi) {
                return Err(format!("{name}: its {} at 0x{lo:x} overlaps what is there", s.name));
            }
            self.mem.regions.push((lo, hi, "library"));
        }
        if let Some(f) = o.file.as_ref() {
            for sym in f.symbols() {
                if sym.kind() == object::SymbolKind::Text
                    && sym.address() != 0
                    && let Ok(n) = sym.name()
                    && !n.is_empty()
                {
                    self.lib_names.entry(sym.address()).or_insert_with(|| n.to_string());
                }
            }
        }
        self.modules.push((o, 0, name));
        Ok(())
    }

    /// With the libraries (and their names) the binary's imports lead to:
    /// each placed at an address of its own. `link` then applies their
    /// relocations and fills their import slots.
    pub fn with_libraries(
        obj: &'a Obj<'a>,
        ctx: &'a Ctx<'a>,
        libraries: Vec<(&'a Obj<'a>, String)>,
    ) -> Result<Machine<'a>, String> {
        let conv = super::conv_of(obj).ok_or("not an architecture this can run")?;
        let bits = match obj.arch {
            crate::model::Arch::X86 => 32,
            crate::model::Arch::X86_64 => 64,
            crate::model::Arch::Aarch64 if !crate::switches::on("KIRE_EMU_AARCH64_OFF") => 64,
            crate::model::Arch::Arm if !crate::switches::on("KIRE_EMU_ARM32_OFF") => 32,
            crate::model::Arch::Mips if !crate::switches::on("KIRE_EMU_MIPS_OFF") => 32,
            crate::model::Arch::Mips => {
                return Err(
                    "only x86 (32-bit and 64-bit), AArch64 and 32-bit ARM functions run so far"
                        .into(),
                );
            }
            crate::model::Arch::RiscV64 => 64,
            crate::model::Arch::RiscV32 => 32,
            _ if crate::switches::on("KIRE_EMU_ARM32_OFF") => {
                return Err("only x86 (32-bit and 64-bit) and AArch64 functions run so far".into());
            }
            _ => {
                return Err(
                    "only x86 (32-bit and 64-bit), AArch64, 32-bit ARM, MIPS and RISC-V functions run so far"
                        .into(),
                );
            }
        };
        // (MIPS: o32 only, 32-bit; its GOT's layout for the lifter.)
        let mips_info = if obj.arch == crate::model::Arch::Mips {
            Some(super::mips::info(obj).ok_or("not a MIPS program this runs (o32, 32-bit ELF)")?)
        } else {
            None
        };
        let riscv_info = matches!(
            obj.arch,
            crate::model::Arch::RiscV32 | crate::model::Arch::RiscV64
        )
        .then(|| super::riscv::info(obj));
        if conv == Conv::GoAmd64 {
            return Err("Go's register calling convention isn't one this runs".into());
        }
        // (A PE image's sections, an LX module's objects among them, are
        // mapped by whole pages: what follows a section's last byte to
        // its page's end is there, zeros, as a loader leaves it.)
        let image = obj
            .file
            .as_ref()
            .is_some_and(|f| f.format() == object::BinaryFormat::Pe)
            && !crate::switches::on("KIRE_EMU_WHOLE_PAGES_OFF");
        let mut regions: Vec<(u64, u64, &'static str)> = obj
            .sections
            .iter()
            .filter(|s| s.alloc && s.size > 0)
            .map(|s| {
                let end = s.vma + s.size;
                let end = if image {
                    end.next_multiple_of(PAGE)
                } else {
                    end
                };
                (s.vma, end, "binary")
            })
            .collect();
        // For ELF executables and shared libraries, also map each PT_LOAD
        // segment page-rounded beside the section regions (and keep its file
        // bytes so headers and alignment padding between `.got` and `.data`
        // are backed by memory for dynamic relocations such as R_X86_64_RELATIVE).
        let mut init_segments: Vec<(u64, &'a [u8], bool)> = Vec::new();
        if !obj.relocatable
            && let Some(file) = obj.file.as_ref()
            && file.format() == object::BinaryFormat::Elf
        {
            use object::{Object, ObjectSegment};
            let from_segments = obj
                .sections
                .iter()
                .any(|s| s.index.is_none() && s.name.starts_with("segment"));
            let no_alloc_secs = !obj.sections.iter().any(|s| s.alloc && s.size > 0);
            let min_sec_vma = obj
                .sections
                .iter()
                .filter(|s| s.alloc && s.size > 0)
                .map(|s| s.vma)
                .min()
                .unwrap_or(0);
            for seg in file.segments() {
                let (v, size) = (seg.address(), seg.size());
                if size == 0 {
                    continue;
                }
                let (off, n) = seg.file_range();
                let bytes = obj
                    .data
                    .get(off as usize..(off + n) as usize)
                    .unwrap_or(&[]);
                let exec = match seg.flags() {
                    object::SegmentFlags::Elf { p_flags, .. } => p_flags.0 & 1 != 0,
                    _ => false,
                };
                let code_seg = (from_segments || no_alloc_secs) && (exec || no_alloc_secs);
                init_segments.push((v, bytes, code_seg));
                let mut seg_lo = v & !(PAGE - 1);
                let seg_hi = (v + size + PAGE - 1) & !(PAGE - 1);
                // Keep NULL (0x0) unmapped for normal function runs when the ELF's
                // allocatable sections begin above 0 (`map_segments` maps 0x0 when
                // unpacking or running full loader startup).
                if seg_lo == 0 && !no_alloc_secs && !from_segments && min_sec_vma > 0 {
                    seg_lo = min_sec_vma.min(PAGE);
                }
                if seg_lo < seg_hi {
                    regions.push((seg_lo, seg_hi, "binary"));
                }
            }
        }
        let image_end = regions.iter().map(|r| r.1).max().unwrap_or(0x1000);
        let (heap, heap_end, stack_lo, stack_top, stack_text_next, sentinel) = if bits == 32 {
            let heap = ((image_end + 0xff_ffff) & !0xff_ffff).max(0x1000_0000);
            (
                heap,
                heap + 0x1000_0000,
                0x7f00_0000,
                0x8000_0000,
                0x7fff_f000,
                0xffff_f000,
            )
        } else {
            let heap_floor = if image { 0x1_0000_0000 } else { 0x10_0000_0000 };
            let heap = ((image_end + 0xff_ffff) & !0xff_ffff).max(heap_floor);
            (
                heap,
                heap + 0x1000_0000,
                0x7fff_f000_0000,
                0x8000_0000_0000,
                0x7fff_ffff_0000,
                0xffff_ffff_ffff_f000,
            )
        };
        if heap_end > stack_lo {
            return Err("the binary leaves no room for a heap and a stack".into());
        }
        regions.push((heap, heap_end, "heap"));
        regions.push((stack_lo, stack_top, "stack"));
        // The libraries: after the heap on 32-bit x86, high on 64-bit.
        let mut modules = vec![(obj, 0u64, obj.path.clone())];
        let mut at: u64 = if bits == 32 {
            (heap_end + 0xff_ffff) & !0xff_ffff
        } else {
            0x7f00_0000_0000
        };
        for (lib, name) in libraries {
            // (MIPS: the program alone, its imports the stand-ins: the
            // lifter takes `$gp` for the program's.)
            if lib.arch != obj.arch || mips_info.is_some() {
                continue;
            }
            let mut span: Vec<(u64, u64)> = lib
                .sections
                .iter()
                .filter(|s| s.alloc && s.size > 0)
                .map(|s| (s.vma, s.vma + s.size))
                .collect();
            if !lib.relocatable
                && let Some(lfile) = lib.file.as_ref()
                && lfile.format() == object::BinaryFormat::Elf
            {
                use object::{Object, ObjectSegment};
                for seg in lfile.segments() {
                    let (v, size) = (seg.address(), seg.size());
                    if size > 0 {
                        span.push((v & !(PAGE - 1), (v + size + PAGE - 1) & !(PAGE - 1)));
                    }
                }
            }
            let (Some(lo), Some(hi)) = (
                span.iter().map(|x| x.0).min(),
                span.iter().map(|x| x.1).max(),
            ) else {
                continue;
            };
            let lo = lo & !0xfff;
            if at + (hi - lo) >= stack_lo {
                break;
            }
            let delta = at.wrapping_sub(lo);
            for (s, e) in &span {
                regions.push((s.wrapping_add(delta), e.wrapping_add(delta), "library"));
            }
            modules.push((lib, delta, name));
            at = (at + (hi - lo) + 0xffff) & !0xffff;
        }
        let thunk_base: u64 = if bits == 32 {
            0xfff0_0000
        } else {
            0xffff_ff00_0000_0000
        };
        regions.push((thunk_base, thunk_base + 0x10_0000, "thunks"));
        Ok(Machine {
            obj,
            ctx,
            modules,
            loaded_later: Vec::new(),
            thunks: Vec::new(),
            thunk_base,
            imports: HashMap::default(),
            exports: HashMap::default(),
            lib_names: HashMap::default(),
            ifuncs: BTreeSet::new(),
            ifunc_done: HashMap::default(),
            exited: None,
            stdin: Vec::new(),
            stdin_at: 0,
            brk: 0,
            fs_base: 0,
            gs_base: 0,
            files: 0,
            bits,
            arm: obj.arch == crate::model::Arch::Aarch64,
            arm32: obj.arch == crate::model::Arch::Arm,
            mips: mips_info.clone(),
            riscv: riscv_info,
            riscv_fcsr: 0,
            riscv_lr: None,
            big: mips_info.as_ref().is_some_and(|i| i.big),
            stub_single: false,
            thumb: false,
            it_queue: Default::default(),
            conv,
            regs: HashMap::default(),
            flags: None,
            temps: HashMap::default(),
            depth: 0,
            cw: 0x037f,
            mem: Memory {
                pages: Default::default(),
                regions,
                last: std::cell::Cell::new((usize::MAX, 0, 0, "")),
            },
            heap,
            heap_end,
            stack_lo,
            stack_top,
            stack_text_next,
            init_frame_sp: None,
            allocs: BTreeMap::new(),
            written: BTreeSet::new(),
            output: String::new(),
            calls: BTreeMap::new(),
            max_steps: 2_000_000,
            flags_kept_in: false,
            unset_flags_clear: false,
            tsc: 0x1_0000_0000,
            sentinel,
            stop_on_written: None,
            stop_on_written_in: Vec::new(),
            stop_on_oep_in: Vec::new(),
            k32_base: None,
            ntdll_base: None,
            k32_name: None,
            win_syscalls: HashMap::default(),
            win_sections: HashMap::default(),
            irql: 0,
            kernel_thread: 0,
            kernel_proc: 0,
            kernel_data: HashMap::default(),
            messages: Vec::new(),
            stop_at: None,
            pause_after: None,
            pause_at: Vec::new(),
            pause_from: 0,
            total_steps: 0,
            mapped_code: false,
            lenient: false,
            ticks: 0,
            trace: crate::switches::on("KIRE_EMU_TRACE"),
            trace_calls: crate::switches::on("KIRE_EMU_CALLS"),
            step_no: 0,
            watch: crate::switches::var("KIRE_EMU_WATCH").ok().and_then(|v| {
                let (a, b) = v.split_once('-')?;
                let h = |t: &str| u64::from_str_radix(t.trim().trim_start_matches("0x"), 16).ok();
                Some((h(a)?, h(b)?))
            }),
            cur_pc: 0,
            in_standin: false,
            eflags_sys: 0,
            snapshot: crate::switches::var("KIRE_EMU_SNAPSHOT").ok().and_then(|d| {
                // (At an address, or after so many instructions:
                // `KIRE_EMU_SNAPSHOT_AFTER`, the address then none.)
                let at = match crate::switches::var("KIRE_EMU_SNAPSHOT_AT") {
                    Ok(at) => u64::from_str_radix(at.trim_start_matches("0x"), 16).ok()?,
                    Err(_) if crate::switches::on("KIRE_EMU_SNAPSHOT_AFTER") => u64::MAX,
                    Err(_) => return None,
                };
                Some((d, at))
            }),
            snapshot_after: crate::switches::var("KIRE_EMU_SNAPSHOT_AFTER").ok().and_then(|n| n.parse().ok()),
            regtrace: None,
            header: None,
            segments: init_segments,
            handles: Vec::new(),
            looked_up: Vec::new(),
            vfiles: Vec::new(),
            open_files: Default::default(),
            finds: Default::default(),
            handles_given: 0,
            tls: Vec::new(),
            resources: Vec::new(),
            launched: Vec::new(),
            jni: None,
            pthread_results: HashMap::default(),
            pthread_next_tid: 1001,
            pthread_current_tid: 1,
            pthread_exited: None,
            pthread_keys: HashMap::default(),
            pthread_next_key: 1,
            elf_os: detect_elf_os(obj),
            errno_addr: 0,
            progname_addr: 0,
            rng_state: 0x243f_6a88_85a3_08d3,
            tls_blocks: HashMap::default(),
            capture_pre_error: false,
            restored_pre_error: false,
            pre_error_snap: None,
            mips_kseg_alias: obj.arch == crate::model::Arch::Mips
                && obj
                    .sections
                    .iter()
                    .any(|s| s.alloc && (0x8000_0000..0xc000_0000).contains(&s.vma)),
            mips_module_gps: Vec::new(),
            mips_fcsr: [0; 32],
            arm_vector_base: if obj.arch == crate::model::Arch::Arm {
                // Auto-enable ARM exception vector dispatch for bare-metal images
                // mapped at 0x0 or high vectors 0xFFFF_0000 (not Linux ELFs at 0x10000+).
                let has_at = |base: u64| {
                    obj.sections
                        .iter()
                        .any(|s| s.alloc && s.vma <= base && base + 0x20 <= s.vma + s.data.len() as u64)
                };
                if has_at(0x0) {
                    Some(0x0)
                } else if has_at(0xffff_0000) {
                    Some(0xffff_0000)
                } else {
                    None
                }
            } else {
                None
            },
            mmio: Vec::new(),
            mmio_scratch: HashMap::new(),
        })
    }

    /// Look up the relocated `$gp` for a MIPS code address across the main
    /// executable and all loaded shared libraries.
    pub fn mips_gp_for(&self, addr: u64) -> Option<u64> {
        self.mips_module_gps
            .iter()
            .find(|(lo, hi, _)| addr >= *lo && addr < *hi)
            .map(|(_, _, gp)| *gp)
    }

    /// Dispatch an ARM32 or Cortex-M exception through `arm_vector_base`.
    /// For classic ARM32 vectors (`0x0` / `0xFFFF_0000`), sets `lr = ret_pc`
    /// and branches in ARM state to `base + classic_off` (e.g. `0x08` for SVC).
    /// For Cortex-M (Thumb state), pushes the 8-word exception frame
    /// (`r0..r3, r12, lr, ret_pc, xpsr`), sets `lr = 0xFFFF_FFF9`, and jumps
    /// to the handler pointer stored at `base + cm_off` (e.g. `0x2C` for SVC).
    pub fn arm_exception(&mut self, classic_off: u64, cm_off: u64, ret_pc: u64) -> Result<u64, String> {
        let base = self
            .arm_vector_base
            .ok_or_else(|| "ARM exception vector base is not configured".to_string())?;
        if self.thumb {
            // Check if base + cm_off holds a Thumb vector pointer (Cortex-M).
            if let Ok(handler) = self.read_uint(base + cm_off, 4)
                && handler != 0
                && (handler & 1) == 1
            {
                let sp = (self.sp().wrapping_sub(32)) & !7;
                self.set_reg(super::arm32::SP, V::I(sp));
                let frame = [
                    as_u(self.reg(0), 4),
                    as_u(self.reg(1), 4),
                    as_u(self.reg(2), 4),
                    as_u(self.reg(3), 4),
                    as_u(self.reg(12), 4),
                    as_u(self.reg(super::arm32::LR), 4),
                    ret_pc & !1,
                    0x0100_0000, // xPSR (Thumb bit set)
                ];
                for (i, w) in frame.iter().enumerate() {
                    self.poke(sp + (i as u64) * 4, *w, 4)?;
                }
                self.set_reg(super::arm32::LR, V::I(0xffff_fff9));
                self.thumb = true;
                return Ok(handler);
            }
        }
        // Classic ARM32 vector table (branch instruction at base + classic_off).
        self.set_reg(super::arm32::LR, V::I(ret_pc));
        self.thumb = false;
        Ok(base + classic_off)
    }

    /// Unwind a Cortex-M 8-word exception return frame when branching to `EXC_RETURN` (`0xFFFF_FFFx`).
    fn arm_exc_return(&mut self) -> Result<u64, String> {
        let sp = self.sp();
        let r0 = self.read_uint(sp, 4)?;
        let r1 = self.read_uint(sp + 4, 4)?;
        let r2 = self.read_uint(sp + 8, 4)?;
        let r3 = self.read_uint(sp + 12, 4)?;
        let r12 = self.read_uint(sp + 16, 4)?;
        let lr = self.read_uint(sp + 20, 4)?;
        let ret_pc = self.read_uint(sp + 24, 4)?;
        self.set_reg(0, V::I(r0));
        self.set_reg(1, V::I(r1));
        self.set_reg(2, V::I(r2));
        self.set_reg(3, V::I(r3));
        self.set_reg(12, V::I(r12));
        self.set_reg(super::arm32::LR, V::I(lr));
        self.set_reg(super::arm32::SP, V::I(sp.wrapping_add(32)));
        self.thumb = true;
        Ok(ret_pc | 1)
    }

    /// Map an additional writable RAM/SRAM region for embedded firmware emulation.
    pub fn map_ram(&mut self, base: u64, size: u64) {
        if size > 0 {
            self.mem.regions.push((base, base.saturating_add(size), "ram"));
        }
    }

    /// Translate an address for embedded MIPS `kseg0`/`kseg1` physical aliasing.
    #[inline]
    fn translate_addr(&self, a: u64) -> u64 {
        if !self.mips_kseg_alias {
            return a;
        }
        if (0xa000_0000..0xc000_0000).contains(&a)
            && self.region(a).is_none()
            && self.region(a - 0x2000_0000).is_some()
        {
            return a - 0x2000_0000;
        }
        if (0x8000_0000..0xa000_0000).contains(&a)
            && self.region(a).is_none()
            && self.region(a + 0x2000_0000).is_some()
        {
            return a + 0x2000_0000;
        }
        a
    }

    fn ptr(&self) -> u8 {
        (self.bits / 8) as u8
    }

    /// Two addresses in the same section of the binary.
    fn same_section(&self, a: u64, b: u64) -> bool {
        self.obj
            .sections
            .iter()
            .find(|s| s.alloc && a >= s.vma && a < s.vma + s.size)
            .is_some_and(|s| b >= s.vma && b < s.vma + s.size)
    }

    pub fn region(&self, a: u64) -> Option<&'static str> {
        let rs = &self.mem.regions;
        let (n, lo, hi, kind) = self.mem.last.get();
        if n == rs.len() && a >= lo && a < hi {
            return Some(kind);
        }
        // (The first region holding it; then the part of it no earlier
        // region overlaps, around `a`, is that region's for any address.)
        let i = rs.iter().position(|(s, e, _)| a >= *s && a < *e)?;
        let (mut lo, mut hi) = (rs[i].0, rs[i].1);
        for r in &rs[..i] {
            if r.1 <= a {
                lo = lo.max(r.1);
            } else if r.0 > a {
                hi = hi.min(r.0);
            }
        }
        self.mem.last.set((rs.len(), lo, hi, rs[i].2));
        Some(rs[i].2)
    }

    fn page(&mut self, p: u64) -> Result<&mut [u8; PAGE as usize], String> {
        if !self.mem.pages.contains_key(&p) {
            let base = p * PAGE;
            if (base..base + PAGE).all(|a| self.region(a).is_none()) {
                return Err(format!("touches memory at 0x{base:x}, which isn't set up"));
            }
            let mut buf = Box::new([0u8; PAGE as usize]);
            if let Some((hb, bytes)) = self.header {
                let (lo, hi) = (hb.max(base), (hb + bytes.len() as u64).min(base + PAGE));
                if lo < hi {
                    buf[(lo - base) as usize..(hi - base) as usize]
                        .copy_from_slice(&bytes[(lo - hb) as usize..(hi - hb) as usize]);
                }
            }
            for (v, bytes, _) in &self.segments {
                let (lo, hi) = ((*v).max(base), (v + bytes.len() as u64).min(base + PAGE));
                if lo < hi {
                    buf[(lo - base) as usize..(hi - base) as usize]
                        .copy_from_slice(&bytes[(lo - v) as usize..(hi - v) as usize]);
                }
            }
            for (o, d, _) in &self.modules {
                for s in o.sections.iter().filter(|s| s.alloc && s.contents) {
                    let v = s.vma.wrapping_add(*d);
                    let (lo, hi) = (v.max(base), (v + s.data.len() as u64).min(base + PAGE));
                    if lo < hi {
                        let src = &s.data[(lo - v) as usize..(hi - v) as usize];
                        buf[(lo - base) as usize..(hi - base) as usize].copy_from_slice(src);
                    }
                }
            }
            // (The stand-ins' addresses read as a library function's code
            // would, a system call's stub (Windows XP's on 32-bit): a
            // loader that checks a function's first instructions for a
            // hook (ASProtect's, through `NtContinue`) finds one. Run, they
            // are the stand-ins.)
            if base >= self.thunk_base && base < self.thunk_base + 0x10_0000 {
                for (j, slot) in buf.chunks_mut(16).enumerate() {
                    let k = (((base - self.thunk_base) / 16) as usize + j) as u32 & 0xffff;
                    let [k0, k1, ..] = k.to_le_bytes();
                    let code: [u8; 16] = if self.bits == 32 {
                        // mov eax, k; mov edx, 0x7ffe0300; call [edx]; ret
                        [0xb8, k0, k1, 0, 0, 0xba, 0, 3, 0xfe, 0x7f, 0xff, 0x12, 0xc3, 0x90, 0x90, 0x90]
                    } else {
                        // mov r10, rcx; mov eax, k; syscall; ret
                        [0x4c, 0x8b, 0xd1, 0xb8, k0, k1, 0, 0, 0x0f, 0x05, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90]
                    };
                    slot.copy_from_slice(&code);
                }
            }
            self.mem.pages.insert(p, buf);
        }
        Ok(self.mem.pages.get_mut(&p).expect("page"))
    }

    /// Bytes at an address.
    pub fn read(&mut self, a: u64, n: usize) -> Result<Vec<u8>, String> {
        too_big(n as u64)?;
        // Check embedded MMIO peripheral stand-ins first.
        if !self.mmio.is_empty()
            && let Some(idx) = self
                .mmio
                .iter()
                .position(|r| a >= r.start && a < r.start.saturating_add(r.size))
        {
            let off = a - self.mmio[idx].start;
            let val: Option<u64> = match &mut self.mmio[idx].kind {
                MmioKind::Uart {
                    status_offset,
                    status_ready,
                    ..
                } => Some(if *status_offset == Some(off) { *status_ready } else { 0 }),
                MmioKind::Const { value, step } => {
                    let cur = *value;
                    *value = value.wrapping_add(*step);
                    Some(cur)
                }
                MmioKind::Scratch => None,
            };
            if let Some(v) = val {
                let mut b = v.to_le_bytes();
                let w = n.min(8);
                if self.big {
                    b[..w].reverse();
                }
                let mut out = vec![0u8; n];
                out[..w].copy_from_slice(&b[..w]);
                return Ok(out);
            }
            let out = (0..n)
                .map(|i| self.mmio_scratch.get(&a.wrapping_add(i as u64)).copied().unwrap_or(0))
                .collect();
            return Ok(out);
        }
        let a = self.translate_addr(a);
        let mut out = Vec::with_capacity(n);
        let mut i = 0u64;
        while i < n as u64 {
            // (A page at a time.)
            let x = a.wrapping_add(i);
            let k = (PAGE - x % PAGE).min(n as u64 - i);
            for j in 0..k {
                let y = x.wrapping_add(j);
                if self.region(y).is_none() {
                    return Err(format!("reads 0x{y:x}, which isn't set up"));
                }
            }
            let pg = self.page(x / PAGE)?;
            let o = (x % PAGE) as usize;
            out.extend_from_slice(&pg[o..o + k as usize]);
            i += k;
        }
        Ok(out)
    }

    /// Bytes written to an address.
    pub fn write(&mut self, a: u64, bytes: &[u8]) -> Result<(), String> {
        // Check embedded MMIO peripheral stand-ins first.
        if !self.mmio.is_empty()
            && let Some(idx) = self
                .mmio
                .iter()
                .position(|r| a >= r.start && a < r.start.saturating_add(r.size))
        {
            let off = a - self.mmio[idx].start;
            match &self.mmio[idx].kind {
                MmioKind::Uart { tx_offset, .. } => {
                    if off == *tx_offset
                        && let Some(&ch) = if self.big { bytes.last() } else { bytes.first() }
                        && ch != 0
                    {
                        self.output.push(ch as char);
                    }
                    return Ok(());
                }
                MmioKind::Const { .. } => return Ok(()),
                MmioKind::Scratch => {
                    for (i, &b) in bytes.iter().enumerate() {
                        self.mmio_scratch.insert(a.wrapping_add(i as u64), b);
                    }
                    return Ok(());
                }
            }
        }
        let a = self.translate_addr(a);
        // (A stand-in's write, into the register trace: `w ADDRESS BYTES`.)
        if self.in_standin
            && let Some((w, _)) = &mut self.regtrace
        {
            use std::io::Write as _;
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            let _ = writeln!(w, "w {a:x} {hex}");
        }
        if let Some((lo, hi)) = self.watch
            && a < hi
            && a.wrapping_add(bytes.len() as u64) > lo
        {
            eprintln!(
                "write 0x{a:x} ({} bytes: {}) at 0x{:x} after {} instructions",
                bytes.len(),
                bytes.iter().take(16).map(|b| format!("{b:02x}")).collect::<String>(),
                self.cur_pc,
                self.step_no
            );
        }
        for (i, b) in bytes.iter().enumerate() {
            let x = a.wrapping_add(i as u64);
            match self.region(x) {
                None => return Err(format!("writes 0x{x:x}, which isn't set up")),
                Some("binary") => {
                    self.written.insert(x);
                }
                // (Memory mapped over the program's own segments, where a
                // stub is watched for going into what it wrote: UPX maps
                // its first segment again, then fills it.)
                Some("mapped")
                    if self.stop_on_written_in.iter().any(|&(lo, hi)| x >= lo && x < hi) =>
                {
                    self.written.insert(x);
                }
                _ => {}
            }
            let pg = self.page(x / PAGE)?;
            pg[(x % PAGE) as usize] = *b;
        }
        Ok(())
    }

    /// Bytes put in memory as the loader does (not counted as written).
    pub(crate) fn poke(&mut self, a: u64, v: u64, w: u8) -> Result<(), String> {
        let mut bytes = v.to_le_bytes();
        if self.big {
            bytes[..w as usize].reverse();
        }
        for (i, b) in bytes[..w as usize].iter().enumerate() {
            let x = a.wrapping_add(i as u64);
            if self.region(x).is_none() {
                return Err(format!("a relocation at 0x{x:x}, which isn't set up"));
            }
            let pg = self.page(x / PAGE)?;
            pg[(x % PAGE) as usize] = *b;
        }
        Ok(())
    }

    /// The libraries loaded and where (the binary itself first).
    pub fn loaded(&self) -> Vec<(String, u64)> {
        self.modules
            .iter()
            .skip(1)
            .map(|(o, d, n)| {
                let lo = o
                    .sections
                    .iter()
                    .filter(|s| s.alloc && s.size > 0)
                    .map(|s| s.vma)
                    .min()
                    .unwrap_or(0);
                (n.clone(), (lo & !0xfff).wrapping_add(*d))
            })
            .collect()
    }

    /// An import no loaded library gives: its thunk's address.
    fn thunk(&mut self, name: &str) -> u64 {
        let k = match self.thunks.iter().position(|t| t == name) {
            Some(k) => k,
            None => {
                self.thunks.push(name.to_string());
                self.thunks.len() - 1
            }
        };
        self.thunk_base + 16 * k as u64
    }

    /// The stand-in a 32-bit system call names (`SYSCALL_STANDIN`): the
    /// one whose number eax holds, as the stand-ins' stubs set it.
    fn syscall_standin(&self) -> Option<String> {
        if self.bits != 32 {
            return None;
        }
        let k = as_u(self.reg(x86_rax()), 4) & 0xffff;
        self.thunks.get(k as usize).filter(|n| n.as_str() != SYSCALL_STANDIN).cloned()
    }

    /// Whether the instruction at `p`, just run, was a call: the stack's
    /// top a return address just past it.
    fn called_from(&mut self, p: u64) -> bool {
        let sp = self.sp();
        let w = self.ptr();
        match self.read_uint(sp, w) {
            Ok(r) => r > p && r <= p + 15,
            Err(_) => false,
        }
    }

    fn thunk_name(&self, a: u64) -> Option<String> {
        if a < self.thunk_base || a >= self.thunk_base + 0x10_0000 {
            return None;
        }
        self.thunks
            .get(((a - self.thunk_base) / 16) as usize)
            .cloned()
    }

    /// Where module `k`'s import `name` leads: the library the project
    /// links it to (`resolve`: module, address in its file), else a loaded
    /// library exporting that name, else a thunk.
    fn resolve_name(
        &mut self,
        k: usize,
        name: &str,
        resolve: &HashMap<(usize, String), (usize, u64)>,
    ) -> u64 {
        let bare = name.split('@').next().unwrap_or(name);
        // (A function with a stand-in runs the stand-in, not the C
        // library's code: that needs start-up a call doesn't do.)
        if stub_name(bare).is_some() {
            return self.thunk(bare);
        }
        if !resolve.contains_key(&(k, name.to_string()))
            && let Some(cell) = self.crt_data(bare)
        {
            return cell;
        }
        // The stack protector's canary where it is a variable of the C
        // library (AArch64; x86 keeps it at fs:0x28).
        if bare == "__stack_chk_guard"
            && !resolve.contains_key(&(k, name.to_string()))
            && let Ok(cell) = self.alloc(8)
            && self.write_uint(cell, CANARY, 8).is_ok()
        {
            return cell;
        }
        if let Some((j, a)) = resolve
            .get(&(k, name.to_string()))
            .or_else(|| resolve.get(&(k, bare.to_string())))
            && let Some((_, d, _)) = self.modules.get(*j)
        {
            return self.chosen(a.wrapping_add(*d));
        }
        if let Some(a) = self.exports.get(bare).copied() {
            return self.chosen(a);
        }
        self.thunk(bare)
    }

    /// A function chosen at load time (an ELF ifunc: the symbol is its
    /// resolver): the resolver run, what it returns; else as it is.
    fn chosen(&mut self, a: u64) -> u64 {
        if !self.ifuncs.contains(&a) {
            return a;
        }
        if let Some(v) = self.ifunc_done.get(&a) {
            return *v;
        }
        let r = self.call(a, &[]);
        let v = match r.stop {
            None => mask(r.ret_int, self.ptr()),
            Some(_) => self.thunk(&format!("a function chosen at load time by 0x{a:x}")),
        };
        self.ifunc_done.insert(a, v);
        v
    }

    /// Apply each loaded binary's relocations (ELF's dynamic ones, PE's
    /// base relocations where a library lies elsewhere than its file says)
    /// and fill its import slots: as a loader does before the program
    /// runs. `resolve` gives the project's links of imports to exports.
    pub fn link(&mut self, resolve: &HashMap<(usize, String), (usize, u64)>) -> Result<(), String> {
        use object::{Object, ObjectSymbol, ObjectSymbolTable};
        let modules = self.modules.clone();
        // The libraries' exports and function names.
        for (o, d, _) in modules.iter().skip(1) {
            let Some(file) = o.file.as_ref() else {
                continue;
            };
            let mut found_exports = false;
            if let Ok(ex) = file.exports() {
                for e in ex.flatten() {
                    let (object::NameOrOrdinal::Name(n), object::ExportTarget::Address { address }) =
                        (e.name(), e.target())
                    else {
                        continue;
                    };
                    let n = String::from_utf8_lossy(n).to_string();
                    let a = address.wrapping_add(*d);
                    self.exports.entry(n.clone()).or_insert(a);
                    self.lib_names.entry(a).or_insert(n);
                    found_exports = true;
                }
            }
            if !found_exports && self.mips.is_some() {
                for (n, addr) in super::mips::defined_exports(o) {
                    let a = addr.wrapping_add(*d);
                    self.exports.entry(n.clone()).or_insert(a);
                    self.lib_names.entry(a).or_insert(n);
                    found_exports = true;
                }
            }
            if !found_exports
                && o.is_elf()
                && let Some(di) = crate::model::elf_dynamic_info(o.data)
            {
                for s in di.symbols.iter().skip(1) {
                    if s.shndx == 0 || s.addr == 0 || s.name.is_empty() {
                        continue;
                    }
                    let a = s.addr.wrapping_add(*d);
                    if (s.st_info >> 4) != 0 && matches!(s.st_other & 3, 0 | 3) {
                        self.exports.entry(s.name.clone()).or_insert(a);
                    }
                    if (s.st_info & 0xf) == 2 || (s.st_info & 0xf) == 10 {
                        self.lib_names.entry(a).or_insert_with(|| s.name.clone());
                    }
                }
            }
            for s in file.dynamic_symbols() {
                // (STT_GNU_IFUNC.)
                if let object::SymbolFlags::Elf { st_info, .. } = s.flags()
                    && st_info.0 & 0xf == 10
                    && !s.is_undefined()
                {
                    self.ifuncs.insert(s.address().wrapping_add(*d));
                }
            }
            for s in file.symbols().chain(file.dynamic_symbols()) {
                if s.is_definition()
                    && s.kind() == object::SymbolKind::Text
                    && let Ok(n) = s.name()
                {
                    self.lib_names
                        .entry(s.address().wrapping_add(*d))
                        .or_insert_with(|| n.to_string());
                }
            }
        }
        // For an ELF shared library compiled with `-fPIC`, internal calls can go
        // through `@plt` to the library's own exported functions (e.g. Android `.so`
        // interposition thunks): index module 0's defined dynamic exports too so
        // `resolve_name` routes them to module 0 instead of an unimplemented thunk.
        if let Some((o0, d0, _)) = modules.first()
            && o0.is_elf()
            && let Some(file0) = o0.file.as_ref()
        {
            let mut had0 = false;
            for s in file0.dynamic_symbols() {
                had0 = true;
                if s.is_definition()
                    && s.address() != 0
                    && let Ok(n) = s.name()
                    && !n.is_empty()
                {
                    let a = s.address().wrapping_add(*d0);
                    self.exports.entry(n.to_string()).or_insert(a);
                }
            }
            if !had0 && let Some(di) = crate::model::elf_dynamic_info(o0.data) {
                for s in di.symbols.iter().skip(1) {
                    if s.shndx != 0 && s.addr != 0 && !s.name.is_empty() {
                        let a = s.addr.wrapping_add(*d0);
                        self.exports.entry(s.name.clone()).or_insert(a);
                    }
                }
            }
        }
        let w = self.ptr();
        // The thread's blocks. On RISC-V (TLS Variant I), `tp` points past the
        // TCB/`struct __pthread` (musl reads negative offsets like `tp - 0x98`),
        // so place `fs_base` in the middle of the 8 KB allocation.
        for k in 0..2 {
            let b = self.alloc(0x2000)?;
            let tp = if k == 0 && self.riscv.is_some() {
                b + 0x1000
            } else {
                b
            };
            self.poke(tp, tp, w)?;
            self.poke(
                tp + if w == 8 { 0x28 } else { 0x14 },
                CANARY & if w == 8 { u64::MAX } else { 0xffff_ffff },
                w,
            )?;
            if k == 0 && self.riscv.is_some() {
                self.poke(
                    tp - if w == 8 { 0x28 } else { 0x14 },
                    CANARY & if w == 8 { u64::MAX } else { 0xffff_ffff },
                    w,
                )?;
            }
            if k == 0 {
                self.fs_base = tp;
            } else {
                self.gs_base = tp;
            }
        }
        let mut copies: Vec<(u64, String, u64)> = Vec::new();
        let mut irels: Vec<(u64, u64)> = Vec::new();
        for (k, (o, d, _)) in modules.iter().enumerate() {
            let d = *d;
            let Some(file) = o.file.as_ref() else {
                continue;
            };
            let elf = matches!(file, object::File::Elf32(_) | object::File::Elf64(_));
            // The dynamic relocations: as `object` reads them (from the
            // section headers), or from the dynamic table where the file
            // has none over them (a packer's or protector's).
            let mut rels: Vec<DynRel> = if !elf {
                Vec::new()
            } else if let Some(relocs) = file.dynamic_relocations() {
                let dynsym = file.dynamic_symbol_table();
                relocs
                    .filter_map(|(at, r)| {
                        let object::RelocationFlags::Elf { r_type } = r.flags() else {
                            return None;
                        };
                        let sym = match r.target() {
                            object::RelocationTarget::Symbol(si) => {
                                dynsym.as_ref().and_then(|t| t.symbol_by_index(si).ok())
                            }
                            _ => None,
                        }
                        .map(|s| DynSym {
                            name: s.name().unwrap_or("").to_string(),
                            addr: s.address(),
                            undefined: s.is_undefined(),
                            weak: s.is_weak(),
                            size: s.size(),
                        });
                        Some(DynRel {
                            at,
                            t: r_type.0,
                            addend: (!r.has_implicit_addend()).then(|| r.addend()),
                            sym,
                        })
                    })
                    .collect()
            } else {
                Vec::new()
            };
            if elf && rels.is_empty() {
                rels = elf_dynamic_relocs(o);
            }
            if crate::switches::on("KIRE_EMU_TRACE") {
                eprintln!("dynamic relocations of module {k}: {}", rels.len());
            }
            {
                let x64 = self.bits == 64;
                for r in rels {
                    let t = r.t;
                    let place = r.at.wrapping_add(d);
                    let addend = match r.addend {
                        Some(a) => a,
                        None => {
                            let v = self.read_uint(place, w).unwrap_or(0);
                            sext(v, w)
                        }
                    };
                    let sym = r.sym;
                    let (relative, glob, jump, abs, copy, irel) = if self.arm {
                        // R_AARCH64_RELATIVE, GLOB_DAT, JUMP_SLOT, ABS64,
                        // COPY, IRELATIVE.
                        (1027, 1025, 1026, 257, 1024, 1032)
                    } else if self.arm32 {
                        // R_ARM_RELATIVE, GLOB_DAT, JUMP_SLOT, ABS32, COPY,
                        // IRELATIVE.
                        (23, 21, 22, 2, 20, 160)
                    } else if self.mips.is_some() {
                        // R_MIPS_REL32 (a symbol's address and the addend
                        // with a symbol, the base's without), none, JUMP_SLOT,
                        // 32, COPY, none.
                        (3, u32::MAX, 127, 2, 126, u32::MAX)
                    } else if self.riscv.is_some() {
                        // R_RISCV_RELATIVE, none, JUMP_SLOT, R_RISCV_64/32,
                        // COPY, IRELATIVE.
                        (3, u32::MAX, 5, if x64 { 2 } else { 1 }, 4, 58)
                    } else if x64 {
                        (8, 6, 7, 1, 5, 37)
                    } else {
                        (8, 6, 7, 1, 5, 42)
                    };
                    let value = |m: &mut Self| -> Option<u64> {
                        let s = sym.as_ref()?;
                        if !s.undefined {
                            return Some(s.addr.wrapping_add(d));
                        }
                        let n = s.name.clone();
                        let v = m.resolve_name(k, &n, resolve);
                        // (A weak symbol nothing defines stays 0: code
                        // tests it before calling.)
                        if s.weak && m.thunk_name(v).is_some() {
                            return Some(0);
                        }
                        if k == 0 {
                            m.imports.insert(n, v);
                        }
                        Some(v)
                    };
                    let named = sym.as_ref().is_some_and(|s| !s.name.is_empty());
                    let v = if t == relative && self.mips.is_some() && named {
                        value(self).map(|v| v.wrapping_add(addend as u64))
                    } else if t == relative {
                        Some(d.wrapping_add(addend as u64))
                    } else if t == glob || t == jump {
                        value(self)
                    } else if t == abs {
                        value(self).map(|v| v.wrapping_add(addend as u64))
                    } else if t == irel {
                        irels.push((place, d.wrapping_add(addend as u64)));
                        None
                    } else if t == copy {
                        if let Some(s) = sym.as_ref()
                            && !s.name.is_empty()
                        {
                            copies.push((place, s.name.clone(), s.size));
                        }
                        None
                    } else {
                        None
                    };
                    if let Some(v) = v {
                        self.poke(place, mask(v, w), w)?;
                    }
                }
            }
            if !elf {
                // PE: base relocations, then the import address table.
                if d != 0 {
                    for at in pe_base_relocs(file) {
                        let place = at.wrapping_add(d);
                        let v = self.read_uint(place, w)?;
                        self.poke(place, mask(v.wrapping_add(d), w), w)?;
                    }
                }
                for (slot, i) in crate::functions::import_slots(o) {
                    let v = self.resolve_name(k, &i.name, resolve);
                    if k == 0 {
                        self.imports.insert(i.name.clone(), v);
                    }
                    self.poke(slot.wrapping_add(d), mask(v, w), w)?;
                }
            }
        }
        // MIPS: relocate local GOT entries and fill global GOT entries for the
        // main executable and every loaded shared library (per-DSO `$gp` + GOT).
        if self.mips.is_some() {
            self.mips_module_gps.clear();
            for (k, (o, d, _)) in modules.iter().enumerate() {
                let d = *d;
                let Some(mi) = super::mips::info(o) else {
                    continue;
                };
                if let Some(gp) = mi.gp {
                    let lo = o
                        .sections
                        .iter()
                        .filter(|s| s.alloc)
                        .map(|s| s.vma.wrapping_add(d))
                        .min()
                        .unwrap_or(0);
                    let hi = o
                        .sections
                        .iter()
                        .filter(|s| s.alloc)
                        .map(|s| s.vma.wrapping_add(s.size).wrapping_add(d))
                        .max()
                        .unwrap_or(0);
                    if hi > lo {
                        self.mips_module_gps.push((lo, hi, gp.wrapping_add(d)));
                    }
                }
                // Local GOT entries (skipping GOT[0]/GOT[1] resolver/module slots):
                // add the DSO load bias `d` when loaded away from its link address.
                if d != 0 && mi.local_got.1 > mi.local_got.0 + 8 {
                    let mut a = mi.local_got.0 + 8;
                    while a < mi.local_got.1 {
                        let place = a.wrapping_add(d);
                        if let Ok(v) = self.read_uint(place, 4)
                            && v != 0
                        {
                            self.poke(place, mask(v.wrapping_add(d), 4), 4)?;
                        }
                        a += 4;
                    }
                }
                // Global GOT entries: own defined symbol (biased by `d`), else
                // resolve against loaded library exports or a stand-in thunk.
                for (slot, name, _) in super::mips::got_globals(o) {
                    let own = mi.got_defined.get(&slot).copied();
                    let v = match own {
                        Some(a) => a.wrapping_add(d),
                        None => {
                            let v = self.resolve_name(k, &name, resolve);
                            if k == 0 {
                                self.imports.insert(name, v);
                            }
                            v
                        }
                    };
                    self.poke(slot.wrapping_add(d), mask(v, 4), 4)?;
                }
            }
        }
        // The lazy binding resolver the dynamic linker puts in the
        // program's GOT (GOT[1] its link map, GOT[2] the resolver): a
        // stand-in, for code that calls it itself (VMProtect's loader
        // binds the functions it needs through it, by relocations of its
        // own the dynamic table doesn't list). x86-64 ELF programs.
        if self.bits == 64
            && !self.arm
            && let Some((tags, _)) = elf_dynamic_tags(self.obj.data)
            && let Some(&got) = tags.get(&3)
            && got != 0
        {
            let r = self.thunk("_dl_runtime_resolve");
            let _ = self.poke(got + 8, LINK_MAP_TOKEN, 8);
            let _ = self.poke(got + 16, r, 8);
        }
        // Functions chosen at load time (glibc's `strlen` by the processor):
        // their resolvers run, what they return put in place.
        for (place, resolver) in irels {
            let r = self.call(resolver, &[]);
            let v = match r.stop {
                None => mask(r.ret_int, w),
                Some(_) => self.thunk(&format!("a function chosen at load time by 0x{resolver:x}")),
            };
            self.poke(place, v, w)?;
        }
        self.calls.clear();
        // Copy relocations: the library's data into the binary's place.
        for (place, name, size) in copies {
            if let Some(&src) = self.exports.get(name.split('@').next().unwrap_or(&name)) {
                let b = self.read(src, size as usize)?;
                for (i, x) in b.iter().enumerate() {
                    self.poke(place + i as u64, *x as u64, 1)?;
                }
            }
        }
        Ok(())
    }

    /// A name for an address: the binary's, a library's function, an
    /// import's thunk.
    pub fn name_of(&self, a: u64) -> Option<String> {
        if let Some(n) = self.thunk_name(a) {
            return Some(n);
        }
        if let Some(n) = self.lib_names.get(&a) {
            return Some(n.clone());
        }
        if self.region(a) == Some("library") {
            // The library it lies in, and how far in.
            let (n, base) = self
                .loaded()
                .into_iter()
                .filter(|(_, b)| *b <= a)
                .max_by_key(|(_, b)| *b)?;
            let n = n.rsplit(['/', '\\']).next().unwrap_or(&n).to_string();
            return Some(format!("{n}+0x{:x}", a - base));
        }
        (self.ctx.name_at)(a)
    }

    /// Is `a` code of a loaded binary?
    fn is_code(&self, a: u64) -> bool {
        self.modules.iter().any(|(o, d, _)| {
            o.sections.iter().any(|s| {
                let v = s.vma.wrapping_add(*d);
                s.code && a >= v && a < v + s.size
            })
        })
        // (A packed ELF's segments, and code it wrote itself.)
        || self
            .segments
            .iter()
            .any(|(v, b, code)| *code && a >= *v && a < v + b.len() as u64)
        || self.written.contains(&a)
        // (Memory a packer's stub mapped or wrote a trampoline into, when
        // unpacking — including allocated stack pages.)
        || (self.stop_on_written.is_some()
            || !self.stop_on_written_in.is_empty()
            || self.mapped_code)
            && (matches!(self.region(a), Some("heap") | Some("mapped"))
                || (self.region(a) == Some("stack")
                    && self.mem.pages.contains_key(&(a / PAGE))))
    }

    /// Memory from the heap (zeroed), as a caller sets up a buffer or a
    /// string.
    /// Map the PE headers (a stub reads them, and makes them writable to
    /// mend its sections' flags).
    /// Map an ELF's loadable segments where it has no sections (UPX's
    /// packed files): their bytes where they go.
    pub fn map_segments(&mut self) {
        let Some(file) = self.obj.file.as_ref() else {
            return;
        };
        if file.format() != object::BinaryFormat::Elf {
            return;
        }
        let from_segments = self.obj.sections.iter().any(|s| s.index.is_none());
        let no_alloc_secs = !self.obj.sections.iter().any(|s| s.alloc && s.size > 0);
        if !from_segments && !no_alloc_secs && !self.mapped_code {
            return;
        }
        let need_segs = self.segments.is_empty();
        use object::{Object, ObjectSegment};
        for seg in file.segments() {
            let (v, size) = (seg.address(), seg.size());
            if size == 0 {
                continue;
            }
            if need_segs {
                let (off, n) = seg.file_range();
                let bytes = self
                    .obj
                    .data
                    .get(off as usize..(off + n) as usize)
                    .unwrap_or(&[]);
                let exec = match seg.flags() {
                    object::SegmentFlags::Elf { p_flags, .. } => p_flags.0 & 1 != 0,
                    _ => false,
                };
                let code_seg = (from_segments || no_alloc_secs) && (exec || no_alloc_secs);
                self.segments.push((v, bytes, code_seg));
            }
            let r = (v & !0xfff, (v + size + 0xfff) & !0xfff, "binary");
            if !self.mem.regions.contains(&r) {
                self.mem.regions.push(r);
            }
        }
        self.mem.last.set((usize::MAX, 0, 0, ""));
    }

    /// The dynamic linker's lazy binding (`_dl_runtime_resolve`), reached
    /// from a PLT entry: the stack holds the link map and the relocation's
    /// index, then the caller's return address. The relocation (DT_JMPREL
    /// plus 24 times the index, in memory: a loader's own may lie outside
    /// the table) names the symbol (DT_SYMTAB, DT_STRTAB); its function is
    /// put in the relocation's place and run, returning to the caller.
    fn lazy_bind(&mut self) -> Result<u64, String> {
        let (tags, _) = elf_dynamic_tags(self.obj.data).ok_or("the lazy binding resolver, in a program without a dynamic table")?;
        let (Some(&jmprel), Some(&symtab), Some(&strtab)) = (tags.get(&23), tags.get(&6), tags.get(&5)) else {
            return Err("the lazy binding resolver, in a program whose dynamic table doesn't say where its relocations or symbols are".into());
        };
        let sp = self.sp();
        let index = self.read_uint(sp + 8, 8)?;
        let rela = jmprel.wrapping_add(index.wrapping_mul(24));
        let place = self.read_uint(rela, 8)?;
        let info = self.read_uint(rela + 8, 8)?;
        let sym = symtab.wrapping_add((info >> 32).wrapping_mul(24));
        let name_off = self.read_uint(sym, 4)?;
        let name = String::from_utf8_lossy(&self.cstr(strtab.wrapping_add(name_off))?).to_string();
        if self.trace {
            eprintln!("lazy binding: relocation {index:#x} at {rela:#x}: {name}");
        }
        let v = self.resolve_name(0, &name, &HashMap::default());
        self.poke(place, v, 8)?;
        self.imports.insert(name, v);
        // (The link map and the index taken off: the function runs as if
        // called from the PLT entry's caller.)
        self.set_reg(self.sp_reg(), V::I(sp + 16));
        Ok(v)
    }

    /// The registers (the general ones, then the carry, zero, sign and
    /// overflow flags, `?` where not known) before the instruction at
    /// `pc`, one line, for tools/emucheck.
    fn regs_line(&self, pc: u64) -> String {
        let mut line = format!("{pc:x}");
        // (AArch64: x0-x30 and sp.)
        let n = if self.arm {
            32
        } else if self.bits == 64 {
            16
        } else {
            8
        };
        for r in 0..n {
            line.push_str(&format!(" {:x}", as_u(self.reg(r), 8)));
        }
        // (AArch64, with KIRE_EMU_SNAPSHOT_VECTORS: v0-v31 too, `v` and the
        // bytes as kept (whole or 8), `f` and a float kept as one.)
        if self.arm && crate::switches::on("KIRE_EMU_SNAPSHOT_VECTORS") {
            for r in 0..32u8 {
                match self.regs.get(&(super::arm64::V0 + r)) {
                    Some(V::X(x)) => line.push_str(&format!(" v{x:x}")),
                    Some(V::I(i)) => line.push_str(&format!(" v{i:x}")),
                    Some(V::F(f)) => line.push_str(&format!(" f{f:e}")),
                    None => line.push_str(" -"),
                }
            }
        }
        match &self.flags {
            Some(f) => {
                let (cf, zf, sf, of, _) = Self::flag_bits(f);
                line.push_str(&format!(" {}{}{}{}", cf as u8, zf as u8, sf as u8, of as u8));
            }
            None => line.push_str(" ????"),
        }
        line
    }

    fn trace_regs(&mut self, pc: u64) {
        let line = self.regs_line(pc);
        if let Some((w, left)) = &mut self.regtrace {
            use std::io::Write as _;
            let _ = writeln!(w, "{line}");
            *left = left.saturating_sub(1);
            if *left == 0 {
                let _ = w.flush();
                self.regtrace = None;
            }
        }
    }

    /// The machine's state into `dir`: `state.txt` (bits, the registers
    /// as `regs_line` gives them, fs and gs bases) and each region of
    /// memory as `mem-START-END.bin`; then each instruction's registers
    /// into `ours.txt`.
    fn write_snapshot(&mut self, dir: &str) -> std::io::Result<()> {
        use std::io::Write as _;
        std::fs::create_dir_all(dir)?;
        let pc_line = self.regs_line(self.snapshot_pc());
        let mut st = std::fs::File::create(format!("{dir}/state.txt"))?;
        writeln!(st, "bits {}", self.bits)?;
        if self.arm {
            writeln!(st, "arch aarch64")?;
        }
        writeln!(st, "regs {pc_line}")?;
        writeln!(st, "fs_base {:x}", self.fs_base)?;
        writeln!(st, "gs_base {:x}", self.gs_base)?;
        // (Each region's pages, in runs; of a large one (the heap, the
        // stack) only the pages used so far, the rest being zeros.)
        let regions = self.mem.regions.clone();
        let mut done: std::collections::BTreeSet<u64> = Default::default();
        for (lo, hi, kind) in regions {
            let (lo, hi) = (lo & !(PAGE - 1), hi.div_ceil(PAGE) * PAGE);
            if hi <= lo {
                continue;
            }
            let large = hi - lo > 16 << 20;
            let mut run: Option<(u64, Vec<u8>)> = None;
            let flush = |run: &mut Option<(u64, Vec<u8>)>| -> std::io::Result<()> {
                if let Some((start, bytes)) = run.take() {
                    let end = start + bytes.len() as u64;
                    std::fs::write(format!("{dir}/mem-{start:x}-{end:x}-{kind}.bin"), &bytes)?;
                }
                Ok(())
            };
            for p in lo / PAGE..hi / PAGE {
                let take = !done.contains(&p) && (!large || self.mem.pages.contains_key(&p));
                if !take {
                    flush(&mut run)?;
                    continue;
                }
                done.insert(p);
                let pg: Vec<u8> = match self.page(p) {
                    Ok(pg) => pg.to_vec(),
                    Err(_) => vec![0u8; PAGE as usize],
                };
                match &mut run {
                    Some((_, b)) => b.extend_from_slice(&pg),
                    None => run = Some((p * PAGE, pg)),
                }
            }
            flush(&mut run)?;
        }
        let steps = crate::switches::var("KIRE_EMU_SNAPSHOT_STEPS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(200_000u64);
        let f = std::fs::File::create(format!("{dir}/ours.txt"))?;
        self.regtrace = Some((std::io::BufWriter::new(f), steps));
        Ok(())
    }

    /// (The address the snapshot is taken at: the instruction running.)
    fn snapshot_pc(&self) -> u64 {
        self.cur_pc
    }

    /// What the dynamic linker runs before a program's entry: DT_INIT,
    /// then the functions DT_INIT_ARRAY lists (read from memory, where the
    /// relocations put them), each given (argc, argv, envp) with the
    /// program's name for `argv[0]`. A protector's stub runs here
    /// (VMProtect's unpacks the program before its entry). Why one
    /// stopped, if one did, and the instructions run.
    /// (And where it went into code it wrote, with `stop_on_written_in`,
    /// when it did: it stops there.)
    fn default_sp(&self) -> u64 {
        if let Some(frame) = self.init_frame_sp {
            (frame.saturating_sub(0x100)) & !0xf
        } else if self.bits == 64 {
            self.stack_top - 0x2_0000
        } else {
            self.stack_top - 0x4000
        }
    }

    /// Place the initial Linux process stack block (`argc`, `argv`, `0`,
    /// `envp`, `0`, `auxv`, `0`, `0`) below `stack_text`'s string area so
    /// both `DT_INIT` (`run_init`) and `_start` (`start`) see `argv`, `envp`
    /// and `auxv` in contiguous high stack memory.
    pub fn setup_elf_stack(&mut self, words: &[u64]) -> Result<(u64, u64, u64), String> {
        let p = self.ptr() as u64;
        let base = if self.bits == 64 {
            self.stack_top - 0x1_0000
        } else {
            self.stack_top - 0x1000
        };
        let sp = (base.saturating_sub(p * words.len() as u64)) & !0xf;
        for (i, w) in words.iter().enumerate() {
            self.poke(sp + p * i as u64, *w, p as u8)?;
        }
        self.init_frame_sp = Some(sp);
        let argc = words.first().copied().unwrap_or(0);
        let argv = sp + p;
        let envp = sp + p * (2 + argc);
        Ok((sp, argv, envp))
    }

    pub fn run_init(&mut self, name: u64) -> (Option<String>, u64, Option<u64>) {
        let (argc, argv, envp) = if let Some(sp) = self.init_frame_sp {
            let p = self.ptr() as u64;
            let ac = self.read_uint(sp, p as u8).unwrap_or(1);
            (ac, sp + p, sp + p * (2 + ac))
        } else {
            let a = match self.alloc(32) {
                Ok(a) => a,
                Err(e) => return (Some(e), 0, None),
            };
            let _ = self.poke(a, name, 8);
            let _ = self.poke(a + 8, 0, 8);
            let _ = self.poke(a + 16, 0, 8);
            (1, a, a + 16)
        };
        self.run_init_with_args(argc, argv, envp)
    }

    fn run_init_with_args(
        &mut self,
        argc: u64,
        argv: u64,
        envp: u64,
    ) -> (Option<String>, u64, Option<u64>) {
        let Some((tags, loads)) = elf_dynamic_tags(self.obj.data) else {
            return (None, 0, None);
        };
        let in_file = |a: u64| loads.iter().any(|&(v, _, n)| a >= v && a < v + n);
        let mut steps = 0;
        let mut reached = None;
        let args = [
            Arg::Int(argc as i64),
            Arg::Int(argv as i64),
            Arg::Int(envp as i64),
        ];
        let mut run = |m: &mut Self, f: u64| -> Option<String> {
            let r = m.call(f, &args);
            steps += r.steps;
            if let Some(a) = r.reached {
                reached = Some(a);
                return Some(format!(
                    "went into code it wrote, at 0x{a:x} (in the function DT_INIT gives, 0x{f:x})"
                ));
            }
            r.stop
                .map(|s| format!("{s} (in the function DT_INIT gives, 0x{f:x})"))
        };
        if let Some(&init) = tags.get(&12)
            && init != 0
            && in_file(init)
            && let Some(stop) = run(self, init)
        {
            return (Some(stop), steps, reached);
        }
        if let (Some(&at), Some(&size)) = (tags.get(&25), tags.get(&27))
            && in_file(at)
        {
            for k in 0..(size / 8).min(256) {
                let Ok(f) = self.read_uint(at + 8 * k, 8) else {
                    break;
                };
                if f == 0 || f == u64::MAX {
                    continue;
                }
                if let Some(stop) = run(self, f) {
                    if reached.is_none() {
                        self.restore_pre_error_if_any();
                    }
                    return (Some(stop), steps, reached);
                }
            }
        }
        if reached.is_none() {
            self.restore_pre_error_if_any();
        }
        (None, steps, None)
    }

    /// Start a program at `pc` as the system does: the stack holding
    /// `words` (argument count, arguments, environment, auxiliary
    /// vector), no return address.
    pub fn start(&mut self, pc: u64, words: &[u64]) -> CallResult {
        self.regs.clear();
        self.temps.clear();
        // (The flags it starts with: clear. A caller's are anything; a
        // virtual machine's entry saves them, `pushf`, and a protector's
        // junk reads them, `setno bh`.)
        self.flags = Some(FlagRec {
            op: FlagOp::Fixed,
            a: V::I(0),
            b: V::I(0),
            w: 8,
        });
        self.unset_flags_clear = true;
        self.depth = 0;
        let p = self.ptr() as u64;
        let sp = match self.init_frame_sp.take() {
            Some(frame) => frame,
            None => {
                let base = if self.bits == 64 {
                    self.stack_top - 0x1_0000
                } else {
                    self.stack_top - 0x1000
                };
                (base.saturating_sub(p * words.len() as u64)) & !0xf
            }
        };
        self.set_reg(self.sp_reg(), V::I(sp));
        // FreeBSD `_start(char **ap, void (*cleanup)(void))` receives the
        // initial stack pointer (`&argc`) in the first argument register.
        if self.elf_os == ElfOs::FreeBsd {
            if self.arm || self.arm32 {
                self.set_reg(0, V::I(sp));
                self.set_reg(1, V::I(0));
            } else if self.riscv.is_some() {
                self.set_reg(super::riscv::A0, V::I(sp));
                self.set_reg(super::riscv::A1, V::I(0));
            } else if self.bits == 64 {
                self.set_reg(super::x86::RDI, V::I(sp));
                self.set_reg(super::x86::RSI, V::I(0));
            }
        }
        if let Some(rv) = &self.riscv {
            let gp = rv.gp;
            if let Some(gp) = gp {
                self.set_reg(super::riscv::GP, V::I(gp));
            }
            self.set_reg(super::riscv::TP, V::I(self.fs_base));
        }
        for (i, w) in words.iter().enumerate() {
            if let Err(e) = self.poke(sp + p * i as u64, *w, p as u8) {
                return CallResult {
                    stop: Some(e),
                    ..Default::default()
                };
            }
        }
        self.run_from(pc, false, CallResult::default())
    }

    /// Put nul-terminated text on the high end of the stack (each call gets
    /// its own 16-byte-aligned slot, above where `start` puts `words`).
    pub fn stack_text(&mut self, t: &str) -> u64 {
        let mut b = t.as_bytes().to_vec();
        b.push(0);
        let a = self.stack_text_next;
        let step = ((b.len() as u64) + 15) & !15;
        if a + step < self.stack_top - 0x80 {
            self.stack_text_next = a + step;
        }
        for (i, &byte) in b.iter().enumerate() {
            let _ = self.poke(a + i as u64, byte as u64, 1);
        }
        a
    }

    /// A kernel32 of the emulator's in memory, for a Windows program's
    /// stub that finds kernel32 by itself (ASProtect's loader: from the
    /// address its entry returns to, 64 KB at a time down to an `MZ`, then
    /// kernel32's export table read for the functions it wants). Headers,
    /// an export table of the functions named in `KERNEL32_EXPORTS`, each
    /// leading to the emulator's stand-in (a jump to its thunk); the
    /// entry's return address inside it, as Windows has it. Nothing of
    /// Windows' own: a stand-in's address, by name, as `GetProcAddress`
    /// gives.
    fn build_fake_dll(
        &mut self,
        base: u64,
        dll_file: &str,
        exports: &[&str],
    ) -> Result<(u64, u64), String> {
        let w = self.ptr() as u64;
        let mut names: Vec<&str> = exports.to_vec();
        names.sort_unstable();
        names.dedup();
        let n = names.len() as u64;
        // Layout: headers (0x1000); the export directory, its tables and
        // names; the jumps (16 bytes each, a page further on); the slots.
        let dir = 0x1000u64;
        let funcs = dir + 40;
        let name_ptrs = funcs + 4 * n;
        let ords = name_ptrs + 4 * n;
        // The strings: the library's name, then each function's.
        let strings = ords + 2 * n;
        let mut image = vec![0u8; 0x1000];
        let mut tail: Vec<u8> = format!("{dll_file}\0").into_bytes();
        let dll_name = strings;
        let mut name_rvas = Vec::new();
        for nm in &names {
            name_rvas.push(strings + tail.len() as u64);
            tail.extend_from_slice(nm.as_bytes());
            tail.push(0);
        }
        let dir_end = strings + tail.len() as u64;
        let jumps = (dir_end + 0x1fff) & !0xfff;
        let slots = jumps + 16 * n;
        let size = (slots + w * n + 0xfff) & !0xfff;
        image.resize(size as usize, 0);
        let put = |img: &mut Vec<u8>, at: u64, v: u64, k: usize| {
            img[at as usize..at as usize + k].copy_from_slice(&v.to_le_bytes()[..k]);
        };
        // DOS and PE headers.
        image[0] = b'M';
        image[1] = b'Z';
        put(&mut image, 0x3c, 0x80, 4);
        image[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84u64;
        put(&mut image, coff, if w == 4 { 0x14c } else { 0x8664 }, 2);
        put(&mut image, coff + 2, 1, 2);
        let opt_size: u64 = if w == 4 { 0xe0 } else { 0xf0 };
        put(&mut image, coff + 16, opt_size, 2);
        put(&mut image, coff + 18, 0x2102, 2);
        let opt = coff + 20;
        put(&mut image, opt, if w == 4 { 0x10b } else { 0x20b }, 2);
        if w == 4 {
            put(&mut image, opt + 28, base, 4);
        } else {
            put(&mut image, opt + 24, base, 8);
        }
        put(&mut image, opt + 32, 0x1000, 4);
        put(&mut image, opt + 36, 0x200, 4);
        put(&mut image, opt + 56, size, 4);
        put(&mut image, opt + 60, 0x1000, 4);
        let dirs = if w == 4 { opt + 96 } else { opt + 112 };
        put(&mut image, dirs - 4, 16, 4);
        put(&mut image, dirs, dir, 4);
        put(&mut image, dirs + 4, dir_end - dir, 4);
        let sec = opt + opt_size;
        image[sec as usize..sec as usize + 5].copy_from_slice(b".text");
        put(&mut image, sec + 8, size - 0x1000, 4);
        put(&mut image, sec + 12, 0x1000, 4);
        put(&mut image, sec + 16, size - 0x1000, 4);
        put(&mut image, sec + 20, 0x1000, 4);
        put(&mut image, sec + 36, 0x6000_0020, 4);
        // The export directory.
        put(&mut image, dir + 12, dll_name, 4);
        put(&mut image, dir + 16, 1, 4);
        put(&mut image, dir + 20, n, 4);
        put(&mut image, dir + 24, n, 4);
        put(&mut image, dir + 28, funcs, 4);
        put(&mut image, dir + 32, name_ptrs, 4);
        put(&mut image, dir + 36, ords, 4);
        image[strings as usize..strings as usize + tail.len()].copy_from_slice(&tail);
        let is_ntdll = dll_file.eq_ignore_ascii_case("ntdll.dll");
        let mut ssn_by_stem: std::collections::HashMap<String, u32> =
            std::collections::HashMap::new();
        for (k, nm) in names.iter().enumerate() {
            let k64 = k as u64;
            let jump = jumps + 16 * k64;
            let slot = slots + w * k64;
            put(&mut image, funcs + 4 * k64, jump, 4);
            put(&mut image, name_ptrs + 4 * k64, name_rvas[k], 4);
            put(&mut image, ords + 2 * k64, k64, 2);
            let is_nt_sys = is_ntdll
                && w == 8
                && (nm.starts_with("Nt") || nm.starts_with("Zw"))
                && nm.as_bytes().get(2).is_some_and(|c| c.is_ascii_uppercase());
            if is_nt_sys {
                let stem = &nm[2..];
                let next_ssn = 0x0100 + ssn_by_stem.len() as u32;
                let ssn = *ssn_by_stem.entry(stem.to_string()).or_insert(next_ssn);
                // Windows x64 ntdll syscall stub:
                // 4c 8b d1             mov r10, rcx
                // b8 <ssn:u32>         mov eax, ssn
                // 0f 05                syscall
                // c3                   ret
                let stub_bytes: [u8; 11] = [
                    0x4c,
                    0x8b,
                    0xd1,
                    0xb8,
                    (ssn & 0xff) as u8,
                    ((ssn >> 8) & 0xff) as u8,
                    ((ssn >> 16) & 0xff) as u8,
                    ((ssn >> 24) & 0xff) as u8,
                    0x0f,
                    0x05,
                    0xc3,
                ];
                image[jump as usize..jump as usize + 11].copy_from_slice(&stub_bytes);
                self.win_syscalls
                    .insert(ssn, format!("Nt{stem}@{dll_file}"));
            } else {
                let at = if w == 4 {
                    image[jump as usize..jump as usize + 6]
                        .copy_from_slice(&[0x8b, 0xff, 0x55, 0x8b, 0xec, 0x5d]);
                    jump + 6
                } else {
                    jump
                };
                image[at as usize] = 0xff;
                image[at as usize + 1] = 0x25;
                let target = if w == 4 { base + slot } else { slot - (at + 6) };
                put(&mut image, at + 2, target, 4);
            }
            let t = self.thunk(&format!("{nm}@{dll_file}"));
            put(&mut image, slot, t, w as usize);
            self.lib_names
                .insert(base + jump, format!("{nm}@{dll_file}"));
        }
        self.mem.regions.push((base, base + size, "library"));
        self.write(base, &image)?;
        Ok((jumps, size))
    }

    pub fn windows_kernel32(&mut self) -> Result<(), String> {
        let w = self.ptr() as u64;
        let base: u64 = if w == 4 { 0x7c80_0000 } else { 0x7ff8_0000_0000 };
        let (jumps, _) = self.build_fake_dll(base, "KERNEL32.dll", KERNEL32_EXPORTS)?;
        self.k32_base = Some(base);
        // (The entry returns into kernel32, as on Windows: there the run
        // ends.)
        self.sentinel = base + jumps - 0x10;
        let ntdll: u64 = if w == 4 { 0x7c90_0000 } else { 0x7ff9_0000_0000 };
        let _ = self.build_fake_dll(ntdll, "ntdll.dll", NTDLL_EXPORTS)?;
        self.ntdll_base = Some(ntdll);
        Ok(())
    }

    /// The thread's and the process's blocks as Windows has them, for a
    /// Windows program's stub (they read them: the end of the SEH chain,
    /// the stack's limits, whether a debugger is there): the thread's
    /// block (32-bit at fs: the SEH chain's head 0xffffffff, the stack's
    /// top and bottom, itself at 0x18, the PEB at 0x30; 64-bit at gs:
    /// Set up kernel-mode structures (`KUSER_SHARED_DATA`, `KPCR`/`KPRCB`,
    /// `_ETHREAD`/`_EPROCESS`, and `/GS` `SecurityCookie` randomization) for
    /// a Windows `.sys` driver (`Subsystem == IMAGE_SUBSYSTEM_NATIVE`).
    pub fn windows_kernel_driver(&mut self) -> Result<(), String> {
        if crate::switches::on("KIRE_KERNEL_DRIVER_OFF") {
            return Ok(());
        }
        let w = self.ptr();
        let base = self
            .obj
            .file
            .as_ref()
            .map(|f| {
                use object::Object;
                f.relative_address_base()
            })
            .unwrap_or(0);

        // Randomize default `/GS` `__security_cookie` via PE LoadConfig so
        // drivers' `__security_init_cookie` check (`cookie == 0 || cookie == DEFAULT`)
        // does not trigger `__fastfail(6)`.
        let d = self.obj.data;
        if d.len() >= 0x40 && &d[..2] == b"MZ" {
            let pe = u32::from_le_bytes([d[0x3c], d[0x3d], d[0x3e], d[0x3f]]) as usize;
            if pe + 24 <= d.len() && &d[pe..pe + 4] == b"PE\0\0" {
                let opt = pe + 24;
                if opt + 120 <= d.len() {
                    let magic = u16::from_le_bytes([d[opt], d[opt + 1]]);
                    let plus = magic == 0x20b;
                    let ndirs_off = opt + if plus { 108 } else { 92 };
                    let dirs_off = opt + if plus { 112 } else { 96 };
                    let ndirs = u32::from_le_bytes(
                        d[ndirs_off..ndirs_off + 4].try_into().unwrap_or([0; 4]),
                    ) as usize;
                    if ndirs > 10 && dirs_off + 88 <= d.len() {
                        let lc_rva = u32::from_le_bytes(
                            d[dirs_off + 80..dirs_off + 84].try_into().unwrap_or([0; 4]),
                        ) as u64;
                        let lc_sz = u32::from_le_bytes(
                            d[dirs_off + 84..dirs_off + 88].try_into().unwrap_or([0; 4]),
                        ) as u64;
                        let cookie_off = if plus { 0x58 } else { 0x3c };
                        if lc_rva != 0 && lc_sz >= cookie_off + w as u64 {
                            let cookie_ptr = self
                                .read_uint(base + lc_rva + cookie_off, w)
                                .unwrap_or(0);
                            if cookie_ptr != 0 && self.region(cookie_ptr) == Some("binary") {
                                let cur = self.read_uint(cookie_ptr, w).unwrap_or(0);
                                if cur == 0
                                    || cur == 0x0000_2b99_2ddf_a232
                                    || cur == 0xbb40_e64e
                                {
                                    let fresh = if w == 8 {
                                        0x0000_5a4d_1337_c0de
                                    } else {
                                        0x5a4d_c0de
                                    };
                                    let _ = self.poke(cookie_ptr, fresh, w);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Map KUSER_SHARED_DATA (`0xfffff780_00000000` on x64, `0xffdf0000` on x86).
        let kuser: u64 = if w == 8 {
            0xffff_f780_0000_0000
        } else {
            0xffdf_0000
        };
        if !self
            .mem
            .regions
            .iter()
            .any(|&(lo, hi, _)| kuser < hi && lo < kuser + PAGE)
        {
            self.mem.regions.push((kuser, kuser + PAGE, "kernel"));
        }
        let _ = self.poke(kuser + 0x004, 0x0fa0_0000, 4);
        let _ = self.poke(kuser + 0x008, 100_000_000, 8);
        let _ = self.poke(kuser + 0x014, 0x01db_0000_0000_0000, 8);
        let _ = self.poke(kuser + 0x26c, 10, 4);
        let _ = self.poke(kuser + 0x270, 0, 4);
        let _ = self.poke(kuser + 0x320, 10_000, 8);

        // Allocate fake _ETHREAD, _EPROCESS, and KPRCB and wire KPCR (`gs:` / `fs:`).
        let ethread = self.alloc(0x800)?;
        let eproc = self.alloc(0x800)?;
        let prcb = self.alloc(0x1000)?;
        self.kernel_thread = ethread;
        self.kernel_proc = eproc;
        if w == 8 {
            let _ = self.poke(self.gs_base + 0x18, self.gs_base, 8);
            let _ = self.poke(self.gs_base + 0x20, prcb, 8);
            let _ = self.poke(self.gs_base + 0x180, prcb, 8);
            let _ = self.poke(self.gs_base + 0x188, ethread, 8);
            let _ = self.poke(ethread + 0x220, eproc, 8);
        } else {
            let _ = self.poke(self.fs_base + 0x1c, self.fs_base, 4);
            let _ = self.poke(self.fs_base + 0x20, prcb, 4);
            let _ = self.poke(self.fs_base + 0x124, ethread, 4);
            let _ = self.poke(ethread + 0x150, eproc, 4);
        }
        Ok(())
    }

    /// Windows user-mode TEB (`fs:` on 32-bit, `gs:` on 64-bit: SEH chain,
    /// program's base address, no global flags).
    pub fn windows_blocks(&mut self) -> Result<(), String> {
        let w = self.ptr();
        let (base, entry) = self
            .obj
            .file
            .as_ref()
            .map(|f| {
                use object::Object;
                (f.relative_address_base(), f.entry())
            })
            .unwrap_or((0, 0));
        let peb = self.alloc(0x1000)?;
        let ldr_buf = self.alloc(0x1000)?;
        let proc_params = self.alloc(0x400)?;
        let proc_heap = self.alloc(0x100)?;
        let stack_lo = self.stack_lo;

        let own_full = self.own_path();
        let own_base = own_full
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("program.exe")
            .to_string();
        let img_end = self
            .obj
            .sections
            .iter()
            .filter(|s| s.alloc)
            .map(|s| s.end())
            .max()
            .unwrap_or(base + 0x10000);
        let img_size = img_end.saturating_sub(base).max(0x1000) as u32;

        let mut str_cur = ldr_buf + 0x600;
        let mut put_ustr = |m: &mut Self, us_at: u64, s: &str| -> Result<(), String> {
            let utf16: Vec<u16> = s.encode_utf16().collect();
            let byte_len = (utf16.len() * 2) as u64;
            let buf = str_cur;
            str_cur += byte_len + 2;
            for (i, ch) in utf16.iter().enumerate() {
                m.poke(buf + (i * 2) as u64, *ch as u64, 2)?;
            }
            m.poke(buf + byte_len, 0, 2)?;
            m.poke(us_at, byte_len, 2)?;
            m.poke(us_at + 2, byte_len + 2, 2)?;
            m.poke(us_at + w as u64, buf, w)?;
            Ok(())
        };

        let ntdll_base = self
            .ntdll_base
            .unwrap_or(if w == 4 { 0x7c90_0000 } else { 0x7ff9_0000_0000 });
        let k32_base = self
            .k32_base
            .unwrap_or(if w == 4 { 0x7c80_0000 } else { 0x7ff8_0000_0000 });
        let mods: [(u64, u64, u32, &str, &str); 3] = [
            (base, entry, img_size, &own_full, &own_base),
            (
                ntdll_base,
                0,
                0x40000,
                "C:\\WINDOWS\\SYSTEM32\\ntdll.dll",
                "ntdll.dll",
            ),
            (
                k32_base,
                0,
                0x40000,
                "C:\\WINDOWS\\SYSTEM32\\KERNEL32.DLL",
                "KERNEL32.DLL",
            ),
        ];
        let ldr = ldr_buf;
        let e0 = ldr_buf + 0x100;
        let stride = 0x100u64;
        let entries = [e0, e0 + stride, e0 + 2 * stride];

        if w == 4 {
            let teb = self.fs_base;
            self.poke(teb, 0xffff_ffff, 4)?;
            self.poke(teb + 4, self.stack_top, 4)?;
            self.poke(teb + 8, stack_lo, 4)?;
            self.poke(teb + 0x18, teb, 4)?;
            self.poke(teb + 0x30, peb, 4)?;
            self.poke(peb + 2, 0, 1)?;
            self.poke(peb + 8, base, 4)?;
            self.poke(peb + 0x0c, ldr, 4)?;
            self.poke(peb + 0x10, proc_params, 4)?;
            self.poke(peb + 0x18, proc_heap, 4)?;
            self.poke(peb + 0x68, 0, 4)?;
            self.poke(peb + 0xa4, 5, 4)?;
            self.poke(peb + 0xa8, 1, 4)?;
            self.poke(peb + 0xac, 2600, 2)?;
            self.poke(peb + 0xb0, 2, 4)?;
            put_ustr(self, proc_params + 0x38, &own_full)?;
            put_ustr(self, proc_params + 0x40, &own_full)?;

            self.poke(ldr, 0x30, 4)?;
            self.poke(ldr + 4, 1, 1)?;
            for (list_off, link_off, idxs) in [
                (0x0cu64, 0x00u64, &[0usize, 1, 2][..]),
                (0x14u64, 0x08u64, &[0usize, 1, 2][..]),
                (0x1cu64, 0x10u64, &[1usize, 2][..]),
            ] {
                let head = ldr + list_off;
                let first = entries[idxs[0]] + link_off;
                let last = entries[*idxs.last().expect("non-empty")] + link_off;
                self.poke(head, first, 4)?;
                self.poke(head + 4, last, 4)?;
                for (pos, &ix) in idxs.iter().enumerate() {
                    let cur = entries[ix] + link_off;
                    let next = if pos + 1 < idxs.len() {
                        entries[idxs[pos + 1]] + link_off
                    } else {
                        head
                    };
                    let prev = if pos > 0 {
                        entries[idxs[pos - 1]] + link_off
                    } else {
                        head
                    };
                    self.poke(cur, next, 4)?;
                    self.poke(cur + 4, prev, 4)?;
                }
            }
            for (i, (mbase, mentry, msize, full, short)) in mods.iter().enumerate() {
                let e = entries[i];
                self.poke(e + 0x18, *mbase, 4)?;
                self.poke(e + 0x1c, *mentry, 4)?;
                self.poke(e + 0x20, *msize as u64, 4)?;
                put_ustr(self, e + 0x24, full)?;
                put_ustr(self, e + 0x2c, short)?;
            }

            // The shared page (KUSER_SHARED_DATA) where the stack has it
            // free: Windows XP's version, and its system call, which the
            // stand-ins' stubs call (ASProtect runs copies of them).
            let shared = 0x7ffe_0000;
            if self.region(shared).is_some() && self.region(shared + 0x400).is_some() {
                let call = self.thunk(SYSCALL_STANDIN);
                self.poke(shared + 0x26c, 5, 4)?;
                self.poke(shared + 0x270, 1, 4)?;
                self.poke(shared + 0x300, call, 4)?;
            }
        } else {
            let teb = self.gs_base;
            let teb_stack_base = self.stack_top.min(0x7fff_fffe_f000);
            self.poke(teb + 8, teb_stack_base, 8)?;
            self.poke(teb + 0x10, stack_lo, 8)?;
            self.poke(teb + 0x30, teb, 8)?;
            self.poke(teb + 0x60, peb, 8)?;
            self.poke(peb + 2, 0, 1)?;
            self.poke(peb + 0x10, base, 8)?;
            self.poke(peb + 0x18, ldr, 8)?;
            self.poke(peb + 0x20, proc_params, 8)?;
            self.poke(peb + 0x30, proc_heap, 8)?;
            self.poke(peb + 0xbc, 0, 4)?;
            self.poke(peb + 0x118, 10, 4)?;
            self.poke(peb + 0x11c, 0, 4)?;
            self.poke(peb + 0x120, 19045, 2)?;
            self.poke(peb + 0x124, 2, 4)?;
            put_ustr(self, proc_params + 0x60, &own_full)?;
            put_ustr(self, proc_params + 0x70, &own_full)?;

            self.poke(ldr, 0x58, 4)?;
            self.poke(ldr + 4, 1, 1)?;
            for (list_off, link_off, idxs) in [
                (0x10u64, 0x00u64, &[0usize, 1, 2][..]),
                (0x20u64, 0x10u64, &[0usize, 1, 2][..]),
                (0x30u64, 0x20u64, &[1usize, 2][..]),
            ] {
                let head = ldr + list_off;
                let first = entries[idxs[0]] + link_off;
                let last = entries[*idxs.last().expect("non-empty")] + link_off;
                self.poke(head, first, 8)?;
                self.poke(head + 8, last, 8)?;
                for (pos, &ix) in idxs.iter().enumerate() {
                    let cur = entries[ix] + link_off;
                    let next = if pos + 1 < idxs.len() {
                        entries[idxs[pos + 1]] + link_off
                    } else {
                        head
                    };
                    let prev = if pos > 0 {
                        entries[idxs[pos - 1]] + link_off
                    } else {
                        head
                    };
                    self.poke(cur, next, 8)?;
                    self.poke(cur + 8, prev, 8)?;
                }
            }
            for (i, (mbase, mentry, msize, full, short)) in mods.iter().enumerate() {
                let e = entries[i];
                self.poke(e + 0x30, *mbase, 8)?;
                self.poke(e + 0x38, *mentry, 8)?;
                self.poke(e + 0x40, *msize as u64, 4)?;
                put_ustr(self, e + 0x48, full)?;
                put_ustr(self, e + 0x58, short)?;
            }
            let shared = 0x7ffe_0000u64;
            if self.region(shared).is_none() {
                self.mem.regions.push((shared, shared + 0x1000, "library"));
            }
            self.poke(shared + 0x260, 19045, 4)?;
            self.poke(shared + 0x26c, 10, 4)?;
            self.poke(shared + 0x270, 0, 4)?;
        }
        Ok(())
    }

    pub fn map_headers(&mut self) {
        let Some(file) = self.obj.file.as_ref() else {
            return;
        };
        if file.format() != object::BinaryFormat::Pe {
            return;
        }
        use object::Object;
        let base = file.relative_address_base();
        let first = self
            .obj
            .sections
            .iter()
            .filter(|s| s.alloc && s.size > 0)
            .map(|s| s.vma)
            .min()
            .unwrap_or(base + PAGE);
        if first <= base {
            return;
        }
        let n = ((first - base) as usize).min(self.obj.data.len());
        self.header = Some((base, &self.obj.data[..n]));
        self.mem.regions.push((base, first, "binary"));
    }

    /// The Windows functions a packer's stub calls, with stand-ins:
    /// whether `name` is one, run.
    /// (`win_api_inner`, with what it writes in memory put in the register
    /// trace, for tools/emucheck: Unicorn hasn't the stand-ins.)
    fn win_api(&mut self, name: &str, tail: bool) -> Result<bool, String> {
        let was = std::mem::replace(&mut self.in_standin, true);
        let r = self.win_api_inner(name, tail);
        self.in_standin = was;
        r
    }

    fn win_api_inner(&mut self, name: &str, tail: bool) -> Result<bool, String> {
        let stripped = name.strip_prefix("__imp_").unwrap_or(name);
        let stripped = stripped
            .strip_prefix('@')
            .filter(|_| self.bits == 32)
            .unwrap_or(stripped);
        let bare = stripped.split('@').next().unwrap_or(stripped);
        let bare = bare
            .strip_prefix('_')
            .filter(|_| self.bits == 32 && !is_kernel_cdecl_32(bare))
            .unwrap_or(bare);
        if os2_args(bare).is_some() {
            return self.os2_api(bare, tail);
        }
        if kernel_args(bare).is_some() {
            return self.kernel_api(bare, name, tail);
        }
        if win_args(bare).is_none() {
            // (Any other Windows function, when lenient: nothing done, 0
            // returned, its arguments taken as its prototype says.)
            if self.lenient && self.lenient_args(name).is_some() {
                self.ret_int(0);
                return Ok(true);
            }
            return Ok(false);
        }
        let mut r = self.arg_reader(tail);
        let wide = bare.ends_with('W');
        let text = |m: &mut Self, a: u64| -> Result<String, String> {
            if wide {
                let mut out = Vec::new();
                for i in 0..1024u64 {
                    let c = m.read_uint(a + 2 * i, 2)? as u16;
                    if c == 0 {
                        break;
                    }
                    out.push(c);
                }
                Ok(String::from_utf16_lossy(&out))
            } else {
                Ok(String::from_utf8_lossy(&m.cstr(a)?).into_owned())
            }
        };
        let handle_base: u64 = if self.bits == 32 {
            0x7d00_0000
        } else {
            0x7ffe_0000_0000
        };
        let base = self.header.map(|h| h.0).unwrap_or_else(|| {
            self.obj.sections.iter().map(|s| s.vma).min().unwrap_or(0) & !0xffff
        });
        match bare {
            "LoadLibraryA" | "LoadLibraryW" | "LoadLibraryExA" | "LoadLibraryExW"
            | "GetModuleHandleA" | "GetModuleHandleW" => {
                let a = self.arg_int(&mut r)?;
                let a = mask(a, self.ptr());
                if a == 0 {
                    self.ret_int(base);
                    return Ok(true);
                }
                let n = text(self, a)?;
                let n = if n.contains('.') {
                    n
                } else {
                    format!("{n}.dll")
                };
                // (kernel32 / ntdll where `windows_kernel32` put them: their images.)
                if let Some(k32) = self.k32_base
                    && n.rsplit(['\\', '/']).next().is_some_and(|f| f.eq_ignore_ascii_case("kernel32.dll"))
                {
                    if self.k32_name.is_none() {
                        self.k32_name = Some(n.clone());
                    }
                    self.ret_int(k32);
                    return Ok(true);
                }
                if let Some(ntdll) = self.ntdll_base
                    && n.rsplit(['\\', '/']).next().is_some_and(|f| f.eq_ignore_ascii_case("ntdll.dll"))
                {
                    self.ret_int(ntdll);
                    return Ok(true);
                }
                let mut is_new = false;
                let k = match self.handles.iter().position(|h| h.eq_ignore_ascii_case(&n)) {
                    Some(k) => k,
                    None => {
                        is_new = true;
                        self.handles.push(n.clone());
                        self.handles.len() - 1
                    }
                };
                if self.trace_calls {
                    eprintln!("  {bare}({n:?})");
                }
                let h = handle_base + 0x10_0000 * k as u64;
                if is_new && self.k32_base.is_some() {
                    let short = n.rsplit(['\\', '/']).next().unwrap_or(&n);
                    let exps: &[&str] = if short.eq_ignore_ascii_case("kernelbase.dll") {
                        KERNEL32_EXPORTS
                    } else if short.eq_ignore_ascii_case("advapi32.dll") {
                        &[
                            "AdjustTokenPrivileges", "CloseServiceHandle", "CryptAcquireContextA",
                            "CryptAcquireContextW", "CryptGenRandom", "CryptReleaseContext",
                            "GetTokenInformation", "GetUserNameA", "GetUserNameW",
                            "LookupPrivilegeValueA", "LookupPrivilegeValueW", "OpenProcessToken",
                            "OpenSCManagerA", "OpenSCManagerW", "RegCloseKey", "RegCreateKeyA",
                            "RegCreateKeyExA", "RegCreateKeyExW", "RegCreateKeyW", "RegDeleteKeyA",
                            "RegDeleteKeyW", "RegDeleteValueA", "RegDeleteValueW", "RegOpenKeyA",
                            "RegOpenKeyExA", "RegOpenKeyExW", "RegOpenKeyW", "RegQueryValueA",
                            "RegQueryValueExA", "RegQueryValueExW", "RegQueryValueW",
                            "RegSetValueA", "RegSetValueExA", "RegSetValueExW", "RegSetValueW",
                        ]
                    } else if short.eq_ignore_ascii_case("user32.dll") {
                        &[
                            "FindWindowA", "FindWindowW", "GetActiveWindow", "GetDesktopWindow",
                            "GetForegroundWindow", "GetSystemMetrics", "LoadStringA",
                            "LoadStringW", "MessageBoxA", "MessageBoxW", "PostMessageA",
                            "PostMessageW", "SendMessageA", "SendMessageW", "wsprintfA",
                            "wsprintfW",
                        ]
                    } else {
                        &[]
                    };
                    let _ = self.build_fake_dll(h, short, exps);
                }
                self.ret_int(h);
            }
            "GetProcAddress" => {
                let h = mask(self.arg_int(&mut r)?, self.ptr());
                let f = mask(self.arg_int(&mut r)?, self.ptr());
                // (A library the program loaded from a file it wrote: its
                // own function.)
                if let Some((_, ex)) = self.loaded_later.iter().find(|x| x.0 == h)
                    && f >= 0x10000
                {
                    let ex = ex.clone();
                    let func = String::from_utf8_lossy(&self.cstr(f)?).into_owned();
                    self.ret_int(ex.get(&func).copied().unwrap_or(0));
                    return Ok(true);
                }
                let lib = if Some(h) == self.k32_base {
                    Some(self.k32_name.clone().unwrap_or_else(|| "KERNEL32.dll".to_string()))
                } else if Some(h) == self.ntdll_base {
                    Some("ntdll.dll".to_string())
                } else {
                    None
                };
                let lib = lib.unwrap_or_else(|| {
                    h.checked_sub(handle_base)
                        .filter(|d| d % 0x10_0000 == 0)
                        .map(|d| (d / 0x10_0000) as usize)
                        .and_then(|k| self.handles.get(k).cloned())
                        .unwrap_or_else(|| format!("0x{h:x}"))
                });
                let func = if f < 0x10000 {
                    format!("#{f}")
                } else {
                    String::from_utf8_lossy(&self.cstr(f)?).into_owned()
                };
                let t = self.thunk(&format!("{func}@{lib}"));
                if !self.looked_up.iter().any(|x| x.2 == t) {
                    self.looked_up.push((lib, func, t));
                }
                self.ret_int(t);
            }
            "VirtualProtect" => {
                let _a = self.arg_int(&mut r)?;
                let _n = self.arg_int(&mut r)?;
                let _p = self.arg_int(&mut r)?;
                let old = mask(self.arg_int(&mut r)?, self.ptr());
                if old != 0 {
                    self.write_uint(old, 0x40, 4)?;
                }
                self.ret_int(1);
            }
            // As Windows does it: whole pages, 64 KB apart, zeros; an
            // address asked for where there is memory (committing what was
            // reserved) is given back.
            "VirtualAlloc" => {
                let want = mask(self.arg_int(&mut r)?, self.ptr());
                let n = mask(self.arg_int(&mut r)?, self.ptr());
                if want != 0 && self.region(want).is_some() {
                    self.ret_int(want & !(PAGE - 1));
                    return Ok(true);
                }
                let n = (n.clamp(1, 1 << 26) + PAGE - 1) & !(PAGE - 1);
                self.heap = (self.heap + 0xffff) & !0xffff;
                let a = self.alloc(n)?;
                self.heap = (self.heap + PAGE - 1) & !(PAGE - 1);
                self.ret_int(a);
            }
            "VirtualFree"
            | "VirtualLock"
            | "VirtualUnlock"
            | "FlushInstructionCache"
            | "CreateDirectoryA"
            | "DeleteFileA"
            | "SetFileAttributesA"
            | "CreateDirectoryW"
            | "DeleteFileW"
            | "SetFileAttributesW"
            | "Sleep" => self.ret_int(1),
            "GetLastError" => self.ret_int(0),
            "GetTickCount" => self.ret_int(0x1000),
            // A time and a counter that move on (the security cookie is
            // made from them).
            "GetSystemTimeAsFileTime" | "QueryPerformanceCounter" | "QueryPerformanceFrequency" => {
                let at = mask(self.arg_int(&mut r)?, self.ptr());
                self.ticks += 1;
                let v: u64 = match bare {
                    // 2026-01-01, then a tenth of a microsecond more each call.
                    "GetSystemTimeAsFileTime" => 0x01dc_7a7f_1f0f_8000 + self.ticks,
                    "QueryPerformanceFrequency" => 10_000_000,
                    _ => 0x0000_0123_4567_0000 + self.ticks * 977,
                };
                if at != 0 {
                    self.write_uint(at, v, 8)?;
                }
                self.ret_int(1);
            }
            // SYSTEMTIME: 2026-01-01 (a Thursday) at noon, as the file
            // times say; local time the same (UTC).
            "GetLocalTime" | "GetSystemTime" => {
                let at = mask(self.arg_int(&mut r)?, self.ptr());
                self.ticks += 1;
                for (k, v) in [2026u64, 1, 4, 1, 12, 0, 0, 0].iter().enumerate() {
                    self.write_uint(at + 2 * k as u64, *v, 2)?;
                }
                self.ret_int(0);
            }
            "InitializeCriticalSectionAndSpinCount" | "InitializeCriticalSectionEx" => {
                for _ in 0..win_args(bare).unwrap_or(0) {
                    self.arg_int(&mut r)?;
                }
                self.ret_int(1);
            }
            // The heap: what `alloc` gives; one heap's handle for all.
            "GetProcessHeap" | "HeapCreate" => {
                for _ in 0..win_args(bare).unwrap_or(0) {
                    self.arg_int(&mut r)?;
                }
                self.ret_int(0x50000);
            }
            "HeapAlloc" | "LocalAlloc" | "GlobalAlloc" => {
                if bare == "HeapAlloc" {
                    self.arg_int(&mut r)?;
                }
                let _flags = self.arg_int(&mut r)?;
                let n = mask(self.arg_int(&mut r)?, self.ptr());
                let a = self.alloc(n.clamp(1, 1 << 26))?;
                self.ret_int(a);
            }
            "HeapReAlloc" => {
                let _h = self.arg_int(&mut r)?;
                let _flags = self.arg_int(&mut r)?;
                let old = mask(self.arg_int(&mut r)?, self.ptr());
                let n = mask(self.arg_int(&mut r)?, self.ptr()).clamp(1, 1 << 26);
                let a = self.alloc(n)?;
                // (As much of the old block as there is, up to the new size.)
                let mut k = n;
                while k > 0 {
                    if let Ok(b) = self.read(old, k as usize) {
                        self.write(a, &b)?;
                        break;
                    }
                    k /= 2;
                }
                self.ret_int(a);
            }
            "HeapFree" => {
                for _ in 0..3 {
                    self.arg_int(&mut r)?;
                }
                self.ret_int(1);
            }
            "LocalFree" | "GlobalFree" => {
                self.arg_int(&mut r)?;
                self.ret_int(0);
            }
            "GetVersion" => self.ret_int(0x0a28_0105),
            "GetCurrentProcess" => self.ret_int(if self.bits == 32 {
                0xffff_ffff
            } else {
                u64::MAX
            }),
            "GetCurrentThreadId" | "GetCurrentProcessId" => self.ret_int(0x100),
            "GetStartupInfoA" | "GetStartupInfoW" => {
                let a = mask(self.arg_int(&mut r)?, self.ptr());
                let n = if self.bits == 32 { 68 } else { 104 };
                let mut b = vec![0u8; n];
                b[0] = n as u8;
                self.write(a, &b)?;
                self.ret_int(0);
            }
            // (Pointers kept encoded by the C library: as they are.)
            "EncodePointer" | "DecodePointer" => {
                let v = mask(self.arg_int(&mut r)?, self.ptr());
                self.ret_int(v);
            }
            "InterlockedIncrement" | "InterlockedDecrement" => {
                let a = mask(self.arg_int(&mut r)?, self.ptr());
                let v = self.read_uint(a, 4)?;
                let v = mask(
                    if bare == "InterlockedIncrement" {
                        v.wrapping_add(1)
                    } else {
                        v.wrapping_sub(1)
                    },
                    4,
                );
                self.write_uint(a, v, 4)?;
                self.ret_int(v);
            }
            "InterlockedExchange" => {
                let a = mask(self.arg_int(&mut r)?, self.ptr());
                let v = mask(self.arg_int(&mut r)?, 4);
                let old = self.read_uint(a, 4)?;
                self.write_uint(a, v, 4)?;
                self.ret_int(old);
            }
            "InterlockedCompareExchange" => {
                let a = mask(self.arg_int(&mut r)?, self.ptr());
                let v = mask(self.arg_int(&mut r)?, 4);
                let cmp = mask(self.arg_int(&mut r)?, 4);
                let old = self.read_uint(a, 4)?;
                if old == cmp {
                    self.write_uint(a, v, 4)?;
                }
                self.ret_int(old);
            }
            // Fiber-local slots: as thread-local ones.
            "FlsAlloc" => {
                self.arg_int(&mut r)?;
                self.tls.push(0);
                self.ret_int(self.tls.len() as u64 - 1);
            }
            "FlsGetValue" => {
                let k = mask(self.arg_int(&mut r)?, 4) as usize;
                self.ret_int(self.tls.get(k).copied().unwrap_or(0));
            }
            "FlsSetValue" => {
                let k = mask(self.arg_int(&mut r)?, 4) as usize;
                let v = mask(self.arg_int(&mut r)?, self.ptr());
                // (An index no `TlsAlloc` gives: fails, as Windows does.)
                if k >= 1088 {
                    self.ret_int(0);
                    return Ok(true);
                }
                if k >= self.tls.len() {
                    self.tls.resize(k + 1, 0);
                }
                self.tls[k] = v;
                self.ret_int(1);
            }
            // The program's own resources (where it keeps a payload): a
            // handle each, the data where the image has it.
            "FindResourceA" | "FindResourceW" => {
                let _m = self.arg_int(&mut r)?;
                let name = mask(self.arg_int(&mut r)?, self.ptr());
                let typ = mask(self.arg_int(&mut r)?, self.ptr());
                let key = |m: &mut Self, v: u64| -> Result<String, String> {
                    if v < 0x10000 {
                        return Ok(format!("#{v}"));
                    }
                    text(m, v)
                };
                let (n, t) = (key(self, name)?, key(self, typ)?);
                if self.resources.is_empty() {
                    self.resources = crate::strings::resource_entries(self.obj);
                }
                let k = self
                    .resources
                    .iter()
                    .position(|e| e.0.eq_ignore_ascii_case(&t) && e.1.eq_ignore_ascii_case(&n));
                self.ret_int(k.map_or(0, |k| 0x7f00_0004 + k as u64 * 4));
            }
            "LoadResource" | "SizeofResource" => {
                let _m = self.arg_int(&mut r)?;
                let h = mask(self.arg_int(&mut r)?, self.ptr());
                let e = h
                    .checked_sub(0x7f00_0004)
                    .map(|d| (d / 4) as usize)
                    .and_then(|k| self.resources.get(k).cloned());
                let base = self.header.map(|h| h.0).unwrap_or(0);
                let v = match e {
                    Some(e) if bare == "LoadResource" => base + e.3 as u64,
                    Some(e) => e.4 as u64,
                    None => 0,
                };
                self.ret_int(v);
            }
            "LockResource" => {
                let p = mask(self.arg_int(&mut r)?, self.ptr());
                self.ret_int(p);
            }
            "FreeResource" => {
                self.arg_int(&mut r)?;
                self.ret_int(0);
            }
            // Thread-local slots: one thread, a slot each.
            "TlsAlloc" => {
                self.tls.push(0);
                self.ret_int(self.tls.len() as u64 - 1);
            }
            "TlsGetValue" => {
                let k = mask(self.arg_int(&mut r)?, 4) as usize;
                self.ret_int(self.tls.get(k).copied().unwrap_or(0));
            }
            "TlsSetValue" => {
                let k = mask(self.arg_int(&mut r)?, 4) as usize;
                let v = mask(self.arg_int(&mut r)?, self.ptr());
                // (An index no `TlsAlloc` gives: fails, as Windows does.)
                if k >= 1088 {
                    self.ret_int(0);
                    return Ok(true);
                }
                if k >= self.tls.len() {
                    self.tls.resize(k + 1, 0);
                }
                self.tls[k] = v;
                self.ret_int(1);
            }
            "CloseHandle" => {
                let h = mask(self.arg_int(&mut r)?, self.ptr());
                self.open_files.remove(&h);
                self.ret_int(1);
            }
            "GetKeyboardType" => {
                let k = self.arg_int(&mut r)? as u32;
                self.ret_int(match k {
                    0 => 4,
                    2 => 12,
                    _ => 0,
                });
            }
            // OSVERSIONINFOA: 5.1.2600, NT, as `GetVersion` says (Windows
            // XP SP3).
            "GetVersionExA" => {
                let p = mask(self.arg_int(&mut r)?, self.ptr());
                for (k, v) in [5u64, 1, 2600, 2].iter().enumerate() {
                    self.write_uint(p + 4 + 4 * k as u64, *v, 4)?;
                }
                self.write(p + 20, b"Service Pack 3\0")?;
                self.ret_int(1);
            }
            // CPINFO: single bytes, `?` for what has none.
            "GetCPInfo" => {
                let _cp = self.arg_int(&mut r)?;
                let p = mask(self.arg_int(&mut r)?, self.ptr());
                self.write(p, &[1, 0, 0, 0, b'?', 0])?;
                self.write(p + 6, &[0u8; 12])?;
                self.ret_int(1);
            }
            "GetActiveWindow" | "GetForegroundWindow" | "GetDesktopWindow" => self.ret_int(0),
            // A new GUID each time, the same from run to run (a random
            // one's version and variant bits set): S_OK.
            "CoCreateGuid" => {
                let at = mask(self.arg_int(&mut r)?, self.ptr());
                self.ticks += 1;
                let mut g = [0u8; 16];
                g[..8].copy_from_slice(&0x5f3c_2a91_7e04_b6d8u64.to_le_bytes());
                g[8..].copy_from_slice(&self.ticks.to_be_bytes());
                g[7] = (g[7] & 0x0f) | 0x40;
                g[8] = (g[8] & 0x3f) | 0x80;
                self.write(at, &g)?;
                self.ret_int(0);
            }
            "GetProcessAffinityMask" => {
                let _h = self.arg_int(&mut r)?;
                let a = mask(self.arg_int(&mut r)?, self.ptr());
                let b = mask(self.arg_int(&mut r)?, self.ptr());
                for p in [a, b] {
                    if p != 0 {
                        self.write_uint(p, 1, self.ptr())?;
                    }
                }
                self.ret_int(1);
            }
            "SetProcessAffinityMask" | "SetThreadAffinityMask" => {
                let _h = self.arg_int(&mut r)?;
                let _m = self.arg_int(&mut r)?;
                self.ret_int(1);
            }
            "MessageBoxA" | "MessageBoxW" => {
                let _w = self.arg_int(&mut r)?;
                let t = mask(self.arg_int(&mut r)?, self.ptr());
                let c = mask(self.arg_int(&mut r)?, self.ptr());
                let _k = self.arg_int(&mut r)?;
                let read = |m: &mut Self, a: u64| -> String {
                    if a == 0 {
                        return String::new();
                    }
                    if wide {
                        m.wstr(a).unwrap_or_default()
                    } else {
                        m.cstr(a).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
                    }
                };
                let (text, caption) = (read(self, t), read(self, c));
                if self.trace_calls {
                    eprintln!("message box {caption:?}: {text:?}");
                }
                if self.capture_pre_error
                    && self.pre_error_snap.is_none()
                    && (!text.is_empty() || !caption.is_empty())
                {
                    self.pre_error_snap = Some(self.vm_snapshot());
                }
                self.messages.push((caption, text));
                self.ret_int(1);
            }
            "WSAStartup" => {
                let _v = self.arg_int(&mut r)?;
                let _d = self.arg_int(&mut r)?;
                self.ret_int(10091);
            }
            "WSACleanup" | "closesocket" => self.ret_int(0),
            "WSAGetLastError" => self.ret_int(10050),
            "gethostbyname" => self.ret_int(0),
            "socket" | "connect" | "send" | "recv" | "inet_addr" => self.ret_int(mask(u64::MAX, self.ptr())),
            "GetSystemMetrics" => {
                let k = self.arg_int(&mut r)? as u32;
                self.ret_int(match k {
                    0 | 16 | 78 => 1024,
                    1 | 17 | 79 => 768,
                    80 => 1,
                    _ => 0,
                });
            }
            "GetACP" => self.ret_int(1252),
            "GetOEMCP" => self.ret_int(437),
            "LoadStringA" | "LoadStringW" => self.ret_int(0),
            "GetThreadLocale" | "GetSystemDefaultLCID" | "GetUserDefaultLangID"
            | "GetSystemDefaultLangID" => self.ret_int(0x409),
            // The registry is empty: a key or value asked for isn't there
            // (ERROR_FILE_NOT_FOUND); closing, writing, deleting succeed and
            // keep nothing.
            "RegOpenKeyExA" | "RegOpenKeyExW" | "RegOpenKeyA" | "RegOpenKeyW" | "RegQueryValueExA"
            | "RegQueryValueExW" | "RegCreateKeyA" | "RegCreateKeyW" | "RegCreateKeyExA"
            | "RegCreateKeyExW" | "RegQueryValueA" | "RegQueryValueW" => self.ret_int(2),
            "RegCloseKey" | "RegSetValueExA" | "RegSetValueExW" | "RegSetValueA" | "RegSetValueW"
            | "RegDeleteValueA"
            | "RegDeleteValueW" | "RegDeleteKeyA" | "RegDeleteKeyW" => self.ret_int(0),
            // A path as it was given (no short or long names here): its
            // copy, and its length; 0 with no room, as Windows says.
            "GetLongPathNameA" | "GetShortPathNameA" => {
                let src = mask(self.arg_int(&mut r)?, self.ptr());
                let dst = mask(self.arg_int(&mut r)?, self.ptr());
                let n = mask(self.arg_int(&mut r)?, self.ptr());
                let mut path = self.cstr(src)?;
                let len = path.len() as u64;
                if dst == 0 || n <= len {
                    self.ret_int(len + 1);
                    return Ok(true);
                }
                path.push(0);
                self.write(dst, &path)?;
                self.ret_int(len);
            }
            "GetModuleFileNameA" => {
                let _m = self.arg_int(&mut r)?;
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let n = mask(self.arg_int(&mut r)?, self.ptr());
                let mut path = self.own_path().into_bytes();
                path.truncate(n.saturating_sub(1) as usize);
                let len = path.len() as u64;
                path.push(0);
                self.write(buf, &path)?;
                self.ret_int(len);
            }
            // The `W` functions: as the `A` ones, in UTF-16 (the Ardamax
            // stub's `Loader_Extract`: its own file, a temporary one).
            "GetModuleFileNameW" => {
                let _m = self.arg_int(&mut r)?;
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let n = mask(self.arg_int(&mut r)?, self.ptr());
                let mut path: Vec<u16> = self.own_path().encode_utf16().collect();
                path.truncate(n.saturating_sub(1) as usize);
                let len = path.len() as u64;
                self.write_wstr(buf, &String::from_utf16_lossy(&path))?;
                self.ret_int(len);
            }
            "GetCommandLineW" => {
                let t = format!("\"{}\"", self.own_path());
                let a = self.alloc(2 * (t.encode_utf16().count() as u64 + 1))?;
                self.write_wstr(a, &t)?;
                self.ret_int(a);
            }
            "GetEnvironmentStringsW" => {
                let env = "PATH=C:\\WINDOWS\\system32";
                let units: Vec<u16> = env.encode_utf16().chain([0, 0]).collect();
                let a = self.alloc(2 * units.len() as u64)?;
                for (i, u) in units.into_iter().enumerate() {
                    self.write_uint(a + 2 * i as u64, u as u64, 2)?;
                }
                self.ret_int(a);
            }
            "GetTempPathW" => {
                let n = mask(self.arg_int(&mut r)?, self.ptr());
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let t = "C:\\TEMP\\";
                if n as usize > t.len() {
                    self.write_wstr(buf, t)?;
                }
                self.ret_int(t.len() as u64);
            }
            "GetTempFileNameW" => {
                let dir = mask(self.arg_int(&mut r)?, self.ptr());
                let pre = mask(self.arg_int(&mut r)?, self.ptr());
                let _u = self.arg_int(&mut r)?;
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let mut t = self.wstr(dir)?;
                if !t.ends_with('\\') {
                    t.push('\\');
                }
                t.extend(self.wstr(pre)?.chars().take(3));
                t.push_str(&format!("{:x}.tmp", self.vfiles.len() + 1));
                self.write_wstr(buf, &t)?;
                // (With no number given, Windows makes the file: empty, to
                // open as it is, `TRUNCATE_EXISTING` the Ardamax stub's.)
                if _u == 0 {
                    self.temp_file(&t);
                }
                self.ret_int(1);
            }
            "CreateFileW" => {
                let name = mask(self.arg_int(&mut r)?, self.ptr());
                let access = mask(self.arg_int(&mut r)?, 4);
                let _share = self.arg_int(&mut r)?;
                let _sa = self.arg_int(&mut r)?;
                let how = mask(self.arg_int(&mut r)?, 4);
                let n = self.wstr(name)?;
                let h = self.open_file(&n, access, how);
                self.ret_int(h);
            }
            "MoveFileA" | "MoveFileW" => {
                let from = mask(self.arg_int(&mut r)?, self.ptr());
                let to = mask(self.arg_int(&mut r)?, self.ptr());
                let (f, t) = if bare == "MoveFileW" {
                    (self.wstr(from)?, self.wstr(to)?)
                } else {
                    (
                        String::from_utf8_lossy(&self.cstr(from)?).into_owned(),
                        String::from_utf8_lossy(&self.cstr(to)?).into_owned(),
                    )
                };
                let found = self
                    .vfiles
                    .iter_mut()
                    .find(|v| v.name.eq_ignore_ascii_case(&f));
                let ok = found.is_some();
                if let Some(v) = found {
                    v.name = t;
                }
                self.ret_int(ok as u64);
            }
            "lstrlenW" => {
                let a = mask(self.arg_int(&mut r)?, self.ptr());
                let n = if a == 0 {
                    0
                } else {
                    self.wstr(a)?.encode_utf16().count() as u64
                };
                self.ret_int(n);
            }
            "lstrcpyW" | "lstrcatW" => {
                let d = mask(self.arg_int(&mut r)?, self.ptr());
                let s = mask(self.arg_int(&mut r)?, self.ptr());
                let t = self.wstr(s)?;
                let at = if bare == "lstrcatW" {
                    d + 2 * self.wstr(d)?.encode_utf16().count() as u64
                } else {
                    d
                };
                self.write_wstr(at, &t)?;
                self.ret_int(d);
            }
            "lstrcmpW" | "lstrcmpiW" => {
                let a = mask(self.arg_int(&mut r)?, self.ptr());
                let b = mask(self.arg_int(&mut r)?, self.ptr());
                let (mut x, mut y) = (self.wstr(a)?, self.wstr(b)?);
                if bare == "lstrcmpiW" {
                    x = x.to_lowercase();
                    y = y.to_lowercase();
                }
                self.ret_int(match x.cmp(&y) {
                    std::cmp::Ordering::Less => u64::MAX,
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 1,
                });
            }
            "GetCommandLineA" => {
                let t = format!("\"{}\"", self.own_path());
                let a = self.alloc(t.len() as u64 + 1)?;
                let mut b = t.into_bytes();
                b.push(0);
                self.write(a, &b)?;
                self.ret_int(a);
            }
            "GetEnvironmentStrings" | "GetEnvironmentStringsA" => {
                let env = b"PATH=C:\\WINDOWS\\system32\0\0";
                let a = self.alloc(env.len() as u64)?;
                self.write(a, env)?;
                self.ret_int(a);
            }
            "FreeEnvironmentStringsA" | "FreeEnvironmentStringsW" | "FlsFree"
            | "HeapDestroy" | "IsValidCodePage" => {
                let _ = self.arg_int(&mut r)?;
                self.ret_int(1);
            }
            "GetStdHandle" => {
                let _ = self.arg_int(&mut r)?;
                self.ret_int(0x10);
            }
            "GetFileType" => {
                let _ = self.arg_int(&mut r)?;
                self.ret_int(2);
            }
            "SetHandleCount" => {
                let n = mask(self.arg_int(&mut r)?, 4);
                self.ret_int(n);
            }
            "GetStringTypeW" => {
                let _info_type = self.arg_int(&mut r)?;
                let _src = self.arg_int(&mut r)?;
                let cch = self.arg_int(&mut r)? as i32;
                let out_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let n = if cch < 0 { 1usize } else { (cch as usize).min(4096) };
                if out_ptr != 0 {
                    for i in 0..n {
                        self.write_uint(out_ptr + 2 * i as u64, 1, 2)?;
                    }
                }
                self.ret_int(1);
            }
            "LCMapStringW" | "LCMapStringEx" => {
                let _locale = self.arg_int(&mut r)?;
                let _flags = self.arg_int(&mut r)?;
                let src = mask(self.arg_int(&mut r)?, self.ptr());
                let cch_src = self.arg_int(&mut r)? as i32;
                let dst = mask(self.arg_int(&mut r)?, self.ptr());
                let cch_dst = (self.arg_int(&mut r)? as i32).max(0) as usize;
                if bare == "LCMapStringEx" {
                    let _ = self.arg_int(&mut r)?;
                    let _ = self.arg_int(&mut r)?;
                    let _ = self.arg_int(&mut r)?;
                }
                let mut units = Vec::new();
                if src != 0 {
                    if cch_src < 0 {
                        for i in 0..4096u64 {
                            let u = self.read_uint(src + 2 * i, 2)? as u16;
                            units.push(u);
                            if u == 0 {
                                break;
                            }
                        }
                    } else {
                        for i in 0..(cch_src as usize).min(4096) {
                            units.push(self.read_uint(src + 2 * i as u64, 2)? as u16);
                        }
                    }
                }
                if cch_dst == 0 {
                    self.ret_int(units.len() as u64);
                } else {
                    let k = units.len().min(cch_dst);
                    if dst != 0 {
                        for (i, &u) in units[..k].iter().enumerate() {
                            self.write_uint(dst + 2 * i as u64, u as u64, 2)?;
                        }
                    }
                    self.ret_int(k as u64);
                }
            }
            "WideCharToMultiByte" => {
                let _cp = self.arg_int(&mut r)?;
                let _flags = self.arg_int(&mut r)?;
                let src = mask(self.arg_int(&mut r)?, self.ptr());
                let cch_src = self.arg_int(&mut r)? as i32;
                let dst = mask(self.arg_int(&mut r)?, self.ptr());
                let cb_dst = (self.arg_int(&mut r)? as i32).max(0) as usize;
                let _def = self.arg_int(&mut r)?;
                let used_def = mask(self.arg_int(&mut r)?, self.ptr());
                let mut units = Vec::new();
                if src != 0 {
                    if cch_src < 0 {
                        for i in 0..65536u64 {
                            let u = self.read_uint(src + 2 * i, 2)? as u16;
                            units.push(u);
                            if u == 0 {
                                break;
                            }
                        }
                    } else {
                        for i in 0..(cch_src as usize).min(65536) {
                            units.push(self.read_uint(src + 2 * i as u64, 2)? as u16);
                        }
                    }
                }
                let out: Vec<u8> = String::from_utf16_lossy(&units).into_bytes();
                if used_def != 0 {
                    self.write_uint(used_def, 0, 4)?;
                }
                if cb_dst == 0 {
                    self.ret_int(out.len() as u64);
                } else if dst != 0 && cb_dst >= out.len() {
                    self.write(dst, &out)?;
                    self.ret_int(out.len() as u64);
                } else if dst != 0 {
                    self.write(dst, &out[..cb_dst])?;
                    self.ret_int(cb_dst as u64);
                } else {
                    self.ret_int(0);
                }
            }
            "MultiByteToWideChar" => {
                let _cp = self.arg_int(&mut r)?;
                let _flags = self.arg_int(&mut r)?;
                let src = mask(self.arg_int(&mut r)?, self.ptr());
                let cb_src = self.arg_int(&mut r)? as i32;
                let dst = mask(self.arg_int(&mut r)?, self.ptr());
                let cch_dst = (self.arg_int(&mut r)? as i32).max(0) as usize;
                let mut bytes = Vec::new();
                if src != 0 {
                    if cb_src < 0 {
                        bytes = self.cstr(src)?;
                        bytes.push(0);
                    } else {
                        bytes = self.read(src, (cb_src as usize).min(65536))?;
                    }
                }
                let units: Vec<u16> = String::from_utf8_lossy(&bytes).encode_utf16().collect();
                if cch_dst == 0 {
                    self.ret_int(units.len() as u64);
                } else if dst != 0 && cch_dst >= units.len() {
                    for (i, &u) in units.iter().enumerate() {
                        self.write_uint(dst + 2 * i as u64, u as u64, 2)?;
                    }
                    self.ret_int(units.len() as u64);
                } else if dst != 0 {
                    for (i, &u) in units[..cch_dst].iter().enumerate() {
                        self.write_uint(dst + 2 * i as u64, u as u64, 2)?;
                    }
                    self.ret_int(cch_dst as u64);
                } else {
                    self.ret_int(0);
                }
            }
            "GetTempPathA" => {
                let n = mask(self.arg_int(&mut r)?, self.ptr());
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let t = b"C:\\TEMP\\\0";
                if n as usize >= t.len() {
                    self.write(buf, t)?;
                }
                self.ret_int(t.len() as u64 - 1);
            }
            "GetTempFileNameA" => {
                let dir = mask(self.arg_int(&mut r)?, self.ptr());
                let pre = mask(self.arg_int(&mut r)?, self.ptr());
                let _u = self.arg_int(&mut r)?;
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let mut t = self.cstr(dir)?;
                if !t.ends_with(b"\\") {
                    t.push(b'\\');
                }
                t.extend(self.cstr(pre)?.iter().take(3));
                t.extend(format!("{:x}.tmp", self.vfiles.len() + 1).as_bytes());
                if _u == 0 {
                    let name = String::from_utf8_lossy(&t).into_owned();
                    self.temp_file(&name);
                }
                t.push(0);
                self.write(buf, &t)?;
                self.ret_int(1);
            }
            "CreateFileA" => {
                let name = mask(self.arg_int(&mut r)?, self.ptr());
                let access = mask(self.arg_int(&mut r)?, 4);
                let _share = self.arg_int(&mut r)?;
                let _sa = self.arg_int(&mut r)?;
                let how = mask(self.arg_int(&mut r)?, 4);
                let n = String::from_utf8_lossy(&self.cstr(name)?).into_owned();
                let h = self.open_file(&n, access, how);
                self.ret_int(h);
            }
            "ReadFile" | "WriteFile" => {
                let h = mask(self.arg_int(&mut r)?, self.ptr());
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let n = mask(self.arg_int(&mut r)?, 4);
                let done = mask(self.arg_int(&mut r)?, self.ptr());
                let Some(&(k, pos)) = self.open_files.get(&h) else {
                    self.ret_int(0);
                    return Ok(true);
                };
                let moved = if bare == "ReadFile" {
                    let f = &self.vfiles[k].data;
                    let s = (pos as usize).min(f.len());
                    let e = (s + n as usize).min(f.len());
                    let b = f[s..e].to_vec();
                    self.write(buf, &b)?;
                    b.len() as u64
                } else {
                    let b = self.read(buf, n.min(1 << 26) as usize)?;
                    let f = &mut self.vfiles[k];
                    let s = pos as usize;
                    if f.data.len() < s + b.len() {
                        f.data.resize(s + b.len(), 0);
                    }
                    f.data[s..s + b.len()].copy_from_slice(&b);
                    f.written = true;
                    b.len() as u64
                };
                self.open_files.insert(h, (k, pos + moved));
                if done != 0 {
                    self.write_uint(done, moved, 4)?;
                }
                self.ret_int(1);
            }
            "SetFilePointer" => {
                let h = mask(self.arg_int(&mut r)?, self.ptr());
                let dist = sext(self.arg_int(&mut r)?, 4);
                let _hi = self.arg_int(&mut r)?;
                let how = mask(self.arg_int(&mut r)?, 4);
                let Some(&(k, pos)) = self.open_files.get(&h) else {
                    self.ret_int(0xffff_ffff);
                    return Ok(true);
                };
                let base = match how {
                    0 => 0,
                    1 => pos as i64,
                    _ => self.vfiles[k].data.len() as i64,
                };
                let at = (base + dist).max(0) as u64;
                self.open_files.insert(h, (k, at));
                self.ret_int(at);
            }
            "GetFileSize" => {
                let h = mask(self.arg_int(&mut r)?, self.ptr());
                let hi = mask(self.arg_int(&mut r)?, self.ptr());
                let size = match self.open_files.get(&h) {
                    Some(&(k, _)) => self.vfiles[k].data.len() as u64,
                    None => 0xffff_ffff,
                };
                if hi != 0 {
                    self.write_uint(hi, 0, 4)?;
                }
                self.ret_int(size);
            }
            // A search for files: the program's own and those it made
            // (ASProtect's loader looks its own file up, for its size).
            // `FindNextFile` gives the others that match, then 0.
            "FindFirstFileA" | "FindFirstFileW" => {
                let pat = mask(self.arg_int(&mut r)?, self.ptr());
                let data = mask(self.arg_int(&mut r)?, self.ptr());
                let wide = bare.ends_with('W');
                let pat = if wide {
                    self.wstr(pat)?
                } else {
                    String::from_utf8_lossy(&self.cstr(pat)?).into_owned()
                };
                self.own_file();
                let mut found: Vec<usize> =
                    (0..self.vfiles.len()).filter(|&k| self.find_matches(&pat, k)).collect();
                if found.is_empty() {
                    self.ret_int(if self.bits == 32 { 0xffff_ffff } else { u64::MAX });
                    return Ok(true);
                }
                let k = found.remove(0);
                self.find_data(data, k, wide)?;
                self.handles_given += 1;
                let h = 0x1000 + 4 * self.handles_given;
                self.finds.insert(h, found);
                self.ret_int(h);
            }
            "FindNextFileA" | "FindNextFileW" => {
                let h = mask(self.arg_int(&mut r)?, self.ptr());
                let data = mask(self.arg_int(&mut r)?, self.ptr());
                let next = self.finds.get_mut(&h).and_then(|f| (!f.is_empty()).then(|| f.remove(0)));
                match next {
                    Some(k) => {
                        self.find_data(data, k, bare.ends_with('W'))?;
                        self.ret_int(1);
                    }
                    None => self.ret_int(0),
                }
            }
            "FindClose" => {
                let h = mask(self.arg_int(&mut r)?, self.ptr());
                let ok = self.finds.remove(&h).is_some();
                self.ret_int(ok as u64);
            }
            "FindWindowA" | "FindWindowW" | "SendMessageA" | "SendMessageW" | "PostMessageA"
            | "PostMessageW" => {
                for _ in 0..win_args(bare).unwrap_or(0) {
                    self.arg_int(&mut r)?;
                }
                self.ret_int(0);
            }
            "GetSystemDirectoryW" | "GetWindowsDirectoryW" => {
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let n = mask(self.arg_int(&mut r)?, self.ptr());
                let t = if bare == "GetSystemDirectoryW" {
                    "C:\\WINDOWS\\system32"
                } else {
                    "C:\\WINDOWS"
                };
                if n as usize > t.len() {
                    self.write_wstr(buf, t)?;
                }
                self.ret_int(t.len() as u64);
            }
            "ShellExecuteW" | "CreateProcessW" => {
                let first = mask(self.arg_int(&mut r)?, self.ptr());
                let second = mask(self.arg_int(&mut r)?, self.ptr());
                let third = mask(self.arg_int(&mut r)?, self.ptr());
                let picks: &[u64] = if bare == "ShellExecuteW" {
                    &[third]
                } else {
                    &[first, second]
                };
                let mut texts = Vec::new();
                for &a in picks {
                    if a != 0 {
                        texts.push(self.wstr(a)?);
                    }
                }
                self.launched.push(texts.join(" "));
                self.ret_int(if bare == "CreateProcessW" { 1 } else { 33 });
            }
            "CreateProcessA" | "WinExec" | "ShellExecuteA" => {
                let mut texts = Vec::new();
                let first = mask(self.arg_int(&mut r)?, self.ptr());
                let second = mask(self.arg_int(&mut r)?, self.ptr());
                let third = mask(self.arg_int(&mut r)?, self.ptr());
                let picks: &[u64] = match bare {
                    "WinExec" => &[first],
                    "ShellExecuteA" => &[third],
                    _ => &[first, second],
                };
                for &a in picks {
                    if a != 0 {
                        texts.push(String::from_utf8_lossy(&self.cstr(a)?).into_owned());
                    }
                }
                self.launched.push(texts.join(" "));
                self.ret_int(if bare == "CreateProcessA" { 1 } else { 33 });
            }
            "lstrlenA" => {
                let a = mask(self.arg_int(&mut r)?, self.ptr());
                let n = if a == 0 {
                    0
                } else {
                    self.cstr(a)?.len() as u64
                };
                self.ret_int(n);
            }
            "lstrcpyA" | "lstrcatA" => {
                let d = mask(self.arg_int(&mut r)?, self.ptr());
                let s = mask(self.arg_int(&mut r)?, self.ptr());
                let mut b = self.cstr(s)?;
                b.push(0);
                let at = if bare == "lstrcatA" {
                    d + self.cstr(d)?.len() as u64
                } else {
                    d
                };
                self.write(at, &b)?;
                self.ret_int(d);
            }
            "lstrcmpA" | "lstrcmpiA" => {
                let a = mask(self.arg_int(&mut r)?, self.ptr());
                let b = mask(self.arg_int(&mut r)?, self.ptr());
                let (mut x, mut y) = (self.cstr(a)?, self.cstr(b)?);
                if bare == "lstrcmpiA" {
                    x.make_ascii_lowercase();
                    y.make_ascii_lowercase();
                }
                self.ret_int(match x.cmp(&y) {
                    std::cmp::Ordering::Less => u64::MAX,
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 1,
                });
            }
            "ExitProcess" => {
                let c = self.arg_int(&mut r)?;
                self.exited = Some(sext(c, 4));
                return Err(String::new());
            }
            "GetSystemInfo" | "GetNativeSystemInfo" => {
                let p = mask(self.arg_int(&mut r)?, self.ptr());
                let w = self.ptr();
                if p != 0 {
                    let arch: u64 = if w == 8 { 9 } else { 0 }; // PROCESSOR_ARCHITECTURE_AMD64 / INTEL
                    self.write_uint(p, arch, 2)?;
                    self.write_uint(p + 4, 0x1000, 4)?;
                    self.write_uint(p + 8, 0x10000, w)?;
                    let max_app = if w == 8 { 0x0000_7fff_fffe_ffff } else { 0x7ffe_ffff };
                    self.write_uint(p + 8 + w as u64, max_app, w)?;
                    self.write_uint(p + 8 + 2 * w as u64, 1, w)?;
                    self.write_uint(p + 8 + 3 * w as u64, 1, 4)?;
                    self.write_uint(p + 12 + 3 * w as u64, if w == 8 { 8664 } else { 586 }, 4)?;
                    self.write_uint(p + 16 + 3 * w as u64, 0x10000, 4)?;
                    self.write_uint(p + 20 + 3 * w as u64, 6, 2)?;
                    self.write_uint(p + 22 + 3 * w as u64, 0, 2)?;
                }
                self.ret_int(0);
            }
            "VirtualQuery" => {
                let addr = mask(self.arg_int(&mut r)?, self.ptr());
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let len = mask(self.arg_int(&mut r)?, self.ptr());
                let w = self.ptr();
                let mbi_sz: u64 = if w == 8 { 48 } else { 28 };
                if buf != 0 && len >= mbi_sz {
                    let page_base = addr & !0xfff;
                    let mapped = self.region(addr).is_some();
                    let state: u64 = if mapped { 0x1000 } else { 0x10000 };
                    let prot: u64 = if mapped { 0x40 } else { 0x01 };
                    let mtype: u64 = if mapped { 0x100_0000 } else { 0 };
                    if w == 8 {
                        self.write_uint(buf, page_base, 8)?;
                        self.write_uint(buf + 8, page_base & !0xffff, 8)?;
                        self.write_uint(buf + 16, prot, 4)?;
                        self.write_uint(buf + 24, 0x1000, 8)?;
                        self.write_uint(buf + 32, state, 4)?;
                        self.write_uint(buf + 36, prot, 4)?;
                        self.write_uint(buf + 40, mtype, 4)?;
                    } else {
                        self.write_uint(buf, page_base, 4)?;
                        self.write_uint(buf + 4, page_base & !0xffff, 4)?;
                        self.write_uint(buf + 8, prot, 4)?;
                        self.write_uint(buf + 12, 0x1000, 4)?;
                        self.write_uint(buf + 16, state, 4)?;
                        self.write_uint(buf + 20, prot, 4)?;
                        self.write_uint(buf + 24, mtype, 4)?;
                    }
                    self.ret_int(mbi_sz);
                } else {
                    self.ret_int(0);
                }
            }
            "IsProcessorFeaturePresent" => {
                let feat = self.arg_int(&mut r)? as u32;
                let ok = matches!(feat, 3 | 6 | 10 | 12 | 13 | 17 | 20 | 23);
                self.ret_int(ok as u64);
            }
            "InitializeSListHead" => {
                let p = mask(self.arg_int(&mut r)?, self.ptr());
                if p != 0 {
                    let n = if self.ptr() == 8 { 16 } else { 8 };
                    self.write(p, &vec![0u8; n])?;
                }
                self.ret_int(0);
            }
            "RtlAddFunctionTable" | "RtlDeleteFunctionTable" => {
                for _ in 0..win_args(bare).unwrap_or(0) {
                    let _ = self.arg_int(&mut r)?;
                }
                self.ret_int(1);
            }
            "RtlGetVersion" => {
                let p = mask(self.arg_int(&mut r)?, self.ptr());
                if p != 0 {
                    self.write_uint(p + 4, 10, 4)?;
                    self.write_uint(p + 8, 0, 4)?;
                    self.write_uint(p + 12, 19045, 4)?;
                    self.write_uint(p + 16, 2, 4)?;
                }
                self.ret_int(0);
            }
            "RtlGetNtVersionNumbers" => {
                let maj = mask(self.arg_int(&mut r)?, self.ptr());
                let min = mask(self.arg_int(&mut r)?, self.ptr());
                let bld = mask(self.arg_int(&mut r)?, self.ptr());
                if maj != 0 {
                    self.write_uint(maj, 10, 4)?;
                }
                if min != 0 {
                    self.write_uint(min, 0, 4)?;
                }
                if bld != 0 {
                    self.write_uint(bld, 0xf000_4a65, 4)?;
                }
                self.ret_int(0);
            }
            "NtClose" | "ZwClose" => {
                let h = mask(self.arg_int(&mut r)?, self.ptr());
                self.open_files.remove(&h);
                self.ret_int(0);
            }
            "NtYieldExecution" => self.ret_int(0),
            "NtSetInformationThread" | "ZwSetInformationThread" => {
                for _ in 0..4 {
                    let _ = self.arg_int(&mut r)?;
                }
                self.ret_int(0);
            }
            "NtQueryInformationThread" | "ZwQueryInformationThread" => {
                let _h = self.arg_int(&mut r)?;
                let cls = self.arg_int(&mut r)? as u32;
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let len = self.arg_int(&mut r)?;
                let ret_len = mask(self.arg_int(&mut r)?, self.ptr());
                if buf != 0 && len > 0 {
                    self.write(buf, &vec![0u8; len.min(64) as usize])?;
                }
                if ret_len != 0 {
                    self.write_uint(ret_len, if cls == 0x11 { 1 } else { len.min(8) }, 4)?;
                }
                self.ret_int(0);
            }
            "NtQueryInformationProcess" | "ZwQueryInformationProcess" => {
                let _h = self.arg_int(&mut r)?;
                let cls = self.arg_int(&mut r)? as u32;
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let len = self.arg_int(&mut r)?;
                let ret_len = mask(self.arg_int(&mut r)?, self.ptr());
                let w = self.ptr();
                if buf != 0 && len > 0 {
                    self.write(buf, &vec![0u8; len.min(256) as usize])?;
                }
                let status: u64 = match cls {
                    0 => {
                        // ProcessBasicInformation: PebBaseAddress at +w.
                        let peb_ptr = if w == 8 {
                            self.read_uint(self.gs_base + 0x60, 8).unwrap_or(0)
                        } else {
                            self.read_uint(self.fs_base + 0x30, 4).unwrap_or(0)
                        };
                        if buf != 0 && len >= 2 * w as u64 {
                            self.write_uint(buf + w as u64, peb_ptr, w)?;
                        }
                        if ret_len != 0 {
                            self.write_uint(ret_len, 6 * w as u64, 4)?;
                        }
                        0
                    }
                    7 => {
                        // ProcessDebugPort: 0 (not debugged).
                        if ret_len != 0 {
                            self.write_uint(ret_len, w as u64, 4)?;
                        }
                        0
                    }
                    0x1e => {
                        // ProcessDebugObjectHandle: STATUS_PORT_NOT_SET.
                        if ret_len != 0 {
                            self.write_uint(ret_len, w as u64, 4)?;
                        }
                        0xc000_0353
                    }
                    0x1f => {
                        // ProcessDebugFlags: 1 (NoDebugInherit = not debugged).
                        if buf != 0 && len >= 4 {
                            self.write_uint(buf, 1, 4)?;
                        }
                        if ret_len != 0 {
                            self.write_uint(ret_len, 4, 4)?;
                        }
                        0
                    }
                    26 => {
                        // ProcessWow64Information: 0.
                        if ret_len != 0 {
                            self.write_uint(ret_len, w as u64, 4)?;
                        }
                        0
                    }
                    _ => {
                        if ret_len != 0 {
                            self.write_uint(ret_len, len.min(64), 4)?;
                        }
                        0
                    }
                };
                self.ret_int(status);
            }
            "NtQuerySystemInformation" | "ZwQuerySystemInformation" => {
                let cls = self.arg_int(&mut r)? as u32;
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let len = self.arg_int(&mut r)?;
                let ret_len = mask(self.arg_int(&mut r)?, self.ptr());
                if buf != 0 && len > 0 {
                    self.write(buf, &vec![0u8; len.min(256) as usize])?;
                }
                if ret_len != 0 {
                    self.write_uint(ret_len, len.clamp(4, 64), 4)?;
                }
                // SystemKernelDebuggerInformation (0x23) / SystemCodeIntegrityInformation (0x67)
                if cls == 0x67 && buf != 0 && len >= 8 {
                    self.write_uint(buf, 8, 4)?;
                    self.write_uint(buf + 4, 1, 4)?;
                }
                self.ret_int(0);
            }
            "NtProtectVirtualMemory" | "ZwProtectVirtualMemory" => {
                let _proc = self.arg_int(&mut r)?;
                let _base_ptr = self.arg_int(&mut r)?;
                let _size_ptr = self.arg_int(&mut r)?;
                let _new_prot = self.arg_int(&mut r)?;
                let old_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                if old_ptr != 0 {
                    self.write_uint(old_ptr, 0x40, 4)?;
                }
                self.ret_int(0);
            }
            "NtAllocateVirtualMemory" | "ZwAllocateVirtualMemory" => {
                let _proc = self.arg_int(&mut r)?;
                let base_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let _zero_bits = self.arg_int(&mut r)?;
                let size_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let _type = self.arg_int(&mut r)?;
                let _prot = self.arg_int(&mut r)?;
                let w = self.ptr();
                let want = if base_ptr != 0 { self.read_uint(base_ptr, w).unwrap_or(0) } else { 0 };
                let req_n = if size_ptr != 0 { self.read_uint(size_ptr, w).unwrap_or(PAGE) } else { PAGE };
                let n = (req_n.clamp(1, 1 << 26) + PAGE - 1) & !(PAGE - 1);
                let addr = if want != 0 && self.region(want).is_some() {
                    want & !(PAGE - 1)
                } else {
                    self.heap = (self.heap + 0xffff) & !0xffff;
                    let a = self.alloc(n)?;
                    self.heap = (self.heap + PAGE - 1) & !(PAGE - 1);
                    a
                };
                if base_ptr != 0 {
                    self.write_uint(base_ptr, addr, w)?;
                }
                if size_ptr != 0 {
                    self.write_uint(size_ptr, n, w)?;
                }
                self.ret_int(0);
            }
            "NtFreeVirtualMemory" | "ZwFreeVirtualMemory" => {
                for _ in 0..4 {
                    let _ = self.arg_int(&mut r)?;
                }
                self.ret_int(0);
            }
            "NtQueryVirtualMemory" | "ZwQueryVirtualMemory" => {
                let _proc = self.arg_int(&mut r)?;
                let addr = mask(self.arg_int(&mut r)?, self.ptr());
                let _cls = self.arg_int(&mut r)?;
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let len = mask(self.arg_int(&mut r)?, self.ptr());
                let ret_len = mask(self.arg_int(&mut r)?, self.ptr());
                let w = self.ptr();
                let mbi_sz: u64 = if w == 8 { 48 } else { 28 };
                if buf != 0 && len >= mbi_sz {
                    let page_base = addr & !0xfff;
                    let mapped = self.region(addr).is_some();
                    let state: u64 = if mapped { 0x1000 } else { 0x10000 };
                    let prot: u64 = if mapped { 0x40 } else { 0x01 };
                    let mtype: u64 = if mapped { 0x100_0000 } else { 0 };
                    if w == 8 {
                        self.write_uint(buf, page_base, 8)?;
                        self.write_uint(buf + 8, page_base & !0xffff, 8)?;
                        self.write_uint(buf + 16, prot, 4)?;
                        self.write_uint(buf + 24, 0x1000, 8)?;
                        self.write_uint(buf + 32, state, 4)?;
                        self.write_uint(buf + 36, prot, 4)?;
                        self.write_uint(buf + 40, mtype, 4)?;
                    } else {
                        self.write_uint(buf, page_base, 4)?;
                        self.write_uint(buf + 4, page_base & !0xffff, 4)?;
                        self.write_uint(buf + 8, prot, 4)?;
                        self.write_uint(buf + 12, 0x1000, 4)?;
                        self.write_uint(buf + 16, state, 4)?;
                        self.write_uint(buf + 20, prot, 4)?;
                        self.write_uint(buf + 24, mtype, 4)?;
                    }
                    if ret_len != 0 {
                        self.write_uint(ret_len, mbi_sz, w)?;
                    }
                    self.ret_int(0);
                } else {
                    self.ret_int(0xc000_0004);
                }
            }
            "GetCurrentThread" => self.ret_int(mask(u64::MAX - 1, self.ptr())),
            "CsrGetProcessId" => self.ret_int(100),
            "RtlGetCurrentPeb" => {
                let w = self.ptr();
                let peb = if w == 8 {
                    self.read_uint(self.gs_base + 0x60, 8).unwrap_or(0)
                } else {
                    self.read_uint(self.fs_base + 0x30, 4).unwrap_or(0)
                };
                self.ret_int(peb);
            }
            "RtlNtStatusToDosError" => {
                let st = self.arg_int(&mut r)? as u32;
                self.ret_int(if st == 0 { 0 } else { 2 });
            }
            "IsWow64Process" => {
                let _h = self.arg_int(&mut r)?;
                let out = mask(self.arg_int(&mut r)?, self.ptr());
                if out != 0 {
                    self.write_uint(out, 0, 4)?;
                }
                self.ret_int(1);
            }
            "GetVersionExW" => {
                let p = mask(self.arg_int(&mut r)?, self.ptr());
                if p != 0 {
                    self.write_uint(p + 4, 10, 4)?;
                    self.write_uint(p + 8, 0, 4)?;
                    self.write_uint(p + 12, 19045, 4)?;
                    self.write_uint(p + 16, 2, 4)?;
                }
                self.ret_int(1);
            }
            "GetFileSizeEx" => {
                let h = mask(self.arg_int(&mut r)?, self.ptr());
                let out = mask(self.arg_int(&mut r)?, self.ptr());
                if let Some(&(k, _)) = self.open_files.get(&h) {
                    let sz = self.vfiles[k].data.len() as u64;
                    if out != 0 {
                        self.write_uint(out, sz, 8)?;
                    }
                    self.ret_int(1);
                } else {
                    self.ret_int(0);
                }
            }
            "RtlInitUnicodeString" => {
                let dst = mask(self.arg_int(&mut r)?, self.ptr());
                let src = mask(self.arg_int(&mut r)?, self.ptr());
                let w = self.ptr();
                if dst != 0 {
                    if src == 0 {
                        self.write_uint(dst, 0, w)?;
                        self.write_uint(dst + w as u64, 0, w)?;
                    } else {
                        let s = self.wstr(src).unwrap_or_default();
                        let blen = (s.encode_utf16().count() * 2) as u64;
                        self.write_uint(dst, blen, 2)?;
                        self.write_uint(dst + 2, blen + 2, 2)?;
                        self.write_uint(dst + w as u64, src, w)?;
                    }
                }
                self.ret_int(0);
            }
            "RtlInitAnsiString" | "RtlInitString" => {
                let dst = mask(self.arg_int(&mut r)?, self.ptr());
                let src = mask(self.arg_int(&mut r)?, self.ptr());
                let w = self.ptr();
                if dst != 0 {
                    if src == 0 {
                        self.write_uint(dst, 0, w)?;
                        self.write_uint(dst + w as u64, 0, w)?;
                    } else {
                        let s = self.cstr(src).unwrap_or_default();
                        let blen = s.len() as u64;
                        self.write_uint(dst, blen, 2)?;
                        self.write_uint(dst + 2, blen + 1, 2)?;
                        self.write_uint(dst + w as u64, src, w)?;
                    }
                }
                self.ret_int(0);
            }
            "RtlFreeUnicodeString" | "RtlFreeAnsiString" | "LdrUnloadDll" => {
                let _ = self.arg_int(&mut r)?;
                self.ret_int(0);
            }
            "RtlDosPathNameToNtPathName_U" => {
                let dos_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let nt_us = mask(self.arg_int(&mut r)?, self.ptr());
                let part = mask(self.arg_int(&mut r)?, self.ptr());
                let rel = mask(self.arg_int(&mut r)?, self.ptr());
                let w = self.ptr();
                let dos = if dos_ptr != 0 {
                    self.wstr(dos_ptr).unwrap_or_default()
                } else {
                    String::new()
                };
                let nt = if dos.starts_with("\\??\\") {
                    dos
                } else {
                    format!("\\??\\{dos}")
                };
                let blen = (nt.encode_utf16().count() * 2) as u64;
                let buf = self.alloc(blen + 4)?;
                self.write_wstr(buf, &nt)?;
                if nt_us != 0 {
                    self.write_uint(nt_us, blen, 2)?;
                    self.write_uint(nt_us + 2, blen + 2, 2)?;
                    self.write_uint(nt_us + w as u64, buf, w)?;
                }
                if part != 0 {
                    self.write_uint(part, 0, w)?;
                }
                if rel != 0 {
                    self.write(rel, &vec![0u8; 4 * w as usize])?;
                }
                self.ret_int(1);
            }
            "NtFlushInstructionCache" | "ZwFlushInstructionCache" => {
                for _ in 0..3 {
                    let _ = self.arg_int(&mut r)?;
                }
                self.ret_int(0);
            }
            "NtDelayExecution" | "ZwDelayExecution" => {
                let _ = self.arg_int(&mut r)?;
                let _ = self.arg_int(&mut r)?;
                self.ret_int(0);
            }
            "NtSetInformationProcess" | "ZwSetInformationProcess" => {
                for _ in 0..4 {
                    let _ = self.arg_int(&mut r)?;
                }
                self.ret_int(0);
            }
            "NtQueryPerformanceCounter" | "ZwQueryPerformanceCounter" => {
                let cnt = mask(self.arg_int(&mut r)?, self.ptr());
                let freq = mask(self.arg_int(&mut r)?, self.ptr());
                self.ticks += 1;
                if cnt != 0 {
                    self.write_uint(cnt, 0x0000_0123_4567_0000 + self.ticks * 977, 8)?;
                }
                if freq != 0 {
                    self.write_uint(freq, 10_000_000, 8)?;
                }
                self.ret_int(0);
            }
            "NtTerminateProcess" | "ZwTerminateProcess" => {
                let h = mask(self.arg_int(&mut r)?, self.ptr());
                let code = self.arg_int(&mut r)?;
                if h == 0 || h == mask(u64::MAX, self.ptr()) {
                    self.exited = Some(sext(code, 4));
                    return Err(String::new());
                }
                self.ret_int(0);
            }
            "NtRaiseHardError" | "ZwRaiseHardError" => {
                let err_status = self.arg_int(&mut r)? as u32;
                let n_params = self.arg_int(&mut r)? as u32;
                let ustr_mask = self.arg_int(&mut r)? as u32;
                let params = mask(self.arg_int(&mut r)?, self.ptr());
                let _opts = self.arg_int(&mut r)?;
                let resp = mask(self.arg_int(&mut r)?, self.ptr());
                let w = self.ptr();
                if params != 0 && n_params > 0 {
                    let mut texts = Vec::new();
                    for i in 0..n_params.min(4) {
                        if (ustr_mask >> i) & 1 != 0
                            && let Ok(p) = self.read_uint(params + i as u64 * w as u64, w)
                            && let Ok(s) = self.read_ustr(p)
                            && !s.is_empty()
                        {
                            texts.push(s);
                        }
                    }
                    if !texts.is_empty() {
                        let caption = if texts.len() >= 2 {
                            texts[1].clone()
                        } else {
                            format!("0x{err_status:08x}")
                        };
                        self.messages.push((caption, texts[0].clone()));
                    }
                }
                if resp != 0 {
                    // ResponseOk = 6
                    self.write_uint(resp, 6, 4)?;
                }
                self.ret_int(0);
            }
            "NtOpenFile" | "ZwOpenFile" | "NtCreateFile" | "ZwCreateFile" => {
                let fh_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let access = mask(self.arg_int(&mut r)?, 4);
                let oa_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let iosb = mask(self.arg_int(&mut r)?, self.ptr());
                let is_create = bare.ends_with("CreateFile");
                let how = if is_create {
                    let _alloc = self.arg_int(&mut r)?;
                    let _attr = self.arg_int(&mut r)?;
                    let _share = self.arg_int(&mut r)?;
                    let disp = mask(self.arg_int(&mut r)?, 4);
                    let _opts = self.arg_int(&mut r)?;
                    let _ea = self.arg_int(&mut r)?;
                    let _ealen = self.arg_int(&mut r)?;
                    // FILE_OPEN=1 -> OPEN_EXISTING(3), FILE_CREATE=2 -> CREATE_NEW(1), FILE_OVERWRITE_IF=5 -> CREATE_ALWAYS(2)
                    match disp {
                        2 => 1,
                        4 | 5 => 2,
                        _ => 3,
                    }
                } else {
                    let _share = self.arg_int(&mut r)?;
                    let _opts = self.arg_int(&mut r)?;
                    3
                };
                let w = self.ptr();
                let raw = self.read_oa_name(oa_ptr).unwrap_or_default();
                let clean = raw
                    .strip_prefix("\\??\\")
                    .or_else(|| raw.strip_prefix("\\?\\"))
                    .unwrap_or(&raw);
                if self.trace_calls {
                    eprintln!("  {bare}({clean:?})");
                }
                let h = self.open_file(clean, access, how);
                let invalid = if self.bits == 32 { 0xffff_ffff } else { u64::MAX };
                if h == invalid {
                    self.ret_int(0xc000_0034);
                } else {
                    if fh_ptr != 0 {
                        self.write_uint(fh_ptr, h, w)?;
                    }
                    if iosb != 0 {
                        self.write_uint(iosb, 0, w)?;
                        self.write_uint(iosb + w as u64, 1, w)?;
                    }
                    self.ret_int(0);
                }
            }
            "NtQueryAttributesFile" | "ZwQueryAttributesFile"
            | "NtQueryFullAttributesFile" | "ZwQueryFullAttributesFile" => {
                let oa_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let info = mask(self.arg_int(&mut r)?, self.ptr());
                let raw = self.read_oa_name(oa_ptr).unwrap_or_default();
                let clean = raw
                    .strip_prefix("\\??\\")
                    .or_else(|| raw.strip_prefix("\\?\\"))
                    .unwrap_or(&raw);
                let h = self.open_file(clean, 0x8000_0000, 3);
                let invalid = if self.bits == 32 { 0xffff_ffff } else { u64::MAX };
                if h == invalid {
                    self.ret_int(0xc000_0034);
                } else {
                    let sz = self
                        .open_files
                        .remove(&h)
                        .map(|(k, _)| self.vfiles[k].data.len() as u64)
                        .unwrap_or(0);
                    if info != 0 {
                        self.write(info, &[0u8; 56])?;
                        if bare.contains("Full") {
                            self.write_uint(info + 32, (sz + 0xfff) & !0xfff, 8)?;
                            self.write_uint(info + 40, sz, 8)?;
                            self.write_uint(info + 48, 0x80, 4)?;
                        } else {
                            self.write_uint(info + 32, 0x80, 4)?;
                        }
                    }
                    self.ret_int(0);
                }
            }
            "NtQueryInformationFile" | "ZwQueryInformationFile" => {
                let fh = mask(self.arg_int(&mut r)?, self.ptr());
                let iosb = mask(self.arg_int(&mut r)?, self.ptr());
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let len = self.arg_int(&mut r)?;
                let cls = self.arg_int(&mut r)? as u32;
                let w = self.ptr();
                if let Some(&(k, pos)) = self.open_files.get(&fh) {
                    let sz = self.vfiles[k].data.len() as u64;
                    if buf != 0 && len > 0 {
                        self.write(buf, &vec![0u8; len.min(128) as usize])?;
                        match cls {
                            5 if len >= 16 => {
                                self.write_uint(buf, (sz + 0xfff) & !0xfff, 8)?;
                                self.write_uint(buf + 8, sz, 8)?;
                            }
                            14 if len >= 8 => {
                                self.write_uint(buf, pos, 8)?;
                            }
                            _ => {}
                        }
                    }
                    if iosb != 0 {
                        self.write_uint(iosb, 0, w)?;
                        self.write_uint(iosb + w as u64, len.min(24), w)?;
                    }
                    self.ret_int(0);
                } else {
                    self.ret_int(0xc000_0008);
                }
            }
            "NtReadFile" | "ZwReadFile" => {
                let fh = mask(self.arg_int(&mut r)?, self.ptr());
                let _ev = self.arg_int(&mut r)?;
                let _apc = self.arg_int(&mut r)?;
                let _apcc = self.arg_int(&mut r)?;
                let iosb = mask(self.arg_int(&mut r)?, self.ptr());
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let len = mask(self.arg_int(&mut r)?, 4) as usize;
                let off_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let _key = self.arg_int(&mut r)?;
                let w = self.ptr();
                if let Some(&(k, pos)) = self.open_files.get(&fh) {
                    let use_off = if off_ptr != 0 {
                        let o = self.read_uint(off_ptr, 8).unwrap_or(0);
                        if (o as i64) >= 0 { o } else { pos }
                    } else {
                        pos
                    };
                    let f = &self.vfiles[k].data;
                    let s = (use_off as usize).min(f.len());
                    let e = (s + len).min(f.len());
                    let slice = f[s..e].to_vec();
                    let moved = slice.len() as u64;
                    if buf != 0 && !slice.is_empty() {
                        self.write(buf, &slice)?;
                    }
                    self.open_files.insert(fh, (k, use_off + moved));
                    if iosb != 0 {
                        self.write_uint(iosb, 0, w)?;
                        self.write_uint(iosb + w as u64, moved, w)?;
                    }
                    self.ret_int(0);
                } else {
                    self.ret_int(0xc000_0008);
                }
            }
            "NtOpenSection" | "ZwOpenSection" => {
                for _ in 0..3 {
                    let _ = self.arg_int(&mut r)?;
                }
                self.ret_int(0xc000_0034);
            }
            "NtCreateSection" | "ZwCreateSection" => {
                let sh_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let _acc = self.arg_int(&mut r)?;
                let _oa = self.arg_int(&mut r)?;
                let _max = self.arg_int(&mut r)?;
                let _prot = self.arg_int(&mut r)?;
                let _attr = self.arg_int(&mut r)?;
                let fh = mask(self.arg_int(&mut r)?, self.ptr());
                let w = self.ptr();
                let vfile_idx = self.open_files.get(&fh).map(|&(k, _)| k).unwrap_or(usize::MAX);
                self.handles_given += 1;
                let sh = 0x2000 + 4 * self.handles_given;
                self.win_sections.insert(sh, vfile_idx);
                if sh_ptr != 0 {
                    self.write_uint(sh_ptr, sh, w)?;
                }
                self.ret_int(0);
            }
            "CreateFileMappingA" | "CreateFileMappingW" => {
                let fh = mask(self.arg_int(&mut r)?, self.ptr());
                for _ in 0..5 {
                    let _ = self.arg_int(&mut r)?;
                }
                let vfile_idx = self.open_files.get(&fh).map(|&(k, _)| k).unwrap_or(usize::MAX);
                self.handles_given += 1;
                let sh = 0x2000 + 4 * self.handles_given;
                self.win_sections.insert(sh, vfile_idx);
                self.ret_int(sh);
            }
            "NtMapViewOfSection" | "ZwMapViewOfSection" => {
                let sh = mask(self.arg_int(&mut r)?, self.ptr());
                let _proc = self.arg_int(&mut r)?;
                let base_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let _zero = self.arg_int(&mut r)?;
                let _commit = self.arg_int(&mut r)?;
                let off_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let size_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let _inh = self.arg_int(&mut r)?;
                let _alloc = self.arg_int(&mut r)?;
                let _prot = self.arg_int(&mut r)?;
                let w = self.ptr();
                let Some(&vidx) = self.win_sections.get(&sh) else {
                    self.ret_int(0xc000_0008);
                    return Ok(true);
                };
                let off = if off_ptr != 0 {
                    self.read_uint(off_ptr, 8).unwrap_or(0) as usize
                } else {
                    0
                };
                let req = if size_ptr != 0 {
                    self.read_uint(size_ptr, w).unwrap_or(0) as usize
                } else {
                    0
                };
                let bytes = if vidx < self.vfiles.len() {
                    let f = &self.vfiles[vidx].data;
                    let s = off.min(f.len());
                    let e = if req == 0 { f.len() } else { (s + req).min(f.len()) };
                    f[s..e].to_vec()
                } else {
                    vec![0u8; req.clamp(PAGE as usize, 1 << 24)]
                };
                let alloc_n = ((bytes.len() as u64).max(PAGE) + PAGE - 1) & !(PAGE - 1);
                self.heap = (self.heap + 0xffff) & !0xffff;
                let addr = self.alloc(alloc_n)?;
                self.heap = (self.heap + PAGE - 1) & !(PAGE - 1);
                if !bytes.is_empty() {
                    self.write(addr, &bytes)?;
                }
                if base_ptr != 0 {
                    self.write_uint(base_ptr, addr, w)?;
                }
                if size_ptr != 0 {
                    self.write_uint(size_ptr, bytes.len().max(1) as u64, w)?;
                }
                self.ret_int(0);
            }
            "MapViewOfFile" | "MapViewOfFileEx" => {
                let sh = mask(self.arg_int(&mut r)?, self.ptr());
                let _acc = self.arg_int(&mut r)?;
                let hi = mask(self.arg_int(&mut r)?, 4);
                let lo = mask(self.arg_int(&mut r)?, 4);
                let req = mask(self.arg_int(&mut r)?, self.ptr()) as usize;
                if bare == "MapViewOfFileEx" {
                    let _ = self.arg_int(&mut r)?;
                }
                let Some(&vidx) = self.win_sections.get(&sh) else {
                    self.ret_int(0);
                    return Ok(true);
                };
                let off = ((hi << 32) | lo) as usize;
                let bytes = if vidx < self.vfiles.len() {
                    let f = &self.vfiles[vidx].data;
                    let s = off.min(f.len());
                    let e = if req == 0 { f.len() } else { (s + req).min(f.len()) };
                    f[s..e].to_vec()
                } else {
                    vec![0u8; req.clamp(PAGE as usize, 1 << 24)]
                };
                let alloc_n = ((bytes.len() as u64).max(PAGE) + PAGE - 1) & !(PAGE - 1);
                self.heap = (self.heap + 0xffff) & !0xffff;
                let addr = self.alloc(alloc_n)?;
                self.heap = (self.heap + PAGE - 1) & !(PAGE - 1);
                if !bytes.is_empty() {
                    self.write(addr, &bytes)?;
                }
                self.ret_int(addr);
            }
            "NtUnmapViewOfSection" | "ZwUnmapViewOfSection" => {
                let _ = self.arg_int(&mut r)?;
                let _ = self.arg_int(&mut r)?;
                self.ret_int(0);
            }
            "UnmapViewOfFile" => {
                let _ = self.arg_int(&mut r)?;
                self.ret_int(1);
            }
            "NtQuerySection" | "ZwQuerySection" => {
                let sh = mask(self.arg_int(&mut r)?, self.ptr());
                let _cls = self.arg_int(&mut r)?;
                let buf = mask(self.arg_int(&mut r)?, self.ptr());
                let len = self.arg_int(&mut r)?;
                let ret_len = mask(self.arg_int(&mut r)?, self.ptr());
                let w = self.ptr();
                if let Some(&vidx) = self.win_sections.get(&sh) {
                    let sz = if vidx < self.vfiles.len() {
                        self.vfiles[vidx].data.len() as u64
                    } else {
                        PAGE
                    };
                    if buf != 0 && len >= 2 * w as u64 + 8 {
                        self.write(buf, &vec![0u8; len.min(64) as usize])?;
                        self.write_uint(buf + w as u64, 0x800_0000, 4)?;
                        self.write_uint(buf + 2 * w as u64, sz, 8)?;
                    }
                    if ret_len != 0 {
                        self.write_uint(ret_len, 2 * w as u64 + 8, w)?;
                    }
                    self.ret_int(0);
                } else {
                    self.ret_int(0xc000_0008);
                }
            }
            "LdrLoadDll" | "LdrGetDllHandle" => {
                let _path = self.arg_int(&mut r)?;
                let _flags = self.arg_int(&mut r)?;
                let us_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let out_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let w = self.ptr();
                let raw = self.read_ustr(us_ptr).unwrap_or_default();
                let n = if raw.contains('.') { raw } else { format!("{raw}.dll") };
                let short = n.rsplit(['\\', '/']).next().unwrap_or(&n).to_string();
                let h = if let Some(k32) = self.k32_base
                    && short.eq_ignore_ascii_case("kernel32.dll")
                {
                    k32
                } else if let Some(ntdll) = self.ntdll_base
                    && short.eq_ignore_ascii_case("ntdll.dll")
                {
                    ntdll
                } else {
                    let mut is_new = false;
                    let k = match self.handles.iter().position(|x| x.eq_ignore_ascii_case(&n)) {
                        Some(k) => k,
                        None => {
                            is_new = true;
                            self.handles.push(n.clone());
                            self.handles.len() - 1
                        }
                    };
                    let h = handle_base + 0x10_0000 * k as u64;
                    if is_new && self.k32_base.is_some() {
                        let _ = self.build_fake_dll(h, &short, &[]);
                    }
                    h
                };
                if out_ptr != 0 {
                    self.write_uint(out_ptr, h, w)?;
                }
                self.ret_int(0);
            }
            "LdrGetProcedureAddress" => {
                let h = mask(self.arg_int(&mut r)?, self.ptr());
                let ansi_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let ord = mask(self.arg_int(&mut r)?, 4);
                let out_ptr = mask(self.arg_int(&mut r)?, self.ptr());
                let w = self.ptr();
                let lib = if Some(h) == self.k32_base {
                    Some(self.k32_name.clone().unwrap_or_else(|| "KERNEL32.dll".to_string()))
                } else if Some(h) == self.ntdll_base {
                    Some("ntdll.dll".to_string())
                } else {
                    h.checked_sub(handle_base)
                        .filter(|d| d % 0x10_0000 == 0)
                        .map(|d| (d / 0x10_0000) as usize)
                        .and_then(|k| self.handles.get(k).cloned())
                }
                .unwrap_or_else(|| format!("0x{h:x}"));
                let func = if ansi_ptr != 0 {
                    let blen = self.read_uint(ansi_ptr, 2).unwrap_or(0) as usize;
                    let buf = self.read_uint(ansi_ptr + w as u64, w).unwrap_or(0);
                    let bytes = self.read(buf, blen.min(512)).unwrap_or_default();
                    String::from_utf8_lossy(&bytes).into_owned()
                } else {
                    format!("#{ord}")
                };
                let t = self.thunk(&format!("{func}@{lib}"));
                if !self.looked_up.iter().any(|x| x.2 == t) {
                    self.looked_up.push((lib, func, t));
                }
                if out_ptr != 0 {
                    self.write_uint(out_ptr, t, w)?;
                }
                self.ret_int(0);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Windows kernel (`ntoskrnl.exe`, `HAL.dll`, `FLTMGR.SYS`, `ksecdd.sys`)
    /// stand-ins for `.sys` drivers (`kernel_args`).
    fn kernel_api(&mut self, bare: &str, raw_name: &str, tail: bool) -> Result<bool, String> {
        let w = self.ptr();
        let nargs = kernel_args(bare).unwrap_or(0) as usize;
        let fast32 = self.bits == 32 && is_kernel_fastcall_32(bare, raw_name);
        let mut args = Vec::with_capacity(nargs);
        if fast32 {
            if nargs >= 1 {
                args.push(mask(as_u(self.reg(x86_rcx()), 4), 4));
            }
            if nargs >= 2 {
                args.push(mask(as_u(self.reg(x86_rdx()), 4), 4));
            }
            if nargs > 2 {
                let sp = self.sp();
                let base_off = if tail { 4u64 } else { 0u64 };
                for i in 2..nargs {
                    let off = base_off + ((i - 2) as u64) * 4;
                    args.push(mask(self.read_uint(sp + off, 4)?, 4));
                }
            }
        } else {
            let mut r = self.arg_reader(tail);
            for _ in 0..nargs {
                args.push(mask(self.arg_int(&mut r)?, w));
            }
        }
        let a = |i: usize| args.get(i).copied().unwrap_or(0);

        match bare {
            "ExAllocatePool" => {
                let sz = a(1).clamp(16, 1 << 24);
                let p = self.alloc(sz)?;
                self.ret_int(p);
            }
            "ExAllocatePoolWithTag" | "ExAllocatePoolWithQuotaTag" | "ExAllocatePool2" => {
                let sz = a(1).clamp(16, 1 << 24);
                let p = self.alloc(sz)?;
                self.ret_int(p);
            }
            "ExAllocatePool3" => {
                let sz = a(1).clamp(16, 1 << 24);
                let p = self.alloc(sz)?;
                self.ret_int(p);
            }
            "MmAllocateContiguousMemory" | "MmAllocateNonCachedMemory" => {
                let sz = a(0).clamp(16, 1 << 24);
                let p = self.alloc(sz)?;
                self.ret_int(p);
            }
            "ExFreePool"
            | "ExFreePoolWithTag"
            | "MmFreeContiguousMemory"
            | "MmFreeNonCachedMemory" => {
                self.ret_int(0);
            }

            // IRQL and locks.
            "KeGetCurrentIrql" => {
                self.ret_int(self.irql as u64);
            }
            "KfRaiseIrql" => {
                let old = self.irql;
                self.irql = (a(0) & 0xf) as u8;
                self.ret_int(old as u64);
            }
            "KeRaiseIrql" => {
                let old = self.irql;
                self.irql = (a(0) & 0xf) as u8;
                if a(1) != 0 {
                    self.write_uint(a(1), old as u64, 1)?;
                }
                self.ret_int(0);
            }
            "KeLowerIrql" | "KfLowerIrql" => {
                self.irql = (a(0) & 0xf) as u8;
                self.ret_int(0);
            }
            "KeAcquireSpinLockRaiseToDpc" | "KfAcquireSpinLock" => {
                let old = self.irql;
                self.irql = 2;
                self.ret_int(old as u64);
            }
            "ExAcquireSpinLockExclusive" | "ExAcquireSpinLockShared" => {
                let old = self.irql;
                self.irql = 2;
                self.ret_int(old as u64);
            }
            "KeReleaseSpinLock"
            | "KfReleaseSpinLock"
            | "ExReleaseSpinLockExclusive"
            | "ExReleaseSpinLockShared" => {
                self.irql = (a(1) & 0xf) as u8;
                self.ret_int(0);
            }
            "ExTryToAcquireFastMutex" | "ExTryAcquirePushLockExclusiveEx" => {
                self.ret_int(1);
            }
            "ExAcquireFastMutex"
            | "ExAcquireFastMutexUnsafe"
            | "ExReleaseFastMutex"
            | "ExReleaseFastMutexUnsafe"
            | "ExAcquirePushLockExclusiveEx"
            | "ExReleasePushLockExclusiveEx"
            | "ExAcquirePushLockSharedEx"
            | "ExReleasePushLockSharedEx"
            | "FltInitializePushLock"
            | "FltDeletePushLock"
            | "FltAcquirePushLockExclusiveEx"
            | "FltAcquirePushLockSharedEx"
            | "FltReleasePushLockEx"
            | "ExAcquireSpinLockSharedAtDpcLevel"
            | "ExReleaseSpinLockSharedFromDpcLevel"
            | "KeAcquireSpinLockAtDpcLevel"
            | "KeReleaseSpinLockFromDpcLevel"
            | "KeAcquireInStackQueuedSpinLock"
            | "KeAcquireInStackQueuedSpinLockAtDpcLevel"
            | "KeReleaseInStackQueuedSpinLock"
            | "KeReleaseInStackQueuedSpinLockFromDpcLevel"
            | "KeInitializeSpinLock"
            | "KeEnterCriticalRegion"
            | "KeLeaveCriticalRegion"
            | "KeEnterGuardedRegion"
            | "KeLeaveGuardedRegion"
            | "KeIsExecutingDpc" => {
                self.ret_int(0);
            }

            // Events, timers, waits.
            "KeInitializeEvent" => {
                if a(0) != 0 {
                    self.write_uint(a(0) + 4, (a(2) != 0) as u64, 4)?;
                }
                self.ret_int(0);
            }
            "KeSetEvent" | "KeResetEvent" => {
                let prev = if a(0) != 0 {
                    let old = self.read_uint(a(0) + 4, 4).unwrap_or(0);
                    let next = (bare == "KeSetEvent") as u64;
                    let _ = self.write_uint(a(0) + 4, next, 4);
                    old
                } else {
                    0
                };
                self.ret_int(prev);
            }
            "KeClearEvent"
            | "KeInitializeMutex"
            | "KeReleaseMutex"
            | "KeWaitForSingleObject"
            | "ZwWaitForSingleObject" => {
                self.ret_int(0);
            }
            "ZwCreateEvent" => {
                self.handles_given += 1;
                if a(0) != 0 {
                    self.write_uint(a(0), 0x3000 + 4 * self.handles_given, w)?;
                }
                self.ret_int(0);
            }
            "ExAllocateTimer" => {
                let t = self.alloc(0x40)?;
                self.ret_int(t);
            }
            "ExSetTimer" | "ExDeleteTimer" => {
                self.ret_int(1);
            }

            // MDLs and memory management (including Warbird in-place writable MDL mapping).
            "IoAllocateMdl" => {
                let va = a(0);
                let len = a(1) & 0xffff_ffff;
                let mdl_sz = if w == 8 { 64u64 } else { 32u64 };
                let mdl = self.alloc(mdl_sz)?;
                let start_va = va & !0xfff;
                let byte_off = va & 0xfff;
                if w == 8 {
                    self.write_uint(mdl + 0x08, 56, 2)?;
                    self.write_uint(mdl + 0x0a, 0, 2)?;
                    self.write_uint(mdl + 0x18, va, 8)?;
                    self.write_uint(mdl + 0x20, start_va, 8)?;
                    self.write_uint(mdl + 0x28, len, 4)?;
                    self.write_uint(mdl + 0x2c, byte_off, 4)?;
                } else {
                    self.write_uint(mdl + 0x04, 28, 2)?;
                    self.write_uint(mdl + 0x06, 0, 2)?;
                    self.write_uint(mdl + 0x0c, va, 4)?;
                    self.write_uint(mdl + 0x10, start_va, 4)?;
                    self.write_uint(mdl + 0x14, len, 4)?;
                    self.write_uint(mdl + 0x18, byte_off, 4)?;
                }
                self.ret_int(mdl);
            }
            "MmProbeAndLockPages" | "MmBuildMdlForNonPagedPool" => {
                let mdl = a(0);
                if mdl != 0 {
                    let fl_off = if w == 8 { 0x0a } else { 0x06 };
                    let fl = self.read_uint(mdl + fl_off, 2).unwrap_or(0);
                    let _ = self.write_uint(mdl + fl_off, fl | 0x02, 2);
                }
                self.ret_int(0);
            }
            "MmMapLockedPagesSpecifyCache" | "MmMapLockedPages" => {
                let mdl = a(0);
                let va = if mdl != 0 {
                    let fl_off = if w == 8 { 0x0a } else { 0x06 };
                    let map_off = if w == 8 { 0x18 } else { 0x0c };
                    let start_off = if w == 8 { 0x20 } else { 0x10 };
                    let boff_off = if w == 8 { 0x2c } else { 0x18 };
                    let fl = self.read_uint(mdl + fl_off, 2).unwrap_or(0);
                    let start_va = self.read_uint(mdl + start_off, w).unwrap_or(0);
                    let byte_off = self.read_uint(mdl + boff_off, 4).unwrap_or(0);
                    let target = if start_va != 0 || byte_off != 0 {
                        start_va + byte_off
                    } else {
                        self.read_uint(mdl + map_off, w).unwrap_or(0)
                    };
                    let _ = self.write_uint(mdl + fl_off, fl | 0x01, 2);
                    let _ = self.write_uint(mdl + map_off, target, w);
                    target
                } else {
                    0
                };
                self.ret_int(va);
            }
            "MmUnmapLockedPages" => {
                let mdl = a(1);
                if mdl != 0 {
                    let fl_off = if w == 8 { 0x0a } else { 0x06 };
                    let fl = self.read_uint(mdl + fl_off, 2).unwrap_or(0);
                    let _ = self.write_uint(mdl + fl_off, fl & !0x01, 2);
                }
                self.ret_int(0);
            }
            "MmUnlockPages" => {
                let mdl = a(0);
                if mdl != 0 {
                    let fl_off = if w == 8 { 0x0a } else { 0x06 };
                    let fl = self.read_uint(mdl + fl_off, 2).unwrap_or(0);
                    let _ = self.write_uint(mdl + fl_off, fl & !0x02, 2);
                }
                self.ret_int(0);
            }
            "IoFreeMdl" | "MmUnlockPagableImageSection" | "MmUnmapViewInSystemSpace" => {
                self.ret_int(0);
            }
            "MmChangeImageProtection" => {
                // Returns BOOLEAN TRUE (1), which also satisfies >= 0 checks.
                self.ret_int(1);
            }
            "MmLockPagableDataSection" | "MmLockPagableSectionByHandle" => {
                self.ret_int(a(0).max(1));
            }
            "MmMapViewInSystemSpace" => {
                let sz = if a(2) != 0 {
                    self.read_uint(a(2), w).unwrap_or(PAGE).clamp(PAGE, 1 << 22)
                } else {
                    PAGE
                };
                let mapped = self.alloc(sz)?;
                if a(1) != 0 {
                    self.write_uint(a(1), mapped, w)?;
                }
                self.ret_int(0);
            }
            "MmGetSystemRoutineAddress" => {
                let fn_name = self.read_ustr(a(0)).unwrap_or_default();
                let addr = if fn_name.is_empty() {
                    0
                } else if let Some(cell) = self.crt_data(&fn_name) {
                    cell
                } else {
                    let t = self.thunk(&format!("{fn_name}@ntoskrnl.exe"));
                    if !self.looked_up.iter().any(|x| x.2 == t) {
                        self.looked_up
                            .push(("ntoskrnl.exe".to_string(), fn_name, t));
                    }
                    t
                };
                self.ret_int(addr);
            }
            "MmIsAddressValid" => {
                self.ret_int(self.region(a(0)).is_some() as u64);
            }
            "MmIsVerifierEnabled" => {
                if a(0) != 0 {
                    self.write_uint(a(0), 0, 4)?;
                }
                self.ret_int(0xc000_0001);
            }
            "MmIsDriverVerifyingByAddress" => {
                self.ret_int(0);
            }

            // Devices, IRPs, processes, objects.
            "IoCreateDevice" => {
                let drv = a(0);
                let ext_sz = a(1) & 0xff_ffff;
                let dev_type = a(3) & 0xffff_ffff;
                let dev_hdr_sz = if w == 8 { 0x150u64 } else { 0xb8u64 };
                let dev = self.alloc(dev_hdr_sz + ext_sz + 16)?;
                let ext = dev + dev_hdr_sz;
                self.write_uint(dev, 3, 2)?;
                self.write_uint(dev + 2, dev_hdr_sz, 2)?;
                if w == 8 {
                    self.write_uint(dev + 0x08, drv, 8)?;
                    if drv != 0 {
                        let prev = self.read_uint(drv + 0x08, 8).unwrap_or(0);
                        self.write_uint(dev + 0x10, prev, 8)?;
                        self.write_uint(drv + 0x08, dev, 8)?;
                    }
                    self.write_uint(dev + 0x40, ext, 8)?;
                    self.write_uint(dev + 0x48, dev_type, 4)?;
                    self.write_uint(dev + 0x4c, 1, 4)?;
                } else {
                    self.write_uint(dev + 0x04, drv, 4)?;
                    if drv != 0 {
                        let prev = self.read_uint(drv + 0x04, 4).unwrap_or(0);
                        self.write_uint(dev + 0x08, prev, 4)?;
                        self.write_uint(drv + 0x04, dev, 4)?;
                    }
                    self.write_uint(dev + 0x28, ext, 4)?;
                    self.write_uint(dev + 0x2c, dev_type, 4)?;
                    self.write_uint(dev + 0x30, 1, 4)?;
                }
                if a(6) != 0 {
                    self.write_uint(a(6), dev, w)?;
                }
                self.ret_int(0);
            }
            "IoDeleteDevice" | "IoCreateSymbolicLink" | "IoDeleteSymbolicLink" => {
                self.ret_int(0);
            }
            "IofCompleteRequest" | "IoCompleteRequest" => {
                self.ret_int(0);
            }
            "IofCallDriver" | "IoCallDriver" => {
                self.ret_int(0xc000_0002);
            }
            "IoBuildDeviceIoControlRequest" | "IoGetDeviceAttachmentBaseRef" => {
                self.ret_int(0);
            }
            "IoGetDeviceObjectPointer"
            | "IoGetDeviceInterfaces"
            | "IoGetDevicePropertyData"
            | "IoGetDeviceInterfacePropertyData" => {
                self.ret_int(0xc000_0034);
            }
            "PsGetCurrentProcess" => {
                if self.kernel_proc == 0 {
                    self.kernel_proc = self.alloc(0x800)?;
                }
                self.ret_int(self.kernel_proc);
            }
            "PsGetCurrentThread" => {
                if self.kernel_thread == 0 {
                    self.kernel_thread = self.alloc(0x800)?;
                }
                self.ret_int(self.kernel_thread);
            }
            "PsGetCurrentProcessId" => self.ret_int(4),
            "PsGetCurrentThreadId" => self.ret_int(8),
            "PsIsHostSilo" => self.ret_int(1),
            "PsGetCurrentServerSilo" | "PsGetProcessProtection" => self.ret_int(0),
            "ObfReferenceObject" | "ObReferenceObject" | "ObfDereferenceObject"
            | "ObDereferenceObject" => {
                self.ret_int(0);
            }
            "ObReferenceObjectByHandle" => {
                let obj = self.alloc(0x80)?;
                if a(4) != 0 {
                    self.write_uint(a(4), obj, w)?;
                }
                self.ret_int(0);
            }
            "ObQueryNameString" => {
                self.ret_int(0xc000_0034);
            }

            // Timers & counters.
            "KeQueryPerformanceCounter" => {
                self.ticks += 1000;
                if a(0) != 0 {
                    self.write_uint(a(0), 10_000_000, 8)?;
                }
                self.ret_int(0x10_0000 + self.ticks);
            }
            "KeQueryTimeIncrement" => self.ret_int(156_250),
            "KeQueryUnbiasedInterruptTime" | "KeQueryInterruptTime" => {
                self.ticks += 10_000;
                self.ret_int(100_000_000 + self.ticks);
            }
            "KeQuerySystemTime" | "KeQuerySystemTimePrecise" | "KeQueryTickCount" => {
                self.ticks += 1000;
                if a(0) != 0 {
                    self.write_uint(a(0), 0x01db_0000_0000_0000 + self.ticks, 8)?;
                }
                self.ret_int(0);
            }
            "KeBugCheck" | "KeBugCheckEx" => {
                return Err(format!("calls {bare}(0x{:x})", a(0)));
            }

            // Rtl string, memory, feature, and version helpers.
            "RtlCopyUnicodeString" => {
                let (dst, src) = (a(0), a(1));
                if dst != 0 {
                    if src == 0 {
                        self.write_uint(dst, 0, 2)?;
                    } else {
                        let slen = self.read_uint(src, 2).unwrap_or(0);
                        let dmax = self.read_uint(dst + 2, 2).unwrap_or(0);
                        let sbuf = self.read_uint(src + w as u64, w).unwrap_or(0);
                        let dbuf = self.read_uint(dst + w as u64, w).unwrap_or(0);
                        let copy_n = slen.min(dmax) & !1;
                        if dbuf != 0 && sbuf != 0 && copy_n > 0 {
                            let bytes = self.read(sbuf, copy_n as usize)?;
                            self.write(dbuf, &bytes)?;
                        }
                        self.write_uint(dst, copy_n, 2)?;
                    }
                }
                self.ret_int(0);
            }
            "RtlEqualUnicodeString" | "RtlPrefixUnicodeString" => {
                let mut s1 = self.read_ustr(a(0)).unwrap_or_default();
                let mut s2 = self.read_ustr(a(1)).unwrap_or_default();
                if a(2) != 0 {
                    s1 = s1.to_lowercase();
                    s2 = s2.to_lowercase();
                }
                let ok = if bare == "RtlPrefixUnicodeString" {
                    s2.starts_with(&s1)
                } else {
                    s1 == s2
                };
                self.ret_int(ok as u64);
            }
            "RtlCompareUnicodeString" => {
                let mut s1 = self.read_ustr(a(0)).unwrap_or_default();
                let mut s2 = self.read_ustr(a(1)).unwrap_or_default();
                if a(2) != 0 {
                    s1 = s1.to_lowercase();
                    s2 = s2.to_lowercase();
                }
                let res: i64 = match s1.cmp(&s2) {
                    std::cmp::Ordering::Less => -1,
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 1,
                };
                self.ret_int(res as u64);
            }
            "RtlCompareUnicodeStrings" => {
                let (p1, n1, p2, n2, ci) = (a(0), a(1) as usize, a(2), a(3) as usize, a(4) != 0);
                let read_chars = |m: &mut Self, p: u64, n: usize| -> String {
                    if p == 0 || n == 0 {
                        return String::new();
                    }
                    let b = m.read(p, n.min(4096) * 2).unwrap_or_default();
                    let u: Vec<u16> = b
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|&c| u16::from_le_bytes(c))
                        .collect();
                    String::from_utf16_lossy(&u)
                };
                let mut s1 = read_chars(self, p1, n1);
                let mut s2 = read_chars(self, p2, n2);
                if ci {
                    s1 = s1.to_lowercase();
                    s2 = s2.to_lowercase();
                }
                let res: i64 = match s1.cmp(&s2) {
                    std::cmp::Ordering::Less => -1,
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 1,
                };
                self.ret_int(res as u64);
            }
            "RtlHashUnicodeString" => {
                let s = self.read_ustr(a(0)).unwrap_or_default();
                let mut h: u32 = 0;
                for c in s.encode_utf16() {
                    let cu = if a(1) != 0 {
                        (c as u8 as char).to_ascii_uppercase() as u16
                    } else {
                        c
                    };
                    h = h.wrapping_mul(65599).wrapping_add(cu as u32);
                }
                if a(3) != 0 {
                    self.write_uint(a(3), h as u64, 4)?;
                }
                self.ret_int(0);
            }
            "RtlCompareMemory" => {
                let (s1, s2, len) = (a(0), a(1), (a(2) as usize).min(1 << 20));
                let b1 = self.read(s1, len).unwrap_or_default();
                let b2 = self.read(s2, len).unwrap_or_default();
                let same = b1.iter().zip(b2.iter()).take_while(|(x, y)| x == y).count();
                self.ret_int(same as u64);
            }
            "RtlGetNtSystemRoot" => {
                let s = self.alloc(32)?;
                self.write_wstr(s, "C:\\Windows")?;
                self.ret_int(s);
            }
            "RtlCheckPortableOperatingSystem" => {
                if a(0) != 0 {
                    self.write_uint(a(0), 0, 1)?;
                }
                self.ret_int(0);
            }
            "RtlQueryFeatureConfigurationChangeStamp" => {
                self.ret_int(1);
            }
            "RtlQueryFeatureConfiguration" => {
                self.ret_int(0xc000_0225);
            }
            "RtlRegisterFeatureConfigurationChangeNotification" => {
                if a(3) != 0 {
                    self.write_uint(a(3), 0x5000, w)?;
                }
                self.ret_int(0);
            }
            "RtlRegisterFeatureUsageProvider" => {
                if a(1) != 0 {
                    self.write_uint(a(1), 0x5004, w)?;
                }
                self.ret_int(0);
            }
            "RtlUnregisterFeatureConfigurationChangeNotification"
            | "RtlUnregisterFeatureUsageProvider"
            | "RtlArmFeatureUsageProviderFlushNotification"
            | "RtlNotifyFeatureUsage"
            | "RtlRecordFeatureUsage"
            | "RtlTimeToTimeFields"
            | "EtwRegister"
            | "EtwWrite"
            | "EtwWriteTransfer"
            | "EtwSetInformation"
            | "EtwUnregister"
            | "ExQueueWorkItem"
            | "ExNotifyCallback"
            | "ExUpdateLicenseData" => {
                self.ret_int(0);
            }
            "ExSystemExceptionFilter" => {
                self.ret_int(1);
            }

            // CRT helpers exported by ntoskrnl.exe.
            "_wcsicmp" => {
                let s1 = self.wstr(a(0)).unwrap_or_default().to_lowercase();
                let s2 = self.wstr(a(1)).unwrap_or_default().to_lowercase();
                let res: i64 = match s1.cmp(&s2) {
                    std::cmp::Ordering::Less => -1,
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 1,
                };
                self.ret_int(res as u64);
            }
            "_stricmp" => {
                let s1 = String::from_utf8_lossy(&self.cstr(a(0)).unwrap_or_default())
                    .to_lowercase();
                let s2 = String::from_utf8_lossy(&self.cstr(a(1)).unwrap_or_default())
                    .to_lowercase();
                let res: i64 = match s1.cmp(&s2) {
                    std::cmp::Ordering::Less => -1,
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 1,
                };
                self.ret_int(res as u64);
            }
            "wcsnlen" => {
                let (p, max_n) = (a(0), (a(1) as usize).min(1 << 16));
                let mut n = 0usize;
                while n < max_n {
                    if self.read_uint(p + (n as u64) * 2, 2).unwrap_or(0) == 0 {
                        break;
                    }
                    n += 1;
                }
                self.ret_int(n as u64);
            }
            "wcscpy_s" => {
                let (dst, cap, src) = (a(0), a(1) as usize, a(2));
                if dst != 0 && cap > 0 {
                    let s = self.wstr(src).unwrap_or_default();
                    let truncated: String = s.chars().take(cap.saturating_sub(1)).collect();
                    self.write_wstr(dst, &truncated)?;
                }
                self.ret_int(0);
            }
            "towupper" => {
                let ch = char::from_u32(a(0) as u32).unwrap_or('\0');
                self.ret_int(ch.to_ascii_uppercase() as u64);
            }
            "towlower" => {
                let ch = char::from_u32(a(0) as u32).unwrap_or('\0');
                self.ret_int(ch.to_ascii_lowercase() as u64);
            }
            "_wtoi" => {
                let s = self.wstr(a(0)).unwrap_or_default();
                let v = s.trim().parse::<i64>().unwrap_or(0);
                self.ret_int(v as u64);
            }
            "_vsnwprintf" => {
                if a(0) != 0 && a(1) > 0 {
                    self.write_uint(a(0), 0, 2)?;
                }
                self.ret_int(0);
            }
            "qsort" | "bsearch" | "DbgPrint" | "DbgPrintEx" => {
                self.ret_int(0);
            }

            // Remaining Zw*, Se*, FsRtl*, BCrypt* kernel queries -> harmless status.
            "BCryptOpenAlgorithmProvider"
            | "BCryptCreateHash"
            | "BCryptHashData"
            | "BCryptFinishHash"
            | "BCryptDestroyHash"
            | "BCryptCloseAlgorithmProvider"
            | "BCryptDestroyKey"
            | "BCryptGenRandom" => {
                if bare == "BCryptOpenAlgorithmProvider" && a(0) != 0 {
                    self.write_uint(a(0), 0x7001, w)?;
                } else if bare == "BCryptCreateHash" && a(1) != 0 {
                    self.write_uint(a(1), 0x7002, w)?;
                } else if bare == "BCryptGenRandom" && a(1) != 0 && a(2) > 0 {
                    let n = (a(2) as usize).min(4096);
                    self.write(a(1), &vec![0x5au8; n])?;
                }
                self.ret_int(0);
            }
            _ => {
                // Default failure status (`STATUS_OBJECT_NAME_NOT_FOUND`) for
                // absent registry keys / license values / WNF / files.
                self.ret_int(0xc000_0034);
            }
        }
        Ok(true)
    }

    /// OS/2's functions an LX program's start-up and a self-extractor
    /// call (`os2_args`), with stand-ins as the system documents them:
    /// 0 (`NO_ERROR`) or an error code returned, results through the
    /// pointers given; files as `open_file`'s (the program's own file its
    /// own bytes), handles 0 to 2 the console.
    fn os2_api(&mut self, bare: &str, tail: bool) -> Result<bool, String> {
        let mut r = self.arg_reader(tail);
        let mut args = Vec::new();
        for _ in 0..os2_args(bare).unwrap_or(0) {
            args.push(mask(self.arg_int(&mut r)?, 4));
        }
        let a = |i: usize| args[i];
        // (Errors: ERROR_FILE_NOT_FOUND, ERROR_INVALID_HANDLE,
        // ERROR_OPEN_FAILED.)
        const NOT_FOUND: u64 = 2;
        const BAD_HANDLE: u64 = 6;
        const OPEN_FAILED: u64 = 110;
        let console = |h: u64| h <= 2;
        let rc = match bare {
            "DosGetInfoBlocks" => {
                // The thread's and the process's information blocks: the
                // TIB with its TIB2 (thread 1), the PIB with the command
                // line (the program's path, then its arguments: none) and
                // an empty environment.
                let path = self.own_path();
                let tib = self.alloc(0x40)?;
                let tib2 = tib + 0x20;
                let pib = self.alloc(0x20 + path.len() as u64 + 8)?;
                let cmd = pib + 0x20;
                let top = self.stack_top;
                self.write_uint(tib + 4, top.saturating_sub(0x10_0000), 4)?;
                self.write_uint(tib + 8, top, 4)?;
                self.write_uint(tib + 0xc, tib2, 4)?;
                self.write_uint(tib + 0x14, 1, 4)?;
                self.write_uint(tib2, 1, 4)?;
                self.write_uint(pib, 0x100, 4)?;
                self.write_uint(pib + 8, 0x1234, 4)?;
                let mut c = path.into_bytes();
                c.extend_from_slice(&[0, 0, 0, 0]);
                self.write(cmd, &c)?;
                self.write_uint(pib + 0xc, cmd, 4)?;
                self.write_uint(pib + 0x10, cmd + c.len() as u64 - 2, 4)?;
                if a(0) != 0 {
                    self.write_uint(a(0), tib, 4)?;
                }
                if a(1) != 0 {
                    self.write_uint(a(1), pib, 4)?;
                }
                0
            }
            "DosQueryModuleName" => {
                let mut t = self.own_path().into_bytes();
                t.truncate(a(1).saturating_sub(1) as usize);
                t.push(0);
                self.write(a(2), &t)?;
                0
            }
            "DosAllocMem" | "DosAllocSharedMem" => {
                let n = if bare == "DosAllocMem" { a(1) } else { a(2) };
                let m = self.alloc(n.clamp(1, 1 << 26))?;
                self.write_uint(a(0), m, 4)?;
                0
            }
            // (No other process's memory by that name.)
            "DosGetNamedSharedMem" => NOT_FOUND,
            "DosSetMem" | "DosCreateDir" | "DosSetFileInfo" => 0,
            "DosSetRelMaxFH" => {
                if a(1) != 0 {
                    self.write_uint(a(1), 50, 4)?;
                }
                0
            }
            "DosQueryHType" => {
                // A character device (the console) or a file.
                self.write_uint(a(1), if console(a(0)) { 1 } else { 0 }, 4)?;
                if a(2) != 0 {
                    self.write_uint(a(2), if console(a(0)) { 3 } else { 0 }, 4)?;
                }
                0
            }
            "DosOpen" => {
                let name = String::from_utf8_lossy(&self.cstr(a(0))?).into_owned();
                let (flags, mode) = (a(5), a(6));
                // OPEN_ACTION_*: what to do if it exists (low four bits:
                // fail, open, replace), if it doesn't (0x10: create).
                let exists = flags & 0xf;
                let create = flags & 0xf0 == 0x10;
                let write = matches!(mode & 7, 1 | 2);
                let how = match (exists, create) {
                    (2, true) => 2,  // CREATE_ALWAYS
                    (2, false) => 5, // TRUNCATE_EXISTING
                    (1, true) => 4,  // OPEN_ALWAYS
                    (0, true) => 1,  // CREATE_NEW
                    _ => 3,          // OPEN_EXISTING
                };
                let before = self.vfiles.len();
                let h = self.open_file(&name, if write { 0x4000_0000 } else { 0x8000_0000 }, how);
                if h == 0xffff_ffff || h == u64::MAX {
                    if exists == 0 && !create {
                        OPEN_FAILED
                    } else {
                        NOT_FOUND
                    }
                } else {
                    // (OS/2's handles are small numbers, after the
                    // console's 0 to 2: the C library keeps a table by
                    // them.)
                    let entry = self.open_files.remove(&h).expect("opened");
                    let h = 2 + self.handles_given;
                    self.open_files.insert(h, entry);
                    self.write_uint(a(1), h, 4)?;
                    if a(2) != 0 {
                        // FILE_EXISTED, FILE_CREATED, FILE_TRUNCATED.
                        let made = self.vfiles.len() > before;
                        let action = match (made, how) {
                            (true, _) => 2,
                            (false, 2 | 5) => 3,
                            _ => 1,
                        };
                        self.write_uint(a(2), action, 4)?;
                    }
                    0
                }
            }
            "DosClose" => {
                self.open_files.remove(&a(0));
                0
            }
            "DosDelete" => {
                let name = String::from_utf8_lossy(&self.cstr(a(0))?).into_owned();
                match self
                    .vfiles
                    .iter()
                    .skip(1)
                    .position(|f| f.name.eq_ignore_ascii_case(&name))
                {
                    Some(k) => {
                        self.vfiles[k + 1].data.clear();
                        self.vfiles[k + 1].written = false;
                        0
                    }
                    None => NOT_FOUND,
                }
            }
            "DosRead" | "DosWrite" => {
                let (h, buf, n, done) = (a(0), a(1), a(2), a(3));
                let moved = if console(h) {
                    if bare == "DosWrite" {
                        let b = self.read(buf, n.min(1 << 20) as usize)?;
                        self.output.push_str(&String::from_utf8_lossy(&b));
                        Some(b.len() as u64)
                    } else {
                        // (Nothing typed.)
                        Some(0)
                    }
                } else if let Some(&(k, pos)) = self.open_files.get(&h) {
                    let m = if bare == "DosRead" {
                        let f = &self.vfiles[k].data;
                        let st = (pos as usize).min(f.len());
                        let e = (st + n as usize).min(f.len());
                        let b = f[st..e].to_vec();
                        self.write(buf, &b)?;
                        b.len() as u64
                    } else {
                        let b = self.read(buf, n.min(1 << 26) as usize)?;
                        let f = &mut self.vfiles[k];
                        let st = pos as usize;
                        if f.data.len() < st + b.len() {
                            f.data.resize(st + b.len(), 0);
                        }
                        f.data[st..st + b.len()].copy_from_slice(&b);
                        f.written = true;
                        b.len() as u64
                    };
                    self.open_files.insert(h, (k, pos + m));
                    Some(m)
                } else {
                    None
                };
                match moved {
                    Some(m) => {
                        if done != 0 {
                            self.write_uint(done, m, 4)?;
                        }
                        0
                    }
                    None => BAD_HANDLE,
                }
            }
            "DosSetFilePtr" => {
                let (h, dist, how, out) = (a(0), sext(a(1), 4), a(2), a(3));
                match self.open_files.get(&h).copied() {
                    Some((k, pos)) => {
                        let base = match how {
                            0 => 0,
                            1 => pos as i64,
                            _ => self.vfiles[k].data.len() as i64,
                        };
                        let at = (base + dist).max(0) as u64;
                        self.open_files.insert(h, (k, at));
                        if out != 0 {
                            self.write_uint(out, at, 4)?;
                        }
                        0
                    }
                    None => BAD_HANDLE,
                }
            }
            "DosQueryFileInfo" => {
                // FIL_STANDARD: FILESTATUS3, its dates and times zero, the
                // size at 12 and 16, the attributes at 20.
                match self.open_files.get(&a(0)).copied() {
                    Some((k, _)) => {
                        let n = self.vfiles[k].data.len() as u64;
                        let mut b = vec![0u8; a(3).min(24) as usize];
                        if b.len() >= 20 {
                            b[12..16].copy_from_slice(&(n as u32).to_le_bytes());
                            b[16..20].copy_from_slice(&(n as u32).to_le_bytes());
                        }
                        self.write(a(2), &b)?;
                        0
                    }
                    None => BAD_HANDLE,
                }
            }
            "DosExit" => {
                self.exited = Some(sext(a(1), 4));
                return Err(String::new());
            }
            _ => return Ok(false),
        };
        self.ret_int(rc);
        Ok(true)
    }

    /// The program's own path as it is told (`GetModuleFileNameA`): its
    /// file name in a folder of its own.
    fn own_path(&self) -> String {
        let name = std::path::Path::new(&self.obj.path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "program.exe".into());
        format!("C:\\program\\{name}")
    }

    /// The program's own file, first in `vfiles`.
    fn own_file(&mut self) {
        if self.vfiles.is_empty() {
            self.vfiles.push(VFile {
                name: self.own_path(),
                // (An LX file's own bytes, not the image rebuilt from them.)
                data: self.obj.own.unwrap_or(self.obj.data).to_vec(),
                written: false,
            });
        }
    }

    /// Whether file `k` matches a search's pattern (`FindFirstFileA`): its
    /// folder, if the pattern has one, and its name with `*` and `?`.
    fn find_matches(&self, pat: &str, k: usize) -> bool {
        fn split(n: &str) -> (String, String) {
            let n = n.replace('/', "\\").to_ascii_lowercase();
            match n.rsplit_once('\\') {
                Some((d, f)) => (d.to_string(), f.to_string()),
                None => (String::new(), n),
            }
        }
        fn glob(p: &[u8], n: &[u8]) -> bool {
            match (p.first(), n.first()) {
                (None, None) => true,
                (Some(b'*'), _) => glob(&p[1..], n) || (!n.is_empty() && glob(p, &n[1..])),
                (Some(b'?'), Some(_)) => glob(&p[1..], &n[1..]),
                (Some(a), Some(b)) => a == b && glob(&p[1..], &n[1..]),
                _ => false,
            }
        }
        let (pd, pf) = split(pat);
        let (fd, ff) = split(&self.vfiles[k].name);
        // (A pattern with no folder: the current one, the program's own.)
        let own = split(&self.own_path()).0;
        let pd = if pd.is_empty() { own.clone() } else { pd };
        let fd = if fd.is_empty() { own } else { fd };
        let pf = if pf == "*.*" { "*".to_string() } else { pf };
        pd == fd && glob(pf.as_bytes(), ff.as_bytes())
    }

    /// A `WIN32_FIND_DATA` for file `k`: a file (`FILE_ATTRIBUTE_ARCHIVE`),
    /// its size, its times those of `GetSystemTime`, its name.
    fn find_data(&mut self, at: u64, k: usize, wide: bool) -> Result<(), String> {
        // (2026-01-01 12:00 as a FILETIME.)
        const TIME: u64 = (1_767_268_800 + 11_644_473_600) * 10_000_000;
        let size = self.vfiles[k].data.len() as u64;
        let name = self.vfiles[k].name.clone();
        let name = name.rsplit(['\\', '/']).next().unwrap_or(&name).to_string();
        let mut d = Vec::with_capacity(592);
        d.extend(0x20u32.to_le_bytes());
        for _ in 0..3 {
            d.extend(TIME.to_le_bytes());
        }
        d.extend(((size >> 32) as u32).to_le_bytes());
        d.extend((size as u32).to_le_bytes());
        d.extend([0u8; 8]);
        if wide {
            let mut n: Vec<u8> = name.encode_utf16().take(259).flat_map(|c| c.to_le_bytes()).collect();
            n.resize(520 + 28, 0);
            d.extend(n);
        } else {
            let mut n: Vec<u8> = name.bytes().take(259).collect();
            n.resize(260 + 14, 0);
            d.extend(n);
        }
        self.write(at, &d)
    }

    fn read_ustr(&mut self, us_ptr: u64) -> Result<String, String> {
        if us_ptr == 0 {
            return Ok(String::new());
        }
        let w = self.ptr();
        let blen = self.read_uint(us_ptr, 2)? as usize;
        let buf = self.read_uint(us_ptr + w as u64, w)?;
        if buf == 0 || blen == 0 {
            return Ok(String::new());
        }
        let mut out = Vec::with_capacity(blen / 2);
        for i in 0..(blen / 2).min(1024) {
            out.push(self.read_uint(buf + (i * 2) as u64, 2)? as u16);
        }
        Ok(String::from_utf16_lossy(&out))
    }

    fn read_oa_name(&mut self, oa_ptr: u64) -> Result<String, String> {
        if oa_ptr == 0 {
            return Ok(String::new());
        }
        let w = self.ptr();
        let us_ptr = self.read_uint(oa_ptr + 2 * w as u64, w)?;
        self.read_ustr(us_ptr)
    }

    /// `CreateFileA`: the program's own file (to read), a file it made
    /// before, or a new one (to write); a handle, or -1.
    fn open_file(&mut self, name: &str, access: u64, how: u64) -> u64 {
        let base = |n: &str| {
            n.rsplit(['\\', '/'])
                .next()
                .unwrap_or(n)
                .to_ascii_lowercase()
        };
        self.own_file();
        let invalid = if self.bits == 32 {
            0xffff_ffff
        } else {
            u64::MAX
        };
        // (By the whole name, or the own file by its file name.)
        let k = self
            .vfiles
            .iter()
            .position(|f| f.name.eq_ignore_ascii_case(name))
            .or_else(|| (base(name) == base(&self.vfiles[0].name)).then_some(0));
        let write = access & 0x4000_0000 != 0 || access & 0x1000_0000 != 0;
        let k = match (k, how) {
            // CREATE_NEW, CREATE_ALWAYS, TRUNCATE_EXISTING: empty.
            (Some(k), 2 | 5) if k != 0 => {
                self.vfiles[k].data.clear();
                self.vfiles[k].written = true;
                k
            }
            (Some(k), _) => k,
            (None, 1 | 2 | 4) if write => {
                self.vfiles.push(VFile {
                    name: name.to_string(),
                    data: Vec::new(),
                    written: true,
                });
                self.vfiles.len() - 1
            }
            _ => return invalid,
        };
        self.handles_given += 1;
        let h = 0x1000 + 4 * self.handles_given;
        self.open_files.insert(h, (k, 0));
        h
    }

    /// An empty file `GetTempFileName` made (the own file first in the
    /// list, as `open_file` keeps it).
    fn temp_file(&mut self, name: &str) {
        if self.vfiles.is_empty() {
            self.vfiles.push(VFile {
                name: self.own_path(),
                data: self.obj.own.unwrap_or(self.obj.data).to_vec(),
                written: false,
            });
        }
        if !self
            .vfiles
            .iter()
            .any(|f| f.name.eq_ignore_ascii_case(name))
        {
            self.vfiles.push(VFile {
                name: name.to_string(),
                data: Vec::new(),
                written: false,
            });
        }
    }

    /// How many arguments a Windows function without a stand-in takes (for
    /// `lenient`): by its prototype, or its decorated name (`_F@16`); not
    /// the C library's.
    fn lenient_args(&self, name: &str) -> Option<u32> {
        let file = self.obj.file.as_ref()?;
        if file.format() != object::BinaryFormat::Pe || stub_name(name).is_some() {
            return None;
        }
        if let Some(n) = name
            .rsplit_once('@')
            .and_then(|(_, n)| n.parse::<u32>().ok())
            && self.bits == 32
        {
            return Some(n / 4);
        }
        let bare = name.strip_prefix("__imp_").unwrap_or(name);
        // (`F@library`: a function looked up by name, `GetProcAddress`.)
        let bare = bare.split('@').next().unwrap_or(bare);
        if let Some(n) = lenient_counts(bare) {
            return Some(n);
        }
        let p = super::proto::library(bare, self.ptr() as u32)?;
        (!p.variadic).then_some(p.params.len() as u32)
    }

    /// Back from a Windows function's stand-in: its return address taken
    /// (`tail`), its arguments too on 32-bit x86 (`stdcall`).
    fn win_return(&mut self, name: &str, tail: bool) -> Result<Option<u64>, String> {
        let stripped = name.strip_prefix("__imp_").unwrap_or(name);
        let stripped = stripped
            .strip_prefix('@')
            .filter(|_| self.bits == 32)
            .unwrap_or(stripped);
        let bare = stripped.split('@').next().unwrap_or(stripped);
        let bare = bare
            .strip_prefix('_')
            .filter(|_| self.bits == 32 && !is_kernel_cdecl_32(bare))
            .unwrap_or(bare);
        let args = if self.bits == 32 && os2_args(bare).is_none() {
            win_args(bare)
                .or_else(|| kernel_stack_pop_32(bare, name))
                .or_else(|| self.lenient_args(name))
                .unwrap_or(0) as u64
                * 4
        } else {
            0
        };
        let p = self.ptr() as u64;
        let sp = self.sp();
        if tail {
            let ret = self.read_uint(sp, p as u8)?;
            self.set_reg(self.sp_reg(), V::I(sp + p + args));
            return Ok(Some(ret));
        }
        self.set_reg(self.sp_reg(), V::I(sp + args));
        Ok(None)
    }

    pub fn alloc(&mut self, n: u64) -> Result<u64, String> {
        let a = (self.heap + 15) & !15;
        if a + n.max(1) > self.heap_end {
            return Err("out of heap".into());
        }
        self.heap = a + n.max(1);
        self.allocs.insert(a, n);
        Ok(a)
    }

    pub(crate) fn read_uint(&mut self, a: u64, w: u8) -> Result<u64, String> {
        let b = self.read(a, w as usize)?;
        let mut x = [0u8; 8];
        x[..w as usize].copy_from_slice(&b);
        if self.big {
            x[..w as usize].reverse();
        }
        Ok(u64::from_le_bytes(x))
    }

    pub(crate) fn write_uint(&mut self, a: u64, v: u64, w: u8) -> Result<(), String> {
        let mut b = v.to_le_bytes();
        if self.big {
            b[..w as usize].reverse();
        }
        self.write(a, &b[..w as usize])
    }

    fn reg(&self, r: u8) -> V {
        if self.mips.is_some() {
            return self.mips_reg(r);
        }
        if self.riscv.is_some() && r == 0 {
            return V::I(0);
        }
        self.regs.get(&r).copied().unwrap_or(V::I(0))
    }

    /// MIPS: `$zero` is 0; a single-precision register is half of the
    /// double one it is in (o32, FR=0: the even one its low word), read
    /// as a float unless its bits are a NaN's (kept as bits, which a
    /// float would lose).
    fn mips_reg(&self, r: u8) -> V {
        use super::mips::{D0, F0};
        let as_float = |bits: u64, w: u8| -> V {
            let f = as_f(V::I(bits), w);
            if f.is_nan() { V::I(bits) } else { V::F(f) }
        };
        if r == 0 {
            return V::I(0);
        }
        if (F0..F0 + 32).contains(&r) {
            let k = r - F0;
            let d = as_u(self.regs.get(&(D0 + k / 2)).copied().unwrap_or(V::I(0)), 8);
            let half = if k.is_multiple_of(2) { d & 0xffff_ffff } else { d >> 32 };
            return as_float(half, 4);
        }
        let v = self.regs.get(&r).copied().unwrap_or(V::I(0));
        if (D0..D0 + 16).contains(&r)
            && let V::I(bits) = v
        {
            return as_float(bits, 8);
        }
        v
    }

    fn set_reg(&mut self, r: u8, v: V) {
        if self.mips.is_some() {
            use super::mips::{D0, F0};
            if r == 0 {
                return;
            }
            if (F0..F0 + 32).contains(&r) {
                let k = r - F0;
                let d = D0 + k / 2;
                let old = as_u(self.regs.get(&d).copied().unwrap_or(V::I(0)), 8);
                let half = as_u(v, 4) & 0xffff_ffff;
                let new = if k.is_multiple_of(2) { old & !0xffff_ffff | half } else { old & 0xffff_ffff | half << 32 };
                self.regs.insert(d, V::I(new));
                return;
            }
            let v = match v {
                V::I(x) if r < 32 || r == super::mips::HI || r == super::mips::LO => V::I(mask(x, 4)),
                // (A float moved to a core register, `mfc1`: its bits.)
                V::F(f) if r < 32 => V::I((f as f32).to_bits() as u64),
                v => v,
            };
            self.regs.insert(r, v);
            return;
        }
        if self.riscv.is_some() {
            if r == 0 {
                return;
            }
            let v = match v {
                V::I(x) if self.bits == 32 && r < 32 => V::I(mask(x, 4)),
                v => v,
            };
            self.regs.insert(r, v);
            return;
        }
        let v = match v {
            // (32-bit x86: its registers hold 32 bits.)
            V::I(x) if self.bits == 32 && r < 16 => V::I(mask(x, 4)),
            v => v,
        };
        self.regs.insert(r, v);
    }

    /// A Windows program (PE)?
    fn windows(&self) -> bool {
        self.obj.format_name.starts_with("pe")
    }

    /// The integer result register: rax/eax (x86), x0/r0 (ARM), v0 (MIPS), a0 (RISC-V).
    fn int_ret_reg(&self) -> u8 {
        if self.riscv.is_some() {
            super::riscv::A0
        } else if self.mips.is_some() {
            2
        } else {
            x86_rax()
        }
    }

    /// The stack pointer's register: rsp (x86), sp (AArch64/ARM/MIPS/RISC-V).
    fn sp_reg(&self) -> u8 {
        if self.arm {
            super::arm64::SP
        } else if self.arm32 {
            super::arm32::SP
        } else if self.mips.is_some() {
            super::mips::SP
        } else if self.riscv.is_some() {
            super::riscv::SP
        } else {
            4
        }
    }

    /// The register a float comes back in: xmm0, v0, d0, fa0.
    fn fret_reg(&self) -> u8 {
        if self.arm {
            super::arm64::V0
        } else if self.arm32 {
            super::arm32::D0
        } else if self.mips.is_some() {
            super::mips::D0
        } else if self.riscv.is_some() {
            super::riscv::FA0
        } else {
            super::x86::XMM0
        }
    }

    fn sp(&self) -> u64 {
        as_u(self.reg(self.sp_reg()), 8)
    }

    fn push(&mut self, v: u64) -> Result<(), String> {
        let p = self.ptr();
        let sp = self.sp().wrapping_sub(p as u64);
        self.set_reg(self.sp_reg(), V::I(sp));
        self.write_uint(sp, v, p)
    }

    /// Call the function at `func` with `args`: it runs until it returns
    /// (or stops). Memory stays as it leaves it, for the next call.
    pub fn call(&mut self, func: u64, args: &[Arg]) -> CallResult {
        self.call_with_regs(func, args, &[])
    }

    /// Like `call`, additionally setting initial register values (e.g. from
    /// the Emulate view's register overrides) right before stepping.
    pub fn call_with_regs(
        &mut self,
        func: u64,
        args: &[Arg],
        regs: &[(String, u64)],
    ) -> CallResult {
        let mut res = CallResult::default();
        self.regs.clear();
        self.temps.clear();
        // (The flags it starts with: clear. A caller's are anything; a
        // virtual machine's entry saves them, `pushf`, and a protector's
        // junk reads them, `setno bh`.)
        self.flags = Some(FlagRec {
            op: FlagOp::Fixed,
            a: V::I(0),
            b: V::I(0),
            w: 8,
        });
        self.unset_flags_clear = true;
        self.depth = 0;
        self.set_reg(self.sp_reg(), V::I(self.default_sp()));
        if let Err(e) = self.place_args(args) {
            res.stop = Some(e);
            return res;
        }
        if let Err(e) = self.link_return(self.sentinel) {
            res.stop = Some(e);
            return res;
        }
        // (32-bit ARM: the state it starts in, its symbols' or its code's.)
        if self.arm32 {
            self.thumb = self.thumb_at(func);
            self.it_queue.clear();
        }
        // (MIPS o32: a function is entered with its address in t9, which
        // position-independent code makes `$gp` from.)
        if self.mips.is_some() {
            self.set_reg(super::mips::T9, V::I(func));
            // (And `$gp` for the module containing `func` — main binary or
            // loaded shared library.)
            if let Some(gp) = self.mips_gp_for(func).or_else(|| self.mips.as_ref().and_then(|i| i.gp)) {
                self.set_reg(super::mips::GP, V::I(gp));
            }
        }
        if let Some(rv) = &self.riscv {
            let gp = rv.gp;
            if let Some(gp) = gp {
                self.set_reg(super::riscv::GP, V::I(gp));
            }
            self.set_reg(super::riscv::TP, V::I(self.fs_base));
        }
        for (name, val) in regs {
            self.set_named(name, *val);
        }
        self.run_from(func, false, res)
    }

    /// Go on from `pc` as things are (after `paused`): until the call
    /// returns, or `stop_at` again.
    pub fn resume(&mut self, pc: u64) -> CallResult {
        self.run_from(pc, true, CallResult::default())
    }

    fn run_from(&mut self, mut pc: u64, mut first: bool, mut res: CallResult) -> CallResult {
        let mut lifter = super::x86::Lifter::new(self.bits, self.conv, self.ctx);
        lifter.exact_carry = true;
        let mut a64 = self.arm.then(|| super::arm64::Lifter::new(self.ctx));
        if let Some(l) = &mut a64 {
            l.fused = !crate::switches::on("KIRE_ARM64_FMA_IN_TWO");
        }
        let mut a32 = self.arm32.then(|| super::arm32::Lifter::new(self.ctx));
        let mips_info = self.mips.clone();
        let mut mips = mips_info.as_ref().map(|i| super::mips::Lifter::new(self.ctx, i));
        // (RISC-V: pass `gp: None` so the lifter reads live `x3` instead of a
        // static symbol constant, and `pie: true` so `lui` stays an integer.)
        let riscv_info = self.riscv.as_ref().map(|i| super::riscv::Info {
            bits64: i.bits64,
            pie: true,
            exts: i.exts,
            gp: None,
        });
        let mut riscv = riscv_info.as_ref().map(|i| super::riscv::Lifter::new(self.ctx, i));
        // (32-bit ARM: an odd address is Thumb code.)
        if self.arm32 && pc & 1 == 1 {
            self.thumb = true;
            pc &= !1;
        }
        // (The instruction run before this one, for `stop_on_written`.)
        let mut prev: Option<u64> = None;
        let mut vmp_ctor_ret: Option<(u64, u64)> = None;
        let same_stage = !crate::switches::on("KIRE_UNPACK_SAME_SECTION_OFF");
        let own_section = !crate::switches::on("KIRE_UNPACK_OWN_SECTION_OFF");
        loop {
            if pc == self.sentinel {
                break;
            }
            if !first && self.stop_at == Some(pc) {
                res.paused = Some(pc);
                res.at = Some(pc);
                return res;
            }
            // (Stepping: before instruction `pause_after`, or at a
            // breakpoint past `pause_from`.)
            if self.pause_after.is_some_and(|n| self.total_steps >= n)
                || (self.total_steps >= self.pause_from && self.pause_at.contains(&pc))
            {
                self.cur_pc = pc;
                res.paused = Some(pc);
                res.at = Some(pc);
                return res;
            }
            first = false;
            if !self.stop_on_oep_in.is_empty() && res.steps > 0 {
                let in_oep = self
                    .stop_on_oep_in
                    .iter()
                    .any(|&(lo, hi)| pc >= lo && pc < hi);
                let prev_in_oep = prev.is_some_and(|p| {
                    self.stop_on_oep_in
                        .iter()
                        .any(|&(lo, hi)| p >= lo && p < hi)
                });
                if in_oep && self.top_of_stack() == Some(self.sentinel) {
                    res.reached = Some(pc);
                    res.at = Some(pc);
                    return res;
                }
                if in_oep && Some((pc, self.sp())) == vmp_ctor_ret {
                    res.reached = Some(pc);
                    res.at = Some(pc);
                    return res;
                }
                if !in_oep
                    && prev_in_oep
                    && vmp_ctor_ret.is_none()
                    && prev.is_some_and(|p| self.called_from(p))
                    && self.calls.keys().any(|k| {
                        k.starts_with("GetEnvironmentStrings") || k.starts_with("GetCommandLine")
                    })
                    && let Some(ret_pc) = self.top_of_stack()
                {
                    vmp_ctor_ret = Some((ret_pc, self.sp().wrapping_add(self.ptr() as u64)));
                }
            }
            if !self.stop_on_written_in.is_empty()
                && self.stop_on_written_in.iter().any(|&(lo, hi)| pc >= lo && pc < hi)
                && self.written.contains(&pc)
            {
                res.reached = Some(pc);
                res.at = Some(pc);
                return res;
            }
            // (Not where code goes on into bytes written in its own
            // section: a later stage of the stub decrypting itself where
            // it runs, as ASProtect's loader does in `.data`. Nor where
            // it jumps into VirtualAlloc'd `heap`/`mapped` memory or the
            // stack: multi-stage protector loaders unpack a second stage
            // there before decrypting the real program into the PE's own
            // image sections (`binary`).)
            // (Nor, in the stub's own section, unless the code that went
            // there is somewhere else and jumped: a loader that wrote the
            // program over its own first stage, ASProtect's, going to it
            // from memory it allocated. Not a call: ASProtect's test of a
            // `ret` it writes there and calls.)
            if let Some((lo, hi)) = self.stop_on_written
                && self.region(pc) == Some("binary")
                && (pc < lo
                    || pc >= hi
                    || (own_section && prev.is_some_and(|p| (p < lo || p >= hi) && !self.called_from(p))))
                && self.written.contains(&pc)
                && !(same_stage && prev.is_some_and(|p| self.same_section(p, pc)))
            {
                res.reached = Some(pc);
                res.at = Some(pc);
                return res;
            }
            if res.steps >= self.max_steps {
                res.stop = Some(format!("still running after {} steps", res.steps));
                res.at = Some(pc);
                return res;
            }
            res.steps += 1;
            self.total_steps += 1;
            self.step_no = res.steps;
            self.cur_pc = pc;
            prev = Some(pc);
            let r = match (a64.as_mut(), a32.as_mut(), mips.as_mut(), riscv.as_mut()) {
                (Some(l), _, _, _) => self.step_a64(l, pc),
                (_, Some(l), _, _) => self.step_a32(l, pc),
                (_, _, Some(l), _) => self.step_mips(l, pc),
                (_, _, _, Some(l)) => self.step_riscv(l, pc),
                _ => self.step(&mut lifter, pc),
            };
            match r {
                Ok(next) => pc = next,
                Err(_) if self.pthread_exited.is_some() => {
                    res.ret_int = self.pthread_exited.take().unwrap_or(0);
                    return res;
                }
                Err(_) if self.exited.is_some() => {
                    res.exit = self.exited.take();
                    break;
                }
                Err(e) => {
                    res.stop = Some(e);
                    res.at = Some(pc);
                    return res;
                }
            }
        }
        res.ret_int = as_u(self.reg(self.int_ret_reg()), 8);
        // (RISC-V: a0, and a1 with it for 64 bits on RV32; a float in fa0.)
        if self.riscv.is_some() {
            if self.bits == 32 {
                let lo = mask(res.ret_int, 4);
                let hi = mask(as_u(self.reg(super::riscv::A1), 8), 4);
                res.ret_int = lo;
                res.ret_lo = Some(lo);
                res.ret_hi = Some(hi);
            }
            if let V::F(f) = self.reg(super::riscv::FA0) {
                res.ret_float = Some(f);
            }
            return res;
        }
        // (MIPS: v0, and v1 with it for 64 bits, the high word first on a
        // big-endian machine; a float in $f0.)
        if self.mips.is_some() {
            let (v0, v1) = (mask(as_u(self.reg(2), 8), 4), mask(as_u(self.reg(3), 8), 4));
            let (lo, hi) = if self.big { (v1, v0) } else { (v0, v1) };
            res.ret_int = v0;
            res.ret_hi = Some(hi);
            res.ret_lo = Some(lo);
            if let V::F(f) = self.reg(self.fret_reg()) {
                res.ret_float = Some(f);
            }
            return res;
        }
        if self.arm32 || self.bits == 32 {
            // (r1 on 32-bit ARM, edx on x86: register 1 and 2.)
            let hi = if self.arm32 { 1 } else { 2 };
            res.ret_hi = Some(mask(as_u(self.reg(hi), 8), 4));
        }
        if self.arm32 {
            res.ret_int = mask(res.ret_int, 4);
            if let V::F(f) = self.reg(self.fret_reg()) {
                res.ret_float = Some(f);
            }
        } else if self.bits == 32 {
            res.ret_int = mask(res.ret_int, 4);
            if self.depth > 0 {
                res.ret_float = Some(as_f(self.reg(x86_fpu0() + (self.depth - 1) as u8), 8));
            }
        } else if let V::F(f) = self.reg(self.fret_reg()) {
            res.ret_float = Some(f);
        }
        res
    }

    /// Memory from a dump (`dumps`), at its address, as it was there: a
    /// region of its own where nothing was set up, over the binary's
    /// sections where it lies on them; not counted as written.
    pub fn load_dump(&mut self, a: u64, bytes: &[u8]) -> Result<(), String> {
        let Some(end) = a.checked_add(bytes.len() as u64) else {
            return Err(format!("a dump at 0x{a:x} runs past the end of memory"));
        };
        if bytes.is_empty() {
            return Ok(());
        }
        let covered = |m: &Self, x: u64| m.region(x).is_some();
        let mut x = a;
        while x < end {
            if !covered(self, x) {
                self.mem.regions.push((a, end, "dump"));
                break;
            }
            x = (x / PAGE + 1) * PAGE;
        }
        let mut x = a;
        while x < end {
            let p = x / PAGE;
            let n = ((p + 1) * PAGE).min(end) - x;
            let from = (x - a) as usize;
            let pg = self.page(p)?;
            let at = (x % PAGE) as usize;
            pg[at..at + n as usize].copy_from_slice(&bytes[from..from + n as usize]);
            x += n;
        }
        Ok(())
    }

    /// The machine's architecture.
    pub fn arch(&self) -> crate::model::Arch {
        self.obj.arch
    }

    /// A register set by the name `state` gives it (`rax`, `x0`, `r0`,
    /// `sp`); false for a name it doesn't have.
    pub fn set_named(&mut self, name: &str, v: u64) -> bool {
        let r: Option<u8> = if self.arm {
            match name {
                "sp" => Some(super::arm64::SP),
                n => n.strip_prefix('x').and_then(|k| k.parse().ok()).filter(|k: &u8| *k < 31),
            }
        } else if self.arm32 {
            match name {
                "sp" => Some(13),
                "lr" => Some(14),
                n => n.strip_prefix('r').and_then(|k| k.parse().ok()).filter(|k: &u8| *k < 13),
            }
        } else if self.mips.is_some() {
            MIPS_GPRS
                .iter()
                .position(|n| *n == name)
                .map(|k| k as u8)
                .or_else(|| name.strip_prefix('$').and_then(|k| k.parse().ok()).filter(|k: &u8| *k < 32))
                .filter(|&k| k != 0)
        } else if self.riscv.is_some() {
            match name {
                "fp" => Some(8),
                _ => RISCV_GPRS
                    .iter()
                    .position(|n| *n == name)
                    .map(|k| k as u8)
                    .or_else(|| name.strip_prefix('x').and_then(|k| k.parse().ok()).filter(|k: &u8| *k < 32))
                    .filter(|&k| k != 0),
            }
        } else {
            let names64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];
            let names32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
            names64
                .iter()
                .position(|n| *n == name)
                .or_else(|| names32.iter().position(|n| *n == name))
                .map(|k| k as u8)
                .or_else(|| name.strip_prefix('r').and_then(|k| k.parse().ok()).filter(|k: &u8| (8..16).contains(k)))
        };
        match r {
            Some(r) => {
                self.set_reg(r, V::I(v));
                true
            }
            None => false,
        }
    }

    /// Run on from a dump's thread: its registers set (`set_named`), its
    /// flags word (x86's EFLAGS, ARM's NZCV and Thumb bit), from `pc`;
    /// until the code returns past where it began, stops, or `max_steps`.
    pub fn start_from(&mut self, pc: u64, flags: Option<u64>) -> CallResult {
        self.temps.clear();
        let fixed = match flags {
            Some(f) if self.arm || self.arm32 => {
                // N Z C V -> SF ZF CF OF.
                let bit = |k: u32| (f >> k) & 1;
                bit(29) | bit(30) << 1 | bit(31) << 2 | bit(28) << 3
            }
            Some(f) => {
                let bit = |k: u32| (f >> k) & 1;
                bit(0) | bit(6) << 1 | bit(7) << 2 | bit(11) << 3 | bit(2) << 4 | bit(4) << 5
            }
            None => 0,
        };
        self.flags = Some(FlagRec { op: FlagOp::Fixed, a: V::I(fixed), b: V::I(0), w: 8 });
        if self.arm32 {
            self.thumb = flags.is_some_and(|f| f & 0x20 != 0) || pc & 1 == 1;
            self.it_queue.clear();
        }
        self.run_from(pc & if self.arm32 { !1 } else { !0 }, false, CallResult::default())
    }

    /// The machine as it is, paused at `pc` (the emulator page, `run`'s
    /// `pause`): the instruction there, the registers (the general ones,
    /// the flags, the vector and floating-point ones holding something),
    /// the top of the stack.
    pub fn state(&mut self, pc: u64) -> serde_json::Value {
        use serde_json::json;
        let w = if self.bits == 32 { 4 } else { 8 };
        let gprs: Vec<String> = if self.arm {
            (0..31).map(|i| format!("x{i}")).chain(["sp".to_string()]).collect()
        } else if self.arm32 {
            (0..13).map(|i| format!("r{i}")).chain(["sp", "lr", "pc"].map(String::from)).collect()
        } else if self.mips.is_some() {
            MIPS_GPRS.iter().map(|s| s.to_string()).chain(["hi", "lo"].map(String::from)).collect()
        } else if self.riscv.is_some() {
            RISCV_GPRS.iter().map(|s| s.to_string()).collect()
        } else if self.bits == 64 {
            ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
                .iter()
                .map(|s| s.to_string())
                .chain((8..16).map(|i| format!("r{i}")))
                .collect()
        } else {
            ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"].iter().map(|s| s.to_string()).collect()
        };
        let mut regs = Vec::new();
        for (r, name) in gprs.iter().enumerate() {
            // (MIPS: hi and lo after the 32.)
            let r = if self.mips.is_some() && r >= 32 { [super::mips::HI, super::mips::LO][r - 32] as usize } else { r };
            let v = if self.arm32 && r == 15 { pc } else { mask(as_u(self.reg(r as u8), 8), w) };
            regs.push(json!({ "name": name, "hex": format!("{v:x}"), "value": v }));
        }
        // (MIPS and RISC-V have none: their comparisons set registers.)
        let flags = self
            .flags
            .as_ref()
            .filter(|_| self.mips.is_none() && self.riscv.is_none())
            .map(|f| {
                let (cf, zf, sf, of, _) = Self::flag_bits(f);
                json!({ "c": cf, "z": zf, "s": sf, "o": of })
            });
        // The vector and floating-point registers holding something.
        let (base, n, prefix) = if self.arm {
            (super::arm64::V0, 32, "v")
        } else if self.arm32 {
            (super::arm32::D0, 32, "d")
        } else if self.mips.is_some() {
            // (MIPS: the even/odd pairs, $f0 the first: shown as doubles.)
            (super::mips::D0, 16, "f")
        } else if self.riscv.is_some() {
            (super::riscv::F0, 32, "f")
        } else {
            (super::x86::XMM0, if self.bits == 64 { 16 } else { 8 }, "xmm")
        };
        let mut vecs = Vec::new();
        for k in 0..n {
            if let Some(v) = self.regs.get(&(base + k as u8)) {
                let (hex, float) = match v {
                    V::I(i) => (format!("{i:x}"), None),
                    V::X(x) => (format!("{x:x}"), None),
                    V::F(f) => (format!("{:x}", f.to_bits()), Some(*f)),
                };
                let name = if self.riscv.is_some() {
                    RISCV_FPRS.get(k).copied().unwrap_or("f?").to_string()
                } else {
                    let k = if self.mips.is_some() { 2 * k } else { k };
                    format!("{prefix}{k}")
                };
                vecs.push(json!({ "name": name, "hex": hex, "float": float }));
            }
        }
        // The top of the stack: 16 words.
        let sp = mask(as_u(self.reg(self.sp_reg()), 8), w);
        let mut stack = Vec::new();
        for k in 0..16u64 {
            let a = sp.wrapping_add(k * w as u64);
            match self.read_uint(a, w) {
                Ok(v) => {
                    let name = if v == mask(self.sentinel, w) {
                        Some("the run's return".to_string())
                    } else {
                        self.name_of(v)
                    };
                    stack.push(json!({ "address": format!("{a:x}"), "hex": format!("{v:x}"), "name": name }))
                }
                Err(_) => break,
            }
        }
        // The instruction there and the next ones, as the disassembly
        // prints them (in the order they lie, not as they will run).
        let thumb = self.arm32 && (self.thumb || (pc & 1) != 0);
        let base_pc = if self.arm32 { pc & !1 } else { pc };
        let mut next = Vec::new();
        let decoder = match self.obj.arch {
            crate::model::Arch::RiscV32 | crate::model::Arch::RiscV64 => {
                Some(Box::new(crate::disasm::riscv::RiscvDecoder::with_exts(
                    self.obj.arch == crate::model::Arch::RiscV64,
                    self.obj.riscv_exts(),
                )) as Box<dyn crate::disasm::InsnDecoder>)
            }
            _ => crate::disasm::code_decoder(self.obj.arch, self.big, thumb),
        };
        if let (Ok(bytes), Some(mut d)) = (self.read(base_pc, 128), decoder) {
            let names = |a: u64| self.name_of(a);
            let mut off = 0usize;
            while next.len() < 10 && off + 16 <= bytes.len() {
                let i = d.decode(&bytes[off..], base_pc + off as u64, false, &names);
                if i.len == 0 {
                    break;
                }
                next.push(json!({ "address": format!("{:x}", base_pc + off as u64), "text": i.text }));
                off += i.len;
            }
        }
        let text = next.first().map(|n| n["text"].clone());
        json!({
            "pc": format!("{base_pc:x}"),
            "function": self.name_of(base_pc).or_else(|| (self.ctx.inside)(base_pc).map(|(n, off)| format!("{n}+0x{off:x}"))),
            "instruction": text,
            "next": next,
            "thumb": self.arm32.then_some(thumb),
            "step": self.total_steps,
            "registers": regs,
            "flags": flags,
            "vectors": vecs,
            "stack": stack,
        })
    }

    /// The memory set up, by kind (`binary`, `heap`, `mapped`, ...): where
    /// each part starts and ends.
    pub fn regions(&self) -> Vec<(u64, u64, &'static str)> {
        self.mem.regions.clone()
    }

    /// The word at the top of the stack (a call's return address, just
    /// after the call).
    pub fn top_of_stack(&mut self) -> Option<u64> {
        let (sp, p) = (self.sp(), self.ptr());
        self.read_uint(sp, p).ok()
    }

    /// The integer result register as it is (after a call, paused).
    pub fn int_result(&mut self) -> u64 {
        let v = as_u(self.reg(self.int_ret_reg()), 8);
        if self.bits == 32 { mask(v, 4) } else { v }
    }

    /// The first `n` (integer) arguments of a call about to be made
    /// (paused at the call instruction), where the calling convention
    /// puts them.
    pub fn arg_values(&mut self, n: usize) -> Result<Vec<u64>, String> {
        let sp = self.sp();
        let mut out = Vec::new();
        match self.conv {
            Conv::Cdecl32 => {
                for i in 0..n {
                    out.push(self.read_uint(sp + 4 * i as u64, 4)?);
                }
            }
            Conv::SysV | Conv::Win64 | Conv::Aapcs64 | Conv::RiscV64 | Conv::RiscV32 => {
                let (ints, _) = super::arg_reg_lists(self.conv);
                let home = if self.conv == Conv::Win64 { 32 } else { 0 };
                let w = self.ptr();
                for i in 0..n {
                    let v = if i < ints.len() {
                        mask(as_u(self.reg(ints[i]), 8), w)
                    } else {
                        self.read_uint(sp + home + (w as u64) * (i - ints.len()) as u64, w)?
                    };
                    out.push(v);
                }
            }
            _ => return Err("arguments of this calling convention aren't read".into()),
        }
        Ok(out)
    }

    /// The arguments where the calling convention puts them.
    fn place_args(&mut self, args: &[Arg]) -> Result<(), String> {
        let p = self.ptr() as u64;
        match self.conv {
            Conv::Cdecl32 => {
                // Pushed last to first: each 4 bytes, a double 8.
                let mut words: Vec<u32> = Vec::new();
                for a in args {
                    match a {
                        Arg::Int(i) => words.push(*i as u32),
                        Arg::Float(f) => words.push(f.to_bits()),
                        Arg::Double(d) => {
                            let b = d.to_bits();
                            words.push(b as u32);
                            words.push((b >> 32) as u32);
                        }
                    }
                }
                for w in words.iter().rev() {
                    self.push(*w as u64)?;
                }
            }
            // (AAPCS64 and RV64 as System V: a0-a7/x0-x7 and fa0-fa7/v0-v7
            // counted apart, the rest on the stack from sp up, 16-byte aligned.)
            Conv::SysV | Conv::Win64 | Conv::Aapcs64 | Conv::RiscV64 => {
                let (ints, floats) = super::arg_reg_lists(self.conv);
                let win = self.conv == Conv::Win64;
                let (mut i, mut f) = (0usize, 0usize);
                let mut stack: Vec<u64> = Vec::new();
                for (k, a) in args.iter().enumerate() {
                    let fl = !matches!(a, Arg::Int(_));
                    let (ri, rf) = if win { (k, k) } else { (i, f) };
                    let v = match a {
                        Arg::Int(x) => *x as u64,
                        Arg::Double(d) => d.to_bits(),
                        Arg::Float(x) => x.to_bits() as u64,
                    };
                    if fl && rf < floats.len() {
                        let fv = match a {
                            Arg::Double(d) => *d,
                            Arg::Float(x) => *x as f64,
                            Arg::Int(_) => 0.0,
                        };
                        // (AArch64: a float as its bits, as `step_a64`
                        // keeps them.)
                        match a {
                            Arg::Float(x) if self.arm => self.set_reg(floats[rf], V::I(x.to_bits() as u64)),
                            _ => self.set_reg(floats[rf], V::F(fv)),
                        }
                        f += 1;
                        if win {
                            // (Win64 also passes it in the integer register
                            // of its place for a variadic callee.)
                            self.set_reg(ints[rf.min(ints.len() - 1)], V::I(v));
                        }
                    } else if !fl && ri < ints.len() {
                        self.set_reg(ints[ri], V::I(v));
                        i += 1;
                    } else {
                        stack.push(v);
                    }
                }
                // Stack arguments, then Win64's 32 bytes of home space.
                if stack.len() % 2 == 1 {
                    self.push(0)?;
                }
                for v in stack.iter().rev() {
                    self.push(*v)?;
                }
                if win {
                    for _ in 0..4 {
                        self.push(0)?;
                    }
                }
                let _ = p;
            }
            // (AAPCS, hard float: r0-r3 a word each, doubles in d0-d7,
            // floats in the singles after them; the rest on the stack, a
            // double at a multiple of 8.)
            Conv::Aapcs32 => {
                let (mut core, mut nd, mut ns) = (0u8, 0u8, 0u8);
                let mut stack: Vec<u32> = Vec::new();
                for a in args {
                    match a {
                        Arg::Int(x) if core < 4 => {
                            self.set_reg(core, V::I(*x as u32 as u64));
                            core += 1;
                        }
                        Arg::Int(x) => stack.push(*x as u32),
                        Arg::Double(d) if nd < 8 => {
                            self.set_reg(super::arm32::D0 + nd, V::F(*d));
                            nd += 1;
                            ns = ns.max(2 * nd);
                        }
                        Arg::Double(d) => {
                            if stack.len() % 2 == 1 {
                                stack.push(0);
                            }
                            let b = d.to_bits();
                            stack.push(b as u32);
                            stack.push((b >> 32) as u32);
                        }
                        Arg::Float(f) if ns.max(2 * nd) < 16 => {
                            let k = ns.max(2 * nd);
                            self.set_reg(super::arm32::S0 + k, V::F(*f as f64));
                            ns = k + 1;
                        }
                        Arg::Float(f) => stack.push(f.to_bits()),
                    }
                }
                if stack.len() % 2 == 1 {
                    self.push(0)?;
                }
                for w in stack.iter().rev() {
                    self.push(*w as u64)?;
                }
            }
            // (RV32 ILP32D: a0-a7 for ints, fa0-fa7 for floats/doubles,
            // overflow on the stack 4-byte aligned, 16-byte aligned overall.)
            Conv::RiscV32 => {
                let (mut ni, mut nf) = (0u8, 0u8);
                let mut stack: Vec<u32> = Vec::new();
                for a in args {
                    match a {
                        Arg::Int(x) if ni < 8 => {
                            self.set_reg(super::riscv::A0 + ni, V::I(*x as u32 as u64));
                            ni += 1;
                        }
                        Arg::Int(x) => stack.push(*x as u32),
                        Arg::Float(f) if nf < 8 => {
                            self.set_reg(super::riscv::FA0 + nf, V::F(*f as f64));
                            nf += 1;
                        }
                        Arg::Float(f) => stack.push(f.to_bits()),
                        Arg::Double(d) if nf < 8 => {
                            self.set_reg(super::riscv::FA0 + nf, V::F(*d));
                            nf += 1;
                        }
                        Arg::Double(d) => {
                            if stack.len() % 2 == 1 {
                                stack.push(0);
                            }
                            let b = d.to_bits();
                            stack.push(b as u32);
                            stack.push((b >> 32) as u32);
                        }
                    }
                }
                while !stack.len().is_multiple_of(4) {
                    stack.push(0);
                }
                for w in stack.iter().rev() {
                    self.push(*w as u64)?;
                }
            }
            // (o32: each argument in words, a double at an even one;
            // the first four words in a0-a3, the rest on the stack from sp
            // + 16, above a home for a0-a3. Floating-point ones first in
            // the list in $f12 and $f14 instead.)
            Conv::O32 => {
                let mut words: Vec<u32> = Vec::new();
                for (k, a) in args.iter().enumerate() {
                    let leading_float = k < 2 && args[..k].iter().all(|x| !matches!(x, Arg::Int(_)));
                    match a {
                        Arg::Int(x) => words.push(*x as u32),
                        Arg::Float(f) => {
                            if leading_float {
                                self.set_reg(super::mips::F0 + 12 + 2 * k as u8, V::F(*f as f64));
                            }
                            words.push(f.to_bits());
                        }
                        Arg::Double(d) => {
                            if leading_float {
                                self.set_reg(super::mips::D0 + 6 + k as u8, V::F(*d));
                            }
                            if words.len() % 2 == 1 {
                                words.push(0);
                            }
                            let b = d.to_bits();
                            let (first, second) = if self.big { (b >> 32, b) } else { (b, b >> 32) };
                            words.push(first as u32);
                            words.push(second as u32);
                        }
                    }
                }
                let sp = self.sp() & !7;
                let sp = sp.wrapping_sub((16 + 4 * (words.len().saturating_sub(4) as u64 + 1)) & !7);
                self.set_reg(self.sp_reg(), V::I(sp));
                for (k, w) in words.iter().enumerate() {
                    if k < 4 {
                        self.set_reg(4 + k as u8, V::I(*w as u64));
                    }
                    self.write_uint(sp + 4 * k as u64, *w as u64, 4)?;
                }
            }
            _ => return Err("not a calling convention this runs".into()),
        }
        Ok(())
    }

    /// The memory operand's address of an instruction, from the registers.
    fn mem_addr(&self, ins: &Instruction) -> Result<u64, String> {
        // (fs: and gs: from the thread's blocks.)
        let seg = match ins.memory_segment() {
            Register::FS => self.fs_base,
            Register::GS => self.gs_base,
            _ => 0,
        };
        if ins.is_ip_rel_memory_operand() {
            return Ok(ins.ip_rel_memory_address());
        }
        let r = |reg: Register| -> u64 {
            if reg == Register::None {
                return 0;
            }
            let full = reg.full_register();
            let n = super::x86::reg_no(full);
            let v = as_u(self.reg(n), 8);
            match reg.size() {
                4 => mask(v, 4),
                2 => mask(v, 2),
                _ => v,
            }
        };
        let a = r(ins.memory_base())
            .wrapping_add(r(ins.memory_index()).wrapping_mul(ins.memory_index_scale() as u64))
            .wrapping_add(ins.memory_displacement64())
            .wrapping_add(seg);
        Ok(if self.bits == 32 { mask(a, 4) } else { a })
    }

    /// One instruction: its effect, and where the program goes next.
    fn step(&mut self, lifter: &mut super::x86::Lifter, pc: u64) -> Result<u64, String> {
        // (Debugging: each instruction's address, on standard error.)
        if self.trace {
            eprintln!("emulated {pc:#x}");
        }
        if self.snapshot.as_ref().is_some_and(|(_, at)| *at == pc)
            || (self.snapshot.is_some() && self.snapshot_after == Some(self.step_no))
        {
            let (dir, _) = self.snapshot.take().unwrap_or_default();
            self.write_snapshot(&dir)
                .map_err(|e| format!("writing the snapshot to {dir}: {e}"))?;
        }
        if self.regtrace.is_some() {
            self.trace_regs(pc);
        }
        // An import's thunk, reached through its slot (a library's PLT
        // entry jumping there): the stand-in, then back to the caller.
        if let Some(n) = self.thunk_name(pc) {
            // (Reached by a jump: the stub's return taken off too.)
            let n = match (n == SYSCALL_STANDIN).then(|| self.syscall_standin()).flatten() {
                Some(m) => {
                    let sp = self.sp();
                    self.set_reg(self.sp_reg(), V::I(sp + 4));
                    m
                }
                None => n,
            };
            *self.calls.entry(n.clone()).or_default() += 1;
            if self.trace {
                eprintln!("call {n} (through its slot)");
            } else if self.trace_calls {
                eprintln!("call {n} after {} instructions", self.step_no);
            }
            if self.win_api(&n, true)? {
                return self.win_return(&n, true).map(|r| r.unwrap_or(0));
            }
            if n == "_dl_runtime_resolve" {
                return self.lazy_bind();
            }
            let Some(stub) = stub_name(&n) else {
                return Err(format!(
                    "calls {n}, which isn't in the binary or a library loaded with it, and has no stand-in here"
                ));
            };
            self.stub(stub, true)?;
            let p = self.ptr();
            let sp = self.sp();
            let ret = self.read_uint(sp, p)?;
            self.set_reg(self.sp_reg(), V::I(sp + p as u64));
            return Ok(ret);
        }
        let bytes = self.read(pc, 15).or_else(|_| {
            // (Near the end of a section: what there is.)
            let mut v = Vec::new();
            for i in 0..15 {
                match self.read(pc + i, 1) {
                    Ok(b) => v.push(b[0]),
                    Err(_) => break,
                }
            }
            if v.is_empty() {
                Err(format!("runs into 0x{pc:x}, which isn't set up"))
            } else {
                Ok(v)
            }
        })?;
        let mut dec = Decoder::with_ip(self.bits, &bytes, pc, DecoderOptions::NONE);
        let ins = dec.decode();
        if ins.is_invalid() {
            return Err(format!(
                "runs into bytes that aren't an instruction at 0x{pc:x}"
            ));
        }
        let next = ins.next_ip();
        use Mnemonic as M;
        // System calls: Linux's common ones, here.
        let sys = match ins.mnemonic() {
            M::Syscall => self.bits == 64,
            M::Int => ins.immediate8() == 0x80 && self.bits == 32,
            M::Sysenter => self.bits == 32,
            _ => false,
        };
        if sys {
            self.syscall(pc)?;
            return Ok(next);
        }
        // The x87 control word and the conversions it rounds: here, not
        // as the decompiler writes them (a C cast).
        match ins.mnemonic() {
            M::Wrfsbase | M::Wrgsbase => {
                let reg = ins.op0_register();
                let v = as_u(self.reg(super::x86::reg_no(reg.full_register())), 8);
                let v = if reg.size() == 4 { mask(v, 4) } else { v };
                if ins.mnemonic() == M::Wrfsbase {
                    self.fs_base = v;
                } else {
                    self.gs_base = v;
                }
                return Ok(next);
            }
            M::Rdfsbase | M::Rdgsbase => {
                let reg = ins.op0_register();
                let v = if ins.mnemonic() == M::Rdfsbase {
                    self.fs_base
                } else {
                    self.gs_base
                };
                let v = if reg.size() == 4 { mask(v, 4) } else { v };
                self.set_reg(super::x86::reg_no(reg.full_register()), V::I(v));
                return Ok(next);
            }
            M::Fnstcw | M::Fstcw => {
                let a = self.mem_addr(&ins)?;
                self.write_uint(a, self.cw as u64, 2)?;
                return Ok(next);
            }
            M::Fldcw => {
                let a = self.mem_addr(&ins)?;
                self.cw = self.read_uint(a, 2)? as u16;
                return Ok(next);
            }
            M::Fninit | M::Finit => {
                self.depth = 0;
                self.cw = 0x037f;
                return Ok(next);
            }
            M::Fist | M::Fistp | M::Fisttp => {
                let x = self.st(0)?;
                let r = if ins.mnemonic() == M::Fisttp {
                    x.trunc()
                } else {
                    self.round_cw(x)
                };
                let w = ins.memory_size().size() as u8;
                let lim = 2f64.powi(w as i32 * 8 - 1);
                let v = if r.is_nan() || r >= lim || r < -lim {
                    1u64 << (w as u32 * 8 - 1)
                } else {
                    r as i64 as u64
                };
                let a = self.mem_addr(&ins)?;
                self.write_uint(a, mask(v, w), w)?;
                if ins.mnemonic() != M::Fist {
                    self.depth -= 1;
                }
                return Ok(next);
            }
            M::Frndint => {
                let x = self.st(0)?;
                let r = self.round_cw(x);
                self.set_reg(self.st_reg(0)?, V::F(r));
                return Ok(next);
            }
            _ => {}
        }
        lifter.fpu_depth = self.depth;
        let stmts = lifter.lift(&ins);
        // (`ret 8`: what it takes off the stack after the return address.)
        let ret_imm = if ins.mnemonic() == M::Ret && ins.op_count() == 1 && ins.op0_kind() == OpKind::Immediate16 {
            ins.immediate16() as u64
        } else {
            0
        };
        let to = self.exec(&stmts, pc, next, ret_imm)?;
        if is_x87_ins(&ins) {
            self.depth -= ins.fpu_stack_increment_info().increment();
            if !(0..=8).contains(&self.depth) {
                return Err(format!("the x87 stack goes out of range at 0x{pc:x}"));
            }
        }
        Ok(to)
    }

    /// The statements one instruction lifts to, run: where it goes next
    /// (`next` unless they jump, call or return). `ret_imm`: what a return
    /// takes off the stack after its address (x86's `ret 8`).
    fn exec(&mut self, stmts: &[Stmt], pc: u64, next: u64, ret_imm: u64) -> Result<u64, String> {
        let mut to = next;
        for s in stmts {
            match &s.kind {
                StmtKind::Assign(l, e) => match l {
                    // (Flags left undefined, `div`'s: none to read.)
                    Loc::Flags if matches!(e, Expr::Unknown(_)) => self.flags = None,
                    Loc::Flags => self.flags = Some(self.eval_flags(e)?),
                    _ => {
                        let mut v = self.eval(e)?;
                        // (AArch64: a single-precision float in a vector
                        // register as its bits, lane 0 of what a vector
                        // instruction reads there: `dup v4.4s, v0.s[0]`.)
                        if self.arm
                            && let (Loc::Reg(r), V::F(f)) = (l, v)
                            && *r >= super::arm64::V0
                            && e.width() == 4
                        {
                            v = V::I((f as f32).to_bits() as u64);
                        }
                        // (x86 the same: `movd xmm0, edx` and `addss` keep
                        // a float's 4 bytes in an XMM register, which an SSE
                        // instruction reads as lanes: -5000's bits, a NaN
                        // to a double, came back as 0xfffffd8f00000000.)
                        if !self.arm
                            && !self.arm32
                            && let (Loc::Reg(r), V::F(f)) = (l, v)
                            && (super::x86::XMM0..super::x86::XMM0 + 32).contains(r)
                            && e.width() == 4
                            && !crate::switches::on("KIRE_EMU_SSE_OFF")
                        {
                            v = V::I((f as f32).to_bits() as u64);
                        }
                        self.set_loc(*l, v)?;
                    }
                },
                StmtKind::Store(a, v, w) => {
                    let a = as_u(self.eval(a)?, 8);
                    let a = if self.bits == 32 { mask(a, 4) } else { a };
                    let v = self.eval(v)?;
                    match (v, *w) {
                        (V::F(f), 4) => self.write_uint(a, (f as f32).to_bits() as u64, 4)?,
                        (V::F(f), 8) => self.write_uint(a, f.to_bits(), 8)?,
                        // (An XMM register saved whole: the double, zeros.)
                        (V::F(f), 16) => self.write(a, &(f.to_bits() as u128).to_le_bytes())?,
                        (V::F(_), w) => return Err(format!("stores a {w}-byte float at 0x{pc:x}")),
                        (V::X(x), 16) => self.write(a, &x.to_le_bytes())?,
                        (V::I(x), 16) => self.write(a, &(x as u128).to_le_bytes())?,
                        (v, w) if w <= 8 => self.write_uint(a, mask(as_u(v, w), w), w)?,
                        (_, w) => return Err(format!("stores {w} bytes at once at 0x{pc:x}")),
                    }
                }
                // A write to the thread's block (`mov fs:[0], ecx`).
                StmtKind::Call {
                    callee: Callee::Named(n),
                    args,
                    ..
                } if n.starts_with("__writefs") || n.starts_with("__writegs") => {
                    let w: u8 = match &n[9..] {
                        "byte" => 1,
                        "word" => 2,
                        "dword" => 4,
                        _ => 8,
                    };
                    let base = if n.starts_with("__writefs") {
                        self.fs_base
                    } else {
                        self.gs_base
                    };
                    let off = as_u(self.eval(&args[0])?, 8);
                    let v = as_u(self.eval(&args[1])?, w);
                    self.write_uint(base.wrapping_add(off), mask(v, w), w)?;
                }
                // `xchg`, `xadd`, `lock cmpxchg` with memory: done (one
                // thread).
                StmtKind::Call {
                    callee: Callee::Named(n),
                    args,
                    ret: Some(ret),
                    ..
                } if matches!(
                    n.as_str(),
                    "__atomic_exchange_n" | "__atomic_fetch_add" | "__sync_val_compare_and_swap"
                ) && args.len() == 3 =>
                {
                    // (No wider than a register: a 32-bit program's full
                    // register reads as 8 bytes here, and the next word of
                    // memory would be cleared.)
                    let w = args[1].width().clamp(1, self.ptr());
                    let a = as_u(self.eval(&args[0])?, 8);
                    let a = if self.bits == 32 { mask(a, 4) } else { a };
                    let old = self.read_uint(a, w)?;
                    let x = mask(as_u(self.eval(&args[1])?, w), w);
                    let new = match n.as_str() {
                        "__atomic_exchange_n" => Some(x),
                        "__atomic_fetch_add" => Some(mask(old.wrapping_add(x), w)),
                        _ => {
                            let v = mask(as_u(self.eval(&args[2])?, w), w);
                            (old == x).then_some(v)
                        }
                    };
                    if let Some(v) = new {
                        self.write_uint(a, v, w)?;
                    }
                    // (The register's other bytes as they were, for a narrow
                    // one; a 32-bit write on x86-64 clears the upper half.)
                    let full = self.ptr();
                    let x86_zext32 =
                        w == 4 && !self.arm && !self.arm32 && self.mips.is_none() && self.riscv.is_none();
                    let v = if w >= full || x86_zext32 || matches!(ret, Loc::Temp(_)) {
                        old
                    } else {
                        let cur = as_u(self.eval(&Expr::Loc(*ret))?, 8);
                        (cur & !mask(u64::MAX, w)) | old
                    };
                    self.set_loc(*ret, V::I(v))?;
                }
                // A vector stored (AArch64's `st1`, `vst1q_u8(p, v)`).
                StmtKind::Call {
                    callee: Callee::Named(n),
                    args,
                    ..
                } if self.arm && (n.starts_with("vst1_") || n.starts_with("vst1q_")) && !n.contains("_lane") && args.len() == 2 => {
                    let a = as_u(self.eval(&args[0])?, 8);
                    let v = vec128(self.eval(&args[1])?);
                    let n = if n.starts_with("vst1q_") { 16 } else { 8 };
                    self.write(a, &v.to_le_bytes()[..n])?;
                }
                // Interleaved stores (`vst3q_u8(p, a, b, c)`: a[0], b[0],
                // c[0], a[1], ...).
                StmtKind::Call {
                    callee: Callee::Named(n),
                    args,
                    ..
                } if self.arm
                    && n.len() > 4
                    && n.starts_with("vst")
                    && matches!(n.as_bytes()[3], b'2'..=b'4')
                    && args.len() == 1 + (n.as_bytes()[3] - b'0') as usize =>
                {
                    let k = (n.as_bytes()[3] - b'0') as usize;
                    let q = n.as_bytes().get(4) == Some(&b'q');
                    let bits: u32 = n.rsplit('_').next().and_then(|t| t[1..].parse().ok()).unwrap_or(8);
                    let a = as_u(self.eval(&args[0])?, 8);
                    let regs: Vec<u128> = args[1..].iter().map(|e| self.eval(e).map(vec128)).collect::<Result<_, _>>()?;
                    let lanes = (if q { 128 } else { 64 }) / bits;
                    let es = (bits / 8) as u8;
                    let lm: u128 = if bits == 64 { u64::MAX as u128 } else { (1u128 << bits) - 1 };
                    for i in 0..lanes as usize {
                        for (j, r) in regs.iter().enumerate() {
                            let x = ((r >> (i as u32 * bits)) & lm) as u64;
                            self.write_uint(a + ((i * k + j) as u64) * es as u64, x, es)?;
                        }
                    }
                }
                // One lane stored (`vst1q_lane_u32(p, v, 3)`).
                StmtKind::Call {
                    callee: Callee::Named(n),
                    args,
                    ..
                } if self.arm && n.contains("_lane_u") && n.starts_with("vst1") && args.len() == 3 => {
                    let bits: u32 = n.rsplit("_u").next().and_then(|b| b.parse().ok()).unwrap_or(8);
                    let a = as_u(self.eval(&args[0])?, 8);
                    let v = vec128(self.eval(&args[1])?);
                    let i = as_u(self.eval(&args[2])?, 8) as u32 % (128 / bits);
                    let x = (v >> (i * bits)) as u64;
                    self.write_uint(a, mask(x, (bits / 8) as u8), (bits / 8) as u8)?;
                }
                StmtKind::Call { callee, tail, .. } => {
                    if let Some(t) = self.call_stmt(callee, *tail, next)? {
                        to = t;
                    }
                }
                StmtKind::Return(_) => {
                    to = self.pop_return(ret_imm)?;
                }
                StmtKind::Jump(t) => to = *t,
                StmtKind::Branch(c, t, f) => {
                    to = if as_u(self.eval(c)?, 8) != 0 { *t } else { *f };
                }
                StmtKind::IndirectJump(e, _) => to = as_u(self.eval(e)?, 8),
                // (The x87's exception flags cleared, or waited on: nothing
                // here raises them. A C library's start-up does it.)
                StmtKind::Asm { text, .. }
                    if matches!(
                        text.split_whitespace().next(),
                        Some(
                            "fnclex"
                                | "fclex"
                                | "fwait"
                                | "wait"
                                | "lfence"
                                | "mfence"
                                | "sfence"
                                | "pause"
                                | "cli"
                                | "sti"
                        )
                    ) => {}
                StmtKind::Asm { text, .. }
                    if text.starts_with("mov ") && text.contains("cr8") =>
                {
                    let rest = text[4..].trim();
                    if let Some((lhs, rhs)) = rest.split_once(',') {
                        let (lhs, rhs) = (lhs.trim(), rhs.trim());
                        if rhs == "cr8" {
                            let _ = self.set_named(lhs, self.irql as u64);
                        } else if lhs == "cr8" {
                            let names = [
                                "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
                            ];
                            if let Some(idx) = names.iter().position(|&n| n == rhs) {
                                self.irql = (as_u(self.reg(idx as u8), 8) & 0xf) as u8;
                            }
                        }
                    }
                }
                StmtKind::Asm { text, .. } => {
                    return Err(format!(
                        "runs `{text}` at 0x{pc:x}, an instruction the decompiler doesn't translate"
                    ));
                }
                StmtKind::NoReturn => {
                    return Err(format!("reaches code that doesn't return at 0x{pc:x}"));
                }
                StmtKind::Nop => {}
            }
        }
        Ok(to)
    }

    /// A return: where to (x86: popped, with `ret_imm` more; AArch64:
    /// x30).
    fn pop_return(&mut self, ret_imm: u64) -> Result<u64, String> {
        if self.arm {
            return Ok(as_u(self.reg(super::arm64::LR), 8));
        }
        if self.mips.is_some() {
            return Ok(mask(as_u(self.reg(super::mips::RA), 8), 4));
        }
        if self.riscv.is_some() {
            return Ok(mask(as_u(self.reg(super::riscv::RA), 8), self.ptr()));
        }
        // (32-bit ARM: lr, its low bit the state to go back to.)
        if self.arm32 {
            return Ok(mask(as_u(self.reg(super::arm32::LR), 8), 4));
        }
        let p = self.ptr();
        let sp = self.sp();
        let ret = self.read_uint(sp, p)?;
        self.set_reg(self.sp_reg(), V::I(sp + p as u64 + ret_imm));
        Ok(ret)
    }

    /// A call's return address kept where the callee finds it (x86:
    /// pushed; AArch64: x30; MIPS/RISC-V: ra).
    fn link_return(&mut self, ret: u64) -> Result<(), String> {
        if self.arm {
            self.set_reg(super::arm64::LR, V::I(ret));
            return Ok(());
        }
        if self.mips.is_some() {
            self.set_reg(super::mips::RA, V::I(ret));
            return Ok(());
        }
        if self.riscv.is_some() {
            self.set_reg(super::riscv::RA, V::I(ret));
            return Ok(());
        }
        if self.arm32 {
            let back = if ret == self.sentinel { ret } else { ret | self.thumb as u64 };
            self.set_reg(super::arm32::LR, V::I(back));
            return Ok(());
        }
        self.push(ret)
    }

    /// 32-bit ARM: whether the code at `a` is Thumb code (its symbols, else
    /// its code).
    fn thumb_at(&mut self, a: u64) -> bool {
        if a & 1 == 1 {
            return true;
        }
        if let Some(t) = (self.ctx.thumb)(a) {
            return t;
        }
        match self.read(a, 256).or_else(|_| self.read(a, 16)) {
            Ok(b) => super::arm32::guess_thumb(&b, a),
            Err(_) => false,
        }
    }

    /// One 32-bit ARM instruction (see `step`): in the state it runs in,
    /// under its condition (its own or an `it` block's); a jump or return
    /// to an odd address goes to Thumb code, `blx` to an address changes
    /// the state.
    fn step_a32(&mut self, lifter: &mut super::arm32::Lifter, pc: u64) -> Result<u64, String> {
        use yaxpeax_arm::armv7::ConditionCode;
        if self.trace {
            eprintln!("emulated {pc:#x}{}", if self.thumb { " (thumb)" } else { "" });
        }
        // (Reached at an odd address: Thumb code.)
        let pc = if pc & 1 == 1 {
            self.thumb = true;
            pc & !1
        } else {
            pc
        };
        if let Some(n) = self.thunk_name(pc) {
            *self.calls.entry(n.clone()).or_default() += 1;
            if self.trace {
                eprintln!("call {n} (through its slot)");
            } else if self.trace_calls {
                eprintln!("call {n} after {} instructions", self.step_no);
            }
            let Some(stub) = stub_name(&n) else {
                return Err(format!(
                    "calls {n}, which isn't in the binary or a library loaded with it, and has no stand-in here"
                ));
            };
            self.stub(stub, true)?;
            let back = self.pop_return(0)?;
            return Ok(self.arm32_go(back, true));
        }
        let bytes = self
            .read(pc, 4)
            .or_else(|_| self.read(pc, 2))
            .map_err(|_| format!("runs into 0x{pc:x}, which isn't set up"))?;
        let ins = super::arm32::decode(&bytes, pc, pc, self.thumb)
            .ok_or_else(|| format!("runs into bytes that aren't an instruction at 0x{pc:x}"))?;
        let next = pc + ins.len as u64;
        if ins.it {
            self.it_queue = super::arm32::it_conditions(ins.word).into();
            return Ok(next | self.thumb as u64);
        }
        let in_it = !self.it_queue.is_empty();
        let cond = self.it_queue.pop_front().unwrap_or(ins.cond);
        // (In an `it` block: its condition is the instruction's, as the
        // lifter takes it, so a 16-bit `movs` there sets no flags. `ite lt;
        // movlt r0, #1; movge r0, #0` gave 0 for a less-than: 64-bit
        // compares, lt64 in pairs.c.)
        let mut ins = ins;
        if in_it && !crate::switches::on("KIRE_EMU_ARM32_IT_FLAGS_OFF") {
            ins.cond = cond;
        }
        if cond != ConditionCode::AL {
            let c = lifter.cond(cond);
            if as_u(self.eval(&c)?, 8) & 1 == 0 {
                return Ok(next | self.thumb as u64);
            }
        }
        let w = ins.word;
        // `svc`: in bare-metal ARM/Cortex-M mode (`arm_vector_base` set),
        // dispatch through the exception vector table; otherwise Linux EABI
        // syscall (number in r7, or OABI `svc #0x900000 + n`).
        if (!self.thumb && w & 0x0f00_0000 == 0x0f00_0000) || (self.thumb && ins.len == 2 && w >> 8 == 0xdf) {
            if self.arm_vector_base.is_some() {
                return self.arm_exception(0x08, 0x2c, next | self.thumb as u64);
            }
            if crate::switches::on("KIRE_EMU_ARM32_SVC_OFF") {
                return Err(format!("makes a system call (svc) at 0x{pc:x}, which 32-bit ARM code doesn't run here yet"));
            }
            let imm = if self.thumb { w & 0xff } else { w & 0x00ff_ffff };
            if imm >= 0x90_0000 && !self.elf_os.is_bsd() {
                self.set_reg(7, V::I((imm - 0x90_0000) as u64));
            }
            self.syscall_with_imm(pc, imm as u64)?;
            if self.elf_os.is_bsd() {
                lifter.reset_flags_by();
            }
            return Ok(next | self.thumb as u64);
        }
        // A return through the stack (`pop {.., pc}`, `ldmia sp!, {.., pc}`,
        // `ldr pc, [sp], #4`): what it pops, not lr, is where it goes.
        let list = if self.thumb && ins.len == 2 && w & 0xff00 == 0xbd00 {
            Some((w & 0xff) | 0x8000)
        } else if (self.thumb && ins.len == 4 && w >> 16 == 0xe8bd && w & 0x8000 != 0)
            || (!self.thumb && w & 0x0fff_8000 == 0x08bd_8000)
        {
            Some(w & 0xffff)
        } else {
            None
        };
        let single = !self.thumb && w & 0x0fff_ffff == 0x049d_f004
            || (self.thumb && ins.len == 4 && w == 0xf85d_fb04);
        if let Some(l) = list {
            let sp = self.sp();
            let at = sp + 4 * (l.count_ones() as u64 - 1);
            let back = self.read_uint(at, 4)?;
            self.set_reg(super::arm32::LR, V::I(back));
        } else if single {
            let back = self.read_uint(self.sp(), 4)?;
            self.set_reg(super::arm32::LR, V::I(back));
        }
        // (`blx imm`: to the other state.)
        let blx_imm = if self.thumb {
            ins.len == 4 && w >> 27 == 0b11110 && w & 0xd000 == 0xc000
        } else {
            w >> 25 == 0b111_1101
        };
        let kinds = lifter.lift(&ins, pc);
        // (Through a register or the stack: its low bit says the state.)
        let through = kinds.iter().any(|k| {
            matches!(
                k,
                StmtKind::Return(_)
                    | StmtKind::IndirectJump(..)
                    | StmtKind::Call {
                        callee: Callee::Ptr(_),
                        ..
                    }
            )
        });
        let mut stmts: Vec<Stmt> = kinds.into_iter().map(|k| Stmt::new(k, pc)).collect();
        // A shift by a register: by its low byte, 32 or more giving 0 (or
        // the sign, `asr`), not by its low 5 bits as x86's (libgcc's
        // __udivmoddi4 shifts by 32 - n and n - 32: 7 / 2 came out 0).
        if !crate::switches::on("KIRE_EMU_ARM32_SHIFTS_OFF") {
            for st in &mut stmts {
                st.map_exprs(&mut |e| match e {
                    Expr::Bin(op @ (BinOp::Shl | BinOp::Shr | BinOp::Sar), x, n, 4) if !matches!(*n, Expr::Const(..)) => {
                        let n = Expr::bin(BinOp::And, *n, Expr::c(0xff, 4), 4);
                        let over = if op == BinOp::Sar {
                            Expr::bin(BinOp::Sar, (*x).clone(), Expr::c(31, 4), 4)
                        } else {
                            Expr::c(0, 4)
                        };
                        Expr::Select(
                            Box::new(Expr::cmp(CmpOp::Uge, n.clone(), Expr::c(32, 4), 4)),
                            Box::new(over),
                            Box::new(Expr::bin(op, *x, n, 4)),
                        )
                    }
                    e => e,
                });
            }
        }
        let to = self.exec(&stmts, pc, next, 0)?;
        if to == next {
            return Ok(next | self.thumb as u64);
        }
        if self.arm_vector_base.is_some() && through && (to & 0xffff_fff0) == 0xffff_fff0 {
            return self.arm_exc_return();
        }
        if blx_imm {
            self.thumb = !self.thumb;
            return Ok(to & !1 | self.thumb as u64);
        }
        Ok(self.arm32_go(to, through))
    }

    /// One MIPS instruction (o32), and its delay slot with a branch, a
    /// jump or a call: where control goes is taken before the slot runs
    /// (its registers as they were), the slot then run; a branch-likely's
    /// slot only when taken.
    fn step_mips(&mut self, lifter: &mut super::mips::Lifter, pc: u64) -> Result<u64, String> {
        use super::mips::Ctl;
        if self.trace {
            eprintln!("emulated {pc:#x}");
        }
        if let Some(n) = self.thunk_name(pc) {
            *self.calls.entry(n.clone()).or_default() += 1;
            if self.trace {
                eprintln!("call {n} (through its slot)");
            } else if self.trace_calls {
                eprintln!("call {n} after {} instructions", self.step_no);
            }
            let Some(stub) = stub_name(&n) else {
                return Err(format!(
                    "calls {n}, which isn't in the binary or a library loaded with it, and has no stand-in here"
                ));
            };
            self.stub(stub, true)?;
            return self.pop_return(0);
        }
        let word = |m: &mut Self, a: u64| -> Result<u32, String> {
            m.read_uint(a, 4).map(|w| w as u32).map_err(|_| format!("runs into 0x{a:x}, which isn't set up"))
        };
        let w = word(self, pc)?;
        // `syscall`: Linux's (o32: the number in v0, 4000 + n).
        if w & 0xfc00_003f == 0x0000_000c {
            self.syscall(pc)?;
            return Ok(pc + 4);
        }
        // (Each instruction alone: what the lifter knows of registers
        // from the ones before it isn't kept.)
        lifter.forget();
        let (kinds, ctl) = lifter
            .lift(w, pc)
            .ok_or_else(|| format!("runs an instruction at 0x{pc:x} (0x{w:08x}) this doesn't run"))?;
        let stmts = |kinds: Vec<StmtKind>, at: u64| -> Vec<Stmt> { kinds.into_iter().map(|k| Stmt::new(k, at)).collect() };
        let Some(ctl) = ctl else {
            return self.exec(&stmts(kinds, pc), pc, pc + 4, 0);
        };
        self.exec(&stmts(kinds, pc), pc, pc + 4, 0)?;
        let level = self.mips.as_ref().map_or(32, |i| i.level);
        let delayed = crate::disasm::mips::has_delay(w, level);
        let after = pc + if delayed { 8 } else { 4 };
        let taken = |m: &mut Self, c: &Expr| -> Result<bool, String> { Ok(as_u(m.eval(c)?, 8) & 1 != 0) };
        let reg = |m: &Self, r: u8| mask(as_u(m.reg(r), 8), 4);
        let (to, slot) = match &ctl {
            Ctl::Jump(t) => (*t, true),
            Ctl::Call(t) => {
                self.set_reg(super::mips::RA, V::I(after));
                (*t, true)
            }
            Ctl::Branch(c, t) => (if taken(self, c)? { *t } else { after }, true),
            Ctl::Likely(c, t) => {
                if taken(self, c)? {
                    (*t, true)
                } else {
                    (after, false)
                }
            }
            Ctl::CallIf(c, t) => {
                let go = taken(self, c)?;
                self.set_reg(super::mips::RA, V::I(after));
                (if go { *t } else { after }, true)
            }
            Ctl::JumpReg(r) => (reg(self, *r), true),
            Ctl::CallReg(r) => {
                let t = reg(self, *r);
                self.set_reg(super::mips::RA, V::I(after));
                (t, true)
            }
            Ctl::Stop => return Err(format!("stops at 0x{pc:x} (a `break` or trap)")),
        };
        // (A call of the program's own: counted by its name; an import's
        // where its thunk is reached.)
        let call = matches!(ctl, Ctl::Call(_) | Ctl::CallReg(_))
            || (matches!(ctl, Ctl::CallIf(..)) && to != after)
            || matches!(ctl, Ctl::JumpReg(r) if r == super::mips::T9);
        if call && self.thunk_name(to).is_none() {
            let label = self.name_of(to).unwrap_or_else(|| format!("sub_{to:x}"));
            if self.trace_calls && !label.starts_with("sub_") && !label.contains("+0x") {
                eprintln!("call {label} after {} instructions", self.step_no);
            }
            *self.calls.entry(label).or_default() += 1;
        }
        if delayed && slot {
            let sw = word(self, pc + 4)?;
            lifter.forget();
            let (sk, _) = lifter
                .lift(sw, pc + 4)
                .ok_or_else(|| format!("runs an instruction at 0x{:x} (0x{sw:08x}) this doesn't run", pc + 4))?;
            self.exec(&stmts(sk, pc + 4), pc + 4, after, 0)?;
        }
        Ok(to)
    }

    /// One RISC-V instruction (RV32 / RV64 IMAFDC + Zicsr + Zba + Zbb).
    fn step_riscv(&mut self, lifter: &mut super::riscv::Lifter, pc: u64) -> Result<u64, String> {
        use super::riscv::Ctl;
        if self.trace {
            eprintln!("emulated {pc:#x}");
        }
        if let Some(n) = self.thunk_name(pc) {
            *self.calls.entry(n.clone()).or_default() += 1;
            if self.trace {
                eprintln!("call {n} (through its slot)");
            } else if self.trace_calls {
                eprintln!("call {n} after {} instructions", self.step_no);
            }
            let Some(stub) = stub_name(&n) else {
                return Err(format!(
                    "calls {n}, which isn't in the binary or a library loaded with it, and has no stand-in here"
                ));
            };
            self.stub(stub, true)?;
            return self.pop_return(0);
        }
        let lo16 = self
            .read_uint(pc, 2)
            .map(|w| w as u16)
            .map_err(|_| format!("runs into 0x{pc:x}, which isn't set up"))?;
        let (bytes, len, w32) = if lo16 & 3 != 3 {
            let b = lo16.to_le_bytes();
            ([b[0], b[1], 0, 0], 2usize, lo16 as u32)
        } else {
            let w = self
                .read_uint(pc, 4)
                .map(|w| w as u32)
                .map_err(|_| format!("runs into 0x{pc:x}, which isn't set up"))?;
            (w.to_le_bytes(), 4usize, w)
        };
        let next = pc + len as u64;
        let ptr = self.ptr();
        // `ecall`: Linux / BSD RISC-V syscall (number in a7, args in a0..a5, result in a0).
        if len == 4 && w32 == 0x0000_0073 {
            self.syscall(pc)?;
            return Ok(next);
        }
        // `ebreak` / `c.ebreak`
        if (len == 4 && w32 == 0x0010_0073) || (len == 2 && lo16 == 0x9002) {
            return Err(format!("stops at 0x{pc:x} (ebreak)"));
        }
        // Atomic memory operations (`lr`, `sc`, `amo*`): read old value before
        // storing so `rd` always receives the pre-store memory value even if
        // `rd == rs1` or `rd == rs2`.
        if len == 4 && (w32 & 0x7f) == 0x2f {
            let funct5 = (w32 >> 27) & 0x1f;
            let rs2 = ((w32 >> 20) & 0x1f) as u8;
            let rs1 = ((w32 >> 15) & 0x1f) as u8;
            let funct3 = (w32 >> 12) & 7;
            let rd = ((w32 >> 7) & 0x1f) as u8;
            let w: u8 = if funct3 == 3 { 8 } else { 4 };
            let addr = mask(as_u(self.reg(rs1), 8), ptr);
            let ext = |v: u64, w: u8, bits: u32| -> u64 {
                if w == 4 && bits == 64 {
                    sext(v, 4) as u64
                } else {
                    mask(v, w)
                }
            };
            match funct5 {
                0b00010 => {
                    // lr.w / lr.d
                    let old = self.read_uint(addr, w)?;
                    self.riscv_lr = Some(addr);
                    self.set_reg(rd, V::I(ext(old, w, self.bits)));
                    return Ok(next);
                }
                0b00011 => {
                    // sc.w / sc.d
                    let ok = self.riscv_lr == Some(addr);
                    self.riscv_lr = None;
                    if ok {
                        let rhs = mask(as_u(self.reg(rs2), w), w);
                        self.write_uint(addr, rhs, w)?;
                        self.set_reg(rd, V::I(0));
                    } else {
                        self.set_reg(rd, V::I(1));
                    }
                    return Ok(next);
                }
                _ => {
                    let old = self.read_uint(addr, w)?;
                    let rhs = mask(as_u(self.reg(rs2), w), w);
                    let new = match funct5 {
                        0b00001 => rhs, // amoswap
                        0b00000 => mask(old.wrapping_add(rhs), w), // amoadd
                        0b00100 => mask(old ^ rhs, w), // amoxor
                        0b01100 => mask(old & rhs, w), // amoand
                        0b01000 => mask(old | rhs, w), // amoor
                        0b10000 => {
                            if sext(old, w) < sext(rhs, w) { old } else { rhs }
                        }
                        0b10100 => {
                            if sext(old, w) > sext(rhs, w) { old } else { rhs }
                        }
                        0b11000 => old.min(rhs),
                        0b11100 => old.max(rhs),
                        _ => return Err(format!("runs an unknown atomic at 0x{pc:x} (0x{w32:08x})")),
                    };
                    self.write_uint(addr, new, w)?;
                    self.set_reg(rd, V::I(ext(old, w, self.bits)));
                    return Ok(next);
                }
            }
        }
        // M-extension division / remainder never trap on zero or INT_MIN/-1 in RISC-V.
        if len == 4
            && matches!(w32 & 0x7f, 0x33 | 0x3b)
            && (w32 >> 25) == 1
            && ((w32 >> 12) & 4) != 0
        {
            let is_w = (w32 & 0x7f) == 0x3b || self.bits == 32;
            let rs2 = ((w32 >> 20) & 0x1f) as u8;
            let rs1 = ((w32 >> 15) & 0x1f) as u8;
            let funct3 = (w32 >> 12) & 7;
            let rd = ((w32 >> 7) & 0x1f) as u8;
            let res: u64 = if is_w {
                let a = as_u(self.reg(rs1), 4) as u32;
                let b = as_u(self.reg(rs2), 4) as u32;
                let r32 = match funct3 {
                    4 => {
                        let (sa, sb) = (a as i32, b as i32);
                        if sb == 0 {
                            u32::MAX
                        } else if sa == i32::MIN && sb == -1 {
                            i32::MIN as u32
                        } else {
                            sa.wrapping_div(sb) as u32
                        }
                    }
                    5 => a.checked_div(b).unwrap_or(u32::MAX),
                    6 => {
                        let (sa, sb) = (a as i32, b as i32);
                        if sb == 0 {
                            a
                        } else if sa == i32::MIN && sb == -1 {
                            0
                        } else {
                            sa.wrapping_rem(sb) as u32
                        }
                    }
                    _ => a.checked_rem(b).unwrap_or(a),
                };
                if self.bits == 64 {
                    (r32 as i32) as i64 as u64
                } else {
                    r32 as u64
                }
            } else {
                let a = as_u(self.reg(rs1), 8);
                let b = as_u(self.reg(rs2), 8);
                match funct3 {
                    4 => {
                        let (sa, sb) = (a as i64, b as i64);
                        if sb == 0 {
                            u64::MAX
                        } else if sa == i64::MIN && sb == -1 {
                            i64::MIN as u64
                        } else {
                            sa.wrapping_div(sb) as u64
                        }
                    }
                    5 => a.checked_div(b).unwrap_or(u64::MAX),
                    6 => {
                        let (sa, sb) = (a as i64, b as i64);
                        if sb == 0 {
                            a
                        } else if sa == i64::MIN && sb == -1 {
                            0
                        } else {
                            sa.wrapping_rem(sb) as u64
                        }
                    }
                    _ => a.checked_rem(b).unwrap_or(a),
                }
            };
            self.set_reg(rd, V::I(res));
            return Ok(next);
        }
        // Unsigned float <-> int conversions (`fcvt.{wu,lu}.{s,d}` and `fcvt.{s,d}.lu`).
        if len == 4 && (w32 & 0x7f) == 0x53 {
            let funct7 = w32 >> 25;
            let rs2 = (w32 >> 20) & 0x1f;
            let rs1 = ((w32 >> 15) & 0x1f) as u8;
            let rd = ((w32 >> 7) & 0x1f) as u8;
            if matches!(funct7, 0b1100000 | 0b1100001) && (rs2 == 1 || rs2 == 3) {
                let fw = if funct7 == 0b1100000 { 4 } else { 8 };
                let f = as_f(self.reg(super::riscv::F0 + rs1), fw).trunc();
                let v = if rs2 == 1 {
                    let u: u32 = if f.is_nan() || f >= 4294967296.0 {
                        u32::MAX
                    } else if f <= 0.0 {
                        0
                    } else {
                        f as u32
                    };
                    if self.bits == 64 { (u as i32) as i64 as u64 } else { u as u64 }
                } else if f.is_nan() || f >= 18446744073709551616.0 {
                    u64::MAX
                } else if f <= 0.0 {
                    0
                } else {
                    f as u64
                };
                self.set_reg(rd, V::I(v));
                return Ok(next);
            }
            if matches!(funct7, 0b1101000 | 0b1101001) && rs2 == 3 {
                let u = as_u(self.reg(rs1), 8);
                let f = if funct7 == 0b1101000 { (u as f32) as f64 } else { u as f64 };
                self.set_reg(super::riscv::F0 + rd, V::F(f));
                return Ok(next);
            }
        }
        lifter.forget();
        let (_, kinds, ctl) = lifter.lift(&bytes[..len], pc).ok_or_else(|| {
            format!("runs an instruction at 0x{pc:x} (0x{w32:08x}) this doesn't run")
        })?;
        let stmts: Vec<Stmt> = kinds.into_iter().map(|k| Stmt::new(k, pc)).collect();
        self.exec(&stmts, pc, next, 0)?;
        let Some(ctl) = ctl else {
            return Ok(next);
        };
        let to = match &ctl {
            Ctl::Jump(t) => mask(*t, ptr),
            Ctl::Call(t, rd) => {
                if *rd != 0 {
                    self.set_reg(*rd, V::I(next));
                }
                mask(*t, ptr)
            }
            Ctl::Branch(c, t) => {
                if as_u(self.eval(c)?, 8) & 1 != 0 {
                    mask(*t, ptr)
                } else {
                    next
                }
            }
            Ctl::Ret => mask(as_u(self.reg(super::riscv::RA), 8), ptr),
            Ctl::JumpReg(r, off) => {
                mask(as_u(self.reg(*r), 8).wrapping_add(*off as u64) & !1, ptr)
            }
            Ctl::CallReg(r, off, rd) => {
                let t = mask(as_u(self.reg(*r), 8).wrapping_add(*off as u64) & !1, ptr);
                if *rd != 0 {
                    self.set_reg(*rd, V::I(next));
                }
                t
            }
            Ctl::Stop => return Err(format!("stops at 0x{pc:x} (ebreak)")),
        };
        let call = matches!(ctl, Ctl::Call(_, rd) | Ctl::CallReg(_, _, rd) if rd == super::riscv::RA);
        if call && self.thunk_name(to).is_none() {
            let label = self.name_of(to).unwrap_or_else(|| format!("sub_{to:x}"));
            if self.trace_calls && !label.starts_with("sub_") && !label.contains("+0x") {
                eprintln!("call {label} after {} instructions", self.step_no);
            }
            *self.calls.entry(label).or_default() += 1;
        }
        Ok(to)
    }

    /// MIPS's unaligned word instructions: `__lwl(old, addr)` and
    /// `__lwr(old, addr)` the register merged with the bytes they load;
    /// `__swl(addr, v)` and `__swr(addr, v)` the bytes they store (0
    /// back). Big-endian: lwl takes the bytes from addr to the word's end
    /// as the register's high ones; little-endian the other way.
    fn mips_unaligned(&mut self, name: &str, a: u64, b: u64) -> Result<V, String> {
        let big = self.big;
        let (left, load) = match name {
            "__lwl" => (true, true),
            "__lwr" => (false, true),
            "__swl" => (true, false),
            _ => (false, false),
        };
        let addr = mask(if load { b } else { a }, 4);
        let base = addr & !3;
        let k = (addr & 3) as u32;
        let mem = self.read_uint(base, 4)? as u32;
        // (The word as the register sees it: memory's bytes in order.)
        let (lw, rw) = if big {
            (k, 3 - k)
        } else {
            (3 - k, k)
        };
        // (lwl: the low `lw` bytes of memory shifted up; lwr: the high.)
        if load {
            let old = a as u32;
            let v = if left {
                let sh = 8 * lw;
                (mem << sh) | (old & ((1u32 << sh).wrapping_sub(1)))
            } else {
                let sh = 8 * rw;
                let keep = if sh == 0 { 0 } else { !(u32::MAX >> sh) };
                (mem >> sh) | (old & keep)
            };
            return Ok(V::I(v as u64));
        }
        let v = b as u32;
        let new = if left {
            let sh = 8 * lw;
            let m = u32::MAX >> sh;
            (mem & !m) | (v >> sh)
        } else {
            let sh = 8 * rw;
            let m = u32::MAX << sh;
            (mem & !m) | (v << sh)
        };
        self.write_uint(base, new as u64, 4)?;
        Ok(V::I(0))
    }

    /// Where control goes next on 32-bit ARM, and in which state: an odd
    /// address is Thumb code; an even one keeps the state, unless it came
    /// from a register or the stack (`bx`, a return), where it is ARM.
    fn arm32_go(&mut self, to: u64, returned: bool) -> u64 {
        if to == self.sentinel {
            return to;
        }
        if to & 1 == 1 {
            self.thumb = true;
            return to;
        }
        if returned {
            self.thumb = false;
        }
        to
    }

    /// One AArch64 instruction (see `step`).
    fn step_a64(&mut self, lifter: &mut super::arm64::Lifter, pc: u64) -> Result<u64, String> {
        use yaxpeax_arch::{Decoder as _, U8Reader};
        use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode, Operand};
        if self.trace {
            eprintln!("emulated {pc:#x}");
        }
        if self.snapshot.as_ref().is_some_and(|(_, at)| *at == pc)
            || (self.snapshot.is_some() && self.snapshot_after == Some(self.step_no))
        {
            let (dir, _) = self.snapshot.take().unwrap_or_default();
            self.write_snapshot(&dir)
                .map_err(|e| format!("writing the snapshot to {dir}: {e}"))?;
        }
        if self.regtrace.is_some() {
            self.trace_regs(pc);
        }
        // An import's thunk, reached through its slot (a PLT entry's `br
        // x17`): the stand-in, then back to the caller (x30).
        if let Some(n) = self.thunk_name(pc) {
            *self.calls.entry(n.clone()).or_default() += 1;
            if self.trace {
                eprintln!("call {n} (through its slot)");
            } else if self.trace_calls {
                eprintln!("call {n} after {} instructions", self.step_no);
            }
            let Some(stub) = stub_name(&n) else {
                return Err(format!(
                    "calls {n}, which isn't in the binary or a library loaded with it, and has no stand-in here"
                ));
            };
            self.stub(stub, true)?;
            return self.pop_return(0);
        }
        let bytes = self
            .read(pc, 4)
            .map_err(|_| format!("runs into 0x{pc:x}, which isn't set up"))?;
        let mut r = U8Reader::new(&bytes);
        let ins = InstDecoder::default()
            .decode(&mut r)
            .map_err(|_| format!("runs into bytes that aren't an instruction at 0x{pc:x}"))?;
        let next = pc + 4;
        // (`fccmp`: lifted where the conditions after it read its flags
        // alike either way, as the decompiler's; item 7.)
        if matches!(ins.opcode, Opcode::FCCMP | Opcode::FCCMPE) {
            let mut after = Vec::new();
            for i in 1..=16u64 {
                let Ok(b) = self.read(pc + 4 * i, 4) else { break };
                let Ok(x) = InstDecoder::default().decode(&mut U8Reader::new(&b)) else { break };
                after.push(x);
            }
            lifter.look_after_fccmp(&ins, &after);
        }
        // System calls (Linux or BSD), as on x86 (`syscall_as`).
        if ins.opcode == Opcode::SVC {
            let w = u32::from_le_bytes(bytes[..4].try_into().unwrap_or([0; 4]));
            let imm = ((w >> 5) & 0xffff) as u64;
            self.syscall_with_imm(pc, imm)?;
            if self.elf_os.is_bsd() {
                lifter.reset_flags_by();
            }
            return Ok(next);
        }
        // (`ret x1`: to another register than x30.)
        if ins.opcode == Opcode::RET
            && let Operand::Register(_, r) = ins.operands[0]
            && r != 30
        {
            return Ok(as_u(self.reg(r as u8), 8));
        }
        let stmts = lifter.lift(&ins, pc);
        self.exec(&stmts, pc, next, 0)
    }

    /// An AArch64 vector intrinsic as the lifter writes it (`vaddq_s32`,
    /// `vld1q_u8`), on the values given: None when it isn't one this
    /// runs as such (then as any other name), Some(Err) when it is one
    /// this doesn't run.
    fn neon(&mut self, name: &str, vals: &[V]) -> Option<Result<V, String>> {
        let rest = name.strip_prefix('v')?;
        let (head, ty) = rest.rsplit_once('_')?;
        let cls = ty.chars().next()?;
        let bits: u32 = ty[1..].parse().ok()?;
        if !matches!(cls, 'u' | 's' | 'f' | 'p') || !matches!(bits, 8 | 16 | 32 | 64) {
            return None;
        }
        let lm: u128 = if bits == 64 { u64::MAX as u128 } else { (1u128 << bits) - 1 };
        let lane_of = |x: u128, i: u64| ((x >> ((i as u32 % (128 / bits)) * bits)) & lm) as u64;
        let bcast = |x: u64, q: bool| -> V {
            let mut r = 0u128;
            for i in 0..(if q { 128 } else { 64 }) / bits {
                r |= ((x as u128) & lm) << (i * bits);
            }
            if q { V::X(r) } else { V::I(r as u64) }
        };
        let val = |k: usize| vals.get(k).copied().map(vec128).unwrap_or(0);
        let num = |k: usize| vals.get(k).map(|v| as_u(*v, 8)).unwrap_or(0);
        // The crypto instructions, and the carry-less multiply.
        {
            use super::neon_crypto as c;
            let x = |k: usize| val(k);
            let r = match head {
                "aeseq" => Some(V::X(c::aese(x(0), x(1)))),
                "aesdq" => Some(V::X(c::aesd(x(0), x(1)))),
                "aesmcq" => Some(V::X(c::aesmc(x(0)))),
                "aesimcq" => Some(V::X(c::aesimc(x(0)))),
                "sha256hq" => Some(V::X(c::sha256h(x(0), x(1), x(2)))),
                "sha256h2q" => Some(V::X(c::sha256h2(x(0), x(1), x(2)))),
                "sha256su0q" => Some(V::X(c::sha256su0(x(0), x(1)))),
                "sha256su1q" => Some(V::X(c::sha256su1(x(0), x(1), x(2)))),
                "sha1cq" | "sha1pq" | "sha1mq" => {
                    Some(V::X(c::sha1(head.as_bytes()[4] as char, x(0), x(1) as u32, x(2))))
                }
                "sha1h" => Some(V::I(c::sha1h(x(0) as u32) as u64)),
                "sha1su0q" => Some(V::X(c::sha1su0(x(0), x(1), x(2)))),
                "sha1su1q" => Some(V::X(c::sha1su1(x(0), x(1)))),
                "mull" | "mull_high" if cls == 'p' && bits == 64 => {
                    let (a, b) = if head == "mull_high" { (x(0) >> 64, x(1) >> 64) } else { (x(0), x(1)) };
                    Some(V::X(c::clmul(a as u64, b as u64, 64)))
                }
                "mull" | "mull_high" if cls == 'p' && bits == 8 => {
                    let sh = if head == "mull_high" { 64 } else { 0 };
                    let mut r = 0u128;
                    for i in 0..8 {
                        let a = (x(0) >> (sh + 8 * i)) as u8 as u64;
                        let b = (x(1) >> (sh + 8 * i)) as u8 as u64;
                        r |= (c::clmul(a, b, 8) & 0xffff) << (16 * i);
                    }
                    Some(V::X(r))
                }
                _ => None,
            };
            if let Some(r) = r {
                return Some(Ok(r));
            }
        }
        match head {
            // (Interleaved: element k of every n-th, `vld3q_u8(p, k)`.)
            "ld2" | "ld3" | "ld4" | "ld2q" | "ld3q" | "ld4q" => {
                let q = head.ends_with('q');
                let n = (head.as_bytes()[2] - b'0') as u64;
                let (at, k) = (num(0), num(1));
                let lanes = (if q { 128 } else { 64 }) / bits;
                let es = (bits / 8) as u8;
                let mut r = 0u128;
                for i in 0..lanes as u64 {
                    let x = match self.read_uint(at + (i * n + k) * es as u64, es) {
                        Ok(x) => x,
                        Err(e) => return Some(Err(e)),
                    };
                    r |= ((x as u128) & lm) << (i as u32 * bits);
                }
                return Some(Ok(if q { V::X(r) } else { V::I(r as u64) }));
            }
            // (A table of 16-byte registers, by byte: `vqtbl2q_u8(t0, t1,
            // idx)`; past the table 0, or with `tbx` the first's byte.)
            _ if head.starts_with("qtbl") || head.starts_with("qtbx") => {
                let tbx = head.starts_with("qtbx");
                let q = head.ends_with('q');
                let skip = tbx as usize;
                let tables = &vals[skip..vals.len().saturating_sub(1)];
                let mut table = Vec::new();
                for t in tables {
                    table.extend_from_slice(&vec128(*t).to_le_bytes());
                }
                let idx = vec128(*vals.last()?).to_le_bytes();
                let old = if tbx { vec128(vals[0]).to_le_bytes() } else { [0; 16] };
                let n = if q { 16 } else { 8 };
                let mut out = [0u8; 16];
                for k in 0..n {
                    let i = idx[k] as usize;
                    out[k] = if i < table.len() { table[i] } else { old[k] };
                }
                let r = u128::from_le_bytes(out);
                return Some(Ok(if q { V::X(r) } else { V::I(r as u64) }));
            }
            // (A lane: read, set, loaded, a vector of one lane.)
            "get_lane" | "getq_lane" => return Some(Ok(V::I(lane_of(val(0), num(1))))),
            "set_lane" | "setq_lane" => {
                let (x, v, i) = (num(0) as u128 & lm, val(1), num(2) as u32 % (128 / bits));
                let r = (v & !(lm << (i * bits))) | (x << (i * bits));
                return Some(Ok(if head == "setq_lane" { V::X(r) } else { V::I(r as u64) }));
            }
            "ld1_lane" | "ld1q_lane" => {
                let (at, v, i) = (num(0), val(1), num(2) as u32 % (128 / bits));
                return Some(self.read_uint(at, (bits / 8) as u8).map(|x| {
                    let r = (v & !(lm << (i * bits))) | (((x as u128) & lm) << (i * bits));
                    if head == "ld1q_lane" { V::X(r) } else { V::I(r as u64) }
                }));
            }
            "ld1_dup" | "ld1q_dup" | "ld1_dupq" => {
                let q = head != "ld1_dup";
                return Some(self.read_uint(num(0), (bits / 8) as u8).map(|x| bcast(x, q)));
            }
            "dup_laneq" | "dup_laneqq" | "dupq_laneq" => {
                return Some(Ok(bcast(lane_of(val(0), num(1)), head != "dup_laneq")));
            }
            _ => {}
        }
        // (`float`s to `double`s and back, `_high`: of or into the upper
        // half. Change 1009.)
        if let (Some(to), 'f') = (head.strip_prefix("cvt_"), cls)
            && matches!(to, "f64" | "high_f64" | "f32" | "high_f32")
        {
            let (x, high) = (val(0), to.starts_with("high"));
            let single = |i: u32| f32::from_bits((x >> (32 * i)) as u32) as f64;
            let double = |x: u128, i: u32| (f64::from_bits((x >> (64 * i)) as u64) as f32).to_bits() as u128;
            return Some(Ok(match to {
                "f64" | "high_f64" => {
                    let at = if high { 2 } else { 0 };
                    V::X(single(at).to_bits() as u128 | (single(at + 1).to_bits() as u128) << 64)
                }
                "f32" => V::I((double(x, 0) | double(x, 1) << 32) as u64),
                _ => V::X((x & u64::MAX as u128) | double(val(1), 0) << 64 | double(val(1), 1) << 96),
            }));
        }
        // (`vcvtq_f32_s32`: to the type in the name's middle.)
        // (`vcvtq_n_f32_s32(v, 31)`: fixed point.)
        if let Some(to) = head.strip_prefix("cvtq_").or_else(|| head.strip_prefix("cvt_")) {
            let q = head.starts_with("cvtq");
            let (to, point) = match to.strip_prefix("n_") {
                Some(t) => (t, 2f64.powi(val(1) as i32)),
                None => (to, 1.0),
            };
            let tc = to.chars().next()?;
            let n = (if q { 128 } else { 64 }) / bits;
            let a = val(0);
            let mut r = 0u128;
            for i in 0..n {
                let x = lane_of(a, i as u64);
                let y = match (cls, tc) {
                    ('s', 'f') => {
                        let v = sext(x, (bits / 8) as u8) as f64 / point;
                        if bits == 32 { (v as f32).to_bits() as u64 } else { v.to_bits() }
                    }
                    ('u', 'f') => {
                        let v = x as f64 / point;
                        if bits == 32 { (v as f32).to_bits() as u64 } else { v.to_bits() }
                    }
                    ('f', 's') | ('f', 'u') => {
                        let v = if bits == 32 { f32::from_bits(x as u32) as f64 } else { f64::from_bits(x) } * point;
                        if tc == 's' {
                            if bits == 32 { v as i32 as u32 as u64 } else { v as i64 as u64 }
                        } else if bits == 32 {
                            v as u32 as u64
                        } else {
                            v as u64
                        }
                    }
                    _ => return Some(Err(format!("runs the vector instruction `{name}`, which this doesn't run yet"))),
                };
                r |= ((y as u128) & lm) << (i * bits);
            }
            return Some(Ok(if q { V::X(r) } else { V::I(r as u64) }));
        }
        // (`vshl_n`: the `_n` part of the name, not of the type.)
        let (head, imm_form) = match head.strip_suffix("_n") {
            Some(h) => (h, true),
            None => (head, false),
        };
        // (`vceq_u8` is a 64-bit compare, `vceqq_u8` its 128-bit one.)
        let (base, q) = match head.strip_suffix('q') {
            Some(b) if !b.is_empty() && b != "ce" => (b, true),
            _ => (head, false),
        };
        let total = if q { 128 } else { 64 };
        let n = (total / bits) as usize;
        let lane = |x: u128, i: usize| ((x >> (i as u32 * bits)) & lm) as u64;
        let sx = |v: u64| -> i64 { sext(v, (bits / 8) as u8) };
        let fl = |v: u64| -> f64 { if bits == 32 { f32::from_bits(v as u32) as f64 } else { f64::from_bits(v) } };
        let unfl = |f: f64| -> u64 { if bits == 32 { (f as f32).to_bits() as u64 } else { f.to_bits() } };
        let pack = |ls: &[u64]| -> V {
            let mut x = 0u128;
            for (i, &l) in ls.iter().enumerate() {
                x |= ((l as u128) & lm) << (i as u32 * bits);
            }
            if q { V::X(x) } else { V::I(x as u64) }
        };
        let a = vals.first().map(|v| vec128(*v)).unwrap_or(0);
        let b = vals.get(1).map(|v| vec128(*v)).unwrap_or(0);
        let c = vals.get(2).map(|v| vec128(*v)).unwrap_or(0);
        let ones = |t: bool| if t { u64::MAX } else { 0 };
        let map2 = |f: &dyn Fn(u64, u64) -> u64| -> V { pack(&(0..n).map(|i| f(lane(a, i), lane(b, i))).collect::<Vec<_>>()) };
        let map1 = |f: &dyn Fn(u64) -> u64| -> V { pack(&(0..n).map(|i| f(lane(a, i))).collect::<Vec<_>>()) };
        let cmp = |f: &dyn Fn(std::cmp::Ordering) -> bool| -> V {
            map2(&|x, y| {
                let o = match cls {
                    'f' => fl(x).partial_cmp(&fl(y)),
                    's' => Some(sx(x).cmp(&sx(y))),
                    _ => Some(x.cmp(&y)),
                };
                ones(o.is_some_and(f))
            })
        };
        let cmp_z = |f: &dyn Fn(std::cmp::Ordering) -> bool| -> V {
            map1(&|x| {
                let o = match cls {
                    'f' => fl(x).partial_cmp(&0.0),
                    's' => Some(sx(x).cmp(&0)),
                    _ => Some(x.cmp(&0)),
                };
                ones(o.is_some_and(f))
            })
        };
        let imm = vals.get(1).map(|v| as_u(*v, 8)).unwrap_or(0);
        let arith = |op: char| -> V {
            map2(&|x, y| match (cls, op) {
                ('f', '+') => unfl(fl(x) + fl(y)),
                ('f', '-') => unfl(fl(x) - fl(y)),
                ('f', '*') => unfl(fl(x) * fl(y)),
                ('f', '/') => unfl(fl(x) / fl(y)),
                (_, '+') => x.wrapping_add(y),
                (_, '-') => x.wrapping_sub(y),
                _ => x.wrapping_mul(y),
            })
        };
        let v = match (base, imm_form) {
            ("ld1", false) => {
                let at = as_u(*vals.first()?, 8);
                return Some(self.read(at, if q { 16 } else { 8 }).map(|b| {
                    let mut x = [0u8; 16];
                    x[..b.len()].copy_from_slice(&b);
                    let x = u128::from_le_bytes(x);
                    if q { V::X(x) } else { V::I(x as u64) }
                }));
            }
            // (A scalar given to every lane.)
            ("dup", true) | ("mov", true) if cls == 'f' => {
                let x = vals.first().map(|v| as_f(*v, 8)).unwrap_or(0.0);
                bcast(unfl(x), q)
            }
            ("dup", true) | ("mov", true) => bcast(num(0), q),
            // (A scalar of a vector's first two lanes added: `vpaddd_u64`.)
            ("paddd", false) | ("padds", false) => {
                let (x, y) = (lane(a, 0), lane(a, 1));
                V::I(if cls == 'f' { unfl(fl(x) + fl(y)) } else { x.wrapping_add(y) })
            }
            // (Across the lanes: their sum, largest, smallest.)
            ("addv", false) | ("addlv", false) => {
                let t = (0..n).fold(0u64, |t, i| {
                    let x = lane(a, i);
                    if cls == 'f' { unfl(fl(t) + fl(x)) } else { t.wrapping_add(if cls == 's' { sx(x) as u64 } else { x }) }
                });
                let keep = if base == "addlv" { (2 * bits).min(64) } else { bits };
                V::I(if keep == 64 { t } else { t & ((1u64 << keep) - 1) })
            }
            ("maxv", false) | ("minv", false) => {
                let max = base == "maxv";
                let r = (1..n).fold(lane(a, 0), |t, i| {
                    let x = lane(a, i);
                    let gt = match cls {
                        'f' => fl(x) > fl(t),
                        's' => sx(x) > sx(t),
                        _ => x > t,
                    };
                    if gt == max && x != t { x } else { t }
                });
                V::I(r)
            }
            // (Widening: the narrow lanes, of the low 64 bits or with
            // `_high` the high, at twice the width: multiplied, added to
            // or taken from what accumulates, shifted.)
            ("mull", false) | ("mull_high", false) | ("mlal", false) | ("mlal_high", false) | ("mlsl", false)
            | ("mlsl_high", false) | ("movl_high", false) | ("shll", true) | ("shll_high", true) => {
                let high = base.ends_with("_high");
                let acc = base.starts_with("mla") || base.starts_with("mls");
                let (x, y) = if acc { (b, c) } else { (a, b) };
                let half = |v: u128| if high { v >> 64 } else { v & u64::MAX as u128 };
                let (x, y) = (half(x), half(y));
                let wide = 2 * bits;
                let wm: u128 = if wide == 64 { u64::MAX as u128 } else { (1u128 << wide) - 1 };
                let ext = |v: u64| -> u128 { if cls == 's' { sx(v) as i128 as u128 } else { v as u128 } };
                let mut r = 0u128;
                for i in 0..(64 / bits) as usize {
                    let p = ext(lane(x, i));
                    let v = match base.trim_end_matches("_high") {
                        "mull" | "mlal" | "mlsl" => {
                            let m = p.wrapping_mul(ext(lane(y, i)));
                            if acc {
                                let old = (a >> (i as u32 * wide)) & wm;
                                if base.starts_with("mls") { old.wrapping_sub(m) } else { old.wrapping_add(m) }
                            } else {
                                m
                            }
                        }
                        "shll" => p << imm,
                        _ => p,
                    };
                    r |= (v & wm) << (i as u32 * wide);
                }
                V::X(r)
            }
            // (Narrowing, `_high` into the high half after what
            // accumulates, the destination's low half: each lane's low
            // half, shifted first (`shrn`), saturated (`qmovn`).)
            ("movn_high", false) | ("shrn", true) | ("shrn_high", true) | ("rshrn", true) | ("rshrn_high", true)
            | ("qmovn", false) | ("qmovn_high", false) | ("qmovun", false) | ("qmovun_high", false) => {
                let high = base.ends_with("_high");
                let src = if high { b } else { a };
                let k = if high { vals.get(2).map(|v| as_u(*v, 8)).unwrap_or(0) } else { imm };
                let half = bits / 2;
                let hm = (1u64 << half) - 1;
                let mut r = 0u64;
                for i in 0..(128 / bits) as usize {
                    let x = lane(src, i);
                    let y = match base.trim_end_matches("_high") {
                        "shrn" => x >> k,
                        "rshrn" => (x + if k > 0 { 1 << (k - 1) } else { 0 }) >> k,
                        "qmovn" if cls == 's' => {
                            let v = sx(x);
                            let lim = 1i64 << (half - 1);
                            v.clamp(-lim, lim - 1) as u64
                        }
                        "qmovn" => x.min(hm),
                        "qmovun" => sx(x).clamp(0, hm as i64) as u64,
                        _ => x,
                    };
                    r |= (y & hm) << (i as u32 * half);
                }
                if high {
                    V::X((a & u64::MAX as u128) | ((r as u128) << 64))
                } else {
                    V::I(r)
                }
            }
            ("sra", true) => {
                // (d + (a >> k), what accumulates first.)
                let k = vals.get(2).map(|v| as_u(*v, 8)).unwrap_or(0);
                pack(&(0..n)
                    .map(|i| {
                        let x = lane(b, i);
                        let sh = if cls == 's' { (sx(x) >> k.min(bits as u64 - 1)) as u64 } else if k >= bits as u64 { 0 } else { x >> k };
                        lane(a, i).wrapping_add(sh)
                    })
                    .collect::<Vec<_>>())
            }
            // (`vaddw_u16(wide, narrow)`, `vaddl_u16(narrow, narrow)`, and
            // the subtractions; `_high`: the narrow ones' high halves.)
            ("addw", false) | ("addw_high", false) | ("subw", false) | ("subw_high", false) | ("addl", false)
            | ("addl_high", false) | ("subl", false) | ("subl_high", false) => {
                let high = base.ends_with("_high");
                let half = |v: u128| if high { v >> 64 } else { v & u64::MAX as u128 };
                let wide = 2 * bits;
                let wm: u128 = if wide == 64 { u64::MAX as u128 } else { (1u128 << wide) - 1 };
                let ext = |v: u64| -> u128 { if cls == 's' { sx(v) as i128 as u128 } else { v as u128 } };
                let (x, y) = (if base.starts_with("addl") || base.starts_with("subl") { half(a) } else { a }, half(b));
                let mut r = 0u128;
                for i in 0..(64 / bits) as usize {
                    let p = if base.starts_with("addl") || base.starts_with("subl") {
                        ext(lane(x, i))
                    } else {
                        (x >> (i as u32 * wide)) & wm
                    };
                    let q = ext(lane(y, i));
                    let v = if base.starts_with("sub") { p.wrapping_sub(q) } else { p.wrapping_add(q) };
                    r |= (v & wm) << (i as u32 * wide);
                }
                V::X(r)
            }
            // (Widened: the low 64 bits' lanes at twice the width.)
            ("movl", false) => {
                let wide = 2 * bits;
                let mut r = 0u128;
                for i in 0..(64 / bits) as usize {
                    let x = lane(a, i);
                    let y = if cls == 's' { sx(x) as u64 } else { x };
                    let wm: u128 = if wide == 64 { u64::MAX as u128 } else { (1u128 << wide) - 1 };
                    r |= ((y as u128) & wm) << (i as u32 * wide);
                }
                V::X(r)
            }
            // (Narrowed: each lane's low half, in 64 bits.)
            ("movn", false) => {
                let half = bits / 2;
                let mut r = 0u64;
                for i in 0..(128 / bits) as usize {
                    r |= (lane(a, i) & ((1u64 << half) - 1)) << (i as u32 * half);
                }
                V::I(r)
            }
            ("ceqz", false) => cmp_z(&|o| o.is_eq()),
            ("cgez", false) => cmp_z(&|o| o.is_ge()),
            ("cgtz", false) => cmp_z(&|o| o.is_gt()),
            ("clez", false) => cmp_z(&|o| o.is_le()),
            ("cltz", false) => cmp_z(&|o| o.is_lt()),
            // (Saturating shifts: left by an immediate, or by each lane's
            // signed amount (right when negative); `qshlu`, signed to
            // unsigned.)
            ("qshl", true) | ("qshlu", true) | ("qshl", false) => {
                let smax = if bits == 64 { i64::MAX as i128 } else { (1i128 << (bits - 1)) - 1 };
                let umax = if bits == 64 { u64::MAX as i128 } else { (1i128 << bits) - 1 };
                let shift = |x: u64, k: i64| -> u64 {
                    let v = if cls == 's' { sx(x) as i128 } else { x as i128 };
                    let r = if k >= 0 {
                        if v == 0 {
                            0
                        } else if k >= 64 {
                            if v > 0 { i128::MAX } else { i128::MIN }
                        } else {
                            v.checked_shl(k as u32).filter(|r| r >> k == v).unwrap_or(if v > 0 { i128::MAX } else { i128::MIN })
                        }
                    } else {
                        v >> (-k).min(127)
                    };
                    let r = match (cls, base) {
                        (_, "qshlu") => r.clamp(0, umax),
                        ('s', _) => r.clamp(-smax - 1, smax),
                        _ => r.clamp(0, umax),
                    };
                    r as i64 as u64
                };
                if imm_form {
                    map1(&|x| shift(x, imm as i64))
                } else {
                    map2(&|x, y| shift(x, sext(y & 0xff, 1)))
                }
            }
            // (Narrowing with saturation, rounding with `r`; `qshrun`
            // signed to unsigned. `_high`: into the high half.)
            ("qshrn", true) | ("qrshrn", true) | ("qshrun", true) | ("qrshrun", true) | ("qshrn_high", true)
            | ("qrshrn_high", true) | ("qshrun_high", true) | ("qrshrun_high", true) => {
                let high = base.ends_with("_high");
                let b0 = base.trim_end_matches("_high");
                let src = if high { b } else { a };
                let k = if high { vals.get(2).map(|v| as_u(*v, 8)).unwrap_or(0) } else { imm };
                let half = bits / 2;
                let hm = (1u64 << half) - 1;
                let (lo, hi): (i128, i128) = if b0.contains("un") || cls == 'u' {
                    (0, hm as i128)
                } else {
                    (-(1i128 << (half - 1)), (1i128 << (half - 1)) - 1)
                };
                let mut r = 0u64;
                for i in 0..(128 / bits) as usize {
                    let x = lane(src, i);
                    let mut v = if cls == 's' { sx(x) as i128 } else { x as i128 };
                    if b0.starts_with("qr") && k > 0 {
                        v += 1i128 << (k - 1);
                    }
                    v >>= k.min(127);
                    r |= ((v.clamp(lo, hi) as u64) & hm) << (i as u32 * half);
                }
                if high {
                    V::X((a & u64::MAX as u128) | ((r as u128) << 64))
                } else {
                    V::I(r)
                }
            }
            // (The high half of twice the product, saturated; rounded
            // with `qrdmulh`.)
            ("qdmulh", false) | ("qrdmulh", false) => {
                let smax = (1i128 << (bits - 1)) - 1;
                map2(&|x, y| {
                    let mut p = 2 * sx(x) as i128 * sx(y) as i128;
                    if base == "qrdmulh" {
                        p += 1i128 << (bits - 1);
                    }
                    ((p >> bits).clamp(-smax - 1, smax)) as i64 as u64
                })
            }
            ("qadd", false) | ("qsub", false) => {
                let sub = base == "qsub";
                map2(&|x, y| {
                    if cls == 's' {
                        let lim = if bits == 64 { i64::MAX as i128 } else { (1i128 << (bits - 1)) - 1 };
                        let (a, b) = (sx(x) as i128, sx(y) as i128);
                        let v = if sub { a - b } else { a + b };
                        v.clamp(-lim - 1, lim) as i64 as u64
                    } else {
                        let top = if bits == 64 { u64::MAX as u128 } else { (1u128 << bits) - 1 };
                        let v = if sub { (x as i128 - y as i128).max(0) as u128 } else { (x as u128 + y as u128).min(top) };
                        v as u64
                    }
                })
            }
            // (Change 1009's: AArch64's on `float`s and its shifts by a
            // register, halving sums, differences and pairs.)
            ("fms", false) if cls == 'f' => {
                pack(&(0..n).map(|i| unfl((-fl(lane(b, i))).mul_add(fl(lane(c, i)), fl(lane(a, i))))).collect::<Vec<_>>())
            }
            ("sqrt", false) if cls == 'f' => map1(&|x| unfl(fl(x).sqrt())),
            ("rndm", false) => map1(&|x| unfl(fl(x).floor())),
            ("rndp", false) => map1(&|x| unfl(fl(x).ceil())),
            ("rnd", false) => map1(&|x| unfl(fl(x).trunc())),
            ("rndn", false) | ("rndx", false) | ("rndi", false) => map1(&|x| unfl(fl(x).round_ties_even())),
            ("maxnm", false) => map2(&|x, y| unfl(fl(x).max(fl(y)))),
            ("minnm", false) => map2(&|x, y| unfl(fl(x).min(fl(y)))),
            ("cagt", false) => map2(&|x, y| ones(fl(x).abs() > fl(y).abs())),
            ("cage", false) => map2(&|x, y| ones(fl(x).abs() >= fl(y).abs())),
            ("abd", false) if cls == 'f' => map2(&|x, y| unfl((fl(x) - fl(y)).abs())),
            ("abd", false) => map2(&|x, y| if cls == 's' { sx(x).abs_diff(sx(y)) } else { x.abs_diff(y) }),
            ("aba", false) => pack(
                &(0..n)
                    .map(|i| {
                        let (x, y) = (lane(b, i), lane(c, i));
                        lane(a, i).wrapping_add(if cls == 's' { sx(x).abs_diff(sx(y)) } else { x.abs_diff(y) })
                    })
                    .collect::<Vec<_>>(),
            ),
            ("abdl", false) | ("abdl_high", false) | ("abal", false) | ("abal_high", false) => {
                let half = |v: u128| if base.ends_with("_high") { v >> 64 } else { v };
                let (old, x, y) = if base.starts_with("abal") { (a, half(b), half(c)) } else { (0, half(a), half(b)) };
                let wide = 2 * bits;
                let wm: u128 = if wide == 64 { u64::MAX as u128 } else { (1u128 << wide) - 1 };
                let mut r = 0u128;
                for i in 0..(64 / bits) as usize {
                    let (x, y) = (lane(x, i), lane(y, i));
                    let d = if cls == 's' { sx(x).abs_diff(sx(y)) } else { x.abs_diff(y) };
                    r |= ((((old >> (i as u32 * wide)) & wm) + d as u128) & wm) << (i as u32 * wide);
                }
                V::X(r)
            }
            ("paddl", false) | ("padal", false) => {
                let (old, x) = if base == "padal" { (a, b) } else { (0, a) };
                let wide = 2 * bits;
                let wm: u128 = if wide == 64 { u64::MAX as u128 } else { (1u128 << wide) - 1 };
                let ext = |v: u64| -> u128 { if cls == 's' { sx(v) as i128 as u128 } else { v as u128 } };
                let mut r = 0u128;
                for i in 0..n / 2 {
                    let t = ext(lane(x, 2 * i)).wrapping_add(ext(lane(x, 2 * i + 1)));
                    r |= (((old >> (i as u32 * wide)) & wm).wrapping_add(t) & wm) << (i as u32 * wide);
                }
                if q { V::X(r) } else { V::I(r as u64) }
            }
            ("pmax", false) | ("pmin", false) | ("pmaxnm", false) | ("pminnm", false) => {
                let both: Vec<u64> = (0..n).map(|i| lane(a, i)).chain((0..n).map(|i| lane(b, i))).collect();
                let max = base.starts_with("pmax");
                pack(&both
                    .chunks(2)
                    .map(|p| match (cls, max) {
                        ('f', true) => unfl(fl(p[0]).max(fl(p[1]))),
                        ('f', false) => unfl(fl(p[0]).min(fl(p[1]))),
                        ('s', _) => if (sx(p[0]) > sx(p[1])) == max { p[0] } else { p[1] },
                        _ => if (p[0] > p[1]) == max { p[0] } else { p[1] },
                    })
                    .collect::<Vec<_>>())
            }
            ("clz", false) => map1(&|x| (x.leading_zeros() - (64 - bits)) as u64),
            ("addhn", false) | ("subhn", false) | ("raddhn", false) | ("rsubhn", false) | ("addhn_high", false)
            | ("subhn_high", false) | ("raddhn_high", false) | ("rsubhn_high", false) => {
                let high = base.ends_with("_high");
                let (x, y) = if high { (b, c) } else { (a, b) };
                let half = bits / 2;
                let up = if base.starts_with('r') { 1u64 << (half - 1) } else { 0 };
                let mut r = 0u64;
                for i in 0..(128 / bits) as usize {
                    let (x, y) = (lane(x, i), lane(y, i));
                    let t = if base.contains("add") { x.wrapping_add(y) } else { x.wrapping_sub(y) };
                    r |= ((t.wrapping_add(up) >> half) & ((1u64 << half) - 1)) << (i as u32 * half);
                }
                if high {
                    V::X((a & u64::MAX as u128) | ((r as u128) << 64))
                } else {
                    V::I(r)
                }
            }
            ("rshr", true) | ("rsra", true) => {
                let sra = base == "rsra";
                let k = if sra { vals.get(2).map(|v| as_u(*v, 8)).unwrap_or(1) } else { imm }.clamp(1, 64);
                let src = if sra { b } else { a };
                pack(&(0..n)
                    .map(|i| {
                        let x = lane(src, i);
                        let v = if cls == 's' { sx(x) as i128 } else { x as i128 };
                        let v = ((v + (1i128 << (k - 1))) >> k) as u64;
                        if sra { lane(a, i).wrapping_add(v) } else { v }
                    })
                    .collect::<Vec<_>>())
            }
            ("hadd", false) | ("rhadd", false) | ("hsub", false) => map2(&|x, y| {
                let ext = |v: u64| -> i128 { if cls == 's' { sx(v) as i128 } else { v as i128 } };
                let t = if base == "hsub" { ext(x) - ext(y) } else { ext(x) + ext(y) + (base == "rhadd") as i128 };
                (t >> 1) as u64
            }),
            ("shl", false) | ("rshl", false) => map2(&|x, y| {
                let k = sext(y & 0xff, 1);
                let v = if cls == 's' { sx(x) as i128 } else { x as i128 };
                if k >= bits as i64 {
                    0
                } else if k >= 0 {
                    x << k
                } else {
                    let s = (-k).min(100) as u32;
                    ((v + if base == "rshl" { 1i128 << (s - 1) } else { 0 }) >> s) as u64
                }
            }),
            ("add", false) => arith('+'),
            ("sub", false) => arith('-'),
            ("mul", false) => arith('*'),
            ("div", false) if cls == 'f' => arith('/'),
            ("and", false) => map2(&|x, y| x & y),
            ("orr", false) => map2(&|x, y| x | y),
            ("eor", false) => map2(&|x, y| x ^ y),
            ("bic", false) => map2(&|x, y| x & !y),
            ("orn", false) => map2(&|x, y| x | !y),
            ("mvn", false) => map1(&|x| !x),
            ("neg", false) if cls == 'f' => map1(&|x| unfl(-fl(x))),
            ("neg", false) => map1(&|x| x.wrapping_neg()),
            ("abs", false) if cls == 'f' => map1(&|x| unfl(fl(x).abs())),
            ("abs", false) => map1(&|x| sx(x).unsigned_abs()),
            ("ceq", false) => cmp(&|o| o.is_eq()),
            ("cgt", false) => cmp(&|o| o.is_gt()),
            ("cge", false) => cmp(&|o| o.is_ge()),
            ("clt", false) => cmp(&|o| o.is_lt()),
            ("cle", false) => cmp(&|o| o.is_le()),
            ("max", false) | ("min", false) => {
                let max = base == "max";
                map2(&|x, y| {
                    let gt = match cls {
                        'f' => fl(x) > fl(y),
                        's' => sx(x) > sx(y),
                        _ => x > y,
                    };
                    if gt == max { x } else { y }
                })
            }
            ("bsl", false) => {
                // (vbsl(mask, a, b): a where the mask's bits are set.)
                let r = (a & b) | (!a & c);
                if q { V::X(r) } else { V::I(r as u64) }
            }
            ("mla", false) | ("mls", false) => pack(
                &(0..n)
                    .map(|i| {
                        let m = lane(b, i).wrapping_mul(lane(c, i));
                        if base == "mls" { lane(a, i).wrapping_sub(m) } else { lane(a, i).wrapping_add(m) }
                    })
                    .collect::<Vec<_>>(),
            ),
            ("fma", false) if cls == 'f' => {
                pack(&(0..n).map(|i| unfl(fl(lane(b, i)).mul_add(fl(lane(c, i)), fl(lane(a, i))))).collect::<Vec<_>>())
            }
            ("shl", true) => map1(&|x| if imm >= bits as u64 { 0 } else { x << imm }),
            ("shr", true) if cls == 's' => map1(&|x| (sx(x) >> imm.min(bits as u64 - 1)) as u64),
            ("shr", true) => map1(&|x| if imm >= bits as u64 { 0 } else { x >> imm }),
            ("cnt", false) => map1(&|x| x.count_ones() as u64),
            ("padd", false) => {
                let both: Vec<u64> = (0..n).map(|i| lane(a, i)).chain((0..n).map(|i| lane(b, i))).collect();
                let r: Vec<u64> = both
                    .chunks(2)
                    .map(|p| if cls == 'f' { unfl(fl(p[0]) + fl(p[1])) } else { p[0].wrapping_add(p[1]) })
                    .collect();
                pack(&r)
            }
            ("zip1", false) | ("zip2", false) => {
                let off = if base == "zip2" { n / 2 } else { 0 };
                pack(&(0..n).map(|i| if i % 2 == 0 { lane(a, off + i / 2) } else { lane(b, off + i / 2) }).collect::<Vec<_>>())
            }
            ("uzp1", false) | ("uzp2", false) => {
                let k = (base == "uzp2") as usize;
                let both: Vec<u64> = (0..n).map(|i| lane(a, i)).chain((0..n).map(|i| lane(b, i))).collect();
                pack(&(0..n).map(|i| both[2 * i + k]).collect::<Vec<_>>())
            }
            ("trn1", false) | ("trn2", false) => {
                let k = (base == "trn2") as usize;
                pack(&(0..n).map(|i| if i % 2 == 0 { lane(a, i - i % 2 + k) } else { lane(b, i - i % 2 + k) }).collect::<Vec<_>>())
            }
            ("ext", false) => {
                // (vext(a, b, k): bytes from a's k-th on, then b's.)
                let k = vals.get(2).map(|v| as_u(*v, 8)).unwrap_or(0) as u32 * bits / 8;
                // (Two registers of 128 bits don't fit one number: each
                // shifted on its own. Before change 1009 the second lay
                // over the first.)
                let own = if q { u128::MAX } else { u64::MAX as u128 };
                let sh = (k * 8).min(total);
                let low = (a & own).checked_shr(sh).unwrap_or(0);
                let r = (low | (b & own).checked_shl(total - sh).unwrap_or(0)) & own;
                if q { V::X(r) } else { V::I(r as u64) }
            }
            ("rev16", false) | ("rev32", false) | ("rev64", false) => {
                let group: u32 = base[3..].parse().ok()?;
                let per = (group / bits) as usize;
                pack(&(0..n).map(|i| lane(a, i - i % per + (per - 1 - i % per))).collect::<Vec<_>>())
            }
            _ => {
                return Some(Err(format!(
                    "runs the vector instruction `{name}`, which this doesn't run yet"
                )));
            }
        };
        Some(Ok(v))
    }

    fn round_cw(&self, x: f64) -> f64 {
        match (self.cw >> 10) & 3 {
            0 => {
                // To nearest, ties to even.
                let r = x.round();
                if (x - x.trunc()).abs() == 0.5 && r % 2.0 != 0.0 {
                    r - x.signum()
                } else {
                    r
                }
            }
            1 => x.floor(),
            2 => x.ceil(),
            _ => x.trunc(),
        }
    }

    fn st_reg(&self, i: i32) -> Result<u8, String> {
        let slot = self.depth - 1 - i;
        if !(0..8).contains(&slot) {
            return Err("reads the x87 stack where it holds nothing".into());
        }
        Ok(x86_fpu0() + slot as u8)
    }

    fn st(&self, i: i32) -> Result<f64, String> {
        Ok(as_f(self.reg(self.st_reg(i)?), 8))
    }

    fn set_loc(&mut self, l: Loc, v: V) -> Result<(), String> {
        match l {
            Loc::Reg(r) | Loc::Web(r, _) => self.set_reg(r, v),
            Loc::Temp(t) => {
                self.temps.insert(t, v);
            }
            // (32-bit ARM's long multiplies keep their product in a slot
            // set apart for the decompiler: a temporary here.)
            Loc::Stack(o, _) if o >= super::passes::STRUCT_LOCALS => {
                self.temps.insert(0xf000_0000 | (o as u32 & 0x0fff_ffff), v);
            }
            Loc::Stack(..) => return Err("writes a stack slot the lifter named".into()),
            Loc::Flags => {}
        }
        Ok(())
    }

    /// A call statement: a stand-in run here, or the function's code (the
    /// return address pushed). Where to go next, when it isn't on.
    fn call_stmt(&mut self, callee: &Callee, tail: bool, next: u64) -> Result<Option<u64>, String> {
        let (target, name) = match callee {
            // (`popfd`: the arithmetic flags from what it pops, as kept
            // flags: 1 CF, 2 ZF, 4 SF, 8 OF, 16 PF, 32 AF.)
            Callee::Named(n) if n == "__writeeflags" => {
                let v = self.read_uint(self.sp(), self.ptr())?;
                // (The alignment check and the ID bit, which a program may
                // change, kept: a 486's and `cpuid`'s checks find them so.)
                self.eflags_sys = v & 0x24_0000;
                let bit = |k: u32| (v >> k) & 1;
                let fixed = bit(0) | bit(6) << 1 | bit(7) << 2 | bit(11) << 3 | bit(2) << 4 | bit(4) << 5;
                self.flags = Some(FlagRec {
                    op: FlagOp::Fixed,
                    a: V::I(fixed),
                    b: V::I(0),
                    w: 8,
                });
                return Ok(None);
            }
            Callee::Named(n) if n == "__setmxcsr" => return Ok(None),
            // (The x87 and AArch64 control and status registers set or
            // cleared: not kept, as the SSE one. Change 478.)
            Callee::Named(n)
                if matches!(n.as_str(), "__x87_setcw" | "__x87_clex" | "__setfpcr" | "__setfpsr") =>
            {
                return Ok(None);
            }
            Callee::Named(n) if n.starts_with("__back_") => {
                self.backwards_string(n)?;
                return Ok(None);
            }
            // The lifter's own (`rep stos`, `rep movs`).
            Callee::Named(n) if n.starts_with("__stos") || n.starts_with("__movs") => {
                self.builtin_stmt(n)?;
                return Ok(None);
            }
            // An import by name (a PLT entry, a thunk): where the loader
            // made it lead.
            Callee::Named(n) => {
                let bare = n.split('@').next().unwrap_or(n);
                let bare = bare.strip_prefix("__imp_").unwrap_or(bare).to_string();
                let t = self
                    .imports
                    .get(&bare)
                    .or_else(|| self.exports.get(&bare))
                    .copied();
                (t, Some(bare))
            }
            Callee::Addr(t) => (Some(*t), self.name_of(*t)),
            Callee::Ptr(e) => {
                // Through an import slot: its name (the slot may hold
                // nothing in the file).
                let slot_name = match e {
                    Expr::Load(a, ..) => match **a {
                        Expr::Global(g) | Expr::Const(g, _) => (self.ctx.slot_name)(g),
                        _ => None,
                    },
                    _ => None,
                };
                let t = as_u(self.eval(e)?, 8);
                let t = if self.bits == 32 { mask(t, 4) } else { t };
                let name = slot_name.or_else(|| self.name_of(t));
                ((t != 0).then_some(t), name)
            }
        };
        // An LX module's thunk to a 16-bit function of another module
        // (`Vio16GetAnsi`): nothing done, 0 (NO_ERROR) returned, its
        // arguments taken off the stack as it does.
        if let Some(t) = target
            && !crate::switches::on("KIRE_OS2_STANDINS_OFF")
            && let Some((_, n, bytes)) = self.obj.thunks16.iter().find(|x| x.0 == t).cloned()
        {
            *self.calls.entry(n).or_default() += 1;
            self.ret_int(0);
            let (sp, p) = (self.sp(), self.ptr() as u64);
            if tail {
                let ret = self.read_uint(sp, p as u8)?;
                self.set_reg(self.sp_reg(), V::I(sp + p + bytes as u64));
                return Ok(Some(ret));
            }
            self.set_reg(self.sp_reg(), V::I(sp + bytes as u64));
            return Ok(None);
        }
        let name = target.and_then(|t| self.thunk_name(t)).or(name);
        // (Windows' system call on 32-bit, through the shared page, as the
        // stand-ins' stubs make it: the stand-in whose number eax holds,
        // as if jumped to, the stub's own return dropped.)
        let (name, tail) = match name {
            Some(n) if n == SYSCALL_STANDIN => match self.syscall_standin() {
                Some(m) => (Some(m), true),
                None => (Some(n), tail),
            },
            n => (n, tail),
        };
        // (A PLT entry: by where its slot leads, `strlen@plt`. Not in a
        // file without section headers over its code, a protector's: its
        // PLT entries run as they are, through the slots and the lazy
        // binding resolver, whose relocations it may have changed.)
        let section_less = self
            .obj
            .sections
            .iter()
            .any(|s| s.index.is_none() && s.name.starts_with("segment"));
        let name = match (name, target) {
            (n, Some(t))
                if !section_less
                    && n.as_deref()
                        .is_none_or(|n| n.contains("+0x") || n.starts_with("sub_")) =>
            {
                self.plt_name(t).map(|p| format!("{p}@plt")).or(n)
            }
            (n, _) => n,
        };
        let label = name
            .clone()
            .or_else(|| target.map(|t| format!("sub_{t:x}")))
            .unwrap_or_default();
        *self.calls.entry(label.clone()).or_default() += 1;
        if self.trace {
            eprintln!("call {label} ({target:x?}, {callee:?})");
        } else if self.trace_calls && name.is_some() && !label.starts_with("sub_") && !label.contains("+0x") {
            eprintln!("call {label} after {} instructions", self.step_no);
        }
        if let Some(n) = name.as_deref()
            && let Some(r) = self.load_written(n, tail, next)?
        {
            return Ok(r);
        }
        if let Some(n) = name.as_deref()
            && self.win_api(n, tail)?
        {
            return self.win_return(n, tail);
        }
        if let Some(n) = name.as_deref()
            && let Some(r) = self.crt_startup(n, tail, next)?
        {
            return Ok(r);
        }
        if !target.is_some_and(|t| super::library_stub_parts(self.obj, t).is_some())
            && let Some(stub) = name.as_deref().and_then(stub_name)
        {
            self.stub(stub, tail)?;
            if tail {
                // As the function would return.
                return self.pop_return(0).map(Some);
            }
            return Ok(None);
        }
        match target {
            Some(t) if self.thunk_name(t).is_some() => Err(format!(
                "calls {label}, which isn't in the binary or a library loaded with it, and has no stand-in here"
            )),
            Some(t) if super::library_stub_parts(self.obj, t).is_some() => Err(format!(
                "calls {label}, a library's function (through an AROS library stub), which has no stand-in here"
            )),
            // (A jump through an import slot nothing filled: a format whose
            // imports this doesn't link.)
            Some(t) if self.is_code(t) && !self.empty_import_slot(t) => {
                if !tail {
                    self.link_return(next)?;
                }
                Ok(Some(t))
            }
            _ => Err(format!(
                "calls {label}, which isn't in the binary or a library loaded with it, and has no stand-in here"
            )),
        }
    }

    /// `LoadLibraryW`/`A` of a DLL the program wrote (a self-extractor's
    /// next stage): the file loaded as a loader does (placed, relocated,
    /// its imports filled with the same stand-ins), its `DllMain` run
    /// (`DLL_PROCESS_ATTACH`) through a few instructions written for the
    /// purpose, its handle returned; `GetProcAddress` then gives its
    /// exports. Some(where it goes on) when it is such a call.
    fn load_written(
        &mut self,
        name: &str,
        tail: bool,
        next: u64,
    ) -> Result<Option<Option<u64>>, String> {
        if !matches!(
            name,
            "LoadLibraryW" | "LoadLibraryA" | "LoadLibraryExW" | "LoadLibraryExA"
        ) || crate::switches::on("KIRE_EMU_LOAD_WRITTEN_OFF")
        {
            return Ok(None);
        }
        let r0 = self.arg_reader(tail);
        let mut r = r0;
        let a = mask(self.arg_int(&mut r)?, self.ptr());
        if a == 0 {
            return Ok(None);
        }
        let file = if name.ends_with('W') || name.ends_with("ExW") {
            self.wstr(a)?
        } else {
            String::from_utf8_lossy(&self.cstr(a)?).into_owned()
        };
        let Some(k) = self
            .vfiles
            .iter()
            .position(|f| f.written && f.name.eq_ignore_ascii_case(&file))
        else {
            return Ok(None);
        };
        let data = self.vfiles[k].data.clone();
        let Some((handle, entry)) = self.map_library(&file, data)? else {
            return Ok(None);
        };
        // `push 0; push 1; push handle; call entry; mov eax, handle; ret N`.
        let args = if name.starts_with("LoadLibraryEx") {
            12
        } else {
            4
        };
        let tramp = self.alloc(32)?;
        let mut code = vec![0x6a, 0x00, 0x6a, 0x01, 0x68];
        code.extend_from_slice(&(handle as u32).to_le_bytes());
        let at = tramp + code.len() as u64;
        code.push(0xe8);
        code.extend_from_slice(&(entry.wrapping_sub(at + 5) as u32).to_le_bytes());
        code.push(0xb8);
        code.extend_from_slice(&(handle as u32).to_le_bytes());
        code.extend_from_slice(&[0xc2, args, 0x00]);
        self.write(tramp, &code)?;
        if !tail {
            self.push(next)?;
        }
        Ok(Some(Some(tramp)))
    }

    /// A 32-bit PE library from bytes the program wrote, placed after the
    /// others: its handle and its entry point. None when it isn't one.
    fn map_library(&mut self, file: &str, data: Vec<u8>) -> Result<Option<(u64, u64)>, String> {
        use object::Object;
        if self.bits != 32 {
            return Ok(None);
        }
        let data: &'static [u8] = Box::leak(data.into_boxed_slice());
        let Ok(o) = crate::model::Obj::parse(file, data) else {
            return Ok(None);
        };
        let Some(f) = o.file.as_ref() else {
            return Ok(None);
        };
        if f.format() != object::BinaryFormat::Pe || o.arch != self.obj.arch {
            return Ok(None);
        }
        let image_base = f.relative_address_base();
        let entry = f.entry();
        let span: Vec<(u64, u64)> = o
            .sections
            .iter()
            .filter(|s| s.alloc && s.size > 0)
            .map(|s| (s.vma, (s.vma + s.size).next_multiple_of(PAGE)))
            .collect();
        let (Some(lo), Some(hi)) = (
            span.iter().map(|x| x.0).min(),
            span.iter().map(|x| x.1).max(),
        ) else {
            return Ok(None);
        };
        let lo = lo.min(image_base) & !0xfff;
        let after = self
            .mem
            .regions
            .iter()
            .filter(|r| r.2 == "library" || r.2 == "heap")
            .map(|r| r.1)
            .max()
            .unwrap_or(0x2000_0000);
        let at = (after + 0xffff) & !0xffff;
        if at + (hi - lo) >= self.stack_lo {
            return Ok(None);
        }
        let d = at.wrapping_sub(lo);
        let o: &'static crate::model::Obj<'static> = Box::leak(Box::new(o));
        for (s, e) in &span {
            self.mem
                .regions
                .push((s.wrapping_add(d), e.wrapping_add(d), "library"));
        }
        // (Its headers too: code reads its own, as `GetProcAddress` does.)
        self.mem.regions.push((
            image_base.wrapping_add(d),
            image_base.wrapping_add(d) + PAGE,
            "library",
        ));
        let hdr: Vec<u8> = data[..data.len().min(PAGE as usize)].to_vec();
        self.modules.push((o, d, file.to_string()));
        let k = self.modules.len() - 1;
        self.write(image_base.wrapping_add(d), &hdr)?;
        let file_obj = o.file.as_ref().expect("parsed");
        let w = self.ptr();
        for a in pe_base_relocs(file_obj) {
            let place = a.wrapping_add(d);
            let v = self.read_uint(place, w)?;
            self.poke(place, mask(v.wrapping_add(d), w), w)?;
        }
        let none = HashMap::default();
        for (slot, i) in crate::functions::import_slots(o) {
            let v = self.resolve_name(k, &i.name, &none);
            self.poke(slot.wrapping_add(d), mask(v, w), w)?;
        }
        let mut exports = HashMap::default();
        if let Ok(ex) = file_obj.exports() {
            for e in ex.flatten() {
                if let (object::NameOrOrdinal::Name(n), object::ExportTarget::Address { address }) =
                    (e.name(), e.target())
                {
                    let n = String::from_utf8_lossy(n).to_string();
                    let a = address.wrapping_add(d);
                    self.lib_names.entry(a).or_insert(n.clone());
                    exports.insert(n, a);
                }
            }
        }
        let handle = image_base.wrapping_add(d);
        self.loaded_later.push((handle, exports));
        Ok(Some((handle, entry.wrapping_add(d))))
    }

    /// The start-up functions of Microsoft's DLL C library (`msvcrt.dll`,
    /// Visual C++ 6's and MinGW's), which a program built with it calls before its
    /// `main` or `WinMain`: the application type and floating-point
    /// settings (nothing to do), the file mode's variables, the arguments
    /// (`argc` 1, `argv` the program's own path), and `_initterm`, which
    /// runs the program's initialisers: each called, through a few
    /// instructions written for the purpose (`call f1; call f2; ...;
    /// ret`). Some(where it goes on) when it is one of them.
    fn crt_startup(
        &mut self,
        name: &str,
        tail: bool,
        next: u64,
    ) -> Result<Option<Option<u64>>, String> {
        if crate::switches::on("KIRE_CRT_STARTUP_OFF") {
            return Ok(None);
        }
        let mut r = self.arg_reader(tail);
        let p = self.ptr();
        match name {
            "__set_app_type" | "__setusermatherr" | "_set_app_type" => {}
            "__p__fmode" | "__p__commode" => {
                let a = self.alloc(4)?;
                self.ret_int(a);
            }
            // (MinGW's: what `__getmainargs` gives, by its variables.)
            "__p___argc" => {
                let a = self.alloc(4)?;
                self.write_uint(a, 1, 4)?;
                self.ret_int(a);
            }
            "_controlfp" | "_control87" => self.ret_int(0x0009_001f),
            "__getmainargs" | "__wgetmainargs" => {
                let argc = self.arg_int(&mut r)?;
                let argv = self.arg_int(&mut r)?;
                let envp = self.arg_int(&mut r)?;
                let path = self.own_path();
                let s = if name == "__wgetmainargs" {
                    let a = self.alloc(2 * path.len() as u64 + 2)?;
                    self.write_wstr(a, &path)?;
                    a
                } else {
                    let a = self.alloc(path.len() as u64 + 1)?;
                    let mut b = path.into_bytes();
                    b.push(0);
                    self.write(a, &b)?;
                    a
                };
                let arr = self.alloc(2 * p as u64)?;
                self.write_uint(arr, s, p)?;
                self.write_uint(arr + p as u64, 0, p)?;
                let env = self.alloc(p as u64)?;
                self.write_uint(env, 0, p)?;
                self.write_uint(argc, 1, 4)?;
                self.write_uint(argv, arr, p)?;
                self.write_uint(envp, env, p)?;
                self.ret_int(0);
            }
            "_initterm" | "_initterm_e" => {
                let a = mask(self.arg_int(&mut r)?, p);
                let b = mask(self.arg_int(&mut r)?, p);
                let pw = p as u64;
                let n = (b.saturating_sub(a) / pw).min(4096);
                let tramp = self.alloc(16 * n + 16)?;
                let mut code = Vec::new();
                // (64-bit: the stack aligned and a home area for each call.)
                if self.bits == 64 {
                    code.extend_from_slice(&[0x48, 0x83, 0xec, 0x28]);
                }
                for k in 0..n {
                    let f = self.read_uint(a + pw * k, p)?;
                    if f == 0 || f == mask(u64::MAX, p) {
                        continue;
                    }
                    if self.bits == 64 {
                        // `mov rax, f; call rax`.
                        code.extend_from_slice(&[0x48, 0xb8]);
                        code.extend_from_slice(&f.to_le_bytes());
                        code.extend_from_slice(&[0xff, 0xd0]);
                    } else {
                        let at = tramp + code.len() as u64;
                        code.push(0xe8);
                        code.extend_from_slice(&(f.wrapping_sub(at + 5) as u32).to_le_bytes());
                    }
                }
                if self.bits == 64 {
                    code.extend_from_slice(&[0x48, 0x83, 0xc4, 0x28]);
                }
                // (`_initterm_e` gives the first error: none here.)
                code.extend_from_slice(&[0x31, 0xc0, 0xc3]);
                self.write(tramp, &code)?;
                if !tail {
                    self.push(next)?;
                }
                return Ok(Some(Some(tramp)));
            }
            _ => return Ok(None),
        }
        if tail {
            let sp = self.sp();
            let ret = self.read_uint(sp, p)?;
            self.set_reg(self.sp_reg(), V::I(sp + p as u64));
            return Ok(Some(Some(ret)));
        }
        Ok(Some(None))
    }

    /// A variable Microsoft's DLL C library exports, which the program's
    /// start-up reads through its import slot (`_acmdln`, the command
    /// line; `_adjust_fdiv`): a cell holding its value.
    fn crt_data(&mut self, name: &str) -> Option<u64> {
        if !crate::switches::on("KIRE_KERNEL_DRIVER_OFF") {
            if let Some(&cached) = self.kernel_data.get(name) {
                return Some(cached);
            }
            let w = self.ptr();
            let kcell = match name {
                "KdDebuggerEnabled" | "InitSafeBootMode" => {
                    let c = self.alloc(8).ok()?;
                    self.poke(c, 0, 8).ok()?;
                    Some(c)
                }
                "KdDebuggerNotPresent" | "KeNumberProcessors" => {
                    let c = self.alloc(8).ok()?;
                    self.poke(c, 1, 8).ok()?;
                    Some(c)
                }
                "MmUserProbeAddress" => {
                    let c = self.alloc(8).ok()?;
                    let v = if w == 8 { 0x7fff_ffff_0000 } else { 0x7fff_0000 };
                    self.poke(c, v, w).ok()?;
                    Some(c)
                }
                "MmHighestUserAddress" => {
                    let c = self.alloc(8).ok()?;
                    let v = if w == 8 { 0x7fff_fffe_ffff } else { 0x7ffe_ffff };
                    self.poke(c, v, w).ok()?;
                    Some(c)
                }
                "MmSystemRangeStart" => {
                    let c = self.alloc(8).ok()?;
                    let v = if w == 8 { 0xffff_8000_0000_0000 } else { 0x8000_0000 };
                    self.poke(c, v, w).ok()?;
                    Some(c)
                }
                "PsInitialSystemProcess"
                | "IoDriverObjectType"
                | "IoDeviceObjectType"
                | "IoFileObjectType"
                | "ExEventObjectType"
                | "ExSemaphoreObjectType"
                | "PsProcessType"
                | "PsThreadType"
                | "MmSectionObjectType"
                | "CmKeyObjectType"
                | "SeExports" => {
                    let obj = self.alloc(64).ok()?;
                    let c = self.alloc(8).ok()?;
                    self.poke(c, obj, w).ok()?;
                    Some(c)
                }
                _ => None,
            };
            if let Some(c) = kcell {
                self.kernel_data.insert(name.to_string(), c);
                return Some(c);
            }
        }
        if matches!(
            name,
            "_ZNSs4_Rep20_S_empty_rep_storageE" | "_ZNSs4_Rep11_S_terminalE"
        ) {
            if let Some(&cached) = self.kernel_data.get(name) {
                return Some(cached);
            }
            let a = self.alloc(32).ok()?;
            self.kernel_data.insert(name.to_string(), a);
            return Some(a);
        }
        if self.bits != 32 || crate::switches::on("KIRE_CRT_STARTUP_OFF") {
            return None;
        }
        let path = format!("\"{}\"", self.own_path());
        let value = match name {
            "_acmdln" => {
                let a = self.alloc(path.len() as u64 + 1).ok()?;
                let mut b = path.into_bytes();
                b.push(0);
                self.write(a, &b).ok()?;
                a
            }
            "_wcmdln" => {
                let a = self.alloc(2 * path.len() as u64 + 2).ok()?;
                self.write_wstr(a, &path).ok()?;
                a
            }
            "_adjust_fdiv" | "_fmode" | "_commode" => 0,
            _ => return None,
        };
        let cell = self.alloc(4).ok()?;
        self.write_uint(cell, value, 4).ok()?;
        Some(cell)
    }

    /// The function a PLT entry at `t` leads to (its slot's), by name.
    fn plt_name(&mut self, t: u64) -> Option<String> {
        // (AArch64's PLT entries run: `adrp; ldr x17; add; br x17` to the
        // slot's stand-in.)
        if self.arm {
            return None;
        }
        let bytes = self.read(t, 15).ok()?;
        let mut dec = Decoder::with_ip(self.bits, &bytes, t, DecoderOptions::NONE);
        let mut ins = dec.decode();
        // (After an `endbr64`.)
        if matches!(ins.mnemonic(), Mnemonic::Endbr64 | Mnemonic::Endbr32) {
            ins = dec.decode();
        }
        if !(ins.mnemonic() == Mnemonic::Jmp && ins.op0_kind() == OpKind::Memory) {
            return None;
        }
        let slot = self.mem_addr(&ins).ok()?;
        let w = self.ptr();
        let v = self.read_uint(slot, w).ok()?;
        self.name_of(v).filter(|n| !n.contains("+0x"))
    }

    /// Is the code at `t` a jump through an import slot that holds
    /// nothing (or what isn't code)?
    fn empty_import_slot(&mut self, t: u64) -> bool {
        let Ok(bytes) = self.read(t, 15) else {
            return false;
        };
        let mut dec = Decoder::with_ip(self.bits, &bytes, t, DecoderOptions::NONE);
        let mut ins = dec.decode();
        // (After an `endbr64`.)
        if matches!(ins.mnemonic(), Mnemonic::Endbr64 | Mnemonic::Endbr32) {
            ins = dec.decode();
        }
        if !(ins.mnemonic() == Mnemonic::Jmp && ins.op0_kind() == OpKind::Memory) {
            return false;
        }
        let Ok(slot) = self.mem_addr(&ins) else {
            return true;
        };
        let w = self.ptr();
        match self.read_uint(slot, w) {
            Ok(v) => !(self.is_code(v) || self.thunk_name(v).is_some()),
            Err(_) => true,
        }
    }

    /// Arguments for a stand-in, as the calling convention passes them.
    fn arg_reader(&self, tail: bool) -> ArgReader {
        let p = self.ptr() as u64;
        ArgReader {
            conv: self.conv,
            // (A tail jump to it on x86: past the return address. AArch64
            // keeps it in x30, MIPS and RISC-V in ra.)
            sp: self.sp()
                + if tail && !self.arm && self.mips.is_none() && self.riscv.is_none() {
                    p
                } else {
                    0
                },
            stack_off: 0,
            int_k: 0,
            float_k: 0,
            k: 0,
            va_list: None,
            va: None,
            apple_va: false,
            core_floats: false,
        }
    }

    /// One integer from a `va_list`.
    fn va_int(&mut self, r: &mut ArgReader, at: u64) -> Result<u64, String> {
        // (AArch64 Linux's va_list: { stack, gr_top, vr_top, gr_offs,
        // vr_offs }, the register save areas below gr_top and vr_top.)
        if r.conv == Conv::Aapcs64 && self.obj.is_elf() {
            let gr = sext(self.read_uint(at + 24, 4)?, 4);
            if gr < 0 {
                let top = self.read_uint(at + 8, 8)?;
                self.write_uint(at + 24, (gr + 8) as u64 & 0xffff_ffff, 4)?;
                return self.read_uint(top.wrapping_add(gr as u64), 8);
            }
            let st = self.read_uint(at, 8)?;
            self.write_uint(at, st + 8, 8)?;
            return self.read_uint(st, 8);
        }
        match r.conv {
            Conv::SysV => {
                let gp = self.read_uint(at, 4)?;
                if gp < 48 {
                    let save = self.read_uint(at + 16, 8)?;
                    self.write_uint(at, gp + 8, 4)?;
                    self.read_uint(save + gp, 8)
                } else {
                    let over = self.read_uint(at + 8, 8)?;
                    self.write_uint(at + 8, over + 8, 8)?;
                    self.read_uint(over, 8)
                }
            }
            _ => {
                let w = self.ptr();
                let p = r.va.unwrap_or(at);
                r.va = Some(p + w as u64);
                self.read_uint(p, w)
            }
        }
    }

    /// One double from a `va_list`.
    fn va_float(&mut self, r: &mut ArgReader, at: u64) -> Result<f64, String> {
        if r.conv == Conv::Aapcs64 && self.obj.is_elf() {
            let vr = sext(self.read_uint(at + 28, 4)?, 4);
            if vr < 0 {
                let top = self.read_uint(at + 16, 8)?;
                self.write_uint(at + 28, (vr + 16) as u64 & 0xffff_ffff, 4)?;
                return Ok(as_f(V::I(self.read_uint(top.wrapping_add(vr as u64), 8)?), 8));
            }
            let st = self.read_uint(at, 8)?;
            self.write_uint(at, st + 8, 8)?;
            return Ok(as_f(V::I(self.read_uint(st, 8)?), 8));
        }
        match r.conv {
            Conv::SysV => {
                let fp = self.read_uint(at + 4, 4)?;
                if fp < 176 {
                    let save = self.read_uint(at + 16, 8)?;
                    self.write_uint(at + 4, fp + 16, 4)?;
                    Ok(as_f(V::I(self.read_uint(save + fp, 8)?), 8))
                } else {
                    let over = self.read_uint(at + 8, 8)?;
                    self.write_uint(at + 8, over + 8, 8)?;
                    Ok(as_f(V::I(self.read_uint(over, 8)?), 8))
                }
            }
            _ => {
                let p = r.va.unwrap_or(at);
                // (o32's va_list: a double at a multiple of 8.)
                let p = if r.conv == Conv::O32 { (p + 7) & !7 } else { p };
                r.va = Some(p + 8);
                Ok(as_f(V::I(self.read_uint(p, 8)?), 8))
            }
        }
    }

    fn arg_int(&mut self, r: &mut ArgReader) -> Result<u64, String> {
        if let Some(at) = r.va_list {
            return self.va_int(r, at);
        }
        if r.apple_va {
            let v = self.read_uint(r.sp + r.stack_off, 8)?;
            r.stack_off += 8;
            return Ok(v);
        }
        match r.conv {
            Conv::Cdecl32 => {
                let v = self.read_uint(r.sp + r.stack_off, 4)?;
                r.stack_off += 4;
                Ok(v)
            }
            // (o32: a0-a3, then words on the stack from sp + 16, each word
            // of the list at sp + 4 * its place.)
            Conv::O32 => {
                let k = r.int_k;
                r.int_k += 1;
                r.k += 1;
                if k < 4 {
                    return Ok(mask(as_u(self.reg(4 + k as u8), 8), 4));
                }
                self.read_uint(r.sp + 4 * k as u64, 4)
            }
            // (RV32: a0-a7, then 4-byte words on the stack.)
            Conv::RiscV32 => {
                let k = r.int_k;
                r.int_k += 1;
                r.k += 1;
                if k < 8 {
                    return Ok(mask(as_u(self.reg(super::riscv::A0 + k as u8), 8), 4));
                }
                let v = self.read_uint(r.sp + r.stack_off, 4)?;
                r.stack_off += 4;
                Ok(v)
            }
            // (r0-r3, then 4-byte words on the stack.)
            Conv::Aapcs32 => {
                let k = r.int_k;
                r.int_k += 1;
                r.k += 1;
                if k < 4 {
                    return Ok(mask(as_u(self.reg(k as u8), 8), 4));
                }
                let v = self.read_uint(r.sp + r.stack_off, 4)?;
                r.stack_off += 4;
                Ok(v)
            }
            _ => {
                let (ints, _) = super::arg_reg_lists(r.conv);
                let i = if r.conv == Conv::Win64 { r.k } else { r.int_k };
                r.k += 1;
                r.int_k += 1;
                match ints.get(i) {
                    Some(&reg) => Ok(as_u(self.reg(reg), 8)),
                    None => {
                        let home = if r.conv == Conv::Win64 { 32 } else { 0 };
                        let v = self.read_uint(r.sp + home + r.stack_off, 8)?;
                        r.stack_off += 8;
                        Ok(v)
                    }
                }
            }
        }
    }

    /// A 64-bit integer argument of 32-bit code (`%lld`): two words, at
    /// an even place on 32-bit ARM and MIPS (8 bytes on the stack), the
    /// low one first but on big-endian MIPS.
    fn arg_int64(&mut self, r: &mut ArgReader) -> Result<u64, String> {
        if self.ptr() == 8 {
            return self.arg_int(r);
        }
        let aligned = matches!(r.conv, Conv::Aapcs32 | Conv::O32 | Conv::RiscV32);
        if let Some(at) = r.va_list {
            if aligned && r.conv != Conv::Aapcs64 {
                let p = r.va.unwrap_or(at);
                r.va = Some((p + 7) & !7);
            }
            let (a, b) = (self.va_int(r, at)?, self.va_int(r, at)?);
            let (lo, hi) = if self.big { (b, a) } else { (a, b) };
            return Ok(mask(hi, 4) << 32 | mask(lo, 4));
        }
        if aligned {
            let max_i = if r.conv == Conv::RiscV32 { 8 } else { 4 };
            if r.conv == Conv::O32 || r.int_k < max_i {
                r.int_k += r.int_k % 2;
            }
            if matches!(r.conv, Conv::Aapcs32 | Conv::RiscV32)
                && r.int_k >= max_i
                && r.stack_off % 8 == 4
            {
                r.stack_off += 4;
            }
        }
        let k = r.k;
        let (a, b) = (self.arg_int(r)?, self.arg_int(r)?);
        r.k = k + 1;
        let (lo, hi) = if self.big { (b, a) } else { (a, b) };
        Ok(mask(hi, 4) << 32 | mask(lo, 4))
    }

    fn arg_float(&mut self, r: &mut ArgReader, w: u8) -> Result<f64, String> {
        if let Some(at) = r.va_list {
            return self.va_float(r, at);
        }
        if r.apple_va {
            let v = self.read_uint(r.sp + r.stack_off, 8)?;
            r.stack_off += 8;
            return Ok(as_f(V::I(v), 8));
        }
        match r.conv {
            Conv::Cdecl32 => {
                let v = self.read_uint(r.sp + r.stack_off, w)?;
                r.stack_off += w as u64;
                Ok(as_f(V::I(v), w))
            }
            // (o32: the first arguments, when floating point, in $f12 and
            // $f14; otherwise in their words, a double at an even one, the
            // high word first on a big-endian machine.)
            Conv::O32 => {
                if !r.core_floats && r.k == r.float_k && r.float_k < 2 {
                    let k = r.float_k as u8;
                    r.float_k += 1;
                    r.k += 1;
                    r.int_k += if w == 8 { 2 } else { 1 };
                    let reg = if w == 8 { super::mips::D0 + 6 + k } else { super::mips::F0 + 12 + 2 * k };
                    return Ok(as_f(self.reg(reg), w));
                }
                r.k += 1;
                let word = |m: &mut Self, r: &mut ArgReader| -> Result<u64, String> {
                    let k = r.int_k;
                    r.int_k += 1;
                    if k < 4 {
                        Ok(mask(as_u(m.reg(4 + k as u8), 8), 4))
                    } else {
                        m.read_uint(r.sp + 4 * k as u64, 4)
                    }
                };
                if w == 4 {
                    let v = word(self, r)?;
                    return Ok(as_f(V::I(v), 4));
                }
                r.int_k += r.int_k % 2;
                let (a, b) = (word(self, r)?, word(self, r)?);
                let (hi, lo) = if self.big { (a, b) } else { (b, a) };
                Ok(f64::from_bits(hi << 32 | lo))
            }
            // A variadic function's double: two words, in an even pair of
            // core registers or at a multiple of 8 on the stack.
            Conv::Aapcs32 if r.core_floats => {
                if r.int_k < 4 {
                    r.int_k += r.int_k % 2;
                }
                if r.int_k >= 4 && r.stack_off % 8 == 4 {
                    r.stack_off += 4;
                }
                let mut words = [0u64; 2];
                for w in &mut words {
                    let k = r.int_k;
                    r.int_k += 1;
                    *w = if k < 4 {
                        mask(as_u(self.reg(k as u8), 8), 4)
                    } else {
                        let v = self.read_uint(r.sp + r.stack_off, 4)?;
                        r.stack_off += 4;
                        v
                    };
                }
                let (lo, hi) = (words[0], words[1]);
                r.k += 1;
                Ok(f64::from_bits(hi << 32 | lo))
            }
            // RISC-V variadic floats arrive in integer registers (`a0..a7`).
            Conv::RiscV64 if r.core_floats => Ok(f64::from_bits(self.arg_int(r)?)),
            Conv::RiscV32 if r.core_floats => Ok(f64::from_bits(self.arg_int64(r)?)),
            Conv::RiscV32 => {
                let k = r.float_k;
                r.float_k += 1;
                r.k += 1;
                if k < 8 {
                    return Ok(as_f(self.reg(super::riscv::FA0 + k as u8), w));
                }
                if w == 8 && r.stack_off % 8 == 4 {
                    r.stack_off += 4;
                }
                let v = self.read_uint(r.sp + r.stack_off, w)?;
                r.stack_off += w as u64;
                Ok(as_f(V::I(v), w))
            }
            // (Hard float: d0-d7 for doubles, the singles for floats.)
            Conv::Aapcs32 => {
                let k = r.float_k;
                r.float_k += 1;
                r.k += 1;
                let reg = if w == 4 {
                    super::arm32::S0 + k as u8
                } else {
                    super::arm32::D0 + k as u8
                };
                Ok(as_f(self.reg(reg), w))
            }
            _ => {
                let (_, floats) = super::arg_reg_lists(r.conv);
                let i = if r.conv == Conv::Win64 {
                    r.k
                } else {
                    r.float_k
                };
                r.k += 1;
                r.float_k += 1;
                match floats.get(i) {
                    Some(&reg) => Ok(as_f(self.reg(reg), w)),
                    None => {
                        let home = if r.conv == Conv::Win64 { 32 } else { 0 };
                        let v = self.read_uint(r.sp + home + r.stack_off, 8)?;
                        r.stack_off += 8;
                        Ok(as_f(V::I(v), w))
                    }
                }
            }
        }
    }

    fn ret_int(&mut self, v: u64) {
        let r = self.int_ret_reg();
        self.set_reg(r, V::I(v));
    }

    fn ret_float(&mut self, f: f64) -> Result<(), String> {
        if self.riscv.is_some() {
            self.set_reg(super::riscv::FA0, V::F(f));
            return Ok(());
        }
        // (MIPS: $f0, a double in the pair, a float in $f0 alone.)
        if self.mips.is_some() {
            if self.stub_single {
                self.set_reg(super::mips::F0, V::F(f));
            } else {
                self.set_reg(super::mips::D0, V::F(f));
            }
            return Ok(());
        }
        // (32-bit ARM, hard float: a double in d0, a float in s0.)
        if self.arm32 {
            self.set_reg(super::arm32::D0, V::F(f));
            self.set_reg(super::arm32::S0, V::F(f as f32 as f64));
            return Ok(());
        }
        if self.bits == 32 {
            if self.depth >= 8 {
                return Err("the x87 stack overflows".into());
            }
            let r = x86_fpu0() + self.depth as u8;
            self.set_reg(r, V::F(f));
            self.depth += 1;
        } else {
            self.set_reg(self.fret_reg(), V::F(f));
        }
        Ok(())
    }

    /// A NUL-terminated UTF-16 string (Windows' `W` functions').
    fn wstr(&mut self, a: u64) -> Result<String, String> {
        let mut units = Vec::new();
        for i in 0..1 << 20 {
            let b = self.read(a + 2 * i, 2)?;
            let u = u16::from_le_bytes([b[0], b[1]]);
            if u == 0 {
                return Ok(String::from_utf16_lossy(&units));
            }
            units.push(u);
        }
        Err(format!("a string at 0x{a:x} without an end"))
    }

    /// `t` as UTF-16 with its NUL at `a`.
    fn write_wstr(&mut self, a: u64, t: &str) -> Result<(), String> {
        let b: Vec<u8> = t
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        self.write(a, &b)
    }

    fn cstr(&mut self, a: u64) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        for i in 0..1 << 20 {
            let b = self.read(a + i, 1)?[0];
            if b == 0 {
                return Ok(out);
            }
            out.push(b);
        }
        Err(format!("a string at 0x{a:x} without an end"))
    }

    /// Allocate and populate synthetic Android `JavaVM` (`JNIInvokeInterface`) and
    /// `JNIEnv` (`JNINativeInterface`) function-pointer tables in guest memory so
    /// native `.so` JNI methods and `JNI_OnLoad` can execute without Android OS.
    /// Returns `(vm_ptr, env_ptr)`.
    pub fn setup_jni(&mut self) -> Result<(u64, u64), String> {
        if let Some(j) = &self.jni {
            return Ok((j.vm_ptr, j.env_ptr));
        }
        let p = self.ptr();
        let p64 = p as u64;
        // Allocate JNIInvokeInterface vtable + JavaVM*
        let vm_table = self.alloc(super::jni::JNI_VM_SLOT_COUNT as u64 * p64)?;
        for &(slot, name) in super::jni::JNI_VM_SLOTS {
            let t = self.thunk(name);
            self.write_uint(vm_table + slot as u64 * p64, t, p)?;
        }
        let vm_ptr = self.alloc(p64)?;
        self.write_uint(vm_ptr, vm_table, p)?;

        // Allocate JNINativeInterface vtable + JNIEnv*
        let env_table = self.alloc(super::jni::JNI_ENV_SLOT_COUNT as u64 * p64)?;
        for &(slot, name) in super::jni::JNI_ENV_SLOTS {
            let t = self.thunk(name);
            self.write_uint(env_table + slot as u64 * p64, t, p)?;
        }
        let env_ptr = self.alloc(p64)?;
        self.write_uint(env_ptr, env_table, p)?;

        self.jni = Some(super::jni::JniState::new(vm_ptr, env_ptr));
        Ok((vm_ptr, env_ptr))
    }

    pub fn jni_new_string(&mut self, text: &str) -> Result<u64, String> {
        self.setup_jni()?;
        Ok(self
            .jni
            .as_mut()
            .map(|j| j.alloc_obj(super::jni::JniObj::String(text.to_string())))
            .unwrap_or(0))
    }

    pub fn jni_new_byte_array(&mut self, data: Vec<u8>) -> Result<u64, String> {
        self.setup_jni()?;
        Ok(self
            .jni
            .as_mut()
            .map(|j| j.alloc_obj(super::jni::JniObj::ByteArray(data)))
            .unwrap_or(0))
    }

    pub fn jni_new_int_array(&mut self, data: Vec<i32>) -> Result<u64, String> {
        self.setup_jni()?;
        Ok(self
            .jni
            .as_mut()
            .map(|j| j.alloc_obj(super::jni::JniObj::IntArray(data)))
            .unwrap_or(0))
    }

    pub fn jni_intern_class(&mut self, name: &str) -> Result<u64, String> {
        self.setup_jni()?;
        Ok(self.jni.as_mut().map(|j| j.intern_class(name)).unwrap_or(0))
    }

    pub fn jni_object(&self, handle: u64) -> Option<&super::jni::JniObj> {
        self.jni.as_ref()?.objects.get(&handle)
    }

    pub fn jni_registered_natives(&self) -> &[super::jni::JniRegisteredNative] {
        self.jni
            .as_ref()
            .map(|j| j.registered_natives.as_slice())
            .unwrap_or(&[])
    }

    fn jni_stub(&mut self, name: &str, r: &mut ArgReader) -> Result<(), String> {
        use super::jni::{JniObj, JniRegisteredNative};
        let p = self.ptr();
        let env_ptr = self.jni.as_ref().map(|j| j.env_ptr).unwrap_or(0);
        match name {
            // --- JavaVM (JNIInvokeInterface) ---
            "jni_vm::DestroyJavaVM" | "jni_vm::DetachCurrentThread" => {
                self.ret_int(0);
                Ok(())
            }
            "jni_vm::GetEnv" | "jni_vm::AttachCurrentThread" | "jni_vm::AttachCurrentThreadAsDaemon" => {
                let _vm = self.arg_int(r)?;
                let penv = self.arg_int(r)?;
                let _ver = self.arg_int(r)?;
                if penv != 0 {
                    self.write_uint(penv, env_ptr, p)?;
                }
                self.ret_int(0); // JNI_OK
                Ok(())
            }
            // --- JNIEnv (JNINativeInterface) ---
            "jni_env::GetVersion" => {
                self.ret_int(0x0001_0006); // JNI_VERSION_1_6
                Ok(())
            }
            "jni_env::FindClass" => {
                let _env = self.arg_int(r)?;
                let name_ptr = self.arg_int(r)?;
                let cname = if name_ptr != 0 {
                    String::from_utf8_lossy(&self.cstr(name_ptr)?).into_owned()
                } else {
                    String::new()
                };
                let h = self.jni.as_mut().map(|j| j.intern_class(&cname)).unwrap_or(0);
                self.ret_int(h);
                Ok(())
            }
            "jni_env::ThrowNew" => {
                let _env = self.arg_int(r)?;
                let clazz = self.arg_int(r)?;
                let msg_ptr = self.arg_int(r)?;
                let msg = if msg_ptr != 0 {
                    String::from_utf8_lossy(&self.cstr(msg_ptr)?).into_owned()
                } else {
                    String::new()
                };
                if let Some(j) = self.jni.as_mut() {
                    let cname = j.class_name(clazz);
                    j.exception = Some((cname, msg));
                }
                self.ret_int(0);
                Ok(())
            }
            "jni_env::ExceptionOccurred" => {
                let has = self.jni.as_ref().is_some_and(|j| j.exception.is_some());
                let h = if has {
                    self.jni
                        .as_mut()
                        .map(|j| j.alloc_obj(JniObj::Object("java/lang/Throwable".into())))
                        .unwrap_or(0)
                } else {
                    0
                };
                self.ret_int(h);
                Ok(())
            }
            "jni_env::ExceptionCheck" => {
                let has = self.jni.as_ref().is_some_and(|j| j.exception.is_some());
                self.ret_int(u64::from(has));
                Ok(())
            }
            "jni_env::ExceptionDescribe" => Ok(()),
            "jni_env::ExceptionClear" => {
                if let Some(j) = self.jni.as_mut() {
                    j.exception = None;
                }
                Ok(())
            }
            "jni_env::NewGlobalRef" | "jni_env::NewLocalRef" => {
                let _env = self.arg_int(r)?;
                let obj = self.arg_int(r)?;
                self.ret_int(obj);
                Ok(())
            }
            "jni_env::DeleteGlobalRef" | "jni_env::DeleteLocalRef" => Ok(()),
            "jni_env::GetObjectClass" => {
                let _env = self.arg_int(r)?;
                let obj = self.arg_int(r)?;
                let h = if let Some(j) = self.jni.as_mut() {
                    let cname = j.class_name(obj);
                    j.intern_class(&cname)
                } else {
                    0
                };
                self.ret_int(h);
                Ok(())
            }
            "jni_env::GetMethodID"
            | "jni_env::GetStaticMethodID"
            | "jni_env::GetFieldID"
            | "jni_env::GetStaticFieldID" => {
                let _env = self.arg_int(r)?;
                let clazz = self.arg_int(r)?;
                let name_ptr = self.arg_int(r)?;
                let sig_ptr = self.arg_int(r)?;
                let mname = if name_ptr != 0 {
                    String::from_utf8_lossy(&self.cstr(name_ptr)?).into_owned()
                } else {
                    String::new()
                };
                let sig = if sig_ptr != 0 {
                    String::from_utf8_lossy(&self.cstr(sig_ptr)?).into_owned()
                } else {
                    String::new()
                };
                let h = if let Some(j) = self.jni.as_mut() {
                    let cname = j.class_name(clazz);
                    j.intern_member(cname, mname, sig)
                } else {
                    0
                };
                self.ret_int(h);
                Ok(())
            }
            "jni_env::NewString" => {
                let _env = self.arg_int(r)?;
                let ptr = self.arg_int(r)?;
                let len = (self.arg_int(r)? as i32).clamp(0, 1 << 20) as usize;
                let mut units = Vec::with_capacity(len);
                if ptr != 0 && len > 0 {
                    let raw = self.read(ptr, len * 2)?;
                    for &ch in raw.as_chunks::<2>().0 {
                        units.push(u16::from_le_bytes(ch));
                    }
                }
                let s = String::from_utf16_lossy(&units);
                let h = self.jni.as_mut().map(|j| j.alloc_obj(JniObj::String(s))).unwrap_or(0);
                self.ret_int(h);
                Ok(())
            }
            "jni_env::GetStringLength" => {
                let _env = self.arg_int(r)?;
                let s = self.arg_int(r)?;
                let len = match self.jni.as_ref().and_then(|j| j.objects.get(&s)) {
                    Some(JniObj::String(t)) => t.encode_utf16().count() as u64,
                    _ => 0,
                };
                self.ret_int(len);
                Ok(())
            }
            "jni_env::NewStringUTF" => {
                let _env = self.arg_int(r)?;
                let ptr = self.arg_int(r)?;
                let text = if ptr != 0 {
                    String::from_utf8_lossy(&self.cstr(ptr)?).into_owned()
                } else {
                    String::new()
                };
                let h = self.jni.as_mut().map(|j| j.alloc_obj(JniObj::String(text))).unwrap_or(0);
                self.ret_int(h);
                Ok(())
            }
            "jni_env::GetStringUTFLength" => {
                let _env = self.arg_int(r)?;
                let s = self.arg_int(r)?;
                let len = match self.jni.as_ref().and_then(|j| j.objects.get(&s)) {
                    Some(JniObj::String(t)) => t.len() as u64,
                    _ => 0,
                };
                self.ret_int(len);
                Ok(())
            }
            "jni_env::GetStringUTFChars" => {
                let _env = self.arg_int(r)?;
                let s = self.arg_int(r)?;
                let is_copy = self.arg_int(r)?;
                let text = match self.jni.as_ref().and_then(|j| j.objects.get(&s)) {
                    Some(JniObj::String(t)) => t.clone(),
                    _ => {
                        self.ret_int(0);
                        return Ok(());
                    }
                };
                let mut bytes = text.into_bytes();
                bytes.push(0);
                let buf = self.alloc(bytes.len() as u64)?;
                self.write(buf, &bytes)?;
                if is_copy != 0 {
                    self.write(is_copy, &[1])?;
                }
                self.ret_int(buf);
                Ok(())
            }
            "jni_env::ReleaseStringUTFChars" => Ok(()),
            "jni_env::GetArrayLength" => {
                let _env = self.arg_int(r)?;
                let arr = self.arg_int(r)?;
                let len = match self.jni.as_ref().and_then(|j| j.objects.get(&arr)) {
                    Some(JniObj::ByteArray(v)) => v.len() as u64,
                    Some(JniObj::IntArray(v)) => v.len() as u64,
                    _ => 0,
                };
                self.ret_int(len);
                Ok(())
            }
            "jni_env::NewByteArray" => {
                let _env = self.arg_int(r)?;
                let len = (self.arg_int(r)? as i32).clamp(0, 16 << 20) as usize;
                let h = self
                    .jni
                    .as_mut()
                    .map(|j| j.alloc_obj(JniObj::ByteArray(vec![0u8; len])))
                    .unwrap_or(0);
                self.ret_int(h);
                Ok(())
            }
            "jni_env::NewIntArray" => {
                let _env = self.arg_int(r)?;
                let len = (self.arg_int(r)? as i32).clamp(0, 4 << 20) as usize;
                let h = self
                    .jni
                    .as_mut()
                    .map(|j| j.alloc_obj(JniObj::IntArray(vec![0i32; len])))
                    .unwrap_or(0);
                self.ret_int(h);
                Ok(())
            }
            "jni_env::GetByteArrayElements" | "jni_env::GetPrimitiveArrayCritical" => {
                let _env = self.arg_int(r)?;
                let arr = self.arg_int(r)?;
                let is_copy = self.arg_int(r)?;
                let bytes: Option<(Vec<u8>, usize)> =
                    match self.jni.as_ref().and_then(|j| j.objects.get(&arr)) {
                        Some(JniObj::ByteArray(v)) => Some((v.clone(), v.len())),
                        Some(JniObj::IntArray(v)) => Some((
                            v.iter().flat_map(|x| x.to_le_bytes()).collect(),
                            v.len(),
                        )),
                        _ => None,
                    };
                let Some((raw, count)) = bytes else {
                    self.ret_int(0);
                    return Ok(());
                };
                let ptr = self.alloc((raw.len() as u64).max(1))?;
                if !raw.is_empty() {
                    self.write(ptr, &raw)?;
                }
                if let Some(j) = self.jni.as_mut() {
                    j.pinned_arrays.insert((arr, ptr), count);
                }
                if is_copy != 0 {
                    self.write(is_copy, &[1])?;
                }
                self.ret_int(ptr);
                Ok(())
            }
            "jni_env::GetIntArrayElements" => {
                let _env = self.arg_int(r)?;
                let arr = self.arg_int(r)?;
                let is_copy = self.arg_int(r)?;
                let data = match self.jni.as_ref().and_then(|j| j.objects.get(&arr)) {
                    Some(JniObj::IntArray(v)) => v.clone(),
                    _ => {
                        self.ret_int(0);
                        return Ok(());
                    }
                };
                let raw: Vec<u8> = data.iter().flat_map(|x| x.to_le_bytes()).collect();
                let ptr = self.alloc((raw.len() as u64).max(1))?;
                if !raw.is_empty() {
                    self.write(ptr, &raw)?;
                }
                if let Some(j) = self.jni.as_mut() {
                    j.pinned_arrays.insert((arr, ptr), data.len());
                }
                if is_copy != 0 {
                    self.write(is_copy, &[1])?;
                }
                self.ret_int(ptr);
                Ok(())
            }
            "jni_env::ReleaseByteArrayElements"
            | "jni_env::ReleaseIntArrayElements"
            | "jni_env::ReleasePrimitiveArrayCritical" => {
                let _env = self.arg_int(r)?;
                let arr = self.arg_int(r)?;
                let elems = self.arg_int(r)?;
                let mode = self.arg_int(r)? as i32; // 0=copy&free, 1=JNI_COMMIT, 2=JNI_ABORT
                let count = self
                    .jni
                    .as_ref()
                    .and_then(|j| j.pinned_arrays.get(&(arr, elems)).copied());
                if let Some(n) = count
                    && elems != 0
                {
                    if mode != 2 {
                        let is_int = matches!(
                            self.jni.as_ref().and_then(|j| j.objects.get(&arr)),
                            Some(JniObj::IntArray(_))
                        );
                        if is_int {
                            let raw = self.read(elems, n * 4)?;
                            let vals: Vec<i32> = raw
                                .as_chunks::<4>()
                                .0
                                .iter()
                                .map(|&c| i32::from_le_bytes(c))
                                .collect();
                            if let Some(j) = self.jni.as_mut() {
                                j.objects.insert(arr, JniObj::IntArray(vals));
                            }
                        } else {
                            let raw = self.read(elems, n)?;
                            if let Some(j) = self.jni.as_mut() {
                                j.objects.insert(arr, JniObj::ByteArray(raw));
                            }
                        }
                    }
                    if mode != 1
                        && let Some(j) = self.jni.as_mut()
                    {
                        j.pinned_arrays.remove(&(arr, elems));
                    }
                }
                Ok(())
            }
            "jni_env::GetByteArrayRegion" => {
                let _env = self.arg_int(r)?;
                let arr = self.arg_int(r)?;
                let start = (self.arg_int(r)? as i32).max(0) as usize;
                let len = (self.arg_int(r)? as i32).max(0) as usize;
                let buf = self.arg_int(r)?;
                let slice = match self.jni.as_ref().and_then(|j| j.objects.get(&arr)) {
                    Some(JniObj::ByteArray(v)) => {
                        let end = start.saturating_add(len).min(v.len());
                        v.get(start..end).map(|s| s.to_vec())
                    }
                    _ => None,
                };
                if let Some(s) = slice
                    && buf != 0
                    && !s.is_empty()
                {
                    self.write(buf, &s)?;
                }
                Ok(())
            }
            "jni_env::GetIntArrayRegion" => {
                let _env = self.arg_int(r)?;
                let arr = self.arg_int(r)?;
                let start = (self.arg_int(r)? as i32).max(0) as usize;
                let len = (self.arg_int(r)? as i32).max(0) as usize;
                let buf = self.arg_int(r)?;
                let slice = match self.jni.as_ref().and_then(|j| j.objects.get(&arr)) {
                    Some(JniObj::IntArray(v)) => {
                        let end = start.saturating_add(len).min(v.len());
                        v.get(start..end).map(|s| {
                            s.iter()
                                .flat_map(|x| x.to_le_bytes())
                                .collect::<Vec<u8>>()
                        })
                    }
                    _ => None,
                };
                if let Some(s) = slice
                    && buf != 0
                    && !s.is_empty()
                {
                    self.write(buf, &s)?;
                }
                Ok(())
            }
            "jni_env::SetByteArrayRegion" => {
                let _env = self.arg_int(r)?;
                let arr = self.arg_int(r)?;
                let start = (self.arg_int(r)? as i32).max(0) as usize;
                let len = (self.arg_int(r)? as i32).clamp(0, 16 << 20) as usize;
                let buf = self.arg_int(r)?;
                if buf != 0 && len > 0 {
                    let raw = self.read(buf, len)?;
                    if let Some(JniObj::ByteArray(v)) =
                        self.jni.as_mut().and_then(|j| j.objects.get_mut(&arr))
                    {
                        let end = start.saturating_add(raw.len()).min(v.len());
                        if start < end {
                            v[start..end].copy_from_slice(&raw[..end - start]);
                        }
                    }
                }
                Ok(())
            }
            "jni_env::SetIntArrayRegion" => {
                let _env = self.arg_int(r)?;
                let arr = self.arg_int(r)?;
                let start = (self.arg_int(r)? as i32).max(0) as usize;
                let len = (self.arg_int(r)? as i32).clamp(0, 4 << 20) as usize;
                let buf = self.arg_int(r)?;
                if buf != 0 && len > 0 {
                    let raw = self.read(buf, len * 4)?;
                    let vals: Vec<i32> = raw
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|&c| i32::from_le_bytes(c))
                        .collect();
                    if let Some(JniObj::IntArray(v)) =
                        self.jni.as_mut().and_then(|j| j.objects.get_mut(&arr))
                    {
                        let end = start.saturating_add(vals.len()).min(v.len());
                        if start < end {
                            v[start..end].copy_from_slice(&vals[..end - start]);
                        }
                    }
                }
                Ok(())
            }
            "jni_env::RegisterNatives" => {
                let _env = self.arg_int(r)?;
                let clazz = self.arg_int(r)?;
                let methods_ptr = self.arg_int(r)?;
                let n_methods = (self.arg_int(r)? as i32).clamp(0, 1024) as usize;
                let class_name = self
                    .jni
                    .as_ref()
                    .map(|j| j.class_name(clazz))
                    .unwrap_or_default();
                let stride = (p as u64) * 3;
                let mut found = Vec::new();
                if methods_ptr != 0 {
                    for i in 0..n_methods {
                        let base = methods_ptr + (i as u64) * stride;
                        let name_ptr = self.read_uint(base, p)?;
                        let sig_ptr = self.read_uint(base + p as u64, p)?;
                        let fn_va = self.read_uint(base + (p as u64) * 2, p)?;
                        let mname = if name_ptr != 0 {
                            String::from_utf8_lossy(&self.cstr(name_ptr)?).into_owned()
                        } else {
                            String::new()
                        };
                        let sig = if sig_ptr != 0 {
                            String::from_utf8_lossy(&self.cstr(sig_ptr)?).into_owned()
                        } else {
                            String::new()
                        };
                        if !mname.is_empty() && fn_va != 0 {
                            found.push(JniRegisteredNative {
                                class_name: class_name.clone(),
                                name: mname,
                                signature: sig,
                                fn_va,
                            });
                        }
                    }
                }
                if let Some(j) = self.jni.as_mut() {
                    j.registered_natives.extend(found);
                }
                self.ret_int(0); // JNI_OK
                Ok(())
            }
            "jni_env::UnregisterNatives" => {
                self.ret_int(0);
                Ok(())
            }
            "jni_env::NewDirectByteBuffer" => {
                let _env = self.arg_int(r)?;
                let addr = self.arg_int(r)?;
                let cap = self.arg_int64(r)?;
                let h = self
                    .jni
                    .as_mut()
                    .map(|j| {
                        j.alloc_obj(JniObj::DirectBuffer {
                            addr,
                            capacity: cap,
                        })
                    })
                    .unwrap_or(0);
                self.ret_int(h);
                Ok(())
            }
            "jni_env::GetDirectBufferAddress" => {
                let _env = self.arg_int(r)?;
                let buf = self.arg_int(r)?;
                let addr = match self.jni.as_ref().and_then(|j| j.objects.get(&buf)) {
                    Some(JniObj::DirectBuffer { addr, .. }) => *addr,
                    _ => 0,
                };
                self.ret_int(addr);
                Ok(())
            }
            "jni_env::GetDirectBufferCapacity" => {
                let _env = self.arg_int(r)?;
                let buf = self.arg_int(r)?;
                let cap = match self.jni.as_ref().and_then(|j| j.objects.get(&buf)) {
                    Some(JniObj::DirectBuffer { capacity, .. }) => *capacity,
                    _ => u64::MAX, // -1
                };
                self.ret_int(cap);
                Ok(())
            }
            _ => Err(format!("unimplemented JNI stub {name}")),
        }
    }

    /// Synchronously execute a nested function (such as a `pthread_create` worker
    /// or `pthread_once` initializer) on stack space below the caller's current SP,
    /// preserving all caller CPU state while sharing memory and heap mutations.
    fn call_nested(
        &mut self,
        func: u64,
        args: &[Arg],
        tid: Option<u64>,
    ) -> Result<CallResult, String> {
        let cur_sp = self.sp();
        let nested_frame = cur_sp.saturating_sub(0x400);
        if nested_frame <= self.stack_lo + 0x4000 {
            return Err("nested thread call stack overflow".into());
        }
        let saved_regs = std::mem::take(&mut self.regs);
        let saved_flags = self.flags.take();
        let saved_temps = std::mem::take(&mut self.temps);
        let saved_thumb = self.thumb;
        let saved_it = std::mem::take(&mut self.it_queue);
        let saved_cur_pc = self.cur_pc;
        let saved_in_standin = self.in_standin;
        let saved_depth = self.depth;
        let saved_cw = self.cw;
        let saved_init_frame_sp = self.init_frame_sp;
        let saved_stub_single = self.stub_single;
        let saved_step_no = self.step_no;
        let saved_max_steps = self.max_steps;
        let saved_unset_flags_clear = self.unset_flags_clear;
        let saved_tid = self.pthread_current_tid;
        let saved_pthread_exited = self.pthread_exited.take();

        self.init_frame_sp = Some(nested_frame);
        self.in_standin = false;
        if let Some(t) = tid {
            self.pthread_current_tid = t;
        }
        self.max_steps = saved_max_steps.saturating_sub(self.total_steps).max(1);

        // Preserve live RISC-V `gp` (which `_start` may have computed via auipc
        // on `sstrip` binaries without a `__global_pointer$` symbol).
        let extra_regs: Vec<(String, u64)> = if self.riscv.is_some()
            && let Some(gp) = saved_regs.get(&super::riscv::GP).copied()
            && as_u(gp, 8) != 0
        {
            vec![("gp".into(), as_u(gp, 8))]
        } else {
            Vec::new()
        };
        let res = self.call_with_regs(func, args, &extra_regs);

        self.regs = saved_regs;
        self.flags = saved_flags;
        self.temps = saved_temps;
        self.thumb = saved_thumb;
        self.it_queue = saved_it;
        self.cur_pc = saved_cur_pc;
        self.in_standin = saved_in_standin;
        self.depth = saved_depth;
        self.cw = saved_cw;
        self.init_frame_sp = saved_init_frame_sp;
        self.stub_single = saved_stub_single;
        self.step_no = saved_step_no;
        self.max_steps = saved_max_steps;
        self.unset_flags_clear = saved_unset_flags_clear;
        self.pthread_current_tid = saved_tid;
        self.pthread_exited = saved_pthread_exited;

        if let Some(stop) = res.stop {
            return Err(stop);
        }
        Ok(res)
    }

    /// Synchronous single-threaded POSIX `pthread_*` stubs (Linux, BSD, macOS,
    /// and Android NDK / Bionic). `pthread_create` executes `start_routine(arg)`
    /// synchronously and records its return value for `pthread_join`.
    fn pthread_stub(&mut self, name: &str, r: &mut ArgReader) -> Result<(), String> {
        let p = self.ptr();
        match name {
            "pthread_create" => {
                let thread_out = self.arg_int(r)?;
                let _attr = self.arg_int(r)?;
                let start_routine = self.arg_int(r)?;
                let arg = self.arg_int(r)?;
                if start_routine == 0 {
                    self.ret_int(22); // EINVAL
                    return Ok(());
                }
                let tid = self.pthread_next_tid;
                self.pthread_next_tid = self.pthread_next_tid.wrapping_add(1).max(2);
                if thread_out != 0 {
                    self.write_uint(thread_out, tid, p)?;
                }
                let res = self.call_nested(start_routine, &[Arg::Int(arg as i64)], Some(tid))?;
                self.pthread_results.insert(tid, res.ret_int);
                self.ret_int(0);
                Ok(())
            }
            "pthread_join" => {
                let tid = self.arg_int(r)?;
                let retval_out = self.arg_int(r)?;
                let retval = self.pthread_results.remove(&tid).unwrap_or(0);
                if retval_out != 0 {
                    self.write_uint(retval_out, retval, p)?;
                }
                self.ret_int(0);
                Ok(())
            }
            "pthread_exit" => {
                let retval = self.arg_int(r)?;
                self.pthread_exited = Some(retval);
                Err(String::new())
            }
            "pthread_detach" => {
                let tid = self.arg_int(r)?;
                self.pthread_results.remove(&tid);
                self.ret_int(0);
                Ok(())
            }
            "pthread_self" => {
                self.ret_int(self.pthread_current_tid);
                Ok(())
            }
            "pthread_equal" => {
                let t1 = self.arg_int(r)?;
                let t2 = self.arg_int(r)?;
                self.ret_int(u64::from(t1 == t2));
                Ok(())
            }
            "pthread_once" => {
                let once_ctrl = self.arg_int(r)?;
                let init_fn = self.arg_int(r)?;
                if once_ctrl != 0 && self.read_uint(once_ctrl, 4)? == 0 {
                    self.write_uint(once_ctrl, 1, 4)?;
                    if init_fn != 0 {
                        let _ = self.call_nested(init_fn, &[], None)?;
                    }
                }
                self.ret_int(0);
                Ok(())
            }
            "pthread_key_create" => {
                let key_out = self.arg_int(r)?;
                let _dtor = self.arg_int(r)?;
                let key = self.pthread_next_key;
                self.pthread_next_key = self.pthread_next_key.wrapping_add(1).max(1);
                let is_macho = self
                    .obj
                    .file
                    .as_ref()
                    .is_some_and(|f| f.format() == object::BinaryFormat::MachO);
                let kw = if is_macho { p } else { 4 };
                if key_out != 0 {
                    self.write_uint(key_out, key as u64, kw)?;
                }
                self.ret_int(0);
                Ok(())
            }
            "pthread_key_delete" => {
                let key = self.arg_int(r)? as u32;
                self.pthread_keys.remove(&key);
                self.ret_int(0);
                Ok(())
            }
            "pthread_getspecific" => {
                let key = self.arg_int(r)? as u32;
                self.ret_int(self.pthread_keys.get(&key).copied().unwrap_or(0));
                Ok(())
            }
            "pthread_setspecific" => {
                let key = self.arg_int(r)? as u32;
                let val = self.arg_int(r)?;
                self.pthread_keys.insert(key, val);
                self.ret_int(0);
                Ok(())
            }
            "pthread_mutex_init"
            | "pthread_mutex_lock"
            | "pthread_mutex_trylock"
            | "pthread_mutex_unlock"
            | "pthread_mutex_destroy"
            | "pthread_mutexattr_init"
            | "pthread_mutexattr_destroy"
            | "pthread_mutexattr_settype"
            | "pthread_mutexattr_gettype"
            | "pthread_rwlock_init"
            | "pthread_rwlock_rdlock"
            | "pthread_rwlock_wrlock"
            | "pthread_rwlock_tryrdlock"
            | "pthread_rwlock_trywrlock"
            | "pthread_rwlock_unlock"
            | "pthread_rwlock_destroy"
            | "pthread_attr_init"
            | "pthread_attr_destroy"
            | "pthread_attr_setdetachstate"
            | "pthread_attr_setstacksize"
            | "pthread_attr_getstacksize"
            | "pthread_cond_init"
            | "pthread_cond_destroy"
            | "pthread_cond_signal"
            | "pthread_cond_broadcast"
            | "pthread_cond_wait"
            | "pthread_cond_timedwait" => {
                self.ret_int(0);
                Ok(())
            }
            _ => Err(format!("unimplemented pthread stub {name}")),
        }
    }

    /// A C library function, here.
    /// (`stub_inner`, with what it writes put in the register trace, as
    /// `win_api`.)
    fn stub(&mut self, name: &str, tail: bool) -> Result<(), String> {
        let was = std::mem::replace(&mut self.in_standin, true);
        let r = self.stub_inner(name, tail);
        self.in_standin = was;
        r
    }

    fn stub_inner(&mut self, name: &str, tail: bool) -> Result<(), String> {
        let mut r = self.arg_reader(tail);
        if name.starts_with("jni_vm::") || name.starts_with("jni_env::") {
            return self.jni_stub(name, &mut r);
        }
        if name.starts_with("pthread_") {
            return self.pthread_stub(name, &mut r);
        }
        let single = name.ends_with('f') && !matches!(name, "printf" | "atof" | "puts");
        self.stub_single = single;
        let fw = if single { 4 } else { 8 };
        let math1 = |n: &str, x: f64| -> Option<f64> {
            Some(match n.trim_end_matches('f') {
                "sqrt" => x.sqrt(),
                "sin" => x.sin(),
                "cos" => x.cos(),
                "tan" => x.tan(),
                "asin" => x.asin(),
                "acos" => x.acos(),
                "atan" => x.atan(),
                "exp" => x.exp(),
                "log" => x.ln(),
                "log10" => x.log10(),
                "floor" => x.floor(),
                "ceil" => x.ceil(),
                "fabs" => x.abs(),
                "round" => x.round(),
                "trunc" => x.trunc(),
                _ => return None,
            })
        };
        if math1(name, 0.0).is_some() {
            let x = self.arg_float(&mut r, fw)?;
            let y = math1(name, x).unwrap_or(f64::NAN);
            let y = if single { y as f32 as f64 } else { y };
            return self.ret_float(y);
        }
        // The C library's file functions (x86-64): as the system calls.
        if self.bits == 64 {
            let forced = match name {
                "open" | "open64" => Some("open"),
                "read" => Some("read"),
                "lseek" | "lseek64" => Some("lseek"),
                "close" => Some("close"),
                "mmap" | "mmap64" => Some("mmap"),
                "munmap" => Some("munmap"),
                "mprotect" => Some("mprotect"),
                _ => None,
            };
            if let Some(f) = forced {
                // (The fourth argument: rcx for a function, r10 for a
                // system call.)
                let rcx = self.reg(x86_rcx());
                self.set_reg(10, rcx);
                return self.syscall_as(0, Some(f), 0);
            }
        }
        // `dladdr(address, info)`: the program's own file (by the name it
        // is given, `/program`), loaded where it is; no symbol named.
        if name == "dladdr" {
            let _addr = self.arg_int(&mut r)?;
            let info = self.arg_int(&mut r)?;
            let w = self.ptr();
            let path = self.alloc(16)?;
            self.write(path, b"/program\0")?;
            let base = self.modules.first().map(|m| m.1).unwrap_or(0);
            self.write_uint(info, path, w)?;
            self.write_uint(info + w as u64, base, w)?;
            self.write_uint(info + 2 * w as u64, 0, w)?;
            self.write_uint(info + 3 * w as u64, 0, w)?;
            self.ret_int(1);
            return Ok(());
        }
        // `sysconf(name)`: the page size (4096), one processor, 100 clock
        // ticks a second; anything else not known (-1). Constants follow the
        // binary's OS ABI (Linux vs FreeBSD vs OpenBSD vs NetBSD).
        if name == "getpagesize" {
            self.ret_int(4096);
            return Ok(());
        }
        if name == "sysconf" {
            let k = self.arg_int(&mut r)?;
            let v: i64 = match self.elf_os {
                ElfOs::FreeBsd => match k {
                    47 => 4096,     // _SC_PAGESIZE
                    57 | 58 => 1,   // _SC_NPROCESSORS_CONF, _ONLN
                    3 => 100,       // _SC_CLK_TCK
                    _ => -1,
                },
                ElfOs::OpenBsd => match k {
                    28 => 4096,       // _SC_PAGESIZE
                    502 | 503 => 1,   // _SC_NPROCESSORS_CONF, _ONLN
                    2 => 100,         // _SC_CLK_TCK
                    _ => -1,
                },
                ElfOs::NetBsd => match k {
                    28 => 4096,         // _SC_PAGESIZE
                    1001 | 1002 => 1,   // _SC_NPROCESSORS_CONF, _ONLN
                    39 => 100,          // _SC_CLK_TCK
                    _ => -1,
                },
                ElfOs::Linux => match k {
                    30 => 4096,     // _SC_PAGESIZE
                    83 | 84 => 1,   // _SC_NPROCESSORS_CONF, _ONLN
                    2 => 100,       // _SC_CLK_TCK
                    _ => -1,
                },
            };
            self.ret_int(v as u64);
            return Ok(());
        }
        if name == "sched_getaffinity" {
            let _pid = self.arg_int(&mut r)?;
            let size = mask(self.arg_int(&mut r)?, self.ptr()).min(1024);
            let set = self.arg_int(&mut r)?;
            if size > 0 && set != 0 {
                let mut b = vec![0u8; size as usize];
                b[0] = 1;
                self.write(set, &b)?;
            }
            self.ret_int(0);
            return Ok(());
        }
        if name == "sched_setaffinity" {
            let _pid = self.arg_int(&mut r)?;
            let _size = self.arg_int(&mut r)?;
            let _set = self.arg_int(&mut r)?;
            self.ret_int(0);
            return Ok(());
        }
        match name.trim_end_matches('f') {
            "pow" | "atan2" | "fmod" if !matches!(name, "printf") => {
                let x = self.arg_float(&mut r, fw)?;
                let y = self.arg_float(&mut r, fw)?;
                let z = match name.trim_end_matches('f') {
                    "pow" => x.powf(y),
                    "atan2" => x.atan2(y),
                    _ => x % y,
                };
                return self.ret_float(if single { z as f32 as f64 } else { z });
            }
            _ => {}
        }
        let p = self.ptr();
        match name {
            "strlen" => {
                let a = self.arg_int(&mut r)?;
                let n = self.cstr(a)?.len() as u64;
                self.ret_int(n);
            }
            "memcpy" | "memmove" | "__memcpy_chk" => {
                let d = self.arg_int(&mut r)?;
                let s = self.arg_int(&mut r)?;
                let n = mask(self.arg_int(&mut r)?, p);
                let b = self.read(s, n as usize)?;
                self.write(d, &b)?;
                self.ret_int(d);
            }
            "memset" | "__memset_chk" => {
                let d = self.arg_int(&mut r)?;
                let c = self.arg_int(&mut r)? as u8;
                let n = mask(self.arg_int(&mut r)?, p);
                too_big(n)?;
                self.write(d, &vec![c; n as usize])?;
                self.ret_int(d);
            }
            "strcpy" | "strcat" | "__strcpy_chk" => {
                let d = self.arg_int(&mut r)?;
                let s = self.arg_int(&mut r)?;
                let mut b = self.cstr(s)?;
                b.push(0);
                let at = if name == "strcat" {
                    d + self.cstr(d)?.len() as u64
                } else {
                    d
                };
                self.write(at, &b)?;
                self.ret_int(d);
            }
            "strncpy" => {
                let d = self.arg_int(&mut r)?;
                let s = self.arg_int(&mut r)?;
                let n = mask(self.arg_int(&mut r)?, p) as usize;
                let mut b = self.cstr(s)?;
                b.resize(n, 0);
                self.write(d, &b[..n])?;
                self.ret_int(d);
            }
            "strcmp" | "strncmp" | "memcmp" => {
                let a = self.arg_int(&mut r)?;
                let b = self.arg_int(&mut r)?;
                let (x, y) = if name == "memcmp" {
                    let n = mask(self.arg_int(&mut r)?, p) as usize;
                    (self.read(a, n)?, self.read(b, n)?)
                } else {
                    let mut x = self.cstr(a)?;
                    let mut y = self.cstr(b)?;
                    if name == "strncmp" {
                        let n = mask(self.arg_int(&mut r)?, p) as usize;
                        x.truncate(n);
                        y.truncate(n);
                    }
                    (x, y)
                };
                let c = match x.cmp(&y) {
                    std::cmp::Ordering::Less => -1i64,
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 1,
                };
                self.ret_int(c as u64);
            }
            "strchr" => {
                let a = self.arg_int(&mut r)?;
                let c = self.arg_int(&mut r)? as u8;
                let s = self.cstr(a)?;
                let v = if c == 0 {
                    a + s.len() as u64
                } else {
                    s.iter().position(|b| *b == c).map_or(0, |i| a + i as u64)
                };
                self.ret_int(v);
            }
            "malloc" | "_Znwj" | "_Znwm" | "_Znaj" | "_Znam" => {
                let n = mask(self.arg_int(&mut r)?, p);
                let a = self.alloc(n)?;
                self.ret_int(a);
            }
            "calloc" => {
                let n = mask(self.arg_int(&mut r)?, p);
                let m = mask(self.arg_int(&mut r)?, p);
                let a = self.alloc(n.saturating_mul(m))?;
                self.ret_int(a);
            }
            "realloc" => {
                let old = self.arg_int(&mut r)?;
                let n = mask(self.arg_int(&mut r)?, p);
                let a = self.alloc(n)?;
                if old != 0 {
                    let had = self.allocs.get(&old).copied().unwrap_or(0).min(n);
                    let b = self.read(old, had as usize)?;
                    self.write(a, &b)?;
                }
                self.ret_int(a);
            }
            "free" | "_ZdlPv" | "_ZdaPv" | "_ZdlPvj" | "_ZdlPvm" | "_ZdaPvj" | "_ZdaPvm" => {}
            "atoi" | "atol" => {
                let a = self.arg_int(&mut r)?;
                let s = String::from_utf8_lossy(&self.cstr(a)?).to_string();
                let t = s.trim_start();
                let end = t
                    .char_indices()
                    .find(|(i, c)| !(c.is_ascii_digit() || (*i == 0 && (*c == '-' || *c == '+'))))
                    .map_or(t.len(), |x| x.0);
                self.ret_int(t[..end].parse::<i64>().unwrap_or(0) as u64);
            }
            "atof" => {
                let a = self.arg_int(&mut r)?;
                let s = String::from_utf8_lossy(&self.cstr(a)?).to_string();
                let t = s.trim();
                let end = (0..=t.len())
                    .rev()
                    .find(|&i| t.is_char_boundary(i) && t[..i].parse::<f64>().is_ok())
                    .unwrap_or(0);
                return self.ret_float(t[..end].parse::<f64>().unwrap_or(0.0));
            }
            "abs" => {
                let v = sext(self.arg_int(&mut r)?, 4);
                self.ret_int(v.unsigned_abs());
            }
            "labs" => {
                let v = sext(self.arg_int(&mut r)?, p);
                self.ret_int(v.unsigned_abs());
            }
            "puts" => {
                let a = self.arg_int(&mut r)?;
                let s = String::from_utf8_lossy(&self.cstr(a)?).to_string();
                if self.trace {
                    eprintln!("puts: {s}");
                }
                if self.capture_pre_error
                    && self.pre_error_snap.is_none()
                    && (s.contains("cannot be executed")
                        || s.contains("Initialization Error")
                        || s.contains("Protection Error")
                        || s.contains("corrupted"))
                {
                    self.pre_error_snap = Some(self.vm_snapshot());
                }
                self.output.push_str(&s);
                self.output.push('\n');
                self.ret_int(s.len() as u64 + 1);
            }
            "putchar" => {
                let c = self.arg_int(&mut r)? as u8;
                self.output.push(c as char);
                self.ret_int(c as u64);
            }
            "printf" | "__printf_chk" | "fprintf" | "__fprintf_chk" => {
                // (The stream, the fortify flag: before the format.)
                if name.starts_with('f') || name.starts_with("__f") {
                    self.arg_int(&mut r)?;
                }
                if name.ends_with("_chk") {
                    self.arg_int(&mut r)?;
                }
                let f = self.arg_int(&mut r)?;
                let fmt = String::from_utf8_lossy(&self.cstr(f)?).to_string();
                let s = self.format(&fmt, &mut r)?;
                self.output.push_str(&s);
                self.ret_int(s.len() as u64);
            }
            "sprintf" | "__sprintf_chk" | "snprintf" | "__snprintf_chk" => {
                let d = self.arg_int(&mut r)?;
                let size = if name.contains("snprintf") {
                    Some(mask(self.arg_int(&mut r)?, p))
                } else {
                    None
                };
                if name.ends_with("_chk") {
                    // (The flag; `__sprintf_chk` its buffer's size too.)
                    self.arg_int(&mut r)?;
                    if name == "__sprintf_chk" {
                        self.arg_int(&mut r)?;
                    }
                }
                let f = self.arg_int(&mut r)?;
                let fmt = String::from_utf8_lossy(&self.cstr(f)?).to_string();
                let s = self.format(&fmt, &mut r)?;
                let mut b = s.as_bytes().to_vec();
                if let Some(n) = size {
                    b.truncate(n.saturating_sub(1) as usize);
                }
                if size != Some(0) {
                    b.push(0);
                    self.write(d, &b)?;
                }
                self.ret_int(s.len() as u64);
            }
            "fputs" => {
                let a = self.arg_int(&mut r)?;
                let s = String::from_utf8_lossy(&self.cstr(a)?).to_string();
                self.output.push_str(&s);
                self.ret_int(1);
            }
            "fputc" | "putc" | "_IO_putc" => {
                let c = self.arg_int(&mut r)? as u8;
                self.output.push(c as char);
                self.ret_int(c as u64);
            }
            "fwrite" => {
                let a = self.arg_int(&mut r)?;
                let size = mask(self.arg_int(&mut r)?, p);
                let n = mask(self.arg_int(&mut r)?, p);
                let b = self.read(a, (size * n).min(1 << 24) as usize)?;
                self.output.push_str(&String::from_utf8_lossy(&b));
                self.ret_int(n);
            }
            "fflush" => self.ret_int(0),
            // The C library's streams: a table of three stand-in FILEs
            // (only told apart, never read).
            "__iob_func" | "__acrt_iob_func" => {
                if self.files == 0 {
                    self.files = self.alloc(3 * 0x60)?;
                }
                let k = if name == "__acrt_iob_func" {
                    self.arg_int(&mut r)?.min(2)
                } else {
                    0
                };
                self.ret_int(self.files + k * 0x60);
            }
            "vprintf"
            | "vfprintf"
            | "__stdio_common_vfprintf"
            | "vsprintf"
            | "vsnprintf"
            | "__stdio_common_vsprintf"
            | "__vprintf_chk"
            | "__vfprintf_chk"
            | "__vsprintf_chk"
            | "__vsnprintf_chk" => {
                // (glibc's fortified: the plain one's arguments, with a flag
                // and a buffer's size among them.)
                let chk = name.ends_with("_chk");
                let base = name.trim_start_matches("__").trim_end_matches("_chk");
                let base = if base.starts_with("stdio") {
                    name
                } else {
                    base
                };
                let ucrt = base.starts_with("__stdio");
                if ucrt {
                    self.arg_int(&mut r)?;
                }
                let into = base.contains("sprintf");
                let d = if into { self.arg_int(&mut r)? } else { 0 };
                let size = if base == "vsnprintf" || base == "__stdio_common_vsprintf" {
                    Some(mask(self.arg_int(&mut r)?, p))
                } else {
                    None
                };
                if base == "vfprintf" || base == "__stdio_common_vfprintf" {
                    self.arg_int(&mut r)?;
                }
                if chk {
                    // The flag; `__vs(n)printf_chk` the buffer's size too.
                    self.arg_int(&mut r)?;
                    if into {
                        self.arg_int(&mut r)?;
                    }
                }
                let f = self.arg_int(&mut r)?;
                if ucrt {
                    self.arg_int(&mut r)?;
                }
                let ap = self.arg_int(&mut r)?;
                let fmt = String::from_utf8_lossy(&self.cstr(f)?).to_string();
                let mut va = self.arg_reader(tail);
                va.va_list = Some(if self.bits == 32 { mask(ap, 4) } else { ap });
                let s = self.format(&fmt, &mut va)?;
                if into {
                    let mut b = s.as_bytes().to_vec();
                    if let Some(n) = size {
                        b.truncate(n.saturating_sub(1) as usize);
                    }
                    if size != Some(0) {
                        b.push(0);
                        self.write(d, &b)?;
                    }
                } else {
                    self.output.push_str(&s);
                }
                self.ret_int(s.len() as u64);
            }
            // Functions registered to run at exit: noted, not run (a call
            // doesn't exit); `_onexit` returns what it was given.
            "atexit" | "__cxa_atexit" | "_crt_atexit" => self.ret_int(0),
            "_onexit" | "__dllonexit" => {
                let f = self.arg_int(&mut r)?;
                self.ret_int(f);
            }
            "strrchr" => {
                let a = self.arg_int(&mut r)?;
                let c = self.arg_int(&mut r)? as u8;
                let s = self.cstr(a)?;
                let v = if c == 0 {
                    a + s.len() as u64
                } else {
                    s.iter().rposition(|b| *b == c).map_or(0, |i| a + i as u64)
                };
                self.ret_int(v);
            }
            "strstr" => {
                let a = self.arg_int(&mut r)?;
                let b = self.arg_int(&mut r)?;
                let (h, n) = (self.cstr(a)?, self.cstr(b)?);
                let v = if n.is_empty() {
                    a
                } else {
                    h.windows(n.len())
                        .position(|w| w == n.as_slice())
                        .map_or(0, |i| a + i as u64)
                };
                self.ret_int(v);
            }
            // (Wide strings: the Ardamax stub's paths.)
            "wcsdup" => {
                let a = self.arg_int(&mut r)?;
                let t = self.wstr(a)?;
                let d = self.alloc(2 * t.encode_utf16().count() as u64 + 2)?;
                self.write_wstr(d, &t)?;
                self.ret_int(d);
            }
            "wcslen" => {
                let a = self.arg_int(&mut r)?;
                let t = self.wstr(a)?;
                self.ret_int(t.encode_utf16().count() as u64);
            }
            "itow" | "itoa" => {
                let v = self.arg_int(&mut r)? as u32 as i32;
                let buf = self.arg_int(&mut r)?;
                let radix = (self.arg_int(&mut r)? as u32).clamp(2, 36);
                let text = if radix == 10 {
                    v.to_string()
                } else {
                    let mut n = v as u32;
                    let mut d = Vec::new();
                    loop {
                        d.push(std::char::from_digit(n % radix, radix).unwrap_or('0'));
                        n /= radix;
                        if n == 0 {
                            break;
                        }
                    }
                    d.iter().rev().collect()
                };
                if name == "itow" {
                    self.write_wstr(buf, &text)?;
                } else {
                    let mut b = text.into_bytes();
                    b.push(0);
                    self.write(buf, &b)?;
                }
                self.ret_int(buf);
            }
            "strdup" => {
                let a = self.arg_int(&mut r)?;
                let mut s = self.cstr(a)?;
                s.push(0);
                let d = self.alloc(s.len() as u64)?;
                self.write(d, &s)?;
                self.ret_int(d);
            }
            "toupper" | "tolower" => {
                let c = self.arg_int(&mut r)? as u32;
                let v = match char::from_u32(c) {
                    Some(ch) if c < 128 && name == "toupper" => ch.to_ascii_uppercase() as u64,
                    Some(ch) if c < 128 => ch.to_ascii_lowercase() as u64,
                    _ => c as u64,
                };
                self.ret_int(v);
            }
            "isalnum" => {
                let c = (self.arg_int(&mut r)? & 0xff) as u8;
                self.ret_int(c.is_ascii_alphanumeric() as u64);
            }
            "gethostname" => {
                let buf = self.arg_int(&mut r)?;
                let len = mask(self.arg_int(&mut r)?, p) as usize;
                if buf != 0 && len > 0 {
                    let host = b"kire\0";
                    let n = host.len().min(len);
                    self.write(buf, &host[..n])?;
                    if n == len {
                        self.write_uint(buf + (len - 1) as u64, 0, 1)?;
                    }
                }
                self.ret_int(0);
            }
            "uname" => {
                let b = self.arg_int(&mut r)?;
                self.write_utsname(b)?;
                self.ret_int(0);
            }
            "__error" | "__errno" | "__errno_location" | "_errno" => {
                let a = self.ensure_errno_addr()?;
                self.ret_int(a);
            }
            "arc4random" => {
                let v = self.next_rng_u64() as u32;
                self.ret_int(v as u64);
            }
            "arc4random_buf" => {
                let buf = self.arg_int(&mut r)?;
                let len = (mask(self.arg_int(&mut r)?, p) as usize).min(1 << 20);
                self.fill_random(buf, len)?;
            }
            "arc4random_uniform" => {
                let bound = self.arg_int(&mut r)? as u32;
                let v = if bound < 2 {
                    0
                } else {
                    (self.next_rng_u64() as u32) % bound
                };
                self.ret_int(v as u64);
            }
            "getentropy" => {
                let buf = self.arg_int(&mut r)?;
                let len = mask(self.arg_int(&mut r)?, p);
                if len > 256 {
                    self.set_errno(5); // EIO
                    self.ret_int(u64::MAX);
                } else {
                    self.fill_random(buf, len as usize)?;
                    self.ret_int(0);
                }
            }
            "getrandom" => {
                let buf = self.arg_int(&mut r)?;
                let len = (mask(self.arg_int(&mut r)?, p) as usize).min(1 << 20);
                let _flags = self.arg_int(&mut r)?;
                self.fill_random(buf, len)?;
                self.ret_int(len as u64);
            }
            "strlcpy" => {
                let dst = self.arg_int(&mut r)?;
                let src = self.arg_int(&mut r)?;
                let size = mask(self.arg_int(&mut r)?, p) as usize;
                let s = self.cstr(src)?;
                if size > 0 && dst != 0 {
                    let n = s.len().min(size - 1);
                    let mut out = Vec::with_capacity(n + 1);
                    out.extend_from_slice(&s[..n]);
                    out.push(0);
                    self.write(dst, &out)?;
                }
                self.ret_int(s.len() as u64);
            }
            "strlcat" => {
                let dst = self.arg_int(&mut r)?;
                let src = self.arg_int(&mut r)?;
                let size = mask(self.arg_int(&mut r)?, p) as usize;
                let s = self.cstr(src)?;
                let mut dlen = 0usize;
                if dst != 0 {
                    while dlen < size && self.read_uint(dst + dlen as u64, 1)? != 0 {
                        dlen += 1;
                    }
                }
                if dlen < size && dst != 0 {
                    let n = s.len().min(size - dlen - 1);
                    let mut out = Vec::with_capacity(n + 1);
                    out.extend_from_slice(&s[..n]);
                    out.push(0);
                    self.write(dst + dlen as u64, &out)?;
                }
                self.ret_int((dlen + s.len()) as u64);
            }
            "reallocarray" | "recallocarray" => {
                let ptr = self.arg_int(&mut r)?;
                let oldnmemb = if name == "recallocarray" {
                    Some(mask(self.arg_int(&mut r)?, p))
                } else {
                    None
                };
                let nmemb = mask(self.arg_int(&mut r)?, p);
                let size = mask(self.arg_int(&mut r)?, p);
                let Some(total) = nmemb.checked_mul(size) else {
                    self.set_errno(12); // ENOMEM
                    self.ret_int(0);
                    return Ok(());
                };
                let new_ptr = self.alloc(total)?;
                if ptr != 0 && total > 0 {
                    let prev_sz = oldnmemb
                        .and_then(|o| o.checked_mul(size))
                        .or_else(|| self.allocs.get(&ptr).copied())
                        .unwrap_or(0);
                    let copy_n = prev_sz.min(total).min(1 << 24) as usize;
                    if copy_n > 0 {
                        let data = self.read(ptr, copy_n)?;
                        self.write(new_ptr, &data)?;
                    }
                }
                self.ret_int(new_ptr);
            }
            "explicit_bzero" => {
                let buf = self.arg_int(&mut r)?;
                let len = (mask(self.arg_int(&mut r)?, p) as usize).min(1 << 24);
                if buf != 0 && len > 0 {
                    self.write(buf, &vec![0u8; len])?;
                }
            }
            "timingsafe_bcmp" => {
                let a = self.arg_int(&mut r)?;
                let b = self.arg_int(&mut r)?;
                let len = (mask(self.arg_int(&mut r)?, p) as usize).min(1 << 24);
                let ba = self.read(a, len)?;
                let bb = self.read(b, len)?;
                self.ret_int(u64::from(ba != bb));
            }
            "timingsafe_memcmp" => {
                let a = self.arg_int(&mut r)?;
                let b = self.arg_int(&mut r)?;
                let len = (mask(self.arg_int(&mut r)?, p) as usize).min(1 << 24);
                let ba = self.read(a, len)?;
                let bb = self.read(b, len)?;
                let cmp: i64 = match ba.cmp(&bb) {
                    std::cmp::Ordering::Less => -1,
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 1,
                };
                self.ret_int(cmp as u64);
            }
            "getprogname" => {
                if self.progname_addr == 0 {
                    let a = self.alloc(16)?;
                    self.write(a, b"program\0")?;
                    self.progname_addr = a;
                }
                self.ret_int(self.progname_addr);
            }
            "setprogname" => {
                let name_ptr = self.arg_int(&mut r)?;
                if name_ptr != 0 {
                    self.progname_addr = name_ptr;
                }
            }
            "sysctl" => {
                let mib_ptr = self.arg_int(&mut r)?;
                let mib_len = (self.arg_int(&mut r)? as usize).min(16);
                let oldp = self.arg_int(&mut r)?;
                let oldlenp = self.arg_int(&mut r)?;
                let mut mib = Vec::with_capacity(mib_len);
                for k in 0..mib_len {
                    mib.push(self.read_uint(mib_ptr + (k as u64) * 4, 4)? as i32);
                }
                let rc = self.bsd_sysctl_mib(&mib, oldp, oldlenp)?;
                let is_err = (rc as i64) < 0 && (rc as i64) > -4096;
                if is_err {
                    self.set_errno(rc.wrapping_neg() as u32);
                    self.ret_int(u64::MAX);
                } else {
                    self.ret_int(rc);
                }
            }
            "sysctlbyname" => {
                let name_ptr = self.arg_int(&mut r)?;
                let oldp = self.arg_int(&mut r)?;
                let oldlenp = self.arg_int(&mut r)?;
                let s = String::from_utf8_lossy(&self.cstr(name_ptr)?).into_owned();
                let rc = self.bsd_sysctl_by_name(&s, oldp, oldlenp)?;
                let is_err = (rc as i64) < 0 && (rc as i64) > -4096;
                if is_err {
                    self.set_errno(rc.wrapping_neg() as u32);
                    self.ret_int(u64::MAX);
                } else {
                    self.ret_int(rc);
                }
            }
            "getpid" | "getuid" | "geteuid" | "getgid" | "getegid" => self.ret_int(1000),
            "getppid" => self.ret_int(1),
            "issetugid" | "pledge" | "unveil" => self.ret_int(0),
            "__tls_get_addr" => {
                let ti = self.arg_int(&mut r)?;
                let (mod_id, off) = if ti != 0 {
                    (self.read_uint(ti, p)?, self.read_uint(ti + p as u64, p)?)
                } else {
                    (0, 0)
                };
                let base = if let Some(&b) = self.tls_blocks.get(&mod_id) {
                    b
                } else {
                    let b = self.alloc(0x1_0000)?;
                    if mod_id <= 1
                        && let Some(tdata) = self.obj.sections.iter().find(|s| s.name == ".tdata")
                    {
                        let n = tdata.data.len().min(0x1_0000);
                        self.write(b, &tdata.data[..n])?;
                    }
                    self.tls_blocks.insert(mod_id, b);
                    b
                };
                self.ret_int(base.wrapping_add(off));
            }
            "strcasecmp" | "strncasecmp" => {
                let a = self.arg_int(&mut r)?;
                let b = self.arg_int(&mut r)?;
                let lim = if name == "strncasecmp" {
                    mask(self.arg_int(&mut r)?, p) as usize
                } else {
                    usize::MAX
                };
                let (sa, sb) = (self.cstr(a)?, self.cstr(b)?);
                let mut diff: i64 = 0;
                for i in 0..lim {
                    let ca = sa.get(i).copied().unwrap_or(0).to_ascii_lowercase();
                    let cb = sb.get(i).copied().unwrap_or(0).to_ascii_lowercase();
                    if ca != cb || ca == 0 {
                        diff = (ca as i64) - (cb as i64);
                        break;
                    }
                }
                self.ret_int(diff as u64);
            }
            "rand" => self.ret_int(1),
            "prctl" | "sleep" | "usleep" | "poll" | "fclose" | "closedir" | "endmntent"
            | "__cxa_finalize" | "_ZNSs4_Rep10_M_destroyERKSaIcE" | "_ZNSs7reserveEm" => {
                self.ret_int(0);
            }
            "fopen" | "fopen64" | "opendir" | "setmntent" | "fgets" | "fread" | "readdir"
            | "getmntent" | "realpath" => {
                self.ret_int(0);
            }
            "socket" | "ioctl" | "kill" => {
                self.ret_int(u64::MAX);
            }
            "system" => {
                if self.capture_pre_error && self.pre_error_snap.is_none() {
                    self.pre_error_snap = Some(self.vm_snapshot());
                }
                self.ret_int(u64::MAX);
            }
            "time" => {
                let tloc = self.arg_int(&mut r)?;
                let now = 1_794_000_000u64;
                if tloc != 0 {
                    self.write_uint(tloc, now, p)?;
                }
                self.ret_int(now);
            }
            "gettimeofday" => {
                let tv = self.arg_int(&mut r)?;
                if tv != 0 {
                    self.write_uint(tv, 1_794_000_000, p)?;
                    self.write_uint(tv + p as u64, 0, p)?;
                }
                self.ret_int(0);
            }
            "localtime_r" => {
                let _timep = self.arg_int(&mut r)?;
                let tm = self.arg_int(&mut r)?;
                if tm != 0 {
                    self.write(tm, &[0u8; 56])?;
                    self.write_uint(tm + 12, 1, 4)?;
                    self.write_uint(tm + 20, 126, 4)?;
                }
                self.ret_int(tm);
            }
            "_ZNSsC1EPKcRKSaIcE" | "_ZNSsC1EPKcmRKSaIcE" => {
                let this = self.arg_int(&mut r)?;
                let src = self.arg_int(&mut r)?;
                let bytes = if name == "_ZNSsC1EPKcmRKSaIcE" {
                    let n = mask(self.arg_int(&mut r)?, p).min(1 << 20) as usize;
                    if src == 0 || n == 0 {
                        Vec::new()
                    } else {
                        self.read(src, n)?
                    }
                } else if src == 0 {
                    Vec::new()
                } else {
                    self.cstr(src)?
                };
                let hdr = 3 * (p as u64);
                let rep = self.alloc(hdr + bytes.len() as u64 + 1)?;
                self.write_uint(rep, bytes.len() as u64, p)?;
                self.write_uint(rep + p as u64, bytes.len() as u64, p)?;
                self.write_uint(rep + 2 * p as u64, 0, 4)?;
                let dp = rep + hdr;
                if !bytes.is_empty() {
                    self.write(dp, &bytes)?;
                }
                self.write_uint(dp + bytes.len() as u64, 0, 1)?;
                self.write_uint(this, dp, p)?;
                self.ret_int(this);
            }
            "_ZNSs6assignEPKcm"
            | "_ZNSs6assignERKSs"
            | "_ZNSs6appendEPKcm"
            | "_ZNSs6appendERKSs" => {
                let this = self.arg_int(&mut r)?;
                let rhs = self.arg_int(&mut r)?;
                let mut cur = if name.contains("append") {
                    let dp = self.read_uint(this, p).unwrap_or(0);
                    if dp >= 3 * (p as u64) {
                        let clen = self
                            .read_uint(dp - 3 * (p as u64), p)
                            .unwrap_or(0)
                            .min(1 << 20) as usize;
                        self.read(dp, clen).unwrap_or_default()
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };
                let add = if name.ends_with("EPKcm") {
                    let n = mask(self.arg_int(&mut r)?, p).min(1 << 20) as usize;
                    if rhs == 0 || n == 0 {
                        Vec::new()
                    } else {
                        self.read(rhs, n)?
                    }
                } else {
                    let rdp = self.read_uint(rhs, p).unwrap_or(0);
                    if rdp >= 3 * (p as u64) {
                        let rlen = self
                            .read_uint(rdp - 3 * (p as u64), p)
                            .unwrap_or(0)
                            .min(1 << 20) as usize;
                        self.read(rdp, rlen).unwrap_or_default()
                    } else {
                        Vec::new()
                    }
                };
                cur.extend_from_slice(&add);
                let hdr = 3 * (p as u64);
                let rep = self.alloc(hdr + cur.len() as u64 + 1)?;
                self.write_uint(rep, cur.len() as u64, p)?;
                self.write_uint(rep + p as u64, cur.len() as u64, p)?;
                self.write_uint(rep + 2 * p as u64, 0, 4)?;
                let dp = rep + hdr;
                if !cur.is_empty() {
                    self.write(dp, &cur)?;
                }
                self.write_uint(dp + cur.len() as u64, 0, 1)?;
                self.write_uint(this, dp, p)?;
                self.ret_int(this);
            }
            "_ZNKSs7compareEPKc" => {
                let this = self.arg_int(&mut r)?;
                let rhs = self.arg_int(&mut r)?;
                let dp = self.read_uint(this, p).unwrap_or(0);
                let lhs = if dp >= 3 * (p as u64) {
                    let clen = self
                        .read_uint(dp - 3 * (p as u64), p)
                        .unwrap_or(0)
                        .min(1 << 20) as usize;
                    self.read(dp, clen).unwrap_or_default()
                } else {
                    Vec::new()
                };
                let rbytes = if rhs == 0 { Vec::new() } else { self.cstr(rhs)? };
                let cmp: i64 = match lhs.cmp(&rbytes) {
                    std::cmp::Ordering::Less => -1,
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 1,
                };
                self.ret_int(cmp as u64);
            }
            "exit" | "_exit" => {
                let c = self.arg_int(&mut r)?;
                self.exited = Some(sext(c, 4));
                return Err(String::new());
            }
            "__libc_start_main" => {
                let main_fn = self.arg_int(&mut r)?;
                let mut argc = self.arg_int(&mut r)?;
                let mut argv = self.arg_int(&mut r)?;
                let p = self.ptr();
                if argc == 0 || argc > 1024 || argv == 0 {
                    // Direct call to `_start` without an ELF argc/argv stack frame:
                    // synthesize `argv = ["program", NULL]`.
                    let arg0 = self.alloc(16)?;
                    self.write(arg0, b"program\0")?;
                    let arr = self.alloc((p as u64) * 2)?;
                    self.write_uint(arr, arg0, p)?;
                    self.write_uint(arr + p as u64, 0, p)?;
                    argc = 1;
                    argv = arr;
                }
                let envp = self.alloc(p as u64)?;
                self.write_uint(envp, 0, p)?;
                let res = self.call_nested(
                    main_fn,
                    &[Arg::Int(argc as i64), Arg::Int(argv as i64), Arg::Int(envp as i64)],
                    None,
                )?;
                self.exited = Some(res.exit.unwrap_or_else(|| sext(res.ret_int, 4)));
                return Err(String::new());
            }
            "abort" => return Err("calls abort()".into()),
            // (x86's `ud2`, AArch64's `brk #1` and `brk #0x3e8`; change 949.)
            "__builtin_trap" => return Err("traps (`__builtin_trap()`)".into()),
            "__stack_chk_fail" => return Err("fails its stack protector check".into()),
            "__assert_fail" => {
                let a = self.arg_int(&mut r)?;
                let s = String::from_utf8_lossy(&self.cstr(a)?).to_string();
                return Err(format!("fails an assertion: {s}"));
            }
            _ => return Err(format!("calls {name}, which has no stand-in here")),
        }
        Ok(())
    }

    /// `printf`'s conversions, the common ones.
    fn format(&mut self, fmt: &str, r: &mut ArgReader) -> Result<String, String> {
        // (macOS on AArch64: what follows the format is on the stack.)
        if self.arm && self.obj.format_name.starts_with("mach-o") && r.va_list.is_none() {
            r.apple_va = true;
        }
        // (32-bit ARM, MIPS, and RISC-V: variadic doubles in core registers
        // or on the stack.)
        if self.arm32 || self.mips.is_some() || self.riscv.is_some() {
            r.core_floats = true;
        }
        let mut out = String::new();
        let mut it = fmt.chars().peekable();
        while let Some(c) = it.next() {
            if c != '%' {
                out.push(c);
                continue;
            }
            let mut spec = String::new();
            let conv = loop {
                match it.next() {
                    Some(x) if "diuxXcsfgeEpo%".contains(x) => break x,
                    Some(x) => spec.push(x),
                    None => return Ok(out),
                }
            };
            let long = spec.contains('l') || spec.contains('z');
            // (`%lld` on a 32-bit machine: two words, `arg_int64`.)
            let wide = (spec.contains("ll") || spec.contains('j') || spec.contains('q'))
                && self.ptr() == 4
                && !crate::switches::on("KIRE_EMU_PRINTF_LL_OFF");
            let w = if wide { 8 } else if long { self.ptr() } else { 4 };
            let int = |m: &mut Self, r: &mut ArgReader| if wide { m.arg_int64(r) } else { m.arg_int(r) };
            match conv {
                '%' => out.push('%'),
                'd' | 'i' => {
                    let v = sext(int(self, r)?, w);
                    out.push_str(&v.to_string());
                }
                'u' => out.push_str(&mask(int(self, r)?, w).to_string()),
                'x' => out.push_str(&format!("{:x}", mask(int(self, r)?, w))),
                'X' => out.push_str(&format!("{:X}", mask(int(self, r)?, w))),
                'o' => out.push_str(&format!("{:o}", mask(int(self, r)?, w))),
                'p' => out.push_str(&format!("0x{:x}", self.arg_int(r)?)),
                'c' => out.push(self.arg_int(r)? as u8 as char),
                's' => {
                    let a = self.arg_int(r)?;
                    out.push_str(&String::from_utf8_lossy(&self.cstr(a)?));
                }
                _ => {
                    // (Windows on ARM passes a variadic function's floats
                    // in the integer registers.)
                    let v = if self.arm && self.windows() && r.va_list.is_none() {
                        f64::from_bits(self.arg_int(r)?)
                    } else {
                        self.arg_float(r, 8)?
                    };
                    let prec = spec
                        .split('.')
                        .nth(1)
                        .and_then(|p| p.trim_end_matches(['l', 'L']).parse::<usize>().ok());
                    out.push_str(&match conv {
                        'f' => format!("{:.*}", prec.unwrap_or(6), v),
                        'e' | 'E' => format!("{:.*e}", prec.unwrap_or(6), v),
                        _ => format!("{v}"),
                    });
                }
            }
        }
        Ok(out)
    }

    /// The lifter's builtin statements: `rep stos`, `rep movs`.
    /// A `movs` or `stos` after `std`, element by element downwards
    /// (`__back_rep_movs1`, `__back_one_stos4`): rdi, rsi, rcx as it
    /// leaves them.
    fn backwards_string(&mut self, name: &str) -> Result<(), String> {
        let rest = name.trim_start_matches("__back_");
        let (rep, op) = rest.split_once('_').ok_or("a string instruction")?;
        let (what, size) = op.split_at(4);
        let size: u64 = size.parse().unwrap_or(1);
        let w = if self.bits == 32 { 4 } else { 8 };
        let m = |v: u64| mask(v, w);
        let mut rdi = m(as_u(self.reg(x86_rdi()), 8));
        let mut rsi = m(as_u(self.reg(x86_rsi()), 8));
        let mut n = if rep == "rep" {
            m(as_u(self.reg(x86_rcx()), 8))
        } else {
            1
        };
        let ax = as_u(self.reg(x86_rax()), 8);
        while n > 0 {
            if what == "movs" {
                let b = self.read(rsi, size as usize)?;
                self.write(rdi, &b)?;
                rsi = m(rsi.wrapping_sub(size));
            } else {
                self.write(rdi, &ax.to_le_bytes()[..size as usize])?;
            }
            rdi = m(rdi.wrapping_sub(size));
            n -= 1;
        }
        self.set_reg(x86_rdi(), V::I(rdi));
        if what == "movs" {
            self.set_reg(x86_rsi(), V::I(rsi));
        }
        if rep == "rep" {
            self.set_reg(x86_rcx(), V::I(0));
        }
        Ok(())
    }

    fn builtin_stmt(&mut self, name: &str) -> Result<(), String> {
        let (op, size) = name.split_at(name.len().saturating_sub(1));
        let size: u64 = size.parse().unwrap_or(0);
        let rdi = as_u(self.reg(x86_rdi()), 8);
        let rsi = as_u(self.reg(x86_rsi()), 8);
        let n = as_u(self.reg(x86_rcx()), 8);
        let n = if self.bits == 32 { mask(n, 4) } else { n };
        let (rdi, rsi) = if self.bits == 32 {
            (mask(rdi, 4), mask(rsi, 4))
        } else {
            (rdi, rsi)
        };
        match op {
            "__stos" if size > 0 => {
                let v = as_u(self.reg(x86_rax()), 8);
                let one = &v.to_le_bytes()[..size as usize];
                let mut b = Vec::with_capacity((n * size) as usize);
                for _ in 0..n {
                    b.extend_from_slice(one);
                }
                self.write(rdi, &b)
            }
            // (Where the destination starts inside the source, the copy
            // reads what it has just written, as the processor's does one
            // element at a time: an LZ decompressor's match repeating a
            // run, aPLib's `rep movsb` from `edi - offset`.)
            "__movs" if size > 0 && rdi > rsi && rdi < rsi.wrapping_add(n * size) => {
                for i in 0..n {
                    let b = self.read(rsi + i * size, size as usize)?;
                    self.write(rdi + i * size, &b)?;
                }
                Ok(())
            }
            "__movs" if size > 0 => {
                let b = self.read(rsi, (n * size) as usize)?;
                self.write(rdi, &b)
            }
            _ => Err(format!("runs {name}, which isn't one this runs")),
        }
    }

    fn eval_flags(&mut self, e: &Expr) -> Result<FlagRec, String> {
        match e {
            Expr::Loc(Loc::Flags) => match &self.flags {
                Some(f) => Ok(f.clone()),
                // (Flags set from the ones before, with one changed: `clc`,
                // `stc`, `rcl`; those not known read as clear, as
                // protectors' code puts them after an instruction whose
                // flags aren't kept.)
                None if self.flags_kept_in || self.unset_flags_clear => Ok(FlagRec {
                    op: FlagOp::Fixed,
                    a: V::I(0),
                    b: V::I(0),
                    w: 8,
                }),
                None => Err("reads flags nothing has set".to_string()),
            },
            Expr::Flags(op, a, b, w) => {
                let before = self.flags_kept_in;
                self.flags_kept_in = *op == FlagOp::Fixed;
                let r = (|| -> Result<FlagRec, String> {
                    Ok(FlagRec {
                        op: *op,
                        a: self.eval(a)?,
                        b: self.eval(b)?,
                        w: *w,
                    })
                })();
                self.flags_kept_in = before;
                r
            }
            // (`adc`: one way with the carry in, the other without.)
            Expr::Select(c, x, y) => {
                if as_u(self.eval(c)?, 8) & 1 != 0 {
                    self.eval_flags(x)
                } else {
                    self.eval_flags(y)
                }
            }
            _ => Err(format!("sets the flags from {e:?}, which this doesn't run")),
        }
    }

    /// (carry, zero, sign, overflow, parity)
    /// The auxiliary carry (out of bit 3) of flags: of additions and
    /// subtractions, as kept (`Fixed`'s bit 32); 0 for the rest.
    fn flag_af(f: &FlagRec) -> bool {
        let w = f.w.clamp(1, 8);
        let (a, b, r) = match f.op {
            FlagOp::Sub => {
                let (a, b) = (mask(as_u(f.a, w), w), mask(as_u(f.b, w), w));
                (a, b, a.wrapping_sub(b))
            }
            FlagOp::SubR => {
                let (r, b) = (mask(as_u(f.a, w), w), mask(as_u(f.b, w), w));
                (r.wrapping_add(b), b, r)
            }
            FlagOp::SubCR => {
                let (r, b) = (mask(as_u(f.a, w), w), mask(as_u(f.b, w), w));
                (r.wrapping_add(b).wrapping_add(1), b, r)
            }
            FlagOp::AddR => {
                let (r, b) = (mask(as_u(f.a, w), w), mask(as_u(f.b, w), w));
                (r.wrapping_sub(b), b, r)
            }
            FlagOp::AddCR => {
                let (r, b) = (mask(as_u(f.a, w), w), mask(as_u(f.b, w), w));
                (r.wrapping_sub(b).wrapping_sub(1), b, r)
            }
            FlagOp::Fixed => return as_u(f.a, 8) & 32 != 0,
            _ => return false,
        };
        (a ^ b ^ r) & 0x10 != 0
    }

    fn flag_bits(f: &FlagRec) -> (bool, bool, bool, bool, bool) {
        let w = f.w.clamp(1, 8);
        let bits = w as u32 * 8;
        let msb = |x: u64| (x >> (bits - 1)) & 1 == 1;
        let parity = |x: u64| (x as u8).count_ones().is_multiple_of(2);
        let res = |r: u64, cf: bool, of: bool| {
            let r = mask(r, w);
            (cf, r == 0, msb(r), of, parity(r))
        };
        match f.op {
            FlagOp::Sub | FlagOp::SubR => {
                let (a, b) = if f.op == FlagOp::Sub {
                    (mask(as_u(f.a, w), w), mask(as_u(f.b, w), w))
                } else {
                    let r = mask(as_u(f.a, w), w);
                    let b = mask(as_u(f.b, w), w);
                    (mask(r.wrapping_add(b), w), b)
                };
                let r = mask(a.wrapping_sub(b), w);
                let of = msb(a) != msb(b) && msb(r) != msb(a);
                res(r, a < b, of)
            }
            FlagOp::AddR => {
                let r = mask(as_u(f.a, w), w);
                let b = mask(as_u(f.b, w), w);
                let a = mask(r.wrapping_sub(b), w);
                let of = msb(a) == msb(b) && msb(r) != msb(a);
                res(r, r < b, of)
            }
            FlagOp::AddCR => {
                let r = mask(as_u(f.a, w), w);
                let b = mask(as_u(f.b, w), w);
                let a = mask(r.wrapping_sub(b).wrapping_sub(1), w);
                let of = msb(a) == msb(b) && msb(r) != msb(a);
                res(r, r <= b, of)
            }
            FlagOp::SubCR => {
                let r = mask(as_u(f.a, w), w);
                let b = mask(as_u(f.b, w), w);
                let a = mask(r.wrapping_add(b).wrapping_add(1), w);
                let of = msb(a) != msb(b) && msb(r) != msb(a);
                res(r, a <= b, of)
            }
            FlagOp::Logic => res(as_u(f.a, w) & as_u(f.b, w), false, false),
            FlagOp::LogicR | FlagOp::ResultOnly => res(as_u(f.a, w), false, false),
            FlagOp::LogicC => res(as_u(f.a, w), as_u(f.b, w) & 1 != 0, false),
            FlagOp::FCmp => {
                let (a, b) = (as_f(f.a, w), as_f(f.b, w));
                if a.is_nan() || b.is_nan() {
                    (true, true, false, false, true)
                } else {
                    (a < b, a == b, false, false, false)
                }
            }
            FlagOp::Bit => {
                let a = as_u(f.a, w);
                let b = as_u(f.b, w) % bits as u64;
                ((a >> b) & 1 == 1, false, false, false, false)
            }
            // (Zero, sign and parity, which the processor leaves undefined,
            // of the low half of the product, as Unicorn and QEMU give them.)
            FlagOp::Mul => {
                let (a, b) = (sext(as_u(f.a, w), w) as i128, sext(as_u(f.b, w), w) as i128);
                let p = a * b;
                let lim = 1i128 << (bits - 1);
                let o = p >= lim || p < -lim;
                let r = mask(p as u64, w);
                (o, r == 0, msb(r), o, parity(r))
            }
            FlagOp::UMul => {
                let (a, b) = (mask(as_u(f.a, w), w) as u128, mask(as_u(f.b, w), w) as u128);
                let o = a * b >= 1u128 << bits;
                let r = mask((a * b) as u64, w);
                (o, r == 0, msb(r), o, parity(r))
            }
            // (1 CF, 2 ZF, 4 SF, 8 OF, 16 PF, 32 AF.)
            FlagOp::Fixed => {
                let x = as_u(f.a, 8);
                (x & 1 != 0, x & 2 != 0, x & 4 != 0, x & 8 != 0, x & 16 != 0)
            }
        }
    }

    fn cond(f: &FlagRec, cc: Cc) -> bool {
        // (A float compare's ordered `<` and `<=` and their negations,
        // 32-bit ARM's: change 611.)
        if f.op == FlagOp::FCmp && matches!(cc, Cc::L | Cc::Le | Cc::Ge | Cc::G) {
            let (a, b) = (as_f(f.a, f.w), as_f(f.b, f.w));
            return match cc {
                Cc::L => a < b,
                Cc::Le => a <= b,
                // (Greater or equal, or unordered: not less.)
                Cc::Ge => a.partial_cmp(&b) != Some(std::cmp::Ordering::Less),
                _ => !matches!(a.partial_cmp(&b), Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)),
            };
        }
        let (cf, zf, sf, of, pf) = Self::flag_bits(f);
        match cc {
            Cc::O => of,
            Cc::No => !of,
            Cc::B => cf,
            Cc::Ae => !cf,
            Cc::E => zf,
            Cc::Ne => !zf,
            Cc::Be => cf || zf,
            Cc::A => !cf && !zf,
            Cc::S => sf,
            Cc::Ns => !sf,
            Cc::P => pf,
            Cc::Np => !pf,
            Cc::L => sf != of,
            Cc::Ge => sf == of,
            Cc::Le => zf || sf != of,
            Cc::G => !zf && sf == of,
        }
    }

    fn eval(&mut self, e: &Expr) -> Result<V, String> {
        Ok(match e {
            Expr::Const(v, _) => V::I(*v),
            Expr::FConst(f, _) => V::F(*f),
            Expr::Global(a) => V::I(*a),
            Expr::Loc(l) => match l {
                Loc::Reg(r) | Loc::Web(r, _) => self.reg(*r),
                Loc::Temp(t) => self.temps.get(t).copied().unwrap_or(V::I(0)),
                Loc::Flags => return Err("reads the flags as a value".into()),
                Loc::Stack(o, _) if *o >= super::passes::STRUCT_LOCALS => self
                    .temps
                    .get(&(0xf000_0000 | (*o as u32 & 0x0fff_ffff)))
                    .copied()
                    .unwrap_or(V::I(0)),
                Loc::Stack(..) => return Err("reads a stack slot the lifter named".into()),
            },
            Expr::Load(a, w, fl) => {
                let a = as_u(self.eval(a)?, 8);
                let a = if self.bits == 32 { mask(a, 4) } else { a };
                match (*w, *fl) {
                    (10, _) => V::F(f80(&self.read(a, 10)?)),
                    (w, true) if w == 4 || w == 8 => V::F(as_f(V::I(self.read_uint(a, w)?), w)),
                    (w, _) if w <= 8 => V::I(self.read_uint(a, w)?),
                    (16, _) => {
                        let b = self.read(a, 16)?;
                        V::X(u128::from_le_bytes(b.try_into().unwrap_or([0; 16])))
                    }
                    (w, _) => return Err(format!("loads {w} bytes at once")),
                }
            }
            Expr::Bin(op, a, b, w) => {
                let (x, y) = (self.eval(a)?, self.eval(b)?);
                let w = *w;
                match op {
                    BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv => {
                        let (x, y) = (as_f(x, w), as_f(y, w));
                        let r = match op {
                            BinOp::FAdd => x + y,
                            BinOp::FSub => x - y,
                            BinOp::FMul => x * y,
                            _ => x / y,
                        };
                        V::F(if w == 4 { r as f32 as f64 } else { r })
                    }
                    _ => {
                        let (x, y) = (mask(as_u(x, w), w), mask(as_u(y, w), w));
                        let bits = w as u32 * 8;
                        let cnt = (y & if w == 8 { 63 } else { 31 }) as u32;
                        V::I(mask(
                            match op {
                                BinOp::Add => x.wrapping_add(y),
                                BinOp::Sub => x.wrapping_sub(y),
                                BinOp::Mul => x.wrapping_mul(y),
                                BinOp::And => x & y,
                                BinOp::Or => x | y,
                                BinOp::Xor => x ^ y,
                                BinOp::Shl => {
                                    if cnt >= bits {
                                        0
                                    } else {
                                        x << cnt
                                    }
                                }
                                BinOp::Shr => {
                                    if cnt >= bits {
                                        0
                                    } else {
                                        x >> cnt
                                    }
                                }
                                BinOp::Sar => (sext(x, w) >> cnt.min(63)) as u64,
                                BinOp::Rol | BinOp::Ror => {
                                    let c = cnt % bits;
                                    if c == 0 {
                                        x
                                    } else if *op == BinOp::Rol {
                                        (x << c) | (x >> (bits - c))
                                    } else {
                                        (x >> c) | (x << (bits - c))
                                    }
                                }
                                BinOp::UDiv | BinOp::URem | BinOp::SDiv | BinOp::SRem => {
                                    if y == 0 {
                                        return Err("divides by zero".into());
                                    }
                                    match op {
                                        BinOp::UDiv => x / y,
                                        BinOp::URem => x % y,
                                        BinOp::SDiv => sext(x, w).wrapping_div(sext(y, w)) as u64,
                                        _ => sext(x, w).wrapping_rem(sext(y, w)) as u64,
                                    }
                                }
                                _ => unreachable!(),
                            },
                            w,
                        ))
                    }
                }
            }
            Expr::Neg(a, w) => match self.eval(a)? {
                V::F(f) => V::F(-f),
                v => V::I(mask(as_u(v, *w).wrapping_neg(), *w)),
            },
            Expr::Not(a, w) => V::I(mask(!as_u(self.eval(a)?, *w), *w)),
            Expr::LNot(a) => V::I((as_u(self.eval(a)?, 8) == 0) as u64),
            Expr::LAnd(a, b) => {
                V::I((as_u(self.eval(a)?, 8) != 0 && as_u(self.eval(b)?, 8) != 0) as u64)
            }
            Expr::LOr(a, b) => {
                V::I((as_u(self.eval(a)?, 8) != 0 || as_u(self.eval(b)?, 8) != 0) as u64)
            }
            Expr::Cmp(op, a, b, w) => {
                let (x, y) = (self.eval(a)?, self.eval(b)?);
                let fl = matches!(x, V::F(_)) || matches!(y, V::F(_));
                let w = *w;
                let r = match op {
                    CmpOp::FLt | CmpOp::FLe | CmpOp::FGt | CmpOp::FGe => {
                        let (x, y) = (as_f(x, w), as_f(y, w));
                        match op {
                            CmpOp::FLt => x < y,
                            CmpOp::FLe => x <= y,
                            CmpOp::FGt => x > y,
                            _ => x >= y,
                        }
                    }
                    CmpOp::Eq | CmpOp::Ne if fl => {
                        let eq = as_f(x, w) == as_f(y, w);
                        if *op == CmpOp::Eq { eq } else { !eq }
                    }
                    _ => {
                        let (ux, uy) = (mask(as_u(x, w), w), mask(as_u(y, w), w));
                        let (sx, sy) = (sext(ux, w), sext(uy, w));
                        match op {
                            CmpOp::Eq => ux == uy,
                            CmpOp::Ne => ux != uy,
                            CmpOp::Lt => sx < sy,
                            CmpOp::Le => sx <= sy,
                            CmpOp::Gt => sx > sy,
                            CmpOp::Ge => sx >= sy,
                            CmpOp::Ult => ux < uy,
                            CmpOp::Ule => ux <= uy,
                            CmpOp::Ugt => ux > uy,
                            _ => ux >= uy,
                        }
                    }
                };
                V::I(r as u64)
            }
            Expr::Trunc(a, w) => V::I(mask(as_u(self.eval(a)?, *w), *w)),
            Expr::Zext(a, from, _) => V::I(mask(as_u(self.eval(a)?, *from), *from)),
            Expr::Sext(a, from, to) => V::I(mask(
                sext(mask(as_u(self.eval(a)?, *from), *from), *from) as u64,
                *to,
            )),
            Expr::IntToFloat(a, 8, to) if matches!(&**a, Expr::Call(c, _) if matches!(&**c, Callee::Named(n) if n == "__u64")) => {
                let x = as_u(self.eval(a)?, 8);
                V::F(if *to == 4 { f64::from(x as f32) } else { x as f64 })
            }
            Expr::IntToFloat(a, from, to) => {
                let x = sext(mask(as_u(self.eval(a)?, *from), *from), *from) as f64;
                V::F(if *to == 4 { x as f32 as f64 } else { x })
            }
            Expr::FloatToInt(a, from, to) => {
                let f = as_f(self.eval(a)?, *from).trunc();
                let lim = 2f64.powi(*to as i32 * 8 - 1);
                V::I(if f.is_nan() || f >= lim || f < -lim {
                    1u64 << (*to as u32 * 8 - 1)
                } else {
                    mask(f as i64 as u64, *to)
                })
            }
            Expr::FloatToFloat(a, from, to) => {
                let f = as_f(self.eval(a)?, *from);
                V::F(if *to == 4 { f as f32 as f64 } else { f })
            }
            Expr::Bits(a, w, fl) => {
                let v = self.eval(a)?;
                // (A whole vector register, AArch64's `str q0`: all 16
                // bytes, not a double.)
                if *w == 16 {
                    V::X(match v {
                        V::X(x) => x,
                        V::F(f) => f.to_bits() as u128,
                        V::I(i) => i as u128,
                    })
                } else if *fl {
                    V::F(as_f(v, *w))
                } else {
                    V::I(mask(as_u(v, *w), *w))
                }
            }
            Expr::Select(c, a, b) => {
                if as_u(self.eval(c)?, 8) != 0 {
                    self.eval(a)?
                } else {
                    self.eval(b)?
                }
            }
            Expr::Cond(cc, f) => {
                let rec = self.eval_flags(f)?;
                V::I(Self::cond(&rec, *cc) as u64)
            }
            Expr::Flags(..) => return Err("reads flags as a value".into()),
            Expr::Call(c, args) => {
                let name = match &**c {
                    Callee::Named(n) => n.clone(),
                    _ => return Err("calls a function inside an expression".into()),
                };
                let vals: Vec<V> = args
                    .iter()
                    .map(|a| self.eval(a))
                    .collect::<Result<_, _>>()?;
                let f = |k: usize| vals.get(k).map_or(f64::NAN, |v| as_f(*v, 8));
                // AArch64's vector instructions, lifted as their intrinsics.
                if self.arm
                    && let Some(r) = self.neon(&name, &vals)
                {
                    return r;
                }
                // x86's SSE instructions, as theirs (`_mm_add_epi8`).
                if !self.arm
                    && name.starts_with("_mm")
                    && !crate::switches::on("KIRE_EMU_SSE_OFF")
                {
                    if name.starts_with("_mm256_") {
                        return Err(format!("runs the AVX instruction `{name}`, which this doesn't run yet"));
                    }
                    // (A float given for a vector, `movd xmm0, edx` read as
                    // `__bits_float(edx)`: its bits at the width it was
                    // moved with, a `float`'s 4 or a `double`'s 8.)
                    // (The bits under it as they are: a float's NaN would
                    // lose them, -5000's `0xffffec78` among them.)
                    let mut v: Vec<u128> = Vec::with_capacity(vals.len());
                    for (x, e) in vals.iter().zip(args.iter()) {
                        v.push(match (x, e) {
                            (V::F(_), Expr::Bits(inner, w, true)) => {
                                let raw = self.eval(inner)?;
                                let m = if *w >= 16 { u128::MAX } else { (1u128 << (8 * *w as u32)) - 1 };
                                vec128(raw) & m
                            }
                            (V::F(f), e) if e.width() == 4 => (*f as f32).to_bits() as u128,
                            _ => vec128(*x),
                        });
                    }
                    let n: Vec<u64> = vals.iter().map(|x| as_u(*x, 8)).collect();
                    match super::sse_emu::eval(&name, &v, &n) {
                        Some(Ok(super::sse_emu::Out::X(r))) => return Ok(V::X(r)),
                        Some(Ok(super::sse_emu::Out::I(r))) => return Ok(V::I(r)),
                        Some(Err(e)) => return Err(e),
                        None => {}
                    }
                }
                match name.as_str() {
                    "sqrt" => V::F(f(0).sqrt()),
                    // (`sqrtss`, AArch64's `fsqrt s0, s0`: a float's square
                    // root, rounded as a float.)
                    "sqrtf" if vals.len() == 1 => V::F((as_f(vals[0], 4) as f32).sqrt() as f64),
                    "fabs" => V::F(f(0).abs()),
                    "fabsf" if vals.len() == 1 => V::F((as_f(vals[0], 4) as f32).abs() as f64),
                    "copysign" if vals.len() == 2 => V::F(f(0).copysign(f(1))),
                    "copysignf" if vals.len() == 2 => {
                        V::F((as_f(vals[0], 4) as f32).copysign(as_f(vals[1], 4) as f32) as f64)
                    }
                    "__fsgnjx_s" if vals.len() == 2 => {
                        let a = (as_f(vals[0], 4) as f32).to_bits();
                        let b = (as_f(vals[1], 4) as f32).to_bits();
                        V::F(f32::from_bits(a ^ (b & 0x8000_0000)) as f64)
                    }
                    "__fsgnjx_d" if vals.len() == 2 => {
                        let a = f(0).to_bits();
                        let b = f(1).to_bits();
                        V::F(f64::from_bits(a ^ (b & 0x8000_0000_0000_0000)))
                    }
                    "__fclass_s" if vals.len() == 1 => {
                        let u = (as_f(vals[0], 4) as f32).to_bits();
                        let (s, e, m) = (u >> 31, (u >> 23) & 0xff, u & 0x7f_ffff);
                        let c: u64 = if e == 0xff {
                            if m != 0 { if (m & 0x40_0000) != 0 { 512 } else { 256 } } else if s != 0 { 1 } else { 128 }
                        } else if e == 0 {
                            if m != 0 { if s != 0 { 4 } else { 32 } } else if s != 0 { 8 } else { 16 }
                        } else if s != 0 { 2 } else { 64 };
                        V::I(c)
                    }
                    "__fclass_d" if vals.len() == 1 => {
                        let u = f(0).to_bits();
                        let (s, e, m) = (u >> 63, (u >> 52) & 0x7ff, u & 0xf_ffff_ffff_ffff);
                        let c: u64 = if e == 0x7ff {
                            if m != 0 { if (m & 0x8_0000_0000_0000) != 0 { 512 } else { 256 } } else if s != 0 { 1 } else { 128 }
                        } else if e == 0 {
                            if m != 0 { if s != 0 { 4 } else { 32 } } else if s != 0 { 8 } else { 16 }
                        } else if s != 0 { 2 } else { 64 };
                        V::I(c)
                    }
                    // (The preamble's roundings, change 489: by the mode
                    // given, or the control register's, kept as round to
                    // nearest here.)
                    "__rnd_mode" | "__rnd_modef" | "__rnd_away" | "__rnd_awayf" | "__rnd_x87" | "__rnd_sse"
                    | "__rnd_ssef" | "__rnd_fpcr" | "__rnd_fpcrf" => {
                        let single = name.ends_with('f') && name != "__rnd_fpcr" || name == "__rnd_fpcrf";
                        let x = if single { as_f(vals[0], 4) as f32 as f64 } else { f(0) };
                        let m = if name.starts_with("__rnd_mode") { as_u(vals[1], 4) & 3 } else { 0 };
                        let r = if name.starts_with("__rnd_away") {
                            x.round()
                        } else {
                            match m {
                                1 => x.floor(),
                                2 => x.ceil(),
                                3 => x.trunc(),
                                _ => x.round_ties_even(),
                            }
                        };
                        V::F(if single { r as f32 as f64 } else { r })
                    }
                    // (AArch64's `fmaxnm`, `fminnm` and RISC-V `fmax`, `fmin`: a number before a NaN.)
                    "__builtin_fmax" | "__builtin_fmaxf" | "__builtin_fmin" | "__builtin_fminf"
                    | "fmax" | "fmaxf" | "fmin" | "fminf"
                        if vals.len() == 2 =>
                    {
                        let of = |v: V| if name.ends_with('f') { as_f(v, 4) as f32 as f64 } else { as_f(v, 8) };
                        let (x, y) = (of(vals[0]), of(vals[1]));
                        V::F(if name.contains("fmax") { x.max(y) } else { x.min(y) })
                    }
                    // (The preamble's fused multiply-add, change 490.)
                    "__fused_madd" if vals.len() == 3 => V::F(f(0).mul_add(f(1), f(2))),
                    "__u64" if vals.len() == 1 => V::I(as_u(vals[0], 8)),
                    "__f2u32" if vals.len() == 1 => V::I(u64::from(as_f(vals[0], args[0].width()) as u32)),
                    "__f2u64" if vals.len() == 1 => V::I(as_f(vals[0], args[0].width()) as u64),
                    "__rsqrtss" if vals.len() == 1 => V::F((1.0 / as_f(vals[0], 4).sqrt()) as f32 as f64),
                    "__rcpss" if vals.len() == 1 => V::F((1.0 / as_f(vals[0], 4)) as f32 as f64),
                    "__fused_maddf" if vals.len() == 3 => V::F(
                        (as_f(vals[0], 4) as f32).mul_add(as_f(vals[1], 4) as f32, as_f(vals[2], 4) as f32) as f64,
                    ),
                    "__isunordered" | "__builtin_isunordered" => V::I((f(0).is_nan() || f(1).is_nan()) as u64),
                    // (SSE4.2's `crc32`, the preamble's, change 494.)
                    "__crc32c" | "__crc32" if vals.len() == 3 => {
                        let poly = if name == "__crc32" { 0xedb8_8320u32 } else { 0x82f6_3b78 };
                        let (mut r, v, n) = (as_u(vals[0], 4) as u32, as_u(vals[1], 8), as_u(vals[2], 4).min(8));
                        for i in 0..8 * n {
                            r ^= (v >> i & 1) as u32;
                            r = (r >> 1) ^ (poly & 0u32.wrapping_sub(r & 1));
                        }
                        V::I(r as u64)
                    }
                    // MIPS: the thread pointer (`rdhwr $29`), its FPU's
                    // control registers (none kept: round to nearest, no
                    // exceptions), and unaligned words (`lwl`, `lwr`,
                    // `swl`, `swr`: the bytes from the address to the word's
                    // end or start, as the byte order puts them).
                    "__builtin_thread_pointer" | "__rdhwr29" if self.mips.is_some() => V::I(self.fs_base),
                    // (AArch64's TPIDR_EL0 the same block; item 7.)
                    "__builtin_thread_pointer" if self.arm => V::I(self.fs_base),
                    n if self.mips.is_some() && n.starts_with("__cfc1_") => {
                        let idx = n.strip_prefix("__cfc1_").and_then(|s| s.parse::<usize>().ok()).unwrap_or(31) & 31;
                        V::I(self.mips_fcsr[idx] as u64)
                    }
                    n if self.mips.is_some() && n.starts_with("__ctc1_") => {
                        let idx = n.strip_prefix("__ctc1_").and_then(|s| s.parse::<usize>().ok()).unwrap_or(31) & 31;
                        if let Some(v) = vals.first() {
                            self.mips_fcsr[idx] = as_u(*v, 4) as u32;
                        }
                        V::I(0)
                    }
                    "__lwl" | "__lwr" | "__swl" | "__swr" if self.mips.is_some() && vals.len() == 2 => {
                        return self.mips_unaligned(&name, as_u(vals[0], 4), as_u(vals[1], 4));
                    }
                    // (`pcmpeqd xmm0, xmm0`: all ones.)
                    "__vec_ones" => V::X(u128::MAX),
                    "__builtin_bswap32" => V::I((as_u(vals[0], 4) as u32).swap_bytes() as u64),
                    // ARM's and MIPS's reversals and counts (as the C
                    // prelude defines them).
                    "__rev16" | "__wsbh" => {
                        let x = as_u(vals[0], 4) as u32;
                        V::I(u64::from((x >> 8 & 0x00ff_00ff) | (x & 0x00ff_00ff) << 8))
                    }
                    "__rev16_64" => {
                        let x = as_u(vals[0], 8);
                        V::I((x >> 8 & 0x00ff_00ff_00ff_00ff) | (x & 0x00ff_00ff_00ff_00ff) << 8)
                    }
                    "__rev32_64" => {
                        let x = as_u(vals[0], 8);
                        V::I(u64::from(((x >> 32) as u32).swap_bytes()) << 32 | u64::from((x as u32).swap_bytes()))
                    }
                    "__revsh" => {
                        let x = as_u(vals[0], 4) as u16;
                        V::I(i64::from(x.swap_bytes() as i16) as u64 & 0xffff_ffff)
                    }
                    "__rbit" => V::I(u64::from((as_u(vals[0], 4) as u32).reverse_bits())),
                    "__rbit64" => V::I(as_u(vals[0], 8).reverse_bits()),
                    "__clz" => V::I(u64::from((as_u(vals[0], 4) as u32).leading_zeros())),
                    "__clz64" => V::I(u64::from(as_u(vals[0], 8).leading_zeros())),
                    "__ctz" => V::I(u64::from((as_u(vals[0], 4) as u32).trailing_zeros())),
                    "__ctz64" => V::I(u64::from(as_u(vals[0], 8).trailing_zeros())),
                    "__clo" => V::I(u64::from((as_u(vals[0], 4) as u32).leading_ones())),
                    "__orc_b" => {
                        let x = as_u(vals[0], 8);
                        let mut r = 0u64;
                        for i in (0..64).step_by(8) {
                            if (x >> i) & 0xff != 0 {
                                r |= 0xffu64 << i;
                            }
                        }
                        V::I(r)
                    }
                    n if self.riscv.is_some() && n.starts_with("__csrr_") => {
                        let csr = u32::from_str_radix(
                            n.strip_prefix("__csrr_").unwrap_or("0").trim_start_matches("0x"),
                            16,
                        )
                        .unwrap_or(0);
                        let v = match csr {
                            0x001 => (self.riscv_fcsr & 0x1f) as u64,
                            0x002 => ((self.riscv_fcsr >> 5) & 0x7) as u64,
                            0x003 => (self.riscv_fcsr & 0xff) as u64,
                            0xc00..=0xc02 => self.total_steps,
                            _ => 0,
                        };
                        V::I(v)
                    }
                    n if self.riscv.is_some() && n.starts_with("__csrw_") => {
                        let csr = u32::from_str_radix(
                            n.strip_prefix("__csrw_").unwrap_or("0").trim_start_matches("0x"),
                            16,
                        )
                        .unwrap_or(0);
                        let v = vals.first().map_or(0, |x| as_u(*x, 4) as u32);
                        match csr {
                            0x001 => self.riscv_fcsr = (self.riscv_fcsr & !0x1f) | (v & 0x1f),
                            0x002 => self.riscv_fcsr = (self.riscv_fcsr & !0xe0) | ((v & 7) << 5),
                            0x003 => self.riscv_fcsr = v & 0xff,
                            _ => {}
                        }
                        V::I(0)
                    }
                    // Bit scans and counts (`bsf`, `bsr`, `tzcnt`, `lzcnt`,
                    // `popcnt`): of the value as wide as its name says.
                    "__builtin_ctz" => V::I(u64::from((as_u(vals[0], 4) as u32).trailing_zeros())),
                    "__builtin_ctzll" => V::I(u64::from(as_u(vals[0], 8).trailing_zeros())),
                    "__builtin_clz" => V::I(u64::from((as_u(vals[0], 4) as u32).leading_zeros())),
                    "__builtin_clzll" => V::I(u64::from(as_u(vals[0], 8).leading_zeros())),
                    "__builtin_popcount" => V::I(u64::from((as_u(vals[0], 4) as u32).count_ones())),
                    "__builtin_popcountll" => V::I(u64::from(as_u(vals[0], 8).count_ones())),
                    "__bsr" => V::I(63u64.saturating_sub(u64::from(as_u(vals[0], 8).leading_zeros()))),
                    // (`pushfd`: interrupts on and the arithmetic flags;
                    // `popfd` sets those only, so a test of `cpuid` by
                    // flipping bit 21 finds none.)
                    // The carry as it is (0 with no flags set): what `inc`
                    // and `dec` keep.
                    "__cf" => V::I(self.flags.as_ref().map(Self::flag_bits).is_some_and(|b| b.0) as u64),
                    "__readeflags" => {
                        let f = self.flags.clone();
                        let (cf, zf, sf, of, pf) = f.as_ref().map(Self::flag_bits).unwrap_or_default();
                        let af = f.as_ref().is_some_and(Self::flag_af);
                        V::I(
                            0x202
                                | self.eflags_sys
                                | cf as u64
                                | (pf as u64) << 2
                                | (af as u64) << 4
                                | (zf as u64) << 6
                                | (sf as u64) << 7
                                | (of as u64) << 11,
                        )
                    }
                    // (A counter that goes up a little each time it is
                    // read: timing checks see no debugger's delay.)
                    // A shift or rotation as the processor does it, its
                    // flags set (see the lifter's `exact_carry`).
                    "__x86_shift" if vals.len() == 4 => {
                        let (op, a, c, w) = (as_u(vals[0], 8), as_u(vals[1], 8), as_u(vals[2], 8), as_u(vals[3], 8) as u8);
                        let bits = 8 * w as u64;
                        let c = c & if w == 8 { 63 } else { 31 };
                        let a = mask(a, w);
                        let msb = |x: u64| (x >> (bits - 1)) & 1;
                        if c == 0 {
                            return Ok(V::I(a));
                        }
                        let (r, cf, of) = match op {
                            // (The overflow as Unicorn and QEMU give it for
                            // any count: the top bit of the value shifted by
                            // one less, against the result's.)
                            0 => {
                                let r = if c >= bits { 0 } else { mask(a << c, w) };
                                let t = if c > bits { 0 } else { mask(a << (c - 1), w) };
                                let cf = if c > bits { 0 } else { (a >> (bits - c)) & 1 };
                                (r, cf, msb(r) ^ msb(t))
                            }
                            1 => {
                                let r = if c >= bits { 0 } else { a >> c };
                                let t = if c > bits { 0 } else { a >> (c - 1) };
                                let cf = if c > bits { 0 } else { (a >> (c - 1)) & 1 };
                                (r, cf, msb(r) ^ msb(t))
                            }
                            2 => {
                                let s = sext(a, w);
                                let k = c.min(bits - 1);
                                let r = mask((s >> k) as u64, w);
                                let cf = ((s >> (c.min(bits) - 1)) as u64) & 1;
                                (r, cf, 0)
                            }
                            3 => {
                                let k = c % bits;
                                let r = if k == 0 { a } else { mask(a << k | a >> (bits - k), w) };
                                (r, r & 1, msb(r) ^ (r & 1))
                            }
                            _ => {
                                let k = c % bits;
                                let r = if k == 0 { a } else { mask(a >> k | a << (bits - k), w) };
                                (r, msb(r), msb(r) ^ ((r >> (bits - 2)) & 1))
                            }
                        };
                        let fixed = if op >= 3 {
                            // (Rotations change the carry and overflow only.)
                            let (_, zf, sf, _, pf) = self.flags.as_ref().map(Self::flag_bits).unwrap_or_default();
                            let af = self.flags.as_ref().is_some_and(Self::flag_af);
                            cf | (zf as u64) << 1 | (sf as u64) << 2 | of << 3 | (pf as u64) << 4 | (af as u64) << 5
                        } else {
                            let pf = (r as u8).count_ones().is_multiple_of(2);
                            cf | ((r == 0) as u64) << 1 | msb(r) << 2 | of << 3 | (pf as u64) << 4
                        };
                        self.flags = Some(FlagRec { op: FlagOp::Fixed, a: V::I(fixed), b: V::I(0), w: 8 });
                        V::I(r)
                    }
                    // A double shift as the processor does it (a count past
                    // 16 of a 16-bit one shifting A:B:A, as Intel's do).
                    "__x86_dshift" if vals.len() == 5 => {
                        let right = as_u(vals[0], 8) == 1;
                        let (a, b, c, w) = (as_u(vals[1], 8), as_u(vals[2], 8), as_u(vals[3], 8), as_u(vals[4], 8) as u8);
                        let bits = 8 * w as u32;
                        let c = (c & if w == 8 { 63 } else { 31 }) as u32;
                        let (a, b) = (mask(a, w), mask(b, w));
                        if c == 0 {
                            return Ok(V::I(a));
                        }
                        // The result for a count (and the carry: the last
                        // bit shifted out).
                        let shift = |c: u32| -> (u64, u64) {
                            if c == 0 {
                                return (a, 0);
                            }
                            if w == 2 {
                                let v: u128 = if right {
                                    a as u128 | (b as u128) << 16 | (a as u128) << 32
                                } else {
                                    (a as u128) << 32 | (b as u128) << 16 | a as u128
                                };
                                if right {
                                    (((v >> c) & 0xffff) as u64, ((v >> (c - 1)) & 1) as u64)
                                } else {
                                    (((v << c) >> 32 & 0xffff) as u64, ((v << (c - 1)) >> 47 & 1) as u64)
                                }
                            } else if right {
                                let v = (b as u128) << bits | a as u128;
                                (mask((v >> c) as u64, w), ((v >> (c - 1)) & 1) as u64)
                            } else {
                                let v = (a as u128) << bits | b as u128;
                                (mask((v >> (bits - c.min(bits))) as u64, w), ((v >> (2 * bits - c)) & 1) as u64)
                            }
                        };
                        let (r, cf) = shift(c);
                        let (t, _) = shift(c - 1);
                        let msb = |x: u64| (x >> (bits - 1)) & 1;
                        let of = msb(r) ^ msb(t);
                        let pf = (r as u8).count_ones().is_multiple_of(2);
                        let fixed = cf | ((r == 0) as u64) << 1 | msb(r) << 2 | of << 3 | (pf as u64) << 4;
                        self.flags = Some(FlagRec { op: FlagOp::Fixed, a: V::I(fixed), b: V::I(0), w: 8 });
                        V::I(r)
                    }
                    // (`lahf`'s ah, and the auxiliary carry, from the flags.)
                    "__lahf" | "__flag_af" => {
                        let f = self.flags.clone();
                        let (cf, zf, sf, _, pf) = f.as_ref().map(Self::flag_bits).unwrap_or_default();
                        let af = f.as_ref().is_some_and(Self::flag_af);
                        if name == "__flag_af" {
                            V::I(af as u64)
                        } else {
                            V::I(
                                (sf as u64) << 7 | (zf as u64) << 6 | (af as u64) << 4 | (pf as u64) << 2 | 2 | cf as u64,
                            )
                        }
                    }
                    "__rdtsc" => {
                        self.tsc += 1000;
                        V::I(self.tsc)
                    }
                    // (The SSE control register: its default, every
                    // exception masked, rounding to nearest; a write to it
                    // not kept. Change 470.)
                    "__getmxcsr" => V::I(0x1f80),
                    // (x87's control word as a process starts, every
                    // exception masked, 53-bit precision on Windows; its
                    // status word and AArch64's FPCR and FPSR clear.)
                    "__x87_getcw" => V::I(0x27f),
                    "__x87_getsw" | "__getfpcr" | "__getfpsr" => V::I(0),
                    "__cpuid_ab" | "__cpuid_cd" if vals.len() == 2 => {
                        let [a, b, c, d] = cpuid(as_u(vals[0], 4), as_u(vals[1], 4));
                        V::I(if name == "__cpuid_ab" { a | b << 32 } else { c | d << 32 })
                    }
                    // (`xgetbv`: XCR0 with x87, SSE and AVX state on, as the
                    // emulator's `cpuid` says OSXSAVE; change 499.)
                    "__xgetbv" if vals.len() == 1 => V::I(if as_u(vals[0], 4) == 0 { 7 } else { 0 }),
                    // (`repe cmpsb`'s comparison: its sign, as the flags
                    // compare it.)
                    "memcmp" if vals.len() == 3 => {
                        let (a, b) = (as_u(vals[0], 8), as_u(vals[1], 8));
                        let n = as_u(vals[2], 8).min(1 << 24) as usize;
                        let (a, b) = if self.bits == 32 {
                            (mask(a, 4), mask(b, 4))
                        } else {
                            (a, b)
                        };
                        let (x, y) = (self.read(a, n)?, self.read(b, n)?);
                        V::F(match x.cmp(&y) {
                            std::cmp::Ordering::Less => -1.0,
                            std::cmp::Ordering::Equal => 0.0,
                            std::cmp::Ordering::Greater => 1.0,
                        })
                    }
                    "__repne_scas1" | "__repe_scas1" | "__repne_scas2" | "__repe_scas2"
                    | "__repne_scas4" | "__repe_scas4" | "__repne_scas8" | "__repe_scas8"
                        if vals.len() == 3 =>
                    {
                        let ne = name.starts_with("__repne_");
                        let size: u64 = name
                            .chars()
                            .last()
                            .and_then(|c| c.to_digit(10))
                            .unwrap_or(1) as u64;
                        let a = as_u(vals[0], 8);
                        let a = if self.bits == 32 { mask(a, 4) } else { a };
                        let v = mask(as_u(vals[1], size as u8), size as u8);
                        let n = as_u(vals[2], 8);
                        let n = if self.bits == 32 { mask(n, 4) } else { n };
                        let mut k = 0u64;
                        while k < n {
                            let elem = self.read_uint(a.wrapping_add(k * size), size as u8)?;
                            k += 1;
                            if (elem == v) == ne {
                                break;
                            }
                        }
                        V::I(k)
                    }
                    // (`repe cmps`: how many compared, the first that
                    // differ the last.)
                    "__repe_cmps1" | "__repe_cmps2" | "__repe_cmps4" | "__repe_cmps8" if vals.len() == 3 => {
                        let size: u64 = name[11..].parse().unwrap_or(1);
                        let width = |v: u64| if self.bits == 32 { mask(v, 4) } else { v };
                        let (s, d, n) = (width(as_u(vals[0], 8)), width(as_u(vals[1], 8)), width(as_u(vals[2], 8)));
                        let mut k = 0u64;
                        while k < n {
                            let a = self.read(s.wrapping_add(k * size), size as usize)?;
                            let b = self.read(d.wrapping_add(k * size), size as usize)?;
                            k += 1;
                            if a != b {
                                break;
                            }
                        }
                        V::I(k)
                    }
                    "__builtin_bswap64" => V::I(as_u(vals[0], 8).swap_bytes()),
                    // (`mul`'s and `imul`'s high half: edx of edx:eax.)
                    // (32-bit x86: eax is all of its register, its width
                    // read as 8; no operand there is wider than 4.)
                    "__clmul" | "__clmulr" | "__clmulh" if vals.len() == 2 => {
                        let (a, b) = (as_u(vals[0], 8) as u128, as_u(vals[1], 8));
                        let whole = (0..64).filter(|i| b >> i & 1 != 0).fold(0u128, |r, i| r ^ a << i);
                        let from = match name.as_str() {
                            "__clmul" => 0,
                            "__clmulr" => 63,
                            _ => 64,
                        };
                        V::I((whole >> from) as u64)
                    }
                    "__umulh" | "__mulh" | "__mulhsu" if vals.len() == 2 => {
                        let w = args[0].width().clamp(1, 8);
                        let w = if self.bits == 32 { w.min(4) } else { w };
                        let (a, b) = (as_u(vals[0], w), as_u(vals[1], w));
                        let bits = w as u32 * 8;
                        V::I(if name == "__umulh" {
                            mask(((a as u128 * b as u128) >> bits) as u64, w)
                        } else if name == "__mulhsu" {
                            mask(((sext(a, w) as i128 * b as i128) >> bits) as u64, w)
                        } else {
                            mask(
                                ((sext(a, w) as i128 * sext(b, w) as i128) >> bits) as u64,
                                w,
                            )
                        })
                    }
                    "__udiv128_q" | "__udiv128_r" if vals.len() == 3 => {
                        let n = (as_u(vals[0], 8) as u128) << 64 | (as_u(vals[1], 8) as u128);
                        let d = as_u(vals[2], 8) as u128;
                        if d == 0 {
                            return Err("divides by zero".into());
                        }
                        V::I(if name.ends_with("_q") {
                            (n / d) as u64
                        } else {
                            (n % d) as u64
                        })
                    }
                    "__idiv128_q" | "__idiv128_r" if vals.len() == 3 => {
                        let n =
                            ((as_u(vals[0], 8) as u128) << 64 | (as_u(vals[1], 8) as u128)) as i128;
                        let d = (as_u(vals[2], 8) as i64) as i128;
                        if d == 0 {
                            return Err("divides by zero".into());
                        }
                        V::I(if name.ends_with("_q") {
                            n.wrapping_div(d) as u64
                        } else {
                            n.wrapping_rem(d) as u64
                        })
                    }
                    // The thread's block: fs:0x28 (gs:0x14) the stack
                    // protector's canary.
                    n if n.starts_with("__readfs") || n.starts_with("__readgs") => {
                        let w = match &n[8..] {
                            "byte" => 1,
                            "word" => 2,
                            "dword" => 4,
                            _ => 8,
                        };
                        let base = if n.starts_with("__readfs") {
                            self.fs_base
                        } else {
                            self.gs_base
                        };
                        let off = as_u(vals.first().copied().unwrap_or(V::I(0)), 8);
                        V::I(self.read_uint(base.wrapping_add(off), w)?)
                    }
                    // (Windows on ARM64: the thread's block is in x18.)
                    n if n.starts_with("__readx18") => {
                        let w = match &n[9..] {
                            "byte" => 1,
                            "word" => 2,
                            "dword" => 4,
                            _ => 8,
                        };
                        let off = as_u(vals.first().copied().unwrap_or(V::I(0)), 8);
                        V::I(self.read_uint(as_u(self.reg(18), 8).wrapping_add(off), w)?)
                    }
                    _ => return Err(format!("needs {name}, which this doesn't run")),
                }
            }
            Expr::Param(..) | Expr::StackAddr(_) => {
                return Err("reads a parameter the lifter named".into());
            }
            Expr::Unknown(s) => return Err(format!("needs a value the lifter couldn't give: {s}")),
            Expr::Literal(_) => return Err("reads a string literal the lifter made".into()),
        })
    }
}

fn freebsd_syscall_name(n: u64) -> &'static str {
    match n {
        1 => "exit",
        3 => "read",
        4 => "write",
        5 => "open",
        6 => "close",
        17 => "brk",
        20 => "getpid",
        24 => "getuid",
        25 => "geteuid",
        26 => "ptrace",
        33 => "access",
        39 => "getppid",
        43 => "getegid",
        47 => "getgid",
        53 => "sigaltstack",
        54 => "ioctl",
        58 => "readlink",
        60 => "umask",
        73 => "munmap",
        74 => "mprotect",
        75 => "madvise",
        92 => "fcntl",
        116 => "gettimeofday",
        121 => "writev",
        165 => "sysarch",
        194 => "getrlimit",
        195 => "setrlimit",
        202 => "__sysctl",
        232 => "clock_gettime",
        234 => "clock_getres",
        250 => "minherit",
        253 => "issetugid",
        327..=331 => "sched_noop",
        332 => "sched_get_priority_max",
        333 => "sched_get_priority_min",
        340 => "rt_sigprocmask",
        416 => "rt_sigaction",
        421 => "getcontext",
        432 => "thr_self",
        433 => "thr_kill",
        442 => "thr_suspend",
        443 => "thr_wake",
        454 => "_umtx_op",
        464 => "thr_set_name",
        466 => "rtprio_thread",
        475 => "pread64",
        477 => "mmap",
        478 => "lseek",
        487 => "cpuset_getaffinity",
        488 => "cpuset_setaffinity",
        499 => "openat",
        500 => "readlinkat",
        517 => "cap_getmode",
        544 => "procctl",
        551 => "fstat",
        552 => "newfstatat",
        563 => "getrandom",
        570 => "__sysctlbyname",
        573 => "sigfastblock",
        _ => "",
    }
}

fn openbsd_syscall_name(n: u64) -> &'static str {
    match n {
        1 => "exit",
        3 => "read",
        4 => "write",
        5 => "open",
        6 => "close",
        7 => "getentropy",
        20 => "getpid",
        24 => "getuid",
        25 => "geteuid",
        26 => "ptrace",
        33 => "access",
        39 => "getppid",
        42 => "newfstatat",
        43 => "getegid",
        46 => "rt_sigaction",
        47 => "getgid",
        48 => "rt_sigprocmask",
        49 => "mmap",
        53 => "fstat",
        54 => "ioctl",
        58 => "readlink",
        67 => "gettimeofday",
        73 => "munmap",
        74 => "mprotect",
        75 => "madvise",
        87 => "clock_gettime",
        108 => "pledge",
        114 => "unveil",
        121 => "writev",
        165 => "sysarch",
        166 => "lseek",
        169 => "pread64",
        173 => "pread_pad",
        194 => "getrlimit",
        195 => "setrlimit",
        197 => "mmap_pad",
        199 => "lseek_pad",
        202 => "__sysctl",
        250 => "minherit",
        253 => "issetugid",
        299 => "gettid",
        321 => "openat",
        322 => "readlinkat",
        329 => "__set_tcb",
        330 => "__get_tcb",
        _ => "",
    }
}

fn netbsd_syscall_name(n: u64) -> &'static str {
    match n {
        1 => "exit",
        3 => "read",
        4 => "write",
        5 => "open",
        6 => "close",
        17 => "brk",
        20 => "getpid",
        24 => "getuid",
        25 => "geteuid",
        26 => "ptrace",
        33 => "access",
        39 => "getppid",
        43 => "getegid",
        47 => "getgid",
        53 => "sigaltstack",
        54 => "ioctl",
        58 => "readlink",
        60 => "umask",
        73 => "munmap",
        74 => "mprotect",
        75 => "madvise",
        91 => "getrandom",
        121 => "writev",
        165 => "sysarch",
        173 => "pread_pad",
        194 => "getrlimit",
        195 => "setrlimit",
        197 => "mmap_pad",
        199 => "lseek_pad",
        202 => "__sysctl",
        273 => "minherit",
        293 => "rt_sigprocmask",
        305 => "issetugid",
        311 => "gettid",
        316 => "_lwp_getprivate",
        317 => "_lwp_setprivate",
        340 => "rt_sigaction",
        418 => "gettimeofday",
        427 => "clock_gettime",
        440 => "fstat",
        466 => "newfstatat",
        468 => "openat",
        469 => "readlinkat",
        _ => "",
    }
}

impl Machine<'_> {
    fn next_rng_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        if x == 0 {
            x = 0x9e37_79b9_7f4a_7c15;
        }
        self.rng_state = x;
        x
    }

    fn fill_random(&mut self, buf: u64, len: usize) -> Result<(), String> {
        if buf == 0 || len == 0 {
            return Ok(());
        }
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let v = self.next_rng_u64().to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&v[..take]);
        }
        self.write(buf, &out)
    }

    fn ensure_errno_addr(&mut self) -> Result<u64, String> {
        if self.errno_addr == 0 {
            self.errno_addr = self.alloc(8)?;
            self.write_uint(self.errno_addr, 0, 4)?;
        }
        Ok(self.errno_addr)
    }

    fn set_errno(&mut self, err: u32) {
        if let Ok(a) = self.ensure_errno_addr() {
            let _ = self.write_uint(a, err as u64, 4);
        }
    }

    fn write_utsname(&mut self, b: u64) -> Result<(), String> {
        if b == 0 {
            return Ok(());
        }
        if self.elf_os.is_bsd() {
            // FreeBSD / OpenBSD / NetBSD `struct utsname`: 5 fields x 256 bytes.
            let (sysname, release) = match self.elf_os {
                ElfOs::FreeBsd => ("FreeBSD", "14.0-RELEASE"),
                ElfOs::OpenBsd => ("OpenBSD", "7.6"),
                ElfOs::NetBsd => ("NetBSD", "10.0"),
                ElfOs::Linux => ("Linux", "6.0.0"),
            };
            let machine = if self.arm {
                "arm64"
            } else if self.arm32 {
                "arm"
            } else if self.mips.is_some() {
                "mips"
            } else if self.riscv.is_some() {
                if self.bits == 64 { "riscv64" } else { "riscv32" }
            } else if self.bits == 64 {
                "amd64"
            } else {
                "i386"
            };
            let mut u = vec![0u8; 256 * 5];
            for (k, f) in [sysname, "kire", release, "#1", machine].iter().enumerate() {
                u[k * 256..k * 256 + f.len()].copy_from_slice(f.as_bytes());
            }
            self.write(b, &u)
        } else {
            let machine = if self.arm {
                "aarch64"
            } else if self.arm32 {
                "armv7l"
            } else if self.mips.is_some() {
                "mips"
            } else if self.riscv.is_some() {
                if self.bits == 64 { "riscv64" } else { "riscv32" }
            } else if self.bits == 64 {
                "x86_64"
            } else {
                "i686"
            };
            let mut u = vec![0u8; 65 * 6];
            for (k, f) in ["Linux", "kire", "6.0.0", "#1", machine].iter().enumerate() {
                u[k * 65..k * 65 + f.len()].copy_from_slice(f.as_bytes());
            }
            self.write(b, &u)
        }
    }

    fn write_sysctl_bytes(&mut self, oldp: u64, oldlenp: u64, data: &[u8]) -> Result<u64, String> {
        let w = self.ptr();
        if oldp == 0 {
            if oldlenp != 0 {
                self.write_uint(oldlenp, data.len() as u64, w)?;
            }
            return Ok(0);
        }
        let avail = if oldlenp != 0 {
            (self.read_uint(oldlenp, w)? as usize).min(1 << 20)
        } else {
            data.len()
        };
        let n = avail.min(data.len());
        self.write(oldp, &data[..n])?;
        if oldlenp != 0 {
            self.write_uint(oldlenp, n as u64, w)?;
        }
        Ok(0)
    }

    fn bsd_sysctl_random(&mut self, oldp: u64, oldlenp: u64) -> Result<u64, String> {
        let w = self.ptr();
        let want = if oldlenp != 0 {
            (self.read_uint(oldlenp, w)? as usize).min(1 << 20)
        } else {
            32
        };
        if oldp != 0 && want > 0 {
            self.fill_random(oldp, want)?;
        }
        if oldlenp != 0 {
            self.write_uint(oldlenp, want as u64, w)?;
        }
        Ok(0)
    }

    fn bsd_sysctl_mib(&mut self, mib: &[i32], oldp: u64, oldlenp: u64) -> Result<u64, String> {
        let (ostype, osrel) = match self.elf_os {
            ElfOs::FreeBsd => ("FreeBSD\0", "14.0-RELEASE\0"),
            ElfOs::OpenBsd => ("OpenBSD\0", "7.6\0"),
            ElfOs::NetBsd => ("NetBSD\0", "10.0\0"),
            ElfOs::Linux => ("Linux\0", "6.0.0\0"),
        };
        let machine: &[u8] = if self.arm {
            b"arm64\0"
        } else if self.arm32 {
            b"arm\0"
        } else if self.mips.is_some() {
            b"mips\0"
        } else if self.riscv.is_some() {
            if self.bits == 64 { b"riscv64\0" } else { b"riscv32\0" }
        } else if self.bits == 64 {
            b"amd64\0"
        } else {
            b"i386\0"
        };
        match mib {
            // CTL_KERN (1)
            [1, 1] => self.write_sysctl_bytes(oldp, oldlenp, ostype.as_bytes()),
            [1, 2] => self.write_sysctl_bytes(oldp, oldlenp, osrel.as_bytes()),
            [1, 4] => self.write_sysctl_bytes(oldp, oldlenp, b"#1\0"),
            [1, 8] => self.write_sysctl_bytes(oldp, oldlenp, &524_288u32.to_le_bytes()),
            [1, 10] => self.write_sysctl_bytes(oldp, oldlenp, b"kire\0"),
            [1, 24] => self.write_sysctl_bytes(oldp, oldlenp, &1_402_000u32.to_le_bytes()),
            // FreeBSD KERN_PS_STRINGS (32) & KERN_USRSTACK (33)
            [1, 32] => {
                let ps = self.stack_top.saturating_sub(32);
                if self.bits == 64 {
                    self.write_sysctl_bytes(oldp, oldlenp, &ps.to_le_bytes())
                } else {
                    self.write_sysctl_bytes(oldp, oldlenp, &(ps as u32).to_le_bytes())
                }
            }
            [1, 33] => {
                let top = self.stack_top;
                if self.bits == 64 {
                    self.write_sysctl_bytes(oldp, oldlenp, &top.to_le_bytes())
                } else {
                    self.write_sysctl_bytes(oldp, oldlenp, &(top as u32).to_le_bytes())
                }
            }
            // FreeBSD KERN_ARND (37) / OpenBSD & NetBSD KERN_ARND (81)
            [1, 37] | [1, 81] => self.bsd_sysctl_random(oldp, oldlenp),
            // FreeBSD CTL_KERN, KERN_PROC (14), KERN_PROC_PATHNAME (12), pid
            [1, 14, 12, ..] => self.write_sysctl_bytes(oldp, oldlenp, b"/program\0"),
            // CTL_HW (6)
            [6, 1] => self.write_sysctl_bytes(oldp, oldlenp, machine),
            [6, 3] => self.write_sysctl_bytes(oldp, oldlenp, &1u32.to_le_bytes()),
            [6, 7] => self.write_sysctl_bytes(oldp, oldlenp, &4096u32.to_le_bytes()),
            _ => Ok((-2i64) as u64), // ENOENT
        }
    }

    fn bsd_sysctl_by_name(&mut self, name: &str, oldp: u64, oldlenp: u64) -> Result<u64, String> {
        match name {
            "kern.ostype" => self.bsd_sysctl_mib(&[1, 1], oldp, oldlenp),
            "kern.osrelease" => self.bsd_sysctl_mib(&[1, 2], oldp, oldlenp),
            "kern.osreldate" => self.write_sysctl_bytes(oldp, oldlenp, &1402000u32.to_le_bytes()),
            "kern.version" => self.bsd_sysctl_mib(&[1, 4], oldp, oldlenp),
            "kern.hostname" => self.bsd_sysctl_mib(&[1, 10], oldp, oldlenp),
            "kern.ps_strings" => self.bsd_sysctl_mib(&[1, 32], oldp, oldlenp),
            "kern.usrstack" => self.bsd_sysctl_mib(&[1, 33], oldp, oldlenp),
            "kern.arnd" => self.bsd_sysctl_random(oldp, oldlenp),
            "kern.proc.pathname" => self.write_sysctl_bytes(oldp, oldlenp, b"/program\0"),
            "kern.smp.cpus" => self.bsd_sysctl_mib(&[6, 3], oldp, oldlenp),
            "hw.machine" => self.bsd_sysctl_mib(&[6, 1], oldp, oldlenp),
            "hw.ncpu" | "hw.ncpuonline" => self.bsd_sysctl_mib(&[6, 3], oldp, oldlenp),
            "hw.pagesize" => self.bsd_sysctl_mib(&[6, 7], oldp, oldlenp),
            "hw.pagesizes" => {
                if self.bits == 64 {
                    let mut b = [0u8; 16];
                    b[..8].copy_from_slice(&4096u64.to_le_bytes());
                    self.write_sysctl_bytes(oldp, oldlenp, &b)
                } else {
                    let mut b = [0u8; 8];
                    b[..4].copy_from_slice(&4096u32.to_le_bytes());
                    self.write_sysctl_bytes(oldp, oldlenp, &b)
                }
            }
            "hw.physmem" | "hw.usermem" => {
                if self.bits == 64 {
                    self.write_sysctl_bytes(oldp, oldlenp, &(256u64 << 20).to_le_bytes())
                } else {
                    self.write_sysctl_bytes(oldp, oldlenp, &(256u32 << 20).to_le_bytes())
                }
            }
            "security.bsd.map_at_zero" | "vm.overcommit" => {
                self.write_sysctl_bytes(oldp, oldlenp, &0u32.to_le_bytes())
            }
            _ => Ok((-2i64) as u64), // ENOENT
        }
    }

    /// A Linux or BSD (FreeBSD, OpenBSD, NetBSD) system call: `write` and
    /// `writev` to standard output or error (the output), `read` from standard
    /// input (`stdin`), `exit` and `exit_group`, `brk` and `mmap`, TLS setup,
    /// `sysctl`, `getentropy`/`getrandom`, and harmless answers for start-up
    /// queries; any other stops, named.
    fn syscall(&mut self, pc: u64) -> Result<(), String> {
        self.syscall_as(pc, None, 0)
    }

    fn syscall_with_imm(&mut self, pc: u64, svc_imm: u64) -> Result<(), String> {
        self.syscall_as(pc, None, svc_imm)
    }

    /// A system call, or (`forced`) the C library's function of the same
    /// name and arguments run as it (x86-64: `open`, `read`, `lseek`,
    /// `close` take theirs in the same registers but the fourth).
    fn syscall_as(
        &mut self,
        pc: u64,
        forced: Option<&'static str>,
        svc_imm: u64,
    ) -> Result<(), String> {
        let is_elf = self
            .obj
            .file
            .as_ref()
            .is_some_and(|f| matches!(f, object::File::Elf32(_) | object::File::Elf64(_)));
        if !is_elf {
            if forced.is_none() && self.bits == 64 && !self.win_syscalls.is_empty() {
                let ssn = as_u(self.reg(x86_rax()), 4) as u32;
                if let Some(target) = self.win_syscalls.get(&ssn).cloned() {
                    let r10 = self.reg(10);
                    self.set_reg(x86_rcx(), r10);
                    *self.calls.entry(target.clone()).or_default() += 1;
                    if self.trace_calls {
                        eprintln!("call {target} (syscall 0x{ssn:x}) after {} instructions", self.step_no);
                    }
                    if self.win_api(&target, true)? {
                        return Ok(());
                    }
                }
                return Err(format!(
                    "makes Windows system call 0x{ssn:x} at 0x{pc:x}, which has no stand-in here"
                ));
            }
            return Err(format!(
                "makes a system call at 0x{pc:x}, of a system whose calls this doesn't run"
            ));
        }
        let x64 = self.bits == 64;
        let mips = self.mips.is_some();
        let riscv = self.riscv.is_some();
        let bsd = self.elf_os.is_bsd();
        let i386_bsd_stack =
            bsd && forced.is_none() && !x64 && !self.arm && !self.arm32 && !mips && !riscv;

        let mut a7 = [0u64; 7];
        let mut n: u64;
        if i386_bsd_stack {
            // 32-bit i386 FreeBSD/OpenBSD/NetBSD pass syscall arguments on the
            // stack starting at `[esp + 4]`, with the syscall number in `eax`.
            n = mask(as_u(self.reg(x86_rax()), 8), 4);
            let sp = self.sp();
            let mut base_off = 4u64;
            if n == 0 {
                // SYS_syscall(num, a0, a1, ...)
                n = self.read_uint(sp + 4, 4).unwrap_or(0);
                base_off = 8;
            } else if n == 198 {
                // SYS___syscall(quad_t num, a0, a1, ...)
                n = self.read_uint(sp + 4, 4).unwrap_or(0);
                base_off = 12;
            }
            for (k, a) in a7.iter_mut().enumerate() {
                *a = self.read_uint(sp + base_off + 4 * k as u64, 4).unwrap_or(0);
            }
        } else {
            let regs: [u8; 6] = if self.arm || self.arm32 {
                [0, 1, 2, 3, 4, 5]
            } else if riscv {
                [10, 11, 12, 13, 14, 15]
            } else if mips {
                [4, 5, 6, 7, 0, 0]
            } else if x64 {
                [7, 6, 2, 10, 8, 9]
            } else {
                [3, 1, 2, 6, 7, 5]
            };
            let arm32_stack_hi = self.arm32 && matches!(self.elf_os, ElfOs::OpenBsd | ElfOs::NetBsd);
            for (k, a) in a7.iter_mut().enumerate() {
                let v = if self.arm && k == 6 {
                    as_u(self.reg(6), 8)
                } else if x64 && k == 6 {
                    let sp = self.sp();
                    self.read_uint(sp + 8, 8).unwrap_or(0)
                } else if mips && k >= 4 {
                    let sp = self.sp();
                    self.read_uint(sp + 16 + 4 * (k as u64 - 4), 4).unwrap_or(0)
                } else if arm32_stack_hi && k >= 4 {
                    let sp = self.sp();
                    self.read_uint(sp + 4 * (k as u64 - 4), 4).unwrap_or(0)
                } else if k < 6 {
                    as_u(self.reg(regs[k]), 8)
                } else {
                    0
                };
                *a = if x64 { v } else { mask(v, 4) };
            }
            n = if self.arm {
                if self.elf_os == ElfOs::NetBsd {
                    if svc_imm != 0 {
                        svc_imm
                    } else {
                        let x16 = as_u(self.reg(16), 8);
                        if x16 != 0 { x16 } else { as_u(self.reg(8), 8) }
                    }
                } else {
                    as_u(self.reg(8), 8)
                }
            } else if self.arm32 {
                if self.elf_os == ElfOs::NetBsd && svc_imm != 0 {
                    svc_imm
                } else if matches!(self.elf_os, ElfOs::OpenBsd | ElfOs::NetBsd) {
                    mask(as_u(self.reg(12), 8), 4)
                } else {
                    mask(as_u(self.reg(7), 8), 4)
                }
            } else if riscv {
                as_u(self.reg(17), 8)
            } else if mips {
                mask(as_u(self.reg(2), 8), 4)
            } else {
                as_u(self.reg(x86_rax()), 8)
            };
            if !x64 {
                n = mask(n, 4);
            }
            // BSD indirect syscall (`SYS_syscall` = 0 or `SYS___syscall` = 198):
            // real syscall number is in `a7[0]`, remaining args shift left by 1.
            if bsd && forced.is_none() && (n == 0 || n == 198) {
                n = a7[0];
                for k in 0..6 {
                    a7[k] = a7[k + 1];
                }
                a7[6] = if self.arm {
                    as_u(self.reg(7), 8)
                } else if x64 {
                    let sp = self.sp();
                    self.read_uint(sp + 16, 8).unwrap_or(0)
                } else {
                    0
                };
            }
        }
        let arg = |_: &Self, k: usize| -> u64 { a7[k] };
        // The call by name, from the binary's OS and architecture table.
        let name = if forced.is_some() {
            ""
        } else if self.elf_os == ElfOs::FreeBsd {
            freebsd_syscall_name(n)
        } else if self.elf_os == ElfOs::OpenBsd {
            openbsd_syscall_name(n)
        } else if self.elf_os == ElfOs::NetBsd {
            netbsd_syscall_name(n)
        } else if self.arm || riscv {
            // (AArch64 and RISC-V: Linux's asm-generic syscall table.)
            match n {
                63 => "read",
                64 => "write",
                57 => "close",
                62 => "lseek",
                78 => "readlinkat",
                279 => "memfd_create",
                80 => "fstat",
                222 => "mmap",
                226 => "mprotect",
                215 => "munmap",
                214 => "brk",
                134 => "rt_sigaction",
                135 => "rt_sigprocmask",
                29 => "ioctl",
                66 => "writev",
                172 => "getpid",
                93 => "exit",
                160 => "uname",
                174 => "getuid",
                178 => "gettid",
                96 => "set_tid_address",
                113 => "clock_gettime",
                122 => "sched_setaffinity",
                123 => "sched_getaffinity",
                94 => "exit_group",
                56 => "openat",
                79 => "newfstatat",
                _ => "",
            }
        } else if mips {
            // (o32's numbers: 4000 and the old Unix ones, mostly.)
            match n {
                4001 => "exit",
                4003 => "read",
                4004 => "write",
                4005 => "open",
                4006 => "close",
                4013 => "time",
                4019 => "lseek",
                4020 => "getpid",
                4024 => "getuid",
                4045 => "brk",
                4054 => "ioctl",
                4085 => "readlink",
                4090 => "mmap",
                4091 => "munmap",
                4122 => "uname",
                4125 => "mprotect",
                4146 => "writev",
                4194 => "rt_sigaction",
                4195 => "rt_sigprocmask",
                4210 => "mmap2",
                4215 => "fstat",
                4222 => "gettid",
                4246 => "exit_group",
                4252 => "set_tid_address",
                4263 => "clock_gettime",
                4283 => "set_thread_area",
                4288 => "openat",
                4293 => "newfstatat",
                _ => "",
            }
        } else if self.arm32 {
            // (32-bit ARM's EABI numbers: mostly i386's, not all.)
            match n {
                1 => "exit",
                3 => "read",
                4 => "write",
                5 => "open",
                6 => "close",
                19 => "lseek",
                20 => "getpid",
                45 => "brk",
                54 => "ioctl",
                85 => "readlink",
                91 => "munmap",
                122 => "uname",
                125 => "mprotect",
                146 => "writev",
                174 => "rt_sigaction",
                175 => "rt_sigprocmask",
                192 => "mmap2",
                197 => "fstat",
                199 => "getuid",
                224 => "gettid",
                248 => "exit_group",
                256 => "set_tid_address",
                263 => "clock_gettime",
                322 => "openat",
                327 => "newfstatat",
                0xf0005 => "set_tls",
                _ => "",
            }
        } else if x64 {
            match n {
                0 => "read",
                1 => "write",
                2 => "open",
                3 => "close",
                8 => "lseek",
                89 => "readlink",
                319 => "memfd_create",
                5 => "fstat",
                9 => "mmap",
                10 => "mprotect",
                11 => "munmap",
                12 => "brk",
                13 => "rt_sigaction",
                14 => "rt_sigprocmask",
                16 => "ioctl",
                17 => "pread64",
                20 => "writev",
                21 => "access",
                39 => "getpid",
                60 => "exit",
                63 => "uname",
                96 => "gettimeofday",
                101 => "ptrace",
                102 => "getuid",
                157 => "prctl",
                158 => "arch_prctl",
                186 => "gettid",
                201 => "time",
                203 => "sched_setaffinity",
                204 => "sched_getaffinity",
                218 => "set_tid_address",
                228 => "clock_gettime",
                231 => "exit_group",
                257 => "openat",
                262 => "newfstatat",
                267 => "readlinkat",
                273 => "set_robust_list",
                302 => "prlimit64",
                318 => "getrandom",
                334 => "rseq",
                _ => "",
            }
        } else {
            match n {
                1 => "exit",
                3 => "read",
                4 => "write",
                5 => "open",
                6 => "close",
                13 => "time",
                20 => "getpid",
                45 => "brk",
                54 => "ioctl",
                91 => "munmap",
                122 => "uname",
                125 => "mprotect",
                146 => "writev",
                174 => "rt_sigaction",
                175 => "rt_sigprocmask",
                192 => "mmap",
                197 => "fstat",
                199 => "getuid",
                224 => "gettid",
                241 => "sched_setaffinity",
                242 => "sched_getaffinity",
                243 => "set_thread_area",
                252 => "exit_group",
                258 => "set_tid_address",
                265 => "clock_gettime",
                295 => "openat",
                _ => "",
            }
        };
        let name = forced.unwrap_or(name);
        let neg = |e: i64| (-e) as u64;
        let r: u64 = match name {
            "write" => {
                let (fd, buf, len) = (arg(self, 0), arg(self, 1), arg(self, 2));
                if fd == 1 || fd == 2 {
                    let b = self.read(buf, len.min(1 << 24) as usize)?;
                    self.output.push_str(&String::from_utf8_lossy(&b));
                    len
                } else {
                    neg(9)
                }
            }
            "writev" => {
                let (fd, iov, cnt) = (arg(self, 0), arg(self, 1), arg(self, 2));
                if fd == 1 || fd == 2 {
                    let w = self.ptr();
                    let mut total = 0;
                    for k in 0..cnt.min(1024) {
                        let base = self.read_uint(iov + k * 2 * w as u64, w)?;
                        let len = self.read_uint(iov + k * 2 * w as u64 + w as u64, w)?;
                        let b = self.read(base, len.min(1 << 24) as usize)?;
                        self.output.push_str(&String::from_utf8_lossy(&b));
                        total += len;
                    }
                    total
                } else {
                    neg(9)
                }
            }
            "read" => {
                let (fd, buf, len) = (arg(self, 0), arg(self, 1), arg(self, 2));
                if let Some(&(k, pos)) = self.open_files.get(&fd) {
                    let f = &self.vfiles[k].data;
                    let s = (pos as usize).min(f.len());
                    let e = (s + len as usize).min(f.len());
                    let b = f[s..e].to_vec();
                    self.write(buf, &b)?;
                    self.open_files.insert(fd, (k, pos + b.len() as u64));
                    b.len() as u64
                } else if fd == 0 {
                    let rest = &self.stdin[self.stdin_at.min(self.stdin.len())..];
                    let n = rest.len().min(len as usize);
                    let b = rest[..n].to_vec();
                    self.write(buf, &b)?;
                    self.stdin_at += n;
                    n as u64
                } else {
                    neg(9)
                }
            }
            "pread64" | "pread_pad" => {
                // OpenBSD/NetBSD padded `pread(fd, buf, nbyte, pad, offset)` puts offset at arg 4.
                let off_idx = if name == "pread_pad" { 4 } else { 3 };
                let (fd, buf, len, off) = (arg(self, 0), arg(self, 1), arg(self, 2), arg(self, off_idx));
                if let Some(&(k, _)) = self.open_files.get(&fd) {
                    let f = &self.vfiles[k].data;
                    let s = (off as usize).min(f.len());
                    let e = (s + len as usize).min(f.len());
                    let b = f[s..e].to_vec();
                    self.write(buf, &b)?;
                    b.len() as u64
                } else {
                    neg(9)
                }
            }
            "exit" | "exit_group" => {
                self.exited = Some(sext(arg(self, 0), 4));
                return Err(String::new());
            }
            "brk" => {
                let want = arg(self, 0);
                if self.brk == 0 {
                    self.brk = self.alloc(0)?;
                }
                if want > self.brk && want < self.heap_end {
                    self.heap = self.heap.max(want);
                    self.brk = want;
                }
                self.brk
            }
            "mmap" | "mmap2" | "mmap_pad" => {
                // Legacy OpenBSD/NetBSD `mmap` (#197) has a padding word at arg 5 and offset at arg 6.
                let off_idx = if name == "mmap_pad" { 6 } else { 5 };
                let (addr, len, flags, fd, off) = (
                    arg(self, 0),
                    arg(self, 1),
                    arg(self, 3),
                    arg(self, 4),
                    arg(self, off_idx),
                );
                // (mmap2's offset is in pages of 4096 bytes.)
                let off = if name == "mmap2" { off << 12 } else { off };
                let file = self.open_files.get(&fd).copied();
                // Linux MAP_ANONYMOUS = 0x20; FreeBSD/OpenBSD/NetBSD MAP_ANON = 0x1000.
                let anon_bit = if bsd { 0x1000 } else { 0x20 };
                // At an address of its own (MAP_FIXED, 0x10, when
                // unpacking): memory there, zeros or the file's bytes.
                if flags & 0x10 != 0 && self.mapped_code {
                    let lo = addr & !0xfff;
                    let hi = (addr + len + 0xfff) & !0xfff;
                    self.mem.regions.insert(0, (lo, hi, "mapped"));
                    for p in lo / PAGE..hi / PAGE {
                        self.mem.pages.insert(p, Box::new([0u8; PAGE as usize]));
                    }
                    if let Some((k, _)) = file {
                        let data = self.vfiles[k].data.clone();
                        let s = (off as usize).min(data.len());
                        let e = (s + len as usize).min(data.len());
                        self.write(addr, &data[s..e])?;
                    }
                    addr
                } else if flags & anon_bit != 0 || mask(fd, 4) == 0xffff_ffff {
                    let a = (self.heap + 0xfff) & !0xfff;
                    self.heap = a;
                    self.alloc(len)?
                } else if let Some((k, _)) = file {
                    let data = self.vfiles[k].data.clone();
                    let a = (self.heap + 0xfff) & !0xfff;
                    self.heap = a;
                    let a = self.alloc(len)?;
                    let s = (off as usize).min(data.len());
                    let e = (s + len as usize).min(data.len());
                    self.write(a, &data[s..e])?;
                    a
                } else {
                    neg(19)
                }
            }
            "lseek" | "lseek_pad" => {
                // Legacy OpenBSD/NetBSD `lseek` (#199) has a pad word at arg 1: `(fd, pad, off, whence)`.
                let (fd, off, how) = if name == "lseek_pad" {
                    (arg(self, 0), arg(self, 2) as i64, arg(self, 3))
                } else {
                    (arg(self, 0), arg(self, 1) as i64, arg(self, 2))
                };
                match self.open_files.get(&fd).copied() {
                    Some((k, pos)) => {
                        let base = match how {
                            0 => 0,
                            1 => pos as i64,
                            _ => self.vfiles[k].data.len() as i64,
                        };
                        let at = (base + off).max(0) as u64;
                        self.open_files.insert(fd, (k, at));
                        at
                    }
                    None => neg(9),
                }
            }
            "readlink" | "readlinkat" => {
                // (`readlinkat(dirfd, path, ...)`: one more first.)
                let o = (name == "readlinkat") as usize;
                let (path, buf, n) = (arg(self, o), arg(self, o + 1), arg(self, o + 2));
                let p = String::from_utf8_lossy(&self.cstr(path)?).into_owned();
                if p == "/proc/self/exe" {
                    let t = b"/program";
                    let k = t.len().min(n as usize);
                    self.write(buf, &t[..k])?;
                    k as u64
                } else {
                    neg(2)
                }
            }
            "arch_prctl" => {
                // ARCH_SET_FS: the thread's block where the program put it.
                if arg(self, 0) == 0x1002 {
                    self.fs_base = arg(self, 1);
                }
                0
            }
            "sysarch" => {
                // FreeBSD / NetBSD / OpenBSD `sysarch(op, void *args)` for FS/GS base.
                // Note: FreeBSD passes a pointer (`void **addrp`) to the base value.
                let (op, ptr) = (arg(self, 0), arg(self, 1));
                let w = self.ptr();
                match op {
                    128 | 7 => {
                        // AMD64_GET_FSBASE (128) / I386_GET_FSBASE (7)
                        if ptr != 0 {
                            self.write_uint(ptr, self.fs_base, w)?;
                        }
                        0
                    }
                    129 | 8 => {
                        // AMD64_SET_FSBASE (129) / I386_SET_FSBASE (8)
                        if ptr != 0 {
                            self.fs_base = self.read_uint(ptr, w)?;
                        }
                        0
                    }
                    130 | 9 => {
                        // AMD64_GET_GSBASE (130) / I386_GET_GSBASE (9)
                        if ptr != 0 {
                            self.write_uint(ptr, self.gs_base, w)?;
                        }
                        0
                    }
                    131 | 10 => {
                        // AMD64_SET_GSBASE (131) / I386_SET_GSBASE (10)
                        if ptr != 0 {
                            self.gs_base = self.read_uint(ptr, w)?;
                        }
                        0
                    }
                    _ => 0,
                }
            }
            "__set_tcb" | "_lwp_setprivate" => {
                self.fs_base = arg(self, 0);
                0
            }
            "__get_tcb" | "_lwp_getprivate" => self.fs_base,
            "thr_self" => {
                let idp = arg(self, 0);
                if idp != 0 {
                    let w = self.ptr();
                    self.write_uint(idp, 1000, w)?;
                }
                0
            }
            "thr_kill" => {
                if arg(self, 1) == 6 {
                    return Err("calls thr_kill(SIGABRT)".into());
                }
                0
            }
            "cap_getmode" => {
                let modep = arg(self, 0);
                if modep != 0 {
                    self.write_uint(modep, 0, 4)?;
                }
                0
            }
            "_umtx_op" | "thr_set_name" | "thr_suspend" | "thr_wake" | "sigfastblock"
            | "sigaltstack" | "procctl" | "getcontext" | "fcntl" | "sched_noop"
            | "cpuset_setaffinity" => 0,
            "umask" => 0o022,
            "sched_get_priority_max" => 31,
            "sched_get_priority_min" => 0,
            "rtprio_thread" => {
                // FreeBSD `rtprio_thread(func, lwpid, struct rtprio *rtp)`:
                // RTP_LOOKUP (0) -> `{ type = RTP_PRIO_NORMAL (2), prio = 0 }`.
                let (func, rtp) = (arg(self, 0), arg(self, 2));
                if func == 0 && rtp != 0 {
                    self.write_uint(rtp, 2, 2)?;
                    self.write_uint(rtp + 2, 0, 2)?;
                }
                0
            }
            "cpuset_getaffinity" => {
                let size = arg(self, 3).min(1024);
                let mask_ptr = arg(self, 4);
                if size > 0 && mask_ptr != 0 {
                    let mut b = vec![0u8; size as usize];
                    b[0] = 1;
                    self.write(mask_ptr, &b)?;
                }
                0
            }
            "clock_getres" => {
                let ts = arg(self, 1);
                if ts != 0 {
                    let w = self.ptr();
                    self.write_uint(ts, 0, w)?;
                    self.write_uint(ts + w as u64, 1, w)?;
                }
                0
            }
            "__sysctl" => {
                let (mib_ptr, mib_len, oldp, oldlenp) =
                    (arg(self, 0), arg(self, 1).min(16), arg(self, 2), arg(self, 3));
                let mut mib = Vec::with_capacity(mib_len as usize);
                for k in 0..mib_len {
                    mib.push(self.read_uint(mib_ptr + k * 4, 4)? as i32);
                }
                self.bsd_sysctl_mib(&mib, oldp, oldlenp)?
            }
            "__sysctlbyname" => {
                let (name_ptr, name_len, oldp, oldlenp) =
                    (arg(self, 0), arg(self, 1).min(256), arg(self, 2), arg(self, 3));
                let raw = self.read(name_ptr, name_len as usize)?;
                let name_str = String::from_utf8_lossy(&raw)
                    .trim_end_matches('\0')
                    .to_string();
                self.bsd_sysctl_by_name(&name_str, oldp, oldlenp)?
            }
            "getentropy" => {
                let (buf, len) = (arg(self, 0), arg(self, 1));
                if len > 256 {
                    neg(5) // EIO (OpenBSD/FreeBSD/POSIX cap: 256 bytes)
                } else {
                    self.fill_random(buf, len as usize)?;
                    0
                }
            }
            "getrlimit" => {
                let rlp = arg(self, 1);
                if rlp != 0 {
                    // BSD `struct rlimit`: `{ rlim_t rlim_cur (i64), rlim_t rlim_max (i64) }`.
                    self.write_uint(rlp, 8 * 1024 * 1024, 8)?;
                    self.write_uint(rlp + 8, 64 * 1024 * 1024, 8)?;
                }
                0
            }
            "pledge" | "unveil" | "issetugid" | "madvise" | "minherit" | "setrlimit" => 0,
            "munmap" => {
                // A block `mmap` gave (a file's bytes it read through it):
                // gone, its bytes cleared (not taken for a program
                // unpacked there).
                let (a, len) = (arg(self, 0), arg(self, 1));
                if let Some(&size) = self.allocs.get(&a) {
                    let n = len.min(size) as usize;
                    self.write(a, &vec![0u8; n])?;
                    self.allocs.remove(&a);
                }
                0
            }
            // (MIPS: the thread pointer `rdhwr $29` reads.)
            "set_thread_area" if mips => {
                self.fs_base = arg(self, 0);
                0
            }
            "mprotect" | "rt_sigaction" | "rt_sigprocmask" | "close"
            | "set_thread_area" | "prctl" | "set_robust_list" | "prlimit64" => 0,
            "rseq" => neg(38),
            "ptrace" => {
                // PTRACE_TRACEME (0): succeeds when no debugger traces the process.
                if arg(self, 0) == 0 { 0 } else { neg(1) }
            }
            "gettimeofday" => {
                let tv = arg(self, 0);
                if tv != 0 {
                    let w = self.ptr();
                    self.write_uint(tv, 1_794_000_000, w)?;
                    self.write_uint(tv + w as u64, 0, w)?;
                }
                0
            }
            "getrandom" => {
                let (buf, len) = (arg(self, 0), arg(self, 1).min(1 << 20));
                self.fill_random(buf, len as usize)?;
                len
            }
            "access" => {
                let p = String::from_utf8_lossy(&self.cstr(arg(self, 0))?).into_owned();
                if matches!(
                    p.as_str(),
                    "/proc/self/exe"
                        | "/program"
                        | "/proc/self/status"
                        | "/proc/self/stat"
                        | "/proc/self/cmdline"
                        | "/dev/urandom"
                        | "/dev/random"
                ) {
                    0
                } else {
                    neg(2)
                }
            }
            // (32-bit ARM's thread pointer: kept, as fs is for x86-64.)
            "set_tls" => {
                self.fs_base = arg(self, 0);
                0
            }
            "getpid" | "gettid" | "set_tid_address" => 1000,
            "getppid" => 1,
            "getuid" | "geteuid" | "getgid" | "getegid" => 1000,
            "ioctl" => neg(25),
            "open" | "openat" => {
                let path = if name == "openat" {
                    arg(self, 1)
                } else {
                    arg(self, 0)
                };
                let p = String::from_utf8_lossy(&self.cstr(path)?).into_owned();
                // (By its link, or the name the program is given:
                // `readlink`'s, `argv[0]`, `dladdr`'s; plus `/proc/self/status`
                // with `TracerPid: 0` for anti-debug checks.)
                let vdata: Option<Vec<u8>> = match p.as_str() {
                    "/proc/self/exe" | "/program" if self.mapped_code => {
                        Some(self.obj.data.to_vec())
                    }
                    "/proc/self/status" => Some(
                        b"Name:\tprogram\nState:\tR (running)\nTgid:\t1000\nPid:\t1000\nPPid:\t1\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n"
                            .to_vec(),
                    ),
                    "/proc/self/stat" => Some(
                        b"1000 (program) R 1 1000 1000 0 -1 4194304 0 0 0 0 1 0 0 0 20 0 1 0 100 0 0 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n"
                            .to_vec(),
                    ),
                    "/proc/self/cmdline" => Some(b"/program\0".to_vec()),
                    "/dev/urandom" | "/dev/random" => Some(
                        (0..256u16)
                            .map(|i| (i.wrapping_mul(73).wrapping_add(19)) as u8)
                            .collect(),
                    ),
                    "/dev/null" | "dev/null" => Some(Vec::new()),
                    _ => None,
                };
                if let Some(data) = vdata {
                    let idx = match self.vfiles.iter().position(|f| f.name == p) {
                        Some(i) => i,
                        None => {
                            let i = self.vfiles.len();
                            self.vfiles.push(VFile {
                                name: p.clone(),
                                data,
                                written: false,
                            });
                            i
                        }
                    };
                    let fd = 3 + self.open_files.len() as u64;
                    self.open_files.insert(fd, (idx, 0));
                    fd
                } else if self.mapped_code {
                    return Err(format!("opens {p}"));
                } else {
                    neg(2)
                }
            }
            "fstat" => {
                let (fd, st) = (arg(self, 0), arg(self, 1));
                if let Some(&(k, _)) = self.open_files.get(&fd)
                    && st != 0
                    && x64
                {
                    let len = self.vfiles[k].data.len() as u64;
                    match self.elf_os {
                        ElfOs::FreeBsd => {
                            // FreeBSD 12+ 64-bit `struct stat` (224 bytes):
                            // `st_mode` (u16) @ +24, `st_size` (i64) @ +112.
                            self.write(st, &[0u8; 224])?;
                            self.write_uint(st + 24, 0o100644, 2)?;
                            self.write_uint(st + 112, len, 8)?;
                        }
                        ElfOs::OpenBsd => {
                            // OpenBSD 64-bit `struct stat` (128 bytes):
                            // `st_mode` (u32) @ +0, `st_size` (i64) @ +48.
                            self.write(st, &[0u8; 128])?;
                            self.write_uint(st, 0o100644, 4)?;
                            self.write_uint(st + 48, len, 8)?;
                        }
                        ElfOs::NetBsd => {
                            // NetBSD 64-bit `struct stat` (`__fstat50`, 152 bytes):
                            // `st_mode` (u32) @ +8, `st_size` (i64) @ +48.
                            self.write(st, &[0u8; 152])?;
                            self.write_uint(st + 8, 0o100644, 4)?;
                            self.write_uint(st + 48, len, 8)?;
                        }
                        ElfOs::Linux => {
                            self.write(st, &[0u8; 144])?;
                            self.write_uint(st + 24, 0o100644, 4)?;
                            self.write_uint(st + 48, len, 8)?;
                        }
                    }
                    0
                } else {
                    neg(9)
                }
            }
            "newfstatat" => neg(2),
            "time" => 1_794_000_000,
            "clock_gettime" => {
                let ts = arg(self, 1);
                let w = self.ptr();
                self.write_uint(ts, 1_794_000_000, w)?;
                self.write_uint(ts + w as u64, 0, w)?;
                0
            }
            "sched_getaffinity" => {
                let size = arg(self, 1).min(1024);
                let set = arg(self, 2);
                if size > 0 && set != 0 {
                    let mut b = vec![0u8; size as usize];
                    b[0] = 1;
                    self.write(set, &b)?;
                }
                size.min(8)
            }
            "sched_setaffinity" => 0,
            "uname" => {
                self.write_utsname(arg(self, 0))?;
                0
            }
            _ => {
                let os_label = match self.elf_os {
                    ElfOs::FreeBsd => "FreeBSD ",
                    ElfOs::OpenBsd => "OpenBSD ",
                    ElfOs::NetBsd => "NetBSD ",
                    ElfOs::Linux => "",
                };
                return Err(format!(
                    "makes {os_label}system call {n}{} at 0x{pc:x}, which this doesn't run",
                    if name.is_empty() {
                        String::new()
                    } else {
                        format!(" ({name})")
                    }
                ));
            }
        };
        let is_err = (r as i64) < 0 && (r as i64) > -4096;
        let ret_r = self.int_ret_reg();
        // (The C library's: -1 for an error, with `errno` set.)
        if forced.is_some() {
            if is_err {
                self.set_errno(r.wrapping_neg() as u32);
            }
            let out = if is_err { u64::MAX } else { r };
            self.set_reg(ret_r, V::I(if x64 { out } else { mask(out, 4) }));
            return Ok(());
        }
        *self.calls.entry(format!("system call {name}")).or_default() += 1;
        // (MIPS: an error as its number, positive, with a3 set.)
        if mips {
            self.set_reg(2, V::I(mask(if is_err { r.wrapping_neg() } else { r }, 4)));
            self.set_reg(7, V::I(is_err as u64));
            return Ok(());
        }
        // FreeBSD / OpenBSD / NetBSD syscall return ABI (x86-64, i386, AArch64, ARM32):
        // carry flag `CF = 1` with positive `errno` on error; `CF = 0` with result on success.
        if bsd {
            let out = if is_err { r.wrapping_neg() } else { r };
            self.set_reg(ret_r, V::I(if x64 { out } else { mask(out, 4) }));
            self.flags = Some(FlagRec {
                op: FlagOp::Fixed,
                a: V::I(u64::from(is_err)),
                b: V::I(0),
                w: 8,
            });
            return Ok(());
        }
        self.set_reg(ret_r, V::I(if x64 { r } else { mask(r, 4) }));
        Ok(())
    }

    /// Live heap pages (page-aligned, merged, <= 4 MB total) transitively
    /// reachable from pointer words in `slices` (such as a protector's runtime
    /// context allocated by `DT_INIT` / startup and stored in `.data`).
    pub fn referenced_heap(&mut self, slices: &[&[u8]]) -> Result<Vec<(u64, Vec<u8>)>, String> {
        if self.allocs.is_empty() {
            return Ok(Vec::new());
        }
        let p = self.ptr() as usize;
        let find_alloc = |allocs: &BTreeMap<u64, u64>, ptr: u64| -> Option<(u64, u64)> {
            let (&start, &sz) = allocs.range(..=ptr).next_back()?;
            (sz > 0 && ptr < start.saturating_add(sz)).then_some((start, sz))
        };
        let mut kept: BTreeMap<u64, u64> = BTreeMap::new();
        let mut queue: Vec<(u64, u64)> = Vec::new();
        for bytes in slices {
            for w in bytes.chunks_exact(p) {
                let mut buf = [0u8; 8];
                buf[..p].copy_from_slice(w);
                let ptr = u64::from_le_bytes(buf);
                if let Some((st, sz)) = find_alloc(&self.allocs, ptr)
                    && sz <= (4 << 20)
                    && kept.insert(st, sz).is_none()
                {
                    queue.push((st, sz));
                }
            }
        }
        while let Some((st, sz)) = queue.pop() {
            if let Ok(b) = self.read(st, sz as usize) {
                for w in b.chunks_exact(p) {
                    let mut buf = [0u8; 8];
                    buf[..p].copy_from_slice(w);
                    let ptr = u64::from_le_bytes(buf);
                    if let Some((st2, sz2)) = find_alloc(&self.allocs, ptr)
                        && sz2 <= (4 << 20)
                        && kept.insert(st2, sz2).is_none()
                    {
                        queue.push((st2, sz2));
                    }
                }
            }
        }
        if kept.is_empty() {
            return Ok(Vec::new());
        }
        // Merge into page-aligned intervals.
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let mut total = 0u64;
        for (st, sz) in kept {
            let lo = st & !(PAGE - 1);
            let hi = (st + sz).div_ceil(PAGE) * PAGE;
            if let Some(last) = ranges.last_mut()
                && lo <= last.1
            {
                total += hi.saturating_sub(last.1);
                last.1 = last.1.max(hi);
            } else {
                total += hi - lo;
                ranges.push((lo, hi));
            }
            if total > (4 << 20) {
                return Ok(Vec::new());
            }
        }
        let mut out = Vec::with_capacity(ranges.len());
        for (lo, hi) in ranges {
            let bytes = self.read(lo, (hi - lo) as usize)?;
            out.push((lo, bytes));
        }
        Ok(out)
    }

    pub(crate) fn vm_init(&mut self, arg_regs: &[u8], args: &[u64], win64: bool) -> Result<u64, String> {
        self.regs.clear();
        self.temps.clear();
        self.flags = Some(FlagRec {
            op: FlagOp::Fixed,
            a: V::I(0),
            b: V::I(0),
            w: 8,
        });
        self.unset_flags_clear = true;
        self.depth = 0;
        let p = self.ptr() as u64;
        self.set_reg(super::x86::RAX, V::I(mask(VM_RAX_SEED, self.ptr())));
        let sp = (self.default_sp().saturating_sub(0x300)) & !0xf;
        for (i, &v) in args.iter().enumerate() {
            if i < arg_regs.len() {
                self.set_reg(arg_regs[i], V::I(mask(v, self.ptr())));
            } else {
                let slot = if win64 {
                    sp + 32 + ((i - arg_regs.len()) as u64) * p
                } else {
                    sp + ((i - arg_regs.len()) as u64) * p
                };
                self.write_uint(slot, mask(v, self.ptr()), self.ptr())?;
            }
        }
        let fseeds: [f64; 8] = [1.25, 2.5, 3.75, 5.125, 6.25, 7.5, 8.75, 9.125];
        for (i, &fv) in fseeds.iter().enumerate() {
            self.set_reg(super::x86::XMM0 + i as u8, V::F(fv));
        }
        let call_sp = sp - p;
        self.write_uint(call_sp, self.sentinel, self.ptr())?;
        self.set_reg(self.sp_reg(), V::I(call_sp));
        Ok(self.sentinel)
    }

    pub(crate) fn vm_snapshot(&self) -> VmSnapshot {
        VmSnapshot {
            regs: self.regs.clone(),
            flags: self.flags.clone(),
            temps: self.temps.clone(),
            depth: self.depth,
            cw: self.cw,
            eflags_sys: self.eflags_sys,
            heap: self.heap,
            brk: self.brk,
            fs_base: self.fs_base,
            gs_base: self.gs_base,
            thunks: self.thunks.clone(),
            tls: self.tls.clone(),
            regions: self.mem.regions.clone(),
            allocs: self.allocs.clone(),
            pages: self.mem.pages.clone(),
        }
    }

    pub(crate) fn vm_restore(&mut self, s: &VmSnapshot) {
        self.regs = s.regs.clone();
        self.flags = s.flags.clone();
        self.temps = s.temps.clone();
        self.depth = s.depth;
        self.cw = s.cw;
        self.eflags_sys = s.eflags_sys;
        self.heap = s.heap;
        self.brk = s.brk;
        self.fs_base = s.fs_base;
        self.gs_base = s.gs_base;
        self.thunks = s.thunks.clone();
        self.tls = s.tls.clone();
        self.mem.regions = s.regions.clone();
        self.mem.last.set((usize::MAX, 0, 0, ""));
        self.allocs = s.allocs.clone();
        self.mem.pages = s.pages.clone();
    }

    pub(crate) fn vm_sp(&self) -> u64 {
        self.sp()
    }

    pub(crate) fn vm_set_sp(&mut self, sp: u64) {
        self.set_reg(self.sp_reg(), V::I(sp));
    }

    pub(crate) fn vm_reg_u(&self, r: u8) -> u64 {
        as_u(self.reg(r), 8)
    }

    pub(crate) fn vm_set_reg_u(&mut self, r: u8, v: u64) {
        self.set_reg(r, V::I(mask(v, self.ptr())));
    }

    pub(crate) fn vm_read_uint(&mut self, a: u64, w: u8) -> Result<u64, String> {
        self.read_uint(a, w)
    }

    pub(crate) fn vm_region(&self, a: u64) -> Option<&'static str> {
        self.region(a)
    }

    pub(crate) fn vm_is_heap_or_rsoheap(&self, a: u64) -> bool {
        self.region(a) == Some("heap")
            || self
                .obj
                .sections
                .iter()
                .any(|s| s.name == ".rsoheap" && s.contains(a))
    }

    pub(crate) fn vm_thunk_name(&self, a: u64) -> Option<String> {
        self.thunk_name(a)
    }

    pub(crate) fn vm_mem_addr(&self, ins: &Instruction) -> Result<u64, String> {
        self.mem_addr(ins)
    }

    pub(crate) fn vm_syscall(&mut self, pc: u64) -> Result<(), String> {
        self.syscall(pc)
    }

    pub(crate) fn vm_step_thunk(&mut self, pc: u64) -> Result<u64, String> {
        let mut lifter = super::x86::Lifter::new(self.bits, self.conv, self.ctx);
        lifter.exact_carry = true;
        self.step(&mut lifter, pc)
    }

    pub(crate) fn vm_is_stack_canary(&self, val: u64, w: u8) -> bool {
        w == self.ptr() && val == mask(CANARY, w)
    }

    pub fn restore_pre_error_if_any(&mut self) -> bool {
        if let Some(snap) = self.pre_error_snap.take() {
            self.vm_restore(&snap);
            self.restored_pre_error = true;
            true
        } else {
            false
        }
    }

    /// Ensure a protector's runtime singleton (such as VMProtect's `Core::self_`
    /// and `StringManager`) is initialized when analyzing a non-packed binary
    /// whose `.vmp*` `DT_INIT` or `AddressOfEntryPoint` startup has not yet been
    /// captured into `.rsoheap`.
    pub(crate) fn vm_ensure_vmp_init(&mut self, _obj: &crate::model::Obj) {
        let obj = self.obj;
        if obj.sections.iter().any(|s| s.name == ".rsoheap") {
            return;
        }
        let has_vm_sec = obj.sections.iter().any(|s| is_vm_sec_name(&s.name));
        let (pe_base, pe_tls_cbs) = if obj.format_name.starts_with("pe") {
            pe_tls_callbacks(obj)
        } else {
            (0, Vec::new())
        };
        let has_multi_load_elf = obj.is_elf()
            && obj
                .sections
                .iter()
                .filter(|s| s.code && s.name.starts_with("load_"))
                .count()
                >= 2;
        if !has_vm_sec && !has_multi_load_elf && pe_tls_cbs.is_empty() {
            return;
        }
        let ctx_ref = self.ctx;
        let cached = ctx_ref.vmp_init_snap.get_or_init(|| {
            let mut m = Self::with_libraries(obj, ctx_ref, Vec::new()).ok()?;
            let _ = m.link(&Default::default());
            if obj.format_name.starts_with("pe") {
                m.map_headers();
                let _ = m.windows_kernel32();
                let _ = m.windows_blocks();
            } else if obj.is_elf() {
                m.map_segments();
            }
            m.max_steps = 25_000_000;
            m.lenient = true;
            m.unset_flags_clear = true;
            m.capture_pre_error = true;
            let mut ran = false;
            if obj.is_elf() {
                m.mapped_code = true;
                let first_code_vma = obj
                    .sections
                    .iter()
                    .filter(|s| s.code && s.size > 0)
                    .map(|s| s.vma)
                    .min();
                if let Some((tags, _)) = elf_dynamic_tags(obj.data)
                    && let Some(&init_va) = tags.get(&12)
                    && obj.sections.iter().any(|s| {
                        (is_vm_sec_name(&s.name)
                            || (has_multi_load_elf && Some(s.vma) != first_code_vma))
                            && s.contains(init_va)
                    })
                {
                    let name = m.stack_text("/program");
                    let _ = m.run_init(name);
                    ran = true;
                }
            } else if obj.format_name.starts_with("pe")
                && let Some(file) = obj.file.as_ref()
            {
                // Run PE TLS callbacks (`DLL_PROCESS_ATTACH = 1`) before the entry
                // point, matching the Windows loader (used by Themida, WinLicense,
                // Code Virtualizer, and VMProtect to initialize VM context pools).
                for &cb in &pe_tls_cbs {
                    let r = m.call(cb, &[Arg::Int(pe_base as i64), Arg::Int(1), Arg::Int(0)]);
                    if r.reached.is_none() {
                        m.restore_pre_error_if_any();
                    }
                    ran = true;
                }
                let entry = object::Object::entry(file);
                let entry_in_vmp = obj
                    .sections
                    .iter()
                    .any(|s| is_vm_sec_name(&s.name) && s.contains(entry));
                let non_vmp_code: Vec<(u64, u64)> = obj
                    .sections
                    .iter()
                    .filter(|s| {
                        s.code
                            && !is_vm_sec_name(&s.name)
                            && s.data.iter().any(|&b| b != 0)
                    })
                    .map(|s| (s.vma, s.end()))
                    .collect();
                if entry_in_vmp && !non_vmp_code.is_empty() {
                    m.stop_on_oep_in = non_vmp_code;
                    let r = m.call(entry, &[]);
                    m.stop_on_oep_in.clear();
                    if r.reached.is_none() {
                        m.restore_pre_error_if_any();
                    }
                    ran = true;
                }
            }
            ran.then(|| m.vm_snapshot())
        });
        if let Some(snap) = cached {
            self.vm_restore(snap);
        }
    }

    pub(crate) fn vm_eval_u(&mut self, e: &Expr) -> Result<u64, String> {
        self.eval(e).map(|v| as_u(v, 8))
    }

    pub(crate) fn vm_exec_stmt(
        &mut self,
        s: &Stmt,
        pc: u64,
        next: u64,
        ret_imm: u64,
    ) -> Result<u64, String> {
        self.exec(std::slice::from_ref(s), pc, next, ret_imm)
    }

    pub fn imported_thunk(&self, name: &str) -> Option<u64> {
        self.imports.get(name).copied()
    }
}

pub(crate) const VM_RAX_SEED: u64 = 0xdead_beef_cafe_0000;

#[derive(Clone)]
pub(crate) struct VmSnapshot {
    regs: HashMap<u8, V>,
    flags: Option<FlagRec>,
    temps: HashMap<u32, V>,
    depth: i32,
    cw: u16,
    eflags_sys: u64,
    heap: u64,
    brk: u64,
    fs_base: u64,
    gs_base: u64,
    thunks: Vec<String>,
    tls: Vec<u64>,
    regions: Vec<(u64, u64, &'static str)>,
    allocs: BTreeMap<u64, u64>,
    pages: std::collections::HashMap<u64, Box<[u8; PAGE as usize]>, PageHash>,
}

/// A PE file's base relocations: the places holding an address (in the
/// file's addresses).
fn pe_base_relocs(file: &object::File) -> Vec<u64> {
    use object::pe;
    use object::read::pe::{ImageNtHeaders, PeFile};
    fn of<Pe: ImageNtHeaders>(p: &PeFile<Pe>) -> Vec<u64> {
        use object::Object;
        let base = p.relative_address_base();
        let mut out = Vec::new();
        if let Ok(Some(mut blocks)) = p
            .data_directories()
            .relocation_blocks(p.data(), &p.section_table())
        {
            while let Ok(Some(block)) = blocks.next() {
                for r in block {
                    if r.typ == pe::IMAGE_REL_BASED_DIR64 || r.typ == pe::IMAGE_REL_BASED_HIGHLOW {
                        out.push(base + r.virtual_address as u64);
                    }
                }
            }
        }
        out
    }
    match file {
        object::File::Pe32(p) => of(p),
        object::File::Pe64(p) => of(p),
        _ => Vec::new(),
    }
}

/// MIPS's core registers by their o32 names.
const MIPS_GPRS: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "s0", "s1", "s2",
    "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "s8", "ra",
];

/// RISC-V integer registers by their psABI names.
const RISCV_GPRS: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

/// RISC-V floating-point registers by their psABI names.
const RISCV_FPRS: [&str; 32] = [
    "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2",
    "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9",
    "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
];

struct ArgReader {
    conv: Conv,
    sp: u64,
    stack_off: u64,
    int_k: usize,
    float_k: usize,
    k: usize,
    /// Reading from a `va_list` (`vprintf`'s): on 32-bit x86 and Win64
    /// the address of its slots in a row (`va` then the next one), on
    /// System V the address of its structure.
    va_list: Option<u64>,
    va: Option<u64>,
    /// Apple's AArch64 convention: a variadic function's variable
    /// arguments all on the stack, 8 bytes each, from sp up.
    apple_va: bool,
    /// 32-bit ARM, a variadic function's variable arguments: doubles in
    /// core registers and on the stack (an even register, a multiple of
    /// 8), not in the VFP registers.
    core_floats: bool,
}

fn is_x87_ins(ins: &Instruction) -> bool {
    use iced_x86::CpuidFeature as C;
    ins.cpuid_features()
        .iter()
        .any(|f| matches!(f, C::FPU | C::FPU287 | C::FPU387))
}

fn x86_rax() -> u8 {
    0
}
fn x86_rcx() -> u8 {
    1
}
fn x86_rdx() -> u8 {
    2
}
fn x86_rsi() -> u8 {
    6
}
fn x86_rdi() -> u8 {
    7
}
fn x86_fpu0() -> u8 {
    super::simplify::FPU0
}

/// What GOT[1] holds for a program run here: a link map nothing reads.
const LINK_MAP_TOKEN: u64 = 0x7ffe_0000_1000;

/// A dynamic relocation, as the loader applies it.
struct DynRel {
    at: u64,
    t: u32,
    /// None: the addend is what the place holds (REL).
    addend: Option<i64>,
    sym: Option<DynSym>,
}

struct DynSym {
    name: String,
    addr: u64,
    undefined: bool,
    weak: bool,
    size: u64,
}

/// What `cpuid` gives in the emulator (eax, ebx, ecx, edx): a processor
/// of its own, not the one it runs on (a 64-bit Intel one, one core, no
/// hypervisor). A program that checks the processor it runs on (a
/// protector's licence to one computer) sees this one.
fn cpuid(leaf: u64, sub: u64) -> [u64; 4] {
    let s = |t: &[u8; 4]| u32::from_le_bytes(*t) as u64;
    match leaf {
        0 => [0xd, s(b"Genu"), s(b"ntel"), s(b"ineI")],
        1 => [0x0009_06ea, 0x0001_0800, 0x7ffa_fbbf, 0xbfeb_fbff],
        7 if sub == 0 => [0, 0x029c_67af, 0, 0],
        0x8000_0000 => [0x8000_0008, 0, 0, 0],
        0x8000_0001 => [0, 0, 0x121, 0x2c10_0800],
        0x8000_0002 => [s(b"Emul"), s(b"ated"), s(b" pro"), s(b"cess")],
        0x8000_0003 => [s(b"or  "), 0, 0, 0],
        0x8000_0008 => [0x3027, 0, 0, 0],
        _ => [0, 0, 0, 0],
    }
}

/// The dynamic table's tags (by tag), and the loaded segments (address,
/// file offset, bytes in the file).
pub(crate) type DynamicTags = (HashMap<u64, u64>, Vec<(u64, u64, u64)>);

/// An ELF file's dynamic table read from its program headers (64-bit,
/// little-endian): the tags and their values (the first of each), and
/// the loaded segments (address, file offset, bytes in the file).
pub(crate) fn elf_dynamic_tags(d: &[u8]) -> Option<DynamicTags> {
    if d.len() < 64 || &d[..4] != b"\x7fELF" || d[4] != 2 || d[5] != 1 {
        return None;
    }
    let u16_at = |x: usize| d.get(x..x + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as u64);
    let u32_at = |x: usize| d.get(x..x + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64);
    let u64_at = |x: usize| {
        d.get(x..x + 8)
            .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    };
    let (phoff, phnum) = (u64_at(32)?, u16_at(56)?);
    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut dynamic = None;
    for i in 0..phnum.min(256) {
        let p = (phoff + i * 56) as usize;
        let (Some(t), Some(off), Some(va), Some(fsz)) = (u32_at(p), u64_at(p + 8), u64_at(p + 16), u64_at(p + 32)) else {
            continue;
        };
        if t == 1 {
            loads.push((va, off, fsz));
        } else if t == 2 {
            dynamic = Some((off, fsz));
        }
    }
    let (doff, dsz) = dynamic?;
    let mut tags: HashMap<u64, u64> = HashMap::default();
    for k in 0..(dsz / 16).min(4096) {
        let x = (doff + k * 16) as usize;
        let (Some(tag), Some(val)) = (u64_at(x), u64_at(x + 8)) else {
            break;
        };
        if tag == 0 {
            break;
        }
        tags.entry(tag).or_insert(val);
    }
    Some((tags, loads))
}

/// An ELF file's dynamic relocations read from its dynamic table (64-bit,
/// little-endian, RELA), for a file whose section headers don't describe
/// them (VMProtect keeps only `.dynstr` and `.dynamic`): DT_RELA and
/// DT_JMPREL, their symbols from DT_SYMTAB and DT_STRTAB.
fn elf_dynamic_relocs(o: &Obj) -> Vec<DynRel> {
    let d = o.data;
    let mut out = Vec::new();
    let Some((tags, loads)) = elf_dynamic_tags(d) else {
        return out;
    };
    let u16_at = |x: usize| d.get(x..x + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as u64);
    let u32_at = |x: usize| d.get(x..x + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64);
    let u64_at = |x: usize| {
        d.get(x..x + 8)
            .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    };
    let file_off = |va: u64| -> Option<usize> {
        loads
            .iter()
            .find(|(v, _, n)| va >= *v && va < v + n)
            .map(|(v, off, _)| (off + (va - v)) as usize)
    };
    let (Some(&symtab), Some(&strtab)) = (tags.get(&6), tags.get(&5)) else {
        return out;
    };
    let (Some(sym_off), Some(str_off)) = (file_off(symtab), file_off(strtab)) else {
        return out;
    };
    let sym = |i: u64| -> Option<DynSym> {
        if i == 0 {
            return None;
        }
        let x = sym_off + 24 * i as usize;
        let name_off = u32_at(x)? as usize;
        let info = *d.get(x + 4)?;
        let shndx = u16_at(x + 6)?;
        let addr = u64_at(x + 8)?;
        let size = u64_at(x + 16)?;
        let rest = d.get(str_off + name_off..)?;
        let end = rest.iter().position(|&c| c == 0)?;
        Some(DynSym {
            name: String::from_utf8_lossy(&rest[..end]).into_owned(),
            addr,
            undefined: shndx == 0,
            weak: info >> 4 == 2,
            size,
        })
    };
    // DT_RELA/DT_RELASZ (7, 8) and DT_JMPREL/DT_PLTRELSZ (23, 2).
    for (at_tag, size_tag) in [(7u64, 8u64), (23, 2)] {
        let (Some(&va), Some(&n)) = (tags.get(&at_tag), tags.get(&size_tag)) else {
            continue;
        };
        let Some(base) = file_off(va) else {
            continue;
        };
        for k in 0..(n / 24).min(1 << 20) {
            let x = base + 24 * k as usize;
            let (Some(at), Some(info), Some(addend)) = (u64_at(x), u64_at(x + 8), u64_at(x + 16)) else {
                break;
            };
            out.push(DynRel {
                at,
                t: (info & 0xffff_ffff) as u32,
                addend: Some(addend as i64),
                sym: sym(info >> 32),
            });
        }
    }
    out
}

/// A value as a vector register's 16 bytes.
fn vec128(v: V) -> u128 {
    match v {
        V::X(x) => x,
        V::I(i) => i as u128,
        V::F(f) => f.to_bits() as u128,
    }
}

/// A block of bytes the emulated code reads, copies or fills at once
/// larger than any it would (a length from code decoded wrongly, or memory
/// that isn't what the code took it for): an error that stops the run,
/// not an allocation of that size (gcc OpenSSL's decoders reached a
/// `memset` of 281 GB, which ended the whole process). Change 745.
const MAX_BLOCK: u64 = 1 << 28;

fn too_big(n: u64) -> Result<(), String> {
    if n > MAX_BLOCK {
        return Err(format!("a block of {n} bytes at once"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Code, Encoder, Instruction, MemoryOperand, Register};

    #[test]
    fn huge_blocks_stop_the_run() {
        // (Change 745: an error, not an allocation that ends the process.)
        assert!(too_big(MAX_BLOCK).is_ok());
        assert!(too_big(301_844_026_656).is_err());
        let elf = build_elf64_with_got_data_gap(&[0xc3], 0x40_2020, 0x40_1000, (0x40_2028, 1), None, 0x40_1000);
        let obj = crate::model::Obj::parse("huge.elf", &elf).expect("parse ELF");
        let ctx = super::super::context_with(&obj, Box::new(|_| None), Vec::new());
        let mut m = Machine::with_libraries(&obj, &ctx, Vec::new()).expect("create machine");
        assert!(m.read(0x40_1000, 301_844_026_656).is_err());
        assert_eq!(m.read(0x40_1000, 1).unwrap(), vec![0xc3]);
    }

    fn encode_insns(ip: u64, insns: &[Instruction]) -> Vec<u8> {
        let mut enc = Encoder::new(64);
        let mut at = ip;
        for ins in insns {
            let n = enc.encode(ins, at).expect("encode test instruction");
            at += n as u64;
        }
        enc.take_buffer()
    }

    /// Build a minimal ELF64 image with `.text` at `0x401000`, `.got` at
    /// `0x402000..0x402008`, and `.data` aligned to `0x402040..0x402050`
    /// (leaving `[0x402008, 0x402040)` as unsectioned padding inside the
    /// writable `PT_LOAD`), plus `PT_DYNAMIC` with `DT_RELA` and optional
    /// `DT_INIT`.
    fn build_elf64_with_got_data_gap(
        text_code: &[u8],
        reloc_at: u64,
        reloc_addend: i64,
        gap_seed: (u64, u64),
        dt_init: Option<u64>,
        entry: u64,
    ) -> Vec<u8> {
        let mut img = vec![0u8; 0x3400];
        let put16 = |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
        let put32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
        let put64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());

        // ELF64 header at 0x0000 (VA 0x400000).
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2; // ELFCLASS64
        img[5] = 1; // ELFDATA2LSB
        img[6] = 1; // EV_CURRENT
        put16(&mut img, 16, 2); // ET_EXEC
        put16(&mut img, 18, 62); // EM_X86_64
        put32(&mut img, 20, 1); // EV_CURRENT
        put64(&mut img, 24, entry); // e_entry
        put64(&mut img, 32, 0x40); // e_phoff
        put64(&mut img, 40, 0x3000); // e_shoff
        put16(&mut img, 52, 64); // e_ehsize
        put16(&mut img, 54, 56); // e_phentsize
        put16(&mut img, 56, 4); // e_phnum (PT_PHDR, PT_LOAD rx, PT_LOAD rw, PT_DYNAMIC)
        put16(&mut img, 58, 64); // e_shentsize
        put16(&mut img, 60, 6); // e_shnum (NULL, .text, .got, .data, .dynamic, .shstrtab)
        put16(&mut img, 62, 5); // e_shstrndx

        let phdr = |b: &mut [u8], idx: usize, ty: u32, flags: u32, off: u64, va: u64, sz: u64| {
            let o = 0x40 + idx * 56;
            put32(b, o, ty);
            put32(b, o + 4, flags);
            put64(b, o + 8, off);
            put64(b, o + 16, va);
            put64(b, o + 24, va);
            put64(b, o + 32, sz);
            put64(b, o + 40, sz);
            put64(b, o + 48, if ty == 1 { 0x1000 } else { 8 });
        };
        // PT_PHDR (6), PT_LOAD RX (0x400000..0x402000), PT_LOAD RW (0x402000..0x403000), PT_DYNAMIC (0x402200).
        phdr(&mut img, 0, 6, 4, 0x40, 0x40_0040, 4 * 56);
        phdr(&mut img, 1, 1, 5, 0x0000, 0x40_0000, 0x2000);
        phdr(&mut img, 2, 1, 6, 0x2000, 0x40_2000, 0x1000);
        phdr(&mut img, 3, 2, 6, 0x2200, 0x40_2200, 0x100);

        // .text at file 0x1000 (VA 0x401000).
        img[0x1000..0x1000 + text_code.len()].copy_from_slice(text_code);

        // .dynsym (24 bytes null sym at 0x1800, VA 0x401800), .dynstr (at 0x1840, VA 0x401840),
        // .rela.dyn (24 bytes at 0x1880, VA 0x401880): one R_X86_64_RELATIVE (type 8).
        put64(&mut img, 0x1880, reloc_at);
        put64(&mut img, 0x1888, 8); // R_X86_64_RELATIVE
        put64(&mut img, 0x1890, reloc_addend as u64);

        // Seed bytes inside the `.got`..`.data` alignment gap (`0x402008..0x402040`).
        let seed_off = (gap_seed.0 - 0x40_0000) as usize;
        put64(&mut img, seed_off, gap_seed.1);

        // .dynamic at file 0x2200 (VA 0x402200).
        let mut dyn_off = 0x2200;
        let mut push_dyn = |tag: u64, val: u64| {
            put64(&mut img, dyn_off, tag);
            put64(&mut img, dyn_off + 8, val);
            dyn_off += 16;
        };
        push_dyn(5, 0x40_1840); // DT_STRTAB
        push_dyn(10, 8); // DT_STRSZ
        push_dyn(6, 0x40_1800); // DT_SYMTAB
        push_dyn(11, 24); // DT_SYMENT
        push_dyn(7, 0x40_1880); // DT_RELA
        push_dyn(8, 24); // DT_RELASZ
        push_dyn(9, 24); // DT_RELAENT
        if let Some(init_va) = dt_init {
            push_dyn(12, init_va); // DT_INIT
        }
        push_dyn(0, 0); // DT_NULL

        // .shstrtab at 0x2f00.
        let shstr = b"\0.text\0.got\0.data\0.dynamic\0.shstrtab\0";
        img[0x2f00..0x2f00 + shstr.len()].copy_from_slice(shstr);

        let shdr = |b: &mut [u8],
                    idx: usize,
                    name: u32,
                    ty: u32,
                    flags: u64,
                    va: u64,
                    off: u64,
                    sz: u64,
                    align: u64,
                    entsz: u64| {
            let o = 0x3000 + idx * 64;
            put32(b, o, name);
            put32(b, o + 4, ty);
            put64(b, o + 8, flags);
            put64(b, o + 16, va);
            put64(b, o + 24, off);
            put64(b, o + 32, sz);
            put64(b, o + 48, align);
            put64(b, o + 56, entsz);
        };
        // Notice `.got` ends at 0x402008 and `.data` starts at 0x402040 (64-byte aligned),
        // so `[0x402008, 0x402040)` is outside every section header!
        shdr(&mut img, 1, 1, 1, 6, 0x40_1000, 0x1000, text_code.len().max(16) as u64, 16, 0);
        shdr(&mut img, 2, 7, 1, 3, 0x40_2000, 0x2000, 8, 8, 0);
        shdr(&mut img, 3, 12, 1, 3, 0x40_2040, 0x2040, 16, 64, 0);
        shdr(&mut img, 4, 18, 6, 3, 0x40_2200, 0x2200, 0x100, 8, 16);
        shdr(&mut img, 5, 27, 3, 0, 0, 0x2f00, shstr.len() as u64, 1, 0);
        img
    }

    #[test]
    fn relative_reloc_in_padding_between_got_and_data() {
        // `mov rax, [0x402020]; ret` reads the relocated pointer from the `.got`..`.data` gap.
        let code = encode_insns(
            0x40_1000,
            &[
                Instruction::with2(
                    Code::Mov_r64_rm64,
                    Register::RAX,
                    MemoryOperand::with_base_displ(Register::RIP, 0x40_2020),
                )
                .unwrap(),
                Instruction::with(Code::Retnq),
            ],
        );
        let elf = build_elf64_with_got_data_gap(
            &code,
            0x40_2020,
            0x40_1000,
            (0x40_2028, 0x1122_3344_5566_7788),
            None,
            0x40_1000,
        );
        let obj = crate::model::Obj::parse("gap_reloc.elf", &elf).expect("parse ELF");
        let ctx = super::super::context_with(&obj, Box::new(|_| None), Vec::new());
        let mut m = Machine::with_libraries(&obj, &ctx, Vec::new()).expect("create machine");
        m.link(&HashMap::default())
            .expect("R_X86_64_RELATIVE in .got..data padding succeeds");

        assert_eq!(m.read_uint(0x40_2020, 8).unwrap(), 0x40_1000);
        assert_eq!(m.read_uint(0x40_2028, 8).unwrap(), 0x1122_3344_5566_7788);

        let res = m.call(0x40_1000, &[]);
        assert_eq!(res.stop, None);
        assert_eq!(res.ret_int, 0x40_1000);
    }

    #[test]
    fn high_stack_auxv_headroom_and_aliasing_alu() {
        // Build `DT_INIT` at 0x401000 and `_start` at 0x401100.
        // `DT_INIT(argc=rdi, argv=rsi, envp=rdx)`:
        //   1. Verifies `rsp >= 0x7fff_f000_0000`, `argc == 1`, `argv[0] != 0`, `envp[0] != 0`,
        //      and `auxv` right after `envp`'s NULL terminator starts with `AT_PHDR (3) == 0x400040`
        //      whose ELF magic at `AT_PHDR - 0x40` is `0x464c457f`.
        //   2. Writes a tiny `ret` (`0xc3`) 32 KB *above* `rsp` (`rsp + 0x8000`) and calls it
        //      to verify high-stack headroom above `rsp` is mapped and executable.
        //   3. Exercises the 4 VMProtect x86 lifter edge cases:
        //      - `add r11, [rdi + r11*8]` (flag evaluation when index register is clobbered)
        //      - `stc; sbb r8, r8; sbb cx, 2` (carry-out preserved across `sbb r, r`)
        //      - `clc; sbb al, ah` (`al` vs `ah` not collapsed to `sbb r, r`)
        //      - `xchg [rsp - 8], ah` (high-byte memory exchange updates `ah`, leaves `al`)
        let fail_ip = 0x40_10f0u64;
        let start_ip = 0x40_1100u64;

        let init_insns = [
            // Check high stack: `rsp >> 36` must be `0x7ff` (0x7fff_f000_0000..0x8000_0000_0000).
            Instruction::with2(Code::Mov_r64_rm64, Register::RAX, Register::RSP).unwrap(),
            Instruction::with2(Code::Shr_rm64_imm8, Register::RAX, 36).unwrap(),
            Instruction::with2(Code::Cmp_rm64_imm32, Register::RAX, 0x7ff).unwrap(),
            Instruction::with_branch(Code::Jne_rel32_64, fail_ip).unwrap(),
            // Check `rdi == 1`, `[rsi] != 0`, `[rdx] != 0`, `[rdx + 8] == 0`,
            // `[rdx + 16] == 3` (AT_PHDR), `[rdx + 24] == 0x400040`, and `*(u32*)(0x400000) == 0x464c457f`.
            Instruction::with2(Code::Cmp_rm64_imm8, Register::RDI, 1).unwrap(),
            Instruction::with_branch(Code::Jne_rel32_64, fail_ip).unwrap(),
            Instruction::with2(
                Code::Cmp_rm64_imm8,
                MemoryOperand::with_base(Register::RSI),
                0,
            )
            .unwrap(),
            Instruction::with_branch(Code::Je_rel32_64, fail_ip).unwrap(),
            Instruction::with2(
                Code::Cmp_rm64_imm8,
                MemoryOperand::with_base(Register::RDX),
                0,
            )
            .unwrap(),
            Instruction::with_branch(Code::Je_rel32_64, fail_ip).unwrap(),
            Instruction::with2(
                Code::Cmp_rm64_imm8,
                MemoryOperand::with_base_displ(Register::RDX, 16),
                3,
            )
            .unwrap(),
            Instruction::with_branch(Code::Jne_rel32_64, fail_ip).unwrap(),
            Instruction::with2(
                Code::Mov_r64_rm64,
                Register::RAX,
                MemoryOperand::with_base_displ(Register::RDX, 24),
            )
            .unwrap(),
            Instruction::with2(
                Code::Cmp_rm32_imm32,
                MemoryOperand::with_base_displ(Register::RAX, -0x40),
                0x464c_457f,
            )
            .unwrap(),
            Instruction::with_branch(Code::Jne_rel32_64, fail_ip).unwrap(),
            // Jump/call into high-stack headroom at `rsp + 0x8000`.
            Instruction::with2(
                Code::Lea_r64_m,
                Register::RCX,
                MemoryOperand::with_base_displ(Register::RSP, 0x8000),
            )
            .unwrap(),
            Instruction::with2(
                Code::Mov_rm8_imm8,
                MemoryOperand::with_base(Register::RCX),
                0xc3, // ret
            )
            .unwrap(),
            Instruction::with1(Code::Call_rm64, Register::RCX).unwrap(),
            // 1) `add r11, [rdi + r11*8]` where `[rsp - 16] = 0x5555_0000_0000_0001` and `r11 = 0`:
            // evaluating flags must NOT read `[rdi + 0x5555_0000_0000_0001 * 8]`!
            Instruction::with2(
                Code::Lea_r64_m,
                Register::RDI,
                MemoryOperand::with_base_displ(Register::RSP, -16),
            )
            .unwrap(),
            Instruction::with2(Code::Mov_r64_imm64, Register::RAX, 0x5555_0000_0000_0001i64)
                .unwrap(),
            Instruction::with2(
                Code::Mov_rm64_r64,
                MemoryOperand::with_base(Register::RDI),
                Register::RAX,
            )
            .unwrap(),
            Instruction::with2(Code::Xor_r64_rm64, Register::R11, Register::R11).unwrap(),
            Instruction::with2(
                Code::Add_r64_rm64,
                Register::R11,
                MemoryOperand::with_base_index_scale(Register::RDI, Register::R11, 8),
            )
            .unwrap(),
            Instruction::with_branch(Code::Jb_rel32_64, fail_ip).unwrap(),
            // 2) `stc; sbb r8, r8; mov ecx, 5; sbb cx, 2` -> `cx == 2` (`CF` preserved by `sbb r8, r8`).
            Instruction::with(Code::Stc),
            Instruction::with2(Code::Sbb_r64_rm64, Register::R8, Register::R8).unwrap(),
            Instruction::with2(Code::Mov_r16_imm16, Register::CX, 5).unwrap(),
            Instruction::with2(Code::Sbb_rm16_imm8, Register::CX, 2).unwrap(),
            Instruction::with2(Code::Cmp_rm16_imm8, Register::CX, 2).unwrap(),
            Instruction::with_branch(Code::Jne_rel32_64, fail_ip).unwrap(),
            // 3) `clc; mov ax, 0x51a0; sbb al, ah` -> `ax == 0x514f`.
            Instruction::with(Code::Clc),
            Instruction::with2(Code::Mov_r16_imm16, Register::AX, 0x51a0).unwrap(),
            Instruction::with2(Code::Sbb_r8_rm8, Register::AL, Register::AH).unwrap(),
            Instruction::with2(Code::Cmp_AX_imm16, Register::AX, 0x514f).unwrap(),
            Instruction::with_branch(Code::Jne_rel32_64, fail_ip).unwrap(),
            // 4) `xchg [rsp - 8], ah` with `[rsp - 8] = 0x0c` and `ax = 0x76bb` -> `ax == 0x0cbb`.
            Instruction::with2(
                Code::Mov_rm8_imm8,
                MemoryOperand::with_base_displ(Register::RSP, -8),
                0x0c,
            )
            .unwrap(),
            Instruction::with2(Code::Mov_r16_imm16, Register::AX, 0x76bb).unwrap(),
            Instruction::with2(
                Code::Xchg_rm8_r8,
                MemoryOperand::with_base_displ(Register::RSP, -8),
                Register::AH,
            )
            .unwrap(),
            Instruction::with2(Code::Cmp_AX_imm16, Register::AX, 0x0cbb).unwrap(),
            Instruction::with_branch(Code::Jne_rel32_64, fail_ip).unwrap(),
            // Store marker `0x42` into `.data` (`0x402040`) so `_start` returns it as exit status.
            Instruction::with2(
                Code::Mov_rm32_imm32,
                MemoryOperand::with_base_displ(Register::RIP, 0x40_2040 - 0x40_10ea), // placeholder adjusted below
                42,
            )
            .unwrap(),
        ];
        // Use a register pointer for `.data` store so we don't depend on exact RIP offset.
        let mut init_vec = init_insns[..init_insns.len() - 1].to_vec();
        init_vec.push(Instruction::with2(Code::Mov_r64_imm64, Register::RAX, 0x40_2040).unwrap());
        init_vec.push(
            Instruction::with2(
                Code::Mov_rm32_imm32,
                MemoryOperand::with_base(Register::RAX),
                42,
            )
            .unwrap(),
        );
        init_vec.push(Instruction::with(Code::Retnq));

        let init_code = encode_insns(0x40_1000, &init_vec);
        assert!(0x40_1000 + (init_code.len() as u64) <= fail_ip);

        let fail_code = encode_insns(
            fail_ip,
            &[
                Instruction::with2(Code::Mov_r32_imm32, Register::EDI, 99).unwrap(),
                Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 60).unwrap(),
                Instruction::with(Code::Syscall),
            ],
        );

        // `_start` at 0x401100: checks `[rsp] == 1` (`argc`) and exits with `*(u32*)0x402040` (42).
        let start_code = encode_insns(
            start_ip,
            &[
                Instruction::with2(
                    Code::Cmp_rm64_imm8,
                    MemoryOperand::with_base(Register::RSP),
                    1,
                )
                .unwrap(),
                Instruction::with_branch(Code::Jne_rel32_64, fail_ip).unwrap(),
                Instruction::with2(Code::Mov_r64_imm64, Register::RAX, 0x40_2040).unwrap(),
                Instruction::with2(
                    Code::Mov_r32_rm32,
                    Register::EDI,
                    MemoryOperand::with_base(Register::RAX),
                )
                .unwrap(),
                Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 60).unwrap(),
                Instruction::with(Code::Syscall),
            ],
        );

        let mut text = vec![0u8; 0x200];
        text[..init_code.len()].copy_from_slice(&init_code);
        text[(fail_ip - 0x40_1000) as usize..(fail_ip - 0x40_1000) as usize + fail_code.len()]
            .copy_from_slice(&fail_code);
        text[(start_ip - 0x40_1000) as usize..(start_ip - 0x40_1000) as usize + start_code.len()]
            .copy_from_slice(&start_code);

        let elf = build_elf64_with_got_data_gap(
            &text,
            0x40_2020,
            0x40_1000,
            (0x40_2028, 0),
            Some(0x40_1000),
            start_ip,
        );
        let obj = crate::model::Obj::parse("high_stack.elf", &elf).expect("parse ELF");
        let ctx = super::super::context_with(&obj, Box::new(|_| None), Vec::new());
        let mut m = Machine::with_libraries(&obj, &ctx, Vec::new()).expect("create machine");
        m.mapped_code = true;
        m.link(&HashMap::default()).expect("link ELF");

        let prog = m.stack_text("/program");
        let env0 = m.stack_text("PATH=/usr/bin:/bin");
        assert_ne!(prog, env0);
        let words = [
            1, prog, 0, // argc, argv[0], NULL
            env0, 0, // envp[0], NULL
            3, 0x40_0040, 6, 4096, 0, 0, // AT_PHDR, AT_PAGESZ, AT_NULL
        ];
        m.setup_elf_stack(&words).expect("setup_elf_stack");
        let (init_stop, init_steps, _) = m.run_init(prog);
        assert_eq!(init_stop, None, "DT_INIT failed after {init_steps} steps");

        let r = m.start(start_ip, &words);
        assert_eq!(r.exit, Some(42), "unexpected _start result: {r:?}");
    }

    #[test]
    fn pe_tls_callback_runs_during_vm_ensure_init() {
        // Minimal valid PE64 with DataDirectory[9] (TLS) pointing to a callback
        // in .text that writes 0x1337cafe into .data+0x80 when Reason == 1.
        let image_base: u64 = 0x1_4000_0000;
        let mut pe = vec![0u8; 0x800];
        // DOS header
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        // PE signature + COFF header (20 bytes at 0x84)
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        pe[0x86..0x88].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes()); // SizeOfOptionalHeader (240)
        pe[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes()); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
        // Optional header PE32+ (at 0x98, 240 bytes -> ends 0x188)
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes()); // Magic PE32+
        pe[0xa8..0xac].copy_from_slice(&0x1020u32.to_le_bytes()); // AddressOfEntryPoint
        pe[0xb0..0xb8].copy_from_slice(&image_base.to_le_bytes()); // ImageBase
        pe[0xb8..0xbc].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        pe[0xbc..0xc0].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        pe[0xd0..0xd4].copy_from_slice(&0x3000u32.to_le_bytes()); // SizeOfImage
        pe[0xd4..0xd8].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        pe[0x104..0x108].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        // DataDirectory[9] (TLS) at 0x108 + 9*8 = 0x150
        pe[0x150..0x154].copy_from_slice(&0x2000u32.to_le_bytes()); // TLS RVA -> .data+0
        pe[0x154..0x158].copy_from_slice(&40u32.to_le_bytes()); // TLS Size
        // Section 0: .text (at 0x188, 40 bytes) -> file 0x200..0x400, RVA 0x1000
        pe[0x188..0x18e].copy_from_slice(b".text\0");
        pe[0x190..0x194].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
        pe[0x194..0x198].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        pe[0x198..0x19c].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        pe[0x19c..0x1a0].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        pe[0x1ac..0x1b0].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE | EXEC | READ
        // Section 1: .data (at 0x1b0, 40 bytes) -> file 0x400..0x600, RVA 0x2000
        pe[0x1b0..0x1b6].copy_from_slice(b".data\0");
        pe[0x1b8..0x1bc].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0x1bc..0x1c0].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[0x1c0..0x1c4].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0x1c4..0x1c8].copy_from_slice(&0x400u32.to_le_bytes());
        pe[0x1d4..0x1d8].copy_from_slice(&0xc000_0040u32.to_le_bytes()); // INITIALIZED_DATA | READ | WRITE

        // TLS callback at 0x140001000 (file 0x200):
        //   cmp edx, 1; jne +10; mov dword ptr [rip + (0x140002080 - 0x14000100f)], 0x1337cafe; ret
        let cb: [u8; 16] = [
            0x83, 0xfa, 0x01, // cmp edx, 1
            0x75, 0x0a, // jne ret
            0xc7, 0x05, 0x71, 0x10, 0x00, 0x00, 0xfe, 0xca, 0x37, 0x13, // mov [rip+0x1071], 0x1337cafe
            0xc3, // ret
        ];
        pe[0x200..0x200 + cb.len()].copy_from_slice(&cb);
        pe[0x220] = 0xc3; // entry point ret

        // IMAGE_TLS_DIRECTORY64 at .data+0 (file 0x400): AddressOfCallBacks (+24) = 0x140002040
        pe[0x418..0x420].copy_from_slice(&(image_base + 0x2040).to_le_bytes());
        // Callback table at .data+0x40 (file 0x440): [0x140001000, 0]
        pe[0x440..0x448].copy_from_slice(&(image_base + 0x1000).to_le_bytes());

        let obj = crate::model::Obj::parse("tls_test.exe", &pe).expect("parse PE64");
        let (base, cbs) = pe_tls_callbacks(&obj);
        assert_eq!(base, image_base);
        assert_eq!(cbs, vec![image_base + 0x1000]);

        let ctx = super::super::context_with(&obj, Box::new(|_| None), Vec::new());
        let mut m = Machine::with_libraries(&obj, &ctx, Vec::new()).expect("create machine");
        m.map_headers();
        m.vm_ensure_vmp_init(&obj);
        assert_eq!(m.vm_read_uint(image_base + 0x2080, 4).unwrap(), 0x1337_cafe);
    }

    /// Build a minimal valid ELF64 binary with `.text` @ `0x40_1000`, `.data` @ `0x40_2000`,
    /// and an optional `.note.<os>.ident` section for testing Linux/FreeBSD/OpenBSD/NetBSD.
    fn build_minimal_elf64(
        e_machine: u16,
        osabi: u8,
        note_name: Option<&[u8]>,
        text: &[u8],
        data: &[u8],
    ) -> Vec<u8> {
        const TEXT_VMA: u64 = 0x40_1000;
        const DATA_VMA: u64 = 0x40_2000;
        const TEXT_OFF: usize = 0x1000;
        const DATA_OFF: usize = 0x2000;

        let mut note = Vec::new();
        if let Some(nn) = note_name {
            let mut nbytes = nn.to_vec();
            nbytes.push(0);
            note.extend_from_slice(&(nbytes.len() as u32).to_le_bytes());
            note.extend_from_slice(&4u32.to_le_bytes());
            note.extend_from_slice(&1u32.to_le_bytes());
            note.extend_from_slice(&nbytes);
            while !note.len().is_multiple_of(4) {
                note.push(0);
            }
            note.extend_from_slice(&1u32.to_le_bytes());
        }

        let mut shstrtab = vec![0u8];
        let mut add_sh = |s: &str| -> u32 {
            let o = shstrtab.len() as u32;
            shstrtab.extend_from_slice(s.as_bytes());
            shstrtab.push(0);
            o
        };
        let sh_text = add_sh(".text");
        let sh_data = add_sh(".data");
        let sh_note = add_sh(".note.ident");
        let sh_shstrtab = add_sh(".shstrtab");

        let mut buf = vec![0u8; 0x3000];
        buf[TEXT_OFF..TEXT_OFF + text.len()].copy_from_slice(text);
        buf[DATA_OFF..DATA_OFF + data.len()].copy_from_slice(data);

        let note_off = buf.len() as u64;
        buf.extend_from_slice(&note);
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
        let shstr_off = buf.len() as u64;
        buf.extend_from_slice(&shstrtab);
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
        let shoff = buf.len() as u64;
        let has_note = !note.is_empty();
        let shnum: u16 = if has_note { 5 } else { 4 };
        let shstrndx: u16 = shnum - 1;

        let push_sh = |b: &mut Vec<u8>, name: u32, ty: u32, flags: u64, addr: u64, off: u64, sz: u64| {
            b.extend_from_slice(&name.to_le_bytes());
            b.extend_from_slice(&ty.to_le_bytes());
            b.extend_from_slice(&flags.to_le_bytes());
            b.extend_from_slice(&addr.to_le_bytes());
            b.extend_from_slice(&off.to_le_bytes());
            b.extend_from_slice(&sz.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&16u64.to_le_bytes());
            b.extend_from_slice(&0u64.to_le_bytes());
        };
        push_sh(&mut buf, 0, 0, 0, 0, 0, 0);
        push_sh(&mut buf, sh_text, 1, 0x6, TEXT_VMA, TEXT_OFF as u64, text.len().max(16) as u64);
        push_sh(&mut buf, sh_data, 1, 0x3, DATA_VMA, DATA_OFF as u64, data.len().max(64) as u64);
        if has_note {
            push_sh(&mut buf, sh_note, 7, 0x2, 0x40_3000, note_off, note.len() as u64);
        }
        push_sh(&mut buf, sh_shstrtab, 3, 0, 0, shstr_off, shstrtab.len() as u64);

        // ELF64 header
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[7] = osabi;
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..32].copy_from_slice(&TEXT_VMA.to_le_bytes());
        buf[40..48].copy_from_slice(&shoff.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&shnum.to_le_bytes());
        buf[62..64].copy_from_slice(&shstrndx.to_le_bytes());
        buf
    }

    /// Build a minimal valid ELF32 i386 binary with `.text` @ `0x0804_9000` and `.data` @ `0x0804_a000`.
    fn build_minimal_elf32_i386(osabi: u8, text: &[u8], data: &[u8]) -> Vec<u8> {
        const TEXT_VMA: u32 = 0x0804_9000;
        const DATA_VMA: u32 = 0x0804_a000;
        const TEXT_OFF: usize = 0x1000;
        const DATA_OFF: usize = 0x2000;

        let mut shstrtab = vec![0u8];
        let mut add_sh = |s: &str| -> u32 {
            let o = shstrtab.len() as u32;
            shstrtab.extend_from_slice(s.as_bytes());
            shstrtab.push(0);
            o
        };
        let sh_text = add_sh(".text");
        let sh_data = add_sh(".data");
        let sh_shstrtab = add_sh(".shstrtab");

        let mut buf = vec![0u8; 0x3000];
        buf[TEXT_OFF..TEXT_OFF + text.len()].copy_from_slice(text);
        buf[DATA_OFF..DATA_OFF + data.len()].copy_from_slice(data);
        let shstr_off = buf.len() as u32;
        buf.extend_from_slice(&shstrtab);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
        let shoff = buf.len() as u32;

        let push_sh = |b: &mut Vec<u8>, name: u32, ty: u32, flags: u32, addr: u32, off: u32, sz: u32| {
            b.extend_from_slice(&name.to_le_bytes());
            b.extend_from_slice(&ty.to_le_bytes());
            b.extend_from_slice(&flags.to_le_bytes());
            b.extend_from_slice(&addr.to_le_bytes());
            b.extend_from_slice(&off.to_le_bytes());
            b.extend_from_slice(&sz.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&16u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
        };
        push_sh(&mut buf, 0, 0, 0, 0, 0, 0);
        push_sh(&mut buf, sh_text, 1, 0x6, TEXT_VMA, TEXT_OFF as u32, text.len().max(16) as u32);
        push_sh(&mut buf, sh_data, 1, 0x3, DATA_VMA, DATA_OFF as u32, data.len().max(64) as u32);
        push_sh(&mut buf, sh_shstrtab, 3, 0, 0, shstr_off, shstrtab.len() as u32);

        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 1; // ELFCLASS32
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[7] = osabi;
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[18..20].copy_from_slice(&3u16.to_le_bytes()); // EM_386
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..28].copy_from_slice(&TEXT_VMA.to_le_bytes());
        buf[32..36].copy_from_slice(&shoff.to_le_bytes());
        buf[40..42].copy_from_slice(&52u16.to_le_bytes());
        buf[46..48].copy_from_slice(&40u16.to_le_bytes());
        buf[48..50].copy_from_slice(&4u16.to_le_bytes());
        buf[50..52].copy_from_slice(&3u16.to_le_bytes());
        buf
    }

    #[test]
    fn freebsd_x86_64_syscalls_carry_flag_sysctl_and_start() {
        use iced_x86::{Code, Instruction, MemoryOperand, Register};

        const TEXT_VMA: u64 = 0x40_1000;
        const DATA_VMA: u64 = 0x40_2000;
        // .data layout:
        //   +0x00: "hi" (2 bytes)
        //   +0x10: "kern.ostype\0" (12 bytes)
        //   +0x40: fsbase storage (u64 = 0xdead_beef_0000)
        //   +0x48: fsbase readback (u64)
        //   +0x50: sysctl oldlen (u64 = 32)
        //   +0x60: sysctl output buffer (32 bytes)
        let mut data = vec![0u8; 0x100];
        data[0..2].copy_from_slice(b"hi");
        data[0x10..0x1c].copy_from_slice(b"kern.ostype\0");
        data[0x40..0x48].copy_from_slice(&0xdead_beef_0000u64.to_le_bytes());
        data[0x50..0x58].copy_from_slice(&32u64.to_le_bytes());

        // Assemble a FreeBSD _start program that exercises:
        // 1. FreeBSD `_start` ABI: `[rdi]` == argc == 1 (else exit(1))
        // 2. Clashing SYS_write (#4): write(1, "hi", 2) + CF must be 0
        // 3. Clashing SYS_getpid (#20): must return 1000
        // 4. Failing SYS_close (#6, fd=99): must set CF=1 and eax=9 (EBADF)
        // 5. SYS_mmap (#477) with MAP_ANON=0x1000 and fd=0: returns non-zero ptr, CF=0
        // 6. SYS_sysarch (#165) AMD64_SET_FSBASE(129) & AMD64_GET_FSBASE(128)
        // 7. SYS___sysctlbyname (#570) "kern.ostype" -> "FreeBSD\0"
        // 8. Clashing SYS_exit (#1): exit(77)
        let fail_ip = TEXT_VMA + 0x200;
        let insns = [
            // 1. Check FreeBSD _start rdi -> argc == 1
            Instruction::with2(Code::Cmp_rm64_imm8, MemoryOperand::with_base(Register::RDI), 1i32).unwrap(),
            Instruction::with_branch(Code::Jne_rel32_64, fail_ip).unwrap(),
            // 2. SYS_write (4): write(1, DATA_VMA, 2)
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 4u32).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::EDI, 1u32).unwrap(),
            Instruction::with2(Code::Mov_r64_imm64, Register::RSI, DATA_VMA).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::EDX, 2u32).unwrap(),
            Instruction::with(Code::Syscall),
            Instruction::with_branch(Code::Jb_rel32_64, fail_ip).unwrap(),
            // 3. SYS_getpid (20) -> 1000
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 20u32).unwrap(),
            Instruction::with(Code::Syscall),
            Instruction::with_branch(Code::Jb_rel32_64, fail_ip).unwrap(),
            Instruction::with2(Code::Cmp_rm32_imm32, Register::EAX, 1000u32).unwrap(),
            Instruction::with_branch(Code::Jne_rel32_64, fail_ip).unwrap(),
            // 4. Failing SYS_write (4, fd=99) -> CF=1, eax=9 (EBADF)
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 4u32).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::EDI, 99u32).unwrap(),
            Instruction::with2(Code::Xor_r32_rm32, Register::ESI, Register::ESI).unwrap(),
            Instruction::with2(Code::Xor_r32_rm32, Register::EDX, Register::EDX).unwrap(),
            Instruction::with(Code::Syscall),
            Instruction::with_branch(Code::Jae_rel32_64, fail_ip).unwrap(),
            Instruction::with2(Code::Cmp_rm32_imm8, Register::EAX, 9i32).unwrap(),
            Instruction::with_branch(Code::Jne_rel32_64, fail_ip).unwrap(),
            // 5. SYS_mmap (477) with MAP_ANON (0x1000), fd=0 -> succeeds with CF=0
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 477u32).unwrap(),
            Instruction::with2(Code::Xor_r32_rm32, Register::EDI, Register::EDI).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::ESI, 4096u32).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::EDX, 3u32).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::R10D, 0x1000u32).unwrap(),
            Instruction::with2(Code::Xor_r32_rm32, Register::R8D, Register::R8D).unwrap(),
            Instruction::with2(Code::Xor_r32_rm32, Register::R9D, Register::R9D).unwrap(),
            Instruction::with(Code::Syscall),
            Instruction::with_branch(Code::Jb_rel32_64, fail_ip).unwrap(),
            Instruction::with2(Code::Test_rm64_r64, Register::RAX, Register::RAX).unwrap(),
            Instruction::with_branch(Code::Je_rel32_64, fail_ip).unwrap(),
            // 6. SYS_sysarch (165) AMD64_SET_FSBASE(129, &0xdead_beef_0000), then GET(128)
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 165u32).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::EDI, 129u32).unwrap(),
            Instruction::with2(Code::Mov_r64_imm64, Register::RSI, DATA_VMA + 0x40).unwrap(),
            Instruction::with(Code::Syscall),
            Instruction::with_branch(Code::Jb_rel32_64, fail_ip).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 165u32).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::EDI, 128u32).unwrap(),
            Instruction::with2(Code::Mov_r64_imm64, Register::RSI, DATA_VMA + 0x48).unwrap(),
            Instruction::with(Code::Syscall),
            Instruction::with_branch(Code::Jb_rel32_64, fail_ip).unwrap(),
            // 7. SYS___sysctlbyname (570) "kern.ostype"
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 570u32).unwrap(),
            Instruction::with2(Code::Mov_r64_imm64, Register::RDI, DATA_VMA + 0x10).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::ESI, 11u32).unwrap(),
            Instruction::with2(Code::Mov_r64_imm64, Register::RDX, DATA_VMA + 0x60).unwrap(),
            Instruction::with2(Code::Mov_r64_imm64, Register::R10, DATA_VMA + 0x50).unwrap(),
            Instruction::with2(Code::Xor_r32_rm32, Register::R8D, Register::R8D).unwrap(),
            Instruction::with2(Code::Xor_r32_rm32, Register::R9D, Register::R9D).unwrap(),
            Instruction::with(Code::Syscall),
            Instruction::with_branch(Code::Jb_rel32_64, fail_ip).unwrap(),
            // 8. SYS_exit (1): exit(77)
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 1u32).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::EDI, 77u32).unwrap(),
            Instruction::with(Code::Syscall),
        ];
        let fail_insns = [
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 1u32).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::EDI, 99u32).unwrap(),
            Instruction::with(Code::Syscall),
        ];
        let main_bytes = encode_insns(TEXT_VMA, &insns);
        let fail_bytes = encode_insns(fail_ip, &fail_insns);
        let mut text = vec![0x90u8; 0x240];
        text[..main_bytes.len()].copy_from_slice(&main_bytes);
        text[0x200..0x200 + fail_bytes.len()].copy_from_slice(&fail_bytes);

        let elf = build_minimal_elf64(62, 9, None, &text, &data);
        let obj = crate::model::Obj::parse("fbsd64", &elf).expect("parse FreeBSD ELF64");
        let ctx = super::super::context_with(&obj, Box::new(|_| None), Vec::new());
        let mut m = Machine::with_libraries(&obj, &ctx, Vec::new()).expect("create machine");
        assert_eq!(m.elf_os, ElfOs::FreeBsd);

        let argv0 = m.stack_text("/program");
        let res = m.start(TEXT_VMA, &[1, argv0, 0, 0]);
        assert_eq!(res.exit, Some(77), "FreeBSD _start/syscalls failed: {res:?}");
        assert_eq!(m.output, "hi");
        assert_eq!(m.vm_read_uint(DATA_VMA + 0x48, 8).unwrap(), 0xdead_beef_0000);
        let ostype = m.read(DATA_VMA + 0x60, 8).unwrap();
        assert_eq!(&ostype, b"FreeBSD\0");
    }

    #[test]
    fn freebsd_aarch64_svc_carry_flag_after_cmp() {
        const TEXT_VMA: u64 = 0x40_1000;
        // Function 1 @ 0x40_1000: `cmp x1, #0` (sets FlagsBy::Sub!), then failing
        // `close(99)` via `svc #0` -> must set CF=1 so `b.cs +8` is taken -> returns 109.
        // Function 2 @ 0x40_1040: `cmp x1, #0` (with x1=0 sets C=1!), then `getpid()`
        // via `svc #0` -> must clear CF=0 so `b.cs +8` is NOT taken -> returns 1000.
        let mut text = vec![0u8; 0x80];
        let put_a64 = |buf: &mut [u8], off: usize, words: &[u32]| {
            for (i, w) in words.iter().enumerate() {
                buf[off + i * 4..off + i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
        };
        put_a64(
            &mut text,
            0x00,
            &[
                0xf100_003f, // cmp x1, #0  (sets FlagsBy::Sub)
                0xd280_0088, // mov x8, #4  (FreeBSD SYS_write)
                0xd280_0c60, // mov x0, #99 (bad fd -> EBADF = 9)
                0xd400_0001, // svc #0
                0x5400_0062, // b.cs +12 -> err label (+3 insns)
                0xd280_0000, // mov x0, #0  (wrong fallthrough)
                0xd65f_03c0, // ret
                // err:
                0x9101_9000, // add x0, x0, #100 -> 109
                0xd65f_03c0, // ret
            ],
        );
        put_a64(
            &mut text,
            0x40,
            &[
                0xf100_003f, // cmp x1, #0 (C=1 on equal!)
                0xd280_0288, // mov x8, #20 (FreeBSD SYS_getpid)
                0xd400_0001, // svc #0      (success -> CF=0, x0=1000)
                0x5400_0042, // b.cs +8 -> err label (+2 insns)
                0xd65f_03c0, // ret (expected: 1000)
                // err:
                0xd280_0020, // mov x0, #1 (wrong!)
                0xd65f_03c0, // ret
            ],
        );

        let elf = build_minimal_elf64(183, 9, None, &text, &[]);
        let obj = crate::model::Obj::parse("fbsd_arm64", &elf).expect("parse FreeBSD AArch64");
        let ctx = super::super::context_with(&obj, Box::new(|_| None), Vec::new());
        let mut m = Machine::with_libraries(&obj, &ctx, Vec::new()).expect("create machine");
        assert_eq!(m.elf_os, ElfOs::FreeBsd);

        let r1 = m.call(TEXT_VMA, &[Arg::Int(0), Arg::Int(0)]);
        assert_eq!(r1.stop, None, "AArch64 failing syscall stopped: {r1:?}");
        assert_eq!(r1.ret_int, 109, "b.cs after svc #0 should take error branch with EBADF+100");

        let r2 = m.call(TEXT_VMA + 0x40, &[Arg::Int(0), Arg::Int(0)]);
        assert_eq!(r2.stop, None, "AArch64 getpid syscall stopped: {r2:?}");
        assert_eq!(r2.ret_int, 1000, "b.cs after successful svc #0 must not be taken");
    }

    #[test]
    fn freebsd_i386_stack_arg_syscalls() {
        const TEXT_VMA: u32 = 0x0804_9000;
        const DATA_VMA: u32 = 0x0804_a000;
        let mut data = vec![0u8; 64];
        data[0..3].copy_from_slice(b"bsd");

        // i386 FreeBSD stack-arg syscalls:
        //   push 3; push DATA_VMA; push 1; push 0; mov eax, 4 (write); int 0x80
        //   push 55; push 0; mov eax, 1 (exit); int 0x80
        let mut text = Vec::new();
        text.extend_from_slice(&[0x6a, 0x03]); // push 3
        text.push(0x68);
        text.extend_from_slice(&DATA_VMA.to_le_bytes()); // push DATA_VMA
        text.extend_from_slice(&[0x6a, 0x01]); // push 1
        text.extend_from_slice(&[0x6a, 0x00]); // push 0 (dummy retaddr)
        text.extend_from_slice(&[0xb8, 0x04, 0x00, 0x00, 0x00]); // mov eax, 4 (SYS_write)
        text.extend_from_slice(&[0xcd, 0x80]); // int 0x80
        text.extend_from_slice(&[0x6a, 55]); // push 55
        text.extend_from_slice(&[0x6a, 0x00]); // push 0
        text.extend_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00]); // mov eax, 1 (SYS_exit)
        text.extend_from_slice(&[0xcd, 0x80]); // int 0x80

        let elf = build_minimal_elf32_i386(9, &text, &data);
        let obj = crate::model::Obj::parse("fbsd32", &elf).expect("parse FreeBSD i386");
        let ctx = super::super::context_with(&obj, Box::new(|_| None), Vec::new());
        let mut m = Machine::with_libraries(&obj, &ctx, Vec::new()).expect("create machine");
        assert_eq!(m.elf_os, ElfOs::FreeBsd);

        let res = m.start(TEXT_VMA as u64, &[0]);
        assert_eq!(res.exit, Some(55), "FreeBSD i386 stack-arg syscalls failed: {res:?}");
        assert_eq!(m.output, "bsd");
    }

    #[test]
    fn openbsd_and_netbsd_note_detection_and_syscalls() {
        use iced_x86::{Code, Instruction, Register};

        const TEXT_VMA: u64 = 0x40_1000;
        const DATA_VMA: u64 = 0x40_2000;

        // --- OpenBSD (EI_OSABI=0 + .note.ident "OpenBSD") ---
        let obsd_insns = [
            // pledge (#108) -> 0
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 108u32).unwrap(),
            Instruction::with2(Code::Xor_r32_rm32, Register::EDI, Register::EDI).unwrap(),
            Instruction::with2(Code::Xor_r32_rm32, Register::ESI, Register::ESI).unwrap(),
            Instruction::with(Code::Syscall),
            // unveil (#114) -> 0
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 114u32).unwrap(),
            Instruction::with(Code::Syscall),
            // getentropy (#7, DATA_VMA, 16) -> 0
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 7u32).unwrap(),
            Instruction::with2(Code::Mov_r64_imm64, Register::RDI, DATA_VMA).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::ESI, 16u32).unwrap(),
            Instruction::with(Code::Syscall),
            // __set_tcb (#329, 0x1234_5678), __get_tcb (#330) -> returns 0x1234_5678
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 329u32).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::EDI, 0x1234_5678u32).unwrap(),
            Instruction::with(Code::Syscall),
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 330u32).unwrap(),
            Instruction::with(Code::Syscall),
            Instruction::with(Code::Retnq),
        ];
        let obsd_text = encode_insns(TEXT_VMA, &obsd_insns);
        let obsd_elf = build_minimal_elf64(62, 0, Some(b"OpenBSD"), &obsd_text, &[0u8; 64]);
        let obsd_obj = crate::model::Obj::parse("openbsd64", &obsd_elf).expect("parse OpenBSD");
        let obsd_ctx = super::super::context_with(&obsd_obj, Box::new(|_| None), Vec::new());
        let mut om = Machine::with_libraries(&obsd_obj, &obsd_ctx, Vec::new()).expect("machine");
        assert_eq!(om.elf_os, ElfOs::OpenBsd);
        let ores = om.call(TEXT_VMA, &[]);
        assert_eq!(ores.stop, None, "OpenBSD syscalls failed: {ores:?}");
        assert_eq!(ores.ret_int, 0x1234_5678);
        let ent = om.read(DATA_VMA, 16).unwrap();
        assert!(ent.iter().any(|&b| b != 0), "getentropy should fill non-zero bytes");

        // --- NetBSD (EI_OSABI=0 + .note.ident "NetBSD") ---
        let nbsd_insns = [
            // _lwp_setprivate (#317, 0x2222_3333)
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 317u32).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::EDI, 0x2222_3333u32).unwrap(),
            Instruction::with(Code::Syscall),
            // getrandom (#91, DATA_VMA, 16, 0)
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 91u32).unwrap(),
            Instruction::with2(Code::Mov_r64_imm64, Register::RDI, DATA_VMA).unwrap(),
            Instruction::with2(Code::Mov_r32_imm32, Register::ESI, 16u32).unwrap(),
            Instruction::with2(Code::Xor_r32_rm32, Register::EDX, Register::EDX).unwrap(),
            Instruction::with(Code::Syscall),
            // _lwp_getprivate (#316) -> 0x2222_3333
            Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 316u32).unwrap(),
            Instruction::with(Code::Syscall),
            Instruction::with(Code::Retnq),
        ];
        let nbsd_text = encode_insns(TEXT_VMA, &nbsd_insns);
        let nbsd_elf = build_minimal_elf64(62, 0, Some(b"NetBSD"), &nbsd_text, &[0u8; 64]);
        let nbsd_obj = crate::model::Obj::parse("netbsd64", &nbsd_elf).expect("parse NetBSD");
        let nbsd_ctx = super::super::context_with(&nbsd_obj, Box::new(|_| None), Vec::new());
        let mut nm = Machine::with_libraries(&nbsd_obj, &nbsd_ctx, Vec::new()).expect("machine");
        assert_eq!(nm.elf_os, ElfOs::NetBsd);
        let nres = nm.call(TEXT_VMA, &[]);
        assert_eq!(nres.stop, None, "NetBSD syscalls failed: {nres:?}");
        assert_eq!(nres.ret_int, 0x2222_3333);
        let rnd = nm.read(DATA_VMA, 16).unwrap();
        assert!(rnd.iter().any(|&b| b != 0), "NetBSD getrandom should fill non-zero bytes");
    }

    #[test]
    fn bsd_libc_stubs_sysconf_uname_errno_and_string_helpers() {
        let elf = build_minimal_elf64(62, 9, None, &[0xc3], &[0u8; 64]);
        let obj = crate::model::Obj::parse("fbsd_libc", &elf).expect("parse FreeBSD ELF64");
        let ctx = super::super::context_with(&obj, Box::new(|_| None), Vec::new());
        let mut m = Machine::with_libraries(&obj, &ctx, Vec::new()).expect("machine");

        // sysconf(_SC_PAGESIZE = 47 on FreeBSD) -> 4096
        let t_sysconf = m.thunk("sysconf");
        assert_eq!(m.call(t_sysconf, &[Arg::Int(47)]).ret_int, 4096);
        assert_eq!(m.call(t_sysconf, &[Arg::Int(58)]).ret_int, 1);

        // uname(buf) -> FreeBSD 5x256 layout: sysname @ +0, machine @ +1024
        let uname_buf = m.alloc(1280).unwrap();
        let t_uname = m.thunk("uname");
        assert_eq!(m.call(t_uname, &[Arg::Int(uname_buf as i64)]).ret_int, 0);
        assert_eq!(&m.read(uname_buf, 8).unwrap(), b"FreeBSD\0");
        assert_eq!(&m.read(uname_buf + 1024, 6).unwrap(), b"amd64\0");

        // strlcpy + strlcat
        let dst = m.alloc(16).unwrap();
        let src1 = m.alloc(16).unwrap();
        let src2 = m.alloc(16).unwrap();
        m.write(src1, b"Free\0").unwrap();
        m.write(src2, b"BSD!\0").unwrap();
        let t_strlcpy = m.thunk("strlcpy");
        let t_strlcat = m.thunk("strlcat");
        assert_eq!(m.call(t_strlcpy, &[Arg::Int(dst as i64), Arg::Int(src1 as i64), Arg::Int(16)]).ret_int, 4);
        assert_eq!(m.call(t_strlcat, &[Arg::Int(dst as i64), Arg::Int(src2 as i64), Arg::Int(16)]).ret_int, 8);
        assert_eq!(&m.read(dst, 9).unwrap(), b"FreeBSD!\0");

        // explicit_bzero + timingsafe_memcmp + arc4random_uniform + __error
        let t_bzero = m.thunk("explicit_bzero");
        m.call(t_bzero, &[Arg::Int(dst as i64), Arg::Int(9)]);
        assert_eq!(m.read(dst, 9).unwrap(), vec![0u8; 9]);

        let t_ts = m.thunk("timingsafe_memcmp");
        assert_eq!(m.call(t_ts, &[Arg::Int(src1 as i64), Arg::Int(src1 as i64), Arg::Int(4)]).ret_int, 0);
        assert_ne!(m.call(t_ts, &[Arg::Int(src1 as i64), Arg::Int(src2 as i64), Arg::Int(4)]).ret_int, 0);

        let t_rand = m.thunk("arc4random_uniform");
        assert!(m.call(t_rand, &[Arg::Int(50)]).ret_int < 50);

        let t_err = m.thunk("__error");
        let eptr = m.call(t_err, &[]).ret_int;
        assert_ne!(eptr, 0);
        assert_eq!(m.read_uint(eptr, 4).unwrap(), 0);

        // strcasecmp / strncasecmp + sysctlbyname("hw.pagesizes" / "kern.usrstack") + __tls_get_addr
        let t_sc = m.thunk("strcasecmp");
        let t_snc = m.thunk("strncasecmp");
        let s_lo = m.alloc(16).unwrap();
        let s_hi = m.alloc(16).unwrap();
        m.write(s_lo, b"freebsd\0").unwrap();
        m.write(s_hi, b"FREEBSD!\0").unwrap();
        assert_eq!(m.call(t_snc, &[Arg::Int(s_lo as i64), Arg::Int(s_hi as i64), Arg::Int(7)]).ret_int, 0);
        assert_ne!(m.call(t_sc, &[Arg::Int(s_lo as i64), Arg::Int(s_hi as i64)]).ret_int, 0);

        let t_sbn = m.thunk("sysctlbyname");
        let name_ps = m.alloc(32).unwrap();
        let old_buf = m.alloc(32).unwrap();
        let old_len = m.alloc(8).unwrap();
        m.write(name_ps, b"hw.pagesizes\0").unwrap();
        m.write_uint(old_len, 16, 8).unwrap();
        assert_eq!(
            m.call(t_sbn, &[Arg::Int(name_ps as i64), Arg::Int(old_buf as i64), Arg::Int(old_len as i64), Arg::Int(0), Arg::Int(0)]).ret_int,
            0
        );
        assert_eq!(m.read_uint(old_buf, 8).unwrap(), 4096);

        let t_tls = m.thunk("__tls_get_addr");
        let ti = m.alloc(16).unwrap();
        m.write_uint(ti, 1, 8).unwrap();
        m.write_uint(ti + 8, 0x20, 8).unwrap();
        let tls_a = m.call(t_tls, &[Arg::Int(ti as i64)]).ret_int;
        let tls_b = m.call(t_tls, &[Arg::Int(ti as i64)]).ret_int;
        assert_ne!(tls_a, 0);
        assert_eq!(tls_a, tls_b);
    }

    #[test]
    fn x86_64_wrfsbase_and_rdfsbase_update_fs_base() {
        // wrfsbase rdi (f3 48 0f ae d7); rdfsbase rax (f3 48 0f ae c0); ret (c3)
        let text: &[u8] = &[
            0xf3, 0x48, 0x0f, 0xae, 0xd7, // wrfsbase rdi
            0xf3, 0x48, 0x0f, 0xae, 0xc0, // rdfsbase rax
            0xc3,                         // ret
        ];
        let elf = build_minimal_elf64(62, 9, None, text, &[0u8; 16]);
        let obj = crate::model::Obj::parse("fsgsbase", &elf).expect("parse ELF");
        let ctx = super::super::context_with(&obj, Box::new(|_| None), Vec::new());
        let mut m = Machine::with_libraries(&obj, &ctx, Vec::new()).expect("machine");
        let r = m.call(0x40_1000, &[Arg::Int(0x1234_5678_9abc)]);
        assert_eq!(r.stop, None, "FSGSBASE failed: {r:?}");
        assert_eq!(r.ret_int, 0x1234_5678_9abc);
        assert_eq!(m.fs_base, 0x1234_5678_9abc);
    }

    #[test]
    fn riscv64_emulates_rvc_m_a_d_and_linux_syscalls() {
        let mut text = Vec::new();
        // Function 1 at 0x40_1000: sum_rvc(int n) -> 1+2+...+n using RVC
        //   c.mv a1, a0     (0x85aa)
        //   c.li a0, 0      (0x4501)
        // loop (0x40_1004):
        //   c.beqz a1, +8   (0xc581 -> 0x40_100c)
        //   c.add a0, a1    (0x952e)
        //   c.addi a1, -1   (0x15fd)
        //   c.j -6          (0xbfed -> 0x40_1004)
        // done (0x40_100c):
        //   c.ret           (0x8082)
        text.extend_from_slice(&0x85aau16.to_le_bytes());
        text.extend_from_slice(&0x4501u16.to_le_bytes());
        text.extend_from_slice(&0xc581u16.to_le_bytes());
        text.extend_from_slice(&0x952eu16.to_le_bytes());
        text.extend_from_slice(&0x15fdu16.to_le_bytes());
        text.extend_from_slice(&0xbfedu16.to_le_bytes());
        text.extend_from_slice(&0x8082u16.to_le_bytes());
        while text.len() < 0x20 {
            text.extend_from_slice(&0x0001u16.to_le_bytes());
        }

        // Function 2 at 0x40_1020: amoadd.w a0, a1, (a0); c.ret
        //   amoadd.w rd=a0(10), rs2=a1(11), (rs1=a0(10)):
        //   funct5=0, aq=0, rl=0, rs2=11, rs1=10, funct3=2, rd=10, op=0x2f
        let amoadd_w: u32 = (11 << 20) | (10 << 15) | (2 << 12) | (10 << 7) | 0x2f;
        text.extend_from_slice(&amoadd_w.to_le_bytes());
        text.extend_from_slice(&0x8082u16.to_le_bytes());
        while text.len() < 0x30 {
            text.extend_from_slice(&0x0001u16.to_le_bytes());
        }

        // Function 3 at 0x40_1030: fmul.d fa0, fa0, fa1; fadd.d fa0, fa0, fa1; c.ret
        let fmul_d: u32 = (0x09 << 25) | (11 << 20) | (10 << 15) | (7 << 12) | (10 << 7) | 0x53;
        let fadd_d: u32 = (0x01 << 25) | (11 << 20) | (10 << 15) | (7 << 12) | (10 << 7) | 0x53;
        text.extend_from_slice(&fmul_d.to_le_bytes());
        text.extend_from_slice(&fadd_d.to_le_bytes());
        text.extend_from_slice(&0x8082u16.to_le_bytes());
        while text.len() < 0x40 {
            text.extend_from_slice(&0x0001u16.to_le_bytes());
        }

        // Function 4 at 0x40_1040: div a2, a0, a1; rem a3, a0, a1; add a0, a2, a3; c.ret
        //   When a1 == 0: div -> -1, rem -> a0, sum -> a0 - 1.
        let div_ins: u32 = (1 << 25) | (11 << 20) | (10 << 15) | (4 << 12) | (12 << 7) | 0x33;
        let rem_ins: u32 = (1 << 25) | (11 << 20) | (10 << 15) | (6 << 12) | (13 << 7) | 0x33;
        let add_ins: u32 = (13 << 20) | (12 << 15) | (10 << 7) | 0x33;
        text.extend_from_slice(&div_ins.to_le_bytes());
        text.extend_from_slice(&rem_ins.to_le_bytes());
        text.extend_from_slice(&add_ins.to_le_bytes());
        text.extend_from_slice(&0x8082u16.to_le_bytes());
        while text.len() < 0x60 {
            text.extend_from_slice(&0x0001u16.to_le_bytes());
        }

        // Function 5 at 0x40_1060: Linux write(1, a0, 6) + exit_group(42)
        //   mv a1, a0        (0x85aa)
        //   li a0, 1         (0x4505)
        //   li a2, 6         (0x4619)
        //   addi a7, zero, 64 (0x0400_0893)
        //   ecall            (0x0000_0073)
        //   addi a0, zero, 42 (0x02a0_0513)
        //   addi a7, zero, 94 (0x05e0_0893)
        //   ecall            (0x0000_0073)
        text.extend_from_slice(&0x85aau16.to_le_bytes());
        text.extend_from_slice(&0x4505u16.to_le_bytes());
        text.extend_from_slice(&0x4619u16.to_le_bytes());
        text.extend_from_slice(&0x0400_0893u32.to_le_bytes());
        text.extend_from_slice(&0x0000_0073u32.to_le_bytes());
        text.extend_from_slice(&0x02a0_0513u32.to_le_bytes());
        text.extend_from_slice(&0x05e0_0893u32.to_le_bytes());
        text.extend_from_slice(&0x0000_0073u32.to_le_bytes());

        let elf = build_minimal_elf64(243, 0, None, &text, b"hi_rv\n\0\0\0\0\0\0\0\0\0\0");
        let obj = crate::model::Obj::parse("rv64_emu", &elf).expect("parse rv64 ELF");
        let ctx = super::super::context_with(&obj, Box::new(|_| None), Vec::new());
        let mut m = Machine::with_libraries(&obj, &ctx, Vec::new()).expect("machine");

        let r1 = m.call(0x40_1000, &[Arg::Int(10)]);
        assert_eq!(r1.stop, None, "sum_rvc failed: {r1:?}");
        assert_eq!(r1.ret_int, 55);

        let slot = m.alloc(8).unwrap();
        m.write_uint(slot, 100, 4).unwrap();
        let r2 = m.call(0x40_1020, &[Arg::Int(slot as i64), Arg::Int(23)]);
        assert_eq!(r2.stop, None, "amoadd.w failed: {r2:?}");
        assert_eq!(r2.ret_int, 100, "amoadd.w must return pre-store value");
        assert_eq!(m.read_uint(slot, 4).unwrap(), 123);

        let r3 = m.call(0x40_1030, &[Arg::Double(3.5), Arg::Double(2.0)]);
        assert_eq!(r3.stop, None, "fadd/fmul failed: {r3:?}");
        assert_eq!(r3.ret_float, Some(9.0));

        let r4 = m.call(0x40_1040, &[Arg::Int(50), Arg::Int(0)]);
        assert_eq!(r4.stop, None, "div/rem by zero must not trap: {r4:?}");
        assert_eq!(r4.ret_int, 49);

        let msg = m.alloc(16).unwrap();
        m.write(msg, b"hi_rv\n").unwrap();
        let r5 = m.call(0x40_1060, &[Arg::Int(msg as i64)]);
        assert_eq!(r5.stop, None, "syscalls failed: {r5:?}");
        assert_eq!(r5.exit, Some(42));
        assert_eq!(m.output, "hi_rv\n");

        // State/register inspection and set_named
        assert!(m.set_named("a3", 0xdeadbeef));
        assert!(!m.set_named("zero", 99));
        let st = m.state(0x40_1000);
        assert!(st["flags"].is_null());
        assert_eq!(st["registers"][0]["name"], "zero");
        assert_eq!(st["registers"][13]["value"], 0xdeadbeefu64);
    }

    #[test]
    fn riscv32_emulates_args_floats_and_64bit_return() {
        // Minimal 32-bit EM_RISCV ELF with two functions:
        // 0x40_1000: add a0, a0, a1; addi a1, a1, 1; c.ret  (returns 64-bit pair a0:a1)
        // 0x40_1010: fadd.s fa0, fa0, fa1; c.ret
        let mut text = Vec::new();
        let add_ins: u32 = (11 << 20) | (10 << 15) | (10 << 7) | 0x33;
        let addi_ins: u32 = (1 << 20) | (11 << 15) | (11 << 7) | 0x13;
        text.extend_from_slice(&add_ins.to_le_bytes());
        text.extend_from_slice(&addi_ins.to_le_bytes());
        text.extend_from_slice(&0x8082u16.to_le_bytes());
        while text.len() < 0x10 {
            text.extend_from_slice(&0x0001u16.to_le_bytes());
        }
        let fadd_s: u32 = (11 << 20) | (10 << 15) | (7 << 12) | (10 << 7) | 0x53;
        text.extend_from_slice(&fadd_s.to_le_bytes());
        text.extend_from_slice(&0x8082u16.to_le_bytes());

        let shstrtab: &[u8] = b"\0.text\0.shstrtab\0";
        let text_off = 52u32;
        let shstr_off = (text_off + text.len() as u32 + 3) & !3;
        let shdr_off = (shstr_off + shstrtab.len() as u32 + 3) & !3;
        let mut elf = vec![0u8; shdr_off as usize + 3 * 40];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1; // ELFCLASS32
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..28].copy_from_slice(&0x40_1000u32.to_le_bytes());
        elf[32..36].copy_from_slice(&shdr_off.to_le_bytes());
        elf[36..40].copy_from_slice(&5u32.to_le_bytes()); // RVC | double-float ABI
        elf[40..42].copy_from_slice(&52u16.to_le_bytes());
        elf[46..48].copy_from_slice(&40u16.to_le_bytes());
        elf[48..50].copy_from_slice(&3u16.to_le_bytes());
        elf[50..52].copy_from_slice(&2u16.to_le_bytes());
        elf[text_off as usize..text_off as usize + text.len()].copy_from_slice(&text);
        elf[shstr_off as usize..shstr_off as usize + shstrtab.len()].copy_from_slice(shstrtab);
        let s1 = shdr_off as usize + 40;
        elf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes());
        elf[s1 + 8..s1 + 12].copy_from_slice(&6u32.to_le_bytes());
        elf[s1 + 12..s1 + 16].copy_from_slice(&0x40_1000u32.to_le_bytes());
        elf[s1 + 16..s1 + 20].copy_from_slice(&text_off.to_le_bytes());
        elf[s1 + 20..s1 + 24].copy_from_slice(&(text.len() as u32).to_le_bytes());
        elf[s1 + 32..s1 + 36].copy_from_slice(&2u32.to_le_bytes());
        let s2 = shdr_off as usize + 80;
        elf[s2..s2 + 4].copy_from_slice(&7u32.to_le_bytes());
        elf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes());
        elf[s2 + 16..s2 + 20].copy_from_slice(&shstr_off.to_le_bytes());
        elf[s2 + 20..s2 + 24].copy_from_slice(&(shstrtab.len() as u32).to_le_bytes());
        elf[s2 + 32..s2 + 36].copy_from_slice(&1u32.to_le_bytes());

        let obj = crate::model::Obj::parse("rv32_emu", &elf).expect("parse rv32 ELF");
        let ctx = super::super::context_with(&obj, Box::new(|_| None), Vec::new());
        let mut m = Machine::with_libraries(&obj, &ctx, Vec::new()).expect("machine");

        let r1 = m.call(0x40_1000, &[Arg::Int(10), Arg::Int(20)]);
        assert_eq!(r1.stop, None, "rv32 int failed: {r1:?}");
        assert_eq!(r1.ret_int, 30);
        assert_eq!(r1.ret_hi, Some(21));

        let r2 = m.call(0x40_1010, &[Arg::Float(1.25), Arg::Float(2.5)]);
        assert_eq!(r2.stop, None, "rv32 float failed: {r2:?}");
        assert_eq!(r2.ret_float, Some(3.75));
    }

    #[test]
    fn riscv_emulates_hazard3_and_xthead_vendor_extensions() {
        // RV32 raw binary with Hazard3 `h3.bextmi` + `h3.bextm`:
        // 0x1000: h3.bextmi a0, a0, 8, 5  -> (a0 >> 8) & 0x1f; c.ret
        // 0x1008: h3.bextm  a0, a0, a1, 4 -> (a0 >> a1) & 0xf; c.ret
        let mut h3_code = Vec::new();
        let bextmi: u32 = (4 << 26) | (8 << 20) | (10 << 15) | (4 << 12) | (10 << 7) | 0x0b;
        let bextm: u32 = (3 << 26) | (11 << 20) | (10 << 15) | (10 << 7) | 0x0b;
        h3_code.extend_from_slice(&bextmi.to_le_bytes());
        h3_code.extend_from_slice(&0x8082u16.to_le_bytes());
        h3_code.extend_from_slice(&0x0001u16.to_le_bytes());
        h3_code.extend_from_slice(&bextm.to_le_bytes());
        h3_code.extend_from_slice(&0x8082u16.to_le_bytes());

        let mut h3_obj = crate::model::Obj::raw_binary(
            "h3_raw",
            &h3_code,
            crate::model::Arch::RiscV32,
            "riscv:rv32",
            0x1000,
        );
        h3_obj.sections[0].code = true;
        h3_obj.apply_riscv_ext_options(&["xh3bextm".into()]);
        let h3_ctx = super::super::context_with(&h3_obj, Box::new(|_| None), Vec::new());
        let mut h3_m = Machine::with_libraries(&h3_obj, &h3_ctx, Vec::new()).expect("h3 machine");
        let r1 = h3_m.call(0x1000, &[Arg::Int(0x1234_5678)]);
        assert_eq!(r1.stop, None, "{r1:?}");
        assert_eq!(r1.ret_int, (0x1234_5678u64 >> 8) & 0x1f);
        let r2 = h3_m.call(0x1008, &[Arg::Int(0xdead_beef), Arg::Int(12)]);
        assert_eq!(r2.stop, None, "{r2:?}");
        assert_eq!(r2.ret_int, (0xdead_beefu64 >> 12) & 0xf);

        // RV64 raw binary with T-Head `th.addsl`, `th.extu`, `th.ext`, `th.mveqz`, `th.mula`:
        // 0x2000: th.addsl a0, a0, a1, 3 -> a0 + (a1 << 3); th.extu a0, a0, 11, 4; ret
        // 0x2010: th.mveqz a0, a1, a2    -> (a2 == 0) ? a1 : a0; ret
        // 0x2018: th.mula  a0, a1, a2    -> a0 + a1 * a2; ret
        let mut th_code = Vec::new();
        let th_addsl: u32 = (3 << 25) | (11 << 20) | (10 << 15) | (1 << 12) | (10 << 7) | 0x0b;
        let th_extu: u32 = (11 << 26) | (4 << 20) | (10 << 15) | (3 << 12) | (10 << 7) | 0x0b;
        let th_mveqz: u32 = (0x20 << 25) | (12 << 20) | (11 << 15) | (1 << 12) | (10 << 7) | 0x0b;
        let th_mula: u32 = (0x10 << 25) | (12 << 20) | (11 << 15) | (1 << 12) | (10 << 7) | 0x0b;
        th_code.extend_from_slice(&th_addsl.to_le_bytes());
        th_code.extend_from_slice(&th_extu.to_le_bytes());
        th_code.extend_from_slice(&0x8082u16.to_le_bytes());
        while th_code.len() < 0x10 {
            th_code.extend_from_slice(&0x0001u16.to_le_bytes());
        }
        th_code.extend_from_slice(&th_mveqz.to_le_bytes());
        th_code.extend_from_slice(&0x8082u16.to_le_bytes());
        th_code.extend_from_slice(&0x0001u16.to_le_bytes());
        th_code.extend_from_slice(&th_mula.to_le_bytes());
        th_code.extend_from_slice(&0x8082u16.to_le_bytes());

        let mut th_obj = crate::model::Obj::raw_binary(
            "th_raw",
            &th_code,
            crate::model::Arch::RiscV64,
            "riscv:rv64",
            0x2000,
        );
        th_obj.sections[0].code = true;
        th_obj.apply_riscv_ext_options(&["xthead".into()]);
        let th_ctx = super::super::context_with(&th_obj, Box::new(|_| None), Vec::new());
        let mut th_m = Machine::with_libraries(&th_obj, &th_ctx, Vec::new()).expect("th machine");

        let t1 = th_m.call(0x2000, &[Arg::Int(0x120), Arg::Int(0x45)]);
        assert_eq!(t1.stop, None, "{t1:?}");
        assert_eq!(t1.ret_int, ((0x120u64 + (0x45u64 << 3)) >> 4) & 0xff);

        let t2 = th_m.call(0x2010, &[Arg::Int(111), Arg::Int(222), Arg::Int(0)]);
        assert_eq!(t2.stop, None, "{t2:?}");
        assert_eq!(t2.ret_int, 222);

        let t3 = th_m.call(0x2010, &[Arg::Int(111), Arg::Int(222), Arg::Int(1)]);
        assert_eq!(t3.stop, None, "{t3:?}");
        assert_eq!(t3.ret_int, 111);

        let t4 = th_m.call(0x2018, &[Arg::Int(10), Arg::Int(6), Arg::Int(7)]);
        assert_eq!(t4.stop, None, "{t4:?}");
        assert_eq!(t4.ret_int, 52);
    }
}
