//! Which functions are the program's own, which a library's and which the
//! compiler's.

use super::*;

/// Where a function of the binary came from, as far as its code and the
/// binary's tables say (change 504): the program's own, library code linked
/// in (its code one of a signature set's that come with Kire), or code the
/// compiler made (MSVC's funclets: catch and `__finally` blocks, filters,
/// unwinding, compiled as functions of their own; 32-bit MSVC's stubs that
/// name a function's exception tables for the runtime). A whole-program
/// export leaves the last two out (`export-c --all` keeps them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Program,
    Library,
    Compiler,
}

impl Origin {
    /// The word for it: `program`, `library`, `compiler`.
    pub fn word(self) -> &'static str {
        match self {
            Origin::Program => "program",
            Origin::Library => "library",
            Origin::Compiler => "compiler",
        }
    }
}

/// `Origin` of each of `funcs` (address, its code's signature), with why.
/// `callees`: the functions each calls or jumps to (change 509: with the
/// layout, they decide library code no set names, and set matches that are
/// the program's own code with the same instructions).
pub fn origins(
    obj: &Obj,
    ctx: &Ctx,
    funcs: &[(u64, Option<u64>)],
    callees: &HashMap<u64, Vec<u64>>,
) -> HashMap<u64, (Origin, String)> {
    let mut out: HashMap<u64, (Origin, String)> = HashMap::default();
    let starts: crate::hmap::HashSet<u64> = funcs.iter().map(|f| f.0).collect();
    let name = |a: u64| (ctx.name_at)(a).unwrap_or_else(|| format!("sub_{a:x}"));
    for e in ctx.eh.iter() {
        // A funclet: its tables name the function it belongs to.
        if let Some(p) = e.parent
            && starts.contains(&e.start)
        {
            let role = e.role.clone().unwrap_or_else(|| "funclet".into());
            out.insert(e.start, (Origin::Compiler, format!("{role} of {}", name(p))));
        }
        // 32-bit MSVC: the stub a prologue registers (`mov eax, FuncInfo;
        // jmp __CxxFrameHandler3`), when it is a function of its own.
        if !obj.bits64
            && obj.arch == crate::model::Arch::X86
            && let Some(h) = e.handler
            && starts.contains(&h)
            && h != e.start
            && matches!(e.scheme, crate::eh::Scheme::Cxx3)
        {
            out.entry(h)
                .or_insert((Origin::Compiler, format!("the exception tables' stub of {}", name(e.start))));
        }
    }
    let (arch, os) = crate::sigs::target_of(obj);
    let known = crate::sigs::shipped(arch, os);
    for &(a, sig) in funcs {
        if out.contains_key(&a) {
            continue;
        }
        if let Some(s) = sig
            && let Some(n) = known.get(&s)
        {
            let what = match n {
                Some(n) => format!("library code ({n})"),
                None => "library code (one of several functions with this code)".to_string(),
            };
            out.insert(a, (Origin::Library, what));
        }
    }
    library_region(obj, funcs, callees, &mut out);
    startup(obj, ctx, funcs, &mut out);
    out
}

/// MSVC's linker lays out the object files of the program first and those
/// of the libraries after (change 509): the end of the code where set
/// matches are most of the functions is the C library and runtime linked in,
/// the functions there no set names (another toolset's version, code a set
/// misses) too. Outside it, a match whose code calls or jumps to a function
/// of the program's is the program's own with the same instructions (SDL's
/// `SDL_snprintf` as `_snprintf`; its dynamic API's `_DEFAULT` stubs as
/// `longjmp`), as are the matches calling it, in turn.
/// `KIRE_LIBRARY_REGION_OFF`.
pub(super) fn library_region(
    obj: &Obj,
    funcs: &[(u64, Option<u64>)],
    callees: &HashMap<u64, Vec<u64>>,
    out: &mut HashMap<u64, (Origin, String)>,
) {
    if !msvc_linked(obj.data) && !gnu_linked(obj) {
        return;
    }
    let order: Vec<u64> = funcs
        .iter()
        .map(|f| f.0)
        .filter(|a| !matches!(out.get(a), Some((Origin::Compiler, _))))
        .collect();
    let matched: HashSet<u64> = out.iter().filter(|(_, (o, _))| *o == Origin::Library).map(|(a, _)| *a).collect();
    let compiler: HashSet<u64> = out.iter().filter(|(_, (o, _))| *o == Origin::Compiler).map(|(a, _)| *a).collect();
    let bounded = !msvc_linked(obj.data);
    let (range, wrong) = library_region_of(&order, &matched, &compiler, callees, bounded);
    for a in wrong {
        out.remove(&a);
    }
    if let Some((start, end)) = range {
        for &a in order.iter().filter(|a| **a >= start && **a <= end) {
            out.entry(a)
                .or_insert((Origin::Library, "library code (with the C library and runtime linked in, after the program's code)".into()));
        }
        // GNU-linked: after the region's start, a function only library
        // code calls (MinGW's `mbrtowc`, `_lock_file` after the last match,
        // before `main` and the `.cold` parts; change 515).
        if bounded {
            let mut callers: HashMap<u64, Vec<u64>> = HashMap::default();
            for (a, cs) in callees {
                for c in cs {
                    if c != a {
                        callers.entry(*c).or_default().push(*a);
                    }
                }
            }
            loop {
                let more: Vec<u64> = order
                    .iter()
                    .copied()
                    .filter(|a| *a >= start && !out.contains_key(a))
                    .filter(|a| {
                        callers.get(a).is_some_and(|cs| {
                            !cs.is_empty() && cs.iter().all(|c| matches!(out.get(c), Some((Origin::Library, _))))
                        })
                    })
                    .collect();
                if more.is_empty() {
                    break;
                }
                for a in more {
                    out.insert(a, (Origin::Library, "library code (only library code calls it)".into()));
                }
            }
        }
    }
}

/// Whether a file was linked by GNU ld (or a linker laying it out alike:
/// lld, gold): an executable or shared ELF file, or a PE file without
/// MSVC's Rich header (MinGW's), and `KIRE_GNU_LAYOUT_OFF` isn't set
/// (change 515). Its libraries' objects come after the program's too; the
/// C runtime's start-up objects first.
pub fn gnu_linked(obj: &Obj) -> bool {
    !crate::switches::on("KIRE_LIBRARY_REGION_OFF")
        && !crate::switches::on("KIRE_GNU_LAYOUT_OFF")
        && !obj.relocatable
        && (obj.is_elf() || (obj.format_name.starts_with("pe") && crate::build::rich_header(obj.data).is_empty()))
}

/// The C runtime's start-up code in a GNU-linked file (change 515), which
/// no signature set names (crt1's, crtstuff's, MinGW's crtexe): in ELF,
/// the entry point, the four functions crtstuff puts in front of the
/// program (`name_crt` names them in a stripped file), and the code in
/// `.init`, `.fini` and the linker's call stubs (`.plt`, MIPS's
/// `.MIPS.stubs`); in a PE file, the functions from the start of the code
/// up to the entry point (MinGW's `pre_c_init` ... `mainCRTStartup`), when
/// it is among the first 16. Library code, as `export-c` leaves it out.
pub(super) fn startup(obj: &Obj, ctx: &Ctx, funcs: &[(u64, Option<u64>)], out: &mut HashMap<u64, (Origin, String)>) {
    if !gnu_linked(obj) {
        return;
    }
    let mut entry = obj.file.as_ref().map(object::Object::entry).unwrap_or(0);
    if obj.arch == crate::model::Arch::Arm {
        entry &= !1;
    }
    let mut order: Vec<u64> = funcs.iter().map(|f| f.0).collect();
    order.sort_unstable();
    let why = "library code (the C runtime's start-up)";
    if obj.is_elf() {
        const CRT: &[&str] = &["deregister_tm_clones", "register_tm_clones", "__do_global_dtors_aux", "frame_dummy", "_start", "__start", "_init", "_fini"];
        const STUBS: &[&str] = &[".init", ".fini", ".plt", ".plt.sec", ".plt.got", ".iplt", ".MIPS.stubs"];
        for &a in &order {
            let name_at = (ctx.name_at)(a);
            if name_at.as_deref().is_some_and(|n| {
                n.starts_with("__riscv_save_") || n.starts_with("__riscv_restore_")
            }) {
                out.insert(a, (Origin::Compiler, "compiler save/restore millicode".into()));
                continue;
            }
            let named = name_at.is_some_and(|n| CRT.contains(&n.as_str()));
            let section = obj
                .sections
                .iter()
                .find(|s| s.code && a >= s.vma && a < s.vma + s.size)
                .is_some_and(|s| STUBS.contains(&s.name.as_str()));
            if (named || a == entry || section) && !matches!(out.get(&a), Some((Origin::Compiler, _))) {
                out.insert(a, (Origin::Library, why.into()));
            }
        }
        return;
    }
    let Some(i) = order.iter().position(|a| *a == entry) else { return };
    if i >= 16 {
        return;
    }
    let first = obj.sections.iter().find(|s| s.code && entry >= s.vma && entry < s.vma + s.size);
    for &a in &order[..=i] {
        if first.is_some_and(|s| a >= s.vma) && !matches!(out.get(&a), Some((Origin::Compiler, _))) {
            out.insert(a, (Origin::Library, why.into()));
        }
    }
}

/// Whether a file's linker was MSVC's (it writes a Rich header), and
/// `library_region` is on.
pub fn msvc_linked(data: &[u8]) -> bool {
    !crate::switches::on("KIRE_LIBRARY_REGION_OFF") && !crate::build::rich_header(data).is_empty()
}

/// `library_region`'s work, on addresses: of the functions `addrs` (but
/// the compiler's), those a signature set matched, those the compiler made,
/// and who calls whom, where the library region is (first and last
/// address), and the matches that are the program's own code. The region:
/// the suffix by address with the most matches, less a quarter for each
/// function that isn't one; with `bounded` (a GNU-linked file, change
/// 515), the stretch anywhere with the most, so what follows the libraries
/// stays the program's (GCC's `main` in `.text.startup`, the `.cold` parts
/// in `.text.unlikely`, which MinGW's ld puts last). It needs 20 matches.
pub fn library_region_of(
    addrs: &[u64],
    matched: &HashSet<u64>,
    compiler: &HashSet<u64>,
    callees: &HashMap<u64, Vec<u64>>,
    bounded: bool,
) -> (Option<(u64, u64)>, HashSet<u64>) {
    let mut order: Vec<u64> = addrs.iter().copied().filter(|a| !compiler.contains(a)).collect();
    order.sort_unstable();
    order.dedup();
    let score = |a: &u64| if matched.contains(a) { 1.0 } else { -0.25 };
    let mut range: Option<(u64, u64)> = None;
    if bounded {
        // (The stretch with the highest sum: Kadane's.)
        let (mut best, mut acc, mut from) = (0.0f64, 0.0f64, 0usize);
        for (i, a) in order.iter().enumerate() {
            if acc <= 0.0 {
                acc = 0.0;
                from = i;
            }
            acc += score(a);
            if acc > best {
                best = acc;
                range = Some((order[from], *a));
            }
        }
    } else {
        let (mut best, mut acc) = (0.0f64, 0.0f64);
        for a in order.iter().rev() {
            acc += score(a);
            if acc > best {
                best = acc;
                range = Some((*a, u64::MAX));
            }
        }
    }
    if let Some((s, e)) = range
        && order.iter().filter(|a| **a >= s && **a <= e && matched.contains(*a)).count() < 20
    {
        range = None;
    }
    let region = |a: u64| range.is_some_and(|(s, e)| a >= s && a <= e);
    let mut wrong: HashSet<u64> = HashSet::default();
    loop {
        let more: Vec<u64> = order
            .iter()
            .copied()
            .filter(|&a| !region(a) && matched.contains(&a) && !wrong.contains(&a))
            .filter(|a| {
                callees.get(a).is_some_and(|cs| {
                    cs.iter().any(|c| {
                        *c != *a && !region(*c) && !compiler.contains(c) && (!matched.contains(c) || wrong.contains(c))
                    })
                })
            })
            .collect();
        if more.is_empty() {
            break;
        }
        wrong.extend(more);
    }
    (range, wrong)
}
