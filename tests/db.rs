//! Tests for `kire db`: projects built from the fixtures, with
//! `--sysroot` pointing at a directory without system libraries so the
//! results don't depend on the machine running the tests.

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Spawn `kire` with `KIRE_THREADS` capped (unless already set) so parallel
/// `cargo test` runs don't oversubscribe cores by N*N threads.
fn kire_cmd() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_kire"));
    if std::env::var_os("KIRE_THREADS").is_none() {
        c.env("KIRE_THREADS", "2");
    }
    c
}

/// A fresh scratch directory with an empty `sysroot` inside.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kire-db-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sysroot")).unwrap();
    dir
}

struct Project {
    dir: PathBuf,
    db: PathBuf,
}

impl Project {
    fn new(name: &str) -> Project {
        let dir = scratch(name);
        let db = dir.join("project.db");
        Project { dir, db }
    }

    /// Run `kire db PROJECT args...`; returns (success, stdout, stderr).
    fn try_run(&self, args: &[&str]) -> (bool, String, String) {
        self.try_run_env(args, &[])
    }

    /// `try_run` with environment variables set (a switch).
    fn try_run_env(&self, args: &[&str], env: &[(&str, &str)]) -> (bool, String, String) {
        let out = kire_cmd()
            .arg("db")
            .arg(&self.db)
            .args(args)
            .envs(env.iter().copied())
            .output()
            .expect("run kire");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn run(&self, args: &[&str]) -> String {
        let (ok, stdout, stderr) = self.try_run(args);
        assert!(ok, "db {args:?} failed: {stderr}\n{stdout}");
        stdout
    }

    fn sysroot(&self) -> String {
        self.dir.join("sysroot").to_string_lossy().into_owned()
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fx(rel: &str) -> String {
    fixtures().join(rel).to_string_lossy().into_owned()
}

fn assert_has(text: &str, needle: &str) {
    assert!(text.contains(needle), "expected {needle:?} in:\n{text}");
}

/// The cell of a single-value `sql` result.
fn scalar(p: &Project, query: &str) -> String {
    let out = p.run(&["sql", query]);
    out.lines().nth(1).unwrap_or_default().to_string()
}

#[test]
fn system_libraries_added_with_exports_only() {
    // core.dll in the (fake) Windows directory: a system library, added
    // with its exports only, its own libraries not followed; imports from
    // it still resolved. Progress on standard error as it goes.
    for full in [false, true] {
        let p = Project::new(if full { "sysfull" } else { "syslight" });
        let sysroot = p.sysroot();
        let win = Path::new(&sysroot).join("Windows/System32");
        std::fs::create_dir_all(&win).unwrap();
        std::fs::copy(fixtures().join("dbapp/lib/core.dll"), win.join("core.dll")).unwrap();
        let mut args = vec!["add", "--sysroot", &sysroot];
        if full {
            args.push("--system-libraries");
        }
        let app = fx("dbapp/app.exe");
        args.push(&app);
        let (ok, out, err) = p.try_run(&args);
        assert!(ok, "{err}\n{out}");
        assert_has(&err, "level 1: 1 file to analyse");
        assert_has(&err, "[1/1] ");
        let core_functions = scalar(
            &p,
            "SELECT COUNT(*) FROM functions f JOIN binaries b ON b.id = f.binary_id WHERE lower(b.name) = 'core.dll'",
        );
        if full {
            assert!(!err.contains("system library: exports only"), "{err}");
            assert!(!out.contains("system librar"), "{out}");
            assert_ne!(core_functions, "0", "{out}");
        } else {
            assert_has(&err, "core.dll, system library: exports only");
            assert_has(&out, "1 system library added with its exports only");
            assert_eq!(core_functions, "0", "{out}");
        }
        let imports = p.run(&["imports", "app.exe"]);
        assert!(imports.contains("core.dll!"), "{imports}");
        // The bytes of what was added are kept in the project, the
        // exports-only system library's aren't.
        let kept = |name: &str| {
            scalar(
                &p,
                &format!(
                    "SELECT COUNT(*) FROM binary_files k JOIN binaries b ON b.sha256 = k.sha256 WHERE lower(b.name) = '{name}'"
                ),
            )
        };
        assert_eq!(kept("app.exe"), "1", "{out}");
        assert_eq!(kept("core.dll"), if full { "1" } else { "0" }, "{out}");
    }
}

#[test]
fn libraries_loaded_by_name_at_run_time() {
    use serde_json::json;
    // main.exe loads helper.dll with LoadLibraryA("helper.dll") (no
    // import): added with it, as a dependency loaded at run time;
    // absent_plugin.dll, also loaded by name, isn't there: said on one
    // line, not as an error. --no-run-time-libraries keeps them as
    // dependencies but doesn't add them.
    let p = Project::new("runtime");
    let out = p.run(&["add", &fx("rtload/main.exe")]);
    assert_has(
        &out,
        "helper.dll (shared-library pei-i386, i386, needed by main.exe, by name at run time)",
    );
    assert_has(
        &out,
        "loaded by name at run time, not found: absent_plugin.dll",
    );
    assert!(!out.contains("! absent_plugin.dll"), "{out}");
    let info = p.run(&["info", "main.exe"]);
    assert_has(&info, "helper.dll [loaded by name at run time] => ");
    assert_has(
        &info,
        "absent_plugin.dll [loaded by name at run time] => not found",
    );
    let q = Project::new("runtimeoff");
    let out = q.run(&["add", "--no-run-time-libraries", &fx("rtload/main.exe")]);
    assert!(!out.contains("helper.dll ("), "{out}");
    // (kernel32.dll is found on Windows: only helper.dll is left out.)
    assert_eq!(
        scalar(
            &q,
            "SELECT COUNT(*) FROM binaries WHERE lower(name) = 'helper.dll'"
        ),
        "0"
    );
    assert_eq!(
        scalar(
            &q,
            "SELECT COUNT(*) FROM dependencies WHERE kind = 'run-time'"
        ),
        "2"
    );
    // --run-time-max-mb: one larger isn't analysed, said on one line
    // (helper.dll is under a megabyte: with 0, larger; with 1, not).
    let big = Project::new("runtimebig");
    let out = big.run(&["add", "--run-time-max-mb", "0", &fx("rtload/main.exe")]);
    assert_has(
        &out,
        "loaded by name at run time, larger than --run-time-max-mb, not analysed: helper.dll (0 MB)",
    );
    assert!(!out.contains("helper.dll (shared-library"), "{out}");
    assert_eq!(
        scalar(&big, "SELECT COUNT(*) FROM binaries WHERE lower(name) = 'helper.dll'"),
        "0"
    );
    let small = Project::new("runtimesmall");
    let out = small.run(&["add", "--run-time-max-mb", "1", &fx("rtload/main.exe")]);
    assert_has(
        &out,
        "helper.dll (shared-library pei-i386, i386, needed by main.exe, by name at run time)",
    );
    // MCP: the same, and off with run_time_libraries false.
    let m = Project::new("runtimemcp");
    let r = mcp(
        &m,
        &[],
        &[tool(
            1,
            "add_binaries",
            json!({ "paths": [fx("rtload/main.exe")], "run_time_libraries": false }),
        )],
    );
    let t = r[&1]["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        t.contains("main.exe (") && !t.contains("helper.dll ("),
        "{t}"
    );
}

#[test]
fn pe_dependencies_forwarders_and_ordinals() {
    let p = Project::new("pe");
    let sysroot = p.sysroot();

    // core.dll is in lib/, which is not searched without -L.
    let out = p.run(&["add", "--sysroot", &sysroot, &fx("dbapp/app.exe")]);
    assert_has(&out, "+ ");
    assert_has(&out, "! core.dll not found (needed)");
    assert_has(&out, "! kernel32.dll not found (needed)");
    assert_has(&out, "2 added, 0 updated, 0 unchanged");

    // Adding again with -L finds it; the unchanged files are not re-analysed.
    let out = p.run(&[
        "add",
        "--sysroot",
        &sysroot,
        "-L",
        &fx("dbapp/lib"),
        &fx("dbapp/app.exe"),
    ]);
    assert_has(&out, "1 added, 0 updated, 2 unchanged");
    assert_has(
        &out,
        "linked 3/4 dependencies to binaries in the project (1 API sets not counted), resolved 5/8 imports",
    );

    let deps = p.run(&["deps", "app.exe"]);
    assert_has(&deps, "+-- util.dll => ");
    assert_has(&deps, "|   \\-- core.dll => ");
    assert_has(&deps, "+-- core.dll => ");
    assert_has(&deps, "(see above)");
    assert_has(&deps, "+-- kernel32.dll => not found");
    assert_has(
        &deps,
        "\\-- api-ms-win-core-processthreads-l1-1-0.dll (API set)",
    );

    let imports = p.run(&["imports", "app.exe"]);
    // util_add is a forwarder to core.core_add: followed to core.dll.
    assert!(
        imports
            .lines()
            .any(|l| l.contains("util_add") && l.contains("core.dll!core_add @ ")),
        "{imports}"
    );
    assert!(
        imports
            .lines()
            .any(|l| l.contains("util_twice") && l.contains("util.dll!util_twice @ ")),
        "{imports}"
    );
    // Imported by ordinal 7, exported by ordinal only.
    assert!(
        imports
            .lines()
            .any(|l| l.contains("#7") && l.contains("core.dll!#7 @ ")),
        "{imports}"
    );
    assert!(
        imports
            .lines()
            .any(|l| l.contains("core_gone") && l.contains("UNRESOLVED")),
        "{imports}"
    );

    let unresolved = p.run(&["unresolved"]);
    assert_has(&unresolved, "library  kernel32.dll => not found");
    assert_has(&unresolved, "symbol   core_gone  (from core.dll)");
    assert_has(
        &unresolved,
        "symbols  1 from kernel32.dll (library not in project)",
    );
    assert_has(&unresolved, "1 missing libraries, 2 unresolved imports");
    assert_has(&unresolved, "1 imports from API sets");

    let exports = p.run(&["exports", "util.dll"]);
    assert_has(&exports, "util_add -> core.core_add");

    let rdeps = p.run(&["rdeps", "core.dll"]);
    assert_has(&rdeps, "util.dll  (direct)");
    assert_has(&rdeps, "app.exe  (direct)");

    let sym = p.run(&["symbol", "core_*"]);
    assert_has(&sym, "Defined in:");
    assert_has(&sym, "Imported by:");
    assert_has(&sym, "core_mul");

    assert_eq!(
        scalar(&p, "SELECT kind FROM binaries WHERE name = 'core.dll'"),
        "shared-library"
    );
    assert_eq!(
        scalar(&p, "SELECT explicit FROM binaries WHERE name = 'util.dll'"),
        "0"
    );

    // Removing the program removes the libraries only it needed.
    let out = p.run(&["remove", "app.exe"]);
    assert_has(&out, "util.dll  (no longer needed)");
    assert_has(&out, "core.dll  (no longer needed)");
    assert_has(&p.run(&["list"]), "The project is empty.");
}

#[test]
fn macho_rpath_and_reexports() {
    let p = Project::new("macho");
    let root = fx("dbmac");
    let out = p.run(&["add", "--sysroot", &root, &fx("dbmac/mapp")]);
    assert_has(&out, "4 added, 0 updated, 0 unchanged");
    assert_has(
        &out,
        "linked 6/6 dependencies to binaries in the project, resolved 3/3 imports",
    );

    let imports = p.run(&["imports", "mapp"]);
    // _deep is imported from libab.dylib, which re-exports libc2.dylib.
    assert!(
        imports
            .lines()
            .any(|l| l.contains("_deep") && l.contains("libc2.dylib!_deep")),
        "{imports}"
    );
    assert!(
        imports
            .lines()
            .any(|l| l.contains("_api") && l.contains("libab.dylib!_api")),
        "{imports}"
    );

    let info = p.run(&["info", "libab.dylib"]);
    assert_has(&info, "soname:      @rpath/libab.dylib");
    assert_has(&info, "@rpath/libc2.dylib [reexport] => ");

    let rdeps = p.run(&["rdeps", "libc2.dylib"]);
    assert_has(&rdeps, "mapp  (via libab.dylib)");
}

#[test]
fn elf_missing_libraries_and_strings() {
    let p = Project::new("elf");
    let sysroot = p.sysroot();
    let out = p.run(&["add", "--sysroot", &sysroot, &fx("hello")]);
    assert_has(&out, "(executable elf64-x86-64, i386:x86-64)");
    assert_has(&out, "! libc.so.6 not found (needed)");
    assert_has(
        &out,
        "! /lib64/ld-linux-x86-64.so.2 not found (interpreter)",
    );

    let info = p.run(&["info", "hello"]);
    assert_has(&info, "interpreter: /lib64/ld-linux-x86-64.so.2");
    assert_has(&info, "libc.so.6 => not found");

    let imports = p.run(&["imports", "hello", "--unresolved"]);
    assert_has(&imports, "puts@GLIBC_2.2.5");

    // Weak undefined symbols are only counted in the project-wide report.
    let unresolved = p.run(&["unresolved"]);
    assert_has(&unresolved, "undefined weak imports, not listed");
    assert!(!unresolved.contains("__gmon_start__"), "{unresolved}");

    let strings = p.run(&["strings", "hello %d"]);
    assert_has(&strings, "\"hello %d %s\\n\"");
    assert_has(&strings, "used by: 11b4 <main+0x2b>");
    assert_has(&strings, "1 strings");

    // Read-only SQL.
    assert_eq!(scalar(&p, "SELECT COUNT(*) FROM binaries"), "1");
    let (ok, _, err) = p.try_run(&["sql", "DELETE FROM binaries"]);
    assert!(!ok && err.contains("readonly"), "{err}");
}

#[test]
fn no_deps_and_no_strings() {
    let p = Project::new("nodeps");
    let out = p.run(&["add", "--no-deps", "--no-strings", &fx("hello")]);
    assert!(!out.contains("not found"), "{out}");
    assert_has(&out, "0 strings");
    assert_eq!(
        scalar(&p, "SELECT DISTINCT lookup FROM dependencies"),
        "not-searched"
    );
    assert_has(&p.run(&["deps", "hello"]), "libc.so.6 (not searched)");
}

#[test]
fn archive_members_link_to_each_other() {
    let p = Project::new("archive");
    let out = p.run(&["add", &fx("dbobj/libab.a"), &fx("dbobj/main.o")]);
    assert_has(&out, "libab.a(a.o) (object elf64-x86-64");
    assert_has(&out, "libab.a(b.o) (object elf64-x86-64");
    assert_has(&out, "3 added");

    let imports = p.run(&["imports", "libab.a(a.o)"]);
    assert!(
        imports
            .lines()
            .any(|l| l.contains("helper") && l.contains("libab.a(b.o)!helper")),
        "{imports}"
    );
    assert!(
        imports
            .lines()
            .any(|l| l.contains("counter") && l.contains("libab.a(b.o)!counter")),
        "{imports}"
    );

    let imports = p.run(&["imports", "main.o"]);
    assert!(
        imports
            .lines()
            .any(|l| l.contains("api") && l.contains("libab.a(a.o)!api")),
        "{imports}"
    );
    assert!(
        imports
            .lines()
            .any(|l| l.contains("missing_fn") && l.contains("UNRESOLVED")),
        "{imports}"
    );
}

#[test]
fn selectors_and_errors() {
    let p = Project::new("errors");
    let (ok, _, err) = p.try_run(&["list"]);
    assert!(!ok && err.contains("no such project"), "{err}");

    p.run(&[
        "add",
        "--no-deps",
        "--no-strings",
        &fx("hello"),
        &fx("hello.o"),
    ]);
    // By id, by name, by the end of the path.
    assert_has(&p.run(&["info", "1"]), "name:        hello\n");
    assert_has(&p.run(&["info", "hello.o"]), "kind:        object");
    assert_has(&p.run(&["info", "fixtures/hello"]), "name:        hello\n");
    let (ok, _, err) = p.try_run(&["info", "nothing-like-this"]);
    assert!(!ok && err.contains("no binary matching"), "{err}");
    let (ok, _, err) = p.try_run(&["symbol", "no_such_symbol_anywhere"]);
    assert!(!ok && err.contains("no symbol"), "{err}");
}

#[test]
fn functions_and_calls_across_binaries() {
    let p = Project::new("functions");
    let sysroot = p.sysroot();
    let out = p.run(&[
        "add",
        "--sysroot",
        &sysroot,
        "-L",
        &fx("dbapp/lib"),
        &fx("dbapp/app.exe"),
    ]);
    assert_has(&out, "1 functions");

    // app.exe has no symbols: its one function comes from the entry point
    // and the .pdata unwind entry, which also gives its size.
    let fns = p.run(&["functions", "app.exe"]);
    assert!(
        fns.lines()
            .any(|l| l.contains("140001000") && l.contains("entry,unwind") && l.ends_with("entry")),
        "{fns}"
    );
    let fns = p.run(&["functions", "core.dll", "core_*"]);
    assert_has(&fns, "core.dll (");
    assert_has(&fns, "2 functions");
    assert_has(&fns, "core_mul  (exported)");

    // Calls through the import table are followed to the providing DLL,
    // through util.dll's forwarder.
    let calls = p.run(&["calls", "app.exe", "entry"]);
    assert_has(&calls, "Calls (7):");
    assert_has(&calls, "util.dll!util_add => core.dll!core_add @ 180001000");
    assert_has(&calls, "core.dll!#7 => core.dll!#7 @ 180001020");
    assert_has(&calls, "core.dll!core_gone => not resolved");
    assert_has(
        &calls,
        "kernel32.dll!ExitProcess => not resolved  (tail call)",
    );

    // ...and the other way: who calls core_add, from which binary.
    let callers = p.run(&["calls", "core.dll", "core_add"]);
    assert_has(&callers, "Called by (2):");
    assert_has(&callers, "app.exe!entry @ 140001000  (imports util_add)");
    assert_has(
        &callers,
        "util.dll!util_twice @ 180001000  (imports core_add)  (tail call)",
    );
    // By address too.
    assert_has(
        &p.run(&["calls", "core.dll", "0x180001010"]),
        "core_mul in core.dll",
    );

    let (ok, _, err) = p.try_run(&["calls", "core.dll", "nothing"]);
    assert!(!ok && err.contains("no function 'nothing'"), "{err}");

    assert_eq!(
        scalar(
            &p,
            "SELECT callee FROM call_graph WHERE binary = 'util.dll'"
        ),
        "core_add"
    );
    assert_has(&p.run(&["info", "app.exe"]), "functions:   1 (7 calls)");
}

#[test]
fn functions_elf_macho_and_objects() {
    // ELF: symbols, PLT stubs for the imports, .eh_frame.
    let p = Project::new("fn-elf");
    let sysroot = p.sysroot();
    p.run(&["add", "--sysroot", &sysroot, &fx("hello")]);
    let fns = p.run(&["functions", "hello"]);
    assert_has(&fns, "puts@plt -> puts");
    assert!(
        fns.lines()
            .any(|l| l.contains("1189") && l.contains("symbol,unwind") && l.ends_with("main")),
        "{fns}"
    );
    let calls = p.run(&["calls", "hello", "main"]);
    assert_has(&calls, "Calls (3):");
    assert_has(&calls, "puts@plt -> puts => not resolved");

    // Mach-O: LC_FUNCTION_STARTS, __stubs named through the indirect symbol
    // table, and a re-exported symbol followed to its library.
    let m = Project::new("fn-macho");
    m.run(&["add", "--sysroot", &fx("dbmac"), &fx("dbmac/mapp")]);
    let fns = m.run(&["functions", "mapp"]);
    assert_has(&fns, "symbol,export,entry,function-starts");
    assert_has(&fns, "_deep -> @rpath/libab.dylib!_deep");
    let calls = m.run(&["calls", "mapp", "_main"]);
    assert_has(&calls, "=> libc2.dylib!_deep @ 320");
    assert_has(
        &m.run(&["calls", "libc2.dylib", "_deep"]),
        "mapp!_main @ 1000005e0",
    );

    // Objects: calls are found through relocations.
    let o = Project::new("fn-obj");
    o.run(&["add", &fx("dbobj/main.o"), &fx("dbobj/libab.a")]);
    let calls = o.run(&["calls", "main.o", "main"]);
    assert_has(&calls, "api => libab.a(a.o)!api @ 10000");
    assert_has(&calls, "missing_fn => not resolved");
}

#[test]
fn arm_functions_reached_through_pointers_made_from_the_pc() {
    // PIE code making a function's address from a literal and the pc (`ldr
    // r3, [pc, #N]; add r3, pc`), Thumb and ARM, stripped: the three
    // functions only reached so are found (addresses from the build with
    // symbols); with KIRE_ARM_PC_ADD_REF_OFF, not (change 424; and without
    // the gap sweep, which finds them too since change 542).
    for (file, addrs) in [
        ("arm/armpic-thumb", ["000005d0", "000005d8", "000005e0"]),
        ("arm/armpic-arm", ["0000060c", "00000618", "00000624"]),
    ] {
        let out = kire_cmd()
            .args(["--functions", &fx(file)])
            .output()
            .unwrap();
        let fns = String::from_utf8_lossy(&out.stdout);
        let off = kire_cmd()
            .args(["--functions", &fx(file)])
            .env("KIRE_ARM_PC_ADD_REF_OFF", "1")
            .env("KIRE_ARM_GAPS_OFF", "1")
            .output()
            .unwrap();
        let off = String::from_utf8_lossy(&off.stdout);
        for a in addrs {
            assert!(fns.lines().any(|l| l.starts_with(a)), "{a} in {file}:\n{fns}");
            assert!(!off.lines().any(|l| l.starts_with(a)), "{a} not in {file} with the switch:\n{off}");
        }
    }
}

#[test]
fn thumb_function_pointers_are_the_functions() {
    // armpic-thumb, stripped (change 714): a Thumb function's address made
    // with the low bit set, stored as a callback: the function, whose
    // address in the recompiled code has the bit already; `(char*)&sub_5e0
    // + 1` set it twice.
    let p = Project::new("arm-thumbptr");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("arm/armpic-thumb")]);
    let c = p.run(&["export-c", "armpic-thumb"]);
    assert_has(&c, "a1->f_4 = sub_5e0;");
    let old = Project::new("arm-thumbptr0");
    let env = [("KIRE_THUMB_FN_PLUS_ONE", "1")];
    let (ok, _, err) = old.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("arm/armpic-thumb")], &env);
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "armpic-thumb"], &env);
    assert!(ok, "{err}");
    assert!(out.contains("(char*)&sub_5e0 + 1"), "{out}");
}

#[test]
fn a_cpp_library_calls_its_own_functions_and_virtual_methods() {
    // ownlib.cpp (change 1042): a shared library's own exports called
    // through its import table, by their names and prototypes; a hidden
    // result beside a parameter called `result`; a virtual method's hidden
    // result, its pair of registers.
    let p = Project::new("ownlib");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/ownlib.so")]);
    let c = p.run(&["export-c", "ownlib.so"]);
    assert_has(&c, "store__Status__Status(returned, 2, \"no path\");");
    assert_has(&c, "store__Status__Status(&t, n_2, \"finished\");");
    assert_has(&c, "struct store__Status* returned, struct store__Env* this, char* path, struct store__File** result)");
    assert_has(&c, "file->vtbl->sync(&s, file);");
    assert_has(&c, "ret1 = file->vtbl->name(file);");
    // The destructor that frees too, which debug information leaves out.
    assert_has(&c, "file->vtbl->delete_File(file);");
    // (An object in an unnamed namespace by its symbol, not cut to
    // `store::`.)
    assert_has(&c, "&_ZN5store12_GLOBAL__N_1L5stepsE");
    let old = Project::new("ownlib0");
    let env = [("KIRE_OWN_IMPORTS_OFF", "1"), ("KIRE_HIDDEN_RESULT_NAME_KEPT", "1")];
    let (ok, _, err) = old.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("decompile/ownlib.so")], &env);
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "ownlib.so"], &env);
    assert!(ok, "{err}");
    assert!(out.contains("_ZN5store6StatusC1EiPKc(result, 2, \"no path\");"), "{out}");
}

#[test]
fn classes_of_one_name_in_two_functions() {
    // ownclass.cpp (change 1044): `struct State` in two functions, each
    // named by its own; and the hidden pointer to a result beside a
    // parameter moved to its register.
    let p = Project::new("ownclass");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/ownclass.so")]);
    let c = p.run(&["export-c", "ownclass.so"]);
    assert_has(&c, "    struct store__Table__find__State state;");
    assert_has(&c, "    struct store__Table__total__State state;");
    assert_has(&c, "    struct store__Table__total__State* s;");
    assert_has(&c, "    state.found = 0;");
    assert_has(&c, "    return state.sum;");
    assert_has(&c, "    result->state = 0;\n    return result;");
    let old = Project::new("ownclass0");
    let env = [("KIRE_FUNCTION_TYPES_BARE", "1"), ("KIRE_HIDDEN_RESULT_A_VARIABLE", "1")];
    let (ok, _, err) = old.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("decompile/ownclass.so")], &env);
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "ownclass.so"], &env);
    assert!(ok, "{err}");
    assert!(out.contains("*(int8_t*)((char*)&state + 4) = 0;"), "{out}");
    assert!(out.contains("path_2 = result;"), "{out}");
}

#[test]
fn long_doubles_on_the_x87_stack() {
    // longdouble.c (change 1045): 80-bit values in memory, on the stack of
    // a call and in st(0), and a format's arguments in its order.
    let p = Project::new("longdouble");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/longdouble.so")]);
    let c = p.run(&["export-c", "longdouble.so"]);
    assert!(!c.contains("__asm"), "{c}");
    assert_has(&c, "    t->sum += v;");
    assert_has(&c, "    return t->sum / (long double)count;");
    assert_has(&c, " = strtold(s, &end);");
    assert_has(&c, "fabsl(v) > 0xffffffffffffffffp16320L");
    assert_has(&c, "\"%.17Lf\" : \"%.17Lg\", v);");
    assert_has(&c, "return llroundl((long double)x);");
    assert_has(&c, "\"%Lf %d %f %Lf\", x, 5, w, v) + 1;");
    assert_has(&c, "__snprintf_chk(buf, n, 2, -1, fmt, v);");
    assert_has(&c, "\"%g of %d\\n\", xmm0, n);");
    let old = [("KIRE_LONG_DOUBLE_OFF", "1"), ("KIRE_FORMAT_ORDER_OFF", "1")];
    let (ok, out, err) = p.try_run_env(&["export-c", "longdouble.so"], &old);
    assert!(ok, "{err}");
    assert!(out.contains("__asm(\"fld st, tbyte ptr [rdi]\");"), "{out}");
    assert!(out.contains("\"%g of %d\\n\", n, xmm0);"), "{out}");
    // clang: `mov al, 1` alone, and strings without a conversion.
    let p = Project::new("longdoublec");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/longdouble-clang.so")]);
    let c = p.run(&["export-c", "longdouble-clang.so"]);
    assert!(!c.contains("__asm"), "{c}");
    assert_has(&c, "return snprintf(buf, n, v > 0.0 ? \"inf\" : \"-inf\");");
    assert_has(&c, "printf(\"%g of %d\\n\", xmm0, n);");
}

#[test]
fn long_doubles_in_vector_registers() {
    // quads.c (change 1108): AArch64's 128-bit `long double`, whose
    // arithmetic is libgcc's functions.
    let p = Project::new("quads");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/quads.so")]);
    let c = p.run(&["export-c", "quads.so"]);
    assert!(!c.contains("tf3(") && !c.contains("tf2("), "{c}");
    assert_has(&c, "    return a * b + (long double)c;");
    assert_has(&c, "    return (float)(x - 0.1L);");
    assert_has(&c, "    if (!(a < b)) {\n        result = a > b;");
    assert_has(&c, "    return a != b;");
    assert_has(&c, "    t->total += v;\n    if (t->min > ");
    assert_has(&c, "t->total / (long double)count;");
    assert_has(&c, "    p[1] = (long double)j;");
    // (Its bytes used on their own: a union of both.)
    assert_has(&c, "union { long double v; struct { double f0; int64_t f8; }; } var_10;");
    // (`ucvtf`: unsigned.)
    assert_has(&c, "return (double)x;");
    // (A format's own `double`, in d0 as it came.)
    assert_has(&c, "-1, \"%g\", v);");
    let old = [
        ("KIRE_QUADS_OFF", "1"),
        ("KIRE_UCVTF_SIGNED", "1"),
        ("KIRE_FORMAT_OWN_FLOATS_OFF", "1"),
        ("KIRE_FORMAT_TWO_STEPS_OFF", "1"),
    ];
    let (ok, out, err) = p.try_run_env(&["export-c", "quads.so"], &old);
    assert!(ok, "{err}");
    assert!(out.contains("__addtf3();"), "{out}");
    assert!(out.contains("return (double)(int64_t)x;"), "{out}");
    assert!(out.contains("-1, \"%g\");"), "{out}");
}

#[test]
fn arm_flags_read_later_pool_halves_and_pairs_from_pointers() {
    // flags32.s (change 1046): `-x` for a negative `x`, whose compare's
    // flags are read after a `movs`; a `double` stored by its halves; both
    // halves of what a pointer's function gives.
    let p = Project::new("flags32");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/flags32")]);
    let c = p.run(&["export-c", "flags32"]);
    assert_has(&c, "0.0 > a2 ? (int32_t)(__f64_bits(a2) >> 32) ^ 0x80000000");
    assert_has(&c, "a1->f_0 = 0xffc00000;\n    a1->f_4 = 0x41dfffff;");
    assert_has(&c, "(uint32_t)(pair_ >> 32);");
    let old = [("KIRE_A32_FLAGS_AT_VCMP", "1"), ("KIRE_A32_POOL_WORDS_OFF", "1"), ("KIRE_PAIR_READ_UNSAID", "1")];
    let (ok, out, err) = p.try_run_env(&["export-c", "flags32"], &old);
    assert!(ok, "{err}");
    assert!(!out.contains("^ 0x80000000"), "{out}");
    assert!(out.contains("*(int32_t*)((char*)&costs + 12);"), "{out}");
}

#[test]
fn a_pointer_compared_with_a_function_is_called_as_it() {
    // ownlib.cpp's Layer (change 1043): GCC's row of guesses at a virtual
    // method; the pointer called was compared with `Layer::fetch`, which
    // says what it takes and gives. On AArch64 its result goes where x8
    // says, which nothing else does.
    let p = Project::new("ownliba64");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/ownlib-arm64.so")]);
    let c = p.run(&["export-c", "ownlib-arm64.so"]);
    assert_has(&c, "*(struct store__Status*)result = ((struct store__Status (*)())x2)(x0_2, to);");
    // (And the last one, called without a comparison.)
    assert_has(&c, "((struct store__Status (*)())*(int64_t*)(*(int64_t*)x0_3 + 16))(x0_3, to);");
    // (Two registers.)
    assert_has(&c, "return ((struct store__Slice (*)())x2)(x0);");
    let (ok, out, err) = p.try_run_env(&["export-c", "ownlib-arm64.so"], &[("KIRE_COMPARED_CALLEE_OFF", "1")]);
    assert!(ok, "{err}");
    assert!(out.contains("((int64_t (*)())x2)(x0_2);"), "{out}");
}

#[test]
fn a_plain_char_widened_with_its_sign_says_so() {
    // schar.c, stripped Thumb (change 715): a `char*` (handed to strlen)
    // read with `ldrsb`: `(int8_t)s[1]`, as plain `char` is unsigned on
    // 32-bit ARM; `(int32_t)s[1]` read 0xff as 255 there.
    let p = Project::new("arm-schar");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("arm/schar-stripped")]);
    let c = p.run(&["export-c", "schar-stripped"]);
    assert_has(&c, "r3 = (int8_t)s[1];");
    let old = Project::new("arm-schar0");
    let env = [("KIRE_PLAIN_CHAR_SIGN_OFF", "1")];
    let (ok, _, err) = old.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("arm/schar-stripped")], &env);
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "schar-stripped"], &env);
    assert!(ok, "{err}");
    assert!(out.contains("r3 = (int32_t)s[1];"), "{out}");
}

#[test]
fn arm_library_code_named_by_its_signature() {
    // eabi.c, stripped Thumb (change 716): GCC's EABI helpers linked in are
    // named by the shipped 32-bit ARM set, with their prototypes: the
    // double `__floatdidf` gives in r0:r1 kept whole (it was `sub_8c0`, an
    // int, its high word lost); in C that compiles too (718).
    let p = Project::new("arm-eabi");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("arm/eabi-stripped")]);
    let c = p.run(&["export-c", "eabi-stripped"]);
    assert_has(&c, "n64_1 = __floatdidf(a1);");
    // (C that compiles with the library code, which calls a function only
    // a set names by its address: still with the base convention's
    // prototype, change 718; before, `void sub_8c0(int32_t a1, int32_t
    // a2)`, the double lost.)
    let all = p.run(&["export-c", "eabi-stripped", "--all"]);
    assert_has(&all, "long long sub_8c0(long long a);");
    assert_has(&all, "n64_1 = sub_8c0(a1);");
    let (ok, out, err) = p.try_run_env(&["export-c", "eabi-stripped", "--all"], &[("KIRE_RENAMED_BASE_ABI_OFF", "1")]);
    assert!(ok, "{err}");
    assert!(!out.contains("n64_1 = sub_8c0(a1);"), "{out}");
    let old = Project::new("arm-eabi0");
    let env = [("KIRE_ARM_SIGS_OFF", "1")];
    let (ok, _, err) = old.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("arm/eabi-stripped")], &env);
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "eabi-stripped"], &env);
    assert!(ok, "{err}");
    assert!(!out.contains("__floatdidf"), "{out}");
}

#[test]
fn x86_stack_parameters_keep_their_places() {
    // 32-bit x86 without a prototype (change 437): a stack parameter the
    // code doesn't read, before or between those it does, kept as a place
    // (`unread_10`), so the others are where the code reads them; a slot
    // past them the code uses (`&arg_4` passed on) a parameter, not a
    // local. With KIRE_X86_PARAM_GAPS_OFF, as before.
    let f = fx("decompile/pushes32.exe");
    let args = ["--decompile", "--no-debug-files", f.as_str()];
    // (Without the MSVC signature sets, which name sub_4028c1
    // `_JumpToContinuation`: change 503.)
    let on = objdump_env(&args, &[("KIRE_MSVC_SIGS_OFF", "1")]);
    assert_has(&on, "int32_t a3, int32_t unread_10, struct sub_4026fe_a4* a4, int32_t a5)");
    assert_has(&on, "int32_t sub_4028c1(int32_t arg_4, int32_t arg_8)");
    let off = objdump_env(&args, &[("KIRE_X86_PARAM_GAPS_OFF", "1"), ("KIRE_MSVC_SIGS_OFF", "1")]);
    assert!(!off.contains("unread_10") && off.contains("int32_t sub_4028c1()"), "{off}");
}

#[test]
fn x87_math_helpers_as_the_c_functions() {
    // 32-bit MSVC (/arch:IA32) without its PDB: `__CIfmod` and
    // `__CIatan2` take their arguments on the x87 stack and leave the
    // result there; found by their code (`mov edx, T; jmp
    // __cintrindisp2`, T naming the function) and written as `fmod` and
    // `atan2` of the doubles (change 433); with KIRE_X87_HELPERS_OFF, a
    // call that takes nothing.
    let f = fx("decompile/x87helpers.exe");
    let on = objdump(&["--decompile", "--no-debug-files", &f]);
    assert_has(&on, "result = fmod(__bits_double(x), __bits_double(y));");
    assert_has(&on, "atan2(__bits_double(y), __bits_double(x))");
    let off = objdump_env(&["--decompile", "--no-debug-files", &f], &[("KIRE_X87_HELPERS_OFF", "1")]);
    assert!(!off.contains("fmod(") && !off.contains("atan2("), "{off}");
    // A parameter its other uses type as an integer, in floating-point
    // arithmetic: its bits as the double (change 439), not converted.
    assert_has(&on, "return result + __bits_double(y);");
    let off = objdump_env(&["--decompile", "--no-debug-files", &f], &[("KIRE_FLOAT_OP_PARAM_BITS_OFF", "1")]);
    assert_has(&off, "return result + y;");
}

#[test]
fn arm_computed_goto_labels_are_not_functions() {
    // 32-bit ARM, stripped (change 432): a computed goto's table of labels
    // in `.data.rel.ro` (Lua's interpreter loop's way) isn't taken for
    // functions, and the functions only its labels' code calls are found;
    // a function's address made from the pc across `push {r4, lr}` and
    // `movs r1, #0` is (`my_alloc`, Lua's `l_alloc`). Addresses from the
    // build with symbols.
    for (file, found, run) in [
        (
            "arm/cgoto-thumb",
            ["00000750", "0000076c", "00000778", "00000784", "0000078c", "0000079c", "000007a4", "000007ac", "000007b4", "000007bc"],
            (0x7c4u64, 0x1f8u64),
        ),
        (
            "arm/cgoto-arm",
            ["000007a4", "000007cc", "000007e0", "000007f0", "000007fc", "00000818", "00000824", "0000082c", "00000838", "00000844"],
            (0x850, 0x300),
        ),
    ] {
        let fns = objdump(&["--functions", &fx(file)]);
        for a in found {
            assert!(fns.lines().any(|l| l.starts_with(a)), "{a} in {file}:\n{fns}");
        }
        let inside: Vec<&str> = fns
            .lines()
            .filter(|l| {
                u64::from_str_radix(l.split_whitespace().next().unwrap_or(""), 16)
                    .is_ok_and(|a| a > run.0 && a < run.0 + run.1)
            })
            .collect();
        assert!(inside.is_empty(), "functions inside the loop of {file}: {inside:?}");
        let off = objdump_env(&["--functions", &fx(file)], &[("KIRE_ARM_LABEL_TABLES_OFF", "1")]);
        assert!(
            off.lines().any(|l| u64::from_str_radix(l.split_whitespace().next().unwrap_or(""), 16)
                .is_ok_and(|a| a > run.0 && a < run.0 + run.1)),
            "labels as functions in {file} with the switch:\n{off}"
        );
    }
}

#[test]
fn a_thumb_functions_size_leaves_out_the_nop_before_the_next() {
    // `sub_714` ends in `bx lr` at 0x76c, then `bf00`, a `nop` to the next
    // function's 4-byte boundary: 0x5a bytes, as a symbol would say, not
    // 0x5c (change 890); `frame_dummy`'s `b.n` 2, not 4.
    let fns = objdump(&["--functions", &fx("arm/consts-thumb-stripped")]);
    assert!(fns.lines().any(|l| l.starts_with("00000714      ~5a ")), "{fns}");
    assert!(fns.lines().any(|l| l.starts_with("00000664       ~2 ")), "{fns}");
    let off = objdump_env(&["--functions", &fx("arm/consts-thumb-stripped")], &[("KIRE_THUMB_PAD_OFF", "1")]);
    assert!(off.lines().any(|l| l.starts_with("00000714      ~5c ")), "{off}");
}

#[test]
fn an_x86_switch_table_at_the_end_leaves_out_the_int3s_after_it() {
    // `sub_409b40` (MSVC x86) ends in a switch's table, its last entry's
    // `00` read with the first `int3` after it as `add ah, cl`: 0x324
    // bytes, the table's end, not 0x325 (change 891).
    let fns = objdump(&["--functions", &fx("decompile/conv64.exe")]);
    assert!(fns.lines().any(|l| l.starts_with("00409b40     ~324 ")), "{fns}");
    let off = objdump_env(&["--functions", &fx("decompile/conv64.exe")], &[("KIRE_X86_TABLE_TAIL_OFF", "1")]);
    assert!(off.lines().any(|l| l.starts_with("00409b40     ~325 ")), "{off}");
}

#[test]
fn a_mips_call_after_a_return_that_reloads_gp_comes_back() {
    // `getF` (0x400790): `jr ra` for its first return, then `lw t9,
    // feof(gp); jalr t9`, gp loaded back from the stack after it: a call
    // that comes back, not the stack protector's failure. 0xb0 bytes, as
    // its symbol says, not 0x64 (change 893).
    let fns = objdump(&["--functions", &fx("decompile/getf-mips")]);
    assert!(fns.lines().any(|l| l.starts_with("00400790       b0 ")), "{fns}");
    // (`feof` named by the GOT's global entries, a function that
    // returns, with or without gp loaded back after it: change 895.)
    let off = objdump_env(&["--functions", &fx("decompile/getf-mips")], &[("KIRE_MIPS_GP_RELOAD_GOES_ON_OFF", "1")]);
    assert!(off.lines().any(|l| l.starts_with("00400790       b0 ")), "{off}");
    let off = objdump_env(
        &["--functions", &fx("decompile/getf-mips")],
        &[("KIRE_MIPS_GP_RELOAD_GOES_ON_OFF", "1"), ("KIRE_MIPS_GOT_NAMES_IN_MEASURE_OFF", "1")],
    );
    assert!(off.lines().any(|l| l.starts_with("00400790       64 ")), "{off}");
}

#[test]
fn an_x86_function_that_only_jumps_over_its_padding_is_a_thunk() {
    // `sub_4133f0` (MSVC x86) is `jmp 0x413400` over 11 `int3`s: a tail
    // call to the function after it, `__ftoi2`, found and named by its
    // code (change 896), not taken into it.
    let fns = objdump(&["--functions", &fx("decompile/pushes32.exe")]);
    assert!(fns.lines().any(|l| l.starts_with("004133f0        5 ")), "{fns}");
    assert!(fns.lines().any(|l| l.starts_with("00413400 ") && l.contains("__ftoi2")), "{fns}");
    // (A long jump by so few bytes says so too, change 1054.)
    let off = [("KIRE_X86_PADDED_THUNK_OFF", "1"), ("KIRE_LONG_JUMP_NEAR_OFF", "1")];
    let off = objdump_env(&["--functions", &fx("decompile/pushes32.exe")], &off);
    assert!(off.lines().any(|l| l.starts_with("004133f0       8c ")), "{off}");
}

#[test]
fn msvc_helpers_named_by_their_code() {
    // A 32-bit MSVC program without its PDB: the /GS cookie's check and
    // the stack probe named from their code (change 427); with
    // KIRE_MSVC_HELPERS_OFF, not.
    let run = |off: bool| {
        let mut c = kire_cmd();
        c.args(["--functions", &fx("decompile/pushes32.exe")]);
        if off {
            // (And the MSVC signature sets, which name them too: change
            // 503.)
            c.env("KIRE_MSVC_HELPERS_OFF", "1").env("KIRE_MSVC_SIGS_OFF", "1");
        }
        String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned()
    };
    let on = run(false);
    let line = |out: &str, a: &str| out.lines().find(|l| l.starts_with(a)).unwrap_or("").to_string();
    assert!(line(&on, "00401b35").ends_with(" @__security_check_cookie@4"), "{on}");
    assert!(line(&on, "004133c0").ends_with(" __chkstk"), "{on}");
    let off = run(true);
    assert!(line(&off, "00401b35").ends_with(" sub_401b35"), "{off}");
    assert!(line(&off, "004133c0").ends_with(" sub_4133c0"), "{off}");
    // The 64-bit arithmetic helpers too (change 439), and their calls
    // then the operators (the CRT's number formatting: `n % 1000`).
    for (a, n) in [("004131e0", "__alldiv"), ("00413290", "__allrem"), ("004130a0", "__aulldiv"), ("00413370", "__aullshr")] {
        assert!(line(&on, a).ends_with(&format!(" {n}")), "{on}");
        assert!(line(&off, a).ends_with(&format!(" sub_{}", a.trim_start_matches('0'))), "{off}");
    }
    let dec = |off: bool| {
        let mut c = kire_cmd();
        c.args(["--decompile=0x4084b6", "--no-debug-files", &fx("decompile/pushes32.exe")]);
        if off {
            c.env("KIRE_MSVC_HELPERS_OFF", "1").env("KIRE_MSVC_SIGS_OFF", "1");
        }
        String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned()
    };
    let on = dec(false);
    assert_has(&on, " % 1000;");
    assert!(!on.contains("__allrem(") && !on.contains("__alldiv("), "{on}");
    assert_has(&dec(true), "sub_413290(");
}

#[test]
fn add_says_what_it_is_doing_when_asked() {
    // `db add --progress` (or KIRE_PROGRESS=1): each step of the file's
    // analysis as it starts and ends, with the time and memory, on
    // standard error (change 430; a 280 MB library had run for a day
    // without a word).
    let p = Project::new("progress");
    let (ok, out, err) = p.try_run(&["add", "--no-deps", "--progress", &fx("decompile/pushes32.exe")]);
    assert!(ok, "{err}");
    assert!(!out.contains("progress ["), "{out}");
    for step in [
        "pushes32.exe: functions found ...",
        "pushes32.exe: functions found done in ",
        "pushes32.exe: whole-program analysis done in ",
        // (The code step's set-up, part by part: change 454.)
        "decompiler set-up: the analysis's facts read done in ",
        "decompiler set-up: the facts applied done in ",
        "written to the project done in ",
        "decompiled code kept for the functions (--no-code: not) done in ",
    ] {
        assert_has(&err, step);
    }
    let q = Project::new("progress-env");
    let (_, _, err) = q.try_run_env(&["add", "--no-deps", "--no-code", &fx("decompile/pushes32.exe")], &[("KIRE_PROGRESS", "1")]);
    assert_has(&err, "pushes32.exe: whole-program analysis done in ");
    let r = Project::new("progress-off");
    let (_, _, err) = r.try_run(&["add", "--no-deps", "--no-code", &fx("decompile/pushes32.exe")]);
    assert!(!err.contains("progress ["), "{err}");
}

#[test]
fn analysis_the_same_lifting_again_less() {
    // Between the whole-program analysis's rounds only the functions that
    // call one whose not returning changed are lifted again (change 435;
    // all of them had been: Spotify's libcef.dll, 775,730 functions, 25
    // minutes a round), and past the memory budget none are kept: the
    // decompiled code the same each way.
    let f = fx("decompile/pushes32.exe");
    let args = ["--decompile", "--no-debug-files", f.as_str()];
    let now = objdump(&args);
    let all = objdump_env(&args, &[("KIRE_RELIFT_ALL", "1")]);
    assert!(now == all, "lifting all again changed the code");
    let p = Project::new("budget");
    let (ok, _, err) = p.try_run_env(
        &["add", "--no-deps", "--no-code", "--progress", &f],
        &[("KIRE_MEMORY_MB", "1")],
    );
    assert!(ok, "{err}");
    assert_has(&err, "over the budget of 1 MB");
    let tight = objdump_env(&args, &[("KIRE_MEMORY_MB", "1")]);
    assert!(now == tight, "the memory budget changed the code");
}

#[test]
fn noreturn_found_from_the_callers_code() {
    // A 32-bit MSVC program without its PDB: the C library's `exit`
    // (0x4069a5) has its argument pushed and never taken off before code
    // other paths reach, or `int3` after it, at every call: declared
    // `noreturn` where the entry point calls it, and the `_exit` call laid
    // out after it isn't the C's (change 428). With
    // KIRE_CALLERS_NORETURN_OFF, as before. Kept in the project's analysis.
    let f = fx("decompile/pushes32.exe");
    let args = ["--decompile=entry", "--compilable", "--no-debug-files", f.as_str()];
    let on = objdump(&args);
    assert_has(&on, "__attribute__((noreturn)) void sub_4069a5();");
    assert!(!on.contains("sub_406969(var_24);"), "{on}");
    let off = objdump_env(&args, &[("KIRE_CALLERS_NORETURN_OFF", "1")]);
    assert!(!off.contains("noreturn)) void sub_4069a5"), "{off}");
    assert_has(&off, "sub_406969(var_24);");
    let p = Project::new("callers-noreturn");
    p.run(&["add", "--no-deps", "--no-debug-files", &f]);
    assert_eq!(
        scalar(
            &p,
            "SELECT json_extract(analysis, '$.facts.ended') FROM functions WHERE address = 0x4069a5"
        ),
        "1"
    );
}

#[test]
fn conventions_of_functions_without_a_prototype() {
    // A 32-bit MSVC program without its PDB (change 428): a function that
    // takes `this` in ecx and its stack arguments off is declared thiscall
    // with its parameters (clang takes no thiscall without), one that
    // takes its stack arguments off stdcall, so the recompiled callers
    // don't take them off again; with KIRE_STDCALL_NO_PROTO_OFF, as
    // before. `lock xadd; jne`: the flags of the sum (a reference count's
    // last release), not unknown ones.
    let f = fx("decompile/pushes32.exe");
    let unit = |func: &str, env: &[(&str, &str)]| {
        objdump_env(&[&format!("--decompile={func}"), "--compilable", "--no-debug-files", &f], env)
    };
    assert_has(&unit("sub_40412f", &[]), "void __attribute__((thiscall)) sub_404d16(void*, void*);");
    assert_has(&unit("sub_401040", &[]), "int64_t __attribute__((stdcall)) sub_401070();");
    assert_has(
        &unit("sub_404d16", &[]),
        "void __attribute__((thiscall)) sub_404d16(void** a1, int32_t* a2)\n{",
    );
    let off = unit("sub_40412f", &[("KIRE_STDCALL_NO_PROTO_OFF", "1")]);
    assert!(!off.contains("thiscall"), "{off}");
    let x = objdump(&["--decompile=sub_406f6a", "--no-debug-files", &f]);
    assert_has(&x, "if (ecx == 1 && ");
    let x = objdump_env(&["--decompile=sub_406f6a", "--no-debug-files", &f], &[("KIRE_XADD_FLAGS_OFF", "1")]);
    assert_has(&x, "flags of xadd");
}

#[test]
fn arm_functions_found_in_a_stripped_program() {
    // 32-bit ARM, stripped: functions reached by `bl` (Thumb to Thumb),
    // `blx` (between the states), a tail call, and a table of pointers
    // (a Thumb one with its low bit set).
    let p = Project::new("fn-arm");
    p.run(&["add", "--no-deps", &fx("arm/armcalls-stripped")]);
    let fns = p.run(&["functions", "armcalls-stripped"]);
    let with = |a: &str| {
        assert!(
            fns.lines().any(|l| l.trim_start().starts_with(a)),
            "expected a function at {a} in:\n{fns}"
        )
    };
    // (Addresses from `armcalls`, which has the symbols.)
    let named = Project::new("fn-arm-named");
    named.run(&["add", "--no-deps", &fx("arm/armcalls")]);
    let real = named.run(&["functions", "armcalls"]);
    for name in ["square", "arm_add", "thumb_mix", "arm_twice", "tail", "by_ptr1", "by_ptr2", "main"] {
        let line = real
            .lines()
            .find(|l| l.ends_with(&format!(" {name}")))
            .unwrap_or_else(|| panic!("{name} in:\n{real}"));
        let addr = line.split_whitespace().next().unwrap();
        // An even address: a Thumb function's low bit isn't its address.
        let v = u64::from_str_radix(addr, 16).unwrap();
        assert_eq!(v & 1, 0, "{line}");
        with(addr);
    }
    // A program in ARM state whose start-up code (`_start`, `frame_dummy`)
    // is Thumb: each function's code read in its own state, not run on
    // into the next one in the other (that made thousands of false
    // functions at odd halfwords).
    let p = Project::new("fn-arm-a32");
    p.run(&["add", "--no-deps", &fx("arm/runarm-a32-stripped")]);
    let fns = p.run(&["functions", "runarm-a32-stripped"]);
    let starts: Vec<u64> = fns
        .lines()
        .filter(|l| l.contains(" .text "))
        .filter_map(|l| u64::from_str_radix(l.split_whitespace().next()?, 16).ok())
        .collect();
    // (main, _start, the start-up code's, mean ... max_of: runarm-a32's
    // symbols.)
    let real = [
        0x560, 0x7c0, 0x7f4, 0x818, 0x844, 0x878, 0x8b8, 0x8c0, 0x910, 0x980, 0x9b8, 0x9e8, 0xa1c, 0xa4c, 0xa78,
    ];
    assert!(starts.iter().all(|a| real.contains(a)), "{fns}");
    assert!(starts.len() >= 13, "{fns}");
}

#[test]
fn mips_functions_found_in_a_stripped_program() {
    // 32-bit MIPS, stripped (a program, little-endian, and a big-endian
    // PIE): functions reached by `jal`/`bal`, a tail call, and one nothing
    // calls, in the gap between two others.
    for (f, tag) in [("calls", "le"), ("calls-pie", "pie")] {
        let p = Project::new(&format!("fn-mips-{tag}"));
        p.run(&["add", "--no-deps", &fx(&format!("mips/{f}-stripped"))]);
        let fns = p.run(&["functions", &format!("{f}-stripped")]);
        let named = Project::new(&format!("fn-mips-{tag}-named"));
        named.run(&["add", "--no-deps", &fx(&format!("mips/{f}"))]);
        let real = named.run(&["functions", f]);
        for name in ["square", "twice", "unused", "tail", "main"] {
            let line = real
                .lines()
                .find(|l| l.split_whitespace().any(|w| w == name))
                .unwrap_or_else(|| panic!("{name} in:\n{real}"));
            let addr = line.split_whitespace().next().unwrap();
            assert!(
                fns.lines().any(|l| l.trim_start().starts_with(addr)),
                "{f}: expected {name} at {addr} in:\n{fns}"
            );
        }
    }
}

#[test]
fn no_functions_then_added_later() {
    let p = Project::new("fn-later");
    let out = p.run(&["add", "--no-deps", "--no-functions", &fx("hello")]);
    assert!(!out.contains("functions"), "{out}");
    assert_has(
        &p.run(&["functions", "hello"]),
        "its functions are not in the project",
    );
    assert_has(&p.run(&["info", "hello"]), "functions:   not analysed");

    // Adding the unchanged file again finds them.
    let out = p.run(&["add", "--no-deps", &fx("hello")]);
    assert_has(&out, "unchanged, 13 functions found");
    assert_has(&p.run(&["functions", "hello"]), "13 functions");
    let out = p.run(&["add", "--no-deps", &fx("hello")]);
    assert_has(&out, "): unchanged");
}

#[test]
fn projects_from_the_previous_version_are_upgraded() {
    // A version 9 project (before build facts): opens, upgrades, and works
    // out how its binaries were built when they are shown.
    let p = Project::new("upgrade-9");
    p.run(&["add", "--no-deps", &fx("types/zoo")]);
    {
        let c = rusqlite::Connection::open(&p.db).unwrap();
        c.execute_batch(
            "DROP TABLE build_facts;
             UPDATE meta SET value = '9' WHERE key = 'schema_version';",
        )
        .unwrap();
    }
    assert_has(&p.run(&["info", "zoo"]), "-O1  [DWARF producer]");
    assert_eq!(
        scalar(&p, "SELECT value FROM meta WHERE key = 'schema_version'"),
        "21"
    );
    assert_ne!(scalar(&p, "SELECT COUNT(*) FROM build_facts"), "0");
}

#[test]
fn projects_from_version_10_are_upgraded() {
    // Version 11: special C++ names demangled as c++filt does.
    let p = Project::new("upgrade-10");
    p.run(&["add", "--no-deps", &fx("types/zoo")]);
    {
        let c = rusqlite::Connection::open(&p.db).unwrap();
        c.execute_batch(
            "UPDATE symbols SET demangled = '{vtable(zoo::Dog)}' WHERE name = '_ZTVN3zoo3DogE';
             UPDATE meta SET value = '10' WHERE key = 'schema_version';",
        )
        .unwrap();
    }
    p.run(&["info", "zoo"]);
    assert_eq!(
        scalar(
            &p,
            "SELECT demangled FROM symbols WHERE name = '_ZTVN3zoo3DogE'"
        ),
        "vtable for zoo::Dog"
    );
    assert_eq!(
        scalar(
            &p,
            "SELECT demangled FROM functions WHERE name = '_ZThn32_NK3zoo3Dog4nameEv'"
        ),
        "non-virtual thunk to zoo::Dog::name() const"
    );
}

#[test]
fn projects_from_version_1_are_upgraded() {
    let p = Project::new("fn-upgrade");
    p.run(&["add", "--no-deps", "--no-functions", &fx("hello")]);
    // Turn it into a version 1 project: no functions tables or marker.
    {
        let c = rusqlite::Connection::open(&p.db).unwrap();
        // (The triggers on kept code read the functions: not in version 1.)
        let triggers: Vec<String> = c
            .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'cc_%'")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for t in triggers {
            c.execute_batch(&format!("DROP TRIGGER {t};")).unwrap();
        }
        c.execute_batch(
            "DROP VIEW call_graph; DROP VIEW functions_by_sha; DROP TABLE calls; DROP TABLE functions;
             DROP TABLE vtable_slots; DROP TABLE vtables; DROP TABLE type_members; DROP TABLE types;
             ALTER TABLE binaries DROP COLUMN functions_scanned;
             ALTER TABLE binaries DROP COLUMN types_scanned;
             ALTER TABLE binaries DROP COLUMN debug_file;
             ALTER TABLE binaries DROP COLUMN debug_kind;
             ALTER TABLE binaries DROP COLUMN debug_note;
             UPDATE meta SET value = '1' WHERE key = 'schema_version';",
        )
        .unwrap();
    }
    assert_has(&p.run(&["list"]), "hello");
    assert_eq!(
        scalar(&p, "SELECT value FROM meta WHERE key = 'schema_version'"),
        "21"
    );
    let out = p.run(&["add", "--no-deps", &fx("hello")]);
    assert_has(&out, "unchanged, 13 functions found");
}

/// Change 1055: an object file is laid out as a program and its
/// relocations applied before it is decompiled, so what it calls, reads and
/// prints is named. part.c.
#[test]
fn object_files_decompiled_with_their_relocations() {
    for file in ["part.o", "part_pic.o", "part_32.o", "part_a64.o"] {
        let out = objdump(&["--decompile", &fx(&format!("objects/{file}"))]);
        for want in [
            "    other(3);\n",
            "    if (verbose != 0) {",
            "\"a %s of %d\\n\"",
            "= items;",
            "strcmp(",
            "puts(\"four\")",
            "count++;",
            "case 5:",
        ] {
            // (`verbose` in a variable first, where it is returned.)
            let want2 = if want.contains("verbose") { "= verbose;" } else { want };
            assert!(out.contains(want) || out.contains(want2), "{file}, {want}: {out}");
        }
        assert!(!out.contains("while (true)"), "{file}: {out}");
    }
    // clang's table of strings by distance, change 1056.
    let c = objdump(&["--decompile=show", &fx("objects/part_pic.o")]);
    assert!(c.contains("// note: show_strings: \"file\", \"link\", \"folder\"\n"), "{c}");
    assert!(c.contains("= show_strings[") && !c.contains("reltable"), "{c}");
    // As it had been: a call of the next instruction.
    let off = objdump_env(&["--decompile=h", &fx("objects/part_a64.o")], &[("KIRE_OBJECTS_AS_THEY_ARE", "1")]);
    assert!(off.contains("while (true)"), "{off}");
    // In a project: still an object, linked to the others there.
    let o = Project::new("objectfiles");
    o.run(&["add", &fx("objects/part.o")]);
    let f = o.run(&["functions", "part.o"]);
    assert!(f.contains("other -> other") && f.contains("size_of"), "{f}");
}

/// Change 1101: an ELF object's debug information, relocated as its code is.
#[test]
fn object_files_with_debug_information() {
    let f = fx("objects/part_g.o");
    let c = objdump(&["--decompile", &f]);
    assert_has(&c, "int size_of(const char* name)\n");
    assert_has(&c, "struct item* p;");
    assert_has(&c, "= p->size;");
    let c = objdump_env(&["--decompile", &f], &[("KIRE_OBJECT_DEBUG_AS_IT_IS", "1")]);
    assert!(!c.contains("struct item* p;"), "{c}");
}

/// Change 1102: a result only the callers show, kept when the function is
/// worked out again for what they pass it.
#[test]
fn a_result_its_callers_read_is_kept() {
    let p = Project::new("readback");
    p.run(&["add", "--no-deps", &fx("decompile/readback.so")]);
    let c = p.run(&["export-c", "readback.so"]);
    assert_has(&c, "int32_t push(Writer* a1)\n");
    assert_has(&c, "r12d = (int32_t)push(&rbx->base_Writer);\n    return (int32_t)both(rbx, a1) + r12d;");
}

/// Change 1103: methods called on an object as it came in, and through a
/// base that isn't the first and has no vtable of its own.
#[test]
fn methods_called_through_a_second_base() {
    let f = fx("decompile/readback.so");
    let p = Project::new("second-base");
    p.run(&["add", "--no-deps", &f]);
    let c = p.run(&["export-c", "readback.so"]);
    assert_has(&c, "    a1->vtbl->write(a1);\n    return a1->vtbl->flush(a1, 1);");
    assert_has(&c, "a1->base_Reader.vtbl->write(a1, a2);");
    let c = objdump(&["--decompile", "-C", &f]);
    assert_has(&c, "    a1->write(a2);\n    a1->read(3);\n    return a1->flush(a2);");
    let c = objdump(&["--decompile", "--compilable", &f]);
    assert_has(&c, "    a1->vtbl->write(a1);\n");
    let c = objdump_env(&["--decompile", "-C", &f], &[("KIRE_BASES_METHODS_UNNAMED", "1"), ("KIRE_VIRTUAL_CALL_BARE", "1")]);
    assert!(!c.contains("a1->write(a2);") && !c.contains("a1->flush(1)"), "{c}");
}

/// Change 1104: what spdlog and {fmt} showed (logkit.cpp).
#[test]
fn what_spdlog_showed() {
    let f = fx("decompile/logkit.so");
    let c = objdump(&["--decompile", "-C", &f]);
    // The loop around a try block with two clauses, which had been left out.
    assert_has(&c, "while (finish != s) {\n        element_type = s->get();\n        try {\n            element_type->flush();\n        } catch (std::exception &e) {");
    // The library's own data through its GOT (change 1106).
    assert_has(&c, "    kit::kept.type = type;\n");
    assert_has(&c, "v->data = &kit::text<char, (char)44, (char)32>::value;");
    // What it caught, by its name (change 1105).
    assert_has(&c, "this_2 = e.what();");
    assert!(!c.contains("falls through"), "{c}");
    let c = objdump_env(&["--decompile", "-C", &f], &[("KIRE_CAUGHT_BY_ADDRESS", "1")]);
    assert_has(&c, "} catch (std::exception) {\n            rax_2 = __cxa_begin_catch(exc);");
    let c = objdump_env(&["--decompile", "-C", &f], &[("KIRE_DEMANGLED_THROWS_RETURN", "1")]);
    assert!(c.contains("falls through"), "{c}");
    let c = objdump(&["--decompile", "-C", &f]);
    // A class nothing describes returned through a pointer.
    assert_has(&c, "kit::failed_2690(result, errno, \"cannot write\");");
    let c = objdump_env(&["--decompile", "-C", &f], &[("KIRE_DECLARED_CLASS_RETURNED_WHOLE", "1")]);
    assert!(!c.contains("(result, errno, \"cannot write\")"), "{c}");
    let c = objdump_env(&["--decompile", "-C", &f], &[("KIRE_MERGED_TEST_TARGETS_KEPT", "1")]);
    assert!(!c.contains("while (finish != s) {"), "{c}");
    // C that compiles: a 16-byte member, a lambda's own name for a type, and
    // structs of one register given and passed on.
    let c = objdump(&["--decompile", "--compilable", &f]);
    assert_has(&c, "(*(__m128*)&a_2->wide);");
    assert_has(&c, "void* __closure, struct kit__Out it)");
    assert_has(&c, "*(std__chrono___V2__system_clock__time_point*)&(uint64_t){ _ZNSt6chrono3_V212system_clock3nowEv() }");
    assert_has(&c, "return (char*)(((union { struct kit__Out s_; uint64_t i_; }){ ");
    // A project's names: casts in a template's arguments.
    let p = Project::new("logkit");
    p.run(&["add", "--no-deps", &f]);
    assert!(!p.run(&["export-c", "logkit.so"]).contains("(char)44"), "a name cut");
}

/// Change 1107: a buffer filled at once, then written from inside it.
#[test]
fn digits_written_backwards_stay_in_their_buffer() {
    let f = fx("decompile/hexdigits.so");
    let c = objdump(&["--decompile", &f]);
    assert_has(&c, "uint8_t var_2[2];");
    assert_has(&c, "    *(int16_t*)&var_2 = 0x3030;\n    rax = &var_2[1];");
    let c = objdump_env(&["--decompile", &f], &[("KIRE_WALKED_FROM_INSIDE_OFF", "1")]);
    assert_has(&c, "rax = &var_1;");
}

/// Change 1099: Windows object files, laid out as a PE image.
#[test]
fn windows_object_files_decompiled_with_their_relocations() {
    for (file, catches) in [("wpart_64.obj", true), ("wpart_32.obj", false), ("wpart_a64.obj", true)] {
        let out = objdump(&["--decompile", "-C", &fx(&format!("objects/{file}"))]);
        for want in [
            "an object file: its sections laid out by Kire",
            "if (verbose != 0) {",
            "printf(\"a %s of %d\\n\", ",
            "return other(3);",
            "Sleep)(11);",
            "count = result;",
            "= &Box::vtable;",
            "total = ",
            "derived from Shape",
            "ask(&var_3",
            "/* Bad */",
        ] {
            // (`Sleep(11)`, where it is called by itself.)
            assert!(out.contains(want) || out.contains(&want.replace("Sleep)", "Sleep")), "{file}, {want}: {out}");
        }
        assert!(!out.contains("?total@@") && !out.contains("Sleep@4") && !out.contains("__imp_"), "{file}: {out}");
        // (In 32 bits since change 1100.)
        assert!(out.contains("kinds[a1], table[a1 & 3]"), "{file}: {out}");
        // (32 bits' handler is set by its code, which clang's isn't read.)
        assert_eq!(out.contains("} catch (Bad &"), catches, "{file}: {out}");
    }
    let off = objdump_env(&["--decompile", &fx("objects/wpart_32.obj")], &[("KIRE_X86_TABLES_BY_ADDRESS", "1")]);
    assert!(off.contains("*(int32_t*)((a1 & 3) * 4 + 0x402000)"), "{off}");
    // cl's own: a call nothing follows but a trap or a table ends the way.
    for file in ["ltm_cl64.obj", "ltm_cla64.obj"] {
        let out = objdump(&["--decompile", &fx(&format!("objects/{file}"))]);
        assert!(out.contains("luaG_ordererror(a1, a2, a3);"), "{file}: {out}");
        assert!(!out.contains("falls through to") && !out.contains("__debugbreak"), "{file}: {out}");
    }
    let off = objdump_env(&["--decompile", &fx("objects/wpart_64.obj")], &[("KIRE_OBJECTS_AS_THEY_ARE", "1")]);
    assert!(!off.contains("laid out by Kire"), "{off}");
    // In a project: an object, whose variables have their sizes.
    let o = Project::new("windowsobjects");
    o.run(&["add", "--no-deps", &fx("objects/wpart_64.obj")]);
    let l = o.run(&["list"]);
    assert!(l.contains("object  pei-x86-64"), "{l}");
    let i = o.run(&["imports", "wpart_64.obj"]);
    assert!(i.contains("verbose") && i.contains("printf"), "{i}");
}

/// Change 1054: functions a stripped program hides. MSVC's code built for
/// size has no padding between them, its x64 clean-up pieces are referred
/// to by nothing, and a computed goto's labels aren't functions where no
/// unwind data says so. starts32.s, starts64.s, labels.c.
#[test]
fn where_functions_start_without_padding_or_unwind_data() {
    let found = |file: &str, off: &str| -> Vec<u64> {
        let mut c = kire_cmd();
        c.args(["--functions", &fx(&format!("starts/{file}"))]);
        for o in off.split_whitespace() {
            c.env(o, "1");
        }
        let out = c.output().expect("run kire");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| u64::from_str_radix(l.split(' ').next()?, 16).ok())
            .collect()
    };
    // `_start`, `_worker`, `_make`, ..., `_fail`, in order.
    let all: Vec<u64> = [0, 0x11, 0x1a, 0x24, 0x34, 0x39, 0x46, 0x53, 0x5d, 0x67, 0x7b, 0x83, 0x86]
        .iter()
        .map(|o| 0x401000 + o)
        .collect();
    assert_eq!(found("starts32.exe", ""), all);
    for (off, missed) in [
        ("KIRE_REF_AFTER_RET_OFF", 0x401011),
        ("KIRE_LONG_JUMP_NEAR_OFF", 0x401024),
        ("KIRE_METHOD_TABLES_OFF", 0x40105d),
        ("KIRE_METHOD_TABLES_OFF KIRE_EH_PROLOG_START_OFF", 0x401067),
    ] {
        assert!(!found("starts32.exe", off).contains(&missed), "{off}");
    }
    let pieces = [0x14000103e, 0x14000104a];
    let f = found("starts64.exe", "");
    assert!(pieces.iter().all(|p| f.contains(p)), "{f:x?}");
    assert!(!found("starts64.exe", "KIRE_CLEANUPS_NOT_FOUND").contains(&pieces[0]));
    for (file, functions, labels) in [("labels", 10, 10), ("labels_a64", 10, 10)] {
        assert_eq!(found(file, "").len(), functions, "{file}");
        assert_eq!(found(file, "KIRE_LABEL_TABLES_OFF").len(), functions + labels, "{file}");
    }
}

#[test]
fn functions_option() {
    let run = |args: &[&str]| {
        let out = kire_cmd()
            .args(args)
            .output()
            .expect("run kire");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let out = run(&["--functions", &fx("hello")]);
    // (The PLT's header named `.plt`, as objdump does.)
    assert_has(&out, "Functions: 13 (13 named, 4 import stubs)");
    assert!(
        out.lines()
            .any(|l| l.starts_with("0000000000001070") && l.contains("puts@plt  -> puts")),
        "{out}"
    );
    // Stripped PE: found by the entry point and .pdata; sections filter.
    let out = run(&["--functions", &fx("win.exe")]);
    assert_has(&out, "entry,unwind");
    assert_has(&out, "exported_fn  [exported]");
    // exported_fn has no .pdata entry (a leaf): its size is measured.
    assert!(
        out.lines()
            .any(|l| l.starts_with("0000000140001000        e ")),
        "{out}"
    );
    let out = run(&["--functions", "-j", ".nothing", &fx("win.exe")]);
    assert_has(&out, "Functions: 0");
}

#[test]
fn os2_self_extractor_archive_after_the_module() {
    // An LX program with a RAR archive after it (RAR 2.50's OS/2
    // self-extractor's layout): file offsets are of the file itself, not
    // of the image rebuilt from it, so the archive is its overlay, found,
    // listed, and its files taken out by `unpack`.
    let p = Project::new("lxsfx");
    let mut bytes = std::fs::read(fx("lx/hello.exe")).unwrap();
    let module_end = bytes.len();
    // Marker, archive header, one stored file, end of archive.
    bytes.extend_from_slice(b"Rar!\x1a\x07\x00");
    bytes.extend_from_slice(&[0, 0, 0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]);
    let name = b"README.TXT";
    let data = b"hello from the archive\n";
    let mut h = vec![0u8, 0, 0x74, 0, 0x80];
    h.extend_from_slice(&((32 + name.len()) as u16).to_le_bytes());
    h.extend_from_slice(&(data.len() as u32).to_le_bytes());
    h.extend_from_slice(&(data.len() as u32).to_le_bytes());
    // (Host OS, the file's CRC32, its time, version 2.0, stored.)
    h.push(2);
    h.extend_from_slice(&0x652e_16f2u32.to_le_bytes());
    h.extend_from_slice(&[0, 0, 0, 0, 20, 0x30]);
    h.extend_from_slice(&(name.len() as u16).to_le_bytes());
    h.extend_from_slice(&[0x20, 0, 0, 0]);
    h.extend_from_slice(name);
    bytes.extend_from_slice(&h);
    bytes.extend_from_slice(data);
    bytes.extend_from_slice(&[0, 0, 0x7b, 0, 0x40, 7, 0]);
    let file = p.dir.join("sfx.exe");
    std::fs::write(&file, &bytes).unwrap();
    p.run(&["add", "--no-deps", file.to_str().unwrap()]);
    let out = p.run(&["file", "sfx.exe"]);
    assert_has(&out, &format!("sfx.exe ({:#x} bytes):", bytes.len()));
    assert_has(&out, "object 1 page 1 (address 0x10000)");
    assert_has(
        &out,
        &format!(
            "Overlay: {:#x} bytes at file offset {module_end:#x}",
            bytes.len() - module_end
        ),
    );
    let out = p.run(&["file", "--scan", "sfx.exe"]);
    assert_has(&out, "RAR archive: 1 file, 23 bytes unpacked: README.TXT");
    // Its files taken out by `unpack`, the stub not run.
    let out = p.run(&["unpack", "sfx.exe"]);
    assert_has(
        &out,
        &format!(
            "a RAR archive at file offset {module_end:#x} (after the program): 1 file, each with its CRC32 right:"
        ),
    );
    assert_has(&out, "README.TXT (23 bytes, not a program)");
    let got = std::fs::read(p.dir.join("project.carved/sfx.exe.extracted/README.TXT")).unwrap();
    assert_eq!(got, data);
}

#[test]
fn os2_lx_executable_read() {
    // An OS/2 LX program (laid out by make_lx.py): its objects at their
    // addresses, an iterated (EXEPACK) page expanded, its fixups applied
    // (the file has zeros there), imports by ordinal named, exports from
    // the entry table and its name tables.
    let lx = fx("lx/hello.exe");
    let out = objdump(&["-h", &lx]);
    assert_has(&out, "file format lx-i386");
    assert_has(&out, " OBJ1          0000012b  00010000");
    assert_has(&out, " OBJ4_16 ");
    let out = objdump(&["-s", "-j", "OBJ3", &lx]);
    assert_has(&out, "OS/2 LX OS/2 LX ");
    let out = objdump(&["--functions", &lx]);
    assert_has(&out, "scale  [exported]");
    assert_has(&out, "checksum  [exported]");
    assert_has(&out, "DosWrite  -> DOSCALLS.DLL!DosWrite");
    assert_has(&out, "HELPER  -> HELPERS.DLL!HELPER");
    let d = decompiled("lx/hello.exe", "entry");
    assert_has(&d, "DosWrite(1, \"Hello from OS/2\\r\\n\", 17, &var_14);");
    assert_has(
        &d,
        "if (DosOpen(\"README\", &g_20024, &var_10, 0, 0, 1, 64, 0) == 0) {",
    );
    assert_has(&d, "ebx = checksum(0x30000, 0x1000);");
    assert_has(&d, "DosExit(1, ebx + HELPER(7));");
    let d = decompiled("lx/hello.exe", "checksum");
    assert_has(&d, "% 0xfff1;");
    // Run: OS/2's functions have stand-ins (DosWrite to the console,
    // DosOpen of a file that isn't there), `mul`'s high half runs.
    let p = Project::new("lxrun");
    p.run(&["add", "--no-deps", &lx]);
    let out = p.try_run(&["run", "hello.exe", "entry"]).1;
    assert_has(
        &out,
        "called: DosOpen (1x), DosWrite (1x), HELPER (1x), checksum (1x), scale (1x)",
    );
    assert_has(&out, "output:\nHello from OS/2");
    // Its strings by the file's own offsets: none of the rebuilt image's
    // (its section names, the `.rsolx` note), the name tables' read.
    let out = objdump(&["--strings", &lx]);
    assert_has(&out, "00020010  00000610  ascii     OBJ2");
    assert_has(&out, "(fixup section)                 \"DOSCALLS\"");
    assert_has(&out, "(non-resident name table)       \"hello: LX sample\"");
    assert!(
        !out.contains("rsolx") && !out.contains("(headers)"),
        "{out}"
    );
    // In a project: the file's own hash kept (not the rebuilt image's),
    // the code kept, the build facts OS/2's with what the module is.
    let p = Project::new("lx");
    let out = p.run(&["add", &lx]);
    assert_has(&out, "decompiled code kept for 3 functions");
    let out = p.run(&["info", "hello.exe"]);
    assert_has(&out, "format:      lx-i386");
    assert_has(&out, "target  OS/2 (32-bit, LX)  [LX header]");
    assert_has(
        &out,
        "module HELLO (hello: LX sample); 4 objects (1 code 32-bit at 0x10000,",
    );
    assert_has(&out, "4 code 16-bit at 0x40000); 13 fixups applied");
    assert!(!out.contains("PE subsystem"), "{out}");
}

#[test]
fn os2_self_extractor_run_to_the_end_when_at_hand() {
    // RAR 2.50's OS/2 self-extractor (`KIRE_RAR250P`: its path; not in the
    // repository) run in the emulator with OS/2's stand-ins, the archive
    // reader turned off: its stub extracts its 23 files, each the
    // decoder's; its thunks to 16-bit functions named.
    let Ok(path) = std::env::var("KIRE_RAR250P") else {
        return;
    };
    let out = objdump(&["--functions", &path]);
    assert_has(&out, "Vio16GetAnsi");
    assert_has(&out, "Kbd16CharIn");
    let p = Project::new("os2run");
    let q = Project::new("os2dec");
    for x in [&p, &q] {
        x.run(&["add", "--no-deps", &path]);
    }
    let out = kire_cmd()
        .arg("db")
        .arg(&p.db)
        .args(["unpack", "rar250p.exe"])
        .env("KIRE_RAR_OFF", "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert_has(&text, "and wrote 23 files (the program exited (code 0))");
    q.run(&["unpack", "rar250p.exe"]);
    let dir = |x: &Project| x.dir.join("project.carved/rar250p.exe.extracted");
    let mut n = 0;
    for e in std::fs::read_dir(dir(&q)).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().to_string_lossy().into_owned();
        let other = std::fs::read_dir(dir(&p))
            .unwrap()
            .map(|f| f.unwrap())
            .find(|f| f.file_name().to_string_lossy().eq_ignore_ascii_case(&name))
            .unwrap_or_else(|| panic!("{name} not extracted by the stub"));
        assert_eq!(
            std::fs::read(e.path()).unwrap(),
            std::fs::read(other.path()).unwrap(),
            "{name}"
        );
        n += 1;
    }
    assert_eq!(n, 23);
}

#[test]
fn register_argument_filled_into_a_passed_struct() {
    // A 32-bit function taking ecx and edx (Office 97's convention, as
    // MSACCESS's RegisterWindowClass with the window procedure in edx):
    // edx goes into a field of a struct on the stack whose address is
    // passed on, so it is an argument though only that field uses it; ecx
    // goes through eax first (`lea eax, [ecx+1]`), not a `push ecx`
    // making room.
    let d = decompiled("decompile/regstruct32", "sub_8049020");
    assert_has(
        &d,
        "int32_t sub_8049020(int32_t a1, int32_t a2, int32_t a3)",
    );
    assert_has(&d, "var_1c[0] = a1 + 1;");
    assert_has(&d, "var_1c[1] = a2;");
    // The switches put back the old reading: edx dropped with only the
    // first slot of the struct read; ecx dropped as a room-making store.
    for sw in ["KIRE_TAKEN_FIRST_SLOT_ONLY", "KIRE_ROOM_PUSH_ANY_REG"] {
        let off = objdump_env(
            &["--decompile=0x8049020", &fx("decompile/regstruct32")],
            &[(sw, "1")],
        );
        assert!(
            !off.contains("var_1c[1] = a2;"),
            "{sw} had no effect:\n{off}"
        );
    }
}

#[test]
fn window_procedure_through_a_wrapper_in_a_register() {
    // A window procedure passed in edx to the program's own __fastcall
    // wrapper of RegisterClassA (MSACCESS's RegisterWindowClass): the
    // wrapper's parameter is a WNDPROC (the field it fills), so the
    // function passed is a window procedure, read as one, and the event
    // map lists the class with its messages.
    let f = fx("regwrap/regwrap.exe");
    let out = objdump(&["--decompile", &f]);
    assert_has(
        &out,
        "int32_t sub_401020(const char* a1, LRESULT (*a2)(HWND, UINT, WPARAM, LPARAM), int32_t a3)",
    );
    assert_has(
        &out,
        "LRESULT sub_401000(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam)",
    );
    assert_has(&out, "if (msg != WM_DESTROY) {");
    let off = objdump_env(&["--decompile", &f], &[("KIRE_FIELD_PARAM_TYPES_OFF", "1")]);
    assert!(!off.contains("WM_DESTROY"), "{off}");
    let p = Project::new("regwrap");
    p.run(&["add", "--no-deps", &f]);
    let ev = p.run(&["events", "regwrap.exe"]);
    assert_has(
        &ev,
        "Window class \"Frame\": sub_401000 (registered in sub_401020)",
    );
    assert_has(&ev, "WM_DESTROY (line 8): PostQuitMessage");
    let (_, off, _) = p.try_run_env(
        &["events", "regwrap.exe"],
        &[("KIRE_WRAPPED_WNDPROC_OFF", "1")],
    );
    assert!(!off.contains("Window class"), "{off}");
    // A second class through the same wrapper: each procedure with the
    // class name passed with it, not both.
    assert_has(
        &ev,
        "Window class \"Hooked\": sub_40116c (registered in sub_401020)",
    );
    let (_, off, _) = p.try_run_env(
        &["events", "regwrap.exe"],
        &[("KIRE_PAIRED_CLASSES_OFF", "1")],
    );
    assert_has(&off, "\"Hooked\" / \"Frame\"");
    // A wrapper taking a class number: the name from the program's table
    // of names (`*(a1 * 4 + 0x402000)`), as MSACCESS's
    // RegisterWindowClass does.
    assert_has(
        &ev,
        "Window class \"Numbered\": sub_401130 (registered in sub_401080)",
    );
    let (_, off, _) = p.try_run_env(
        &["events", "regwrap.exe"],
        &[("KIRE_TABLE_CLASSES_OFF", "1")],
    );
    assert!(!off.contains("\"Numbered\""), "{off}");
}

#[test]
fn message_copied_while_its_slot_holds_a_result() {
    // hookproc.s, as MSACCESS's MainFrameWndProc: msg copied to edi, its
    // stack slot lent to a filter for the result (`&msg`, `return msg`).
    // The procedure sits right after another function and is moved into
    // edx before the call that registers it: found all the same. The copy
    // is the message: `msg_2`, a UINT, compared with WM_ names.
    let f = fx("regwrap/regwrap.exe");
    let out = objdump(&["--decompile=sub_40116c", &f]);
    assert_has(
        &out,
        "LRESULT sub_40116c(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam)",
    );
    assert_has(&out, "    UINT msg_2;\n");
    assert_has(&out, "msg_2 = msg;");
    assert_has(&out, "(hwnd, msg_2, lparam, &msg)");
    assert_has(&out, "if (msg_2 == WM_DESTROY) {");
    assert_has(&out, "return msg;");
    let off = objdump_env(
        &["--decompile=sub_40116c", &f],
        &[("KIRE_PARAM_COPY_NAMES_OFF", "1")],
    );
    assert!(!off.contains("msg_2"), "{off}");
    let off = objdump_env(&["--functions", &f], &[("KIRE_INNER_REF_OFF", "1")]);
    assert!(!off.contains("40116c"), "{off}");
}

#[test]
fn pieces_not_tail_called_functions() {
    // GCC's `classify.cold` is a piece of `classify`; a function another
    // tail-calls is not a piece of it (its tail call's block starts at the
    // target but holds only the jump): pushes32's 0x4070f5, tail-called by
    // 0x402353, and lua's luaV_lessthan by lua_compare had been.
    let p = Project::new("pieces-cold");
    p.run(&["add", "--no-deps", &fx("decompile/jtcold")]);
    assert_has(
        &p.run(&["functions", "jtcold"]),
        "classify.cold  (piece of classify)",
    );
    let q = Project::new("pieces-tail");
    q.run(&["add", "--no-deps", &fx("decompile/pushes32.exe")]);
    assert_eq!(
        scalar(
            &q,
            "SELECT COUNT(*) FROM functions WHERE address IN (0x4070f5, 0x407039, 0x411d43) AND piece_of IS NOT NULL"
        ),
        "0"
    );
    assert_ne!(
        scalar(
            &q,
            "SELECT COUNT(*) FROM functions WHERE piece_of IS NOT NULL"
        ),
        "0"
    );
}

#[test]
fn mcp_answers_while_an_old_analysis_is_made_again() {
    // A project analysed by an older Kire: the MCP server answers at
    // once and makes the analysis again in the background (the desktop
    // app had shown the server as starting for minutes), finished before
    // it exits; a binary already analysed by this version isn't again.
    use serde_json::json;
    let p = Project::new("refresh-bg");
    p.run(&["add", "--no-deps", &fx("msvcgui/msvcgui.exe")]);
    let mark_old = "UPDATE meta SET value = '1' WHERE key = 'analysis_version'";
    let c = rusqlite::Connection::open(&p.db).unwrap();
    c.execute_batch(&format!(
        "{mark_old}; UPDATE analysis_runs SET analysis_version = '1';"
    ))
    .unwrap();
    drop(c);
    let r = mcp(&p, &[], &[tool(1, "project_info", json!({}))]);
    assert_has(
        r[&1]["result"]["content"][0]["text"].as_str().unwrap(),
        "\"analysis\"",
    );
    let version = analysis_version();
    assert_eq!(
        scalar(&p, "SELECT value FROM meta WHERE key = 'analysis_version'"),
        version
    );
    assert_has(
        &scalar(&p, "SELECT why FROM analysis_runs ORDER BY id DESC LIMIT 1"),
        "analysis from an older Kire (1)",
    );
    // Cut short after the binary was done: not analysed again.
    let c = rusqlite::Connection::open(&p.db).unwrap();
    c.execute_batch(&format!(
        "{mark_old}; INSERT INTO meta(key, value) VALUES ('analysis_refresh', '{version}:1');"
    ))
    .unwrap();
    drop(c);
    let runs = scalar(&p, "SELECT COUNT(*) FROM analysis_runs");
    mcp(&p, &[], &[tool(1, "project_info", json!({}))]);
    assert_eq!(scalar(&p, "SELECT COUNT(*) FROM analysis_runs"), runs);
    assert_eq!(
        scalar(&p, "SELECT value FROM meta WHERE key = 'analysis_version'"),
        version
    );
}

#[test]
fn subtraction_chain_on_a_kept_result() {
    // subchain32.s, as MSACCESS's AppInit with _setjmp3's error code: the
    // result kept in a copy, tested before, then stepped down a chain of
    // subtractions: a switch on the copy.
    let d = decompiled("decompile/subchain32", "sub_8049011");
    assert_has(&d, "switch (result) {");
    assert_has(&d, "case 2052:");
    assert_has(&d, "case 2054:");
    assert_has(&d, "case 7859:");
    assert!(!d.contains("eax -= 2052"), "{d}");
    let off = objdump_env(
        &["--decompile=sub_8049011", &fx("decompile/subchain32")],
        &[("KIRE_CHAIN_COPIES_OFF", "1")],
    );
    assert!(off.contains("eax -= 2052"), "{off}");
}

#[test]
fn nested_try_blocks() {
    // eh/nested.cpp (clang for the MSVC ABI, and g++): try blocks nested
    // several ways. MSVC's tables flatten them (a range's clauses are those
    // of every block it is in); the blocks come back nested, an inner
    // catch's funclet inside the outer block, the code after the inner
    // block that can't throw in the outer one.
    let exe = fx("eh/nested.exe");
    let out = objdump(&["--decompile=inner_outer", "-C", &exe]);
    assert_has(
        &out,
        "    try {\n        try {\n            may_throw(v);\n        } catch (int x) {\n            ecx = x;\n            var_24 = ecx;\n            may_throw(-ecx);\n        }\n        var_24 += 10;\n    } catch (eh2::Error &e) {\n        var_24 = e.code + 100;\n    }\n    return var_24;",
    );
    // A rethrow in the inner catch, caught by the outer.
    let out = objdump(&["--decompile=rethrow", "-C", &exe]);
    assert_has(
        &out,
        "        } catch (eh2::Fatal &) {\n            counter++;\n            throw;\n        }\n    } catch (eh2::Error &e) {",
    );
    // clang splits the outer __finally's range around the inner __try:
    // joined, the __except inside it; the __except handler's way back into
    // the function's code isn't its.
    let out = objdump(&["--decompile=seh_nested", "-C", &exe]);
    assert_has(
        &out,
        "    __try {\n        __try {\n            edi = read_int();\n        } __except (EXCEPTION_EXECUTE_HANDLER) {\n            edi = -1;\n        }\n        eax_2 = read_int(q);\n    } __finally {\n        counter++;\n    }",
    );
    // A try in a catch (274): the catch funclet's own block brought in with
    // it, and the funclet its clause runs.
    let out = objdump(&["--decompile=in_catch", "-C", &exe]);
    assert_has(
        &out,
        "    } catch (eh2::Error &) {\n        var_1c = 7;\n        try {\n            may_throw(var_20 - 4);\n        } catch (int x) {\n            var_1c = x;\n        }\n    }\n    return var_1c;",
    );
    // A catch's continuation an entry of the function before the funclets
    // come in (276): nothing worked out past it from the code before
    // (`var_14 = 1; return var_14;` was `return 1`), so the block is
    // written.
    let out = objdump(&["--decompile=guarded_cleanup", "-C", &exe]);
    assert_has(
        &out,
        "    try {\n        may_throw(v);\n        counter--;\n    } catch (...) {\n        return 2;\n    }\n    return 1;\n}",
    );
    // GCC's pads for nested blocks (277): a range's clauses split into the
    // blocks nested there (where a clause starts another range's list),
    // the selector tested through GCC's copy of it, a range in a catch's
    // code that the outer blocks hold said in a note.
    let gcc = fx("eh/nested");
    let out = objdump(&["--decompile=inner_outer", "-C", &gcc]);
    assert_has(
        &out,
        "    try {\n        try {\n            may_throw(a1);\n        } catch (int x) {\n            result = x;\n            may_throw(-result);\n            result += 10;\n            return result;\n        }\n    } catch (eh2::Error &e) {\n        result = e.f_8 + 100;\n        return result;\n    }",
    );
    assert_has(
        &out,
        "// note: landing pad for 0x12ea..0x12ef (in a catch's code)",
    );
    let out = objdump(&["--decompile=rethrow", "-C", &gcc]);
    assert_has(
        &out,
        "        } catch (eh2::Fatal) {\n            counter++;\n            throw;\n        }\n    } catch (eh2::Error &e) {",
    );
    let out = objdump(&["--decompile=in_catch", "-C", &gcc]);
    assert_has(
        &out,
        "        try {\n            may_throw(a1_2 - 4);\n        } catch (int x) {\n            result = x;\n            return result;\n        }\n        return 7;",
    );
}

#[test]
fn frame_handler4_stripped() {
    // eh/nested-fh4.exe: nested.cpp built by MSVC 19.38 /O2, without its
    // PDB. __CxxFrameHandler4's compressed tables: each catch's
    // continuations (the number its funclet returns picks one), the
    // caught object's slot, the catches around a catch funclet (it has no
    // states of its own). MSVC gives each clause an exit of its own: in
    // the clause. (Without the PDB the exe names, which is there on the
    // machine that built it.)
    let exe = fx("eh/nested-fh4.exe");
    let out = objdump(&["--exceptions", "--no-debug-files", &exe]);
    assert_has(
        &out,
        "catch (...) -> sub_140001e30 (0x140001e30), then 0x1400010e7",
    );
    assert_has(
        &out,
        "funclet of sub_140001130 (0x140001130): catch (int)\n  0x140001e90..0x140001ebc\n      catch (eh2::Error &) -> sub_140001ec0",
    );
    // guarded_cleanup.
    let out = objdump(&[
        "--no-debug-files",
        "--decompile",
        "--start-address=0x1400010d0",
        "--stop-address=0x1400010d1",
        &exe,
    ]);
    assert_has(
        &out,
        "    try {\n        sub_140001160(a1);\n        g_140004110--;\n        return 1;\n    } catch (...) {\n        return 2;\n    }\n}",
    );
    // inner_outer: the inner catch in the outer block, its exit with it.
    let out = objdump(&[
        "--no-debug-files",
        "--decompile",
        "--start-address=0x140001130",
        "--stop-address=0x140001131",
        &exe,
    ]);
    assert_has(&out, "        } catch (int var_18) {\n");
    assert_has(
        &out,
        "            sub_140001160(-ecx);\n            ebx = arg_10;\n            return ebx + 10;\n        }\n    } catch (eh2::Error &var_10) {\n        arg_10 = var_10.f_8 + 100;\n        return arg_10;\n    }",
    );
    // rethrow.
    let out = objdump(&[
        "--no-debug-files",
        "--decompile",
        "--start-address=0x1400011e0",
        "--stop-address=0x1400011e1",
        &exe,
    ]);
    assert_has(
        &out,
        "        } catch (eh2::Fatal &) {\n            g_140004110++;\n            throw;\n        }\n    } catch (eh2::Error &var_18) {",
    );
    // in_catch (274): FuncInfo4's catch funclet with a table of its own;
    // its inner catch goes on in it (its funclet returns the number of its
    // continuation on each path).
    let out = objdump(&[
        "--no-debug-files",
        "--decompile",
        "--start-address=0x140001100",
        "--stop-address=0x140001101",
        &exe,
    ]);
    assert_has(
        &out,
        "    } catch (eh2::Error &) {\n        try {\n            sub_140001160(a1 - 4);\n        } catch (int var_18) {\n            return var_18;\n        }\n        return 7;\n    }\n}",
    );
    // seh_nested.
    let out = objdump(&[
        "--no-debug-files",
        "--decompile",
        "--start-address=0x140001200",
        "--stop-address=0x140001201",
        &exe,
    ]);
    assert_has(&out, "    __try {\n        __try {\n");
    assert_has(
        &out,
        "    } __finally {\n        g_140004110++;\n    }\n    return result;\n}",
    );
    // (Change 400, you: q passed to read_int(int *) on the way back from
    // the `__except` block, reloaded from its home slot, which the funclets
    // don't write: typed as p is.)
    assert_has(&out, "int32_t sub_140001200(int32_t* a1, int32_t* a2)\n{");
    // (280, you: the copies kept in memory for the funclets, nothing reading
    // them once they are brought in, left out; the parameter's home slot
    // read as the parameter; the epilogue nothing reaches not printed.)
    assert!(!out.contains("var_18 ="), "{out}");
    assert!(!out.contains("not reached from the entry"), "{out}");
    assert_has(&out, "result += sub_1400012c0(a2);");
}

#[test]
fn exceptions_32bit_msvc() {
    // eh/nested-x86.exe: nested.cpp built by MSVC 19.38 /O2 for 32-bit x86.
    // No tables say where its handlers are: each function registers one
    // in its prologue (a stub naming its FuncInfo, or a scope table with
    // `_except_handler3`), and the try blocks come from the states its
    // code stores at [ebp-4]. Catch blocks are code of the function's,
    // ending with the address it goes on at.
    let exe = fx("eh/nested-x86.exe");
    let out = objdump(&["--exceptions", "-C", &exe]);
    assert_has(
        &out,
        "inner_outer [0x4011c0..0x401265]  handler ___CxxFrameHandler3 (0x402180): C++ exceptions (MSVC FuncInfo)",
    );
    assert_has(
        &out,
        "  0x4011e9..0x40120d\n      catch (int) -> 0x40120d, then 0x401224\n      catch (eh2::Error &) -> 0x40123d, then 0x40124f",
    );
    assert_has(
        &out,
        "      catch (eh2::Error &) -> 0x401166, then 0x401182 or 0x4011a4",
    );
    assert_has(
        &out,
        "      __except (EXCEPTION_EXECUTE_HANDLER) -> 0x4013d0\n      __finally -> 0x40140f",
    );
    // The decompiler: the registration and the stored states left out,
    // the blocks written, a catch block's way back to the function as
    // where its clause goes on, `__finally`'s call on the way out not
    // printed twice.
    let out = objdump(&["--decompile=inner_outer", "-C", &exe]);
    assert_has(
        &out,
        "    try {\n        try {\n            may_throw(v);\n            return 10;\n        } catch (int x) {",
    );
    assert_has(
        &out,
        "    } catch (eh2::Error &e) {\n        r = e.code + 100;",
    );
    assert!(!out.contains("fsdword"), "{out}");
    let out = objdump(&["--decompile=in_catch", "-C", &exe]);
    assert_has(
        &out,
        "    } catch (eh2::Error &) {\n        try {\n            may_throw(v - 4);\n        } catch (int x) {\n            result = x;\n            return result;\n        }\n        return 7;\n    }\n}",
    );
    let out = objdump(&["--decompile=seh_nested", "-C", &exe]);
    assert_has(
        &out,
        "    __try {\n        __try {\n            result = _read_int(p);\n            r = result;\n        } __except (EXCEPTION_EXECUTE_HANDLER) {\n            result = -1;\n        }\n        result += _read_int(q);\n        r = result;\n    } __finally {\n        counter++;\n    }\n    return result;\n}",
    );
    // Stripped (without its PDB).
    let out = objdump(&[
        "--no-debug-files",
        "--decompile",
        "--start-address=0x4010b0",
        "--stop-address=0x4010b1",
        &exe,
    ]);
    assert_has(
        &out,
        "    try {\n        sub_401270(a1);\n        g_4040e0--;\n        return 1;\n    } catch (...) {\n        return 2;\n    }\n}",
    );
}

#[test]
fn winmain_named_from_the_start_up() {
    // An MSVC program without symbols: what its start-up calls with the
    // program's base address first is WinMain (`push 0x400000; call
    // 0x401000`); with GetCommandLineW it would be wWinMain (DPBJ.exe's).
    let out = objdump(&["--decompile", &fx("msvcgui/msvcgui.exe")]);
    assert_has(&out, "int32_t WinMain(HINSTANCE module");
    assert_has(&out, "= WinMain(0x400000, 0, ");
    let out = objdump_env(&["--decompile", &fx("msvcgui/msvcgui.exe")], &[("KIRE_WINMAIN_OFF", "1")]);
    assert!(!out.contains("WinMain"), "{out}");
}

#[test]
fn msvc_startup_runs_to_winmain() {
    // An MSVC program's C library start-up run in the emulator (`unpack`
    // runs a program's own code): its security cookie made from a time
    // and a counter that write values, the locks it sets up reporting
    // success, `GetStartupInfoW`, `fnclex`, a 32-bit `xchg` with memory
    // writing 4 bytes (it cleared the next of the C library's encoded
    // pointers). It gets to WinMain (`push 0x400000; call 0x401000`) and
    // stops at the window's first call.
    let p = Project::new("msvcstart");
    p.run(&["add", "--no-deps", &fx("msvcgui/msvcgui.exe")]);
    let (ok, out, err) = p.try_run(&["unpack", "msvcgui.exe"]);
    assert!(!ok, "{out}");
    assert!(
        err.contains("stopped at 0x40104e: it calls LoadCursorA"),
        "{err}"
    );
}

#[test]
fn one_stack_area_two_structs() {
    // regwrap/shared.c: a WNDCLASSEXA in one branch, a WNDCLASSA 8 bytes
    // into the same stack bytes in the other (MSACCESS's
    // RegisterWindowClass). Each branch fills its own struct, rather than
    // the second's fields printed as the first's (`wc.hIconSm = a3`).
    let out = objdump(&["--decompile", &fx("regwrap/shared.exe")]);
    assert_has(&out, "WNDCLASSEXA wc;");
    assert_has(&out, "WNDCLASSA wc_2;");
    assert_has(&out, "wc_2.lpszClassName = a3;");
    assert_has(&out, "RegisterClassA(&wc_2);");
    assert_has(&out, "wc.lpszClassName = a3;");
    assert!(!out.contains("wc.hIconSm = a3"), "{out}");
    let off = objdump_env(
        &["--decompile", &fx("regwrap/shared.exe")],
        &[("KIRE_SHARED_STACK_OFF", "1")],
    );
    assert!(off.contains("RegisterClassA(&wc.lpfnWndProc)"), "{off}");
}

#[test]
fn byte_argument_in_a_register() {
    // bytereg32.s: a character passed in dl (`mov dl, 0x20` while edx held
    // something else), as MSACCESS's sub_301c4704 takes it: the callee's
    // parameter is a byte, the argument 32; its own reuse of dl for each
    // character read is the byte alone, not `a2 & 0xffffff00 | ...`.
    let out = objdump(&["--decompile", &fx("decompile/bytereg32")]);
    assert_has(&out, "return sub_8049012(\"hello world\", 32);");
    assert_has(&out, "int32_t sub_8049012(char* a1, int8_t a2)");
    // (A `char*` read into a byte variable: no cast, since change 533.)
    assert_has(&out, "dl = *a1;");
    assert!(!out.contains("0xffffff00"), "{out}");
    let off = objdump_env(
        &["--decompile", &fx("decompile/bytereg32")],
        &[
            ("KIRE_BYTE_REG_PARAMS_OFF", "1"),
            ("KIRE_KEPT_BITS32_OFF", "1"),
        ],
    );
    assert!(off.contains("0x12345620"), "{off}");
}

#[test]
fn borland_startup_main_and_enter() {
    // Borland's 32-bit start-up (RAR 2.50's OS/2 self-extractor's): main
    // from the module table the entry point pushes, with C's prototype;
    // its `enter` frame read as a frame; the buffer it reads 2048 bytes
    // into stops at the counter just after it.
    let d = decompiled("decompile/borland32", "main");
    assert_has(&d, "prototype from C's for `main`");
    assert_has(&d, "int main(int argc, char** argv)");
    assert_has(&d, "uint8_t var_80c[2048];");
    assert_has(&d, "var_c = 0;");
    // (Since change 523, the readable view reads bytes of a byte array
    // without a cast.)
    assert_has(&d, "if (var_80c[var_814] == 'R') {");
    assert_has(&d, "return (int32_t)**argv + var_8;");
    assert!(!d.contains("__asm"), "{d}");
}

#[test]
fn dos_program_as_a_file() {
    // A DOS program: read as a file without code (its header, load
    // module and overlay), its strings by file offset, and an archive
    // after it taken out by `unpack`.
    let p = Project::new("dos");
    let mut b = vec![0u8; 0x20];
    b[0..2].copy_from_slice(b"MZ");
    // (Two paragraphs of header; a load module of 0x60 bytes; entry
    // 0000:0010.)
    let load = 0x60usize;
    let total = 0x20 + load;
    b[2..4].copy_from_slice(&((total % 512) as u16).to_le_bytes());
    b[4..6].copy_from_slice(&(total.div_ceil(512) as u16).to_le_bytes());
    b[8..10].copy_from_slice(&2u16.to_le_bytes());
    b[0x14..0x16].copy_from_slice(&0x10u16.to_le_bytes());
    b[0x18..0x1a].copy_from_slice(&0x1cu16.to_le_bytes());
    let mut body = vec![0x90u8; load];
    body[0x20..0x20 + 18].copy_from_slice(b"Hello from DOS!$\0\0");
    b.extend_from_slice(&body);
    let module_end = b.len();
    b.extend_from_slice(b"Rar!\x1a\x07\x00");
    b.extend_from_slice(&[0, 0, 0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]);
    let name = b"A.TXT";
    let data = b"hello from the archive\n";
    let mut h = vec![0u8, 0, 0x74, 0, 0x80];
    h.extend_from_slice(&((32 + name.len()) as u16).to_le_bytes());
    h.extend_from_slice(&(data.len() as u32).to_le_bytes());
    h.extend_from_slice(&(data.len() as u32).to_le_bytes());
    h.push(2);
    h.extend_from_slice(&0x652e_16f2u32.to_le_bytes());
    h.extend_from_slice(&[0, 0, 0, 0, 20, 0x30]);
    h.extend_from_slice(&(name.len() as u16).to_le_bytes());
    h.extend_from_slice(&[0x20, 0, 0, 0]);
    h.extend_from_slice(name);
    b.extend_from_slice(&h);
    b.extend_from_slice(data);
    b.extend_from_slice(&[0, 0, 0x7b, 0, 0x40, 7, 0]);
    let file = p.dir.join("prog.exe");
    std::fs::write(&file, &b).unwrap();
    let out = objdump(&["-f", file.to_str().unwrap()]);
    assert_has(&out, "file format msdos");
    let out = p.run(&["add", "--no-deps", file.to_str().unwrap()]);
    assert_has(&out, "1 added");
    let out = p.run(&["info", "prog.exe"]);
    assert_has(&out, "format:      msdos (i8086, little-endian)");
    let out = p.run(&["file", "prog.exe"]);
    assert_has(&out, "0x00000000..0x00000020  MZ header (0 relocations)");
    assert_has(&out, "load module (16-bit code and data, entry 0000:0010)");
    assert_has(
        &out,
        &format!(
            "Overlay: {:#x} bytes at file offset {module_end:#x}",
            b.len() - module_end
        ),
    );
    let out = p.run(&["strings", "--binary", "prog.exe", "hello from dos"]);
    assert_has(&out, "20       40  ascii   load module");
    let out = p.run(&["functions", "prog.exe"]);
    assert_has(&out, "entry");
    let out = p.run(&["unpack", "prog.exe"]);
    assert_has(
        &out,
        &format!("a RAR archive at file offset {module_end:#x} (after the program): 1 file"),
    );
    let got = std::fs::read(p.dir.join("project.carved/prog.exe.extracted/A.TXT")).unwrap();
    assert_eq!(got, data);
}

#[test]
fn unreadable_files_say_what_they_are() {
    // An executable of a kind not read says which kind, after objdump's
    // own words.
    let dir = std::env::temp_dir().join(format!("rso-what-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mz = |sig: &[u8]| {
        let mut b = vec![0u8; 0xc0];
        b[0..2].copy_from_slice(b"MZ");
        b[0x18] = 0x40;
        b[0x3c] = 0x80;
        b[0x80..0x82].copy_from_slice(sig);
        b
    };
    let mut dos = vec![0u8; 0x200];
    dos[0..2].copy_from_slice(b"MZ");
    dos[0x18] = 0x1c;
    for (name, bytes, want) in [
        (
            // (An LX header with nothing after it: read, and found short.)
            "lx.exe",
            mz(b"LX"),
            ": an OS/2 LX executable that can't be read: past the end",
        ),
        (
            // (An NE header truncated before its 64-byte end: can't be read.)
            "ne.exe",
            mz(b"NE")[..0x90].to_vec(),
            "(an NE executable (16-bit Windows 3.x or OS/2 1.x)",
        ),
        ("le.exe", mz(b"LE"), "(an LE executable"),
        (
            "dos.exe",
            dos.clone(),
            "(a DOS MZ executable (16-bit real mode): not supported)",
        ),
        (
            "text.txt",
            b"just some text\n".to_vec(),
            "file format not recognized\n",
        ),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        let out = kire_cmd()
            .args(["-h", path.to_str().unwrap()])
            .output()
            .expect("run kire");
        assert!(!out.status.success());
        assert_has(&String::from_utf8_lossy(&out.stderr), want);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// kire (not `db`) with the given arguments; returns stdout.
fn objdump(args: &[&str]) -> String {
    objdump_env(args, &[])
}

fn objdump_env(args: &[&str], env: &[(&str, &str)]) -> String {
    let mut cmd = kire_cmd();
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run kire");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn a_lambdas_closure_from_the_pdb_is_a_struct() {
    // lambda.cpp (change 929): the PDB's closure type of a lambda that
    // captures, `scaled::<lambda_0>`, kept: C that compiles defines it
    // with its member and passes it by its C name (before, the parameter
    // was `scaled::<lambda_0> f` and nothing defined it).
    let p = Project::new("lambda");
    p.run(&["add", "--no-deps", &fx("types/lambda.exe")]);
    let c = p.run(&["export-c", "--all", "lambda.exe"]);
    assert_has(&c, "struct scaled__lambda_0 {\n    int* base;\n}");
    assert!(!c.contains("::<lambda_0>"), "{c}");
}

#[test]
fn pdb_files() {
    let exe = fx("dbg/win/shapes.exe");
    // Without the PDB: three unnamed functions.
    assert_has(
        &objdump(&["--functions", "--no-debug-files", &exe]),
        "Functions: 6 (0 named",
    );

    // With it (next to the binary): every function, static and virtual
    // ones too, with names, sizes and MSVC names demangled by -C.
    let out = objdump(&["--functions", "-C", &exe]);
    assert_has(&out, "shapes.pdb (next to the binary)");
    assert_has(&out, "Functions: 8 (8 named");
    assert_has(
        &out,
        "public: virtual int __cdecl geo::Rect::area(void) const",
    );
    assert!(
        out.lines().any(|l| l.starts_with("0000000140001060")
            && l.contains("debug")
            && l.ends_with("helper")),
        "{out}"
    );

    // A PDB from another build is refused.
    let out = objdump(&[
        "--functions",
        "--debug-file",
        &fx("dbg/win/other/shapes.pdb"),
        &exe,
    ]);
    assert_has(
        &out,
        "not found: shapes.pdb (DA9F9C0BFA89ED864C4C44205044422E1)",
    );
    assert_has(&out, "is for another build");
    assert_has(&out, "Functions: 6 (0 named");

    // Labels and line numbers in the disassembly.
    let out = objdump(&["-d", "-l", &exe]);
    assert_has(&out, "0000000140001020 <?total@@YAHAEBUShape@geo@@0@Z>:");
    assert_has(&out, "total():");
    assert_has(&out, "shapes.cpp:31");
    assert_has(&out, "call   140001060 <helper>");

    // A symbol store: name.pdb/GUIDAGE/name.pdb.
    let p = Project::new("pdb-store");
    let bin = p.dir.join("bin");
    let store = p
        .dir
        .join("store/shapes.pdb/DA9F9C0BFA89ED864C4C44205044422E1");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&store).unwrap();
    std::fs::copy(&exe, bin.join("shapes.exe")).unwrap();
    std::fs::copy(fx("dbg/win/shapes.pdb"), store.join("shapes.pdb")).unwrap();
    let lone = bin.join("shapes.exe").to_string_lossy().into_owned();
    assert_has(&objdump(&["--functions", &lone]), "not found: shapes.pdb");
    let out = objdump(&[
        "--functions",
        "--debug-dir",
        p.dir.join("store").to_str().unwrap(),
        &lone,
    ]);
    assert_has(&out, "(symbol store)");
    assert_has(&out, "Functions: 8 (8 named");
}

#[test]
fn separate_dwarf_files() {
    // ELF: .gnu_debuglink next to the binary.
    let tool = fx("dbg/linux/tool");
    let out = objdump(&["--functions", &tool]);
    assert_has(&out, "tool.debug (debuglink)");
    assert!(
        out.lines()
            .any(|l| l.contains("debug") && l.ends_with("  square")),
        "{out}"
    );
    assert_has(&objdump(&["-d", "-l", &tool]), "tool.c:11");

    // ...or by build ID under a debug root.
    let p = Project::new("buildid");
    std::fs::copy(&tool, p.dir.join("tool")).unwrap();
    let lone = p.dir.join("tool").to_string_lossy().into_owned();
    let out = objdump(&[
        "--functions",
        "--debug-dir",
        &fx("dbg/linux/debugroot"),
        &lone,
    ]);
    assert_has(&out, "(build ID)");
    assert_has(&out, "sum_squares");

    // Mach-O: a .dSYM bundle next to the binary.
    let mtool = fx("dbg/mac/mtool");
    let out = objdump(&["--functions", &mtool]);
    assert_has(&out, "(dSYM next to the binary)");
    assert!(out.lines().any(|l| l.ends_with("  _twice")), "{out}");
    assert_has(&objdump(&["-d", "-l", &mtool]), "mtool.c:8");
}

#[test]
fn debug_files_in_projects() {
    let p = Project::new("dbg");
    let out = p.run(&[
        "add",
        "--no-deps",
        &fx("dbg/win/shapes.exe"),
        &fx("dbg/linux/tool"),
        &fx("dbg/mac/mtool"),
    ]);
    assert_has(&out, "8 functions, debug file ");
    assert_has(
        &p.run(&["info", "shapes.exe"]),
        "shapes.pdb (next to the binary)",
    );
    let fns = p.run(&["functions", "shapes.exe", "total"]);
    assert_has(
        &fns,
        "int __cdecl total(struct geo::Shape const &, struct geo::Shape const &)",
    );
    assert_has(&fns, "at shapes.cpp:30");
    assert_has(
        &p.run(&["functions", "tool", "square"]),
        "square  at tool.c:6",
    );
    assert_has(
        &p.run(&["functions", "mtool", "twice"]),
        "_twice  at mtool.c:3",
    );

    // A copy without its PDB, then the PDB found through --debug-dir: the
    // unchanged binary's functions are found again.
    let q = Project::new("dbg-later");
    std::fs::copy(fx("dbg/win/shapes.exe"), q.dir.join("shapes.exe")).unwrap();
    let lone = q.dir.join("shapes.exe").to_string_lossy().into_owned();
    assert_has(&q.run(&["add", "--no-deps", &lone]), "6 functions");
    assert_has(
        &q.run(&["info", "shapes.exe"]),
        "debug file:  not found: shapes.pdb",
    );
    let out = q.run(&["add", "--no-deps", "--debug-dir", &fx("dbg/win"), &lone]);
    assert_has(&out, "unchanged, 8 functions found with debug file");
    // Searching again without the directory keeps what was found.
    assert_has(&q.run(&["add", "--no-deps", &lone]), "): unchanged");
    assert_has(&q.run(&["info", "shapes.exe"]), "(search directory)");
}

/// A minimal symbol server: serves the files under `root` over HTTP on a
/// free port, until the process ends. Returns the base URL.
fn symbol_server(root: PathBuf) -> String {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            // Skip the headers.
            let mut h = String::new();
            while reader.read_line(&mut h).is_ok_and(|n| n > 2) {
                h.clear();
            }
            let path = line.split_whitespace().nth(1).unwrap_or("/");
            let file = root.join(path.trim_start_matches('/'));
            let mut s = stream;
            match std::fs::read(&file) {
                Ok(data) => {
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        data.len()
                    );
                    let _ = s.write_all(&data);
                }
                Err(_) => {
                    let _ = s.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// kire with the given arguments, without proxy settings (the test
/// server is local); returns (stdout, stderr).
fn objdump_noproxy(args: &[&str]) -> (String, String) {
    let mut cmd = kire_cmd();
    for v in [
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "_NT_SYMBOL_PATH",
    ] {
        cmd.env_remove(v);
    }
    let out = cmd.args(args).output().expect("run kire");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn symbol_servers() {
    const KEY: &str = "DA9F9C0BFA89ED864C4C44205044422E1";
    let p = Project::new("symsrv");
    // The binary alone, and two servers: one with the PDB as it is, one
    // with it compressed (shapes.pd_, a CAB file).
    let bin = p.dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::copy(fx("dbg/win/shapes.exe"), bin.join("shapes.exe")).unwrap();
    let exe = bin.join("shapes.exe").to_string_lossy().into_owned();
    let plain = p.dir.join("plain").join("shapes.pdb").join(KEY);
    std::fs::create_dir_all(&plain).unwrap();
    std::fs::copy(fx("dbg/win/shapes.pdb"), plain.join("shapes.pdb")).unwrap();
    let packed = p.dir.join("packed").join("shapes.pdb").join(KEY);
    std::fs::create_dir_all(&packed).unwrap();
    {
        let mut b = cab::CabinetBuilder::new();
        b.add_folder(cab::CompressionType::MsZip)
            .add_file("shapes.pdb");
        let f = std::fs::File::create(packed.join("shapes.pd_")).unwrap();
        let mut w = b.build(f).unwrap();
        while let Some(mut entry) = w.next_file().unwrap() {
            std::io::copy(
                &mut std::fs::File::open(fx("dbg/win/shapes.pdb")).unwrap(),
                &mut entry,
            )
            .unwrap();
        }
        w.finish().unwrap();
    }
    let plain_url = symbol_server(p.dir.join("plain"));
    let packed_url = symbol_server(p.dir.join("packed"));
    let cache = p.dir.join("cache");
    let cache_s = cache.to_string_lossy().into_owned();

    // Downloaded into the cache and checked.
    let sp = format!("srv*{cache_s}*{plain_url}");
    let (out, err) = objdump_noproxy(&["--functions", "--symbol-path", &sp, &exe]);
    assert_has(&err, "looking for shapes.pdb on 127.0.0.1");
    assert_has(&out, "(symbol server)");
    assert_has(&out, "Functions: 8 (8 named");
    assert!(
        cache
            .join("shapes.pdb")
            .join(KEY)
            .join("shapes.pdb")
            .is_file()
    );

    // Next time from the cache, even offline.
    let (out, err) = objdump_noproxy(&["--functions", "--offline", "--symbol-path", &sp, &exe]);
    assert!(err.is_empty(), "{err}");
    assert_has(&out, "Functions: 8 (8 named");

    // A server without it, then one with a compressed copy; the cache
    // comes from `cache*`.
    let cache2 = p.dir.join("cache2").to_string_lossy().into_owned();
    let sp = format!("cache*{cache2};srv*{plain_url}/nothing;srv*{packed_url}");
    let (out, _) = objdump_noproxy(&["--functions", "--symbol-path", &sp, &exe]);
    assert_has(&out, "Functions: 8 (8 named");
    assert_has(
        &out,
        &format!("cache2{}shapes.pdb", std::path::MAIN_SEPARATOR),
    );

    // Offline with an empty cache: nothing.
    let cache3 = p.dir.join("cache3").to_string_lossy().into_owned();
    let sp = format!("srv*{cache3}*{plain_url}");
    let (out, err) = objdump_noproxy(&["--functions", "--offline", "--symbol-path", &sp, &exe]);
    assert!(err.is_empty(), "{err}");
    assert_has(&out, "not found: shapes.pdb");

    // `db add` too.
    let sp = format!("srv*{cache3}*{plain_url}");
    let mut cmd = kire_cmd();
    for v in [
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ] {
        cmd.env_remove(v);
    }
    let out = cmd
        .args([
            "db",
            p.db.to_str().unwrap(),
            "add",
            "--no-deps",
            "--symbol-path",
            &sp,
            &exe,
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success());
    assert_has(&stdout, "8 functions, debug file ");
    assert_has(&p.run(&["info", "shapes.exe"]), "(symbol server)");
}

#[test]
fn debuginfod_servers() {
    let id = "566100385efc4ace86768074dcde0b8a8c9d6f55";
    let p = Project::new("debuginfod");
    // A server with the debug file at /buildid/ID/debuginfo, and the
    // stripped binary alone in a directory.
    let served = p.dir.join("served/buildid").join(id);
    std::fs::create_dir_all(&served).unwrap();
    std::fs::copy(fx("dbg/linux/tool.debug"), served.join("debuginfo")).unwrap();
    let url = symbol_server(p.dir.join("served"));
    std::fs::copy(fx("dbg/linux/tool"), p.dir.join("tool")).unwrap();
    let tool = p.dir.join("tool").to_string_lossy().into_owned();
    let cache = p.dir.join("cache");
    let run = |extra: &[&str]| {
        let mut cmd = kire_cmd();
        for v in [
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ] {
            cmd.env_remove(v);
        }
        cmd.env("DEBUGINFOD_URLS", format!("{url}/nothing {url}"))
            .env("DEBUGINFOD_CACHE_PATH", &cache);
        let out = cmd
            .args(extra)
            .arg("--functions")
            .arg(&tool)
            .output()
            .unwrap();
        assert!(out.status.success());
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    // Downloaded into the cache (the layout gdb uses)...
    let (out, err) = run(&[]);
    assert_has(&err, &format!("looking for build ID {id} on 127.0.0.1"));
    assert_has(&out, "(debuginfod)");
    assert!(out.lines().any(|l| l.ends_with("  sum_squares")), "{out}");
    assert!(cache.join(id).join("debuginfo").is_file());
    // ...and found there next time, offline.
    let (out, err) = run(&["--offline"]);
    assert!(err.is_empty(), "{err}");
    assert_has(&out, "(debuginfod cache)");
}

#[test]
fn types_option() {
    // ELF with DWARF: layout, bases, bit fields, enums, typedefs, vtables
    // from the run-time type information.
    let out = objdump(&["--types", &fx("types/zoo")]);
    assert_has(&out, "Types: 11");
    assert_has(
        &out,
        "class zoo::Dog : public zoo::Animal, public zoo::Named  // 48 bytes, zoo.cpp:71, dwarf,rtti",
    );
    assert_has(&out, "      40     4  int tricks");
    assert_has(&out, "       0     8  int (**)() _vptr.Animal");
    assert_has(&out, "virtual const char* sound() const  [slot 3]");
    assert_has(&out, "class zoo::Bird : public virtual zoo::Animal");
    assert_has(&out, "enum zoo::Color : unsigned char  // 1 bytes");
    assert_has(&out, "  Blue = 4");
    assert_has(
        &out,
        "typedef zoo::Box<zoo::Point> zoo::PointBox  // 12 bytes",
    );
    assert_has(&out, "(object offset 32): 3 slots");
    // A pattern picks types.
    let out = objdump(&["--types=*Dog", &fx("types/zoo")]);
    assert_has(&out, "Types: 1\n");
    // --types-all alone is enough.
    assert_has(&objdump(&["--types-all", &fx("types/zoo")]), "Types: 11");

    // As C++ declarations, with the layout in comments.
    let out = objdump(&["--types-cpp", &fx("types/zoo")]);
    assert_has(
        &out,
        "namespace zoo {\n\nclass Dog : public Animal, public Named {\n",
    );
    assert_has(
        &out,
        "    // 0x20  Named (base, 8 bytes)\npublic:\n    int tricks;",
    );
    assert_has(&out, "// 0x2c  4 bytes of padding");
    assert_has(&out, "    unsigned int layer : 4;");
    assert_has(&out, "    char bytes[4];");
    assert_has(&out, "template <>\nstruct Box<Point> {");
    assert_has(&out, "typedef Box<Point> PointBox;");
    assert_has(&out, "protected:\n    int legs_;");
    assert_has(
        &out,
        "    virtual const char* sound() const;      // vtable slot 3",
    );

    // PE with its PDB: the same classes, MSVC's layout, and RTTI vtables.
    let out = objdump(&["--types", &fx("types/zoo.exe")]);
    assert_has(
        &out,
        "class zoo::Bird : public virtual zoo::Animal  // 56 bytes, zoo.cpp:79, pdb,rtti",
    );
    assert_has(&out, "       0     8  int* __vbptr");
    assert_has(
        &out,
        "enum zoo::Color : unsigned char  // 1 bytes, zoo.cpp:20, pdb",
    );

    // Without debug information, RTTI still names the polymorphic classes,
    // their bases and vtables.
    for f in ["types/zoo-stripped", "types/nopdb/zoo.exe"] {
        let out = objdump(&["--types", &fx(f)]);
        assert_has(
            &out,
            "class zoo::Dog : public zoo::Animal, public zoo::Named  // rtti",
        );
        assert_has(
            &out,
            "class zoo::Bird : public virtual zoo::Animal  // rtti",
        );
        assert_has(&out, "(object offset 32)");
        assert!(!out.contains("zoo::Point"), "{out}");
    }
    // 32-bit: pointers, `long`s and the base entries half the size.
    let out = objdump(&["--types", &fx("types/zoo32")]);
    assert_has(
        &out,
        "class zoo::Dog : public zoo::Animal, public zoo::Named  // rtti",
    );
    assert_has(&out, "      24        zoo::Named (base)");
    assert_has(
        &out,
        "class zoo::Bird : public virtual zoo::Animal  // rtti",
    );
    assert_has(&out, "      12        zoo::Animal (virtual base)");
    assert_has(&out, "(object offset 24): 3 slots");
}

#[test]
fn methods_this_from_mangled_names() {
    // A class without virtual functions (no vtable, no RTTI): its
    // methods' `this` an object of it all the same.
    use serde_json::json;
    let p = Project::new("methods-this");
    p.run(&["add", "--no-deps", &fx("types/methods")]);
    let r = mcp(
        &p,
        &[],
        &[
            tool(1, "decompile", json!({ "function_id": "Counter::add" })),
            tool(2, "decompile", json!({ "function_id": "Counter::get" })),
        ],
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_has(&text(1), "void Counter::add(struct Counter* this, int a2)");
    assert_has(&text(1), "this->f_0 += a2 * this->f_4;");
    assert_has(&text(2), "int32_t Counter::get(struct Counter* this)");
}

#[test]
fn parameters_typed_from_mangled_names() {
    // Without debug information, a C++ function's parameters as its
    // mangled name declares them: a reference a pointer to the class, a
    // double in xmm0 although it comes second, a `const char*`. One
    // returning a class through a hidden first parameter is left to the
    // code (the places of the rest aren't what the name says).
    use serde_json::json;
    let p = Project::new("signature-types");
    p.run(&["add", "--no-deps", &fx("types/sigs")]);
    let r = mcp(
        &p,
        &[],
        &[
            tool(1, "decompile", json!({ "function_id": "bump" })),
            tool(2, "decompile", json!({ "function_id": "make[abi:cxx11]" })),
        ],
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_has(
        &text(1),
        "void bump(struct Counter* a1, const char* a2, double a3)",
    );
    assert!(!text(2).contains("make[abi:cxx11](int"), "{}", text(2));
}

#[test]
fn types_in_projects() {
    let p = Project::new("types");
    p.run(&[
        "add",
        "--no-deps",
        &fx("types/zoo"),
        &fx("types/zoo-stripped"),
    ]);
    let out = p.run(&["types", "zoo"]);
    assert_has(&out, "11 types");
    assert_has(&out, "zoo::Dog : public zoo::Animal, public zoo::Named");
    // Every vtable slot points at a function the finder knows.
    assert_eq!(
        scalar(
            &p,
            "SELECT COUNT(*) FROM vtable_slots WHERE function_id IS NULL"
        ),
        "0"
    );
    assert_ne!(scalar(&p, "SELECT COUNT(*) FROM vtable_slots"), "0");
    // One type, with the functions in its vtables and what derives from it.
    let out = p.run(&["type", "zoo", "zoo::Dog"]);
    assert_has(&out, "[3] 124a zoo::Dog::sound() const");
    assert_has(&out, "non-virtual thunk to zoo::Dog::name() const");
    let out = p.run(&["type", "zoo", "zoo::Dog", "--cpp"]);
    assert_has(&out, "//   [3] 0x124a zoo::Dog::sound() const");
    let out = p.run(&["type", "zoo", "zoo::Animal"]);
    assert_has(&out, "Derived:\n  zoo::Bird  (zoo)");
    assert_has(&out, "zoo::Dog  (zoo-stripped)");
    // Stripped: the slots are functions found through the vtables.
    let out = p.run(&["type", "zoo-stripped", "zoo::Dog"]);
    assert_has(&out, "[3] 124a sub_124a");
    assert_has(
        &scalar(
            &p,
            "SELECT sources FROM functions f JOIN binaries b ON b.id = f.binary_id
                     WHERE b.name = 'zoo-stripped' AND f.address = 0x124a",
        ),
        "vtable",
    );
    let (ok, _, err) = p.try_run(&["type", "zoo", "zoo::Nothing"]);
    assert!(!ok);
    assert_has(&err, "no type 'zoo::Nothing' in zoo");

    // --no-types leaves them out, and a later add finds them.
    p.run(&["add", "--no-deps", "--no-types", &fx("types/zoo.exe")]);
    assert_has(
        &p.run(&["types", "zoo.exe"]),
        "its types are not in the project",
    );
    p.run(&["add", "--no-deps", &fx("types/zoo.exe")]);
    let out = p.run(&["type", "zoo.exe", "zoo::Bird"]);
    assert_has(&out, "56 bytes, zoo.cpp:79, pdb,rtti");
    assert_has(&out, "zoo::Bird::legs`vtordisp{-4,0}'(void) const");
}

/// The decompiled function `name` of a fixture.
fn decompiled(file: &str, name: &str) -> String {
    let out = objdump(&[&format!("--decompile={name}"), &fx(file)]);
    let start = out
        .find(&format!("// {name} at "))
        .unwrap_or_else(|| panic!("no {name} in:\n{out}"));
    let rest = &out[start..];
    let end = rest.find("\n}\n").map(|i| i + 3).unwrap_or(rest.len());
    rest[..end].to_string()
}

#[test]
fn long_sum_typed_in_time() {
    // longsum.c: fifty loads summed in one statement (bzip2's unrolled
    // BZ_ITER, as MSVC builds sendMTFValues). Each side's type was worked
    // out again at every level of the sum, three times over: bzip2's x86
    // build never finished being added (the MSVC corpus stuck in `add`).
    let t = std::time::Instant::now();
    let out = decompiled("decompile/longsum", "sum");
    assert!(t.elapsed().as_secs() < 30, "{:?}", t.elapsed());
    assert_has(&out, "s[k[49]].a");
}

#[test]
fn variadic_entry_probe_keeps_al() {
    // vaprobe.c: `fail(const char *fmt, ...)` starts `push rax; pop rax`
    // (GCC's probe) before `test al, al`; the pop puts al back, so the
    // vector registers it saves are no `double` parameters, and `grab`'s
    // call (`xor eax, eax`) passes none (BusyBox: 1,037 calls with the
    // wrong number of arguments, 209 after).
    let out = decompiled("decompile/vaprobe", "grab");
    assert_has(&out, "fail(\"out of memory\");");
    let off = objdump_env(
        &["--decompile=grab", &fx("decompile/vaprobe")],
        &[("KIRE_PUSH_POP_AL_OFF", "1")],
    );
    assert_has(&off, "fail(\"out of memory\", xmm0,");
    // AArch64: the entry saves q0-q7 for va_arg (no count of them, as al
    // is on SysV), then loads q0 and q1 again to copy the va_list: what
    // came in is only saved, no `double` parameters (Lua AArch64's 552
    // calls with the wrong number of arguments, 7 after).
    let out = decompiled("decompile/vaprobe-arm64", "grab");
    assert_has(&out, "fail(\"out of memory\");");
    let off = objdump_env(
        &["--decompile=grab", &fx("decompile/vaprobe-arm64")],
        &[("KIRE_AARCH64_VA_VECTORS_OFF", "1")],
    );
    assert_has(&off, "fail(\"out of memory\", d0,");
}

#[test]
fn variadic_call_takes_what_its_format_says() {
    // vafmt.c: `report` jumps on to `warn_msg("bad name '%s'\n", name)`
    // with name still in rsi as it came in: the format's one conversion
    // takes it (it had been dropped), and no register more (BusyBox's
    // `bb_perror_msg("can't execute '%s'", *argv, edx, 126)`).
    let out = decompiled("decompile/vafmt", "report");
    assert_has(&out, "warn_msg(\"bad name '%s'\\n\", a2);");
    let off = objdump_env(
        &["--decompile=report", &fx("decompile/vafmt")],
        &[("KIRE_FORMAT_ARGS_OFF", "1")],
    );
    assert_has(&off, "warn_msg(\"bad name '%s'\\n\");");
}

#[test]
fn remainders_of_a_sum_as_remainders() {
    // `a = (a + p[i]) % 65521`: the sum multiplied by the reciprocal as
    // 64 bits, its upper half zero because the 32-bit add just wrote it
    // (elsewhere the register holds a pointer).
    let d = decompiled("decompile/adler", "checked");
    assert_has(&d, " = (uint32_t)(eax_3 + cl) % 0xfff1;");
    assert_has(&d, " = (uint32_t)(edx + eax_3) % 0xfff1;");
    assert!(!d.contains("0x80078071"), "{d}");
    // Fletcher-16: the sum kept in a copy while its register gets the
    // quotient, and the last remainder read after the loop.
    let d = decompiled("decompile/adler", "page_ok");
    assert_has(&d, "eax = edi % 255;");
    assert_has(&d, "(edi % 255 << 8 | ecx)");
    assert!(!d.contains("/ 255"), "{d}");
    // MSVC's form: `xor edx, edx` two instructions before its `div`.
    let d = decompiled("decompile/divzero.o", "adl2");
    // (`esi` declared unsigned: no cast, since change 532.)
    assert_has(&d, "edx = esi % 0xfff1;");
    // (`edi` used only unsigned: a `uint32_t`, change 518.)
    assert_has(&d, "edi %= 0xfff1;");
    assert!(!d.contains("uint64_t"), "{d}");
}

#[test]
fn tail_call_to_a_function_that_saves_registers() {
    // `pick` restores its registers and jumps to `show` (no names: the
    // fixture is stripped), which nothing calls: a tail call, since
    // `show` saves registers of its own, not a piece of `pick` (where its
    // saves had been stores into `pick`'s frame).
    let d = decompiled("decompile/tailpush", "sub_401015");
    assert_has(&d, "saves rbx, rbp\n");
    assert_has(&d, "return sub_401043(a2, a1, 16);");
    assert!(!d.contains("__movs1"), "{d}");
    // `show`'s compare before `rep movsb` is read after it: the copy
    // leaves the flags alone.
    let d = decompiled("decompile/tailpush", "sub_401043");
    assert_has(&d, "if (a2 < 0) {");
    assert!(!d.contains("__cc_"), "{d}");
}

#[test]
fn decompile_returns_folded() {
    // `result = -1; return result;` is `return -1;` (a constant, the
    // variable of the function's type); a value read from memory stays
    // in its variable.
    let d = decompiled("decompile/flags", "long_string");
    assert_has(&d, "    return -1;\n");
    assert!(!d.contains("result = -1;"), "{d}");
    assert_has(&d, "result = a1->f_18;\n            return result;");
}

#[test]
fn decompile_named_codes_and_characters() {
    // Windows exception codes by name (MinGW's exception filter), and a
    // character passed to the C library as one.
    let d = decompiled("decompile/winptr.exe", "_gnu_exception_handler");
    assert_has(&d, "case EXCEPTION_FLT_DENORMAL_OPERAND:");
    assert_has(&d, "case EXCEPTION_ACCESS_VIOLATION:");
    let out = objdump(&["--decompile", &fx("decompile/ctype-stripped")]);
    assert_has(&out, "strrchr(s, '/')");
}

#[test]
fn decompile_folded_away_code() {
    // gcc's `deregister_tm_clones` compares two link-time addresses that
    // are equal: the call after the test never runs, said in one line.
    let d = decompiled("decompile/allocs", "deregister_tm_clones");
    assert_has(
        &d,
        "that only a test always going the other way led to, left out)",
    );
    assert!(!d.contains("not reached from the entry"), "{d}");
    assert!(!d.contains("not placed by the structuring"), "{d}");
}

#[test]
fn decompile_guarded_loops() {
    // A loop the compiler turned round behind a test of its first round
    // (`if (n != 0) { i = 0; do { ... } while (n != i); }`): the loop that
    // tests first, as written.
    let d = decompiled("decompile/loops32.exe", "sub_401000");
    assert_has(&d, "i = 0;\n    while (ecx != i) {");
    // With its step: `for (rbx = key_dtor_list; rbx != 0; rbx =
    // rbx->next)` (its start once `EnterCriticalSection`, called through
    // a register, is known not to change rbx).
    let d = decompiled("decompile/scale.dll", "__mingwthr_run_key_dtors.part.0");
    assert_has(
        &d,
        "for (rbx = key_dtor_list; rbx != 0; rbx = *(int64_t*)(rbx + 16)) {",
    );
}

#[test]
fn decompile_returns_copied() {
    // clang joins the cases' returns at one `ret`, the value in eax: each
    // case returns its own (`return 10;`), as written, not `result = 10;
    // break; ... return result;`.
    let d = decompiled("decompile/retcopy", "kind");
    assert_has(&d, "return 10;");
    assert_has(&d, "return 7;");
    assert!(!d.contains("result"), "{d}");
    // The table's entries for the values with no case are the default,
    // with the code after the switch: not listed as cases.
    assert_has(
        &d,
        "default:\n        a1->f_8 = limit(a2, 0);\n        return -1;",
    );
    assert!(!d.contains("case 2:"), "{d}");
    // `ecx -= 32` before the table, read by nothing else: the switch on
    // `ecx` with the cases as written, that line gone.
    assert_has(&d, "switch (ecx) {\n    case ' ':");
    assert_has(&d, "case '<': case '=':");
    assert!(!d.contains("ecx -= 32"), "{d}");
    let d = decompiled("decompile/retcopy", "length");
    assert_has(&d, "default:\n        return 0;");
    assert!(!d.contains("case 6:"), "{d}");
    assert!(!d.contains("result"), "{d}");
}

#[test]
fn decompile_go() {
    // Go's register calling convention: arguments and results in rax,
    // rbx, ...; the stack check left out; as many arguments as the
    // function table allows; strings as (address, length); runtime types,
    // itabs, struct fields, and pseudo-Go readability syntax.
    let out = objdump(&["--decompile=main.*", &fx("go/shapes")]);
    assert_has(&out, "func main.Rect.Area(a1 int64, a2 int64) int64");
    assert_has(&out, "return a1 * a2");
    assert_has(&out, "func main.main()");
    assert_has(
        &out,
        "// note: the goroutine's stack check (runtime.morestack) left out: added by the compiler",
    );
    // `Rect{2, 3}` boxed: one object of both its fields, whose address
    // the runtime gets, annotated with the recovered Go runtime type.
    assert_has(&out, "var var_18 [2]int64");
    assert_has(&out, "var_18[1] = 3");
    assert_has(&out, "rax = runtime.convTnoptr(&type:main.Rect, var_18)");
    assert_has(&out, "itab(main.Rect, main.Shape)");
    assert_has(&out, "return a1.H * a1.W");
    // The result saved on the stack around `printlock` and loaded back is
    // the value itself.
    assert_has(&out, "runtime.printint(rax_2)");
    assert_has(&out, "runtime.printunlock()");
    assert!(!out.contains("while (true)"), "{out}");
    let out = decompiled("go/shapes", "runtime.printint");
    assert_has(&out, "runtime.printstring(\"-\")");
    let out = decompiled("go/shapes.exe", "main.main");
    assert_has(&out, "func main.main()");
}

#[test]
fn data_view() {
    // A binary's data, raw and parsed, with names and references.
    let p = Project::new("data");
    p.run(&[
        "add",
        "--no-deps",
        &fx("dbapp/app.exe"),
        &fx("types/zoo.exe"),
        &fx("types/zoo"),
    ]);
    let out = p.run(&["data", "app.exe"]);
    assert_has(&out, ".rdata");
    // PE imports: descriptors, names, hint/name entries, slots and their
    // users.
    let out = p.run(&["data", "app.exe", ".rdata", "--rows", "60"]);
    assert_has(&out, "import descriptor imports from util.dll");
    assert_has(&out, "import name entry core.dll by ordinal 7");
    assert_has(&out, "hint/name hint 0, \"ExitProcess\"");
    assert_has(&out, "import slot kernel32.dll!ExitProcess");
    assert_has(&out, "used by: 14000105b <entry+0x5b>");
    // The function table.
    let out = p.run(&["data", "app.exe", ".pdata"]);
    assert_has(&out, "function table entry function 0x140001000");
    // RTTI and vtables (MSVC).
    let out = p.run(&["data", "zoo.exe", ".rdata", "--rows", "40"]);
    assert_has(&out, "RTTI Class Hierarchy Descriptor for zoo::Dog:");
    assert_has(&out, "pointer 0x140001130 -> zoo::Animal::legs");
    // ELF: vtables with their header, type_info, .dynamic, relocations.
    let out = p.run(&["data", "types/zoo", ".data.rel.ro", "--rows", "40"]);
    assert_has(&out, "vtable header offset to top -32 (zoo::Dog)");
    assert_has(&out, "-> typeinfo for zoo::Dog");
    assert_has(
        &out,
        "RTTI type_info of zoo::Dog: bases zoo::Animal at offset 0, zoo::Named at offset 32",
    );
    let out = p.run(&["data", "types/zoo", ".dynamic", "--rows", "3"]);
    assert_has(&out, "dynamic entry DT_NEEDED \"libc.so.6\"");
    let out = p.run(&["data", "types/zoo", ".rela.dyn", "--rows", "2"]);
    assert_has(&out, "relocation R_X86_64_RELATIVE at 0x3c30");
    // One address: a global in .bss and its user.
    let out = p.run(&["at", "types/zoo", "4014"]);
    assert_has(&out, "0x4014 in .bss");
    assert_has(&out, "in sink (+0x0)");
    assert_has(&out, "referred to by: 121c <main+0x82>");
}

#[test]
fn built_strings() {
    // Strings the code builds with stores: the call they stand for, on
    // each target (8- and 4-byte immediates, 16 bytes copied from
    // .rodata, AArch64's mov/movk), and in the strings list.
    for (f, local) in [
        // (The local is named for where it goes: `strcpy`'s `dst`.)
        ("built/built", "dst"),
        ("built/built.exe", "dst"),
        ("built/built32.exe", "dst"),
        ("built/built-arm64", "dst"),
    ] {
        let out = objdump(&["--decompile", &fx(f)]);
        assert_has(&out, "strcpy(dst, \"hello world, this is\");");
        assert_has(&out, "\"into the global buffer\");");
        assert_has(
            &out,
            &format!("strcpy({local}, \"a longer local string!\");"),
        );
        // `char s[16] = "short"`: the string, then its zeros.
        assert_has(&out, "strcpy(dst, \"short\");");
        assert_has(&out, "memset(dst + 6, 0, 10);");
        // A struct: its name is text, its numbers aren't.
        assert_has(&out, "memcpy(dst, \"name\\0\\0\\0\", 8);");
        assert_has(&out, "wcscpy(dst, L\"wide text here\");");
    }
    let out = objdump(&["--decompile=local", &fx("built/built")]);
    assert_has(&out, "char dst[23];");
    // 32-bit: 0x406241 ("Ab@") is an address in the program too; alone,
    // it is taken for one.
    let out = objdump(&["--decompile=small", &fx("built/built")]);
    assert_has(&out, "strcpy(dst, \"Ab@\");");
    let out = objdump(&["--strings", &fx("built/built32.exe")]);
    assert_has(&out, "built by code        \"a longer local string!\"");
    assert_has(&out, "<_local+0x7> (store)");
    // In a project.
    let p = Project::new("built");
    p.run(&["add", "--no-deps", &fx("built/built")]);
    let out = p.run(&["strings", "hello world"]);
    assert_has(&out, "built by code");
    assert_has(&out, "written by: ");
}

#[test]
fn pdb_data_names() {
    // A PE file keeps no symbols; its PDB names the data: stored as `debug`
    // symbols, and the decompiled code uses them.
    let p = Project::new("pdbdata");
    p.run(&["add", "--no-deps", &fx("types/zoo.exe")]);
    let names = p.run(&[
        "sql",
        "SELECT name, kind, section FROM symbols WHERE binding = 'debug' ORDER BY address",
    ]);
    assert_has(&names, "zoo::Bird::vbtable\tobject\t.rdata");
    assert_has(&names, "zoo::Dog::vftable_for_Named\tobject\t.rdata");
    assert_has(&names, "sink\tobject\t.data");
    assert_eq!(
        scalar(&p, "SELECT size FROM symbols WHERE name = 'sink'"),
        "4"
    );
    // And their types, as DWARF's are (`double scale` read as a double).
    let t = scalar(&p, "SELECT type FROM debug_globals WHERE name = 'sink'");
    assert!(t.contains("int"), "{t}");
}

#[test]
fn packed_programs_said_so() {
    // UPX named by its sections and its mark, with its version; the signs
    // of packing (the entry point outside the code, a stub's imports);
    // ELF too (no sections, its copyright line). Nothing for the same
    // programs unpacked.
    let out = objdump(&["--build", &fx("packed/win32bits-upx.exe")]);
    assert_has(
        &out,
        "UPX 4.22  [sections UPX0, UPX1, UPX2; its mark `UPX!` in the headers]",
    );
    assert_has(
        &out,
        "4 imports only, 4 of them what an unpacking stub needs (ExitProcess, GetProcAddress, LoadLibraryA, VirtualProtect)",
    );
    let out = objdump(&["--build", &fx("packed/fnptrs-upx")]);
    assert_has(&out, "UPX 4.22  [its mark `UPX!` in the headers]");
    for plain in [
        "win32bits/win32bits.exe",
        "decompile/fnptrs",
        "overlay/sfx.exe",
    ] {
        let out = objdump(&["--build", &fx(plain)]);
        assert!(
            !out.contains("packer") && !out.contains("packing"),
            "{plain}: {out}"
        );
    }
}

#[test]
fn unpacked_in_stages() {
    // A Windows program unpacked in stages, as ASProtect's loader does
    // (protector/stages.exe, from stages.py): its entry finds kernel32 by
    // itself (from its return address down to an `MZ`, then the export
    // table read for `GetTickCount`, called; its result is the key); a
    // second stage decrypts a third in its own section and goes on there
    // (not the program's start); the third builds the program in another
    // section with an overlapping `rep movsb` (eight `nop`s from one) and
    // jumps to it.
    let p = Project::new("unpack-stages");
    p.run(&["add", "--no-deps", "--no-code", &fx("protector/stages.exe")]);
    let out = p.run(&["unpack", "stages.exe"]);
    assert_has(&out, "to the original entry point 0x403000");
    let file = p.dir.join("project.carved").join("stages.unpacked.exe");
    let file = file.to_string_lossy().to_string();
    let out = objdump(&["-d", "--start-address=0x403000", "--stop-address=0x40300e", &file]);
    assert_eq!(out.matches("\tnop").count(), 8, "{out}");
    assert_has(&out, "mov    $0x2a,%eax");
    // Each part off: a stop where the third stage starts; no kernel32 to
    // find.
    let (ok, out, err) = p.try_run_env(&["unpack", "stages.exe"], &[("KIRE_UNPACK_SAME_SECTION_OFF", "1")]);
    assert!(ok, "{err}");
    assert_has(&out, "to the original entry point 0x402100");
    let (ok, _, err) = p.try_run_env(&["unpack", "stages.exe"], &[("KIRE_UNPACK_KERNEL32_OFF", "1")]);
    assert!(!ok && err.contains("0xffef0000"), "{err}");
}

#[test]
fn unpacked_in_own_section() {
    // A loader that writes the program over its own first stage, in its
    // entry point's section, and goes there from another section, as
    // ASProtect's does (protector/ownsection.exe, from ownsection.py):
    // stopped there, not at a `ret` it writes there and calls first.
    let p = Project::new("unpack-own-section");
    p.run(&["add", "--no-deps", "--no-code", &fx("protector/ownsection.exe")]);
    let out = p.run(&["unpack", "ownsection.exe"]);
    assert_has(&out, "ran 11 instructions to the original entry point 0x401100");
    let file = p.dir.join("project.carved").join("ownsection.unpacked.exe");
    let file = file.to_string_lossy().to_string();
    let out = objdump(&["-d", "--start-address=0x401100", "--stop-address=0x401106", &file]);
    assert_has(&out, "mov    $0x2a,%eax");
    // Off: no stop there; the program returns.
    let (ok, _, err) = p.try_run_env(&["unpack", "ownsection.exe"], &[("KIRE_UNPACK_OWN_SECTION_OFF", "1")]);
    assert!(!ok && err.contains("returned without running code it wrote"), "{err}");
}

#[test]
fn unpacked_in_place() {
    // A program decrypted in place, as VMProtect's stub does (its own code
    // segment written, not a new mapping): stopped where that code starts
    // running, and written out as it then is in memory, its entry point
    // that one.
    let p = Project::new("unpack-in-place");
    p.run(&["add", "--no-deps", "--no-code", &fx("protector/inplace")]);
    let out = p.run(&["unpack", "inplace"]);
    assert_has(
        &out,
        "it wrote the program in place, in its own segments (45 bytes at 0x600000); it then went there, to 0x600000 (the file's entry point now)",
    );
    let file = p.dir.join("project.carved").join("inplace.unpacked");
    let file = file.to_string_lossy().to_string();
    let out = objdump(&["-f", &file]);
    assert_has(&out, "start address 0x0000000000600000");
    let out = objdump(&["-d", "--start-address=0x600000", "--stop-address=0x600010", &file]);
    assert_has(&out, "mov    $0x1,%eax");
    let out = objdump(&["-s", &file]);
    assert_has(&out, "in place");
    let (ok, _, err) = p.try_run_env(&["unpack", "inplace"], &[("KIRE_UNPACK_IN_PLACE_OFF", "1")]);
    assert!(!ok && err.contains("no program in memory"), "{err}");
}

#[test]
fn aarch64_carries_run() {
    // carrya64.c (change 363): 128-bit sums and differences (`adc`, `sbc`
    // after a compare), and a compare of two (`cmp`, `sbcs`): the carry
    // as AArch64 has it. Checked against Python's arithmetic.
    let p = Project::new("run-carry-a64");
    p.run(&["add", "--no-deps", "--no-code", &fx("decompile/carrya64")]);
    for (args, want) in [
        (vec!["addhi", "1", "18446744073709551615", "2", "1"], "= 4 (0x4)"),
        (vec!["subhi", "5", "0", "1", "1"], "= 3 (0x3)"),
        (vec!["subhi", "5", "2", "1", "1"], "= 4 (0x4)"),
        (vec!["lt", "1", "5", "1", "6"], "= 1 (0x1)"),
        (vec!["lt", "1", "6", "1", "5"], "= 0 (0x0)"),
        (vec!["lt", "0", "18446744073709551615", "1", "0"], "= 1 (0x1)"),
    ] {
        let mut a = vec!["run", "carrya64"];
        a.extend(args);
        assert_has(&p.run(&a), want);
    }
}

#[test]
fn aarch64_float_compares_and_roundings_run() {
    // fpa64.c (item 7): `fccmp` (a float compare only where a condition
    // holds, the NZCV given else), `scvtf d0, d0` (the integer in a float
    // register) and the rounding conversions `fcvtms`, `fcvtps`,
    // `fcvtns`, `fcvtas`, which clang 21 emits for FreeBSD on AArch64 and
    // were left as `__asm`. Run in the emulator, as lifted; checked
    // against the architecture's definitions.
    let p = Project::new("run-fp-a64");
    p.run(&["add", "--no-deps", "--no-code", &fx("decompile/fpa64")]);
    for (args, want) in [
        (vec!["between", "5.0", "0.0", "9.0"], "= 1 (0x1)"),
        (vec!["between", "10.0", "0.0", "9.0"], "= 0 (0x0)"),
        (vec!["between", "--", "-1.0", "0.0", "9.0"], "= 0 (0x0)"),
        (vec!["above", "10.0", "0.0", "9.0"], "= 1 (0x1)"),
        (vec!["above", "5.0", "0.0", "9.0"], "= 0 (0x0)"),
        (vec!["above", "--", "-1.0", "0.0", "9.0"], "= 0 (0x0)"),
        (vec!["tofloat", "--", "-7"], "float -7"),
        (vec!["down", "--", "-2.5"], "= -3 "),
        (vec!["up", "--", "-2.5"], "= -2 "),
        (vec!["up", "2.25"], "= 3 (0x3)"),
        (vec!["even", "2.5"], "= 2 (0x2)"),
        (vec!["even", "--", "-3.5"], "= -4 "),
        (vec!["away", "2.5"], "= 3 (0x3)"),
        (vec!["away", "--", "-2.5"], "= -3 "),
    ] {
        let mut a = vec!["run", "fpa64"];
        a.extend(args);
        assert_has(&p.run(&a), want);
    }
    // As C: no `__asm` left for them.
    let q = Project::new("fp-a64-c");
    q.run(&["add", "--no-deps", &fx("decompile/fpa64")]);
    let c = q.run(&["export-c", "fpa64"]);
    for f in ["between", "above", "tofloat", "down", "up", "even", "away"] {
        let body = c.split(&format!("/* kire: {f} */")).nth(1).unwrap_or("");
        let body = &body[..body.find("\n}").unwrap_or(body.len())];
        assert!(!body.contains("__asm"), "{f}: {body}");
    }
    assert_has(&c, "(int64_t)__rnd_mode(a1, 1)");
}

#[test]
fn aarch64_thread_pointer_and_masked_widening() {
    // tlsa64.c (item 7, change 947): `mrs x, tpidr_el0` is
    // `__builtin_thread_pointer()`, a value the C keeps in its variable;
    // as `__asm` it wrote the register behind the compiler's back and left
    // the variable 0 (FreeBSD AArch64 bzip2's `bzopen_or_bzdopen`). A
    // thread-local's GOT slot (R_AARCH64_TLS_TPREL64) holds its offset
    // from the thread pointer, not its address: read, not named. And a
    // 32-bit variable masked and shifted (`ubfiz`) is widened before the
    // shift (FreeBSD AArch64 Lua's `luaH_free`).
    let p = Project::new("tls-a64");
    p.run(&["add", &fx("decompile/tlsa64")]);
    assert_has(&p.run(&["run", "tlsa64", "own", "3"]), "own(3) = ");
    let spec = r#"{"buffers": {"p": {"size": 4}}, "calls": [{"function": "scaled", "args": [3, {"buffer": "p"}]}]}"#;
    let out = p.run(&["run", "tlsa64", "--spec", spec]);
    assert_has(&out, "= 128 (0x80)");
    assert_has(&out, "+0000  08 00 00 00");
    let c = p.run(&["export-c", "tlsa64"]);
    for f in ["bump", "own"] {
        let body = c.split(&format!("/* kire: {f} */")).nth(1).unwrap_or("");
        let body = &body[..body.find("\n}").unwrap_or(body.len())];
        assert!(!body.contains("__asm"), "{f}: {body}");
        assert!(body.contains("__builtin_thread_pointer()"), "{f}: {body}");
        assert!(!body.contains("= tv_count;"), "{f}: {body}");
    }
    assert_has(&c, "return (uint64_t)((uint32_t)w8 & 0xffffffff) << 4;");
}

#[test]
fn aarch64_switch_table_set_before_its_loop() {
    // swloopa64.c (item 7, change 948): clang sets the jump table's
    // address once, before the loop around the switch, with `adrp` and
    // `add` (an `add`'s destination may be the stack pointer, which had
    // been passed over): the table read, not a computed call (FreeBSD
    // AArch64 SQLite's `exprImpliesNotNull`).
    let p = Project::new("swloop-a64");
    p.run(&["add", "--no-deps", &fx("decompile/swloopa64")]);
    let c = p.run(&["export-c", "swloopa64"]);
    let body = c.split("/* kire: walk */").nth(1).unwrap_or("");
    let body = &body[..body.find("\n}").unwrap_or(body.len())];
    assert!(body.contains("switch ("), "{body}");
    assert!(body.contains("case 35:"), "{body}");
    assert!(!body.contains("(*)()"), "{body}");
    let spec = r#"{"buffers": {"n": {"size": 16, "hex": "1f"}}, "calls": [{"function": "walk", "args": [{"buffer": "n"}, 5]}]}"#;
    assert_has(&p.run(&["run", "swloopa64", "--spec", spec]), "= 10 (0xa)");
}

#[test]
fn aarch64_chains_of_float_compares_and_pools() {
    // fccmp.s: Microsoft's `fccmpe` with N and C both set had stayed
    // assembly, and what it tested was lost. Change 1058.
    let c = objdump(&["--decompile", &fx("decompile/fccmp")]);
    assert!(!c.contains("fccmpe") && !c.contains("__flags"), "{c}");
    assert!(c.contains("return (float)a2 >= (float)a1 && (float)a4 >= (float)a3;"), "{c}");
    // (A constant after the function is no code.)
    assert!(!c.contains("bc.hi") && !c.contains("not reached"), "{c}");
    let p = Project::new("fccmp-a64");
    p.run(&["add", "--no-deps", &fx("decompile/fccmp")]);
    for (f, args, want) in [
        ("both_le", ["1", "1", "2", "3"], 1),
        ("both_le", ["1", "2", "3", "2"], 0),
        ("both_le", ["2", "1", "1", "2"], 0),
        ("both_lt", ["1", "2", "1", "2"], 1),
        ("both_lt", ["1", "1", "1", "2"], 0),
        ("both_lt", ["2", "1", "1", "2"], 0),
        ("both_lt", ["1", "2", "2", "2"], 0),
        ("between", ["2", "1", "2", "2"], 1),
        ("between", ["1", "2", "3", "3"], 0),
        ("between", ["3", "1", "2", "3"], 0),
        ("between", ["2", "1", "3", "1"], 0),
    ] {
        let mut a = vec!["run", "fccmp", f];
        a.extend(args);
        assert_has(&p.run(&a), &format!("= {want} (0x{want})"));
    }
}

#[test]
fn a_byte_passed_and_returned_with_the_rest_of_its_register_left() {
    // bytes64.s: `mov dl, 1` before a call and `mov al, 1` before a return,
    // Microsoft's `bool`s. Change 1061.
    let run = |off: &str| {
        let mut c = kire_cmd();
        c.args(["--decompile", &fx("decompile/bytes64")]);
        if !off.is_empty() {
            c.env(off, "1");
        }
        String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned()
    };
    let c = run("");
    assert_has(&c, "int32_t ask(int32_t* a1)\n");
    assert_has(&c, "return flag(a1, 1) + 1;");
    assert_has(&c, "uint8_t start(int64_t* a1)\n");
    assert!(!c.contains("& -256"), "{c}");
    assert_has(&run("KIRE_BYTE_ARGS_WHOLE"), "return flag(a1, a2 & -256 | 1) + 1;");
    assert_has(&run("KIRE_BOOL_RESULT_ALL_PATHS"), "& -256 | 1;");
    // (`xor al, al`: `return 0;`. Change 1062.)
    let check = &c[c.find("// check at").unwrap()..];
    assert_has(check, "uint8_t check(int32_t* a1, int8_t a2)\n");
    assert_has(check, "return 0;");
    assert_has(&run("KIRE_BYTE_CLEARED_KEPT"), "return rax & -256;");
}

#[test]
fn avx_low_lanes_and_the_rounding_cvtpd2dq() {
    // avxlow.s: `vmovss xmm1, xmm0, xmm1`, `vcmpltsd` and `cvtpd2dq` of
    // Microsoft's maths library. Change 1060.
    let c = objdump(&["--decompile", &fx("decompile/avxlow")]);
    assert!(c.contains("(double)a1 < (double)a2 ? -1 : 0"), "{c}");
    assert!(c.contains("_mm_cvtpd_epi32((double)a1 * 0.5)"), "{c}");
    let p = Project::new("avxlow");
    p.run(&["add", "--no-deps", &fx("decompile/avxlow")]);
    for (args, want) in [
        (vec!["low_of", "0x1111222233334444", "0x5555666677778888"], "(0x1111222277778888)"),
        (vec!["less", "1", "2"], "= -1 "),
        (vec!["less", "2", "2"], "= 0 "),
        (vec!["half", "5"], "= 2 "),
        (vec!["half", "7"], "= 4 "),
    ] {
        let mut a = vec!["run", "avxlow"];
        a.extend(args);
        assert_has(&p.run(&a), want);
    }
}

#[test]
fn except_filters_are_in_their_brackets() {
    // filters.c, by MSVC for three machines: a filter that is one
    // expression is written in the `__except`. Change 1065.
    for (file, access, logged, two) in [
        ("eh/filters.exe", "1400010d0", "140001060", "140001000"),
        ("eh/filters-x86.exe", "401170", "4010b0", "401000"),
        ("eh/filters-arm64.exe", "140001108", "140001088", "140001008"),
    ] {
        let c = objdump(&["--decompile", &fx(file)]);
        let one = |a: &str| {
            let s = &c[c.find(&format!("\n// sub_{a} at")).unwrap()..];
            s[..s.find("\n}").unwrap()].to_string()
        };
        assert_has(&one(access), "__except (_exception_code() == EXCEPTION_ACCESS_VIOLATION) {");
        let l = one(logged);
        assert_has(&l, "(_exception_code(), _exception_info(), ");
        // (One `__try`, not another around keeping the value; the value
        // returned.)
        assert_eq!(l.matches("__try {").count(), 1, "{l}");
        assert_has(&l, "return result;");
        // More than an expression: by its name or address, its code apart.
        assert_has(&one(two), "__except (filter ");
        assert_has(&c, " += 3;\n    return g_");
        // What the C library's start-up passes on, through ARM64's stubs too.
        assert_has(&c, "__except (_seh_filter_exe(_exception_code(), _exception_info())) {");
        assert!(!c.contains("__except_filter"), "{file}");
    }
    let c = objdump(&["--decompile", &fx("eh/filters-arm64.exe")]);
    assert_has(&c, "_initterm_e(0x140002188, 0x1400021a0)");
}

#[test]
fn arm64_windows_funclets_find_their_functions_variables() {
    // funclets-arm64.exe, by MSVC: a clean-up piece reads its function's
    // x29, a `__finally` block gets it as its second argument. Change 1063.
    let c = objdump(&["--decompile", &fx("eh/funclets-arm64.exe")]);
    let one = |a: &str| {
        let s = &c[c.find(&format!("\n// sub_{a} at")).unwrap()..];
        s[..s.find("\n}").unwrap()].to_string()
    };
    assert_has(&one("1400010a0"), "// an exception going through here runs: sub_140001028(&var_20);");
    // (The second object's is `small_one`'s, folded into one: not that
    // function's variable.)
    let two = one("1400010f0");
    assert_has(&two, "// an exception going through here runs: sub_140001028(&var_1c);");
    assert_has(&two, "// an exception going through here runs: sub_140001028(&var_20);");
    // The normal way out has a copy of its own.
    assert_has(&one("140001048"), "if (_abnormal_termination()) {\n            sub_140001168(var_20);");
    // Alone, a parameter, and no result.
    let piece = one("140001250");
    assert_has(&piece, "void sub_140001250(int64_t a1, int64_t a2)");
    assert_has(&piece, "sub_140001028(a2 - 28);");
}

#[test]
fn aarch64_fused_multiply_adds_are_rounded_once() {
    // fma.s: a * a - c is 2^-54 fused, 0 as a multiply and a subtraction.
    // Change 1064.
    let (a, c) = ("0x3ff0000002000000", "0x3ff0000004000000");
    let p = Project::new("fma-a64");
    p.run(&["add", "--no-deps", &fx("decompile/fma")]);
    assert_has(&p.run(&["run", "fma", "nmsub", a, a, c]), "(0x3c90000000000000)");
    assert_has(&p.run(&["run", "fma", "msub", a, a, c]), "(0xbc90000000000000)");
    // C that compiles says so; the readable view is the source's.
    let c = p.run(&["export-c", "fma"]);
    assert_has(&c, "__fused_madd(-__bits_double(a1), __bits_double(a2), __bits_double(a3))");
    assert_has(&c, "__bits_double(a1) * __bits_double(a2) + __bits_double(a3)");
    let c = objdump(&["--decompile", &fx("decompile/fma")]);
    assert!(!c.contains("__fused_madd"), "{c}");
}

#[test]
fn what_the_corpus_at_1067_found() {
    // worse.c: a plain `char` that is unsigned in the program, read before
    // a pointer; eight-byte numbers over a struct with a gap; a `double`
    // made negative by clang's `xorps`, not two `float`s. worse-thumb.s: a
    // bit tested by shifting it into the sign, of a byte printed unsigned.
    // Change 1068.
    let p = Project::new("worse");
    p.run(&["add", "--no-deps", &fx("decompile/worse.so")]);
    let c = p.run(&["export-c", "worse.so"]);
    assert_has(&c, "return (uint8_t)text[-1];");
    assert!(!c.contains("s->at = 1;"), "{c}");
    assert_has(&c, "r = -r;");
    let c = objdump(&["--decompile=level", "--compilable", &fx("decompile/worse-thumb.o")]);
    assert_has(&c, "if ((int32_t)((uint32_t)*(uint8_t*)(");
    // The readable view has the struct's members.
    let c = objdump(&["--decompile", &fx("decompile/worse.so")]);
    assert!(!c.contains("_mm_xor_ps"), "{c}");
}

#[test]
fn what_re2_showed() {
    // deque.cpp: `std::deque`'s end is a `Walk*`, not a `Walk**`, through
    // two alias templates of one name each; a comparator that holds a
    // lambda without captures is passed in no register; a function's second
    // part (gcc's `.part.0`) isn't passed the two structs it dropped.
    // Change 1074.
    let f = fx("decompile/deque");
    let c = objdump(&["-C", "--decompile=push", &f]);
    assert_has(&c, "walk == stack->_M_impl._M_finish._M_last - 1");
    assert_has(&c, "walk[-1].parent = w->parent;");
    let c = objdump(&["--decompile", "--compilable", &f]);
    assert_has(&c, "_part_0(struct Compiler* this, int op, struct Frag* kids, int n);");
    let line = c.lines().find(|l| l.starts_with("void _ZSt25__unguarded_linear_insert")).unwrap_or_default();
    assert!(line.ends_with("(struct Item* __last);"), "{line}");
    let before = [("KIRE_ALIASES_ONE_DEEP", "1"), ("KIRE_DROPPED_BY_ORDER_OFF", "1"), ("KIRE_EMPTY_MEMBERS_PASSED", "1")];
    let c = objdump_env(&["--decompile", "--compilable", &f], &before);
    assert_has(&c, "_M_finish._M_last - 6");
    assert_has(&c, "struct Frag* kids, int n, struct Frag a5, struct Frag a6);");
}

#[test]
fn what_a_lambda_captures_by_name() {
    // lambda.cpp: the class has no name; `lambda_13`, by its line, with
    // what it captured, an array by reference among it. With symbols only
    // its `operator()` has that first, not its `int`; gcc's `.isra` clone
    // has the captures themselves. Change 1075.
    let f = fx("decompile/lambda-clang");
    let c = objdump(&["-C", "--decompile=recolor", &f]);
    assert_has(&c, "class lambda_13 one;");
    assert_has(&c, "one.colors = colors;");
    assert_has(&c, "(const class lambda_13* this, int c)");
    assert_has(&c, "    colors[c_2] = eax_2;");
    let before = objdump_env(&["-C", "--decompile=recolor", &f], &[("KIRE_LAMBDAS_UNNAMED", "1")]);
    assert!(!before.contains("lambda_13"), "{before}");
    let c = objdump(&["-C", "--decompile=recolor", &fx("decompile/lambda")]);
    assert_has(&c, "colors[(int32_t)a5] = eax;");
    assert!(!c.contains("(int32_t)splits"), "{c}");
    let f = fx("decompile/lambda-syms");
    let c = objdump(&["-C", "--decompile", &f]);
    assert!(!c.contains("operator()(int a1"), "{c}");
    assert_has(&objdump_env(&["-C", "--decompile", &f], &[("KIRE_LAMBDA_THIS_OFF", "1")]), "operator()(int a1");
}

#[test]
fn the_nodes_of_maps_and_sets_have_their_values() {
    // nodes.cpp: a std::map and a std::set walked and searched, by pointers
    // to the part of a node the library declares. Change 1076.
    let f = fx("decompile/nodes");
    let c = objdump(&["-C", "--decompile", &f]);
    assert_has(&c, "n += rdi->_M_storage.first * rdi->_M_storage.second.y;");
    assert_has(&c, "v = rdi->_M_storage;");
    assert_has(&c, "if (result->_M_storage.first >= key) {");
    assert_has(&c, "r8->_M_storage.second.x;");
    let c = objdump_env(&["-C", "--decompile=total", &f], &[("KIRE_TREE_NODES_OFF", "1")]);
    assert_has(&c, "n += rdi[8] * rdi[10];");
}

#[test]
fn a_parameters_register_holding_a_node_later() {
    // setpos.cpp, a std::set asked where a member goes (AArch64): x0 holds
    // the set, `this`, and then a node, which was a second `this` of its
    // own type. Change 1077.
    let p = Project::new("setpos");
    p.run(&["add", "--no-deps", &fx("decompile/setpos")]);
    let c = p.run(&["export-c", "setpos"]);
    assert_has(&c, "_M_get_insert_unique_pos(");
    assert!(!c.contains("* this;"), "{c}");
}

#[test]
fn a_pointer_kept_in_an_array_of_numbers() {
    // strtemp.cpp: temporary strings in registers' pieces, `var_48[0][n] =
    // 0`, which C can't compile. Change 1077.
    let p = Project::new("strtemp");
    p.run(&["add", "--no-deps", &fx("decompile/strtemp")]);
    assert_has(&p.run(&["export-c", "strtemp"]), "((char*)var_48[0])[rcx] = 0;");
}

#[test]
fn smart_pointers_and_what_strings_functions_take() {
    // smart.cpp: `std::unique_ptr` and `std::shared_ptr` by `get()`, not by
    // the library's members. Change 1079.
    let f = fx("decompile/smart");
    let c = objdump(&["-C", "--decompile", &f]);
    assert_has(&c, "if (this->state->kind() != 0) {");
    assert_has(&c, "return shared->column + state->column;");
    assert_has(&c, "    state = s;");
    assert!(!c.contains("_M_head_impl;"), "{c}");
    assert_has(
        &objdump_env(&["-C", "--decompile", &f], &[("KIRE_SMART_POINTERS_OFF", "1")]),
        "base__Head_base_0_State_ptr_false._M_head_impl = s;",
    );
    // `std::string::_M_assign(const std::string&)` takes two, as its name
    // says; a third, left in rdx, kept the text made before it from being
    // seen as one. Change 1078.
    assert_has(&c, "var_48 = \"Unexpected begin document\";");
    assert_has(&c, "state_2->error = var_48;");
}

#[test]
fn a_vector_only_stored_is_no_result() {
    // twoptr.c, stripped: two pointers stored at once, `movq xmm0, [rsi+8];
    // punpcklqdq xmm0, xmm0; movups [rdi+0x20], xmm0`: two stores of one
    // number, and nothing returned. Change 1080.
    let f = fx("decompile/twoptr");
    let c = objdump(&["--decompile", &f]);
    assert_has(&c, "void next(struct next_a1* a1, struct next_a2* a2)");
    assert_has(&c, "    *(int64_t*)&a1->f_20[8] = rax_2;");
    assert_has(&c, "double gives(double* a1)");
    let c = objdump_env(&["--decompile", &f], &[("KIRE_VECTOR_PARTS_RETURNED", "1"), ("KIRE_DOUBLED_VECTOR_STORES_OFF", "1")]);
    assert_has(&c, "double next(struct next_a1* a1, struct next_a2* a2)");
}

#[test]
fn what_mbed_tls_showed() {
    // limbs.c (change 1082): a byte shifted in 64 bits by a variable
    // number, two numbers read as text, a buffer's end less a length taken
    // for an `alloca`, and an array inside a struct read from before it.
    let p = Project::new("limbs");
    p.run(&["add", "--no-deps", &fx("decompile/limbs"), &fx("decompile/limbs-clang")]);
    let c = p.run(&["export-c", "limbs"]);
    assert_has(&c, "|= (uint64_t)dl << ((int8_t)ecx & 56);");
    assert!(!c.contains("alloca") && !c.contains("L\"**\"") && !c.contains("\"*\""), "{c}");
    let c = p.run(&["export-c", "limbs-clang"]);
    // (The source's `i % 8`, which the machine's shift does by itself.)
    assert_has(&c, "<< ((int8_t)i & 7) * 8;");
    assert_has(&c, "((int64_t*)&local)[rcx_16 - 16];");
    // Stripped: the result set before the last store through xmm0.
    let c = objdump(&["--decompile", &fx("decompile/limbs-stripped")]);
    assert_has(&c, "int32_t split(int64_t a1, struct split_a2* a2)");
    assert!(!c.contains("\"*") && !c.contains("alloca"), "{c}");
}

#[test]
fn a_members_function_type_and_enumerators() {
    // signer.c (change 1084): a call through a struct's pointer to a
    // function, by its type, after a call on one of the ways there; and
    // values of enumerations by their names.
    let f = fx("decompile/signer");
    let c = objdump(&["--decompile", &f]);
    assert_has(&c, "sig, sig_size, sig_len, rng);");
    assert_has(&c, "if (kind_of(k) == KIND_EC) {");
    assert_has(&c, "return size_of(HASH_SHA256, 1);");
    assert_has(&c, "result = KIND_NONE;");
    let c = objdump_env(
        &["--decompile", &f],
        &[("KIRE_MEMBER_CALL_TYPES_OFF", "1"), ("KIRE_ENUM_VALUES_OFF", "1")],
    );
    assert!(!c.contains("sig, sig_size, sig_len, rng);"), "{c}");
    assert_has(&c, "if (kind_of(k) == 4) {");
}

#[test]
fn imports_of_functions_at_odd_addresses() {
    // oddlib.s (change 1092): `even` at 0x1000, one byte long, and `odd`
    // at 0x1001, which x86's code may have: an import of it is no Thumb
    // function at 0x1000.
    let p = Project::new("oddaddr");
    p.run(&["add", "--no-deps", &fx("oddaddr/liboddlib.so"), &fx("oddaddr/oddmain")]);
    let c = p.run(&["calls", "oddmain", "main"]);
    assert_has(&c, "=> liboddlib.so!odd @ 1001");
    let c = p.run(&["calls", "liboddlib.so", "even"]);
    assert_has(&c, "Called by (0):");
    let c = p.run(&["calls", "liboddlib.so", "odd"]);
    assert_has(&c, "oddmain!main");
}

#[test]
fn msvcs_strings_freed_inline() {
    // msvcstr.s (change 1088): `if (cap >= 16) { ... free(p); }`, the
    // block's own place found for what is large, and the three stores of an
    // empty string: its destructor; the stores alone: one made.
    let f = fx("decompile/msvcstr.dll");
    let c = objdump(&["--decompile", &f]);
    assert_has(&c, "{\n    a1->f_8.~string();\n    a1->f_0 = 0;\n    return;\n}");
    assert_has(&c, "{\n    a1->f_0 = a2;\n    a1->f_8 = \"\";\n    return;\n}");
    let c = objdump_env(&["--decompile=drop", &f], &[("KIRE_INLINED_LIBRARY_KEPT", "1")]);
    assert_has(&c, "_invalid_parameter_noinfo_noreturn();");
    // C that compiles says what the machine does.
    assert_has(&objdump(&["--decompile=drop", "--compilable", &f]), "_invalid_parameter_noinfo_noreturn();");
    // msvcstr32.s (change 1091): 32-bit, its `delete` told the size.
    let c = objdump(&["--decompile=drop", &fx("decompile/msvcstr32.dll")]);
    assert_has(&c, "{\n    a1->f_4.~string();\n    a1->f_0 = 0;\n    return;\n}");
}

#[test]
fn methods_are_called_as_the_objects() {
    // methods.cpp (change 1086): a smart pointer's object's method, the
    // first member's, a base's, an operator; `this->` only where a
    // parameter has the member's name.
    let f = fx("decompile/methods");
    let c = objdump(&["--decompile", "-C", &f]);
    assert_has(&c, "return scanner_->skip(depth);");
    assert_has(&c, "result = in.peek();");
    assert_has(&c, "    in.eat(1);");
    assert_has(&c, "    this->depth = depth;");
    assert_has(&c, "if (good() == 0) {");
    assert_has(&c, "    last_ = why;");
    // (What a reference is to, and an object made here: change 1093.)
    assert_has(&c, "p.fail(s);");
    assert_has(&c, "    p = Parser();");
    let old = objdump_env(
        &["--decompile", "-C", &f],
        &[("KIRE_CONSTRUCTORS_AS_FUNCTIONS", "1"), ("KIRE_REFERENCES_AS_ADDRESSES", "1")],
    );
    assert_has(&old, "    Parser::Parser(&p);");
    assert_has(&old, "p.fail(&s);");
    let c = objdump_env(
        &["--decompile", "-C", &f],
        &[("KIRE_METHODS_AS_FUNCTIONS", "1"), ("KIRE_THIS_KEPT", "1"), ("KIRE_MEMBER_MARK_KEPT", "1")],
    );
    assert_has(&c, "result = Stream::peek(this);");
    assert_has(&c, "if (Log::good(this) == 0) {");
    // C that compiles has no methods.
    assert!(!objdump(&["--decompile", "--compilable", &f]).contains("->skip("));
    // What it calls, the one it jumps to last too (`jmp Scanner::skip`).
    let p = Project::new("methodcalls");
    p.run(&["add", "--no-deps", &f]);
    let calls = p.run(&["calls", "methods", "_ZN6Parser4nextEv"]);
    assert_has(&calls, "Calls (3):");
    assert_has(&calls, "_ZN7Scanner4skipEi");
}

#[test]
fn alias_templates_are_what_they_stand_for() {
    // aliasns.cpp (change 1094): `plain_t<T>` and `plain<T>::type`, for two
    // types each: no name of a type in C.
    let f = fx("decompile/aliasns");
    let c = objdump(&["--decompile", "--compilable", &f]);
    assert!(!c.contains("plain_t"), "{c}");
    assert!(!c.contains("::type"), "{c}");
    let c = objdump(&["--decompile", "-C", &f]);
    assert_has(&c, "struct lib::Point* lib::first<lib::Point&>");
    let c = objdump_env(&["--decompile", "-C", &f], &[("KIRE_NAMESPACE_ALIASES_BY_NAME", "1")]);
    assert_has(&c, "lib::plain_t* lib::first<lib::Point&>");
}

#[test]
fn cpp_without_optimisation() {
    // padnew.cpp (change 1095): what the landing pad frees is what the code
    // before it set.
    let f = fx("decompile/padnew.so");
    let c = objdump(&["--decompile", "-C", &f]);
    assert_has(&c, "rbx = a1 + 16;");
    assert_has(&c, "(r12, rbx);\n        dropped(a1);");
    // A project's analysis: functions that only pass on what `operator
    // new` gives return it.
    let p = Project::new("padnew");
    p.run(&["add", "--no-deps", &f]);
    let src = p.dir.join("filled.c");
    p.run(&["recompile", "padnew.so", "filled", "--source", src.to_str().unwrap()]);
    let c = std::fs::read_to_string(&src).unwrap();
    assert!(c.contains("= node_") && !c.contains("void node_"), "{c}");
}

#[test]
fn exceptions_are_thrown_as_the_source_has_them() {
    // strmade.cpp (change 1093): GCC's memory, constructor and throw.
    let f = fx("decompile/strmade.so");
    let c = objdump(&["--decompile", "-C", &f]);
    assert_has(&c, "{\n    if ((int8_t)open_at() == 0) {\n        throw Fault(m, \"nothing open here\");\n    }\n    told(\"open\");");
    let c = objdump_env(&["--decompile", "-C", &f], &[("KIRE_THROWN_AS_MADE", "1")]);
    assert_has(&c, "obj = __cxa_allocate_exception(40);\n        Fault::Fault(obj, m, \"nothing open here\");\n        throw *obj; /* Fault */");
}

#[test]
fn what_is_too_large_in_an_archive_is_said() {
    // The limit's variable, change 1069: demo.jar's class over 2 KB.
    let jar = fx("java/demo.jar");
    let c = objdump_env(&["-x", &jar], &[("KIRE_MAX_JAR_ENTRY", "2K")]);
    assert_has(&c, "(3 classes; left out: demo/Modern.class (over 2 KB; KIRE_MAX_JAR_ENTRY)):");
    assert!(!objdump(&["-x", &jar]).contains("left out"));
}

#[test]
fn aarch64_one_lane_of_several_registers() {
    // lanes.s: `ld4 {v0.b, v1.b, v2.b, v3.b}[0], [x1], #4`, as in
    // Microsoft's `memcpy`; what the registers held is no parameter.
    // Change 1059.
    let c = objdump(&["--decompile", &fx("decompile/lanes")]);
    assert!(c.contains("void copy7(void* a1, void* a2)\n"), "{c}");
    assert!(c.contains("vst1q_lane_u8(a1 + 3, v3, 0);") && !c.contains("ld4 {"), "{c}");
    assert!(c.contains("copy7(&var_20, &var_30);"), "{c}");
    let p = Project::new("lanes-a64");
    p.run(&["add", "--no-deps", &fx("decompile/lanes")]);
    assert_has(&p.run(&["run", "lanes", "swap", "0x1122334455667788"]), "(0x5566778811223344)");
    assert_has(&p.run(&["run", "lanes", "seven", "0x1122334455667788"]), "(0x22334455667788)");
}

#[test]
fn aarch64_trap_does_not_return() {
    // trapa64.c (item 7, change 949): clang's `brk #1` (gcc's is
    // `brk #0x3e8`) is `__builtin_trap()`, which doesn't come back; as
    // `__breakpoint(1)` the C went on (FreeBSD AArch64 tinyxml2's pure
    // virtual `XMLNode::~XMLNode` returned where the binary traps).
    let p = Project::new("trap-a64");
    p.run(&["add", "--no-deps", &fx("decompile/trapa64")]);
    let c = p.run(&["export-c", "trapa64"]);
    let body = c.split("/* kire: checked */").nth(1).unwrap_or("");
    let body = &body[..body.find("\n}").unwrap_or(body.len())];
    assert!(body.contains("__builtin_trap();"), "{body}");
    assert!(!body.contains("__breakpoint"), "{body}");
    assert_has(&p.run(&["run", "trapa64", "checked", "--", "-3"]), "traps (`__builtin_trap()`)");
    assert_has(&p.run(&["run", "trapa64", "checked", "4"]), "= 8 (0x8)");
    // Microsoft's trap after a function's last jump says nothing; one that
    // is reached stays. Change 1057.
    let c = objdump(&["--decompile=f", &fx("decompile/endtrap.o")]);
    assert!(!c.contains("svc") && !c.contains("not reached"), "{c}");
    assert_has(&objdump(&["--decompile=g", &fx("decompile/endtrap.o")]), "svc #0x3");
}

#[test]
fn aarch64_interleaved_loads_run_and_are_defined() {
    // deinta64.c (item 7, change 950): clang's vectorized loops over pairs
    // and quads load and store interleaved (`ld2`, `ld4`, `st2`): run in
    // the emulator, and in C that compiles each defined (`vld4q_u32(p, k)`
    // every fourth element from the k-th); they had no definition, the C
    // didn't compile (FreeBSD AArch64 SQLite's `sqlite3FkOldmask`).
    let p = Project::new("deint-a64");
    p.run(&["add", "--no-deps", &fx("decompile/deinta64")]);
    let input = "0100000002000000030000000400000005000000060000000700000008000000090000000a0000000b0000000c0000000d0000000e0000000f00000010000000";
    let spec = format!(r#"{{"buffers": {{"o": {{"size": 32}}, "i": {{"size": 64, "hex": "{input}"}}}}, "calls": [{{"function": "pairsum", "args": [{{"buffer": "o"}}, {{"buffer": "i"}}, 8]}}]}}"#);
    let out = p.run(&["run", "deinta64", "--spec", &spec]);
    assert_has(&out, "+0000  03 00 00 00 07 00 00 00 0b 00 00 00 0f 00 00 00");
    assert_has(&out, "+0010  13 00 00 00 17 00 00 00 1b 00 00 00 1f 00 00 00");
    let spec = format!(r#"{{"buffers": {{"i": {{"size": 64, "hex": "{input}"}}}}, "calls": [{{"function": "quadmix", "args": [{{"buffer": "i"}}, 4]}}]}}"#);
    assert_has(&p.run(&["run", "deinta64", "--spec", &spec]), "= 29 (0x1d)");
    let c = p.run(&["export-c", "deinta64"]);
    for f in ["vld2q_u32", "vld4q_u32", "vst2q_u32"] {
        assert_has(&c, &format!("#define {f}("));
    }
}

#[test]
fn a_pointer_to_a_union_with_no_name_steps_by_bytes() {
    // voidstep.c (item 7, change 951): `&l->a[0].u`, a union with no name,
    // is declared `void*`; its steps are bytes (`(char*)rdi + 24`), not
    // elements of the union (`rdi += 3`, 3 bytes in C; `rcx = rdi + 3 *
    // rax` for 24 * rax): SQLite's
    // `wherePathMatchSubqueryOB` and `sqlite3SrcListDelete` read past
    // their items.
    // (Since change 981 it has a name, `item_u*`, and `l_2 += 3` its size:
    // off here, as it stays for one a PDB leaves without.)
    let env = [("KIRE_MEMBER_RECORD_NAME_OFF", "1"), ("KIRE_REGISTER_LOCALS_OFF", "1")];
    let p = Project::new("voidstep");
    let (ok, _, err) = p.try_run_env(&["add", "--no-deps", &fx("decompile/voidstep")], &env);
    assert!(ok, "{err}");
    let c = p.run(&["export-c", "voidstep"]);
    let body = c.split("/* kire: sumu */").nth(1).unwrap_or("");
    let body = &body[..body.find("\n}").unwrap_or(body.len())];
    assert!(body.contains("void* rdi;"), "{body}");
    assert!(body.contains("rdi = (char*)rdi + 24;"), "{body}");
    assert!(body.contains("rcx = (char*)rdi + rax * 24;"), "{body}");
    // (The readable view steps a `void*` by bytes as GNU C does.)
    let d = objdump_env(&["--decompile", &fx("decompile/voidstep")], &env);
    let body = d.split("sumu(").nth(1).unwrap_or("");
    let body = &body[..body.find("\n}").unwrap_or(body.len())];
    assert!(body.contains("rdi += 24;"), "{body}");
    assert!(body.contains("rcx = rdi + rax * 24;"), "{body}");
    assert!(!body.contains("rdi += 3;"), "{body}");
    assert_has(&decompiled("decompile/voidstep", "sumu"), "item_u* l_2;");
}

#[test]
fn stack_arrays_read_with_an_index() {
    // stackarr.c (item 7, change 952): a running sum over `ftab` read
    // through an address three elements below it is `ftab[rax_2 - 3]`,
    // not a variable of its own (`((int32_t*)&var_444)[rax_2]`); the
    // inlined sort's `stackLo[32]` and `stackHi[32]`, written with an
    // index, are arrays, not one `int32_t` each C may put anywhere
    // (bzip2's `fallbackSort` wrote past them).
    // (By their names since change 976, from the inlined function's debug
    // information; without it, by their use.)
    let body = |env: &[(&str, &str)], name: &str| -> String {
        let p = Project::new(name);
        let (ok, _, err) = p.try_run_env(&["add", "--no-deps", &fx("decompile/stackarr")], env);
        assert!(ok, "{err}");
        let (ok, c, err) = p.try_run_env(&["export-c", "stackarr"], env);
        assert!(ok, "{err}");
        let body = c.split("/* kire: sortsum */").nth(1).unwrap_or("");
        body[..body.find("\n}").unwrap_or(body.len())].to_string()
    };
    let named = body(&[], "stackarr");
    for t in ["int stackHi[32];", "int stackLo[32];", "stackHi[0] = m - 1;"] {
        assert!(named.contains(t), "{t}: {named}");
    }
    let used = body(&[("KIRE_INNER_LOCALS_OFF", "1")], "stackarr0");
    for t in ["int32_t var_538[32];", "int32_t var_4b8[32];", "var_538[0] = m - 1;"] {
        assert!(used.contains(t), "{t}: {used}");
    }
    for body in [named, used] {
        for t in ["r12d += ftab[i - 3];", "ftab[i - 1] = r12d;"] {
            assert!(body.contains(t), "{t}: {body}");
        }
        assert!(!body.contains("((int32_t*)&var_"), "{body}");
    }
}

#[test]
fn aarch64_variables_from_the_stack_pointer_named() {
    // stackarr.c for AArch64 (item 7, change 952): clang's debug
    // information gives the function's variables from the stack pointer
    // after the prologue (`DW_OP_breg31 WSP+12`), not the frame base:
    // `int ftab[257]`, not `int32_t var_544[256]` (FreeBSD AArch64
    // bzip2's `fallbackSort`, its `ftab` and `ftabCopy`).
    let p = Project::new("stackarr-a64");
    p.run(&["add", "--no-deps", &fx("decompile/stackarra64")]);
    let c = p.run(&["export-c", "stackarra64"]);
    let body = c.split("/* kire: sortsum */").nth(1).unwrap_or("");
    let body = &body[..body.find("\n}").unwrap_or(body.len())];
    assert!(body.contains("int ftab[257];"), "{body}");
    assert!(body.contains("w8_2 = ftab[0];"), "{body}");
}

#[test]
fn aarch64_literal_pool_constants_are_their_values() {
    // poola64.s (item 7, change 954): constants kept after a function's
    // code, as MSVC does for ARM64 (`ldr d1, 1f`), are the constants
    // (`57.29577951308232`, the division by 10 its multiplier gives), not
    // a read of the function's own bytes, which in C is the recompiled
    // code's (`*(double*)((char*)&degrees + 16)`: ARM64 Lua's
    // `luaopen_coroutine` gave `luaL_checkversion_` its own instructions
    // for 504.0).
    let p = Project::new("pool-a64");
    p.run(&["add", "--no-deps", &fx("decompile/poola64")]);
    let c = p.run(&["export-c", "poola64"]);
    assert_has(&c, "return a1 * 57.29577951308232;");
    assert_has(&c, "return (uint64_t)a1 / 10;");
    assert!(!c.contains("(char*)&degrees"), "{c}");
    assert_has(&p.run(&["run", "poola64", "tenth", "12345"]), "= 1234 (0x4d2)");
}

#[test]
fn aarch64_vectors_run() {
    // veca64.c (change 364): the crypto instructions (AES rounds, SHA-1
    // and SHA-256, the 64-bit polynomial multiply) and saturating narrowing
    // shifts and multiplies, run in the emulator. Each instruction checked
    // against Unicorn; the polynomial product against Python's.
    let p = Project::new("run-vec-a64");
    p.run(&["add", "--no-deps", "--no-code", &fx("decompile/veca64")]);
    let run = |spec: &str| p.run(&["run", "veca64", "--spec", spec]);
    let out = run(r#"{"buffers": {"s": {"size": 16, "hex": "000102030405060708090a0b0c0d0e0f"}, "k": {"size": 16, "hex": "0f0e0d0c0b0a09080706050403020100"}}, "calls": [{"function": "aes", "args": [{"buffer": "s"}, {"buffer": "k"}]}]}"#);
    assert_has(&out, "+0000  a8 16 48 96 0c e9 9a b1 f8 0f 95 43 5b f8 7d e7");
    let out = run(r#"{"buffers": {"s": {"size": 64, "hex": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"}, "w": {"size": 16, "hex": "a1a2a3a4b1b2b3b4c1c2c3c4d1d2d3d4"}}, "calls": [{"function": "sha", "args": [{"buffer": "s"}, {"buffer": "w"}]}]}"#);
    assert_has(&out, "+0000  2b ba 09 d8 8d be 99 9f b6 62 3c ea 1f 2f 60 ac");
    assert_has(&out, "+0010  40 b3 a9 fe 1d 80 80 a8 b9 e6 2c 88 84 af e8 fc");
    assert_has(&out, "+0020  40 7e 33 c6 d5 4f ca 62 1f c7 89 97 c2 1a eb 71");
    assert_has(&out, "+0030  8a 6e 02 f6 00 00 00 00");
    let out = run(r#"{"buffers": {"o": {"size": 80}, "i": {"size": 16, "hex": "ffffff7f00000080102000000000ffff"}, "h": {"size": 16, "hex": "ff7f0080010002001000f0ff3412cdab"}}, "calls": [{"function": "sat", "args": [{"buffer": "o"}, {"buffer": "i"}, {"buffer": "h"}]}]}"#);
    assert_has(&out, "+0000  ff 7f 00 80 02 04 00 e0 ff 7f 00 80 01 01 00 f8");
    assert_has(&out, "+0010  ff ff 00 00 04 08 00 00 ff 7f 00 80 10 00 20 00");
    assert_has(&out, "+0020  00 01 00 ff ff 7f 00 80 ff 7f ff ff 01 00 02 00");
    assert_has(&out, "+0030  10 00 f0 ff 67 24 00 00 01 00 00 80 01 00 02 00");
    let out = run(r#"{"buffers": {"o": {"size": 16}}, "calls": [{"function": "pm", "args": [{"buffer": "o"}, 81985529216486895, 18364758544493064720]}]}"#);
    assert_has(&out, "+0000  f0 10 c8 28 98 78 a0 40 b0 50 88 68 d8 38 e0 00");
    // As C that compiles: each intrinsic defined (in C, as the
    // architecture defines it), vectors through pointers at any address,
    // and the vector left in v0 returned as the `double` the signature
    // says.
    let q = Project::new("vec-a64-c");
    q.run(&["add", "--no-deps", &fx("decompile/veca64")]);
    let c = q.run(&["export-c", "veca64"]);
    for f in ["vaeseq_u8", "vsha256h2q_u32", "vsha1cq_u32", "vqrdmulhq_s16", "vqshrun_n_s32", "vmull_p64"] {
        assert_has(&c, &format!("#define {f}("));
    }
    assert_has(&c, "vector_size(16), may_alias, aligned(1))");
    assert_has(&c, "return __lo_f64(v0);");
}

#[test]
fn aarch64_vectors_of_floats() {
    // neonf.c (change 1009): the vector instructions on `float`s, the ones
    // against one lane, and others clang writes for Opus were inline
    // assembly. As intrinsics, each defined in the C.
    let p = Project::new("neonf");
    p.run(&["add", "--no-deps", &fx("decompile/neonf")]);
    let c = p.run(&["export-c", "neonf"]);
    assert!(!c.contains("    __asm("), "{c}");
    assert_has(&c, "vfmsq_f32(vfmaq_f32(vmulq_f32(v1, vdupq_laneq_u32(v0, 1)), v1, vdupq_laneq_u32(v0, 2)), ");
    assert_has(&c, "v5 = vcltzq_f32(v0);");
    assert_has(&c, "vshrn_high_n_u32(vshrn_n_u32(*(__m128*)a2, 7), *(__m128*)a3, 5)");
    // `bic` with a constant: the register's bits less those.
    assert_has(&c, "vbicq_u32(v1, vmovq_n_u32(0x30000))");
    assert_has(&c, "fabsf(__builtin_fmaxf(a1, a2) - __builtin_fminf(a2, a3))");
    // A store gives nothing; a constant set up as lanes is the constant; a
    // D register's 64 bits as one lane.
    assert_has(&c, "\n    vst2q_u32(a1, v0, v1);");
    assert_has(&c, "return (a1 > 1 ? 0.000015258789f : 0.000030517578f) * a2;");
    assert_has(&c, "vrshr_n_s64(vmlal_s32(vextq_u8(v2, v2, 8), d0, d1), 15)");
    for f in ["vfmsq_f32", "vabal_high_s16", "vcvt_high_f64_f32", "vrshlq_s32", "vqshlq_s32"] {
        assert_has(&c, &format!("#define {f}("));
    }
    let (_, old, _) = p.try_run_env(&["export-c", "neonf"], &[("KIRE_ARM64_FLOAT_LANES_AS_ASM", "1")]);
    assert_has(&old, "__asm(\"fmla v");
    // And run: the bytes Unicorn gives.
    let run = |spec: &str| p.run(&["run", "neonf", "--spec", spec]);
    let out = run(r#"{"buffers": {"o": {"size": 128}, "a": {"size": 32, "hex": "0040c842000010c000000000ef5681c10000c03f00000000000010c0c9c8a241"}, "b": {"size": 16, "hex": "0000f0c000004040000010c00000c03f"}}, "calls": [{"function": "by_lane", "args": [{"buffer": "o"}, {"buffer": "a"}, {"buffer": "b"}]}]}"#);
    assert_has(&out, "+0000  00 b0 91 42 00 00 d8 bf 00 00 58 40 30 97 2a c2");
    let out = run(r#"{"buffers": {"o": {"size": 128}, "a": {"size": 16, "hex": "00000000bc88a43d000040400000f0c0"}, "b": {"size": 16, "hex": "0000c03f000010c000000000000010c0"}}, "calls": [{"function": "compares", "args": [{"buffer": "o"}, {"buffer": "a"}, {"buffer": "b"}]}]}"#);
    assert_has(&out, "+0010  00 00 00 00 ff ff ff ff ff ff ff ff 00 00 00 00");
    assert_has(&out, "+0040  ff ff ff ff 00 00 00 00 00 00 00 00 00 00 00 00");
    let out = run(r#"{"buffers": {"o": {"size": 128}, "a": {"size": 16, "hex": "000000000000f0c00000404000000000"}, "b": {"size": 16, "hex": "0000c03f0000c03f0040c8420000f0c0"}}, "calls": [{"function": "signs", "args": [{"buffer": "o"}, {"buffer": "a"}, {"buffer": "b"}]}]}"#);
    assert_has(&out, "+0020  00 00 c0 3f 00 00 10 41 00 40 c2 42 00 00 f0 40");
    assert_has(&out, "+0070  71 c4 9c 3f 71 c4 9c 3f 98 19 20 41 6f 45 2f 40");
    let out = run(r#"{"buffers": {"o": {"size": 128}, "a": {"size": 16, "hex": "fefffffffa4c2880e2ffffffebffffff"}, "b": {"size": 16, "hex": "ebffffff20000000e5ffffffe1ffffff"}}, "calls": [{"function": "shifts", "args": [{"buffer": "o"}, {"buffer": "a"}, {"buffer": "b"}]}]}"#);
    assert_has(&out, "+0000  ff ff ff ff 00 00 00 00 ff ff ff ff ff ff ff ff");
    assert_has(&out, "+0020  ff 07 00 00 00 00 00 00 1f 00 00 00 01 00 00 00");
    let out = run(r#"{"buffers": {"o": {"size": 128}, "a": {"size": 16, "hex": "3a3cbbed33bcf7901f000000c0ffffff"}, "b": {"size": 16, "hex": "850f48c22141f8a500000000f7ffffff"}}, "calls": [{"function": "halves", "args": [{"buffer": "o"}, {"buffer": "a"}, {"buffer": "b"}]}]}"#);
    assert_has(&out, "+0010  e0 25 02 d8 aa fe 78 9b 10 00 00 00 dc ff ff ff");
    assert_has(&out, "+0030  c8 ba 92 2b 54 fd bf ea 20 00 85 0f 6f 3d 21 41");
    assert_has(&out, "+0050  d4 2c 00 00 73 2b 00 00 25 85 00 00 01 15 00 00");
    let out = run(r#"{"buffers": {"o": {"size": 128}, "a": {"size": 16, "hex": "493c7e381dc81333bbd3581ad8ffffff"}, "b": {"size": 16, "hex": "1d000000fdffffffe2ffffffe8ffffff"}}, "calls": [{"function": "mul_add", "args": [{"buffer": "o"}, {"buffer": "a"}, {"buffer": "b"}]}]}"#);
    assert_has(&out, "+0020  ff ff ff 7f 03 79 62 06 00 00 00 00 ff ff ff ff");
    assert_has(&out, "+0030  e2 f1 c3 01 41 9e 98 01 9e c6 d2 00 ff ff ff ff");
}

#[test]
fn init_and_fini_of_a_stripped_elf() {
    // The dynamic table's DT_INIT and DT_FINI (change 1009): nothing calls
    // them, so a stripped file's list was without them.
    let p = Project::new("init-fini");
    p.run(&["add", "--no-deps", "--no-code", &fx("decompile/floatops-s")]);
    let out = p.run(&["functions", "floatops-s"]);
    assert_has(&out, " _init\n");
    assert_has(&out, " _fini\n");
}

#[test]
fn cpp_standard_library_in_c_that_compiles() {
    // cppstd.cpp (change 1012), gcc's: classes of the standard library.
    let units = std::env::temp_dir().join(format!("kire-cppstd-{}", std::process::id()));
    std::fs::create_dir_all(&units).unwrap();
    let p = Project::new("cppstd");
    p.run(&["add", "--no-deps", &fx("decompile/cppstd")]);
    let unit = |f: &str, off: &[(&str, &str)]| {
        let src = units.join("u.c");
        let (ok, _, err) = p.try_run_env(&["recompile", "cppstd", f, "--source", src.to_str().unwrap()], off);
        assert!(ok, "{err}");
        let c = std::fs::read_to_string(&src).unwrap();
        if off.is_empty()
            && let Ok(o) = Command::new("clang").args(["-std=gnu17", "-fsyntax-only", "-w"]).arg(&src).output()
        {
            assert!(o.status.success(), "{f}: {}", String::from_utf8_lossy(&o.stderr));
        }
        c
    };
    // `std::ostream`, a typedef of a class only declared.
    let line = "_ZN3app7Printer4lineERKNS_5TokenE";
    let c = unit(line, &[]);
    assert_has(&c, "std__ostream* out_;");
    assert_has(&c, "this->count_ += t->line;");
    assert!(!c.contains("std::"), "{c}");
    assert_has(&c, " std__ostream;");
    let off = [("KIRE_TYPEDEF_OF_DECLARED_OFF", "1"), ("KIRE_DECLARED_NAMES_KEPT", "1")];
    assert_has(&unit(line, &off), "std::ostream* out_;");
    // The program's own, in a prototype.
    assert_has(&unit("_ZN3app5laterEPNS_5LaterEi", &[]), "int app__later(struct app__Later* l, int n)");
    // `vector<Token>` and `vector<Token*>` are two types.
    assert_has(&unit("_ZN3app4lastERKSt6vectorINS_5TokenESaIS1_EE", &[]), "struct std__vector_app__Token_std__allocator_app__Token* v");
    let c = unit("_ZN3app4lastERKSt6vectorIPNS_5TokenESaIS2_EE", &[]);
    assert_has(&c, "struct std__vector_app__Token_ptr_std__allocator_app__Token_ptr* v");
    // A `deque`'s ends, of values of 4 bytes: GCC calls the pointer to
    // them and the pointer to those by one name.
    let c = unit("_ZN3app5Stack4pushENS_4KindE", &[]);
    // (By its elements since change 1074, not `(char*)... - 4`.)
    assert_has(&c, "_M_finish._M_last - 1)");
    assert!(!c.contains(" std____ptr_rebind;"), "{c}");
    // A static variable of a function, its guard, and an operator.
    let c = unit("_ZN3app6digitsEv", &[]);
    assert_has(&c, "app__operator_or(&app__digits__r, &this_3, &this_2);");
    assert_has(&c, "__cxa_guard_release(&app__digits__r_guard);");
    assert_has(&c, "return &app__digits__r;");
    // An offset into a library's vtable: in bytes.
    let c = unit("_ZN3app6numberB5cxx11El", &[]);
    assert_has(&c, "((char*)&_ZTTNSt7__cxx1118basic_stringstreamIcSt11char_traitsIcESaIcEEE + 16)");
    let _ = std::fs::remove_dir_all(&units);
}

#[test]
fn cpp_functions_in_two_parts_and_small_structs() {
    // cppparts.cpp (change 1016), gcc's.
    let units = std::env::temp_dir().join(format!("kire-cppparts-{}", std::process::id()));
    std::fs::create_dir_all(&units).unwrap();
    let project = |name: &str, off: &[(&str, &str)]| {
        let p = Project::new(name);
        let (ok, _, err) = p.try_run_env(&["add", "--no-deps", &fx("decompile/cppparts")], off);
        assert!(ok, "{err}");
        p
    };
    let unit = |p: &Project, f: &str, off: &[(&str, &str)]| {
        let src = units.join("u.c");
        let (ok, _, err) = p.try_run_env(&["recompile", "cppparts", f, "--source", src.to_str().unwrap()], off);
        assert!(ok, "{err}");
        let c = std::fs::read_to_string(&src).unwrap();
        if off.is_empty()
            && let Ok(o) = Command::new("clang").args(["-std=gnu17", "-fsyntax-only", "-w"]).arg(&src).output()
        {
            assert!(o.status.success(), "{f}: {}", String::from_utf8_lossy(&o.stderr));
        }
        c
    };
    let p = project("cppparts", &[]);
    // Its debug information says two ranges, no start; what it throws is
    // in the other, `app::code.cold`.
    let code = "_ZN3app4codeERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEi";
    let c = unit(&p, code, &[]);
    assert_has(&c, "int app__code(std__string* s, int most)\n{");
    assert_has(&c, "(obj, \"empty\");");
    assert!(!c.contains("(char*)app__code"), "{c}");
    let off = [("KIRE_SPLIT_FUNCTIONS_UNREAD", "1"), ("KIRE_COLD_PARTS_AS_FUNCTIONS", "1")];
    let c = unit(&project("cppparts-off", &off), code, &off);
    assert_has(&c, "return ((int64_t (*)())((char*)app__code + 0x");
    assert!(!c.contains("std__string* s"), "{c}");
    // Structs of two registers.
    let header = "_ZN3app6headerEPNS_3OutEPKcm";
    assert_has(&unit(&p, header, &[]), "app__Out__write(o, (struct app__Text){\"name\", 4}, (struct app__Text){s, n});");
    let c = unit(&p, header, &[("KIRE_STRUCT_WORDS_AS_ARRAY", "1")]);
    assert_has(&c, "*(struct app__Text*)(uint64_t[2]){(uintptr_t)\"name\", 4}");
    // Pointers to members, and a class's static one.
    let c = unit(&p, "_ZN3app3useEPNS_5ShapeE", &[]);
    assert_has(&c, "    int64_t op[2];\n    int64_t field;\n");
    let c = unit(&p, "_ZN3app4seedEv", &[]);
    assert_has(&c, "return _ZN3app6Config7currentE->seed;");
    assert_has(&c, "extern app__Config* _ZN3app6Config7currentE;");
    // Typedefs of a class of an anonymous namespace.
    let widest = "_ZN3appL6widestERKSt6vectorINS_12_GLOBAL__N_16ColumnESaIS2_EE";
    let c = unit(&p, widest, &[]);
    assert!(!c.contains("::"), "{c}");
    let c = unit(&p, widest, &[("KIRE_LOCAL_TYPE_NAMES_CUT", "1")]);
    assert_has(&c, "::pointer");
    let _ = std::fs::remove_dir_all(&units);
}

#[test]
fn a_class_another_build_describes_has_its_members_types_declared() {
    // tagged.cpp (change 1018), gcc's and clang's build in one project.
    let p = Project::new("tagged");
    let fxs = [fx("decompile/tagged-gcc"), fx("decompile/tagged-clang")];
    p.run(&["add", "--no-deps", "--no-guess-names", &fxs[0], &fxs[1]]);
    let dir = std::env::temp_dir().join(format!("kire-tagged-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("u.c");
    let args = ["recompile", "tagged-clang", "_Z7kind_ofPK6Traitsi", "--source", src.to_str().unwrap()];
    let declared = "typedef struct lib__Place__Impl lib__Place__Impl;";
    p.run(&args);
    let c = std::fs::read_to_string(&src).unwrap();
    assert_has(&c, declared);
    assert_has(&c, "    lib__Place__Impl* impl;");
    let (_, _, err) = p.try_run_env(&args, &[("KIRE_TAGGED_MEMBERS_UNDECLARED", "1")]);
    let c = std::fs::read_to_string(&src).unwrap();
    assert!(!c.contains(declared), "{err}\n{c}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_type_only_a_function_pointer_names_is_declared() {
    // twosizes.c (change 1047): `void (*f)(int, Buffer_T**, long long*)`.
    let p = Project::new("fnptrtype");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/twosizes.exe")]);
    let dir = std::env::temp_dir().join(format!("kire-fnptrtype-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("u.c");
    p.run(&["recompile", "twosizes.exe", "bind", "--source", src.to_str().unwrap()]);
    let c = std::fs::read_to_string(&src).unwrap();
    assert_has(&c, "typedef struct Buffer_T Buffer_T;");
    assert!(!c.contains("extern int64_t Buffer_T;"), "{c}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn virtual_calls_and_library_classes_as_the_source_has_them() {
    // cppvirtual.cpp (change 1017), gcc's.
    let units = std::env::temp_dir().join(format!("kire-cppvirtual-{}", std::process::id()));
    std::fs::create_dir_all(&units).unwrap();
    for (name, abi) in [("cppvirtual", "x86-64"), ("cppvirtual-arm64", "arm64")] {
        let p = Project::new(name);
        let (ok, _, err) = p.try_run_env(&["add", "--no-deps", &fx(&format!("decompile/{name}"))], &[]);
        assert!(ok, "{err}");
        let unit = |f: &str, off: &[(&str, &str)]| {
            let src = units.join("u.c");
            let (ok, _, err) = p.try_run_env(&["recompile", name, f, "--source", src.to_str().unwrap()], off);
            assert!(ok, "{err}");
            let c = std::fs::read_to_string(&src).unwrap();
            if off.is_empty()
                && let Ok(o) = Command::new("clang").args(["-std=gnu17", "-fsyntax-only", "-w"]).arg(&src).output()
            {
                assert!(o.status.success(), "{f}: {}", String::from_utf8_lossy(&o.stderr));
            }
            c
        };
        let off = [("KIRE_VIRTUAL_PROTOS_OFF", "1")];
        // A struct of two registers, both of them; one returned so.
        let fail = "_ZN3app4failEPNS_8SettingsENS_4TextE";
        assert_has(&unit(fail, &[]), "s->vtbl->failed(s, why, 7);");
        assert!(!unit(fail, &off).contains("failed(s, why, 7)"), "{abi}");
        let header = "_ZN3app6headerERNS_6ReportEPKNS_8SettingsE";
        let c = unit(header, &[]);
        assert_has(&c, "struct app__Text (*name)();");
        assert_has(&c, "= s->vtbl->name(s);");
        assert!(!unit(header, &off).contains("vtbl->name(s)"), "{abi}");
        // A class through memory, a `double`, a `bool`.
        assert_has(&unit("_ZN3app6lengthERKNS_8SettingsE", &[]), "= s->vtbl->about(s);");
        let c = unit("_ZN3app5shownERKNS_8SettingsEd", &[]);
        assert_has(&c, "double (*least)();");
        assert_has(&c, "uint8_t (*quiet)();");
        // A library function's arguments, its own parameters still in place.
        let ended = "_ZN3app5endedERSoc";
        let c = unit(ended, &[]);
        assert!(c.contains("_ZNSo3putEc(o, "), "{abi}: {c}");
        // What a vector's first pointer is behind its empty allocator.
        let total = "_ZN3app5totalERKNS_6ReportE";
        assert_has(&unit(total, &[]), "_M_start");
        assert!(!unit(total, &[("KIRE_EMPTY_BASES_FIRST", "1")]).contains("_M_start)"), "{abi}");
    }
    let _ = std::fs::remove_dir_all(&units);
    // The readable view.
    let out = objdump(&[&fx("decompile/cppvirtual"), "--decompile=total", "-C"]);
    assert_has(&out, "= r->all._M_impl._M_start;");
    assert_has(&out, "app::Settings** ");
    let out = objdump(&[&fx("decompile/cppvirtual"), "--decompile=shorter", "-C"]);
    assert_has(&out, "= \"\";");
    let out = objdump(&[&fx("decompile/cppvirtual"), "--decompile=length", "-C"]);
    assert_has(&out, " = s->about();");
    assert!(!out.contains("*(std::string*)&"), "{out}");
}

#[test]
fn the_librarys_inlined_code_as_the_source_has_it() {
    // cppstrings.cpp (changes 1019, 1020), gcc's and clang's.
    let view = |name: &str, f: &str, off: &[(&str, &str)]| {
        objdump_env(&[&fx(&format!("decompile/{name}")), &format!("--decompile={f}"), "-C"], off)
    };
    let kept = [("KIRE_INLINED_LIBRARY_KEPT", "1")];
    let calls = [("KIRE_OPERATORS_AS_CALLS", "1"), ("KIRE_METHODS_AS_FUNCTIONS", "1")];
    for name in ["cppstrings", "cppstrings-arm64", "cppstrings-clang"] {
        // Made from text, long and short; freed.
        let c = view(name, "named", &[]);
        assert_has(&c, "    s = \"the name of a thing that is long\";");
        assert_has(&c, "    o << s;\n    s.~string();\n    return;");
        let c = view(name, "named", &calls);
        assert_has(&c, "std::string::string(&s, \"the name of a thing that is long\");");
        assert_has(&c, "std::operator<<(o, &s);\n    std::string::~string(&s);\n    return;");
        let c = view(name, "brief", &[]);
        assert_has(&c, "    s = \"option\";");
        assert_has(&c, "    o << s << '\\n';\n    s.~string();");
        // Copied: its four branches are one line.
        let c = view(name, "copied", &[]);
        assert_has(&c, "    s = from;");
        assert!(!c.contains("_M_create") && !c.contains("if ("), "{c}");
        let c = view(name, "copied", &kept);
        assert!(c.contains("_M_create") && !c.contains("s = from"), "{c}");
        // Longer than the string itself holds, its characters in pieces.
        let c = view(name, "about", &calls);
        assert_has(&c, "std::string::string(result, \"a longer text than fits in the string itself\");");
        // Empty ones, in a function that calls nothing.
        let c = view(name, "Log::Log", &[]);
        assert_has(&c, "    head = \"\";\n    body = \"\";\n    lines = 0;");
        // What the stream is told.
        let c = view(name, "table", &calls);
        for said in ["std::setw(16)", "std::left", "\"count: \"", "std::hex"] {
            assert_has(&c, &format!("std::operator<<(o, {said});"));
        }
        assert_has(&c, "    std::ostream::operator<<(o, n);\n    return;");
        let c = view(name, "table", &[]);
        assert_has(&c, " << \"count: \" << n << '\\n';\n    o << std::hex << n;\n    return;");
        assert!(!view(name, "table", &kept).contains("std::hex"));
        // A string made only to be written: where it is written.
        let c = view(name, "app::report", &[]);
        let own = &c[c.find("void app::report(std::ostream& o").unwrap()..];
        assert_has(own, "    o << \"[started name='\" << app::escaped(name) << \"']\\n\" << std::flush;\n    return;\n}");
        assert!(!own.contains("~string"), "{c}");
        let c = view(name, "report", &calls);
        assert_has(&c, " = app::escaped(name);");
        assert_has(&c, "std::string::~string(&");
    }
    // C that compiles says what the machine does.
    let p = Project::new("cppstrings");
    let (ok, _, err) = p.try_run_env(&["add", "--no-deps", &fx("decompile/cppstrings")], &[]);
    assert!(ok, "{err}");
    let src = p.dir.join("u.c");
    let unit = |off: &[(&str, &str)]| {
        let f = "_ZN3app6copiedERNS_3LogERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE";
        let (ok, _, err) = p.try_run_env(&["recompile", "cppstrings", f, "--source", src.to_str().unwrap()], off);
        assert!(ok, "{err}");
        std::fs::read_to_string(&src).unwrap()
    };
    let c = unit(&[]);
    assert_has(&c, "_M_create");
    assert_eq!(c, unit(&kept));
}

#[test]
fn a_loop_from_the_first_instruction_and_a_callee_with_two_results() {
    // entryloop.c (change 1021), clang's, stripped.
    let p = Project::new("entryloop");
    let (ok, _, err) = p.try_run_env(&["add", "--no-deps", &fx("decompile/entryloop")], &[]);
    assert!(ok, "{err}");
    let src = p.dir.join("u.c");
    let unit = |f: &str, off: &[(&str, &str)]| {
        let (ok, _, err) = p.try_run_env(&["recompile", "entryloop", f, "--source", src.to_str().unwrap()], off);
        assert!(ok, "{err}");
        std::fs::read_to_string(&src).unwrap()
    };
    // `n = n->up` in a loop the function starts with.
    let c = unit("0x1150", &[]);
    assert_has(&c, "while (a1->f_10 != 2) {\n        a1->f_10 = 2;\n        a1 = a1->f_8;");
    assert!(!unit("0x1150", &[("KIRE_ENTRY_IN_LOOP", "1")]).contains("a1 = a1->f_8;"));
    // The second result read is the callee's second, not the first's sign.
    let c = unit("0x11a0", &[]);
    assert_has(&c, "unsigned __int128 pair_ = sub_1170(");
    assert_has(&c, "unsigned __int128 sub_1170();");
    assert_has(&unit("0x11a0", &[("KIRE_PAIR_CALLEES_AS_ONE", "1")]), "int64_t sub_1170();");
}

#[test]
fn blocks_a_goto_reaches_after_a_catchs_code_have_their_labels() {
    // catchgoto.cpp (change 1022), clang's.
    let p = Project::new("catchgoto");
    let (ok, _, err) = p.try_run_env(&["add", "--no-deps", &fx("decompile/catchgoto")], &[]);
    assert!(ok, "{err}");
    let src = p.dir.join("u.c");
    let unlabelled = |off: &[(&str, &str)]| {
        let f = "_Z9last_partPKclPl";
        let (ok, _, err) = p.try_run_env(&["recompile", "catchgoto", f, "--source", src.to_str().unwrap()], off);
        assert!(ok, "{err}");
        let c = std::fs::read_to_string(&src).unwrap();
        let to: Vec<&str> = c.split("goto ").skip(1).filter_map(|t| t.split(';').next()).filter(|t| t.starts_with("L_")).collect();
        assert!(!to.is_empty(), "{c}");
        to.into_iter().filter(|t| !c.contains(&format!("{t}:"))).count()
    };
    assert_eq!(unlabelled(&[]), 0);
    assert!(unlabelled(&[("KIRE_GOTO_BLOCKS_IN_CATCH", "1")]) > 0);
}

#[test]
fn a_stack_check_that_leaves_its_value_says_nothing_is_returned() {
    // leftguard.c (change 1016), stripped: `said` is called only through a
    // pointer, so no caller says it.
    for (name, said, length) in [("leftguard", "0x11b0", "0x1200"), ("leftguard-arm64", "0x8e0", "0x954")] {
        let off = [("KIRE_CHECK_LEAVES_NOTHING_OFF", "1")];
        let head = |off: &[(&str, &str)], f: &str| {
            let p = Project::new(if off.is_empty() { name } else { "leftguard-off" });
            let (ok, _, err) = p.try_run_env(&["add", "--no-deps", &fx(&format!("decompile/{name}"))], off);
            assert!(ok, "{err}");
            let src = p.dir.join("u.c");
            let (ok, _, err) = p.try_run_env(&["recompile", name, f, "--source", src.to_str().unwrap()], off);
            assert!(ok, "{err}");
            std::fs::read_to_string(&src).unwrap()
        };
        let sub = |f: &str| format!("sub_{}(int32_t a1)\n{{", &f[2..]);
        assert_has(&head(&[], said), &format!("void {}", sub(said)));
        assert_has(&head(&[], length), &format!("int32_t {}", sub(length)));
        assert_has(&head(&off, said), &format!("int32_t {}", sub(said)));
    }
}

#[test]
fn cpp_classes_and_references_in_c_that_compiles() {
    // cppunits.cpp (change 1010), clang's and gcc's: what C++'s debug
    // information says that C has no words for.
    let units = std::env::temp_dir().join(format!("kire-cppunits-{}", std::process::id()));
    std::fs::create_dir_all(&units).unwrap();
    let unit = |p: &Project, name: &str, f: &str, off: &[(&str, &str)]| {
        let src = units.join("u.c");
        let (ok, _, err) = p.try_run_env(&["recompile", name, f, "--source", src.to_str().unwrap()], off);
        assert!(ok, "{err}");
        std::fs::read_to_string(&src).unwrap()
    };
    for name in ["cppunits", "cppunits-gcc"] {
        let p = Project::new(name);
        p.run(&["add", "--no-deps", &fx(&format!("decompile/{name}"))]);
        // A class with a destructor returned: through a hidden pointer,
        // for all its 16 bytes.
        let c = unit(&p, name, "_Z6joinedRK4TextS1_", &[]);
        assert_has(&c, "struct Text* joined(struct Text* result, struct Text* a, struct Text* b)");
        assert_has(&c, "return result;");
        let c = unit(&p, name, "_Z6joinedRK4TextS1_", &[("KIRE_HIDDEN_RESULT_UNSAID", "1")]);
        assert_has(&c, "struct Text joined(struct Text* a, struct Text* b)");
        // A unit for a C++ compiler: `this` is a word of its own.
        let c = unit(&p, name, "_ZN3Box7guardedEi", &[]);
        // (gcc's is in two parts, the `catch` in the other.)
        assert_has(&c, "Box* this_, int");
        assert_has(&c, "} catch (...) {");
        // `noexcept`: no `catch`, and C.
        let c = unit(&p, name, "_Z9close_allP3Box", &[]);
        assert!(!c.contains("catch (...)") && !c.contains("compiles as C++"), "{c}");
        // `wchar_t`, 4 bytes here.
        let c = unit(&p, name, "_Z7clearedP4Wide", &[]);
        assert_has(&c, "*w->chars = 0;");
        assert!(!c.contains("chars[1] = 0;"), "{c}");
        let c = unit(&p, name, "_Z7clearedP4Wide", &[("KIRE_WCHAR_OF_WINDOWS", "1")]);
        assert_has(&c, "chars[1] = 0;");
        let c = unit(&p, name, "_Z9close_allP3Box", &[]);
        for l in c.lines() {
            // (No references, and no local taken for a global.)
            assert!(!l.contains("& ") || l.contains("&& ") || l.contains(" & "), "{l}");
        }
        if let Ok(o) = Command::new("clang++")
            .args(["-x", "c++", "-std=gnu++17", "-fsyntax-only", "-w"])
            .arg({
                let f = units.join("g.cpp");
                std::fs::write(&f, unit(&p, name, "_ZN3Box7guardedEi", &[])).unwrap();
                f
            })
            .output()
        {
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        }
    }
    let p = Project::new("cppthunk");
    p.run(&["add", "--no-deps", &fx("decompile/cppunits")]);
    // A thunk's parameters: those of what it jumps on to.
    let c = unit(&p, "cppunits", "_ZThn8_N3Box4readEPcjPj", &[]);
    assert!(!c.contains("int64_t rdi;"), "{c}");
    // Its first, `this`: bytes.
    assert_has(&c, "(void* a1, ");
    // `const Item &item = items[i]`: a pointer, as the code uses it.
    let c = unit(&p, "cppunits", "_ZNK3Box5totalEj", &[]);
    assert!(!c.contains("Item& ") && !c.contains("extern int64_t i;"), "{c}");
    let _ = std::fs::remove_dir_all(&units);
}

#[test]
fn msvc_classes_returned_and_shared_prologues() {
    // cppret.cpp (change 1010), for the MSVC ABI with a PDB: the pointer to
    // a class returned comes after `this`, in ecx for `__fastcall` and in
    // x0 on ARM64.
    let unit = |name: &str, f: &str, off: &[(&str, &str)]| {
        let p = Project::new(&format!("{name}-{}", off.len()));
        p.run(&["add", "--no-deps", &fx(&format!("decompile/{name}.exe"))]);
        let src = std::env::temp_dir().join(format!("kire-{name}-{f}-{}-{}.c", off.len(), std::process::id()));
        let (ok, _, err) =
            p.try_run_env(&["recompile", &format!("{name}.exe"), f, "--source", src.to_str().unwrap()], off);
        assert!(ok, "{err}");
        let c = std::fs::read_to_string(&src).unwrap();
        let _ = std::fs::remove_file(&src);
        c
    };
    for (name, shown, named) in [
        ("cppret-x86", "0x401110", "0x401160"),
        ("cppret-x64", "0x140001130", "0x1400011a0"),
        ("cppret-arm64", "0x140001128", "0x14000119c"),
    ] {
        let c = unit(name, shown, &[]);
        assert_has(&c, "Link__shown(Link* this, Text* result, int cut)\n{");
        assert_has(&c, "(result, &this->name);");
        assert_has(&c, "result->limit = cut;");
        let c = unit(name, named, &[]);
        assert_has(&c, "Text__Text(&this_2, s);");
        assert_has(&c, "&this_2, 1, extra);");
    }
    let c = unit("cppret-arm64", "0x1400011e8", &[]);
    assert_has(&c, "int weight(Text* t, int n)");
    let c = unit("cppret-x64", "0x140001130", &[("KIRE_MSVC_RESULT_FIRST", "1")]);
    assert!(!c.contains("Text* result, int cut)"), "{c}");
    let c = unit("cppret-x86", "0x401160", &[]);
    assert_has(&c, "named(Text* result, char* s, int extra)");
    // ehprolog.s: a frame set up by `__EH_prolog`: its `catch` clauses, and
    // none of the frame's own code.
    let c = unit("ehprolog", "0x401040", &[]);
    assert_has(&c, "} catch (int ");
    assert_has(&c, "} catch (...) {");
    assert!(!c.contains("__writefsdword"), "{c}");
    // The usual prologue with `mov eax, fs:[0]` before the pushes.
    let c = unit("ehprolog", "0x4010a0", &[]);
    assert!(!c.contains("fsdword"), "{c}");
    let c = unit("ehprolog", "0x4010a0", &[("KIRE_EH_PROLOG_OFF", "1")]);
    assert_has(&c, "__writefsdword");
}

#[test]
fn unpacked_on_aarch64() {
    // UPX on AArch64 Linux (change 363): the same unpacking as on x86-64,
    // the stub run as the system starts it, its own machine's code
    // emulated (its decompressor's `adcs`, the cache maintenance after it).
    let p = Project::new("unpack-aarch64");
    p.run(&["add", "--no-deps", &fx("packed/fnptrs-a64-upx")]);
    let out = p.run(&["unpack", "fnptrs-a64-upx"]);
    assert_has(&out, "(opens /lib/ld-linux-aarch64.so.1); the program it unpacked was at 0x0");
    let out = p.run(&["functions", "fnptrs-a64-upx.unpacked"]);
    assert_has(&out, "strlen@plt -> strlen");
    assert_has(&out, " main\n");
    let elf = p.dir.join("project.carved").join("fnptrs-a64-upx.unpacked");
    let got = std::fs::read(&elf).unwrap();
    let plain = std::fs::read(fx("packed/fnptrs-a64")).unwrap();
    // (The code as built; the ELF header's section fields are made up.)
    assert_eq!(got[0x40..0x115c], plain[0x40..0x115c]);
    // Static: nothing opened, the stub goes into the program it wrote over
    // its first segment.
    p.run(&["add", "--no-deps", &fx("packed/tiny-a64-upx")]);
    let out = p.run(&["unpack", "tiny-a64-upx"]);
    assert_has(&out, "(went into the program it wrote); the program it unpacked was at 0x400000");
    let elf = p.dir.join("project.carved").join("tiny-a64-upx.unpacked");
    let got = std::fs::read(&elf).unwrap();
    assert!(got.windows(9).any(|w| w == b"unpacked\n"));
    let q = Project::new("unpack-aarch64-off");
    q.run(&["add", "--no-deps", &fx("packed/fnptrs-a64-upx")]);
    let (ok, _, err) = q.try_run_env(&["unpack", "fnptrs-a64-upx"], &[("KIRE_UNPACK_AARCH64_OFF", "1")]);
    assert!(!ok && err.contains("only x86, x86-64, and AArch64"), "{err}");
}

#[test]
fn unpacked_by_running_the_stub() {
    use serde_json::json;
    // UPX's stub run from the entry point (its decompression, its call
    // filter undone with `xchg ah, al`, its imports looked up) to the
    // original entry point: the image taken from memory is the program's
    // own code, byte for byte, with its imports rebuilt; it says where it
    // came from, and decompiles as the program does.
    let p = Project::new("unpack");
    p.run(&["add", "--no-deps", &fx("packed/win32bits-upx.exe")]);
    let out = p.run(&["unpack", "win32bits-upx.exe"]);
    assert_has(
        &out,
        "ran 100604 instructions to the original entry point 0x401200; 6 imports rebuilt",
    );
    let out = p.run(&["functions", "win32bits-upx.unpacked.exe"]);
    assert_has(&out, "8 functions");
    assert_has(&out, "lstrlenA -> KERNEL32.DLL!lstrlenA");
    let file = p
        .dir
        .join("project.carved")
        .join("win32bits-upx.unpacked.exe");
    let file = file.to_string_lossy().to_string();
    let out = objdump(&["--build", &file]);
    assert_has(
        &out,
        "from win32bits-upx.exe; packer: UPX 4.22; original entry point 0x401200",
    );
    assert!(!out.contains("packing"), "{out}");
    let out = objdump(&["-p", &file]);
    for f in [
        "CloseHandle",
        "CreateProcessA",
        "GetModuleFileNameA",
        "lstrcatA",
    ] {
        assert_has(&out, f);
    }
    // The code, as the program's.
    let unpacked = objdump(&["--decompile", &file]);
    let plain = objdump(&["--decompile", &fx("win32bits/win32bits.exe")]);
    let body = |t: &str| t.lines().skip(2).map(String::from).collect::<Vec<_>>();
    let (a, b) = (body(&unpacked), body(&plain));
    let differ = a.iter().zip(&b).filter(|(x, y)| x != y).count();
    assert!(
        a.len() == b.len() && differ <= 1,
        "{unpacked}\n----\n{plain}"
    );
    // 64-bit (MinGW's): the one section for all of the program's split
    // where its unwind table says the code ends.
    p.run(&["add", "--no-deps", &fx("packed/hello64-upx.exe")]);
    let out = p.run(&["unpack", "hello64-upx.exe"]);
    assert_has(
        &out,
        "to the original entry point 0x140001410; 47 imports rebuilt",
    );
    let out = p.run(&["functions", "hello64-upx.unpacked.exe"]);
    assert_has(&out, "126 functions");
    let file64 = p
        .dir
        .join("project.carved")
        .join("hello64-upx.unpacked.exe");
    let out = objdump(&["-h", &file64.to_string_lossy()]);
    assert_has(&out, "UPX0.rw");
    // An ELF program (Linux's start, the stub's system calls, `mmap` at
    // fixed addresses, its own file read from /proc/self/exe): stopped
    // where it opens the program interpreter, the program then in memory
    // written with section headers made from its segments.
    p.run(&["add", "--no-deps", &fx("packed/fnptrs-upx")]);
    let out = p.run(&["unpack", "fnptrs-upx"]);
    assert_has(
        &out,
        "(opens /lib64/ld-linux-x86-64.so.2); the program it unpacked was at 0x0",
    );
    let out = p.run(&["functions", "fnptrs-upx.unpacked"]);
    assert_has(&out, "puts -> puts");
    assert_has(&out, " main\n");
    let elf = p.dir.join("project.carved").join("fnptrs-upx.unpacked");
    let got = std::fs::read(&elf).unwrap();
    let plain = std::fs::read(fx("decompile/fnptrs")).unwrap();
    assert_eq!(got[0x1000..0x148d], plain[0x1000..0x148d]);
    let out = objdump(&["--build", &elf.to_string_lossy()]);
    assert_has(&out, "from fnptrs-upx; packer: UPX 4.22;");
    // A DLL (DllMain's arguments; the TLS callbacks UPX calls first run
    // through, not taken for the original entry point).
    p.run(&["add", "--no-deps", &fx("packed/scale-upx.dll")]);
    let out = p.run(&["unpack", "scale-upx.dll"]);
    assert_has(
        &out,
        "to the original entry point 0x32bea1340; 22 imports rebuilt",
    );
    let dll = p.dir.join("project.carved").join("scale-upx.unpacked.dll");
    let out = objdump(&["--build", &dll.to_string_lossy()]);
    assert_has(&out, "the stub called first: 0x32bea1510, 0x32bea14e0");
    let out = objdump(&["-p", &dll.to_string_lossy()]);
    assert_has(&out, "scale_factor");
    // A self-extractor of its own making: the files it writes, kept
    // (beside the project), the library among them added.
    p.run(&["add", "--no-deps", &fx("sfx/sfx.exe")]);
    let out = p.run(&["unpack", "sfx.exe"]);
    assert_has(&out, "wrote 2 files (the program exited (code 0)):");
    assert_has(&out, "C:\\program\\readme.txt (103 bytes, not a program)");
    assert_has(
        &out,
        "C:\\program\\helper.dll (2048 bytes, pei-i386, added)",
    );
    let folder = p.dir.join("project.carved").join("sfx.exe.extracted");
    assert_eq!(
        std::fs::read(folder.join("helper.dll")).unwrap(),
        std::fs::read(fx("rtload/helper.dll")).unwrap()
    );
    let out = p.run(&["functions", "helper.dll"]);
    assert_has(&out, "2 functions");
    // A two-stage one on msvcrt.dll's start-up (Visual C++ 6's, the
    // Ardamax stub's): `__set_app_type`, `__getmainargs`, `_initterm` over
    // its own initialisers, `_acmdln`; the library it writes to a file
    // `GetTempFileNameW` made, loaded (`DllMain` run), its export called.
    p.run(&["add", "--no-deps", &fx("sfx2/sfx2.exe")]);
    let out = p.run(&["unpack", "sfx2.exe"]);
    assert_has(&out, "wrote 2 files (the program exited (code 0)):");
    assert_has(&out, "C:\\TEMP\\rs2.tmp (2048 bytes, pei-i386, added)");
    let folder = p.dir.join("project.carved").join("sfx2.exe.extracted");
    // (helper_twice(21 + both initialisers), argc 1, the command line's
    // quote.)
    assert_eq!(
        std::fs::read(folder.join("rs3.tmp")).unwrap(),
        [46, 0, 0, 0, 1, 0, 0, 0, b'"', 0, 0, 0]
    );
    // One that keeps its payload in a resource (`FindResourceA`,
    // `LoadResource`, `LockResource`, `SizeofResource`).
    p.run(&["add", "--no-deps", &fx("sfxres/sfxres.exe")]);
    let out = p.run(&["unpack", "sfxres.exe"]);
    assert_has(&out, "wrote 1 files (the program exited (code 0)):");
    assert_eq!(
        std::fs::read(
            p.dir
                .join("project.carved")
                .join("sfxres.exe.extracted")
                .join("helper.dll")
        )
        .unwrap(),
        std::fs::read(fx("rtload/helper.dll")).unwrap()
    );
    // MCP's unpack does the same (as a second binary).
    let r = mcp(&p, &[], &[tool(1, "unpack", json!({ "binary_id": 1 }))]);
    let t = r[&1]["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert_has(&t, "Written to");
}

#[test]
fn flattened_control_flow_put_back() {
    // Functions flattened as obfuscating compilers do it (each block a
    // case of a dispatcher on a state variable): the dispatcher worked out
    // with the state each block leaves, the blocks in their own order
    // again, as the plain function each one is.
    let gcc = fx("flatten/flatten");
    let clang = fx("flatten/flatten-clang");
    let out = objdump(&["--decompile=flat_checksum", &gcc]);
    assert_has(&out, "int32_t flat_checksum(char* a1, int32_t n)");
    assert_has(
        &out,
        "    for (; i < n; i++) {\n        if (a1[i] >= 0) {",
    );
    assert_has(&out, "            result = result + result ^ 0x1021;");
    for (exe, f) in [
        (&gcc, "flat_checksum"),
        (&gcc, "flat_find"),
        (&clang, "flat_checksum"),
        (&clang, "flat_find"),
    ] {
        let out = objdump(&[&format!("--decompile={f}"), exe]);
        for k in [
            "0x5e3a91c2",
            "0x9d12e6a7",
            "0x41a7c3e5",
            "0x6c2e9a47",
            "while (true)",
            "switch",
        ] {
            assert!(!out.contains(k), "{f} in {exe}: {k}\n{out}");
        }
    }
    let out = objdump(&["--decompile=flat_find", &clang]);
    assert_has(&out, "        while (a1[r10] != a3) {");
    let off = objdump_env(
        &["--decompile=flat_checksum", &gcc],
        &[("KIRE_UNFLATTEN_OFF", "1")],
    );
    assert_has(&off, "0x5e3a91c2");
}

#[test]
fn text_hidden_by_xor_on_request() {
    // A resource of words XOR 0x45 (as Access 97's credits): found with
    // `xor` among the encodings, with its key; not by default.
    let exe = fx("packed/win32bits-upx.exe");
    let _ = exe;
    let d = std::env::temp_dir().join(format!("rso-xor-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let mut bytes = std::fs::read(fx("win32bits/win32bits.exe")).unwrap();
    let text = b"Program Management: Chris Bryant, Scott Bullock, Kevin Degraaf, Shane Groff";
    bytes.push(0x45);
    bytes.extend(text.iter().map(|b| b ^ 0x45));
    bytes.push(0x45);
    let f = d.join("xored.exe");
    std::fs::write(&f, &bytes).unwrap();
    let f = f.to_string_lossy().to_string();
    let out = objdump(&["--strings", "--string-encodings", "default,xor", &f]);
    assert_has(&out, "XOR 0x45");
    assert_has(
        &out,
        "\"Program Management: Chris Bryant, Scott Bullock, Kevin Degraaf, Shane Groff\"",
    );
    let out = objdump(&["--strings", &f]);
    assert!(!out.contains(" XOR "), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn decoded_by_running_the_decoder() {
    // Strings kept encoded, decoded where they are used: a rolling key
    // into a buffer on the stack, and XOR with the index in place. The
    // calls run in the emulator; what they leave is said above them.
    let exe = fx("decoders/decoders.exe");
    let out = objdump(&["--decompile=entry", &exe]);
    assert_has(
        &out,
        "// decoded: \"Licence check\"\n    sub_401000(&caption, 0x402000, 13);",
    );
    assert_has(
        &out,
        "// decoded: \"Your trial period has ended, please register\"\n    sub_401000(&text, 0x40200d, 44);",
    );
    assert_has(
        &out,
        "// decoded: \"https://example.com/activate?key=\"\n    sub_401080(&g_403000);",
    );
    let off = objdump_env(&["--decompile=entry", &exe], &[("KIRE_DECODERS_OFF", "1")]);
    assert!(!off.contains("decoded:"), "{off}");
    // In a project, the strings list has them (with the code kept at
    // add): at the encoded data, the call using them, the decoder named.
    let p = Project::new("decoded");
    p.run(&["add", "--no-deps", &exe]);
    let out = p.run(&["strings", "*"]);
    assert_has(
        &out,
        "402000        -  decoded decoded by running sub_401000 \"Licence check\"\n    used by: 4010b0 <entry+0x10>",
    );
    assert_has(
        &out,
        "decoded by running sub_401080 \"https://example.com/activate?key=\"",
    );
    let out = p.run(&["strings", "trial period"]);
    assert_has(&out, "\n1 strings");
    // Given what the caller works out: a table's entries in a loop (each
    // time round), a length another call counts.
    let exe2 = fx("decoders2/decoders2.exe");
    let out = objdump(&["--decompile=entry", &exe2]);
    assert_has(
        &out,
        "        // decoded: \"Registration key accepted\"\n        // decoded: \"Registration key rejected\"\n        // decoded: \"Contact support@example.net\"\n        sub_401000(&text, eax, *(int32_t*)(esi - 4));",
    );
    assert_has(
        &out,
        "    // decoded: \"Server: update.example.org\"\n    sub_4010a0(&text, 0x40204d, 26, \"K3y!\", sub_401080(\"K3y!\"));",
    );
    let off = objdump_env(
        &["--decompile=entry", &exe2],
        &[("KIRE_DECODERS_COMPUTED_OFF", "1")],
    );
    assert!(!off.contains("decoded:"), "{off}");
    // AArch64 (decoders-arm64.c, gcc -O2): the same decoders run on the
    // AArch64 emulator.
    let arm = fx("decoders/decoders-arm64");
    let out = objdump(&["--decompile=main", &arm]);
    assert_has(&out, "// decoded: \"Licence check\"\n    unscramble(&var_78, &enc_title, 13);");
    assert_has(
        &out,
        "// decoded: \"Your trial period has ended, please register\"\n    unscramble(&var_58, &enc_text, 44);",
    );
    assert_has(&out, "// decoded: \"https://example.com/activate?key=\"\n    unhide(&hidden_url);");
    let off = objdump_env(&["--decompile=main", &arm], &[("KIRE_DECODERS_AARCH64_OFF", "1")]);
    assert!(!off.contains("decoded:"), "{off}");
    // And with what the caller works out, run in the caller there.
    let out = objdump(&["--decompile=main", &fx("decoders2/decoders2-arm64")]);
    assert_has(
        &out,
        "        // decoded: \"Registration key accepted\"\n        // decoded: \"Registration key rejected\"\n        // decoded: \"Contact support@example.net\"\n        unscramble(&var_88, x1, *(int32_t*)(x19 + 8));",
    );
    assert_has(&out, "// decoded: \"Server: update.example.org\"\n    unxor(&var_88, &enc_d, 26, \"K3y!\", w4);");
}

#[test]
fn build_option() {
    // ELF: the compiler from .comment, its options from the DWARF producer
    // (recorded), the linker's choices from the headers.
    let out = objdump(&["--build", &fx("types/zoo")]);
    assert_has(
        &out,
        "Build (recorded in the binary or its debug information):",
    );
    assert_has(
        &out,
        "GCC 13.3.0 (Ubuntu 13.3.0-6ubuntu2~24.04.1)  [.comment]",
    );
    assert_has(&out, "optimization       -O1  [DWARF producer]");
    assert_has(&out, "-fstack-protector-strong");
    assert_has(&out, "full RELRO (-z relro -z now)");
    assert_has(&out, "CET: IBT, shadow stack (-fcf-protection)");
    // PE with its PDB (clang-cl, lld-link): the compiler from the PDB, the
    // linker from what it writes (probable).
    let out = objdump(&["--build", &fx("types/zoo.exe")]);
    assert_has(&out, "Clang 18.1.3 (Ubuntu)  [PDB compile records]");
    assert_has(&out, "ASLR (/DYNAMICBASE)  [PE header]");
    assert_has(
        &out,
        "Build (probable: inferred from the code and what it uses):",
    );
    assert_has(&out, "LLVM lld-link (version 14.0 and no Rich header)");
    assert!(!out.contains("Clang or another LLVM compiler"), "{out}");
    // Go: the build settings.
    let out = objdump(&["--build", &fx("go/shapes")]);
    assert_has(&out, "compiler        Go 1.24.7  [Go build information]");
    assert_has(&out, "CGO_ENABLED=0");
    assert!(!out.contains("function prologues"), "{out}");
    // A project shows it with the binary.
    let p = Project::new("build");
    p.run(&["add", "--no-deps", &fx("types/zoo")]);
    let out = p.run(&["info", "zoo"]);
    assert_has(&out, "Build (* = probable, inferred):");
    assert_has(&out, "-O1  [DWARF producer]");
}

#[test]
fn virtual_calls() {
    // A call through an object's vtable is the method in that slot:
    // DWARF (slots from DW_AT_vtable_elem_location) and PDB (from the
    // method's vtable offset; overrides through the base).
    let out = decompiled("types/zoo", "_ZN3zoo8describeERKNS_6AnimalE");
    assert_has(&out, "r12d = a->legs();");
    assert_has(&out, "a->sound()");
    let out = decompiled("types/zoo.exe", "?describe@zoo@@YAHAEBVAnimal@1@@Z");
    assert_has(&out, "edi = a->legs();");
    let out = decompiled("dbg/win/shapes.exe", "?total@@YAHAEBUShape@geo@@0@Z");
    assert_has(&out, "esi = b->area() + ebx;");
    // Locals named and typed from DWARF and the PDB, vtables by class
    // (a base's at its offset in the object).
    let out = decompiled("types/zoo", "main");
    assert_has(&out, "d.base_Named.vptr = &zoo::Dog::vtable_32;");
    let out = decompiled("types/zoo.exe", "mainCRTStartup");
    assert_has(&out, "zoo::Dog d;                     // [sp-0x38]");
    assert_has(&out, "d.vptr = &zoo::Dog::vtable;");
    assert_has(&out, "esi = ?describe@zoo@@YAHAEBVAnimal@1@@Z(&d);");
    // Stripped: classes from RTTI. A function in a vtable takes `this`, a
    // stack slot a vtable is stored in is an object of the class, and calls
    // through its vtable go to the function in the slot.
    let out = objdump(&["--decompile", &fx("types/zoo-stripped")]);
    assert_has(&out, "int32_t sub_1242(zoo::Dog* this)");
    assert_has(
        &out,
        "// note: in the vtable of zoo::Dog (slot 2): a virtual method",
    );
    assert_has(&out, "zoo::Dog var_88;                // [sp-0x88]");
    // Bases from RTTI where the class keeps their vtable pointers; a
    // virtual base where the vtable says a complete object has it.
    assert_has(&out, "var_88.vptr = &zoo::Dog::vtable;");
    assert_has(&out, "var_58.base_Animal.vptr = &zoo::Bird::vtable_16;");
    assert_has(&out, "sub_1169(&var_58.base_Animal)");
    // A float constant copied with integer moves, where nothing types it.
    assert_has(&out, "*(double*)((char*)&var_58 + 8) = 30.0;");
    assert_has(&out, "a constructor or destructor (or one inlined)");
    let out = objdump(&["--no-debug-files", "--decompile", &fx("types/zoo.exe")]);
    assert_has(&out, "int32_t sub_140001130(zoo::Animal* this)");
}

#[test]
fn decompile_32bit_windows() {
    // stdcall APIs pop their arguments; gcc stores them with mov and
    // re-adjusts esp after each call: the stack stays in step.
    let out = decompiled("decompile/win32.exe", "sub_4014e0");
    // Variables named from how they are used: what `CreateFileA` returns,
    // the exit code `TerminateProcess` is given. Library constants by name.
    assert_has(
        &out,
        "file = CreateFileA(name, GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0);",
    );
    assert_has(&out, "while (ReadFile(file, buf, 64, &read, 0) != 0) {");
    assert_has(&out, "Sleep(ms);");
    // APIs that take nothing get nothing, and the next call its argument.
    assert_has(&out, "if (IsDebuggerPresent() != 0) {");
    assert_has(&out, "TerminateProcess(GetCurrentProcess(), code);");
    assert_has(&out, "saves ebx, ebp, esi, edi");
    assert!(!out.contains("differs between paths"), "{out}");
    assert!(!out.contains("not reached"), "{out}");
    // Segment registers are themselves, not general registers; pushfd
    // pushes the flags.
    let out = decompiled("decompile/win32.exe", "sub_401600");
    assert_has(&out, "= ss;");
    assert_has(&out, "= cs;");
    assert_has(&out, "= __readeflags();");
    // Wide strings, and addresses pushed as immediates.
    let out = decompiled("decompile/win32.exe", "sub_401620");
    assert_has(
        &out,
        "MessageBoxW(0, L\"Wide text\", L\"Title\", MB_OKCANCEL);",
    );
}

#[test]
fn decompile_32bit_register_arguments() {
    // GCC's regparm (eax, edx, ecx: also what GCC gives a static function
    // by itself), fastcall (ecx, edx), thiscall (ecx): from the code alone,
    // in the functions and at their calls.
    let out = objdump(&["--decompile", &fx("decompile/regs32-stripped")]);
    assert_has(
        &out,
        "int32_t sub_8049090(int32_t a1, int32_t a2, int32_t a3)\n{\n    return (a1 ^ a2) + (a3 + a3 * 2);",
    );
    assert_has(&out, "return a1 - a2 * a3;");
    assert_has(&out, "return a1->f_4 - a2;");
    assert_has(&out, "ebx = sub_8049070(esi, ebp, edi);");
    assert_has(&out, "edx = ebx + sub_80490a0(edi, esi, ebp);");
    assert_has(&out, "edx += sub_80490b0(0x804b000, esi);");
    // With DWARF, which doesn't say how the arguments are passed.
    let out = decompiled("decompile/regs32", "rp3");
    assert_has(&out, "its first 3 arguments in registers (eax, edx, ecx)");
    assert_has(&out, "return (x ^ y) + (z + z * 2);");
    let out = decompiled("decompile/regs32", "main");
    assert_has(&out, "r_2 += rp3(a, b, c);");
    assert_has(&out, "r = r_2 + fc(c, a, b);");
    // MSVC: a virtual call takes the object in ecx (thiscall), and what
    // is pushed is read before the push (`push [esp+0x1c]`: the third
    // parameter).
    let out = decompiled("decompile/virt32.exe", "sub_401000");
    assert_has(
        &out,
        "int32_t sub_401000(int32_t* a1, int32_t n, int32_t a3)",
    );
    assert_has(&out, "+ 8))(ecx, a3);");
}

#[test]
fn decompile_errno_by_name() {
    // `*__errno_location()` is errno, and what it (or a library function
    // with known results) is compared with is shown by name.
    let out = decompiled("decompile/errnos", "read_all");
    assert_has(&out, "if (errno != EINTR) {");
    let out = decompiled("decompile/errnos", "why");
    assert_has(&out, "edx = errno;");
    assert_has(&out, "if (edx != EACCES) {");
    assert_has(&out, "edx == EAGAIN ?");
    let out = decompiled("decompile/errnos", "parse");
    assert_has(&out, "errno = 0;");
    assert_has(&out, "return errno == ERANGE ? -1 : rax_2;");
}

#[test]
fn decompile_class_bases() {
    // Without RTTI: the derived classes start with their base's struct
    // (its members there, not repeated).
    let out = objdump(&["--decompile", &fx("decompile/inherit")]);
    assert_has(
        &out,
        "// class class_3d70, derived from class_3cf8, 24 bytes (operator new)\nstruct class_3d70 {\n    struct class_3cf8 base;\n    int64_t f_10;\n};",
    );
    assert_has(&out, "this->base.f_8 += 1;");
    // With RTTI (stripped): Counter adds no virtual functions, so its
    // vtable is as long as Visitor's; RTTI says which derives from which.
    // Visitor's own methods take a Visitor, `walk` (objects of both
    // classes) takes the base, and Counter starts with Visitor.
    let out = objdump(&["--decompile", &fx("decompile/inherit-rtti")]);
    assert_has(
        &out,
        "struct Counter {\n    struct Visitor base;\n    int64_t f_10;\n};",
    );
    // (`setle al`: a byte, the rest of rax as it was.)
    assert_has(&out, "int8_t sub_12b0(Visitor* this, int32_t a2)");
    assert_has(
        &out,
        "void sub_1240(struct Visitor* a1, int64_t* a2, int32_t n)",
    );
    assert_has(&out, "int32_t sub_12f0(Counter* this, int32_t a2)");
}

#[test]
fn decompile_void_prototype_that_returns() {
    // DWARF says `void` (the definition's), the code sets eax on every path
    // and its callers (declaring `int`; two, all of them) read it: it
    // returns an `int`.
    let out = decompiled("decompile/voidret", "lookup");
    assert_has(
        &out,
        "prototype from DWARF (`void` there: the code returns what its callers read)",
    );
    assert_has(&out, "int lookup(const char* s)");
    assert_has(&out, "return 1;");
    let out = decompiled("decompile/voidret", "main");
    assert_has(&out, "ebx = lookup(*argv);");
    assert_has(&out, "ebx += lookup2(argc);");
    let out = decompiled("decompile/voidret", "twice");
    assert_has(&out, "return lookup(b) * ebx;");
}

#[test]
fn decompile_home_space_address_taken() {
    // MSVC keeps `n` in the caller's home space (arg_18) and passes its
    // address to `fill`, which writes it: read after the call, not the 0
    // stored before it.
    let out = decompiled("decompile/homeslot.exe", "sub_140001000");
    assert_has(&out, "arg_18 = 0;");
    assert_has(&out, "if (sub_140001060(0, &arg_18) == 0) {");
    assert_has(&out, "eax_2 = arg_18;");
    assert!(!out.contains("eax_2 = 0;"), "{out}");
}

#[test]
fn decompile_x87_compares_and_casts() {
    // x87 compares read through `fnstsw ax` become real comparisons, and
    // a cast to int (the rounding switched to truncation and back) is
    // written as the cast, not __asm.
    let out = decompiled("decompile/x87", "greater");
    assert_has(&out, "a1 > threshold");
    assert!(!out.contains("__asm") && !out.contains("fnstsw"), "{out}");
    let out = decompiled("decompile/x87", "equal");
    assert_has(&out, "a1 != a2");
    let out = decompiled("decompile/x87", "to_int");
    assert_has(&out, "return (int32_t)a1;");
    assert!(!out.contains("fldcw") && !out.contains("fnstcw"), "{out}");
    // A whole function: the double returned, the compare, no leftover
    // status word returned as an int.
    let out = decompiled("decompile/x87", "accumulate");
    assert_has(&out, "double accumulate(double* a1, double a2)");
    assert_has(&out, "if (result > threshold) {");
    assert!(
        !out.contains("__asm") && !out.contains("status word"),
        "{out}"
    );
}

#[test]
fn decompile_x87_stack_across_calls_and_joins() {
    // sqrt checked for errno: the library's call on the rare path stores
    // what the stack holds around it and reloads it (`fld; fxch`), which
    // looked like a call returning nothing; the depth the other path
    // brings where they meet wins, and corrects the call's. The loop's
    // test compares with 0.0 although `fstp st(1)` comes before the
    // status word is tested; the constants are read from a .rodata
    // marked writable, a float one widened shown as the double.
    let out = decompiled("decompile/x87b", "spread");
    assert!(!out.contains("__asm"), "{out}");
    assert_has(&out, "st1 = st0 - st1;");
    assert_has(&out, "if (st1 != 0.0) {");
    assert_has(&out, "0.00007 + a1->f_8");
    assert_has(&out, "return st1 * 100.0;");
    assert!(!out.contains("__m128"), "{out}");
}

#[test]
fn decompile_args_popped_into_registers() {
    // `push eax; push 5; call add2; pop ecx; pop ebx`: both pops clean up
    // the call's arguments, so it takes two (one was lost).
    let out = decompiled("decompile/pops32", "caller");
    assert_has(&out, "add2(5, a1);");
}

#[test]
fn decompile_jump_table_bound_far_back() {
    // `cmp eax, 10; ja` thirteen instructions before the `jmp rax` (gcc
    // saves registers in between): eleven cases, not the data after the
    // table read as more. (On the value the table's index is less 9
    // from: the cases as the source has them, 9 to 19.) The table's
    // entries that only go to the switch's end (15, 16) left out: there is
    // no default for them to differ from.
    let out = decompiled("decompile/jumpfar", "discharge");
    assert_has(&out, "switch (a2->f_0) {");
    assert_has(&out, "case 12: case 19:");
    assert!(!out.contains("case 20"), "{out}");
    assert!(!out.contains("case 15"), "{out}");
    let kept = objdump_env(
        &["--decompile=discharge", &fx("decompile/jumpfar")],
        &[("KIRE_SWITCH_GAPS_KEEP", "1")],
    );
    assert_has(&kept, "case 15: case 16:");
    assert!(!out.contains("__asm"), "{out}");
    // The bound in a branch into the table's code (`cmp sil, 0x1e; jbe`),
    // not a compare before a `ret` on the way back: 31 cases, on the byte
    // as unsigned. (On the byte the index is less 33 from: the cases as
    // characters, `'!'` + 2, 6, ... 30.)
    let out = decompiled("decompile/jumpfar", "pick");
    assert_has(&out, "switch ((uint8_t)a2) {");
    assert_has(
        &out,
        "case '#': case '\\'': case '+': case '/': case '3': case '7': case ';': case '?':",
    );
    assert!(!out.contains("case '@'"), "{out}");
    // (The range check's other way, `return 0`, the switch's default.)
    assert_has(&out, "default:\n            return 0;\n        }");
    // No range check at all: as many as lead into the function, said so.
    let out = decompiled("decompile/jumpfar", "guess");
    assert_has(
        &out,
        "// note: the jump table at 0x4010c1: 3 entries, read until one led outside the function (no range check found; `db switch` sets them)",
    );
    assert_has(&out, "case 2:\n        return 3;");
}

#[test]
fn db_switch_sets_a_jump_table() {
    // A jump table's size given in the project: the decompiler takes it
    // (and says so); targets outright; removed, its own again. A jump that
    // isn't one through a table is refused.
    let dir = std::env::temp_dir().join(format!("kire-switch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("p.db");
    let rso = |args: &[&str]| -> String {
        let mut all = vec!["db", db.to_str().unwrap()];
        all.extend_from_slice(args);
        objdump(&all)
    };
    rso(&["add", "--no-deps", &fx("decompile/jumpfar")]);
    assert_has(
        &rso(&["switch", "jumpfar", "4010c1"]),
        "guess: the jump table at 4010c1: 3 entries, read until one led outside the function",
    );
    assert_has(
        &rso(&["switch", "jumpfar", "40102c"]),
        "discharge: the jump table at 40102c: 11 entries, from the range check before it",
    );
    rso(&["switch", "jumpfar", "4010c1", "2"]);
    assert_has(&rso(&["switch", "jumpfar"]), "4010c1: 2 entries");
    let c = rso(&["export-c", "jumpfar"]);
    assert_has(
        &c,
        "// note: the jump table at 0x4010c1: 2 entries, as the project gives them",
    );
    assert!(!c.contains("return 3;"), "{c}");
    rso(&["switch", "jumpfar", "4010c1", "--targets", "4010cf,4010c3"]);
    assert_has(
        &rso(&["switch", "jumpfar"]),
        "4010c1: targets 4010cf, 4010c3",
    );
    rso(&["switch", "jumpfar", "4010c1", "--remove"]);
    assert_has(
        &rso(&["switch", "jumpfar"]),
        "No jump tables of jumpfar are given",
    );
    let bad = kire_cmd()
        .args([
            "db",
            db.to_str().unwrap(),
            "switch",
            "jumpfar",
            "40102f",
            "6",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("isn't a jump through a register or memory")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn decompile_values_across_paths() {
    // gcc -O0: `r = 7` on both arms, read after they meet: the constant.
    let out = decompiled("decompile/ssa-O0", "same_on_both");
    assert_has(&out, "return 14;");
    assert!(!out.contains("var_c"), "{out}");
    // An accumulator nothing reads (it only feeds itself round the loop)
    // goes; the sum stays.
    let out = decompiled("decompile/ssa-O0", "sum");
    assert_has(&out, "var_c += a1[var_14];");
    assert!(!out.contains("+= 3"), "{out}");
    assert!(!out.contains("var_10"), "{out}");
}

#[test]
fn decompile_flags_away_from_their_compare() {
    // One compare read by two conditional moves with opposite conditions:
    // a boolean, declared, and its opposite.
    let out = decompiled("decompile/flags", "index_into");
    assert_has(&out, "bool flags;");
    assert_has(&out, "flags = a1 < a2[eax];");
    assert_has(&out, "ecx = flags ? eax : ecx;");
    assert_has(&out, "result = !flags ? eax : result;");
    // The same compare on every path to the switch's tests: the tests
    // read as comparisons.
    let out = decompiled("decompile/flags", "long_string");
    assert_has(&out, "if (esi <= 13) {");
    // Overflow checks, as helpers of plain C.
    let out = decompiled("decompile/flags", "add_checked");
    assert_has(&out, "if (__ofadd_i64(result - a2, a2)) {");
    let out = decompiled("decompile/flags", "sub_checked");
    assert_has(&out, "__ofsub_i32(edi + a2, a2)");
    let out = decompiled("decompile/flags", "mul_checked");
    assert_has(&out, "return !__ofmul_i64(a1, a2) ? a1 * a2 : -1;");
    let out = decompiled("decompile/flags", "umul_checked");
    assert_has(&out, "if (__ofmul_u64(a1, a2)) {");
    let out = objdump(&["--decompile", &fx("decompile/flags")]);
    for bad in ["__flags_", "__cc_", "__unknown"] {
        assert!(!out.contains(bad), "{bad} in:\n{out}");
    }
}

#[test]
fn decompile_pushed_around_a_call() {
    // MSVC x86 pushes the last arguments of `sum4(a + 1, twice(b), a * 3,
    // pick(a, b))`, then works out `twice(b)` (popping its one argument
    // after it): `twice` takes one, `sum4` four, two of them pushed before
    // the call to `twice`.
    let out = decompiled("decompile/pushes32.exe", "sub_401040");
    assert_has(
        &out,
        "return sub_4010f0(a1 + 1, sub_401120(a2), a1 + a1 * 2, var_8);",
    );
    // A function that reads none of what was pushed before it, when the
    // next call's arguments start below: `printf`'s options, then
    // `_vfprintf_l(...)` with all six.
    let out = decompiled("decompile/pushes32.exe", "sub_401090");
    assert_has(&out, "eax_2 = sub_401000();");
}

#[test]
fn decompile_classes_without_rtti() {
    // A C++ program built without RTTI (msvcrt's operator new imported):
    // a table of functions in read-only data stored at the start of an
    // object is a vtable, of a class of its own; its functions are
    // virtual methods taking `this`; calls through it are named; and the
    // class gets the members the code uses (a virtual call pops its own
    // arguments, so the stack stays in step).
    let out = objdump(&["--decompile", &fx("decompile/virt32.exe")]);
    assert_has(&out, "esi->vtable = &class_402000::vtable;");
    assert_has(&out, "edi->vtable = &class_40200c::vtable;");
    assert_has(&out, "esi->f_8 = a1 + a1;");
    assert_has(&out, "esi->sub_4010d0(1);");
    assert_has(
        &out,
        "// note: in the vtable of class_402000 (slot 1): a virtual method",
    );
    assert_has(&out, "int32_t sub_4010f0(class_402000* this)");
    assert_has(&out, "return this->sub_4010f0() * a2;");
    assert_has(&out, "int32_t sub_401110(class_40200c* this, int32_t a2)");
    assert_has(&out, "int32_t entry(int32_t a1)");
    // Objects' sizes from `operator new`; methods' `this` is the class's
    // struct (no struct of their own).
    assert_has(&out, "// class class_402000, 16 bytes (operator new)");
    assert!(!out.contains("struct sub_4010f0_a1"), "{out}");
    // Imports by MSVC C++ names called as the source wrote them (test 2:
    // `??2@YAPAXI@Z(520)`).
    assert_has(&out, "esi = operator new(16);");
    assert_has(&out, "operator delete(this);");
    assert!(!out.contains("??2@"), "{out}");
    // A base class whose constructor the derived classes' constructors
    // call on their object before storing their own vtable: derived
    // from it; a function that takes objects of both takes the base.
    let out = objdump(&["--decompile", &fx("decompile/inherit")]);
    assert_has(
        &out,
        "// class class_3d30, derived from class_3cf8, 40 bytes (operator new)",
    );
    assert_has(
        &out,
        "// class class_3d70, derived from class_3cf8, 24 bytes (operator new)",
    );
    assert_has(&out, "(struct class_3cf8* a1, int64_t* a2, int32_t n)");
    // (What a vtable points to is its slots, not a struct.)
    assert!(!out.contains("struct class_3d30_f0"), "{out}");
}

#[test]
fn decompile_loop_steps() {
    // A loop that goes round from more than one place: its latch (`p =
    // p->next`, `++p`) is the loop's step, where a `continue` goes, not
    // repeated (or jumped to) before each; folded into the test when the
    // test reads the stepped variable once. (sum_list: behind the
    // compiler's test of its parameter, the loop over the copy is the
    // source's `for (; p; p = p->next)`, 324.)
    let out = decompiled("decompile/loops2", "sum_list");
    assert_has(&out, "for (; a1 != 0; a1 = a1->f_0) {");
    let out = decompiled("decompile/loops2", "count_pos");
    assert_has(&out, "} while (a1 + (int64_t)a2 != ++rdi);");
    assert!(!out.contains("goto"), "{out}");
    // Each way round ends in the loop's test (`rsi = a1->f_0; if (rsi !=
    // 0)`), the compiler's copy of the test before the loop: one test, at
    // the top, without `goto`s.
    let out = decompiled("decompile/loops2", "close_all");
    assert!(!out.contains("goto"), "{out}");
    assert_eq!(out.matches("!= 0").count(), 1, "{out}");
    assert_has(&out, "while (rsi != 0) {");
    assert_has(&out, "free(");
    // A search of each entry's name, a mismatch going on to the next
    // entry from inside the inner loop: the next round stays in the outer
    // loop, the way out of both is a `return`.
    let out = decompiled("decompile/loops2", "find_name");
    assert!(!out.contains("goto"), "{out}");
    assert_has(&out, "return result;");
    // Two loops one after the other, the second entered at its test from
    // the first (the compiler's copy of that test after the first loop,
    // reading the parameter, and of the `return` after it): no `goto`.
    let out = decompiled("decompile/loops2", "skip_both");
    assert!(!out.contains("goto"), "{out}");
    assert_eq!(
        out.matches("while").count() + out.matches("for (").count(),
        2,
        "{out}"
    );
}

#[test]
fn decompile_anonymous_members() {
    // C11's anonymous unions and structs (tests/fixtures/src/anon): their
    // members are the record's own, as the source reads them; before,
    // each was a member `_anon` (twice in one struct: no C compiler takes
    // that) and a read through one `s->`, with no name.
    let out = decompiled("anon/gcc64", "get");
    assert!(out.contains("s->i + s->l"), "{out}");
    assert!(out.contains("s->mid"), "{out}");
    let out = decompiled("anon/gcc64", "g");
    assert!(out.contains("t->x") && out.contains("t->z"), "{out}");
    let out = decompiled("anon/gcc64", "f");
    assert!(out.contains("u->hi + u->lo"), "{out}");
    let all = objdump(&["--decompile=get", "--compilable", &fx("anon/gcc64")]);
    assert!(!all.contains("_anon") && !all.contains("s->)"), "{all}");
}

#[test]
fn decompile_one_dispatch_for_a_table_of_labels() {
    // An interpreter that jumps through one table of labels at the end of
    // each opcode (tests/fixtures/src/dispatch): one switch in a loop,
    // not a switch with a goto per entry at each of the 12 jumps (99
    // gotos before); on the opcode the pointer reads, not the pointer
    // (`*(pc - 1)` had been taken for MSVC's table of byte indexes).
    let out = decompiled("dispatch/gcc64", "run");
    assert!(!out.contains("goto"), "{out}");
    assert_eq!(out.matches("switch (").count(), 1, "{out}");
    assert_eq!(out.matches("case ").count(), 11, "{out}");
    assert!(!out.contains("switch (rcx)"), "{out}");
}

#[test]
fn decompile_every_kind_of_jump_table() {
    // One build per kind of table (see tests/fixtures/src/jumptables):
    // absolute entries, offsets from the table (4 or 8 bytes), from the
    // GOT (32-bit PIC), scaled byte offsets (AArch64), in ELF and PE.
    let all = [
        "gcc64",
        "gcc64-pie",
        "gcc64-large",
        "gcc32",
        "gcc32-pie",
        "clang-arm64",
        "clang-x64.exe",
        "clang-x86.exe",
        "clang-arm64.exe",
        "mingw64.exe",
        // MSVC (19.37 for x64 and x86, 19.31 for ARM64), with its PDB:
        // offsets from the image base in `.text`, or in `.rdata` with
        // /jumptablerdata; absolute entries (x86); byte offsets scaled
        // by 4 from the table (ARM64).
        "msvc-x64.exe",
        "msvc-x64-rdata.exe",
        "msvc-x86.exe",
        "msvc-arm64.exe",
    ];
    for b in all {
        // (x86 Windows names C functions with an underscore.)
        let name = |f: &str| {
            if b.ends_with("x86.exe") {
                format!("_{f}")
            } else {
                f.to_string()
            }
        };
        for (f, cases) in [("dense", 9), ("offset", 8), ("around", 8)] {
            let out = decompiled(&format!("jumptables/{b}"), &name(f));
            assert_eq!(out.matches("case ").count(), cases, "{b} {f}:\n{out}");
            assert!(
                !out.contains("goto *") && !out.contains("__asm"),
                "{b} {f}:\n{out}"
            );
        }
        // Two in one function (AArch64 makes a tree of the first).
        let out = decompiled(&format!("jumptables/{b}"), &name("twice"));
        let want = if b.starts_with("clang-arm64") { 6 } else { 12 };
        assert_eq!(out.matches("case ").count(), want, "{b} twice:\n{out}");
    }
    // MSVC's ARM64 PDB records each table (S_ARMSWITCHTABLE: the branch,
    // the table and its number of entries; its x64 and x86 PDBs don't):
    // every table read to exactly that many entries. (The counts are
    // llvm-pdbutil's, from msvc-arm64.pdb.)
    for (f, entries) in [
        ("around", 8),
        ("bits", 35),
        ("classify", 74),
        ("dense", 9),
        ("holes", 15),
        ("offset", 8),
        ("twice", 6),
        ("unchecked", 8),
    ] {
        let out = decompiled("jumptables/msvc-arm64.exe", f);
        let last = format!("case {}:", entries - 1);
        let past = format!("case {entries}:");
        assert!(out.contains(&last) && !out.contains(&past), "{f}:\n{out}");
        assert!(!out.contains("read until"), "{f}:\n{out}");
    }
}

#[test]
fn decompile_table_with_cold_cases() {
    // A table whose impossible cases go to the function's cold part (GCC's
    // `classify.cold`): a `switch`, not a call through the table's address
    // passing every argument register (which made each caller seem to take
    // six arguments and lose what the call leaves in registers).
    let out = decompiled("decompile/jtcold", "classify");
    assert_has(&out, "switch (");
    assert_has(&out, "case 7:");
    assert!(!out.contains("(*)())"), "{out}");
    let out = decompiled("decompile/jtcold", "both");
    assert_has(&out, "classify(a1, 3)");
}

#[test]
fn decompile_shared_code_without_gotos() {
    // A loop entered from a test placed after it (`while (c == ' ' ||
    // c - 9 <= 4)`): its test block copied for each way in, no `goto`.
    let out = decompiled("decompile/shared", "skip_ws");
    assert!(!out.contains("goto"), "{out}");
    assert_has(&out, "while (true) {");
    // `fallback(s)` shared by two paths, what follows it reached from a
    // third: one `if`/`else`, then the scan after it, not inside an arm.
    let out = decompiled("decompile/shared", "blocksort");
    assert!(!out.contains("goto"), "{out}");
    assert_eq!(out.matches("fallback(a1);").count(), 2, "{out}");
    // (`eax_2 = a1->f_0; edx = eax_2;` one variable since change 519.)
    assert_has(&out, "    }\n    edx = a1->f_0;");
    // A switch in a loop leaving it for a short return: the return in the
    // case, not a `goto` past the loop (a `break` there would only leave
    // the switch), and nothing after the loop it never leaves otherwise.
    let out = decompiled("decompile/shared", "options");
    assert!(!out.contains("goto"), "{out}");
    assert_has(&out, "if (al_2 == 0) {\n                        return 5;");
    assert_eq!(out.matches("return 5;").count(), 1, "{out}");
    // The table's address worked out into the index's register: a
    // variable of its own, the switch on the index (it was on a variable
    // of the same name given the address, so no case matched).
    let out = decompiled("decompile/shared", "query");
    assert_has(&out, "r9_2 = ");
    assert_has(&out, "switch (a3) {");
    assert_has(&out, "case 2:");
}

#[test]
fn decompile_win64_tail_slot_and_rbp_pointer() {
    // A jump to a function after `mov dword [rsp+0x28], 0`: the 0 is its
    // fifth argument (the slot isn't this function's to drop, and no sixth
    // parameter is read in its place).
    let out = decompiled("decompile/winptr.exe", "code_col5");
    assert_has(&out, "add5(a1, 135, a3, eax, 0)");
    assert!(!out.contains("a6"), "{out}");
    // rbp set to `&first`, then to `&p->next`: a pointer, not a frame
    // pointer (every `*pp = p` was `first = p`, or gone).
    let out = decompiled("decompile/winptr.exe", "merge");
    // (Read and written through only as 64-bit numbers: an `int64_t*`,
    // since change 534.)
    assert_has(&out, "*rbp = ");
    assert_has(&out, "rbp = &var_40;");
}

#[test]
fn decompile_constants_as_c_reads_them() {
    // A double parameter given a constant's bits: the number.
    let out = decompiled("decompile/arith", "push_pi");
    assert_has(&out, "push_number(3.141592653589793);");
    // A number plus a typed pointer: elements, not bytes C would scale.
    let out = decompiled("decompile/arith", "slot_at");
    assert_has(&out, "c->func + (int64_t)idx");
    // A negative constant compared signed: the negative number (an
    // unsigned literal would make the comparison unsigned).
    let out = decompiled("decompile/arith", "where");
    assert_has(&out, "idx < -1000999");
    assert_has(&out, "idx != -1001000");
    // An unsigned shift of a variable declared signed: on its unsigned
    // value (`edi = (uint32_t)edi >> 8` until change 518; `edi`, used only
    // unsigned, is a `uint32_t` now: `KIRE_UNSIGNED_VARS_OFF` for that).
    let out = decompiled("decompile/arith", "ceil_log2");
    assert_has(&out, "x_2 >>= 8;");
    // A zero-extended 32-bit value negated in 64 bits: widened first (the
    // variable a `uint32_t` since change 518, so without `(uint32_t)`).
    let out = decompiled("decompile/arith", "in_array");
    assert_has(&out, "-(uint64_t)limit_2");
    // A 16-bit value loaded unsigned, compared signed: as signed.
    let out = decompiled("decompile/arith", "mark");
    assert_has(&out, "(int16_t)n >= -1");
    // A function that ends calling itself with nothing after the call:
    // it doesn't return (nor does code after a call to it).
    let out = decompiled("decompile/arith", "throw_up");
    assert!(!out.contains("falls through"), "{out}");
    // A table of structs whose first bytes read as "d": the array (its
    // first element's address, as the source writes it).
    let out = decompiled("decompile/arith", "load_reasons");
    assert_has(&out, "load_strings(reasons);");
    // A table read with a `char` zero-extended: with the unsigned char.
    let out = decompiled("decompile/arith", "lower");
    assert_has(&out, "lowermap[(uint8_t)c]");
    let out = decompiled("decompile/arith", "check");
    assert_has(&out, "throw_up(jmp, v);\n    }\n    return v + v;");
    // An index masked, then one added: parenthesised as C binds them.
    let out = decompiled("decompile/arith", "tname");
    assert_has(&out, "tnames[(t & 15) + 1]");
    // A one-character string; a stream from the C library (a copy
    // relocation: the object itself is there, not its address).
    let out = decompiled("decompile/arith", "newline");
    assert_has(&out, "fwrite(\"\\n\", 1, 1, stdout);");
    assert_has(&out, "fflush(stdout);");
    let out = decompiled("decompile/arith", "tell");
    assert_has(&out, ", stderr);");
    // 16 bytes from a constant in memory: each member's part of it.
    let out = decompiled("decompile/arith", "sizes_init");
    assert_has(&out, "s->size = 1024;\n    s->n = 0;");
    // 8-bit arithmetic compared: at 8 bits (C would do it in `int`, where
    // 127 + 1 doesn't wrap).
    let out = decompiled("decompile/arith", "how");
    assert_has(&out, "(int8_t)(((int8_t)stat & 127) + 1) > 1");
    // 8-bit arithmetic widened with its sign: from 8 bits.
    let out = decompiled("decompile/arith", "mix");
    assert_has(&out, "return (int32_t)(int8_t)(*a ^ *b);");
    // A member of an element whose index is scaled before the pointer is
    // added: the member (bytes added to the typed pointer were scaled).
    let out = decompiled("decompile/arith", "col_flagged");
    assert_has(&out, "(t->cols[i].flags & 96) != 0");
    // A clone of GCC's that is passed the members its pointer parameter
    // was read for (DW_OP_GNU_parameter_ref): the registers it reads, not
    // the source's prototype; its callers pass them.
    let out = decompiled("decompile/arith", "memreal.isra.0");
    assert_has(
        &out,
        "double memreal.isra.0(const char* z, int32_t n, int8_t enc)",
    );
    let out = decompiled("decompile/arith", "mem_sum");
    assert_has(&out, "memreal.isra.0(a->z, a->n, a->enc)");
    // A signed parameter shifted logically: unsigned first (`n >> 31` is
    // -1 for a negative `int`, the machine's `shr` 1).
    let out = decompiled("decompile/arith", "halves");
    assert_has(&out, "((uint32_t)n >> 31) + n");
    // The low halves of two pointers subtracted: the difference, narrowed
    // (`e - (int32_t)s` steps the pointer).
    let out = decompiled("decompile/arith", "span_len");
    assert_has(&out, "(int32_t)(e - s)");
    // Rotates at their width (a 64-bit `__rol` of a 16-bit value brings
    // its sign into the low byte): a 16-bit one by 8 swaps the bytes.
    let out = decompiled("decompile/arith", "get2");
    assert_has(&out, "__builtin_bswap16(");
    let out = decompiled("decompile/arith", "rot5");
    assert_has(&out, "return __rol32(x, 5);");
    // A 32-bit member widened to 64 bits before the arithmetic: as 64
    // bits (`(uint32_t)p->pgno - 1` would wrap at 32).
    let out = decompiled("decompile/arith", "page_offset");
    assert_has(&out, "((uint64_t)p->pgno - 1) * (uint64_t)p->size");
    // An unsigned-only constant's quotient compared signed: cast (C would
    // compare unsigned).
    let out = decompiled("decompile/arith", "fits");
    assert_has(&out, "(int64_t)-(0x8000000000000000 / b) <= a");
}

#[test]
fn decompile_casts_c_needs() {
    // An 8-bit sum shifted with its sign: cast as a whole (C adds in
    // `int`, where it doesn't wrap negative).
    let out = decompiled("decompile/casts", "hex4");
    assert_has(&out, "(int8_t)((int8_t)ecx + (int8_t)ecx) >> 7");
    assert!(!out.contains("(int8_t)ecx + (int8_t)ecx >> 7"), "{out}");
    // An array on the stack zeroed sixteen bytes at a time, then indexed:
    // one array, not sixteen vectors the index runs past. (clang's DWARF
    // places it from the stack pointer after the prologue: its name and
    // type from there.)
    let out = decompiled("decompile/casts", "sort_items");
    assert_has(&out, "struct item* a[32];             // [sp-0x108]");
    assert!(!out.contains("__m128 var_f8;"), "{out}");
    assert_has(&out, "rsi = a[i_2];");
    assert_has(&out, "p_5->next = p_2;");
    // A vector register compared with itself: all ones, whatever it held
    // (not a comparison of a variable never set).
    let out = decompiled("decompile/casts", "reset_four");
    assert_has(&out, "*(__m128*)f = __vec_ones();");
    // Stack memory taken at run time (`char buf[n + 1]`): below a variable
    // in the binary's frame, `alloca` in C that compiles.
    // A 32-bit count the processor zero-extended, shifted in 64 bits:
    // widened first.
    let out = decompiled("decompile/casts", "grow");
    assert_has(&out, "(uint64_t)(uint32_t)eax << 3");
    // A function clang changed (DW_CC_nocall), a parameter nothing reads
    // dropped and the rest moved up: the source's prototype without it, by
    // the registers the others start in (change 972; no prototype before).
    let out = decompiled("decompile/casts", "pick");
    assert_has(&out, "int pick(int a, int b)\n{");
    let out = decompiled("decompile/casts", "use_pick");
    assert_has(&out, "return pick(x, x + x) + 1;");
    // One of two pointers plus a number of bytes: bytes.
    let out = decompiled("decompile/casts", "mark");
    assert_has(&out, "*(int8_t*)((char*)(b != 0 ? b : a) + 33) = 1;");
    let out = decompiled("decompile/casts", "vla_sum");
    // (A variable-length array: `alloca`, change 557; as before with
    // `KIRE_READABLE_ALLOCA_OFF`.)
    assert_has(&out, "dst = (char*)alloca(");
    let out = objdump(&[
        "--decompile=vla_sum",
        "--compilable",
        &fx("decompile/casts"),
    ]);
    assert_has(&out, "dst = (char*)__builtin_alloca(");
    // Flags left over are x86's bits in C that compiles: the preamble
    // says what each condition is (all of it: a unit carries only the
    // helpers it uses since 496).
    let out = objdump_env(
        &["--decompile=vla_sum", "--compilable", &fx("decompile/casts")],
        &[("KIRE_ALL_HELPERS", "1")],
    );
    assert_has(
        &out,
        "static inline int __cc_be(uint32_t f) { return (f & 3) != 0; }",
    );
    // (Without it, only those it uses: not `__cc_be`, nor `__hi_u64`,
    // which MSVC's preamble has too; change 882.)
    let out = objdump(&["--decompile=vla_sum", "--compilable", &fx("decompile/casts")]);
    assert!(!out.contains("__cc_be(") && !out.contains("__hi_u64("), "{out}");
}

#[test]
fn decompile_a_parameter_nothing_passes() {
    // A parameter clang dropped (no location in DWARF), its register last
    // changed by a call: 0, not the caller's own parameter (`restore(sig)`,
    // what rdi held on entry).
    let out = decompiled("decompile/deadargs", "gotsig");
    assert_has(&out, "restore(0);");
}

#[test]
fn decompile_registers_a_local_callee_keeps() {
    // GCC's -fipa-ra: r10 and r11 kept across a call to a function that
    // doesn't change them (its copy, `rep movsq`, isn't a library call):
    // the parameters still, not registers never set.
    let out = decompiled("decompile/ipara", "socket_open2");
    assert_has(&out, "sopen.isra.0(data, ");
    assert_has(&out, ", fd);");
}

#[test]
fn decompile_option() {
    // gcc -O0: stack variables, a loop, the return value.
    let out = decompiled("decompile/loops-O0", "sum");
    // A parameter used as an array: its type inferred.
    assert_has(&out, "int32_t sum(int32_t* a1, int32_t a2)");
    assert_has(&out, "parameter types inferred");
    // The parameter's copy on the stack, never written again, is the
    // parameter (the value reaches the loop's test on every path).
    assert_has(&out, "while (var_10 < a2) {");
    assert_has(&out, "var_c += a1[var_10];");
    assert_has(&out, "return var_c;");
    // gcc -O2: a pointer walking an array, a do-while.
    let out = decompiled("decompile/loops-O2", "sum");
    assert_has(&out, "do {");
    assert_has(&out, "} while (");
    // A switch on a jump table.
    let out = decompiled("decompile/loops-O2", "classify");
    assert_has(&out, "switch (");
    assert_has(&out, "case 6:");
    // || from branches.
    let out = decompiled("decompile/loops-O0", "both");
    // (The arm the branch falls through to first, as compilers lay it out.)
    assert_has(&out, "if (var_c > 0 && var_10 > 0) {");
    assert_has(&out, "if (var_c >= 0 && var_10 >= 0) {");
    // Floating point.
    let out = decompiled("decompile/loops-O0", "avg");
    assert_has(&out, "double avg(double* a1, int32_t a2)");
    assert_has(&out, "double var_10;");
    // Calls: arguments from the callee's registers (gcc keeps a value in
    // r8 across calls that it knows don't change it), strings, globals.
    let out = decompiled("decompile/loops-O2", "main");
    assert_has(&out, "r8d += classify(counter);");
    assert_has(&out, "r8d += hash(\"abc\");");
    assert_has(&out, "r8d = sum(&var_28, 4);");
    // (`mov esi, 2` well before: a constant, into the call.)
    assert_has(&out, "xmm0_2 = avg(&var_18, 2);");
    // Win64: arguments in rcx, rdx; saved registers listed, not shown.
    let out = objdump(&["--decompile=entry", &fx("decompile/loops.exe")]);
    assert_has(&out, "saves rbx, rsi, rdi");
    assert_has(&out, "(\"abc\")");
    // 32-bit x86: arguments on the stack.
    let out = objdump(&["--decompile=entry", &fx("decompile/loops32.exe")]);
    assert_has(&out, "esi = sub_401000(0x40201c, 4);");
    assert_has(&out, "sub_401140(0x402030, 2);");
    // x87: the stack is followed (st0 from the call, fistp as a cast);
    // the rounding switched to truncation around the cast is left to it,
    // not shown as __asm.
    assert_has(&out, "st0 = sub_401140(0x402030, 2);");
    assert_has(&out, "(int32_t)st0");
    assert!(!out.contains("fldcw") && !out.contains("fnstcw"), "{out}");
    // AArch64: w registers, cbz/tbz, conditional compares as && and ||.
    let out = decompiled("decompile/loops-arm64", "both");
    assert_has(&out, "return a2 > 0 && a1 > 0 ? a2 + a1 : (a2 | a1) >> 31;");
    let out = decompiled("decompile/loops-arm64", "main");
    assert_has(&out, "saves x19, x20, x21, x29, x30");
    assert_has(&out, "w20 = classify(counter);");
    assert_has(&out, "d0 = avg(0x318, 2);");
    let out = decompiled("decompile/loops-arm64", "hash");
    assert_has(&out, "} while (w8 != 0);");
    // C++ names with -C, calls through the PLT by their import name.
    let out = objdump(&["--decompile=main", "-C", &fx("types/zoo")]);
    // Locals named and typed from DWARF (`Dog d`); a virtual base where
    // the vtable says a complete object has it; a double from the
    // constant pool.
    assert_has(&out, "class zoo::Dog d;               // [sp-0x88]");
    assert_has(&out, "d.legs_ = 4;");
    assert_has(&out, "ebx = zoo::describe(d);");
    assert_has(&out, "b.legs_ = 2;");
    assert_has(&out, "zoo::describe(b.base_Animal)");
    assert_has(&out, "b.wingspan = 30.0;");
    assert!(!out.contains("0x2058"), "{out}");
    // MSVC: the virtual base found through the vbtable, the vtordisp,
    // and data named from the PDB.
    let msvc = objdump(&["--decompile=mainCRTStartup", "-C", &fx("types/zoo.exe")]);
    assert_has(&msvc, "b.vbptr = &zoo::Bird::vbtable;");
    assert_has(&msvc, "b.vtordisp_Animal = 0;");
    assert_has(&msvc, "sink = zoo::describe(&b.base_Animal) + esi + 5;");
    // The stack protector's check: the compiler's, left out and said so.
    assert_has(
        &out,
        "// note: the stack protector's check (__stack_chk_fail) left out: added by the compiler",
    );
    assert!(!out.contains("__readfsqword(40)"), "{out}");
}

#[test]
fn exceptions_option() {
    // ELF: personality routine and LSDA; four catch clauses on one landing
    // pad, a cleanup.
    let out = objdump(&["--exceptions", "-C", &fx("eh/eh")]);
    assert_has(
        &out,
        "guarded [0x125a..0x12ca]  personality __gxx_personality_v0",
    );
    assert_has(
        &out,
        "  LSDA at 0x21d8\n  0x125f..0x1264\n      catch (eh::NotFound) -> 0x126d\n      catch (eh::Error) -> 0x126d\n      catch (int) -> 0x126d\n      catch (...) -> 0x126d",
    );
    assert_has(&out, "      cleanup -> 0x12d8");
    // Windows x64: __CxxFrameHandler3 (an import) with its FuncInfo, catch
    // funclets, a cleanup funclet; __C_specific_handler scope tables.
    let out = objdump(&["--exceptions", "-C", &fx("eh/eh.exe")]);
    assert_has(
        &out,
        "guarded [0x140001060..0x140001087]  handler __CxxFrameHandler3 (0x140001330): C++ exceptions (MSVC FuncInfo)",
    );
    assert_has(
        &out,
        "      catch (eh::NotFound &) -> sub_140001090 (0x140001090)",
    );
    assert_has(&out, "      catch (int) -> sub_1400010f0 (0x1400010f0)");
    assert_has(
        &out,
        "  funclet of guarded (0x140001060): catch (eh::Error &)",
    );
    assert_has(&out, "      cleanup -> sub_140001180 (0x140001180)");
    assert_has(
        &out,
        "      __except (EXCEPTION_EXECUTE_HANDLER) -> 0x1400011b6",
    );
    assert_has(&out, "      __finally -> sub_1400011e0 (0x1400011e0)");
    // macOS: the LSDA from __unwind_info.
    let out = objdump(&["--exceptions", "-C", &fx("eh/eh-mac")]);
    assert_has(
        &out,
        "guarded [0x100000630..0x1000006a0]  handler __gxx_personality_v0",
    );
    assert_has(&out, "      catch (int) -> 0x100000646");

    // The decompiler: the protected range a `try` block (269), each catch
    // clause with the landing pad's code for its selector value (the
    // runtime's calls that begin and end the catch left out), what the
    // runtime gives read as the clause's variable (275).
    let out = decompiled("eh/eh", "_Z7guardedi");
    assert_has(
        &out,
        "    try {\n        _Z9may_throwi(a1);\n    } catch (eh::NotFound) {\n        return 1;\n    } catch (eh::Error &e) {\n        result = e.f_8 + 2;\n        return result;\n    } catch (int x) {\n        result = x;",
    );
    assert_has(
        &out,
        "    } catch (...) {\n        return -1;\n    }\n    return 0;",
    );
    assert!(!out.contains("rdx"), "{out}");
    // Mach-O (273): the function's size stops at its return; its landing
    // pad, after it, is found from the unwind data's end. The runtime's
    // names with Mach-O's underscore (`___cxa_begin_catch`) as on ELF.
    let out = decompiled("eh/eh-mac", "__Z7guardedi");
    assert_has(
        &out,
        "    try {\n        __Z9may_throwi(a1);\n    } catch (eh::NotFound) {\n        return 1;\n    } catch (eh::Error &e) {\n        result = e.f_8 + 2;\n        return result;\n    } catch (int x) {\n        result = x;",
    );
    let out = decompiled("eh/eh-mac", "__Z7cleanupi");
    assert_has(
        &out,
        "    // an exception going through here runs: _counter--;\n    __Z9may_throwi(a1);",
    );
    // (281: a range with only destructors to run said in one line, on
    // ELF and in MSVC's funclet too.)
    let out = decompiled("eh/eh", "_Z7cleanupi");
    assert_has(
        &out,
        "{\n    // an exception going through here runs: counter--;\n    _Z9may_throwi(a1);",
    );
    let out = objdump(&["--decompile=cleanup", "-C", &fx("eh/eh.exe")]);
    assert_has(
        &out,
        "    // an exception going through here runs: counter--;\n    may_throw(v);",
    );
    // As comments: landing pads shown, with what they are; the protected
    // ranges marked.
    let out = objdump_env(
        &["--decompile=_Z7guardedi", &fx("eh/eh")],
        &[("KIRE_TRY_PADS_OFF", "1")],
    );
    assert_has(
        &out,
        "// try 0x125f..0x1264: catch (eh::NotFound), catch (eh::Error), catch (int), catch (...) -> 0x126d",
    );
    assert_has(
        &out,
        "// landing pad for 0x125f..0x1264: catch (eh::NotFound) [selector 1]",
    );
    assert_has(&out, "if (rdx == 3) {");
    // MSVC: the try blocks written as code (268), the catch funclets
    // brought in with the function's frame (they write its variables,
    // which stay in memory), what each catches in the variable the
    // runtime puts it in; the __except block in its clause; __finally's
    // copy on the normal path not printed twice.
    // (270: the value a catch stores for the return after the block
    // returned from the clause; the caught reference read as the object,
    // named from the PDB's frame-pointer-relative locals; MSVC's slot for
    // the runtime, set to -2, left out.)
    let out = objdump(&["--decompile=guarded", "-C", &fx("eh/eh.exe")]);
    assert_has(
        &out,
        "{\n    try {\n        may_throw(v);\n    } catch (eh::NotFound &) {\n        return 1;\n    } catch (eh::Error &e) {\n        return e.code + 2;\n    } catch (int x) {\n        return x;\n    } catch (...) {\n        return -1;\n    }\n    return 0;\n}",
    );
    let out = objdump(&["--decompile=cleanup", "-C", &fx("eh/eh.exe")]);
    assert!(!out.contains("= -2;"), "{out}");
    let out = objdump_env(
        &["--decompile=guarded", "-C", &fx("eh/eh.exe")],
        &[
            ("KIRE_CATCH_RETURNS_OFF", "1"),
            ("KIRE_UNWIND_HELP_KEEP", "1"),
        ],
    );
    assert_has(
        &out,
        "    } catch (eh::Error &e) {\n        var_24 = e.code + 2;",
    );
    assert_has(&out, "= -2;");
    let out = objdump(&["--decompile=seh", "-C", &fx("eh/eh.exe")]);
    assert_has(
        &out,
        "    __try {\n        result = read_int();\n    } __except (EXCEPTION_EXECUTE_HANDLER) {\n        result = -1;",
    );
    let out = objdump(&["--decompile=seh_finally", "-C", &fx("eh/eh.exe")]);
    assert_has(
        &out,
        "    __try {\n        result = read_int();\n    } __finally {\n        counter++;\n    }\n    return result;",
    );
    // As comments, as before.
    let out = objdump_env(
        &["--decompile=seh", "-C", &fx("eh/eh.exe")],
        &[("KIRE_TRY_BLOCKS_OFF", "1")],
    );
    assert_has(
        &out,
        "// handler for 0x1400011aa..0x1400011b0: __except (EXCEPTION_EXECUTE_HANDLER):\n    result = -1;",
    );
}

/// Talk to `db PROJECT mcp`: send the messages, return the replies by id.
fn mcp(
    p: &Project,
    extra: &[&str],
    messages: &[serde_json::Value],
) -> std::collections::HashMap<i64, serde_json::Value> {
    use std::io::Write as _;
    let mut child = kire_cmd()
        .arg("db")
        .arg(&p.db)
        .arg("mcp")
        .args(extra)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("run kire");
    {
        let mut stdin = child.stdin.take().unwrap();
        for m in messages {
            // `{"pause": seconds}`: wait before the next message.
            if let Some(s) = m.get("pause").and_then(|s| s.as_f64()) {
                std::thread::sleep(std::time::Duration::from_secs_f64(s));
                continue;
            }
            writeln!(stdin, "{m}").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .map(|v| (v["id"].as_i64().unwrap_or(-1), v))
        .collect()
}

fn tool(id: i64, name: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": name, "arguments": args } })
}

#[test]
fn mcp_server() {
    use serde_json::json;
    let p = Project::new("mcp");
    p.run(&["add", "--no-deps", &fx("eh/eh")]);
    let fid: i64 = scalar(&p, "SELECT id FROM functions WHERE name = '_Z7guardedi'")
        .parse()
        .unwrap();
    let r = mcp(
        &p,
        &[],
        &[
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } } }),
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            tool(3, "list_functions", json!({ "query": "guarded" })),
            tool(4, "decompile", json!({ "function_id": fid })),
            tool(
                5,
                "rename_function",
                json!({ "function_id": fid, "name": "pick_handler" }),
            ),
            tool(
                6,
                "set_comment",
                json!({ "function_id": fid, "text": "Four catch clauses." }),
            ),
            tool(7, "function_info", json!({ "function_id": fid })),
            tool(8, "exceptions", json!({ "function_id": fid })),
            tool(9, "sql", json!({ "query": "DELETE FROM binaries" })),
            tool(10, "no_such_tool", json!({})),
        ],
    );
    assert_eq!(r[&1]["result"]["serverInfo"]["name"], "kire");
    let names: Vec<&str> = r[&2]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"decompile") && names.contains(&"rename_function"),
        "{names:?}"
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    // A line a function: id, address, size, calls, callers, name.
    assert_has(&text(3), "1 function\n");
    assert_has(&text(3), "_Z7guardedi  (guarded(int))");
    assert_has(&text(4), "    try {\n        may_throw(a1);");
    assert_has(&text(5), "now called pick_handler");
    assert_has(&text(7), "\"label\": \"pick_handler\"");
    assert_has(&text(7), "\"comment\": \"Four catch clauses.\"");
    assert_has(&text(8), "catch (eh::NotFound)");
    assert_eq!(r[&9]["result"]["isError"], true);
    assert_eq!(r[&10]["result"]["isError"], true);
    // The name is the project's: the CLI shows it too.
    assert_has(&p.run(&["functions", "eh", "pick"]), "pick_handler");

    // Read-only: no tools that change the project.
    let r = mcp(
        &p,
        &["--read-only"],
        &[json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })],
    );
    let names: Vec<&str> = r[&1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(!names.contains(&"rename_function"), "{names:?}");
}

#[test]
fn language_metadata() {
    // Go, stripped: names, sizes and source lines from the function table;
    // version, module from the build information.
    for f in ["go/shapes", "go/shapes.exe"] {
        let out = objdump(&["--functions", &fx(f)]);
        assert_has(&out, "Language: Go: Go version go1.");
        assert_has(&out, "  main.describe");
        assert_has(&out, "  main.(*Rect).Area");
        let out = objdump(&["--lang", &fx(f)]);
        assert_has(&out, "Languages: Go\n");
        assert_has(&out, "  module: example.com/shapes\n");
    }
    // Objective-C, stripped: methods from the classes and categories.
    let out = objdump(&["--functions", &fx("objc/zoo")]);
    for m in [
        "+[Animal alloc]",
        "-[Animal setLegs:]",
        "-[Dog sound]",
        "-[Dog(Tricks) fetch:]",
    ] {
        assert_has(&out, m);
    }
    assert_has(
        &objdump(&["--lang", &fx("objc/zoo")]),
        "Languages: Objective-C\n  classes: 2",
    );
    // C and C++: the compiler, the runtime library.
    let out = objdump(&["--lang", &fx("hello"), &fx("types/zoo")]);
    assert_has(&out, "Languages: C\n  compiler: GCC");
    assert_has(&out, "Languages: C++\n");
    // In a project: the source positions and what it was built with.
    let p = Project::new("lang");
    p.run(&["add", "--no-deps", &fx("go/shapes")]);
    assert_eq!(
        scalar(
            &p,
            "SELECT source_file || ':' || source_line FROM functions WHERE name = 'main.describe'"
        ),
        "example.com/shapes/main.go:14"
    );
    assert_has(
        &scalar(&p, "SELECT lang FROM binaries"),
        "\"example.com/shapes\"",
    );
}

#[test]
fn code_signatures() {
    // A stripped program, named after the library it was linked with.
    for t in ["x86_64", "aarch64"] {
        let lib = fx(&format!("sig/libmini-{t}.a"));
        let prog = fx(&format!("sig/prog-{t}"));
        let out = objdump(&["--functions", &prog]);
        assert!(!out.contains("crc32"), "{out}");
        let out = objdump(&["--functions", "--match", &lib, &prog]);
        assert_has(&out, "(0 named, 5 more by matching code,");
        for f in [
            "crc_init",
            "crc32",
            "parse_number",
            "sort_ints",
            "hash_string",
        ] {
            assert_has(&out, &format!("  {f}  [same code]"));
        }
    }
    // In a project: any binary with names names the others.
    let p = Project::new("sig");
    let out = p.run(&[
        "add",
        "--no-deps",
        &fx("sig/prog-x86_64"),
        &fx("sig/libmini-x86_64.a"),
    ]);
    assert_has(&out, "named 5 functions after others with the same code");
    assert_has(&p.run(&["functions", "prog-x86_64"]), "crc32");
    assert_eq!(
        scalar(
            &p,
            "SELECT b.name FROM functions f JOIN binaries b ON b.id = f.matched_from WHERE f.matched_name = 'crc32'"
        ),
        "libmini-x86_64.a(mini.o)"
    );
}

#[test]
fn behaviour_tags() {
    let p = Project::new("tags");
    p.run(&["add", "--no-deps", &fx("caps/caps"), &fx("caps/caps.exe")]);
    let tags = |bin: &str, f: &str| {
        scalar(
            &p,
            &format!(
                "SELECT group_concat(t.tag || ':' || t.direct || ':' || t.apis, ' ') FROM function_tags t
                 JOIN functions f ON f.id = t.function_id JOIN binaries b ON b.id = f.binary_id
                 WHERE b.name = '{bin}' AND {f} ORDER BY t.tag"
            ),
        )
    };
    // The function calling the APIs, and its callers through it.
    assert_eq!(
        tags("caps", "f.name = 'call_home'"),
        "network:1:socket,connect,send"
    );
    assert_has(&tags("caps", "f.name = 'save'"), "file-write:1:fwrite");
    assert_has(
        &tags("caps", "f.name = 'main'"),
        "network:0:socket,connect,send",
    );
    assert_has(&tags("caps", "f.name = 'main'"), "shell:1:system");
    // Windows: registry, HTTP, processes (Unicode names without the W).
    let all = tags("caps.exe", "1");
    for t in [
        "registry-write:1:RegSetValueExW",
        "http:1:WinHttpOpen",
        "process-create:1:CreateProcessW",
        "file-write:1:WriteFile",
    ] {
        assert_has(&all, t);
    }
    p.run(&["capabilities", "caps.exe"]);
}

#[test]
fn mcp_functions_by_name() {
    use serde_json::json;
    let p = Project::new("mcp-names");
    p.run(&["add", "--no-deps", &fx("eh/eh")]);
    let fid: i64 = scalar(&p, "SELECT id FROM functions WHERE name = '_Z7guardedi'")
        .parse()
        .unwrap();
    let addr: i64 = scalar(
        &p,
        &format!("SELECT address FROM functions WHERE id = {fid}"),
    )
    .parse()
    .unwrap();
    let r = mcp(
        &p,
        &[],
        &[
            // The demangled name without its parameters, the symbol, the
            // binary's name before it, the address.
            tool(1, "function_info", json!({ "function_id": "guarded" })),
            tool(2, "function_info", json!({ "function_id": "_Z7guardedi" })),
            tool(
                3,
                "function_info",
                json!({ "function_id": "eh!guarded(int)" }),
            ),
            tool(
                4,
                "function_info",
                json!({ "function_id": format!("{addr:#x}") }),
            ),
            tool(
                5,
                "function_info",
                json!({ "function_id": fid.to_string() }),
            ),
            // Not a name: the ones that come close.
            tool(6, "decompile", json!({ "function_id": "guard" })),
            tool(7, "decompile", json!({ "function_id": "zzz_none" })),
            // A name given is a name too.
            tool(
                8,
                "rename_function",
                json!({ "function_id": "guarded", "name": "pick_handler" }),
            ),
            tool(9, "decompile", json!({ "function_id": "pick_handler" })),
        ],
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    for i in 1..=5 {
        assert_has(&text(i), &format!("\"id\": {fid}"));
        assert!(r[&i]["result"]["isError"].is_null(), "{}", text(i));
    }
    assert_eq!(r[&6]["result"]["isError"], true);
    assert_has(&text(6), "no function 'guard'; these come close:");
    assert_has(&text(6), "_Z7guardedi  (guarded(int))");
    assert_eq!(r[&7]["result"]["isError"], true);
    assert_has(&text(8), "now called pick_handler");
    assert_has(&text(9), "pick_handler(");
    // The command line takes the name without parameters too.
    assert_has(
        &p.run(&["prototype", "eh", "guarded"]),
        "no prototype given",
    );
}

#[test]
fn mcp_ranges_grep_and_search() {
    use serde_json::json;
    let p = Project::new("mcp-grep");
    p.run(&["add", "--no-deps", &fx("eh/eh")]);
    let bid: i64 = scalar(&p, "SELECT id FROM binaries").parse().unwrap();
    let r = mcp(
        &p,
        &[],
        &[
            tool(
                1,
                "disassemble",
                json!({ "function_id": "guarded", "grep": "call", "context": 0 }),
            ),
            tool(
                2,
                "disassemble",
                json!({ "function_id": "guarded", "start": "0x1288", "stop": "0x1293" }),
            ),
            // Any stretch of a binary's code, across functions.
            tool(
                3,
                "disassemble",
                json!({ "binary_id": bid, "start": "0x10a0", "stop": "0x10b0" }),
            ),
            tool(
                4,
                "decompile",
                json!({ "function_id": "guarded", "grep": "may_throw", "context": 0 }),
            ),
            tool(
                5,
                "search_code",
                json!({ "binary_id": bid, "query": "call*__cxa_begin_catch" }),
            ),
            tool(
                6,
                "search_code",
                json!({ "binary_id": bid, "query": "may_throw(", "code": "c" }),
            ),
            tool(7, "disassemble", json!({ "binary_id": bid })),
            tool(
                8,
                "disassemble",
                json!({ "binary_id": bid, "start": "0x4000000" }),
            ),
        ],
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    // Only the calls, apart.
    let t = text(1);
    assert_has(&t, "lines matching call:");
    assert_has(&t, "call   11e9 <_Z9may_throwi>");
    assert!(!t.contains("push"), "{t}");
    // From one address to another.
    let t = text(2);
    assert_has(&t, "1288:");
    assert!(!t.contains("1293:") && !t.contains("125f:"), "{t}");
    let t = text(3);
    assert_has(&t, "<__cxa_begin_catch@plt>:");
    assert!(!t.contains("10b0:"), "{t}");
    // The decompiled line, with its number.
    let t = text(4);
    assert_has(&t, "matching may_throw (their numbers in the whole):");
    assert_has(&t, ": ");
    assert_has(&t, "may_throw(");
    // Every function's disassembly, and decompiled code.
    let t = text(5);
    assert_has(&t, "lines matching call*__cxa_begin_catch in 1 function");
    assert_has(&t, "_Z7guardedi (guarded(int))");
    let t = text(6);
    assert_has(&t, "in their decompiled code");
    assert_has(&t, "_Z7guardedi (guarded(int))");
    assert_eq!(r[&7]["result"]["isError"], true);
    assert_eq!(r[&8]["result"]["isError"], true);
    assert_has(&text(8), "in no section");
}

#[test]
fn mcp_typed_values_and_constants() {
    use serde_json::json;
    let p = Project::new("mcp-values");
    p.run(&["add", "--no-deps", &fx("decompile/arith")]);
    let bid: i64 = scalar(&p, "SELECT id FROM binaries").parse().unwrap();
    let r = mcp(
        &p,
        &[],
        &[
            // `push_pi` loads pi from `log2tab+0x100` (0x2260).
            tool(1, "disassemble", json!({ "function_id": "push_pi" })),
            tool(
                2,
                "read_data",
                json!({ "binary_id": bid, "address": "0x2260", "type": "f64" }),
            ),
            tool(
                3,
                "read_data",
                json!({ "binary_id": bid, "address": "0x2260", "type": "u8", "count": 3 }),
            ),
            tool(
                4,
                "read_data",
                json!({ "binary_id": bid, "address": "0x2260", "type": "f16" }),
            ),
            tool(5, "read_data", json!({ "binary_id": bid, "type": "f64" })),
            tool(
                6,
                "disassemble",
                json!({ "function_id": "push_pi", "syntax": "att" }),
            ),
        ],
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_has(
        &text(1),
        "QWORD PTR [rip+0x10c8]        # 2260 <log2tab+0x100>  ; 3.141592653589793",
    );
    assert_has(&text(6), "# 2260 <log2tab+0x100>  ; 3.141592653589793");
    let t = text(2);
    assert_has(&t, "f64 (8 bytes each):");
    assert_has(&t, "18 2d 44 54 fb 21 09 40");
    assert_has(&t, "3.141592653589793");
    assert_has(&t, "next: 2268");
    let t = text(3);
    assert_has(&t, "2260  18 ");
    assert_has(&t, "2262  44 ");
    assert_eq!(r[&4]["result"]["isError"], true);
    assert_has(&text(4), "type: one of i8");
    assert_eq!(r[&5]["result"]["isError"], true);
}

#[test]
fn build_facts_name_the_os_and_symbols() {
    let p = Project::new("facts-os");
    p.run(&[
        "add",
        "--no-deps",
        &fx("eh/eh"),
        &fx("win.exe"),
        &fx("decompile/copies-stripped"),
    ]);
    let fact = |bin: &str, what: &str| {
        scalar(
            &p,
            &format!(
                "SELECT value FROM build_facts f JOIN binaries b ON b.id = f.binary_id WHERE b.name = '{bin}' AND f.what = '{what}'"
            ),
        )
    };
    assert_eq!(fact("eh", "target"), "Linux 3.2.0 or later");
    assert_eq!(fact("win.exe", "target"), "Windows");
    // (The symbol table isn't among the sections objdump lists: every ELF
    // file was said to be stripped.)
    assert_eq!(fact("eh", "symbols"), "not stripped");
    assert_eq!(
        fact("copies-stripped", "symbols"),
        "stripped (-s): no symbol table"
    );
}

#[test]
fn mcp_starts_with_an_empty_project() {
    use serde_json::json;
    let p = Project::new("mcp-empty");
    assert!(!p.db.exists());
    let path = std::fs::canonicalize(fx("eh/eh")).unwrap();
    let r = mcp(
        &p,
        &[],
        &[
            tool(1, "list_binaries", json!({})),
            tool(
                2,
                "add_binaries",
                json!({ "paths": [path.to_string_lossy()], "deps": false }),
            ),
            tool(3, "list_functions", json!({ "query": "guarded" })),
        ],
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(text(1).trim(), "[]");
    assert!(r[&2]["result"]["isError"].is_null(), "{}", text(2));
    assert_has(&text(3), "_Z7guardedi");
    // Read-only, a project that doesn't exist is an error still.
    let q = Project::new("mcp-empty-ro");
    let out = kire_cmd()
        .arg("db")
        .arg(&q.db)
        .args(["mcp", "--read-only"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!q.db.exists());
}

#[test]
fn mcp_annotations_and_adding_again() {
    use serde_json::json;
    let p = Project::new("mcp-annotations");
    let path = std::fs::canonicalize(fx("eh/eh")).unwrap();
    let path = path.to_string_lossy().to_string();
    p.run(&["add", "--no-deps", &path]);
    let r = mcp(
        &p,
        &[],
        &[
            tool(1, "annotations", json!({})),
            tool(
                2,
                "rename_function",
                json!({ "function_id": "guarded", "name": "pick_handler" }),
            ),
            tool(
                3,
                "set_comment",
                json!({ "function_id": "pick_handler", "text": "Four catch clauses." }),
            ),
            tool(
                4,
                "set_comment",
                json!({ "function_id": "pick_handler", "address": "0x125f", "text": "may throw" }),
            ),
            tool(
                5,
                "add_bookmark",
                json!({ "function_id": "main", "note": "start here" }),
            ),
            tool(
                6,
                "set_variable",
                json!({ "function_id": "pick_handler", "var": "a1", "name": "what" }),
            ),
            tool(7, "annotations", json!({})),
            // The same file again, analysed anew: what was given stays.
            tool(
                8,
                "add_binaries",
                json!({ "paths": [path], "deps": false, "again": true }),
            ),
            tool(9, "annotations", json!({ "binary_id": 1 })),
        ],
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_has(&text(1), "Nothing annotated yet.");
    for id in [7, 9] {
        let t = text(id);
        assert_has(&t, "eh (binary 1): 2 functions");
        assert_has(&t, "guarded(int) at 125a");
        assert_has(&t, "    name: pick_handler\n");
        assert_has(&t, "    comment: Four catch clauses.\n");
        assert_has(&t, "    comment at 125f: may throw\n");
        assert_has(&t, "    variable: a1: what\n");
        assert_has(&t, "    bookmark: start here\n");
    }
    assert_has(&text(8), "1 updated");
    // The command line's view.
    assert_has(&p.run(&["annotations", "eh"]), "    name: pick_handler\n");
}

#[test]
fn mcp_annotate_in_one_call() {
    use serde_json::json;
    let p = Project::new("mcp-annotate");
    p.run(&["add", "--no-deps", &fx("types/methods")]);
    let r = mcp(
        &p,
        &[],
        &[
            // Name, comments, a variable typed with the struct recovered
            // for the class (declared from it), a bookmark; one bad part.
            tool(
                1,
                "annotate_function",
                json!({
                    "function_id": "Counter::add",
                    "name": "counter_add",
                    "comment": "Adds k steps.",
                    "comments": [{ "address": "0x114a", "text": "n += k * step" }],
                    "variables": [{ "var": "this", "name": "self", "type": "struct Counter *" },
                                  { "var": "nonsense var", "name": "x" }],
                    "bookmark": "the counter",
                }),
            ),
            tool(2, "annotations", json!({})),
            tool(3, "get_declarations", json!({})),
        ],
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let t = text(1);
    assert_has(&t, "named counter_add; comment; comment at 0x114a;");
    assert_has(&t, "struct Counter was a struct recovered from the program");
    assert_has(&t, "Not done: variable nonsense var:");
    let t = text(2);
    assert_has(&t, "    name: counter_add\n");
    // ("this" is the code's name for its first parameter: kept as a1.)
    assert_has(&t, "    variable: a1: self (struct Counter *)\n");
    assert_has(&t, "    bookmark: the counter\n");
    assert_has(&text(3), "struct Counter {");
}

#[test]
fn kept_code_dropped_only_where_a_change_touches_it() {
    use serde_json::json;
    let p = Project::new("kept-code");
    // `add` keeps the decompiled code of the file given.
    let out = p.run(&["add", "--no-deps", &fx("types/methods")]);
    assert_has(&out, "decompiled code kept for");
    let kept = |name: &str| {
        scalar(
            &p,
            &format!(
                "SELECT COUNT(*) FROM code_cache c JOIN functions f ON f.id = c.function_id
                 WHERE c.kind = 'decompile' AND COALESCE(f.demangled, f.name) = '{name}'"
            ),
        )
    };
    let generation = || scalar(&p, "SELECT value FROM meta WHERE key = 'generation'");
    let g0 = generation();
    for f in [
        "Counter::add(int)",
        "Counter::twice()",
        "Counter::get() const",
        "main",
    ] {
        assert_eq!(kept(f), "1", "{f}");
    }
    // A rename: the function's code and its callers' (main calls get).
    mcp(
        &p,
        &[],
        &[tool(
            1,
            "rename_function",
            json!({ "function_id": "Counter::get", "name": "value" }),
        )],
    );
    assert_eq!(kept("Counter::get() const"), "0");
    assert_eq!(kept("main"), "0");
    assert_eq!(kept("Counter::add(int)"), "1");
    assert_eq!(kept("Counter::twice()"), "1");
    // A comment: that function's only.
    mcp(
        &p,
        &[],
        &[tool(
            1,
            "set_comment",
            json!({ "function_id": "Counter::twice", "text": "doubles" }),
        )],
    );
    assert_eq!(kept("Counter::twice()"), "0");
    assert_eq!(kept("Counter::add(int)"), "1");
    // The rest stays current: the project's generation is the same.
    assert_eq!(generation(), g0);
}

#[test]
fn kept_code_dropped_for_declarations_and_binaries_narrowly() {
    use serde_json::json;
    let p = Project::new("keptnarrow");
    p.run(&["add", "--no-deps", &fx("types/methods")]);
    let generation = || scalar(&p, "SELECT value FROM meta WHERE key = 'generation'");
    let count = |q: &str| -> i64 { scalar(&p, q).parse().unwrap_or(-1) };
    let kept = || count("SELECT COUNT(*) FROM code_cache WHERE kind = 'decompile'");
    let mentioning = |w: &str| {
        count(&format!(
            "SELECT COUNT(*) FROM code_cache WHERE kind = 'decompile' AND body LIKE '%{w}%'"
        ))
    };
    let g0 = generation();
    let all = kept();
    assert!(all > 3, "{all}");
    let decls = |text: &str| {
        mcp(
            &p,
            &[],
            &[tool(1, "set_declarations", json!({ "text": text }))],
        );
    };
    // A declaration nothing uses: all of it kept.
    decls("int nothing_calls_this(int x);\n");
    assert_eq!(kept(), all);
    // One some of the code names: only that code dropped.
    let with = mentioning("Counter");
    assert!(with > 0 && with < all, "{with} of {all}");
    decls("int nothing_calls_this(int x);\nstruct Counter { int n; };\n");
    assert_eq!(kept(), all - with);
    assert_eq!(mentioning("Counter"), 0);
    // Another binary added: this one's code stays.
    let before = kept();
    p.run(&["add", "--no-deps", "--no-code", &fx("gui/gui.exe")]);
    assert_eq!(kept(), before);
    assert_eq!(generation(), g0, "a change made all kept code out of date");
    // Declarations changed some other way (another program): what
    // changed isn't known, all of it is out of date.
    {
        let c = rusqlite::Connection::open(&p.db).unwrap();
        c.execute("UPDATE user_declarations SET text = text || ' '", [])
            .unwrap();
    }
    assert_ne!(generation(), g0);
}

#[test]
fn field_refs_through_a_field() {
    // A struct no parameter points to, only a field of another (`o->in`):
    // its fields' reads and writes, through that field.
    use serde_json::json;
    let p = Project::new("field-refs-path");
    p.run(&["add", "--no-deps", "--no-code", &fx("decompile/fieldpath")]);
    let bid: i64 = scalar(&p, "SELECT id FROM binaries").parse().unwrap();
    // (The inner struct: what the outer's field at 8 points to.)
    let data = scalar(&p, "SELECT data FROM recovered_structs");
    let v: serde_json::Value = serde_json::from_str(&data).unwrap();
    let decls = v["decls"].as_str().unwrap();
    let inner = decls
        .lines()
        .find_map(|l| {
            let l = l.trim();
            l.strip_prefix("struct ")?
                .strip_suffix(" *f_8;")
                .map(str::to_string)
        })
        .unwrap_or_else(|| panic!("{decls}"));
    let r = mcp(
        &p,
        &[],
        &[tool(
            1,
            "field_refs",
            json!({ "binary_id": bid, "struct": inner }),
        )],
    );
    let t = r[&1]["result"]["content"][0]["text"].as_str().unwrap();
    assert_has(t, "2 fields accessed");
    assert_has(t, "writes            set_a");
    assert_has(t, "reads             get_b");
    assert_has(t, "through parameter 1, field +0x8");
}

#[test]
fn mcp_field_refs() {
    use serde_json::json;
    let p = Project::new("mcp-field-refs");
    p.run(&["add", "--no-deps", "--no-code", &fx("types/methods")]);
    let bid: i64 = scalar(&p, "SELECT id FROM binaries").parse().unwrap();
    let r = mcp(
        &p,
        &[],
        &[
            // Counter: n at 0 (add writes it, get reads it), step at 4.
            tool(
                1,
                "field_refs",
                json!({ "binary_id": bid, "struct": "Counter" }),
            ),
            tool(
                2,
                "field_refs",
                json!({ "binary_id": bid, "struct": "Counter", "offset": "0x4" }),
            ),
            tool(
                3,
                "field_refs",
                json!({ "binary_id": bid, "struct": "NoSuchStruct" }),
            ),
        ],
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let t = text(1);
    assert_has(&t, "struct Counter: 2 fields accessed");
    assert_has(&t, "+0x0 (");
    // (`n += k * step`: n read and written in one function.)
    assert_has(
        &t,
        "reads and writes  _ZN7Counter3addEi (Counter::add(int))",
    );
    assert_has(
        &t,
        "reads             _ZNK7Counter3getEv (Counter::get() const)",
    );
    let t = text(2);
    assert_has(&t, "1 field accessed");
    assert_has(&t, "reads and writes  _ZN7Counter5twiceEv");
    assert_has(&t, "reads             _ZN7Counter3addEi");
    assert!(!t.contains("+0x0 "), "{t}");
    assert_eq!(r[&3]["result"]["isError"], true);
}

#[test]
fn aros_library_stubs() {
    // `mov eax, [aroscbase]; jmp [eax - 0x14]`: noted with its library and
    // vector, the epilogue after the jump said, not shown as code; run, a
    // call to it stops naming the library function.
    let p = Project::new("libstub");
    p.run(&["add", "--no-deps", "--no-code", &fx("decompile/libstub")]);
    let out = decompiled("decompile/libstub", "fopen");
    assert_has(
        &out,
        "// note: an AROS library stub: arosc.library's function at -0x14 of its base (vector 5), through aroscbase",
    );
    assert_has(
        &out,
        "(an epilogue nothing reaches, after the last jump, left out)",
    );
    assert!(!out.contains("not reached from the entry"), "{out}");
    let out = p.run(&["run", "libstub", "open_log"]);
    assert_has(
        &out,
        "calls fopen, a library's function (through an AROS library stub)",
    );
}

#[test]
fn coverage_from_files() {
    // `db coverage` (change 392): a drcov file difftest wrote running
    // loops-O2's functions on its emulator (its offsets from where the
    // binary was put), the functions that ran and how much of each; a
    // tiny_tracer `.tag` (offsets); cleared.
    let p = Project::new("coverage");
    p.run(&["add", "--no-deps", &fx("decompile/loops-O2")]);
    let out = p.run(&["coverage", "loops-O2", &fx("coverage/loops-O2.drcov")]);
    assert_has(&out, "imported loops-O2.drcov (drcov): 36 blocks");
    assert_has(&out, "54.9%  classify");
    assert_has(&out, "100.0%  dist");
    assert_has(&p.run(&["coverage", "loops-O2"]), "8 of 17 functions ran");
    let tag = p.dir.join("run.tag");
    std::fs::write(&tag, "12a0;dist\n12c0;hash\n").unwrap();
    let out = p.run(&["coverage", "loops-O2", tag.to_str().unwrap(), "--name", "tt"]);
    assert_has(&out, "imported tt (tiny_tracer): 2 blocks");
    assert_has(&p.run(&["coverage", "loops-O2", "--clear"]), "no coverage");
}

#[test]
fn arm32_system_calls_and_64_bit_results() {
    // 32-bit ARM on the emulated machine (change 391): Linux called with
    // `svc #0`, the number in r7 (write, exit_group), as ARM and as Thumb
    // code; a `long long` result in r1:r0 (edx:eax) shown as one number.
    let p = Project::new("run-arm32-svc");
    p.run(&["add", "--no-deps", &fx("decompile/sysa32"), &fx("decompile/sysa32t")]);
    for bin in ["sysa32", "sysa32t"] {
        let out = p.run(&["run", bin, "_start"]);
        assert_has(&out, "exited with 15");
        assert_has(&out, "hello from svc");
        assert_has(&p.run(&["run", bin, "scale", "123456", "7891"]), "= 974194218573888 (0x3760644572040)");
    }
    // 32-bit x86 the same: edx:eax.
    p.run(&["add", "--no-deps", &fx("mingw/pairs32.exe")]);
    assert_has(&p.run(&["run", "pairs32.exe", "_add64", "0", "1", "5", "0"]), "= 4294967301 (0x100000005)");
    let (_, out, err) = p.try_run_env(&["run", "sysa32", "_start"], &[("KIRE_EMU_ARM32_SVC_OFF", "1")]);
    assert_has(&(out + &err), "doesn't run here yet");
    let (_, out, _) = p.try_run_env(&["run", "sysa32", "scale", "123456", "7891"], &[("KIRE_RUN_PAIR_RESULT_OFF", "1")]);
    assert!(!out.contains("974194218573888"), "{out}");
    // 64-bit numbers through Thumb-2 code (found running MIPS, change
    // 395): a 16-bit `movs` in an `it` block sets no flags (`ite lt;
    // movlt r0, #1; movge r0, #0` gave 0 for a less-than); a shift by a
    // register is by its low byte, 32 or more giving 0 (libgcc's
    // __udivmoddi4: 7 / 2 gave 0); printf's %lld two words.
    p.run(&["add", "--no-deps", &fx("arm/pairs")]);
    assert_has(&p.run(&["run", "pairs", "main"]), "5 -7 0 0 0 1 0 0 0 0 1 -4");
    assert_has(&p.run(&["run", "pairs", "idiv", "4294967289", "4294967295", "2", "0"]), "= -4 (0xfffffffffffffffc)");
    assert_has(&p.run(&["run", "pairs", "lt64", "0", "0", "4", "0"]), "= 1 (0x1)");
    for (switch, call) in [
        ("KIRE_EMU_ARM32_IT_FLAGS_OFF", ["lt64", "0", "0", "4", "0"]),
        ("KIRE_EMU_ARM32_SHIFTS_OFF", ["idiv", "4294967289", "4294967295", "2", "0"]),
    ] {
        let (_, out, _) = p.try_run_env(&[&["run", "pairs"][..], &call[..]].concat(), &[(switch, "1")]);
        assert!(!out.contains("= 1 (0x1)") && !out.contains("= -4"), "{switch}: {out}");
    }
}

#[test]
fn same_with_a_solver() {
    // Two functions shown to do the same thing, or a case where they
    // don't, with an SMT solver (change 396): the query always (SMT-LIB 2:
    // bit-vectors, memory an array); where a solver is found here (z3,
    // cvc5, Python's z3 module), its verdicts: each function the same in
    // its -O0 and -O2 builds, and a variant told apart by a case.
    let p = Project::new("same");
    p.run(&["add", "--no-deps", &fx("decompile/same-O0"), &fx("decompile/same-O2"), &fx("decompile/same-arm64")]);
    let q = p.dir.join("q.smt2");
    let out = p.run(&["same", "same-O0", "clamp", "clamp", "--in", "same-O2", "--smt", q.to_str().unwrap()]);
    assert_has(&out, "the query written to");
    let text = std::fs::read_to_string(&q).unwrap();
    for part in ["(declare-const mem0 (Array (_ BitVec 64) (_ BitVec 8)))", "(declare-const arg0 (_ BitVec 64))", "(check-sat)", "ret_a", "ret_b"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    // (Not the same way of taking arguments: not compared.)
    let (_, out, err) = p.try_run(&["same", "same-O2", "clamp", "clamp", "--in", "same-arm64"]);
    assert_has(&(out + &err), "take their arguments in different ways");
    let (ok, out, err) = p.try_run(&["same", "same-O0", "div100", "div100", "--in", "same-O2"]);
    if !ok && err.contains("no SMT solver found") {
        eprintln!("same_with_a_solver: no solver here, the verdicts not checked");
        return;
    }
    assert_has(&out, "same: div100 and div100");
    for (a, b, bin, want) in [
        ("clamp", "clamp", Some("same-O2"), "same:"),
        ("mulsub", "mulsub", Some("same-O2"), "same:"),
        ("put2", "put2", Some("same-O2"), "same:"),
        ("put2", "put2_late", None, "same:"),
        ("bits8", "bits8_table", None, "same:"),
        ("div100", "div101", None, "differ:"),
        ("div100", "udiv100", None, "differ:"),
        ("clamp", "clamp_swapped", None, "differ:"),
    ] {
        let mut args = vec!["same", "same-O2", a, b, "--rounds", "10"];
        if let Some(x) = bin {
            args = vec!["same", "same-O0", a, b, "--in", x, "--rounds", "10"];
        }
        let out = p.run(&args);
        assert_has(&out, want);
        if want == "differ:" {
            assert_has(&out, "  for edi=");
        }
    }
    // The case found: div100 against udiv100 on a negative number.
    let out = p.run(&["same", "same-O2", "div100", "udiv100", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["verdict"], "differ", "{out}");
    let x = v["input"][0]["value"].as_u64().unwrap() as u32;
    assert!((x as i32) < 0, "{out}");
    // Calls in lockstep (change 591): the same calls in the same order,
    // with the same arguments, are the same; the other order, another
    // argument, are told apart.
    p.run(&["add", "--no-deps", &fx("decompile/samecall-O0"), &fx("decompile/samecall-O2")]);
    for (a, b, bin, want) in [
        ("show", "show", Some("samecall-O2"), "same:"),
        ("maybe", "maybe", Some("samecall-O2"), "same:"),
        ("show", "show_swapped", None, "differ:"),
        ("show", "show_other", None, "differ:"),
    ] {
        let mut args = vec!["same", "samecall-O2", a, b];
        if let Some(x) = bin {
            args = vec!["same", "samecall-O0", a, b, "--in", x];
        }
        assert_has(&p.run(&args), want);
    }
}

#[test]
fn mips_programs_run() {
    // MIPS (o32) on the emulated machine (change 395), both byte orders:
    // Linux called with `syscall` (the number in v0, an error's in v0
    // with a3 set), a 64-bit result in v0 and v1; a program's main
    // printing what its functions compute (unaligned words, floats and
    // doubles, libgcc's 64-bit division, a jump table, calls through
    // pointers, printf's %lld and %f) as its AArch64 build does; 64-bit
    // numbers in pairs of argument registers and on the stack.
    let p = Project::new("run-mips");
    p.run(&[
        "add",
        "--no-deps",
        &fx("mips/sysmips-be"),
        &fx("mips/sysmips-le"),
        &fx("mips/runmips-be"),
        &fx("mips/runmips-le"),
        &fx("mips/runmips-pie"),
        &fx("mips/runmips-arm64"),
        &fx("mips/pairs-be"),
        &fx("mips/pairs-le"),
    ]);
    for bin in ["sysmips-be", "sysmips-le"] {
        let out = p.run(&["run", bin, "__start"]);
        assert_has(&out, "exited with 10");
        assert_has(&out, "hello from syscall");
        assert_has(&p.run(&["run", bin, "scale", "123456", "7891"]), "= 974194218573888 (0x3760644572040)");
    }
    let want = p.run(&["run", "runmips-arm64", "main"]);
    for line in [
        "61724 20 1 80414827869515808 18364758544493080",
        "146948 610 96 -6975",
        "2.800 6.789062 and unaligned",
    ] {
        assert_has(&want, line);
        for bin in ["runmips-be", "runmips-le", "runmips-pie"] {
            assert_has(&p.run(&["run", bin, "main"]), line);
        }
    }
    for bin in ["pairs-be", "pairs-le"] {
        assert_has(&p.run(&["run", bin, "main"]), "5 -7 0 0 0 1 0 0 0 0 1 -4");
    }
    // (Each half as the byte order puts it: v0:v1 high first big-endian.)
    assert_has(&p.run(&["run", "pairs-le", "add64", "5", "1", "7", "0"]), "= 4294967308 (0x10000000c)");
    assert_has(&p.run(&["run", "pairs-be", "add64", "1", "5", "0", "7"]), "= 4294967308 (0x10000000c)");
    let (_, out, _) = p.try_run_env(&["run", "pairs-le", "main"], &[("KIRE_EMU_PRINTF_LL_OFF", "1")]);
    assert!(!out.contains("5 -7 0 0 0 1 0 0 0 0 1 -4"), "{out}");
    let (_, out, err) = p.try_run_env(&["run", "sysmips-le", "__start"], &[("KIRE_EMU_MIPS_OFF", "1")]);
    assert_has(&(out + &err), "32-bit ARM functions run so far");
}

#[test]
fn x86_vector_code_runs() {
    // x86's SSE instructions on the emulated machine (change 389), as
    // their intrinsics: vecops.c's loops as gcc -O3 and clang -O2 make
    // them (pshuflw, pmaxsw, paddusb, psadbw, pshufb, ...) print what the
    // AArch64 build prints; sseints.c's intrinsics (pmovmskb, pextrw,
    // pinsrd, ptest, cmpltps, sqrtps, ...) each give what the same code
    // element by element gives (the second number, 0 differences), and the
    // sum the AArch64 build of the scalar code prints.
    let p = Project::new("run-sse");
    p.run(&[
        "add",
        "--no-deps",
        &fx("decompile/vecops-arm64"),
        &fx("decompile/vecops-x64"),
        &fx("decompile/vecops-clang"),
        &fx("decompile/sseints"),
        &fx("decompile/sseints-clang"),
        &fx("decompile/sseints-arm64"),
    ]);
    for bin in ["vecops-arm64", "vecops-x64", "vecops-clang"] {
        assert_has(&p.run(&["run", bin, "main"]), "4305915154");
    }
    for bin in ["sseints-arm64", "sseints", "sseints-clang"] {
        assert_has(&p.run(&["run", bin, "main"]), "-184880241 0");
    }
    // The decompiled code says them, and C that compiles defines them.
    let c = p.run(&["export-c", "sseints"]);
    for want in [
        "_mm_movemask_epi8(",
        "_mm_extract_epi16(",
        "_mm_insert_epi32(",
        "_mm_cmplt_ps(",
        "_mm_movemask_ps(",
        "__s_mm_movemask_epi8(__m128 X)",
    ] {
        assert_has(&c, want);
    }
    assert!(!c.contains("__lo_i32(_mm_movemask"), "{c}");
    // A narrow `or` with a shift in it, widened (`movzwl`): cast to its
    // width as a whole, since C does it in `int` (change 390: bzip2's
    // uInt64_toAscii, clang, gave wrong digits from 2^24 up).
    p.run(&["add", "--no-deps", &fx("decompile/u64ascii")]);
    let c = p.run(&["export-c", "u64ascii"]);
    assert_has(&c, "(uint32_t)(uint16_t)((uint16_t)(uint8_t)");
    let (_, off, _) = p.try_run_env(&["export-c", "u64ascii"], &[("KIRE_ZEXT_NARROW_ARITH_OFF", "1")]);
    assert!(!off.contains("(uint16_t)((uint16_t)(uint8_t)"), "{off}");
    // Switched off, the emulator stops at the first.
    let (_, off, _) = p.try_run_env(&["run", "vecops-x64", "main"], &[("KIRE_EMU_SSE_OFF", "1")]);
    assert!(!off.contains("4305915154"), "{off}");
}

#[test]
fn aarch64_functions_run() {
    // AArch64 on the emulated machine: the same results as the x86-64
    // builds of the same source (loops.c: hash and main), the C library
    // through the PLT, doubles, vector code (gcc -O3: widening, narrowing,
    // reductions, float lanes), Linux called with `svc`.
    let p = Project::new("run-arm64");
    p.run(&[
        "add",
        "--no-deps",
        "--no-code",
        &fx("decompile/loops-arm64"),
        &fx("decompile/runa64"),
        &fx("decompile/runa64-O3"),
        &fx("decompile/sysa64"),
        &fx("decompile/vecops-arm64"),
        &fx("decompile/vaa64"),
        &fx("decompile/winarm64.exe"),
        &fx("decompile/maca64"),
    ]);
    assert_has(&p.run(&["run", "loops-arm64", "hash", "hello"]), "= 261238937 (0xf923099)");
    assert_has(&p.run(&["run", "loops-arm64", "main"]), "main() = 193485990 (0xb885ca6)");
    for bin in ["runa64", "runa64-O3"] {
        let out = p.run(&["run", bin, "main"]);
        assert_has(&out, "6954 1 675 404574 73.6250");
        assert_has(&out, "HELLO ARM! 4.000 12586269025");
    }
    assert_has(&p.run(&["run", "runa64", "fib", "50"]), "(0x2ee333961)");
    // vecops.c at -O3: ld3/st3, tbl, saturating adds, mla, a fixed-point
    // conversion; the x86-64 build prints the same.
    assert_has(&p.run(&["run", "vecops-arm64", "main"]), "4305915154");
    // A va_list passed on (AArch64 Linux's structure: the register save
    // areas, then the stack).
    assert_has(&p.run(&["run", "vaa64", "main"]), "7 seven 0.125 1099511627776 -2.5 1 2 3 4 5 6");
    // Windows on ARM: kernel32 through the import table, printf's doubles
    // in the integer registers.
    let out = p.run(&["run", "winarm64.exe", "entry"]);
    assert_has(&out, "entry() = 1143 (0x477)");
    assert_has(&out, "11 3.17 ok 2.2");
    // macOS: printf's variable arguments on the stack, a va_list a
    // pointer there, umulh (a division by a constant).
    let out = p.run(&["run", "maca64", "_main"]);
    assert_has(&out, "385 5 4.50 1234567890\n7 seven 0.125 1099511627776 -2.5 1 2 3 4 5 6");
    let out = p.run(&["run", "sysa64", "_start"]);
    assert_has(&out, "exited with 15");
    assert_has(&out, "hello from svc");
    let (_, out, err) = p.try_run_env(&["run", "runa64", "main"], &[("KIRE_EMU_AARCH64_OFF", "1")]);
    assert_has(&(out + &err), "only x86 (32-bit and 64-bit), AArch64, 32-bit ARM, MIPS and RISC-V functions run so far");
}

#[test]
fn arm32_functions_run() {
    // 32-bit ARM on the emulated machine: the AArch64 test's program built
    // for Thumb and for ARM state (calls between the two through the PLT,
    // hard-float doubles, printf's doubles in core registers, a struct
    // copied by Thumb's 16-bit `ldmia`/`stmia`); long is 32 bits here.
    let p = Project::new("run-arm32");
    p.run(&["add", "--no-deps", "--no-code", &fx("arm/runarm"), &fx("arm/runarm-a32")]);
    for bin in ["runarm", "runarm-a32"] {
        let out = p.run(&["run", bin, "main"]);
        assert_has(&out, "6954 1 675 404574 73.6250");
        assert_has(&out, "HELLO ARM! 4.000 -298632863");
    }
    assert_has(&p.run(&["run", "runarm", "fib", "50"]), "= -298632863 (0xee333961)");
    let (_, out, err) = p.try_run_env(&["run", "runarm", "main"], &[("KIRE_EMU_ARM32_OFF", "1")]);
    assert_has(&(out + &err), "only x86 (32-bit and 64-bit) and AArch64 functions run so far");
}

#[test]
fn functions_run() {
    // Functions run on an emulated machine: arguments, strings, buffers,
    // what they return (integer and float), the binary's data written;
    // the calls of a whole program; 32-bit x87 code; where it stops.
    use serde_json::json;
    let p = Project::new("run");
    p.run(&[
        "add",
        "--no-deps",
        "--no-code",
        &fx("decompile/loops-O2"),
        &fx("decompile/x87"),
        &fx("decompile/callbacks"),
    ]);
    let out = p.run(&["run", "loops-O2", "hash", "hello"]);
    assert_has(&out, "hash({\"string\":\"hello\"}) = 261238937 (0xf923099)");
    // main calls six functions, one through a jump table; the native
    // program exits with 166, this value's low byte.
    let out = p.run(&["run", "loops-O2", "main"]);
    assert_has(&out, "main() = 193485990 (0xb885ca6)");
    assert_has(&out, "4014 counter (4 bytes)");
    let r = mcp(
        &p,
        &[],
        &[
            tool(
                1,
                "run_function",
                json!({
                    "calls": [
                        { "function": "loops-O2!avg", "args": [{ "buffer": "v" }, 3] },
                        { "function": "loops-O2!classify", "args": [0] },
                    ],
                    // 1.0, 2.0, 1.5
                    "buffers": { "v": { "size": 24, "hex": "000000000000f03f0000000000000040000000000000f83f" } },
                }),
            ),
            // 32-bit: doubles on the stack, the result in st(0), fistp
            // with the rounding switched to truncation.
            tool(
                2,
                "run_function",
                json!({ "function_id": "to_int", "args": [{ "double": -3.75 }] }),
            ),
            tool(
                3,
                "run_function",
                json!({ "function_id": "accumulate", "args": [{ "buffer": "d" }, 0.5], "buffers": { "d": { "size": 8 } } }),
            ),
            tool(
                4,
                "run_function",
                json!({ "function_id": "callbacks!main" }),
            ),
        ],
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{}", r[&id]))
            .to_string()
    };
    let t = text(1);
    assert_has(&t, "float 1.5");
    assert_has(&t, "classify(0) = 3");
    assert_has(&t, "4014 counter (4 bytes): 03000000");
    assert_has(&text(2), "to_int({\"double\":-3.75}) = -3");
    let t = text(3);
    assert_has(&t, "float 0.5");
    // (*p = 1.0 + *p after 0.5 > 0.1: 1.5.)
    assert_has(&t, "+0000  00 00 00 00 00 00 f8 3f");
    // (`__cxa_atexit` has a stand-in: registered, not run.)
    assert_has(
        &text(4),
        "calls signal, which isn't in the binary or a library loaded with it, and has no stand-in here",
    );
}

#[test]
fn functions_run_with_their_libraries() {
    // The libraries of the project a program's imports lead to, loaded
    // and run: an ELF shared library (relocated, its data copied into the
    // program) and a Windows DLL (based elsewhere, its base relocations
    // applied); the C library's functions by their stand-ins.
    let p = Project::new("run-libs");
    // (The libraries named too, the system's left out.)
    p.run(&[
        "add",
        "--no-code",
        "--no-deps",
        &fx("decompile/withlib"),
        &fx("decompile/libscale.so"),
        &fx("decompile/withlib.exe"),
        &fx("decompile/scale.dll"),
    ]);
    let out = p.run(&["run", "withlib", "use_lib", "2"]);
    // (scale(2, 1) = thrice(2) * 3, weigh("abcd") = 4 * 3, and 3.)
    assert_has(&out, "use_lib(2) = 33 (0x21)");
    assert_has(&out, "libraries loaded: libscale.so at 7f0000000000");
    assert_has(&out, "strlen@plt (1x)");
    let out = p.run(&["run", "withlib", "main", "1"]);
    assert_has(&out, "output:\n24\n");
    let out = p.run(&["run", "withlib.exe", "use_lib", "2"]);
    assert_has(&out, "use_lib(2) = 33 (0x21)");
    assert_has(&out, "libraries loaded: scale.dll at 7f0000000000");
    let out = p.run(&["run", "withlib.exe", "main", "1"]);
    assert_has(&out, "output:\n24\n");
}

#[test]
fn functions_run_system_calls() {
    // Linux system calls: write to the output, read what stdin gives,
    // exit_group ending the run with its code; printing through a va_list
    // (System V's, saved registers and all).
    let p = Project::new("run-sys");
    p.run(&[
        "add",
        "--no-code",
        "--no-deps",
        &fx("decompile/syscalls"),
        &fx("decompile/vaprint"),
    ]);
    let out = p.run(&["run", "syscalls", "_start"]);
    assert_has(&out, "_start(): exited with 7 after 10 steps");
    assert_has(&out, "system call write (1x)");
    assert_has(&out, "output:\nhello\n");
    let out = p.run(&[
        "run",
        "syscalls",
        "--spec",
        r#"{"stdin": "typed\n", "calls": [{"function": "echo", "args": []}]}"#,
    ]);
    assert_has(&out, "echo() = 6 (0x6)");
    assert_has(&out, "buf (6 bytes): 74797065640a");
    let out = p.run(&["run", "vaprint", "main"]);
    assert_has(&out, "main() = 10 (0xa) after");
    assert_has(&out, "output:\nx=42 2.50\n");
}

#[test]
fn parameters_named_without_debug_information() {
    // names.c (changes 932-934): `remember`'s first parameter, which its
    // own code only stores, named as both callers name what they pass
    // there (the FILE* from fopen); `main`'s `argc` passed on names
    // nothing (it is `main`'s, not `grid`'s or `apply`'s).
    let p = Project::new("names");
    p.run(&["add", "--no-deps", &fx("decompile/names")]);
    let c = p.run(&["export-c", "--all", "names"]);
    assert_has(&c, "int32_t remember(void* fp, int32_t a2)\n");
    assert!(!c.contains("argc)\n{"), "{c}");
    // By use (933): the loops' counters `i` and `j`, the bounds they are
    // compared with `n` and `m`, the function called through `fn`. By type
    // only with the switch (934): the string `s`, the double `x`.
    assert_has(&c, "int32_t grid(void* a1, int32_t n, int32_t m)\n");
    assert_has(&c, "} while ((i++, edx += n, m != i));");
    assert_has(&c, "j++;");
    assert_has(&c, "int32_t apply(int64_t (*fn)(), int32_t a2)\n");
    assert_has(&c, "int32_t count_char(char* a1, int32_t a2)\n");
    assert_has(&c, "double half(double a1)\n");
    let (ok, c, err) = p.try_run_env(&["export-c", "--all", "names"], &[("KIRE_NAMES_BY_TYPE_ON", "1")]);
    assert!(ok, "{err}");
    assert_has(&c, "int32_t count_char(char* s, int32_t a2)\n");
    assert_has(&c, "double half(double x)\n");
    // Without (the analysis's): not named.
    let off = [("KIRE_CALLER_NAMES_OFF", "1")];
    let p = Project::new("names-off");
    let (ok, _, err) = p.try_run_env(&["add", "--no-deps", &fx("decompile/names")], &off);
    assert!(ok, "{err}");
    let (ok, c, err) = p.try_run_env(&["export-c", "--all", "names"], &off);
    assert!(ok, "{err}");
    assert_has(&c, "int32_t remember(void* a1, int32_t a2)\n");
    let off = [("KIRE_NAMES_BY_USE_OFF", "1")];
    let (ok, c, err) = p.try_run_env(&["export-c", "--all", "names"], &off);
    assert!(ok, "{err}");
    assert_has(&c, "int32_t grid(void* a1, int32_t a2, int32_t a3)\n");
    assert_has(&c, "double half(double a1)\n");
}

#[test]
fn argument_source_through_variables_and_callers() {
    // `sink(eax)`: eax set from rdi, rdi from the parameter a1; with
    // depth 3, what level2 passes for it, level3 for that, main for that.
    use serde_json::json;
    let p = Project::new("argsrc-chain");
    p.run(&["add", "--no-deps", &fx("decompile/argchain")]);
    let r = mcp(
        &p,
        &[],
        &[
            tool(
                1,
                "argument_source",
                json!({ "function_id": "level1", "callee": "sink", "depth": 3 }),
            ),
            tool(
                2,
                "argument_source",
                json!({ "function_id": "level1", "callee": "sink" }),
            ),
        ],
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let t = text(1);
    assert_has(&t, "(read setting eax):");
    assert_has(&t, "a1 (read setting rdi): parameter 1 of the function");
    assert_has(&t, "    level2 (id ");
    assert_has(&t, "      a1: its parameter 1\n        level3 (id ");
    assert_has(&t, "            main (id ");
    // One level by default.
    let t = text(2);
    assert_has(&t, "    level2 (id ");
    assert!(!t.contains("level3"), "{t}");
}

#[test]
fn mcp_argument_source() {
    use serde_json::json;
    let p = Project::new("mcp-argsrc");
    p.run(&["add", "--no-deps", &fx("types/methods")]);
    let r = mcp(
        &p,
        &[],
        &[
            // `twice` passes its own `this` on: what its callers pass.
            tool(
                1,
                "argument_source",
                json!({ "function_id": "Counter::twice", "callee": "Counter::add" }),
            ),
            // `main` passes its parameter and a local.
            tool(
                2,
                "argument_source",
                json!({ "function_id": "main", "callee": "Counter::add", "arg": 2 }),
            ),
            tool(
                3,
                "argument_source",
                json!({ "function_id": "main", "callee": "no_such" }),
            ),
        ],
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let t = text(1);
    assert_has(&t, "Counter::add(this, 1);");
    assert_has(&t, "  this: parameter 1 of the function\n");
    assert_has(&t, "    main (id ");
    assert_has(&t, "argument 2 of Counter::add: 1\n  (a constant)");
    let t = text(2);
    assert_has(&t, "argument 2 of Counter::add: argc");
    assert_has(&t, "argc: parameter 1 of the function");
    assert!(!t.contains("argument 1 of"), "{t}");
    assert_eq!(r[&3]["result"]["isError"], true);
}

#[test]
fn mcp_data_tools() {
    use serde_json::json;
    let p = Project::new("mcp-data");
    p.run(&["add", "--no-deps", &fx("types/zoo.exe")]);
    let r = mcp(
        &p,
        &[],
        &[
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
            tool(
                2,
                "read_data",
                json!({ "binary_id": 1, "section": ".rdata", "rows": 20 }),
            ),
            tool(
                3,
                "what_is_at",
                json!({ "binary_id": 1, "address": "1400021da" }),
            ),
        ],
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    assert_has(&text(2), "zoo::Dog::vftable_for_Animal:");
    assert_has(&text(2), "-> zoo::Animal::legs");
    assert_has(&text(3), "string \"woof\"");
    assert_has(&text(3), "referred to by: 140001140 <zoo::Dog::sound>");
}

#[test]
fn mcp_naming_tools_and_setup() {
    use serde_json::json;
    let p = Project::new("mcpname");
    p.run(&["add", "--no-deps", &fx("caps/caps.exe")]);
    let bin: i64 = scalar(&p, "SELECT id FROM binaries").parse().unwrap();
    let save: i64 = scalar(&p, "SELECT f.id FROM functions f JOIN function_tags t ON t.function_id = f.id WHERE t.tag = 'file-write' AND t.direct = 1")
        .parse()
        .unwrap();
    let r = mcp(
        &p,
        &[],
        &[
            tool(1, "naming_queue", json!({ "binary_id": bin })),
            tool(
                2,
                "function_evidence",
                json!({ "function_id": save, "code_lines": 5 }),
            ),
            tool(
                3,
                "rename_functions",
                json!({ "functions": [{ "function_id": save, "name": "save_file", "comment": "Writes out.txt." }] }),
            ),
            tool(4, "capabilities", json!({ "binary_id": bin })),
        ],
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_has(
        &text(1),
        "functions without a name; those whose callees are all named first.",
    );
    assert_has(
        &text(2),
        "Does: file-read (calls: CreateFileW); file-write (calls: WriteFile)",
    );
    assert_has(
        &text(2),
        "Calls (2): KERNEL32.dll!CreateFileW, KERNEL32.dll!WriteFile",
    );
    assert_has(&text(2), "Decompiled:\n");
    assert_has(&text(3), &format!("{save}: save_file"));
    assert_has(&text(4), "\"tag\": \"registry-write\"");
    assert_eq!(scalar(&p, "SELECT text FROM comments"), "Writes out.txt.");

    // Setting it up in AI apps: each app's own file and format.
    let home = p.dir.join("home");
    std::fs::create_dir_all(home.join(".cursor")).unwrap();
    std::fs::write(
        home.join(".cursor/mcp.json"),
        r#"{"mcpServers": {"other": {"command": "x"}}}"#,
    )
    .unwrap();
    let out = kire_cmd()
        .env("HOME", &home)
        // (VS Code's and Claude Desktop's folder on Windows: in the test's
        // home too, not the real one.)
        .env("APPDATA", home.join("AppData/Roaming"))
        .env_remove("WSL_DISTRO_NAME")
        .arg("db")
        .arg(&p.db)
        .args([
            "mcp",
            "--install",
            "cursor",
            "--install",
            "codex",
            "--install",
            "opencode",
            "--install",
            "vscode",
            "--read-only",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_has(&stdout, "Cursor: added kire-project in");
    let cursor: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(home.join(".cursor/mcp.json")).unwrap())
            .unwrap();
    assert_eq!(cursor["mcpServers"]["other"]["command"], "x");
    assert_eq!(cursor["mcpServers"]["kire-project"]["args"][2], "mcp");
    assert_eq!(
        cursor["mcpServers"]["kire-project"]["args"][3],
        "--read-only"
    );
    assert!(home.join(".cursor/mcp.json.bak").is_file());
    let codex = std::fs::read_to_string(home.join(".codex/config.toml")).unwrap();
    assert_has(&codex, "[mcp_servers.kire-project]\ncommand = '");
    let oc = std::fs::read_to_string(home.join(".config/opencode/opencode.json")).unwrap();
    assert_has(&oc, "\"type\": \"local\"");
    // (VS Code's user settings folder: `%APPDATA%\Code\User` on Windows,
    // `~/Library/Application Support/Code/User` on macOS.)
    let vscode = if cfg!(windows) {
        home.join("AppData/Roaming/Code/User/mcp.json")
    } else if cfg!(target_os = "macos") {
        home.join("Library/Application Support/Code/User/mcp.json")
    } else {
        home.join(".config/Code/User/mcp.json")
    };
    assert!(vscode.is_file());
    // And out again.
    let out = kire_cmd()
        .env("HOME", &home)
        // (VS Code's and Claude Desktop's folder on Windows: in the test's
        // home too, not the real one.)
        .env("APPDATA", home.join("AppData/Roaming"))
        .env_remove("WSL_DISTRO_NAME")
        .arg("db")
        .arg(&p.db)
        .args(["mcp", "--uninstall", "codex"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        !std::fs::read_to_string(home.join(".codex/config.toml"))
            .unwrap()
            .contains("kire")
    );
}

#[test]
fn classes_checked_against_source() {
    // A C++ program without RTTI, with debug information: its classes'
    // vtables found by their symbols (`vtable for Counter`); the classes
    // the decompiler recovers on its own, and their bases, against them.
    let p = Project::new("classes");
    p.run(&["add", "--no-deps", &fx("decompile/inherit-g")]);
    let out = p.run(&[
        "sql",
        "select t.name from vtables v join types t on t.id = v.type_id order by t.name",
    ]);
    assert_has(&out, "Counter\nPrinter\nVisitor");
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/src/decompile");
    let out = p.run(&["check-decompiler", "-I", src.to_str().unwrap()]);
    assert_has(
        &out,
        "C++ classes: 3 of 3 with a vtable found (0 more made), bases 2 of 2 given, 2 right",
    );
    let json = p.run(&["check-decompiler", "-I", src.to_str().unwrap(), "--json"]);
    assert_has(&json, "\"base_right\": 2");
}

#[test]
fn decompiler_checked_against_source() {
    // Functions with debug information and their source found (near the
    // binary): the decompiled code is scored against the source.
    let p = Project::new("check");
    p.run(&[
        "add",
        "--no-deps",
        &fx("types/zoo"),
        &fx("decompile/loops-O2"),
        &fx("decompile/structs-O0g"),
    ]);
    let out = p.run(&["check-decompiler"]);
    assert_has(&out, "zoo (");
    // The structs recovered for parameters (without the debug
    // information) against the real ones: `struct list *` and `struct
    // node *`, members at their real offsets.
    assert_has(
        &out,
        "structs: 4 of 4 struct parameters given one (3 recovered structs for 2 real); members at a real member 100% (8/8, 0 past its end)",
    );
    assert_has(&out, "given another struct's layout 0 parameters");
    let json = p.run(&["check-decompiler", "structs-O0g", "--json"]);
    assert_has(&json, "\"real_found\": 6");
    assert_has(&out, "functions with source");
    // zoo's main calls zoo::describe twice: found both times.
    assert_has(&out, "calls 100% (2/2)");
    assert_has(&out, "order ");
    assert_has(&out, "control flow ");
    // loops-O2 has no debug information: not listed.
    assert!(!out.contains("loops-O2 ("), "{out}");
    // One binary; and the worst functions, with their scores.
    let out = p.run(&["check-decompiler", "zoo", "--worst", "1"]);
    assert_has(&out, "  worst (loops, branches: decompiled/source):\n");
    assert_eq!(out.matches(" (zoo.cpp)  calls ").count(), 1, "{out}");
    let out = p.run(&["check-decompiler", "loops-O2"]);
    assert_has(&out, "No functions with source");
}

#[test]
fn decompile_with_declared_types() {
    // Struct types from DWARF: members by name, through parameters and
    // the stack variables unoptimized code keeps pointers in (named and
    // typed as DWARF's locals).
    let out = decompiled("decompile/structs-O0g", "push");
    assert_has(
        &out,
        "struct node* push(struct list* l, int v, const char* name)",
    );
    assert_has(&out, "struct node* n;                 // [sp-0x10]");
    assert_has(&out, "n->next = l->head;");
    assert_has(&out, "strncpy(n->name, name, 15);");
    assert_has(&out, "l->weights[v & 3]");
    // Declarations for a binary without debug information: a declared
    // prototype, and the types reaching the functions it calls.
    let dir = std::env::temp_dir().join(format!("kire-decls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let h = dir.join("structs.h");
    std::fs::write(
        &h,
        "struct point { int x, y; };\n\
         struct node { int value; struct point pos; struct node *next; char name[16]; };\n\
         struct list { struct node *head; long count; double weights[4]; };\n\
         int report(struct list *l);\n",
    )
    .unwrap();
    let out = objdump(&[
        "--decompile",
        "--declarations",
        h.to_str().unwrap(),
        &fx("decompile/structs-O2"),
    ]);
    assert_has(&out, "int report(struct list* l)");
    // (Its parameter named as `report`, its only caller, calls what it
    // passes: change 932.)
    assert_has(&out, "int32_t sum_list(struct list* l)");
    assert_has(&out, "edx = node->pos.y + node->value;");
    assert_has(&out, "int32_t count_pos(struct node* a1)");

    // The same through a project: declarations, a prototype, a variable.
    let db = dir.join("p.db");
    let rso = |args: &[&str]| -> String {
        let mut all = vec!["db", db.to_str().unwrap()];
        all.extend_from_slice(args);
        objdump(&all)
    };
    rso(&["add", "--no-deps", &fx("decompile/structs-O2")]);
    let out = rso(&["declarations", h.to_str().unwrap()]);
    assert_has(&out, "4 declarations stored");
    let out = rso(&[
        "prototype",
        "structs-O2",
        "push",
        "struct node *add_node(struct list *to, int v, const char *name)",
    ]);
    assert_has(&out, "add_node at 0x");
    assert_has(
        &rso(&["prototype", "structs-O2", "add_node"]),
        "struct node *add_node(struct list *to",
    );
    rso(&[
        "variable",
        "structs-O2",
        "add_node",
        "rbx",
        "--name",
        "n",
        "--type",
        "struct node*",
    ]);
    assert_has(
        &rso(&["variable", "structs-O2", "add_node"]),
        "rbx: n (struct node*)",
    );
    assert_has(&rso(&["declarations"]), "int report(struct list *l);");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn analysis_again_after_changes() {
    // Changes held for a batch, then worked through for what they reach:
    // the same analysis as running all of it again.
    let dir = std::env::temp_dir().join(format!("kire-again-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("p.db");
    let h = dir.join("structs.h");
    std::fs::write(
        &h,
        "struct point { int x, y; };\n\
         struct node { int value; struct point pos; struct node *next; char name[16]; };\n\
         struct list { struct node *head; long count; double weights[4]; };\n\
         int report(struct list *l);\n",
    )
    .unwrap();
    let rso = |db: &std::path::Path, args: &[&str]| -> String {
        let mut all = vec!["db", db.to_str().unwrap()];
        all.extend_from_slice(args);
        objdump(&all)
    };
    rso(&db, &["add", "--no-deps", &fx("decompile/structs-O2")]);
    assert_has(&rso(&db, &["analyze", "--hold"]), "held");
    assert_has(
        &rso(&db, &["declarations", h.to_str().unwrap()]),
        "1 change waiting",
    );
    rso(
        &db,
        &[
            "prototype",
            "structs-O2",
            "push",
            "struct node *add_node(struct list *to, int v, const char *name)",
        ],
    );
    rso(
        &db,
        &[
            "variable",
            "structs-O2",
            "add_node",
            "rbx",
            "--type",
            "struct node*",
        ],
    );
    assert_has(
        &rso(&db, &["analyze", "--status"]),
        "Held: yes. Changes waiting: 3.",
    );
    let out = rso(&db, &["analyze", "--resume"]);
    assert_has(&out, "structs-O2: analysis updated (");
    assert_has(
        &rso(&db, &["analyze", "--status"]),
        "Held: no. Changes waiting: 0.",
    );
    // Not held: a change runs at once.
    assert_has(
        &rso(
            &db,
            &[
                "prototype",
                "structs-O2",
                "count_pos",
                "int count_pos(struct node *first)",
            ],
        ),
        "functions worked out again",
    );
    let full = dir.join("full.db");
    std::fs::copy(&db, &full).unwrap();
    rso(&full, &["analyze"]);
    let q = "SELECT address, analysis FROM functions ORDER BY address";
    assert_eq!(rso(&db, &["sql", q]), rso(&full, &["sql", q]));
    // Each run kept: added, the batch of changes, the change at once, then
    // `db analyze` in the copy.
    let runs = rso(
        &full,
        &[
            "sql",
            "SELECT kind, why, changed IS NOT NULL, analysis_version FROM analysis_runs ORDER BY id",
        ],
    );
    let version = analysis_version();
    assert_has(&runs, &format!("full\tadded\t0\t{version}\n"));
    assert_has(
        &runs,
        &format!("update\tchanges: 1 declarations, 1 prototype, 1 variable\t1\t{version}\n"),
    );
    assert_has(
        &runs,
        &format!("update\tchanges: 1 prototype\t1\t{version}\n"),
    );
    assert_has(&runs, &format!("full\tdb analyze\t0\t{version}\n"));
    assert_has(&rso(&full, &["info", "structs-O2"]), "full, ");
    assert_has(
        &rso(&full, &["info", "structs-O2"]),
        "(db analyze; kire ",
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn registers_split_into_variables() {
    // rax holds three unrelated values in push: the new node, an int, the
    // old head. Each is a variable with its own type and name.
    let dir = std::env::temp_dir().join(format!("kire-split-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let h = dir.join("structs.h");
    std::fs::write(
        &h,
        "struct point { int x, y; };\n\
         struct node { int value; struct point pos; struct node *next; char name[16]; };\n\
         struct list { struct node *head; long count; double weights[4]; };\n\
         struct node *push(struct list *to, int v, const char *name);\n",
    )
    .unwrap();
    let out = objdump(&[
        "--decompile=push",
        "--declarations",
        h.to_str().unwrap(),
        &fx("decompile/structs-O2"),
    ]);
    // Named after the member it is loaded from, and the struct it points to.
    assert_has(&out, "    struct node* head;\n    struct node* node;\n");
    // The copy rbx = rax merged: one variable.
    assert_has(&out, "    node = malloc(40);\n    node->value = ebp;");
    assert_has(&out, "eax_2 = ebp + ebp;");
    assert_has(&out, "head = to->head;");
    assert_has(&out, "node->next = head;");
    // A call's result used once is written where it is used.
    let out = objdump(&["--decompile=report", &fx("decompile/structs-O2")]);
    // (The struct the whole program says a1 points to.)
    assert_has(&out, "esi = count_pos(a1->f_0);");
    assert_has(&out, "(2, \"%d %d\\n\", sum_list(a1), esi);");

    // In a project, one of the values is named on its own.
    let db = dir.join("p.db");
    let rso = |args: &[&str]| -> String {
        let mut all = vec!["db", db.to_str().unwrap()];
        all.extend_from_slice(args);
        objdump(&all)
    };
    rso(&["add", "--no-deps", &fx("decompile/structs-O2")]);
    rso(&["declarations", h.to_str().unwrap()]);
    rso(&["variable", "structs-O2", "push", "rax_3", "--name", "old"]);
    assert_has(&rso(&["variable", "structs-O2", "push"]), "rax_3: old");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn callbacks_and_addresses_taken() {
    // A stripped program: functions passed to qsort, signal, atexit and
    // pthread_create get the prototypes of those callbacks.
    let exe = fx("decompile/callbacks");
    let out = objdump(&["--decompile", &exe]);
    assert_has(
        &out,
        "// note: passed as a callback: int (*)(const void*, const void*)",
    );
    assert_has(&out, "int sub_12f0(const void* a1, const void* a2)");
    assert_has(&out, "void* sub_1310(void* a1)");
    assert_has(&out, "void sub_1330(int a1)");
    // Library constants by name.
    assert_has(&out, "signal(SIGINT, sub_1330);");
    // Down to the parameters the code reads (atexit's takes none here).
    assert_has(&out, "void sub_1350()");
    assert_has(&out, "int main(int argc)");
    // A table of functions passed on: which they are, each a callback.
    assert_has(
        &out,
        "((int64_t*)0x3d70)[argc & 1]);  // one of sub_12f0, sub_1320",
    );
    assert_has(&out, "int sub_1320(const void* a1, const void* a2)");
    // A tail call to a function that returns a value returns it.
    assert_has(
        &out,
        "return strcmp(*(int64_t*)(a1 + 8), *(int64_t*)(a2 + 8));",
    );

    // Functions found only through pointers: virtual functions in the
    // vtables of a program without its PDB.
    let out = objdump(&["--functions", "--no-debug-files", &fx("dbg/win/shapes.exe")]);
    assert_has(&out, "00000001400010c0        8 .text   pointer");

    // In a project: where addresses are taken, both ways.
    let p = Project::new("refs");
    p.run(&["add", "--no-deps", &exe]);
    let out = p.run(&["calls", "callbacks", "main"]);
    assert_has(&out, "Takes the address of (");
    assert_has(&out, "sub_12f0 @ 12f0");
    let out = p.run(&["calls", "callbacks", "sub_1320"]);
    assert_has(&out, "Its address is taken by (1):");
    assert_has(&out, "stored in data");
    let out = p.run(&["calls", "callbacks", "main", "--depth", "1"]);
    assert_has(&out, "sub_1310 (callback for pthread_create)");
    assert_has(&out, "sub_12f0 (callback for qsort)");
    // (`bye`, given to the atexit linked in: no library call's.)
    assert_has(&out, "sub_1350 (address taken)");
    assert_has(&out, "sub_1330 (callback for signal)");
}

#[test]
fn library_types_and_code() {
    // A prototype that names a struct of the C library (laid out for the
    // binary): the stack variable passed to it is that struct.
    let dir = std::env::temp_dir().join(format!("kire-libtypes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let h = dir.join("c.h");
    std::fs::write(
        &h,
        "int connect(int fd, const struct sockaddr_in *addr, unsigned int len);\n",
    )
    .unwrap();
    let out = objdump(&[
        "--decompile",
        "--declarations",
        h.to_str().unwrap(),
        &fx("caps/caps"),
    ]);
    assert_has(&out, "    struct sockaddr_in addr;");
    assert_has(&out, "addr.sin_port = 0x5000;");

    // Library code in a stripped program, named by the signature sets that
    // come with Kire (MinGW's runtime here).
    let out = objdump(&["--functions", &fx("decompile/win32.exe")]);
    assert_has(&out, "  [library code]");

    // A struct from how a pointer is used, declared and given to the
    // parameter.
    let p = Project::new("struct-use");
    p.run(&["add", "--no-deps", &fx("decompile/structs-O2")]);
    let out = p.run(&["struct", "structs-O2", "count_pos", "a1", "--apply"]);
    assert_has(
        &out,
        "struct count_pos_a1 {\n    unsigned char _0[4];\n    int32_t f_4;",
    );
    assert_has(&out, "    struct count_pos_a1 *f_10;\n};");
    assert_has(&out, "count_pos: a1 is a struct count_pos_a1*");
    assert_has(&p.run(&["declarations"]), "struct count_pos_a1 {");
    assert_has(
        &p.run(&["variable", "structs-O2", "count_pos"]),
        "a1:  (struct count_pos_a1*)",
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn decompile_byte_results() {
    // Stripped: a function whose result is a byte of a register the rest
    // of which it leaves as it was, and that ends in a tail call to one
    // returning a byte, returns a byte (`uint8_t`), not the register.
    let out = decompiled("decompile/bytes-stripped", "sub_1140");
    assert_has(&out, "uint8_t sub_1140(");
    // A member of a recovered struct (signed by default) widened without
    // its sign: its unsigned 32 bits, as C would widen it with it (the
    // store widens them to the 64 bits; `(uint64_t)` before it until
    // change 517).
    let out = decompiled("decompile/bytes-stripped", "sub_11a0");
    assert_has(&out, "*a2 = (uint32_t)a1->f_8;");
}

#[test]
fn decompile_stack_clash_probes() {
    // gcc's stack clash protection for a variable-length array (a loop
    // taking the stack a page at a time, each page touched, then the
    // rest): the stack pointer down by the size at once, no loop of the
    // compiler's left, a note saying so; as C that compiles, `alloca`,
    // for both arrays of `two`.
    let out = decompiled("decompile/vla", "fill");
    assert_has(
        &out,
        "stack clash protection's probes of memory taken at run time left out",
    );
    assert!(!out.contains("while"), "{out}");
    assert!(!out.contains("goto"), "{out}");
    let out = decompiled("decompile/vla", "two");
    assert_eq!(out.matches("while").count(), 2, "{out}");
    let p = Project::new("vla");
    p.run(&["add", "--no-deps", &fx("decompile/vla")]);
    let dir = std::env::temp_dir().join(format!("rso-vla-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = dir.join("two.c");
    p.run(&["recompile", "vla", "two", "--source", c.to_str().unwrap()]);
    let src = std::fs::read_to_string(&c).unwrap();
    assert_eq!(
        src.matches("= (char*)__builtin_alloca(").count(),
        2,
        "{src}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn decompile_table_starting_with_zero() {
    // Stripped: a table of bytes starting 0, 1, 2 right after text with no
    // NUL is the table indexed (its address), not an empty string `"" + i`
    // (a one-byte array in C); a real string is still one.
    let out = decompiled("decompile/table0-stripped", "sub_11c0");
    assert_has(&out, "0x2020 + ");
    assert!(!out.contains("\"\""), "{out}");
    let out = objdump(&["--decompile", &fx("decompile/table0-stripped")]);
    assert_has(&out, "\"zq\"");
    // Returning what a call through a pointer returns (a tail call), or a
    // call's result after computing a double: the integer; and the tail
    // call passes the function's own parameters on. (An `int`: its
    // caller reads only the low 32 bits.)
    let out = decompiled("decompile/table0-stripped", "sub_1230");
    assert_has(&out, "int32_t sub_1230(");
    assert_has(&out, "rax)(a1, a2);");
    // An exported function that only jumps on through a pointer: void
    // (the pointer call's result only breaks a tie with what the code
    // writes).
    let out = decompiled("decompile/libtailptr.so", "close_it");
    assert_has(&out, "void close_it(");
    // 16-bit numbers starting 0, 2, 3 after text: the table too.
    let out = decompiled("decompile/table0-stripped", "sub_1280");
    assert_has(&out, "((int16_t*)0x2040)[a1 & 7]");
}

#[test]
fn decompile_pointer_not_short_string() {
    // Stripped: a struct whose first member points at its name, at an
    // address whose bytes read as text ("E "): the struct's address is
    // stored, not a string.
    let out = decompiled("decompile/ptrname-stripped", "sub_1180");
    assert_has(&out, "a1->f_0 = 0x3df0;");
}

#[test]
fn decompile_slot_inside_a_wider_one() {
    // Stripped: a struct on the stack zeroed 16 bytes at a time, a member
    // in the first 16 written, then all of it copied out: the member is
    // written to the bytes the copy reads, not to a variable of its own.
    let out = decompiled("decompile/overlap-stripped", "sub_1160");
    // (The slot as a union of its sixteen bytes and the member: typed.)
    assert_has(&out, "var_38.f8 = 1;");
    assert_has(&out, "*(__m128*)a1 = var_38.v;");
    assert_has(&out, "var_28.f0 = a2;");
    assert!(
        !out.contains("var_30") && !out.contains("(char*)&var"),
        "{out}"
    );
    // Not an `int` in the slot `push rax` makes to keep the stack aligned,
    // its address passed: nothing reads the pushed slot.
    // (Named after `setsockopt`'s parameter; an `int`, not a buffer of
    // four bytes: it is written whole.)
    let out = decompiled("decompile/pushint-stripped", "sub_1140");
    assert_has(&out, "int32_t value;");
    assert_has(&out, "value = 1;");
    assert_has(&out, "&value, 4);");
}

#[test]
fn code_signing() {
    // Authenticode: intact, the signer's RSA signature holding, who signed,
    // the local test TSA's timestamp; a byte changed shows as modified.
    let out = objdump(&["--code-signature", &fx("codesign/loops-signed.exe")]);
    assert_has(&out, "bytes:      unmodified (as signed)");
    assert_has(&out, "signature:  valid (the signer's key)");
    assert_has(
        &out,
        "signed by:  CN=rsobjdump test signer, O=rsobjdump tests, C=SE",
    );
    assert_has(&out, "timestamp:  2026-09-21 14:13:20 UTC");
    let out = objdump(&["--code-signature", &fx("codesign/loops-modified.exe")]);
    assert_has(&out, "bytes:      MODIFIED since signed");
    // A nested SHA-256 signature inside a SHA-1 one: both checked.
    let out = objdump(&["--code-signature", &fx("codesign/loops-dual.exe")]);
    assert_has(&out, "Authenticode (nested):");
    assert_has(&out, "digest:     SHA-1");
    assert_has(&out, "digest:     SHA-256");
    assert!(
        !out.contains("MODIFIED") && !out.contains("INVALID"),
        "{out}"
    );
    // Mach-O: the CMS signature over the code directory, the pages'
    // hashes; ad hoc (linker-signed) has the hashes only; a changed page
    // is named.
    let out = objdump(&["--code-signature", &fx("codesign/zoo-signed")]);
    assert_has(&out, "signature:  valid (the signer's key)");
    assert_has(&out, "flags:      hardened runtime");
    assert_has(&out, "all 13 pages match their SHA-256 hashes");
    let out = objdump(&["--code-signature", &fx("codesign/zoo-modified")]);
    assert_has(&out, "1 of 13 pages changed (page 4)");
    let out = objdump(&["--code-signature", &fx("objc/zoo")]);
    assert_has(&out, "flags:      ad hoc, linker-signed");
    assert_has(&out, "signature:  none (ad hoc)");
    // Linux kernel modules: signed straight over the bytes (no
    // attributes); without the certificate, the signer by issuer and
    // serial.
    let out = objdump(&["--code-signature", &fx("codesign/module-signed.ko")]);
    assert_has(&out, "bytes:      unmodified (as signed)");
    assert_has(&out, "signature:  valid (the signer's key)");
    let out = objdump(&["--code-signature", &fx("codesign/module-modified.ko")]);
    assert_has(&out, "bytes:      MODIFIED since signed");
    let out = objdump(&["--code-signature", &fx("codesign/module-nocert.ko")]);
    assert_has(
        &out,
        "issued by CN=rsobjdump test signer, O=rsobjdump tests, C=SE, serial",
    );
    let out = objdump(&["--code-signature", &fx("hello")]);
    assert_has(&out, "not signed");
    // The project: `db PROJECT signature` (and the API and MCP tool
    // behind it).
    let p = Project::new("codesign");
    p.run(&["add", "--no-deps", &fx("codesign/zoo-signed")]);
    assert_has(&p.run(&["signature", "zoo-signed"]), "identifier: zoo");
}

#[test]
fn project_keeps_its_binaries_and_code() {
    // `add` keeps the binary's bytes in the project, `cache --fill`
    // the disassembly and decompiled code: with the file gone the project
    // still decompiles and gives the file back byte for byte; a prototype
    // given makes the kept code out of date.
    let p = Project::new("embed");
    let bin = p.dir.join("structval");
    std::fs::copy(fx("decompile/structval"), &bin).unwrap();
    assert_has(
        &p.run(&["add", "--no-deps", bin.to_str().unwrap()]),
        "kept the bytes of 1 binary in the project",
    );
    assert_has(&p.run(&["cache", "--fill"]), "0 that couldn't be made");
    std::fs::remove_file(&bin).unwrap();
    assert_has(&p.run(&["data", "structval", ".text"]), "section .text");
    let out = p.dir.join("back");
    p.run(&["extract", "structval", out.to_str().unwrap()]);
    assert_eq!(
        std::fs::read(&out).unwrap(),
        std::fs::read(fx("decompile/structval")).unwrap()
    );
    let current = |out: &str| -> usize {
        out.split("kept code: ")
            .nth(1)
            .and_then(|r| r.split(' ').next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("{out}"))
    };
    let before = current(&p.run(&["cache"]));
    assert!(before > 0);
    // Another copy of the program (built elsewhere from the same source:
    // another file, another time) counts the code as current.
    let other = p
        .dir
        .join(format!("other-kire{}", std::env::consts::EXE_SUFFIX));
    std::fs::copy(env!("CARGO_BIN_EXE_kire"), &other).unwrap();
    let o = Command::new(&other)
        .arg("db")
        .arg(&p.db)
        .arg("cache")
        .output()
        .unwrap();
    assert_eq!(current(&String::from_utf8_lossy(&o.stdout)), before);
    // A prototype drops the function's kept code (and its callers'), not
    // all of it.
    p.run(&["prototype", "structval", "val_kind", "int val_kind(val v)"]);
    let after = current(&p.run(&["cache"]));
    assert!(after < before && after > 0, "{before} -> {after}");
    assert_eq!(
        scalar(
            &p,
            "SELECT COUNT(*) FROM code_cache c JOIN functions f ON f.id = c.function_id WHERE f.name = 'val_kind'"
        ),
        "0"
    );
}

#[test]
fn project_moved_with_its_binaries() {
    // A project copied to another place (another computer) with its
    // binaries in the same folders beside it: the binaries found there,
    // by the end of the path they were added from; gone, the error says
    // where it looked.
    let p = Project::new("moved");
    let bins = p.dir.join("bins");
    std::fs::create_dir_all(&bins).unwrap();
    std::fs::copy(fx("decompile/structval"), bins.join("structval")).unwrap();
    // (Its bytes not kept in the project: found beside it.)
    let out = p.run(&[
        "add",
        "--no-deps",
        "--no-embed",
        bins.join("structval").to_str().unwrap(),
    ]);
    assert!(!out.contains("kept the bytes"), "{out}");
    let to = p.dir.with_file_name(format!(
        "{}-elsewhere",
        p.dir.file_name().unwrap().to_string_lossy()
    ));
    let _ = std::fs::remove_dir_all(&to);
    std::fs::rename(&p.dir, &to).unwrap();
    let moved = Project {
        dir: to.clone(),
        db: to.join("project.db"),
    };
    assert_has(&moved.run(&["data", "structval", ".text"]), "section .text");
    std::fs::remove_dir_all(to.join("bins")).unwrap();
    let (ok, _, err) = moved.try_run(&["data", "structval", ".text"]);
    assert!(
        !ok && err.contains("is not on this computer any more (nor under"),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&to);
}

#[test]
fn decompile_quotient_narrowed_then_divided() {
    // Stripped: a 64-bit quotient narrowed to `int` and divided by 5:
    // not one division of the 32-bit value by 5000 (its upper bytes
    // count), nor the floor division part of the sequence taken for C's.
    let out = decompiled("decompile/quot-stripped", "sub_1160");
    assert_has(&out, "/ 125) / 5;");
    assert!(!out.contains(">> 31)") && !out.contains("/ 0x271"), "{out}");
}

#[test]
fn decompile_structs_by_value() {
    // A 16-byte struct passed and returned in two registers (x86-64 SysV,
    // AArch64): the parameters' members read (`v.kind`, not `(uint8_t)
    // rdi`), the result's set member by member, the calls' results
    // variables of the struct's type passed on whole.
    for file in ["decompile/structval", "decompile/structval-arm64"] {
        let out = decompiled(file, "val_pair");
        assert_has(&out, "result.kind = a.kind;");
        assert_has(&out, "result.ptr = b.ptr;");
        assert_has(&out, "return result;");
        assert!(
            out.contains("result.size = a.size + b.size;")
                || out.contains("result.size = b.size + a.size;"),
            "{out}"
        );
        let out = decompiled(file, "val_num");
        assert_has(&out, "result.size = n;");
        assert_has(&out, "result.kind = 4;");
        let out = decompiled(file, "val_free");
        assert_has(&out, "if (v.kind == 5) {");
        assert_has(&out, "free(v.ptr);");
        let out = decompiled(file, "main");
        assert_has(&out, "val ret1;");
        assert_has(&out, "ret3 = val_pair(ret1, ret2);");
        assert_has(&out, "val_free(ret2)");
    }
}

#[test]
fn decompile_narrow_indexes_and_rows() {
    // Change 972. A byte's arithmetic as an index is cast as a whole; a
    // value the next block's statement reads three times stays in its
    // variable (zlib's `crc32_z` doubled in size with each step).
    let f = "decompile/narrowidx";
    let out = decompiled(f, "steps");
    assert_has(&out, "crc_2 = crc_2 >> 8 ^ table[(uint8_t)(crc_2 ^ p[3])];");
    let out = decompiled(f, "tail");
    assert_has(&out, "table[(uint8_t)(*p_2 ^ crc_2)]");
    // The rows of an array of arrays, the first too.
    let out = decompiled(f, "rows");
    assert_has(&out, "char buf[5][256];");
    assert_has(&out, "snprintf(buf[4], 256, \"%s.a\", name);");
    assert_has(&out, "snprintf(buf[0], 256, \"%s.c\", name);");
    let out = decompiled(f, "second");
    assert_has(&out, "return *(int32_t*)&iv[0][4];");
    // A parameter clang left out of a static function: neither there nor in
    // its calls.
    let out = decompiled(f, "kept");
    assert_has(&out, "int kept(const char* name, int n)");
    let out = decompiled(f, "calls");
    assert_has(&out, "kept(\"x\", n)");
    // The saved rbx just above `t`, and `push rax` making room for it.
    let out = decompiled(f, "pair");
    assert_has(&out, "uint32_t t[2];");
    assert!(!out.contains("= rbx") && !out.contains("= rax"), "{out}");
    // Sums and products of 32-bit numbers in 64 bits.
    let out = decompiled(f, "wide");
    assert_has(&out, "(uint64_t)(edx < b) << 32");
}

#[test]
fn compilable_string_table_indexed() {
    // Stripped: a table of 3-byte strings indexed (`"* " + i * 3`): the
    // literal reads well, but C that compiles takes the binary's bytes,
    // which go on past the first string's end.
    let out = decompiled("decompile/strtab-stripped", "sub_1150");
    assert_has(&out, "fwrite(\"* \" + ");
    let p = Project::new("strtab");
    p.run(&["add", "--no-deps", &fx("decompile/strtab-stripped")]);
    let dir = std::env::temp_dir().join(format!("rso-strtab-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = dir.join("mark.c");
    p.run(&[
        "recompile",
        "strtab-stripped",
        "sub_1150",
        "--source",
        c.to_str().unwrap(),
    ]);
    let src = std::fs::read_to_string(&c).unwrap();
    assert_has(&src, "fwrite((char*)&__image + 0x2008 + ");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn decompile_stack_slots_walked_by_a_pointer() {
    // Stripped: three pointers on the stack walked by a pointer up to the
    // end of the list: one array, its end from it (not the next slot's
    // address, which C may put elsewhere).
    let out = decompiled("decompile/walk-stripped", "sub_1170");
    assert_has(&out, "uint8_t var_28[24];");
    assert_has(&out, "!= var_28 + 24);");
}

#[test]
fn decompile_stack_array_walked_in_a_counted_loop() {
    // Without debug information, change 973: 16 numbers on the stack
    // walked by a pointer as another walks a global: one array, not four
    // vectors, past the first of which C takes the loop never to go
    // (SQLite's `sqlite3_randomness`).
    let out = decompiled("decompile/walkcount", "block");
    assert_has(&out, "int32_t var_48[16];");
    assert_has(&out, "rdx_2 = var_48;");
    assert_has(&out, "var_48[15] = esi;");
}

#[test]
fn decompile_functions_that_ran_differently_976() {
    // runcause.c (gcc), change 976. x87's remainder loop is `fmod`, and
    // the call gcc adds for `errno` goes.
    let gcc = |f: &str| decompiled("decompile/runcause", f);
    let out = gcc("modulo");
    assert_has(&out, "= fmod(m, n);");
    assert_eq!(out.matches("fmod(").count(), 1, "{out}");
    assert!(!out.contains("fprem"), "{out}");
    // The jump table's address in a register across the loop, `pop`ped on
    // the way out laid out before the switch: the switch.
    let out = gcc("ascii");
    assert_has(&out, "case 0:\n");
    assert_has(&out, "case 1: case 3:\n");
    assert_has(&out, "put(\"two\");");
    // A loop from a table's second string: the element, not a string.
    let out = gcc("list");
    assert_has(&out, "= names[1];");
    assert!(!out.contains("\"HUP\""), "{out}");
    // A compare before a string's stores, branched on after them.
    let out = gcc("text");
    assert_has(&out, "flags = a1[11] == 0;");
    assert_has(&out, "memcpy(dst, \"CREATE TABLE x\\0\", 16);");
    // One half of a register put into another, all of which is stored.
    let out = gcc("flush");
    assert_has(&out, "_mm_move_ss(_mm_add_epi32(");

    // runcause2.c (clang). A `switch` whose default can't be: read past the
    // 27 entries that lead out of the function.
    let clang = |f: &str| decompiled("decompile/runcause2", f);
    let out = clang("list_of");
    assert_has(&out, "case 10:\n");
    assert_has(&out, "case 38:\n        puts(\"closure\");");
    // An array read from 15 elements below its start.
    let out = clang("expand");
    assert_has(&out, "W[i - 15]");
    assert_has(&out, "W[i - 7]");
    assert!(!out.contains("var_144"), "{out}");
    // The frame base the CFA less a constant: the struct it has there.
    let out = clang("show");
    assert_has(&out, "struct info ds;");
    assert_has(&out, "ds.perm[6], ds.dtime, ds.pid);");
    // An inlined function's struct.
    let out = clang("archive");
    assert_has(&out, "struct header h;");
    assert_has(&out, "memset(&h, 0, 512);");
    assert_has(&out, "strcpy(h.name, name);");
    assert_has(&out, "sprintf(h.size, \"%o\", mode + 1);");
    assert_has(&out, "qsort(v, (int64_t)n, 8, strcmp);");

    // 32-bit ARM: an address by two instructions on one condition; two
    // arrays' elements from one address above them.
    let out = decompiled("decompile/runcause-arm", "checkpoint");
    assert_has(&out, "a2 > 0 ? hook : 0;");
    let out = decompiled("decompile/runcause-arm", "pairs");
    assert!(!out.contains(" - 40)"), "{out}");
    assert_has(&out, "return take(");
    // AArch64: a string's page, code nothing runs jumping back.
    let out = decompiled("decompile/runcause-a64", "closef");
    assert_eq!(out.matches("\"FILE*\"").count(), 4, "{out}");
    assert!(!out.contains("2056"), "{out}");
}

#[test]
fn decompile_what_the_batch_at_976_found() {
    // batch977.c (change 977): a `u16` parameter's other values are
    // unsigned too (a size `memset` got as a negative number), and two
    // scopes' `addr`, a type's name too, are two names.
    let p = Project::new("batch977");
    p.run(&["add", "--no-deps", &fx("decompile/batch977")]);
    let c = p.run(&["export-c", "batch977"]);
    assert_has(&c, "uint16_t size_2;");
    assert_has(&c, "addr addr_3;");
    assert_has(&c, "uint8_t addr_2[16];");
    // An array whose length the debug information doesn't give isn't
    // declared without one.
    let p = Project::new("batch977-clang");
    p.run(&["add", "--no-deps", &fx("decompile/batch977-clang")]);
    let c = p.run(&["export-c", "batch977-clang"]);
    assert_has(&c, "int sizes(int m)");
    assert!(!c.contains("buf[]"), "{c}");
}

#[test]
fn types_declared_inside_functions() {
    // functypes.c (change 976): `struct Sublist` of the function's own is
    // given to C and its fields are named; `struct Pair`, which two
    // functions declare differently, is each one's own (change 1044;
    // before, neither).
    let p = Project::new("functypes");
    p.run(&["add", "--no-deps", &fx("decompile/functypes")]);
    let c = p.run(&["export-c", "functypes"]);
    assert_has(&c, "struct Sublist aSub[13];");
    assert_has(&c, "int* aList;");
    let body = c.split("/* kire: merge */").nth(1).unwrap_or("");
    let body = &body[..body.find("\n}").unwrap_or(body.len())];
    assert!(body.contains("->nList") && body.contains("->aList"), "{body}");
    assert_has(&c, "struct first__Pair p[4];");
    assert_has(&c, "struct second__Pair p[4];");
    assert_has(&c, "struct second__Pair {\n    double x;\n}");
    assert_has(&c, "typedef vec_t_element vec_t[2];");
    assert_has(&c, "struct vec_t_element {");
}

#[test]
fn recompiled_library_function_by_address() {
    // C that compiles: a library's function not called here, `strcmp`
    // given to `qsort`, is a function, not a number whose bytes are read.
    // Change 976.
    let p = Project::new("libfn");
    p.run(&["add", "--no-deps", &fx("decompile/runcause2")]);
    let dir = std::env::temp_dir().join(format!("rso-libfn-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = dir.join("archive.c");
    p.run(&["recompile", "runcause2", "archive", "--source", c.to_str().unwrap()]);
    let src = std::fs::read_to_string(&c).unwrap();
    assert!(!src.contains("int64_t strcmp;"), "{src}");
    assert_has(&src, "strcmp(");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn frame_pointer_register_like_any_other() {
    // rbp holding a stack address on some paths only, not a frame pointer
    // (BusyBox: "the stack pointer differs between paths", its stack
    // misnamed). A list copied through a pointer to a pointer
    // (`lpp = &start`, then `lpp = &(*lpp)->next`): the pointer followed,
    // `start` returned.
    let out = decompiled("decompile/fpreg-Os", "copy_list");
    assert!(!out.contains("stack pointer differs"), "{out}");
    // (An `int64_t*` by its use since change 534.)
    assert_has(&out, "rbp = *rbp;");
    assert_has(&out, "*rbp = 0;\n    return var_28;");
    // A pointer to one of two buffers, set on two paths that meet: each
    // its own, not the first's on both.
    let out = decompiled("decompile/fpreg-O2", "pick");
    assert!(!out.contains("stack pointer differs"), "{out}");
    // (Each a buffer of the size passed with it since change 826: the
    // second pointer 8 bytes into it, not a variable of its own.)
    assert_has(&out, "rbp = var_78;\n        fill(var_78, 32);");
    assert_has(&out, "rbp = &var_58[8];\n        fill(var_58, 48);");
    assert_has(&out, "rbx = use(rbp);");
    // Off: as before.
    let out = objdump_env(&["--decompile=pick", &fx("decompile/fpreg-O2")], &[("KIRE_FP_MERGE_OFF", "1")]);
    assert_has(&out, "stack pointer differs");
    assert_has(&out, "rbx = use(var_78);");
}

#[test]
fn msvc_deferred_cleanup() {
    // 32-bit Windows (decompile/callpops32.exe, from callpops32.s): the
    // stack the same where paths meet. The caller's `add esp` an
    // instruction later; a call through a pointer with nothing pushed for
    // it takes nothing the call before left; `push esi` past an early
    // return (after a call there) a save, not an argument; a call through a
    // pointer whose argument the caller pops with the next call's, one
    // `add esp` for both; two paths that push the arguments and meet at
    // one call (MSVC's shared `call eax`), what they pushed carried into
    // it; a call to a C library wrapper of `Sleep` (a hot-patch prologue,
    // then `jmp [__imp_Sleep]`) popping Sleep's 4; a struct passed by value
    // (`sub esp, 8`); two calls through pointers, one `add esp` for both.
    let file = fx("decompile/callpops32.exe");
    let out = objdump(&["--decompile", &file]);
    assert!(!out.contains("stack pointer differs"), "{out}");
    assert_has(&out, "// sub_401091 at 0x401091: saves ebp,");
    // (The later `add esp` is a cleanup of all on the stack too: both
    // off for it.)
    for (switches, f) in [
        (&["KIRE_LATER_ADD_ESP_OFF", "KIRE_DEFERRED_CLEANUP_OFF"][..], "sub_40106c"),
        // (And the next call through a pointer passed over, for this.)
        (&["KIRE_PTR_CALL_LEFT_OFF", "KIRE_DEFERRED_CLEANUP_PTRS_OFF"][..], "sub_40106c"),
        (&["KIRE_LATE_SAVES_OFF"][..], "sub_401091"),
        (&["KIRE_DEFERRED_CLEANUP_OFF"][..], "sub_4010b8"),
        (&["KIRE_CARRIED_PUSHES_OFF"][..], "sub_4010d6"),
        (&["KIRE_HOTPATCH_THUNKS_OFF"][..], "sub_4010f7"),
        (&["KIRE_SUB_ESP_ARGS_OFF"][..], "sub_401115"),
        (&["KIRE_DEFERRED_CLEANUP_PTRS_OFF"][..], "sub_401142"),
    ] {
        let env: Vec<(&str, &str)> = switches.iter().map(|s| (*s, "1")).collect();
        let out = objdump_env(&[&format!("--decompile={f}"), &file], &env);
        assert_has(&out, "stack pointer differs");
    }
}

#[test]
fn pe_coff_symbols_kept() {
    // A MinGW program's COFF symbol table: its data's names too, which
    // the functions' don't give (what C that compiles links against).
    let p = Project::new("pecoff");
    p.run(&["add", "--no-deps", &fx("built/built.exe")]);
    let out = p.run(&[
        "sql",
        "select name, printf('%x', address), kind from symbols where name in ('_CRT_MT', '_fmode') order by name",
    ]);
    assert_has(&out, "_CRT_MT\t140008020\tobject");
    assert_has(&out, "_fmode\t14000c0f0\tobject");
}

#[test]
fn decompile_arm64_callee_saved_floats() {
    // AArch64: a double kept in d8 across a call to a function that saves
    // and restores d8 itself: still there after the call (d8-d15 are the
    // callee's to keep).
    let out = decompiled("decompile/keep-arm64", "keep");
    assert_has(&out, "d8 = h(a1);");
    assert_has(&out, "return g(a1) + d8;");
}

#[test]
fn known_constants_name_what_functions_do() {
    // In a stripped binary: the function reading a CRC-32 table, the one
    // indexing the base64 alphabet, the one storing SHA-256's initial
    // values; their behaviour tags, and the function's page in the API.
    let p = Project::new("rconsts");
    p.run(&["add", "--no-deps", &fx("decompile/consts-stripped")]);
    let out = p.run(&[
        "sql",
        "select printf('%x', f.address), c.algo, c.what from function_consts c \
         join functions f on f.id = c.function_id order by f.address",
    ]);
    assert_has(&out, "1210\tcrc32\tCRC-32 table");
    assert_has(&out, "1260\tbase64\tbase64 alphabet");
    assert_has(&out, "1310\tsha256\tSHA-256 initial values");
    assert!(!out.contains("1360"), "{out}");
    let out = p.run(&[
        "sql",
        "select printf('%x', f.address), t.tag, t.apis from function_tags t \
         join functions f on f.id = t.function_id where t.direct = 1 order by f.address",
    ]);
    assert_has(&out, "1210\tchecksum\tCRC-32 table");
    assert_has(&out, "1260\tencoding\tbase64 alphabet");
    assert_has(&out, "1310\tcrypto\tSHA-256 initial values");
    // Named after them (change 703), as names are guessed.
    let out = p.run(&["functions", "consts-stripped"]);
    assert_has(&out, "guess_crc32");
    assert_has(&out, "guess_base64");
    assert_has(&out, "guess_sha256_init");
}

#[test]
fn known_constants_added_in_701() {
    // MurmurHash3's numbers, Keccak's round constants read from a table,
    // SM3's initial values stored: their functions and checksum and crypto
    // tags, in a stripped binary.
    let p = Project::new("rconsts701");
    p.run(&["add", "--no-deps", &fx("decompile/consts2-stripped")]);
    let out = p.run(&[
        "sql",
        "select printf('%x', f.address), c.algo, c.what from function_consts c \
         join functions f on f.id = c.function_id order by f.address",
    ]);
    assert_has(&out, "11f0\tmurmurhash\tMurmurHash3 32-bit");
    assert_has(&out, "1250\tkeccak\tKeccak round constants");
    assert_has(&out, "12a0\tsm3\tSM3 initial values");
    let out = p.run(&[
        "sql",
        "select printf('%x', f.address), t.tag from function_tags t \
         join functions f on f.id = t.function_id where t.direct = 1 order by f.address",
    ]);
    assert_has(&out, "11f0\tchecksum");
    assert_has(&out, "1250\tcrypto");
    assert_has(&out, "12a0\tcrypto");
}

#[test]
fn an_arrays_end_is_no_use_of_the_table_after_it() {
    // `walk` loops over an array up to where AES's inverse S-box starts
    // (`lea rax, [rip+inv_sbox]; cmp r15, rax`): not taken for AES, as
    // BusyBox's `enslave` was; `inv_sub`, which reads the S-box, is.
    let p = Project::new("rconstsend");
    p.run(&["add", "--no-deps", &fx("decompile/consts-end-stripped")]);
    let q = "select printf('%x', f.address), c.algo from function_consts c \
             join functions f on f.id = c.function_id order by f.address";
    let out = p.run(&["sql", q]);
    assert_eq!(out.lines().skip(1).collect::<Vec<_>>(), ["1045\taes"], "{out}");
    // (The switch for the old way: both.)
    let old = Project::new("rconstsend0");
    let (ok, _, err) = old.try_run_env(
        &["add", "--no-deps", &fx("decompile/consts-end-stripped")],
        &[("KIRE_CONSTS_END_POINTERS", "1")],
    );
    assert!(ok, "{err}");
    let out = old.run(&["sql", q]);
    assert_eq!(out.lines().skip(1).collect::<Vec<_>>(), ["1016\taes", "1045\taes"], "{out}");
}

#[test]
fn known_constants_through_the_addresses_arm_code_makes() {
    // The same source for 32-bit ARM, Thumb and ARM, position-independent
    // and stripped: each table reached from the pc through gcc's section
    // anchor (one address for the CRC table and the base64 alphabet after
    // it, the alphabet read at +1024: the base64 function is not taken for
    // a CRC one), SHA-256's initial values made by movw and movt.
    for (e, crc, b64, sha) in [("thumb", "668", "698", "714"), ("arm", "6c0", "708", "7a8")] {
        let p = Project::new(&format!("rconstsarm{e}"));
        p.run(&["add", "--no-deps", &fx(&format!("arm/consts-{e}-stripped"))]);
        let out = p.run(&[
            "sql",
            "select printf('%x', f.address), c.algo from function_consts c \
             join functions f on f.id = c.function_id order by f.address",
        ]);
        assert_eq!(
            out.lines().skip(1).collect::<Vec<_>>(),
            [format!("{crc}\tcrc32"), format!("{b64}\tbase64"), format!("{sha}\tsha256")],
            "{e}: {out}"
        );
        // The strings the code uses, through the same addresses.
        let out = p.run(&["sql", "select count(*) from strings where xrefs <> '' and xrefs not like '%(data)%'"]);
        assert!(out.lines().nth(1).is_some_and(|n| n != "0"), "{e}: {out}");
        // Found again with a file of one's own (change 701: which code is
        // Thumb was not known then, and ARM's findings were lost).
        let mine = p.dir.join("mine.txt");
        std::fs::write(&mine, "algo x id=x kind=checksum names=x\nnumbers X | algo=x min=2\n    12345678 9abcdef0\n").unwrap();
        let out = p.run(&["consts", "add", &mine.to_string_lossy()]);
        assert_has(&out, "3 functions use known constants");
    }
}

#[test]
fn known_constants_of_ones_own() {
    // A file of constants kept in the project: an algorithm of its own (a
    // table, the CRC-32 table's start under another name) and numbers of
    // a built-in one; its functions found in the binary there, and in one
    // added after. A file with errors is not added; removing the file
    // takes its findings away.
    let p = Project::new("rconstsown");
    p.run(&["add", "--no-deps", &fx("decompile/consts-stripped")]);
    let mine = p.dir.join("mine.txt");
    std::fs::write(
        &mine,
        "algo myhash id=myhash kind=checksum names=checksum\n\
         table My CRC | algo=myhash width=4 length=1024\n    00000000 77073096 ee0e612c 990951ba\n\
         numbers My SHA | algo=sha256 min=2\n    6a09e667 bb67ae85\n",
    )
    .unwrap();
    let out = p.run(&["consts", "add", &mine.to_string_lossy()]);
    assert_has(&out, "constants 1: 1 algorithms, 1 tables, 1 sets of numbers");
    assert_has(&out, "consts-stripped: 3 functions use known constants");
    let q = "select printf('%x', f.address), c.algo, c.what from function_consts c \
             join functions f on f.id = c.function_id order by 1, 2, 3";
    let out = p.run(&["sql", q]);
    assert_has(&out, "1210\tmyhash\tMy CRC");
    assert_has(&out, "1310\tsha256\tMy SHA");
    let out = p.run(&[
        "sql",
        "select t.apis from function_tags t join functions f on f.id = t.function_id \
         where t.direct = 1 and t.tag = 'checksum'",
    ]);
    assert_has(&out, "CRC-32 table,My CRC");
    assert_has(&p.run(&["consts", "list"]), "1 algorithms, 1 tables, 1 sets of numbers");
    // A file with errors: each with its line, nothing added.
    let bad = p.dir.join("bad.txt");
    std::fs::write(&bad, "table T | algo=nope width=4 length=8\n    1 2\nfrob\n").unwrap();
    let (ok, _, err) = p.try_run(&["consts", "add", &bad.to_string_lossy()]);
    assert!(!ok);
    assert_has(&err, "bad.txt:1: no algorithm `nope`");
    assert_has(&err, "bad.txt:3: `algo`, `table` or `numbers` expected, not `frob`");
    // A binary added after: looked at with the file too.
    p.run(&["add", "--no-deps", &fx("mips/consts-le-stripped")]);
    let out = p.run(&["sql", q]);
    assert_has(&out, "400840\tmyhash\tMy CRC");
    // Removed: its findings go.
    p.run(&["consts", "remove", "1"]);
    let out = p.run(&["sql", q]);
    assert!(!out.contains("My CRC") && !out.contains("My SHA"), "{out}");
    assert_has(&out, "1210\tcrc32\tCRC-32 table");
}

#[test]
fn known_constants_in_both_byte_orders_on_mips() {
    // The same source for MIPS, big- and little-endian, stripped: the
    // CRC-32 table found in the binary's own byte order and tied to the
    // function through its `lui`/`addiu`, SHA-256's initial values made
    // from halves (`lui`, `ori`).
    for e in ["be", "le"] {
        let p = Project::new(&format!("rconstsmips{e}"));
        p.run(&["add", "--no-deps", &fx(&format!("mips/consts-{e}-stripped"))]);
        let out = p.run(&[
            "sql",
            "select printf('%x', f.address), c.algo from function_consts c \
             join functions f on f.id = c.function_id order by f.address",
        ]);
        assert_has(&out, "400840\tcrc32");
        assert_has(&out, "40088c\tbase64");
        assert_has(&out, "40091c\tsha256");
    }
}

#[test]
fn own_allocators_found_by_what_they_do() {
    // `get_mem` returns what `malloc` gave for its parameter (giving up
    // when that fails), `get_zeroed` what `get_mem` gave, through
    // `memset`: both allocators, and the struct `get_zeroed(64)` makes is
    // 64 bytes.
    let p = Project::new("rallocs");
    p.run(&["add", "--no-deps", &fx("decompile/allocs")]);
    let out = p.run(&[
        "sql",
        "select name, json_extract(analysis, '$.alloc') from functions \
         where json_extract(analysis, '$.alloc') is not null order by name",
    ]);
    assert_has(&out, "get_mem\t[0,null]");
    assert_has(&out, "get_zeroed\t[0,null]");
    let out = p.run(&["structs", "allocs"]);
    assert_has(
        &out,
        "unsigned char _10[48];\n};\n// pointed to by: conn_new (result)",
    );
    // Two callbacks stored with one 16-byte store (their addresses put
    // together in a vector register), the struct's address passed to
    // `walk`, which calls through them: one struct.
    assert_has(
        &out,
        "// pointed to by: count_a (a1), count_b (a1), walk (a1)",
    );
}

#[test]
fn facts_of_what_functions_compute() {
    // `db facts` (change 696): each function's stores, tests and calls with
    // their addresses; --generic names every register and parameter `x`.
    let p = Project::new("rfacts");
    p.run(&["add", "--no-deps", &fx("decompile/mtables-stripped")]);
    let f = p.run(&["facts", "mtables-stripped"]);
    assert_has(&f, "1060\t1075\tst4 g:8 (trunc 4 a0:8)");
    assert_has(&f, "1060\t10d5\tcall __printf_chk");
    let g = p.run(&["facts", "mtables-stripped", "--generic"]);
    assert_has(&g, "1060\t1075\tst4 g:8 (trunc 4 x:8)");
}

#[test]
fn landing_pad_inside_its_own_region_printed() {
    // gcc's yaml-cpp `YAML::Node::Node<char const*>` (0x138a0, stripped):
    // a cleanup's code lies within the call-site range it handles; printing
    // it came back to the same region until the stack ran out (the whole
    // add aborted). Change 693: the region counts as opened before its
    // cleanup is printed.
    let p = Project::new("rlpad");
    p.run(&["add", "--no-deps", &fx("eh/yaml-cpp-gcc-stripped")]);
    let c = p.run(&["export-c", "yaml-cpp-gcc-stripped"]);
    let at = c
        .match_indices("void sub_138a0(")
        .map(|(i, _)| i)
        .find(|&i| !c[i..].lines().next().unwrap_or("").ends_with(';'))
        .expect("sub_138a0");
    let body = &c[at..at + c[at..].find("\n}\n").unwrap()];
    assert!(body.contains("// an exception going through here runs:"), "{body}");
}

#[test]
fn a_value_only_stored_is_no_result() {
    // `mix` (called only through a pointer) computes a word in eax and
    // stores it last: void (change 708). `mark_label` copies one field to
    // another of the same struct and returns it: an int, as before.
    let p = Project::new("rstoreleft");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/storeleft-stripped")]);
    let out = p.run(&["export-c", "storeleft-stripped"]);
    assert_has(&out, "void sub_11d0(");
    assert_has(&out, "int32_t sub_11f0(");
    let old = Project::new("rstoreleft0");
    let env = [("KIRE_RET_STORED_LEFTOVER_OFF", "1")];
    let (ok, _, err) = old.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("decompile/storeleft-stripped")], &env);
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "storeleft-stripped"], &env);
    assert!(ok, "{err}");
    assert!(out.contains("int32_t sub_11d0("), "{out}");
}

#[test]
fn a_result_dropped_ten_to_one_is_none() {
    // `err_new` jumps on to an int function; eleven direct calls drop its
    // result, and only `core_new_error`, in a table handed out (its calls
    // not seen), passes it on. Void, and `core_new_error` with it (change
    // 707); `count_up`, read by its callers, keeps its result.
    let p = Project::new("rpassdrop");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/passdrop-stripped")]);
    let out = p.run(&["export-c", "passdrop-stripped"]);
    assert_has(&out, "void sub_1210(");
    assert_has(&out, "void sub_1220(");
    assert_has(&out, "int32_t sub_1230(");
    let old = Project::new("rpassdrop0");
    let env = [("KIRE_PASS_ON_DROPS_OFF", "1")];
    let (ok, _, err) = old.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("decompile/passdrop-stripped")], &env);
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "passdrop-stripped"], &env);
    assert!(ok, "{err}");
    assert!(out.contains("int32_t sub_1210("), "{out}");
}

#[test]
fn a_pointer_left_read_through_is_no_result() {
    // `fill` (called only through a pointer) reads the list's length
    // through `obj->list` again after each call, leaving the pointer in
    // rax at the return: void (change 706). `refs_up` reads through the
    // pointer on the way to its return and gives it; `make` gives what it
    // loads: values, as before.
    let p = Project::new("rbaseleft");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/baseleft-stripped")]);
    let out = p.run(&["export-c", "baseleft-stripped"]);
    assert_has(&out, "void sub_1027(");
    assert_has(&out, "int64_t sub_1023(");
    assert_has(&out, "sub_1061_ret* sub_1061(");
    let old = Project::new("rbaseleft0");
    let env = [("KIRE_RET_BASE_LEFTOVER_OFF", "1")];
    let (ok, _, err) = old.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("decompile/baseleft-stripped")], &env);
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "baseleft-stripped"], &env);
    assert!(ok, "{err}");
    assert!(!out.contains("void sub_1027("), "{out}");
}

#[test]
fn a_jump_to_a_void_function_ends_a_void_one() {
    // `my_free` jumps to `free` on one path and through its hook on the
    // other (OpenSSL's `CRYPTO_free`); `wrongly` reads a result it doesn't
    // give. Void, as the jump to `free` says (change 705); `wrongly`, an
    // int, unchanged.
    let p = Project::new("rtailvoid");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/tailvoid-stripped")]);
    let out = p.run(&["export-c", "tailvoid-stripped"]);
    assert_has(&out, "void sub_11f0(");
    assert_has(&out, "int32_t sub_1220(");
    let old = Project::new("rtailvoid0");
    let env = [("KIRE_TAIL_VOID_OFF", "1")];
    let (ok, _, err) = old.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("decompile/tailvoid-stripped")], &env);
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "tailvoid-stripped"], &env);
    assert!(ok, "{err}");
    assert!(!out.contains("void sub_11f0("), "{out}");
}

#[test]
fn functions_of_one_field_are_void_together() {
    // `f_count`, `f_len` and `f_log` are stored in one field of a table of
    // structs and called through what a hash lookup returns. `f_count` and
    // `f_len` leave the result register unset on one path: void by their
    // own code; `f_log` ends in a call to `log_value`, which returns an
    // int, and was taken to return it. All void (change 704).
    let p = Project::new("rvoidcb");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/voidcb-stripped")]);
    let out = p.run(&["export-c", "voidcb-stripped"]);
    for f in ["1220", "1290", "12c0"] {
        assert_has(&out, &format!("void sub_{f}("));
    }
    assert_has(&out, "int32_t sub_1270(");
    // (The switch for the old way.)
    let old = Project::new("rvoidcb0");
    let (ok, _, err) = old.try_run_env(
        &["add", "--no-deps", "--no-guess-names", &fx("decompile/voidcb-stripped")],
        &[("KIRE_VOID_TOGETHER_OFF", "1")],
    );
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "voidcb-stripped"], &[("KIRE_VOID_TOGETHER_OFF", "1")]);
    assert!(ok, "{err}");
    assert!(!out.contains("void sub_12c0("), "{out}");
}

#[test]
fn functions_of_one_column_of_a_data_table_are_void_together() {
    // Six functions in one field of a table of records, which a loop
    // inlined in `main` steps through at its own address (no array passed
    // with its length). Three leave the result register unset on a path;
    // `f_sum` (0x12e0), `f_xor` (0x1300) and `f_log` (0x1350) end in a
    // call that returns an int. All void (change 880).
    let p = Project::new("rdatatab");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/datatab-stripped")]);
    let out = p.run(&["export-c", "datatab-stripped"]);
    for f in ["1250", "1260", "12e0", "1300", "1320", "1350"] {
        assert_has(&out, &format!("void sub_{f}("));
    }
    assert_has(&out, "int32_t sub_12c0(");
    // (The switch for the old way.)
    let env = [("KIRE_DATA_TABLES_OFF", "1")];
    let old = Project::new("rdatatab0");
    let (ok, _, err) = old.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("decompile/datatab-stripped")], &env);
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "datatab-stripped"], &env);
    assert!(ok, "{err}");
    assert_has(&out, "int32_t sub_12e0(");
}

#[test]
fn a_big_endian_table_passed_with_its_length_is_read_in_its_byte_order() {
    // Big-endian MIPS: the table `insert_defs` is passed with its length
    // read as big-endian words, its functions found and void together:
    // `f_neg` (0x40078c), `f_sum` (0x400800), `f_xor` (0x40081c) and
    // `f_log` (0x400890) too, which end in a call returning an int
    // (change 887; read little-endian they had none).
    let p = Project::new("rtabbe");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/tabbe-mips-be")]);
    let out = p.run(&["export-c", "tabbe-mips-be"]);
    for f in ["400770", "40078c", "400800", "40081c", "40083c", "400890"] {
        assert_has(&out, &format!("void sub_{f}("));
    }
}

#[test]
fn method_table_functions_take_what_their_calls_pass() {
    // Functions only stored in tables, each reading only its first
    // parameter. `m_open` (0x11e0), in a table registered by its address
    // and kept in a global list: the call through the list passes `z` too
    // (change 687; the constant after it isn't counted). `f_two` and
    // `f_three`, the second and third elements of an array passed with
    // its length to a function stepping through it: three, as the call
    // through `step` passes, and `void`, as it drops the result (change
    // 688; before, only the first element's `f_one`).
    let p = Project::new("rmethods");
    p.run(&["add", "--no-deps", &fx("decompile/mtables-stripped")]);
    let c = p.run(&["export-c", "mtables-stripped"]);
    assert_has(&c, "int32_t sub_11e0(struct sub_11e0_a1* a1, int64_t a2)\n{");
    assert_has(&c, "(int32_t* a1, int64_t a2, int64_t a3)\n{");
    for name in ["guess_one", "guess_two", "guess_three"] {
        assert_has(&c, &format!("void {name}(int32_t* a1, int64_t a2, int64_t a3)\n{{"));
    }
    let q = Project::new("rmethods-off");
    let (ok, _, e) = q.try_run_env(
        &["add", "--no-deps", &fx("decompile/mtables-stripped")],
        &[("KIRE_TABLE_ARRAYS_OFF", "1")],
    );
    assert!(ok, "{e}");
    let (_, c, _) = q.try_run_env(&["export-c", "mtables-stripped"], &[("KIRE_TABLE_ARRAYS_OFF", "1")]);
    assert_has(&c, "void guess_one(int32_t* a1, int64_t a2, int64_t a3)\n{");
    assert_has(&c, "int32_t guess_two(int32_t* a1)\n{");
}

#[test]
fn structs_from_the_whole_program() {
    // The list the functions share, and the nodes in it (`p = p->next`),
    // from how they use their pointers; renamed; and an address as a
    // backtrace gives it.
    let p = Project::new("rstructs");
    p.run(&["add", "--no-deps", &fx("decompile/structs-O2")]);
    let out = p.run(&["structs", "structs-O2"]);
    assert_has(&out, "struct count_pos_a1 *f_0;");
    assert_has(&out, "struct count_pos_a1 *f_10;");
    assert_has(
        &out,
        "// pointed to by: sum_list (a1), push (a1), report (a1)",
    );
    p.run(&["structs", "structs-O2", "--rename", "sum_list_a1", "list"]);
    let out = p.run(&["structs", "structs-O2", "list"]);
    assert_has(&out, "struct list {");
    let out = p.run(&[
        "at",
        "structs-O2",
        "./structs-O2(report+0x10) [0x55d4c00012f0]",
    ]);
    assert_has(&out, "in function report (+0x10)");
    assert_has(&out, "after the call at 0x12eb");
    let out = p.run(&["at", "structs-O2", "0x55d4c00012f0-0x55d4c0000000"]);
    assert_has(&out, "in function report (+0x10)");
}

#[test]
fn constants_of_what_a_library_function_wrote() {
    // `GetExitCodeThread(h, &code)`: the variable then compared with
    // STILL_ACTIVE by name.
    let out = objdump(&["--decompile=0x140002710", &fx("mingw/exitcode.exe")]);
    assert_has(&out, "GetExitCodeThread(rax, &var_c);");
    assert_has(&out, "result = var_c == STILL_ACTIVE;");
}

#[test]
fn stdcall_stub_call_before_a_block_start_returns() {
    // `call stub; stub: jmp [GetExitCodeThread]` with code after the call
    // that another path joins: the stub pops the import's 8 bytes, so the
    // call returns (not one leaving its arguments, which doesn't).
    let out = objdump(&["--decompile=0x40100d", &fx("mingw/stubpops.exe")]);
    assert_has(&out, "eax = GetExitCodeThread(a1, &var_8);");
    assert_has(&out, "if (var_8 == STILL_ACTIVE) {");
    assert!(!out.contains("left out"), "{out}");
}

#[test]
fn tables_of_code_addresses_among_the_code() {
    // A table of 4 code addresses in `.text` (no relocations): pointers in
    // the data view, `.long` words in the disassembly (not instructions).
    use serde_json::json;
    let p = Project::new("codetables");
    p.run(&["add", "--no-deps", &fx("mingw/stubpops.exe")]);
    let bid: i64 = scalar(&p, "SELECT id FROM binaries").parse().unwrap();
    let r = mcp(
        &p,
        &[],
        &[
            tool(
                1,
                "read_data",
                json!({ "binary_id": bid, "address": "0x401044" }),
            ),
            tool(
                2,
                "disassemble",
                json!({ "binary_id": bid, "start": "0x401040", "stop": "0x401060" }),
            ),
        ],
    );
    let text = |id: i64| {
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let t = text(1);
    assert_has(&t, "401044  00 10 40 00");
    assert_has(&t, "pointer 0x401000 -> entry");
    assert_has(&t, "pointer 0x40100d -> sub_40100d");
    let t = text(2);
    assert_has(&t, "401044:\t00 10 40 00          \t.long 0x401000 <entry>");
    assert_has(
        &t,
        "401050:\t5a 10 40 00          \t.long 0x40105a <ExitProcess>",
    );
    assert_has(&t, "401054:\tff 25 38 20 40 00");
    assert!(!t.contains("add    BYTE PTR [eax],dl"), "{t}");
    // A range said to be data: its bytes, not instructions.
    let r = mcp(
        &p,
        &[],
        &[
            tool(
                1,
                "define_code",
                json!({ "binary_id": bid, "address": "0x401060", "end": "0x40106c", "kind": "data" }),
            ),
            tool(
                2,
                "disassemble",
                json!({ "binary_id": bid, "start": "0x401054", "stop": "0x401070" }),
            ),
        ],
    );
    let t = r[&2]["result"]["content"][0]["text"].as_str().unwrap();
    assert_has(
        t,
        "401060:\tff ff ff ff 00 00 00 \t.byte 0xff,0xff,0xff,0xff,0x00,0x00,0x00  ; \".......\"",
    );
    assert_has(
        t,
        "401067:\t00 ff ff ff ff       \t.byte 0x00,0xff,0xff,0xff,0xff",
    );
    assert!(!t.contains("(bad)"), "{t}");
}

#[test]
fn imports_by_ordinal_named_from_the_library() {
    // ordexe.exe calls ordlib.dll's ordinal 505 (exported with no name):
    // the name given the library's function is the import's name in the
    // importer's decompiled code (and its kept code is made again).
    use serde_json::json;
    let p = Project::new("ordinals");
    let dir = fx("mingw");
    p.run(&["add", "-L", &dir, &fx("mingw/ordexe.exe")]);
    let caller = scalar(&p, "SELECT caller_id FROM calls WHERE import_name = '#505'");
    let lib = scalar(
        &p,
        "SELECT f.id FROM functions f JOIN symbols s ON s.binary_id = f.binary_id AND s.address = f.address WHERE s.ordinal = 505",
    );
    let decompile = |id: i64| {
        let r = mcp(
            &p,
            &[],
            &[tool(
                id,
                "decompile",
                json!({ "function_id": caller.parse::<i64>().unwrap() }),
            )],
        );
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_has(&decompile(1), "return ordlib_ordinal_505(*a2, a1);");
    mcp(
        &p,
        &[],
        &[tool(
            2,
            "rename_functions",
            json!({ "functions": [{ "function_id": lib.parse::<i64>().unwrap(), "name": "JetOpenDatabase" }] }),
        )],
    );
    assert_has(&decompile(3), "return JetOpenDatabase(*a2, a1);");
    // By the import's name: the library's function, which is in the
    // project.
    let r = mcp(
        &p,
        &[],
        &[tool(
            4,
            "rename_functions",
            json!({ "functions": [{ "function_id": "ordlib.dll#505", "name": "JetOpen" }] }),
        )],
    );
    assert_has(
        r[&4]["result"]["content"][0]["text"].as_str().unwrap(),
        "(ordlib.dll's #505): JetOpen",
    );
    assert_has(&decompile(5), "return JetOpen(*a2, a1);");

    // The library not in the project: the import named, for every binary
    // importing it.
    let q = Project::new("ordinals-alone");
    q.run(&["add", "--no-deps", &fx("mingw/ordexe.exe")]);
    let caller = scalar(&q, "SELECT caller_id FROM calls WHERE import_name = '#505'");
    let decompile = |id: i64| {
        let r = mcp(
            &q,
            &[],
            &[tool(
                id,
                "decompile",
                json!({ "function_id": caller.parse::<i64>().unwrap() }),
            )],
        );
        r[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_has(&decompile(1), "return ordlib_ordinal_505(*a2, a1);");
    let r = mcp(
        &q,
        &[],
        &[tool(
            2,
            "rename_functions",
            json!({ "functions": [{ "function_id": "ordlib.dll#505", "name": "JetOpenDatabase" }] }),
        )],
    );
    assert_has(
        r[&2]["result"]["content"][0]["text"].as_str().unwrap(),
        "ordlib.dll!#505: JetOpenDatabase (1 call in the project)",
    );
    assert_has(&decompile(3), "return JetOpenDatabase(*a2, a1);");
    assert_has(&q.run(&["annotations"]), "ordlib.dll!#505: JetOpenDatabase");
    assert_has(&q.run(&["import-name"]), "ordlib.dll!#505: JetOpenDatabase");
    assert_has(
        &q.run(&["import-name", "ordlib.dll", "#505", ""]),
        "name taken back",
    );
    assert_has(&decompile(4), "return ordlib_ordinal_505(*a2, a1);");
    let (ok, _, err) = q.try_run(&["import-name", "ordlib.dll", "#999", "X"]);
    assert!(!ok);
    assert_has(
        &err,
        "no binary of the project imports #999 from ordlib.dll",
    );
}

#[test]
fn emulator_stands_in_for_utf16_file_functions() {
    // GetModuleFileNameW, CreateFileW on it, ReadFile, GetTempPathW,
    // GetTempFileNameW, lstrcatW, lstrlenW: 'M' * 10000 + 'Z' * 100 +
    // the length of "C:\TEMP\rso1.tmp!".
    use serde_json::json;
    let p = Project::new("widefiles");
    p.run(&["add", "--no-deps", &fx("mingw/widefiles.exe")]);
    let f: i64 = scalar(
        &p,
        "SELECT caller_id FROM calls WHERE import_name = 'GetModuleFileNameW'",
    )
    .parse()
    .unwrap();
    let r = mcp(
        &p,
        &[],
        &[tool(1, "run_function", json!({ "function_id": f }))],
    );
    let t = r[&1]["result"]["content"][0]["text"].as_str().unwrap();
    assert_has(t, "= 779017 (0xbe309)");
}

#[test]
fn command_ids_not_another_dialogs_or_down_a_chain() {
    // Dialog 100's procedure (its template has no text): 1024 isn't
    // dialog 101's "&Replace"; the id moved on down a chain of
    // subtractions (`wparam_id -= 2561; wparam_id--; != 1`) isn't IDOK.
    use serde_json::json;
    let p = Project::new("cmdchain");
    p.run(&["add", "--no-deps", &fx("dlgchain/cmdchain.exe")]);
    let r = mcp(
        &p,
        &[],
        &[
            tool(
                1,
                "set_variable",
                json!({ "function_id": "0x401030", "var": "eax", "name": "wparam_id" }),
            ),
            tool(2, "decompile", json!({ "function_id": "0x401030" })),
        ],
    );
    let t = r[&2]["result"]["content"][0]["text"].as_str().unwrap();
    assert_has(t, "if (wparam_id == 1024) {");
    assert_has(t, "wparam_id -= 2561;");
    assert_has(t, "if (wparam_id != 1) {");
    assert!(!t.contains("/*"), "{t}");
    // The event map: the same; the chain's ids; a dialog from a template
    // in memory said so.
    let ev = p.run(&["events", "cmdchain.exe"]);
    assert_has(&ev, "Dialog 100: sub_401030 (registered in entry)");
    assert_has(&ev, "    1024 (line 12): GetDlgItem, EndDialog");
    assert_has(&ev, "    2563 (line 19): EndDialog");
    assert_has(
        &ev,
        "Dialog (template made in memory): sub_401080 (registered in entry)",
    );
}

#[test]
fn virtual_calls_through_a_global_object() {
    // A method only ever called on one global object (its vtable pointer
    // in the file): its calls through `this`'s vtable are that vtable's
    // slots, with no type saying the class (stripped).
    use serde_json::json;
    let p = Project::new("globalobj");
    p.run(&["add", "--no-deps", &fx("decompile/globalobj")]);
    let r = mcp(
        &p,
        &[],
        &[
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } } }),
            tool(2, "decompile", json!({ "function_id": "0x401120" })),
        ],
    );
    let d = r[&2]["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert_has(&d, "ebp = a1->sub_401150();");
    assert_has(&d, "return a1->sub_401160() + ebp;");
}

#[test]
fn enums_from_debug_information_by_name() {
    // A DWARF enum's values printed by name where a value of its type is
    // compared or stored.
    let d = decompiled("decompile/enums", "next");
    assert_has(&d, "if (c != RED) {");
    assert_has(&d, "c != GREEN");
    let d = decompiled("decompile/enums", "is_blue");
    assert_has(&d, "return c == BLUE;");
    let d = decompiled("decompile/enums", "set_blue");
    assert_has(&d, "current = BLUE;");
}

#[test]
fn namespace_functions_are_not_methods() {
    // `streams::init(stream*, int)` and `streams::run(stream*)`: functions
    // of a namespace, named so by their symbols, not methods of a class
    // `streams` sharing `this` (as names given by hand are taken).
    let p = Project::new("nsfuncs");
    p.run(&["add", "--no-deps", &fx("decompile/nsfuncs.so")]);
    let out = p.run(&["structs", "nsfuncs.so"]);
    assert!(!out.contains("struct streams {"), "{out}");
}

#[test]
fn methods_named_by_hand_share_their_object() {
    // Two exports on one object no call connects: two structs, until
    // they're named `Stream::init` and `Stream::run`; then one.
    use serde_json::json;
    let p = Project::new("methods");
    p.run(&["add", "--no-deps", &fx("decompile/methods.so")]);
    let out = p.run(&["structs", "methods.so"]);
    assert_has(&out, "// pointed to by: stream_init (a1)");
    assert_has(&out, "// pointed to by: stream_run (a1)");
    let r = mcp(
        &p,
        &[],
        &[
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } } }),
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            tool(
                2,
                "rename_function",
                json!({ "function_id": "stream_init", "name": "Stream::init" }),
            ),
            tool(
                3,
                "rename_function",
                json!({ "function_id": "stream_run", "name": "Stream::run" }),
            ),
        ],
    );
    assert!(r[&3]["result"]["isError"].is_null(), "{:?}", r[&3]);
    // (Added again: analysed once more with the names given, as `db
    // analyze` would.)
    p.run(&["add", "--again", "--no-deps", &fx("decompile/methods.so")]);
    let out = p.run(&["structs", "methods.so"]);
    assert_has(&out, "struct Stream {");
    assert_has(
        &out,
        "// pointed to by: Stream::init (a1), Stream::run (a1)",
    );
    assert!(!out.contains("stream_run_a1"), "{out}");
}

#[test]
fn header_files_in_a_project() {
    // A directory of headers read as GCC would (and -D), its declarations
    // looked up as written, with where; how it was read recorded.
    let p = Project::new("headers");
    p.run(&["add", "--no-deps", &fx("decompile/structs-O2")]);
    let dir = p.dir.join("include");
    std::fs::create_dir_all(dir.join("sys")).unwrap();
    std::fs::write(
        dir.join("unistd.h"),
        "#ifndef _UNISTD_H\n#define _UNISTD_H 1\n#include <sys/types.h>\n#if defined __GNUC__ && WIDE\n\
         /* Change the owner of the file FD is open on.  */\n\
         extern int fchown (int __fd, __uid_t __owner, __gid_t __group);\n#endif\n#define STDIN_FILENO 0\n#endif\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("sys/types.h"),
        "#pragma once\ntypedef unsigned int __uid_t;\ntypedef unsigned int __gid_t;\n",
    )
    .unwrap();
    let out = p.run(&["headers", "add", dir.to_str().unwrap(), "-D", "WIDE=1"]);
    assert_has(&out, "1 headers, 2 files read; 1 functions");
    assert_has(&out, "read as: --preset gcc-x86_64-linux -DWIDE=1 -I");
    let out = p.run(&["headers", "lookup", "fchown"]);
    assert_has(&out, "function fchown  (");
    assert_has(&out, "unistd.h:6)");
    assert_has(
        &out,
        "extern int fchown (int __fd, __uid_t __owner, __gid_t __group);",
    );
    assert_has(
        &p.run(&["headers", "lookup", "STDIN"]),
        "#define STDIN_FILENO 0",
    );
    let out = p.run(&["headers", "show", "1"]);
    // (As the system writes paths: `sys\types.h` on Windows.)
    assert_has(&out, &format!("sys{}types.h", std::path::MAIN_SEPARATOR));
    assert!(!out.contains(r"\\?\"), "{out}");
    p.run(&["headers", "remove", "1"]);
    assert_has(&p.run(&["headers", "list"]), "No headers in the project");
}

#[test]
fn two_results_in_c_that_compiles() {
    // Functions returning a 16-byte struct in rax and rdx, without debug
    // information: C that compiles declares them `unsigned __int128` and
    // takes the two apart at each call (change 427), and it compiles;
    // with KIRE_PAIR_RETURN_OFF, `{int64_t, int64_t}`.
    let out = objdump(&["--decompile", "--compilable", &fx("decompile/pairret-nodebug")]);
    assert_has(&out, "unsigned __int128 make(int64_t a1, int64_t a2);");
    assert_has(&out, "unsigned __int128 pair_ = make(");
    assert!(!out.contains("{int64_t, int64_t}"), "{out}");
    if let Ok(cc) = std::process::Command::new("cc").arg("--version").output()
        && cc.status.success()
    {
        let dir = std::env::temp_dir().join(format!("rso-pairret-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("all.c");
        std::fs::write(&file, &out).unwrap();
        let r = std::process::Command::new("cc")
            .args(["-std=gnu17", "-fsyntax-only", "-w"])
            .arg(&file)
            .output()
            .unwrap();
        assert!(r.status.success(), "{}\n{out}", String::from_utf8_lossy(&r.stderr));
        let _ = std::fs::remove_dir_all(&dir);
    }
    let off = kire_cmd()
        .args(["--decompile", "--compilable", &fx("decompile/pairret-nodebug")])
        .env("KIRE_PAIR_RETURN_OFF", "1")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&off.stdout).contains("{int64_t, int64_t} make("));
}

#[test]
fn decompile_compilable() {
    // C that compiles: the whole program's functions, the types they use
    // laid out as in the binary, typed globals, prototypes.
    let out = objdump(&["--decompile", "--compilable", &fx("decompile/structs-O0g")]);
    assert!(out.starts_with("/* "), "{out}");
    assert_has(&out, "#include <stdint.h>");
    assert_has(&out, "struct node {");
    assert_has(&out, "/* kire: push */");
    if let Ok(cc) = std::process::Command::new("cc").arg("--version").output()
        && cc.status.success()
    {
        let dir = std::env::temp_dir().join(format!("rso-compilable-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("all.c");
        std::fs::write(&file, &out).unwrap();
        let r = std::process::Command::new("cc")
            .args(["-std=gnu17", "-fsyntax-only", "-w"])
            .arg(&file)
            .output()
            .unwrap();
        assert!(
            r.status.success(),
            "{}\n{out}",
            String::from_utf8_lossy(&r.stderr)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn export_whole_program_as_c() {
    // A binary of the project as one C file: every function, with the
    // project's names and what the analysis found.
    let p = Project::new("exportc");
    p.run(&["add", "--no-deps", &fx("decompile/structs-O2")]);
    p.run(&["structs", "structs-O2", "--rename", "sum_list_a1", "list"]);
    let out = p.run(&["export-c", "structs-O2"]);
    for f in ["push", "sum_list", "count_pos", "report", "main"] {
        assert_has(&out, &format!("/* kire: {f} */"));
    }
    // The header comment of each function stays (where it is).
    assert_has(&out, "// push at 0x1260");
    // A struct renamed in the project is the one declared.
    assert_has(&out, "struct list {");
}

#[test]
fn cpp_catch_units_compile_as_cpp() {
    // A function with a C++ `try`/`catch` (MSVC x64's FuncInfo): its C
    // that compiles is for a C++ compiler, the functions `extern "C"`, the
    // clause's variable no global, `catch (...)` as written (it had become
    // `catch ()`), and it compiles where clang++ is at hand (change 508).
    let p = Project::new("cppcatch");
    p.run(&["add", "--no-deps", &fx("eh/eh.exe")]);
    let dir = std::env::temp_dir().join(format!("kire-cppcatch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("guarded.cpp");
    p.run(&["recompile", "eh.exe", "0x140001060", "--source", src.to_str().unwrap()]);
    let text = std::fs::read_to_string(&src).unwrap();
    assert_has(&text, "C that compiles as C++");
    assert_has(&text, "extern \"C\" {");
    assert_has(&text, "} catch (...) {");
    assert_has(&text, "namespace eh {");
    assert_has(&text, "} catch (eh::NotFound &) {");
    assert_has(&text, "} catch (eh::Error &e) {");
    assert!(!text.contains("extern int64_t e;") && !text.contains("int64_t catch();"), "{text}");
    if let Ok(o) = Command::new("clang++")
        .args(["-x", "c++", "-fsyntax-only", "-w", "-fcxx-exceptions", src.to_str().unwrap()])
        .output()
    {
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cpp_keywords_are_names_in_c() {
    // `catch` and `throw` are C++'s keywords only in a unit compiled as
    // C++: in C, globals named so are declared and used (change 513; 508
    // had taken them for keywords everywhere, BusyBox's `nc_main` not
    // compiling).
    let p = Project::new("cwords");
    p.run(&["add", "--no-deps", &fx("decompile/cwords")]);
    let dir = std::env::temp_dir().join(format!("kire-cwords-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("f.c");
    p.run(&["recompile", "cwords", "f", "--source", src.to_str().unwrap()]);
    let text = std::fs::read_to_string(&src).unwrap();
    assert_has(&text, "extern int32_t catch;");
    assert_has(&text, "extern int32_t throw;");
    if let Ok(o) = Command::new("cc").args(["-fsyntax-only", "-w", src.to_str().unwrap()]).output() {
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn each_function_takes_its_own_files_types() {
    // Two source files each define `var` (as BusyBox's ash and awk do):
    // a function takes its own file's definition, `v->number` of the
    // second file's `var_s`, not the first's `struct var` the binary's
    // table settled on, and its C compiles (change 744). With
    // `KIRE_UNIT_TYPES_OFF` both take the one.
    let p = Project::new("twovar");
    p.run(&["add", "--no-deps", &fx("decompile/twovar")]);
    let dir = std::env::temp_dir().join(format!("kire-twovar-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("f.c");
    let compiles = |src: &std::path::Path| {
        if let Ok(o) = Command::new("cc").args(["-fsyntax-only", "-w", src.to_str().unwrap()]).output() {
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        }
    };
    p.run(&["recompile", "twovar", "var_number", "--source", src.to_str().unwrap()]);
    let text = std::fs::read_to_string(&src).unwrap();
    assert_has(&text, "v->number");
    assert_has(&text, "v->type");
    assert!(!text.contains("v->flags"), "{text}");
    compiles(&src);
    p.run(&["recompile", "twovar", "count_set", "--source", src.to_str().unwrap()]);
    let text = std::fs::read_to_string(&src).unwrap();
    assert_has(&text, "v->flags");
    assert_has(&text, "v->var_text");
    compiles(&src);
    let (ok, _, err) = p.try_run_env(
        &["recompile", "twovar", "var_number", "--source", src.to_str().unwrap()],
        &[("KIRE_UNIT_TYPES_OFF", "1")],
    );
    assert!(ok, "{err}");
    let text = std::fs::read_to_string(&src).unwrap();
    assert!(!text.contains("v->number"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_struct_of_one_name_in_each_file() {
    // sameglobals.c (change 978): BusyBox's `struct globals`, one of each
    // program in it, all but the first lost when the binary was added: a
    // function reads its file's (one in a header too), and one whose file
    // only declares it none.
    let p = Project::new("sameglobals");
    p.run(&["add", "--no-deps", &fx("decompile/sameglobals")]);
    let dir = std::env::temp_dir().join(format!("kire-sameglobals-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("f.c");
    let compiles = |text: &str| {
        std::fs::write(&src, text).unwrap();
        if let Ok(o) = Command::new("cc").args(["-fsyntax-only", "-w", src.to_str().unwrap()]).output() {
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        }
    };
    let one = |f: &str| {
        p.run(&["recompile", "sameglobals", f, "--source", src.to_str().unwrap()]);
        std::fs::read_to_string(&src).unwrap()
    };
    let disk = one("disk");
    assert_has(&disk, "->piomode = n;");
    compiles(&disk);
    let mail = one("mail");
    assert_has(&mail, "->user = user;");
    assert_has(&mail, "->ns[4] += 1;");
    compiles(&mail);
    assert_has(&one("other"), "(char*)ptr_to_globals + 8");
    // The whole program in one file: each file's under a name of its own.
    let c = p.run(&["export-c", "sameglobals"]);
    assert_has(&c, "struct globals__sameglobals {");
    assert_has(&c, "struct globals__sameglobals2 {");
    compiles(&c);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `funcs` of the fixture `f` as C that compiles (checked, where there is
/// a compiler; `cc` false: for another architecture, not checked).
fn compilable_source(f: &str, funcs: &[&str], cc: bool) -> Vec<String> {
    let p = Project::new(&format!("source-{f}"));
    p.run(&["add", "--no-deps", &fx(&format!("decompile/{f}"))]);
    let dir = std::env::temp_dir().join(format!("kire-source-{f}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("f.c");
    let out = funcs
        .iter()
        .map(|n| {
            p.run(&["recompile", f, n, "--source", src.to_str().unwrap()]);
            if cc
                && let Ok(o) = Command::new("cc").args(["-fsyntax-only", "-w", src.to_str().unwrap()]).output()
            {
                assert!(o.status.success(), "{f} {n}: {}", String::from_utf8_lossy(&o.stderr));
            }
            std::fs::read_to_string(&src).unwrap()
        })
        .collect();
    let _ = std::fs::remove_dir_all(&dir);
    out
}

#[test]
fn variables_in_registers_have_their_names() {
    // regvars.c (change 979): variables debug information has in
    // registers, some of an inlined function (curl's `Curl_connect`), one
    // in the register the parameter came in (Lua's `luaH_new`).
    for (f, cc) in [("regvars", true), ("regvars-a64", false)] {
        let c = compilable_source(f, &["setup", "make"], cc);
        for want in ["struct conn* conn", "->version = data->version;", "data->conn = conn", "->host = "] {
            assert_has(&c[0], want);
        }
        assert_has(&c[1], "struct table* t;");
        assert_has(&c[1], "t->size = 3;");
        assert_has(&c[1], "return t;");
    }
}

#[test]
fn bit_fields_by_name() {
    // bitfields.c (change 980): flags tested, read, set, cleared and
    // given a value.
    for (f, cc) in [("bitfields", true), ("bitfields-clang", true), ("bitfields-a64", false)] {
        let c = compilable_source(f, &["tested", "read", "flag", "change", "copied"], cc);
        assert_has(&c[0], "if (data->defaults->last) {");
        assert_has(&c[0], "if (data->set.level != 0) {");
        assert_has(&c[1], "data->set.level * 100");
        assert_has(&c[1], "data->defaults->wide");
        assert_has(&c[2], "return data->set.quiet;");
        assert_has(&c[3], "data->set.reuse = 0;");
        assert_has(&c[3], "->level = 0;");
        assert_has(&c[4], "data->set.level = ");
    }
    // Bits that start at the next byte: the room left said, or they would
    // go on in this one (988).
    for f in ["bitfields", "bitfields-clang"] {
        let c = compilable_source(f, &["apart"], true);
        assert_has(&c[0], "unsigned char a : 5;\n    unsigned char : 3;\n    unsigned char b : 4;");
        assert_has(&c[0], "s->d = 1;");
    }
    let c = compilable_source("bitfields-clang", &["change", "copied", "global"], true);
    assert_has(&c[0], "data->set.verbose = 1;");
    assert_has(&c[1], "data->set.quiet = on;");
    assert_has(&c[2], "all[i].set.verbose) {");
    assert_has(&c[2], "all[2].set.reuse = 1;");
}

#[test]
fn members_that_are_unions_without_a_name() {
    // unions.c (change 981): curl's `data->req.p.ftp`: the union has a
    // name of the record's and the member's, and which of its members a
    // value is, its type says.
    for f in ["unions", "unions-clang"] {
        let c = compilable_source(f, &["ftp_done", "mail_start", "mail_keep", "answer", "number"], true);
        assert_has(&c[0], " = data->req.p.ftp;");
        assert_has(&c[0], "->offset = data->req.size;");
        assert_has(&c[1], "data->req.p.mail = mail;");
        assert_has(&c[1], "data->req.answer.tries = 3;");
        assert_has(&c[1], "data->req.headers[1].value = 7;");
        assert_has(&c[2], "data->last = data->req.p.mail;");
        assert_has(&c[2], "data->req.upload = 1;");
        assert_has(&c[3], "data->req.answer.code");
        assert_has(&c[3], "data->req.headers[2].name");
        // (gcc loads the bits once for both.)
        assert_has(&c[4], if f == "unions" { "rax = v->u.i;" } else { "v->u.n" });
    }
}

#[test]
fn flags_read_once_and_callbacks_data() {
    // flagcopies.c: several bit fields tested, set and cleared at once
    // (change 984), a callback's `struct transfer *per = userdata;` (985),
    // and a byte of flags read once for three tests (986).
    for f in ["flagcopies", "flagcopies-clang"] {
        let c = compilable_source(f, &["either", "both", "reset", "several", "level", "write_cb"], true);
        assert_has(&c[0], "a->iestyle");
        assert_has(&c[1], "if (a->done && !a->multipass) {");
        assert_has(&c[2], "a->done = 0;\n    a->iestyle = 0;");
        for want in ["a->done", "a->multipass", "a->iestyle"] {
            assert_has(&c[3], want);
        }
        assert_has(&c[4], "return a->level;");
        assert_has(&c[5], "struct transfer* per;");
        assert_has(&c[5], "per = userdata;");
        assert_has(&c[5], "per->host.want = per->id;");
        // Structs copied and an array zeroed, sixteen bytes at a time (987).
        let c = compilable_source(f, &["save", "clear", "local"], true);
        assert_has(&c[0], "s->saved = s->now;");
        assert_has(&c[1], "memset(s->line, 0, 64);");
        assert_has(&c[2], "t = s->now;\n    t.flags[1] = 3;");
    }
    // (Without a project: each function its own file's types too, change
    // 983.)
    assert_has(&decompiled("decompile/sameglobals", "mail"), "->user = user;");
    assert_has(&decompiled("decompile/sameglobals", "disk"), "->piomode = n;");
}

#[test]
fn variables_typed_by_what_they_are_given() {
    // vartypes.c: a struct by two of its names, one passed as its first
    // member's type (change 989), and a register read through into itself,
    // two variables (990): members all through, no reads by offset.
    for f in ["vartypes", "vartypes-clang"] {
        let c = compilable_source(f, &["two_names", "taken_as_its_head", "kept_on_the_stack"], true);
        for want in [(0, "->flags"), (1, "->count = "), (1, "->name[0]"), (1, "->key"), (2, "->host"), (2, "->step = 2;")] {
            assert_has(&c[want.0], want.1);
        }
        for c in &c {
            assert!(!c.contains("*(int32_t*)("), "{c}");
        }
        // A pointer into an array of structs, stepped and indexed (991, 993),
        // and parameters whose struct only the function knows (992).
        let c = compilable_source(f, &["run_ops", "step_it", "size_of"], true);
        for want in ["++", "->p2", "->p5"] {
            assert_has(&c[0], want);
        }
        assert!(!c[0].contains("*(int32_t*)("), "{}", c[0]);
        assert_has(&c[1], "p = stmt;");
        assert_has(&c[1], "p->pc = 0;");
        assert_has(&c[2], "f = id;");
        assert_has(&c[2], "f->last");
        // Compared signed, one operand of the sum unsigned in C (994).
        let c = compilable_source(f, &["mixed"], true);
        assert_has(&c[0], "(int64_t)(");
    }
    // An arm of `?:` unsigned makes all of it so in C (997).
    let c = compilable_source("vartypes-clang", &["arms"], true);
    assert_has(&c[0], "(int64_t)(int32_t)(b >= 2 ? ");
}

#[test]
fn tables_of_structs_walked_and_indexed() {
    // rows.c (change 995): a variable of the type `Row*` isn't named as the
    // table `row` it walks; an unsigned index less a constant is widened
    // first; and bytes less than a row of 64 aren't rows.
    let c = compilable_source("rows", &["walk", "back"], true);
    assert_has(&c[0], "row_2 = &row[1];");
    assert_has(&c[0], "row_2++");
    assert_has(&c[1], "cell_2[(uint64_t)((uint32_t)b % 3) - 2].v");
    // A function's own table, `own.0` in the symbols: not `&own_0 + i`, all
    // of it at a step.
    let c = compilable_source("rows", &["inside"], true);
    assert!(!c[0].contains("= &own") && !c[0].contains("(&own"), "{}", c[0]);
    let c = compilable_source("rows-clang", &["shifted"], true);
    assert_has(&c[0], "(char*)(wide + a)");
    assert!(!c[0].contains("(wide + a) - 64"), "{}", c[0]);
    // Two indexes (change 996).
    let c = compilable_source("rows-clang", &["back"], true);
    assert_has(&c[0], "cell[(uint32_t)edx][(uint32_t)ecx].v");
    // What the batch at 996 found (998): nothing declared after an array
    // that ends a struct; elements taken off a pointer; a signed byte as an
    // index.
    for f in ["rows", "rows-clang"] {
        let c = compilable_source(f, &["letter"], true);
        assert_has(&c[0], "s->text[i]");
        assert_has(&c[0], "    char text[1];\n} __attribute__((packed, aligned(8)));");
    }
    let c = compilable_source("rows", &["popped"], true);
    assert_has(&c[0], "s->top - (int64_t)n - 1");
    let c = compilable_source("rows-clang", &["weigh"], true);
    assert_has(&c[0], "sizes[(int8_t)kind]");
}

#[test]
fn values_a_stack_slot_holds_in_turn() {
    // slots.c (change 1000): a slot used at 8 bytes and later at 4 is a
    // variable for each value, not one with casts.
    for f in ["slots", "slots-clang"] {
        let c = compilable_source(f, &["in_turn", "widened"], true);
        for t in &c {
            assert!(!t.contains("*(int32_t*)&var_") && !t.contains("*(int8_t*)&var_"), "{t}");
        }
    }
    // The rest of the register is zero: C would widen an `int32_t` with its
    // sign.
    let c = compilable_source("slots-clang", &["in_turn", "widened"], true);
    assert_has(&c[1], "(uint32_t)edi_2");
    assert_has(&c[0], "int32_t var_");
    // A `va_list`, its first two members written at once, stays one.
    let c = compilable_source("slots-clang", &["spread", "joined"], true);
    assert_eq!(c[0].matches(" va; ").count(), 1, "{}", c[0]);
    assert_has(&c[0], "va[0].gp_offset = 16;");
    // Bytes from the end of `long ctx[2]` on (change 1001).
    assert_has(&c[1], "(char*)(ctx + 2) + 8;");
    assert!(!c[1].contains(" + (ctx + 2)"), "{}", c[1]);
}

#[test]
fn structs_by_value_with_floating_point_members() {
    // byvalue.c (change 1003): each eight bytes in the register its members
    // choose, taken, passed and returned as the struct.
    for f in ["byvalue", "byvalue-clang"] {
        let names = ["darker", "more", "turned", "all", "shifted", "chosen"];
        let c = compilable_source(f, &names, true);
        assert_has(&c[0], "result.b = c.b * by;");
        assert_has(&c[1], "(float)n * r.part) > r.whole;");
        assert_has(&c[2], "return (angle){a.radians + (double)n};");
        assert!(!c[2].contains("angle result;"), "{}", c[2]);
        assert_has(&c[3], "(item){7, ");
        assert_has(&c[3], "more((ratio){.part = ");
        // (Shifted as 64 bits; a sum of two `short`s one again.)
        assert_has(&c[4], "((uint64_t)a << 48) + b;");
        assert_has(&c[5], "(int64_t)(int16_t)");
    }
}

#[test]
fn structs_by_value_on_arm() {
    // byvalue.c (change 1004): floating point aggregates in vector
    // registers one number each; on 32-bit ARM the others in words, the
    // last on the stack.
    for f in ["byvalue-a64", "byvalue-arm"] {
        let c = compilable_source(f, &["darker", "more", "middle", "all", "area", "weighed"], true);
        assert_has(&c[0], "result.g = c.g * by;");
        assert_has(&c[1], "(float)n * r.part) > r.whole;");
        assert_has(&c[2], "result.y = (a.y + b.y) * 0.5;");
        assert_has(&c[3], "middle((point){d0, d1}, (point){d9, 1.0});");
        assert_has(&c[4], "s.kind");
        // (AArch64's `fmadd`, change 1064.)
        let fused = c[4].contains("__fused_madd(") && c[4].contains("s.at[0], ");
        assert!(if f == "byvalue-a64" { fused } else { c[4].contains("* s.at[0]") }, "{}", c[4]);
        assert!(!c[5].contains("return *"), "{}", c[5]);
    }
    // ARM's result through memory: what the hidden pointer points at.
    let c = compilable_source("byvalue-arm", &["weighed"], true);
    assert_has(&c[0], "result->weight = w;");
    assert_has(&c[0], "return result_value;");
}

#[test]
fn structs_by_value_on_win64() {
    // byvalue.c, MinGW (change 1005): a struct of up to 8 bytes in one
    // register, the others copied and passed by address: the copy is a
    // variable of the struct.
    let c = compilable_source("byvalue-win64.exe", &["turned", "all", "more"], true);
    assert_has(&c[0], "return *(angle*)&(uint64_t){ __bits_int64_t(a.radians + (double)n) };");
    assert_has(&c[1], "area(var_");
    assert_has(&c[1], "    shape var_");
    assert_has(&c[2], "return (double)((float)n * r.part) > r.whole;");
}

#[test]
fn structs_by_value_from_a_pdb() {
    // byvalue.c for the MSVC ABI (change 1007): 32-bit x86's on the stack,
    // each read where it is and kept whole where it is passed on, eight
    // bytes back in eax and edx; x64's of up to 8 bytes in a register.
    let c = compilable_source("byvalue-x86.exe", &["_all", "_area", "_more", "_turned"], true);
    assert_has(&c[0], "var_38 = _middle(*(point*)&");
    assert_has(&c[0], "ret1 = _turned(*(angle*)");
    assert_has(&c[0], "= _weighed(n, p.x);");
    assert_has(&c[1], "return (double)s.kind * s.at[0] + (double)(int32_t)s.sub * s.at[2];");
    assert_has(&c[2], "return (double)((float)n * r.part) > r.whole;");
    assert_has(&c[3], "= (double)n + a.radians;");
    // (Plain structs: MSVC passes one aligned by hand by its address.)
    assert!(!c[2].contains("__attribute__((packed"), "{}", c[2]);
    let p = Project::new("byvalue-x86-old");
    let before = [("KIRE_X86_SMALL_STRUCTS_OFF", "1")];
    p.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("decompile/byvalue-x86.exe")], &before);
    let src = std::env::temp_dir().join(format!("kire-byvalue-x86-{}.c", std::process::id()));
    p.try_run_env(&["recompile", "byvalue-x86.exe", "_turned", "--source", src.to_str().unwrap()], &before);
    let old = std::fs::read_to_string(&src).unwrap();
    let _ = std::fs::remove_file(&src);
    assert!(old.contains("_turned(") && !old.contains("(double)n + a.radians"), "{old}");
    let c = compilable_source("byvalue-x64.exe", &["turned", "more"], true);
    assert_has(&c[0], "return *(angle*)&(uint64_t){ __bits_int64_t((double)n + a.radians) };");
    assert_has(&c[1], "return (double)((float)n * r.part) > r.whole;");
}

#[test]
fn arm_instructions_the_disassemblers_crate_leaves_out() {
    // armops.c (change 1004): smmul and smmla, smulbb into a factor's
    // register, pkhbt, NEON's constants; a `short` widened by the caller.
    let c = compilable_source("armops", &["seventh", "product", "grown", "other", "none", "added", "total"], false);
    assert_has(&c[0], "return x / 7;");
    for t in &c {
        assert!(!t.contains("falls through") && !t.contains("/* e"), "{t}");
    }
    assert_has(&c[2], "x = (uint32_t)a;");
    assert_has(&c[3], "& 0xffff |");
    assert_has(&c[4], ": 0.0;");
    // A `va_list`, a struct of one pointer, taken and passed (change 1006).
    assert_has(&c[5], "&ap.__ap;");
    assert_has(&c[6], "return added(n, (va_list){");
}

#[test]
fn sixteen_bytes_over_several_members() {
    // members.c (change 982): a vector register's store is an assignment
    // of each member under it, or of the struct they are.
    for f in ["members", "members-clang"] {
        let c = compilable_source(f, &["clear", "keep", "take", "two"], true);
        for want in ["p->state.ptr = 0;", "p->state.offset = 0;", "p->state.three = 0;", "p->lat = 0", "p->lon = 0"] {
            assert_has(&c[0], want);
        }
        assert_has(&c[1], "p->keepalive = p->created;");
        assert_has(&c[2], "to->state.ptr = from->state.ptr;");
        assert_has(&c[2], "to->state.offset = from->state.offset;");
        assert_has(&c[3], "p->state.two = 7;");
        // Two elements of what may be one array (988): as one.
        let c = compilable_source(f, &["along"], true);
        assert!(!c[0].contains("to[1].at = from[1].at;") && !c[0].contains("->at = "), "{}", c[0]);
        // The bytes between two pointers, not the structs (988).
        let c = compilable_source(f, &["between"], true);
        assert_has(&c[0], "(int32_t)((char*)p - (char*)");
        // Two addresses added are a number, which `n - (a + c)` takes (988).
        let c = compilable_source(f, &["dist"], true);
        assert!(!c[0].contains("- ((char*)"), "{}", c[0]);
        // Moved along in one array (988): from the far end.
        let c = compilable_source(f, &["moved"], true);
        assert_has(&c[0], "r->hist[2] = r->hist[1];\n    r->hist[1] = r->hist[0];");
        // (The bytes after `last` belong to nothing: left out where the
        // code is to read.)
        let c = decompiled(&format!("decompile/{f}"), "padded");
        assert_has(&c, "p->name = 0;");
        assert_has(&c, "p->last = 0;");
    }
}

#[test]
fn whole_program_export_leaves_library_code_out() {
    // `export-c`: a 32-bit MSVC program without its PDB, without the C
    // library and runtime linked in (MSVC 14.50's signature sets know
    // them), which a comment at the top lists; `--all` keeps them (change
    // 504). The program's calls to them stay.
    let p = Project::new("leftout");
    p.run(&["add", "--no-deps", "--no-debug-files", &fx("decompile/pushes32.exe")]);
    let c = p.run(&["export-c", "pushes32.exe"]);
    assert_has(&c, "/* Left out: ");
    assert_has(&c, "   __chkstk at 0x4133c0: library code (__chkstk)\n");
    assert!(!c.contains("// __chkstk at 0x4133c0"), "{}", &c[..c.len().min(3000)]);
    let all = p.run(&["export-c", "pushes32.exe", "--all"]);
    assert!(!all.contains("/* Left out: "));
    assert_has(&all, "// __chkstk at 0x4133c0");
    // Calls to the library functions left out by their C names (511).
    assert_has(&c, "_initterm(");
    assert!(!c.contains("sub_406630("), "{}", &c[..c.len().min(3000)]);
    // `origins` (change 510): every function's, as export-c leaves them.
    let o = p.run(&["origins", "pushes32.exe"]);
    assert_has(&o, "0x4133c0\tlibrary\tlibrary code (__chkstk)\n");
    assert!(o.lines().any(|l| l.split('\t').nth(1) == Some("program")), "{o}");
    let n = p.run(&["origins", "pushes32.exe", "--counts"]);
    assert_has(&n, "library\t");
    assert_has(&n, "program\t");
}

#[test]
fn functions_kept_as_assembly() {
    // `export-c --asm`: the functions whose C would still hold an
    // instruction Kire leaves as asm (rotations through the carry, `sahf`)
    // written to an assembly file with their names, declared in the C;
    // the file assembles.
    let p = Project::new("asmfile");
    p.run(&["add", "--no-deps", &fx("protector/flagops")]);
    let dir = std::env::temp_dir().join(format!("kire-asmfile-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let s = dir.join("flagops.S");
    let c = dir.join("flagops.c");
    p.run(&["export-c", "flagops", "-o", c.to_str().unwrap(), "--asm", s.to_str().unwrap()]);
    let asm = std::fs::read_to_string(&s).unwrap();
    assert_has(&asm, "rcl_rcr:");
    assert_has(&asm, "\trcl $5,%ax");
    assert_has(&asm, "\tsahf");
    let text = std::fs::read_to_string(&c).unwrap();
    assert_has(&text, "// rcl_rcr at 0x4011e0: kept as assembly, in the assembly file");
    assert!(!text.contains("rcl $5"));
    // (Where a compiler is at hand, the file assembles.)
    if let Ok(o) = std::process::Command::new("cc")
        .args(["-c", s.to_str().unwrap(), "-o", dir.join("flagops.o").to_str().unwrap()])
        .output()
        && cfg!(target_os = "linux")
    {
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    // A name other than `.S` is refused.
    let (ok, _, e) = p.try_run(&["export-c", "flagops", "--asm", dir.join("x.asm").to_str().unwrap()]);
    assert!(!ok);
    assert_has(&e, ".S");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn two_functions_of_one_name() {
    // Two static functions called `helper`, in two files: the first by
    // the name, the other with its address after it, each call to its own.
    let p = Project::new("dupnames");
    p.run(&["add", "--no-deps", &fx("decompile/dupnames")]);
    let out = p.run(&["export-c", "dupnames"]);
    assert_has(&out, "/* kire: helper */");
    assert_has(&out, "/* kire: helper_1170 */");
    assert_has(&out, "return helper(a1);");
    assert_has(&out, "return helper_1170(a1);");
}

#[test]
fn doubles_without_prototypes() {
    // A stripped binary: a function's `double` parameter passed by its
    // caller, a `double` left in xmm0 before the stack protector's check
    // its result, and the caller's unit declaring it so.
    let p = Project::new("floats");
    p.run(&["add", "--no-deps", &fx("decompile/floats-stripped")]);
    let out = p.run(&["export-c", "floats-stripped"]);
    assert_has(&out, "double sub_11f0(int64_t* a1, int32_t a2)");
    assert_has(&out, "void sub_11b0(int64_t* a1, double a2)");
    assert_has(&out, "xmm0 = sub_11f0(a1, 1);");
    assert_has(&out, "sub_11b0(a1, sin(xmm0));");
    // A global in `.bss` (no bytes in the file), nothing naming it: from
    // the image's start, as any address in the binary (crtstuff's
    // `completed` flag: with the start-up code, which `export-c` leaves out
    // since change 515, so `--all`).
    let all = p.run(&["export-c", "floats-stripped", "--all"]);
    assert_has(&all, "*(int8_t*)((char*)&__image + 0x4010)");
    assert_has(&out, "   frame_dummy at 0x11a0: library code (the C runtime's start-up)\n");
}

#[test]
fn returns_what_a_library_function_returned() {
    // Stripped: `f = fopen(path, "r"); if (!f) abort(); return f;` returns
    // f, which its caller reads: fopen's `FILE *`, from the block before
    // the return.
    let p = Project::new("libret");
    p.run(&["add", "--no-deps", &fx("decompile/libret-stripped")]);
    let out = p.run(&["export-c", "libret-stripped"]);
    assert_has(&out, "FILE* sub_1190(char* path)");
    assert_has(&out, "return fp;");
}

#[test]
fn calls_through_typed_function_pointers() {
    let p = Project::new("fnptrs");
    p.run(&["add", "--no-deps", &fx("decompile/fnptrs")]);
    let out = p.run(&["export-c", "fnptrs"]);
    // A parameter's type from DWARF with its parameters, and the call
    // through it with its arguments (it was `int (*hash)()` and
    // `(*hash)()`).
    // (C that compiles: without `const`.)
    assert_has(&out, "int (*hash)(unsigned char*, unsigned char*, size_t))");
    assert_has(&out, "result = (*hash)(out, ");
    // A global initialized to an address in `.data` is read as itself,
    // not as what it first pointed to (`*none_left`).
    assert_has(&out, "return *names_list;");
    // A call through a global pointer to a function (initialized to
    // `malloc`): through it, with the argument its type takes.
    assert_has(&out, "(*my_alloc)(n);");
    // Where a loop over an array on the stack stops: its end.
    assert_has(&out, "!= both + 6);");
    // A call made before a branch whose result is tested second: called
    // where it was, not only when the first test lets it.
    assert_has(&out, "ch = getc(f);");
    assert_has(&out, "if (level <= 0 || ch != 4) {");
    // Stripped: a struct on the stack whose address a callee gets, its
    // second member only written here: one object of 16 bytes (as two
    // variables, the recompiling compiler dropped the second's store).
    let p = Project::new("fnptrs-stripped");
    p.run(&["add", "--no-deps", &fx("decompile/fnptrs-stripped")]);
    let out = p.run(&["export-c", "fnptrs-stripped"]);
    // (Read and written 8 bytes at a time: an array of those.)
    assert_has(&out, "int64_t var_18[3];");
    assert_has(&out, "var_18[1] = strlen(s);");
}

#[test]
fn objects_without_debug_information() {
    let p = Project::new("objects");
    p.run(&["add", "--no-deps", &fx("decompile/objects-stripped")]);
    let out = p.run(&["export-c", "objects-stripped"]);
    // A struct on the stack a callee fills in, its members read after:
    // one object (as variables of their own, never written here, the
    // recompiling compiler took them for uninitialized).
    assert_has(&out, "int64_t var_28[");
    assert_has(&out, "strcmp(var_28[2], \"method\")");
    // A struct on the stack written through a pointer to it kept in a
    // register, read as itself after (a list's head node): one object, so
    // the read sees the writes.
    assert_has(&out, "int64_t var_18[2];");
    assert_has(&out, "return var_18[1];");
    // xmm0 zeroed for a 16-byte store isn't the result: the pointer is
    // (to a struct: its caller reads through it), and the parameter it
    // calls through a pointer to a function.
    assert_has(&out, "struct sub_12a0_ret* sub_12a0(int64_t (*fn)())");
    // An arithmetic shift of a sum C takes for unsigned: signed first.
    assert_has(&out, "(int64_t)(");
    assert_has(&out, " + 16) >> 4;");
    // The C runtime's start-up functions, by where they are.
    let funcs = p.run(&["functions", "objects-stripped"]);
    for n in [
        "deregister_tm_clones",
        "register_tm_clones",
        "__do_global_dtors_aux",
        "frame_dummy",
    ] {
        assert_has(&funcs, n);
    }
}

#[test]
fn recompile_and_compare() {
    // The decompiled code compiled as the binary was (gcc, its options),
    // the machine code compared: a score, the two side by side.
    let have_gcc = std::process::Command::new("gcc")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !have_gcc {
        return;
    }
    let p = Project::new("recompile");
    p.run(&["add", "--no-deps", &fx("decompile/structs-O2")]);
    let out = p.run(&["recompile", "structs-O2", "sum_list"]);
    assert_has(&out, "compiled with gcc -O2");
    assert_has(&out, "sum_list: score");
    let out = p.run(&["recompile", "structs-O2", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v["compared"].as_u64().unwrap() >= 4, "{out}");
    assert!(v["score"].as_f64().unwrap() > 0.3, "{out}");
    // An object file made elsewhere from the C it writes.
    let dir = std::env::temp_dir().join(format!("rso-recompile-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = dir.join("sum_list.c");
    let o = dir.join("sum_list.o");
    p.run(&[
        "recompile",
        "structs-O2",
        "sum_list",
        "--source",
        c.to_str().unwrap(),
    ]);
    let r = std::process::Command::new("gcc")
        .args(["-c", "-O2", "-w", "-std=gnu17", "-o"])
        .arg(&o)
        .arg(&c)
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let out = p.run(&[
        "recompile",
        "structs-O2",
        "sum_list",
        "--object",
        o.to_str().unwrap(),
    ]);
    assert_has(&out, "on given");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn diff_two_versions() {
    // Two versions (the second stripped): a changed function matched
    // surely and named after the first's; a guess (a function gone,
    // another new, alike) only possible, named only when asked, with a
    // comment that says so.
    let p = Project::new("diffv");
    p.run(&[
        "add",
        "--no-deps",
        &fx("decompile/diff-v1"),
        &fx("decompile/diff-v2"),
    ]);
    let out = p.run(&["diff", "diff-v1", "diff-v2"]);
    assert_has(&out, "(13 sure, 1 possible)");
    assert_has(&out, "possible: not sure enough to carry names over");
    let out = p.run(&["diff", "diff-v1", "diff-v2", "--carry"]);
    assert_has(&out, "carried to diff-v2: 2 names");
    let funcs = p.run(&["functions", "diff-v2"]);
    assert_has(&funcs, " bump");
    assert!(!funcs.contains(" clear"), "{funcs}");
    let out = p.run(&["diff", "diff-v1", "diff-v2", "--carry-possible"]);
    assert_has(&out, "carried to diff-v2: 1 names, 1 comments");
    let funcs = p.run(&["functions", "diff-v2"]);
    assert_has(&funcs, " clear");
}

#[test]
fn diff_two_builds() {
    // A binary against its stripped copy: every function the stripped one
    // has is matched and identical; carrying names names the rest.
    let p = Project::new("diff");
    p.run(&[
        "add",
        "--no-deps",
        &fx("decompile/fnptrs"),
        &fx("decompile/fnptrs-stripped"),
    ]);
    // (The PLT's header, `.plt`, left out: code the linker made.)
    let out = p.run(&["diff", "fnptrs", "fnptrs-stripped", "--ignore-names"]);
    assert_has(
        &out,
        "16 matched (16 sure, 0 possible), 16 identical, 0 changed",
    );
    // (`_fini`, four instructions, is too short to be told by its code.)
    assert_has(&out, "1 only in fnptrs-stripped");
    let json = p.run(&["diff", "fnptrs", "fnptrs-stripped", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["matched"], 17);
    let out = p.run(&["diff", "fnptrs", "fnptrs-stripped", "--carry"]);
    assert_has(&out, "carried to fnptrs-stripped: 3 names");
    let funcs = p.run(&["functions", "fnptrs-stripped"]);
    // (Nothing in `.text` left unnamed.)
    assert!(
        !funcs
            .lines()
            .any(|l| l.contains(".text") && l.contains("sub_")),
        "{funcs}"
    );
}

#[test]
fn rotated_loop_as_while() {
    // gcc turns `while (p) { ... }` round: `if (p) { do { ... } while
    // (p); }`, the same test twice; printed as the `while` it was.
    let out = objdump(&["--decompile=sum_list", &fx("decompile/structs-O2")]);
    assert_has(&out, "while (rax != 0) {");
    assert!(!out.contains("do {"), "{out}");
}

#[test]
fn rotated_loop_over_a_copy_as_while() {
    // guardcopy.c: `while (*name == '/') name++;` after a call: the test
    // reads the parameter, the loop the register it was copied to before
    // (BusyBox's concat_path_file). Still the loop's own first test.
    let out = decompiled("decompile/guardcopy", "join");
    assert_has(&out, "while (*name_2 == '/') {");
    assert!(!out.contains("do {"), "{out}");
    let off = objdump_env(
        &["--decompile=join", &fx("decompile/guardcopy")],
        &[("KIRE_GUARD_COPIES_OFF", "1")],
    );
    assert_has(&off, "do {");
}

#[test]
fn function_pointer_variable_not_read_as_its_first_value() {
    // fnslot.c: `free_impl`, in .data, starts out as my_free and can be
    // set to another (OpenSSL's CRYPTO_free): the test of it and the call
    // through it kept, not folded away as always false.
    let out = decompiled("decompile/fnslot", "my_free");
    assert_has(&out, "== my_free)");
    assert!(out.contains("rax)(p"), "{out}");
    assert!(!out.contains("left out"), "{out}");
    let on = objdump_env(
        &["--decompile=my_free", &fx("decompile/fnslot")],
        &[("KIRE_WRITABLE_CODE_SLOTS", "1")],
    );
    assert_has(&on, "left out");
}

#[test]
fn callers_say_what_a_function_passing_on_takes() {
    // passon.c: ctx_verify jumps on through a pointer with rsi to r8 as
    // they came (OpenSSL's EVP_PKEY_verify): its three callers all set
    // five, so it takes five and passes four of them on.
    let out = decompiled("decompile/passon", "ctx_verify");
    assert_has(&out, "ctx_verify(struct ctx_verify_a1* a1, const char* a2, int64_t a3, const char* a4, int64_t a5)");
    assert_has(&out, "rax)(a1->f_8, a2, a3, a4, a5);");
    let off = objdump_env(
        &["--decompile=ctx_verify", &fx("decompile/passon")],
        &[("KIRE_PASSED_ON_OFF", "1")],
    );
    assert_has(&off, "rax)(a1->f_8);");
}

#[test]
fn register_only_tested_is_no_argument_of_a_pointer_call() {
    // fnslot.c's my_puts (OpenSSL's BIO_puts): `mov r9d, [rbx+0x28]; test
    // r9d, r9d; je; ... call [rax+0x18]` with rdi and rsi set: two
    // arguments, not six with rdx to r8 as they came in.
    let out = decompiled("decompile/fnslot", "my_puts");
    assert_has(&out, "->f_18)(a1, a2);");
    assert_has(&out, "my_puts(struct my_puts_a1* a1, const char* a2)");
    let off = objdump_env(
        &["--decompile=my_puts", &fx("decompile/fnslot")],
        // (Change 401's rule, a register set only to be read on the way,
        // finds it too.)
        &[("KIRE_COMPARED_ARGS_OFF", "1"), ("KIRE_PTR_CALL_USED_REG_OFF", "1")],
    );
    assert_has(&off, "r9d);");
    // freeops.c (OpenSSL's evp_pkey_ctx_free_old_ops): the operation's
    // register, read to make a bit only tested (`rax = 1 << (op - 2); test
    // rax, mask`), is no argument; with it, rdx and rsi were too.
    let out = decompiled("decompile/freeops", "free_ops");
    assert_has(&out, "free_ops(struct free_ops_a1* a1)");
    assert_has(&out, "->f_a0)(rdi_3);");
    let off = objdump_env(&["--decompile=free_ops", &fx("decompile/freeops")], &[("KIRE_COMPARED_THROUGH_OFF", "1")]);
    assert_has(&off, "ecx);");
}

#[test]
fn for_loop_takes_its_first_value() {
    // `esi = 3; for (; esi != n; esi++)`: the first value set just before
    // is the loop's own.
    let out = objdump(&["--decompile=sub_407a48", &fx("decompile/pushes32.exe")]);
    assert_has(&out, "for (i = 3; i != ");
    assert!(!out.contains("for (;"), "{out}");
}

#[test]
fn shared_line_repeated_not_the_tail() {
    // Ways that meet at one line (`*(esi + 8) = eax`) before a longer
    // tail every way comes to: the line repeated, the tail written once
    // (it had been repeated in three arms, each with its own return).
    let out = objdump(&["--decompile=sub_405e72", &fx("decompile/pushes32.exe")]);
    assert_eq!(out.matches("return -1;").count(), 1, "{out}");
    assert_eq!(out.matches("esi->f_4 = var_8;").count(), 1, "{out}");
    assert!(!out.contains("goto "), "{out}");
}

#[test]
fn global_typed_from_a_library_call() {
    // `stat(name, &meta)`: without debug information the global is a
    // `struct stat`, as stat's prototype says, so its members read by name.
    let out = objdump(&["--decompile=apply", &fx("decompile/statglobal")]);
    assert_has(&out, "fchmod(fd, meta.st_mode)");
    assert_has(&out, "fchown(fd, meta.st_uid, meta.st_gid)");
}

#[test]
fn copy_of_a_named_variable_named_after_it() {
    // `fd` copied to rbx to outlive fchmod: the copy is `fd_2`, not `ebx`.
    let out = objdump(&["--decompile=sub_1230", &fx("decompile/copies-stripped")]);
    assert_has(&out, "fd_2 = fd;");
    // (`mode`, kept in a register as it came: the parameter itself since
    // change 519.)
    assert_has(&out, "sub_1210(fd_2, mode)");
    assert!(!out.contains("ebx"), "{out}");
}

#[test]
fn text_separated_by_control_characters() {
    // curl's SASL message: fields between \001s, still text.
    let out = objdump(&["--decompile=sub_1280", &fx("decompile/copies-stripped")]);
    assert_has(
        &out,
        r#""n,a=%s,\001host=%s\001port=%ld\001auth=Bearer %s\001\001""#,
    );
    // malloc's result kept in rbx across the call, then returned: a
    // pointer still.
    assert_has(&out, "void* sub_1280(");
}

#[test]
fn parameter_named_from_what_a_callee_passes_it_to() {
    // `twice(q)` passes q to `opener(p)`, which passes p to open: both
    // `path`, as open's prototype calls it.
    let out = objdump(&["--decompile", &fx("decompile/copies-stripped")]);
    assert_has(&out, "int32_t sub_12e0(const char* path)");
    assert_has(&out, "int32_t sub_1300(const char* path)");
}

#[test]
fn fields_named_from_what_they_are_passed_to() {
    // `write(c->fd, c->data, c->len); close(c->fd);`: the recovered
    // struct's fields named as write's and close's parameters.
    let out = objdump(&["--decompile=sub_1330", &fx("decompile/copies-stripped")]);
    assert_has(&out, "write(a1->fd, a1->buf, ");
    assert_has(&out, "close(a1->fd);");
}

#[test]
fn analysis_from_an_older_kire_made_again() {
    // A project whose analysis an older Kire stored (no analysis
    // version, a summary saying luaD_throw-like functions take what they
    // don't): opened to write, analysed again, and marked current.
    let p = Project::new("old-analysis");
    p.run(&["add", "--no-deps", &fx("decompile/copies-stripped")]);
    let fresh = scalar(&p, "SELECT analysis FROM functions WHERE address = 4912");
    {
        let c = rusqlite::Connection::open(&p.db).unwrap();
        c.execute_batch(
            "DELETE FROM meta WHERE key = 'analysis_version';
             UPDATE functions SET analysis = '{\"args\": 6}' WHERE address = 4912;",
        )
        .unwrap();
    }
    let (_, _, err) = p.try_run(&["export-c", "copies-stripped"]);
    assert_has(&err, "from an older Kire");
    assert_eq!(
        scalar(&p, "SELECT analysis FROM functions WHERE address = 4912"),
        fresh
    );
    assert_ne!(
        scalar(&p, "SELECT value FROM meta WHERE key = 'analysis_version'"),
        ""
    );
}

#[test]
fn ctype_lookups_as_their_macros() {
    // glibc's isalpha and tolower read tables through __ctype_b_loc()
    // and __ctype_tolower_loc(): the macros, not the table reads.
    let out = objdump(&["--decompile", &fx("decompile/ctype-stripped")]);
    assert_has(&out, "isalpha(bl)");
    assert_has(&out, "return tolower(*a1);");
    // `f ? f + 1 : s`, f from strrchr: a pointer returned (it was
    // `int64_t`).
    assert_has(&out, "char* sub_1210(const char* s)");
}

#[test]
fn byte_compared_with_a_character() {
    // `if (c == ' ')` on a char: the character, not 32.
    let out = objdump(&["--decompile=skip_spaces", &fx("decompile/loops2")]);
    assert_has(&out, "(int8_t)eax != ' ' ?");
}

#[test]
fn byte_written_alone_is_no_parameter() {
    // `sete cl; ... test cl, cl`: the rest of rcx is never read, so rcx
    // is no fourth parameter (it was `a4 = a4 & ~0xff | ...`).
    let out = objdump(&["--decompile=skip_spaces", &fx("decompile/loops2")]);
    assert_has(&out, "int32_t skip_spaces(char* a1, int32_t a2)\n");
}

#[test]
fn declared_thiscall_enums_and_variables_by_shown_name() {
    use serde_json::json;
    // A method taking `this` in ecx, its state's field an enum (test 2's
    // zlib loader): `__thiscall` in the project's declarations is kept
    // (it was ignored: a cdecl prototype lost `this`), and the enum's
    // values print as its enumerators, in stores, comparisons and a
    // variable typed by it; get_declarations shows the enumerators (it
    // said `enum enum mode`). A variable is named by the name the code
    // shows it by (`state`); one the code hasn't is refused, not kept.
    let p = Project::new("thiscall");
    p.run(&["add", "--no-deps", &fx("declared/thiscall.exe")]);
    let decls = |proto: &str| {
        format!(
            "enum mode {{ HEAD = 0, FLAGS = 1, TIME = 2, DONE = 13 }};\nstruct state {{ int total; enum mode mode; int count; }};\nstruct loader {{ int pad; struct state *st; }};\n{proto}\n"
        )
    };
    let text = |r: &std::collections::HashMap<i64, serde_json::Value>, i: i64| {
        r[&i]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    // cdecl: `this` not passed: said.
    let r = mcp(
        &p,
        &[],
        &[
            tool(
                1,
                "rename_function",
                json!({ "function_id": "sub_401000", "name": "loader_step" }),
            ),
            tool(
                2,
                "set_declarations",
                json!({ "text": decls("int loader_step(struct loader *self, int n);") }),
            ),
            tool(3, "decompile", json!({ "function_id": "loader_step" })),
        ],
    );
    assert_has(&text(&r, 3), "ecx is read before it is set");
    let r = mcp(
        &p,
        &[],
        &[
            tool(
                1,
                "set_declarations",
                json!({ "text": decls("int __thiscall loader_step(struct loader *self, int n);") }),
            ),
            tool(2, "decompile", json!({ "function_id": "loader_step" })),
            tool(3, "get_declarations", json!({ "binary_id": 1 })),
            tool(
                4,
                "set_variable",
                json!({ "function_id": "loader_step", "var": "st", "name": "s" }),
            ),
            tool(
                5,
                "set_variable",
                json!({ "function_id": "loader_step", "var": "nothere", "name": "x" }),
            ),
            tool(6, "decompile", json!({ "function_id": "loader_step" })),
        ],
    );
    let d = text(&r, 2);
    assert!(!d.contains("ecx is read before"), "{d}");
    for want in [
        "st = self->st;",
        "enum mode mode;",
        "if (mode != TIME) {",
        "st->mode = FLAGS;",
        "st->mode = DONE;",
    ] {
        assert_has(&d, want);
    }
    let g = text(&r, 3);
    assert_has(
        &g,
        "enum mode { HEAD = 0, FLAGS = 1, TIME = 2, DONE = 13 }; /* 4 bytes */",
    );
    assert_has(
        &g,
        "int __thiscall loader_step(struct loader* self, int n);",
    );
    assert!(!g.contains("enum enum"), "{g}");
    assert!(r[&5]["result"]["isError"] == true, "{:?}", r[&5]);
    assert_has(&text(&r, 5), "its variables: ");
    let d = text(&r, 6);
    assert_has(&d, "s = self->st;");
    assert!(!d.contains("no variable"), "{d}");
    assert_eq!(
        scalar(&p, "SELECT group_concat(var) FROM user_variables"),
        "ecx"
    );
}

#[test]
fn overlay_file_offsets_inflated_and_carved() {
    use serde_json::json;
    // sfx.exe carries a header and a zlib-compressed DLL past its image,
    // as test 2's self-extractor did: the overlay is said, bytes are read
    // by file offset, the stream is found, inflated and carved out as a
    // binary of its own.
    let p = Project::new("overlay");
    p.run(&["add", "--no-deps", &fx("overlay/sfx.exe")]);
    let out = p.run(&["file", "sfx.exe", "--scan"]);
    assert_has(
        &out,
        "0x00000818..0x00000b11  overlay (past the image: not loaded)",
    );
    assert_has(&out, "Overlay: 0x2f9 bytes at file offset 0x818");
    assert_has(
        &out,
        "0x00000a10  zlib stream: 2048 bytes inflated from 257, pei-i386 dynamic (i386)",
    );
    let out = p.run(&["file", "sfx.exe", "a00", "--length", "10"]);
    assert_has(&out, "At file offset 0xa00, in overlay");
    assert_has(&out, "00000a00  53 46 58 48 10 0a 00 00");
    let out = p.run(&["file", "sfx.exe", "400", "--length", "4"]);
    assert_has(
        &out,
        "in section .text (address 0x401000), loaded at 401000",
    );
    let r = mcp(
        &p,
        &[],
        &[
            tool(
                1,
                "file_bytes",
                json!({ "binary_id": 1, "offset": "a10", "inflate": "auto", "length": "10" }),
            ),
            tool(
                2,
                "carve",
                json!({ "binary_id": 1, "offset": "a10", "inflate": "zlib" }),
            ),
            tool(3, "binary_info", json!({ "binary_id": 1 })),
            tool(4, "search_symbols", json!({ "query": "helper_twice" })),
        ],
    );
    let t = |i: i64| {
        r[&i]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    assert_has(
        &t(1),
        "inflated (zlib): 2048 bytes from 257 bytes, pei-i386 dynamic (i386)",
    );
    assert_has(&t(1), "00000000  4d 5a");
    assert_has(&t(2), "sfx.exe@a10.inflated.dll");
    assert_has(&t(2), "Added binary ids: [2]");
    assert_has(&t(3), "\"overlay\"");
    assert_has(&t(4), "helper_twice");
    assert!(
        p.dir
            .join("project.carved")
            .join("sfx.exe@a10.inflated.dll")
            .is_file()
    );
}

#[test]
fn sound_resources_give_no_strings() {
    // A WAVE resource whose samples are printable bytes (test 2:
    // MSACCESS's gave 409 garbage strings): no strings; the text
    // resource beside it still gives its own.
    let out = objdump(&["--strings", &fx("media/media.exe")]);
    assert!(!out.contains("sound samples"), "{out}");
    assert_has(
        &out,
        "RT_RCDATA/NOTE/0409  \"A note kept as text in the resources\"",
    );
}

#[test]
fn mcp_capability_tags_and_short_binary_info() {
    use serde_json::json;
    // binary_info gives each capability in a line (it repeated all of
    // `capabilities`); list_functions takes the tag `capabilities` points
    // to (it had none).
    let p = Project::new("captags");
    p.run(&["add", "--no-deps", &fx("decompile/impreg.exe")]);
    let r = mcp(
        &p,
        &[],
        &[
            tool(1, "binary_info", json!({ "binary_id": 1 })),
            tool(
                2,
                "list_functions",
                json!({ "binary_id": 1, "tag": "file-read", "direct": true }),
            ),
            tool(
                3,
                "list_functions",
                json!({ "binary_id": 1, "tag": "no-such-tag" }),
            ),
        ],
    );
    let t = |i: i64| {
        r[&i]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    assert_has(
        &t(1),
        "\"file-read (2 functions, 1 calling its APIs themselves)\"",
    );
    assert!(!t(1).contains("\"apis\""), "{}", t(1));
    assert_has(&t(2), "1 function\n");
    assert_has(&t(2), "sub_4010b0");
    assert!(!t(3).contains("sub_4010b0"), "{}", t(3));
}

#[test]
fn library_folders_kept_in_the_project() {
    use serde_json::json;
    // A binary that isn't installed: the library it needs is elsewhere.
    // A folder given (-L, MCP lib_paths, lib-paths --add) is looked in,
    // and kept for later adds; a folder added later brings in the
    // libraries that weren't found.
    let p = Project::new("libfolders");
    let (bin, libs) = (p.dir.join("bin"), p.dir.join("libs"));
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&libs).unwrap();
    std::fs::copy(fx("rtload/main.exe"), bin.join("main.exe")).unwrap();
    std::fs::copy(fx("rtload/helper.dll"), libs.join("helper.dll")).unwrap();
    let main = bin.join("main.exe");
    let out = p.run(&["add", main.to_str().unwrap()]);
    assert_has(&out, "not found: helper.dll, absent_plugin.dll");
    let out = p.run(&["lib-paths", "--add", libs.to_str().unwrap()]);
    assert_has(&out, "Library folders (looked in before the system's):");
    assert_has(&out, "Libraries not found before, in the folders added:");
    assert_has(&out, "helper.dll (shared-library");
    assert_has(
        &p.run(&["info", "main.exe"]),
        "helper.dll [loaded by name at run time] => ",
    );
    // Kept: added again, it is found at once.
    let out = p.run(&["add", "--again", main.to_str().unwrap()]);
    assert_has(&out, "not found: absent_plugin.dll\n");
    // Through MCP: lib_paths given to add_binaries, and listed.
    let q = Project::new("libfoldersmcp");
    let r = mcp(
        &q,
        &[],
        &[
            tool(
                1,
                "add_binaries",
                json!({ "paths": [main.to_str().unwrap()], "lib_paths": [libs.to_str().unwrap()] }),
            ),
            tool(2, "library_paths", json!({})),
        ],
    );
    let t = |i: i64| {
        r[&i]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    assert_has(&t(1), "helper.dll (shared-library");
    assert_has(&t(2), &libs.display().to_string());
}

#[test]
fn window_procedures_read_as_event_handlers() {
    // The window procedure, set in WNDCLASSEXW.lpfnWndProc (no call
    // passes it), is a callback with the window procedure's prototype; a
    // window or dialog procedure's message is by name; Windows callbacks'
    // parameters are named as the SDK names them.
    let out = objdump(&["--decompile", &fx("gui/gui.exe")]);
    for want in [
        "LRESULT sub_401140(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam)",
        // (MSVC's tests of the message, one after another, are the
        // source's `switch` again: change 1049.)
        "    switch (msg) {\n    case WM_DESTROY:\n",
        "    case WM_COMMAND:\n",
        "    case WM_TIMER:\n",
        "INT_PTR sub_4012b0(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam)",
        "if (msg != WM_INITDIALOG) {",
        "void sub_401220(HWND hwnd, UINT msg, UINT_PTR id, DWORD time)",
        "+= id;",
        // Resource ids by what they are: the menu items the commands
        // are, the dialog and the string loaded.
        "case 1003: /* menu \"&Help > &About...\" */\n",
        "case 1001: /* menu \"&File > &Open...\" */\n",
        "101 /* dialog \"About GUI test\" */, hwnd, sub_4012b0, 0);",
        "2001 /* \"Open which database?\" */, text, 64);",
    ] {
        assert_has(&out, want);
    }
}

#[test]
fn event_map_of_a_gui_program() {
    use serde_json::json;
    // The way into "what happens when I click X?": each window class and
    // dialog with what handles its messages and commands (the menu item
    // or control each is, the calls it makes), and the other callbacks
    // with where they are registered.
    let p = Project::new("events");
    p.run(&["add", "--no-deps", &fx("gui/gui.exe")]);
    let out = p.run(&["events", "gui.exe"]);
    for want in [
        "Window class \"GuiTest\": sub_401140 (registered in entry)",
        "  WM_COMMAND (line ",
        "    1003 menu \"&Help > &About...\" (line ",
        "): DialogBoxParamW\n",
        "    1002 menu \"&File > E&xit\" (line ",
        "): PostQuitMessage\n",
        "    1001 menu \"&File > &Open...\" (line ",
        "): LoadStringW, MessageBoxW\n",
        "  WM_PAINT (line ",
        "): MessageBoxA\n",
        "  other messages: DefWindowProcW",
        "Dialog 101 \"About GUI test\": sub_4012b0 (registered in sub_401140)",
        "  WM_INITDIALOG (line ",
        "): EndDialog\n",
        "timer (timer 7, every 1000 ms): sub_401220 (SetTimer in entry)",
        "thread: sub_401230 (CreateThread in entry)",
        "EnumWindows callback: sub_4012f0 (EnumWindows in sub_401230)",
    ] {
        assert_has(&out, want);
    }
    let r = mcp(&p, &[], &[tool(1, "event_map", json!({ "binary_id": 1 }))]);
    let t = r[&1]["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(t.contains("Dialog 101 \"About GUI test\""), "{t}");
    // A program without such callbacks says so.
    let q = Project::new("noevents");
    q.run(&["add", "--no-deps", &fx("decompile/impreg.exe")]);
    assert_has(&q.run(&["events", "impreg.exe"]), "No window procedures");
}

#[test]
fn subclassed_window_procedure() {
    // SetWindowLongA(hwnd, GWL_WNDPROC, proc): the value is a number to
    // the prototype, yet proc is found, is a window procedure with its
    // messages by name, and the event map lists it.
    let out = objdump(&["--decompile", &fx("subclass/subclass.exe")]);
    assert_has(
        &out,
        "LRESULT sub_401020(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam)",
    );
    assert_has(&out, "if (msg != WM_CHAR || wparam != 27) {");
    let p = Project::new("subclass");
    p.run(&["add", "--no-deps", &fx("subclass/subclass.exe")]);
    let ev = p.run(&["events", "subclass.exe"]);
    assert_has(&ev, "Subclassed window: sub_401020 (registered in entry)");
    assert_has(&ev, "  WM_CHAR (line ");
    assert_has(&ev, "): MessageBeep\n");
    assert_has(&ev, "  other messages: CallWindowProcA");
}

#[test]
fn resource_ids_from_a_loaded_resource_dll() {
    // main.exe keeps its UI text in uires.dll, which it loads by name:
    // string 3001 is the DLL's (Access 97 and MSAIN800.DLL).
    let p = Project::new("resdll");
    p.run(&["add", &fx("resdll/main.exe")]);
    let r = mcp(
        &p,
        &[],
        &[tool(
            1,
            "decompile",
            serde_json::json!({ "function_id": "entry" }),
        )],
    );
    let t = r[&1]["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        t.contains("LoadStringW(module, 3001 /* \"Welcome to the resource DLL\" */, text, 128);"),
        "{t}"
    );
}

#[test]
fn callbacks_named_for_what_registers_them() {
    use serde_json::json;
    let p = Project::new("cbnames");
    p.run(&["add", "--no-deps", &fx("gui/gui.exe")]);
    let out = p.run(&["events", "gui.exe", "--name"]);
    for want in [
        "401140: sub_401140 named GuiTest_WndProc",
        "401220: sub_401220 named TimerProc_7",
        "401230: sub_401230 named ThreadProc",
        "4012b0: sub_4012b0 named AboutGUITest_DlgProc",
        "4012f0: sub_4012f0 named EnumWindowsProc",
        "Dialog 101 \"About GUI test\": AboutGUITest_DlgProc (registered in GuiTest_WndProc)",
    ] {
        assert_has(&out, want);
    }
    // Named ones are left alone.
    let r = mcp(
        &p,
        &[],
        &[tool(1, "name_callbacks", json!({ "binary_id": 1 }))],
    );
    let t = r[&1]["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(t.contains("No callback without a name"), "{t}");
}

#[test]
fn names_guessed_from_a_table_of_names_and_functions() {
    // `{"alpha", alpha}, {"beta", beta}, ...` (Lua's `luaL_Reg`) in a
    // stripped position-independent program, the pointers relocated: each
    // function named from its record, not the next one's (change 520).
    let p = Project::new("nametable");
    p.run(&["add", "--no-deps", &fx("decompile/nametable")]);
    let funcs = p.run(&["functions", "nametable", "guess_"]);
    for want in ["11b0     5  .text    unwind        0        0  guess_alpha", "guess_beta", "guess_gamma", "guess_delta"] {
        assert_has(&funcs, want);
    }
    let c = rusqlite::Connection::open(&p.db).unwrap();
    let from: String = c
        .query_row("SELECT text FROM comments WHERE text LIKE '%alpha%'", [], |r| r.get(0))
        .unwrap();
    assert_has(&from, "a table of names and functions has it as \"alpha\"");
}

#[test]
fn names_guessed_for_a_stripped_program() {
    use serde_json::json;
    // mingw/guessnames.c, stripped: load_settings's message starts with
    // its own name (`"load_settings(): no path given"`), close_it is a
    // wrapper of CloseHandle (named as a wrapper, in the OS's style: the
    // binary has no names of its own), report_failure's message names a
    // call it makes (`"CreateFileA() failed: %lu"`): no evidence of its
    // own name.
    // (`add` guesses them itself since change 520: `--no-guess-names` here,
    // and a second project without it, below.)
    let p = Project::new("guessnames");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("mingw/guessnames.exe")]);
    let out = p.run(&["guess-names", "guessnames.exe"]);
    for want in [
        "named guess_load_settings (its message \"load_settings(): no path given\" starts with load_settings())",
        "named guess_CloseHandleWrapper (its one call is to CloseHandle: a wrapper)",
    ] {
        assert_has(&out, want);
    }
    assert!(!out.contains("CreateFile"), "{out}");
    // The project keeps what it was guessed from.
    let funcs = p.run(&["functions", "guessnames.exe", "guess_load"]);
    assert_has(&funcs, "guess_load_settings");
    let r = mcp(
        &p,
        &[],
        &[
            tool(1, "guess_names", json!({ "binary_id": 1 })),
            tool(2, "sql", json!({ "query": "SELECT text FROM comments WHERE text LIKE 'Name guessed: its message%'" })),
        ],
    );
    let t = r[&1]["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(t.contains("No function to name by a guess"), "{t}");
    let t = r[&2]["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(t.contains("starts with load_settings()"), "{t}");
    // A guess ranks below every other name: one given to a function with a
    // symbol (here: the guessed one given a symbol by hand) is not shown.
    {
        let c = rusqlite::Connection::open(&p.db).unwrap();
        c.execute(
            "UPDATE functions SET matched_name = 'loadSettings' WHERE address = \
             (SELECT address FROM user_names WHERE name = 'guess_load_settings')",
            [],
        )
        .unwrap();
    }
    let funcs = p.run(&["functions", "guessnames.exe", "load"]);
    assert_has(&funcs, "loadSettings");
    assert!(!funcs.contains("guess_load_settings"), "{funcs}");
    // `add` guesses them by default (change 520).
    let q = Project::new("guessnames-add");
    let added = q.run(&["add", "--no-deps", &fx("mingw/guessnames.exe")]);
    assert_has(&added, "functions named by a guess (`guess_`)");
    let funcs = q.run(&["functions", "guessnames.exe", "guess_"]);
    assert_has(&funcs, "guess_load_settings");
    assert_has(&funcs, "guess_CloseHandleWrapper");
}

#[test]
fn callbacks_in_the_call_graph() {
    use serde_json::json;
    // A callback whose address a function takes is under it in the call
    // graph with the library function it is given to (the window
    // procedure through WNDCLASSEXW, three calls before RegisterClassExW).
    let p = Project::new("cbgraph");
    p.run(&["add", "--no-deps", &fx("gui/gui.exe")]);
    let out = p.run(&["calls", "gui.exe", "entry", "--depth", "1"]);
    for want in [
        "  sub_401140 (callback for RegisterClassExW)\n",
        "  sub_401220 (callback for SetTimer)\n",
        "  sub_401230 (callback for CreateThread)\n",
    ] {
        assert_has(&out, want);
    }
    let out = p.run(&["calls", "gui.exe", "sub_401140", "--depth", "1"]);
    assert_has(
        &out,
        "Called by:\n  entry (callback for RegisterClassExW)\n",
    );
    assert_has(&out, "  sub_4012b0 (callback for DialogBoxParamW)\n");
    let r = mcp(
        &p,
        &[],
        &[tool(
            1,
            "call_graph",
            json!({ "function_id": "sub_401220", "up": 1, "down": 1 }),
        )],
    );
    let t = r[&1]["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(t.contains("entry (callback for SetTimer)"), "{t}");
}

#[test]
fn message_tested_by_a_chain_of_subtractions() {
    // MSVC's sparse switch, `sub eax, 0x86; je; sub eax, 0x8a; je; dec
    // eax; jne` (Access 97's dialog procedures): the message compared, so
    // the procedure reads as event handlers and the event map has them.
    let out = objdump(&["--decompile", &fx("dlgchain/dlgchain.exe")]);
    for want in [
        "if (msg == WM_NCACTIVATE) {",
        "if (msg == WM_INITDIALOG) {",
        "if (msg == WM_COMMAND) {",
        // A typed parameter's low bytes: a cast (LOWORD). The ids two
        // dialogs have with two texts: named from the dialog passed with
        // the procedure to DialogBoxParamA (101).
        "if ((uint16_t)wparam == 1 /* control \"OK\" */) {",
        "if ((uint16_t)wparam == 2 /* control \"Cancel\" */) {",
    ] {
        assert_has(&out, want);
    }
    assert!(!out.contains("msg - 134"), "{out}");
    let p = Project::new("dlgchain");
    p.run(&["add", "--no-deps", &fx("dlgchain/dlgchain.exe")]);
    let out = p.run(&["events", "dlgchain.exe"]);
    for want in [
        "Dialog 101 \"Open\": sub_401060 (registered in entry)",
        "  WM_NCACTIVATE (line ",
        "  WM_INITDIALOG (line ",
        "  WM_COMMAND (line ",
        // (In the event map, the dialog's own controls.)
        "    1 control \"OK\" (line ",
        "    2 control \"Cancel\" (line ",
    ] {
        assert_has(&out, want);
    }
}

/// The analysis version, as `--version` says it.
fn analysis_version() -> String {
    let out = objdump(&["--version"]);
    let first = out.lines().next().unwrap_or("").to_string();
    first.rsplit_once(", analysis ").expect(&first).1.to_string()
}

#[test]
fn version_names_the_analysis_and_the_commit() {
    // `kire 2026.12.12 (72c565f, 2026-12-12 22:10), analysis 220`: the
    // release's date (change 802; `.2` for a second one that day), the
    // commit built, the analysis version (a project another analysed is
    // analysed again).
    let out = objdump(&["--version"]);
    let first = out.lines().next().unwrap_or("");
    let v = first.strip_prefix("kire ").expect(first);
    let (date, rest) = v.split_once(' ').expect(first);
    let parts: Vec<&str> = date.split('.').collect();
    assert!(
        matches!(parts.len(), 3 | 4)
            && parts[0].len() == 4
            && parts[1].len() == 2
            && parts[2].len() == 2
            && parts.iter().all(|p| p.parse::<u32>().is_ok()),
        "{first}"
    );
    let (build, analysis) = rest.rsplit_once(", analysis ").expect(first);
    assert!(build.starts_with('(') && build.ends_with(')'), "{first}");
    assert!(analysis.parse::<u32>().is_ok(), "{first}");
}

#[test]
fn what_reading_msaccess_met() {
    // `repe cmpsb` as memcmp; CreateProcessA's structs; a literal kept in
    // the code section copied 4 bytes at a time as a strcpy; __fastcall's
    // registers as parameters.
    let out = objdump(&["--decompile", &fx("win32bits/win32bits.exe")]);
    for want in [
        "return memcmp(a1, \"Standard Jet DB\", 16) == 0;",
        "STARTUPINFOA startup;",
        "PROCESS_INFORMATION info;",
        "startup.cb = 68;",
        "if (CreateProcessA(0, name, 0, 0, 0, 0, 0, 0, &startup, &info) != 0) {",
        "CloseHandle(info.hThread);",
        "int32_t sub_4011c0(int32_t a1, int32_t a2, int32_t a3)",
        // MSVC's __fastcall keeping ecx and edx in the frame, two more
        // arguments on the stack.
        "int32_t sub_401010(int32_t a1, LPCSTR a2, int32_t a3, int32_t* a4)",
        "var_c = a2;",
    ] {
        assert_has(&out, want);
    }
    // (The copy: in `relaunch`, a literal clang put in .rdata; in
    // `quit_len` and `fast_store` (`movsd` three times) one in the code
    // section.)
    assert_eq!(
        out.matches("strcpy(dst, \"[ShellQuit]\");").count(),
        3,
        "{out}"
    );
    assert!(!out.contains("repe cmpsb"), "{out}");
}

#[test]
fn stripped_mingw_program_functions() {
    // Words near the top of the address space (the CRT's -1s) asked about
    // as addresses: none wraps round into a section.
    let out = objdump(&["--functions", &fx("mingw/hello-stripped.exe")]);
    assert!(out.contains("Functions: "), "{out}");
}

#[test]
fn table_of_records_in_the_code_section() {
    // datacode/switches.c: a switch table kept in the code section, as
    // Access 97's (12-byte records: a name's address, a kind, a handler's
    // address or 0), its names there too, no relocations. The handlers
    // are functions; the names are strings, used by the table; the data
    // view reads the records' pointers.
    let exe = fx("datacode/switches.exe");
    let out = objdump(&["--decompile", &exe]);
    assert_has(&out, "g_403000 |= 1;");
    assert_has(&out, "g_403000 |= 2;");
    let off = objdump_env(&["--functions", &exe], &[("KIRE_CODE_DATA_OFF", "1")]);
    assert!(!off.contains("00401010"), "{off}");
    let p = Project::new("switches");
    p.run(&["add", "--no-deps", &exe]);
    let out = p.run(&["strings", "--binary", "switches.exe", "X"]);
    assert!(out.contains("401074 (data)"), "{out}");
    let out = p.run(&[
        "sql",
        "SELECT text FROM strings WHERE section = '.text' ORDER BY address",
    ]);
    for name in ["USER", "RO", "X", "EXCL", "CMD"] {
        assert!(out.lines().any(|l| l.trim() == name), "{out}");
    }
    let out = p.run(&["data", "switches.exe", "401040", "--rows", "30"]);
    assert_has(&out, "pointer 0x401040 -> \"USER\"");
    assert_has(&out, "pointer 0x40104c -> \"X\"");
    assert_has(&out, "pointer 0x401000 -> sub_401000");
}

#[test]
fn records_in_the_code_section_not_functions() {
    // Access 97 keeps data among its code: a record whose address a table
    // in the data holds (two function pointers, masks, names: a dialog
    // template's among them) and one whose numbers decode as `inc edi;
    // add [eax], eax; add al, bh; push ds`, its address pushed. Neither
    // starts a function; the template's name is a string.
    let exe = fx("datacode/datacode.exe");
    let out = objdump(&["--functions", &exe]);
    // (The record's two function pointers, on_ok and on_cancel, are
    // functions: 265.)
    assert!(out.contains("Functions: 6 "), "{out}");
    assert!(out.contains("00401000"), "{out}");
    assert!(out.contains("00401010"), "{out}");
    for at in ["004010b0", "004010e0"] {
        assert!(!out.contains(at), "{out}");
    }
    let out = objdump(&["--decompile", &exe]);
    assert_has(
        &out,
        "CreateDialogParamA(0, \"OPENDLG\", 0, sub_401080, 0);",
    );
    let p = Project::new("datacode");
    p.run(&["add", "--no-deps", &exe]);
    let out = p.run(&["events", "datacode.exe"]);
    assert_has(&out, "Dialog \"OPENDLG\": sub_401080 (registered in entry)");
}

#[test]
fn msvc_gui_program_followed() {
    use serde_json::json;
    // NEXT item 2's finish line: a GUI program built with MSVC (x86,
    // /O2, its C library linked in; no symbols) has every callback found
    // and named for what registers it, and its event map gives each menu
    // item's handler and each dialog's buttons. The window procedure is
    // reached only through `wc.lpfnWndProc` (with `LoadCursorA` called
    // between it and `RegisterClassA`); the commands are a jump table on
    // `LOWORD(wparam) - 1001`; the dialog procedure, shared by two
    // dialogs, tests its buttons by a chain of subtractions.
    let exe = fx("msvcgui/msvcgui.exe");
    let out = objdump(&["--decompile", &exe]);
    for want in [
        // Stack buffers typed from what they are passed to: with their
        // size (`LoadStringA(..., text, 64)`), as a struct (`BeginPaint`),
        // and written without a size, up to the next thing on the stack
        // (`wsprintfA`). (MSVC keeps WM_PAINT's PAINTSTRUCT where another
        // case's 128 characters are.)
        "char text[64];                  // [sp-0x44]",
        "char buffer[64];                // [sp-0xc4]",
        "PAINTSTRUCT paint;              // [sp-0x84]",
        "dc = BeginPaint(hwnd, &paint);",
        // Globals nothing names, after their address: the instance handle,
        // the name a dialog fills in.
        "g_415918 = module;",
        "GetDlgItemTextA(hwnd, 201, &g_415920, 64);",
        // (The low word, unsigned as `LOWORD` gives it, not widened.)
        "switch ((uint16_t)wparam) {",
        "if ((uint16_t)wparam == 1 /* IDOK */) {",
        "if (file != INVALID_HANDLE_VALUE) {",
        "case 1001: /* menu \"&File > &Open...\" */",
        "case 1005: /* menu \"&Tools > &Count windows\" */",
        "case WM_USER + 1:",
        // (The dialog procedure of both dialogs: id 1 is "OK" in one,
        // "Open" in the other; 2 is "Cancel" in both.)
        "== 1 /* IDOK */) {",
        "== 2 /* control \"Cancel\" */) {",
        // WM_CREATE's end, which MSVC shares with a command's and places
        // after the switch, reached from no other case: in the case.
        "SetTimer(hwnd, 7, 1000, sub_401430);\n        CloseHandle(CreateThread(0, 0, sub_401460, hwnd, 0, 0));",
        // The stack cookie check (its failure path ends the process with
        // TerminateProcess(GetCurrentProcess(), ...)) keeps the result.
        "result = DefWindowProcA(hwnd, msg, wparam, lparam);",
    ] {
        assert_has(&out, want);
    }
    assert!(!out.contains("return TerminateProcess("), "{out}");
    let p = Project::new("msvcgui");
    p.run(&["add", "--no-deps", &exe]);
    let out = p.run(&["events", "msvcgui.exe", "--name"]);
    for want in [
        "4011f0: sub_4011f0 named MsvcGui_WndProc",
        "401430: sub_401430 named TimerProc_7",
        "401150: sub_401150 named OpenByName_DlgProc",
        "401460: sub_401460 named ThreadProc",
        "4011d0: sub_4011d0 named EnumWindowsProc",
        "Window class \"MsvcGui\": MsvcGui_WndProc (registered in WinMain)",
        "): SetTimer, CloseHandle, CreateThread\n",
        "    1001 menu \"&File > &Open...\" (line ",
        "): DialogBoxParamA\n",
        "    1002 menu \"&File > &Save\" (line ",
        "    1003 menu \"&File > E&xit\" (line ",
        "): DestroyWindow\n",
        "    1004 menu \"&Help > &About...\" (line ",
        "    1005 menu \"&Tools > &Count windows\" (line ",
        "  WM_USER + 1 (line ",
        "Dialog 102 \"Open by name\": OpenByName_DlgProc (registered in MsvcGui_WndProc)",
        "Dialog 101 \"About MSVC GUI\": OpenByName_DlgProc (registered in MsvcGui_WndProc)",
        "    1 control \"Open\" (line ",
        "    1 control \"OK\" (line ",
        "    2 control \"Cancel\" (line ",
        "  timer (timer 7, every 1000 ms): TimerProc_7 (SetTimer in MsvcGui_WndProc)",
        "  thread: ThreadProc (CreateThread in MsvcGui_WndProc, 2 times)",
        "  EnumWindows callback: EnumWindowsProc (EnumWindows in ThreadProc)",
    ] {
        assert_has(&out, want);
    }
    let out = p.run(&["calls", "msvcgui.exe", "WinMain", "--depth", "1"]);
    assert_has(&out, "  MsvcGui_WndProc (callback for RegisterClassA)\n");
    let r = mcp(&p, &[], &[tool(1, "event_map", json!({ "binary_id": 1 }))]);
    let t = r[&1]["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(t.contains("1005 menu \"&Tools > &Count windows\""), "{t}");
}

#[test]
fn window_class_named_from_its_callers() {
    // A class registered by a function given its name (`wc.lpszClassName
    // = a2`): named from the strings its callers pass.
    let p = Project::new("wndclass");
    p.run(&["add", "--no-deps", &fx("wndclass/wndclass.exe")]);
    let out = p.run(&["events", "wndclass.exe"]);
    assert_has(
        &out,
        "Window class \"PaneClass\" / \"ToolClass\": sub_401070 (registered in sub_401000)",
    );
    assert_has(&out, "  WM_PAINT (line ");
    // Its keys, as commands are.
    assert_has(&out, "  WM_KEYDOWN (line ");
    assert_has(&out, "    VK_ESCAPE (line ");
    assert_has(&out, "    VK_F1 (line ");
    assert_has(&out, "): MessageBeep\n");
}

#[test]
fn imports_called_through_a_register() {
    use serde_json::json;
    // MSVC x86 /O2 keeps an import it calls more than once in a
    // callee-saved register (`mov esi, [__imp__CreateFileW@28]` ... `call
    // esi`): named calls, not the slot's bytes in the file (the name's RVA,
    // here text: "*I") nor a cast of a variable.
    let out = objdump(&["--decompile", &fx("decompile/impreg.exe")]);
    for want in [
        "file = CreateFileW(name, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);",
        "if (ReadFile(file, buf, 1024, &read, 0) != 0) {",
        "CreateEventW(0, 1, 0, 0);",
        "CloseHandle(eax);",
    ] {
        assert_has(&out, want);
    }
    for bad in ["0x492a", "0x4952", "0x4960", "int64_t (*)()"] {
        assert!(!out.contains(bad), "{bad} in:\n{out}");
    }
    // In the project: the calls through registers are calls of the import
    // (13 sites, 6 of them `call reg`); the disassembly says which import
    // a slot holds, also at `call esi`; import_callers lists the callers
    // and call_graph points there.
    let p = Project::new("impreg");
    p.run(&["add", "--no-deps", &fx("decompile/impreg.exe")]);
    assert_eq!(
        scalar(
            &p,
            "SELECT COUNT(*) FROM calls WHERE import_name IS NOT NULL"
        ),
        "13"
    );
    let text = p.run(&["import-callers", "CreateFile"]);
    assert_has(
        &text,
        "calls KERNEL32.dll!CreateFileW: 2 sites in 1 function",
    );
    assert_has(&text, "(id 3, 4010b0): 4010d4, 401101");
    let r = mcp(
        &p,
        &[],
        &[
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } } }),
            tool(2, "import_callers", json!({ "name": "*Handle" })),
            tool(3, "call_graph", json!({ "function_id": "CloseHandle" })),
            tool(
                4,
                "search_code",
                json!({ "binary_id": 1, "query": "call*ReadFile" }),
            ),
        ],
    );
    let t = |i: i64| {
        r[&i]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    assert_has(
        &t(2),
        "calls KERNEL32.dll!CloseHandle: 4 sites in 2 functions",
    );
    assert_has(
        &t(3),
        "it is an import called from 4 places (import_callers lists them)",
    );
    assert_has(&t(4), "call   ebx  ; KERNEL32.dll!ReadFile");
    assert_has(&t(4), "2 lines matching");
}

#[test]
fn finds_callbacks_init_tables_and_not_strings() {
    // A small Windows GUI program, functions packed so only how they are
    // used shows the callbacks are code.
    let p = Project::new("gui");
    p.run(&["add", "--no-deps", &fx("gui/gui.exe")]);
    let at = |a: u64| -> bool {
        scalar(
            &p,
            &format!("SELECT COUNT(*) FROM functions WHERE address = {a}"),
        ) != "0"
    };
    // The callbacks passed to APIs are functions: the window procedure
    // (through the WNDCLASS struct), the timer, the thread.
    let out = objdump(&["--decompile=entry", &fx("gui/gui.exe")]);
    assert_has(&out, "wc.lpfnWndProc = sub_401140;");
    assert_has(&out, ", sub_401220);"); // SetTimer's callback
    assert_has(&out, "CreateThread(0, 0, sub_401230, 1, 0, 0);");
    // And the window procedure, found the same way, decompiles.
    assert_has(
        &objdump(&["--decompile=0x401140", &fx("gui/gui.exe")]),
        "DefWindowProcW(hwnd, msg, wparam, lparam)",
    );
    // The callbacks and the init functions of the pointer table in .text
    // are found.
    for a in [0x401140, 0x401220, 0x401230, 0x401250, 0x4012a0] {
        assert!(at(a), "{a:x} not found");
    }
    // The strings kept in .text (as Office 97 keeps them) aren't functions.
    assert!(!at(0x401340), "text taken for a function");
}

#[test]
fn basic_block_reordered_chunks_joined() {
    // A hand-written function split into chunks joined by jumps, with
    // called functions between them (Office 97's BBT layout). Decompiled,
    // the chunks are one function, not tail calls to the chunks.
    let out = objdump(&["--decompile=0x401000", &fx("bbt/bbt.exe")]);
    // (ecx kept in the frame and read from there: a parameter.)
    assert_has(&out, "void sub_401000(int32_t a1)");
    assert_has(&out, "if (a1 > 10) {");
    assert_has(&out, "var_c = a1 + 100;");
    assert_has(&out, "var_c = -a1;");
    assert_has(&out, "g_402000 = var_c + 5;");
    // No tail calls to the chunks.
    assert!(!out.contains("sub_401022"), "chunk left as a call:\n{out}");
    assert!(!out.contains("sub_401034"), "chunk left as a call:\n{out}");
    // The switch restores the old behaviour (the chunks as tail calls).
    let off = objdump_env(
        &["--decompile=0x401000", &fx("bbt/bbt.exe")],
        &[("KIRE_BBT_CHUNKS_OFF", "1")],
    );
    assert!(
        off.contains("sub_401022") || off.contains("sub_401034"),
        "switch had no effect:\n{off}"
    );
    // A called function between the chunks stays its own function.
    assert_has(
        &objdump(&["--decompile=0x401015", &fx("bbt/bbt.exe")]),
        "sub_401015",
    );
    // A hot path cut where its cold chunk jumps back in (the finder took
    // the jump's target for a function): the pieces that run into each
    // other joined, with the cold chunk.
    let out = objdump(&["--decompile=0x40104d", &fx("bbt/bbt.exe")]);
    assert_has(&out, "if (a1 == 0) {");
    assert_has(&out, "var_8 = 42;");
    assert_has(&out, "g_402004 = var_8 + 1;");
    assert!(!out.contains("falls through"), "{out}");
    // A function whose result is set only in a piece it falls into, that
    // a far chunk jumps back to (MSACCESS's `_setjmp3`): the result kept,
    // and read by its caller.
    let out = objdump(&["--decompile=0x4010bb", &fx("bbt/bbt.exe")]);
    assert_has(&out, "int32_t sub_4010bb(");
    assert_has(&out, "return 0;");
    let out = objdump(&["--decompile=0x4010e3", &fx("bbt/bbt.exe")]);
    assert_has(&out, "if (sub_4010bb(&var_14, 0) == 0) {");
    // The same when the project's analysis is run again (`db analyze`, as
    // after a change or a new Kire): the far chunk is still a piece
    // of the function, not a tail call, so its store (`a1->f_4 = -1`) is
    // seen; MSACCESS's `_setjmp3` lost its result that way.
    let q = Project::new("bbt-again");
    q.run(&["add", "--no-deps", &fx("bbt/bbt.exe")]);
    q.run(&["analyze", "bbt.exe"]);
    let c = q.run(&["export-c", "bbt.exe"]);
    assert_has(
        &c,
        "struct sub_4010bb_a1 {\n    int32_t f_0;\n    int32_t f_4;\n",
    );
    assert_has(&c, "if (sub_4010bb(&var_14, 0) == 0) {");
    // Asked for alone, the piece is shown as the whole function, from its
    // entry, where it starts said.
    let p = Project::new("bbt");
    p.run(&["add", "--no-deps", &fx("bbt/bbt.exe")]);
    // The pieces found as functions are marked so, and their calls and
    // jumps are the whole function's: its call graph from a piece, with
    // no jumps to its own pieces.
    let list = p.run(&["functions", "bbt.exe"]);
    assert_has(&list, "sub_401022  (piece of sub_401000)");
    assert_has(&list, "sub_40103e  (piece of sub_401000)");
    assert_has(&list, "sub_40105b  (piece of sub_40104d)");
    assert!(!list.contains("sub_401015  (piece"), "{list}");
    assert_eq!(
        scalar(
            &p,
            "SELECT COUNT(*) FROM calls WHERE caller_id = (SELECT id FROM functions WHERE address = 0x401022)"
        ),
        "0"
    );
    let g = p.run(&["calls", "bbt.exe", "0x401022"]);
    assert!(!g.contains("sub_40103e"), "{g}");
    let off = Project::new("bbt-pieces-off");
    let (ok, _, err) = off.try_run_env(
        &["add", "--no-deps", &fx("bbt/bbt.exe")],
        &[("KIRE_PIECES_OFF", "1")],
    );
    assert!(ok, "{err}");
    assert!(!off.run(&["functions", "bbt.exe"]).contains("piece of"));
    let r = mcp(
        &p,
        &[],
        &[
            serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } } }),
            tool(
                2,
                "decompile",
                serde_json::json!({ "function_id": "0x40105b" }),
            ),
        ],
    );
    let t = r[&2]["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert_has(
        &t,
        "sub_40105b at 0x40105b is a piece of sub_40104d at 0x40104d",
    );
    assert_has(&t, "g_402004 = var_8 + 1;");
    // Named by hand, the function and its pieces after it (`guard_2`, as
    // test 2 named MSACCESS's startup pieces): still joined; a piece
    // named otherwise is a function of its own.
    let r = mcp(
        &p,
        &[],
        &[
            serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } } }),
            tool(
                2,
                "rename_functions",
                serde_json::json!({ "functions": [
                    { "function_id": "0x40104d", "name": "guard" },
                    { "function_id": "0x40105b", "name": "guard_2" },
                ] }),
            ),
            tool(
                3,
                "decompile",
                serde_json::json!({ "function_id": "guard_2" }),
            ),
            tool(
                4,
                "decompile",
                serde_json::json!({ "function_id": "guard" }),
            ),
        ],
    );
    let text = |i: i64| {
        r[&i]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    assert_has(
        &text(3),
        "guard_2 at 0x40105b is a piece of guard at 0x40104d",
    );
    assert_has(&text(4), "g_402004 = var_8 + 1;");
    assert!(!text(4).contains("guard_2("), "{}", text(4));
}

#[test]
fn code_and_data_defined_by_hand() {
    use serde_json::json;
    // The binary added (its bytes kept in the project), then its file gone
    // (as test 2's sample added from WSL): what is said about its code
    // still takes, from the copy kept.
    let p = Project::new("define");
    let exe = p.dir.join("gui.exe");
    std::fs::copy(fx("gui/gui.exe"), &exe).unwrap();
    p.run(&["add", "--no-deps", exe.to_str().unwrap()]);
    std::fs::remove_file(&exe).unwrap();
    let at = |a: u64| -> String {
        scalar(
            &p,
            &format!("SELECT COALESCE(MAX(sources), '') FROM functions WHERE address = {a}"),
        )
    };
    assert_eq!(at(0x4012a0), "call");
    let kept = || -> i64 {
        scalar(
            &p,
            "SELECT COUNT(*) FROM code_cache WHERE kind = 'decompile'",
        )
        .parse()
        .unwrap()
    };
    let k0 = kept();
    // Data where a function was found: none starts there now.
    let out = p.run(&["define", "gui.exe", "4012a0", "--data", "4012b0"]);
    assert_has(&out, "4012a0..4012b0 is data");
    assert_has(&out, "no longer functions there: 4012a0");
    assert_eq!(at(0x4012a0), "");
    // The kept code of the functions found as they were stays (that of
    // 4012a0's callers doesn't).
    let k1 = kept();
    assert!(k1 > k0 / 2 && k1 < k0, "{k1} of {k0} kept");
    // A function where none was: from the user, and the one it was inside
    // ends there.
    let out = p.run(&["define", "gui.exe", "401170"]);
    assert_has(&out, "a function starts at 401170");
    assert_eq!(at(0x401170), "user");
    // (wnd_proc, at 401140, measured to its last instruction before 401170.)
    let size: u64 = scalar(&p, "SELECT size FROM functions WHERE address = 4198720")
        .parse()
        .unwrap();
    assert!(size > 0 && 0x401140 + size <= 0x401170, "size {size}");
    // Listed, and in the annotations.
    let list = p.run(&["define", "gui.exe"]);
    assert_has(&list, "401170: a function starts here");
    assert_has(&list, "4012a0..4012b0: data");
    assert_has(&p.run(&["annotations"]), "4012a0..4012b0: data");
    // Checked: not in code, the data's end before its start.
    let (ok, _, err) = p.try_run(&["define", "gui.exe", "403000"]);
    assert!(!ok && err.contains("isn't code"), "{err}");
    let (ok, _, err) = p.try_run(&["define", "gui.exe", "401300", "--data", "401200"]);
    assert!(!ok && err.contains("must end after"), "{err}");
    // Through MCP: listed, then taken back.
    let r = mcp(
        &p,
        &[],
        &[
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } } }),
            tool(2, "define_code", json!({ "binary_id": 1 })),
            tool(
                3,
                "define_code",
                json!({ "binary_id": 1, "address": "4012a0", "remove": true }),
            ),
        ],
    );
    let t = |i: i64| {
        r[&i]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    assert_has(&t(2), "4012a0..4012b0: data");
    assert_has(&t(3), "taken back");
    assert_eq!(at(0x4012a0), "call");
    // Kept when the binary is added again (its functions looked for anew),
    // its file still gone: read from the copy kept.
    let out = p.run(&["add", "--again", "--no-deps", exe.to_str().unwrap()]);
    assert_has(&out, "1 updated");
    assert_eq!(at(0x401170), "user");
    // Through MCP too.
    let r = mcp(
        &p,
        &[],
        &[tool(
            1,
            "add_binaries",
            json!({ "paths": [exe.to_str().unwrap()], "again": true, "deps": false }),
        )],
    );
    let t = r[&1]["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(t.contains("1 updated"), "{t}");
}

/// The MCP server's replies in the order it wrote them.
fn mcp_lines(p: &Project, messages: &[serde_json::Value]) -> (Vec<serde_json::Value>, f64) {
    use std::io::Write as _;
    let t0 = std::time::Instant::now();
    let mut child = kire_cmd()
        .arg("db")
        .arg(&p.db)
        .arg("mcp")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("run kire");
    {
        let mut stdin = child.stdin.take().unwrap();
        for m in messages {
            // `{"pause": seconds}`: wait before the next message.
            if let Some(s) = m.get("pause").and_then(|s| s.as_f64()) {
                std::thread::sleep(std::time::Duration::from_secs_f64(s));
                continue;
            }
            writeln!(stdin, "{m}").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    let lines = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .filter(|v| v.get("id").is_some())
        .collect();
    (lines, t0.elapsed().as_secs_f64())
}

#[test]
fn mcp_calls_not_queued_behind_a_long_one() {
    use serde_json::json;
    let p = Project::new("mcpconc");
    // (No code kept: searching the decompiled code decompiles it all.)
    p.run(&[
        "add",
        "--no-deps",
        "--no-code",
        &fx("decompile/pushes32.exe"),
    ]);
    let init = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } } });
    // A long search, then a quick call: the quick one is answered first.
    let (lines, _) = mcp_lines(
        &p,
        &[
            init.clone(),
            tool(
                2,
                "search_code",
                json!({ "binary_id": 1, "query": "nothing-matches-this", "code": "c", "seconds": 5 }),
            ),
            tool(3, "list_binaries", json!({})),
        ],
    );
    let order: Vec<i64> = lines.iter().filter_map(|v| v["id"].as_i64()).collect();
    let (i2, i3) = (
        order.iter().position(|&i| i == 2).expect("search answered"),
        order.iter().position(|&i| i == 3).expect("list answered"),
    );
    assert!(
        i3 < i2,
        "the quick call waited behind the long one: {order:?}"
    );
    // A call the client stops waiting for: not answered, but it goes on to
    // the end; decompile_status shows how far it has got, then gives its
    // answer.
    let small = Project::new("mcpgaveup");
    small.run(&[
        "add",
        "--no-deps",
        "--no-code",
        &fx("decompile/pushes32.exe"),
    ]);
    let (lines, _) = mcp_lines(
        &small,
        &[
            init.clone(),
            tool(
                2,
                "search_code",
                json!({ "binary_id": 1, "query": "nothing-matches-this", "code": "c" }),
            ),
            json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 2 } }),
            json!({ "pause": 0.5 }),
            tool(3, "decompile_status", json!({})),
            json!({ "pause": 0.5 }),
            tool(4, "decompile_status", json!({ "job": 1 })),
            // (Its answer once it has ended, for the message below.)
            json!({ "pause": 8.0 }),
            tool(5, "decompile_status", json!({ "job": 1 })),
        ],
    );
    let text = |id: i64| -> String {
        lines
            .iter()
            .find(|v| v["id"] == id)
            .and_then(|v| v["result"]["content"][0]["text"].as_str())
            .unwrap_or("")
            .to_string()
    };
    assert!(
        lines.iter().all(|v| v["id"] != 2),
        "a call the client gave up on answered"
    );
    let st = text(3);
    assert!(
        st.contains("Calls under way:") && st.contains("#1 search_code"),
        "{st}"
    );
    assert!(st.contains("the client stopped waiting"), "{st}");
    let _ = text(4);
    let answer = text(5);
    // After it ended (the server waits for it at the end of its input):
    // its decompiled code kept, all of it. (When not: the search's own
    // answer, which says what it failed on.)
    let out = small.run(&["cache"]);
    if !out.contains("out of date, 0 not made") {
        let missing = small.run(&[
            "sql",
            "SELECT printf('%x', address), size FROM functions f WHERE binary_id = 1 AND NOT EXISTS \
             (SELECT 1 FROM code_cache c WHERE c.function_id = f.id AND c.kind = 'decompile')",
        ]);
        panic!("{out}\nnot kept:\n{missing}\nthe search's answer (decompile_status, job 1):\n{answer}\nstatus: {st}");
    }
    // A search without seconds: to the end.
    let (lines, _) = mcp_lines(
        &small,
        &[
            init.clone(),
            tool(
                2,
                "search_code",
                json!({ "binary_id": 1, "query": "return", "code": "c" }),
            ),
        ],
    );
    let t = lines
        .iter()
        .find(|v| v["id"] == 2)
        .and_then(|v| v["result"]["content"][0]["text"].as_str())
        .unwrap_or("")
        .to_string();
    // To the end: every function searched (the code kept above).
    assert!(t.contains("matching return"), "{t}");
    let n = scalar(&small, "SELECT COUNT(*) FROM functions WHERE binary_id = 1");
    assert!(
        t.contains(&format!("({n} of {n} functions searched")),
        "{t}"
    );
}

#[test]
fn functions_looked_up_by_name() {
    // A global set to GetProcAddress(module, "Name") is a slot for that
    // function: named after it, and called with its prototype (four
    // arguments, not the pushes before them); one also set to a function
    // of the program's own stays a variable. 32- and 64-bit.
    for dll in ["lookup/lookup32.dll", "lookup/lookup64.dll"] {
        let out = objdump(&["--decompile", &fx(dll)]);
        for want in [
            "ZwQuerySystemInformation = GetProcAddress(module, \"ZwQuerySystemInformation\");",
            "result = ZwQuerySystemInformation(a1, a2, a3, a4);",
            "return ZwQuerySystemInformation != 0;",
            "ZwQuerySystemInformation = 0;",
        ] {
            assert_has(&out, want);
        }
        assert!(!out.contains("Beep("), "{dll}: the fallback's pointer named:\n{out}");
    }
    // MSVC's pushes of the registers it saves, before a call's arguments:
    // not arguments of a call through a pointer that pops what it takes.
    let out = objdump(&["--decompile", &fx("lookup/lookup32.dll")]);
    assert_has(&out, "(a1, a2);");
    assert!(!out.contains("(a1, a2, edi"), "{out}");
    // Off: the global as it was.
    let off = objdump_env(&["--decompile", &fx("lookup/lookup32.dll")], &[("KIRE_LOOKED_UP_OFF", "1")]);
    assert!(!off.contains("ZwQuerySystemInformation = GetProcAddress"), "{off}");
}

#[test]
fn functions_looked_up_with_dlsym() {
    // ELF: a global set to dlsym(handle, "cos") is a slot for cos, called
    // through a PLT entry (endbr64, bnd jmp) or the GOT slot (-fno-plt),
    // and on AArch64 (adrp/add for the name, str x0 for the global, the
    // global loaded into a register and called through it); p_puts, also
    // given a function of the program's own, stays a variable.
    for bin in ["lookup/dlsym", "lookup/dlsym-noplt", "lookup/dlsym-aarch64"] {
        let out = objdump(&["--decompile", &fx(bin)]);
        for want in ["cos = dlsym(handle, \"cos\");", "x = cos(x);", "cos = 0;", "p_puts = "] {
            assert_has(&out, want);
        }
        assert!(!out.contains(" puts = "), "{bin}: the fallback's pointer named:\n{out}");
    }
    let off = objdump_env(&["--decompile", &fx("lookup/dlsym")], &[("KIRE_DLSYM_OFF", "1")]);
    assert!(!off.contains("x = cos(x);"), "{off}");
    let off = objdump_env(&["--decompile", &fx("lookup/dlsym-aarch64")], &[("KIRE_DLSYM_AARCH64_OFF", "1")]);
    assert!(!off.contains("x = cos(x);"), "{off}");
    // load_fn wraps dlsym (returns what it found, says so when not): a
    // global set to load_fn(handle, "sin") is sin's slot too.
    for bin in ["lookup/dlsym", "lookup/dlsym-noplt"] {
        let out = objdump(&["--decompile", &fx(bin)]);
        assert_has(&out, "sin = load_fn(handle, \"sin\");");
        assert_has(&out, "return sin(x) * 3.0;");
    }
    let off = objdump_env(&["--decompile", &fx("lookup/dlsym")], &[("KIRE_LOOKUP_WRAPPERS_OFF", "1")]);
    assert_has(&off, "p_sin = load_fn(handle, \"sin\");");
    // p_puts, given puts (or, `cmove`, the fallback): a variable of puts's
    // type, so the jump on through it in say passes say's argument on
    // (was `p_puts()`, and say took nothing). On AArch64 the fallback is
    // `csel` and say jumps through a register loaded from p_puts (`ldr
    // x1, [x1, #40]; mov x16, x1; br x16`; was `((int64_t (*)())x1)(a1,
    // x1)`).
    for bin in ["lookup/dlsym", "lookup/dlsym-noplt", "lookup/dlsym-aarch64"] {
        let out = objdump(&["--decompile", &fx(bin)]);
        assert_has(&out, "say(const char* s)");
        assert_has(&out, "p_puts)(s);");
    }
    let off = objdump_env(&["--decompile", &fx("lookup/dlsym")], &[("KIRE_LOOKED_UP_VARS_OFF", "1")]);
    assert!(!off.contains("p_puts)(s);"), "{off}");
    for sw in ["KIRE_LOOKED_UP_A64_MORE_OFF", "KIRE_CALL_THROUGH_LOADED_OFF"] {
        let off = objdump_env(&["--decompile", &fx("lookup/dlsym-aarch64")], &[(sw, "1")]);
        assert!(!off.contains("p_puts)(s);"), "{sw}: {off}");
    }
}

#[test]
fn functions_by_ordinal_named_from_the_table() {
    // ordinals.exe: WS2_32 imported by ordinal only (23 socket, 3
    // closesocket), and GetProcAddress(xinput, (LPCSTR)100) with xinput
    // from LoadLibraryW(L"XInput1_4.dll") or 1_3: XInputGetStateEx, a
    // slot called with its prototype.
    let out = objdump(&["--decompile", &fx("lookup/ordinals.exe")]);
    for want in [
        "fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);",
        "closesocket(fd);",
        "XInputGetStateEx = GetProcAddress(module, 100);",
        "XInputGetStateEx(user, state);",
    ] {
        assert_has(&out, want);
    }
    // Not in the table: a name made from the library and the number, real
    // C that can't pass for the export's own name.
    let off = objdump_env(&["--decompile", &fx("lookup/ordinals.exe")], &[("KIRE_ORDINAL_TABLE_OFF", "1")]);
    assert_has(&off, "ws2_32_ordinal_23(2, 1, 6);");
    assert_has(&off, "ws2_32_ordinal_3(");
    assert_has(&off, " = GetProcAddress(module, 100);");
    assert!(!off.contains("XInputGetStateEx") && !off.contains("#23("), "{off}");
    let off = objdump_env(
        &["--decompile", &fx("lookup/ordinals.exe")],
        &[("KIRE_ORDINAL_TABLE_OFF", "1"), ("KIRE_ORDINAL_MADE_NAMES_OFF", "1")],
    );
    assert_has(&off, "#23(");
}

#[test]
fn protector_instructions() {
    // What protectors' code uses (VMProtect's stub), run in the emulator
    // as the CPU runs it (the values from the native program): rotations
    // through the carry (16, 32 and 64 bits, constant and `cl` counts),
    // stc, cmc, clc, lahf, sahf, setc/setz, xadd, bsf, rdtsc going up;
    // shift counts masked, the carry of shifts, double shifts, flags
    // through pushf/popf, parity after mul, mul by edx, xchg of a 32-bit
    // register with itself (each checked against Unicorn with
    // tools/emucheck as well).
    let p = Project::new("protector");
    p.run(&["add", "--no-deps", "--no-code", &fx("protector/flagops")]);
    for (call, want) in [
        (vec!["rcl_rcr", "81985529216486895", "14"], "(0xab800000001dfcc4)"),
        (vec!["rcl_rcr", "81985529216486895", "16"], "(0x9ab000000003dfcc)"),
        (vec!["flags_ah", "3", "6"], "(0x8300)"),
        (vec!["flags_ah", "9", "3"], "(0x301)"),
        (vec!["xadd_bsf", "48", "81"], "(0xd2)"),
        (vec!["tsc_goes_up"], "= 1 (0x1)"),
        (vec!["shifts_and_flags", "20017429960313", "4275878552"], "(0x152195754)"),
        (vec!["shifts_and_flags", "20017429960314", "4275878552"], "(0x11dc2f754)"),
        // (inc and dec keep the carry: aPLib's bit reader, ASProtect.)
        (vec!["inc_keeps_carry", "5"], "= 3 (0x3)"),
        // (The flags of `and rsp`, the alignment-check flag through popf:
        // ASProtect's.)
        (vec!["stack_and_ac", "5"], "= 3 (0x3)"),
        // (`imul` of memory through rdx: the operand read before rdx
        // gets the high half. ASProtect's.)
        (vec!["mul_through_rdx", "5"], "= 35 (0x23)"),
        // (`repe cmpsb` where it stops, and its flags. ASProtect's.)
        (vec!["repe_cmps", "8"], "= 1028 (0x404)"),
        (vec!["repe_cmps", "2"], "= 1048578 (0x100002)"),
        // (`pop rsp`: the value popped. ASProtect's.)
        (vec!["pop_rsp", "5"], "= 5 (0x5)"),
    ] {
        let mut args = vec!["run", "flagops"];
        args.extend(call.iter().copied());
        let out = p.run(&args);
        assert_has(&out, want);
    }
    // The same file without section headers (as packers and protectors
    // leave one): its code read from the segments, shown as sections,
    // the interpreter-less signs not mixed up, and run from them.
    let out = objdump(&["-h", &fx("protector/flagops-nosections")]);
    assert_has(&out, "segment3");
    assert_has(&out, "CONTENTS, ALLOC, LOAD, READONLY, CODE");
    let out = objdump(&["--decompile=main", &fx("protector/flagops")]);
    assert_has(&out, "__printf_chk(2, ");
    let out = objdump(&["-d", "--start-address=0x4011e0", "--stop-address=0x4011f0", &fx("protector/flagops-nosections")]);
    assert_has(&out, "stc");
    let q = Project::new("protector-nosections");
    q.run(&["add", "--no-deps", "--no-code", &fx("protector/flagops-nosections")]);
    let out = q.run(&["run", "flagops-nosections", "0x4011e0", "81985529216486895", "14"]);
    assert_has(&out, "(0xab800000001dfcc4)");
    // Its main calls the C library through its PLT, as the program's own
    // code (not by the entries' names): the slots filled from the dynamic
    // table's relocations, as the dynamic linker does.
    let out = q.run(&["run", "flagops-nosections", "0x401050"]);
    assert_has(&out, " 8300 4000000d0 1");
    assert_has(&out, "866fb754");
    let off = objdump_env(&["-h", &fx("protector/flagops-nosections")], &[("KIRE_ELF_SEGMENTS_OFF", "1")]);
    assert!(!off.contains("segment3"), "{off}");
}

#[test]
fn junk_not_decompiled() {
    // Bytes that aren't code (an encrypted region a packer leaves, read
    // as a function): said so at once, from the first instructions read,
    // not decompiled for minutes (ASProtect's: 13 minutes); zero bytes;
    // and a function
    // past the limit of instructions.
    let out = objdump(&["--decompile", &fx("protector/junk32")]);
    assert_has(&out, "// scrambled at 0x8049008: not decompiled: 8 of the");
    assert_has(&out, "(in, daa, das, salc, aaa, aas)");
    // A region of zeros read as code (protected files have them: VMProtect's
    // unpacked image, 87 KB of them taking minutes).
    assert_has(&out, "// zeros at 0x804a040: not decompiled: 16 of the 16 instructions read are zero bytes");
    assert_has(&out, "// _start at");
    let out = objdump_env(&["--decompile=ok", &fx("protector/junk32")], &[("KIRE_DECOMPILE_MAX_INSNS", "2")]);
    assert_has(&out, "not decompiled: more than the 2 instructions one function may have");
    let off = objdump_env(&["--decompile=scrambled", &fx("protector/junk32")], &[("KIRE_JUNK_CHECK_OFF", "1")]);
    assert!(!off.contains("not decompiled"), "{off}");
}

#[test]
fn arm_mapping_symbols_name_nothing() {
    // ARM's mapping symbols (`$d` at `__dso_handle`'s address) aren't
    // names: the C written to recompile says `__dso_handle`, not `$d_2004`.
    let p = Project::new("arm-mapping-names");
    p.run(&["add", "--no-deps", &fx("arm/pairs")]);
    let dir = std::env::temp_dir().join(format!("rso-armmap-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = dir.join("dtors.c");
    p.run(&["recompile", "pairs", "__do_global_dtors_aux", "--source", c.to_str().unwrap()]);
    let src = std::fs::read_to_string(&c).unwrap();
    assert!(src.contains("__cxa_finalize(__dso_handle)"), "{src}");
    assert!(!src.contains('$'), "{src}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tail_called_format_takes_what_it_needs() {
    // A function nothing describes (imported, no prototype), tail-called
    // on Win64 with a printf format first: the format's arguments, not
    // the caller's r8 and r9 passed on as more.
    let out = decompiled("decompile/tailfmt.exe", "check");
    assert_has(&out, "return set_error(\"Parameter '%s' is invalid\", \"name\");");
    assert_has(&out, "return set_error(\"bad value %d for %s\", a2, a1);");
}

#[test]
fn arm_project_analysed_and_divisions_read() {
    // A 32-bit ARM program added to a project gets the whole-program
    // analysis (change 358): `widen`'s r0:r1, which `main` reads, is one
    // 64-bit result without debug information; the EABI's division
    // helpers read as `/` and `%`; an undeclared parameter shifted or
    // divided unsigned is cast.
    let p = Project::new("arm-helpers");
    p.run(&["add", "--no-deps", &fx("arm/helpers")]);
    let c = p.run(&["export-c", "helpers"]);
    assert_has(&c, "int64_t widen(int32_t a1, int32_t a2)");
    assert_has(&c, "return (uint32_t)a1 % a2;");
    assert_has(&c, "return a1 / a2 + 1;");
    assert_has(&c, "return (uint32_t)a1 >> 3;");
    assert!(!c.contains("{int32_t, int32_t}"), "{c}");
    // Without the analysis (as before): no 64-bit result.
    let q = Project::new("arm-helpers-off");
    let off = [("KIRE_ANALYSIS_ARM32_MIPS_OFF", "1")];
    assert!(q.try_run_env(&["add", "--no-deps", &fx("arm/helpers")], &off).0);
    let (ok, c, _) = q.try_run_env(&["export-c", "helpers"], &off);
    assert!(ok && !c.contains("int64_t widen("), "{c}");
}

#[test]
fn derefs_and_rows_print_as_c() {
    // derefs.c (change 359): a pointer read through a pointer, then a
    // member, is `(*argv)->flags` (C reads `*argv->flags` as
    // `*(argv->flags)`); through a pointer to a row of a two-dimensional
    // array, an element is `v[0][1]` (`v[1]` is the next row).
    let f = decompiled("decompile/derefs", "first_flags");
    assert_has(&f, "(*argv)->flags & 63");
    let c = decompiled("decompile/derefs", "clear");
    assert_has(&c, "[0][1]->flags & 24");
    assert_has(&c, "[0][1] = z;");
    // 32-bit ARM, C that compiles: the saved registers' pointer made a
    // `va_list` where one is taken; a double compared and its square root
    // a `double`, not a `__m128`.
    let p = Project::new("arm-derefs");
    p.run(&["add", "--no-deps", &fx("arm/derefs")]);
    let c = p.run(&["export-c", "derefs"]);
    assert_has(&c, "*(va_list*)&(void*){");
    let root = &c[c.find("double root(double x)\n{").expect("root")..];
    let root = &root[..root.find("\n}\n").unwrap_or(root.len())];
    assert!(root.contains("sqrt(x)") && !root.contains("__m128") && !root.contains("__lo_"), "{root}");
}

#[test]
fn arm_float_conversions_as_bits() {
    // floats.c (change 360): on 32-bit ARM the EABI's `__floatdidf` takes
    // and gives its numbers in core registers whatever the program's
    // convention: called and declared with the double as its bits.
    let p = Project::new("arm-floats");
    p.run(&["add", "--no-deps", &fx("arm/floats")]);
    let c = p.run(&["export-c", "floats"]);
    assert_has(&c, "long long __floatdidf(long long a)");
    assert_has(&c, "return __bits_double(n64_1) / __bits_double(n64_2);");
    assert!(!c.contains("void __floatdidf("), "{c}");
}

#[test]
fn arm_doubles_moved_through_core_registers() {
    // dparts.c (change 710): a `volatile double` copied through two core
    // registers, its high word written as a part of the variable (it was
    // a variable of its own, `var_c`, so `s` lost it); a double's bits
    // masked in core registers and moved back (`vmov d0, r0, r1`) as
    // bits, not converted as a number; a double parameter's low word as
    // its bits (change 711); a double variable's words moved to core
    // registers, `vmov r6, r7, d7`, as its bits (change 717).
    let p = Project::new("arm-dparts");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("arm/dparts")]);
    let c = p.run(&["export-c", "dparts"]);
    assert_has(&c, "(*(int32_t*)((char*)&s + 4)) = r3;");
    assert!(!c.contains("var_c"), "{c}");
    assert_has(&c, "d0 = __bits_double(");
    // (A double parameter's low word: its bits, change 711.)
    assert_has(&c, "*out = (int32_t)__f64_bits(v);");
    // (A double variable's low word: its bits, change 717.)
    assert_has(&c, "r6 = (int32_t)__f64_bits(d7);");
    let old = Project::new("arm-dparts0");
    let env = [
        ("KIRE_TYPED_FLOAT_PARTS_OFF", "1"),
        ("KIRE_JOINED_BITS_AS_NUMBER", "1"),
        ("KIRE_FLOAT_LOW_AS_NUMBER", "1"),
        ("KIRE_FLOAT_REG_LOW_BITS_OFF", "1"),
    ];
    let (ok, _, err) = old.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("arm/dparts")], &env);
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "dparts"], &env);
    assert!(ok, "{err}");
    assert!(out.contains("var_c = r3;") && !out.contains("d0 = __bits_double("), "{out}");
    assert!(out.contains("*out = (int32_t)v;"), "{out}");
    assert!(out.contains("r6 = d7;"), "{out}");
}

#[test]
fn an_unsigned_members_bit_tested_by_a_shift_is_compared_signed() {
    // ubits.c (change 721): `lsls r3, r3, #27; bpl` on a member declared
    // `unsigned`: the shift compared signed, `(int32_t)(d->flags << 27) >=
    // 0`; as the unsigned shift it was always true in C (SQLite's
    // `sqlite3LocateTable` read the schema again).
    let p = Project::new("arm-ubits");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("arm/ubits")]);
    let c = p.run(&["export-c", "ubits"]);
    assert_has(&c, "(int32_t)(d->flags << 27) >= 0");
    let (ok, out, err) = p.try_run_env(&["export-c", "ubits"], &[("KIRE_UNSIGNED_LOAD_CAST_OFF", "1"), ("KIRE_CMP_MIXED_OFF", "1")]);
    assert!(ok, "{err}");
    assert!(out.contains("if (d->flags << 27 >= 0)"), "{out}");
}

#[test]
fn a_chain_of_adds_with_carry_keeps_each_carry() {
    // adcchain.c (change 722): `add; adc; adc; sbb rax, rax` (BusyBox's
    // `sp_256_add_8`): each `adc`'s carry out kept, none unknown.
    let p = Project::new("adcchain");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/adcchain")]);
    let c = p.run(&["export-c", "adcchain"]);
    assert!(!c.contains("flags of adc"), "{c}");
    let (ok, out, err) = p.try_run_env(&["export-c", "adcchain"], &[("KIRE_ADC_FLAGS_UNKNOWN", "1")]);
    assert!(ok, "{err}");
    assert!(out.contains("flags of adc"), "{out}");
}

#[test]
fn a_string_inside_a_table_stepped_on_from_is_the_tables() {
    // strobj.c: a pointer to the first element's name, stepped over the
    // table (BusyBox's `nsenter_main`): from the table, `list[0].name`,
    // since change 976. 723 had any string inside a table written so; that
    // broke clang BusyBox's `evaluate_string` (`&op_tokens[134]` for
    // `")"`), so 724 took it out: one not stepped on from stays the string.
    let p = Project::new("strobj");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/strobj")]);
    let c = p.run(&["export-c", "strobj"]);
    assert_has(&c, " = list[0].name;");
    p.run(&["cache", "--clear"]);
    let (ok, out, err) = p.try_run_env(&["export-c", "strobj"], &[("KIRE_WALKED_STRINGS_OFF", "1")]);
    assert!(ok, "{err}");
    assert!(out.contains(" = \"ns/user\";"), "{out}");
}

#[test]
fn a_wide_load_where_a_string_starts_is_from_its_data() {
    // wideload.c (change 723): 16 bytes read at once from `table.text`,
    // where "r" happens to start (BusyBox's `get_S`): from the data,
    // `*(__m128*)table.text`, not `*(__m128*)"r"`, whose copy in the
    // recompiled code is followed by other bytes.
    let p = Project::new("wideload");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/wideload")]);
    let c = p.run(&["export-c", "wideload"]);
    assert_has(&c, "*(__m128*)out = *(__m128*)table.text;");
    let (ok, out, err) = p.try_run_env(&["export-c", "wideload"], &[("KIRE_WIDE_LOAD_STRING", "1")]);
    assert!(ok, "{err}");
    assert!(out.contains("*(__m128*)\"r\""), "{out}");
}

#[test]
fn two_arguments_stored_from_one_vector_register_are_its_halves() {
    // vecargs.c (change 728): `movups xmm0, [rdi]; movups [rsp+8],
    // xmm0` stores the 8th and 9th arguments at once: the low and the high
    // half of xmm0, not 16 bytes for the 8th (in C, a `double` where a
    // pointer goes) and an unset slot for the 9th; and `_Atomic` defined
    // away in the unit, for clang's `__atomic_*` builtins take no pointer to
    // an `_Atomic` type.
    let p = Project::new("vecargs");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/vecargs")]);
    let c = p.run(&["export-c", "vecargs"]);
    assert_has(&c, "#define _Atomic\n");
    assert_has(&c, "_mm_unpackhi_epi64(");
    assert!(!c.contains("*(__m128*)p, var_8)"), "{c}");
    let env = [("KIRE_ATOMIC_KEPT", "1"), ("KIRE_VECTOR_ARG_HALVES_OFF", "1")];
    let (ok, out, err) = p.try_run_env(&["export-c", "vecargs"], &env);
    assert!(ok, "{err}");
    assert!(!out.contains("#define _Atomic"), "{out}");
    assert!(out.contains("*(__m128*)p, var_8)"), "{out}");
    // Without the debug information (change 758): the callees' code says
    // they read both slots, each its own argument (`0, 0`, not `0.0` and
    // the second left out); with the switch, as before.
    let blind = objdump(&["--decompile", &fx("decompile/vecargs-nodebug")]);
    assert_has(&blind, "return take8(a1, 2, 3, 4, 5, 6, 0, 0);");
    assert_has(&blind, "return take9(a2, 2, 3, 4, 5, 6, 0, __bits_int64_t(var_10), __bits_int64_t(_mm_unpackhi_epi64(var_10, var_10)));");
    let off = objdump_env(&["--decompile", &fx("decompile/vecargs-nodebug")], &[("KIRE_VECTOR_ARG_HALVES_BLIND_OFF", "1")]);
    assert_has(&off, "return take8(a1, 2, 3, 4, 5, 6, 0.0);");
    assert_has(&off, "return take9(a2, 2, 3, 4, 5, 6, 0, *(__m128*)a1);");
    // A jump on with its own stack arguments where they came (change
    // 759): passed on, so it takes them too, and its caller passes them;
    // with the switch, neither.
    assert_has(&blind, "int64_t pass8(int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t a7, int64_t a8)\n{\n    return take8(a1 + 1, a2, a3, a4, a5, a6, a7, a8);");
    assert_has(&blind, "= pass8(argc_2, 1, 2, 3, 4, 5, argv, *argv);");
    let off = objdump_env(&["--decompile", &fx("decompile/vecargs-nodebug")], &[("KIRE_TAIL_STACK_ARGS_OFF", "1")]);
    assert_has(&off, "    return take8(a1 + 1, a2, a3, a4, a5, a6);");
    assert_has(&off, "= pass8(argc_2, 1, 2, 3, 4, 5);");
    // Its own two stack arguments copied on at once (change 761): two
    // parameters and two arguments, not one `__m128`; with the switch, as
    // before.
    assert_has(&blind, "int64_t relay8(int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t a7, int64_t a8)\n{\n    return take8(a1, a2, a3, a4, a5, a6, a7, a8) + 1;");
    let off = objdump_env(&["--decompile", &fx("decompile/vecargs-nodebug")], &[("KIRE_STACK_ARG_COPY_SPLIT_OFF", "1")]);
    assert_has(&off, "int64_t relay8(int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, __m128 a7)");
}

#[test]
fn a_parameter_passed_on_to_a_pointer_call_is_taken_when_callers_set_it() {
    // passcall.c (change 767): `getpage(p, pgno, out, flags)` passes flags
    // on as it came to `p->xGet(p, pgno, &pg, flags)`, never reading it,
    // and its three callers set four: so it takes four, and they pass
    // them; with the switch, three.
    let p = Project::new("passcall");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/passcall")]);
    let c = p.run(&["export-c", "passcall"]);
    assert_has(&c, ", int64_t a4);");
    assert_has(&c, "getpage(var_38, 2, &var_48, 1);");
    let off = Project::new("passcall0");
    let (ok, _, err) = off.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("decompile/passcall")], &[("KIRE_PASSED_ON_CALLS_OFF", "1")]);
    assert!(ok, "{err}");
    let (ok, out, err) = off.try_run_env(&["export-c", "passcall"], &[("KIRE_PASSED_ON_CALLS_OFF", "1")]);
    assert!(ok, "{err}");
    assert!(out.contains("getpage(var_38, 2, &var_48);"), "{out}");
}

#[test]
fn a_variadic_clones_parameter_listed_after_its_dots_is_none() {
    // vaclone.c (change 729): GCC's `raise_error.constprop.0` lists `file`
    // again after the `...`, with the constant it has; its prototype names
    // it once (C takes no parameter declared twice: 66 gcc OpenSSL QUIC
    // functions' first error, calling `quic_raise_non_normal_error`).
    let p = Project::new("vaclone");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/vaclone")]);
    let c = p.run(&["export-c", "vaclone"]);
    assert_has(&c, "raise_error_constprop_0(void* ctx, char* file, int line, char* func, int reason, char* fmt, ...)");
    let old = Project::new("vaclone0");
    let env = [("KIRE_CLONE_TWICE_KEPT", "1"), ("KIRE_CONSTANT_PARAMS_OFF", "1"), ("KIRE_PACK_NAMES_KEPT", "1")];
    let (ok, _, err) = old.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("decompile/vaclone")], &env);
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "vaclone"], &env);
    assert!(ok, "{err}");
    assert!(out.contains("char* fmt, char* file, ...)"), "{out}");
}

#[test]
fn a_function_pointer_type_taking_a_pointer_to_an_array_is_kept() {
    // arrptr.c (change 730): `stream_f` takes `const unsigned char
    // L_[][16]`, a pointer to an array, which the type's text wrote
    // `const unsigned char[16]*`: C couldn't read it, and the struct
    // holding one got an opaque struct (OpenSSL's `ocb128_f`, 45
    // functions' first error "field has incomplete type").
    let p = Project::new("arrptr");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/arrptr")]);
    let c = p.run(&["export-c", "arrptr"]);
    assert_has(&c, "typedef void (*stream_f)(unsigned char*, size_t, void*, unsigned char*);");
    let old = Project::new("arrptr0");
    let env = [("KIRE_ARRAY_POINTER_PARAM_KEPT", "1")];
    let (ok, _, err) = old.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("decompile/arrptr")], &env);
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "arrptr"], &env);
    assert!(ok, "{err}");
    assert!(out.contains("typedef struct stream_f stream_f;"), "{out}");
}

#[test]
fn an_address_read_from_the_programs_own_got_slot_is_the_address() {
    // ownslot.c (change 731): `cmp rcx, [rip+meth_b@GOTPCREL]` in a
    // position-independent executable, `meth_b` the program's own struct:
    // its address, `k->meth != &meth_b`, not the struct (clang OpenSSL's
    // `dh_cmp_parameters`, `a->ameth != ossl_dhx_asn1_meth`).
    let p = Project::new("ownslot");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/ownslot")]);
    let c = p.run(&["export-c", "ownslot"]);
    assert_has(&c, "return k->meth != &meth_b;");
    let (ok, out, err) = p.try_run_env(&["export-c", "ownslot"], &[("KIRE_OWN_DATA_SLOT_OFF", "1")]);
    assert!(ok, "{err}");
    assert!(out.contains("return k->meth != meth_b;"), "{out}");
}

#[test]
fn a_struct_result_stored_into_a_number_is_its_bits() {
    // structret.c (change 732): `k->last.t = k->now(k->arg).t`, a `TIME`
    // of 8 bytes returned in rax through a function pointer and stored
    // into its member: through a union, as change 643 has it for a
    // variable; C assigns no struct to a `uint64_t` (clang OpenSSL's
    // `newreno_flush`, an `OSSL_TIME`).
    let p = Project::new("structret");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/structret")]);
    let c = p.run(&["export-c", "structret"]);
    assert_has(&c, "k->last.t = ((union { TIME s_; uint64_t i_; }){ (*k->now)(k->arg) }).i_;");
    let (ok, out, err) = p.try_run_env(&["export-c", "structret"], &[("KIRE_STRUCT_RESULT_STORE_OFF", "1")]);
    assert!(ok, "{err}");
    assert!(out.contains("k->last.t = (*k->now)(k->arg);"), "{out}");
}

#[test]
fn a_struct_used_as_a_number_is_its_bits() {
    // structop.c (change 746): a `TIME` of 8 bytes (OpenSSL's
    // `OSSL_TIME`) used as a number, a call's result divided and a
    // parameter compared: its bits, a call's through a union as 732 has it
    // for a store, a variable's from its address; C does no arithmetic on
    // a struct (5 clang OpenSSL first errors, `SSL_get_default_timeout`).
    let p = Project::new("structop");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/structop")]);
    let c = p.run(&["export-c", "structop"]);
    assert_has(&c, "((union { TIME s_; uint64_t i_; }){ (*c->now)(c->arg) }).i_ / 1000000000");
    // (By its member since change 1003.)
    assert_has(&c, "if (deadline.t == -1) {");
    let before = ("KIRE_STRUCT_FLOAT_PARTS_OFF", "1");
    let (_, c, _) = p.try_run_env(&["export-c", "structop"], &[before]);
    assert_has(&c, "if (*(uint64_t*)&deadline == -1) {");
    let env = [before, ("KIRE_STRUCT_RESULT_OPERAND_OFF", "1")];
    let (ok, out, err) = p.try_run_env(&["export-c", "structop"], &env);
    assert!(ok, "{err}");
    assert!(out.contains("if (deadline == -1) {"), "{out}");
}

#[test]
fn a_struct_of_one_pointer_used_as_the_pointer() {
    // structptr.c (change 925): a struct of one pointer passed by value
    // and written, read and passed on as the pointer (C++'s wrapper
    // classes, MSVC's `__crt_stdio_stream` and iterators): through its
    // bits. tname.cpp: a local named as its type, `Frame Frame;`, which in
    // C hides the type (MSVC's `FrameInfo FrameInfo;`): `Frame_2`.
    let p = Project::new("structptr");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/structptr")]);
    let c = p.run(&["export-c", "structptr"]);
    // (By its member since change 1003.)
    assert_has(&c, "*h.p = 7;");
    assert_has(&c, "eax = peek(h.p);");
    let before = ("KIRE_STRUCT_FLOAT_PARTS_OFF", "1");
    let (_, c, _) = p.try_run_env(&["export-c", "structptr"], &[before]);
    assert_has(&c, "*(int8_t*)*(uint64_t*)&h = 7;");
    assert_has(&c, "eax = peek(*(char**)&h);");
    let env = [before, ("KIRE_STRUCT_INTO_POINTER_OFF", "1"), ("KIRE_STRUCT_ADDRESS_BITS_OFF", "1")];
    let (ok, out, err) = p.try_run_env(&["export-c", "structptr"], &env);
    assert!(ok, "{err}");
    assert!(out.contains("*(int8_t*)h = 7;") && out.contains("eax = peek(h);"), "{out}");
    let p = Project::new("tname");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/tname")]);
    let c = p.run(&["export-c", "tname"]);
    assert_has(&c, "struct Frame Frame_2;");
    let (ok, out, err) = p.try_run_env(&["export-c", "tname"], &[("KIRE_TYPE_NAMED_LOCAL_KEPT", "1")]);
    assert!(ok, "{err}");
    assert!(out.contains("struct Frame Frame;"), "{out}");
}

#[test]
fn a_register_named_as_a_parameter_at_any_width_is_renamed() {
    // regparam.c (change 747): a variadic function's prologue tests `al`
    // (how many vector registers hold arguments) and a parameter is named
    // `al`: the register is `al_r`, not a second `al` (OpenSSL's
    // `ossl_rlayer_fatal`, 2 clang and 2 gcc first errors).
    let p = Project::new("regparam");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/regparam")]);
    // (`va_start` since change 1052, which has neither.)
    let c = p.run(&["export-c", "regparam"]);
    assert!(c.contains("va_start(") && !c.contains("al_r"), "{c}");
    let written = ("KIRE_VA_START_WRITTEN_OUT", "1");
    let (ok, c, err) = p.try_run_env(&["export-c", "regparam"], &[written]);
    assert!(ok, "{err}");
    assert_has(&c, "int8_t al_r = 0;");
    assert!(!c.contains("int8_t al = 0;"), "{c}");
    let (ok, out, err) = p.try_run_env(&["export-c", "regparam"], &[written, ("KIRE_REG_PARAM_WIDTHS_OFF", "1")]);
    assert!(ok, "{err}");
    assert!(out.contains("int8_t al = 0;"), "{out}");
}

#[test]
fn two_statics_of_one_name_each_declared_with_its_type() {
    // twostatic.c (change 749): two files' `static` arrays named `table`
    // of different types (OpenSSL's `curve_list`): the first is `table`,
    // the other `table_<address>`, and each is declared with its own
    // type; the name had taken the last's (`comment_of` read `comment` of
    // the other's `name2nid`).
    let p = Project::new("twostatic");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/twostatic")]);
    let dir = std::env::temp_dir().join(format!("kire-twostatic-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("f.c");
    p.run(&["recompile", "twostatic", "comment_of", "--source", src.to_str().unwrap()]);
    let text = std::fs::read_to_string(&src).unwrap();
    assert_has(&text, "extern entry table[3];");
    if let Ok(o) = Command::new("cc").args(["-fsyntax-only", "-w", src.to_str().unwrap()]).output() {
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    let (ok, _, err) = p.try_run_env(
        &["recompile", "twostatic", "comment_of", "--source", src.to_str().unwrap()],
        &[("KIRE_GLOBAL_NAME_FIRST_OFF", "1")],
    );
    assert!(ok, "{err}");
    let text = std::fs::read_to_string(&src).unwrap();
    assert_has(&text, "extern name2nid table[2];");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn another_programs_type_of_another_kind_is_left_out() {
    // kinds_a.c and kinds_b.c (change 750): two programs in one project
    // (the corpus's 38), one with its own `enum action`, the other a
    // `struct action`: the first's units don't declare the other's struct
    // (OpenSSL's `default_check` beside BusyBox: "'action' defined as
    // wrong kind of tag").
    let p = Project::new("kinds");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/kinds_a"), &fx("decompile/kinds_b")]);
    let dir = std::env::temp_dir().join(format!("kire-kinds-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("f.c");
    p.run(&["recompile", "kinds_a", "apply", "--source", src.to_str().unwrap()]);
    let text = std::fs::read_to_string(&src).unwrap();
    assert!(!text.contains("struct action"), "{text}");
    if let Ok(o) = Command::new("cc").args(["-fsyntax-only", "-w", src.to_str().unwrap()]).output() {
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    let (ok, _, err) = p.try_run_env(
        &["recompile", "kinds_a", "apply", "--source", src.to_str().unwrap()],
        &[("KIRE_OTHER_KINDS_KEPT", "1")],
    );
    assert!(ok, "{err}");
    let text = std::fs::read_to_string(&src).unwrap();
    assert_has(&text, "struct action");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn double_shifts_by_cl_are_c() {
    // dshift.c (change 751): `shrd rax, rsi, cl` and `shld rdi, rsi, cl`
    // (shifts of 128 bits) are C, with the count masked and a count of 0
    // leaving the value, not assembly clang takes for AT&T's (OpenSSL's
    // `bn_div_words` by clang).
    let p = Project::new("dshift");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/dshift")]);
    let c = p.run(&["export-c", "dshift"]);
    assert!(!c.contains("__asm(\"shrd") && !c.contains("__asm(\"shld"), "{c}");
    assert_has(&c, "& 63) != 0 ? lo >> (");
    assert_has(&c, "& 63) != 0 ? hi << (");
    let (ok, out, err) = p.try_run_env(&["export-c", "dshift"], &[("KIRE_DSHIFT_CL_OFF", "1")]);
    assert!(ok, "{err}");
    assert!(out.contains("__asm(\"shrd rax, rsi, cl\");"), "{out}");
}

#[test]
fn a_debug_record_hides_the_built_in_of_its_name() {
    // in6.c (change 752): glibc's `struct in6_addr`, whose member the
    // debug information gives as `union {...} __in6_u` (`s6_addr` is a
    // macro): the record is the debug information's, with the built-in C
    // library's members where its own aren't described, so the code and
    // the unit agree (`sin6->sin6_addr.s6_addr[10]`, the unit declaring
    // `s6_addr`); both had stayed, and the unit declared `__in6_u` while
    // the code read `s6_addr` (17 first errors, BusyBox's
    // `INET6_resolve`).
    // (Since change 981 the union has a name of its own and its members:
    // off here, as it stays for one nothing describes.)
    let p = Project::new("in6");
    let (ok, _, err) = p.try_run_env(
        &["add", "--no-deps", "--no-guess-names", &fx("decompile/in6")],
        &[("KIRE_MEMBER_RECORD_NAME_OFF", "1")],
    );
    assert!(ok, "{err}");
    let dir = std::env::temp_dir().join(format!("kire-in6-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("f.c");
    p.run(&["recompile", "in6", "mapped_v4", "--source", src.to_str().unwrap()]);
    let text = std::fs::read_to_string(&src).unwrap();
    assert_has(&text, "unsigned char s6_addr[16];");
    assert_has(&text, "sin6->sin6_addr.s6_addr[10]");
    if let Ok(o) = Command::new("cc").args(["-fsyntax-only", "-w", src.to_str().unwrap()]).output() {
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    let (ok, _, err) = p.try_run_env(
        &["recompile", "in6", "mapped_v4", "--source", src.to_str().unwrap()],
        &[("KIRE_LIB_RECORD_SHADOW_OFF", "1")],
    );
    assert!(ok, "{err}");
    let text = std::fs::read_to_string(&src).unwrap();
    assert_has(&text, "uint8_t __in6_u[16];");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_byte_write_keeps_the_byte_the_next_one_reads() {
    // ahbits.c (changes 753 and 754): `mov al, ah; shl al, 2; or al, ah`:
    // the first byte write keeps the rest of eax, which the `or` reads
    // (`ah`). Either change alone gives it: 753 has the pass that drops
    // kept bits look at what the next byte write's value reads, 754 has
    // the `or`'s flags read `ah` again, as before the merge of 739-743.
    // With both off, the merge's form: `al >> 8`, always 0 (MSVC x86
    // SQLite's `sqlite3PagerSetFlags`).
    let p = Project::new("ahbits");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/ahbits")]);
    let keeps = "eax = eax & 0xffffff00 | (uint8_t)((int8_t)eax << 2);";
    for env in [
        &[][..],
        &[("KIRE_KEPT_BITS_VALUE_OFF", "1")][..],
        &[("KIRE_LOGIC_FLAGS_ALIAS_WIDE", "1")][..],
    ] {
        let (ok, out, err) = p.try_run_env(&["export-c", "ahbits"], env);
        assert!(ok, "{err}");
        assert!(out.contains(keeps), "{env:?}: {out}");
    }
    let (ok, out, err) = p.try_run_env(
        &["export-c", "ahbits"],
        &[("KIRE_KEPT_BITS_VALUE_OFF", "1"), ("KIRE_LOGIC_FLAGS_ALIAS_WIDE", "1")],
    );
    assert!(ok, "{err}");
    assert!(!out.contains(keeps), "{out}");
}

#[test]
fn a_variable_isnt_named_after_a_struct_only_declared() {
    // opaquevar.c (change 733): two variables of `stack_st_void*`, a
    // struct the debug information only declares, written by its own name
    // in C that compiles (`typedef struct stack_st_void stack_st_void;`):
    // the first had been named `stack_st_void`, which hid the type from
    // the second's declaration (`stack_st_void* stack_st_void_2;`, clang
    // OpenSSL's `DTLSv1_listen`).
    let p = Project::new("opaquevar");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/opaquevar")]);
    let c = p.run(&["export-c", "opaquevar"]);
    assert!(!c.contains("stack_st_void* stack_st_void"), "{c}");
    // (The member they are loaded from, since change 1033.)
    assert_has(&c, "stack_st_void* sk;");
    // (737's rule names it so too: both off.)
    let env = [("KIRE_OPAQUE_TYPE_VAR_NAME", "1"), ("KIRE_BARE_TYPE_VAR_NAME", "1"), ("KIRE_REGISTER_LOCALS_OFF", "1"), ("KIRE_MEMBER_NAMES_OFF", "1")];
    let (ok, out, err) = p.try_run_env(&["export-c", "opaquevar"], &env);
    assert!(ok, "{err}");
    assert!(out.contains("stack_st_void* stack_st_void;"), "{out}");
}

#[test]
fn a_parameter_pointing_to_a_struct_with_no_name_is_a_void_pointer() {
    // anonparam.c (change 734): `const trio_t t`, an array of one struct
    // with no name, arrives as `struct {...}*`, which C can't write
    // (curve448's `niels_t`: 7 gcc and 3 clang OpenSSL first errors): a
    // `void*`, in the function's header and in its prototype.
    let p = Project::new("anonparam");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/anonparam")]);
    let c = p.run(&["export-c", "anonparam"]);
    assert_has(&c, "long int sum3(void* t, long int k);");
    assert_has(&c, "long int sum3(void* t, long int k)\n{");
    let (ok, out, err) = p.try_run_env(&["export-c", "anonparam"], &[("KIRE_ANON_STRUCT_PARAM_KEPT", "1")]);
    assert!(ok, "{err}");
    assert!(out.contains("sum3(struct {...}* t, long int k)"), "{out}");
}

#[test]
fn an_array_of_a_struct_with_no_name_is_written_by_its_typedef() {
    // anontd.c (change 735): `typedef struct { ... } trio_s, trio_t[1];`:
    // `trio_t` written `trio_s[1]`, not `struct {...}[1]`, which C that
    // compiles had made an opaque struct (`twice`'s `trio_t t` had no
    // size: clang's 5 OpenSSL first errors "array has incomplete element
    // type 'niels_t'").
    let p = Project::new("anontd");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/anontd")]);
    let c = p.run(&["export-c", "anontd"]);
    assert_has(&c, "typedef trio_s trio_t[1];");
    let old = Project::new("anontd0");
    let env = [("KIRE_ANON_TYPEDEF_NAME_OFF", "1")];
    let (ok, _, err) = old.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("decompile/anontd")], &env);
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "anontd"], &env);
    assert!(ok, "{err}");
    assert!(out.contains("typedef struct trio_t trio_t;"), "{out}");
}

#[test]
fn a_struct_result_jumped_on_through_a_pointer_is_the_struct() {
    // structtail.c (change 736): `get_time` gives a `TIME` of 8 bytes in
    // rax and ends `jmp rax` to a callback: through a pointer to a
    // function giving the struct, not `int64_t`, which C doesn't return as
    // a struct (OpenSSL's `get_time_cb`).
    let p = Project::new("structtail");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/structtail")]);
    let c = p.run(&["export-c", "structtail"]);
    // (By its type since change 1032, whose variable has the member's.)
    assert_has(&c, "return (*now)(c->arg);");
    let untyped = [("KIRE_FUNCTION_POINTER_VARS_OFF", "1"), ("KIRE_MEMBER_NAMES_OFF", "1")];
    let (ok, out, err) = p.try_run_env(&["export-c", "structtail"], &untyped);
    assert!(ok, "{err}");
    assert_has(&out, "return ((TIME (*)())rax)(c->arg);");
    let env = [untyped[0], untyped[1], ("KIRE_STRUCT_TAIL_PTR_OFF", "1")];
    let (ok, out, err) = p.try_run_env(&["export-c", "structtail"], &env);
    assert!(ok, "{err}");
    assert!(out.contains("return ((int64_t (*)())rax)(c->arg);"), "{out}");
}

#[test]
fn a_variable_isnt_named_after_a_type_another_writes_bare() {
    // bareuse.c (change 737): one variable `struct sk_c*`, the other
    // `sk_c*`, its typedef (from two callees' prototypes): the first had
    // been named `sk_c`, which hid the type from the second's declaration
    // (clang OpenSSL's `SSL_CTX_new_ex`, `stack_st_SSL_CIPHER`).
    let p = Project::new("bareuse");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/bareuse")]);
    let c = p.run(&["export-c", "bareuse"]);
    assert!(!c.contains("struct sk_c* sk_c;"), "{c}");
    let (ok, out, err) = p.try_run_env(&["export-c", "bareuse"], &[("KIRE_BARE_TYPE_VAR_NAME", "1")]);
    assert!(ok, "{err}");
    assert!(out.contains("struct sk_c* sk_c;"), "{out}");
}

#[test]
fn an_address_below_a_stack_array_is_the_arrays() {
    // below.c (change 712): `lr = sp - 1` before `strb r4, [lr, #1]!`, one
    // byte below `buf`: `buf - 1`, not a variable of its own (whose
    // stores, in C, would miss the buffer); `smlabb` and ARM state's
    // `add rd, pc, #imm` lifted; Thumb's tables of offsets read.
    let p = Project::new("arm-below");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("arm/below")]);
    let c = p.run(&["export-c", "below"]);
    assert_has(&c, "(intptr_t)(buf - 1)");
    // (`smlabb`: halfwords multiplied and added.)
    assert_has(&c, "return ((int32_t)nCol * 5 + 9 & -8)");
    let old = Project::new("arm-below0");
    let env = [("KIRE_BELOW_ARRAY_OFF", "1"), ("KIRE_ARM_HALF_MUL_OFF", "1")];
    let (ok, _, err) = old.try_run_env(&["add", "--no-deps", "--no-guess-names", &fx("arm/below")], &env);
    assert!(ok, "{err}");
    let (ok, out, err) = old.try_run_env(&["export-c", "below"], &env);
    assert!(ok, "{err}");
    assert!(!out.contains("buf - 1") && out.contains("/* fb10200c */"), "{out}");
    // adrpc.c: ARM state's `add r3, pc, #12` (the address of a 64-bit
    // constant in the literal pool) lifted: divided by it, not by what an
    // address made of another constant holds.
    let p = Project::new("arm-adrpc");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("arm/adrpc")]);
    let c = p.run(&["export-c", "adrpc"]);
    // (Round numbers in decimal since change 1048.)
    assert_has(&c, "return (ms + 43200000) / 86400000;");
    let (_, c, _) = p.try_run_env(&["export-c", "adrpc"], &[("KIRE_ROUND_NUMBERS_HEX", "1")]);
    assert_has(&c, "return (ms + 0x2932e00) / 0x5265c00;");
    // otab.s: Thumb's table of offsets from its own start (`adr r2,
    // table; ldr.w ip, [r2, ip, lsl #2]; add r2, ip; bx r2`), its cases
    // before it: a switch, not a call through the table; on the index
    // kept before the load overwrites it (712 switched on the loaded
    // entry, which a case reads; change 713).
    let p = Project::new("arm-otab");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("arm/otab-stripped")]);
    let c = p.run(&["export-c", "otab-stripped"]);
    assert_has(&c, "case_index = r12;");
    assert_has(&c, "switch (case_index) {");
    assert_has(&c, "case 1: case 3:");
}

#[test]
fn thumb_code_side_by_side_finds() {
    // thumbs.c (change 376): what running 32-bit ARM's functions side by
    // side found in the decompiled code, each fix with its switch: a
    // pointer to a Thumb function (its symbol's address, the low bit set)
    // read as a global `on_signal_62d`; a Thumb call to an import's PLT
    // entry past its `bx pc` stub made `fflush + 4`; `clz` of 0 left
    // undefined; `ldrd r0, r1, [r0]` reading r1 from r0's new value.
    let p = Project::new("arm-thumbs");
    p.run(&["add", "--no-deps", &fx("arm/thumbs")]);
    let c = p.run(&["export-c", "thumbs"]);
    for want in [
        "set_hook(on_signal, a1);",
        "        fflush(*(int32_t*)r4);",
        "(r0 != 0 ? __builtin_clz(r0) : 32) >> 5",
        "run(a1->f_0, a1->f_4);",
    ] {
        assert_has(&c, want);
    }
    for (switch, old) in [
        ("KIRE_ARM32_THUMB_TWINS_OFF", "set_hook(on_signal_62d, a1);"),
        // (Passed its argument since change 631: the entry is seen as
        // an import's stub there too.)
        ("KIRE_ARM32_PLT_THUMB_OFF", "((char*)fflush + 0x4))(*(int32_t*)r4);"),
        ("KIRE_CLZ_ZERO_OFF", "return (uint32_t)__builtin_clz(a2 - a1) >> 5;"),
        ("KIRE_ARM32_LDM_BASE_OFF", "run(r0, *(int32_t*)((char*)r0 + 4));"),
    ] {
        let (_, off, _) = p.try_run_env(&["export-c", "thumbs"], &[(switch, "1")]);
        assert!(off.contains(old), "{switch}: {off}");
    }
    // The emulator the same: `ldm r0, {r0, r1}` and `ldrd r0, r1, [r0]`
    // add the two words, not the second read from the first's value.
    let spec = |at: &str| {
        format!(
            r#"--run={{"buffers": {{"a": {{"size": 8, "hex": "0500000006000000"}}}}, "calls": [{{"function": "{at}", "args": [{{"buffer": "a"}}]}}]}}"#
        )
    };
    for at in ["0x0", "0xc"] {
        let args = [spec(at), "-b".into(), "binary".into(), "-m".into(), "arm".into(), fx("run/objrun-arm-ldm.bin")];
        let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let out = objdump(&args);
        assert!(out.contains("= 11 (0xb)"), "{at}: {out}");
        let off = objdump_env(&args, &[("KIRE_ARM32_LDM_BASE_OFF", "1")]);
        assert!(!off.contains("= 11 (0xb)"), "{at}: {off}");
    }
}

#[test]
fn x86_conventions_declared_in_c_that_compiles() {
    // regs32.c (change 378): a 32-bit function that takes its first
    // arguments in registers declared and defined with its convention in
    // C that compiles (GCC's regparm, fastcall, thiscall), so the
    // recompiled callers pass them there; KIRE_X86_CONV_DECL_OFF: as
    // before, cdecl.
    let p = Project::new("x86-conventions");
    p.run(&["add", "--no-deps", &fx("decompile/regs32")]);
    let c = p.run(&["export-c", "regs32"]);
    for want in [
        "int __attribute__((regparm(3))) scale(int x, int y, int z);",
        "int __attribute__((regparm(3))) rp3(int x, int y, int z)\n{",
        "int __attribute__((fastcall)) fc(int x, int y, int z);",
        "int __attribute__((thiscall)) tc(struct S* s, int y);",
    ] {
        assert_has(&c, want);
    }
    let (_, off, _) = p.try_run_env(&["export-c", "regs32"], &[("KIRE_X86_CONV_DECL_OFF", "1")]);
    assert!(off.contains("int rp3(int x, int y, int z);") && !off.contains("regparm"), "{off}");
}

#[test]
fn windows_api_stdcall_in_c_that_compiles() {
    // pairs32.c (change 381): on 32-bit Windows, C that compiles declares
    // the Windows API's functions stdcall, and the program's own that take
    // their arguments off (`ret 4`: a thread procedure), so the
    // recompiled callers don't take them off again.
    let p = Project::new("stdcall-decl");
    p.run(&["add", "--no-deps", &fx("mingw/pairs32.exe")]);
    let c = p.run(&["export-c", "pairs32.exe"]);
    for want in [
        "void __attribute__((stdcall)) EnterCriticalSection(LPVOID cs);",
        "DWORD __attribute__((stdcall)) GetTickCount(void);",
        "DWORD __attribute__((stdcall)) _worker_4(LPVOID p);",
        // (As values through `void*`, 386: MSVC takes a stdcall function
        // for no pointer to a cdecl one.)
        "_start_routine = (void*)_worker_4;",
        "_window_proc = (void*)DefWindowProcW;",
    ] {
        assert_has(&c, want);
    }
    let (_, off, _) = p.try_run_env(&["export-c", "pairs32.exe"], &[("KIRE_X86_CONV_FN_VALUE_OFF", "1")]);
    assert!(off.contains("_start_routine = _worker_4;"), "{off}");
    let (_, off, _) = p.try_run_env(&["export-c", "pairs32.exe"], &[("KIRE_X86_STDCALL_DECL_OFF", "1")]);
    assert!(off.contains("void EnterCriticalSection(LPVOID cs);") && !off.contains("stdcall"), "{off}");
}

#[test]
fn arm32_conditional_compare_and_changeable_tables() {
    // condcmp.c (change 381): `cmp r2, #44; cmpls r0, #0; beq` the flags of
    // one compare or the other (not a `flags` never set); a pointer to
    // `close` in a table of writable data loaded from it (the program can
    // change it: SQLite's `aSyscall`), not taken for `close` itself, and
    // called as returning `close`'s int (382); a
    // `long long` parameter passed on the stack read as one value; the
    // prelude defining ARM's and MIPS's reversals and counts; `cmn` with a
    // constant the compare it is (384).
    let p = Project::new("arm-condcmp");
    p.run(&["add", "--no-deps", &fx("arm/condcmp")]);
    let c = p.run(&["export-c", "condcmp"]);
    for want in [
        "<= 44 ? nl == 0 : ",
        // (Returning `close`'s int, 382: -1 not 0xffffffff.)
        "((int32_t (*)())table[1].current)(fd)",
        "n64_2 = m % n;",
        // (`cmn r0, #3; movhi`, 384: as `cmp r0, #-3`.)
        // (`result` used only unsigned: a `uint32_t`, the constant as
        // the unsigned number it is; change 518.)
        "result > 0xfffffffd ? 7",
    ] {
        assert_has(&c, want);
    }
    // (The whole preamble, with ARM's reversals: a unit carries only the
    // helpers it uses since 496.)
    let (_, c, _) = p.try_run_env(&["export-c", "condcmp"], &[("KIRE_ALL_HELPERS", "1")]);
    for want in ["static inline uint32_t __rev16(uint32_t x)", "static inline uint32_t __rbit(uint32_t x)"] {
        assert_has(&c, want);
    }
    assert!(!c.contains("extern int64_t flags;"), "{c}");
    let (_, off, _) = p.try_run_env(&["export-c", "condcmp"], &[("KIRE_STACK_PAIRS64_OFF", "1")]);
    assert!(!off.contains("n64_2 = m % n;"), "{off}");
    let (_, off, _) = p.try_run_env(&["export-c", "condcmp"], &[("KIRE_ARM32_COND_FLAGS_OFF", "1")]);
    assert!(off.contains("extern int64_t flags;") || off.contains("(!flags)"), "{off}");
    let (_, off, _) = p.try_run_env(&["export-c", "condcmp"], &[("KIRE_WRITABLE_SLOTS_OFF", "1")]);
    assert!(off.contains("((int64_t (*)())close)(fd);"), "{off}");
    let (_, off, _) = p.try_run_env(&["export-c", "condcmp"], &[("KIRE_WRITABLE_SLOTS_RET_OFF", "1")]);
    assert!(off.contains("((int64_t (*)())table[1].current)(fd)"), "{off}");
    // (Since change 625 hi after an addition's flags is C and not Z
    // anyway: both off for the old `__unknown`.)
    let (_, off, _) = p.try_run_env(
        &["export-c", "condcmp"],
        &[("KIRE_ARM32_CMN_IMM_OFF", "1"), ("KIRE_ARM32_ADD_HI_OFF", "1")],
    );
    assert!(off.contains("__unknown(\"hi\")"), "{off}");
}

#[test]
fn where_a_type_is_used() {
    // structs.c at -O0 with DWARF: a type's "Used by" (the members of
    // other types that are it or point to it, the functions taking or
    // returning it, the fields read through its pointers, by name).
    let p = Project::new("type-users");
    p.run(&["add", "--no-deps", &fx("decompile/structs-O0g")]);
    let out = p.run(&["type", "structs-O0g", "node"]);
    for want in [
        "Used by:",
        "struct list: node* head",
        "struct node: node* next",
        "count_pos (0x11d3): parameter 1 (struct node* n)",
        "push (0x1212): result (struct node*)",
        "+0x10 next: 1 function, 0 writes",
    ] {
        assert_has(&out, want);
    }
    let out = p.run(&["type", "structs-O0g", "point"]);
    assert_has(&out, "struct node: point pos");
    let (_, off, _) = p.try_run_env(&["type", "structs-O0g", "node"], &[("KIRE_TYPE_USERS_OFF", "1")]);
    assert!(off.contains("struct node") && !off.contains("Used by"), "{off}");
}

#[test]
fn object_files_and_raw_code_run() {
    // objrun.c (change 370) compiled to object files, run without a
    // project: each laid out (sections placed, relocations applied,
    // strlen and malloc reaching the emulator's stand-ins), for x86-64,
    // 32-bit x86, AArch64 and 32-bit ARM (Thumb); and the x86-64 code as
    // raw bytes.
    let spec = r#"--run={"buffers": {"a": {"size": 16, "hex": "01000000020000000300000004000000"}, "p": {"size": 8, "hex": "0100000002000000"}, "q": {"size": 8, "hex": "0400000006000000"}, "v": {"size": 24, "hex": "000000000000f03f00000000000000400000000000000840"}}, "calls": [{"function": "sum", "args": [{"buffer": "a"}, 4]}, {"function": "lookup", "args": [6]}, {"function": "lookup", "args": [1]}, {"function": "dist2", "args": [{"buffer": "p"}, {"buffer": "q"}]}, {"function": "dup_upper", "args": [{"string": "hello, World"}]}, {"function": "avg", "args": [{"buffer": "v"}, 3]}]}"#;
    for arch in ["x64", "x86", "a64", "arm"] {
        let out = objdump(&[spec, &fx(&format!("run/objrun-{arch}.o"))]);
        for want in [
            "sum({\"buffer\":\"a\"}, 4) = 10 (0xa)",
            "lookup(6) = 30 (0x1e)",
            "lookup(1) = 20 (0x14)",
            "dist2({\"buffer\":\"p\"}, {\"buffer\":\"q\"}) = 25 (0x19)",
            "pointing to \"HELLO, WORLD\"",
            "float 2 after",
            "called: malloc (1x), strlen (1x)",
            "counter (4 bytes): 02000000",
        ] {
            assert!(out.contains(want), "{arch}: {want}\n{out}");
        }
    }
    // (AArch64's `ldp w0, w2, [x0]`: the second word at the address as it
    // was; dist2 read 0x5 before.)
    let off = objdump_env(
        &[spec, &fx("run/objrun-a64.o")],
        &[("KIRE_ARM64_LDP_BASE_OFF", "1")],
    );
    assert!(off.contains("reads 0x5"), "{off}");
    // Raw code: the start, or an address.
    let out = objdump(&[
        r#"--run={"buffers": {"a": {"size": 8, "hex": "0500000006000000"}}, "calls": [{"args": [{"buffer": "a"}, 2]}]}"#,
        "-b",
        "binary",
        "-m",
        "i386:x86-64",
        &fx("run/objrun-x64.bin"),
    ]);
    assert!(out.contains("sub_0({\"buffer\":\"a\"}, 2) = 11 (0xb)"), "{out}");
}

#[test]
fn run_side_by_side_with_an_object_file() {
    // `db run --against` (change 370): objrun.c's program, and the same
    // calls to the functions of the same names in an object file beside
    // it (its other names the binary's, its global the binary's too):
    // objrun.c itself the same; with two bugs, those two found. x86-64
    // and AArch64.
    let p = Project::new("run-against");
    p.run(&["add", "--no-deps", &fx("run/objrun-x64"), &fx("run/objrun-a64")]);
    let spec = r#"{"buffers": {"a": {"size": 16, "hex": "01000000020000000300000004000000"}, "p": {"size": 8, "hex": "0100000002000000"}, "q": {"size": 8, "hex": "0400000006000000"}}, "calls": [{"function": "sum", "args": [{"buffer": "a"}, 4]}, {"function": "lookup", "args": [6]}, {"function": "dist2", "args": [{"buffer": "p"}, {"buffer": "q"}]}, {"function": "dup_upper", "args": [{"string": "hello, World"}]}]}"#;
    for arch in ["x64", "a64"] {
        let bin = format!("objrun-{arch}");
        let out = p.run(&["run", &bin, "--spec", spec, "--against", &fx(&format!("run/objrun-{arch}.o"))]);
        assert_has(&out, "the same: results, buffers, data written, calls and output");
        let out = p.run(&["run", &bin, "--spec", spec, "--against", &fx(&format!("run/objrun-bug-{arch}.o"))]);
        assert_has(&out, "call 1 (sum): returned 0xa in the binary, 0x6 in the other");
        assert_has(&out, "call 2 (lookup): returned 0x1e in the binary, 0xa in the other");
        assert!(!out.contains("data written differs") && !out.contains("call 3"), "{out}");
    }
    // The object's own `counter` (KIRE_OBJLINK_SHARED_DATA_OFF): its
    // writes aren't the binary's.
    let (_, off, _) = p.try_run_env(
        &["run", "objrun-a64", "--spec", spec, "--against", &fx("run/objrun-a64.o")],
        &[("KIRE_OBJLINK_SHARED_DATA_OFF", "1")],
    );
    assert!(off.contains("the binary's data written differs"), "{off}");
}

#[test]
fn run_stepped_and_stopped_at_a_breakpoint() {
    // `db run --step N` / `--break ADDRESS` (change 374): the run stopped
    // before instruction N, or at an address (and on past it with a
    // spec's `from`), and the machine's state there.
    let p = Project::new("run-step");
    p.run(&["add", "--no-deps", &fx("run/objrun-x64")]);
    let out = p.run(&["run", "objrun-x64", "--spec", r#"{"buffers": {"a": {"size": 16, "hex": "01000000020000000300000004000000"}}, "calls": [{"function": "sum", "args": [{"buffer": "a"}, 4]}]}"#, "--step", "5"]);
    assert_has(&out, "sum({\"buffer\":\"a\"}, 4): paused after 5 steps");
    assert_has(&out, "paused before instruction 6 at 4011ed (sum+0xd): lea    rdx,[rdi+rsi*4]");
    assert_has(&out, "rsi=4 rdi=1000004000");
    assert_has(&out, "the run's return");
    // lookup's table read, the second time it runs.
    let spec = r#"{"calls": [{"function": "lookup", "args": [6]}, {"function": "lookup", "args": [1]}], "pause": {"at": ["0x40121e"], "from": 4}, "show_memory": [{"address": "0x402010", "size": 16}]}"#;
    let out = p.run(&["run", "objrun-x64", "--spec", spec]);
    assert_has(&out, "lookup(6) = 30 (0x1e)");
    assert_has(&out, "paused before instruction 9 at 40121e (lookup+0xe)");
    assert_has(&out, "rdi=1");
    assert_has(&out, "memory at 402010: 0a000000140000001e00000028000000");
    let out = p.run(&["run", "objrun-x64", "lookup", "6", "--break", "40121e"]);
    assert_has(&out, "paused before instruction 4 at 40121e");
}

#[test]
fn run_on_memory_dumps() {
    // `db run --dump` (change 375): memory from a dump as a run's. Raw
    // memory at an address (two struct pt for dist2); a core file and a
    // minidump of a thread stopped at dist2's start (rdi and rsi the
    // points, the return address 0x5000002000), run on from there
    // (`--from-dump`). The dumps are written by mkdumps.py, nothing run.
    let p = Project::new("run-dumps");
    p.run(&["add", "--no-deps", &fx("run/objrun-x64")]);
    let raw = format!("{}@0x5000000000", fx("run/objrun-pts.bin"));
    let out = p.run(&["run", "objrun-x64", "dist2", "0x5000000000", "0x5000000008", "--dump", &raw]);
    assert_has(&out, "= 25 (0x19)");
    assert_has(&out, "dump loaded: ");
    for (f, what) in [("run/objrun-x64.core", "a core file: 1 segments"), ("run/objrun-x64.dmp", "a minidump: 1 ranges")] {
        let out = p.run(&["run", "objrun-x64", "--dump", &fx(f), "--from-dump", "--break", "5000002000"]);
        assert_has(&out, "the dump's thread at 0x401230: paused after 11 steps");
        assert_has(&out, what);
        assert_has(&out, "rax=19");
        assert_has(&out, "rsi=5000000008 rdi=5000000000");
    }
    let (_, off, err) = p.try_run_env(
        &["run", "objrun-x64", "--dump", &fx("run/objrun-x64.core"), "--from-dump"],
        &[("KIRE_RUN_DUMPS_OFF", "1")],
    );
    assert!(off.is_empty() && err.contains("needs a dump"), "{off}{err}");
}

#[test]
fn msvc_64_bit_helpers_are_the_operators() {
    // 32-bit MSVC without its PDB: `__alldiv`, `__allrem`, `__allmul`,
    // `__aullshr`, ... named from their code, their calls the operators,
    // a signed one's right side signed too (change 439; with
    // KIRE_SIGNED_DIVISOR_OFF, C divided unsigned).
    let f = fx("decompile/lldiv32.exe");
    let dec = |a: &str, env: &[(&str, &str)]| {
        let mut c = kire_cmd();
        c.args([&format!("--decompile={a}"), "--no-debug-files", &f]);
        c.envs(env.iter().copied());
        String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned()
    };
    // (Its two 64-bit parameters as two halves each, as before change 543,
    // which makes them one each: `int64_t a1, int64_t a2`.)
    let pairs = dec("0x401010", &[]);
    assert_has(&pairs, "int64_t sub_401010(int64_t a1, int64_t a2)");
    let halves = [("KIRE_X86_PAIR_PARAMS_OFF", "1")];
    let div = dec("0x401010", &halves);
    assert_has(&div, "<< 32) / (int64_t)((uint64_t)(uint32_t)a3 | (uint64_t)(uint32_t)a4 << 32);");
    assert_has(&div, "<< 32) % (int64_t)((uint64_t)(uint32_t)a3");
    let off = dec("0x401010", &[("KIRE_SIGNED_DIVISOR_OFF", "1"), halves[0]]);
    assert_has(&off, "<< 32) / ((uint64_t)(uint32_t)a3 | (uint64_t)(uint32_t)a4 << 32);");
    let mix = dec("0x401150", &halves);
    for op in [") % (", ") * (", ") / (", ") >> (uint64_t)", ") << (uint64_t)"] {
        assert_has(&mix, op);
    }
    assert!(!mix.contains("__a"), "{mix}");
    let mix = dec("0x401150", &[]);
    for op in ["a1 % (", "a1 * a2", "a1 / ("] {
        assert_has(&mix, op);
    }
    assert!(!mix.contains("__a"), "{mix}");
    // (And without the MSVC signature sets, which name it `__allmul`:
    // change 503.)
    let raw = dec("0x401150", &[("KIRE_MSVC_HELPERS_OFF", "1"), ("KIRE_MSVC_SIGS_OFF", "1")]);
    assert_has(&raw, "sub_4012d0(");
}

#[test]
fn byte_results_with_the_rest_of_eax_kept() {
    // 32-bit MSVC's CRT returns its `bool`s in `al`, the rest of eax as
    // it was (`and eax, 0xffffff00` for `xor al, al`): a byte result,
    // not an `int` whose high bytes the C makes 0 (change 441; with
    // KIRE_BYTE_CLEARED_32_OFF, an `int32_t`).
    let run = |off: bool| {
        let mut c = kire_cmd();
        c.args(["--decompile=0x401e0e", "--no-debug-files", &fx("decompile/pushes32.exe")]);
        if off {
            c.env("KIRE_BYTE_CLEARED_32_OFF", "1");
        }
        String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned()
    };
    assert_has(&run(false), "\nuint8_t sub_401e0e()\n");
    assert_has(&run(true), "\nint32_t sub_401e0e()\n");
}

#[test]
fn narrow_constants_compared_unsigned_when_no_sign_is_known() {
    // `(cl & 0xe0) == 0xc0` with cl a `uint8_t` (the CRT's UTF-8 lead
    // byte length): not `(cl & -32) == -64`, never true in C (change 442;
    // with KIRE_NARROW_EQ_CAST_OFF, as before).
    let run = |off: bool| {
        let mut c = kire_cmd();
        c.args(["--decompile=0x409885", "--no-debug-files", &fx("decompile/lldiv32.exe")]);
        if off {
            c.env("KIRE_NARROW_EQ_CAST_OFF", "1");
        }
        String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned()
    };
    let on = run(false);
    assert_has(&on, "if ((uint8_t)(cl & -32) == 192) {");
    assert!(!on.contains("== -64"), "{on}");
    assert_has(&run(true), "if ((cl & -32) == -64) {");
}

#[test]
fn byte_copied_into_each_of_four_is_no_remainder() {
    // MSVC's x86 memset: `movzx eax, byte [esp+8]; imul eax, 0x01010101`,
    // the byte in each of four, had been taken for a remainder by 256 on
    // the byte, written `(uint8_t)(a2 % 0)` (change 443; with
    // KIRE_DIVISOR_FITS_OFF, as before).
    let run = |off: bool| {
        let mut c = kire_cmd();
        c.args(["--decompile=0x401f70", "--no-debug-files", &fx("decompile/x87helpers.exe")]);
        if off {
            c.env("KIRE_DIVISOR_FITS_OFF", "1");
        }
        String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned()
    };
    let on = run(false);
    assert_has(&on, " = (uint32_t)(uint8_t)a2 * 0x1010101;");
    assert!(!on.contains("% 0)"), "{on}");
    // (Given to a byte variable without the cast since change 533.)
    assert_has(&run(true), "al = a2 % 0;");
}

#[test]
fn strings_the_code_builds_found_by_the_analysis() {
    // The strings the code builds with stores, from the functions as the
    // whole-program analysis lifted them (change 446: the strings list
    // had lifted every function again, an hour and more on Spotify's
    // libcef.dll): the same ones as before (KIRE_BUILT_IN_ANALYSIS_OFF).
    let q = "select printf('%x', address), text, xrefs from strings where xrefs like '%(store)%' order by address";
    let p = Project::new("builtwpa");
    let (_, _, err) = p.try_run_env(&["add", "--no-deps", "--no-code", &fx("built/built.exe")], &[("KIRE_PROGRESS", "1")]);
    assert_has(&err, "strings the code builds, from the functions lifted done in ");
    let on = p.run(&["sql", q]);
    assert_has(&on, "hello world, this is\t1400014e4 <fill+0x14> (store), 1400014f1 <fill+0x21> (store)");
    let r = Project::new("builtwpa_off");
    r.try_run_env(&["add", "--no-deps", "--no-code", &fx("built/built.exe")], &[("KIRE_BUILT_IN_ANALYSIS_OFF", "1")]);
    assert_eq!(on, r.run(&["sql", q]));
}

#[test]
fn decompiled_code_kept_as_it_is_done() {
    // `db add` keeping the decompiled code: each thread the next function
    // when free, a thousand a transaction as they are done (change 450:
    // fixed runs and all at the end had kept one core busy, and nothing in
    // the project for hours, on Spotify's libcef.dll); the same code as
    // before (KIRE_KEEP_CODE_AT_END).
    let q = "select printf('%x', f.address), length(k.body), hex(substr(k.body, 1, 60)) from code_cache k \
             join functions f on f.id = k.function_id where k.kind = 'decompile' order by f.address";
    let p = Project::new("keepcode");
    let out = p.run(&["add", "--no-deps", &fx("decompile/pushes32.exe")]);
    assert_has(&out, "decompiled code kept for ");
    let new = p.run(&["sql", q]);
    let r = Project::new("keepcode_old");
    r.try_run_env(&["add", "--no-deps", &fx("decompile/pushes32.exe")], &[("KIRE_KEEP_CODE_AT_END", "1")]);
    assert_eq!(new, r.run(&["sql", q]));
    assert!(new.lines().count() > 100, "{new}");
}

#[test]
fn msvc_conversions_of_64_bit_integers() {
    // 32-bit MSVC's `__ltod3`, `__ultod3`, `__dtol3`, `__dtoul3` (edx:ecx
    // and xmm0, their own convention), named by their code and their calls
    // (and `jmp __dtoul3` after a function's padding) the conversions
    // (change 451); with KIRE_MSVC_CONVERSIONS_OFF, calls as before.
    let f = fx("decompile/conv64.exe");
    let dec = |a: &str, env: &[(&str, &str)]| {
        let mut c = kire_cmd();
        c.args([&format!("--decompile={a}"), "--no-debug-files", &f]);
        c.envs(env.iter().copied());
        String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned()
    };
    assert_has(&dec("0x401010", &[]), "arg_4 = (double)__bits_int64_t(arg_4) * 0.5;");
    assert_has(&dec("0x401030", &[]), "arg_4 = __u64_to_double(__bits_int64_t(arg_4)) + 1.0;");
    assert_has(&dec("0x401130", &[]), "return (int64_t)(__bits_double(a1) * 3.0);");
    let u = dec("0x401150", &[]);
    assert_has(&u, "return __double_to_u64(__bits_double(a1) + 2.0);");
    assert!(!u.contains("not reached"), "{u}");
    // (The high half the bytes of `arg_4` since change 837.)
    assert_has(
        &dec("0x401010", &[("KIRE_MSVC_CONVERSIONS_OFF", "1")]),
        "__ltod3(*(int32_t*)&arg_4, (*(int32_t*)((char*)&arg_4 + 4)));",
    );
}

#[test]
fn msvc_sse2_math_without_a_pdb() {
    // 32-bit MSVC's SSE2 math functions (`__libm_sse2_sin_precise`: xmm0,
    // and xmm1 for a second, in; xmm0 out), named by their code (their
    // fallback's x87 function names them) and their calls the C
    // functions; the x87 ones that jump on with a short jump (`__CIcosh`)
    // too (change 457). With KIRE_SSE2_MATH_OFF and KIRE_X87_SHORT_JMP_OFF,
    // calls that take nothing, as before.
    let f = fx("decompile/math32.exe");
    let run = |args: &[&str], env: &[(&str, &str)]| {
        let mut c = kire_cmd();
        c.args(args).arg("--no-debug-files").arg(&f);
        c.envs(env.iter().copied());
        String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned()
    };
    let funcs = run(&["--functions"], &[]);
    for (a, n) in [
        ("004099b0", "acos"),
        ("00409ed0", "asin"),
        ("0040a420", "atan"),
        ("0040a710", "cos"),
        ("0040a8d0", "exp"),
        ("0040abb0", "log10"),
        ("0040ae70", "log"),
        ("0040b100", "pow"),
        ("0040bc50", "sin"),
        ("0040be20", "sqrt"),
        ("0040bf20", "tan"),
    ] {
        let line = funcs.lines().find(|l| l.starts_with(a)).unwrap_or_default();
        assert!(line.ends_with(&format!(" __libm_sse2_{n}_precise")), "{a}: {line}");
    }
    let dec = |a: &str, env: &[(&str, &str)]| run(&[&format!("--decompile={a}")], env);
    for (a, want) in [
        ("0x401010", "return asin(__bits_double(a1)) + acos(__bits_double(a1)) + atan(__bits_double(a1));"),
        ("0x401060", "return exp(__bits_double(a1)) - log(__bits_double(a1) + 3.0);"),
        ("0x4010b0", "return tanh(__bits_double(x)) + (cosh(__bits_double(x)) + sinh(__bits_double(x)));"),
        ("0x401270", "return pow(__bits_double(a1), __bits_double(a2)) + 1.0;"),
        ("0x4013c0", "return atan2(__bits_double(y), __bits_double(x)) + tan(__bits_double(y));"),
        ("0x401400", "return cos(__bits_double(a1)) + (var_8 + var_8);"),
    ] {
        assert_has(&dec(a, &[]), want);
    }
    // (The helper itself returns nothing in eax: its calls read none.)
    assert_has(&dec("0x40a8d0", &[]), "void __libm_sse2_exp_precise()");
    let off = [("KIRE_SSE2_MATH_OFF", "1"), ("KIRE_X87_SHORT_JMP_OFF", "1")];
    let old = dec("0x401060", &off);
    assert_has(&old, "sub_40a8d0();");
    assert!(!old.contains("exp("), "{old}");
    let old = dec("0x4010b0", &off);
    assert!(old.contains("sinh(") && !old.contains("cosh("), "{old}");
}

#[test]
fn decompiled_code_kept_with_one_set_up() {
    // `db add` keeping the decompiled code: the project's facts read and
    // the decompiler set up once for all the threads (change 452: each had
    // done it itself, half an hour and 30 GB before the first function of
    // Spotify's libcef.dll); the same code as each its own
    // (KIRE_CODE_SETUP_PER_THREAD).
    let q = "select printf('%x', f.address), length(k.body), hex(substr(k.body, 1, 60)) from code_cache k \
             join functions f on f.id = k.function_id where k.kind = 'decompile' order by f.address";
    let p = Project::new("keepcode1");
    p.run(&["add", "--no-deps", &fx("decompile/lldiv32.exe")]);
    let shared = p.run(&["sql", q]);
    let r = Project::new("keepcode1_each");
    r.try_run_env(&["add", "--no-deps", &fx("decompile/lldiv32.exe")], &[("KIRE_CODE_SETUP_PER_THREAD", "1")]);
    assert_eq!(shared, r.run(&["sql", q]));
    assert!(shared.lines().count() > 100, "{shared}");
}

#[test]
fn decompiled_code_kept_the_same_without_the_whole_program_each_time() {
    // The code step's per-function work that had read or copied what is
    // as big as the whole program (change 459): each function's links read
    // all its functions (KIRE_LINKS_EACH), a function with stack slots seen
    // as unions copied all its types (KIRE_TYPES_COPY_EACH), naming
    // variables made a set of all type names (KIRE_TYPE_NAMES_SET). Spotify's
    // libcef.dll: 15 functions a second. The same code either way, unions
    // and links and all.
    let q = "select printf('%x', f.address), k.body from code_cache k \
             join functions f on f.id = k.function_id where k.kind = 'decompile' order by f.address";
    let p = Project::new("keepcode_wholeonce");
    p.run(&["add", "--no-deps", &fx("decompile/lldiv32.exe")]);
    let now = p.run(&["sql", q]);
    let r = Project::new("keepcode_wholeeach");
    r.try_run_env(
        &["add", "--no-deps", &fx("decompile/lldiv32.exe")],
        &[("KIRE_LINKS_EACH", "1"), ("KIRE_TYPES_COPY_EACH", "1"), ("KIRE_TYPE_NAMES_SET", "1")],
    );
    assert_eq!(now, r.run(&["sql", q]));
    assert!(now.contains("union {") && now.contains("\"links\":{\"sub_"), "{}", &now[..2000.min(now.len())]);
}

#[test]
fn kept_code_of_older_builds_current() {
    // Kept code is current while its format and the project's generation
    // are, whichever build made it (change 461: each build had made all of
    // it out of date; you: a new architecture alone shouldn't mean
    // decompiling all of Windows's libraries or libcef.dll again); stamps
    // from before that (`0.1.220:SOURCE/GEN`) too. Another format is out
    // of date; `cache --refresh` makes again what older builds made;
    // KIRE_CODE_BUILD_STAMP: only this build's is current, as before.
    let p = Project::new("olderbuilds");
    p.run(&["add", "--no-deps", &fx("decompile/structval")]);
    let status = |p: &Project, env: &[(&str, &str)]| -> (usize, usize) {
        let out = p.try_run_env(&["cache"], env).1;
        let n = |pat: &str| -> usize {
            out.split(pat)
                .nth(1)
                .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).find(|t| !t.is_empty()))
                .and_then(|t| t.parse().ok())
                .unwrap_or_else(|| panic!("{out}"))
        };
        (n("decompiled "), n("current ("))
    };
    let (current, older) = status(&p, &[]);
    assert!(current > 10 && older == 0, "{current} {older}");
    let total = scalar(&p, "SELECT COUNT(*) FROM code_cache WHERE kind = 'decompile'");
    let generation = scalar(&p, "SELECT value FROM meta WHERE key = 'generation'");
    let c = rusqlite::Connection::open(&p.db).unwrap();
    // (Half by a later build of another version, half from before 461.)
    c.execute_batch(&format!(
        "UPDATE code_cache SET stamp = 'code1/{generation}/0.1.299:abcdef' WHERE function_id % 2 = 0;
         UPDATE code_cache SET stamp = '0.1.220:0123456789abcdef/{generation}' WHERE function_id % 2 = 1;"
    ))
    .unwrap();
    let (cur, older) = status(&p, &[]);
    assert_eq!((cur, older), (current, current), "{total}");
    let (cur, _) = status(&p, &[("KIRE_CODE_BUILD_STAMP", "1")]);
    assert_eq!(cur, 0);
    // A stamp from before 461 of another generation: out of date.
    c.execute_batch("UPDATE code_cache SET stamp = '0.1.220:0123456789abcdef/999999' WHERE function_id % 2 = 1")
        .unwrap();
    let (cur, _) = status(&p, &[]);
    assert!(cur < current && cur > 0, "{cur} of {current}");
    // Made again by this build.
    assert_has(&p.run(&["cache", "--refresh"]), "kept disassembly listings of older builds dropped");
    assert_eq!(status(&p, &[]), (current, 0));
    // Another format: out of date.
    c.execute_batch(&format!("UPDATE code_cache SET stamp = 'code2/{generation}/x'")).unwrap();
    let (cur, _) = status(&p, &[]);
    assert_eq!(cur, 0);
}

#[test]
fn analysis_of_another_build_current_until_refresh() {
    // A binary another build analysed (its last full run's version line)
    // stays current under the same analysis version: opening the project
    // doesn't analyse it again; `db cache` names it, `--refresh` analyses
    // it again first (you, 2026-12-17: libcef.dll analysed again on every
    // build); KIRE_CACHE_REFRESH_KEEPS_ANALYSIS keeps it. Change 921.
    let p = Project::new("otherbuild");
    p.run(&["add", "--no-deps", &fx("decompile/structval")]);
    let runs = |p: &Project| scalar(p, "SELECT COUNT(*) FROM analysis_runs");
    let before = runs(&p);
    assert!(!p.run(&["cache"]).contains("analysed by another build"));
    let c = rusqlite::Connection::open(&p.db).unwrap();
    c.execute_batch("UPDATE analysis_runs SET rsobjdump = 'kire 2026.01.01 (0123abc, 2026-01-01 10:00), analysis 223'")
        .unwrap();
    // Named, not analysed again by being opened.
    assert_has(&p.run(&["cache"]), "analysis: 1 binary analysed by another build (structval)");
    assert_eq!(runs(&p), before);
    // Kept with the switch.
    p.try_run_env(&["cache", "--refresh"], &[("KIRE_CACHE_REFRESH_KEEPS_ANALYSIS", "1")]);
    assert_eq!(runs(&p), before);
    // Analysed again by --refresh, and current after.
    assert_has(&p.run(&["cache", "--refresh"]), "structval: analysed again");
    assert_eq!(runs(&p), format!("{}", before.parse::<i64>().unwrap() + 1));
    let why = scalar(&p, "SELECT why FROM analysis_runs ORDER BY id DESC LIMIT 1");
    assert!(why.starts_with("db cache --refresh: analysed by another build (kire 2026.01.01"), "{why}");
    assert!(!p.run(&["cache"]).contains("analysed by another build"));
}

#[test]
fn vm_unpacked_and_devirtualized() {
    // Two ELF64 builds and two PE32+ builds of identical virtualised code
    // (vmtest.py: randomized opcodes, rolling bytecode keys, handler layouts,
    // VM registers, and NAND/cmov obfuscation in build 2). `db add --unpack`
    // unpacks each in-place image beside it as `NAME.unpacked*`, analyses the
    // unpacked functions through the VM IR layer (`decompile::vmir`), and
    // recovers identical C across both builds for branches, loops, pointer
    // loads/stores, and native helper calls.
    let p = Project::new("vm_devirt");
    let out = p.run(&[
        "add",
        "--no-deps",
        "--unpack",
        &fx("protector/vmp_elf_1"),
        &fx("protector/vmp_elf_2"),
        &fx("protector/vmp_pe_1.exe"),
        &fx("protector/vmp_pe_2.exe"),
    ]);
    assert_has(&out, "unpacked vmp_elf_1:");
    assert_has(&out, "unpacked vmp_elf_2:");
    assert_has(&out, "unpacked vmp_pe_1.exe:");
    assert_has(&out, "unpacked vmp_pe_2.exe:");

    let carved = p.dir.join("project.carved");
    let body_only = |text: &str| -> String {
        text.lines()
            .skip_while(|l| !l.contains("vm_"))
            .skip(1)
            .filter(|l| !l.starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    };

    for pair in [
        ("vmp_elf_1.unpacked", "vmp_elf_2.unpacked"),
        ("vmp_pe_1.unpacked.exe", "vmp_pe_2.unpacked.exe"),
    ] {
        let f1 = carved.join(pair.0).to_string_lossy().into_owned();
        let f2 = carved.join(pair.1).to_string_lossy().into_owned();

        // Both builds run to the exact same values in the emulator.
        for b in [pair.0, pair.1] {
            assert_has(&p.run(&["run", b, "vm_compute", "10", "3", "5"]), "= 33 (0x21)");
            assert_has(&p.run(&["run", b, "vm_compute", "10", "11", "5"]), "= 6 (0x6)");
            assert_has(&p.run(&["run", b, "vm_sum", "10"]), "= 45 (0x2d)");
            assert_has(&p.run(&["run", b, "vm_call", "7"]), "= 9328 (0x2470)");
        }

        // 1. Branch + arithmetic + NAND simplification
        let c1 = objdump(&["--decompile=vm_compute", &f1]);
        let c2 = objdump(&["--decompile=vm_compute", &f2]);
        assert_has(&c1, "devirtualized via VM IR");
        assert_has(&c1, "(uint64_t)(a1 ^ a2) <= (uint64_t)a3");
        assert_has(&c1, "a2 - a3 & 255");
        assert_has(&c1, "a1 * 3 + a2");
        assert_eq!(body_only(&c1), body_only(&c2), "{c1}\n---\n{c2}");

        // 2. Loop back-edge variable promotion + header condition generalization
        let s1 = objdump(&["--decompile=vm_sum", &f1]);
        let s2 = objdump(&["--decompile=vm_sum", &f2]);
        assert_has(&s1, "devirtualized via VM IR");
        assert_has(&s1, "while ((uint64_t)");
        assert_has(&s1, "< (uint64_t)a1)");
        assert_has(&s1, "+=");
        assert_has(&s1, "++");
        assert_eq!(body_only(&s1), body_only(&s2), "{s1}\n---\n{s2}");

        // 3. Symbolic pointer dereference load + store + type inference
        let m1 = objdump(&["--decompile=vm_mem", &f1]);
        let m2 = objdump(&["--decompile=vm_mem", &f2]);
        assert_has(&m1, "devirtualized via VM IR");
        assert_has(&m1, "int32_t vm_mem(int32_t* a1, int32_t a2)");
        assert_has(&m1, "*a1 =");
        assert_eq!(body_only(&m1), body_only(&m2), "{m1}\n---\n{m2}");

        // 4. Native intra-binary call out of the VM
        let k1 = objdump(&["--decompile=vm_call", &f1]);
        let k2 = objdump(&["--decompile=vm_call", &f2]);
        assert_has(&k1, "devirtualized via VM IR");
        assert_has(&k1, "return native_helper(a1 + 5) * 2;");
        assert_eq!(body_only(&k1), body_only(&k2), "{k1}\n---\n{k2}");

        // Kept decompiled code in the project database already holds the devirtualized C.
        let kept = p.run(&[
            "sql",
            &format!(
                "SELECT k.body FROM code_cache k JOIN functions f ON f.id = k.function_id \
                 JOIN binaries b ON b.id = f.binary_id \
                 WHERE b.name = '{}' AND f.name = 'vm_compute' AND k.kind = 'decompile'",
                pair.0
            ),
        ]);
        assert_has(&kept, "devirtualized via VM IR");

        // Switch KIRE_VM_OFF disables VM IR lifting.
        let raw = objdump_env(&["--decompile=vm_compute", &f1], &[("KIRE_VM_OFF", "1")]);
        assert!(!raw.contains("devirtualized via VM IR"), "{raw}");
    }
}

#[test]
fn kernel_driver_warbird_decrypted() {
    // A Windows kernel driver (.sys, IMAGE_SUBSYSTEM_NATIVE) importing
    // ntoskrnl.exe routines (`ExAcquireFastMutex`, `IoAllocateMdl`,
    // `MmProbeAndLockPages`, `MmMapLockedPagesSpecifyCache`, `IoCreateDevice`,
    // `MmGetSystemRoutineAddress`) with two Warbird-encrypted `PAGEwx*`
    // sections (entropy > 7.5): `PAGEwx1` decrypted on demand via a 2-arg
    // `warbird_acquire(desc, state)` wrapper around `warbird_core(desc, state, 0)`
    // (paired with `warbird_release` passing `1`), and `PAGEwx2` decrypted in
    // the `IRP_MJ_DEVICE_CONTROL` dispatch handler registered by `DriverEntry`.
    let drv = fx("protector/warbird_drv.sys");
    let before1 = objdump(&["--decompile=wb_secret_math", &drv]);
    assert_has(&before1, "in PAGEwx1, a section Microsoft's Warbird keeps");
    let before2 = objdump(&["--decompile=wb_ioctl_decode", &drv]);
    assert_has(&before2, "in PAGEwx2, a section Microsoft's Warbird keeps");

    let p = Project::new("warbird-drv");
    p.run(&["add", "--no-deps", "--no-code", &drv]);
    assert_has(&p.run(&["info", "warbird_drv.sys"]), "Microsoft Warbird");

    // KIRE_KERNEL_DRIVER_OFF disables kernel stand-ins / DriverEntry + Warbird sweep.
    let (ok, _, err) = p.try_run_env(&["unpack", "warbird_drv.sys"], &[("KIRE_KERNEL_DRIVER_OFF", "1")]);
    assert!(!ok && err.contains("without running code it wrote"), "{err}");

    let out = p.run(&["unpack", "warbird_drv.sys"]);
    assert_has(&out, "13 imports rebuilt");

    let unpacked = p
        .dir
        .join("project.carved")
        .join("warbird_drv.unpacked.sys")
        .to_string_lossy()
        .into_owned();
    let info = p.run(&["info", "warbird_drv.unpacked.sys"]);
    assert_has(&info, "from warbird_drv.sys; packer: Microsoft Warbird;");

    // Static ntoskrnl.exe imports are preserved alongside `RtlGetVersion`
    // dynamically resolved via `MmGetSystemRoutineAddress` in `DriverEntry`.
    let imps = p.run(&["imports", "warbird_drv.unpacked.sys"]);
    assert_has(&imps, "IoAllocateMdl");
    assert_has(&imps, "MmMapLockedPagesSpecifyCache");
    assert_has(&imps, "RtlGetVersion");

    // Both `PAGEwx1` and `PAGEwx2` now decompile cleanly to C.
    let c1 = objdump(&["--decompile=wb_secret_math", &unpacked]);
    assert!(!c1.contains("Warbird keeps"), "{c1}");
    assert_has(&c1, "(a1 ^ 90) + a2 * 7");

    let c2 = objdump(&["--decompile=wb_ioctl_decode", &unpacked]);
    assert!(!c2.contains("Warbird keeps"), "{c2}");
    assert_has(&c2, "0x220000");
    assert_has(&c2, "a2 * 11 + 42");

    // Kept decompiled code in the project DB has zero encrypted Warbird stubs.
    let enc_left = scalar(
        &p,
        "SELECT COUNT(*) FROM code_cache k JOIN functions f ON f.id = k.function_id \
         JOIN binaries b ON b.id = f.binary_id \
         WHERE b.name = 'warbird_drv.unpacked.sys' AND k.kind = 'decompile' \
         AND k.body LIKE '%Warbird keeps%'",
    );
    assert_eq!(enc_left, "0");

    // Running functions in the unpacked `.sys` uses the kernel driver stand-ins
    // and reflects state initialized by `DriverEntry` and `DllInitialize`.
    assert_has(
        &p.run(&["run", "warbird_drv.unpacked.sys", "wb_secret_math", "10", "5"]),
        "= 118 (0x76)",
    );
    assert_has(
        &p.run(&["run", "warbird_drv.unpacked.sys", "driver_query", "10", "5"]),
        "= 118 (0x76)",
    );
}

#[test]
fn a_struct_passed_on_the_stack_is_the_parameter() {
    // stackstruct.c (changes 968 and 969): `check(in.c)`, 28 bytes of a 40-byte
    // struct, both passed on x86-64's stack: the structs were left out of
    // the parameters (their bytes `arg_8`, which nothing set) and passed
    // as `__unknown("/* struct */")`.
    let p = Project::new("stackstruct");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/stackstruct")]);
    let c = p.run(&["export-c", "stackstruct"]);
    assert_has(&c, "inner adjust(inner c, size_t src, size_t dict)\n{");
    assert_has(&c, "size_t run(outer* out, outer in, size_t n)\n{");
    assert_has(&c, "c.c = ecx > edi ? edi : ecx;");
    assert_has(&c, "e = check(var_");
    assert_has(&c, " = *(__m128*)&in;");
    // A struct in two registers of which one is read after, and one
    // passed straight on.
    assert_has(&c, "ret1 = mk(3);");
    assert_has(&c, "return use2(mk2(");
    // Change 969: one of 16 bytes with too few registers left, passed on
    // from its own variable, and made where the function's own came for a
    // call that is a jump.
    assert_has(&c, "val h1(void* st, val in, val a, val b)\n{");
    assert_has(&c, "ret1 = mk(kindof(b));\n        drop(a);\n        drop(b);");
    assert_has(&c, "q.n = ret1.n;\n    return h1(st, ret3, ret2, q);");
    let (ok, out, err) = p.try_run_env(
        &["export-c", "stackstruct"],
        &[("KIRE_X64_STACK_STRUCT_ARGS_OFF", "1"), ("KIRE_STRUCT_RESULT_HALF_OFF", "1")],
    );
    assert!(ok, "{err}");
    assert!(out.contains("check(__unknown(\"/* struct */\"))"), "{out}");
    assert!(out.contains("*(int64_t*)&ret1 = mk(3);"), "{out}");
}

#[test]
fn floor_and_shifts_in_place_in_c_that_compiles() {
    // floorshift.c (change 970): gcc's `floor` written out had its
    // compare's mask as an `int`, four bytes of eight, so `floor(-2.5)`
    // was -2; and `*(int32_t*)p >>= n` shifted a sign in.
    let p = Project::new("floorshift");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/floorshift")]);
    let c = p.run(&["export-c", "floorshift"]);
    assert_has(&c, "xmm0 = __builtin_floor(x);");
    assert_has(&c, "xmm0 = __builtin_ceil(x);");
    assert_has(&c, "*(uint32_t*)(p + i * 4 + 3) >>= ");
    assert_has(&c, "*(uint16_t*)(p + i) >>= 3;");
    assert_has(&c, "*(int32_t*)(p + 40) >>= ");
    // Written out, the mask is eight bytes.
    let (ok, out, err) = p.try_run_env(&["export-c", "floorshift"], &[("KIRE_FLOOR_COMPILABLE_OFF", "1")]);
    assert!(ok, "{err}");
    assert_has(&out, "_mm_and_pd((int64_t)(!(xmm1 <= x) ? -1 : 0), 1.0)");
    let (ok, out, err) = p.try_run_env(&["export-c", "floorshift"], &[("KIRE_SHIFT_STORE_SIGNED", "1")]);
    assert!(ok, "{err}");
    assert_has(&out, "*(int32_t*)(p + i * 4 + 3) >>= ");
}

#[test]
fn floats_as_compilers_write_them_for_sse2() {
    // floatops.c (change 1008), of gcc and clang, with and without symbols:
    // 16 of the 71 functions run beside their C gave something else.
    let c_of = |name: &str, off: &[(&str, &str)]| {
        let p = Project::new(name);
        p.run(&["add", "--no-deps", "--no-guess-names", &fx(&format!("decompile/{name}"))]);
        let (ok, out, err) = p.try_run_env(&["export-c", name], off);
        assert!(ok, "{err}");
        out
    };
    let c = c_of("floatops", &[]);
    // `floorf` and `trunc` written out, and the test round them.
    assert_has(&c, "xmm0 = __builtin_floorf(x);\n    return xmm0;");
    assert_has(&c, "xmm0 = x * g + 0.5f;\n    xmm0 = __builtin_floorf(xmm0);\n    return (int32_t)xmm0;");
    assert_has(&c, "xmm0 = __builtin_trunc(x);");
    // A sum of `float`s begun at 0 is one.
    assert_has(&c, "    float xmm1;\n\n    if (n <= 0) {\n        return 0.0f;\n    }\n    xmm1 = 0.0;");
    // A constant below a millionth, in its fewest digits.
    assert_has(&c, "if (!(*a > 1e-10f)) {");
    assert_has(&c, "xmm0 *= 0.43157974f;");
    // The highest bit of a negative `int` is 31.
    assert_has(&c, "#define __bsr(x) ((int64_t)(sizeof(x) <= 4 ? 31 - ");
    // An unsigned variable's bits converted signed; a pointer to a function
    // that gives a `double`.
    assert_has(&c, "double (*r13)(float*, float*, int);");
    assert_has(&c, "xmm0 = (*r13)(p, t, n);");
    // A `float` in a register that is a `double` at other times.
    assert_has(&c, "xmm5_2 = down(a[3]);");
    assert_has(&c, "(double)((float)xmm4_3 + xmm5_2)");
    let old = c_of(
        "floatops",
        &[
            ("KIRE_FLOORF_IDIOM_OFF", "1"),
            ("KIRE_ZEROED_AS_DOUBLE", "1"),
            ("KIRE_FLOAT_OPERAND_BITS", "1"),
            ("KIRE_FLOAT_LONG_DIGITS", "1"),
            ("KIRE_FLOAT_RESULT_PTR_OFF", "1"),
            ("KIRE_FUNCTION_POINTER_VARS_OFF", "1"),
        ],
    );
    assert_has(&old, "    double xmm1;\n\n    if (n <= 0) {\n        return 0.0f;");
    assert_has(&old, "> 0x2edbe6ff)");
    assert_has(&old, "0.43157973885536194f");
    assert_has(&old, "_mm_andnot_ps(0x7fffffff, ");
    assert_has(&old, "((int64_t (*)())r13)(p, t, n)");
    // clang: the half of a register it doesn't set; an address two
    // elements below an array.
    let c = c_of("floatops-clang", &[]);
    assert_has(&c, "xmm4 = _mm_srai_epi32(_mm_unpackhi_epi16(xmm2, xmm2), 16);");
    assert_has(&c, "rcx = (char*)t - 8 + rcx * 4;");
    // Without symbols: `float`s taken and given, past the stack protector
    // and a copy.
    let c = c_of("floatops-s", &[]);
    assert_has(&c, "float sub_1490(float a1)");
    assert_has(&c, "float sub_1740(int32_t a1)");
    assert_has(&c, "void sub_17c0(void* a1, int32_t a2, float a3)");
    let old = c_of("floatops-s", &[("KIRE_FLOAT_WIDTH_BY_REGISTER", "1"), ("KIRE_FLOAT_RET_IN_BLOCK", "1")]);
    assert_has(&old, "double a3)");
    let c = c_of("floatops-clang-s", &[]);
    assert_has(&c, "float sub_1160(float x)");
    assert_has(&c, "double sub_13c0(float* a1, float* a2, int32_t a3)");
    assert!(!c.contains("double a10"), "{c}");
    let old = c_of(
        "floatops-clang-s",
        &[("KIRE_POPPED_ROOM_RETURNED", "1"), ("KIRE_UNSET_HALVES_READ", "1"), ("KIRE_FLOAT_PARAM_LIBRARY_OFF", "1")],
    );
    assert_has(&old, "int64_t sub_13c0(");
    assert_has(&old, "double a");
}

#[test]
fn mingw_main_structs_and_tail_arguments() {
    // mingwargs.c (change 970): gcc's own call of `__main` left out; a
    // struct that starts with '5' and a NUL is no string; a pointer passed
    // where an enum parameter's stack slot was isn't put in the enum.
    // (`--all`: with no start-up code of its own, all of it looks like it.)
    let p = Project::new("mingwargs");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/mingwargs.exe")]);
    let c = p.run(&["export-c", "--all", "mingwargs.exe"]);
    assert_has(&c, "the call of __main (it runs the constructors) left out");
    assert!(!c.contains("    __main();"), "{c}");
    assert_has(&c, "use(s, e, &f, &x)");
    assert_has(&c, "res(l, t, a, b, r);");
    let (ok, out, err) = p.try_run_env(
        &["export-c", "--all", "mingwargs.exe"],
        &[
            ("KIRE_MINGW_MAIN_KEPT", "1"),
            ("KIRE_STRUCT_AS_STRING", "1"),
            ("KIRE_WIDE_TEXT_PAST_OBJECT", "1"),
            ("KIRE_TAIL_STACK_ARGS_KEPT", "1"),
        ],
    );
    assert!(ok, "{err}");
    assert_has(&out, "    __main();");
    assert_has(&out, "use(s, e, \"5\", &x)");
    assert_has(&out, "e = r;\n    res(l, t, a, b, e);");
}

#[test]
fn an_empty_class_and_two_lanes_added_on_arm64() {
    // classret.cpp (change 1031).
    let c = compilable_source("classret-arm64", &["_ZN3StrC2EPKc", "_ZNK6Counts5totalEv"], false);
    assert_has(&c[0], "(struct Tag){}");
    assert_has(&c[1], "#define vpaddd_u64(v)");
    // A parameter pack's parameters (change 1035).
    let c = compilable_source("classret-arm64", &["_Z7lengthsIJR3StrS1_EEmRKS0_DpOT_"], false);
    assert_has(&c[0], "(struct Str* first, struct Str* a2, struct Str* a3)");
}

#[test]
fn names_that_are_types_and_structs_through_pointers() {
    // servekit.c (changes 1039 and 1040).
    let c = compilable_source("servekit", &["dict_used", "set_limits", "fire", "tau"], false);
    assert_has(&c[0], "dict_used(dict* dict_, int how)");
    assert_has(&c[1], "*(int64_t*)&pos_inf = 0x7ff0000000000000;");
    assert_has(&c[2], "((int64_t (*)())callback)(&var_28, var_28, var_20, data);");
    assert!(!c[3].contains("__lo_f64(x)"), "{}", c[3]);
    let c = compilable_source("servekit-arm64", &["log_text"], false);
    assert_has(&c[0], "fmt, *(va_list*)ap_2)");
}

#[test]
fn riscv_gotos_through_a_masked_table_and_rounded_conversions() {
    // gotos-rv64.c (change 1109): `goto *tab[i & 7]`, no range check, its
    // table's address in a register; `fcvt` with a rounding mode, and of
    // unsigned numbers.
    let p = Project::new("gotos_rv64");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/gotos-rv64.so")]);
    let c = p.run(&["export-c", "gotos-rv64.so"]);
    assert!(!c.contains("goto *"), "{c}");
    assert_has(&c, "switch (a3 & 7) {\n    case 0:");
    assert_has(&c, "return (int64_t)__rnd_mode(x, 1);");
    assert_has(&c, "return (uint64_t)x;");
    assert_has(&c, "return (double)x;");
    // (A `double` is one where it is stored, and may be no number.)
    assert_has(&c, "    o->u.n = x;");
    assert_has(&c, "(fs0 == fs0) + 2");
    // (An import's result, in fa0.)
    assert_has(&c, " = other(");
    let old = [
        ("KIRE_RISCV_FIXED_BASE_OFF", "1"),
        ("KIRE_RISCV_FCVT_PLAIN", "1"),
        ("KIRE_RISCV_FLOATS_BARE", "1"),
        ("KIRE_RISCV_PLT_AS_CALL", "1"),
    ];
    let (ok, out, err) = p.try_run_env(&["export-c", "gotos-rv64.so"], &old);
    assert!(ok, "{err}");
    assert!(!out.contains("switch ("), "{out}");
    assert!(out.contains("return (int64_t)x;"), "{out}");
    assert!(out.contains("    other();\n    result = 1;\n"), "{out}");
}

#[test]
fn a_square_root_taken_once() {
    // roots.c (change 1111): `sqrtsd`, and for a negative number the
    // library's function, which sets `errno`; RISC-V's flags read and put
    // back around the comparison; clang's `y = sqrt(x); if (y != y)`.
    for (n, solve) in [
        ("roots.so", "return (sqrt(a2 * a2 - 4.0 * a1 * a3) - a2) / (a1 + a1);"),
        ("roots-rv64.so", "= sqrt(a2 * a2 - a1 * 4.0 * a3);"),
        ("roots-rv64-clang.so", "= sqrt(a2 * a2 + a1 * -4.0 * a3);"),
    ] {
        let c: Vec<String> = compilable_source(n, &["root", "solve", "sum", "tested", "name", "picked"], false)
            .iter()
            .map(|t| t.split("/* kire: ").last().unwrap_or_default().to_string())
            .collect();
        for f in &c[..4] {
            assert_eq!(f.matches("sqrt(").count(), 1, "{n}: {f}");
            assert!(!f.contains("__csr"), "{n}: {f}");
        }
        assert!(!c[0].contains("if ("), "{n}: {}", c[0]);
        assert_has(&c[1], solve);
        // (A test of the source's own.)
        assert_has(&c[3], "if (!(");
        // (Two characters, 0x475f, which is an address in the file too.)
        assert_has(&c[4], "return \"_G\";");
        // (No check of the index.)
        assert_has(&c[5], "switch (");
    }
    let p = Project::new("roots_twice");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/roots-rv64.so"), &fx("decompile/roots-rv64-clang.so")]);
    let old = [
        ("KIRE_ROOTS_TWICE", "1"),
        ("KIRE_RISCV_FLAGS_SHOWN", "1"),
        ("KIRE_RISCV_TABLES_CHECKED_ONLY", "1"),
    ];
    let (ok, out, err) = p.try_run_env(&["export-c", "roots-rv64.so"], &old);
    assert!(ok, "{err}");
    assert!(out.contains("__csrr_0x1()"), "{out}");
    let (ok, out, err) = p.try_run_env(&["export-c", "roots-rv64-clang.so"], &old);
    assert!(ok, "{err}");
    assert!(!out.contains("switch ("), "{out}");
    assert!(out.matches("sqrt(").count() > 8, "{out}");
}

#[test]
fn riscv_numbers_widened_by_their_sign() {
    // results-rv64.c (change 1112).
    let p = Project::new("results_rv64");
    p.run(&["add", "--no-deps", "--no-guess-names", &fx("decompile/results-rv64.so")]);
    let c = p.run(&["export-c", "results-rv64.so"]);
    // (An `int`'s result below zero.)
    assert_has(&c, "    if (result >= 0) {");
    assert_has(&c, "return ((int64_t)saved_576(p, n) << 15) + 169;");
    // (An `unsigned` parameter from 0x80000000 up.)
    assert_has(&c, "(int32_t)len");
    assert_has(&c, "return __clmulh(a, b) ^ __clmul(a, b);");
    // (An instruction not read: what comes after is there.)
    assert_has(&c, "return __insn_32b50533(a, b) + 7;");
    let old = [("KIRE_RISCV_RESULTS_UNSIGNED", "1"), ("KIRE_RISCV_UNKNOWN_ENDS", "1")];
    let (ok, out, err) = p.try_run_env(&["export-c", "results-rv64.so"], &old);
    assert!(ok, "{err}");
    assert!(out.contains("return (saved_576(p, n) << 15) + 169;"), "{out}");
    assert!(!out.contains("__insn_"), "{out}");
}

#[test]
fn riscv_db_add_persists_vendor_ext_options() {
    let p = Project::new("rv32_vendor_ext");
    // Raw RV32 blob at 0x1000:
    //   h3.bextmi a0, a0, 8, 5  -> (a0 >> 8) & 0x1f
    //   c.ret
    let mut code = Vec::new();
    let bextmi: u32 = (4 << 26) | (8 << 20) | (10 << 15) | (4 << 12) | (10 << 7) | 0x0b;
    code.extend_from_slice(&bextmi.to_le_bytes());
    code.extend_from_slice(&0x8082u16.to_le_bytes());
    let bin_path = p.dir.join("h3_blob.bin");
    std::fs::write(&bin_path, &code).unwrap();

    let out = p.run(&[
        "add",
        "--raw",
        "--arch",
        "rv32",
        "--base",
        "0x1000",
        "-M",
        "xh3",
        &bin_path.to_string_lossy(),
    ]);
    assert_has(&out, "1 added");

    // Subsequent DB commands (MCP disassemble, export-c, run) pick up the
    // persisted `-M xh3` override automatically from `meta`.
    let r = mcp(
        &p,
        &[],
        &[tool(1, "disassemble", serde_json::json!({ "function_id": "_start" }))],
    );
    let dis = r[&1]["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert_has(dis, "h3.bextmi");

    let dec = p.run(&["export-c", "--all", "h3_blob.raw.elf"]);
    assert!(!dec.contains("custom0"), "fell back to custom0:\n{dec}");
    assert!(
        dec.contains(">> 8") && (dec.contains("31") || dec.contains("0x1f")),
        "{dec}"
    );

    let run_out = p.run(&["run", "h3_blob.raw.elf", "_start", "0x12345678"]);
    assert_has(&run_out, "= 22 (0x16)");
}
