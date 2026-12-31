//! Compares Kire's output with reference output from GNU objdump 2.42.
//!
//! Cases are listed in `tests/fixtures/cases.txt` as `file | options`; the
//! expected stdout is in `tests/fixtures/expected/<file>.<slug>.txt`.

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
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

/// Same naming scheme as the generator: uppercase letters become `U` + lowercase
/// (so names stay distinct on case-insensitive file systems), and runs of
/// other characters become `_`.
fn slug(opts: &str) -> String {
    let mut s = String::new();
    for c in opts.chars() {
        if c.is_ascii_uppercase() {
            s.push('U');
            s.push(c.to_ascii_lowercase());
        } else if c.is_ascii_alphanumeric() {
            s.push(c);
        } else if !s.ends_with('_') {
            s.push('_');
        }
    }
    s.trim_matches('_').to_string()
}

fn run(file: &str, opts: &[&str]) -> String {
    let out = kire_cmd()
        .args(opts)
        .arg(file)
        .current_dir(fixtures())
        .output()
        .expect("failed to run kire");
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn first_difference(expected: &str, actual: &str) -> String {
    for (i, (e, a)) in expected.lines().zip(actual.lines()).enumerate() {
        if e != a {
            return format!("line {}:\n  expected: {e:?}\n  actual:   {a:?}", i + 1);
        }
    }
    format!(
        "line count differs: expected {}, actual {}",
        expected.lines().count(),
        actual.lines().count()
    )
}

/// Runs every `file | options` case in `list` and compares stdout with
/// `expected/<file>.<slug><suffix>`.
fn check_cases(list: &str, suffix: &str) {
    let cases = std::fs::read_to_string(fixtures().join(list)).unwrap();
    let mut failures = Vec::new();
    let mut count = 0;
    for line in cases.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (file, opts) = line.split_once('|').unwrap();
        let (file, opts) = (file.trim(), opts.trim());
        let expected_path = fixtures()
            .join("expected")
            .join(format!("{file}.{}{suffix}", slug(opts)));
        let expected = std::fs::read_to_string(&expected_path)
            .unwrap_or_else(|_| panic!("missing {}", expected_path.display()))
            .replace("\r\n", "\n");
        let actual = run(file, &opts.split_whitespace().collect::<Vec<_>>());
        count += 1;
        if expected != actual {
            failures.push(format!(
                "`kire {opts} {file}`: {}",
                first_difference(&expected, &actual)
            ));
        }
    }
    assert!(count > 0);
    assert!(
        failures.is_empty(),
        "{} of {count} cases differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Output identical to GNU objdump 2.42 (`cases.txt`).
#[test]
fn matches_gnu_objdump() {
    check_cases("cases.txt", ".txt");
}

/// Features without a GNU equivalent (`--strings`): reviewed snapshots of
/// kire's own output (`snapshots.txt`).
#[test]
fn snapshots() {
    check_cases("snapshots.txt", ".snapshot.txt");
}

#[test]
fn raw_binary() {
    let dir = std::env::temp_dir().join(format!("kire-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bin = dir.join("code.bin");
    std::fs::write(&bin, [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3]).unwrap();
    let out = kire_cmd()
        .args(["-b", "binary", "-m", "i386:x86-64", "-D"])
        .arg(&bin)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("0000000000000000 <.data>:"), "{text}");
    assert!(
        text.contains("   1:\t48 89 e5             \tmov    %rsp,%rbp"),
        "{text}"
    );
    assert!(text.contains("   7:\tc3                   \tret"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Go's `runtime.callbackasm` is 2,000 calls in a row, each one's result
/// the next one's argument: the decompiler used to fold them into one
/// expression 2,000 calls deep and overflow its stack printing it.
#[test]
fn a_chain_of_two_thousand_calls_decompiles() {
    let out = kire_cmd()
        .args(["--decompile=runtime.callbackasm"])
        .arg("go/shapes.exe")
        .current_dir(fixtures())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("func runtime.callbackasm("), "{text}");
    assert!(
        text.matches("runtime.callbackasm1(").count() >= 1000,
        "{text}"
    );
}

#[test]
fn no_arguments_is_an_error() {
    let out = kire_cmd()
        .output()
        .unwrap();
    assert!(!out.status.success());
}

/// 32-bit ARM decompiled: Thumb code with its literal pool's offsets
/// added to the pc (position-independent code) read as the globals they
/// point at, and a stripped program mixing Thumb and ARM functions.
#[test]
fn arm_functions_decompile() {
    let run = |args: &[&str]| -> String {
        let out = kire_cmd()
            .args(args)
            .current_dir(fixtures())
            .output()
            .expect("failed to run kire");
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
    };
    let main = run(&["--decompile=main", "armhello"]);
    for line in [
        // (`push {r3, r4, r5, lr}`: r3 only to keep the stack aligned, no
        // third parameter, as the source's main has none: change 397.)
        "int main(int argc, char** argv)\n{",
        "scount = r2;",
        "__printf_chk(2, \"hello %d %s\\n\", r2, msg);",
        "puts(argv[1]);",
        "return strlen(*argv);",
    ] {
        assert!(main.contains(line), "{line:?} in:\n{main}");
    }
    // A function jumping on through a pointer with what came in, one path
    // writing r1 and r2 for counters first: one argument, as its callers
    // pass (change 397); with the switch, three.
    let out = run(&["--decompile", "arm/passon-nodebug"]);
    assert!(out.contains("void my_free(void* a1)") || out.contains("void my_free(int32_t a1)"), "{out}");
    assert!(out.contains("my_free(a1->f_4);"), "{out}");
    let off = kire_cmd()
        .args(["--decompile", "arm/passon-nodebug"])
        .env("KIRE_PASSED_ON_LESS_OFF", "1")
        .current_dir(fixtures())
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&off.stdout).contains("a2, a3);"));
    // Its callers passing their own argument on as it came don't take one
    // it reads itself (BusyBox's ip_do moves argv to rdi for its jump).
    let out = run(&["--decompile", "decompile/ipdo"]);
    assert!(out.contains("return ip_do(do_a, a2);"), "{out}");
    // A struct returned through memory the caller gives (change 403): the
    // function returns the struct its hidden pointer points at, and each
    // call stores it where that pointed (an element of an array).
    let out = run(&["--decompile", "decompile/retmem"]);
    for line in [
        "struct param make_int(const char* key, int* v)\n{\n    struct param result_value;\n    struct param* result = &result_value;",
        "    return result_value;",
        "    ps[1] = make_int(\"b\", &b);",
        "    ps[2] = make_end();",
    ] {
        assert!(out.contains(line), "{line:?} in:\n{out}");
    }
    let off = kire_cmd()
        .args(["--decompile", "decompile/retmem"])
        .env("KIRE_RET_MEM_INTO_OFF", "1")
        .env("KIRE_RET_MEM_SELF_OFF", "1")
        .current_dir(fixtures())
        .output()
        .unwrap();
    let off = String::from_utf8_lossy(&off.stdout);
    assert!(off.contains("struct param make_int(struct param* result, const char* key, int* v)"), "{off}");
    // ... found without the debug information (change 404): the hidden
    // pointer given back, only stored through, more than 16 bytes.
    let out = run(&["--decompile", "decompile/retmem-nodebug"]);
    for line in [" = make_end();", " = make_int(\"b\", &", "    return a1_value;"] {
        assert!(out.contains(line), "{line:?} in:\n{out}");
    }
    let off = kire_cmd()
        .args(["--decompile", "decompile/retmem-nodebug"])
        .env("KIRE_RET_MEM_FIND_OFF", "1")
        .current_dir(fixtures())
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&off.stdout).contains("make_end(&"));
    // ... into a bigger struct of the caller's: the returned struct the
    // function's own (change 407); joined, as before, not so written.
    let out = run(&["--decompile", "decompile/retmem2-nodebug"]);
    assert!(out.contains("*(struct make_int_a1*)a1 = make_int(\"a\", a2);"), "{out}");
    let off = kire_cmd()
        .args(["--decompile", "decompile/retmem2-nodebug"])
        .env("KIRE_RET_MEM_OWN_STRUCT_OFF", "1")
        .current_dir(fixtures())
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&off.stdout).contains("make_int(a1, \"a\", a2);"));
    // ... passed on from one such function to the next (`return
    // getp_internal(level, size, dict, 0);`): the ones that store nothing
    // themselves of the next one's struct, returning it (change 408);
    // with the switch, as 407 left them, the pointer an argument more.
    let out = run(&["--decompile", "decompile/retmem3-nodebug"]);
    assert!(out.contains("*(struct adjust_a1*)a1 = getp_internal(a2, a3, a4, 0);"), "{out}");
    let off = kire_cmd()
        .args(["--decompile", "decompile/retmem3-nodebug"])
        .env("KIRE_RET_MEM_CHAIN_OFF", "1")
        .current_dir(fixtures())
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&off.stdout).contains("getp_internal(a1, a2, a3, a4, 0);"));
    // A call through a register holding a parameter as it came in, that
    // parameter's register still holding it, the register above it a
    // value worked with (clang's `OPENSSL_sk_pop_free`): one argument, and
    // the function two; with the switches, four and three (change 401).
    let out = run(&["--decompile", "decompile/ptrcall-nodebug"]);
    assert!(out.contains("(*fn)(rdi);"), "{out}");
    assert!(out.contains("sk_pop_free(p->f_8, attr_free);"), "{out}");
    let off = kire_cmd()
        .args(["--decompile", "decompile/ptrcall-nodebug"])
        .env("KIRE_PTR_CALL_SELF_ARG_OFF", "1")
        .env("KIRE_PTR_CALL_USED_REG_OFF", "1")
        .current_dir(fixtures())
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&off.stdout).contains("(*fn)(rdi, fn, a3, rcx);"));
    // A call through a pointer, not last, only rdi set before it
    // (`c->m->freectx(c->data); free(c);`): rsi and rdx no parameters,
    // the function taking one, as its calls pass, and the call passing
    // one; with the switch, three (change 409).
    let out = run(&["--decompile", "decompile/ptrfree-nodebug"]);
    assert!(out.contains("(*p->f_0->f_10)(p->f_8);"), "{out}");
    assert!(out.contains("void ctx_free(struct ctx_free_a1* p)\n"), "{out}");
    let off = kire_cmd()
        .args(["--decompile", "decompile/ptrfree-nodebug"])
        .env("KIRE_PASSED_ON_CALL_OFF", "1")
        .current_dir(fixtures())
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&off.stdout).contains("(*p->f_0->f_10)(p->f_8, a2, a3);"));
    // An argument no callee reads, left unset by clang (a variadic
    // function's, whose positions it keeps): not a read of the caller's
    // rsi as it came, which made it a parameter, but 0; with the switch,
    // four (change 409).
    let out = run(&["--decompile", "decompile/unread-nodebug"]);
    assert!(out.contains("int32_t get_x(struct get_x_a1* a1)\n"), "{out}");
    assert!(out.contains("raise_err(rdi, 0, edx, 0, r8d);"), "{out}");
    let off = kire_cmd()
        .args(["--decompile", "decompile/unread-nodebug"])
        .env("KIRE_UNREAD_ARGS_OFF", "1")
        .current_dir(fixtures())
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&off.stdout).contains("get_x(struct get_x_a1* a1, int64_t a2, int64_t a3, int64_t a4)"));
    // A function jumping on through a pointer with what came in, called
    // with three arguments set, and once from a wrapper jumping on to it
    // with rsi and rdx as they came: the wrapper's call no vote for one,
    // so three; with the switch, one (change 410).
    let out = run(&["--decompile", "decompile/passon2-nodebug"]);
    assert!(out.contains("int32_t ctx_update(struct ctx_update_a1* a1, void* a2, int64_t a3)"), "{out}");
    assert!(out.contains("return ctx_update(a1, &buf, 16) + 1;"), "{out}");
    let off = kire_cmd()
        .args(["--decompile", "decompile/passon2-nodebug"])
        .env("KIRE_ARGS_SET_TAIL_OFF", "1")
        .current_dir(fixtures())
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&off.stdout).contains("int32_t ctx_update(struct ctx_update_a1* a1)\n"));
    // A function whose last parameter its code never reads, called from
    // three places setting all four: four, in its own prototype and in
    // its calls; with the switch, three (change 415).
    let out = run(&["--decompile", "decompile/unusedp-nodebug"]);
    for line in ["int32_t open_sock(int32_t a1, int32_t a2, int32_t a3, int64_t a4)\n", "eax = open_sock(10, 2, 17, a1);", "int32_t use_b(int32_t a1)\n"] {
        assert!(out.contains(line), "{line:?} in:\n{out}");
    }
    let off = kire_cmd()
        .args(["--decompile", "decompile/unusedp-nodebug"])
        .env("KIRE_UNUSED_PARAMS_OFF", "1")
        .current_dir(fixtures())
        .output()
        .unwrap();
    let off = String::from_utf8_lossy(&off.stdout);
    assert!(off.contains("int32_t open_sock(int32_t a1, int32_t a2, int32_t a3)\n"), "{off}");
    assert!(off.contains("eax = open_sock(10, 2, 17);"), "{off}");
    // 64-bit parameters in pairs of registers without debug information
    // (change 399): one parameter each, put together in the code or
    // tested with the other half's borrow (`n - 1`), and one argument in
    // each call, on 32-bit ARM (r2:r3) and big-endian MIPS (a2:a3, a1 the
    // padding); with the switch, the registers.
    for bin in ["arm/pair64-nodebug", "mips/pair64-be-nodebug"] {
        let out = run(&["--decompile", bin]);
        for line in ["grab(int64_t a1)\n{", "pool_grab(struct pool_grab_a1* a1, int64_t a2)\n{", "pool_zero(struct pool_grab_a1* a1, int64_t a2)\n{", "pool_grab(a1, a2);"] {
            assert!(out.contains(line), "{bin}: {line:?} in:\n{out}");
        }
        let off = kire_cmd()
            .args(["--decompile", bin])
            .env("KIRE_PAIR_PARAMS_OFF", "1")
            .current_dir(fixtures())
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&off.stdout).contains("grab(int32_t a1, int32_t a2)\n{"), "{bin}");
        // (Change 757: a pair after a register the code never reads, stored
        // as one 8-byte number, called with `argc, argc >> 31`, on both
        // byte orders; not `set_op`'s two numbers, called with `argc, argc
        // + 5`; with the switch, the registers.)
        for line in ["void push64(int32_t* a1, int64_t a2)\n{", "push64(var_60, (int64_t)argc);", "void set_op(struct set_op_a1* a1, int32_t a2, int32_t a3, int32_t a4)\n{", "set_op(&var_60[1], 0, argc, argc + 5);"] {
            assert!(out.contains(line), "{bin}: {line:?} in:\n{out}");
        }
        let off = kire_cmd()
            .args(["--decompile", bin])
            .env("KIRE_PAIR_STORED_OFF", "1")
            .current_dir(fixtures())
            .output()
            .unwrap();
        let off = String::from_utf8_lossy(&off.stdout);
        assert!(off.contains("void push64(int32_t* a1, int32_t a2, int32_t a3, int32_t a4)\n{"), "{bin}: {off}");
        assert!(off.contains("pool_grab(struct pool_grab_a1* a1, int64_t a2)\n{"), "{bin}: {off}");
        // (Change 763: a 64-bit parameter on the stack after three, the
        // fourth register left: all four registers parameters, then its two
        // stack slots, where the code reads it; with the switch, three.)
        assert!(out.contains("int32_t readat(struct pool_grab_a1* a1, ") && out.contains(" a4, int32_t a5, int32_t a6)\n{"), "{bin}: {out}");
        let off = kire_cmd()
            .args(["--decompile", bin])
            .env("KIRE_STACK_ARGS_ALL_REGS_OFF", "1")
            .current_dir(fixtures())
            .output()
            .unwrap();
        let off = String::from_utf8_lossy(&off.stdout);
        assert!(off.contains(" a4, int32_t a5)\n{") && !off.contains(" a5, int32_t a6)\n{"), "{bin}: {off}");
    }
    // A variadic function without debug information (change 762): its
    // entry saves the registers after its named parameters below the stack
    // arguments, so it is `fail(L, fmt, ...)`, and the function calling it
    // with r2 and r3 as they came takes one, its caller three; with the
    // switch, four each.
    for bin in ["arm/vararg32-nodebug", "mips/vararg32-be-nodebug"] {
        let out = run(&["--decompile", bin]);
        for line in ["int32_t toobig(void* a1)\n{", "int32_t pushstr(void* a1, char* a2, int32_t a3)\n{"] {
            assert!(out.contains(line), "{bin}: {line:?} in:\n{out}");
        }
        assert!(out.contains("int32_t fail(void* a1, const char* "), "{bin}: {out}");
        assert!(out.contains(", ...)\n{"), "{bin}: {out}");
        let off = kire_cmd()
            .args(["--decompile", bin])
            .env("KIRE_VARIADIC_32_OFF", "1")
            .current_dir(fixtures())
            .output()
            .unwrap();
        let off = String::from_utf8_lossy(&off.stdout);
        assert!(off.contains("int32_t toobig(void* a1, int32_t a2, int32_t a3, int32_t a4)\n{"), "{bin}: {off}");
    }
    // Stripped: the states guessed from the code, the calls between them.
    let all = run(&["--decompile", "arm/armcalls-stripped"]);
    assert!(all.contains("strtol("), "{all}");
    assert!(all.contains("__printf_chk(2, \"%d\\n\""), "{all}");
    assert!(!all.contains("__asm"), "{all}");
    // (by_ptr2, ARM state: `a ^ 0x55`; square, Thumb: `a * a`.)
    assert!(all.contains("^ 85"), "{all}");
    assert!(all.contains("a1 * a1"), "{all}");
    // Jump tables: Thumb's `tbb` (twice) and ARM's `addls pc, pc, r0,
    // lsl #2`, each a switch.
    let sw = run(&["--decompile", "arm/switch"]);
    assert_eq!(sw.matches("switch (a1) {").count(), 3, "{sw}");
    assert!(!sw.contains("goto *"), "{sw}");
    // 64-bit numbers in pairs of registers: `subs`/`sbcs` a compare of
    // the pairs, no flags left over; `movge`/`movlt` one choice. (Since
    // change 399 the pairs are parameters of their own, without debug
    // information too: `a1 < a2`, called with one argument each.)
    let wide = run(&["--decompile", "arm/wide"]);
    assert!(!wide.contains("__flags_"), "{wide}");
    assert!(wide.contains("int32_t less64(int64_t a1, int64_t a2)\n{\n    return a1 < a2;"), "{wide}");
    assert!(wide.contains("less64((int64_t)argc, 9);"), "{wide}");
    assert!(wide.contains("return (uint64_t)a1 >= a2 ? 9 : 7;"), "{wide}");
    assert!(wide.contains("return a1 - a3;"), "{wide}");
}

/// 32-bit MIPS decompiled (o32, both byte orders): calls through the GOT
/// named, `lui`/`addiu` addresses as strings and globals, a double in
/// $f12, the stack arguments of a variadic call, jump tables.
#[test]
fn mips_functions_decompile() {
    let run = |args: &[&str]| -> String {
        let out = kire_cmd()
            .args(args)
            .current_dir(fixtures())
            .output()
            .expect("failed to run kire");
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
    };
    for f in ["mips/hello-le", "mips/hello-be"] {
        let main = run(&["--decompile=main", f]);
        for line in [
            "int main(int argc, char** argv)",
            "s1 += strlen(argv_2[-1]);",
            "count = s1;",
            "d0 = scale(1.5, argc);",
            // (Its 64-bit result in v0:v1, one number.)
            "n64_1 = wide(",
            "__printf_chk(2, \"%s %d %d %f %lld\\n\", \"hello\", s1, t0, d0, n64_1);",
            "return s1 >= 101;",
        ] {
            assert!(main.contains(line), "{f}: {line:?} in:\n{main}");
        }
        let scale = run(&["--decompile=scale", f]);
        assert!(
            scale.contains("double scale(double a1, int32_t a2)"),
            "{scale}"
        );
        assert!(scale.contains("return (double)a2 * a1 + 0.5;"), "{scale}");
        // The register a2 apart from the parameter a2 (it was declared
        // over it).
        let wide = run(&["--decompile=wide", f]);
        let (decl, line) = if f.ends_with("le") {
            ("a2_r = a1 * a3;", "v0 = a2_r + (a2 << 29 | (uint32_t)a1 >> 3);")
        } else {
            ("v1 = a2 * a4;", "a1_r = v1 + (a1 << 29 | (uint32_t)a2 >> 3);")
        };
        assert!(wide.contains(decl) && wide.contains(line), "{wide}");
    }
    // The stack protector's canary and check left out (its
    // `__stack_chk_fail` called through t9, named from the start).
    for f in ["mips/calls", "mips/calls-pie"] {
        let named = run(&["--decompile=named", f]);
        assert!(!named.contains("__stack_chk_fail()"), "{f}: {named}");
        assert!(!named.contains("__stack_chk_guard"), "{f}: {named}");
        assert!(
            named.contains("the stack protector's check"),
            "{f}: {named}"
        );
        assert!(named.contains("strncpy(dst, src, 31);"), "{f}: {named}");
    }
    // Jump tables: absolute, and gp-relative in position-independent code.
    for f in ["mips/switch", "mips/switch-pie"] {
        let sw = run(&["--decompile", f]);
        assert_eq!(sw.matches("switch (a1) {").count(), 2, "{f}: {sw}");
        assert!(sw.contains("return puts(\"three\");"), "{f}: {sw}");
        assert!(!sw.contains("/* "), "{f}: {sw}");
    }
}

/// MIPS: an interpreter loop through computed gotos (Lua 5.4's
/// `luaV_execute`): the table's address kept in a saved register from
/// the start, the opcode masked (`& 7`) instead of a range check; every
/// dispatch a switch on the masked opcode, none a call through the table.
#[test]
fn mips_dispatch_tables() {
    let run = |args: &[&str], env: &[(&str, &str)]| -> String {
        let out = kire_cmd()
            .args(args)
            .envs(env.iter().copied())
            .current_dir(fixtures())
            .output()
            .expect("failed to run kire");
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
    };
    let out = run(&["--decompile=run", "mips/dispatch"], &[]);
    assert!(out.contains("switch (s0 & 7) {"), "{out}");
    assert!(out.contains("return *a2;"), "{out}");
    assert!(!out.contains("disp.0"), "{out}");
    let off = run(&["--decompile=run", "mips/dispatch"], &[("KIRE_MIPS_FIXED_BASE_OFF", "1")]);
    assert!(off.contains("disp.0"), "{off}");
}

/// MIPS's `lwl`/`lwr` and `swl`/`swr` pairs (a packed struct's fields,
/// memcpy of four bytes): one load or store each, in both byte orders.
#[test]
fn mips_unaligned_accesses() {
    let run = |args: &[&str], env: &[(&str, &str)]| -> String {
        let out = kire_cmd()
            .args(args)
            .envs(env.iter().copied())
            .current_dir(fixtures())
            .output()
            .expect("failed to run kire");
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
    };
    for f in ["mips/unaligned-le", "mips/unaligned-be"] {
        let get = run(&["--decompile=get", f], &[]);
        assert!(get.contains("return *(int32_t*)a1->f_1 + *(int32_t*)a1->f_7;"), "{f}: {get}");
        let put = run(&["--decompile=put", f], &[]);
        assert!(put.contains("*(int32_t*)a1->f_1 = a2;"), "{f}: {put}");
        assert!(!put.contains("__sw"), "{f}: {put}");
        let off = run(&["--decompile=get", f], &[("KIRE_MIPS_UNALIGNED_OFF", "1")]);
        assert!(off.contains("__lwl("), "{f}: {off}");
    }
}

/// 64-bit numbers in pairs of 32-bit registers (32-bit ARM's r0:r1, MIPS's
/// a2:a3 and v0:v1, the high half first on big-endian MIPS): parameters
/// and results of `long long` type as one value, libgcc's and ARM's
/// division helpers as operators, the halves' arithmetic, compares,
/// stores and arguments joined.
#[test]
fn pairs64_on_32_bit_machines() {
    let run = |args: &[&str], env: &[(&str, &str)]| -> String {
        let out = kire_cmd()
            .args(args)
            .envs(env.iter().copied())
            .current_dir(fixtures())
            .output()
            .expect("failed to run kire");
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
    };
    for f in ["mips/pairs-le", "mips/pairs-be", "arm/pairs"] {
        let all = run(&["--decompile", f], &[]);
        let body = |name: &str| -> String {
            let at = all.find(&format!("// {name} at ")).unwrap_or_else(|| panic!("{f}: {name}"));
            let rest = &all[at..];
            rest[..rest.find("\n}\n").unwrap_or(rest.len())].to_string()
        };
        for (func, line) in [
            ("add64", "return a + b;"),
            ("sub64", "return a - b;"),
            ("div64", "return a / b;"),
            ("udiv64", "% b;"),
            ("neg64", "return -a;"),
            ("load64", "return v->n + 1;"),
            ("push_int", "top->n = n;"),
            ("main", "push_int(&v, 0, (int64_t)argc * 0x3b9aca07);"),
            ("main", "add64(v.n, 5)"),
            // (Change 399: a half of a pair parameter read as the
            // parameter, so the compare of the pairs is the parameters'.)
            ("lt64", "a < b"),
        ] {
            assert!(body(func).contains(line), "{f}: {line:?} in:\n{}", body(func));
        }
        if f.starts_with("mips") {
            for (func, line) in [
                ("lt64", "if (a < b) {"),
                ("eq64", "return a == b;"),
                ("idiv", "m % n == 0"),
                ("main", "\"%lld %lld %lld %lld %llu %d %d %lld %lld %lld %lld %lld\\n\", n64_1, n64_2,"),
            ] {
                assert!(body(func).contains(line), "{f}: {line:?} in:\n{}", body(func));
            }
        }
        // As before: the first register only.
        let off = run(&["--decompile=add64", f], &[("KIRE_PAIRS64_OFF", "1")]);
        assert!(!off.contains("return a + b;"), "{f}: {off}");
    }
}

/// 64-bit numbers on 32-bit x86 (change 381): results in edx:eax, a
/// parameter's two stack slots, the halves' arithmetic (`add`/`adc`,
/// `neg`/`adc`/`neg`, `mul` and two `imul`s) and compares (`cmp`/`sbb`,
/// `xor`/`or`) joined, libgcc's helpers as operators. KIRE_X86_PAIRS64_OFF:
/// eax alone, as before.
#[test]
fn pairs64_on_32_bit_x86() {
    let run = |args: &[&str], env: &[(&str, &str)]| -> String {
        let out = kire_cmd()
            .args(args)
            .envs(env.iter().copied())
            .current_dir(fixtures())
            .output()
            .expect("failed to run kire");
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
    };
    let all = run(&["--decompile", "mingw/pairs32.exe"], &[]);
    let body = |name: &str| -> String {
        let at = all.find(&format!("// {name} at ")).unwrap_or_else(|| panic!("{name}"));
        let rest = &all[at..];
        rest[..rest.find("\n}\n").unwrap_or(rest.len())].to_string()
    };
    for (func, line) in [
        ("_push_int", "top->n = n;"),
        ("_add64", "return b + a;"),
        ("_sub64", "return a - b;"),
        ("_neg64", "return -a;"),
        ("_div64", "return a / b;"),
        ("_urem64", "% b;"),
        ("_mul64", "return a * b;"),
        ("_lt64", "return a < b ? 1 : 2;"),
        ("_ult64", "< b;"),
        ("_eq64", "return a == b;"),
        ("_load64", "return v->n + 1;"),
    ] {
        assert!(body(func).contains(line), "{line:?} in:\n{}", body(func));
    }
    let off = run(&["--decompile=_add64", "mingw/pairs32.exe"], &[("KIRE_X86_PAIRS64_OFF", "1")]);
    assert!(!off.contains("return b + a;"), "{off}");
    // (And `adc`'s and `sbb`'s exact flags off, change 722: with them the
    // compare is right without its own case.)
    let off = run(
        &["--decompile=_lt64", "mingw/pairs32.exe"],
        &[("KIRE_X86_SBB_COMPARE_OFF", "1"), ("KIRE_ADC_FLAGS_UNKNOWN", "1")],
    );
    assert!(off.contains("flags of sbb"), "{off}");
}

/// The names from before the rename to Kire: `RSO_*` switches are read as
/// `KIRE_*` ones. (The `rsobjdump` command that ran `kire` is gone since
/// change 771.)
#[test]
fn names_from_before_the_rename() {
    let run = |env: (&str, &str)| -> String {
        let out = kire_cmd()
            .args(["--decompile=add64", "mips/pairs-le"])
            .env(env.0, env.1)
            .current_dir(fixtures())
            .output()
            .expect("failed to run kire");
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
    };
    for name in ["KIRE_PAIRS64_OFF", "RSO_PAIRS64_OFF"] {
        let off = run((name, "1"));
        assert!(!off.contains("return a + b;"), "{name}: {off}");
    }
    assert!(run(("KIRE_UNRELATED", "1")).contains("return a + b;"));
}

/// An enum the code names by its tag (`enum color c`, the DWARF's
/// `color`): declared by its tag in C that compiles, not only as
/// `typedef int32_t color;` (`enum color` an incomplete type: about 330
/// functions of the corpus didn't compile); with the switch, as before
/// change 412.
#[test]
fn enum_tags_declared_in_c_that_compiles() {
    let out = run("decompile/enums", &["--decompile", "--compilable"]);
    assert!(out.contains("\nenum color { color_0 };\n"), "{out}");
    let off = kire_cmd()
        .args(["--decompile", "--compilable", "decompile/enums"])
        .env("KIRE_ENUM_TAG_OFF", "1")
        .current_dir(fixtures())
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&off.stdout).contains("enum color { color_0 };"));
}

/// MIPS: a double computed in the FPU and passed in a2:a3, `div.d $f0,
/// ...; mfc1 a3, $f0; mfhc1 a2, $f0`: both words are the double's bits,
/// not the low word the single $f0 holding the integer moved in before
/// `cvt.d.w` (change 775; Lua's `os_clock`).
#[test]
fn a_double_moved_out_of_the_fpu_is_its_bits() {
    let run = |env: &[(&str, &str)]| -> String {
        let out = kire_cmd()
            .args(["--decompile=scale", "mips/dhalves-be"])
            .envs(env.iter().copied())
            .current_dir(fixtures())
            .output()
            .expect("failed to run kire");
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
    };
    let out = run(&[]);
    assert!(out.contains("(int32_t)(__f64_bits(d0) >> 32), (int32_t)__f64_bits(d0));"), "{out}");
    let off = run(&[("KIRE_MIPS_DOUBLE_HALVES_OFF", "1")]);
    assert!(!off.contains("(int32_t)__f64_bits(d0));"), "{off}");
}

/// A stack argument stored away from its call: by two conditional
/// instructions before it on 32-bit ARM (`strlt ip, [sp]; strge ip, [sp];
/// bl take5`, change 783), and in the slot clang's `push rax` made, read
/// back after the call (`mov dword [rsp], edx; call take7; pop rcx`,
/// change 784).
#[test]
fn stack_arguments_stored_away_from_the_call() {
    let run = |what: &str, file: &str, env: &[(&str, &str)]| -> String {
        let out = kire_cmd()
            .args([what, file])
            .envs(env.iter().copied())
            .current_dir(fixtures())
            .output()
            .expect("failed to run kire");
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
    };
    let arm = run("--decompile=loop5", "arm/stackargs-arm", &[]);
    assert!(arm.contains("r2, r3, var_38);"), "{arm}");
    let off = run("--decompile=loop5", "arm/stackargs-arm", &[("KIRE_STACK_ARGS_CHAIN_OFF", "1")]);
    assert!(off.contains("r2, r3);"), "{off}");
    let x64 = run("--decompile=0x1210", "decompile/stackargs-stripped", &[]);
    assert!(x64.contains("\"seed\", 2048, 0x1002, a2, *(int32_t*)&var_8);"), "{x64}");
    // (Without 784, 783's slot as it is at the call: all 8 bytes of it.)
    let off = run("--decompile=0x1210", "decompile/stackargs-stripped", &[("KIRE_STACK_ARGS_MEMORY_OFF", "1")]);
    assert!(off.contains("\"seed\", 2048, 0x1002, a2, var_8);"), "{off}");
}

#[test]
fn a_struct_that_starts_a_larger_one_and_calls_through_members() {
    // facelike.c (changes 1028 to 1034): as FreeType's sources do.
    let readable = |f: &str, func: &str, off: &[&str]| {
        let env: Vec<(&str, &str)> = off.iter().map(|k| (*k, "1")).collect();
        let out = kire_cmd()
            .args([format!("--decompile={func}"), format!("decompile/{f}")])
            .envs(env)
            .current_dir(fixtures())
            .output()
            .expect("failed to run kire");
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
    };
    let assert_has = |c: &str, want: &str| assert!(c.contains(want), "expected {want:?} in:\n{c}");
    // The larger struct as the variable the source has, though its register
    // is used again.
    for f in ["facelike", "facelike-arm64"] {
        let c = readable(f, "face_done", &[]);
        for want in ["BigFace big;", "big = face;", "font = big->font;", "big->encoding = 0;", "big->root.family_name = 0;"] {
            assert_has(&c, want);
        }
        // Function pointers with their types and the members' names.
        let c = readable(f, "face_info", &[]);
        for want in [
            "Requester get_interface;",
            "Service service;",
            "get_interface = module->clazz->get_interface;",
            "service = (*get_interface)(module, \"info\");",
            "get_info = service->get_info;",
            "return (*get_info)(face, out);",
        ] {
            assert_has(&c, want);
        }
    }
    let c = readable("facelike", "face_info", &["KIRE_FUNCTION_POINTER_VARS_OFF", "KIRE_VOID_BESIDE_A_TYPE", "KIRE_MEMBER_NAMES_OFF"]);
    assert_has(&c, "int64_t (*)())");
    assert_has(&c, "int64_t* service;");
    // Only cast where it is one.
    let c = readable("facelike", "face_encoding", &[]);
    assert_has(&c, "return ((BigFace)face)->encoding;");
    let c = readable("facelike", "face_encoding", &["KIRE_DERIVED_STRUCTS_OFF"]);
    assert_has(&c, "face[1].");
    // Two pointers of one type compared.
    let c = readable("facelike", "face_has", &[]);
    assert_has(&c, "for (; cur < limit; cur++) {");
    let c = readable("facelike", "face_has", &["KIRE_POINTER_CMP_CASTS"]);
    assert_has(&c, "(uint64_t)cur < (uint64_t)limit");
    // Two members set at once, from a vector.
    let c = readable("facelike", "unpack", &[]);
    assert_has(&c, "s.next_in = in;");
    assert_has(&c, "s.zalloc = z_alloc;");
    assert_has(&c, "s.zfree = z_free;");
    let c = readable("facelike", "unpack", &["KIRE_BUILT_VECTOR_STORES_OFF"]);
    assert_has(&c, "_mm_");
}

/// fixedgot.c (change 1036): the GOT of a program at a fixed address, whose
/// entries have no relocation.
#[test]
fn a_fixed_programs_got_entries_are_what_they_hold() {
    let decompile = |env: &[(&str, &str)]| {
        let out = kire_cmd()
            .args(["--decompile=unpack", "decompile/fixedgot-arm64"])
            .envs(env.iter().copied())
            .current_dir(fixtures())
            .output()
            .expect("failed to run kire");
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
    };
    let c = decompile(&[]);
    assert!(c.contains("[0] = z_alloc;"), "{c}");
    let old = decompile(&[("KIRE_FIXED_GOT_OFF", "1")]);
    assert!(old.contains("*(int64_t*)0x41ffe0"), "{old}");
}

/// flagsfrom.s (change 1037): `b.lo` where only a branch leads, after an
/// `adds` that never runs before it, read the wrong way round.
#[test]
fn arm_flags_are_the_branchs_that_led_there() {
    for f in ["decompile/flagsfrom.o", "decompile/flagsfrom-a32.o"] {
        let decompile = |env: &[(&str, &str)]| {
            let out = kire_cmd()
                .args(["--decompile=order", f])
                .envs(env.iter().copied())
                .current_dir(fixtures())
                .output()
                .expect("failed to run kire");
            String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
        };
        let c = decompile(&[]);
        assert!(c.contains("if ((uint32_t)a1 < (uint32_t)a2) {\n            return 2;"), "{c}");
        let old = decompile(&[("KIRE_FLAGS_BY_THE_CODE_BEFORE", "1")]);
        assert!(old.contains("if ((uint32_t)a1 >= (uint32_t)a2) {\n            return 2;"), "{old}");
    }
}

/// rounds.c (change 1038): sixty rounds of a hash in one block under a stack
/// protector, each value made of those before: it took all memory.
#[test]
fn a_hashs_rounds_under_a_stack_protector_decompile_in_time() {
    let start = std::time::Instant::now();
    let c = run("decompile/rounds", &["--decompile"]);
    assert!(c.contains("0x5a827999"), "{c}");
    assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
}

/// servekit.c and tablesapart (changes 1039 and 1040): what Redis's
/// sources do.
#[test]
fn what_a_server_does_with_names_bits_and_tables() {
    let readable = |f: &str, func: &str, off: &[&str]| {
        let env: Vec<(&str, &str)> = off.iter().map(|k| (*k, "1")).collect();
        let out = kire_cmd()
            .args([format!("--decompile={func}"), format!("decompile/{f}")])
            .envs(env)
            .current_dir(fixtures())
            .output()
            .expect("failed to run kire");
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
    };
    let has = |c: &str, want: &str| assert!(c.contains(want), "expected {want:?} in:\n{c}");
    // Infinity as C writes it.
    let c = readable("servekit", "set_limits", &[]);
    has(&c, "pos_inf = INFINITY;");
    has(&c, "neg_inf = -INFINITY;");
    has(&c, "not_a_number = NAN;");
    // A struct by value keeps all of its registers, and what follows it.
    has(&readable("servekit", "fire", &[]), "(&var_28, var_28, var_20, data);");
    // `while (count--)`: the step undone once.
    has(&readable("servekit", "free_all", &[]), "(int32_t)r14 != -1; r14--)");
    has(&readable("servekit", "free_all", &["KIRE_STEP_UNDONE_TWICE"]), "!= -2");
    // The months' lengths, the first four too.
    has(&readable("servekit", "months", &[]), "mdays[0] = 31;\n    mdays[1] = 28;");
    has(&readable("servekit", "months", &["KIRE_MEMBERS_SET_TOGETHER"]), "*(__m128*)&mdays = ");
    let c = readable("servekit", "months", &["KIRE_SLOT_REACHES_ESCAPE_OFF"]);
    assert!(!c.contains("mdays[0] = 31;"), "{c}");
    // A `double` parameter in its own register.
    has(&readable("servekit", "tau", &[]), "x = sqrt(x);");
    // Jump tables: their address set in two instructions apart, before the
    // branch to them, and an index that held an address.
    let cases = |c: &str| c.matches("case ").count();
    assert_eq!(cases(&readable("servekit", "show", &[])), 10);
    assert_eq!(cases(&readable("servekit-arm64", "execute", &[])), 11);
    assert_eq!(cases(&readable("servekit-arm64", "execute", &["KIRE_TABLE_ADRP_APART_OFF"])), 0);
    for f in ["tablesapart.so", "tablesapart-arm64.so"] {
        assert_eq!(cases(&readable(f, "pick", &[])), 4, "{f}");
        let c = readable(f, "pick", &["KIRE_TABLE_BRANCHED_TO_OFF", "KIRE_TABLE_INDEX_SEEDED"]);
        assert_eq!(cases(&c), 0, "{f}");
    }
    // A number stored through a float register: its bits.
    let c = readable("tablesapart-arm64.so", "put_length", &[]);
    assert!(!c.contains("= __builtin_bswap64"), "{c}");
}

/// flagwords.c (change 1041): flags, a `bool` in a register's low byte,
/// and floats compared equal, as the source has them.
#[test]
fn flags_bools_and_equal_floats_read_as_written() {
    let readable = |f: &str, func: &str, off: &[&str]| {
        let env: Vec<(&str, &str)> = off.iter().map(|k| (*k, "1")).collect();
        let out = kire_cmd()
            .args([format!("--decompile={func}"), format!("decompile/{f}")])
            .envs(env)
            .current_dir(fixtures())
            .output()
            .expect("failed to run kire");
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
    };
    let has = |c: &str, want: &str| assert!(c.contains(want), "expected {want:?} in:\n{c}");
    let c = readable("flagwords", "walk", &[]);
    has(&c, "r9b = *p == '*' & n == 1;");
    has(&c, "if ((flags_2 & 1024) != 0) {");
    has(&readable("flagwords", "walk", &["KIRE_LOW_BYTES_INSERTED"]), "& -256 | ");
    has(&readable("flagwords", "walk", &["KIRE_SECOND_BYTE_TESTS"]), " >> 8) & 4) != 0");
    has(&readable("flagwords", "cmp3", &[]), "result = -(xmm1 != xmm0);");
    has(&readable("flagwords", "cmp3", &["KIRE_UNORDERED_SAID"]), "__isunordered(");
    has(&readable("flagwords", "shut", &[]), "if ((c->flags & 1024) != 0) {");
    has(&readable("flagwords", "shut", &["KIRE_FLAG_BYTES_KEPT"]), "*(int8_t*)((char*)c + 9) & 4");
    has(&readable("flagwords", "clear", &[]), "c->flags &= ~0x400000000000;");
    // The compare of a loop whose values are copied before its branch.
    has(&readable("servekit", "tau", &[]), "while (flags);");
    has(&readable("servekit", "tau", &["KIRE_FLAGS_JOINED_KEPT"]), "__cc_ne(flags)");
}

/// ownlib.cpp (change 1042): a virtual method giving a class through a
/// hidden pointer, and `delete` of an object with a virtual destructor.
#[test]
fn virtual_calls_read_as_cpp_writes_them() {
    let readable = |func: &str, off: &[&str]| {
        let env: Vec<(&str, &str)> = off.iter().map(|k| (*k, "1")).collect();
        let out = kire_cmd()
            .args([format!("--decompile={func}").as_str(), "decompile/ownlib.so"])
            .envs(env)
            .current_dir(fixtures())
            .output()
            .expect("failed to run kire");
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
    };
    let c = readable("_ZN5store6finishEPNS_4FileEi", &[]);
    assert!(c.contains("s = file->sync();"), "{c}");
    let c = readable("_ZN5store7discardEPNS_4FileEi", &[]);
    assert!(c.contains("    delete file;"), "{c}");
    let c = readable("_ZN5store7discardEPNS_4FileEi", &["KIRE_DELETE_SLOT_OFF"]);
    assert!(c.contains("*(int64_t*)(file->vptr + 8))(file);"), "{c}");
}

/// readbe.c (change 1046): a byte shifted into the sign bit of the `int` C
/// makes of it, then made 64 bits wide with zeros.
#[test]
fn a_byte_shifted_into_the_sign_is_unsigned_when_widened() {
    let run = |off: bool| {
        let mut c = kire_cmd();
        c.args(["--decompile=decode", "decompile/readbe.o"]).current_dir(fixtures());
        if off {
            c.env("KIRE_PROMOTED_SHIFTS_UNSIGNED", "1");
        }
        String::from_utf8_lossy(&c.output().expect("failed to run kire").stdout).into_owned()
    };
    let c = run(false);
    assert!(c.contains("(uint64_t)(uint32_t)((uint8_t)a1[4] << 24)"), "{c}");
    let c = run(true);
    assert!(c.contains("(uint64_t)((uint8_t)a1[4] << 24)"), "{c}");
}

/// readbe.c (change 1046): a shift's count computed as something less a
/// value, by the bits the machine takes of it.
#[test]
fn a_shift_by_less_than_nothing_as_the_machine_does_it() {
    let run = |f: &str, off: bool| {
        let mut c = kire_cmd();
        c.args([&format!("--decompile={f}"), "decompile/readbe.o"]).current_dir(fixtures());
        if off {
            c.env("KIRE_NEGATIVE_SHIFT_COUNTS", "1");
        }
        String::from_utf8_lossy(&c.output().expect("failed to run kire").stdout).into_owned()
    };
    let c = run("strhash", false);
    assert!(c.contains(" >> 32 - ") && !c.contains(">> -("), "{c}");
    let c = run("strhash", true);
    assert!(c.contains(" >> -(") && c.contains(" + 32)"), "{c}");
    let c = run("rest", false);
    assert!(c.contains("(uint32_t)a1 >> (-a2 & 31)"), "{c}");
}

/// Dear ImGui's visit (change 1050): two `float`s in one register, a clone
/// that takes what a pointer points to, structs copied whole; and each
/// `float` of a pair or four on its own (change 1051). vec2.cpp, lanes.cpp.
#[test]
fn what_imgui_showed() {
    let dir = std::env::temp_dir().join(format!("kire-imgui-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("p.db");
    let db = db.to_str().unwrap();
    let unit = |file: &str, off: &str| {
        let _ = std::fs::remove_file(db);
        for args in [&["db", db, "add", "--no-deps", file][..], &["db", db, "export-c", file.rsplit('/').next().unwrap()][..]] {
            let mut c = kire_cmd();
            c.args(args).current_dir(fixtures());
            for o in off.split_whitespace() {
                c.env(o, "1");
            }
            let o = c.output().expect("failed to run kire");
            if args[2] == "export-c" {
                return String::from_utf8_lossy(&o.stdout).into_owned();
            }
        }
        unreachable!()
    };
    let gcc = unit("decompile/vec2.so", "");
    let clang = unit("decompile/vec2_clang.so", "");
    let lanes = unit("decompile/lanes.so", "");
    let arm64 = unit("decompile/lanes_a64.so", "");
    for (c, file, wants) in [
        (
            &gcc,
            "decompile/vec2.so",
            &[
                ("return a / b;", "KIRE_BYTES_DIVIDED_CAST"),
                ("return a / b;", "KIRE_RETURN_CUT_TWICE"),
                ("return a / b;", "KIRE_DIV8_ASM"),
                ("return __rsqrtss(d2);", "KIRE_RSQRTSS_ASM"),
                ("return *(struct Vec2*)&(double){ constrain(w, a, 1.0f + a) };", "KIRE_FLOAT_TAIL_AS_STRUCT"),
                // (With change 1051 each `float` on its own: these without.)
                ("constrain(w, __lo_f32(__vec_f64(xmm0)), ", "KIRE_FLOAT_LANES_OFF KIRE_PAIR_AS_FLOAT_ARG"),
                ("xmm0 = _mm_move_ss(_mm_sub_ps(xmm0, xmm1), _mm_add_ps(xmm1, xmm0));", "KIRE_FLOAT_LANES_OFF KIRE_MERGE_IN_BLOCK"),
                ("    l->data[size].x = xmm0_2;\n    l->data[size].y = xmm0_3;", "KIRE_FLOAT_LANES_OFF"),
                ("out[1].x = (123.0f + xmm0_2) * xmm1_2;", "KIRE_FLOAT_LANES_OFF"),
                ("return (struct Vec2){0.5f * w->max_w, w->max_h};", "KIRE_FLOAT_LANES_OFF"),
            ][..],
        ),
        (
            &clang,
            "decompile/vec2_clang.so",
            &[
                ("_mm_move_ss(xmm2, (__lo_f32(xmm1) + 123.0f) * __lo_f32(xmm0))", "KIRE_FLOAT_LANES_OFF KIRE_MERGING_MOVES_OFF"),
                ("if (min_w > __lo_f32(xmm0)) {\n            xmm0 = _mm_move_ss(xmm0, min_w);", "KIRE_FLOAT_LANES_OFF KIRE_MERGE_IN_BLOCK"),
                ("if (min_h > xmm0_3) {\n            xmm0_3 = min_h;", "KIRE_FLOAT_LANES_OFF"),
                ("    want = ret1;\n", "KIRE_SMALL_STRUCT_COPIED_AS_BYTES"),
                ("s->main_scale = 1.0f;\n    s->tolerance = 0.0f;", "KIRE_FLOAT_BITS_AS_DOUBLE"),
                ("((uint16_t*)&ranges__full + n * 2 + 9) = rcx;", "KIRE_RENAMED_ARRAY_BYTES"),
                ("show__demo_data.count += 1;", "KIRE_GLOBAL_NAMED_AS_PARAM"),
            ][..],
        ),
        (
            &lanes,
            "decompile/lanes.so",
            &[
                ("s->spacing.x = 8.0f;\n    s->spacing.y = 4.0f;", "KIRE_MEMBERS_SET_TOGETHER"),
                ("put(s, s->area.min, s->area.max);", "KIRE_MEMBER_PASSED_AS_BYTES"),
                ("out->x = xmm0_3;\n    out->y = xmm0_2;", "KIRE_FLOAT_LANES_OFF"),
                ("xmm0_2 = xmm1_2 < xmm2_2 ? xmm1_2 : xmm2_2;", "KIRE_FLOAT_LANES_OFF"),
            ][..],
        ),
        (
            &arm64,
            "decompile/lanes_a64.so",
            &[
                // (Where the two pointers are one, read before.)
                ("s0_2 = at->x;\n    out->x = at->y;\n    out->y = s0_2;", "KIRE_FLOAT_LANES_OFF"),
                (" * 0.003921569f;", "KIRE_FLOAT_LANES_OFF"),
            ][..],
        ),
    ] {
        for (want, off) in wants {
            // (Those of the pairs together, without change 1051.)
            let (with, off) = match off.split_once(' ') {
                Some((lanes, _)) => (&unit(file, lanes), off),
                None => (c, off),
            };
            assert!(with.contains(want), "{want}\n{with}");
            let c = unit(file, off);
            assert!(!c.contains(want), "with {off}: {want}\n{c}");
        }
    }
    assert!(gcc.contains("constrain(struct Window* w, float a2, float a3)"), "{gcc}");
    // (`sincosf` takes the angle in a vector register first.)
    assert!(gcc.contains("sincosf(a, &var_"), "{gcc}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Change 1052: `va_start(list, fmt)` where the code saves the argument
/// registers and fills a `va_list` in, or, where that is a pointer, has the
/// address of the first argument not named. va.c.
#[test]
fn a_variable_number_of_arguments() {
    let run = |file: &str, off: &str| {
        let mut c = kire_cmd();
        c.args(["--decompile=say", &format!("decompile/{file}")]).current_dir(fixtures());
        if !off.is_empty() {
            c.env(off, "1");
        }
        String::from_utf8_lossy(&c.output().expect("failed to run kire").stdout).into_owned()
    };
    for (file, start, written) in [
        ("va.so", "    va_start(list, fmt);\n", "list[0].gp_offset = 8;"),
        ("va_a64.so", "    va_start(list, fmt);\n", "list.__gr_offs = -56;"),
        ("va_64.dll", "    va_start(ap, fmt);\n", "&arg_10"),
        ("va_32", "    va_start(ap, fmt);\n", "&arg_8"),
    ] {
        let c = run(file, "");
        // (Both functions.)
        assert_eq!(c.matches("va_start(").count(), 2, "{c}");
        assert!(c.contains(start) && !c.contains(written), "{c}");
        let c = run(file, "KIRE_VA_START_WRITTEN_OUT");
        assert!(!c.contains("va_start(") && c.contains(written), "{c}");
    }
    // The registers' places and the test of `al` around them gone with it.
    let c = run("va.so", "");
    assert!(!c.contains("reg_save_area") && !c.contains("xmm7") && !c.contains("left out)\n}"), "{c}");
}

/// Change 1053: 32-bit x86's position-independent code. Its data is found
/// from the code's own address, its arguments are what was pushed for them
/// and not the stack's padding, and a function of the file's own takes its
/// first ones in registers. pic.c.
#[test]
fn position_independent_32_bit_x86() {
    let run = |file: &str, f: &str, off: &str| {
        let mut c = kire_cmd();
        c.args([&format!("--decompile={f}"), &format!("decompile/{file}")]).current_dir(fixtures());
        if !off.is_empty() {
            c.env(off, "1");
        }
        String::from_utf8_lossy(&c.output().expect("failed to run kire").stdout).into_owned()
    };
    for file in ["pic_gcc.so", "pic_clang.so"] {
        for (f, want) in [
            ("say", "return put(level, f) + 1;"),
            ("named", "names[k]"),
            ("pick", ": twice;"),
            ("kind", "    case 2:\n        return calls;"),
            ("total", "i += step;"),
            ("both", "total(v, n, 0x200000000, 1)"),
            ("fail", ", line, what);\n    stop(l, 3);"),
        ] {
            let c = run(file, f, "");
            assert!(c.contains(want) && !c.contains("_GLOBAL_OFFSET_TABLE_") && !c.contains("get_pc_thunk"), "{file} {f}: {c}");
        }
    }
    for (file, f, want, off) in [
        ("pic_gcc.so", "say", "put(level, f)", "KIRE_PC_THUNK_CALLED"),
        ("pic_gcc.so", "named", "names[k]", "KIRE_FROM_GOT_KEPT"),
        ("pic_clang.so", "named", "put(var_1c, var_18)", "KIRE_PUSHED_BEFORE_JOIN_LOST"),
        ("pic_gcc.so", "both", "total(v, n, 0x200000000, 1)", "KIRE_REG_PARAMS_BESIDE_PAIR"),
    ] {
        assert!(run(file, f, "").contains(want));
        let c = run(file, f, off);
        assert!(!c.contains(want), "{off}: {c}");
    }
}

/// Change 1049, PCRE2's visit: a sparse `switch` compiled as a tree of
/// comparisons is one again, its loop's first test and all; constants
/// round in hex, elements and names unsigned already without a cast; an
/// index below zero, a wrapping count, strings by offsets, slots walked to
/// a mark. codes.c.
#[test]
fn what_pcre2_showed() {
    let run = |file: &str, f: &str, off: &str| {
        let mut c = kire_cmd();
        c.args([&format!("--decompile={f}"), &format!("decompile/{file}")]).current_dir(fixtures());
        for o in off.split_whitespace() {
            c.env(o, "1");
        }
        String::from_utf8_lossy(&c.output().expect("failed to run kire").stdout).into_owned()
    };
    for (f, want, off) in [
        ("skip", "case 0x80080000: case 0x800e0000: case 0x800f0000: case 0x80160000:", "KIRE_TREE_SWITCH_OFF"),
        ("skip", "case 0x80010000: case 0x80140000:", "KIRE_TREE_SWITCH_OFF"),
        ("skip", " & 0xffff0000;", "KIRE_MASK_ABOVE_VALUE"),
        ("skip", " += lengths[code];", "KIRE_ELEMENT_CAST_TWICE"),
        ("state", "case '$':", "KIRE_TREE_SWITCH_OFF"),
        ("below", "return p[(int32_t)(c + c * 2 - k)];", "KIRE_SIGNED_INDEX_ARITH_OFF"),
    ] {
        let c = run("codes.so", f, "");
        assert!(c.contains(want), "{f}: {want}\n{c}");
        let c = run("codes.so", f, off);
        assert!(!c.contains(want), "{f} with {off}: {want}\n{c}");
    }
    let all = |off: &str| {
        let mut c = kire_cmd();
        c.args(["--decompile", "decompile/codes_clang.so"]).current_dir(fixtures()).env(off, "1");
        String::from_utf8_lossy(&c.output().expect("failed to run kire").stdout).into_owned()
    };
    let c = all("KIRE_NOTHING");
    assert!(c.contains("int32_t var_24[3];") && c.contains("case '}':"), "{c}");
    assert!(!all("KIRE_WALKED_TO_MARK_OFF").contains("int32_t var_24[3];"));
    // (Every value the source names, no test left but the `default`'s.)
    let c = run("codes.so", "skip", "");
    assert_eq!(c.matches("0x80080000").count(), 1, "{c}");
    assert!(c.contains("default:") && !c.contains("goto"), "{c}");
}

/// What MSVC's builds showed at change 1045 (change 1047): winpuns.s,
/// winarm.s, twosizes.c, epoch.c.
#[test]
fn what_msvcs_builds_showed_at_1045() {
    let run = |file: &str, f: &str, off: &str| {
        let mut c = kire_cmd();
        c.args([&format!("--decompile={f}"), &format!("decompile/{file}")]).current_dir(fixtures());
        for o in off.split_whitespace() {
            c.env(o, "1");
        }
        String::from_utf8_lossy(&c.output().expect("failed to run kire").stdout).into_owned()
    };
    for (file, f, want, off) in [
        ("winpuns.exe", "setexp", "arg_18.f6 = ", "KIRE_HOME_SLOT_PARTS_OFF"),
        ("winpuns.exe", "special", "arg_8 = __bits_double(0xfff8000000000000);", "KIRE_NAN_BITS_A_NUMBER KIRE_SLOT_PUNS_OFF"),
        ("winpuns.exe", "special", "= __bits_int64_t(arg_8);", "KIRE_SLOT_PUNS_OFF"),
        ("winpuns.exe", "kind", "case 0: case 3:", "KIRE_TABLE_SEEDS_SKIP_BLOCK"),
        ("winarm.exe", "invalid", "if (!__isunordered(a2, a2)) {", "KIRE_A64_FCMP_NAN_OFF"),
        ("winarm.exe", "less", "return a2 > a1;", "KIRE_A64_FCMP_NAN_OFF"),
        ("winarm.exe", "loud", "vcvtq_n_f32_s32(vld1q_u32(a2), 31)", "KIRE_VECTOR_FIXED_POINT_OFF"),
        ("winarm.exe", "owner", "return __readx18qword(8);", "KIRE_X18_A_VARIABLE"),
        ("winarm.exe", "entry", "while (Beep(440, 100) == 0) {", "KIRE_IMPORT_PAGE_OFF"),
        ("twosizes.exe", "lock", "s->internal_flags", "KIRE_PDB_LAST_SIZE"),
        ("twosizes.exe", "lowest", "return *(double*)&real_ninf;", "KIRE_GLOBAL_FLOAT_CONVERTED"),
        ("epoch.o", "unix_time", "return (a1 - 0x19db1ded53e8000) / ", "KIRE_NEGATIVE_HEX64"),
    ] {
        let c = run(file, f, "");
        assert!(c.contains(want), "{file} {f}: {want}\n{c}");
        let c = run(file, f, off);
        assert!(!c.contains(want), "{file} {f} with {off}: {want}\n{c}");
    }
    assert!(run("epoch.o", "mix", "").contains("+ 0x9e3779b97f4a7c15"));
}
