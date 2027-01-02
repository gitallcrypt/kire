#!/usr/bin/env python3
"""Real programs as a yardstick for Kire: correctness and scale.

Fetches known versions of real programs (from GitHub, and SQLite's
amalgamation from npm), builds them with debug information (gcc and clang at
-O2; Rust with cargo), takes a Windows program as its makers release it
(SDL 3, built with MSVC, with its PDBs: x64, x86 and arm64), and measures:

- finding functions: `kire --functions` on a stripped copy, against the
  functions the symbol table names (how many are found, how many more); for
  a Windows binary, without its PDB against what the PDB names;
- the project: `db add` (functions, the whole-program analysis), timed;
- decompilation: `db check-decompiler --json` against the sources (calls,
  order, control flow, typed code, signatures), timed, with the functions
  that fail to decompile; and the types it finds without the debug
  information's: struct pointer parameters declared as such (`structs`),
  members accessed by name rather than by offset (`fields`);
- crashes and errors of any of it.

    tools/corpus/corpus.py                 # fetch, build, measure, compare with baseline.json
    tools/corpus/corpus.py --save          # ... and make this the new baseline
    tools/corpus/corpus.py --only lua,zlib # some programs
    tools/corpus/corpus.py --no-rust       # skip the Rust programs (cargo builds take a while)
    tools/corpus/corpus.py --no-windows    # skip SDL's MSVC release (downloaded, with its PDBs)
    tools/corpus/corpus.py --worst 20      # list the worst functions
    tools/corpus/corpus.py --spare-cores 0 # all cores (default: 2 left to the rest of the computer)
    tools/corpus/corpus.py --switch KIRE_FORMAT_ARGS_OFF  # with a switch on (docs/switches.md)

On Windows, `--msvc` builds the C and C++ programs with MSVC instead (/O2,
/Zi: x64, x86 and arm64, as the Visual Studio or EWDK installations found
allow), takes SDL's release too, and recompiles each function's decompiled
code with MSVC through a compile server it starts (tools/compile-mcp):

    cargo build --release
    python tools/corpus/corpus.py --msvc

Sources go to --out/src, builds to --out/<config>/. Nothing here is needed
to build or test kire.
"""

import argparse
import bisect
import concurrent.futures
import glob
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import zipfile
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
IS_WINDOWS = os.name == "nt"
# Jobs to run at once: the cores less those left to the rest of the
# computer (--spare-cores, default 2), for builds, the compile server and
# kire's own threads (KIRE_THREADS).
JOBS = max(1, (os.cpu_count() or 2) - 2)
READABLE_CHECK = False  # --readable-check
SOLVER = False  # --solver

# (Not `RSOBJDUMP`, the old name: a setting that still says it stops
# here, not running an old `rsobjdump` left next to the build.)
if os.environ.get("RSOBJDUMP") and not os.environ.get("KIRE"):
    sys.exit("RSOBJDUMP is no longer read (the rsobjdump command is gone since change 771): set KIRE to the kire binary instead")
RSO = os.environ.get("KIRE") or os.path.join(ROOT, "target", "release", "kire" + (".exe" if IS_WINDOWS else ""))
COMPILE_MCP = os.path.join(ROOT, "tools", "compile-mcp")

# FreeBSD 14's lib, usr/lib and usr/include (from base.txz), for the
# FreeBSD configuration; without it that configuration is left out.
FREEBSD_SYSROOT = os.environ.get("FREEBSD_SYSROOT") or os.path.expanduser("~/sysroots/freebsd-14.5-amd64")
# (Kire recompiles a FreeBSD program's C against the same headers.)
if os.path.isdir(os.path.join(FREEBSD_SYSROOT, "usr", "include")):
    os.environ.setdefault("KIRE_FREEBSD_SYSROOT", FREEBSD_SYSROOT)
# The same for FreeBSD on AArch64 (`tools/setup/wsl-setup.sh --freebsd
# arm64`), for the fbsd-arm64 configuration.
FREEBSD_ARM64_SYSROOT = os.environ.get("FREEBSD_ARM64_SYSROOT") or os.path.expanduser("~/sysroots/freebsd-14.5-arm64")
if os.path.isdir(os.path.join(FREEBSD_ARM64_SYSROOT, "usr", "include")):
    os.environ.setdefault("KIRE_FREEBSD_SYSROOT_ARM64", FREEBSD_ARM64_SYSROOT)

# C and C++ builds: name, C compiler, C++ compiler, flags.
CONFIGS = [
    ("gcc-O2", "gcc", "g++", ["-O2", "-g"]),
    ("clang-O2", "clang", "clang++", ["-O2", "-g"]),
    # Windows programs from Linux: MinGW-w64's gcc (PE with DWARF; the
    # libraries linked in statically).
    ("mingw-O2", "x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-g++", ["-O2", "-g", "-static"]),
    # AArch64 Linux programs (gcc's cross compiler: `apt install
    # gcc-aarch64-linux-gnu`), for the programs that say so ("arm64").
    ("arm64-O2", "aarch64-linux-gnu-gcc", "aarch64-linux-gnu-g++", ["-O2", "-g"]),
    # 32-bit ARM (Thumb, the cross compiler's default, and ARM state) and
    # MIPS (o32, both byte orders) Linux programs (`apt install
    # gcc-arm-linux-gnueabihf gcc-mips-linux-gnu gcc-mipsel-linux-gnu`),
    # for the programs that say so ("cross32").
    ("arm32-O2", "arm-linux-gnueabihf-gcc", "arm-linux-gnueabihf-g++", ["-O2", "-g"]),
    ("arm32a-O2", "arm-linux-gnueabihf-gcc", "arm-linux-gnueabihf-g++", ["-O2", "-g", "-marm"]),
    ("mips-O2", "mips-linux-gnu-gcc", "mips-linux-gnu-g++", ["-O2", "-g"]),
    ("mipsel-O2", "mipsel-linux-gnu-gcc", "mipsel-linux-gnu-g++", ["-O2", "-g"]),
    # FreeBSD programs (clang's own cross compiling, `apt install lld`, and
    # FreeBSD's headers and libraries from its base.txz: FREEBSD_SYSROOT),
    # for the programs that say so ("bsd").
    ("fbsd-O2", "clang", "clang++", ["-O2", "-g", "--target=x86_64-unknown-freebsd14",
                                     f"--sysroot={FREEBSD_SYSROOT}", "-fuse-ld=lld"]),
    ("fbsd-arm64-O2", "clang", "clang++", ["-O2", "-g", "--target=aarch64-unknown-freebsd14",
                                           f"--sysroot={FREEBSD_ARM64_SYSROOT}", "-fuse-ld=lld"]),
]

# MinGW's own tools, and the suffix its programs get.
MINGW = {"nm": "x86_64-w64-mingw32-nm", "strip": "x86_64-w64-mingw32-strip", "suffix": ".exe"}


def is_mingw(cfg):
    return cfg.startswith("mingw")


def is_arm64(cfg):
    return cfg.startswith("arm64")


def is_bsd(cfg):
    return cfg.startswith("fbsd")


def bsd_sysroot(cfg):
    """The FreeBSD configuration's sysroot."""
    return FREEBSD_ARM64_SYSROOT if cfg.startswith("fbsd-arm64") else FREEBSD_SYSROOT


# Linux programs for other machines: the configuration's prefix -> the
# cross tools' (the host's nm and strip don't read them).
CROSS = {"arm64": "aarch64-linux-gnu", "arm32": "arm-linux-gnueabihf", "arm32a": "arm-linux-gnueabihf",
         "mips": "mips-linux-gnu", "mipsel": "mipsel-linux-gnu"}


def cross_prefix(cfg):
    # (FreeBSD on AArch64: the Linux cross tools' nm and strip read it.)
    if cfg.startswith("fbsd-arm64"):
        return "aarch64-linux-gnu"
    return CROSS.get(cfg.split("-")[0])


def is_cross32(cfg):
    return cfg.split("-")[0] in ("arm32", "arm32a", "mips", "mipsel")


def tool(cfg, name):
    """nm or strip for a configuration's programs."""
    if is_mingw(cfg):
        return MINGW[name]
    p = cross_prefix(cfg)
    return f"{p}-{name}" if p else name


# MSVC builds (on Windows, --msvc): name -> architecture. Each program that
# takes them is built with cl.exe from its gcc-style command (see to_cl).
MSVC_CONFIGS = {"cl-x64-O2": "x64", "cl-x86-O2": "x86", "cl-arm64-O2": "arm64"}


def is_msvc(cfg):
    return cfg.startswith("cl-") or cfg.startswith("msvc")


def msvc_toolchain(config=None):
    """MSVC as tools/compile-mcp finds it (the newest first; `config`: its
    settings file, for an EWDK it doesn't find by itself): its environment
    for each architecture."""
    sys.path.insert(0, COMPILE_MCP)
    import compile_mcp as cm
    cfg = cm.load_config(config, {k: None for k in cm.DEFAULTS})
    for tc in cm.discover(cfg):
        if tc.family == "msvc":
            return tc
    return None


# gcc's options that mean nothing to MSVC, or ask for Unix headers.
CL_DROP = {"-DZ_HAVE_UNISTD_H", "-DLUA_USE_LINUX", "-D_FILE_OFFSET_BITS=64", "-O2", "-g", "-static"}


def to_cl(argv, arch_env, out_dir, obj_dir):
    """A gcc-style command (`cc flags -I d -D x -o out srcs -lm`) as
    cl.exe's: /O2 /Zi, the static CRT, a PDB next to the program."""
    out, srcs, rest = None, [], []
    i = 1
    while i < len(argv):
        x = argv[i]
        if x == "-o":
            out = argv[i + 1]
            i += 2
            continue
        if x == "-I":
            rest.append("/I" + argv[i + 1])
            i += 2
            continue
        if x in CL_DROP or x.startswith("-l"):
            pass
        elif x.startswith("-D"):
            rest.append("/D" + x[2:])
        elif x.lower().endswith((".c", ".cpp", ".cc", ".cxx")):
            srcs.append(x)
        else:
            rest.append(x)
        i += 1
    exe = out + ".exe"
    cpp = any(x.lower().endswith((".cpp", ".cc", ".cxx")) for x in srcs)
    return [os.path.join(arch_env["bin"], "cl.exe"), "/nologo", "/O2", "/Zi", "/MT", "/W0", *(["/EHsc"] if cpp else []),
            "/D_CRT_SECURE_NO_WARNINGS", "/Fo" + obj_dir + os.sep, "/Fd" + os.path.join(obj_dir, "vc.pdb"), *rest, *srcs,
            "/Fe" + exe, "/link", "/DEBUG", "/OPT:REF", "/OPT:ICF", "/INCREMENTAL:NO",
            "/PDB:" + out + ".pdb"], exe

ZLIB = "adler32 compress crc32 deflate gzclose gzlib gzread gzwrite infback inffast inflate inftrees trees uncompr zutil".split()
BZIP2 = "blocksort huffman crctable randtable compress decompress bzlib".split()
LUA = ("lapi lcode lctype ldebug ldo ldump lfunc lgc llex lmem lobject lopcodes lparser lstate lstring ltable ltm "
       "lundump lvm lzio lauxlib lbaselib lcorolib ldblib liolib lmathlib loadlib loslib lstrlib ltablib lutf8lib linit").split()

SQLITE_MAIN = r"""
#include <stdio.h>
#include "sqlite3.h"
static int row(void *n, int argc, char **argv, char **cols) {
    for (int i = 0; i < argc; i++) printf("%s=%s ", cols[i], argv[i] ? argv[i] : "NULL");
    printf("\n");
    ++*(int *)n;
    return 0;
}
int main(int argc, char **argv) {
    sqlite3 *db;
    char *err = 0;
    int n = 0;
    if (sqlite3_open(argc > 1 ? argv[1] : ":memory:", &db)) return 1;
    sqlite3_exec(db, "create table t(a, b text); insert into t values (1, 'x'), (2, 'y');"
                     "select a, b, length(b) from t order by a desc;", row, &n, &err);
    if (err) fprintf(stderr, "%s\n", err);
    sqlite3_close(db);
    return n == 2 ? 0 : 1;
}
"""

SDL = "3.2.24"

# Each program: where it comes from, its language, and how to build it
# (`cc`, `cxx`, `flags` and `out` given); the binaries it makes.
PROGRAMS = [
    {"name": "zlib", "msvc": True, "cross32": True, "bsd": True, "git": "https://github.com/madler/zlib.git", "tag": "v1.3.1", "lang": "c",
     "build": lambda s, cc, cxx, fl, out, cfg: [
         [cc, *fl, "-DZ_HAVE_UNISTD_H", "-I", s, "-o", f"{out}/minigzip", f"{s}/test/minigzip.c",
          *[f"{s}/{f}.c" for f in ZLIB]],
     ], "bins": ["minigzip"]},
    {"name": "bzip2", "msvc": True, "bsd": True, "git": "https://github.com/libarchive/bzip2.git", "tag": "bzip2-1.0.8", "lang": "c",
     "build": lambda s, cc, cxx, fl, out, cfg: [
         [cc, *fl, "-D_FILE_OFFSET_BITS=64", "-o", f"{out}/bzip2", f"{s}/bzip2.c", *[f"{s}/{f}.c" for f in BZIP2]],
     ], "bins": ["bzip2"]},
    {"name": "lua", "msvc": True, "arm64": True, "cross32": True, "bsd": True, "git": "https://github.com/lua/lua.git", "tag": "v5.4.7", "lang": "c",
     "build": lambda s, cc, cxx, fl, out, cfg: [
         [cc, *fl, *([] if is_mingw(cfg) else ["-DLUA_USE_LINUX"]), "-o", f"{out}/lua", f"{s}/lua.c",
          *[f"{s}/{f}.c" for f in LUA], "-lm", *([] if is_mingw(cfg) or is_bsd(cfg) else ["-ldl"])],
     ], "bins": ["lua"]},
    {"name": "sqlite", "msvc": True, "cross32": True, "bsd": True, "npm": "better-sqlite3@11.10.0", "dir": "package/deps/sqlite3", "lang": "c",
     "main": ("main.c", SQLITE_MAIN),
     "build": lambda s, cc, cxx, fl, out, cfg: [
         [cc, *fl, "-DSQLITE_THREADSAFE=0", "-DSQLITE_OMIT_LOAD_EXTENSION", "-I", s, "-o", f"{out}/sqlite",
          f"{s}/main.c", f"{s}/sqlite3.c", "-lm"],
     ], "bins": ["sqlite"]},
    {"name": "tinyxml2", "msvc": True, "bsd": True, "git": "https://github.com/leethomason/tinyxml2.git", "tag": "10.0.0", "lang": "c++",
     "build": lambda s, cc, cxx, fl, out, cfg: [
         [cxx, *fl, "-I", s, "-o", f"{out}/xmltest", f"{s}/xmltest.cpp", f"{s}/tinyxml2.cpp"],
     ], "bins": ["xmltest"]},
    # BusyBox: coreutils and much more in one program (its own flags: -Os
    # made -O2 here, -funsigned-char, no unwind tables).
    {"name": "busybox", "git": "https://github.com/mirror/busybox.git", "tag": "1_36_1", "lang": "c",
     "configs": ["gcc-O2", "clang-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         {"argv": ["make", "defconfig"], "cwd": s},
         # (tc needs kernel headers this machine may not have.)
         {"argv": ["sed", "-i", "s/^CONFIG_TC=y/# CONFIG_TC is not set/", ".config"], "cwd": s},
         {"argv": ["make", f"-j{JOBS}", f"CC={cc}", "HOSTCC=gcc", f"EXTRA_CFLAGS={' '.join(fl)}",
                   "busybox_unstripped"], "cwd": s},
         ["cp", f"{s}/busybox_unstripped", f"{out}/busybox"],
     ], "bins": ["busybox"]},
    {"name": "curl", "tarball": "https://github.com/curl/curl/releases/download/curl-8_10_1/curl-8.10.1.tar.xz",
     "lang": "c", "configs": ["gcc-O2", "clang-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         ["cmake", "-S", s, "-B", f"{s}/build", f"-DCMAKE_C_COMPILER={cc}", "-DCMAKE_BUILD_TYPE=None",
          f"-DCMAKE_C_FLAGS={' '.join(fl)}", "-DBUILD_SHARED_LIBS=OFF", "-DCURL_USE_OPENSSL=OFF",
          "-DCURL_ENABLE_SSL=OFF", "-DCURL_ZLIB=OFF", "-DUSE_LIBIDN2=OFF", "-DCURL_USE_LIBPSL=OFF",
          "-DCURL_USE_LIBSSH2=OFF", "-DCURL_BROTLI=OFF", "-DCURL_ZSTD=OFF", "-DUSE_NGHTTP2=OFF",
          "-DENABLE_CURL_MANUAL=OFF", "-DBUILD_LIBCURL_DOCS=OFF", "-DBUILD_MISC_DOCS=OFF", "-DBUILD_TESTING=OFF"],
         ["cmake", "--build", f"{s}/build", f"-j{JOBS}", "--target", "curl"],
         ["cp", f"{s}/build/src/curl", f"{out}/curl"],
     ], "bins": ["curl"]},
    # xz with liblzma in it: a compression library besides zlib and bzip2,
    # for the hold-out's zstd, whose code isn't looked at (NEXT's item 6,
    # 2026-12-15; 5.6.3, after the 5.6.0-5.6.1 backdoor, which was in
    # those releases' autotools tarballs only).
    {"name": "xz", "tarball": "https://github.com/tukaani-project/xz/releases/download/v5.6.3/xz-5.6.3.tar.gz",
     "lang": "c", "configs": ["gcc-O2", "clang-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         ["cmake", "-S", s, "-B", f"{s}/build", f"-DCMAKE_C_COMPILER={cc}", "-DCMAKE_BUILD_TYPE=None",
          f"-DCMAKE_C_FLAGS={' '.join(fl)}", "-DBUILD_SHARED_LIBS=OFF", "-DENABLE_NLS=OFF",
          "-DENABLE_SANDBOX=OFF"],
         ["cmake", "--build", s + "/build", f"-j{JOBS}", "--target", "xz"],
         ["cp", f"{s}/build/xz", f"{out}/xz"],
     ], "bins": ["xz"]},
    # OpenSSL's command line program with libcrypto and libssl in it (C
    # only: no-asm).
    {"name": "openssl", "tarball": "https://github.com/openssl/openssl/releases/download/openssl-3.3.2/openssl-3.3.2.tar.gz",
     "lang": "c", "configs": ["gcc-O2", "clang-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         {"argv": ["./Configure", "linux-x86_64", "no-shared", "no-tests", "no-asm", "no-docs", f"CC={cc}",
                   f"CFLAGS={' '.join(fl)}"], "cwd": s},
         {"argv": ["make", f"-j{JOBS}", "build_programs"], "cwd": s},
         ["cp", f"{s}/apps/openssl", f"{out}/openssl"],
     ], "bins": ["openssl"]},
    {"name": "ripgrep", "git": "https://github.com/BurntSushi/ripgrep.git", "tag": "14.1.1", "lang": "rust",
     "bins": ["rg"]},
    # A real Windows program as its makers ship it: SDL's own release, built
    # with Visual Studio 2022 (MSVC 19.44, /O2, static CRT), with its PDBs,
    # for x64, x86 and arm64.
    {"name": "sdl3", "git": "https://github.com/libsdl-org/SDL.git", "tag": f"release-{SDL}", "lang": "c",
     "prebuilt": {
         "url": f"https://github.com/libsdl-org/SDL/releases/download/release-{SDL}/SDL3-devel-{SDL}-VC.zip",
         "configs": {f"msvc-{arch}": f"SDL3-{SDL}/lib/{arch}/SDL3" for arch in ("x64", "x86", "arm64")},
     }, "bins": ["SDL3.dll"]},
]

# Release pairs for `db diff` (`--pairs`): an older release of a corpus
# program, built the same way, against the corpus's own (the newer), with
# bug fixes and new features between them. Names are carried from the
# older build with symbols to the newer one stripped, and scored against
# the newer one's symbols. `compilers`: the older with the oldest of these
# gcc versions present, the newer with the newest (across compiler
# versions).
PAIRS = [
    {"name": "zlib", "old": {"tag": "v1.3"}, "configs": ["gcc-O2", "clang-O2"]},
    {"name": "lua", "old": {"tag": "v5.4.6"}, "configs": ["gcc-O2", "clang-O2"]},
    {"name": "curl", "old": {"tarball": "https://github.com/curl/curl/releases/download/curl-8_9_1/curl-8.9.1.tar.xz"},
     "configs": ["gcc-O2"]},
    {"name": "lua", "old": {"tag": "v5.4.6"}, "compilers": ["gcc-12", "gcc-13", "gcc-14"]},
]


def measure_pairs(out, progs):
    """`db diff` on real release pairs (PAIRS): for each, the sure pairs'
    precision and recall, and of all pairs, with the older release's names
    carried to the newer one stripped."""
    by_name = {p["name"]: p for p in progs}
    pdir = os.path.join(out, "pairs")
    os.makedirs(pdir, exist_ok=True)
    score_py = os.path.join(ROOT, "tools", "diff", "score.py")
    results = {}
    for pair in PAIRS:
        new_prog = by_name.get(pair["name"])
        if not new_prog:
            continue
        old_prog = dict(new_prog, **pair["old"])
        old_ver = pair["old"].get("tag") or os.path.basename(pair["old"].get("tarball", "old"))
        jobs = []
        if pair.get("compilers"):
            have = [c for c in pair["compilers"] if shutil.which(c)]
            if len(have) < 2:
                results[f"{pair['name']} {old_ver} ({'/'.join(pair['compilers'])})"] = {
                    "error": f"needs two of {', '.join(pair['compilers'])}"}
                continue
            lo, hi = have[0], have[-1]
            jobs.append((f"{lo}-O2", lo, f"{hi}-O2", hi))
        else:
            for cfg in pair["configs"]:
                cc = next(c for n, c, _, _ in CONFIGS if n == cfg)
                jobs.append((cfg, cc, cfg, cc))
        for old_cfg, old_cc, new_cfg, new_cc in jobs:
            key = f"{pair['name']} {old_ver} {old_cfg} -> {new_cfg}"
            def built_with(prog, tag, cfg, cc):
                d = os.path.join(pdir, f"{prog['name']}-{tag}")
                cxx = cc.replace("gcc", "g++").replace("clang", "clang++")
                saved = list(CONFIGS)
                try:
                    CONFIGS[:] = [(cfg, cc, cxx, ["-O2", "-g"])]
                    p = dict(prog, configs=[cfg])
                    b = build([p], d, False, False)
                finally:
                    CONFIGS[:] = saved
                return b[0][2] if b else None
            old_exe = built_with(old_prog, old_ver.replace("/", "_"), old_cfg, old_cc)
            new_exe = built_with(new_prog, "new", new_cfg, new_cc)
            if not old_exe or not new_exe:
                results[key] = {"error": "build failed"}
                continue
            stripped = new_exe + ".stripped"
            run(["strip", "-o", stripped, new_exe])
            db = os.path.join(pdir, "pairs.db")
            if os.path.exists(db):
                os.remove(db)
            r = run([RSO, "db", db, "add", "--no-deps", "--no-strings", "--no-code", "--no-embed", old_exe, stripped, new_exe])
            if r.returncode != 0:
                results[key] = {"error": r.stderr[-300:]}
                continue
            js = os.path.join(pdir, "score.json")
            r = run([sys.executable, score_py, db, "1", "2", "--names-from", "3", "--kire", RSO, "--json", js])
            if r.returncode != 0 or not os.path.exists(js):
                results[key] = {"error": (r.stderr or r.stdout)[-300:]}
                continue
            sc = json.load(open(js))
            sc["line"] = r.stdout.splitlines()[0] if r.stdout else ""
            results[key] = sc
    return results


def cross_crypt(s, cc, cfg):
    """libcrypt for AArch64 (its header and a library to link with, which
    the cross compiler doesn't bring): commands that make them in
    `cross`."""
    if not is_arm64(cfg):
        return []
    text = ("struct crypt_data { int initialized; char data[32764]; };\n"
            "char *crypt(const char *key, const char *salt);\n"
            "char *crypt_r(const char *key, const char *salt, struct crypt_data *data);\n")
    code = ('#include "crypt.h"\nchar *crypt(const char *k, const char *s) { return 0; }\n'
            "char *crypt_r(const char *k, const char *s, struct crypt_data *d) { return 0; }\n")
    return [["mkdir", "-p", f"{s}/cross"],
            [sys.executable, "-c", "import sys; open(sys.argv[1], 'w').write(sys.argv[2])", f"{s}/cross/crypt.h", text],
            [sys.executable, "-c", "import sys; open(sys.argv[1], 'w').write(sys.argv[2])", f"{s}/cross/crypt.c", code],
            [cc, "-shared", "-fPIC", "-Wl,-soname,libcrypt.so.1", "-o", f"{s}/cross/libcrypt.so", f"{s}/cross/crypt.c"]]


# The hold-out set: programs only measured, never looked at to make a
# change (`--holdout`, its own baseline `holdout.json`), to see whether
# what helps the corpus helps elsewhere too (and the corpus isn't being
# fitted).
HOLDOUT = [
    {"name": "jq", "tarball": "https://github.com/jqlang/jq/releases/download/jq-1.7.1/jq-1.7.1.tar.gz",
     "lang": "c", "arm64": True, "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         {"argv": ["./configure", f"CC={cc}", f"CFLAGS={' '.join(fl)}", "--disable-docs", "--disable-maintainer-mode",
                   "--without-oniguruma", "--disable-shared",
                   *(["--host=aarch64-linux-gnu"] if is_arm64(cfg) else [])], "cwd": s},
         # (All of it: `jq` alone races its generated `builtin.inc`.)
         {"argv": ["make", f"-j{JOBS}"], "cwd": s},
         ["cp", f"{s}/jq", f"{out}/jq"],
     ], "bins": ["jq"]},
    {"name": "zstd", "tarball": "https://github.com/facebook/zstd/releases/download/v1.5.6/zstd-1.5.6.tar.gz",
     "lang": "c", "arm64": True, "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         {"argv": ["make", f"-j{JOBS}", "-C", "programs", "zstd", f"CC={cc}", f"CFLAGS={' '.join(fl)}",
                   "HAVE_ZLIB=0", "HAVE_LZMA=0", "HAVE_LZ4=0", "HAVE_THREAD=0"], "cwd": s},
         ["cp", f"{s}/programs/zstd", f"{out}/zstd"],
     ], "bins": ["zstd"]},
    # (nginx's configure runs what it compiles, for the sizes of types: for
    # AArch64 configured with the host's gcc, whose types are as wide, and
    # only built with the cross compiler; `cross_crypt` for its libcrypt.)
    {"name": "nginx", "git": "https://github.com/nginx/nginx.git", "tag": "release-1.27.2", "lang": "c",
     "arm64": True, "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         {"argv": ["auto/configure", f"--with-cc={'gcc' if is_arm64(cfg) else cc}", f"--with-cc-opt={' '.join(fl)}", "--without-http_rewrite_module",
                   "--without-http_gzip_module", "--without-pcre"], "cwd": s},
         *cross_crypt(s, cc, cfg),
         {"argv": ["make", f"-j{JOBS}", *([f"CC={cc} -I{s}/cross", f"LINK={cc} -L{s}/cross"] if is_arm64(cfg) else [])],
          "cwd": s},
         ["cp", f"{s}/objs/nginx", f"{out}/nginx"],
     ], "bins": ["nginx"]},
    {"name": "fd", "git": "https://github.com/sharkdp/fd.git", "tag": "v10.2.0", "lang": "rust", "bins": ["fd"]},
    # C++ with exceptions and the standard library's containers (change
    # 1011: the others are C and Rust): the library in its test program.
    {"name": "jsoncpp", "git": "https://github.com/open-source-parsers/jsoncpp.git", "tag": "1.9.6", "lang": "c++",
     "arm64": True, "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         ["cmake", "-S", s, "-B", f"{s}/build", f"-DCMAKE_C_COMPILER={cc}", f"-DCMAKE_CXX_COMPILER={cxx}",
          "-DCMAKE_BUILD_TYPE=None", f"-DCMAKE_CXX_FLAGS={' '.join(fl)}", "-DBUILD_SHARED_LIBS=OFF",
          "-DBUILD_OBJECT_LIBS=OFF", "-DJSONCPP_WITH_POST_BUILD_UNITTEST=OFF"]
         + (["-DCMAKE_SYSTEM_NAME=Linux", "-DCMAKE_SYSTEM_PROCESSOR=aarch64"] if is_arm64(cfg) else []),
         ["cmake", "--build", f"{s}/build", f"-j{JOBS}", "--target", "jsoncpp_test"],
         ["cp", f"{s}/build/bin/jsoncpp_test", f"{out}/jsoncpp"],
     ],
     # (And by MSVC, `--msvc --holdout`, change 1085: the Windows
     # programs' own hold-out, without CMake.)
     "msvc": True, "msvc_build": lambda s, cc, cxx, fl, out, cfg: [
         [cxx, "-I", f"{s}/include", "-o", f"{out}/jsoncpp",
          *(f"{s}/src/lib_json/json_{x}.cpp" for x in ("reader", "value", "writer")),
          *(f"{s}/src/test_lib_json/{x}.cpp" for x in ("fuzz", "jsontest", "main"))],
     ], "bins": ["jsoncpp"]},
]

# Programs visited one after the other (`--visit NAME`; notes/NEXT.md): the
# first run is made before anything of the program is read, a hold-out's
# result; then what fails is looked into, what other programs may have too
# is fixed, and the next one is visited. Never part of a corpus run.
VISITS = [
    # Floating point, fixed-point arithmetic and vector code (SSE, AVX and
    # NEON intrinsics, chosen at run time).
    {"name": "opus", "arm64": True, "git": "https://github.com/xiph/opus.git", "tag": "v1.5.2", "lang": "c",
     "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         ["cmake", "-S", s, "-B", f"{s}/build", f"-DCMAKE_C_COMPILER={cc}", "-DCMAKE_BUILD_TYPE=None",
          f"-DCMAKE_C_FLAGS={' '.join(fl)}", "-DBUILD_SHARED_LIBS=OFF", "-DOPUS_BUILD_PROGRAMS=ON",
          "-DOPUS_BUILD_TESTING=OFF"]
         + (["-DCMAKE_SYSTEM_NAME=Linux", "-DCMAKE_SYSTEM_PROCESSOR=aarch64"] if is_arm64(cfg) else []),
         ["cmake", "--build", f"{s}/build", f"-j{JOBS}", "--target", "opus_demo"],
         ["cp", f"{s}/build/opus_demo", f"{out}/opus"],
     ], "bins": ["opus"]},
    # C++ without RTTI (its own COM-like interfaces, containers and
    # strings), and C: its smallest whole program, 7zr. By its own
    # makefiles, with debug information and without its assembly code,
    # which has no source to compare with.
    {"name": "7zip", "arm64": True, "msvc": True, "git": "https://github.com/ip7z/7zip.git", "tag": "26.06", "lang": "c++",
     "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         {"argv": ["make", f"-j{JOBS}", "-f", "makefile.gcc", f"CC={cc}", f"CXX={cxx}", "CFLAGS_WARN_WALL=", "LFLAGS_STRIP=",
                   "CFLAGS_DEBUG=-g -DNDEBUG"], "cwd": f"{s}/CPP/7zip/Bundles/Alone7z"},
         ["cp", f"{s}/CPP/7zip/Bundles/Alone7z/_o/7zr", f"{out}/7zr"],
     ],
     "nmake": ("CPP/7zip/Bundles/Alone7z", ["USE_C_AES=1", "USE_C_SHA=1", "USE_C_CRC64=1", "USE_C_CRC=1", "USE_C_SORT=1",
                                            "USE_C_LZFINDOPT=1", "NO_ASM=1"]),
     "bins": ["7zr"]},
    # C++ with exceptions, RTTI and the standard library (containers,
    # streams, shared pointers): the library in its small parser program.
    {"name": "yaml-cpp", "arm64": True, "git": "https://github.com/jbeder/yaml-cpp.git", "tag": "0.8.0", "lang": "c++",
     "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         ["cmake", "-S", s, "-B", f"{s}/build", f"-DCMAKE_CXX_COMPILER={cxx}", "-DCMAKE_BUILD_TYPE=None",
          f"-DCMAKE_CXX_FLAGS={' '.join(fl)}", "-DYAML_CPP_BUILD_TESTS=OFF", "-DYAML_CPP_BUILD_TOOLS=ON",
          "-DYAML_BUILD_SHARED_LIBS=OFF", "-DCMAKE_POLICY_VERSION_MINIMUM=3.5"]
         + (["-DCMAKE_SYSTEM_NAME=Linux", "-DCMAKE_SYSTEM_PROCESSOR=aarch64"] if is_arm64(cfg) else []),
         ["cmake", "--build", f"{s}/build", f"-j{JOBS}", "--target", "yaml-cpp-parse"],
         ["cp", f"{s}/build/util/parse", f"{out}/yaml-cpp"],
     ],
     # (By MSVC, `--msvc --visit yaml-cpp`, change 1087: C++ with a PDB, to
     # read. In another of its small programs: two files `parse.cpp` would
     # be one object file.)
     "msvc": True, "msvc_build": lambda s, cc, cxx, fl, out, cfg: [
         [cxx, "-DYAML_CPP_STATIC_DEFINE", "-I", f"{s}/include", "-I", f"{s}/src", "-o", f"{out}/yaml-cpp",
          *sorted(glob.glob(f"{s}/src/**/*.cpp", recursive=True)), f"{s}/util/read.cpp"],
     ], "bins": ["yaml-cpp"]},
    # C++14 as written lately: smart pointers, maps and vectors of strings,
    # streams, lambdas, exceptions, many small virtual classes. The library
    # in one of its example programs.
    {"name": "catch2", "arm64": True, "git": "https://github.com/catchorg/Catch2.git", "tag": "v3.7.1", "lang": "c++",
     "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         ["cmake", "-S", s, "-B", f"{s}/build", f"-DCMAKE_CXX_COMPILER={cxx}", "-DCMAKE_BUILD_TYPE=None",
          f"-DCMAKE_CXX_FLAGS={' '.join(fl)}", "-DCATCH_DEVELOPMENT_BUILD=ON", "-DCATCH_BUILD_EXAMPLES=ON",
          "-DCATCH_BUILD_TESTING=OFF", "-DCATCH_ENABLE_WERROR=OFF"]
         + (["-DCMAKE_SYSTEM_NAME=Linux", "-DCMAKE_SYSTEM_PROCESSOR=aarch64"] if is_arm64(cfg) else []),
         ["cmake", "--build", f"{s}/build", f"-j{JOBS}", "--target", "302-Gen-Table"],
         ["cp", f"{s}/build/examples/302-Gen-Table", f"{out}/catch2"],
     ], "bins": ["catch2"]},
    # Tables of function pointers (its modules, drivers and services),
    # fixed-point arithmetic, readers of many file formats and two
    # interpreters: a shared library, the first here, without the
    # libraries it can do without.
    {"name": "freetype", "arm64": True, "git": "https://github.com/freetype/freetype.git", "tag": "VER-2-14-3", "lang": "c",
     "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         ["cmake", "-S", s, "-B", f"{s}/build", f"-DCMAKE_C_COMPILER={cc}", "-DCMAKE_BUILD_TYPE=None",
          f"-DCMAKE_C_FLAGS={' '.join(fl)}", "-DBUILD_SHARED_LIBS=ON", "-DFT_DISABLE_ZLIB=ON", "-DFT_DISABLE_BZIP2=ON",
          "-DFT_DISABLE_PNG=ON", "-DFT_DISABLE_HARFBUZZ=ON", "-DFT_DISABLE_BROTLI=ON"]
         + (["-DCMAKE_SYSTEM_NAME=Linux", "-DCMAKE_SYSTEM_PROCESSOR=aarch64"] if is_arm64(cfg) else []),
         ["cmake", "--build", f"{s}/build", f"-j{JOBS}"],
         ["cp", f"{s}/build/libfreetype.so.6", f"{out}/freetype"],
     ], "bins": ["freetype"]},
    # A server: an event loop, a table of commands and one of types, its own
    # strings, dictionaries, lists and packed encodings; Lua, hdr_histogram
    # and hiredis built into it. With the C library's malloc.
    {"name": "redis", "arm64": True, "git": "https://github.com/redis/redis.git", "tag": "7.2.4", "lang": "c",
     "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         {"argv": ["make", f"-j{JOBS}", "redis-server", "MALLOC=libc", f"CC={cc}", "OPTIMIZATION=-O2", "USE_SYSTEMD=no",
                   f"REDIS_CFLAGS={' '.join(fl)}"]
          + (["uname_M=aarch64", "AR=aarch64-linux-gnu-ar", "RANLIB=aarch64-linux-gnu-ranlib"] if is_arm64(cfg) else []),
          "cwd": f"{s}/src"},
         ["cp", f"{s}/src/redis-server", f"{out}/redis"],
     ], "bins": ["redis"]},
    # C++ by people who use little of it: abstract classes and their
    # factories, slices, an arena, a skip list, iterators of iterators,
    # threads; the standard library's strings, vectors, maps and mutexes. A
    # shared library.
    {"name": "leveldb", "arm64": True, "git": "https://github.com/google/leveldb.git", "tag": "1.23", "lang": "c++",
     "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         ["cmake", "-S", s, "-B", f"{s}/build", f"-DCMAKE_CXX_COMPILER={cxx}", f"-DCMAKE_C_COMPILER={cc}",
          "-DCMAKE_BUILD_TYPE=None", f"-DCMAKE_CXX_FLAGS={' '.join(fl)}", "-DLEVELDB_BUILD_TESTS=OFF",
          "-DLEVELDB_BUILD_BENCHMARKS=OFF", "-DLEVELDB_INSTALL=OFF", "-DBUILD_SHARED_LIBS=ON"]
         + (["-DCMAKE_SYSTEM_NAME=Linux", "-DCMAKE_SYSTEM_PROCESSOR=aarch64"] if is_arm64(cfg) else []),
         ["cmake", "--build", f"{s}/build", f"-j{JOBS}", "--target", "leveldb"],
         ["cp", f"{s}/build/libleveldb.so.1", f"{out}/leveldb"],
     ], "bins": ["leveldb"]},
    # A compiler of patterns to its own bytecode and two interpreters of
    # it: tables of characters, big `switch`es, macros, `goto`s, a
    # backtracking stack of its own. Without the JIT; a shared library.
    {"name": "pcre2", "arm64": True, "git": "https://github.com/PCRE2Project/pcre2.git", "tag": "pcre2-10.50", "lang": "c",
     "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         ["cmake", "-S", s, "-B", f"{s}/build", f"-DCMAKE_C_COMPILER={cc}", "-DCMAKE_BUILD_TYPE=None",
          f"-DCMAKE_C_FLAGS={' '.join(fl)}", "-DBUILD_SHARED_LIBS=ON", "-DBUILD_STATIC_LIBS=OFF",
          "-DPCRE2_BUILD_TESTS=OFF", "-DPCRE2_BUILD_PCRE2GREP=OFF", "-DPCRE2_SUPPORT_JIT=OFF"]
         + (["-DCMAKE_SYSTEM_NAME=Linux", "-DCMAKE_SYSTEM_PROCESSOR=aarch64"] if is_arm64(cfg) else []),
         ["cmake", "--build", f"{s}/build", f"-j{JOBS}", "--target", "pcre2-8-shared"],
         ["cp", f"{s}/build/libpcre2-8.so.0", f"{out}/pcre2"],
     ], "bins": ["pcre2"]},
    # C++ with hardly any of the standard library: large structs, its own
    # vectors and strings, floating point (positions, colours) nearly
    # everywhere, functions of a thousand lines. In its example without
    # a window.
    {"name": "imgui", "arm64": True, "git": "https://github.com/ocornut/imgui.git", "tag": "v1.93.1", "lang": "c++",
     "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         [cxx, *fl, f"-I{s}", f"-I{s}/backends", f"{s}/examples/example_null/main.cpp"]
         + [f"{s}/imgui{p}.cpp" for p in ("", "_demo", "_draw", "_tables", "_widgets")]
         + ["-o", f"{out}/imgui"],
     ], "bins": ["imgui"]},
    # A compiler of patterns and four machines that run them: C++ with the
    # standard library as its authors use it (strings, vectors, maps, sets,
    # `std::function`, atomics, mutexes, `call_once`), trees walked by
    # templates of classes, bit sets, sparse arrays. A shared library, the
    # last version without Abseil.
    {"name": "re2", "arm64": True, "git": "https://github.com/google/re2.git", "tag": "2023-03-01", "lang": "c++",
     "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         ["cmake", "-S", s, "-B", f"{s}/build", f"-DCMAKE_CXX_COMPILER={cxx}", "-DCMAKE_BUILD_TYPE=None",
          f"-DCMAKE_CXX_FLAGS={' '.join(fl)}", "-DBUILD_SHARED_LIBS=ON", "-DRE2_BUILD_TESTING=OFF"]
         + (["-DCMAKE_SYSTEM_NAME=Linux", "-DCMAKE_SYSTEM_PROCESSOR=aarch64"] if is_arm64(cfg) else []),
         ["cmake", "--build", f"{s}/build", f"-j{JOBS}", "--target", "re2"],
         ["cp", f"{s}/build/libre2.so.10", f"{out}/re2"],
     ], "bins": ["re2"]},
    # Cryptography and TLS in C: numbers of thousands of bits with 128-bit
    # products, ciphers by tables and by the processor's own instructions,
    # constant-time selection, ASN.1, state machines, structs of function
    # pointers. Its three libraries as one.
    {"name": "mbedtls", "arm64": True, "git": "https://github.com/Mbed-TLS/mbedtls.git", "tag": "v3.6.8", "lang": "c",
     "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         [cc, *fl, "-shared", "-fPIC", f"-I{s}/include", f"-I{s}/library", "-o", f"{out}/mbedtls"]
         + sorted(glob.glob(f"{s}/library/*.c")),
     ], "bins": ["mbedtls"]},
    # Logging in modern C++: {fmt} inside it (templates of variadic
    # arguments, a formatter for each type, numbers written by tables),
    # sinks as classes of a virtual base, shared pointers, a thread pool
    # with a queue, chrono. The library with its own example.
    {"name": "spdlog", "arm64": True, "git": "https://github.com/gabime/spdlog.git", "tag": "v1.15.3", "lang": "c++",
     "configs": ["gcc-O2", "clang-O2", "arm64-O2"], "copy": True,
     "build": lambda s, cc, cxx, fl, out, cfg: [
         [cxx, *fl, "-std=c++17", "-pthread", "-DSPDLOG_COMPILED_LIB", f"-I{s}/include", f"{s}/example/example.cpp"]
         + sorted(glob.glob(f"{s}/src/*.cpp")) + ["-o", f"{out}/spdlog"],
     ], "bins": ["spdlog"]},
]


def run(argv, **kw):
    return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)


def run_watched(argv, what, last, **kw):
    """`run`, with a line in the log when it takes far longer than the
    last run's (`last` seconds): more than three times as long, and a
    minute. Something that suddenly takes much longer is a thing to look
    into (2026-11-17: `add` stuck for hours on one binary, its log saying
    nothing)."""
    if not last:
        return run(argv, **kw)
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         encoding="utf-8", errors="replace", **kw)
    t0 = time.time()
    limit = 3 * last + 60
    while True:
        try:
            out, err = p.communicate(timeout=max(1.0, limit - (time.time() - t0)))
            break
        except subprocess.TimeoutExpired:
            el = time.time() - t0
            so_far = f"{el:.0f} s" if el < 120 else f"{el / 60:.0f} min"
            step(f"warning: {what} has taken {so_far} so far, {last:.0f} s last time: worth looking into why")
            limit *= 2
    return subprocess.CompletedProcess(argv, p.returncode, out, err)


def last_result(out):
    """The previous run's result in OUT (its times), if any."""
    try:
        with open(os.path.join(out, "result.json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def plain(text):
    """The text in ASCII: the compilers' typographic quotes and dashes as
    their plain forms (PowerShell reads a program's output in the
    console's code page: GCC's `‘;’` became `ΓÇÿ;ΓÇÖ` in the log)."""
    for a, b in (("\u2018", "'"), ("\u2019", "'"), ("\u201c", '"'), ("\u201d", '"'),
                 ("\u2026", "..."), ("\u2013", "-"), ("\u2014", "-")):
        text = text.replace(a, b)
    return text.encode("ascii", "replace").decode("ascii")


STEPS = []  # (start time, what): each step's time in the results (change 558)


def step(what):
    """A line in the log for a step of the measuring, with the time: the
    tools' own output is captured, so this says where it is. (Each step's
    start kept too: `step_seconds` in the results, the time by kind of
    step, to see where a run's time goes. Change 558.)"""
    STEPS.append((time.time(), what))
    print(f"  {time.strftime('%H:%M:%S')} {what}", flush=True)


def save_part(out, name, res):
    """What a run has measured so far, as `part-NAME.json`: a run cut off
    (the program that started it restarted, 2026-12-30, in the last of an MSVC run's 60
    difftests) keeps the programs it was done with. `headline.py` reads
    `part-full.json`, and the copies' beside it, as a result."""
    path = os.path.join(out, f"part-{name}.json")
    try:
        with open(path + ".new", "w") as f:
            json.dump(res, f)
        os.replace(path + ".new", path)
    except (OSError, TypeError, ValueError) as e:
        print(f"  (part-{name}.json not written: {e})", flush=True)


def step_seconds(end):
    """The seconds spent in each kind of step (a step lasts until the next
    starts): `recompiling the stripped copy of gcc-O2/zlib` counts as
    `recompiling the stripped copy`."""
    out = {}
    for (t, what), nxt in zip(STEPS, STEPS[1:] + [(end, "")]):
        kind = re.sub(r" (of )?[\w.+-]+/[\w.+-]+.*$", "", what)
        kind = re.sub(r"^(finding functions in|adding) \d+ ", r"\1 N ", kind)
        out[kind] = round(out.get(kind, 0) + (nxt[0] - t), 1)
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))


def fetch(prog, src_root):
    """The program's sources (fetched once): their directory."""
    d = os.path.join(src_root, prog["name"])
    if prog.get("npm"):
        top = d
        if not os.path.isdir(os.path.join(top, prog["dir"])):
            os.makedirs(top, exist_ok=True)
            # The package from npm's registry (no npm needed).
            pkg, ver = prog["npm"].rsplit("@", 1)
            tgz = os.path.join(top, f"{pkg}-{ver}.tgz")
            r = run(["curl", "-sSfL", "-o", tgz, f"https://registry.npmjs.org/{pkg}/-/{pkg}-{ver}.tgz"])
            if r.returncode != 0:
                sys.exit(f"download {prog['npm']}: {r.stderr}")
            run(["tar", "xzf", os.path.basename(tgz)], cwd=top)
        d = os.path.join(top, prog["dir"])
    elif prog.get("tarball") and not os.path.isdir(d):
        os.makedirs(d, exist_ok=True)
        arc = d + ".download"
        r = run(["curl", "-sSfL", "-o", arc, prog["tarball"]])
        if r.returncode != 0:
            sys.exit(f"download {prog['tarball']}: {r.stderr}")
        run(["tar", "xf", arc, "--strip-components=1", "-C", d])
        os.remove(arc)
    elif not os.path.isdir(d):
        r = run(["git", "-c", "advice.detachedHead=false", "clone", "-q", "--depth", "1", "-b", prog["tag"],
                 prog["git"], d])
        if r.returncode != 0:
            sys.exit(f"git clone {prog['git']} {prog['tag']}: {r.stderr}")
    if prog.get("main"):
        name, text = prog["main"]
        with open(os.path.join(d, name), "w") as f:
            f.write(text)
    return d


def prebuilt(prog, src, out):
    """A program as released (downloaded once): each configuration's
    binary, with its PDB next to it."""
    pb = prog["prebuilt"]
    zpath = os.path.join(out, "download", os.path.basename(pb["url"]))
    if not os.path.exists(zpath):
        os.makedirs(os.path.dirname(zpath), exist_ok=True)
        print(f"  downloading {os.path.basename(zpath)}...", flush=True)
        r = run(["curl", "-sSfL", "-o", zpath + ".part", pb["url"]])
        if r.returncode != 0:
            print(f"  {prog['name']}: download failed: {r.stderr.strip()}")
            return []
        os.replace(zpath + ".part", zpath)
    out_list = []
    with zipfile.ZipFile(zpath) as z:
        for cfg, stem in pb["configs"].items():
            d = os.path.join(out, cfg)
            os.makedirs(d, exist_ok=True)
            exe = os.path.join(d, prog["bins"][0])
            for ext in (".dll", ".pdb"):
                target = os.path.join(d, os.path.basename(stem) + ext)
                if not os.path.exists(target):
                    with z.open(stem + ext) as f, open(target, "wb") as g:
                        shutil.copyfileobj(f, g)
            out_list.append((cfg, prog["name"], exe, src))
    return out_list


def build_nmake(prog, src, copy, cfg_out, arch, env):
    """A program built with MSVC by its own makefile (`nmake`: its folder
    and settings), in a copy of its sources, with a PDB: the program's
    path. (cl reads options from CL and _CL_, link from LINK: its own
    stay as they are.)"""
    name = prog["bins"][0]
    exe = os.path.join(cfg_out, name + ".exe")
    if os.path.exists(exe):
        return exe
    print(f"  building {os.path.basename(cfg_out)} {prog['name']}...", flush=True)
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(src, copy, symlinks=True)
    where, settings = prog["nmake"]
    folder = os.path.join(copy, *where.split("/"))
    env = dict(env, CL=f"/Zi /FS /Fd{os.path.join(folder, 'compiler.pdb')}", _CL_="/WX- /w",
               LINK=f"/DEBUG /PDB:{os.path.join(cfg_out, name + '.pdb')}")
    r = run([shutil.which("nmake", path=env["PATH"]) or "nmake", "/nologo", f"PLATFORM={arch}", "O=o", *settings], cwd=folder, env=env)
    made = os.path.join(folder, "o", name + ".exe")
    if r.returncode != 0 or not os.path.exists(made):
        print(f"  {os.path.basename(cfg_out)} {prog['name']}: build failed:\n{(r.stdout + r.stderr)[-3000:]}")
        return exe
    shutil.copyfile(made, exe)
    return exe


def build_msvc(progs, out, config=None):
    """--msvc: the programs that take it built with MSVC for each
    architecture it has, and SDL's release."""
    tc = msvc_toolchain(config)
    if tc is None:
        sys.exit("no MSVC found (Visual Studio with C++, or an EWDK; see tools/compile-mcp)")
    print(f"  MSVC: {tc.version} [{', '.join(tc.arches)}]", flush=True)
    built = []
    for prog in progs:
        src = fetch(prog, os.path.join(out, "src"))
        if prog.get("prebuilt"):
            built += prebuilt(prog, src, out)
            continue
        if not prog.get("msvc"):
            continue
        for cfg, arch in MSVC_CONFIGS.items():
            if arch not in tc.arches:
                continue
            cfg_out = os.path.join(out, cfg)
            obj_dir = os.path.join(out, "obj", cfg, prog["name"])
            os.makedirs(cfg_out, exist_ok=True)
            os.makedirs(obj_dir, exist_ok=True)
            exes = []
            if prog.get("nmake"):
                exe = build_nmake(prog, src, os.path.join(out, "build", cfg, prog["name"]), cfg_out, arch, tc.arches[arch]["env"])
                built += [(cfg, prog["name"], exe, os.path.join(out, "build", cfg, prog["name"]))] if os.path.exists(exe) else []
                continue
            for cmd in prog.get("msvc_build", prog["build"])(src, "cc", "c++", [], cfg_out, cfg):
                argv, exe = to_cl(cmd, tc.arches[arch], cfg_out, obj_dir)
                exes.append(exe)
                if os.path.exists(exe):
                    continue
                print(f"  building {cfg} {prog['name']}...", flush=True)
                r = run(argv, cwd=obj_dir, env=tc.arches[arch]["env"])
                if r.returncode != 0:
                    print(f"  {cfg} {prog['name']}: build failed:\n{(r.stdout + r.stderr)[-2000:]}")
            built += [(cfg, prog["name"], e, src) for e in exes if os.path.exists(e)]
    return built


class CompileServer:
    """tools/compile-mcp serving on this machine for the run (MSVC for
    `db recompile --server`)."""

    def __init__(self, out, jobs, config=None):
        import secrets
        import socket
        with socket.socket() as so:
            so.bind(("127.0.0.1", 0))
            self.port = so.getsockname()[1]
        self.token = secrets.token_urlsafe(24)
        work = os.path.join(out, "compile-server")
        self.log = open(os.path.join(out, "compile-server.log"), "w")
        self.proc = subprocess.Popen(
            [sys.executable, os.path.join(COMPILE_MCP, "compile_mcp.py"), "serve", "--host", "127.0.0.1",
             "--port", str(self.port), f"--token={self.token}", "--jobs", str(jobs), "--work-dir", work,
             "--keep-builds", "400", "--timeout", "300", *(["-c", config] if config else [])],
            stdout=self.log, stderr=subprocess.STDOUT)
        self.url = f"127.0.0.1:{self.port}"
        import urllib.request
        for _ in range(120):
            try:
                urllib.request.urlopen(f"http://{self.url}/", timeout=2)
                break
            except urllib.error.HTTPError:
                break
            except Exception:
                if self.proc.poll() is not None:
                    sys.exit(f"the compile server stopped: see {self.log.name}")
                time.sleep(1)

    def env(self):
        return dict(os.environ, COMPILE_MCP_TOKEN=self.token, KIRE_SERVER_JOBS=str(JOBS))

    def stop(self):
        self.proc.terminate()
        self.log.close()


def build(progs, out, rust, windows=True):
    """Build every program with every configuration it takes: [(config,
    program, binary path, source dir)]."""
    built = []
    for prog in progs:
        src = fetch(prog, os.path.join(out, "src"))
        if prog.get("prebuilt"):
            if not windows:
                continue
            built += prebuilt(prog, src, out)
            continue
        if prog["lang"] == "rust":
            if not rust:
                continue
            cfg_out = os.path.join(out, "rust")
            os.makedirs(cfg_out, exist_ok=True)
            exe = os.path.join(cfg_out, prog["bins"][0])
            if not os.path.exists(exe):
                print(f"  building {prog['name']} with cargo (a few minutes)...", flush=True)
                # (With its symbols and debug information, whatever the
                # project's profile says: fd strips its release build.)
                env = dict(os.environ, CARGO_PROFILE_RELEASE_DEBUG="2", CARGO_PROFILE_RELEASE_STRIP="false",
                           CARGO_TARGET_DIR=os.path.join(cfg_out, "target"))
                r = run(["cargo", "build", "--release", "--locked"], cwd=src, env=env)
                if r.returncode != 0:
                    print(f"  cargo build of {prog['name']} failed:\n{r.stderr[-2000:]}")
                    continue
                shutil.copy(os.path.join(cfg_out, "target", "release", prog["bins"][0]), exe)
            built.append(("rust", prog["name"], exe, src))
            continue
        for cfg, cc, cxx, flags in CONFIGS:
            if not shutil.which(cc) or (prog.get("configs") and cfg not in prog["configs"]) \
                    or (is_arm64(cfg) and not prog.get("arm64")) \
                    or (is_cross32(cfg) and not prog.get("cross32")) \
                    or (is_bsd(cfg) and not (prog.get("bsd") and shutil.which("ld.lld")
                                             and os.path.isdir(os.path.join(bsd_sysroot(cfg), "usr", "include")))):
                continue
            cfg_out = os.path.join(out, cfg)
            os.makedirs(cfg_out, exist_ok=True)
            suffix = MINGW["suffix"] if is_mingw(cfg) else ""
            exes = [os.path.join(cfg_out, b + suffix) for b in prog["bins"]]
            # Programs built in their tree: a copy of it for each
            # configuration (where its debug information then points).
            psrc = src
            if prog.get("copy"):
                psrc = os.path.join(out, "build", cfg, prog["name"])
            if not all(os.path.exists(e) for e in exes):
                if prog.get("copy"):
                    shutil.rmtree(psrc, ignore_errors=True)
                    shutil.copytree(src, psrc, symlinks=True)
                print(f"  building {cfg} {prog['name']}...", flush=True)
                for cmd in prog["build"](psrc, cc, cxx, flags, cfg_out, cfg):
                    if isinstance(cmd, dict):
                        r = run(cmd["argv"], cwd=cmd.get("cwd"))
                    else:
                        r = run(cmd)
                    if r.returncode != 0:
                        print(f"  {cfg} {prog['name']}: build failed:\n{(r.stderr or r.stdout)[-2000:]}")
                        break
                # (MinGW's gcc names a program without a suffix `.exe`.)
                for e in exes:
                    if not os.path.exists(e) and os.path.exists(e[: -len(suffix)] if suffix else e):
                        os.replace(e[: -len(suffix)], e)
            built += [(cfg, prog["name"], e, psrc) for e in exes if os.path.exists(e)]
    return built


def is_pe(exe):
    return exe.lower().endswith((".dll", ".exe"))


def pe_functions(exe, *opts):
    """A PE binary's functions as Kire lists them: address -> (name,
    how found)."""
    r = run([RSO, "--functions", *opts, exe])
    out = {}
    for line in r.stdout.splitlines():
        p = line.split()
        if len(p) >= 7 and re.fullmatch(r"[0-9a-f]{8,16}", p[0]):
            out[int(p[0], 16)] = (p[-1], p[3])
    return out, r


def symbol_functions(exe, cfg=""):
    """The functions the symbol table names (address -> name); for a PE
    binary, those its PDB describes."""
    if is_pe(exe) and not is_mingw(cfg):
        fs, _ = pe_functions(exe)
        return {a: n for a, (n, how) in fs.items() if "debug" in how.split(",")}
    if is_mingw(cfg):
        # (COFF symbols have no sizes.)
        r = run([MINGW["nm"], "--defined-only", exe])
        out = {}
        for line in r.stdout.splitlines():
            p = line.split()
            if len(p) == 3 and p[1] in "tT" and not p[2].startswith("."):
                out[int(p[0], 16)] = p[2]
        return out
    r = run([tool(cfg, "nm"), "--defined-only", "-S", exe])
    out = {}
    for line in r.stdout.splitlines():
        p = line.split()
        if len(p) == 4 and p[2] in "tTwW" and int(p[1], 16) > 0:
            out[int(p[0], 16)] = p[3]
    return out


def listed_sizes(text):
    """`--functions`' lines: address -> size."""
    out = {}
    for line in text.splitlines():
        p = line.split()
        if len(p) >= 2 and re.fullmatch(r"[0-9a-f]{8,16}", p[0]):
            try:
                # (`~128`: a size Kire is less sure of, still its size.)
                out[int(p[0], 16)] = int(p[1].lstrip("~"), 16)
            except ValueError:
                out[int(p[0], 16)] = 0
    return out


def machine_of(path):
    """A binary's architecture from its header: "x86", "aarch64", "arm",
    "mips" or "" (change 892)."""
    try:
        with open(path, "rb") as fh:
            d = fh.read(4096)
    except OSError:
        return ""
    if d[:4] == b"\x7fELF":
        m = int.from_bytes(d[18:20], "little" if d[5] == 1 else "big")
        return {3: "x86", 62: "x86", 40: "arm", 183: "aarch64", 8: "mips"}.get(m, "")
    if d[:2] == b"MZ" and len(d) >= 0x40:
        pe = int.from_bytes(d[0x3C:0x40], "little")
        m = int.from_bytes(d[pe + 4:pe + 6], "little") if pe + 6 <= len(d) else 0
        return {0x14C: "x86", 0x8664: "x86", 0xAA64: "aarch64", 0x1C4: "arm", 0x1C2: "arm"}.get(m, "")
    return ""


def exec_ranges(path, with_bytes=False):
    """A binary's executable sections: [(start, end, name)] at their load
    addresses (ELF and PE, read from the headers); with `with_bytes`,
    [(start, end, name, bytes)]."""
    try:
        with open(path, "rb") as fh:
            d = fh.read()
    except OSError:
        return []
    out = []
    if d[:4] == b"\x7fELF":
        c64 = d[4] == 2
        e = "<" if d[5] == 1 else ">"
        u = lambda o, n: int.from_bytes(d[o:o + n], "little" if e == "<" else "big")
        if c64:
            shoff, shentsize, shnum, shstrndx = u(0x28, 8), u(0x3A, 2), u(0x3C, 2), u(0x3E, 2)
        else:
            shoff, shentsize, shnum, shstrndx = u(0x20, 4), u(0x2E, 2), u(0x30, 2), u(0x32, 2)
        secs = []
        for i in range(shnum):
            o = shoff + i * shentsize
            if c64:
                name, flags, addr, off, size = u(o, 4), u(o + 8, 8), u(o + 16, 8), u(o + 24, 8), u(o + 32, 8)
            else:
                name, flags, addr, off, size = u(o, 4), u(o + 8, 4), u(o + 12, 4), u(o + 16, 4), u(o + 20, 4)
            secs.append((name, flags, addr, off, size))
        if shstrndx < len(secs):
            stro = secs[shstrndx][3]
            for name, flags, addr, off, size in secs:
                if flags & 4 and flags & 2 and size:
                    n = d[stro + name:d.index(b"\0", stro + name)].decode("latin-1")
                    out.append((addr, addr + size, n) + ((d[off:off + size],) if with_bytes else ()))
    elif d[:2] == b"MZ":
        pe = int.from_bytes(d[0x3C:0x40], "little")
        nsec = int.from_bytes(d[pe + 6:pe + 8], "little")
        opt = pe + 24
        optsize = int.from_bytes(d[pe + 20:pe + 22], "little")
        magic = int.from_bytes(d[opt:opt + 2], "little")
        base = int.from_bytes(d[opt + 24:opt + 32], "little") if magic == 0x20B else int.from_bytes(d[opt + 28:opt + 32], "little")
        sh = opt + optsize
        for i in range(nsec):
            o = sh + 40 * i
            n = d[o:o + 8].rstrip(b"\0").decode("latin-1")
            vsize, va = int.from_bytes(d[o + 8:o + 12], "little"), int.from_bytes(d[o + 12:o + 16], "little")
            ch = int.from_bytes(d[o + 36:o + 40], "little")
            raw, rawoff = int.from_bytes(d[o + 16:o + 20], "little"), int.from_bytes(d[o + 20:o + 24], "little")
            if ch & 0x20000020:
                out.append((base + va, base + va + vsize, n) + ((d[rawoff:rawoff + min(raw, vsize)],) if with_bytes else ()))
    return out


def symbol_sizes(exe, cfg=""):
    """The sizes the symbols (or the PDB) give the functions: address ->
    size (none for COFF symbols)."""
    if is_pe(exe) and not is_mingw(cfg):
        _, r = pe_functions(exe)
        return listed_sizes(r.stdout)
    if is_mingw(cfg):
        return {}
    r = run([tool(cfg, "nm"), "--defined-only", "-S", exe])
    out = {}
    for line in r.stdout.splitlines():
        p = line.split()
        if len(p) == 4 and p[2] in "tTwW":
            out[int(p[0], 16)] = int(p[1], 16)
    return out


def extra_kinds(exe, cfg, truth, found, sizes):
    """The functions a stripped copy finds that the symbols don't name, by
    kind (false finds and pieces), and how those it finds at a symbol's
    address end: 'inside' starts within a named function (not at its
    start), 'not code' outside the executable sections, 'between' in them
    but in no named function (unnamed code: start-up, stubs, or data
    taken for code), per section; 'shorter'/'longer': found at the right
    start, the size Kire gives against the symbol's (change 617), not
    counting a difference of padding only (`int3`s and `nop`s: MSVC's
    `int3` after a call that doesn't return, which the PDB counts; change
    619), and 'shorter, data' apart: shorter by data its code reads
    after it, a literal pool or a table (change 894)."""
    starts = sorted(truth)
    ssz = symbol_sizes(exe, cfg)
    ends = {}
    for i, a in enumerate(starts):
        z = ssz.get(a, 0)
        if not z and i + 1 < len(starts):
            # (No size: up to the next named function.)
            z = starts[i + 1] - a
        ends[a] = a + z
    ex = exec_ranges(exe, with_bytes=True)
    import bisect
    machine = machine_of(exe)

    def padding(lo, hi):
        # (Each architecture's padding: x86's `int3` and `nop` bytes;
        # AArch64's `nop` and zero words, which MSVC's PDB counts in a
        # function, arm64 bzip2's `free` 0xc for its `b _free_base`; Thumb's
        # `nop` halfwords, ARM's `nop` words, MIPS's zero words. Change 892.)
        for a, b, _, data in ex:
            if a <= lo and hi <= b:
                chunk = data[lo - a:hi - a]
                if len(chunk) != hi - lo:
                    return False
                if machine == "aarch64":
                    return len(chunk) % 4 == 0 and all(
                        chunk[i:i + 4] in (b"\x1f\x20\x03\xd5", b"\0\0\0\0") for i in range(0, len(chunk), 4))
                if machine == "arm":
                    return len(chunk) % 2 == 0 and all(
                        chunk[i:i + 2] in (b"\x00\xbf", b"\xc0\x46", b"\0\0") for i in range(0, len(chunk), 2))
                if machine == "mips":
                    return all(x == 0 for x in chunk)
                return all(x in (0xCC, 0x90) for x in chunk)
        return False

    kinds = Counter()
    between = Counter()
    for e in sorted(found - set(truth)):
        i = bisect.bisect_right(starts, e) - 1
        if i >= 0 and e < ends[starts[i]]:
            kinds["inside"] += 1
            continue
        sec = next((n for lo, hi, n, _ in ex if lo <= e < hi), None)
        if sec is None:
            kinds["not code"] += 1
        elif sec.startswith((".plt", ".init", ".fini", ".MIPS.stubs")) or sec in (".idata",):
            # (Import stubs and start-up code: real code the symbols
            # leave unnamed.)
            kinds["stubs"] += 1
        else:
            kinds["between"] += 1
            between[sec] += 1
    def word(at, n=4):
        for lo, hi, _, data in ex:
            if lo <= at and at + n <= hi:
                return int.from_bytes(data[at - lo:at - lo + n], "little")
        return None

    def data_after(a, k, z):
        # (Data the function's own code reads after it, which the symbol
        # counts and Kire leaves out: AArch64's literal pools and tables
        # (an `ldr` literal or `adr` from the code to them, MSVC arm64
        # Lua's 73 shorter all such); an x86 switch's table of addresses
        # into the function. Change 894.)
        lo, hi = a + k, a + z
        if machine == "aarch64":
            for pc in range(a, a + k, 4):
                w = word(pc)
                if w is None:
                    continue
                if (w >> 24) & 0x3B == 0x18:
                    imm = (w >> 5) & 0x7FFFF
                    t = pc + 4 * (imm - 0x80000 if imm & 0x40000 else imm)
                elif w & 0x9F000000 == 0x10000000:
                    imm = ((w >> 5) & 0x7FFFF) << 2 | (w >> 29) & 3
                    t = pc + (imm - 0x200000 if imm & 0x100000 else imm)
                else:
                    continue
                if lo <= t < hi:
                    return True
            return False
        if machine == "x86":
            dws = [word(x) for x in range(lo, hi - 3, 4)]
            return bool(dws) and sum(1 for x in dws if x is not None and a <= x < hi) * 2 >= len(dws)
        return False

    for a in found & set(truth):
        z, k = ssz.get(a), sizes.get(a)
        if z and k:
            if k < z and not padding(a + k, a + z):
                kinds["shorter, data" if data_after(a, k, z) else "shorter"] += 1
            elif k > z:
                kinds["longer"] += 1
    return dict(kinds), dict(between.most_common(6))


def found_functions(exe, tmp, cfg=""):
    """The functions kire finds in a stripped copy (addresses), whether it
    ran, and each one's size and the file looked in (for `missed_kinds`)."""
    if is_pe(exe) and not is_mingw(cfg):
        # Without its PDB (a PE binary's symbols are there).
        fs, r = pe_functions(exe, "--no-debug-files")
        return set(fs), r.returncode == 0, r.stderr.strip()[-500:], listed_sizes(r.stdout), exe
    # (Named by the whole path: the binaries are stripped side by side, and
    # two builds of a program (gcc-O2/zlib, clang-O2/zlib) share a file name.)
    stripped = os.path.join(tmp, re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.abspath(exe)) + ".stripped")
    run([tool(cfg, "strip"), "-o", stripped, exe])
    r = run([RSO, "--functions", stripped])
    found = set()
    for line in r.stdout.splitlines():
        p = line.split()
        if p and len(p[0]) >= 4:
            try:
                found.add(int(p[0], 16))
            except ValueError:
                pass
    return found, r.returncode == 0, r.stderr.strip()[-500:], listed_sizes(r.stdout), stripped


def pointer_layout(path):
    """A binary's pointer size and byte order: (4 or 8, "little" or "big")."""
    try:
        with open(path, "rb") as fh:
            h = fh.read(4096)
    except OSError:
        return 8, "little"
    if h[:4] == b"\x7fELF":
        return (4 if h[4] == 1 else 8), ("big" if h[5] == 2 else "little")
    if h[:2] == b"MZ" and len(h) > 0x40:
        pe = int.from_bytes(h[0x3C:0x40], "little")
        if pe + 6 <= len(h) and h[pe:pe + 4] == b"PE\0\0":
            machine = int.from_bytes(h[pe + 4:pe + 6], "little")
            return (4 if machine in (0x14C, 0x1C0, 0x1C4) else 8), "little"
    return 8, "little"


def missed_kinds(db, exe, looked_in, missed, sizes):
    """Why each function the symbols name was missed in the stripped copy,
    as far as the binary shows (the first that holds):
    - `inside`: within a function found (taken for part of it);
    - `called`: something calls it (the project with symbols says);
    - `referenced`: code takes its address (the same);
    - `in_file`: its address is in the stripped file (a table of pointers,
      a relocation, an export, a literal pool);
    - `unreferenced`: none of these (likely code nothing reaches).
    Returns the counts, and the unreferenced ones' names (some)."""
    kinds = Counter()
    unref = []
    starts = sorted(sizes)
    ptr, order = pointer_layout(looked_in)
    try:
        with open(looked_in, "rb") as fh:
            data = fh.read()
    except OSError:
        data = b""
    con = sqlite3.connect(db)
    try:
        bid = None
        for (i, p) in con.execute("SELECT id, path FROM binaries"):
            if os.path.normcase(os.path.abspath(p or "")) == os.path.normcase(os.path.abspath(exe)):
                bid = i
                break
        for a, name in sorted(missed.items()):
            k = bisect.bisect_right(starts, a) - 1
            if k >= 0 and starts[k] < a < starts[k] + sizes[starts[k]]:
                kinds["inside"] += 1
                continue
            fid = None
            if bid is not None:
                row = con.execute("SELECT id FROM functions WHERE binary_id = ? AND address = ?", (bid, a)).fetchone()
                fid = row[0] if row else None
            if fid is not None and con.execute("SELECT 1 FROM calls WHERE callee_id = ? LIMIT 1", (fid,)).fetchone():
                kinds["called"] += 1
                continue
            if fid is not None and con.execute("SELECT 1 FROM refs WHERE function_id = ? LIMIT 1", (fid,)).fetchone():
                kinds["referenced"] += 1
                continue
            vals = [a] + ([a | 1] if a % 2 == 0 else [])
            if any(v.to_bytes(ptr, order) in data for v in vals if v < 1 << (8 * ptr)):
                kinds["in_file"] += 1
                continue
            kinds["unreferenced"] += 1
            unref.append(name)
    finally:
        con.close()
    return dict(kinds), unref[:40]


def error_kind(line):
    """A compiler error without its particulars: the kind of mistake
    (`incompatible types when assigning to type '...' from type '...'`).
    ASCII only: a log written through PowerShell (`*> run.log`) is read
    in the console's code page, where `…` came out as `ΓÇª`."""
    m = re.search(r"error(?: C\d+)?:\s*(.*)", line)
    # (The assembler's, on inline asm: `unit.c:932: Error: operand size
    # mismatch for `movhps'`.)
    m = m or re.search(r"(Error:\s*.*)", line)
    t = m.group(1) if m else line
    t = re.sub(r"'[^']*'", "'...'", t)
    t = re.sub(r"\u2018[^\u2019]*\u2019", "'...'", t)
    t = re.sub(r"\{aka [^}]*\}", "", t)
    t = re.sub(r"\b\d+\b", "N", t)
    return re.sub(r"\s+", " ", t).strip()[:120]


DIFFTEST = os.path.join(ROOT, "tools", "difftest", "difftest.py")
SEED = 1


def has_unicorn():
    try:
        import unicorn  # noqa: F401
        import elftools  # noqa: F401
        return True
    except ImportError:
        return False


def missing_modules():
    """Which are missing, and where this Python looks for a user's own
    packages: installed for another Python, or another user, they aren't
    seen."""
    import site
    said = []
    for m in ("unicorn", "elftools"):
        try:
            __import__(m)
        except ImportError as e:
            said.append(str(e))
    user = site.getusersitepackages()
    said.append(f"user packages {'' if site.ENABLE_USER_SITE else 'not '}looked for in {user}, "
                f"{'there' if os.path.isdir(user) else 'no such folder'}")
    return "; ".join(said)


def mechanisms(res):
    """Per binary (and all): lines per function, gotos and casts per 100
    lines, variables per function, lines with flags and __asm."""
    acc = defaultdict(lambda: defaultdict(float))
    for k, f in res["functions"].items():
        if "score" not in f:
            continue
        for b in (k.split(":", 1)[0], "all"):
            a = acc[b]
            a["n"] += 1
            for x in ("decompiled_lines", "gotos", "casts", "vars", "flags", "asm"):
                a[x] += f.get(x) or 0
            # What of the source it shows as the source has it: constants
            # and string literals (found, of those in the source).
            for x in ("constants", "strings"):
                v = f.get(x) or [0, 0]
                a[x + "_found"] += v[0]
                a[x + "_all"] += v[1]
            # Control flow against the machine code's loops (not the
            # source's counts).
            if f.get("binary_flow") is not None:
                a["bflow"] += f["binary_flow"]
                a["bflow_n"] += 1
    out = {}
    for b, a in acc.items():
        n, lines = max(1, a["n"]), max(1, a["decompiled_lines"])
        out[b] = {"lines_per_fn": a["decompiled_lines"] / n, "gotos_per_100": 100 * a["gotos"] / lines,
                  "casts_per_100": 100 * a["casts"] / lines, "vars_per_fn": a["vars"] / n,
                  "flags": int(a["flags"]), "asm": int(a["asm"]),
                  "constants": a["constants_found"] / a["constants_all"] if a["constants_all"] else None,
                  "strings": a["strings_found"] / a["strings_all"] if a["strings_all"] else None,
                  "binary_flow": a["bflow"] / a["bflow_n"] if a["bflow_n"] else None}
    return out


def survey(res):
    """The survey's measures (TODO "State of the art"), per binary and all:
    DecompileBench's columns over all the functions with source
    (re-compiles; behaves the same: compiling and agreeing side by side,
    the share agreeing of those run carried over to all that compile, as
    difftest runs a sample); SAILR's gotos per function and the
    control-flow graph's edit distance to the source's (all functions, and
    those with no control flow inlined from elsewhere); the parameters'
    and results' types and the parameters' names against the debug
    information (check-decompiler is blind: its own prototypes), and the
    stack locals' (by slot)."""
    acc = defaultdict(lambda: defaultdict(float))
    # (Compiling counted over the programs that are recompiled: not the
    # prebuilt MSVC SDL3 without a compile server, nor Rust's ripgrep.)
    recompiled = {k.split(":", 1)[0] for k, f in res["functions"].items() if "recompile_score" in f}
    for k, f in res["functions"].items():
        if "score" not in f:
            continue
        for b in (k.split(":", 1)[0], "all"):
            a = acc[b]
            a["n"] += 1
            a["n_rc"] += k.split(":", 1)[0] in recompiled
            a["gotos"] += f.get("gotos") or 0
            # (Beyond the source's own, SAILR's count: from change 940.)
            if "gotos_into" in f:
                a["gi_n"] += 1
                a["gotos_into"] += f["gotos_into"]
            if "source_gotos" in f:
                a["xg_n"] += 1
                a["xgotos"] += max(0, (f.get("gotos") or 0) - f["source_gotos"])
            if "recompile_score" in f:
                a["recompiled"] += 1
                v = f.get("difftest")
                if v:
                    a["run"] += 1
                    a["agrees"] += v == "agrees"
            d = f.get("cfg_distance")
            if d:
                a["cfg_n"] += 1
                a["cfg"] += d[0]
                a["cfg_size"] += abs(d[2] - d[1])
                if not (f.get("inlined_loops") or f.get("inlined_branches")):
                    a["cfg_own_n"] += 1
                    a["cfg_own"] += d[0]
            t = f.get("param_types")
            if t:
                for i, x in enumerate(("pt_same", "pt_close", "pt_kind", "pt_all")):
                    a[x] += t[i]
            nm = f.get("param_names")
            if nm:
                a["pn_named"] += nm[0]
                a["pn_all"] += nm[1]
            # (Named at all, not `a2` or `var_18`: change 931.)
            na = f.get("param_names_any")
            if na:
                a["pa_own"] += na[0]
                a["pa_all"] += na[1]
            la = f.get("locals_named_any")
            if la:
                a["la_own"] += la[0]
                a["la_all"] += la[1]
            r = f.get("ret_type")
            if r is not None:
                a["rt_all"] += 1
                a["rt_same"] += r == 3
                a["rt_close"] += r == 2
            lc = f.get("locals")
            if lc:
                for i, x in enumerate(("lc_all", "lc_slot", "lc_same", "lc_close", "lc_named")):
                    a[x] += lc[i]
    out = {}
    for b, a in acc.items():
        n = max(1, a["n"])
        rc = a["recompiled"] / a["n_rc"] if a["n_rc"] else None
        q = lambda x, y: a[x] / a[y] if a[y] else None
        out[b] = {
            "functions": int(a["n"]),
            "recompiles": rc,
            "behaves": rc * a["agrees"] / a["run"] if a["run"] and rc is not None else None,
            "gotos_per_fn": a["gotos"] / n,
            "extra_gotos_per_fn": q("xgotos", "xg_n"),
            # (Into a block that doesn't hold them: change 942.)
            "gotos_into_per_fn": q("gotos_into", "gi_n"),
            "cfg_distance": q("cfg", "cfg_n"),
            "cfg_size_diff": q("cfg_size", "cfg_n"),
            "cfg_distance_own": q("cfg_own", "cfg_own_n"),
            "param_type_same": q("pt_same", "pt_all"),
            "param_type_close": q("pt_close", "pt_all"),
            "param_type_kind": q("pt_kind", "pt_all"),
            "param_names": q("pn_named", "pn_all"),
            "param_names_any": q("pa_own", "pa_all"),
            "ret_type_same": q("rt_same", "rt_all"),
            "ret_type_close": q("rt_close", "rt_all"),
            "locals": int(a["lc_all"]),
            "locals_at_slot": q("lc_slot", "lc_all"),
            "locals_type_close": q("lc_close", "lc_all"),
            "locals_named": q("lc_named", "lc_all"),
            "locals_named_any": q("la_own", "la_all"),
        }
    return out


def measure(built, out, recompile=True, server=None, difftest=True, stripped=False, symbols_only=False):
    res = {"binaries": {}, "functions": {}}
    last = last_result(out)
    tmp = os.path.join(out, "tmp")
    os.makedirs(tmp, exist_ok=True)
    # Finding functions without symbols (the binaries side by side: each
    # is one process on one core).
    step(f"finding functions in {len(built)} stripped binaries")

    def find(b):
        cfg, _, exe, _ = b
        return symbol_functions(exe, cfg), found_functions(exe, tmp, cfg)

    with concurrent.futures.ThreadPoolExecutor(max(1, JOBS)) as pool:
        finds = list(pool.map(find, built))
    looked = {}
    for (cfg, prog, exe, _), (truth, (found, ok, err, sizes, looked_in)) in zip(built, finds):
        key = f"{cfg}/{prog}"
        looked[key] = (exe, looked_in, {a: truth[a] for a in set(truth) - found}, sizes)
        res["binaries"][key] = {
            "symbols": len(truth),
            "found": len(found & set(truth)),
            "extra": len(found - set(truth)),
            "functions_ok": ok,
            "functions_error": err if not ok else "",
            "missed": sorted(truth[a] for a in set(truth) - found)[:40],
        }
        try:
            k, btw = extra_kinds(exe, cfg, truth, found, sizes)
            res["binaries"][key]["extra_kinds"] = k
            res["binaries"][key]["extra_between"] = btw
        except (OSError, ValueError, IndexError) as x:
            res["binaries"][key]["extra_kinds"] = {"error": str(x)[:200]}
    # The project: adding (functions, analysis), then the decompiler against
    # the sources.
    db = os.path.join(out, "corpus.db")
    if os.path.exists(db):
        os.remove(db)
    t = time.time()
    step(f"adding {len(built)} binaries to the project")
    r = run_watched([RSO, "db", db, "add", "--no-deps", "--no-strings", "--no-code", "--no-embed", *[e for _, _, e, _ in built]],
                    "adding the binaries", last.get("add_seconds"))
    res["add_seconds"] = round(time.time() - t, 1)
    res["add_ok"] = r.returncode == 0
    if r.returncode != 0:
        res["add_error"] = r.stderr[-2000:]
        print(f"db add failed: {r.stderr[-2000:]}")
        return res
    # Why the functions missed in the stripped copies were (the project,
    # with symbols, says what calls them or takes their address).
    for key, (exe, looked_in, missed, sizes) in looked.items():
        if missed:
            try:
                kinds, unref = missed_kinds(db, exe, looked_in, missed, sizes)
            except (sqlite3.Error, OSError) as x:
                kinds, unref = {"error": str(x)[:200]}, []
            res["binaries"][key]["missed_kinds"] = kinds
            res["binaries"][key]["missed_unreferenced"] = unref
    srcs = sorted({s for _, _, _, s in built})
    args = [RSO, "db", db, "check-decompiler", "--json"]
    for s in srcs:
        args += ["-I", s]
    t = time.time()
    step("decompiling and scoring against the sources (check-decompiler)")
    r = run_watched(args, "check-decompiler", last.get("check_seconds"))
    reports = []
    if r.returncode == 0:
        reports = json.loads(r.stdout)
    else:
        res["check_error"] = r.stderr[-2000:]
        print(f"check-decompiler failed: {r.stderr[-2000:]}")
        # Each binary on its own (the project's ids, in the order added),
        # so one that crashes costs only its own scores: it is named, with
        # the functions started and not finished when it crashed.
        print("  each binary on its own:", flush=True)
        res["check_failed"] = {}
        for i, (c, p, e, _) in enumerate(built, 1):
            one = run(args[:4] + [str(i)] + args[4:])
            if one.returncode == 0:
                reports += json.loads(one.stdout)
                continue
            traced = run(args[:4] + [str(i)] + args[4:], env={**os.environ, "KIRE_CHECK_TRACE": "1"})
            started = {}
            for line in traced.stderr.splitlines():
                # (`check: start NAME at ADDR`: names have spaces.)
                for kind in ("start", "done"):
                    head = f"check: {kind} "
                    if line.startswith(head):
                        name, _, addr = line[len(head):].rpartition(" at ")
                        if kind == "start":
                            started[addr] = name
                        else:
                            started.pop(addr, None)
            unfinished = [f"{n}@{a}" for a, n in started.items()]
            # (The binary kept where it can be looked at: ROOT/target/corpus-failed.)
            keep = os.path.join(ROOT, "target", "corpus-failed", c)
            os.makedirs(keep, exist_ok=True)
            shutil.copy(e, keep)
            res["check_failed"][f"{c}/{p}"] = {"error": one.stderr[-500:], "unfinished": unfinished,
                                             "kept": os.path.join(keep, os.path.basename(e))}
            print(f"    {c}/{p}: failed; unfinished: {', '.join(unfinished) or '-'}; kept in {keep}", flush=True)
    res["check_seconds"] = round(time.time() - t, 1)
    if not reports:
        return res
    # (Paths as the project stores them: on Windows with other slashes.)
    norm = lambda p: os.path.normcase(os.path.abspath(p)) if p else p
    by_path = {norm(e): f"{c}/{p}" for c, p, e, _ in built}
    for b in reports:
        key = by_path.get(norm(b.get("path")), b.get("binary"))
        for f in b.get("functions", []):
            res["functions"][f"{key}:{f['name']}@{f['address']}"] = f.get("scores") or {"failed": f.get("error", True)}
        # The structs recovered for parameters against the source's.
        if b.get("structs"):
            res.setdefault("structs", {})[key] = b["structs"]
    # Recompiled and compared: each function's decompiled code compiled
    # with the compiler and options the binary records, the machine code
    # against the binary's (gcc and clang here; MSVC needs a compile
    # server).
    res["recompile"] = {}
    if recompile:
        t = time.time()
        for c, p, e, _ in built:
            objs = os.path.join(out, "objects", c, p)
            if is_msvc(c):
                if server is None:
                    continue
                step(f"recompiling {c}/{p} with MSVC")
                shutil.rmtree(objs, ignore_errors=True)
                r = run([RSO, "db", db, "recompile", e, "--json", "--server", server.url, "--objects", objs],
                        env=server.env())
            elif c.startswith("gcc") or c.startswith("clang") or is_mingw(c) or cross_prefix(c) or is_bsd(c):
                step(f"recompiling {c}/{p}")
                shutil.rmtree(objs, ignore_errors=True)
                r = run([RSO, "db", db, "recompile", e, "--json", "--objects", objs])
            else:
                continue
            if r.returncode != 0:
                res["recompile"][f"{c}/{p}"] = {"error": r.stderr[-500:]}
                continue
            v = json.loads(r.stdout)
            entry = {
                k: v.get(k) for k in ("functions", "compared", "not_compiling", "not_found", "score", "exact", "unordered", "command")
            }
            entry["compiled"] = compiled_map(v)
            res["recompile"][f"{c}/{p}"] = entry
            errors = res.setdefault("recompile_errors", {})
            # The functions with source (the program's own; not the C
            # runtime a Windows program links in): counted apart.
            src = {"functions": 0, "compared": 0, "score": 0.0, "exact": 0.0, "unordered": 0.0}
            # By address: the two may name a C++ function differently
            # (mangled, or qualified).
            prefix = f"{c}/{p}:"
            by_addr = {k.rsplit("@", 1)[1]: k for k in res["functions"] if k.startswith(prefix)}
            for f in v.get("results", []):
                key = by_addr.get(f["address"], f"{c}/{p}:{f['name']}@{f['address']}")
                own = key in res["functions"]
                if own:
                    src["functions"] += 1
                if own and "score" in f:
                    res["functions"][key]["recompile_score"] = f["score"]
                    res["functions"][key]["recompile_unordered"] = f.get("unordered")
                    src["compared"] += 1
                    src["score"] += f["score"]
                    src["exact"] += f.get("exact") or 0
                    src["unordered"] += f.get("unordered") or 0
                if f.get("compiled") is False and f.get("decompiled") is not False and not own:
                    # (A function without source, the C runtime's: its
                    # first error kept apart, change 854.)
                    lines = [l for l in (f.get("errors") or "").splitlines() if re.search(r"\b(error|Error)\b", l)]
                    res.setdefault("recompile_library_first_errors", {})[key] = \
                        plain(lines[0].strip()[:300]) if lines else ""
                if f.get("compiled") is False and f.get("decompiled") is not False and own:
                    lines = [l for l in (f.get("errors") or "").splitlines() if re.search(r"\b(error|Error)\b", l)]
                    kinds = sorted({error_kind(l) for l in lines})
                    # (Every function's first error, for sorting out the
                    # kinds beyond the three examples each.)
                    res.setdefault("recompile_first_errors", {})[key] = plain(lines[0].strip()[:300]) if lines else ""
                    for k in kinds or ["(no message)"]:
                        e = errors.setdefault(k, {"count": 0, "examples": [], "messages": []})
                        e["count"] += 1
                        if len(e["examples"]) < 3:
                            e["examples"].append(key)
                            e["messages"].append(plain(next((l.strip()[:300] for l in lines if error_kind(l) == k), "")))
            # Run side by side (tools/difftest): x86-64 ELF and PE (MinGW's),
            # AArch64 and 32-bit ARM ELF (Thumb and ARM code), with Unicorn.
            # (MSVC's: x64, x86 and ARM64.)
            # (Not MIPS: difftest doesn't run it.)
            if difftest and (not is_msvc(c) or c.endswith(("x64", "x64-O2", "x86", "x86-O2", "arm64", "arm64-O2"))) \
                    and (not is_cross32(c) or c.split("-")[0] in ("arm32", "arm32a")) and r.returncode == 0:
                dj = os.path.join(objs, "difftest.json")
                step(f"running {c}/{p} side by side (difftest)")
                dr = run([sys.executable, DIFFTEST, objs, "--seed", str(SEED), "--json", dj, "--quiet", "--jobs", str(JOBS), "--trials", "8",
                          "--sample", "1500"])
                if dr.returncode == 0 and os.path.exists(dj):
                    d = json.load(open(dj))
                    entry["difftest"] = d["counts"]
                    entry["verdicts"] = verdicts(d)
                    for f in d["results"]:
                        key = by_addr.get(f"{f['address']:x}")
                        if key in res["functions"]:
                            res["functions"][key]["difftest"] = f["verdict"]
                        if f["verdict"] == "differs":
                            dd = res.setdefault("difftest_differs", [])
                            if len(dd) < 400:
                                dd.append(f"{c}/{p}:{f['name']}: {f['detail'][:300]}")
                else:
                    entry["difftest_error"] = (dr.stderr or dr.stdout)[-500:]
            if src["functions"]:
                n = max(1, src["compared"])
                entry["source"] = {"functions": src["functions"], "compared": src["compared"],
                                   "score": round(src["score"] / n, 4), "exact": round(src["exact"] / n, 4),
                                   "unordered": round(src["unordered"] / n, 4)}
        res["recompile_seconds"] = round(time.time() - t, 1)
    # Where each function came from, by its debug information (change
    # 502): the program's own code, the library code linked in (the C
    # library, the compiler's runtime), or code the compiler made (MSVC's
    # funclets). headline.py counts each apart.
    res["origins"] = origins(db, built)
    if stripped:
        save_part(out, "full", res)
        res["stripped"] = measure_stripped(built, out, difftest, server=server)
    if symbols_only:
        res["symbols_only"] = measure_stripped(built, out, difftest, debug_only=True, server=server)
    return res


# What a function using each known constant is likely named: the `names`
# of src/consts.txt's `algo` lines, by tag (since change 701 read from
# the file; it was a copy). How its findings in a stripped binary are
# checked against the symbols.
def _const_names():
    names = {}
    path = os.path.join(ROOT, "src", "consts.txt")
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.startswith("algo "):
                continue
            kv = dict(w.split("=", 1) for w in line.split()[2:] if "=" in w)
            if "id" in kv:
                names.setdefault(kv["id"], [])
                for n in kv.get("names", "").split(","):
                    if n and n not in names[kv["id"]]:
                        names[kv["id"]].append(n)
    return names


CONST_NAMES = _const_names()


def known_constants(db, copies, built):
    """The functions of the stripped copies that use known constants (AES's
    tables, SHA-2's numbers, CRC tables), against the symbols of the
    binaries they were stripped from: right where the real name fits the
    algorithm."""
    r = run([RSO, "db", db, "sql",
             "SELECT b.path, f.address, c.algo FROM function_consts c "
             "JOIN functions f ON f.id = c.function_id JOIN binaries b ON b.id = f.binary_id"])
    if r.returncode != 0:
        return {}
    norm = lambda p: os.path.normcase(os.path.abspath(p))
    hits = {}
    for line in r.stdout.splitlines()[1:]:
        p = line.split("\t")
        if len(p) == 3:
            hits.setdefault(norm(p[0]), {}).setdefault(int(p[1]), set()).add(p[2])
    orig = {(c, p): e for c, p, e, _ in built}
    out = {}
    for c, p, d in copies:
        fs = hits.get(norm(d), {})
        names = symbol_functions(orig[(c, p)], c)
        starts = sorted(names)
        right, wrong = 0, []
        for a, algos in sorted(fs.items()):
            k = bisect.bisect_right(starts, a) - 1
            n = names[starts[k]] if k >= 0 else ""
            if any(w in n.lower() for al in algos for w in CONST_NAMES.get(al, [])):
                right += 1
            else:
                wrong.append(f"{n or hex(a)}: {','.join(sorted(algos))}")
        out[f"{c}/{p}"] = {"functions": len(fs), "right": right, "wrong": wrong[:20],
                           "algos": sorted({al for x in fs.values() for al in x})}
    return out


def measure_stripped(built, out, difftest, debug_only=False, server=None):
    """The programs again with their symbols and debug information
    stripped: decompiled with the prototypes, results and structs the
    decompiler works out itself, recompiled (the compiler and options from
    what the binary still says) and run side by side. Every configuration
    (since change 423; before, gcc and clang on x86-64 only); MSVC's
    binaries as they are, without their PDB (`--no-debug-files`), with a
    compile server. `debug_only`: only the debug information stripped
    (`strip --strip-debug`; a default build without -g): the functions'
    names and sizes still there, the types not (not MSVC's, whose symbols
    are the PDB)."""
    t = time.time()
    sdir = os.path.join(out, "symbols-only" if debug_only else "stripped")
    shutil.rmtree(sdir, ignore_errors=True)
    copies = []
    no_pdb = []
    for c, p, e, _ in built:
        dst = os.path.join(sdir, c, p, os.path.basename(e))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if is_msvc(c):
            if debug_only or server is None:
                continue
            shutil.copy(e, dst)
            copies.append((c, p, dst))
            no_pdb.append(dst)
            continue
        if not (c.startswith("gcc") or c.startswith("clang") or is_mingw(c) or cross_prefix(c) or is_bsd(c)):
            continue
        if run([tool(c, "strip"), *(["--strip-debug"] if debug_only else []), "-o", dst, e]).returncode == 0:
            copies.append((c, p, dst))
    out_res = {}
    if not copies:
        return out_res
    db = os.path.join(sdir, "symbols-only.db" if debug_only else "stripped.db")
    step(f"adding {len(copies)} {'symbols-only' if debug_only else 'stripped'} copies")
    plain_copies = [d for _, _, d in copies if d not in no_pdb]
    for files, extra in ((plain_copies, []), (no_pdb, ["--no-debug-files"])):
        if not files:
            continue
        r = run([RSO, "db", db, "add", "--no-deps", "--no-strings", "--no-code", "--no-embed", *extra, *files])
        if r.returncode != 0:
            return {"error": r.stderr[-500:]}
    consts = {} if debug_only else known_constants(db, copies, built)
    for c, p, d in copies:
        objs = os.path.join(sdir, "objects", c, p)
        step(f"recompiling the {'symbols-only' if debug_only else 'stripped'} copy of {c}/{p}")
        # (The dump names and types are scored from, written by this
        # recompile from the same units: `export-dump` decompiled every
        # function again. Change 561.)
        dump = os.path.join(sdir, "dumps", f"{c}-{p}.jsonl")
        os.makedirs(os.path.dirname(dump), exist_ok=True)
        if os.path.exists(dump):
            os.remove(dump)
        denv = dict(os.environ, KIRE_RECOMPILE_DUMP=os.path.abspath(dump))
        if is_msvc(c):
            r = run([RSO, "db", db, "recompile", d, "--json", "--server", server.url, "--objects", objs],
                    env=dict(server.env(), KIRE_RECOMPILE_DUMP=os.path.abspath(dump)))
        else:
            r = run([RSO, "db", db, "recompile", d, "--json", "--objects", objs], env=denv)
        if r.returncode != 0:
            out_res[f"{c}/{p}"] = {"error": r.stderr[-500:]}
            continue
        v = json.loads(r.stdout)
        entry = {k: v.get(k) for k in ("functions", "compared", "not_compiling", "score", "exact")}
        entry["compiled"] = compiled_map(v)
        # How much each function's C still reads like the machine code
        # (change 516; readability.py): the readable view (the project's
        # cache) and the C that compiles (recompile's units), by address.
        step(f"readability of the copy of {c}/{p}")
        entry["readability"] = readability_of(db, d, objs)
        # Where Kire takes each function to come from, without the debug
        # information (change 510): p, l, g as `origins`; headline.py counts
        # by these too and says how often they agree with the PDB's.
        step(f"origins in the copy of {c}/{p}")
        ro = run([RSO, "db", db, "origins", d])
        if ro.returncode == 0:
            entry["kire_origins"] = {line.split("\t")[0][2:]: {"program": "p", "library": "l", "compiler": "g"}.get(line.split("\t")[1], "p")
                                     for line in ro.stdout.splitlines() if line.count("\t") >= 2}
        # What doesn't compile, by kind (each function once per kind), and
        # each function's first error (since change 423; the copies had
        # neither).
        kinds = Counter()
        first = {}
        for f in v.get("results", []):
            if f.get("compiled") is False and f.get("decompiled") is not False:
                lines = [l for l in (f.get("errors") or "").splitlines() if re.search(r"\b(error|Error)\b", l)]
                for k in {error_kind(l) for l in lines} or {"(no message)"}:
                    kinds[k] += 1
                first[f"{f.get('name')}@{f.get('address')}"] = plain(lines[0].strip()[:300]) if lines else ""
        entry["error_kinds"] = dict(kinds.most_common(40))
        entry["first_errors"] = first
        # (Not MIPS: difftest doesn't run it; MSVC's x64, x86 and ARM64.)
        runs = (not is_cross32(c) or c.split("-")[0] in ("arm32", "arm32a")) and \
            (not is_msvc(c) or c.endswith(("x64", "x64-O2", "x86", "x86-O2", "arm64", "arm64-O2")))
        if difftest and runs:
            dj = os.path.join(objs, "difftest.json")
            step(f"running the copy of {c}/{p} side by side (difftest)")
            dr = run([sys.executable, DIFFTEST, objs, "--seed", str(SEED), "--json", dj, "--quiet", "--jobs", str(JOBS),
                      "--trials", "8", "--sample", "1500"])
            if dr.returncode == 0 and os.path.exists(dj):
                dt = json.load(open(dj))
                entry["difftest"] = dt["counts"]
                entry["verdicts"] = verdicts(dt)
                # Which, to compare two runs by.
                entry["difftest_differs"] = [f"{f['name'] or hex(f['address'])}: {f['detail'][:200]}" for f in dt["results"]
                                             if f["verdict"] == "differs"][:200]
                if READABLE_CHECK:
                    entry["readable_check"] = readable_check(db, d, c, objs, entry["verdicts"], server)
                if SOLVER and c.split("-")[0] in ("gcc", "clang"):
                    step(f"the solver on the copy of {c}/{p}'s functions difftest can't settle")
                    entry["solver"] = solver_step(db, d, objs, entry["verdicts"])
        if f"{c}/{p}" in consts:
            entry["consts"] = consts[f"{c}/{p}"]
        # Names and types without the debug information: the copy's
        # decompiled code (as a dump) scored against the program with it
        # (the same addresses), as check-decompiler scores another tool's.
        step(f"names and types of the copy of {c}/{p}")
        tt = names_and_types(db, d, built, c, p, sdir)
        if tt:
            entry["types"] = tt
        out_res[f"{c}/{p}"] = entry
        save_part(out, "stripped", out_res)
    out_res["seconds"] = round(time.time() - t, 1)
    return out_res


def prune_cache(root, days):
    """The cache's entries not used (kire and difftest touch an entry they
    take) for `days`, deleted; at most once a day. It had grown to 2.2
    million files (2026-11-27)."""
    if not days or not os.path.isdir(root):
        return
    stamp = os.path.join(root, ".pruned")
    now = time.time()
    try:
        if now - os.path.getmtime(stamp) < 86400:
            return
    except OSError:
        pass
    cut = now - days * 86400
    n = kept = 0
    for sub in ("compile", "difftest"):
        top = os.path.join(root, sub)
        if not os.path.isdir(top):
            continue
        for d in os.scandir(top):
            if not d.is_dir():
                continue
            for e in os.scandir(d.path):
                try:
                    if e.stat().st_mtime < cut:
                        os.remove(e.path)
                        n += 1
                    else:
                        kept += 1
                except OSError:
                    pass
    open(stamp, "w").close()
    print(f"  cache: {n} entries unused for {days:g} days dropped, {kept} kept", flush=True)


# Where a toolchain's or the system's library sources are (the C library,
# the compiler's runtime): a function whose debug information places it
# there is library code linked in, not the program's.
LIBRARY_SOURCES = re.compile(
    r"^(minkernel|onecore|vccrt|avcore|shared)[\\/]|[\\/]_work[\\/]\d+[\\/]s[\\/]src[\\/]vctools"
    r"|windows kits|microsoft visual studio|[\\/]vc[\\/]tools[\\/]msvc"
    r"|^/usr/(include|lib|src)/|^\.\./sysdeps/|^\./(csu|stdlib|string)/|[\\/](glibc|libgcc|libstdc\+\+-v3|mingw-w64-crt)[\\/]",
    re.I)
# Code a compiler makes for a function (MSVC's funclets: catch and
# `__finally` blocks, `__except` filters, unwinding).
GENERATED = re.compile(r"\$(catch|filt|fin|dtor)\$|catch\$\d|unwindfunclet\$|__ehhandler\$|`.*'::`\d+'::(catch|dtor)\$")


def readability_of(db, copy, objs):
    """`readability.measure`'s counts for a binary's functions, packed, by
    address (hex): {"readable": {...}, "compilable": {...}}."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import readability
    out = {"readable": {}, "compilable": {}}
    try:
        # (By path: the copies of a program for each architecture share its
        # name.)
        # (Only the decompiled code, threaded: `cache --fill` alone made
        # the disassembly too, one function at a time, and reported every
        # binary; MSVC's run took twice as long, change 519.)
        run([RSO, "db", db, "cache", "--fill", "--decompiled", copy])
        out["readable"] = {a: readability.pack(m) for a, m in
                           readability.readable(db, copy).items()}
    except (OSError, sqlite3.Error, ValueError):
        pass
    try:
        man = json.load(open(os.path.join(objs, "manifest.json")))
        for f in man.get("functions", []):
            src = f.get("source")
            if not src or not os.path.exists(os.path.join(objs, src)):
                continue
            unit = open(os.path.join(objs, src), errors="replace").read()
            body = readability.definition(unit, f.get("cname") or f.get("name") or "")
            if body:
                out["compilable"][f"{f['address']:x}"] = readability.pack(readability.measure(body))
    except (OSError, ValueError):
        pass
    return out


def origin(name, source):
    """A function's origin: p the program's own, l library code linked in,
    g made by the compiler (a funclet)."""
    if GENERATED.search(name or ""):
        return "g"
    if source:
        return "l" if LIBRARY_SOURCES.search(source.replace("\\", "/").lstrip()) or LIBRARY_SOURCES.search(source) else "p"
    # (No source: what the compiler makes for a class, `??_G`, `??_E`, a
    # `[thunk]`, is the program's; the rest the libraries'.)
    return "p" if (name or "").startswith(("??_G", "??_E", "[thunk]")) else "l"


def compiled_map(v):
    """Each function recompile tried, by address: whether its C compiled
    ("y", "n"; change 854, so headline.py counts compiling by origin: with
    a PDB most of what doesn't compile is the C runtime's, the program's
    own 99.7%)."""
    return {f["address"]: ("n" if f.get("compiled") is False else "y")
            for f in v.get("results", []) if f.get("decompiled") is not False and "address" in f}


def origins(db, built):
    """Each binary's functions' origins by address (hex), from the
    project's debug information."""
    out = {}
    try:
        con = sqlite3.connect(db)
        paths = {os.path.normcase(os.path.abspath(p or "")): i for i, p in con.execute("SELECT id, path FROM binaries")}
        for c, p, e, _ in built:
            bid = paths.get(os.path.normcase(os.path.abspath(e)))
            if bid is None:
                continue
            out[f"{c}/{p}"] = {f"{a:x}": origin(n, sf) for a, n, sf in con.execute(
                "SELECT address, name, source_file FROM functions WHERE binary_id = ? AND import_name IS NULL", (bid,))}
        con.close()
    except sqlite3.Error:
        pass
    return out


def readable_check(db, d, c, objs, compiled, server):
    """The readable view recompiled and run side by side too (change 548;
    `--readable-check`; the per-change check on the stand-ins since 537):
    of the functions whose compiled view agrees, those whose readable view
    differs. The readable view is what a person reads; a difference there
    is a wrong reading even where the compiled view is right."""
    ro = objs + "-readable"
    env = dict(os.environ, KIRE_RECOMPILE_READABLE="1", KIRE_GLOBAL_NAMES_OFF="1")
    step(f"recompiling the readable view of {c}/{os.path.basename(objs)}")
    if is_msvc(c):
        env.update(server.env())
        r = run([RSO, "db", db, "recompile", d, "--json", "--server", server.url, "--objects", ro], env=env)
    else:
        r = run([RSO, "db", db, "recompile", d, "--json", "--objects", ro], env=env)
    if r.returncode != 0:
        return {"error": r.stderr[-500:]}
    dj = os.path.join(ro, "difftest.json")
    step(f"running the readable view of {c}/{os.path.basename(objs)} side by side (difftest)")
    dr = run([sys.executable, DIFFTEST, ro, "--seed", str(SEED), "--json", dj, "--quiet", "--jobs", str(JOBS),
              "--trials", "8", "--sample", "1500"])
    if dr.returncode != 0 or not os.path.exists(dj):
        return {"error": (dr.stderr or dr.stdout)[-500:]}
    dt = json.load(open(dj))
    agreeing = [a for a, v in compiled.items() if v == "a"]
    by = {f"{f['address']:x}": f for f in dt.get("results", [])}
    differ = [a for a in agreeing if by.get(a, {}).get("verdict") == "differs"]
    # (Each one's two units kept in the repository's target/, to read
    # beside each other: the corpus's objects stay in its own folder, out
    # of reach of a session that only sees the repository.)
    if differ:
        # (Under the copies' folder's name: the stripped and symbols-only
        # copies apart.)
        kind = os.path.basename(os.path.dirname(os.path.dirname(os.path.dirname(objs))))
        keep = os.path.join(ROOT, "target", "readable-differs", kind, c, os.path.basename(objs))
        shutil.rmtree(keep, ignore_errors=True)
        for view, src in (("c", objs), ("r", ro)):
            try:
                man = json.load(open(os.path.join(src, "manifest.json")))
            except (OSError, ValueError):
                continue
            os.makedirs(os.path.join(keep, view), exist_ok=True)
            for f in man.get("functions", []):
                if f"{f['address']:x}" in differ and f.get("source"):
                    try:
                        shutil.copy(os.path.join(src, f["source"]), os.path.join(keep, view, f["source"]))
                    except OSError:
                        pass
        with open(os.path.join(keep, "differs.txt"), "w") as fh:
            for a in differ:
                fh.write(f"{a}\t{by[a]['name']}\t{by[a]['detail'][:300]}\n")
    return {"agreeing": len(agreeing), "differ": len(differ),
            "differs": [f"{by[a]['name'] or a}: {by[a]['detail'][:200]}" for a in differ][:100]}


def solver_step(db, binary, objs, verd):
    """`kire db same --recompiled`: an SMT solver's verdict on each
    function difftest gave no verdict for (x86-64 ELF), as a second
    judge (NEXT's item 1). Counts (same, differ, unknown, not handled)
    and the functions it tells apart (with --solver; change 602)."""
    import concurrent.futures
    todo = [a for a, v in verd.items() if v == "i"]

    def one(a):
        # (A wall-clock limit too: the symbolic run before the solver can
        # take long on a big function; the first full --solver run sat on
        # gcc BusyBox for over 20 minutes.)
        try:
            r = run([RSO, "db", db, "same", binary, "0x" + a, "--recompiled", objs, "--json", "--timeout", "20",
                     "--rounds", "8"], timeout=60)
        except subprocess.TimeoutExpired:
            return a, "unknown", ["over 60 s"]
        if r.returncode != 0:
            return a, "not handled", (r.stderr or r.stdout).strip().splitlines()[-1:] or [""]
        try:
            j = json.loads(r.stdout)
        except ValueError:
            return a, "not handled", [r.stdout[:200]]
        return a, j.get("verdict", "unknown"), [("bounded" if j.get("bounded") else "")]
    counts = Counter()
    differ = []
    reasons = Counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as ex:
        for a, v, why in ex.map(one, todo):
            counts[v] += 1
            if v == "differ":
                differ.append(a)
            if v == "not handled":
                reasons[re.sub(r"0x[0-9a-f]+", "N", (why[0] if why else ""))[:100]] += 1
    return {"asked": len(todo), "counts": dict(counts), "differ": differ[:100], "why_not": dict(reasons.most_common(10))}


def verdicts(d):
    """Each function difftest ran or tried, by address (hex): its verdict's
    first letter (a agrees, d differs, i inconclusive, s skipped). Two runs
    compared on the functions both their samples hold (headline.py): more
    functions compiling moves others out of the 1,500-function sample
    (c466 -> c467: 78 fewer behaving the same, none of them worse)."""
    # (Kept as assembly, `asm`: k, not a for agrees.)
    return {f"{f['address']:x}": ("k" if f["verdict"] == "asm" else f["verdict"][0]) for f in d.get("results", [])}


def types_of(functions):
    """Parameters', results' and stack locals' types and names over
    check-decompiler's functions (their scores)."""
    a = defaultdict(int)
    for f in functions:
        s = f.get("scores") or f
        t = s.get("param_types")
        if t:
            for i, x in enumerate(("pt_same", "pt_close", "pt_kind", "pt_all")):
                a[x] += t[i]
        nm = s.get("param_names")
        if nm:
            a["pn_named"] += nm[0]
            a["pn_all"] += nm[1]
        # (Named at all, not `a2` or `var_18`: change 931.)
        na = s.get("param_names_any")
        if na:
            a["pa_own"] += na[0]
            a["pa_all"] += na[1]
        la = s.get("locals_named_any")
        if la:
            a["la_own"] += la[0]
            a["la_all"] += la[1]
        r = s.get("ret_type")
        if r is not None:
            a["rt_all"] += 1
            a["rt_same"] += r == 3
            a["rt_close"] += r == 2
        lc = s.get("locals")
        if lc:
            for i, x in enumerate(("lc_all", "lc_slot", "lc_same", "lc_close", "lc_named")):
                a[x] += lc[i]
    q = lambda x, y: a[x] / a[y] if a[y] else None
    return {
        "param_type_same": q("pt_same", "pt_all"),
        "param_type_close": q("pt_close", "pt_all"),
        "param_type_kind": q("pt_kind", "pt_all"),
        "param_names": q("pn_named", "pn_all"),
        "param_names_any": q("pa_own", "pa_all"),
        "ret_type_same": q("rt_same", "rt_all"),
        "ret_type_close": q("rt_close", "rt_all"),
        "locals": a["lc_all"],
        "locals_at_slot": q("lc_slot", "lc_all"),
        "locals_type_same": q("lc_same", "lc_all"),
        "locals_type_close": q("lc_close", "lc_all"),
        "locals_named": q("lc_named", "lc_all"),
        "locals_named_any": q("la_own", "la_all"),
    }


def names_and_types(db, copy, built, cfg, prog, sdir):
    """`types_of` for a stripped (or symbols-only) copy: its decompiled
    code written as a dump (`export-dump`) and scored by check-decompiler
    on the corpus's project, where the program has its debug information."""
    orig = next(((e, s) for c, p, e, s in built if c == cfg and p == prog), None)
    if orig is None:
        return None
    main_db = os.path.join(os.path.dirname(sdir), "corpus.db")
    dump = os.path.join(sdir, "dumps", f"{cfg}-{prog}.jsonl")
    os.makedirs(os.path.dirname(dump), exist_ok=True)
    # (Written by the copy's recompile, change 561; made here only when
    # it isn't there.)
    if not os.path.exists(dump):
        r = run([RSO, "db", db, "export-dump", copy, "-o", dump])
        if r.returncode != 0:
            return {"error": r.stderr[-300:]}
    r = run([RSO, "db", main_db, "check-decompiler", os.path.abspath(orig[0]), "--json", "-I", orig[1],
             "--external", dump])
    if r.returncode != 0:
        return {"error": r.stderr[-300:]}
    try:
        return types_of(json.loads(r.stdout)[0]["functions"])
    except (ValueError, IndexError, KeyError) as e:
        return {"error": str(e)}


def summarize(res):
    per = defaultdict(lambda: {"functions": 0, "failed": 0, "score": 0.0, "sig": [], "typed": [], "asm": 0, "goto": 0,
                               "sp": [0, 0], "fields": [0, 0]})
    for key, s in res["functions"].items():
        b = key.split(":")[0]
        p = per[b]
        p["functions"] += 1
        if "score" not in s:
            p["failed"] += 1
            continue
        p["score"] += s["score"]
        if s.get("signature_score") is not None:
            p["sig"].append(s["signature_score"])
        if s.get("typed_score") is not None:
            p["typed"].append(s["typed_score"])
        p["asm"] += 1 if s.get("asm") else 0
        p["goto"] += 1 if s.get("gotos") else 0
        if s.get("struct_params"):
            p["sp"][0] += s["struct_params"][0]
            p["sp"][1] += s["struct_params"][1]
        p["fields"][0] += s.get("fields_named", 0)
        p["fields"][1] += s.get("fields_raw", 0)
    out = {}
    for b, info in res["binaries"].items():
        p = per.get(b, {"functions": 0, "failed": 0, "score": 0.0, "sig": [], "typed": [], "asm": 0, "goto": 0,
                        "sp": [0, 0], "fields": [0, 0]})
        n = max(1, p["functions"] - p["failed"])
        mean = lambda xs: round(sum(xs) / len(xs), 4) if xs else None
        out[b] = {
            "symbols": info["symbols"],
            "found": info["found"],
            "extra": info["extra"],
            "recall": round(info["found"] / max(1, info["symbols"]), 4),
            "scored": p["functions"],
            "failed": p["failed"],
            "score": round(p["score"] / n, 4) if p["functions"] else None,
            "signature": mean(p["sig"]),
            "typed": mean(p["typed"]),
            "asm": p["asm"],
            "goto": p["goto"],
            # Types without debug information: struct pointer parameters
            # declared as such, and members accessed by name.
            "struct_params": round(p["sp"][0] / p["sp"][1], 4) if p["sp"][1] else None,
            "struct_params_n": p["sp"][1],
            "fields": round(p["fields"][0] / sum(p["fields"]), 4) if sum(p["fields"]) else None,
        }
    return out


def pct(x):
    return "   -  " if x is None else f"{100 * x:5.1f}%"


def run_bytecode(a):
    """`--bytecode`: tools/corpus/bytecode.py with this run's kire and
    cores, its sources and builds in OUT/bytecode, its results in
    target/bytecode-result.json (where the device's corpus task leaves
    them). Its exit status."""
    if IS_WINDOWS:
        return "--bytecode is for Linux or WSL (Lua's tests run in Lua's VM there, WebAssembly under wasmtime)"
    if not os.path.exists(RSO):
        return f"no {RSO}: build it first (cargo build --release)"
    out = os.path.join(os.path.abspath(a.out), "bytecode")
    os.makedirs(out, exist_ok=True)
    jobs = max(1, (os.cpu_count() or 2) - max(0, a.spare_cores))
    cmd = [sys.executable, "-u", os.path.join(HERE, "bytecode.py"), "--out", out,
           "--json", os.path.join(ROOT, "target", "bytecode-result.json"), "--jobs", str(jobs)]
    if a.only:
        cmd += ["--only", a.only]
    env = dict(os.environ, KIRE=os.path.abspath(RSO))
    for name in a.switch:
        if not re.fullmatch(r"KIRE_[A-Z0-9_]+", name):
            return f"--switch {name}: not a switch's name (KIRE_...)"
        env[name] = "1"
    print(" ".join(cmd), flush=True)
    return subprocess.call(cmd, env=env)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=os.path.join(HERE, "out"), help="where to fetch and build (default tools/corpus/out)")
    ap.add_argument("--only", help="comma-separated program names")
    ap.add_argument("--holdout", action="store_true",
                    help="the hold-out set instead (jq, zstd, nginx, jsoncpp, for x86-64 and AArch64, and fd): only measured, its own baseline holdout.json")
    ap.add_argument("--visit", metavar="NAME", choices=[p["name"] for p in VISITS],
                    help="one of the programs visited instead (visit-NAME.json; the first run's beside it, -first)")
    ap.add_argument("--no-rust", action="store_true", help="skip the Rust programs")
    ap.add_argument("--no-windows", action="store_true", help="skip the Windows programs (SDL's MSVC release)")
    ap.add_argument("--save", action="store_true", help="save the results as baseline.json")
    ap.add_argument("--worst", type=int, default=10, help="list the N worst functions")
    ap.add_argument("--no-recompile", action="store_true", help="skip recompiling the decompiled code")
    ap.add_argument("--msvc", action="store_true",
                    help="(Windows) build with MSVC, take SDL's release, recompile with MSVC through a compile server")
    ap.add_argument("--stripped", action="store_true",
                    help="also decompile, recompile and run side by side every configuration stripped "
                         "(no symbols, no debug information; MSVC's without their PDB)")
    ap.add_argument("--symbols-only", action="store_true",
                    help="also the programs (not MSVC's) with only the debug information stripped (strip "
                         "--strip-debug: a default build, the functions' names kept, no types)")
    ap.add_argument("--readable-check", action="store_true",
                    help="(with --stripped) also recompile the stripped copies' readable view and run it side by side: "
                         "the functions whose compiled view agrees and readable view differs")
    ap.add_argument("--solver", action="store_true",
                    help="the stripped and symbols-only copies' functions difftest gives no verdict for: also asked of an SMT "
                         "solver (`kire db same --recompiled`; gcc and clang x86-64)")
    ap.add_argument("--no-difftest", action="store_true",
                    help="don't run the functions and their recompiled code side by side (tools/difftest)")
    ap.add_argument("--seed", type=int, default=1, metavar="N",
                    help="other random inputs for the functions run side by side: what agrees only on "
                         "the usual ones shows; compare with a run of the same N (default 1)")
    ap.add_argument("--spare-cores", type=int, default=2,
                    help="cores left to the rest of the computer (default 2): fewer jobs at once")
    ap.add_argument("--compile-config", help="(--msvc) tools/compile-mcp's settings file, to find MSVC as it does")
    ap.add_argument("--pairs", action="store_true",
                    help="only `db diff` on real release pairs (older releases built the same way, against the "
                         "corpus's): the sure pairs' precision and recall against the symbols; OUT/pairs.json")
    ap.add_argument("--switch", action="append", default=[], metavar="NAME",
                    help="turn a switch on (an KIRE_ environment variable, docs/switches.md) for every "
                         "kire run: which change a difference comes from; again for more")
    ap.add_argument("--cache-days", type=float, default=14,
                    help="drop cached compiles and verdicts not used for this many days (once a day; 0: never)")
    ap.add_argument("--no-cache", action="store_true",
                    help="compile every function's decompiled C and run it side by side again, not taking what "
                         "an earlier run kept for the same C (OUT/cache)")
    ap.add_argument("--bytecode", action="store_true",
                    help="only the Lua bytecode and WebAssembly measures (tools/corpus/bytecode.py, Linux): "
                         "OUT/bytecode, every file's results in target/bytecode-result.json")
    a = ap.parse_args()
    if a.bytecode:
        sys.exit(run_bytecode(a))
    global READABLE_CHECK, SOLVER, SEED
    SEED = a.seed
    READABLE_CHECK = a.readable_check
    SOLVER = a.solver
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass
    for name in a.switch:
        if not re.fullmatch(r"KIRE_[A-Z0-9_]+", name):
            sys.exit(f"--switch {name}: not a switch's name (KIRE_...)")
        os.environ[name] = "1"
        print(f"switch on: {name}", flush=True)
    global JOBS
    JOBS = max(1, (os.cpu_count() or 2) - max(0, a.spare_cores))
    os.environ["KIRE_THREADS"] = str(JOBS)
    print(f"{JOBS} jobs at once ({os.cpu_count()} cores, {a.spare_cores} left spare)", flush=True)
    if a.msvc and not IS_WINDOWS:
        sys.exit("--msvc is for Windows (MSVC runs there)")
    if not os.path.exists(RSO):
        sys.exit(f"no {RSO}: build it first (cargo build --release)")
    # (Said before hours of work, not left out without a word.)
    if not a.no_recompile and not a.no_difftest and not has_unicorn():
        sys.exit(f"{sys.executable} has no unicorn or pyelftools, which run the functions side by side "
                 f"({missing_modules()}). For this Python: \"{sys.executable}\" -m pip install unicorn "
                 "pyelftools; --no-difftest to measure without")
    progs = [p for p in ([v for v in VISITS if v["name"] == a.visit] if a.visit else HOLDOUT if a.holdout else PROGRAMS) if not a.only or p["name"] in a.only.split(",")]
    # (Absolute: compilers run elsewhere, MSVC's from the compile
    # server's own folder, are given the sources by this path.)
    a.out = os.path.abspath(a.out)
    os.makedirs(a.out, exist_ok=True)
    # What a function's decompiled C compiled to, and its verdict side by
    # side, kept by what decides them (the C and the compiler; the object,
    # the binary, difftest itself): a run after a change most functions
    # don't see compiles and runs only those it changed. (Delete OUT/cache
    # to start over; it grows with every change measured.)
    if not a.no_cache:
        os.environ.setdefault("KIRE_COMPILE_CACHE", os.path.join(a.out, "cache", "compile"))
        os.environ.setdefault("KIRE_DIFFTEST_CACHE", os.path.join(a.out, "cache", "difftest"))
        prune_cache(os.path.join(a.out, "cache"), a.cache_days)
    if a.pairs:
        print("Release pairs (db diff: the older release's names carried to the newer stripped, against its symbols)",
              flush=True)
        pr = measure_pairs(a.out, PROGRAMS)
        json.dump(pr, open(os.path.join(a.out, "pairs.json"), "w"), indent=1)
        print(f"  {'pair':<44} {'sure prec':>9} {'recall':>7} {'all prec':>8} {'recall':>7} {'matchable':>9}")
        for k, v in pr.items():
            if v.get("error"):
                print(f"  {k:<44} {v['error'][:70]}")
                continue
            print(f"  {k:<44} {pct(v['sure_precision']):>9} {pct(v['sure_recall']):>7} {pct(v['precision']):>8} "
                  f"{pct(v['recall']):>7} {v['possible']:>9}")
        return
    print("Building...", flush=True)
    if a.msvc:
        progs = [p for p in progs if p.get("msvc") or p.get("prebuilt")]
        built = build_msvc(progs, a.out, a.compile_config)
    else:
        built = build(progs, a.out, not a.no_rust, not a.no_windows)
    print("Measuring...", flush=True)
    server = None
    if a.msvc and not a.no_recompile:
        server = CompileServer(a.out, JOBS, a.compile_config)
    try:
        res = measure(built, a.out, not a.no_recompile, server, not a.no_difftest and has_unicorn(), a.stripped,
                      a.symbols_only)
    finally:
        if server:
            server.stop()
    summary = summarize(res)
    if a.visit:
        a.save = False
    base_path = os.path.join(a.out, f"visit-{a.visit}-first.json") if a.visit else \
        os.path.join(HERE, "holdout-msvc.json" if a.holdout and a.msvc else "holdout.json" if a.holdout else "baseline.json")
    base = json.load(open(base_path)) if os.path.exists(base_path) else {}
    bsum = base.get("summary", {})

    print(f"\nFinding functions (stripped) and decompiling (against the sources)")
    print(f"  {'binary':<22} {'symbols':>7} {'found':>7} {'recall':>7} {'extra':>6}  {'scored':>6} {'fail':>4} "
          f"{'score':>7} {'base':>7} {'sig':>7} {'typed':>7} {'asm':>4} {'goto':>4}  {'structs':>7} {'fields':>7}")
    tot = defaultdict(float)
    for b, s in sorted(summary.items()):
        old = bsum.get(b, {})
        print(f"  {b:<22} {s['symbols']:>7} {s['found']:>7} {pct(s['recall']):>7} {s['extra']:>6}  {s['scored']:>6} "
              f"{s['failed']:>4} {pct(s['score']):>7} {pct(old.get('score')):>7} {pct(s['signature']):>7} "
              f"{pct(s['typed']):>7} {s['asm']:>4} {s['goto']:>4}  {pct(s.get('struct_params')):>7} {pct(s.get('fields')):>7}")
        for k in ("symbols", "found", "scored", "failed"):
            tot[k] += s[k]
        if s["score"] is not None:
            tot["score_sum"] += s["score"] * (s["scored"] - s["failed"])
    n = max(1, tot["scored"] - tot["failed"])
    print(f"  {'all':<22} {int(tot['symbols']):>7} {int(tot['found']):>7} {pct(tot['found'] / max(1, tot['symbols'])):>7}"
          f" {'':>6}  {int(tot['scored']):>6} {int(tot['failed']):>4} {pct(tot['score_sum'] / n):>7}")
    # How the code reads, by the mechanisms behind it (not by any one
    # program): per 100 lines, gotos and casts; per function, variables;
    # flags the decompiler couldn't turn into comparisons, __asm lines.
    mech = mechanisms(res)
    res["mechanisms"] = mech
    bmech = base.get("mechanisms", {})
    print(f"\nHow the decompiled code reads (per 100 lines: gotos, casts; per function: lines, variables)")
    print(f"  {'binary':<22} {'lines/fn':>8} {'goto':>6} {'base':>6} {'casts':>6} {'base':>6} {'vars/fn':>7} {'base':>6} "
          f"{'flags':>6} {'asm':>5}  {'consts':>6} {'base':>6} {'strs':>6} {'base':>6} {'flow':>6} {'base':>6}")
    for b, m in sorted(mech.items()):
        o = bmech.get(b, {})
        f1 = lambda v: "-" if v is None else f"{v:.1f}"
        print(f"  {b:<22} {f1(m['lines_per_fn']):>8} {f1(m['gotos_per_100']):>6} {f1(o.get('gotos_per_100')):>6} "
              f"{f1(m['casts_per_100']):>6} {f1(o.get('casts_per_100')):>6} {f1(m['vars_per_fn']):>7} "
              f"{f1(o.get('vars_per_fn')):>6} {m['flags']:>6} {m['asm']:>5}  {pct(m.get('constants')):>6} "
              f"{pct(o.get('constants')):>6} {pct(m.get('strings')):>6} {pct(o.get('strings')):>6} "
              f"{pct(m.get('binary_flow')):>6} {pct(o.get('binary_flow')):>6}")
    if res.get("structs"):
        print(f"\nStructs recovered for parameters (without the debug information) against the source's"
              f" (each recovered struct against the real one it has most members of)")
        print(f"  {'binary':<22} {'params':>7} {'given':>6} {'structs':>7} {'real':>5} {'members':>7} {'base':>6} "
              f"{'found':>6} {'base':>6} {'width':>6} {'kind':>6} {'base':>6} {'size':>6} {'merged':>6} {'split':>5}")
        bst = base.get("structs", {})
        for b, t in sorted(res["structs"].items()):
            o = bst.get(b, {})
            ratio = lambda x, n: x / n if n else None
            prec = lambda x: ratio(x.get("found", 0), x.get("members", 0) - x.get("beyond", 0)) if x else None
            rec = lambda x: ratio(x.get("real_found", 0), x.get("real", 0)) if x else None
            kind = lambda x: ratio(x.get("kind", 0), x.get("found", 0)) if x else None
            print(f"  {b:<22} {t['params']:>7} {pct(ratio(t['params_with'], t['params'])):>6} {t['recovered']:>7} "
                  f"{t['real_structs']:>5} {pct(prec(t)):>7} {pct(prec(o)):>6} {pct(rec(t)):>6} {pct(rec(o)):>6} "
                  f"{pct(ratio(t['width'], t['found'])):>6} {pct(kind(t)):>6} {pct(kind(o)):>6} "
                  f"{pct(ratio(t['within'], t['recovered'])):>6} {t['merged_params']:>6} {t['split']:>5}")
        print(f"  (members: of the recovered members, those at a real member; found: of the real members, those "
              f"recovered;\n   size: recovered no bigger than the real struct; merged: parameters given another "
              f"struct's layout;\n   split: real structs more than one recovered struct stands for)")
        cls = {b: t["classes"] for b, t in sorted(res["structs"].items()) if (t.get("classes") or {}).get("real")}
        if cls:
            print(f"\nC++ classes recovered (without the debug information) against the source's: their vtables "
                  f"and bases")
            print(f"  {'binary':<22} {'real':>5} {'found':>6} {'base':>6} {'extra':>6} {'bases':>6} {'given':>6} "
                  f"{'right':>6}")
            for b, c in cls.items():
                o = (bst.get(b, {}) or {}).get("classes") or {}
                r = lambda x, n: x / n if n else None
                print(f"  {b:<22} {c['real']:>5} {pct(r(c['found'], c['real'])):>6} "
                      f"{pct(r(o.get('found', 0), o.get('real', 0))):>6} {c['extra']:>6} {c['with_base']:>6} "
                      f"{pct(r(c['based'], c['with_base'])):>6} {pct(r(c['base_right'], c['with_base'])):>6}")
            print(f"  (real: classes with a vtable of their own; found: those the decompiler made a class for; "
                  f"extra: classes\n   made for no real class's vtable; bases: classes with a base that has a "
                  f"vtable, given one, the right one)")
    if res.get("recompile"):
        print(f"\nRecompiled (each function's decompiled code, compiled as the binary was) and compared"
              f" (the functions with source)")
        print(f"  {'binary':<22} {'functions':>9} {'compiled':>8} {'score':>7} {'base':>7} {'exact':>7} {'any order':>9}")
        brec = base.get("recompile", {})
        tc = ts = 0
        for b, r in sorted(res["recompile"].items()):
            if "error" in r:
                print(f"  {b:<22} {r['error']}")
                continue
            # The program's own functions (with source), when known.
            q = r.get("source") or r
            ob = brec.get(b, {})
            ob = ob.get("source") or ob
            n, c = q["functions"] or 0, q["compared"] or 0
            print(f"  {b:<22} {n:>9} {pct(c / n if n else None):>8} {pct(q['score']):>7} "
                  f"{pct(ob.get('score')):>7} {pct(q['exact']):>7} {pct(q.get('unordered')):>9}")
            tc += c
            ts += (q["score"] or 0) * c
        if tc:
            print(f"  {'all':<22} {'':>9} {'':>8} {pct(ts / tc):>7}")
    dts = {b: r["difftest"] for b, r in sorted(res.get("recompile", {}).items()) if r.get("difftest")}
    if dts:
        print(f"\nRun side by side (tools/difftest: the binary's functions and their recompiled code, same inputs)")
        print(f"  {'binary':<22} {'run':>6} {'agree':>7} {'differ':>7} {'no verdict':>10} {'skipped':>8}")
        ta = tn = 0
        for b, d in dts.items():
            ag, df = d.get("agrees", 0), d.get("differs", 0)
            n = ag + df
            ta += ag
            tn += n
            print(f"  {b:<22} {n:>6} {pct(ag / n if n else None):>7} {df:>7} {d.get('inconclusive', 0):>10} "
                  f"{d.get('skipped', 0):>8}")
        if tn:
            print(f"  {'all':<22} {tn:>6} {pct(ta / tn):>7}")
    # The survey's measures, beside the papers' (their programs, not ours:
    # a placement, not a ranking).
    sv = survey(res)
    res["survey"] = sv
    bsv = base.get("survey", {})
    if sv:
        f1 = lambda v: "-" if v is None else f"{v:.1f}"
        f2 = lambda v: "-" if v is None else f"{v:.2f}"
        print(f"\nThe survey's measures (DecompileBench over all functions: Hex-Rays 58% / 42%, Ghidra 41% / 28%; "
              f"gotos a function, and those beyond the source's own (SAILR's count); types and names without prototypes)")
        print(f"  {'binary':<22} {'compiles':>8} {'behaves':>8} {'base':>6} {'goto/fn':>7} {'base':>5} {'+goto':>5} {'into':>5} {'cfg ed':>6} "
              f"{'own':>5} {'size':>5} {'param types same/close/kind':>27} {'names/any':>13} {'result same/close':>17} "
              f"{'locals slot/type~/named/any':>29}")
        for b, v in sorted(sv.items(), key=lambda x: (x[0] == "all", x[0])):
            o = bsv.get(b, {})
            types = f"{pct(v['param_type_same'])}/{pct(v['param_type_close'])}/{pct(v['param_type_kind'])}"
            res_t = f"{pct(v['ret_type_same'])}/{pct(v['ret_type_close'])}"
            print(f"  {b:<22} {pct(v['recompiles']):>8} {pct(v['behaves']):>8} {pct(o.get('behaves')):>6} "
                  f"{f2(v['gotos_per_fn']):>7} {f2(o.get('gotos_per_fn')):>5} {f2(v.get('extra_gotos_per_fn')):>5} {f2(v.get('gotos_into_per_fn')):>5} {f1(v['cfg_distance']):>6} "
                  f"{f1(v['cfg_distance_own']):>5} {f1(v['cfg_size_diff']):>5} {types:>27} "
                  f"{pct(v['param_names']) + '/' + pct(v.get('param_names_any')):>13} {res_t:>17} "
                  f"{pct(v.get('locals_at_slot')) + '/' + pct(v.get('locals_type_close')) + '/' + pct(v.get('locals_named')) + '/' + pct(v.get('locals_named_any')):>29}")
        print(f"  (cfg ed: the control-flow graph's edit distance to the source function's, an upper bound; own: "
              f"functions with no\n   control flow inlined from elsewhere; size: the graphs' sizes apart, which "
              f"the distance can't be below)")
    for which, title in (("stripped", "Stripped (no symbols, no debug information: the decompiler's own "
                                      "prototypes and structs), against the same programs with them"),
                         ("symbols_only", "Symbols only (strip --strip-debug: names and sizes, no types; the "
                                          "decompiler's own prototypes and structs), against the same programs "
                                          "with debug information")):
        st = {b: r for b, r in sorted(res.get(which, {}).items()) if isinstance(r, dict)}
        if st:
            print(f"\n{title}")
            print(f"  {'binary':<22} {'compiled':>8} {'base':>7} {'score':>7} {'base':>7} {'agree':>7} {'base':>7} "
                  f"{'run':>6}")
            full = res.get("recompile", {})
            sums = [0, 0, 0, 0]
            for b, r in st.items():
                if r.get("error"):
                    print(f"  {b:<22} {r['error'][:80]}")
                    continue
                f = full.get(b, {})
                comp = lambda x: (x.get("compared") or 0) / x["functions"] if x.get("functions") else None
                d, fd = r.get("difftest") or {}, f.get("difftest") or {}
                ag, n = d.get("agrees", 0), d.get("agrees", 0) + d.get("differs", 0)
                fag, fn = fd.get("agrees", 0), fd.get("agrees", 0) + fd.get("differs", 0)
                sums = [sums[0] + ag, sums[1] + n, sums[2] + fag, sums[3] + fn]
                print(f"  {b:<22} {pct(comp(r)):>8} {pct(comp(f)):>7} {pct(r.get('score')):>7} {pct(f.get('score')):>7} "
                      f"{pct(ag / n if n else None):>7} {pct(fag / fn if fn else None):>7} {n:>6}")
            if sums[1]:
                print(f"  {'all':<22} {'':>8} {'':>7} {'':>7} {'':>7} {pct(sums[0] / sums[1]):>7} "
                      f"{pct(sums[2] / sums[3] if sums[3] else None):>7} {sums[1]:>6}")
            print(f"  (base: with symbols and debug information; {res[which].get('seconds')} s)")
            ty = {b: r["types"] for b, r in st.items() if isinstance(r.get("types"), dict) and "error" not in r["types"]}
            if ty:
                print(f"\n  Names and types, against the program with its debug information (the copy's decompiled "
                      f"code scored by check-decompiler):")
                print(f"  {'binary':<22} {'param types same/close':>22} {'names/any':>13} {'result same/close':>17} "
                      f"{'locals':>6} {'at slot':>7} {'type~':>6} {'named/any':>13}")
                for b, v in ty.items():
                    print(f"  {b:<22} {pct(v['param_type_same']) + '/' + pct(v['param_type_close']):>22} "
                          f"{pct(v['param_names']) + '/' + pct(v.get('param_names_any')):>13} {pct(v['ret_type_same']) + '/' + pct(v['ret_type_close']):>17} "
                          f"{v['locals']:>6} {pct(v['locals_at_slot']):>7} {pct(v['locals_type_close']):>6} "
                          f"{pct(v['locals_named']) + '/' + pct(v.get('locals_named_any')):>13}")
            kc = {b: r["consts"] for b, r in st.items() if r.get("consts", {}).get("functions")}
            if kc:
                print("\nKnown constants (stripped: the functions found using AES's tables, SHA-2's numbers, CRC "
                      "tables..., against their symbols)")
                print(f"  {'binary':<22} {'functions':>9} {'right':>7}  algorithms")
                tf = tr = 0
                for b, k in kc.items():
                    tf += k["functions"]
                    tr += k["right"]
                    print(f"  {b:<22} {k['functions']:>9} {pct(k['right'] / k['functions']):>7}  {', '.join(k['algos'])}")
                    for w in k["wrong"][:5]:
                        print(f"      not: {w}")
                print(f"  {'all':<22} {tf:>9} {pct(tr / tf):>7}")
    print(f"\n  db add: {res.get('add_seconds')} s; check-decompiler: {res.get('check_seconds')} s; "
          f"recompile: {res.get('recompile_seconds')} s")
    for b, info in sorted(res["binaries"].items()):
        if not info["functions_ok"]:
            print(f"  --functions failed on {b}: {info['functions_error']}")
    for k in ("add_error", "check_error"):
        if res.get(k):
            print(f"  {k}: {res[k]}")

    if a.worst:
        scored = [(s["score"], k) for k, s in res["functions"].items() if "score" in s]
        scored.sort()
        print(f"\nWorst {a.worst} functions")
        for sc, k in scored[: a.worst]:
            print(f"  {pct(sc)}  {k}")
        rec = [(s["recompile_score"], k) for k, s in res["functions"].items() if s.get("recompile_score") is not None]
        if rec:
            rec.sort()
            print(f"\nWorst {a.worst} functions recompiled (the machine code of their decompiled code against the binary's)")
            for sc, k in rec[: a.worst]:
                print(f"  {pct(sc)}  {k}")
        failed = [k for k, s in res["functions"].items() if "score" not in s]
        if failed:
            print(f"\nFailed to decompile ({len(failed)})")
            for k in failed[:20]:
                print(f"  {k}: {res['functions'][k].get('failed')}")
    old_f = base.get("functions", {})
    if old_f:
        better = worse = 0
        changes = []
        for k, s in res["functions"].items():
            o = old_f.get(k)
            if o is None or "score" not in s or "score" not in o:
                continue
            d = s["score"] - o["score"]
            if d > 0.001:
                better += 1
            elif d < -0.001:
                worse += 1
                changes.append((d, k, o["score"], s["score"]))
        changes.sort()
        print(f"\nAgainst the baseline: {better} functions better, {worse} worse")
        for d, k, o, s in changes[:15]:
            print(f"  worse {pct(o)} -> {pct(s)}  {k}")
        # Recompiled: better and worse.
        rb = rw = 0
        rchanges = []
        for k, s in res["functions"].items():
            o = old_f.get(k, {}).get("recompile")
            n = s.get("recompile_score")
            if o is None or n is None:
                continue
            if n - o > 0.001:
                rb += 1
            elif n - o < -0.001:
                rw += 1
                rchanges.append((n - o, k, o, n))
        if rb or rw:
            rchanges.sort()
            print(f"\nRecompiled, against the baseline: {rb} functions better, {rw} worse")
            for d, k, o, n in rchanges[:15]:
                print(f"  worse {pct(o)} -> {pct(n)}  {k}")
    if res.get("recompile_errors"):
        errs = sorted(res["recompile_errors"].items(), key=lambda x: -x[1]["count"])
        print(f"\nWhy decompiled code doesn't compile (functions with each kind of error)")
        for k, e in errs[:15]:
            print(plain(f"  {e['count']:>5}  {k}"))
            print(plain(f"         e.g. {e['examples'][0]}"))
            if e.get("messages") and e["messages"][0]:
                print(plain(f"         {e['messages'][0][:200]}"))
    res["step_seconds"] = step_seconds(time.time())
    result = f"visit-{a.visit}.json" if a.visit else "holdout-result.json" if a.holdout else "result.json"
    with open(os.path.join(a.out, result), "w") as f:
        json.dump({"summary": summary, **res}, f, indent=1, sort_keys=True)
    # (Not a run whose builds all failed: nothing was measured.)
    if a.visit and res["functions"] and not (os.path.exists(base_path) and json.load(open(base_path)).get("functions")):
        shutil.copyfile(os.path.join(a.out, result), base_path)
    # (The hold-out's too where the repository is, beside the corpus's,
    # which the compile server's task copies: its measures, never its code.)
    if a.holdout and os.path.isdir(os.path.join(ROOT, "target")):
        # (copyfile: not the mode, which a Windows drive in WSL refuses.)
        # (MSVC's beside the others', not over them.)
        name = "holdout-msvc-result.json" if a.msvc else "holdout-result.json"
        shutil.copyfile(os.path.join(a.out, "holdout-result.json"), os.path.join(ROOT, "target", name))
    if a.visit and not IS_WINDOWS and os.path.isdir(os.path.join(ROOT, "target")):
        shutil.copyfile(os.path.join(a.out, result), os.path.join(ROOT, "target", result))
    if a.save:
        slim = {"summary": summary,
                "recompile": res.get("recompile", {}),
                "mechanisms": res.get("mechanisms", {}),
                "structs": res.get("structs", {}),
                "functions": {k: {"score": s["score"], **({"recompile": s["recompile_score"]}
                                                          if s.get("recompile_score") is not None else {})}
                              for k, s in res["functions"].items() if "score" in s},
                "kire": run([RSO, "--version"]).stdout.strip()}
        with open(base_path, "w") as f:
            json.dump(slim, f, indent=1, sort_keys=True)
        print(f"\nSaved {base_path}")


if __name__ == "__main__":
    main()
