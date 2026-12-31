#!/usr/bin/env python3
"""compile-mcp: compile C and C++ for an AI assistant, over MCP.

An MCP (Model Context Protocol) server that compiles source code it is
given and hands back the binaries, so an assistant can make test programs
for Kire (or anything else) on a machine with the right compilers:

- Linux (or any Unix): the system compilers on PATH, gcc and clang, and
  cross compilers (aarch64-linux-gnu-gcc, x86_64-w64-mingw32-gcc, ...);
- Windows: MSVC (cl.exe, link.exe) from a mounted EWDK ISO or a Visual
  Studio installation, for x64, x86 and ARM64, including kernel drivers;
  and gcc/clang on PATH.

Transports: Streamable HTTP (POST /mcp), the older HTTP+SSE transport
(GET /sse, POST /messages) and stdio. `connect` is a stdio-to-HTTP bridge
for AI apps that can only start local commands.

Only the Python standard library is used (Python 3.8 or newer).

    python3 compile_mcp.py serve --host 0.0.0.0 --port 8765 --token-file token.txt
    python3 compile_mcp.py toolchains
    python3 compile_mcp.py install cursor --url http://buildbox:8765 --token-file token.txt

See README.md next to this file.
"""

from __future__ import annotations

import argparse
import base64
import glob
import hashlib
import hmac
import json
import os
import platform
import posixpath
import queue
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "0.1.0"
SERVER_NAME = "compile-mcp"
# Newest first; an unknown version asked for gets the newest.
PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
IS_WINDOWS = os.name == "nt"


def log(msg):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), msg), file=sys.stderr, flush=True)


class UserError(Exception):
    """A bad request: reported to the client, not logged as a crash."""


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DEFAULTS = {
    "host": "127.0.0.1",
    "port": 8765,
    "token": None,
    "token_file": None,
    "no_auth": False,
    "work_dir": None,
    "keep_hours": 24.0,
    "keep_builds": 200,
    "jobs": 2,
    "timeout": 120,
    "inline_kb": 64,
    "max_read_kb": 1024,
    "allow_run": False,
    "allow_any_flags": False,
    "ewdk": [],
    "no_msvc": False,
    "public_url": None,
    "allowed_origins": [],
    "tls_cert": None,
    "tls_key": None,
    "path": [],
    "toolchains": [],
    "tasks": {},
    # Folders a compile may read its sources from in place (`source_root`)
    # and copy its outputs to (`copy_outputs_to`; default: source_roots).
    "source_roots": [],
    "output_roots": [],
    # Windows: don't offer gcc, clang and cross compilers inside WSL.
    "no_wsl": False,
}


def default_work_dir():
    if IS_WINDOWS:
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, "compile-mcp")
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "compile-mcp")


def load_config(path, overrides):
    """DEFAULTS, then the JSON file `path`, then `overrides` (not None)."""
    cfg = dict(DEFAULTS)
    if path:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        unknown = sorted(set(data) - set(DEFAULTS))
        if unknown:
            raise UserError("%s: unknown settings: %s" % (path, ", ".join(unknown)))
        cfg.update(data)
    for k, v in overrides.items():
        if v is not None and v != [] and v is not False:
            cfg[k] = v
    if isinstance(cfg["ewdk"], str):
        cfg["ewdk"] = [cfg["ewdk"]]
    if not cfg["work_dir"]:
        cfg["work_dir"] = default_work_dir()
    if isinstance(cfg["tasks"], str):
        # (A file of their own: {name: {"command": [...], ...}}.)
        with open(os.path.expanduser(cfg["tasks"]), encoding="utf-8") as f:
            cfg["tasks"] = json.load(f)
    if not isinstance(cfg["tasks"], dict):
        raise UserError("tasks: a JSON object of named commands, or a file of one")
    cfg["token"] = resolve_token(cfg)
    return cfg


def resolve_token(cfg):
    if cfg.get("token"):
        return cfg["token"]
    if cfg.get("token_file"):
        with open(os.path.expanduser(cfg["token_file"]), encoding="utf-8") as f:
            t = f.read().strip()
        if not t:
            raise UserError("%s is empty" % cfg["token_file"])
        return t
    return os.environ.get("COMPILE_MCP_TOKEN") or None


def is_loopback(host):
    return host in ("127.0.0.1", "::1", "localhost") or host.startswith("127.")


# ---------------------------------------------------------------------------
# Running programs
# ---------------------------------------------------------------------------


def decode(b):
    if b is None:
        return ""
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        # cl.exe writes in the console code page.
        return b.decode("mbcs" if IS_WINDOWS else "latin-1", errors="replace")


def clip(text, limit):
    if len(text) <= limit:
        return text
    return text[:limit] + "\n... (%d more characters)" % (len(text) - limit)


def run(argv, cwd=None, env=None, timeout=60, stdin=None):
    """(exit code, output) of a program; output is stdout and stderr."""
    try:
        p = subprocess.run(
            argv,
            cwd=cwd,
            env=env,
            input=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
    except FileNotFoundError:
        return 127, "%s: not found" % argv[0]
    except subprocess.TimeoutExpired as e:
        return -1, decode(e.output) + "\n(stopped after %s seconds)" % timeout
    except OSError as e:
        return 126, "%s: %s" % (argv[0], e)
    return p.returncode, decode(p.stdout)


def which_in(name, dirs):
    for d in dirs:
        for n in (name, name + ".exe") if IS_WINDOWS else (name,):
            p = os.path.join(d, n)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                return p
    return None


# ---------------------------------------------------------------------------
# Toolchains
# ---------------------------------------------------------------------------

KINDS = ("exe", "shared", "object", "static", "asm", "preprocess")
MSVC_ARCHES = ("x64", "x86", "arm64")


class Toolchain:
    """A compiler: `gcc` and `clang` style drivers, or MSVC (`cl.exe`)."""

    def __init__(self, id, family, cc, cxx=None, target="", version="", origin=""):
        self.id = id
        self.family = family  # "gcc", "clang", "msvc", "clang-cl"
        self.cc = cc
        self.cxx = cxx
        self.target = target
        self.version = version
        self.origin = origin
        self.ar = None
        # MSVC: arch -> {"env", "bin", "km_include", "km_lib"}
        self.arches = {}
        # clang (or clang-cl) for Windows targets: the MSVC toolchain whose
        # headers, libraries and linker it uses.
        self.msvc = None

    @property
    def windows_target(self):
        return self.family in ("msvc", "clang-cl") or any(
            w in self.target for w in ("windows", "mingw", "cygwin")
        )

    def kinds(self):
        k = list(KINDS)
        if self.family in ("msvc", "clang-cl"):
            k.append("driver")
        return k

    def info(self):
        d = {
            "id": self.id,
            "family": self.family,
            "target": self.target,
            "version": self.version,
            "languages": ["c", "c++"] if (self.cxx or self.family != "gcc") else ["c"],
            "outputs": self.kinds(),
            "c_compiler": self.cc,
        }
        if self.cxx:
            d["cxx_compiler"] = self.cxx
        if self.arches:
            d["arches"] = list(self.arches)
        elif self.msvc:
            d["arches"] = list(self.msvc.arches)
        if self.origin:
            d["from"] = self.origin
        return d


# `gcc`, `clang-18`, `aarch64-linux-gnu-gcc`, `x86_64-w64-mingw32-gcc-13`, but
# not `gcc-ar`, `clang-format` or `clang-cl`.
CC_RE = re.compile(
    r"^(?:(?P<prefix>[A-Za-z0-9_.]+(?:-[A-Za-z0-9_.]+)*)-)?(?P<kind>gcc|clang)(?P<ver>-\d+(?:\.\d+)*)?(?:\.exe)?$",
    re.I,
)
NOT_PREFIXES = {"c89", "c99"}


def find_unix_toolchains(dirs):
    """gcc and clang style compilers in `dirs`, one per real file."""
    seen = {}
    for d in dirs:
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for name in names:
            m = CC_RE.match(name)
            if not m or (m.group("prefix") or "").lower() in NOT_PREFIXES:
                continue
            path = os.path.join(d, name)
            if not (os.path.isfile(path) and os.access(path, os.X_OK)):
                continue
            real = os.path.realpath(path)
            ident = name[:-4] if name.lower().endswith(".exe") else name
            old = seen.get(real)
            # The shortest name wins (`gcc` over `x86_64-linux-gnu-gcc-13`).
            if old and len(old[0]) <= len(ident):
                continue
            seen[real] = (ident, path, m)
    out = []
    for ident, path, m in seen.values():
        kind = m.group("kind").lower()
        d = os.path.dirname(path)
        base = os.path.basename(path)
        cxx_name = re.sub(r"(?i)gcc", "g++", base) if kind == "gcc" else re.sub(
            r"(?i)clang", "clang++", base, count=1
        )
        cxx = os.path.join(d, cxx_name)
        if not os.path.isfile(cxx):
            cxx = path if kind == "clang" else None
        code, target = run([path, "-dumpmachine"], timeout=15)
        if code != 0:
            continue
        _, ver = run([path, "--version"], timeout=15)
        tc = Toolchain(ident, kind, path, cxx, target.strip(), ver.strip().splitlines()[0] if ver.strip() else "")
        prefix = m.group("prefix")
        cands = []
        if prefix:
            cands += [prefix + "-ar", prefix + "-gcc-ar"]
        if kind == "clang":
            cands += ["llvm-ar" + (m.group("ver") or ""), "llvm-ar"]
        else:
            cands += ["gcc-ar" + (m.group("ver") or "")]
        cands.append("ar")
        for c in cands:
            p = which_in(c, [d]) or shutil.which(c)
            if p:
                tc.ar = p
                break
        out.append(tc)
    out.sort(key=lambda t: (t.family != "gcc", len(t.id), t.id))
    # The same compiler under two names (x86_64-w64-mingw32-gcc and
    # x86_64-w64-mingw32-gcc-13): the shorter name.
    unique, seen_ver = [], set()
    for t in out:
        key = (t.family, t.target, t.version.partition(" ")[2])
        if t.version and key in seen_ver:
            continue
        seen_ver.add(key)
        unique.append(t)
    return unique


def to_wsl(path, mount="/mnt/"):
    """A Windows path as WSL sees it: C:\\x\\y -> /mnt/c/x/y."""
    if not path:
        return path
    m = re.match(r"^([A-Za-z]):[\\/]?(.*)$", path)
    if not m:
        return path.replace("\\", "/")
    return mount.rstrip("/") + "/" + m.group(1).lower() + ("/" + m.group(2).replace("\\", "/") if m.group(2) else "")


def wsl_toolchains(wsl, runner=None):
    """gcc and clang style compilers inside WSL (Windows), run through
    `wsl.exe -e`: one per real file, the shortest name, as on Unix."""
    runner = runner or run
    script = (
        'IFS=:; for d in $PATH; do ls -1 "$d" 2>/dev/null; done | sort -u | while read n; do '
        'case "$n" in *gcc|*gcc-[0-9]*|*clang|*clang-[0-9]*) p=$(command -v "$n") || continue; '
        'm=$("$n" -dumpmachine 2>/dev/null) || continue; '
        'printf "%s\\t%s\\t%s\\n" "$n" "$(readlink -f "$p")" "$m";; esac; done'
    )
    code, out = runner([wsl, "-e", "sh", "-c", script], timeout=120)
    if code != 0:
        return []
    rows = [l.split("\t") for l in out.splitlines() if l.count("\t") == 2]
    names = {r[0] for r in rows}
    seen = {}
    for name, real, target in rows:
        m = CC_RE.match(name)
        if not m or (m.group("prefix") or "").lower() in NOT_PREFIXES or name.endswith(".exe"):
            continue
        old = seen.get(real)
        if old and len(old[0]) <= len(name):
            continue
        seen[real] = (name, m, target.strip())
    out_tcs = []
    for name, m, target in seen.values():
        kind = m.group("kind").lower()
        cxx = re.sub("gcc", "g++", name) if kind == "gcc" else re.sub("clang", "clang++", name, count=1)
        if cxx not in names:
            cxx = name if kind == "clang" else None
        _, ver = runner([wsl, "-e", name, "--version"], timeout=30)
        tc = Toolchain("wsl-" + name, kind, name, cxx, target, (ver.strip().splitlines() or [""])[0] + " (WSL)", "WSL")
        tc.wsl = wsl
        prefix = m.group("prefix")
        for c in ([prefix + "-ar"] if prefix else []) + (["llvm-ar"] if kind == "clang" else []) + ["ar"]:
            if c in names or c == "ar":
                tc.ar = c
                break
        out_tcs.append(tc)
    out_tcs.sort(key=lambda t: (t.family != "gcc", len(t.id), t.id))
    return out_tcs


def host_arch():
    m = platform.machine().lower()
    if m in ("arm64", "aarch64"):
        return "arm64"
    if m in ("amd64", "x86_64", "x64"):
        return "x64"
    return "x86"


def version_key(s):
    return [int(x) if x.isdigit() else x for x in re.split(r"[.\-]", s)]


def newest_dir(pattern):
    found = [p for p in glob.glob(pattern) if os.path.isdir(p)]
    if not found:
        return None
    return max(found, key=lambda p: version_key(os.path.basename(os.path.normpath(p))))


def sdk_version(kits):
    inc = os.path.join(kits, "Include")
    try:
        vers = [v for v in os.listdir(inc) if os.path.isfile(os.path.join(inc, v, "um", "windows.h"))]
    except OSError:
        return None
    return max(vers, key=version_key) if vers else None


def msvc_arch(vc, kits, ver, arch, base_env=None, host=None):
    """The environment for MSVC targeting `arch`, as vcvarsall.bat would set
    it up, or None when this installation can't target it.

    vc: the MSVC tools (`...\\VC\\Tools\\MSVC\\14.xx`), kits: the Windows
    Kits root (`...\\Windows Kits\\10`), ver: the SDK version.
    """
    j = os.path.join
    host = host or host_arch()
    hostdir = "Host" + host
    if not os.path.isdir(j(vc, "bin", hostdir)):
        # x64 tools run on ARM64 too (emulated).
        hostdir = "Hostx64"
    bindir = j(vc, "bin", hostdir, arch)
    if not os.path.isfile(j(bindir, "cl.exe")) or not os.path.isdir(j(vc, "lib", arch)):
        return None
    paths = [bindir, j(vc, "bin", hostdir, hostdir[4:]), j(kits, "bin", ver, hostdir[4:]), j(kits, "bin", hostdir[4:])]
    include = [j(vc, "include")] + [j(kits, "Include", ver, d) for d in ("ucrt", "um", "shared", "winrt", "cppwinrt")]
    lib = [j(vc, "lib", arch), j(kits, "Lib", ver, "ucrt", arch), j(kits, "Lib", ver, "um", arch)]
    km_include = [j(kits, "Include", ver, d) for d in ("km", os.path.join("km", "crt"), "shared")]
    km_lib = [j(kits, "Lib", ver, "km", arch)]
    env = dict(os.environ if base_env is None else base_env)
    path_key = next((k for k in env if k.upper() == "PATH"), "PATH")
    rest = env.pop(path_key, "")
    env["PATH"] = os.pathsep.join([p for p in paths if os.path.isdir(p)] + ([rest] if rest else []))
    env["INCLUDE"] = os.pathsep.join(p for p in include if os.path.isdir(p))
    env["LIB"] = os.pathsep.join(p for p in lib if os.path.isdir(p))
    env["LIBPATH"] = os.pathsep.join(p for p in [j(vc, "lib", arch)] if os.path.isdir(p))
    env["VCToolsInstallDir"] = vc + os.sep
    env["WindowsSdkDir"] = kits + os.sep
    env["WindowsSDKVersion"] = ver + os.sep
    env["VSCMD_ARG_TGT_ARCH"] = arch
    return {
        "env": env,
        "bin": bindir,
        "km_include": [p for p in km_include if os.path.isdir(p)],
        "km_lib": [p for p in km_lib if os.path.isdir(p)],
    }


def cmd_env(script, args):
    """The environment after running a batch file (Windows)."""
    # cmd /s strips the outer quotes and runs the rest as typed.
    line = 'cmd.exe /d /s /c ""%s" %s >nul 2>&1 && set"' % (script, args)
    try:
        p = subprocess.run(line, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=300)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if p.returncode != 0:
        return {}
    env = {}
    for l in decode(p.stdout).splitlines():
        k, sep, v = l.partition("=")
        if sep and k:
            env[k] = v
    return env


def ewdk_layout(root, use_script=True):
    """(MSVC tools dir, Windows Kits dir, SDK version) of an EWDK mounted at
    `root`: from its BuildEnv\\SetupBuildEnv.cmd, or from its directories."""
    vc = kits = ver = None
    script = os.path.join(root, "BuildEnv", "SetupBuildEnv.cmd")
    if use_script and IS_WINDOWS and os.path.isfile(script):
        env = cmd_env(script, "amd64")
        vc = env.get("VCToolsInstallDir")
        kits = env.get("WindowsSdkDir") or env.get("WDKContentRoot")
        ver = (env.get("WindowsSDKVersion") or env.get("WindowsTargetPlatformVersion") or env.get("Version_Number") or "")
        ver = ver.strip("\\/ ") or None
    if not vc or not os.path.isdir(vc):
        vc = newest_dir(os.path.join(root, "Program Files", "Microsoft Visual Studio", "*", "*", "VC", "Tools", "MSVC", "*"))
    if not kits or not os.path.isdir(kits):
        kits = os.path.join(root, "Program Files", "Windows Kits", "10")
    vc = vc and vc.rstrip("\\/")
    kits = kits.rstrip("\\/")
    if not ver or not os.path.isdir(os.path.join(kits, "Include", ver)):
        ver = sdk_version(kits)
    if not vc or not ver:
        return None
    return vc, kits, ver


def find_ewdk_roots(cfg):
    roots = [r for r in cfg.get("ewdk") or [] if r]
    if os.environ.get("EWDK_ROOT"):
        roots.append(os.environ["EWDK_ROOT"])
    if not roots and IS_WINDOWS:
        for letter in "DEFGHIJKLMNOPQRSTUVWXYZ":
            r = letter + ":\\"
            if os.path.isfile(os.path.join(r, "BuildEnv", "SetupBuildEnv.cmd")):
                roots.append(r)
    return roots


def visual_studio_layouts():
    """(MSVC tools, Windows Kits, SDK version, name) of Visual Studio installs."""
    pf86 = os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)"
    vswhere = os.path.join(pf86, "Microsoft Visual Studio", "Installer", "vswhere.exe")
    if not os.path.isfile(vswhere):
        return []
    code, out = run([vswhere, "-all", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"], timeout=60)
    if code != 0:
        return []
    kits = None
    try:
        import winreg  # noqa: PLC0415 (Windows only)

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows Kits\Installed Roots") as k:
            kits = winreg.QueryValueEx(k, "KitsRoot10")[0]
    except (ImportError, OSError):
        pass
    kits = (kits or os.path.join(pf86, "Windows Kits", "10")).rstrip("\\/")
    ver = sdk_version(kits)
    out_list = []
    for inst in out.splitlines():
        inst = inst.strip()
        if not inst:
            continue
        vfile = os.path.join(inst, "VC", "Auxiliary", "Build", "Microsoft.VCToolsVersion.default.txt")
        try:
            with open(vfile, encoding="utf-8") as f:
                vcver = f.read().strip()
        except OSError:
            continue
        vc = os.path.join(inst, "VC", "Tools", "MSVC", vcver)
        if ver and os.path.isdir(vc):
            out_list.append((vc, kits, ver, inst))
    return out_list


def cl_banner(cl, env):
    code, out = run([cl], env=env, timeout=30)
    for l in out.splitlines():
        if "Compiler Version" in l or "Version" in l:
            return l.strip()
    return out.strip().splitlines()[0] if out.strip() else ""


def make_msvc(ident, vc, kits, ver, origin):
    tc = Toolchain(ident, "msvc", None, None, "windows-msvc", "", origin)
    for a in MSVC_ARCHES:
        e = msvc_arch(vc, kits, ver, a)
        if e:
            tc.arches[a] = e
    if not tc.arches:
        return None
    first = tc.arches.get(host_arch()) or next(iter(tc.arches.values()))
    tc.cc = tc.cxx = os.path.join(first["bin"], "cl.exe")
    tc.version = "%s; Windows SDK %s" % (cl_banner(tc.cc, first["env"]), ver)
    tc.ewdk = (vc, kits, ver)
    return tc


def discover(cfg):
    """All toolchains, the preferred one for each family first."""
    tcs = []
    msvcs = []
    if IS_WINDOWS and not cfg.get("no_msvc"):
        for root in find_ewdk_roots(cfg):
            lay = ewdk_layout(root)
            if lay:
                tc = make_msvc("ewdk" if not msvcs else "ewdk-%s" % root[0].lower(), *lay, origin="EWDK at " + root)
                if tc:
                    msvcs.append(tc)
            else:
                log("EWDK at %s: no MSVC or Windows SDK found" % root)
        for vc, kits, ver, inst in visual_studio_layouts():
            tc = make_msvc("msvc" if not any(t.id == "msvc" for t in msvcs) else "msvc-%d" % len(msvcs), vc, kits, ver, "Visual Studio at " + inst)
            if tc:
                msvcs.append(tc)
    elif cfg.get("ewdk") and not IS_WINDOWS:
        log("--ewdk is for Windows: MSVC needs Windows to run")
    tcs += msvcs
    dirs = [os.path.expanduser(p) for p in cfg.get("path") or []]
    dirs += [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    unix = find_unix_toolchains(dirs)
    for tc in unix:
        if tc.family == "clang" and "msvc" in tc.target and msvcs:
            tc.msvc = msvcs[0]
    tcs += unix
    # gcc, clang and cross compilers inside WSL.
    if IS_WINDOWS and not cfg.get("no_wsl"):
        wsl = shutil.which("wsl.exe") or shutil.which("wsl")
        if wsl:
            tcs += wsl_toolchains(wsl)
    # clang-cl next to clang, or in Visual Studio.
    if msvcs:
        cands = [shutil.which("clang-cl")]
        for m in msvcs:
            vc = m.ewdk[0]
            inst = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(vc))))
            cands.append(os.path.join(inst, "VC", "Tools", "Llvm", "x64", "bin", "clang-cl.exe"))
        for c in cands:
            if c and os.path.isfile(c):
                _, ver = run([c, "--version"], timeout=15)
                tc = Toolchain("clang-cl", "clang-cl", c, c, "windows-msvc", ver.strip().splitlines()[0] if ver.strip() else "", c)
                tc.msvc = msvcs[0]
                tcs.append(tc)
                break
    for extra in cfg.get("toolchains") or []:
        try:
            tc = Toolchain(extra["id"], extra.get("family", "gcc"), extra["cc"], extra.get("cxx"), extra.get("target", ""), extra.get("version", ""), "configured")
            tc.ar = extra.get("ar") or shutil.which("ar")
        except KeyError as e:
            raise UserError("toolchains: each needs %s" % e)
        tcs.append(tc)
    return tcs


# ---------------------------------------------------------------------------
# Compiling
# ---------------------------------------------------------------------------

COMPILED = {".c": "c", ".cc": "c++", ".cpp": "c++", ".cxx": "c++", ".c++": "c++", ".cp": "c++", ".s": "asm", ".S": "asm", ".m": "c", ".mm": "c++"}
TEXT_EXT = {".s", ".asm", ".i", ".ii", ".txt", ".map", ".def", ".h", ".c", ".cpp", ".cod", ".ll"}
NAME_RE = re.compile(r"^[A-Za-z0-9_+.\-]+(/[A-Za-z0-9_+.\-]+)*$")

# Flags that load code into the compiler or linker, or write files
# elsewhere: refused unless allow_any_flags. Not a sandbox: anyone who can
# compile can make the compiler do a lot.
UNIX_DENY_PREFIX = ("-fplugin", "-wrapper", "-B", "-specs", "--specs", "-fpass-plugin", "--ld-path", "-dumpdir", "-dumpbase", "-MF", "--output")
UNIX_DENY = ("-load", "-plugin", "-add-plugin", "-o")
CL_DENY = ("B1", "B2", "Bx", "Fe", "Fo", "Fa", "Fd", "Fi", "Fp", "FR", "Fr", "Fm", "analyze:plugin", "link")  # case matters
LINK_DENY = ("OUT:", "PDB:", "IMPLIB:", "PGD:", "MAP:", "PDBALTPATH:", "PDBSTRIPPED:")  # case doesn't (public_pdb and map ask for those)


def inside(path, roots):
    """The real path of `path` when it lies within one of `roots`, else None."""
    real = os.path.realpath(path)
    # (Windows: C:\\Users and c:\\users are one folder.)
    key = os.path.normcase(real)
    for r in roots or []:
        rr = os.path.normcase(os.path.realpath(os.path.expanduser(r)))
        if key == rr or key.startswith(rr.rstrip("\\/") + os.sep):
            return real
    return None


def plain_name(n, what="sources"):
    name = str(n).replace("\\", "/")
    if not NAME_RE.match(name) or any(p in (".", "..") for p in name.split("/")):
        raise UserError("%s: %r is not a plain relative file name" % (what, n))
    return name


class Request:
    def __init__(self, a, tc, cfg=None):
        self.raw = a
        cfg = cfg or {}
        self.sources = a.get("sources") or []
        if not isinstance(self.sources, list) or not self.sources:
            raise UserError("sources: give at least one file, as {name, content}, or names under source_root")
        # Sources read in place from a folder the settings allow.
        self.root = None
        if a.get("source_root"):
            if not cfg.get("source_roots"):
                raise UserError("source_root: the server allows no folders (its source_roots setting)")
            self.root = inside(a["source_root"], cfg.get("source_roots"))
            if not self.root or not os.path.isdir(self.root):
                raise UserError("source_root: %s is not a folder within %s" % (a["source_root"], ", ".join(cfg.get("source_roots"))))
        self.files = []  # (name, bytes, or None: on disk under root)
        self.lang_of = {}  # a source's language when given (`language` per file)
        for s in self.sources:
            if isinstance(s, str) and self.root:
                s = {"name": s}
            if not isinstance(s, dict) or "name" not in s:
                raise UserError("sources: each needs a name")
            name = plain_name(s["name"])
            if s.get("language"):
                l = {"cpp": "c++"}.get(s["language"], s["language"])
                if l not in ("c", "c++"):
                    raise UserError("sources: %s: language c or c++" % name)
                self.lang_of[name] = l
            if self.root and "content" not in s and "content_base64" not in s:
                f = os.path.join(self.root, *name.split("/"))
                if not inside(f, [self.root]) or not os.path.isfile(f):
                    raise UserError("sources: %s: no such file under %s" % (name, self.root))
                self.files.append((name, None))
                continue
            if "content_base64" in s:
                try:
                    data = base64.b64decode(s["content_base64"], validate=True)
                except ValueError:
                    raise UserError("sources: %s: content_base64 is not base64" % name)
            else:
                data = (s.get("content") or "").encode("utf-8")
            self.files.append((name, data))
        self.include_dirs = [plain_name(x, "include_dirs") for x in a.get("include_dirs") or []]
        if self.include_dirs and not self.root:
            raise UserError("include_dirs: folders under source_root (without it, the sources' own folder is searched)")
        names = [n for n, _ in self.files]
        if len(set(names)) != len(names):
            raise UserError("sources: two files have the same name")
        self.compiled = [n for n in names if os.path.splitext(n)[1] in COMPILED or os.path.splitext(n)[1].lower() in COMPILED]
        if not self.compiled:
            raise UserError("sources: nothing to compile (.c, .cpp, .cc, .cxx, .s)")
        stems = [os.path.splitext(os.path.basename(n))[0] for n in self.compiled]
        if len(set(stems)) != len(stems):
            raise UserError("sources: two files to compile have the same name (%s)" % ", ".join(sorted(s for s in stems if stems.count(s) > 1)))
        self.stems = stems
        lang = a.get("language")
        if lang not in (None, "", "c", "c++", "cpp"):
            raise UserError("language: c or c++")
        if lang == "cpp":
            lang = "c++"
        # Each file's language: `language` for all, else its own (`language`
        # in its entry), else its extension's.
        self.langs = {}
        for n in self.compiled:
            ext = COMPILED.get(os.path.splitext(n)[1]) or COMPILED.get(os.path.splitext(n)[1].lower())
            if ext == "asm":
                self.langs[n] = "asm"
            else:
                self.langs[n] = lang or self.lang_of.get(n) or ext
        cl = {v for v in self.langs.values() if v != "asm"}
        # (C and C++ together: each file compiled as its own.)
        self.mixed = len(cl) > 1
        self.lang = "c++" if "c++" in cl else "c"
        self.output = a.get("output") or "exe"
        if self.output not in tc.kinds():
            raise UserError("output: one of %s for %s" % (", ".join(tc.kinds()), tc.id))
        self.name = a.get("name") or os.path.splitext(os.path.basename(self.compiled[0]))[0]
        if not re.match(r"^[A-Za-z0-9_.\-]+$", self.name):
            raise UserError("name: letters, digits, '_', '-' and '.' only")
        self.arch = a.get("arch") or None
        if self.arch:
            self.arch = {"amd64": "x64", "x86_64": "x64", "i386": "x86", "i686": "x86", "aarch64": "arm64"}.get(self.arch.lower(), self.arch.lower())
            if self.arch not in MSVC_ARCHES:
                raise UserError("arch: x64, x86 or arm64")
        self.target = a.get("target") or None
        if self.target and tc.family not in ("clang", "clang-cl"):
            raise UserError("target: only clang takes a target triple; pick a cross compiler from list_toolchains instead")
        if self.target and not re.match(r"^[A-Za-z0-9_.\-]+$", self.target):
            raise UserError("target: a triple such as aarch64-linux-gnu")
        opt = str(a.get("optimization", "2")).lstrip("-/").lstrip("O")
        if opt not in ("0", "1", "2", "3", "s", "z", "g", "fast"):
            raise UserError("optimization: 0, 1, 2, 3, s, z or g")
        self.opt = opt
        self.debug = bool(a.get("debug", True))
        self.std = a.get("std") or None
        if self.std and not re.match(r"^[a-z0-9+]+$", self.std):
            raise UserError("std: such as c11, c17, c++17, c++20")
        self.defines = [str(d) for d in a.get("defines") or []]
        for d in self.defines:
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*(=.*)?$", d):
                raise UserError("defines: %r is not NAME or NAME=VALUE" % d)
        self.flags = [str(f) for f in a.get("flags") or []]
        self.link_flags = [str(f) for f in a.get("link_flags") or []]
        self.libs = [str(l) for l in a.get("libs") or []]
        for l in self.libs:
            if not re.match(r"^[A-Za-z0-9_.+][A-Za-z0-9_.+\-]*$", l):
                raise UserError("libs: %r: library names only (m, pthread, user32)" % l)
        self.asm_syntax = a.get("asm_syntax") or None
        if self.asm_syntax not in (None, "intel", "att"):
            raise UserError("asm_syntax: intel or att")
        self.timeout = a.get("timeout")
        self.public_pdb = bool(a.get("public_pdb"))
        self.map = bool(a.get("map"))
        self.reproducible = bool(a.get("reproducible"))
        self.verbose = bool(a.get("verbose"))
        # Outputs of earlier builds to link in: absolute paths (the server
        # checks and fills these in).
        self.link_inputs = []

    def src(self, d, name, join=os.path.join):
        """Where source `name` is: under source_root, or the build's src/.
        (`join`: posixpath's for WSL's paths, which Windows' os.path
        would join with a backslash.)"""
        return join(self.root or d["src"], *name.split("/"))

    def includes(self, d, join=os.path.join):
        base = self.root or d["src"]
        return [base] + [join(base, *x.split("/")) for x in self.include_dirs]


def flag_problem(family, f):
    """Why flag `f` is refused, or None."""
    if f.startswith("@"):
        return "response files aren't allowed"
    why = "the server names the outputs itself, and doesn't load plugins"
    if family in ("msvc", "clang-cl") and f[:1] in ("/", "-"):
        body = f[1:]
        if body.startswith(CL_DENY) or body.upper().startswith(LINK_DENY):
            return why
        if family == "msvc":
            return None
    parts = [f]
    if f.startswith("-Wl,"):
        parts = f[4:].split(",")
    elif f.startswith("-Xlinker"):
        parts = [f[8:].lstrip("=")]
    for p in parts:
        if p in UNIX_DENY or p.startswith(UNIX_DENY_PREFIX) or p.startswith("--plugin"):
            return why
        if p.startswith("-o") and len(p) > 2 and not p.startswith("-objc"):
            return why
        if p.startswith("-fuse-ld=") and ("/" in p or "\\" in p):
            return why
    return None


def check_flags(tc, flags, allow_any):
    if allow_any:
        return
    for f in flags:
        why = flag_problem(tc.family, f)
        if why:
            raise UserError("flag %r isn't allowed: %s (the server's --allow-any-flags lifts this)" % (f, why))


def unix_plan(tc, r, d, join=os.path.join):
    """Commands for a gcc or clang style driver. d: src, obj, out dirs;
    join: how their paths are joined (posixpath's for WSL's)."""
    j = join
    if r.lang == "c++" and not tc.cxx:
        raise UserError("%s has no C++ compiler (%s)" % (tc.id, tc.cc))
    cc = tc.cxx if r.lang == "c++" else tc.cc
    target = r.target
    if not target and tc.msvc and r.arch:
        target = {"x64": "x86_64-pc-windows-msvc", "x86": "i686-pc-windows-msvc", "arm64": "aarch64-pc-windows-msvc"}[r.arch]
    common = []
    if target:
        common.append("--target=" + target)
    elif r.arch:
        t = tc.target
        is64 = t.startswith(("x86_64", "amd64"))
        is32 = bool(re.match(r"i[3-6]86", t))
        if r.arch == "x86" and is64:
            common.append("-m32")
        elif r.arch == "x64" and is32:
            common.append("-m64")
        elif not ((r.arch == "x86" and is32) or (r.arch == "x64" and is64) or (r.arch == "arm64" and t.startswith(("aarch64", "arm64")))):
            raise UserError("arch %s: %s targets %s; pick another toolchain%s" % (r.arch, tc.id, t, " or give a target triple" if tc.family == "clang" else ""))
    common.append("-O" + r.opt)
    if r.debug:
        common.append("-g")
    if r.std:
        common.append("-std=" + r.std)
    common += ["-D" + x for x in r.defines]
    for inc in r.includes(d, j):
        common += ["-I", inc]
    if r.asm_syntax:
        common.append("-masm=" + r.asm_syntax)
    if r.reproducible:
        common.append("-ffile-prefix-map=%s=." % (r.root or d["src"]))
    common += r.flags
    srcs = [r.src(d, n, j) for n in r.compiled]
    if r.mixed:
        # (C and C++ together: each file as its own language, through the
        # C++ driver, which also links the C++ library.)
        cc = tc.cxx or cc
        if not tc.cxx:
            raise UserError("%s has no C++ compiler (%s)" % (tc.id, tc.cc))
        tagged = []
        for n, s in zip(r.compiled, srcs):
            tagged += ["-x", {"c": "c", "c++": "c++", "asm": "assembler-with-cpp"}[r.langs[n]], s]
        srcs = tagged + ["-x", "none"]
    tgt = target or tc.target
    pe = any(w in tgt for w in ("windows", "mingw", "cygwin"))
    macho = any(w in tgt for w in ("darwin", "apple", "macos"))
    libs = ["-l" + l for l in r.libs]
    extra_link = list(r.link_inputs)
    if r.map and not macho:
        extra_link.append("-Wl,-Map=" + j(d["out"], r.name + ".map"))
    steps = []
    if r.output == "exe":
        out = j(d["out"], r.name + (".exe" if pe else ""))
        steps.append([cc] + common + srcs + ["-o", out] + extra_link + r.link_flags + libs)
    elif r.output == "shared":
        name = r.name + ".dll" if pe else ("lib%s.dylib" % r.name if macho else "lib%s.so" % r.name)
        pic = [] if pe else ["-fPIC"]
        steps.append([cc, "-shared"] + pic + common + srcs + ["-o", j(d["out"], name)] + extra_link + r.link_flags + libs)
    elif r.output == "object":
        steps.append(([cc] + common + ["-c"] + srcs, d["out"]))
    elif r.output == "static":
        if not tc.ar:
            raise UserError("%s: no archiver (ar) found" % tc.id)
        steps.append(([cc] + common + ["-c"] + srcs, d["obj"]))
        steps.append(([tc.ar, "rcs", j(d["out"], "lib%s.a" % r.name)] + [j(d["obj"], s + ".o") for s in r.stems], d["obj"]))
    elif r.output == "asm":
        steps.append(([cc] + common + ["-S"] + srcs, d["out"]))
    elif r.output == "preprocess":
        for n, stem in zip(r.compiled, r.stems):
            lang = r.langs[n]
            xl = ["-x", lang] if r.mixed and lang in ("c", "c++") else []
            steps.append([cc] + common + ["-E"] + xl + [r.src(d, n, j), "-o", j(d["out"], stem + (".ii" if lang == "c++" else ".i"))])
    else:
        raise UserError("output %s: not for %s" % (r.output, tc.id))
    return [s if isinstance(s, tuple) else (s, d["obj"]) for s in steps]


MSVC_OPT = {"0": ["/Od"], "1": ["/O1"], "2": ["/O2"], "3": ["/O2", "/Ob3"], "s": ["/O1", "/Os"], "z": ["/O1"], "g": ["/Od"], "fast": ["/O2", "/fp:fast"]}
KM_DEFINES = {
    "x64": ["/D_WIN64", "/D_AMD64_", "/DAMD64"],
    "x86": ["/D_X86_=1", "/Di386=1", "/DSTD_CALL"],
    "arm64": ["/D_WIN64", "/D_ARM64_", "/DARM64"],
}
CLANG_CL_TARGET = {"x64": "x86_64-pc-windows-msvc", "x86": "i686-pc-windows-msvc", "arm64": "aarch64-pc-windows-msvc"}


def msvc_plan(tc, r, d, arch):
    """Commands for cl.exe (or clang-cl), link.exe and lib.exe, and the
    environment to run them in."""
    j = os.path.join
    m = tc if tc.family == "msvc" else tc.msvc
    if arch not in m.arches:
        raise UserError("arch %s: %s has %s" % (arch, m.id, ", ".join(m.arches)))
    a = m.arches[arch]
    env = dict(a["env"])
    odd = [n for n in r.compiled if os.path.splitext(n)[1].lower() in (".s", ".m", ".mm")]
    if odd:
        raise UserError("%s can't compile %s (C and C++ only)" % (tc.id, ", ".join(odd)))
    if tc.family == "msvc":
        cl = j(a["bin"], "cl.exe")
        common = ["/nologo"]
    else:
        cl = tc.cc
        common = ["/nologo", "--target=" + (r.target or CLANG_CL_TARGET[arch])]
    link = j(a["bin"], "link.exe")
    lib = j(a["bin"], "lib.exe")
    obj = d["obj"] + os.sep
    out = d["out"] + os.sep
    common += MSVC_OPT[r.opt]
    if r.debug:
        common += ["/Zi", "/Fd" + j(d["obj"], "vc.pdb")]
    if r.lang == "c++":
        common.append("/EHsc")
    if r.std:
        common.append("/std:" + r.std)
    common += ["/D" + x for x in r.defines]
    common += ["/I" + inc for inc in r.includes(d)]
    if r.reproducible:
        common.append("/Brepro")
    common += r.flags
    srcs = [r.src(d, n) for n in r.compiled]
    if r.mixed:
        # (C and C++ together: each file as its own language.)
        force = []
        srcs = [("/Tp" if r.langs[n] == "c++" else "/Tc") + s for n, s in zip(r.compiled, srcs)]
    else:
        force = ["/TP"] if r.lang == "c++" else []
    libs = [l if l.lower().endswith(".lib") else l + ".lib" for l in r.libs]
    defs = ["/DEF:" + r.src(d, n) for n, _ in r.files if n.lower().endswith(".def")]
    debug_link = ["/DEBUG"] if r.debug else []
    objs = [j(d["obj"], s + ".obj") for s in r.stems] + list(r.link_inputs)
    link_extra = (["/Brepro"] if r.reproducible else []) + (["/MAP:" + j(d["out"], r.name + ".map")] if r.map else [])
    steps = []
    if r.output in ("exe", "shared"):
        ext = ".exe" if r.output == "exe" else ".dll"
        target = j(d["out"], r.name + ext)
        pdb = ["/PDB:" + j(d["out"], r.name + ".pdb")] if r.debug else []
        if r.public_pdb:
            if not r.debug:
                raise UserError("public_pdb: needs debug (a full PDB to strip)")
            pdb.append("/PDBSTRIPPED:" + j(d["out"], r.name + ".public.pdb"))
        dll = ["/DLL"] if r.output == "shared" else []
        steps.append([cl] + common + force + ["/c", "/Fo" + obj] + srcs)
        steps.append([link, "/nologo", "/OUT:" + target] + dll + debug_link + pdb + defs + link_extra + r.link_flags + objs + libs)
    elif r.output == "object":
        steps.append([cl] + common + force + ["/c", "/Fo" + out] + srcs)
    elif r.output == "static":
        steps.append([cl] + common + force + ["/c", "/Fo" + obj] + srcs)
        steps.append([lib, "/nologo", "/OUT:" + j(d["out"], r.name + ".lib")] + objs)
    elif r.output == "asm":
        steps.append([cl] + common + force + ["/c", "/FAs", "/Fa" + out, "/Fo" + obj] + srcs)
    elif r.output == "preprocess":
        for src, stem in zip(srcs, r.stems):
            steps.append([cl] + common + force + ["/P", "/Fi" + j(d["out"], stem + ".i"), src])
    elif r.output == "driver":
        if not a["km_include"] or not a["km_lib"]:
            raise UserError("%s: no kernel-mode headers or libraries (WDK) for %s" % (m.id, arch))
        # Kernel code: the WDK's headers, no C runtime.
        env["INCLUDE"] = os.pathsep.join(a["km_include"] + [p for p in env["INCLUDE"].split(os.pathsep) if p.rstrip("\\/").endswith("include")])
        km_common = [c for c in common if c != "/EHsc"]
        steps.append([cl] + km_common + force + ["/kernel", "/GS-", "/Gy", "/W3", "/DWINNT=1", "/D_KERNEL_MODE"] + KM_DEFINES[arch] + ["/c", "/Fo" + obj] + srcs)
        km_lib = a["km_lib"][0]
        extra = [l for l in ("libcntpr.lib",) if os.path.isfile(j(km_lib, l))]
        pdb = ["/PDB:" + j(d["out"], r.name + ".pdb")] if r.debug else []
        entry = "/ENTRY:" + ("GsDriverEntry" if "/GS" in r.flags else "DriverEntry")
        steps.append([link, "/nologo", "/DRIVER", "/SUBSYSTEM:NATIVE", entry, "/NODEFAULTLIB", "/OUT:" + j(d["out"], r.name + ".sys"), "/LIBPATH:" + km_lib] + debug_link + pdb + link_extra + r.link_flags + objs + ["ntoskrnl.lib", "hal.lib"] + extra + libs)
    return [(s, d["obj"]) for s in steps], env


# ---------------------------------------------------------------------------
# Builds
# ---------------------------------------------------------------------------


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def pe_pdb_path(path):
    """The PDB path a PE file records (its CodeView RSDS entry), or None."""
    import struct  # noqa: PLC0415

    try:
        with open(path, "rb") as f:
            data = f.read()
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            return None
        nsec, = struct.unpack_from("<H", data, pe + 6)
        osz, = struct.unpack_from("<H", data, pe + 20)
        opt = pe + 24
        magic, = struct.unpack_from("<H", data, opt)
        dirs = opt + (112 if magic == 0x20B else 96)
        rva, size = struct.unpack_from("<II", data, dirs + 6 * 8)
        if not rva:
            return None
        secs = []
        for i in range(nsec):
            s = opt + osz + 40 * i
            vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, s + 8)
            secs.append((va, max(vsize, rsize), rptr))

        def off(r):
            for va, sz, rp in secs:
                if va <= r < va + sz:
                    return rp + r - va
            return None

        o = off(rva)
        for k in range(size // 28 if o is not None else 0):
            typ, = struct.unpack_from("<I", data, o + 28 * k + 12)
            ptr, = struct.unpack_from("<I", data, o + 28 * k + 24)
            if typ == 2 and data[ptr:ptr + 4] == b"RSDS":
                end = data.index(b"\0", ptr + 24)
                return data[ptr + 24:end].decode("utf-8", "replace")
    except (OSError, struct.error, ValueError, IndexError):
        return None
    return None


def file_kind(name, head):
    if head[:4] == b"\x7fELF":
        return "ELF"
    if head[:2] == b"MZ":
        return "PE"
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Mach-O"
    if head[:8] == b"!<arch>\n":
        return "archive"
    if head[:2] in (b"\x64\x86", b"\x4c\x01", b"\x64\xaa"):
        return "COFF"
    if head[:8] == b"Microsof":
        return "PDB"
    return "text" if os.path.splitext(name)[1].lower() in TEXT_EXT else "data"


class Builds:
    """Build directories under work_dir/builds: src/, obj/, out/ and build.json."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.root = os.path.join(cfg["work_dir"], "builds")
        os.makedirs(self.root, exist_ok=True)
        self.lock = threading.Lock()

    def new(self):
        with self.lock:
            self.cleanup()
            for _ in range(10):
                # Sorts by time: milliseconds, then 12 random bits.
                now = time.time()
                bid = time.strftime("%Y%m%d-%H%M%S-", time.localtime(now)) + "%03d%03x" % (int(now * 1000) % 1000, secrets.randbits(12))
                p = os.path.join(self.root, bid)
                try:
                    os.makedirs(p)
                    break
                except FileExistsError:
                    continue
            for sub in ("src", "obj", "out"):
                os.makedirs(os.path.join(p, sub))
            return bid, p

    def dir(self, bid):
        if not isinstance(bid, str) or not re.match(r"^\d{8}-\d{6}-[0-9a-f]{6}$", bid):
            raise UserError("build_id: not a build id")
        p = os.path.join(self.root, bid)
        if not os.path.isdir(p):
            raise UserError("build %s: no such build (builds are kept %s hours)" % (bid, self.cfg["keep_hours"]))
        return p

    def out_file(self, bid, name):
        p = self.dir(bid)
        name = (name or "").replace("\\", "/")
        if not NAME_RE.match(name) or ".." in name.split("/"):
            raise UserError("file: a name from the build's outputs")
        f = os.path.join(p, "out", *name.split("/"))
        if not os.path.isfile(f):
            raise UserError("build %s has no output %s" % (bid, name))
        return f

    def meta(self, bid):
        with open(os.path.join(self.dir(bid), "build.json"), encoding="utf-8") as f:
            return json.load(f)

    def all(self):
        try:
            ids = sorted((b for b in os.listdir(self.root) if re.match(r"^\d{8}-\d{6}-[0-9a-f]{6}$", b)), reverse=True)
        except OSError:
            return []
        return ids

    def cleanup(self):
        ids = self.all()
        cutoff = time.time() - float(self.cfg["keep_hours"]) * 3600
        for i, bid in enumerate(ids):
            p = os.path.join(self.root, bid)
            try:
                old = os.path.getmtime(p) < cutoff
            except OSError:
                continue
            # (Not a build still running, which writes its build.json at
            # the end: the MSVC corpus run starts hundreds of builds while
            # a slow one compiles, and that one's directory had gone from
            # under it, "internal error: No such file or directory: ...
            # build.json".)
            if not old and not os.path.exists(os.path.join(p, "build.json")):
                continue
            if old or i >= int(self.cfg["keep_builds"]):
                shutil.rmtree(p, ignore_errors=True)


# ---------------------------------------------------------------------------
# The tools
# ---------------------------------------------------------------------------

SOURCE_SCHEMA = {
    "type": "object",
    "properties": {
        "name": {"type": "string", "description": "Relative file name, e.g. main.c or include/util.h"},
        "content": {"type": "string", "description": "The file's text (leave out, with source_root, to read the file in place)"},
        "content_base64": {"type": "string", "description": "Or its bytes, in base64"},
        "language": {"type": "string", "enum": ["c", "c++"], "description": "This file's language, when not its extension's (getopt.c as C++)"},
    },
    "required": ["name"],
}


def tool_defs(cfg):
    tools = [
        {
            "name": "list_toolchains",
            "title": "List compilers",
            "description": "The compilers on the build machine: gcc, clang and cross compilers; on Windows MSVC from the EWDK or Visual Studio (x64, x86, arm64). Use an id from here as `toolchain` in compile.",
            "inputSchema": {"type": "object", "properties": {"refresh": {"type": "boolean", "description": "Look for compilers again"}}},
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "compile",
            "title": "Compile",
            "description": (
                "Compile C or C++ source files into an executable, shared library (.so/.dll), object files, a static library, "
                "assembly listings, preprocessed source, or (MSVC) a kernel driver (.sys). Sources are given as text, or read "
                "in place from a source_root the server allows; C and C++ files are each compiled as their own language. "
                "Returns the compiler's messages and the output files with sizes, SHA-256 (and, for PE files, the PDB path "
                "they record); fetch one with get_output, or copy_outputs_to a folder. The full commands are in list_builds."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sources": {"type": "array", "items": {"anyOf": [{"type": "string"}, SOURCE_SCHEMA]}, "description": "The files: sources to compile (.c, .cpp, .cc, .cxx, .s) and headers or .def files, as {name, content}; with source_root, names relative to it (plain strings), compiled in place"},
                    "source_root": {"type": "string", "description": "A folder within the server's source_roots: sources are read from there, in place (their real paths in __FILE__ and the debug information)"},
                    "include_dirs": {"type": "array", "items": {"type": "string"}, "description": "With source_root: more include folders, relative to it"},
                    "link_inputs": {"type": "array", "items": {"type": "object", "properties": {"build_id": {"type": "string"}, "file": {"type": "string"}}, "required": ["build_id", "file"]}, "description": "Outputs of earlier builds to link in (a static library, objects)"},
                    "copy_outputs_to": {"type": "string", "description": "Also copy the outputs to this folder, within the server's output_roots (or source_roots)"},
                    "public_pdb": {"type": "boolean", "description": "MSVC: also write a PDB with public symbols only (name.public.pdb, /PDBSTRIPPED)"},
                    "map": {"type": "boolean", "description": "Also write the linker's map file (name.map)"},
                    "reproducible": {"type": "boolean", "description": "The same output for the same input: /Brepro (MSVC), file prefixes mapped (gcc/clang)"},
                    "verbose": {"type": "boolean", "description": "The full commands and download URLs in the reply (always in list_builds)"},
                    "toolchain": {"type": "string", "description": "A toolchain id from list_toolchains (default: the first)"},
                    "output": {"type": "string", "enum": list(KINDS) + ["driver"], "description": "What to make (default exe)"},
                    "name": {"type": "string", "description": "Base name of the output (default: the first source's)"},
                    "language": {"type": "string", "enum": ["c", "c++"], "description": "Default: from the file extensions"},
                    "arch": {"type": "string", "enum": list(MSVC_ARCHES), "description": "MSVC: the target (default x64). gcc/clang: x86 adds -m32"},
                    "target": {"type": "string", "description": "clang only: a target triple, e.g. aarch64-linux-gnu"},
                    "optimization": {"type": "string", "enum": ["0", "1", "2", "3", "s", "z", "g"], "description": "Default 2"},
                    "debug": {"type": "boolean", "description": "Debug information (-g, /Zi and a .pdb); default true"},
                    "std": {"type": "string", "description": "Language standard, e.g. c11, c17, c++17, c++20"},
                    "defines": {"type": "array", "items": {"type": "string"}, "description": "NAME or NAME=VALUE"},
                    "flags": {"type": "array", "items": {"type": "string"}, "description": "More compiler flags, e.g. -fno-inline, /GS-"},
                    "link_flags": {"type": "array", "items": {"type": "string"}, "description": "More linker flags"},
                    "libs": {"type": "array", "items": {"type": "string"}, "description": "Libraries to link: m, pthread (gcc/clang); user32, ws2_32 (MSVC)"},
                    "asm_syntax": {"type": "string", "enum": ["intel", "att"], "description": "gcc/clang x86: assembly syntax for output=asm"},
                    "timeout": {"type": "integer", "description": "Seconds for each step"},
                },
                "required": ["sources"],
            },
        },
        {
            "name": "get_output",
            "title": "Get an output file",
            "description": "A file a build made: text as text (assembly, preprocessed source), binaries in base64. Large files come in parts: use offset and length.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "build_id": {"type": "string"},
                    "file": {"type": "string", "description": "A name from the build's outputs"},
                    "offset": {"type": "integer", "description": "Byte offset (default 0)"},
                    "length": {"type": "integer", "description": "Bytes to return (default and maximum: max_read_kb)"},
                    "encoding": {"type": "string", "enum": ["auto", "text", "base64"]},
                },
                "required": ["build_id", "file"],
            },
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "list_builds",
            "title": "List builds",
            "description": "Recent builds, or one build in detail (its request, commands, messages and outputs).",
            "inputSchema": {"type": "object", "properties": {"build_id": {"type": "string"}, "limit": {"type": "integer"}}},
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "delete_builds",
            "title": "Delete builds",
            "description": "Delete builds and their files: the ones named, or all older than some hours (old builds also go by themselves, after keep_hours).",
            "inputSchema": {"type": "object", "properties": {"build_ids": {"type": "array", "items": {"type": "string"}}, "older_than_hours": {"type": "number"}}},
            "annotations": {"destructiveHint": True},
        },
    ]
    if cfg.get("tasks"):
        names = sorted(cfg["tasks"])
        tools += [
            {
                "name": "start_task",
                "title": "Start a task",
                "description": (
                    "Start one of the tasks the settings name (%s) on the build machine, in the background: it goes on "
                    "after this call returns, and after the server stops. Returns its id; follow it with task_status and "
                    "task_output. One of each name runs at a time." % ", ".join(names)
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string", "enum": names},
                        "args": {"type": "array", "items": {"type": "string"}, "description": "More arguments, for tasks that take them (letters, digits and _ . / = : , + @ - only)"},
                    },
                    "required": ["name"],
                },
                "annotations": {"destructiveHint": True},
            },
            {
                "name": "task_status",
                "title": "Task status",
                "description": "A task's state (running, or its exit code and how long it took) and the end of its output; without task_id, the recent tasks.",
                "inputSchema": {"type": "object", "properties": {"task_id": {"type": "string"}, "tail": {"type": "integer", "description": "Lines of output to show (default 20)"}}},
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "task_output",
                "title": "Task output",
                "description": "A task's output (stdout and stderr together), from a byte offset; the result says where the next part starts.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "task_id": {"type": "string"},
                        "offset": {"type": "integer", "description": "Byte offset (default 0; negative: from the end)"},
                        "length": {"type": "integer", "description": "Bytes (default and maximum: max_read_kb)"},
                    },
                    "required": ["task_id"],
                },
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "stop_task",
                "title": "Stop a task",
                "description": "Stop a running task and what it started.",
                "inputSchema": {"type": "object", "properties": {"task_id": {"type": "string"}}, "required": ["task_id"]},
                "annotations": {"destructiveHint": True},
            },
        ]
    if cfg["allow_run"]:
        tools.append(
            {
                "name": "run",
                "title": "Run a built program",
                "description": "Run an executable a build made, on the build machine, with arguments and input; returns its exit code and output.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "build_id": {"type": "string"},
                        "file": {"type": "string", "description": "Default: the build's executable"},
                        "args": {"type": "array", "items": {"type": "string"}},
                        "stdin": {"type": "string"},
                        "timeout": {"type": "integer", "description": "Seconds (default 10)"},
                    },
                    "required": ["build_id"],
                },
                "annotations": {"destructiveHint": True, "openWorldHint": True},
            }
        )
    return tools


class Compiler:
    """The tools, independent of the transport."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.builds = Builds(cfg)
        self.jobs = threading.Semaphore(max(1, int(cfg["jobs"])))
        self._toolchains = None
        self.tc_lock = threading.Lock()
        self.tasks = Tasks(cfg)

    def toolchains(self, refresh=False):
        with self.tc_lock:
            if self._toolchains is None or refresh:
                self._toolchains = discover(self.cfg)
            return self._toolchains

    def call(self, name, args, ctx):
        args = args or {}
        fn = {
            "list_toolchains": self.t_list_toolchains,
            "compile": self.t_compile,
            "get_output": self.t_get_output,
            "list_builds": self.t_list_builds,
            "delete_builds": self.t_delete_builds,
        }.get(name)
        if name == "run" and self.cfg["allow_run"]:
            fn = self.t_run
        if self.cfg.get("tasks") and name in ("start_task", "task_status", "task_output", "stop_task"):
            fn = getattr(self.tasks, "t_" + name)
        if fn is None:
            raise KeyError(name)
        return fn(args, ctx)

    # -- tools ---------------------------------------------------------------

    def t_list_toolchains(self, a, ctx):
        tcs = self.toolchains(bool(a.get("refresh")))
        res = {
            "host": {"os": platform.system(), "machine": platform.machine(), "name": platform.node()},
            "toolchains": [t.info() for t in tcs],
            "run_allowed": bool(self.cfg["allow_run"]),
        }
        lines = ["%d toolchains on %s (%s %s):" % (len(tcs), platform.node(), platform.system(), platform.machine())]
        for t in tcs:
            extra = " [%s]" % ", ".join(t.arches or (t.msvc.arches if t.msvc else {})) if (t.arches or t.msvc) else ""
            lines.append("- %s: %s, target %s%s — %s" % (t.id, t.family, t.target, extra, t.version))
        if not tcs:
            lines.append("No compilers found. On Windows, mount the EWDK ISO (or give --ewdk); elsewhere install gcc or clang.")
        return "\n".join(lines), res, False

    def find_tc(self, ident):
        tcs = self.toolchains()
        if not tcs:
            raise UserError("no compilers on this machine (see list_toolchains)")
        if not ident:
            return tcs[0]
        for t in tcs:
            if t.id == ident:
                return t
        raise UserError("toolchain %r: not found; there are %s" % (ident, ", ".join(t.id for t in tcs)))

    def t_compile(self, a, ctx):
        tc = self.find_tc(a.get("toolchain"))
        r = Request(a, tc, self.cfg)
        check_flags(tc, r.flags + r.link_flags, self.cfg["allow_any_flags"])
        for li in a.get("link_inputs") or []:
            if not isinstance(li, dict) or not li.get("build_id") or not li.get("file"):
                raise UserError("link_inputs: each is {build_id, file}")
            r.link_inputs.append(self.builds.out_file(li["build_id"], li["file"]))
        copy_to = None
        if a.get("copy_outputs_to"):
            roots = self.cfg.get("output_roots") or self.cfg.get("source_roots")
            if not roots:
                raise UserError("copy_outputs_to: the server allows no folders (its output_roots or source_roots setting)")
            copy_to = inside(a["copy_outputs_to"], roots)
            if not copy_to:
                raise UserError("copy_outputs_to: %s is not within %s" % (a["copy_outputs_to"], ", ".join(roots)))
        timeout = int(r.timeout or self.cfg["timeout"])
        timeout = max(1, min(timeout, int(self.cfg["timeout"]) * 5))
        bid, path = self.builds.new()
        d = {k: os.path.join(path, k) for k in ("src", "obj", "out")}
        for name, data in r.files:
            if data is None:
                continue  # read in place under source_root
            f = os.path.join(d["src"], *name.split("/"))
            os.makedirs(os.path.dirname(f), exist_ok=True)
            with open(f, "wb") as fh:
                fh.write(data)
        arch = None
        env = None
        if tc.family in ("msvc", "clang-cl"):
            m = tc if tc.family == "msvc" else tc.msvc
            arch = r.arch or ("x64" if "x64" in m.arches else next(iter(m.arches)))
            steps, env = msvc_plan(tc, r, d, arch)
        elif getattr(tc, "wsl", None):
            # Inside WSL: the same commands with WSL's paths, run through
            # wsl.exe from the build's folders (which it sees under /mnt).
            dw = {k: to_wsl(v) for k, v in d.items()}
            win_root, win_links = r.root, r.link_inputs
            r.root = to_wsl(r.root) if r.root else None
            r.link_inputs = [to_wsl(x) for x in r.link_inputs]
            try:
                steps = [([tc.wsl, "-e"] + argv, d["obj"] if cwd == dw["obj"] else d["out"] if cwd == dw["out"] else cwd) for argv, cwd in unix_plan(tc, r, dw, posixpath.join)]
            finally:
                r.root, r.link_inputs = win_root, win_links
        else:
            steps = unix_plan(tc, r, d)
            if tc.msvc:
                m = tc.msvc
                arch = r.arch or ("x64" if "x64" in m.arches else next(iter(m.arches)))
                if arch not in m.arches:
                    raise UserError("arch %s: %s has %s" % (arch, m.id, ", ".join(m.arches)))
                env = m.arches[arch]["env"]
        log("build %s: %s %s %s (%s)" % (bid, tc.id, r.output, r.name, ", ".join(r.compiled)))
        results = []
        full = []  # the whole commands, for build.json
        ok = True
        started = time.time()
        # (Paths the messages are shorter without.)
        strip = [path + os.sep] + ([r.root + os.sep] if r.root else [])
        if getattr(tc, "wsl", None):
            strip += [to_wsl(path) + "/"] + ([to_wsl(r.root) + "/"] if r.root else [])
        with self.jobs:
            for argv, cwd in steps:
                code, out = run(argv, cwd=cwd, env=env, timeout=timeout)
                for s in strip:
                    out = out.replace(s, "")
                command = subprocess.list2cmdline(argv) if IS_WINDOWS else " ".join(quote(x) for x in argv)
                full.append({"command": command, "argv": argv, "cwd": cwd, "exit_code": code})
                step = {"tool": os.path.basename(argv[0]), "exit_code": code, "output": clip(out, 20000)}
                if r.verbose:
                    step["command"] = command
                results.append(step)
                if code != 0:
                    ok = False
                    break
        outputs = self.outputs(bid, d["out"], ctx, r.output in ("asm", "preprocess"))
        if ok and not outputs:
            ok = False
        copied = []
        if ok and copy_to:
            for o in outputs:
                dst = os.path.join(copy_to, *o["name"].split("/"))
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copyfile(os.path.join(d["out"], *o["name"].split("/")), dst)
                copied.append(dst)
        res = {
            "build_id": bid,
            "ok": ok,
            "toolchain": tc.id,
            "arch": arch,
            "output": r.output,
            "seconds": round(time.time() - started, 2),
            "steps": results,
            "outputs": outputs,
        }
        if copied:
            res["copied_to"] = copy_to
        meta = dict(res)
        meta["steps"] = [dict(s, **f) for s, f in zip(results, full)]
        meta["request"] = {k: v for k, v in a.items() if k != "sources"}
        meta["sources"] = [n for n, _ in r.files]
        if r.root:
            meta["source_root"] = r.root
        meta["toolchain_version"] = tc.version
        if env:
            meta["env"] = {k: env.get(k) for k in ("INCLUDE", "LIB", "LIBPATH", "WindowsSDKVersion", "VCToolsInstallDir") if env.get(k)}
        with open(os.path.join(path, "build.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=1)
        lines = ["Build %s %s (%s, %s%s, %.1f s)." % (bid, "succeeded" if ok else "FAILED", tc.id, r.output, ", " + arch if arch else "", res["seconds"])]
        for s, f in zip(results, full):
            if r.verbose:
                lines.append("$ " + f["command"])
            if s["output"].strip():
                if not r.verbose:
                    lines.append("%s:" % s["tool"])
                lines.append(s["output"].rstrip())
            if s["exit_code"] != 0:
                lines.append("(%s: exit code %s)" % (s["tool"], s["exit_code"]))
        if not r.verbose:
            lines.append("(The commands: list_builds with this build_id, or verbose: true.)")
        if outputs:
            lines.append("Outputs:")
            for o in outputs:
                pdb = ("  pdb %s" % o["pdb"]) if o.get("pdb") else ""
                lines.append("- %s: %d bytes, %s, sha256 %s%s%s" % (o["name"], o["size"], o["kind"], o["sha256"][:16], pdb, ("  " + o["url"]) if o.get("url") and r.verbose else ""))
                if "text" in o:
                    lines.append("```\n%s\n```" % o["text"].rstrip())
        if copied:
            lines.append("Copied to %s." % copy_to)
        return "\n".join(lines), res, not ok

    def outputs(self, bid, out_dir, ctx, inline):
        outs = []
        budget = int(self.cfg["inline_kb"]) * 1024
        for root, _, files in os.walk(out_dir):
            for fn in sorted(files):
                p = os.path.join(root, fn)
                rel = os.path.relpath(p, out_dir).replace(os.sep, "/")
                with open(p, "rb") as f:
                    head = f.read(8)
                o = {"name": rel, "size": os.path.getsize(p), "sha256": sha256(p), "kind": file_kind(fn, head)}
                if o["kind"] == "PE":
                    pdb = pe_pdb_path(p)
                    if pdb:
                        o["pdb"] = pdb
                if ctx.get("base_url"):
                    o["url"] = "%s/builds/%s/%s" % (ctx["base_url"], bid, urllib.parse.quote(rel))
                if inline and o["kind"] == "text" and budget > 0:
                    with open(p, "rb") as f:
                        text = decode(f.read(budget + 1))
                    o["text"] = clip(text, budget)
                    budget -= len(o["text"])
                outs.append(o)
        return outs

    def t_get_output(self, a, ctx):
        f = self.builds.out_file(a.get("build_id"), a.get("file"))
        size = os.path.getsize(f)
        limit = int(self.cfg["max_read_kb"]) * 1024
        offset = max(0, int(a.get("offset") or 0))
        length = min(limit, int(a.get("length") or limit))
        with open(f, "rb") as fh:
            fh.seek(offset)
            data = fh.read(length)
        enc = a.get("encoding") or "auto"
        if enc == "auto":
            enc = "base64"
            if file_kind(f, data[:8] if offset == 0 else b"") == "text":
                try:
                    data.decode("utf-8")
                    enc = "text"
                except UnicodeDecodeError:
                    pass
        res = {"build_id": a["build_id"], "file": a["file"], "size": size, "offset": offset, "length": len(data), "more": offset + len(data) < size, "encoding": enc}
        if enc == "text":
            res["text"] = decode(data)
        else:
            res["base64"] = base64.b64encode(data).decode("ascii")
        if ctx.get("base_url"):
            res["url"] = "%s/builds/%s/%s" % (ctx["base_url"], a["build_id"], urllib.parse.quote(a["file"]))
        head = "%s (%d bytes; bytes %d..%d%s)" % (a["file"], size, offset, offset + len(data), ", more follows" if res["more"] else "")
        body = res.get("text") if enc == "text" else "base64:\n" + res["base64"]
        return head + "\n" + body, res, False

    def t_list_builds(self, a, ctx):
        if a.get("build_id"):
            m = self.builds.meta(a["build_id"])
            return json.dumps(m, indent=1), m, False
        limit = int(a.get("limit") or 20)
        rows = []
        for bid in self.builds.all()[:limit]:
            try:
                m = self.builds.meta(bid)
            except (OSError, ValueError, UserError):
                continue
            rows.append({"build_id": bid, "ok": m.get("ok"), "toolchain": m.get("toolchain"), "output": m.get("output"), "sources": m.get("sources"), "outputs": [o["name"] for o in m.get("outputs", [])]})
        text = "\n".join("%s %s %s %s: %s -> %s" % (r["build_id"], "ok" if r["ok"] else "FAILED", r["toolchain"], r["output"], ", ".join(r["sources"] or []), ", ".join(r["outputs"])) for r in rows) or "No builds."
        return text, {"builds": rows}, False

    def t_delete_builds(self, a, ctx):
        ids = a.get("build_ids") or []
        hours = a.get("older_than_hours")
        if not ids and hours is None:
            raise UserError("delete_builds: give build_ids or older_than_hours")
        gone = []
        for bid in ids:
            shutil.rmtree(self.builds.dir(bid), ignore_errors=True)
            gone.append(bid)
        if hours is not None:
            cutoff = time.time() - float(hours) * 3600
            for bid in self.builds.all():
                p = os.path.join(self.builds.root, bid)
                try:
                    if os.path.getmtime(p) < cutoff:
                        shutil.rmtree(p, ignore_errors=True)
                        gone.append(bid)
                except OSError:
                    continue
        return "Deleted %d builds." % len(gone), {"deleted": gone}, False

    def t_run(self, a, ctx):
        bid = a.get("build_id")
        p = self.builds.dir(bid)
        name = a.get("file")
        if not name:
            m = self.builds.meta(bid)
            exes = [o["name"] for o in m.get("outputs", []) if o["kind"] in ("ELF", "PE", "Mach-O") and not o["name"].endswith((".so", ".dll", ".dylib", ".sys"))]
            if len(exes) != 1:
                raise UserError("file: which one? (%s)" % ", ".join(exes) if exes else "build %s made no executable" % bid)
            name = exes[0]
        f = self.builds.out_file(bid, name)
        if not IS_WINDOWS:
            os.chmod(f, 0o755)
        timeout = max(1, min(int(a.get("timeout") or 10), int(self.cfg["timeout"])))
        argv = [f] + [str(x) for x in a.get("args") or []]
        if IS_WINDOWS:
            with open(f, "rb") as fh:
                elf = fh.read(4) == b"\x7fELF"
            wsl = elf and (shutil.which("wsl.exe") or shutil.which("wsl"))
            if elf and not wsl:
                raise UserError("%s is an ELF program: running it needs WSL" % name)
            if wsl:
                argv = [wsl, "-e", "./" + os.path.relpath(f, os.path.join(p, "out")).replace(os.sep, "/")] + argv[1:]
        env = dict(os.environ)
        env["PATH"] = os.path.join(p, "out") + os.pathsep + env.get("PATH", "")
        if not IS_WINDOWS:
            env["LD_LIBRARY_PATH"] = os.path.join(p, "out") + os.pathsep + env.get("LD_LIBRARY_PATH", "")
        with self.jobs:
            try:
                kw = {"creationflags": 0x00000200} if IS_WINDOWS else {"start_new_session": True}  # (a group of its own: stopped whole)
                pr = subprocess.Popen(argv, cwd=os.path.join(p, "out"), env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)
            except OSError as e:
                raise UserError("can't run %s here: %s" % (name, e))
            try:
                so, se = pr.communicate((a.get("stdin") or "").encode("utf-8"), timeout=timeout)
                code, out, err = pr.returncode, decode(so), decode(se)
            except subprocess.TimeoutExpired:
                # What it started goes too.
                kill_tree(pr.pid)
                so, se = pr.communicate()
                code, out, err = None, decode(so), decode(se) + "\n(stopped after %d seconds, with what it started)" % timeout
        res = {"build_id": bid, "file": name, "exit_code": code, "stdout": clip(out, 20000), "stderr": clip(err, 20000)}
        text = "%s exited with %s.\nstdout:\n%s\nstderr:\n%s" % (name, code, res["stdout"], res["stderr"])
        return text, res, False


# ---------------------------------------------------------------------------
# Tasks: commands the settings name, run in the background
# ---------------------------------------------------------------------------

TASK_ARG = re.compile(r"^[A-Za-z0-9_./=:,+@\-]+$")


class Tasks:
    """The settings' `tasks`: {name: {"command": [argv], "cwd": DIR, "args":
    true (more arguments may be given), "env": {NAME: VALUE}}}. Each runs
    detached, through `compile_mcp.py task-run`, which writes its output
    and exit code to the task's directory; nothing but these commands can
    be run."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.root = os.path.join(cfg["work_dir"], "tasks")
        self.lock = threading.Lock()

    def dir(self, tid):
        if not tid or not re.match(r"^[A-Za-z0-9_\-]+$", tid):
            raise UserError("bad task_id")
        d = os.path.join(self.root, tid)
        if not os.path.isdir(d):
            raise UserError("no task %s" % tid)
        return d

    def info(self, tid):
        d = self.dir(tid)
        with open(os.path.join(d, "task.json"), encoding="utf-8") as f:
            m = json.load(f)
        ex = os.path.join(d, "exit.json")
        if os.path.exists(ex):
            with open(ex, encoding="utf-8") as f:
                m.update(json.load(f))
            if m.get("exit_code") is not None:
                m["state"] = "finished"
            else:
                m["state"] = "stopped" if m.get("error") == "stopped" else "failed to start"
        elif pid_alive(m.get("runner_pid"), m.get("started")):
            m["state"] = "running"
            m["seconds"] = round(time.time() - m["started"], 1)
        else:
            m["state"] = "lost"  # the runner died (the machine restarted?)
        m["id"] = tid
        out = os.path.join(d, "output.txt")
        m["output_bytes"] = os.path.getsize(out) if os.path.exists(out) else 0
        return m

    def all(self):
        if not os.path.isdir(self.root):
            return []
        ids = sorted(os.listdir(self.root), reverse=True)
        out = []
        for t in ids[:50]:
            try:
                out.append(self.info(t))
            except (UserError, OSError, ValueError):
                pass
        return out

    def tail(self, tid, lines):
        out = os.path.join(self.dir(tid), "output.txt")
        if not os.path.exists(out):
            return ""
        with open(out, "rb") as f:
            f.seek(0, 2)
            n = f.tell()
            f.seek(max(0, n - 64 * 1024))
            text = decode(f.read())
        return "\n".join(text.splitlines()[-lines:])

    def t_start_task(self, a, ctx):
        name = a.get("name")
        spec = (self.cfg.get("tasks") or {}).get(name)
        if not isinstance(spec, dict) or not spec.get("command"):
            raise UserError("no task %r (the settings name: %s)" % (name, ", ".join(sorted(self.cfg.get("tasks") or {}))))
        args = [str(x) for x in a.get("args") or []]
        if args and not spec.get("args"):
            raise UserError("task %s takes no arguments" % name)
        for x in args:
            if not TASK_ARG.match(x):
                raise UserError("argument %r: only letters, digits and _ . / = : , + @ -" % x)
        argv = [str(x) for x in spec["command"]] + args
        with self.lock:
            for m in self.all():
                if m.get("name") == name and m["state"] == "running":
                    raise UserError("task %s is running already: %s" % (name, m["id"]))
            os.makedirs(self.root, exist_ok=True)
            stamp = time.strftime("%Y%m%d-%H%M%S")
            tid = stamp + "-" + name
            k = 2
            while os.path.exists(os.path.join(self.root, tid)):
                tid = "%s-%d-%s" % (stamp, k, name)
                k += 1
            d = os.path.join(self.root, tid)
            os.makedirs(d)
            meta = {"name": name, "argv": argv, "cwd": spec.get("cwd") or None, "env": {str(k): str(v) for k, v in (spec.get("env") or {}).items()}, "started": time.time()}
            with open(os.path.join(d, "task.json"), "w", encoding="utf-8") as f:
                json.dump(meta, f)
            runner = [sys.executable, os.path.abspath(__file__), "task-run", d]
            kw = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "close_fds": True}
            if IS_WINDOWS:
                flags = 0x00000200 | 0x08000000  # CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
                try:
                    # Out of the app's job object, so it outlives the server.
                    p = subprocess.Popen(runner, creationflags=flags | 0x01000000, **kw)  # CREATE_BREAKAWAY_FROM_JOB
                except OSError:
                    # The app doesn't let its processes leave the job: the task
                    # ends when the app does.
                    p = subprocess.Popen(runner, creationflags=flags, **kw)
                    meta["ends_with_app"] = True
            else:
                p = subprocess.Popen(runner, start_new_session=True, **kw)
            meta["runner_pid"] = p.pid
            with open(os.path.join(d, "task.json"), "w", encoding="utf-8") as f:
                json.dump(meta, f)
        log("task %s: %s" % (tid, " ".join(quote(x) for x in argv)))
        res = {"task_id": tid, "name": name, "argv": argv}
        note = ""
        if meta.get("ends_with_app"):
            res["ends_with_app"] = True
            note = "\n(Windows didn't let it leave the app's job: it ends if the app is closed.)"
        return "Started task %s: %s%s" % (tid, " ".join(quote(x) for x in argv), note), res, False

    def t_task_status(self, a, ctx):
        tid = a.get("task_id")
        if not tid:
            ms = self.all()
            lines = ["%s  %-16s %s" % (m["id"], m["state"], "exit %s" % m.get("exit_code") if m["state"] == "finished" else "") for m in ms]
            return "\n".join(lines) or "no tasks", {"tasks": ms}, False
        m = self.info(tid)
        tail = self.tail(tid, max(1, min(int(a.get("tail") or 20), 500)))
        head = "%s: %s" % (tid, m["state"])
        if m["state"] == "finished":
            head += ", exit code %s after %s s" % (m.get("exit_code"), m.get("seconds"))
        elif m["state"] == "running":
            head += " for %s s" % m.get("seconds")
        elif m.get("error"):
            head += ": %s" % m["error"]
        m["tail"] = tail
        return head + "\n" + tail, m, False

    def t_task_output(self, a, ctx):
        tid = a.get("task_id")
        out = os.path.join(self.dir(tid), "output.txt")
        size = os.path.getsize(out) if os.path.exists(out) else 0
        limit = int(self.cfg["max_read_kb"]) * 1024
        length = max(1, min(int(a.get("length") or limit), limit))
        off = int(a.get("offset") or 0)
        if off < 0:
            off = max(0, size + off)
        off = min(off, size)
        data = b""
        if size:
            with open(out, "rb") as f:
                f.seek(off)
                data = f.read(length)
        nxt = off + len(data)
        res = {"task_id": tid, "offset": off, "next": nxt, "size": size, "text": decode(data)}
        return res["text"] + ("\n(bytes %d-%d of %d; next offset %d)" % (off, nxt, size, nxt)), res, False

    def t_stop_task(self, a, ctx):
        tid = a.get("task_id")
        m = self.info(tid)
        if m["state"] != "running":
            return "%s isn't running (%s)" % (tid, m["state"]), m, False
        kill_tree(m.get("child_pid") or m.get("runner_pid"))
        kill_tree(m.get("runner_pid"))
        with open(os.path.join(self.dir(tid), "exit.json"), "w", encoding="utf-8") as f:
            json.dump({"exit_code": None, "error": "stopped", "seconds": round(time.time() - m["started"], 1)}, f)
        return "Stopped %s" % tid, {"task_id": tid, "stopped": True}, False


def pid_alive(pid, since=None):
    """Is the process still there? With `since` (when it was started), not
    another one given its number since: after a restart the numbers begin
    again, and a lost task looked as if it ran, and stop_task would have
    ended whatever has the number now."""
    if not pid:
        return False
    if IS_WINDOWS:
        import ctypes
        from ctypes import wintypes
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.OpenProcess.restype = wintypes.HANDLE
        k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        h = k.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False  # (gone, or another user's: not ours)
        try:
            code = wintypes.DWORD()
            if not k.GetExitCodeProcess(h, ctypes.byref(code)) or code.value != 259:  # STILL_ACTIVE
                return False
            made, x, y, z = (wintypes.FILETIME() for _ in range(4))
            if since is None or not k.GetProcessTimes(h, *(ctypes.byref(t) for t in (made, x, y, z))):
                return True
            at = ((made.dwHighDateTime << 32) | made.dwLowDateTime) / 1e7 - 11644473600
            return at <= since + 60
        finally:
            k.CloseHandle(h)
    try:
        os.kill(int(pid), 0)
    except OSError:
        return False
    if since is not None:
        try:
            with open("/proc/%d/stat" % int(pid)) as f:
                ticks = int(f.read().rsplit(")", 1)[1].split()[19])
            with open("/proc/stat") as f:
                boot = next(int(l.split()[1]) for l in f if l.startswith("btime"))
            return boot + ticks / os.sysconf("SC_CLK_TCK") <= since + 60
        except (OSError, ValueError, IndexError, StopIteration):
            pass  # (no /proc)
    return True


def kill_tree(pid):
    if not pid:
        return
    if IS_WINDOWS:
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(int(pid))], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return
    try:
        os.killpg(os.getpgid(int(pid)), 15)
    except OSError:
        pass


def task_run(d):
    """The detached runner: the task's command, its output to output.txt,
    then exit.json with the exit code."""
    with open(os.path.join(d, "task.json"), encoding="utf-8") as f:
        meta = json.load(f)
    started = time.time()
    res = {}
    with open(os.path.join(d, "output.txt"), "wb") as out:
        env = dict(os.environ)
        env.update(meta.get("env") or {})
        try:
            p = subprocess.Popen(meta["argv"], cwd=meta.get("cwd"), env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
        except OSError as e:
            res = {"exit_code": None, "error": "can't start: %s" % e}
        else:
            meta["child_pid"] = p.pid
            with open(os.path.join(d, "task.json"), "w", encoding="utf-8") as f:
                json.dump(meta, f)
            res = {"exit_code": p.wait()}
    res["seconds"] = round(time.time() - started, 1)
    res["finished"] = time.time()
    with open(os.path.join(d, "exit.json"), "w", encoding="utf-8") as f:
        json.dump(res, f)
    return 0


def quote(s):
    return s if re.match(r"^[A-Za-z0-9_./=:,+\-@%]+$", s) else "'" + s.replace("'", "'\\''") + "'"


# ---------------------------------------------------------------------------
# MCP (JSON-RPC)
# ---------------------------------------------------------------------------

INSTRUCTIONS = (
    "Compiles C and C++ on the build machine. Call list_toolchains first to see the compilers "
    "(gcc, clang, cross compilers, also inside WSL; MSVC with x64/x86/arm64). compile takes the source files' text, "
    "or reads them in place under a source_root the server allows, and returns messages and output files; fetch a "
    "file with get_output or its URL, or copy_outputs_to an allowed folder."
)


class Mcp:
    def __init__(self, compiler):
        self.c = compiler

    def handle(self, msg, ctx):
        """The response to one JSON-RPC message, or None (notifications)."""
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return err(None, -32600, "not a JSON-RPC 2.0 message")
        mid = msg.get("id")
        method = msg.get("method")
        if method is None:
            return None  # a response from the client: nothing asked, nothing to do
        if mid is None:
            return None  # notifications/initialized, notifications/cancelled, ...
        params = msg.get("params") or {}
        try:
            if method == "initialize":
                asked = params.get("protocolVersion")
                ver = asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
                client = params.get("clientInfo") or {}
                log("client %s %s (protocol %s)" % (client.get("name", "?"), client.get("version", ""), ver))
                return ok(mid, {"protocolVersion": ver, "capabilities": {"tools": {"listChanged": False}}, "serverInfo": {"name": SERVER_NAME, "title": "Compiler", "version": VERSION}, "instructions": INSTRUCTIONS})
            if method == "ping":
                return ok(mid, {})
            if method == "tools/list":
                return ok(mid, {"tools": tool_defs(self.c.cfg)})
            if method == "tools/call":
                name = params.get("name")
                try:
                    text, data, is_error = self.c.call(name, params.get("arguments"), ctx)
                except KeyError:
                    return err(mid, -32602, "unknown tool %r" % name)
                except UserError as e:
                    return ok(mid, {"content": [{"type": "text", "text": str(e)}], "isError": True})
                result = {"content": [{"type": "text", "text": text}], "isError": bool(is_error)}
                if isinstance(data, dict):
                    result["structuredContent"] = data
                return ok(mid, result)
            if method in ("resources/list", "resources/templates/list"):
                return ok(mid, {"resources" if method == "resources/list" else "resourceTemplates": []})
            if method == "prompts/list":
                return ok(mid, {"prompts": []})
            return err(mid, -32601, "method not found: %s" % method)
        except UserError as e:
            return err(mid, -32602, str(e))
        except Exception as e:  # noqa: BLE001 (report, keep serving)
            log("error in %s: %r" % (method, e))
            import traceback

            traceback.print_exc()
            return err(mid, -32603, "internal error: %s" % e)

    def handle_body(self, body, ctx):
        """A request body (one message or a batch): the response, or None."""
        if isinstance(body, list):
            out = [r for r in (self.handle(m, ctx) for m in body) if r is not None]
            return out or None
        return self.handle(body, ctx)


def ok(mid, result):
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def err(mid, code, message):
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


# ---------------------------------------------------------------------------
# HTTP: Streamable HTTP (/mcp), HTTP+SSE (/sse, /messages), downloads
# ---------------------------------------------------------------------------


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, cfg, mcp):
        if ":" in addr[0]:
            self.address_family = socket.AF_INET6
        self.cfg = cfg
        self.mcp = mcp
        self.sessions = {}  # Streamable HTTP session ids
        self.streams = {}  # HTTP+SSE: session id -> queue
        self.lock = threading.Lock()
        super().__init__(addr, handler)


class Handler(BaseHTTPRequestHandler):
    server: Server
    protocol_version = "HTTP/1.1"
    server_version = "%s/%s" % (SERVER_NAME, VERSION)

    def log_message(self, fmt, *args):
        log("%s %s" % (self.address_string(), fmt % args))

    # -- helpers --
    def send(self, code, body=b"", ctype="application/json", headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.cors()
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def cors(self):
        origin = self.headers.get("Origin")
        if origin and origin in (self.server.cfg.get("allowed_origins") or []):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Expose-Headers", "Mcp-Session-Id")

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 64 * 1024 * 1024:
            raise UserError("request too large")
        return self.rfile.read(n) if n else b""

    def allowed(self):
        """Authentication, and the Origin check against DNS rebinding."""
        cfg = self.server.cfg
        token = cfg.get("token")
        origin = self.headers.get("Origin")
        if origin and origin not in (cfg.get("allowed_origins") or []) and not token:
            self.send(403, err(None, -32000, "Origin %s not allowed" % origin))
            return False
        if not token:
            return True
        given = None
        auth = self.headers.get("Authorization") or ""
        if auth.lower().startswith("bearer "):
            given = auth[7:].strip()
        if given is None:
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            given = (q.get("token") or [None])[0]
        if given is None or not hmac.compare_digest(given.encode(), token.encode()):
            self.send(401, err(None, -32001, "unauthorized: send Authorization: Bearer <token>"), headers={"WWW-Authenticate": 'Bearer realm="compile-mcp"'})
            return False
        return True

    def ctx(self):
        cfg = self.server.cfg
        if cfg.get("public_url"):
            return {"base_url": cfg["public_url"].rstrip("/")}
        scheme = "https" if cfg.get("tls_cert") else "http"
        host = self.headers.get("Host") or "%s:%s" % (cfg["host"], cfg["port"])
        return {"base_url": "%s://%s" % (scheme, host)}

    # -- routes --
    def do_OPTIONS(self):
        self.send_response(204)
        self.cors()
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path in ("/", "/health"):
            return self.send(200, {"name": SERVER_NAME, "version": VERSION, "mcp": "/mcp", "sse": "/sse", "auth": bool(self.server.cfg.get("token"))})
        if not self.allowed():
            return None
        if path == "/mcp":
            # No server-initiated messages: no stream to open.
            return self.send(405, err(None, -32000, "use POST"), headers={"Allow": "POST, DELETE"})
        if path == "/sse":
            return self.sse()
        m = re.match(r"^/builds/([^/]+)/(.+)$", path)
        if m:
            return self.download(m.group(1), urllib.parse.unquote(m.group(2)))
        return self.send(404, err(None, -32000, "not found"))

    def do_HEAD(self):
        return self.do_GET()

    def do_DELETE(self):
        if not self.allowed():
            return None
        sid = self.headers.get("Mcp-Session-Id")
        with self.server.lock:
            self.server.sessions.pop(sid, None)
        return self.send(200, b"", "text/plain")

    def do_POST(self):
        parts = urllib.parse.urlsplit(self.path)
        if not self.allowed():
            return None
        try:
            raw = self.body()
            msg = json.loads(raw.decode("utf-8")) if raw else None
        except (ValueError, UserError) as e:
            return self.send(400, err(None, -32700, "parse error: %s" % e))
        if parts.path == "/mcp":
            return self.streamable(msg)
        if parts.path == "/messages":
            sid = (urllib.parse.parse_qs(parts.query).get("sessionId") or [None])[0]
            with self.server.lock:
                q = self.server.streams.get(sid)
            if q is None:
                return self.send(404, err(None, -32000, "no such session; open /sse first"))
            resp = self.server.mcp.handle_body(msg, self.ctx())
            if resp is not None:
                q.put(resp)
            return self.send(202, b"Accepted", "text/plain")
        return self.send(404, err(None, -32000, "not found"))

    def streamable(self, msg):
        headers = {}
        sid = self.headers.get("Mcp-Session-Id")
        is_init = isinstance(msg, dict) and msg.get("method") == "initialize"
        if is_init:
            sid = secrets.token_hex(16)
            with self.server.lock:
                self.server.sessions[sid] = time.time()
            headers["Mcp-Session-Id"] = sid
        elif sid:
            with self.server.lock:
                known = sid in self.server.sessions
            if not known:
                # Restarted server: the client starts a new session.
                return self.send(404, err(None, -32001, "session expired; initialize again"))
        resp = self.server.mcp.handle_body(msg, self.ctx())
        if resp is None:
            return self.send(202, b"", "application/json", headers)
        return self.send(200, resp, "application/json", headers)

    def sse(self):
        sid = secrets.token_hex(16)
        q = queue.Queue()
        with self.server.lock:
            self.server.streams[sid] = q
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.cors()
        self.end_headers()
        self.close_connection = True
        try:
            self.wfile.write(("event: endpoint\ndata: /messages?sessionId=%s\n\n" % sid).encode())
            self.wfile.flush()
            while True:
                try:
                    m = q.get(timeout=15)
                except queue.Empty:
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
                    continue
                self.wfile.write(("event: message\ndata: %s\n\n" % json.dumps(m)).encode())
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            with self.server.lock:
                self.server.streams.pop(sid, None)

    def download(self, bid, name):
        try:
            f = self.server.mcp.c.builds.out_file(bid, name)
        except UserError as e:
            return self.send(404, err(None, -32000, str(e)))
        size = os.path.getsize(f)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.send_header("Content-Disposition", 'attachment; filename="%s"' % os.path.basename(f))
        self.cors()
        self.end_headers()
        if self.command == "HEAD":
            return None
        with open(f, "rb") as fh:
            shutil.copyfileobj(fh, self.wfile)
        return None


def serve_http(cfg):
    if not cfg["token"] and not cfg["no_auth"] and not is_loopback(cfg["host"]):
        raise UserError(
            "listening on %s without a token would let anyone on the network run compilers here. "
            "Give --token-file FILE (make one with `%s token`) or --token, or --no-auth if the network is yours alone." % (cfg["host"], os.path.basename(sys.argv[0]))
        )
    compiler = Compiler(cfg)
    tcs = compiler.toolchains()
    srv = Server((cfg["host"], int(cfg["port"])), Handler, cfg, Mcp(compiler))
    scheme = "http"
    if cfg.get("tls_cert"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cfg["tls_cert"], cfg.get("tls_key"))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        scheme = "https"
    host = cfg["host"]
    shown = "[%s]" % host if ":" in host else host
    log("%s %s: %d toolchains (%s)" % (SERVER_NAME, VERSION, len(tcs), ", ".join(t.id for t in tcs) or "none"))
    log("MCP (Streamable HTTP): %s://%s:%s/mcp   older clients (HTTP+SSE): /sse" % (scheme, shown, srv.server_address[1]))
    log("authentication: %s; builds in %s" % ("bearer token" if cfg["token"] else "none", compiler.builds.root))
    if cfg.get("_ready"):
        cfg["_ready"](srv)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


def serve_stdio(cfg):
    mcp = Mcp(Compiler(cfg))
    out_lock = threading.Lock()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError as e:
            resp = err(None, -32700, "parse error: %s" % e)
        else:
            resp = mcp.handle_body(msg, {})
        if resp is not None:
            with out_lock:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()


# ---------------------------------------------------------------------------
# connect: stdio <-> HTTP bridge
# ---------------------------------------------------------------------------


def mcp_url(url, transport="http"):
    """The endpoint for `url` (a server address, or an endpoint already)."""
    u = url.rstrip("/")
    for suffix in ("/mcp", "/sse"):
        if u.endswith(suffix):
            u = u[: -len(suffix)]
    if "://" not in u:
        u = "http://" + u
    return u + ("/sse" if transport == "sse" else "/mcp")


def bridge(url, token, insecure=False, cafile=None, timeout=900):
    """Pass MCP messages between stdin/stdout and a Streamable HTTP server."""
    url = mcp_url(url)
    state = {"session": None, "protocol": None}
    out_lock = threading.Lock()
    sslctx = None
    if url.startswith("https"):
        sslctx = ssl.create_default_context(cafile=cafile)
        if insecure:
            sslctx.check_hostname = False
            sslctx.verify_mode = ssl.CERT_NONE

    def emit(obj):
        with out_lock:
            sys.stdout.write(json.dumps(obj) + "\n")
            sys.stdout.flush()

    def fail(msg, text):
        ids = [m.get("id") for m in (msg if isinstance(msg, list) else [msg]) if isinstance(m, dict) and m.get("id") is not None and m.get("method")]
        for i in ids:
            emit(err(i, -32000, text))
        if not ids:
            log(text)

    def post(line, msg):
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if token:
            headers["Authorization"] = "Bearer " + token
        if state["session"]:
            headers["Mcp-Session-Id"] = state["session"]
        if state["protocol"]:
            headers["MCP-Protocol-Version"] = state["protocol"]
        req = urllib.request.Request(url, data=line.encode("utf-8"), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=sslctx) as resp:
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    state["session"] = sid
                ctype = resp.headers.get("Content-Type") or ""
                if ctype.startswith("text/event-stream"):
                    data = []
                    for raw in resp:
                        l = raw.decode("utf-8").rstrip("\r\n")
                        if l.startswith("data:"):
                            data.append(l[5:].lstrip())
                        elif not l and data:
                            emit(json.loads("\n".join(data)))
                            data = []
                    if data:
                        emit(json.loads("\n".join(data)))
                    return
                body = resp.read()
                if resp.status == 202 or not body.strip():
                    return
                obj = json.loads(body.decode("utf-8"))
                if isinstance(msg, dict) and msg.get("method") == "initialize" and isinstance(obj, dict):
                    state["protocol"] = (obj.get("result") or {}).get("protocolVersion")
                for o in obj if isinstance(obj, list) else [obj]:
                    emit(o)
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")
            try:
                text = json.loads(text)["error"]["message"]
            except (ValueError, KeyError, TypeError):
                pass
            if e.code == 404 and state["session"]:
                state["session"] = None
            fail(msg, "compile-mcp at %s: HTTP %s: %s" % (url, e.code, text))
        except (urllib.error.URLError, OSError, ValueError) as e:
            fail(msg, "compile-mcp at %s: can't reach it: %s" % (url, getattr(e, "reason", e)))

    threads = []
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            emit(err(None, -32700, "parse error"))
            continue
        # initialize first, on its own; then calls in parallel (a long
        # compile doesn't hold up a ping).
        if isinstance(msg, dict) and msg.get("method") == "initialize":
            post(line, msg)
            continue
        t = threading.Thread(target=post, args=(line, msg), daemon=True)
        t.start()
        threads.append(t)
        threads = [t for t in threads if t.is_alive()]
    for t in threads:
        t.join()


# ---------------------------------------------------------------------------
# Setting up AI apps
# ---------------------------------------------------------------------------

APPS = ("claude-code", "claude-desktop", "cursor", "vscode", "windsurf", "codex", "gemini", "opencode")


def app_config_path(app):
    home = os.path.expanduser("~")
    if sys.platform == "darwin":
        support = os.path.join(home, "Library", "Application Support")
    elif IS_WINDOWS:
        support = os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
    else:
        support = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
    desktop = os.path.join(support, "Claude", "claude_desktop_config.json")
    if IS_WINDOWS:
        # The Microsoft Store app keeps its files in its package's folder.
        local = os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
        store = sorted(glob.glob(os.path.join(local, "Packages", "Claude_*", "LocalCache", "Roaming", "Claude")))
        if store:
            desktop = os.path.join(store[0], "claude_desktop_config.json")
    return {
        "claude-code": os.path.join(home, ".claude.json"),
        "claude-desktop": desktop,
        "cursor": os.path.join(home, ".cursor", "mcp.json"),
        "vscode": os.path.join(support, "Code", "User", "mcp.json"),
        "windsurf": os.path.join(home, ".codeium", "windsurf", "mcp_config.json"),
        "codex": os.path.join(home, ".codex", "config.toml"),
        "gemini": os.path.join(home, ".gemini", "settings.json"),
        "opencode": os.path.join(home, ".config", "opencode", "opencode.json"),
    }[app]


def servers_key(app):
    return {"vscode": "servers", "opencode": "mcp"}.get(app, "mcpServers")


def client_entry(app, url, token, transport, token_file=None):
    """The app's configuration entry for the server. transport: http, sse
    (the older HTTP+SSE transport) or stdio (through `connect`)."""
    if app == "claude-desktop" and transport != "stdio":
        transport = "stdio"  # its config file only starts local commands
    if app == "codex" and transport == "sse":
        raise UserError("Codex doesn't speak HTTP+SSE: use --transport http or stdio")
    headers = {"Authorization": "Bearer " + token} if token else {}
    if transport == "stdio":
        command = sys.executable
        if token_file:
            auth = ["--token-file", os.path.abspath(os.path.expanduser(token_file))]
        else:
            auth = ["--token", token] if token else []
        args = [os.path.abspath(__file__), "connect", mcp_url(url)] + auth
        if app == "vscode":
            return {"type": "stdio", "command": command, "args": args}
        if app == "claude-code":
            return {"type": "stdio", "command": command, "args": args, "env": {}}
        if app == "opencode":
            return {"type": "local", "command": [command] + args, "enabled": True}
        return {"command": command, "args": args}
    u = mcp_url(url, transport)
    if app == "claude-code":
        e = {"type": transport, "url": u}
    elif app == "vscode":
        e = {"type": transport, "url": u}
    elif app == "windsurf":
        e = {"serverUrl": u}
    elif app == "gemini":
        e = {"httpUrl" if transport == "http" else "url": u}
    elif app == "opencode":
        e = {"type": "remote", "url": u, "enabled": True}
    else:  # cursor, codex
        e = {"url": u}
    if headers:
        e["headers"] = headers
    return e


def toml_str(s):
    return json.dumps(s)


def codex_section(name, entry):
    lines = ["[mcp_servers.%s]" % name]
    if "url" in entry:
        lines.append("url = %s" % toml_str(entry["url"]))
        if entry.get("headers"):
            lines.append("http_headers = { %s }" % ", ".join("%s = %s" % (toml_str(k), toml_str(v)) for k, v in entry["headers"].items()))
    else:
        lines.append("command = %s" % toml_str(entry["command"]))
        lines.append("args = [%s]" % ", ".join(toml_str(a) for a in entry["args"]))
    return "\n".join(lines) + "\n"


def without_codex_section(text, name):
    out = []
    skip = False
    for line in text.splitlines(keepends=True):
        s = line.strip()
        if s.startswith("["):
            t = s.strip("[]").strip()
            skip = t == "mcp_servers." + name or t.startswith("mcp_servers.%s." % name)
        if not skip:
            out.append(line)
    return "".join(out).rstrip("\n") + ("\n" if out else "")


def update_json(text, app, name, entry):
    data = json.loads(text) if text and text.strip() else {}
    if not isinstance(data, dict):
        raise UserError("the configuration file isn't a JSON object")
    servers = data.setdefault(servers_key(app), {})
    if entry is None:
        servers.pop(name, None)
    else:
        servers[name] = entry
    if app == "opencode":
        data.setdefault("$schema", "https://opencode.ai/config.json")
    return json.dumps(data, indent=2) + "\n"


def install(app, name, url, token, transport, remove=False, dry_run=False, token_file=None):
    entry = None if remove else client_entry(app, url, token, transport, token_file)
    if app == "claude-code" and shutil.which("claude") and not dry_run:
        subprocess.run(["claude", "mcp", "remove", "--scope", "user", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if remove:
            return "removed %s from Claude Code" % name
        p = subprocess.run(["claude", "mcp", "add-json", "--scope", "user", name, json.dumps(entry)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if p.returncode != 0:
            raise UserError("claude mcp add-json: %s" % decode(p.stdout).strip())
        return "added %s to Claude Code (user scope)" % name
    path = app_config_path(app)
    old = None
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            old = f.read()
    if app == "codex":
        new = without_codex_section(old or "", name)
        if entry is not None:
            new = (new + "\n" if new.strip() else "") + codex_section(name, entry)
    else:
        try:
            new = update_json(old, app, name, entry)
        except ValueError as e:
            raise UserError("%s: %s" % (path, e))
    if dry_run:
        return new
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if old is not None:
        shutil.copyfile(path, path + ".bak")
    with open(path, "w", encoding="utf-8") as f:
        f.write(new)
    return "%s %s in %s%s" % ("removed" if remove else "wrote", name, path, " (old file: .bak)" if old is not None else "")


def snippet(app, name, url, token, transport, token_file=None):
    entry = client_entry(app, url, token, transport, token_file)
    if app == "codex":
        return codex_section(name, entry)
    return json.dumps({servers_key(app): {name: entry}}, indent=2)


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["task-run"] and len(argv) == 2:
        return task_run(argv[1])
    cmds = ("serve", "connect", "toolchains", "token", "config", "install")
    if not argv or argv[0] not in cmds + ("-h", "--help", "--version"):
        argv.insert(0, "serve")
    ap = argparse.ArgumentParser(prog="compile_mcp.py", description="An MCP server that compiles C and C++ (gcc, clang, MSVC from an EWDK).")
    ap.add_argument("--version", action="version", version="%s %s" % (SERVER_NAME, VERSION))
    sub = ap.add_subparsers(dest="cmd")

    def server_opts(p):
        p.add_argument("-c", "--config", help="JSON settings file (keys as the long options, with _)")
        p.add_argument("--work-dir", help="where builds go (default %s)" % default_work_dir())
        p.add_argument("--ewdk", action="append", help="a mounted EWDK (e.g. E:\\); default: any drive with BuildEnv\\SetupBuildEnv.cmd")
        p.add_argument("--no-msvc", action="store_true", default=None, help="don't look for MSVC")
        p.add_argument("--path", action="append", help="also look for compilers in DIR")
        p.add_argument("--no-wsl", action="store_true", default=None, help="Windows: don't offer the compilers inside WSL")
        p.add_argument("--source-root", action="append", dest="source_roots", help="a folder compile may read sources from in place (repeatable)")
        p.add_argument("--output-root", action="append", dest="output_roots", help="a folder compile may copy outputs to (repeatable; default: the source roots)")

    s = sub.add_parser("serve", help="serve MCP over HTTP (default) or stdio")
    s.add_argument("--host", help="address to listen on (default 127.0.0.1; 0.0.0.0 for all)")
    s.add_argument("-p", "--port", type=int, help="port (default 8765)")
    s.add_argument("--token", help="the bearer token clients must send")
    s.add_argument("--token-file", help="read the token from FILE")
    s.add_argument("--no-auth", action="store_true", default=None, help="no token, even on a network address")
    s.add_argument("--stdio", action="store_true", help="speak MCP on stdin/stdout instead of HTTP")
    s.add_argument("--jobs", type=int, help="builds at the same time (default 2)")
    s.add_argument("--timeout", type=int, help="seconds per compiler run (default 120)")
    s.add_argument("--keep-hours", type=float, help="keep builds this long (default 24)")
    s.add_argument("--keep-builds", type=int, help="keep at most this many builds (default 200)")
    s.add_argument("--allow-run", action="store_true", default=None, help="add a `run` tool that runs built programs on this machine")
    s.add_argument("--tasks", help="JSON file of named commands to offer as background tasks (start_task, task_status, task_output, stop_task)")
    s.add_argument("--allow-any-flags", action="store_true", default=None, help="don't refuse compiler flags that load plugins or write elsewhere")
    s.add_argument("--public-url", help="base URL for download links (behind a proxy)")
    s.add_argument("--allowed-origin", action="append", dest="allowed_origins", help="a browser origin allowed to call (repeatable)")
    s.add_argument("--tls-cert", help="serve HTTPS with this certificate (PEM)")
    s.add_argument("--tls-key", help="its private key (PEM)")
    server_opts(s)

    t = sub.add_parser("toolchains", help="list the compilers found, and exit")
    server_opts(t)
    t.add_argument("--json", action="store_true")

    sub.add_parser("token", help="print a new random token")

    def client_opts(p, apps=True):
        if apps:
            p.add_argument("app", choices=APPS + ("all",))
        p.add_argument("--url", required=True, help="the server, e.g. http://buildbox:8765")
        p.add_argument("--token", help="the server's token")
        p.add_argument("--token-file", help="read the token from FILE")
        p.add_argument("--name", default="compile", help="the server's name in the app (default compile)")
        p.add_argument("--transport", choices=("http", "sse", "stdio"), default="http", help="http (Streamable HTTP, default), sse (older apps), stdio (through `connect`, for apps that only start local commands)")

    c = sub.add_parser("connect", help="bridge stdin/stdout to a server over HTTP (for apps that only start local commands)")
    c.add_argument("url", help="the server, e.g. http://buildbox:8765")
    c.add_argument("--token", help="the server's token (or COMPILE_MCP_TOKEN)")
    c.add_argument("--token-file")
    c.add_argument("--cafile", help="CA certificate for an https server")
    c.add_argument("--insecure", action="store_true", help="don't check the https server's certificate")

    cf = sub.add_parser("config", help="print the configuration entry for an AI app")
    client_opts(cf)
    ins = sub.add_parser("install", help="add the server to an AI app's configuration")
    client_opts(ins)
    ins.add_argument("--remove", action="store_true", help="remove it instead")
    ins.add_argument("--dry-run", action="store_true", help="print the new file instead of writing it")

    a = ap.parse_args(argv)
    try:
        if a.cmd == "token":
            print(secrets.token_urlsafe(32))
            return 0
        if a.cmd in ("serve", "toolchains"):
            over = {k: getattr(a, k, None) for k in DEFAULTS}
            cfg = load_config(a.config, over)
            if a.cmd == "toolchains":
                tcs = discover(cfg)
                if a.json:
                    print(json.dumps([t.info() for t in tcs], indent=1))
                else:
                    for tc in tcs:
                        arches = list(tc.arches or (tc.msvc.arches if tc.msvc else []))
                        print("%-28s %-8s %-28s %s%s" % (tc.id, tc.family, tc.target, tc.version, "  [%s]" % ", ".join(arches) if arches else ""))
                    if not tcs:
                        print("no compilers found")
                return 0
            if a.stdio:
                serve_stdio(cfg)
            else:
                serve_http(cfg)
            return 0
        token = getattr(a, "token", None)
        if getattr(a, "token_file", None):
            token = resolve_token({"token_file": a.token_file})
        if a.cmd == "connect":
            bridge(a.url, token or os.environ.get("COMPILE_MCP_TOKEN"), a.insecure, a.cafile)
            return 0
        apps = APPS if a.app == "all" else (a.app,)
        for app in apps:
            if a.cmd == "config":
                print("# %s (%s)" % (app, app_config_path(app)))
                print(snippet(app, a.name, a.url, token, a.transport, a.token_file))
            else:
                try:
                    print(install(app, a.name, a.url, token, a.transport, a.remove, a.dry_run, a.token_file))
                except UserError as e:
                    if a.app != "all":
                        raise
                    print("%s: %s" % (app, e), file=sys.stderr)
        return 0
    except UserError as e:
        print("compile_mcp: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
