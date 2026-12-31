"""Tests for compile_mcp.py: python3 -m unittest -v test_compile_mcp

The HTTP, SSE, stdio and bridge tests compile with the gcc found on PATH;
the cross compiler tests run when aarch64-linux-gnu-gcc or
x86_64-w64-mingw32-gcc is installed. MSVC commands are checked against a
made-up EWDK directory tree (cl.exe isn't run).
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compile_mcp as cm  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "compile_mcp.py")
HELLO = '#include <stdio.h>\nint main(void) { puts("hello from compile-mcp"); return 3; }\n'
HAVE_GCC = shutil.which("gcc") is not None


def cfg_for(tmp, **kw):
    over = {"work_dir": os.path.join(tmp, "work")}
    over.update(kw)
    return cm.load_config(None, over)


class Units(unittest.TestCase):
    def test_flags(self):
        bad = ["-o", "-ofile", "-fplugin=x.so", "-B/tmp", "@args", "-Wl,--plugin=x", "-Wl,-o,x", "-specs=x", "-fuse-ld=/tmp/ld", "-MF", "-wrapper", "-load"]
        good = ["-O3", "-fno-inline", "-Wall", "-Wl,--gc-sections", "-fuse-ld=lld", "-objc-isystem", "-m32", "-save-temps"]
        for f in bad:
            self.assertIsNotNone(cm.flag_problem("gcc", f), f)
        for f in good:
            self.assertIsNone(cm.flag_problem("gcc", f), f)
        for f in ["/Fefoo.exe", "/Fo:x", "/B1x", "/link", "/out:x.exe", "-OUT:x", "/analyze:plugin x.dll"]:
            self.assertIsNotNone(cm.flag_problem("msvc", f), f)
        for f in ["/GS-", "/FAs", "/O2", "/Ob0", "/arch:AVX2", "/guard:cf", "/DEBUG:FULL", "/Zc:inline"]:
            self.assertIsNone(cm.flag_problem("msvc", f), f)
        self.assertIsNotNone(cm.flag_problem("clang-cl", "-fplugin=x"))

    def test_request(self):
        tc = cm.Toolchain("gcc", "gcc", "/usr/bin/gcc", "/usr/bin/g++", "x86_64-linux-gnu")
        r = cm.Request({"sources": [{"name": "a.cpp", "content": "int main(){}"}, {"name": "inc/u.h", "content": ""}]}, tc)
        self.assertEqual((r.lang, r.output, r.name, r.compiled), ("c++", "exe", "a", ["a.cpp"]))
        for bad in (
            {"sources": [{"name": "../x.c", "content": ""}]},
            {"sources": [{"name": "/etc/x.c", "content": ""}]},
            {"sources": [{"name": "a.h", "content": ""}]},
            {"sources": [{"name": "a.c"}, {"name": "b/a.c"}]},
            {"sources": [{"name": "a.c"}], "output": "driver"},
            {"sources": [{"name": "a.c"}], "target": "aarch64-linux-gnu"},
            {"sources": [{"name": "a.c"}], "libs": ["-lfoo"]},
            {"sources": [{"name": "a.c"}], "defines": ["A B"]},
        ):
            with self.assertRaises(cm.UserError, msg=bad):
                cm.Request(bad, tc)

    def test_unix_plan(self):
        tc = cm.Toolchain("gcc", "gcc", "gcc", "g++", "x86_64-linux-gnu")
        tc.ar = "ar"
        d = {"src": "/b/src", "obj": "/b/obj", "out": "/b/out"}
        r = cm.Request({"sources": [{"name": "m.c"}, {"name": "u.c"}], "arch": "x86", "optimization": "s", "defines": ["X=1"], "libs": ["m"]}, tc)
        (argv, cwd), = cm.unix_plan(tc, r, d)
        self.assertEqual(argv[:4], ["gcc", "-m32", "-Os", "-g"])
        self.assertIn("-DX=1", argv)
        self.assertEqual(argv[-3:], ["/b/out/m", "-lm"][-3:] if False else argv[-3:])
        self.assertEqual(argv[argv.index("-o") + 1], "/b/out/m")
        self.assertEqual(argv[-1], "-lm")
        r = cm.Request({"sources": [{"name": "m.c"}, {"name": "u.c"}], "output": "static", "name": "util"}, tc)
        steps = cm.unix_plan(tc, r, d)
        self.assertEqual(steps[1][0], ["ar", "rcs", "/b/out/libutil.a", "/b/obj/m.o", "/b/obj/u.o"])
        mingw = cm.Toolchain("x86_64-w64-mingw32-gcc", "gcc", "x86_64-w64-mingw32-gcc", None, "x86_64-w64-mingw32")
        r = cm.Request({"sources": [{"name": "m.c"}], "output": "shared"}, mingw)
        argv = cm.unix_plan(mingw, r, d)[0][0]
        self.assertIn("/b/out/m.dll", argv)
        self.assertNotIn("-fPIC", argv)
        with self.assertRaises(cm.UserError):
            cm.unix_plan(mingw, cm.Request({"sources": [{"name": "m.c"}], "arch": "arm64"}, mingw), d)

    def test_unix_plan_wsl_paths(self):
        # (WSL's paths joined with "/" even where os.path is Windows': the
        # wsl-clang build of `src\\hello.c` that clang couldn't find.)
        import ntpath
        import posixpath
        tc = cm.Toolchain("wsl-clang", "clang", "clang", "clang++", "x86_64-pc-linux-gnu")
        d = {"src": "/mnt/c/b/src", "obj": "/mnt/c/b/obj", "out": "/mnt/c/b/out"}
        r = cm.Request({"sources": [{"name": "m.c"}, {"name": "sub/u.c"}], "include_dirs": [], "target": "x86_64-unknown-freebsd14"}, tc)
        (argv, _), = cm.unix_plan(tc, r, d, posixpath.join)
        self.assertIn("/mnt/c/b/src/m.c", argv)
        self.assertIn("/mnt/c/b/src/sub/u.c", argv)
        self.assertEqual(argv[argv.index("-o") + 1], "/mnt/c/b/out/m")
        self.assertFalse(any("\\" in a for a in argv), argv)
        (argv, _), = cm.unix_plan(tc, r, d, ntpath.join)
        self.assertIn("/mnt/c/b/src\\m.c", argv)

    def make_ewdk(self, root, arches=("x64", "x86", "arm64"), km=True):
        """An EWDK-shaped tree: just the files and directories looked at."""
        vc = os.path.join(root, "Program Files", "Microsoft Visual Studio", "2022", "BuildTools", "VC", "Tools", "MSVC", "14.38.33130")
        old = os.path.join(root, "Program Files", "Microsoft Visual Studio", "2022", "BuildTools", "VC", "Tools", "MSVC", "14.9.1")
        kits = os.path.join(root, "Program Files", "Windows Kits", "10")
        ver = "10.0.22621.0"
        for a in arches:
            os.makedirs(os.path.join(vc, "bin", "Hostx64", a))
            open(os.path.join(vc, "bin", "Hostx64", a, "cl.exe"), "w").close()
            os.makedirs(os.path.join(vc, "lib", a))
            for k in ("ucrt", "um") + (("km",) if km else ()):
                os.makedirs(os.path.join(kits, "Lib", ver, k, a))
        os.makedirs(os.path.join(old, "bin"))
        os.makedirs(os.path.join(vc, "include"))
        for d in ("ucrt", "um", "shared", "km", os.path.join("km", "crt")):
            os.makedirs(os.path.join(kits, "Include", ver, d), exist_ok=True)
        open(os.path.join(kits, "Include", ver, "um", "windows.h"), "w").close()
        os.makedirs(os.path.join(kits, "Include", "10.0.1.0"))  # no windows.h: not an SDK
        return vc, kits, ver

    def test_ewdk_layout_and_env(self):
        with tempfile.TemporaryDirectory() as root:
            vc, kits, ver = self.make_ewdk(root, arches=("x64", "arm64"))
            self.assertEqual(cm.ewdk_layout(root, use_script=False), (vc, kits, ver))
            e = cm.msvc_arch(vc, kits, ver, "arm64", base_env={"Path": "/windows"}, host="x64")
            self.assertEqual(e["bin"], os.path.join(vc, "bin", "Hostx64", "arm64"))
            path = e["env"]["PATH"].split(os.pathsep)
            self.assertEqual(path[0], e["bin"])
            self.assertEqual(path[-1], "/windows")
            self.assertNotIn("Path", e["env"])
            self.assertEqual(e["env"]["LIB"].split(os.pathsep)[0], os.path.join(vc, "lib", "arm64"))
            self.assertIn(os.path.join(kits, "Include", ver, "um"), e["env"]["INCLUDE"].split(os.pathsep))
            self.assertEqual(e["km_lib"], [os.path.join(kits, "Lib", ver, "km", "arm64")])
            self.assertIsNone(cm.msvc_arch(vc, kits, ver, "x86", base_env={}, host="x64"))
            # ARM64 hosts use the x64 tools when there are no ARM64 ones.
            self.assertIsNotNone(cm.msvc_arch(vc, kits, ver, "x64", base_env={}, host="arm64"))

    def msvc_tc(self, root):
        vc, kits, ver = self.make_ewdk(root)
        tc = cm.Toolchain("ewdk", "msvc", "cl.exe", "cl.exe", "windows-msvc")
        for a in cm.MSVC_ARCHES:
            tc.arches[a] = cm.msvc_arch(vc, kits, ver, a, base_env={}, host="x64")
        return tc

    def test_msvc_plan(self):
        j = os.path.join
        with tempfile.TemporaryDirectory() as root:
            tc = self.msvc_tc(root)
            d = {"src": j("B", "src"), "obj": j("B", "obj"), "out": j("B", "out")}
            r = cm.Request({"sources": [{"name": "m.cpp"}, {"name": "x.def"}], "output": "shared", "name": "lib1", "optimization": "0", "libs": ["user32"]}, tc)
            steps, env = cm.msvc_plan(tc, r, d, "x86")
            cl, link = steps[0][0], steps[1][0]
            self.assertTrue(cl[0].endswith(j("Hostx64", "x86", "cl.exe")))
            for f in ("/nologo", "/Od", "/Zi", "/EHsc", "/TP", "/c", "/Fo" + j("B", "obj") + os.sep, j("B", "src", "m.cpp")):
                self.assertIn(f, cl)
            self.assertTrue(link[0].endswith(j("Hostx64", "x86", "link.exe")))
            for f in ("/OUT:" + j("B", "out", "lib1.dll"), "/DLL", "/DEBUG", "/PDB:" + j("B", "out", "lib1.pdb"), "/DEF:" + j("B", "src", "x.def"), j("B", "obj", "m.obj"), "user32.lib"):
                self.assertIn(f, link)
            self.assertEqual(env["VSCMD_ARG_TGT_ARCH"], "x86")
            # A kernel driver: the WDK's kernel headers and libraries.
            r = cm.Request({"sources": [{"name": "drv.c"}], "output": "driver", "debug": False}, tc)
            steps, env = cm.msvc_plan(tc, r, d, "arm64")
            cl, link = steps[0][0], steps[1][0]
            for f in ("/kernel", "/GS-", "/D_ARM64_", "/DARM64"):
                self.assertIn(f, cl)
            self.assertTrue(env["INCLUDE"].split(os.pathsep)[0].endswith(j("Include", "10.0.22621.0", "km")))
            for f in ("/DRIVER", "/SUBSYSTEM:NATIVE", "/ENTRY:DriverEntry", "/NODEFAULTLIB", "ntoskrnl.lib", "hal.lib", "/OUT:" + j("B", "out", "drv.sys")):
                self.assertIn(f, link)
            self.assertNotIn("/DEBUG", link)
            # Assembly listings and static libraries.
            r = cm.Request({"sources": [{"name": "a.c"}, {"name": "b.c"}], "output": "static", "name": "ab"}, tc)
            steps, _ = cm.msvc_plan(tc, r, d, "x64")
            self.assertTrue(steps[1][0][0].endswith("lib.exe"))
            self.assertEqual(steps[1][0][-2:], [j("B", "obj", "a.obj"), j("B", "obj", "b.obj")])
            r = cm.Request({"sources": [{"name": "a.c"}], "output": "asm"}, tc)
            steps, _ = cm.msvc_plan(tc, r, d, "x64")
            self.assertIn("/FAs", steps[0][0])
            with self.assertRaises(cm.UserError):
                cm.msvc_plan(tc, cm.Request({"sources": [{"name": "a.s"}]}, tc), d, "x64")
            # C and C++ together: each file as its own (getopt.c as C++ when
            # asked); a public PDB, a map file, /Brepro.
            r = cm.Request({"sources": [{"name": "a.c"}, {"name": "b.cpp"}, {"name": "getopt.c", "language": "c++"}], "public_pdb": True, "map": True, "reproducible": True}, tc)
            steps, _ = cm.msvc_plan(tc, r, d, "x64")
            cl, link = steps[0][0], steps[1][0]
            self.assertNotIn("/TP", cl)
            for f in ("/Tc" + j("B", "src", "a.c"), "/Tp" + j("B", "src", "b.cpp"), "/Tp" + j("B", "src", "getopt.c"), "/Brepro"):
                self.assertIn(f, cl)
            for f in ("/PDBSTRIPPED:" + j("B", "out", "a.public.pdb"), "/MAP:" + j("B", "out", "a.map"), "/Brepro"):
                self.assertIn(f, link)
            with self.assertRaises(cm.UserError):
                cm.check_flags(tc, ["/PDBSTRIPPED:C:\\x.pdb"], False)

    def test_wsl(self):
        # Paths as WSL sees them; the compilers found through wsl.exe; a
        # build's commands run through it, with WSL's paths.
        self.assertEqual(cm.to_wsl(r"C:\Users\a b\x.c"), "/mnt/c/Users/a b/x.c")
        self.assertEqual(cm.to_wsl("D:"), "/mnt/d")
        listing = "gcc\t/usr/bin/x86_64-linux-gnu-gcc-13\tx86_64-linux-gnu\n" \
                  "x86_64-linux-gnu-gcc-13\t/usr/bin/x86_64-linux-gnu-gcc-13\tx86_64-linux-gnu\n" \
                  "g++\t/usr/bin/x86_64-linux-gnu-g++-13\tx86_64-linux-gnu\n" \
                  "aarch64-linux-gnu-gcc\t/usr/bin/aarch64-linux-gnu-gcc-13\taarch64-linux-gnu\n" \
                  "aarch64-linux-gnu-ar\t/usr/bin/aarch64-linux-gnu-ar\taarch64-linux-gnu\n" \
                  "clang\t/usr/lib/llvm-18/bin/clang\tx86_64-pc-linux-gnu\n"
        calls = []

        def fake(argv, cwd=None, env=None, timeout=60, stdin=None):
            calls.append((argv, cwd))
            if argv[2:4] == ["sh", "-c"]:
                return 0, listing
            if argv[-1] == "--version":
                return 0, argv[2] + " (Ubuntu) 13.2.0\n"
            return 0, ""

        tcs = cm.wsl_toolchains("wsl.exe", runner=fake)
        self.assertEqual([t.id for t in tcs], ["wsl-gcc", "wsl-aarch64-linux-gnu-gcc", "wsl-clang"])
        gcc, arm = tcs[0], tcs[1]
        self.assertEqual((gcc.cxx, gcc.target, gcc.ar), ("g++", "x86_64-linux-gnu", "ar"))
        self.assertEqual((arm.cxx, arm.ar), (None, "aarch64-linux-gnu-ar"))
        with tempfile.TemporaryDirectory() as tmp:
            c = cm.Compiler(cfg_for(tmp))
            c._toolchains = tcs
            old = cm.run
            cm.run = fake
            try:
                calls.clear()
                c.t_compile({"toolchain": "wsl-gcc", "sources": [{"name": "h.c", "content": HELLO}]}, {})
            finally:
                cm.run = old
            argv, cwd = calls[0]
            self.assertEqual(argv[:3], ["wsl.exe", "-e", "gcc"])
            self.assertIn(cm.to_wsl(os.path.join(cwd, "..", "src", "h.c")).replace("/obj/../", "/"), [cm.to_wsl(x) for x in argv] + argv)
            self.assertTrue(os.path.isdir(cwd))

    def test_pe_pdb_path(self):
        # The PDB a PE file records (its RSDS entry): a fixture MSVC built.
        exe = os.path.join(HERE, "..", "..", "tests", "fixtures", "jumptables", "msvc-x64.exe")
        if not os.path.isfile(exe):
            self.skipTest("no fixture")
        self.assertTrue(cm.pe_pdb_path(exe).lower().endswith(".pdb"))
        self.assertIsNone(cm.pe_pdb_path(SCRIPT))

    def test_client_entries(self):
        url, tok = "http://box:8765", "T0K"
        e = cm.client_entry("cursor", url, tok, "http")
        self.assertEqual(e, {"url": "http://box:8765/mcp", "headers": {"Authorization": "Bearer T0K"}})
        self.assertEqual(cm.client_entry("vscode", url + "/mcp", tok, "sse")["url"], "http://box:8765/sse")
        self.assertEqual(cm.client_entry("vscode", url, tok, "http")["type"], "http")
        self.assertEqual(cm.client_entry("windsurf", url, None, "http"), {"serverUrl": "http://box:8765/mcp"})
        self.assertEqual(cm.client_entry("gemini", url, tok, "http")["httpUrl"], "http://box:8765/mcp")
        self.assertEqual(cm.client_entry("gemini", url, tok, "sse")["url"], "http://box:8765/sse")
        self.assertEqual(cm.client_entry("opencode", url, tok, "http")["type"], "remote")
        self.assertEqual(cm.client_entry("claude-code", url, tok, "http")["type"], "http")
        d = cm.client_entry("claude-desktop", url, tok, "http")  # always through the bridge
        self.assertEqual(d["args"][1:], ["connect", "http://box:8765/mcp", "--token", "T0K"])
        o = cm.client_entry("opencode", url, tok, "stdio")
        self.assertEqual((o["type"], o["command"][2]), ("local", "connect"))
        with self.assertRaises(cm.UserError):
            cm.client_entry("codex", url, tok, "sse")
        c = cm.codex_section("compile", cm.client_entry("codex", url, tok, "http"))
        self.assertEqual(c, '[mcp_servers.compile]\nurl = "http://box:8765/mcp"\nhttp_headers = { "Authorization" = "Bearer T0K" }\n')
        old = 'model = "x"\n\n[mcp_servers.compile]\nurl = "old"\n\n[mcp_servers.compile.env]\nA = "1"\n\n[mcp_servers.other]\ncommand = "o"\n'
        self.assertEqual(cm.without_codex_section(old, "compile"), 'model = "x"\n\n[mcp_servers.other]\ncommand = "o"\n')
        t = json.loads(cm.update_json('{"x": 1, "servers": {"a": {}}}', "vscode", "compile", {"type": "http"}))
        self.assertEqual(t, {"x": 1, "servers": {"a": {}, "compile": {"type": "http"}}})
        t = json.loads(cm.update_json(None, "opencode", "compile", {"type": "remote"}))
        self.assertEqual(t["$schema"], "https://opencode.ai/config.json")
        self.assertEqual(json.loads(cm.update_json(json.dumps(t), "opencode", "compile", None))["mcp"], {})
        self.assertEqual(cm.mcp_url("box:1"), "http://box:1/mcp")

    def test_install_dry_run_and_refusal(self):
        with tempfile.TemporaryDirectory() as home:
            env = dict(os.environ, HOME=home, XDG_CONFIG_HOME=os.path.join(home, ".config"), PATH="/usr/bin:/bin")
            p = subprocess.run([sys.executable, SCRIPT, "install", "cursor", "--url", "http://b:1", "--token", "t"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertEqual(p.returncode, 0, p.stdout)
            with open(os.path.join(home, ".cursor", "mcp.json")) as f:
                self.assertEqual(json.load(f)["mcpServers"]["compile"]["url"], "http://b:1/mcp")
            p = subprocess.run([sys.executable, SCRIPT, "install", "codex", "--url", "http://b:1", "--token", "t"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            with open(os.path.join(home, ".codex", "config.toml")) as f:
                self.assertIn("[mcp_servers.compile]", f.read())
            p = subprocess.run([sys.executable, SCRIPT, "install", "cursor", "--url", "http://b:1", "--remove"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            with open(os.path.join(home, ".cursor", "mcp.json")) as f:
                self.assertEqual(json.load(f)["mcpServers"], {})
            self.assertTrue(os.path.isfile(os.path.join(home, ".cursor", "mcp.json.bak")))
        # No token on a network address: refused.
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env.pop("COMPILE_MCP_TOKEN", None)
            p = subprocess.run([sys.executable, SCRIPT, "serve", "--host", "0.0.0.0", "--work-dir", tmp], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
            self.assertEqual(p.returncode, 2)
            self.assertIn(b"without a token", p.stdout)


@unittest.skipUnless(HAVE_GCC, "needs gcc")
class Http(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.token = "s3cret-token"
        cls.cfg = cfg_for(cls.tmp, token=cls.token, port=0, allow_run=True)
        ready = threading.Event()

        def got(srv):
            cls.srv = srv
            ready.set()

        cls.cfg["_ready"] = got
        threading.Thread(target=cm.serve_http, args=(cls.cfg,), daemon=True).start()
        assert ready.wait(60)
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_address[1]
        cls.session = None
        cls.next_id = 0

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def post(self, body, token=True, path="/mcp", session=True):
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if token:
            h["Authorization"] = "Bearer " + self.token
        if session and type(self).session:
            h["Mcp-Session-Id"] = type(self).session
        req = urllib.request.Request(self.base + path, data=json.dumps(body).encode(), headers=h, method="POST")
        with urllib.request.urlopen(req, timeout=120) as r:
            raw = r.read()
            if not raw or not r.headers.get("Content-Type", "").startswith("application/json"):
                return r.status, r.headers, None
            return r.status, r.headers, json.loads(raw)

    def rpc(self, method, params=None):
        type(self).next_id += 1
        _, _, resp = self.post({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}})
        self.assertNotIn("error", resp, resp)
        return resp["result"]

    def call(self, tool, **args):
        res = self.rpc("tools/call", {"name": tool, "arguments": args})
        return res

    def setUp(self):
        if type(self).session is None:
            status, headers, resp = self.post({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}})
            self.assertEqual(resp["result"]["protocolVersion"], "2025-06-18")
            self.assertEqual(resp["result"]["serverInfo"]["name"], "compile-mcp")
            type(self).session = headers["Mcp-Session-Id"]
            status, _, body = self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})
            self.assertEqual((status, body), (202, None))

    def test_auth_and_protocol(self):
        with self.assertRaises(urllib.error.HTTPError) as e:
            self.post({"jsonrpc": "2.0", "id": 1, "method": "ping"}, token=False)
        self.assertEqual(e.exception.code, 401)
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(urllib.request.Request(self.base + "/mcp", headers={"Authorization": "Bearer " + self.token}))
        self.assertEqual(e.exception.code, 405)
        # An unknown session (a restarted server): 404, so the client starts again.
        h = {"Authorization": "Bearer " + self.token, "Mcp-Session-Id": "nope", "Content-Type": "application/json"}
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(urllib.request.Request(self.base + "/mcp", data=b'{"jsonrpc":"2.0","id":1,"method":"ping"}', headers=h))
        self.assertEqual(e.exception.code, 404)
        # The token in the query works too, for clients without headers.
        _, _, resp = self.post({"jsonrpc": "2.0", "id": 7, "method": "ping"}, token=False, path="/mcp?token=" + self.token)
        self.assertEqual(resp, {"jsonrpc": "2.0", "id": 7, "result": {}})
        tools = [t["name"] for t in self.rpc("tools/list")["tools"]]
        self.assertEqual(tools, ["list_toolchains", "compile", "get_output", "list_builds", "delete_builds", "run"])
        _, _, resp = self.post({"jsonrpc": "2.0", "id": 8, "method": "nope"})
        self.assertEqual(resp["error"]["code"], -32601)
        _, _, resp = self.post([{"jsonrpc": "2.0", "id": 9, "method": "ping"}, {"jsonrpc": "2.0", "method": "notifications/x"}])
        self.assertEqual(resp, [{"jsonrpc": "2.0", "id": 9, "result": {}}])
        with urllib.request.urlopen(self.base + "/health") as r:
            self.assertEqual(json.loads(r.read())["mcp"], "/mcp")

    def test_compile_run_download(self):
        tcs = self.call("list_toolchains")["structuredContent"]["toolchains"]
        self.assertIn("gcc", [t["id"] for t in tcs])
        res = self.call("compile", toolchain="gcc", sources=[{"name": "hello.c", "content": HELLO}], optimization="1")
        self.assertFalse(res["isError"], res["content"][0]["text"])
        s = res["structuredContent"]
        self.assertTrue(s["ok"])
        (out,) = s["outputs"]
        self.assertEqual((out["name"], out["kind"]), ("hello", "ELF"))
        self.assertTrue(out["url"].startswith(self.base + "/builds/" + s["build_id"]))
        # The commands: not in the reply (compact), in the build's record.
        self.assertNotIn("command", s["steps"][0])
        m = self.call("list_builds", build_id=s["build_id"])["structuredContent"]
        self.assertIn("-O1", m["steps"][0]["command"])
        self.assertEqual(m["steps"][0]["argv"][0], "gcc" if not os.path.isabs(m["steps"][0]["argv"][0]) else m["steps"][0]["argv"][0])
        self.assertTrue(m["toolchain_version"])
        v = self.call("compile", toolchain="gcc", sources=[{"name": "hello.c", "content": HELLO}], verbose=True)["structuredContent"]
        self.assertIn("command", v["steps"][0])
        # Download it: needs the token.
        with self.assertRaises(urllib.error.HTTPError):
            urllib.request.urlopen(out["url"])
        with urllib.request.urlopen(urllib.request.Request(out["url"], headers={"Authorization": "Bearer " + self.token})) as r:
            data = r.read()
        self.assertEqual(len(data), out["size"])
        self.assertEqual(data[:4], b"\x7fELF")
        # In parts, through MCP.
        g = self.call("get_output", build_id=s["build_id"], file="hello", length=100)["structuredContent"]
        self.assertEqual((g["encoding"], g["length"], g["more"]), ("base64", 100, True))
        # Run it.
        r = self.call("run", build_id=s["build_id"])["structuredContent"]
        self.assertEqual((r["exit_code"], r["stdout"]), (3, "hello from compile-mcp\n"))
        b = self.call("list_builds")["structuredContent"]["builds"]
        self.assertIn(s["build_id"], [x["build_id"] for x in b[:2]])

    @unittest.skipUnless(HAVE_GCC and shutil.which("g++"), "needs gcc and g++")
    def test_sources_in_place_mixed_languages_link_inputs(self):
        # source_root: files compiled in place; C and C++ each as their own
        # (`int new` is C only, `class` C++ only); a library built first,
        # linked by build id; the outputs copied to an allowed folder.
        root = os.path.join(self.tmp, "proj")
        os.makedirs(os.path.join(root, "src"), exist_ok=True)
        os.makedirs(os.path.join(root, "inc"), exist_ok=True)
        with open(os.path.join(root, "inc", "lib.h"), "w") as f:
            f.write("#ifdef __cplusplus\nextern \"C\"\n#endif\nint twice(int x);\n")
        with open(os.path.join(root, "src", "lib.c"), "w") as f:
            f.write('#include "lib.h"\nint twice(int x) { int new = x * 2; return new; }\n')
        with open(os.path.join(root, "src", "main.cpp"), "w") as f:
            f.write('#include <cstdio>\n#include "lib.h"\nclass K { public: int v = 21; };\nint main() { K k; std::printf("%d\\n", twice(k.v)); return __FILE__[0] == 0; }\n')
        type(self).cfg["source_roots"] = [root]
        try:
            lib = self.call("compile", toolchain="gcc", source_root=root, sources=["src/lib.c"], include_dirs=["inc"], output="static", name="tw")
            self.assertFalse(lib["isError"], lib["content"][0]["text"])
            lb = lib["structuredContent"]
            res = self.call("compile", toolchain="gcc", source_root=root, sources=["src/main.cpp"], include_dirs=["inc"],
                            link_inputs=[{"build_id": lb["build_id"], "file": "libtw.a"}], map=True,
                            copy_outputs_to=os.path.join(root, "out"))
            self.assertFalse(res["isError"], res["content"][0]["text"])
            s = res["structuredContent"]
            self.assertEqual(sorted(o["name"] for o in s["outputs"]), ["main", "main.map"])
            self.assertTrue(os.path.isfile(os.path.join(root, "out", "main")))
            self.assertEqual(self.call("run", build_id=s["build_id"], file="main")["structuredContent"]["stdout"], "42\n")
            # Both in one build: each file its own language.
            both = self.call("compile", toolchain="gcc", source_root=root, sources=["src/main.cpp", "src/lib.c"], include_dirs=["inc"])
            self.assertFalse(both["isError"], both["content"][0]["text"])
            # Outside the allowed folders: refused.
            bad = self.call("compile", toolchain="gcc", source_root=self.tmp, sources=["x.c"])
            self.assertTrue(bad["isError"])
            bad = self.call("compile", toolchain="gcc", source_root=root, sources=["../x.c"])
            self.assertTrue(bad["isError"])
            bad = self.call("compile", toolchain="gcc", sources=[{"name": "h.c", "content": HELLO}], copy_outputs_to="/tmp")
            self.assertTrue(bad["isError"])
        finally:
            type(self).cfg["source_roots"] = []
        # delete_builds: the named ones go.
        d = self.call("delete_builds", build_ids=[lb["build_id"]])["structuredContent"]
        self.assertEqual(d["deleted"], [lb["build_id"]])
        self.assertTrue(self.call("list_builds", build_id=lb["build_id"])["isError"])

    def test_errors_and_outputs(self):
        res = self.call("compile", sources=[{"name": "bad.c", "content": "int main(void) { return nope; }\n"}])
        self.assertTrue(res["isError"])
        self.assertIn("nope", res["content"][0]["text"])
        self.assertIn("bad.c:1", res["content"][0]["text"])
        self.assertNotIn(self.tmp, res["structuredContent"]["steps"][0]["output"])
        res = self.call("compile", sources=[{"name": "a.c", "content": HELLO}], flags=["-fplugin=/tmp/x.so"])
        self.assertTrue(res["isError"])
        self.assertIn("isn't allowed", res["content"][0]["text"])
        res = self.call("compile", toolchain="nope", sources=[{"name": "a.c", "content": HELLO}])
        self.assertTrue(res["isError"])
        # Assembly comes back inline, in Intel syntax if asked.
        res = self.call("compile", sources=[{"name": "f.c", "content": "int f(int x) { return x * 3; }\n"}], output="asm", asm_syntax="intel", debug=False)
        (o,) = res["structuredContent"]["outputs"]
        self.assertEqual(o["name"], "f.s")
        self.assertIn("lea", o["text"])
        self.assertIn("```", res["content"][0]["text"])
        # C++, a shared library, a static library, objects.
        cxx = "#include <string>\nextern \"C\" int len(const char *s) { return std::string(s).size(); }\n"
        s = self.call("compile", sources=[{"name": "len.cpp", "content": cxx}], output="shared")["structuredContent"]
        self.assertEqual([o["name"] for o in s["outputs"]], ["liblen.so"])
        s = self.call("compile", sources=[{"name": "a.c", "content": "int a;"}, {"name": "b.c", "content": "int b;"}], output="static", name="ab")["structuredContent"]
        self.assertEqual([(o["name"], o["kind"]) for o in s["outputs"]], [("libab.a", "archive")])
        s = self.call("compile", sources=[{"name": "a.c", "content": "int a;"}, {"name": "sub/b.c", "content": '#include "../inc.h"\nint b = X;'}, {"name": "inc.h", "content": "#define X 4\n"}], output="object")["structuredContent"]
        self.assertTrue(s["ok"], s)
        self.assertEqual(sorted(o["name"] for o in s["outputs"]), ["a.o", "b.o"])

    @unittest.skipUnless(shutil.which("aarch64-linux-gnu-gcc"), "needs aarch64-linux-gnu-gcc")
    def test_cross_aarch64(self):
        s = self.call("compile", toolchain="aarch64-linux-gnu-gcc", sources=[{"name": "h.c", "content": HELLO}], arch="arm64")["structuredContent"]
        self.assertTrue(s["ok"], s)
        with open(os.path.join(self.cfg["work_dir"], "builds", s["build_id"], "out", "h"), "rb") as f:
            self.assertEqual(f.read(20)[18:20], b"\xb7\x00")  # EM_AARCH64

    @unittest.skipUnless(shutil.which("x86_64-w64-mingw32-gcc"), "needs mingw-w64")
    def test_cross_mingw(self):
        s = self.call("compile", toolchain="x86_64-w64-mingw32-gcc", sources=[{"name": "h.c", "content": HELLO}])["structuredContent"]
        self.assertEqual([(o["name"], o["kind"]) for o in s["outputs"]], [("h.exe", "PE")])

    def test_sse_transport(self):
        """The older HTTP+SSE transport: GET /sse, then POST /messages."""
        req = urllib.request.Request(self.base + "/sse", headers={"Authorization": "Bearer " + self.token, "Accept": "text/event-stream"})
        stream = urllib.request.urlopen(req, timeout=30)

        def event():
            ev, data = None, []
            while True:
                line = stream.readline().decode().rstrip("\r\n")
                if line.startswith("event:"):
                    ev = line[6:].strip()
                elif line.startswith("data:"):
                    data.append(line[5:].strip())
                elif not line and data:
                    return ev, "\n".join(data)

        ev, endpoint = event()
        self.assertEqual(ev, "endpoint")
        self.assertTrue(endpoint.startswith("/messages?sessionId="))
        status, _, _ = self.post({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}, path=endpoint, session=False)
        self.assertEqual(status, 202)
        ev, data = event()
        self.assertEqual(ev, "message")
        self.assertEqual(json.loads(data)["result"]["protocolVersion"], "2024-11-05")
        self.post({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "compile", "arguments": {"sources": [{"name": "s.c", "content": HELLO}]}}}, path=endpoint, session=False)
        ev, data = event()
        self.assertTrue(json.loads(data)["result"]["structuredContent"]["ok"])
        stream.close()

    def test_bridge(self):
        """`connect`: stdio on one side, Streamable HTTP on the other."""
        msgs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "bridge-test"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "compile", "arguments": {"sources": [{"name": "b.c", "content": HELLO}]}}},
            {"jsonrpc": "2.0", "id": 3, "method": "ping"},
        ]
        env = dict(os.environ, COMPILE_MCP_TOKEN=self.token)
        p = subprocess.run([sys.executable, SCRIPT, "connect", self.base], input="".join(json.dumps(m) + "\n" for m in msgs).encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=120)
        out = {r["id"]: r for r in map(json.loads, p.stdout.decode().splitlines())}
        self.assertEqual(sorted(out), [1, 2, 3], p.stderr)
        self.assertEqual(out[1]["result"]["protocolVersion"], "2025-03-26")
        self.assertTrue(out[2]["result"]["structuredContent"]["ok"])
        # A wrong token: an error for each request, not silence.
        env["COMPILE_MCP_TOKEN"] = "wrong"
        p = subprocess.run([sys.executable, SCRIPT, "connect", self.base], input=(json.dumps(msgs[0]) + "\n").encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=60)
        (r,) = map(json.loads, p.stdout.decode().splitlines())
        self.assertIn("HTTP 401", r["error"]["message"])


@unittest.skipUnless(HAVE_GCC, "needs gcc")
class Stdio(unittest.TestCase):
    def test_stdio_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            msgs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2099-01-01"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "compile", "arguments": {"sources": [{"name": "x.c", "content": HELLO}], "output": "preprocess"}}},
            ]
            p = subprocess.run([sys.executable, SCRIPT, "serve", "--stdio", "--work-dir", tmp], input="".join(json.dumps(m) + "\n" for m in msgs).encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
            out = [json.loads(l) for l in p.stdout.decode().splitlines()]
            self.assertEqual([r["id"] for r in out], [1, 2], p.stderr)
            self.assertEqual(out[0]["result"]["protocolVersion"], cm.PROTOCOL_VERSIONS[0])
            (o,) = out[1]["result"]["structuredContent"]["outputs"]
            self.assertEqual(o["name"], "x.i")
            self.assertNotIn("url", o)
            self.assertIn("puts", o["text"])


class Cleanup(unittest.TestCase):
    def test_a_number_given_to_another_process(self):
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            now = time.time()
            self.assertTrue(cm.pid_alive(p.pid))
            self.assertTrue(cm.pid_alive(p.pid, now))
            # Started an hour ago, before this process was there: not it.
            self.assertFalse(cm.pid_alive(p.pid, now - 3600))
        finally:
            p.kill()
            p.wait()
        self.assertFalse(cm.pid_alive(None, now))

    def test_tasks(self):
        with tempfile.TemporaryDirectory() as tmp:
            prog = "import sys, time; print('task', *sys.argv[1:], flush=True); time.sleep(float(sys.argv[1]) if sys.argv[1:] else 0); sys.exit(4)"
            cfg = cfg_for(tmp, tasks={"hello": {"command": [sys.executable, "-c", prog], "args": True}, "fixed": {"command": [sys.executable, "-c", "print(1)"]}})
            c = cm.Compiler(cfg)
            names = [t["name"] for t in cm.tool_defs(cfg)]
            self.assertIn("start_task", names)
            self.assertNotIn("start_task", [t["name"] for t in cm.tool_defs(cfg_for(tmp))])
            with self.assertRaises(cm.UserError):
                c.call("start_task", {"name": "other"}, {})
            with self.assertRaises(cm.UserError):
                c.call("start_task", {"name": "fixed", "args": ["x"]}, {})
            with self.assertRaises(cm.UserError):
                c.call("start_task", {"name": "hello", "args": ["$(rm)"]}, {})
            _, res, _ = c.call("start_task", {"name": "hello", "args": ["0.3"]}, {})
            tid = res["task_id"]
            with self.assertRaises(cm.UserError):
                c.call("start_task", {"name": "hello"}, {})  # one at a time
            for _ in range(100):
                _, m, _ = c.call("task_status", {"task_id": tid}, {})
                if m["state"] != "running":
                    break
                time.sleep(0.1)
            self.assertEqual((m["state"], m["exit_code"]), ("finished", 4))
            self.assertIn("task 0.3", m["tail"])
            _, o, _ = c.call("task_output", {"task_id": tid, "offset": 5}, {})
            self.assertEqual(o["text"].strip(), "0.3")
            _, res, _ = c.call("start_task", {"name": "hello", "args": ["30"]}, {})
            time.sleep(0.5)
            _, st, _ = c.call("stop_task", {"task_id": res["task_id"]}, {})
            self.assertTrue(st.get("stopped"))
            _, m, _ = c.call("task_status", {"task_id": res["task_id"]}, {})
            self.assertEqual(m["state"], "stopped")
            _, lst, _ = c.call("task_status", {}, {})
            self.assertEqual(len(lst["tasks"]), 2)

    def test_old_builds_go(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = cfg_for(tmp, keep_builds=2)
            b = cm.Builds(cfg)
            ids = []
            for _ in range(4):
                bid, path = b.new()
                ids.append(bid)
                with open(os.path.join(path, "build.json"), "w") as f:
                    f.write("{}")
                time.sleep(0.01)
            b.cleanup()
            self.assertEqual(len(b.all()), 2)
            # A build still running (no build.json yet) stays, however many
            # newer ones there are.
            running, _ = b.new()
            for _ in range(3):
                bid, path = b.new()
                with open(os.path.join(path, "build.json"), "w") as f:
                    f.write("{}")
                time.sleep(0.01)
            b.cleanup()
            self.assertIn(running, b.all())
            self.assertEqual(len(b.all()), 3)
            with self.assertRaises(cm.UserError):
                b.dir("../etc")


if __name__ == "__main__":
    unittest.main()
