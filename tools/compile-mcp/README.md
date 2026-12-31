# compile-mcp

An MCP server that compiles C and C++ for an AI assistant. The assistant
sends source files, picks a compiler and what to make, and gets back the
compiler's messages and the binaries. Use it to make test programs for
Kire (an optimized x86 Windows binary, an ARM64 Linux one) on whichever
machine has the compiler:

- **Linux** (or any Unix): the compilers on `PATH`: `gcc`, `clang`,
  versioned ones (`gcc-13`, `clang-18`) and cross compilers
  (`aarch64-linux-gnu-gcc`, `x86_64-w64-mingw32-gcc`, ...).
- **Windows**: MSVC (`cl.exe`, `link.exe`, `lib.exe`) from a mounted
  **EWDK** ISO, or from a Visual Studio installation, for x64, x86 and
  ARM64, including kernel drivers (`.sys`). Also `clang-cl`, and `gcc` or
  `clang` on `PATH`.

It is one Python file, `compile_mcp.py`, with no dependencies beyond the
standard library (Python 3.8 or newer). Copy it to the build machine and
run it.

```
python3 compile_mcp.py token > ~/.config/compile-mcp/token       # once
python3 compile_mcp.py serve --host 0.0.0.0 --port 8765 --token-file ~/.config/compile-mcp/token
python3 compile_mcp.py toolchains                               # what it found
```

Contents:

- [The tools](#the-tools)
- [Running the server](#running-the-server): [Linux](#linux), [Windows with the EWDK](#windows-with-the-ewdk), [settings](#settings), [security](#security), [background tasks](#background-tasks)
- [Connecting AI apps](#connecting-ai-apps): [Claude Code](#claude-code), [Claude Desktop](#claude-desktop), [Cursor](#cursor), [VS Code](#vs-code), [Windsurf](#windsurf), [Codex](#codex-cli), [Gemini CLI](#gemini-cli), [opencode](#opencode), [anything else](#anything-else)
- [Downloading builds](#downloading-builds)
- [Tests](#tests)

## The tools

| Tool | What it does |
|---|---|
| `list_toolchains` | The compilers found: id, family (`gcc`, `clang`, `msvc`, `clang-cl`), target, version, and for MSVC the architectures (`x64`, `x86`, `arm64`) |
| `compile` | Compile source files. Arguments: `sources` (`[{name, content}]`, or `content_base64`; headers and `.def` files too, in subdirectories if you like; with `source_root`, file names relative to it, compiled in place), `source_root` (a folder within `source_roots`), `include_dirs` (under it), `toolchain`, `output` (`exe`, `shared`, `object`, `static`, `asm`, `preprocess`, or `driver` for MSVC), `name`, `language` (all files; or `language` in a file's entry; default: each file's extension, so C and C++ files compile together), `arch`, `target` (clang's triple), `optimization` (`0`–`3`, `s`, `z`, `g`), `debug` (default on: `-g`, or `/Zi` and a `.pdb`), `std`, `defines`, `flags`, `link_flags`, `libs`, `link_inputs` (`[{build_id, file}]`: an earlier build's library or objects), `public_pdb` (MSVC: also `name.public.pdb`, public symbols only), `map` (the linker's map), `reproducible` (`/Brepro`; file prefixes mapped for gcc/clang), `copy_outputs_to` (a folder within `output_roots`), `verbose` (the commands in the reply too), `asm_syntax` (`intel`/`att`). Returns the compiler's messages and the outputs with their size, SHA-256 (and for a PE file the PDB path it records); assembly and preprocessed source come back inline. The full commands, the toolchain's version and MSVC's `INCLUDE`/`LIB` are in the build's record (`list_builds` with its id) |
| `get_output` | A file from a build: text as text, binaries in base64, in parts (`offset`, `length`) |
| `list_builds` | Recent builds, or one in detail (its request, commands, messages, outputs) |
| `delete_builds` | Delete builds: by id, or all older than some hours (`older_than_hours`) |
| `run` | Only with `--allow-run`: run a built program on the build machine, with arguments and input (an ELF program on Windows through WSL); returns its exit code and output. A timeout stops what it started too. Not a sandbox: no network isolation |
| `start_task`, `task_status`, `task_output`, `stop_task` | Only with `--tasks`: start one of the commands the settings name, in the background (it goes on after the call, and after the server stops), follow its state and output, stop it. See [Background tasks](#background-tasks) |

What the commands look like:

| | gcc / clang | MSVC |
|---|---|---|
| `exe` | `gcc -O2 -g -I src a.c b.c -o out/a` | `cl /nologo /O2 /Zi /c a.c b.c`, then `link /OUT:a.exe /DEBUG /PDB:a.pdb a.obj b.obj` |
| `shared` | `-shared -fPIC` → `liba.so` (`a.dll` for MinGW) | `link /DLL` → `a.dll`, `a.lib` (exports from `__declspec(dllexport)` or a `.def` file among the sources) |
| `static` | `-c`, then `ar rcs liba.a` | `/c`, then `lib /OUT:a.lib` |
| `object` | `-c` → `a.o` | `/c` → `a.obj` |
| `asm` | `-S` → `a.s` | `/FAs` → `a.asm` (with the source lines) |
| `preprocess` | `-E` → `a.i` | `/P` → `a.i` |
| `driver` | | `cl /kernel /GS- ...` with the WDK's kernel headers, `link /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry ... ntoskrnl.lib hal.lib` → `a.sys` |

`arch` picks MSVC's target (`x64` by default); for gcc and clang, `x86` on
an x86-64 compiler adds `-m32` (it needs the 32-bit libraries:
`gcc-multilib` on Debian and Ubuntu). For other targets, pick a cross
compiler, or give clang a `target`.

Each build gets a directory under the work directory (`src/`, `obj/`,
`out/`, `build.json`); builds are kept for 24 hours, and at most 200.

On Windows, the compilers inside WSL (gcc, clang, cross compilers such as
`aarch64-linux-gnu-gcc` or MinGW's) are toolchains too, as `wsl-gcc`,
`wsl-clang`, ...: their commands run through `wsl.exe` with WSL's paths
(`/mnt/c/...`). `--no-wsl` leaves them out.

Sources from disk: with `source_roots` set (`--source-root DIR`, more than
once), `compile` takes `source_root` and file names under it, and
compiles them where they are, so `__FILE__` and the debug information name
the real files. `copy_outputs_to` copies the outputs into a folder within
`output_roots` (default: the source roots).

## Running the server

```
python3 compile_mcp.py [serve] [--host ADDR] [--port N] [--token-file FILE | --token T | --no-auth]
                       [--stdio] [--allow-run] [--ewdk DIR] [--config FILE] ...
```

By default it listens on `127.0.0.1:8765` (this machine only). To serve
other machines, listen on `0.0.0.0` (or one address); it then needs a
token, which clients send as `Authorization: Bearer TOKEN`:

```
python3 compile_mcp.py token > token.txt
python3 compile_mcp.py --host 0.0.0.0 --port 8765 --token-file token.txt
```

It serves:

| Path | |
|---|---|
| `POST /mcp` | MCP, Streamable HTTP transport (protocol versions 2025-06-18, 2025-03-26, 2024-11-05) |
| `GET /sse`, `POST /messages` | MCP, the older HTTP+SSE transport, for older clients |
| `GET /builds/ID/FILE` | Download an output (with the token) |
| `GET /health` | Name and version (no token needed) |

`--stdio` speaks MCP on stdin and stdout instead, for an AI app on the
same machine that starts the server itself.

### Linux

Install the compilers you want, e.g. on Debian or Ubuntu:

```
sudo apt install gcc g++ clang gcc-multilib \
     gcc-aarch64-linux-gnu g++-aarch64-linux-gnu gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64
python3 compile_mcp.py toolchains
```

```
gcc                      gcc      x86_64-linux-gnu      gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0
aarch64-linux-gnu-gcc    gcc      aarch64-linux-gnu     aarch64-linux-gnu-gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0
x86_64-w64-mingw32-gcc   gcc      x86_64-w64-mingw32    x86_64-w64-mingw32-gcc (GCC) 13-win32
clang                    clang    x86_64-pc-linux-gnu   Ubuntu clang version 18.1.3 (1ubuntu1)
```

Compilers elsewhere: `--path DIR`, or `toolchains` in the settings file.
To keep it running, a systemd user service
(`~/.config/systemd/user/compile-mcp.service`):

```ini
[Unit]
Description=compile-mcp

[Service]
ExecStart=/usr/bin/python3 %h/tools/compile_mcp.py --config %h/.config/compile-mcp/settings.json
Restart=on-failure

[Install]
WantedBy=default.target
```

```
systemctl --user enable --now compile-mcp
loginctl enable-linger $USER       # keep it running when you're logged out
```

### Windows with the EWDK

The Enterprise WDK is an ISO with the whole build environment: Visual
Studio's build tools (MSVC), the Windows SDK and the WDK. Nothing needs
installing; mount it and start the server:

```powershell
# Mount the ISO; note the drive letter it gets.
Mount-DiskImage -ImagePath C:\iso\EWDK_br_release_26100_240331-1435.iso
(Get-DiskImage C:\iso\EWDK_br_release_26100_240331-1435.iso | Get-Volume).DriveLetter

py -3 compile_mcp.py token | Out-File -Encoding ascii $env:USERPROFILE\compile-mcp-token.txt
py -3 compile_mcp.py toolchains
py -3 compile_mcp.py --host 0.0.0.0 --port 8765 --token-file $env:USERPROFILE\compile-mcp-token.txt
```

The server finds the EWDK on any drive that has
`BuildEnv\SetupBuildEnv.cmd`; `--ewdk E:\` (repeatable) names it, as does
the `EWDK_ROOT` environment variable. It runs `SetupBuildEnv.cmd amd64`
once to learn where MSVC and the Windows Kits are (falling back to
looking in the ISO's `Program Files`), then sets up the environment for
each target itself, as `vcvarsall.bat` would: `cl.exe` from
`bin\Hostx64\<arch>`, `INCLUDE` from MSVC and the SDK (`ucrt`, `um`,
`shared`, ...), `LIB` for the target. It needs no `LaunchBuildEnv.cmd`
window.

```
ewdk          msvc     windows-msvc   Microsoft (R) C/C++ Optimizing Compiler Version 19.40.33812 for x64; Windows SDK 10.0.26100.0  [x64, x86, arm64]
msvc          msvc     windows-msvc   ...  (a Visual Studio installation, if there is one)
```

Visual Studio installations (with the C++ build tools) are found with
`vswhere`; `--no-msvc` skips MSVC altogether.

Let other machines in (a private network; for WSL, see below):

```powershell
New-NetFirewallRule -DisplayName compile-mcp -Direction Inbound -Protocol TCP -LocalPort 8765 -Action Allow -Profile Private
```

To start it when you log in (with the ISO mounted first), a scheduled task
running a small script, e.g. `C:\tools\compile-mcp.ps1`:

```powershell
$iso = 'C:\iso\EWDK_br_release_26100_240331-1435.iso'
if (-not (Get-DiskImage $iso).Attached) { Mount-DiskImage -ImagePath $iso | Out-Null }
py -3 C:\tools\compile_mcp.py --config C:\tools\compile-mcp.json
```

```powershell
schtasks /Create /SC ONLOGON /TN compile-mcp /TR "powershell -NoProfile -WindowStyle Hidden -File C:\tools\compile-mcp.ps1"
```

#### From WSL

WSL is another machine on a virtual network, so `localhost` in WSL is not
Windows, and a server listening on Windows' `127.0.0.1` (the default) refuses
connections from it. Either:

- **Mirrored networking** (Windows 11 22H2 and later): WSL shares Windows'
  addresses and `localhost` reaches Windows. In `%UserProfile%\.wslconfig`:

  ```ini
  [wsl2]
  networkingMode=mirrored
  ```

  then `wsl --shutdown`, and use `http://localhost:8765` from WSL. The
  server can stay on `127.0.0.1`, without a token.

- **NAT** (the default): listen on all addresses, with a token, and use the
  Windows host's address as WSL sees it:

  ```powershell
  py -3 compile_mcp.py --host 0.0.0.0 --token-file $env:USERPROFILE\compile-mcp-token.txt
  # WSL's virtual network adapter is usually in the Public profile:
  New-NetFirewallRule -DisplayName "compile-mcp (WSL)" -Direction Inbound -Protocol TCP -LocalPort 8765 -Action Allow -Profile Any
  ```

  ```sh
  WIN=$(ip route show default | awk '{print $3}')    # e.g. 172.30.96.1
  curl http://$WIN:8765/health
  ```

  The address can change when Windows restarts; `ip route` gives the
  current one.

"Connection refused" means nothing listens on the address WSL tried (the
server is on `127.0.0.1`, or WSL tried its own `localhost`); a connection
that hangs instead is the firewall. `netstat -ano | findstr 8765` on Windows
shows which address the server listens on.

### Settings

Every option can go in a JSON file given with `--config` (keys as the long
options, with `_`); options on the command line win. See
`compile-mcp.example.json`.

| Setting | Default | |
|---|---|---|
| `host` | `127.0.0.1` | Address to listen on: `0.0.0.0` (all IPv4), `::` (all IPv6), or one address |
| `port` | `8765` | |
| `token` / `token_file` | | The bearer token (or the `COMPILE_MCP_TOKEN` environment variable). Required unless listening on loopback, or `no_auth` |
| `no_auth` | `false` | Allow no token on a network address |
| `tls_cert`, `tls_key` | | Serve HTTPS with this certificate and key (PEM) |
| `public_url` | | Base of the download URLs, when clients reach the server through a proxy |
| `allowed_origins` | `[]` | Browser origins allowed to call (web-based MCP clients, the MCP Inspector) |
| `work_dir` | `~/.cache/compile-mcp`, `%LOCALAPPDATA%\compile-mcp` | Where builds go |
| `keep_hours`, `keep_builds` | `24`, `200` | How long, and how many, builds are kept |
| `jobs` | `2` | Builds at the same time |
| `timeout` | `120` | Seconds for each compiler run (a request can ask for up to 5×) |
| `inline_kb` | `64` | Assembly or preprocessed text returned with `compile` |
| `max_read_kb` | `1024` | The most `get_output` returns at once |
| `allow_run` | `false` | Add the `run` tool |
| `allow_any_flags` | `false` | Don't refuse flags (see below) |
| `ewdk` | found | Mounted EWDKs (`E:\`) |
| `no_msvc` | `false` | Don't look for MSVC |
| `path` | `[]` | More directories to look for compilers in |
| `no_wsl` | `false` | Windows: don't offer the compilers inside WSL |
| `source_roots` | `[]` | Folders `compile` may read sources from in place (`source_root`) |
| `output_roots` | `[]` | Folders `copy_outputs_to` may write to (default: `source_roots`) |
| `tasks` | `{}` | Named commands for `start_task`, or a JSON file of them (`--tasks FILE`); see [Background tasks](#background-tasks) |
| `toolchains` | `[]` | More compilers: `{"id": "arm-gcc", "family": "gcc", "cc": "/opt/arm/bin/arm-none-eabi-gcc", "cxx": "...", "target": "arm-none-eabi"}` |

### Security

Anyone with the token can run compilers on the build machine, and with
`--allow-run` run any program they compile there. Treat the token like a
password, keep the server on a network you trust (or behind HTTPS), and
consider running it as a user with access to nothing else, or in a VM.

- Without a token, the server only listens on loopback addresses (it
  refuses `0.0.0.0` unless given `--no-auth`). Requests from web pages
  (with an `Origin` header) are then refused, against DNS rebinding.
- Source file names must be plain relative paths; outputs go only to the
  build's directory, and the server names them.
- Flags that load plugins into the compiler or linker (`-fplugin`,
  `-Xclang -load`, `-Wl,--plugin`, `-B`, `-specs`, `/analyze:plugin`), name
  outputs (`-o`, `/Fe`, `/Fo`, `/OUT:`, ...) or read response files
  (`@file`) are refused unless `--allow-any-flags`. This keeps honest
  mistakes from doing damage; it is not a sandbox.
- `run` (when allowed) runs with the server's rights, with a timeout.
- Tasks run only the commands in the settings, with arguments of letters,
  digits and `_ . / = : , + @ -` added where a task allows them. But a
  build or a test runs the code it builds: whoever can change that code
  (write to the repository) and start the task runs what they like with
  the server's rights. Keep the tasks file where only you write.

### Background tasks

Long jobs on the build machine (a release build, a test suite, a
benchmark), started by the assistant and followed while they run. The
commands are named in a JSON file given with `--tasks` (or the `tasks`
setting); nothing else can be started:

```json
{
  "build": {"cwd": "D:\\projects\\decompile", "command": ["cargo", "build", "--release"]},
  "test": {"cwd": "D:\\projects\\decompile", "command": ["cargo", "test", "--release"], "args": true},
  "corpus": {"command": ["wsl.exe", "-e", "bash", "-lc", "cd /mnt/d/projects/decompile && python3 -u tools/corpus/corpus.py \"$@\"", "corpus"], "args": true}
}
```

`cwd` is where it runs, `env` adds environment variables, and `args: true`
lets `start_task` add arguments (the last example passes them on through
`bash -lc`'s `"$@"`). Each task runs detached, through `compile_mcp.py
task-run`, which writes its output and exit code under the work
directory's `tasks/` (on Windows out of the app's job object, so closing
the app doesn't stop it). One task of each name runs at a time.
`task_status` gives a task's state (`running`, `finished` with its exit
code and time, `stopped`, `failed to start`, or `lost` when its runner
died) and the end of its output; without an id, the recent tasks.
`task_output` reads the output from an offset. `tasks-rsobjdump.example.json`
has Kire's (build, tests, clippy, the demo project, the corpus in
WSL, and `patch`: `patch_step.py apply N` / `commit N` / `undo N` / `tree`
applies and commits a patch made elsewhere, `target/change-N.patch` with
`expected-N.md5` and `commitmsg-N.txt`, as the user, so a session whose
shell may not delete files isn't stopped by git's lock files; `fetch BUILD
FILE` copies a build's output to `target/fetched/`, where a session that
can only read the repository's folder can take it, a fixture built by
MSVC for instance).

## Connecting AI apps

Most apps can talk to the server over HTTP directly; the server's address
is `http://HOST:8765/mcp`. Apps that can only start local programs use the
bridge, `compile_mcp.py connect URL`, which speaks MCP on stdin and stdout
and passes everything to the server (it needs Python and `compile_mcp.py`
on the machine the app runs on). Older app versions that support the
older HTTP+SSE transport but not Streamable HTTP use `http://HOST:8765/sse`.

`compile_mcp.py` writes the configuration for you (on the machine the app
runs on; the old file is kept as `.bak`):

```
python3 compile_mcp.py install APP --url http://buildbox:8765 --token-file token.txt [--name compile]
python3 compile_mcp.py install APP ... --transport sse      # older versions: HTTP+SSE
python3 compile_mcp.py install APP ... --transport stdio    # through the bridge
python3 compile_mcp.py install APP ... --remove
python3 compile_mcp.py config APP --url ...                 # just print the entry
```

APP is `claude-code`, `claude-desktop`, `cursor`, `vscode`, `windsurf`,
`codex`, `gemini`, `opencode`, or `all`. Restart the app (or reload its
MCP servers) afterwards. With `--transport stdio` and `--token-file`, the
bridge reads the token from the file rather than having it in the app's
configuration. The entries, by hand:

### Claude Code

```
claude mcp add --transport http compile http://buildbox:8765/mcp --header "Authorization: Bearer $TOKEN"
```

or in `~/.claude.json` (or a project's `.mcp.json`) under `mcpServers`:

```json
"compile": { "type": "http", "url": "http://buildbox:8765/mcp",
             "headers": { "Authorization": "Bearer TOKEN" } }
```

Older versions: `--transport sse` with `http://buildbox:8765/sse`, or the
bridge: `claude mcp add compile -- python3 /path/compile_mcp.py connect http://buildbox:8765 --token-file /path/token.txt`.
`claude mcp list` shows whether it connects.

### Claude Desktop

Its configuration file (`claude_desktop_config.json`; Windows:
`%APPDATA%\Claude`, or for the Microsoft Store app
`%LOCALAPPDATA%\Packages\Claude_...\LocalCache\Roaming\Claude`; macOS:
`~/Library/Application Support/Claude`; *Settings → Developer → Edit
Config* in the app opens the one it reads) starts local programs, so use
the bridge:

```json
{
  "mcpServers": {
    "compile": {
      "command": "C:\\Python312\\python.exe",
      "args": ["C:\\tools\\compile_mcp.py", "connect", "http://buildbox:8765", "--token-file", "C:\\tools\\token.txt"]
    }
  }
}
```

(Custom connectors added under Settings → Connectors are reached from
Anthropic's servers, so they would need the server on a public HTTPS
address; the bridge works on your own network.)

### Cursor

`~/.cursor/mcp.json` (or `.cursor/mcp.json` in a project):

```json
{ "mcpServers": { "compile": { "url": "http://buildbox:8765/mcp",
                               "headers": { "Authorization": "Bearer TOKEN" } } } }
```

Older versions that only know SSE: `"url": "http://buildbox:8765/sse"`.
Without remote support: `"command": "python3", "args": ["/path/compile_mcp.py", "connect", ...]`.

### VS Code

The user `mcp.json` (*MCP: Open User Configuration*; or `.vscode/mcp.json`
in a workspace). VS Code can ask for the token and keep it in its secret
storage:

```json
{
  "inputs": [ { "type": "promptString", "id": "compile-token", "description": "compile-mcp token", "password": true } ],
  "servers": {
    "compile": { "type": "http", "url": "http://buildbox:8765/mcp",
                 "headers": { "Authorization": "Bearer ${input:compile-token}" } }
  }
}
```

Older versions: `"type": "sse"` and `/sse`; or `"type": "stdio"` with the
bridge.

### Windsurf

`~/.codeium/windsurf/mcp_config.json`:

```json
{ "mcpServers": { "compile": { "serverUrl": "http://buildbox:8765/mcp",
                               "headers": { "Authorization": "Bearer TOKEN" } } } }
```

Older versions: `"serverUrl": "http://buildbox:8765/sse"`, or the bridge
(`"command"`, `"args"`).

### Codex CLI

`~/.codex/config.toml`; the token can come from an environment variable:

```toml
[mcp_servers.compile]
url = "http://buildbox:8765/mcp"
bearer_token_env_var = "COMPILE_MCP_TOKEN"
# or: http_headers = { "Authorization" = "Bearer TOKEN" }
```

Codex doesn't speak HTTP+SSE. Versions without `url` support use the
bridge:

```toml
[mcp_servers.compile]
command = "python3"
args = ["/path/compile_mcp.py", "connect", "http://buildbox:8765", "--token-file", "/path/token.txt"]
```

### Gemini CLI

```
gemini mcp add --transport http --header "Authorization: Bearer $TOKEN" compile http://buildbox:8765/mcp
```

or in `~/.gemini/settings.json`: `httpUrl` for Streamable HTTP, `url` for
HTTP+SSE:

```json
{ "mcpServers": { "compile": { "httpUrl": "http://buildbox:8765/mcp",
                               "headers": { "Authorization": "Bearer TOKEN" } } } }
```

### opencode

`~/.config/opencode/opencode.json`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "compile": { "type": "remote", "url": "http://buildbox:8765/mcp", "enabled": true,
                 "headers": { "Authorization": "Bearer TOKEN" } }
  }
}
```

Or the bridge: `{ "type": "local", "command": ["python3", "/path/compile_mcp.py", "connect", "http://buildbox:8765", "--token-file", "/path/token.txt"] }`.

### Anything else

- An MCP client with Streamable HTTP: `http://HOST:8765/mcp` and the
  header `Authorization: Bearer TOKEN`.
- With only HTTP+SSE: `http://HOST:8765/sse`, same header.
- If it can't send headers: `?token=TOKEN` in the URL works too (it may
  end up in logs).
- With only stdio: `python3 compile_mcp.py connect http://HOST:8765 --token-file FILE`
  (or the token in `COMPILE_MCP_TOKEN`). For an `https://` server with a
  self-signed certificate: `--cafile cert.pem` (or `--insecure`).
- On the build machine itself: `python3 compile_mcp.py serve --stdio`.

## From the Kire viewer

The viewer's **Compiler** tab (`kire db PROJECT serve`) compiles
through these servers, like Compiler Explorer: it shows the compiler's
assembly, or the program disassembled or decompiled by Kire, each
line coloured by the source line it came from. Give it a server when
starting the viewer, or add servers on the page:

```
COMPILE_MCP_TOKEN=$(cat token.txt) kire db app.db serve --compile-server buildbox=http://buildbox:8765
```

## Downloading builds

`compile` returns a URL for each output; download it with the token:

```
curl -H "Authorization: Bearer $(cat token.txt)" -O http://buildbox:8765/builds/20261013-094142-482eea/hello.exe
```

then, for example, add it to a Kire project:
`kire db tests.db add hello.exe hello.pdb`. An assistant can also
fetch a file through MCP with `get_output` (base64, in parts).

## Tests

```
python3 -m unittest -v test_compile_mcp
```

They compile with the `gcc` on `PATH` over HTTP, HTTP+SSE, stdio and the
bridge, and with `aarch64-linux-gnu-gcc` and `x86_64-w64-mingw32-gcc` when
they are installed; MSVC's commands and environment are checked against a
made-up EWDK directory tree.
