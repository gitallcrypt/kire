# Setting up the tests and the measures

What has to be installed to build Kire, run its tests, and run the
measures that [measuring.md](measuring.md) describes, and how each is
started. Building and the unit tests need only Rust; everything else is
for measuring.

| Part | Where it runs | Needs |
|---|---|---|
| Build, unit tests, clippy | Windows, Linux or macOS | Rust 1.95 or newer |
| Tests that compile their own code | any | gcc or clang on `PATH` (they are skipped without) |
| Rebuilding test fixtures | Linux | the compilers each `tests/fixtures/src/*/build.sh` names |
| The corpus (`tools/corpus/corpus.py`) | Linux (or WSL) | compilers, cross compilers, Python modules, below |
| The hold-out (`--holdout`) | Linux (or WSL) | as the corpus, and Rust (for `fd`) |
| Side by side (`tools/difftest`) | Linux (or WSL); Windows for the MSVC corpus | Python with `unicorn` and `pyelftools` (on Windows the Python that runs `corpus.py --msvc`) |
| The MSVC corpus (`--msvc`) | Windows | Visual Studio's C++ tools (or an EWDK) and Python |
| Lua bytecode | Linux (or WSL) | `lua5.1`, `lua5.3`, `lua5.4` and their `luac`s |
| WebAssembly | Linux (or WSL) | clang with WASI's C library, and `wasmtime` (Python) |
| The compile server (`tools/compile-mcp`) | any | Python 3.8 or newer (and the compilers it offers) |

The programs measured are built and run only inside Linux, WSL, an
emulator or a WebAssembly runtime; nothing measured runs on Windows
itself.

## 1. Rust

Install with [rustup](https://rustup.rs) (stable; `Cargo.toml` says the
oldest that builds it, 1.95). Then, in the repository:

```
cargo build --release
cargo test --release -- --test-threads=8
cargo clippy --release --all-targets
```

`--test-threads` is optional; on a computer that is used for other work
meanwhile, leave some cores free. Some tests compile small C programs
(with `cc`, `gcc` or `clang`) or need `nasm`; without them they pass
without checking anything, so a Windows computer without gcc runs fewer
checks than Linux does.

## 2. Linux or WSL for the measures

The corpus, the hold-out, difftest and the bytecode measures run on
Linux. On Windows, use WSL 2 with Ubuntu 24.04 (`wsl --install -d
Ubuntu-24.04`); the repository can stay on the Windows drive
(`/mnt/c/...`), and builds go to the Linux home folder, which is faster.

Everything Ubuntu needs is in one script:

```
bash tools/setup/wsl-setup.sh            # packages (sudo apt) and Python modules (pip --user)
bash tools/setup/wsl-setup.sh --rust     # and Rust, for the Rust programs (ripgrep, fd)
bash tools/setup/wsl-setup.sh --check    # what is there and what is missing
```

What it installs, and what for:

| Packages | For |
|---|---|
| `build-essential gcc g++ clang lld llvm cmake make git curl xz-utils nasm` | the corpus's `gcc-O2` and `clang-O2` builds, the programs' own build systems, fetching sources |
| `gcc-12 gcc-13 gcc-14` | the release pairs across gcc versions (`--pairs`); the ones missing are skipped |
| `libstdc++-14-dev` | clang++, which takes the C++ library of the newest gcc there is |
| `mingw-w64` | `mingw-O2`: Windows programs built on Linux |
| `gcc-aarch64-linux-gnu`, `gcc-arm-linux-gnueabihf`, `gcc-mips-linux-gnu`, `gcc-mipsel-linux-gnu` (and their `g++`) | `arm64-O2`, `arm32-O2`, `arm32a-O2`, `mips-O2`, `mipsel-O2` |
| `wasi-libc libclang-rt-18-dev-wasm32` | WebAssembly builds: `clang --target=wasm32-wasi` (with `wasm-ld` from `lld`) |
| `lua5.1 lua5.3 lua5.4` | Lua bytecode: `luac` makes it, `lua` runs the original and the decompiled source |
| `python3 python3-pip python3-pyelftools` | the measuring tools |
| `unicorn`, `wasmtime` (pip) | difftest's emulator; the WebAssembly runtime |

A configuration whose compiler is missing is left out of the corpus,
not failed, so a smaller installation measures less rather than
nothing.

### FreeBSD (optional)

The `fbsd-O2` configuration builds the programs for FreeBSD with clang
and recompiles them against FreeBSD's own headers. It needs FreeBSD
14.5's `lib`, `usr/lib` and `usr/include` from its `base.txz`:

```
bash tools/setup/wsl-setup.sh --freebsd amd64   # ~/sysroots/freebsd-14.5-amd64 (about 180 MB to download)
bash tools/setup/wsl-setup.sh --freebsd arm64   # ~/sysroots/freebsd-14.5-arm64 (about 160 MB)
```

`FREEBSD_SYSROOT` names another folder. Without a sysroot `fbsd-O2` is
left out.

## 3. Running the measures

In Linux or WSL, with Kire built there:

```
cargo build --release
python3 tools/corpus/corpus.py --stripped                # the corpus: about an hour
python3 tools/corpus/corpus.py --holdout --stripped      # the hold-out
python3 tools/corpus/corpus.py --only lua,zlib           # some programs
python3 tools/corpus/corpus.py --spare-cores 12          # leave cores to the rest of the computer
python3 tools/corpus/corpus.py --bytecode                # Lua bytecode and WebAssembly: some minutes
```

`KIRE=path/to/kire` picks another build, `--out DIR` where sources and
builds go (by default `tools/corpus/out`; they are kept between runs: the first run fetches and builds
everything, the later ones only measure). The result is
`OUT/result.json`; `tools/corpus/headline.py NEW OLD` compares two.
`--bytecode`'s results go to `target/bytecode-result.json`.
[measuring.md](measuring.md) explains what each number means.

## 4. MSVC (Windows)

The MSVC corpus builds the C and C++ programs with MSVC for x64, x86 and
ARM64 and recompiles each decompiled function with the same compiler.
It needs:

- Visual Studio 2022 (Build Tools are enough) with "Desktop development
  with C++" and the "MSVC ... ARM64 build tools" component, or an EWDK
  ISO mounted; `tools/compile-mcp` finds either;
- Python 3 for Windows;
- Kire built on Windows (`cargo build --release`).

```
python tools\corpus\corpus.py --msvc --stripped
```

It starts the compile server itself for the recompiling. Its result is
`OUT\result.json` (`--out`, by default `tools\corpus\out`).

## 5. Tasks for an AI assistant (optional)

`tools/compile-mcp` can start the commands above in the background on
the computer that has the compilers, for an assistant working elsewhere
(`--tasks`; [its README](../tools/compile-mcp/README.md), "Background
tasks"). `tools/compile-mcp/tasks-rsobjdump.example.json` is an example
set (build, test, clippy, corpus through WSL, patch); copy it to a local
file, set your paths, and keep that copy out of the repository.

## 6. Checking an installation

```
bash tools/setup/wsl-setup.sh --check
python3 tools/corpus/corpus.py --only zlib --no-rust --no-windows
```

The second builds and measures one small program in every configuration
whose compiler is there, which shows quickly whether the rest will run.
