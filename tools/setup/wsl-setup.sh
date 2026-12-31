#!/usr/bin/env bash
# What the tests' fixtures and the measures (tools/corpus, tools/difftest,
# the Lua and WebAssembly measures) need on Ubuntu 24.04, natively or in
# WSL. See docs/test-setup.md for what each part is for.
#
#   bash tools/setup/wsl-setup.sh                 # packages and Python modules
#   bash tools/setup/wsl-setup.sh --rust          # ... and Rust (rustup), for the Rust programs
#   bash tools/setup/wsl-setup.sh --freebsd amd64 # ... and FreeBSD 14.5's sysroot (about 180 MB)
#   bash tools/setup/wsl-setup.sh --freebsd arm64 # ... the aarch64 one (about 160 MB)
#   bash tools/setup/wsl-setup.sh --check         # only say what is there and what is missing
#
# It asks for sudo for apt. It downloads only from Ubuntu's archive, PyPI,
# rustup.rs (with --rust) and download.freebsd.org (with --freebsd).
set -euo pipefail

PACKAGES=(
  # compilers and build tools (the corpus's gcc-O2 and clang-O2, the
  # release pairs' gcc-12/13/14, the hold-out's autotools and cmake builds;
  # clang takes the newest gcc's C++ library, so gcc-14 needs its own)
  build-essential gcc g++ gcc-12 gcc-13 gcc-14 libstdc++-14-dev clang lld llvm cmake make git curl xz-utils nasm
  # Windows programs from Linux (mingw-O2)
  mingw-w64
  # other machines' Linux programs (arm64-O2, arm32-O2, arm32a-O2, mips-O2, mipsel-O2)
  gcc-aarch64-linux-gnu g++-aarch64-linux-gnu
  gcc-arm-linux-gnueabihf g++-arm-linux-gnueabihf
  gcc-mips-linux-gnu g++-mips-linux-gnu
  gcc-mipsel-linux-gnu g++-mipsel-linux-gnu
  # WebAssembly (clang --target=wasm32-wasi: WASI's C library and the
  # compiler's builtins; wasm-ld is in lld)
  wasi-libc libclang-rt-18-dev-wasm32
  # Lua bytecode (luac and lua of each version the Lua decompiler reads)
  lua5.1 lua5.3 lua5.4
  # Python and its modules from Ubuntu where it has them
  python3 python3-pip python3-pyelftools
)
# From PyPI: the emulator difftest runs functions in, and WebAssembly's runtime.
PIP_MODULES=(unicorn wasmtime)

check() {
  local missing=0
  for t in gcc g++ gcc-12 gcc-13 gcc-14 clang ld.lld wasm-ld llvm-ar cmake make git curl nasm \
           x86_64-w64-mingw32-gcc aarch64-linux-gnu-gcc arm-linux-gnueabihf-gcc mips-linux-gnu-gcc \
           mipsel-linux-gnu-gcc lua5.1 luac5.1 lua5.3 luac5.3 lua5.4 luac5.4 python3 cargo; do
    if command -v "$t" >/dev/null; then printf '  %-26s %s\n' "$t" "$(command -v "$t")"
    else printf '  %-26s MISSING\n' "$t"; missing=1; fi
  done
  if echo 'int main() {}' | clang++ -x c++ - -o /dev/null 2>/dev/null; then echo "  clang++ links              ok"
  else echo "  clang++ links              NO (its C++ library: libstdc++-14-dev)"; missing=1; fi
  if [ -f /usr/lib/wasm32-wasi/libc.a ]; then echo "  wasi-libc                  ok"
  else echo "  wasi-libc                  MISSING"; missing=1; fi
  for m in unicorn elftools wasmtime; do
    if python3 -c "import $m" 2>/dev/null; then printf '  python3: %-17s ok\n' "$m"
    else printf '  python3: %-17s MISSING\n' "$m"; missing=1; fi
  done
  for a in amd64 arm64; do
    d="$HOME/sysroots/freebsd-14.5-$a"
    if [ -d "$d/usr/include" ]; then echo "  FreeBSD $a sysroot       $d"
    else echo "  FreeBSD $a sysroot       not there (optional: --freebsd $a)"; fi
  done
  return $missing
}

RUST=0; FREEBSD=(); CHECK=0
while [ $# -gt 0 ]; do
  case "$1" in
    --rust) RUST=1 ;;
    --freebsd) shift; FREEBSD+=("${1:?--freebsd needs amd64 or arm64}") ;;
    --check) CHECK=1 ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done

if [ "$CHECK" = 1 ]; then check; exit $?; fi

sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "${PACKAGES[@]}"
python3 -m pip install --user --break-system-packages "${PIP_MODULES[@]}"

if [ "$RUST" = 1 ] && ! command -v cargo >/dev/null; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi

for a in "${FREEBSD[@]}"; do
  case "$a" in
    amd64) url=https://download.freebsd.org/releases/amd64/14.5-RELEASE/base.txz ;;
    arm64) url=https://download.freebsd.org/releases/arm64/aarch64/14.5-RELEASE/base.txz ;;
    *) echo "--freebsd: amd64 or arm64, not $a" >&2; exit 2 ;;
  esac
  d="$HOME/sysroots/freebsd-14.5-$a"
  mkdir -p "$d"
  echo "FreeBSD $a: $url -> $d (lib, usr/lib, usr/include)"
  curl -fL "$url" | tar -xJf - -C "$d" ./lib ./usr/lib ./usr/include
done

echo
check || echo "(something is still missing: see above)"
