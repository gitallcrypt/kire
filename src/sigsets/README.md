# Signature sets

Names by code signature (see `src/sigs.rs`) for library code that is often
linked into programs statically. Functions without a name whose code is the
same as a function here are named after it (`--functions`, `--decompile`,
projects). Made by `tools/gen-sigsets.sh`:

| File | From |
|---|---|
| `x86_64-linux-glibc.sig.gz` | glibc 2.39 (Ubuntu 24.04): `libc.a`, `libm-2.39.a`, `libmvec.a` |
| `x86_64-linux-gcc.sig.gz` | GCC 13: `libgcc.a`, `libgcc_eh.a`, `libstdc++.a` |
| `aarch64-linux-glibc.sig.gz` | glibc 2.39 for AArch64: `libc.a`, `libm-2.39.a` |
| `arm-linux-glibc.sig.gz` | glibc 2.39 for 32-bit ARM, hard float (`arm-linux-gnueabihf`): `libc.a`, `libm.a` |
| `arm-linux-gcc.sig.gz` | GCC 13 for 32-bit ARM, hard float: `libgcc.a` (the EABI helpers), `libgcc_eh.a`, `libstdc++.a` |
| `x86_64-windows-mingw.sig.gz` | MinGW-w64 (GCC 13): `libmingw32.a`, `libmingwex.a`, `libgcc.a` |
| `x86-windows-mingw.sig.gz` | MinGW-w64 i686 (GCC 13): `libmingw32.a`, `libmingwex.a`, `libgcc.a` |
| `x86-windows-msvc.sig.gz` | MSVC 14.50.35717 (Visual Studio 2026, the EWDK's) x86: `libcmt.lib`, `libvcruntime.lib`, `libcpmt.lib`; Windows SDK 10.0.28000 `libucrt.lib` |
| `x86_64-windows-msvc.sig.gz` | the same, x64 |
| `aarch64-windows-msvc.sig.gz` | the same, ARM64 |

The MSVC sets are made by `tools/gen-msvc-sigsets.sh` from the library
folders of a Visual Studio (or EWDK) installation; that script also says
how to make an older toolset's (VS 2022, 2019, 2017), which a binary built
with one needs: the library code changes from version to version. Not
made yet: for when a program needs one.

Other sets can be made the same way (`kire --write-signatures OUT.sig.gz
--match LIB.a ...`) and used with `--match OUT.sig.gz`.
