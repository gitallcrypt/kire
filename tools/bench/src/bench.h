/* Shared by the benchmark programs: keep functions out of line, and keep
 * the compiler from folding everything into constants. */
#ifndef BENCH_H
#define BENCH_H
#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif
#endif
