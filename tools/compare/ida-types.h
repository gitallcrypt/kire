/* The types and helpers IDA's decompiled C uses, so that it compiles with
 * gcc or clang (C, -std=gnu17) for the comparison (tools/compare): the
 * scorer puts this before IDA's own local types (prog.ida.types.h), the
 * prototypes of the functions IDA knows and its globals. Written for
 * rsobjdump from what IDA's output uses, not a copy of the SDK's defs.h;
 * x86-64 and AArch64, little-endian. */
#ifndef KIRE_IDA_TYPES_H
#define KIRE_IDA_TYPES_H

/* (IDA's C leaves out what a C compiler wants: prototypes of library
 * functions, int-to-pointer casts. Kept as warnings, for every tool.) */
#pragma GCC diagnostic ignored "-Wimplicit-function-declaration"
#pragma GCC diagnostic ignored "-Wint-conversion"
#pragma GCC diagnostic ignored "-Wincompatible-pointer-types"
#pragma GCC diagnostic ignored "-Wbuiltin-declaration-mismatch"

#if (defined(__x86_64__) || defined(__i386__)) && !defined(_MSC_VER)
/* (Without mm_malloc.h: it brings stdlib.h, whose size_t and the rest
 * would clash with IDA's own declarations of them. Not for MSVC: there
 * IDA's types header has `union __m128i`, MSVC's own type, and the
 * scorer typedefs it; to_msvc drops this block too.) */
#define _MM_MALLOC_H_INCLUDED
#define __MM_MALLOC_H
#include <immintrin.h>
#endif

/* Sized integers. */
/* (Macros, not typedefs: IDA writes `unsigned __int64`.) */
#define __int8 char
#define __int16 short
#define __int32 int
#define __int64 long long
typedef unsigned char _BYTE;
typedef unsigned short _WORD;
typedef unsigned int _DWORD;
typedef unsigned long long _QWORD;
#if defined(__SIZEOF_INT128__) /* (not `#ifdef`: C for MSVC drops those blocks) */
typedef unsigned __int128 _OWORD;
#else
typedef struct { _QWORD lo, hi; } _OWORD;
#endif
typedef char _BOOL1;
typedef short _BOOL2;
typedef int _BOOL4;
typedef long long _BOOL8;
typedef unsigned char _UNKNOWN;
typedef signed char int8;
typedef unsigned char uint8;
typedef short int16;
typedef unsigned short uint16;
typedef int int32;
typedef unsigned int uint32;
typedef long long int64;
typedef unsigned long long uint64;
typedef long double _TBYTE;
typedef double _DOUBLE;
typedef float _FLOAT;
#if !defined(__cplusplus) && !defined(bool)
typedef _Bool bool;
#endif

/* Calling conventions and attributes: nothing to C here. */
#define __cdecl
#define __stdcall
#define __fastcall
#define __thiscall
#define __pascal
#define __usercall
#define __userpurge
#define __golang
#define __swiftcall
#define __hidden
#define __return_ptr
#define __struct_ptr
#define __array_ptr
#define __shifted(t, d)
/* (Not spelt `__attribute__((noreturn))`: C for MSVC turns that into
 * `__declspec(noreturn)`, which can't stand inside a declarator, IDA's
 * `void (__cdecl __noreturn *__imp_abort)();`.) */
#define _IDA_NORETURN noreturn
#define __noreturn __attribute__((_IDA_NORETURN))
#define __spoils(...)
#define __high
#define __far
#define __near
#define __ptr32
#define __ptr64
#define __unaligned
#define __restrict

/* Parts of a value, as places to read or write. */
#define _IDA_PART(t, x, n) (*((t *)&(x) + (n)))
#define LOBYTE(x) _IDA_PART(_BYTE, x, 0)
#define LOWORD(x) _IDA_PART(_WORD, x, 0)
#define LODWORD(x) _IDA_PART(_DWORD, x, 0)
#define HIBYTE(x) _IDA_PART(_BYTE, x, sizeof(x) - 1)
#define HIWORD(x) _IDA_PART(_WORD, x, sizeof(x) / 2 - 1)
#define HIDWORD(x) _IDA_PART(_DWORD, x, sizeof(x) / 4 - 1)
#define SLOBYTE(x) _IDA_PART(signed char, x, 0)
#define SLOWORD(x) _IDA_PART(short, x, 0)
#define SLODWORD(x) _IDA_PART(int, x, 0)
#define SHIBYTE(x) _IDA_PART(signed char, x, sizeof(x) - 1)
#define SHIWORD(x) _IDA_PART(short, x, sizeof(x) / 2 - 1)
#define SHIDWORD(x) _IDA_PART(int, x, sizeof(x) / 4 - 1)
#define BYTEn(x, n) _IDA_PART(_BYTE, x, n)
#define WORDn(x, n) _IDA_PART(_WORD, x, n)
#define DWORDn(x, n) _IDA_PART(_DWORD, x, n)
#define BYTE1(x) BYTEn(x, 1)
#define BYTE2(x) BYTEn(x, 2)
#define BYTE3(x) BYTEn(x, 3)
#define BYTE4(x) BYTEn(x, 4)
#define BYTE5(x) BYTEn(x, 5)
#define BYTE6(x) BYTEn(x, 6)
#define BYTE7(x) BYTEn(x, 7)
#define BYTE8(x) BYTEn(x, 8)
#define BYTE9(x) BYTEn(x, 9)
#define BYTE10(x) BYTEn(x, 10)
#define BYTE11(x) BYTEn(x, 11)
#define BYTE12(x) BYTEn(x, 12)
#define BYTE13(x) BYTEn(x, 13)
#define BYTE14(x) BYTEn(x, 14)
#define BYTE15(x) BYTEn(x, 15)
#define WORD1(x) WORDn(x, 1)
#define WORD2(x) WORDn(x, 2)
#define WORD3(x) WORDn(x, 3)
#define WORD4(x) WORDn(x, 4)
#define WORD5(x) WORDn(x, 5)
#define WORD6(x) WORDn(x, 6)
#define WORD7(x) WORDn(x, 7)
#define DWORD1(x) DWORDn(x, 1)
#define DWORD2(x) DWORDn(x, 2)
#define DWORD3(x) DWORDn(x, 3)
#define SBYTE1(x) _IDA_PART(signed char, x, 1)
#define SBYTE2(x) _IDA_PART(signed char, x, 2)
#define SWORD1(x) _IDA_PART(short, x, 1)
#define SDWORD1(x) _IDA_PART(int, x, 1)

/* A value's bits as another type (the value may be an expression). */
#define _IDA_COERCE(t, x) ({ __typeof__(x) _v = (x); t _r; __builtin_memcpy(&_r, &_v, sizeof _r); _r; })
#define COERCE_FLOAT(x) _IDA_COERCE(float, x)
#define COERCE_DOUBLE(x) _IDA_COERCE(double, x)
#define COERCE_UNSIGNED_INT(x) _IDA_COERCE(unsigned int, x)
#define COERCE_UNSIGNED_INT64(x) _IDA_COERCE(unsigned long long, x)
#define COERCE_INT(x) _IDA_COERCE(int, x)
#define COERCE_INT64(x) _IDA_COERCE(long long, x)
#define COERCE_LONG_DOUBLE(x) _IDA_COERCE(long double, x)

/* Two halves as one value. */
#define __PAIR16__(h, l) ((_WORD)(((_WORD)(_BYTE)(h) << 8) | (_BYTE)(l)))
#define __PAIR32__(h, l) ((_DWORD)(((_DWORD)(_WORD)(h) << 16) | (_WORD)(l)))
#define __PAIR64__(h, l) ((_QWORD)(((_QWORD)(_DWORD)(h) << 32) | (_DWORD)(l)))
#define __SPAIR64__(h, l) ((__int64)__PAIR64__(h, l))
#if defined(__SIZEOF_INT128__) /* (not `#ifdef`: C for MSVC drops those blocks) */
#define __PAIR128__(h, l) ((unsigned __int128)(((unsigned __int128)(_QWORD)(h) << 64) | (_QWORD)(l)))
#endif

/* Rotations. */
#define _IDA_ROL(n, t) \
    static inline t __ROL##n##__(t v, int c) { \
        const int b = 8 * sizeof(t); c &= b - 1; \
        return c ? (t)((v << c) | (v >> (b - c))) : v; } \
    static inline t __ROR##n##__(t v, int c) { \
        const int b = 8 * sizeof(t); c &= b - 1; \
        return c ? (t)((v >> c) | (v << (b - c))) : v; }
_IDA_ROL(1, _BYTE)
_IDA_ROL(2, _WORD)
_IDA_ROL(4, _DWORD)
_IDA_ROL(8, _QWORD)

/* Flags of an addition or subtraction: carry, overflow, sign, parity. */
#define __CFADD__(x, y) ((__typeof__(x))((x) + (y)) < (x))
#define __CFSUB__(x, y) ((x) < (y))
#define __OFADD__(x, y) ({ __typeof__(x) _r; __builtin_add_overflow((x), (y), &_r); })
#define __OFSUB__(x, y) ({ __typeof__(x) _r; __builtin_sub_overflow((x), (y), &_r); })
#define __SETS__(x) ((x) < 0)
#define __SETP__(x, y) (!__builtin_parity((_BYTE)((x) - (y))))
#define __CFSHL__(x, y) (((x) >> (8 * sizeof(x) - (y))) & 1)
#define __CFSHR__(x, y) (((x) >> ((y) - 1)) & 1)
#define __CFRCL__(x, y) __CFSHL__(x, y)
#define __CFRCR__(x, y) __CFSHR__(x, y)
#define __MKCADD__(x, y) __CFADD__(x, y)
#define __MKCSHL__(x, y) __CFSHL__(x, y)
#define __MKCSHR__(x, y) __CFSHR__(x, y)
#define __MKCRCL__(x, y) __CFSHL__(x, y)
#define __MKCRCR__(x, y) __CFSHR__(x, y)
#define abs8(x) ((x) < 0 ? -(x) : (x))
#define abs16(x) abs8(x)
#define abs32(x) abs8(x)
#define abs64(x) abs8(x)

/* C23's and C++'s null pointer, which IDA 9 writes. */
#define nullptr ((void *)0)

/* The C library's own globals, which IDA's types don't declare. */
#if defined(__linux__)
struct _IO_FILE;
extern struct _IO_FILE *stdin, *stdout, *stderr;
#endif

/* Memory and the processor. */
#define qmemcpy __builtin_memcpy
#define qstrcpy __builtin_strcpy
#define qstrncpy __builtin_strncpy
#define memset32(p, v, n) ({ _DWORD *_p = (_DWORD *)(p); for (_QWORD _i = 0; _i < (n); _i++) _p[_i] = (v); _p; })
#define memset64(p, v, n) ({ _QWORD *_p = (_QWORD *)(p); for (_QWORD _i = 0; _i < (n); _i++) _p[_i] = (v); _p; })
#define JUMPOUT(x) __builtin_trap()
#define BUG() __builtin_trap()
#define __debugbreak() __builtin_trap()
#define __halt() __builtin_trap()
#define MEMORY ((_BYTE *)0)
#if defined(__x86_64__)
static inline _QWORD __readfsqword(unsigned long o) { _QWORD v; __asm__ volatile("movq %%fs:(%1), %0" : "=r"(v) : "r"(o)); return v; }
static inline _DWORD __readfsdword(unsigned long o) { _DWORD v; __asm__ volatile("movl %%fs:(%1), %0" : "=r"(v) : "r"(o)); return v; }
static inline _QWORD __readgsqword(unsigned long o) { _QWORD v; __asm__ volatile("movq %%gs:(%1), %0" : "=r"(v) : "r"(o)); return v; }
static inline _DWORD __readgsdword(unsigned long o) { _DWORD v; __asm__ volatile("movl %%gs:(%1), %0" : "=r"(v) : "r"(o)); return v; }
static inline _QWORD __rdtsc_ida(void) { unsigned lo, hi; __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi)); return ((_QWORD)hi << 32) | lo; }
#endif
#define __readeflags() 0

#endif
