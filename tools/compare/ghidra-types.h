/* What Ghidra's decompiled C uses beyond its own types header
 * (prog.ghidra.types.h, written by DumpGhidra.java), so that it compiles
 * with gcc or clang (C, -std=gnu17) for the comparison (tools/compare):
 * the scorer puts this first, then Ghidra's types, the prototypes of the
 * functions Ghidra knows and its globals. Written for rsobjdump. */
#ifndef KIRE_GHIDRA_TYPES_H
#define KIRE_GHIDRA_TYPES_H

#pragma GCC diagnostic ignored "-Wimplicit-function-declaration"
#pragma GCC diagnostic ignored "-Wint-conversion"
#pragma GCC diagnostic ignored "-Wincompatible-pointer-types"
#pragma GCC diagnostic ignored "-Wbuiltin-declaration-mismatch"

/* (Ghidra's header defines `bool` only when a program uses it.) */
#define true 1
#define false 0
typedef unsigned char _rso_ghidra_bool;
#define bool _rso_ghidra_bool

/* Calling conventions: Ghidra writes them on C++ methods (`__thiscall`)
 * and Windows functions. gcc and clang for Linux don't know the words;
 * clang for MSVC does (and ignores them on x64). */
#if !defined(_MSC_VER)
#define __cdecl
#define __stdcall
#define __fastcall
#define __thiscall
#define __vectorcall
#endif

/* (The sized names it uses, undefined8, uint, ulong..., come from its
 * own header; the scorer adds those it leaves out, with the sizes the
 * program's data model gives them.) */

/* Ghidra's pseudo-functions: parts of a value, a value's bits, carries. */
#define CONCAT11(h, l) ((unsigned short)(((unsigned short)(unsigned char)(h) << 8) | (unsigned char)(l)))
#define CONCAT12(h, l) ((unsigned int)(((unsigned int)(unsigned char)(h) << 16) | (unsigned short)(l)))
#define CONCAT13(h, l) ((unsigned int)(((unsigned int)(unsigned char)(h) << 24) | ((unsigned int)(l) & 0xffffff)))
#define CONCAT14(h, l) ((unsigned long long)(((unsigned long long)(unsigned char)(h) << 32) | (unsigned int)(l)))
#define CONCAT17(h, l) ((unsigned long long)(((unsigned long long)(unsigned char)(h) << 56) | ((unsigned long long)(l) & 0xffffffffffffffULL)))
#define CONCAT22(h, l) ((unsigned int)(((unsigned int)(unsigned short)(h) << 16) | (unsigned short)(l)))
#define CONCAT26(h, l) ((unsigned long long)(((unsigned long long)(unsigned short)(h) << 48) | ((unsigned long long)(l) & 0xffffffffffffULL)))
#define CONCAT31(h, l) ((unsigned int)(((unsigned int)(h) << 8) | (unsigned char)(l)))
#define CONCAT35(h, l) ((unsigned long long)(((unsigned long long)(h) << 40) | ((unsigned long long)(l) & 0xffffffffffULL)))
#define CONCAT44(h, l) ((unsigned long long)(((unsigned long long)(unsigned int)(h) << 32) | (unsigned int)(l)))
#define CONCAT53(h, l) ((unsigned long long)(((unsigned long long)(h) << 24) | ((unsigned long long)(l) & 0xffffff)))
#define CONCAT62(h, l) ((unsigned long long)(((unsigned long long)(h) << 16) | (unsigned short)(l)))
#define CONCAT71(h, l) ((unsigned long long)(((unsigned long long)(h) << 8) | (unsigned char)(l)))
#if defined(__SIZEOF_INT128__) /* (not `#ifdef`: C for MSVC drops those blocks) */
#define CONCAT88(h, l) ((unsigned __int128)(((unsigned __int128)(unsigned long long)(h) << 64) | (unsigned long long)(l)))
#endif
#define SUB41(x, b) ((unsigned char)((unsigned int)(x) >> (8 * (b))))
#define SUB42(x, b) ((unsigned short)((unsigned int)(x) >> (8 * (b))))
#define SUB81(x, b) ((unsigned char)((unsigned long long)(x) >> (8 * (b))))
#define SUB82(x, b) ((unsigned short)((unsigned long long)(x) >> (8 * (b))))
#define SUB84(x, b) ((unsigned int)((unsigned long long)(x) >> (8 * (b))))
#define SUB21(x, b) ((unsigned char)((unsigned short)(x) >> (8 * (b))))
#if defined(__SIZEOF_INT128__) /* (not `#ifdef`: C for MSVC drops those blocks) */
#define SUB161(x, b) ((unsigned char)((unsigned __int128)(x) >> (8 * (b))))
#define SUB164(x, b) ((unsigned int)((unsigned __int128)(x) >> (8 * (b))))
#define SUB168(x, b) ((unsigned long long)((unsigned __int128)(x) >> (8 * (b))))
#endif
#define ZEXT14(x) ((unsigned int)(unsigned char)(x))
#define ZEXT18(x) ((unsigned long long)(unsigned char)(x))
#define ZEXT24(x) ((unsigned int)(unsigned short)(x))
#define ZEXT28(x) ((unsigned long long)(unsigned short)(x))
#define ZEXT48(x) ((unsigned long long)(unsigned int)(x))
#define SEXT14(x) ((int)(signed char)(x))
#define SEXT18(x) ((long long)(signed char)(x))
#define SEXT24(x) ((int)(short)(x))
#define SEXT28(x) ((long long)(short)(x))
#define SEXT48(x) ((long long)(int)(x))
#if defined(__SIZEOF_INT128__) /* (not `#ifdef`: C for MSVC drops those blocks) */
#define ZEXT816(x) ((unsigned __int128)(unsigned long long)(x))
#define SEXT816(x) ((__int128)(long long)(x))
#endif
#define CARRY1(x, y) ((unsigned char)((x) + (y)) < (unsigned char)(x))
#define CARRY2(x, y) ((unsigned short)((x) + (y)) < (unsigned short)(x))
#define CARRY4(x, y) ((unsigned int)((x) + (y)) < (unsigned int)(x))
#define CARRY8(x, y) ((unsigned long long)((x) + (y)) < (unsigned long long)(x))
#define SCARRY1(x, y) ({ signed char _r; __builtin_add_overflow((signed char)(x), (signed char)(y), &_r); })
#define SCARRY2(x, y) ({ short _r; __builtin_add_overflow((short)(x), (short)(y), &_r); })
#define SCARRY4(x, y) ({ int _r; __builtin_add_overflow((int)(x), (int)(y), &_r); })
#define SCARRY8(x, y) ({ long long _r; __builtin_add_overflow((long long)(x), (long long)(y), &_r); })
#define SBORROW1(x, y) ({ signed char _r; __builtin_sub_overflow((signed char)(x), (signed char)(y), &_r); })
#define SBORROW2(x, y) ({ short _r; __builtin_sub_overflow((short)(x), (short)(y), &_r); })
#define SBORROW4(x, y) ({ int _r; __builtin_sub_overflow((int)(x), (int)(y), &_r); })
#define SBORROW8(x, y) ({ long long _r; __builtin_sub_overflow((long long)(x), (long long)(y), &_r); })
#define POPCOUNT(x) __builtin_popcountll((unsigned long long)(x))
#define LZCOUNT(x) ((x) ? __builtin_clzll((unsigned long long)(x)) - (64 - 8 * (int)sizeof(x)) : 8 * (int)sizeof(x))
#define NAN(x) __builtin_isnan(x)
#define ROUND(x) __builtin_round(x)
#define TRUNC(x) ((long long)(x))
#define FLOAT2FLOAT(x) (x)
#define INT2FLOAT(x) (x)
#define ABS(x) ((x) < 0 ? -(x) : (x))
#define SQRT(x) __builtin_sqrt(x)
#define halt_baddata() __builtin_trap()
#define halt_unimplemented() __builtin_trap()
#define software_interrupt(n) __builtin_trap()
#define swi(n) __builtin_trap()
/* The C library's own globals, which Ghidra's types don't declare. */
#if defined(__linux__)
struct _IO_FILE;
extern struct _IO_FILE *stdin, *stdout, *stderr;
#endif

#if defined(__x86_64__) && defined(__linux__)
/* (The thread pointer: glibc keeps it at %fs:0x10, so `in_FS_OFFSET +
 * 0x28` is the stack protector's canary, as in the binary.) */
static inline long _rso_fs_base(void) { long v; __asm__ volatile("movq %%fs:0x10, %0" : "=r"(v)); return v; }
#define in_FS_OFFSET _rso_fs_base()
#endif

#endif
