/* What reading MSACCESS and MSJET35 met (2026-11-11), small:
   - `same16`: `repe cmpsb`, as MSVC inlines a memcmp of a known length;
   - `relaunch`: CreateProcessA with its STARTUPINFO and PROCESS_INFORMATION,
     and a string literal copied into a local array;
   - `pick`, `scale`: __fastcall (arguments in ecx and edx);
   - `quit_len`: a literal kept in the code section copied 4 bytes at a
     time, as MSVC copies `char t[12] = "[ShellQuit]"`;
   - `fast_store`: MSACCESS's `sub_301c0288` in small: __fastcall with
     two more arguments on the stack (`ret 8`), ecx and edx kept in the
     frame after a `movsd` copy of a literal. */
#include <stdint.h>
typedef void *HANDLE;
typedef int BOOL;
typedef unsigned long DWORD;
typedef unsigned short WORD;
typedef struct { DWORD cb; char *lpReserved, *lpDesktop, *lpTitle; DWORD dwX, dwY, dwXSize, dwYSize,
    dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; WORD wShowWindow, cbReserved2;
    unsigned char *lpReserved2; HANDLE hStdInput, hStdOutput, hStdError; } STARTUPINFOA;
typedef struct { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; } PROCESS_INFORMATION;
__declspec(dllimport) BOOL __stdcall CreateProcessA(const char *, char *, void *, void *, BOOL, DWORD,
    void *, const char *, STARTUPINFOA *, PROCESS_INFORMATION *);
__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE);
__declspec(dllimport) DWORD __stdcall GetModuleFileNameA(void *, char *, DWORD);
__declspec(dllimport) char *__stdcall lstrcatA(char *, const char *);
__declspec(dllimport) int __stdcall MessageBeep(unsigned);

static const char magic[16] = "Standard Jet DB";

__declspec(noinline) int same16(const char *p)
{
    int r;
    __asm__ volatile("mov $16, %%ecx\n\t"
                     "repe cmpsb\n\t"
                     "sete %%al\n\t"
                     "movzbl %%al, %0"
                     : "=r"(r)
                     : "S"(p), "D"(magic)
                     : "ecx", "eax", "cc", "memory");
    return r;
}

__declspec(noinline) int relaunch(const char *args, int quit)
{
    char line[260];
    char tail[12] = "[ShellQuit]";
    STARTUPINFOA si = {0};
    PROCESS_INFORMATION pi;
    GetModuleFileNameA(0, line, sizeof line);
    si.cb = sizeof si;
    lstrcatA(line, " /NOSTARTUP ");
    lstrcatA(line, args);
    if (quit)
        lstrcatA(line, tail);
    if (!CreateProcessA(0, line, 0, 0, 0, 0, 0, 0, &si, &pi))
        return 0;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 1;
}

__declspec(noinline) int __fastcall pick(int which, int *table)
{
    return which < 0 ? -1 : table[which & 3];
}

__declspec(noinline) int __fastcall scale(int a, int b, int c)
{
    return a * 3 + b * 5 + c;
}

__declspec(dllimport) int __stdcall lstrlenA(const char *);
extern const char quit_text[12];
__asm__(".text\n"
        ".p2align 4, 0x90\n"
        ".globl _quit_text\n"
        "_quit_text:\n"
        ".asciz \"[ShellQuit]\"\n"
        ".p2align 4, 0x90\n");

__declspec(noinline) int quit_len(void)
{
    char t[12];
    __asm__ volatile("movl _quit_text, %%eax\n\t"
                     "movl %%eax, (%0)\n\t"
                     "movl _quit_text+4, %%eax\n\t"
                     "movl %%eax, 4(%0)\n\t"
                     "movl _quit_text+8, %%eax\n\t"
                     "movl %%eax, 8(%0)"
                     :
                     : "r"(t)
                     : "eax", "memory");
    return lstrlenA(t);
}

int __fastcall fast_store(int a, const char *b, int c, int *out);
__asm__(".text\n"
        ".p2align 4, 0x90\n"
        ".globl @fast_store@16\n"
        "@fast_store@16:\n"
        "push %ebp\n"
        "mov %esp, %ebp\n"
        "sub $0x40, %esp\n"
        "push %ebx\n"
        "push %esi\n"
        "push %edi\n"
        "mov $_quit_text, %esi\n"
        "lea -0x30(%ebp), %edi\n"
        "movsl\n"
        "movsl\n"
        "movsl\n"
        "mov %edx, -0x8(%ebp)\n"
        "mov %ecx, -0x10(%ebp)\n"
        "push -0x8(%ebp)\n"
        "call _lstrlenA@4\n"
        "add -0x10(%ebp), %eax\n"
        "add 0x8(%ebp), %eax\n"
        "mov 0xc(%ebp), %ecx\n"
        "mov %eax, (%ecx)\n"
        "lea -0x30(%ebp), %ecx\n"
        "push %ecx\n"
        "call _lstrlenA@4\n"
        "pop %edi\n"
        "pop %esi\n"
        "pop %ebx\n"
        "leave\n"
        "ret $8\n");

void __stdcall entry(void)
{
    static int table[4] = {7, 11, 13, 17};
    char buf[16] = "Standard Jet DB";
    int n = same16(buf);
    n += pick(n, table) + scale(n, 2, 3);
    n += relaunch("/compact", n & 1);
    int out;
    n += fast_store(n, "/compact", 4, &out) + out;
    MessageBeep(n + quit_len());
}
