/* Functions looked up by name at run time and kept in globals: the
   decompiler names each global after the function and calls through it
   with that function's prototype. `p_beep` is also set to a function of
   the program's own, so it stays a variable. */
typedef void *HMODULE;
typedef long NTSTATUS;
__declspec(dllimport) HMODULE __stdcall GetModuleHandleA(const char *);
__declspec(dllimport) void *__stdcall GetProcAddress(HMODULE, const char *);
__declspec(dllimport) void __stdcall EnterCriticalSection(void *);
__declspec(dllimport) void __stdcall LeaveCriticalSection(void *);

typedef NTSTATUS(__stdcall *query_fn)(int, void *, unsigned long, unsigned long *);
typedef int(__stdcall *beep_fn)(unsigned long, unsigned long);

static query_fn p_query;
beep_fn p_beep;
char lock[24];

static int __stdcall no_beep(unsigned long f, unsigned long d) { return (int)(f + d); }

__declspec(dllexport) int resolve(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    p_query = (query_fn)GetProcAddress(ntdll, "ZwQuerySystemInformation");
    p_beep = (beep_fn)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Beep");
    if (!p_beep)
        p_beep = no_beep;
    return p_query != 0;
}

__declspec(dllexport) NTSTATUS __stdcall query(int cls, void *buf, unsigned long len, unsigned long *ret)
{
    NTSTATUS r;
    EnterCriticalSection(lock);
    r = p_query(cls, buf, len, ret);
    LeaveCriticalSection(lock);
    return r;
}

__declspec(dllexport) int __stdcall beep(unsigned long f, unsigned long d)
{
    int r;
    EnterCriticalSection(lock);
    r = p_beep(f, d);
    LeaveCriticalSection(lock);
    return r;
}

__declspec(dllexport) void unresolve(void) { p_query = 0; }

#ifdef __i386__
/* As MSVC writes it: the registers saved with pushes before a call's
   arguments, then a call through a pointer that pops what it takes
   (stdcall): its two arguments, not the saves. */
int __stdcall relay(int, int);
__asm__(".globl _relay@8\n_relay@8:\n"
        "push %ebx\npush %esi\npush %edi\n"
        "mov $_lock, %edi\npush %edi\ncall *__imp__EnterCriticalSection@4\n"
        "mov __imp__WriteProcessMemory@20, %esi\n"
        "push $0\npush $6\npush $_lock\npushl _p_beep\npush $-1\ncall *%esi\n"
        "pushl 20(%esp)\npushl 20(%esp)\ncall *_p_beep\n"
        "push $0\npush $6\npush $_lock+8\npushl _p_beep\nmov %eax, %ebx\npush $-1\ncall *%esi\n"
        "push %edi\ncall *__imp__LeaveCriticalSection@4\n"
        "mov %ebx, %eax\npop %edi\npop %esi\npop %ebx\nret $8\n");
__declspec(dllexport) int call_relay(void) { return relay(1, 2); }
#endif

int __stdcall _DllMainCRTStartup(void *h, unsigned long why, void *r) { return 1; }
