// win32: 32-bit Windows code for the decompiler tests (built by build.sh
// with MinGW-w64, i686): stdcall API calls that pop their arguments,
// arguments stored with mov rather than pushed, segment registers, the
// flags, and wide strings.
#include <windows.h>

unsigned short saved_ss, saved_cs;
unsigned long saved_flags;

__declspec(noinline) int work(const char *path, int n)
{
    char buf[64];
    DWORD got = 0;
    int total = 0;
    HANDLE h = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return -1;
    for (int i = 0; i < n; i++) {
        if (!ReadFile(h, buf, sizeof buf, &got, NULL) || got == 0)
            break;
        total += got + buf[0];
        Sleep(n);
    }
    CloseHandle(h);
    if (IsDebuggerPresent())
        total = GetCurrentProcessId();
    TerminateProcess(GetCurrentProcess(), total);
    return total;
}

__declspec(noinline) void state(void)
{
    __asm__ volatile("movw %%ss, %0" : "=m"(saved_ss));
    __asm__ volatile("movw %%cs, %0" : "=m"(saved_cs));
    __asm__ volatile("pushfl; popl %0" : "=m"(saved_flags));
}

__declspec(noinline) int ask(void)
{
    return MessageBoxW(NULL, L"Wide text", L"Title", MB_OKCANCEL);
}

int main(int argc, char **argv)
{
    state();
    return work(argv[0], argc) + ask();
}
