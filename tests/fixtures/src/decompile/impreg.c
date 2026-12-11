/* Imports called through a register (MSVC x86 /O2 loads an import's
   address into a callee-saved register when it calls it more than once:
   `mov esi, [__imp__CloseHandle@4]; call esi`). Built through
   tools/compile-mcp: MSVC 19.50 x86, /O2 /GS-, no C library. The
   padding moves the import names past RVA 0x4000, where an import
   slot's bytes in the file (the name's RVA) read as text ("*I"). */
#include <windows.h>

static WCHAR g_path[MAX_PATH];

/* Read-only padding (see above). */
const char pad[0x2780] = {1};

__declspec(noinline) int copy_file(const WCHAR *src, const WCHAR *dst)
{
    HANDLE in = CreateFileW(src, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (in == INVALID_HANDLE_VALUE)
        return 1;
    HANDLE out = CreateFileW(dst, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    if (out == INVALID_HANDLE_VALUE) {
        CloseHandle(in);
        return 2;
    }
    char buf[1024];
    DWORD n, w;
    int rc = 0;
    for (;;) {
        if (!ReadFile(in, buf, sizeof buf, &n, 0)) {
            rc = 3;
            break;
        }
        if (n == 0)
            break;
        if (!WriteFile(out, buf, n, &w, 0) || w != n) {
            rc = 4;
            break;
        }
    }
    CloseHandle(out);
    CloseHandle(in);
    return rc;
}

__declspec(noinline) void close_all(HANDLE *h, int n)
{
    for (int i = 0; i < n; i++)
        if (h[i])
            CloseHandle(h[i]);
}

__declspec(noinline) DWORD lengths(const char **names, int n)
{
    DWORD total = 0;
    for (int i = 0; i < n; i++)
        total += lstrlenA(names[i]) + lstrlenA(names[i] + 1);
    return total;
}

int WINAPI WinMain(HINSTANCE hi, HINSTANCE hp, LPSTR cmd, int show)
{
    static const char *names[] = {"one", "two", "three"};
    GetTempPathW(MAX_PATH, g_path);
    int r = copy_file(L"a.bin", g_path);
    HANDLE hs[3];
    for (int i = 0; i < 3; i++)
        hs[i] = CreateEventW(0, TRUE, FALSE, 0);
    close_all(hs, 3);
    return r + (int)lengths(names, 3) + pad[show];
}
