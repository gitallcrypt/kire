/* Windows' UTF-16 file functions, for the emulator's stand-ins (as the
   Ardamax stub's Loader_Extract uses them): its own file opened by the
   name GetModuleFileNameW gives, its first bytes read, a temporary file's
   name made. rsobjdump's tests/fixtures/mingw/widefiles.exe
   (x86_64-w64-mingw32-gcc -O2 -s). */
#include <windows.h>

__declspec(noinline) int probe(void)
{
    WCHAR self[MAX_PATH], dir[MAX_PATH], tmp[MAX_PATH];
    char head[2];
    DWORD got = 0;
    if (!GetModuleFileNameW(NULL, self, MAX_PATH))
        return -1;
    HANDLE h = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return -2;
    if (!ReadFile(h, head, 2, &got, NULL) || got != 2)
        return -3;
    CloseHandle(h);
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"rso", 0, tmp);
    lstrcatW(tmp, L"!");
    /* 'M' 'Z' and the name's length: "C:\TEMP\rso1.tmp!" is 17. */
    return head[0] * 10000 + head[1] * 100 + lstrlenW(tmp);
}

int main(void)
{
    return probe() > 0 ? 0 : 1;
}
