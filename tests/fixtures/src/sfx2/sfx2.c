/* A two-stage self-extractor of its own making, on Microsoft's DLL C
   library (msvcrt.dll, as Visual C++ 6 built them): its start-up calls
   __set_app_type, __getmainargs and _initterm (over its own table of
   initialisers) and reads _acmdln; then it writes the library packed
   after its end (rtload's helper.dll, raw) to a temporary file it lets
   GetTempFileNameW make, loads it, calls its export, and writes what it
   gives to a second file. The archive at the end of the file:
     { uint32_t offset, size; char magic[4] = "RSF2"; } */
#include <stdint.h>

typedef void *HANDLE;
typedef unsigned short wchar;
__declspec(dllimport) uint32_t __stdcall GetModuleFileNameW(void *, wchar *, uint32_t);
__declspec(dllimport) HANDLE __stdcall CreateFileW(const wchar *, uint32_t, uint32_t, void *, uint32_t, uint32_t, HANDLE);
__declspec(dllimport) int __stdcall ReadFile(HANDLE, void *, uint32_t, uint32_t *, void *);
__declspec(dllimport) int __stdcall WriteFile(HANDLE, const void *, uint32_t, uint32_t *, void *);
__declspec(dllimport) uint32_t __stdcall SetFilePointer(HANDLE, int32_t, int32_t *, uint32_t);
__declspec(dllimport) uint32_t __stdcall GetFileSize(HANDLE, uint32_t *);
__declspec(dllimport) int __stdcall CloseHandle(HANDLE);
__declspec(dllimport) uint32_t __stdcall GetTempPathW(uint32_t, wchar *);
__declspec(dllimport) uint32_t __stdcall GetTempFileNameW(const wchar *, const wchar *, uint32_t, wchar *);
__declspec(dllimport) void *__stdcall LoadLibraryW(const wchar *);
__declspec(dllimport) void *__stdcall GetProcAddress(void *, const char *);

typedef void (*init_fn)(void);
struct startupinfo { int newmode; };
__declspec(dllimport) void __cdecl __set_app_type(int);
__declspec(dllimport) int __cdecl __getmainargs(int *, char ***, char ***, int, struct startupinfo *);
__declspec(dllimport) void __cdecl _initterm(init_fn *, init_fn *);
__declspec(dllimport) void __cdecl exit(int);
__declspec(dllimport) extern char *_acmdln;

static int inits;
static void first(void) { inits += 1; }
static void second(void) { inits += 1; }
static init_fn table[] = { 0, first, second, 0 };

struct result {
    int twice;
    int argc;
    char cmd0;
};

static int run(void)
{
    wchar self[260], dir[260], name[260], out[260];
    uint32_t got;
    GetModuleFileNameW(0, self, 260);
    HANDLE f = CreateFileW(self, 0x80000000, 1, 0, 3, 0x80, 0);
    uint32_t size = GetFileSize(f, 0);
    struct { uint32_t offset, size; char magic[4]; } trailer;
    SetFilePointer(f, (int32_t)(size - sizeof trailer), 0, 0);
    ReadFile(f, &trailer, sizeof trailer, &got, 0);
    if (trailer.magic[0] != 'R' || trailer.magic[3] != '2')
        return 2;
    static uint8_t lib[65536];
    if (trailer.size > sizeof lib)
        return 3;
    SetFilePointer(f, (int32_t)trailer.offset, 0, 0);
    ReadFile(f, lib, trailer.size, &got, 0);
    CloseHandle(f);
    GetTempPathW(260, dir);
    static const wchar prefix[] = { 'r', 's', 0 };
    GetTempFileNameW(dir, prefix, 0, name);
    /* (The file GetTempFileNameW made: TRUNCATE_EXISTING.) */
    HANDLE w = CreateFileW(name, 0x40000000, 0, 0, 5, 0x80, 0);
    WriteFile(w, lib, trailer.size, &got, 0);
    CloseHandle(w);
    void *h = LoadLibraryW(name);
    int (*twice)(int) = (int (*)(int))GetProcAddress(h, "helper_twice");
    int argc;
    char **argv, **envp;
    struct startupinfo si = { 0 };
    __getmainargs(&argc, &argv, &envp, 0, &si);
    struct result r = { twice(21 + inits), argc, _acmdln[0] };
    GetTempFileNameW(dir, prefix, 0, out);
    w = CreateFileW(out, 0x40000000, 0, 0, 5, 0x80, 0);
    WriteFile(w, &r, sizeof r, &got, 0);
    CloseHandle(w);
    return 0;
}

void __cdecl entry(void)
{
    __set_app_type(2);
    _initterm(&table[0], &table[4]);
    exit(run());
}
