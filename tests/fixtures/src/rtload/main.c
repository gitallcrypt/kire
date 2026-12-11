/* A program that loads a library by name at run time (as Access 97 loads
   MSAIN800.DLL): helper.dll is no import, only a string LoadLibraryA is
   given. */
typedef void *HMODULE;
__declspec(dllimport) HMODULE __stdcall LoadLibraryA(const char *name);
__declspec(dllimport) void *__stdcall GetProcAddress(HMODULE m, const char *name);
__declspec(dllimport) void __stdcall ExitProcess(unsigned code);

typedef int (*helper_fn)(int);

int entry(void) {
    HMODULE m = LoadLibraryA("helper.dll");
    int r = 1;
    if (m) {
        helper_fn f = (helper_fn)GetProcAddress(m, "helper_twice");
        if (f)
            r = f(21);
    }
    /* An optional one that isn't there. */
    if (!LoadLibraryA("absent_plugin.dll"))
        r += 100;
    ExitProcess(r);
    return r;
}
