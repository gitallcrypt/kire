/* A program whose UI text is in a resource DLL it loads by name (as
   Access 97 keeps its own in MSAIN800.DLL): the ids it passes are the
   DLL's, not its own. */
typedef void *HMODULE;
typedef unsigned short WCHAR;
__declspec(dllimport) HMODULE __stdcall LoadLibraryA(const char *name);
__declspec(dllimport) int __stdcall LoadStringW(HMODULE, unsigned, WCHAR *, int);
__declspec(dllimport) int __stdcall MessageBoxW(void *, const WCHAR *, const WCHAR *, unsigned);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);

void __stdcall entry(void)
{
    WCHAR text[128];
    HMODULE ui = LoadLibraryA("uires.dll");
    LoadStringW(ui, 3001, text, 128);
    MessageBoxW(0, text, 0, 0);
    ExitProcess(0);
}
