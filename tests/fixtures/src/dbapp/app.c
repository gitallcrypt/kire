// app.exe: imports util.dll (one export is a forwarder), core.dll by name
// and by ordinal, kernel32.dll (not shipped), an API set, and a symbol
// core.dll does not export.
__declspec(dllimport) int util_twice(int);
__declspec(dllimport) int util_add(int, int);
__declspec(dllimport) int core_mul(int, int);
__declspec(dllimport) int core_secret(void);
__declspec(dllimport) int core_gone(void);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) unsigned __stdcall GetCurrentProcessId(void);
void mainCRTStartup(void) {
    int v = util_twice(2) + util_add(1, 2) + core_mul(3, 4) + core_secret() + core_gone();
    ExitProcess(v + (int)GetCurrentProcessId());
}
