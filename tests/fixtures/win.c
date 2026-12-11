__declspec(dllimport) void __stdcall ExitProcess(unsigned int);
__declspec(dllimport) int __stdcall MessageBoxA(void*, const char*, const char*, unsigned int);
int counter = 3;
static int square(int x) { return x * x + counter; }
__declspec(dllexport) int exported_fn(int a) { return square(a) + 1; }
void mainCRTStartup(void) { MessageBoxA(0, "hi", "t", 0); ExitProcess(exported_fn(counter)); }
