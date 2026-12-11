// util.dll: imports core.dll and forwards util_add to core.core_add.
__declspec(dllimport) int core_add(int a, int b);
__declspec(dllexport) int util_twice(int a) { return core_add(a, a); }
int _DllMainCRTStartup(void *h, unsigned reason, void *r) { return 1; }
