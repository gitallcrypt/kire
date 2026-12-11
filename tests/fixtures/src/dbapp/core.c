// core.dll: named exports and an ordinal-only export (see core.def).
__declspec(dllexport) int core_add(int a, int b) { return a + b; }
__declspec(dllexport) int core_mul(int a, int b) { return a * b; }
int core_secret(void) { return 42; }
int _DllMainCRTStartup(void *h, unsigned reason, void *r) { return 1; }
