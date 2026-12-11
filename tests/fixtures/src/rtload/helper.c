/* The library main.exe loads by name. */
__declspec(dllexport) int helper_twice(int x) { return 2 * x; }
int __stdcall entry(void *h, unsigned reason, void *reserved) { return 1; }
