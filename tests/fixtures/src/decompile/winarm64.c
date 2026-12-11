/* winarm64: a Windows on ARM program for the emulator (clang for
   aarch64-pc-windows-msvc, lld-link): kernel32's functions through the
   import table, printf of doubles (a variadic function's floats go in the
   integer registers there). Built, never run natively. */
__declspec(dllimport) int __stdcall lstrlenA(const char *);
__declspec(dllimport) void *__stdcall HeapAlloc(void *, unsigned long, unsigned long long);
__declspec(dllimport) void *__stdcall GetProcessHeap(void);
__declspec(dllimport) int __cdecl printf(const char *, ...);

__declspec(noinline) int count_vowels(const char *s)
{
    int n = 0;
    for (; *s; s++)
        n += *s == 'a' || *s == 'e' || *s == 'i' || *s == 'o' || *s == 'u';
    return n;
}

__declspec(noinline) double avg3(double a, double b, double c) { return (a + b + c) / 3; }

int entry(void)
{
    const char *t = "the quick brown fox jumps over the lazy dog";
    char *p = HeapAlloc(GetProcessHeap(), 0, 64);
    p[0] = (char)lstrlenA(t);
    printf("%d %.2f %s %.1f\n", count_vowels(t), avg3(1, 2, 6.5), "ok", 2.25);
    return count_vowels(t) * 100 + p[0];
}
