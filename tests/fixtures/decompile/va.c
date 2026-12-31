/* A variable number of arguments (change 1052): va_start as the code has it.
   x86-64, AArch64, x64 Windows and 32-bit x86 (gcc 13):
     gcc -O2 -g -shared -fPIC -ffile-prefix-map=$PWD=. -o va.so va.c
     aarch64-linux-gnu-gcc -O2 -g -shared -fPIC -ffile-prefix-map=$PWD=. -o va_a64.so va.c
     x86_64-w64-mingw32-gcc -O2 -g -shared -nostdlib -ffile-prefix-map=$PWD=. -o va_64.dll va.c
     gcc -m32 -O2 -g -static -nostdlib -fno-pic -no-pie -Wl,-e,say -ffile-prefix-map=$PWD=. -o va_32 va.c */
#include <stdarg.h>

#if !defined(__MINGW32__) && !defined(__i386__)
int put(int level, const char *fmt, va_list list);
#else
__attribute__((noinline)) int put(int level, const char *fmt, va_list list) {
    __asm__ volatile("" : : "r"(list), "r"(fmt) : "memory");
    return level;
}
#endif
int level;

/* All of them passed on. */
int say(const char *fmt, ...) {
    va_list list;
    va_start(list, fmt);
    int n = put(level, fmt, list);
    va_end(list);
    return n + 1;
}

/* After a test, and two named. */
int say_at(int at, const char *fmt, ...) {
    if (at > level) return 0;
    va_list list;
    va_start(list, fmt);
    int n = put(at, fmt, list);
    va_end(list);
    return n;
}
