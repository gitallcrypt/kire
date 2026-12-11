/* guessnames.exe: names guessed for a stripped program (db guess-names).
   load_settings's message starts with its own name, as __func__ would
   write it; close_it is a wrapper of CloseHandle; report_failure's
   message names a call it makes (no evidence of its own name). */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static volatile int errors;

static __attribute__((noinline)) void close_it(HANDLE h)
{
    CloseHandle(h);
    errors = 0;
}

static __attribute__((noinline)) int load_settings(const char *path)
{
    if (!path || !*path) {
        fputs("load_settings(): no path given\n", stderr);
        return -1;
    }
    return (int)strlen(path);
}

static __attribute__((noinline)) void report_failure(DWORD code)
{
    fprintf(stderr, "CreateFileA() failed: %lu\n", code);
    errors++;
}

int main(int argc, char **argv)
{
    HANDLE h = CreateFileA(argc > 1 ? argv[1] : "x", GENERIC_READ, 0, NULL,
                           OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE)
        report_failure(GetLastError());
    else
        close_it(h);
    return load_settings(argc > 2 ? argv[2] : "") + errors;
}
