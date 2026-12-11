// caps: a program that does a bit of everything, for the behaviour tag
// tests (see build.sh): networking, files, a shell command, environment;
// on Windows also the registry and HTTP.
#ifdef _WIN32
typedef void *HANDLE;
typedef void *HKEY;
typedef unsigned long DWORD;
__declspec(dllimport) HANDLE __stdcall CreateFileW(const unsigned short *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
__declspec(dllimport) int __stdcall WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
__declspec(dllimport) long __stdcall RegSetValueExW(HKEY, const unsigned short *, DWORD, DWORD, const void *, DWORD);
__declspec(dllimport) void *__stdcall WinHttpOpen(const unsigned short *, DWORD, const unsigned short *, const unsigned short *, DWORD);
__declspec(dllimport) int __stdcall CreateProcessW(const unsigned short *, unsigned short *, void *, void *, int, DWORD, void *, const unsigned short *, void *, void *);

__declspec(noinline) static int save(const char *data, DWORD n)
{
    HANDLE h = CreateFileW(L"out.txt", 0x40000000, 0, 0, 2, 0x80, 0);
    DWORD done = 0;
    return WriteFile(h, data, n, &done, 0);
}

__declspec(noinline) static long remember(void)
{
    return RegSetValueExW((HKEY)0x80000001, L"Run", 0, 1, L"x", 4);
}

__declspec(noinline) static void *fetch(void)
{
    return WinHttpOpen(L"caps", 0, 0, 0, 0);
}

int entry(void)
{
    save("hello", 5);
    remember();
    fetch();
    return CreateProcessW(L"cmd.exe", 0, 0, 0, 0, 0, 0, 0, 0, 0);
}
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

__attribute__((noinline)) static int call_home(void)
{
    struct sockaddr_in a = {0};
    int s = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_family = AF_INET;
    a.sin_port = htons(80);
    if (connect(s, (struct sockaddr *)&a, sizeof a) == 0)
        send(s, "hi", 2, 0);
    return close(s);
}

__attribute__((noinline)) static void save(const char *text)
{
    FILE *f = fopen("out.txt", "w");
    if (f) {
        fwrite(text, 1, 5, f);
        fclose(f);
    }
}

__attribute__((noinline)) static void work(void)
{
    save(getenv("HOME"));
    call_home();
}

int main(void)
{
    work();
    return system("true");
}
#endif
