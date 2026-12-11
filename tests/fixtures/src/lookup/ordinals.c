/* Functions by ordinal (Windows): imports of WS2_32.dll by ordinal only
   (socket is 23, closesocket 3), and XInput's hidden functions looked up
   by number (`GetProcAddress(module, (LPCSTR)100)`, XInputGetStateEx),
   kept in globals. Named from the table when the DLL isn't there. Built,
   never run. */
#include <windows.h>

typedef DWORD (WINAPI *state_fn)(DWORD, void *);
typedef DWORD (WINAPI *caps_fn)(DWORD, DWORD, DWORD, void *);
__declspec(dllimport) UINT_PTR WINAPI socket(int, int, int);
__declspec(dllimport) int WINAPI closesocket(UINT_PTR);

static HMODULE xinput;
static state_fn get_state_ex;
static caps_fn get_caps_ex;

__attribute__((noinline)) int load_xinput(void)
{
    xinput = LoadLibraryW(L"XInput1_4.dll");
    if (!xinput)
        xinput = LoadLibraryW(L"XInput1_3.dll");
    if (!xinput)
        return 0;
    get_state_ex = (state_fn)GetProcAddress(xinput, (LPCSTR)100);
    get_caps_ex = (caps_fn)GetProcAddress(xinput, (LPCSTR)108);
    return get_state_ex != 0;
}

__attribute__((noinline)) DWORD pad_state(DWORD i, void *s)
{
    return get_state_ex(i, s);
}

__attribute__((noinline)) int open_close(void)
{
    UINT_PTR s = socket(2, 1, 6);
    return closesocket(s);
}

int main(void)
{
    char buf[64];
    if (load_xinput())
        pad_state(0, buf);
    return open_close();
}
