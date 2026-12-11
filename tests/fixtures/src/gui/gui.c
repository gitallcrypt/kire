/* A small Windows GUI program, for finding callbacks and following its
   events: a window procedure (registered through WNDCLASSEXW), a dialog
   procedure (DialogBoxParamW, dialog 101), a timer procedure (SetTimer),
   a thread (CreateThread), an EnumWindows callback; a menu whose commands the window procedure handles; strings
   from the string table (LoadStringW); and, as Office 97 keeps them, text
   and a table of functions in the code section. Built by build.sh: clang
   for the MSVC ABI, x86, -O2 with functions packed (no alignment
   padding), so only what passes them shows the callbacks are code. */
#include <stdint.h>

typedef void *HWND, *HINSTANCE, *HANDLE, *HMENU, *HICON, *HCURSOR, *HBRUSH;
typedef unsigned int UINT;
typedef uintptr_t WPARAM, UINT_PTR;
typedef intptr_t LPARAM, LRESULT, INT_PTR;
typedef unsigned long DWORD;
typedef int BOOL;
typedef unsigned short WCHAR;
typedef LRESULT(__stdcall *WNDPROC)(HWND, UINT, WPARAM, LPARAM);
typedef struct {
    UINT cbSize, style;
    WNDPROC lpfnWndProc;
    int cbClsExtra, cbWndExtra;
    HINSTANCE hInstance;
    HICON hIcon;
    HCURSOR hCursor;
    HBRUSH hbrBackground;
    const WCHAR *lpszMenuName, *lpszClassName;
    HICON hIconSm;
} WNDCLASSEXW;
typedef struct {
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    long x, y;
} MSG;

__declspec(dllimport) unsigned short __stdcall RegisterClassExW(const WNDCLASSEXW *);
__declspec(dllimport) HWND __stdcall CreateWindowExW(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
__declspec(dllimport) LRESULT __stdcall DefWindowProcW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) INT_PTR __stdcall DialogBoxParamW(HINSTANCE, const WCHAR *, HWND, INT_PTR(__stdcall *)(HWND, UINT, WPARAM, LPARAM), LPARAM);
__declspec(dllimport) BOOL __stdcall EndDialog(HWND, INT_PTR);
__declspec(dllimport) UINT_PTR __stdcall SetTimer(HWND, UINT_PTR, UINT, void(__stdcall *)(HWND, UINT, UINT_PTR, DWORD));
__declspec(dllimport) BOOL __stdcall EnumWindows(BOOL(__stdcall *)(HWND, LPARAM), LPARAM);
__declspec(dllimport) BOOL __stdcall GetMessageW(MSG *, HWND, UINT, UINT);
__declspec(dllimport) LRESULT __stdcall DispatchMessageW(const MSG *);
__declspec(dllimport) void __stdcall PostQuitMessage(int);
__declspec(dllimport) int __stdcall LoadStringW(HINSTANCE, UINT, WCHAR *, int);
__declspec(dllimport) int __stdcall MessageBoxW(HWND, const WCHAR *, const WCHAR *, UINT);
__declspec(dllimport) int __stdcall MessageBoxA(HWND, const char *, const char *, UINT);
__declspec(dllimport) HANDLE __stdcall CreateThread(void *, uintptr_t, DWORD(__stdcall *)(void *), void *, DWORD, DWORD *);
__declspec(dllimport) HINSTANCE __stdcall GetModuleHandleW(const WCHAR *);
__declspec(dllimport) void __stdcall ExitProcess(UINT);

#define WM_DESTROY 0x0002
#define WM_PAINT 0x000F
#define WM_CLOSE 0x0010
#define WM_INITDIALOG 0x0110
#define WM_COMMAND 0x0111
#define WM_TIMER 0x0113
#define IDOK 1
#define IDCANCEL 2

static HINSTANCE g_inst;
static volatile int g_ticks, g_windows, g_ready;

/* Text and a table of functions in the code section. */
__attribute__((section(".text"))) static const char g_title[] = "Microsoft Access";
__attribute__((section(".text"))) static const char g_admin[] = "Admin";

__attribute__((noinline)) static void init_a(void) { g_ready |= 1; }
__attribute__((noinline)) static void init_b(void) { g_ready |= 2; }
__attribute__((noinline)) static void init_c(void) { g_ready |= 4; }
__attribute__((noinline)) static void init_d(void) { g_ready |= 8; }
__attribute__((noinline)) static void init_e(void) { g_ready |= 16; }
__attribute__((noinline)) static void init_f(void) { g_ready |= 32; }
__attribute__((section(".text"))) static void (*const g_inits[])(void) = {
    init_a, init_b, 0, init_c, init_d, 0, init_e, init_f,
};

static INT_PTR __stdcall about_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_INITDIALOG:
        return 1;
    case WM_COMMAND:
        if ((wp & 0xffff) == IDOK || (wp & 0xffff) == IDCANCEL) {
            EndDialog(dlg, wp & 0xffff);
            return 1;
        }
        break;
    }
    return 0;
}

static void __stdcall tick(HWND w, UINT msg, UINT_PTR id, DWORD t)
{
    g_ticks += (int)id;
}

static LRESULT __stdcall wnd_proc(HWND w, UINT msg, WPARAM wp, LPARAM lp)
{
    WCHAR buf[64];
    switch (msg) {
    case WM_COMMAND:
        switch (wp & 0xffff) {
        case 1001: /* File > Open... */
            LoadStringW(g_inst, 2001, buf, 64);
            MessageBoxW(w, buf, L"Open", 0);
            return 0;
        case 1002: /* File > Exit */
            PostQuitMessage(0);
            return 0;
        case 1003: /* Help > About... */
            DialogBoxParamW(g_inst, (const WCHAR *)101, w, about_proc, 0);
            return 0;
        }
        break;
    case WM_TIMER:
        g_ticks++;
        return 0;
    case WM_PAINT:
        MessageBoxA(w, g_title, g_admin, 0);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, msg, wp, lp);
}

static BOOL __stdcall count_window(HWND w, LPARAM lp)
{
    g_windows += (int)lp;
    return 1;
}

static DWORD __stdcall worker(void *arg)
{
    EnumWindows(count_window, (LPARAM)arg);
    return 0;
}

void __stdcall entry(void)
{
    for (unsigned i = 0; i < sizeof g_inits / sizeof g_inits[0]; i++)
        if (g_inits[i])
            g_inits[i]();
    g_inst = GetModuleHandleW(0);
    WNDCLASSEXW wc = {sizeof wc};
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = g_inst;
    wc.lpszMenuName = (const WCHAR *)100;
    wc.lpszClassName = L"GuiTest";
    RegisterClassExW(&wc);
    HWND w = CreateWindowExW(0, L"GuiTest", L"GUI test", 0x10cf0000, 0, 0, 400, 300, 0, 0, g_inst, 0);
    SetTimer(w, 7, 1000, tick);
    CreateThread(0, 0, worker, (void *)1, 0, 0);
    MSG m;
    while (GetMessageW(&m, 0, 0, 0) > 0)
        DispatchMessageW(&m);
    ExitProcess((UINT)m.wParam);
}
