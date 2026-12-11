/* A window procedure reached only through a wrapper of the program's own
 * that takes it in a register (__fastcall: the class name in ecx, the
 * procedure in edx), as MSACCESS's RegisterWindowClass does: the wrapper
 * stores it in WNDCLASSA.lpfnWndProc, so its parameter is a WNDPROC and
 * the function passed to it a window procedure. Built by build.sh. */
typedef void *HWND, *HINSTANCE, *HICON, *HCURSOR, *HBRUSH;
typedef unsigned int UINT;
typedef unsigned int WPARAM;
typedef long LPARAM, LRESULT;
typedef LRESULT (__stdcall *WNDPROC)(HWND, UINT, WPARAM, LPARAM);
typedef struct {
    UINT style; WNDPROC lpfnWndProc; int cbClsExtra; int cbWndExtra;
    HINSTANCE hInstance; HICON hIcon; HCURSOR hCursor; HBRUSH hbrBackground;
    const char *lpszMenuName; const char *lpszClassName;
} WNDCLASSA;
__declspec(dllimport) unsigned short __stdcall RegisterClassA(const WNDCLASSA *);
__declspec(dllimport) LRESULT __stdcall DefWindowProcA(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) void __stdcall PostQuitMessage(int);
__declspec(dllimport) HINSTANCE __stdcall GetModuleHandleA(const char *);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);

LRESULT __stdcall frame_proc(HWND w, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 2) {          /* WM_DESTROY */
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(w, msg, wp, lp);
}

__attribute__((noinline)) unsigned short __fastcall
register_class(const char *name, WNDPROC proc, int extra)
{
    WNDCLASSA wc;
    wc.style = 3;
    wc.lpfnWndProc = proc;
    wc.cbClsExtra = 0;
    wc.cbWndExtra = extra;
    wc.hInstance = GetModuleHandleA(0);
    wc.hIcon = 0;
    wc.hCursor = 0;
    wc.hbrBackground = 0;
    wc.lpszMenuName = 0;
    wc.lpszClassName = name;
    return RegisterClassA(&wc);
}

/* hookproc.s: a window procedure lending msg's slot to filter. */
LRESULT __stdcall hook_proc(HWND, UINT, WPARAM, LPARAM);

/* MSACCESS's RegisterWindowClass takes a class number, not a name: the
 * name comes from a table of the program's (`*(a1 * 4 + table)`). */
static const char *const class_names[] = { "Zero", "One", "Numbered" };
LRESULT __stdcall numbered_proc(HWND w, UINT msg, WPARAM wp, LPARAM lp);

__attribute__((noinline)) unsigned short __fastcall
register_numbered(int n, WNDPROC proc)
{
    WNDCLASSA wc;
    wc.style = 0;
    wc.lpfnWndProc = proc;
    wc.cbClsExtra = 0;
    wc.cbWndExtra = 0;
    wc.hInstance = GetModuleHandleA(0);
    wc.hIcon = 0;
    wc.hCursor = 0;
    wc.hbrBackground = 0;
    wc.lpszMenuName = 0;
    wc.lpszClassName = class_names[n];
    return RegisterClassA(&wc);
}

void entry(void)
{
    register_class("Hooked", hook_proc, 0);
    register_numbered(2, numbered_proc);
    ExitProcess(register_class("Frame", frame_proc, 8));
}

LRESULT __stdcall numbered_proc(HWND w, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x10) {       /* WM_CLOSE */
        PostQuitMessage(1);
        return 0;
    }
    return DefWindowProcA(w, msg, wp, lp);
}

/* What hook_proc's filter does: WM_CLOSE answered 1 through *out. */
__attribute__((noinline)) int filter(HWND w, UINT m, LPARAM lp, LRESULT *out)
{
    (void)w;
    (void)lp;
    if (m == 0x10) {
        *out = 1;
        return 1;
    }
    return 0;
}
