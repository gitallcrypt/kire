/* One stack area, two structs: MSACCESS's RegisterWindowClass fills a
 * WNDCLASSEXA on newer Windows and, on older, a WNDCLASSA 8 bytes into
 * the same bytes (the compiler shares the slots of the two branches).
 * Written here as a union to get that layout. Built by build.sh. */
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
typedef struct {
    UINT cbSize; UINT style; WNDPROC lpfnWndProc; int cbClsExtra;
    int cbWndExtra; HINSTANCE hInstance; HICON hIcon; HCURSOR hCursor;
    HBRUSH hbrBackground; const char *lpszMenuName;
    const char *lpszClassName; HICON hIconSm;
} WNDCLASSEXA;
__declspec(dllimport) unsigned short __stdcall RegisterClassA(const WNDCLASSA *);
__declspec(dllimport) unsigned short __stdcall RegisterClassExA(const WNDCLASSEXA *);
__declspec(dllimport) LRESULT __stdcall DefWindowProcA(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) HINSTANCE __stdcall GetModuleHandleA(const char *);
__declspec(dllimport) unsigned __stdcall GetVersion(void);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);

LRESULT __stdcall either_proc(HWND w, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcA(w, msg, wp, lp);
}

__attribute__((noinline)) unsigned short __fastcall
register_either(int newer, WNDPROC proc, const char *name, int extra)
{
    union {
        WNDCLASSEXA ex;
        struct { int pad[2]; WNDCLASSA a; } old;
    } u;
    if (newer) {
        u.ex.cbSize = sizeof u.ex;
        u.ex.style = 3;
        u.ex.lpfnWndProc = proc;
        u.ex.cbClsExtra = 0;
        u.ex.cbWndExtra = extra;
        u.ex.hInstance = GetModuleHandleA(0);
        u.ex.hIcon = 0;
        u.ex.hCursor = 0;
        u.ex.hbrBackground = 0;
        u.ex.lpszMenuName = 0;
        u.ex.lpszClassName = name;
        u.ex.hIconSm = 0;
        return RegisterClassExA(&u.ex);
    }
    u.old.a.style = 3;
    u.old.a.lpfnWndProc = proc;
    u.old.a.cbClsExtra = 0;
    u.old.a.cbWndExtra = extra;
    u.old.a.hInstance = GetModuleHandleA(0);
    u.old.a.hIcon = 0;
    u.old.a.hCursor = 0;
    u.old.a.hbrBackground = 0;
    u.old.a.lpszMenuName = 0;
    u.old.a.lpszClassName = name;
    return RegisterClassA(&u.old.a);
}

void entry(void)
{
    ExitProcess(register_either((GetVersion() & 0xff) >= 4, either_proc, "Either", 4));
}
