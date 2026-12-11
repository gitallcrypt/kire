/* A window class registered by a function that is given its name: the
   event map names the class from what the caller passes ("PaneClass"),
   not as the parameter (`a2`): both of them, as two callers' calls pass them. Its keys are
   broken down in the event map (VK_ESCAPE, VK_F1). */
#include <stdint.h>
typedef void *HWND, *HINSTANCE, *HICON, *HCURSOR, *HBRUSH;
typedef unsigned int UINT;
typedef uintptr_t WPARAM;
typedef intptr_t LPARAM, LRESULT;
typedef LRESULT(__stdcall *WNDPROC)(HWND, UINT, WPARAM, LPARAM);
typedef struct {
    UINT style;
    WNDPROC lpfnWndProc;
    int cbClsExtra, cbWndExtra;
    HINSTANCE hInstance;
    HICON hIcon;
    HCURSOR hCursor;
    HBRUSH hbrBackground;
    const char *lpszMenuName, *lpszClassName;
} WNDCLASSA;
__declspec(dllimport) unsigned short __stdcall RegisterClassA(const WNDCLASSA *);
__declspec(dllimport) LRESULT __stdcall DefWindowProcA(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) int __stdcall MessageBeep(UINT);
__declspec(dllimport) HINSTANCE __stdcall GetModuleHandleA(const char *);

static LRESULT __stdcall pane_proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == 0x000F /* WM_PAINT */) {
        MessageBeep(1);
        return 0;
    }
    if (m == 0x0100 /* WM_KEYDOWN */) {
        if (wp == 0x1B /* VK_ESCAPE */)
            MessageBeep(2);
        else if (wp == 0x70 /* VK_F1 */)
            MessageBeep(3);
        return 0;
    }
    return DefWindowProcA(w, m, wp, lp);
}

__attribute__((noinline)) int register_one(HINSTANCE h, const char *name)
{
    WNDCLASSA wc;
    wc.style = 0;
    wc.lpfnWndProc = pane_proc;
    wc.cbClsExtra = 0;
    wc.cbWndExtra = 0;
    wc.hInstance = h;
    wc.hIcon = 0;
    wc.hCursor = 0;
    wc.hbrBackground = 0;
    wc.lpszMenuName = 0;
    wc.lpszClassName = name;
    return RegisterClassA(&wc);
}

void __stdcall entry(void)
{
    HINSTANCE h = GetModuleHandleA(0);
    register_one(h, "PaneClass");
    register_one(h, "ToolClass");
}
