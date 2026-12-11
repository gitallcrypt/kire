/* A window subclassed with SetWindowLongA(hwnd, GWL_WNDPROC, proc): the
   new procedure is a window procedure (the value is a number to the
   prototype), calling the old one through CallWindowProcA. */
#include <stdint.h>
typedef void *HWND;
typedef unsigned int UINT;
typedef uintptr_t WPARAM;
typedef intptr_t LPARAM, LRESULT;
typedef long LONG;
typedef LRESULT(__stdcall *WNDPROC)(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) LONG __stdcall SetWindowLongA(HWND, int, LONG);
__declspec(dllimport) LRESULT __stdcall CallWindowProcA(WNDPROC, HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) void __stdcall MessageBeep(UINT);
__declspec(dllimport) HWND __stdcall GetDesktopWindow(void);

static WNDPROC g_old;

static LRESULT __stdcall edit_proc(HWND w, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x0102 /* WM_CHAR */ && wp == 27) {
        MessageBeep(0);
        return 0;
    }
    return CallWindowProcA(g_old, w, msg, wp, lp);
}

void __stdcall entry(void)
{
    HWND w = GetDesktopWindow();
    g_old = (WNDPROC)SetWindowLongA(w, -4, (LONG)(intptr_t)edit_proc);
}
