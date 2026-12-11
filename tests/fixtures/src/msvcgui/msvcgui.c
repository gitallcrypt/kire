/* A small Windows program built with MSVC (x86, /O2): a window class with
   a menu, a dialog, a timer, a thread and an enumeration callback, the
   window procedure a `switch` on the message and on the command id as
   MSVC compiles them. The finish line of NEXT item 2: every callback
   found and named for what registers it, each menu item's handler in the
   event map. msvcgui.res is msvcgui.rc compiled (llvm-rc). */
#include <windows.h>

#define IDM_OPEN 1001
#define IDM_SAVE 1002
#define IDM_EXIT 1003
#define IDM_ABOUT 1004
#define IDM_COUNT 1005
#define IDD_ABOUT 101
#define IDD_NAME 102
#define IDC_NAME 201
#define IDS_TITLE 2001
#define IDS_SAVED 2002

static HINSTANCE g_inst;
static volatile LONG g_ticks;
static char g_name[64];
static int g_windows;

static INT_PTR CALLBACK about_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_INITDIALOG:
        SetDlgItemTextA(dlg, IDC_NAME, g_name);
        return TRUE;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDOK:
            GetDlgItemTextA(dlg, IDC_NAME, g_name, sizeof g_name);
            EndDialog(dlg, IDOK);
            return TRUE;
        case IDCANCEL:
            EndDialog(dlg, IDCANCEL);
            return TRUE;
        }
        break;
    }
    return FALSE;
}

static void CALLBACK tick(HWND w, UINT msg, UINT_PTR id, DWORD time)
{
    InterlockedIncrement(&g_ticks);
    if (g_ticks % 10 == 0)
        InvalidateRect(w, NULL, TRUE);
}

static BOOL CALLBACK count_window(HWND w, LPARAM lp)
{
    if (IsWindowVisible(w))
        ++*(int *)lp;
    return TRUE;
}

static DWORD WINAPI worker(LPVOID arg)
{
    int n = 0;
    EnumWindows(count_window, (LPARAM)&n);
    g_windows = n;
    PostMessageA((HWND)arg, WM_USER + 1, (WPARAM)n, 0);
    return 0;
}

static void save_file(HWND w)
{
    char text[128];
    HANDLE f = CreateFileA("saved.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD done;
        WriteFile(f, g_name, lstrlenA(g_name), &done, NULL);
        CloseHandle(f);
    }
    LoadStringA(g_inst, IDS_SAVED, text, sizeof text);
    MessageBoxA(w, text, g_name, MB_OK);
}

static LRESULT CALLBACK main_proc(HWND w, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE:
        SetTimer(w, 7, 1000, tick);
        CloseHandle(CreateThread(NULL, 0, worker, w, 0, NULL));
        return 0;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDM_OPEN:
            DialogBoxParamA(g_inst, MAKEINTRESOURCEA(IDD_NAME), w, about_proc, 0);
            return 0;
        case IDM_SAVE:
            save_file(w);
            return 0;
        case IDM_EXIT:
            DestroyWindow(w);
            return 0;
        case IDM_ABOUT:
            DialogBoxParamA(g_inst, MAKEINTRESOURCEA(IDD_ABOUT), w, about_proc, 0);
            return 0;
        case IDM_COUNT:
            CloseHandle(CreateThread(NULL, 0, worker, w, 0, NULL));
            return 0;
        }
        break;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        char text[64];
        HDC dc = BeginPaint(w, &ps);
        wsprintfA(text, "%ld ticks, %d windows", g_ticks, g_windows);
        TextOutA(dc, 10, 10, text, lstrlenA(text));
        EndPaint(w, &ps);
        return 0;
    }
    case WM_USER + 1:
        g_windows = (int)wp;
        InvalidateRect(w, NULL, TRUE);
        return 0;
    case WM_DESTROY:
        KillTimer(w, 7);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(w, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPSTR cmd, int show)
{
    WNDCLASSA wc = {0};
    char title[64];
    MSG m;
    HWND w;
    g_inst = inst;
    wc.lpfnWndProc = main_proc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorA(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszMenuName = MAKEINTRESOURCEA(100);
    wc.lpszClassName = "MsvcGui";
    if (!RegisterClassA(&wc))
        return 1;
    LoadStringA(inst, IDS_TITLE, title, sizeof title);
    w = CreateWindowA("MsvcGui", title, WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, 0, 400, 300, NULL, NULL, inst, NULL);
    ShowWindow(w, show);
    while (GetMessageA(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageA(&m);
    }
    return (int)m.wParam;
}
