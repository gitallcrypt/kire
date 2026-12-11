/* A dialog procedure whose message test is MSVC's chain of subtractions
   (Access 97's dialogs): `mov eax, msg; sub eax, 0x86; je; sub eax, 0x8a;
   je; dec eax; jne`, written out in assembly since clang compares
   instead. WM_NCACTIVATE (0x86), WM_INITDIALOG (0x110), WM_COMMAND
   (0x111) with IDOK and IDCANCEL. Two dialogs whose OK buttons differ
   (dlgchain.rc): id 1 can't tell which, id 2 is "Cancel" in both. */
#include <stdint.h>
typedef void *HWND;
typedef unsigned int UINT;
typedef uintptr_t WPARAM;
typedef intptr_t LPARAM, INT_PTR;
typedef INT_PTR(__stdcall *DLGPROC)(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) INT_PTR __stdcall DialogBoxParamA(void *, const char *, HWND, DLGPROC, LPARAM);
__declspec(dllimport) int __stdcall EndDialog(HWND, INT_PTR);
__declspec(dllimport) int __stdcall MessageBeep(UINT);

void on_cancel(HWND w) { EndDialog(w, 2); }
void on_ok(HWND w) { EndDialog(w, 1); }
void on_init(HWND w) { MessageBeep(1); }
void on_activate(HWND w) { MessageBeep(2); }

__attribute__((naked)) static INT_PTR __stdcall dlg_proc(HWND w, UINT msg, WPARAM wp, LPARAM lp)
{
    __asm__(".intel_syntax noprefix\n"
            "push ebp\n"
            "mov ebp, esp\n"
            "push ebx\n"
            "xor ebx, ebx\n"
            "mov eax, dword ptr [ebp+12]\n"
            "sub eax, 0x86\n"
            "je 3f\n"
            "sub eax, 0x8a\n"
            "je 2f\n"
            "dec eax\n"
            "jne 1f\n"
            "cmp word ptr [ebp+16], 1\n"
            "je 4f\n"
            "cmp word ptr [ebp+16], 2\n"
            "jne 1f\n"
            "push dword ptr [ebp+8]\n"
            "call _on_cancel\n"
            "add esp, 4\n"
            "1:\n"
            "mov eax, ebx\n"
            "pop ebx\n"
            "pop ebp\n"
            "ret 16\n"
            "2:\n"
            "push dword ptr [ebp+8]\n"
            "call _on_init\n"
            "add esp, 4\n"
            "mov ebx, 1\n"
            "jmp 1b\n"
            "3:\n"
            "push dword ptr [ebp+8]\n"
            "call _on_activate\n"
            "add esp, 4\n"
            "jmp 1b\n"
            "4:\n"
            "push dword ptr [ebp+8]\n"
            "call _on_ok\n"
            "add esp, 4\n"
            "jmp 1b\n"
            ".att_syntax\n");
}

void __stdcall entry(void)
{
    DialogBoxParamA(0, (const char *)101, 0, dlg_proc, 0);
}
