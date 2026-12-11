/* Records kept in the code section among the functions (Access 97 keeps
   its data there): neither starts a function, though one's address is in
   a table in the data and the other's is pushed as an argument.
   - `dlg_rec`: two function pointers, two masks, a library's name, then
     a dialog template's name; a table points at it, and the template's
     name is passed to CreateDialogParamA (as Access 97's record at
     0x30280c30).
   (In `.text$z`, after the functions, as the linker sorts them.)
   - `ids_rec`: numbers that decode as `inc edi; add [eax], eax; add al,
     bh; push ds` (what data decodes as, not code). */
#include <stdint.h>
typedef void *HWND;
typedef unsigned int UINT;
typedef uintptr_t WPARAM;
typedef intptr_t LPARAM, INT_PTR;
typedef INT_PTR(__stdcall *DLGPROC)(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) HWND __stdcall CreateDialogParamA(void *, const char *, HWND, DLGPROC, LPARAM);
__declspec(dllimport) int __stdcall EndDialog(HWND, INT_PTR);
__declspec(dllimport) int __stdcall MessageBeep(UINT);

void on_ok(HWND w) { EndDialog(w, 1); }
void on_cancel(HWND w) { EndDialog(w, 2); }

static INT_PTR __stdcall dlg_proc(HWND w, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x111 && (uint16_t)wp == 1)
        on_ok(w);
    return 0;
}

struct dlg_rec { void (*ok)(HWND); void (*cancel)(HWND); uint32_t masks[2]; char lib[12]; char name[8]; };
extern const struct dlg_rec dlg_rec;
extern const uint32_t ids_rec[4];

__asm__(".section .text$z,\"xr\"\n"
        ".p2align 4, 0x90\n"
        ".globl _dlg_rec\n"
        "_dlg_rec:\n"
        ".long _on_ok, _on_cancel, 0x08040201, 0x80402010\n"
        ".asciz \"MAPI32.DLL\"\n"
        ".byte 0\n"
        ".asciz \"OPENDLG\"\n"
        ".p2align 4, 0\n"
        ".globl _ids_rec\n"
        "_ids_rec:\n"
        ".long 0x00000147, 0x30101ef8, 0x0000000a, 0x0000471c\n"
        ".p2align 4, 0x90\n");

const struct dlg_rec *const records[] = { &dlg_rec, 0 };

__declspec(noinline) int count(const uint32_t *ids)
{
    int n = 0;
    for (int i = 0; i < 4; i++)
        n += ids[i] != 0;
    return n;
}

/* A function after the records (so they lie between functions), the
   one pushing `ids_rec`. */
__attribute__((section(".text$zz"), noinline)) void late(int n) { MessageBeep(count(ids_rec) + n); }

void __stdcall entry(void)
{
    CreateDialogParamA(0, records[0]->name, 0, dlg_proc, 0);
    late(2);
}
