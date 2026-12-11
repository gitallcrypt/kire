/* A table of command-line switches kept in the code section, as Access
   97 keeps its own (MSACCESS.EXE at 0x300036f8): 12-byte records (the
   name's address, a kind, the switch character, a handler's address or
   0), their short names in the code section too, and no relocations
   (linked /fixed), so nothing but the code says what is a pointer.
   (In `.text$z`, after the functions, as the linker sorts them.) */
#include <stdint.h>
__declspec(dllimport) int __stdcall MessageBeep(unsigned);
__declspec(dllimport) int __stdcall lstrcmpiA(const char *, const char *);

int flags;
void on_ro(void) { flags |= 1; }
void on_excl(void) { flags |= 2; }

struct sw { const char *name; uint8_t kind; char ch; uint16_t pad; void (*handler)(void); };
extern const struct sw switches[5];

__asm__(".section .text$z,\"xr\"\n"
        ".p2align 2, 0\n"
        "n_user: .asciz \"USER\"\n"
        ".p2align 2, 0\n"
        "n_ro: .asciz \"RO\"\n"
        ".byte 0\n"
        "n_x: .asciz \"X\"\n"
        ".p2align 2, 0\n"
        "n_excl: .asciz \"EXCL\"\n"
        ".p2align 2, 0\n"
        "n_cmd: .asciz \"CMD\"\n"
        ".p2align 2, 0\n"
        ".globl _switches\n"
        "_switches:\n"
        ".long n_user, 0x2f02, 0\n"
        ".long n_ro, 0x2f00, _on_ro\n"
        ".long n_x, 0x2f02, 0\n"
        ".long n_excl, 0x2f00, _on_excl\n"
        ".long n_cmd, 0x2f03, 0\n"
        ".p2align 4, 0x90\n");

/* After the table (so it lies between functions): reads it by index. */
__attribute__((section(".text$zz"), noinline)) int find(const char *arg)
{
#pragma clang loop unroll(disable)
    for (int i = 0; i < 5; i++)
        if (lstrcmpiA(arg, switches[i].name) == 0) {
            if (switches[i].handler)
                switches[i].handler();
            return switches[i].kind;
        }
    return -1;
}

void __stdcall entry(void)
{
    MessageBeep(find("RO") + flags);
}
