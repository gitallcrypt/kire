/* A byte write that reads the byte the write before kept: `mov al, ah;
 * shl al, 2; or al, ah` (MSVC x86 SQLite's `sqlite3PagerSetFlags`):
 * the first write keeps the rest of eax, `ah` (changes 753 and 754)
 * (gcc -O2 -g -fno-stack-protector -fcf-protection=none). */
#include <stdio.h>

__attribute__((naked, noinline)) unsigned mix_ah(unsigned x)
{
    __asm__("mov %edi, %eax\n\t"
            "mov %ah, %al\n\t"
            "shl $2, %al\n\t"
            "or %ah, %al\n\t"
            "movzbl %al, %eax\n\t"
            "ret");
}

int main(int argc, char **argv)
{
    (void)argv;
    printf("%u\n", mix_ah(0x0300u + (unsigned)argc));
    return 0;
}
