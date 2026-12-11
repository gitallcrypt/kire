/* Strings inside named objects: a table's names walked by a pointer
 * stepping over its elements (BusyBox's nsenter_main). Change 723 wrote
 * the first name from the table in C that compiles; taken out in 724 (it
 * broke clang BusyBox's evaluate_string), so the string stays
 * (gcc -O2 -g -fno-stack-protector -fcf-protection=none -fPIE -pie). */
#include <stdio.h>
#define NI __attribute__((noinline))

struct descr { int flag; char name[8]; };
static const struct descr list[] = { { 1, "ns/user" }, { 2, "ns/ipc" }, { 4, "ns/uts" } };

NI int open_one(const char *p) { return puts(p); }

NI int walk(unsigned mask)
{
    const char *f = list[0].name;
    int n = 0;
    for (int i = 0; i < 3; i++, f += sizeof(struct descr))
        if (mask >> i & 1)
            n += open_one(f);
    return n;
}

int main(int argc, char **argv)
{
    (void)argv;
    return walk((unsigned)argc);
}
