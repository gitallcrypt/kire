/* 16 bytes read at once from where a short string happens to start
 * (BusyBox's get_S, change 723): from the data they are in, not from the
 * string, whose copy in the recompiled code is followed by other bytes
 * (gcc -O2 -g -fno-stack-protector -fcf-protection=none). */
#include <string.h>
#define NI __attribute__((noinline))

struct rec { long id; char text[16]; };
struct rec table = { 7, "r\0and the rest" };

NI void copy_text(char *out)
{
    memcpy(out, table.text, 16);
}

int main(int argc, char **argv)
{
    char buf[16];
    copy_text(buf);
    return buf[argc] + (int)(long)argv[0][0];
}
