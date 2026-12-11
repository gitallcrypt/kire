/* An unsigned member's bit tested as `lsls r3, r3, #27; bmi` (32-bit
 * ARM): written `(int32_t)(db->flags << 27) >= 0`, not the unsigned shift
 * compared, always true in C (SQLite's sqlite3LocateTable; change 721)
 * (arm-linux-gnueabihf-gcc -O2 -g -mthumb). */
#include <stdio.h>
#define NI __attribute__((noinline))

struct db { int pad[6]; unsigned flags; };

NI int read_schema(struct db *d) { return printf("read %d\n", d->pad[0]); }

NI int locate(struct db *d)
{
    if ((d->flags & 0x10) == 0 && read_schema(d) != 0)
        return -1;
    return d->pad[1];
}

int main(int argc, char **argv)
{
    struct db d = { { argc, 2 }, (unsigned)argc << 4 };
    return locate(&d);
}
