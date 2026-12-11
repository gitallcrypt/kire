/* An OS/2 program for rsobjdump's LX fixture (tests/fixtures/lx/hello.exe),
   linked by make_lx.py: DOSCALLS imported by ordinal, a helper DLL's
   function by name, a table in an object of its own kept as an iterated
   (EXEPACK) page, an exported function. */
typedef unsigned long ULONG;

ULONG DosWrite(ULONG file, const void *buf, ULONG len, ULONG *actual);
ULONG DosOpen(const char *name, ULONG *file, ULONG *action, ULONG size,
              ULONG attr, ULONG flags, ULONG mode, void *eas);
ULONG DosClose(ULONG file);
void DosExit(ULONG action, ULONG result);
int HELPER(int);

extern const unsigned char table[4096];
static const char hello[] = "Hello from OS/2\r\n";
static ULONG opened;

__attribute__((noinline)) int checksum(const unsigned char *p, int n)
{
    unsigned a = 1, b = 0;
    for (int i = 0; i < n; i++) {
        a = (a + p[i]) % 65521;
        b = (b + a) % 65521;
    }
    return (int)(b << 16 | a);
}

int scale(int x, int y)
{
    return x * 3 + y;
}

static int (*const pick[2])(int, int) = {scale, scale};

void start(void)
{
    ULONG written, action;
    DosWrite(1, hello, sizeof hello - 1, &written);
    if (DosOpen("README", &opened, &action, 0, 0, 1, 0x40, 0) == 0)
        DosClose(opened);
    DosExit(1, checksum(table, 4096) + pick[written & 1](2, 3) + HELPER(7));
}
