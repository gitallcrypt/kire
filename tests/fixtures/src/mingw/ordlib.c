/* A library exporting by ordinal only (ordlib.def: `@505 NONAME`, as
   MSJET35 does), and a program importing from it by ordinal
   (ordexe.c): rsobjdump's tests/fixtures/mingw/ordlib.dll and
   ordexe.exe. */
int open_database(const char *name, int mode)
{
    return name[0] + mode;
}
