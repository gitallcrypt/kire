/* A value a library function writes through a pointer, compared with one
   of its constants: `code == STILL_ACTIVE` (259) after
   GetExitCodeThread(thread, &code). rsobjdump's
   tests/fixtures/mingw/exitcode.exe (x86_64-w64-mingw32-gcc -O2 -s). */
#include <windows.h>

int main(void)
{
    DWORD code = 0;
    if (!GetExitCodeThread(GetCurrentThread(), &code))
        return 2;
    return code == STILL_ACTIVE;
}
