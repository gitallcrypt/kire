/* read_int for nested.cpp's MSVC build (nested-fh4.exe): out of line, so
   its faults are the caller's to handle. */
__declspec(noinline) int read_int(int *p)
{
    return *p;
}
