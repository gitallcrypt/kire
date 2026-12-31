// __except blocks whose filters are code: tests/db.rs, change 1065.
#include <windows.h>
#include <excpt.h>

int g_seen;
int log_exception(DWORD code, EXCEPTION_POINTERS *info, const char *what);

// Only what its filter says.
__declspec(noinline) int only_access(int *p)
{
    __try {
        return *p;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        g_seen++;
        return -1;
    }
}

// A function called with the code and the record, and a variable of the
// function's.
__declspec(noinline) int logged(int *p, const char *what)
{
    int r = 0;
    __try {
        r = *p + g_seen;
    } __except (log_exception(GetExceptionCode(), GetExceptionInformation(), what)) {
        r = -2;
    }
    return r;
}

// A filter that does more than give a value.
__declspec(noinline) int counted(int *p)
{
    int r = 0;
    __try {
        r = *p;
    } __except (g_seen += 3, g_seen > 10) {
        r = -3;
    }
    return r;
}

__declspec(noinline) int log_exception(DWORD code, EXCEPTION_POINTERS *info, const char *what)
{
    OutputDebugStringA(what);
    g_seen += (int)code + (int)info->ExceptionRecord->NumberParameters;
    return code != EXCEPTION_STACK_OVERFLOW;
}

int main(int argc, char **argv)
{
    int x = argc;
    return only_access(&x) + logged(&x, argv[0]) + counted(&x);
}
