// nested: exception handling nested several ways (built by build.sh):
// a try in a try, a try in a catch, a rethrow, a destructor in a try, a
// __try in a __try, __finally around a __try/__except. With MSVC itself
// (USE_MAIN, read_int.c): nested-fh4.exe, __CxxFrameHandler4's tables.
#ifdef _MSC_VER
extern "C" int read_int(int *p);
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
extern "C" NOINLINE int read_int(int *p) { return *p; }
#endif

namespace eh2 {
struct Error {
    int code = 1;
    virtual ~Error() {}
};
struct Fatal : Error {};
}  // namespace eh2

int counter;

NOINLINE void may_throw(int v)
{
    if (v > 5)
        throw eh2::Fatal();
    if (v > 3)
        throw eh2::Error();
    if (v < 0)
        throw v;
    counter += v;
}

NOINLINE int inner_outer(int v)
{
    int r = 0;
    try {
        try {
            may_throw(v);
        } catch (int x) {
            r = x;
            may_throw(-x);
        }
        r += 10;
    } catch (eh2::Error &e) {
        r = e.code + 100;
    }
    return r;
}

NOINLINE int in_catch(int v)
{
    try {
        may_throw(v);
    } catch (eh2::Error &) {
        try {
            may_throw(v - 4);
        } catch (int x) {
            return x;
        }
        return 7;
    }
    return 0;
}

NOINLINE int rethrow(int v)
{
    try {
        try {
            may_throw(v);
        } catch (eh2::Fatal &) {
            counter++;
            throw;
        }
    } catch (eh2::Error &e) {
        return e.code;
    }
    return 0;
}

struct Guard {
    ~Guard() { counter--; }
};

NOINLINE int guarded_cleanup(int v)
{
    try {
        Guard g;
        may_throw(v);
        return 1;
    } catch (...) {
        return 2;
    }
}

#ifdef _MSC_VER
NOINLINE int seh_nested(int *p, int *q)
{
    int r = 0;
    __try {
        __try {
            r = read_int(p);
        } __except (1) {
            r = -1;
        }
        r += read_int(q);
    } __finally {
        counter++;
    }
    return r;
}
#endif

#if defined(_MSC_VER) && !defined(USE_MAIN)
extern "C" int entry()
#else
int main()
#endif
{
    int r = inner_outer(counter) + in_catch(counter) + rethrow(counter) + guarded_cleanup(counter);
#ifdef _MSC_VER
    r += seh_nested(&counter, &counter);
#endif
    return r;
}
