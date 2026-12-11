// eh: exception handling for the tests (built by build.sh): C++ try/catch
// with several catch clauses, a cleanup (a destructor run while unwinding),
// and on Windows structured exception handling (__try/__except/__finally).
#ifdef _MSC_VER
// No C++ runtime: the handlers are imported from VCRUNTIME140.dll (through
// an import library made from vcruntime.def), the rest are stubs in
// stubs.cpp; the compiler still emits the tables, which is what the tests
// read. read_int comes from another DLL, so the compiler cannot see that it
// never faults.
extern "C" int read_int(int *p);
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

namespace eh {

struct Error {
    int code = 1;
    virtual ~Error() {}
};
struct NotFound : Error {};

}  // namespace eh

int counter;

NOINLINE void may_throw(int v)
{
    if (v > 3)
        throw eh::NotFound();
    if (v < 0)
        throw 42;
    counter += v;
}

NOINLINE int guarded(int v)
{
    try {
        may_throw(v);
    } catch (eh::NotFound &) {
        return 1;
    } catch (eh::Error &e) {
        return 2 + e.code;
    } catch (int x) {
        return x;
    } catch (...) {
        return -1;
    }
    return 0;
}

struct Guard {
    ~Guard() { counter--; }
};

NOINLINE int cleanup(int v)
{
    Guard g;
    may_throw(v);
    return v;
}

#ifdef _MSC_VER
NOINLINE int seh(int *p)
{
    __try {
        return read_int(p);
    } __except (1) {
        return -1;
    }
}

NOINLINE int seh_finally(int *p)
{
    int r = 0;
    __try {
        r = read_int(p);
    } __finally {
        counter++;
    }
    return r;
}

extern "C" int entry()
{
    return guarded(counter) + cleanup(counter) + seh(&counter) + seh_finally(&counter);
}
#else
int main()
{
    return guarded(counter) + cleanup(counter);
}
#endif
