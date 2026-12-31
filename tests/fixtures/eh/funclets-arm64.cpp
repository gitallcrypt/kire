// ARM64 Windows' funclets: clean-up pieces that find their function's
// variables through x29, and `__finally` blocks, given it as their second
// argument. Change 1063.
// cl /O2 /EHs /GS- /Zl funclets.cpp for ARM64, link /entry:start
//   /subsystem:console /nodefaultlib
struct Doc {
    int n;
    Doc();
    ~Doc();
    int parse(const char* text);
};
volatile int held;
int (*volatile on_work)(int* p, int n);
extern "C" int __CxxFrameHandler3(void*, void*, void*, void*) { return held; }
extern "C" int __C_specific_handler(void*, void*, void*, void*) { return held + 1; }
__declspec(noinline) void lock(int* p) { held += *p; }
__declspec(noinline) void unlock(int* p) { held -= *p; }
__declspec(noinline) int work(int* p, int n)
{
    if (on_work)
        return on_work(p, n);
    *p += n;
    return *p * 2;
}
__declspec(noinline) Doc::Doc() : n(0) { lock(&n); }
__declspec(noinline) Doc::~Doc() { unlock(&n); }
__declspec(noinline) int Doc::parse(const char* text) { return work(&n, text[0]); }

__declspec(noinline) int small_one(const char* text)
{
    Doc doc;
    return doc.parse(text) + 1;
}

__declspec(noinline) int two(const char* text)
{
    Doc first;
    int n = first.parse(text);
    Doc second;
    return n + second.parse(text + 1);
}

__declspec(noinline) int locked(int* p, int n)
{
    int r = 0;
    lock(p);
    __try {
        r = work(p, n);
    } __finally {
        unlock(p);
    }
    return r;
}

extern "C" int start()
{
    int x = 3;
    return small_one("a") + two("bc") + locked(&x, 4);
}
