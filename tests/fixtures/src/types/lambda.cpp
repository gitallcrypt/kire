// A lambda that captures, called through a template that isn't inlined
// (change 929): the PDB's closure type kept, its member named.
template <typename F> __declspec(noinline) int call(F f) { return f(3); }

__declspec(noinline) int scaled(int k)
{
    int base = k * 7;
    return call([&base](int x) { return base * x + 1; });
}

extern "C" int mainCRTStartup() { return scaled(5); }
