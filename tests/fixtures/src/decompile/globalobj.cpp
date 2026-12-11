// A global object whose vtable pointer is in the file (constant-initialised,
// as MSVC's static objects are), and a method only ever called on it: its
// virtual calls through `this` are the object's vtable's slots, though no
// type says the class (stripped). rsobjdump's
// tests/fixtures/decompile/globalobj (g++ -O2 -no-pie -fno-devirtualize,
// stripped).
struct Loader {
    constexpr Loader() : count(0) {}
    virtual int decompress(int n) { return n * 2 + 1; }
    virtual int run() { return 7; }
    int count;
};

Loader g_loader;

__attribute__((noinline)) int extract(Loader *self, int n)
{
    int r = self->decompress(n);
    return r + self->run();
}

int main(int argc, char **)
{
    return extract(&g_loader, argc);
}
