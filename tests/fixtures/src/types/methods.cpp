// methods: a class without virtual functions, known only by its mangled
// names (a const method shows it is a class): its methods' `this`.
struct Counter {
    int n = 0;
    int step = 1;
    void add(int k);
    void twice();
    int get() const;
};
__attribute__((noinline)) void Counter::add(int k) { n += k * step; }
__attribute__((noinline)) void Counter::twice() { step *= 2; add(1); }
__attribute__((noinline)) int Counter::get() const { return n; }
int main(int argc, char **) {
    Counter c;
    c.add(argc);
    c.twice();
    return c.get();
}
