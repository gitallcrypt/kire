// What a lambda captures (tests/db.rs, change 1075): an array, a struct and
// two numbers, by reference; the class has no name in the debug information.
//   g++ -O2 -g -gz -ffile-prefix-map=$PWD=. -fPIC -shared
//     -Wl,--build-id=none -o lambda lambda.cpp
// The same with clang++: lambda-clang, and lambda-syms after `strip -g`.
struct Bits {
    unsigned long words[4];
    bool has(int i) const { return words[i >> 6] >> (i & 63) & 1; }
    void set(int i) { words[i >> 6] |= 1ul << (i & 63); }
};

int recolor(int (&colors)[256], Bits& splits, int lo, int hi) {
    int first = 256, id = lo + 7;
    auto one = [&](int c) __attribute__((noinline)) {
        if (!splits.has(c)) {
            splits.set(c);
            colors[c] = id;
        }
        if (colors[c] < first)
            first = colors[c];
    };
    for (int c = lo; c <= hi; c++)
        one(c);
    one(255);
    return first;
}
