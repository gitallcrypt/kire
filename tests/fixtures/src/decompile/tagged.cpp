// A class with a constructor defined elsewhere (change 1018): gcc describes
// it whole, clang only names it (it leaves that to the file defining the
// constructor). Both in one project: clang's program takes gcc's layout.
#define NI __attribute__((noinline))

namespace lib {
class Place {
public:
    class Impl;
    Place();
    Impl* impl;
};
}  // namespace lib

struct Traits {
    typedef lib::Place place_type;
    place_type at;
    int kind;
};

NI int kind_of(const Traits* t, int n) { return t->kind * n + (t->at.impl != nullptr); }

extern "C" void _ZN3lib5PlaceC1Ev(void* p) { *(void**)p = p; }

int main(int argc, char**) {
    Traits t;
    t.kind = argc;
    return kind_of(&t, argc + 1);
}
