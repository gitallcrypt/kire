// What RE2 showed (tests/db.rs, change 1074): `std::deque`'s types through
// two alias templates of one name each; a comparator that holds a lambda
// without captures, passed in no register; a function gcc splits, whose
// second part isn't passed two of its parameters.
//   g++ -O2 -g -gz -ffile-prefix-map=$PWD=. -fPIC -shared
//     -Wl,--build-id=none -o deque deque.cpp
#include <algorithm>
#include <deque>

struct Walk {
    const char* at;
    int n;
    long parent, own, child;
    long* kids;
};

void push(std::deque<Walk>& stack, const Walk& w) { stack.push_back(w); }

struct Item {
    int key;
    long value[4];
};

void sorted(Item* from, Item* to) {
    std::sort(from, to, [](const Item& a, const Item& b) { return a.key < b.key; });
}

struct Frag {
    unsigned begin, head, tail;
    bool nullable;
};
struct Walker {
    virtual Frag visit(int op, Frag, Frag, Frag* kids, int n);
};
struct Compiler : Walker {
    bool failed;
    int made;
    Frag none();
    int add(int);
    void fill(char*, int);
    Frag visit(int op, Frag, Frag, Frag* kids, int n) override;
};

Frag Compiler::visit(int op, Frag, Frag, Frag* kids, int n) {
    if (failed)
        return none();
    char room[300];
    fill(room, op);
    Frag f = kids[0];
    for (int i = 1; i < n; i++) {
        switch (op) {
        case 1: f.tail += add(kids[i].begin); break;
        case 2: f.head ^= add(kids[i].tail); f.begin++; break;
        case 3: f.nullable |= kids[i].nullable; break;
        case 4: made += add(kids[i].head); break;
        default: f = kids[i]; f.tail -= made; break;
        }
    }
    return f;
}

Frag first(Compiler* c, Frag* kids, int n) { return c->Compiler::visit(1, Frag(), Frag(), kids, n); }
Frag second(Compiler* c, Frag* kids, int n) { return c->Compiler::visit(3, Frag(), Frag(), kids, n + 1); }
