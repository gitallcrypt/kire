// The nodes of a std::map and a std::set walked (tests/db.rs, change 1076):
// pointers to the tree's `_Rb_tree_node_base`, read past its end.
//   g++ -O2 -g -gz -ffile-prefix-map=$PWD=. -fPIC -shared
//     -Wl,--build-id=none -o nodes nodes.cpp
#include <map>
#include <set>

struct Point {
    int x, y;
};

int total(const std::map<int, Point>& m) {
    int n = 0;
    for (const auto& p : m)
        n += p.first * p.second.y;
    return n;
}

long largest(const std::set<long>& s, long below) {
    long best = -1;
    for (long v : s)
        if (v < below && v > best)
            best = v;
    return best;
}

Point* find(std::map<int, Point>& m, int key) {
    auto i = m.find(key);
    return i == m.end() ? nullptr : &i->second;
}

int both(const std::map<int, Point>& m, const std::set<long>& s) {
    int n = 0;
    for (long v : s) {
        auto i = m.find((int)v);
        if (i != m.end())
            n += i->second.x;
    }
    return n;
}
