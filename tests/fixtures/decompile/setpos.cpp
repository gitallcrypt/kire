// A std::set asked where a new member goes (tests/db.rs, change 1077): on
// AArch64 the register the set's address came in holds a node later,
// `std::_Rb_tree_decrement`'s result.
//   aarch64-linux-gnu-g++ -O2 -g -gz -ffile-prefix-map=$PWD=. -fPIC -shared
//     -Wl,--build-id=none -o setpos setpos.cpp
#include <memory>
#include <set>
struct Names {
    std::set<std::shared_ptr<long>> ids;
    void add(const std::shared_ptr<long>& id);
    void all(const Names& other);
};
__attribute__((noinline)) void Names::add(const std::shared_ptr<long>& id) { ids.insert(id); }
__attribute__((noinline)) void Names::all(const Names& o) { ids.insert(o.ids.begin(), o.ids.end()); }
