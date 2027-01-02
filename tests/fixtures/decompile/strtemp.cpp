// Temporary strings (tests/db.rs, change 1077): `std::string`s kept in
// registers' pieces, `int64_t var_38[2]`, whose first element is a pointer.
//   clang++ -O2 -g -gz -fdebug-compilation-dir=. -fPIC -shared
//     -Wl,--build-id=none -o strtemp strtemp.cpp
#include <memory>
#include <string>
#include <vector>
struct State {
    bool good;
    std::string error;
    std::vector<std::unique_ptr<int>> groups;
    void set(const std::string& e) { good = false; error = e; }
    void ended(int type);
};
void State::ended(int type) {
    if (groups.empty()) {
        if (type == 1) return set("unexpected end sequence token");
        return set("unexpected end map token");
    }
    if (type == 7) set("invalid tag");
    {
        std::unique_ptr<int> g = std::move(groups.back());
        groups.pop_back();
        if (*g != type) return set("unmatched group tag");
    }
}
