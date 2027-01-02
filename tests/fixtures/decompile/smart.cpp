// Smart pointers and temporary strings (tests/db.rs, changes 1078 and
// 1079): `this->state.get()`, and what `std::string`'s own functions take.
//   g++ -O2 -g -gz -ffile-prefix-map=$PWD=. -fPIC -shared
//     -Wl,--build-id=none -o smart smart.cpp
#include <memory>
#include <string>
struct State {
    bool good;
    std::string error;
    int column;
    void fail(const std::string& e) { good = false; error = e; }
    int kind() const;
};
struct Writer {
    std::unique_ptr<State> state;
    std::shared_ptr<State> shared;
    void begin();
    int column() const;
    void start(State* s);
};
void Writer::begin() {
    if (state->kind() != 0) {
        state->fail("Unexpected begin document");
        return;
    }
    if (shared->kind() != 0) state->fail("Unexpected shared document");
}
int Writer::column() const { return state->column + shared->column; }
void Writer::start(State* s) { state.reset(s); }
