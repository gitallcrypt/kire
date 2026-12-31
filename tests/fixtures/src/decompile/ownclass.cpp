// Classes of one name inside different functions, and the hidden pointer to
// a returned class beside a parameter moved to its register. Change 1044.
//
//   g++ -O2 -g -gdwarf-5 -fPIC -shared ownclass.cpp -o ownclass.so
#include <cstdint>

namespace store {

struct Status {
    Status() : state(nullptr) {}
    ~Status();
    char *state;
};

struct Text {
    char *data;
    int64_t size;
    int64_t room;
    void append(const char *more, int64_t n);
};

class Table {
public:
    bool each(void *arg, bool (*f)(void *, int, int64_t));
    int64_t find(int key, int64_t *place);
    int64_t total(int from, int to);
    Status directory(Text *path);
    int64_t limit;
};

int64_t Table::find(int key, int64_t *place) {
    struct State {
        int key;
        bool found;
        int64_t value;
        int64_t at;

        static bool match(void *arg, int k, int64_t v) {
            State *s = static_cast<State *>(arg);
            s->at++;
            if (k != s->key) return true;
            s->value = v;
            s->found = true;
            return false;
        }
    };
    State state;
    state.key = key;
    state.found = false;
    state.value = -1;
    state.at = 0;
    each(&state, &State::match);
    *place = state.at;
    return state.found ? state.value : limit;
}

int64_t Table::total(int from, int to) {
    struct State {
        int64_t sum;
        int from, to;

        static bool add(void *arg, int k, int64_t v) {
            State *s = static_cast<State *>(arg);
            if (k >= s->from && k < s->to) s->sum += v;
            return true;
        }
    };
    State state;
    state.sum = 0;
    state.from = from;
    state.to = to;
    each(&state, &State::add);
    return state.sum;
}

Status Table::directory(Text *path) {
    path->append("/test", 5);
    return Status();
}

}  // namespace store
