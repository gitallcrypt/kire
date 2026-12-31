// A shared library in C++: its own exports called through its import table
// (PLT), classes returned through a hidden pointer, a parameter called
// `result`, virtual methods returning a class, a pair of registers and a
// bool, and data in an unnamed namespace. Change 1042.
//
//   g++ -O2 -g -gdwarf-5 -fPIC -shared ownlib.cpp -o ownlib.so
//   aarch64-linux-gnu-g++ (the same) -o ownlib-arm64.so
#include <cstdlib>
#include <cstring>
#include <cstdint>

namespace store {

struct Slice {
    const char *data;
    size_t size;
};

class Status {
public:
    Status() : state(nullptr) {}
    Status(int code, const char *text);
    Status(Status &&o) : state(o.state) { o.state = nullptr; }
    ~Status() { std::free(state); }
    bool ok() const { return state == nullptr; }

    char *state;
};

class File {
public:
    virtual ~File();
    virtual Status sync() = 0;
    virtual Slice name() = 0;
    virtual bool ready() = 0;
};

class Env {
public:
    virtual ~Env();
    virtual Status open(const char *path, File **result);
    File *last;
};

namespace {
const uint32_t steps[8] = {1, 10, 100, 1000, 10000, 100000, 1000000, 10000000};
class NoFile : public File {
public:
    Status sync() override { return Status(); }
    Slice name() override { return Slice{"none", 4}; }
    bool ready() override { return false; }
};
}  // namespace

File::~File() {}
Env::~Env() {}

__attribute__((noinline)) Status::Status(int code, const char *text) {
    state = static_cast<char *>(std::malloc(std::strlen(text) + 5));
    std::memcpy(state, &code, 4);
    std::strcpy(state + 4, text);
}

Status Env::open(const char *path, File **result) {
    if (path == nullptr) {
        *result = nullptr;
        return Status(2, "no path");
    }
    *result = last = new NoFile;
    return Status();
}

// `file->sync()`'s hidden result, and the constructor of the library's own.
int finish(File *file, int n) {
    Status s = file->sync();
    if (!s.ok()) return n;
    Status t(n, "finished");
    return t.state[4] + n;
}

// Two registers through a pointer, kept and passed on.
void label(File *file, Slice *out) { *out = file->name(); }
Slice named(File *file) { return file->name(); }

// A bool passed on.
bool is_ready(File *file) { return file->ready(); }

// GCC's guesses at a method called through layers, each inlined into the
// one before: what is called is compared with the method expected, which
// says what it takes and gives where the object's type is lost. Change 1043.
class Source {
public:
    virtual ~Source() {}
    virtual Status fetch(Slice *to) = 0;
    virtual Slice next() = 0;
};
class Layer : public Source {
public:
    explicit Layer(Source *s) : inner(s) {}
    Status fetch(Slice *to) override { return inner->fetch(to); }
    Slice next() override { return inner->next(); }
    Source *inner;
};
Source *layered(Source *s) { return new Layer(s); }

// The destructor that frees too.
void discard(File *file, int why) {
    if (why > 3) delete file;
}

uint32_t step(unsigned i) { return steps[i & 7] * 3; }

}  // namespace store
