// Methods called at their address: as the object's, `this->` left out
// where nothing has the member's name (change 1086).
// g++ -O2 -g -fno-inline -fno-ipa-sra -ffile-prefix-map=$PWD=. -o methods methods.cpp
#include <memory>
#include <string>

class Stream {
public:
    explicit Stream(int n) : pos_(n) {}
    char peek() const { return text_[pos_]; }
    void eat(int n) { pos_ += n; }

private:
    char text_[64];
    int pos_;
};

class Log {
public:
    void fail(const std::string &why);
    bool good() const { return good_; }

protected:
    std::string last_;
    bool good_ = true;
};

void Log::fail(const std::string &why) {
    good_ = false;
    last_ = why;
}

class Scanner {
public:
    explicit Scanner(int n) : in(n) {}
    int skip(int depth);
    Stream in;
    int depth = 0;
};

// Its first member's methods, and a parameter with a member's name.
int Scanner::skip(int depth) {
    while (in.peek() == ' ')
        in.eat(1);
    this->depth = depth;
    return in.peek();
}

class Parser : public Log {
public:
    Parser() : scanner_(new Scanner(0)) {}
    int next();

private:
    std::unique_ptr<Scanner> scanner_;
    int seen_ = 0;
};

// A smart pointer's object's, and a base's.
int Parser::next() {
    if (!good())
        return -1;
    seen_ += 2;
    return scanner_->skip(seen_);
}

int main(int argc, char **argv) {
    Parser p;
    if (argc > 2)
        p.fail(argv[1]);
    Scanner s(argc);
    return p.next() + s.skip(3);
}
