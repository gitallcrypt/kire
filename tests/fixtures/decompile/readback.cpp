// A function whose result only its callers show (its own code passes on what
// a call through a pointer gives), called with a class the analysis knows:
// worked out again for that after the rounds. Change 1102.
// g++ -O1 -fno-devirtualize -fno-exceptions -shared -fPIC -fvisibility=hidden -o readback.so readback.cpp
struct Reader { virtual int read(int n) { return n; } int pos; };
struct Writer { virtual void write(int c) = 0; virtual int flush(int how) { return how; } int used; };
struct File : Reader, Writer {
    int fd;
    int read(int n) override { return pos + n; }
    void write(int c) override { used += c; }
    int flush(int how) override { return fd + how; }
};
__attribute__((noinline)) int push(Writer *w, int c) { w->write(c); return w->flush(1); }
__attribute__((noinline)) int both(File *f, int c) { f->write(c); f->read(3); return f->flush(c); }
__attribute__((visibility("default"))) int start(int c) {
    File *f = new File;
    f->fd = 3;
    f->write(c);
    int r = push(f, c);
    return r + both(f, c);
}
