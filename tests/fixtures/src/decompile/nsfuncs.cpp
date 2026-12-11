/* Free functions in a namespace on one object (no `this`): their
   demangled names (`streams::init`, `streams::run`) aren't methods of a
   class `streams`, as a name given by hand `Stream::init` is taken to be
   (Rust's `regex::Regex::new` the same). rsobjdump's
   tests/fixtures/decompile/nsfuncs.so (g++ -O2 -shared -fPIC). */
#include <stdlib.h>

namespace streams {

struct stream {
    char header[28];
    unsigned char *buf;
    int size;
    int at;
    unsigned char *p;
};

int init(stream *s, int n)
{
    s->buf = (unsigned char *)malloc(n);
    s->size = n;
    s->at = 0;
    s->p = s->buf;
    return s->buf != 0;
}

int run(stream *s)
{
    int t = 0;
    while (s->at < s->size)
        t += s->p[s->at++];
    return t;
}

}
