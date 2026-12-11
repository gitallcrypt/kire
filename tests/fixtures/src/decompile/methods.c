/* Two methods of one object that no call connects (a library's exports,
   called from elsewhere): their `this` structs are joined only when their
   names say they are one class's (`Stream::init`, `Stream::run`, given by
   hand). rsobjdump's tests/fixtures/decompile/methods.so (gcc -O2
   -shared -fPIC). */
#include <stdlib.h>

struct stream {
    char header[28];
    unsigned char *buf;
    int size;
    int at;
    unsigned char *p;
};

int stream_init(struct stream *s, int n)
{
    s->buf = malloc(n);
    s->size = n;
    s->at = 0;
    s->p = s->buf;
    return s->buf != 0;
}

int stream_run(struct stream *s)
{
    int t = 0;
    while (s->at < s->size)
        t += s->p[s->at++];
    return t;
}
