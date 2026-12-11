/* A 64-bit quotient narrowed to int, divided again: not one division. */
struct st { int max; int time; };
__attribute__((noinline)) void set_timeouts(struct st *s, unsigned long ms) {
    unsigned long maxtime = (ms + 500) / 1000;
    s->max = (int)maxtime / 5;
    s->time = (int)(maxtime / (unsigned long)(s->max ? s->max : 1));
}
int main(int c, char **v) { struct st s; set_timeouts(&s, (unsigned long)c * 123456789); return s.max + s.time; }
