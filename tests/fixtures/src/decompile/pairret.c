/* pairret: functions returning a 16-byte struct in rax and rdx (as jq's
   `jv`), built without debug information: C that compiles declares them
   `unsigned __int128` and takes the two apart at each call (change 427).
   Built, never run. */
struct pv { long kind; long value; };
__attribute__((noinline)) struct pv make(long k, long v)
{
    struct pv p = { k * 3 + 1, v ^ 0x55 };
    return p;
}
__attribute__((noinline)) long use(long k, long v)
{
    struct pv a = make(k, v);
    struct pv b = make(a.value, a.kind);
    return a.kind + b.value * 2;
}
int main(int argc, char** argv)
{
    (void)argv;
    return (int)use(argc, argc * 7);
}
