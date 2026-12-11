/* A function nothing describes (in a DLL, no prototype) given a printf
 * format, tail-called on Win64: as many arguments as the format needs. */
extern int set_error(const char *fmt, ...);
__attribute__((noinline)) int check(const char *name, int v, int w, int z) {
    if (!name)
        return set_error("Parameter '%s' is invalid", "name");
    if (v < 0)
        return set_error("bad value %d for %s", v, name);
    return v * 2 + w + z;
}
int main(int argc, char **argv) { return check(argv[0], argc, 3, 4); }
