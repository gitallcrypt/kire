/* guardcopy: `while (*name == '/') name++;` after a call, compiled as a
   test of the parameter and a loop over the register it was copied to
   (BusyBox's concat_path_file): a `while` again. */
#include <string.h>
#include <stdio.h>

__attribute__((noinline)) char *join(const char *path, const char *name)
{
    char *last = strrchr(path, '/');
    while (*name == '/')
        name++;
    printf("%s%s%s\n", path, last && !last[1] ? "" : "/", name);
    return (char *)name;
}

int main(int argc, char **argv)
{
    return join(argv[0], argc > 1 ? argv[1] : "//x") != 0;
}
