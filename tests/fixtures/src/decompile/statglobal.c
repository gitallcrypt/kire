/* A global filled in by stat (as bzip2's fileMetaInfo), its members read
   later and passed to fchmod and fchown. */
#include <sys/stat.h>
#include <unistd.h>

struct stat meta;

__attribute__((noinline)) int save(const char *name) { return stat(name, &meta); }

__attribute__((noinline)) void apply(int fd)
{
    if (fchmod(fd, meta.st_mode) != 0)
        _exit(1);
    (void)fchown(fd, meta.st_uid, meta.st_gid);
}

int main(int argc, char **argv)
{
    if (argc < 2 || save(argv[1]) != 0)
        return 1;
    apply(1);
    return 0;
}
