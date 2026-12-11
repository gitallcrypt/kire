/* Calls ordlib.dll's ordinal 505 (see ordlib.c). */
int open_database(const char *name, int mode);

int main(int argc, char **argv)
{
    return open_database(argv[0], argc);
}
