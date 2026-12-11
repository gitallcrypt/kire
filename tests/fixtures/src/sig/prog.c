// prog: uses the mini library (see build.sh).
void crc_init(void);
unsigned crc32(const unsigned char *p, unsigned long n);
long parse_number(const char *s);
void sort_ints(int *a, int n);
unsigned hash_string(const char *s);

int main(void)
{
    int a[4] = {3, 1, 2, 0};
    crc_init();
    sort_ints(a, 4);
    return (int)(crc32((const unsigned char *)"abc", 3) + parse_number(" -42") + hash_string("x") + a[0]);
}

void _start(void)
{
    for (;;)
        main();
}
