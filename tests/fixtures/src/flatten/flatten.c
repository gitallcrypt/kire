/* Control-flow flattening as obfuscating compilers do it (O-LLVM's -fla,
   Tigress's Flatten): each function's blocks become cases of a switch on
   a state variable inside one loop, each block setting the state of the
   next. Written by hand here, beside the plain function each one is, so
   the decompiled flat_* can be held against the decompiled plain_*:
   - checksum: a loop with an if inside;
   - classify: an if/else-if chain with a shared tail;
   - find: a search loop with an early return.
   The state numbers are scattered as an obfuscator's are. */
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) unsigned plain_checksum(const unsigned char *p, int n)
{
    unsigned s = 0;
    for (int i = 0; i < n; i++) {
        if (p[i] & 0x80)
            s = (s << 1) ^ 0x1021;
        else
            s += p[i];
    }
    return s;
}

__attribute__((noinline)) unsigned flat_checksum(const unsigned char *p, int n)
{
    unsigned s;
    int i;
    unsigned state = 0x5e3a91c2;
    for (;;) {
        switch (state) {
        case 0x5e3a91c2:
            s = 0;
            i = 0;
            state = 0x0b77d104;
            break;
        case 0x0b77d104:
            state = i < n ? 0x9d12e6a7 : 0x31c4f05b;
            break;
        case 0x9d12e6a7:
            state = (p[i] & 0x80) ? 0x7a0e5531 : 0xe24b8c9f;
            break;
        case 0x7a0e5531:
            s = (s << 1) ^ 0x1021;
            state = 0x46d9a2e8;
            break;
        case 0xe24b8c9f:
            s += p[i];
            state = 0x46d9a2e8;
            break;
        case 0x46d9a2e8:
            i++;
            state = 0x0b77d104;
            break;
        case 0x31c4f05b:
            return s;
        }
    }
}

__attribute__((noinline)) int plain_classify(int x)
{
    int r;
    if (x < 0)
        r = -1;
    else if (x == 0)
        r = 0;
    else if (x < 100)
        r = 1;
    else
        r = 2;
    printf("class %d\n", r);
    return r * 10;
}

__attribute__((noinline)) int flat_classify(int x)
{
    int r;
    int state = 0x2f8c11a0;
    for (;;) {
        switch (state) {
        case 0x2f8c11a0:
            state = x < 0 ? 0x6b30e9d4 : 0x1c97fa52;
            break;
        case 0x6b30e9d4:
            r = -1;
            state = 0x58e2c07b;
            break;
        case 0x1c97fa52:
            state = x == 0 ? 0x73a45e16 : 0x0e5d8b39;
            break;
        case 0x73a45e16:
            r = 0;
            state = 0x58e2c07b;
            break;
        case 0x0e5d8b39:
            state = x < 100 ? 0x4dc1f27a : 0x22b6a90e;
            break;
        case 0x4dc1f27a:
            r = 1;
            state = 0x58e2c07b;
            break;
        case 0x22b6a90e:
            r = 2;
            state = 0x58e2c07b;
            break;
        case 0x58e2c07b:
            printf("class %d\n", r);
            return r * 10;
        }
    }
}

__attribute__((noinline)) int plain_find(const int *a, int n, int key)
{
    for (int i = 0; i < n; i++)
        if (a[i] == key)
            return i;
    return -1;
}

__attribute__((noinline)) int flat_find(const int *a, int n, int key)
{
    int i;
    int state = 0x41a7c3e5;
    for (;;) {
        switch (state) {
        case 0x41a7c3e5:
            i = 0;
            state = 0x13f0b6d8;
            break;
        case 0x13f0b6d8:
            state = i < n ? 0x6c2e9a47 : 0x7f51d03c;
            break;
        case 0x6c2e9a47:
            state = a[i] == key ? 0x0a93e7f1 : 0x35b8c264;
            break;
        case 0x35b8c264:
            i++;
            state = 0x13f0b6d8;
            break;
        case 0x0a93e7f1:
            return i;
        case 0x7f51d03c:
            return -1;
        }
    }
}

int main(int argc, char **argv)
{
    unsigned char buf[64];
    int a[8] = {4, 8, 15, 16, 23, 42, 7, 9};
    int n = argc > 1 ? atoi(argv[1]) : 5;
    for (int i = 0; i < 64; i++)
        buf[i] = (unsigned char)(i * 37 + n);
    printf("%u %u\n", plain_checksum(buf, 64), flat_checksum(buf, 64));
    printf("%d %d\n", plain_classify(n), flat_classify(n));
    printf("%d %d\n", plain_find(a, 8, n), flat_find(a, 8, n));
    return 0;
}
