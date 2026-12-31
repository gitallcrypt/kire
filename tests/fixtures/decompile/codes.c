/* PCRE2's visit (change 1049). x86-64, gcc 13:
     gcc -O2 -g -shared -fPIC -o codes.so codes.c
   and, for the slots walked to a mark, clang 18:
     clang -O2 -s -shared -fPIC -o codes_clang.so codes.c */
#include <stdint.h>

#define END 0x80000000u
#define CODE(n) (0x80000000u + ((n) << 16))

static const uint8_t lengths[] = {0, 3, 1, 1, 1, 2, 3, 0, 3, 0, 0, 0, 2, 1, 0, 0, 0, 3, 1, 1, 0, 2, 1, 1, 0, 0, 0, 0, 2, 1};

/* A sparse switch: a tree of comparisons. */
const uint32_t *skip(const uint32_t *p, uint32_t type)
{
    int nested = 0;
    for (;; p++) {
        uint32_t code = *p & 0xffff0000u;
        switch (code) {
        default:
            if (code < END)
                continue;
            break;
        case END:
            return 0;
        case CODE(3):
            if ((*p & 0xffff) >= 10)
                p += 2;
            continue;
        case CODE(5):
        case CODE(6):
        case CODE(12):
        case CODE(17):
        case CODE(25):
            p += p[1];
            break;
        case CODE(8):
        case CODE(14):
        case CODE(15):
        case CODE(22):
            nested++;
            break;
        case CODE(1):
        case CODE(20):
            if (nested == 0 && type == 0)
                return p;
            continue;
        case CODE(27):
            if (nested == 0)
                return p;
            nested--;
            continue;
        }
        code = (code >> 16) & 0x7fff;
        if (code >= sizeof lengths)
            return 0;
        p += lengths[code];
    }
}

/* Characters. */
int state(const uint8_t *s, int *depth)
{
    switch (*s) {
    case '$':
        return s[1] == '{' ? ++*depth : 1;
    case ':':
        return *depth + 7;
    case '\\':
        *depth = 0;
        return 3;
    case '}':
        return --*depth;
    }
    return 0;
}

/* An unsigned index that may be below zero; a count that wraps. */
int below(uint32_t c, const int *p, int k) { return p[(int)(c * 3 - k)]; }
unsigned bit(uint8_t op) { return op >= 137 && op < 169 ? 1u << (op - 137) : 0; }

/* Strings one after another, by offsets. */
static const char texts[] = "no error\0missing\0out of range\0bad";
static const uint16_t offsets[] = {0, 9, 17, 30};
const char *text(int n) { return n < 4 ? texts + offsets[n] : 0; }

/* Slots filled one by one and walked until a mark. */
void put(int, int);
void ranges(int a, int b, int c)
{
    int list[4] = {a, b, c, -1};
    for (int *p = list; *p != -1; p++)
        put(*p, c);
}
