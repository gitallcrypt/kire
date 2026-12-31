// A large negative constant: a signed division by 10,000,000 stays one in C
// (MSVC's `time`). Change 1047.
//
//   gcc -O2 -c epoch.c -o epoch.o
#include <stdint.h>
int64_t unix_time(int64_t t) { return (t - 0x19db1ded53e8000) / 10000000; }
uint64_t mix(uint64_t h) { return h * 3 + 0x9e3779b97f4a7c15u; }
