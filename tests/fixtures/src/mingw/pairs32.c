/* 64-bit numbers on 32-bit x86 (change 381): in edx:eax and two stack
   slots, the halves' arithmetic and compares, libgcc's helpers; and
   Windows API functions, stdcall; stdcall functions as values (386). */
#include <windows.h>
typedef long long i64;
typedef unsigned long long u64;
struct V { i64 n; int tt; };
__attribute__((noinline)) void push_int(struct V *top, int pad, i64 n) { top->n = n; top->tt = 3; }
__attribute__((noinline)) i64 add64(i64 a, i64 b) { return a + b; }
__attribute__((noinline)) i64 sub64(i64 a, i64 b) { return a - b; }
__attribute__((noinline)) i64 neg64(i64 a) { return -a; }
__attribute__((noinline)) i64 div64(i64 a, i64 b) { return a / b; }
__attribute__((noinline)) u64 urem64(u64 a, u64 b) { return a % b; }
__attribute__((noinline)) i64 mul64(i64 a, i64 b) { return a * b; }
__attribute__((noinline)) int lt64(i64 a, i64 b) { if (a < b) return 1; return 2; }
__attribute__((noinline)) int ult64(u64 a, u64 b) { return a < b; }
__attribute__((noinline)) int eq64(i64 a, i64 b) { return a == b; }
__attribute__((noinline)) i64 load64(struct V *v) { return v->n + 1; }
extern i64 get(void);
__attribute__((noinline)) i64 next(void) { i64 v = get(); return v * 3 + 1; }
static CRITICAL_SECTION cs;
static volatile LONG count;
__attribute__((noinline)) void locked_add(int k) { EnterCriticalSection(&cs); count += k; LeaveCriticalSection(&cs); }
__attribute__((noinline)) DWORD WINAPI worker(LPVOID p) { locked_add((int)(INT_PTR)p); Sleep(1); return 0; }
volatile LPTHREAD_START_ROUTINE start_routine;
volatile WNDPROC window_proc;
__attribute__((noinline)) void set_callbacks(void) { start_routine = worker; window_proc = DefWindowProcW; }
int main(int argc, char **argv) {
    struct V v;
    InitializeCriticalSection(&cs);
    push_int(&v, 0, (i64)argc * 1000000007);
    worker((LPVOID)(INT_PTR)argc);
    set_callbacks();
    return (int)(add64(v.n, 5) + sub64(1, 2) + neg64(3) + div64(argc, 3) + urem64(argc, 7) + mul64(argc, 9)
                 + lt64(argc, 2) + ult64(argc, 2) + eq64(argc, 1) + load64(&v) + next() + count);
}
__attribute__((noinline)) i64 get(void) { return 41 + (i64)GetTickCount(); }
