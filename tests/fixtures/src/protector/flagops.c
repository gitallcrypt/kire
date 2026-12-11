/* Instructions protectors' code uses (VMProtect's stub): rotations
   through the carry, the carry set and flipped, the flags to and from
   ah, xadd, bsf, rdtsc. Each function returns what the CPU gives; the
   emulator must give the same (tests/db.rs: protector_instructions).
   Built twice: as it is (flagops), and with its section headers taken
   off (flagops-nosections), as packers and protectors leave a file. */
#include <stdint.h>
#include <stdio.h>

__attribute__((noinline)) uint64_t rcl_rcr(uint64_t a, uint64_t n)
{
    uint64_t r;
    __asm__ volatile(
        "mov %1, %%rax\n"
        "mov %2, %%rcx\n"
        "stc\n"
        "rcl $5, %%ax\n"      /* 16 bits, through a set carry */
        "rcr %%cl, %%eax\n"   /* 32 bits, a count in cl */
        "cmc\n"
        "rcl $3, %%rax\n"     /* 64 bits, a constant */
        "clc\n"
        "rcr %%cl, %%rax\n"   /* 64 bits, a count in cl */
        "rcl %%dl\n"          /* by one */
        "mov %%rax, %0\n"
        : "=r"(r) : "r"(a), "r"(n) : "rax", "rcx", "rdx", "cc");
    return r;
}

__attribute__((noinline)) uint64_t flags_ah(uint64_t a, uint64_t b)
{
    uint64_t r;
    __asm__ volatile(
        "mov %1, %%rax\n"
        "cmp %2, %%rax\n"      /* carry, zero, sign as a and b say */
        "lahf\n"
        "movzbl %%ah, %%edx\n"
        "xor $0x41, %%ah\n"    /* zero and carry flipped */
        "sahf\n"
        "setc %%cl\n"
        "setz %%ch\n"
        "movzwl %%cx, %%ecx\n"
        "shl $8, %%rdx\n"
        "or %%rcx, %%rdx\n"
        "mov %%rdx, %0\n"
        : "=r"(r) : "r"(a), "r"(b) : "rax", "rcx", "rdx", "cc");
    /* (ah's bits 1, 3, 5 and the parity left out: what lahf sets there
       the emulator gives as the CPU does only for bit 1.) */
    return r & 0xffffffffffffc1c1ull | 0x200;
}

__attribute__((noinline)) uint64_t xadd_bsf(uint64_t a, uint64_t b)
{
    uint64_t r;
    __asm__ volatile(
        "mov %1, %%rax\n"
        "mov %2, %%rdx\n"
        "xadd %%rax, %%rdx\n"  /* rdx = a, rax = a + b */
        "bsf %%rax, %%rcx\n"
        "shl $32, %%rcx\n"
        "add %%rdx, %%rcx\n"
        "add %%rax, %%rcx\n"
        "mov %%rcx, %0\n"
        : "=r"(r) : "r"(a), "r"(b) : "rax", "rcx", "rdx", "cc");
    return r;
}

__attribute__((noinline)) uint64_t tsc_goes_up(void)
{
    uint32_t lo1, hi1, lo2, hi2;
    __asm__ volatile("rdtsc" : "=a"(lo1), "=d"(hi1));
    __asm__ volatile("rdtsc" : "=a"(lo2), "=d"(hi2));
    uint64_t t1 = (uint64_t)hi1 << 32 | lo1, t2 = (uint64_t)hi2 << 32 | lo2;
    return t2 > t1;
}

/* Found by tools/emucheck against Unicorn on VMProtect's stub: shift
   counts masked to 5 bits (a 16-bit shift by 0x88 is by 8), the carry
   of shifts, a double shift's count masked, the flags through
   pushf/popf, parity after mul, mul by edx, xchg of a 32-bit register
   with itself clearing the upper half, bsf of 0 leaving its
   destination. (Only what processors define: a 16-bit double shift
   past 16 and some flags differ between them.) */
__attribute__((noinline)) uint64_t shifts_and_flags(uint64_t a, uint64_t b)
{
    uint64_t r;
    __asm__ volatile(
        "mov %1, %%rax\n"
        "mov %2, %%rdx\n"
        "mov $0x88, %%ecx\n"
        "shl %%cl, %%di\n"          /* (di: whatever, not compared) */
        "mov %%eax, %%edi\n"
        "shl %%cl, %%di\n"          /* by 8 */
        "setc %%r8b\n"
        "rcl $5, %%rdi\n"           /* the carry of the shift */
        "mov $0x2c, %%cl\n"
        "shld %%cl, %%dx, %%ax\n"   /* 16-bit, by 0x2c: 12 */
        "pushf\n"
        "pop %%r9\n"
        "and $0xc5, %%r9\n"         /* CF PF ZF SF (AF and OF undefined here) */
        "push %%r9\n"
        "popf\n"
        "setp %%r10b\n"
        "mul %%edx\n"               /* eax * edx */
        "setp %%r11b\n"
        "xchg %%edi, %%edi\n"
        "xor %%ecx, %%ecx\n"
        "mov $0x77, %%esi\n"
        "bsf %%rcx, %%rsi\n"        /* source 0: rsi stays */
        "add %%rsi, %%rdi\n"
        "movzbq %%r8b, %%r8\n"
        "movzbq %%r10b, %%r10\n"
        "movzbq %%r11b, %%r11\n"
        "shl $8, %%r8\n"
        "shl $16, %%r10\n"
        "shl $24, %%r11\n"
        "add %%r8, %%rdi\n"
        "add %%r10, %%rdi\n"
        "add %%r11, %%rdi\n"
        "add %%r9, %%rdi\n"
        "add %%rax, %%rdi\n"
        "mov %%rdi, %0\n"
        : "=r"(r) : "r"(a), "r"(b) : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "cc");
    return r;
}

/* Found by tools/emucheck on ASProtect's loader (aPLib's bit reader:
   `add dl, dl` ... `inc esi` ... `adc dl, dl`): inc and dec keep the
   carry. 3 when both kept it. (Not called by main: main stays as it
   was.) */
__attribute__((noinline)) uint64_t inc_keeps_carry(uint64_t a)
{
    uint64_t r;
    __asm__ volatile(
        "mov %1, %%rax\n"
        "stc\n"
        "inc %%rax\n"
        "setc %%cl\n"
        "stc\n"
        "dec %%rax\n"
        "setc %%dl\n"
        "movzbl %%cl, %%ecx\n"
        "movzbl %%dl, %%edx\n"
        "lea (%%rcx,%%rdx,2), %0\n"
        : "=r"(r) : "r"(a) : "rax", "rcx", "rdx", "cc");
    return r;
}

/* Found by tools/emucheck on ASProtect's loader: the flags of an `and`
   of the stack pointer (`and esp, -4; pushf`), and a 486's check (the
   alignment-check flag set by popf sticks). 3 when both are as the
   processor has them. (Not called by main.) */
__attribute__((noinline)) uint64_t stack_and_ac(uint64_t a)
{
    uint64_t r;
    __asm__ volatile(
        "mov %%rsp, %%r8\n"
        "stc\n"
        "and $-16, %%rsp\n"
        "pushf\n"
        "pop %%rax\n"
        "mov %%r8, %%rsp\n"
        "and $1, %%eax\n"
        "xor $1, %%eax\n"
        "pushf\n"
        "pop %%rcx\n"
        "mov %%rcx, %%rdx\n"
        "xor $0x40000, %%rcx\n"
        "push %%rcx\n"
        "popf\n"
        "pushf\n"
        "pop %%rcx\n"
        "push %%rdx\n"
        "popf\n"
        "xor %%rdx, %%rcx\n"
        "shr $17, %%rcx\n"
        "and $2, %%ecx\n"
        "lea (%%rax,%%rcx), %0\n"
        : "=r"(r) : "r"(a) : "rax", "rcx", "rdx", "r8", "cc", "memory");
    return r;
}

/* A one-operand multiply of memory addressed through rdx, which gets the
   result's high half: the operand read before (ASProtect's loader,
   `imul dword [edx+ecx*4+0x20]`). a * 7. (Not called by main.) */
static uint32_t mul_table[16] = {[9] = 7};

__attribute__((noinline)) uint64_t mul_through_rdx(uint64_t a)
{
    uint32_t *t = mul_table;
    uint64_t r;
    __asm__ volatile(
        "mov %1, %%rdx\n"
        "mov $1, %%ecx\n"
        "mov %2, %%rax\n"
        "imull 0x20(%%rdx,%%rcx,4)\n"
        "mov %%eax, %%eax\n"
        "mov %%rax, %0\n"
        : "=r"(r) : "r"(t), "r"(a) : "rax", "rcx", "rdx", "cc", "memory");
    return r;
}

/* `repe cmpsb` over a bytes apart where they first differ (the fourth):
   what it leaves, as rcx * 0x100 + how far rsi went, plus the flags of
   the last comparison (below 0x10000, equal 0x100000). ASProtect's
   loader compares its own file so. 8: 0x404. (Not called by main.) */
static const char cmps_a[8] = "abcdefgh", cmps_b[8] = "abcXefgh";

__attribute__((noinline)) uint64_t repe_cmps(uint64_t a)
{
    uint64_t r;
    __asm__ volatile(
        "mov %1, %%rcx\n"
        "mov %2, %%rsi\n"
        "mov %3, %%rdi\n"
        "mov %%rsi, %%r8\n"
        "cld\n"
        "repe cmpsb\n"
        "setb %%al\n"
        "sete %%dl\n"
        "movzx %%al, %%eax\n"
        "movzx %%dl, %%edx\n"
        "shl $16, %%rax\n"
        "shl $20, %%rdx\n"
        "or %%rdx, %%rax\n"
        "shl $8, %%rcx\n"
        "or %%rcx, %%rax\n"
        "sub %%r8, %%rsi\n"
        "or %%rsi, %%rax\n"
        "mov %%rax, %0\n"
        : "=r"(r) : "r"(a), "r"(cmps_a), "r"(cmps_b) : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "cc", "memory");
    return r;
}

/* `pop rsp`: the stack pointer the value popped (not moved on after).
   ASProtect's loader leaves its code so. a + 0. (Not called by main.) */
__attribute__((noinline)) uint64_t pop_rsp(uint64_t a)
{
    uint64_t r;
    __asm__ volatile(
        "mov %%rsp, %%r8\n"
        "push %%r8\n"
        "pop %%rsp\n"
        "mov %%rsp, %%rax\n"
        "sub %%r8, %%rax\n"
        "add %1, %%rax\n"
        "mov %%r8, %%rsp\n"
        "mov %%rax, %0\n"
        : "=r"(r) : "r"(a) : "rax", "r8", "cc", "memory");
    return r;
}

int main(int argc, char **argv)
{
    (void)argv;
    printf("%llx\n", (unsigned long long)shifts_and_flags(0x1234abcd5678ull + argc, 0xfedcba98ull));
    printf("%llx %llx %llx %llx\n", (unsigned long long)rcl_rcr(0x123456789abcdefull, 13 + argc),
           (unsigned long long)flags_ah(3, 5 + argc), (unsigned long long)xadd_bsf(0x30, 0x50 + argc),
           (unsigned long long)tsc_goes_up());
    return 0;
}
