// 02: loops: counting, while, nested, break and continue.
#include <stdio.h>
#include "bench.h"

NOINLINE int sum_array(const int *a, int n)
{
    int s = 0;
    for (int i = 0; i < n; i++)
        s += a[i];
    return s;
}

NOINLINE long factorial(int n)
{
    long r = 1;
    while (n > 1)
        r *= n--;
    return r;
}

NOINLINE int gcd(int a, int b)
{
    while (b != 0) {
        int t = a % b;
        a = b;
        b = t;
    }
    return a;
}

NOINLINE int count_digits(unsigned n)
{
    int d = 0;
    do {
        d++;
        n /= 10;
    } while (n);
    return d;
}

NOINLINE void reverse(int *a, int n)
{
    for (int i = 0, j = n - 1; i < j; i++, j--) {
        int t = a[i];
        a[i] = a[j];
        a[j] = t;
    }
}

NOINLINE int first_negative(const int *a, int n)
{
    for (int i = 0; i < n; i++) {
        if (a[i] < 0)
            return i;
    }
    return -1;
}

NOINLINE int sum_odd_until_zero(const int *a, int n)
{
    int s = 0;
    for (int i = 0; i < n; i++) {
        if (a[i] == 0)
            break;
        if ((a[i] & 1) == 0)
            continue;
        s += a[i];
    }
    return s;
}

NOINLINE void matmul3(const int a[3][3], const int b[3][3], int c[3][3])
{
    for (int i = 0; i < 3; i++)
        for (int j = 0; j < 3; j++) {
            int s = 0;
            for (int k = 0; k < 3; k++)
                s += a[i][k] * b[k][j];
            c[i][j] = s;
        }
}

int main(int argc, char **argv)
{
    (void)argv;
    int a[8] = { 3, argc, -2, 5, 0, 7, 9, 4 };
    int m[3][3] = { { 1, 2, 3 }, { 4, argc, 6 }, { 7, 8, 9 } }, r[3][3];
    reverse(a, 8);
    matmul3(m, m, r);
    printf("%d %ld %d %d %d %d %d\n", sum_array(a, 8), factorial(argc + 5), gcd(48 * argc, 18), count_digits(12345u * argc),
           first_negative(a, 8), sum_odd_until_zero(a, 8), r[1][1]);
    return 0;
}
