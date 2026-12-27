/* Structs passed and returned by value whose members are floating point, or
   some of them (change 1003): in vector registers, one of each kind, two
   floats in one, on the stack. Found by running random functions beside
   their decompiled C (randprog.py, `values`). */
#define NI __attribute__((noinline))
typedef struct { double x, y; } point;
typedef struct { float r, g, b; } colour;
typedef struct { long id; double weight; } item;
typedef struct { float part; double whole; } ratio;
typedef struct { double radians; } angle;
typedef struct { int kind; short sub; double at[3]; } shape;

NI point middle(point a, point b) { point m = { (a.x + b.x) / 2, (a.y + b.y) / 2 }; return m; }
NI colour darker(colour c, float by) { colour d = { c.r * by, c.g * by, c.b * by }; return d; }
NI double heavier(item a, item b) { return a.weight > b.weight ? a.weight + a.id : b.weight - b.id; }
NI item weighed(long id, double w) { item i = { id, w }; return i; }
NI int more(ratio r, int n) { return r.part * n > r.whole; }
NI angle turned(angle a, int n) { angle t = { a.radians + n }; return t; }
NI double area(shape s) { return s.kind * s.at[0] + s.sub * s.at[2]; }

/* Each given what another returned. */
NI double all(point p, int n)
{
    shape s = { n, 3, { p.x, p.y, n } };
    point m = middle(p, (point){ n, 1 });
    colour c = darker((colour){ n, 2, 3 }, 0.5f);
    double sum = m.x + m.y + c.r + c.g * c.b;
    sum += heavier(weighed(n, p.x), (item){ 7, p.y });
    sum += turned((angle){ sum }, n).radians;
    return sum + area(s) + more((ratio){ c.b, p.y }, n);
}

/* Not of a struct: an `int` shifted in 64 bits, and a sum of `short`s
   widened. */
NI long shifted(int a, long b) { return ((long)a << 48) + b; }
NI long chosen(int a, short b) { return a & 1 ? (short)(a + a) : b; }

int main(void)
{
    double (*volatile f)(point, int) = all;
    long (*volatile s)(int, long) = shifted;
    long (*volatile c)(int, short) = chosen;
    double t = 0;
    for (int i = 1; i < 6; i++) t += f((point){ i, 2 * i }, i);
    return !(t > 100) || s(3, 1) != 0x3000000000001 || c(0x7001, 2) != -8190;
}
