/* The other file's `var` (change 744). */
#define NI __attribute__((noinline))

typedef struct var_s {
    unsigned type;
    double number;
    char *string;
} var;

static var vars[4];

NI double var_number(var *v)
{
    if (v->type & 2)
        return v->number;
    v->type |= 2;
    v->number = 0.5;
    return v->number;
}

double awk_total(int n)
{
    double t = 0;
    for (int i = 0; i < 4 && i < n; i++)
        t += var_number(&vars[i]);
    return t;
}
