/* The struct opaquevar.c only declares (change 733). */
struct stack_st_void { int num; };
int sk_num(struct stack_st_void *s) { return s ? s->num : -1; }
void sk_hook(struct stack_st_void *s, int x) { if (s) s->num += x; }
