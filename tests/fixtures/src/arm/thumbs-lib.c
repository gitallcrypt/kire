/* The callees of thumbs.c, apart (not inlined, not known to do nothing). */
typedef void (*hook_fn)(int);
static char buf[64];
hook_fn saved;
int saved_mask, saved_n;
int *saved_f;
void set_hook(hook_fn f, int mask) { saved = f; saved_mask = mask; }
void run(int *f, int n) { saved_f = f; saved_n = n; }
char *intern(const char *s) { buf[0] = s[0]; return buf; }
