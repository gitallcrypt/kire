/* Its struct is in a header. */
#define NI __attribute__((noinline))
#include "sameglobals.h"
extern struct globals *ptr_to_globals;

NI int mail(char *user)
{
    struct globals *g = ptr_to_globals;
    g->user = user;
    if (g->user && *g->user)
        g->pass = user + 1;
    g->ns[4]++;
    return ptr_to_globals->last;
}
