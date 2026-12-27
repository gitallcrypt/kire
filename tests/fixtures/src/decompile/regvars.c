/* Change 979: variables debug information has in registers. */
#define NI __attribute__((noinline))
typedef __SIZE_TYPE__ size_t;
struct when { long sec; int usec; };
struct conn {
    struct when created;
    struct when keepalive;
    char *host;
    int port;
    unsigned char version;
};
struct easy { int id; unsigned char version; struct conn *conn; char *host; };
struct table { struct table *next; void *node; int size; };
struct state { struct table *all; int count; };

static char room[4096];
static size_t used;
NI void *take(size_t n) { void *p = room + used; used += n + 15 & ~15ul; __asm__ volatile("" : : : "memory"); return used > sizeof room ? 0 : p; }
NI void done(struct conn *c, int ok) { __asm__ volatile("" : : "r"(c), "r"(ok) : "memory"); }
NI struct when now(void) { struct when w = { (long)used, 7 }; return w; }

/* curl's `Curl_connect`: `conn` in a register from an inlined function. */
static struct conn *allocate(struct easy *data)
{
    struct conn *conn = take(sizeof(struct conn));
    if (!conn)
        return 0;
    done(conn, 1);
    conn->created = now();
    conn->keepalive = conn->created;
    conn->version = data->version;
    return conn;
}

NI int setup(struct easy *data)
{
    struct conn *conn = allocate(data);
    if (!conn)
        return 1;
    data->conn = conn;
    conn->host = data->host;
    done(conn, conn->port);
    conn->port = data->id + 80;
    return conn->port;
}

/* Lua's `luaH_new`: another variable in the parameter's register. */
NI struct table *make(struct state *L)
{
    struct table *t = take(sizeof(struct table));
    t->next = 0;
    t->node = room;
    t->size = 3;
    return t;
}

int main(int argc, char **argv)
{
    struct easy e = { argc, 4, 0, argv[0] };
    struct state s = { 0, argc };
    return setup(&e) + make(&s)->size - 84;
}
