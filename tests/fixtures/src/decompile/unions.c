/* Change 981: a member that is a union or struct without a name. */
#define NI __attribute__((noinline))
struct file { int fd; char *path; };
struct ftp { long offset; int kind; char *file; };
struct mail { char *box; int uid; };
struct request {
    long size;
    union { struct file *file; struct ftp *ftp; struct mail *mail; } p;
    struct { int code; short tries; } answer;
    struct { char *name; long value; } headers[3];
    unsigned upload : 1;
};
struct easy { int id; struct request req; struct mail *last; };
typedef struct { int kind; union { long i; double n; struct { int len; char *s; } str; } u; } value;

NI int say(const char *s) { __asm__ volatile("" : : "r"(s) : "memory"); return s[0]; }
NI int ftp_done(struct easy *data)
{
    struct ftp *ftp = data->req.p.ftp;
    say("done");
    if (ftp->kind)
        ftp->offset = data->req.size;
    ftp->kind = 0;
    say(ftp->file);
    return ftp->kind;
}
NI void mail_start(struct easy *data, struct mail *mail) { data->req.p.mail = mail; data->req.answer.tries = 3; data->req.headers[1].value = 7; }
NI void mail_keep(struct easy *data) { data->last = data->req.p.mail; say("keep"); data->req.upload = 1; }
NI int answer(struct easy *data) { return data->req.answer.code + say(data->req.headers[2].name); }
NI double number(value *v) { return v->kind == 1 ? v->u.n : (double)v->u.i; }
NI int length(value *v) { return v->kind == 2 ? say(v->u.str.s) : 0; }

int main(int argc, char **argv)
{
    static struct easy e; static struct mail m; static struct ftp f = { 1, 2, "x" };
    static value v;
    e.req.p.ftp = &f; e.req.headers[2].name = argv[0]; v.kind = argc; v.u.str.s = argv[0];
    int n = ftp_done(&e) + answer(&e);
    mail_start(&e, &m);
    mail_keep(&e);
    return n + (int)number(&v) + length(&v);
}
