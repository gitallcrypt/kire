// A namespace's alias template given two types, and a template's `type`,
// at -O0, where neither is put inline (change 1094):
// g++ -O0 -g -c, linked -shared; names as libstdc++'s __tuple_element_t.
namespace lib {
template <class T> struct plain { typedef T type; };
template <class T> struct plain<T &> { typedef T type; };
template <class T> using plain_t = typename plain<T>::type;

struct Point { int x, y; };

template <class T> plain_t<T> *first(T a) { return &a; }
template <class T> typename plain<T>::type *moved(T a) { return &a; }
}

int sum(lib::Point &p, long &n) {
    lib::Point *q = lib::first<lib::Point &>(p);
    long *m = lib::first<long &>(n);
    return q->x + lib::moved<lib::Point &>(p)->y + (int)*m;
}
