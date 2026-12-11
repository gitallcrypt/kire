// NEXT item 2's pattern set: each function does one std operation on what
// it is given, so its body at -O2 is that operation inlined (gcc, clang;
// MSVC on the build machine). Element types of several sizes, since
// sizeof(T) shows as constants (`sar rax, 3`, `imul`, `lea`).
// Build: g++/clang++ -O2 -g -std=c++17 -c patterns.cc; names stay
// unmangled (extern "C") so the pattern is the function's name.
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

typedef void *Ptr;
struct S16 { int64_t a, b; };
struct S24 { int64_t a, b, c; };
struct S40 { int64_t a, b, c, d, e; };

extern "C" {
// std::string
void string_dtor(std::string *s) { s->~basic_string(); }
void string_ctor_cstr(std::string *s, const char *z) { new (s) std::string(z); }
void string_ctor_copy(std::string *s, const std::string &t) { new (s) std::string(t); }
void string_ctor_move(std::string *s, std::string &t) { new (s) std::string(std::move(t)); }
void string_ctor_fill(std::string *s, size_t n, char c) { new (s) std::string(n, c); }
void string_ctor_range(std::string *s, const char *p, size_t n) { new (s) std::string(p, n); }
void string_append_cstr(std::string &s, const char *z) { s.append(z); }
void string_append_str(std::string &s, const std::string &t) { s.append(t); }
void string_append_n(std::string &s, const char *p, size_t n) { s.append(p, n); }
void string_push_back(std::string &s, char c) { s.push_back(c); }
void string_assign_str(std::string &s, const std::string &t) { s = t; }
void string_assign_cstr(std::string &s, const char *z) { s = z; }
void string_move_assign(std::string &s, std::string &t) { s = std::move(t); }
void string_clear(std::string &s) { s.clear(); }
void string_resize(std::string &s, size_t n) { s.resize(n); }
void string_reserve(std::string &s, size_t n) { s.reserve(n); }
int string_compare(const std::string &s, const std::string &t) { return s.compare(t); }
bool string_eq(const std::string &s, const std::string &t) { return s == t; }
void string_plus(std::string *r, const std::string &a, const std::string &b) { new (r) std::string(a + b); }
size_t string_find_char(const std::string &s, char c) { return s.find(c); }
void string_substr(std::string *r, const std::string &s, size_t p, size_t n) { new (r) std::string(s.substr(p, n)); }

// std::vector, for element sizes 1, 4, 8, 16, 24, 40
#define VEC(T, N) \
  void vector_push_back_##N(std::vector<T> &v, const T &x) { v.push_back(x); } \
  void vector_dtor_##N(std::vector<T> *v) { v->~vector(); } \
  void vector_copy_##N(std::vector<T> *v, const std::vector<T> &w) { new (v) std::vector<T>(w); } \
  void vector_resize_##N(std::vector<T> &v, size_t n) { v.resize(n); } \
  void vector_reserve_##N(std::vector<T> &v, size_t n) { v.reserve(n); } \
  void vector_insert_##N(std::vector<T> &v, size_t i, const T &x) { v.insert(v.begin() + i, x); } \
  void vector_erase_##N(std::vector<T> &v, size_t i) { v.erase(v.begin() + i); } \
  size_t vector_size_##N(const std::vector<T> &v) { return v.size(); } \
  void vector_clear_##N(std::vector<T> &v) { v.clear(); } \
  void vector_assign_##N(std::vector<T> &v, const std::vector<T> &w) { v = w; }
VEC(char, 1)
VEC(int, 4)
VEC(Ptr, 8)
VEC(S16, 16)
VEC(S24, 24)
VEC(S40, 40)
void vector_push_back_string(std::vector<std::string> &v, const std::string &x) { v.push_back(x); }
void vector_emplace_back_string(std::vector<std::string> &v, std::string &x) { v.emplace_back(std::move(x)); }
void vector_dtor_string(std::vector<std::string> *v) { v->~vector(); }

// smart pointers
void shared_ptr_dtor(std::shared_ptr<S16> *p) { p->~shared_ptr(); }
void shared_ptr_copy(std::shared_ptr<S16> *p, const std::shared_ptr<S16> &q) { new (p) std::shared_ptr<S16>(q); }
void shared_ptr_assign(std::shared_ptr<S16> &p, const std::shared_ptr<S16> &q) { p = q; }
void make_shared_s16(std::shared_ptr<S16> *p) { new (p) std::shared_ptr<S16>(std::make_shared<S16>()); }
void unique_ptr_reset(std::unique_ptr<S16> &p, S16 *q) { p.reset(q); }

// trees and hashes
#define TREE(K, V, N) \
  void map_insert_##N(std::map<K, V> &m, const K &k, const V &v) { m.insert({k, v}); } \
  V *map_find_##N(std::map<K, V> &m, const K &k) { auto i = m.find(k); return i == m.end() ? nullptr : &i->second; } \
  V *map_index_##N(std::map<K, V> &m, const K &k) { return &m[k]; } \
  void map_erase_##N(std::map<K, V> &m, const K &k) { m.erase(k); } \
  void map_clear_##N(std::map<K, V> &m) { m.clear(); } \
  void map_dtor_##N(std::map<K, V> *m) { m->~map(); }
TREE(int, int, ii)
TREE(std::string, int, si)
void set_insert_i(std::set<int> &s, int k) { s.insert(k); }
bool set_count_i(const std::set<int> &s, int k) { return s.count(k); }
void set_dtor_i(std::set<int> *s) { s->~set(); }
void umap_insert_ii(std::unordered_map<int, int> &m, int k, int v) { m.emplace(k, v); }
int *umap_find_ii(std::unordered_map<int, int> &m, int k) { auto i = m.find(k); return i == m.end() ? nullptr : &i->second; }
void umap_dtor_ii(std::unordered_map<int, int> *m) { m->~unordered_map(); }

// deque
size_t deque_size_8(const std::deque<Ptr> &d) { return d.size(); }
void *deque_index_8(const std::deque<Ptr> &d, size_t i) { return d[i]; }
void deque_push_back_8(std::deque<Ptr> &d, void *x) { d.push_back(x); }
void deque_pop_front_8(std::deque<Ptr> &d) { d.pop_front(); }

// mutex
void mutex_lock(std::mutex &m) { m.lock(); }
void mutex_unlock(std::mutex &m) { m.unlock(); }
void lock_guard_call(std::mutex &m, void (*f)()) { std::lock_guard<std::mutex> g(m); f(); }
}
