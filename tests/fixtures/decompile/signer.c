/* A call through a struct's pointer to a function, passing on what the
   function was given, and values of enumerations (tests/db.rs, change
   1084).
     gcc -O2 -fPIC -shared -g -gz -ffile-prefix-map=$PWD=. -Wl,--build-id=none -o signer signer.c */
#include <stddef.h>
typedef enum { HASH_NONE, HASH_MD5 = 3, HASH_SHA256 = 9, HASH_SHA512 = 11 } hash_type;
enum kind { KIND_NONE, KIND_RSA, KIND_EC = 4 };
struct key;
struct key_info {
    const char *name;
    int (*sign)(struct key *k, hash_type t, const unsigned char *hash, size_t hash_len,
                unsigned char *sig, size_t sig_size, size_t *sig_len, void *rng);
};
struct key { const struct key_info *info; enum kind kind; hash_type hash; void *data; };

__attribute__((noinline)) enum kind kind_of(const struct key *k) { return k ? k->kind : KIND_NONE; }
__attribute__((noinline)) size_t size_of(hash_type t, int twice) {
    return (t == HASH_SHA512 ? 64 : t == HASH_SHA256 ? 32 : 16) << twice;
}
int sign(struct key *k, hash_type t, const unsigned char *hash, size_t hash_len,
         unsigned char *sig, size_t sig_size, size_t *sig_len, void *rng) {
    if (hash == NULL || k->info == NULL) return -1;
    if (hash_len == 0 && (hash_len = size_of(t, 0)) == 0) return -3;
    if (k->info->sign == NULL) return -2;
    return k->info->sign(k, t, hash, hash_len, sig, sig_size, sig_len, rng);
}
size_t room(const struct key *k) {
    if (kind_of(k) == KIND_EC) return size_of(HASH_SHA256, 1);
    if (kind_of(k) == KIND_RSA) return size_of(HASH_MD5, 0);
    return 0;
}
hash_type pick(const struct key *k, int strong, int *n) {
    hash_type t = k->hash;
    if (t == HASH_NONE) t = strong > 2 ? HASH_SHA512 : HASH_SHA256;
    *n = (int) size_of(t, 0);
    return t;
}
