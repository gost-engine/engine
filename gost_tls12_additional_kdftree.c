#include <string.h>

#include <openssl/buffer.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include "gost_tls12_additional.h"
#include "gosthash2012.h"
#include "e_gost_err.h"

/*
 * HMAC with GOST R 34.11-2012 (256 bit), computed directly: the hash
 * contexts after the K ^ ipad and K ^ opad blocks are computed once per
 * call (both at once), then two iterations are processed at once, as
 * gost2012_hash_block2() interleaves compressions of two messages.
 */
#define KDF_HMAC_BLOCK 64
/*
 * The inner hash of HMAC is 32 bytes, as the contexts here are 256-bit;
 * its buffers have room for the 64 bytes that gost2012_finish_hash() writes
 * for a 512-bit context
 */
#define KDF_HASH_LEN 32
#define KDF_HASH_BUF 64

static void kdf_hmac_setup(gost2012_hash_ctx *inner, gost2012_hash_ctx *outer,
                           const unsigned char *key, size_t keylen)
{
    unsigned char ipad[KDF_HMAC_BLOCK], opad[KDF_HMAC_BLOCK];
    size_t i;

    memset(ipad, 0, sizeof(ipad));
    if (keylen > KDF_HMAC_BLOCK) {
        init_gost2012_hash_ctx(inner, 256);
        gost2012_hash_block(inner, key, keylen);
        gost2012_finish_hash(inner, ipad);
    } else {
        memcpy(ipad, key, keylen);
    }
    for (i = 0; i < KDF_HMAC_BLOCK; i++) {
        opad[i] = ipad[i] ^ 0x5c;
        ipad[i] ^= 0x36;
    }
    init_gost2012_hash_ctx(inner, 256);
    init_gost2012_hash_ctx(outer, 256);
    gost2012_hash_block2(inner, ipad, outer, opad, KDF_HMAC_BLOCK);
    OPENSSL_cleanse(ipad, sizeof(ipad));
    OPENSSL_cleanse(opad, sizeof(opad));
}

/*
 * The hash contexts after the key block: the buffer is empty, so h, N and
 * Sigma are the whole state
 */
static void kdf_hmac_save(unsigned char st[3][64], const gost2012_hash_ctx *c)
{
    memcpy(st[0], c->h.B, 64);
    memcpy(st[1], c->N.B, 64);
    memcpy(st[2], c->Sigma.B, 64);
}

static void kdf_hmac_load(gost2012_hash_ctx *c, const unsigned char st[3][64])
{
    init_gost2012_hash_ctx(c, 256);
    memcpy(c->h.B, st[0], 64);
    memcpy(c->N.B, st[1], 64);
    memcpy(c->Sigma.B, st[2], 64);
}

/* Message of iteration i: i | label | 0x00 | seed | L */
typedef struct {
    const unsigned char *label, *seed, *len;
    size_t label_len, seed_len, len_len, representation;
} kdf_message;

static void kdf_iteration(unsigned char *rep, const kdf_message *m, uint32_t i)
{
    size_t k;

    for (k = 0; k < m->representation; k++)
        rep[k] = (unsigned char)(i >> (8 * (m->representation - 1 - k)));
}

/* Two iterations at once, of messages of the same length */
static void kdf_two(unsigned char *out0, unsigned char *out1,
                    const gost2012_hash_ctx *inner, const gost2012_hash_ctx *outer,
                    const kdf_message *m0, uint32_t i0,
                    const kdf_message *m1, uint32_t i1)
{
    static const unsigned char zero = 0;
    gost2012_hash_ctx c0, c1;
    unsigned char r0[4], r1[4], d0[KDF_HASH_BUF], d1[KDF_HASH_BUF];

    kdf_iteration(r0, m0, i0);
    kdf_iteration(r1, m1, i1);
    c0 = *inner;
    c1 = *inner;
    gost2012_hash_block2(&c0, r0, &c1, r1, m0->representation);
    gost2012_hash_block2(&c0, m0->label, &c1, m1->label, m0->label_len);
    gost2012_hash_block2(&c0, &zero, &c1, &zero, 1);
    gost2012_hash_block2(&c0, m0->seed, &c1, m1->seed, m0->seed_len);
    gost2012_hash_block2(&c0, m0->len, &c1, m1->len, m0->len_len);
    gost2012_finish_hash2(&c0, d0, &c1, d1);
    c0 = *outer;
    c1 = *outer;
    gost2012_hash_block2(&c0, d0, &c1, d1, KDF_HASH_LEN);
    gost2012_finish_hash2(&c0, d0, &c1, d1);
    memcpy(out0, d0, 32);
    memcpy(out1, d1, 32);
    OPENSSL_cleanse(&c0, sizeof(c0));
    OPENSSL_cleanse(&c1, sizeof(c1));
    OPENSSL_cleanse(d0, sizeof(d0));
    OPENSSL_cleanse(d1, sizeof(d1));
}

/* Four iterations at once, of messages of the same length */
static void kdf_four(unsigned char *const out[4],
                     const gost2012_hash_ctx *inner,
                     const gost2012_hash_ctx *outer,
                     const kdf_message *const m[4], const uint32_t i[4])
{
    static const unsigned char zero = 0;
    gost2012_hash_ctx c[4], *cp[4];
    unsigned char r[4][4], d[4][KDF_HASH_BUF];
    const unsigned char *src[4];
    unsigned char *dst[4];
    int k;

    for (k = 0; k < 4; k++) {
        kdf_iteration(r[k], m[k], i[k]);
        c[k] = *inner;
        cp[k] = &c[k];
        dst[k] = d[k];
    }
#define KDF_FOUR(field, length) \
    do { \
        for (k = 0; k < 4; k++) \
            src[k] = (field); \
        gost2012_hash_block4(cp, src, (length)); \
    } while (0)
    KDF_FOUR(r[k], m[0]->representation);
    KDF_FOUR(m[k]->label, m[0]->label_len);
    KDF_FOUR(&zero, 1);
    KDF_FOUR(m[k]->seed, m[0]->seed_len);
    KDF_FOUR(m[k]->len, m[0]->len_len);
    gost2012_finish_hash4(cp, dst);
    for (k = 0; k < 4; k++)
        c[k] = *outer;
    KDF_FOUR(d[k], KDF_HASH_LEN);
#undef KDF_FOUR
    gost2012_finish_hash4(cp, dst);
    for (k = 0; k < 4; k++)
        memcpy(out[k], d[k], 32);
    OPENSSL_cleanse(c, sizeof(c));
    OPENSSL_cleanse(d, sizeof(d));
}

static void kdf_one(unsigned char *out, const gost2012_hash_ctx *inner,
                    const gost2012_hash_ctx *outer, const kdf_message *m,
                    uint32_t i)
{
    static const unsigned char zero = 0;
    gost2012_hash_ctx c;
    unsigned char r[4], d[KDF_HASH_BUF];

    kdf_iteration(r, m, i);
    c = *inner;
    gost2012_hash_block(&c, r, m->representation);
    gost2012_hash_block(&c, m->label, m->label_len);
    gost2012_hash_block(&c, &zero, 1);
    gost2012_hash_block(&c, m->seed, m->seed_len);
    gost2012_hash_block(&c, m->len, m->len_len);
    gost2012_finish_hash(&c, d);
    c = *outer;
    gost2012_hash_block(&c, d, KDF_HASH_LEN);
    gost2012_finish_hash(&c, out);
    OPENSSL_cleanse(&c, sizeof(c));
    OPENSSL_cleanse(d, sizeof(d));
}

/* L in the shortest big-endian form */
static void kdf_message_init(kdf_message *m, unsigned char *len_repr,
                             size_t keyout_len,
                             const unsigned char *label, size_t label_len,
                             const unsigned char *seed, size_t seed_len,
                             size_t representation)
{
    uint32_t len_bits = (uint32_t)(keyout_len * 8);
    int k;

    for (k = 0; k < 4; k++)
        len_repr[k] = (unsigned char)(len_bits >> (24 - 8 * k));
    m->len = len_repr;
    m->len_len = 4;
    while (*m->len == 0) {
        m->len++;
        m->len_len--;
    }
    m->label = label;
    m->label_len = label_len;
    m->seed = seed;
    m->seed_len = seed_len;
    m->representation = representation;
}

static int kdf_check(size_t keyout_len, size_t representation)
{
    if ((keyout_len == 0) || (keyout_len % 32 != 0)
        || representation < 1 || representation > 4) {
        GOSTerr(GOST_F_GOST_KDFTREE2012_256, ERR_R_INTERNAL_ERROR);
        return 0;
    }
    return 1;
}

/*
 * keyout_len is a multiple of 32, L is len (in bytes, <= keyout_len): the
 * output is then cut to len by the caller
 */
static void kdf_derive_len(unsigned char *keyout, size_t keyout_len,
                           size_t len,
                           const gost2012_hash_ctx *inner,
                           const gost2012_hash_ctx *outer,
                           const unsigned char *label, size_t label_len,
                           const unsigned char *seed, size_t seed_len,
                           size_t representation)
{
    unsigned char len_repr[4];
    kdf_message m;
    size_t iters = keyout_len / 32, i;

    kdf_message_init(&m, len_repr, len, label, label_len, seed,
                     seed_len, representation);
    for (i = 1; i + 1 <= iters; i += 2)
        kdf_two(keyout + 32 * (i - 1), keyout + 32 * i, inner, outer,
                &m, (uint32_t)i, &m, (uint32_t)(i + 1));
    if (i == iters)
        kdf_one(keyout + 32 * (i - 1), inner, outer, &m, (uint32_t)i);
}

static void kdf_derive(unsigned char *keyout, size_t keyout_len,
                       const gost2012_hash_ctx *inner,
                       const gost2012_hash_ctx *outer,
                       const unsigned char *label, size_t label_len,
                       const unsigned char *seed, size_t seed_len,
                       size_t representation)
{
    kdf_derive_len(keyout, keyout_len, keyout_len, inner, outer, label,
                   label_len, seed, seed_len, representation);
}

int gost_kdftree2012_256(unsigned char *keyout, size_t keyout_len,
                         const unsigned char *key, size_t keylen,
                         const unsigned char *label, size_t label_len,
                         const unsigned char *seed, size_t seed_len,
                         const size_t representation)
{
    gost2012_hash_ctx inner, outer;

    if (!kdf_check(keyout_len, representation))
        return 0;

    kdf_hmac_setup(&inner, &outer, key, keylen);
    kdf_derive(keyout, keyout_len, &inner, &outer, label, label_len, seed,
               seed_len, representation);

    OPENSSL_cleanse(&inner, sizeof(inner));
    OPENSSL_cleanse(&outer, sizeof(outer));
    return 1;
}

void gost_kdftree2012_256_setkey(gost_kdftree_key *k, const unsigned char *key,
                                 size_t keylen)
{
    gost2012_hash_ctx inner, outer;

    kdf_hmac_setup(&inner, &outer, key, keylen);
    kdf_hmac_save(k->state[0], &inner);
    kdf_hmac_save(k->state[1], &outer);
    OPENSSL_cleanse(&inner, sizeof(inner));
    OPENSSL_cleanse(&outer, sizeof(outer));
}

int gost_kdftree2012_256_keyed(unsigned char *keyout, size_t keyout_len,
                               const gost_kdftree_key *k,
                               const unsigned char *label, size_t label_len,
                               const unsigned char *seed, size_t seed_len,
                               const size_t representation)
{
    gost2012_hash_ctx inner, outer;

    if (!kdf_check(keyout_len, representation))
        return 0;

    kdf_hmac_load(&inner, k->state[0]);
    kdf_hmac_load(&outer, k->state[1]);
    kdf_derive(keyout, keyout_len, &inner, &outer, label, label_len, seed,
               seed_len, representation);

    OPENSSL_cleanse(&inner, sizeof(inner));
    OPENSSL_cleanse(&outer, sizeof(outer));
    return 1;
}

int gost_kdftree2012_256_keyedn(unsigned char *const keyout[],
                                const gost_kdftree_key *k,
                                const unsigned char *label, size_t label_len,
                                const unsigned char *const seed[],
                                size_t seed_len, int n,
                                const size_t representation)
{
    static const uint32_t one[4] = { 1, 1, 1, 1 };
    gost2012_hash_ctx inner, outer;
    unsigned char len[4][4];
    kdf_message m[4];
    const kdf_message *mp[4];
    int i;

    if ((n != 2 && n != 4) || !kdf_check(32, representation))
        return 0;

    for (i = 0; i < n; i++) {
        kdf_message_init(&m[i], len[i], 32, label, label_len, seed[i],
                         seed_len, representation);
        mp[i] = &m[i];
    }
    kdf_hmac_load(&inner, k->state[0]);
    kdf_hmac_load(&outer, k->state[1]);
    if (n == 2)
        kdf_two(keyout[0], keyout[1], &inner, &outer, &m[0], 1, &m[1], 1);
    else
        kdf_four(keyout, &inner, &outer, mp, one);

    OPENSSL_cleanse(&inner, sizeof(inner));
    OPENSSL_cleanse(&outer, sizeof(outer));
    return 1;
}

int gost_kdftree2012_256_len(unsigned char *keyout, size_t keyout_len,
                             const unsigned char *key, size_t keylen,
                             const unsigned char *label, size_t label_len,
                             const unsigned char *seed, size_t seed_len,
                             const size_t representation)
{
    gost2012_hash_ctx inner, outer;
    size_t full = (keyout_len + 31) / 32 * 32;
    unsigned char *buf = keyout;

    /* L in bits fits in 32 bits, i in R bytes */
    if (keyout_len == 0 || keyout_len > 0x1fffffff
        || representation < 1 || representation > 4
        || (representation < 4
            && full / 32 > (((size_t)1 << (8 * representation)) - 1))) {
        GOSTerr(GOST_F_GOST_KDFTREE2012_256, GOST_R_INVALID_BUFFER_SIZE);
        return 0;
    }
    if (full != keyout_len && (buf = OPENSSL_malloc(full)) == NULL)
        return 0;

    kdf_hmac_setup(&inner, &outer, key, keylen);
    kdf_derive_len(buf, full, keyout_len, &inner, &outer, label, label_len,
                   seed, seed_len, representation);
    OPENSSL_cleanse(&inner, sizeof(inner));
    OPENSSL_cleanse(&outer, sizeof(outer));
    if (buf != keyout) {
        memcpy(keyout, buf, keyout_len);
        OPENSSL_clear_free(buf, full);
    }
    return 1;
}
