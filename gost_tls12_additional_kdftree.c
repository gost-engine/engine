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

/* Two iterations i and i + 1 at once */
static void kdf_two(unsigned char *out, const gost2012_hash_ctx *inner,
                    const gost2012_hash_ctx *outer, const kdf_message *m,
                    uint32_t i)
{
    static const unsigned char zero = 0;
    gost2012_hash_ctx c0, c1;
    unsigned char r0[4], r1[4], d0[KDF_HASH_BUF], d1[KDF_HASH_BUF];

    kdf_iteration(r0, m, i);
    kdf_iteration(r1, m, i + 1);
    c0 = *inner;
    c1 = *inner;
    gost2012_hash_block2(&c0, r0, &c1, r1, m->representation);
    gost2012_hash_block2(&c0, m->label, &c1, m->label, m->label_len);
    gost2012_hash_block2(&c0, &zero, &c1, &zero, 1);
    gost2012_hash_block2(&c0, m->seed, &c1, m->seed, m->seed_len);
    gost2012_hash_block2(&c0, m->len, &c1, m->len, m->len_len);
    gost2012_finish_hash2(&c0, d0, &c1, d1);
    c0 = *outer;
    c1 = *outer;
    gost2012_hash_block2(&c0, d0, &c1, d1, KDF_HASH_LEN);
    gost2012_finish_hash2(&c0, out, &c1, out + 32);
    OPENSSL_cleanse(&c0, sizeof(c0));
    OPENSSL_cleanse(&c1, sizeof(c1));
    OPENSSL_cleanse(d0, sizeof(d0));
    OPENSSL_cleanse(d1, sizeof(d1));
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

int gost_kdftree2012_256(unsigned char *keyout, size_t keyout_len,
                         const unsigned char *key, size_t keylen,
                         const unsigned char *label, size_t label_len,
                         const unsigned char *seed, size_t seed_len,
                         const size_t representation)
{
    gost2012_hash_ctx inner, outer;
    unsigned char len_repr[4];
    uint32_t len_bits = (uint32_t)(keyout_len * 8);
    kdf_message m;
    size_t iters, i;
    int k;

    if ((keyout_len == 0) || (keyout_len % 32 != 0)
        || representation < 1 || representation > 4) {
        GOSTerr(GOST_F_GOST_KDFTREE2012_256, ERR_R_INTERNAL_ERROR);
        return 0;
    }
    iters = keyout_len / 32;

    /* L in the shortest big-endian form */
    for (k = 0; k < 4; k++)
        len_repr[k] = (unsigned char)(len_bits >> (24 - 8 * k));
    m.len = len_repr;
    m.len_len = 4;
    while (*m.len == 0) {
        m.len++;
        m.len_len--;
    }
    m.label = label;
    m.label_len = label_len;
    m.seed = seed;
    m.seed_len = seed_len;
    m.representation = representation;

    kdf_hmac_setup(&inner, &outer, key, keylen);
    for (i = 1; i + 1 <= iters; i += 2)
        kdf_two(keyout + 32 * (i - 1), &inner, &outer, &m, (uint32_t)i);
    if (i == iters)
        kdf_one(keyout + 32 * (i - 1), &inner, &outer, &m, (uint32_t)i);

    OPENSSL_cleanse(&inner, sizeof(inner));
    OPENSSL_cleanse(&outer, sizeof(outer));
    return 1;
}
