#include <string.h>

#include <openssl/buffer.h>
#include <openssl/crypto.h>

#include "gost_tls12_additional_kdftree.h"
#include "gost_tls12_additional_tlstree.h"

static inline int gost_tlstree(int cipher_id, const unsigned char *in, unsigned char *out,
                               const unsigned char *tlsseq, int mode);
static int gost_tlstree_cached(gost_tlstree_cache *cache, int cipher_id,
                               const unsigned char *in, unsigned char *out,
                               const unsigned char *tlsseq, int mode);

#define MAKE_GOST_TLSTREE_FUNCTION(name) \
static const int tlstree_cipher_id_ ## name = __LINE__; \
\
int gost_tlstree_ ## name(const unsigned char *in, unsigned char *out, \
                          const unsigned char *tlsseq, int mode) { \
    return gost_tlstree(tlstree_cipher_id_ ## name, in, out, tlsseq, mode); \
} \
\
int gost_tlstree_ ## name ## _cached(gost_tlstree_cache *cache, \
                                     const unsigned char *in, unsigned char *out, \
                                     const unsigned char *tlsseq, int mode) { \
    return gost_tlstree_cached(cache, tlstree_cipher_id_ ## name, in, out, tlsseq, mode); \
}

MAKE_GOST_TLSTREE_FUNCTION(magma_cbc)
MAKE_GOST_TLSTREE_FUNCTION(grasshopper_cbc)
MAKE_GOST_TLSTREE_FUNCTION(magma_mgm)
MAKE_GOST_TLSTREE_FUNCTION(grasshopper_mgm)

/* Seeds of the three levels, 0 for an unknown cipher or mode */
static int gost_tlstree_seeds(int cipher_id, const unsigned char *tlsseq,
                              int mode, uint64_t *seed)
{
    uint64_t c1, c2, c3;
    uint64_t seq;

    if (cipher_id == tlstree_cipher_id_magma_cbc) {
        c1 = 0x00000000C0FFFFFF;
        c2 = 0x000000FEFFFFFFFF;
        c3 = 0x00F0FFFFFFFFFFFF;
    } else if (cipher_id == tlstree_cipher_id_grasshopper_cbc) {
        c1 = 0x00000000FFFFFFFF;
        c2 = 0x0000F8FFFFFFFFFF;
        c3 = 0xC0FFFFFFFFFFFFFF;
    } else if (cipher_id == tlstree_cipher_id_magma_mgm) {
        if (mode == TLSTREE_MODE_S) {    // TLS_GOSTR341112_256_WITH_MAGMA_MGM_S
            c1 = 0x000000fcffffffff;
            c2 = 0x00e0ffffffffffff;
            c3 = 0xffffffffffffffff;
        } else if (mode == TLSTREE_MODE_L) { // TLS_GOSTR341112_256_WITH_MAGMA_MGM_L
            c1 = 0x000000000000e0ff;
            c2 = 0x000000c0ffffffff;
            c3 = 0x80ffffffffffffff;
        } else {
            return 0;
        }
    } else if (cipher_id == tlstree_cipher_id_grasshopper_mgm) {
        if (mode == TLSTREE_MODE_S) {    // TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S
            c1 = 0x000000e0ffffffff;
            c2 = 0x0000ffffffffffff;
            c3 = 0xf8ffffffffffffff;
        } else if (mode == TLSTREE_MODE_L) { // TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L
            c1 = 0x00000000000000f8;
            c2 = 0x00000000f0ffffff;
            c3 = 0x00e0ffffffffffff;
        } else {
            return 0;
        }
    } else {
        return 0; /* неизвестный cipher_nid */
    }
#ifndef L_ENDIAN
    BUF_reverse((unsigned char *)&seq, tlsseq, 8);
#else
    memcpy(&seq, tlsseq, 8);
#endif
    seed[0] = seq & c1;
    seed[1] = seq & c2;
    seed[2] = seq & c3;
    return 1;
}

/* Level i (0..2) of TLSTREE, seed is used in its memory representation */
static int gost_tlstree_level(int i, const unsigned char *in, unsigned char *out,
                              const uint64_t *seed)
{
    static const char *const label[3] = { "level1", "level2", "level3" };

    return gost_kdftree2012_256(out, 32, in, 32, (const unsigned char *)label[i], 6,
                                (const unsigned char *)seed, 8, 1) > 0;
}

static inline int gost_tlstree(int cipher_id, const unsigned char *in, unsigned char *out,
                               const unsigned char *tlsseq, int mode)
{
    uint64_t seed[3];
    unsigned char ko1[32], ko2[32];
    int ret;

    if (!gost_tlstree_seeds(cipher_id, tlsseq, mode, seed))
        return 0;

    ret = gost_tlstree_level(0, in, ko1, &seed[0])
        && gost_tlstree_level(1, ko1, ko2, &seed[1])
        && gost_tlstree_level(2, ko2, out, &seed[2]);

    OPENSSL_cleanse(ko1, sizeof(ko1));
    OPENSSL_cleanse(ko2, sizeof(ko2));
    return ret;
}

void gost_tlstree_cache_clear(gost_tlstree_cache *cache)
{
    OPENSSL_cleanse(cache, sizeof(*cache));
}

void gost_tlstree_cache_installed(gost_tlstree_cache *cache)
{
    if (cache->levels == 3)
        cache->installed = 1;
}

/*
 * A level is recomputed when its seed or any level above it changed. Seeds,
 * cipher and mode are public (derived from the record sequence number), the
 * master key is compared in constant time.
 */
static int gost_tlstree_cached(gost_tlstree_cache *cache, int cipher_id,
                               const unsigned char *in, unsigned char *out,
                               const unsigned char *tlsseq, int mode)
{
    uint64_t seed[3];
    int i, valid;

    if (!gost_tlstree_seeds(cipher_id, tlsseq, mode, seed)) {
        gost_tlstree_cache_clear(cache);
        return 0;
    }

    valid = cache->levels;
    if (valid > 3 || cache->cipher_id != cipher_id || cache->mode != mode
        || CRYPTO_memcmp(cache->key, in, sizeof(cache->key)) != 0) {
        gost_tlstree_cache_clear(cache);
        memcpy(cache->key, in, sizeof(cache->key));
        cache->cipher_id = cipher_id;
        cache->mode = mode;
        valid = 0;
    }
    for (i = 0; i < 3 && i < valid; i++) {
        if (cache->seed[i] != seed[i])
            break;
    }
    valid = i;

    if (valid == 3 && cache->installed) {
        memcpy(out, cache->k[2], 32);
        return 2;
    }

    cache->levels = valid;
    cache->installed = 0;
    for (i = valid; i < 3; i++) {
        if (!gost_tlstree_level(i, i == 0 ? cache->key : cache->k[i - 1],
                                cache->k[i], &seed[i])) {
            gost_tlstree_cache_clear(cache);
            return 0;
        }
        cache->seed[i] = seed[i];
        cache->levels = i + 1;
    }
    memcpy(out, cache->k[2], 32);
    return 1;
}
