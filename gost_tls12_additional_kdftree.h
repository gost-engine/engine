#pragma once

#include <stddef.h>

#include "gost_visibility.h"

int gost_kdftree2012_256(unsigned char *keyout, size_t keyout_len,
                         const unsigned char *key, size_t keylen,
                         const unsigned char *label, size_t label_len,
                         const unsigned char *seed, size_t seed_len,
                         const size_t representation);

/*
 * KDF_TREE_GOSTR3411_2012_256 (RFC 7836 4.4) of any length up to the limit
 * of R: L is keyout_len * 8, the keying material is cut to it
 */
GOST_INTERNAL int gost_kdftree2012_256_len(unsigned char *keyout, size_t keyout_len,
                                           const unsigned char *key, size_t keylen,
                                           const unsigned char *label, size_t label_len,
                                           const unsigned char *seed, size_t seed_len,
                                           const size_t representation);

/*
 * The HMAC key of gost_kdftree2012_256() prepared for several derivations
 * with the same key: h, N and Sigma of the inner and the outer hash after
 * the K ^ ipad and K ^ opad blocks. Secret: clear with OPENSSL_cleanse().
 */
typedef struct {
    unsigned char state[2][3][64];
} gost_kdftree_key;

GOST_INTERNAL void gost_kdftree2012_256_setkey(gost_kdftree_key *k,
                                               const unsigned char *key,
                                               size_t keylen);
/* gost_kdftree2012_256() with the key prepared by gost_kdftree2012_256_setkey() */
GOST_INTERNAL int gost_kdftree2012_256_keyed(unsigned char *keyout, size_t keyout_len,
                                             const gost_kdftree_key *k,
                                             const unsigned char *label, size_t label_len,
                                             const unsigned char *seed, size_t seed_len,
                                             const size_t representation);
/*
 * 32 bytes for each of n (2 or 4) seeds of the same length at once, the
 * hash compressions of the n are interleaved
 */
GOST_INTERNAL int gost_kdftree2012_256_keyedn(unsigned char *const keyout[],
                                              const gost_kdftree_key *k,
                                              const unsigned char *label, size_t label_len,
                                              const unsigned char *const seed[],
                                              size_t seed_len, int n,
                                              const size_t representation);
