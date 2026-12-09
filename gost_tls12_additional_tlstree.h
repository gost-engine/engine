#pragma once

#include "gost_visibility.h"
#include <stdint.h>

int gost_tlstree_magma_cbc(const unsigned char *in, unsigned char *out,
                           const unsigned char *tlsseq, int mode);
int gost_tlstree_grasshopper_cbc(const unsigned char *in, unsigned char *out,
                                 const unsigned char *tlsseq, int mode);
int gost_tlstree_magma_mgm(const unsigned char *in, unsigned char *out,
                           const unsigned char *tlsseq, int mode);
int gost_tlstree_grasshopper_mgm(const unsigned char *in, unsigned char *out,
                                 const unsigned char *tlsseq, int mode);

/*
 * TLSTREE keys change rarely (level 3 every 8 records or more), so the
 * outputs of the three levels are cached with their seeds. The master key is
 * kept too and compared in constant time on every call, a cache which was
 * not cleared after a key change is detected and recomputed.
 * All fields are secret or derived from secrets except seeds, cipher_id and
 * mode; the cache must be cleared with gost_tlstree_cache_clear() whenever
 * the key is set and when the owner is freed.
 */
typedef struct {
    unsigned char key[32];          /* master key */
    unsigned char k[3][32];         /* outputs of levels 1..3 */
    uint64_t seed[3];
    int cipher_id;
    int mode;
    int levels;                     /* valid levels, 0..3 */
    int installed;                  /* k[2] is the key installed by the owner */
} gost_tlstree_cache;

GOST_INTERNAL void gost_tlstree_cache_clear(gost_tlstree_cache *cache);

/*
 * Cached TLSTREE, the same output as the functions above. Returns 0 on
 * error (the cache is cleared), 2 if the output is the key the owner
 * installed after the previous call and marked with
 * gost_tlstree_cache_installed(), 1 otherwise.
 */
GOST_INTERNAL int gost_tlstree_magma_cbc_cached(gost_tlstree_cache *cache,
                                  const unsigned char *in, unsigned char *out,
                                  const unsigned char *tlsseq, int mode);
GOST_INTERNAL int gost_tlstree_grasshopper_cbc_cached(gost_tlstree_cache *cache,
                                        const unsigned char *in,
                                        unsigned char *out,
                                        const unsigned char *tlsseq, int mode);
GOST_INTERNAL int gost_tlstree_magma_mgm_cached(gost_tlstree_cache *cache,
                                  const unsigned char *in, unsigned char *out,
                                  const unsigned char *tlsseq, int mode);
GOST_INTERNAL int gost_tlstree_grasshopper_mgm_cached(gost_tlstree_cache *cache,
                                        const unsigned char *in,
                                        unsigned char *out,
                                        const unsigned char *tlsseq, int mode);

/* The owner installed the output of the last call as its cipher key */
GOST_INTERNAL void gost_tlstree_cache_installed(gost_tlstree_cache *cache);

#define TLSTREE_MODE_NONE                                  0
#define TLSTREE_MODE_S                                     1
#define TLSTREE_MODE_L                                     2
