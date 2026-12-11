/*
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */
#ifndef GOST_GOST2015_OMAC_H
#define GOST_GOST2015_OMAC_H

#include <stddef.h>
#include "gost_visibility.h"

/*
 * OMAC (GOST R 34.13-2015 MAC, CMAC) of the CTR-ACPKM-OMAC ciphers. It is
 * computed with the block function of the cipher itself, so these ciphers
 * need no EVP digest, MAC key or cipher lookup: they work with the engine
 * used directly (not registered) and in any provider library context. The
 * state holds no pointers and is kept in the cipher data, so a copy of the
 * cipher context copies it.
 */
typedef void (*gost2015_omac_block_f) (const void *key,
                                       const unsigned char *in,
                                       unsigned char *out);

typedef struct {
    unsigned char k1[16], k2[16];   /* subkeys K1, K2 */
    unsigned char c[16];            /* chaining value */
    unsigned char last[16];         /* last block, kept until more data */
    unsigned int nlast;             /* bytes in last */
    unsigned int bl;                /* block size, 0 when no key is set */
} gost2015_omac;

GOST_INTERNAL
void gost2015_omac_init(gost2015_omac *m, unsigned int bl,
                        gost2015_omac_block_f block, const void *key);
GOST_INTERNAL
void gost2015_omac_restart(gost2015_omac *m);
GOST_INTERNAL
void gost2015_omac_update(gost2015_omac *m, gost2015_omac_block_f block,
                          const void *key, const unsigned char *in, size_t len);
GOST_INTERNAL
void gost2015_omac_final(const gost2015_omac *m, gost2015_omac_block_f block,
                         const void *key, unsigned char *mac);
GOST_INTERNAL
void gost2015_omac_clear(gost2015_omac *m);

#endif
