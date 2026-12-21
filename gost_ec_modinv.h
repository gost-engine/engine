/*
 * Constant-time modular inversion by the "safegcd" algorithm of Bernstein
 * and Yang, for odd moduli of up to 512 bits (field primes and group orders
 * of the GOST curves)
 * This file is distributed under the same license as OpenSSL
 */
#ifndef GOST_EC_MODINV_H
# define GOST_EC_MODINV_H

# include "gost_visibility.h"

# include <stddef.h>
# include <stdint.h>
# include <openssl/bn.h>

# define GOST_MODINV_LIMBS 9    /* signed 62-bit limbs: 558 bits */

typedef struct {
    int64_t m[GOST_MODINV_LIMBS];   /* the modulus */
    uint64_t minv;                  /* 1 / m mod 2^62 */
    int n;                          /* limbs used */
    int batches;                    /* of 62 divsteps (59 hddivsteps) */
    int hd;                         /* hddivsteps (up to 256 bits) */
    size_t len;                     /* bytes of the modulus */
} gost_modinv_ctx;

/* requires __int128 (gost_bn_mod_inverse() returns 0 without it) */

/* m: little-endian, len bytes (at most 64), odd; 0 on bad input */
GOST_INTERNAL int gost_modinv_init(gost_modinv_ctx *c, const unsigned char *m, size_t len);

/*
 * out = 1 / in mod m, in below m, both little-endian of c->len bytes;
 * out = 0 for in = 0. The time does not depend on in.
 */
GOST_INTERNAL void gost_modinv(const gost_modinv_ctx *c, unsigned char *out,
                 const unsigned char *in);

/* r = 1 / a mod m for 0 < a < m, m odd of at most 512 bits; 0 on error */
GOST_INTERNAL int gost_bn_mod_inverse(BIGNUM *r, const BIGNUM *a, const BIGNUM *m);

#endif
