/*
 * Multiplication in GF(2^128) and GF(2^64) for MGM mode
 * (R 1323565.1.026-2019)
 * This file is distributed under the same license as OpenSSL
 */
#ifndef GOST_MGM_GF_H
# define GOST_MGM_GF_H

# include "gost_visibility.h"

# include <stddef.h>
# include <stdint.h>

/*
 * Field elements are byte strings, most significant byte first, as in
 * the standard. Polynomials are x^128 + x^7 + x^2 + x + 1 and
 * x^64 + x^4 + x^3 + x + 1. No secret-dependent branches or memory
 * accesses are made.
 */

/* result = arg1 * arg2, mul128_f compatible, 16 byte elements */
GOST_INTERNAL void gost_mgm_gf128_mul(uint64_t *result, uint64_t *arg1, uint64_t *arg2);

/* result = arg1 * arg2, mul128_f compatible, 8 byte elements */
GOST_INTERNAL void gost_mgm_gf64_mul(uint64_t *result, uint64_t *arg1, uint64_t *arg2);

/*
 * sum ^= h[0] * x[0] + ... + h[blocks - 1] * x[blocks - 1], where bl is
 * the element size (16 or 8). Products are summed before the reduction,
 * so the reduction is done once per call.
 */
GOST_INTERNAL void gost_mgm_gf_sum(int bl, unsigned char *sum, const unsigned char *h,
                     const unsigned char *x, size_t blocks);

#endif
