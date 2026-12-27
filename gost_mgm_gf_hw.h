/*
 * Architecture-specific sums of products for MGM (see gost_mgm_gf.c): the
 * generic code calls them through the table of gost_mgm_gf_hw(),
 * arch/<arch>/ implements them.
 * This file is distributed under the same license as OpenSSL
 */
#ifndef GOST_MGM_GF_HW_H
# define GOST_MGM_GF_HW_H

# include "gost_visibility.h"

# include <stddef.h>
# include <stdint.h>

typedef struct gost_mgm_gf_hw_st {
    /* the implementation, for diagnostics and tests */
    const char *name;
    /*
     * d ^= h[0] * x[0] + ... + h[blocks - 1] * x[blocks - 1] before the
     * reduction: 16-byte elements (d[3]:d[2]:d[1]:d[0]) and 8-byte elements
     * (d[1]:d[0]), the same as gost_mgm_sum128_ct() and gost_mgm_sum64_ct()
     * or congruent to it modulo the polynomial (gost_mgm_gf_sum() reduces
     * the sum, a function may add reduced products)
     */
    void (*sum128) (uint64_t *d, const unsigned char *h,
                    const unsigned char *x, size_t blocks);
    void (*sum64) (uint64_t *d, const unsigned char *h,
                   const unsigned char *x, size_t blocks);
} GOST_MGM_GF_HW;

/* The code for this CPU, NULL if there is none (the generic code only) */
GOST_INTERNAL const GOST_MGM_GF_HW *gost_mgm_gf_hw(void);

/* Implementations, see gost_cpucap.h */
# if defined(GOST_HW_X86_64)
GOST_INTERNAL const GOST_MGM_GF_HW *gost_mgm_gf_hw_x86_64(void);
# endif
# if defined(GOST_HW_AARCH64)
GOST_INTERNAL const GOST_MGM_GF_HW *gost_mgm_gf_hw_aarch64(void);
# endif
# if defined(GOST_HW_RISCV64)
GOST_INTERNAL const GOST_MGM_GF_HW *gost_mgm_gf_hw_riscv64(void);
# endif

#endif
