/*
 * Sums of products for MGM on RISC-V with the vector cryptography
 * (gost_mgm_gf_rvv.c): the functions of GOST_MGM_GF_HW (gost_mgm_gf_hw.h)
 * This file is distributed under the same license as OpenSSL
 */
#ifndef GOST_MGM_GF_RVV_H
# define GOST_MGM_GF_RVV_H

# include "gost_visibility.h"

# include <stddef.h>
# include <stdint.h>
# include "gost_riscv64.h"

# ifdef GOST_RISCV64_ZVBC
/* Zvbc: vclmul and vclmulh, 64-bit elements */
GOST_INTERNAL void gost_mgm_sum128_zvbc(uint64_t *d, const unsigned char *h,
                                        const unsigned char *x,
                                        size_t blocks);
GOST_INTERNAL void gost_mgm_sum64_zvbc(uint64_t *d, const unsigned char *h,
                                       const unsigned char *x,
                                       size_t blocks);
# endif
# ifdef GOST_RISCV64_ZVKG
/*
 * Zvkg (vgmul) with Zvkb (vbrev8): the products are reduced, d[3] and d[2]
 * stay; a sum congruent to that of gost_mgm_sum128_ct() (the caller
 * reduces it)
 */
GOST_INTERNAL void gost_mgm_sum128_zvkg(uint64_t *d, const unsigned char *h,
                                        const unsigned char *x,
                                        size_t blocks);
# endif

#endif
