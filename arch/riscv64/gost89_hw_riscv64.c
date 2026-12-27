/*
 * GOST 28147-89 / Magma for RISC-V: RVV (gost89_rvv.c), or the table code
 * compiled with Zba and Zbb (gost89_zbb.c) on CPUs without V
 * This file is distributed under the same license as OpenSSL
 */
#include "gost89_hw.h"
#include "gost_cpucap.h"
#include "gost89_rvv.h"
#include "gost_zbb.h"

#ifdef GOST_RISCV64_RVV
/*
 * No enc4: the 4-key GOST R 34.11-94 step fills 4 lanes only
 */
static const GOST89_HW gost89_hw_rvv = {
    "rvv", GOST89_RVV_MIN_BLOCKS, gost_enc_rvv, gost_dec_rvv,
    magma_enc_rvv, magma_dec_rvv, gost_dec_cbc_rvv, magma_dec_cbc_rvv,
    magma_ctr_rvv, gost89_rvv_xor, NULL
};
#endif

#ifdef GOST_RISCV64_ZBB
/* from one block: the loop of the modes runs in gost89_zbb.c */
static const GOST89_HW gost89_hw_zbb = {
    "zbb", 1, gost_enc_zbb, gost_dec_zbb,
    magma_enc_zbb, magma_dec_zbb, gost_dec_cbc_zbb, magma_dec_cbc_zbb,
    magma_ctr_zbb, gost89_zbb_xor, NULL
};
#endif

const GOST89_HW *gost89_hw_riscv64(void)
{
#ifdef GOST_RISCV64_RVV
    if (GOST_CPUCAP_HAS(GOST_CPUCAP_RISCV_V))
        return &gost89_hw_rvv;
#endif
#ifdef GOST_RISCV64_ZBB
    if (GOST_CPUCAP_HAS(GOST_CPUCAP_RISCV_ZBB))
        return &gost89_hw_zbb;
#endif
    return NULL;
}
