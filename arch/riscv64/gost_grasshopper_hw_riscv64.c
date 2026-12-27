/*
 * Kuznyechik for RISC-V: RVV (gost_grasshopper_rvv.c)
 * This file is distributed under the same license as OpenSSL
 */

#include "gost_grasshopper_hw.h"
#include "gost_cpucap.h"
#include "gost_grasshopper_rvv.h"

#if defined(GOST_RISCV64_RVV)
static const GRASSHOPPER_HW grasshopper_hw_rvv = {
    "rvv", GRASSHOPPER_RVV_MIN_BLOCKS, grasshopper_encrypt_blocks_rvv,
    grasshopper_decrypt_blocks_rvv, grasshopper_cbc_decrypt_blocks_rvv,
    grasshopper_ctr_blocks_rvv, NULL, NULL
};
#endif

const GRASSHOPPER_HW* grasshopper_hw_riscv64(void) {
#if defined(GOST_RISCV64_RVV)
    if (GOST_CPUCAP_HAS(GOST_CPUCAP_RISCV_V)) {
        return &grasshopper_hw_rvv;
    }
#endif
    return NULL;
}
