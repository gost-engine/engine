/*
 * GOST R 34.11-2012 for RISC-V: the table code compiled with Zba and Zbb
 * (gosthash2012_zbb.c)
 * This file is distributed under the same license as OpenSSL
 */
#include "gosthash2012_hw.h"
#include "gost_cpucap.h"
#include "gost_zbb.h"

#ifdef GOST_RISCV64_ZBB
static const GOSTHASH2012_HW gosthash2012_hw_zbb = {
    /* scalar: two or four states at once are not faster */
    "zbb", gosthash2012_g_zbb, NULL, NULL
};
#endif

const GOSTHASH2012_HW *gosthash2012_hw_riscv64(void)
{
#ifdef GOST_RISCV64_ZBB
    if (GOST_CPUCAP_HAS(GOST_CPUCAP_RISCV_ZBB))
        return &gosthash2012_hw_zbb;
#endif
    return NULL;
}
