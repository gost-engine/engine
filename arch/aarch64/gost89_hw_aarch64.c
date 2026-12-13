/**********************************************************************
 *                      gost89_hw_aarch64.c                           *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *   GOST 28147-89 / Magma for AArch64: NEON (gost89_neon.c), whose   *
 *   mode functions use the SVE2 kernel (gost89_sve2.c) when present. *
 *   No enc4 (GOST R 34.11-94): a NEON version with TBL S-boxes was   *
 *   slower than the tables on Cortex-X925 (116 against 152 MB/s).    *
 **********************************************************************/
#include "gost89_hw.h"
#include "gost89_aarch64.h"

#ifdef GOST89_NEON
# define GOST89_HW_AARCH64(name) {                                      \
        name, GOST89_NEON_MIN_BLOCKS, gost_enc_neon, gost_dec_neon,     \
        magma_enc_neon, magma_dec_neon, gost_dec_cbc_neon,              \
        magma_dec_cbc_neon, magma_ctr_neon, gost89_neon_xor,            \
        NULL                                                            \
    }

static const GOST89_HW gost89_hw_neon = GOST89_HW_AARCH64("neon");
# if defined(GOST_AARCH64_SVE2)
/* the same functions, which use the SVE2 kernel */
static const GOST89_HW gost89_hw_sve2 = GOST89_HW_AARCH64("sve2");
# endif
#endif

const GOST89_HW *gost89_hw_aarch64(void)
{
#ifdef GOST89_NEON
    if (!gost89_neon_supported())
        return NULL;
# if defined(GOST_AARCH64_SVE2)
    if (gost89_sve2_supported())
        return &gost89_hw_sve2;
# endif
    return &gost89_hw_neon;
#else
    return NULL;
#endif
}
