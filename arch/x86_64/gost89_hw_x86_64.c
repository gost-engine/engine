/**********************************************************************
 *                      gost89_hw_x86_64.c                            *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *   GOST 28147-89 / Magma for x86-64: AVX2 (gost89_avx2.c), which    *
 *   uses AVX-512 (gost89_avx512.c) for larger inputs when present    *
 **********************************************************************/
#include "gost89_hw.h"
#include "gost89_avx2.h"
#include "gost89_avx512.h"

#ifdef GOST89_AVX2
# define GOST89_HW_X86_64(name, min) {                                 \
        name, min, gost_enc_avx2, gost_dec_avx2, magma_enc_avx2,              \
        magma_dec_avx2, gost_dec_cbc_avx2, magma_dec_cbc_avx2,          \
        magma_ctr_avx2, gost89_avx2_xor, gost89_avx2_enc4               \
    }

static const GOST89_HW gost89_hw_avx2 =
    GOST89_HW_X86_64("avx2", GOST89_AVX2_MIN_BLOCKS);
# ifdef GOST89_AVX512
/* the same functions, the AVX-512 code is faster for fewer blocks */
static const GOST89_HW gost89_hw_avx512 =
    GOST89_HW_X86_64("avx512", GOST89_AVX512_MIN_BLOCKS);
# endif
#endif

const GOST89_HW *gost89_hw_x86_64(void)
{
#ifdef GOST89_AVX2
    if (!gost89_avx2_supported())
        return NULL;
# ifdef GOST89_AVX512
    if (gost89_avx512_supported())
        return &gost89_hw_avx512;
# endif
    return &gost89_hw_avx2;
#else
    return NULL;
#endif
}
