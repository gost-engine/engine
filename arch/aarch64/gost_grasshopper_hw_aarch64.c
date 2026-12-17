/*
 * Kuznyechik for AArch64: NEON (gost_grasshopper_neon.c, with EOR3 when
 * present), whose functions use the SVE2 kernel (gost_grasshopper_sve2.c)
 * when present
 * This file is distributed under the same license as OpenSSL
 */
#include "gost_grasshopper_hw.h"
#include "gost_grasshopper_aarch64.h"

#if defined(GRASSHOPPER_NEON)
# define GRASSHOPPER_HW_AARCH64(name) {                                 \
        name, GRASSHOPPER_NEON_MIN_BLOCKS, grasshopper_encrypt_blocks_neon, \
        grasshopper_decrypt_blocks_neon, grasshopper_cbc_decrypt_blocks_neon, \
        grasshopper_ctr_blocks_neon, NULL, NULL, NULL                   \
    }

static const GRASSHOPPER_HW grasshopper_hw_neon = GRASSHOPPER_HW_AARCH64("neon");
static const GRASSHOPPER_HW grasshopper_hw_neon_sha3 = GRASSHOPPER_HW_AARCH64("neon-sha3");
# if defined(GOST_AARCH64_SVE2)
static const GRASSHOPPER_HW grasshopper_hw_sve2 = GRASSHOPPER_HW_AARCH64("sve2");
# endif
#endif

const GRASSHOPPER_HW* grasshopper_hw_aarch64(void) {
#if defined(GRASSHOPPER_NEON)
    if (!grasshopper_neon_supported()) {
        return NULL;
    }
# if defined(GOST_AARCH64_SVE2)
    if (grasshopper_sve2_supported()) {
        return &grasshopper_hw_sve2;
    }
# endif
    if (grasshopper_neon_sha3_supported()) {
        return &grasshopper_hw_neon_sha3;
    }
    return &grasshopper_hw_neon;
#else
    return NULL;
#endif
}
