/*
 * Kuznyechik for x86-64: AVX2 (gost_grasshopper_avx2.c, with GFNI when
 * present), which uses AVX-512 (gost_grasshopper_avx512.c) when present;
 * single blocks with AVX-512 too; SSSE3 (gost_grasshopper_ssse3.c) on CPUs
 * without AVX2
 * This file is distributed under the same license as OpenSSL
 */
#include "gost_grasshopper_hw.h"
#include "gost_grasshopper_avx2.h"
#include "gost_grasshopper_avx512.h"
#include "gost_grasshopper_ssse3.h"
#include "gost_cpucap.h"

#if defined(GRASSHOPPER_AVX2)
# define GRASSHOPPER_HW_X86_64(name, min, enc1, dec1) {                 \
        name, min, grasshopper_encrypt_blocks_avx2, grasshopper_decrypt_blocks_avx2, \
        grasshopper_cbc_decrypt_blocks_avx2, grasshopper_ctr_blocks_avx2, \
        enc1, dec1, grasshopper_ctr_bytes_avx2                          \
    }

static const GRASSHOPPER_HW grasshopper_hw_avx2 =
    GRASSHOPPER_HW_X86_64("avx2", GRASSHOPPER_AVX2_MIN_BLOCKS, NULL, NULL);
# if defined(GRASSHOPPER_AVX2_GFNI)
static const GRASSHOPPER_HW grasshopper_hw_avx2_gfni =
    GRASSHOPPER_HW_X86_64("avx2-gfni", GRASSHOPPER_AVX2_GFNI_MIN_BLOCKS, NULL, NULL);
# endif
# if defined(GRASSHOPPER_AVX512)
static void grasshopper_encrypt_block_avx512(grasshopper_round_keys_t* subkeys,
                                             const uint8_t* source, uint8_t* target) {
    grasshopper_encrypt_lanes_avx512(subkeys, source, target, 1);
}

static void grasshopper_decrypt_block_avx512(grasshopper_round_keys_t* subkeys,
                                             const uint8_t* source, uint8_t* target) {
    grasshopper_decrypt_lanes_avx512(subkeys, source, target, 1);
}

// any number of blocks, short inputs use the natural layout code
static const GRASSHOPPER_HW grasshopper_hw_avx512 =
    GRASSHOPPER_HW_X86_64("avx512", 1, grasshopper_encrypt_block_avx512,
                          grasshopper_decrypt_block_avx512);
# endif
#endif

#if defined(GRASSHOPPER_SSSE3)
static const GRASSHOPPER_HW grasshopper_hw_ssse3 = {
    "ssse3", GRASSHOPPER_SSSE3_MIN_BLOCKS, grasshopper_encrypt_blocks_ssse3,
    grasshopper_decrypt_blocks_ssse3, grasshopper_cbc_decrypt_blocks_ssse3,
    grasshopper_ctr_blocks_ssse3, NULL, NULL, NULL
};
#endif

const GRASSHOPPER_HW* grasshopper_hw_x86_64(void) {
#if defined(GRASSHOPPER_AVX2)
    if (grasshopper_avx2_supported()) {
# if defined(GRASSHOPPER_AVX512)
        if (grasshopper_avx512_supported()) {
            return &grasshopper_hw_avx512;
        }
# endif
# if defined(GRASSHOPPER_AVX2_GFNI)
        if (GOST_CPUCAP_HAS(GOST_CPUCAP_X86_GFNI)) {
            return &grasshopper_hw_avx2_gfni;
        }
# endif
        return &grasshopper_hw_avx2;
    }
#endif
#if defined(GRASSHOPPER_SSSE3)
    if (grasshopper_ssse3_supported()) {
        return &grasshopper_hw_ssse3;
    }
#endif
    return NULL;
}
