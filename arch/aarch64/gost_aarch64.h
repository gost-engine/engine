/**********************************************************************
 *                          gost_aarch64.h                            *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *   Common definitions of the AArch64 code (arch/aarch64/):          *
 *    - NEON (Advanced SIMD) is part of the base ISA, the NEON code   *
 *      is compiled for it; PMULL and EOR3 functions get per-function *
 *      target attributes;                                            *
 *    - the SVE2 code is in files of its own (*_sve2.c), compiled     *
 *      with SVE2 enabled for the whole file (aarch64.cmake) and only *
 *      called when the CPU has SVE2. It does not assume a vector     *
 *      length: the number of blocks processed at once follows it.    *
 *   CMake defines GOST_AARCH64_NO_SVE2 when the SVE2 code is not     *
 *   built.                                                           *
 **********************************************************************/
#ifndef GOST_AARCH64_H
# define GOST_AARCH64_H

# include "gost_visibility.h"

# include <stddef.h>
# include <stdint.h>
# include "gost89.h"
# include "gost_grasshopper_defines.h"

# if defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
#  define GOST_AARCH64_NEON
#  if !defined(GOST_AARCH64_NO_SVE2)
#   define GOST_AARCH64_SVE2
#  endif
# endif

# if defined(GOST_AARCH64_NEON) && !defined(GOST_AARCH64_PMULL_TARGET)
#  define GOST_AARCH64_PMULL_TARGET __attribute__((target("+crypto")))
#  define GOST_AARCH64_SHA3_TARGET __attribute__((target("+sha3")))
# endif

/* Kuznyechik block size */
# define GOST_AARCH64_KB 16

# if defined(GOST_AARCH64_SVE2)
/*
 * SVE2 functions (*_sve2.c). The vector length is VL bytes (16 to 256),
 * gost_aarch64_sve2_vl() returns it.
 */
GOST_INTERNAL size_t gost_aarch64_sve2_vl(void);

/* MGM sums, see gost_mgm_gf_hw.h */
GOST_INTERNAL void gost_mgm_sum128_sve2(uint64_t *d, const unsigned char *h,
                                        const unsigned char *x, size_t blocks);
GOST_INTERNAL void gost_mgm_sum64_sve2(uint64_t *d, const unsigned char *h,
                                       const unsigned char *x, size_t blocks);

/*
 * Magma / GOST 28147-89: 2 * VL blocks at once (two groups of VL blocks,
 * byte-sliced). The tables (gost89_neon_ks of gost89_aarch64.h) are
 * prepared by the NEON code.
 */
GOST_INTERNAL void gost89_sve2_crypt(const void *ks, const byte * in,
                                     byte * out, int decrypt, int magma);

/* Kuznyechik: VL blocks at once (byte-sliced) */
GOST_INTERNAL void grasshopper_sve2_encrypt(grasshopper_round_keys_t *subkeys,
                                            const uint8_t *source,
                                            uint8_t *target);
GOST_INTERNAL void grasshopper_sve2_decrypt(grasshopper_round_keys_t *subkeys,
                                            const uint8_t *source,
                                            uint8_t *target);
# endif

#endif
