/*
 * Kuznyechik (GOST R 34.12-2015) on AArch64: NEON
 * (gost_grasshopper_neon.c, 16 blocks at once, EOR3 when present) and
 * SVE2 (gost_grasshopper_sve2.c, VL blocks at once), byte-sliced
 * This file is distributed under the same license as OpenSSL
 */
#ifndef GOST_GRASSHOPPER_AARCH64_H
#define GOST_GRASSHOPPER_AARCH64_H

#include "gost_aarch64.h"

#if defined(GOST_AARCH64_NEON) && !defined(GRASSHOPPER_NO_NEON)
# define GRASSHOPPER_NEON
#endif

// blocks of one NEON pass
#define GRASSHOPPER_NEON_PARALLEL_BLOCKS 16

// the most blocks of one pass: SVE2 with 2048-bit vectors (it is used from 256 bits on)
#define GRASSHOPPER_AARCH64_MAX_BLOCKS 256

#define GRASSHOPPER_NEON_MIN_BLOCKS 16
#define GRASSHOPPER_NEON_TAIL_BLOCKS 12

#if defined(GRASSHOPPER_NEON)

/*
 * Multiplications by the coefficients of the LFSR R in GF(2^8), by nibble:
 * mul_lo[i][x] = c_i * x, mul_hi[i][x] = c_i * (x << 4)
 */
#define GRASSHOPPER_AARCH64_MUL_COUNT 7
enum {
    GRASSHOPPER_AARCH64_MUL_94 = 0,
    GRASSHOPPER_AARCH64_MUL_20,
    GRASSHOPPER_AARCH64_MUL_85,
    GRASSHOPPER_AARCH64_MUL_10,
    GRASSHOPPER_AARCH64_MUL_C2,
    GRASSHOPPER_AARCH64_MUL_C0,
    GRASSHOPPER_AARCH64_MUL_FB
};
GOST_INTERNAL extern const uint8_t grasshopper_aarch64_mul_lo[GRASSHOPPER_AARCH64_MUL_COUNT][16];
GOST_INTERNAL extern const uint8_t grasshopper_aarch64_mul_hi[GRASSHOPPER_AARCH64_MUL_COUNT][16];

GOST_INTERNAL int grasshopper_neon_supported(void);
GOST_INTERNAL int grasshopper_neon_sha3_supported(void);
GOST_INTERNAL int grasshopper_sve2_supported(void);

// multi-block ecb ops, source and target may be the same buffer
GOST_INTERNAL void grasshopper_encrypt_blocks_neon(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                                   uint8_t* target, size_t blocks);
GOST_INTERNAL void grasshopper_decrypt_blocks_neon(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                                   uint8_t* target, size_t blocks);

// cbc decryption, iv is updated to the last ciphertext block
GOST_INTERNAL void grasshopper_cbc_decrypt_blocks_neon(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* iv,
                                                       const uint8_t* source, uint8_t* target, size_t blocks);

// ctr mode with 128-bit big-endian counter, counter is advanced by blocks
GOST_INTERNAL void grasshopper_ctr_blocks_neon(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* counter,
                                               const uint8_t* source, uint8_t* target, size_t blocks);

#endif

#endif
