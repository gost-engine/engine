/*
 * RVV (RISC-V vector) implementation of GOST R 34.12-2015 (Kuznyechik)
 * block cipher, VLEN / 8 * LMUL blocks at once (at most 256)
 * This file is distributed under the same license as OpenSSL
 */

#ifndef GOST_GRASSHOPPER_RVV_H
#define GOST_GRASSHOPPER_RVV_H

#include "gost_visibility.h"

#if defined(__cplusplus)
extern "C" {
#endif

#include <stddef.h>
#include "gost_grasshopper_defines.h"
#include "gost_riscv64.h"

/*
 * A pass costs about as much whatever its number of blocks: the vector
 * code takes inputs and the rest of the last pass of at least this many
 * blocks, the table code the shorter ones
 */
#define GRASSHOPPER_RVV_MIN_BLOCKS 8

#if defined(GOST_RISCV64_RVV)

// multi-block ecb ops, source and target may be the same buffer
GOST_INTERNAL extern void grasshopper_encrypt_blocks_rvv(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                                         uint8_t* target, size_t blocks);
GOST_INTERNAL extern void grasshopper_decrypt_blocks_rvv(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                                         uint8_t* target, size_t blocks);

// cbc decryption, iv is updated to the last ciphertext block
GOST_INTERNAL extern void grasshopper_cbc_decrypt_blocks_rvv(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* iv,
                                                             const uint8_t* source, uint8_t* target, size_t blocks);

// ctr mode with 128-bit big-endian counter, counter is advanced by blocks
GOST_INTERNAL extern void grasshopper_ctr_blocks_rvv(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* counter,
                                                     const uint8_t* source, uint8_t* target, size_t blocks);

#endif

#if defined(__cplusplus)
}
#endif

#endif
