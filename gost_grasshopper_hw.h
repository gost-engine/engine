/*
 * Architecture-specific Kuznyechik (GOST R 34.12-2015) code, as PROV_CIPHER_HW
 * in OpenSSL: the generic code (gost_grasshopper_cipher.c,
 * gost_grasshopper_core.c) calls it through the table of grasshopper_hw(),
 * arch/<arch>/ implements it.
 * This file is distributed under the same license as OpenSSL
 */
#ifndef GOST_GRASSHOPPER_HW_H
#define GOST_GRASSHOPPER_HW_H

# include "gost_visibility.h"

#include <stddef.h>
#include <stdint.h>
#include "gost_grasshopper_defines.h"

#if defined(__cplusplus)
extern "C" {
#endif

// Blocks the generic CFB code passes at once
#define GRASSHOPPER_HW_CHUNK_BLOCKS 64

typedef struct grasshopper_hw_st {
    // the implementation, for diagnostics and tests ("avx2", ...)
    const char* name;
    // the shortest input (blocks) the multi-block functions are used for
    size_t min_blocks;
    // ECB, source and target may be the same buffer
    void (*encrypt_blocks)(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                           uint8_t* target, size_t blocks);
    void (*decrypt_blocks)(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                           uint8_t* target, size_t blocks);
    // CBC decryption, iv is updated to the last ciphertext block
    void (*cbc_decrypt_blocks)(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* iv,
                               const uint8_t* source, uint8_t* target, size_t blocks);
    // CTR with the 128-bit big-endian counter, advanced by blocks
    void (*ctr_blocks)(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* counter,
                       const uint8_t* source, uint8_t* target, size_t blocks);
    // one block (constant time), NULL for the generic (table) code
    void (*encrypt_block)(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                          uint8_t* target);
    void (*decrypt_block)(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                          uint8_t* target);
    // CTR for len bytes, the last block may be partial: as ctr_blocks for
    // (len + 15) / 16 blocks, the keystream of the last (partial) block is
    // stored to last if it is not NULL, so the partial block is processed
    // with the others instead of by encrypt_block; NULL if not available
    void (*ctr_bytes)(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* counter,
                      const uint8_t* source, uint8_t* target, size_t len, uint8_t* last);
} GRASSHOPPER_HW;

// The code for this CPU, NULL if there is none (the generic code only)
GOST_INTERNAL const GRASSHOPPER_HW* grasshopper_hw(void);

// Implementations, see gost_cpucap.h
#if defined(GOST_HW_X86_64)
GOST_INTERNAL const GRASSHOPPER_HW* grasshopper_hw_x86_64(void);
#endif
#if defined(GOST_HW_AARCH64)
GOST_INTERNAL const GRASSHOPPER_HW* grasshopper_hw_aarch64(void);
#endif
#if defined(GOST_HW_RISCV64)
GOST_INTERNAL const GRASSHOPPER_HW* grasshopper_hw_riscv64(void);
#endif

#if defined(__cplusplus)
}
#endif

#endif
