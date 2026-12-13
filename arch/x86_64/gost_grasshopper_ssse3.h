/*
 * SSSE3 implementation of GOST R 34.12-2015 (Kuznyechik) block cipher, for
 * CPUs without AVX2
 * This file is distributed under the same license as OpenSSL
 */

#ifndef GOST_GRASSHOPPER_SSSE3_H
#define GOST_GRASSHOPPER_SSSE3_H

#include "gost_visibility.h"

#if defined(__cplusplus)
extern "C" {
#endif

#include <stddef.h>
#include "gost_grasshopper_defines.h"

/*
 * SSSE3 code is built with per-function target attributes, so the rest of
 * the library is compiled for the baseline ISA and the SSSE3 path is
 * selected at run time by grasshopper_ssse3_supported().
 */
#if !defined(GRASSHOPPER_NO_SSSE3) && (defined(__x86_64__) || defined(_M_X64)) \
 && (defined(__clang__) || defined(_MSC_VER) \
     || (defined(__GNUC__) && (__GNUC__ > 4 || (__GNUC__ == 4 && __GNUC_MINOR__ >= 9))))
# define GRASSHOPPER_SSSE3
#endif

// number of blocks processed in parallel by one SSSE3 pass
#define GRASSHOPPER_SSSE3_PARALLEL_BLOCKS 16

/*
 * A pass costs as much as 16 blocks whatever their number: the vector code
 * takes inputs of at least a pass, and of the rest a tail of at least
 * GRASSHOPPER_SSSE3_TAIL_BLOCKS (padded); shorter tails go to the table
 * code.
 */
#define GRASSHOPPER_SSSE3_MIN_BLOCKS 16
#define GRASSHOPPER_SSSE3_TAIL_BLOCKS 12

// blocks buffered at once by cbc and ctr helpers
#define GRASSHOPPER_SSSE3_CHUNK_BLOCKS 64

#if defined(GRASSHOPPER_SSSE3)

GOST_INTERNAL extern int grasshopper_ssse3_supported(void);

// multi-block ecb ops, source and target may be the same buffer
GOST_INTERNAL extern void grasshopper_encrypt_blocks_ssse3(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                             uint8_t* target, size_t blocks);
GOST_INTERNAL extern void grasshopper_decrypt_blocks_ssse3(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                             uint8_t* target, size_t blocks);

// cbc decryption, iv is updated to the last ciphertext block
GOST_INTERNAL extern void grasshopper_cbc_decrypt_blocks_ssse3(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* iv,
                                                 const uint8_t* source, uint8_t* target, size_t blocks);

// ctr mode with 128-bit big-endian counter, counter is advanced by blocks
GOST_INTERNAL extern void grasshopper_ctr_blocks_ssse3(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* counter,
                                         const uint8_t* source, uint8_t* target, size_t blocks);

#endif

#if defined(__cplusplus)
}
#endif

#endif
