/*
 * AVX-512 (F, BW, VBMI) + GFNI implementation of GOST R 34.12-2015
 * (Kuznyechik) block cipher
 * This file is distributed under the same license as OpenSSL
 */

#ifndef GOST_GRASSHOPPER_AVX512_H
#define GOST_GRASSHOPPER_AVX512_H

#include "gost_visibility.h"

#if defined(__cplusplus)
extern "C" {
#endif

#include <stddef.h>
#include "gost_grasshopper_defines.h"

/*
 * AVX-512 code is built with per-function target attributes and selected
 * at run time by grasshopper_avx512_supported(). GFNI needs GCC 8+,
 * clang 7+ or MSVC 2019+.
 */
#if !defined(GRASSHOPPER_NO_AVX512) && (defined(__x86_64__) || defined(_M_X64)) \
 && ((defined(__clang__) && __clang_major__ >= 7) \
     || (defined(_MSC_VER) && !defined(__clang__) && _MSC_VER >= 1920) \
     || (defined(__GNUC__) && !defined(__clang__) && __GNUC__ >= 8))
# define GRASSHOPPER_AVX512
#endif

// number of blocks processed in parallel by one AVX-512 pass
#define GRASSHOPPER_AVX512_PARALLEL_BLOCKS 64

// shorter inputs are processed four blocks per register in natural layout
#define GRASSHOPPER_AVX512_MIN_BLOCKS 44

// the same for CTR, whose natural layout code costs a little more per block
#define GRASSHOPPER_AVX512_CTR_MIN_BLOCKS 38

#if defined(GRASSHOPPER_AVX512)

GOST_INTERNAL extern int grasshopper_avx512_supported(void);

/*
 * Encrypt or decrypt up to 64 blocks (ecb). Missing blocks are neither
 * read nor written. Source and target may be the same buffer.
 */
GOST_INTERNAL extern void grasshopper_encrypt64_avx512(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                         uint8_t* target, size_t blocks);
GOST_INTERNAL extern void grasshopper_decrypt64_avx512(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                         uint8_t* target, size_t blocks);

/*
 * CTR mode with 128-bit big-endian counter, counter is advanced by blocks.
 * Counters are generated in registers.
 */
/*
 * Any number of blocks, four blocks per register in natural layout. Faster
 * than the 64-block pass for short inputs, used for single blocks too.
 */
GOST_INTERNAL extern void grasshopper_encrypt_lanes_avx512(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                             uint8_t* target, size_t blocks);
GOST_INTERNAL extern void grasshopper_decrypt_lanes_avx512(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                             uint8_t* target, size_t blocks);

GOST_INTERNAL extern void grasshopper_ctr_avx512(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* counter,
                                   const uint8_t* source, uint8_t* target, size_t blocks);
/*
 * The same for len bytes, the last block may be partial: the counter is
 * advanced by (len + 15) / 16 and the keystream of the last block is
 * stored to last (16 bytes) if it is not NULL
 */
GOST_INTERNAL extern void grasshopper_ctr_bytes_avx512(grasshopper_round_keys_t* subkeys,
                                         grasshopper_w128_t* counter, const uint8_t* source,
                                         uint8_t* target, size_t len, uint8_t* last);

#endif

#if defined(__cplusplus)
}
#endif

#endif
