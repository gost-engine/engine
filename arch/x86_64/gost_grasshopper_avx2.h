/*
 * AVX2 implementation of GOST R 34.12-2015 (Kuznyechik) block cipher
 * This file is distributed under the same license as OpenSSL
 */

#ifndef GOST_GRASSHOPPER_AVX2_H
#define GOST_GRASSHOPPER_AVX2_H

#include "gost_visibility.h"

#if defined(__cplusplus)
extern "C" {
#endif

#include <stddef.h>
#include "gost_grasshopper_defines.h"

/*
 * AVX2 code is built with per-function target attributes, so the rest of
 * the library is compiled for the baseline ISA and the AVX2 path is selected
 * at run time by grasshopper_avx2_supported().
 */
#if !defined(GRASSHOPPER_NO_AVX2) && (defined(__x86_64__) || defined(_M_X64)) \
 && (defined(__clang__) || defined(_MSC_VER) \
     || (defined(__GNUC__) && (__GNUC__ > 4 || (__GNUC__ == 4 && __GNUC_MINOR__ >= 9))))
# define GRASSHOPPER_AVX2
#endif

/*
 * The same kernel with GF2P8AFFINEQB multiplications, for CPUs with AVX2 and
 * GFNI on which the AVX-512 code is not used (Alder Lake and later Intel
 * client CPUs, AMD Zen 4/5 with AVX-512 disabled). GFNI intrinsics need
 * GCC 8+, clang 7+ or MSVC 2019+. Define GRASSHOPPER_NO_AVX2_GFNI to disable.
 */
#if defined(GRASSHOPPER_AVX2) && !defined(GRASSHOPPER_NO_AVX2_GFNI) \
 && ((defined(__clang__) && __clang_major__ >= 7) \
     || (defined(_MSC_VER) && !defined(__clang__) && _MSC_VER >= 1920) \
     || (defined(__GNUC__) && !defined(__clang__) && __GNUC__ >= 8))
# define GRASSHOPPER_AVX2_GFNI
#endif

// number of blocks processed in parallel by one AVX2 pass
#define GRASSHOPPER_AVX2_PARALLEL_BLOCKS 32

// do not use AVX2 path for shorter inputs, table code is faster there:
// a pass (also a partial one) costs as much as about 18 blocks of it
#define GRASSHOPPER_AVX2_MIN_BLOCKS 18

// the same for the AVX2 + GFNI kernel (about 14 blocks)
#define GRASSHOPPER_AVX2_GFNI_MIN_BLOCKS 14

// blocks buffered at once by cbc and ctr helpers (one AVX-512 pass)
#define GRASSHOPPER_AVX2_CHUNK_BLOCKS 64

#if defined(GRASSHOPPER_AVX2)

GOST_INTERNAL extern int grasshopper_avx2_supported(void);

/*
 * Shortest input worth the vector path: smaller when the AVX-512 code
 * (gost_grasshopper_avx512.c) is available, the functions below use it then.
 */
GOST_INTERNAL extern size_t grasshopper_avx2_min_blocks(void);

// multi-block ecb ops, source and target may be the same buffer
GOST_INTERNAL extern void grasshopper_encrypt_blocks_avx2(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                            uint8_t* target, size_t blocks);
GOST_INTERNAL extern void grasshopper_decrypt_blocks_avx2(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                            uint8_t* target, size_t blocks);

// cbc decryption, iv is updated to the last ciphertext block
GOST_INTERNAL extern void grasshopper_cbc_decrypt_blocks_avx2(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* iv,
                                                const uint8_t* source, uint8_t* target, size_t blocks);

// ctr mode with 128-bit big-endian counter, counter is advanced by blocks
GOST_INTERNAL extern void grasshopper_ctr_blocks_avx2(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* counter,
                                        const uint8_t* source, uint8_t* target, size_t blocks);
// the same for len bytes, the last block may be partial (see GRASSHOPPER_HW)
GOST_INTERNAL extern void grasshopper_ctr_bytes_avx2(grasshopper_round_keys_t* subkeys,
                                       grasshopper_w128_t* counter, const uint8_t* source,
                                       uint8_t* target, size_t len, uint8_t* last);

#endif

#if defined(__cplusplus)
}
#endif

#endif
