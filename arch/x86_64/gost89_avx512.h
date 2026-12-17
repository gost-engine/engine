/**********************************************************************
 *                        gost89_avx512.h                             *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *     AVX-512 (F, BW, VBMI) implementation of GOST 28147-89 and      *
 *     Magma (GOST R 34.12-2015) block ciphers                        *
 **********************************************************************/
#ifndef GOST89_AVX512_H
# define GOST89_AVX512_H

# include "gost_visibility.h"

# include <stddef.h>
# include "gost89.h"

/*
 * AVX-512 code is built with per-function target attributes and selected
 * at run time by gost89_avx512_supported(). VBMI (VPERMB) needs GCC 8+,
 * clang 7+ or MSVC 2019+.
 */
# if !defined(GOST89_NO_AVX512) && (defined(__x86_64__) || defined(_M_X64)) \
  && ((defined(__clang__) && __clang_major__ >= 7) \
      || (defined(_MSC_VER) && !defined(__clang__) && _MSC_VER >= 1920) \
      || (defined(__GNUC__) && !defined(__clang__) && __GNUC__ >= 8))
#  define GOST89_AVX512
# endif

/* Blocks processed in parallel by one AVX-512 pass */
# define GOST89_AVX512_PARALLEL_BLOCKS 64

/* Do not use AVX-512 path for shorter inputs, table code is faster there */
# define GOST89_AVX512_MIN_BLOCKS 2

# ifdef GOST89_AVX512

/* Expanded key and S-box tables, built once per call */
typedef struct {
    /* key[i] + mask[i] */
    word32 k[8];
    /*
     * 64-entry VPERMB tables: entry (16 * p + x) holds the S-box of byte
     * position p for nibble x, lo[] for the low nibble (result in bits 0..3),
     * hi[] for the high nibble (result in bits 4..7)
     */
    byte lo[64];
    byte hi[64];
} gost89_avx512_ks;

GOST_INTERNAL int gost89_avx512_supported(void);

GOST_INTERNAL void gost89_avx512_setup(gost_ctx * c, gost89_avx512_ks * ks);

/*
 * Encrypt or decrypt any number of blocks in ECB mode, in GOST 28147-89
 * byte order (magma == 0) or Magma byte order (magma != 0).
 * Input and output may be the same buffer.
 */
GOST_INTERNAL void gost89_avx512_crypt(const gost89_avx512_ks * ks, const byte * in,
                         byte * out, size_t blocks, int decrypt, int magma);

/*
 * 4 blocks (GOST 28147-89 byte order) with 4 different keys without masks,
 * used by GOST R 34.11-94
 */
GOST_INTERNAL void gost89_avx512_enc4(const gost_ctx * c, const byte * keys,
                        const byte * in, byte * out);

/*
 * Magma CTR mode for len bytes (the last block may be partial), the 64-bit
 * big-endian counter in iv is advanced by (len + 7) / 8 blocks. Counters
 * are generated in registers. The keystream of the last (partial) block is
 * stored to last (8 bytes) if it is not NULL.
 */
GOST_INTERNAL void gost89_avx512_ctr(const gost89_avx512_ks * ks, byte * iv,
                       const byte * in, byte * out, size_t len,
                       byte * last);

# endif
#endif
