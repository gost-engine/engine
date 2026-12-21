/**********************************************************************
 *                        gost89_avx2.h                               *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *     AVX2 implementation of GOST 28147-89 and Magma (GOST R         *
 *     34.12-2015) block ciphers, 32 blocks are processed at once     *
 **********************************************************************/
#ifndef GOST89_AVX2_H
# define GOST89_AVX2_H

# include "gost_visibility.h"

# include <stddef.h>
# include "gost89.h"

/*
 * AVX2 code is built with per-function target attributes, so the rest of
 * the library is compiled for the baseline ISA and the AVX2 path is selected
 * at run time by gost89_avx2_supported().
 */
# if !defined(GOST89_NO_AVX2) && (defined(__x86_64__) || defined(_M_X64)) \
  && (defined(__clang__) || defined(_MSC_VER) \
      || (defined(__GNUC__) && (__GNUC__ > 4 || (__GNUC__ == 4 && __GNUC_MINOR__ >= 9))))
#  define GOST89_AVX2
# endif

/* Number of blocks processed in parallel by one AVX2 pass */
# define GOST89_AVX2_PARALLEL_BLOCKS 32

/*
 * Do not use AVX2 path for shorter inputs: inputs of up to 8 blocks take
 * one pass of the 8-block kernel, which costs as much as about 1.6 blocks
 * of the table code
 */
# define GOST89_AVX2_MIN_BLOCKS 2

/* Blocks buffered at once by CBC and CTR helpers (one AVX-512 pass) */
# define GOST89_AVX2_CHUNK_BLOCKS 64

# ifdef GOST89_AVX2

GOST_INTERNAL int gost89_avx2_supported(void);

/*
 * Shortest input worth the vector path: smaller when the AVX-512 code
 * (gost89_avx512.c) is available, the functions below use it then.
 */
GOST_INTERNAL size_t gost89_avx2_min_blocks(void);

/*
 * Encrypt/decrypt several blocks in ECB mode.
 * gost_* use GOST 28147-89 byte order (as gostcrypt/gostdecrypt),
 * magma_* use GOST R 34.12-2015 byte order (as magmacrypt/magmadecrypt).
 * Input and output may be the same buffer.
 */
GOST_INTERNAL void gost_enc_avx2(gost_ctx * c, const byte * in, byte * out, size_t blocks);
GOST_INTERNAL void gost_dec_avx2(gost_ctx * c, const byte * in, byte * out, size_t blocks);
GOST_INTERNAL void magma_enc_avx2(gost_ctx * c, const byte * in, byte * out, size_t blocks);
GOST_INTERNAL void magma_dec_avx2(gost_ctx * c, const byte * in, byte * out, size_t blocks);

/* CBC decryption, iv (8 bytes) is updated to the last ciphertext block */
GOST_INTERNAL void gost_dec_cbc_avx2(gost_ctx * c, byte * iv, const byte * in, byte * out,
                       size_t blocks);
GOST_INTERNAL void magma_dec_cbc_avx2(gost_ctx * c, byte * iv, const byte * in,
                        byte * out, size_t blocks);

/* 4 blocks with 4 different keys, as gost_enc4_with_keys() */
GOST_INTERNAL void gost89_avx2_enc4(gost_ctx * c, const byte * keys, const byte * in,
                      byte * out);

/* out = in ^ gamma for len bytes, out may be the same buffer as in */
GOST_INTERNAL void gost89_avx2_xor(byte * out, const byte * in, const byte * gamma,
                     size_t len);

/*
 * Magma CTR mode with 64-bit big-endian counter, iv is advanced by blocks.
 * The last keystream block is stored to buf (8 bytes) if it is not NULL.
 */
GOST_INTERNAL void magma_ctr_avx2(gost_ctx * c, byte * iv, const byte * in, byte * out,
                    size_t blocks, byte * buf);
/*
 * The same for len bytes, the last block may be partial: iv is advanced
 * by (len + 7) / 8 and buf gets the keystream of the last block
 */
GOST_INTERNAL void magma_ctr_bytes_avx2(gost_ctx * c, byte * iv,
                          const byte * in, byte * out, size_t len,
                          byte * buf);

# endif
#endif
