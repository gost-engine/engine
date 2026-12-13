/**********************************************************************
 *                        gost89_ssse3.h                              *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *     SSSE3 implementation of GOST 28147-89 and Magma (GOST R        *
 *     34.12-2015) block ciphers, 16 blocks are processed at once,    *
 *     for CPUs without AVX2                                          *
 **********************************************************************/
#ifndef GOST89_SSSE3_H
# define GOST89_SSSE3_H

# include "gost_visibility.h"

# include <stddef.h>
# include "gost89.h"

/*
 * SSSE3 code is built with per-function target attributes, so the rest of
 * the library is compiled for the baseline ISA and the SSSE3 path is
 * selected at run time by gost89_ssse3_supported().
 */
# if !defined(GOST89_NO_SSSE3) && (defined(__x86_64__) || defined(_M_X64)) \
  && (defined(__clang__) || defined(_MSC_VER) \
      || (defined(__GNUC__) && (__GNUC__ > 4 || (__GNUC__ == 4 && __GNUC_MINOR__ >= 9))))
#  define GOST89_SSSE3
# endif

/* Number of blocks processed in parallel by one SSSE3 pass */
# define GOST89_SSSE3_PARALLEL_BLOCKS 16

/* Do not use SSSE3 path for shorter inputs */
# define GOST89_SSSE3_MIN_BLOCKS 4

/* Blocks buffered at once by CBC and CTR helpers */
# define GOST89_SSSE3_CHUNK_BLOCKS 64

# ifdef GOST89_SSSE3

GOST_INTERNAL int gost89_ssse3_supported(void);

/*
 * Encrypt/decrypt several blocks in ECB mode.
 * gost_* use GOST 28147-89 byte order (as gostcrypt/gostdecrypt),
 * magma_* use GOST R 34.12-2015 byte order (as magmacrypt/magmadecrypt).
 * Input and output may be the same buffer.
 */
GOST_INTERNAL void gost_enc_ssse3(gost_ctx * c, const byte * in, byte * out, size_t blocks);
GOST_INTERNAL void gost_dec_ssse3(gost_ctx * c, const byte * in, byte * out, size_t blocks);
GOST_INTERNAL void magma_enc_ssse3(gost_ctx * c, const byte * in, byte * out, size_t blocks);
GOST_INTERNAL void magma_dec_ssse3(gost_ctx * c, const byte * in, byte * out, size_t blocks);

/* CBC decryption, iv (8 bytes) is updated to the last ciphertext block */
GOST_INTERNAL void gost_dec_cbc_ssse3(gost_ctx * c, byte * iv, const byte * in, byte * out,
                        size_t blocks);
GOST_INTERNAL void magma_dec_cbc_ssse3(gost_ctx * c, byte * iv, const byte * in,
                         byte * out, size_t blocks);

/* out = in ^ gamma for len bytes, out may be the same buffer as in */
GOST_INTERNAL void gost89_ssse3_xor(byte * out, const byte * in, const byte * gamma,
                      size_t len);

/*
 * Magma CTR mode with 64-bit big-endian counter, iv is advanced by blocks.
 * The last keystream block is stored to buf (8 bytes) if it is not NULL.
 */
GOST_INTERNAL void magma_ctr_ssse3(gost_ctx * c, byte * iv, const byte * in, byte * out,
                     size_t blocks, byte * buf);

# endif
#endif
