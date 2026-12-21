/**********************************************************************
 *                        gost89_aarch64.h                            *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *     GOST 28147-89 and Magma (GOST R 34.12-2015) on AArch64:        *
 *     NEON (gost89_neon.c, 32 blocks at once) and SVE2               *
 *     (gost89_sve2.c, 2 * VL blocks at once), byte-sliced            *
 **********************************************************************/
#ifndef GOST89_AARCH64_H
# define GOST89_AARCH64_H

# include "gost_aarch64.h"

# if defined(GOST_AARCH64_NEON) && !defined(GOST89_NO_NEON)
#  define GOST89_NEON
# endif

/* Blocks of one NEON pass (two groups of 16) */
# define GOST89_NEON_PARALLEL_BLOCKS 32

/* The most blocks of one pass: SVE2 with 2048-bit vectors */
# define GOST89_AARCH64_MAX_BLOCKS 512

/* Do not use the vector code for shorter inputs */
# define GOST89_NEON_MIN_BLOCKS 8

/*
 * Round keys and S-box tables of the byte-sliced code: k[i][j] is byte j
 * of key[i] + mask[i], nk[i][j] = 255 - k[i][j] (a byte a + k carries
 * when a > nk); for the S-box byte position p, with the rotation by 3 bits
 * folded in: lo[p][x] = S_p(x) << 3, hi[p][x] = S_p(x << 4) << 3,
 * hi2[p][x] = S_p(x << 4) >> 5 (truncated to a byte)
 */
typedef struct {
    byte k[8][4];
    byte nk[8][4];
    byte lo[4][16];
    byte hi[4][16];
    byte hi2[4][16];
} gost89_aarch64_ks;

# ifdef GOST89_NEON

GOST_INTERNAL int gost89_neon_supported(void);
/* the SVE2 code is used (2 * VL blocks per pass) */
GOST_INTERNAL int gost89_sve2_supported(void);

GOST_INTERNAL void gost_enc_neon(gost_ctx * c, const byte * in, byte * out,
                                 size_t blocks);
GOST_INTERNAL void gost_dec_neon(gost_ctx * c, const byte * in, byte * out,
                                 size_t blocks);
GOST_INTERNAL void magma_enc_neon(gost_ctx * c, const byte * in, byte * out,
                                  size_t blocks);
GOST_INTERNAL void magma_dec_neon(gost_ctx * c, const byte * in, byte * out,
                                  size_t blocks);
GOST_INTERNAL void gost_dec_cbc_neon(gost_ctx * c, byte * iv, const byte * in,
                                     byte * out, size_t blocks);
GOST_INTERNAL void magma_dec_cbc_neon(gost_ctx * c, byte * iv,
                                      const byte * in, byte * out,
                                      size_t blocks);
GOST_INTERNAL void magma_ctr_neon(gost_ctx * c, byte * iv, const byte * in,
                                  byte * out, size_t blocks, byte * buf);
GOST_INTERNAL void gost89_neon_xor(byte * out, const byte * in,
                                   const byte * gamma, size_t len);

# endif
#endif
