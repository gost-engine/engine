/*
 * RVV (RISC-V vector) implementation of GOST 28147-89 and Magma (GOST R
 * 34.12-2015) block ciphers, VLEN / 8 * LMUL blocks at once (at most 256)
 * This file is distributed under the same license as OpenSSL
 */
#ifndef GOST89_RVV_H
# define GOST89_RVV_H

# include "gost_visibility.h"

# include <stddef.h>
# include "gost89.h"
# include "gost_riscv64.h"

/* Do not use the vector code for shorter inputs */
# define GOST89_RVV_MIN_BLOCKS 4

# ifdef GOST_RISCV64_RVV

/*
 * ECB, gost_* in GOST 28147-89 byte order (gostcrypt), magma_* in GOST R
 * 34.12-2015 byte order (magmacrypt); in and out may be the same buffer
 */
GOST_INTERNAL void gost_enc_rvv(gost_ctx * c, const byte * in, byte * out,
                                size_t blocks);
GOST_INTERNAL void gost_dec_rvv(gost_ctx * c, const byte * in, byte * out,
                                size_t blocks);
GOST_INTERNAL void magma_enc_rvv(gost_ctx * c, const byte * in, byte * out,
                                 size_t blocks);
GOST_INTERNAL void magma_dec_rvv(gost_ctx * c, const byte * in, byte * out,
                                 size_t blocks);

/* CBC decryption, iv (8 bytes) is updated to the last ciphertext block */
GOST_INTERNAL void gost_dec_cbc_rvv(gost_ctx * c, byte * iv, const byte * in,
                                    byte * out, size_t blocks);
GOST_INTERNAL void magma_dec_cbc_rvv(gost_ctx * c, byte * iv,
                                     const byte * in, byte * out,
                                     size_t blocks);

/*
 * Magma CTR with the 64-bit big-endian counter iv, advanced by blocks; the
 * last keystream block is stored to buf (8 bytes) if it is not NULL
 */
GOST_INTERNAL void magma_ctr_rvv(gost_ctx * c, byte * iv, const byte * in,
                                 byte * out, size_t blocks, byte * buf);

/* out = in ^ gamma for len bytes, out may be the same buffer as in */
GOST_INTERNAL void gost89_rvv_xor(byte * out, const byte * in,
                                  const byte * gamma, size_t len);

# endif
#endif
