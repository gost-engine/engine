/*
 * The table code of GOST 28147-89 / Magma and GOST R 34.11-2012 compiled
 * with the bit manipulation extensions Zba and Zbb (gost89_zbb.c,
 * gosthash2012_zbb.c, see riscv64.cmake): shifted index additions and the
 * rotation in one instruction. Used on CPUs with both and without V.
 * This file is distributed under the same license as OpenSSL
 */
#ifndef GOST_ZBB_H
# define GOST_ZBB_H

# include "gost_visibility.h"

# include <stddef.h>
# include "gost89.h"
# include "gost_riscv64.h"

# ifdef GOST_RISCV64_ZBB

/* the functions of GOST89_HW (gost89_hw.h), for any number of blocks */
GOST_INTERNAL void gost_enc_zbb(gost_ctx * c, const byte * in, byte * out,
                                size_t blocks);
GOST_INTERNAL void gost_dec_zbb(gost_ctx * c, const byte * in, byte * out,
                                size_t blocks);
GOST_INTERNAL void magma_enc_zbb(gost_ctx * c, const byte * in, byte * out,
                                 size_t blocks);
GOST_INTERNAL void magma_dec_zbb(gost_ctx * c, const byte * in, byte * out,
                                 size_t blocks);
GOST_INTERNAL void gost_dec_cbc_zbb(gost_ctx * c, byte * iv, const byte * in,
                                    byte * out, size_t blocks);
GOST_INTERNAL void magma_dec_cbc_zbb(gost_ctx * c, byte * iv,
                                     const byte * in, byte * out,
                                     size_t blocks);
GOST_INTERNAL void magma_ctr_zbb(gost_ctx * c, byte * iv, const byte * in,
                                 byte * out, size_t blocks, byte * buf);
GOST_INTERNAL void gost89_zbb_xor(byte * out, const byte * in,
                                  const byte * gamma, size_t len);

/* the functions of GOSTHASH2012_HW (gosthash2012_hw.h) */
union uint512_u;
GOST_INTERNAL void gosthash2012_g_zbb(union uint512_u *h,
                                      const union uint512_u *N,
                                      const union uint512_u *m);

# endif
#endif
