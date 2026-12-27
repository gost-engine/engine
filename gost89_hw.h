/**********************************************************************
 *                          gost89_hw.h                               *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *   Architecture-specific GOST 28147-89 / Magma code for several     *
 *   blocks at once, as PROV_CIPHER_HW in OpenSSL: the generic code   *
 *   (gost89.c, gost_crypt.c, gosthash.c) calls it through the table  *
 *   of gost89_hw(), arch/<arch>/ implements it.                      *
 **********************************************************************/
#ifndef GOST89_HW_H
# define GOST89_HW_H

# include "gost_visibility.h"

# include <stddef.h>
# include "gost89.h"

/* Blocks the generic CFB and CNT code passes at once (key meshing period) */
# define GOST89_HW_MODE_BLOCKS (1024 / 8)

typedef struct gost89_hw_st {
    /* the implementation, for diagnostics and tests ("avx2", ...) */
    const char *name;
    /* the shortest input (blocks) the functions below are used for */
    size_t min_blocks;
    /*
     * ECB, gost_* in GOST 28147-89 byte order (gostcrypt()), magma_* in
     * GOST R 34.12-2015 byte order (magmacrypt()); in and out may be the
     * same buffer
     */
    void (*gost_enc) (gost_ctx * c, const byte * in, byte * out,
                      size_t blocks);
    void (*gost_dec) (gost_ctx * c, const byte * in, byte * out,
                      size_t blocks);
    void (*magma_enc) (gost_ctx * c, const byte * in, byte * out,
                       size_t blocks);
    void (*magma_dec) (gost_ctx * c, const byte * in, byte * out,
                       size_t blocks);
    /* CBC decryption, iv (8 bytes) is updated to the last ciphertext block */
    void (*gost_dec_cbc) (gost_ctx * c, byte * iv, const byte * in,
                          byte * out, size_t blocks);
    void (*magma_dec_cbc) (gost_ctx * c, byte * iv, const byte * in,
                           byte * out, size_t blocks);
    /*
     * Magma CTR with the 64-bit big-endian counter iv, advanced by blocks;
     * the last keystream block is stored to buf if it is not NULL
     */
    void (*magma_ctr) (gost_ctx * c, byte * iv, const byte * in, byte * out,
                       size_t blocks, byte * buf);
    /* out = in ^ gamma for len bytes, out may be the same buffer as in */
    void (*xor_bytes) (byte * out, const byte * in, const byte * gamma,
                       size_t len);
    /* gost_enc4_with_keys() for any input, NULL for the generic code */
    void (*enc4) (gost_ctx * c, const byte * keys, const byte * in,
                  byte * out);
    /*
     * Magma CTR for len bytes, the last block may be partial: as magma_ctr
     * for (len + 7) / 8 blocks, the keystream of the last (partial) block
     * is stored to buf if it is not NULL. The partial block is processed
     * with the others instead of by the table code. NULL if not available.
     */
    void (*magma_ctr_bytes) (gost_ctx * c, byte * iv, const byte * in,
                             byte * out, size_t len, byte * buf);
} GOST89_HW;

/* The code for this CPU, NULL if there is none (the generic code only) */
GOST_INTERNAL const GOST89_HW *gost89_hw(void);

/* Implementations, see gost_cpucap.h */
# if defined(GOST_HW_X86_64)
GOST_INTERNAL const GOST89_HW *gost89_hw_x86_64(void);
# endif
# if defined(GOST_HW_AARCH64)
GOST_INTERNAL const GOST89_HW *gost89_hw_aarch64(void);
# endif
# if defined(GOST_HW_RISCV64)
GOST_INTERNAL const GOST89_HW *gost89_hw_riscv64(void);
# endif

#endif
