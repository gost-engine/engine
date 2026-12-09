/**********************************************************************
 *                          gosthash_hw.h                             *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *   Architecture-specific GOST R 34.11-94 code (see gost89_hw.h)     *
 **********************************************************************/
#ifndef GOSTHASH_HW_H
# define GOSTHASH_HW_H

# include "gost_visibility.h"

# include <stddef.h>
# include "gost89.h"

/*
 * The output transform psi^61(H ^ psi(M ^ psi^12(S))) as masks of the 16-bit
 * input words, see gosthash.c
 */
GOST_INTERNAL extern const unsigned long long gost_hash_psi[3][16][4];

typedef struct gosthash_hw_st {
    /* the implementation, for diagnostics and tests */
    const char *name;
    /* H = psi^61(H ^ psi(M ^ psi^12(S))), 32-byte H, M, S */
    void (*psi_transform) (byte * H, const byte * M, const byte * S);
} GOSTHASH_HW;

/* The code for this CPU, NULL if there is none */
GOST_INTERNAL const GOSTHASH_HW *gosthash_hw(void);

# if defined(GOST_HW_X86_64)
GOST_INTERNAL const GOSTHASH_HW *gosthash_hw_x86_64(void);
# endif

#endif
