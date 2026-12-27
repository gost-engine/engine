/*
 * Architecture-specific GOST R 34.11-2012 code: the generic code
 * (gosthash2012.c) calls it through the table of gosthash2012_hw(),
 * arch/<arch>/ implements it.
 *
 * This file is distributed under the same license as OpenSSL.
 */

#ifndef GOSTHASH2012_HW_H
# define GOSTHASH2012_HW_H

# include "gost_visibility.h"

# include <stddef.h>

/* gosthash2012.h (without an include guard) defines it */
union uint512_u;

typedef struct gosthash2012_hw_st {
    /* the implementation, for diagnostics and tests */
    const char *name;
    /* the compression function g_N(h, m) */
    void (*g) (union uint512_u *h, const union uint512_u *N,
               const union uint512_u *m);
    /* g() of two independent states, NULL if not faster than g() twice */
    void (*g2) (union uint512_u *h0, const union uint512_u *N0,
                const union uint512_u *m0, union uint512_u *h1,
                const union uint512_u *N1, const union uint512_u *m1);
    /* g() of four independent states, NULL if g2() is as fast */
    void (*g4) (union uint512_u *const h[4], const union uint512_u *const N[4],
                const union uint512_u *const m[4]);
} GOSTHASH2012_HW;

/* The code for this CPU, NULL if there is none (the generic code only) */
GOST_INTERNAL const GOSTHASH2012_HW *gosthash2012_hw(void);

/* Implementations, see gost_cpucap.h */
# if defined(GOST_HW_X86_64)
GOST_INTERNAL const GOSTHASH2012_HW *gosthash2012_hw_x86_64(void);
# endif
# if defined(GOST_HW_RISCV64)
GOST_INTERNAL const GOSTHASH2012_HW *gosthash2012_hw_riscv64(void);
# endif

#endif                          /* GOSTHASH2012_HW_H */
