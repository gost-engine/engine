/*
 * GOST R 34.11-2012 for RISC-V without V: the compression function of
 * gosthash2012.c (g_tables(), the portable code of gosthash2012_ref.h)
 * compiled with Zba and Zbb (see riscv64.cmake); the table lookups index
 * with sh3add, about 5% fewer instructions.
 * This file is distributed under the same license as OpenSSL
 */
#include "gosthash2012.h"
#include "gost_zbb.h"

#ifdef GOST_RISCV64_ZBB

void gosthash2012_g_zbb(union uint512_u *h, const union uint512_u *N,
                        const union uint512_u *m)
{
    union uint512_u Ki, data;
    unsigned int i;

    XLPS(h, N, (&data));

    /* Starting E() */
    Ki = data;
    XLPS((&Ki), ((const union uint512_u *)&m[0]), (&data));

    for (i = 0; i < 11; i++)
        ROUND(i, (&Ki), (&data));

    XLPS((&Ki), (&C[11]), (&Ki));
    X((&Ki), (&data), (&data));
    /* E() done */

    X((&data), h, (&data));
    X((&data), m, h);
}

#endif                          /* GOST_RISCV64_ZBB */
