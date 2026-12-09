/**********************************************************************
 *                     gost_value_barrier.h                           *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *   Value barriers for constant-time code, as in fiat-crypto and     *
 *   OpenSSL: an empty asm statement hides a value from the           *
 *   optimizers, so that a selection or a conditional add with a mask *
 *   computed from secret data is not turned into a branch (clang     *
 *   does that). It emits no instruction. Without GCC-style asm, a    *
 *   volatile copy.                                                   *
 **********************************************************************/
#ifndef GOST_VALUE_BARRIER_H
# define GOST_VALUE_BARRIER_H

# include <stdint.h>

# if defined(__GNUC__) || defined(__clang__)
#  define GOST_VALUE_BARRIER(type, name)                \
static inline type name(type a)                        \
{                                                      \
    __asm__("" : "+r"(a));                             \
    return a;                                          \
}
# else
#  define GOST_VALUE_BARRIER(type, name)                \
static inline type name(type a)                        \
{                                                      \
    volatile type v = a;                               \
                                                       \
    return v;                                          \
}
# endif

GOST_VALUE_BARRIER(uint64_t, gost_value_barrier_u64)
GOST_VALUE_BARRIER(int64_t, gost_value_barrier_i64)
GOST_VALUE_BARRIER(int, gost_value_barrier_int)

#endif
