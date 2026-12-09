/*
 * Which forms of the scalar multiplication of ecp_ifma_id_*.c are built:
 * x86-64, a compiler with the intrinsics, the 64-bit fiat code of
 * ecp_id_*.c (__SIZEOF_INT128__). The CPU selects one at run time.
 *  GOST_EC_IFMA        any of them (the code of gost_ec_ifma*.h)
 *  GOST_EC_AVX512IFMA  AVX-512 IFMA (AVX-512F, VL and IFMA), ecp_ifma_id_*.c
 *  GOST_EC_AVXIFMA     AVX-IFMA: the VEX forms of IFMA with AVX2, for CPUs
 *                      without AVX-512, ecp_avxifma_id_*.c
 *  GOST_EC_FMA         the IFMA multiply-adds done with double-precision FMA
 *                      and AVX2, for CPUs without IFMA, ecp_fma_id_*.c
 *                      (gost_ec_fma.h); with GCC not with the options that
 *                      let it change floating-point results (it announces
 *                      them), with clang from 11 on (float_control)
 * Define GOST_EC_NO_IFMA to disable all of them, GOST_EC_NO_AVX512IFMA,
 * GOST_EC_NO_AVXIFMA or GOST_EC_NO_FMA for one.
 * This file is distributed under the same license as OpenSSL
 */
#ifndef GOST_EC_IFMA_CPU_H
# define GOST_EC_IFMA_CPU_H

# include "gost_visibility.h"

# if !defined(GOST_EC_NO_IFMA) && defined(__x86_64__) \
  && defined(__SIZEOF_INT128__) && !defined(PEDANTIC) \
  && (defined(__clang__) && __clang_major__ >= 7 \
      || !defined(__clang__) && defined(__GNUC__) && __GNUC__ >= 8)
#  if !defined(GOST_EC_NO_AVX512IFMA)
#   define GOST_EC_AVX512IFMA
#  endif
#  if !defined(GOST_EC_NO_AVXIFMA) \
    && (defined(__clang__) && __clang_major__ >= 16 \
        || !defined(__clang__) && __GNUC__ >= 13)
#   define GOST_EC_AVXIFMA
#  endif
#  if !defined(GOST_EC_NO_FMA) && !defined(__FAST_MATH__) \
    && !defined(__ASSOCIATIVE_MATH__) && !defined(__RECIPROCAL_MATH__) \
    && (!defined(__clang__) || __clang_major__ >= 11)
#   define GOST_EC_FMA
#  endif
#  if defined(GOST_EC_AVX512IFMA) || defined(GOST_EC_AVXIFMA) \
    || defined(GOST_EC_FMA)
#   define GOST_EC_IFMA
#  endif
# endif

/* the CPU features (gost_cpucap.h) each of them needs */
# define GOST_EC_AVX512IFMA_CPUCAP \
    (GOST_CPUCAP_X86_AVX2 | GOST_CPUCAP_X86_AVX512F \
     | GOST_CPUCAP_X86_AVX512VL | GOST_CPUCAP_X86_AVX512IFMA)
# define GOST_EC_AVXIFMA_CPUCAP \
    (GOST_CPUCAP_X86_AVX2 | GOST_CPUCAP_X86_AVXIFMA)
# define GOST_EC_FMA_CPUCAP \
    (GOST_CPUCAP_X86_AVX2 | GOST_CPUCAP_X86_FMA)

# if defined(GOST_EC_FMA)
/* 1 if the FMA form gives exact results here (gost_ecp_hw_x86_64.c) */
GOST_INTERNAL int gost_ec_fma_ok(void);
# endif

#endif
