/*
 * The IFMA multiply-adds of gost_ec_ifma.h (VPMADD52LUQ and VPMADD52HUQ on
 * 256-bit registers) with double-precision FMA and AVX2, with the same
 * results, for CPUs without IFMA (GOST_EC_FMA, ecp_fma_id_*.c).
 * This file is distributed under the same license as OpenSSL
 *
 * For a, b below 2^52 (the low 52 bits of the lanes) as doubles:
 *     h = fma(a, b, 2^104), rounded toward zero
 *       = 2^104 + (ab >> 52) 2^52          (in [2^104, 2^105), steps of 2^52)
 *     l = fma(a, b, 2^104 + 2^52 - h)
 *       = 2^52 + (ab mod 2^52)             (an integer below 2^53: exact)
 * so ab >> 52 and ab mod 2^52 are the bits of h and l minus those of 2^104
 * and 2^52. IEEE 754 FMA rounds once, only h is rounded. The values are
 * integers, never subnormal, infinite or NaN, so the time taken does not
 * depend on them.
 *
 * Safeguards:
 *  - the rounding mode: gost_ec_fma_enter() sets rounding toward zero with
 *    all exceptions masked, gost_ec_fma_leave() restores the caller's MXCSR
 *    (mode, masks and flags). They are called around functions that are not
 *    inlined (GEI_ENTRY), so the compiler cannot move the arithmetic out of
 *    them;
 *  - optimizations that change values (l simplified algebraically to 2^52,
 *    which no compiler does today): with GCC this code is not built with
 *    -ffast-math, -fassociative-math or -freciprocal-math
 *    (gost_ec_ifma_cpu.h), with clang it is compiled with
 *    float_control(precise) whatever the options;
 *  - the hardware or an emulator: gost_ec_fma_ok() (gost_ecp_hw_x86_64.c)
 *    checks known products once before the code is used.
 */
#ifndef GOST_EC_FMA_H
# define GOST_EC_FMA_H

# include <immintrin.h>

# define GOST_EC_FMA_TARGET __attribute__((target("avx2,fma")))
# define GOST_EC_FMA_INLINE static inline __attribute__((always_inline))
# if defined(__clang__)
#  define GOST_EC_FMA_NOINLINE __attribute__((noinline))
# else
#  define GOST_EC_FMA_NOINLINE __attribute__((noinline, noipa))
# endif

/* MXCSR: rounding toward zero (RC = 11), all exceptions masked */
# define GOST_EC_FMA_MXCSR (0x6000U | 0x1f80U)

/* returns the MXCSR to restore */
static inline unsigned int gost_ec_fma_enter(void)
{
    unsigned int csr = _mm_getcsr();

    _mm_setcsr(csr | GOST_EC_FMA_MXCSR);
    return csr;
}

static inline void gost_ec_fma_leave(unsigned int csr)
{
    _mm_setcsr(csr);
}

# if defined(__clang__)
#  pragma float_control(precise, on, push)
# endif

/* bits of 2^52 and 2^104, 2^52 - 1 */
# define GOST_EC_FMA_B52 0x4330000000000000LL
# define GOST_EC_FMA_B104 0x4670000000000000LL
# define GOST_EC_FMA_M52 0xFFFFFFFFFFFFFLL

/* the low 52 bits of the lanes of x as doubles: (2^52 + x) - 2^52 */
GOST_EC_FMA_TARGET GOST_EC_FMA_INLINE __m256d gost_ec_fma_cvt(__m256i x)
{
    x = _mm256_and_si256(x, _mm256_set1_epi64x(GOST_EC_FMA_M52));
    x = _mm256_or_si256(x, _mm256_set1_epi64x(GOST_EC_FMA_B52));
    return _mm256_sub_pd(_mm256_castsi256_pd(x), _mm256_set1_pd(0x1p52));
}

/* acc + (ab >> 52), as VPMADD52HUQ */
GOST_EC_FMA_TARGET GOST_EC_FMA_INLINE
__m256i gost_ec_fma_madd52hi(__m256i acc, __m256i a, __m256i b)
{
    __m256d h = _mm256_fmadd_pd(gost_ec_fma_cvt(a), gost_ec_fma_cvt(b),
                                _mm256_set1_pd(0x1p104));

    return _mm256_add_epi64(acc,
        _mm256_sub_epi64(_mm256_castpd_si256(h),
                         _mm256_set1_epi64x(GOST_EC_FMA_B104)));
}

/* acc + (ab mod 2^52), as VPMADD52LUQ */
GOST_EC_FMA_TARGET GOST_EC_FMA_INLINE
__m256i gost_ec_fma_madd52lo(__m256i acc, __m256i a, __m256i b)
{
    __m256d fa = gost_ec_fma_cvt(a), fb = gost_ec_fma_cvt(b);
    __m256d h = _mm256_fmadd_pd(fa, fb, _mm256_set1_pd(0x1p104));
    __m256d t = _mm256_sub_pd(_mm256_set1_pd(0x1p104 + 0x1p52), h);
    __m256d l = _mm256_fmadd_pd(fa, fb, t);

    return _mm256_add_epi64(acc,
        _mm256_sub_epi64(_mm256_castpd_si256(l),
                         _mm256_set1_epi64x(GOST_EC_FMA_B52)));
}

# if defined(__clang__)
#  pragma float_control(pop)
# endif

#endif
