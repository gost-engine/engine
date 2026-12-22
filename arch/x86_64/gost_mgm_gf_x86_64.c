/*
 * Sums of products in GF(2^128) and GF(2^64) for MGM on x86-64 (see
 * gost_mgm_gf.c):
 *  - PCLMULQDQ, one block per 128-bit register,
 *  - VPCLMULQDQ with AVX2, two Kuznyechik or four Magma blocks per 256-bit
 *    register (CPUs with VPCLMULQDQ and without AVX-512),
 *  - VPCLMULQDQ with AVX-512, four Kuznyechik or eight Magma blocks per
 *    512-bit register.
 * This file is distributed under the same license as OpenSSL
 */
#include <string.h>
#include "gost_mgm_gf_hw.h"
#include "gost_cpucap.h"
#include "gost_simd_wipe.h"

/*
 * The code is built when the compiler supports per-function target
 * attributes and is selected at run time. Define GOST_MGM_NO_CLMUL to
 * disable it, GOST_MGM_NO_AVX2 and GOST_MGM_NO_AVX512 to leave out the
 * 256-bit and the 512-bit VPCLMULQDQ code.
 */
#if !defined(GOST_MGM_NO_CLMUL) \
  && (defined(__clang__) || defined(_MSC_VER) \
      || (defined(__GNUC__) && (__GNUC__ > 4 || (__GNUC__ == 4 && __GNUC_MINOR__ >= 9))))
# define GOST_MGM_CLMUL
/* VPCLMULQDQ: GCC 8 or higher */
# if defined(__clang__) || defined(_MSC_VER) || (defined(__GNUC__) && __GNUC__ >= 8)
#  if !defined(GOST_MGM_NO_AVX2)
#   define GOST_MGM_AVX2
#  endif
#  if !defined(GOST_MGM_NO_AVX512)
#   define GOST_MGM_AVX512
#  endif
# endif
#endif

#if defined(GOST_MGM_CLMUL)
# include <immintrin.h>
# if defined(_MSC_VER) && !defined(__clang__)
#  include <intrin.h>
#  define GOST_MGM_PCLMUL_TARGET
#  define GOST_MGM_AVX2_TARGET
#  define GOST_MGM_AVX512_TARGET
# else
#  define GOST_MGM_PCLMUL_TARGET __attribute__((target("pclmul,ssse3")))
#  define GOST_MGM_AVX2_TARGET \
    __attribute__((target("avx2,vpclmulqdq,pclmul")))
#  define GOST_MGM_AVX512_TARGET \
    __attribute__((target("avx512f,avx512bw,vpclmulqdq,pclmul")))
# endif
#endif

#if defined(GOST_MGM_CLMUL)
static uint64_t gost_mgm_load64(const unsigned char *p)
{
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)
        | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)
        | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)
        | ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

static int gost_mgm_pclmul_supported(void)
{
    return GOST_CPUCAP_HAS(GOST_CPUCAP_X86_PCLMUL |
                           GOST_CPUCAP_X86_SSSE3);
}

static __m128i gost_mgm_loadu128(const unsigned char *p)
{
# if defined(_MSC_VER) && !defined(__clang__)
    return _mm_loadu_si128((const __m128i *)p);
# else
    __m128i v;

    memcpy(&v, p, sizeof(v));
    return v;
# endif
}

static void gost_mgm_store128(uint64_t *d, __m128i v)
{
    memcpy(d, &v, sizeof(v));
}

GOST_MGM_PCLMUL_TARGET
static GOST_SIMD_WIPE void gost_mgm_sum128_pclmul(uint64_t *d, const unsigned char *h,
                                   const unsigned char *x, size_t blocks)
{
    const __m128i bswap = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7,
                                       8, 9, 10, 11, 12, 13, 14, 15);
    __m128i lo = _mm_setzero_si128(), hi = lo, mid = lo;
    uint64_t t[2];

    for (; blocks; blocks--, h += 16, x += 16) {
        __m128i a = _mm_shuffle_epi8(gost_mgm_loadu128(h), bswap);
        __m128i b = _mm_shuffle_epi8(gost_mgm_loadu128(x), bswap);

        lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(a, b, 0x00));
        hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(a, b, 0x11));
        mid = _mm_xor_si128(mid, _mm_xor_si128(_mm_clmulepi64_si128(a, b, 0x01),
                                               _mm_clmulepi64_si128(a, b, 0x10)));
    }
    lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
    hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
    gost_mgm_store128(t, lo);
    d[0] ^= t[0];
    d[1] ^= t[1];
    gost_mgm_store128(t, hi);
    d[2] ^= t[0];
    d[3] ^= t[1];
}

GOST_MGM_PCLMUL_TARGET
static GOST_SIMD_WIPE void gost_mgm_sum64_pclmul(uint64_t *d, const unsigned char *h,
                                  const unsigned char *x, size_t blocks)
{
    const __m128i bswap = _mm_set_epi8(8, 9, 10, 11, 12, 13, 14, 15,
                                       0, 1, 2, 3, 4, 5, 6, 7);
    __m128i acc = _mm_setzero_si128();
    uint64_t t[2];

    for (; blocks >= 2; blocks -= 2, h += 16, x += 16) {
        __m128i a = _mm_shuffle_epi8(gost_mgm_loadu128(h), bswap);
        __m128i b = _mm_shuffle_epi8(gost_mgm_loadu128(x), bswap);

        acc = _mm_xor_si128(acc, _mm_xor_si128(_mm_clmulepi64_si128(a, b, 0x00),
                                               _mm_clmulepi64_si128(a, b, 0x11)));
    }
    if (blocks) {
        __m128i a = _mm_set_epi64x(0, (long long)gost_mgm_load64(h));
        __m128i b = _mm_set_epi64x(0, (long long)gost_mgm_load64(x));

        acc = _mm_xor_si128(acc, _mm_clmulepi64_si128(a, b, 0x00));
    }
    gost_mgm_store128(t, acc);
    d[0] ^= t[0];
    d[1] ^= t[1];
}

# if defined(GOST_MGM_AVX2)

static int gost_mgm_avx2_supported(void)
{
    return GOST_CPUCAP_HAS(GOST_CPUCAP_X86_AVX2 |
                           GOST_CPUCAP_X86_VPCLMULQDQ);
}

/* Sum of the two 128-bit lanes */
GOST_MGM_AVX2_TARGET
static __m128i gost_mgm_fold256(__m256i v)
{
    return _mm_xor_si128(_mm256_castsi256_si128(v), _mm256_extracti128_si256(v, 1));
}

/* The first n (0..3) 64-bit words, the rest zero */
GOST_MGM_AVX2_TARGET
static __m256i gost_mgm_loadn256(const unsigned char *p, size_t n)
{
    const __m256i idx = _mm256_set_epi64x(3, 2, 1, 0);
    __m256i m = _mm256_cmpgt_epi64(_mm256_set1_epi64x((long long)n), idx);

    return _mm256_maskload_epi64((const long long *)p, m);
}

GOST_MGM_AVX2_TARGET
static GOST_SIMD_WIPE void gost_mgm_sum128_avx2(uint64_t *d, const unsigned char *h,
                                 const unsigned char *x, size_t blocks)
{
    const __m256i bswap =
        _mm256_broadcastsi128_si256(_mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7,
                                                 8, 9, 10, 11, 12, 13, 14, 15));
    __m256i lo = _mm256_setzero_si256(), hi = lo, mid = lo;
    __m128i l, m, u;
    uint64_t t[2];

    while (blocks) {
        __m256i a, b;

        if (blocks >= 2) {
            a = _mm256_loadu_si256((const __m256i *)h);
            b = _mm256_loadu_si256((const __m256i *)x);
            h += 32;
            x += 32;
            blocks -= 2;
        } else {
            a = gost_mgm_loadn256(h, 2);
            b = gost_mgm_loadn256(x, 2);
            blocks = 0;
        }
        a = _mm256_shuffle_epi8(a, bswap);
        b = _mm256_shuffle_epi8(b, bswap);
        lo = _mm256_xor_si256(lo, _mm256_clmulepi64_epi128(a, b, 0x00));
        hi = _mm256_xor_si256(hi, _mm256_clmulepi64_epi128(a, b, 0x11));
        mid = _mm256_xor_si256(mid, _mm256_xor_si256(_mm256_clmulepi64_epi128(a, b, 0x01),
                                                     _mm256_clmulepi64_epi128(a, b, 0x10)));
    }
    l = gost_mgm_fold256(lo);
    m = gost_mgm_fold256(mid);
    u = gost_mgm_fold256(hi);
    l = _mm_xor_si128(l, _mm_slli_si128(m, 8));
    u = _mm_xor_si128(u, _mm_srli_si128(m, 8));
    gost_mgm_store128(t, l);
    d[0] ^= t[0];
    d[1] ^= t[1];
    gost_mgm_store128(t, u);
    d[2] ^= t[0];
    d[3] ^= t[1];
}

GOST_MGM_AVX2_TARGET
static GOST_SIMD_WIPE void gost_mgm_sum64_avx2(uint64_t *d, const unsigned char *h,
                                const unsigned char *x, size_t blocks)
{
    const __m256i bswap =
        _mm256_broadcastsi128_si256(_mm_set_epi8(8, 9, 10, 11, 12, 13, 14, 15,
                                                 0, 1, 2, 3, 4, 5, 6, 7));
    __m256i acc0 = _mm256_setzero_si256(), acc1 = acc0;
    uint64_t t[2];

    while (blocks) {
        __m256i a, b;

        if (blocks >= 4) {
            a = _mm256_loadu_si256((const __m256i *)h);
            b = _mm256_loadu_si256((const __m256i *)x);
            h += 32;
            x += 32;
            blocks -= 4;
        } else {
            a = gost_mgm_loadn256(h, blocks);
            b = gost_mgm_loadn256(x, blocks);
            blocks = 0;
        }
        a = _mm256_shuffle_epi8(a, bswap);
        b = _mm256_shuffle_epi8(b, bswap);
        acc0 = _mm256_xor_si256(acc0, _mm256_clmulepi64_epi128(a, b, 0x00));
        acc1 = _mm256_xor_si256(acc1, _mm256_clmulepi64_epi128(a, b, 0x11));
    }
    gost_mgm_store128(t, gost_mgm_fold256(_mm256_xor_si256(acc0, acc1)));
    d[0] ^= t[0];
    d[1] ^= t[1];
}

# endif

# if defined(GOST_MGM_AVX512)

static int gost_mgm_avx512_supported(void)
{
    return GOST_CPUCAP_HAS(GOST_CPUCAP_X86_AVX512F |
                           GOST_CPUCAP_X86_AVX512BW |
                           GOST_CPUCAP_X86_VPCLMULQDQ);
}

/* Sum of the four 128-bit lanes */
GOST_MGM_AVX512_TARGET
static __m128i gost_mgm_fold512(__m512i v)
{
    __m256i t = _mm256_xor_si256(_mm512_castsi512_si256(v),
                                 _mm512_extracti64x4_epi64(v, 1));

    return _mm_xor_si128(_mm256_castsi256_si128(t), _mm256_extracti128_si256(t, 1));
}

GOST_MGM_AVX512_TARGET
static GOST_SIMD_WIPE void gost_mgm_sum128_avx512(uint64_t *d, const unsigned char *h,
                                   const unsigned char *x, size_t blocks)
{
    const __m512i bswap =
        _mm512_broadcast_i32x4(_mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7,
                                            8, 9, 10, 11, 12, 13, 14, 15));
    __m512i lo = _mm512_setzero_si512(), hi = lo, mid = lo;
    __m128i l, m, u;
    uint64_t t[2];

    while (blocks) {
        __m512i a, b;

        if (blocks >= 4) {
            a = _mm512_loadu_si512((const void *)h);
            b = _mm512_loadu_si512((const void *)x);
            h += 64;
            x += 64;
            blocks -= 4;
        } else {
            __mmask8 k = (__mmask8)((1U << (2 * blocks)) - 1);

            a = _mm512_maskz_loadu_epi64(k, (const void *)h);
            b = _mm512_maskz_loadu_epi64(k, (const void *)x);
            blocks = 0;
        }
        a = _mm512_shuffle_epi8(a, bswap);
        b = _mm512_shuffle_epi8(b, bswap);
        lo = _mm512_xor_si512(lo, _mm512_clmulepi64_epi128(a, b, 0x00));
        hi = _mm512_xor_si512(hi, _mm512_clmulepi64_epi128(a, b, 0x11));
        mid = _mm512_ternarylogic_epi64(mid, _mm512_clmulepi64_epi128(a, b, 0x01),
                                        _mm512_clmulepi64_epi128(a, b, 0x10), 0x96);
    }
    l = gost_mgm_fold512(lo);
    m = gost_mgm_fold512(mid);
    u = gost_mgm_fold512(hi);
    l = _mm_xor_si128(l, _mm_slli_si128(m, 8));
    u = _mm_xor_si128(u, _mm_srli_si128(m, 8));
    gost_mgm_store128(t, l);
    d[0] ^= t[0];
    d[1] ^= t[1];
    gost_mgm_store128(t, u);
    d[2] ^= t[0];
    d[3] ^= t[1];
}

GOST_MGM_AVX512_TARGET
static GOST_SIMD_WIPE void gost_mgm_sum64_avx512(uint64_t *d, const unsigned char *h,
                                  const unsigned char *x, size_t blocks)
{
    const __m512i bswap =
        _mm512_broadcast_i32x4(_mm_set_epi8(8, 9, 10, 11, 12, 13, 14, 15,
                                            0, 1, 2, 3, 4, 5, 6, 7));
    __m512i acc0 = _mm512_setzero_si512(), acc1 = acc0;
    uint64_t t[2];

    while (blocks) {
        __m512i a, b;

        if (blocks >= 8) {
            a = _mm512_loadu_si512((const void *)h);
            b = _mm512_loadu_si512((const void *)x);
            h += 64;
            x += 64;
            blocks -= 8;
        } else {
            __mmask8 k = (__mmask8)((1U << blocks) - 1);

            a = _mm512_maskz_loadu_epi64(k, (const void *)h);
            b = _mm512_maskz_loadu_epi64(k, (const void *)x);
            blocks = 0;
        }
        a = _mm512_shuffle_epi8(a, bswap);
        b = _mm512_shuffle_epi8(b, bswap);
        acc0 = _mm512_xor_si512(acc0, _mm512_clmulepi64_epi128(a, b, 0x00));
        acc1 = _mm512_xor_si512(acc1, _mm512_clmulepi64_epi128(a, b, 0x11));
    }
    gost_mgm_store128(t, gost_mgm_fold512(_mm512_xor_si512(acc0, acc1)));
    d[0] ^= t[0];
    d[1] ^= t[1];
}

# endif

static const GOST_MGM_GF_HW gost_mgm_gf_hw_pclmul = {
    "pclmul", gost_mgm_sum128_pclmul, gost_mgm_sum64_pclmul
};

# if defined(GOST_MGM_AVX2)
/* 256-bit VPCLMULQDQ from 2 Kuznyechik or 4 Magma blocks */
static void gost_mgm_sum128_vpclmul256(uint64_t *d, const unsigned char *h,
                                       const unsigned char *x, size_t blocks)
{
    if (blocks >= 2)
        gost_mgm_sum128_avx2(d, h, x, blocks);
    else
        gost_mgm_sum128_pclmul(d, h, x, blocks);
}

static void gost_mgm_sum64_vpclmul256(uint64_t *d, const unsigned char *h,
                                      const unsigned char *x, size_t blocks)
{
    if (blocks >= 4)
        gost_mgm_sum64_avx2(d, h, x, blocks);
    else
        gost_mgm_sum64_pclmul(d, h, x, blocks);
}

static const GOST_MGM_GF_HW gost_mgm_gf_hw_avx2 = {
    "avx2", gost_mgm_sum128_vpclmul256, gost_mgm_sum64_vpclmul256
};
# endif

# if defined(GOST_MGM_AVX512)
/* VPCLMULQDQ from 4 Kuznyechik or 8 Magma blocks */
static void gost_mgm_sum128_x86_64(uint64_t *d, const unsigned char *h,
                                   const unsigned char *x, size_t blocks)
{
    if (blocks >= 4)
        gost_mgm_sum128_avx512(d, h, x, blocks);
    else
        gost_mgm_sum128_pclmul(d, h, x, blocks);
}

static void gost_mgm_sum64_x86_64(uint64_t *d, const unsigned char *h,
                                  const unsigned char *x, size_t blocks)
{
    if (blocks >= 8)
        gost_mgm_sum64_avx512(d, h, x, blocks);
    else
        gost_mgm_sum64_pclmul(d, h, x, blocks);
}

static const GOST_MGM_GF_HW gost_mgm_gf_hw_avx512 = {
    "avx512", gost_mgm_sum128_x86_64, gost_mgm_sum64_x86_64
};
# endif
#endif

const GOST_MGM_GF_HW *gost_mgm_gf_hw_x86_64(void)
{
#if defined(GOST_MGM_CLMUL)
    if (!gost_mgm_pclmul_supported())
        return NULL;
# if defined(GOST_MGM_AVX512)
    if (gost_mgm_avx512_supported())
        return &gost_mgm_gf_hw_avx512;
# endif
# if defined(GOST_MGM_AVX2)
    if (gost_mgm_avx2_supported())
        return &gost_mgm_gf_hw_avx2;
# endif
    return &gost_mgm_gf_hw_pclmul;
#else
    return NULL;
#endif
}
