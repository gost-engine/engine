/*
 * Sums of products in GF(2^128) and GF(2^64) for MGM with SVE2
 * (FEAT_SVE_PMULL128), any vector length: PMULLB/PMULLT multiply the
 * even/odd 64-bit lanes into 128-bit products. Kuznyechik: a 128-bit
 * segment holds one element (its high half in the even lane), Magma: a
 * 64-bit lane holds one element. The tail is loaded with a predicate.
 * Compiled with SVE2 enabled (aarch64.cmake), called only on CPUs with it.
 * This file is distributed under the same license as OpenSSL
 */
#include "gost_aarch64.h"
#include "gost_simd_wipe.h"

#if defined(GOST_AARCH64_SVE2)
# include <arm_sve.h>

/* XOR of the even and of the odd 64-bit lanes into d[0], d[1] */
static void gost_mgm_sve2_fold(uint64_t *d, svuint64_t v)
{
    uint64_t t[32];
    size_t i, n = (size_t)svcntd();

    svst1_u64(svptrue_b64(), t, v);
    for (i = 0; i < n; i += 2) {
        d[0] ^= t[i];
        d[1] ^= t[i + 1];
    }
}

/* lanes first to n - 1 (64-bit) as big-endian numbers, the rest zero */
static inline svuint64_t gost_mgm_sve2_load(const unsigned char *p,
                                            uint64_t first, uint64_t n)
{
    svbool_t pg = svwhilelt_b8_u64(8 * first, 8 * n);

    return svrevb_u64_x(svptrue_b64(),
                        svreinterpret_u64_u8(svld1_u8(pg, p + 8 * first)));
}

GOST_SIMD_WIPE void gost_mgm_sum128_sve2(uint64_t *d, const unsigned char *h,
                                         const unsigned char *x, size_t blocks)
{
    svuint64_t lo = svdup_n_u64(0), hi = lo, mid = lo;
    uint64_t i, n = (uint64_t)blocks * 2, step = svcntd();
    uint64_t t[4] = { 0, 0, 0, 0 };

    for (i = 0; i < n; i += step) {
        svuint64_t a, b;

        a = gost_mgm_sve2_load(h, i, n);
        b = gost_mgm_sve2_load(x, i, n);
        /* even lanes: high halves, odd lanes: low halves */
        hi = sveor_u64_x(svptrue_b64(), hi, svpmullb_pair_u64(a, b));
        lo = sveor_u64_x(svptrue_b64(), lo, svpmullt_pair_u64(a, b));
        /* high * low and low * high: the odd lanes moved down by one */
        mid = sveor3_u64(mid, svpmullb_pair_u64(a, svext_u64(b, b, 1)),
                         svpmullb_pair_u64(svext_u64(a, a, 1), b));
    }
    gost_mgm_sve2_fold(t, lo);
    gost_mgm_sve2_fold(t + 2, hi);
    {
        uint64_t m[2] = { 0, 0 };

        gost_mgm_sve2_fold(m, mid);
        t[1] ^= m[0];
        t[2] ^= m[1];
    }
    d[0] ^= t[0];
    d[1] ^= t[1];
    d[2] ^= t[2];
    d[3] ^= t[3];
}

GOST_SIMD_WIPE void gost_mgm_sum64_sve2(uint64_t *d, const unsigned char *h,
                                        const unsigned char *x, size_t blocks)
{
    svuint64_t acc = svdup_n_u64(0);
    uint64_t i, n = (uint64_t)blocks, step = svcntd();

    for (i = 0; i < n; i += step) {
        svuint64_t a = gost_mgm_sve2_load(h, i, n);
        svuint64_t b = gost_mgm_sve2_load(x, i, n);

        acc = sveor3_u64(acc, svpmullb_pair_u64(a, b), svpmullt_pair_u64(a, b));
    }
    gost_mgm_sve2_fold(d, acc);
}

#endif
