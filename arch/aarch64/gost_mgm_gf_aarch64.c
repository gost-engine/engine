/*
 * Sums of products in GF(2^128) and GF(2^64) for MGM on AArch64 (see
 * gost_mgm_gf.c):
 *  - PMULL/PMULL2, one Kuznyechik block or two Magma blocks per 128-bit
 *    register,
 *  - SVE2 PMULLB/PMULLT (gost_mgm_gf_sve2.c), VL / 16 Kuznyechik or
 *    VL / 8 Magma blocks per register.
 * The products are summed before the reduction, which gost_mgm_gf.c does.
 * This file is distributed under the same license as OpenSSL
 */
#include <string.h>
#include "gost_mgm_gf_hw.h"
#include "gost_cpucap.h"
#include "gost_simd_wipe.h"
#include "gost_aarch64.h"

#if defined(GOST_AARCH64_NEON) && !defined(GOST_MGM_NO_PMULL)
# define GOST_MGM_PMULL
#endif

#if defined(GOST_MGM_PMULL)
# include <arm_neon.h>

static uint64_t gost_mgm_load64(const unsigned char *p)
{
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)
        | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)
        | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)
        | ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

/* 64 x 64 -> 128-bit carry-less products of lanes 0 and of lanes 1 */
GOST_AARCH64_PMULL_TARGET
static inline uint64x2_t gost_mgm_pmull_lo(uint64x2_t a, uint64x2_t b)
{
    return vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(a, 0),
                                            (poly64_t)vgetq_lane_u64(b, 0)));
}

GOST_AARCH64_PMULL_TARGET
static inline uint64x2_t gost_mgm_pmull_hi(uint64x2_t a, uint64x2_t b)
{
    return vreinterpretq_u64_p128(vmull_high_p64(vreinterpretq_p64_u64(a),
                                                 vreinterpretq_p64_u64(b)));
}

/*
 * A big-endian element: bytes reversed in each 64-bit lane, so lane 0
 * holds the high half (bytes 0..7) and lane 1 the low half
 */
static inline uint64x2_t gost_mgm_load_be(const unsigned char *p)
{
    return vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p)));
}

GOST_AARCH64_PMULL_TARGET
static GOST_SIMD_WIPE void gost_mgm_sum128_pmull(uint64_t *d, const unsigned char *h,
                                                 const unsigned char *x, size_t blocks)
{
    const uint64x2_t zero = vdupq_n_u64(0);
    uint64x2_t lo = zero, hi = zero, mid = zero;

    for (; blocks; blocks--, h += 16, x += 16) {
        uint64x2_t a = gost_mgm_load_be(h);
        uint64x2_t b = gost_mgm_load_be(x);
        uint64x2_t bs = vextq_u64(b, b, 1);

        hi = veorq_u64(hi, gost_mgm_pmull_lo(a, b));
        lo = veorq_u64(lo, gost_mgm_pmull_hi(a, b));
        mid = veorq_u64(mid, veorq_u64(gost_mgm_pmull_lo(a, bs),
                                       gost_mgm_pmull_hi(a, bs)));
    }
    lo = veorq_u64(lo, vextq_u64(zero, mid, 1));
    hi = veorq_u64(hi, vextq_u64(mid, zero, 1));
    d[0] ^= vgetq_lane_u64(lo, 0);
    d[1] ^= vgetq_lane_u64(lo, 1);
    d[2] ^= vgetq_lane_u64(hi, 0);
    d[3] ^= vgetq_lane_u64(hi, 1);
}

GOST_AARCH64_PMULL_TARGET
static GOST_SIMD_WIPE void gost_mgm_sum64_pmull(uint64_t *d, const unsigned char *h,
                                                const unsigned char *x, size_t blocks)
{
    uint64x2_t acc = vdupq_n_u64(0);

    for (; blocks >= 2; blocks -= 2, h += 16, x += 16) {
        uint64x2_t a = gost_mgm_load_be(h);
        uint64x2_t b = gost_mgm_load_be(x);

        acc = veorq_u64(acc, veorq_u64(gost_mgm_pmull_lo(a, b),
                                       gost_mgm_pmull_hi(a, b)));
    }
    if (blocks) {
        uint64x2_t a = vdupq_n_u64(gost_mgm_load64(h));
        uint64x2_t b = vdupq_n_u64(gost_mgm_load64(x));

        acc = veorq_u64(acc, gost_mgm_pmull_lo(a, b));
    }
    d[0] ^= vgetq_lane_u64(acc, 0);
    d[1] ^= vgetq_lane_u64(acc, 1);
}

static const GOST_MGM_GF_HW gost_mgm_gf_hw_pmull = {
    "pmull", gost_mgm_sum128_pmull, gost_mgm_sum64_pmull
};

# if defined(GOST_AARCH64_SVE2)
static const GOST_MGM_GF_HW gost_mgm_gf_hw_sve2 = {
    "sve2", gost_mgm_sum128_sve2, gost_mgm_sum64_sve2
};
# endif
#endif

const GOST_MGM_GF_HW *gost_mgm_gf_hw_aarch64(void)
{
#if defined(GOST_MGM_PMULL)
# if defined(GOST_AARCH64_SVE2)
    if (GOST_CPUCAP_HAS(GOST_CPUCAP_ARM_SVE2 | GOST_CPUCAP_ARM_SVE2_PMULL))
        return &gost_mgm_gf_hw_sve2;
# endif
    if (GOST_CPUCAP_HAS(GOST_CPUCAP_ARM_NEON | GOST_CPUCAP_ARM_PMULL))
        return &gost_mgm_gf_hw_pmull;
#endif
    return NULL;
}
