/*
 * Multiplication in GF(2^128) and GF(2^64) for MGM mode
 * (R 1323565.1.026-2019)
 * This file is distributed under the same license as OpenSSL
 *
 * MGM authenticates sum of H_i * C_i over all blocks, so products are
 * accumulated without reduction and the sum is reduced once.
 *
 * This is the portable constant-time code: carry-less products are computed
 * with integer multiplications of operands with holes (4 bits apart), so
 * carries never reach the bits used. Architecture-specific sums of products
 * (gost_mgm_gf_hw.h) replace gost_mgm_sum128_ct() and gost_mgm_sum64_ct().
 * Products of the high halves are obtained from products of bit-reversed
 * operands, since bit reversal is linear the reversed products are summed
 * too and converted once.
 */

#include <string.h>
#include "gost_mgm_gf.h"
#include "gost_mgm_gf_hw.h"
#include "gost_cpucap.h"
#include "gost_simd_wipe.h"

static uint64_t gost_mgm_load64(const unsigned char *p)
{
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)
        | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)
        | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)
        | ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

static void gost_mgm_xor64(unsigned char *p, uint64_t v)
{
    int i;

    for (i = 7; i >= 0; i--) {
        p[i] ^= (unsigned char)v;
        v >>= 8;
    }
}

static uint64_t gost_mgm_rev64(uint64_t x)
{
    x = ((x >> 1) & 0x5555555555555555ULL) | ((x & 0x5555555555555555ULL) << 1);
    x = ((x >> 2) & 0x3333333333333333ULL) | ((x & 0x3333333333333333ULL) << 2);
    x = ((x >> 4) & 0x0F0F0F0F0F0F0F0FULL) | ((x & 0x0F0F0F0F0F0F0F0FULL) << 4);
    x = ((x >> 8) & 0x00FF00FF00FF00FFULL) | ((x & 0x00FF00FF00FF00FFULL) << 8);
    x = ((x >> 16) & 0x0000FFFF0000FFFFULL) | ((x & 0x0000FFFF0000FFFFULL) << 16);
    return (x >> 32) | (x << 32);
}

/*
 * Low 64 bits of the carry-less product. Each class of bit positions
 * (mod 4) gets at most 15 terms below bit 60 and 16 terms at bits 60..63,
 * so carries stay in the 3 bits of other classes or leave the word.
 */
static uint64_t gost_mgm_bmul64(uint64_t x, uint64_t y)
{
    const uint64_t m0 = 0x1111111111111111ULL, m1 = 0x2222222222222222ULL;
    const uint64_t m2 = 0x4444444444444444ULL, m3 = 0x8888888888888888ULL;
    uint64_t x0 = x & m0, x1 = x & m1, x2 = x & m2, x3 = x & m3;
    uint64_t y0 = y & m0, y1 = y & m1, y2 = y & m2, y3 = y & m3;
    uint64_t z0, z1, z2, z3;

    z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
    z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
    z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
    z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);
    return (z0 & m0) | (z1 & m1) | (z2 & m2) | (z3 & m3);
}

/* d[3]:d[2]:d[1]:d[0] modulo x^128 + x^7 + x^2 + x + 1 */
static void gost_mgm_reduce128(uint64_t *d)
{
    d[1] ^= d[3] ^ (d[3] << 1) ^ (d[3] << 2) ^ (d[3] << 7);
    d[2] ^= (d[3] >> 63) ^ (d[3] >> 62) ^ (d[3] >> 57);
    d[0] ^= d[2] ^ (d[2] << 1) ^ (d[2] << 2) ^ (d[2] << 7);
    d[1] ^= (d[2] >> 63) ^ (d[2] >> 62) ^ (d[2] >> 57);
}

/* d[1]:d[0] modulo x^64 + x^4 + x^3 + x + 1 */
static uint64_t gost_mgm_reduce64(const uint64_t *d)
{
    uint64_t t = (d[1] >> 63) ^ (d[1] >> 61) ^ (d[1] >> 60);

    return d[0] ^ d[1] ^ (d[1] << 1) ^ (d[1] << 3) ^ (d[1] << 4)
        ^ t ^ (t << 1) ^ (t << 3) ^ (t << 4);
}

/* Karatsuba, low and bit-reversed products of a0*b0, a1*b1, (a0+a1)*(b0+b1) */
static void gost_mgm_sum128_ct(uint64_t *d, const unsigned char *h,
                               const unsigned char *x, size_t blocks)
{
    uint64_t l0 = 0, l1 = 0, l2 = 0, r0 = 0, r1 = 0, r2 = 0;
    uint64_t lo1, lo0, hi1, hi0, mid1, mid0;

    for (; blocks; blocks--, h += 16, x += 16) {
        uint64_t a1 = gost_mgm_load64(h), a0 = gost_mgm_load64(h + 8);
        uint64_t b1 = gost_mgm_load64(x), b0 = gost_mgm_load64(x + 8);
        uint64_t ra1 = gost_mgm_rev64(a1), ra0 = gost_mgm_rev64(a0);
        uint64_t rb1 = gost_mgm_rev64(b1), rb0 = gost_mgm_rev64(b0);

        l0 ^= gost_mgm_bmul64(a0, b0);
        l1 ^= gost_mgm_bmul64(a1, b1);
        l2 ^= gost_mgm_bmul64(a0 ^ a1, b0 ^ b1);
        r0 ^= gost_mgm_bmul64(ra0, rb0);
        r1 ^= gost_mgm_bmul64(ra1, rb1);
        r2 ^= gost_mgm_bmul64(ra0 ^ ra1, rb0 ^ rb1);
    }
    lo0 = l0;
    lo1 = gost_mgm_rev64(r0) >> 1;
    hi0 = l1;
    hi1 = gost_mgm_rev64(r1) >> 1;
    mid0 = l2 ^ lo0 ^ hi0;
    mid1 = (gost_mgm_rev64(r2) >> 1) ^ lo1 ^ hi1;
    d[0] ^= lo0;
    d[1] ^= lo1 ^ mid0;
    d[2] ^= hi0 ^ mid1;
    d[3] ^= hi1;
}

static void gost_mgm_sum64_ct(uint64_t *d, const unsigned char *h,
                              const unsigned char *x, size_t blocks)
{
    uint64_t l = 0, r = 0;

    for (; blocks; blocks--, h += 8, x += 8) {
        uint64_t a = gost_mgm_load64(h), b = gost_mgm_load64(x);

        l ^= gost_mgm_bmul64(a, b);
        r ^= gost_mgm_bmul64(gost_mgm_rev64(a), gost_mgm_rev64(b));
    }
    d[0] ^= l;
    d[1] ^= gost_mgm_rev64(r) >> 1;
}

/* The table for this CPU, chosen once (see gost_cpucap.h) */
static const GOST_MGM_GF_HW gost_mgm_gf_hw_unset = { 0 };
static const GOST_MGM_GF_HW *gost_mgm_gf_hw_selected = &gost_mgm_gf_hw_unset;

const GOST_MGM_GF_HW *gost_mgm_gf_hw(void)
{
    const GOST_MGM_GF_HW *hw =
        GOST_LOAD_RELAXED(const GOST_MGM_GF_HW *, &gost_mgm_gf_hw_selected);

    /* a reader that sees it before it is set chooses again */
    if (hw == &gost_mgm_gf_hw_unset) {
#if defined(GOST_HW_X86_64)
        hw = gost_mgm_gf_hw_x86_64();
#elif defined(GOST_HW_AARCH64)
        hw = gost_mgm_gf_hw_aarch64();
#elif defined(GOST_HW_RISCV64)
        hw = gost_mgm_gf_hw_riscv64();
#else
        hw = NULL;
#endif
        GOST_STORE_RELAXED(const GOST_MGM_GF_HW *, &gost_mgm_gf_hw_selected,
                           hw);
    }
    return hw;
}

GOST_SIMD_WIPE void gost_mgm_gf_sum(int bl, unsigned char *sum, const unsigned char *h,
                     const unsigned char *x, size_t blocks)
{
    uint64_t d[4] = { 0, 0, 0, 0 };
    const GOST_MGM_GF_HW *hw = gost_mgm_gf_hw();

    if (bl == 16) {
        if (hw != NULL)
            hw->sum128(d, h, x, blocks);
        else
            gost_mgm_sum128_ct(d, h, x, blocks);
        gost_mgm_reduce128(d);
        gost_mgm_xor64(sum, d[1]);
        gost_mgm_xor64(sum + 8, d[0]);
    } else {
        if (hw != NULL)
            hw->sum64(d, h, x, blocks);
        else
            gost_mgm_sum64_ct(d, h, x, blocks);
        gost_mgm_xor64(sum, gost_mgm_reduce64(d));
    }
}

GOST_SIMD_WIPE void gost_mgm_gf128_mul(uint64_t *result, uint64_t *arg1, uint64_t *arg2)
{
    unsigned char r[16];

    memset(r, 0, sizeof(r));
    gost_mgm_gf_sum(16, r, (const unsigned char *)arg1,
                    (const unsigned char *)arg2, 1);
    memcpy(result, r, sizeof(r));
}

GOST_SIMD_WIPE void gost_mgm_gf64_mul(uint64_t *result, uint64_t *arg1, uint64_t *arg2)
{
    unsigned char r[8];

    memset(r, 0, sizeof(r));
    gost_mgm_gf_sum(8, r, (const unsigned char *)arg1,
                    (const unsigned char *)arg2, 1);
    memcpy(result, r, sizeof(r));
}
