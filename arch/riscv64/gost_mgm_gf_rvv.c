/*
 * Sums of products for MGM (see gost_mgm_gf.c) on RISC-V with the vector
 * cryptography extensions:
 *  - Zvbc: vclmul and vclmulh give the low and high 64 bits of the
 *    carry-less products of 64-bit elements, for both block sizes;
 *  - Zvkg: vgmul multiplies 128-bit element groups in GF(2^128) modulo
 *    x^128 + x^7 + x^2 + x + 1, the polynomial of GCM and of MGM with
 *    16-byte blocks, for those (in the bit order of GCM, converted with
 *    vbrev8 of Zvkb).
 * This file is distributed under the same license as OpenSSL
 *
 * Compiled with the extensions for the whole file (see riscv64.cmake); the
 * functions are used only on CPUs with them. Any vector length: a pass
 * covers a register of bytes, at most 256 (the byte permutations use 8-bit
 * indices). The data is loaded as bytes, it may be misaligned.
 */
#include <stdint.h>
#include "gost_mgm_gf_rvv.h"
#include "gost_simd_wipe.h"

#if defined(GOST_RISCV64_ZVBC) || defined(GOST_RISCV64_ZVKG)
# include <riscv_vector.h>

/* the bytes of a pass */
static inline size_t gost_mgm_rvv_bytes(void)
{
    size_t vl = __riscv_vsetvlmax_e8m1();

    return vl < 256 ? vl : 256;
}

/*
 * vrgather indices i ^ k: k = 7 reverses the bytes of each 8-byte element
 * (the big-endian halves of the blocks as 64-bit elements), k = 15 those
 * of each 16-byte block
 */
static inline vuint8m1_t gost_mgm_rvv_perm(size_t vl, unsigned int k)
{
    return __riscv_vxor_vx_u8m1(__riscv_vid_v_u8m1(vl), (uint8_t)k, vl);
}

/* the xor of the even (*even) and of the odd (*odd) elements of a */
static inline void gost_mgm_rvv_fold(vuint64m1_t a, size_t vl,
                                     uint64_t *even, uint64_t *odd)
{
    vuint64m1_t z = __riscv_vmv_v_x_u64m1(0, 1);
    vbool64_t m = __riscv_vmseq_vx_u64m1_b64(
        __riscv_vand_vx_u64m1(__riscv_vid_v_u64m1(vl), 1, vl), 0, vl);
    uint64_t all = __riscv_vmv_x_s_u64m1_u64(__riscv_vredxor_vs_u64m1_u64m1(a, z, vl));

    *even = __riscv_vmv_x_s_u64m1_u64(__riscv_vredxor_vs_u64m1_u64m1_m(m, a, z, vl));
    *odd = all ^ *even;
}
#endif

#if defined(GOST_RISCV64_ZVBC)
/*
 * 16-byte big-endian elements a1:a0 and b1:b0 (a1 is bytes 0..7): the
 * element pairs (a1, a0) times (b1, b0) give a1*b1 in the even and a0*b0
 * in the odd elements, times (b0, b1) (the block reversed) the two middle
 * products; the four are summed over the blocks first.
 */
GOST_SIMD_WIPE void gost_mgm_sum128_zvbc(uint64_t *d, const unsigned char *h,
                                         const unsigned char *x, size_t blocks)
{
    size_t nb = gost_mgm_rvv_bytes(), lanes = nb / 8, n;
    vuint8m1_t sw = gost_mgm_rvv_perm(nb, 7), rv = gost_mgm_rvv_perm(nb, 15);
    vuint64m1_t slo = __riscv_vmv_v_x_u64m1(0, lanes), shi = slo;
    vuint64m1_t clo = slo, chi = slo;
    uint64_t hh0, hh1, ll0, ll1, m0, m1, t;

    for (; blocks > 0; blocks -= n, h += 16 * n, x += 16 * n) {
        size_t vl8, vl;
        vuint8m1_t hb, xb;
        vuint64m1_t a, b, bs;

        n = blocks < nb / 16 ? blocks : nb / 16;
        vl8 = 16 * n;
        vl = 2 * n;
        hb = __riscv_vle8_v_u8m1(h, vl8);
        xb = __riscv_vle8_v_u8m1(x, vl8);
        a = __riscv_vreinterpret_v_u8m1_u64m1(__riscv_vrgather_vv_u8m1(hb, sw, vl8));
        b = __riscv_vreinterpret_v_u8m1_u64m1(__riscv_vrgather_vv_u8m1(xb, sw, vl8));
        bs = __riscv_vreinterpret_v_u8m1_u64m1(__riscv_vrgather_vv_u8m1(xb, rv, vl8));
        slo = __riscv_vxor_vv_u64m1_tu(slo, slo, __riscv_vclmul_vv_u64m1(a, b, vl), vl);
        shi = __riscv_vxor_vv_u64m1_tu(shi, shi, __riscv_vclmulh_vv_u64m1(a, b, vl), vl);
        clo = __riscv_vxor_vv_u64m1_tu(clo, clo, __riscv_vclmul_vv_u64m1(a, bs, vl), vl);
        chi = __riscv_vxor_vv_u64m1_tu(chi, chi, __riscv_vclmulh_vv_u64m1(a, bs, vl), vl);
    }
    gost_mgm_rvv_fold(slo, lanes, &hh0, &ll0);
    gost_mgm_rvv_fold(shi, lanes, &hh1, &ll1);
    gost_mgm_rvv_fold(clo, lanes, &m0, &t);
    m0 ^= t;
    gost_mgm_rvv_fold(chi, lanes, &m1, &t);
    m1 ^= t;
    d[0] ^= ll0;
    d[1] ^= ll1 ^ m0;
    d[2] ^= hh0 ^ m1;
    d[3] ^= hh1;
}

/* 8-byte big-endian elements */
GOST_SIMD_WIPE void gost_mgm_sum64_zvbc(uint64_t *d, const unsigned char *h,
                                        const unsigned char *x, size_t blocks)
{
    size_t nb = gost_mgm_rvv_bytes(), lanes = nb / 8, n;
    vuint8m1_t sw = gost_mgm_rvv_perm(nb, 7);
    vuint64m1_t lo = __riscv_vmv_v_x_u64m1(0, lanes), hi = lo;
    uint64_t e, o;

    for (; blocks > 0; blocks -= n, h += 8 * n, x += 8 * n) {
        size_t vl8;
        vuint64m1_t a, b;

        n = blocks < lanes ? blocks : lanes;
        vl8 = 8 * n;
        a = __riscv_vreinterpret_v_u8m1_u64m1(
            __riscv_vrgather_vv_u8m1(__riscv_vle8_v_u8m1(h, vl8), sw, vl8));
        b = __riscv_vreinterpret_v_u8m1_u64m1(
            __riscv_vrgather_vv_u8m1(__riscv_vle8_v_u8m1(x, vl8), sw, vl8));
        lo = __riscv_vxor_vv_u64m1_tu(lo, lo, __riscv_vclmul_vv_u64m1(a, b, n), n);
        hi = __riscv_vxor_vv_u64m1_tu(hi, hi, __riscv_vclmulh_vv_u64m1(a, b, n), n);
    }
    gost_mgm_rvv_fold(lo, lanes, &e, &o);
    d[0] ^= e ^ o;
    gost_mgm_rvv_fold(hi, lanes, &e, &o);
    d[1] ^= e ^ o;
}
#endif

#if defined(GOST_RISCV64_ZVKG)
/* the bits of each byte reversed */
static uint64_t gost_mgm_brev8(uint64_t x)
{
    x = ((x >> 1) & 0x5555555555555555ULL) | ((x & 0x5555555555555555ULL) << 1);
    x = ((x >> 2) & 0x3333333333333333ULL) | ((x & 0x3333333333333333ULL) << 2);
    return ((x >> 4) & 0x0F0F0F0F0F0F0F0FULL) | ((x & 0x0F0F0F0F0F0F0F0FULL) << 4);
}

/*
 * vgmul takes the bits of each byte reversed (brev8) and the bytes in
 * little-endian order: coefficient k of the polynomial is bit k of
 * brev8(the 128-bit element group). MGM blocks are big-endian numbers with
 * coefficient k in bit k, so the bytes of each block are reversed and
 * brev8 is applied to them; the product comes back the same way, and the
 * sum of the products is converted once.
 */
GOST_SIMD_WIPE void gost_mgm_sum128_zvkg(uint64_t *d, const unsigned char *h,
                                         const unsigned char *x, size_t blocks)
{
    size_t nb = gost_mgm_rvv_bytes(), n;
    vuint8m1_t rv = gost_mgm_rvv_perm(nb, 15);
    vuint32m1_t acc = __riscv_vmv_v_x_u32m1(0, nb / 4);
    uint64_t lo, hi;

    for (; blocks > 0; blocks -= n, h += 16 * n, x += 16 * n) {
        size_t vl8;
        vuint8m1_t hb, xb;
        vuint32m1_t p;

        n = blocks < nb / 16 ? blocks : nb / 16;
        vl8 = 16 * n;
        hb = __riscv_vrgather_vv_u8m1(__riscv_vle8_v_u8m1(h, vl8), rv, vl8);
        xb = __riscv_vrgather_vv_u8m1(__riscv_vle8_v_u8m1(x, vl8), rv, vl8);
        hb = __riscv_vbrev8_v_u8m1(hb, vl8);
        xb = __riscv_vbrev8_v_u8m1(xb, vl8);
        p = __riscv_vgmul_vv_u32m1(__riscv_vreinterpret_v_u8m1_u32m1(xb),
                                   __riscv_vreinterpret_v_u8m1_u32m1(hb), 4 * n);
        acc = __riscv_vxor_vv_u32m1_tu(acc, acc, p, 4 * n);
    }
    /* the low and high halves of the groups summed, then the bit order */
    gost_mgm_rvv_fold(__riscv_vreinterpret_v_u32m1_u64m1(acc), nb / 8, &lo, &hi);
    d[0] ^= gost_mgm_brev8(lo);
    d[1] ^= gost_mgm_brev8(hi);
}
#endif
