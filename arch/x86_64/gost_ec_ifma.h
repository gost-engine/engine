/*
 * Field arithmetic modulo p = 2^GEI_M -/+ GEI_C with IFMA (52-bit
 * multiply-add) for the scalar multiplication of ecp_ifma_id_*.c, four field
 * elements at a time. Used by gost_ec_ifma_edwards.h (twisted Edwards
 * curves) and gost_ec_ifma_weierstrass.h (short Weierstrass curves, a = -3).
 * This file is distributed under the same license as OpenSSL
 *
 * Instructions, all on 256-bit registers:
 *  (default)  AVX-512 IFMA with AVX-512VL
 *  GEI_VEX    AVX-IFMA, the VEX forms of the same multiply-adds, with AVX2,
 *             for CPUs without AVX-512
 *  GEI_FMA    the multiply-adds done with double-precision FMA and AVX2
 *             (gost_ec_fma.h), for CPUs without IFMA
 * The few AVX-512VL operations (two-table permutation, masks, 64-bit
 * arithmetic shift) have AVX2 replacements below (GEI_AVX2).
 *
 * Defined by the ecp_ifma_id_*.c file:
 *  GEI_NLIMBS      number of 52-bit limbs (5 for 256-bit, 10 for 512-bit p)
 *  GEI_BYTES       field size in bytes
 *  GEI_M, GEI_C    p = 2^GEI_M - GEI_C, or 2^GEI_M + GEI_C with GEI_PLUS
 *  GEI_CT          GEI_C * 2^(52 * GEI_NLIMBS - GEI_M), so that
 *                  2^(52 * GEI_NLIMBS) = -/+ GEI_CT mod p
 *  GEI_D2          limbs of a multiple of p, each in [2^53, 2^57)
 *  GEI_FIAT(f)     name of the fiat function f of the curve
 *  GEI_MONT        the fiat field elements are in the Montgomery domain
 * or, for a 256-bit p of no special form, GEI_GENERIC and
 *  GEI_P, GEI_PINV limbs of p, -1/p mod 2^52
 *  GEI_RR          limbs of R^2 mod p, R = 2^(52 * GEI_NLIMBS)
 *  GEI_MU          2^272 / p (below 2^32)
 * Elements are then kept in the Montgomery domain of R (x R mod p) and
 * below 2^259; a sum is brought back below 3 p by subtracting a multiple of
 * p estimated from its top bits (Barrett).
 *
 * Layout: lane j of limb k of four field elements is in one 256-bit
 * register. Limbs fed to a multiplication are below 2^52 (IFMA uses 52 bits
 * of its inputs), values are below 2^(52 * GEI_NLIMBS) and are reduced to
 * [0, p) only on output. 256-bit registers are used as in OpenSSL's RSA
 * code, with AVX-512 code running at the lower power license.
 */

#ifndef GOST_EC_IFMA_H
# define GOST_EC_IFMA_H

# include <immintrin.h>
# include <openssl/crypto.h>
# include "gost_ec_ifma_cpu.h"
# include "gost_cpucap.h"
# include "gost_simd_wipe.h"
# include "gost_value_barrier.h"

# if defined(GEI_FMA)
#  include "gost_ec_fma.h"
#  define GEI_AVX2
#  define GEI_TARGET GOST_EC_FMA_TARGET
#  define GEI_MADD52LO gost_ec_fma_madd52lo
#  define GEI_MADD52HI gost_ec_fma_madd52hi
#  define GEI_CPUCAP GOST_EC_FMA_CPUCAP
/* the functions called with the rounding mode of gost_ec_fma_enter() */
#  define GEI_ENTRY GOST_EC_FMA_NOINLINE
# elif defined(GEI_VEX)
#  define GEI_AVX2
#  define GEI_TARGET __attribute__((target("avx2,avxifma")))
#  define GEI_MADD52LO _mm256_madd52lo_avx_epu64
#  define GEI_MADD52HI _mm256_madd52hi_avx_epu64
#  define GEI_CPUCAP GOST_EC_AVXIFMA_CPUCAP
# else
#  define GEI_TARGET __attribute__((target("avx2,avx512f,avx512vl,avx512ifma")))
#  define GEI_MADD52LO _mm256_madd52lo_epu64
#  define GEI_MADD52HI _mm256_madd52hi_epu64
#  define GEI_CPUCAP GOST_EC_AVX512IFMA_CPUCAP
# endif
# ifndef GEI_ENTRY
#  define GEI_ENTRY
# endif
# define GEI_INLINE static inline __attribute__((always_inline))
# define GEI_N GEI_NLIMBS

/*
 * The functions on ECCKiila (fiat) elements get names of their own for each
 * curve: the elements have 4 or 5 (8 or 10) limbs, depending on the curve,
 * and static analysers (Coverity) mix up the static functions of the same
 * name and type from the files of different curves.
 */
# define gei_from_fiat GEI_CAT(gei_from_fiat, GEI_ID)
# define gei_to_fiat GEI_CAT(gei_to_fiat, GEI_ID)
# define gei_load4 GEI_CAT(gei_load4, GEI_ID)
# define gei_store4 GEI_CAT(gei_store4, GEI_ID)
# define gei_fiat_inv GEI_CAT(gei_fiat_inv, GEI_ID)
# define GEI_M52 0xFFFFFFFFFFFFFULL
# if !defined(GEI_GENERIC)
/* bits of the top limb below 2^GEI_M */
#  define GEI_FS (GEI_M - 52 * (GEI_N - 1))
# endif

/* four field elements, lane j of limb k */
typedef struct {
    __m256i l[GEI_N];
} gei_fe;

static int gei_supported(void)
{
# if defined(GEI_FMA)
    return GOST_CPUCAP_HAS(GEI_CPUCAP) && gost_ec_fma_ok();
# else
    return GOST_CPUCAP_HAS(GEI_CPUCAP);
# endif
}

static const uint64_t gei_d2[GEI_N] = GEI_D2;

# if defined(GEI_GENERIC)
static const uint64_t gei_p[GEI_N] = GEI_P;

/* x >> 52 (arithmetic) */
GEI_TARGET GEI_INLINE __m256i gei_srai52(__m256i x)
{
#  if defined(GEI_AVX2)
    /* AVX2 has no 64-bit arithmetic shift: the sign, at bit 11, is extended */
    const __m256i s = _mm256_set1_epi64x(1 << 11);

    x = _mm256_srli_epi64(x, 52);
    return _mm256_sub_epi64(_mm256_xor_si256(x, s), s);
#  else
    return _mm256_srai_epi64(x, 52);
#  endif
}

/*
 * Carries for GEI_GENERIC: limbs below 2^62, value below 2^272 on input;
 * on output limbs below 2^52 and the value below 3 p. q = (x >> 240) * MU
 * >> 32 is at most x / p and x - q p is below 3 p.
 */
GEI_TARGET GEI_INLINE void gei_carry(__m256i *x, __m256i top)
{
    const __m256i m = _mm256_set1_epi64x((long long)GEI_M52);
    __m256i q, z = _mm256_setzero_si256(), lo[GEI_N], hi[GEI_N];
    int k;

    (void)top;
#  pragma GCC unroll 16
    for (k = 0; k < GEI_N - 1; k++) {
        x[k + 1] = _mm256_add_epi64(x[k + 1], _mm256_srli_epi64(x[k], 52));
        x[k] = _mm256_and_si256(x[k], m);
    }
    q = _mm256_srli_epi64(x[GEI_N - 1], 240 - 52 * (GEI_N - 1));
    q = _mm256_srli_epi64(_mm256_mul_epu32(q, _mm256_set1_epi64x(GEI_MU)), 32);
#  pragma GCC unroll 16
    for (k = 0; k < GEI_N; k++) {
        const __m256i pk = _mm256_set1_epi64x((long long)gei_p[k]);

        lo[k] = GEI_MADD52LO(z, q, pk);
        hi[k] = GEI_MADD52HI(z, q, pk);
    }
    x[0] = _mm256_sub_epi64(x[0], lo[0]);
#  pragma GCC unroll 16
    for (k = 1; k < GEI_N; k++)
        x[k] = _mm256_sub_epi64(x[k], _mm256_add_epi64(lo[k], hi[k - 1]));
    /* the top limb holds all the bits above */
    x[GEI_N - 1] = _mm256_sub_epi64(x[GEI_N - 1],
                                    _mm256_slli_epi64(hi[GEI_N - 1], 52));
    /* the limbs may be negative, the value is not */
#  pragma GCC unroll 16
    for (k = 0; k < GEI_N - 1; k++) {
        x[k + 1] = _mm256_add_epi64(x[k + 1], gei_srai52(x[k]));
        x[k] = _mm256_and_si256(x[k], m);
    }
}
# else
/*
 * Carries: limbs below 2^62 on input, below 2^52 on output, the value stays
 * modulo p and below 2^(52 * GEI_N). The bits of the value above 2^GEI_M
 * are folded into limb 0 first, then one carry pass leaves every limb below
 * 2^52: the top limb is below 2^(GEI_FS + 1) plus the carry, far from 2^52.
 * For p = 2^m + c, p is added at the same time (with limb 0 above c * t)
 * to keep every limb positive.
 * top (a multiple of 2^(52 * GEI_N)) is below 2^30, and zero for GEI_PLUS.
 */
GEI_TARGET GEI_INLINE void gei_carry(__m256i *x, __m256i top)
{
    const __m256i m = _mm256_set1_epi64x((long long)GEI_M52);
    const __m256i mf =
        _mm256_set1_epi64x((long long)(((uint64_t)1 << GEI_FS) - 1));
    const __m256i c = _mm256_set1_epi64x(GEI_C);
# if defined(GEI_PLUS)
    const __m256i p0 =
        _mm256_set1_epi64x((long long)(GEI_C + ((uint64_t)1 << 52)));
# endif
    __m256i t;
    int k;

    t = _mm256_add_epi64(_mm256_srli_epi64(x[GEI_N - 1], GEI_FS),
                         _mm256_slli_epi64(top, 52 - GEI_FS));
    x[GEI_N - 1] = _mm256_and_si256(x[GEI_N - 1], mf);
# if defined(GEI_PLUS)
    /* p = (c + 2^52) + (2^52 - 1) (2^52 + ...) + (2^GEI_FS - 1) 2^(52(N-1)) */
    x[0] = _mm256_sub_epi64(_mm256_add_epi64(x[0], p0), _mm256_mul_epu32(t, c));
#  pragma GCC unroll 16
    for (k = 1; k < GEI_N - 1; k++)
        x[k] = _mm256_add_epi64(x[k], m);
    x[GEI_N - 1] = _mm256_add_epi64(x[GEI_N - 1], mf);
# else
    x[0] = _mm256_add_epi64(x[0], _mm256_mul_epu32(t, c));
# endif
# pragma GCC unroll 16
    for (k = 0; k < GEI_N - 1; k++) {
        x[k + 1] = _mm256_add_epi64(x[k + 1], _mm256_srli_epi64(x[k], 52));
        x[k] = _mm256_and_si256(x[k], m);
    }
}

# endif

# if defined(GEI_GENERIC)
/*
 * r = z / R mod p (Montgomery reduction), z a product of columns below
 * 2^57 of two values below 2^259: r is below 2^259. For each column the
 * multiple m of p clearing its low 52 bits only needs those bits.
 */
GEI_TARGET GEI_INLINE void gei_reduce(gei_fe *r, __m256i *z)
{
    const __m256i pinv = _mm256_set1_epi64x((long long)GEI_PINV);
    __m256i m;
    int i, j;

#  pragma GCC unroll 16
    for (i = 0; i < GEI_N; i++) {
        m = GEI_MADD52LO(_mm256_setzero_si256(), z[i], pinv);
#  pragma GCC unroll 16
        for (j = 0; j < GEI_N; j++) {
            const __m256i pj = _mm256_set1_epi64x((long long)gei_p[j]);

            z[i + j] = GEI_MADD52LO(z[i + j], m, pj);
            z[i + j + 1] = GEI_MADD52HI(z[i + j + 1], m, pj);
        }
        z[i + 1] = _mm256_add_epi64(z[i + 1], _mm256_srli_epi64(z[i], 52));
    }
#  pragma GCC unroll 16
    for (i = 0; i < GEI_N - 1; i++) {
        z[GEI_N + i + 1] = _mm256_add_epi64(z[GEI_N + i + 1],
                                            _mm256_srli_epi64(z[GEI_N + i], 52));
        r->l[i] = _mm256_and_si256(z[GEI_N + i],
                                   _mm256_set1_epi64x((long long)GEI_M52));
    }
    r->l[GEI_N - 1] = z[2 * GEI_N - 1];
}
# else
/*
 * r = z mod p, z is a product of columns below 2^58. The upper columns are
 * multiplied by 2^(52 * GEI_N) = -/+ GEI_CT: the low 52 bits of each column
 * with IFMA, its bits above with a small product added one limb up. For
 * GEI_PLUS these products are subtracted, a multiple of p keeps the limbs
 * positive.
 * TODO: an AMD variant with VPMULLQ (fast on Zen 4/5) would need limbs of
 * about 46 bits: column * GEI_CT does not fit in 64 bits with 52-bit limbs.
 */
GEI_TARGET GEI_INLINE void gei_reduce(gei_fe *r, __m256i *z)
{
    const __m256i m = _mm256_set1_epi64x((long long)GEI_M52);
    const __m256i ct = _mm256_set1_epi64x((long long)GEI_CT);
    __m256i x[GEI_N + 1], lo, hi;
    int k;

# if defined(GEI_PLUS)
#  pragma GCC unroll 16
    for (k = 0; k <= GEI_N; k++)
        x[k] = _mm256_setzero_si256();
#  pragma GCC unroll 16
    for (k = 0; k < GEI_N; k++) {
        lo = _mm256_and_si256(z[k + GEI_N], m);
        hi = _mm256_srli_epi64(z[k + GEI_N], 52);
        x[k] = GEI_MADD52LO(x[k], lo, ct);
        x[k + 1] = GEI_MADD52HI(x[k + 1], lo, ct);
        x[k + 1] = GEI_MADD52LO(x[k + 1], hi, ct);
    }
    /* x[N] 2^(52N) is subtracted: + x[N] GEI_CT */
    z[0] = _mm256_add_epi64(z[0], _mm256_mul_epu32(x[GEI_N], ct));
#  pragma GCC unroll 16
    for (k = 0; k < GEI_N; k++)
        x[k] = _mm256_sub_epi64(
            _mm256_add_epi64(z[k], _mm256_set1_epi64x((long long)gei_d2[k])),
            x[k]);
    gei_carry(x, _mm256_setzero_si256());
# else
#  pragma GCC unroll 16
    for (k = 0; k <= GEI_N; k++)
        x[k] = k < GEI_N ? z[k] : _mm256_setzero_si256();
#  pragma GCC unroll 16
    for (k = 0; k < GEI_N; k++) {
        lo = _mm256_and_si256(z[k + GEI_N], m);
        hi = _mm256_srli_epi64(z[k + GEI_N], 52);
        x[k] = GEI_MADD52LO(x[k], lo, ct);
        x[k + 1] = GEI_MADD52HI(x[k + 1], lo, ct);
        x[k + 1] = GEI_MADD52LO(x[k + 1], hi, ct);
    }
    gei_carry(x, x[GEI_N]);
# endif
# pragma GCC unroll 16
    for (k = 0; k < GEI_N; k++)
        r->l[k] = x[k];
}

# endif

/*
 * The column sums of a product. IFMA adds into its destination, so terms
 * added into one register form a dependency chain (4 cycles each); the low
 * and high halves of the products, and alternate rows, go to separate
 * accumulators (GEI_BANKS of each), summed at the end: the chains are
 * N / GEI_BANKS long instead of 2 N.
 */
# ifndef GEI_BANKS
#  define GEI_BANKS 2
# endif

GEI_TARGET static void gei_mul(gei_fe *r, const gei_fe *a, const gei_fe *b)
{
    __m256i lo[GEI_BANKS][2 * GEI_N], hi[GEI_BANKS][2 * GEI_N], z[2 * GEI_N];
    int i, j, k;

# pragma GCC unroll 4
    for (k = 0; k < GEI_BANKS; k++) {
# pragma GCC unroll 32
        for (i = 0; i < 2 * GEI_N; i++) {
            lo[k][i] = _mm256_setzero_si256();
            hi[k][i] = _mm256_setzero_si256();
        }
    }
# pragma GCC unroll 16
    for (i = 0; i < GEI_N; i++) {
# pragma GCC unroll 16
        for (j = 0; j < GEI_N; j++) {
            lo[i % GEI_BANKS][i + j] =
                GEI_MADD52LO(lo[i % GEI_BANKS][i + j], a->l[i], b->l[j]);
            hi[i % GEI_BANKS][i + j + 1] =
                GEI_MADD52HI(hi[i % GEI_BANKS][i + j + 1], a->l[i], b->l[j]);
        }
    }
# pragma GCC unroll 32
    for (i = 0; i < 2 * GEI_N; i++) {
        z[i] = _mm256_add_epi64(lo[0][i], hi[0][i]);
# pragma GCC unroll 4
        for (k = 1; k < GEI_BANKS; k++)
            z[i] = _mm256_add_epi64(z[i], _mm256_add_epi64(lo[k][i], hi[k][i]));
    }
    gei_reduce(r, z);
}

/*
 * products a_i * a_j (i < j) once, doubled, then the squares (not used by
 * the Weierstrass formulas)
 */
GEI_TARGET static __attribute__((unused)) void gei_sqr(gei_fe *r, const gei_fe *a)
{
    __m256i lo[GEI_BANKS][2 * GEI_N], hi[GEI_BANKS][2 * GEI_N], z[2 * GEI_N];
    int i, j, k;

# pragma GCC unroll 4
    for (k = 0; k < GEI_BANKS; k++) {
# pragma GCC unroll 32
        for (i = 0; i < 2 * GEI_N; i++) {
            lo[k][i] = _mm256_setzero_si256();
            hi[k][i] = _mm256_setzero_si256();
        }
    }
# pragma GCC unroll 16
    for (i = 0; i < GEI_N; i++) {
# pragma GCC unroll 16
        for (j = i + 1; j < GEI_N; j++) {
            lo[j % GEI_BANKS][i + j] =
                GEI_MADD52LO(lo[j % GEI_BANKS][i + j], a->l[i], a->l[j]);
            hi[j % GEI_BANKS][i + j + 1] =
                GEI_MADD52HI(hi[j % GEI_BANKS][i + j + 1], a->l[i], a->l[j]);
        }
    }
# pragma GCC unroll 32
    for (i = 0; i < 2 * GEI_N; i++) {
        z[i] = _mm256_add_epi64(lo[0][i], hi[0][i]);
# pragma GCC unroll 4
        for (k = 1; k < GEI_BANKS; k++)
            z[i] = _mm256_add_epi64(z[i], _mm256_add_epi64(lo[k][i], hi[k][i]));
        z[i] = _mm256_add_epi64(z[i], z[i]);
    }
# pragma GCC unroll 16
    for (i = 0; i < GEI_N; i++) {
        z[2 * i] = GEI_MADD52LO(z[2 * i], a->l[i], a->l[i]);
        z[2 * i + 1] = GEI_MADD52HI(z[2 * i + 1], a->l[i], a->l[i]);
    }
    gei_reduce(r, z);
}

/*
 * Lane j of r is lane i_j of a (i_j 0..3) or of b (i_j 4..7), zero where
 * bit j of mask is clear; idx is GEI_IDX(i_0, i_1, i_2, i_3). The lane
 * numbers are constants for the compiler at almost every call.
 */
# define GEI_IDX(i0, i1, i2, i3) ((i0) | (i1) << 4 | (i2) << 8 | (i3) << 12)
# define GEI_IDX_LANE(idx, j) ((idx) >> (4 * (j)) & 7)
# define GEI_IDX_MASK(m, j) (-(long long)((m) >> (j) & 1))

# if defined(GEI_AVX2)
/*
 * AVX2 has no two-table permutation of 64-bit lanes: a and b are permuted
 * as 32-bit lanes (2 i and 2 i + 1 for lane i, VPERMD uses the low three
 * bits), then masked and combined. For a == b, or lanes from one of them
 * only, the compiler drops the unused permutation.
 */
#  define GEI_IDX32(idx, j) \
    (GEI_IDX_LANE(idx, j) & 3) * 2, (GEI_IDX_LANE(idx, j) & 3) * 2 + 1
#  define GEI_IDX_FROMB(idx, m, j) \
    (GEI_IDX_MASK(m, j) & GEI_IDX_MASK(GEI_IDX_LANE(idx, j), 2))
#  define GEI_IDX_FROMA(idx, m, j) \
    (GEI_IDX_MASK(m, j) & ~GEI_IDX_MASK(GEI_IDX_LANE(idx, j), 2))

GEI_TARGET GEI_INLINE void gei_pick(gei_fe *r, const gei_fe *a, const gei_fe *b,
                                    int idx, int mask)
{
    const __m256i i32 = _mm256_setr_epi32(GEI_IDX32(idx, 0), GEI_IDX32(idx, 1),
                                          GEI_IDX32(idx, 2), GEI_IDX32(idx, 3));
    const __m256i ka = _mm256_setr_epi64x(GEI_IDX_FROMA(idx, mask, 0),
                                          GEI_IDX_FROMA(idx, mask, 1),
                                          GEI_IDX_FROMA(idx, mask, 2),
                                          GEI_IDX_FROMA(idx, mask, 3));
    const __m256i kb = _mm256_setr_epi64x(GEI_IDX_FROMB(idx, mask, 0),
                                          GEI_IDX_FROMB(idx, mask, 1),
                                          GEI_IDX_FROMB(idx, mask, 2),
                                          GEI_IDX_FROMB(idx, mask, 3));
    int k;

#  pragma GCC unroll 16
    for (k = 0; k < GEI_N; k++)
        r->l[k] = _mm256_or_si256(
            _mm256_and_si256(_mm256_permutevar8x32_epi32(a->l[k], i32), ka),
            _mm256_and_si256(_mm256_permutevar8x32_epi32(b->l[k], i32), kb));
}
# else
GEI_TARGET GEI_INLINE void gei_pick(gei_fe *r, const gei_fe *a, const gei_fe *b,
                                    int idx, int mask)
{
    const __m256i i = _mm256_setr_epi64x(GEI_IDX_LANE(idx, 0),
                                         GEI_IDX_LANE(idx, 1),
                                         GEI_IDX_LANE(idx, 2),
                                         GEI_IDX_LANE(idx, 3));
    int k;

#  pragma GCC unroll 16
    for (k = 0; k < GEI_N; k++)
        r->l[k] = _mm256_maskz_permutex2var_epi64((__mmask8)mask, a->l[k], i,
                                                  b->l[k]);
}
# endif

/* r = p1 + p2 - n1 - n2 (any of them may be NULL), normalized */
GEI_TARGET GEI_INLINE void gei_lin(gei_fe *r, const gei_fe *p1, const gei_fe *p2,
                                   const gei_fe *n1, const gei_fe *n2)
{
    __m256i x[GEI_N];
    int k;

# pragma GCC unroll 16
    for (k = 0; k < GEI_N; k++) {
        /* the bias is a multiple of p with limbs above the subtracted ones */
        x[k] = _mm256_set1_epi64x((long long)gei_d2[k]);
        if (p1 != NULL)
            x[k] = _mm256_add_epi64(x[k], p1->l[k]);
        if (p2 != NULL)
            x[k] = _mm256_add_epi64(x[k], p2->l[k]);
        if (n1 != NULL)
            x[k] = _mm256_sub_epi64(x[k], n1->l[k]);
        if (n2 != NULL)
            x[k] = _mm256_sub_epi64(x[k], n2->l[k]);
    }
    gei_carry(x, _mm256_setzero_si256());
# pragma GCC unroll 16
    for (k = 0; k < GEI_N; k++)
        r->l[k] = x[k];
}

/* r = c ? b : a for all lanes, c is 0 or 1, constant time */
GEI_TARGET GEI_INLINE void gei_cmov(gei_fe *r, const gei_fe *a, const gei_fe *b, int c)
{
    /* c is secret: no branch on it */
    c = gost_value_barrier_int(c);
# if defined(GEI_AVX2)
    const __m256i m = _mm256_cmpeq_epi64(_mm256_set1_epi64x(c),
                                         _mm256_set1_epi64x(1));
# else
    __mmask8 m = _mm256_cmpeq_epi64_mask(_mm256_set1_epi64x(c),
                                         _mm256_set1_epi64x(1));
# endif
    int k;

# pragma GCC unroll 16
    for (k = 0; k < GEI_N; k++)
# if defined(GEI_AVX2)
        r->l[k] = _mm256_or_si256(_mm256_andnot_si256(m, a->l[k]),
                                  _mm256_and_si256(m, b->l[k]));
# else
        r->l[k] = _mm256_mask_blend_epi64(m, a->l[k], b->l[k]);
# endif
}

/* r = table[idx] of n entries, every entry is read */
GEI_TARGET static void gei_select(gei_fe *r, const gei_fe *table, int n, int idx)
{
    const __m256i want = _mm256_set1_epi64x(gost_value_barrier_int(idx));
    __m256i cur = _mm256_setzero_si256(), one = _mm256_set1_epi64x(1);
    int i, k;

# pragma GCC unroll 16
    for (k = 0; k < GEI_N; k++)
        r->l[k] = _mm256_setzero_si256();
    for (i = 0; i < n; i++) {
        __m256i m = _mm256_cmpeq_epi64(cur, want);

# pragma GCC unroll 16
        for (k = 0; k < GEI_N; k++)
            r->l[k] = _mm256_or_si256(r->l[k],
                                      _mm256_and_si256(table[i].l[k], m));
        cur = _mm256_add_epi64(cur, one);
    }
}

/* acc = k * D2 (a multiple of p), the start of a sum with subtractions */
GEI_TARGET GEI_INLINE void gei_bias(gei_fe *acc, int k)
{
    int i;

# pragma GCC unroll 16
    for (i = 0; i < GEI_N; i++)
        acc->l[i] = _mm256_set1_epi64x((long long)(gei_d2[i] * (uint64_t)k));
}

/* acc += c * t, c a small constant (negative: covered by gei_bias) */
GEI_TARGET GEI_INLINE void gei_acc(gei_fe *acc, const gei_fe *t, int c)
{
    int i, a = c < 0 ? -c : c;

# pragma GCC unroll 16
    for (i = 0; i < GEI_N; i++) {
        __m256i v = t->l[i], w;

        /* a = 2^s1 + 2^s2 or 2^s1 for the constants of the formulas */
        w = _mm256_slli_epi64(v, __builtin_ctz(a));
        if ((a & (a - 1)) != 0)
            w = _mm256_add_epi64(w, _mm256_slli_epi64(v, 31 - __builtin_clz(a)));
        acc->l[i] = c < 0 ? _mm256_sub_epi64(acc->l[i], w)
                          : _mm256_add_epi64(acc->l[i], w);
    }
}

/* normalizes the limbs of acc (below 2^62) */
GEI_TARGET GEI_INLINE void gei_norm(gei_fe *acc)
{
    gei_carry(acc->l, _mm256_setzero_si256());
}

/*-
 * Conversions, done once per scalar multiplication
 */

/* fiat element to 52-bit limbs */
static void gei_from_fiat(uint64_t *l, const limb_t *x)
{
    unsigned char b[GEI_BYTES + 8];
    uint64_t w;
    int k, i, pos;

    memset(b + GEI_BYTES, 0, 8);
# if defined(GEI_MONT)
    {
        fe_t t;

        GEI_FIAT(from_montgomery)(t, x);
        GEI_FIAT(to_bytes)(b, t);
    }
# else
    GEI_FIAT(to_bytes)(b, x);
# endif
    for (k = 0; k < GEI_N; k++) {
        pos = 52 * k;
        for (w = 0, i = 7; i >= 0; i--)
            w = (w << 8) | b[(pos >> 3) + i];
        l[k] = (w >> (pos & 7)) & GEI_M52;
    }
    OPENSSL_cleanse(b, sizeof(b));
}

/* 52-bit limbs (value below 2^(52N)) to the fiat element, constant time */
static void gei_to_fiat(limb_t *x, const uint64_t *in)
{
    unsigned char b[GEI_BYTES];
    uint64_t l[GEI_N], t, acc;
    int k, nbits, i;

    for (k = 0; k < GEI_N; k++)
        l[k] = in[k];
# if defined(GEI_GENERIC)
    {
        int64_t s[GEI_N], c, neg;
        int j;

        /* below 2^259 < 8 p: subtract 4 p, 2 p, p where possible */
        (void)t;
        for (j = 2; j >= 0; j--) {
            for (k = 0; k < GEI_N; k++)
                s[k] = (int64_t)l[k] - (int64_t)(gei_p[k] << j);
            for (k = 0; k < GEI_N - 1; k++) {
                c = s[k] >> 52; /* arithmetic shift */
                s[k] -= c * ((int64_t)1 << 52);
                s[k + 1] += c;
            }
            neg = gost_value_barrier_i64(s[GEI_N - 1] >> 63);
            for (k = 0; k < GEI_N; k++)
                l[k] = (l[k] & (uint64_t)neg) | ((uint64_t)s[k] & ~(uint64_t)neg);
        }
        OPENSSL_cleanse(s, sizeof(s));
    }
# elif defined(GEI_PLUS)
    {
        int64_t s[GEI_N], neg, c;

        /* l - t p with t = l >> m: in (-t GEI_C, 2^m), plus p if negative */
        t = l[GEI_N - 1] >> GEI_FS;
        for (k = 0; k < GEI_N; k++)
            s[k] = (int64_t)l[k];
        s[GEI_N - 1] &= ((int64_t)1 << GEI_FS) - 1;
        s[0] -= (int64_t)(t * GEI_C);
        for (k = 0; k < GEI_N - 1; k++) {
            c = s[k] >> 52;     /* arithmetic shift */
            s[k] -= c * ((int64_t)1 << 52);
            s[k + 1] += c;
        }
        neg = gost_value_barrier_i64(s[GEI_N - 1] >> 63);
        s[0] += neg & GEI_C;
        s[GEI_N - 1] += neg & ((int64_t)1 << GEI_FS);
        for (k = 0; k < GEI_N - 1; k++) {
            c = s[k] >> 52;
            s[k] -= c * ((int64_t)1 << 52);
            s[k + 1] += c;
        }
        for (k = 0; k < GEI_N; k++)
            l[k] = (uint64_t)s[k];
        OPENSSL_cleanse(s, sizeof(s));
    }
# else
    uint64_t w[GEI_N], ge;
    int pass;

    /* 2^m = GEI_C: below 2^m after two passes */
    for (pass = 0; pass < 2; pass++) {
        t = l[GEI_N - 1] >> GEI_FS;
        l[GEI_N - 1] &= ((uint64_t)1 << GEI_FS) - 1;
        l[0] += t * GEI_C;
        for (k = 0; k < GEI_N - 1; k++) {
            l[k + 1] += l[k] >> 52;
            l[k] &= GEI_M52;
        }
    }
    /* subtract p if l >= p: l + C >= 2^m */
    w[0] = l[0] + GEI_C;
    for (k = 1; k < GEI_N; k++)
        w[k] = l[k];
    for (k = 0; k < GEI_N - 1; k++) {
        w[k + 1] += w[k] >> 52;
        w[k] &= GEI_M52;
    }
    ge = gost_value_barrier_u64(0 - ((w[GEI_N - 1] >> GEI_FS) & 1));
    w[GEI_N - 1] &= ((uint64_t)1 << GEI_FS) - 1;
    for (k = 0; k < GEI_N; k++)
        l[k] = (w[k] & ge) | (l[k] & ~ge);
    OPENSSL_cleanse(w, sizeof(w));
# endif
    /* little-endian bytes */
    for (acc = 0, nbits = 0, i = 0, k = 0; i < GEI_BYTES; i++) {
        if (nbits < 8) {
            acc |= l[k++] << nbits;
            nbits += 52;
        }
        b[i] = (unsigned char)acc;
        acc >>= 8;
        nbits -= 8;
    }
    GEI_FIAT(from_bytes)(x, b);
# if defined(GEI_MONT)
    GEI_FIAT(to_montgomery)(x, x);
# endif
    OPENSSL_cleanse(l, sizeof(l));
    OPENSSL_cleanse(b, sizeof(b));
}

/* lanes of v from four fiat elements (NULL: zero) */
GEI_TARGET static void gei_load4(gei_fe *v, const limb_t *x0, const limb_t *x1,
                                 const limb_t *x2, const limb_t *x3)
{
    uint64_t l[4][GEI_N];
    int k;

    memset(l, 0, sizeof(l));
    if (x0 != NULL)
        gei_from_fiat(l[0], x0);
    if (x1 != NULL)
        gei_from_fiat(l[1], x1);
    if (x2 != NULL)
        gei_from_fiat(l[2], x2);
    if (x3 != NULL)
        gei_from_fiat(l[3], x3);
    for (k = 0; k < GEI_N; k++)
        v->l[k] = _mm256_setr_epi64x((long long)l[0][k], (long long)l[1][k],
                                     (long long)l[2][k], (long long)l[3][k]);
# if defined(GEI_GENERIC)
    {
        /* to the Montgomery domain: x R^2 / R */
        static const uint64_t rr[GEI_N] = GEI_RR;
        gei_fe r2;

        for (k = 0; k < GEI_N; k++)
            r2.l[k] = _mm256_set1_epi64x((long long)rr[k]);
        gei_mul(v, v, &r2);
    }
# endif
    OPENSSL_cleanse(l, sizeof(l));
}

/* lanes of v to fiat elements (NULL: not stored) */
GEI_TARGET static void gei_store4(limb_t *x0, limb_t *x1, limb_t *x2, limb_t *x3,
                                  const gei_fe *v)
{
    uint64_t l[4][GEI_N];
    int k;
# if defined(GEI_GENERIC)
    gei_fe one, x;

    /* out of the Montgomery domain: x / R */
    for (k = 0; k < GEI_N; k++)
        one.l[k] = _mm256_setzero_si256();
    one.l[0] = _mm256_set1_epi64x(1);
    gei_mul(&x, v, &one);
    v = &x;
# endif

    for (k = 0; k < GEI_N; k++) {
        l[0][k] = (uint64_t)_mm256_extract_epi64(v->l[k], 0);
        l[1][k] = (uint64_t)_mm256_extract_epi64(v->l[k], 1);
        l[2][k] = (uint64_t)_mm256_extract_epi64(v->l[k], 2);
        l[3][k] = (uint64_t)_mm256_extract_epi64(v->l[k], 3);
    }
    if (x0 != NULL)
        gei_to_fiat(x0, l[0]);
    if (x1 != NULL)
        gei_to_fiat(x1, l[1]);
    if (x2 != NULL)
        gei_to_fiat(x2, l[2]);
    if (x3 != NULL)
        gei_to_fiat(x3, l[3]);
    OPENSSL_cleanse(l, sizeof(l));
# if defined(GEI_GENERIC)
    OPENSSL_cleanse(&x, sizeof(x));
# endif
}

/*
 * z = 1 / z (fiat element, 0 for 0), constant time: gost_ec_modinv.c is two
 * to five times faster than the inversion of the fiat code
 */
# include "gost_ec_modinv.h"

static gost_modinv_ctx gei_modinv_ctx;
static CRYPTO_ONCE gei_modinv_once = CRYPTO_ONCE_STATIC_INIT;

/* p as little-endian bytes */
static void gei_modinv_init(void)
{
    unsigned char b[GEI_BYTES];
    int i;
# if defined(GEI_GENERIC)
    uint64_t acc = 0;
    int nbits = 0, k = 0;

    for (i = 0; i < GEI_BYTES; i++) {
        if (nbits < 8) {
            acc |= gei_p[k++] << nbits;
            nbits += 52;
        }
        b[i] = (unsigned char)acc;
        acc >>= 8;
        nbits -= 8;
    }
# elif defined(GEI_PLUS)
    unsigned int c = GEI_C;

    /* 2^m + c */
    memset(b, 0, sizeof(b));
    b[GEI_M / 8] |= (unsigned char)(1 << (GEI_M % 8));
    for (i = 0; i < GEI_BYTES; i++, c >>= 8) {
        c += b[i];
        b[i] = (unsigned char)c;
    }
# else
    unsigned int c = GEI_C - 1;

    /* 2^m - 1 - (c - 1) */
    memset(b, 0xff, sizeof(b));
    for (i = 0; i < GEI_BYTES; i++) {
        unsigned int v = b[i] - (c & 0xff);

        b[i] = (unsigned char)v;
        c = (c >> 8) + (v >> 8 & 1);
    }
# endif
    gost_modinv_init(&gei_modinv_ctx, b, GEI_BYTES);
}

static void gei_fiat_inv(limb_t *z)
{
    unsigned char b[GEI_BYTES];
    fe_t t;

    CRYPTO_THREAD_run_once(&gei_modinv_once, gei_modinv_init);
# if defined(GEI_MONT)
    GEI_FIAT(from_montgomery)(t, z);
    GEI_FIAT(to_bytes)(b, t);
# else
    GEI_FIAT(to_bytes)(b, z);
# endif
    gost_modinv(&gei_modinv_ctx, b, b);
    GEI_FIAT(from_bytes)(z, b);
# if defined(GEI_MONT)
    GEI_FIAT(to_montgomery)(z, z);
# endif
    OPENSSL_cleanse(b, sizeof(b));
    OPENSSL_cleanse(t, sizeof(t));
}

#endif                          /* GOST_EC_IFMA_H */
