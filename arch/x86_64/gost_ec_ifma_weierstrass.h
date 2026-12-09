/*
 * Scalar multiplication on the short Weierstrass GOST curves (a = -3) with
 * IFMA (AVX-512 IFMA or AVX-IFMA, see gost_ec_ifma.h), as an alternative
 * to the ECCKiila / fiat-crypto code of ecp_id_*.c.
 * This file is distributed under the same license as OpenSSL
 *
 * Included by an ecp_ifma_id_*.c file after the ECCKiila file (its fiat
 * field arithmetic, tables and scalar recoding), with the definitions
 * listed in gost_ec_ifma.h and
 *  GEI_RNAF_LEN, GEI_WNAF_LEN, GEI_CMB_ROWS, GEI_CMB_SPACING
 *                  sizes used by fixed_smul_cmb(), var_smul_rwnaf() and
 *                  var_smul_wnaf_two() of the curve
 *
 * Layout: a point (X, Y, Z) is one vector, lanes 0 to 2. The complete
 * formulas of Renes, Costello and Batina used by ECCKiila (13 or 14
 * multiplications each for a = -3; 16 or 17 for any a, GEI_A_GENERIC, the
 * CryptoPro test curve) are computed as four (or five) rounds of up to four
 * independent multiplications; the operands of a round are sums of the
 * products of earlier rounds with small coefficients, gathered with
 * permutations. The schedules below were derived mechanically from the
 * formulas of ECCKiila (the same in every ecp_id_*.c file with a = -3).
 * The scalar multiplications repeat the algorithms of ECCKiila, so the
 * results are the same; the constant-time ones stay constant time (table
 * entries are selected with masks, there are no secret-dependent branches).
 */

#if defined(GOST_EC_IFMA)

# include "gost_ec_ifma.h"

# if defined(GEI_MONT)
#  define GEI_FMUL GEI_FIAT(mul)
# else
#  define GEI_FMUL GEI_FIAT(carry_mul)
# endif

/* generated from point_double(), point_add_mixed(), point_add_proj() */
# if !defined(GEI_A_GENERIC)
/* a = -3, bv: b in every lane */
/* p = 2 p, complete (RCB 2016, algorithm 6) */
GEI_TARGET static void gei_w_dbl(gei_fe *p, const gei_fe *bv)
{
    gei_fe m0, m1, m2, m3, l, r, t;

    /* round 1: m2, m5, m0, m1 */
    gei_pick(&l, p, p, GEI_IDX(2, 0, 0, 1), 0xF);
    gei_pick(&r, p, p, GEI_IDX(2, 2, 0, 1), 0xF);
    gei_mul(&m0, &l, &r);
    /* round 2: m3, m4, m6, m9 */
    gei_pick(&l, &m0, p, GEI_IDX(4, 5, 0, 0), 0x7);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 1), 0x8);
    gei_acc(&l, &t, 2);
    gei_norm(&l);
    gei_pick(&r, bv, p, GEI_IDX(5, 6, 0, 0), 0xF);
    gei_mul(&m1, &l, &r);
    /* round 3: m7, m8, m10, m11 */
    gei_bias(&l, 2);
    gei_pick(&t, &m0, &m1, GEI_IDX(6, 6, 0, 0), 0x7);
    gei_acc(&l, &t, -3);
    gei_pick(&t, &m0, &m0, GEI_IDX(3, 3, 0, 0), 0x3);
    gei_acc(&l, &t, 1);
    gei_pick(&t, &m0, &m0, GEI_IDX(1, 1, 0, 0), 0x3);
    gei_acc(&l, &t, 6);
    gei_pick(&t, &m1, &m1, GEI_IDX(0, 0, 0, 1), 0x8);
    gei_acc(&l, &t, 2);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 2, 0), 0x4);
    gei_acc(&l, &t, 3);
    gei_norm(&l);
    gei_bias(&r, 6);
    gei_pick(&t, &m1, &m1, GEI_IDX(2, 0, 3, 3), 0xD);
    gei_acc(&r, &t, 3);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 2, 2), 0xC);
    gei_acc(&r, &t, -3);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 0), 0xC);
    gei_acc(&r, &t, -9);
    gei_pick(&t, &m0, &m0, GEI_IDX(3, 0, 0, 0), 0x1);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m1, &m1, GEI_IDX(0, 0, 0, 0), 0x2);
    gei_acc(&r, &t, 2);
    gei_pick(&t, &m0, &m0, GEI_IDX(1, 0, 0, 0), 0x1);
    gei_acc(&r, &t, -6);
    gei_norm(&r);
    gei_mul(&m2, &l, &r);
    /* round 4: m12 */
    gei_bias(&l, 0);
    gei_pick(&t, &m1, &m1, GEI_IDX(1, 0, 0, 0), 0x1);
    gei_acc(&l, &t, 2);
    gei_norm(&l);
    gei_pick(&r, &m0, &m0, GEI_IDX(3, 0, 0, 0), 0x1);
    gei_mul(&m3, &l, &r);
    /* (X3, Y3, Z3) */
    gei_bias(p, 1);
    gei_pick(&t, &m2, &m2, GEI_IDX(1, 2, 0, 0), 0x3);
    gei_acc(p, &t, 1);
    gei_pick(&t, &m2, &m2, GEI_IDX(0, 0, 0, 0), 0x2);
    gei_acc(p, &t, 1);
    gei_pick(&t, &m3, &m3, GEI_IDX(0, 0, 0, 0), 0x4);
    gei_acc(p, &t, 4);
    gei_pick(&t, &m2, &m2, GEI_IDX(3, 0, 0, 0), 0x1);
    gei_acc(p, &t, -1);
    gei_norm(p);
}

/* p += q, q affine (X, Y), complete (RCB 2016, algorithm 5) */
GEI_TARGET static void gei_w_madd(gei_fe *p, const gei_fe *q, const gei_fe *bv)
{
    gei_fe m0, m1, m2, m3, l, r, t;

    /* round 1: m4, m0, m1, m2 */
    gei_pick(&l, p, q, GEI_IDX(4, 0, 1, 4), 0xF);
    gei_pick(&t, q, q, GEI_IDX(0, 0, 0, 1), 0x8);
    gei_acc(&l, &t, 1);
    gei_norm(&l);
    gei_pick(&r, p, q, GEI_IDX(2, 4, 5, 0), 0xF);
    gei_pick(&t, p, p, GEI_IDX(0, 0, 0, 1), 0x8);
    gei_acc(&r, &t, 1);
    gei_norm(&r);
    gei_mul(&m0, &l, &r);
    /* round 2: m3, m5, m6, m12 */
    gei_bias(&l, 1);
    gei_pick(&t, &m0, p, GEI_IDX(0, 6, 4, 3), 0xE);
    gei_acc(&l, &t, 1);
    gei_pick(&t, &m0, q, GEI_IDX(5, 0, 0, 0), 0x5);
    gei_acc(&l, &t, 1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 1), 0x8);
    gei_acc(&l, &t, -1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 2), 0x8);
    gei_acc(&l, &t, -1);
    gei_norm(&l);
    gei_bias(&r, 2);
    gei_pick(&t, bv, p, GEI_IDX(6, 0, 0, 0), 0x7);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 1), 0x8);
    gei_acc(&r, &t, 3);
    gei_pick(&t, p, p, GEI_IDX(0, 0, 0, 2), 0x8);
    gei_acc(&r, &t, -3);
    gei_norm(&r);
    gei_mul(&m1, &l, &r);
    /* round 3: m7, m8, m9, m10 */
    gei_bias(&l, 2);
    gei_pick(&t, &m0, &m1, GEI_IDX(4, 0, 2, 3), 0xD);
    gei_acc(&l, &t, 1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 1, 0, 0), 0x6);
    gei_acc(&l, &t, 3);
    gei_pick(&t, &m1, p, GEI_IDX(0, 6, 1, 0), 0x6);
    gei_acc(&l, &t, -3);
    gei_pick(&t, p, p, GEI_IDX(1, 0, 0, 0), 0x1);
    gei_acc(&l, &t, 1);
    gei_pick(&t, p, p, GEI_IDX(0, 0, 0, 0), 0x4);
    gei_acc(&l, &t, 3);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 1), 0x8);
    gei_acc(&l, &t, -1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 2), 0x8);
    gei_acc(&l, &t, -1);
    gei_norm(&l);
    gei_bias(&r, 6);
    gei_pick(&t, &m0, &m1, GEI_IDX(6, 6, 5, 0), 0xF);
    gei_acc(&r, &t, 3);
    gei_pick(&t, &m0, &m1, GEI_IDX(1, 1, 0, 5), 0xF);
    gei_acc(&r, &t, -3);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 2, 2), 0xC);
    gei_acc(&r, &t, 1);
    gei_pick(&t, p, p, GEI_IDX(2, 2, 0, 0), 0x3);
    gei_acc(&r, &t, -9);
    gei_pick(&t, p, p, GEI_IDX(0, 0, 0, 0), 0x8);
    gei_acc(&r, &t, 3);
    gei_pick(&t, p, p, GEI_IDX(0, 0, 0, 0), 0x4);
    gei_acc(&r, &t, -3);
    gei_norm(&r);
    gei_mul(&m2, &l, &r);
    /* round 4: m11 */
    gei_pick(&l, &m1, &m1, GEI_IDX(0, 0, 0, 0), 0x1);
    gei_pick(&t, p, p, GEI_IDX(1, 0, 0, 0), 0x1);
    gei_acc(&l, &t, 1);
    gei_norm(&l);
    gei_bias(&r, 3);
    gei_pick(&t, &m0, &m0, GEI_IDX(2, 0, 0, 0), 0x1);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m1, &m1, GEI_IDX(1, 0, 0, 0), 0x1);
    gei_acc(&r, &t, 3);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 0), 0x1);
    gei_acc(&r, &t, -3);
    gei_pick(&t, p, p, GEI_IDX(0, 0, 0, 0), 0x1);
    gei_acc(&r, &t, -3);
    gei_norm(&r);
    gei_mul(&m3, &l, &r);
    /* (X3, Y3, Z3) */
    gei_bias(p, 1);
    gei_pick(&t, &m1, &m2, GEI_IDX(7, 5, 3, 0), 0x7);
    gei_acc(p, &t, 1);
    gei_pick(&t, &m2, &m3, GEI_IDX(0, 2, 4, 0), 0x6);
    gei_acc(p, &t, 1);
    gei_pick(&t, &m2, &m2, GEI_IDX(0, 0, 0, 0), 0x1);
    gei_acc(p, &t, -1);
    gei_norm(p);
}

/* p += q, complete (RCB 2016, algorithm 4) */
GEI_TARGET static void gei_w_padd(gei_fe *p, const gei_fe *q, const gei_fe *bv)
{
    gei_fe m0, m1, m2, m3, l, r, t;

    /* round 1: m0, m2, m5, m1 */
    gei_pick(&l, p, p, GEI_IDX(0, 2, 0, 1), 0xF);
    gei_pick(&t, p, p, GEI_IDX(0, 0, 2, 0), 0x4);
    gei_acc(&l, &t, 1);
    gei_norm(&l);
    gei_pick(&r, q, q, GEI_IDX(0, 2, 0, 1), 0xF);
    gei_pick(&t, q, q, GEI_IDX(0, 0, 2, 0), 0x4);
    gei_acc(&r, &t, 1);
    gei_norm(&r);
    gei_mul(&m0, &l, &r);
    /* round 2: m3, m4, m6, m7 */
    gei_bias(&l, 1);
    gei_pick(&t, &m0, p, GEI_IDX(4, 5, 1, 2), 0xF);
    gei_acc(&l, &t, 1);
    gei_pick(&t, p, p, GEI_IDX(1, 2, 0, 0), 0x3);
    gei_acc(&l, &t, 1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 0), 0x8);
    gei_acc(&l, &t, -1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 1), 0x8);
    gei_acc(&l, &t, -1);
    gei_norm(&l);
    gei_pick(&r, bv, q, GEI_IDX(4, 5, 0, 0), 0xF);
    gei_pick(&t, q, q, GEI_IDX(1, 2, 0, 0), 0x3);
    gei_acc(&r, &t, 1);
    gei_norm(&r);
    gei_mul(&m1, &l, &r);
    /* round 3: m8, m9, m10, m11 */
    gei_bias(&l, 5);
    gei_pick(&t, &m0, &m1, GEI_IDX(5, 0, 3, 4), 0xD);
    gei_acc(&l, &t, 1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 2, 0), 0x6);
    gei_acc(&l, &t, 3);
    gei_pick(&t, &m0, &m0, GEI_IDX(3, 0, 0, 0), 0x9);
    gei_acc(&l, &t, -1);
    gei_pick(&t, &m0, &m0, GEI_IDX(1, 0, 0, 3), 0x9);
    gei_acc(&l, &t, -1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 1, 0, 0), 0x6);
    gei_acc(&l, &t, -3);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 1, 0), 0x4);
    gei_acc(&l, &t, -3);
    gei_pick(&t, &m1, &m1, GEI_IDX(0, 0, 2, 0), 0x4);
    gei_acc(&l, &t, -3);
    gei_norm(&l);
    gei_bias(&r, 6);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 2, 0), 0xF);
    gei_acc(&r, &t, -3);
    gei_pick(&t, &m0, &m1, GEI_IDX(7, 7, 0, 2), 0xF);
    gei_acc(&r, &t, 3);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 3, 3), 0xC);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m0, &m0, GEI_IDX(1, 1, 0, 0), 0x3);
    gei_acc(&r, &t, -9);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 1, 0), 0x4);
    gei_acc(&r, &t, 3);
    gei_pick(&t, &m1, &m1, GEI_IDX(0, 0, 2, 0), 0x4);
    gei_acc(&r, &t, 3);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 1), 0x8);
    gei_acc(&r, &t, -3);
    gei_pick(&t, &m1, &m1, GEI_IDX(0, 0, 0, 2), 0x8);
    gei_acc(&r, &t, -3);
    gei_norm(&r);
    gei_mul(&m2, &l, &r);
    /* round 4: m12, m13 */
    gei_bias(&l, 1);
    gei_pick(&t, &m1, &m1, GEI_IDX(1, 0, 0, 0), 0x3);
    gei_acc(&l, &t, 1);
    gei_pick(&t, &m0, &m0, GEI_IDX(3, 0, 0, 0), 0x3);
    gei_acc(&l, &t, -1);
    gei_pick(&t, &m0, &m0, GEI_IDX(1, 3, 0, 0), 0x3);
    gei_acc(&l, &t, -1);
    gei_norm(&l);
    gei_bias(&r, 2);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 0), 0x3);
    gei_acc(&r, &t, 3);
    gei_pick(&t, &m0, &m0, GEI_IDX(2, 1, 0, 0), 0x3);
    gei_acc(&r, &t, -3);
    gei_pick(&t, &m0, &m0, GEI_IDX(3, 0, 0, 0), 0x1);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m0, &m0, GEI_IDX(1, 0, 0, 0), 0x1);
    gei_acc(&r, &t, 3);
    gei_pick(&t, &m1, &m1, GEI_IDX(2, 0, 0, 0), 0x1);
    gei_acc(&r, &t, 3);
    gei_norm(&r);
    gei_mul(&m3, &l, &r);
    /* (X3, Y3, Z3) */
    gei_bias(p, 1);
    gei_pick(&t, &m2, &m3, GEI_IDX(3, 2, 4, 0), 0x7);
    gei_acc(p, &t, 1);
    gei_pick(&t, &m2, &m3, GEI_IDX(0, 1, 5, 0), 0x6);
    gei_acc(p, &t, 1);
    gei_pick(&t, &m2, &m2, GEI_IDX(0, 0, 0, 0), 0x1);
    gei_acc(p, &t, -1);
    gei_norm(p);
}
# else
/* any a, bv: (a, 3 b) */
/* p = 2 p, complete (RCB 2016, algorithm 3) */
GEI_TARGET static void gei_w_dbl(gei_fe *p, const gei_fe *bv)
{
    gei_fe m0, m1, m2, m3, l, r, t;

    /* round 1: m2, m0, m5, m1 */
    gei_pick(&l, p, p, GEI_IDX(2, 0, 0, 1), 0xF);
    gei_pick(&r, p, p, GEI_IDX(2, 0, 2, 1), 0xF);
    gei_mul(&m0, &l, &r);
    /* round 2: m11, m3, m4, m6 */
    gei_pick(&l, &m0, p, GEI_IDX(0, 4, 5, 0), 0x7);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 2), 0x8);
    gei_acc(&l, &t, 2);
    gei_norm(&l);
    gei_pick(&r, bv, p, GEI_IDX(0, 5, 6, 0), 0xF);
    gei_mul(&m1, &l, &r);
    /* round 3: m7, m10, m12, m15 */
    gei_bias(&l, 1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 1, 0), 0x5);
    gei_acc(&l, &t, 1);
    gei_pick(&t, &m0, &m1, GEI_IDX(0, 2, 0, 6), 0xA);
    gei_acc(&l, &t, 2);
    gei_pick(&t, &m1, &m1, GEI_IDX(0, 0, 0, 0), 0x4);
    gei_acc(&l, &t, -1);
    gei_norm(&l);
    gei_pick(&r, &m0, bv, GEI_IDX(5, 5, 4, 3), 0xF);
    gei_mul(&m2, &l, &r);
    /* round 4: m8, m9, m13, m14 */
    gei_bias(&l, 1);
    gei_pick(&t, &m1, &m1, GEI_IDX(0, 1, 0, 2), 0xA);
    gei_acc(&l, &t, 2);
    gei_pick(&t, &m0, &m1, GEI_IDX(3, 0, 4, 0), 0x5);
    gei_acc(&l, &t, 1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 1, 0), 0x4);
    gei_acc(&l, &t, 3);
    gei_pick(&t, &m1, &m1, GEI_IDX(3, 0, 0, 0), 0x1);
    gei_acc(&l, &t, -1);
    gei_pick(&t, &m2, &m2, GEI_IDX(0, 0, 0, 0), 0x1);
    gei_acc(&l, &t, -1);
    gei_norm(&l);
    gei_bias(&r, 1);
    gei_pick(&t, &m0, &m2, GEI_IDX(3, 3, 5, 5), 0xF);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m2, &m2, GEI_IDX(0, 0, 2, 2), 0xD);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m1, &m1, GEI_IDX(3, 0, 0, 0), 0x1);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m1, &m1, GEI_IDX(0, 3, 0, 0), 0x2);
    gei_acc(&r, &t, -1);
    gei_pick(&t, &m2, &m2, GEI_IDX(0, 0, 0, 0), 0x2);
    gei_acc(&r, &t, -1);
    gei_norm(&r);
    gei_mul(&m3, &l, &r);
    /* (X3, Y3, Z3) */
    gei_bias(p, 1);
    gei_pick(&t, &m3, &m3, GEI_IDX(1, 2, 0, 0), 0x3);
    gei_acc(p, &t, 1);
    gei_pick(&t, &m3, &m3, GEI_IDX(0, 0, 0, 0), 0x2);
    gei_acc(p, &t, 1);
    gei_pick(&t, &m2, &m2, GEI_IDX(0, 0, 3, 0), 0x4);
    gei_acc(p, &t, 4);
    gei_pick(&t, &m3, &m3, GEI_IDX(3, 0, 0, 0), 0x1);
    gei_acc(p, &t, -1);
    gei_norm(p);
}

/* p += q, q affine (X, Y), complete (RCB 2016, algorithm 2) */
GEI_TARGET static void gei_w_madd(gei_fe *p, const gei_fe *q, const gei_fe *bv)
{
    gei_fe m0, m1, m2, m3, l, r, t;

    /* round 1: m0, m3, m8, m1 */
    gei_pick(&l, p, q, GEI_IDX(0, 4, 2, 1), 0xF);
    gei_pick(&r, bv, q, GEI_IDX(4, 0, 0, 5), 0xD);
    gei_pick(&t, p, p, GEI_IDX(0, 2, 0, 0), 0x2);
    gei_acc(&r, &t, 1);
    gei_mul(&m0, &l, &r);
    /* round 2: m2, m4, m5, m6 */
    gei_pick(&l, p, q, GEI_IDX(4, 5, 0, 2), 0xF);
    gei_pick(&t, &m0, q, GEI_IDX(5, 0, 1, 0), 0x5);
    gei_acc(&l, &t, 1);
    gei_norm(&l);
    gei_pick(&r, bv, p, GEI_IDX(4, 6, 0, 1), 0xF);
    gei_pick(&t, p, p, GEI_IDX(1, 0, 0, 0), 0x1);
    gei_acc(&r, &t, 1);
    gei_norm(&r);
    gei_mul(&m1, &l, &r);
    /* round 3: m9, m10, m7, m13 */
    gei_bias(&l, 1);
    gei_pick(&t, &m0, &m1, GEI_IDX(1, 0, 3, 4), 0xF);
    gei_acc(&l, &t, 1);
    gei_pick(&t, &m0, &m1, GEI_IDX(0, 2, 6, 0), 0xE);
    gei_acc(&l, &t, -1);
    gei_pick(&t, &m0, &m1, GEI_IDX(0, 0, 7, 3), 0xC);
    gei_acc(&l, &t, -1);
    gei_pick(&t, p, p, GEI_IDX(0, 0, 0, 0), 0x1);
    gei_acc(&l, &t, 1);
    gei_norm(&l);
    gei_bias(&r, 1);
    gei_pick(&t, &m0, bv, GEI_IDX(5, 4, 3, 3), 0xF);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m1, &m1, GEI_IDX(0, 0, 2, 0), 0x4);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m1, &m1, GEI_IDX(0, 0, 3, 0), 0x4);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m1, &m1, GEI_IDX(0, 0, 0, 2), 0x8);
    gei_acc(&r, &t, -1);
    gei_pick(&t, &m1, &m1, GEI_IDX(0, 0, 0, 3), 0x8);
    gei_acc(&r, &t, -1);
    gei_norm(&r);
    gei_mul(&m2, &l, &r);
    /* round 4: m11, m12, m14, m15 */
    gei_bias(&l, 1);
    gei_pick(&t, &m0, &m1, GEI_IDX(2, 5, 4, 5), 0xF);
    gei_acc(&l, &t, 1);
    gei_pick(&t, p, p, GEI_IDX(0, 1, 0, 1), 0xA);
    gei_acc(&l, &t, 1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 0), 0x1);
    gei_acc(&l, &t, 3);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 0), 0x4);
    gei_acc(&l, &t, -1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 3, 0), 0x4);
    gei_acc(&l, &t, -1);
    gei_norm(&l);
    gei_pick(&r, &m0, &m2, GEI_IDX(5, 5, 2, 3), 0xF);
    gei_pick(&t, &m1, &m2, GEI_IDX(4, 4, 0, 2), 0xB);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m1, &m1, GEI_IDX(0, 0, 0, 3), 0x8);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 0), 0x4);
    gei_acc(&r, &t, 3);
    gei_norm(&r);
    gei_mul(&m3, &l, &r);
    /* (X3, Y3, Z3) */
    gei_bias(p, 1);
    gei_pick(&t, &m2, &m3, GEI_IDX(3, 4, 6, 0), 0x7);
    gei_acc(p, &t, 1);
    gei_pick(&t, &m2, &m3, GEI_IDX(0, 2, 7, 0), 0x6);
    gei_acc(p, &t, 1);
    gei_pick(&t, &m3, &m3, GEI_IDX(1, 0, 0, 0), 0x1);
    gei_acc(p, &t, -1);
    gei_norm(p);
}

/* p += q, complete (RCB 2016, algorithm 1) */
GEI_TARGET static void gei_w_padd(gei_fe *p, const gei_fe *q, const gei_fe *bv)
{
    gei_fe m0, m1, m2, m3, m4, l, r, t;

    /* round 1: m2, m0, m4, m1 */
    gei_pick(&l, p, p, GEI_IDX(2, 0, 0, 1), 0xF);
    gei_pick(&t, p, p, GEI_IDX(0, 0, 2, 0), 0x4);
    gei_acc(&l, &t, 1);
    gei_norm(&l);
    gei_pick(&r, q, q, GEI_IDX(2, 0, 0, 1), 0xF);
    gei_pick(&t, q, q, GEI_IDX(0, 0, 2, 0), 0x4);
    gei_acc(&r, &t, 1);
    gei_norm(&r);
    gei_mul(&m0, &l, &r);
    /* round 2: m9, m3, m5, m6 */
    gei_bias(&l, 1);
    gei_pick(&t, &m0, p, GEI_IDX(0, 4, 5, 2), 0xF);
    gei_acc(&l, &t, 1);
    gei_pick(&t, p, p, GEI_IDX(0, 1, 2, 0), 0x6);
    gei_acc(&l, &t, 1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 1), 0x8);
    gei_acc(&l, &t, -1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 0), 0x8);
    gei_acc(&l, &t, -1);
    gei_norm(&l);
    gei_pick(&r, bv, q, GEI_IDX(0, 4, 5, 0), 0xF);
    gei_pick(&t, q, q, GEI_IDX(0, 1, 2, 0), 0x6);
    gei_acc(&r, &t, 1);
    gei_norm(&r);
    gei_mul(&m1, &l, &r);
    /* round 3: m7, m10, m11, m15 */
    gei_bias(&l, 1);
    gei_pick(&t, &m0, &m1, GEI_IDX(0, 2, 1, 5), 0xF);
    gei_acc(&l, &t, 1);
    gei_pick(&t, &m0, &m1, GEI_IDX(0, 1, 4, 1), 0xE);
    gei_acc(&l, &t, -1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 3), 0xA);
    gei_acc(&l, &t, -1);
    gei_norm(&l);
    gei_pick(&r, &m1, bv, GEI_IDX(5, 5, 4, 0), 0xF);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 1), 0x8);
    gei_acc(&r, &t, 3);
    gei_norm(&r);
    gei_mul(&m2, &l, &r);
    /* round 4: m8, m12, m13, m14 */
    gei_bias(&l, 1);
    gei_pick(&t, &m0, &m1, GEI_IDX(3, 4, 6, 5), 0xF);
    gei_acc(&l, &t, 1);
    gei_pick(&t, &m0, &m1, GEI_IDX(7, 0, 3, 1), 0xD);
    gei_acc(&l, &t, -1);
    gei_pick(&t, &m0, &m2, GEI_IDX(4, 0, 0, 3), 0xD);
    gei_acc(&l, &t, -1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 1, 0, 0), 0x2);
    gei_acc(&l, &t, 3);
    gei_norm(&l);
    gei_bias(&r, 1);
    gei_pick(&t, &m0, &m2, GEI_IDX(3, 5, 5, 3), 0xF);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m2, &m2, GEI_IDX(0, 2, 2, 0), 0x7);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m1, &m1, GEI_IDX(3, 0, 0, 0), 0x1);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m1, &m1, GEI_IDX(0, 0, 0, 3), 0x8);
    gei_acc(&r, &t, -1);
    gei_pick(&t, &m2, &m2, GEI_IDX(0, 0, 0, 0), 0x8);
    gei_acc(&r, &t, -1);
    gei_norm(&r);
    gei_mul(&m3, &l, &r);
    /* round 5: m16 */
    gei_bias(&l, 1);
    gei_pick(&t, &m1, &m1, GEI_IDX(2, 0, 0, 0), 0x1);
    gei_acc(&l, &t, 1);
    gei_pick(&t, &m0, &m0, GEI_IDX(3, 0, 0, 0), 0x1);
    gei_acc(&l, &t, -1);
    gei_pick(&t, &m0, &m0, GEI_IDX(0, 0, 0, 0), 0x1);
    gei_acc(&l, &t, -1);
    gei_norm(&l);
    gei_pick(&r, &m0, &m0, GEI_IDX(3, 0, 0, 0), 0x1);
    gei_pick(&t, &m1, &m1, GEI_IDX(3, 0, 0, 0), 0x1);
    gei_acc(&r, &t, 1);
    gei_pick(&t, &m2, &m2, GEI_IDX(0, 0, 0, 0), 0x1);
    gei_acc(&r, &t, 1);
    gei_norm(&r);
    gei_mul(&m4, &l, &r);
    /* (X3, Y3, Z3) */
    gei_bias(p, 1);
    gei_pick(&t, &m2, &m3, GEI_IDX(7, 5, 3, 0), 0x7);
    gei_acc(p, &t, 1);
    gei_pick(&t, &m3, &m4, GEI_IDX(0, 0, 4, 0), 0x6);
    gei_acc(p, &t, 1);
    gei_pick(&t, &m3, &m3, GEI_IDX(2, 0, 0, 0), 0x1);
    gei_acc(p, &t, -1);
    gei_norm(p);
}
# endif

/* (X, -Y, Z) */
GEI_TARGET GEI_INLINE void gei_w_neg(gei_fe *r, const gei_fe *a)
{
    gei_fe p, n;

    gei_pick(&p, a, a, GEI_IDX(0, 0, 2, 0), 0x5);
    gei_pick(&n, a, a, GEI_IDX(0, 1, 0, 0), 0x2);
    gei_lin(r, &p, NULL, &n, NULL);
}

/* the point at infinity (0, 1, 0) */
GEI_TARGET static void gei_w_inf(gei_fe *p)
{
    int k;

    for (k = 0; k < GEI_N; k++)
        p->l[k] = _mm256_setzero_si256();
    p->l[0] = _mm256_setr_epi64x(0, 1, 0, 0);
}

/* projective point (lanes 0 to 2) to affine, as ECCKiila does */
GEI_TARGET static void gei_w_finish(pt_aff_t *out, const gei_fe *p)
{
    pt_prj_t q;

    gei_store4(q.X, q.Y, q.Z, NULL, p);
    gei_fiat_inv(q.Z);
    GEI_FMUL(out->X, q.X, q.Z);
    GEI_FMUL(out->Y, q.Y, q.Z);
    OPENSSL_cleanse(&q, sizeof(q));
}

/*-
 * b in every lane (a and 3 b for GEI_A_GENERIC), and the comb table of the
 * generator, built once: entries k and k + 8 of a row as (X, Y, X', Y')
 */
static gei_fe gei_w_b __attribute__((aligned(32)));
static gei_fe gei_cmb[GEI_CMB_ROWS][DRADIX / 4] __attribute__((aligned(32)));
static CRYPTO_ONCE gei_cmb_once = CRYPTO_ONCE_STATIC_INIT;

GEI_TARGET static void gei_cmb_init(void)
{
    int i, k;

# if defined(GEI_A_GENERIC)
    gei_load4(&gei_w_b, const_a, const_b3, NULL, NULL);
# else
    gei_load4(&gei_w_b, const_b, const_b, const_b, const_b);
# endif
    for (i = 0; i < GEI_CMB_ROWS; i++)
        for (k = 0; k < DRADIX / 4; k++)
            gei_load4(&gei_cmb[i][k], lut_cmb[i][k].X, lut_cmb[i][k].Y,
                      lut_cmb[i][k + DRADIX / 4].X, lut_cmb[i][k + DRADIX / 4].Y);
}

/* r = (X, Y, 0, 0) of entry d of row j of the comb table, constant time */
GEI_TARGET static void gei_w_cmb_entry(gei_fe *r, int j, int d)
{
    /* lanes 2 and 3 for d >= 8 */
    const int s = (d >> 2) & 2;
    gei_fe v;

    gei_select(&v, gei_cmb[j], DRADIX / 4, d & (DRADIX / 4 - 1));
    gei_pick(r, &v, &v, GEI_IDX(s, s + 1, 0, 0), 0x3);
}

/* t[i] = (2 i + 1) t[0], i < n, t[0] projective */
GEI_TARGET static void gei_w_precomp_prj(gei_fe *t, int n)
{
    gei_fe two;
    int i;

    two = t[0];
    gei_w_dbl(&two, &gei_w_b);
    for (i = 1; i < n; i++) {
        t[i] = two;
        gei_w_padd(&t[i], &t[i - 1], &gei_w_b);
    }
}

/* odd multiples of P (affine): precomp_wnaf() */
GEI_TARGET static void gei_w_precomp(gei_fe *t, const pt_aff_t *P)
{
    gei_load4(&t[0], P->X, P->Y, const_one, NULL);
    gei_w_precomp_prj(t, DRADIX / 2);
}

# if defined(GEI_GLV)
/*-
 * GLV method: the curve file defines
 * an endomorphism psi with psi(P) = lambda P on the group (cofactor 1) as a
 * chain of isogenies
 *     phi(x, y) = (N(x) / K(x)^2, y M(x) / K(x)^3),
 * deg K = d, deg N = 2 d + 1, deg M = n = 3 d, and an isomorphism
 * (x, y) -> (u^-2 x, u^-3 y) back to the curve. A step evaluates N, K and M
 * at (X : Z) in lanes 0 to 2 by Horner's rule, all padded to degree n:
 *     N~ = N^(X, Z) Z^(d - 1), K~ = K^(X, Z) Z^(2 d), M^ = M^(X, Z)
 * (the homogeneous forms), and maps (X : Y : Z) to
 *     (N~ K~ Z^n : Y M^ Z^(2 n - 1) : K~^3).
 * The kernels have no rational points, so K~ is not zero.
 * A scalar is split as k = k1 + k2 lambda mod q with |k1|, |k2| below 2^130
 * (Babai rounding in the lattice of (x, y), x + y lambda = 0 mod q), which
 * halves the doublings: a G + b P = a1 G + a2 psi(G) + b1 P + b2 psi(P) for
 * the verification (variable time), k P = k1 P + k2 psi(P) in constant time.
 */
#  define GEI_GLV_LEN 131         /* wNAF digits of a value below 2^130 */
#  define GEI_GLV_MAXN 9          /* the largest step degree n */

GEI_TARGET GEI_INLINE void gei_glv_load(gei_fe *v, const uint64_t (*c)[4])
{
    int k;

#  pragma GCC unroll 16
    for (k = 0; k < GEI_N; k++)
        v->l[k] = _mm256_load_si256((const __m256i *)c[k]);
}

/* r = psi(p), p projective (lanes 0 to 2), not the point at infinity */
GEI_TARGET static void gei_glv_psi(gei_fe *r, const gei_fe *p)
{
    const uint64_t (*c)[GEI_N][4] = gei_glv_coef;
    gei_fe x, y, z, zp[GEI_GLV_MAXN + 1], acc, t, u;
    int s, i, n = 0;

    *r = *p;
    for (s = 0; s < GEI_GLV_STEPS; s++, c += n + 1) {
        n = gei_glv_deg[s];
        gei_pick(&x, r, r, GEI_IDX(0, 0, 0, 0), 0xf);
        gei_pick(&y, r, r, GEI_IDX(1, 1, 1, 1), 0xf);
        gei_pick(&z, r, r, GEI_IDX(2, 2, 2, 2), 0xf);
        zp[1] = z;
        for (i = 2; i <= n; i++)
            gei_mul(&zp[i], &zp[i - 1], &z);
        /* c[i]: the coefficients of x^(n - i), times Z^i */
        gei_glv_load(&acc, c[0]);
        for (i = 1; i <= n; i++) {
            gei_glv_load(&t, c[i]);
            gei_mul(&t, &t, &zp[i]);
            gei_mul(&acc, &acc, &x);
            gei_lin(&acc, &acc, &t, NULL, NULL);
        }
        /* (N~, K~, M^) (K~, K~, Y) (Z^n, K~, Z^(2 n - 1)) */
        gei_pick(&t, &acc, &y, GEI_IDX(1, 1, 4, 0), 0x7);
        gei_mul(&u, &acc, &t);
        gei_mul(&t, &zp[n], &zp[n - 1]);
        gei_pick(&t, &zp[n], &t, GEI_IDX(0, 0, 4, 0), 0x7);
        gei_pick(&t, &t, &acc, GEI_IDX(0, 5, 2, 0), 0x7);
        gei_mul(&u, &u, &t);
        gei_pick(r, &u, &u, GEI_IDX(0, 2, 1, 0), 0x7);
    }
    gei_glv_load(&t, gei_glv_iso);
    gei_mul(r, r, &t);
}

/*
 * wNAF widths: G and psi(G) have fixed tables of odd multiples (X, Y, 0, 0),
 * built once; P and psi(P) projective tables, built for each call
 */
#  ifndef GEI_GLV_WG
#   define GEI_GLV_WG 7
#  endif
#  ifndef GEI_GLV_WP
#   define GEI_GLV_WP 5
#  endif
static gei_fe gei_glv_tg[2][1 << (GEI_GLV_WG - 2)] __attribute__((aligned(32)));
static CRYPTO_ONCE gei_glv_once = CRYPTO_ONCE_STATIC_INIT;

GEI_TARGET static void gei_glv_init(void)
{
    gei_fe t[1 << (GEI_GLV_WG - 2)], v;
    pt_aff_t a;
    int d;

    gei_load4(&t[0], lut_cmb[0][0].X, lut_cmb[0][0].Y, const_one, NULL);
    gei_w_precomp_prj(t, 1 << (GEI_GLV_WG - 2));
    for (d = 0; d < 1 << (GEI_GLV_WG - 2); d++) {
        gei_w_finish(&a, &t[d]);
        gei_load4(&gei_glv_tg[0][d], a.X, a.Y, NULL, NULL);
        gei_glv_psi(&v, &t[d]);
        gei_w_finish(&a, &v);
        gei_load4(&gei_glv_tg[1][d], a.X, a.Y, NULL, NULL);
    }
    OPENSSL_cleanse(&a, sizeof(a));
}

/*
 * width-w NAF of k (32 bytes little-endian, below 2^130): odd digits in
 * (-2^(w-1), 2^(w-1)), at most GEI_GLV_LEN of them
 */
static void gei_glv_naf(int8_t out[GEI_GLV_LEN], const unsigned char k[32], int w)
{
    uint64_t v[3] = {0, 0, 0}, c;
    int i, d;

    for (i = 0; i < 17; i++)
        v[i / 8] |= (uint64_t)k[i] << (8 * (i % 8));
    for (i = 0; i < GEI_GLV_LEN; i++) {
        d = 0;
        if (v[0] & 1) {
            d = (int)(v[0] & ((1U << w) - 1));
            if (d >= 1 << (w - 1))
                d -= 1 << w;
            /* v -= d */
            if (d > 0) {
                c = v[0] < (uint64_t)d;
                v[0] -= (uint64_t)d;
                v[1] -= c;
                v[2] -= c && v[1] == UINT64_MAX;
            } else {
                v[0] += (uint64_t)-d;
                c = v[0] < (uint64_t)-d;
                v[1] += c;
                v[2] += c && v[1] == 0;
            }
        }
        out[i] = (int8_t)d;
        v[0] = (v[0] >> 1) | (v[1] << 63);
        v[1] = (v[1] >> 1) | (v[2] << 63);
        v[2] >>= 1;
    }
}

/* r = a b mod 2^512, two's complement */
static void gei_glv_mul(uint64_t r[8], const uint64_t a[8], const uint64_t b[8])
{
    uint64_t t[8] = {0};
    unsigned __int128 acc;
    int i, j;

    for (i = 0; i < 8; i++) {
        acc = 0;
        for (j = 0; i + j < 8; j++) {
            acc += (unsigned __int128)a[i] * b[j] + t[i + j];
            t[i + j] = (uint64_t)acc;
            acc >>= 64;
        }
    }
    memcpy(r, t, sizeof(t));
}

/* r = a + s b mod 2^512, s = 1 or -1 */
static void gei_glv_add(uint64_t r[8], const uint64_t a[8], const uint64_t b[8],
                        int s)
{
    unsigned __int128 acc = s < 0;
    int i;

    for (i = 0; i < 8; i++) {
        acc += (unsigned __int128)a[i] + (s < 0 ? ~b[i] : b[i]);
        r[i] = (uint64_t)acc;
        acc >>= 64;
    }
}

/* c = round(k g / 2^256) */
static void gei_glv_round(uint64_t c[8], const uint64_t k[8], const uint64_t g[8])
{
    static const uint64_t half[8] = {0, 0, 0, (uint64_t)1 << 63, 0, 0, 0, 0};
    uint64_t t[8];
    int i;

    gei_glv_mul(t, k, g);
    gei_glv_add(t, t, half, 1);
    for (i = 0; i < 4; i++) {
        c[i] = t[i + 4];
        c[i + 4] = gost_value_barrier_u64(0 - (t[7] >> 63));
    }
}

/*
 * |v| as 32 little-endian bytes and its sign, constant time; 0 if
 * |v| >= 2^130, which the bounds of the basis rule out (|k1|, |k2| are below
 * |a1| + |a2| and |b1| + |b2|, both below 2^129)
 */
static int gei_glv_out(unsigned char out[32], int *neg, const uint64_t v[8])
{
    uint64_t m[8], mask = gost_value_barrier_u64(0 - (v[7] >> 63));
    uint64_t c = mask & 1, hi;
    int i;

    for (i = 0; i < 8; i++) {
        m[i] = (v[i] ^ mask) + c;
        c = m[i] < c;
    }
    *neg = (int)(mask & 1);
    hi = (m[2] >> 2) | m[3] | m[4] | m[5] | m[6] | m[7];
    for (i = 0; i < 32; i++)
        out[i] = (unsigned char)(m[i / 8] >> (8 * (i % 8)));
    OPENSSL_cleanse(m, sizeof(m));
    return hi == 0;
}

/* k = k1 + k2 lambda mod q (32-byte little-endian values), constant time */
static int gei_glv_split(unsigned char k1[32], int *n1, unsigned char k2[32],
                         int *n2, const unsigned char k[32])
{
    uint64_t kk[8] = {0}, c1[8], c2[8], t[8], r[8];
    int i, ok;

    for (i = 0; i < 32; i++)
        kk[i / 8] |= (uint64_t)k[i] << (8 * (i % 8));
    gei_glv_round(c1, kk, gei_glv_g1);
    gei_glv_round(c2, kk, gei_glv_g2);
    /* k1 = k - c1 a1 - c2 a2 */
    gei_glv_mul(t, c1, gei_glv_a1);
    gei_glv_add(r, kk, t, -1);
    gei_glv_mul(t, c2, gei_glv_a2);
    gei_glv_add(r, r, t, -1);
    ok = gei_glv_out(k1, n1, r);
    /* k2 = -c1 b1 - c2 b2 */
    memset(r, 0, sizeof(r));
    gei_glv_mul(t, c1, gei_glv_b1);
    gei_glv_add(r, r, t, -1);
    gei_glv_mul(t, c2, gei_glv_b2);
    gei_glv_add(r, r, t, -1);
    ok &= gei_glv_out(k2, n2, r);
    OPENSSL_cleanse(kk, sizeof(kk));
    OPENSSL_cleanse(c1, sizeof(c1));
    OPENSSL_cleanse(c2, sizeof(c2));
    OPENSSL_cleanse(t, sizeof(t));
    OPENSSL_cleanse(r, sizeof(r));
    return ok;
}

/*
 * regular wNAF (as scalar_rwnaf()) of k below 2^130, forced odd: odd digits,
 * none zero, the last one 1
 */
#  ifndef GEI_GLV_RW
#   define GEI_GLV_RW 5            /* window, 2^(GEI_GLV_RW - 1) table entries */
#  endif
#  define GEI_GLV_RT (1 << (GEI_GLV_RW - 1))
#  define GEI_GLV_RLEN ((130 + GEI_GLV_RW - 1) / GEI_GLV_RW + 1)

static void gei_glv_rwnaf(int8_t out[GEI_GLV_RLEN], const unsigned char in[32])
{
    int i, j;
    int8_t window, d;

    window = (in[0] & ((2 << GEI_GLV_RW) - 1)) | 1;
    for (i = 0; i < GEI_GLV_RLEN - 1; i++) {
        d = (window & ((2 << GEI_GLV_RW) - 1)) - (1 << GEI_GLV_RW);
        out[i] = d;
        window = (window - d) >> GEI_GLV_RW;
        for (j = 1; j <= GEI_GLV_RW; j++)
            window += scalar_get_bit(in, (i + 1) * GEI_GLV_RW + j) << j;
    }
    out[i] = window;
}

/*
 * k P with the GLV split, constant time: k = k1 + k2 lambda, the signs are
 * moved to the points (+/- P, +/- psi(P)), |k1| and |k2| are recoded
 * regularly (forced odd, corrected at the end as in var_smul_rwnaf()).
 * Returns 0 (and does nothing) if a split were out of range, which cannot
 * happen.
 */
GEI_TARGET static int gei_glv_rwnaf_two(gei_fe *q, const unsigned char *scalar,
                                        const pt_aff_t *P)
{
    gei_fe t[2][GEI_GLV_RT], a, an;
    unsigned char k[2][32];
    int8_t rnaf[2][GEI_GLV_RLEN];
    int neg[2], i, j, d, is_neg;

    if (!gei_glv_split(k[0], &neg[0], k[1], &neg[1], scalar))
        return 0;
    gei_load4(&t[0][0], P->X, P->Y, const_one, NULL);
    gei_glv_psi(&t[1][0], &t[0][0]);
    for (j = 0; j < 2; j++) {
        gei_w_neg(&an, &t[j][0]);
        gei_cmov(&t[j][0], &t[j][0], &an, neg[j]);
        gei_w_precomp_prj(t[j], GEI_GLV_RT);
        gei_glv_rwnaf(rnaf[j], k[j]);
    }
    /* the last digits are 1 */
    *q = t[0][0];
    gei_w_padd(q, &t[1][0], &gei_w_b);
    for (i = GEI_GLV_RLEN - 2; i >= 0; i--) {
        for (j = 0; j < GEI_GLV_RW; j++)
            gei_w_dbl(q, &gei_w_b);
        for (j = 0; j < 2; j++) {
            d = rnaf[j][i];
            is_neg = gost_value_barrier_int((d >> (8 * sizeof(int) - 1)) & 1);
            d = (d ^ -is_neg) + is_neg;
            d = (d - 1) >> 1;
            gei_select(&a, t[j], GEI_GLV_RT, d);
            gei_w_neg(&an, &a);
            gei_cmov(&a, &a, &an, is_neg);
            gei_w_padd(q, &a, &gei_w_b);
        }
    }
    /* subtract +/- P, +/- psi(P) where |k1|, |k2| were even */
    for (j = 0; j < 2; j++) {
        gei_w_neg(&an, &t[j][0]);
        a = *q;
        gei_w_padd(&a, &an, &gei_w_b);
        gei_cmov(q, &a, q, k[j][0] & 1);
    }
    OPENSSL_cleanse(t, sizeof(t));
    OPENSSL_cleanse(k, sizeof(k));
    OPENSSL_cleanse(rnaf, sizeof(rnaf));
    OPENSSL_cleanse(neg, sizeof(neg));
    OPENSSL_cleanse(&a, sizeof(a));
    OPENSSL_cleanse(&an, sizeof(an));
    return 1;
}

/* a G + b P with the GLV split, 0 if a split is out of range */
GEI_TARGET static int gei_glv_wnaf_four(gei_fe *q, const unsigned char *a,
                                        const unsigned char *b, const pt_aff_t *P)
{
    gei_fe tp[2][1 << (GEI_GLV_WP - 2)], v;
    unsigned char k[4][32];
    int8_t naf[4][GEI_GLV_LEN];
    int neg[4], i, j, d, is_inf = 1, flipped = 0;

    /* a = k0 + k1 lambda, b = k2 + k3 lambda */
    if (!gei_glv_split(k[0], &neg[0], k[1], &neg[1], a)
        || !gei_glv_split(k[2], &neg[2], k[3], &neg[3], b))
        return 0;
    CRYPTO_THREAD_run_once(&gei_glv_once, gei_glv_init);
    gei_load4(&tp[0][0], P->X, P->Y, const_one, NULL);
    gei_glv_psi(&tp[1][0], &tp[0][0]);
    gei_w_precomp_prj(tp[0], 1 << (GEI_GLV_WP - 2));
    gei_w_precomp_prj(tp[1], 1 << (GEI_GLV_WP - 2));
    for (j = 0; j < 4; j++)
        gei_glv_naf(naf[j], k[j], j < 2 ? GEI_GLV_WG : GEI_GLV_WP);
    gei_w_inf(q);
    for (i = GEI_GLV_LEN - 1; i >= 0; i--) {
        if (!is_inf)
            gei_w_dbl(q, &gei_w_b);
        for (j = 0; j < 4; j++) {
            if ((d = naf[j][i]) == 0)
                continue;
            if (((d < 0) ^ neg[j]) != flipped) {
                gei_w_neg(q, q);
                flipped ^= 1;
            }
            d = (d < 0) ? (-d - 1) >> 1 : (d - 1) >> 1;
            if (j < 2) {
                v = gei_glv_tg[j][d];
                if (is_inf) {
                    /* Z = 1 */
                    v.l[0] = _mm256_or_si256(v.l[0], _mm256_setr_epi64x(0, 0, 1, 0));
                    *q = v;
                } else {
                    gei_w_madd(q, &v, &gei_w_b);
                }
            } else if (is_inf) {
                *q = tp[j - 2][d];
            } else {
                gei_w_padd(q, &tp[j - 2][d], &gei_w_b);
            }
            is_inf = 0;
        }
    }
    if (flipped)
        gei_w_neg(q, q);
    return 1;
}
# endif

/* var_smul_rwnaf(): constant time */
GEI_TARGET GOST_SIMD_WIPE GEI_ENTRY static void gei_var_smul_rwnaf(pt_aff_t *out, const unsigned char *scalar,
                                          const pt_aff_t *P)
{
    gei_fe t[DRADIX / 2], q, a, an;
    int8_t rnaf[GEI_RNAF_LEN] = {0};
    int i, j, d, is_neg;

    CRYPTO_THREAD_run_once(&gei_cmb_once, gei_cmb_init);
# if defined(GEI_GLV)
    if (gei_glv_rwnaf_two(&q, scalar, P)) {
        gei_w_finish(out, &q);
        OPENSSL_cleanse(&q, sizeof(q));
        return;
    }
# endif
    gei_w_precomp(t, P);
    scalar_rwnaf(rnaf, scalar);
    d = (rnaf[GEI_RNAF_LEN - 1] - 1) >> 1;
    gei_select(&q, t, DRADIX / 2, d);
    for (i = GEI_RNAF_LEN - 2; i >= 0; i--) {
        for (j = 0; j < RADIX; j++)
            gei_w_dbl(&q, &gei_w_b);
        d = rnaf[i];
        is_neg = gost_value_barrier_int((d >> (8 * sizeof(int) - 1)) & 1);
        d = (d ^ -is_neg) + is_neg;
        d = (d - 1) >> 1;
        gei_select(&a, t, DRADIX / 2, d);
        gei_w_neg(&an, &a);
        gei_cmov(&a, &a, &an, is_neg);
        gei_w_padd(&q, &a, &gei_w_b);
    }
    /* conditionally subtract P if the scalar was even */
    gei_w_neg(&an, &t[0]);
    a = q;
    gei_w_padd(&a, &an, &gei_w_b);
    gei_cmov(&q, &a, &q, scalar[0] & 1);
    gei_w_finish(out, &q);
    OPENSSL_cleanse(t, sizeof(t));
    OPENSSL_cleanse(rnaf, sizeof(rnaf));
    OPENSSL_cleanse(&q, sizeof(q));
    OPENSSL_cleanse(&a, sizeof(a));
    OPENSSL_cleanse(&an, sizeof(an));
}

/* fixed_smul_cmb(): constant time */
GEI_TARGET GOST_SIMD_WIPE GEI_ENTRY static void gei_fixed_smul_cmb(pt_aff_t *out, const unsigned char *scalar)
{
    gei_fe q, v, vn;
    int8_t rnaf[GEI_RNAF_LEN] = {0};
    int i, j, k, d, is_neg;

    CRYPTO_THREAD_run_once(&gei_cmb_once, gei_cmb_init);
    scalar_rwnaf(rnaf, scalar);
    gei_w_inf(&q);
    for (i = GEI_CMB_SPACING - 1; i >= 0; i--) {
        for (k = 0; i != GEI_CMB_SPACING - 1 && k < RADIX; k++)
            gei_w_dbl(&q, &gei_w_b);
        for (j = 0; j < GEI_CMB_ROWS; j++) {
            if (j * GEI_CMB_SPACING + i > GEI_RNAF_LEN - 1)
                continue;
            d = rnaf[j * GEI_CMB_SPACING + i];
            is_neg = gost_value_barrier_int((d >> (8 * sizeof(int) - 1)) & 1);
            d = (d ^ -is_neg) + is_neg;
            d = (d - 1) >> 1;
            gei_w_cmb_entry(&v, j, d);
            gei_w_neg(&vn, &v);
            gei_cmov(&v, &v, &vn, is_neg);
            gei_w_madd(&q, &v, &gei_w_b);
        }
    }
    /* conditionally subtract P if the scalar was even */
    gei_w_cmb_entry(&v, 0, 0);
    gei_w_neg(&vn, &v);
    v = q;
    gei_w_madd(&v, &vn, &gei_w_b);
    gei_cmov(&q, &v, &q, scalar[0] & 1);
    gei_w_finish(out, &q);
    OPENSSL_cleanse(rnaf, sizeof(rnaf));
    OPENSSL_cleanse(&q, sizeof(q));
    OPENSSL_cleanse(&v, sizeof(v));
    OPENSSL_cleanse(&vn, sizeof(vn));
}


/* var_smul_wnaf_two(): public scalars (signature verification) */
GEI_TARGET GOST_SIMD_WIPE GEI_ENTRY static void gei_var_smul_wnaf_two(pt_aff_t *out, const unsigned char *a,
                                             const unsigned char *b, const pt_aff_t *P)
{
    gei_fe t[DRADIX / 2], q;
    int8_t anaf[GEI_WNAF_LEN] = {0};
    int8_t bnaf[GEI_WNAF_LEN] = {0};
    int i, d, is_neg, is_inf = 1, flipped = 0;

    CRYPTO_THREAD_run_once(&gei_cmb_once, gei_cmb_init);
# if defined(GEI_GLV)
    if (gei_glv_wnaf_four(&q, a, b, P)) {
        gei_w_finish(out, &q);
        return;
    }
# endif
    gei_w_precomp(t, P);
    scalar_wnaf(anaf, a);
    scalar_wnaf(bnaf, b);
    gei_w_inf(&q);
    for (i = GEI_WNAF_LEN - 1; i >= 0; i--) {
        if (!is_inf)
            gei_w_dbl(&q, &gei_w_b);
        if ((d = bnaf[i])) {
            if ((is_neg = d < 0) != flipped) {
                gei_w_neg(&q, &q);
                flipped ^= 1;
            }
            d = (is_neg) ? (-d - 1) >> 1 : (d - 1) >> 1;
            if (is_inf) {
                q = t[d];
                is_inf = 0;
            } else {
                gei_w_padd(&q, &t[d], &gei_w_b);
            }
        }
        if ((d = anaf[i])) {
            if ((is_neg = d < 0) != flipped) {
                gei_w_neg(&q, &q);
                flipped ^= 1;
            }
            d = (is_neg) ? (-d - 1) >> 1 : (d - 1) >> 1;
            if (is_inf) {
                gei_load4(&q, lut_cmb[0][d].X, lut_cmb[0][d].Y, const_one, NULL);
                is_inf = 0;
            } else {
                gei_fe v;

                gei_w_cmb_entry(&v, 0, d);
                gei_w_madd(&q, &v, &gei_w_b);
            }
        }
    }
    if (flipped)
        gei_w_neg(&q, &q);
    gei_w_finish(out, &q);
}

#endif                          /* GOST_EC_IFMA */
