/*
 * Scalar multiplication on the twisted Edwards GOST curves (e = 1) with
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
 * Layout: a point (X, Y, T, Z) is one vector of four lanes. Each formula of
 * ECCKiila (dbl-2008-hwcd, madd-2008-hwcd, add-2008-hwcd with e = 1) is
 * computed as 2 or 3 rounds of four independent multiplications,
 * coordinates are moved between lanes by permutations in between.
 * The scalar multiplications repeat the algorithms of ECCKiila, so the
 * results are the same; the constant-time ones stay constant time (table
 * entries are selected with masks, there are no secret-dependent branches).
 */

#if defined(GOST_EC_IFMA)

# include "gost_ec_ifma.h"

/*-
 * Points
 * P = (X, Y, T, Z) extended Edwards coordinates
 * V = (X, Y, d*T, X + Y) affine table entry for mixed addition
 * A = (X, Y, d*T, Z) and S = X + Y (all lanes) for projective addition
 */

/* dbl-2008-hwcd, e = 1: 4S + 4M */
GEI_TARGET static void gei_dbl(gei_fe *p)
{
    gei_fe u, w, q, p1, p2, n1, n2, l, r;

    /* (X, Y, Z, X + Y)^2 = (t0, t1, t2, s) */
    gei_pick(&u, p, p, GEI_IDX(0, 1, 3, 0), 0xF);
    gei_pick(&w, p, p, GEI_IDX(0, 0, 0, 1), 0x8);
    gei_lin(&u, &u, &w, NULL, NULL);
    gei_sqr(&q, &u);
    /* a = s - t0 - t1, b = t0 + t1, c = b - 2 t2, e = t0 - t1 */
    /* L = (a, b, a, c) */
    gei_pick(&p1, &q, &q, GEI_IDX(3, 0, 3, 0), 0xF);
    gei_pick(&p2, &q, &q, GEI_IDX(0, 1, 0, 1), 0xA);
    gei_pick(&n1, &q, &q, GEI_IDX(0, 0, 0, 2), 0xD);
    gei_pick(&n2, &q, &q, GEI_IDX(1, 0, 1, 2), 0xD);
    gei_lin(&l, &p1, &p2, &n1, &n2);
    /* R = (c, e, e, b) */
    gei_pick(&p1, &q, &q, GEI_IDX(0, 0, 0, 0), 0xF);
    gei_pick(&p2, &q, &q, GEI_IDX(1, 0, 0, 1), 0x9);
    gei_pick(&n1, &q, &q, GEI_IDX(2, 1, 1, 0), 0x7);
    gei_pick(&n2, &q, &q, GEI_IDX(2, 0, 0, 0), 0x1);
    gei_lin(&r, &p1, &p2, &n1, &n2);
    /* (X3, Y3, T3, Z3) = (a c, b e, a e, c b) */
    gei_mul(p, &l, &r);
}

/*
 * Second round of the additions: with E = s - t0 - t1, H = t1 - t0 and
 * F, G = Z1 Z2 -/+ t2, (X3, Y3, T3, Z3) = (E F, G H, E H, F G).
 * m = (t0, t1, t2, *), lane zz of mz is Z1 Z2 and lane ss of ms is s.
 */
GEI_TARGET GEI_INLINE void gei_add_round2(gei_fe *out, const gei_fe *m,
                                          const gei_fe *src, long long ss, long long zz)
{
    gei_fe p1, p2, n1, n2, l, r;

    /* L = (E, G, E, F) */
    gei_pick(&p1, m, src, GEI_IDX(ss, zz, ss, zz), 0xF);
    gei_pick(&p2, m, src, GEI_IDX(0, 2, 0, 0), 0x2);
    gei_pick(&n1, m, src, GEI_IDX(0, 0, 0, 2), 0xD);
    gei_pick(&n2, m, src, GEI_IDX(1, 0, 1, 0), 0x5);
    gei_lin(&l, &p1, &p2, &n1, &n2);
    /* R = (F, H, H, G) */
    gei_pick(&p1, m, src, GEI_IDX(zz, 1, 1, zz), 0xF);
    gei_pick(&p2, m, src, GEI_IDX(0, 0, 0, 2), 0x8);
    gei_pick(&n1, m, src, GEI_IDX(2, 0, 0, 0), 0x7);
    gei_lin(&r, &p1, &p2, &n1, NULL);
    gei_mul(out, &l, &r);
}

/* madd-2008-hwcd, e = 1: p += v (affine, Z2 = 1) */
GEI_TARGET static void gei_madd(gei_fe *p, const gei_fe *v)
{
    gei_fe u, w, m;

    /* (X1, Y1, T1, X1 + Y1) (X2, Y2, d T2, X2 + Y2) = (t0, t1, t2, s) */
    gei_pick(&u, p, p, GEI_IDX(0, 1, 2, 0), 0xF);
    gei_pick(&w, p, p, GEI_IDX(0, 0, 0, 1), 0x8);
    gei_lin(&u, &u, &w, NULL, NULL);
    gei_mul(&m, &u, v);
    /* s is lane 3 of m, Z1 = Z1 Z2 is lane 3 of p (index 7) */
    gei_add_round2(p, &m, p, 3, 7);
}

/* add-2008-hwcd, e = 1: p += (a, s) */
GEI_TARGET static void gei_padd(gei_fe *p, const gei_fe *a, const gei_fe *s)
{
    gei_fe u, w, m, sv;

    /* (X1, Y1, T1, Z1) (X2, Y2, d T2, Z2) = (t0, t1, t2, t3) */
    gei_mul(&m, p, a);
    /* s = (X1 + Y1) (X2 + Y2) in all lanes */
    gei_pick(&u, p, p, GEI_IDX(0, 0, 0, 0), 0xF);
    gei_pick(&w, p, p, GEI_IDX(1, 1, 1, 1), 0xF);
    gei_lin(&u, &u, &w, NULL, NULL);
    gei_mul(&sv, &u, s);
    /* t3 is lane 3 of m, s is lane 0 of sv (index 4) */
    gei_add_round2(p, &m, &sv, 4, 3);
}

/* (-X, Y, -T, Z) and the like: lanes 0 and 2 negated */
GEI_TARGET GEI_INLINE void gei_neg02(gei_fe *r, const gei_fe *a)
{
    gei_fe p, n;

    gei_pick(&p, a, a, GEI_IDX(0, 1, 0, 3), 0xA);
    gei_pick(&n, a, a, GEI_IDX(0, 0, 2, 0), 0x5);
    gei_lin(r, &p, NULL, &n, NULL);
}

/* the table entry of -P: (-X, Y, -d T, Y - X) */
GEI_TARGET GEI_INLINE void gei_neg_v(gei_fe *r, const gei_fe *v)
{
    gei_fe p, n;

    gei_pick(&p, v, v, GEI_IDX(0, 1, 0, 1), 0xA);
    gei_pick(&n, v, v, GEI_IDX(0, 0, 2, 0), 0xD);
    gei_lin(r, &p, NULL, &n, NULL);
}

/* S = X + Y and SN = Y - X in all lanes, from the A form (X, Y, d T, Z) */
GEI_TARGET GEI_INLINE void gei_s_forms(gei_fe *s, gei_fe *sn, const gei_fe *a)
{
    gei_fe x, y;

    gei_pick(&x, a, a, GEI_IDX(0, 0, 0, 0), 0xF);
    gei_pick(&y, a, a, GEI_IDX(1, 1, 1, 1), 0xF);
    if (s != NULL)
        gei_lin(s, &x, &y, NULL, NULL);
    if (sn != NULL)
        gei_lin(sn, &y, NULL, &x, NULL);
}

/* projective Edwards point of the fiat code */
GEI_TARGET static void gei_store_point(pt_prj_t *q, const gei_fe *p)
{
    gei_store4(q->X, q->Y, q->T, q->Z, p);
}

/* projective point (fiat) to affine legacy coordinates, as ECCKiila does */
static void gei_finish(pt_aff_t *out, pt_prj_t *q)
{
    point_edwards2legacy(q, q);
    gei_fiat_inv(q->Z);
    GEI_FIAT(carry_mul)(out->X, q->X, q->Z);
    GEI_FIAT(carry_mul)(out->Y, q->Y, q->Z);
}

/*-
 * The comb table of the generator in V form, built once
 */
static gei_fe gei_cmb[GEI_CMB_ROWS][DRADIX / 2] __attribute__((aligned(32)));
static CRYPTO_ONCE gei_cmb_once = CRYPTO_ONCE_STATIC_INIT;

GEI_TARGET static void gei_cmb_init(void)
{
    fe_t dt, s;
    int i, k;

    for (i = 0; i < GEI_CMB_ROWS; i++) {
        for (k = 0; k < DRADIX / 2; k++) {
            GEI_FIAT(carry_mul)(dt, const_d, lut_cmb[i][k].T);
            GEI_FIAT(carry_add)(s, lut_cmb[i][k].X, lut_cmb[i][k].Y);
            gei_load4(&gei_cmb[i][k], lut_cmb[i][k].X, lut_cmb[i][k].Y, dt, s);
        }
    }
}

/* (1, 1, d, 1): multiplier giving the A form of a point */
GEI_TARGET static void gei_d_vector(gei_fe *v)
{
    gei_load4(v, const_one, const_one, const_d, const_one);
}

/* the point at infinity (0, 1, 0, 1) */
GEI_TARGET static void gei_inf(gei_fe *p)
{
    int k;

    for (k = 0; k < GEI_N; k++)
        p->l[k] = _mm256_setzero_si256();
    p->l[0] = _mm256_setr_epi64x(0, 1, 0, 1);
}

/* the table of var_smul_rwnaf() / var_smul_wnaf_two(): odd multiples of P */
typedef struct {
    gei_fe p[DRADIX / 2];               /* P form */
    gei_fe a[DRADIX / 2];               /* A form */
    gei_fe s[DRADIX / 2];               /* S */
} gei_precomp_t;

GEI_TARGET static void gei_precomp(gei_precomp_t *t, const pt_aff_t *P)
{
    pt_prj_t e;
    gei_fe d1d1, a2, s2;
    int i;

    /* move from legacy affine to Edwards projective */
    point_legacy2edwards(&e, P);
    gei_load4(&t->p[0], e.X, e.Y, e.T, e.Z);
    gei_d_vector(&d1d1);
    a2 = t->p[0];
    gei_dbl(&a2);
    gei_mul(&a2, &a2, &d1d1);
    gei_s_forms(&s2, NULL, &a2);
    for (i = 1; i < DRADIX / 2; i++) {
        t->p[i] = t->p[i - 1];
        gei_padd(&t->p[i], &a2, &s2);
    }
    for (i = 0; i < DRADIX / 2; i++) {
        gei_mul(&t->a[i], &t->p[i], &d1d1);
        gei_s_forms(&t->s[i], NULL, &t->a[i]);
    }
    OPENSSL_cleanse(&e, sizeof(e));
}

/* var_smul_rwnaf(): constant time */
GEI_TARGET GOST_SIMD_WIPE GEI_ENTRY static void gei_var_smul_rwnaf(pt_aff_t *out, const unsigned char *scalar,
                                          const pt_aff_t *P)
{
    gei_precomp_t t;
    gei_fe q, a, s, an, sn;
    pt_prj_t r;
    int8_t rnaf[GEI_RNAF_LEN] = {0};
    int i, j, d, is_neg;

    gei_precomp(&t, P);
    scalar_rwnaf(rnaf, scalar);
    d = (rnaf[GEI_RNAF_LEN - 1] - 1) >> 1;
    gei_select(&q, t.p, DRADIX / 2, d);
    for (i = GEI_RNAF_LEN - 2; i >= 0; i--) {
        for (j = 0; j < RADIX; j++)
            gei_dbl(&q);
        d = rnaf[i];
        is_neg = gost_value_barrier_int((d >> (8 * sizeof(int) - 1)) & 1);
        d = (d ^ -is_neg) + is_neg;
        d = (d - 1) >> 1;
        gei_select(&a, t.a, DRADIX / 2, d);
        /* negate the point if the digit is negative */
        gei_s_forms(&s, &sn, &a);
        gei_neg02(&an, &a);
        gei_cmov(&a, &a, &an, is_neg);
        gei_cmov(&s, &s, &sn, is_neg);
        gei_padd(&q, &a, &s);
    }
    /* conditionally subtract P if the scalar was even */
    gei_neg02(&an, &t.a[0]);
    gei_s_forms(NULL, &sn, &t.a[0]);
    a = q;
    gei_padd(&a, &an, &sn);
    gei_cmov(&q, &a, &q, scalar[0] & 1);
    gei_dbl(&q);
    gei_dbl(&q);
    gei_store_point(&r, &q);
    gei_finish(out, &r);
    OPENSSL_cleanse(&t, sizeof(t));
    OPENSSL_cleanse(rnaf, sizeof(rnaf));
    OPENSSL_cleanse(&r, sizeof(r));
    OPENSSL_cleanse(&q, sizeof(q));
    OPENSSL_cleanse(&a, sizeof(a));
    OPENSSL_cleanse(&an, sizeof(an));
    OPENSSL_cleanse(&s, sizeof(s));
    OPENSSL_cleanse(&sn, sizeof(sn));
}

/* fixed_smul_cmb(): constant time */
GEI_TARGET GOST_SIMD_WIPE GEI_ENTRY static void gei_fixed_smul_cmb(pt_aff_t *out, const unsigned char *scalar)
{
    gei_fe q, v, vn;
    pt_prj_t r;
    int8_t rnaf[GEI_RNAF_LEN] = {0};
    int i, j, k, d, is_neg;

    CRYPTO_THREAD_run_once(&gei_cmb_once, gei_cmb_init);
    scalar_rwnaf(rnaf, scalar);
    gei_inf(&q);
    for (i = GEI_CMB_SPACING - 1; i >= 0; i--) {
        for (k = 0; i != GEI_CMB_SPACING - 1 && k < RADIX; k++)
            gei_dbl(&q);
        for (j = 0; j < GEI_CMB_ROWS; j++) {
            if (j * GEI_CMB_SPACING + i > GEI_RNAF_LEN - 1)
                continue;
            d = rnaf[j * GEI_CMB_SPACING + i];
            is_neg = gost_value_barrier_int((d >> (8 * sizeof(int) - 1)) & 1);
            d = (d ^ -is_neg) + is_neg;
            d = (d - 1) >> 1;
            gei_select(&v, gei_cmb[j], DRADIX / 2, d);
            gei_neg_v(&vn, &v);
            gei_cmov(&v, &v, &vn, is_neg);
            gei_madd(&q, &v);
        }
    }
    /* conditionally subtract P if the scalar was even */
    gei_neg_v(&vn, &gei_cmb[0][0]);
    v = q;
    gei_madd(&v, &vn);
    gei_cmov(&q, &v, &q, scalar[0] & 1);
    gei_store_point(&r, &q);
    gei_finish(out, &r);
    OPENSSL_cleanse(rnaf, sizeof(rnaf));
    OPENSSL_cleanse(&r, sizeof(r));
    OPENSSL_cleanse(&q, sizeof(q));
    OPENSSL_cleanse(&v, sizeof(v));
    OPENSSL_cleanse(&vn, sizeof(vn));
}

/* var_smul_wnaf_two(): public scalars (signature verification) */
GEI_TARGET GOST_SIMD_WIPE GEI_ENTRY static void gei_var_smul_wnaf_two(pt_aff_t *out, const unsigned char *a,
                                             const unsigned char *b, const pt_aff_t *P)
{
    gei_precomp_t t;
    gei_fe q;
    pt_prj_t r;
    int8_t anaf[GEI_WNAF_LEN] = {0};
    int8_t bnaf[GEI_WNAF_LEN] = {0};
    int i, d, is_neg, is_inf = 1, flipped = 0;

    CRYPTO_THREAD_run_once(&gei_cmb_once, gei_cmb_init);
    gei_precomp(&t, P);
    scalar_wnaf(anaf, a);
    scalar_wnaf(bnaf, b);
    gei_inf(&q);
    for (i = GEI_WNAF_LEN - 1; i >= 0; i--) {
        if (!is_inf)
            gei_dbl(&q);
        if ((d = bnaf[i])) {
            if ((is_neg = d < 0) != flipped) {
                gei_neg02(&q, &q);
                flipped ^= 1;
            }
            d = (is_neg) ? (-d - 1) >> 1 : (d - 1) >> 1;
            if (is_inf) {
                q = t.p[d];
                is_inf = 0;
            } else {
                gei_padd(&q, &t.a[d], &t.s[d]);
            }
        }
        if ((d = anaf[i])) {
            if ((is_neg = d < 0) != flipped) {
                gei_neg02(&q, &q);
                flipped ^= 1;
            }
            d = (is_neg) ? (-d - 1) >> 1 : (d - 1) >> 1;
            if (is_inf) {
                gei_load4(&q, lut_cmb[0][d].X, lut_cmb[0][d].Y,
                          lut_cmb[0][d].T, const_one);
                is_inf = 0;
            } else {
                gei_madd(&q, &gei_cmb[0][d]);
            }
        }
    }
    if (flipped)
        gei_neg02(&q, &q);
    gei_store_point(&r, &q);
    gei_finish(out, &r);
}

/*
 * Whether scalar * P is the neutral element, for the subgroup check of
 * public keys (public data, variable time). Returns -1 if P is one of the
 * points the map to Edwards coordinates does not cover.
 */
GEI_TARGET GOST_SIMD_WIPE GEI_ENTRY static int gei_mul_is_inf(const unsigned char *scalar, const pt_aff_t *P)
{
    static const unsigned char zero[GEI_BYTES] = {0};
    unsigned char bx[GEI_BYTES], by[GEI_BYTES];
    gei_precomp_t t;
    gei_fe q;
    pt_prj_t e;
    fe_t d;
    int8_t naf[GEI_WNAF_LEN] = {0};
    int i, k, is_inf = 1;

    point_legacy2edwards(&e, P);
    GEI_FIAT(to_bytes)(bx, e.Z);
    if (memcmp(bx, zero, GEI_BYTES) == 0)
        return -1;
    gei_precomp(&t, P);
    scalar_wnaf(naf, scalar);
    gei_inf(&q);
    for (i = GEI_WNAF_LEN - 1; i >= 0; i--) {
        if (!is_inf)
            gei_dbl(&q);
        if ((k = naf[i]) == 0)
            continue;
        if (is_inf) {
            q = t.p[(k > 0 ? k - 1 : -k - 1) >> 1];
            if (k < 0)
                gei_neg02(&q, &q);
            is_inf = 0;
        } else if (k > 0) {
            gei_padd(&q, &t.a[(k - 1) >> 1], &t.s[(k - 1) >> 1]);
        } else {
            gei_fe an, sn;

            gei_neg02(&an, &t.a[(-k - 1) >> 1]);
            gei_s_forms(NULL, &sn, &t.a[(-k - 1) >> 1]);
            gei_padd(&q, &an, &sn);
        }
    }
    /* (X : Y : T : Z) is neutral if X = 0 and Y = Z */
    gei_store_point(&e, &q);
    GEI_FIAT(to_bytes)(bx, e.X);
    GEI_FIAT(carry_sub)(d, e.Y, e.Z);
    GEI_FIAT(to_bytes)(by, d);
    return memcmp(bx, zero, GEI_BYTES) == 0 && memcmp(by, zero, GEI_BYTES) == 0;
}

#endif                          /* GOST_EC_IFMA */
