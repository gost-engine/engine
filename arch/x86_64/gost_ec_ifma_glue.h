/*
 * The OpenSSL wrappers of an ecp_id_*.c file with the IFMA scalar
 * multiplications, included by ecp_ifma_id_*.c after the curve code, with
 * the names of gost_ec_ifma_names.h: GEI_OWN(f), which do what the ECCKiila
 * wrappers do and call GEI_NEXT(f) (another form or ECCKiila) when the CPU
 * lacks the instructions. With GEI_FORWARD they only call GEI_NEXT(f).
 * With GEI_FMA the scalar multiplications run in the rounding mode of
 * gost_ec_fma_enter() (GEI_RUN).
 * GEI_SUBGROUP: also the subgroup check point_in_subgroup_*() of the
 * Edwards curves (cofactor 4), order * q with the IFMA code.
 * This file is distributed under the same license as OpenSSL
 */
#ifndef GOST_EC_IFMA_GLUE_H
# define GOST_EC_IFMA_GLUE_H

# include <openssl/ec.h>

GOST_INTERNAL
int GEI_NEXT(point_mul_two)(const EC_GROUP *group, EC_POINT *r,
                            const BIGNUM *n, const EC_POINT *q,
                            const BIGNUM *m, BN_CTX *ctx);
GOST_INTERNAL
int GEI_NEXT(point_mul)(const EC_GROUP *group, EC_POINT *r,
                        const EC_POINT *q, const BIGNUM *m, BN_CTX *ctx);
GOST_INTERNAL
int GEI_NEXT(point_mul_g)(const EC_GROUP *group, EC_POINT *r,
                          const BIGNUM *n, BN_CTX *ctx);
GEI_OWN_DECL
int GEI_OWN(point_mul_two)(const EC_GROUP *group, EC_POINT *r,
                           const BIGNUM *n, const EC_POINT *q,
                           const BIGNUM *m, BN_CTX *ctx);
GEI_OWN_DECL
int GEI_OWN(point_mul)(const EC_GROUP *group, EC_POINT *r,
                       const EC_POINT *q, const BIGNUM *m, BN_CTX *ctx);
GEI_OWN_DECL
int GEI_OWN(point_mul_g)(const EC_GROUP *group, EC_POINT *r,
                         const BIGNUM *n, BN_CTX *ctx);
# if defined(GEI_SUBGROUP)
GOST_INTERNAL
int GEI_OWN(point_in_subgroup)(const EC_GROUP *group, const EC_POINT *q,
                               BN_CTX *ctx);
#  if defined(GEI_NEXT_GEI)
GOST_INTERNAL
int GEI_NEXT(point_in_subgroup)(const EC_GROUP *group, const EC_POINT *q,
                                BN_CTX *ctx);
#  endif
# endif

# if defined(GEI_FORWARD)
int GEI_OWN(point_mul_two)(const EC_GROUP *group, EC_POINT *r,
                           const BIGNUM *n, const EC_POINT *q,
                           const BIGNUM *m, BN_CTX *ctx)
{
    return GEI_NEXT(point_mul_two)(group, r, n, q, m, ctx);
}

int GEI_OWN(point_mul)(const EC_GROUP *group, EC_POINT *r,
                       const EC_POINT *q, const BIGNUM *m, BN_CTX *ctx)
{
    return GEI_NEXT(point_mul)(group, r, q, m, ctx);
}

int GEI_OWN(point_mul_g)(const EC_GROUP *group, EC_POINT *r,
                         const BIGNUM *n, BN_CTX *ctx)
{
    return GEI_NEXT(point_mul_g)(group, r, n, ctx);
}

#  if defined(GEI_SUBGROUP)
int GEI_OWN(point_in_subgroup)(const EC_GROUP *group, const EC_POINT *q,
                               BN_CTX *ctx)
{
    return GEI_NEXT(point_in_subgroup)(group, q, ctx);
}
#  endif
# else

#  if defined(GEI_FMA)
#   define GEI_RUN(call) \
    do { \
        unsigned int gei_csr = gost_ec_fma_enter(); \
        call; \
        gost_ec_fma_leave(gei_csr); \
    } while (0)
#  else
#   define GEI_RUN(call) call
#  endif

static const unsigned char gei_zero[GEI_BYTES] = {0};

/* x, y (little-endian bytes) to a fiat point */
static void gei_glue_load(pt_aff_t *P, const unsigned char *x,
                          const unsigned char *y)
{
    GEI_FIAT(from_bytes)(P->X, x);
    GEI_FIAT(from_bytes)(P->Y, y);
#  if defined(GEI_MONT)
    GEI_FIAT(to_montgomery)(P->X, P->X);
    GEI_FIAT(to_montgomery)(P->Y, P->Y);
#  endif
}

/* a fiat point to x, y */
static void gei_glue_store(unsigned char *x, unsigned char *y, pt_aff_t *P)
{
#  if defined(GEI_MONT)
    GEI_FIAT(from_montgomery)(P->X, P->X);
    GEI_FIAT(from_montgomery)(P->Y, P->Y);
#  endif
    GEI_FIAT(to_bytes)(x, P->X);
    GEI_FIAT(to_bytes)(y, P->Y);
}

/* r = (x, y), the point at infinity for (0, 0) */
static int gei_glue_set(const EC_GROUP *group, EC_POINT *r,
                        const unsigned char *b_x, const unsigned char *b_y,
                        BIGNUM *x, BIGNUM *y, BN_CTX *ctx)
{
    if (CRYPTO_memcmp(gei_zero, b_x, GEI_BYTES) == 0
        && CRYPTO_memcmp(gei_zero, b_y, GEI_BYTES) == 0)
        return EC_POINT_set_to_infinity(group, r);
    return BN_lebin2bn(b_x, GEI_BYTES, x) != NULL
        && BN_lebin2bn(b_y, GEI_BYTES, y) != NULL
        && EC_POINT_set_affine_coordinates(group, r, x, y, ctx);
}

/* r := n * G + m * q */
int GEI_OWN(point_mul_two)(const EC_GROUP *group, EC_POINT *r,
                           const BIGNUM *n, const EC_POINT *q,
                           const BIGNUM *m, BN_CTX *ctx)
{
    int ret = 0;
    unsigned char b_x[GEI_BYTES], b_y[GEI_BYTES];
    unsigned char b_n[GEI_BYTES], b_m[GEI_BYTES];
    BIGNUM *x, *y;
    pt_aff_t P;

    if (!gei_supported())
        return GEI_NEXT(point_mul_two)(group, r, n, q, m, ctx);
    BN_CTX_start(ctx);
    x = BN_CTX_get(ctx);
    if ((y = BN_CTX_get(ctx)) == NULL
        || !EC_POINT_get_affine_coordinates(group, q, x, y, ctx)
        || BN_bn2lebinpad(x, b_x, GEI_BYTES) != GEI_BYTES
        || BN_bn2lebinpad(y, b_y, GEI_BYTES) != GEI_BYTES
        || BN_bn2lebinpad(n, b_n, GEI_BYTES) != GEI_BYTES
        || BN_bn2lebinpad(m, b_m, GEI_BYTES) != GEI_BYTES)
        goto err;
    gei_glue_load(&P, b_x, b_y);
    GEI_RUN(gei_var_smul_wnaf_two(&P, b_n, b_m, &P));
    gei_glue_store(b_x, b_y, &P);
    ret = gei_glue_set(group, r, b_x, b_y, x, y, ctx);
err:
    BN_CTX_end(ctx);
    return ret;
}

/* r := m * q, constant time */
int GEI_OWN(point_mul)(const EC_GROUP *group, EC_POINT *r,
                       const EC_POINT *q, const BIGNUM *m, BN_CTX *ctx)
{
    int ret = 0;
    unsigned char b_x[GEI_BYTES], b_y[GEI_BYTES], b_m[GEI_BYTES];
    BIGNUM *x, *y;
    pt_aff_t P;

    if (!gei_supported())
        return GEI_NEXT(point_mul)(group, r, q, m, ctx);
    BN_CTX_start(ctx);
    x = BN_CTX_get(ctx);
    if ((y = BN_CTX_get(ctx)) == NULL
        || !EC_POINT_get_affine_coordinates(group, q, x, y, ctx)
        || BN_bn2lebinpad(x, b_x, GEI_BYTES) != GEI_BYTES
        || BN_bn2lebinpad(y, b_y, GEI_BYTES) != GEI_BYTES
        || BN_bn2lebinpad(m, b_m, GEI_BYTES) != GEI_BYTES)
        goto err;
    gei_glue_load(&P, b_x, b_y);
    GEI_RUN(gei_var_smul_rwnaf(&P, b_m, &P));
    gei_glue_store(b_x, b_y, &P);
    ret = gei_glue_set(group, r, b_x, b_y, x, y, ctx);
err:
    OPENSSL_cleanse(b_m, sizeof(b_m));
    BN_CTX_end(ctx);
    return ret;
}

/* r := n * G, constant time */
int GEI_OWN(point_mul_g)(const EC_GROUP *group, EC_POINT *r,
                         const BIGNUM *n, BN_CTX *ctx)
{
    int ret = 0;
    unsigned char b_x[GEI_BYTES], b_y[GEI_BYTES], b_n[GEI_BYTES];
    BIGNUM *x, *y;
    pt_aff_t P;

    if (!gei_supported())
        return GEI_NEXT(point_mul_g)(group, r, n, ctx);
    BN_CTX_start(ctx);
    x = BN_CTX_get(ctx);
    if ((y = BN_CTX_get(ctx)) == NULL
        || BN_bn2lebinpad(n, b_n, GEI_BYTES) != GEI_BYTES)
        goto err;
    GEI_RUN(gei_fixed_smul_cmb(&P, b_n));
    gei_glue_store(b_x, b_y, &P);
    ret = gei_glue_set(group, r, b_x, b_y, x, y, ctx);
err:
    OPENSSL_cleanse(b_n, sizeof(b_n));
    BN_CTX_end(ctx);
    return ret;
}

#  if defined(GEI_SUBGROUP)
/*
 * Subgroup check of a public key: order * q is the point at infinity.
 * Returns 1 or 0, or -1 if the check is not done here.
 */
int GEI_OWN(point_in_subgroup)(const EC_GROUP *group, const EC_POINT *q,
                               BN_CTX *ctx)
{
    int ret = -1;
    unsigned char b_x[GEI_BYTES], b_y[GEI_BYTES], b_n[GEI_BYTES];
    BIGNUM *x, *y;
    pt_aff_t P;

    if (!gei_supported())
#   if defined(GEI_NEXT_GEI)
        return GEI_NEXT(point_in_subgroup)(group, q, ctx);
#   else
        return -1;
#   endif
    BN_CTX_start(ctx);
    x = BN_CTX_get(ctx);
    if ((y = BN_CTX_get(ctx)) == NULL
        || !EC_POINT_get_affine_coordinates(group, q, x, y, ctx)
        || BN_bn2lebinpad(x, b_x, GEI_BYTES) != GEI_BYTES
        || BN_bn2lebinpad(y, b_y, GEI_BYTES) != GEI_BYTES
        || BN_bn2lebinpad(EC_GROUP_get0_order(group), b_n,
                          GEI_BYTES) != GEI_BYTES)
        goto err;
    gei_glue_load(&P, b_x, b_y);
    GEI_RUN(ret = gei_mul_is_inf(b_n, &P));
err:
    BN_CTX_end(ctx);
    return ret;
}
#  endif

# endif                         /* GEI_FORWARD */

#endif
