/*
 * Names of the OpenSSL wrappers of a curve, included by ecp_ifma_id_*.c
 * before the ECCKiila file, with GEI_ID the name suffix of the curve
 * (id_...). The wrappers of the forms built (gost_ec_ifma_cpu.h) do the
 * same, each calling the next one when the CPU lacks its instructions:
 *  GEI_PUB(f)      AVX-512 IFMA (ecp_ifma_id_*.c), f_id_...: the functions
 *                  the rest of the engine calls (only forwarding to the
 *                  next ones without GOST_EC_AVX512IFMA: GEI_FORWARD)
 *  GEI_AVXIFMA(f)  AVX-IFMA (ecp_avxifma_id_*.c, GEI_VEX)
 *  GEI_FMAW(f)     FMA (ecp_fma_id_*.c, GEI_FMA)
 *  GEI_ECKIILA(f)  the ECCKiila wrappers, renamed by ecp_ifma_id_*.c
 * For the file being compiled:
 *  GEI_OWN(f)          the wrappers it defines (gost_ec_ifma_glue.h)
 *  GEI_NEXT(f)         the ones they call when the CPU lacks the
 *                      instructions; GEI_NEXT_GEI if those are not ECCKiila
 *  GEI_ECKIILA_OWN(f)  the name of the wrappers of its copy of the ECCKiila
 *                      file: internal and unused in ecp_avxifma_id_*.c and
 *                      ecp_fma_id_*.c, which use the ones of ecp_ifma_id_*.c
 *  GEI_OWN_DECL        GOST_INTERNAL for the wrappers of this file but the
 *                      public ones (only GEI_PUB(f) are exported)
 * This file is distributed under the same license as OpenSSL
 */
#ifndef GOST_EC_IFMA_NAMES_H
# define GOST_EC_IFMA_NAMES_H

# include <openssl/ec.h>
# include "gost_visibility.h"

# define GEI_CAT2(a, b) a##_##b
# define GEI_CAT(a, b) GEI_CAT2(a, b)
# define GEI_PUB(f) GEI_CAT(f, GEI_ID)
# define GEI_AVXIFMA(f) GEI_CAT(gost_ec_avxifma_##f, GEI_ID)
# define GEI_FMAW(f) GEI_CAT(gost_ec_fma_##f, GEI_ID)
# define GEI_ECKIILA(f) GEI_CAT(gost_eckiila_##f, GEI_ID)

# if defined(GEI_FMA)
#  define GEI_OWN(f) GEI_FMAW(f)
#  define GEI_NEXT(f) GEI_ECKIILA(f)
# elif defined(GEI_VEX)
#  define GEI_OWN(f) GEI_AVXIFMA(f)
#  if defined(GOST_EC_FMA)
#   define GEI_NEXT(f) GEI_FMAW(f)
#   define GEI_NEXT_GEI
#  else
#   define GEI_NEXT(f) GEI_ECKIILA(f)
#  endif
# else
#  define GEI_OWN(f) GEI_PUB(f)
#  if defined(GOST_EC_AVXIFMA)
#   define GEI_NEXT(f) GEI_AVXIFMA(f)
#   define GEI_NEXT_GEI
#  elif defined(GOST_EC_FMA)
#   define GEI_NEXT(f) GEI_FMAW(f)
#   define GEI_NEXT_GEI
#  else
#   define GEI_NEXT(f) GEI_ECKIILA(f)
#  endif
#  if !defined(GOST_EC_AVX512IFMA)
#   define GEI_FORWARD
#  endif
# endif

# if defined(GEI_FMA) || defined(GEI_VEX)
#  define GEI_ECKIILA_OWN(f) GEI_CAT(gei_eckiila_unused_##f, GEI_ID)
#  define GEI_ECKIILA_OWN_DECL static __attribute__((unused))
#  define GEI_OWN_DECL GOST_INTERNAL
# else
#  define GEI_ECKIILA_OWN(f) GEI_ECKIILA(f)
#  define GEI_ECKIILA_OWN_DECL GOST_INTERNAL
#  define GEI_OWN_DECL
# endif

/* declared static first, the definitions in the ECCKiila file are too */
GEI_ECKIILA_OWN_DECL
int GEI_ECKIILA_OWN(point_mul_two)(const EC_GROUP *group, EC_POINT *r,
                                   const BIGNUM *n, const EC_POINT *q,
                                   const BIGNUM *m, BN_CTX *ctx);
GEI_ECKIILA_OWN_DECL
int GEI_ECKIILA_OWN(point_mul)(const EC_GROUP *group, EC_POINT *r,
                               const EC_POINT *q, const BIGNUM *m,
                               BN_CTX *ctx);
GEI_ECKIILA_OWN_DECL
int GEI_ECKIILA_OWN(point_mul_g)(const EC_GROUP *group, EC_POINT *r,
                                 const BIGNUM *n, BN_CTX *ctx);

#endif
