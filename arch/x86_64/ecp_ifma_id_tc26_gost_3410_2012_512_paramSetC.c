/*
 * IFMA scalar multiplication for tc26_gost_3410_2012_512_paramSetC
 * (twisted Edwards), selected at run time
 * This file is distributed under the same license as OpenSSL
 *
 * The ECCKiila file
 *     ecp_id_tc26_gost_3410_2012_512_paramSetC.c
 * is included unchanged. With GOST_EC_IFMA its OpenSSL wrappers are renamed
 * gost_eckiila_*() and those of gost_ec_ifma_glue.h, with AVX-512 IFMA, take
 * their place. When the CPU lacks the instructions they call the AVX-IFMA
 * ones of ecp_avxifma_id_*.c (this file compiled again with GEI_VEX), then
 * the FMA ones of ecp_fma_id_*.c (GEI_FMA), the forms built, then the
 * ECCKiila ones. Without GOST_EC_IFMA this file is the ECCKiila file.
 */
#include "gost_ec_ifma_cpu.h"

#if defined(GOST_EC_IFMA)
# define GEI_ID id_tc26_gost_3410_2012_512_paramSetC
# include "gost_ec_ifma_names.h"
# define point_mul_two_id_tc26_gost_3410_2012_512_paramSetC GEI_ECKIILA_OWN(point_mul_two)
# define point_mul_id_tc26_gost_3410_2012_512_paramSetC GEI_ECKIILA_OWN(point_mul)
# define point_mul_g_id_tc26_gost_3410_2012_512_paramSetC GEI_ECKIILA_OWN(point_mul_g)
#endif

#include "ecp_id_tc26_gost_3410_2012_512_paramSetC.c"

#if defined(GOST_EC_IFMA)
# undef point_mul_two_id_tc26_gost_3410_2012_512_paramSetC
# undef point_mul_id_tc26_gost_3410_2012_512_paramSetC
# undef point_mul_g_id_tc26_gost_3410_2012_512_paramSetC

# if !defined(GEI_FORWARD)
#  define GEI_M 512
#  define GEI_NLIMBS 10
#  define GEI_BYTES 64
#  define GEI_C 569
#  define GEI_CT 145664
#  define GEI_D2 { 0x2fffffffdc7000ULL, 0x2ffffffffffffdULL, 0x2ffffffffffffdULL, 0x2ffffffffffffdULL, 0x2ffffffffffffdULL, \
                  0x2ffffffffffffdULL, 0x2ffffffffffffdULL, 0x2ffffffffffffdULL, 0x2ffffffffffffdULL, 0xfffffffffffffdULL }
#  define GEI_FIAT(f) fiat_id_tc26_gost_3410_2012_512_paramSetC_##f
#  define GEI_RNAF_LEN 103
#  define GEI_WNAF_LEN 513
#  define GEI_CMB_ROWS 8
#  define GEI_CMB_SPACING 15
#  include "gost_ec_ifma_edwards.h"
# endif
# define GEI_SUBGROUP
# include "gost_ec_ifma_glue.h"
#else
# include "gost_visibility.h"

GOST_INTERNAL
int point_in_subgroup_id_tc26_gost_3410_2012_512_paramSetC(const EC_GROUP *group,
        const EC_POINT *q, BN_CTX *ctx);

/* the subgroup check is not done here */
int point_in_subgroup_id_tc26_gost_3410_2012_512_paramSetC(const EC_GROUP *group,
        const EC_POINT *q, BN_CTX *ctx)
{
    return -1;
}
#endif
