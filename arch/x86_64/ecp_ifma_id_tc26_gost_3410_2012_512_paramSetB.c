/*
 * IFMA scalar multiplication for tc26_gost_3410_2012_512_paramSetB
 * (short Weierstrass), selected at run time
 * This file is distributed under the same license as OpenSSL
 *
 * The ECCKiila file
 *     ecp_id_tc26_gost_3410_2012_512_paramSetB.c
 * is included unchanged. With GOST_EC_IFMA its OpenSSL wrappers are renamed
 * gost_eckiila_*() and those of gost_ec_ifma_glue.h, with AVX-512 IFMA, take
 * their place. When the CPU lacks the instructions they call the AVX-IFMA
 * ones of ecp_avxifma_id_*.c (this file compiled again with GEI_VEX), then
 * the FMA ones of ecp_fma_id_*.c (GEI_FMA), the forms built, then the
 * ECCKiila ones. Without GOST_EC_IFMA this file is the ECCKiila file.
 */
#include "gost_ec_ifma_cpu.h"

#if defined(GOST_EC_IFMA)
# define GEI_ID id_tc26_gost_3410_2012_512_paramSetB
# include "gost_ec_ifma_names.h"
# define point_mul_two_id_tc26_gost_3410_2012_512_paramSetB GEI_ECKIILA_OWN(point_mul_two)
# define point_mul_id_tc26_gost_3410_2012_512_paramSetB GEI_ECKIILA_OWN(point_mul)
# define point_mul_g_id_tc26_gost_3410_2012_512_paramSetB GEI_ECKIILA_OWN(point_mul_g)
#endif

#include "ecp_id_tc26_gost_3410_2012_512_paramSetB.c"

#if defined(GOST_EC_IFMA)
# undef point_mul_two_id_tc26_gost_3410_2012_512_paramSetB
# undef point_mul_id_tc26_gost_3410_2012_512_paramSetB
# undef point_mul_g_id_tc26_gost_3410_2012_512_paramSetB

# if !defined(GEI_FORWARD)
#  define GEI_M 511
#  define GEI_PLUS
#  define GEI_MONT
#  define GEI_NLIMBS 10
#  define GEI_BYTES 64
#  define GEI_C 111
#  define GEI_CT 56832
#  define GEI_D2 { 0x40000000037800ULL, 0x3ffffffffffffcULL, 0x3ffffffffffffcULL, 0x3ffffffffffffcULL, 0x3ffffffffffffcULL, \
                  0x3ffffffffffffcULL, 0x3ffffffffffffcULL, 0x3ffffffffffffcULL, 0x3ffffffffffffcULL, 0x3ffffffffffffcULL }
#  define GEI_FIAT(f) fiat_id_tc26_gost_3410_2012_512_paramSetB_##f
#  define GEI_RNAF_LEN 103
#  define GEI_WNAF_LEN 513
#  define GEI_CMB_ROWS 14
#  define GEI_CMB_SPACING 8
#  include "gost_ec_ifma_weierstrass.h"
# endif
# include "gost_ec_ifma_glue.h"
#endif
