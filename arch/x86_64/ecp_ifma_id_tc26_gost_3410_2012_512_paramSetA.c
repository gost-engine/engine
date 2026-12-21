/*
 * IFMA scalar multiplication for tc26_gost_3410_2012_512_paramSetA
 * (short Weierstrass), selected at run time
 * This file is distributed under the same license as OpenSSL
 *
 * The ECCKiila file
 *     ecp_id_tc26_gost_3410_2012_512_paramSetA.c
 * is included unchanged. With GOST_EC_IFMA its OpenSSL wrappers are renamed
 * gost_eckiila_*() and those of gost_ec_ifma_glue.h, with AVX-512 IFMA, take
 * their place. When the CPU lacks the instructions they call the AVX-IFMA
 * ones of ecp_avxifma_id_*.c (this file compiled again with GEI_VEX), then
 * the FMA ones of ecp_fma_id_*.c (GEI_FMA), the forms built, then the
 * ECCKiila ones. Without GOST_EC_IFMA this file is the ECCKiila file.
 */
#include "gost_ec_ifma_cpu.h"

#if defined(GOST_EC_IFMA)
# define GEI_ID id_tc26_gost_3410_2012_512_paramSetA
# include "gost_ec_ifma_names.h"
# define point_mul_two_id_tc26_gost_3410_2012_512_paramSetA GEI_ECKIILA_OWN(point_mul_two)
# define point_mul_id_tc26_gost_3410_2012_512_paramSetA GEI_ECKIILA_OWN(point_mul)
# define point_mul_g_id_tc26_gost_3410_2012_512_paramSetA GEI_ECKIILA_OWN(point_mul_g)
#endif

#include "ecp_id_tc26_gost_3410_2012_512_paramSetA.c"

#if defined(GOST_EC_IFMA)
# undef point_mul_two_id_tc26_gost_3410_2012_512_paramSetA
# undef point_mul_id_tc26_gost_3410_2012_512_paramSetA
# undef point_mul_g_id_tc26_gost_3410_2012_512_paramSetA

# if !defined(GEI_FORWARD)
#  define GEI_M 512
#  define GEI_NLIMBS 10
#  define GEI_BYTES 64
#  define GEI_C 569
#  define GEI_CT 145664
#  define GEI_D2 { 0x2ffffffff71c00ULL, 0x2ffffffffffffdULL, 0x2ffffffffffffdULL, 0x2ffffffffffffdULL, 0x2ffffffffffffdULL, \
                  0x2ffffffffffffdULL, 0x2ffffffffffffdULL, 0x2ffffffffffffdULL, 0x2ffffffffffffdULL, 0x3ffffffffffffdULL }
#  define GEI_FIAT(f) fiat_id_tc26_gost_3410_2012_512_paramSetA_##f
#  define GEI_RNAF_LEN 103
#  define GEI_WNAF_LEN 513
#  define GEI_CMB_ROWS 12
#  define GEI_CMB_SPACING 10
#  include "gost_ec_ifma_weierstrass.h"
# endif
# include "gost_ec_ifma_glue.h"
#endif
