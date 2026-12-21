/*
 * IFMA scalar multiplication for GostR3410_2001_CryptoPro_A_ParamSet
 * (short Weierstrass), selected at run time
 * This file is distributed under the same license as OpenSSL
 *
 * The ECCKiila file
 *     ecp_id_GostR3410_2001_CryptoPro_A_ParamSet.c
 * is included unchanged. With GOST_EC_IFMA its OpenSSL wrappers are renamed
 * gost_eckiila_*() and those of gost_ec_ifma_glue.h, with AVX-512 IFMA, take
 * their place. When the CPU lacks the instructions they call the AVX-IFMA
 * ones of ecp_avxifma_id_*.c (this file compiled again with GEI_VEX), then
 * the FMA ones of ecp_fma_id_*.c (GEI_FMA), the forms built, then the
 * ECCKiila ones. Without GOST_EC_IFMA this file is the ECCKiila file.
 */
#include "gost_ec_ifma_cpu.h"

#if defined(GOST_EC_IFMA)
# define GEI_ID id_GostR3410_2001_CryptoPro_A_ParamSet
# include "gost_ec_ifma_names.h"
# define point_mul_two_id_GostR3410_2001_CryptoPro_A_ParamSet GEI_ECKIILA_OWN(point_mul_two)
# define point_mul_id_GostR3410_2001_CryptoPro_A_ParamSet GEI_ECKIILA_OWN(point_mul)
# define point_mul_g_id_GostR3410_2001_CryptoPro_A_ParamSet GEI_ECKIILA_OWN(point_mul_g)
#endif

#include "ecp_id_GostR3410_2001_CryptoPro_A_ParamSet.c"

#if defined(GOST_EC_IFMA)
# undef point_mul_two_id_GostR3410_2001_CryptoPro_A_ParamSet
# undef point_mul_id_GostR3410_2001_CryptoPro_A_ParamSet
# undef point_mul_g_id_GostR3410_2001_CryptoPro_A_ParamSet

# if !defined(GEI_FORWARD)
#  define GEI_M 256
#  define GEI_NLIMBS 5
#  define GEI_BYTES 32
#  define GEI_C 617
#  define GEI_CT 9872
#  define GEI_D2 { 0x2fffffffff65c0ULL, 0x2ffffffffffffdULL, 0x2ffffffffffffdULL, 0x2ffffffffffffdULL, 0x3ffffffffffffdULL }
#  define GEI_FIAT(f) fiat_id_GostR3410_2001_CryptoPro_A_ParamSet_##f
#  define GEI_RNAF_LEN 52
#  define GEI_WNAF_LEN 257
#  define GEI_CMB_ROWS 19
#  define GEI_CMB_SPACING 3
#  include "gost_ec_ifma_weierstrass.h"
# endif
# include "gost_ec_ifma_glue.h"
#endif
