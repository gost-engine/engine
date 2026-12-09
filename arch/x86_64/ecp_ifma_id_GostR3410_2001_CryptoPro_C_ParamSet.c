/*
 * IFMA scalar multiplication for GostR3410_2001_CryptoPro_C_ParamSet
 * (short Weierstrass), selected at run time
 * This file is distributed under the same license as OpenSSL
 *
 * The ECCKiila file
 *     ecp_id_GostR3410_2001_CryptoPro_C_ParamSet.c
 * is included unchanged. With GOST_EC_IFMA its OpenSSL wrappers are renamed
 * gost_eckiila_*() and those of gost_ec_ifma_glue.h, with AVX-512 IFMA, take
 * their place. When the CPU lacks the instructions they call the AVX-IFMA
 * ones of ecp_avxifma_id_*.c (this file compiled again with GEI_VEX), then
 * the FMA ones of ecp_fma_id_*.c (GEI_FMA), the forms built, then the
 * ECCKiila ones. Without GOST_EC_IFMA this file is the ECCKiila file.
 */
#include "gost_ec_ifma_cpu.h"

#if defined(GOST_EC_IFMA)
# define GEI_ID id_GostR3410_2001_CryptoPro_C_ParamSet
# include "gost_ec_ifma_names.h"
# define point_mul_two_id_GostR3410_2001_CryptoPro_C_ParamSet GEI_ECKIILA_OWN(point_mul_two)
# define point_mul_id_GostR3410_2001_CryptoPro_C_ParamSet GEI_ECKIILA_OWN(point_mul)
# define point_mul_g_id_GostR3410_2001_CryptoPro_C_ParamSet GEI_ECKIILA_OWN(point_mul_g)
#endif

#include "ecp_id_GostR3410_2001_CryptoPro_C_ParamSet.c"

#if defined(GOST_EC_IFMA)
# undef point_mul_two_id_GostR3410_2001_CryptoPro_C_ParamSet
# undef point_mul_id_GostR3410_2001_CryptoPro_C_ParamSet
# undef point_mul_g_id_GostR3410_2001_CryptoPro_C_ParamSet

# if !defined(GEI_FORWARD)
#  define GEI_GENERIC
#  define GEI_MONT
#  define GEI_NLIMBS 5
#  define GEI_BYTES 32
#  define GEI_P { 0x8f7b9022d759bULL, 0x86789051d3799ULL, 0xb41c8aacf846eULL, \
                 0x8107ab1ec85e6ULL, 0x9b9f605f5a85ULL }
#  define GEI_PINV 0xe6c2c727c176dULL
#  define GEI_RR { 0xf87475c84fb3fULL, 0xed745353f3605ULL, 0x28816470d9420ULL, \
                  0xf8c658a4fb55eULL, 0x35dce0466d6cULL }
#  define GEI_MU 107807
#  define GEI_D2 { 0x2b494d73695917ULL, 0x2d6f5e0f0c82c8ULL, 0x249e8b5cf66adfULL, \
                  0x2b6966d5f7b8c1ULL, 0x2037fef3bdbda1ULL }
#  define GEI_FIAT(f) fiat_id_GostR3410_2001_CryptoPro_C_ParamSet_##f
#  define GEI_RNAF_LEN 52
#  define GEI_WNAF_LEN 257
#  define GEI_CMB_ROWS 27
#  define GEI_CMB_SPACING 2
#  include "gost_ec_ifma_weierstrass.h"
# endif
# include "gost_ec_ifma_glue.h"
#endif
