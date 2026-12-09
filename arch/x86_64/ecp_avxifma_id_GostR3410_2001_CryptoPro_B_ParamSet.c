/*
 * AVX-IFMA scalar multiplication for GostR3410_2001_CryptoPro_B_ParamSet:
 *     ecp_ifma_id_GostR3410_2001_CryptoPro_B_ParamSet.c
 * compiled for the VEX forms of IFMA with AVX2 (GEI_VEX), for CPUs without
 * AVX-512. Its wrappers gost_ec_avxifma_*() are called by those of
 * ecp_ifma_id_*.c.
 * This file is distributed under the same license as OpenSSL
 */
#include "gost_ec_ifma_cpu.h"

#if defined(GOST_EC_AVXIFMA)
# define GEI_VEX
# include "ecp_ifma_id_GostR3410_2001_CryptoPro_B_ParamSet.c"
#else
typedef int gost_ec_avxifma_unused;     /* not an empty translation unit */
#endif
