/*
 * FMA scalar multiplication for GostR3410_2001_CryptoPro_A_ParamSet:
 *     ecp_ifma_id_GostR3410_2001_CryptoPro_A_ParamSet.c
 * compiled with the IFMA multiply-adds done with double-precision FMA and
 * AVX2 (GEI_FMA, gost_ec_fma.h), for CPUs without IFMA. Its wrappers
 * gost_ec_fma_*() are called by those of ecp_ifma_id_*.c or
 * ecp_avxifma_id_*.c.
 * This file is distributed under the same license as OpenSSL
 */
#include "gost_ec_ifma_cpu.h"

#if defined(GOST_EC_FMA)
# define GEI_FMA
# include "ecp_ifma_id_GostR3410_2001_CryptoPro_A_ParamSet.c"
#else
typedef int gost_ec_fma_unused;         /* not an empty translation unit */
#endif
