/*
 * AVX-IFMA scalar multiplication for tc26_gost_3410_2012_256_paramSetA:
 *     ecp_ifma_id_tc26_gost_3410_2012_256_paramSetA.c
 * compiled for the VEX forms of IFMA with AVX2 (GEI_VEX), for CPUs without
 * AVX-512. Its wrappers gost_ec_avxifma_*() are called by those of
 * ecp_ifma_id_*.c.
 * This file is distributed under the same license as OpenSSL
 */
#include "gost_ec_ifma_cpu.h"

#if defined(GOST_EC_AVXIFMA)
# define GEI_VEX
# include "ecp_ifma_id_tc26_gost_3410_2012_256_paramSetA.c"
#else
typedef int gost_ec_avxifma_unused;     /* not an empty translation unit */
#endif
