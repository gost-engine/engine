/**********************************************************************
 *                          gost_ecp_hw.h                             *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *   Architecture-specific elliptic curve code: replacements of the   *
 *   ECCKiila files ecp_id_*.c (arch/<arch>/, GOST_ECP_HW), used when *
 *   the CPU allows                                                   *
 **********************************************************************/
#ifndef GOST_ECP_HW_H
# define GOST_ECP_HW_H

# include "gost_visibility.h"

/*
 * The code used on this CPU ("avx512-ifma", "avx-ifma", "avx2-fma", ...),
 * NULL for ECCKiila only
 */
GOST_INTERNAL const char *gost_ecp_hw(void);

/* Implementations, see gost_cpucap.h */
# if defined(GOST_ECP_HW) && defined(GOST_HW_X86_64)
GOST_INTERNAL const char *gost_ecp_hw_x86_64(void);
# endif

#endif
