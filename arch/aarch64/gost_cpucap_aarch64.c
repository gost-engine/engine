/**********************************************************************
 *                     gost_cpucap_aarch64.c                          *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *     AArch64 CPU features: the HWCAP bits of the kernel on Linux    *
 *     and FreeBSD, sysctl on macOS, IsProcessorFeaturePresent() on   *
 *     Windows. The systems report SVE only when they save the SVE    *
 *     registers.                                                     *
 **********************************************************************/
#include "gost_cpucap.h"

#if defined(__linux__)
# include <sys/auxv.h>
#elif defined(__FreeBSD__)
# include <sys/auxv.h>
# include <machine/elf.h>
#elif defined(__APPLE__)
# include <sys/types.h>
# include <sys/sysctl.h>
#elif defined(_WIN32)
# include <windows.h>
/* processthreadsapi.h of recent Windows SDKs (SVE ones: SDK 26100) */
# ifndef PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE
#  define PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE 30
# endif
# ifndef PF_ARM_SVE2_INSTRUCTIONS_AVAILABLE
#  define PF_ARM_SVE2_INSTRUCTIONS_AVAILABLE 47
# endif
# ifndef PF_ARM_SVE_PMULL128_INSTRUCTIONS_AVAILABLE
#  define PF_ARM_SVE_PMULL128_INSTRUCTIONS_AVAILABLE 50
# endif
# ifndef PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE
#  define PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE 64
# endif
#endif

/* Linux arch/arm64/include/uapi/asm/hwcap.h, for older C libraries */
#ifndef AT_HWCAP
# define AT_HWCAP 16
#endif
#ifndef AT_HWCAP2
# define AT_HWCAP2 26
#endif
#define GOST_HWCAP_ASIMD     (1UL << 1)
#define GOST_HWCAP_PMULL     (1UL << 4)
#define GOST_HWCAP_SHA3      (1UL << 17)
#define GOST_HWCAP_SVE       (1UL << 22)
#define GOST_HWCAP2_SVE2     (1UL << 1)
#define GOST_HWCAP2_SVEPMULL (1UL << 3)

#if defined(__linux__) || defined(__FreeBSD__)
static unsigned long gost_getauxval(unsigned long type)
{
# if defined(__linux__)
    return getauxval(type);
# else
    unsigned long v = 0;

    if (elf_aux_info((int)type, &v, sizeof(v)) != 0)
        return 0;
    return v;
# endif
}
#endif

#if defined(__APPLE__)
static int gost_sysctl_flag(const char *name)
{
    int v = 0;
    size_t len = sizeof(v);

    if (sysctlbyname(name, &v, &len, NULL, 0) != 0)
        return 0;
    return v != 0;
}
#endif

unsigned int gost_cpucap_aarch64(void)
{
    unsigned int cap = 0;

#if defined(__linux__) || defined(__FreeBSD__)
    unsigned long hwcap = gost_getauxval(AT_HWCAP);
    unsigned long hwcap2 = gost_getauxval(AT_HWCAP2);

    if (hwcap & GOST_HWCAP_ASIMD) {
        cap |= GOST_CPUCAP_ARM_NEON;
        if (hwcap & GOST_HWCAP_PMULL)
            cap |= GOST_CPUCAP_ARM_PMULL;
        if (hwcap & GOST_HWCAP_SHA3)
            cap |= GOST_CPUCAP_ARM_SHA3;
        if ((hwcap & GOST_HWCAP_SVE) && (hwcap2 & GOST_HWCAP2_SVE2)) {
            cap |= GOST_CPUCAP_ARM_SVE2;
            if (hwcap2 & GOST_HWCAP2_SVEPMULL)
                cap |= GOST_CPUCAP_ARM_SVE2_PMULL;
        }
    }
#elif defined(__APPLE__)
    /*
     * Every Apple arm64 CPU (M1 and later) has Advanced SIMD and PMULL, and
     * none has SVE. macOS 11 has only the old names of the features, macOS
     * 12 and later the hw.optional.arm.FEAT_* ones too.
     */
    cap |= GOST_CPUCAP_ARM_NEON | GOST_CPUCAP_ARM_PMULL;
    if (gost_sysctl_flag("hw.optional.arm.FEAT_SHA3")
        || gost_sysctl_flag("hw.optional.armv8_2_sha3"))
        cap |= GOST_CPUCAP_ARM_SHA3;
#elif defined(_WIN32)
    /* Advanced SIMD is part of the Windows on Arm baseline */
    cap |= GOST_CPUCAP_ARM_NEON;
    if (IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE))
        cap |= GOST_CPUCAP_ARM_PMULL;
    if (IsProcessorFeaturePresent(PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE))
        cap |= GOST_CPUCAP_ARM_SHA3;
    if (IsProcessorFeaturePresent(PF_ARM_SVE2_INSTRUCTIONS_AVAILABLE)) {
        cap |= GOST_CPUCAP_ARM_SVE2;
        if (IsProcessorFeaturePresent(PF_ARM_SVE_PMULL128_INSTRUCTIONS_AVAILABLE))
            cap |= GOST_CPUCAP_ARM_SVE2_PMULL;
    }
#endif
    return cap;
}
