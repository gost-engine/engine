/**********************************************************************
 *                     gost_cpucap_x86_64.c                           *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *     x86-64 CPU features (CPUID), with the OS support of the YMM    *
 *     and ZMM registers (XGETBV)                                     *
 **********************************************************************/
#include "gost_cpucap.h"

#if defined(_MSC_VER) && !defined(__clang__)
# include <intrin.h>
# include <immintrin.h>

static void gost_cpuid(unsigned int leaf, unsigned int sub, unsigned int r[4])
{
    int info[4];

    __cpuidex(info, (int)leaf, (int)sub);
    r[0] = (unsigned int)info[0];
    r[1] = (unsigned int)info[1];
    r[2] = (unsigned int)info[2];
    r[3] = (unsigned int)info[3];
}

static unsigned long long gost_xgetbv0(void)
{
    return _xgetbv(0);
}
#else
# include <cpuid.h>
# include <immintrin.h>

static void gost_cpuid(unsigned int leaf, unsigned int sub, unsigned int r[4])
{
    __cpuid_count(leaf, sub, r[0], r[1], r[2], r[3]);
}

__attribute__((target("xsave")))
static unsigned long long gost_xgetbv0(void)
{
    return _xgetbv(0);
}
#endif

unsigned int gost_cpucap_x86_64(void)
{
    unsigned int r[4], max, max7, cap = 0, ecx1;
    unsigned long long xcr0;
    int ymm, zmm;

    gost_cpuid(0, 0, r);
    max = r[0];
    if (max < 1)
        return 0;
    gost_cpuid(1, 0, r);
    ecx1 = r[2];
    if (ecx1 & (1U << 9))
        cap |= GOST_CPUCAP_X86_SSSE3;
    if (ecx1 & (1U << 1))
        cap |= GOST_CPUCAP_X86_PCLMUL;
    /* OSXSAVE: the OS saves the registers enabled in XCR0 */
    if (!(ecx1 & (1U << 27)) || max < 7)
        return cap;
    xcr0 = gost_xgetbv0();
    ymm = (ecx1 & (1U << 28)) && (xcr0 & 0x06) == 0x06;
    zmm = ymm && (xcr0 & 0xe6) == 0xe6;
    if (ymm && (ecx1 & (1U << 12)))
        cap |= GOST_CPUCAP_X86_FMA;
    gost_cpuid(7, 0, r);
    max7 = r[0];          /* the last subleaf */
    if (ymm) {
        if (r[1] & (1U << 5))
            cap |= GOST_CPUCAP_X86_AVX2;
        if (r[2] & (1U << 8))
            cap |= GOST_CPUCAP_X86_GFNI;
        if (r[2] & (1U << 10))
            cap |= GOST_CPUCAP_X86_VPCLMULQDQ;
    }
    if (zmm) {
        if (r[1] & (1U << 16))
            cap |= GOST_CPUCAP_X86_AVX512F;
        if (r[1] & (1U << 30))
            cap |= GOST_CPUCAP_X86_AVX512BW;
        if (r[1] & (1U << 31))
            cap |= GOST_CPUCAP_X86_AVX512VL;
        if (r[1] & (1U << 21))
            cap |= GOST_CPUCAP_X86_AVX512IFMA;
        if (r[2] & (1U << 1))
            cap |= GOST_CPUCAP_X86_AVX512VBMI;
    }
    /* leaf 7 subleaf 1 */
    if (ymm && max7 >= 1) {
        gost_cpuid(7, 1, r);
        if (r[0] & (1U << 23))
            cap |= GOST_CPUCAP_X86_AVXIFMA;
    }
    return cap;
}
