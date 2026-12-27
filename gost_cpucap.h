/**********************************************************************
 *                          gost_cpucap.h                             *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *   CPU features for the architecture-specific code (arch/<arch>/),  *
 *   detected once, as OPENSSL_ia32cap_P and OPENSSL_armcap_P are in  *
 *   OpenSSL. The environment variable GOST_CPUCAP (hexadecimal) is   *
 *   a mask of the features to use: GOST_CPUCAP=0 runs the generic    *
 *   code only.                                                       *
 **********************************************************************/
#ifndef GOST_CPUCAP_H
# define GOST_CPUCAP_H

# include "gost_visibility.h"

/*
 * Architectures with optimized code: CMake defines GOST_HW_<ARCH> when it
 * builds arch/<arch>/. A new architecture adds its macro here, its feature
 * bits below, gost_cpucap_<arch>() in arch/<arch>/ and its branch in
 * gost_cpucap.c and in the *_hw.c selectors.
 */

/* x86-64 (arch/x86_64/), set only with the OS support of their registers */
# define GOST_CPUCAP_X86_SSSE3       (1U << 0)
# define GOST_CPUCAP_X86_PCLMUL      (1U << 1)
# define GOST_CPUCAP_X86_AVX2        (1U << 2)
# define GOST_CPUCAP_X86_GFNI        (1U << 3)
# define GOST_CPUCAP_X86_VPCLMULQDQ  (1U << 4)
# define GOST_CPUCAP_X86_AVX512F     (1U << 5)
# define GOST_CPUCAP_X86_AVX512BW    (1U << 6)
# define GOST_CPUCAP_X86_AVX512VL    (1U << 7)
# define GOST_CPUCAP_X86_AVX512VBMI  (1U << 8)
# define GOST_CPUCAP_X86_AVX512IFMA  (1U << 9)
/* the VEX forms of IFMA (with AVX2 registers) */
# define GOST_CPUCAP_X86_AVXIFMA     (1U << 10)
/* FMA3, double-precision fused multiply-add */
# define GOST_CPUCAP_X86_FMA         (1U << 11)

/*
 * AArch64 (arch/aarch64/), from the HWCAP bits of the kernel (or the
 * sysctl features on macOS): Advanced SIMD (NEON), the 64-bit
 * polynomial multiplication PMULL (FEAT_PMULL), EOR3 (FEAT_SHA3), SVE2
 * (with the kernel support of the registers) and its 128-bit result
 * PMULLB/PMULLT (FEAT_SVE_PMULL128)
 */
# define GOST_CPUCAP_ARM_NEON        (1U << 0)
# define GOST_CPUCAP_ARM_PMULL       (1U << 1)
# define GOST_CPUCAP_ARM_SHA3        (1U << 2)
# define GOST_CPUCAP_ARM_SVE2        (1U << 3)
# define GOST_CPUCAP_ARM_SVE2_PMULL  (1U << 4)

/*
 * RISC-V (arch/riscv64/), from the HWCAP bits and the riscv_hwprobe system
 * call of the kernel (or /proc/cpuinfo): the vector extension V (RVV 1.0),
 * the scalar carry-less multiplication Zbc, the bit manipulation Zba and
 * Zbb (both), the vector carry-less multiplication Zvbc and the vector
 * GHASH multiplication Zvkg (with the vector bit manipulation Zvkb, part of
 * Zvbb); the vector ones only with V
 */
# define GOST_CPUCAP_RISCV_V         (1U << 0)
# define GOST_CPUCAP_RISCV_ZBC       (1U << 1)
# define GOST_CPUCAP_RISCV_ZBB       (1U << 2)
# define GOST_CPUCAP_RISCV_ZVBC      (1U << 3)
# define GOST_CPUCAP_RISCV_ZVKG      (1U << 4)

/* set in gost_cpucap_value once it holds the features */
# define GOST_CPUCAP_INIT            (1U << 31)

/*
 * Relaxed atomic load and store of a word (an unsigned int or a pointer)
 * that threads share without a lock: the CPU features and the
 * implementations chosen from them. Every thread computes the same value,
 * so the order does not matter; the accesses only have to be atomic (no
 * data race in the sense of C11). Plain moves on x86-64.
 */
# if defined(__GNUC__) || defined(__clang__)
#  define GOST_LOAD_RELAXED(type, p) __atomic_load_n((p), __ATOMIC_RELAXED)
#  define GOST_STORE_RELAXED(type, p, v) \
    __atomic_store_n((p), (v), __ATOMIC_RELAXED)
# else
/* MSVC: volatile accesses to aligned words are atomic */
#  define GOST_LOAD_RELAXED(type, p) (*(type volatile *)(p))
#  define GOST_STORE_RELAXED(type, p, v) ((void)(*(type volatile *)(p) = (v)))
# endif

/*
 * The features of the CPU, masked by GOST_CPUCAP, and GOST_CPUCAP_INIT;
 * 0 before gost_cpucap_init(). It is read without a lock, like
 * OPENSSL_ia32cap_P, with GOST_LOAD_RELAXED: a reader that sees it before
 * it is set gets no features, so the generic code.
 */
GOST_INTERNAL extern unsigned int gost_cpucap_value;

/* sets gost_cpucap_value (once) and returns it */
GOST_INTERNAL unsigned int gost_cpucap_init(void);

/* the features of the CPU */
# define gost_cpucap() \
    ((GOST_LOAD_RELAXED(unsigned int, &gost_cpucap_value) & GOST_CPUCAP_INIT) \
     ? GOST_LOAD_RELAXED(unsigned int, &gost_cpucap_value) \
     : gost_cpucap_init())

/* all of the features f */
# define GOST_CPUCAP_HAS(f) ((gost_cpucap() & (f)) == (f))

# if defined(GOST_HW_X86_64)
GOST_INTERNAL unsigned int gost_cpucap_x86_64(void);
# endif
# if defined(GOST_HW_AARCH64)
GOST_INTERNAL unsigned int gost_cpucap_aarch64(void);
# endif
# if defined(GOST_HW_RISCV64)
GOST_INTERNAL unsigned int gost_cpucap_riscv64(void);
# endif

#endif
