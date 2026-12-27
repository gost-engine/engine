/*
 * Sums of products for MGM (see gost_mgm_gf.c) on RISC-V: the scalar
 * carry-less multiplication of Zbc (clmul gives the low 64 bits of the
 * 128-bit product, clmulh the high ones), and the choice between it and
 * the vector code (gost_mgm_gf_rvv.c)
 * This file is distributed under the same license as OpenSSL
 *
 * Compiled with Zbc for the whole file (see riscv64.cmake); the functions
 * are used only on CPUs with it. The compilers emit clmul only for the
 * intrinsics, so gost_mgm_gf_hw_riscv64() runs on any CPU.
 */
#include <stdint.h>
#include <string.h>
#include "gost_mgm_gf_hw.h"
#include "gost_cpucap.h"
#include "gost_simd_wipe.h"
#include "gost_riscv64.h"
#include "gost_mgm_gf_rvv.h"

#if defined(GOST_RISCV64_ZBC)

/* the scalar intrinsics of the RISC-V C API, or the GCC built-ins */
# if defined(__has_include)
#  if __has_include(<riscv_bitmanip.h>)
#   include <riscv_bitmanip.h>
#   define GOST_MGM_CLMUL(a, b) __riscv_clmul_64((a), (b))
#   define GOST_MGM_CLMULH(a, b) __riscv_clmulh_64((a), (b))
#  endif
# endif
# ifndef GOST_MGM_CLMUL
#  define GOST_MGM_CLMUL(a, b) __builtin_riscv_clmul((a), (b))
#  define GOST_MGM_CLMULH(a, b) __builtin_riscv_clmulh((a), (b))
# endif

static uint64_t gost_mgm_load64(const unsigned char *p)
{
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)
        | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)
        | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)
        | ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

/*
 * 16-byte big-endian elements a1:a0 and b1:b0 (a1 is bytes 0..7): the
 * product is a1*b1 << 128 + mid << 64 + a0*b0, with Karatsuba mid =
 * (a1 + a0)(b1 + b0) + a1*b1 + a0*b0; the three products are summed over
 * the blocks first. With GOST_MGM_ZBC_SCHOOLBOOK (a build option, to
 * compare): mid = a1*b0 + a0*b1, 8 instead of 6 clmul/clmulh per block,
 * 4 fewer XORs and shorter dependency chains, as the vector code does.
 */
static GOST_SIMD_WIPE void gost_mgm_sum128_zbc(uint64_t *d, const unsigned char *h,
                                               const unsigned char *x, size_t blocks)
{
    uint64_t hh0 = 0, hh1 = 0, ll0 = 0, ll1 = 0, mm0 = 0, mm1 = 0;

    for (; blocks; blocks--, h += 16, x += 16) {
        uint64_t a1 = gost_mgm_load64(h), a0 = gost_mgm_load64(h + 8);
        uint64_t b1 = gost_mgm_load64(x), b0 = gost_mgm_load64(x + 8);
# if !defined(GOST_MGM_ZBC_SCHOOLBOOK)
        uint64_t am = a1 ^ a0, bm = b1 ^ b0;
# endif

        hh0 ^= GOST_MGM_CLMUL(a1, b1);
        hh1 ^= GOST_MGM_CLMULH(a1, b1);
        ll0 ^= GOST_MGM_CLMUL(a0, b0);
        ll1 ^= GOST_MGM_CLMULH(a0, b0);
# if defined(GOST_MGM_ZBC_SCHOOLBOOK)
        mm0 ^= GOST_MGM_CLMUL(a1, b0) ^ GOST_MGM_CLMUL(a0, b1);
        mm1 ^= GOST_MGM_CLMULH(a1, b0) ^ GOST_MGM_CLMULH(a0, b1);
# else
        mm0 ^= GOST_MGM_CLMUL(am, bm);
        mm1 ^= GOST_MGM_CLMULH(am, bm);
# endif
    }
# if !defined(GOST_MGM_ZBC_SCHOOLBOOK)
    mm0 ^= hh0 ^ ll0;
    mm1 ^= hh1 ^ ll1;
# endif
    d[0] ^= ll0;
    d[1] ^= ll1 ^ mm0;
    d[2] ^= hh0 ^ mm1;
    d[3] ^= hh1;
}

/* 8-byte big-endian elements */
static GOST_SIMD_WIPE void gost_mgm_sum64_zbc(uint64_t *d, const unsigned char *h,
                                              const unsigned char *x, size_t blocks)
{
    uint64_t lo = 0, hi = 0;

    for (; blocks; blocks--, h += 8, x += 8) {
        uint64_t a = gost_mgm_load64(h), b = gost_mgm_load64(x);

        lo ^= GOST_MGM_CLMUL(a, b);
        hi ^= GOST_MGM_CLMULH(a, b);
    }
    d[0] ^= lo;
    d[1] ^= hi;
}

static const GOST_MGM_GF_HW gost_mgm_gf_hw_zbc = {
# if defined(GOST_MGM_ZBC_SCHOOLBOOK)
    "zbc-4mul",
# else
    "zbc",
# endif
    gost_mgm_sum128_zbc, gost_mgm_sum64_zbc
};
#endif

#if defined(GOST_RISCV64_ZVBC)
static const GOST_MGM_GF_HW gost_mgm_gf_hw_zvbc = {
    "zvbc", gost_mgm_sum128_zvbc, gost_mgm_sum64_zvbc
};
#endif

/* Zvkg for 16-byte blocks, Zvbc or Zbc for 8-byte ones */
#if defined(GOST_RISCV64_ZVKG) && defined(GOST_RISCV64_ZVBC)
static const GOST_MGM_GF_HW gost_mgm_gf_hw_zvkg = {
    "zvkg", gost_mgm_sum128_zvkg, gost_mgm_sum64_zvbc
};
#endif
#if defined(GOST_RISCV64_ZVKG) && defined(GOST_RISCV64_ZBC)
static const GOST_MGM_GF_HW gost_mgm_gf_hw_zvkg_zbc = {
    "zvkg+zbc", gost_mgm_sum128_zvkg, gost_mgm_sum64_zbc
};
#endif

/*
 * The vector code if the CPU has it (Zvkg first; GOST_CPUCAP without 0x10
 * compares Zvbc), else Zbc
 */
const GOST_MGM_GF_HW *gost_mgm_gf_hw_riscv64(void)
{
#if defined(GOST_RISCV64_ZVKG) && defined(GOST_RISCV64_ZVBC)
    if (GOST_CPUCAP_HAS(GOST_CPUCAP_RISCV_V | GOST_CPUCAP_RISCV_ZVKG
                        | GOST_CPUCAP_RISCV_ZVBC))
        return &gost_mgm_gf_hw_zvkg;
#endif
#if defined(GOST_RISCV64_ZVKG) && defined(GOST_RISCV64_ZBC)
    if (GOST_CPUCAP_HAS(GOST_CPUCAP_RISCV_V | GOST_CPUCAP_RISCV_ZVKG
                        | GOST_CPUCAP_RISCV_ZBC))
        return &gost_mgm_gf_hw_zvkg_zbc;
#endif
#if defined(GOST_RISCV64_ZVBC)
    if (GOST_CPUCAP_HAS(GOST_CPUCAP_RISCV_V | GOST_CPUCAP_RISCV_ZVBC))
        return &gost_mgm_gf_hw_zvbc;
#endif
#if defined(GOST_RISCV64_ZBC)
    if (GOST_CPUCAP_HAS(GOST_CPUCAP_RISCV_ZBC))
        return &gost_mgm_gf_hw_zbc;
#endif
    return NULL;
}
