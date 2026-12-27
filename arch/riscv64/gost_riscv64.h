/*
 * RISC-V (RV64) code: common definitions
 * This file is distributed under the same license as OpenSSL
 *
 * The vector code (RVV 1.0, the V extension) is compiled for the whole file
 * with -march=...v (see riscv64.cmake): the compilers accept the RVV types
 * and intrinsics only so (GCC before 14 has no target attribute for RISC-V).
 * The MGM code uses the scalar carry-less multiplication (Zbc), compiled
 * the same way with -march=..._zbc, or the vector one (Zvbc) or the GHASH
 * multiplication (Zvkg); the table code of Magma and GOST R 34.11-2012 is
 * compiled again with Zba and Zbb. All are selected at run time by the CPU
 * features of gost_cpucap_riscv64.c, in files compiled for RV64GC only.
 */
#ifndef GOST_RISCV64_H
# define GOST_RISCV64_H

# if defined(__riscv) && defined(__riscv_xlen) && __riscv_xlen == 64
#  if !defined(GOST_RISCV64_NO_RVV)
#   define GOST_RISCV64_RVV
#  endif
#  if !defined(GOST_RISCV64_NO_ZBC)
#   define GOST_RISCV64_ZBC
#  endif
#  if !defined(GOST_RISCV64_NO_ZBB)
#   define GOST_RISCV64_ZBB
#  endif
/* the vector cryptography, part of the RVV code */
#  if defined(GOST_RISCV64_RVV) && !defined(GOST_RISCV64_NO_ZVBC)
#   define GOST_RISCV64_ZVBC
#  endif
#  if defined(GOST_RISCV64_RVV) && !defined(GOST_RISCV64_NO_ZVKG)
#   define GOST_RISCV64_ZVKG
#  endif
# endif

/*
 * The vector code works on bytes in one register group of GOST_RVV_LMUL
 * registers (1 or 2, a build option for experiments, see riscv64.cmake):
 * the type, the intrinsics and the loads of byte slices for it. The files
 * with vector code define GOST_RVV_CODE before they include this file.
 */
# if defined(GOST_RVV_CODE)
#  include <riscv_vector.h>

#  ifndef GOST_RVV_LMUL
#   define GOST_RVV_LMUL 1
#  endif

#  if GOST_RVV_LMUL == 1
typedef vuint8m1_t gost_rvv_t;
typedef vbool8_t gost_rvv_mask_t;
#   define GOST_RVV(op) __riscv_##op##_u8m1
#   define GOST_RVVB(op) __riscv_##op##_u8m1_b8
#   define GOST_RVV_VLMAX() __riscv_vsetvlmax_e8m1()
#  elif GOST_RVV_LMUL == 2
typedef vuint8m2_t gost_rvv_t;
typedef vbool4_t gost_rvv_mask_t;
#   define GOST_RVV(op) __riscv_##op##_u8m2
#   define GOST_RVVB(op) __riscv_##op##_u8m2_b4
#   define GOST_RVV_VLMAX() __riscv_vsetvlmax_e8m2()
#  else
#   error "GOST_RVV_LMUL must be 1 or 2"
#  endif

/*
 * The vector length of a pass: bytes of a register group, at most 256 (the
 * lookups take one byte index, and the buffers of the modes are bounded).
 * All the arithmetic is done with this length; loads and stores of a
 * partial pass with the number of blocks.
 */
static inline size_t gost_rvv_vl(void)
{
    size_t vl = GOST_RVV_VLMAX();

    return vl < 256 ? vl : 256;
}

/*-
 * Byte slices: register j gets byte j of n blocks of stride bytes from p
 * (and back). Segment loads move 8 / LMUL slices at once; without them
 * (GOST_RVV_NO_SEGMENT: the compiler has no tuple types, GCC 13) every
 * slice is a strided load.
 */
#  if !defined(GOST_RVV_NO_SEGMENT) && GOST_RVV_LMUL == 1
#   define GOST_RVV_LOAD4(p, s, n, x0, x1, x2, x3) do { \
        vuint8m1x4_t t_ = __riscv_vlsseg4e8_v_u8m1x4((p), (s), (n)); \
        x0 = __riscv_vget_v_u8m1x4_u8m1(t_, 0); \
        x1 = __riscv_vget_v_u8m1x4_u8m1(t_, 1); \
        x2 = __riscv_vget_v_u8m1x4_u8m1(t_, 2); \
        x3 = __riscv_vget_v_u8m1x4_u8m1(t_, 3); \
    } while (0)
#   define GOST_RVV_LOAD8(p, s, n, x0, x1, x2, x3, x4, x5, x6, x7) do { \
        vuint8m1x8_t t_ = __riscv_vlsseg8e8_v_u8m1x8((p), (s), (n)); \
        x0 = __riscv_vget_v_u8m1x8_u8m1(t_, 0); \
        x1 = __riscv_vget_v_u8m1x8_u8m1(t_, 1); \
        x2 = __riscv_vget_v_u8m1x8_u8m1(t_, 2); \
        x3 = __riscv_vget_v_u8m1x8_u8m1(t_, 3); \
        x4 = __riscv_vget_v_u8m1x8_u8m1(t_, 4); \
        x5 = __riscv_vget_v_u8m1x8_u8m1(t_, 5); \
        x6 = __riscv_vget_v_u8m1x8_u8m1(t_, 6); \
        x7 = __riscv_vget_v_u8m1x8_u8m1(t_, 7); \
    } while (0)
#   define GOST_RVV_STORE8(p, s, n, x0, x1, x2, x3, x4, x5, x6, x7) \
    __riscv_vssseg8e8_v_u8m1x8((p), (s), \
        __riscv_vcreate_v_u8m1x8(x0, x1, x2, x3, x4, x5, x6, x7), (n))
#  elif !defined(GOST_RVV_NO_SEGMENT) && GOST_RVV_LMUL == 2
#   define GOST_RVV_LOAD4(p, s, n, x0, x1, x2, x3) do { \
        vuint8m2x4_t t_ = __riscv_vlsseg4e8_v_u8m2x4((p), (s), (n)); \
        x0 = __riscv_vget_v_u8m2x4_u8m2(t_, 0); \
        x1 = __riscv_vget_v_u8m2x4_u8m2(t_, 1); \
        x2 = __riscv_vget_v_u8m2x4_u8m2(t_, 2); \
        x3 = __riscv_vget_v_u8m2x4_u8m2(t_, 3); \
    } while (0)
#   define GOST_RVV_LOAD8(p, s, n, x0, x1, x2, x3, x4, x5, x6, x7) do { \
        GOST_RVV_LOAD4((p), (s), (n), x0, x1, x2, x3); \
        GOST_RVV_LOAD4((p) + 4, (s), (n), x4, x5, x6, x7); \
    } while (0)
#   define GOST_RVV_STORE4(p, s, n, x0, x1, x2, x3) \
    __riscv_vssseg4e8_v_u8m2x4((p), (s), \
        __riscv_vcreate_v_u8m2x4(x0, x1, x2, x3), (n))
#   define GOST_RVV_STORE8(p, s, n, x0, x1, x2, x3, x4, x5, x6, x7) do { \
        GOST_RVV_STORE4((p), (s), (n), x0, x1, x2, x3); \
        GOST_RVV_STORE4((p) + 4, (s), (n), x4, x5, x6, x7); \
    } while (0)
#  else
#   define GOST_RVV_LOAD8(p, s, n, x0, x1, x2, x3, x4, x5, x6, x7) do { \
        x0 = GOST_RVV(vlse8_v)((p) + 0, (s), (n)); \
        x1 = GOST_RVV(vlse8_v)((p) + 1, (s), (n)); \
        x2 = GOST_RVV(vlse8_v)((p) + 2, (s), (n)); \
        x3 = GOST_RVV(vlse8_v)((p) + 3, (s), (n)); \
        x4 = GOST_RVV(vlse8_v)((p) + 4, (s), (n)); \
        x5 = GOST_RVV(vlse8_v)((p) + 5, (s), (n)); \
        x6 = GOST_RVV(vlse8_v)((p) + 6, (s), (n)); \
        x7 = GOST_RVV(vlse8_v)((p) + 7, (s), (n)); \
    } while (0)
#   define GOST_RVV_STORE8(p, s, n, x0, x1, x2, x3, x4, x5, x6, x7) do { \
        GOST_RVV(vsse8_v)((p) + 0, (s), x0, (n)); \
        GOST_RVV(vsse8_v)((p) + 1, (s), x1, (n)); \
        GOST_RVV(vsse8_v)((p) + 2, (s), x2, (n)); \
        GOST_RVV(vsse8_v)((p) + 3, (s), x3, (n)); \
        GOST_RVV(vsse8_v)((p) + 4, (s), x4, (n)); \
        GOST_RVV(vsse8_v)((p) + 5, (s), x5, (n)); \
        GOST_RVV(vsse8_v)((p) + 6, (s), x6, (n)); \
        GOST_RVV(vsse8_v)((p) + 7, (s), x7, (n)); \
    } while (0)
#  endif

# endif                         /* GOST_RVV_CODE */
#endif
