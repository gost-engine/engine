/*
 * SVE2 kernel of GOST R 34.12-2015 (Kuznyechik), any vector length: VL
 * blocks byte-sliced as in gost_grasshopper_neon.c, register j holds byte
 * j of VL blocks.
 *  - S-box: TBL with two table registers gives 2 * VL entries, so the
 *    256-entry table takes 256 / (2 * VL) lookups (8 with 128-bit vectors,
 *    1 from 1024 bits on), by the index x ^ (2 * VL * h), which is below
 *    2 * VL only in part h; TBL gives 0 for the other indexes;
 *  - L: 16 steps of the LFSR R, 7 multiplications by a constant each, made
 *    with two TBL by the nibbles (16-byte tables replicated into every
 *    128-bit segment) and EOR3.
 * SVE types cannot be array elements, so the state is in named variables
 * and the steps are macros  Compiled with SVE2 enabled (aarch64.cmake),
 * called only on CPUs with it and a vector length which is a power of two
 * (grasshopper_sve2_supported()).
 * No secret-dependent memory accesses or branches are made.
 * This file is distributed under the same license as OpenSSL
 */
#include "gost_grasshopper_aarch64.h"
#include "gost_simd_wipe.h"

#if defined(GRASSHOPPER_NEON) && defined(GOST_AARCH64_SVE2)

#include <arm_sve.h>

/* x + v * c_i */
#define GRASSHOPPER_SVE2_MULACC(x, v, i) \
    sveor3_u8((x), svtbl_u8(ml##i, svand_n_u8_x(pg, (v), 0x0f)), \
              svtbl_u8(mh##i, svlsr_n_u8_x(pg, (v), 4)))

/*
 * One step of the LFSR: r = sum of lvec[i] * b[i], i = 0..15, where
 * lvec = 94 20 85 10 C2 C0 01 FB 01 C0 C2 10 85 20 94 01; b0 (the output of
 * the previous step) is added last, so the chain of sums waits for it once
 */
#define GRASSHOPPER_SVE2_R(r, b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15) do { \
        svuint8_t t_ = sveor3_u8(b6, b8, b15); \
        t_ = GRASSHOPPER_SVE2_MULACC(t_, b7, 6); \
        t_ = GRASSHOPPER_SVE2_MULACC(t_, sveor_u8_x(pg, b5, b9), 5); \
        t_ = GRASSHOPPER_SVE2_MULACC(t_, sveor_u8_x(pg, b4, b10), 4); \
        t_ = GRASSHOPPER_SVE2_MULACC(t_, sveor_u8_x(pg, b3, b11), 3); \
        t_ = GRASSHOPPER_SVE2_MULACC(t_, sveor_u8_x(pg, b2, b12), 2); \
        t_ = GRASSHOPPER_SVE2_MULACC(t_, sveor_u8_x(pg, b1, b13), 1); \
        r = GRASSHOPPER_SVE2_MULACC(t_, sveor_u8_x(pg, b0, b14), 0); \
    } while (0)

/* One inverse step: r = b[0] + sum of lvec[i] * b[i + 1], i = 0..14; b15 last */
#define GRASSHOPPER_SVE2_R_INV(r, b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15) do { \
        svuint8_t t_ = sveor3_u8(b0, b7, b9); \
        t_ = GRASSHOPPER_SVE2_MULACC(t_, b8, 6); \
        t_ = GRASSHOPPER_SVE2_MULACC(t_, sveor_u8_x(pg, b6, b10), 5); \
        t_ = GRASSHOPPER_SVE2_MULACC(t_, sveor_u8_x(pg, b5, b11), 4); \
        t_ = GRASSHOPPER_SVE2_MULACC(t_, sveor_u8_x(pg, b4, b12), 3); \
        t_ = GRASSHOPPER_SVE2_MULACC(t_, sveor_u8_x(pg, b3, b13), 2); \
        t_ = GRASSHOPPER_SVE2_MULACC(t_, sveor_u8_x(pg, b2, b14), 1); \
        r = GRASSHOPPER_SVE2_MULACC(t_, sveor_u8_x(pg, b1, b15), 0); \
    } while (0)

/* L: 16 steps of R, the new byte is put in front (renaming) */
#define GRASSHOPPER_SVE2_L() do { \
        svuint8_t w0_, w1_, w2_, w3_, w4_, w5_, w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_, w25_, w26_, w27_, w28_, w29_, w30_, w31_; \
        w16_ = x0; \
        w17_ = x1; \
        w18_ = x2; \
        w19_ = x3; \
        w20_ = x4; \
        w21_ = x5; \
        w22_ = x6; \
        w23_ = x7; \
        w24_ = x8; \
        w25_ = x9; \
        w26_ = x10; \
        w27_ = x11; \
        w28_ = x12; \
        w29_ = x13; \
        w30_ = x14; \
        w31_ = x15; \
        GRASSHOPPER_SVE2_R(w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_, w25_, w26_, w27_, w28_, w29_, w30_, w31_); \
        GRASSHOPPER_SVE2_R(w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_, w25_, w26_, w27_, w28_, w29_, w30_); \
        GRASSHOPPER_SVE2_R(w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_, w25_, w26_, w27_, w28_, w29_); \
        GRASSHOPPER_SVE2_R(w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_, w25_, w26_, w27_, w28_); \
        GRASSHOPPER_SVE2_R(w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_, w25_, w26_, w27_); \
        GRASSHOPPER_SVE2_R(w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_, w25_, w26_); \
        GRASSHOPPER_SVE2_R(w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_, w25_); \
        GRASSHOPPER_SVE2_R(w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_); \
        GRASSHOPPER_SVE2_R(w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_); \
        GRASSHOPPER_SVE2_R(w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_); \
        GRASSHOPPER_SVE2_R(w5_, w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_); \
        GRASSHOPPER_SVE2_R(w4_, w5_, w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_); \
        GRASSHOPPER_SVE2_R(w3_, w4_, w5_, w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_); \
        GRASSHOPPER_SVE2_R(w2_, w3_, w4_, w5_, w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_); \
        GRASSHOPPER_SVE2_R(w1_, w2_, w3_, w4_, w5_, w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_); \
        GRASSHOPPER_SVE2_R(w0_, w1_, w2_, w3_, w4_, w5_, w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_); \
        x0 = w0_; \
        x1 = w1_; \
        x2 = w2_; \
        x3 = w3_; \
        x4 = w4_; \
        x5 = w5_; \
        x6 = w6_; \
        x7 = w7_; \
        x8 = w8_; \
        x9 = w9_; \
        x10 = w10_; \
        x11 = w11_; \
        x12 = w12_; \
        x13 = w13_; \
        x14 = w14_; \
        x15 = w15_; \
    } while (0)

/* L^-1: 16 inverse steps, the new byte is put at the end */
#define GRASSHOPPER_SVE2_L_INV() do { \
        svuint8_t w0_, w1_, w2_, w3_, w4_, w5_, w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_, w25_, w26_, w27_, w28_, w29_, w30_, w31_; \
        w0_ = x0; \
        w1_ = x1; \
        w2_ = x2; \
        w3_ = x3; \
        w4_ = x4; \
        w5_ = x5; \
        w6_ = x6; \
        w7_ = x7; \
        w8_ = x8; \
        w9_ = x9; \
        w10_ = x10; \
        w11_ = x11; \
        w12_ = x12; \
        w13_ = x13; \
        w14_ = x14; \
        w15_ = x15; \
        GRASSHOPPER_SVE2_R_INV(w16_, w0_, w1_, w2_, w3_, w4_, w5_, w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_); \
        GRASSHOPPER_SVE2_R_INV(w17_, w1_, w2_, w3_, w4_, w5_, w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_); \
        GRASSHOPPER_SVE2_R_INV(w18_, w2_, w3_, w4_, w5_, w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_); \
        GRASSHOPPER_SVE2_R_INV(w19_, w3_, w4_, w5_, w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_); \
        GRASSHOPPER_SVE2_R_INV(w20_, w4_, w5_, w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_); \
        GRASSHOPPER_SVE2_R_INV(w21_, w5_, w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_); \
        GRASSHOPPER_SVE2_R_INV(w22_, w6_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_); \
        GRASSHOPPER_SVE2_R_INV(w23_, w7_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_); \
        GRASSHOPPER_SVE2_R_INV(w24_, w8_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_); \
        GRASSHOPPER_SVE2_R_INV(w25_, w9_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_); \
        GRASSHOPPER_SVE2_R_INV(w26_, w10_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_, w25_); \
        GRASSHOPPER_SVE2_R_INV(w27_, w11_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_, w25_, w26_); \
        GRASSHOPPER_SVE2_R_INV(w28_, w12_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_, w25_, w26_, w27_); \
        GRASSHOPPER_SVE2_R_INV(w29_, w13_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_, w25_, w26_, w27_, w28_); \
        GRASSHOPPER_SVE2_R_INV(w30_, w14_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_, w25_, w26_, w27_, w28_, w29_); \
        GRASSHOPPER_SVE2_R_INV(w31_, w15_, w16_, w17_, w18_, w19_, w20_, w21_, w22_, w23_, w24_, w25_, w26_, w27_, w28_, w29_, w30_); \
        x0 = w16_; \
        x1 = w17_; \
        x2 = w18_; \
        x3 = w19_; \
        x4 = w20_; \
        x5 = w21_; \
        x6 = w22_; \
        x7 = w23_; \
        x8 = w24_; \
        x9 = w25_; \
        x10 = w26_; \
        x11 = w27_; \
        x12 = w28_; \
        x13 = w29_; \
        x14 = w30_; \
        x15 = w31_; \
    } while (0)

#define GRASSHOPPER_SVE2_KEY(k) do { \
        x0 = sveor_n_u8_x(pg, x0, (k)->b[0]); \
        x1 = sveor_n_u8_x(pg, x1, (k)->b[1]); \
        x2 = sveor_n_u8_x(pg, x2, (k)->b[2]); \
        x3 = sveor_n_u8_x(pg, x3, (k)->b[3]); \
        x4 = sveor_n_u8_x(pg, x4, (k)->b[4]); \
        x5 = sveor_n_u8_x(pg, x5, (k)->b[5]); \
        x6 = sveor_n_u8_x(pg, x6, (k)->b[6]); \
        x7 = sveor_n_u8_x(pg, x7, (k)->b[7]); \
        x8 = sveor_n_u8_x(pg, x8, (k)->b[8]); \
        x9 = sveor_n_u8_x(pg, x9, (k)->b[9]); \
        x10 = sveor_n_u8_x(pg, x10, (k)->b[10]); \
        x11 = sveor_n_u8_x(pg, x11, (k)->b[11]); \
        x12 = sveor_n_u8_x(pg, x12, (k)->b[12]); \
        x13 = sveor_n_u8_x(pg, x13, (k)->b[13]); \
        x14 = sveor_n_u8_x(pg, x14, (k)->b[14]); \
        x15 = sveor_n_u8_x(pg, x15, (k)->b[15]); \
    } while (0)

/*
 * S-box of the 16 registers by the table tab, 256 / (2 * VL) lookups (the
 * vector length is a power of two)
 */
#define GRASSHOPPER_SVE2_SBOX(tab) do { \
        if (vl >= 128) { \
            svuint8_t t0_, t1_; \
            t0_ = svld1_u8(svwhilelt_b8_u64(0 * vl, 256), (tab) + 0 * vl); \
            t1_ = svld1_u8(svwhilelt_b8_u64(1 * vl, 256), (tab) + 1 * vl); \
            x0 = svtbl2_u8(svcreate2_u8(t0_, t1_), x0); \
            x1 = svtbl2_u8(svcreate2_u8(t0_, t1_), x1); \
            x2 = svtbl2_u8(svcreate2_u8(t0_, t1_), x2); \
            x3 = svtbl2_u8(svcreate2_u8(t0_, t1_), x3); \
            x4 = svtbl2_u8(svcreate2_u8(t0_, t1_), x4); \
            x5 = svtbl2_u8(svcreate2_u8(t0_, t1_), x5); \
            x6 = svtbl2_u8(svcreate2_u8(t0_, t1_), x6); \
            x7 = svtbl2_u8(svcreate2_u8(t0_, t1_), x7); \
            x8 = svtbl2_u8(svcreate2_u8(t0_, t1_), x8); \
            x9 = svtbl2_u8(svcreate2_u8(t0_, t1_), x9); \
            x10 = svtbl2_u8(svcreate2_u8(t0_, t1_), x10); \
            x11 = svtbl2_u8(svcreate2_u8(t0_, t1_), x11); \
            x12 = svtbl2_u8(svcreate2_u8(t0_, t1_), x12); \
            x13 = svtbl2_u8(svcreate2_u8(t0_, t1_), x13); \
            x14 = svtbl2_u8(svcreate2_u8(t0_, t1_), x14); \
            x15 = svtbl2_u8(svcreate2_u8(t0_, t1_), x15); \
        } else if (vl == 64) { \
            svuint8_t t0_, t1_, t2_, t3_; \
            t0_ = svld1_u8(pg, (tab) + 0 * vl); \
            t1_ = svld1_u8(pg, (tab) + 1 * vl); \
            t2_ = svld1_u8(pg, (tab) + 2 * vl); \
            t3_ = svld1_u8(pg, (tab) + 3 * vl); \
            x0 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x0), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x0, (uint8_t)(1 * 2 * vl)))); \
            x1 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x1), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x1, (uint8_t)(1 * 2 * vl)))); \
            x2 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x2), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x2, (uint8_t)(1 * 2 * vl)))); \
            x3 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x3), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x3, (uint8_t)(1 * 2 * vl)))); \
            x4 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x4), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x4, (uint8_t)(1 * 2 * vl)))); \
            x5 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x5), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x5, (uint8_t)(1 * 2 * vl)))); \
            x6 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x6), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x6, (uint8_t)(1 * 2 * vl)))); \
            x7 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x7), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x7, (uint8_t)(1 * 2 * vl)))); \
            x8 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x8), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x8, (uint8_t)(1 * 2 * vl)))); \
            x9 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x9), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x9, (uint8_t)(1 * 2 * vl)))); \
            x10 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x10), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x10, (uint8_t)(1 * 2 * vl)))); \
            x11 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x11), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x11, (uint8_t)(1 * 2 * vl)))); \
            x12 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x12), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x12, (uint8_t)(1 * 2 * vl)))); \
            x13 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x13), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x13, (uint8_t)(1 * 2 * vl)))); \
            x14 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x14), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x14, (uint8_t)(1 * 2 * vl)))); \
            x15 = sveor_u8_x(pg, svtbl2_u8(svcreate2_u8(t0_, t1_), x15), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x15, (uint8_t)(1 * 2 * vl)))); \
        } else if (vl == 32) { \
            svuint8_t t0_, t1_, t2_, t3_, t4_, t5_, t6_, t7_; \
            t0_ = svld1_u8(pg, (tab) + 0 * vl); \
            t1_ = svld1_u8(pg, (tab) + 1 * vl); \
            t2_ = svld1_u8(pg, (tab) + 2 * vl); \
            t3_ = svld1_u8(pg, (tab) + 3 * vl); \
            t4_ = svld1_u8(pg, (tab) + 4 * vl); \
            t5_ = svld1_u8(pg, (tab) + 5 * vl); \
            t6_ = svld1_u8(pg, (tab) + 6 * vl); \
            t7_ = svld1_u8(pg, (tab) + 7 * vl); \
            x0 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x0), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x0, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x0, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x0, (uint8_t)(3 * 2 * vl)))); \
            x1 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x1), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x1, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x1, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x1, (uint8_t)(3 * 2 * vl)))); \
            x2 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x2), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x2, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x2, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x2, (uint8_t)(3 * 2 * vl)))); \
            x3 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x3), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x3, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x3, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x3, (uint8_t)(3 * 2 * vl)))); \
            x4 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x4), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x4, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x4, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x4, (uint8_t)(3 * 2 * vl)))); \
            x5 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x5), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x5, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x5, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x5, (uint8_t)(3 * 2 * vl)))); \
            x6 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x6), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x6, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x6, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x6, (uint8_t)(3 * 2 * vl)))); \
            x7 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x7), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x7, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x7, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x7, (uint8_t)(3 * 2 * vl)))); \
            x8 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x8), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x8, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x8, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x8, (uint8_t)(3 * 2 * vl)))); \
            x9 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x9), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x9, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x9, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x9, (uint8_t)(3 * 2 * vl)))); \
            x10 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x10), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x10, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x10, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x10, (uint8_t)(3 * 2 * vl)))); \
            x11 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x11), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x11, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x11, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x11, (uint8_t)(3 * 2 * vl)))); \
            x12 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x12), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x12, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x12, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x12, (uint8_t)(3 * 2 * vl)))); \
            x13 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x13), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x13, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x13, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x13, (uint8_t)(3 * 2 * vl)))); \
            x14 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x14), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x14, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x14, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x14, (uint8_t)(3 * 2 * vl)))); \
            x15 = sveor_u8_x(pg, sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x15), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x15, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x15, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x15, (uint8_t)(3 * 2 * vl)))); \
        } else { \
            svuint8_t t0_, t1_, t2_, t3_, t4_, t5_, t6_, t7_, t8_, t9_, t10_, t11_, t12_, t13_, t14_, t15_; \
            t0_ = svld1_u8(pg, (tab) + 0 * vl); \
            t1_ = svld1_u8(pg, (tab) + 1 * vl); \
            t2_ = svld1_u8(pg, (tab) + 2 * vl); \
            t3_ = svld1_u8(pg, (tab) + 3 * vl); \
            t4_ = svld1_u8(pg, (tab) + 4 * vl); \
            t5_ = svld1_u8(pg, (tab) + 5 * vl); \
            t6_ = svld1_u8(pg, (tab) + 6 * vl); \
            t7_ = svld1_u8(pg, (tab) + 7 * vl); \
            t8_ = svld1_u8(pg, (tab) + 8 * vl); \
            t9_ = svld1_u8(pg, (tab) + 9 * vl); \
            t10_ = svld1_u8(pg, (tab) + 10 * vl); \
            t11_ = svld1_u8(pg, (tab) + 11 * vl); \
            t12_ = svld1_u8(pg, (tab) + 12 * vl); \
            t13_ = svld1_u8(pg, (tab) + 13 * vl); \
            t14_ = svld1_u8(pg, (tab) + 14 * vl); \
            t15_ = svld1_u8(pg, (tab) + 15 * vl); \
            x0 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x0), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x0, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x0, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x0, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x0, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x0, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x0, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x0, (uint8_t)(7 * 2 * vl)))); \
            x1 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x1), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x1, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x1, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x1, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x1, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x1, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x1, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x1, (uint8_t)(7 * 2 * vl)))); \
            x2 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x2), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x2, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x2, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x2, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x2, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x2, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x2, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x2, (uint8_t)(7 * 2 * vl)))); \
            x3 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x3), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x3, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x3, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x3, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x3, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x3, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x3, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x3, (uint8_t)(7 * 2 * vl)))); \
            x4 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x4), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x4, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x4, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x4, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x4, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x4, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x4, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x4, (uint8_t)(7 * 2 * vl)))); \
            x5 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x5), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x5, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x5, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x5, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x5, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x5, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x5, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x5, (uint8_t)(7 * 2 * vl)))); \
            x6 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x6), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x6, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x6, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x6, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x6, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x6, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x6, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x6, (uint8_t)(7 * 2 * vl)))); \
            x7 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x7), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x7, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x7, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x7, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x7, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x7, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x7, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x7, (uint8_t)(7 * 2 * vl)))); \
            x8 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x8), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x8, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x8, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x8, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x8, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x8, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x8, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x8, (uint8_t)(7 * 2 * vl)))); \
            x9 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x9), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x9, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x9, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x9, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x9, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x9, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x9, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x9, (uint8_t)(7 * 2 * vl)))); \
            x10 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x10), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x10, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x10, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x10, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x10, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x10, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x10, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x10, (uint8_t)(7 * 2 * vl)))); \
            x11 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x11), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x11, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x11, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x11, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x11, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x11, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x11, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x11, (uint8_t)(7 * 2 * vl)))); \
            x12 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x12), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x12, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x12, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x12, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x12, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x12, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x12, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x12, (uint8_t)(7 * 2 * vl)))); \
            x13 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x13), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x13, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x13, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x13, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x13, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x13, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x13, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x13, (uint8_t)(7 * 2 * vl)))); \
            x14 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x14), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x14, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x14, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x14, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x14, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x14, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x14, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x14, (uint8_t)(7 * 2 * vl)))); \
            x15 = sveor_u8_x(pg, sveor3_u8(sveor3_u8(sveor3_u8(svtbl2_u8(svcreate2_u8(t0_, t1_), x15), svtbl2_u8(svcreate2_u8(t2_, t3_), sveor_n_u8_x(pg, x15, (uint8_t)(1 * 2 * vl))), svtbl2_u8(svcreate2_u8(t4_, t5_), sveor_n_u8_x(pg, x15, (uint8_t)(2 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t6_, t7_), sveor_n_u8_x(pg, x15, (uint8_t)(3 * 2 * vl))), svtbl2_u8(svcreate2_u8(t8_, t9_), sveor_n_u8_x(pg, x15, (uint8_t)(4 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t10_, t11_), sveor_n_u8_x(pg, x15, (uint8_t)(5 * 2 * vl))), svtbl2_u8(svcreate2_u8(t12_, t13_), sveor_n_u8_x(pg, x15, (uint8_t)(6 * 2 * vl)))), svtbl2_u8(svcreate2_u8(t14_, t15_), sveor_n_u8_x(pg, x15, (uint8_t)(7 * 2 * vl)))); \
        } \
    } while (0)

/*
 * VL blocks into byte registers: LD4 gives in lane i byte 4 * (i % 4) + k
 * of block i / 4 (of its part), two UZP levels keep the lanes with equal
 * i % 4, and lane j of every result is block j
 */
#define GRASSHOPPER_SVE2_LOAD(p) do { \
        svuint8x4_t t0_ = svld4_u8(pg, (p)), t1_ = svld4_u8(pg, (p) + 4 * vl); \
        svuint8x4_t t2_ = svld4_u8(pg, (p) + 8 * vl), t3_ = svld4_u8(pg, (p) + 12 * vl); \
        svuint8_t p_, q_, r_, s_; \
        p_ = svuzp1_u8(svget4_u8(t0_, 0), svget4_u8(t1_, 0)); \
        q_ = svuzp2_u8(svget4_u8(t0_, 0), svget4_u8(t1_, 0)); \
        r_ = svuzp1_u8(svget4_u8(t2_, 0), svget4_u8(t3_, 0)); \
        s_ = svuzp2_u8(svget4_u8(t2_, 0), svget4_u8(t3_, 0)); \
        x0 = svuzp1_u8(p_, r_); \
        x8 = svuzp2_u8(p_, r_); \
        x4 = svuzp1_u8(q_, s_); \
        x12 = svuzp2_u8(q_, s_); \
        p_ = svuzp1_u8(svget4_u8(t0_, 1), svget4_u8(t1_, 1)); \
        q_ = svuzp2_u8(svget4_u8(t0_, 1), svget4_u8(t1_, 1)); \
        r_ = svuzp1_u8(svget4_u8(t2_, 1), svget4_u8(t3_, 1)); \
        s_ = svuzp2_u8(svget4_u8(t2_, 1), svget4_u8(t3_, 1)); \
        x1 = svuzp1_u8(p_, r_); \
        x9 = svuzp2_u8(p_, r_); \
        x5 = svuzp1_u8(q_, s_); \
        x13 = svuzp2_u8(q_, s_); \
        p_ = svuzp1_u8(svget4_u8(t0_, 2), svget4_u8(t1_, 2)); \
        q_ = svuzp2_u8(svget4_u8(t0_, 2), svget4_u8(t1_, 2)); \
        r_ = svuzp1_u8(svget4_u8(t2_, 2), svget4_u8(t3_, 2)); \
        s_ = svuzp2_u8(svget4_u8(t2_, 2), svget4_u8(t3_, 2)); \
        x2 = svuzp1_u8(p_, r_); \
        x10 = svuzp2_u8(p_, r_); \
        x6 = svuzp1_u8(q_, s_); \
        x14 = svuzp2_u8(q_, s_); \
        p_ = svuzp1_u8(svget4_u8(t0_, 3), svget4_u8(t1_, 3)); \
        q_ = svuzp2_u8(svget4_u8(t0_, 3), svget4_u8(t1_, 3)); \
        r_ = svuzp1_u8(svget4_u8(t2_, 3), svget4_u8(t3_, 3)); \
        s_ = svuzp2_u8(svget4_u8(t2_, 3), svget4_u8(t3_, 3)); \
        x3 = svuzp1_u8(p_, r_); \
        x11 = svuzp2_u8(p_, r_); \
        x7 = svuzp1_u8(q_, s_); \
        x15 = svuzp2_u8(q_, s_); \
    } while (0)

/* the inverse of GRASSHOPPER_SVE2_LOAD */
#define GRASSHOPPER_SVE2_STORE(p) do { \
        svuint8_t p_, q_, r_, s_; \
        svuint8_t a0_, a1_, a2_, a3_, b0_, b1_, b2_, b3_, c0_, c1_, c2_, c3_, d0_, d1_, d2_, d3_; \
        p_ = svzip1_u8(x0, x8); r_ = svzip2_u8(x0, x8); \
        q_ = svzip1_u8(x4, x12); s_ = svzip2_u8(x4, x12); \
        a0_ = svzip1_u8(p_, q_); b0_ = svzip2_u8(p_, q_); \
        c0_ = svzip1_u8(r_, s_); d0_ = svzip2_u8(r_, s_); \
        p_ = svzip1_u8(x1, x9); r_ = svzip2_u8(x1, x9); \
        q_ = svzip1_u8(x5, x13); s_ = svzip2_u8(x5, x13); \
        a1_ = svzip1_u8(p_, q_); b1_ = svzip2_u8(p_, q_); \
        c1_ = svzip1_u8(r_, s_); d1_ = svzip2_u8(r_, s_); \
        p_ = svzip1_u8(x2, x10); r_ = svzip2_u8(x2, x10); \
        q_ = svzip1_u8(x6, x14); s_ = svzip2_u8(x6, x14); \
        a2_ = svzip1_u8(p_, q_); b2_ = svzip2_u8(p_, q_); \
        c2_ = svzip1_u8(r_, s_); d2_ = svzip2_u8(r_, s_); \
        p_ = svzip1_u8(x3, x11); r_ = svzip2_u8(x3, x11); \
        q_ = svzip1_u8(x7, x15); s_ = svzip2_u8(x7, x15); \
        a3_ = svzip1_u8(p_, q_); b3_ = svzip2_u8(p_, q_); \
        c3_ = svzip1_u8(r_, s_); d3_ = svzip2_u8(r_, s_); \
        svst4_u8(pg, (p), svcreate4_u8(a0_, a1_, a2_, a3_)); \
        svst4_u8(pg, (p) + 4 * vl, svcreate4_u8(b0_, b1_, b2_, b3_)); \
        svst4_u8(pg, (p) + 8 * vl, svcreate4_u8(c0_, c1_, c2_, c3_)); \
        svst4_u8(pg, (p) + 12 * vl, svcreate4_u8(d0_, d1_, d2_, d3_)); \
    } while (0)

GOST_SIMD_WIPE void grasshopper_sve2_encrypt(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                             uint8_t* target) {
    const svbool_t pg = svptrue_b8();
    const uint64_t vl = svcntb();
    svuint8_t ml0, ml1, ml2, ml3, ml4, ml5, ml6, mh0, mh1, mh2, mh3, mh4, mh5, mh6;
    svuint8_t x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15;
    int i;

    ml0 = svld1rq_u8(pg, grasshopper_aarch64_mul_lo[0]);
    mh0 = svld1rq_u8(pg, grasshopper_aarch64_mul_hi[0]);
    ml1 = svld1rq_u8(pg, grasshopper_aarch64_mul_lo[1]);
    mh1 = svld1rq_u8(pg, grasshopper_aarch64_mul_hi[1]);
    ml2 = svld1rq_u8(pg, grasshopper_aarch64_mul_lo[2]);
    mh2 = svld1rq_u8(pg, grasshopper_aarch64_mul_hi[2]);
    ml3 = svld1rq_u8(pg, grasshopper_aarch64_mul_lo[3]);
    mh3 = svld1rq_u8(pg, grasshopper_aarch64_mul_hi[3]);
    ml4 = svld1rq_u8(pg, grasshopper_aarch64_mul_lo[4]);
    mh4 = svld1rq_u8(pg, grasshopper_aarch64_mul_hi[4]);
    ml5 = svld1rq_u8(pg, grasshopper_aarch64_mul_lo[5]);
    mh5 = svld1rq_u8(pg, grasshopper_aarch64_mul_hi[5]);
    ml6 = svld1rq_u8(pg, grasshopper_aarch64_mul_lo[6]);
    mh6 = svld1rq_u8(pg, grasshopper_aarch64_mul_hi[6]);

    GRASSHOPPER_SVE2_LOAD(source);
    for (i = 0; i < 9; i++) {
        GRASSHOPPER_SVE2_KEY(&subkeys->k[i]);
        GRASSHOPPER_SVE2_SBOX(grasshopper_pi);
        GRASSHOPPER_SVE2_L();
    }
    GRASSHOPPER_SVE2_KEY(&subkeys->k[9]);
    GRASSHOPPER_SVE2_STORE(target);
}

/*
 * Same schedule as grasshopper_decrypt_block(): decrypt round keys 1..9 are
 * already multiplied by L^-1, so L^-1 can be moved before the key addition.
 */
GOST_SIMD_WIPE void grasshopper_sve2_decrypt(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                             uint8_t* target) {
    const svbool_t pg = svptrue_b8();
    const uint64_t vl = svcntb();
    svuint8_t ml0, ml1, ml2, ml3, ml4, ml5, ml6, mh0, mh1, mh2, mh3, mh4, mh5, mh6;
    svuint8_t x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15;
    int i;

    ml0 = svld1rq_u8(pg, grasshopper_aarch64_mul_lo[0]);
    mh0 = svld1rq_u8(pg, grasshopper_aarch64_mul_hi[0]);
    ml1 = svld1rq_u8(pg, grasshopper_aarch64_mul_lo[1]);
    mh1 = svld1rq_u8(pg, grasshopper_aarch64_mul_hi[1]);
    ml2 = svld1rq_u8(pg, grasshopper_aarch64_mul_lo[2]);
    mh2 = svld1rq_u8(pg, grasshopper_aarch64_mul_hi[2]);
    ml3 = svld1rq_u8(pg, grasshopper_aarch64_mul_lo[3]);
    mh3 = svld1rq_u8(pg, grasshopper_aarch64_mul_hi[3]);
    ml4 = svld1rq_u8(pg, grasshopper_aarch64_mul_lo[4]);
    mh4 = svld1rq_u8(pg, grasshopper_aarch64_mul_hi[4]);
    ml5 = svld1rq_u8(pg, grasshopper_aarch64_mul_lo[5]);
    mh5 = svld1rq_u8(pg, grasshopper_aarch64_mul_hi[5]);
    ml6 = svld1rq_u8(pg, grasshopper_aarch64_mul_lo[6]);
    mh6 = svld1rq_u8(pg, grasshopper_aarch64_mul_hi[6]);

    GRASSHOPPER_SVE2_LOAD(source);
    GRASSHOPPER_SVE2_L_INV();
    for (i = 9; i > 1; i--) {
        GRASSHOPPER_SVE2_KEY(&subkeys->k[i]);
        GRASSHOPPER_SVE2_SBOX(grasshopper_pi_inv);
        GRASSHOPPER_SVE2_L_INV();
    }
    GRASSHOPPER_SVE2_KEY(&subkeys->k[1]);
    GRASSHOPPER_SVE2_SBOX(grasshopper_pi_inv);
    GRASSHOPPER_SVE2_KEY(&subkeys->k[0]);
    GRASSHOPPER_SVE2_STORE(target);
}

#endif
