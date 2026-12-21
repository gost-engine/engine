/**********************************************************************
 *                        gost89_sve2.c                               *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *     SVE2 kernel of GOST 28147-89 and Magma, any vector length:     *
 *     two groups of VL blocks, byte-sliced as in gost89_neon.c       *
 **********************************************************************/
/*-
 * The algorithm is that of gost89_neon.c with VL bytes per register: a
 * register holds one byte of VL blocks. The 16-byte tables are replicated
 * into every 128-bit segment (LD1RQB), so TBL with indexes below 16 reads
 * them at any vector length. The carries are predicates: a + k carries
 * when a > 255 - k, or a == 255 - k with a carry in (SEL); EOR3 adds the
 * S-box parts to the other half.
 *
 * SVE types cannot be array elements, so the state is in named variables
 * and the rounds are macros. Compiled with SVE2 enabled (aarch64.cmake),
 * called only on CPUs with it (gost89_sve2_supported()).
 *
 * No secret-dependent memory accesses or branches are made.
 */
#include "gost89_aarch64.h"
#include "gost_simd_wipe.h"

#if defined(GOST89_NEON) && defined(GOST_AARCH64_SVE2)

# include <arm_sve.h>

/*
 * The vector length in bytes, for the SVE2 code of every algorithm: here
 * as the gost89 library (gostsum) has no other SVE2 file
 */
size_t gost_aarch64_sve2_vl(void)
{
    return (size_t)svcntb();
}

static const int gost89_sve2_enc_schedule[32] = {
    0, 1, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3, 4, 5, 6, 7,
    0, 1, 2, 3, 4, 5, 6, 7, 7, 6, 5, 4, 3, 2, 1, 0
};

static const int gost89_sve2_dec_schedule[32] = {
    0, 1, 2, 3, 4, 5, 6, 7, 7, 6, 5, 4, 3, 2, 1, 0,
    7, 6, 5, 4, 3, 2, 1, 0, 7, 6, 5, 4, 3, 2, 1, 0
};

/* S(x[l]) << 3 | S(x[h]) >> 5 of the nibbles of sl and sh2 */
# define GOST89_SVE2_OUT(l, h, sl, sh2)                                 \
    sveor3_u8(svtbl_u8(tlo##l, svand_n_u8_x(pg, sl, 0x0f)),             \
              svtbl_u8(thi##l, svlsr_n_u8_x(pg, sl, 4)),                \
              svtbl_u8(thi2##h, svlsr_n_u8_x(pg, sh2, 4)))

/* B ^= ROL11(S(A + k)) with round key r, A and B are 4 byte registers */
# define GOST89_SVE2_ROUND(A, B, r) do {                                \
        const byte *k_ = ks->k[r], *nk_ = ks->nk[r];                    \
        svuint8_t s0_, s1_, s2_, s3_;                                   \
        svbool_t c_;                                                    \
                                                                        \
        c_ = svcmpgt_n_u8(pg, A##0, nk_[0]);                            \
        s0_ = svadd_n_u8_x(pg, A##0, k_[0]);                            \
        s1_ = svadd_n_u8_m(c_, svadd_n_u8_x(pg, A##1, k_[1]), 1);       \
        c_ = svsel_b(svcmpeq_n_u8(pg, A##1, nk_[1]), c_,                \
                     svcmpgt_n_u8(pg, A##1, nk_[1]));                   \
        s2_ = svadd_n_u8_m(c_, svadd_n_u8_x(pg, A##2, k_[2]), 1);       \
        c_ = svsel_b(svcmpeq_n_u8(pg, A##2, nk_[2]), c_,                \
                     svcmpgt_n_u8(pg, A##2, nk_[2]));                   \
        s3_ = svadd_n_u8_m(c_, svadd_n_u8_x(pg, A##3, k_[3]), 1);       \
        /* B[q] ^= S(s[q - 1]) << 3 | S(s[q - 2]) >> 5, disjoint bits */ \
        B##0 = sveor_u8_x(pg, B##0, GOST89_SVE2_OUT(3, 2, s3_, s2_));    \
        B##1 = sveor_u8_x(pg, B##1, GOST89_SVE2_OUT(0, 3, s0_, s3_));    \
        B##2 = sveor_u8_x(pg, B##2, GOST89_SVE2_OUT(1, 0, s1_, s0_));    \
        B##3 = sveor_u8_x(pg, B##3, GOST89_SVE2_OUT(2, 1, s2_, s1_));    \
    } while (0)

/*
 * VL blocks into byte registers (see gost89_neon_load()): LD4 gives byte
 * k of every 4-byte half, UZP1/UZP2 separate the halves
 */
# define GOST89_SVE2_LOAD(p, N1, N2) do {                               \
        svuint8x4_t a_ = svld4_u8(pg, (p));                             \
        svuint8x4_t b_ = svld4_u8(pg, (p) + 4 * vl);                    \
        svuint8_t u10_ = svuzp1_u8(svget4_u8(a_, 0), svget4_u8(b_, 0));  \
        svuint8_t u11_ = svuzp1_u8(svget4_u8(a_, 1), svget4_u8(b_, 1));  \
        svuint8_t u12_ = svuzp1_u8(svget4_u8(a_, 2), svget4_u8(b_, 2));  \
        svuint8_t u13_ = svuzp1_u8(svget4_u8(a_, 3), svget4_u8(b_, 3));  \
        svuint8_t u20_ = svuzp2_u8(svget4_u8(a_, 0), svget4_u8(b_, 0));  \
        svuint8_t u21_ = svuzp2_u8(svget4_u8(a_, 1), svget4_u8(b_, 1));  \
        svuint8_t u22_ = svuzp2_u8(svget4_u8(a_, 2), svget4_u8(b_, 2));  \
        svuint8_t u23_ = svuzp2_u8(svget4_u8(a_, 3), svget4_u8(b_, 3));  \
                                                                        \
        if (magma) {                                                    \
            N1##0 = u23_; N1##1 = u22_; N1##2 = u21_; N1##3 = u20_;     \
            N2##0 = u13_; N2##1 = u12_; N2##2 = u11_; N2##3 = u10_;     \
        } else {                                                        \
            N1##0 = u10_; N1##1 = u11_; N1##2 = u12_; N1##3 = u13_;     \
            N2##0 = u20_; N2##1 = u21_; N2##2 = u22_; N2##3 = u23_;     \
        }                                                               \
    } while (0)

/* The output block is N2, N1: the inverse of GOST89_SVE2_LOAD */
# define GOST89_SVE2_STORE(p, N1, N2) do {                              \
        svuint8_t u10_, u11_, u12_, u13_, u20_, u21_, u22_, u23_;       \
                                                                        \
        if (magma) {                                                    \
            u10_ = N1##3; u11_ = N1##2; u12_ = N1##1; u13_ = N1##0;     \
            u20_ = N2##3; u21_ = N2##2; u22_ = N2##1; u23_ = N2##0;     \
        } else {                                                        \
            u10_ = N2##0; u11_ = N2##1; u12_ = N2##2; u13_ = N2##3;     \
            u20_ = N1##0; u21_ = N1##1; u22_ = N1##2; u23_ = N1##3;     \
        }                                                               \
        svst4_u8(pg, (p), svcreate4_u8(svzip1_u8(u10_, u20_),            \
                                       svzip1_u8(u11_, u21_),            \
                                       svzip1_u8(u12_, u22_),            \
                                       svzip1_u8(u13_, u23_)));          \
        svst4_u8(pg, (p) + 4 * vl, svcreate4_u8(svzip2_u8(u10_, u20_),   \
                                                svzip2_u8(u11_, u21_),   \
                                                svzip2_u8(u12_, u22_),   \
                                                svzip2_u8(u13_, u23_))); \
    } while (0)

/* 2 * VL blocks, two groups of VL */
GOST_SIMD_WIPE void gost89_sve2_crypt(const void *keys, const byte * in,
                                      byte * out, int decrypt, int magma)
{
    const gost89_aarch64_ks *ks = (const gost89_aarch64_ks *)keys;
    const int *schedule = decrypt ? gost89_sve2_dec_schedule
        : gost89_sve2_enc_schedule;
    const svbool_t pg = svptrue_b8();
    const size_t vl = (size_t)svcntb();
    svuint8_t tlo0, tlo1, tlo2, tlo3, thi0, thi1, thi2, thi3;
    svuint8_t thi20, thi21, thi22, thi23;
    svuint8_t x10, x11, x12, x13, x20, x21, x22, x23;
    svuint8_t y10, y11, y12, y13, y20, y21, y22, y23;
    int i;

    tlo0 = svld1rq_u8(pg, ks->lo[0]);
    tlo1 = svld1rq_u8(pg, ks->lo[1]);
    tlo2 = svld1rq_u8(pg, ks->lo[2]);
    tlo3 = svld1rq_u8(pg, ks->lo[3]);
    thi0 = svld1rq_u8(pg, ks->hi[0]);
    thi1 = svld1rq_u8(pg, ks->hi[1]);
    thi2 = svld1rq_u8(pg, ks->hi[2]);
    thi3 = svld1rq_u8(pg, ks->hi[3]);
    thi20 = svld1rq_u8(pg, ks->hi2[0]);
    thi21 = svld1rq_u8(pg, ks->hi2[1]);
    thi22 = svld1rq_u8(pg, ks->hi2[2]);
    thi23 = svld1rq_u8(pg, ks->hi2[3]);

    GOST89_SVE2_LOAD(in, x1, x2);
    GOST89_SVE2_LOAD(in + 8 * vl, y1, y2);
    /* Instead of swapping halves, swap roles each round */
    for (i = 0; i < 32; i += 2) {
        GOST89_SVE2_ROUND(x1, x2, schedule[i]);
        GOST89_SVE2_ROUND(y1, y2, schedule[i]);
        GOST89_SVE2_ROUND(x2, x1, schedule[i + 1]);
        GOST89_SVE2_ROUND(y2, y1, schedule[i + 1]);
    }
    GOST89_SVE2_STORE(out, x1, x2);
    GOST89_SVE2_STORE(out + 8 * vl, y1, y2);
}

#endif
