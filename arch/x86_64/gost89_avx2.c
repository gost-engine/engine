/**********************************************************************
 *                        gost89_avx2.c                               *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *     AVX2 implementation of GOST 28147-89 and Magma (GOST R         *
 *     34.12-2015) block ciphers                                      *
 **********************************************************************/
/*-
 * 32 blocks are processed at once in a byte-sliced layout: after
 * transposition register j holds byte j of all 32 blocks (registers 0..3
 * are bytes of N1 from least to most significant, 4..7 are bytes of N2).
 *
 * In this layout every register needs the same 4-bit S-boxes for all its
 * bytes, so one round of
 *
 *     N2 ^= ROL11(S(N1 + K))
 *
 * is made with
 *  - addition modulo 2^32 with carry propagated between byte registers,
 *  - 12 VPSHUFB: rotation by 11 is rotation by a byte (register renaming)
 *    and by 3 bits, the latter is folded into the S-box tables: output
 *    byte q is (S(x[q-1]) << 3 | S(x[q-2]) >> 5) & 0xff and only the high
 *    nibble of S(x[q-2]) contributes to the second part.
 *
 * No secret-dependent memory accesses or branches are made.
 */
#include <string.h>
#include "gost89_avx2.h"
#include "gost_cpucap.h"
#include "gost_simd_wipe.h"
#include "gost89_avx512.h"

#ifdef GOST89_AVX2

# include <immintrin.h>

# if defined(_MSC_VER) && !defined(__clang__)
#  include <intrin.h>
#  define GOST89_AVX2_TARGET
#  define GOST89_AVX2_INLINE __inline
# else
#  define GOST89_AVX2_TARGET __attribute__((target("avx2")))
#  define GOST89_AVX2_INLINE __inline__
# endif

# define GOST89_AVX2_BATCH_BYTES (GOST89_AVX2_PARALLEL_BLOCKS * 8)
# define GOST89_AVX2_CHUNK_BYTES (GOST89_AVX2_CHUNK_BLOCKS * 8)

/* Expanded key and S-box tables for the AVX2 code */
typedef struct {
    /* Round key bytes: k[i][j] is byte j of key[i] + mask[i] */
    byte k[8][4];
    /*
     * Rotated S-box tables, 16 bytes each, for every S-box byte position p:
     * lo[p][x] = S_p(x) << 3, hi[p][x] = S_p(x << 4) << 3,
     * hi2[p][x] = S_p(x << 4) >> 5 (all truncated to a byte)
     */
    byte lo[4][16];
    byte hi[4][16];
    byte hi2[4][16];
} gost89_avx2_ks;

/*
 * The 128-bit kernel of the SSSE3 code (16 blocks per pass), compiled here
 * for AVX2 so it is VEX-encoded like the rest of this file, for inputs of
 * up to 16 blocks: its pass costs less than a padded 32-block one. Not for
 * the tails of longer inputs: preparing its round keys as well costs about
 * as much as it saves.
 */
# define GOST89_K128(name) gost89_avx2_k128_##name
# define GOST89_K128_TARGET GOST89_AVX2_TARGET
# define GOST89_K128_INLINE GOST89_AVX2_INLINE
# define GOST89_K128_KS gost89_avx2_ks
# include "gost89_x86_128_kernel.h"

# define GOST89_AVX2_K128_BLOCKS 16

int gost89_avx2_supported(void)
{
    return GOST_CPUCAP_HAS(GOST_CPUCAP_X86_AVX2);
}

/* memset called through volatile pointer is not optimized out */
static void *(*const volatile gost89_avx2_memset) (void *, int, size_t) =
    memset;

static void gost89_avx2_wipe(void *p, size_t len)
{
    gost89_avx2_memset(p, 0, len);
}

/*-
 * Unaligned loads and stores. Casting byte pointers to __m256i * is
 * formally undefined behaviour for misaligned addresses (C11 6.3.2.3), so
 * memcpy is used, compilers turn it into a single VMOVDQU. MSVC documents
 * the cast form for unaligned access and may not inline memcpy into one
 * vector instruction, so it keeps the intrinsics.
 */
GOST89_AVX2_TARGET
static GOST89_AVX2_INLINE __m128i gost89_avx2_load128(const byte * p)
{
# if defined(_MSC_VER) && !defined(__clang__)
    return _mm_loadu_si128((const __m128i *)p);
# else
    __m128i v;

    memcpy(&v, p, sizeof(v));
    return v;
# endif
}

GOST89_AVX2_TARGET
static GOST89_AVX2_INLINE __m256i gost89_avx2_load(const byte * p)
{
# if defined(_MSC_VER) && !defined(__clang__)
    return _mm256_loadu_si256((const __m256i *)p);
# else
    __m256i v;

    memcpy(&v, p, sizeof(v));
    return v;
# endif
}

GOST89_AVX2_TARGET
static GOST89_AVX2_INLINE void gost89_avx2_store(byte * p, __m256i v)
{
# if defined(_MSC_VER) && !defined(__clang__)
    _mm256_storeu_si256((__m256i *)p, v);
# else
    memcpy(p, &v, sizeof(v));
# endif
}

/*
 * Build tables from the 4-bit S-box tables (s_lo, s_hi, prepared by
 * gost_init()) and the key of gost_ctx, with vector shifts: per byte,
 * lo = s_lo << 3, hi = s_hi << 3, hi2 = s_hi >> 5 (the layouts are the
 * same, 16 bytes per byte position)
 */
GOST89_AVX2_TARGET
static void gost89_avx2_setup(gost_ctx * c, gost89_avx2_ks * ks)
{
    const __m256i f8 = _mm256_set1_epi8(-8);    /* 0xf8 */
    const __m256i x07 = _mm256_set1_epi8(7);
    int i;

    for (i = 0; i < 2; i++) {
        __m256i l = gost89_avx2_load(c->s_lo + 32 * i);
        __m256i h = gost89_avx2_load(c->s_hi + 32 * i);

        gost89_avx2_store(ks->lo[2 * i], _mm256_and_si256(_mm256_slli_epi16(l, 3), f8));
        gost89_avx2_store(ks->hi[2 * i], _mm256_and_si256(_mm256_slli_epi16(h, 3), f8));
        gost89_avx2_store(ks->hi2[2 * i], _mm256_and_si256(_mm256_srli_epi16(h, 5), x07));
    }
    for (i = 0; i < 8; i++) {
        word32 k = c->key[i] + c->mask[i];

        ks->k[i][0] = (byte)k;
        ks->k[i][1] = (byte)(k >> 8);
        ks->k[i][2] = (byte)(k >> 16);
        ks->k[i][3] = (byte)(k >> 24);
    }
}

GOST89_AVX2_TARGET
static GOST89_AVX2_INLINE __m256i gost89_avx2_table(const byte * t)
{
    return _mm256_broadcastsi128_si256(gost89_avx2_load128(t));
}

/* Round constants derived from one round key */
typedef struct {
    __m256i k[4];               /* key bytes */
    __m256i gen[3];             /* (255 - k) ^ 0x80: a + k carries if a > 255 - k */
    __m256i prop[3];            /* 255 - k: a + k == 0xff */
} gost89_avx2_rk;

/* S-box tables of gost89_avx2_ks broadcast to both 128-bit lanes */
typedef struct {
    __m256i lo[4];
    __m256i hi[4];
    __m256i hi2[4];
} gost89_avx2_tables;

GOST89_AVX2_TARGET
static void gost89_avx2_round_keys(const gost89_avx2_ks * ks,
                                   gost89_avx2_rk * rk,
                                   gost89_avx2_tables * tbl)
{
    int i, j;

    for (i = 0; i < 4; i++) {
        tbl->lo[i] = gost89_avx2_table(ks->lo[i]);
        tbl->hi[i] = gost89_avx2_table(ks->hi[i]);
        tbl->hi2[i] = gost89_avx2_table(ks->hi2[i]);
    }

    /*
     * Key bytes are broadcast by shuffles of the 32 loaded bytes, as in
     * the 16-block kernel: (255 - k) ^ 0x80 is k ^ 0x7f, 255 - k is k ^ 0xff
     */
    {
        const __m256i kb = gost89_avx2_load(ks->k[0]);
        const __m256i x7f = _mm256_set1_epi8(0x7f);
        const __m256i ff = _mm256_set1_epi8(-1);

        for (i = 0; i < 8; i++) {
            __m256i d = _mm256_permutevar8x32_epi32(kb, _mm256_set1_epi32(i));

            for (j = 0; j < 4; j++) {
                __m256i k = _mm256_shuffle_epi8(d, _mm256_set1_epi8((char)j));

                rk[i].k[j] = k;
                if (j < 3) {
                    rk[i].gen[j] = _mm256_xor_si256(k, x7f);
                    rk[i].prop[j] = _mm256_xor_si256(k, ff);
                }
            }
        }
    }
}

/*
 * b ^= ROL11(S(a + k)), a and b are 4 byte registers each.
 * The code is unrolled by hand, so the state stays in registers.
 */
# define GOST89_AVX2_ROUND_OUT(b, ql, qh, qh2) \
    b = _mm256_xor_si256(b, _mm256_or_si256( \
        _mm256_or_si256(_mm256_shuffle_epi8(tlo[ql], lo##ql), \
                        _mm256_shuffle_epi8(thi[ql], hi##ql)), \
        _mm256_shuffle_epi8(thi2[qh2], hi##qh2)))

GOST89_AVX2_TARGET
static GOST89_AVX2_INLINE void gost89_avx2_round(__m256i a0, __m256i a1,
                                                 __m256i a2, __m256i a3,
                                                 __m256i * b0, __m256i * b1,
                                                 __m256i * b2, __m256i * b3,
                                                 const gost89_avx2_rk * rk,
                                                 const __m256i * tlo,
                                                 const __m256i * thi,
                                                 const __m256i * thi2)
{
    const __m256i mask = _mm256_set1_epi8(0x0f);
    const __m256i bias = _mm256_set1_epi8(-128);
    __m256i s0, s1, s2, s3, lo0, lo1, lo2, lo3, hi0, hi1, hi2, hi3, c, g, p;

    /* s = a + k modulo 2^32, c is carry mask */
    s0 = _mm256_add_epi8(a0, rk->k[0]);
    c = _mm256_cmpgt_epi8(_mm256_xor_si256(a0, bias), rk->gen[0]);

    s1 = _mm256_sub_epi8(_mm256_add_epi8(a1, rk->k[1]), c);
    g = _mm256_cmpgt_epi8(_mm256_xor_si256(a1, bias), rk->gen[1]);
    p = _mm256_cmpeq_epi8(a1, rk->prop[1]);
    c = _mm256_or_si256(g, _mm256_and_si256(p, c));

    s2 = _mm256_sub_epi8(_mm256_add_epi8(a2, rk->k[2]), c);
    g = _mm256_cmpgt_epi8(_mm256_xor_si256(a2, bias), rk->gen[2]);
    p = _mm256_cmpeq_epi8(a2, rk->prop[2]);
    c = _mm256_or_si256(g, _mm256_and_si256(p, c));

    s3 = _mm256_sub_epi8(_mm256_add_epi8(a3, rk->k[3]), c);

    lo0 = _mm256_and_si256(s0, mask);
    lo1 = _mm256_and_si256(s1, mask);
    lo2 = _mm256_and_si256(s2, mask);
    lo3 = _mm256_and_si256(s3, mask);
    hi0 = _mm256_and_si256(_mm256_srli_epi16(s0, 4), mask);
    hi1 = _mm256_and_si256(_mm256_srli_epi16(s1, 4), mask);
    hi2 = _mm256_and_si256(_mm256_srli_epi16(s2, 4), mask);
    hi3 = _mm256_and_si256(_mm256_srli_epi16(s3, 4), mask);

    /* b[q] ^= S(s[q - 1]) << 3 | S(s[q - 2]) >> 5 */
    GOST89_AVX2_ROUND_OUT(*b0, 3, 3, 2);
    GOST89_AVX2_ROUND_OUT(*b1, 0, 0, 3);
    GOST89_AVX2_ROUND_OUT(*b2, 1, 1, 0);
    GOST89_AVX2_ROUND_OUT(*b3, 2, 2, 1);
}

/*
 * Byte transposition of 32 blocks (8 registers of 4 blocks) into 8 byte
 * registers. Inside each 128-bit lane bytes of 2 blocks are interleaved
 * first, then 16-bit pairs are transposed as 8x8 matrix: every unpack pass
 * rotates the 6-bit (register, pair) index by one bit, 3 passes swap them,
 * so the transformation is an involution.
 */
GOST89_AVX2_TARGET
static GOST89_AVX2_INLINE void gost89_avx2_transpose(__m256i * x)
{
    __m256i t[8];
    int pass, i;

    for (pass = 0; pass < 3; pass++) {
        for (i = 0; i < 4; i++) {
            t[2 * i] = _mm256_unpacklo_epi16(x[i], x[i + 4]);
            t[2 * i + 1] = _mm256_unpackhi_epi16(x[i], x[i + 4]);
        }
        for (i = 0; i < 8; i++)
            x[i] = t[i];
    }
}

/* Shuffle masks: interleave bytes of two blocks in a lane and back */
static const byte gost89_avx2_load_gost[16] =
    { 0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15 };
static const byte gost89_avx2_store_gost[16] =
    { 0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15 };
/* Magma blocks are big-endian, bytes are reversed in addition */
static const byte gost89_avx2_load_magma[16] =
    { 7, 15, 6, 14, 5, 13, 4, 12, 3, 11, 2, 10, 1, 9, 0, 8 };
static const byte gost89_avx2_store_magma[16] =
    { 14, 12, 10, 8, 6, 4, 2, 0, 15, 13, 11, 9, 7, 5, 3, 1 };

/*
 * Encrypt or decrypt 32 blocks. Key order is given by schedule[32].
 */
GOST89_AVX2_TARGET
static void gost89_avx2_crypt32(const gost89_avx2_tables * tbl,
                                const gost89_avx2_rk * rk,
                                const int *schedule, int magma,
                                const byte * in, byte * out)
{
    const __m256i *tlo = tbl->lo, *thi = tbl->hi, *thi2 = tbl->hi2;
    __m256i x[8], shuf;
    __m256i n10, n11, n12, n13, n20, n21, n22, n23;
    int i;

    shuf = gost89_avx2_table(magma ? gost89_avx2_load_magma
                             : gost89_avx2_load_gost);
    for (i = 0; i < 8; i++)
        x[i] = _mm256_shuffle_epi8(gost89_avx2_load(in + 32 * i), shuf);
    gost89_avx2_transpose(x);

    n10 = x[0];
    n11 = x[1];
    n12 = x[2];
    n13 = x[3];
    n20 = x[4];
    n21 = x[5];
    n22 = x[6];
    n23 = x[7];
    /* Instead of swapping halves, swap roles each round */
    for (i = 0; i < 32; i += 2) {
        gost89_avx2_round(n10, n11, n12, n13, &n20, &n21, &n22, &n23,
                          &rk[schedule[i]], tlo, thi, thi2);
        gost89_avx2_round(n20, n21, n22, n23, &n10, &n11, &n12, &n13,
                          &rk[schedule[i + 1]], tlo, thi, thi2);
    }

    /* Output is N2, N1 */
    x[0] = n20;
    x[1] = n21;
    x[2] = n22;
    x[3] = n23;
    x[4] = n10;
    x[5] = n11;
    x[6] = n12;
    x[7] = n13;
    gost89_avx2_transpose(x);
    shuf = gost89_avx2_table(magma ? gost89_avx2_store_magma
                             : gost89_avx2_store_gost);
    for (i = 0; i < 8; i++)
        gost89_avx2_store(out + 32 * i, _mm256_shuffle_epi8(x[i], shuf));
}

static const int gost89_avx2_enc_schedule[32] = {
    0, 1, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3, 4, 5, 6, 7,
    0, 1, 2, 3, 4, 5, 6, 7, 7, 6, 5, 4, 3, 2, 1, 0
};

static const int gost89_avx2_dec_schedule[32] = {
    0, 1, 2, 3, 4, 5, 6, 7, 7, 6, 5, 4, 3, 2, 1, 0,
    7, 6, 5, 4, 3, 2, 1, 0, 7, 6, 5, 4, 3, 2, 1, 0
};

typedef void (*gost89_block_func) (gost_ctx * c, const byte * in,
                                   byte * out);

/*
 * Up to 8 blocks, not byte-sliced: a YMM register holds one 32-bit half
 * (N1 or N2) of 8 blocks, as the AVX-512 code does, so the addition and
 * the rotation are single instructions. The 4 byte positions of a word
 * need different S-boxes: each position is looked up separately in the
 * 4-bit tables of gost_init() (s_lo, s_hi), VPSHUFB zeroes the bytes of
 * the other positions (bit 7 of their index is set by pm[p]). A round is
 * about 11 cycles on its dependency chain, against about 22 of the
 * byte-sliced kernels, which pay off from 9 blocks on.
 */
# define GOST89_AVX2_D8_BLOCKS 8

# define GOST89_AVX2_D8_LOOKUP(t, x, p) \
    _mm256_shuffle_epi8((t)[p], _mm256_or_si256((x), pm[p]))

/* b ^= ROL11(S(a + k)) */
# define GOST89_AVX2_D8_ROUND(a, b, k) \
    do { \
        __m256i s_ = _mm256_add_epi32(a, k); \
        __m256i l_ = _mm256_and_si256(s_, m0f); \
        __m256i h_ = _mm256_and_si256(_mm256_srli_epi16(s_, 4), m0f); \
        __m256i y_ = _mm256_or_si256( \
            _mm256_or_si256( \
                _mm256_or_si256(GOST89_AVX2_D8_LOOKUP(tl, l_, 0), \
                                GOST89_AVX2_D8_LOOKUP(tl, l_, 1)), \
                _mm256_or_si256(GOST89_AVX2_D8_LOOKUP(tl, l_, 2), \
                                GOST89_AVX2_D8_LOOKUP(tl, l_, 3))), \
            _mm256_or_si256( \
                _mm256_or_si256(GOST89_AVX2_D8_LOOKUP(th, h_, 0), \
                                GOST89_AVX2_D8_LOOKUP(th, h_, 1)), \
                _mm256_or_si256(GOST89_AVX2_D8_LOOKUP(th, h_, 2), \
                                GOST89_AVX2_D8_LOOKUP(th, h_, 3)))); \
        b = _mm256_xor_si256(b, _mm256_or_si256(_mm256_slli_epi32(y_, 11), \
                                                _mm256_srli_epi32(y_, 21))); \
    } while (0)

/*
 * ECB of 1 to 8 blocks; missing blocks are neither read nor written
 * (VPMASKMOVQ). The round keys stay in kv[] on the stack, wiped after use.
 */
GOST89_AVX2_TARGET
static void gost89_avx2_crypt8(const gost_ctx * c, const int *schedule,
                               int magma, const byte * in, byte * out,
                               size_t blocks)
{
    const __m256i m0f = _mm256_set1_epi8(0x0f);
    const __m256i rev =
        _mm256_setr_epi8(7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8,
                         7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8);
    const __m256i nb = _mm256_set1_epi64x((long long)blocks);
    /* lanes of blocks 0..3 and 4..7 which exist */
    const __m256i m0 = _mm256_cmpgt_epi64(nb, _mm256_setr_epi64x(0, 1, 2, 3));
    const __m256i m1 = _mm256_cmpgt_epi64(nb, _mm256_setr_epi64x(4, 5, 6, 7));
    __m256i tl[4], th[4], pm[4], kv[8], z0, z1, a, b;
    int i;

    for (i = 0; i < 4; i++) {
        tl[i] = gost89_avx2_table(c->s_lo + 16 * i);
        th[i] = gost89_avx2_table(c->s_hi + 16 * i);
        /* 0x80 in the bytes of the other positions */
        pm[i] = _mm256_set1_epi32((int)(0x80808080U & ~(0xffU << (8 * i))));
    }
    for (i = 0; i < 8; i++)
        kv[i] = _mm256_set1_epi32((int)(c->key[i] + c->mask[i]));

    z0 = _mm256_maskload_epi64((const long long *)in, m0);
    z1 = _mm256_maskload_epi64((const long long *)(in + 32), m1);
    if (magma) {
        z0 = _mm256_shuffle_epi8(z0, rev);
        z1 = _mm256_shuffle_epi8(z1, rev);
    }
    /* N1 (even words) and N2 (odd words) of blocks 0, 1, 4, 5 | 2, 3, 6, 7 */
    a = _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps(z0),
                                              _mm256_castsi256_ps(z1), 0x88));
    b = _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps(z0),
                                              _mm256_castsi256_ps(z1), 0xdd));

    for (i = 0; i < 32; i += 2) {
        GOST89_AVX2_D8_ROUND(a, b, kv[schedule[i]]);
        GOST89_AVX2_D8_ROUND(b, a, kv[schedule[i + 1]]);
    }

    /* Output is N2, N1, in the order of the input */
    z0 = _mm256_unpacklo_epi32(b, a);
    z1 = _mm256_unpackhi_epi32(b, a);
    if (magma) {
        z0 = _mm256_shuffle_epi8(z0, rev);
        z1 = _mm256_shuffle_epi8(z1, rev);
    }
    _mm256_maskstore_epi64((long long *)out, m0, z0);
    _mm256_maskstore_epi64((long long *)(out + 32), m1, z1);
    gost89_avx2_wipe(kv, sizeof(kv));
}

/* Expanded key schedule, prepared once per call */
typedef struct {
# ifdef GOST89_AVX512
    /* AVX-512 code is used instead if the CPU supports it */
    int avx512;
    gost89_avx512_ks ks512;
# endif
    gost89_avx2_ks ks;
    /* for the 8-block kernel, which uses c directly */
    const gost_ctx *c;
    /* inputs of up to 8 blocks: the 8-block kernel only */
    int d8;
    /* the 16-block kernel is used instead of the 32-block one */
    int k128;
    gost89_avx2_rk rk[8];
    gost89_avx2_tables tbl;
    gost89_avx2_k128_rk rk128[8];
    gost89_avx2_k128_tables tbl128;
} gost89_avx2_state;

size_t gost89_avx2_min_blocks(void)
{
# ifdef GOST89_AVX512
    if (gost89_avx512_supported())
        return GOST89_AVX512_MIN_BLOCKS;
# endif
    return GOST89_AVX2_MIN_BLOCKS;
}

/*
 * Prepare the state for blocks: inputs of up to 8 blocks are processed by
 * the 8-block kernel (nothing to prepare), up to 16 by the 16-block kernel,
 * longer ones by the 32-block one (with the 8-block kernel for the rest of
 * up to 8 blocks).
 */
GOST89_AVX2_TARGET
static void gost89_avx2_init(gost_ctx * c, gost89_avx2_state * st,
                             size_t blocks)
{
# ifdef GOST89_AVX512
    st->avx512 = gost89_avx512_supported();
    if (st->avx512) {
        gost89_avx512_setup(c, &st->ks512);
        return;
    }
# endif
    st->c = c;
    st->d8 = blocks <= GOST89_AVX2_D8_BLOCKS;
    st->k128 = 0;
    if (st->d8)
        return;
    gost89_avx2_setup(c, &st->ks);
    st->k128 = blocks <= GOST89_AVX2_K128_BLOCKS;
    if (st->k128)
        gost89_avx2_k128_round_keys(&st->ks, st->rk128, &st->tbl128);
    else
        gost89_avx2_round_keys(&st->ks, st->rk, &st->tbl);
}

/* Wipe only the part of the state which was used */
static void gost89_avx2_done(gost89_avx2_state * st)
{
# ifdef GOST89_AVX512
    if (st->avx512) {
        gost89_avx2_wipe(&st->ks512, sizeof(st->ks512));
        return;
    }
# endif
    if (st->d8)
        return;
    gost89_avx2_wipe(&st->ks, sizeof(st->ks));
    if (st->k128) {
        gost89_avx2_wipe(st->rk128, sizeof(st->rk128));
        gost89_avx2_wipe(&st->tbl128, sizeof(st->tbl128));
    } else {
        gost89_avx2_wipe(st->rk, sizeof(st->rk));
        gost89_avx2_wipe(&st->tbl, sizeof(st->tbl));
    }
}

/*
 * Process up to 64 blocks: one AVX-512 pass, passes of the 8-block or the
 * 16-block kernel (one: they are chosen for inputs of up to 8 or 16
 * blocks), or AVX2 passes of 32 blocks, the rest of up to 8 blocks by the
 * 8-block kernel. Partial passes of 16 and 32 blocks are padded in a local
 * buffer.
 */
GOST89_AVX2_TARGET
static void gost89_avx2_group(const gost89_avx2_state * st, int decrypt,
                              int magma, const byte * in, byte * out,
                              size_t blocks)
{
    const int *schedule = decrypt ? gost89_avx2_dec_schedule
        : gost89_avx2_enc_schedule;
    byte buf[GOST89_AVX2_BATCH_BYTES];
    size_t n;

# ifdef GOST89_AVX512
    if (st->avx512) {
        gost89_avx512_crypt(&st->ks512, in, out, blocks, decrypt, magma);
        return;
    }
# endif
    if (st->d8) {
        for (; blocks > 0; blocks -= n) {
            n = blocks < GOST89_AVX2_D8_BLOCKS ? blocks
                : GOST89_AVX2_D8_BLOCKS;
            gost89_avx2_crypt8(st->c, schedule, magma, in, out, n);
            in += n * 8;
            out += n * 8;
        }
        return;
    }
    if (st->k128) {
        /*
         * One pass in practice (gost89_avx2_init() chooses this kernel for
         * up to 16 blocks); the loop bounds the copies by the pass size
         */
        for (; blocks > 0; blocks -= n) {
            n = blocks < GOST89_AVX2_K128_BLOCKS ? blocks
                : GOST89_AVX2_K128_BLOCKS;
            if (n == GOST89_AVX2_K128_BLOCKS) {
                gost89_avx2_k128_crypt16(&st->tbl128, st->rk128, schedule,
                                         magma, in, out);
            } else {
                memset(buf, 0, GOST89_AVX2_K128_BLOCKS * 8);
                memcpy(buf, in, n * 8);
                gost89_avx2_k128_crypt16(&st->tbl128, st->rk128, schedule,
                                         magma, buf, buf);
                memcpy(out, buf, n * 8);
                gost89_avx2_wipe(buf, GOST89_AVX2_K128_BLOCKS * 8);
            }
            in += n * 8;
            out += n * 8;
        }
        return;
    }
    for (; blocks > 0; blocks -= n) {
        n = blocks < GOST89_AVX2_PARALLEL_BLOCKS ? blocks
            : GOST89_AVX2_PARALLEL_BLOCKS;
        if (n == GOST89_AVX2_PARALLEL_BLOCKS) {
            gost89_avx2_crypt32(&st->tbl, st->rk, schedule, magma, in, out);
        } else if (n <= GOST89_AVX2_D8_BLOCKS) {
            gost89_avx2_crypt8(st->c, schedule, magma, in, out, n);
        } else {
            memset(buf, 0, sizeof(buf));
            memcpy(buf, in, n * 8);
            gost89_avx2_crypt32(&st->tbl, st->rk, schedule, magma, buf, buf);
            memcpy(out, buf, n * 8);
            gost89_avx2_wipe(buf, sizeof(buf));
        }
        in += n * 8;
        out += n * 8;
    }
}

/*
 * ECB processing by groups of 64 blocks. Short inputs are processed by the
 * table implementation.
 */
GOST89_AVX2_TARGET
static void gost89_avx2_blocks(gost_ctx * c, const byte * in, byte * out,
                               size_t blocks, int decrypt, int magma)
{
    gost89_avx2_state st;
    gost89_block_func func;
    size_t i, n;

    if (blocks < gost89_avx2_min_blocks()) {
        if (magma)
            func = decrypt ? magmadecrypt : magmacrypt;
        else
            func = decrypt ? gostdecrypt : gostcrypt;
        for (i = 0; i < blocks; i++)
            func(c, in + 8 * i, out + 8 * i);
        return;
    }

    gost89_avx2_init(c, &st, blocks);
    for (; blocks > 0; blocks -= n) {
        n = blocks < GOST89_AVX2_CHUNK_BLOCKS ? blocks
            : GOST89_AVX2_CHUNK_BLOCKS;
        gost89_avx2_group(&st, decrypt, magma, in, out, n);
        in += n * 8;
        out += n * 8;
    }
    gost89_avx2_done(&st);
}

GOST89_AVX2_TARGET GOST_SIMD_WIPE void gost_enc_avx2(gost_ctx * c, const byte * in, byte * out, size_t blocks)
{
    gost89_avx2_blocks(c, in, out, blocks, 0, 0);
}

GOST89_AVX2_TARGET GOST_SIMD_WIPE void gost_dec_avx2(gost_ctx * c, const byte * in, byte * out, size_t blocks)
{
    gost89_avx2_blocks(c, in, out, blocks, 1, 0);
}

GOST89_AVX2_TARGET GOST_SIMD_WIPE void magma_enc_avx2(gost_ctx * c, const byte * in, byte * out, size_t blocks)
{
    gost89_avx2_blocks(c, in, out, blocks, 0, 1);
}

GOST89_AVX2_TARGET GOST_SIMD_WIPE void magma_dec_avx2(gost_ctx * c, const byte * in, byte * out, size_t blocks)
{
    gost89_avx2_blocks(c, in, out, blocks, 1, 1);
}

GOST89_AVX2_TARGET
static void gost89_avx2_dec_cbc(gost_ctx * c, byte * iv, const byte * in,
                                byte * out, size_t blocks, int magma)
{
    gost89_avx2_state st;
    /* Copy of the ciphertext, out may overlap in */
    byte buf[GOST89_AVX2_CHUNK_BYTES];
    size_t n, i;

    gost89_avx2_init(c, &st, blocks);
    for (; blocks > 0; blocks -= n) {
        n = blocks < GOST89_AVX2_CHUNK_BLOCKS ? blocks
            : GOST89_AVX2_CHUNK_BLOCKS;
        memcpy(buf, in, n * 8);
        gost89_avx2_group(&st, 1, magma, buf, out, n);
        for (i = 0; i < 8; i++)
            out[i] ^= iv[i];
        for (i = 8; i < n * 8; i++)
            out[i] ^= buf[i - 8];
        memcpy(iv, buf + (n - 1) * 8, 8);
        in += n * 8;
        out += n * 8;
    }
    gost89_avx2_done(&st);
}

GOST89_AVX2_TARGET GOST_SIMD_WIPE void gost_dec_cbc_avx2(gost_ctx * c, byte * iv, const byte * in, byte * out,
                       size_t blocks)
{
    gost89_avx2_dec_cbc(c, iv, in, out, blocks, 0);
}

GOST89_AVX2_TARGET GOST_SIMD_WIPE void magma_dec_cbc_avx2(gost_ctx * c, byte * iv, const byte * in,
                        byte * out, size_t blocks)
{
    gost89_avx2_dec_cbc(c, iv, in, out, blocks, 1);
}

/*
 * CTR for len bytes, the last block may be partial: its keystream is
 * generated with the others and only len bytes are read and written
 */
GOST89_AVX2_TARGET
static void gost89_avx2_ctr(gost_ctx * c, byte * iv, const byte * in,
                            byte * out, size_t len, byte * last)
{
    const __m256i bswap =
        _mm256_setr_epi8(7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8,
                         7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8);
    gost89_avx2_state st;
    byte buf[GOST89_AVX2_CHUNK_BYTES];
    size_t n, nb, i;
    int j;
    unsigned long long ctr = 0;

    gost89_avx2_init(c, &st, (len + 7) / 8);
# ifdef GOST89_AVX512
    if (st.avx512) {
        /* counters are generated in registers, no buffer is needed */
        gost89_avx512_ctr(&st.ks512, iv, in, out, len, last);
        gost89_avx2_done(&st);
        return;
    }
# endif

    /* 64-bit big-endian counter */
    for (j = 0; j < 8; j++)
        ctr = ctr << 8 | iv[j];

    for (; len > 0; len -= n) {
        n = len < GOST89_AVX2_CHUNK_BYTES ? len : GOST89_AVX2_CHUNK_BYTES;
        nb = (n + 7) / 8;
        /* 4 counter blocks per register, bytes swapped to big-endian */
        for (i = 0; i < nb; i += 4) {
            __m256i v = _mm256_add_epi64(_mm256_set1_epi64x((long long)ctr),
                                         _mm256_setr_epi64x(i, i + 1, i + 2,
                                                            i + 3));

            gost89_avx2_store(buf + 8 * i, _mm256_shuffle_epi8(v, bswap));
        }
        ctr += nb;
        gost89_avx2_group(&st, 0, 1, buf, buf, nb);
        for (i = 0; i + 32 <= n; i += 32) {
            gost89_avx2_store(out + i, _mm256_xor_si256(gost89_avx2_load(in + i),
                                                        gost89_avx2_load(buf + i)));
        }
        for (; i < n; i++)
            out[i] = in[i] ^ buf[i];
        if (last != NULL && n == len)
            memcpy(last, buf + (nb - 1) * 8, 8);
        in += n;
        out += n;
    }
    for (j = 7; j >= 0; j--, ctr >>= 8)
        iv[j] = (byte)ctr;
    gost89_avx2_wipe(buf, sizeof(buf));
    gost89_avx2_done(&st);
}

/*
 * 4 blocks with 4 different keys (GOST R 34.11-94), not byte-sliced: an XMM
 * register holds N1 (or N2) of the 4 blocks. The 4 positions of a byte in a
 * 32-bit word need different S-boxes, so each is looked up separately and
 * the results are selected by position masks.
 */
GOST89_AVX2_TARGET
static void gost89_avx2_enc4_kernel(const gost_ctx * c, const byte * keys,
                                    const byte * in, byte * out)
{
    const __m128i m0f = _mm_set1_epi8(0x0f);
    __m128i tl[4], th[4], pm[4], k[8], x0, x1, a, b;
    int i, p;

    for (p = 0; p < 4; p++) {
        tl[p] = gost89_avx2_load128(c->s_lo + 16 * p);
        th[p] = gost89_avx2_load128(c->s_hi + 16 * p);
        pm[p] = _mm_set1_epi32((int)(0xffU << (8 * p)));
    }
    for (i = 0; i < 8; i++) {
        word32 w[4];

        for (p = 0; p < 4; p++)
            memcpy(&w[p], keys + 32 * p + 4 * i, 4);
        k[i] = _mm_setr_epi32((int)w[0], (int)w[1], (int)w[2], (int)w[3]);
    }
    x0 = gost89_avx2_load128(in);
    x1 = gost89_avx2_load128(in + 16);
    a = _mm_castps_si128(_mm_shuffle_ps(_mm_castsi128_ps(x0),
                                        _mm_castsi128_ps(x1),
                                        _MM_SHUFFLE(2, 0, 2, 0)));
    b = _mm_castps_si128(_mm_shuffle_ps(_mm_castsi128_ps(x0),
                                        _mm_castsi128_ps(x1),
                                        _MM_SHUFFLE(3, 1, 3, 1)));

    for (i = 0; i < 32; i++) {
        __m128i s = _mm_add_epi32(a, k[gost89_avx2_enc_schedule[i]]);
        __m128i lo = _mm_and_si128(s, m0f);
        __m128i hi = _mm_and_si128(_mm_srli_epi16(s, 4), m0f);
        __m128i y[4], t;

        for (p = 0; p < 4; p++)
            y[p] = _mm_and_si128(_mm_or_si128(_mm_shuffle_epi8(tl[p], lo),
                                              _mm_shuffle_epi8(th[p], hi)),
                                 pm[p]);
        t = _mm_or_si128(_mm_or_si128(y[0], y[1]), _mm_or_si128(y[2], y[3]));
        b = _mm_xor_si128(b, _mm_or_si128(_mm_slli_epi32(t, 11),
                                          _mm_srli_epi32(t, 21)));
        /* swap roles of halves */
        t = a;
        a = b;
        b = t;
    }

    /* Output is N2, N1: after 32 swaps a is N1 and b is N2 */
    x0 = _mm_unpacklo_epi32(b, a);
    x1 = _mm_unpackhi_epi32(b, a);
    memcpy(out, &x0, 16);
    memcpy(out + 16, &x1, 16);
    gost89_avx2_wipe(k, sizeof(k));
}

GOST89_AVX2_TARGET GOST_SIMD_WIPE void gost89_avx2_enc4(gost_ctx * c, const byte * keys, const byte * in,
                      byte * out)
{
# ifdef GOST89_AVX512
    if (gost89_avx512_supported()) {
        gost89_avx512_enc4(c, keys, in, out);
        return;
    }
# endif
    gost89_avx2_enc4_kernel(c, keys, in, out);
}

GOST89_AVX2_TARGET
GOST89_AVX2_TARGET GOST_SIMD_WIPE void gost89_avx2_xor(byte * out, const byte * in, const byte * gamma,
                     size_t len)
{
    size_t i;

    for (i = 0; i + 32 <= len; i += 32)
        gost89_avx2_store(out + i, _mm256_xor_si256(gost89_avx2_load(in + i),
                                                    gost89_avx2_load(gamma +
                                                                     i)));
    for (; i < len; i++)
        out[i] = in[i] ^ gamma[i];
}

/* CTR of fewer blocks than a pass is worth: the table code */
static void gost89_avx2_ctr_short(gost_ctx * c, byte * iv, const byte * in,
                                  byte * out, size_t len, byte * last)
{
    byte buf[8];
    size_t i, n;
    int j;

    for (; len > 0; len -= n, in += n, out += n) {
        n = len < 8 ? len : 8;
        magmacrypt(c, iv, buf);
        for (i = 0; i < n; i++)
            out[i] = in[i] ^ buf[i];
        for (j = 7; j >= 0; j--) {
            if (++iv[j] != 0)
                break;
        }
        if (last != NULL && n == len)
            memcpy(last, buf, 8);
    }
    gost89_avx2_wipe(buf, sizeof(buf));
}

GOST89_AVX2_TARGET GOST_SIMD_WIPE void magma_ctr_avx2(gost_ctx * c, byte * iv, const byte * in, byte * out,
                    size_t blocks, byte * last)
{
    if (blocks < gost89_avx2_min_blocks())
        gost89_avx2_ctr_short(c, iv, in, out, blocks * 8, last);
    else
        gost89_avx2_ctr(c, iv, in, out, blocks * 8, last);
}

GOST89_AVX2_TARGET GOST_SIMD_WIPE void magma_ctr_bytes_avx2(gost_ctx * c, byte * iv,
                          const byte * in, byte * out, size_t len,
                          byte * last)
{
    if ((len + 7) / 8 < gost89_avx2_min_blocks())
        gost89_avx2_ctr_short(c, iv, in, out, len, last);
    else
        gost89_avx2_ctr(c, iv, in, out, len, last);
}

#endif                          /* GOST89_AVX2 */
