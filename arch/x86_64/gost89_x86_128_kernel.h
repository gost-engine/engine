/**********************************************************************
 *                     gost89_x86_128_kernel.h                        *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *     GOST 28147-89 / Magma kernel in 128-bit registers: 16 blocks   *
 *     at once, byte-sliced (see gost89_ssse3.c)                      *
 **********************************************************************/
/*-
 * Included by gost89_ssse3.c, which compiles it for SSSE3 (the legacy SSE
 * encoding), and by gost89_avx2.c, which compiles it for AVX2 (the VEX
 * encoding) and uses it for short inputs and tails, where a 16-block pass
 * is cheaper than a padded 32-block one. Calling the legacy-encoded copy
 * from the AVX2 code instead would mix the encodings, which is slow while
 * the upper halves of the YMM registers are not clean.
 *
 * The includer defines
 *  - GOST89_K128(name): the name of a kernel function or type,
 *  - GOST89_K128_TARGET, GOST89_K128_INLINE: function attributes,
 *  - GOST89_K128_KS: its key schedule type with byte arrays k[8][4],
 *    lo[4][16], hi[4][16] and hi2[4][16] (see gost89_ssse3.c).
 * It is included once per file and has no include guard.
 */

/*-
 * Unaligned loads and stores. Casting byte pointers to __m128i * is
 * formally undefined behaviour for misaligned addresses (C11 6.3.2.3), so
 * memcpy is used, compilers turn it into a single MOVDQU. MSVC documents
 * the cast form for unaligned access and may not inline memcpy into one
 * vector instruction, so it keeps the intrinsics.
 */
GOST89_K128_TARGET
static GOST89_K128_INLINE __m128i GOST89_K128(load)(const byte * p)
{
# if defined(_MSC_VER) && !defined(__clang__)
    return _mm_loadu_si128((const __m128i *)p);
# else
    __m128i v;

    memcpy(&v, p, sizeof(v));
    return v;
# endif
}

GOST89_K128_TARGET
static GOST89_K128_INLINE void GOST89_K128(store)(byte * p, __m128i v)
{
# if defined(_MSC_VER) && !defined(__clang__)
    _mm_storeu_si128((__m128i *)p, v);
# else
    memcpy(p, &v, sizeof(v));
# endif
}

/* Round constants derived from one round key */
typedef struct {
    __m128i k[4];               /* key bytes */
    __m128i gen[3];             /* (255 - k) ^ 0x80: a + k carries if a > 255 - k */
    __m128i prop[3];            /* 255 - k: a + k == 0xff */
} GOST89_K128(rk);

/* S-box tables of GOST89_K128_KS */
typedef struct {
    __m128i lo[4];
    __m128i hi[4];
    __m128i hi2[4];
} GOST89_K128(tables);

GOST89_K128_TARGET
static void GOST89_K128(round_keys)(const GOST89_K128_KS * ks,
                                    GOST89_K128(rk) * rk,
                                    GOST89_K128(tables) * tbl)
{
    const __m128i one = _mm_set1_epi8(1);
    const __m128i ff = _mm_set1_epi8(-1);
    const __m128i x7f = _mm_set1_epi8(0x7f);
    __m128i v[2], idx = _mm_setzero_si128();
    int i, j;

    for (i = 0; i < 4; i++) {
        tbl->lo[i] = GOST89_K128(load)(ks->lo[i]);
        tbl->hi[i] = GOST89_K128(load)(ks->hi[i]);
        tbl->hi2[i] = GOST89_K128(load)(ks->hi2[i]);
    }

    /*
     * Key bytes are broadcast by shuffles of the 32 loaded bytes (a byte
     * index vector incremented in step), not one by one from general
     * registers: it is the most of the cost of short inputs.
     * (255 - k) ^ 0x80 is k ^ 0x7f and 255 - k is k ^ 0xff.
     */
    v[0] = GOST89_K128(load)(ks->k[0]);
    v[1] = GOST89_K128(load)(ks->k[4]);
    for (i = 0; i < 8; i++) {
        if (i == 4)
            idx = _mm_setzero_si128();
        for (j = 0; j < 4; j++) {
            __m128i k = _mm_shuffle_epi8(v[i >> 2], idx);

            idx = _mm_add_epi8(idx, one);
            rk[i].k[j] = k;
            if (j < 3) {
                rk[i].gen[j] = _mm_xor_si128(k, x7f);
                rk[i].prop[j] = _mm_xor_si128(k, ff);
            }
        }
    }
}

/*
 * b ^= ROL11(S(a + k)), a and b are 4 byte registers each.
 * The code is unrolled by hand, so the state stays in registers.
 */
# define GOST89_K128_ROUND_OUT(b, ql, qh, qh2) \
    b = _mm_xor_si128(b, _mm_or_si128( \
        _mm_or_si128(_mm_shuffle_epi8(tlo[ql], lo##ql), \
                     _mm_shuffle_epi8(thi[ql], hi##ql)), \
        _mm_shuffle_epi8(thi2[qh2], hi##qh2)))

GOST89_K128_TARGET
static GOST89_K128_INLINE void GOST89_K128(round)(__m128i a0, __m128i a1,
                                                   __m128i a2, __m128i a3,
                                                   __m128i * b0, __m128i * b1,
                                                   __m128i * b2, __m128i * b3,
                                                   const GOST89_K128(rk) * rk,
                                                   const __m128i * tlo,
                                                   const __m128i * thi,
                                                   const __m128i * thi2)
{
    const __m128i mask = _mm_set1_epi8(0x0f);
    const __m128i bias = _mm_set1_epi8(-128);
    __m128i s0, s1, s2, s3, lo0, lo1, lo2, lo3, hi0, hi1, hi2, hi3, c, g, p;

    /* s = a + k modulo 2^32, c is carry mask */
    s0 = _mm_add_epi8(a0, rk->k[0]);
    c = _mm_cmpgt_epi8(_mm_xor_si128(a0, bias), rk->gen[0]);

    s1 = _mm_sub_epi8(_mm_add_epi8(a1, rk->k[1]), c);
    g = _mm_cmpgt_epi8(_mm_xor_si128(a1, bias), rk->gen[1]);
    p = _mm_cmpeq_epi8(a1, rk->prop[1]);
    c = _mm_or_si128(g, _mm_and_si128(p, c));

    s2 = _mm_sub_epi8(_mm_add_epi8(a2, rk->k[2]), c);
    g = _mm_cmpgt_epi8(_mm_xor_si128(a2, bias), rk->gen[2]);
    p = _mm_cmpeq_epi8(a2, rk->prop[2]);
    c = _mm_or_si128(g, _mm_and_si128(p, c));

    s3 = _mm_sub_epi8(_mm_add_epi8(a3, rk->k[3]), c);

    lo0 = _mm_and_si128(s0, mask);
    lo1 = _mm_and_si128(s1, mask);
    lo2 = _mm_and_si128(s2, mask);
    lo3 = _mm_and_si128(s3, mask);
    hi0 = _mm_and_si128(_mm_srli_epi16(s0, 4), mask);
    hi1 = _mm_and_si128(_mm_srli_epi16(s1, 4), mask);
    hi2 = _mm_and_si128(_mm_srli_epi16(s2, 4), mask);
    hi3 = _mm_and_si128(_mm_srli_epi16(s3, 4), mask);

    /* b[q] ^= S(s[q - 1]) << 3 | S(s[q - 2]) >> 5 */
    GOST89_K128_ROUND_OUT(*b0, 3, 3, 2);
    GOST89_K128_ROUND_OUT(*b1, 0, 0, 3);
    GOST89_K128_ROUND_OUT(*b2, 1, 1, 0);
    GOST89_K128_ROUND_OUT(*b3, 2, 2, 1);
}

/*
 * Byte transposition of 16 blocks (8 registers of 2 blocks) into 8 byte
 * registers. Bytes of the 2 blocks of a register are interleaved first,
 * then 16-bit pairs are transposed as 8x8 matrix: every unpack pass rotates
 * the 6-bit (register, pair) index by one bit, 3 passes swap them, so the
 * transformation is an involution.
 */
GOST89_K128_TARGET
static GOST89_K128_INLINE void GOST89_K128(transpose)(__m128i * x)
{
    __m128i t[8];
    int pass, i;

    for (pass = 0; pass < 3; pass++) {
        for (i = 0; i < 4; i++) {
            t[2 * i] = _mm_unpacklo_epi16(x[i], x[i + 4]);
            t[2 * i + 1] = _mm_unpackhi_epi16(x[i], x[i + 4]);
        }
        for (i = 0; i < 8; i++)
            x[i] = t[i];
    }
}

/* Shuffle masks: interleave bytes of two blocks and back */
static const byte GOST89_K128(load_gost)[16] =
    { 0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15 };
static const byte GOST89_K128(store_gost)[16] =
    { 0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15 };
/* Magma blocks are big-endian, bytes are reversed in addition */
static const byte GOST89_K128(load_magma)[16] =
    { 7, 15, 6, 14, 5, 13, 4, 12, 3, 11, 2, 10, 1, 9, 0, 8 };
static const byte GOST89_K128(store_magma)[16] =
    { 14, 12, 10, 8, 6, 4, 2, 0, 15, 13, 11, 9, 7, 5, 3, 1 };

/*
 * Encrypt or decrypt 16 blocks. Key order is given by schedule[32].
 */
GOST89_K128_TARGET
static void GOST89_K128(crypt16)(const GOST89_K128(tables) * tbl,
                                 const GOST89_K128(rk) * rk,
                                 const int *schedule, int magma,
                                 const byte * in, byte * out)
{
    const __m128i *tlo = tbl->lo, *thi = tbl->hi, *thi2 = tbl->hi2;
    __m128i x[8], shuf;
    __m128i n10, n11, n12, n13, n20, n21, n22, n23;
    int i;

    shuf = GOST89_K128(load)(magma ? GOST89_K128(load_magma)
                             : GOST89_K128(load_gost));
    for (i = 0; i < 8; i++)
        x[i] = _mm_shuffle_epi8(GOST89_K128(load)(in + 16 * i), shuf);
    GOST89_K128(transpose)(x);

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
        GOST89_K128(round)(n10, n11, n12, n13, &n20, &n21, &n22, &n23,
                           &rk[schedule[i]], tlo, thi, thi2);
        GOST89_K128(round)(n20, n21, n22, n23, &n10, &n11, &n12, &n13,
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
    GOST89_K128(transpose)(x);
    shuf = GOST89_K128(load)(magma ? GOST89_K128(store_magma)
                             : GOST89_K128(store_gost));
    for (i = 0; i < 8; i++)
        GOST89_K128(store)(out + 16 * i, _mm_shuffle_epi8(x[i], shuf));
}

#undef GOST89_K128_ROUND_OUT
