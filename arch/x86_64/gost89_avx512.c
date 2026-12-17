/**********************************************************************
 *                        gost89_avx512.c                             *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *     AVX-512 (F, BW, VBMI) implementation of GOST 28147-89 and      *
 *     Magma (GOST R 34.12-2015) block ciphers                        *
 **********************************************************************/
/*-
 * Unlike the AVX2 code, blocks are not byte-sliced: a ZMM register holds
 * one 32-bit half (N1 or N2) of 16 blocks, so addition modulo 2^32 and
 * rotation are single instructions (VPADDD, VPROLD). The S-box is made with
 * two VPERMB lookups in 64-byte tables indexed by (byte position << 4 |
 * nibble), so all 8 different 4-bit S-boxes are applied at once:
 *
 *     s  = N1 + K
 *     y  = T_lo[pos | s & 0x0f] | T_hi[pos | (s >> 4) & 0x0f]
 *     N2 = N2 ^ ROL11(y)
 *
 * That is 9 instructions per round for 16 blocks. Four independent groups
 * (64 blocks) are processed together to hide latencies, shorter inputs use
 * one or two groups and masked loads and stores.
 *
 * No secret-dependent memory accesses or branches are made.
 */
#include <string.h>
#include "gost89_avx512.h"
#include "gost_cpucap.h"
#include "gost_simd_wipe.h"

#ifdef GOST89_AVX512

# include <immintrin.h>

# if defined(_MSC_VER) && !defined(__clang__)
#  include <intrin.h>
#  define GOST89_AVX512_TARGET
#  define GOST89_AVX512_INLINE __forceinline
# else
#  define GOST89_AVX512_TARGET \
    __attribute__((target("avx512f,avx512bw,avx512vbmi")))
#  define GOST89_AVX512_INLINE __inline__ __attribute__((always_inline))
# endif

int gost89_avx512_supported(void)
{
    return GOST_CPUCAP_HAS(GOST_CPUCAP_X86_AVX512F |
                           GOST_CPUCAP_X86_AVX512BW |
                           GOST_CPUCAP_X86_AVX512VBMI);
}

GOST89_AVX512_TARGET GOST_SIMD_WIPE void gost89_avx512_setup(gost_ctx * c, gost89_avx512_ks * ks)
{
    int i;

    /* the S-box tables are prepared by gost_init() */
    memcpy(ks->lo, c->s_lo, sizeof(ks->lo));
    memcpy(ks->hi, c->s_hi, sizeof(ks->hi));
    for (i = 0; i < 8; i++)
        ks->k[i] = c->key[i] + c->mask[i];
}

static const int gost89_avx512_enc_schedule[32] = {
    0, 1, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3, 4, 5, 6, 7,
    0, 1, 2, 3, 4, 5, 6, 7, 7, 6, 5, 4, 3, 2, 1, 0
};

static const int gost89_avx512_dec_schedule[32] = {
    0, 1, 2, 3, 4, 5, 6, 7, 7, 6, 5, 4, 3, 2, 1, 0,
    7, 6, 5, 4, 3, 2, 1, 0, 7, 6, 5, 4, 3, 2, 1, 0
};

/*
 * b ^= ROL11(S(a + k)). The two lookups give the low and the high nibbles
 * of the S-box output, so ROL11(lo | hi) = ROL11(lo) ^ ROL11(hi): the two
 * rotations run in parallel and one VPTERNLOGD makes the XOR of three,
 * one instruction less on the dependency chain of the round (OR, ROL,
 * XOR), which bounds the speed of up to 32 blocks.
 */
# define GOST89_AVX512_ROUND(a, b, k) \
    do { \
        __m512i s_ = _mm512_add_epi32(a, k); \
        __m512i il_ = _mm512_ternarylogic_epi32(s_, m0f, pos, 0xea); \
        __m512i ih_ = _mm512_ternarylogic_epi32(_mm512_srli_epi16(s_, 4), \
                                                m0f, pos, 0xea); \
        b = _mm512_ternarylogic_epi32(b, \
                _mm512_rol_epi32(_mm512_permutexvar_epi8(il_, tlo), 11), \
                _mm512_rol_epi32(_mm512_permutexvar_epi8(ih_, thi), 11), \
                0x96); \
    } while (0)

/* Byte mask for 64-byte part j of a run of len bytes */
static GOST89_AVX512_INLINE __mmask64 gost89_avx512_mask(size_t len, int j)
{
    size_t off = (size_t)j * 64;

    if (len >= off + 64)
        return ~(__mmask64) 0;
    if (len <= off)
        return 0;
    return ((__mmask64) 1 << (len - off)) - 1;
}

/*
 * Process len bytes, up to 16 * nsets blocks, nsets is a constant after
 * inlining. Missing bytes are neither read nor written (masked loads and
 * stores), so the last block of CTR may be partial.
 *
 * ECB: out = E(in). CTR (ctr != NULL): out = in ^ E(counter), the 64-bit
 * big-endian counter of Magma CTR mode starts from *ctr and is generated in
 * registers; the keystream of the last (partial) block is stored to last
 * if it is not NULL.
 */
GOST89_AVX512_TARGET
static GOST89_AVX512_INLINE void gost89_avx512_sets(const gost89_avx512_ks *
                                                    ks, const int *schedule,
                                                    int magma, const byte * in,
                                                    byte * out, size_t len,
                                                    const int nsets,
                                                    const unsigned long long
                                                    *ctr, byte * last)
{
    const __m512i m0f = _mm512_set1_epi8(0x0f);
    /* byte positions 0..3 of a 32-bit word in bits 4..5 of the index */
    const __m512i pos = _mm512_set1_epi32(0x30201000);
    const __m512i rev =
        _mm512_broadcast_i32x4(_mm_setr_epi8(7, 6, 5, 4, 3, 2, 1, 0,
                                             15, 14, 13, 12, 11, 10, 9, 8));
    const __m512i even = _mm512_setr_epi32(0, 2, 4, 6, 8, 10, 12, 14,
                                           16, 18, 20, 22, 24, 26, 28, 30);
    const __m512i odd = _mm512_setr_epi32(1, 3, 5, 7, 9, 11, 13, 15,
                                          17, 19, 21, 23, 25, 27, 29, 31);
    const __m512i ilo = _mm512_setr_epi32(0, 16, 1, 17, 2, 18, 3, 19,
                                          4, 20, 5, 21, 6, 22, 7, 23);
    const __m512i ihi = _mm512_setr_epi32(8, 24, 9, 25, 10, 26, 11, 27,
                                          12, 28, 13, 29, 14, 30, 15, 31);
    __m512i tlo, thi, k[8], z[8], a[4], b[4];
    __mmask64 m[8];
    /* offset of the last (partial) block */
    size_t lastoff = (len - 1) & ~(size_t)7;
    int i, s;

    tlo = _mm512_loadu_si512((const void *)ks->lo);
    thi = _mm512_loadu_si512((const void *)ks->hi);
    for (i = 0; i < 8; i++)
        k[i] = _mm512_set1_epi32((int)ks->k[i]);

    for (i = 0; i < 2 * nsets; i++) {
        m[i] = gost89_avx512_mask(len, i);
        if (ctr != NULL) {
            /*
             * A big-endian counter block with reversed bytes is the
             * little-endian counter value: blocks 8 * i .. 8 * i + 7
             */
            z[i] = _mm512_add_epi64(_mm512_set1_epi64((long long)*ctr),
                                    _mm512_setr_epi64(8 * i, 8 * i + 1,
                                                      8 * i + 2, 8 * i + 3,
                                                      8 * i + 4, 8 * i + 5,
                                                      8 * i + 6, 8 * i + 7));
        } else {
            z[i] = _mm512_maskz_loadu_epi8(m[i], in + 64 * i);
            if (magma)
                z[i] = _mm512_shuffle_epi8(z[i], rev);
        }
    }
    /* Split into N1 (even words) and N2 (odd words) */
    for (s = 0; s < nsets; s++) {
        a[s] = _mm512_permutex2var_epi32(z[2 * s], even, z[2 * s + 1]);
        b[s] = _mm512_permutex2var_epi32(z[2 * s], odd, z[2 * s + 1]);
    }

    for (i = 0; i < 32; i += 2) {
        __m512i ka = k[schedule[i]], kb = k[schedule[i + 1]];

        for (s = 0; s < nsets; s++)
            GOST89_AVX512_ROUND(a[s], b[s], ka);
        for (s = 0; s < nsets; s++)
            GOST89_AVX512_ROUND(b[s], a[s], kb);
    }

    /* Output is N2, N1 */
    for (s = 0; s < nsets; s++) {
        z[2 * s] = _mm512_permutex2var_epi32(b[s], ilo, a[s]);
        z[2 * s + 1] = _mm512_permutex2var_epi32(b[s], ihi, a[s]);
    }
    for (i = 0; i < 2 * nsets; i++) {
        if (magma)
            z[i] = _mm512_shuffle_epi8(z[i], rev);
        if (ctr != NULL) {
            if (last != NULL && lastoff >= (size_t)i * 64
                && lastoff < (size_t)i * 64 + 64) {
                byte tmp[64];

                _mm512_storeu_si512((void *)tmp, z[i]);
                memcpy(last, tmp + (lastoff - (size_t)i * 64), 8);
                _mm512_storeu_si512((void *)tmp, _mm512_setzero_si512());
            }
            z[i] = _mm512_xor_si512(z[i],
                                    _mm512_maskz_loadu_epi8(m[i],
                                                            in + 64 * i));
        }
        _mm512_mask_storeu_epi8(out + 64 * i, m[i], z[i]);
    }
}

GOST89_AVX512_TARGET
static void gost89_avx512_crypt64(const gost89_avx512_ks * ks,
                                  const int *schedule, int magma,
                                  const byte * in, byte * out, size_t len,
                                  const unsigned long long *ctr, byte * last)
{
    gost89_avx512_sets(ks, schedule, magma, in, out, len, 4, ctr, last);
}

GOST89_AVX512_TARGET
static void gost89_avx512_crypt48(const gost89_avx512_ks * ks,
                                  const int *schedule, int magma,
                                  const byte * in, byte * out, size_t len,
                                  const unsigned long long *ctr, byte * last)
{
    gost89_avx512_sets(ks, schedule, magma, in, out, len, 3, ctr, last);
}

GOST89_AVX512_TARGET
static void gost89_avx512_crypt32(const gost89_avx512_ks * ks,
                                  const int *schedule, int magma,
                                  const byte * in, byte * out, size_t len,
                                  const unsigned long long *ctr, byte * last)
{
    gost89_avx512_sets(ks, schedule, magma, in, out, len, 2, ctr, last);
}

GOST89_AVX512_TARGET
static void gost89_avx512_crypt16(const gost89_avx512_ks * ks,
                                  const int *schedule, int magma,
                                  const byte * in, byte * out, size_t len,
                                  const unsigned long long *ctr, byte * last)
{
    gost89_avx512_sets(ks, schedule, magma, in, out, len, 1, ctr, last);
}

/*
 * len bytes: full groups of 64 blocks, then the rest as few groups of 16
 * as possible, 1 to 4 (the last block may be partial)
 */
static void gost89_avx512_run(const gost89_avx512_ks * ks,
                              const int *schedule, int magma,
                              const byte * in, byte * out, size_t len,
                              unsigned long long *ctr, byte * last)
{
    const size_t pass = GOST89_AVX512_PARALLEL_BLOCKS * 8;
    size_t n, nb;

    for (; len > 0; len -= n) {
        n = len < pass ? len : pass;
        nb = (n + 7) / 8;
        if (nb > 48)
            gost89_avx512_crypt64(ks, schedule, magma, in, out, n, ctr,
                                  n == len ? last : NULL);
        else if (nb > 32)
            gost89_avx512_crypt48(ks, schedule, magma, in, out, n, ctr,
                                  n == len ? last : NULL);
        else if (nb > 16)
            gost89_avx512_crypt32(ks, schedule, magma, in, out, n, ctr,
                                  n == len ? last : NULL);
        else
            gost89_avx512_crypt16(ks, schedule, magma, in, out, n, ctr,
                                  n == len ? last : NULL);
        if (ctr != NULL)
            *ctr += nb;
        in += n;
        out += n;
    }
}

GOST89_AVX512_TARGET GOST_SIMD_WIPE void gost89_avx512_crypt(const gost89_avx512_ks * ks, const byte * in,
                         byte * out, size_t blocks, int decrypt, int magma)
{
    gost89_avx512_run(ks, decrypt ? gost89_avx512_dec_schedule
                      : gost89_avx512_enc_schedule, magma, in, out,
                      blocks * 8, NULL, NULL);
}

/*
 * 4 blocks with 4 different keys, the blocks are in lanes 0..3 of one group:
 * the run is limited by latency, as it is for one block
 */
GOST89_AVX512_TARGET
GOST89_AVX512_TARGET GOST_SIMD_WIPE void gost89_avx512_enc4(const gost_ctx * c, const byte * keys,
                        const byte * in, byte * out)
{
    const __m512i m0f = _mm512_set1_epi8(0x0f);
    const __m512i pos = _mm512_set1_epi32(0x30201000);
    const __m512i even = _mm512_setr_epi32(0, 2, 4, 6, 8, 10, 12, 14,
                                           0, 2, 4, 6, 8, 10, 12, 14);
    const __m512i odd = _mm512_setr_epi32(1, 3, 5, 7, 9, 11, 13, 15,
                                          1, 3, 5, 7, 9, 11, 13, 15);
    const __m512i ilo = _mm512_setr_epi32(0, 16, 1, 17, 2, 18, 3, 19,
                                          4, 20, 5, 21, 6, 22, 7, 23);
    __m512i tlo, thi, k[8], z0, z1, a, b;
    int i;

    tlo = _mm512_loadu_si512((const void *)c->s_lo);
    thi = _mm512_loadu_si512((const void *)c->s_hi);
    /* k[i] = word i of keys 0..3: transposition of a 4 x 8 matrix of words */
    z0 = _mm512_loadu_si512((const void *)keys);
    z1 = _mm512_loadu_si512((const void *)(keys + 64));
    for (i = 0; i < 8; i++)
        k[i] = _mm512_permutex2var_epi32(z0,
                                         _mm512_setr_epi32(i, 8 + i, 16 + i,
                                                           24 + i, 0, 0, 0, 0,
                                                           0, 0, 0, 0, 0, 0,
                                                           0, 0), z1);
    z0 = _mm512_maskz_loadu_epi32(0xff, in);
    a = _mm512_permutexvar_epi32(even, z0);
    b = _mm512_permutexvar_epi32(odd, z0);

    for (i = 0; i < 32; i += 2) {
        GOST89_AVX512_ROUND(a, b, k[gost89_avx512_enc_schedule[i]]);
        GOST89_AVX512_ROUND(b, a, k[gost89_avx512_enc_schedule[i + 1]]);
    }

    /* Output is N2, N1 */
    _mm512_mask_storeu_epi32(out, 0xff, _mm512_permutex2var_epi32(b, ilo, a));
    z0 = _mm512_setzero_si512();
    z1 = _mm512_setzero_si512();
    for (i = 0; i < 8; i++)
        k[i] = _mm512_setzero_si512();
}

GOST89_AVX512_TARGET GOST_SIMD_WIPE void gost89_avx512_ctr(const gost89_avx512_ks * ks, byte * iv,
                       const byte * in, byte * out, size_t len,
                       byte * last)
{
    unsigned long long ctr = 0;
    int i;

    for (i = 0; i < 8; i++)
        ctr = ctr << 8 | iv[i];
    gost89_avx512_run(ks, gost89_avx512_enc_schedule, 1, in, out, len,
                      &ctr, last);
    for (i = 7; i >= 0; i--, ctr >>= 8)
        iv[i] = (byte)ctr;
}

#endif                          /* GOST89_AVX512 */
