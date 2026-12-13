/*
 * SSSE3 implementation of GOST R 34.12-2015 (Kuznyechik) block cipher, for
 * CPUs without AVX2
 * This file is distributed under the same license as OpenSSL
 *
 * The AVX2 code (gost_grasshopper_avx2.c) in 128-bit registers: 16 blocks
 * are processed in parallel in a byte-sliced layout, after transposition
 * register j holds byte j of all 16 blocks. In this layout
 *  - the S-box is a constant-time 256-entry lookup built from 16 PSHUFB,
 *  - the linear transformation L is computed as 16 steps of the LFSR R,
 *    every step needs only 7 multiplications by a constant in GF(2^8)
 *    (equal coefficients of lvec are grouped), each made with 2 PSHUFB,
 *  - shifting of the LFSR is free (it only renames registers).
 * No secret-dependent memory accesses or branches are made.
 */

#if defined(__cplusplus)
extern "C" {
#endif

#include "gost_grasshopper_ssse3.h"
#include "gost_cpucap.h"
#include "gost_simd_wipe.h"

#if defined(GRASSHOPPER_SSSE3)

#include <string.h>
#include <immintrin.h>

#include "gost_grasshopper_core.h"

#if defined(_MSC_VER) && !defined(__clang__)
# include <intrin.h>
# define GRASSHOPPER_SSSE3_TARGET
#else
# define GRASSHOPPER_SSSE3_TARGET __attribute__((target("ssse3")))
#endif

#define GRASSHOPPER_SSSE3_MUL_COUNT 7

// indexes in the multiplication tables
enum {
    GRASSHOPPER_SSSE3_MUL_94 = 0,
    GRASSHOPPER_SSSE3_MUL_20,
    GRASSHOPPER_SSSE3_MUL_85,
    GRASSHOPPER_SSSE3_MUL_10,
    GRASSHOPPER_SSSE3_MUL_C2,
    GRASSHOPPER_SSSE3_MUL_C0,
    GRASSHOPPER_SSSE3_MUL_FB
};

/* x * c for the low nibble of x */
static const uint8_t grasshopper_ssse3_mul_lo[GRASSHOPPER_SSSE3_MUL_COUNT][16] = {
        {0x00, 0x94, 0xEB, 0x7F, 0x15, 0x81, 0xFE, 0x6A, 0x2A, 0xBE, 0xC1, 0x55, 0x3F, 0xAB, 0xD4, 0x40},
        {0x00, 0x20, 0x40, 0x60, 0x80, 0xA0, 0xC0, 0xE0, 0xC3, 0xE3, 0x83, 0xA3, 0x43, 0x63, 0x03, 0x23},
        {0x00, 0x85, 0xC9, 0x4C, 0x51, 0xD4, 0x98, 0x1D, 0xA2, 0x27, 0x6B, 0xEE, 0xF3, 0x76, 0x3A, 0xBF},
        {0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0},
        {0x00, 0xC2, 0x47, 0x85, 0x8E, 0x4C, 0xC9, 0x0B, 0xDF, 0x1D, 0x98, 0x5A, 0x51, 0x93, 0x16, 0xD4},
        {0x00, 0xC0, 0x43, 0x83, 0x86, 0x46, 0xC5, 0x05, 0xCF, 0x0F, 0x8C, 0x4C, 0x49, 0x89, 0x0A, 0xCA},
        {0x00, 0xFB, 0x35, 0xCE, 0x6A, 0x91, 0x5F, 0xA4, 0xD4, 0x2F, 0xE1, 0x1A, 0xBE, 0x45, 0x8B, 0x70}
};

/* x * c for the high nibble of x */
static const uint8_t grasshopper_ssse3_mul_hi[GRASSHOPPER_SSSE3_MUL_COUNT][16] = {
        {0x00, 0x54, 0xA8, 0xFC, 0x93, 0xC7, 0x3B, 0x6F, 0xE5, 0xB1, 0x4D, 0x19, 0x76, 0x22, 0xDE, 0x8A},
        {0x00, 0x45, 0x8A, 0xCF, 0xD7, 0x92, 0x5D, 0x18, 0x6D, 0x28, 0xE7, 0xA2, 0xBA, 0xFF, 0x30, 0x75},
        {0x00, 0x87, 0xCD, 0x4A, 0x59, 0xDE, 0x94, 0x13, 0xB2, 0x35, 0x7F, 0xF8, 0xEB, 0x6C, 0x26, 0xA1},
        {0x00, 0xC3, 0x45, 0x86, 0x8A, 0x49, 0xCF, 0x0C, 0xD7, 0x14, 0x92, 0x51, 0x5D, 0x9E, 0x18, 0xDB},
        {0x00, 0x7D, 0xFA, 0x87, 0x37, 0x4A, 0xCD, 0xB0, 0x6E, 0x13, 0x94, 0xE9, 0x59, 0x24, 0xA3, 0xDE},
        {0x00, 0x5D, 0xBA, 0xE7, 0xB7, 0xEA, 0x0D, 0x50, 0xAD, 0xF0, 0x17, 0x4A, 0x1A, 0x47, 0xA0, 0xFD},
        {0x00, 0x6B, 0xD6, 0xBD, 0x6F, 0x04, 0xB9, 0xD2, 0xDE, 0xB5, 0x08, 0x63, 0xB1, 0xDA, 0x67, 0x0C}
};

/*
 * S-box pi split into 16 rows of 16 bytes; row h is T[h] ^ T[h - 1]
 * inside each half (h = 0..7 and h = 8..15), where T[h][l] = S[16 * h + l]
 */
static const uint8_t grasshopper_ssse3_pi[16][16] = {
        {0xFC, 0xEE, 0xDD, 0x11, 0xCF, 0x6E, 0x31, 0x16, 0xFB, 0xC4, 0xFA, 0xDA, 0x23, 0xC5, 0x04, 0x4D},
        {0x15, 0x99, 0x2D, 0xCA, 0x5C, 0x40, 0xA8, 0xAC, 0xEC, 0xF2, 0x0B, 0x61, 0x37, 0x08, 0x5B, 0x8C},
        {0x10, 0x6F, 0x95, 0x81, 0x71, 0x72, 0x76, 0x9B, 0x96, 0x2A, 0xCD, 0xF9, 0x9F, 0xCC, 0xD1, 0x8E},
        {0xFC, 0x9C, 0x67, 0xF4, 0x01, 0x36, 0x60, 0x81, 0x87, 0x17, 0xD1, 0xDA, 0xF4, 0xD5, 0x5D, 0x50},
        {0xEE, 0xB0, 0x2E, 0xFF, 0x09, 0xA2, 0xC7, 0x0B, 0xF4, 0x21, 0x85, 0x3A, 0x82, 0xEE, 0x1D, 0xD3},
        {0x5E, 0x44, 0x22, 0x07, 0xE2, 0xC4, 0x3E, 0xB9, 0x4D, 0x58, 0x7B, 0xE5, 0x61, 0x8D, 0x93, 0x4B},
        {0xA0, 0xD1, 0x98, 0x7F, 0x18, 0x77, 0xEC, 0xD5, 0x4C, 0xE3, 0x6B, 0x28, 0x01, 0x29, 0xEF, 0x36},
        {0x27, 0xD4, 0x8F, 0x14, 0xEF, 0x4E, 0x10, 0xB9, 0x9E, 0xC5, 0xBE, 0xEF, 0x5E, 0x23, 0xBF, 0xE6},
        {0xDF, 0xF5, 0x24, 0xA9, 0x3E, 0xA8, 0x43, 0xC9, 0xD7, 0x79, 0xD6, 0xF6, 0x7C, 0x22, 0xB9, 0x03},
        {0x3F, 0xFA, 0xC8, 0x77, 0x44, 0x3C, 0xF3, 0x75, 0x0B, 0x91, 0xFE, 0xA6, 0x32, 0x11, 0xB3, 0x49},
        {0x47, 0x98, 0x8C, 0xAD, 0x64, 0x94, 0xD2, 0xF8, 0xC6, 0x50, 0x10, 0xD2, 0x2A, 0xAC, 0x2C, 0x0B},
        {0x0A, 0xD2, 0x26, 0xE1, 0x39, 0x5E, 0x37, 0x6B, 0x96, 0x1B, 0x9D, 0xFF, 0x0D, 0x4A, 0xB3, 0x7A},
        {0xAA, 0x1D, 0xF5, 0xD2, 0xA1, 0xF2, 0x48, 0xD8, 0xBC, 0x94, 0xCE, 0x99, 0xE1, 0x0C, 0x72, 0xB2},
        {0xE6, 0x43, 0x30, 0x09, 0xCA, 0x93, 0xE5, 0x09, 0xBD, 0x64, 0xC1, 0x74, 0x42, 0x01, 0x62, 0xE8},
        {0xC1, 0x6A, 0xE4, 0xED, 0x61, 0x14, 0xF1, 0xA5, 0x46, 0xC8, 0x8F, 0x40, 0x74, 0x3D, 0xE9, 0x33},
        {0x79, 0xD7, 0x13, 0x76, 0xCB, 0xDF, 0xBD, 0x9B, 0x1A, 0xFD, 0x8A, 0x12, 0x87, 0xAE, 0x0F, 0xE4}
};

/* The same for the inverse S-box pi^-1 */
static const uint8_t grasshopper_ssse3_pi_inv[16][16] = {
        {0xA5, 0x2D, 0x32, 0x8F, 0x0E, 0x30, 0x38, 0xC0, 0x54, 0xE6, 0x9E, 0x39, 0x55, 0x7E, 0x52, 0x91},
        {0xC1, 0x2E, 0x65, 0xD5, 0x12, 0x50, 0x3F, 0xD8, 0x75, 0x94, 0x36, 0xE8, 0x7C, 0xB8, 0xF6, 0xAE},
        {0x84, 0x24, 0xDA, 0x56, 0x9E, 0x8A, 0xA9, 0xAC, 0xBB, 0x11, 0xE1, 0x34, 0x6B, 0x22, 0xB1, 0x88},
        {0x28, 0x21, 0xFD, 0x91, 0xC3, 0x9F, 0xB7, 0x7D, 0x30, 0x9F, 0x04, 0x5A, 0x68, 0x97, 0x91, 0x62},
        {0x0B, 0xA9, 0x5B, 0x1B, 0xE6, 0xC4, 0xAB, 0x92, 0xEC, 0x2F, 0xD2, 0x42, 0xFE, 0x7C, 0x18, 0xFA},
        {0x58, 0xEC, 0xC4, 0x5F, 0xDE, 0x07, 0xE1, 0x24, 0x87, 0x23, 0xBC, 0x1A, 0xF1, 0x51, 0x29, 0x31},
        {0x39, 0x9C, 0x49, 0x27, 0xD5, 0x94, 0xAA, 0x9D, 0x8B, 0x4C, 0x16, 0x2D, 0xCB, 0x26, 0xB0, 0x75},
        {0xF3, 0x3E, 0xFF, 0x5D, 0x5E, 0x53, 0xAF, 0xF3, 0x20, 0x35, 0xA1, 0xAF, 0x62, 0xC3, 0x72, 0x57},
        {0x7B, 0x28, 0xAB, 0xD2, 0x31, 0xDE, 0xC4, 0x5F, 0xCC, 0xCF, 0x76, 0x2C, 0xB8, 0xD8, 0x2E, 0x36},
        {0xA0, 0x41, 0x18, 0xC6, 0xA4, 0x60, 0xA6, 0xFE, 0xF7, 0xD9, 0x10, 0xC5, 0xE4, 0xB4, 0x43, 0x9B},
        {0xEC, 0x08, 0xF8, 0xAD, 0x76, 0x04, 0x93, 0x01, 0xBE, 0x95, 0xBC, 0xAE, 0x99, 0xDC, 0x5E, 0x57},
        {0xA1, 0x0E, 0x25, 0x7B, 0x15, 0xEA, 0x0E, 0xFD, 0x2C, 0x0D, 0xCD, 0x5C, 0x52, 0xCD, 0xDF, 0xA2},
        {0x61, 0x70, 0x95, 0xBE, 0xFF, 0x5D, 0x85, 0x3A, 0xEC, 0x09, 0xCB, 0xF3, 0xD8, 0x60, 0xA2, 0x5C},
        {0x1C, 0xE7, 0x08, 0x42, 0x34, 0xB0, 0xF0, 0xEF, 0x98, 0x4A, 0xD7, 0xFB, 0xD7, 0x1F, 0xDD, 0x84},
        {0x7B, 0x28, 0xD7, 0x0A, 0xF6, 0x50, 0x7E, 0x46, 0x44, 0xDD, 0x4F, 0x53, 0x0A, 0x38, 0x92, 0xA6},
        {0x82, 0xCA, 0x6C, 0x5C, 0x3E, 0x6C, 0x7F, 0x09, 0x4F, 0x30, 0x4E, 0x48, 0x92, 0x76, 0xD6, 0x52}
};

int grasshopper_ssse3_supported(void) {
    return GOST_CPUCAP_HAS(GOST_CPUCAP_X86_SSSE3);
}

static void grasshopper_ssse3_wipe(void* p, size_t len) {
    volatile uint8_t* v = (volatile uint8_t*) p;

    while (len--) {
        *v++ = 0;
    }
}

/*
 * Unaligned loads and stores. Casting byte pointers to vector pointers is
 * formally undefined behaviour for misaligned addresses (C11 6.3.2.3), so
 * memcpy is used, compilers turn it into a single MOVDQU. MSVC documents
 * the cast form for unaligned access and may not inline memcpy into one
 * vector instruction, so it keeps the intrinsics.
 */
GRASSHOPPER_SSSE3_TARGET
static GRASSHOPPER_INLINE __m128i grasshopper_ssse3_load128(const uint8_t* p) {
#if defined(_MSC_VER) && !defined(__clang__)
    return _mm_loadu_si128((const __m128i*) p);
#else
    __m128i v;

    memcpy(&v, p, sizeof(v));
    return v;
#endif
}

GRASSHOPPER_SSSE3_TARGET
static GRASSHOPPER_INLINE void grasshopper_ssse3_store128(uint8_t* p, __m128i v) {
#if defined(_MSC_VER) && !defined(__clang__)
    _mm_storeu_si128((__m128i*) p, v);
#else
    memcpy(p, &v, sizeof(v));
#endif
}

/*
 * 256-entry table lookup for every byte. For x < 0x80 saturated x - 0x10 * h
 * has bit 7 cleared (so PSHUFB does not zero the result) exactly for
 * h <= (x >> 4), and the rows are stored as differences of neighbours, so the
 * xor of all lookups gives T[x >> 4][x & 15]. Bytes >= 0x80 are handled the
 * same way after flipping bit 7.
 */
#define GRASSHOPPER_SSSE3_SBOX_STEP(h) \
    r = _mm_xor_si128(r, _mm_shuffle_epi8(grasshopper_ssse3_load128(table[h]), \
                                          _mm_subs_epi8(x, _mm_set1_epi8((char) ((h) << 4))))); \
    r = _mm_xor_si128(r, _mm_shuffle_epi8(grasshopper_ssse3_load128(table[(h) + 8]), \
                                          _mm_subs_epi8(y, _mm_set1_epi8((char) ((h) << 4)))))

GRASSHOPPER_SSSE3_TARGET
static GRASSHOPPER_INLINE __m128i grasshopper_ssse3_sbox(__m128i x, const uint8_t table[16][16]) {
    __m128i y = _mm_xor_si128(x, _mm_set1_epi8(-128));
    __m128i r;

    r = _mm_xor_si128(_mm_shuffle_epi8(grasshopper_ssse3_load128(table[0]), x),
                      _mm_shuffle_epi8(grasshopper_ssse3_load128(table[8]), y));
    // unrolled by hand: compilers keep the loop at -O2
    GRASSHOPPER_SSSE3_SBOX_STEP(1);
    GRASSHOPPER_SSSE3_SBOX_STEP(2);
    GRASSHOPPER_SSSE3_SBOX_STEP(3);
    GRASSHOPPER_SSSE3_SBOX_STEP(4);
    GRASSHOPPER_SSSE3_SBOX_STEP(5);
    GRASSHOPPER_SSSE3_SBOX_STEP(6);
    GRASSHOPPER_SSSE3_SBOX_STEP(7);
    return r;
}

GRASSHOPPER_SSSE3_TARGET
static GRASSHOPPER_INLINE void grasshopper_ssse3_convert(__m128i* x, const uint8_t table[16][16]) {
    int i;

    for (i = 0; i < 16; i++) {
        x[i] = grasshopper_ssse3_sbox(x[i], table);
    }
}

GRASSHOPPER_SSSE3_TARGET
static GRASSHOPPER_INLINE void grasshopper_ssse3_append_key(__m128i* x, const grasshopper_w128_t* key) {
    int i;

    for (i = 0; i < 16; i++) {
        x[i] = _mm_xor_si128(x[i], _mm_set1_epi8((char) key->b[i]));
    }
}

/*
 * 16x16 byte transposition: every pass is a rotation of the 8-bit
 * (register, byte) index, 4 passes swap them. The transformation is an
 * involution.
 */
GRASSHOPPER_SSSE3_TARGET
static GRASSHOPPER_INLINE void grasshopper_ssse3_transpose(__m128i* x) {
    __m128i t[16];
    int pass, i;

    for (pass = 0; pass < 4; pass++) {
        for (i = 0; i < 8; i++) {
            t[2 * i] = _mm_unpacklo_epi8(x[i], x[i + 8]);
            t[2 * i + 1] = _mm_unpackhi_epi8(x[i], x[i + 8]);
        }
        for (i = 0; i < 16; i++) {
            x[i] = t[i];
        }
    }
}

GRASSHOPPER_SSSE3_TARGET
static GRASSHOPPER_INLINE void grasshopper_ssse3_load(__m128i* x, const uint8_t* source) {
    int i;

    for (i = 0; i < 16; i++) {
        x[i] = grasshopper_ssse3_load128(source + i * GRASSHOPPER_BLOCK_SIZE);
    }
    grasshopper_ssse3_transpose(x);
}

GRASSHOPPER_SSSE3_TARGET
static GRASSHOPPER_INLINE void grasshopper_ssse3_store(__m128i* x, uint8_t* target) {
    int i;

    grasshopper_ssse3_transpose(x);
    for (i = 0; i < 16; i++) {
        grasshopper_ssse3_store128(target + i * GRASSHOPPER_BLOCK_SIZE, x[i]);
    }
}

// x * c in GF(2^8) for every byte, c is given by its nibble tables
GRASSHOPPER_SSSE3_TARGET
static GRASSHOPPER_INLINE __m128i grasshopper_ssse3_mul(__m128i x, int c, __m128i mask) {
    __m128i lo = _mm_and_si128(x, mask);
    __m128i hi = _mm_and_si128(_mm_srli_epi16(x, 4), mask);

    return _mm_xor_si128(_mm_shuffle_epi8(grasshopper_ssse3_load128(grasshopper_ssse3_mul_lo[c]), lo),
                         _mm_shuffle_epi8(grasshopper_ssse3_load128(grasshopper_ssse3_mul_hi[c]), hi));
}

/*
 * One step of the LFSR: sum of lvec[i] * b[i], i = 0..15, where
 * lvec = 94 20 85 10 C2 C0 01 FB 01 C0 C2 10 85 20 94 01.
 * b[0] is the byte computed by the previous step, so its term is added
 * last: the other terms do not wait for it.
 */
GRASSHOPPER_SSSE3_TARGET
static GRASSHOPPER_INLINE __m128i grasshopper_ssse3_r(const __m128i* b, __m128i mask) {
    __m128i x;

    x = _mm_xor_si128(_mm_xor_si128(b[6], b[8]), b[15]);
    x = _mm_xor_si128(x, grasshopper_ssse3_mul(b[7], GRASSHOPPER_SSSE3_MUL_FB, mask));
    x = _mm_xor_si128(x, grasshopper_ssse3_mul(_mm_xor_si128(b[5], b[9]), GRASSHOPPER_SSSE3_MUL_C0, mask));
    x = _mm_xor_si128(x, grasshopper_ssse3_mul(_mm_xor_si128(b[4], b[10]), GRASSHOPPER_SSSE3_MUL_C2, mask));
    x = _mm_xor_si128(x, grasshopper_ssse3_mul(_mm_xor_si128(b[3], b[11]), GRASSHOPPER_SSSE3_MUL_10, mask));
    x = _mm_xor_si128(x, grasshopper_ssse3_mul(_mm_xor_si128(b[2], b[12]), GRASSHOPPER_SSSE3_MUL_85, mask));
    x = _mm_xor_si128(x, grasshopper_ssse3_mul(_mm_xor_si128(b[1], b[13]), GRASSHOPPER_SSSE3_MUL_20, mask));
    x = _mm_xor_si128(x, grasshopper_ssse3_mul(_mm_xor_si128(b[0], b[14]), GRASSHOPPER_SSSE3_MUL_94, mask));
    return x;
}

/*
 * One inverse step: b[0] + sum of lvec[i] * b[i + 1], i = 0..14; b[15] is
 * the byte computed by the previous step, its term is added last.
 */
GRASSHOPPER_SSSE3_TARGET
static GRASSHOPPER_INLINE __m128i grasshopper_ssse3_r_inv(const __m128i* b, __m128i mask) {
    __m128i x;

    x = _mm_xor_si128(_mm_xor_si128(b[0], b[7]), b[9]);
    x = _mm_xor_si128(x, grasshopper_ssse3_mul(b[8], GRASSHOPPER_SSSE3_MUL_FB, mask));
    x = _mm_xor_si128(x, grasshopper_ssse3_mul(_mm_xor_si128(b[6], b[10]), GRASSHOPPER_SSSE3_MUL_C0, mask));
    x = _mm_xor_si128(x, grasshopper_ssse3_mul(_mm_xor_si128(b[5], b[11]), GRASSHOPPER_SSSE3_MUL_C2, mask));
    x = _mm_xor_si128(x, grasshopper_ssse3_mul(_mm_xor_si128(b[4], b[12]), GRASSHOPPER_SSSE3_MUL_10, mask));
    x = _mm_xor_si128(x, grasshopper_ssse3_mul(_mm_xor_si128(b[3], b[13]), GRASSHOPPER_SSSE3_MUL_85, mask));
    x = _mm_xor_si128(x, grasshopper_ssse3_mul(_mm_xor_si128(b[2], b[14]), GRASSHOPPER_SSSE3_MUL_20, mask));
    x = _mm_xor_si128(x, grasshopper_ssse3_mul(_mm_xor_si128(b[1], b[15]), GRASSHOPPER_SSSE3_MUL_94, mask));
    return x;
}

/*
 * L: 16 steps of R, new byte is put in front: b = (r, b[0], ..., b[14]).
 * w[16..31] is the input, w[0..15] is the output. Steps are unrolled by hand.
 */
GRASSHOPPER_SSSE3_TARGET
static GRASSHOPPER_INLINE void grasshopper_ssse3_l(__m128i* x) {
    const __m128i mask = _mm_set1_epi8(0x0f);
    __m128i w[32];
    int i;

    for (i = 0; i < 16; i++) {
        w[i + 16] = x[i];
    }
    w[15] = grasshopper_ssse3_r(&w[16], mask);
    w[14] = grasshopper_ssse3_r(&w[15], mask);
    w[13] = grasshopper_ssse3_r(&w[14], mask);
    w[12] = grasshopper_ssse3_r(&w[13], mask);
    w[11] = grasshopper_ssse3_r(&w[12], mask);
    w[10] = grasshopper_ssse3_r(&w[11], mask);
    w[9] = grasshopper_ssse3_r(&w[10], mask);
    w[8] = grasshopper_ssse3_r(&w[9], mask);
    w[7] = grasshopper_ssse3_r(&w[8], mask);
    w[6] = grasshopper_ssse3_r(&w[7], mask);
    w[5] = grasshopper_ssse3_r(&w[6], mask);
    w[4] = grasshopper_ssse3_r(&w[5], mask);
    w[3] = grasshopper_ssse3_r(&w[4], mask);
    w[2] = grasshopper_ssse3_r(&w[3], mask);
    w[1] = grasshopper_ssse3_r(&w[2], mask);
    w[0] = grasshopper_ssse3_r(&w[1], mask);
    for (i = 0; i < 16; i++) {
        x[i] = w[i];
    }
}

/*
 * L^-1: 16 inverse steps, new byte is put at the end: b = (b[1], ..., b[15], r).
 * w[0..15] is the input, w[16..31] is the output. Steps are unrolled by hand.
 */
GRASSHOPPER_SSSE3_TARGET
static GRASSHOPPER_INLINE void grasshopper_ssse3_l_inv(__m128i* x) {
    const __m128i mask = _mm_set1_epi8(0x0f);
    __m128i w[32];
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = x[i];
    }
    w[16] = grasshopper_ssse3_r_inv(&w[0], mask);
    w[17] = grasshopper_ssse3_r_inv(&w[1], mask);
    w[18] = grasshopper_ssse3_r_inv(&w[2], mask);
    w[19] = grasshopper_ssse3_r_inv(&w[3], mask);
    w[20] = grasshopper_ssse3_r_inv(&w[4], mask);
    w[21] = grasshopper_ssse3_r_inv(&w[5], mask);
    w[22] = grasshopper_ssse3_r_inv(&w[6], mask);
    w[23] = grasshopper_ssse3_r_inv(&w[7], mask);
    w[24] = grasshopper_ssse3_r_inv(&w[8], mask);
    w[25] = grasshopper_ssse3_r_inv(&w[9], mask);
    w[26] = grasshopper_ssse3_r_inv(&w[10], mask);
    w[27] = grasshopper_ssse3_r_inv(&w[11], mask);
    w[28] = grasshopper_ssse3_r_inv(&w[12], mask);
    w[29] = grasshopper_ssse3_r_inv(&w[13], mask);
    w[30] = grasshopper_ssse3_r_inv(&w[14], mask);
    w[31] = grasshopper_ssse3_r_inv(&w[15], mask);
    for (i = 0; i < 16; i++) {
        x[i] = w[i + 16];
    }
}

GRASSHOPPER_SSSE3_TARGET
static void grasshopper_ssse3_encrypt16(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                        uint8_t* target) {
    __m128i x[16];
    int i;

    grasshopper_ssse3_load(x, source);
    for (i = 0; i < 9; i++) {
        grasshopper_ssse3_append_key(x, &subkeys->k[i]);
        grasshopper_ssse3_convert(x, grasshopper_ssse3_pi);
        grasshopper_ssse3_l(x);
    }
    grasshopper_ssse3_append_key(x, &subkeys->k[9]);
    grasshopper_ssse3_store(x, target);
}

/*
 * Same schedule as grasshopper_decrypt_block(): decrypt round keys 1..9 are
 * already multiplied by L^-1, so L^-1 can be moved before the key addition.
 */
GRASSHOPPER_SSSE3_TARGET
static void grasshopper_ssse3_decrypt16(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                        uint8_t* target) {
    __m128i x[16];
    int i;

    grasshopper_ssse3_load(x, source);
    grasshopper_ssse3_l_inv(x);
    for (i = 9; i > 1; i--) {
        grasshopper_ssse3_append_key(x, &subkeys->k[i]);
        grasshopper_ssse3_convert(x, grasshopper_ssse3_pi_inv);
        grasshopper_ssse3_l_inv(x);
    }
    grasshopper_ssse3_append_key(x, &subkeys->k[1]);
    grasshopper_ssse3_convert(x, grasshopper_ssse3_pi_inv);
    grasshopper_ssse3_append_key(x, &subkeys->k[0]);
    grasshopper_ssse3_store(x, target);
}

typedef void (*grasshopper_ssse3_func_t)(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                          uint8_t* target);

/*
 * Process blocks by passes of 16. The rest is processed as a padded pass
 * if it is long enough, otherwise by the table implementation.
 */
GRASSHOPPER_SSSE3_TARGET
static void grasshopper_ssse3_blocks(grasshopper_round_keys_t* subkeys, const uint8_t* source, uint8_t* target,
                                     size_t blocks, bool encrypting) {
    uint8_t buffer[GRASSHOPPER_SSSE3_PARALLEL_BLOCKS * GRASSHOPPER_BLOCK_SIZE];
    grasshopper_ssse3_func_t func = encrypting ? grasshopper_ssse3_encrypt16 : grasshopper_ssse3_decrypt16;
    grasshopper_w128_t in, out, tmp;
    size_t i;

    for (; blocks >= GRASSHOPPER_SSSE3_PARALLEL_BLOCKS; blocks -= GRASSHOPPER_SSSE3_PARALLEL_BLOCKS) {
        func(subkeys, source, target);
        source += sizeof(buffer);
        target += sizeof(buffer);
    }

    if (blocks >= GRASSHOPPER_SSSE3_TAIL_BLOCKS) {
        memset(buffer, 0, sizeof(buffer));
        memcpy(buffer, source, blocks * GRASSHOPPER_BLOCK_SIZE);
        func(subkeys, buffer, buffer);
        memcpy(target, buffer, blocks * GRASSHOPPER_BLOCK_SIZE);
        grasshopper_ssse3_wipe(buffer, sizeof(buffer));
        return;
    }

    for (i = 0; i < blocks; i++) {
        memcpy(&in, source + i * GRASSHOPPER_BLOCK_SIZE, GRASSHOPPER_BLOCK_SIZE);
        if (encrypting) {
            grasshopper_encrypt_block(subkeys, &in, &out, &tmp);
        } else {
            grasshopper_decrypt_block(subkeys, &in, &out, &tmp);
        }
        memcpy(target + i * GRASSHOPPER_BLOCK_SIZE, &out, GRASSHOPPER_BLOCK_SIZE);
    }
    grasshopper_ssse3_wipe(&in, sizeof(in));
    grasshopper_ssse3_wipe(&out, sizeof(out));
    grasshopper_ssse3_wipe(&tmp, sizeof(tmp));
}

GRASSHOPPER_SSSE3_TARGET GOST_SIMD_WIPE void grasshopper_encrypt_blocks_ssse3(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                      uint8_t* target, size_t blocks) {
    grasshopper_ssse3_blocks(subkeys, source, target, blocks, true);
}

GRASSHOPPER_SSSE3_TARGET GOST_SIMD_WIPE void grasshopper_decrypt_blocks_ssse3(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                      uint8_t* target, size_t blocks) {
    grasshopper_ssse3_blocks(subkeys, source, target, blocks, false);
}

GRASSHOPPER_SSSE3_TARGET GOST_SIMD_WIPE void grasshopper_cbc_decrypt_blocks_ssse3(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* iv,
                                          const uint8_t* source, uint8_t* target, size_t blocks) {
    // copy of the ciphertext, target may overlap source
    uint8_t buffer[GRASSHOPPER_SSSE3_CHUNK_BLOCKS * GRASSHOPPER_BLOCK_SIZE];
    size_t n, i;

    while (blocks > 0) {
        n = blocks < GRASSHOPPER_SSSE3_CHUNK_BLOCKS ? blocks : GRASSHOPPER_SSSE3_CHUNK_BLOCKS;
        memcpy(buffer, source, n * GRASSHOPPER_BLOCK_SIZE);
        grasshopper_ssse3_blocks(subkeys, buffer, target, n, false);
        grasshopper_ssse3_store128(target, _mm_xor_si128(grasshopper_ssse3_load128(target),
                                                         grasshopper_ssse3_load128(iv->b)));
        for (i = 1; i < n; i++) {
            uint8_t* t = target + i * GRASSHOPPER_BLOCK_SIZE;

            grasshopper_ssse3_store128(t, _mm_xor_si128(grasshopper_ssse3_load128(t),
                                                        grasshopper_ssse3_load128(buffer + (i - 1) * GRASSHOPPER_BLOCK_SIZE)));
        }
        memcpy(iv->b, buffer + (n - 1) * GRASSHOPPER_BLOCK_SIZE, GRASSHOPPER_BLOCK_SIZE);
        source += n * GRASSHOPPER_BLOCK_SIZE;
        target += n * GRASSHOPPER_BLOCK_SIZE;
        blocks -= n;
    }
    grasshopper_ssse3_wipe(buffer, sizeof(buffer));
}

static GRASSHOPPER_INLINE void grasshopper_ssse3_inc128(grasshopper_w128_t* counter) {
    int i;

    for (i = GRASSHOPPER_BLOCK_SIZE - 1; i >= 0; i--) {
        if (++counter->b[i] != 0) {
            break;
        }
    }
}

GRASSHOPPER_SSSE3_TARGET GOST_SIMD_WIPE void grasshopper_ctr_blocks_ssse3(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* counter,
                                  const uint8_t* source, uint8_t* target, size_t blocks) {
    uint8_t buffer[GRASSHOPPER_SSSE3_CHUNK_BLOCKS * GRASSHOPPER_BLOCK_SIZE];
    size_t n, i;

    while (blocks > 0) {
        n = blocks < GRASSHOPPER_SSSE3_CHUNK_BLOCKS ? blocks : GRASSHOPPER_SSSE3_CHUNK_BLOCKS;
        for (i = 0; i < n; i++) {
            memcpy(buffer + i * GRASSHOPPER_BLOCK_SIZE, counter->b, GRASSHOPPER_BLOCK_SIZE);
            grasshopper_ssse3_inc128(counter);
        }
        grasshopper_ssse3_blocks(subkeys, buffer, buffer, n, true);
        for (i = 0; i < n; i++) {
            grasshopper_ssse3_store128(target + i * GRASSHOPPER_BLOCK_SIZE,
                                       _mm_xor_si128(grasshopper_ssse3_load128(source + i * GRASSHOPPER_BLOCK_SIZE),
                                                     grasshopper_ssse3_load128(buffer + i * GRASSHOPPER_BLOCK_SIZE)));
        }
        source += n * GRASSHOPPER_BLOCK_SIZE;
        target += n * GRASSHOPPER_BLOCK_SIZE;
        blocks -= n;
    }
    grasshopper_ssse3_wipe(buffer, sizeof(buffer));
}

#endif /* GRASSHOPPER_SSSE3 */

#if defined(__cplusplus)
}
#endif
