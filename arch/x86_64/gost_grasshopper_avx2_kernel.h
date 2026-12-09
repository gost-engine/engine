/*
 * Part of the AVX2 implementation of GOST R 34.12-2015 (Kuznyechik) which
 * depends on the way of multiplication in GF(2^8): multiplications by
 * constants, L, L^-1 and the 32-block functions.
 * This file is distributed under the same license as OpenSSL
 *
 * Included twice by gost_grasshopper_avx2.c, no include guard:
 *  - GRASSHOPPER_AVX2_KTARGET is the target attribute of the functions,
 *  - GRASSHOPPER_AVX2_K(name) gives names of the functions,
 *  - GRASSHOPPER_AVX2_KGFNI selects GF2P8AFFINEQB multiplications (one
 *    instruction) instead of two VPSHUFB nibble lookups (five instructions).
 */

GRASSHOPPER_AVX2_KTARGET
static GRASSHOPPER_INLINE __m256i GRASSHOPPER_AVX2_K(grasshopper_avx2_mul)(__m256i x, int c, __m256i mask) {
#if defined(GRASSHOPPER_AVX2_KGFNI)
    (void) mask;
    return _mm256_gf2p8affine_epi64_epi8(x, _mm256_set1_epi64x((long long) grasshopper_avx2_gfni_mul[c]), 0);
#else
    __m256i lo = _mm256_and_si256(x, mask);
    __m256i hi = _mm256_and_si256(_mm256_srli_epi16(x, 4), mask);

    return _mm256_xor_si256(_mm256_shuffle_epi8(grasshopper_avx2_row(grasshopper_avx2_mul_lo[c]), lo),
                            _mm256_shuffle_epi8(grasshopper_avx2_row(grasshopper_avx2_mul_hi[c]), hi));
#endif
}

/*
 * One step of the LFSR: sum of lvec[i] * b[i], i = 0..15, where
 * lvec = 94 20 85 10 C2 C0 01 FB 01 C0 C2 10 85 20 94 01
 */
GRASSHOPPER_AVX2_KTARGET
static GRASSHOPPER_INLINE __m256i GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(const __m256i* b, __m256i mask) {
    __m256i x;

    x = _mm256_xor_si256(_mm256_xor_si256(b[6], b[8]), b[15]);
    x = _mm256_xor_si256(x, GRASSHOPPER_AVX2_K(grasshopper_avx2_mul)(_mm256_xor_si256(b[0], b[14]), GRASSHOPPER_AVX2_MUL_94, mask));
    x = _mm256_xor_si256(x, GRASSHOPPER_AVX2_K(grasshopper_avx2_mul)(_mm256_xor_si256(b[1], b[13]), GRASSHOPPER_AVX2_MUL_20, mask));
    x = _mm256_xor_si256(x, GRASSHOPPER_AVX2_K(grasshopper_avx2_mul)(_mm256_xor_si256(b[2], b[12]), GRASSHOPPER_AVX2_MUL_85, mask));
    x = _mm256_xor_si256(x, GRASSHOPPER_AVX2_K(grasshopper_avx2_mul)(_mm256_xor_si256(b[3], b[11]), GRASSHOPPER_AVX2_MUL_10, mask));
    x = _mm256_xor_si256(x, GRASSHOPPER_AVX2_K(grasshopper_avx2_mul)(_mm256_xor_si256(b[4], b[10]), GRASSHOPPER_AVX2_MUL_C2, mask));
    x = _mm256_xor_si256(x, GRASSHOPPER_AVX2_K(grasshopper_avx2_mul)(_mm256_xor_si256(b[5], b[9]), GRASSHOPPER_AVX2_MUL_C0, mask));
    x = _mm256_xor_si256(x, GRASSHOPPER_AVX2_K(grasshopper_avx2_mul)(b[7], GRASSHOPPER_AVX2_MUL_FB, mask));
    return x;
}

/*
 * One inverse step: b[0] + sum of lvec[i] * b[i + 1], i = 0..14
 */
GRASSHOPPER_AVX2_KTARGET
static GRASSHOPPER_INLINE __m256i GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(const __m256i* b, __m256i mask) {
    __m256i x;

    x = _mm256_xor_si256(_mm256_xor_si256(b[0], b[7]), b[9]);
    x = _mm256_xor_si256(x, GRASSHOPPER_AVX2_K(grasshopper_avx2_mul)(_mm256_xor_si256(b[1], b[15]), GRASSHOPPER_AVX2_MUL_94, mask));
    x = _mm256_xor_si256(x, GRASSHOPPER_AVX2_K(grasshopper_avx2_mul)(_mm256_xor_si256(b[2], b[14]), GRASSHOPPER_AVX2_MUL_20, mask));
    x = _mm256_xor_si256(x, GRASSHOPPER_AVX2_K(grasshopper_avx2_mul)(_mm256_xor_si256(b[3], b[13]), GRASSHOPPER_AVX2_MUL_85, mask));
    x = _mm256_xor_si256(x, GRASSHOPPER_AVX2_K(grasshopper_avx2_mul)(_mm256_xor_si256(b[4], b[12]), GRASSHOPPER_AVX2_MUL_10, mask));
    x = _mm256_xor_si256(x, GRASSHOPPER_AVX2_K(grasshopper_avx2_mul)(_mm256_xor_si256(b[5], b[11]), GRASSHOPPER_AVX2_MUL_C2, mask));
    x = _mm256_xor_si256(x, GRASSHOPPER_AVX2_K(grasshopper_avx2_mul)(_mm256_xor_si256(b[6], b[10]), GRASSHOPPER_AVX2_MUL_C0, mask));
    x = _mm256_xor_si256(x, GRASSHOPPER_AVX2_K(grasshopper_avx2_mul)(b[8], GRASSHOPPER_AVX2_MUL_FB, mask));
    return x;
}

/*
 * L: 16 steps of R, new byte is put in front: b = (r, b[0], ..., b[14]).
 * w[16..31] is the input, w[0..15] is the output. Steps are unrolled by hand.
 */
GRASSHOPPER_AVX2_KTARGET
static GRASSHOPPER_INLINE void GRASSHOPPER_AVX2_K(grasshopper_avx2_l)(__m256i* x) {
    const __m256i mask = _mm256_set1_epi8(0x0f);
    __m256i w[32];
    int i;

    for (i = 0; i < 16; i++) {
        w[i + 16] = x[i];
    }
    w[15] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[16], mask);
    w[14] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[15], mask);
    w[13] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[14], mask);
    w[12] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[13], mask);
    w[11] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[12], mask);
    w[10] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[11], mask);
    w[9] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[10], mask);
    w[8] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[9], mask);
    w[7] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[8], mask);
    w[6] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[7], mask);
    w[5] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[6], mask);
    w[4] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[5], mask);
    w[3] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[4], mask);
    w[2] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[3], mask);
    w[1] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[2], mask);
    w[0] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r)(&w[1], mask);
    for (i = 0; i < 16; i++) {
        x[i] = w[i];
    }
}

/*
 * L^-1: 16 inverse steps, new byte is put at the end: b = (b[1], ..., b[15], r).
 * w[0..15] is the input, w[16..31] is the output. Steps are unrolled by hand.
 */
GRASSHOPPER_AVX2_KTARGET
static GRASSHOPPER_INLINE void GRASSHOPPER_AVX2_K(grasshopper_avx2_l_inv)(__m256i* x) {
    const __m256i mask = _mm256_set1_epi8(0x0f);
    __m256i w[32];
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = x[i];
    }
    w[16] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[0], mask);
    w[17] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[1], mask);
    w[18] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[2], mask);
    w[19] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[3], mask);
    w[20] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[4], mask);
    w[21] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[5], mask);
    w[22] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[6], mask);
    w[23] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[7], mask);
    w[24] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[8], mask);
    w[25] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[9], mask);
    w[26] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[10], mask);
    w[27] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[11], mask);
    w[28] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[12], mask);
    w[29] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[13], mask);
    w[30] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[14], mask);
    w[31] = GRASSHOPPER_AVX2_K(grasshopper_avx2_r_inv)(&w[15], mask);
    for (i = 0; i < 16; i++) {
        x[i] = w[i + 16];
    }
}

GRASSHOPPER_AVX2_KTARGET
static void GRASSHOPPER_AVX2_K(grasshopper_avx2_encrypt32)(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                       uint8_t* target) {
    __m256i x[16];
    int i;

    grasshopper_avx2_load(x, source);
    for (i = 0; i < 9; i++) {
        grasshopper_avx2_append_key(x, &subkeys->k[i]);
        grasshopper_avx2_convert(x, grasshopper_avx2_pi);
        GRASSHOPPER_AVX2_K(grasshopper_avx2_l)(x);
    }
    grasshopper_avx2_append_key(x, &subkeys->k[9]);
    grasshopper_avx2_store(x, target);
}

/*
 * Same schedule as grasshopper_decrypt_block(): decrypt round keys 1..9 are
 * already multiplied by L^-1, so L^-1 can be moved before the key addition.
 */
GRASSHOPPER_AVX2_KTARGET
static void GRASSHOPPER_AVX2_K(grasshopper_avx2_decrypt32)(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                       uint8_t* target) {
    __m256i x[16];
    int i;

    grasshopper_avx2_load(x, source);
    GRASSHOPPER_AVX2_K(grasshopper_avx2_l_inv)(x);
    for (i = 9; i > 1; i--) {
        grasshopper_avx2_append_key(x, &subkeys->k[i]);
        grasshopper_avx2_convert(x, grasshopper_avx2_pi_inv);
        GRASSHOPPER_AVX2_K(grasshopper_avx2_l_inv)(x);
    }
    grasshopper_avx2_append_key(x, &subkeys->k[1]);
    grasshopper_avx2_convert(x, grasshopper_avx2_pi_inv);
    grasshopper_avx2_append_key(x, &subkeys->k[0]);
    grasshopper_avx2_store(x, target);
}
