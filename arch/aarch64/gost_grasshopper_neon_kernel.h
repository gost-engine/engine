/*
 * Part of the NEON implementation of GOST R 34.12-2015 (Kuznyechik) which
 * depends on the XOR of three registers: L, L^-1 and the 16-block
 * functions.
 * This file is distributed under the same license as OpenSSL
 *
 * Included twice by gost_grasshopper_neon.c, no include guard:
 *  - GRASSHOPPER_NEON_KTARGET is the target attribute of the functions,
 *  - GRASSHOPPER_NEON_K(name) gives names of the functions,
 *  - GRASSHOPPER_NEON_KSHA3 selects EOR3 (FEAT_SHA3) for the sums.
 */

#if defined(GRASSHOPPER_NEON_KSHA3)
# define GRASSHOPPER_NEON_XOR3(a, b, c) veor3q_u8((a), (b), (c))
#else
# define GRASSHOPPER_NEON_XOR3(a, b, c) veorq_u8(veorq_u8((a), (b)), (c))
#endif

/*
 * x + v * c_i: two TBL lookups by the nibbles of v. In a step the newest
 * input comes last, so the chain of sums waits for it only once.
 */
#define GRASSHOPPER_NEON_MULACC(x, v, i) \
    GRASSHOPPER_NEON_XOR3((x), vqtbl1q_u8(m->lo[i], vandq_u8((v), m0f)), \
                          vqtbl1q_u8(m->hi[i], vshrq_n_u8((v), 4)))

/*
 * One step of the LFSR: sum of lvec[i] * b[i], i = 0..15, where
 * lvec = 94 20 85 10 C2 C0 01 FB 01 C0 C2 10 85 20 94 01
 */
GRASSHOPPER_NEON_KTARGET
static GRASSHOPPER_INLINE uint8x16_t GRASSHOPPER_NEON_K(grasshopper_neon_r)(const uint8x16_t* b,
                                                                           const grasshopper_neon_mul_t* m) {
    const uint8x16_t m0f = vdupq_n_u8(0x0f);
    uint8x16_t x;

    // b[0] is the output of the previous step: added last (latency)
    x = GRASSHOPPER_NEON_XOR3(b[6], b[8], b[15]);
    x = GRASSHOPPER_NEON_MULACC(x, b[7], GRASSHOPPER_AARCH64_MUL_FB);
    x = GRASSHOPPER_NEON_MULACC(x, veorq_u8(b[5], b[9]), GRASSHOPPER_AARCH64_MUL_C0);
    x = GRASSHOPPER_NEON_MULACC(x, veorq_u8(b[4], b[10]), GRASSHOPPER_AARCH64_MUL_C2);
    x = GRASSHOPPER_NEON_MULACC(x, veorq_u8(b[3], b[11]), GRASSHOPPER_AARCH64_MUL_10);
    x = GRASSHOPPER_NEON_MULACC(x, veorq_u8(b[2], b[12]), GRASSHOPPER_AARCH64_MUL_85);
    x = GRASSHOPPER_NEON_MULACC(x, veorq_u8(b[1], b[13]), GRASSHOPPER_AARCH64_MUL_20);
    x = GRASSHOPPER_NEON_MULACC(x, veorq_u8(b[0], b[14]), GRASSHOPPER_AARCH64_MUL_94);
    return x;
}

/*
 * One inverse step: b[0] + sum of lvec[i] * b[i + 1], i = 0..14
 */
GRASSHOPPER_NEON_KTARGET
static GRASSHOPPER_INLINE uint8x16_t GRASSHOPPER_NEON_K(grasshopper_neon_r_inv)(const uint8x16_t* b,
                                                                               const grasshopper_neon_mul_t* m) {
    const uint8x16_t m0f = vdupq_n_u8(0x0f);
    uint8x16_t x;

    // b[15] is the output of the previous step: added last (latency)
    x = GRASSHOPPER_NEON_XOR3(b[0], b[7], b[9]);
    x = GRASSHOPPER_NEON_MULACC(x, b[8], GRASSHOPPER_AARCH64_MUL_FB);
    x = GRASSHOPPER_NEON_MULACC(x, veorq_u8(b[6], b[10]), GRASSHOPPER_AARCH64_MUL_C0);
    x = GRASSHOPPER_NEON_MULACC(x, veorq_u8(b[5], b[11]), GRASSHOPPER_AARCH64_MUL_C2);
    x = GRASSHOPPER_NEON_MULACC(x, veorq_u8(b[4], b[12]), GRASSHOPPER_AARCH64_MUL_10);
    x = GRASSHOPPER_NEON_MULACC(x, veorq_u8(b[3], b[13]), GRASSHOPPER_AARCH64_MUL_85);
    x = GRASSHOPPER_NEON_MULACC(x, veorq_u8(b[2], b[14]), GRASSHOPPER_AARCH64_MUL_20);
    x = GRASSHOPPER_NEON_MULACC(x, veorq_u8(b[1], b[15]), GRASSHOPPER_AARCH64_MUL_94);
    return x;
}

/*
 * L: 16 steps of R, new byte is put in front: b = (r, b[0], ..., b[14]).
 * w[16..31] is the input, w[0..15] is the output.
 */
GRASSHOPPER_NEON_KTARGET
static GRASSHOPPER_INLINE void GRASSHOPPER_NEON_K(grasshopper_neon_l)(uint8x16_t* x,
                                                                     const grasshopper_neon_mul_t* m) {
    uint8x16_t w[32];

#define GRASSHOPPER_NEON_IN(i) w[(i) + 16] = x[i];
#define GRASSHOPPER_NEON_STEP(i) w[15 - (i)] = GRASSHOPPER_NEON_K(grasshopper_neon_r)(&w[16 - (i)], m);
#define GRASSHOPPER_NEON_OUT(i) x[i] = w[i];
    // unrolled: the state stays in registers
    GRASSHOPPER_NEON_REP16(GRASSHOPPER_NEON_IN)
    GRASSHOPPER_NEON_REP16(GRASSHOPPER_NEON_STEP)
    GRASSHOPPER_NEON_REP16(GRASSHOPPER_NEON_OUT)
#undef GRASSHOPPER_NEON_IN
#undef GRASSHOPPER_NEON_STEP
#undef GRASSHOPPER_NEON_OUT
}

/*
 * L^-1: 16 inverse steps, new byte is put at the end: b = (b[1], ..., b[15], r).
 * w[0..15] is the input, w[16..31] is the output.
 */
GRASSHOPPER_NEON_KTARGET
static GRASSHOPPER_INLINE void GRASSHOPPER_NEON_K(grasshopper_neon_l_inv)(uint8x16_t* x,
                                                                         const grasshopper_neon_mul_t* m) {
    uint8x16_t w[32];

#define GRASSHOPPER_NEON_IN(i) w[i] = x[i];
#define GRASSHOPPER_NEON_STEP(i) w[(i) + 16] = GRASSHOPPER_NEON_K(grasshopper_neon_r_inv)(&w[i], m);
#define GRASSHOPPER_NEON_OUT(i) x[i] = w[(i) + 16];
    GRASSHOPPER_NEON_REP16(GRASSHOPPER_NEON_IN)
    GRASSHOPPER_NEON_REP16(GRASSHOPPER_NEON_STEP)
    GRASSHOPPER_NEON_REP16(GRASSHOPPER_NEON_OUT)
#undef GRASSHOPPER_NEON_IN
#undef GRASSHOPPER_NEON_STEP
#undef GRASSHOPPER_NEON_OUT
}

GRASSHOPPER_NEON_KTARGET
static void GRASSHOPPER_NEON_K(grasshopper_neon_encrypt16)(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                                           uint8_t* target) {
    grasshopper_neon_mul_t m;
    grasshopper_neon_sbox_t s;
    uint8x16_t x[16];
    int i;

    grasshopper_neon_mul_load(&m);
    grasshopper_neon_sbox_load(&s, grasshopper_pi);
    grasshopper_neon_load(x, source);
    for (i = 0; i < 9; i++) {
        grasshopper_neon_append_key(x, &subkeys->k[i]);
        grasshopper_neon_convert(x, &s);
        GRASSHOPPER_NEON_K(grasshopper_neon_l)(x, &m);
    }
    grasshopper_neon_append_key(x, &subkeys->k[9]);
    grasshopper_neon_store(x, target);
}

/*
 * Same schedule as grasshopper_decrypt_block(): decrypt round keys 1..9 are
 * already multiplied by L^-1, so L^-1 can be moved before the key addition.
 */
GRASSHOPPER_NEON_KTARGET
static void GRASSHOPPER_NEON_K(grasshopper_neon_decrypt16)(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                                           uint8_t* target) {
    grasshopper_neon_mul_t m;
    grasshopper_neon_sbox_t s;
    uint8x16_t x[16];
    int i;

    grasshopper_neon_mul_load(&m);
    grasshopper_neon_sbox_load(&s, grasshopper_pi_inv);
    grasshopper_neon_load(x, source);
    GRASSHOPPER_NEON_K(grasshopper_neon_l_inv)(x, &m);
    for (i = 9; i > 1; i--) {
        grasshopper_neon_append_key(x, &subkeys->k[i]);
        grasshopper_neon_convert(x, &s);
        GRASSHOPPER_NEON_K(grasshopper_neon_l_inv)(x, &m);
    }
    grasshopper_neon_append_key(x, &subkeys->k[1]);
    grasshopper_neon_convert(x, &s);
    grasshopper_neon_append_key(x, &subkeys->k[0]);
    grasshopper_neon_store(x, target);
}

#undef GRASSHOPPER_NEON_XOR3
#undef GRASSHOPPER_NEON_MULACC
