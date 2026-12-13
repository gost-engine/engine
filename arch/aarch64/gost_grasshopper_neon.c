/*
 * NEON implementation of GOST R 34.12-2015 (Kuznyechik) block cipher, and
 * the modes built on the byte-sliced kernels (NEON here, SVE2 in
 * gost_grasshopper_sve2.c)
 * This file is distributed under the same license as OpenSSL
 *
 * 16 blocks are processed in parallel in a byte-sliced layout: after
 * transposition register j holds byte j of all 16 blocks. In this layout
 *  - the S-box is a constant-time 256-entry lookup: TBL and three TBX with
 *    four table registers each (64 entries),
 *  - the linear transformation L is computed as 16 steps of the LFSR R,
 *    every step needs only 7 multiplications by a constant in GF(2^8)
 *    (equal coefficients of lvec are grouped), each made with 2 TBL by
 *    the nibbles; the sums use EOR3 on CPUs with FEAT_SHA3,
 *  - shifting of the LFSR is free (it only renames registers).
 * LD4/ST4 with two levels of UZP/ZIP transpose the blocks.
 * No secret-dependent memory accesses or branches are made.
 */
#include <string.h>
#include "gost_grasshopper_aarch64.h"
#include "gost_grasshopper_core.h"
#include "gost_cpucap.h"
#include "gost_simd_wipe.h"

#if defined(GRASSHOPPER_NEON)

#include <arm_neon.h>


const uint8_t grasshopper_aarch64_mul_lo[GRASSHOPPER_AARCH64_MUL_COUNT][16] = {
    {0x00, 0x94, 0xEB, 0x7F, 0x15, 0x81, 0xFE, 0x6A, 0x2A, 0xBE, 0xC1, 0x55, 0x3F, 0xAB, 0xD4, 0x40},
    {0x00, 0x20, 0x40, 0x60, 0x80, 0xA0, 0xC0, 0xE0, 0xC3, 0xE3, 0x83, 0xA3, 0x43, 0x63, 0x03, 0x23},
    {0x00, 0x85, 0xC9, 0x4C, 0x51, 0xD4, 0x98, 0x1D, 0xA2, 0x27, 0x6B, 0xEE, 0xF3, 0x76, 0x3A, 0xBF},
    {0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0},
    {0x00, 0xC2, 0x47, 0x85, 0x8E, 0x4C, 0xC9, 0x0B, 0xDF, 0x1D, 0x98, 0x5A, 0x51, 0x93, 0x16, 0xD4},
    {0x00, 0xC0, 0x43, 0x83, 0x86, 0x46, 0xC5, 0x05, 0xCF, 0x0F, 0x8C, 0x4C, 0x49, 0x89, 0x0A, 0xCA},
    {0x00, 0xFB, 0x35, 0xCE, 0x6A, 0x91, 0x5F, 0xA4, 0xD4, 0x2F, 0xE1, 0x1A, 0xBE, 0x45, 0x8B, 0x70}
};

const uint8_t grasshopper_aarch64_mul_hi[GRASSHOPPER_AARCH64_MUL_COUNT][16] = {
    {0x00, 0x54, 0xA8, 0xFC, 0x93, 0xC7, 0x3B, 0x6F, 0xE5, 0xB1, 0x4D, 0x19, 0x76, 0x22, 0xDE, 0x8A},
    {0x00, 0x45, 0x8A, 0xCF, 0xD7, 0x92, 0x5D, 0x18, 0x6D, 0x28, 0xE7, 0xA2, 0xBA, 0xFF, 0x30, 0x75},
    {0x00, 0x87, 0xCD, 0x4A, 0x59, 0xDE, 0x94, 0x13, 0xB2, 0x35, 0x7F, 0xF8, 0xEB, 0x6C, 0x26, 0xA1},
    {0x00, 0xC3, 0x45, 0x86, 0x8A, 0x49, 0xCF, 0x0C, 0xD7, 0x14, 0x92, 0x51, 0x5D, 0x9E, 0x18, 0xDB},
    {0x00, 0x7D, 0xFA, 0x87, 0x37, 0x4A, 0xCD, 0xB0, 0x6E, 0x13, 0x94, 0xE9, 0x59, 0x24, 0xA3, 0xDE},
    {0x00, 0x5D, 0xBA, 0xE7, 0xB7, 0xEA, 0x0D, 0x50, 0xAD, 0xF0, 0x17, 0x4A, 0x1A, 0x47, 0xA0, 0xFD},
    {0x00, 0x6B, 0xD6, 0xBD, 0x6F, 0x04, 0xB9, 0xD2, 0xDE, 0xB5, 0x08, 0x63, 0xB1, 0xDA, 0x67, 0x0C}
};

int grasshopper_neon_supported(void) {
    return GOST_CPUCAP_HAS(GOST_CPUCAP_ARM_NEON);
}

int grasshopper_neon_sha3_supported(void) {
    return GOST_CPUCAP_HAS(GOST_CPUCAP_ARM_NEON | GOST_CPUCAP_ARM_SHA3);
}

/*
 * The SVE2 code is used with vectors of 256 bits or more: with 128 bits its
 * S-box takes 8 two-register lookups against 4 of NEON.
 */
int grasshopper_sve2_supported(void) {
#if defined(GOST_AARCH64_SVE2)
    size_t vl;

    if (!GOST_CPUCAP_HAS(GOST_CPUCAP_ARM_NEON | GOST_CPUCAP_ARM_SVE2)) {
        return 0;
    }
    vl = gost_aarch64_sve2_vl();
    return vl >= 32 && (vl & (vl - 1)) == 0;
#else
    return 0;
#endif
}

/* memset called through volatile pointer is not optimized out */
static void* (*const volatile grasshopper_neon_memset)(void*, int, size_t) = memset;

static void grasshopper_neon_wipe(void* p, size_t len) {
    grasshopper_neon_memset(p, 0, len);
}

#define GRASSHOPPER_NEON_REP16(M) \
    M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7) \
    M(8) M(9) M(10) M(11) M(12) M(13) M(14) M(15)

typedef struct {
    uint8x16_t lo[GRASSHOPPER_AARCH64_MUL_COUNT], hi[GRASSHOPPER_AARCH64_MUL_COUNT];
} grasshopper_neon_mul_t;

typedef struct {
    uint8x16x4_t t[4];
} grasshopper_neon_sbox_t;

static GRASSHOPPER_INLINE void grasshopper_neon_mul_load(grasshopper_neon_mul_t* m) {
    int i;

    for (i = 0; i < GRASSHOPPER_AARCH64_MUL_COUNT; i++) {
        m->lo[i] = vld1q_u8(grasshopper_aarch64_mul_lo[i]);
        m->hi[i] = vld1q_u8(grasshopper_aarch64_mul_hi[i]);
    }
}

static GRASSHOPPER_INLINE void grasshopper_neon_sbox_load(grasshopper_neon_sbox_t* s, const uint8_t* table) {
    int i;

    for (i = 0; i < 4; i++) {
        s->t[i] = vld1q_u8_x4(table + 64 * i);
    }
}

/*
 * 256-entry table lookup for every byte: TBL gives the entries 0..63 (0
 * for larger indexes), TBX replaces the result by entries 64 * h + 0..63
 * for the index x ^ (64 * h), which is below 64 only for those bytes.
 */
static GRASSHOPPER_INLINE uint8x16_t grasshopper_neon_sbox(uint8x16_t x, const grasshopper_neon_sbox_t* s) {
    uint8x16_t r = vqtbl4q_u8(s->t[0], x);

    r = vqtbx4q_u8(r, s->t[1], veorq_u8(x, vdupq_n_u8(0x40)));
    r = vqtbx4q_u8(r, s->t[2], veorq_u8(x, vdupq_n_u8(0x80)));
    r = vqtbx4q_u8(r, s->t[3], veorq_u8(x, vdupq_n_u8(0xc0)));
    return r;
}

static GRASSHOPPER_INLINE void grasshopper_neon_convert(uint8x16_t* x, const grasshopper_neon_sbox_t* s) {
#define GRASSHOPPER_NEON_SBOX(i) x[i] = grasshopper_neon_sbox(x[i], s);
    GRASSHOPPER_NEON_REP16(GRASSHOPPER_NEON_SBOX)
#undef GRASSHOPPER_NEON_SBOX
}

static GRASSHOPPER_INLINE void grasshopper_neon_append_key(uint8x16_t* x, const grasshopper_w128_t* key) {
#define GRASSHOPPER_NEON_KEY(i) x[i] = veorq_u8(x[i], vdupq_n_u8(key->b[i]));
    GRASSHOPPER_NEON_REP16(GRASSHOPPER_NEON_KEY)
#undef GRASSHOPPER_NEON_KEY
}

/*
 * 16 blocks into byte registers: LD4 of 4 blocks gives in lane i byte
 * 4 * (i % 4) + k of block i / 4; the first UZP level keeps the lanes with
 * equal i % 2, the second those with equal i % 4, and lane j of every
 * result is block j.
 */
static GRASSHOPPER_INLINE void grasshopper_neon_load(uint8x16_t* x, const uint8_t* source) {
    uint8x16x4_t t0 = vld4q_u8(source), t1 = vld4q_u8(source + 64);
    uint8x16x4_t t2 = vld4q_u8(source + 128), t3 = vld4q_u8(source + 192);
    int k;

    for (k = 0; k < 4; k++) {
        uint8x16_t p = vuzp1q_u8(t0.val[k], t1.val[k]), q = vuzp2q_u8(t0.val[k], t1.val[k]);
        uint8x16_t r = vuzp1q_u8(t2.val[k], t3.val[k]), s = vuzp2q_u8(t2.val[k], t3.val[k]);

        x[k] = vuzp1q_u8(p, r);
        x[k + 8] = vuzp2q_u8(p, r);
        x[k + 4] = vuzp1q_u8(q, s);
        x[k + 12] = vuzp2q_u8(q, s);
    }
}

/* the inverse of grasshopper_neon_load() */
static GRASSHOPPER_INLINE void grasshopper_neon_store(const uint8x16_t* x, uint8_t* target) {
    uint8x16x4_t t0, t1, t2, t3;
    int k;

    for (k = 0; k < 4; k++) {
        uint8x16_t p = vzip1q_u8(x[k], x[k + 8]), r = vzip2q_u8(x[k], x[k + 8]);
        uint8x16_t q = vzip1q_u8(x[k + 4], x[k + 12]), s = vzip2q_u8(x[k + 4], x[k + 12]);

        t0.val[k] = vzip1q_u8(p, q);
        t1.val[k] = vzip2q_u8(p, q);
        t2.val[k] = vzip1q_u8(r, s);
        t3.val[k] = vzip2q_u8(r, s);
    }
    vst4q_u8(target, t0);
    vst4q_u8(target + 64, t1);
    vst4q_u8(target + 128, t2);
    vst4q_u8(target + 192, t3);
}

/*
 * L, L^-1 and the 16-block functions are instantiated twice: with EOR for
 * any CPU and with EOR3 for CPUs with FEAT_SHA3, see
 * gost_grasshopper_neon_kernel.h.
 */
#define GRASSHOPPER_NEON_KTARGET
#define GRASSHOPPER_NEON_K(name) name
#include "gost_grasshopper_neon_kernel.h"
#undef GRASSHOPPER_NEON_KTARGET
#undef GRASSHOPPER_NEON_K

#define GRASSHOPPER_NEON_KTARGET GOST_AARCH64_SHA3_TARGET
#define GRASSHOPPER_NEON_K(name) name ## _sha3
#define GRASSHOPPER_NEON_KSHA3
#include "gost_grasshopper_neon_kernel.h"
#undef GRASSHOPPER_NEON_KTARGET
#undef GRASSHOPPER_NEON_K
#undef GRASSHOPPER_NEON_KSHA3

typedef void (*grasshopper_neon_func_t)(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                         uint8_t* target);

/*
 * Whole SVE2 passes (VL blocks), then NEON passes (16 blocks). The rest is
 * processed as a padded pass if it is long enough, otherwise by the table
 * implementation.
 */
static void grasshopper_neon_blocks(grasshopper_round_keys_t* subkeys, const uint8_t* source, uint8_t* target,
                                    size_t blocks, int encrypting) {
    uint8_t buffer[GRASSHOPPER_NEON_PARALLEL_BLOCKS * GRASSHOPPER_BLOCK_SIZE];
    grasshopper_neon_func_t func;
    grasshopper_w128_t in, out, tmp;
    size_t i;

#if defined(GOST_AARCH64_SVE2)
    if (grasshopper_sve2_supported()) {
        size_t n = gost_aarch64_sve2_vl();

        for (; blocks >= n; blocks -= n) {
            if (encrypting) {
                grasshopper_sve2_encrypt(subkeys, source, target);
            } else {
                grasshopper_sve2_decrypt(subkeys, source, target);
            }
            source += n * GRASSHOPPER_BLOCK_SIZE;
            target += n * GRASSHOPPER_BLOCK_SIZE;
        }
    }
#endif
    if (grasshopper_neon_sha3_supported()) {
        func = encrypting ? grasshopper_neon_encrypt16_sha3 : grasshopper_neon_decrypt16_sha3;
    } else {
        func = encrypting ? grasshopper_neon_encrypt16 : grasshopper_neon_decrypt16;
    }

    for (; blocks >= GRASSHOPPER_NEON_PARALLEL_BLOCKS; blocks -= GRASSHOPPER_NEON_PARALLEL_BLOCKS) {
        func(subkeys, source, target);
        source += sizeof(buffer);
        target += sizeof(buffer);
    }

    if (blocks >= GRASSHOPPER_NEON_TAIL_BLOCKS) {
        memset(buffer, 0, sizeof(buffer));
        memcpy(buffer, source, blocks * GRASSHOPPER_BLOCK_SIZE);
        func(subkeys, buffer, buffer);
        memcpy(target, buffer, blocks * GRASSHOPPER_BLOCK_SIZE);
        grasshopper_neon_wipe(buffer, sizeof(buffer));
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
    grasshopper_neon_wipe(&out, sizeof(out));
    grasshopper_neon_wipe(&tmp, sizeof(tmp));
}

GOST_SIMD_WIPE void grasshopper_encrypt_blocks_neon(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                                    uint8_t* target, size_t blocks) {
    grasshopper_neon_blocks(subkeys, source, target, blocks, 1);
}

GOST_SIMD_WIPE void grasshopper_decrypt_blocks_neon(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                                    uint8_t* target, size_t blocks) {
    grasshopper_neon_blocks(subkeys, source, target, blocks, 0);
}

static size_t grasshopper_neon_chunk(void) {
#if defined(GOST_AARCH64_SVE2)
    if (grasshopper_sve2_supported()) {
        size_t n = gost_aarch64_sve2_vl();

        return n > GRASSHOPPER_NEON_PARALLEL_BLOCKS ? n : GRASSHOPPER_NEON_PARALLEL_BLOCKS;
    }
#endif
    return GRASSHOPPER_NEON_PARALLEL_BLOCKS;
}

static void grasshopper_neon_xor(uint8_t* out, const uint8_t* in, const uint8_t* gamma, size_t len) {
    size_t i;

    for (i = 0; i + 16 <= len; i += 16) {
        vst1q_u8(out + i, veorq_u8(vld1q_u8(in + i), vld1q_u8(gamma + i)));
    }
    for (; i < len; i++) {
        out[i] = in[i] ^ gamma[i];
    }
}

GOST_SIMD_WIPE void grasshopper_cbc_decrypt_blocks_neon(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* iv,
                                                        const uint8_t* source, uint8_t* target, size_t blocks) {
    // copy of the ciphertext, target may overlap source
    uint8_t buffer[GRASSHOPPER_AARCH64_MAX_BLOCKS * GRASSHOPPER_BLOCK_SIZE];
    size_t n, chunk = grasshopper_neon_chunk();

    while (blocks > 0) {
        n = blocks < chunk ? blocks : chunk;
        memcpy(buffer, source, n * GRASSHOPPER_BLOCK_SIZE);
        grasshopper_neon_blocks(subkeys, buffer, target, n, 0);
        grasshopper_neon_xor(target, target, iv->b, GRASSHOPPER_BLOCK_SIZE);
        grasshopper_neon_xor(target + GRASSHOPPER_BLOCK_SIZE, target + GRASSHOPPER_BLOCK_SIZE, buffer,
                             (n - 1) * GRASSHOPPER_BLOCK_SIZE);
        memcpy(iv->b, buffer + (n - 1) * GRASSHOPPER_BLOCK_SIZE, GRASSHOPPER_BLOCK_SIZE);
        source += n * GRASSHOPPER_BLOCK_SIZE;
        target += n * GRASSHOPPER_BLOCK_SIZE;
        blocks -= n;
    }
}

static GRASSHOPPER_INLINE void grasshopper_neon_inc128(grasshopper_w128_t* counter) {
    int i;

    for (i = GRASSHOPPER_BLOCK_SIZE - 1; i >= 0; i--) {
        if (++counter->b[i] != 0) {
            break;
        }
    }
}

GOST_SIMD_WIPE void grasshopper_ctr_blocks_neon(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* counter,
                                                const uint8_t* source, uint8_t* target, size_t blocks) {
    uint8_t buffer[GRASSHOPPER_AARCH64_MAX_BLOCKS * GRASSHOPPER_BLOCK_SIZE];
    size_t n, i, chunk = grasshopper_neon_chunk();

    while (blocks > 0) {
        n = blocks < chunk ? blocks : chunk;
        for (i = 0; i < n; i++) {
            memcpy(buffer + i * GRASSHOPPER_BLOCK_SIZE, counter->b, GRASSHOPPER_BLOCK_SIZE);
            grasshopper_neon_inc128(counter);
        }
        grasshopper_neon_blocks(subkeys, buffer, buffer, n, 1);
        grasshopper_neon_xor(target, source, buffer, n * GRASSHOPPER_BLOCK_SIZE);
        source += n * GRASSHOPPER_BLOCK_SIZE;
        target += n * GRASSHOPPER_BLOCK_SIZE;
        blocks -= n;
    }
    grasshopper_neon_wipe(buffer, sizeof(buffer));
}

#endif /* GRASSHOPPER_NEON */
