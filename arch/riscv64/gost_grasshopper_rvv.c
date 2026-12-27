/*
 * RVV (RISC-V vector) implementation of GOST R 34.12-2015 (Kuznyechik)
 * block cipher
 * This file is distributed under the same license as OpenSSL
 *
 * For any vector length: a pass
 * processes as many blocks as a register group has bytes (VLEN / 8 * LMUL,
 * at most 256) in a byte-sliced layout, register j holds byte j of the
 * blocks:
 *  - the S-box is a 256-entry lookup made of lookups (vrgather) in pieces
 *    of the table as long as the vector (8 pieces with 256-bit vectors, one
 *    from 2048 bits); a lookup gives 0 for an index past the vector, so the
 *    pieces are or-ed,
 *  - the linear transformation L is computed as 16 steps of the LFSR R,
 *    every step needs only 7 multiplications by a constant in GF(2^8)
 *    (equal coefficients of lvec are grouped), each made with 2 lookups in
 *    16-byte tables; a step replaces the byte the LFSR drops, so the 16
 *    registers rotate in place (the types have no size: no arrays).
 * Segment loads and stores (vlsseg8e8) transpose the blocks; a partial pass
 * only loads and stores fewer blocks, no padding is needed. CTR makes the
 * counters in the byte registers. No secret-dependent memory accesses or
 * branches are made.
 */

#define GOST_RVV_CODE
#include <string.h>
#include "gost_grasshopper_rvv.h"
#include "gost_cpucap.h"
#include "gost_simd_wipe.h"

#if defined(GOST_RISCV64_RVV)

#include "gost_grasshopper_core.h"

// indexes in the multiplication tables
enum {
    GRASSHOPPER_RVV_MUL_94 = 0,
    GRASSHOPPER_RVV_MUL_20,
    GRASSHOPPER_RVV_MUL_85,
    GRASSHOPPER_RVV_MUL_10,
    GRASSHOPPER_RVV_MUL_C2,
    GRASSHOPPER_RVV_MUL_C0,
    GRASSHOPPER_RVV_MUL_FB,
    GRASSHOPPER_RVV_MUL_COUNT
};

/*
 * x * c for the low nibble of x (7 tables of 16 bytes), then for the high
 * nibble; a table is loaded with the vector length (up to 256 bytes), the
 * padding keeps the loads inside
 */
static const uint8_t grasshopper_rvv_mul[2 * GRASSHOPPER_RVV_MUL_COUNT * 16 + 256] = {
    /* x * 0x94, low nibble */
    0x00, 0x94, 0xEB, 0x7F, 0x15, 0x81, 0xFE, 0x6A, 0x2A, 0xBE, 0xC1, 0x55, 0x3F, 0xAB, 0xD4, 0x40,
    /* x * 0x20, low nibble */
    0x00, 0x20, 0x40, 0x60, 0x80, 0xA0, 0xC0, 0xE0, 0xC3, 0xE3, 0x83, 0xA3, 0x43, 0x63, 0x03, 0x23,
    /* x * 0x85, low nibble */
    0x00, 0x85, 0xC9, 0x4C, 0x51, 0xD4, 0x98, 0x1D, 0xA2, 0x27, 0x6B, 0xEE, 0xF3, 0x76, 0x3A, 0xBF,
    /* x * 0x10, low nibble */
    0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0,
    /* x * 0xC2, low nibble */
    0x00, 0xC2, 0x47, 0x85, 0x8E, 0x4C, 0xC9, 0x0B, 0xDF, 0x1D, 0x98, 0x5A, 0x51, 0x93, 0x16, 0xD4,
    /* x * 0xC0, low nibble */
    0x00, 0xC0, 0x43, 0x83, 0x86, 0x46, 0xC5, 0x05, 0xCF, 0x0F, 0x8C, 0x4C, 0x49, 0x89, 0x0A, 0xCA,
    /* x * 0xFB, low nibble */
    0x00, 0xFB, 0x35, 0xCE, 0x6A, 0x91, 0x5F, 0xA4, 0xD4, 0x2F, 0xE1, 0x1A, 0xBE, 0x45, 0x8B, 0x70,
    /* x * 0x94, high nibble */
    0x00, 0x54, 0xA8, 0xFC, 0x93, 0xC7, 0x3B, 0x6F, 0xE5, 0xB1, 0x4D, 0x19, 0x76, 0x22, 0xDE, 0x8A,
    /* x * 0x20, high nibble */
    0x00, 0x45, 0x8A, 0xCF, 0xD7, 0x92, 0x5D, 0x18, 0x6D, 0x28, 0xE7, 0xA2, 0xBA, 0xFF, 0x30, 0x75,
    /* x * 0x85, high nibble */
    0x00, 0x87, 0xCD, 0x4A, 0x59, 0xDE, 0x94, 0x13, 0xB2, 0x35, 0x7F, 0xF8, 0xEB, 0x6C, 0x26, 0xA1,
    /* x * 0x10, high nibble */
    0x00, 0xC3, 0x45, 0x86, 0x8A, 0x49, 0xCF, 0x0C, 0xD7, 0x14, 0x92, 0x51, 0x5D, 0x9E, 0x18, 0xDB,
    /* x * 0xC2, high nibble */
    0x00, 0x7D, 0xFA, 0x87, 0x37, 0x4A, 0xCD, 0xB0, 0x6E, 0x13, 0x94, 0xE9, 0x59, 0x24, 0xA3, 0xDE,
    /* x * 0xC0, high nibble */
    0x00, 0x5D, 0xBA, 0xE7, 0xB7, 0xEA, 0x0D, 0x50, 0xAD, 0xF0, 0x17, 0x4A, 0x1A, 0x47, 0xA0, 0xFD,
    /* x * 0xFB, high nibble */
    0x00, 0x6B, 0xD6, 0xBD, 0x6F, 0x04, 0xB9, 0xD2, 0xDE, 0xB5, 0x08, 0x63, 0xB1, 0xDA, 0x67, 0x0C,
};

static void grasshopper_rvv_wipe(void* p, size_t len) {
    volatile uint8_t* v = (volatile uint8_t*) p;

    while (len--) {
        *v++ = 0;
    }
}

/*
 * 256-entry lookup in t for every byte: the pieces of vl entries (vl is
 * VLMAX if it is less than 256) give 0 past their end, x - c is past the
 * end of the piece for the other bytes
 */
static inline gost_rvv_t grasshopper_rvv_sbox(gost_rvv_t x, const uint8_t* t, size_t vl) {
    gost_rvv_t r = GOST_RVV(vrgather_vv)(GOST_RVV(vle8_v)(t, vl), x, vl);
    size_t c;

    for (c = vl; c < 256; c += vl) {
        gost_rvv_t i = GOST_RVV(vsub_vx)(x, (uint8_t) c, vl);

        r = GOST_RVV(vor_vv)(r, GOST_RVV(vrgather_vv)(GOST_RVV(vle8_v)(t + c, vl), i, vl), vl);
    }
    return r;
}

#define GRASSHOPPER_RVV_X(a, b) GOST_RVV(vxor_vv)((a), (b), vl)

// x * c in GF(2^8) for every byte
#define GRASSHOPPER_RVV_MUL(x, c) GRASSHOPPER_RVV_X( \
    GOST_RVV(vrgather_vv)(GOST_RVV(vle8_v)(grasshopper_rvv_mul + 16 * GRASSHOPPER_RVV_MUL_##c, vl), \
                          GOST_RVV(vand_vx)((x), 15, vl), vl), \
    GOST_RVV(vrgather_vv)(GOST_RVV(vle8_v)(grasshopper_rvv_mul + 16 * (GRASSHOPPER_RVV_MUL_COUNT + GRASSHOPPER_RVV_MUL_##c), vl), \
                          GOST_RVV(vsrl_vx)((x), 4, vl), vl))

/*
 * One step of the LFSR: r = sum of lvec[i] * b[i], i = 0..15, where
 * lvec = 94 20 85 10 C2 C0 01 FB 01 C0 C2 10 85 20 94 01; r is the register
 * of b[15], which the step drops. b[0] is the byte computed by the previous
 * step, so its term is added last: the other terms do not wait for it.
 */
#define GRASSHOPPER_RVV_R(r, b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15) do { \
        gost_rvv_t s_ = GRASSHOPPER_RVV_X(GRASSHOPPER_RVV_X(b6, b8), b15); \
        s_ = GRASSHOPPER_RVV_X(s_, GRASSHOPPER_RVV_MUL(b7, FB)); \
        s_ = GRASSHOPPER_RVV_X(s_, GRASSHOPPER_RVV_MUL(GRASSHOPPER_RVV_X(b5, b9), C0)); \
        s_ = GRASSHOPPER_RVV_X(s_, GRASSHOPPER_RVV_MUL(GRASSHOPPER_RVV_X(b4, b10), C2)); \
        s_ = GRASSHOPPER_RVV_X(s_, GRASSHOPPER_RVV_MUL(GRASSHOPPER_RVV_X(b3, b11), 10)); \
        s_ = GRASSHOPPER_RVV_X(s_, GRASSHOPPER_RVV_MUL(GRASSHOPPER_RVV_X(b2, b12), 85)); \
        s_ = GRASSHOPPER_RVV_X(s_, GRASSHOPPER_RVV_MUL(GRASSHOPPER_RVV_X(b1, b13), 20)); \
        s_ = GRASSHOPPER_RVV_X(s_, GRASSHOPPER_RVV_MUL(GRASSHOPPER_RVV_X(b0, b14), 94)); \
        r = s_; \
    } while (0)

/*
 * One inverse step: r = b[0] + sum of lvec[i] * b[i + 1], i = 0..14; r is
 * the register of b[0], which the step drops. b[15] is the byte computed by
 * the previous step, its term is added last.
 */
#define GRASSHOPPER_RVV_R_INV(r, b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15) do { \
        gost_rvv_t s_ = GRASSHOPPER_RVV_X(GRASSHOPPER_RVV_X(b0, b7), b9); \
        s_ = GRASSHOPPER_RVV_X(s_, GRASSHOPPER_RVV_MUL(b8, FB)); \
        s_ = GRASSHOPPER_RVV_X(s_, GRASSHOPPER_RVV_MUL(GRASSHOPPER_RVV_X(b6, b10), C0)); \
        s_ = GRASSHOPPER_RVV_X(s_, GRASSHOPPER_RVV_MUL(GRASSHOPPER_RVV_X(b5, b11), C2)); \
        s_ = GRASSHOPPER_RVV_X(s_, GRASSHOPPER_RVV_MUL(GRASSHOPPER_RVV_X(b4, b12), 10)); \
        s_ = GRASSHOPPER_RVV_X(s_, GRASSHOPPER_RVV_MUL(GRASSHOPPER_RVV_X(b3, b13), 85)); \
        s_ = GRASSHOPPER_RVV_X(s_, GRASSHOPPER_RVV_MUL(GRASSHOPPER_RVV_X(b2, b14), 20)); \
        s_ = GRASSHOPPER_RVV_X(s_, GRASSHOPPER_RVV_MUL(GRASSHOPPER_RVV_X(b1, b15), 94)); \
        r = s_; \
    } while (0)

/*
 * L: the input is w[16..31] = x0..x15, step k computes w[16 - k] from
 * w[17 - k..32 - k] into the register of w[32 - k]; the output w[0..15]
 * ends in x0..x15.
 */
#define GRASSHOPPER_RVV_L() do { \
    GRASSHOPPER_RVV_R(x15, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15); \
    GRASSHOPPER_RVV_R(x14, x15, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14); \
    GRASSHOPPER_RVV_R(x13, x14, x15, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13); \
    GRASSHOPPER_RVV_R(x12, x13, x14, x15, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12); \
    GRASSHOPPER_RVV_R(x11, x12, x13, x14, x15, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11); \
    GRASSHOPPER_RVV_R(x10, x11, x12, x13, x14, x15, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10); \
    GRASSHOPPER_RVV_R(x9, x10, x11, x12, x13, x14, x15, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9); \
    GRASSHOPPER_RVV_R(x8, x9, x10, x11, x12, x13, x14, x15, x0, x1, x2, x3, x4, x5, x6, x7, x8); \
    GRASSHOPPER_RVV_R(x7, x8, x9, x10, x11, x12, x13, x14, x15, x0, x1, x2, x3, x4, x5, x6, x7); \
    GRASSHOPPER_RVV_R(x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x0, x1, x2, x3, x4, x5, x6); \
    GRASSHOPPER_RVV_R(x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x0, x1, x2, x3, x4, x5); \
    GRASSHOPPER_RVV_R(x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x0, x1, x2, x3, x4); \
    GRASSHOPPER_RVV_R(x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x0, x1, x2, x3); \
    GRASSHOPPER_RVV_R(x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x0, x1, x2); \
    GRASSHOPPER_RVV_R(x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x0, x1); \
    GRASSHOPPER_RVV_R(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x0); \
    } while (0)

/*
 * L^-1: the input is w[0..15] = x0..x15, step k computes w[16 + k] from
 * w[k..k + 15] into the register of w[k]; the output w[16..31] ends in
 * x0..x15.
 */
#define GRASSHOPPER_RVV_L_INV() do { \
    GRASSHOPPER_RVV_R_INV(x0, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15); \
    GRASSHOPPER_RVV_R_INV(x1, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x0); \
    GRASSHOPPER_RVV_R_INV(x2, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x0, x1); \
    GRASSHOPPER_RVV_R_INV(x3, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x0, x1, x2); \
    GRASSHOPPER_RVV_R_INV(x4, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x0, x1, x2, x3); \
    GRASSHOPPER_RVV_R_INV(x5, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x0, x1, x2, x3, x4); \
    GRASSHOPPER_RVV_R_INV(x6, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x0, x1, x2, x3, x4, x5); \
    GRASSHOPPER_RVV_R_INV(x7, x7, x8, x9, x10, x11, x12, x13, x14, x15, x0, x1, x2, x3, x4, x5, x6); \
    GRASSHOPPER_RVV_R_INV(x8, x8, x9, x10, x11, x12, x13, x14, x15, x0, x1, x2, x3, x4, x5, x6, x7); \
    GRASSHOPPER_RVV_R_INV(x9, x9, x10, x11, x12, x13, x14, x15, x0, x1, x2, x3, x4, x5, x6, x7, x8); \
    GRASSHOPPER_RVV_R_INV(x10, x10, x11, x12, x13, x14, x15, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9); \
    GRASSHOPPER_RVV_R_INV(x11, x11, x12, x13, x14, x15, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10); \
    GRASSHOPPER_RVV_R_INV(x12, x12, x13, x14, x15, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11); \
    GRASSHOPPER_RVV_R_INV(x13, x13, x14, x15, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12); \
    GRASSHOPPER_RVV_R_INV(x14, x14, x15, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13); \
    GRASSHOPPER_RVV_R_INV(x15, x15, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14); \
    } while (0)

#define GRASSHOPPER_RVV_REGS \
    gost_rvv_t x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15

#define GRASSHOPPER_RVV_FOR16(m) do { \
        m(0); m(1); m(2); m(3); m(4); m(5); m(6); m(7); \
        m(8); m(9); m(10); m(11); m(12); m(13); m(14); m(15); \
    } while (0)

#define GRASSHOPPER_RVV_KEY1(j) x##j = GOST_RVV(vxor_vx)(x##j, key_->b[j], vl)
#define GRASSHOPPER_RVV_KEY(key) do { \
        const grasshopper_w128_t* key_ = (key); \
        GRASSHOPPER_RVV_FOR16(GRASSHOPPER_RVV_KEY1); \
    } while (0)

#define GRASSHOPPER_RVV_SBOX1(j) x##j = grasshopper_rvv_sbox(x##j, table_, vl)
#define GRASSHOPPER_RVV_SBOX(table) do { \
        const uint8_t* table_ = (table); \
        GRASSHOPPER_RVV_FOR16(GRASSHOPPER_RVV_SBOX1); \
    } while (0)

#define GRASSHOPPER_RVV_LOAD(p, n) do { \
        GOST_RVV_LOAD8((p), GRASSHOPPER_BLOCK_SIZE, (n), x0, x1, x2, x3, x4, x5, x6, x7); \
        GOST_RVV_LOAD8((p) + 8, GRASSHOPPER_BLOCK_SIZE, (n), x8, x9, x10, x11, x12, x13, x14, x15); \
    } while (0)

#define GRASSHOPPER_RVV_STORE(p, n) do { \
        GOST_RVV_STORE8((p), GRASSHOPPER_BLOCK_SIZE, (n), x0, x1, x2, x3, x4, x5, x6, x7); \
        GOST_RVV_STORE8((p) + 8, GRASSHOPPER_BLOCK_SIZE, (n), x8, x9, x10, x11, x12, x13, x14, x15); \
    } while (0)

// x ^= the n blocks of p
#define GRASSHOPPER_RVV_XOR_LOAD(p, n) do { \
        gost_rvv_t y0, y1, y2, y3, y4, y5, y6, y7; \
        GOST_RVV_LOAD8((p), GRASSHOPPER_BLOCK_SIZE, (n), y0, y1, y2, y3, y4, y5, y6, y7); \
        x0 = GRASSHOPPER_RVV_X(x0, y0); x1 = GRASSHOPPER_RVV_X(x1, y1); \
        x2 = GRASSHOPPER_RVV_X(x2, y2); x3 = GRASSHOPPER_RVV_X(x3, y3); \
        x4 = GRASSHOPPER_RVV_X(x4, y4); x5 = GRASSHOPPER_RVV_X(x5, y5); \
        x6 = GRASSHOPPER_RVV_X(x6, y6); x7 = GRASSHOPPER_RVV_X(x7, y7); \
        GOST_RVV_LOAD8((p) + 8, GRASSHOPPER_BLOCK_SIZE, (n), y0, y1, y2, y3, y4, y5, y6, y7); \
        x8 = GRASSHOPPER_RVV_X(x8, y0); x9 = GRASSHOPPER_RVV_X(x9, y1); \
        x10 = GRASSHOPPER_RVV_X(x10, y2); x11 = GRASSHOPPER_RVV_X(x11, y3); \
        x12 = GRASSHOPPER_RVV_X(x12, y4); x13 = GRASSHOPPER_RVV_X(x13, y5); \
        x14 = GRASSHOPPER_RVV_X(x14, y6); x15 = GRASSHOPPER_RVV_X(x15, y7); \
    } while (0)

#define GRASSHOPPER_RVV_ENCRYPT(subkeys) do { \
        int i_; \
        for (i_ = 0; i_ < 9; i_++) { \
            GRASSHOPPER_RVV_KEY(&(subkeys)->k[i_]); \
            GRASSHOPPER_RVV_SBOX(grasshopper_pi); \
            GRASSHOPPER_RVV_L(); \
        } \
        GRASSHOPPER_RVV_KEY(&(subkeys)->k[9]); \
    } while (0)

/*
 * Same schedule as grasshopper_decrypt_block(): decrypt round keys 1..9 are
 * already multiplied by L^-1, so L^-1 can be moved before the key addition.
 */
#define GRASSHOPPER_RVV_DECRYPT(subkeys) do { \
        int i_; \
        GRASSHOPPER_RVV_L_INV(); \
        for (i_ = 9; i_ > 1; i_--) { \
            GRASSHOPPER_RVV_KEY(&(subkeys)->k[i_]); \
            GRASSHOPPER_RVV_SBOX(grasshopper_pi_inv); \
            GRASSHOPPER_RVV_L_INV(); \
        } \
        GRASSHOPPER_RVV_KEY(&(subkeys)->k[1]); \
        GRASSHOPPER_RVV_SBOX(grasshopper_pi_inv); \
        GRASSHOPPER_RVV_KEY(&(subkeys)->k[0]); \
    } while (0)

// n blocks, at most the vector length of a pass
static void grasshopper_rvv_encrypt_pass(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                         uint8_t* target, size_t n) {
    size_t vl = gost_rvv_vl();
    GRASSHOPPER_RVV_REGS;

    GRASSHOPPER_RVV_LOAD(source, n);
    GRASSHOPPER_RVV_ENCRYPT(subkeys);
    GRASSHOPPER_RVV_STORE(target, n);
}

static void grasshopper_rvv_decrypt_pass(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                         uint8_t* target, size_t n) {
    size_t vl = gost_rvv_vl();
    GRASSHOPPER_RVV_REGS;

    GRASSHOPPER_RVV_LOAD(source, n);
    GRASSHOPPER_RVV_DECRYPT(subkeys);
    GRASSHOPPER_RVV_STORE(target, n);
}

/*
 * CBC decryption of n blocks: c is the previous ciphertext block followed
 * by the n ciphertext blocks, target = D(c[1..n]) ^ c[0..n-1]
 */
static void grasshopper_rvv_cbc_pass(grasshopper_round_keys_t* subkeys, const uint8_t* c,
                                     uint8_t* target, size_t n) {
    size_t vl = gost_rvv_vl();
    GRASSHOPPER_RVV_REGS;

    GRASSHOPPER_RVV_LOAD(c + GRASSHOPPER_BLOCK_SIZE, n);
    GRASSHOPPER_RVV_DECRYPT(subkeys);
    GRASSHOPPER_RVV_XOR_LOAD(c, n);
    GRASSHOPPER_RVV_STORE(target, n);
}

/*
 * CTR of n blocks with the counters ctr, ctr + 1, ... (big-endian, byte 15
 * is the least significant): made in the byte registers. hi and lo are the
 * two halves of the counter.
 */
static void grasshopper_rvv_ctr_pass(grasshopper_round_keys_t* subkeys, uint64_t hi, uint64_t lo,
                                     const uint8_t* source, uint8_t* target, size_t n) {
    size_t vl = gost_rvv_vl();
    GRASSHOPPER_RVV_REGS;
    gost_rvv_t zero = GOST_RVV(vmv_v_x)(0, vl);
    gost_rvv_mask_t c;

    x15 = GOST_RVV(vid_v)(vl);
    c = GOST_RVVB(vmadc_vx)(x15, (uint8_t) lo, vl);
    x15 = GOST_RVV(vadd_vx)(x15, (uint8_t) lo, vl);
#define GRASSHOPPER_RVV_CTR_BYTE(x, v) do { \
        x = GOST_RVV(vadc_vxm)(zero, (uint8_t) (v), c, vl); \
        c = GOST_RVVB(vmadc_vxm)(zero, (uint8_t) (v), c, vl); \
    } while (0)
    GRASSHOPPER_RVV_CTR_BYTE(x14, lo >> 8);
    GRASSHOPPER_RVV_CTR_BYTE(x13, lo >> 16);
    GRASSHOPPER_RVV_CTR_BYTE(x12, lo >> 24);
    GRASSHOPPER_RVV_CTR_BYTE(x11, lo >> 32);
    GRASSHOPPER_RVV_CTR_BYTE(x10, lo >> 40);
    GRASSHOPPER_RVV_CTR_BYTE(x9, lo >> 48);
    GRASSHOPPER_RVV_CTR_BYTE(x8, lo >> 56);
    GRASSHOPPER_RVV_CTR_BYTE(x7, hi);
    GRASSHOPPER_RVV_CTR_BYTE(x6, hi >> 8);
    GRASSHOPPER_RVV_CTR_BYTE(x5, hi >> 16);
    GRASSHOPPER_RVV_CTR_BYTE(x4, hi >> 24);
    GRASSHOPPER_RVV_CTR_BYTE(x3, hi >> 32);
    GRASSHOPPER_RVV_CTR_BYTE(x2, hi >> 40);
    GRASSHOPPER_RVV_CTR_BYTE(x1, hi >> 48);
    x0 = GOST_RVV(vadc_vxm)(zero, (uint8_t) (hi >> 56), c, vl);
#undef GRASSHOPPER_RVV_CTR_BYTE

    GRASSHOPPER_RVV_ENCRYPT(subkeys);
    GRASSHOPPER_RVV_XOR_LOAD(source, n);
    GRASSHOPPER_RVV_STORE(target, n);
}

/*
 * The number of blocks of the next pass: the vector length, or the rest if
 * it is at least GRASSHOPPER_RVV_MIN_BLOCKS; 0 if the table code should
 * process the rest
 */
static size_t grasshopper_rvv_pass_blocks(size_t blocks, size_t vl) {
    if (blocks >= vl) {
        return vl;
    }
    return blocks >= GRASSHOPPER_RVV_MIN_BLOCKS ? blocks : 0;
}

static void grasshopper_rvv_blocks(grasshopper_round_keys_t* subkeys, const uint8_t* source, uint8_t* target,
                                   size_t blocks, bool encrypting) {
    size_t vl = gost_rvv_vl(), n, i;
    grasshopper_w128_t in, out, tmp;

    while ((n = grasshopper_rvv_pass_blocks(blocks, vl)) > 0) {
        if (encrypting) {
            grasshopper_rvv_encrypt_pass(subkeys, source, target, n);
        } else {
            grasshopper_rvv_decrypt_pass(subkeys, source, target, n);
        }
        source += n * GRASSHOPPER_BLOCK_SIZE;
        target += n * GRASSHOPPER_BLOCK_SIZE;
        blocks -= n;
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
    grasshopper_rvv_wipe(&in, sizeof(in));
    grasshopper_rvv_wipe(&out, sizeof(out));
    grasshopper_rvv_wipe(&tmp, sizeof(tmp));
}

GOST_SIMD_WIPE void grasshopper_encrypt_blocks_rvv(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                                   uint8_t* target, size_t blocks) {
    grasshopper_rvv_blocks(subkeys, source, target, blocks, true);
}

GOST_SIMD_WIPE void grasshopper_decrypt_blocks_rvv(grasshopper_round_keys_t* subkeys, const uint8_t* source,
                                                   uint8_t* target, size_t blocks) {
    grasshopper_rvv_blocks(subkeys, source, target, blocks, false);
}

GOST_SIMD_WIPE void grasshopper_cbc_decrypt_blocks_rvv(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* iv,
                                                       const uint8_t* source, uint8_t* target, size_t blocks) {
    // the previous ciphertext block and a copy of a pass (target may be source)
    uint8_t buffer[(1 + 256) * GRASSHOPPER_BLOCK_SIZE];
    grasshopper_w128_t in, out, tmp;
    size_t vl = gost_rvv_vl(), n, i;

    memcpy(buffer, iv->b, GRASSHOPPER_BLOCK_SIZE);
    while ((n = grasshopper_rvv_pass_blocks(blocks, vl)) > 0) {
        memcpy(buffer + GRASSHOPPER_BLOCK_SIZE, source, n * GRASSHOPPER_BLOCK_SIZE);
        grasshopper_rvv_cbc_pass(subkeys, buffer, target, n);
        memcpy(buffer, buffer + n * GRASSHOPPER_BLOCK_SIZE, GRASSHOPPER_BLOCK_SIZE);
        source += n * GRASSHOPPER_BLOCK_SIZE;
        target += n * GRASSHOPPER_BLOCK_SIZE;
        blocks -= n;
    }
    for (; blocks > 0; blocks--) {
        memcpy(&in, source, GRASSHOPPER_BLOCK_SIZE);
        grasshopper_decrypt_block(subkeys, &in, &out, &tmp);
        for (i = 0; i < GRASSHOPPER_BLOCK_SIZE; i++) {
            target[i] = out.b[i] ^ buffer[i];
        }
        memcpy(buffer, &in, GRASSHOPPER_BLOCK_SIZE);
        source += GRASSHOPPER_BLOCK_SIZE;
        target += GRASSHOPPER_BLOCK_SIZE;
    }
    memcpy(iv->b, buffer, GRASSHOPPER_BLOCK_SIZE);
    grasshopper_rvv_wipe(&out, sizeof(out));
    grasshopper_rvv_wipe(&tmp, sizeof(tmp));
}

static uint64_t grasshopper_rvv_be64(const uint8_t* p) {
    uint64_t v = 0;
    int i;

    for (i = 0; i < 8; i++) {
        v = v << 8 | p[i];
    }
    return v;
}

static void grasshopper_rvv_put_be64(uint8_t* p, uint64_t v) {
    int i;

    for (i = 7; i >= 0; i--, v >>= 8) {
        p[i] = (uint8_t) v;
    }
}

GOST_SIMD_WIPE void grasshopper_ctr_blocks_rvv(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* counter,
                                               const uint8_t* source, uint8_t* target, size_t blocks) {
    uint64_t hi = grasshopper_rvv_be64(counter->b), lo = grasshopper_rvv_be64(counter->b + 8);
    grasshopper_w128_t ctr, out, tmp;
    size_t vl = gost_rvv_vl(), n, i;

    while ((n = grasshopper_rvv_pass_blocks(blocks, vl)) > 0) {
        grasshopper_rvv_ctr_pass(subkeys, hi, lo, source, target, n);
        hi += (lo + n < lo);
        lo += n;
        source += n * GRASSHOPPER_BLOCK_SIZE;
        target += n * GRASSHOPPER_BLOCK_SIZE;
        blocks -= n;
    }
    for (; blocks > 0; blocks--) {
        grasshopper_rvv_put_be64(ctr.b, hi);
        grasshopper_rvv_put_be64(ctr.b + 8, lo);
        grasshopper_encrypt_block(subkeys, &ctr, &out, &tmp);
        for (i = 0; i < GRASSHOPPER_BLOCK_SIZE; i++) {
            target[i] = source[i] ^ out.b[i];
        }
        hi += (lo + 1 < lo);
        lo++;
        source += GRASSHOPPER_BLOCK_SIZE;
        target += GRASSHOPPER_BLOCK_SIZE;
    }
    grasshopper_rvv_put_be64(counter->b, hi);
    grasshopper_rvv_put_be64(counter->b + 8, lo);
    grasshopper_rvv_wipe(&out, sizeof(out));
    grasshopper_rvv_wipe(&tmp, sizeof(tmp));
}

#endif /* GOST_RISCV64_RVV */
