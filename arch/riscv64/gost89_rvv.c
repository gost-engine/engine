/*
 * RVV (RISC-V vector) implementation of GOST 28147-89 and Magma (GOST R
 * 34.12-2015) block ciphers
 * This file is distributed under the same license as OpenSSL
 *
 * For any vector length: a pass processes as many blocks as
 * a register group has bytes (VLEN / 8 * LMUL, at most 256) in a byte-sliced
 * layout, register j holds byte j of the blocks (N1 is bytes 0..3 from the
 * least significant, N2 bytes 4..7). One round of
 *
 *     N2 ^= ROL11(S(N1 + K))
 *
 * is made with
 *  - addition modulo 2^32 with the carry of vadc/vmadc between the byte
 *    registers,
 *  - 12 lookups (vrgather) in 16-byte tables: rotation by 11 is rotation by
 *    a byte (register renaming) and by 3 bits, the latter is folded into
 *    the S-box tables: output byte q is (S(x[q-1]) << 3 | S(x[q-2]) >> 5)
 *    & 0xff and only the high nibble of S(x[q-2]) contributes to the second
 *    part.
 * Segment loads and stores (vlsseg8e8) transpose the blocks; a partial pass
 * only loads and stores fewer blocks, no padding is needed. CTR makes the
 * counters in the byte registers. No secret-dependent memory accesses or
 * branches are made.
 */
#define GOST_RVV_CODE
#include <stdint.h>
#include <string.h>
#include "gost89_rvv.h"
#include "gost_cpucap.h"
#include "gost_simd_wipe.h"

#ifdef GOST_RISCV64_RVV

/* Expanded key and S-box tables */
typedef struct {
    /* round key bytes: k[i][j] is byte j of key[i] + mask[i] */
    byte k[8][4];
    /*
     * Rotated S-box tables, 16 bytes each, for every S-box byte position p:
     * lo[p][x] = S_p(x) << 3, hi[p][x] = S_p(x << 4) << 3,
     * hi2[p][x] = S_p(x << 4) >> 5 (all truncated to a byte)
     */
    byte lo[4][16];
    byte hi[4][16];
    byte hi2[4][16];
    /* a row is loaded with the vector length (up to 256 bytes) */
    byte pad[256];
} gost89_rvv_ks;

/* memset called through volatile pointer is not optimized out */
static void *(*const volatile gost89_rvv_memset) (void *, int, size_t) =
    memset;

static void gost89_rvv_wipe(void *p, size_t len)
{
    gost89_rvv_memset(p, 0, len);
}

/* Build tables from preprocessed S-boxes and key of gost_ctx */
static void gost89_rvv_setup(gost_ctx * c, gost89_rvv_ks * ks)
{
    const u4 *t[4];
    int i, p;

    t[0] = c->k21;
    t[1] = c->k43;
    t[2] = c->k65;
    t[3] = c->k87;
    for (p = 0; p < 4; p++) {
        for (i = 0; i < 16; i++) {
            byte l = (byte)(t[p][i] >> (8 * p)) & 0x0f;
            byte h = (byte)(t[p][i << 4] >> (8 * p)) & 0xf0;

            ks->lo[p][i] = (byte)(l << 3);
            ks->hi[p][i] = (byte)(h << 3);
            ks->hi2[p][i] = (byte)(h >> 5);
        }
    }
    for (i = 0; i < 8; i++) {
        word32 k = c->key[i] + c->mask[i];

        for (p = 0; p < 4; p++)
            ks->k[i][p] = (byte)(k >> (8 * p));
    }
    memset(ks->pad, 0, sizeof(ks->pad));
}

static const int gost89_rvv_enc_schedule[32] = {
    0, 1, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3, 4, 5, 6, 7,
    0, 1, 2, 3, 4, 5, 6, 7, 7, 6, 5, 4, 3, 2, 1, 0
};

static const int gost89_rvv_dec_schedule[32] = {
    0, 1, 2, 3, 4, 5, 6, 7, 7, 6, 5, 4, 3, 2, 1, 0,
    7, 6, 5, 4, 3, 2, 1, 0, 7, 6, 5, 4, 3, 2, 1, 0
};

/* The tables in registers (the types have no size: no arrays) */
#define GOST89_RVV_TABLES                                               \
    gost_rvv_t tlo0 = GOST_RVV(vle8_v)(ks->lo[0], vl);                  \
    gost_rvv_t tlo1 = GOST_RVV(vle8_v)(ks->lo[1], vl);                  \
    gost_rvv_t tlo2 = GOST_RVV(vle8_v)(ks->lo[2], vl);                  \
    gost_rvv_t tlo3 = GOST_RVV(vle8_v)(ks->lo[3], vl);                  \
    gost_rvv_t thi0 = GOST_RVV(vle8_v)(ks->hi[0], vl);                  \
    gost_rvv_t thi1 = GOST_RVV(vle8_v)(ks->hi[1], vl);                  \
    gost_rvv_t thi2 = GOST_RVV(vle8_v)(ks->hi[2], vl);                  \
    gost_rvv_t thi3 = GOST_RVV(vle8_v)(ks->hi[3], vl);                  \
    gost_rvv_t th20 = GOST_RVV(vle8_v)(ks->hi2[0], vl);                 \
    gost_rvv_t th21 = GOST_RVV(vle8_v)(ks->hi2[1], vl);                 \
    gost_rvv_t th22 = GOST_RVV(vle8_v)(ks->hi2[2], vl);                 \
    gost_rvv_t th23 = GOST_RVV(vle8_v)(ks->hi2[3], vl)

#define GOST89_RVV_LOOKUP(t, x) GOST_RVV(vrgather_vv)((t), (x), vl)

/* b ^= T[l] | T[h] | T2[h2] */
#define GOST89_RVV_OUT(b, tl, l, th, h, t2, h2)                         \
    b = GOST_RVV(vxor_vv)(b, GOST_RVV(vor_vv)(                          \
        GOST_RVV(vor_vv)(GOST89_RVV_LOOKUP(tl, l), GOST89_RVV_LOOKUP(th, h), \
                         vl),                                           \
        GOST89_RVV_LOOKUP(t2, h2), vl), vl)

/* b ^= ROL11(S(a + k)), a and b are 4 byte registers each */
#define GOST89_RVV_ROUND(a0, a1, a2, a3, b0, b1, b2, b3, k) do {       \
        const byte *k_ = (k);                                           \
        gost_rvv_mask_t c_;                                             \
        gost_rvv_t s0_, s1_, s2_, s3_, l0_, l1_, l2_, l3_;              \
        gost_rvv_t h0_, h1_, h2_, h3_;                                  \
                                                                        \
        s0_ = GOST_RVV(vadd_vx)(a0, k_[0], vl);                         \
        c_ = GOST_RVVB(vmadc_vx)(a0, k_[0], vl);                        \
        s1_ = GOST_RVV(vadc_vxm)(a1, k_[1], c_, vl);                    \
        c_ = GOST_RVVB(vmadc_vxm)(a1, k_[1], c_, vl);                   \
        s2_ = GOST_RVV(vadc_vxm)(a2, k_[2], c_, vl);                    \
        c_ = GOST_RVVB(vmadc_vxm)(a2, k_[2], c_, vl);                   \
        s3_ = GOST_RVV(vadc_vxm)(a3, k_[3], c_, vl);                    \
        l0_ = GOST_RVV(vand_vx)(s0_, 15, vl);                           \
        l1_ = GOST_RVV(vand_vx)(s1_, 15, vl);                           \
        l2_ = GOST_RVV(vand_vx)(s2_, 15, vl);                           \
        l3_ = GOST_RVV(vand_vx)(s3_, 15, vl);                           \
        h0_ = GOST_RVV(vsrl_vx)(s0_, 4, vl);                            \
        h1_ = GOST_RVV(vsrl_vx)(s1_, 4, vl);                            \
        h2_ = GOST_RVV(vsrl_vx)(s2_, 4, vl);                            \
        h3_ = GOST_RVV(vsrl_vx)(s3_, 4, vl);                            \
        /* b[q] ^= S(s[q - 1]) << 3 | S(s[q - 2]) >> 5 */               \
        GOST89_RVV_OUT(b0, tlo3, l3_, thi3, h3_, th22, h2_);            \
        GOST89_RVV_OUT(b1, tlo0, l0_, thi0, h0_, th23, h3_);            \
        GOST89_RVV_OUT(b2, tlo1, l1_, thi1, h1_, th20, h0_);            \
        GOST89_RVV_OUT(b3, tlo2, l2_, thi2, h2_, th21, h1_);            \
    } while (0)

/* 32 rounds on n10..n13 (N1) and n20..n23 (N2), roles swapped each round */
#define GOST89_RVV_ROUNDS(schedule) do {                                \
        int i_;                                                         \
                                                                        \
        for (i_ = 0; i_ < 32; i_ += 2) {                                \
            GOST89_RVV_ROUND(n10, n11, n12, n13, n20, n21, n22, n23,    \
                             ks->k[(schedule)[i_]]);                    \
            GOST89_RVV_ROUND(n20, n21, n22, n23, n10, n11, n12, n13,    \
                             ks->k[(schedule)[i_ + 1]]);                \
        }                                                               \
    } while (0)

/*
 * Encrypt or decrypt n blocks (at most the vector length of a pass). The
 * output is N2, N1. Magma blocks are big-endian: their byte j is the
 * register 7 - j.
 */
static void gost89_rvv_pass(const gost89_rvv_ks * ks, const int *schedule,
                            int magma, const byte * in, byte * out,
                            size_t n)
{
    size_t vl = gost_rvv_vl();
    GOST89_RVV_TABLES;
    gost_rvv_t n10, n11, n12, n13, n20, n21, n22, n23;

    if (magma) {
        GOST_RVV_LOAD8(in, 8, n, n23, n22, n21, n20, n13, n12, n11, n10);
        GOST89_RVV_ROUNDS(schedule);
        GOST_RVV_STORE8(out, 8, n, n13, n12, n11, n10, n23, n22, n21, n20);
    } else {
        GOST_RVV_LOAD8(in, 8, n, n10, n11, n12, n13, n20, n21, n22, n23);
        GOST89_RVV_ROUNDS(schedule);
        GOST_RVV_STORE8(out, 8, n, n20, n21, n22, n23, n10, n11, n12, n13);
    }
}

/*
 * CBC decryption of n blocks: c is the previous ciphertext block followed by
 * the n ciphertext blocks, out = D(c[1..n]) ^ c[0..n-1].
 */
static void gost89_rvv_cbc_pass(const gost89_rvv_ks * ks, int magma,
                                 const byte * c, byte * out, size_t n)
{
    const int *schedule = gost89_rvv_dec_schedule;
    size_t vl = gost_rvv_vl();
    GOST89_RVV_TABLES;
    gost_rvv_t n10, n11, n12, n13, n20, n21, n22, n23;
    gost_rvv_t p0, p1, p2, p3, p4, p5, p6, p7;

    if (magma)
        GOST_RVV_LOAD8(c + 8, 8, n, n23, n22, n21, n20, n13, n12, n11, n10);
    else
        GOST_RVV_LOAD8(c + 8, 8, n, n10, n11, n12, n13, n20, n21, n22, n23);
    GOST89_RVV_ROUNDS(schedule);
    GOST_RVV_LOAD8(c, 8, n, p0, p1, p2, p3, p4, p5, p6, p7);
    if (magma) {
        p0 = GOST_RVV(vxor_vv)(p0, n13, vl);
        p1 = GOST_RVV(vxor_vv)(p1, n12, vl);
        p2 = GOST_RVV(vxor_vv)(p2, n11, vl);
        p3 = GOST_RVV(vxor_vv)(p3, n10, vl);
        p4 = GOST_RVV(vxor_vv)(p4, n23, vl);
        p5 = GOST_RVV(vxor_vv)(p5, n22, vl);
        p6 = GOST_RVV(vxor_vv)(p6, n21, vl);
        p7 = GOST_RVV(vxor_vv)(p7, n20, vl);
    } else {
        p0 = GOST_RVV(vxor_vv)(p0, n20, vl);
        p1 = GOST_RVV(vxor_vv)(p1, n21, vl);
        p2 = GOST_RVV(vxor_vv)(p2, n22, vl);
        p3 = GOST_RVV(vxor_vv)(p3, n23, vl);
        p4 = GOST_RVV(vxor_vv)(p4, n10, vl);
        p5 = GOST_RVV(vxor_vv)(p5, n11, vl);
        p6 = GOST_RVV(vxor_vv)(p6, n12, vl);
        p7 = GOST_RVV(vxor_vv)(p7, n13, vl);
    }
    GOST_RVV_STORE8(out, 8, n, p0, p1, p2, p3, p4, p5, p6, p7);
}

/*
 * Magma CTR of n blocks with the counters ctr, ctr + 1, ...: made in the
 * byte registers (the 64-bit value is N2:N1, its byte q is register q).
 */
static void gost89_rvv_ctr_pass(const gost89_rvv_ks * ks, uint64_t ctr,
                                const byte * in, byte * out, size_t n)
{
    const int *schedule = gost89_rvv_enc_schedule;
    size_t vl = gost_rvv_vl();
    GOST89_RVV_TABLES;
    gost_rvv_t n10, n11, n12, n13, n20, n21, n22, n23, zero;
    gost_rvv_t p0, p1, p2, p3, p4, p5, p6, p7;
    gost_rvv_mask_t c;

    /* lane i: ctr + i, carried through the bytes */
    zero = GOST_RVV(vmv_v_x)(0, vl);
    n10 = GOST_RVV(vid_v)(vl);
    c = GOST_RVVB(vmadc_vx)(n10, (byte)ctr, vl);
    n10 = GOST_RVV(vadd_vx)(n10, (byte)ctr, vl);
#define GOST89_RVV_CTR_BYTE(x, q) do {                                  \
        x = GOST_RVV(vadc_vxm)(zero, (byte)(ctr >> (8 * (q))), c, vl);  \
        c = GOST_RVVB(vmadc_vxm)(zero, (byte)(ctr >> (8 * (q))), c, vl); \
    } while (0)
    GOST89_RVV_CTR_BYTE(n11, 1);
    GOST89_RVV_CTR_BYTE(n12, 2);
    GOST89_RVV_CTR_BYTE(n13, 3);
    GOST89_RVV_CTR_BYTE(n20, 4);
    GOST89_RVV_CTR_BYTE(n21, 5);
    GOST89_RVV_CTR_BYTE(n22, 6);
    n23 = GOST_RVV(vadc_vxm)(zero, (byte)(ctr >> 56), c, vl);
#undef GOST89_RVV_CTR_BYTE

    GOST89_RVV_ROUNDS(schedule);

    /* keystream N2:N1 big-endian */
    GOST_RVV_LOAD8(in, 8, n, p0, p1, p2, p3, p4, p5, p6, p7);
    p0 = GOST_RVV(vxor_vv)(p0, n13, vl);
    p1 = GOST_RVV(vxor_vv)(p1, n12, vl);
    p2 = GOST_RVV(vxor_vv)(p2, n11, vl);
    p3 = GOST_RVV(vxor_vv)(p3, n10, vl);
    p4 = GOST_RVV(vxor_vv)(p4, n23, vl);
    p5 = GOST_RVV(vxor_vv)(p5, n22, vl);
    p6 = GOST_RVV(vxor_vv)(p6, n21, vl);
    p7 = GOST_RVV(vxor_vv)(p7, n20, vl);
    GOST_RVV_STORE8(out, 8, n, p0, p1, p2, p3, p4, p5, p6, p7);
}

typedef void (*gost89_block_func) (gost_ctx * c, const byte * in,
                                   byte * out);

/* ECB; short inputs are processed by the table implementation */
static void gost89_rvv_blocks(gost_ctx * c, const byte * in, byte * out,
                              size_t blocks, int decrypt, int magma)
{
    const int *schedule = decrypt ? gost89_rvv_dec_schedule
        : gost89_rvv_enc_schedule;
    gost89_rvv_ks ks;
    gost89_block_func func;
    size_t i, n, vl;

    if (blocks < GOST89_RVV_MIN_BLOCKS) {
        if (magma)
            func = decrypt ? magmadecrypt : magmacrypt;
        else
            func = decrypt ? gostdecrypt : gostcrypt;
        for (i = 0; i < blocks; i++)
            func(c, in + 8 * i, out + 8 * i);
        return;
    }

    gost89_rvv_setup(c, &ks);
    vl = gost_rvv_vl();
    for (; blocks > 0; blocks -= n) {
        n = blocks < vl ? blocks : vl;
        gost89_rvv_pass(&ks, schedule, magma, in, out, n);
        in += n * 8;
        out += n * 8;
    }
    gost89_rvv_wipe(&ks, sizeof(ks));
}

GOST_SIMD_WIPE void gost_enc_rvv(gost_ctx * c, const byte * in, byte * out,
                                 size_t blocks)
{
    gost89_rvv_blocks(c, in, out, blocks, 0, 0);
}

GOST_SIMD_WIPE void gost_dec_rvv(gost_ctx * c, const byte * in, byte * out,
                                 size_t blocks)
{
    gost89_rvv_blocks(c, in, out, blocks, 1, 0);
}

GOST_SIMD_WIPE void magma_enc_rvv(gost_ctx * c, const byte * in, byte * out,
                                  size_t blocks)
{
    gost89_rvv_blocks(c, in, out, blocks, 0, 1);
}

GOST_SIMD_WIPE void magma_dec_rvv(gost_ctx * c, const byte * in, byte * out,
                                  size_t blocks)
{
    gost89_rvv_blocks(c, in, out, blocks, 1, 1);
}

static void gost89_rvv_dec_cbc(gost_ctx * c, byte * iv, const byte * in,
                               byte * out, size_t blocks, int magma)
{
    gost89_rvv_ks ks;
    /* the previous ciphertext block and a copy of a pass (out may be in) */
    byte buf[8 + 256 * 8];
    size_t n, vl;

    gost89_rvv_setup(c, &ks);
    vl = gost_rvv_vl();
    memcpy(buf, iv, 8);
    for (; blocks > 0; blocks -= n) {
        n = blocks < vl ? blocks : vl;
        memcpy(buf + 8, in, n * 8);
        gost89_rvv_cbc_pass(&ks, magma, buf, out, n);
        memcpy(buf, buf + n * 8, 8);
        in += n * 8;
        out += n * 8;
    }
    memcpy(iv, buf, 8);
    gost89_rvv_wipe(&ks, sizeof(ks));
}

GOST_SIMD_WIPE void gost_dec_cbc_rvv(gost_ctx * c, byte * iv,
                                     const byte * in, byte * out,
                                     size_t blocks)
{
    gost89_rvv_dec_cbc(c, iv, in, out, blocks, 0);
}

GOST_SIMD_WIPE void magma_dec_cbc_rvv(gost_ctx * c, byte * iv,
                                      const byte * in, byte * out,
                                      size_t blocks)
{
    gost89_rvv_dec_cbc(c, iv, in, out, blocks, 1);
}

GOST_SIMD_WIPE void magma_ctr_rvv(gost_ctx * c, byte * iv, const byte * in,
                                  byte * out, size_t blocks, byte * last)
{
    gost89_rvv_ks ks;
    uint64_t ctr = 0;
    byte tail[8];
    size_t i, n, vl;
    int j;

    if (blocks < GOST89_RVV_MIN_BLOCKS) {
        for (i = 0; i < blocks; i++) {
            byte buf[8];

            magmacrypt(c, iv, buf);
            for (j = 0; j < 8; j++)
                out[8 * i + j] = in[8 * i + j] ^ buf[j];
            for (j = 7; j >= 0; j--) {
                if (++iv[j] != 0)
                    break;
            }
            if (last != NULL)
                memcpy(last, buf, 8);
        }
        return;
    }

    for (j = 0; j < 8; j++)
        ctr = ctr << 8 | iv[j];
    gost89_rvv_setup(c, &ks);
    vl = gost_rvv_vl();
    for (; blocks > 0; blocks -= n) {
        n = blocks < vl ? blocks : vl;
        /* the last keystream block is out ^ in, in may be out */
        if (last != NULL && n == blocks)
            memcpy(tail, in + (n - 1) * 8, 8);
        gost89_rvv_ctr_pass(&ks, ctr, in, out, n);
        if (last != NULL && n == blocks) {
            for (j = 0; j < 8; j++)
                last[j] = out[(n - 1) * 8 + j] ^ tail[j];
        }
        ctr += n;
        in += n * 8;
        out += n * 8;
    }
    for (j = 7; j >= 0; j--, ctr >>= 8)
        iv[j] = (byte)ctr;
    gost89_rvv_wipe(&ks, sizeof(ks));
}

GOST_SIMD_WIPE void gost89_rvv_xor(byte * out, const byte * in,
                                   const byte * gamma, size_t len)
{
    while (len > 0) {
        size_t vl = __riscv_vsetvl_e8m8(len);
        vuint8m8_t a = __riscv_vle8_v_u8m8(in, vl);
        vuint8m8_t b = __riscv_vle8_v_u8m8(gamma, vl);

        __riscv_vse8_v_u8m8(out, __riscv_vxor_vv_u8m8(a, b, vl), vl);
        in += vl;
        gamma += vl;
        out += vl;
        len -= vl;
    }
}

#endif                          /* GOST_RISCV64_RVV */
