/*
 * GOST 28147-89 / Magma for RISC-V without V: the table code of gost89.c
 * (gostcrypt(), gostdecrypt(), magmacrypt(), magmadecrypt()) compiled with
 * Zba and Zbb (see riscv64.cmake). The four lookups of a round index the
 * tables with sh2add, the rotation by 11 is roriw, the byte swaps of the
 * Magma byte order are rev8: about 15% fewer instructions per block.
 * This file is distributed under the same license as OpenSSL
 *
 * The rounds are those of gost89.c; the multi-block functions of
 * GOST89_HW (gost89_hw.h) let the whole loop run in this file.
 */
#include <stdint.h>
#include <string.h>
#include "gost_zbb.h"

#ifdef GOST_RISCV64_ZBB

/* the round function of gost89.c */
# define GOST89_ZBB_F(c, x) \
    gost89_zbb_rotl11((c)->k87[(x) >> 24 & 255] | (c)->k65[(x) >> 16 & 255] | \
                      (c)->k43[(x) >> 8 & 255] | (c)->k21[(x) & 255])

static inline word32 gost89_zbb_rotl11(word32 x)
{
    return x << 11 | x >> (32 - 11);
}

/* two rounds with the subkeys a and b */
# define GOST89_ZBB_R2(a, b) do {                                       \
        word32 t_ = n1 + c->key[a] + c->mask[a];                        \
        n2 ^= GOST89_ZBB_F(c, t_);                                      \
        t_ = n2 + c->key[b] + c->mask[b];                               \
        n1 ^= GOST89_ZBB_F(c, t_);                                      \
    } while (0)
# define GOST89_ZBB_UP                                                  \
    GOST89_ZBB_R2(0, 1); GOST89_ZBB_R2(2, 3);                           \
    GOST89_ZBB_R2(4, 5); GOST89_ZBB_R2(6, 7)
# define GOST89_ZBB_DOWN                                                \
    GOST89_ZBB_R2(7, 6); GOST89_ZBB_R2(5, 4);                           \
    GOST89_ZBB_R2(3, 2); GOST89_ZBB_R2(1, 0)

/*
 * 32 rounds of the halves n1, n2 (named as in the GOST): the result is
 * (n2, n1), as gostcrypt() stores it
 */
static inline uint64_t gost89_zbb_enc(const gost_ctx * c, word32 n1,
                                      word32 n2)
{
    GOST89_ZBB_UP;
    GOST89_ZBB_UP;
    GOST89_ZBB_UP;
    GOST89_ZBB_DOWN;
    return (uint64_t)n1 << 32 | n2;
}

static inline uint64_t gost89_zbb_dec(const gost_ctx * c, word32 n1,
                                      word32 n2)
{
    GOST89_ZBB_UP;
    GOST89_ZBB_DOWN;
    GOST89_ZBB_DOWN;
    GOST89_ZBB_DOWN;
    return (uint64_t)n1 << 32 | n2;
}

/*
 * Blocks as 64-bit numbers: GOST 28147-89 byte order is little-endian (n1
 * the low half), Magma is big-endian (n1 the low half too); the compilers
 * turn these byte loops into byte loads, as the data may be misaligned.
 */
static inline uint64_t gost89_zbb_le64(const byte * p)
{
    uint64_t v = 0;
    int i;

    for (i = 7; i >= 0; i--)
        v = v << 8 | p[i];
    return v;
}

static inline void gost89_zbb_st_le64(byte * p, uint64_t v)
{
    int i;

    for (i = 0; i < 8; i++, v >>= 8)
        p[i] = (byte)v;
}

static inline uint64_t gost89_zbb_be64(const byte * p)
{
    uint64_t v = 0;
    int i;

    for (i = 0; i < 8; i++)
        v = v << 8 | p[i];
    return v;
}

static inline void gost89_zbb_st_be64(byte * p, uint64_t v)
{
    int i;

    for (i = 7; i >= 0; i--, v >>= 8)
        p[i] = (byte)v;
}

/* one block of value v (n1 the low half), encrypted or decrypted */
static inline uint64_t gost89_zbb_block(const gost_ctx * c, uint64_t v,
                                        int dec)
{
    return dec ? gost89_zbb_dec(c, (word32)v, (word32)(v >> 32))
        : gost89_zbb_enc(c, (word32)v, (word32)(v >> 32));
}

static void gost89_zbb_ecb(gost_ctx * c, const byte * in, byte * out,
                           size_t blocks, int dec, int magma)
{
    for (; blocks > 0; blocks--, in += 8, out += 8) {
        if (magma)
            gost89_zbb_st_be64(out, gost89_zbb_block(c, gost89_zbb_be64(in), dec));
        else
            gost89_zbb_st_le64(out, gost89_zbb_block(c, gost89_zbb_le64(in), dec));
    }
}

void gost_enc_zbb(gost_ctx * c, const byte * in, byte * out, size_t blocks)
{
    gost89_zbb_ecb(c, in, out, blocks, 0, 0);
}

void gost_dec_zbb(gost_ctx * c, const byte * in, byte * out, size_t blocks)
{
    gost89_zbb_ecb(c, in, out, blocks, 1, 0);
}

void magma_enc_zbb(gost_ctx * c, const byte * in, byte * out, size_t blocks)
{
    gost89_zbb_ecb(c, in, out, blocks, 0, 1);
}

void magma_dec_zbb(gost_ctx * c, const byte * in, byte * out, size_t blocks)
{
    gost89_zbb_ecb(c, in, out, blocks, 1, 1);
}

/* CBC decryption; out may be in, so each block is read before the store */
static void gost89_zbb_dec_cbc(gost_ctx * c, byte * iv, const byte * in,
                               byte * out, size_t blocks, int magma)
{
    uint64_t prev = magma ? gost89_zbb_be64(iv) : gost89_zbb_le64(iv);

    for (; blocks > 0; blocks--, in += 8, out += 8) {
        uint64_t x = magma ? gost89_zbb_be64(in) : gost89_zbb_le64(in);
        uint64_t p = gost89_zbb_block(c, x, 1) ^ prev;

        prev = x;
        if (magma)
            gost89_zbb_st_be64(out, p);
        else
            gost89_zbb_st_le64(out, p);
    }
    if (magma)
        gost89_zbb_st_be64(iv, prev);
    else
        gost89_zbb_st_le64(iv, prev);
}

void gost_dec_cbc_zbb(gost_ctx * c, byte * iv, const byte * in, byte * out,
                      size_t blocks)
{
    gost89_zbb_dec_cbc(c, iv, in, out, blocks, 0);
}

void magma_dec_cbc_zbb(gost_ctx * c, byte * iv, const byte * in, byte * out,
                       size_t blocks)
{
    gost89_zbb_dec_cbc(c, iv, in, out, blocks, 1);
}

/* the counter is the block itself (big-endian, Magma byte order) */
void magma_ctr_zbb(gost_ctx * c, byte * iv, const byte * in, byte * out,
                   size_t blocks, byte * last)
{
    uint64_t ctr = gost89_zbb_be64(iv), ks = 0;

    for (; blocks > 0; blocks--, in += 8, out += 8, ctr++) {
        ks = gost89_zbb_block(c, ctr, 0);
        gost89_zbb_st_be64(out, gost89_zbb_be64(in) ^ ks);
        if (last != NULL && blocks == 1)
            gost89_zbb_st_be64(last, ks);
    }
    gost89_zbb_st_be64(iv, ctr);
}

void gost89_zbb_xor(byte * out, const byte * in, const byte * gamma,
                    size_t len)
{
    size_t i;

    for (i = 0; i + 8 <= len; i += 8) {
        uint64_t a, b;

        memcpy(&a, in + i, 8);
        memcpy(&b, gamma + i, 8);
        a ^= b;
        memcpy(out + i, &a, 8);
    }
    for (; i < len; i++)
        out[i] = in[i] ^ gamma[i];
}

#endif                          /* GOST_RISCV64_ZBB */
