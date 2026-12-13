/**********************************************************************
 *                        gost89_neon.c                               *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *     NEON implementation of GOST 28147-89 and Magma (GOST R         *
 *     34.12-2015) block ciphers, and the modes built on the          *
 *     byte-sliced kernels (NEON here, SVE2 in gost89_sve2.c)         *
 **********************************************************************/
/*-
 * Two groups of 16 blocks are processed at once in a byte-sliced layout:
 * register j of a group holds byte j of its 16 blocks (0..3 are the bytes
 * of N1 from the least significant, 4..7 those of N2). Two groups hide the
 * latency of a round, whose operations depend on each other.
 *
 * Every register needs the same 4-bit S-boxes for all its bytes, so one
 * round of
 *
 *     N2 ^= ROL11(S(N1 + K))
 *
 * is made with
 *  - addition modulo 2^32, the carries between the byte registers made
 *    with a carry-lookahead: a byte a + k carries out when a > 255 - k,
 *    or when a == 255 - k and a carry comes in (one BSL);
 *  - 12 TBL: rotation by 11 is rotation by a byte (register renaming) and
 *    by 3 bits, the latter is folded into the S-box tables: output byte q
 *    is (S(x[q-1]) << 3 | S(x[q-2]) >> 5) & 0xff and only the high nibble
 *    of S(x[q-2]) contributes to the second part.
 * LD4/ST4 with UZP1/UZP2 and ZIP1/ZIP2 transpose the blocks.
 *
 * No secret-dependent memory accesses or branches are made.
 */
#include <string.h>
#include "gost89_aarch64.h"
#include "gost_cpucap.h"
#include "gost_simd_wipe.h"

#ifdef GOST89_NEON

# include <arm_neon.h>

# define GOST89_NEON_BATCH_BYTES (GOST89_AARCH64_MAX_BLOCKS * 8)

int gost89_neon_supported(void)
{
    return GOST_CPUCAP_HAS(GOST_CPUCAP_ARM_NEON);
}

int gost89_sve2_supported(void)
{
# if defined(GOST_AARCH64_SVE2)
    return GOST_CPUCAP_HAS(GOST_CPUCAP_ARM_NEON | GOST_CPUCAP_ARM_SVE2);
# else
    return 0;
# endif
}

/* memset called through volatile pointer is not optimized out */
static void *(*const volatile gost89_neon_memset) (void *, int, size_t) =
    memset;

static void gost89_neon_wipe(void *p, size_t len)
{
    gost89_neon_memset(p, 0, len);
}

/* Build tables from preprocessed S-boxes and key of gost_ctx */
static void gost89_neon_setup(gost_ctx * c, gost89_aarch64_ks * ks)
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

        for (p = 0; p < 4; p++) {
            ks->k[i][p] = (byte)(k >> (8 * p));
            ks->nk[i][p] = (byte)(255 - ks->k[i][p]);
        }
    }
}

typedef struct {
    uint8x16_t lo[4], hi[4], hi2[4];
} gost89_neon_tables;

/*
 * b ^= ROL11(S(a + k)), a and b are 4 byte registers each, k is round key
 * r of ks
 */
static inline void gost89_neon_round(const uint8x16_t * a, uint8x16_t * b,
                                     const gost89_aarch64_ks * ks, int r,
                                     const gost89_neon_tables * t)
{
    const uint8x16_t m0f = vdupq_n_u8(0x0f);
    uint8x16_t s0, s1, s2, s3, c, nk;

    nk = vdupq_n_u8(ks->nk[r][0]);
    c = vcgtq_u8(a[0], nk);
    s0 = vaddq_u8(a[0], vdupq_n_u8(ks->k[r][0]));
    s1 = vsubq_u8(vaddq_u8(a[1], vdupq_n_u8(ks->k[r][1])), c);
    nk = vdupq_n_u8(ks->nk[r][1]);
    c = vbslq_u8(vceqq_u8(a[1], nk), c, vcgtq_u8(a[1], nk));
    s2 = vsubq_u8(vaddq_u8(a[2], vdupq_n_u8(ks->k[r][2])), c);
    nk = vdupq_n_u8(ks->nk[r][2]);
    c = vbslq_u8(vceqq_u8(a[2], nk), c, vcgtq_u8(a[2], nk));
    s3 = vsubq_u8(vaddq_u8(a[3], vdupq_n_u8(ks->k[r][3])), c);

# define GOST89_NEON_OUT(q, l, h, sl, sh2) \
    b[q] = veorq_u8(b[q], vorrq_u8(vorrq_u8( \
        vqtbl1q_u8(t->lo[l], vandq_u8(sl, m0f)), \
        vqtbl1q_u8(t->hi[l], vshrq_n_u8(sl, 4))), \
        vqtbl1q_u8(t->hi2[h], vshrq_n_u8(sh2, 4))))

    /* b[q] ^= S(s[q - 1]) << 3 | S(s[q - 2]) >> 5 */
    GOST89_NEON_OUT(0, 3, 2, s3, s2);
    GOST89_NEON_OUT(1, 0, 3, s0, s3);
    GOST89_NEON_OUT(2, 1, 0, s1, s0);
    GOST89_NEON_OUT(3, 2, 1, s2, s1);
# undef GOST89_NEON_OUT
}

/*
 * 16 blocks into byte registers: LD4 gives byte k of every 4-byte half,
 * UZP1/UZP2 separate the halves. Magma blocks are big-endian: N1 is bytes
 * 7..4 of a block, N2 bytes 3..0.
 */
static inline void gost89_neon_load(const byte * in, int magma,
                                    uint8x16_t * n1, uint8x16_t * n2)
{
    uint8x16x4_t a = vld4q_u8(in), b = vld4q_u8(in + 64);
    int k;

    for (k = 0; k < 4; k++) {
        uint8x16_t u1 = vuzp1q_u8(a.val[k], b.val[k]);
        uint8x16_t u2 = vuzp2q_u8(a.val[k], b.val[k]);

        if (magma) {
            n1[3 - k] = u2;
            n2[3 - k] = u1;
        } else {
            n1[k] = u1;
            n2[k] = u2;
        }
    }
}

/* The output block is N2, N1: the inverse of gost89_neon_load() */
static inline void gost89_neon_store(byte * out, int magma,
                                     const uint8x16_t * n1,
                                     const uint8x16_t * n2)
{
    uint8x16x4_t a, b;
    int k;

    for (k = 0; k < 4; k++) {
        uint8x16_t u1 = magma ? n1[3 - k] : n2[k];
        uint8x16_t u2 = magma ? n2[3 - k] : n1[k];

        a.val[k] = vzip1q_u8(u1, u2);
        b.val[k] = vzip2q_u8(u1, u2);
    }
    vst4q_u8(out, a);
    vst4q_u8(out + 64, b);
}

static const int gost89_neon_enc_schedule[32] = {
    0, 1, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3, 4, 5, 6, 7,
    0, 1, 2, 3, 4, 5, 6, 7, 7, 6, 5, 4, 3, 2, 1, 0
};

static const int gost89_neon_dec_schedule[32] = {
    0, 1, 2, 3, 4, 5, 6, 7, 7, 6, 5, 4, 3, 2, 1, 0,
    7, 6, 5, 4, 3, 2, 1, 0, 7, 6, 5, 4, 3, 2, 1, 0
};

/* 32 blocks, two groups of 16 */
static void gost89_neon_crypt32(const gost89_aarch64_ks * ks, int decrypt,
                                int magma, const byte * in, byte * out)
{
    const int *schedule = decrypt ? gost89_neon_dec_schedule
        : gost89_neon_enc_schedule;
    gost89_neon_tables t;
    uint8x16_t x1[4], x2[4], y1[4], y2[4];
    int i;

    for (i = 0; i < 4; i++) {
        t.lo[i] = vld1q_u8(ks->lo[i]);
        t.hi[i] = vld1q_u8(ks->hi[i]);
        t.hi2[i] = vld1q_u8(ks->hi2[i]);
    }
    gost89_neon_load(in, magma, x1, x2);
    gost89_neon_load(in + 128, magma, y1, y2);
    /* Instead of swapping halves, swap roles each round */
    for (i = 0; i < 32; i += 2) {
        gost89_neon_round(x1, x2, ks, schedule[i], &t);
        gost89_neon_round(y1, y2, ks, schedule[i], &t);
        gost89_neon_round(x2, x1, ks, schedule[i + 1], &t);
        gost89_neon_round(y2, y1, ks, schedule[i + 1], &t);
    }
    gost89_neon_store(out, magma, x1, x2);
    gost89_neon_store(out + 128, magma, y1, y2);
}

/* Prepared once per call */
typedef struct {
    gost89_aarch64_ks ks;
    /* blocks per pass: 32 (NEON) or 2 * VL (SVE2) */
    size_t batch;
    int sve2;
} gost89_neon_state;

static void gost89_neon_init(gost_ctx * c, gost89_neon_state * st)
{
    gost89_neon_setup(c, &st->ks);
    st->sve2 = 0;
    st->batch = GOST89_NEON_PARALLEL_BLOCKS;
# if defined(GOST_AARCH64_SVE2)
    if (gost89_sve2_supported()) {
        st->sve2 = 1;
        st->batch = 2 * gost_aarch64_sve2_vl();
    }
# endif
}

static void gost89_neon_done(gost89_neon_state * st)
{
    gost89_neon_wipe(&st->ks, sizeof(st->ks));
}

/*
 * Any number of blocks: whole SVE2 passes (2 * VL blocks), then NEON
 * passes (32 blocks), the last one padded in a buffer
 */
static void gost89_neon_group(const gost89_neon_state * st, int decrypt,
                              int magma, const byte * in, byte * out,
                              size_t blocks)
{
    byte buf[GOST89_NEON_PARALLEL_BLOCKS * 8];
    const size_t n = GOST89_NEON_PARALLEL_BLOCKS;

# if defined(GOST_AARCH64_SVE2)
    if (st->sve2) {
        for (; blocks >= st->batch; blocks -= st->batch) {
            gost89_sve2_crypt(&st->ks, in, out, decrypt, magma);
            in += st->batch * 8;
            out += st->batch * 8;
        }
    }
# endif
    for (; blocks >= n; blocks -= n) {
        gost89_neon_crypt32(&st->ks, decrypt, magma, in, out);
        in += n * 8;
        out += n * 8;
    }
    if (blocks > 0) {
        memset(buf, 0, sizeof(buf));
        memcpy(buf, in, blocks * 8);
        gost89_neon_crypt32(&st->ks, decrypt, magma, buf, buf);
        memcpy(out, buf, blocks * 8);
        gost89_neon_wipe(buf, sizeof(buf));
    }
}

typedef void (*gost89_block_func) (gost_ctx * c, const byte * in,
                                   byte * out);

/* ECB; short inputs are processed by the table implementation */
static void gost89_neon_blocks(gost_ctx * c, const byte * in, byte * out,
                               size_t blocks, int decrypt, int magma)
{
    gost89_neon_state st;
    gost89_block_func func;
    size_t i;

    if (blocks < GOST89_NEON_MIN_BLOCKS) {
        if (magma)
            func = decrypt ? magmadecrypt : magmacrypt;
        else
            func = decrypt ? gostdecrypt : gostcrypt;
        for (i = 0; i < blocks; i++)
            func(c, in + 8 * i, out + 8 * i);
        return;
    }
    gost89_neon_init(c, &st);
    gost89_neon_group(&st, decrypt, magma, in, out, blocks);
    gost89_neon_done(&st);
}

GOST_SIMD_WIPE void gost_enc_neon(gost_ctx * c, const byte * in, byte * out,
                                  size_t blocks)
{
    gost89_neon_blocks(c, in, out, blocks, 0, 0);
}

GOST_SIMD_WIPE void gost_dec_neon(gost_ctx * c, const byte * in, byte * out,
                                  size_t blocks)
{
    gost89_neon_blocks(c, in, out, blocks, 1, 0);
}

GOST_SIMD_WIPE void magma_enc_neon(gost_ctx * c, const byte * in, byte * out,
                                   size_t blocks)
{
    gost89_neon_blocks(c, in, out, blocks, 0, 1);
}

GOST_SIMD_WIPE void magma_dec_neon(gost_ctx * c, const byte * in, byte * out,
                                   size_t blocks)
{
    gost89_neon_blocks(c, in, out, blocks, 1, 1);
}

static void gost89_neon_dec_cbc(gost_ctx * c, byte * iv, const byte * in,
                                byte * out, size_t blocks, int magma)
{
    gost89_neon_state st;
    /* Copy of the ciphertext, out may overlap in */
    byte buf[GOST89_NEON_BATCH_BYTES];
    size_t n, i;

    gost89_neon_init(c, &st);
    for (; blocks > 0; blocks -= n) {
        n = blocks < st.batch ? blocks : st.batch;
        memcpy(buf, in, n * 8);
        gost89_neon_group(&st, 1, magma, buf, out, n);
        for (i = 0; i < 8; i++)
            out[i] ^= iv[i];
        gost89_neon_xor(out + 8, out + 8, buf, (n - 1) * 8);
        memcpy(iv, buf + (n - 1) * 8, 8);
        in += n * 8;
        out += n * 8;
    }
    gost89_neon_done(&st);
}

GOST_SIMD_WIPE void gost_dec_cbc_neon(gost_ctx * c, byte * iv, const byte * in,
                                      byte * out, size_t blocks)
{
    gost89_neon_dec_cbc(c, iv, in, out, blocks, 0);
}

GOST_SIMD_WIPE void magma_dec_cbc_neon(gost_ctx * c, byte * iv,
                                       const byte * in, byte * out,
                                       size_t blocks)
{
    gost89_neon_dec_cbc(c, iv, in, out, blocks, 1);
}

static void gost89_neon_ctr(gost_ctx * c, byte * iv, const byte * in,
                            byte * out, size_t blocks, byte * last)
{
    gost89_neon_state st;
    byte buf[GOST89_NEON_BATCH_BYTES];
    size_t n, i;
    int j;
    uint64_t ctr = 0;

    gost89_neon_init(c, &st);
    /* 64-bit big-endian counter */
    for (j = 0; j < 8; j++)
        ctr = ctr << 8 | iv[j];

    for (; blocks > 0; blocks -= n) {
        n = blocks < st.batch ? blocks : st.batch;
        /* 2 counter blocks per register, bytes swapped to big-endian */
        for (i = 0; i < n; i += 2) {
            uint64x2_t v = vaddq_u64(vdupq_n_u64(ctr),
                                     vcombine_u64(vcreate_u64(i),
                                                  vcreate_u64(i + 1)));

            vst1q_u8(buf + 8 * i, vrev64q_u8(vreinterpretq_u8_u64(v)));
        }
        ctr += n;
        gost89_neon_group(&st, 0, 1, buf, buf, n);
        gost89_neon_xor(out, in, buf, n * 8);
        if (last != NULL && n == blocks)
            memcpy(last, buf + (n - 1) * 8, 8);
        in += n * 8;
        out += n * 8;
    }
    for (j = 7; j >= 0; j--, ctr >>= 8)
        iv[j] = (byte)ctr;
    gost89_neon_wipe(buf, sizeof(buf));
    gost89_neon_done(&st);
}

GOST_SIMD_WIPE void magma_ctr_neon(gost_ctx * c, byte * iv, const byte * in,
                                   byte * out, size_t blocks, byte * last)
{
    size_t i;
    int j;

    if (blocks < GOST89_NEON_MIN_BLOCKS) {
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
    gost89_neon_ctr(c, iv, in, out, blocks, last);
}

GOST_SIMD_WIPE void gost89_neon_xor(byte * out, const byte * in,
                                    const byte * gamma, size_t len)
{
    size_t i;

    for (i = 0; i + 16 <= len; i += 16)
        vst1q_u8(out + i, veorq_u8(vld1q_u8(in + i), vld1q_u8(gamma + i)));
    for (; i < len; i++)
        out[i] = in[i] ^ gamma[i];
}

#endif                          /* GOST89_NEON */
