/**********************************************************************
 *                        gost89_ssse3.c                              *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *     SSSE3 implementation of GOST 28147-89 and Magma (GOST R        *
 *     34.12-2015) block ciphers, for CPUs without AVX2               *
 **********************************************************************/
/*-
 * The AVX2 code (gost89_avx2.c) in 128-bit registers: 16 blocks are
 * processed at once in a byte-sliced layout, after transposition register j
 * holds byte j of all 16 blocks (registers 0..3 are bytes of N1 from least
 * to most significant, 4..7 are bytes of N2).
 *
 * In this layout every register needs the same 4-bit S-boxes for all its
 * bytes, so one round of
 *
 *     N2 ^= ROL11(S(N1 + K))
 *
 * is made with
 *  - addition modulo 2^32 with carry propagated between byte registers,
 *  - 12 PSHUFB: rotation by 11 is rotation by a byte (register renaming)
 *    and by 3 bits, the latter is folded into the S-box tables: output
 *    byte q is (S(x[q-1]) << 3 | S(x[q-2]) >> 5) & 0xff and only the high
 *    nibble of S(x[q-2]) contributes to the second part.
 *
 * No secret-dependent memory accesses or branches are made.
 */
#include <string.h>
#include "gost89_ssse3.h"
#include "gost_cpucap.h"
#include "gost_simd_wipe.h"

#ifdef GOST89_SSSE3

# include <immintrin.h>

# if defined(_MSC_VER) && !defined(__clang__)
#  include <intrin.h>
#  define GOST89_SSSE3_TARGET
#  define GOST89_SSSE3_INLINE __inline
# else
#  define GOST89_SSSE3_TARGET __attribute__((target("ssse3")))
#  define GOST89_SSSE3_INLINE __inline__
# endif

# define GOST89_SSSE3_BATCH_BYTES (GOST89_SSSE3_PARALLEL_BLOCKS * 8)
# define GOST89_SSSE3_CHUNK_BYTES (GOST89_SSSE3_CHUNK_BLOCKS * 8)

/* Expanded key and S-box tables for the SSSE3 code */
typedef struct {
    /* Round key bytes: k[i][j] is byte j of key[i] + mask[i] */
    byte k[8][4];
    /*
     * Rotated S-box tables, 16 bytes each, for every S-box byte position p:
     * lo[p][x] = S_p(x) << 3, hi[p][x] = S_p(x << 4) << 3,
     * hi2[p][x] = S_p(x << 4) >> 5 (all truncated to a byte)
     */
    byte lo[4][16];
    byte hi[4][16];
    byte hi2[4][16];
} gost89_ssse3_ks;

int gost89_ssse3_supported(void)
{
    return GOST_CPUCAP_HAS(GOST_CPUCAP_X86_SSSE3);
}

/* memset called through volatile pointer is not optimized out */
static void *(*const volatile gost89_ssse3_memset) (void *, int, size_t) =
    memset;

static void gost89_ssse3_wipe(void *p, size_t len)
{
    gost89_ssse3_memset(p, 0, len);
}

/* Build tables from preprocessed S-boxes and key of gost_ctx */
static void gost89_ssse3_setup(gost_ctx * c, gost89_ssse3_ks * ks)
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
}

# define GOST89_K128(name) gost89_ssse3_##name
# define GOST89_K128_TARGET GOST89_SSSE3_TARGET
# define GOST89_K128_INLINE GOST89_SSSE3_INLINE
# define GOST89_K128_KS gost89_ssse3_ks
# include "gost89_x86_128_kernel.h"

static const int gost89_ssse3_enc_schedule[32] = {
    0, 1, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3, 4, 5, 6, 7,
    0, 1, 2, 3, 4, 5, 6, 7, 7, 6, 5, 4, 3, 2, 1, 0
};

static const int gost89_ssse3_dec_schedule[32] = {
    0, 1, 2, 3, 4, 5, 6, 7, 7, 6, 5, 4, 3, 2, 1, 0,
    7, 6, 5, 4, 3, 2, 1, 0, 7, 6, 5, 4, 3, 2, 1, 0
};

typedef void (*gost89_block_func) (gost_ctx * c, const byte * in,
                                   byte * out);

/* Expanded key schedule, prepared once per call */
typedef struct {
    gost89_ssse3_ks ks;
    gost89_ssse3_rk rk[8];
    gost89_ssse3_tables tbl;
} gost89_ssse3_state;

GOST89_SSSE3_TARGET
static void gost89_ssse3_init(gost_ctx * c, gost89_ssse3_state * st)
{
    gost89_ssse3_setup(c, &st->ks);
    gost89_ssse3_round_keys(&st->ks, st->rk, &st->tbl);
}

static void gost89_ssse3_done(gost89_ssse3_state * st)
{
    gost89_ssse3_wipe(st, sizeof(*st));
}

/*
 * Process blocks by passes of 16, a partial pass is padded in a local
 * buffer.
 */
GOST89_SSSE3_TARGET
static void gost89_ssse3_group(const gost89_ssse3_state * st, int decrypt,
                               int magma, const byte * in, byte * out,
                               size_t blocks)
{
    const int *schedule = decrypt ? gost89_ssse3_dec_schedule
        : gost89_ssse3_enc_schedule;
    byte buf[GOST89_SSSE3_BATCH_BYTES];
    size_t n;

    for (; blocks > 0; blocks -= n) {
        n = blocks < GOST89_SSSE3_PARALLEL_BLOCKS ? blocks
            : GOST89_SSSE3_PARALLEL_BLOCKS;
        if (n == GOST89_SSSE3_PARALLEL_BLOCKS) {
            gost89_ssse3_crypt16(&st->tbl, st->rk, schedule, magma, in, out);
        } else {
            memset(buf, 0, sizeof(buf));
            memcpy(buf, in, n * 8);
            gost89_ssse3_crypt16(&st->tbl, st->rk, schedule, magma, buf, buf);
            memcpy(out, buf, n * 8);
            gost89_ssse3_wipe(buf, sizeof(buf));
        }
        in += n * 8;
        out += n * 8;
    }
}

/*
 * ECB processing. Short inputs are processed by the table implementation.
 */
GOST89_SSSE3_TARGET
static void gost89_ssse3_blocks(gost_ctx * c, const byte * in, byte * out,
                                size_t blocks, int decrypt, int magma)
{
    gost89_ssse3_state st;
    gost89_block_func func;
    size_t i;

    if (blocks < GOST89_SSSE3_MIN_BLOCKS) {
        if (magma)
            func = decrypt ? magmadecrypt : magmacrypt;
        else
            func = decrypt ? gostdecrypt : gostcrypt;
        for (i = 0; i < blocks; i++)
            func(c, in + 8 * i, out + 8 * i);
        return;
    }

    gost89_ssse3_init(c, &st);
    gost89_ssse3_group(&st, decrypt, magma, in, out, blocks);
    gost89_ssse3_done(&st);
}

GOST89_SSSE3_TARGET GOST_SIMD_WIPE void gost_enc_ssse3(gost_ctx * c, const byte * in, byte * out, size_t blocks)
{
    gost89_ssse3_blocks(c, in, out, blocks, 0, 0);
}

GOST89_SSSE3_TARGET GOST_SIMD_WIPE void gost_dec_ssse3(gost_ctx * c, const byte * in, byte * out, size_t blocks)
{
    gost89_ssse3_blocks(c, in, out, blocks, 1, 0);
}

GOST89_SSSE3_TARGET GOST_SIMD_WIPE void magma_enc_ssse3(gost_ctx * c, const byte * in, byte * out, size_t blocks)
{
    gost89_ssse3_blocks(c, in, out, blocks, 0, 1);
}

GOST89_SSSE3_TARGET GOST_SIMD_WIPE void magma_dec_ssse3(gost_ctx * c, const byte * in, byte * out, size_t blocks)
{
    gost89_ssse3_blocks(c, in, out, blocks, 1, 1);
}

GOST89_SSSE3_TARGET
static void gost89_ssse3_dec_cbc(gost_ctx * c, byte * iv, const byte * in,
                                 byte * out, size_t blocks, int magma)
{
    gost89_ssse3_state st;
    /* Copy of the ciphertext, out may overlap in */
    byte buf[GOST89_SSSE3_CHUNK_BYTES];
    size_t n, i;

    gost89_ssse3_init(c, &st);
    for (; blocks > 0; blocks -= n) {
        n = blocks < GOST89_SSSE3_CHUNK_BLOCKS ? blocks
            : GOST89_SSSE3_CHUNK_BLOCKS;
        memcpy(buf, in, n * 8);
        gost89_ssse3_group(&st, 1, magma, buf, out, n);
        for (i = 0; i < 8; i++)
            out[i] ^= iv[i];
        for (i = 8; i < n * 8; i++)
            out[i] ^= buf[i - 8];
        memcpy(iv, buf + (n - 1) * 8, 8);
        in += n * 8;
        out += n * 8;
    }
    gost89_ssse3_wipe(buf, sizeof(buf));
    gost89_ssse3_done(&st);
}

GOST89_SSSE3_TARGET GOST_SIMD_WIPE void gost_dec_cbc_ssse3(gost_ctx * c, byte * iv, const byte * in, byte * out,
                        size_t blocks)
{
    gost89_ssse3_dec_cbc(c, iv, in, out, blocks, 0);
}

GOST89_SSSE3_TARGET GOST_SIMD_WIPE void magma_dec_cbc_ssse3(gost_ctx * c, byte * iv, const byte * in,
                         byte * out, size_t blocks)
{
    gost89_ssse3_dec_cbc(c, iv, in, out, blocks, 1);
}

GOST89_SSSE3_TARGET
static void gost89_ssse3_ctr(gost_ctx * c, byte * iv, const byte * in,
                             byte * out, size_t blocks, byte * last)
{
    const __m128i bswap =
        _mm_setr_epi8(7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8);
    gost89_ssse3_state st;
    byte buf[GOST89_SSSE3_CHUNK_BYTES];
    size_t n, i;
    int j;
    unsigned long long ctr = 0;

    gost89_ssse3_init(c, &st);

    /* 64-bit big-endian counter */
    for (j = 0; j < 8; j++)
        ctr = ctr << 8 | iv[j];

    for (; blocks > 0; blocks -= n) {
        n = blocks < GOST89_SSSE3_CHUNK_BLOCKS ? blocks
            : GOST89_SSSE3_CHUNK_BLOCKS;
        /* 2 counter blocks per register, bytes swapped to big-endian */
        for (i = 0; i < n; i += 2) {
            __m128i v = _mm_add_epi64(_mm_set1_epi64x((long long)ctr),
                                      _mm_set_epi64x((long long)(i + 1),
                                                     (long long)i));

            gost89_ssse3_store(buf + 8 * i, _mm_shuffle_epi8(v, bswap));
        }
        ctr += n;
        gost89_ssse3_group(&st, 0, 1, buf, buf, n);
        for (i = 0; i + 16 <= n * 8; i += 16) {
            gost89_ssse3_store(out + i, _mm_xor_si128(gost89_ssse3_load(in + i),
                                                      gost89_ssse3_load(buf + i)));
        }
        for (; i < n * 8; i++)
            out[i] = in[i] ^ buf[i];
        if (last != NULL && n == blocks)
            memcpy(last, buf + (n - 1) * 8, 8);
        in += n * 8;
        out += n * 8;
    }
    for (j = 7; j >= 0; j--, ctr >>= 8)
        iv[j] = (byte)ctr;
    gost89_ssse3_wipe(buf, sizeof(buf));
    gost89_ssse3_done(&st);
}

GOST89_SSSE3_TARGET GOST_SIMD_WIPE void gost89_ssse3_xor(byte * out, const byte * in, const byte * gamma,
                      size_t len)
{
    size_t i;

    for (i = 0; i + 16 <= len; i += 16)
        gost89_ssse3_store(out + i, _mm_xor_si128(gost89_ssse3_load(in + i),
                                                  gost89_ssse3_load(gamma + i)));
    for (; i < len; i++)
        out[i] = in[i] ^ gamma[i];
}

GOST89_SSSE3_TARGET GOST_SIMD_WIPE void magma_ctr_ssse3(gost_ctx * c, byte * iv, const byte * in, byte * out,
                     size_t blocks, byte * last)
{
    size_t i;
    int j;

    if (blocks < GOST89_SSSE3_MIN_BLOCKS) {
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
    gost89_ssse3_ctr(c, iv, in, out, blocks, last);
}

#endif                          /* GOST89_SSSE3 */
