/**********************************************************************
 *                          gosthash.c                                *
 *             Copyright (c) 2005-2006 Cryptocom LTD                  *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *    Implementation of GOST R 34.11-94 hash function                 *
 *       uses on gost89.c and gost89.h Doesn't need OpenSSL           *
 **********************************************************************/
#include <string.h>

#include "gost89.h"
#include "gosthash.h"
#include "gosthash_hw.h"

/*
 * Use OPENSSL_malloc for memory allocation if compiled with
 * -DOPENSSL_BUILD, and libc malloc otherwise
 */
#ifndef MYALLOC
# ifdef OPENSSL_BUILD
#  include <openssl/crypto.h>
#  define MYALLOC(size) OPENSSL_malloc(size)
#  define MYFREE(ptr) OPENSSL_free(ptr)
# else
#  define MYALLOC(size) malloc(size)
#  define MYFREE(ptr) free(ptr)
# endif
#endif
/*
 * Following functions are various bit meshing routines used in GOST R
 * 34.11-94 algorithms
 */
static void swap_bytes(byte * w, byte * k)
{
    int i, j;
    for (i = 0; i < 4; i++)
        for (j = 0; j < 8; j++)
            k[i + 4 * j] = w[8 * i + j];

}

/*
 * 32-byte blocks are handled as 4 64-bit words below: the words are only
 * moved and xored, so the byte order inside them does not matter
 */

/* was A_A: (y4, y3, y2, y1) -> (y1 ^ y2, y4, y3, y2), w and k may be the same */
static void circle_xor8(const unsigned long long *w, unsigned long long *k)
{
    unsigned long long t = w[0] ^ w[1];

    k[0] = w[1];
    k[1] = w[2];
    k[2] = w[3];
    k[3] = t;
}

/* Constant C3, xored to the third key */
static const byte gost_hash_c3[32] = {
    0x00, 0xff, 0x00, 0xff, 0x00, 0xff, 0x00, 0xff,
    0xff, 0x00, 0xff, 0x00, 0xff, 0x00, 0xff, 0x00,
    0x00, 0xff, 0xff, 0x00, 0xff, 0x00, 0x00, 0xff,
    0xff, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0xff
};

/* was R_R, psi: 74 steps of it are combined into precomputed tables */
/*
 * Output transform H' = psi^61(H ^ psi(M ^ psi^12(S))) is linear over 16-bit
 * words, so H' = psi^61(H) ^ psi^62(M) ^ psi^74(S). gost_hash_psi[x][j][q]
 * selects output words 4q..4q+3 (16 bits each, bits 16i..16i+15 for word
 * 4q+i) which input word j of x (0: H, 1: M, 2: S) contributes to.
 */
const unsigned long long gost_hash_psi[3][16][4] = {
    {   /* H: psi^61 */
        {0xFFFF0000FFFF0000ULL, 0xFFFF0000FFFFFFFFULL, 0xFFFF000000000000ULL, 0x0000FFFF0000FFFFULL},
        {0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFF00000000ULL, 0xFFFF00000000FFFFULL, 0xFFFFFFFFFFFF0000ULL},
        {0x0000FFFF00000000ULL, 0x00000000FFFF0000ULL, 0xFFFF0000FFFFFFFFULL, 0xFFFF000000000000ULL},
        {0x00000000FFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFF0000ULL, 0x0000FFFF00000000ULL},
        {0x0000FFFFFFFF0000ULL, 0xFFFFFFFFFFFF0000ULL, 0xFFFFFFFF0000FFFFULL, 0xFFFF00000000FFFFULL},
        {0xFFFFFFFF00000000ULL, 0xFFFFFFFF00000000ULL, 0xFFFF0000FFFFFFFFULL, 0x00000000FFFFFFFFULL},
        {0xFFFF000000000000ULL, 0xFFFF00000000FFFFULL, 0x0000FFFFFFFFFFFFULL, 0x0000FFFFFFFFFFFFULL},
        {0x000000000000FFFFULL, 0x00000000FFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFF0000ULL},
        {0x00000000FFFF0000ULL, 0x0000FFFFFFFF0000ULL, 0xFFFFFFFFFFFF0000ULL, 0xFFFFFFFF0000FFFFULL},
        {0x0000FFFF00000000ULL, 0xFFFFFFFF00000000ULL, 0xFFFFFFFF00000000ULL, 0xFFFF0000FFFFFFFFULL},
        {0xFFFF00000000FFFFULL, 0xFFFF000000000000ULL, 0xFFFF00000000FFFFULL, 0x0000FFFFFFFFFFFFULL},
        {0x00000000FFFFFFFFULL, 0x000000000000FFFFULL, 0x00000000FFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL},
        {0xFFFFFFFF00000000ULL, 0xFFFF00000000FFFFULL, 0xFFFFFFFFFFFF0000ULL, 0xFFFF0000FFFFFFFFULL},
        {0xFFFF00000000FFFFULL, 0x00000000FFFFFFFFULL, 0xFFFFFFFF0000FFFFULL, 0x0000FFFFFFFFFFFFULL},
        {0x00000000FFFFFFFFULL, 0x0000FFFFFFFFFFFFULL, 0xFFFF0000FFFF0000ULL, 0xFFFFFFFFFFFFFFFFULL},
        {0xFFFFFFFF0000FFFFULL, 0x0000FFFF0000FFFFULL, 0xFFFFFFFF00000000ULL, 0xFFFF0000FFFF0000ULL},
    },
    {   /* M: psi^62 */
        {0xFFFFFFFF0000FFFFULL, 0x0000FFFF0000FFFFULL, 0xFFFFFFFF00000000ULL, 0xFFFF0000FFFF0000ULL},
        {0x0000FFFFFFFFFFFFULL, 0xFFFFFFFFFFFF0000ULL, 0x0000FFFF00000000ULL, 0xFFFFFFFFFFFFFFFFULL},
        {0x00000000FFFF0000ULL, 0xFFFF00000000FFFFULL, 0x0000FFFF0000FFFFULL, 0x0000FFFF00000000ULL},
        {0xFFFF00000000FFFFULL, 0x0000FFFFFFFFFFFFULL, 0x0000FFFFFFFFFFFFULL, 0x00000000FFFF0000ULL},
        {0x00000000FFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFF0000ULL, 0x0000FFFF00000000ULL},
        {0x0000FFFFFFFF0000ULL, 0xFFFFFFFFFFFF0000ULL, 0xFFFFFFFF0000FFFFULL, 0xFFFF00000000FFFFULL},
        {0xFFFFFFFF00000000ULL, 0xFFFFFFFF00000000ULL, 0xFFFF0000FFFFFFFFULL, 0x00000000FFFFFFFFULL},
        {0xFFFF000000000000ULL, 0xFFFF00000000FFFFULL, 0x0000FFFFFFFFFFFFULL, 0x0000FFFFFFFFFFFFULL},
        {0x000000000000FFFFULL, 0x00000000FFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFF0000ULL},
        {0x00000000FFFF0000ULL, 0x0000FFFFFFFF0000ULL, 0xFFFFFFFFFFFF0000ULL, 0xFFFFFFFF0000FFFFULL},
        {0x0000FFFF00000000ULL, 0xFFFFFFFF00000000ULL, 0xFFFFFFFF00000000ULL, 0xFFFF0000FFFFFFFFULL},
        {0xFFFF00000000FFFFULL, 0xFFFF000000000000ULL, 0xFFFF00000000FFFFULL, 0x0000FFFFFFFFFFFFULL},
        {0xFFFFFFFFFFFF0000ULL, 0x0000FFFF00000000ULL, 0xFFFFFFFFFFFFFFFFULL, 0x0000FFFF0000FFFFULL},
        {0xFFFFFFFF00000000ULL, 0xFFFF00000000FFFFULL, 0xFFFFFFFFFFFF0000ULL, 0xFFFF0000FFFFFFFFULL},
        {0xFFFF00000000FFFFULL, 0x00000000FFFFFFFFULL, 0xFFFFFFFF0000FFFFULL, 0x0000FFFFFFFFFFFFULL},
        {0xFFFFFFFFFFFF0000ULL, 0x00000000FFFF0000ULL, 0x0000FFFFFFFF0000ULL, 0x0000FFFF0000FFFFULL},
    },
    {   /* S: psi^74 */
        {0xFFFF0000FFFF0000ULL, 0xFFFFFFFF00000000ULL, 0x000000000000FFFFULL, 0x00000000FFFFFFFFULL},
        {0xFFFFFFFFFFFFFFFFULL, 0x0000FFFF0000FFFFULL, 0x00000000FFFF0000ULL, 0x0000FFFF0000FFFFULL},
        {0x0000FFFF00000000ULL, 0x0000FFFFFFFFFFFFULL, 0x0000FFFF0000FFFFULL, 0xFFFF00000000FFFFULL},
        {0x00000000FFFF0000ULL, 0x00000000FFFF0000ULL, 0xFFFF0000FFFFFFFFULL, 0x000000000000FFFFULL},
        {0x0000FFFF00000000ULL, 0x0000FFFF00000000ULL, 0x0000FFFFFFFF0000ULL, 0x00000000FFFFFFFFULL},
        {0xFFFF00000000FFFFULL, 0xFFFF000000000000ULL, 0xFFFFFFFF00000000ULL, 0x0000FFFFFFFF0000ULL},
        {0x00000000FFFFFFFFULL, 0x000000000000FFFFULL, 0xFFFF00000000FFFFULL, 0xFFFFFFFF0000FFFFULL},
        {0x0000FFFFFFFFFFFFULL, 0x00000000FFFF0000ULL, 0x00000000FFFF0000ULL, 0xFFFF0000FFFFFFFFULL},
        {0xFFFFFFFFFFFF0000ULL, 0x0000FFFF00000000ULL, 0x0000FFFF00000000ULL, 0x0000FFFFFFFF0000ULL},
        {0xFFFFFFFF0000FFFFULL, 0xFFFF00000000FFFFULL, 0xFFFF000000000000ULL, 0xFFFFFFFF00000000ULL},
        {0xFFFF0000FFFFFFFFULL, 0x00000000FFFFFFFFULL, 0x000000000000FFFFULL, 0xFFFF00000000FFFFULL},
        {0x0000FFFFFFFFFFFFULL, 0x0000FFFFFFFFFFFFULL, 0x00000000FFFF0000ULL, 0x00000000FFFF0000ULL},
        {0x0000FFFF0000FFFFULL, 0x00000000FFFF0000ULL, 0x0000FFFF0000FFFFULL, 0x0000FFFFFFFFFFFFULL},
        {0xFFFF0000FFFFFFFFULL, 0x0000FFFF00000000ULL, 0xFFFF0000FFFF0000ULL, 0xFFFFFFFFFFFF0000ULL},
        {0x0000FFFFFFFFFFFFULL, 0xFFFF00000000FFFFULL, 0x0000FFFF00000000ULL, 0xFFFFFFFF0000FFFFULL},
        {0x0000FFFF0000FFFFULL, 0xFFFFFFFFFFFF0000ULL, 0xFFFF000000000000ULL, 0xFFFF00000000FFFFULL},
    },
};

/* H = psi^61(H ^ psi(M ^ psi^12(S))) */
static void psi_transform(byte * H, const byte * M, const byte * S)
{
    unsigned long long o[4] = { 0, 0, 0, 0 };
    const byte *in[3];
    int x, j, q;

    in[0] = H;
    in[1] = M;
    in[2] = S;
    for (x = 0; x < 3; x++) {
        for (j = 0; j < 16; j++) {
            /* 16-bit word j repeated in 4 positions */
            unsigned long long w =
                (in[x][2 * j] | (in[x][2 * j + 1] << 8)) * 0x0001000100010001ULL;

            for (q = 0; q < 4; q++)
                o[q] ^= w & gost_hash_psi[x][j][q];
        }
    }
    for (q = 0; q < 4; q++) {
        for (j = 0; j < 4; j++) {
            H[8 * q + 2 * j] = (byte)(o[q] >> (16 * j));
            H[8 * q + 2 * j + 1] = (byte)(o[q] >> (16 * j + 8));
        }
    }
}


/* Adds blocks of N bytes modulo 2**(8*n). Returns carry*/
static int add_blocks(int n, byte * left, const byte * right)
{
    int i, j;
    int carry = 0;

    /* 8 bytes (little-endian) at a time */
    for (i = 0; i + 8 <= n; i += 8) {
        unsigned long long a = 0, b = 0, sum;

        for (j = 7; j >= 0; j--) {
            a = a << 8 | left[i + j];
            b = b << 8 | right[i + j];
        }
        sum = a + b + carry;
        carry = carry ? sum <= a : sum < a;
        for (j = 0; j < 8; j++)
            left[i + j] = (byte)(sum >> (8 * j));
    }
    for (; i < n; i++) {
        int sum = (int)left[i] + (int)right[i] + carry;
        left[i] = sum & 0xff;
        carry = sum >> 8;
    }
    return carry;
}

/*
 *      Calculate H(i+1) = Hash(Hi,Mi)
 *      Where H and M are 32 bytes long
 */
static int hash_step(gost_ctx * c, byte * H, const byte * M)
{
    unsigned long long h[4], m[4], u[4], v[4], w[4], c3[4];
    byte W[32], Key[4 * 32], S[32];
    int i;
    const GOSTHASH_HW *hw;

    memcpy(h, H, 32);
    memcpy(m, M, 32);
    memcpy(c3, gost_hash_c3, 32);
    /* Compute first key */
    for (i = 0; i < 4; i++)
        w[i] = h[i] ^ m[i];
    memcpy(W, w, 32);
    swap_bytes(W, Key);
    /* Compute second key */
    circle_xor8(h, u);
    circle_xor8(m, v);
    circle_xor8(v, v);
    for (i = 0; i < 4; i++)
        w[i] = u[i] ^ v[i];
    memcpy(W, w, 32);
    swap_bytes(W, Key + 32);
    /* Compute third key */
    circle_xor8(u, u);
    for (i = 0; i < 4; i++)
        u[i] ^= c3[i];
    circle_xor8(v, v);
    circle_xor8(v, v);
    for (i = 0; i < 4; i++)
        w[i] = u[i] ^ v[i];
    memcpy(W, w, 32);
    swap_bytes(W, Key + 64);
    /* Compute fourth key */
    circle_xor8(u, u);
    circle_xor8(v, v);
    circle_xor8(v, v);
    for (i = 0; i < 4; i++)
        w[i] = u[i] ^ v[i];
    memcpy(W, w, 32);
    swap_bytes(W, Key + 96);
    /* Encrypt the 4 parts of H with the 4 keys */
    gost_enc4_with_keys(c, Key, H, S);
    /* Mix */
    hw = gosthash_hw();
    if (hw != NULL)
        hw->psi_transform(H, M, S);
    else
        psi_transform(H, M, S);
    return 1;
}

/*
 * Initialize gost_hash ctx - cleans up temporary structures and set up
 * substitution blocks
 */
int init_gost_hash_ctx(gost_hash_ctx * ctx,
                       const gost_subst_block * subst_block)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->cipher_ctx = (gost_ctx *) MYALLOC(sizeof(gost_ctx));
    if (!ctx->cipher_ctx) {
        return 0;
    }
    gost_init(ctx->cipher_ctx, subst_block);
    return 1;
}

/*
 * Free cipher CTX if it is dynamically allocated. Do not use
 * if cipher ctx is statically allocated as in OpenSSL implementation of
 * GOST hash algroritm
 *
 */
void done_gost_hash_ctx(gost_hash_ctx * ctx)
{
    /*
     * No need to use gost_destroy, because cipher keys are not really secret
     * when hashing
     */
    MYFREE(ctx->cipher_ctx);
}

/*
 * reset state of hash context to begin hashing new message
 */
int start_hash(gost_hash_ctx * ctx)
{
    if (!ctx->cipher_ctx)
        return 0;
    memset(&(ctx->H), 0, 32);
    memset(&(ctx->S), 0, 32);
    ctx->len = 0L;
    ctx->left = 0;
    return 1;
}

/*
 * Hash block of arbitrary length
 *
 *
 */
int hash_block(gost_hash_ctx * ctx, const byte * block, size_t length)
{
    if (ctx->left) {
        /*
         * There are some bytes from previous step
         */
        unsigned int add_bytes = 32 - ctx->left;
        if (add_bytes > length) {
            add_bytes = length;
        }
        memcpy(&(ctx->remainder[ctx->left]), block, add_bytes);
        ctx->left += add_bytes;
        if (ctx->left < 32) {
            return 1;
        }
        block += add_bytes;
        length -= add_bytes;
        hash_step(ctx->cipher_ctx, ctx->H, ctx->remainder);
        add_blocks(32, ctx->S, ctx->remainder);
        ctx->len += 32;
        ctx->left = 0;
    }
    while (length >= 32) {
        hash_step(ctx->cipher_ctx, ctx->H, block);

        add_blocks(32, ctx->S, block);
        ctx->len += 32;
        block += 32;
        length -= 32;
    }
    if (length) {
        memcpy(ctx->remainder, block, ctx->left = length);
    }
    return 1;
}

/*
 * Compute hash value from current state of ctx
 * state of hash ctx becomes invalid and cannot be used for further
 * hashing.
 */
int finish_hash(gost_hash_ctx * ctx, byte * hashval)
{
    byte buf[32];
    byte H[32];
    byte S[32];
    ghosthash_len fin_len = ctx->len;
    byte *bptr;
    memcpy(H, ctx->H, 32);
    memcpy(S, ctx->S, 32);
    if (ctx->left) {
        memset(buf, 0, 32);
        memcpy(buf, ctx->remainder, ctx->left);
        hash_step(ctx->cipher_ctx, H, buf);
        add_blocks(32, S, buf);
        fin_len += ctx->left;
    }
    memset(buf, 0, 32);
    if (fin_len == 0)
        hash_step(ctx->cipher_ctx, H, buf);
    bptr = buf;
    fin_len <<= 3;              /* Hash length in BITS!! */
    while (fin_len > 0) {
        *(bptr++) = (byte) (fin_len & 0xFF);
        fin_len >>= 8;
    };
    hash_step(ctx->cipher_ctx, H, buf);
    hash_step(ctx->cipher_ctx, H, S);
    memcpy(hashval, H, 32);
    return 1;
}
