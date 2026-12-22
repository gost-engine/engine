/*
 * OMAC1 (CMAC, GOST R 34.13-2015 5.6) over the CBC mode of a block cipher,
 * in place of the CMAC_* functions of libcrypto, deprecated since OpenSSL
 * 3.0. The cipher is an EVP_CIPHER of the engine or of the provider; the
 * algorithm is the one of crypto/cmac/cmac.c.
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

#include "gost_cmac.h"

struct gost_cmac_ctx_st {
    EVP_CIPHER_CTX *cctx;
    unsigned char k1[EVP_MAX_BLOCK_LENGTH];
    unsigned char k2[EVP_MAX_BLOCK_LENGTH];
    unsigned char tbl[EVP_MAX_BLOCK_LENGTH];
    unsigned char last_block[EVP_MAX_BLOCK_LENGTH];
    /* bytes in last_block, -1 if there is no key */
    int nlast_block;
};

static const unsigned char zero_iv[EVP_MAX_BLOCK_LENGTH] = { 0 };

/* K1 from L, K2 from K1: shift left by one bit, then xor with R */
static void make_kn(unsigned char *k, const unsigned char *l, int bl)
{
    int i;
    unsigned char c = l[0];

    for (i = 0; i < bl - 1; i++)
        k[i] = (unsigned char)((l[i] << 1) | ((l[i + 1] >> 7) & 1));
    k[bl - 1] = (unsigned char)(l[bl - 1] << 1);
    if (c & 0x80)
        k[bl - 1] ^= bl == 16 ? 0x87 : 0x1b;
}

GOST_CMAC_CTX *gost_cmac_new(void)
{
    GOST_CMAC_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx == NULL)
        return NULL;
    if ((ctx->cctx = EVP_CIPHER_CTX_new()) == NULL) {
        OPENSSL_free(ctx);
        return NULL;
    }
    ctx->nlast_block = -1;
    return ctx;
}

void gost_cmac_free(GOST_CMAC_CTX *ctx)
{
    if (ctx == NULL)
        return;
    EVP_CIPHER_CTX_free(ctx->cctx);
    OPENSSL_clear_free(ctx, sizeof(*ctx));
}

int gost_cmac_copy(GOST_CMAC_CTX *out, const GOST_CMAC_CTX *in)
{
    if (in->nlast_block == -1 || !EVP_CIPHER_CTX_copy(out->cctx, in->cctx))
        return 0;
    memcpy(out->k1, in->k1, sizeof(out->k1));
    memcpy(out->k2, in->k2, sizeof(out->k2));
    memcpy(out->tbl, in->tbl, sizeof(out->tbl));
    memcpy(out->last_block, in->last_block, sizeof(out->last_block));
    out->nlast_block = in->nlast_block;
    return 1;
}

int gost_cmac_init(GOST_CMAC_CTX *ctx, const unsigned char *key,
                   size_t keylen, const EVP_CIPHER *cipher)
{
    unsigned char l[EVP_MAX_BLOCK_LENGTH];
    int bl;

    ctx->nlast_block = -1;
    if (key == NULL || cipher == NULL
        || EVP_CIPHER_get_mode(cipher) != EVP_CIPH_CBC_MODE
        || !EVP_EncryptInit_ex(ctx->cctx, cipher, NULL, NULL, NULL)
        || !EVP_CIPHER_CTX_set_key_length(ctx->cctx, (int)keylen)
        || !EVP_EncryptInit_ex(ctx->cctx, NULL, NULL, key, zero_iv))
        return 0;
    bl = EVP_CIPHER_CTX_get_block_size(ctx->cctx);
    if (bl != 8 && bl != 16)
        return 0;
    /* L = E(0), then the chain starts again */
    if (EVP_Cipher(ctx->cctx, l, zero_iv, bl) <= 0
        || !EVP_EncryptInit_ex(ctx->cctx, NULL, NULL, NULL, zero_iv)) {
        OPENSSL_cleanse(l, sizeof(l));
        return 0;
    }
    make_kn(ctx->k1, l, bl);
    make_kn(ctx->k2, ctx->k1, bl);
    OPENSSL_cleanse(l, sizeof(l));
    memset(ctx->tbl, 0, sizeof(ctx->tbl));
    ctx->nlast_block = 0;
    return 1;
}

int gost_cmac_update(GOST_CMAC_CTX *ctx, const void *in, size_t dlen)
{
    const unsigned char *data = in;
    size_t bl;

    if (ctx->nlast_block == -1)
        return 0;
    if (dlen == 0)
        return 1;
    bl = (size_t)EVP_CIPHER_CTX_get_block_size(ctx->cctx);
    /* fill the partial block */
    if (ctx->nlast_block > 0) {
        size_t nleft = bl - (size_t)ctx->nlast_block;

        if (dlen < nleft)
            nleft = dlen;
        memcpy(ctx->last_block + ctx->nlast_block, data, nleft);
        dlen -= nleft;
        ctx->nlast_block += (int)nleft;
        if (dlen == 0)
            return 1;
        data += nleft;
        /* not the last block: encrypt it */
        if (EVP_Cipher(ctx->cctx, ctx->tbl, ctx->last_block, (unsigned int)bl) <= 0)
            return 0;
    }
    /* all whole blocks but the last one */
    while (dlen > bl) {
        if (EVP_Cipher(ctx->cctx, ctx->tbl, data, (unsigned int)bl) <= 0)
            return 0;
        dlen -= bl;
        data += bl;
    }
    memcpy(ctx->last_block, data, dlen);
    ctx->nlast_block = (int)dlen;
    return 1;
}

int gost_cmac_final(GOST_CMAC_CTX *ctx, unsigned char *out, size_t *poutlen)
{
    int i, bl, lb;
    unsigned char block[EVP_MAX_BLOCK_LENGTH];
    int ret;

    if (ctx->nlast_block == -1)
        return 0;
    bl = EVP_CIPHER_CTX_get_block_size(ctx->cctx);
    *poutlen = (size_t)bl;
    if (out == NULL)
        return 1;
    lb = ctx->nlast_block;
    if (lb == bl) {
        for (i = 0; i < bl; i++)
            block[i] = ctx->last_block[i] ^ ctx->k1[i];
    } else {
        for (i = 0; i < bl; i++) {
            unsigned char b = i < lb ? ctx->last_block[i]
                                     : (i == lb ? 0x80 : 0);

            block[i] = b ^ ctx->k2[i];
        }
    }
    ret = EVP_Cipher(ctx->cctx, out, block, bl) > 0;
    OPENSSL_cleanse(block, sizeof(block));
    if (!ret)
        OPENSSL_cleanse(out, bl);
    return ret;
}
