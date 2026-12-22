/*
 * Copyright (c) 2019 Dmitry Belyavskiy <beldmit@gmail.com>
 * Copyright (c) 2020 Vitaly Chikunov <vt@altlinux.org>
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */

#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/buffer.h>

#include "gost_lcl.h"
#include "gost_gost2015.h"
#include "gost_grasshopper_cipher.h"
#include "gost_tls12_additional.h"
#include "e_gost_err.h"
#include "gost_cipher_details.h"

#define GOST_WRAP_FLAGS  EVP_CIPH_CTRL_INIT | EVP_CIPH_WRAP_MODE | EVP_CIPH_CUSTOM_IV | EVP_CIPH_FLAG_CUSTOM_CIPHER | EVP_CIPH_FLAG_DEFAULT_ASN1

#define MAGMA_MAC_WRAP_LEN 8
#define KUZNYECHIK_MAC_WRAP_LEN 16
#define MAX_MAC_WRAP_LEN KUZNYECHIK_MAC_WRAP_LEN
#define GOSTKEYLEN 32
#define MAGMA_WRAPPED_KEY_LEN GOSTKEYLEN + MAGMA_MAC_WRAP_LEN
#define KUZNYECHIK_WRAPPED_KEY_LEN GOSTKEYLEN + KUZNYECHIK_MAC_WRAP_LEN
#define MAX_WRAPPED_KEY_LEN KUZNYECHIK_WRAPPED_KEY_LEN

typedef struct {
	unsigned char iv[8];   /* Max IV size is half of base cipher block length */
	unsigned char key[GOSTKEYLEN*2]; /* Combined cipher and mac keys */
	unsigned char wrapped[MAX_WRAPPED_KEY_LEN]; /* The input, collected */
	size_t wrap_count;
	int done;              /* the output is given, no more input */
} GOST_WRAP_CTX;

/*
 * KExp15 and KImp15 of R 1323565.1.017-2018 (B.1, B.2). The key is the MAC
 * key followed by the key of the cipher, 64 bytes; the IV is half of the
 * block. Encryption takes the 32-byte key and gives it with its MAC, the
 * decryption does the opposite and fails if the MAC is wrong. The input can
 * come in pieces, the output is given when all of it is there. With out ==
 * NULL the length of the output is returned.
 */
static int wrap_init(GOST_cipher_ctx *ctx, const unsigned char *key,
	const unsigned char *iv, size_t ivlen)
{
	GOST_WRAP_CTX *cctx = GOST_cipher_ctx_get_cipher_data(ctx);

	OPENSSL_cleanse(cctx->wrapped, MAX_WRAPPED_KEY_LEN);
	cctx->wrap_count = 0;
	cctx->done = 0;

	if (iv) {
		memset(cctx->iv, 0, 8);
		memcpy(cctx->iv, iv, ivlen);
	}

	if (key) {
		memcpy(cctx->key, key, GOSTKEYLEN*2);
	}
	return 1;
}

static int wrap_do(GOST_cipher_ctx *ctx, unsigned char *out,
	const unsigned char *in, size_t inl, int cipher_nid, int mac_nid,
	size_t mac_len, size_t ivlen)
{
	GOST_WRAP_CTX *cctx = GOST_cipher_ctx_get_cipher_data(ctx);
	int enc = GOST_cipher_ctx_encrypting(ctx) ? 1 : 0;
	size_t need = enc ? GOSTKEYLEN : GOSTKEYLEN + mac_len;
	int outlen = enc ? (int)(GOSTKEYLEN + mac_len) : GOSTKEYLEN;
	int ret = -1;

	/* the final call: everything has been given by the update */
	if (in == NULL && inl == 0)
		return 0;

	if (out == NULL)
		return outlen;

	if (cctx->done || inl > need - cctx->wrap_count)
		return -1;

	memcpy(cctx->wrapped + cctx->wrap_count, in, inl);
	cctx->wrap_count += inl;
	if (cctx->wrap_count < need)
		return 0;

	cctx->done = 1;
	if (enc) {
		if (gost_kexp15(GOST_cipher_ctx_libctx(ctx), cctx->wrapped, GOSTKEYLEN,
				cipher_nid, cctx->key + GOSTKEYLEN, mac_nid, cctx->key,
				cctx->iv, ivlen, out, &outlen) > 0)
			ret = outlen;
	} else {
		if (gost_kimp15(GOST_cipher_ctx_libctx(ctx), cctx->wrapped,
				cctx->wrap_count, cipher_nid, cctx->key + GOSTKEYLEN,
				mac_nid, cctx->key, cctx->iv, ivlen, out) > 0)
			ret = GOSTKEYLEN;
	}
	OPENSSL_cleanse(cctx->wrapped, MAX_WRAPPED_KEY_LEN);
	return ret;
}

static int magma_wrap_init(GOST_cipher_ctx *ctx, const unsigned char *key,
	const unsigned char *iv, int enc)
{
	return wrap_init(ctx, key, iv, 4);
}

static int magma_wrap_do(GOST_cipher_ctx *ctx, unsigned char *out,
	const unsigned char *in, size_t inl)
{
	return wrap_do(ctx, out, in, inl, NID_magma_ctr, NID_magma_mac,
		MAGMA_MAC_WRAP_LEN, 4);
}

static int kuznyechik_wrap_init(GOST_cipher_ctx *ctx, const unsigned char *key,
	const unsigned char *iv, int enc)
{
	return wrap_init(ctx, key, iv, 8);
}

static int kuznyechik_wrap_do(GOST_cipher_ctx *ctx, unsigned char *out,
	const unsigned char *in, size_t inl)
{
	return wrap_do(ctx, out, in, inl, NID_kuznyechik_ctr, NID_kuznyechik_mac,
		KUZNYECHIK_MAC_WRAP_LEN, 8);
}

static int wrap_ctrl (GOST_cipher_ctx *ctx, int type, int arg, void *ptr)
{
	switch(type)
	{
		case EVP_CTRL_INIT:
			GOST_cipher_ctx_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
			return 1;
		default:
			return -2;
	}
}

static GOST_cipher wrap_template_cipher = {
    .key_len = GOSTKEYLEN * 2,
    .flags = GOST_WRAP_FLAGS,
    .ctx_size = sizeof(GOST_WRAP_CTX),
    .ctrl = wrap_ctrl,
};

GOST_cipher magma_kexp15_cipher = {
    .template = &wrap_template_cipher,
    .nid = NID_magma_kexp15,
    .block_size = 8,
    .iv_len = 4,
    .init = magma_wrap_init,
    .do_cipher = magma_wrap_do,
};

GOST_cipher kuznyechik_kexp15_cipher = {
    .template = &wrap_template_cipher,
    .nid = NID_kuznyechik_kexp15,
    .block_size = 16,
    .iv_len = 8,
    .init = kuznyechik_wrap_init,
    .do_cipher = kuznyechik_wrap_do,
};
/* vim: set expandtab cinoptions=\:0,l1,t0,g0,(0 sw=4 : */
