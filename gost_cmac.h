/*
 * OMAC1 (CMAC) over the CBC mode of a GOST block cipher, in place of the
 * deprecated CMAC_* functions of libcrypto.
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */
#ifndef GOST_CMAC_H
# define GOST_CMAC_H

# include <stddef.h>
# include <openssl/evp.h>

typedef struct gost_cmac_ctx_st GOST_CMAC_CTX;

GOST_CMAC_CTX *gost_cmac_new(void);
void gost_cmac_free(GOST_CMAC_CTX *ctx);
int gost_cmac_copy(GOST_CMAC_CTX *out, const GOST_CMAC_CTX *in);
/* cipher: the CBC mode of the block cipher */
int gost_cmac_init(GOST_CMAC_CTX *ctx, const unsigned char *key,
                   size_t keylen, const EVP_CIPHER *cipher);
int gost_cmac_update(GOST_CMAC_CTX *ctx, const void *data, size_t len);
/* the whole block; out == NULL gives the length only */
int gost_cmac_final(GOST_CMAC_CTX *ctx, unsigned char *out, size_t *outlen);

#endif
