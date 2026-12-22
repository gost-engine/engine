/**********************************************************************
 *                       gost_prov_kdf.c                              *
 *                                                                    *
 *     Provider key derivation functions (OSSL_OP_KDF) of RFC 7836    *
 *     (R 50.1.113-2016) with HMAC_GOSTR3411_2012_256:                *
 *       KDF_TREE_GOSTR3411_2012_256 (4.4)                            *
 *       KDF_GOSTR3411_2012_256 (4.5), the same with R = 1, L = 256   *
 *                                                                    *
 *     This file is distributed under the same license as OpenSSL     *
 **********************************************************************/

/*
 * Parameters:
 *   "key"   octet string, K_in, required
 *   "label" octet string
 *   "seed"  octet string
 *   "r"     KDF_TREE only: the length of the counter [i]_b in bits, 8, 16,
 *           24 or 32 (R = 1..4), 8 by default; as "r" of KBKDF
 * The length of the output is L (in bytes): any one for KDF_TREE up to the
 * limit of R, 32 for KDF_GOSTR3411_2012_256.
 */

#include <stdint.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <openssl/proverr.h>
#include "gost_prov.h"
#include "gost_tls12_additional_kdftree.h"
#include "e_gost_err.h"

#ifndef OSSL_KDF_PARAM_KBKDF_R_LEN
# define OSSL_KDF_PARAM_KBKDF_R_LEN "r"
#endif

typedef struct {
    PROV_CTX *provctx;
    int tree;                   /* KDF_TREE, else KDF_GOSTR3411_2012_256 */
    unsigned char *key;
    size_t key_len;
    unsigned char *label;
    size_t label_len;
    unsigned char *seed;
    size_t seed_len;
    size_t r;                   /* R, in bytes */
} GOST_KDF_CTX;

static OSSL_FUNC_kdf_freectx_fn gost_kdf_freectx;
static OSSL_FUNC_kdf_dupctx_fn gost_kdf_dupctx;
static OSSL_FUNC_kdf_reset_fn gost_kdf_reset;
static OSSL_FUNC_kdf_derive_fn gost_kdf_derive;
static OSSL_FUNC_kdf_settable_ctx_params_fn gost_kdf_settable_ctx_params;
static OSSL_FUNC_kdf_set_ctx_params_fn gost_kdf_set_ctx_params;
static OSSL_FUNC_kdf_gettable_ctx_params_fn gost_kdf_gettable_ctx_params;
static OSSL_FUNC_kdf_get_ctx_params_fn gost_kdf_get_ctx_params;

static void *gost_kdf_newctx(void *provctx, int tree)
{
    GOST_KDF_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx == NULL)
        return NULL;
    ctx->provctx = provctx;
    ctx->tree = tree;
    ctx->r = 1;
    return ctx;
}

static void *gost_kdf_tree_newctx(void *provctx)
{
    return gost_kdf_newctx(provctx, 1);
}

static void *gost_kdf_256_newctx(void *provctx)
{
    return gost_kdf_newctx(provctx, 0);
}

static void gost_kdf_clear(GOST_KDF_CTX *ctx)
{
    OPENSSL_clear_free(ctx->key, ctx->key_len);
    OPENSSL_free(ctx->label);
    OPENSSL_free(ctx->seed);
    ctx->key = ctx->label = ctx->seed = NULL;
    ctx->key_len = ctx->label_len = ctx->seed_len = 0;
    ctx->r = 1;
}

static void gost_kdf_reset(void *vctx)
{
    gost_kdf_clear(vctx);
}

static void gost_kdf_freectx(void *vctx)
{
    GOST_KDF_CTX *ctx = vctx;

    if (ctx == NULL)
        return;
    gost_kdf_clear(ctx);
    OPENSSL_free(ctx);
}

static int gost_kdf_copy_buf(unsigned char **dst, size_t *dst_len,
                             const unsigned char *src, size_t src_len)
{
    *dst = NULL;
    *dst_len = 0;
    if (src == NULL)
        return 1;
    /* one byte more: a buffer also for an empty string */
    if ((*dst = OPENSSL_malloc(src_len + 1)) == NULL)
        return 0;
    memcpy(*dst, src, src_len);
    *dst_len = src_len;
    return 1;
}

static void *gost_kdf_dupctx(void *vctx)
{
    const GOST_KDF_CTX *src = vctx;
    GOST_KDF_CTX *dst = gost_kdf_newctx(src->provctx, src->tree);

    if (dst == NULL)
        return NULL;
    dst->r = src->r;
    if (!gost_kdf_copy_buf(&dst->key, &dst->key_len, src->key, src->key_len)
        || !gost_kdf_copy_buf(&dst->label, &dst->label_len,
                              src->label, src->label_len)
        || !gost_kdf_copy_buf(&dst->seed, &dst->seed_len,
                              src->seed, src->seed_len)) {
        gost_kdf_freectx(dst);
        return NULL;
    }
    return dst;
}

static int gost_kdf_set_octets(const OSSL_PARAM *p, unsigned char **buf,
                               size_t *len, int secret)
{
    const void *data = NULL;
    size_t data_len = 0;
    unsigned char *copy = NULL;

    if (!OSSL_PARAM_get_octet_string_ptr(p, &data, &data_len))
        return 0;
    if ((copy = OPENSSL_malloc(data_len + 1)) == NULL)
        return 0;
    if (data_len > 0)
        memcpy(copy, data, data_len);
    if (secret)
        OPENSSL_clear_free(*buf, *len);
    else
        OPENSSL_free(*buf);
    *buf = copy;
    *len = data_len;
    return 1;
}

static int gost_kdf_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_KDF_CTX *ctx = vctx;
    const OSSL_PARAM *p;

    if (params == NULL)
        return 1;
    if ((p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_KEY)) != NULL
        && !gost_kdf_set_octets(p, &ctx->key, &ctx->key_len, 1))
        return 0;
    if ((p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_LABEL)) != NULL
        && !gost_kdf_set_octets(p, &ctx->label, &ctx->label_len, 0))
        return 0;
    if ((p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_SEED)) != NULL
        && !gost_kdf_set_octets(p, &ctx->seed, &ctx->seed_len, 0))
        return 0;
    if ((p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_KBKDF_R_LEN)) != NULL) {
        int bits;

        if (!ctx->tree || !OSSL_PARAM_get_int(p, &bits)
            || (bits != 8 && bits != 16 && bits != 24 && bits != 32)) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DATA);
            return 0;
        }
        ctx->r = (size_t)bits / 8;
    }
    return 1;
}

static int gost_kdf_derive(void *vctx, unsigned char *key, size_t keylen,
                           const OSSL_PARAM params[])
{
    GOST_KDF_CTX *ctx = vctx;
    static const unsigned char empty = 0;

    if (!gost_kdf_set_ctx_params(ctx, params))
        return 0;
    if (ctx->key == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    if (!ctx->tree && keylen != 32) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
        return 0;
    }
    return gost_kdftree2012_256_len(key, keylen, ctx->key, ctx->key_len,
                                    ctx->label != NULL ? ctx->label : &empty,
                                    ctx->label_len,
                                    ctx->seed != NULL ? ctx->seed : &empty,
                                    ctx->seed_len, ctx->tree ? ctx->r : 1);
}

static const OSSL_PARAM *gost_kdf_settable_ctx_params(void *vctx,
                                                      void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_LABEL, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SEED, NULL, 0),
        OSSL_PARAM_int(OSSL_KDF_PARAM_KBKDF_R_LEN, NULL),
        OSSL_PARAM_END
    };
    return params;
}

static const OSSL_PARAM *gost_kdf_gettable_ctx_params(void *vctx,
                                                      void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_size_t(OSSL_KDF_PARAM_SIZE, NULL),
        OSSL_PARAM_END
    };
    return params;
}

static int gost_kdf_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GOST_KDF_CTX *ctx = vctx;
    OSSL_PARAM *p;

    if ((p = OSSL_PARAM_locate(params, OSSL_KDF_PARAM_SIZE)) != NULL)
        return OSSL_PARAM_set_size_t(p, ctx->tree ? SIZE_MAX : 32);
    return 1;
}

typedef void (*fptr_t)(void);
#define GOST_KDF_FUNCTIONS(name)                                            \
    static const OSSL_DISPATCH name##_functions[] = {                       \
        { OSSL_FUNC_KDF_NEWCTX, (fptr_t)name##_newctx },                    \
        { OSSL_FUNC_KDF_DUPCTX, (fptr_t)gost_kdf_dupctx },                  \
        { OSSL_FUNC_KDF_FREECTX, (fptr_t)gost_kdf_freectx },                \
        { OSSL_FUNC_KDF_RESET, (fptr_t)gost_kdf_reset },                    \
        { OSSL_FUNC_KDF_DERIVE, (fptr_t)gost_kdf_derive },                  \
        { OSSL_FUNC_KDF_SETTABLE_CTX_PARAMS,                                \
          (fptr_t)gost_kdf_settable_ctx_params },                           \
        { OSSL_FUNC_KDF_SET_CTX_PARAMS, (fptr_t)gost_kdf_set_ctx_params },  \
        { OSSL_FUNC_KDF_GETTABLE_CTX_PARAMS,                                \
          (fptr_t)gost_kdf_gettable_ctx_params },                           \
        { OSSL_FUNC_KDF_GET_CTX_PARAMS, (fptr_t)gost_kdf_get_ctx_params },  \
        { 0, NULL }                                                         \
    }

GOST_KDF_FUNCTIONS(gost_kdf_tree);
GOST_KDF_FUNCTIONS(gost_kdf_256);

const OSSL_ALGORITHM GOST_prov_kdfs[] = {
    { "KDF_TREE_GOSTR3411_2012_256:KDF-TREE-GOSTR3411-2012-256", NULL,
      gost_kdf_tree_functions, "RFC 7836 4.4, R 50.1.113-2016" },
    { "KDF_GOSTR3411_2012_256:KDF-GOSTR3411-2012-256", NULL,
      gost_kdf_256_functions, "RFC 7836 4.5, R 50.1.113-2016" },
    { NULL, NULL, NULL }
};
