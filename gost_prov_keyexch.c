#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>
#include <assert.h>
#include <string.h>
#include "gost_prov.h"
#include "gost_lcl.h"
#include "e_gost_err.h"

#define GOST_MAX_ECDH_LEN 128

/* UKM of VKO in the cipher suites of RFC 4357 and of KEG in RFC 9189 */
#define VKO_UKM_SIZE 8
#define KEG_UKM_SIZE 32
#define KEG_KEY_SIZE 64

/* The name is the one that the engine has for the string control */
#define GOST_EXCHANGE_PARAM_VKO vko_ctrl_string

int gost_get_max_keyexch_size(const GOST_KEY_DATA *key_data)
{
    /* You should modify this function when add new derive algorithm */
    return GOST_MAX_ECDH_LEN / 2;
}

/*
 * Forward declarations of all generic OSSL_DISPATCH functions, to make sure
 * they are correctly defined further down.
 */
static OSSL_FUNC_keyexch_newctx_fn ecdhe_newctx;
static OSSL_FUNC_keyexch_init_fn ecdhe_init;
static OSSL_FUNC_keyexch_set_peer_fn ecdhe_set_peer;
static OSSL_FUNC_keyexch_derive_fn ecdhe_derive;
static OSSL_FUNC_keyexch_freectx_fn ecdhe_freectx;
static OSSL_FUNC_keyexch_dupctx_fn ecdhe_dupctx;
static OSSL_FUNC_keyexch_set_ctx_params_fn ecdhe_set_ctx_params;
static OSSL_FUNC_keyexch_settable_ctx_params_fn ecdhe_settable_ctx_params;

typedef struct {
    OSSL_LIB_CTX *libctx;
    GOST_KEY_DATA *key_data;
    GOST_KEY_DATA *peer_key_data;
    unsigned char ukm[KEG_UKM_SIZE];
    size_t ukm_size;            /* 0: ECDHE */
    int vko_dgst_nid;           /* NID_undef: depends on the size of UKM */
} GOST_ECDHE_CTX;

static void *ecdhe_newctx(void *provctx)
{
    GOST_ECDHE_CTX *ctx;

    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx != NULL)
        ctx->libctx = ((PROV_CTX *)provctx)->libctx;
    return ctx;
}

static int ecdhe_init(void *vctx, void *vkey_data, const OSSL_PARAM params[])
{
    GOST_ECDHE_CTX *ctx = vctx;
    GOST_KEY_DATA *key_data = vkey_data;

    if (!ctx || !key_data || !key_data->ec)
        return 0;

    keymgmt_free(ctx->key_data);
    ctx->key_data = keymgmt_dup(key_data, (OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                                           | OSSL_KEYMGMT_SELECT_PRIVATE_KEY));
    if (!ctx->key_data)
        return 0;

    OPENSSL_cleanse(ctx->ukm, sizeof(ctx->ukm));
    ctx->ukm_size = 0;
    ctx->vko_dgst_nid = NID_undef;

    return ecdhe_set_ctx_params(ctx, params);
}

static int ecdhe_set_peer(void *vctx, void *vpeer_key_data)
{
    GOST_ECDHE_CTX *ctx = vctx;
    GOST_KEY_DATA *peer_key_data = vpeer_key_data;

    if (!ctx || !ctx->key_data || !ctx->key_data->ec || !peer_key_data || !peer_key_data->ec)
        return 0;

    if (!EC_KEY_get0_public_key(peer_key_data->ec))
        return 0;

    if (!keymgmt_match(ctx->key_data, peer_key_data, OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS))
        return 0;

    keymgmt_free(ctx->peer_key_data);
    ctx->peer_key_data = keymgmt_dup(peer_key_data, (OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                                                     | OSSL_KEYMGMT_SELECT_PUBLIC_KEY));
    if (!ctx->peer_key_data)
        return 0;

    return 1;
}

static void ecdhe_freectx(void *vctx)
{
    GOST_ECDHE_CTX *ctx = (GOST_ECDHE_CTX *)vctx;

    if (!ctx)
        return;

    keymgmt_free(ctx->key_data);
    keymgmt_free(ctx->peer_key_data);
    OPENSSL_cleanse(ctx->ukm, sizeof(ctx->ukm));
    OPENSSL_free(ctx);
}

static void *ecdhe_dupctx(void *vctx)
{
    GOST_ECDHE_CTX *src = vctx;
    GOST_ECDHE_CTX *dst;

    if (!src)
        return NULL;

    dst = OPENSSL_zalloc(sizeof(*dst));
    if (!dst)
        return NULL;

    memcpy(dst->ukm, src->ukm, sizeof(dst->ukm));
    dst->ukm_size = src->ukm_size;
    dst->vko_dgst_nid = src->vko_dgst_nid;

    if (src->key_data) {
        dst->key_data = keymgmt_dup(src->key_data,
                                    (OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                                     | OSSL_KEYMGMT_SELECT_PRIVATE_KEY));
        if (!dst->key_data)
            goto err;
    }
    if (src->peer_key_data) {
        dst->peer_key_data = keymgmt_dup(src->peer_key_data,
                                         (OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                                          | OSSL_KEYMGMT_SELECT_PUBLIC_KEY));
        if (!dst->peer_key_data)
            goto err;
    }

    return dst;

 err:
    ecdhe_freectx(dst);
    return NULL;
}

static int ecdhe_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_ECDHE_CTX *ctx = vctx;
    const OSSL_PARAM *p;

    if (!ctx)
        return 0;
    if (!params)
        return 1;

    if ((p = OSSL_PARAM_locate_const(params,
                                     OSSL_EXCHANGE_PARAM_KDF_UKM)) != NULL) {
        const void *data = NULL;
        size_t data_len;

        if (OSSL_PARAM_get_octet_string_ptr(p, &data, &data_len) != 1
            || data == NULL || data_len == 0 || data_len > sizeof(ctx->ukm)) {
            GOSTerr(GOST_F_PKEY_GOST_CTRL, GOST_R_INVALID_IV_LENGTH);
            return 0;
        }
        memcpy(ctx->ukm, data, data_len);
        ctx->ukm_size = data_len;
    }

    if ((p = OSSL_PARAM_locate_const(params, GOST_EXCHANGE_PARAM_VKO)) != NULL) {
        int bits = 0;

        if (OSSL_PARAM_get_int(p, &bits) != 1)
            return 0;

        switch (bits) {
        case 0:
            ctx->vko_dgst_nid = NID_undef;
            break;
        case 256:
            ctx->vko_dgst_nid = NID_id_GostR3411_2012_256;
            break;
        case 512:
            ctx->vko_dgst_nid = NID_id_GostR3411_2012_512;
            break;
        default:
            GOSTerr(GOST_F_PKEY_GOST_CTRL, GOST_R_INVALID_DIGEST_TYPE);
            return 0;
        }
    }

    return 1;
}

static const OSSL_PARAM *ecdhe_settable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM settable[] = {
        OSSL_PARAM_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM, NULL, 0),
        OSSL_PARAM_int(GOST_EXCHANGE_PARAM_VKO, NULL),
        OSSL_PARAM_END
    };

    return settable;
}

/*
 * VKO R 34.10-2001/2012 and KEG, selected as pkey_gost_ec_derive() does it
 * for the engine
 */
static int vko_keg_derive(GOST_ECDHE_CTX *ctx, unsigned char *secret,
                          size_t *psecretlen, size_t outlen)
{
    const EC_POINT *peer = EC_KEY_get0_public_key(ctx->peer_key_data->ec);
    int key_type = ctx->key_data->type;
    int dgst_nid = ctx->vko_dgst_nid;
    size_t len;

    if (ctx->ukm_size == 0) {
        GOSTerr(GOST_F_PKEY_GOST_EC_DERIVE, GOST_R_UKM_NOT_SET);
        return 0;
    }

    if (dgst_nid == NID_undef && ctx->ukm_size == VKO_UKM_SIZE) {
        /* 256 bits of the key for any type of it */
        dgst_nid = (key_type == NID_id_GostR3410_2001
                    || key_type == NID_id_GostR3410_2001DH) ?
            NID_id_GostR3411_94 : NID_id_GostR3411_2012_256;
    }

    if (dgst_nid != NID_undef) {
        len = dgst_nid == NID_id_GostR3411_2012_512 ? 64 : 32;
    } else if (ctx->ukm_size == KEG_UKM_SIZE
               && (key_type == NID_id_GostR3410_2012_256
                   || key_type == NID_id_GostR3410_2012_512)) {
        len = KEG_KEY_SIZE;
    } else {
        GOSTerr(GOST_F_PKEY_GOST_EC_DERIVE, GOST_R_INVALID_IV_LENGTH);
        return 0;
    }

    *psecretlen = len;
    if (!secret)
        return 1;

    if (outlen < len) {
        GOSTerr(GOST_F_PKEY_GOST_EC_DERIVE, GOST_R_INVALID_BUFFER_SIZE);
        return 0;
    }

    if (dgst_nid != NID_undef)
        return VKO_compute_key(ctx->libctx, secret, peer, ctx->key_data->ec, ctx->ukm,
                               ctx->ukm_size, dgst_nid) == (int)len;

    return gost_keg(ctx->libctx, ctx->ukm, key_type, peer, ctx->key_data->ec,
                    secret) == (int)len;
}

static int ecdhe_derive(void *vctx, unsigned char *secret,
                        size_t *psecretlen, size_t outlen)
{
    GOST_ECDHE_CTX *ctx = vctx;
    size_t ecdh_result_len;
    unsigned char ecdh_result[GOST_MAX_ECDH_LEN];
    const unsigned char ukm[] = {1};

    if (!psecretlen
        || !ctx
        || !ctx->key_data
        || !ctx->peer_key_data
        || !ctx->peer_key_data->ec)
        return 0;

    if (ctx->ukm_size != 0 || ctx->vko_dgst_nid != NID_undef)
        return vko_keg_derive(ctx, secret, psecretlen, outlen);

    if (!internal_compute_ecdh(NULL, &ecdh_result_len, ukm, sizeof(ukm),
                               EC_KEY_get0_public_key(ctx->peer_key_data->ec),
                               ctx->key_data->ec))
        return 0;

    assert(ecdh_result_len <= sizeof(ecdh_result));

    /* Return only X coordinate */
    *psecretlen = ecdh_result_len >> 1;

    if (!secret)
        return 1;

    if (outlen < *psecretlen)
        return 0;

    if (!internal_compute_ecdh(ecdh_result, &ecdh_result_len, ukm, sizeof(ukm),
                               EC_KEY_get0_public_key(ctx->peer_key_data->ec), ctx->key_data->ec))
        return 0;

    memcpy(secret, ecdh_result, *psecretlen);
    OPENSSL_cleanse(ecdh_result, sizeof(ecdh_result));

    return 1;
}

static const OSSL_DISPATCH ecdh_keyexch_functions[] = {
    { OSSL_FUNC_KEYEXCH_NEWCTX, (void (*)(void))ecdhe_newctx },
    { OSSL_FUNC_KEYEXCH_INIT, (void (*)(void))ecdhe_init },
    { OSSL_FUNC_KEYEXCH_DERIVE, (void (*)(void))ecdhe_derive },
    { OSSL_FUNC_KEYEXCH_SET_PEER, (void (*)(void))ecdhe_set_peer },
    { OSSL_FUNC_KEYEXCH_FREECTX, (void (*)(void))ecdhe_freectx },
    { OSSL_FUNC_KEYEXCH_DUPCTX, (void (*)(void))ecdhe_dupctx },
    { OSSL_FUNC_KEYEXCH_SET_CTX_PARAMS, (void (*)(void))ecdhe_set_ctx_params },
    { OSSL_FUNC_KEYEXCH_SETTABLE_CTX_PARAMS,
      (void (*)(void))ecdhe_settable_ctx_params },
    OSSL_DISPATCH_END
};

const OSSL_ALGORITHM GOST_prov_keyexch[] = {
    { "ECDHE", NULL, ecdh_keyexch_functions },
    { NULL, NULL, NULL }
};