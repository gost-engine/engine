#include <assert.h>
#include <openssl/core_names.h>
#include "gost_prov.h"
#include "gost_lcl.h"

#define GOST_MAX_ALG_NAME_SIZE      50 /* Algorithm name */
#define GOST_MAX_PROPQUERY_SIZE     256 /* Property query strings */
#define GOST_NELEM(x) (sizeof(x) / sizeof((x)[0]))

#define SIGN_OPERATION 0
#define VERIFY_OPERATION 1

int gost_get_max_signature_size(const GOST_KEY_DATA *key_data)
{
    int size = -1;

    switch (key_data->type) {
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
    case NID_id_GostR3410_2012_256:
        size = 64;
        break;
    case NID_id_GostR3410_2012_512:
        size = 128;
        break;
    default:
        assert(!"Invalid key type");
    }

    return size;
}

/*
 * Forward declarations of all generic OSSL_DISPATCH functions, to make sure
 * they are correctly defined further down.
 */
static OSSL_FUNC_signature_newctx_fn signature_newctx;
static OSSL_FUNC_signature_freectx_fn signature_free;
static OSSL_FUNC_signature_sign_init_fn signature_sign_init;
static OSSL_FUNC_signature_sign_fn signature_sign;
static OSSL_FUNC_signature_verify_init_fn signature_verify_init;
static OSSL_FUNC_signature_verify_fn signature_verify;
static OSSL_FUNC_signature_digest_sign_init_fn signature_digest_sign_init;
static OSSL_FUNC_signature_digest_sign_update_fn signature_digest_sign_update;
static OSSL_FUNC_signature_digest_sign_final_fn signature_digest_sign_final;
static OSSL_FUNC_signature_digest_verify_init_fn signature_digest_verify_init;
static OSSL_FUNC_signature_digest_verify_update_fn signature_digest_verify_update;
static OSSL_FUNC_signature_digest_verify_final_fn signature_digest_verify_final;
static OSSL_FUNC_signature_get_ctx_params_fn signature_get_ctx_params;
static OSSL_FUNC_signature_gettable_ctx_params_fn signature_gettable_ctx_params;
static OSSL_FUNC_signature_set_ctx_params_fn signature_set_ctx_params;
static OSSL_FUNC_signature_settable_ctx_params_fn signature_settable_ctx_params;

typedef struct {
    PROV_CTX *provctx;
    GOST_KEY_DATA *key_data;
    char *propq;
    EVP_MD_CTX *mdctx;
    EVP_MD *md;
    int operation;

    /*
     * The algorithms of a signature OID (id-tc26-signwithdigest-...): the
     * digest is part of the algorithm, NULL for the algorithms of a key
     * type, where the digest is set by the caller.
     */
    const char *fixed_md;
    /* sign_message_init or verify_message_init: tbs is the message */
    int message;
    /* the signature to check by verify_message_final */
    unsigned char *sig;
    size_t siglen;
} GOST_SIGNATURE_CTX;

typedef struct {
    int key_type;
    const char *sn;
} GOST_SUPPORTED_HASH;

static const GOST_SUPPORTED_HASH supported_hash[] = {
    {NID_id_GostR3410_2012_256, SN_id_GostR3411_2012_256},
    {NID_id_GostR3410_2012_512, SN_id_GostR3411_2012_512},
    {NID_id_GostR3410_2001, SN_id_GostR3411_94},
};

static void signature_free(void *vctx)
{
    if (!vctx)
        return;

    GOST_SIGNATURE_CTX *ctx = vctx;

    EVP_MD_CTX_free(ctx->mdctx);
    EVP_MD_free(ctx->md);
    OPENSSL_free(ctx->propq);
    OPENSSL_free(ctx->sig);
    keymgmt_free(ctx->key_data);
    OPENSSL_free(ctx);
}

static void *signature_newctx(void *vprovctx, const char *propq)
{
    if (!vprovctx)
        return NULL;

    GOST_SIGNATURE_CTX *ctx = OPENSSL_zalloc(sizeof(GOST_SIGNATURE_CTX));
    if (!ctx)
        return NULL;

    ctx->provctx = vprovctx;
    if (propq && (ctx->propq = OPENSSL_strdup(propq)) == NULL) {
        OPENSSL_free(ctx);
        return NULL;
    }

    return ctx;
}

static int is_digest_supported_for_key(int key_type, const EVP_MD *md)
{
    size_t i;

    for (i = 0; i < GOST_NELEM(supported_hash); ++i) {
        if (supported_hash[i].key_type == key_type && EVP_MD_is_a(md, supported_hash[i].sn))
            return 1;
    }

    return 0;
}

static int signature_setup_md(GOST_SIGNATURE_CTX *ctx, const char *mdname, const char *mdprops)
{
    EVP_MD *md = NULL;

    if (mdprops == NULL)
        mdprops = ctx->propq;

    if (mdname == NULL)
        return 0;

    md = EVP_MD_fetch(ctx->provctx->libctx, mdname, mdprops);
    if (md == NULL)
        return 0;

    if (!is_digest_supported_for_key(ctx->key_data->type, md)) {
        EVP_MD_free(md);
        return 0;
    }

    EVP_MD_CTX_free(ctx->mdctx);
    EVP_MD_free(ctx->md);

    ctx->mdctx = NULL;
    ctx->md = md;

    return 1;
}

static int signature_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_SIGNATURE_CTX *ctx = vctx;
    const OSSL_PARAM *p, *propsp;
    char mdname[GOST_MAX_ALG_NAME_SIZE] = "", *pmdname = mdname;
    char mdprops[GOST_MAX_PROPQUERY_SIZE] = "", *pmdprops = mdprops;

    if (params == NULL)
        return 1;

    propsp = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PROPERTIES);
    if (propsp != NULL
        && !OSSL_PARAM_get_utf8_string(propsp, &pmdprops, sizeof(mdprops)))
        return 0;

    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST);
    if (p != NULL
        && !OSSL_PARAM_get_utf8_string(p, &pmdname, sizeof(mdname)))
        return 0;

    if (ctx->fixed_md != NULL) {
        /* the digest is the one of the algorithm, it cannot be changed */
        if (p != NULL && ctx->md != NULL && !EVP_MD_is_a(ctx->md, mdname))
            return 0;
        p = NULL;
        if (propsp != NULL && ctx->key_data != NULL
            && !signature_setup_md(ctx, ctx->fixed_md, mdprops))
            return 0;
    } else if ((p != NULL || propsp != NULL)
               && !signature_setup_md(ctx, mdname, mdprops)) {
        return 0;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_SIGNATURE);
    if (p != NULL) {
        void *sig = NULL;
        size_t siglen = 0;

        if (ctx->fixed_md == NULL || ctx->operation != VERIFY_OPERATION
            || !OSSL_PARAM_get_octet_string(p, &sig, 0, &siglen))
            return 0;
        OPENSSL_free(ctx->sig);
        ctx->sig = sig;
        ctx->siglen = siglen;
    }

    return 1;
}

static int signature_get_algorithm_id(GOST_SIGNATURE_CTX *ctx, OSSL_PARAM *p)
{
    int nid;
    ASN1_OBJECT *oid = NULL;
    X509_ALGOR *algor = NULL;
    unsigned char *der = NULL;
    int derlen;
    int ret = 0;

    if (ctx == NULL || ctx->key_data == NULL)
        return 0;

    switch (ctx->key_data->type) {
    case NID_id_GostR3410_2001:
        nid = NID_id_GostR3411_94_with_GostR3410_2001;
        break;
    case NID_id_GostR3410_2012_256:
        nid = NID_id_tc26_signwithdigest_gost3410_2012_256;
        break;
    case NID_id_GostR3410_2012_512:
        nid = NID_id_tc26_signwithdigest_gost3410_2012_512;
        break;
    default:
        return 0;
    }

    oid = OBJ_nid2obj(nid);
    if (oid == NULL)
        goto cleanup;

    algor = X509_ALGOR_new();
    if (algor == NULL)
        goto cleanup;

    X509_ALGOR_set0(algor, oid, V_ASN1_NULL, NULL);
    oid = NULL;

    derlen = i2d_X509_ALGOR(algor, &der);
    if (derlen <= 0)
        goto cleanup;

    if (!OSSL_PARAM_set_octet_string(p, der, derlen))
        goto cleanup;

    ret = 1;

cleanup:
    X509_ALGOR_free(algor);
    ASN1_OBJECT_free(oid);
    OPENSSL_free(der);
    return ret;
}

static int signature_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    if (vctx == NULL)
        return 0;

    GOST_SIGNATURE_CTX *ctx = vctx;

    if (params == NULL)
        return 1;

    OSSL_PARAM *p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID);
    if (p != NULL && !signature_get_algorithm_id(ctx, p))
        return 0;

    return 1;
}

static const OSSL_PARAM signature_gettable_params[] = {
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *signature_gettable_ctx_params(void *vctx, void *provctx)
{
    return signature_gettable_params;
}

static int signature_signverify_init(GOST_SIGNATURE_CTX *ctx, void *key_data,
                                     const OSSL_PARAM params[], int operation)
{
    keymgmt_free(ctx->key_data);
    ctx->key_data = keymgmt_dup(key_data,
                                (OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS |
                                 (operation == SIGN_OPERATION ?
                                  OSSL_KEYMGMT_SELECT_PRIVATE_KEY :
                                  OSSL_KEYMGMT_SELECT_PUBLIC_KEY)));
    if (ctx->key_data == NULL)
        return 0;

    ctx->operation = operation;
    ctx->message = 0;
    OPENSSL_free(ctx->sig);
    ctx->sig = NULL;
    ctx->siglen = 0;

    /* also checks the type of the key */
    if (ctx->fixed_md != NULL
        && !signature_setup_md(ctx, ctx->fixed_md, NULL))
        return 0;

    if (!signature_set_ctx_params(ctx, params))
        return 0;

    return 1;
}

static int signature_digest_signverify_init(GOST_SIGNATURE_CTX *ctx, const char *mdname,
                                            void *key_data, const OSSL_PARAM params[],
                                            int operation)
{
    if (!ctx
        || !ctx->provctx
        || !ctx->provctx->libctx
        || !key_data)
        goto error;

    if (!signature_signverify_init(ctx, key_data, params,
                                   operation))
        goto error;

    if ((mdname != NULL) && !signature_setup_md(ctx, mdname, NULL))
        goto error;

    if (!ctx->md)
        goto error;

    if (ctx->mdctx == NULL && ((ctx->mdctx = EVP_MD_CTX_new()) == NULL))
        goto error_clean_md;

    if (!EVP_DigestInit_ex2(ctx->mdctx, ctx->md, params))
        goto error_clean_md;

    return 1;
error_clean_md:
    EVP_MD_CTX_free(ctx->mdctx);
    EVP_MD_free(ctx->md);
    ctx->md = NULL;
    ctx->mdctx = NULL;
error:
    return 0;
}

static int signature_signverify_message_update(GOST_SIGNATURE_CTX *ctx,
                                               const unsigned char *data, size_t datalen)
{
    if (!ctx->mdctx)
        return 0;

    if (!data && datalen)
        return 0;

    return EVP_DigestUpdate(ctx->mdctx, data, datalen);
}

static int signature_digest_sign_init(void *ctx, const char *mdname,
                                      void *provkey,
                                      const OSSL_PARAM params[])
{
    return signature_digest_signverify_init(ctx, mdname, provkey, params, SIGN_OPERATION);
}

static int signature_digest_sign_update(void *vctx, const unsigned char *data,
                                        size_t datalen)
{
    GOST_SIGNATURE_CTX *ctx = vctx;

    if (!ctx || ctx->operation != SIGN_OPERATION)
        return 0;

    return signature_signverify_message_update(ctx, data, datalen);
}

static int signature_digest_sign_final(void *vctx, unsigned char *sig,
                                       size_t *siglen, size_t sigsize)
{
    GOST_SIGNATURE_CTX *ctx = vctx;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;

    if (!ctx
        || !ctx->mdctx
        || !siglen
        || ctx->operation != SIGN_OPERATION)
        return 0;

    if (sig != NULL
        && !EVP_DigestFinal_ex(ctx->mdctx, digest, &dlen))
        return 0;

    *siglen = sigsize;
    return internal_pkey_ec_cp_sign(ctx->provctx->rand_libctx,
                                    ctx->key_data->ec, ctx->key_data->type, sig,
                                    siglen, digest, dlen);
}

static int signature_digest_verify_init(void *ctx, const char *mdname,
                                        void *provkey,
                                        const OSSL_PARAM params[])
{
    return signature_digest_signverify_init(ctx, mdname, provkey, params, VERIFY_OPERATION);
}

static int signature_digest_verify_update(void *vctx, const unsigned char *data,
                                          size_t datalen)
{
    GOST_SIGNATURE_CTX *ctx = vctx;

    if (!ctx || ctx->operation != VERIFY_OPERATION)
        return 0;

    return signature_signverify_message_update(ctx, data, datalen);
}

static int signature_digest_verify_final(void *vctx, const unsigned char *sig,
                                         size_t siglen)
{
    GOST_SIGNATURE_CTX *ctx = vctx;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;

    if (!sig || !ctx || !ctx->mdctx || ctx->operation != VERIFY_OPERATION)
        return 0;

    if (!EVP_DigestFinal_ex(ctx->mdctx, digest, &dlen))
        return 0;

    return internal_pkey_ec_cp_verify(ctx->key_data->ec, sig, siglen, digest, dlen);
}

/*
 * Raw sign/verify (pre-hashed TBS).
 *
 * Used by OpenSSL when applications hash first and then call EVP_PKEY_sign /
 * EVP_PKEY_verify with EVP_PKEY_CTX_set_signature_md() — e.g. Node.js
 * createSign()/SignFinal (Node_SignFinal). Without these entry points the
 * provider only exposes DIGEST_SIGN/DIGEST_VERIFY and OpenSSL returns
 * EVP_R_PROVIDER_SIGNATURE_NOT_SUPPORTED.
 */
static int signature_sign_init(void *vctx, void *provkey,
                               const OSSL_PARAM params[])
{
    return signature_signverify_init(vctx, provkey, params, SIGN_OPERATION);
}

static int signature_verify_init(void *vctx, void *provkey,
                                 const OSSL_PARAM params[])
{
    return signature_signverify_init(vctx, provkey, params, VERIFY_OPERATION);
}

static int signature_check_tbs_len(GOST_SIGNATURE_CTX *ctx, size_t tbslen)
{
    if (ctx->md != NULL) {
        int mdlen = EVP_MD_get_size(ctx->md);

        if (mdlen <= 0 || tbslen != (size_t)mdlen)
            return 0;
        return 1;
    }

    /*
     * If the digest was not set on the context, accept the usual GOST digest
     * lengths so callers that only supply the raw hash still work.
     */
    switch (ctx->key_data->type) {
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
    case NID_id_GostR3410_2012_256:
        return tbslen == 32;
    case NID_id_GostR3410_2012_512:
        return tbslen == 64;
    default:
        return 0;
    }
}

static int signature_sign(void *vctx, unsigned char *sig, size_t *siglen,
                          size_t sigsize, const unsigned char *tbs,
                          size_t tbslen)
{
    GOST_SIGNATURE_CTX *ctx = vctx;

    if (ctx == NULL
        || ctx->operation != SIGN_OPERATION
        || ctx->key_data == NULL
        || ctx->key_data->ec == NULL
        || siglen == NULL
        || tbs == NULL)
        return 0;

    if (!signature_check_tbs_len(ctx, tbslen))
        return 0;

    /* Size query */
    if (sig == NULL) {
        int max_size = gost_get_max_signature_size(ctx->key_data);

        if (max_size <= 0)
            return 0;
        *siglen = (size_t)max_size;
        return 1;
    }

    *siglen = sigsize;
    return internal_pkey_ec_cp_sign(ctx->provctx->rand_libctx,
                                    ctx->key_data->ec, ctx->key_data->type, sig,
                                    siglen, tbs, tbslen);
}

static int signature_verify(void *vctx, const unsigned char *sig, size_t siglen,
                            const unsigned char *tbs, size_t tbslen)
{
    GOST_SIGNATURE_CTX *ctx = vctx;

    if (ctx == NULL
        || ctx->operation != VERIFY_OPERATION
        || ctx->key_data == NULL
        || ctx->key_data->ec == NULL
        || sig == NULL
        || tbs == NULL)
        return 0;

    if (!signature_check_tbs_len(ctx, tbslen))
        return 0;

    return internal_pkey_ec_cp_verify(ctx->key_data->ec, sig, siglen, tbs,
                                      tbslen);
}

static const OSSL_PARAM signature_settable_params[] = {
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *signature_settable_ctx_params(void *vctx, void *provctx)
{
    return signature_settable_params;
}

/*
 * The algorithms of the signature OIDs: GOST R 34.10 with its digest, as
 * id-tc26-signwithdigest-gost3410-2012-256 (RFC 9215) and
 * id-GostR3411-94-with-GostR3410-2001 (RFC 4491). They are fetched by the
 * OID of the signature, which is not split into a digest and a key type
 * (OBJ_find_sigid_algs), and sign the message (EVP_PKEY_sign_message_*,
 * EVP_PKEY_verify_message_*) or its digest (EVP_PKEY_sign).
 */
static void *signature_newctx_fixed(void *vprovctx, const char *propq,
                                    const char *mdname)
{
    GOST_SIGNATURE_CTX *ctx = signature_newctx(vprovctx, propq);

    if (ctx != NULL)
        ctx->fixed_md = mdname;
    return ctx;
}

static void *signature_newctx_94_2001(void *vprovctx, const char *propq)
{
    return signature_newctx_fixed(vprovctx, propq, SN_id_GostR3411_94);
}

static void *signature_newctx_2012_256(void *vprovctx, const char *propq)
{
    return signature_newctx_fixed(vprovctx, propq, SN_id_GostR3411_2012_256);
}

static void *signature_newctx_2012_512(void *vprovctx, const char *propq)
{
    return signature_newctx_fixed(vprovctx, propq, SN_id_GostR3411_2012_512);
}

static const char **signature_key_types_2001(void)
{
    static const char *types[] = { SN_id_GostR3410_2001, NULL };

    return types;
}

static const char **signature_key_types_2012_256(void)
{
    static const char *types[] = { SN_id_GostR3410_2012_256, NULL };

    return types;
}

static const char **signature_key_types_2012_512(void)
{
    static const char *types[] = { SN_id_GostR3410_2012_512, NULL };

    return types;
}

static int signature_message_init(void *vctx, void *provkey,
                                  const OSSL_PARAM params[], int operation)
{
    GOST_SIGNATURE_CTX *ctx = vctx;

    if (ctx == NULL || ctx->fixed_md == NULL
        || !signature_digest_signverify_init(ctx, NULL, provkey, params,
                                             operation))
        return 0;
    ctx->message = 1;
    return 1;
}

static int signature_sign_message_init(void *vctx, void *provkey,
                                       const OSSL_PARAM params[])
{
    return signature_message_init(vctx, provkey, params, SIGN_OPERATION);
}

static int signature_verify_message_init(void *vctx, void *provkey,
                                         const OSSL_PARAM params[])
{
    return signature_message_init(vctx, provkey, params, VERIFY_OPERATION);
}

static int signature_sign_message_update(void *vctx, const unsigned char *data,
                                         size_t datalen)
{
    GOST_SIGNATURE_CTX *ctx = vctx;

    if (ctx == NULL || !ctx->message)
        return 0;
    return signature_digest_sign_update(ctx, data, datalen);
}

static int signature_sign_message_final(void *vctx, unsigned char *sig,
                                        size_t *siglen, size_t sigsize)
{
    GOST_SIGNATURE_CTX *ctx = vctx;

    if (ctx == NULL || !ctx->message)
        return 0;
    return signature_digest_sign_final(ctx, sig, siglen, sigsize);
}

static int signature_verify_message_update(void *vctx,
                                           const unsigned char *data,
                                           size_t datalen)
{
    GOST_SIGNATURE_CTX *ctx = vctx;

    if (ctx == NULL || !ctx->message)
        return 0;
    return signature_digest_verify_update(ctx, data, datalen);
}

static int signature_verify_message_final(void *vctx)
{
    GOST_SIGNATURE_CTX *ctx = vctx;

    /* the signature is given with OSSL_SIGNATURE_PARAM_SIGNATURE */
    if (ctx == NULL || !ctx->message || ctx->sig == NULL)
        return 0;
    return signature_digest_verify_final(ctx, ctx->sig, ctx->siglen);
}

/* After sign_message_init tbs is the message, after sign_init its digest */
static int signature_sign_fixed(void *vctx, unsigned char *sig, size_t *siglen,
                                size_t sigsize, const unsigned char *tbs,
                                size_t tbslen)
{
    GOST_SIGNATURE_CTX *ctx = vctx;

    if (ctx == NULL)
        return 0;
    if (!ctx->message)
        return signature_sign(ctx, sig, siglen, sigsize, tbs, tbslen);
    if (sig == NULL)
        return signature_digest_sign_final(ctx, NULL, siglen, sigsize);
    return signature_digest_sign_update(ctx, tbs, tbslen)
        && signature_digest_sign_final(ctx, sig, siglen, sigsize);
}

static int signature_verify_fixed(void *vctx, const unsigned char *sig,
                                  size_t siglen, const unsigned char *tbs,
                                  size_t tbslen)
{
    GOST_SIGNATURE_CTX *ctx = vctx;

    if (ctx == NULL)
        return 0;
    if (!ctx->message)
        return signature_verify(ctx, sig, siglen, tbs, tbslen);
    return signature_digest_verify_update(ctx, tbs, tbslen)
        && signature_digest_verify_final(ctx, sig, siglen);
}

static const OSSL_PARAM signature_settable_params_fixed[] = {
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_SIGNATURE, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *signature_settable_ctx_params_fixed(void *vctx,
                                                             void *provctx)
{
    return signature_settable_params_fixed;
}

typedef void (*fptr_t)(void);
#define FIXED_SIGNATURE_FUNCTIONS(name, keys)                                   \
static const OSSL_DISPATCH fixed_##name##_functions[] = {                     \
    { OSSL_FUNC_SIGNATURE_NEWCTX, (fptr_t)signature_newctx_##name },            \
    { OSSL_FUNC_SIGNATURE_FREECTX, (fptr_t)signature_free },                    \
    { OSSL_FUNC_SIGNATURE_QUERY_KEY_TYPES, (fptr_t)signature_key_types_##keys },\
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (fptr_t)signature_sign_init },             \
    { OSSL_FUNC_SIGNATURE_SIGN, (fptr_t)signature_sign_fixed },                 \
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT, (fptr_t)signature_verify_init },         \
    { OSSL_FUNC_SIGNATURE_VERIFY, (fptr_t)signature_verify_fixed },             \
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT,                                    \
      (fptr_t)signature_sign_message_init },                                    \
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_UPDATE,                                  \
      (fptr_t)signature_sign_message_update },                                  \
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_FINAL,                                   \
      (fptr_t)signature_sign_message_final },                                   \
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT,                                  \
      (fptr_t)signature_verify_message_init },                                  \
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_UPDATE,                                \
      (fptr_t)signature_verify_message_update },                                \
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_FINAL,                                 \
      (fptr_t)signature_verify_message_final },                                 \
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (fptr_t)signature_get_ctx_params },   \
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,                                  \
      (fptr_t)signature_gettable_ctx_params },                                  \
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (fptr_t)signature_set_ctx_params },   \
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,                                  \
      (fptr_t)signature_settable_ctx_params_fixed },                            \
    { 0, NULL }                                                                 \
}

FIXED_SIGNATURE_FUNCTIONS(94_2001, 2001);
FIXED_SIGNATURE_FUNCTIONS(2012_256, 2012_256);
FIXED_SIGNATURE_FUNCTIONS(2012_512, 2012_512);

static const OSSL_DISPATCH id_signature_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, (fptr_t)signature_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX, (fptr_t)signature_free },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (fptr_t)signature_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN, (fptr_t)signature_sign },
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT, (fptr_t)signature_verify_init },
    { OSSL_FUNC_SIGNATURE_VERIFY, (fptr_t)signature_verify },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (fptr_t)signature_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (fptr_t)signature_gettable_ctx_params},
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (fptr_t)signature_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (fptr_t)signature_settable_ctx_params },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (fptr_t)signature_digest_sign_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, (fptr_t)signature_digest_sign_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (fptr_t)signature_digest_sign_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (fptr_t)signature_digest_verify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE, (fptr_t)signature_digest_verify_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL, (fptr_t)signature_digest_verify_final},
    { 0, NULL }
};

const OSSL_ALGORITHM GOST_prov_signature[] = {
    /* the key types: the digest is set by the caller */
    { SN_id_GostR3410_2001, NULL, id_signature_functions },
    { SN_id_GostR3410_2012_256, NULL, id_signature_functions },
    { SN_id_GostR3410_2012_512, NULL, id_signature_functions },
    /* the signature OIDs: the digest is part of the algorithm */
    {
        SN_id_GostR3411_94_with_GostR3410_2001
        ":" LN_id_GostR3411_94_with_GostR3410_2001
        ":" OID_id_GostR3411_94_with_GostR3410_2001,
        NULL,
        fixed_94_2001_functions
    },
    {
        SN_id_tc26_signwithdigest_gost3410_2012_256
        ":" LN_id_tc26_signwithdigest_gost3410_2012_256
        ":" OID_id_tc26_signwithdigest_gost3410_2012_256,
        NULL,
        fixed_2012_256_functions
    },
    {
        SN_id_tc26_signwithdigest_gost3410_2012_512
        ":" LN_id_tc26_signwithdigest_gost3410_2012_512
        ":" OID_id_tc26_signwithdigest_gost3410_2012_512,
        NULL,
        fixed_2012_512_functions
    },
    {
        ALG_NAME_GOST_MAC,
        NULL,
        id_Gost28147_89_mac_signature_mac_functions,
        "gost mac with sign interface"
    },
    {
        ALG_NAME_GOST12_MAC,
        NULL,
        id_Gost28147_89_mac_12_signature_mac_functions,
        "gost 12 mac with sign interface"
    },
    {
        ALG_NAME_MAGMA_MAC,
        NULL,
        id_magma_omac_mac_signature_mac_functions,
        "magma mac with sign interface"
    },
    {
        ALG_NAME_KUZNYECHIK_MAC,
        NULL,
        id_grasshopper_omac_mac_signature_mac_functions,
        "kuznyechik mac with sign interface"
    },
    { NULL, NULL, NULL }
};
