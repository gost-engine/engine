/**********************************************************************
 *             gost_prov_digest.c - Initialize all digests            *
 *                                                                    *
 *      Copyright (c) 2021 Richard Levitte <richard@levitte.org>      *
 *     This file is distributed under the same license as OpenSSL     *
 *                                                                    *
 *         OpenSSL provider interface to GOST digest functions        *
 *                Requires OpenSSL 3.0 for compilation                *
 **********************************************************************/

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include "gost_prov.h"
#include "gost_prov_digest.h"
#include "gost_lcl.h"

/*
 * Forward declarations of all OSSL_DISPATCH functions, to make sure they
 * are correctly defined further down.
 */
static OSSL_FUNC_digest_dupctx_fn digest_dupctx;
static OSSL_FUNC_digest_freectx_fn digest_freectx;
static OSSL_FUNC_digest_init_fn digest_init;
static OSSL_FUNC_digest_update_fn digest_update;
static OSSL_FUNC_digest_final_fn digest_final;


struct gost_prov_crypt_ctx_st {
    PROV_CTX *provctx;
    const GOST_digest *descriptor;

    GOST_digest_ctx *dctx;
};
typedef struct gost_prov_crypt_ctx_st GOST_CTX;

static void digest_freectx(void *vgctx)
{
    GOST_CTX *gctx = vgctx;
    if (!gctx)
        return;

    GOST_digest_ctx_free(gctx->dctx);
    OPENSSL_free(gctx);
}

static GOST_CTX *digest_newctx(void *provctx, const GOST_digest *descriptor)
{
    GOST_CTX *gctx = NULL;

    if ((gctx = OPENSSL_zalloc(sizeof(*gctx))) != NULL) {
        gctx->provctx = provctx;
        gctx->descriptor = descriptor;
        
        gctx->dctx = GOST_digest_ctx_new();
        GOST_digest_ctx_set_libctx(gctx->dctx, ((PROV_CTX *)provctx)->libctx);
        if (gctx->dctx == NULL) {
            digest_freectx(gctx);
            gctx = NULL;
        }
    }
    return gctx;
}

static void *digest_dupctx(void *vsrc)
{
    GOST_CTX *src = vsrc;
    GOST_CTX *dst = digest_newctx(src->provctx, src->descriptor);

    if (dst != NULL)
        GOST_digest_ctx_copy(dst->dctx, src->dctx);

    return dst;
}

static int digest_get_params(const GOST_digest *descriptor, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    if (((p = OSSL_PARAM_locate(params, "blocksize")) != NULL
         && !OSSL_PARAM_set_size_t(p, GOST_digest_block_size(descriptor)))
        || ((p = OSSL_PARAM_locate(params, "size")) != NULL
            && !OSSL_PARAM_set_size_t(p, GOST_digest_size(descriptor)))
        || ((p = OSSL_PARAM_locate(params, "xof")) != NULL
            && !OSSL_PARAM_set_size_t(p, GOST_digest_flags(descriptor) & EVP_MD_FLAG_XOF)))
        return 0;
    return 1;
}

static int digest_init(void *vgctx, const OSSL_PARAM unused_params[])
{
    GOST_CTX *gctx = vgctx;

    return GOST_digest_ctx_init(gctx->dctx, gctx->descriptor) > 0;
}

static int digest_update(void *vgctx, const unsigned char *in, size_t inl)
{
    GOST_CTX *gctx = vgctx;

    return GOST_digest_ctx_update(gctx->dctx, in, inl) > 0;
}

static int digest_final(void *vgctx,
                        unsigned char *out, size_t *outl, size_t outsize)
{
    GOST_CTX *gctx = vgctx;

    if (outl == NULL) {
        return 0;
    }

    if (out == NULL) {
        *outl = GOST_digest_size(gctx->descriptor);
        return 1;
    }

    if (outsize < GOST_digest_size(gctx->descriptor))
        return 0;

    int res = GOST_digest_ctx_final(gctx->dctx, out);

    GOST_digest_ctx_cleanup(gctx->dctx);

    if (res > 0)
        *outl = GOST_digest_size(gctx->descriptor);

    return res > 0;
}

/*
 * These are named like the EVP_MD templates in gost_md.c etc, with the
 * added suffix "_functions".  Hopefully, that makes it easy to find the
 * actual implementation.
 */
typedef void (*fptr_t)(void);
#define MAKE_FUNCTIONS(name)                                            \
    static OSSL_FUNC_digest_get_params_fn name##_get_params;            \
    static int name##_get_params(OSSL_PARAM *params)                    \
    {                                                                   \
        return digest_get_params(&name, params);                        \
    }                                                                   \
    static OSSL_FUNC_digest_newctx_fn name##_newctx;                    \
    static void *name##_newctx(void *provctx)                           \
    {                                                                   \
        return digest_newctx(provctx, &name);                           \
    }                                                                   \
    static const OSSL_DISPATCH name##_functions[] = {                   \
        { OSSL_FUNC_DIGEST_GET_PARAMS, (fptr_t)name##_get_params },     \
        { OSSL_FUNC_DIGEST_NEWCTX, (fptr_t)name##_newctx },             \
        { OSSL_FUNC_DIGEST_DUPCTX, (fptr_t)digest_dupctx },             \
        { OSSL_FUNC_DIGEST_FREECTX, (fptr_t)digest_freectx },           \
        { OSSL_FUNC_DIGEST_INIT, (fptr_t)digest_init },                 \
        { OSSL_FUNC_DIGEST_UPDATE, (fptr_t)digest_update },             \
        { OSSL_FUNC_DIGEST_FINAL, (fptr_t)digest_final },               \
        { 0, NULL },                                                    \
    }

MAKE_FUNCTIONS(GostR3411_94_digest);
MAKE_FUNCTIONS(GostR3411_2012_256_digest);
MAKE_FUNCTIONS(GostR3411_2012_512_digest);

MAKE_FUNCTIONS(Gost28147_89_mac);
MAKE_FUNCTIONS(Gost28147_89_mac_12);
MAKE_FUNCTIONS(magma_omac_mac);
MAKE_FUNCTIONS(grasshopper_omac_mac);

/* The OSSL_ALGORITHM for the provider's operation query function */
const OSSL_ALGORITHM GOST_prov_digests[] = {
    /*
     * Described in RFC 6986, first name from
     * https://www.ietf.org/archive/id/draft-deremin-rfc4491-bis-06.txt
     * (is there not an RFC namming these?)
     */
    /*
     * The OBJ long-name alias (LN_*) is included so that provider lookups
     * via the long name resolve — OpenSSL's PKCS12 internals call
     * OBJ_obj2txt(macoid, 0) which prefers LN over SN/OID, and the result
     * is then handed to EVP_MD_fetch.
     */
    { SN_id_GostR3411_2012_256":id-tc26-gost3411-12-256:1.2.643.7.1.1.2.2:"
      LN_id_GostR3411_2012_256, NULL,
      GostR3411_2012_256_digest_functions,
      "GOST R 34.11-2012 with 256 bit hash" },
    { SN_id_GostR3411_2012_512":id-tc26-gost3411-12-512:1.2.643.7.1.1.2.3:"
      LN_id_GostR3411_2012_512, NULL,
      GostR3411_2012_512_digest_functions,
      "GOST R 34.11-2012 with 512 bit hash" },

    /* Described in RFC 5831, first name from RFC 4357, section 10.4 */
    { SN_id_GostR3411_94":id-GostR3411-94:1.2.643.2.2.9:"
      LN_id_GostR3411_94, NULL,
      GostR3411_94_digest_functions, "GOST R 34.11-94" },

    { SN_id_Gost28147_89_MAC ":" LN_id_Gost28147_89_MAC ":1.2.643.2.2.22", NULL,
      Gost28147_89_mac_functions, "gost mac stub for TLS 1.2" },
    { SN_gost_mac_12, NULL,
      Gost28147_89_mac_12_functions, "gost12 mac stub for TLS 1.2" },
    { SN_magma_mac, NULL,
      magma_omac_mac_functions, "magma mac stub for TLS 1.2" },
    { SN_kuznyechik_mac, NULL,
      grasshopper_omac_mac_functions, "kuznyechik mac stub for TLS 1.2" },
    { NULL, NULL, NULL }
};

static GOST_digest *digests[] = {
    &GostR3411_94_digest,
    &GostR3411_2012_256_digest,
    &GostR3411_2012_512_digest,
    &Gost28147_89_mac,
    &Gost28147_89_mac_12,
    &magma_omac_mac,
    &grasshopper_omac_mac,
};

#define arraysize(l) (sizeof(l) / sizeof(l[0]))

void GOST_prov_init_digests(void) {
    size_t i;
    for (i = 0; i < arraysize(digests); i++)
        GOST_digest_init(digests[i]);
}

void GOST_prov_deinit_digests(void) {
    size_t i;
    for (i = 0; i < arraysize(digests); i++)
        GOST_digest_deinit(digests[i]);
}
