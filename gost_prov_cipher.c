/**********************************************************************
 *             gost_prov_crypt.c - Initialize all ciphers             *
 *                                                                    *
 *      Copyright (c) 2021 Richard Levitte <richard@levitte.org>      *
 *     This file is distributed under the same license as OpenSSL     *
 *                                                                    *
 *         OpenSSL provider interface to GOST cipher functions        *
 *                Requires OpenSSL 3.0 for compilation                *
 **********************************************************************/

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <limits.h>
#include "gost_prov.h"
#include "gost_cipher_ctx.h"
#include "gost_cryptopro_keybag.h"
#include "gost_gost2015.h"
#include "gost_lcl.h"

/*
 * This definitions are added in the patch to OpenSSL 3.4.2 version to support
 * GOST TLS 1.3. Definitions below must be removed when the patch is added to
 * OpenSSL upstream.
 */
#ifndef OSSL_CIPHER_PARAM_TLSTREE
# if defined(_MSC_VER)
#  pragma message("Gost-engine is built against not fully supported version of OpenSSL. \
OSSL_CIPHER_PARAM_TLSTREE definition in OpenSSL is expected.")
# else
#  warning "Gost-engine is built against not fully supported version of OpenSSL. \
OSSL_CIPHER_PARAM_TLSTREE definition in OpenSSL is expected. TLSTREE is not supported by \
the provider for cipher operations."
# endif
# define OSSL_CIPHER_PARAM_TLSTREE "tlstree"
#endif

#ifndef OSSL_CIPHER_PARAM_TLSTREE_MODE
# if defined(_MSC_VER)
#  pragma message("Gost-engine is built against not fully supported version of OpenSSL. \
OSSL_CIPHER_PARAM_TLSTREE_MODE definition in OpenSSL is expected.")
# else
#  warning "Gost-engine is built against not fully supported version of OpenSSL. \
OSSL_CIPHER_PARAM_TLSTREE_MODE definition in OpenSSL is expected. TLSTREE modes are not supported by \
the provider for encryption/decryption operations. ."
# endif
# define OSSL_CIPHER_PARAM_TLSTREE_MODE "tlstree_mode"
#endif

/*
 * Phase 16h: provider-mode "cipher-with-mac" advertisement so libcrypto
 * (patched evp_cipher_cache_constants) can set EVP_CIPH_FLAG_CIPHER_WITH_MAC
 * on the cached cipher->flags. PKCS12_pbe_crypt_ex gates the OMAC trailing-
 * tag flow on that flag. No upstream OSSL_CIPHER_PARAM_CIPHER_WITH_MAC macro
 * exists yet; the literal "cipher-with-mac" string is the shared contract
 * between the libcrypto patch and this provider.
 *
 * The OMAC ciphers themselves work through the provider: their MAC is
 * computed by the cipher (gost_gost2015_omac.h), not through a legacy
 * digest or MAC key. What PKCS#12 still needs from libcrypto is the tag
 * length: PKCS12_pbe_crypt_ex reads it from the int that
 * EVP_CTRL_AEAD_TLS1_AAD writes through its pointer, while for a provider
 * cipher that ctrl only returns it (the "tlsaadpad" parameter below), so
 * the length has to be taken from the return value there.
 */
#ifndef OSSL_CIPHER_PARAM_CIPHER_WITH_MAC
# define OSSL_CIPHER_PARAM_CIPHER_WITH_MAC "cipher-with-mac"
#endif

/*
 * Forward declarations of all generic OSSL_DISPATCH functions, to make sure
 * they are correctly defined further down.  For the algorithm specific ones
 * MAKE_FUNCTIONS() does it for us.
 */
static OSSL_FUNC_cipher_dupctx_fn cipher_dupctx;
static OSSL_FUNC_cipher_freectx_fn cipher_freectx;
static OSSL_FUNC_cipher_get_ctx_params_fn cipher_get_ctx_params;
static OSSL_FUNC_cipher_set_ctx_params_fn cipher_set_ctx_params;
static OSSL_FUNC_cipher_encrypt_init_fn cipher_encrypt_init;
static OSSL_FUNC_cipher_decrypt_init_fn cipher_decrypt_init;
static OSSL_FUNC_cipher_update_fn cipher_update;
static OSSL_FUNC_cipher_final_fn cipher_final;

struct gost_prov_crypt_ctx_st {
    /* Provider context */
    PROV_CTX *provctx;
    /* GOST_cipher descriptor */
    GOST_cipher *cipher;
    /* The context for the GOST_cipher functions */
    GOST_cipher_ctx *cctx;
    /*
     * TLS MAC extracted from the tail of decrypted records, it is
     * requested by libssl through OSSL_CIPHER_PARAM_TLS_MAC (octet_ptr).
     * The size is set by libssl via OSSL_CIPHER_PARAM_TLS_MAC_SIZE.
     */
    unsigned char *tls_mac;
    size_t tls_mac_size;
};
typedef struct gost_prov_crypt_ctx_st GOST_CTX;

static int cipher_validate_init_inputs(const GOST_CTX *gctx,
                                       const unsigned char *key, size_t keylen,
                                       const unsigned char *iv, size_t ivlen)
{
    if (key != NULL && keylen != (size_t)GOST_cipher_key_length(gctx->cipher))
        return 0;

    if (iv != NULL) {
        if ((GOST_cipher_flags(gctx->cipher) & EVP_CIPH_FLAG_AEAD_CIPHER) != 0) {
            if (ivlen == 0 || ivlen > EVP_MAX_IV_LENGTH)
                return 0;
        } else if (ivlen != (size_t)GOST_cipher_iv_length(gctx->cipher)) {
            return 0;
        }
    }

    return 1;
}

static void cipher_freectx(void *vgctx)
{
    GOST_CTX *gctx = vgctx;

    if (gctx == NULL)
        return;
    GOST_cipher_ctx_free(gctx->cctx);
    OPENSSL_clear_free(gctx->tls_mac, gctx->tls_mac_size);
    OPENSSL_free(gctx);
}

static GOST_CTX *cipher_newctx(void *provctx, GOST_cipher *cipher)
{
    GOST_CTX *gctx = NULL;

    if ((gctx = OPENSSL_zalloc(sizeof(*gctx))) != NULL) {
        gctx->provctx = provctx;
        gctx->cipher = cipher;
        if ((gctx->cctx = GOST_cipher_ctx_new()) == NULL) {
            cipher_freectx(gctx);
            return NULL;
        }
        GOST_cipher_ctx_set_libctx(gctx->cctx, ((PROV_CTX *)provctx)->libctx);
        GOST_cipher_ctx_set_rand_libctx(gctx->cctx,
                                        ((PROV_CTX *)provctx)->rand_libctx);
    }
    return gctx;
}

static void *cipher_dupctx(void *vsrc)
{
    GOST_CTX *src = vsrc;
    GOST_CTX *dst = cipher_newctx(src->provctx, src->cipher);

    if (dst != NULL && !GOST_cipher_ctx_copy(dst->cctx, src->cctx)) {
        cipher_freectx(dst);
        dst = NULL;
    }
    return dst;
}

/*
 * The AlgorithmIdentifier parameters (DER) of a cipher, under the name of
 * OpenSSL before 3.4 and the current one; libcrypto passes both.
 */
#define GOST_PARAM_ALG_ID_OLD "alg_id_param"
#define GOST_PARAM_ALG_ID "algorithm-id-params"

/*
 * The unprotected attributes of a CMS message, DER encoded one after another.
 * The MAC of CTR-ACPKM-OMAC is one of them, R 1323565.1.025-2019 5.1.2.
 */
#ifndef OSSL_CIPHER_PARAM_PROCESS_UNPROTECTED
# define OSSL_CIPHER_PARAM_PROCESS_UNPROTECTED "unprotected"
#endif

static int cipher_get_unprotected(GOST_CTX *gctx, OSSL_PARAM *p)
{
    STACK_OF(X509_ATTRIBUTE) *attrs = sk_X509_ATTRIBUTE_new_null();
    unsigned char *der = NULL;
    int len, ret = 0;

    /* The MAC is the only one that is added */
    if (attrs != NULL
        && GOST_cipher_ctx_ctrl(gctx->cctx, EVP_CTRL_PROCESS_UNPROTECTED, 1,
                                attrs) > 0
        && sk_X509_ATTRIBUTE_num(attrs) == 1
        && (len = i2d_X509_ATTRIBUTE(sk_X509_ATTRIBUTE_value(attrs, 0),
                                     &der)) > 0)
        ret = OSSL_PARAM_set_octet_string(p, der, (size_t)len);
    OPENSSL_free(der);
    sk_X509_ATTRIBUTE_pop_free(attrs, X509_ATTRIBUTE_free);
    return ret;
}

static int cipher_set_unprotected(GOST_CTX *gctx, const OSSL_PARAM *p)
{
    STACK_OF(X509_ATTRIBUTE) *attrs = NULL;
    const void *data = NULL;
    const unsigned char *der, *end;
    size_t len = 0;
    int ret = 0;

    if (!OSSL_PARAM_get_octet_string_ptr(p, &data, &len)
        || (attrs = sk_X509_ATTRIBUTE_new_null()) == NULL)
        return 0;
    /* |data| is NULL if there are none */
    der = data;
    end = len != 0 ? der + len : der;
    while (der != end) {
        X509_ATTRIBUTE *attr = d2i_X509_ATTRIBUTE(NULL, &der,
                                                  (long)(end - der));

        if (attr == NULL || !sk_X509_ATTRIBUTE_push(attrs, attr)) {
            X509_ATTRIBUTE_free(attr);
            goto err;
        }
    }
    ret = GOST_cipher_ctx_ctrl(gctx->cctx, EVP_CTRL_PROCESS_UNPROTECTED, 0,
                               attrs) > 0;
 err:
    sk_X509_ATTRIBUTE_pop_free(attrs, X509_ATTRIBUTE_free);
    return ret;
}

/* Ciphers whose AlgorithmIdentifier parameters are not just the IV */
static int cipher_has_custom_asn1(const GOST_cipher *c)
{
    return GOST_cipher_set_asn1_parameters_fn(c) != NULL
        || GOST_cipher_get_asn1_parameters_fn(c) != NULL;
}

static int cipher_get_params(const GOST_cipher *c, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    if (c == NULL)
        return 0;
    if (((p = OSSL_PARAM_locate(params, "blocksize")) != NULL
         && !OSSL_PARAM_set_size_t(p, (size_t)GOST_cipher_block_size(c)))
        || ((p = OSSL_PARAM_locate(params, "ivlen")) != NULL
            && !OSSL_PARAM_set_size_t(p, (size_t)GOST_cipher_iv_length(c)))
        || ((p = OSSL_PARAM_locate(params, "keylen")) != NULL
            && !OSSL_PARAM_set_size_t(p, (size_t)GOST_cipher_key_length(c)))
        || ((p = OSSL_PARAM_locate(params, "mode")) != NULL
            && !OSSL_PARAM_set_uint(p, (unsigned int)GOST_cipher_mode(c)))
        || ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD)) != NULL
            && (c == &magma_mgm_cipher || c == &grasshopper_mgm_cipher)
            && !OSSL_PARAM_set_int(p, 1))
        /* Phase 16h, see the comment at OSSL_CIPHER_PARAM_CIPHER_WITH_MAC */
        || ((p = OSSL_PARAM_locate(params,
                OSSL_CIPHER_PARAM_CIPHER_WITH_MAC)) != NULL
            && (c == &magma_ctr_acpkm_omac_cipher
                || c == &grasshopper_ctr_acpkm_omac_cipher)
            && !OSSL_PARAM_set_int(p, 1)))
        return 0;
    return 1;
}

static int cipher_get_ctx_params(void *vgctx, OSSL_PARAM params[])
{
    GOST_CTX *gctx = vgctx;
    OSSL_PARAM *p;

    if (!cipher_get_params(gctx->cipher, params))
        return 0;
    /*
     * Only answer alg_id_param for ciphers that actually have a custom
     * ASN.1 setter — the four CTR-ACPKM and a few others. For ciphers
     * whose AI parameters are just the IV, leave the param untouched so
     * the libcrypto fall-through (default mode-based handling) takes over.
     */
    if (GOST_cipher_set_asn1_parameters_fn(gctx->cipher) != NULL) {
        static const char *const names[2] = {
            GOST_PARAM_ALG_ID_OLD, GOST_PARAM_ALG_ID
        };
        int i;

        for (i = 0; i < 2; i++) {
            ASN1_TYPE *algidparam = NULL;
            unsigned char *der = NULL;
            int derlen = 0;
            int ret;

            if ((p = OSSL_PARAM_locate(params, names[i])) == NULL)
                continue;
            ret = (algidparam = ASN1_TYPE_new()) != NULL
                && GOST_cipher_set_asn1_parameters_fn(gctx->cipher)(gctx->cctx,
                                                                    algidparam) > 0
                && (derlen = i2d_ASN1_TYPE(algidparam, &der)) >= 0
                && OSSL_PARAM_set_octet_string(p, der, (size_t)derlen);

            OPENSSL_free(der);
            ASN1_TYPE_free(algidparam);
            if (!ret)
                return 0;
        }
    }
    if ((p = OSSL_PARAM_locate(params, "updated-iv")) != NULL) {
        const void *iv = GOST_cipher_ctx_iv(gctx->cctx);
        size_t ivlen = (size_t)GOST_cipher_ctx_iv_length(gctx->cctx);

        if (!OSSL_PARAM_set_octet_ptr(p, iv, ivlen)
            && !OSSL_PARAM_set_octet_string(p, iv, ivlen))
            return 0;
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAG)) != NULL) {
        void *tag = NULL;
        size_t taglen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, (const void **)&tag, &taglen)
            || GOST_cipher_ctx_ctrl(gctx->cctx, EVP_CTRL_AEAD_GET_TAG,
                                    (int)taglen, tag) <= 0)
            return 0;
    }
    /*
     * Phase 16h: report OMAC tag length on the "tlsaadpad" GET issued by
     * libcrypto's EVP_CTRL_AEAD_TLS1_AAD translation in evp_enc.c, which
     * returns it as the result of the ctrl. Mirrors the engine-side
     * `EVP_CTRL_AEAD_TLS1_AAD arg=0` overload (writes MAC_MAX_SIZE into
     * the int* and returns it). See the comment at
     * OSSL_CIPHER_PARAM_CIPHER_WITH_MAC.
     */
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD))
            != NULL) {
        size_t mac_len = 0;

        if (gctx->cipher == &grasshopper_ctr_acpkm_omac_cipher)
            mac_len = KUZNYECHIK_MAC_MAX_SIZE;
        else if (gctx->cipher == &magma_ctr_acpkm_omac_cipher)
            mac_len = MAGMA_MAC_MAX_SIZE;
        else
            return 0;
        if (!OSSL_PARAM_set_size_t(p, mac_len))
            return 0;
    }
    /*
     * RFC 9337/9548 PBES2 default PRF for the four CTR-ACPKM ciphers.
     * Reached via the patched EVP_CTRL_PBE_PRF_NID -> "pbe-prf-nid"
     * OSSL_PARAM translation in libcrypto; default & env knob mirror
     * the engine-side ctl so engine and provider answer identically.
     */
    if ((p = OSSL_PARAM_locate(params, "pbe-prf-nid")) != NULL
        && (gctx->cipher == &magma_ctr_acpkm_cipher
            || gctx->cipher == &magma_ctr_acpkm_omac_cipher
            || gctx->cipher == &grasshopper_ctr_acpkm_cipher
            || gctx->cipher == &grasshopper_ctr_acpkm_omac_cipher)) {
        int nid = NID_id_tc26_hmac_gost_3411_2012_512;
        const char *env = get_gost_engine_param(GOST_PARAM_PBE_PARAMS);

        if (env != NULL) {
            if (strcmp(env, "md_gost12_256") == 0)
                nid = NID_id_tc26_hmac_gost_3411_2012_256;
            else if (strcmp(env, "md_gost12_512") == 0)
                nid = NID_id_tc26_hmac_gost_3411_2012_512;
            else if (strcmp(env, "md_gost94") == 0)
                nid = NID_id_HMACGostR3411_94;
        }
        if (!OSSL_PARAM_set_int(p, nid))
            return 0;
    }
    if ((p = OSSL_PARAM_locate(params,
                               OSSL_CIPHER_PARAM_PROCESS_UNPROTECTED)) != NULL
        && !cipher_get_unprotected(gctx, p))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_TLS_MAC)) != NULL) {
        /*
         * libssl reads the MAC extracted from the decrypted record tail
         * (see cipher_update) through the octet_ptr parameter.
         */
        if (!OSSL_PARAM_set_octet_ptr(p, gctx->tls_mac, gctx->tls_mac_size))
            return 0;
    }
    return 1;
}

static int cipher_set_ctx_params(void *vgctx, const OSSL_PARAM params[])
{
    GOST_CTX *gctx = vgctx;
    const OSSL_PARAM *p;

    /* the same data under both names: decoded once */
    if ((p = OSSL_PARAM_locate_const(params, GOST_PARAM_ALG_ID)) != NULL
        || (p = OSSL_PARAM_locate_const(params, GOST_PARAM_ALG_ID_OLD)) != NULL) {
        ASN1_TYPE *algidparam = NULL;
        const unsigned char *der = NULL;
        size_t derlen = 0;
        int ret;

        ret = OSSL_PARAM_get_octet_string_ptr(p, (const void **)&der, &derlen)
            && (algidparam = d2i_ASN1_TYPE(NULL, &der, (long)derlen)) != NULL
            && (GOST_cipher_get_asn1_parameters_fn(gctx->cipher) == NULL
                || GOST_cipher_get_asn1_parameters_fn(gctx->cipher)(gctx->cctx,
                                                                    algidparam) > 0);

        ASN1_TYPE_free(algidparam);
        return ret;
    }
    if ((p = OSSL_PARAM_locate_const(params, "padding")) != NULL) {
        unsigned int pad = 0;
        if (!OSSL_PARAM_get_uint(p, &pad)
            || !GOST_cipher_ctx_set_padding(gctx->cctx, (int)pad))
            return 0;
    }
    if ((p = OSSL_PARAM_locate_const(params, "key-mesh")) != NULL) {
        size_t key_mesh = 0;
        if (!OSSL_PARAM_get_size_t(p, &key_mesh)
            || GOST_cipher_ctx_ctrl(gctx->cctx, EVP_CTRL_KEY_MESH,
                                    (int)key_mesh, NULL) <= 0)
            return 0;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_IVLEN)) != NULL) {
        size_t ivlen = 0;
        if (!OSSL_PARAM_get_size_t(p, &ivlen)
            || GOST_cipher_ctx_ctrl(gctx->cctx, EVP_CTRL_AEAD_SET_IVLEN,
                                    (int)ivlen, NULL) <= 0)
            return 0;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TAG)) != NULL) {
        char tag[1024];
        void *val = (void *)tag;
        size_t taglen = 0;

        if (!OSSL_PARAM_get_octet_string(p, &val, sizeof(tag), &taglen)
            || GOST_cipher_ctx_ctrl(gctx->cctx, EVP_CTRL_AEAD_SET_TAG,
                                    (int)taglen, tag) <= 0)
            return 0;
    }
    if ((p = OSSL_PARAM_locate_const(params,
                                     OSSL_CIPHER_PARAM_PROCESS_UNPROTECTED)) != NULL
        && !cipher_set_unprotected(gctx, p))
        return 0;
    if ((p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLSTREE)) != NULL) {
        const void *val = NULL;
        size_t arg = 0;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &val, &arg)
            || GOST_cipher_ctx_ctrl(gctx->cctx, EVP_CTRL_TLSTREE,
                                    (int)arg, (void *)val) <= 0)
            return 0;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLSTREE_MODE)) != NULL) {
        const void *val = NULL;
        size_t arg = 0;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &val, &arg)
            || GOST_cipher_ctx_ctrl(gctx->cctx, EVP_CTRL_SET_TLSTREE_PARAMS,
                                    (int)arg, (void *)val) <= 0)
            return 0;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS_MAC_SIZE)) != NULL) {
        size_t mac_size = 0;
        if (!OSSL_PARAM_get_size_t(p, &mac_size))
            return 0;
        if (mac_size > EVP_MAX_MD_SIZE)
            return 0;
        OPENSSL_clear_free(gctx->tls_mac, gctx->tls_mac_size);
        gctx->tls_mac = NULL;
        gctx->tls_mac_size = 0;
        if (mac_size != 0) {
            gctx->tls_mac = OPENSSL_malloc(mac_size);
            if (gctx->tls_mac == NULL)
                return 0;
            gctx->tls_mac_size = mac_size;
        }
    }
    return 1;
}

static int cipher_encrypt_init(void *vgctx,
                               const unsigned char *key, size_t keylen,
                               const unsigned char *iv, size_t ivlen,
                               const OSSL_PARAM params[])
{
    GOST_CTX *gctx = vgctx;

    if (!cipher_set_ctx_params(vgctx, params)
        || !cipher_validate_init_inputs(gctx, key, keylen, iv, ivlen))
        return 0;

    return GOST_CipherInit_ex(gctx->cctx, gctx->cipher, key, iv, 1);
}

static int cipher_decrypt_init(void *vgctx,
                               const unsigned char *key, size_t keylen,
                               const unsigned char *iv, size_t ivlen,
                               const OSSL_PARAM params[])
{
    GOST_CTX *gctx = vgctx;

    if (!cipher_set_ctx_params(vgctx, params)
        || !cipher_validate_init_inputs(gctx, key, keylen, iv, ivlen))
        return 0;
    return GOST_CipherInit_ex(gctx->cctx, gctx->cipher, key, iv, 0);
}

static int cipher_update(void *vgctx,
                         unsigned char *out, size_t *outl, size_t outsize,
                         const unsigned char *in, size_t inl)
{
    GOST_CTX *gctx = vgctx;

    int int_outl = outl != NULL ? *outl : 0;
    int res = GOST_CipherUpdate(gctx->cctx, out, &int_outl, in, (int)inl);

    if (res > 0) {
        /*
         * In TLS the MAC is encrypted together with the data, libssl
         * expects the provider to cut the MAC off the tail of the
         * decrypted record and to hand it over later through the
         * OSSL_CIPHER_PARAM_TLS_MAC (octet_ptr) parameter. This works
         * only for stream ciphers which don't buffer data internally,
         * i.e. all GOST TLS 1.2 suites.
         */
        if (!GOST_cipher_ctx_encrypting(gctx->cctx)
            && gctx->tls_mac_size > 0) {
            if (out == NULL || int_outl < 0
                || (size_t)int_outl < gctx->tls_mac_size)
                return 0;
            int_outl -= (int)gctx->tls_mac_size;
            memcpy(gctx->tls_mac, out + int_outl, gctx->tls_mac_size);
        }
        if (outl != NULL)
            *outl = (size_t)int_outl;
    }
    return res > 0;
}

static int cipher_final(void *vgctx,
                        unsigned char *out, size_t *outl, size_t outsize)
{
    GOST_CTX *gctx = vgctx;
    int int_outl = outl != NULL ? *outl : 0;
    int res = GOST_CipherFinal(gctx->cctx, out, &int_outl);

    if (res > 0 && outl != NULL)
        *outl = (size_t)int_outl;
    return res > 0;
}

/*
 * The parameters of cipher_get_ctx_params() and cipher_set_ctx_params().
 * The AlgorithmIdentifier parameters are listed only for the ciphers with
 * their own (cipher_has_custom_asn1()): libcrypto takes that as
 * EVP_CIPH_FLAG_CUSTOM_ASN1 and passes the parameters to the provider
 * (EVP_CIPHER_asn1_to_param(), EVP_CIPHER_param_to_asn1(), CMS); for the
 * other ciphers it encodes the IV itself.
 */
#define GOST_CIPHER_GETTABLE_CTX_PARAMS                                 \
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),              \
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),                   \
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),                  \
    OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),                      \
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_AEAD, NULL),                       \
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_CIPHER_WITH_MAC, NULL),            \
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV, NULL, 0),     \
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),       \
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD, NULL),       \
    OSSL_PARAM_int("pbe-prf-nid", NULL),                                \
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_PROCESS_UNPROTECTED, NULL, 0), \
    OSSL_PARAM_octet_ptr(OSSL_CIPHER_PARAM_TLS_MAC, NULL, 0)

#define GOST_CIPHER_SETTABLE_CTX_PARAMS                                 \
    OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),                   \
    OSSL_PARAM_size_t("key-mesh", NULL),                                \
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),                   \
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),       \
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_TLSTREE, NULL, 0),        \
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_TLSTREE_MODE, NULL, 0),   \
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_PROCESS_UNPROTECTED, NULL, 0), \
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE, NULL)

#define GOST_CIPHER_ALG_ID_PARAMS                                       \
    OSSL_PARAM_octet_string(GOST_PARAM_ALG_ID, NULL, 0),                \
    OSSL_PARAM_octet_string(GOST_PARAM_ALG_ID_OLD, NULL, 0)

static const OSSL_PARAM cipher_gettable_ctx_params_iv[] = {
    GOST_CIPHER_GETTABLE_CTX_PARAMS,
    OSSL_PARAM_END
};

static const OSSL_PARAM cipher_gettable_ctx_params_asn1[] = {
    GOST_CIPHER_GETTABLE_CTX_PARAMS,
    GOST_CIPHER_ALG_ID_PARAMS,
    OSSL_PARAM_END
};

static const OSSL_PARAM cipher_settable_ctx_params_iv[] = {
    GOST_CIPHER_SETTABLE_CTX_PARAMS,
    OSSL_PARAM_END
};

static const OSSL_PARAM cipher_settable_ctx_params_asn1[] = {
    GOST_CIPHER_SETTABLE_CTX_PARAMS,
    GOST_CIPHER_ALG_ID_PARAMS,
    OSSL_PARAM_END
};

static const OSSL_PARAM *cipher_gettable_ctx_params(const GOST_cipher *c)
{
    return cipher_has_custom_asn1(c) ? cipher_gettable_ctx_params_asn1
        : cipher_gettable_ctx_params_iv;
}

static const OSSL_PARAM *cipher_settable_ctx_params(const GOST_cipher *c)
{
    return cipher_has_custom_asn1(c) ? cipher_settable_ctx_params_asn1
        : cipher_settable_ctx_params_iv;
}

/*
 * These are named like the EVP_CIPHER templates in gost_crypt.c, with the
 * added suffix "_functions".  Hopefully, that makes it easy to find the
 * actual implementation.
 */
typedef void (*fptr_t)(void);
#define MAKE_FUNCTIONS(name)                                            \
    static OSSL_FUNC_cipher_get_params_fn name##_get_params;            \
    static int name##_get_params(OSSL_PARAM *params)                    \
    {                                                                   \
        return cipher_get_params(&name, params);                        \
    }                                                                   \
    static OSSL_FUNC_cipher_newctx_fn name##_newctx;                    \
    static void *name##_newctx(void *provctx)                           \
    {                                                                   \
        return cipher_newctx(provctx, &name);                           \
    }                                                                   \
    static OSSL_FUNC_cipher_gettable_ctx_params_fn                      \
        name##_gettable_ctx_params;                                     \
    static const OSSL_PARAM *name##_gettable_ctx_params(void *cctx,     \
                                                       void *provctx)  \
    {                                                                   \
        return cipher_gettable_ctx_params(&name);                       \
    }                                                                   \
    static OSSL_FUNC_cipher_settable_ctx_params_fn                      \
        name##_settable_ctx_params;                                     \
    static const OSSL_PARAM *name##_settable_ctx_params(void *cctx,     \
                                                       void *provctx)  \
    {                                                                   \
        return cipher_settable_ctx_params(&name);                       \
    }                                                                   \
    static const OSSL_DISPATCH name##_functions[] = {                   \
        { OSSL_FUNC_CIPHER_GET_PARAMS, (fptr_t)name##_get_params },     \
        { OSSL_FUNC_CIPHER_NEWCTX, (fptr_t)name##_newctx },             \
        { OSSL_FUNC_CIPHER_DUPCTX, (fptr_t)cipher_dupctx },             \
        { OSSL_FUNC_CIPHER_FREECTX, (fptr_t)cipher_freectx },           \
        { OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (fptr_t)cipher_get_ctx_params }, \
        { OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (fptr_t)cipher_set_ctx_params }, \
        { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,                         \
          (fptr_t)name##_gettable_ctx_params },                         \
        { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,                         \
          (fptr_t)name##_settable_ctx_params },                         \
        { OSSL_FUNC_CIPHER_ENCRYPT_INIT, (fptr_t)cipher_encrypt_init }, \
        { OSSL_FUNC_CIPHER_DECRYPT_INIT, (fptr_t)cipher_decrypt_init }, \
        { OSSL_FUNC_CIPHER_UPDATE, (fptr_t)cipher_update },             \
        { OSSL_FUNC_CIPHER_FINAL, (fptr_t)cipher_final },               \
        { 0, NULL },                                                    \
    }

MAKE_FUNCTIONS(Gost28147_89_cipher);
MAKE_FUNCTIONS(Gost28147_89_cnt_cipher);
MAKE_FUNCTIONS(Gost28147_89_cnt_12_cipher);
MAKE_FUNCTIONS(Gost28147_89_cbc_cipher);
MAKE_FUNCTIONS(grasshopper_ecb_cipher);
MAKE_FUNCTIONS(grasshopper_cbc_cipher);
MAKE_FUNCTIONS(grasshopper_cfb_cipher);
MAKE_FUNCTIONS(grasshopper_ofb_cipher);
MAKE_FUNCTIONS(grasshopper_ctr_cipher);
MAKE_FUNCTIONS(magma_ecb_cipher);
MAKE_FUNCTIONS(magma_cbc_cipher);
MAKE_FUNCTIONS(magma_ofb_cipher);
MAKE_FUNCTIONS(magma_cfb_cipher);
MAKE_FUNCTIONS(magma_ctr_cipher);
MAKE_FUNCTIONS(magma_ctr_acpkm_cipher);
MAKE_FUNCTIONS(magma_ctr_acpkm_omac_cipher);
MAKE_FUNCTIONS(magma_mgm_cipher);
MAKE_FUNCTIONS(grasshopper_ctr_acpkm_cipher);
MAKE_FUNCTIONS(grasshopper_ctr_acpkm_omac_cipher);
MAKE_FUNCTIONS(grasshopper_mgm_cipher);
MAKE_FUNCTIONS(magma_kexp15_cipher);
MAKE_FUNCTIONS(kuznyechik_kexp15_cipher);
MAKE_FUNCTIONS(gost89_none_keywrap_cipher);
MAKE_FUNCTIONS(gost89_cryptopro_keywrap_cipher);

/* The OSSL_ALGORITHM for the provider's operation query function */
const OSSL_ALGORITHM GOST_prov_ciphers[] = {
    { SN_id_Gost28147_89 ":gost89:GOST 28147-89:1.2.643.2.2.21", NULL,
      Gost28147_89_cipher_functions },
    { SN_gost89_cnt, NULL, Gost28147_89_cnt_cipher_functions },
    { SN_gost89_cnt_12, NULL, Gost28147_89_cnt_12_cipher_functions },
    { SN_gost89_cbc, NULL, Gost28147_89_cbc_cipher_functions },
    { SN_grasshopper_ecb, NULL, grasshopper_ecb_cipher_functions },
    { SN_grasshopper_cbc, NULL, grasshopper_cbc_cipher_functions },
    { SN_grasshopper_cfb, NULL, grasshopper_cfb_cipher_functions },
    { SN_grasshopper_ofb, NULL, grasshopper_ofb_cipher_functions },
    { SN_grasshopper_ctr, NULL, grasshopper_ctr_cipher_functions },
    { SN_magma_ecb, NULL, magma_ecb_cipher_functions },
    { SN_magma_cbc, NULL, magma_cbc_cipher_functions },
    { SN_magma_ofb, NULL, magma_ofb_cipher_functions },
    { SN_magma_cfb, NULL, magma_cfb_cipher_functions },
    { SN_magma_ctr, NULL, magma_ctr_cipher_functions },
    { SN_magma_ctr_acpkm ":1.2.643.7.1.1.5.1.1", NULL,
      magma_ctr_acpkm_cipher_functions },
    { SN_magma_ctr_acpkm_omac ":1.2.643.7.1.1.5.1.2", NULL,
      magma_ctr_acpkm_omac_cipher_functions },
    { "magma-mgm", NULL, magma_mgm_cipher_functions },
    { SN_kuznyechik_ctr_acpkm ":1.2.643.7.1.1.5.2.1", NULL,
      grasshopper_ctr_acpkm_cipher_functions },
    { SN_kuznyechik_ctr_acpkm_omac ":1.2.643.7.1.1.5.2.2", NULL,
      grasshopper_ctr_acpkm_omac_cipher_functions },
    { "kuznyechik-mgm", NULL, grasshopper_mgm_cipher_functions },
    /* CryptoPro proprietary keybag CEK-unwrap — file-internal cipher
     * referenced by the EVP_PBE entry for OID 1.2.840.113549.1.12.1.80
     * (registered in 15a-6 from OSSL_provider_init). The OID
     * 1.2.643.7.1.99.1.1 lives only in this provider's NID table; it
     * is never serialised on the wire. Implementation in
     * gost_cryptopro_keybag.c. */
    { SN_CRYPTOPRO_KEYBAG_UNWRAP ":" OID_CRYPTOPRO_KEYBAG_UNWRAP, NULL,
      cryptopro_keybag_unwrap_cipher_functions },
    /* KExp15/KImp15, R 1323565.1.017-2018 */
    { SN_magma_kexp15 ":1.2.643.7.1.1.7.1.1", NULL,
      magma_kexp15_cipher_functions },
    { SN_kuznyechik_kexp15 ":1.2.643.7.1.1.7.2.1", NULL,
      kuznyechik_kexp15_cipher_functions },
    /* the key wraps of RFC 4357 6.1 and 6.3 */
    { SN_gost89_none_keywrap ":" OID_gost89_none_keywrap, NULL,
      gost89_none_keywrap_cipher_functions },
    { SN_gost89_cryptopro_keywrap ":" OID_gost89_cryptopro_keywrap, NULL,
      gost89_cryptopro_keywrap_cipher_functions },
    { NULL , NULL, NULL }
};
