/*
 * The key wraps of GOST 28147-89, RFC 4357 6.1 (id-Gost28147-89-None-KeyWrap)
 * and 6.3 (id-Gost28147-89-CryptoPro-KeyWrap), as ciphers.
 *
 * The key is the KEK (32 bytes), the IV is the UKM (8 bytes), the S-box is
 * the encryptionParamSet of Gost28147-89-KeyWrapParameters (RFC 4490 8.1),
 * CryptoPro-A if not given. CryptoPro-KeyWrap first diversifies the KEK with
 * the UKM (RFC 4357 6.5).
 *
 * Encryption takes the 32-byte key and gives it encrypted in ECB mode,
 * followed by its 4-byte MAC (IV = UKM): 36 bytes. Decryption takes these
 * 36 bytes, or the same as Gost28147-89-EncryptedKey without maskKey
 * (RFC 4490 8.1, a SEQUENCE of the two OCTET STRINGs: what CMS has in the
 * encryptedKey of a KeyAgreeRecipientInfo and gives to the cipher), and
 * fails if the MAC is wrong. Like the AES key wraps of OpenSSL, each update
 * takes all of the input; with out == NULL it gives the length of the output.
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */

#include <string.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/crypto.h>

#include "gost_lcl.h"
#include "gost89.h"
#include "gost_keywrap.h"
#include "gost_cipher_details.h"
#include "gost_cipher_ctx.h"

#define KW_KEY_LEN 32
#define KW_UKM_LEN 8
#define KW_MAC_LEN 4
#define KW_WRAPPED_LEN (KW_KEY_LEN + KW_MAC_LEN)
#define KW_FLAGS (EVP_CIPH_CTRL_INIT | EVP_CIPH_WRAP_MODE | EVP_CIPH_CUSTOM_IV \
                  | EVP_CIPH_FLAG_CUSTOM_CIPHER | EVP_CIPH_ALWAYS_CALL_INIT)

typedef struct {
    gost_ctx cctx;
    int paramNID;
    unsigned char kek[KW_KEY_LEN];
    unsigned char ukm[KW_UKM_LEN];
} GOST_KEYWRAP_CTX;

static int kw_set_param(GOST_KEYWRAP_CTX *c, int nid)
{
    ASN1_OBJECT *obj = OBJ_nid2obj(nid);
    const struct gost_cipher_info *info;

    /* NULL would mean the parameters of the configuration */
    if (obj == NULL || (info = get_encryption_params(obj)) == NULL)
        return 0;
    gost_init(&c->cctx, info->sblock);
    c->paramNID = info->nid;
    return 1;
}

static int kw_init(GOST_cipher_ctx *ctx, const unsigned char *key,
                   const unsigned char *iv, int enc)
{
    GOST_KEYWRAP_CTX *c = GOST_cipher_ctx_get_cipher_data(ctx);

    if (c->paramNID == NID_undef
        && !kw_set_param(c, NID_id_Gost28147_89_CryptoPro_A_ParamSet))
        return 0;
    if (iv != NULL)
        memcpy(c->ukm, iv, KW_UKM_LEN);
    if (key != NULL)
        memcpy(c->kek, key, KW_KEY_LEN);
    return 1;
}

/* Sets the key of the cipher: the KEK, diversified for CryptoPro-KeyWrap */
static int kw_set_kek(GOST_KEYWRAP_CTX *c, int diversify)
{
    unsigned char kek[KW_KEY_LEN];
    int ret;

    if (diversify)
        ret = keyDiversifyCryptoPro(&c->cctx, c->kek, c->ukm, kek);
    else {
        memcpy(kek, c->kek, KW_KEY_LEN);
        ret = 1;
    }
    ret = ret && gost_key(&c->cctx, kek);
    OPENSSL_cleanse(kek, sizeof(kek));
    return ret;
}

/* The encrypted key and the MAC, from 36 bytes or Gost28147-89-EncryptedKey */
static int kw_split(const unsigned char *in, size_t inl,
                    unsigned char wrapped[KW_WRAPPED_LEN])
{
    GOST_KEY_INFO *ki;
    const unsigned char *p = in;
    int ok;

    if (inl == KW_WRAPPED_LEN) {
        memcpy(wrapped, in, KW_WRAPPED_LEN);
        return 1;
    }
    if (inl > 64)
        return 0;
    ki = d2i_GOST_KEY_INFO(NULL, &p, (long)inl);
    ok = ki != NULL && (size_t)(p - in) == inl
        && ASN1_STRING_length(ki->encrypted_key) == KW_KEY_LEN
        && ASN1_STRING_length(ki->imit) == KW_MAC_LEN;
    if (ok) {
        memcpy(wrapped, ASN1_STRING_get0_data(ki->encrypted_key), KW_KEY_LEN);
        memcpy(wrapped + KW_KEY_LEN, ASN1_STRING_get0_data(ki->imit),
               KW_MAC_LEN);
    }
    GOST_KEY_INFO_free(ki);
    return ok;
}

static int kw_do(GOST_cipher_ctx *ctx, unsigned char *out,
                 const unsigned char *in, size_t inl, int diversify)
{
    GOST_KEYWRAP_CTX *c = GOST_cipher_ctx_get_cipher_data(ctx);
    int enc = GOST_cipher_ctx_encrypting(ctx) ? 1 : 0;
    unsigned char wrapped[KW_WRAPPED_LEN], key[KW_KEY_LEN], mac[KW_MAC_LEN];
    int ret = -1;

    /* the final call: the updates have given everything */
    if (in == NULL && inl == 0)
        return 0;
    if (out == NULL)
        return enc ? KW_WRAPPED_LEN : KW_KEY_LEN;
    if (in == NULL || (enc && inl != KW_KEY_LEN)
        || (!enc && !kw_split(in, inl, wrapped)))
        return -1;
    if (!kw_set_kek(c, diversify))
        goto end;

    if (enc) {
        gost_enc(&c->cctx, in, wrapped, KW_KEY_LEN / 8);
        if (!gost_mac_iv(&c->cctx, KW_MAC_LEN * 8, c->ukm, in, KW_KEY_LEN,
                         wrapped + KW_KEY_LEN))
            goto end;
        memcpy(out, wrapped, KW_WRAPPED_LEN);
        ret = KW_WRAPPED_LEN;
    } else {
        /* the key is written only if its MAC is right */
        gost_dec(&c->cctx, wrapped, key, KW_KEY_LEN / 8);
        if (!gost_mac_iv(&c->cctx, KW_MAC_LEN * 8, c->ukm, key, KW_KEY_LEN,
                         mac)
            || CRYPTO_memcmp(mac, wrapped + KW_KEY_LEN, KW_MAC_LEN) != 0)
            goto end;
        memcpy(out, key, KW_KEY_LEN);
        ret = KW_KEY_LEN;
    }
 end:
    OPENSSL_cleanse(wrapped, sizeof(wrapped));
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(mac, sizeof(mac));
    return ret;
}

static int kw_do_none(GOST_cipher_ctx *ctx, unsigned char *out,
                      const unsigned char *in, size_t inl)
{
    return kw_do(ctx, out, in, inl, 0);
}

static int kw_do_cryptopro(GOST_cipher_ctx *ctx, unsigned char *out,
                           const unsigned char *in, size_t inl)
{
    return kw_do(ctx, out, in, inl, 1);
}

static int kw_cleanup(GOST_cipher_ctx *ctx)
{
    GOST_KEYWRAP_CTX *c = GOST_cipher_ctx_get_cipher_data(ctx);

    if (c != NULL) {
        gost_destroy(&c->cctx);
        OPENSSL_cleanse(c, sizeof(*c));
    }
    return 1;
}

static int kw_ctrl(GOST_cipher_ctx *ctx, int type, int arg, void *ptr)
{
    GOST_KEYWRAP_CTX *c = GOST_cipher_ctx_get_cipher_data(ctx);

    switch (type) {
    case EVP_CTRL_INIT:
        GOST_cipher_ctx_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
        return 1;
    case EVP_CTRL_SET_SBOX:
        {
            int nid = ptr != NULL ? OBJ_txt2nid(ptr) : NID_undef;

            return c != NULL && nid != NID_undef && kw_set_param(c, nid);
        }
    default:
        return -2;
    }
}

/* Gost28147-89-KeyWrapParameters with the S-box and the UKM */
static int kw_set_asn1_parameters(GOST_cipher_ctx *ctx, ASN1_TYPE *params)
{
    GOST_KEYWRAP_CTX *c = GOST_cipher_ctx_get_cipher_data(ctx);
    GOST_KEY_WRAP_PARAMS *kwp = GOST_KEY_WRAP_PARAMS_new();
    ASN1_STRING *seq = NULL;
    int ret = 0;

    if (kwp == NULL)
        return 0;
    ASN1_OBJECT_free(kwp->enc_param_set);
    kwp->enc_param_set = OBJ_nid2obj(c->paramNID);
    if (kwp->enc_param_set == NULL
        || (kwp->ukm = ASN1_OCTET_STRING_new()) == NULL
        || !ASN1_OCTET_STRING_set(kwp->ukm, c->ukm, KW_UKM_LEN)
        || ASN1_item_pack(kwp, ASN1_ITEM_rptr(GOST_KEY_WRAP_PARAMS), &seq)
           == NULL)
        goto end;
    ASN1_TYPE_set(params, V_ASN1_SEQUENCE, seq);
    ret = 1;
 end:
    GOST_KEY_WRAP_PARAMS_free(kwp);
    return ret;
}

static int kw_get_asn1_parameters(GOST_cipher_ctx *ctx, ASN1_TYPE *params)
{
    GOST_KEYWRAP_CTX *c = GOST_cipher_ctx_get_cipher_data(ctx);
    GOST_KEY_WRAP_PARAMS *kwp;
    int ret = 0;

    if (params == NULL || ASN1_TYPE_get(params) != V_ASN1_SEQUENCE)
        return -1;
    kwp = ASN1_TYPE_unpack_sequence(ASN1_ITEM_rptr(GOST_KEY_WRAP_PARAMS),
                                    params);
    if (kwp == NULL)
        return -1;
    if (!kw_set_param(c, OBJ_obj2nid(kwp->enc_param_set)))
        goto end;
    if (kwp->ukm != NULL) {
        if (ASN1_STRING_length(kwp->ukm) != KW_UKM_LEN)
            goto end;
        memcpy(c->ukm, ASN1_STRING_get0_data(kwp->ukm), KW_UKM_LEN);
    }
    ret = 1;
 end:
    GOST_KEY_WRAP_PARAMS_free(kwp);
    return ret > 0 ? 1 : -1;
}

static GOST_cipher keywrap_template_cipher = {
    .block_size = 8,
    .key_len = KW_KEY_LEN,
    .iv_len = KW_UKM_LEN,
    .flags = KW_FLAGS,
    .ctx_size = sizeof(GOST_KEYWRAP_CTX),
    .init = kw_init,
    .cleanup = kw_cleanup,
    .ctrl = kw_ctrl,
    .set_asn1_parameters = kw_set_asn1_parameters,
    .get_asn1_parameters = kw_get_asn1_parameters,
};

/* The NIDs are made by the engine: OpenSSL does not have these OIDs */
GOST_cipher gost89_none_keywrap_cipher = {
    .template = &keywrap_template_cipher,
    .nid = NID_undef,
    .do_cipher = kw_do_none,
};

GOST_cipher gost89_cryptopro_keywrap_cipher = {
    .template = &keywrap_template_cipher,
    .nid = NID_undef,
    .do_cipher = kw_do_cryptopro,
};

static void none_keywrap_nid(int nid)
{
    gost89_none_keywrap_cipher.nid = nid;
}

static void cryptopro_keywrap_nid(int nid)
{
    gost89_cryptopro_keywrap_cipher.nid = nid;
}

GOST_NID_JOB gost89_none_keywrap_NID = {
    .sn = SN_gost89_none_keywrap,
    .ln = LN_gost89_none_keywrap,
    .oid = OID_gost89_none_keywrap,
    .callback = none_keywrap_nid,
};

GOST_NID_JOB gost89_cryptopro_keywrap_NID = {
    .sn = SN_gost89_cryptopro_keywrap,
    .ln = LN_gost89_cryptopro_keywrap,
    .oid = OID_gost89_cryptopro_keywrap,
    .callback = cryptopro_keywrap_nid,
};
