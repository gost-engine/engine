/**********************************************************************
 *             gost_crypt.c - Initialize all ciphers                  *
 *                                                                    *
 *             Copyright (c) 2005-2006 Cryptocom LTD                  *
 *             Copyright (c) 2020 Chikunov Vitaly <vt@altlinux.org>   *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *       OpenSSL interface to GOST 28147-89 cipher functions          *
 *          Requires OpenSSL 0.9.9 for compilation                    *
 **********************************************************************/
#include <string.h>
#include "gost89.h"
#include "gost89_hw.h"
#include <openssl/err.h>
#include <openssl/rand.h>
#include "e_gost_err.h"
#include "gost_lcl.h"
#include "gost_gost2015.h"
#include "gost_mgm_gf.h"
#include "gost_tls12_additional.h"
#include "gost_digest_details.h"
#include "gost_cipher_details.h"
#include "gost_cipher_ctx.h"
#include "gost_fetch.h"

#if !defined(CCGOST_DEBUG) && !defined(DEBUG)
# ifndef NDEBUG
#  define NDEBUG
# endif
#endif
#include <assert.h>

#define MAGMA_BLOCK_SIZE 8
#define MAGMA_BLOCK_MASK (MAGMA_BLOCK_SIZE - 1)

static int gost_cipher_init(GOST_cipher_ctx *ctx, const unsigned char *key,
                            const unsigned char *iv, int enc);
static int gost_cipher_init_cbc(GOST_cipher_ctx *ctx, const unsigned char *key,
                                const unsigned char *iv, int enc);
static int gost_cipher_init_cpa(GOST_cipher_ctx *ctx, const unsigned char *key,
                                const unsigned char *iv, int enc);
static int gost_cipher_init_cp_12(GOST_cipher_ctx *ctx,
                                  const unsigned char *key,
                                  const unsigned char *iv, int enc);
/* Handles block of data in CFB mode */
static int gost_cipher_do_cfb(GOST_cipher_ctx *ctx, unsigned char *out,
                              const unsigned char *in, size_t inl);
/* Handles block of data in CBC mode */
static int gost_cipher_do_cbc(GOST_cipher_ctx *ctx, unsigned char *out,
                              const unsigned char *in, size_t inl);
/* Handles block of data in CNT mode */
static int gost_cipher_do_cnt(GOST_cipher_ctx *ctx, unsigned char *out,
                              const unsigned char *in, size_t inl);
/* Cleanup function */
static int gost_cipher_cleanup(GOST_cipher_ctx *);
static int gost_magma_mgm_cleanup(GOST_cipher_ctx *c);
/* set/get cipher parameters */
static int gost89_set_asn1_parameters(GOST_cipher_ctx *ctx, ASN1_TYPE *params);
static int gost89_get_asn1_parameters(GOST_cipher_ctx *ctx, ASN1_TYPE *params);
/* Control function */
static int gost_cipher_ctl(GOST_cipher_ctx *ctx, int type, int arg, void *ptr);

static int magma_cipher_init(GOST_cipher_ctx *ctx, const unsigned char *key,
                             const unsigned char *iv, int enc);
static int magma_cipher_init_ctr_acpkm_omac(GOST_cipher_ctx *ctx, const unsigned char *key,
                             const unsigned char *iv, int enc);
static int gost_magma_cipher_init_mgm(GOST_cipher_ctx *ctx, const unsigned char *key,
                                 const unsigned char *iv, int enc);
/* Handles block of data in CBC mode */
static int magma_cipher_do_ecb(GOST_cipher_ctx *ctx, unsigned char *out,
                               const unsigned char *in, size_t inl);
static int magma_cipher_do_cbc(GOST_cipher_ctx *ctx, unsigned char *out,
                               const unsigned char *in, size_t inl);
static int magma_cipher_do_ctr(GOST_cipher_ctx *ctx, unsigned char *out,
                               const unsigned char *in, size_t inl);
static int magma_cipher_do_ofb(GOST_cipher_ctx *ctx, unsigned char *out,
                               const unsigned char *in, size_t inl);
static int magma_cipher_do_cfb(GOST_cipher_ctx *ctx, unsigned char *out,
                               const unsigned char *in, size_t inl);

static int magma_cipher_do_ctr_acpkm_omac(GOST_cipher_ctx *ctx, unsigned char *out,
                               const unsigned char *in, size_t inl);
static int gost_magma_cipher_do_mgm(GOST_cipher_ctx *ctx, unsigned char *out,
                                   const unsigned char *in, size_t len);
/* set/get cipher parameters */
static int magma_set_asn1_parameters(GOST_cipher_ctx *ctx, ASN1_TYPE *params);
static int magma_get_asn1_parameters(GOST_cipher_ctx *ctx, ASN1_TYPE *params);
/* Control function */
static int magma_cipher_ctl(GOST_cipher_ctx *ctx, int type, int arg, void *ptr);
static int magma_cipher_ctl_acpkm_omac(GOST_cipher_ctx *ctx, int type, int arg, void *ptr);
static int magma_cipher_cleanup_acpkm_omac(GOST_cipher_ctx *ctx);

/* Cipher context of magma-ctr-acpkm-omac */
struct ossl_gost_omac_cipher_ctx {
    struct ossl_gost_cipher_ctx c;  /* first: the CTR-ACPKM code uses it */
    gost_ctx omac_cctx;             /* key schedule of the MAC */
    gost2015_omac omac;
};
static int gost_magma_mgm_ctrl(GOST_cipher_ctx *c, int type, int arg, void *ptr);

static GOST_cipher gost_template_cipher = {
    .block_size = 8,
    .key_len = 32,
    .iv_len = 8,
    .flags = EVP_CIPH_CUSTOM_IV |
        EVP_CIPH_RAND_KEY |
        EVP_CIPH_ALWAYS_CALL_INIT,
    .cleanup = gost_cipher_cleanup,
    .ctx_size = sizeof(struct ossl_gost_cipher_ctx),
    .set_asn1_parameters = gost89_set_asn1_parameters,
    .get_asn1_parameters = gost89_get_asn1_parameters,
    .ctrl = gost_cipher_ctl,
};

GOST_cipher Gost28147_89_cipher = {
    .nid = NID_id_Gost28147_89,
    .template = &gost_template_cipher,
    .block_size = 1,
    .flags = EVP_CIPH_CFB_MODE |
        EVP_CIPH_NO_PADDING,
    .init = gost_cipher_init,
    .do_cipher = gost_cipher_do_cfb,
};

GOST_cipher Gost28147_89_cbc_cipher = {
    .nid = NID_gost89_cbc,
    .template = &gost_template_cipher,
    .flags = EVP_CIPH_CBC_MODE,
    .init = gost_cipher_init_cbc,
    .do_cipher = gost_cipher_do_cbc,
};

GOST_cipher Gost28147_89_cnt_cipher = {
    .nid = NID_gost89_cnt,
    .template = &gost_template_cipher,
    .block_size = 1,
    .flags = EVP_CIPH_OFB_MODE |
        EVP_CIPH_NO_PADDING,
    .init = gost_cipher_init_cpa,
    .do_cipher = gost_cipher_do_cnt,
};

GOST_cipher Gost28147_89_cnt_12_cipher = {
    .nid = NID_gost89_cnt_12,
    .template = &gost_template_cipher,
    .block_size = 1,
    .flags = EVP_CIPH_OFB_MODE |
        EVP_CIPH_NO_PADDING,
    .init = gost_cipher_init_cp_12,
    .do_cipher = gost_cipher_do_cnt,
};

static GOST_cipher magma_template_cipher = {
    .block_size = 8,
    .key_len = 32,
    .flags =
        EVP_CIPH_RAND_KEY |
        EVP_CIPH_ALWAYS_CALL_INIT,
    .cleanup = gost_cipher_cleanup,
    .ctx_size = sizeof(struct ossl_gost_cipher_ctx),
    .set_asn1_parameters = magma_set_asn1_parameters,
    .get_asn1_parameters = magma_get_asn1_parameters,
    .do_cipher = magma_cipher_do_ctr,
    .ctrl = magma_cipher_ctl,
};

GOST_cipher magma_ctr_cipher = {
    .nid = NID_magma_ctr,
    .template = &magma_template_cipher,
    .block_size = 1,
    .iv_len = 4,
    .flags = EVP_CIPH_CTR_MODE |
        EVP_CIPH_CUSTOM_IV |
        EVP_CIPH_NO_PADDING,
    .init = magma_cipher_init,
};

GOST_cipher magma_ctr_acpkm_cipher = {
    .nid = NID_magma_ctr_acpkm,
    .template = &magma_template_cipher,
    .block_size = 1,
    .iv_len = 4,
    .flags = EVP_CIPH_CTR_MODE |
        EVP_CIPH_CUSTOM_IV |
        EVP_CIPH_NO_PADDING,
    .init = magma_cipher_init,
};

GOST_cipher magma_ctr_acpkm_omac_cipher = {
    .nid = NID_magma_ctr_acpkm_omac,
    .template = &magma_template_cipher,
    .block_size = 1,
    .iv_len = 4,
    .flags = EVP_CIPH_CTR_MODE |
        EVP_CIPH_CUSTOM_IV |
        EVP_CIPH_NO_PADDING |
        EVP_CIPH_CUSTOM_COPY |
        EVP_CIPH_FLAG_CUSTOM_CIPHER |
        EVP_CIPH_FLAG_CIPHER_WITH_MAC,
    .init = magma_cipher_init_ctr_acpkm_omac,
    .do_cipher = magma_cipher_do_ctr_acpkm_omac,
    .ctrl = magma_cipher_ctl_acpkm_omac,
    .cleanup = magma_cipher_cleanup_acpkm_omac,
    .ctx_size = sizeof(struct ossl_gost_omac_cipher_ctx),
};

GOST_cipher magma_ecb_cipher = {
    .nid = NID_magma_ecb,
    .template = &magma_template_cipher,
    .flags = EVP_CIPH_ECB_MODE,
    .init = magma_cipher_init,
    .do_cipher = magma_cipher_do_ecb,
};

GOST_cipher magma_mgm_cipher = {
    .nid = NID_undef,
    .template = &magma_template_cipher,
    .block_size = 1,
    .iv_len = 8,
    .flags = EVP_CIPH_NO_PADDING |
        EVP_CIPH_CUSTOM_IV | EVP_CIPH_FLAG_CUSTOM_CIPHER |
        EVP_CIPH_CTRL_INIT | EVP_CIPH_FLAG_AEAD_CIPHER |
        EVP_CIPH_CUSTOM_COPY,
    .init = gost_magma_cipher_init_mgm,
    .do_cipher = gost_magma_cipher_do_mgm,
    .ctrl = gost_magma_mgm_ctrl,
    .cleanup = gost_magma_mgm_cleanup,
    .ctx_size = sizeof(gost_mgm_ctx)
};

static void magma_NID_callback (int nid)
{
    magma_mgm_cipher.nid = nid;
}

GOST_NID_JOB magma_mgm_NID = {
    .sn = SN_magma_mgm,
    .ln = SN_magma_mgm,
    .callback = magma_NID_callback,
};

GOST_cipher magma_cbc_cipher = {
    .nid = NID_magma_cbc,
    .template = &gost_template_cipher,
    .iv_len = 8,
    .flags = EVP_CIPH_CBC_MODE |
        EVP_CIPH_CUSTOM_IV,
    .init = magma_cipher_init,
    .do_cipher = magma_cipher_do_cbc,
};

/*
 * GOST R 34.13-2015 OFB (5.3) and CFB (5.5) of Magma with s = n, the IV of
 * one block (m = n). An IV of z blocks is z messages with one block of it.
 */
GOST_cipher magma_ofb_cipher = {
    .nid = NID_magma_ofb,
    .template = &gost_template_cipher,
    .block_size = 1,
    .iv_len = 8,
    .flags = EVP_CIPH_OFB_MODE |
        EVP_CIPH_CUSTOM_IV |
        EVP_CIPH_NO_PADDING,
    .init = magma_cipher_init,
    .do_cipher = magma_cipher_do_ofb,
};

GOST_cipher magma_cfb_cipher = {
    .nid = NID_magma_cfb,
    .template = &gost_template_cipher,
    .block_size = 1,
    .iv_len = 8,
    .flags = EVP_CIPH_CFB_MODE |
        EVP_CIPH_CUSTOM_IV |
        EVP_CIPH_NO_PADDING,
    .init = magma_cipher_init,
    .do_cipher = magma_cipher_do_cfb,
};

/* Implementation of GOST 28147-89 in MAC (imitovstavka) mode */
/* Init functions which set specific parameters */
static int gost_imit_init_cpa(GOST_digest_ctx *ctx);
static int gost_imit_init_cp_12(GOST_digest_ctx *ctx);
static int gost_imit_update(GOST_digest_ctx *ctx, const void *data,
                            size_t count);
static int gost_imit_final(GOST_digest_ctx *ctx, unsigned char *md);
static int gost_imit_copy(GOST_digest_ctx *to, const GOST_digest_ctx *from);
static int gost_imit_cleanup(GOST_digest_ctx *ctx);
static int gost_imit_ctrl(GOST_digest_ctx *ctx, int cmd, int p1, void *p2);

GOST_digest Gost28147_89_mac = {
    .nid = NID_id_Gost28147_89_MAC,
    .result_size = 4,
    .input_blocksize = 8,
    .algctx_size = sizeof(struct ossl_gost_imit_ctx),
    .flags = EVP_MD_FLAG_XOF,
    .init = gost_imit_init_cpa,
    .update = gost_imit_update,
    .final = gost_imit_final,
    .copy = gost_imit_copy,
    .cleanup = gost_imit_cleanup,
    .ctrl = gost_imit_ctrl,
};

GOST_digest Gost28147_89_mac_12 = {
    .nid = NID_gost_mac_12,
    .result_size = 4,
    .input_blocksize = 8,
    .algctx_size = sizeof(struct ossl_gost_imit_ctx),
    .flags = EVP_MD_FLAG_XOF,
    .init = gost_imit_init_cp_12,
    .update = gost_imit_update,
    .final = gost_imit_final,
    .copy = gost_imit_copy,
    .cleanup = gost_imit_cleanup,
    .ctrl = gost_imit_ctrl,
};

/*
 * Correspondence between gost parameter OIDs and substitution blocks
 * NID field is filed by register_gost_NID function in engine.c
 * upon engine initialization
 */

static struct gost_cipher_info gost_cipher_list[] = {
    /*- NID *//*
     * Subst block
     *//*
     * Key meshing
     */
    /*
     * {NID_id_GostR3411_94_CryptoProParamSet,&GostR3411_94_CryptoProParamSet,0},
     */
    {NID_id_Gost28147_89_CryptoPro_A_ParamSet, &Gost28147_CryptoProParamSetA,
     1},
    {NID_id_Gost28147_89_CryptoPro_B_ParamSet, &Gost28147_CryptoProParamSetB,
     1},
    {NID_id_Gost28147_89_CryptoPro_C_ParamSet, &Gost28147_CryptoProParamSetC,
     1},
    {NID_id_Gost28147_89_CryptoPro_D_ParamSet, &Gost28147_CryptoProParamSetD,
     1},
    {NID_id_tc26_gost_28147_param_Z, &Gost28147_TC26ParamSetZ, 1},
    {NID_id_Gost28147_89_TestParamSet, &Gost28147_TestParamSet, 1},
    {NID_undef, NULL, 0}
};

/*
 * get encryption parameters from crypto network settings FIXME For now we
 * use environment var CRYPT_PARAMS as place to store these settings.
 * Actually, it is better to use engine control command, read from
 * configuration file to set them
 */
const struct gost_cipher_info *get_encryption_params(ASN1_OBJECT *obj)
{
    int nid;
    struct gost_cipher_info *param;
    if (!obj) {
        const char *params = get_gost_engine_param(GOST_PARAM_CRYPT_PARAMS);
        if (!params || !strlen(params)) {
            int i;
            for (i = 0; gost_cipher_list[i].nid != NID_undef; i++)
                if (gost_cipher_list[i].nid == NID_id_tc26_gost_28147_param_Z)
                    return &gost_cipher_list[i];
            return &gost_cipher_list[0];
        }

        nid = OBJ_txt2nid(params);
        if (nid == NID_undef) {
            GOSTerr(GOST_F_GET_ENCRYPTION_PARAMS,
                    GOST_R_INVALID_CIPHER_PARAM_OID);
            ERR_add_error_data(3, "Unsupported CRYPT_PARAMS='",
                params, "' specified in environment or in config");
            return NULL;
        }
    } else {
        nid = OBJ_obj2nid(obj);
    }
    for (param = gost_cipher_list; param->sblock != NULL && param->nid != nid;
         param++) ;
    if (!param->sblock) {
        GOSTerr(GOST_F_GET_ENCRYPTION_PARAMS, GOST_R_INVALID_CIPHER_PARAMS);
        return NULL;
    }
    return param;
}

/* Sets cipher param from paramset NID. */
static int gost_cipher_set_param(struct ossl_gost_cipher_ctx *c, int nid)
{
    const struct gost_cipher_info *param;
    param = get_encryption_params((nid == NID_undef ? NULL : OBJ_nid2obj(nid)));
    if (!param)
        return 0;

    c->paramNID = param->nid;
    c->key_meshing = param->key_meshing;
    c->count = 0;
    gost_init(&(c->cctx), param->sblock);
    return 1;
}

/* Initializes cipher context by paramset NID */
static int gost_cipher_init_param(GOST_cipher_ctx *ctx,
                                  const unsigned char *key,
                                  const unsigned char *iv, int enc,
                                  int paramNID, int mode)
{
    struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    if (GOST_cipher_ctx_get_app_data(ctx) == NULL) {
        if (!gost_cipher_set_param(c, paramNID))
            return 0;
        GOST_cipher_ctx_set_app_data(ctx, GOST_cipher_ctx_get_cipher_data(ctx));
    }
    if (key && !gost_key(&(c->cctx), key)) {
        GOSTerr(GOST_F_GOST_CIPHER_CTL, GOST_R_RNG_ERROR);
        return 0;
    }
    if (iv) {
        memcpy((unsigned char *)GOST_cipher_ctx_original_iv(ctx), iv,
               GOST_cipher_ctx_iv_length(ctx));
    }
    memcpy(GOST_cipher_ctx_iv_noconst(ctx),
           GOST_cipher_ctx_original_iv(ctx), GOST_cipher_ctx_iv_length(ctx));
    return 1;
}

static int gost_cipher_init_cnt(GOST_cipher_ctx *ctx,
                                const unsigned char *key,
                                const unsigned char *iv,
                                gost_subst_block * block)
{
    struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    gost_init(&(c->cctx), block);
    c->key_meshing = 1;
    c->count = 0;
    if (key && !gost_key(&(c->cctx), key)) {
        GOSTerr(GOST_F_GOST_CIPHER_CTL, GOST_R_RNG_ERROR);
        return 0;
    }
    if (iv) {
        memcpy((unsigned char *)GOST_cipher_ctx_original_iv(ctx), iv,
               GOST_cipher_ctx_iv_length(ctx));
    }
    memcpy(GOST_cipher_ctx_iv_noconst(ctx),
           GOST_cipher_ctx_original_iv(ctx), GOST_cipher_ctx_iv_length(ctx));
    return 1;
}

static int gost_cipher_init_cpa(GOST_cipher_ctx *ctx, const unsigned char *key,
                                const unsigned char *iv, int enc)
{
    return gost_cipher_init_cnt(ctx, key, iv, &Gost28147_CryptoProParamSetA);
}

static int gost_cipher_init_cp_12(GOST_cipher_ctx *ctx,
                                  const unsigned char *key,
                                  const unsigned char *iv, int enc)
{
    return gost_cipher_init_cnt(ctx, key, iv, &Gost28147_TC26ParamSetZ);
}

/* Initializes cipher context with default values */
static int gost_cipher_init(GOST_cipher_ctx *ctx, const unsigned char *key,
                     const unsigned char *iv, int enc)
{
    return gost_cipher_init_param(ctx, key, iv, enc, NID_undef,
                                  EVP_CIPH_CFB_MODE);
}

/* Initializes cipher context with default values */
static int gost_cipher_init_cbc(GOST_cipher_ctx *ctx, const unsigned char *key,
                         const unsigned char *iv, int enc)
{
    return gost_cipher_init_param(ctx, key, iv, enc, NID_undef,
                                  EVP_CIPH_CBC_MODE);
}

/* Initializes cipher context with default values */
static int magma_cipher_init(GOST_cipher_ctx *ctx, const unsigned char *key,
                      const unsigned char *iv, int enc)
{
    struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    int key_meshing = c->key_meshing;
    int key_meshing_set = c->key_meshing_set;

    /* FIXME this is just initializtion check */
    if (GOST_cipher_ctx_get_app_data(ctx) == NULL) {
        if (!gost_cipher_set_param(c, NID_id_tc26_gost_28147_param_Z))
            return 0;
        GOST_cipher_ctx_set_app_data(ctx, GOST_cipher_ctx_get_cipher_data(ctx));
        if (key_meshing_set) {
            c->key_meshing = key_meshing;
            c->key_meshing_set = key_meshing_set;
        }

        if (enc) {
            if (init_zero_kdf_seed(GOST_cipher_ctx_rand_libctx(ctx),
                                   c->kdf_seed) != 1)
                return 0;
        }
    }

    if (key) {
        if (!magma_key(&(c->cctx), key)) {
            GOSTerr(GOST_F_GOST_CIPHER_CTL, GOST_R_RNG_ERROR);
            return 0;
        }
        magma_master_key(&(c->cctx), key);
    }
    if (iv) {
        memcpy((unsigned char *)GOST_cipher_ctx_original_iv(ctx), iv,
               GOST_cipher_ctx_iv_length(ctx));
    }
    memcpy(GOST_cipher_ctx_iv_noconst(ctx),
           GOST_cipher_ctx_original_iv(ctx), GOST_cipher_ctx_iv_length(ctx));

    /*
     * CTR: the IV is the upper half of the counter block and a message
     * starts with a zero lower half, also when the context was used before
     */
    if (GOST_cipher_ctx_mode(ctx) == EVP_CIPH_CTR_MODE) {
        int ivlen = GOST_cipher_ctx_iv_length(ctx);

        memset(GOST_cipher_ctx_iv_noconst(ctx) + ivlen, 0,
               MAGMA_BLOCK_SIZE - ivlen);
        GOST_cipher_ctx_set_num(ctx, 0);
    }

    if (GOST_cipher_ctx_nid(ctx) == NID_magma_ctr_acpkm
     || GOST_cipher_ctx_nid(ctx) == NID_magma_ctr_acpkm_omac) {
       if (!c->key_meshing_set)
           c->key_meshing = 1024;
    } else {
       c->key_meshing = 0;
       c->key_meshing_set = 0;
    }

    c->count = 0;
    return 1;
}

/* Block function of the MAC of CTR-ACPKM-OMAC, key is a gost_ctx */
static void magma_omac_block(const void *key, const unsigned char *in,
                             unsigned char *out)
{
    magmacrypt((gost_ctx *)key, in, out);
}

/* Initializes cipher context with default values */
static int magma_cipher_init_ctr_acpkm_omac(GOST_cipher_ctx *ctx, const unsigned char *key,
                      const unsigned char *iv, int enc)
{
    struct ossl_gost_omac_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    unsigned char keys[64];
    int ret;

    if (key == NULL) {
        ret = magma_cipher_init(ctx, key, iv, enc);
        /* the cipher starts the message again, so does the MAC */
        if (ret > 0)
            gost2015_omac_restart(&c->omac);
        return ret;
    }

    /* the MAC is unusable until the new key is set */
    gost2015_omac_clear(&c->omac);
    if (gost2015_acpkm_omac_keys(GOST_cipher_ctx_rand_libctx(ctx), enc, key,
                                 c->c.kdf_seed, keys) != 1)
        return 0;

    gost_init(&c->omac_cctx, &Gost28147_TC26ParamSetZ);
    if (!magma_key(&c->omac_cctx, keys + 32)) {
        GOSTerr(GOST_F_GOST_CIPHER_CTL, GOST_R_RNG_ERROR);
        OPENSSL_cleanse(keys, sizeof(keys));
        return 0;
    }
    gost2015_omac_init(&c->omac, MAGMA_MAC_MAX_SIZE, magma_omac_block,
                       &c->omac_cctx);

    ret = magma_cipher_init(ctx, keys, iv, enc);
    OPENSSL_cleanse(keys, sizeof(keys));
    if (ret <= 0)
        gost2015_omac_clear(&c->omac);
    return ret;
}

/* block128_f for MGM */
static void gost_magma_encrypt_wrap(const unsigned char *in,
                                    unsigned char *out, const void *key)
{
    struct ossl_gost_cipher_ctx *c = (struct ossl_gost_cipher_ctx *)key;
    int i;
    unsigned char b[8];
    unsigned char d[8];
    for (i = 0; i < 8; i++) {
        b[7 - i] = in[i];
    }
    gostcrypt(&(c->cctx), b, d);
    for (i = 0; i < 8; i++) {
        out[7 - i] = d[i];
    }
}

/* Several blocks for MGM, with the architecture-specific code if it pays off */
static void gost_magma_encrypt_blocks_wrap(const unsigned char *in,
                                           unsigned char *out, size_t blocks,
                                           void *key)
{
    struct ossl_gost_cipher_ctx *c = key;
    const GOST89_HW *hw = gost89_hw();

    if (hw != NULL && blocks >= hw->min_blocks) {
        hw->magma_enc(&c->cctx, in, out, blocks);
        return;
    }
    for (; blocks; blocks--, in += 8, out += 8)
        magmacrypt(&c->cctx, in, out);
}

static int gost_magma_cipher_init_mgm(GOST_cipher_ctx *ctx, const unsigned char *key,
                                 const unsigned char *iv, int enc)
{
    gost_mgm_ctx *mctx =
        (gost_mgm_ctx *)GOST_cipher_ctx_get_cipher_data(ctx);
    int bl;

    if (!iv && !key)
        return 1;
    if (key) {
        bl = GOST_cipher_ctx_iv_length(ctx);
        if (!gost_cipher_set_param(&mctx->ks.g_ks, NID_id_tc26_gost_28147_param_Z))
            return 0;
        if (!magma_key(&(mctx->ks.g_ks.cctx), key)) {
            GOSTerr(GOST_F_GOST_CIPHER_CTL, GOST_R_RNG_ERROR);
            return 0;
        }
        magma_master_key(&(mctx->ks.g_ks.cctx), key);
        gost_tlstree_cache_clear(&mctx->tlstree);
        gost_mgm128_init(&mctx->mgm, &mctx->ks,
                         gost_magma_encrypt_wrap,
                         gost_magma_encrypt_blocks_wrap, gost_mgm_gf64_mul, bl);

        /*
         * If we have an iv can set it directly, otherwise use saved IV.
         */
        if (iv == NULL && mctx->iv_set)
            iv = mctx->iv;
        if (iv) {
            if (gost_mgm128_setiv(&mctx->mgm, iv, mctx->ivlen) != 1)
                return 0;
            mctx->iv_set = 1;
        }
        mctx->key_set = 1;
    } else {
        /* If key set use IV, otherwise copy */
        if (mctx->key_set) {
            if (gost_mgm128_setiv(&mctx->mgm, iv, mctx->ivlen) != 1)
                return 0;
        }
        else
            memcpy(mctx->iv, iv, mctx->ivlen);
        mctx->iv_set = 1;
    }
    return 1;
}

/*
 * Wrapper around gostcrypt function from gost89.c which perform key meshing
 * when nesseccary
 */
static void gost_crypt_mesh(void *ctx, unsigned char *iv, unsigned char *buf)
{
    struct ossl_gost_cipher_ctx *c = ctx;
    assert(c->count % 8 == 0 && c->count <= 1024);
    if (c->key_meshing && c->count == 1024) {
        cryptopro_key_meshing(&(c->cctx), iv);
    }
    gostcrypt(&(c->cctx), iv, buf);
    c->count = c->count % 1024 + 8;
}

/* Add constants C2 and C1 to the counter of CNT mode */
static void gost_cnt_inc(unsigned char *buf1)
{
    word32 g, go;

    g = buf1[0] | (buf1[1] << 8) | (buf1[2] << 16) | ((word32) buf1[3] << 24);
    g += 0x01010101;
    buf1[0] = (unsigned char)(g & 0xff);
    buf1[1] = (unsigned char)((g >> 8) & 0xff);
    buf1[2] = (unsigned char)((g >> 16) & 0xff);
    buf1[3] = (unsigned char)((g >> 24) & 0xff);
    g = buf1[4] | (buf1[5] << 8) | (buf1[6] << 16) | ((word32) buf1[7] << 24);
    go = g;
    g += 0x01010104;
    if (go > g)                 /* overflow */
        g++;
    buf1[4] = (unsigned char)(g & 0xff);
    buf1[5] = (unsigned char)((g >> 8) & 0xff);
    buf1[6] = (unsigned char)((g >> 16) & 0xff);
    buf1[7] = (unsigned char)((g >> 24) & 0xff);
}

static void gost_cnt_next(void *ctx, unsigned char *iv, unsigned char *buf)
{
    struct ossl_gost_cipher_ctx *c = ctx;
    unsigned char buf1[8];
    assert(c->count % 8 == 0 && c->count <= 1024);
    if (c->key_meshing && c->count == 1024) {
        cryptopro_key_meshing(&(c->cctx), iv);
    }
    if (c->count == 0) {
        gostcrypt(&(c->cctx), iv, buf1);
    } else {
        memcpy(buf1, iv, 8);
    }
    gost_cnt_inc(buf1);
    memcpy(iv, buf1, 8);
    gostcrypt(&(c->cctx), buf1, buf);
    c->count = c->count % 1024 + 8;
}

/* GOST encryption in CBC mode */
static int gost_cipher_do_cbc(GOST_cipher_ctx *ctx, unsigned char *out,
                       const unsigned char *in, size_t inl)
{
    unsigned char b[8];
    const unsigned char *in_ptr = in;
    unsigned char *out_ptr = out;
    int i;
    struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    unsigned char *iv = GOST_cipher_ctx_iv_noconst(ctx);
    if (GOST_cipher_ctx_encrypting(ctx)) {
        while (inl > 0) {

            for (i = 0; i < 8; i++) {
                b[i] = iv[i] ^ in_ptr[i];
            }
            gostcrypt(&(c->cctx), b, out_ptr);
            memcpy(iv, out_ptr, 8);
            out_ptr += 8;
            in_ptr += 8;
            inl -= 8;
        }
    } else {
        const GOST89_HW *hw = gost89_hw();

        if (hw != NULL && inl / 8 >= hw->min_blocks) {
            hw->gost_dec_cbc(&(c->cctx), iv, in_ptr, out_ptr, inl / 8);
            return 1;
        }
        while (inl > 0) {
            unsigned char tmpiv[8];
            gostdecrypt(&(c->cctx), in_ptr, b);
            memcpy(tmpiv, in_ptr, 8);
            for (i = 0; i < 8; i++) {
                out_ptr[i] = iv[i] ^ b[i];
            }
            memcpy(iv, tmpiv, 8);
            out_ptr += 8;
            in_ptr += 8;
            inl -= 8;
        }
    }
    return 1;
}

/* MAGMA encryption in ECB mode */
static int magma_cipher_do_ecb(GOST_cipher_ctx *ctx, unsigned char *out,
                        const unsigned char *in, size_t inl)
{
    struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    const GOST89_HW *hw = gost89_hw();

    if (hw != NULL && inl / 8 >= hw->min_blocks) {
        if (GOST_cipher_ctx_encrypting(ctx))
            hw->magma_enc(&(c->cctx), in, out, inl / 8);
        else
            hw->magma_dec(&(c->cctx), in, out, inl / 8);
        return 1;
    }
    if (GOST_cipher_ctx_encrypting(ctx)) {
        while (inl > 0) {
            magmacrypt(&(c->cctx), in, out);
            out += 8;
            in += 8;
            inl -= 8;
        }
    } else {
        while (inl > 0) {
            magmadecrypt(&(c->cctx), in, out);
            out += 8;
            in += 8;
            inl -= 8;
        }
    }
    return 1;
}

/* MAGMA encryption in CBC mode */
static int magma_cipher_do_cbc(GOST_cipher_ctx *ctx, unsigned char *out,
                        const unsigned char *in, size_t inl)
{
    unsigned char b[8];
    unsigned char d[8];
    const unsigned char *in_ptr = in;
    unsigned char *out_ptr = out;
    int i;
    struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    unsigned char *iv = GOST_cipher_ctx_iv_noconst(ctx);
    if (GOST_cipher_ctx_encrypting(ctx)) {
        while (inl > 0) {

            for (i = 0; i < 8; i++) {
                out_ptr[i] = iv[i] ^ in_ptr[i];
            }
            magmacrypt(&(c->cctx), out_ptr, out_ptr);
            memcpy(iv, out_ptr, 8);
            out_ptr += 8;
            in_ptr += 8;
            inl -= 8;
        }
    } else {
        const GOST89_HW *hw = gost89_hw();

        if (hw != NULL && inl / 8 >= hw->min_blocks) {
            hw->magma_dec_cbc(&(c->cctx), iv, in_ptr, out_ptr, inl / 8);
            return 1;
        }
        while (inl > 0) {
            magmadecrypt(&(c->cctx), in_ptr, b);
            memcpy(d, in_ptr, 8);
            for (i = 0; i < 8; i++) {
                out_ptr[i] = iv[i] ^ b[i];
            }
            memcpy(iv, d, 8);
            out_ptr += 8;
            in_ptr += 8;
            inl -= 8;
        }
    }
    return 1;
}

/*
 * MAGMA in OFB mode: the register (the IV) is encrypted, the result is the
 * gamma and the next register. A partial block is continued by the next
 * call (num).
 */
static int magma_cipher_do_ofb(GOST_cipher_ctx *ctx, unsigned char *out,
                               const unsigned char *in, size_t inl)
{
    struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    unsigned char *iv = GOST_cipher_ctx_iv_noconst(ctx);
    unsigned int num = GOST_cipher_ctx_num(ctx);
    size_t i;

    for (i = 0; i < inl; i++) {
        if (num == 0)
            magmacrypt(&(c->cctx), iv, iv);
        out[i] = in[i] ^ iv[num];
        num = (num + 1) % 8;
    }
    GOST_cipher_ctx_set_num(ctx, num);
    return 1;
}

/*
 * MAGMA in CFB mode: the gamma is the encrypted register, the register is
 * then the block of ciphertext. The gamma of a partial block is kept in buf.
 */
static int magma_cipher_do_cfb(GOST_cipher_ctx *ctx, unsigned char *out,
                               const unsigned char *in, size_t inl)
{
    struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    unsigned char *iv = GOST_cipher_ctx_iv_noconst(ctx);
    unsigned char *gamma = GOST_cipher_ctx_buf_noconst(ctx);
    unsigned int num = GOST_cipher_ctx_num(ctx);
    int enc = GOST_cipher_ctx_encrypting(ctx);
    size_t i;

    for (i = 0; i < inl; i++) {
        unsigned char cipher;

        if (num == 0)
            magmacrypt(&(c->cctx), iv, gamma);
        /* in and out can be the same */
        cipher = enc ? in[i] ^ gamma[num] : in[i];
        out[i] = in[i] ^ gamma[num];
        iv[num] = cipher;
        num = (num + 1) % 8;
    }
    if (num == 0)
        OPENSSL_cleanse(gamma, 8);
    GOST_cipher_ctx_set_num(ctx, num);
    return 1;
}

/* increment counter (64-bit int) by 1 */
static void ctr64_inc(unsigned char *counter)
{
    inc_counter(counter, 8);
}

static inline void apply_acpkm_magma(struct ossl_gost_cipher_ctx *
                                           ctx, unsigned int *num)
{
    if (!ctx->key_meshing || (*num < (unsigned int)ctx->key_meshing))
        return;
    acpkm_magma_key_meshing(&ctx->cctx);
    *num &= MAGMA_BLOCK_MASK;
}

/* MAGMA encryption in CTR mode */
static int magma_cipher_do_ctr(GOST_cipher_ctx *ctx, unsigned char *out,
                               const unsigned char *in, size_t inl)
{
    const unsigned char *in_ptr = in;
    unsigned char *out_ptr = out;
    size_t j;
    struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    unsigned char *buf = GOST_cipher_ctx_buf_noconst(ctx);
    unsigned char *iv = GOST_cipher_ctx_iv_noconst(ctx);
    unsigned int num = GOST_cipher_ctx_num(ctx);
    size_t blocks, i, lasted = inl;
    const GOST89_HW *hw = gost89_hw();
/* Process partial blocks */
    while ((num & MAGMA_BLOCK_MASK) && lasted) {
        *out_ptr++ = *in_ptr++ ^ buf[num & MAGMA_BLOCK_MASK];
        --lasted;
        num++;
    }
    blocks = lasted / MAGMA_BLOCK_SIZE;

    /*
     * Without key meshing all the rest in one call, the partial last block
     * included: its keystream comes from the same pass, buf keeps it for
     * the next call (it is read only after a partial block)
     */
    if (hw != NULL && hw->magma_ctr_bytes != NULL && !c->key_meshing
        && (lasted + MAGMA_BLOCK_SIZE - 1) / MAGMA_BLOCK_SIZE
           >= hw->min_blocks) {
        size_t n = (lasted + MAGMA_BLOCK_SIZE - 1) / MAGMA_BLOCK_SIZE;

        hw->magma_ctr_bytes(&(c->cctx), iv, in_ptr, out_ptr, lasted,
                            lasted % MAGMA_BLOCK_SIZE ? buf : NULL);
        c->count += n * MAGMA_BLOCK_SIZE;
        num += lasted;
        lasted = 0;
        blocks = 0;
    }

    if (hw != NULL && blocks >= hw->min_blocks) {
        while (blocks > 0) {
            size_t chunk = blocks;

            apply_acpkm_magma(c, &num);
            /* same number of blocks as the loop below makes before next meshing */
            if (c->key_meshing) {
                size_t left = ((unsigned int)c->key_meshing - num
                               + MAGMA_BLOCK_SIZE - 1) / MAGMA_BLOCK_SIZE;

                if (chunk > left)
                    chunk = left;
            }
            hw->magma_ctr(&(c->cctx), iv, in_ptr, out_ptr, chunk, buf);
            c->count += chunk * MAGMA_BLOCK_SIZE;
            in_ptr += chunk * MAGMA_BLOCK_SIZE;
            out_ptr += chunk * MAGMA_BLOCK_SIZE;
            num += chunk * MAGMA_BLOCK_SIZE;
            lasted -= chunk * MAGMA_BLOCK_SIZE;
            blocks -= chunk;
        }
    }

/* Process full blocks */
    for (i = 0; i < blocks; i++) {
        apply_acpkm_magma(c, &num);
        magmacrypt(&(c->cctx), iv, buf);
        for (j = 0; j < 8; j++) {
            out_ptr[j] = buf[j] ^ in_ptr[j];
        }
        ctr64_inc(iv);
        c->count += MAGMA_BLOCK_SIZE;
        in_ptr += MAGMA_BLOCK_SIZE;
        out_ptr += MAGMA_BLOCK_SIZE;
        num += MAGMA_BLOCK_SIZE;
        lasted -= MAGMA_BLOCK_SIZE;
    }

/* Process the rest of plaintext */
    if (lasted > 0) {
        apply_acpkm_magma(c, &num);
        magmacrypt(&(c->cctx), iv, buf);

        for (i = 0; i < lasted; i++)
            out_ptr[i] = buf[i] ^ in_ptr[i];
        ctr64_inc(iv);
        c->count += 8;
        num += lasted;
    }
    GOST_cipher_ctx_set_num(ctx, num);

    return inl;
}

/* MAGMA encryption in CTR mode */
static int magma_cipher_do_ctr_acpkm_omac(GOST_cipher_ctx *ctx, unsigned char *out,
                               const unsigned char *in, size_t inl)
{
    struct ossl_gost_omac_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);

    if (c->omac.bl == 0) {
        GOSTerr(GOST_F_MAGMA_CIPHER_CTL_ACPKM_OMAC, GOST_R_MAC_KEY_NOT_SET);
        return -1;
    }

    if (in == NULL && inl == 0) { /* Final call */
        unsigned char mac[MAGMA_MAC_MAX_SIZE];
        int ret;

        gost2015_omac_final(&c->omac, magma_omac_block, &c->omac_cctx, mac);
        ret = gost2015_final_call(ctx, mac, MAGMA_MAC_MAX_SIZE, c->c.tag,
                                  magma_cipher_do_ctr);
        OPENSSL_cleanse(mac, sizeof(mac));
        return ret;
    }

    if (in == NULL)
        return -1;

    /* As in and out can be the same pointer, process unencrypted here */
    if (GOST_cipher_ctx_encrypting(ctx))
        gost2015_omac_update(&c->omac, magma_omac_block, &c->omac_cctx,
                             in, inl);

    if (magma_cipher_do_ctr(ctx, out, in, inl) != (int)inl)
        return -1;

    /* As in and out can be the same pointer, process decrypted here */
    if (!GOST_cipher_ctx_encrypting(ctx))
        gost2015_omac_update(&c->omac, magma_omac_block, &c->omac_cctx,
                             out, inl);

    return (int)inl;
}

static int gost_magma_cipher_do_mgm(GOST_cipher_ctx *ctx, unsigned char *out,
                                   const unsigned char *in, size_t len)
{
    gost_mgm_ctx *mctx =
        (gost_mgm_ctx *)GOST_cipher_ctx_get_cipher_data(ctx);
    int enc = GOST_cipher_ctx_encrypting(ctx);

    /* If not set up, return error */
    if (!mctx->key_set) {
        GOSTerr(GOST_F_GOST_MAGMA_CIPHER_DO_MGM,
                GOST_R_BAD_ORDER);
        return -1;
    }

    if (!mctx->iv_set) {
        GOSTerr(GOST_F_GOST_MAGMA_CIPHER_DO_MGM,
                GOST_R_BAD_ORDER);
        return -1;
    }
    if (in) {
        if (out == NULL) {
            if (gost_mgm128_aad(&mctx->mgm, in, len))
                return -1;
        } else if (enc) {
            if (gost_mgm128_encrypt(&mctx->mgm, in, out, len))
                return -1;
        } else {
            if (gost_mgm128_decrypt(&mctx->mgm, in, out, len))
                return -1;
        }
        return len;
    } else {
        if (!enc) {
            if (mctx->taglen < 0)
                return -1;
            if (gost_mgm128_finish(&mctx->mgm,
                                   GOST_cipher_ctx_buf_noconst(ctx),
                                   mctx->taglen) != 0)
                return -1;
            mctx->iv_set = 0;
            return 0;
        }
        gost_mgm128_tag(&mctx->mgm, GOST_cipher_ctx_buf_noconst(ctx), 8);
        mctx->taglen = 8;
        /* Don't reuse the IV */
        mctx->iv_set = 0;
        return 0;
    }

}

/*
 * Number of blocks (up to avail) which CFB and CNT modes process before the
 * next key meshing, and the block counter after them. gost_crypt_mesh() and
 * gost_cnt_next() advance the counter as count = count % 1024 + 8 and mesh
 * the key when it is 1024.
 */
static size_t gost_mesh_blocks(struct ossl_gost_cipher_ctx *c, size_t avail)
{
    size_t n = avail < GOST89_HW_MODE_BLOCKS ? avail : GOST89_HW_MODE_BLOCKS;

    if (c->key_meshing && (1024 - c->count) / 8 < n)
        n = (1024 - c->count) / 8;
    if (n > 0)
        c->count = (c->count + 8 * n - 8) % 1024 + 8;
    return n;
}

/* GOST encryption in CFB mode */
static int gost_cipher_do_cfb(GOST_cipher_ctx *ctx, unsigned char *out,
                       const unsigned char *in, size_t inl)
{
    const unsigned char *in_ptr = in;
    unsigned char *out_ptr = out;
    size_t i = 0;
    size_t j = 0;
    unsigned char *buf = GOST_cipher_ctx_buf_noconst(ctx);
    unsigned char *iv = GOST_cipher_ctx_iv_noconst(ctx);
    const GOST89_HW *hw = gost89_hw();
/* process partial block if any */
    if (GOST_cipher_ctx_num(ctx)) {
        for (j = GOST_cipher_ctx_num(ctx), i = 0; j < 8 && i < inl;
             j++, i++, in_ptr++, out_ptr++) {
            if (!GOST_cipher_ctx_encrypting(ctx))
                buf[j + 8] = *in_ptr;
            *out_ptr = buf[j] ^ (*in_ptr);
            if (GOST_cipher_ctx_encrypting(ctx))
                buf[j + 8] = *out_ptr;
        }
        if (j == 8) {
            memcpy(iv, buf + 8, 8);
            GOST_cipher_ctx_set_num(ctx, 0);
        } else {
            GOST_cipher_ctx_set_num(ctx, j);
            return 1;
        }
    }

    if (hw != NULL && !GOST_cipher_ctx_encrypting(ctx)
        && (inl - i) / 8 >= hw->min_blocks) {
        struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
        unsigned char gamma[GOST89_HW_MODE_BLOCKS * 8];
        size_t n, used = 0;

        while ((inl - i) >= 8) {
            /* blocks until next key meshing are independent */
            n = gost_mesh_blocks(c, (inl - i) / 8);
            if (n == 0) {
                gost_crypt_mesh(c, iv, buf);
                memcpy(iv, in_ptr, 8);
                for (j = 0; j < 8; j++)
                    out_ptr[j] = buf[j] ^ in_ptr[j];
                n = 1;
            } else {
                memcpy(gamma, iv, 8);
                memcpy(gamma + 8, in_ptr, (n - 1) * 8);
                memcpy(iv, in_ptr + (n - 1) * 8, 8);
                hw->gost_enc(&(c->cctx), gamma, gamma, n);
                hw->xor_bytes(out_ptr, in_ptr, gamma, n * 8);
                memcpy(buf, gamma + (n - 1) * 8, 8);
                if (used < n * 8)
                    used = n * 8;
            }
            i += n * 8;
            in_ptr += n * 8;
            out_ptr += n * 8;
        }
        /* only the used part holds keystream */
        OPENSSL_cleanse(gamma, used);
    }

    for (; (inl - i) >= 8; i += 8, in_ptr += 8, out_ptr += 8) {
        /*
         * block cipher current iv
         */
        gost_crypt_mesh(GOST_cipher_ctx_get_cipher_data(ctx), iv, buf);
        /*
         * xor next block of input text with it and output it
         */
        /*
         * output this block
         */
        if (!GOST_cipher_ctx_encrypting(ctx))
            memcpy(iv, in_ptr, 8);
        for (j = 0; j < 8; j++) {
            out_ptr[j] = buf[j] ^ in_ptr[j];
        }
        /* Encrypt */
        /* Next iv is next block of cipher text */
        if (GOST_cipher_ctx_encrypting(ctx))
            memcpy(iv, out_ptr, 8);
    }
/* Process rest of buffer */
    if (i < inl) {
        gost_crypt_mesh(GOST_cipher_ctx_get_cipher_data(ctx), iv, buf);
        if (!GOST_cipher_ctx_encrypting(ctx))
            memcpy(buf + 8, in_ptr, inl - i);
        for (j = 0; i < inl; j++, i++) {
            out_ptr[j] = buf[j] ^ in_ptr[j];
        }
        GOST_cipher_ctx_set_num(ctx, j);
        if (GOST_cipher_ctx_encrypting(ctx))
            memcpy(buf + 8, out_ptr, j);
    } else {
        GOST_cipher_ctx_set_num(ctx, 0);
    }
    return 1;
}

static int gost_cipher_do_cnt(GOST_cipher_ctx *ctx, unsigned char *out,
                              const unsigned char *in, size_t inl)
{
    const unsigned char *in_ptr = in;
    unsigned char *out_ptr = out;
    size_t i = 0;
    size_t j;
    unsigned char *buf = GOST_cipher_ctx_buf_noconst(ctx);
    unsigned char *iv = GOST_cipher_ctx_iv_noconst(ctx);
    const GOST89_HW *hw = gost89_hw();
/* process partial block if any */
    if (GOST_cipher_ctx_num(ctx)) {
        for (j = GOST_cipher_ctx_num(ctx), i = 0; j < 8 && i < inl;
             j++, i++, in_ptr++, out_ptr++) {
            *out_ptr = buf[j] ^ (*in_ptr);
        }
        if (j == 8) {
            GOST_cipher_ctx_set_num(ctx, 0);
        } else {
            GOST_cipher_ctx_set_num(ctx, j);
            return 1;
        }
    }

    if (hw != NULL && (inl - i) / 8 >= hw->min_blocks) {
        struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
        unsigned char gamma[GOST89_HW_MODE_BLOCKS * 8];
        size_t n, used = 0;

        while ((inl - i) >= 8) {
            /* N3 and N4 halves of the counter, as gost_cnt_inc() */
            word32 n3 = iv[0] | (iv[1] << 8) | (iv[2] << 16)
                | ((word32) iv[3] << 24);
            word32 n4 = iv[4] | (iv[5] << 8) | (iv[6] << 16)
                | ((word32) iv[7] << 24);

            size_t k;

            /* counters of blocks which need neither key meshing nor initial encryption */
            n = c->count != 0 ? gost_mesh_blocks(c, (inl - i) / 8) : 0;
            for (k = 0; k < n; k++) {
                unsigned char *g = gamma + k * 8;

                n3 += 0x01010101;
                n4 += 0x01010104;
                if (n4 < 0x01010104)    /* overflow, addition modulo 2^32 - 1 */
                    n4++;
                g[0] = (unsigned char)n3;
                g[1] = (unsigned char)(n3 >> 8);
                g[2] = (unsigned char)(n3 >> 16);
                g[3] = (unsigned char)(n3 >> 24);
                g[4] = (unsigned char)n4;
                g[5] = (unsigned char)(n4 >> 8);
                g[6] = (unsigned char)(n4 >> 16);
                g[7] = (unsigned char)(n4 >> 24);
            }
            if (n == 0) {
                gost_cnt_next(c, iv, buf);
                for (j = 0; j < 8; j++)
                    out_ptr[j] = buf[j] ^ in_ptr[j];
                n = 1;
            } else {
                memcpy(iv, gamma + (n - 1) * 8, 8);
                hw->gost_enc(&(c->cctx), gamma, gamma, n);
                hw->xor_bytes(out_ptr, in_ptr, gamma, n * 8);
                memcpy(buf, gamma + (n - 1) * 8, 8);
                if (used < n * 8)
                    used = n * 8;
            }
            i += n * 8;
            in_ptr += n * 8;
            out_ptr += n * 8;
        }
        /* only the used part holds keystream */
        OPENSSL_cleanse(gamma, used);
    }

    for (; (inl - i) >= 8; i += 8, in_ptr += 8, out_ptr += 8) {
        /*
         * block cipher current iv
         */
        /* Encrypt */
        gost_cnt_next(GOST_cipher_ctx_get_cipher_data(ctx), iv, buf);
        /*
         * xor next block of input text with it and output it
         */
        /*
         * output this block
         */
        for (j = 0; j < 8; j++) {
            out_ptr[j] = buf[j] ^ in_ptr[j];
        }
    }
/* Process rest of buffer */
    if (i < inl) {
        gost_cnt_next(GOST_cipher_ctx_get_cipher_data(ctx), iv, buf);
        for (j = 0; i < inl; j++, i++) {
            out_ptr[j] = buf[j] ^ in_ptr[j];
        }
        GOST_cipher_ctx_set_num(ctx, j);
    } else {
        GOST_cipher_ctx_set_num(ctx, 0);
    }
    return 1;
}

/* Cleaning up of cipher context */
static int gost_cipher_cleanup(GOST_cipher_ctx *ctx)
{
    struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    gost_destroy(&(c->cctx));
    gost_tlstree_cache_clear(&c->tlstree);
    GOST_cipher_ctx_set_app_data(ctx, NULL);
    return 1;
}

static int magma_cipher_cleanup_acpkm_omac(GOST_cipher_ctx *ctx)
{
    struct ossl_gost_omac_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);

    gost2015_omac_clear(&c->omac);
    gost_destroy(&c->omac_cctx);
    return gost_cipher_cleanup(ctx);
}

static int gost_magma_mgm_cleanup(GOST_cipher_ctx *c)
{
    gost_mgm_ctx *mctx =
        (gost_mgm_ctx *)GOST_cipher_ctx_get_cipher_data(c);
    if (mctx == NULL)
        return 0;
    gost_destroy(&mctx->ks.g_ks.cctx);
    OPENSSL_cleanse(&mctx->mgm, sizeof(mctx->mgm));
    gost_tlstree_cache_clear(&mctx->tlstree);
    GOST_cipher_ctx_set_app_data(c, NULL);
    return 1;
}

static int gost_magma_mgm_ctrl(GOST_cipher_ctx *c, int type, int arg, void *ptr)
{
    gost_mgm_ctx *mctx =
        (gost_mgm_ctx *)GOST_cipher_ctx_get_cipher_data(c);
    unsigned char *buf, *iv;
    int ivlen, enc;

    switch (type) {
    case EVP_CTRL_INIT:
        ivlen = GOST_cipher_iv_length(GOST_cipher_ctx_cipher(c));
        iv = GOST_cipher_ctx_iv_noconst(c);
        mctx->key_set = 0;
        mctx->iv_set = 0;
        mctx->ivlen = ivlen;
        mctx->iv = iv;
        mctx->taglen = -1;
        mctx->tlstree_mode = TLSTREE_MODE_NONE;
        gost_tlstree_cache_clear(&mctx->tlstree);
        return 1;

    case EVP_CTRL_GET_IVLEN:
        *(int *)ptr = mctx->ivlen;
        return 1;

    case EVP_CTRL_AEAD_SET_IVLEN:
        if (arg <= 0)
            return 0;
        if ((arg > EVP_MAX_IV_LENGTH) && (arg > mctx->ivlen)) {
            // TODO: Allocate memory for IV or set error
            return 0;
        }
        mctx->ivlen = arg;
        return 1;

    case EVP_CTRL_AEAD_SET_TAG:
        buf = GOST_cipher_ctx_buf_noconst(c);
        enc = GOST_cipher_ctx_encrypting(c);
        if (arg <= 0 || arg != 8 || enc) {
            GOSTerr(GOST_F_GOST_MAGMA_MGM_CTRL,
                    GOST_R_INVALID_TAG_LENGTH);
            return 0;
        }
        memcpy(buf, ptr, arg);
        mctx->taglen = arg;
        return 1;

    case EVP_CTRL_AEAD_GET_TAG:
        buf = GOST_cipher_ctx_buf_noconst(c);
        enc = GOST_cipher_ctx_encrypting(c);
        if (arg <= 0 || arg > 8 || !enc || mctx->taglen < 0) {
            GOSTerr(GOST_F_GOST_MAGMA_MGM_CTRL,
                    GOST_R_INVALID_TAG_LENGTH);
            return 0;
        }
        memcpy(ptr, buf, arg);
        return 1;

    case EVP_CTRL_SET_TLSTREE_PARAMS:
        if (strcmp((char *)ptr, "strong") == 0)
            mctx->tlstree_mode = TLSTREE_MODE_S;
        else if (strcmp((char *)ptr, "light") == 0)
            mctx->tlstree_mode = TLSTREE_MODE_L;
        else {
            // TODO: set err
            return 0;
        }
        return 1;

    case EVP_CTRL_COPY:
        {
            GOST_cipher_ctx *out = ptr;
            gost_mgm_ctx *out_mctx =
                (gost_mgm_ctx *)GOST_cipher_ctx_get_cipher_data(out);

            /* the copy must use its own key schedule and IV buffer */
            out_mctx->mgm.key = &out_mctx->ks;
            out_mctx->iv = GOST_cipher_ctx_iv_noconst(out);
        }
        return 1;

    case EVP_CTRL_TLSTREE:
        {
            unsigned char newkey[32];
            /*
             * The key changes once per several records (every record for
             * MGM_S): 2 means the key installed after the previous call is
             * still the right one.
             */
            if (gost_tlstree_magma_mgm_cached(&mctx->tlstree,
                    (const unsigned char *)mctx->ks.g_ks.cctx.master_key,
                    newkey, (const unsigned char *)ptr, mctx->tlstree_mode)
                  == 1) {
                magma_key(&mctx->ks.g_ks.cctx, newkey);
                gost_tlstree_cache_installed(&mctx->tlstree);
            }
            OPENSSL_cleanse(newkey, sizeof(newkey));
        }
        return 1;

    default:
        return -1;
    }
}

/* Control function for gost cipher */
static int gost_cipher_ctl(GOST_cipher_ctx *ctx, int type, int arg, void *ptr)
{
    switch (type) {
    case EVP_CTRL_RAND_KEY:
        {
            if (RAND_priv_bytes_ex(
                    gost_rand_libctx(GOST_cipher_ctx_rand_libctx(ctx)),
                    (unsigned char *)ptr,
                    GOST_cipher_ctx_key_length(ctx), 0) <= 0) {
                GOSTerr(GOST_F_GOST_CIPHER_CTL, GOST_R_RNG_ERROR);
                return -1;
            }
            break;
        }
    case EVP_CTRL_PBE_PRF_NID:
        if (ptr) {
            const char *params = get_gost_engine_param(GOST_PARAM_PBE_PARAMS);
            int nid = NID_id_tc26_hmac_gost_3411_2012_512;

            if (params) {
                if (!strcmp("md_gost12_256", params))
                    nid = NID_id_tc26_hmac_gost_3411_2012_256;
                else if (!strcmp("md_gost12_512", params))
                    nid = NID_id_tc26_hmac_gost_3411_2012_512;
                else if (!strcmp("md_gost94", params))
                    nid = NID_id_HMACGostR3411_94;
            }
            *((int *)ptr) = nid;
            return 1;
        } else {
            return 0;
        }

    case EVP_CTRL_SET_SBOX:
        if (ptr) {
            struct ossl_gost_cipher_ctx *c =
                GOST_cipher_ctx_get_cipher_data(ctx);
            int nid;
            int cur_meshing;
            int cur_meshing_set;
            int ret;

            if (c == NULL) {
                return -1;
            }

            if (c->count != 0) {
                return -1;
            }

            nid = OBJ_txt2nid(ptr);
            if (nid == NID_undef) {
                return 0;
            }

            cur_meshing = c->key_meshing;
            cur_meshing_set = c->key_meshing_set;
            ret = gost_cipher_set_param(c, nid);
            c->key_meshing = cur_meshing;
            c->key_meshing_set = cur_meshing_set;
            return ret;
        } else {
            return 0;
        }
    case EVP_CTRL_KEY_MESH:
        {
            struct ossl_gost_cipher_ctx *c =
                GOST_cipher_ctx_get_cipher_data(ctx);

            if (c == NULL) {
                return -1;
            }

            if (c->count != 0) {
                return -1;
            }

            c->key_meshing = arg;
            c->key_meshing_set = 1;
            return 1;
        }
    default:
        GOSTerr(GOST_F_GOST_CIPHER_CTL, GOST_R_UNSUPPORTED_CIPHER_CTL_COMMAND);
        return -1;
    }
    return 1;
}

/* Decrement 8-byte sequence if needed */
int decrement_sequence(unsigned char *seq, int decrement) {
    if (decrement < 0 || decrement > 1)
        return 0; 
    
    int j;
    if (decrement) {
       for (j = 7; j >= 0; j--)
            {
                if (seq[j] != 0)
                {
                    seq[j]--;
                    break;
                }
                else
                    seq[j] = 0xFF;
            }
    }
    return 1;
}

/* Control function for gost cipher */
static int magma_cipher_ctl(GOST_cipher_ctx *ctx, int type, int arg, void *ptr)
{
    switch (type) {
    case EVP_CTRL_RAND_KEY:
            if (RAND_priv_bytes_ex(
                    gost_rand_libctx(GOST_cipher_ctx_rand_libctx(ctx)),
                    (unsigned char *)ptr,
                    GOST_cipher_ctx_key_length(ctx), 0) <= 0) {
                GOSTerr(GOST_F_MAGMA_CIPHER_CTL, GOST_R_RNG_ERROR);
                return -1;
            }
            break;
    case EVP_CTRL_PBE_PRF_NID:
        if (ptr) {
            const char *params = get_gost_engine_param(GOST_PARAM_PBE_PARAMS);
            int nid = NID_id_tc26_hmac_gost_3411_2012_512;

            if (params) {
                if (!strcmp("md_gost12_256", params))
                    nid = NID_id_tc26_hmac_gost_3411_2012_256;
                else if (!strcmp("md_gost12_512", params))
                    nid = NID_id_tc26_hmac_gost_3411_2012_512;
                else if (!strcmp("md_gost94", params))
                    nid = NID_id_HMACGostR3411_94;
            }
            *((int *)ptr) = nid;
            return 1;
        } else {
            return 0;
        }
    case EVP_CTRL_KEY_MESH:
        {
            struct ossl_gost_cipher_ctx *c =
                GOST_cipher_ctx_get_cipher_data(ctx);

            if (c == NULL || arg < 0) {
                return -1;
            }

            c->key_meshing = arg;
            c->key_meshing_set = 1;
            return 1;
        }
    case EVP_CTRL_TLSTREE:
        {
            unsigned char newkey[32];
            int mode = GOST_cipher_ctx_mode(ctx);
            struct ossl_gost_cipher_ctx *ctr_ctx = NULL;
            gost_ctx *c = NULL;

            unsigned char adjusted_iv[8];
            unsigned char seq[8];
            int j, carry, decrement_arg;
            if (mode != EVP_CIPH_CTR_MODE)
                return -1;

            ctr_ctx = (struct ossl_gost_cipher_ctx *)GOST_cipher_ctx_get_cipher_data(ctx);
            c = &(ctr_ctx->cctx);

            /*
             * 'arg' parameter indicates what we should do with sequence value.
             * 
             * When function called, seq is incremented after MAC calculation.
             * In ETM mode, we use seq 'as is' in the ctrl-function (arg = 0)
             * Otherwise we have to decrease it in the implementation (arg = 1).
             */
            memcpy(seq, ptr, 8);
            decrement_arg = arg;
            if(!decrement_sequence(seq, decrement_arg)) {
                GOSTerr(GOST_F_MAGMA_CIPHER_CTL, GOST_R_CTRL_CALL_FAILED);
                return -1;
            }

            if (gost_tlstree_magma_cbc_cached(&ctr_ctx->tlstree,
                             (const unsigned char *)c->master_key, newkey,
                             (const unsigned char *)seq, TLSTREE_MODE_NONE) > 0) {
                /* the key changes once per many records, see magma_key_equal() */
                int same = magma_key_equal(c, newkey);

                memset(adjusted_iv, 0, 8);
                memcpy(adjusted_iv, GOST_cipher_ctx_original_iv(ctx), 4);
                for (j = 3, carry = 0; j >= 0; j--)
                {
                    int adj_byte = adjusted_iv[j] + seq[j+4] + carry;
                    carry = (adj_byte > 255) ? 1 : 0;
                    adjusted_iv[j] = adj_byte & 0xFF;
                }
                GOST_cipher_ctx_set_num(ctx, 0);
                memcpy(GOST_cipher_ctx_iv_noconst(ctx), adjusted_iv, 8);

                if (!same)
                    magma_key(c, newkey);
                OPENSSL_cleanse(newkey, sizeof(newkey));
                return 1;
          }
        }
        return -1;
    default:
        GOSTerr(GOST_F_MAGMA_CIPHER_CTL, GOST_R_UNSUPPORTED_CIPHER_CTL_COMMAND);
        return -1;
    }
    return 1;
}

static int magma_cipher_ctl_acpkm_omac(GOST_cipher_ctx *ctx, int type, int arg, void *ptr)
{
	switch (type)
	{
		case EVP_CTRL_PROCESS_UNPROTECTED:
		{
			struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
			STACK_OF(X509_ATTRIBUTE) *x = ptr;
      return gost2015_process_unprotected_attributes(x, arg, MAGMA_MAC_MAX_SIZE, c->tag);
		}
    case EVP_CTRL_COPY:
        /* the MAC state is in the cipher data, which is already copied */
        return 1;
        /*
         * AEAD ctrl trio used by stock crypto/pkcs12/p12_decr.c when
         * EVP_CIPH_FLAG_CIPHER_WITH_MAC is set on the cipher. Mirrors
         * the Kuznyechik OMAC trio in gost_grasshopper_cipher.c, with
         * MAGMA_MAC_MAX_SIZE = 8 as the tag length.
         */
        case EVP_CTRL_AEAD_TLS1_AAD: {
            if (arg != 0 || ptr == NULL)
                return -1;
            *(int *)ptr = MAGMA_MAC_MAX_SIZE;
            return 1;
        }
        case EVP_CTRL_AEAD_SET_TAG: {
            struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
            if (arg <= 0 || arg > MAGMA_MAC_MAX_SIZE
                || ptr == NULL || GOST_cipher_ctx_encrypting(ctx))
                return 0;
            memcpy(c->tag, ptr, arg);
            return 1;
        }
        case EVP_CTRL_AEAD_GET_TAG: {
            struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
            if (arg <= 0 || arg > MAGMA_MAC_MAX_SIZE
                || ptr == NULL || !GOST_cipher_ctx_encrypting(ctx))
                return 0;
            memcpy(ptr, c->tag, arg);
            return 1;
        }
		default:
			return magma_cipher_ctl(ctx, type, arg, ptr);
			break;
	}
}

/* Set cipher parameters from ASN1 structure */
static int gost89_set_asn1_parameters(GOST_cipher_ctx *ctx, ASN1_TYPE *params)
{
    int len = 0;
    unsigned char *buf = NULL;
    unsigned char *p = NULL;
    struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    GOST_CIPHER_PARAMS *gcp = GOST_CIPHER_PARAMS_new();
    ASN1_OCTET_STRING *os = NULL;
    if (!gcp) {
        GOSTerr(GOST_F_GOST89_SET_ASN1_PARAMETERS, ERR_R_MALLOC_FAILURE);
        return 0;
    }
    if (!ASN1_OCTET_STRING_set
        (gcp->iv, GOST_cipher_ctx_iv(ctx), GOST_cipher_ctx_iv_length(ctx))) {
        GOST_CIPHER_PARAMS_free(gcp);
        GOSTerr(GOST_F_GOST89_SET_ASN1_PARAMETERS, ERR_R_MALLOC_FAILURE);
        return 0;
    }
    ASN1_OBJECT_free(gcp->enc_param_set);
    gcp->enc_param_set = OBJ_nid2obj(c->paramNID);

    len = i2d_GOST_CIPHER_PARAMS(gcp, NULL);
    p = buf = OPENSSL_malloc(len);
    if (!buf) {
        GOST_CIPHER_PARAMS_free(gcp);
        GOSTerr(GOST_F_GOST89_SET_ASN1_PARAMETERS, ERR_R_MALLOC_FAILURE);
        return 0;
    }
    i2d_GOST_CIPHER_PARAMS(gcp, &p);
    GOST_CIPHER_PARAMS_free(gcp);

    os = ASN1_OCTET_STRING_new();

    if (!os || !ASN1_OCTET_STRING_set(os, buf, len)) {
        OPENSSL_free(buf);
        GOSTerr(GOST_F_GOST89_SET_ASN1_PARAMETERS, ERR_R_MALLOC_FAILURE);
        return 0;
    }
    OPENSSL_free(buf);

    ASN1_TYPE_set(params, V_ASN1_SEQUENCE, os);
    return 1;
}

/* Store parameters into ASN1 structure */
static int gost89_get_asn1_parameters(GOST_cipher_ctx *ctx, ASN1_TYPE *params)
{
    int len;
    GOST_CIPHER_PARAMS *gcp = NULL;
    const unsigned char *p;
    struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    int nid;

    if (ASN1_TYPE_get(params) != V_ASN1_SEQUENCE) {
        return -1;
    }

    p = ASN1_STRING_get0_data(params->value.sequence);

    gcp = d2i_GOST_CIPHER_PARAMS(NULL, (const unsigned char **)&p,
                                 ASN1_STRING_length(params->value.sequence));
    if (gcp == NULL) {
        GOSTerr(GOST_F_GOST89_GET_ASN1_PARAMETERS, EVP_R_DECODE_ERROR);
        return -1;
    }

    len = ASN1_STRING_length(gcp->iv);
    if (len != GOST_cipher_ctx_iv_length(ctx)) {
        GOST_CIPHER_PARAMS_free(gcp);
        GOSTerr(GOST_F_GOST89_GET_ASN1_PARAMETERS, GOST_R_INVALID_IV_LENGTH);
        return -1;
    }

    nid = OBJ_obj2nid(gcp->enc_param_set);
    if (nid == NID_undef) {
        GOST_CIPHER_PARAMS_free(gcp);
        GOSTerr(GOST_F_GOST89_GET_ASN1_PARAMETERS,
                GOST_R_INVALID_CIPHER_PARAM_OID);
        return -1;
    }

    if (!gost_cipher_set_param(c, nid)) {
        GOST_CIPHER_PARAMS_free(gcp);
        return -1;
    }
    /*XXX missing non-const accessor */
    memcpy((unsigned char *)GOST_cipher_ctx_original_iv(ctx), ASN1_STRING_get0_data(gcp->iv),
           GOST_cipher_ctx_iv_length(ctx));

    GOST_CIPHER_PARAMS_free(gcp);

    return 1;
}

#define MAGMA_UKM_LEN 12
static int magma_set_asn1_parameters (GOST_cipher_ctx *ctx, ASN1_TYPE *params)
{
  struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
	c->key_meshing = 8192;
	c->key_meshing_set = 1;

	/*
	 * Same lazy kdf_seed init as in gost_grasshopper_set_asn1_parameters:
	 * PKCS5_pbe2_set_iv_ex runs us pre-key to freeze the on-wire UKM, so
	 * the seed must be non-zero before we serialize. The OMAC key-init in
	 * gost2015_acpkm_omac_keys now uses init_zero_kdf_seed too, so the
	 * value picked here survives into the actual encrypt.
	 */
	if (init_zero_kdf_seed(GOST_cipher_ctx_rand_libctx(ctx), c->kdf_seed) != 1)
		return 0;

	return gost2015_set_asn1_params(params, GOST_cipher_ctx_original_iv(ctx), 4,
		c->kdf_seed);
}

static int magma_get_asn1_parameters(GOST_cipher_ctx *ctx, ASN1_TYPE *params)
{
  struct ossl_gost_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
	unsigned char iv[16];

	c->key_meshing = 8192;
	c->key_meshing_set = 1;

	if (gost2015_get_asn1_params(params, MAGMA_UKM_LEN, iv, 4, c->kdf_seed) == 0)
	    return -1;

	memcpy(GOST_cipher_ctx_iv_noconst(ctx), iv, sizeof(iv));
	memcpy((unsigned char *)GOST_cipher_ctx_original_iv(ctx), iv, sizeof(iv));
	/* Key meshing 8 kb*/
	c->key_meshing = 8192;

	return 1;
}

static int gost_imit_init(GOST_digest_ctx *ctx, gost_subst_block * block)
{
    struct ossl_gost_imit_ctx *c = GOST_digest_ctx_data(ctx);
    memset(c->buffer, 0, sizeof(c->buffer));
    memset(c->partial_block, 0, sizeof(c->partial_block));
    c->count = 0;
    c->bytes_left = 0;
    c->key_meshing = 1;
    c->dgst_size = 4;
    gost_init(&(c->cctx), block);
    return 1;
}

static int gost_imit_init_cpa(GOST_digest_ctx *ctx)
{
    return gost_imit_init(ctx, &Gost28147_CryptoProParamSetA);
}

static int gost_imit_init_cp_12(GOST_digest_ctx *ctx)
{
    return gost_imit_init(ctx, &Gost28147_TC26ParamSetZ);
}

static void mac_block_mesh(struct ossl_gost_imit_ctx *c,
                           const unsigned char *data)
{
    /*
     * We are using NULL for iv because CryptoPro doesn't interpret
     * internal state of MAC algorithm as iv during keymeshing (but does
     * initialize internal state from iv in key transport
     */
    assert(c->count % 8 == 0 && c->count <= 1024);
    if (c->key_meshing && c->count == 1024) {
        cryptopro_key_meshing(&(c->cctx), NULL);
    }
    mac_block(&(c->cctx), c->buffer, data);
    c->count = c->count % 1024 + 8;
}

static int gost_imit_update(GOST_digest_ctx *ctx, const void *data, size_t count)
{
    struct ossl_gost_imit_ctx *c = GOST_digest_ctx_data(ctx);
    const unsigned char *p = data;
    size_t bytes = count;
    if (!(c->key_set)) {
        GOSTerr(GOST_F_GOST_IMIT_UPDATE, GOST_R_MAC_KEY_NOT_SET);
        return 0;
    }
    if (c->bytes_left) {
        size_t i;
        for (i = c->bytes_left; i < 8 && bytes > 0; bytes--, i++, p++) {
            c->partial_block[i] = *p;
        }
        if (i == 8) {
            mac_block_mesh(c, c->partial_block);
        } else {
            c->bytes_left = i;
            return 1;
        }
    }
    while (bytes > 8) {
        mac_block_mesh(c, p);
        p += 8;
        bytes -= 8;
    }
    if (bytes > 0) {
        memcpy(c->partial_block, p, bytes);
    }
    c->bytes_left = bytes;
    return 1;
}

static int gost_imit_final(GOST_digest_ctx *ctx, unsigned char *md)
{
    struct ossl_gost_imit_ctx *c = GOST_digest_ctx_data(ctx);
    if (!c->key_set) {
        GOSTerr(GOST_F_GOST_IMIT_FINAL, GOST_R_MAC_KEY_NOT_SET);
        return 0;
    }
    if (c->count == 0 && c->bytes_left) {
        unsigned char buffer[8];
        memset(buffer, 0, 8);
        gost_imit_update(ctx, buffer, 8);
    }
    if (c->bytes_left) {
        int i;
        for (i = c->bytes_left; i < 8; i++) {
            c->partial_block[i] = 0;
        }
        mac_block_mesh(c, c->partial_block);
    }
    get_mac(c->buffer, 8 * c->dgst_size, md);
    return 1;
}

static int gost_imit_ctrl(GOST_digest_ctx *ctx, int type, int arg, void *ptr)
{
    switch (type) {
    case EVP_MD_CTRL_KEY_LEN:
        *((unsigned int *)(ptr)) = 32;
        return 1;
    case EVP_MD_CTRL_SET_KEY:
        {
            struct ossl_gost_imit_ctx *gost_imit_ctx = GOST_digest_ctx_data(ctx);

            if (GOST_digest_meth_get_init(GOST_digest_ctx_digest(ctx))(ctx) <= 0) {
                GOSTerr(GOST_F_GOST_IMIT_CTRL, GOST_R_MAC_KEY_NOT_SET);
                return 0;
            }
            GOST_digest_ctx_set_flags(ctx, EVP_MD_CTX_FLAG_NO_INIT);

            if (arg == 0) {
                struct gost_mac_key *key = (struct gost_mac_key *)ptr;
                if (key->mac_param_nid != NID_undef) {
                    const struct gost_cipher_info *param =
                        get_encryption_params(OBJ_nid2obj(key->mac_param_nid));
                    if (param == NULL) {
                        GOSTerr(GOST_F_GOST_IMIT_CTRL,
                                GOST_R_INVALID_MAC_PARAMS);
                        return 0;
                    }
                    gost_init(&(gost_imit_ctx->cctx), param->sblock);
                }
                if (!gost_key(&(gost_imit_ctx->cctx), key->key)) {
                    GOSTerr(GOST_F_GOST_IMIT_CTRL, GOST_R_RNG_ERROR);
                    return 0;
                }
                gost_imit_ctx->key_set = 1;

                return 1;
            } else if (arg == 32) {
                if (!gost_key(&(gost_imit_ctx->cctx), ptr)) {
                    GOSTerr(GOST_F_GOST_IMIT_CTRL, GOST_R_RNG_ERROR);
                    return 0;
                }
                gost_imit_ctx->key_set = 1;
                return 1;
            }
            GOSTerr(GOST_F_GOST_IMIT_CTRL, GOST_R_INVALID_MAC_KEY_SIZE);
            return 0;
        }
    case EVP_MD_CTRL_XOF_LEN:
        {
            struct ossl_gost_imit_ctx *c = GOST_digest_ctx_data(ctx);
            if (arg < 1 || arg > 8) {
                GOSTerr(GOST_F_GOST_IMIT_CTRL, GOST_R_INVALID_MAC_SIZE);
                return 0;
            }
            c->dgst_size = arg;
            return 1;
        }

    default:
        return 0;
    }
}

static int gost_imit_copy(GOST_digest_ctx *to, const GOST_digest_ctx *from)
{
    if (GOST_digest_ctx_data(to) && GOST_digest_ctx_data(from)) {
        memcpy(GOST_digest_ctx_data(to), GOST_digest_ctx_data(from),
               sizeof(struct ossl_gost_imit_ctx));
    }
    return 1;
}

/* Clean up imit ctx */
static int gost_imit_cleanup(GOST_digest_ctx *ctx)
{
    OPENSSL_cleanse(GOST_digest_ctx_data(ctx), sizeof(struct ossl_gost_imit_ctx));
    return 1;
}
/* vim: set expandtab cinoptions=\:0,l1,t0,g0,(0 sw=4 : */
