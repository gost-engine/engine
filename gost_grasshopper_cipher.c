/*
 * Maxim Tishkov 2016
 * Copyright (c) 2020 Vitaly Chikunov <vt@altlinux.org>
 * This file is distributed under the same license as OpenSSL
 */

#include "gost_grasshopper_cipher.h"
#include "gost_grasshopper_defines.h"
#include "gost_grasshopper_math.h"
#include "gost_grasshopper_core.h"
#include "gost_grasshopper_hw.h"
#include "gost_gost2015.h"
#include "gost_mgm_gf.h"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <string.h>

#include "gost_lcl.h"
#include "gost_tls12_additional.h"
#include "e_gost_err.h"
#include "gost_cipher_details.h"
#include "gost_fetch.h"

enum GRASSHOPPER_CIPHER_TYPE {
    GRASSHOPPER_CIPHER_ECB = 0,
    GRASSHOPPER_CIPHER_CBC,
    GRASSHOPPER_CIPHER_OFB,
    GRASSHOPPER_CIPHER_CFB,
    GRASSHOPPER_CIPHER_CTR,
    GRASSHOPPER_CIPHER_CTRACPKM,
    GRASSHOPPER_CIPHER_CTRACPKMOMAC,
    GRASSHOPPER_CIPHER_MGM,
};

static GOST_cipher grasshopper_template_cipher = {
    .block_size = GRASSHOPPER_BLOCK_SIZE,
    .key_len = GRASSHOPPER_KEY_SIZE,
    .flags = EVP_CIPH_RAND_KEY |
        EVP_CIPH_ALWAYS_CALL_INIT,
    .cleanup = gost_grasshopper_cipher_cleanup,
    .ctx_size = sizeof(gost_grasshopper_cipher_ctx),
    .set_asn1_parameters = gost_grasshopper_set_asn1_parameters,
    .get_asn1_parameters = gost_grasshopper_get_asn1_parameters,
    .ctrl = gost_grasshopper_cipher_ctl,
};

GOST_cipher grasshopper_ecb_cipher = {
    .nid = NID_grasshopper_ecb,
    .template = &grasshopper_template_cipher,
    .flags = EVP_CIPH_ECB_MODE,
    .init = gost_grasshopper_cipher_init_ecb,
    .do_cipher = gost_grasshopper_cipher_do_ecb,
};

GOST_cipher grasshopper_cbc_cipher = {
    .nid = NID_grasshopper_cbc,
    .template = &grasshopper_template_cipher,
    .iv_len = 16,
    .flags = EVP_CIPH_CBC_MODE |
        EVP_CIPH_CUSTOM_IV,
    .init = gost_grasshopper_cipher_init_cbc,
    .do_cipher = gost_grasshopper_cipher_do_cbc,
};

GOST_cipher grasshopper_ofb_cipher = {
    .nid = NID_grasshopper_ofb,
    .template = &grasshopper_template_cipher,
    .block_size = 1,
    .iv_len = 16,
    .flags = EVP_CIPH_OFB_MODE |
        EVP_CIPH_NO_PADDING |
        EVP_CIPH_CUSTOM_IV,
    .init = gost_grasshopper_cipher_init_ofb,
    .do_cipher = gost_grasshopper_cipher_do_ofb,
};

GOST_cipher grasshopper_cfb_cipher = {
    .nid = NID_grasshopper_cfb,
    .template = &grasshopper_template_cipher,
    .block_size = 1,
    .iv_len = 16,
    .flags = EVP_CIPH_CFB_MODE |
        EVP_CIPH_NO_PADDING |
        EVP_CIPH_CUSTOM_IV,
    .init = gost_grasshopper_cipher_init_cfb,
    .do_cipher = gost_grasshopper_cipher_do_cfb,
};

GOST_cipher grasshopper_ctr_cipher = {
    .nid = NID_grasshopper_ctr,
    .template = &grasshopper_template_cipher,
    .block_size = 1,
    .iv_len = 8,
    .flags = EVP_CIPH_CTR_MODE |
        EVP_CIPH_NO_PADDING |
        EVP_CIPH_CUSTOM_IV,
    .init = gost_grasshopper_cipher_init_ctr,
    .do_cipher = gost_grasshopper_cipher_do_ctr,
    .ctx_size = sizeof(gost_grasshopper_cipher_ctx_ctr),
};

GOST_cipher grasshopper_ctr_acpkm_cipher = {
    .nid = NID_kuznyechik_ctr_acpkm,
    .template = &grasshopper_template_cipher,
    .block_size = 1,
    .iv_len = 8,
    .flags = EVP_CIPH_CTR_MODE |
        EVP_CIPH_NO_PADDING |
        EVP_CIPH_CUSTOM_IV,
    .init = gost_grasshopper_cipher_init_ctracpkm,
    .do_cipher = gost_grasshopper_cipher_do_ctracpkm,
    .ctx_size = sizeof(gost_grasshopper_cipher_ctx_ctr),
};

GOST_cipher grasshopper_ctr_acpkm_omac_cipher = {
    .nid = NID_kuznyechik_ctr_acpkm_omac,
    .template = &grasshopper_template_cipher,
    .block_size = 1,
    .iv_len = 8,
    .flags = EVP_CIPH_CTR_MODE |
        EVP_CIPH_NO_PADDING |
        EVP_CIPH_CUSTOM_IV |
        EVP_CIPH_FLAG_CUSTOM_CIPHER |
        EVP_CIPH_FLAG_CIPHER_WITH_MAC |
        EVP_CIPH_CUSTOM_COPY,
    .init = gost_grasshopper_cipher_init_ctracpkm_omac,
    .do_cipher = gost_grasshopper_cipher_do_ctracpkm_omac,
    .ctx_size = sizeof(gost_grasshopper_cipher_ctx_ctr),
};

GOST_cipher grasshopper_mgm_cipher = {
    .nid = NID_undef,
    .template = &grasshopper_template_cipher,
    .block_size = 1,
    .iv_len = 16,
    .flags = EVP_CIPH_NO_PADDING |
        EVP_CIPH_CUSTOM_IV | EVP_CIPH_FLAG_CUSTOM_CIPHER |
        EVP_CIPH_CTRL_INIT | EVP_CIPH_FLAG_AEAD_CIPHER |
        EVP_CIPH_CUSTOM_COPY,
    .cleanup = gost_grasshopper_mgm_cleanup,
    .ctrl = gost_grasshopper_mgm_ctrl,
    .init = gost_grasshopper_cipher_init_mgm,
    .do_cipher = gost_grasshopper_cipher_do_mgm,
    .ctx_size = sizeof(gost_mgm_ctx)
};

static void kuznyechik_NID_callback (int nid)
{
    grasshopper_mgm_cipher.nid = nid;
}

GOST_NID_JOB kuznyechik_mgm_NID = {
    .sn = SN_kuznyechik_mgm,
    .ln = SN_kuznyechik_mgm,
    .callback = kuznyechik_NID_callback,
};

/* first 256 bit of D from draft-irtf-cfrg-re-keying-12 */
static const unsigned char ACPKM_D_2018[] = {
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, /*  64 bit */
    0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, /* 128 bit */
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
    0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, /* 256 bit */
};

static void acpkm_next(gost_grasshopper_cipher_ctx * c)
{
    unsigned char newkey[GRASSHOPPER_KEY_SIZE];
    const int J = GRASSHOPPER_KEY_SIZE / GRASSHOPPER_BLOCK_SIZE;
    int n;

    for (n = 0; n < J; n++) {
        const unsigned char *D_n = &ACPKM_D_2018[n * GRASSHOPPER_BLOCK_SIZE];

        grasshopper_encrypt_block(&c->encrypt_round_keys,
                                  (grasshopper_w128_t *) D_n,
                                  (grasshopper_w128_t *) & newkey[n *
                                                                  GRASSHOPPER_BLOCK_SIZE],
                                  &c->buffer);
    }
    gost_grasshopper_cipher_key(c, newkey);
    OPENSSL_cleanse(newkey, sizeof(newkey));
}

/* Set 256 bit  key into context */
static GRASSHOPPER_INLINE void
gost_grasshopper_cipher_key(gost_grasshopper_cipher_ctx * c, const uint8_t *k)
{
    int i;
    for (i = 0; i < 2; i++) {
        grasshopper_copy128(&c->key.k.k[i],
                            (const grasshopper_w128_t *)(k + i * 16));
    }

    grasshopper_set_encrypt_key(&c->encrypt_round_keys, &c->key);
    grasshopper_set_decrypt_key(&c->decrypt_round_keys, &c->key);
}

/*
 * Set 256 bit key into context for the modes which use only encryption
 * (MGM): the decryption round keys are not computed
 */
static GRASSHOPPER_INLINE void
gost_grasshopper_cipher_key_enc(gost_grasshopper_cipher_ctx * c, const uint8_t *k)
{
    int i;
    for (i = 0; i < 2; i++) {
        grasshopper_copy128(&c->key.k.k[i],
                            (const grasshopper_w128_t *)(k + i * 16));
    }

    grasshopper_set_encrypt_key(&c->encrypt_round_keys, &c->key);
    for (i = 0; i < GRASSHOPPER_ROUND_KEYS_COUNT; i++) {
        grasshopper_zero128(&c->decrypt_round_keys.k[i]);
    }
}

/* Set master 256-bit key to be used in TLSTREE calculation into context */
static GRASSHOPPER_INLINE void
gost_grasshopper_master_key(gost_grasshopper_cipher_ctx * c, const uint8_t *k)
{
    int i;
    for (i = 0; i < 2; i++) {
        grasshopper_copy128(&c->master_key.k.k[i],
                            (const grasshopper_w128_t *)(k + i * 16));
    }
}

/* Cleans up key from context */
static GRASSHOPPER_INLINE void
gost_grasshopper_cipher_destroy(gost_grasshopper_cipher_ctx * c)
{
    int i;
    for (i = 0; i < 2; i++) {
        grasshopper_zero128(&c->key.k.k[i]);
        grasshopper_zero128(&c->master_key.k.k[i]);
    }
    for (i = 0; i < GRASSHOPPER_ROUND_KEYS_COUNT; i++) {
        grasshopper_zero128(&c->encrypt_round_keys.k[i]);
    }
    for (i = 0; i < GRASSHOPPER_ROUND_KEYS_COUNT; i++) {
        grasshopper_zero128(&c->decrypt_round_keys.k[i]);
    }
    grasshopper_zero128(&c->buffer);
}

static GRASSHOPPER_INLINE void
gost_grasshopper_cipher_destroy_ctr(gost_grasshopper_cipher_ctx * c)
{
    gost_grasshopper_cipher_ctx_ctr *ctx =
        (gost_grasshopper_cipher_ctx_ctr *) c;

    gost2015_omac_clear(&ctx->omac);
    OPENSSL_cleanse(&ctx->omac_keys, sizeof(ctx->omac_keys));

    grasshopper_zero128(&ctx->partial_buffer);
    gost_tlstree_cache_clear(&ctx->tlstree);
}

static int gost_grasshopper_cipher_init(GOST_cipher_ctx *ctx,
                                 const unsigned char *key,
                                 const unsigned char *iv, int enc)
{
    gost_grasshopper_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);

    if (GOST_cipher_ctx_get_app_data(ctx) == NULL) {
        if (enc && c->type == GRASSHOPPER_CIPHER_CTRACPKM) {
            gost_grasshopper_cipher_ctx_ctr *ctr = GOST_cipher_ctx_get_cipher_data(ctx);
            if (init_zero_kdf_seed(GOST_cipher_ctx_rand_libctx(ctx),
                                   ctr->kdf_seed) != 1)
                return 0;
        }
        GOST_cipher_ctx_set_app_data(ctx, GOST_cipher_ctx_get_cipher_data(ctx));
    }

    if (key != NULL) {
        gost_grasshopper_cipher_key(c, key);
        gost_grasshopper_master_key(c, key);
    }

    if (iv != NULL) {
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
               GRASSHOPPER_BLOCK_SIZE - ivlen);
        GOST_cipher_ctx_set_num(ctx, 0);
    }

    grasshopper_zero128(&c->buffer);

    return 1;
}

static GRASSHOPPER_INLINE int
gost_grasshopper_cipher_init_ecb(GOST_cipher_ctx *ctx, const unsigned char
                                 *key, const unsigned char
                                 *iv, int enc)
{
    gost_grasshopper_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    c->type = GRASSHOPPER_CIPHER_ECB;
    return gost_grasshopper_cipher_init(ctx, key, iv, enc);
}

static GRASSHOPPER_INLINE int
gost_grasshopper_cipher_init_cbc(GOST_cipher_ctx *ctx, const unsigned char
                                 *key, const unsigned char
                                 *iv, int enc)
{
    gost_grasshopper_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    c->type = GRASSHOPPER_CIPHER_CBC;
    return gost_grasshopper_cipher_init(ctx, key, iv, enc);
}

static GRASSHOPPER_INLINE
int gost_grasshopper_cipher_init_ofb(GOST_cipher_ctx *ctx, const unsigned char
                                     *key, const unsigned char
                                     *iv, int enc)
{
    gost_grasshopper_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    c->type = GRASSHOPPER_CIPHER_OFB;
    return gost_grasshopper_cipher_init(ctx, key, iv, enc);
}

static GRASSHOPPER_INLINE int
gost_grasshopper_cipher_init_cfb(GOST_cipher_ctx *ctx, const unsigned char
                                 *key, const unsigned char
                                 *iv, int enc)
{
    gost_grasshopper_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
    c->type = GRASSHOPPER_CIPHER_CFB;
    return gost_grasshopper_cipher_init(ctx, key, iv, enc);
}

static GRASSHOPPER_INLINE int
gost_grasshopper_cipher_init_ctr(GOST_cipher_ctx *ctx, const unsigned char
                                 *key, const unsigned char
                                 *iv, int enc)
{
    gost_grasshopper_cipher_ctx_ctr *c = GOST_cipher_ctx_get_cipher_data(ctx);

    c->c.type = GRASSHOPPER_CIPHER_CTR;
    GOST_cipher_ctx_set_num(ctx, 0);

    grasshopper_zero128(&c->partial_buffer);

    return gost_grasshopper_cipher_init(ctx, key, iv, enc);
}

static GRASSHOPPER_INLINE int
gost_grasshopper_cipher_init_ctracpkm(GOST_cipher_ctx
                                      *ctx, const unsigned
                                      char *key, const unsigned
                                      char *iv, int enc)
{
    gost_grasshopper_cipher_ctx_ctr *c = GOST_cipher_ctx_get_cipher_data(ctx);

    /* NB: setting type makes EVP do_cipher callback useless */
    c->c.type = GRASSHOPPER_CIPHER_CTRACPKM;
    GOST_cipher_ctx_set_num(ctx, 0);
    if (!c->section_size_set)
        c->section_size = 4096;

    return gost_grasshopper_cipher_init(ctx, key, iv, enc);
}

/* Block function of the MAC of CTR-ACPKM-OMAC, key is the round keys */
static void gost_grasshopper_omac_block(const void *key,
                                        const unsigned char *in,
                                        unsigned char *out)
{
    grasshopper_w128_t x, y, buffer;

    memcpy(&x, in, sizeof(x));
    grasshopper_encrypt_block((grasshopper_round_keys_t *)key, &x, &y,
                              &buffer);
    memcpy(out, &y, sizeof(y));
    OPENSSL_cleanse(&x, sizeof(x));
    OPENSSL_cleanse(&y, sizeof(y));
    OPENSSL_cleanse(&buffer, sizeof(buffer));
}

static GRASSHOPPER_INLINE int
gost_grasshopper_cipher_init_ctracpkm_omac(GOST_cipher_ctx
                                           *ctx, const unsigned
                                           char *key, const unsigned
                                           char *iv, int enc)
{
    gost_grasshopper_cipher_ctx_ctr *c = GOST_cipher_ctx_get_cipher_data(ctx);
    unsigned char keys[64];
    grasshopper_key_t mac_key;
    int ret;

    /* NB: setting type makes EVP do_cipher callback useless */
    c->c.type = GRASSHOPPER_CIPHER_CTRACPKMOMAC;
    GOST_cipher_ctx_set_num(ctx, 0);
    if (!c->section_size_set)
        c->section_size = 4096;

    if (key == NULL) {
        ret = gost_grasshopper_cipher_init(ctx, key, iv, enc);
        /* the cipher starts the message again, so does the MAC */
        if (ret > 0)
            gost2015_omac_restart(&c->omac);
        return ret;
    }

    /* the MAC is unusable until the new key is set */
    gost2015_omac_clear(&c->omac);
    if (gost2015_acpkm_omac_keys(GOST_cipher_ctx_rand_libctx(ctx), enc, key,
                                 c->kdf_seed, keys) != 1)
        return 0;

    memcpy(mac_key.k.b, keys + 32, sizeof(mac_key.k.b));
    grasshopper_set_encrypt_key(&c->omac_keys, &mac_key);
    gost2015_omac_init(&c->omac, KUZNYECHIK_MAC_MAX_SIZE,
                       gost_grasshopper_omac_block, &c->omac_keys);

    ret = gost_grasshopper_cipher_init(ctx, keys, iv, enc);
    OPENSSL_cleanse(keys, sizeof(keys));
    OPENSSL_cleanse(&mac_key, sizeof(mac_key));
    if (ret <= 0)
        gost2015_omac_clear(&c->omac);
    return ret;
}

/* block128_f for MGM; the key is not constant, its buffer is written to */
static void gost_grasshopper_encrypt_wrap(const unsigned char *in,
                                          unsigned char *out, const void *key)
{
    gost_grasshopper_cipher_ctx *c = (gost_grasshopper_cipher_ctx *)key;

    grasshopper_encrypt_block(&c->encrypt_round_keys,
                              (grasshopper_w128_t *) in,
                              (grasshopper_w128_t *) out,
                              &c->buffer);
}



// several blocks for MGM, with the architecture-specific code if it pays off
static void gost_grasshopper_encrypt_blocks_wrap(const unsigned char *in, unsigned char *out,
                                                 size_t blocks, void *key) {
    gost_grasshopper_cipher_ctx *c = key;
    const GRASSHOPPER_HW *hw = grasshopper_hw();

    if (hw != NULL && blocks >= hw->min_blocks) {
        hw->encrypt_blocks(&c->encrypt_round_keys, in, out, blocks);
        return;
    }
    for (; blocks; blocks--, in += GRASSHOPPER_BLOCK_SIZE, out += GRASSHOPPER_BLOCK_SIZE) {
        grasshopper_encrypt_block(&c->encrypt_round_keys, (grasshopper_w128_t *) in,
                                  (grasshopper_w128_t *) out, &c->buffer);
    }
}

static GRASSHOPPER_INLINE int
gost_grasshopper_cipher_init_mgm(GOST_cipher_ctx *ctx, const unsigned char *key,
                                 const unsigned char *iv, int enc)
{
    gost_mgm_ctx *mctx =
        (gost_mgm_ctx *)GOST_cipher_ctx_get_cipher_data(ctx);
    int bl;

    if (!iv && !key)
        return 1;
    if (key) {
        bl = GOST_cipher_ctx_iv_length(ctx);
        gost_grasshopper_cipher_key_enc(&mctx->ks.gh_ks, key);
        gost_grasshopper_master_key(&mctx->ks.gh_ks, key);
        gost_tlstree_cache_clear(&mctx->tlstree);
        gost_mgm128_init(&mctx->mgm, &mctx->ks,
                         gost_grasshopper_encrypt_wrap,
                         gost_grasshopper_encrypt_blocks_wrap, gost_mgm_gf128_mul, bl);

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

static int gost_grasshopper_cipher_do_ecb(GOST_cipher_ctx *ctx, unsigned char *out,
                                          const unsigned char *in, size_t inl)
{
    gost_grasshopper_cipher_ctx *c =
        (gost_grasshopper_cipher_ctx *) GOST_cipher_ctx_get_cipher_data(ctx);
    bool encrypting = (bool) GOST_cipher_ctx_encrypting(ctx);
    const unsigned char *current_in = in;
    unsigned char *current_out = out;
    size_t blocks = inl / GRASSHOPPER_BLOCK_SIZE;
    size_t i;
    const GRASSHOPPER_HW *hw = grasshopper_hw();

    if (hw != NULL && blocks >= hw->min_blocks) {
        if (encrypting) {
            hw->encrypt_blocks(&c->encrypt_round_keys, in, out, blocks);
        } else {
            hw->decrypt_blocks(&c->decrypt_round_keys, in, out, blocks);
        }
        return 1;
    }

    for (i = 0; i < blocks;
         i++, current_in += GRASSHOPPER_BLOCK_SIZE, current_out +=
         GRASSHOPPER_BLOCK_SIZE) {
        if (encrypting) {
            grasshopper_encrypt_block(&c->encrypt_round_keys,
                                      (grasshopper_w128_t *) current_in,
                                      (grasshopper_w128_t *) current_out,
                                      &c->buffer);
        } else {
            grasshopper_decrypt_block(&c->decrypt_round_keys,
                                      (grasshopper_w128_t *) current_in,
                                      (grasshopper_w128_t *) current_out,
                                      &c->buffer);
        }
    }

    return 1;
}

static int gost_grasshopper_cipher_do_cbc(GOST_cipher_ctx *ctx, unsigned char *out,
                                          const unsigned char *in, size_t inl)
{
    gost_grasshopper_cipher_ctx *c =
        (gost_grasshopper_cipher_ctx *) GOST_cipher_ctx_get_cipher_data(ctx);
    unsigned char *iv = GOST_cipher_ctx_iv_noconst(ctx);
    bool encrypting = (bool) GOST_cipher_ctx_encrypting(ctx);
    const unsigned char *current_in = in;
    unsigned char *current_out = out;
    size_t blocks = inl / GRASSHOPPER_BLOCK_SIZE;
    size_t i;
    grasshopper_w128_t *currentBlock;
    const GRASSHOPPER_HW *hw = grasshopper_hw();

    currentBlock = (grasshopper_w128_t *) iv;

    if (hw != NULL && !encrypting && blocks >= hw->min_blocks) {
        hw->cbc_decrypt_blocks(&c->decrypt_round_keys, currentBlock, in, out, blocks);
        return 1;
    }

    for (i = 0; i < blocks;
         i++, current_in += GRASSHOPPER_BLOCK_SIZE, current_out +=
         GRASSHOPPER_BLOCK_SIZE) {
        grasshopper_w128_t *currentInputBlock = (grasshopper_w128_t *) current_in;
        grasshopper_w128_t *currentOutputBlock = (grasshopper_w128_t *) current_out;
        if (encrypting) {
            grasshopper_append128(currentBlock, currentInputBlock);
            grasshopper_encrypt_block(&c->encrypt_round_keys, currentBlock,
                                      currentOutputBlock, &c->buffer);
            grasshopper_copy128(currentBlock, currentOutputBlock);
        } else {
            grasshopper_w128_t tmp;

            grasshopper_copy128(&tmp, currentInputBlock);
            grasshopper_decrypt_block(&c->decrypt_round_keys,
                                      currentInputBlock, currentOutputBlock,
                                      &c->buffer);
            grasshopper_append128(currentOutputBlock, currentBlock);
            grasshopper_copy128(currentBlock, &tmp);
        }
    }

    return 1;
}

void inc_counter(unsigned char *counter, size_t counter_bytes)
{
    unsigned int n = counter_bytes;

    do {
        unsigned char c;
        --n;
        c = counter[n];
        ++c;
        counter[n] = c;
        if (c)
            return;
    } while (n);
}

/* increment counter (128-bit int) by 1 */
static void ctr128_inc(unsigned char *counter)
{
    inc_counter(counter, 16);
}

static int gost_grasshopper_cipher_do_ctr(GOST_cipher_ctx *ctx, unsigned char *out,
                                          const unsigned char *in, size_t inl)
{
    gost_grasshopper_cipher_ctx_ctr *c = (gost_grasshopper_cipher_ctx_ctr *)
        GOST_cipher_ctx_get_cipher_data(ctx);
    unsigned char *iv = GOST_cipher_ctx_iv_noconst(ctx);
    const unsigned char *current_in = in;
    unsigned char *current_out = out;
    grasshopper_w128_t *currentInputBlock;
    grasshopper_w128_t *currentOutputBlock;
    unsigned int n = GOST_cipher_ctx_num(ctx);
    size_t lasted = inl;
    size_t i;
    size_t blocks;
    const GRASSHOPPER_HW *hw = grasshopper_hw();
    grasshopper_w128_t *iv_buffer;
    grasshopper_w128_t tmp;

    while (n && lasted) {
        *(current_out++) = *(current_in++) ^ c->partial_buffer.b[n];
        --lasted;
        n = (n + 1) % GRASSHOPPER_BLOCK_SIZE;
    }
    GOST_cipher_ctx_set_num(ctx, n);
    blocks = lasted / GRASSHOPPER_BLOCK_SIZE;

    iv_buffer = (grasshopper_w128_t *) iv;

    /*
     * All the rest in one call, the partial last block included: its
     * keystream comes from the same pass, partial_buffer keeps it (it is
     * read only after a partial block)
     */
    if (hw != NULL && hw->ctr_bytes != NULL
        && (lasted + GRASSHOPPER_BLOCK_SIZE - 1) / GRASSHOPPER_BLOCK_SIZE >= hw->min_blocks) {
        hw->ctr_bytes(&c->c.encrypt_round_keys, iv_buffer, current_in, current_out, lasted,
                      lasted % GRASSHOPPER_BLOCK_SIZE ? c->partial_buffer.b : NULL);
        GOST_cipher_ctx_set_num(ctx, (unsigned int) (lasted % GRASSHOPPER_BLOCK_SIZE));
        return inl;
    }

    if (hw != NULL && blocks >= hw->min_blocks) {
        hw->ctr_blocks(&c->c.encrypt_round_keys, iv_buffer, current_in, current_out, blocks);
        current_in += blocks * GRASSHOPPER_BLOCK_SIZE;
        current_out += blocks * GRASSHOPPER_BLOCK_SIZE;
        lasted -= blocks * GRASSHOPPER_BLOCK_SIZE;
        blocks = 0;
    }

    // full parts
    for (i = 0; i < blocks; i++) {
        currentInputBlock = (grasshopper_w128_t *) current_in;
        currentOutputBlock = (grasshopper_w128_t *) current_out;
        grasshopper_encrypt_block(&c->c.encrypt_round_keys, iv_buffer,
                                  &c->partial_buffer, &c->c.buffer);
        grasshopper_plus128(&tmp, &c->partial_buffer, currentInputBlock);
        grasshopper_copy128(currentOutputBlock, &tmp);
        ctr128_inc(iv);
        current_in += GRASSHOPPER_BLOCK_SIZE;
        current_out += GRASSHOPPER_BLOCK_SIZE;
        lasted -= GRASSHOPPER_BLOCK_SIZE;
    }

    if (lasted > 0) {
        grasshopper_encrypt_block(&c->c.encrypt_round_keys, iv_buffer,
                                  &c->partial_buffer, &c->c.buffer);
        for (i = 0; i < lasted; i++) {
            current_out[i] = c->partial_buffer.b[i] ^ current_in[i];
        }
        GOST_cipher_ctx_set_num(ctx, i);
        ctr128_inc(iv);
    }

    return inl;
}

#define GRASSHOPPER_BLOCK_MASK (GRASSHOPPER_BLOCK_SIZE - 1)
static inline void apply_acpkm_grasshopper(gost_grasshopper_cipher_ctx_ctr *
                                           ctx, unsigned int *num)
{
    if (!ctx->section_size || (*num < ctx->section_size))
        return;
    acpkm_next(&ctx->c);
    *num &= GRASSHOPPER_BLOCK_MASK;
}

/* If meshing is not configured via ctrl (setting section_size)
 * this function works exactly like plain ctr */
static int gost_grasshopper_cipher_do_ctracpkm(GOST_cipher_ctx *ctx,
                                               unsigned char *out,
                                               const unsigned char *in,
                                               size_t inl)
{
    gost_grasshopper_cipher_ctx_ctr *c = GOST_cipher_ctx_get_cipher_data(ctx);
    unsigned char *iv = GOST_cipher_ctx_iv_noconst(ctx);
    unsigned int num = GOST_cipher_ctx_num(ctx);
    size_t blocks, i, lasted = inl;
    grasshopper_w128_t tmp;
    const GRASSHOPPER_HW *hw = grasshopper_hw();

    while ((num & GRASSHOPPER_BLOCK_MASK) && lasted) {
        *out++ = *in++ ^ c->partial_buffer.b[num & GRASSHOPPER_BLOCK_MASK];
        --lasted;
        num++;
    }
    blocks = lasted / GRASSHOPPER_BLOCK_SIZE;

    if (hw != NULL && blocks >= hw->min_blocks) {
        while (blocks > 0) {
            size_t chunk = blocks;

            apply_acpkm_grasshopper(c, &num);
            // same number of blocks as the loop below makes before next meshing
            if (c->section_size) {
                size_t left = (c->section_size - num + GRASSHOPPER_BLOCK_SIZE - 1)
                    / GRASSHOPPER_BLOCK_SIZE;

                if (chunk > left)
                    chunk = left;
            }
            hw->ctr_blocks(&c->c.encrypt_round_keys, (grasshopper_w128_t *) iv, in, out,
                           chunk);
            in += chunk * GRASSHOPPER_BLOCK_SIZE;
            out += chunk * GRASSHOPPER_BLOCK_SIZE;
            num += chunk * GRASSHOPPER_BLOCK_SIZE;
            lasted -= chunk * GRASSHOPPER_BLOCK_SIZE;
            blocks -= chunk;
        }
    }

    // full parts
    for (i = 0; i < blocks; i++) {
        apply_acpkm_grasshopper(c, &num);
        grasshopper_encrypt_block(&c->c.encrypt_round_keys,
                                  (grasshopper_w128_t *) iv,
                                  (grasshopper_w128_t *) & c->partial_buffer,
                                  &c->c.buffer);
        grasshopper_plus128(&tmp, &c->partial_buffer,
                            (grasshopper_w128_t *) in);
        grasshopper_copy128((grasshopper_w128_t *) out, &tmp);
        ctr128_inc(iv);
        in += GRASSHOPPER_BLOCK_SIZE;
        out += GRASSHOPPER_BLOCK_SIZE;
        num += GRASSHOPPER_BLOCK_SIZE;
        lasted -= GRASSHOPPER_BLOCK_SIZE;
    }

    // last part
    if (lasted > 0) {
        apply_acpkm_grasshopper(c, &num);
        grasshopper_encrypt_block(&c->c.encrypt_round_keys,
                                  (grasshopper_w128_t *) iv,
                                  &c->partial_buffer, &c->c.buffer);
        for (i = 0; i < lasted; i++)
            out[i] = c->partial_buffer.b[i] ^ in[i];
        ctr128_inc(iv);
        num += lasted;
    }
    GOST_cipher_ctx_set_num(ctx, num);

    return inl;
}

static int gost_grasshopper_cipher_do_ctracpkm_omac(GOST_cipher_ctx *ctx,
                                                    unsigned char *out,
                                                    const unsigned char *in,
                                                    size_t inl)
{
    int result;
    gost_grasshopper_cipher_ctx_ctr *c = GOST_cipher_ctx_get_cipher_data(ctx);

    if (c->omac.bl == 0) {
        GOSTerr(GOST_F_GOST_GRASSHOPPER_CIPHER_DO_CTRACPKM_OMAC,
                GOST_R_MAC_KEY_NOT_SET);
        return -1;
    }

    if (in == NULL && inl == 0) { /* Final call */
        unsigned char mac[KUZNYECHIK_MAC_MAX_SIZE];

        gost2015_omac_final(&c->omac, gost_grasshopper_omac_block,
                            &c->omac_keys, mac);
        result = gost2015_final_call(ctx, mac, KUZNYECHIK_MAC_MAX_SIZE, c->tag,
                                     gost_grasshopper_cipher_do_ctracpkm);
        OPENSSL_cleanse(mac, sizeof(mac));
        return result;
    }

    if (in == NULL) {
        GOSTerr(GOST_F_GOST_GRASSHOPPER_CIPHER_DO_CTRACPKM_OMAC, ERR_R_EVP_LIB);
        return -1;
    }

    /* As in and out can be the same pointer, process unencrypted here */
    if (GOST_cipher_ctx_encrypting(ctx))
        gost2015_omac_update(&c->omac, gost_grasshopper_omac_block,
                             &c->omac_keys, in, inl);

    result = gost_grasshopper_cipher_do_ctracpkm(ctx, out, in, inl);

    /* As in and out can be the same pointer, process decrypted here */
    if (!GOST_cipher_ctx_encrypting(ctx) && result > 0)
        gost2015_omac_update(&c->omac, gost_grasshopper_omac_block,
                             &c->omac_keys, out, inl);

    return result;
}



static int gost_grasshopper_cipher_do_mgm(GOST_cipher_ctx *ctx, unsigned char *out,
                                   const unsigned char *in, size_t len)
{
    gost_mgm_ctx *mctx =
        (gost_mgm_ctx *)GOST_cipher_ctx_get_cipher_data(ctx);
    int enc = GOST_cipher_ctx_encrypting(ctx);

    /* If not set up, return error */
    if (!mctx->key_set) {
        GOSTerr(GOST_F_GOST_GRASSHOPPER_CIPHER_DO_MGM,
                GOST_R_BAD_ORDER);
        return -1;
    }

    if (!mctx->iv_set) {
        GOSTerr(GOST_F_GOST_GRASSHOPPER_CIPHER_DO_MGM,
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
        gost_mgm128_tag(&mctx->mgm, GOST_cipher_ctx_buf_noconst(ctx), 16);
        mctx->taglen = 16;
        /* Don't reuse the IV */
        mctx->iv_set = 0;
        return 0;
    }

}

/*
 * Fixed 128-bit IV implementation make shift regiser redundant.
 */
static void gost_grasshopper_cnt_next(gost_grasshopper_cipher_ctx * ctx,
                                      grasshopper_w128_t * iv,
                                      grasshopper_w128_t * buf)
{
    grasshopper_w128_t tmp;
    memcpy(&tmp, iv, 16);
    grasshopper_encrypt_block(&ctx->encrypt_round_keys, &tmp,
                              buf, &ctx->buffer);
    memcpy(iv, buf, 16);
}

static int gost_grasshopper_cipher_do_ofb(GOST_cipher_ctx *ctx, unsigned char *out,
                                          const unsigned char *in, size_t inl)
{
    gost_grasshopper_cipher_ctx *c = (gost_grasshopper_cipher_ctx *)
        GOST_cipher_ctx_get_cipher_data(ctx);
    const unsigned char *in_ptr = in;
    unsigned char *out_ptr = out;
    unsigned char *buf = GOST_cipher_ctx_buf_noconst(ctx);
    unsigned char *iv = GOST_cipher_ctx_iv_noconst(ctx);
    int num = GOST_cipher_ctx_num(ctx);
    size_t i = 0;
    size_t j;

    /* process partial block if any */
    if (num > 0) {
        for (j = (size_t)num, i = 0; j < GRASSHOPPER_BLOCK_SIZE && i < inl;
             j++, i++, in_ptr++, out_ptr++) {
            *out_ptr = buf[j] ^ (*in_ptr);
        }
        if (j == GRASSHOPPER_BLOCK_SIZE) {
            GOST_cipher_ctx_set_num(ctx, 0);
        } else {
            GOST_cipher_ctx_set_num(ctx, (int)j);
            return 1;
        }
    }

    for (; i + GRASSHOPPER_BLOCK_SIZE <
         inl;
         i += GRASSHOPPER_BLOCK_SIZE, in_ptr +=
         GRASSHOPPER_BLOCK_SIZE, out_ptr += GRASSHOPPER_BLOCK_SIZE) {
        /*
         * block cipher current iv
         */
        /* Encrypt */
        gost_grasshopper_cnt_next(c, (grasshopper_w128_t *) iv,
                                  (grasshopper_w128_t *) buf);

        /*
         * xor next block of input text with it and output it
         */
        /*
         * output this block
         */
        for (j = 0; j < GRASSHOPPER_BLOCK_SIZE; j++) {
            out_ptr[j] = buf[j] ^ in_ptr[j];
        }
    }

    /* Process rest of buffer */
    if (i < inl) {
        gost_grasshopper_cnt_next(c, (grasshopper_w128_t *) iv,
                                  (grasshopper_w128_t *) buf);
        for (j = 0; i < inl; j++, i++) {
            out_ptr[j] = buf[j] ^ in_ptr[j];
        }
        GOST_cipher_ctx_set_num(ctx, (int)j);
    } else {
        GOST_cipher_ctx_set_num(ctx, 0);
    }

    return 1;
}

/*
 * CFB decryption of full blocks with the multi-block code: the gamma of
 * block k is E(C_{k-1}), E(IV) for the first one. iv is updated to the last
 * ciphertext block. in and out may be the same buffer.
 */
static void gost_grasshopper_cfb_decrypt_blocks(const GRASSHOPPER_HW *hw,
                                                gost_grasshopper_cipher_ctx *c, unsigned char *iv,
                                                const unsigned char *in, unsigned char *out,
                                                size_t blocks)
{
    unsigned char buf[GRASSHOPPER_HW_CHUNK_BLOCKS * GRASSHOPPER_BLOCK_SIZE];
    size_t n, k, used = 0;

    while (blocks > 0) {
        n = blocks < GRASSHOPPER_HW_CHUNK_BLOCKS ? blocks : GRASSHOPPER_HW_CHUNK_BLOCKS;
        memcpy(buf, iv, GRASSHOPPER_BLOCK_SIZE);
        memcpy(buf + GRASSHOPPER_BLOCK_SIZE, in, (n - 1) * GRASSHOPPER_BLOCK_SIZE);
        // the next iv is read before out overwrites it
        memcpy(iv, in + (n - 1) * GRASSHOPPER_BLOCK_SIZE, GRASSHOPPER_BLOCK_SIZE);
        hw->encrypt_blocks(&c->encrypt_round_keys, buf, buf, n);
        for (k = 0; k < n * GRASSHOPPER_BLOCK_SIZE; k++) {
            out[k] = in[k] ^ buf[k];
        }
        if (n > used) {
            used = n;
        }
        in += n * GRASSHOPPER_BLOCK_SIZE;
        out += n * GRASSHOPPER_BLOCK_SIZE;
        blocks -= n;
    }
    OPENSSL_cleanse(buf, used * GRASSHOPPER_BLOCK_SIZE);
}

static int gost_grasshopper_cipher_do_cfb(GOST_cipher_ctx *ctx, unsigned char *out,
                                          const unsigned char *in, size_t inl)
{
    gost_grasshopper_cipher_ctx *c =
        (gost_grasshopper_cipher_ctx *) GOST_cipher_ctx_get_cipher_data(ctx);
    const unsigned char *in_ptr = in;
    unsigned char *out_ptr = out;
    unsigned char *buf = GOST_cipher_ctx_buf_noconst(ctx);
    unsigned char *iv = GOST_cipher_ctx_iv_noconst(ctx);
    bool encrypting = (bool) GOST_cipher_ctx_encrypting(ctx);
    int num = GOST_cipher_ctx_num(ctx);
    size_t i = 0;
    size_t j = 0;

    /* process partial block if any */
    if (num > 0) {
        for (j = (size_t)num, i = 0; j < GRASSHOPPER_BLOCK_SIZE && i < inl;
             j++, i++, in_ptr++, out_ptr++) {
            if (!encrypting) {
                buf[j + GRASSHOPPER_BLOCK_SIZE] = *in_ptr;
            }
            *out_ptr = buf[j] ^ (*in_ptr);
            if (encrypting) {
                buf[j + GRASSHOPPER_BLOCK_SIZE] = *out_ptr;
            }
        }
        if (j == GRASSHOPPER_BLOCK_SIZE) {
            memcpy(iv, buf + GRASSHOPPER_BLOCK_SIZE, GRASSHOPPER_BLOCK_SIZE);
            GOST_cipher_ctx_set_num(ctx, 0);
        } else {
            GOST_cipher_ctx_set_num(ctx, (int)j);
            return 1;
        }
    }

    /*
     * Decryption is parallel: P_k = C_k ^ E(C_{k-1}), so E() of the previous
     * ciphertext blocks is computed for a chunk at once. The last block is
     * left to the code below, as in the serial loop.
     */
    if (!encrypting && inl - i > GRASSHOPPER_BLOCK_SIZE) {
        size_t blocks = (inl - i - 1) / GRASSHOPPER_BLOCK_SIZE;
        const GRASSHOPPER_HW *hw = grasshopper_hw();

        if (hw != NULL && blocks >= hw->min_blocks) {
            gost_grasshopper_cfb_decrypt_blocks(hw, c, iv, in_ptr, out_ptr, blocks);
            i += blocks * GRASSHOPPER_BLOCK_SIZE;
            in_ptr += blocks * GRASSHOPPER_BLOCK_SIZE;
            out_ptr += blocks * GRASSHOPPER_BLOCK_SIZE;
        }
    }

    for (; i + GRASSHOPPER_BLOCK_SIZE <
         inl;
         i += GRASSHOPPER_BLOCK_SIZE, in_ptr +=
         GRASSHOPPER_BLOCK_SIZE, out_ptr += GRASSHOPPER_BLOCK_SIZE) {
        /*
         * block cipher current iv
         */
        grasshopper_encrypt_block(&c->encrypt_round_keys,
                                  (grasshopper_w128_t *) iv,
                                  (grasshopper_w128_t *) buf, &c->buffer);
        /*
         * xor next block of input text with it and output it
         */
        /*
         * output this block
         */
        if (!encrypting) {
            memcpy(iv, in_ptr, GRASSHOPPER_BLOCK_SIZE);
        }
        for (j = 0; j < GRASSHOPPER_BLOCK_SIZE; j++) {
            out_ptr[j] = buf[j] ^ in_ptr[j];
        }
        /* Encrypt */
        /* Next iv is next block of cipher text */
        if (encrypting) {
            memcpy(iv, out_ptr, GRASSHOPPER_BLOCK_SIZE);
        }
    }

    /* Process rest of buffer */
    if (i < inl) {
        grasshopper_encrypt_block(&c->encrypt_round_keys,
                                  (grasshopper_w128_t *) iv,
                                  (grasshopper_w128_t *) buf, &c->buffer);
        if (!encrypting) {
            memcpy(buf + GRASSHOPPER_BLOCK_SIZE, in_ptr, inl - i);
        }
        for (j = 0; i < inl; j++, i++) {
            out_ptr[j] = buf[j] ^ in_ptr[j];
        }
        GOST_cipher_ctx_set_num(ctx, (int)j);
        if (encrypting) {
            memcpy(buf + GRASSHOPPER_BLOCK_SIZE, out_ptr, j);
        }
    } else {
        GOST_cipher_ctx_set_num(ctx, 0);
    }

    return 1;
}

static int gost_grasshopper_cipher_cleanup(GOST_cipher_ctx *ctx)
{
    gost_grasshopper_cipher_ctx *c =
        (gost_grasshopper_cipher_ctx *) GOST_cipher_ctx_get_cipher_data(ctx);

    if (!c)
        return 1;

    if (GOST_cipher_ctx_mode(ctx) == EVP_CIPH_CTR_MODE)
        gost_grasshopper_cipher_destroy_ctr(c);

    GOST_cipher_ctx_set_app_data(ctx, NULL);

    return 1;
}

static int gost_grasshopper_set_asn1_parameters(GOST_cipher_ctx *ctx, ASN1_TYPE *params)
{
    if (GOST_cipher_ctx_mode(ctx) == EVP_CIPH_CTR_MODE) {
        gost_grasshopper_cipher_ctx_ctr *ctr = GOST_cipher_ctx_get_cipher_data(ctx);

        /*
         * Ensure kdf_seed is non-zero before serializing. PKCS5_pbe2_set_iv_ex
         * runs us with key=NULL/enc=0 to freeze the AlgorithmIdentifier *before*
         * the encrypt-side key init regenerates the seed. Generate it here so
         * the wire UKM matches what the subsequent encrypt will use (the
         * key-bearing init in gost2015_acpkm_omac_keys now skips RAND_bytes
         * when kdf_seed is already non-zero).
         */
        if (init_zero_kdf_seed(GOST_cipher_ctx_rand_libctx(ctx),
                                   ctr->kdf_seed) != 1)
            return 0;

        /* CMS implies 256kb section_size */
        ctr->section_size = 256*1024;
        ctr->section_size_set = 1;

        return gost2015_set_asn1_params(params,
               GOST_cipher_ctx_original_iv(ctx), 8, ctr->kdf_seed);
    }
    return 0;
}

static GRASSHOPPER_INLINE int
gost_grasshopper_get_asn1_parameters(GOST_cipher_ctx *ctx, ASN1_TYPE *params)
{
    if (GOST_cipher_ctx_mode(ctx) == EVP_CIPH_CTR_MODE) {
        gost_grasshopper_cipher_ctx_ctr *ctr = GOST_cipher_ctx_get_cipher_data(ctx);

        int iv_len = 16;
        unsigned char iv[16];

        if (gost2015_get_asn1_params(params, 16, iv, 8, ctr->kdf_seed) == 0) {
            return 0;
        }

        memcpy(GOST_cipher_ctx_iv_noconst(ctx), iv, iv_len);
        memcpy((unsigned char *)GOST_cipher_ctx_original_iv(ctx), iv, iv_len);

        /* CMS implies 256kb section_size */
        ctr->section_size = 256*1024;
        ctr->section_size_set = 1;
        return 1;
    }
    return 0;
}

static int gost_grasshopper_mgm_cleanup(GOST_cipher_ctx *c)
{
    gost_mgm_ctx *mctx =
        (gost_mgm_ctx *)GOST_cipher_ctx_get_cipher_data(c);
    if (mctx == NULL)
        return 0;
    gost_grasshopper_cipher_destroy(&mctx->ks.gh_ks);
    OPENSSL_cleanse(&mctx->mgm, sizeof(mctx->mgm));
    gost_tlstree_cache_clear(&mctx->tlstree);
    if (mctx->iv != GOST_cipher_ctx_iv_noconst(c))
        OPENSSL_free(mctx->iv);
    return 1;
}

static int gost_grasshopper_mgm_ctrl(GOST_cipher_ctx *c, int type, int arg, void *ptr)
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
        /*
         * The nonce of MGM is a block (RFC 9058), and gost_mgm128_setiv()
         * takes a block of the IV: a shorter IV would be read past its end
         */
        if (arg != GRASSHOPPER_BLOCK_SIZE)
            return 0;
        mctx->ivlen = arg;
        return 1;

    case EVP_CTRL_AEAD_SET_TAG:
        buf = GOST_cipher_ctx_buf_noconst(c);
        enc = GOST_cipher_ctx_encrypting(c);
        if (arg <= 0 || arg != 16 || enc) {
            GOSTerr(GOST_F_GOST_GRASSHOPPER_MGM_CTRL,
                    GOST_R_INVALID_TAG_LENGTH);
            return 0;
        }
        memcpy(buf, ptr, arg);
        mctx->taglen = arg;
        return 1;

    case EVP_CTRL_AEAD_GET_TAG:
        buf = GOST_cipher_ctx_buf_noconst(c);
        enc = GOST_cipher_ctx_encrypting(c);
        if (arg <= 0 || arg > 16 || !enc || mctx->taglen < 0) {
            GOSTerr(GOST_F_GOST_GRASSHOPPER_MGM_CTRL,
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
             * The key changes once per several records: 2 means the key
             * installed after the previous call is still the right one.
             */
            if (gost_tlstree_grasshopper_mgm_cached(&mctx->tlstree,
                    mctx->ks.gh_ks.master_key.k.b, newkey,
                    (const unsigned char *)ptr, mctx->tlstree_mode)
                  == 1) {
                gost_grasshopper_cipher_key_enc(&mctx->ks.gh_ks, newkey);
                gost_tlstree_cache_installed(&mctx->tlstree);
            }
            OPENSSL_cleanse(newkey, sizeof(newkey));
        }
        return 1;

    default:
        return -1;
    }
}

static int gost_grasshopper_cipher_ctl(GOST_cipher_ctx *ctx, int type, int arg, void *ptr)
{
    switch (type) {
    case EVP_CTRL_RAND_KEY:{
            if (RAND_priv_bytes_ex(
                    gost_rand_libctx(GOST_cipher_ctx_rand_libctx(ctx)),
                    (unsigned char *)ptr,
                    GOST_cipher_ctx_key_length(ctx), 0) <= 0) {
                GOSTerr(GOST_F_GOST_GRASSHOPPER_CIPHER_CTL, GOST_R_RNG_ERROR);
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
    case EVP_CTRL_KEY_MESH:{
            gost_grasshopper_cipher_ctx_ctr *c =
                GOST_cipher_ctx_get_cipher_data(ctx);
            if ((c->c.type != GRASSHOPPER_CIPHER_CTRACPKM &&
                c->c.type != GRASSHOPPER_CIPHER_CTRACPKMOMAC)
                || (arg <= 0)
               || (arg % GRASSHOPPER_BLOCK_SIZE))
                return -1;
            c->section_size = arg;
            c->section_size_set = 1;
            break;
        }
    case EVP_CTRL_TLSTREE:
        {
          unsigned char newkey[32];
          int mode = GOST_cipher_ctx_mode(ctx);
          gost_grasshopper_cipher_ctx_ctr *ctr_ctx = NULL;
          gost_grasshopper_cipher_ctx *c = NULL;

          unsigned char adjusted_iv[16];
          unsigned char seq[8];
          int j, carry, decrement_arg;
          if (mode != EVP_CIPH_CTR_MODE)
              return -1;

          ctr_ctx = (gost_grasshopper_cipher_ctx_ctr *)
              GOST_cipher_ctx_get_cipher_data(ctx);
          c = &(ctr_ctx->c);

          /*
           * 'arg' parameter indicates what we should do with sequence value.
           * 
           * When function called, seq is incremented after MAC calculation.
           * In ETM mode, we use seq 'as is' in the ctrl-function (arg = 0)
           * Otherwise we have to decrease it in the implementation (arg = 1).
           */
          memcpy(seq, ptr, 8);
          decrement_arg = arg;
          if (!decrement_sequence(seq, decrement_arg))
          {
              GOSTerr(GOST_F_GOST_GRASSHOPPER_CIPHER_CTL, GOST_R_CTRL_CALL_FAILED);
              return -1;
          }

          if (gost_tlstree_grasshopper_cbc_cached(&ctr_ctx->tlstree, c->master_key.k.b, newkey,
                (const unsigned char *)seq, TLSTREE_MODE_NONE) > 0) {
            /*
             * The key changes once per many records. c->key is the key the
             * round keys were expanded from (key meshing included), so the
             * expansion is skipped only when it is the same key.
             */
            int same = CRYPTO_memcmp(c->key.k.b, newkey, sizeof(newkey)) == 0;

            memset(adjusted_iv, 0, 16);
            memcpy(adjusted_iv, GOST_cipher_ctx_original_iv(ctx), 8);
            for(j=7,carry=0; j>=0; j--)
            {
              int adj_byte = adjusted_iv[j]+seq[j]+carry;
              carry = (adj_byte > 255) ? 1 : 0;
              adjusted_iv[j] = adj_byte & 0xFF;
            }
            GOST_cipher_ctx_set_num(ctx, 0);
            memcpy(GOST_cipher_ctx_iv_noconst(ctx), adjusted_iv, 16);

            if (!same)
                gost_grasshopper_cipher_key(c, newkey);
            OPENSSL_cleanse(newkey, sizeof(newkey));
            return 1;
          }
        }
        return -1;
#if 0
    case EVP_CTRL_AEAD_GET_TAG:
    case EVP_CTRL_AEAD_SET_TAG:
        {
            int taglen = arg;
            unsigned char *tag = ptr;

            gost_grasshopper_cipher_ctx *c = GOST_cipher_ctx_get_cipher_data(ctx);
            if (c->c.type != GRASSHOPPER_CIPHER_MGM)
                return -1;

            if (taglen > KUZNYECHIK_MAC_MAX_SIZE) {
                CRYPTOCOMerr(CRYPTOCOM_F_GOST_GRASSHOPPER_CIPHER_CTL,
                        CRYPTOCOM_R_INVALID_TAG_LENGTH);
                return -1;
            }

            if (type == EVP_CTRL_AEAD_GET_TAG)
                memcpy(tag, c->final_tag, taglen);
            else
                memcpy(c->final_tag, tag, taglen);

            return 1;
        }
#endif
    /*
     * AEAD ctrl trio for *-ctr-acpkm-omac, used by stock OpenSSL's
     * crypto/pkcs12/p12_decr.c when EVP_CIPH_FLAG_CIPHER_WITH_MAC is
     * set. Lets PKCS12_pbe_crypt_ex split off / reattach the trailing
     * OMAC tag without bag-format-specific helpers.
     */
    case EVP_CTRL_AEAD_TLS1_AAD: {
        gost_grasshopper_cipher_ctx_ctr *c = GOST_cipher_ctx_get_cipher_data(ctx);
        if (c->c.type != GRASSHOPPER_CIPHER_CTRACPKMOMAC
            || arg != 0 || ptr == NULL)
            return -1;
        *(int *)ptr = KUZNYECHIK_MAC_MAX_SIZE;
        return 1;
    }
    case EVP_CTRL_AEAD_SET_TAG: {
        gost_grasshopper_cipher_ctx_ctr *c = GOST_cipher_ctx_get_cipher_data(ctx);
        if (c->c.type != GRASSHOPPER_CIPHER_CTRACPKMOMAC
            || arg <= 0 || arg > KUZNYECHIK_MAC_MAX_SIZE
            || ptr == NULL || GOST_cipher_ctx_encrypting(ctx))
            return 0;
        memcpy(c->tag, ptr, arg);
        return 1;
    }
    case EVP_CTRL_AEAD_GET_TAG: {
        gost_grasshopper_cipher_ctx_ctr *c = GOST_cipher_ctx_get_cipher_data(ctx);
        if (c->c.type != GRASSHOPPER_CIPHER_CTRACPKMOMAC
            || arg <= 0 || arg > KUZNYECHIK_MAC_MAX_SIZE
            || ptr == NULL || !GOST_cipher_ctx_encrypting(ctx))
            return 0;
        memcpy(ptr, c->tag, arg);
        return 1;
    }
    case EVP_CTRL_PROCESS_UNPROTECTED:
    {
      STACK_OF(X509_ATTRIBUTE) *x = ptr;
      gost_grasshopper_cipher_ctx_ctr *c = GOST_cipher_ctx_get_cipher_data(ctx);

      if (c->c.type != GRASSHOPPER_CIPHER_CTRACPKMOMAC)
        return -1;

      return gost2015_process_unprotected_attributes(x, arg, KUZNYECHIK_MAC_MAX_SIZE, c->tag);
    }
    case EVP_CTRL_COPY: {
        gost_grasshopper_cipher_ctx_ctr *in_cctx = GOST_cipher_ctx_get_cipher_data(ctx);

        if (in_cctx->c.type != GRASSHOPPER_CIPHER_CTRACPKMOMAC)
            return -1;

        /* the MAC state is in the cipher data, which is already copied */
        return 1;
    }
    default:
        GOSTerr(GOST_F_GOST_GRASSHOPPER_CIPHER_CTL,
                GOST_R_UNSUPPORTED_CIPHER_CTL_COMMAND);
        return -1;
    }
    return 1;
}
/* vim: set expandtab cinoptions=\:0,l1,t0,g0,(0 sw=4 : */
