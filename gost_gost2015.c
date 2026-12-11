/*
 * Copyright (c) 2020 Dmitry Belyavskiy <beldmit@gmail.com>
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */
#include "gost_lcl.h"
#include "gost_gost2015.h"
#include "gost_grasshopper_defines.h"
#include "gost_grasshopper_math.h"
#include "gost_mgm_gf.h"
#include "gost_tls12_additional.h"
#include "e_gost_err.h"
#include <string.h>
#include <openssl/err.h>
#include <openssl/rand.h>

/* K1 or K2 from L: shift left by one bit, add R if the top bit was set */
static void gost2015_omac_subkey(unsigned char *k, const unsigned char *l,
                                 unsigned int bl)
{
    unsigned int i;
    unsigned char carry = l[0] >> 7;

    for (i = 0; i < bl - 1; i++)
        k[i] = (unsigned char)((l[i] << 1) | (l[i + 1] >> 7));
    k[bl - 1] = (unsigned char)(l[bl - 1] << 1);
    /* R is 0x87 for 128-bit blocks and 0x1B for 64-bit ones, in constant time */
    k[bl - 1] ^= (unsigned char)((0 - carry) & (bl == 16 ? 0x87 : 0x1B));
}

void gost2015_omac_init(gost2015_omac *m, unsigned int bl,
                        gost2015_omac_block_f block, const void *key)
{
    unsigned char l[16];

    memset(m, 0, sizeof(*m));
    memset(l, 0, sizeof(l));
    block(key, l, l);
    gost2015_omac_subkey(m->k1, l, bl);
    gost2015_omac_subkey(m->k2, m->k1, bl);
    OPENSSL_cleanse(l, sizeof(l));
    m->bl = bl;
}

/* A new message with the same key */
void gost2015_omac_restart(gost2015_omac *m)
{
    OPENSSL_cleanse(m->c, sizeof(m->c));
    OPENSSL_cleanse(m->last, sizeof(m->last));
    m->nlast = 0;
}

void gost2015_omac_update(gost2015_omac *m, gost2015_omac_block_f block,
                          const void *key, const unsigned char *in, size_t len)
{
    unsigned int i, n;

    while (len > 0) {
        /* a full last block is processed only when more data follows */
        if (m->nlast == m->bl) {
            for (i = 0; i < m->bl; i++)
                m->c[i] ^= m->last[i];
            block(key, m->c, m->c);
            m->nlast = 0;
        }
        n = m->bl - m->nlast;
        if (n > len)
            n = (unsigned int)len;
        memcpy(m->last + m->nlast, in, n);
        m->nlast += n;
        in += n;
        len -= n;
    }
}

/* The MAC of the data so far (a whole block); the state is not changed */
void gost2015_omac_final(const gost2015_omac *m, gost2015_omac_block_f block,
                         const void *key, unsigned char *mac)
{
    unsigned char x[16];
    unsigned int i;

    if (m->nlast == m->bl) {
        for (i = 0; i < m->bl; i++)
            x[i] = m->c[i] ^ m->last[i] ^ m->k1[i];
    } else {
        for (i = 0; i < m->bl; i++)
            x[i] = m->c[i] ^ m->k2[i]
                ^ (i < m->nlast ? m->last[i] : i == m->nlast ? 0x80 : 0);
    }
    block(key, x, mac);
    OPENSSL_cleanse(x, sizeof(x));
}

void gost2015_omac_clear(gost2015_omac *m)
{
    OPENSSL_cleanse(m, sizeof(*m));
}

int gost2015_final_call(GOST_cipher_ctx *ctx, const unsigned char *mac,
    size_t mac_size, unsigned char *encrypted_mac,
    int (*do_cipher) (GOST_cipher_ctx *ctx,
    unsigned char *out,
    const unsigned char *in,
    size_t inl))
{
    if (GOST_cipher_ctx_encrypting(ctx)) {
        if (do_cipher(ctx, encrypted_mac, mac, mac_size) <= 0) {
            return -1;
        }
    } else {
        unsigned char expected_mac[KUZNYECHIK_MAC_MAX_SIZE];
        int ok;

        memset(expected_mac, 0, KUZNYECHIK_MAC_MAX_SIZE);
        if (do_cipher(ctx, expected_mac, encrypted_mac, mac_size) <= 0) {
            return -1;
        }

        ok = CRYPTO_memcmp(expected_mac, mac, mac_size) == 0;
        OPENSSL_cleanse(expected_mac, sizeof(expected_mac));
        if (!ok) {
            GOSTerr(0, GOST_R_BAD_MAC);
            return -1;
        }
    }
    return 0;
}

/*
 * UKM = iv|kdf_seed
 * */
#define MAX_GOST2015_UKM_SIZE 16
#define KDF_SEED_SIZE 8
int gost2015_get_asn1_params(const ASN1_TYPE *params, size_t ukm_size,
    unsigned char *iv, size_t ukm_offset, unsigned char *kdf_seed)
{
    int iv_len = 16;
    GOST2015_CIPHER_PARAMS *gcp = NULL;

    const unsigned char *p = NULL;

    memset(iv, 0, iv_len);

    /* Проверяем тип params */
    if (ASN1_TYPE_get(params) != V_ASN1_SEQUENCE) {
        GOSTerr(GOST_F_GOST2015_GET_ASN1_PARAMS, GOST_R_INVALID_CIPHER_PARAMS);
        return 0;
    }

    p = ASN1_STRING_get0_data(params->value.sequence);
    /* Извлекаем структуру параметров */
    gcp = d2i_GOST2015_CIPHER_PARAMS(NULL, &p, ASN1_STRING_length(params->value.sequence));
    if (gcp == NULL) {
        GOSTerr(GOST_F_GOST2015_GET_ASN1_PARAMS, GOST_R_INVALID_CIPHER_PARAMS);
        return 0;
    }

    /* Проверяем длину синхропосылки */
    if (ASN1_STRING_length(gcp->ukm) != (int)ukm_size) {
        GOSTerr(GOST_F_GOST2015_GET_ASN1_PARAMS, GOST_R_INVALID_CIPHER_PARAMS);
        GOST2015_CIPHER_PARAMS_free(gcp);
        return 0;
    }

    memcpy(iv, ASN1_STRING_get0_data(gcp->ukm), ukm_offset);
    memcpy(kdf_seed, ASN1_STRING_get0_data(gcp->ukm)+ukm_offset, KDF_SEED_SIZE);

    GOST2015_CIPHER_PARAMS_free(gcp);
    return 1;
}

int gost2015_set_asn1_params(ASN1_TYPE *params,
    const unsigned char *iv, size_t iv_size, const unsigned char *kdf_seed)
{
    GOST2015_CIPHER_PARAMS *gcp = GOST2015_CIPHER_PARAMS_new();
    int ret = 0, len = 0;

    ASN1_OCTET_STRING *os = NULL;
    unsigned char ukm_buf[MAX_GOST2015_UKM_SIZE];
    unsigned char *buf = NULL;

    if (gcp == NULL) {
        GOSTerr(GOST_F_GOST2015_SET_ASN1_PARAMS, ERR_R_MALLOC_FAILURE);
        return 0;
    }

    memcpy(ukm_buf, iv, iv_size);
    memcpy(ukm_buf+iv_size, kdf_seed, KDF_SEED_SIZE);

    if (ASN1_STRING_set(gcp->ukm, ukm_buf, iv_size + KDF_SEED_SIZE) == 0) {
        GOSTerr(GOST_F_GOST2015_SET_ASN1_PARAMS, ERR_R_MALLOC_FAILURE);
        goto end;
    }

    len = i2d_GOST2015_CIPHER_PARAMS(gcp, &buf);

    if (len <= 0
       || (os = ASN1_OCTET_STRING_new()) == NULL
       || ASN1_OCTET_STRING_set(os, buf, len) == 0) {
        goto end;
  }

    ASN1_TYPE_set(params, V_ASN1_SEQUENCE, os);
    ret = 1;

end:
    OPENSSL_free(buf);
    if (ret <= 0 && os)
        ASN1_OCTET_STRING_free(os);

    GOST2015_CIPHER_PARAMS_free(gcp);
    return ret;
}

int gost2015_process_unprotected_attributes(
    STACK_OF(X509_ATTRIBUTE) *attrs,
    int encryption, size_t mac_len, unsigned char *final_tag)
{
    ASN1_OBJECT *oid = OBJ_txt2obj(OID_GOST_CMS_MAC, 1);
    int ret = -1;

    if (oid == NULL)
        return -1;

    if (encryption == 0) /*Decrypting*/ {
        const ASN1_OCTET_STRING *osExpectedMac = X509at_get0_data_by_OBJ(attrs,
            oid, -3, V_ASN1_OCTET_STRING);

        if (osExpectedMac != NULL
            && ASN1_STRING_length(osExpectedMac) == (int)mac_len) {
            memcpy(final_tag, ASN1_STRING_get0_data(osExpectedMac),
                   mac_len);
            ret = 1;
        }
    } else {
        if (attrs != NULL
            && X509at_add1_attr_by_OBJ(&attrs, oid, V_ASN1_OCTET_STRING,
                                       final_tag, mac_len) != NULL)
            ret = 1;
    }
    ASN1_OBJECT_free(oid);
    return ret;
}

int gost2015_acpkm_omac_keys(int enc, const unsigned char *inkey,
                             unsigned char *kdf_seed, unsigned char *keys)
{
    /*
     * Lazy kdf_seed init for the encrypt path: only generate a fresh
     * random seed when the caller's slot is still all-zero. Callers
     * that have already populated kdf_seed (e.g. via PBES2's
     * AlgorithmIdentifier round-trip — the no-key cipher init in
     * PKCS5_pbe2_set_iv_ex emits the seed via the cipher's
     * set_asn1_parameters callback before the key-bearing init
     * lands here) keep their value. Without this, encrypt would
     * regenerate kdf_seed *after* the on-wire AlgorithmIdentifier
     * was frozen, making decrypt derive different keys → OMAC
     * mismatch on PKCS#12 round-trip.
     */
    if (enc) {
        if (init_zero_kdf_seed(kdf_seed) != 1)
            return 0;
    }

    if (gost_kdftree2012_256(keys, 64, inkey, 32,
       (const unsigned char *)"kdf tree", 8, kdf_seed, 8, 1) <= 0) {
        OPENSSL_cleanse(keys, 64);
        return 0;
    }
    return 1;
}

int init_zero_kdf_seed(unsigned char *kdf_seed)
{
    int is_zero_kdfseed = 1, i;
    for (i = 0; i < 8; i++) {
        if (kdf_seed[i] != 0)
            is_zero_kdfseed = 0;
    }

    return is_zero_kdfseed ? RAND_bytes(kdf_seed, 8) : 1;
}

void gost_mgm128_init(mgm128_context *ctx, void *key, block128_f block,
                      mgm_blocks_f blocks, mul128_f mul_gf, int blen)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->block = block;
    ctx->blocks = blocks;
    ctx->mul_gf = mul_gf;
    ctx->key = key;
    ctx->blocklen = blen;

    /* some precalculations place here
     *
     */
}

int gost_mgm128_setiv(mgm128_context *ctx, const unsigned char *iv,
                         size_t len)
{
    ctx->len.u[0] = 0;          /* AAD length */
    ctx->len.u[1] = 0;          /* message length */
    ctx->ares = 0;
    ctx->mres = 0;

    ctx->ACi.u[0] = 0;
    ctx->ACi.u[1] = 0;
    ctx->sum.u[0] = 0;
    ctx->sum.u[1] = 0;

    memcpy(ctx->nonce.c, iv, ctx->blocklen);
    ctx->nonce.c[0] &= 0x7f;    /* IV - random vector, but 1st bit should be 0 */
    return 1;
}

/*
 * Full blocks are processed in chunks. Counters Y_i and Z_i of a chunk are
 * encrypted by one multi-block call (SIMD ciphers process them in
 * parallel), then products H_i (x) C_i of the chunk are summed with one
 * reduction.
 */
#define MGM_CHUNK_BYTES 1024

static uint64_t mgm_load_be(const unsigned char *p, int len)
{
    uint64_t v = 0;
    int i;

    for (i = 0; i < len; i++)
        v = (v << 8) | p[i];
    return v;
}

static void mgm_store_be64(unsigned char *p, uint64_t v)
{
    p[0] = (unsigned char)(v >> 56);
    p[1] = (unsigned char)(v >> 48);
    p[2] = (unsigned char)(v >> 40);
    p[3] = (unsigned char)(v >> 32);
    p[4] = (unsigned char)(v >> 24);
    p[5] = (unsigned char)(v >> 16);
    p[6] = (unsigned char)(v >> 8);
    p[7] = (unsigned char)v;
}

static void mgm_store_be32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

/*
 * Counter values for blocks, the half at offset off is incremented
 * modulo 2^(bl * 4), the other half is copied.
 */
static void mgm_counters(unsigned char *buf, unsigned char *ctr, int bl,
                         int off, size_t blocks)
{
    int fix = bl / 2 - off;
    uint64_t c = mgm_load_be(ctr + off, bl / 2);
    size_t i;

    if (bl == 16) {
        for (i = 0; i < blocks; i++, c++, buf += 16) {
            memcpy(buf + fix, ctr + fix, 8);
            mgm_store_be64(buf + off, c);
        }
        mgm_store_be64(ctr + off, c);
    } else {
        for (i = 0; i < blocks; i++, c++, buf += 8) {
            memcpy(buf + fix, ctr + fix, 4);
            mgm_store_be32(buf + off, (uint32_t)c);
        }
        mgm_store_be32(ctr + off, (uint32_t)c);
    }
}

static void mgm_encrypt_blocks(mgm128_context *ctx, unsigned char *buf,
                               size_t blocks)
{
    size_t i;

    if (ctx->blocks != NULL) {
        ctx->blocks(buf, buf, blocks, ctx->key);
        return;
    }
    for (i = 0; i < blocks; i++)
        (*ctx->block) (buf + i * ctx->blocklen, buf + i * ctx->blocklen,
                       ctx->key);
}

static void mgm_xor(unsigned char *out, const unsigned char *in,
                    const unsigned char *gamma, size_t len)
{
    size_t i;

    for (i = 0; i + 8 <= len; i += 8) {
        uint64_t a, b;

        memcpy(&a, in + i, 8);
        memcpy(&b, gamma + i, 8);
        a ^= b;
        memcpy(out + i, &a, 8);
    }
    for (; i < len; i++)
        out[i] = in[i] ^ gamma[i];
}

static void mgm_bulk_aad(mgm128_context *ctx, const unsigned char *aad,
                         size_t blocks)
{
    unsigned char buf[2 * MGM_CHUNK_BYTES];
    int bl = ctx->blocklen;
    size_t chunk = 2 * MGM_CHUNK_BYTES / bl, used = 0;

    while (blocks) {
        size_t n = blocks < chunk ? blocks : chunk;

        mgm_counters(buf, ctx->Zi.c, bl, 0, n);             // Z_i
        mgm_encrypt_blocks(ctx, buf, n);                    // H_i = E_K(Z_i)
        gost_mgm_gf_sum(bl, ctx->sum.c, buf, aad, n);       // sum of H_i (x) A_i
        if (n * bl > used)
            used = n * bl;
        aad += n * bl;
        blocks -= n;
    }
    OPENSSL_cleanse(buf, used);
}

static void mgm_bulk_crypt(mgm128_context *ctx, const unsigned char *in,
                           unsigned char *out, size_t blocks, int enc)
{
    unsigned char buf[2 * MGM_CHUNK_BYTES];
    int bl = ctx->blocklen;
    size_t chunk = MGM_CHUNK_BYTES / bl, used = 0;

    while (blocks) {
        size_t n = blocks < chunk ? blocks : chunk;
        size_t len = n * bl;
        unsigned char *h = buf + len;

        mgm_counters(buf, ctx->Yi.c, bl, bl / 2, n);        // Y_i
        mgm_counters(h, ctx->Zi.c, bl, 0, n);               // Z_i
        mgm_encrypt_blocks(ctx, buf, 2 * n);                // E_K(Y_i), H_i = E_K(Z_i)
        if (!enc)
            gost_mgm_gf_sum(bl, ctx->sum.c, h, in, n);      // sum of H_i (x) C_i
        mgm_xor(out, in, buf, len);                         // C_i = P_i (xor) E_K(Y_i)
        if (enc)
            gost_mgm_gf_sum(bl, ctx->sum.c, h, out, n);
        if (2 * len > used)
            used = 2 * len;
        in += len;
        out += len;
        blocks -= n;
    }
    OPENSSL_cleanse(buf, used);
}

int gost_mgm128_aad(mgm128_context *ctx, const unsigned char *aad,
                      size_t len)
{
    size_t i;
    unsigned int n;
    uint64_t alen = ctx->len.u[0];
    block128_f block = ctx->block;
    mul128_f mul_gf = ctx->mul_gf;
    void *key = ctx->key;
    int bl = ctx->blocklen;

    if (ctx->len.u[1]) {
        GOSTerr(GOST_F_GOST_MGM128_AAD,
                GOST_R_BAD_ORDER);
        return -2;
    }

    if (alen == 0) {
        ctx->nonce.c[0] |= 0x80;
        (*block) (ctx->nonce.c, ctx->Zi.c, key);    // Z_1 = E_K(1 || nonce)
    }

    alen += len;
    if (alen > ((ossl_uintmax_t)(1) << (bl * 4 - 3)) ||      // < 2^(n/2)  (len stores in bytes)
        (sizeof(len) == 8 && alen < len)) {
            GOSTerr(GOST_F_GOST_MGM128_AAD,
                    GOST_R_DATA_TOO_LARGE);
            return -1;
        }
    ctx->len.u[0] = alen;

    n = ctx->ares;
    if (n) {
        /* Finalize partial_data */
        while (n && len) {
            ctx->ACi.c[n] = *(aad++);
            --len;
            n = (n + 1) % bl;
        }
        if (n == 0) {
            (*block) (ctx->Zi.c, ctx->Hi.c, key);                   // H_i = E_K(Z_i)
            mul_gf(ctx->mul.u, ctx->Hi.u, ctx->ACi.u);              // H_i (x) A_i
            grasshopper_plus128((grasshopper_w128_t*)ctx->sum.u,    // acc XOR
              (grasshopper_w128_t*)ctx->sum.u, (grasshopper_w128_t*)ctx->mul.u);
            inc_counter(ctx->Zi.c, bl / 2);                              // Z_{i+1} = incr_l(Z_i)
        } else {
            ctx->ares = n;
            return 0;
        }
    }
    if (len >= (size_t)bl) {
        size_t blocks = len / bl;

        mgm_bulk_aad(ctx, aad, blocks);
        aad += blocks * bl;
        len -= blocks * bl;
    }
    if (len) {
        n = (unsigned int)len;
        for (i = 0; i < len; ++i)
            ctx->ACi.c[i] = aad[i];
    }

    ctx->ares = n;
    return 0;
}

int gost_mgm128_encrypt(mgm128_context *ctx, const unsigned char *in,
                          unsigned char *out, size_t len)
{
    size_t i;
    unsigned int n, mres;
    uint64_t alen = ctx->len.u[0];
    uint64_t mlen = ctx->len.u[1];
    block128_f block = ctx->block;
    mul128_f mul_gf = ctx->mul_gf;
    void *key = ctx->key;
    int bl = ctx->blocklen;

    if (mlen == 0) {
        if (alen == 0) {
            ctx->nonce.c[0] |= 0x80;
            (*block) (ctx->nonce.c, ctx->Zi.c, key);    // Z_1 = E_K(1 || nonce)
        }
        ctx->nonce.c[0] &= 0x7f;
        (*block) (ctx->nonce.c, ctx->Yi.c, key);    // Y_1 = E_K(0 || nonce)
    }

    mlen += len;

    if (mlen > ((ossl_uintmax_t)(1) << (bl * 4 - 3)) ||     // < 2^(n/2)  (len stores in bytes)
        (sizeof(len) == 8 && mlen < len) ||
        (mlen + alen) > ((ossl_uintmax_t)(1) << (bl * 4 - 3))) {
            GOSTerr(GOST_F_GOST_MGM128_ENCRYPT,
                    GOST_R_DATA_TOO_LARGE);
            return -1;
        }
    ctx->len.u[1] = mlen;

    mres = ctx->mres;

    if (ctx->ares) {
        /* First call to encrypt finalizes AAD */
        memset(ctx->ACi.c + ctx->ares, 0, bl - ctx->ares);
        (*block) (ctx->Zi.c, ctx->Hi.c, key);                   // H_i = E_K(Z_i)
        mul_gf(ctx->mul.u, ctx->Hi.u, ctx->ACi.u);              // H_i (x) A_i
        grasshopper_plus128((grasshopper_w128_t*)ctx->sum.u,    // acc XOR
            (grasshopper_w128_t*)ctx->sum.u, (grasshopper_w128_t*)ctx->mul.u);
        inc_counter(ctx->Zi.c, bl / 2);                         // Z_{i+1} = incr_l(Z_i)

        ctx->ares = 0;
    }

    n = mres % bl;
    for (i = 0; i < len; ++i) {
        if (n == 0 && len - i >= (size_t)bl) {
            size_t blocks = (len - i) / bl;

            mgm_bulk_crypt(ctx, in + i, out + i, blocks, 1);
            i += blocks * bl;
            if (i == len)
                break;
        }
        if (n == 0) {
            (*block) (ctx->Yi.c, ctx->EKi.c, key);          // E_K(Y_i)
            inc_counter(ctx->Yi.c + bl / 2, bl / 2);        // Y_i = incr_r(Y_{i-1})
        }
        ctx->ACi.c[n] = out[i] = in[i] ^ ctx->EKi.c[n];     // C_i = P_i (xor) E_K(Y_i)
        mres = n = (n + 1) % bl;
        if (n == 0) {
            (*block) (ctx->Zi.c, ctx->Hi.c, key);                   // H_i = E_K(Z_i)
            mul_gf(ctx->mul.u, ctx->Hi.u, ctx->ACi.u);              // H_i (x) C_i
            grasshopper_plus128((grasshopper_w128_t*)ctx->sum.u,    // acc XOR
                (grasshopper_w128_t*)ctx->sum.u, (grasshopper_w128_t*)ctx->mul.u);
            inc_counter(ctx->Zi.c, bl / 2);                         // Z_{i+1} = incr_l(Z_i)
        }
    }

    ctx->mres = mres;
    return 0;
}

int gost_mgm128_decrypt(mgm128_context *ctx, const unsigned char *in,
                          unsigned char *out, size_t len)
{
    size_t i;
    unsigned int n, mres;
    uint64_t alen = ctx->len.u[0];
    uint64_t mlen = ctx->len.u[1];
    block128_f block = ctx->block;
    mul128_f mul_gf = ctx->mul_gf;
    void *key = ctx->key;
    int bl = ctx->blocklen;

    if (mlen == 0) {
        if (alen == 0) {
            ctx->nonce.c[0] |= 0x80;
            (*block) (ctx->nonce.c, ctx->Zi.c, key);    // Z_1 = E_K(1 || nonce)
        }
        ctx->nonce.c[0] &= 0x7f;
        (*block) (ctx->nonce.c, ctx->Yi.c, key);  // Y_1 = E_K(0 || nonce)
    }

    mlen += len;
    if (mlen > ((ossl_uintmax_t)(1) << (bl * 4 - 3)) ||     // < 2^(n/2)  (len stores in bytes)
        (sizeof(len) == 8 && mlen < len) ||
        (mlen + alen) > ((ossl_uintmax_t)(1) << (bl * 4 - 3))) {
            GOSTerr(GOST_F_GOST_MGM128_DECRYPT,
                    GOST_R_DATA_TOO_LARGE);
            return -1;
        }
    ctx->len.u[1] = mlen;

    mres = ctx->mres;

    if (ctx->ares) {
        /* First call to encrypt finalizes AAD */
        memset(ctx->ACi.c + ctx->ares, 0, bl - ctx->ares);
        (*block) (ctx->Zi.c, ctx->Hi.c, key);                   // H_i = E_K(Z_i)
        mul_gf(ctx->mul.u, ctx->Hi.u, ctx->ACi.u);              // H_i (x) A_i
        grasshopper_plus128((grasshopper_w128_t*)ctx->sum.u,    // acc XOR
            (grasshopper_w128_t*)ctx->sum.u, (grasshopper_w128_t*)ctx->mul.u);
        inc_counter(ctx->Zi.c, bl / 2);                         // Z_{i+1} = incr_l(Z_i)

        ctx->ares = 0;
    }

    n = mres % bl;
    for (i = 0; i < len; ++i) {
        uint8_t c;
        if (n == 0 && len - i >= (size_t)bl) {
            size_t blocks = (len - i) / bl;

            mgm_bulk_crypt(ctx, in + i, out + i, blocks, 0);
            i += blocks * bl;
            if (i == len)
                break;
        }
        if (n == 0) {
            (*block) (ctx->Yi.c, ctx->EKi.c, key);      // E_K(Y_i)
            inc_counter(ctx->Yi.c + bl / 2, bl / 2);    // Y_i = incr_r(Y_{i-1})
        }
        ctx->ACi.c[n] = c = in[i];
        out[i] = c ^ ctx->EKi.c[n];             // P_i = C_i (xor) E_K(Y_i)
        mres = n = (n + 1) % bl;
        if (n == 0) {
            (*block) (ctx->Zi.c, ctx->Hi.c, key);                   // H_i = E_K(Z_i)
            mul_gf(ctx->mul.u, ctx->Hi.u, ctx->ACi.u);              // H_i (x) C_i
            grasshopper_plus128((grasshopper_w128_t*)ctx->sum.u,    // acc XOR
                (grasshopper_w128_t*)ctx->sum.u, (grasshopper_w128_t*)ctx->mul.u);
            inc_counter(ctx->Zi.c, bl / 2);                         // Z_{i+1} = incr_l(Z_i)
        }
    }

    ctx->mres = mres;
    return 0;
}

int gost_mgm128_finish(mgm128_context *ctx, const unsigned char *tag,
                         size_t len)
{
    uint64_t alen = ctx->len.u[0] << 3;
    uint64_t clen = ctx->len.u[1] << 3;
    block128_f block = ctx->block;
    mul128_f mul_gf = ctx->mul_gf;
    void *key = ctx->key;
    int bl = ctx->blocklen;

    if (ctx->mres || ctx->ares) {
        /* First call to encrypt finalizes AAD/ENC */
        memset(ctx->ACi.c + ctx->ares + ctx->mres, 0, bl - (ctx->ares + ctx->mres));
        (*block) (ctx->Zi.c, ctx->Hi.c, key);                   // H_i = E_K(Z_i)
        mul_gf(ctx->mul.u, ctx->Hi.u, ctx->ACi.u);              // H_i (x) [A_i or C_i]
        grasshopper_plus128((grasshopper_w128_t*)ctx->sum.u,    // acc XOR
            (grasshopper_w128_t*)ctx->sum.u, (grasshopper_w128_t*)ctx->mul.u);
        inc_counter(ctx->Zi.c, bl / 2);                         // Z_{i+1} = incr_l(Z_i)
    }

#ifdef L_ENDIAN
    alen = BSWAP64(alen);
    clen = BSWAP64(clen);
#endif
    if (bl == 16) {
        ctx->len.u[0] = alen;
        ctx->len.u[1] = clen;
    } else {
#ifdef L_ENDIAN
        ctx->len.u[0] = (alen >> 32) | clen;
#else
        ctx->len.u[0] = (alen << 32) | clen;
#endif
        ctx->len.u[1] = 0;
    }

    (*block) (ctx->Zi.c, ctx->Hi.c, key);                   // H_i = E_K(Z_i)
    mul_gf(ctx->mul.u, ctx->Hi.u, ctx->len.u);              // H_i (x) (len(A) || len(C))
    grasshopper_plus128((grasshopper_w128_t*)ctx->sum.u,    // acc XOR
            (grasshopper_w128_t*)ctx->sum.u, (grasshopper_w128_t*)ctx->mul.u);
    (*block) (ctx->sum.c, ctx->tag.c, key);                 // E_K(sum)

    if (tag && len <= sizeof(ctx->tag))
        return CRYPTO_memcmp(ctx->tag.c, tag, len);         // MSB_S(E_K(sum))
    else
        return -1;
}

void gost_mgm128_tag(mgm128_context *ctx, unsigned char *tag, size_t len)
{
    gost_mgm128_finish(ctx, NULL, 0);
    memcpy(tag, ctx->tag.c,
           len <= sizeof(ctx->tag.c) ? len : sizeof(ctx->tag.c));
}
