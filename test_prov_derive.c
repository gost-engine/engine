/*
 * Test the key exchange of the provider: ECDHE, VKO and KEG through
 * EVP_PKEY_derive(). The control examples are in test/07-standards.t.
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */

#include <stdio.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        OpenSSLDie(__FILE__, __LINE__, #e); \
    }

static unsigned char ukm[33] = {
    0x1d, 0x80, 0x60, 0x3c, 0x85, 0x44, 0xc7, 0x27,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x31
};

static EVP_PKEY *generate(const char *algo, const char *paramset)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algo, NULL);
    EVP_PKEY *pkey = NULL;

    T(ctx);
    T(EVP_PKEY_keygen_init(ctx) > 0);
    T(EVP_PKEY_CTX_ctrl_str(ctx, "paramset", paramset) > 0);
    T(EVP_PKEY_keygen(ctx, &pkey) > 0);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/* ukm_len is 0 for no UKM, vko is -1 for no such parameter */
static int set_params(EVP_PKEY_CTX *ctx, size_t ukm_len, int vko)
{
    OSSL_PARAM params[3], *p = params;

    if (ukm_len != 0)
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM,
                                                 ukm, ukm_len);
    if (vko != -1)
        *p++ = OSSL_PARAM_construct_int("vko", &vko);
    *p = OSSL_PARAM_construct_end();
    return EVP_PKEY_CTX_set_params(ctx, params);
}

static EVP_PKEY_CTX *new_ctx(EVP_PKEY *key, EVP_PKEY *peer)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);

    T(ctx);
    T(EVP_PKEY_derive_init(ctx) > 0);
    T(EVP_PKEY_derive_set_peer(ctx, peer) > 0);
    return ctx;
}

static void derive(EVP_PKEY_CTX *ctx, unsigned char *out, size_t expected_len)
{
    size_t len = 0;

    T(EVP_PKEY_derive(ctx, NULL, &len) > 0);
    T(len == expected_len);
    /* a short buffer is an error and is not written to */
    memset(out, 0xa5, 65);
    len = expected_len - 1;
    T(EVP_PKEY_derive(ctx, out, &len) <= 0);
    T(out[0] == 0xa5 && memcmp(out, out + 1, 64) == 0);
    len = expected_len;
    T(EVP_PKEY_derive(ctx, out, &len) > 0);
    T(len == expected_len);
    T(out[expected_len] == 0xa5);
    ERR_clear_error();
}

static void test_mode(EVP_PKEY *a, EVP_PKEY *b, size_t ukm_len, int vko,
                      size_t expected_len, unsigned char out[65])
{
    EVP_PKEY_CTX *ctx_a = new_ctx(a, b), *ctx_b = new_ctx(b, a), *dup;
    unsigned char out_b[65], out_dup[65];

    if (ukm_len != 0 || vko != -1) {
        T(set_params(ctx_a, ukm_len, vko) > 0);
        T(set_params(ctx_b, ukm_len, vko) > 0);
    }
    T(dup = EVP_PKEY_CTX_dup(ctx_a));
    derive(ctx_a, out, expected_len);
    EVP_PKEY_CTX_free(ctx_a);
    derive(ctx_b, out_b, expected_len);
    derive(dup, out_dup, expected_len);
    T(memcmp(out, out_b, expected_len) == 0);
    T(memcmp(out, out_dup, expected_len) == 0);
    EVP_PKEY_CTX_free(ctx_b);
    EVP_PKEY_CTX_free(dup);
}

static void test_derive_fails(EVP_PKEY *a, EVP_PKEY *b, size_t ukm_len, int vko)
{
    EVP_PKEY_CTX *ctx = new_ctx(a, b);
    unsigned char out[64];
    size_t len = sizeof(out);

    T(set_params(ctx, ukm_len, vko) > 0);
    T(EVP_PKEY_derive(ctx, NULL, &len) <= 0);
    len = sizeof(out);
    T(EVP_PKEY_derive(ctx, out, &len) <= 0);
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
}

static void test_key(const char *algo, const char *paramset)
{
    EVP_PKEY *a = generate(algo, paramset), *b = generate(algo, paramset);
    int is_2001 = strcmp(algo, "gost2001") == 0;
    size_t size = strcmp(algo, "gost2012_512") == 0 ? 64 : 32;
    unsigned char ecdhe[65], vko[65], out[65];
    EVP_PKEY_CTX *ctx;

    printf("%s %s: ", algo, paramset);
    test_mode(a, b, 0, -1, size, ecdhe);
    test_mode(a, b, 0, 0, size, out);
    T(memcmp(out, ecdhe, size) == 0);

    test_mode(a, b, 8, 256, 32, vko);
    T(memcmp(vko, ecdhe, 32) != 0);
    test_mode(a, b, 8, 512, 64, out);
    test_mode(a, b, 16, 256, 32, out);
    T(memcmp(out, vko, 32) != 0);
    /* without "vko" the hash is the one of the key, but 256 bits long */
    test_mode(a, b, 8, -1, 32, out);
    T((memcmp(out, vko, 32) == 0) == !is_2001);
    test_mode(a, b, 8, 0, 32, out);
    T((memcmp(out, vko, 32) == 0) == !is_2001);

    /* KEG is defined for the keys of 2012 */
    if (is_2001)
        test_derive_fails(a, b, 32, -1);
    else
        test_mode(a, b, 32, -1, 64, out);

    test_derive_fails(a, b, 16, -1);    /* neither VKO nor KEG */
    test_derive_fails(a, b, 0, 256);    /* no UKM */

    ctx = new_ctx(a, b);
    T(set_params(ctx, 33, -1) <= 0);
    T(set_params(ctx, 8, 128) <= 0);
    /* the parameters do not outlive the initialization */
    T(set_params(ctx, 8, 512) > 0);
    T(EVP_PKEY_derive_init(ctx) > 0);
    T(EVP_PKEY_derive_set_peer(ctx, b) > 0);
    derive(ctx, out, size);
    T(memcmp(out, ecdhe, size) == 0);
    EVP_PKEY_CTX_free(ctx);

    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    ERR_clear_error();
    printf("passed\n");
}

int main(void)
{
    OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL);

    test_key("gost2001", "A");
    test_key("gost2012_256", "TCA");
    test_key("gost2012_512", "A");
    test_key("gost2012_512", "C");
    return 0;
}
